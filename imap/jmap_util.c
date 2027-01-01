/* jmap_util.c - Helper routines for JMAP */
/* SPDX-License-Identifier: BSD-3-Clause-CMU */
/* See COPYING file at the root of the distribution for more details. */

#include <config.h>

#include <assert.h>
#include <string.h>
#include <syslog.h>
#include <assert.h>
#include <errno.h>

#include <sasl/saslutil.h>

#include "annotate.h"
#include "append.h"
#include "caldav_util.h"
#include "carddav_db.h"
#include "global.h"
#include "hash.h"
#include "ical_support.h"
#include "index.h"
#include "jmap_api.h"
#include "jmap_util.h"
#include "json_support.h"
#include "search_query.h"
#include "times.h"
#include "user.h"
#include "xapian_wrap.h"
#include "xstrlcpy.h"

#ifdef HAVE_LIBCHARDET
#include <chardet/chardet.h>
#endif

/* generated headers are not necessarily in current directory */
#include "imap/http_err.h"
#include "imap/imap_err.h"

#include "imap/jmap_data_types.h"

EXPORTED int jmap_readprop_full(json_t *root, const char *prefix, const char *name,
                              int mandatory, json_t *invalid, const char *fmt,
                              void *dst)
{
    int r = 0;
    json_t *jval = json_object_get(root, name);
    if (!jval && mandatory) {
        r = -1;
    } else if (jval) {
        json_error_t err;
        if (json_unpack_ex(jval, &err, 0, fmt, dst)) {
            r = -2;
        } else {
            r = 1;
        }
    }
    if (r < 0 && prefix) {
        struct buf buf = BUF_INITIALIZER;
        buf_printf(&buf, "%s.%s", prefix, name);
        json_array_append_new(invalid, json_string(buf_cstring(&buf)));
        buf_free(&buf);
    } else if (r < 0) {
        json_array_append_new(invalid, json_string(name));
    }
    return r;
}

EXPORTED int jmap_pointer_needsencode(const char *src)
{
    return strchr(src, '/') || strchr(src, '~');
}

EXPORTED char* jmap_pointer_encode(const char *src)
{
    struct buf buf = BUF_INITIALIZER;
    const char *base, *top;
    buf_ensure(&buf, strlen(src));

    base = src;
    top = base;
    while (*base) {
        for (top = base; *top && *top != '~' && *top != '/'; top++)
            ;
        if (!*top) break;

        buf_appendmap(&buf, base, top-base);
        if (*top == '~') {
            buf_appendmap(&buf, "~0", 2);
            top++;
        } else if (*top == '/') {
            buf_appendmap(&buf, "~1", 2);
            top++;
        }
        base = top;
    }
    buf_appendmap(&buf, base, top-base);
    return buf_release(&buf);
}

EXPORTED char *jmap_pointer_decode(const char *src, size_t len)
{
    struct buf buf = BUF_INITIALIZER;
    const char *base, *top, *end;

    buf_ensure(&buf, len);
    end = src + len;

    base = src;
    while (base < end && (top = strchr(base, '~')) && top < end) {
        buf_appendmap(&buf, base, top-base);

        if (top < end-1 && *(top+1) == '0') {
            buf_appendcstr(&buf, "~");
            base = top + 2;
        } else if (top < end-1 && *(top+1) == '1') {
            buf_appendcstr(&buf, "/");
            base = top + 2;
        } else {
            buf_appendcstr(&buf, "~");
            base = top + 1;
        }
    }
    if (base < end) {
        buf_appendmap(&buf, base, end-base);
    }

    return buf_release(&buf);
}

EXPORTED void jmap_patchobject_applym(json_t *dst,
                                      json_t *patch,
                                      json_t *invalid,
                                      unsigned flags)
{
    const char *path;
    json_t *newval;

    // TODO RFC 8620, Section 5.3 states:
    // There MUST NOT be two patches in the PatchObject where the
    // pointer of one is the prefix of the pointer of the other, e.g.,
    // "alerts/1/offset" and "alerts".

    json_object_foreach(patch, path, newval) {
        /* Start traversal at root object */
        json_t *it = dst;
        const char *base = path, *top, *err;
        char *ref = NULL;
        bit64 idx;
        int r = -1;

        /* Find path in object tree */
        while (it && (top = strchr(base, '/'))) {
            ref = jmap_pointer_decode(base, top-base);

            if (json_is_array(it) && (flags & PATCH_ALLOW_ARRAY) &&
                    !parsenum(ref, &err, 0, &idx) && !*err) {
                it = json_array_get(it, idx);
            }
            else {
                it = json_object_get(it, ref);
            }

            free(ref);
            base = top + 1;
        }

        if (it) {
            /* Replace value at path */
            ref = jmap_pointer_decode(base, strlen(base));

            if (json_is_array(it)) {
                if ((flags & PATCH_ALLOW_ARRAY) && !json_is_null(newval) &&
                        !parsenum(ref, &err, 0, &idx) && !*err) {
                    r = json_array_set(it, idx, newval);
                }
            }
            else if (json_is_null(newval)) {
                json_object_del(it, ref);
                r = 0;
            }
            else {
                if ((flags & PATCH_KEEP_EXISTING) && json_object_get(it, ref)) {
                    r = 0;
                }
                else {
                    r = json_object_set(it, ref, newval);
                }
            }

            free(ref);
        }

        if (r != 0) {
            if (invalid) json_array_append_new(invalid, json_string(path));
        }
    }
}

/* Byte order with '/' sorting below every other non-NUL byte */
static int patch_path_cmp(const void *va, const void *vb)
{
    const unsigned char *a = *(const unsigned char **) va;
    const unsigned char *b = *(const unsigned char **) vb;

    while (*a && *a == *b) {
        a++;
        b++;
    }

    int ca = *a == '/' ? 1 : *a ? *a + 1 : 0;
    int cb = *b == '/' ? 1 : *b ? *b + 1 : 0;
    return ca - cb;
}

EXPORTED bool jmap_patch_has_prefix_overlap(json_t *patch)
{
    size_t n = json_object_size(patch);
    if (n < 2) {
        return false;
    }

    const char **paths = xmalloc(n * sizeof(const char *));
    size_t i = 0;
    const char *path;
    json_t *jval;
    json_object_foreach (patch, path, jval) {
        paths[i++] = path;
    }

    /* In this order, if "p/..." exists it's the successor of "p" */
    qsort(paths, n, sizeof(const char *), patch_path_cmp);

    bool overlap = false;
    for (size_t j = 0; j + 1 < n && !overlap; j++) {
        size_t len = strlen(paths[j]);
        overlap =
            !strncmp(paths[j + 1], paths[j], len) && paths[j + 1][len] == '/';
    }

    free(paths);
    return overlap;
}

EXPORTED json_t* jmap_patchobject_apply(json_t *val,
                                        json_t *patch,
                                        json_t *invalid,
                                        unsigned flags)
{
    json_t *dst = json_deep_copy(val);

    invalid = invalid ? json_incref(invalid) : json_array();
    size_t prev_invalid_size = json_array_size(invalid);
    jmap_patchobject_applym(dst, patch, invalid, flags);
    if (json_array_size(invalid) > prev_invalid_size) {
        json_decref(dst);
        dst = NULL;
    }
    json_decref(invalid);

    return dst;
}

static void jmap_patchobject_set(json_t *diff, struct buf *path,
                                 const char *key, json_t *val)
{
    char *enckey = jmap_pointer_encode(key);
    size_t len = buf_len(path);
    if (len) buf_appendcstr(path, "/");
    buf_appendcstr(path, enckey);
    json_object_set(diff, buf_cstring(path), val);
    buf_truncate(path, len);
    free(enckey);
}

static void jmap_patchobject_diff(json_t *diff, struct buf *path,
                                  json_t *src, json_t *dst, unsigned flags)
{
    if (!json_is_object(src) || !json_is_object(dst))
        return;

    const char *key;
    json_t *val;

    // Add any properties that are set in dst but not in src
    json_object_foreach(dst, key, val) {
        if (json_object_get(src, key) == NULL) {
            jmap_patchobject_set(diff, path, key, val);
        }
    }

    if (!(flags & PATCH_NO_REMOVE)) {
        // Remove any properties that are set in src but not in dst
        json_object_foreach(src, key, val) {
            if (json_object_get(dst, key) == NULL) {
                jmap_patchobject_set(diff, path, key, json_null());
            }
        }
    }

    // Handle properties that exist in both src and dst
    json_object_foreach(dst, key, val) {
        json_t *srcval = json_object_get(src, key);
        if (!srcval) {
            continue;
        }
        if ((flags & PATCH_ALLOW_ARRAY) &&
            json_is_array(val) && json_is_array(srcval) &&
            json_array_size(val) == json_array_size(srcval)) {
            json_t *subval;
            size_t i;

            json_array_foreach(val, i, subval) {
                json_t *srcsubval = json_array_get(srcval, i);
                char *enckey = jmap_pointer_encode(key);
                size_t len = buf_len(path);
                if (len) buf_appendcstr(path, "/");
                buf_printf(path, "%s/%zu", enckey, i);
                jmap_patchobject_diff(diff, path, srcsubval, subval, flags);
                buf_truncate(path, len);
                free(enckey);
            }
            continue;
        }
        if (json_typeof(val) != JSON_OBJECT) {
            if (!json_equal(val, srcval)) {
                jmap_patchobject_set(diff, path, key, val);
            }
        }
        else if (json_typeof(srcval) != JSON_OBJECT) {
            jmap_patchobject_set(diff, path, key, val);
        }
        else {
            char *enckey = jmap_pointer_encode(key);
            size_t len = buf_len(path);
            if (len) buf_appendcstr(path, "/");
            buf_appendcstr(path, enckey);
            jmap_patchobject_diff(diff, path, srcval, val, flags);
            buf_truncate(path, len);
            free(enckey);
        }
    }
}

EXPORTED json_t *jmap_patchobject_create(json_t *src, json_t *dst, unsigned flags)
{
    json_t *diff = json_object();
    struct buf buf = BUF_INITIALIZER;

    jmap_patchobject_diff(diff, &buf, src, dst, flags);

    buf_free(&buf);
    return diff;
}

EXPORTED void jmap_filterprops(json_t *jobj, hash_table *props)
{
    if (!props) return;

    const char *key;
    json_t *jval;
    void *tmp;
    json_object_foreach_safe(jobj, tmp, key, jval) {
        if (!hash_lookup(key, props)) {
            json_object_del(jobj, key);
        }
    }
}

static void address_to_smtp(smtp_addr_t *smtpaddr, json_t *addr)
{
    smtpaddr->addr = xstrdup(json_string_value(json_object_get(addr, "email")));

    const char *key;
    json_t *val;
    struct buf xtext = BUF_INITIALIZER;
    json_object_foreach(json_object_get(addr, "parameters"), key, val) {
        /* We never take AUTH at face value */
        if (!strcasecmp(key, "AUTH")) {
            continue;
        }
        /* We handle FUTURERELEASE ourselves */
        else if (!strcasecmp(key, "HOLDFOR") || !strcasecmp(key, "HOLDUNTIL")) {
            continue;
        }
        /* We handle IDENTITY ourselves */
        else if (!strcasecmp(key, "IDENTITY")) {
            continue;
        }
        /* Encode xtext value */
        if (json_is_string(val)) {
            smtp_encode_esmtp_value(json_string_value(val), &xtext);
        }
        /* Build parameter */
        smtp_param_t *param = xzmalloc(sizeof(smtp_param_t));
        param->key = xstrdup(key);
        param->val = buf_len(&xtext) ? xstrdup(buf_cstring(&xtext)) : NULL;
        ptrarray_append(&smtpaddr->params, param);
        buf_reset(&xtext);
    }
    buf_free(&xtext);
}

EXPORTED void jmap_emailsubmission_envelope_to_smtp(smtp_envelope_t *smtpenv,
                                                    json_t *env)
{
    address_to_smtp(&smtpenv->from, json_object_get(env, "mailFrom"));
    size_t i;
    json_t *val;
    json_array_foreach(json_object_get(env, "rcptTo"), i, val) {
        smtp_addr_t *smtpaddr = xzmalloc(sizeof(smtp_addr_t));
        address_to_smtp(smtpaddr, val);
        ptrarray_append(&smtpenv->rcpts, smtpaddr);
    }
}

EXPORTED json_t *jmap_fetch_snoozed(const char *mbox, uint32_t uid)
{
    /* get the snoozed annotation */
    mbentry_t mbentry = MBENTRY_INITIALIZER;
    mbentry.name = (char *)mbox;
    struct mailbox mailbox = { .mbentry = &mbentry };
    const char *annot = IMAP_ANNOT_NS "snoozed";
    struct buf value = BUF_INITIALIZER;
    json_t *snooze = NULL;
    int r;

    r = annotatemore_msg_lookup(&mailbox, uid, annot, "", &value);

    if (!r) {
        if (!buf_len(&value)) {
            /* get the legacy snoozed-until annotation */
            annot = IMAP_ANNOT_NS "snoozed-until";

            r = annotatemore_msg_lookup(&mailbox, uid, annot, "", &value);
            if (!r && buf_len(&value)) {
                /* build a SnoozeDetails object from the naked "until" value */
                snooze = json_pack("{s:s}",
                                   "until", json_string(buf_cstring(&value)));
            }
        }
        else {
            json_error_t jerr;

            snooze = json_loadb(buf_base(&value), buf_len(&value), 0, &jerr);
        }
    }

    buf_free(&value);

    return snooze;
}

EXPORTED int jmap_email_keyword_is_valid(const char *keyword)
{
    const char *p;

    if (*keyword == '\0') {
        return 0;
    }
    if (strlen(keyword) > 255) {
        return 0;
    }
    for (p = keyword; *p; p++) {
        if (*p < 0x21 || *p > 0x7e) {
            return 0;
        }
        switch(*p) {
            case '(':
            case ')':
            case '{':
            case ']':
            case '%':
            case '*':
            case '"':
            case '\\':
            case '/':
                return 0;
            default:
                ;
        }
    }
    return 1;
}

EXPORTED const char *jmap_keyword_to_imap(const char *keyword)
{
    if (!strcasecmp(keyword, "$Seen")) {
        return "\\Seen";
    }
    else if (!strcasecmp(keyword, "$Flagged")) {
        return "\\Flagged";
    }
    else if (!strcasecmp(keyword, "$Answered")) {
        return "\\Answered";
    }
    else if (!strcasecmp(keyword, "$Draft")) {
        return "\\Draft";
    }
    else if (jmap_email_keyword_is_valid(keyword)) {
        return keyword;
    }
    return NULL;
}

HIDDEN void jmap_parser_fini(struct jmap_parser *parser)
{
    strarray_fini(&parser->path);
    json_decref(parser->invalid);
    json_decref(parser->serverset);
    buf_free(&parser->buf);
    bv_fini(&parser->is_encoded);
}

HIDDEN void jmap_parser_push(struct jmap_parser *parser, const char *prop)
{
    strarray_push(&parser->path, prop);
}

HIDDEN void jmap_parser_push_index(struct jmap_parser *parser, const char *prop,
                                   size_t index, const char *name)
{
    /* TODO make this more clever: won't need to printf most of the time */
    buf_reset(&parser->buf);
    if (name) buf_printf(&parser->buf, "%s[%zu:%s]", prop, index, name);
    else buf_printf(&parser->buf, "%s[%zu]", prop, index);
    strarray_push(&parser->path, buf_cstring(&parser->buf));
    buf_reset(&parser->buf);
}

HIDDEN void jmap_parser_push_name(struct jmap_parser *parser,
                                  const char *prop, const char *name)
{
    /* TODO make this more clever: won't need to printf most of the time */
    buf_reset(&parser->buf);
    buf_printf(&parser->buf, "%s{%s}", prop, name);
    strarray_push(&parser->path, buf_cstring(&parser->buf));
    buf_reset(&parser->buf);
}

HIDDEN void jmap_parser_push_path(struct jmap_parser *parser, const char *path)
{
    strarray_push(&parser->path, path);
    bv_set(&parser->is_encoded, strarray_size(&parser->path) - 1);
}

HIDDEN void jmap_parser_pop(struct jmap_parser *parser)
{
    free(strarray_pop(&parser->path));
    bv_clear(&parser->is_encoded, strarray_size(&parser->path));
}

HIDDEN const char* jmap_parser_path(struct jmap_parser *parser)
{
    int i;
    buf_reset(&parser->buf);

    for (i = 0; i < parser->path.count; i++) {
        const char *p = strarray_nth(&parser->path, i);
        if (!bv_isset(&parser->is_encoded, i) && jmap_pointer_needsencode(p)) {
            char *tmp = jmap_pointer_encode(p);
            buf_appendcstr(&parser->buf, tmp);
            free(tmp);
        } else {
            buf_appendcstr(&parser->buf, p);
        }
        if ((i + 1) < parser->path.count) {
            buf_appendcstr(&parser->buf, "/");
        }
    }

    return buf_cstring(&parser->buf);
}

HIDDEN const char* jmap_parser_path_at(struct jmap_parser *parser, const char *subpath)
{
    // Build base path.
    const char *base = jmap_parser_path(parser);
    size_t base_len = buf_len(&parser->buf);

    if (subpath) {
        if (*subpath != '/' && base_len && base[base_len-1] != '/')
            buf_putc(&parser->buf, '/');
        buf_appendcstr(&parser->buf, subpath);
    }

    return buf_cstring(&parser->buf);
}

HIDDEN void jmap_parser_invalid(struct jmap_parser *parser, const char *prop)
{
    if (prop)
        jmap_parser_push(parser, prop);

    json_array_append_new(parser->invalid,
            json_string(jmap_parser_path(parser)));

    if (prop)
        jmap_parser_pop(parser);
}

HIDDEN void jmap_parser_invalid_path(struct jmap_parser *parser, const char *path)
{
    json_array_append_new(parser->invalid, json_string(path));
}

HIDDEN void jmap_parser_serverset(struct jmap_parser *parser,
                                  const char *prop, json_t *val)
{
    if (prop)
        jmap_parser_push(parser, prop);

    json_object_set_new(parser->serverset,
            jmap_parser_path(parser), val);

    if (prop)
        jmap_parser_pop(parser);
}

HIDDEN json_t *jmap_server_error(int r)
{
    switch (r) {
        case IMAP_INVALID_RIGHTS:
        case IMAP_PERMISSION_DENIED:
            return json_pack("{s:s}", "type", "forbidden");
        case IMAP_CONVERSATION_GUIDLIMIT:
            return json_pack("{s:s}", "type", "tooManyMailboxes");
        case IMAP_QUOTA_EXCEEDED:
            return json_pack("{s:s}", "type", "overQuota");
        default:
            return json_pack("{s:s, s:s}",
                    "type", "serverFail",
                    "description", error_message(r));
    }
}

HIDDEN char *jmap_encode_base64_nopad(const char *data, size_t len)
{
    if (!len) return NULL;

    /* Encode data */
    size_t b64len = ((len + 2) / 3) << 2;
    char *b64 = xzmalloc(b64len + 1);
    if (sasl_encode64(data, len, b64, b64len + 1, NULL) != SASL_OK) {
        free(b64);
        return NULL;
    }

    /* Convert to URL-safe Base64 (see rfc4648#section-5) */
    char *c;
    for (c = b64; *c; c++) {
        if (*c == '+') {
            *c = '-';
            continue;
        }
        if (*c == '/') {
            *c = '_';
            continue;
        }
    }

    /* Remove padding */
    char *end = b64 + strlen(b64) - 1;
    while (*end == '=') {
        *end = '\0';
        end--;
    }

    return b64;
}

HIDDEN char *jmap_decode_base64_nopad(const char *b64, size_t b64len)
{
    /* Pad base64 data. */
    size_t myb64len = b64len;
    switch (b64len % 4) {
        case 3:
            myb64len += 1;
            break;
        case 2:
            myb64len += 2;
            break;
        case 1:
            return NULL;
        default:
            ; // do nothing
    }
    char *myb64 = xzmalloc(myb64len+1);
    memcpy(myb64, b64, b64len);
    switch (myb64len - b64len) {
        case 2:
            myb64[b64len+1] = '=';
            // fall through
        case 1:
            myb64[b64len] = '=';
            break;
        default:
            ; // do nothing
    }

    /* Convert from URL-safe Base64 (see rfc4648#section-5) */
    char *c;
    for (c = myb64; *c; c++) {
        if (*c == '-') {
            *c = '+';
            continue;
        }
        if (*c == '_') {
            *c = '/';
            continue;
        }
    }

    /* Decode data. */
    size_t datalen = ((4 * myb64len / 3) + 3) & ~3;
    char *data = xzmalloc(datalen + 1);
    if (sasl_decode64(myb64, myb64len, data, datalen, NULL) != SASL_OK) {
        free(data);
        free(myb64);
        return NULL;
    }

    free(myb64);
    return data;
}

EXPORTED void jmap_decode_to_utf8(const char *charset, int encoding,
                                  const char *data, size_t datalen,
                                  float confidence,
                                  struct buf *text,
                                  int *is_encoding_problem)
{
    charset_t cs = charset_lookupname(charset);
    struct char_counts counts = { 0 };
    const char *charset_id = charset_canon_name(cs);
    assert(confidence >= 0.0 && confidence <= 1.0);

    buf_reset(text);

    /* Attempt fast path if data claims to be UTF-8 */
    if (encoding == ENCODING_NONE && !strcasecmp(charset_id, "UTF-8")) {
        struct char_counts counts = charset_count_validutf8(data, datalen);
        if (!counts.invalid) {
            buf_setmap(text, data, datalen);
            goto done;
        }
    }

    /* Can't use fast path. Allocate and try to detect charset. */
    if (cs == CHARSET_UNKNOWN_CHARSET || encoding == ENCODING_UNKNOWN) {
        xsyslog_ev(LOG_INFO, "jmap.text.charset.unknown",
                   lf_s("part.charset", charset),
                   lf_s("part.encoding", encoding_name(encoding)));
        if (is_encoding_problem) *is_encoding_problem = 1;
        goto done;
    }

    /* Decode source data, converting charset if not already in UTF-8 */
    size_t nreplacement = 0;
    if (!strcasecmp(charset_id, "UTF-8")) {
        if (charset_decode(text, data, datalen, encoding)) {
            xsyslog_ev(LOG_INFO, "jmap.text.decode.failed",
                       lf_s("part.charset", charset),
                       lf_s("part.encoding", encoding_name(encoding)));
            if (is_encoding_problem) *is_encoding_problem = 1;
            goto done;
        }
        counts = charset_count_validutf8(buf_base(text), buf_len(text));
        if (counts.invalid) {
            // Source UTF-8 data contains invalid characters.
            // Need to run data through charset_to_utf8
            // to insert replacement characters for these bytes.
            nreplacement = counts.replacement;
            buf_reset(text);
        }
        else counts.replacement = 0; // ignore replacement in source data
    }
    if (!buf_len(text)) {
        if (charset_to_utf8(text, data, datalen, cs, encoding)) {
            if (is_encoding_problem) *is_encoding_problem = 1;
            goto done;
        }
        counts = charset_count_validutf8(buf_base(text), buf_len(text));
        if (counts.replacement > nreplacement)
            counts.replacement -= nreplacement;
    }

    if (is_encoding_problem)
        *is_encoding_problem = counts.invalid || counts.replacement;

    if (!strncasecmp(charset_id, "UTF-32", 6)) {
        /* Special-handle UTF-32. Some clients announce the wrong endianess. */
        if (counts.invalid || counts.replacement) {
            charset_t guess_cs = CHARSET_UNKNOWN_CHARSET;
            if (!strcasecmp(charset_id, "UTF-32") || !strcasecmp(charset_id, "UTF-32BE"))
                guess_cs = charset_lookupname("UTF-32LE");
            else
                guess_cs = charset_lookupname("UTF-32BE");

            struct buf guess = BUF_INITIALIZER;
            if (!charset_to_utf8(&guess, data, datalen, guess_cs, encoding)) {
                struct char_counts guess_counts =
                    charset_count_validutf8(buf_base(&guess), buf_len(&guess));
                if (guess_counts.valid > counts.valid) {
                    buf_copy(text, &guess);
                    counts = guess_counts;
                    charset_id = charset_canon_name(guess_cs);
                }
            }
            charset_free(&guess_cs);
            buf_free(&guess);
        }
    }
    else if (!charset_id || !strcasecmp("US-ASCII", charset_id)) {
        if (counts.cntrl) {
            /* Could be ISO-2022-JP */
            charset_t guess_cs = charset_lookupname("ISO-2022-JP");
            if (guess_cs != CHARSET_UNKNOWN_CHARSET) {
                struct buf guess = BUF_INITIALIZER;
                if (!charset_to_utf8(&guess, data, datalen, guess_cs, encoding)) {
                    struct char_counts guess_counts =
                        charset_count_validutf8(buf_base(&guess), buf_len(&guess));
                    if (!guess_counts.invalid && !guess_counts.replacement) {
                        buf_copy(text, &guess);
                        counts = guess_counts;
                        charset_id = charset_canon_name(guess_cs);
                    }
                }
                charset_free(&guess_cs);
                buf_free(&guess);
            }
        }
    }

#ifdef HAVE_LIBCHARDET
    if (counts.invalid || counts.replacement) {
        static Detect *d = NULL;
        if (!d) d = detect_init();

        DetectObj *obj = detect_obj_init();
        if (!obj) goto done;
        detect_reset(&d);


        struct buf buf = BUF_INITIALIZER;
        charset_decode(&buf, data, datalen, encoding);
        buf_cstring(&buf);
        if (detect_handledata_r(&d, buf_base(&buf), buf_len(&buf), &obj) == CHARDET_SUCCESS) {
            charset_t guess_cs = charset_lookupname(obj->encoding);
            if (guess_cs != CHARSET_UNKNOWN_CHARSET) {
                struct buf guess = BUF_INITIALIZER;
                if (!charset_to_utf8(&guess, data, datalen, guess_cs, encoding)) {
                    struct char_counts guess_counts =
                        charset_count_validutf8(buf_base(&guess), buf_len(&guess));
                    if ((guess_counts.valid > counts.valid) &&
                            (obj->confidence >= confidence)) {
                        // libchardet might have guessed a single-byte character encoding,
                        // which will result in a large number of valid characters and no
                        // invalid or replacement characters. An indicator that the guess
                        // was wrong is if the number of printable characters decreased
                        // in relation to all valid characters, including control chars.
                        double printable = counts.valid ?
                            1.0 * (counts.valid - counts.cntrl) / counts.valid
                            : 0;
                        double guess_printable = guess_counts.valid ?
                            1.0 * (guess_counts.valid - guess_counts.cntrl) / guess_counts.valid
                            : 0;

                        if ((guess_counts.replacement <= counts.replacement) &&
                            (!guess_counts.invalid || guess_counts.invalid < counts.invalid) &&
                                guess_printable >= printable) {
                            buf_copy(text, &guess);
                            counts = guess_counts;
                        }
                    }
                }
                charset_free(&guess_cs);
                buf_free(&guess);
            }
        }
        detect_obj_free(&obj);
        buf_free(&buf);
    }
#endif

done:
    charset_free(&cs);
}

/*
 * The blobId syntax for raw message data is:
 *
 * <prefix>
 *
 * followed by URL-safe Base64 (RFC 4648):
 *
 * "M" <mailbox id> ":" <message UID>["[" <partid> "]"]
 *   [ "U" "<" <userid> ">"]
 *   [ "S" <subpart> [ "[" <SHA1> "]" ] ]
 *
 * <partid> targets a specific IMAP message part number
 * <userid> personalizes data
 * <subpart> is targets vCard/iCalendar properties
 *           (e.g. vCard PHOTO/LOGO/SOUND or iCalendar IMAGE)
 * <SHA1> targets a <subpart> having a specific value
 */
EXPORTED const char *jmap_encode_rawdata_blobid(const char prefix,
                                                const char *mboxid,
                                                uint32_t uid,
                                                const char *partid,
                                                const char *userid,
                                                const char *subpart,
                                                const struct message_guid *guid,
                                                struct buf *dst)
{
    buf_reset(dst);

    /* Write mailbox id */
    buf_putc(dst, 'M');
    buf_appendcstr(dst, mboxid);

    /* Write message UID */
    buf_printf(dst, ":%u", uid);

    /* Write partid */
    if (partid) {
        buf_putc(dst, '[');
        buf_appendcstr(dst, partid);
        buf_putc(dst, ']');
    }

    /* Write user id */
    if (userid) {
        buf_putc(dst, 'U');
        buf_putc(dst, '<');
        buf_appendcstr(dst, userid);
        buf_putc(dst, '>');
    }

    /* Write subpart */
    if (subpart) {
        buf_putc(dst, 'S');
        buf_appendcstr(dst, subpart);
        if (guid) {
            buf_putc(dst, '[');
            buf_appendcstr(dst, message_guid_encode(guid));
            buf_putc(dst, ']');
        }
    }

    /* Encode blobId */
    char *b64 = jmap_encode_base64_nopad(buf_base(dst), buf_len(dst));
    buf_reset(dst);
    buf_putc(dst, prefix);
    buf_appendcstr(dst, b64);
    free(b64);

    return buf_cstring(dst);
}

EXPORTED int jmap_decode_rawdata_blobid(const char *blobid,
                                        char **mboxidptr,
                                        uint32_t *uidptr,
                                        char **partidptr,
                                        char **useridptr,
                                        char **subpartptr,
                                        struct message_guid *guidptr)
{
    int is_valid = 0;
    char *val = NULL;
    char *dec = NULL;
    struct buf buf = BUF_INITIALIZER;

    if (!blobid[0] || !blobid[1]) goto done;
    dec = jmap_decode_base64_nopad(blobid + 1, strlen(blobid + 1));
    if (!dec) goto done;
    val = dec;

    /* Decode mailbox id */
    if (val[0] != 'M') goto done;
    val++;
    char *c = strchr(val, ':');
    if (!c || c == val) goto done;
    if (mboxidptr) {
        *mboxidptr = xstrndup(val, c - val);
    }
    val = c + 1;

    /* Decode message UID */
    char *endptr = NULL;
    errno = 0;
    *uidptr = strtoul(val, &endptr, 10);
    if (errno == ERANGE || endptr == val) goto done;
    val = endptr;
    if (val[0] == '[') {
        val++;
        c = strchr(val, ']');
        if (!c || c == val) goto done;
        if (partidptr) {
            *partidptr = xstrndup(val, c - val);
        }
        val = c + 1;
    }

    /* Decode userid */
    if (val[0] == 'U') {
        if (val[1] != '<') goto done;
        val += 2;
        c = strchr(val, '>');
        if (!c || c == val) goto done;
        if (useridptr) {
            *useridptr = xstrndup(val, c - val);
        }
        val = c + 1;
    }

    /* Decode subpart */
    if (val[0] == 'S') {
        val++;
        c = strchr(val, '[');
        size_t len = c ? (size_t) (c - val) : strlen(val);
        if (subpartptr) {
            *subpartptr = xstrndup(val, len);
        }
        val += len;
        /* Decode guid */
        if (val[0] == '[') {
            val++;
            c = strchr(val, ']');
            if (!c || c == val) goto done;
            buf_setmap(&buf, val, c - val);
            if (guidptr) {
                if (!message_guid_decode(guidptr, buf_cstring(&buf))) goto done;
            }
            buf_reset(&buf);
            val = c + 1;
        }
    }

    is_valid = !val[0];

done:
    free(dec);
    buf_free(&buf);
    return is_valid;
}

EXPORTED json_t *jmap_header_as_raw(const char *raw)
{
    if (!raw) return json_null();

    size_t len = strlen(raw);
    if (len > 1 && raw[len-1] == '\n' && raw[len-2] == '\r') len -= 2;
    return json_stringn(raw, len);
}

static char *decode_and_normalize_mimeheader(const char *raw)
{
    if (!raw) return NULL;

    int is_8bit = 0;
    const char *p;
    for (p = raw; *p; p++) {
        if (*p & 0x80) {
            is_8bit = 1;
            break;
        }
    }

    char *val = NULL;
    if (is_8bit) {
        int r = 0;
        struct buf buf = BUF_INITIALIZER;
        jmap_decode_to_utf8("utf-8", ENCODING_NONE,
                raw, strlen(raw), 0.0, &buf, &r);
        if (buf_len(&buf)) {
            val = charset_utf8_normalize(buf_cstring(&buf));
        }
        buf_free(&buf);
    }

    if (!val) {
        val = charset_decode_mimeheader(raw, CHARSET_KEEPCASE | CHARSET_UNORM_NFC);
    }
    return val;
}

EXPORTED json_t *jmap_header_as_text(const char *raw)
{
    if (!raw) return json_null();

    /* TODO this could be optimised to omit unfolding, decoding
     * or normalisation, or all, if ASCII */
    /* Unfold and remove CRLF */
    char *unfolded = charset_unfold(raw, strlen(raw), 0);
    char *p = strchr(unfolded, '\r');
    while (p && *(p + 1) != '\n') {
        p = strchr(p + 1, '\r');
    }
    if (p) *p = '\0';

    /* Trim starting SP */
    const char *trimmed = unfolded;
    while (isspace(*trimmed)) {
        trimmed++;
    }

    /* Decode header */
    char *decoded = decode_and_normalize_mimeheader(trimmed);

    json_t *result = json_string(decoded);
    free(decoded);
    free(unfolded);
    return result;
}

EXPORTED json_t *jmap_header_as_date(const char *raw)
{
    if (!raw) return json_null();

    struct offsettime t;
    if (offsettime_from_rfc5322(raw, &t, DATETIME_FULL) == -1) {
        if (!strchr(raw, '\r')) return json_null();
        char *tmp = charset_unfold(raw, strlen(raw), CHARSET_UNFOLD_SKIPWS);
        int r = offsettime_from_rfc5322(tmp, &t, DATETIME_FULL);
        free(tmp);
        if (r == -1) return json_null();
    }

    char cbuf[ISO8601_DATETIME_MAX+1] = "";
    offsettime_to_iso8601(&t, cbuf, sizeof(cbuf), 1);
    return json_string(cbuf);
}

static void _remove_ws(char *s)
{
    char *d = s;
    do {
        while (isspace(*s))
            s++;
    } while ((*d++ = *s++));
}

EXPORTED json_t *jmap_header_as_urls(const char *raw)
{
    if (!raw) return json_null();

    /* A poor man's implementation of RFC 2369, returning anything
     * between < and >. */
    json_t *urls = json_array();
    const char *base = raw;
    const char *top = raw + strlen(raw);
    while (base < top) {
        const char *lo = strchr(base, '<');
        if (!lo) break;
        const char *hi = strchr(lo, '>');
        if (!hi) break;
        char *tmp = charset_unfold(lo + 1, hi - lo - 1, CHARSET_UNFOLD_SKIPWS);
        _remove_ws(tmp);
        if (*tmp) json_array_append_new(urls, json_string(tmp));
        free(tmp);
        base = hi + 1;
    }
    if (!json_array_size(urls)) {
        json_decref(urls);
        urls = json_null();
    }
    return urls;
}

/* Skip an RFC 5322 comment at p, which starts with '('.
 * Return a pointer past it, or NULL if it is unterminated. */
static const char *_skip_comment(const char *p)
{
    int depth = 0;

    for (; *p; p++) {
        if (*p == '\\' && p[1]) {
            p++;
        }
        else if (*p == '(') {
            depth++;
        }
        else if (*p == ')' && !--depth) {
            return p + 1;
        }
    }

    return NULL;
}

/* RFC 8621 4.1.2.5: parse a list of msg-id, separated by CFWS.  If
 * parsing fails, the value is null.  Like message_iter_msgid, accept ids
 * without '@', and an id without angle brackets when it is the only one. */
EXPORTED json_t *jmap_header_as_messageids(const char *raw)
{
    if (!raw) return json_null();
    json_t *msgids = json_array();
    char *unfolded = charset_unfold(raw, strlen(raw), CHARSET_UNFOLD_SKIPWS);
    bool valid = true;
    bool have_bare = false;
    size_t ntokens = 0;

    const char *p = unfolded;

    while (valid && *p) {
        /* Skip CFWS, and the commas some senders put between ids */
        if (isspace(*p) || *p == ',') {
            p++;
            continue;
        }
        if (*p == '(') {
            if (!(p = _skip_comment(p))) {
                valid = false;
            }
            continue;
        }

        const char *q;
        char *val;
        if (*p == '<') {
            if (!(q = strchr(p, '>'))) {
                valid = false;
                break;
            }
            val = xstrndup(p + 1, q - p - 1);
            _remove_ws(val);
            p = q + 1;
        }
        else {
            for (q = p; *q && !isspace(*q) && *q != ',' && *q != '('; q++)
                ;
            val = xstrndup(p, q - p);
            have_bare = true;
            p = q;
        }
        ntokens++;

        /* calculate the value that would be created if this was
         * fed back into an Email/set and make sure it would
         * validate */
        char *msgid = strconcat("<", val, ">", NULL);
        if (!*val || conversations_check_msgid(msgid, strlen(msgid))) {
            valid = false;
        }
        else {
            json_array_append_new(msgids, json_string(val));
        }
        free(msgid);
        free(val);
    }

    if (!valid || (have_bare && ntokens > 1) || !json_array_size(msgids)) {
        json_decref(msgids);
        msgids = json_null();
    }
    free(unfolded);
    return msgids;
}

static json_t *_header_as_addresses(const char *raw, enum header_form form)
{
    if (!raw) return json_null();

    struct address *addrs = NULL;
    parseaddr_list(raw, &addrs);
    json_t *result = jmap_emailaddresses_from_addr(addrs, form);
    parseaddr_free(addrs);
    return result;
}

EXPORTED json_t *jmap_header_as_addresses(const char *raw)
{
    return _header_as_addresses(raw, HEADER_FORM_ADDRESSES);
}

EXPORTED json_t *jmap_header_as_groupedaddresses(const char *raw)
{
    return _header_as_addresses(raw, HEADER_FORM_GROUPEDADDRESSES);
}

EXPORTED json_t *jmap_emailaddresses_from_addr(struct address *addr,
                                               enum header_form form)
{
    if (!addr) return json_null();

    json_t *result = json_array();
    char *groupname = NULL;
    json_t *addresses = json_array();
    struct buf buf = BUF_INITIALIZER;

    while (addr) {
        const char *name = addr->name;
        const char *mailbox = addr->mailbox;
        const char *domain = addr->domain;
        if (!strcmpsafe(domain, "unspecified-domain")) {
            domain = NULL;
        }

        // Normalize email address.
        char *decoded_name = NULL;
        if (name) {
            if ((decoded_name = decode_and_normalize_mimeheader(name))) {
                name = decoded_name;
            }
        }

        char *nfc_mailbox = NULL;
        if (mailbox) {
            if ((nfc_mailbox = charset_utf8_normalize(mailbox))) {
                mailbox = nfc_mailbox;
            }
        }

        char *idna_domain = NULL;
        if (domain) {
            if ((idna_domain = charset_idna_to_ascii(domain))) {
                domain = idna_domain;
            }
        }

        if (!name && mailbox && !domain) {
            /* Start of group. */
            if (form == HEADER_FORM_GROUPEDADDRESSES) {
                if (form == HEADER_FORM_GROUPEDADDRESSES) {
                    if (groupname || json_array_size(addresses)) {
                        json_t *group = json_object();
                        json_object_set_new(group, "name",
                                groupname ? json_string(groupname) : json_null());
                        json_object_set_new(group, "addresses", addresses);
                        json_array_append_new(result, group);
                        addresses = json_array();
                    }
                    xzfree(groupname);
                }
                free(groupname);
                groupname = decode_and_normalize_mimeheader(addr->mailbox);
                if (!groupname) {
                    groupname = xstrdup(mailbox);
                }
            }
        }
        else if (!name && !mailbox) {
            /* End of group */
            if (form == HEADER_FORM_GROUPEDADDRESSES) {
                if (groupname || json_array_size(addresses)) {
                    json_t *group = json_object();
                    json_object_set_new(group, "name",
                            groupname ? json_string(groupname) : json_null());
                    json_object_set_new(group, "addresses", addresses);
                    json_array_append_new(result, group);
                    addresses = json_array();
                }
                xzfree(groupname);
            }
        }
        else {
            /* Regular address */
            json_t *jemailaddr = json_object();

            json_object_set_new(jemailaddr, "name",
                                name ? json_string(name) : json_null());

            if (mailbox) {
                buf_setcstr(&buf, mailbox);
                if (domain) {
                    buf_putc(&buf, '@');
                    buf_appendcstr(&buf, domain);
                }
                json_object_set_new(jemailaddr, "email", json_string(buf_cstring(&buf)));
                buf_reset(&buf);
            } else {
                json_object_set_new(jemailaddr, "email", json_null());
            }
            json_array_append_new(addresses, jemailaddr);
        }
        addr = addr->next;

        xzfree(decoded_name);
        xzfree(nfc_mailbox);
        xzfree(idna_domain);
    }
    buf_free(&buf);

    if (form == HEADER_FORM_GROUPEDADDRESSES) {
        if (groupname || json_array_size(addresses)) {
            json_t *group = json_object();
            json_object_set_new(group, "name",
                    groupname ? json_string(groupname) : json_null());
            json_object_set_new(group, "addresses", addresses);
            json_array_append_new(result, group);
        }
        else json_decref(addresses);
    }
    else {
        json_decref(result);
        result = addresses;
    }

    xzfree(groupname);
    return result;
}

EXPORTED void jmap_set_blobid(const struct message_guid *guid, char *buf)
{
    buf[0] = 'G';
    memcpy(buf+1, message_guid_encode(guid), JMAP_BLOBID_SIZE-2);
    buf[JMAP_BLOBID_SIZE-1] = '\0';
}

EXPORTED void jmap_set_emailid(struct conversations_state *cstate,
                               const struct message_guid *guid,
                               uint64_t nanosec,
                               const struct timespec *ts,
                               char *emailid)
{
    // initialize a struct buf with char emailid[JMAP_MAX_EMAILID_SIZE]
    struct buf buf = { emailid, 0, JMAP_MAX_EMAILID_SIZE, 0 };

    if (USER_COMPACT_EMAILIDS(cstate)) {
        buf_putc(&buf, JMAP_EMAILID_PREFIX);
        NANOSEC_TO_JMAPID(&buf, ts ? TIMESPEC_TO_NANOSEC(ts) : nanosec);
    }
    else {
        buf_putc(&buf, JMAP_LEGACY_EMAILID_PREFIX);
        buf_appendmap(&buf,
                      message_guid_encode(guid), JMAP_LEGACY_EMAILID_SIZE-2);
    }

    buf_cstring(&buf);
}

EXPORTED void jmap_set_mailboxid(struct conversations_state *cstate,
                                 const mbentry_t *mbentry, char *mboxid)
{
    strlcpy(mboxid,
            USER_COMPACT_EMAILIDS(cstate) && mbentry->jmapid ?
            mbentry->jmapid : mbentry->uniqueid,
            JMAP_MAX_MAILBOXID_SIZE);
}

EXPORTED void jmap_user_accountid(const char *userid, struct buf *accountid)
{
    buf_reset(accountid);

    if (!userid) {
        buf_setcstr(accountid, OBJECTID_SHARED_ACCOUNTID);
        return;
    }

    char *inbox = mboxname_user_mbox(userid, NULL);
    mbentry_t *mbentry = NULL;
    if (!mboxlist_lookup(inbox, &mbentry, NULL) && mbentry->accountid) {
        buf_setcstr(accountid, mbentry->accountid);
    }
    mboxlist_entry_free(&mbentry);
    free(inbox);

    /* Not yet a legal ObjectID for every userid: the draft allows only
     * 1*255 of a-z A-Z 0-9 _ - , so a domain or a dot needs mapping. */
    if (!buf_len(accountid)) buf_setcstr(accountid, userid);
}

EXPORTED void jmap_mailbox_accountid(const char *mboxname,
                                    struct buf *accountid)
{
    char *userid = mboxname_to_userid(mboxname);
    jmap_user_accountid(userid, accountid);
    free(userid);
}

EXPORTED struct conversations_state *jmap_owner_cstate(
    const char *userid,
    struct conversations_state **cachep)
{
    if (!userid || !config_getswitch(IMAPOPT_CONVERSATIONS)) {
        return NULL;
    }

    /* includes *cachep, if it is this user's */
    struct conversations_state *cstate = conversations_get_user(userid);
    if (cstate) {
        return cstate;
    }

    conversations_abort(cachep);
    if (conversations_open_user_existing(userid, 1 /*shared*/, cachep)) {
        *cachep = NULL;
    }
    return *cachep;
}

EXPORTED struct conversations_state *jmap_mailbox_owner_cstate(
    struct mailbox *mailbox,
    struct conversations_state **cachep)
{
    struct conversations_state *cstate = mailbox_get_cstate(mailbox);
    if (cstate) {
        return cstate;
    }

    /* DELETED.* and submission mailboxes have no cstate of their own */
    char *userid = mboxname_to_userid(mailbox_name(mailbox));
    cstate = jmap_owner_cstate(userid, cachep);
    free(userid);
    return cstate;
}

EXPORTED void jmap_get_mailbox_objectids(const mbentry_t *mbentry,
                                         struct conversations_state **cachep,
                                         struct buf *mailboxid,
                                         struct buf *accountid)
{
    char *userid = mboxname_to_userid(mbentry->name);
    struct conversations_state *tmp = NULL;
    struct conversations_state *cstate =
        jmap_owner_cstate(userid, cachep ? cachep : &tmp);

    char id[JMAP_MAX_MAILBOXID_SIZE];
    jmap_set_mailboxid(cstate, mbentry, id);
    buf_setcstr(mailboxid, id);
    jmap_user_accountid(userid, accountid);

    conversations_abort(&tmp);
    free(userid);
}

EXPORTED void jmap_get_open_mailbox_objectids(struct mailbox *mailbox,
                                              struct buf *mailboxid,
                                              struct buf *accountid)
{
    struct conversations_state *tmp = NULL;
    struct conversations_state *cstate =
        jmap_mailbox_owner_cstate(mailbox, &tmp);

    char id[JMAP_MAX_MAILBOXID_SIZE];
    jmap_set_mailboxid(cstate, mailbox_mbentry(mailbox), id);
    buf_setcstr(mailboxid, id);
    jmap_mailbox_accountid(mailbox_name(mailbox), accountid);

    conversations_abort(&tmp);
}

EXPORTED void jmap_set_threadid(struct conversations_state *cstate,
                                conversation_id_t cid, char *thrid)
{
    char prefix = USER_COMPACT_EMAILIDS(cstate) ?
        JMAP_THREADID_PREFIX : JMAP_LEGACY_THREADID_PREFIX;

    /* conversation_id_encode() renders no conversation as the atom "NIL",
     * which prefixed would be the nonsense id "TNIL" */
    if (cid == NULLCONVERSATION) {
        thrid[0] = '\0';
        return;
    }

    snprintf(thrid, JMAP_THREADID_SIZE, "%c%s",
             prefix, conversation_id_encode(cstate, cid));
}

EXPORTED void jmap_set_addrbookid(struct conversations_state *cstate,
                                  const mbentry_t *mbentry, char *abookid)
{
    if (USER_COMPACT_EMAILIDS(cstate)) {
        strlcpy(abookid, mbentry->jmapid, JMAP_MAX_ADDRBOOKID_SIZE);
        // replace MAILBOXID prefix with ADDRBOOK prefix
        abookid[0] = JMAP_ADDRBOOKID_PREFIX;
    }
    else {
        // last segment of mailbox name
        mbname_t *mbname = mbname_from_intname(mbentry->name);
        const strarray_t *boxes = mbname_boxes(mbname);
        const char *id = strarray_nth(boxes, -1);
        strlcpy(abookid, id, JMAP_MAX_ADDRBOOKID_SIZE);
        mbname_free(&mbname);
    }
}

EXPORTED void jmap_set_contactid(struct conversations_state *cstate,
                                 const struct carddav_data *cdata,
                                 struct buf *cid)
{
    if (USER_COMPACT_EMAILIDS(cstate)) {
        buf_reset(cid);
        buf_putc(cid, JMAP_CONTACTID_PREFIX);
        MODSEQ_TO_JMAPID(cid, cdata->dav.createdmodseq);
    }
    else {
        buf_setcstr(cid, cdata->vcard_uid);
    }
}

EXPORTED void jmap_set_calendarid(struct conversations_state *cstate,
                                  const mbentry_t *mbentry, char *calid)
{
    if (USER_COMPACT_EMAILIDS(cstate)) {
        strlcpy(calid, mbentry->jmapid, JMAP_MAX_CALENDARID_SIZE);
        // replace MAILBOXID prefix with CALENDAR prefix
        calid[0] = JMAP_CALENDARID_PREFIX;
    }
    else {
        // last segment of mailbox name
        mbname_t *mbname = mbname_from_intname(mbentry->name);
        const strarray_t *boxes = mbname_boxes(mbname);
        const char *id = strarray_nth(boxes, -1);
        strlcpy(calid, id, JMAP_MAX_CALENDARID_SIZE);
        mbname_free(&mbname);
    }
}

EXPORTED char *jmap_role_to_specialuse(const char *role)
{
    if (!role) return NULL;
    if (!role[0]) return NULL;
    char *specialuse = strconcat("\\", role, (char *)NULL);
    specialuse[1] = toupper(specialuse[1]);
    return specialuse;
}

EXPORTED struct jmap_caleventid *jmap_caleventid_lookup(const char *id,
                                                        struct caldav_db *db,
                                                        struct caldav_data **cdatap)
{
    struct jmap_caleventid *eid = xzmalloc(sizeof(struct jmap_caleventid));

    eid->raw = id;

    bool has_recurid = false;
    bool is_base64 = false;
    bool old_style = false;
    const char *p = id;

    // read prefix
    if (*p != 'E')
        goto done;

    if (*(p+1) == 'M') {
        goto uid;
    }

    p++;
    if (*p == 'R') {
        has_recurid = true;
        p++;
    }
    if (*p == 'B') {
        is_base64 = true;
        old_style = true;
        p++;
    }
    if (*p == '-') {
        old_style = true;
        p++;
    }
    else if (old_style)
        goto done;

    // read recurid
    if (has_recurid) {
        const char *dash = strchr(p, '-');
        if (dash) {
            struct buf buf = BUF_INITIALIZER;
            buf_setmap(&buf, p, dash - p);
            icaltimetype t = icaltime_from_string(buf_cstring(&buf));
            if (!icaltime_is_null_time(t)) {
                eid->ical_recurid = eid->_alloced[1] = buf_release(&buf);
            }
            buf_free(&buf);
            p = dash + 1;
        }

        if (!eid->ical_recurid) {
            goto done;
        }
    }

uid:
    // read uid
    if (old_style) {
        eid->ical_uid = eid->_alloced[0] = is_base64 ?
            jmap_decode_base64_nopad(p, strlen(p)) : xstrdup(p);
    }
    else if (*p++ == 'E' && *p++ == 'M') {
        MODSEQ_FROM_JMAPID(p, &eid->createdmodseq);

        if (db) {
            struct caldav_data *mycdata = NULL;
            int r = caldav_lookup_by_cmodseq(db, eid->createdmodseq, &mycdata);
            if (r || !mycdata || !mycdata->ical_uid) {
                if (r != CYRUSDB_NOTFOUND) {
                    xsyslog_ev(LOG_ERR, "jmap.calendarevent.lookup.failed",
                               lf_s("cal.eventid", p),
                               lf_raw("cal.createdmodseq", MODSEQ_FMT,
                                      eid->createdmodseq),
                               lf_err("error", r));
                }
            }
            else {
                eid->ical_uid = eid->_alloced[0] = xstrdup(mycdata->ical_uid);

                if (cdatap) *cdatap = mycdata;
            }
        }
        return eid;
    }

done:
    if (!eid->ical_uid) {
        // fall back to verbatim uid
        xzfree(eid->_alloced[0]);
        xzfree(eid->_alloced[1]);
        eid->ical_recurid = NULL;
        eid->ical_uid = eid->_alloced[0] = xstrdup(id);
    }

    if (db && cdatap) {
        int r = caldav_lookup_uid(db, eid->ical_uid, cdatap);
        if (r || !*cdatap || !(*cdatap)->ical_uid) {
            if (r != CYRUSDB_NOTFOUND) {
                xsyslog_ev(LOG_ERR, "jmap.calendarevent.lookup.failed",
                           lf_s("cal.uid", eid->ical_uid), lf_err("error", r));
            }

            xzfree(eid->_alloced[0]);
            eid->ical_uid = NULL;
        }
    }

    return eid;
}

EXPORTED void jmap_caleventid_free(struct jmap_caleventid **eidptr)
{
    if (eidptr == NULL || *eidptr == NULL) return;

    struct jmap_caleventid *eid = *eidptr;
    free(eid->_alloced[0]);
    free(eid->_alloced[1]);
    free(eid);
    *eidptr = NULL;
}

EXPORTED const char *jmap_caleventid_encode(const struct jmap_caleventid *eid, struct buf *buf)
{
    int has_recurid = eid->ical_recurid && eid->ical_recurid[0];

    buf_reset(buf);

    if (has_recurid) {
        buf_putc(buf, 'E');
        buf_putc(buf, 'R');
        buf_appendcstr(buf, eid->ical_recurid);
        buf_putc(buf, '-');
    }

    buf_putc(buf, 'E');
    buf_putc(buf, 'M');
    MODSEQ_TO_JMAPID(buf, eid->createdmodseq);

    return buf_cstring(buf);
}


EXPORTED void jmap_alertid_encode(icalcomponent *valarm, struct buf *idbuf)
{
    buf_reset(idbuf);
    const char *id = NULL;
    icalproperty *prop;

    // Look for jscalendarbis id.
    for (prop = icalcomponent_get_first_property(valarm, ICAL_IANA_PROPERTY);
         prop;
         prop = icalcomponent_get_next_property(valarm, ICAL_IANA_PROPERTY)) {

        if (!strcasecmp(icalproperty_get_iana_name(prop), "JSID")) {
            id = icalproperty_get_value_as_string(prop);
            break;
        }
    }

    // Fall back to legacy implementation id.
    if (!id) {
        for (prop = icalcomponent_get_first_property(valarm, ICAL_X_PROPERTY);
             prop;
             prop = icalcomponent_get_next_property(valarm, ICAL_X_PROPERTY)) {

            if (!strcasecmp(icalproperty_get_x_name(prop), JMAPICAL_XPROP_ID)) {
                id = icalproperty_get_value_as_string(prop);
                break;
            }
        }
    }

    // Fall back to UID property value.
    if (!id) {
        id = icalcomponent_get_uid(valarm);
    }

    // Fall back to generated id.
    char keybuf[2*SHA1_DIGEST_LENGTH+1];
    if (!id) {
        unsigned char dest[SHA1_DIGEST_LENGTH];
        const char *val = icalcomponent_as_ical_string(valarm);
        xsha1((const unsigned char *) val, strlen(val), dest);
        bin_to_hex(dest, SHA1_DIGEST_LENGTH, keybuf, BH_LOWER);
        keybuf[2*SHA1_DIGEST_LENGTH] = '\0';
        id = keybuf;
    }

    buf_setcstr(idbuf, id);
}

EXPORTED int jmap_is_valid_id(const char *id)
{
    if (!id || *id == '\0') return 0;
    const char *p;
    for (p = id; *p; p++) {
        if (p - id >= JMAP_MAX_ID_LEN) return 0;
        if (('0' <= *p && *p <= '9'))
            continue;
        if (('a' <= *p && *p <= 'z') || ('A' <= *p && *p <= 'Z'))
            continue;
        if ((*p == '-') || (*p == '_'))
            continue;
        return 0;
    }
    return 1;
}

EXPORTED void jmap_calendarevent_remove_peruserprops(json_t *jevent)
{
    json_object_del(jevent, "keywords");
    json_object_del(jevent, "color");
    json_object_del(jevent, "freeBusyStatus");
    json_object_del(jevent, "useDefaultAlerts");
    json_object_del(jevent, "alerts");

    json_t *joverrides = json_object_get(jevent, "recurrenceOverrides");
    const char *recurid;
    json_t *joverride;
    void *tmp;
    json_object_foreach_safe(joverrides, tmp, recurid, joverride) {
        json_object_del(joverride, "keywords");
        json_object_del(joverride, "color");
        json_object_del(joverride, "freeBusyStatus");
        json_object_del(joverride, "useDefaultAlerts");
        json_object_del(joverride, "alerts");
        const char *prop;
        json_t *jpatch;
        void *tmp2;
        json_object_foreach_safe(joverride, tmp2, prop, jpatch) {
            if (!strncmp(prop, "alerts/", 7)) {
                json_object_del(joverride, prop);
            }
        }
        if (!json_object_size(joverride)) {
            json_object_del(joverrides, recurid);
        }
    }
}

/* These are in the base library so mboxevent.c can build
 * vnd.fastmail.jmapStates state strings the same way the JMAP API does. */
EXPORTED char *jmap_state_string_prefixed(int prefixed_state, modseq_t modseq)
{
    struct buf buf = BUF_INITIALIZER;

    if (prefixed_state) {
        // add mandatory prefix
        buf_putc(&buf, JMAP_STATE_STRING_PREFIX);
    }
    buf_printf(&buf, MODSEQ_FMT, modseq);

    return buf_release(&buf);
}

EXPORTED char *jmap_state_string_compact(bool compact_ids, modseq_t modseq,
                                         int mbtype)
{
    int prefixed_state = 0;

    if (compact_ids) {
        switch (mbtype) {
        case MBTYPE_EMAIL:
        case MBTYPE_CALENDAR:
            prefixed_state = 1;
            break;

        default:
            break;
        }
    }

    return jmap_state_string_prefixed(prefixed_state, modseq);
}

EXPORTED char *jmap_state_string_cstate(struct conversations_state *cstate,
                                        modseq_t modseq, int mbtype)
{
    return jmap_state_string_compact(USER_COMPACT_EMAILIDS(cstate), modseq,
                                     mbtype);
}

static int _get_sharedaddressbooks_cb(struct findall_data *data, void *rock)
{
    ptrarray_t *abook_sets = rock;

    if (!data || !data->mbentry) return 0;

    char *userid = mboxname_to_userid(data->mbentry->name);
    struct abook_set *set = ptrarray_tail(abook_sets);

    if (strcmp(userid, set->userid)) {
        set = xzmalloc(sizeof(struct abook_set));
        set->userid = userid;
        /* the sharee set isn't known until the sweep is done, so this
           reads without their lock and the files may go away under it */
        set->carddavdb = carddav_open_userid(userid);
        ptrarray_append(abook_sets, set);
    }
    else {
        free(userid);
    }
    ptrarray_append(&set->mbentrys, mboxlist_entry_copy(data->mbentry));

    return 0;
}

static void _get_sharedaddressbooks(const char *accountid,
                                    const struct auth_state *authstate,
                                    const struct namespace *namespace,
                                    ptrarray_t *abook_sets)
{
    strarray_t patterns = STRARRAY_INITIALIZER;
    struct buf pattern = BUF_INITIALIZER;

    assert(namespace->hier_sep && namespace->prefix[NAMESPACE_USER][0]);

    buf_setcstr(&pattern, namespace->prefix[NAMESPACE_USER]);
    buf_putc(&pattern, '*');
    buf_putc(&pattern, namespace->hier_sep);
    buf_appendcstr(&pattern, config_getstring(IMAPOPT_ADDRESSBOOKPREFIX));
    buf_putc(&pattern, namespace->hier_sep);
    buf_appendcstr(&pattern, "*");
    buf_cstring(&pattern);
    strarray_appendm(&patterns, buf_release(&pattern));
    mboxlist_findallmulti((struct namespace*)namespace, &patterns, 0,
                          accountid, authstate,
                          _get_sharedaddressbooks_cb, abook_sets);
    strarray_fini(&patterns);
}

EXPORTED ptrarray_t *jmap_get_accessible_addressbooks(const char *accountid,
                                                      const struct auth_state *authstate,
                                                      const struct namespace *namespace,
                                                      struct carddav_db *carddavdb)
{
    ptrarray_t *abook_sets = ptrarray_new();
    struct abook_set *set = xzmalloc(sizeof(struct abook_set));

    /* Add accountid as the first abook set */
    set->userid = xstrdup(accountid);
    set->carddavdb = carddavdb;
    ptrarray_append(&set->mbentrys, NULL); // ALL accountid addressbooks
    ptrarray_append(abook_sets, set);

    /* Fetch any shared addressbook sets */
    _get_sharedaddressbooks(accountid, authstate, namespace, abook_sets);

    return abook_sets;
}

EXPORTED void jmap_free_abook_sets(ptrarray_t *abook_sets)
{
    struct abook_set *set;

    while ((set = ptrarray_pop(abook_sets))) {
        mbentry_t *mbentry;

        while ((mbentry = ptrarray_pop(&set->mbentrys)))
            mboxlist_entry_free(&mbentry);
        ptrarray_fini(&set->mbentrys);

        carddav_close(set->carddavdb);
        free(set->userid);
        free(set);
    }
    ptrarray_free(abook_sets);
}
