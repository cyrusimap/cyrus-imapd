/* mboxname.c - Mailbox list manipulation routines */
/* SPDX-License-Identifier: BSD-3-Clause-CMU */
/* See COPYING file at the root of the distribution for more details. */

#include <config.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sysexits.h>
#include <syslog.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#include "assert.h"
#include "byteorder.h"
#include "crc32.h"
#include "glob.h"
#include "global.h"
#include "mailbox.h"
#include "map.h"
#include "retry.h"
#include "signals.h"
#include "user.h"
#include "util.h"
#include "xmalloc.h"

/* generated headers are not necessarily in current directory */
#include "imap/imap_err.h"

#include "mboxname.h"
#include "mboxlist.h"
#include "cyr_lock.h"

struct mboxlocklist {
    struct mboxlocklist *next;
    struct mboxlock l;
    int nopen;
};

static struct mboxlocklist *open_mboxlocks = NULL;

static struct namespace *admin_namespace;

struct mbname_parts {
    /* master data */
    strarray_t *boxes;
    time_t is_deleted;
    char *localpart;
    char *domain;

    /* actual namespace */
    const struct namespace *extns;
    char *extuserid;

    /* cache data */
    char *userid;
    char *intname;
    char *extname;
    char *recipient;
    char *jmapid_scope;

    /* a box differs from the extname it was parsed from */
    bool normalized;
};

#define XX 127
/*
 * Table for decoding modified base64 for IMAP UTF-7 mailbox names
 */
static const char index_mod64[256] = {
    XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX,
    XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX,
    XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,62, 63,XX,XX,XX,
    52,53,54,55, 56,57,58,59, 60,61,XX,XX, XX,XX,XX,XX,
    XX, 0, 1, 2,  3, 4, 5, 6,  7, 8, 9,10, 11,12,13,14,
    15,16,17,18, 19,20,21,22, 23,24,25,XX, XX,XX,XX,XX,
    XX,26,27,28, 29,30,31,32, 33,34,35,36, 37,38,39,40,
    41,42,43,44, 45,46,47,48, 49,50,51,XX, XX,XX,XX,XX,
    XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX,
    XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX,
    XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX,
    XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX,
    XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX,
    XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX,
    XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX,
    XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX, XX,XX,XX,XX,
};
#define CHARMOD64(c)  (index_mod64[(unsigned char)(c)])

#define FNAME_SHAREDPREFIX "shared"

#define GLOBAL_LOCKNAME "$GLOBAL"

EXPORTED int open_mboxlocks_exist(void)
{
    return open_mboxlocks ? 1 : 0;
}

static struct mboxlocklist *create_lockitem(const char *name)
{
#if 0
    // disable this log tracking!
    if (!strncmp(name, "*U*", 3)) {
        // LOCK ORDERING!
        struct mboxlocklist *item;
        for (item = open_mboxlocks; item; item = item->next) {
             if (strncmp(item->l.name, "*U*", 3)) continue;
             if (strcmp(name, item->l.name) < 0) {
                syslog(LOG_ERR, "IOERROR: namelock ordering wrong %s < %s", name, item->l.name);
             }
        }
    }
#endif
    struct mboxlocklist *item = xmalloc(sizeof(struct mboxlocklist));
    item->next = open_mboxlocks;
    open_mboxlocks = item;

    item->nopen = 1;
    item->l.name = xstrdup(name);
    item->l.lock_fd = -1;
    item->l.locktype = 0;

    /* Every write takes the global lock for the duration of the transaction
     * (see mboxname_lock() below), so this is exactly "a write starts here".
     * Hold off any graceful shutdown until it is released, or we risk exiting
     * with a mailbox committed but its conversations DB not, or an LMTP message
     * delivered but never acknowledged.
     *
     * The deferral is unbounded, which is fine while a transaction is only
     * waiting on local work.  It is not always: in a murder, mboxlist_setacl()
     * and friends hold a namespacelock across a mupdate round trip, and
     * cyr_withlock_run() holds the global lock across an arbitrary command.  A
     * process wedged on one of those now ignores SIGTERM until the peer
     * answers or the prot layer times out.  The escape hatch is SA_RESETHAND:
     * a second signal kills us outright, mid-transaction, which is what we
     * were trying to avoid - so that is a last resort, not a plan. */
    if (!strcmp(name, GLOBAL_LOCKNAME))
        signals_defer_shutdown();

    return item;
}

static struct mboxlocklist *find_lockitem(const char *name)
{
    struct mboxlocklist *item;

    for (item = open_mboxlocks; item; item = item->next) {
        if (!strcmp(name, item->l.name))
            return item;
    }

    return NULL;
}

static void remove_lockitem(struct mboxlocklist *remitem)
{
    struct mboxlocklist *item;
    struct mboxlocklist *previtem = NULL;

    for (item = open_mboxlocks; item; item = item->next) {
        if (item == remitem) {
            if (previtem)
                previtem->next = item->next;
            else
                open_mboxlocks = item->next;
            int wasglobal = !strcmp(item->l.name, GLOBAL_LOCKNAME);

            if (item->l.lock_fd != -1) {
                if (item->l.locktype)
                    lock_unlock(item->l.lock_fd, item->l.name);
                close(item->l.lock_fd);
            }
            free(item->l.name);
            free(item);

            /* The write transaction is over and everything it touched is
             * committed and unlocked, so this is the moment a shutdown we held
             * off can safely happen - and it does, inside here, without
             * returning. */
            if (wasglobal) signals_resume_shutdown();

            return;
        }
        previtem = item;
    }

    fatal("didn't find item in list", EX_SOFTWARE);
}

/* name locking support */

static int mboxname_lock_item(const char *mboxname, struct mboxlock **mboxlockptr,
                              int locktype_and_flags)
{
    const char *fname;
    int r = 0;
    struct mboxlocklist *lockitem;
    int nonblock;
    int locktype;

    nonblock = !!(locktype_and_flags & LOCK_NONBLOCK);
    locktype = (locktype_and_flags & ~LOCK_NONBLOCK);

    fname = mboxname_lockpath(mboxname);
    if (!fname)
        return IMAP_MAILBOX_BADNAME;

    lockitem = find_lockitem(mboxname);

    /* already open?  just use this one */
    if (lockitem) {
        /* can't change locktype! */
        if (lockitem->l.locktype != locktype)
            return IMAP_MAILBOX_LOCKED;

        lockitem->nopen++;
        goto done;
    }

    lockitem = create_lockitem(mboxname);

    /* assume success, and only create directory on failure.
     * More efficient on a common codepath */
    lockitem->l.lock_fd = open(fname, O_CREAT | O_TRUNC | O_RDWR, 0666);
    if (lockitem->l.lock_fd == -1) {
        if (cyrus_mkdir(fname, 0755) == -1) {
            r = IMAP_IOERROR;
            goto done;
        }
        lockitem->l.lock_fd = open(fname, O_CREAT | O_TRUNC | O_RDWR, 0666);
    }
    /* but if it still didn't succeed, we have problems */
    if (lockitem->l.lock_fd == -1) {
        r = IMAP_IOERROR;
        goto done;
    }

    r = lock_setlock(lockitem->l.lock_fd,
                     locktype == LOCK_EXCLUSIVE,
                     nonblock, fname);
    if (!r) lockitem->l.locktype = locktype;
    else if (errno == EWOULDBLOCK) r = IMAP_MAILBOX_LOCKED;
    else r = IMAP_IOERROR;

done:
    if (r) {
        if (!(nonblock && r == IMAP_MAILBOX_LOCKED))
            xsyslog_ev(LOG_ERR, "mboxname.lock.failed",
                       lf_intname("mbox.name", mboxname),
                       lf_err("error", r));
        remove_lockitem(lockitem);
    }
    else if (mboxlockptr) {
        *mboxlockptr = &lockitem->l;
    }

    return r;
}

static int lock_needs_globallock(const char *mboxname)
{
    /* locks in the noglobal namespace don't protect user data, so they
     * don't need to hold the global lock off for the duration */
    if (!strncmp(mboxname, NOGLOBAL_LOCK_PREFIX, strlen(NOGLOBAL_LOCK_PREFIX)))
        return 0;

    return 1;
}

EXPORTED int mboxname_lock(const char *mboxname, struct mboxlock **mboxlockptr,
                           int locktype_and_flags)
{
    if (config_take_globallock && locktype_and_flags & LOCK_EXCLUSIVE
                               && lock_needs_globallock(mboxname)) {
        // if we have an exclusive lock, we MUST already be holding
        // the shared global lock, or we have to open it.
        if (!mboxname_islocked(GLOBAL_LOCKNAME)) {
            int r = mboxname_lock_item(GLOBAL_LOCKNAME, NULL, LOCK_SHARED);
            if (r) return r;
        }
    }
    return mboxname_lock_item(mboxname, mboxlockptr, locktype_and_flags);
}

EXPORTED int mboxname_run_with_lock(int (*cb)(void *), void *rock)
{
    if (!config_take_globallock) return IMAP_MAILBOX_BADNAME;
    if (open_mboxlocks) return IMAP_MAILBOX_LOCKED;
    struct mboxlock *global_lock = NULL;
    int r = mboxname_lock_item(GLOBAL_LOCKNAME, &global_lock, LOCK_EXCLUSIVE);
    if (r) return r;
    r = cb(rock);
    mboxname_release(&global_lock);
    return r;
}

EXPORTED void mboxname_release(struct mboxlock **mboxlockptr)
{
    if (!*mboxlockptr) return;

    struct mboxlocklist *lockitem;
    struct mboxlock *lock = *mboxlockptr;

    lockitem = find_lockitem(lock->name);
    assert(lockitem && &lockitem->l == lock);

    *mboxlockptr = NULL;

    if (lockitem->nopen > 1) {
        lockitem->nopen--;
        return;
    }

    remove_lockitem(lockitem);

    // if the top item is the global lock, remove that now - since
    // everything it was protecting has already closed
    if (!config_take_globallock) return;
    if (!open_mboxlocks) return;
    if (strcmpsafe(open_mboxlocks->l.name, GLOBAL_LOCKNAME)) return;
    remove_lockitem(open_mboxlocks);
}

EXPORTED int mboxname_islocked(const char *mboxname)
{
    struct mboxlocklist *lockitem = find_lockitem(mboxname);
    if (!lockitem) return 0;
    return lockitem->l.locktype;
}

/******************** mbname stuff **********************/

static void _mbdirty(mbname_t *mbname)
{
    free(mbname->userid);
    free(mbname->intname);
    free(mbname->extname);
    free(mbname->recipient);
    free(mbname->jmapid_scope);

    mbname->userid = NULL;
    mbname->intname = NULL;
    mbname->extname = NULL;
    mbname->recipient = NULL;
    mbname->jmapid_scope = NULL;
}

EXPORTED void mbname_downcaseuser(mbname_t *mbname)
{
    _mbdirty(mbname);
    if (mbname->localpart) lcase(mbname->localpart);
    if (mbname->domain) lcase(mbname->domain);
}

EXPORTED void mbname_set_localpart(mbname_t *mbname, const char *localpart)
{
    _mbdirty(mbname);
    free(mbname->localpart);
    mbname->localpart = xstrdupnull(localpart);
}

EXPORTED void mbname_set_domain(mbname_t *mbname, const char *domain)
{
    _mbdirty(mbname);
    free(mbname->domain);
    mbname->domain = strcmpsafe(domain, config_defdomain) ? xstrdupnull(domain) : NULL;
}

EXPORTED void mbname_set_boxes(mbname_t *mbname, const strarray_t *boxes)
{
    _mbdirty(mbname);
    strarray_free(mbname->boxes);
    if (boxes)
        mbname->boxes = strarray_dup(boxes);
    else
        mbname->boxes = NULL;
}

EXPORTED void mbname_push_boxes(mbname_t *mbname, const char *item)
{
    _mbdirty(mbname);
    if (!mbname->boxes) mbname->boxes = strarray_new();
    strarray_push(mbname->boxes, item);
}

EXPORTED char *mbname_pop_boxes(mbname_t *mbname)
{
    _mbdirty(mbname);
    if (!mbname->boxes) mbname->boxes = strarray_new();
    return strarray_pop(mbname->boxes);
}

EXPORTED void mbname_truncate_boxes(mbname_t *mbname, size_t len)
{
    _mbdirty(mbname);
    if (!mbname->boxes) mbname->boxes = strarray_new();
    strarray_truncate(mbname->boxes, len);
}

EXPORTED void mbname_set_isdeleted(mbname_t *mbname, time_t isdel)
{
    _mbdirty(mbname);
    mbname->is_deleted = isdel;
}

EXPORTED mbname_t *mbname_from_userid(const char *userid)
{
    mbname_t *mbname = xzmalloc(sizeof(mbname_t));
    const char *p;

    if (!userid)
        return mbname;

    if (!*userid)
        return mbname; // empty string, *sigh*

    mbname->userid = xstrdup(userid); // may as well cache it

    p = strrchr(userid, '@');
    if (p) {
        mbname->localpart = xstrndup(userid, p - userid);
        const char *domain = p+1;
        mbname->domain = strcmpsafe(domain, config_defdomain) ? xstrdupnull(domain) : NULL;
    }
    else {
        mbname->localpart = xstrdup(userid);
    }

    return mbname;
}

static const char b64mbox[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

EXPORTED mbname_t *mbname_from_recipient(const char *recipient, const struct namespace *ns)
{
    mbname_t *mbname = xzmalloc(sizeof(mbname_t));

    if (!recipient)
        return mbname;

    mbname->recipient = xstrdup(recipient); // may as well cache it
    mbname->extns = ns;

    const char *at = strrchr(recipient, '@');
    if (at) {
        mbname->localpart = xstrndup(recipient, at - recipient);
        const char *domain = at+1;
        if (config_virtdomains && strcmpsafe(domain, config_defdomain))
            mbname->domain = xstrdupnull(domain);
        /* otherwise we ignore domain entirely */
    }
    else {
        mbname->localpart = xstrdup(recipient);
    }

    char *plus = strchr(mbname->localpart, '+');
    if (plus) {
        bool is_mutf7 = false;
        char *encoded = NULL;
        char sep[2];
        sep[0] = ns->hier_sep;
        sep[1] = '\0';
        *plus++ = '\0';

        /* Is 'detail' already IMAP UTF-7 encoded? */
        const char *shift = strchr(plus, '&');
        if (shift) {
            /* Is this followed by only modified Base64 and unshift? */
            size_t len = strspn(++shift, b64mbox);
            if (*(shift+len) == '-') {
                is_mutf7 = true;
            }
        }

        if (!is_mutf7) {
            /* Encode mailbox name in IMAP UTF-7 */
            charset_t cs = charset_lookupname("utf-8");
            plus = encoded =
                charset_to_imaputf7(plus, strlen(plus), cs, ENCODING_NONE);

            charset_free(&cs);
        }

        mbname->boxes = strarray_split(plus, sep, /*flags*/0);
        free(encoded);
    }
    else
        mbname->boxes = strarray_new();

    return mbname;
}

EXPORTED mbname_t *mbname_from_extsub(const char *subfolder, const struct namespace *ns, const char *userid)
{
    mbname_t *mbname = mbname_from_userid(userid);

    if (!subfolder)
        return mbname;

    /* we know boxes isn't set already */
    assert(!mbname->boxes);
    char sep[2];
    sep[0] = ns->hier_sep;
    sep[1] = '\0';
    mbname->boxes = strarray_split(subfolder, sep, /*flags*/0);

    return mbname;
}

EXPORTED mbname_t *mbname_dup(const mbname_t *orig)
{
    mbname_t *mbname = xzmalloc(sizeof(mbname_t));

    mbname->localpart = xstrdupnull(orig->localpart);
    mbname->domain = xstrdupnull(orig->domain);
    mbname->is_deleted = orig->is_deleted;
    if (orig->boxes) mbname->boxes = strarray_dup(orig->boxes);

    return mbname;
}

static void _append_intbuf(struct buf *buf, const char *val)
{
    const char *p;
    for (p = val; *p; p++) {
        switch (*p) {
        case '.':
            buf_putc(buf, '^');
            break;
        default:
            buf_putc(buf, *p);
            break;
        }
    }
}

static strarray_t *_array_from_intname(strarray_t *a)
{
    int i;
    for (i = 0; i < strarray_size(a); i++) {
        char *p;
        for (p = a->data[i]; *p; p++) {
            switch (*p) {
            case '^':
                *p = '.';
                break;
            default:
                break;
            }
        }
    }
    return a;
}

static void _append_extbuf(const struct namespace *ns, struct buf *buf, const char *val)
{
    const char *p;
    int isuhs = (ns->hier_sep == '/');
    for (p = val; *p; p++) {
        switch (*p) {
        case '.':
            if (isuhs) buf_putc(buf, '.');
            else buf_putc(buf, '^');
            break;
        default:
            buf_putc(buf, *p);
            break;
        }
    }
}

static strarray_t *_array_from_extname(const struct namespace *ns, strarray_t *a)
{
    int i;
    int isuhs = (ns->hier_sep == '/');
    for (i = 0; i < strarray_size(a); i++) {
        char *p;
        for (p = a->data[i]; *p; p++) {
            switch (*p) {
            case '^':
                if (isuhs) goto err;
                else *p = '.';
                break;
            case '/':
                goto err;
            default:
                break;
            }
        }
    }
    return a;

err:
    strarray_free(a);
    return NULL;
}


EXPORTED mbname_t *mbname_from_intname(const char *intname)
{
    mbname_t *mbname = xzmalloc(sizeof(mbname_t));
    const char *p;

    if (!intname)
        return mbname;

    if (!*intname)
        return mbname; // empty string, *sigh*

    const char *dp = config_getstring(IMAPOPT_DELETEDPREFIX);

    mbname->intname = xstrdup(intname); // may as well cache it

    p = strchr(intname, '!');
    if (p) {
        mbname->domain = xstrndup(intname, p - intname);
        if (!strcmpsafe(mbname->domain, config_defdomain)) {
            free(mbname->domain);
            mbname->domain = NULL;
        }
        intname = p+1;
    }

    mbname->boxes = _array_from_intname(strarray_split(intname, ".", 0));

    if (!strarray_size(mbname->boxes))
        return mbname;

    if (strarray_size(mbname->boxes) > 2 && !strcmpsafe(strarray_nth(mbname->boxes, 0), dp)) {
        free(strarray_shift(mbname->boxes));
        char *delval = strarray_pop(mbname->boxes);
        mbname->is_deleted = strtoul(delval, NULL, 16);
        free(delval);
    }

    if (strarray_size(mbname->boxes) > 1 && !strcmpsafe(strarray_nth(mbname->boxes, 0), "user")) {
        free(strarray_shift(mbname->boxes));
        mbname->localpart = strarray_shift(mbname->boxes);
    }

    return mbname;
}

static bool utf8_is_valid(const char *s)
{
    struct char_counts counts = charset_count_validutf8(s, strlen(s));
    return !counts.invalid && !counts.bytelen[0];
}

/* Whether a mailbox or an intermediate has the name of mbname */
static bool mbname_exists(const mbname_t *mbname)
{
    mbentry_t *mbentry = NULL;
    int r = mboxlist_lookup_allow_all(mbname_intname(mbname), &mbentry, NULL);
    bool exists = !r && !(mbentry->mbtype & MBTYPE_DELETED);
    mboxlist_entry_free(&mbentry);
    return exists;
}

/* Append the IMAP UTF-7 encoding of utf8 to forms, unless already there */
static void add_box_form(strarray_t *forms, const char *utf8, charset_t cs)
{
    if (!utf8) {
        return;
    }

    char *box = charset_to_imaputf7(utf8, strlen(utf8), cs, ENCODING_NONE);
    if (box) {
        strarray_add(forms, box);
    }
    free(box);
}

/* RFC 9755, Section 3: the same name in another normalization form must
 * find the same mailbox.  Each box keeps the form, as sent, NFC or NFD
 * in that order, under which a mailbox or intermediate already exists,
 * and is otherwise NFC.  A mailbox created by an older client can have
 * a name that isn't NFC, and a new one always gets an NFC name. */
static void mbname_normalize_boxes(mbname_t *mbname)
{
    if (!mbname->boxes || mbname->is_deleted) {
        return;
    }

    charset_t utf7 = CHARSET_UNKNOWN_CHARSET;
    charset_t utf8 = CHARSET_UNKNOWN_CHARSET;
    strarray_t forms = STRARRAY_INITIALIZER;

    for (int i = 0; i < strarray_size(mbname->boxes); i++) {
        const char *box = strarray_nth(mbname->boxes, i);

        /* an ASCII box has only the one form */
        if (!strchr(box, '&')) {
            continue;
        }

        if (utf7 == CHARSET_UNKNOWN_CHARSET) {
            utf7 = charset_lookupname("imap-utf-7");
            utf8 = charset_lookupname("utf-8");
        }

        char *sent = charset_to_utf8cstr(box, strlen(box), utf7, ENCODING_NONE);
        char *nfc = sent ? charset_utf8_normalize(sent) : NULL;
        char *nfd = sent ? charset_utf8_normalize_nfd(sent) : NULL;
        char *nfc_box =
            nfc ? charset_to_imaputf7(nfc, strlen(nfc), utf8, ENCODING_NONE)
                : NULL;

        /* a box that isn't valid modified UTF-7 stays as sent */
        add_box_form(&forms, sent, utf8);
        if (nfc_box && strarray_size(&forms)
            && !strcmp(box, strarray_nth(&forms, 0)))
        {
            strarray_add(&forms, nfc_box);
            add_box_form(&forms, nfd, utf8);
        }

        if (strarray_size(&forms) > 1) {
            mbname_t *parent = mbname_dup(mbname);
            const char *form = nfc_box; /* for a name nothing has yet */

            mbname_truncate_boxes(parent, i);
            for (int j = 0; j < strarray_size(&forms); j++) {
                mbname_push_boxes(parent, strarray_nth(&forms, j));
                if (mbname_exists(parent)) {
                    form = strarray_nth(&forms, j);
                    break;
                }
                free(mbname_pop_boxes(parent));
            }
            mbname_free(&parent);

            if (strcmp(form, box)) {
                _mbdirty(mbname);
                strarray_set(mbname->boxes, i, form);
                mbname->normalized = true;
            }
        }

        strarray_truncate(&forms, 0);
        free(sent);
        free(nfc);
        free(nfd);
        free(nfc_box);
    }

    strarray_fini(&forms);
    charset_free(&utf7);
    charset_free(&utf8);
}

EXPORTED char *mboxname_normalize_external(const char *extname,
                                           const struct namespace *ns,
                                           const char *userid)
{
    mbname_t *mbname = mbname_from_extname(extname, ns, userid);
    char *normalized = NULL;

    if (mbname) {
        char *nfc = charset_utf8_normalize(extname);
        bool sent_nfc = !nfc || !strcmp(nfc, extname);
        const char *reported = mbname_extname(mbname, ns, userid);

        if ((mbname->normalized || !sent_nfc) && reported
            && strcmp(reported, extname))
        {
            normalized = xstrdup(reported);
        }
        free(nfc);
    }
    mbname_free(&mbname);

    return normalized;
}

static mbname_t *mbname_from_extname_full(const char *extname,
                                          const struct namespace *ns,
                                          const char *userid,
                                          bool normalize)
{
    mbname_t *mbname = NULL, *userparts = NULL;
    char *freeme = NULL;

    /* An extname that isn't UTF-8 keeps its 8-bit octets,
     * which no mailbox name has, so it can't name or create one. */
    if (extname && ns->isutf8 && utf8_is_valid(extname)) {
        /* Encode extname from UTF-8 to IMAP UTF-7. */
        charset_t cs = charset_lookupname("utf-8");
        if (cs == CHARSET_UNKNOWN_CHARSET) {
            /* huh? */
            xsyslog_ev(LOG_INFO, "mboxname.utf7.failed",
                       lf_s("mboxname.step", "charset"));
            return NULL;
        }

        /* Encode mailbox name in IMAP UTF-7 */
        freeme =
            charset_to_imaputf7(extname, strlen(extname), cs, ENCODING_NONE);
        charset_free(&cs);

        if (!freeme) {
            xsyslog_ev(LOG_WARNING, "mboxname.utf7.failed",
                       lf_s("mboxname.step", "convert"));
            return NULL;
        }

        extname = freeme;
    }

    int crossdomains = config_getswitch(IMAPOPT_CROSSDOMAINS) && !ns->isadmin;
    int cdother = config_getswitch(IMAPOPT_CROSSDOMAINS_ONLYOTHER);
    /* old-school virtdomains requires admin to be a different domain than the userid */
    int admindomains = config_virtdomains && ns->isadmin;

    /* specialuse magic */
    if (extname && extname[0] == '\\') {
        char *intname = mboxlist_find_specialuse(extname, userid);
        mbname = mbname_from_intname(intname);
        free(intname);
        goto done;
    }

    mbname = xzmalloc(sizeof(mbname_t));
    char sepstr[2];
    char *p = NULL;

    if (!extname)
        goto done;

    if (!*extname)
        goto done; // empty string, *sigh*

    sepstr[0] = ns->hier_sep;
    sepstr[1] = '\0';

    mbname->extname = xstrdup(extname); // may as well cache it

    userparts = mbname_from_userid(userid);

    if (admindomains) {
        p = strrchr(mbname->extname, '@');
        if (p) {
            *p = '\0';
            if (strcmpsafe(p+1, config_defdomain))
                mbname->domain = xstrdup(p+1);
        }
        else {
            // domain admin?
            mbname->domain = xstrdupnull(mbname_domain(userparts));
        }
    }
    else if (!crossdomains) {
        // non-crossdomains, we're always in the user's domain
        mbname->domain = xstrdupnull(mbname_domain(userparts));
    }

    mbname->boxes = _array_from_extname(ns, strarray_split(mbname->extname, sepstr, 0));

    if (p) *p = '@'; // rebuild extname for later use

    if (!mbname->boxes)
        goto done;

    if (!strarray_size(mbname->boxes))
        goto done;

    if (ns->isalt) {
        /* admin can't be in here, so we can ignore that :) - and hence also
         * the DELETED namespace */
        assert(!ns->isadmin);

        const char *toplevel = strarray_nth(mbname->boxes, 0);

        const char *up = config_getstring(IMAPOPT_USERPREFIX);
        const char *sp = config_getstring(IMAPOPT_SHAREDPREFIX);
        const char *ap = config_getstring(IMAPOPT_ALTPREFIX);

        if (!strcmpsafe(toplevel, ap)) {
            free(strarray_shift(mbname->boxes));

            /* everything belongs to the userid */
            mbname->localpart = xstrdupnull(mbname_localpart(userparts));
            /* otherwise it was done above */
            if (crossdomains) mbname->domain = xstrdupnull(mbname_domain(userparts));

            goto done;
        }

        else if (!strcmpsafe(toplevel, up)) {
            /* other user namespace */
            free(strarray_shift(mbname->boxes));
            mbname->localpart = strarray_shift(mbname->boxes);
            if (crossdomains && mbname->localpart) {
                char *p = strrchr(mbname->localpart, '@');
                if (p) {
                    *p = '\0';
                    if (strcmpsafe(p+1, config_defdomain))
                        mbname->domain = xstrdup(p+1);
                }
                else if (cdother) {
                    mbname->domain = xstrdupnull(mbname_domain(userparts));
                }
                /* otherwise it must be in defdomain.  Domains are
                 * always specified in crossdomains */
            }
            goto done;
        }

        else if (!strcmpsafe(toplevel, sp)) {
            /* shared namespace, no user */
            free(strarray_shift(mbname->boxes));
            if (crossdomains) {
                const char *toplevel = strarray_nth(mbname->boxes, 0);
                if (toplevel && strrchr(toplevel, '@')) {
                    char *p = (char *)strrchr(toplevel, '@');
                    *p = '\0';
                    if (strcmpsafe(p+1, config_defdomain))
                        mbname->domain = xstrdup(p+1);
                }
                else if (cdother) {
                    mbname->domain = xstrdupnull(mbname_domain(userparts));
                }
            }
            goto done;
        }

        /* everything else belongs to the userid */
        mbname->localpart = xstrdupnull(mbname_localpart(userparts));
        /* otherwise it was done above */
        if (crossdomains) mbname->domain = xstrdupnull(mbname_domain(userparts));
        /* special case INBOX case, because horrible */
        if (!strcasecmpsafe(toplevel, "INBOX")) {
            if (strarray_size(mbname->boxes) == 1) {
                free(strarray_shift(mbname->boxes));
            }
            else {
                /* force to upper case */
                char *p = (char *)toplevel;
                for (; *p; ++p)
                    *p = toupper(*p);
            }
        }

        goto done;
    }

    const char *dp = config_getstring(IMAPOPT_DELETEDPREFIX);

    /* special inbox with insensitivity still, because horrible */
    if (!strcasecmpsafe(strarray_nth(mbname->boxes, 0), "INBOX")) {
        free(strarray_shift(mbname->boxes));
        mbname->localpart = xstrdupnull(mbname_localpart(userparts));
        /* otherwise it was done above */
        if (crossdomains) mbname->domain = xstrdupnull(mbname_domain(userparts));
        goto done;
    }

    /* deleted prefix first */
    if (ns->isadmin && !strcmpsafe(strarray_nth(mbname->boxes, 0), dp)) {
        free(strarray_shift(mbname->boxes));
        char *delval = strarray_pop(mbname->boxes);
        if (!delval)
            goto done;
        mbname->is_deleted = strtoul(delval, NULL, 16);
        free(delval);
    }

    if (!strarray_size(mbname->boxes))
        goto done;

    /* now look for user */
    if (!strcmpsafe(strarray_nth(mbname->boxes, 0), "user")) {
        free(strarray_shift(mbname->boxes));
        mbname->localpart = strarray_shift(mbname->boxes);
        if (crossdomains && mbname->localpart) {
            char *p = strrchr(mbname->localpart, '@');
            if (p) {
                *p = '\0';
                if (strcmpsafe(p+1, config_defdomain))
                    mbname->domain = xstrdup(p+1);
            }
            else if (cdother) {
                mbname->domain = xstrdupnull(mbname_domain(userparts));
            }
        }
        goto done;
    }

    /* shared folders: are in user's domain unless admin */
    if ((config_virtdomains && !ns->isadmin) || crossdomains) {
        free(mbname->domain);
        mbname->domain = xstrdupnull(mbname_domain(userparts));
    }

 done:
    /* not for a specialuse name, which comes from an existing mailbox */
    if (normalize && mbname && mbname->extname) {
        mbname_normalize_boxes(mbname);
    }

    mbname_free(&userparts);
    free(freeme);

    return mbname;
}

EXPORTED mbname_t *mbname_from_path(const char *path)
{
    int absolute = 0;
    mbname_t *mbname = NULL;
    mbentry_t *mbentry = NULL;
    char cwd[MAX_MAILBOX_PATH+1];
    const char *uid;

    /* Is the mailbox argument absolute or relative to cwd? */
    if (path[0] == '/') {
        absolute = 1;
        uid = strrchr(path, '/');
    }
    else {
        /* Construct a mailbox relative to cwd */
        if (!getcwd(cwd, MAX_MAILBOX_PATH)) {
            xsyslog_ev(LOG_ERR, "mboxname.getcwd.failed",
                       lf_s("sys.path", path));
        }
        uid = strrchr(cwd, '/');
    }

    if (uid) {
        /* Lookup current mailbox by uniqueid */
        int r = mboxlist_lookup_by_uniqueid(uid+1, &mbentry, NULL);

        if (!r) {
            /* Build current mailbox name */
            mbname = mbname_from_intname(mbentry->name);

            if (!absolute) {
                /* Add submailbox(es) */
                strarray_t *subs = strarray_split(path, "/", 0);
                int i;

                for (i = 0; i < strarray_size(subs); i++) {
                    const char *sub = strarray_nth(subs, i);

                    if (!strcmp(sub, ".")) continue;
                    else if (!strcmp(sub, "..")) {
                        char *s = mbname_pop_boxes(mbname);

                        if (s) free(s);
                        else {
                            /* At top of hierarchy */
                            mbname_free(&mbname);
                            break;
                        }
                    }
                    else {
                        mbname_push_boxes(mbname, strarray_nth(subs, i));
                    }
                }
                strarray_free(subs);

                /* If we end up at a magic user.foo.INBOX, revert to user.foo */
                if (mbname && mbname_userid(mbname) != NULL &&
                    strarray_size(mbname_boxes(mbname)) == 1 &&
                    !strcmp(strarray_nth(mbname_boxes(mbname), 0), "INBOX")) {
                    free(mbname_pop_boxes(mbname));
                }
            }
        }
    }
    mboxlist_entry_free(&mbentry);

    return mbname ? mbname : xzmalloc(sizeof(mbname_t));
}

EXPORTED void mbname_free(mbname_t **mbnamep)
{
    mbname_t *mbname = *mbnamep;
    if (!mbname) return;

    *mbnamep = NULL;

    strarray_free(mbname->boxes);
    free(mbname->localpart);
    free(mbname->domain);

    /* cached values */
    free(mbname->userid);
    free(mbname->intname);
    free(mbname->extname);
    free(mbname->extuserid);
    free(mbname->recipient);
    free(mbname->jmapid_scope);

    /* thing itself */
    free(mbname);
}

EXPORTED char *mboxname_to_userid(const char *intname)
{
    mbname_t *mbname = mbname_from_intname(intname);
    char *res = xstrdupnull(mbname_userid(mbname));
    mbname_free(&mbname);
    return res;
}

EXPORTED mbname_t *mbname_from_extname(const char *extname,
                                       const struct namespace *ns,
                                       const char *userid)
{
    return mbname_from_extname_full(extname, ns, userid, true);
}

EXPORTED char *mboxname_from_external_exact(const char *extname,
                                            const struct namespace *ns,
                                            const char *userid)
{
    mbname_t *mbname = mbname_from_extname_full(extname, ns, userid, false);
    char *res = xstrdupnull(mbname_intname(mbname));
    mbname_free(&mbname);
    return res;
}

EXPORTED char *mboxname_from_external(const char *extname, const struct namespace *ns, const char *userid)
{
    mbname_t *mbname = mbname_from_extname(extname, ns, userid);
    char *res = xstrdupnull(mbname_intname(mbname));
    mbname_free(&mbname);
    return res;
}

EXPORTED char *mboxname_to_external(const char *intname, const struct namespace *ns, const char *userid)
{
    mbname_t *mbname = mbname_from_intname(intname);
    char *res = xstrdupnull(mbname_extname(mbname, ns, userid));
    mbname_free(&mbname);
    return res;
}

/* all mailboxes have an internal name representation, so this
 * function should never return a NULL.
 */
EXPORTED const char *mbname_intname(const mbname_t *mbname)
{
    if (mbname->intname)
        return mbname->intname;

    struct buf buf = BUF_INITIALIZER;
    const char *dp = config_getstring(IMAPOPT_DELETEDPREFIX);
    int sep = 0;
    int i;

    strarray_t *boxes = strarray_dup(mbname_boxes(mbname));

    if (mbname->domain) {
        buf_appendcstr(&buf, mbname->domain);
        buf_putc(&buf, '!');
    }

    if (mbname->is_deleted) {
        buf_appendcstr(&buf, dp);
        sep = 1;
    }

    if (mbname->localpart) {
        if (sep) buf_putc(&buf, '.');
        buf_appendcstr(&buf, "user.");
        _append_intbuf(&buf, mbname->localpart);
        sep = 1;
    }

    for (i = 0; i < strarray_size(boxes); i++) {
        if (sep) buf_putc(&buf, '.');
        _append_intbuf(&buf, strarray_nth(boxes, i));
        sep = 1;
    }

    if (mbname->is_deleted) {
        if (sep) buf_putc(&buf, '.');
        buf_printf(&buf, "%X", (unsigned)mbname->is_deleted);
        sep = 1;
    }

    mbname_t *backdoor = (mbname_t *)mbname;
    backdoor->intname = buf_release(&buf);

    strarray_free(boxes);

    return mbname->intname;
}

/* A userid may or may not have a domain - it's just localpart if the
 * domain is unspecified or config_defdomain.  It totally ignores any parts.
 * It's always NULL if there's no localpart
 */
EXPORTED const char *mbname_userid(const mbname_t *mbname)
{
    if (!mbname->localpart)
        return NULL;

    if (mbname->userid)
        return mbname->userid;

    struct buf buf = BUF_INITIALIZER;

    buf_appendcstr(&buf, mbname->localpart);

    if (mbname->domain) {
        buf_putc(&buf, '@');
        buf_appendcstr(&buf, mbname->domain);
    }

    mbname_t *backdoor = (mbname_t *)mbname;
    backdoor->userid = buf_release(&buf);

    return mbname->userid;
}

/* The scope of the modseq counters a mailbox's JMAP id was minted from, so
 * the space it's unique within: the userid, or for a shared mailbox its
 * domain as "@domain", or "" without one.  No userid ever starts with '@'. */
EXPORTED const char *mbname_jmapid_scope(const mbname_t *mbname)
{
    if (mbname->localpart)
        return mbname_userid(mbname);

    if (mbname->jmapid_scope)
        return mbname->jmapid_scope;

    mbname_t *backdoor = (mbname_t *)mbname;
    backdoor->jmapid_scope =
        mbname->domain ? strconcat("@", mbname->domain, (char *)NULL)
                       : xstrdup("");

    return mbname->jmapid_scope;
}

/* A "recipient" is a full username in external form (including domain) with an optional
 * +addressed mailbox in external form, no INBOX prefix (since they can only be mailboxes
 * owned by the user.
 *
 * shared folders (no user) are prefixed with a +, i.e. +shared@domain.com
 *
 * DELETED folders have no recipient, ever.
 */
EXPORTED const char *mbname_recipient(const mbname_t *mbname, const struct namespace *ns)
{
    if (mbname->is_deleted) return NULL;

    /* gotta match up! */
    if (mbname->recipient && ns == mbname->extns)
        return mbname->recipient;

    struct buf buf = BUF_INITIALIZER;

    if (mbname->localpart) {
        /* user mailbox */
        buf_appendcstr(&buf, mbname->localpart);
    }
    else {
        /* shared mailbox */
        buf_appendcstr(&buf, config_getstring(IMAPOPT_POSTUSER));
    }

    int i;
    for (i = 0; i < strarray_size(mbname->boxes); i++) {
        buf_putc(&buf, i ? ns->hier_sep : '+');
        buf_appendcstr(&buf, strarray_nth(mbname->boxes, i));
    }

    buf_putc(&buf, '@');
    buf_appendcstr(&buf, mbname->domain ? mbname->domain : config_defdomain);

    mbname_t *backdoor = (mbname_t *)mbname;
    free(backdoor->recipient);
    backdoor->recipient = buf_release(&buf);
    backdoor->extns = ns;

    return mbname->recipient;
}

/* This is one of the most complex parts of the code - generating an external
 * name based on the namespace, the 'isadmin' status, and of course the current
 * user.  There are some interesting things to look out for:
 *
 * Due to ambiguity, some names won't be representable in the external namespace,
 * so this function can return a NULL in those cases.
 */
EXPORTED int mbname_category(const mbname_t *mbname, const struct namespace *ns, const char *userid)
{
    if (!mbname_localpart(mbname)) return MBNAME_SHARED;
    if (mbname_isdeleted(mbname)) {
        if (strcmpsafe(mbname_userid(mbname), userid)) return MBNAME_OTHERDELETED;
        return MBNAME_OWNERDELETED;
    }

    if (strcmpsafe(mbname_userid(mbname), userid)) return MBNAME_OTHERUSER;

    const strarray_t *boxes = mbname_boxes(mbname);

    if (!strarray_size(boxes)) return MBNAME_INBOX;

    if (ns->isalt) {
        const char *toplevel = strarray_nth(boxes, 0);

        /* exact "INBOX" */
        if (!strcmpsafe(toplevel, "INBOX")) {
            if (strarray_size(boxes) == 1) return MBNAME_ALTINBOX;
            return MBNAME_INBOXSUB;
        }

        /* other "INBOX" spellings */
        if (!strcasecmpsafe(toplevel, "INBOX")) return MBNAME_ALTPREFIX;

        /* other prefixes that are special */
        if (!strcmpsafe(toplevel, config_getstring(IMAPOPT_USERPREFIX))) return MBNAME_ALTPREFIX;
        if (!strcmpsafe(toplevel, config_getstring(IMAPOPT_SHAREDPREFIX))) return MBNAME_ALTPREFIX;
        if (!strcmpsafe(toplevel, config_getstring(IMAPOPT_ALTPREFIX))) return MBNAME_ALTPREFIX;
    }

    /* everything else is owner */

    return MBNAME_OWNER;
}

EXPORTED const char *mbname_category_prefix(int category, const struct namespace *ns)
{
    if (ns->isalt) {
        switch (category) {
            case MBNAME_ALTINBOX:
                return config_getstring(IMAPOPT_ALTPREFIX);
            case MBNAME_OTHERUSER:
                return config_getstring(IMAPOPT_USERPREFIX);
            case MBNAME_SHARED:
                return config_getstring(IMAPOPT_SHAREDPREFIX);
            default:
                return NULL;
        }
    }
    else {
        if (category == MBNAME_OTHERUSER) return "user";
    }

    return NULL;
}

EXPORTED const char *mbname_extname(const mbname_t *mbname, const struct namespace *ns, const char *userid)
{
    int crossdomains = config_getswitch(IMAPOPT_CROSSDOMAINS) && !ns->isadmin;
    int cdother = config_getswitch(IMAPOPT_CROSSDOMAINS_ONLYOTHER);
    /* old-school virtdomains requires admin to be a different domain than the userid */
    int admindomains = config_virtdomains && ns->isadmin;

    /* gotta match up! */
    if (mbname->extname && ns == mbname->extns && !strcmpsafe(userid, mbname->extuserid))
        return mbname->extname;

    struct buf buf = BUF_INITIALIZER;

    /* have to zero out any existing value just in case we drop through */
    mbname_t *backdoor = (mbname_t *)mbname;
    if (backdoor->extname) {
        free(backdoor->extname);
        backdoor->extname = NULL;
        backdoor->extns = ns;
        free(backdoor->extuserid);
        backdoor->extuserid = xstrdupnull(userid);
    }

    mbname_t *userparts = mbname_from_userid(userid);
    strarray_t *boxes = strarray_dup(mbname_boxes(mbname));

    if (ns->isalt) {
        assert(!ns->isadmin);

        const char *up = config_getstring(IMAPOPT_USERPREFIX);
        const char *sp = config_getstring(IMAPOPT_SHAREDPREFIX);
        const char *ap = config_getstring(IMAPOPT_ALTPREFIX);

        /* DELETED mailboxes have no extname in alt namespace.
         * There's also no need to display domains unless in crossdomains,
         * because admins are never in altnamespace, and only admins can
         * see domains in the admindomains space */
        if (mbname->is_deleted)
            goto done;

        /* shared */
        if (!mbname_localpart(mbname)) {
            /* can't represent an empty mailbox */
            if (!strarray_size(boxes))
                goto done;

            const char *toplevel = strarray_nth(boxes, 0);

            if (strarray_size(boxes) == 1 && !strcmpsafe(toplevel, "user")) {
                /* special case user all by itself */
                buf_appendcstr(&buf, up);
                goto end;
            }
            buf_appendcstr(&buf, sp);
            buf_putc(&buf, ns->hier_sep);
            _append_extbuf(ns, &buf, toplevel);
            /* domains go on the top level folder */
            if (crossdomains) {
                const char *domain = mbname_domain(mbname);
                if (!cdother || strcmpsafe(domain, mbname_domain(userparts))) {
                    if (!domain) domain = config_defdomain;
                    buf_putc(&buf, '@');
                    _append_extbuf(ns, &buf, domain);
                }
            }
            int i;
            for (i = 1; i < strarray_size(boxes); i++) {
                buf_putc(&buf, ns->hier_sep);
                _append_extbuf(ns, &buf, strarray_nth(boxes, i));
            }
            goto end;
        }

        /* other users */
        if (strcmpsafe(mbname_userid(mbname), userid)) {
            buf_appendcstr(&buf, up);
            buf_putc(&buf, ns->hier_sep);
            _append_extbuf(ns, &buf, mbname_localpart(mbname));
            if (crossdomains) {
                const char *domain = mbname_domain(mbname);
                if (!cdother || strcmpsafe(domain, mbname_domain(userparts))) {
                    if (!domain) domain = config_defdomain;
                    buf_putc(&buf, '@');
                    _append_extbuf(ns, &buf, domain);
                }
            }
            int i;
            for (i = 0; i < strarray_size(boxes); i++) {
                buf_putc(&buf, ns->hier_sep);
                _append_extbuf(ns, &buf, strarray_nth(boxes, i));
            }
            goto end;
        }

        /* own user */
        if (!strarray_size(boxes)) {
            buf_appendcstr(&buf, "INBOX");
            goto end;
        }

        const char *toplevel = strarray_nth(boxes, 0);
        /* INBOX is very special, because it can only be represented with exact case,
         * and it skips a level. Everything else including allcaps INBOX goes into
         * the Alt Prefix */
        if (!strcasecmpsafe(toplevel, "INBOX")) {
            if (strarray_size(boxes) == 1 || strcmpsafe(toplevel, "INBOX")) {
                buf_appendcstr(&buf, ap);
                buf_putc(&buf, ns->hier_sep);
            }
        }
        /* likewise anything exactly matching the user, alt or shared prefixes, both top level
         * or with children goes into alt prefix */
        else if (!strcmpsafe(toplevel, up) || !strcmpsafe(toplevel, sp) || !strcmpsafe(toplevel, ap)) {
            buf_appendcstr(&buf, ap);
            buf_putc(&buf, ns->hier_sep);
        }

         _append_extbuf(ns, &buf, toplevel);

        int i;
        for (i = 1; i < strarray_size(boxes); i++) {
           buf_putc(&buf, ns->hier_sep);
            _append_extbuf(ns, &buf, strarray_nth(boxes, i));
        }

        goto end;
    }

    if (mbname->is_deleted) {
        buf_appendcstr(&buf, config_getstring(IMAPOPT_DELETEDPREFIX));
        buf_putc(&buf, ns->hier_sep);
    }

    /* shared */
    if (!mbname_localpart(mbname)) {
        /* invalid names - not sure it's even possible, but hey */
        if (!strarray_size(boxes))
            goto done;
        if (!strcasecmpsafe(strarray_nth(boxes, 0), "INBOX"))
            goto done;

        /* shared folders can ONLY be in the same domain except for admin */
        if (!admindomains && strcmpsafe(mbname_domain(mbname), mbname_domain(userparts)))
            goto done;

        /* note "user" precisely appears here, but no need to special case it
         * since the output is the same */
        int i;
        for (i = 0; i < strarray_size(boxes); i++) {
            if (i) buf_putc(&buf, ns->hier_sep);
            _append_extbuf(ns, &buf, strarray_nth(boxes, i));
        }

        goto end;
    }

    /* other users or DELETED */
    if (mbname->is_deleted || strcmpsafe(mbname_userid(mbname), userid)) {
        buf_appendcstr(&buf, "user");
        buf_putc(&buf, ns->hier_sep);
        _append_extbuf(ns, &buf, mbname_localpart(mbname));
        if (crossdomains) {
            const char *domain = mbname_domain(mbname);
            if (!cdother || strcmpsafe(domain, mbname_domain(userparts))) {
                if (!domain) domain = config_defdomain;
                buf_putc(&buf, '@');
                _append_extbuf(ns, &buf, domain);
            }
        }
        /* shared folders can ONLY be in the same domain except for admin */
        else if (!admindomains && strcmpsafe(mbname_domain(mbname), mbname_domain(userparts)))
            goto done;
        int i;
        for (i = 0; i < strarray_size(boxes); i++) {
            buf_putc(&buf, ns->hier_sep);
            _append_extbuf(ns, &buf, strarray_nth(boxes, i));
        }
        goto end;
    }

    buf_appendcstr(&buf, "INBOX");
    int i;
    for (i = 0; i < strarray_size(boxes); i++) {
       buf_putc(&buf, ns->hier_sep);
       _append_extbuf(ns, &buf, strarray_nth(boxes, i));
    }

 end:

    /* note: kinda bogus in altnamespace, meh */
    if (mbname->is_deleted) {
        buf_putc(&buf, ns->hier_sep);
        buf_printf(&buf, "%X", (unsigned)mbname->is_deleted);
    }

    if (admindomains && mbname_domain(mbname)) {
        buf_putc(&buf, '@');
        buf_appendcstr(&buf, mbname_domain(mbname));
    }

    backdoor->extname = buf_release(&buf);

    if (ns->isutf8) {
        /* Decode extname from IMAP UTF-7 to UTF-8. */
        charset_t cs = charset_lookupname("imap-utf-7");
        char *decoded = charset_to_utf8cstr(backdoor->extname,
                                            strlen(backdoor->extname),
                                            cs, ENCODING_NONE);
        if (decoded) {
            free(backdoor->extname);
            backdoor->extname = decoded;
        }

        charset_free(&cs);

        /* RFC 6855, Section 3: UTF-8 mailbox names are Net-Unicode, but
         * a mailbox created over IMAP UTF-7 can have a name that isn't
         * NFC.  A deleted mailbox is found only by its name as stored. */
        if (!mbname->is_deleted) {
            char *nfc = charset_utf8_normalize(backdoor->extname);
            if (nfc) {
                free(backdoor->extname);
                backdoor->extname = nfc;
            }
        }
    }

 done:

    buf_free(&buf);
    mbname_free(&userparts);
    strarray_free(boxes);

    return mbname->extname;
}

EXPORTED const char *mbname_domain(const mbname_t *mbname)
{
    return mbname->domain;
}

EXPORTED const char *mbname_localpart(const mbname_t *mbname)
{
    return mbname->localpart;
}

EXPORTED time_t mbname_isdeleted(const mbname_t *mbname)
{
    return mbname->is_deleted;
}

EXPORTED const strarray_t *mbname_boxes(const mbname_t *mbname)
{
    if (!mbname->boxes) {
        mbname_t *backdoor = (mbname_t *)mbname;
        backdoor->boxes = strarray_new();
    }
    return mbname->boxes;
}

/*
 * Create namespace based on config options.
 */
EXPORTED int mboxname_init_namespace(struct namespace *namespace, unsigned options)
{
    const char *prefix;

    assert(namespace != NULL);

    namespace->isutf8  = !!(options & NAMESPACE_OPTION_UTF8);
    namespace->isadmin = !!(options & NAMESPACE_OPTION_ADMIN);

    namespace->hier_sep =
        config_getswitch(IMAPOPT_UNIXHIERARCHYSEP) ? '/' : '.';
    namespace->isalt =
        !namespace->isadmin && !!config_getswitch(IMAPOPT_ALTNAMESPACE);

    namespace->accessible[NAMESPACE_INBOX] = 1;
    namespace->accessible[NAMESPACE_USER] = !config_getswitch(IMAPOPT_DISABLE_USER_NAMESPACE);
    namespace->accessible[NAMESPACE_SHARED] = !config_getswitch(IMAPOPT_DISABLE_SHARED_NAMESPACE);

    if (namespace->isalt) {
        /* alternate namespace */
        strcpy(namespace->prefix[NAMESPACE_INBOX], "");

        prefix = config_getstring(IMAPOPT_USERPREFIX);
        if (!prefix || strlen(prefix) == 0 ||
            strlen(prefix) >= MAX_NAMESPACE_PREFIX ||
            strchr(prefix,namespace->hier_sep) != NULL)
            return IMAP_NAMESPACE_BADPREFIX;
        sprintf(namespace->prefix[NAMESPACE_USER], "%.*s%c",
                MAX_NAMESPACE_PREFIX-1, prefix, namespace->hier_sep);

        prefix = config_getstring(IMAPOPT_SHAREDPREFIX);
        if (!prefix || strlen(prefix) == 0 ||
            strlen(prefix) >= MAX_NAMESPACE_PREFIX ||
            strchr(prefix, namespace->hier_sep) != NULL ||
            !strncmp(namespace->prefix[NAMESPACE_USER], prefix, strlen(prefix)))
            return IMAP_NAMESPACE_BADPREFIX;

        if (!namespace->isadmin) {
            sprintf(namespace->prefix[NAMESPACE_SHARED], "%.*s%c",
                MAX_NAMESPACE_PREFIX-1, prefix, namespace->hier_sep);
        }
    }

    else {
        /* standard namespace */
        sprintf(namespace->prefix[NAMESPACE_INBOX], "%s%c",
                "INBOX", namespace->hier_sep);
        sprintf(namespace->prefix[NAMESPACE_USER], "%s%c",
                "user", namespace->hier_sep);
        strcpy(namespace->prefix[NAMESPACE_SHARED], "");
    }

    return 0;
}

EXPORTED struct namespace *mboxname_get_adminnamespace(void)
{
    static struct namespace ns;
    if (!admin_namespace) {
        mboxname_init_namespace(&ns, NAMESPACE_OPTION_ADMIN);
        admin_namespace = &ns;
    }
    return admin_namespace;
}

/*
 * Return nonzero if 'userid' owns the (internal) mailbox 'name'.
 */
EXPORTED int mboxname_userownsmailbox(const char *userid, const char *name)
{
    mbname_t *mbname = mbname_from_intname(name);
    int res = !strcmpsafe(mbname_userid(mbname), userid);
    mbname_free(&mbname);

    return res;
}

/*
 * If (internal) mailbox 'name' is a user's mailbox (optionally INBOX),
 * returns 1, otherwise returns 0.
 */
EXPORTED int mboxname_isusermailbox(const char *name, int isinbox)
{
    mbname_t *mbname = mbname_from_intname(name);
    int res = 0;

    if (mbname_localpart(mbname) && !mbname_isdeleted(mbname)) {
        if (!isinbox || !strarray_size(mbname_boxes(mbname)))
            res = 1;
    }

    mbname_free(&mbname);
    return res;
}

/*
 * If (internal) mailbox 'name' is a user's Trash folder returns 1,
 * otherwise returns 0
 * XXX: use roles rather than hard coded name?
 */
EXPORTED int mboxname_isusertrash(const char *name)
{
    mbname_t *mbname = mbname_from_intname(name);
    int res = 0;

    if (mbname_localpart(mbname) && !mbname_isdeleted(mbname)) {
        const strarray_t *boxes = mbname_boxes(mbname);
        if (strarray_size(boxes) == 1 && !strcmpsafe(strarray_nth(boxes, 0), "Trash"))
            res = 1;
    }

    mbname_free(&mbname);
    return res;
}

/*
 * If (internal) mailbox 'name' is a DELETED mailbox
 * returns boolean
 */
EXPORTED int mboxname_isdeletedmailbox(const char *name, time_t *timestampp)
{
    mbname_t *mbname = mbname_from_intname(name);
    time_t res = mbname_isdeleted(mbname);
    mbname_free(&mbname);

    if (timestampp)
        *timestampp = res;

    return res ? 1 : 0;
}

#define PREFIX_FLAG_NONIMAP     (1<<0)

static const struct mailbox_prefix {
    enum imapopt opt;
    unsigned flags : 1;

} mailbox_prefixes[] = {
    { IMAPOPT_NOTESMAILBOX,               0                   },
    { IMAPOPT_CALENDARPREFIX,             PREFIX_FLAG_NONIMAP },
    { IMAPOPT_ADDRESSBOOKPREFIX,          PREFIX_FLAG_NONIMAP },
    { IMAPOPT_DAVDRIVEPREFIX,             PREFIX_FLAG_NONIMAP },
    { IMAPOPT_DAVNOTIFICATIONSPREFIX,     PREFIX_FLAG_NONIMAP },
    { IMAPOPT_JMAPNOTIFICATIONFOLDER,     PREFIX_FLAG_NONIMAP },
    { IMAPOPT_JMAPSUBMISSIONFOLDER,       PREFIX_FLAG_NONIMAP },
    { IMAPOPT_JMAPPUSHSUBSCRIPTIONFOLDER, PREFIX_FLAG_NONIMAP },
    { IMAPOPT_JMAPUPLOADFOLDER,           PREFIX_FLAG_NONIMAP },
    { IMAPOPT_SIEVE_FOLDER,               PREFIX_FLAG_NONIMAP },
    { IMAPOPT_ZERO,                       0                   }
};

static int _mbname_prefix_isanyof(const mbname_t *mbname,
                                  const struct mailbox_prefix prefixes[],
                                  unsigned flags)
{
    const strarray_t *boxes = mbname_boxes(mbname);

    if (strarray_size(boxes)) {
        int i;

        for (i = 0; prefixes[i].opt != IMAPOPT_ZERO; i++) {
            if (flags && !(flags & prefixes[i].flags)) continue;

            const char *prefix = config_getstring(prefixes[i].opt);

            if (!strcmpsafe(prefix, strarray_nth(boxes, 0))) {
                return 1;
            }
        }
    }

    return 0;
}

/*
 * If 'mbname' is a user's 'system' mailbox (toplevel non-IMAP)
 * returns non-zero
 */
EXPORTED int mbname_issystem(const mbname_t *mbname)
{
    return (strarray_size(mbname_boxes(mbname)) == 1 &&
            _mbname_prefix_isanyof(mbname, mailbox_prefixes, PREFIX_FLAG_NONIMAP));
}

/*
 * If (internal) mailbox ('name', 'mbtype') is a ('prefix', 'need_mbtype') mailbox
 * returns non-zero
 */
EXPORTED int mboxname_isa(const char *name, int mbtype,
                          enum imapopt prefix, int need_mbtype)
{
    mbtype = mbtype_isa(mbtype);

    if (mbtype) {
        /* Only works on backends */
        switch (need_mbtype) {
        case MBTYPE_EMAIL:       // Email, Notes
        case MBTYPE_COLLECTION:  // DAV drive, DAV notifications, JMAP upload
            /* mbtype/prefix ratio is 1 to many,
               so we can only be deterministic on non-matching mbtype */
            if (mbtype != need_mbtype) return 0;
            break;

        default:
            /* mbtype/prefix ratio is 1 to 1,
               so we can be deterministic on matching mbtype */
            if (mbtype == need_mbtype) return 1;
            break;
        }
    }

    int res = 0;
    mbname_t *mbname = mbname_from_intname(name);
    const struct mailbox_prefix prefixes[] = {
        { prefix,       0 },
        { IMAPOPT_ZERO, 0 }
    };

    if (_mbname_prefix_isanyof(mbname, prefixes, 0))
        res = 1;

    mbname_free(&mbname);
    return res;
}

/*
 * If (internal) mailbox 'name' is a user's non-delivery mailbox
 * returns non-zero
 */
EXPORTED int mboxname_isnonimapmailbox(const char *name, int mbtype)
{
    if (mbtype_isa(mbtype) != MBTYPE_EMAIL) return 1;  /* Only works on backends */

    int res = 0;
    mbname_t *mbname = mbname_from_intname(name);

    if (_mbname_prefix_isanyof(mbname, mailbox_prefixes, PREFIX_FLAG_NONIMAP))
        res = 1;
    /* a murder frontend learns no mbtype from mupdate, only the name */
    else if (strarray_size(mbname_boxes(mbname)) == 1
             && !strcmp(strarray_nth(mbname_boxes(mbname), 0), CONVSPLITFOLDER))
    {
        res = 1;
    }

    mbname_free(&mbname);
    return res;
}

/*
 * If (internal) mailbox 'name' is a user's non-delivery mailbox
 * returns non-zero
 */
EXPORTED int mboxname_isnondeliverymailbox(const char *name, int mbtype)
{
    if (mbtype_isa(mbtype) != MBTYPE_EMAIL) return 1;  /* Only works on backends */

    int res = 0;
    mbname_t *mbname = mbname_from_intname(name);

    if (mbname_isdeleted(mbname) ||
        _mbname_prefix_isanyof(mbname, mailbox_prefixes, 0)) {
        res = 1;
    }

    mbname_free(&mbname);
    return res;
}

static int _mboxname_isspecialuse(const char *name, const char *specialuse)
{
    char *userid = mboxname_to_userid(name);
    struct buf attrib = BUF_INITIALIZER;
    int res = 0;

    annotatemore_lookup(name, "/specialuse", userid, &attrib);

    if (attrib.len) {
        strarray_t *uses = strarray_split(buf_cstring(&attrib),
                                          " ", STRARRAY_TRIM);

        if (strarray_contains_case(uses, specialuse)) {
            res = 1;
        }
        strarray_free(uses);
    }

    buf_free(&attrib);
    free(userid);

    return res;
}

/*
 * If (internal) mailbox 'name' is a user's \Scheduled mailbox
 * returns non-zero
 */
EXPORTED int mboxname_isscheduledmailbox(const char *name, int mbtype)
{
    if (mbtype_isa(mbtype) != MBTYPE_EMAIL) return 0;  /* Only works on backends */

    return _mboxname_isspecialuse(name, "\\Scheduled");
}

EXPORTED char *mboxname_user_mbox(const char *userid, const char *subfolder)
{
    if (!userid) return NULL;

    mbname_t *mbname = mbname_from_userid(userid);

    if (subfolder) {
        strarray_t *bits = strarray_split(subfolder, ".", 0);
        mbname_set_boxes(mbname, bits);
        strarray_free(bits);
    }

    char *res = xstrdup(mbname_intname(mbname));
    mbname_free(&mbname);

    return res;
}

EXPORTED char *mboxname_abook(const char *userid, const char *collection)
{
    mbname_t *mbname = mbname_from_userid(userid);

    mbname_push_boxes(mbname, config_getstring(IMAPOPT_ADDRESSBOOKPREFIX));
    if (collection) mbname_push_boxes(mbname, collection);

    char *res = xstrdup(mbname_intname(mbname));
    mbname_free(&mbname);

    return res;
}

EXPORTED char *mboxname_cal(const char *userid, const char *collection)
{
    mbname_t *mbname = mbname_from_userid(userid);

    mbname_push_boxes(mbname, config_getstring(IMAPOPT_CALENDARPREFIX));
    if (collection) mbname_push_boxes(mbname, collection);

    char *res = xstrdup(mbname_intname(mbname));
    mbname_free(&mbname);

    return res;
}

EXPORTED char *mboxname_drive(const char *userid, const char *collection)
{
    mbname_t *mbname = mbname_from_userid(userid);

    mbname_push_boxes(mbname, config_getstring(IMAPOPT_DAVDRIVEPREFIX));
    if (collection) mbname_push_boxes(mbname, collection);

    char *res = xstrdup(mbname_intname(mbname));
    mbname_free(&mbname);

    return res;
}

/*
 * Check whether two parts have the same userid.
 * Returns: 1 if the userids are the same, 0 if not.
 */
EXPORTED int mbname_same_userid(const mbname_t *a, const mbname_t *b)
{
    int r;

    r = strcmpsafe(a->domain, b->domain);
    if (!r)
        r = strcmpsafe(a->localpart, b->localpart);
    return !r;
}

/*
 * Check whether two mboxnames have the same userid.
 * Needed for some corner cases in the COPY command.
 * Returns: 1 if the userids are the same, 0 if not,
 *          or negative error.
 */
EXPORTED int mboxname_same_userid(const char *name1, const char *name2)
{
    int r;
    mbname_t *p1 = mbname_from_intname(name1);
    mbname_t *p2 = mbname_from_intname(name2);

    r = mbname_same_userid(p1, p2);

    mbname_free(&p1);
    mbname_free(&p2);

    return r;
}

/*
 * NOTE: '^' is '.' externally in unixhs, and invalid in unixhs
 *
 * The set of printable chars that are not in GOODCHARS are:
 *    !"%&/;<>\`{|}
 */
#define GOODCHARS " #$'()*+,-.0123456789:=?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_abcdefghijklmnopqrstuvwxyz~"

/* RFC 9755, Section 3: names must be Net-Unicode (RFC 5198),
 * so no C1 controls or line and paragraph separators.
 * The C0 controls and DEL are ASCII, which modified UTF-7 can't encode anyway.
 * Surrogates must pair up, or the name has no UTF-8 form. */
static bool policycheck_utf16(unsigned u, bool *in_pair)
{
    if ((u >= 0x80 && u <= 0x9f) || u == 0x2028 || u == 0x2029) {
        return false;
    }
    if (u >= 0xd800 && u <= 0xdbff) {
        if (*in_pair) {
            return false;
        }
        *in_pair = true;
        return true;
    }
    if (u >= 0xdc00 && u <= 0xdfff) {
        if (!*in_pair) {
            return false;
        }
        *in_pair = false;
        return true;
    }
    return !*in_pair;
}

EXPORTED int mboxname_policycheck_component(const char *name, int flags)
{
    bool unicode = !(flags & MBOXNAME_POLICY_SKIP_IDENTITY);
    bool in_pair = false;
    int sawutf7 = 0;
    unsigned c1, c2, c3, c4, c5, c6, c7, c8;
    int ucs4;

    if (!name || !*name)
        return IMAP_MAILBOX_BADNAME;

    /* '^' is in GOODCHARS only because it is how _append_intbuf() writes a
     * '.': a component containing one would name a different mailbox */
    if (strchr(name, '^'))
        return IMAP_MAILBOX_BADNAME;

    while (*name) {
        if (*name == '&') {
            /* Modified UTF-7 */
            name++;
            while (*name != '-') {
                if (sawutf7) {
                    /* Two adjacent utf7 sequences */
                    return IMAP_MAILBOX_BADNAME;
                }

                if ((c1 = CHARMOD64(*name++)) == XX ||
                    (c2 = CHARMOD64(*name++)) == XX ||
                    (c3 = CHARMOD64(*name++)) == XX) {
                    /* Non-base64 character */
                    return IMAP_MAILBOX_BADNAME;
                }
                ucs4 = (c1 << 10) | (c2 << 4) | (c3 >> 2);
                if ((ucs4 & 0xff80) == 0) {
                    /* US-ASCII character */
                    return IMAP_MAILBOX_BADNAME;
                }
                if (unicode && !policycheck_utf16(ucs4, &in_pair))
                    return IMAP_MAILBOX_BADNAME;
                if (*name == '-') {
                    /* Trailing bits not zero */
                    if (c3 & 0x03) return IMAP_MAILBOX_BADNAME;

                    /* End of UTF-7 sequence */
                    break;
                }

                if ((c4 = CHARMOD64(*name++)) == XX ||
                    (c5 = CHARMOD64(*name++)) == XX ||
                    (c6 = CHARMOD64(*name++)) == XX) {
                    /* Non-base64 character */
                    return IMAP_MAILBOX_BADNAME;
                }
                ucs4 = ((c3 & 0x03) << 14) | (c4 << 8) | (c5 << 2) | (c6 >> 4);
                if ((ucs4 & 0xff80) == 0) {
                    /* US-ASCII character */
                    return IMAP_MAILBOX_BADNAME;
                }
                if (unicode && !policycheck_utf16(ucs4, &in_pair))
                    return IMAP_MAILBOX_BADNAME;
                if (*name == '-') {
                    /* Trailing bits not zero */
                    if (c6 & 0x0f) return IMAP_MAILBOX_BADNAME;

                    /* End of UTF-7 sequence */
                    break;
                }

                if ((c7 = CHARMOD64(*name++)) == XX ||
                    (c8 = CHARMOD64(*name++)) == XX) {
                    /* Non-base64 character */
                    return IMAP_MAILBOX_BADNAME;
                }
                ucs4 = ((c6 & 0x0f) << 12) | (c7 << 6) | c8;
                if ((ucs4 & 0xff80) == 0) {
                    /* US-ASCII character */
                    return IMAP_MAILBOX_BADNAME;
                }
                if (unicode && !policycheck_utf16(ucs4, &in_pair))
                    return IMAP_MAILBOX_BADNAME;
            }

            if (in_pair) return IMAP_MAILBOX_BADNAME;

            if (name[-1] == '&') sawutf7 = 0; /* '&-' is sequence for '&' */
            else sawutf7 = 1;

            name++;             /* Skip over terminating '-' */
        }
        else {
            if (!strchr(GOODCHARS, *name)
                && !(*name == '!' && (flags & MBOXNAME_POLICY_UNDER_DOMAIN)))
                return IMAP_MAILBOX_BADNAME;
            name++;
            sawutf7 = 0;
        }
    }
    return 0;
}

/*
 * A domain is a hostname: dot separated labels of lowercase letters, digits
 * and hyphens, with no empty label and no label starting or ending in '-'.
 */
static int _policycheck_domain(const char *domain, size_t len)
{
    size_t i;
    size_t labellen = 0;

    if (!len) return IMAP_MAILBOX_BADNAME;

    for (i = 0; i < len; i++) {
        char c = domain[i];

        if (c == '.') {
            if (!labellen || domain[i-1] == '-')
                return IMAP_MAILBOX_BADNAME;
            labellen = 0;
            continue;
        }

        if (c == '-') {
            if (!labellen) return IMAP_MAILBOX_BADNAME;
        }
        else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) {
            return IMAP_MAILBOX_BADNAME;
        }

        labellen++;
    }

    if (!labellen || domain[len-1] == '-')
        return IMAP_MAILBOX_BADNAME;

    return 0;
}

/* the printable characters auth_canonifyid() will not accept which are
 * otherwise legal in a mailbox component.  A userid that contains one could
 * never be canonified, so no such user could own the mailbox: '&' rules out
 * modified UTF-7 too, which is why a userid is always plain ASCII. */
#define BADUSERCHARS "&*:?"

EXPORTED int mboxname_policycheck_domain(const char *domain)
{
    if (!domain) return IMAP_MAILBOX_BADNAME;

    return _policycheck_domain(domain, strlen(domain));
}

EXPORTED int mboxname_policycheck_localpart(const char *localpart)
{
    if (!localpart || !*localpart) return IMAP_MAILBOX_BADNAME;

    /* the localpart becomes a directory name in the spool and elsewhere */
    if (!strcmp(localpart, ".") || !strcmp(localpart, ".."))
        return IMAP_MAILBOX_BADNAME;

    if (localpart[strcspn(localpart, BADUSERCHARS)])
        return IMAP_MAILBOX_BADNAME;

    return mboxname_policycheck_component(localpart, 0);
}

EXPORTED int mboxname_policycheck_userid(const char *userid)
{
    const char *at;
    char *localpart;
    int r;

    if (!userid) return IMAP_MAILBOX_BADNAME;

    /* split where mbname_from_userid() would */
    at = strrchr(userid, '@');
    if (!at) return mboxname_policycheck_localpart(userid);

    r = mboxname_policycheck_domain(at + 1);
    if (r) return r;

    localpart = xstrndup(userid, at - userid);
    r = mboxname_policycheck_localpart(localpart);
    free(localpart);

    return r;
}

/*
 * Apply site policy restrictions on mailbox names.
 * Restrictions are hardwired for now.
 */
EXPORTED int mboxname_policycheck(const char *name, int flags)
{
    strarray_t *boxes;
    const char *p;
    int namelen = strlen(name);
    int i;
    int r = 0;

    /* We reserve mailboxes.db keys beginning with $ for internal use
     * (e.g. $RACL), so don't allow a real mailbox to sneak in there.
     *
     * N.B This is only forbidden at the absolute top of the internal
     * namespace: stuff like "user.foo.$bar", "domain!user.foo.$bar",
     * "domain!$bar", and even "user.$bar" are all still valid here,
     * because none of those names start with $, and won't conflict.
     */
    if (name[0] == '$')
        return IMAP_MAILBOX_BADNAME;

    /* Skip policy check on mailbox created in delayed delete namespace
     * assuming the mailbox existed before and was OK then.
     * This should allow mailboxes that are extremely long to be
     * deleted when delayed_delete is enabled.
     * A thorough fix might remove the prefix and timestamp
     * then continue with the check
     */
    if (mboxname_isdeletedmailbox(name, NULL))
        return 0;

    if (namelen > MAX_MAILBOX_CREATENAME)
        return IMAP_MAILBOX_BADNAME;

    /* split off the virtual domain: it is not part of the hierarchy, and
       it claims the first '!', so a later one is just a character */
    p = strchr(name, '!');
    if (p) {
        if (!config_virtdomains) return IMAP_MAILBOX_BADNAME;
        if (p == name) return IMAP_MAILBOX_BADNAME;
        if (!(flags & MBOXNAME_POLICY_SKIP_IDENTITY)
            && _policycheck_domain(name, p - name))
            return IMAP_MAILBOX_BADNAME;
        name = p + 1;
        namelen = strlen(name);
        flags |= MBOXNAME_POLICY_UNDER_DOMAIN;
    }

    /* bad mbox patterns */
    // empty name
    if (!name[0]) return IMAP_MAILBOX_BADNAME;
    // leading dot
    if (name[0] == '.') return IMAP_MAILBOX_BADNAME;
    // leading ~
    if (name[0] == '~') return IMAP_MAILBOX_BADNAME;
    // trailing dot
    if (name[namelen-1] == '.') return IMAP_MAILBOX_BADNAME;
    // double dot (zero length path item)
    if (strstr(name, "..")) return IMAP_MAILBOX_BADNAME;
    // non-" " whitespace
    if (strchr(name, '\r')) return IMAP_MAILBOX_BADNAME;
    if (strchr(name, '\n')) return IMAP_MAILBOX_BADNAME;
    if (strchr(name, '\t')) return IMAP_MAILBOX_BADNAME;
    // top level user
    if (!strcmp(name, "user")) return IMAP_MAILBOX_BADNAME;

    /* now that no component can be empty, check each one on its own.  The
     * escaping is undone first, so a '^' is seen as the '.' it stands for */
    boxes = _array_from_intname(strarray_split(name, ".", 0));

    if (strarray_size(boxes) > 1 && !strcmp(strarray_nth(boxes, 0), "user")) {
        const char *userid = strarray_nth(boxes, 1);

        /* ACL identifiers, so never the owner of a mailbox */
        if (!strcmp(userid, "anyone") || !strcmp(userid, "anonymous"))
            r = IMAP_MAILBOX_BADNAME;
        /* structural: without a domain prefix this would be the separator */
        else if (strchr(userid, '!'))
            r = IMAP_MAILBOX_BADNAME;
        else if (!(flags & MBOXNAME_POLICY_SKIP_IDENTITY))
            r = mboxname_policycheck_localpart(userid);
    }

    for (i = 0; !r && i < strarray_size(boxes); i++)
        r = mboxname_policycheck_component(strarray_nth(boxes, i),
                                                 flags);

    strarray_free(boxes);

    return r;
}

EXPORTED int mboxname_is_prefix(const char *longstr, const char *shortstr)
{
    int longlen = strlen(longstr);
    int shortlen = strlen(shortstr);

    /* can't be a child */
    if (longlen < shortlen)
        return 0;

    /* don't match along same length */
    if (strncmp(longstr, shortstr, shortlen))
        return 0;

    /* longer, and not a separator */
    if (longlen > shortlen && longstr[shortlen] != '.')
        return 0;

    /* it's a match! */
    return 1;
}


EXPORTED void mboxname_hash(char *dest, size_t destlen,
                            const char *root,
                            const char *name)
{
    mbname_t *mbname = mbname_from_intname(name);
    struct buf buf = BUF_INITIALIZER;

    buf_setcstr(&buf, root);

    const char *domain = mbname_domain(mbname);
    strarray_t *boxes = strarray_dup(mbname_boxes(mbname));

    if (domain) {
        if (config_hashimapspool) {
            char c = dir_hash_c(domain, config_fulldirhash);
            buf_printf(&buf, "%s%c/%s", FNAME_DOMAINDIR, c, domain);
        }
        else {
            buf_printf(&buf, "%s%s", FNAME_DOMAINDIR, domain);
        }
    }

    if (mbname_localpart(mbname)) {
        strarray_unshift(boxes, mbname_localpart(mbname));
        strarray_unshift(boxes, "user");
    }
    if (mbname_isdeleted(mbname)) {
        struct buf dbuf = BUF_INITIALIZER;
        buf_printf(&dbuf, "%X", (unsigned)mbname_isdeleted(mbname));
        strarray_unshift(boxes, config_getstring(IMAPOPT_DELETEDPREFIX));
        strarray_push(boxes, buf_cstring(&dbuf));
        buf_free(&dbuf);
    }

    if (config_hashimapspool && strarray_size(boxes)) {
        const char *idx = strarray_size(boxes) > 1 ? strarray_nth(boxes, 1) : strarray_nth(boxes, 0);
        char c = dir_hash_c(idx, config_fulldirhash);
        buf_printf(&buf, "/%c", c);
    }

    int i;
    for (i = 0; i < strarray_size(boxes); i++) {
        buf_putc(&buf, '/');
        _append_intbuf(&buf, strarray_nth(boxes, i));
    }

    /* for now, keep API even though we're doing a buffer inside here */
    strncpy(dest, buf_cstring(&buf), destlen);

    buf_free(&buf);
    strarray_free(boxes);
    mbname_free(&mbname);
}

EXPORTED void mboxname_id_hash(char *dest, size_t destlen,
                               const char *root,
                               const char *id)
{
    struct buf buf = BUF_INITIALIZER;

    if (root) buf_printf(&buf, "%s/uuid/%c/%c/%s", root, id[0], id[1], id);
    else buf_printf(&buf, "uuid/%c/%c/%s", id[0], id[1], id);

    /* for now, keep API even though we're doing a buffer inside here */
    strncpy(dest, buf_cstring(&buf), destlen);

    buf_free(&buf);
}

/* note: mboxname must be internal */
EXPORTED char *mboxname_datapath(const char *partition,
                                 const char *mboxname,
                                 const char *uniqueid,
                                 unsigned long uid)
{
    static char pathresult[MAX_MAILBOX_PATH+1];
    const char *root;

    if (!partition) return NULL;

    root = config_partitiondir(partition);
    if (!root) return NULL;

    if (!mboxname) {
        xstrncpy(pathresult, root, MAX_MAILBOX_PATH);
        return pathresult;
    }

    if (uniqueid) {
        /* Mailbox dir by uniqueid */
        mboxname_id_hash(pathresult, MAX_MAILBOX_PATH, root, uniqueid);
    }
    else {
        /* Legacy mailbox dir by mboxname */
        mboxname_hash(pathresult, MAX_MAILBOX_PATH, root, mboxname);
    }

    if (uid) {
        int len = strlen(pathresult);
        snprintf(pathresult + len, MAX_MAILBOX_PATH - len, "/%lu.", uid);
    }
    pathresult[MAX_MAILBOX_PATH] = '\0';

    if (strlen(pathresult) == MAX_MAILBOX_PATH)
        return NULL;

    return pathresult;
}

/* note: mboxname must be internal */
EXPORTED char *mboxname_archivepath(const char *partition,
                                    const char *mboxname,
                                    const char *uniqueid,
                                    unsigned long uid)
{
    static char pathresult[MAX_MAILBOX_PATH+1];
    const char *root;

    if (!partition) return NULL;

    root = config_archivepartitiondir(partition);
    if (!root) root = config_partitiondir(partition);
    if (!root) return NULL;

    /* XXX - dedup with datapath above - but make sure to keep the results
     * in separate buffers and/or audit the callers */
    if (!mboxname) {
        xstrncpy(pathresult, root, MAX_MAILBOX_PATH);
        return pathresult;
    }

    if (uniqueid) {
        /* Mailbox dir by uniqueid */
        mboxname_id_hash(pathresult, MAX_MAILBOX_PATH, root, uniqueid);
    }
    else {
        /* Legacy mailbox dir by mboxname */
        mboxname_hash(pathresult, MAX_MAILBOX_PATH, root, mboxname);
    }

    if (uid) {
        int len = strlen(pathresult);
        snprintf(pathresult + len, MAX_MAILBOX_PATH - len, "/%lu.", uid);
    }
    pathresult[MAX_MAILBOX_PATH] = '\0';

    if (strlen(pathresult) == MAX_MAILBOX_PATH)
        return NULL;

    return pathresult;
}

char *mboxname_lockpath(const char *mboxname)
{
    return mboxname_lockpath_suffix(mboxname, ".lock");
}

char *mboxname_lockpath_suffix(const char *mboxname,
                               const char *suffix)
{
    static char lockresult[MAX_MAILBOX_PATH+1];
    char basepath[MAX_MAILBOX_PATH+1];
    const char *root = config_getstring(IMAPOPT_MBOXNAME_LOCKPATH);
    int len;

    if (!mboxname) return NULL;

    if (!root) {
        snprintf(basepath, MAX_MAILBOX_PATH, "%s/lock", config_dir);
        root = basepath;
    }

    mboxname_hash(lockresult, MAX_MAILBOX_PATH, root, mboxname);

    len = strlen(lockresult);
    snprintf(lockresult + len, MAX_MAILBOX_PATH - len, "%s", suffix);
    lockresult[MAX_MAILBOX_PATH] = '\0';

    if (strlen(lockresult) == MAX_MAILBOX_PATH)
        return NULL;

    return lockresult;
}

EXPORTED char *mboxname_metapath(const char *partition,
                                 const char *mboxname,
                                 const char *uniqueid,
                                 int metafile,
                                 int isnew)
{
    static char metaresult[MAX_MAILBOX_PATH];
    int metaflag = 0;
    int archiveflag = 0;
    const char *root = NULL;
    const char *filename = NULL;
    char confkey[256];

    if (!partition) return NULL;

    *confkey = '\0';

    switch (metafile) {
    case META_HEADER:
        snprintf(confkey, 256, "metadir-header-%s", partition);
        metaflag = IMAP_ENUM_METAPARTITION_FILES_HEADER;
        filename = FNAME_HEADER;
        break;
    case META_INDEX:
        snprintf(confkey, 256, "metadir-index-%s", partition);
        metaflag = IMAP_ENUM_METAPARTITION_FILES_INDEX;
        filename = FNAME_INDEX;
        break;
    case META_CACHE:
        snprintf(confkey, 256, "metadir-cache-%s", partition);
        metaflag = IMAP_ENUM_METAPARTITION_FILES_CACHE;
        filename = FNAME_CACHE;
        break;
    case META_EXPUNGE:
        /* not movable, it's only old */
        metaflag = IMAP_ENUM_METAPARTITION_FILES_EXPUNGE;
        filename = FNAME_EXPUNGE;
        break;
    case META_SQUAT:
        snprintf(confkey, 256, "metadir-squat-%s", partition);
        metaflag = IMAP_ENUM_METAPARTITION_FILES_SQUAT;
        filename = FNAME_SQUAT;
        break;
    case META_ANNOTATIONS:
        snprintf(confkey, 256, "metadir-index-%s", partition);
        metaflag = IMAP_ENUM_METAPARTITION_FILES_ANNOTATIONS;
        filename = FNAME_ANNOTATIONS;
        break;
    case META_DAV:
        snprintf(confkey, 256, "metadir-dav-%s", partition);
        metaflag = IMAP_ENUM_METAPARTITION_FILES_DAV;
        filename = FNAME_DAV;
        break;
    case META_ARCHIVECACHE:
        snprintf(confkey, 256, "metadir-archivecache-%s", partition);
        metaflag = IMAP_ENUM_METAPARTITION_FILES_ARCHIVECACHE;
        filename = FNAME_CACHE;
        archiveflag = 1;
        break;
    case 0:
        break;
    default:
        fatal("Unknown meta file requested", EX_SOFTWARE);
    }

    if (*confkey)
        root = config_getoverflowstring(confkey, NULL);

    if (!root && (!metaflag || (config_metapartition_files & metaflag)))
        root = config_metapartitiondir(partition);

    if (!root && archiveflag)
        root = config_archivepartitiondir(partition);

    if (!root)
        root = config_partitiondir(partition);

    if (!root)
        return NULL;

    if (!mboxname) {
        xstrncpy(metaresult, root, MAX_MAILBOX_PATH);
        return metaresult;
    }

    if (uniqueid) {
        /* Mailbox dir by uniqueid */
        mboxname_id_hash(metaresult, MAX_MAILBOX_PATH, root, uniqueid);
    }
    else {
        /* Legacy mailbox dir by mboxname */
        mboxname_hash(metaresult, MAX_MAILBOX_PATH, root, mboxname);
    }

    if (filename) {
        int len = strlen(metaresult);
        if (isnew)
            snprintf(metaresult + len, MAX_MAILBOX_PATH - len, "%s.NEW", filename);
        else
            snprintf(metaresult + len, MAX_MAILBOX_PATH - len, "%s", filename);
    }

    if (strlen(metaresult) >= MAX_MAILBOX_PATH)
        return NULL;

    return metaresult;
}

EXPORTED void mboxname_todeleted(const char *name, char *result, int withtime)
{
    int domainlen = 0;
    const char *p;
    const char *deletedprefix = config_getstring(IMAPOPT_DELETEDPREFIX);

    xstrncpy(result, name, MAX_MAILBOX_BUFFER);

    if (config_virtdomains && (p = strchr(name, '!')))
        domainlen = p - name + 1;

    if (withtime) {
        struct timeval tv;
        gettimeofday( &tv, NULL );
        snprintf(result+domainlen, MAX_MAILBOX_BUFFER-domainlen, "%s.%s.%llX",
                 deletedprefix, name+domainlen, (unsigned long long) tv.tv_sec);
    } else {
        snprintf(result+domainlen, MAX_MAILBOX_BUFFER-domainlen, "%s.%s",
                 deletedprefix, name+domainlen);
    }
}

EXPORTED int mboxname_make_parent(char *name)
{
    int domainlen = 0;
    char *p;

    if (config_virtdomains && (p = strchr(name, '!')))
        domainlen = p - name + 1;

    if (!name[0] || !strcmp(name+domainlen, "user"))
        return 0;                               /* stop now */

    p = strrchr(name, '.');

    if (p && (p - name > domainlen))            /* don't split subdomain */
        *p = '\0';
    else if (!name[domainlen])                  /* server entry */
        name[0] = '\0';
    else                                        /* domain entry */
        name[domainlen] = '\0';

    return 1;
}

EXPORTED int mboxname_contains_parent(const char *mboxname, const char *prev)
{
    /* no names, definitely can't be parent! */
    if (!mboxname) return 0;
    if (!prev) return 0;

    char *parent = xstrdup(mboxname);

    /* this mailbox is just "user"? prev will always contain that */
    if (!mboxname_make_parent(parent)) {
        free(parent);
        return 1;
    }

    if (mboxname_is_prefix(prev, parent)) {
        /* it's not different?  Great - there's no missing intermediate */
        free(parent);
        return 1;
    }

    /* OK, it doesn't contain the parent for sure */
    free(parent);
    return 0;
}

/* NOTE: caller must free, which is different from almost every
 * other interface in the whole codebase.  Grr */
EXPORTED char *mboxname_conf_getpath(const mbname_t *mbname, const char *suffix)
{
    char *fname = NULL;

    if (mbname->localpart) {
        char *inboxname = mboxname_user_mbox(mbname_userid(mbname), NULL);
        mbentry_t *mbentry = NULL;
        int r = mboxlist_lookup_allow_all(inboxname, &mbentry, NULL);
        free(inboxname);

        if (r == IMAP_MAILBOX_NONEXISTENT) {
            // look for the INBOX of previous names in order to see if we're mid-rename
            mbentry_t *mbentry_byname = NULL;
            mbentry_t *mbentry_byid = NULL;
            int r2 = mboxlist_lookup_allow_all(mbname_intname(mbname), &mbentry_byname, NULL);
            if (!r2) r2 = mboxlist_lookup_by_uniqueid(mbentry_byname->uniqueid, &mbentry_byid, NULL);
            if (!r2) {
                int i;
                for (i = 0; i < ptrarray_size(&mbentry_byid->name_history); i++) {
                    const former_name_t *histitem = ptrarray_nth(&mbentry_byid->name_history, i);
                    char *olduserid = mboxname_to_userid(histitem->name);
                    char *oldinboxname = mboxname_user_mbox(olduserid, NULL);
                    r = mboxlist_lookup_allow_all(oldinboxname, &mbentry, NULL);
                    free(oldinboxname);
                    free(olduserid);
                    if (r != IMAP_MAILBOX_NONEXISTENT) break;
                }
            }
            mboxlist_entry_free(&mbentry_byid);
            mboxlist_entry_free(&mbentry_byname);
        }

        if (r || !mbentry || !mbentry->uniqueid) {
            xsyslog_ev(LOG_INFO, "mboxname.legacy_path",
                       lf_s("u.username", mbname_userid(mbname)),
                       lf_s("mboxname.suffix", suffix));
        }
        else if (!(mbentry->mbtype & MBTYPE_LEGACY_DIRS)) {
            fname = mboxid_conf_getpath(mbentry->uniqueid, suffix);
        }

        mboxlist_entry_free(&mbentry);
    }

    if (!fname) {
        fname = mboxname_conf_getpath_legacy(mbname, suffix);
    }

    return fname;
}

EXPORTED char *mboxname_conf_getpath_legacy(const mbname_t *mbname,
                                            const char *suffix)
{
    char *fname = NULL;
    char c[2], d[2];

    const char *root = config_getstring(IMAPOPT_MBOXNAME_USERPATH);

    if (mbname->localpart) {
        if (mbname->domain) {
            if (suffix) {
                fname = strconcat(root,
                                  FNAME_DOMAINDIR,
                                  dir_hash_b(mbname->domain, config_fulldirhash, d),
                                  "/", mbname->domain,
                                  FNAME_USERDIR,
                                  dir_hash_b(mbname->localpart, config_fulldirhash, c),
                                  "/", mbname->localpart, ".", suffix,
                                  (char *)NULL);
            }
            else {
                fname = strconcat(root,
                                  FNAME_DOMAINDIR,
                                  dir_hash_b(mbname->domain, config_fulldirhash, d),
                                  "/", mbname->domain,
                                  FNAME_USERDIR,
                                  dir_hash_b(mbname->localpart, config_fulldirhash, c),
                                  (char *)NULL);
            }
        }
        else {
            if (suffix) {
                fname = strconcat(root,
                                  FNAME_USERDIR,
                                  dir_hash_b(mbname->localpart, config_fulldirhash, c),
                                  "/", mbname->localpart, ".", suffix,
                                  (char *)NULL);
            }
            else {
                fname = strconcat(root,
                                  FNAME_USERDIR,
                                  dir_hash_b(mbname->localpart, config_fulldirhash, c),
                                  (char *)NULL);
            }
        }
    }
    else if (mbname->domain) {
        if (suffix) {
            fname = strconcat(root,
                              FNAME_DOMAINDIR,
                              dir_hash_b(mbname->domain, config_fulldirhash, d),
                              "/", mbname->domain,
                              "/", FNAME_SHAREDPREFIX, ".", suffix,
                              (char *)NULL);
        }
        else {
            fname = strconcat(root,
                              FNAME_DOMAINDIR,
                              dir_hash_b(mbname->domain, config_fulldirhash, d),
                              "/", mbname->domain,
                              (char *)NULL);
        }
    }
    else {
        if (suffix) {
            fname = strconcat(root,
                              "/", FNAME_SHAREDPREFIX, ".", suffix,
                              (char *)NULL);
        }
        else {
            fname = xstrdup(root);
        }
    }

    return fname;
}

EXPORTED char *mboxid_conf_getpath(const char *mboxid, const char *suffix)
{
    char *fname = NULL;
    char path[MAX_MAILBOX_PATH+1];

    mboxname_id_hash(path, MAX_MAILBOX_PATH, NULL, mboxid);

    const char *root = config_getstring(IMAPOPT_MBOXNAME_USERPATH);

    if (suffix) {
        fname = strconcat(root,
                          FNAME_USERDIR,
                          path, "/", suffix, ".db",
                          (char *)NULL);
    }
    else {
        fname = strconcat(root,
                          FNAME_USERDIR,
                          path,
                          (char *)NULL);
    }

    return fname;
}

/* ========================= COUNTERS ============================ */

#define MV_VERSION 9

#define MV_OFF_GENERATION 0
#define MV_OFF_VERSION 4
#define MV_OFF_HIGHESTMODSEQ 8
#define MV_OFF_MAILMODSEQ 16
#define MV_OFF_CALDAVMODSEQ 24
#define MV_OFF_CARDDAVMODSEQ 32
#define MV_OFF_NOTESMODSEQ 40
#define MV_OFF_MAILFOLDERSMODSEQ 48
#define MV_OFF_CALDAVFOLDERSMODSEQ 56
#define MV_OFF_CARDDAVFOLDERSMODSEQ 64
#define MV_OFF_NOTESFOLDERSMODSEQ 72
#define MV_OFF_QUOTAMODSEQ 80
#define MV_OFF_RACLMODSEQ 88
#define MV_OFF_SUBMISSIONMODSEQ 96
#define MV_OFF_SUBMISSIONFOLDERSMODSEQ 104
#define MV_OFF_MAILDELETEDMODSEQ 112
#define MV_OFF_CALDAVDELETEDMODSEQ 120
#define MV_OFF_CARDDAVDELETEDMODSEQ 128
#define MV_OFF_NOTESDELETEDMODSEQ 136
#define MV_OFF_SUBMISSIONDELETEDMODSEQ 144
#define MV_OFF_MAILFOLDERSDELETEDMODSEQ 152
#define MV_OFF_CALDAVFOLDERSDELETEDMODSEQ 160
#define MV_OFF_CARDDAVFOLDERSDELETEDMODSEQ 168
#define MV_OFF_NOTESFOLDERSDELETEDMODSEQ 176
#define MV_OFF_SUBMISSIONFOLDERSDELETEDMODSEQ 184
#define MV_OFF_DAVNOTIFICATIONMODSEQ 192
#define MV_OFF_DAVNOTIFICATIONDELETEDMODSEQ 200
#define MV_OFF_DAVNOTIFICATIONFOLDERSMODSEQ 208
#define MV_OFF_DAVNOTIFICATIONFOLDERSDELETEDMODSEQ 216
#define MV_OFF_JMAPNOTIFICATIONMODSEQ 224
#define MV_OFF_JMAPNOTIFICATIONDELETEDMODSEQ 232
#define MV_OFF_JMAPNOTIFICATIONFOLDERSMODSEQ 240
#define MV_OFF_JMAPNOTIFICATIONFOLDERSDELETEDMODSEQ 248
#define MV_OFF_SIEVEMODSEQ 256
#define MV_OFF_SIEVEDELETEDMODSEQ 264
#define MV_OFF_SIEVEFOLDERSMODSEQ 272
#define MV_OFF_SIEVEFOLDERSDELETEDMODSEQ 280
#define MV_OFF_UIDVALIDITY 288
#define MV_OFF_CRC 292
#define MV_LENGTH 296

/* NOTE: you need a MV_LENGTH byte base here */
static int mboxname_buf_to_counters(const char *base, size_t len, struct mboxname_counters *vals)
{
    memset(vals, 0, sizeof(struct mboxname_counters));

    vals->generation = ntohl(*((uint32_t *)(base)));
    vals->version = ntohl(*((uint32_t *)(base+4)));

    /* dodgy broken version storage in v0 code, it could be anything */
    if (len == 48) vals->version = 0;

    switch (vals->version) {
    case 0:
        if (len != 48) return IMAP_MAILBOX_CHECKSUM;
        if (crc32_map(base, 44) != ntohl(*((uint32_t *)(base+44))))
            return IMAP_MAILBOX_CHECKSUM;

        vals->highestmodseq = ntohll(*((uint64_t *)(base+8)));
        vals->mailmodseq = ntohll(*((uint64_t *)(base+16)));
        vals->caldavmodseq = ntohll(*((uint64_t *)(base+24)));
        vals->carddavmodseq = ntohll(*((uint64_t *)(base+32)));
        vals->uidvalidity = ntohl(*((uint32_t *)(base+40)));
        break;

    case 1:
        if (len != 56) return IMAP_MAILBOX_CHECKSUM;
        if (crc32_map(base, 52) != ntohl(*((uint32_t *)(base+52))))
            return IMAP_MAILBOX_CHECKSUM;

        vals->highestmodseq = ntohll(*((uint64_t *)(base+8)));
        vals->mailmodseq = ntohll(*((uint64_t *)(base+16)));
        vals->caldavmodseq = ntohll(*((uint64_t *)(base+24)));
        vals->carddavmodseq = ntohll(*((uint64_t *)(base+32)));
        vals->notesmodseq = ntohll(*((uint64_t *)(base+40)));
        vals->uidvalidity = ntohl(*((uint32_t *)(base+48)));
        break;

    case 2:
        if (len != 64) return IMAP_MAILBOX_CHECKSUM;
        if (crc32_map(base, 60) != ntohl(*((uint32_t *)(base+60))))
            return IMAP_MAILBOX_CHECKSUM;

        vals->highestmodseq = ntohll(*((uint64_t *)(base+8)));
        vals->mailmodseq = ntohll(*((uint64_t *)(base+16)));
        vals->caldavmodseq = ntohll(*((uint64_t *)(base+24)));
        vals->carddavmodseq = ntohll(*((uint64_t *)(base+32)));
        vals->notesmodseq = ntohll(*((uint64_t *)(base+40)));
        vals->mailfoldersmodseq = ntohll(*((uint32_t *)(base+48)));
        vals->uidvalidity = ntohl(*((uint32_t *)(base+56)));
        break;

    case 3:
        if (len != 88) return IMAP_MAILBOX_CHECKSUM;
        if (crc32_map(base, 84) != ntohl(*((uint32_t *)(base+84))))
            return IMAP_MAILBOX_CHECKSUM;

        vals->highestmodseq = ntohll(*((uint64_t *)(base+8)));
        vals->mailmodseq = ntohll(*((uint64_t *)(base+16)));
        vals->caldavmodseq = ntohll(*((uint64_t *)(base+24)));
        vals->carddavmodseq = ntohll(*((uint64_t *)(base+32)));
        vals->notesmodseq = ntohll(*((uint64_t *)(base+40)));
        vals->mailfoldersmodseq = ntohll(*((uint64_t *)(base+48)));
        vals->caldavfoldersmodseq = ntohll(*((uint64_t *)(base+56)));
        vals->carddavfoldersmodseq = ntohll(*((uint64_t *)(base+64)));
        vals->notesfoldersmodseq = ntohll(*((uint64_t *)(base+72)));
        vals->uidvalidity = ntohl(*((uint32_t *)(base+80)));
        break;

    case 4:
        if (len != 104) return IMAP_MAILBOX_CHECKSUM;
        if (crc32_map(base, 100) != ntohl(*((uint32_t *)(base+100))))
            return IMAP_MAILBOX_CHECKSUM;

        vals->highestmodseq = ntohll(*((uint64_t *)(base+8)));
        vals->mailmodseq = ntohll(*((uint64_t *)(base+16)));
        vals->caldavmodseq = ntohll(*((uint64_t *)(base+24)));
        vals->carddavmodseq = ntohll(*((uint64_t *)(base+32)));
        vals->notesmodseq = ntohll(*((uint64_t *)(base+40)));
        vals->mailfoldersmodseq = ntohll(*((uint64_t *)(base+48)));
        vals->caldavfoldersmodseq = ntohll(*((uint64_t *)(base+56)));
        vals->carddavfoldersmodseq = ntohll(*((uint64_t *)(base+64)));
        vals->notesfoldersmodseq = ntohll(*((uint64_t *)(base+72)));
        vals->quotamodseq = ntohll(*((uint64_t *)(base+80)));
        vals->raclmodseq = ntohll(*((uint64_t *)(base+88)));
        vals->uidvalidity = ntohl(*((uint32_t *)(base+96)));
        break;

    case 5:
        if (len != 120) return IMAP_MAILBOX_CHECKSUM;
        if (crc32_map(base, 116) != ntohl(*((uint32_t *)(base+116))))
            return IMAP_MAILBOX_CHECKSUM;

        vals->highestmodseq = ntohll(*((uint64_t *)(base+8)));
        vals->mailmodseq = ntohll(*((uint64_t *)(base+16)));
        vals->caldavmodseq = ntohll(*((uint64_t *)(base+24)));
        vals->carddavmodseq = ntohll(*((uint64_t *)(base+32)));
        vals->notesmodseq = ntohll(*((uint64_t *)(base+40)));
        vals->mailfoldersmodseq = ntohll(*((uint64_t *)(base+48)));
        vals->caldavfoldersmodseq = ntohll(*((uint64_t *)(base+56)));
        vals->carddavfoldersmodseq = ntohll(*((uint64_t *)(base+64)));
        vals->notesfoldersmodseq = ntohll(*((uint64_t *)(base+72)));
        vals->quotamodseq = ntohll(*((uint64_t *)(base+80)));
        vals->raclmodseq = ntohll(*((uint64_t *)(base+88)));
        vals->submissionmodseq = ntohll(*((uint64_t *)(base+96)));
        vals->submissionfoldersmodseq = ntohll(*((uint64_t *)(base+104)));
        vals->uidvalidity = ntohl(*((uint32_t *)(base+112)));
        break;

    case 6:
        if (len != 200) return IMAP_MAILBOX_CHECKSUM;
        if (crc32_map(base, 196) != ntohl(*((uint32_t *)(base+196))))
            return IMAP_MAILBOX_CHECKSUM;

        vals->highestmodseq = ntohll(*((uint64_t *)(base+8)));
        vals->mailmodseq = ntohll(*((uint64_t *)(base+16)));
        vals->caldavmodseq = ntohll(*((uint64_t *)(base+24)));
        vals->carddavmodseq = ntohll(*((uint64_t *)(base+32)));
        vals->notesmodseq = ntohll(*((uint64_t *)(base+40)));
        vals->mailfoldersmodseq = ntohll(*((uint64_t *)(base+48)));
        vals->caldavfoldersmodseq = ntohll(*((uint64_t *)(base+56)));
        vals->carddavfoldersmodseq = ntohll(*((uint64_t *)(base+64)));
        vals->notesfoldersmodseq = ntohll(*((uint64_t *)(base+72)));
        vals->quotamodseq = ntohll(*((uint64_t *)(base+80)));
        vals->raclmodseq = ntohll(*((uint64_t *)(base+88)));
        vals->submissionmodseq = ntohll(*((uint64_t *)(base+96)));
        vals->submissionfoldersmodseq = ntohll(*((uint64_t *)(base+104)));
        vals->maildeletedmodseq = ntohll(*((uint64_t *)(base+112)));
        vals->caldavdeletedmodseq = ntohll(*((uint64_t *)(base+120)));
        vals->carddavdeletedmodseq = ntohll(*((uint64_t *)(base+128)));
        vals->notesdeletedmodseq = ntohll(*((uint64_t *)(base+136)));
        vals->submissiondeletedmodseq = ntohll(*((uint64_t *)(base+144)));
        vals->mailfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+152)));
        vals->caldavfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+160)));
        vals->carddavfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+168)));
        vals->notesfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+176)));
        vals->submissionfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+184)));
        vals->uidvalidity = ntohl(*((uint32_t *)(base+192)));
        break;

    case 7:
        if (len != 232) return IMAP_MAILBOX_CHECKSUM;
        if (crc32_map(base, 228) != ntohl(*((uint32_t *)(base+228))))
            return IMAP_MAILBOX_CHECKSUM;

        vals->highestmodseq = ntohll(*((uint64_t *)(base+8)));
        vals->mailmodseq = ntohll(*((uint64_t *)(base+16)));
        vals->caldavmodseq = ntohll(*((uint64_t *)(base+24)));
        vals->carddavmodseq = ntohll(*((uint64_t *)(base+32)));
        vals->notesmodseq = ntohll(*((uint64_t *)(base+40)));
        vals->mailfoldersmodseq = ntohll(*((uint64_t *)(base+48)));
        vals->caldavfoldersmodseq = ntohll(*((uint64_t *)(base+56)));
        vals->carddavfoldersmodseq = ntohll(*((uint64_t *)(base+64)));
        vals->notesfoldersmodseq = ntohll(*((uint64_t *)(base+72)));
        vals->quotamodseq = ntohll(*((uint64_t *)(base+80)));
        vals->raclmodseq = ntohll(*((uint64_t *)(base+88)));
        vals->submissionmodseq = ntohll(*((uint64_t *)(base+96)));
        vals->submissionfoldersmodseq = ntohll(*((uint64_t *)(base+104)));
        vals->maildeletedmodseq = ntohll(*((uint64_t *)(base+112)));
        vals->caldavdeletedmodseq = ntohll(*((uint64_t *)(base+120)));
        vals->carddavdeletedmodseq = ntohll(*((uint64_t *)(base+128)));
        vals->notesdeletedmodseq = ntohll(*((uint64_t *)(base+136)));
        vals->submissiondeletedmodseq = ntohll(*((uint64_t *)(base+144)));
        vals->mailfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+152)));
        vals->caldavfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+160)));
        vals->carddavfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+168)));
        vals->notesfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+176)));
        vals->submissionfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+184)));
        vals->davnotificationmodseq = ntohll(*((uint64_t *)(base+192)));
        vals->davnotificationdeletedmodseq = ntohll(*((uint64_t *)(base+200)));
        vals->davnotificationfoldersmodseq = ntohll(*((uint64_t *)(base+208)));
        vals->davnotificationfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+216)));
        vals->uidvalidity = ntohl(*((uint32_t *)(base+224)));
        break;

    case 8:
        if (len != 264) return IMAP_MAILBOX_CHECKSUM;
        if (crc32_map(base, 260) != ntohl(*((uint32_t *)(base+260))))
            return IMAP_MAILBOX_CHECKSUM;

        vals->highestmodseq = ntohll(*((uint64_t *)(base+8)));
        vals->mailmodseq = ntohll(*((uint64_t *)(base+16)));
        vals->caldavmodseq = ntohll(*((uint64_t *)(base+24)));
        vals->carddavmodseq = ntohll(*((uint64_t *)(base+32)));
        vals->notesmodseq = ntohll(*((uint64_t *)(base+40)));
        vals->mailfoldersmodseq = ntohll(*((uint64_t *)(base+48)));
        vals->caldavfoldersmodseq = ntohll(*((uint64_t *)(base+56)));
        vals->carddavfoldersmodseq = ntohll(*((uint64_t *)(base+64)));
        vals->notesfoldersmodseq = ntohll(*((uint64_t *)(base+72)));
        vals->quotamodseq = ntohll(*((uint64_t *)(base+80)));
        vals->raclmodseq = ntohll(*((uint64_t *)(base+88)));
        vals->submissionmodseq = ntohll(*((uint64_t *)(base+96)));
        vals->submissionfoldersmodseq = ntohll(*((uint64_t *)(base+104)));
        vals->maildeletedmodseq = ntohll(*((uint64_t *)(base+112)));
        vals->caldavdeletedmodseq = ntohll(*((uint64_t *)(base+120)));
        vals->carddavdeletedmodseq = ntohll(*((uint64_t *)(base+128)));
        vals->notesdeletedmodseq = ntohll(*((uint64_t *)(base+136)));
        vals->submissiondeletedmodseq = ntohll(*((uint64_t *)(base+144)));
        vals->mailfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+152)));
        vals->caldavfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+160)));
        vals->carddavfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+168)));
        vals->notesfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+176)));
        vals->submissionfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+184)));
        vals->davnotificationmodseq = ntohll(*((uint64_t *)(base+192)));
        vals->davnotificationdeletedmodseq = ntohll(*((uint64_t *)(base+200)));
        vals->davnotificationfoldersmodseq = ntohll(*((uint64_t *)(base+208)));
        vals->davnotificationfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+216)));
        vals->jmapnotificationmodseq = ntohll(*((uint64_t *)(base+224)));
        vals->jmapnotificationdeletedmodseq = ntohll(*((uint64_t *)(base+232)));
        vals->jmapnotificationfoldersmodseq = ntohll(*((uint64_t *)(base+240)));
        vals->jmapnotificationfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+248)));
        vals->uidvalidity = ntohl(*((uint32_t *)(base+256)));
        break;

    case 9:
        if (len != 296) return IMAP_MAILBOX_CHECKSUM;
        if (crc32_map(base, 292) != ntohl(*((uint32_t *)(base+292))))
            return IMAP_MAILBOX_CHECKSUM;

        vals->highestmodseq = ntohll(*((uint64_t *)(base+8)));
        vals->mailmodseq = ntohll(*((uint64_t *)(base+16)));
        vals->caldavmodseq = ntohll(*((uint64_t *)(base+24)));
        vals->carddavmodseq = ntohll(*((uint64_t *)(base+32)));
        vals->notesmodseq = ntohll(*((uint64_t *)(base+40)));
        vals->mailfoldersmodseq = ntohll(*((uint64_t *)(base+48)));
        vals->caldavfoldersmodseq = ntohll(*((uint64_t *)(base+56)));
        vals->carddavfoldersmodseq = ntohll(*((uint64_t *)(base+64)));
        vals->notesfoldersmodseq = ntohll(*((uint64_t *)(base+72)));
        vals->quotamodseq = ntohll(*((uint64_t *)(base+80)));
        vals->raclmodseq = ntohll(*((uint64_t *)(base+88)));
        vals->submissionmodseq = ntohll(*((uint64_t *)(base+96)));
        vals->submissionfoldersmodseq = ntohll(*((uint64_t *)(base+104)));
        vals->maildeletedmodseq = ntohll(*((uint64_t *)(base+112)));
        vals->caldavdeletedmodseq = ntohll(*((uint64_t *)(base+120)));
        vals->carddavdeletedmodseq = ntohll(*((uint64_t *)(base+128)));
        vals->notesdeletedmodseq = ntohll(*((uint64_t *)(base+136)));
        vals->submissiondeletedmodseq = ntohll(*((uint64_t *)(base+144)));
        vals->mailfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+152)));
        vals->caldavfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+160)));
        vals->carddavfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+168)));
        vals->notesfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+176)));
        vals->submissionfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+184)));
        vals->davnotificationmodseq = ntohll(*((uint64_t *)(base+192)));
        vals->davnotificationdeletedmodseq = ntohll(*((uint64_t *)(base+200)));
        vals->davnotificationfoldersmodseq = ntohll(*((uint64_t *)(base+208)));
        vals->davnotificationfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+216)));
        vals->jmapnotificationmodseq = ntohll(*((uint64_t *)(base+224)));
        vals->jmapnotificationdeletedmodseq = ntohll(*((uint64_t *)(base+232)));
        vals->jmapnotificationfoldersmodseq = ntohll(*((uint64_t *)(base+240)));
        vals->jmapnotificationfoldersdeletedmodseq = ntohll(*((uint64_t *)(base+248)));
        vals->sievemodseq = ntohll(*((uint64_t *)(base+256)));
        vals->sievedeletedmodseq = ntohll(*((uint64_t *)(base+264)));
        vals->sievefoldersmodseq = ntohll(*((uint64_t *)(base+272)));
        vals->sievefoldersdeletedmodseq = ntohll(*((uint64_t *)(base+280)));
        vals->uidvalidity = ntohl(*((uint32_t *)(base+288)));
        break;

    default:
        return IMAP_MAILBOX_BADFORMAT;
    }

    return 0;
}

/* NOTE: you need a MV_LENGTH buffer to write into, aligned on 8 byte boundaries */
static void mboxname_counters_to_buf(const struct mboxname_counters *vals, char *base)
{
    *((uint32_t *)(base+MV_OFF_GENERATION)) = htonl(vals->generation);
    *((uint32_t *)(base+MV_OFF_VERSION)) = htonl(MV_VERSION);
    align_htonll(base+MV_OFF_HIGHESTMODSEQ, vals->highestmodseq);
    align_htonll(base+MV_OFF_MAILMODSEQ, vals->mailmodseq);
    align_htonll(base+MV_OFF_CALDAVMODSEQ, vals->caldavmodseq);
    align_htonll(base+MV_OFF_CARDDAVMODSEQ, vals->carddavmodseq);
    align_htonll(base+MV_OFF_NOTESMODSEQ, vals->notesmodseq);
    align_htonll(base+MV_OFF_MAILFOLDERSMODSEQ, vals->mailfoldersmodseq);
    align_htonll(base+MV_OFF_CALDAVFOLDERSMODSEQ, vals->caldavfoldersmodseq);
    align_htonll(base+MV_OFF_CARDDAVFOLDERSMODSEQ, vals->carddavfoldersmodseq);
    align_htonll(base+MV_OFF_NOTESFOLDERSMODSEQ, vals->notesfoldersmodseq);
    align_htonll(base+MV_OFF_QUOTAMODSEQ, vals->quotamodseq);
    align_htonll(base+MV_OFF_RACLMODSEQ, vals->raclmodseq);
    align_htonll(base+MV_OFF_SUBMISSIONMODSEQ, vals->submissionmodseq);
    align_htonll(base+MV_OFF_SUBMISSIONFOLDERSMODSEQ, vals->submissionfoldersmodseq);
    align_htonll(base+MV_OFF_MAILDELETEDMODSEQ, vals->maildeletedmodseq);
    align_htonll(base+MV_OFF_CALDAVDELETEDMODSEQ, vals->caldavdeletedmodseq);
    align_htonll(base+MV_OFF_CARDDAVDELETEDMODSEQ, vals->carddavdeletedmodseq);
    align_htonll(base+MV_OFF_NOTESDELETEDMODSEQ, vals->notesdeletedmodseq);
    align_htonll(base+MV_OFF_SUBMISSIONDELETEDMODSEQ,
                 vals->submissiondeletedmodseq);
    align_htonll(base+MV_OFF_MAILFOLDERSDELETEDMODSEQ,
                 vals->mailfoldersdeletedmodseq);
    align_htonll(base+MV_OFF_CALDAVFOLDERSDELETEDMODSEQ,
                 vals->caldavfoldersdeletedmodseq);
    align_htonll(base+MV_OFF_CARDDAVFOLDERSDELETEDMODSEQ,
                 vals->carddavfoldersdeletedmodseq);
    align_htonll(base+MV_OFF_NOTESFOLDERSDELETEDMODSEQ,
                 vals->notesfoldersdeletedmodseq);
    align_htonll(base+MV_OFF_SUBMISSIONFOLDERSDELETEDMODSEQ,
                 vals->submissionfoldersdeletedmodseq);
    align_htonll(base+MV_OFF_DAVNOTIFICATIONMODSEQ,
                 vals->davnotificationmodseq);
    align_htonll(base+MV_OFF_DAVNOTIFICATIONDELETEDMODSEQ,
                 vals->davnotificationdeletedmodseq);
    align_htonll(base+MV_OFF_DAVNOTIFICATIONFOLDERSMODSEQ,
                 vals->davnotificationfoldersmodseq);
    align_htonll(base+MV_OFF_DAVNOTIFICATIONFOLDERSDELETEDMODSEQ,
                 vals->davnotificationfoldersdeletedmodseq);
    align_htonll(base+MV_OFF_JMAPNOTIFICATIONMODSEQ,
                 vals->jmapnotificationmodseq);
    align_htonll(base+MV_OFF_JMAPNOTIFICATIONDELETEDMODSEQ,
                 vals->jmapnotificationdeletedmodseq);
    align_htonll(base+MV_OFF_JMAPNOTIFICATIONFOLDERSMODSEQ,
                 vals->jmapnotificationfoldersmodseq);
    align_htonll(base+MV_OFF_JMAPNOTIFICATIONFOLDERSDELETEDMODSEQ,
                 vals->jmapnotificationfoldersdeletedmodseq);
    align_htonll(base+MV_OFF_SIEVEMODSEQ, vals->sievemodseq);
    align_htonll(base+MV_OFF_SIEVEDELETEDMODSEQ, vals->sievedeletedmodseq);
    align_htonll(base+MV_OFF_SIEVEFOLDERSMODSEQ, vals->sievefoldersmodseq);
    align_htonll(base+MV_OFF_SIEVEFOLDERSDELETEDMODSEQ, vals->sievefoldersdeletedmodseq);
    *((uint32_t *)(base+MV_OFF_UIDVALIDITY)) = htonl(vals->uidvalidity);
    *((uint32_t *)(base+MV_OFF_CRC)) = htonl(crc32_map(base, MV_OFF_CRC));
}

/* XXX - inform about errors?  Any error causes the value of at least
   last+1 to be returned.  An error only on writing causes
   max(last, fileval) + 1 to still be returned */
static int mboxname_load_fcounters(const char *fname, struct mboxname_counters *vals, int *fdp)
{
    int fd = -1;
    struct stat sbuf, fbuf;
    const char *base = NULL;
    size_t len = 0;
    int r = 0;

    memset(vals, 0, sizeof(struct mboxname_counters));

    /* get a blocking lock on fd */
    for (;;) {
        fd = open(fname, O_RDWR | O_CREAT, 0644);
        if (fd == -1) {
            /* OK to not exist - try creating the directory first */
            if (cyrus_mkdir(fname, 0755)) goto done;
            fd = open(fname, O_RDWR | O_CREAT, 0644);
        }
        if (fd == -1) {
            xsyslog_ev(LOG_ERR, "mboxname.counters.read.failed",
                       lf_s("mboxname.step", "create"),
                       lf_s("sys.path", fname));
            goto done;
        }
        if (lock_blocking(fd, fname)) {
            xsyslog_ev(LOG_ERR, "mboxname.counters.read.failed",
                       lf_s("mboxname.step", "lock_blocking"),
                       lf_s("sys.path", fname));
            goto done;
        }
        if (fstat(fd, &sbuf)) {
            xsyslog_ev(LOG_ERR, "mboxname.counters.read.failed",
                       lf_s("mboxname.step", "fstat"),
                       lf_s("sys.path", fname));
            goto done;
        }
        if (stat(fname, &fbuf)) {
            xsyslog_ev(LOG_ERR, "mboxname.counters.read.failed",
                       lf_s("mboxname.step", "stat"),
                       lf_s("sys.path", fname));
            goto done;
        }
        if (sbuf.st_ino == fbuf.st_ino) break;
        lock_unlock(fd, fname);
        close(fd);
        fd = -1;
    }

    if (fd < 0) {
        r = IMAP_IOERROR;
        goto done;
    }

    if (sbuf.st_size) {
        /* read the old value */
        map_refresh(fd, 1, &base, &len, sbuf.st_size, "counters", fname);
        if (len >= 8) {
            r = mboxname_buf_to_counters(base, len, vals);
        }
        map_free(&base, &len);
    }

done:
    if (r) {
        if (fd != -1) {
            lock_unlock(fd, fname);
            close(fd);
        }
    }
    else {
        /* maintain the lock until we're done */
        *fdp = fd;
    }
    return r;
}

static int mboxname_set_fcounters(const char *fname, struct mboxname_counters *vals, int fd)
{
    char buf[MV_LENGTH];
    char newfname[MAX_MAILBOX_PATH];
    int newfd = -1;
    int n = 0;
    int r = 0;

    snprintf(newfname, MAX_MAILBOX_PATH, "%s.NEW", fname);
    newfd = open(newfname, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (newfd == -1) {
        r = IMAP_IOERROR;
        xsyslog_ev(LOG_ERR, "mboxname.counters.write.failed",
                   lf_s("mboxname.step", "open"),
                   lf_s("sys.path", newfname));
        goto done;
    }

    /* it's a new generation! */
    vals->generation++;

    mboxname_counters_to_buf(vals, buf);
    n = retry_write(newfd, buf, MV_LENGTH);
    if (n < 0) {
        r = IMAP_IOERROR;
        xsyslog_ev(LOG_ERR, "mboxname.counters.write.failed",
                   lf_s("mboxname.step", "retry_write"),
                   lf_s("sys.path", newfname));
        goto done;
    }

    if (fdatasync(newfd)) {
        r = IMAP_IOERROR;
        xsyslog_ev(LOG_ERR, "mboxname.counters.write.failed",
                   lf_s("mboxname.step", "fdatasync"),
                   lf_s("sys.path", newfname));
        goto done;
    }

    close(newfd);
    newfd = -1;

    if (cyrus_rename(newfname, fname)) {
        r = IMAP_IOERROR;
        xsyslog_ev(LOG_ERR, "mboxname.counters.write.failed",
                   lf_s("mboxname.step", "rename"),
                   lf_s("old.sys.path", newfname),
                   lf_s("sys.path", fname));
        goto done;
    }

 done:
    if (newfd != -1) close(newfd);
    if (fd != -1) {
        lock_unlock(fd, fname);
        close(fd);
    }

    return r;
}

static int mboxname_unload_counters(int fd)
{
    lock_unlock(fd, NULL);
    close(fd);
    return 0;
}

static int mboxname_read_fcounters(const char *fname, struct mboxname_counters *vals)
{
    int r = 0;
    struct stat sbuf;
    const char *base = NULL;
    size_t len = 0;
    int fd = -1;

    memset(vals, 0, sizeof(struct mboxname_counters));

    fd = open(fname, O_RDONLY);
    if (fd < 0) goto done;

    if (fstat(fd, &sbuf)) {
        xsyslog_ev(LOG_ERR, "mboxname.counters.read.failed",
                   lf_s("mboxname.step", "fstat"),
                   lf_s("sys.path", fname));
        r = IMAP_IOERROR;
        goto done;
    }

    if (sbuf.st_size >= 8) {
        map_refresh(fd, 1, &base, &len, sbuf.st_size, "counters", fname);
        if (len >= 8)
            r = mboxname_buf_to_counters(base, len, vals);
        map_free(&base, &len);
    }

 done:
    if (fd != -1) close(fd);
    return r;
}

EXPORTED int mboxname_read_counters(const char *mboxname, struct mboxname_counters *vals)
{
    mbname_t *mbname = mbname_from_intname(mboxname);
    char *fname = mboxname_conf_getpath(mbname, "counters");

    int r = mboxname_read_fcounters(fname, vals);

    free(fname);
    mbname_free(&mbname);

    return r;
}

enum domodseq { MBOXMODSEQ, QUOTAMODSEQ, RACLMODSEQ };

static modseq_t mboxname_domodseq(const char *fname,
                                  const char *mboxname,
                                  modseq_t last,
                                  enum domodseq domodseq,
                                  int mbtype,   // for MBOXMODSEQ
                                  int flags,    // for MBOXMODSEQ
                                  modseq_t add)
{
    struct mboxname_counters counters;
    struct mboxname_counters oldcounters;
    modseq_t *typemodseqp = NULL;
    modseq_t *foldersmodseqp = NULL;
    int fd = -1;
    int dofolder = flags & MBOXMODSEQ_ISFOLDER;
    int isdelete = flags & MBOXMODSEQ_ISDELETE;

    if (!config_getswitch(IMAPOPT_CONVERSATIONS))
        return last + add;

    /* XXX error handling */
    if (mboxname_load_fcounters(fname, &counters, &fd))
        return last + add;

    oldcounters = counters;

    if (domodseq == MBOXMODSEQ) {
        if (mboxname_isaddressbookmailbox(mboxname, mbtype)) {
            typemodseqp = isdelete ?
                &counters.carddavdeletedmodseq :
                &counters.carddavmodseq;
            foldersmodseqp = isdelete ?
                &counters.carddavfoldersdeletedmodseq :
                &counters.carddavfoldersmodseq;
        }
        else if (mboxname_iscalendarmailbox(mboxname, mbtype)) {
            typemodseqp = isdelete ?
                &counters.caldavdeletedmodseq :
                &counters.caldavmodseq;
            foldersmodseqp = isdelete ?
                &counters.caldavfoldersdeletedmodseq :
                &counters.caldavfoldersmodseq;
        }
        else if (mboxname_isnotesmailbox(mboxname, mbtype)) {
            typemodseqp = isdelete ?
                &counters.notesdeletedmodseq :
                &counters.notesmodseq;
            foldersmodseqp = isdelete ?
                &counters.notesfoldersdeletedmodseq :
                &counters.notesfoldersmodseq;
        }
        else if (mboxname_issubmissionmailbox(mboxname, mbtype)) {
            typemodseqp = isdelete ?
                &counters.submissiondeletedmodseq :
                &counters.submissionmodseq;
            foldersmodseqp = isdelete ?
                &counters.submissionfoldersdeletedmodseq :
                &counters.submissionfoldersmodseq;
        }
        else if (mboxname_isdavnotificationsmailbox(mboxname, mbtype)) {
            typemodseqp = isdelete ?
                &counters.davnotificationdeletedmodseq :
                &counters.davnotificationmodseq;
            foldersmodseqp = isdelete ?
                &counters.davnotificationfoldersdeletedmodseq :
                &counters.davnotificationfoldersmodseq;
        }
        else if (mboxname_isjmapnotificationsmailbox(mboxname, mbtype)) {
            typemodseqp = isdelete ?
                &counters.jmapnotificationdeletedmodseq :
                &counters.jmapnotificationmodseq;
            foldersmodseqp = isdelete ?
                &counters.jmapnotificationfoldersdeletedmodseq :
                &counters.jmapnotificationfoldersmodseq;
        }
        else if (mboxname_issievemailbox(mboxname, mbtype)) {
            typemodseqp = isdelete ?
                &counters.sievedeletedmodseq :
                &counters.sievemodseq;
            foldersmodseqp = isdelete ?
                &counters.sievefoldersdeletedmodseq :
                &counters.sievefoldersmodseq;
        }
        else {
            typemodseqp = isdelete ?
                &counters.maildeletedmodseq :
                &counters.mailmodseq;
            foldersmodseqp = isdelete ?
                &counters.mailfoldersdeletedmodseq :
                &counters.mailfoldersmodseq;
        }
    }
    else if (domodseq == QUOTAMODSEQ) {
        typemodseqp = &counters.quotamodseq;
        dofolder = 0;
    }
    else if (domodseq == RACLMODSEQ) {
        typemodseqp = &counters.raclmodseq;
        dofolder = 0;
    }

    /* make sure all counters are at least the old value */
    if (counters.highestmodseq < last)
        counters.highestmodseq = last;
    if (*typemodseqp < last)
        *typemodseqp = last;
    if (dofolder && *foldersmodseqp < last)
        *foldersmodseqp = last;

    /* if adding, bring all counters up to the overall highest modseq */
    if (add) {
        counters.highestmodseq += add;
        *typemodseqp = counters.highestmodseq;
        if (dofolder) *foldersmodseqp = counters.highestmodseq;
    }

    if (memcmp(&counters, &oldcounters, sizeof(struct mboxname_counters)))
        mboxname_set_fcounters(fname, &counters, fd);
    else
        mboxname_unload_counters(fd);

    return counters.highestmodseq;
}

static void mboxname_assert_canadd(const mbname_t *mbname)
{
    const char *userid = mbname_userid(mbname);
    assert(!user_isreplicaonly(userid));
}

EXPORTED modseq_t mboxname_nextmodseq(const char *mboxname, modseq_t last, int mbtype, int flags)
{
    mbname_t *mbname = mbname_from_intname(mboxname);
    mboxname_assert_canadd(mbname);
    char *fname = mboxname_conf_getpath(mbname, "counters");

    modseq_t modseq = mboxname_domodseq(fname, mboxname, last, MBOXMODSEQ, mbtype, flags, 1);

    free(fname);
    mbname_free(&mbname);

    return modseq;
}

EXPORTED modseq_t mboxname_setmodseq(const char *mboxname, modseq_t last, int mbtype, int flags)
{
    mbname_t *mbname = mbname_from_intname(mboxname);
    char *fname = mboxname_conf_getpath(mbname, "counters");

    modseq_t modseq = mboxname_domodseq(fname, mboxname, last, MBOXMODSEQ, mbtype, flags, 0);

    free(fname);
    mbname_free(&mbname);

    return modseq;
}

EXPORTED modseq_t mboxname_readquotamodseq(const char *mboxname)
{
    struct mboxname_counters counters;

    if (!config_getswitch(IMAPOPT_CONVERSATIONS))
        return 0;

    mbname_t *mbname = mbname_from_intname(mboxname);
    char *fname = mboxname_conf_getpath(mbname, "counters");

    int r = mboxname_read_fcounters(fname, &counters);

    free(fname);
    mbname_free(&mbname);

    if (r) return 0;
    return counters.quotamodseq;
}

EXPORTED modseq_t mboxname_nextquotamodseq(const char *mboxname, modseq_t last)
{
    mbname_t *mbname = mbname_from_intname(mboxname);
    mboxname_assert_canadd(mbname);
    char *fname = mboxname_conf_getpath(mbname, "counters");

    modseq_t modseq = mboxname_domodseq(fname, mboxname, last, QUOTAMODSEQ, 0, 0, 1);

    free(fname);
    mbname_free(&mbname);

    return modseq;
}

EXPORTED modseq_t mboxname_setquotamodseq(const char *mboxname, modseq_t last)
{
    mbname_t *mbname = mbname_from_intname(mboxname);
    char *fname = mboxname_conf_getpath(mbname, "counters");

    modseq_t modseq = mboxname_domodseq(fname, mboxname, last, QUOTAMODSEQ, 0, 0, 0);

    free(fname);
    mbname_free(&mbname);

    return modseq;
}

EXPORTED modseq_t mboxname_readraclmodseq(const char *mboxname)
{
    struct mboxname_counters counters;

    if (!config_getswitch(IMAPOPT_CONVERSATIONS))
        return 0;

    if (!mboxname_isusermailbox(mboxname, /*isinbox*/1))
        return 0;  // raclmodseq is only defined on user inboxes

    mbname_t *mbname = mbname_from_intname(mboxname);
    char *fname = mboxname_conf_getpath(mbname, "counters");

    int r = mboxname_read_fcounters(fname, &counters);

    free(fname);
    mbname_free(&mbname);

    if (r) return 0;
    return counters.raclmodseq;
}

EXPORTED modseq_t mboxname_nextraclmodseq(const char *mboxname, modseq_t last)
{
    mbname_t *mbname = mbname_from_intname(mboxname);
    mboxname_assert_canadd(mbname);
    char *fname = mboxname_conf_getpath(mbname, "counters");

    modseq_t modseq = mboxname_domodseq(fname, mboxname, last, RACLMODSEQ, 0, 0, 1);

    free(fname);
    mbname_free(&mbname);

    return modseq;
}

EXPORTED modseq_t mboxname_setraclmodseq(const char *mboxname, modseq_t last)
{
    mbname_t *mbname = mbname_from_intname(mboxname);
    char *fname = mboxname_conf_getpath(mbname, "counters");

    modseq_t modseq = mboxname_domodseq(fname, mboxname, last, RACLMODSEQ, 0, 0, 0);

    free(fname);
    mbname_free(&mbname);

    return modseq;
}

EXPORTED uint32_t mboxname_readuidvalidity(const char *mboxname)
{
    if (!config_getswitch(IMAPOPT_CONVERSATIONS))
        return 0;

    struct mboxname_counters counters;
    mbname_t *mbname = mbname_from_intname(mboxname);
    char *fname = mboxname_conf_getpath(mbname, "counters");

    int r = mboxname_read_counters(mboxname, &counters);

    free(fname);
    mbname_free(&mbname);

    if (r) return 0;
    return counters.uidvalidity;
}

EXPORTED uint32_t mboxname_nextuidvalidity(const char *mboxname, uint32_t last)
{
    if (!config_getswitch(IMAPOPT_CONVERSATIONS))
        return last + 1;

    struct mboxname_counters counters;
    int fd = -1;
    mbname_t *mbname = mbname_from_intname(mboxname);
    mboxname_assert_canadd(mbname);
    char *fname = mboxname_conf_getpath(mbname, "counters");

    /* XXX error handling */
    if (mboxname_load_fcounters(fname, &counters, &fd)) {
        counters.uidvalidity = last + 1;
        goto done;
    }

    if (counters.uidvalidity < last)
        counters.uidvalidity = last;

    counters.uidvalidity++;

    /* always set, because we always increased */
    mboxname_set_fcounters(fname, &counters, fd);

 done:
    free(fname);
    mbname_free(&mbname);

    return counters.uidvalidity;
}

EXPORTED uint32_t mboxname_setuidvalidity(const char *mboxname, uint32_t val)
{
    if (!config_getswitch(IMAPOPT_CONVERSATIONS))
        return val;

    struct mboxname_counters counters;
    int fd = -1;
    int dirty = 0;
    mbname_t *mbname = mbname_from_intname(mboxname);
    char *fname = mboxname_conf_getpath(mbname, "counters");

    if (mboxname_load_fcounters(fname, &counters, &fd)) {
        counters.uidvalidity = val;
        goto done;
    }

    if (counters.uidvalidity < val) {
        counters.uidvalidity = val;
        dirty = 1;
    }

    if (dirty)
        mboxname_set_fcounters(fname, &counters, fd);
    else
        mboxname_unload_counters(fd);

 done:
    free(fname);
    mbname_free(&mbname);

    return val;
}

EXPORTED void mboxname_zero_counters(const char *mboxname)
{
    if (!config_getswitch(IMAPOPT_CONVERSATIONS))
        return;

    struct mboxname_counters counters;
    int fd = -1;
    mbname_t *mbname = mbname_from_intname(mboxname);
    mboxname_assert_canadd(mbname);
    char *fname = mboxname_conf_getpath(mbname, "counters");

    /* XXX error handling */
    if (mboxname_load_fcounters(fname, &counters, &fd))
        goto done;

    memset(&counters, 0, sizeof(struct mboxname_counters));

    /* all zeroed out! */
    mboxname_set_fcounters(fname, &counters, fd);

 done:
    free(fname);
    mbname_free(&mbname);
}

EXPORTED char *mboxname_common_ancestor(const char *mboxname1, const char *mboxname2)
{
    mbname_t *mbname1 = mbname_from_intname(mboxname1);
    mbname_t *mbname2 = mbname_from_intname(mboxname2);
    char *ancestor = NULL;

    if (!mbname_same_userid(mbname1, mbname2))
        goto done;

    const strarray_t *boxes1 = mbname_boxes(mbname1);
    const strarray_t *boxes2 = mbname_boxes(mbname2);
    int len = boxes1->count < boxes2->count ? boxes1->count : boxes2->count;
    int i;
    for (i = 0; i < len - 1; i++) {
        if (strcmp(strarray_nth(boxes1, i), strarray_nth(boxes2, i)))
            break;
    }
    if (i > 0) {
        mbname_truncate_boxes(mbname1, i);
        ancestor = xstrdup(mbname_intname(mbname1));
    }

done:
    mbname_free(&mbname1);
    mbname_free(&mbname2);
    return ancestor;
}

EXPORTED void logfmt_push_mbname(struct logfmt *lf,
                                 const char *key,
                                 const mbname_t *mbname)
{
    if (!admin_namespace) mboxname_get_adminnamespace();

    if (!key) key = "mbox.name";

    if (!mbname) {
        /* logging shouldn't be the thing that crashes us */
        logfmt_push(lf, key, NULL);
        return;
    }

    logfmt_push(lf, key, mbname_extname(mbname, admin_namespace, NULL));
}

EXPORTED void logfmt_arg_mbname(struct logfmt *lf,
                                const char *key,
                                const void *value)
{
    logfmt_push_mbname(lf, key, (const mbname_t *) value);
}

EXPORTED void logfmt_push_intname(struct logfmt *lf,
                                  const char *key,
                                  const char *intname)
{
    mbname_t *mbname = NULL;

    if (!intname) {
        /* logging shouldn't be the thing that crashes us */
        logfmt_push(lf, key ? key : "mbox.name", NULL);
        return;
    }

    mbname = mbname_from_intname(intname);
    logfmt_push_mbname(lf, key, mbname);
    mbname_free(&mbname);
}

EXPORTED void logfmt_arg_intname(struct logfmt *lf,
                                 const char *key,
                                 const void *value)
{
    logfmt_push_intname(lf, key, (const char *) value);
}
