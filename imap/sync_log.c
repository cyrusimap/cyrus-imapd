/* sync_log.c - Cyrus synchronization logging functions */
/* SPDX-License-Identifier: BSD-3-Clause-CMU */
/* See COPYING file at the root of the distribution for more details. */

/* YYY Need better quoting for obscure filenames: use literals? */

#include <config.h>

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#include <stdarg.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sysexits.h>
#include <syslog.h>
#include <errno.h>

#include "assert.h"
#include "command.h"
#include "sync_log.h"
#include "global.h"
#include "cyr_lock.h"
#include "mailbox.h"
#include "retry.h"
#include "util.h"
#include "xmalloc.h"
#include "xstrlcpy.h"
#include "xunlink.h"

/* generated headers are not necessarily in current directory */
#include "imap/imap_err.h"

static int sync_log_suppressed = 0;
static strarray_t *channels = NULL;
static strarray_t *unsuppressable = NULL;

static struct buf *rightnow_log = NULL;

static int sync_log_initialized = 0;

static void done_cb(void *rock __attribute__((unused))) {
    sync_log_done();
}

static void init_internal() {
    if (!sync_log_initialized) {
        sync_log_init();
        cyrus_modules_add(done_cb, NULL);
    }
}

EXPORTED void sync_log_init(void)
{
    const char *conf;
    int i;

    /* sync_log_init() may be called more than once */
    if (channels) strarray_free(channels);

    conf = config_getstring(IMAPOPT_SYNC_LOG_CHANNELS);
    if (!conf) conf = "\"\"";
    channels = strarray_split(conf, " ", 0);
    /*
     * The sysadmin can specify "" in the value of sync_log_channels to
     * mean the default channel name - this will be useful for sysadmins
     * who want to start using a sync log channel for squatter but who
     * have been using the default sync log channel for sync_client.
     */
    i = strarray_find(channels, "\"\"", 0);
    if (i >= 0)
        strarray_set(channels, i, NULL);

    strarray_free(unsuppressable);
    unsuppressable = NULL;
    conf = config_getstring(IMAPOPT_SYNC_LOG_UNSUPPRESSABLE_CHANNELS);
    if (conf) {
        unsuppressable = strarray_split(conf, " ", 0);
        i = strarray_find(unsuppressable, "\"\"", 0);
        if (i >= 0)
            strarray_set(unsuppressable, i, NULL);
    }

    conf = config_getstring(IMAPOPT_SYNC_RIGHTNOW_CHANNEL);
    if (conf) {
        rightnow_log = buf_new();
    }

    sync_log_initialized = 1;
}

EXPORTED void sync_log_suppress(void)
{
    sync_log_suppressed = 1;
}

EXPORTED void sync_log_done(void)
{
    sync_log_reset();
    if (rightnow_log) {
        buf_destroy(rightnow_log);
        rightnow_log = NULL;
    }

    strarray_free(channels);
    channels = NULL;

    strarray_free(unsuppressable);
    unsuppressable = NULL;

    sync_log_initialized = 0;
}

static char *sync_log_fname(const char *channel)
{
    static char buf[MAX_MAILBOX_PATH];

    if (channel)
        snprintf(buf, MAX_MAILBOX_PATH,
                 "%s/sync/%s/log", config_dir, channel);
    else
        snprintf(buf, MAX_MAILBOX_PATH,
                 "%s/sync/log", config_dir);

    return buf;
}

static int sync_log_enabled(const char *channel)
{
    if (!config_getswitch(IMAPOPT_SYNC_LOG))
        return 0;       /* entire mechanism is disabled */
    if (!sync_log_suppressed)
        return 1;       /* _suppress() wasn't called */
    if (unsuppressable && strarray_contains(unsuppressable, channel))
        return 1;       /* channel is unsuppressable */
    return 0;           /* suppressed */
}

static void sync_log_base(const char *channel, const char *string)
{
    int fd = -1;
    struct stat sbuffile, sbuffd;
    int retries = 0;
    const char *fname;

    fname = sync_log_fname(channel);

    while (retries++ < SYNC_LOG_RETRIES) {
        fd = open(fname, O_WRONLY|O_APPEND|O_CREAT, 0640);
        if (fd < 0 && errno == ENOENT) {
            if (!cyrus_mkdir(fname, 0755)) {
                fd = open(fname, O_WRONLY|O_APPEND|O_CREAT, 0640);
            }
        }
        if (fd < 0) {
            xsyslog_ev(LOG_ERR, "sync.log.write.failed",
                       lf_s("sys.path", fname),
                       lf_s("sync.step", "open"));
            return;
        }

        if (lock_blocking(fd, fname) == -1) {
            xsyslog_ev(LOG_ERR, "sync.log.write.failed",
                       lf_s("sys.path", fname),
                       lf_s("sync.step", "lock"),
                       lf_s("sync.log.entry", string));
            xclose(fd);
            return;
        }

        /* Check that the file wasn't renamed after it was opened above */
        if ((fstat(fd, &sbuffd) == 0) &&
            (stat(fname, &sbuffile) == 0) &&
            (sbuffd.st_ino == sbuffile.st_ino))
            break;

        lock_unlock(fd, fname);
        xclose(fd);
    }
    if (retries >= SYNC_LOG_RETRIES) {
        xclose(fd);
        xsyslog_ev(LOG_ERR, "sync.log.write.failed",
                   lf_s("sys.path", fname),
                   lf_s("sync.step", "lock"),
                   lf_s("sync.log.entry", string),
                   lf_d("sync.tries", retries));
        return;
    }

    if (retry_write(fd, string, strlen(string)) < 0)
        xsyslog_ev(LOG_ERR, "sync.log.write.failed",
                   lf_s("sys.path", fname),
                   lf_s("sync.step", "write"),
                   lf_s("sync.log.entry", string));

    (void)fsync(fd); /* paranoia */
    lock_unlock(fd, fname);
    xclose(fd);
}

EXPORTED struct buf *sync_log_rightnow_buf()
{
    if (!channels) return NULL;
    if (!rightnow_log) return NULL;
    if (!buf_len(rightnow_log)) return NULL;
    return rightnow_log;
}

EXPORTED void sync_log_reset()
{
    if (!channels) return;
    if (!rightnow_log) return;
    if (!buf_len(rightnow_log)) return;
    xsyslog_ev(LOG_NOTICE, "sync.rightnow.leaked",
               lf_buf("sync.log.entry", rightnow_log));
    buf_reset(rightnow_log);
}

static const char *sync_quote_name(const char *name)
{
    static char buf[MAX_MAILBOX_BUFFER+3]; /* "x2 plus \0 */
    char c;
    int src;
    int dst = 0;
    int need_quote = 0;

    /* initial quote */
    buf[dst++] = '"';

    /* degenerate case - no name is the empty string, quote it */
    if (!name || !*name) {
        need_quote = 1;
        goto end;
    }

    for (src = 0; name[src]; src++) {
        c = name[src];
        if ((c == '\r') || (c == '\n'))
            fatal("Illegal line break in folder name", EX_IOERR);

        /* quoteable characters */
        if ((c == '\\') || (c == '\"') || (c == '{') || (c == '}')) {
            need_quote = 1;
            buf[dst++] = '\\';
        }

        /* non-atom characters */
        else if ((c == ' ') || (c == '\t') || (c == '(') || (c == ')')) {
            need_quote = 1;
        }

        buf[dst++] = c;

        if (dst > MAX_MAILBOX_BUFFER)
            fatal("word too long", EX_IOERR);
    }

end:
    if (need_quote) {
        buf[dst++] = '\"';
        buf[dst] = '\0';
        return buf;
    }
    else {
        buf[dst] = '\0';
        return buf + 1; /* skip initial quote */
    }
}

#define BUFSIZE 4096

static char *va_format(const char *fmt, va_list ap)
{
    static char buf[BUFSIZE+1];
    size_t len;
    int ival;
    const char *sval;
    const char *p;

    for (len = 0, p = fmt; *p && len < BUFSIZE; p++) {
        if (*p != '%') {
            buf[len++] = *p;
            continue;
        }
        switch (*++p) {
        case 'd':
            ival = va_arg(ap, int);
            len += snprintf(buf+len, BUFSIZE-len, "%d", ival);
            break;
        case 's':
            sval = va_arg(ap, const char *);
            sval = sync_quote_name(sval);
            strlcpy(buf+len, sval, BUFSIZE-len);
            len += strlen(sval);
            break;
        default:
            buf[len++] = *p;
            break;
        }
    }

    if (buf[len-1] != '\n') buf[len++] = '\n';
    buf[len] = '\0';

    return buf;
}

EXPORTED void sync_log(const char *fmt, ...)
{
    va_list ap;
    const char *val;
    int i;

    init_internal();

    if (!channels) return;

    va_start(ap, fmt);
    val = va_format(fmt, ap);
    va_end(ap);

    if (rightnow_log)
        buf_appendcstr(rightnow_log, val);

    for (i = 0 ; i < channels->count ; i++) {
        const char *channel = channels->data[i];
        if (sync_log_enabled(channel))
            sync_log_base(channel, val);
    }
}

EXPORTED void sync_log_channel(const char *channel, const char *fmt, ...)
{
    va_list ap;
    const char *val;

    init_internal();

    va_start(ap, fmt);
    val = va_format(fmt, ap);
    va_end(ap);

    sync_log_base(channel, val);
}

/*
 * Read-side sync log code
 */
struct sync_log_reader
{
    /*
     * This object works in four modes:
     *
     * - initialised with a sync log channel
     *      - standard mode used by sync_client
     *      - slr->log_file != NULL
     *      - slr->work_file is the name of a rename()d
     *        file that needs to be unlink()ed.
     *      - slr->content_buf is empty
     *
     * - initialised with a saved file name
     *      - used by the sync_client -f option
     *      - slr->log_file = NULL
     *      - slr->work_file is the file given us by the user
     *        which it's important that we do not unlink()
     *      - slr->content_buf is empty
     *
     * - initialised with a file descriptor
     *      - slr->log_file = NULL
     *      - slr->work_file = NULL
     *      - slr->fd is a file descriptor, probably stdin,
     *        and possibly a pipe
     *      - slr->content_buf is empty
     *      - we cannot unlink() anything even if we wanted to.
     *
     * - initialised with the content of a file
     *      - slr->log_file = NULL
     *      - slr->work_file = NULL
     *      - slr->content_buf has a length
     *      - we cannot unlink() anything even if we wanted to.
     */
    char *log_file;
    char *work_file;
    int fd;
    int fd_is_ours;
    struct protstream *input;
    struct buf type;
    struct buf arg1;
    struct buf arg2;
    struct buf contentbuf;
};

static sync_log_reader_t *sync_log_reader_alloc(void)
{
    sync_log_reader_t *slr = xzmalloc(sizeof(sync_log_reader_t));
    slr->fd = -1;
    return slr;
}

/*
 * Create a sync log reader object which will read from the given sync log
 * channel 'channel'.  The channel may be NULL for the default channel.
 * Returns a new object which must be freed with sync_log_reader_free().
 * Does not return NULL.
 */
EXPORTED sync_log_reader_t *sync_log_reader_create_with_channel(const char *channel)
{
    sync_log_reader_t *slr = sync_log_reader_alloc();
    struct buf buf = BUF_INITIALIZER;

    slr->log_file = xstrdup(sync_log_fname(channel));

    /* Create a work log filename.  We will process this
     * first if it exists */
    buf_printf(&buf, "%s-run", slr->log_file);
    slr->work_file = buf_release(&buf);

    return slr;
}

/*
 * Create a sync log reader object which will read from the given file
 * 'filename'.  Returns a new object which must be freed with
 * sync_log_reader_free().  Does not return NULL.
 */
EXPORTED sync_log_reader_t *sync_log_reader_create_with_filename(const char *filename)
{
    sync_log_reader_t *slr = sync_log_reader_alloc();
    slr->work_file = xstrdup(filename);
    /* slr->log_file remain NULL, which matters later */
    return slr;
}

EXPORTED sync_log_reader_t *sync_log_reader_create_with_content(const char *content)
{
    sync_log_reader_t *slr = sync_log_reader_alloc();
    buf_init_ro_cstr(&slr->contentbuf, content);
    return slr;
}

/*
 * Create a sync log reader object which will read from the given file
 * descriptor 'fd'.  The file descriptor must be open for reading and
 * is not closed.  Returns a new object which must be freed with
 * sync_log_reader_free().  Does not return NULL.
 */
EXPORTED sync_log_reader_t *sync_log_reader_create_with_fd(int fd)
{
    sync_log_reader_t *slr = sync_log_reader_alloc();
    slr->fd = fd;
    slr->fd_is_ours = 0;
    /* slr->log_file remain NULL, which matters later */
    return slr;
}

/*
 * Free a sync log reader object.
 */
EXPORTED void sync_log_reader_free(sync_log_reader_t *slr)
{
    if (!slr) return;
    if (slr->input) prot_free(slr->input);
    if (slr->fd_is_ours && slr->fd >= 0) close(slr->fd);
    free(slr->log_file);
    free(slr->work_file);
    buf_free(&slr->type);
    buf_free(&slr->arg1);
    buf_free(&slr->arg2);
    buf_free(&slr->contentbuf);
    free(slr);
}

/*
 * Overlapping readers can't lose each other's entries, because a name only
 * stops pointing at a file while the process changing it holds that file's
 * lock.  Once we have the lock and have checked the name, it can't change
 * under us.
 *
 * Locks 'fd' and returns 1 if 'fname' is still the same file, 0 if it isn't,
 * or -1 if the lock failed.  The lock is held on return unless it failed.
 */
static int lock_if_current(int fd, const char *fname)
{
    struct stat fdstat, filestat;

    if (lock_blocking(fd, fname) < 0) return -1;

    return !fstat(fd, &fdstat)
        && !stat(fname, &filestat)
        && fdstat.st_ino == filestat.st_ino;
}

/*
 * Rename the channel's log file to the work file, unless there's already a
 * work file to finish.  Returns zero if there should now be a work file,
 * IMAP_AGAIN if there's nothing to read, or an IMAP error code on failure.
 */
static int sync_log_reader_rotate(sync_log_reader_t *slr)
{
    struct stat sbuf;
    int r = 0;

    int fd = open(slr->log_file, O_RDWR, 0);
    if (fd < 0) {
        if (errno == ENOENT)
            return IMAP_AGAIN;  /* no problem, try again later */
        xsyslog_ev(LOG_ERR, "sync.log.read.failed",
                   lf_s("sys.path", slr->log_file),
                   lf_s("sync.step", "open"));
        return IMAP_IOERROR;
    }

    int current = lock_if_current(fd, slr->log_file);
    if (current < 0) {
        xsyslog_ev(LOG_ERR, "sync.log.read.failed",
                   lf_s("sys.path", slr->log_file),
                   lf_s("sync.step", "lock"));
        r = IMAP_IOERROR;
    }
    else if (!current) {
        /* another reader has just taken it */
        r = IMAP_AGAIN;
    }
    /* A work file only ever comes from renaming the log file, which we have
     * locked, so one can't appear between this check and the rename */
    else if (stat(slr->work_file, &sbuf) < 0
             && cyrus_rename(slr->log_file, slr->work_file) < 0) {
        xsyslog_ev(LOG_ERR, "sync.log.read.failed",
                   lf_s("old.sys.path", slr->log_file),
                   lf_s("sys.path", slr->work_file),
                   lf_s("sync.step", "rename"));
        r = IMAP_IOERROR;
    }

    /* Writers waiting for the lock won't write to this file, but they need
     * the lock to notice that the name has changed */
    if (current >= 0) lock_unlock(fd, slr->log_file);
    close(fd);
    return r;
}

/*
 * Begin reading a sync log file.  If the reader is reading from a
 * channel, rename the current log file so it will not be appended to by
 * the write side code, and open the file. Otherwise, just open the file
 * (note this is still necessary even when the reader is reading from a
 * file descriptor).
 *
 * When sync_log_reader_begin() returns success, you should loop calling
 * sync_log_reader_getitem() and handling the items, until it returns
 * EOF, and then call sync_log_reader_end().
 *
 * Returns zero on success, IMAP_AGAIN if reading from a channel and
 * there is no current log file, or an IMAP error code on failure.
 */
EXPORTED int sync_log_reader_begin(sync_log_reader_t *slr)
{
    struct stat sbuf;
    int r;

    if (slr->input) {
        r = sync_log_reader_end(slr);
        if (r) return r;
    }

    if (buf_len(&slr->contentbuf)) {
        slr->input = prot_readmap(buf_base(&slr->contentbuf), buf_len(&slr->contentbuf));
        return 0;
    }

    if (stat(slr->work_file, &sbuf) == 0) {
        /* Existing work log file - process this first */
        xsyslog_ev(LOG_NOTICE, "sync.log.reprocessing",
                   lf_s("sys.path", slr->work_file));
    }
    else if (!slr->log_file) {
        xsyslog_ev(LOG_ERR, "sync.log.filename.missing");
        return IMAP_IOERROR;
    }
    else {
        r = sync_log_reader_rotate(slr);
        if (r) return r;
    }

    if (slr->fd < 0) {
        int fd = open(slr->work_file, O_RDWR, 0);
        if (fd < 0) {
            if (errno == ENOENT && slr->log_file)
                return IMAP_AGAIN;  /* another reader has just finished it */
            xsyslog_ev(LOG_ERR, "sync.log.read.failed",
                       lf_s("sys.path", slr->work_file),
                       lf_s("sync.step", "open"));
            return IMAP_IOERROR;
        }

        if (lock_blocking(fd, slr->work_file) < 0) {
            xsyslog_ev(LOG_ERR, "sync.log.read.failed",
                       lf_s("sys.path", slr->work_file),
                       lf_s("sync.step", "lock"));
            close(fd);
            return IMAP_IOERROR;
        }

        slr->fd = fd;
        slr->fd_is_ours = 1;

        /* We renamed this under its lock, so no writer is still writing to
         * it.  Lock and unlock anyway, in case something renamed it without
         * the lock. */
        lock_unlock(slr->fd, slr->work_file);
    }

    slr->input = prot_new(slr->fd, /*write*/0);

    return 0;
}

EXPORTED const char *sync_log_reader_get_file_name(const sync_log_reader_t *slr)
{
    return slr->work_file;
}

/*
 * Finish reading a sync log file.  Closes the file (and, if the reader
 * is reading from a channel, unlinks the work file and prepares for the
 * next file).  Returns 0 on success or an IMAP error code on failure.
 */
EXPORTED int sync_log_reader_end(sync_log_reader_t *slr)
{
    int r = 0;

    if (!slr->input)
        return 0;

    prot_free(slr->input);
    slr->input = NULL;

    /* We were initialised with a sync log channel, whose log file was
     * renamed to the work file.  Now that we're done with it we can unlink
     * it, unless another reader already has and the name now belongs to a
     * newer one. */
    if (slr->log_file && slr->fd >= 0) {
        int current = lock_if_current(slr->fd, slr->work_file);

        if (current < 0) {
            xsyslog_ev(LOG_ERR, "sync.log.unlink.failed",
                       lf_s("sys.path", slr->work_file),
                       lf_s("sync.step", "lock"));
            r = IMAP_IOERROR;
        }
        else if (current && xunlink(slr->work_file) == -1) {
            xsyslog_ev(LOG_ERR, "sync.log.unlink.failed",
                       lf_s("sys.path", slr->work_file));
            r = IMAP_IOERROR;
        }
    }

    if (slr->fd_is_ours && slr->fd >= 0) {
        lock_unlock(slr->fd, slr->work_file);
        close(slr->fd);
        slr->fd = -1;
    }

    return r;
}

/*
 * Read a single log item from a sync log file.  The item will be
 * returned as three constant strings.  The first string is the type of
 * the item (e.g. "MAILBOX") and is always capitalised.  The second and
 * third strings are arguments.
 *
 * Returns 0 on success, EOF when the end of the file is reached, or an
 * IMAP error code on failure.
 */
EXPORTED int sync_log_reader_getitem(sync_log_reader_t *slr,
                                     const char *args[3])
{
    int c;
    const char *arg1s = NULL;
    const char *arg2s = NULL;

    if (!slr->input)
        return EOF;

    for (;;) {
        if ((c = getword(slr->input, &slr->type)) == EOF)
            return EOF;

        /* Ignore blank lines */
        if (c == '\r') c = prot_getc(slr->input);
        if (c == '\n')
            continue;

        if (c != ' ') {
            xsyslog_ev(LOG_ERR, "sync.log.entry.invalid",
                       lf_buf("sync.command", &slr->type),
                       lf_s("sync.reason", "no_space_after_command"));
            eatline(slr->input, c);
            continue;
        }

        if ((c = getastring(slr->input, 0, &slr->arg1)) == EOF) return EOF;
        arg1s = slr->arg1.s;

        arg2s = NULL;
        if (c == ' ') {
            if ((c = getastring(slr->input, 0, &slr->arg2)) == EOF) return EOF;
            arg2s = slr->arg2.s;
        }

        if (c == '\r') c = prot_getc(slr->input);
        if (c != '\n') {
            xsyslog_ev(LOG_ERR, "sync.log.entry.invalid",
                       lf_buf("sync.command", &slr->type),
                       lf_s("sync.reason", "trailing_garbage"));
            eatline(slr->input, c);
            continue;
        }

        break;
    }

    ucase(slr->type.s);
    args[0] = slr->type.s;
    args[1] = arg1s;
    args[2] = arg2s;
    return 0;
}
