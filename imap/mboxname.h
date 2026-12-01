/* mboxname.h - Mailbox list manipulation routines */
/* SPDX-License-Identifier: BSD-3-Clause-CMU */
/* See COPYING file at the root of the distribution for more details. */

#ifndef INCLUDED_MBOXNAME_H
#define INCLUDED_MBOXNAME_H

#include "auth.h"
#include "libconfig.h"
#include "logfmt.h"
#include "strarray.h"
#include "util.h"

#define MAX_NAMESPACE_PREFIX 40

/* placeholder character for '.' in mailboxnames */
#define DOTCHAR '^'

/* list of our namespaces */
enum { NAMESPACE_INBOX = 0,
       NAMESPACE_USER = 1,
       NAMESPACE_SHARED = 2 };

/* namespace option flags */
enum { NAMESPACE_OPTION_ADMIN = (1<<0),
       NAMESPACE_OPTION_UTF8  = (1<<1) };

/* categorise mailboxes */
enum { MBNAME_INBOX = 1,
       MBNAME_INBOXSUB = 2,
       MBNAME_ALTINBOX = 3,
       MBNAME_ALTPREFIX = 4,
       MBNAME_OWNER = 5,
       MBNAME_OTHERUSER = 6,
       MBNAME_SHARED = 7,
       MBNAME_OWNERDELETED = 8,
       MBNAME_OTHERDELETED = 9 };

/* structure holding server namespace info */
struct namespace {
    char hier_sep;
    u_char isutf8  : 1; /* are we using utf-8 mailbox names? */
    u_char isalt   : 1; /* are we using the alternate namespace? */
    u_char isadmin : 1; /* current user is an admin */
    char prefix[3][MAX_NAMESPACE_PREFIX+1];
    int accessible[3];
};

#define NAMESPACE_INITIALIZER { '.', 0, 0, 0,              \
                                { "INBOX.", "user.", "" }, \
                                { 0, 0, 0, } }

struct mboxlock {
    char *name;
    int lock_fd;
    int locktype;       /* LOCK_NONE or LOCK_SHARED or LOCK_EXCLUSIVE */
};

struct mbname_parts;

typedef struct mbname_parts mbname_t;

const char *mbname_userid(const mbname_t *mbname);
const char *mbname_jmapid_scope(const mbname_t *mbname);
const char *mbname_intname(const mbname_t *mbname);
const char *mbname_extname(const mbname_t *mbname, const struct namespace *ns, const char *userid);
int mbname_category(const mbname_t *mbname, const struct namespace *ns, const char *userid);
const char *mbname_category_prefix(int category, const struct namespace *ns);
const char *mbname_domain(const mbname_t *mbname);
const char *mbname_localpart(const mbname_t *mbname);
const strarray_t *mbname_boxes(const mbname_t *mbname);
time_t mbname_isdeleted(const mbname_t *mbname);
const char *mbname_recipient(const mbname_t *mbname, const struct namespace *ns);

mbname_t *mbname_from_userid(const char *userid);
mbname_t *mbname_from_localdom(const char *localpart, const char *domain);
mbname_t *mbname_from_intname(const char *intname);
mbname_t *mbname_from_extname(const char *extname, const struct namespace *ns, const char *userid);
mbname_t *mbname_from_extsub(const char *extsub, const struct namespace *ns, const char *userid);
mbname_t *mbname_from_recipient(const char *recip, const struct namespace *ns);
mbname_t *mbname_from_path(const char *path);
mbname_t *mbname_dup(const mbname_t *mbname);

void mbname_downcaseuser(mbname_t *mbname);
void mbname_set_localpart(mbname_t *mbname, const char *localpart);
void mbname_set_domain(mbname_t *mbname, const char *domain);
void mbname_set_isdeleted(mbname_t *mbname, time_t del);
void mbname_set_boxes(mbname_t *mbname, const strarray_t *boxes);
void mbname_push_boxes(mbname_t *mbname, const char *item);
char *mbname_pop_boxes(mbname_t *mbname); /* free it yourself punk */
void mbname_truncate_boxes(mbname_t *mbname, size_t len);
void mbname_free(mbname_t **mbnamep);

char *mboxname_from_external(const char *extname, const struct namespace *ns, const char *userid);

/**
 * The internal name for extname in exactly the normalization form it has.
 *
 * mboxname_from_external() resolves extname to the form an existing
 * mailbox has, or to NFC.  This is for a name that refers to something
 * other than a mailbox, such as a subscription that outlived its mailbox.
 *
 * @return the name, to be freed by the caller
 */
char *mboxname_from_external_exact(const char *extname,
                                   const struct namespace *ns,
                                   const char *userid);

/**
 * The external name by which the mailbox that extname finds is reported,
 * if it differs from extname only in normalization form.
 *
 * mbname_from_extname() finds a mailbox by any normalization form of
 * its name, and names a new mailbox in NFC (RFC 9755, Section 3), and
 * mbname_extname() reports a UTF-8 name in NFC.
 *
 * @return the name, to be freed by the caller, or NULL if extname
 *         already is the name reported
 */
char *mboxname_normalize_external(const char *extname,
                                  const struct namespace *ns,
                                  const char *userid);

char *mboxname_to_external(const char *intname, const struct namespace *ns, const char *userid);


/* namelocks in this namespace don't protect user data, so taking one
 * exclusively doesn't imply taking the shared $GLOBAL lock as well */
#define NOGLOBAL_LOCK_PREFIX "*N*"

int open_mboxlocks_exist(void);
int mboxname_lock(const char *mboxname, struct mboxlock **mboxlockptr,
                  int locktype);
void mboxname_release(struct mboxlock **mboxlockptr);
int mboxname_islocked(const char *mboxname);
int mboxname_run_with_lock(int (*cb)(void *), void *rock);

/* Create namespace based on config options. */
int mboxname_init_namespace(struct namespace *namespace, unsigned options);

struct namespace *mboxname_get_adminnamespace(void);

/* Return nonzero if 'userid' owns the (internal) mailbox 'name'. */
int mboxname_userownsmailbox(const char *userid, const char *name);

/*
 * If (internal) mailbox 'name' is a user's mailbox (optionally INBOX),
 * returns 1, otherwise returns 0.
 */
int mboxname_isusermailbox(const char *name, int isinbox);

int mboxname_isusertrash(const char *name);

/*
 * If (internal) mailbox 'name' is in the DELETED namespace.
 * If timestampp is not NULL, the delete timestamp encoded in
 * the name is parsed and filled in.
 * returns non-zero
 */
int mboxname_isdeletedmailbox(const char *name, time_t *timestampp);

/*
 * If (internal) mailbox ('name', 'mbtype') is a ('prefix', 'need_mbtype') mailbox
 * returns non-zero
 */
int mboxname_isa(const char *name, int mbtype,
                 enum imapopt prefix, int need_mbtype);

/*
 * If (internal) mailbox 'name' is a CALENDAR mailbox
 * returns non-zero
 */
#define mboxname_iscalendarmailbox(name, mbtype) \
    mboxname_isa(name, mbtype, IMAPOPT_CALENDARPREFIX, MBTYPE_CALENDAR)

/*
 * If (internal) mailbox 'name' is an ADDRESSBOOK mailbox
 * returns non-zero
 */
#define mboxname_isaddressbookmailbox(name, mbtype) \
    mboxname_isa(name, mbtype, IMAPOPT_ADDRESSBOOKPREFIX, MBTYPE_ADDRESSBOOK)

/*
 * If (internal) mailbox 'name' is a DAVDRIVE mailbox
 * returns non-zero
 */
#define mboxname_isdavdrivemailbox(name, mbtype) \
    mboxname_isa(name, mbtype, IMAPOPT_DAVDRIVEPREFIX, MBTYPE_COLLECTION)

/*
 * If (internal) mailbox 'name' is a DAVNOTIFICATIONS mailbox
 * returns non-zero
 */
#define mboxname_isdavnotificationsmailbox(name, mbtype) \
    mboxname_isa(name, mbtype, IMAPOPT_DAVNOTIFICATIONSPREFIX, MBTYPE_COLLECTION)

/* If (internal) mailbox is a user's top-level Notes mailbox,
 * returns non-zero
 */
#define mboxname_isnotesmailbox(name, mbtype) \
    mboxname_isa(name, mbtype, IMAPOPT_NOTESMAILBOX, MBTYPE_EMAIL)

/*
 * If (internal) mailbox 'name' is a user's #jmapsubmission mailbox
 * returns non-zero
 */
#define mboxname_issubmissionmailbox(name, mbtype) \
    mboxname_isa(name, mbtype, IMAPOPT_JMAPSUBMISSIONFOLDER, MBTYPE_JMAPSUBMIT)

/*
 * If (internal) mailbox 'name' is a user's #jmappushsubscription mailbox
 * returns non-zero
 */
#define mboxname_ispushsubscriptionmailbox(name, mbtype) \
    mboxname_isa(name, mbtype, IMAPOPT_JMAPPUSHSUBSCRIPTIONFOLDER, MBTYPE_JMAPPUSHSUB)

/*
 * If (internal) mailbox 'name' is a user's #jmap upload mailbox
 * returns non-zero
 */
#define mboxname_isjmapuploadmailbox(name, mbtype) \
    mboxname_isa(name, mbtype, IMAPOPT_JMAPUPLOADFOLDER, MBTYPE_COLLECTION)

/*
 * If (internal) mailbox 'name' is a user's #jmap notifications mailbox
 * returns non-zero
 */
#define mboxname_isjmapnotificationsmailbox(name, mbtype) \
    mboxname_isa(name, mbtype, IMAPOPT_JMAPNOTIFICATIONFOLDER, MBTYPE_JMAPNOTIFY)

/*
 * If (internal) mailbox 'name' is a user's #sieve mailbox
 * returns non-zero
 */
#define mboxname_issievemailbox(name, mbtype) \
    mboxname_isa(name, mbtype, IMAPOPT_SIEVE_FOLDER, MBTYPE_SIEVE)

/*
 * If (internal) mailbox 'name' is a user's non-IMAP mailbox
 * returns non-zero
 */
int mboxname_isnonimapmailbox(const char *name, int mbtype);

/*
 * If (internal) mailbox 'name' is a user's non-delivery mailbox
 * returns non-zero
 */
int mboxname_isnondeliverymailbox(const char *name, int mbtype);

/*
 * If (internal) mailbox 'name' is a user's \Scheduled mailbox
 * returns non-zero
 */
int mboxname_isscheduledmailbox(const char *name, int mbtype);

/*
 * If 'mbname' is a user's 'system' mailbox (toplevel non-IMAP)
 * returns non-zero
 */
int mbname_issystem(const mbname_t *mbname);

/* check if one mboxname is a parent or same as the other */
int mboxname_is_prefix(const char *longstr, const char *shortstr);
/* check if one mboxname contains the parent of the other mboxname */
int mboxname_contains_parent(const char *mboxname, const char *prev);
/* Return the internal mailbox name that is ancestor to mboxname1
 * and mboxname2. Return NULL for INBOX or different owners. */
char *mboxname_common_ancestor(const char *mboxname1, const char *mboxname2);

void mboxname_hash(char *buf, size_t buf_len,
                   const char *root,
                   const char *name) ;

void mboxname_id_hash(char *buf, size_t buf_len,
                      const char *root,
                      const char *id);

/*
 * Translate (internal) inboxname into corresponding userid,
 * and vice-versa.
 */
/* returns a malloc'd mailbox */
char *mboxname_to_userid(const char *mboxname);
char *mboxname_user_mbox(const char *userid, const char *subfolder);
char *mboxname_user_mbox_external(const char *userid, const char *extsubfolder);
char *mboxname_abook(const char *userid, const char *collection);
char *mboxname_cal(const char *userid, const char *collection);
char *mboxname_drive(const char *userid, const char *collection);

/*
 * Check whether two mboxnames have the same userid.
 */
int mbname_same_userid(const mbname_t *a, const mbname_t *b);
int mboxname_same_userid(const char *mboxname1, const char *mboxname2);


/*
 * Access files (or directories by leaving last parameter
 * zero) for a particular mailbox on partition.
 */
char *mboxname_datapath(const char *partition,
                        const char *mboxname,
                        const char *uniqueid,
                        unsigned long uid);

char *mboxname_archivepath(const char *partition,
                           const char *mboxname,
                           const char *uniqueid,
                           unsigned long uid);

char *mboxname_metapath(const char *partition,
                        const char *mboxname,
                        const char *uniqueid,
                        int metafile, int isnew);

char *mboxname_lockpath(const char *mboxname);
char *mboxname_lockpath_suffix(const char *mboxname, const char *suffix);

/* don't check the domain, the userid or the characters a name may hold:
 * for replaying a name that already exists */
#define MBOXNAME_POLICY_SKIP_IDENTITY (1<<0)
/* allow '!': the name has a domain prefix, so it can't be the separator */
#define MBOXNAME_POLICY_UNDER_DOMAIN (1<<1)

/* Return 0 if internal mailbox 'name' is legal */
int mboxname_policycheck(const char *name, int flags);

/* Return 0 if 'name' is legal as a single component.  Also rejects '^',
 * the internal spelling of '.' */
int mboxname_policycheck_component(const char *name, int flags);

/**
 * Check a domain: dot separated labels of lowercase letters, digits and
 * hyphens, with no empty label and no label starting or ending in '-'.
 *
 * @return 0 if valid, else IMAP_MAILBOX_BADNAME
 */
int mboxname_policycheck_domain(const char *domain);

/**
 * Check the localpart of a userid, as it is spelled in the userid rather
 * than in a mailbox name.  It must be a valid mailbox name component other
 * than "." or "..", with none of the characters that auth_canonifyid()
 * refuses.  "anyone" and "anonymous" are not rejected.
 *
 * @return 0 if valid, else IMAP_MAILBOX_BADNAME
 */
int mboxname_policycheck_localpart(const char *localpart);

/**
 * Check a userid: a localpart, optionally followed by '@' and a domain,
 * split at the last '@' as mbname_from_userid() does.
 *
 * @return 0 if valid, else IMAP_MAILBOX_BADNAME
 */
int mboxname_policycheck_userid(const char *userid);

void mboxname_todeleted(const char *name, char *result, int withtime);

/*
 * Given a writable buffer containing an internal mbox name,
 * convert that buffer in-place to be the name of the mbox'
 * parent (by truncating off the last component).
 * Returns 0 if no more truncation is possible, 1 otherwise.
 */
int mboxname_make_parent(char *namebuf);


char *mboxname_conf_getpath(const mbname_t *mbname,
                            const char *suffix);
char *mboxname_conf_getpath_legacy(const mbname_t *mbname, const char *suffix);
char *mboxid_conf_getpath(const char *mboxid, const char *suffix);

/* ======================== COUNTERS ==================== */

struct mboxname_counters {
    uint32_t generation;
    uint32_t version;
    modseq_t highestmodseq;
    modseq_t mailmodseq;
    modseq_t caldavmodseq;
    modseq_t carddavmodseq;
    modseq_t notesmodseq;
    modseq_t mailfoldersmodseq;
    modseq_t caldavfoldersmodseq;
    modseq_t carddavfoldersmodseq;
    modseq_t notesfoldersmodseq;
    modseq_t quotamodseq;
    modseq_t raclmodseq;
    modseq_t submissionmodseq;
    modseq_t submissionfoldersmodseq;
    modseq_t maildeletedmodseq;
    modseq_t caldavdeletedmodseq;
    modseq_t carddavdeletedmodseq;
    modseq_t notesdeletedmodseq;
    modseq_t submissiondeletedmodseq;
    modseq_t mailfoldersdeletedmodseq;
    modseq_t caldavfoldersdeletedmodseq;
    modseq_t carddavfoldersdeletedmodseq;
    modseq_t notesfoldersdeletedmodseq;
    modseq_t submissionfoldersdeletedmodseq;
    modseq_t davnotificationmodseq;
    modseq_t davnotificationdeletedmodseq;
    modseq_t davnotificationfoldersmodseq;
    modseq_t davnotificationfoldersdeletedmodseq;
    modseq_t jmapnotificationmodseq;
    modseq_t jmapnotificationdeletedmodseq;
    modseq_t jmapnotificationfoldersmodseq;
    modseq_t jmapnotificationfoldersdeletedmodseq;
    modseq_t sievemodseq;
    modseq_t sievedeletedmodseq;
    modseq_t sievefoldersmodseq;
    modseq_t sievefoldersdeletedmodseq;
    uint32_t uidvalidity;
};

int mboxname_read_counters(const char *mboxname, struct mboxname_counters *vals);
#define MBOXMODSEQ_ISFOLDER (1<<0)
#define MBOXMODSEQ_ISDELETE (1<<1)
modseq_t mboxname_nextmodseq(const char *mboxname, modseq_t last, int mbtype, int flags);
modseq_t mboxname_setmodseq(const char *mboxname, modseq_t val, int mbtype, int flags);
uint32_t mboxname_readuidvalidity(const char *mboxname);
uint32_t mboxname_nextuidvalidity(const char *mboxname, uint32_t last);
uint32_t mboxname_setuidvalidity(const char *mboxname, uint32_t val);
modseq_t mboxname_readquotamodseq(const char *mboxname);
modseq_t mboxname_nextquotamodseq(const char *mboxname, modseq_t last);
modseq_t mboxname_setquotamodseq(const char *mboxname, modseq_t val);
modseq_t mboxname_readraclmodseq(const char *mboxname);
modseq_t mboxname_nextraclmodseq(const char *mboxname, modseq_t last);
modseq_t mboxname_setraclmodseq(const char *mboxname, modseq_t val);
void mboxname_zero_counters(const char *mboxname);

/* data-type aware logging */
void logfmt_push_mbname(struct logfmt *lf,
                        const char *key, const mbname_t *mbname);

void logfmt_arg_mbname(struct logfmt *lf, const char *key, const void *value);

/* Log an mbname_t under `key`, for xsyslog_ev().  Normally "mbox.name", but
 * you could supply (say) "old.mbox.name" instead.
 */
#define lf_mbname(key, mbnamep) lf_fn(key, logfmt_arg_mbname, (mbnamep))

void logfmt_push_intname(struct logfmt *lf,
                         const char *key, const char *intname);

void logfmt_arg_intname(struct logfmt *lf, const char *key, const void *value);

/* Log an internal mailbox name under `key`, for xsyslog_ev().  Converts to
 * the admin namespace on the way out, so that mbox.name means the same thing
 * whether the call site had a mailbox, an mbname_t or just the name.
 */
#define lf_intname(key, intname) lf_fn(key, logfmt_arg_intname, (intname))

#endif
