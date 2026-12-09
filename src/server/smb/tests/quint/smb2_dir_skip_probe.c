/* SPDX-FileCopyrightText: 2026 Chimera-NAS Project Contributors
 *
 * SPDX-License-Identifier: LGPL-2.1-only
 *
 * QUERY_DIRECTORY drops some entries on purpose: with access-based
 * enumeration on it hides an entry the caller cannot read, and it skips a
 * name it cannot convert to UTF-16.  On a blocking backend each VFS readdir
 * pass is staged in a fixed-size bounce buffer, so a large directory takes
 * several passes, and a pass can hold nothing but dropped entries.  This
 * probe lists directories laid out so that whole passes are hidden, and
 * checks that every listing is well formed and returns exactly the entries
 * it should:
 *
 *   too_big          the only matching entry does not fit the reply buffer
 *   bad_name_marker  (linux) the directory's last entry is a name that is
 *                    not valid UTF-8
 *   abe_head         300 hidden entries, then 100 visible ones; listed in
 *                    full, then again one entry per request
 *   abe_tail         10 visible entries, then 290 hidden ones
 *   abe_mix          two hidden entries after each visible one, listed in
 *                    replies of 200 bytes
 *   abe_close        590 hidden entries, then 10 visible ones; a CLOSE of
 *                    the handle arrives while a request is still reading
 *                    passes of hidden entries
 *
 *   smb2_dir_skip_probe [-b memfs|linux|cairn]
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include "smb2_mbt_common.h"
#include "common/getopt.h"
#include "vfs/sdk/vfs_error.h"

static int failures;

#define CHECK(cond, ...) do { \
            if (!(cond)) { \
                printf("FAIL: "); \
                printf(__VA_ARGS__); \
                printf("\n"); \
                failures++; \
            } \
} while (0)

#define DS_NAME_MAX     128
#define DS_MAX_NAMES    1024
#define DS_MAX_REQUESTS 4096

/* Everyone: standard rights plus FILE_READ_ATTRIBUTES, without READ_DATA or
 * READ_EA, so access-based enumeration hides the entry. */
#define DS_MASK_HIDDEN  0x001F0080u
/* Everyone: full access, so access-based enumeration shows the entry
 * whatever ACL the backend gives a new file. */
#define DS_MASK_VISIBLE MBT_FILE_ALL_ACCESS

/* Decides from its position in the listing order whether a file stays
 * visible. */
typedef int (*ds_keep_fn)(
    int index);

static char ds_names[DS_MAX_NAMES][DS_NAME_MAX];
static char ds_order_names[DS_MAX_NAMES][DS_NAME_MAX];

/* List every name in the directory open as fid with FileNamesInformation,
 * from the start (RESTART_SCANS on the first request) until
 * STATUS_NO_MORE_FILES, in replies of at most max_output bytes, one entry per
 * reply if single.  Collects every name, dots included, into names, and
 * checks each reply is well formed.  Returns the number of requests sent. */
static int
ds_list(
    struct smb2_conn *c,
    const uint8_t     fid[16],
    uint32_t          max_output,
    int               single,
    char              names[][DS_NAME_MAX],
    int               cap,
    int              *n)
{
    static uint8_t buf[65536];
    uint32_t       st, len, off, next, nlen, i;
    uint8_t        flags;
    int            requests = 0, entries;

    *n = 0;
    for (;;) {
        if (requests >= DS_MAX_REQUESTS) {
            CHECK(0, "listing did not end within %d requests", DS_MAX_REQUESTS);
            break;
        }
        flags = (requests == 0 ? SMB2_RESTART_SCANS : 0) |
            (single ? SMB2_RETURN_SINGLE_ENTRY : 0);
        st = smb2_query_directory(c, SMB2_FILE_NAMES_INFO_T, flags, fid, "*",
                                  max_output, buf, sizeof(buf), &len);
        requests++;
        if (st == ST_NO_MORE_FILES) {
            break;
        }
        if (st != ST_SUCCESS) {
            CHECK(0, "request %d: QUERY_DIRECTORY -> 0x%08x", requests, st);
            break;
        }
        if (len == 0) {
            CHECK(0, "request %d: SUCCESS with no data", requests);
            break;
        }

        off     = 0;
        entries = 0;
        for (;;) {
            if (off + 12 > len) {
                CHECK(0, "request %d: entry at %u overruns the %u-byte reply",
                      requests, off, len);
                break;
            }
            next = g32(buf, (int) off);
            nlen = g32(buf, (int) off + 8);
            if (off + 12 + nlen > len) {
                CHECK(0, "request %d: name of the entry at %u overruns the "
                      "%u-byte reply", requests, off, len);
                break;
            }
            entries++;
            if (*n < cap) {
                for (i = 0; i < nlen / 2 && i < DS_NAME_MAX - 1; i++) {
                    uint16_t ch = g16(buf, (int) (off + 12 + i * 2));

                    names[*n][i] = ch < 0x80 ? (char) ch : '?';
                }
                names[*n][i] = '\0';
                (*n)++;
            } else {
                CHECK(0, "listing returned more than %d entries", cap);
            }
            if (next == 0) {
                break;
            }
            if (off + next >= len) {
                CHECK(0, "request %d: reply's last entry has NextEntryOffset %u "
                      "past the end of the data (entry at %u, %u bytes)",
                      requests, next, off, len);
                break;
            }
            off += next;
        }
        if (single) {
            CHECK(entries == 1,
                  "request %d: RETURN_SINGLE_ENTRY reply carries %d entries",
                  requests, entries);
        }
    }
    return requests;
} /* ds_list */

static void
ds_open_dir(
    struct smb2_conn *c,
    const char       *dir,
    uint8_t           fid[16])
{
    struct smb2_create_out d;
    uint32_t               st;

    st = smb2_create_opts(c, dir, MBT_FILE_OPEN, MBT_FILE_LIST_DIRECTORY |
                          MBT_FILE_READ_ATTRIBUTES, MBT_FILE_SHARE_RWD,
                          MBT_FILE_DIRECTORY_FILE, NULL, &d);
    if (st != ST_SUCCESS) {
        fprintf(stderr, "open %s for listing: 0x%08x\n", dir, st);
        smb2c_exit(1);
    }
    memcpy(fid, d.file_id, 16);
} /* ds_open_dir */

/* Create directory dir holding count files named <prefix><index>. */
static void
ds_make_dir(
    struct smb2_conn *c,
    const char       *dir,
    const char       *prefix,
    int               count)
{
    struct smb2_create_out d, f;
    char                   path[64];
    uint32_t               st;
    int                    i;

    st = smb2_create_opts(c, dir, MBT_FILE_CREATE, MBT_FILE_ALL_ACCESS,
                          MBT_FILE_SHARE_RWD, MBT_FILE_DIRECTORY_FILE, NULL, &d);
    if (st != ST_SUCCESS) {
        fprintf(stderr, "create %s: 0x%08x\n", dir, st);
        smb2c_exit(1);
    }
    smb2_close(c, d.file_id);

    for (i = 0; i < count; i++) {
        snprintf(path, sizeof(path), "%s\\%s%03d", dir, prefix, i);
        st = smb2_create(c, path, MBT_FILE_CREATE, MBT_FILE_ALL_ACCESS,
                         MBT_FILE_SHARE_RWD, NULL, &f);
        if (st != ST_SUCCESS) {
            fprintf(stderr, "create %s: 0x%08x\n", path, st);
            smb2c_exit(1);
        }
        smb2_close(c, f.file_id);
    }
} /* ds_make_dir */

/* The order the backend lists dir in, read back with access-based
 * enumeration still off, dots excluded.  Returns the number of entries. */
static int
ds_order(
    struct smb2_conn *c,
    const char       *dir)
{
    uint8_t fid[16];
    int     n, i, norder = 0;

    ds_open_dir(c, dir, fid);
    ds_list(c, fid, 65536, 0, ds_names, DS_MAX_NAMES, &n);
    smb2_close(c, fid);

    for (i = 0; i < n; i++) {
        if (strcmp(ds_names[i], ".") && strcmp(ds_names[i], "..")) {
            snprintf(ds_order_names[norder++], DS_NAME_MAX, "%s", ds_names[i]);
        }
    }
    return norder;
} /* ds_order */

/* Replace the DACL of dir\name with one ACCESS_ALLOWED ACE for Everyone. */
static void
ds_set_dacl(
    struct smb2_conn *c,
    const char       *dir,
    const char       *name,
    uint32_t          mask)
{
    struct smb2_create_out f;
    struct smb2_sd_ace     ace;
    uint8_t                sd[256];
    char                   path[64];
    uint32_t               st;
    int                    sdlen;

    snprintf(path, sizeof(path), "%s\\%s", dir, name);
    st = smb2_create(c, path, MBT_FILE_OPEN, MBT_FILE_ALL_ACCESS,
                     MBT_FILE_SHARE_RWD, NULL, &f);
    if (st != ST_SUCCESS) {
        fprintf(stderr, "open %s to set its DACL: 0x%08x\n", path, st);
        smb2c_exit(1);
    }

    memset(&ace, 0, sizeof(ace));
    ace.type        = 0;               /* ACCESS_ALLOWED_ACE_TYPE */
    ace.access_mask = mask;
    snprintf(ace.sid, sizeof(ace.sid), "S-1-1-0");
    sdlen = smb2_sd_build(sd, sizeof(sd), NULL, NULL, &ace, 1);
    if (sdlen < 0) {
        fprintf(stderr, "cannot build the descriptor for %s\n", path);
        smb2c_exit(1);
    }

    st = smb2_set_info_addl(c, SMB2_INFO_SECURITY_T, 0, f.file_id,
                            SMB2_SEC_DACL, sd, (uint32_t) sdlen);
    CHECK(st == ST_SUCCESS, "SET_INFO DACL on %s -> 0x%08x", path, st);
    smb2_close(c, f.file_id);
} /* ds_set_dacl */

/* Check a listing holds "." and ".." once each, each of the m visible names
 * exactly once, and nothing else. */
static void
ds_expect(
    const char *what,
    char        names[][DS_NAME_MAX],
    int         n,
    char        visible[][DS_NAME_MAX],
    int         m)
{
    int i, j, dot = 0, dotdot = 0, found = 0, count;

    for (i = 0; i < n; i++) {
        dot    += strcmp(names[i], ".") == 0;
        dotdot += strcmp(names[i], "..") == 0;
    }
    CHECK(dot == 1 && dotdot == 1, "%s: listed \".\" %d times and \"..\" %d "
          "times", what, dot, dotdot);

    for (j = 0; j < m; j++) {
        count = 0;
        for (i = 0; i < n; i++) {
            count += strcmp(names[i], visible[j]) == 0;
        }
        if (count == 1) {
            found++;
        } else if (count > 1) {
            CHECK(0, "%s: %s listed %d times", what, visible[j], count);
        }
    }

    printf("# %s: %d entries listed, %d of %d visible files\n", what, n, found,
           m);
    CHECK(found == m, "%s: listed %d of %d visible files", what, found, m);
    CHECK(n == m + 2, "%s: listed %d entries, expected %d", what, n, m + 2);
} /* ds_expect */

/* Send a FileNamesInformation QUERY_DIRECTORY for every name, continuing
 * from the open's position, without waiting for the reply. */
static void
ds_query_directory_post(
    struct smb2_conn *c,
    const uint8_t     fid[16],
    uint32_t          max_output)
{
    int      b    = smb2c_begin(c, SMB2_QUERY_DIRECTORY, 0);
    uint8_t *body = c->sbuf + b;
    int      plen = utf16le("*", body + 32);

    p16(body, 0, 33);                  /* StructureSize */
    body[2] = SMB2_FILE_NAMES_INFO_T;
    body[3] = 0;                       /* Flags */
    p32(body, 4, 0);                   /* FileIndex */
    memcpy(body + 8, fid, 16);
    p16(body, 24, (uint16_t) (SMB2_HDR_SIZE + 32));
    p16(body, 26, (uint16_t) plen);
    p32(body, 28, max_output);
    smb2c_send(c, 32 + plen);
} /* ds_query_directory_post */

/* Send a CLOSE without waiting for the reply. */
static void
ds_close_post(
    struct smb2_conn *c,
    const uint8_t     fid[16])
{
    int      b    = smb2c_begin(c, SMB2_CLOSE, 0);
    uint8_t *body = c->sbuf + b;

    p16(body, 0, 24);                  /* StructureSize */
    memcpy(body + 8, fid, 16);         /* FileId */
    smb2c_send(c, 24);
} /* ds_close_post */

static void
ds_too_big(struct smb2_conn *c)
{
    struct smb2_create_out f;
    uint8_t                fid[16], buf[256];
    char                   path[160];
    uint32_t               st, len;

    /* tb\ followed by a 100-character name. */
    memcpy(path, "tb\\", 3);
    memset(path + 3, 'L', 100);
    path[103] = '\0';
    ds_make_dir(c, "tb", "s", 0);
    st = smb2_create(c, path, MBT_FILE_CREATE, MBT_FILE_ALL_ACCESS,
                     MBT_FILE_SHARE_RWD, NULL, &f);
    if (st != ST_SUCCESS) {
        fprintf(stderr, "create %s: 0x%08x\n", path, st);
        smb2c_exit(1);
    }
    smb2_close(c, f.file_id);

    /* The one entry matching "L*" needs 216 bytes; 64 holds the header. */
    ds_open_dir(c, "tb", fid);
    st = smb2_query_directory(c, SMB2_FILE_NAMES_INFO_T, SMB2_RESTART_SCANS,
                              fid, "L*", 64, buf, sizeof(buf), &len);
    smb2_close(c, fid);
    printf("# too_big: 0x%08x with %u bytes\n", st, len);
    CHECK((st == ST_NO_MORE_FILES || st == ST_BUFFER_OVERFLOW) && len == 0,
          "too_big: 0x%08x with %u bytes, expected NO_MORE_FILES or "
          "BUFFER_OVERFLOW and no data", st, len);
} /* ds_too_big */

static void
ds_bad_name_marker(
    struct smb2_conn *c,
    const char       *pt_dir)
{
#ifdef __linux__
    struct smb2_create_out f;
    struct dirent         *de;
    DIR                   *dirp;
    uint8_t                fid[16];
    char                   host[600], path[640], last[256];
    char                   good[1][DS_NAME_MAX] = { "good" };
    uint32_t               st;
    int                    i, fd, n, ends_bad = 0;

    ds_make_dir(c, "bn", "s", 0);
    st = smb2_create(c, "bn\\good", MBT_FILE_CREATE, MBT_FILE_ALL_ACCESS,
                     MBT_FILE_SHARE_RWD, NULL, &f);
    if (st != ST_SUCCESS) {
        fprintf(stderr, "create bn\\good: 0x%08x\n", st);
        smb2c_exit(1);
    }
    smb2_close(c, f.file_id);

    /* Add names that are not valid UTF-8 on the host until the host lists
     * one of them last: the bug only shows when the dropped name is the
     * last entry a reply sees. */
    snprintf(host, sizeof(host), "%s/bn", pt_dir);
    for (i = 0; i < 32 && !ends_bad; i++) {
        snprintf(path, sizeof(path), "%s/bad\xff%02d", host, i);
        fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0644);
        if (fd < 0) {
            fprintf(stderr, "create %s: %s\n", path, strerror(errno));
            smb2c_exit(1);
        }
        close(fd);

        dirp = opendir(host);
        if (!dirp) {
            fprintf(stderr, "opendir %s: %s\n", host, strerror(errno));
            smb2c_exit(1);
        }
        last[0] = '\0';
        while ((de = readdir(dirp)) != NULL) {
            snprintf(last, sizeof(last), "%s", de->d_name);
        }
        closedir(dirp);
        ends_bad = strncmp(last, "bad\xff", 4) == 0;
    }
    if (!ends_bad) {
        printf("# skip bad_name_marker: host order never ended on a bad "
               "name\n");
        return;
    }
    printf("# bad_name_marker: %d bad names, the host lists one last\n", i);

    ds_open_dir(c, "bn", fid);
    ds_list(c, fid, 65536, 0, ds_names, DS_MAX_NAMES, &n);
    smb2_close(c, fid);
    ds_expect("bad_name_marker", ds_names, n, good, 1);
#else  /* ifdef __linux__ */
    (void) c;
    (void) pt_dir;
#endif /* ifdef __linux__ */
} /* ds_bad_name_marker */

/* Create dir with count files, then hide every file whose position in the
 * listing order is not kept by keep(index).  Copies the visible names, in
 * listing order, to visible and returns how many there are. */
static int
ds_abe_setup(
    struct smb2_conn *c,
    const char       *dir,
    const char       *prefix,
    int               count,
    ds_keep_fn        keep,
    char              visible[][DS_NAME_MAX])
{
    int i, norder, m = 0;

    ds_make_dir(c, dir, prefix, count);
    norder = ds_order(c, dir);
    CHECK(norder == count, "%s: listing order has %d of %d files", dir, norder,
          count);

    for (i = 0; i < norder; i++) {
        if (keep(i)) {
            ds_set_dacl(c, dir, ds_order_names[i], DS_MASK_VISIBLE);
            snprintf(visible[m++], DS_NAME_MAX, "%s", ds_order_names[i]);
        } else {
            ds_set_dacl(c, dir, ds_order_names[i], DS_MASK_HIDDEN);
        }
    }
    return m;
} /* ds_abe_setup */

static int
ds_keep_head(int index)
{
    return index >= 300;
} /* ds_keep_head */

static int
ds_keep_tail(int index)
{
    return index < 10;
} /* ds_keep_tail */

static int
ds_keep_mix(int index)
{
    return index % 3 == 0;
} /* ds_keep_mix */

static int
ds_keep_close(int index)
{
    return index >= 590;
} /* ds_keep_close */

/* A CLOSE detaches the open's VFS handle without waiting for a request in
 * flight on it.  Send a request that starts inside the hidden run, and so
 * needs several readdir passes, and CLOSE the handle right behind it: both
 * must be answered, and the directory must still list correctly. */
static void
ds_abe_close(
    struct smb2_conn *c,
    char              visible[][DS_NAME_MAX],
    int               m)
{
    uint8_t  fid[16], buf[64];
    uint32_t st, len;
    int      mark, n;

    ds_open_dir(c, "ac", fid);
    /* "." and ".." take 24 bytes each, so this returns just the dots. */
    st = smb2_query_directory(c, SMB2_FILE_NAMES_INFO_T, SMB2_RESTART_SCANS,
                              fid, "*", 48, buf, sizeof(buf), &len);
    CHECK(st == ST_SUCCESS, "abe_close: first request -> 0x%08x", st);

    mark = c->nreply_app;
    ds_query_directory_post(c, fid, 65536);
    ds_close_post(c, fid);
    CHECK(smb2c_pump_for_nreply(c, mark + 1,
                                "the QUERY_DIRECTORY and the CLOSE behind it"),
          "abe_close: the QUERY_DIRECTORY and the CLOSE were not both answered");

    ds_open_dir(c, "ac", fid);
    ds_list(c, fid, 65536, 0, ds_names, DS_MAX_NAMES, &n);
    smb2_close(c, fid);
    ds_expect("abe_close", ds_names, n, visible, m);
} /* ds_abe_close */

static void
ds_passthrough_setup(
    struct smb2_env *env,
    const char      *module,
    char            *dir,
    size_t           dir_len)
{
    const char *scratch = getenv("CHIMERA_MBT_SCRATCH");
    char       *abs_scratch;
    int         rc;

    if (!scratch || !scratch[0]) {
        scratch = ".";
    }
    abs_scratch = chimera_test_absolute_path(scratch);
    if (!abs_scratch) {
        fprintf(stderr, "realpath(%s) failed: %s\n", scratch, strerror(errno));
        exit(1);
    }
    snprintf(dir, dir_len, "%s/smb2_ds_XXXXXX", abs_scratch);
    free(abs_scratch);
    if (!mkdtemp(dir)) {
        fprintf(stderr, "mkdtemp(%s) failed: %s\n", dir, strerror(errno));
        exit(1);
    }

    rc = chimera_server_mount(env->server, "share", module, dir, NULL);
    if (rc == CHIMERA_VFS_ENOTSUP) {
        fprintf(stderr, "SKIP: %s backend needs a name_to_handle_at-capable "
                "scratch fs\n", module);
        chimera_test_remove_tree(dir);
        _exit(77);
    }
    if (rc != 0) {
        fprintf(stderr, "mount %s at %s failed: status=%d\n", module, dir, rc);
        _exit(1);
    }
    chimera_server_create_share(env->server, "share", "share", 0);
} /* ds_passthrough_setup */

static char ds_head_visible[DS_MAX_NAMES][DS_NAME_MAX];
static char ds_tail_visible[DS_MAX_NAMES][DS_NAME_MAX];
static char ds_mix_visible[DS_MAX_NAMES][DS_NAME_MAX];
static char ds_close_visible[DS_MAX_NAMES][DS_NAME_MAX];

int
main(
    int   argc,
    char *argv[])
{
    struct smb2_env      env;
    struct smb2_env_opts opts = { 0 };
    struct smb2_conn    *c;
    const char          *module      = "memfs";
    char                 pt_dir[512] = { 0 };
    uint8_t              fid[16];
    int                  opt, n, nhead, ntail, nmix, nclose;

    setvbuf(stdout, NULL, _IONBF, 0);

    while ((opt = getopt(argc, argv, "b:")) != -1) {
        switch (opt) {
            case 'b':
                module = optarg;
                break;
            default:
                fprintf(stderr, "usage: %s [-b memfs|linux|cairn]\n", argv[0]);
                return 2;
        } /* switch */
    }

    if (strcmp(module, "memfs") == 0) {
        smb2_env_start_opts(&env, &opts);
    } else if (strcmp(module, "linux") == 0) {
        smb2_env_open_opts(&env, &opts);
        ds_passthrough_setup(&env, module, pt_dir, sizeof(pt_dir));
    } else if (strcmp(module, "cairn") == 0) {
#ifdef HAVE_CAIRN
        opts.cairn = 1;
        smb2_env_open_opts(&env, &opts);
        if (chimera_server_mkfs(env.server, "cairn", "cairnfs", NULL) != 0 ||
            chimera_server_mount(env.server, "share", "cairn", "cairnfs",
                                 NULL) != 0) {
            fprintf(stderr, "cannot make and mount a cairn filesystem\n");
            smb2c_exit(1);
        }
        chimera_server_create_share(env.server, "share", "share", 0);
#else  /* ifdef HAVE_CAIRN */
        printf("# skipped: cairn is not built\n");
        return 77;
#endif /* ifdef HAVE_CAIRN */
    } else {
        fprintf(stderr, "unknown backend %s\n", module);
        return 2;
    }

    printf("# backend=%s\n", module);

    c = smb2_conn_open(&env);
    smb2_handshake(c);

    ds_too_big(c);

    if (strcmp(module, "linux") == 0) {
        ds_bad_name_marker(c, pt_dir);
        printf("# skip abe_*: linux is a mode-only backend whose readdir "
               "carries no ACL, so access-based enumeration hides every "
               "entry\n");
    } else {
        nhead  = ds_abe_setup(c, "ah", "h", 400, ds_keep_head, ds_head_visible);
        ntail  = ds_abe_setup(c, "at", "t", 300, ds_keep_tail, ds_tail_visible);
        nmix   = ds_abe_setup(c, "am", "m", 300, ds_keep_mix, ds_mix_visible);
        nclose = ds_abe_setup(c, "ac", "c", 600, ds_keep_close,
                              ds_close_visible);

        /* The flag lives on the share, so the open connection sees it. */
        CHECK(chimera_server_share_set_access_based_enum(env.server,
                                                         "share") == 0,
              "enable access-based enumeration on the share");

        ds_open_dir(c, "ah", fid);
        ds_list(c, fid, 65536, 0, ds_names, DS_MAX_NAMES, &n);
        ds_expect("abe_head", ds_names, n, ds_head_visible, nhead);
        /* Same handle: RESTART_SCANS rewinds after a full listing. */
        ds_list(c, fid, 65536, 1, ds_names, DS_MAX_NAMES, &n);
        ds_expect("abe_head single-entry", ds_names, n, ds_head_visible,
                  nhead);
        smb2_close(c, fid);

        ds_open_dir(c, "at", fid);
        ds_list(c, fid, 65536, 0, ds_names, DS_MAX_NAMES, &n);
        smb2_close(c, fid);
        ds_expect("abe_tail", ds_names, n, ds_tail_visible, ntail);

        ds_open_dir(c, "am", fid);
        ds_list(c, fid, 200, 0, ds_names, DS_MAX_NAMES, &n);
        smb2_close(c, fid);
        ds_expect("abe_mix", ds_names, n, ds_mix_visible, nmix);

        ds_abe_close(c, ds_close_visible, nclose);
    }

    smb2_env_stop(&env);

    if (pt_dir[0] && chimera_test_remove_tree(pt_dir) != 0) {
        fprintf(stderr, "warning: failed to remove %s\n", pt_dir);
    }

    if (failures) {
        printf("# %d check(s) FAILED\n", failures);
        return 1;
    }
    printf("# all checks passed\n");
    return 0;
} /* main */
