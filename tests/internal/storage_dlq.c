/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <assert.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <signal.h>
#include <sys/resource.h>
#endif

#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_storage.h>
#include <fluent-bit/flb_str.h>
#include <fluent-bit/flb_utils.h>

#include <chunkio/chunkio.h>
#include <chunkio/cio_file_st.h>

#include "flb_tests_internal.h"

#ifdef _WIN32
#  define FLB_UNLINK _unlink
#  define FLB_RMDIR  _rmdir
#else
#  define FLB_UNLINK unlink
#  define FLB_RMDIR  rmdir
#endif

static int mkpath(const char *p) {
#if FLB_SYSTEM_WINDOWS
    if (_mkdir(p) == 0) {
        return 0;
    }
#else
    if (mkdir(p, 0777) == 0) {
        return 0;
    }
#endif
    if (errno == EEXIST) {
        return 0;
    }
    return -1;
}

static void join_path(char *out, size_t cap, const char *a, const char *b)
{
#ifdef _WIN32
    _snprintf(out, cap, "%s\\%s", a, b);
#else
    snprintf(out, cap, "%s/%s", a, b);
#endif
    out[cap - 1] = '\0';
}

static void tmpdir_for(char *out, size_t n, const char *name)
{
#ifdef _WIN32
    DWORD pid = GetCurrentProcessId();
    _snprintf(out, n, "C:\\Windows\\Temp\\flb-dlq-%s-%lu", name, (unsigned long) pid);
#else
    snprintf(out, n, "/tmp/flb-dlq-%s-%ld", name, (long) getpid());
#endif
    out[n-1] = '\0';
    mkpath(out);
}

/* helper: open a DLQ chunk by basename and return its content copy */
static int read_dlq_chunk_content(struct flb_config *ctx,
                                  const char *rejected_stream_name,
                                  const char *chunk_basename,
                                  void **out_buf, size_t *out_size)
{
    int err = 0;
    struct cio_stream *st;
    struct cio_chunk  *ch;

    *out_buf = NULL;
    *out_size = 0;

    st = cio_stream_get(ctx->cio, rejected_stream_name);
    if (!st) {
        st = cio_stream_create(ctx->cio, rejected_stream_name, FLB_STORAGE_FS);
        if (!st) { return -1; }
    }

    /* Open existing DLQ file by name */
    ch = cio_chunk_open(ctx->cio, st, chunk_basename, CIO_OPEN, 0, &err);
    if (!ch) {
        return -1;
    }

    /* ensure it's readable */
    if (cio_chunk_is_up(ch) != CIO_TRUE) {
        if (cio_chunk_up_force(ch) != CIO_OK) {
            cio_chunk_close(ch, CIO_FALSE);
            return -1;
        }
    }

    if (cio_chunk_get_content_copy(ch, out_buf, out_size) != CIO_OK) {
        cio_chunk_close(ch, CIO_FALSE);
        return -1;
    }

    cio_chunk_close(ch, CIO_FALSE);
    return 0;
}

/* tiny binary “contains” (since memmem is non-portable) */
static int buf_contains(const void *hay, size_t hlen,
                        const void *needle, size_t nlen)
{
    size_t i;
    if (nlen == 0 || hlen < nlen) return 0;
    const unsigned char *h = (const unsigned char *) hay;
    const unsigned char *n = (const unsigned char *) needle;

    for (i = 0; i + nlen <= hlen; i++) {
        if (h[i] == n[0] && memcmp(h + i, n, nlen) == 0) {
            return 1;
        }
    }
    return 0;
}

#if FLB_SYSTEM_WINDOWS
static int find_latest_flb_win32(const char *dir, char *out, size_t out_sz)
{
    WIN32_FIND_DATAA ffd;
    HANDLE h = INVALID_HANDLE_VALUE;
    char pattern[1024];
    ULONGLONG best_ts = 0ULL;
    char best_name[MAX_PATH] = {0};

    _snprintf(pattern, sizeof(pattern), "%s\\*.flb", dir);
    pattern[sizeof(pattern)-1] = '\0';

    h = FindFirstFileA(pattern, &ffd);
    if (h == INVALID_HANDLE_VALUE) {
        return -1;
    }

    do {
        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            continue;
        }
        ULONGLONG ts = (((ULONGLONG)ffd.ftLastWriteTime.dwHighDateTime) << 32) |
                        (ULONGLONG)ffd.ftLastWriteTime.dwLowDateTime;
        if (ts >= best_ts) {
            best_ts = ts;
            strncpy(best_name, ffd.cFileName, sizeof(best_name)-1);
            best_name[sizeof(best_name)-1] = '\0';
        }
    } while (FindNextFileA(h, &ffd));

    FindClose(h);

    if (best_name[0] == '\0') {
        return -1;
    }

    join_path(out, out_sz, dir, best_name);
    return 0;
}
#else
static int find_latest_flb_unix(const char *dir, char *out, size_t out_sz)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    time_t best_t = 0;
    char best_path[1024] = {0};
    struct stat st;
    char full[1024];

    if (!d) return -1;

    while ((e = readdir(d)) != NULL) {
        size_t len = strlen(e->d_name);
        if (len < 5) {
            continue;
        }
        if (strcmp(e->d_name + (len - 4), ".flb") != 0) {
            continue;
        }

        join_path(full, sizeof(full), dir, e->d_name);
        if (stat(full, &st) == 0) {
            if (st.st_mtime >= best_t) {
                best_t = st.st_mtime;
                strncpy(best_path, full, sizeof(best_path)-1);
            }
        }
    }
    closedir(d);

    if (best_path[0] == '\0') {
        return -1;
    }
    strncpy(out, best_path, out_sz - 1);
    out[out_sz-1] = '\0';
    return 0;
}
#endif

/* find the most recent *.flb file in dir; write full path into out */
static int find_latest_flb(const char *dir, char *out, size_t out_sz)
{
#if FLB_SYSTEM_WINDOWS
    return find_latest_flb_win32(dir, out, out_sz);
#else
    return find_latest_flb_unix(dir, out, out_sz);
#endif
}

/* count the *.flb files in dir */
#if FLB_SYSTEM_WINDOWS
static int count_flb_files(const char *dir)
{
    int count = 0;
    char pattern[1024];
    HANDLE h;
    WIN32_FIND_DATAA ffd;

    _snprintf(pattern, sizeof(pattern), "%s\\*.flb", dir);
    pattern[sizeof(pattern)-1] = '\0';

    h = FindFirstFileA(pattern, &ffd);
    if (h == INVALID_HANDLE_VALUE) {
        return 0;
    }

    do {
        if (!(ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            count++;
        }
    } while (FindNextFileA(h, &ffd));

    FindClose(h);

    return count;
}
#else
static int count_flb_files(const char *dir)
{
    int count = 0;
    size_t len;
    DIR *d;
    struct dirent *e;

    d = opendir(dir);
    if (!d) {
        return 0;
    }

    while ((e = readdir(d)) != NULL) {
        len = strlen(e->d_name);
        if (len >= 5 && strcmp(e->d_name + (len - 4), ".flb") == 0) {
            count++;
        }
    }
    closedir(d);

    return count;
}
#endif

static void free_ctx(struct flb_config *ctx)
{
    if (!ctx) {
        return;
    }

    if (ctx->cio) {
        cio_destroy(ctx->cio);
        ctx->cio = NULL;
    }

    flb_config_exit(ctx);
}

static const char *get_dlq_stream_name(struct flb_config *ctx)
{
    if (ctx->storage_rejected_stream) {
        return ((struct cio_stream *)ctx->storage_rejected_stream)->name;
    }
    return ctx->storage_rejected_path ? ctx->storage_rejected_path : "rejected";
}

static void delete_all_chunks_in_stream(struct cio_ctx *cio, struct cio_stream *st)
{
    struct mk_list *head;
    struct mk_list *tmp;
    struct cio_chunk *ch;

    if (!cio || !st) {
        return;
    }

    mk_list_foreach_safe(head, tmp, &st->chunks) {
        ch = mk_list_entry(head, struct cio_chunk, _head);

        char *name_copy = flb_strdup(ch->name);
        if (!name_copy) {
            continue;
        }

        cio_chunk_close(ch, CIO_FALSE);

        (void) cio_chunk_delete(cio, st, name_copy);

        flb_free(name_copy);
    }
}

static void rmdir_stream_dir(const char *root, const char *stream_name)
{
    if (!root || !stream_name) {
        return;
    }

    char path[1024];
    snprintf(path, sizeof(path), "%s/%s", root, stream_name);
    path[sizeof(path)-1] = '\0';

    /* Best-effort: ignore errors */
    (void) rmdir(path);
}

/* Minimal POSIX rm -rf for the whole temp tree after CIO is gone */
#if FLB_SYSTEM_WINDOWS
static void rm_rf_best_effort_win32(const char *root)
{
    WIN32_FIND_DATAA ffd;
    HANDLE h = INVALID_HANDLE_VALUE;
    char pattern[1024], p[1024];

    _snprintf(pattern, sizeof(pattern), "%s\\*",
              root ? root : "");
    pattern[sizeof(pattern)-1] = '\0';

    h = FindFirstFileA(pattern, &ffd);
    if (h == INVALID_HANDLE_VALUE) {
        /* try removing root itself */
        (void) FLB_RMDIR(root);
        return;
    }

    do {
        const char *name = ffd.cFileName;
        if (!strcmp(name, ".") || !strcmp(name, "..")) continue;

        join_path(p, sizeof(p), root, name);

        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            rm_rf_best_effort_win32(p);
        }
        else {
            /* clear read-only if needed */
            if (ffd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) {
                SetFileAttributesA(p,
                    ffd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
            }
            (void) DeleteFileA(p);
        }
    } while (FindNextFileA(h, &ffd));

    FindClose(h);
    (void) FLB_RMDIR(root);
}
#else
static void rm_rf_best_effort_unix(const char *root)
{
    DIR *d = opendir(root);
    struct dirent *e;
    char p[1024];
    struct stat st;

    if (!d) {
        (void) FLB_RMDIR(root);
        return;
    }
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) { 
            continue;
        }
        join_path(p, sizeof(p), root, e->d_name);
        if (lstat(p, &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            rm_rf_best_effort_unix(p);
        }
        else {
            (void) FLB_UNLINK(p);
        }
    }
    closedir(d);
    (void) FLB_RMDIR(root);
}
#endif

static void rm_rf_best_effort(const char *root)
{
#if FLB_SYSTEM_WINDOWS
    rm_rf_best_effort_win32(root);
#else
    rm_rf_best_effort_unix(root);
#endif
}

static void test_cleanup_with_cio(struct flb_config *ctx, const char *root)
{
    if (ctx && ctx->cio) {
        struct cio_stream *st_in  = cio_stream_get(ctx->cio, "in_tail");
        struct cio_stream *st_dlq = cio_stream_get(ctx->cio, get_dlq_stream_name(ctx));

        delete_all_chunks_in_stream(ctx->cio, st_in);
        delete_all_chunks_in_stream(ctx->cio, st_dlq);

        rmdir_stream_dir(root, "in_tail");
        rmdir_stream_dir(root, get_dlq_stream_name(ctx));
    }

    free_ctx(ctx);

    rm_rf_best_effort(root);
}

/*
 * qsort() must get a comparator. The MSVC debug runtime rejects NULL even
 * when there is a single item, which aborts the test process.
 */
static int sort_chunk_by_name(const void *a_arg, const void *b_arg)
{
    struct cio_chunk *a = *(struct cio_chunk **) a_arg;
    struct cio_chunk *b = *(struct cio_chunk **) b_arg;

    return strcmp(a->name, b->name);
}

static struct flb_config *make_ctx_fs(const char *root, const char *rejected)
{
    struct cio_options opts;
    struct flb_config *ctx = flb_config_init();
    TEST_CHECK(ctx != NULL);

    ctx->storage_path           = flb_strdup(root);
    ctx->storage_keep_rejected  = FLB_TRUE;
    ctx->storage_rejected_path  = flb_strdup(rejected);

    cio_options_init(&opts);
    opts.root_path = ctx->storage_path;
    opts.flags     = CIO_OPEN | CIO_CHECKSUM;
    opts.log_cb    = NULL;

    ctx->cio = cio_create(&opts);
    TEST_CHECK(ctx->cio != NULL);

    /* mimic engine behavior: load + qsort */
    TEST_CHECK(cio_load(ctx->cio, NULL) == 0);
    cio_qsort(ctx->cio, sort_chunk_by_name);

    return ctx;
}

static struct cio_chunk *make_src_chunk(struct flb_config *ctx,
                                        int storage_type,    /* FLB_STORAGE_FS */
                                        const char *stream_name,
                                        const char *file_name,
                                        const char *payload)
{
    int err = 0;
    int cio_type = storage_type;
    struct cio_stream *st = NULL;
    struct cio_chunk *ch = NULL;

    st = cio_stream_get(ctx->cio, stream_name);
    if (!st) {
        st = cio_stream_create(ctx->cio, stream_name, cio_type);
    }
    TEST_CHECK(st != NULL);

    ch = cio_chunk_open(ctx->cio, st, file_name, CIO_OPEN, 0, &err);
    TEST_CHECK(ch != NULL);

    TEST_CHECK(cio_chunk_write(ch, payload, strlen(payload)) == CIO_OK);
    TEST_CHECK(cio_chunk_sync(ch) == CIO_OK);

    return ch;
}

static void test_dlq_copy_from_fs_chunk(void)
{
    char root[256], rejdir[256], latest[1024];
    struct cio_chunk *src = NULL;
    struct flb_config *ctx = NULL;
    int rc;
    const char *payload =
        "{\"time\":\"2024-09-03 14:51:05.064735+00:00\",\"msg\":\"oops FS\"}\n";
    char latest_copy[1024];
    void  *content = NULL;
    size_t content_size = 0;
    char *base = NULL;

    tmpdir_for(root, sizeof(root), "fs");
    snprintf(rejdir, sizeof(rejdir), "%s/%s", root, "rejected");
    mkpath(rejdir);

    ctx = make_ctx_fs(root, "rejected");

    src = make_src_chunk(ctx, FLB_STORAGE_FS,
                         "in_tail",
                         "t0-0-0000000000.000000000.flb",
                         payload);

    rc = flb_storage_quarantine_chunk(ctx, src,
                                      "kube.var.log.containers.test",
                                      400, "http");
    TEST_CHECK(rc == 0);

    TEST_CHECK(find_latest_flb(rejdir, latest, sizeof(latest)) == 0);

    /* get just the filename (basename) */
    strncpy(latest_copy, latest, sizeof(latest_copy)-1);
    latest_copy[sizeof(latest_copy)-1] = '\0';
    base = basename(latest_copy);

    TEST_CHECK(read_dlq_chunk_content(ctx, "rejected", base, &content, &content_size) == 0);
    TEST_CHECK(content != NULL);
    TEST_CHECK(content_size > 0);
    TEST_CHECK(buf_contains(content, content_size, payload, strlen(payload)) == 1);

    flb_free(content);
    cio_chunk_close(src, CIO_FALSE);
    test_cleanup_with_cio(ctx, root);
}

static void test_dlq_disabled_no_copy(void)
{
    char root[256], rejdir[256], latest[1024];
    struct cio_chunk *src = NULL;
    struct flb_config *ctx = NULL;
    struct cio_options opts;
    int rc;
    const char *payload = "{\"msg\":\"should not be copied\"}\n";

    tmpdir_for(root, sizeof(root), "disabled");
    snprintf(rejdir, sizeof(rejdir), "%s/%s", root, "rejected");
    mkpath(rejdir);

    /* DLQ disabled */
    ctx = flb_config_init();
    TEST_CHECK(ctx != NULL);

    ctx->storage_path = flb_strdup(root);
    ctx->storage_keep_rejected = FLB_FALSE;
    ctx->storage_rejected_path = flb_strdup("rejected");

    cio_options_init(&opts);
    opts.root_path = ctx->storage_path;
    opts.flags     = CIO_OPEN;
    ctx->cio = cio_create(&opts);
    TEST_CHECK(ctx->cio != NULL);

    src = make_src_chunk(ctx, FLB_STORAGE_FS,
                         "in_tail",
                         "t1-0.flb",
                         payload);

    /* Attempt to copy: should fail because DLQ is disabled */
    rc = flb_storage_quarantine_chunk(ctx, src,
                                      "tag", 400, "out");
    TEST_CHECK(rc != 0);

    TEST_CHECK(find_latest_flb(rejdir, latest, sizeof(latest)) != 0);

    cio_chunk_close(src, CIO_FALSE);
    test_cleanup_with_cio(ctx, root);
}

static void test_dlq_restores_chunk_state_when_initially_down(void)
{
    char root[256], rejdir[256];
    struct flb_config *ctx = NULL;
    struct cio_chunk *src = NULL;
    int rc;
    const char *payload = "{\"msg\":\"state-restore-down\"}\n";

    tmpdir_for(root, sizeof(root), "restore-down");
    snprintf(rejdir, sizeof(rejdir), "%s/%s", root, "rejected");
    mkpath(rejdir);

    ctx = make_ctx_fs(root, "rejected");

    /* Create the  chunk */
    src = make_src_chunk(ctx, FLB_STORAGE_FS,
                         "in_tail",
                         "restore-down-0-0000000000.000000000.flb",
                         payload);
    TEST_CHECK(src != NULL);

    if (cio_chunk_is_up(src) == CIO_TRUE) {
        TEST_CHECK(cio_chunk_down(src) == CIO_OK);
    }
    TEST_CHECK(cio_chunk_is_up(src) != CIO_TRUE);

    rc = flb_storage_quarantine_chunk(ctx, src,
                                      "tag.down", 500, "out_http");
    TEST_CHECK(rc == 0);

    TEST_CHECK(cio_chunk_is_up(src) != CIO_TRUE);

    cio_chunk_close(src, CIO_FALSE);
    test_cleanup_with_cio(ctx, root);
}

static void test_dlq_preserves_chunk_state_when_initially_up(void)
{
    char root[256], rejdir[256];
    struct flb_config *ctx = NULL;
    struct cio_chunk *src = NULL;
    int rc;
    const char *payload = "{\"msg\":\"state-preserve-up\"}\n";

    tmpdir_for(root, sizeof(root), "preserve-up");
    snprintf(rejdir, sizeof(rejdir), "%s/%s", root, "rejected");
    mkpath(rejdir);

    ctx = make_ctx_fs(root, "rejected");

    src = make_src_chunk(ctx, FLB_STORAGE_FS,
                         "preserve_in",
                         "preserve-up-0-0000000000.000000000.flb",
                         payload);
    TEST_CHECK(src != NULL);

    if (cio_chunk_is_up(src) != CIO_TRUE) {
        TEST_CHECK(cio_chunk_up_force(src) == CIO_OK);
    }
    TEST_CHECK(cio_chunk_is_up(src) == CIO_TRUE);

    /* The source holds the only up slot throughout the copy. */
    TEST_CHECK(cio_set_max_chunks_up(ctx->cio, 1) == CIO_OK);
    rc = flb_storage_quarantine_chunk(ctx, src,
                                      "tag.up", 502, "out_es");
    TEST_CHECK(rc == 0);
    TEST_CHECK(count_flb_files(rejdir) == 1);
    TEST_CHECK(((struct cio_ctx *) ctx->cio)->total_chunks_up == 1);
    TEST_CHECK(cio_chunk_is_up(src) == CIO_TRUE);

    cio_chunk_close(src, CIO_FALSE);
    test_cleanup_with_cio(ctx, root);
}

static void test_dlq_respects_size_limit(void)
{
    char root[256], rejdir[256], latest[1024];
    struct flb_config *ctx = NULL;
    struct cio_chunk *src = NULL;
    int rc;
    const char *payload = "{\"msg\":\"this payload exceeds 16 bytes\"}\n";

    tmpdir_for(root, sizeof(root), "size-limit");
    snprintf(rejdir, sizeof(rejdir), "%s/%s", root, "rejected");
    mkpath(rejdir);

    ctx = make_ctx_fs(root, "rejected");
    ctx->storage_rejected_limit = flb_strdup("16");
    TEST_CHECK(ctx->storage_rejected_limit != NULL);

    src = make_src_chunk(ctx, FLB_STORAGE_FS,
                         "limit_in",
                         "limit-0-0000000000.000000000.flb",
                         payload);
    TEST_CHECK(src != NULL);

    rc = flb_storage_quarantine_chunk(ctx, src,
                                      "tag.limit", 500, "out_http");
    TEST_CHECK(rc != 0);

    TEST_CHECK(find_latest_flb(rejdir, latest, sizeof(latest)) != 0);

    cio_chunk_close(src, CIO_FALSE);
    test_cleanup_with_cio(ctx, root);
}

/*
 * Restart with a rejected chunk already on disk and release its up slot the
 * same way in_storage_backlog does. The size limit must still account for the
 * content of the recovered chunk even though ChunkIO no longer maps it.
 */
static struct flb_config *restart_with_down_dlq_chunk(const char *root,
                                                      const char *payload,
                                                      struct cio_chunk **out)
{
    int rc;
    struct flb_config *ctx;
    struct cio_chunk *src;
    struct cio_chunk *dlq_chunk;
    struct cio_stream *dlq;

    *out = NULL;

    /* First run: store one rejected chunk in the DLQ */
    ctx = make_ctx_fs(root, "rejected");
    src = make_src_chunk(ctx, FLB_STORAGE_FS,
                         "in_tail",
                         "recovered-0-0000000000.000000000.flb",
                         payload);
    TEST_CHECK(src != NULL);
    rc = flb_storage_quarantine_chunk(ctx, src, "tag.recovered", 500, "out_http");
    TEST_CHECK(rc == 0);
    cio_chunk_close(src, CIO_TRUE);
    free_ctx(ctx);

    /* Second run: ChunkIO recovers the DLQ chunk while loading the stream */
    ctx = make_ctx_fs(root, "rejected");
    dlq = cio_stream_get(ctx->cio, "rejected");
    TEST_CHECK(dlq != NULL);
    if (!dlq) {
        return ctx;
    }
    TEST_CHECK(mk_list_size(&dlq->chunks) == 1);
    if (mk_list_size(&dlq->chunks) != 1) {
        return ctx;
    }

    dlq_chunk = mk_list_entry_first(&dlq->chunks, struct cio_chunk, _head);
    TEST_CHECK(cio_chunk_is_up(dlq_chunk) == CIO_TRUE);
    TEST_CHECK(cio_chunk_get_content_size(dlq_chunk) == (ssize_t) strlen(payload));

    /* Mimic sb_segregate_chunks(): keep the file but free its up slot */
    TEST_CHECK(cio_chunk_down(dlq_chunk) == CIO_OK);
    TEST_CHECK(cio_chunk_is_up(dlq_chunk) == CIO_FALSE);
    TEST_CHECK(((struct cio_ctx *) ctx->cio)->total_chunks_up == 0);

    *out = dlq_chunk;

    return ctx;
}

static void check_dlq_limit_counts_recovered_down_chunks(int legacy)
{
    FILE *fp;
    char path[512];
    unsigned char zero_length[4] = {0};
    char root[256], rejdir[256], limit[32];
    struct flb_config *ctx = NULL;
    struct cio_chunk *src = NULL;
    struct cio_chunk *dlq_chunk = NULL;
    int rc;
    const char *payload = "{\"msg\":\"recovered rejected chunk\"}\n";
    const char *small_payload = "{}\n";

    tmpdir_for(root, sizeof(root), "recovered-limit");
    snprintf(rejdir, sizeof(rejdir), "%s/%s", root, "rejected");
    mkpath(rejdir);

    ctx = restart_with_down_dlq_chunk(root, payload, &dlq_chunk);
    TEST_CHECK(dlq_chunk != NULL);
    TEST_CHECK(count_flb_files(rejdir) == 1);

    if (legacy) {
        /* Model a down chunk whose legacy header has no stored length. */
        TEST_ASSERT(dlq_chunk != NULL);
        join_path(path, sizeof(path), rejdir, dlq_chunk->name);
        fp = fopen(path, "r+b");
        TEST_ASSERT(fp != NULL);
        TEST_ASSERT(fseek(fp, CIO_FILE_CONTENT_LENGTH_OFFSET, SEEK_SET) == 0);
        TEST_ASSERT(fwrite(zero_length, 1, sizeof(zero_length), fp) == sizeof(zero_length));
        TEST_ASSERT(fclose(fp) == 0);
    }

    /* The recovered content alone reaches the limit */
    snprintf(limit, sizeof(limit), "%zu", strlen(payload));
    ctx->storage_rejected_limit = flb_strdup(limit);
    TEST_CHECK(ctx->storage_rejected_limit != NULL);

    src = make_src_chunk(ctx, FLB_STORAGE_FS,
                         "in_tail",
                         "next-0-0000000000.000000000.flb",
                         small_payload);
    TEST_CHECK(src != NULL);

    rc = flb_storage_quarantine_chunk(ctx, src, "tag.next", 500, "out_http");
    TEST_CHECK(rc != 0);
    TEST_CHECK(count_flb_files(rejdir) == 1);

    /* Enforcing the limit must not bring the recovered chunk back up */
    if (dlq_chunk) {
        TEST_CHECK(cio_chunk_is_up(dlq_chunk) == CIO_FALSE);
    }
    TEST_CHECK(((struct cio_ctx *) ctx->cio)->total_chunks_up == 1);

    cio_chunk_close(src, CIO_FALSE);
    test_cleanup_with_cio(ctx, root);
}

static void test_dlq_limit_counts_recovered_down_chunks(void)
{
    check_dlq_limit_counts_recovered_down_chunks(FLB_FALSE);
}

static void test_dlq_limit_counts_legacy_down_chunks(void)
{
    check_dlq_limit_counts_recovered_down_chunks(FLB_TRUE);
}

static void test_dlq_limit_uses_content_size_of_down_chunks(void)
{
    char root[256], rejdir[256], limit[32];
    struct flb_config *ctx = NULL;
    struct cio_chunk *src = NULL;
    struct cio_chunk *dlq_chunk = NULL;
    int rc;
    const char *payload = "{\"msg\":\"recovered rejected chunk\"}\n";
    const char *small_payload = "{}\n";

    tmpdir_for(root, sizeof(root), "recovered-room");
    snprintf(rejdir, sizeof(rejdir), "%s/%s", root, "rejected");
    mkpath(rejdir);

    ctx = restart_with_down_dlq_chunk(root, payload, &dlq_chunk);
    TEST_CHECK(dlq_chunk != NULL);

    /*
     * Leave exactly enough room for the next copy. Counting the on-disk file
     * size (header plus preallocated space) instead of content would reject it.
     */
    snprintf(limit, sizeof(limit), "%zu", strlen(payload) + strlen(small_payload));
    ctx->storage_rejected_limit = flb_strdup(limit);
    TEST_CHECK(ctx->storage_rejected_limit != NULL);

    src = make_src_chunk(ctx, FLB_STORAGE_FS,
                         "in_tail",
                         "room-0-0000000000.000000000.flb",
                         small_payload);
    TEST_CHECK(src != NULL);

    rc = flb_storage_quarantine_chunk(ctx, src, "tag.room", 500, "out_http");
    TEST_CHECK(rc == 0);
    TEST_CHECK(count_flb_files(rejdir) == 2);

    /* Closing the successful copy must not free its share of the limit. */
    rc = flb_storage_quarantine_chunk(ctx, src, "tag.full", 500, "out_http");
    TEST_CHECK(rc != 0);
    TEST_CHECK(count_flb_files(rejdir) == 2);
    if (dlq_chunk) {
        TEST_CHECK(cio_chunk_is_up(dlq_chunk) == CIO_FALSE);
    }

    cio_chunk_close(src, CIO_FALSE);
    test_cleanup_with_cio(ctx, root);
}

#ifndef _WIN32
static void test_dlq_failed_mapping(void)
{
    char root[256];
    char dir[512];
    char path[768];
    struct flb_config *ctx;
    struct cio_chunk *src;
    struct rlimit saved;
    struct rlimit limit;
    void (*handler)(int);
    FILE *file;
    int rc;
    int existing;

    tmpdir_for(root, sizeof(root), "mapping");
    join_path(dir, sizeof(dir), root, "rejected");
    TEST_ASSERT(mkpath(dir) == 0);
    ctx = make_ctx_fs(root, "rejected");
    src = make_src_chunk(ctx, FLB_STORAGE_FS, "input",
                         "mapping-0-0000000000.000000000.flb", "payload");
    TEST_ASSERT(src != NULL);
    TEST_ASSERT(cio_set_max_chunks_up(ctx->cio, 1) == CIO_OK);
    snprintf(path, sizeof(path), "%s/tag_502_out_%p.flb", dir, (void *) src);

    /* Allow creation but fail the initial allocation after opening the file. */
    TEST_ASSERT(getrlimit(RLIMIT_FSIZE, &saved) == 0);
    limit = saved;
    limit.rlim_cur = 0;
    for (existing = 0; existing <= 1; existing++) {
        if (existing) {
            file = fopen(path, "wb");
            TEST_ASSERT(file != NULL);
            fclose(file);
        }

        handler = signal(SIGXFSZ, SIG_IGN);
        TEST_ASSERT(handler != SIG_ERR);
        if (setrlimit(RLIMIT_FSIZE, &limit) != 0) {
            signal(SIGXFSZ, handler);
            TEST_CHECK(0);
            break;
        }
        rc = flb_storage_quarantine_chunk(ctx, src, "tag", 502, "out");
        TEST_ASSERT(setrlimit(RLIMIT_FSIZE, &saved) == 0);
        signal(SIGXFSZ, handler);

        TEST_CHECK(rc == -1);
        TEST_CHECK(count_flb_files(dir) == existing);
        TEST_CHECK(cio_chunk_is_up(src) == CIO_TRUE);
    }
    FLB_UNLINK(path);
    cio_chunk_close(src, CIO_FALSE);
    test_cleanup_with_cio(ctx, root);
}
#endif

TEST_LIST = {
#ifndef _WIN32
    { "dlq_failed_mapping", test_dlq_failed_mapping },
#endif
    { "dlq_copy_from_fs_chunk",  test_dlq_copy_from_fs_chunk },
    { "dlq_disabled_no_copy",    test_dlq_disabled_no_copy },
    { "dlq_restores_chunk_state_when_initially_down",   test_dlq_restores_chunk_state_when_initially_down },
    { "dlq_preserves_chunk_state_when_initially_up",    test_dlq_preserves_chunk_state_when_initially_up },
    { "dlq_respects_size_limit", test_dlq_respects_size_limit },
    { "dlq_limit_counts_recovered_down_chunks",
      test_dlq_limit_counts_recovered_down_chunks },
    { "dlq_limit_counts_legacy_down_chunks",
      test_dlq_limit_counts_legacy_down_chunks },
    { "dlq_limit_uses_content_size_of_down_chunks",
      test_dlq_limit_uses_content_size_of_down_chunks },
    { NULL, NULL }
};
