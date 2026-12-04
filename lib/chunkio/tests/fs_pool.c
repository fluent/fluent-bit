/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Chunk I/O
 *  =========
 *
 *  Copyright (C) 2015-2026 The Fluent Bit Authors
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */

/*  File-slot pool tests: bounded chunk file names, recycle-on-delete,
 *  recovery, backlog fallback and concurrency.
 */

#ifndef _WIN32
#include <sys/mman.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <unistd.h>
#endif
#include <fcntl.h>
#include <stdint.h>
#include <inttypes.h>
#ifdef _WIN32
#include <io.h>
#else
#include <dirent.h>
#endif
#include <sys/types.h>
#include <sys/stat.h>

#include <chunkio/chunkio.h>
#include <chunkio/cio_log.h>
#include <chunkio/cio_scan.h>
#include <chunkio/cio_file.h>
#include <chunkio/cio_meta.h>
#include <chunkio/cio_stream.h>
#include <chunkio/cio_utils.h>
#include <chunkio/cio_error.h>
#include <chunkio/cio_stats.h>
#include <chunkio/cio_file_native.h>

#include "cio_tests_internal.h"

#ifdef _WIN32
/*
 * chunkio_compat.h (via cio_chunk.h) already includes winsock2.h and
 * windows.h in the right order; include it explicitly after the chunkio
 * headers for the CreateThread-based concurrency test.
 */
#include <windows.h>
#endif

#define CIO_POOL_NAME "pool-test"

#define POOL_SIZE 4

static char pool_env_buf[512];

static char *pool_env(void)
{
    if (pool_env_buf[0] == '\0') {
#ifdef _WIN32
        snprintf(pool_env_buf, sizeof(pool_env_buf),
                 "/tmp/cio-fs-pool-test-%lu/",
                 (unsigned long) GetCurrentProcessId());
#else
        snprintf(pool_env_buf, sizeof(pool_env_buf),
                 "/tmp/cio-fs-pool-test-%ld/", (long) getpid());
#endif
    }

    return pool_env_buf;
}

static int payload_is(const char *buf, size_t size, const char *literal)
{
    size_t len = strlen(literal);

    return (buf != NULL && size == len && memcmp(buf, literal, len) == 0);
}

extern int cio_file_test_map_fail_once;

#ifndef _WIN32
/*
 * pthread_barrier_t is not available on macOS, so use a small mutex/cond
 * barrier for the threaded tests instead.
 */
typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    int count;
    int waiting;
    int generation;
    int abort;
} test_barrier_t;

static void test_barrier_init(test_barrier_t *b, int count)
{
    pthread_mutex_init(&b->mutex, NULL);
    pthread_cond_init(&b->cond, NULL);
    b->count = count;
    b->waiting = 0;
    b->generation = 0;
    b->abort = 0;
}

static int test_barrier_wait(test_barrier_t *b)
{
    int gen;

    pthread_mutex_lock(&b->mutex);
    if (b->abort) {
        pthread_mutex_unlock(&b->mutex);

        return -1;
    }
    gen = b->generation;
    b->waiting++;

    if (b->waiting == b->count) {
        b->generation++;
        b->waiting = 0;
        pthread_cond_broadcast(&b->cond);
    }
    else {
        while (gen == b->generation && b->abort == 0) {
            pthread_cond_wait(&b->cond, &b->mutex);
        }
        if (b->abort) {
            pthread_mutex_unlock(&b->mutex);

            return -1;
        }
    }
    pthread_mutex_unlock(&b->mutex);

    return 0;
}

static void test_barrier_abort(test_barrier_t *b)
{
    pthread_mutex_lock(&b->mutex);
    b->abort = 1;
    pthread_cond_broadcast(&b->cond);
    pthread_mutex_unlock(&b->mutex);
}

static void test_barrier_destroy(test_barrier_t *b)
{
    pthread_mutex_destroy(&b->mutex);
    pthread_cond_destroy(&b->cond);
}
#endif

/* Set a deterministic mtime for ordering tests */
static void set_file_mtime(const char *path, time_t sec, long nsec)
{
#ifdef _WIN32
    HANDLE h;
    FILETIME ft;
    ULARGE_INTEGER t;

    h = CreateFileA(path, FILE_WRITE_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return;
    }

    t.QuadPart = ((ULONGLONG) (sec + 11644473600LL)) * 10000000ULL +
                 (ULONGLONG) (nsec / 100);
    ft.dwLowDateTime = t.LowPart;
    ft.dwHighDateTime = t.HighPart;
    SetFileTime(h, NULL, NULL, &ft);
    CloseHandle(h);
#else
    struct timespec ts[2];

    ts[0].tv_sec = sec;
    ts[0].tv_nsec = nsec;
    ts[1] = ts[0];
    utimensat(AT_FDCWD, path, ts, 0);
#endif
}

/* Logging callback, once called it just turn on the log_check flag */
static int log_cb(struct cio_ctx *ctx, int level, const char *file, int line,
                  char *str)
{
    (void) ctx;
    (void) level;

    printf("[cio-test-pool] %-60s => %s:%i\n", str, file, line);
    return 0;
}

/* Count regular files inside a stream directory */
#ifdef _WIN32
static int count_stream_files(const char *stream)
{
    int n = 0;
    char pattern[512];
    struct _finddata_t fd;
    intptr_t handle;

    snprintf(pattern, sizeof(pattern), "%s%s\\*", pool_env(), stream);
    handle = _findfirst(pattern, &fd);
    if (handle == -1) {
        return -1;
    }

    do {
        if (fd.name[0] == '.') {
            continue;
        }
        if ((fd.attrib & _A_SUBDIR) == 0) {
            n++;
        }
    } while (_findnext(handle, &fd) == 0);

    _findclose(handle);
    return n;
}
#else
static int count_stream_files(const char *stream)
{
    int n = 0;
    char path[512];
    DIR *dir;
    struct dirent *ent;

    snprintf(path, sizeof(path), "%s%s", pool_env(), stream);
    dir = opendir(path);
    if (!dir) {
        return -1;
    }

    while ((ent = readdir(dir)) != NULL) {
        struct stat sb;
        char fpath[1024];

        if (ent->d_name[0] == '.') {
            continue;
        }
        if (ent->d_type == DT_REG) {
            n++;
        }
        else if (ent->d_type == DT_UNKNOWN) {
            snprintf(fpath, sizeof(fpath), "%s/%s", path, ent->d_name);
            if (stat(fpath, &sb) == 0 && S_ISREG(sb.st_mode)) {
                n++;
            }
        }
    }
    closedir(dir);

    return n;
}
#endif

static struct cio_ctx *pool_ctx_create(int pool_size, int extra_flags)
{
    struct cio_options opts;
    struct cio_ctx *ctx;

    cio_options_init(&opts);
    opts.root_path = pool_env();
    opts.log_cb = log_cb;
    opts.flags = CIO_CHECKSUM | extra_flags;
    opts.file_pool_size = pool_size;

    ctx = cio_create(&opts);
    return ctx;
}

static int write_and_close(struct cio_ctx *ctx, struct cio_stream *st,
                           const char *name, const char *payload,
                           int delete_chunk)
{
    int err;
    int ret = CIO_OK;
    void *out_buf = NULL;
    size_t out_size = 0;
    struct cio_chunk *chunk;

    chunk = cio_chunk_open(ctx, st, name, CIO_OPEN, 4096, &err);
    if (!chunk) {
        return -1;
    }

    if (payload) {
        ret = cio_chunk_write(chunk, payload, strlen(payload));
        if (ret != CIO_OK) {
            cio_chunk_close(chunk, CIO_TRUE);
            return -1;
        }

        /* read back while the chunk is up: catches stale slot content */
        ret = cio_chunk_get_content_copy(chunk, &out_buf, &out_size);
        if (ret != CIO_OK || out_size != strlen(payload) ||
            memcmp(out_buf, payload, out_size) != 0) {
            if (out_buf) {
                free(out_buf);
            }
            cio_chunk_close(chunk, CIO_TRUE);
            return -1;
        }
        free(out_buf);
    }

    cio_chunk_close(chunk, delete_chunk ? CIO_TRUE : CIO_FALSE);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* 1. name parsing helpers                                                    */
/* ------------------------------------------------------------------------- */
static void test_pool_slot_name_parse()
{
    char name[64];

    printf("\n");

    TEST_CHECK(cio_stream_pool_slot_from_name("slot-000000.flb") == 0);
    TEST_CHECK(cio_stream_pool_slot_from_name("slot-000123.flb") == 123);
    TEST_CHECK(cio_stream_pool_slot_from_name("slot-999999.flb") == 999999);
    TEST_CHECK(cio_stream_pool_slot_from_name("other-000001.flb") == -1);
    TEST_CHECK(cio_stream_pool_slot_from_name("slot-.flb") == -1);

    /* only the canonical slot-<6 digits>.flb form is a slot */
    TEST_CHECK(cio_stream_pool_slot_from_name("slot-5.flb") == -1);
    TEST_CHECK(cio_stream_pool_slot_from_name("slot-5") == -1);
    TEST_CHECK(cio_stream_pool_slot_from_name("slot-000005") == -1);
    TEST_CHECK(cio_stream_pool_slot_from_name("slot-000005.flb.orig") == -1);
    TEST_CHECK(cio_stream_pool_slot_from_name("slot-0000005.flb") == -1);
    TEST_CHECK(cio_stream_pool_slot_from_name("slot-1000000.flb") == -1);
    TEST_CHECK(cio_stream_pool_slot_from_name("slot-00000a.flb") == -1);
    TEST_CHECK(cio_stream_pool_slot_from_name(NULL) == -1);

    cio_stream_pool_slot_name(7, name, sizeof(name));
    TEST_CHECK(strcmp(name, "slot-000007.flb") == 0);
    TEST_CHECK(cio_stream_pool_slot_from_name(name) == 7);
}

/* ------------------------------------------------------------------------- */
/* 2. pool disabled: legacy behaviour (unlink on delete)                      */
/* ------------------------------------------------------------------------- */
static void test_pool_disabled_legacy()
{
    int i;
    int n;
    int err;
    char name[64];
    char payload[64];
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(0, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    for (i = 0; i < 10; i++) {
        snprintf(name, sizeof(name), "chunk-%04d.flb", i);
        snprintf(payload, sizeof(payload), "payload-%d", i);
        err = write_and_close(ctx, st, name, payload, CIO_TRUE);
        TEST_CHECK(err == 0);
    }

    /* legacy: every deleted chunk is unlinked */
    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n == 0);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 5b. legacy (non-slot) chunk files are recovered in place, not redirected   */
/* ------------------------------------------------------------------------- */
static void test_pool_recovery_legacy_name()
{
    int err;
    int n;
    int found;
    size_t size;
    char *buf = NULL;
    struct mk_list *head;
    struct cio_chunk *chunk;
    struct cio_chunk *legacy = NULL;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    /* phase 1: write a chunk with the pool disabled (legacy unique name) */
    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(0, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    TEST_CHECK(st->pool_size == 0);

    err = write_and_close(ctx, st, "legacy-0001.flb", "legacy-payload",
                          CIO_FALSE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);

    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n == 1);

    /*
     * phase 2: enable the pool and rescan. The legacy file must be recovered
     * in place under its own name; no slot file may be created for it.
     */
    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(st->pool_size == 4);

    TEST_CHECK(mk_list_size(&st->chunks) == 1);
    TEST_CHECK(count_stream_files(CIO_POOL_NAME) == 1);

    found = 0;
    mk_list_foreach(head, &st->chunks) {
        chunk = mk_list_entry(head, struct cio_chunk, _head);
        TEST_CHECK(strcmp(chunk->name, "legacy-0001.flb") == 0);

        err = cio_chunk_get_content_copy(chunk, (void **) &buf, &size);
        TEST_CHECK(err == CIO_OK);
        if (err == CIO_OK) {
            TEST_CHECK(payload_is(buf, size, "legacy-payload"));
            found = 1;
            free(buf);
        }
    }
    TEST_CHECK(found == 1);

    /*
     * phase 3: new chunks use slots; the recovered legacy chunk is still
     * unlinked (not truncated) when it is deleted.
     */
    err = write_and_close(ctx, st, "new-0001.flb", "new-payload", CIO_TRUE);
    TEST_CHECK(err == 0);
    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n == 2);

    mk_list_foreach(head, &st->chunks) {
        chunk = mk_list_entry(head, struct cio_chunk, _head);
        if (strcmp(chunk->name, "legacy-0001.flb") == 0) {
            legacy = chunk;
            break;
        }
    }
    TEST_CHECK(legacy != NULL);
    if (legacy) {
        cio_chunk_close(legacy, CIO_TRUE);
    }

    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n == 1);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 3. pool enabled: file count stays bounded, content always correct          */
/* ------------------------------------------------------------------------- */
static void test_pool_reuse_bounds_files()
{
    int i;
    int n;
    char name[64];
    char payload[64];
    struct cio_ctx *ctx;
    struct cio_stream *st;
    struct cio_options opts;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    cio_options_init(&opts);
    opts.root_path = pool_env();
    opts.log_cb = log_cb;
    opts.file_pool_size = 4;
    ctx = cio_create(&opts);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    TEST_CHECK(st->pool_size == 4);
    TEST_CHECK(st->pool_busy != NULL);

    for (i = 0; i < 50; i++) {
        snprintf(name, sizeof(name), "logical-%04d.flb", i);
        snprintf(payload, sizeof(payload), "iteration-%d-payload", i);

        n = write_and_close(ctx, st, name, payload, CIO_TRUE);
        TEST_CHECK(n == 0);

        n = count_stream_files(CIO_POOL_NAME);
        TEST_CHECK(n >= 0 && n <= POOL_SIZE);
    }

    /* all slots ever used remain (truncated) after the loop; the exact count
     * depends on the allocation policy (lowest free slot first) */
    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n >= 1 && n <= POOL_SIZE);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 4. backlog: more live chunks than slots -> unique fallback names           */
/* ------------------------------------------------------------------------- */
static void test_pool_backlog_fallback()
{
    int i;
    int n;
    int err;
    char name[64];
    char payload[64];
    struct cio_ctx *ctx;
    struct cio_stream *st;
    struct cio_chunk *chunks[5];

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    TEST_CHECK(st->pool_size == 2);

    /* hold 5 live chunks: 2 pooled + 3 fallback */
    for (i = 0; i < 5; i++) {
        snprintf(name, sizeof(name), "backlog-%d.flb", i);
        snprintf(payload, sizeof(payload), "backlog-%d", i);
        chunks[i] = cio_chunk_open(ctx, st, name, CIO_OPEN, 4096, &err);
        TEST_CHECK(chunks[i] != NULL);
        err = cio_chunk_write(chunks[i], payload, strlen(payload));
        TEST_CHECK(err == CIO_OK);
    }

    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n == 5);

    for (i = 0; i < 5; i++) {
        cio_chunk_close(chunks[i], CIO_TRUE);
    }

    /* pooled files remain (truncated), fallback files are unlinked */
    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n == 2);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 5. recovery: scan keeps live chunks, frees empty slots, no collision       */
/* ------------------------------------------------------------------------- */
static void test_pool_recovery()
{
    int i;
    int n;
    int err;
    int found;
    size_t size;
    char *buf = NULL;
    char name[64];
    struct mk_list *head;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    /* phase 1: one live chunk (no delete) + one deleted */
    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    err = write_and_close(ctx, st, "keep.flb", "keep-payload", CIO_FALSE);
    TEST_CHECK(err == 0);
    err = write_and_close(ctx, st, "drop.flb", "drop-payload", CIO_TRUE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);

    /* phase 2: rescan the same root */
    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(st->pool_size == 4);

    TEST_CHECK(mk_list_size(&st->chunks) == 1);

    found = 0;
    mk_list_foreach(head, &st->chunks) {
        chunk = mk_list_entry(head, struct cio_chunk, _head);
        err = cio_chunk_get_content_copy(chunk, (void **) &buf, &size);
        TEST_CHECK(err == CIO_OK);
        if (err == CIO_OK) {
            TEST_CHECK(payload_is(buf, size, "keep-payload"));
            found = 1;
            free(buf);
        }
    }
    TEST_CHECK(found == 1);

    /* phase 3: new chunks must not clobber the recovered one */
    for (i = 0; i < 10; i++) {
        snprintf(name, sizeof(name), "after-%d.flb", i);
        err = write_and_close(ctx, st, name, "new-payload", CIO_TRUE);
        TEST_CHECK(err == 0);
    }

    found = 0;
    mk_list_foreach(head, &st->chunks) {
        chunk = mk_list_entry(head, struct cio_chunk, _head);
        err = cio_chunk_get_content_copy(chunk, (void **) &buf, &size);
        TEST_CHECK(err == CIO_OK);
        if (err == CIO_OK) {
            if (payload_is(buf, size, "keep-payload")) {
                found = 1;
            }
            TEST_CHECK(found == 1);
            free(buf);
        }
    }
    TEST_CHECK(found == 1);

    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n >= 1 && n <= POOL_SIZE);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 6. corrupt slot file is truncated during scan and becomes reusable         */
/* ------------------------------------------------------------------------- */
static void test_pool_corrupt_slot()
{
    int fd;
    int err;
    int n;
    char path[512];
    char garbage[256];
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    err = write_and_close(ctx, st, "corrupt-me.flb", "x", CIO_FALSE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);

    /* find the slot file and overwrite it with garbage */
    snprintf(path, sizeof(path), "%s%s/slot-000000.flb",
             pool_env(), CIO_POOL_NAME);
    fd = open(path, O_WRONLY | O_TRUNC);
    TEST_CHECK(fd != -1);
    if (fd != -1) {
        memset(garbage, 0x5a, sizeof(garbage));
        TEST_CHECK(write(fd, garbage, sizeof(garbage)) ==
                   (ssize_t) sizeof(garbage));
        close(fd);
    }

    /* rescan with delete-irrecoverable: the corrupt slot is truncated */
    ctx = pool_ctx_create(2, CIO_DELETE_IRRECOVERABLE);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);

    /* the slot file remains but must be empty (reusable) */
    {
        struct stat sb;
        TEST_CHECK(stat(path, &sb) == 0);
        TEST_CHECK(sb.st_size == 0);
    }

    /* and a new chunk must reuse the reclaimed slot 0, not fall through */
    err = write_and_close(ctx, st, "reuse.flb", "reuse-payload", CIO_TRUE);
    TEST_CHECK(err == 0);

    {
        struct stat sb;
        char path2[512];

        TEST_CHECK(stat(path, &sb) == 0);
        TEST_CHECK(sb.st_size == 0);
        snprintf(path2, sizeof(path2), "%s%s/slot-000001.flb",
                 pool_env(), CIO_POOL_NAME);
        TEST_CHECK(stat(path2, &sb) != 0);
    }

    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n == 1);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 7. pool allocator lock: no double allocation under threads                 */
/* ------------------------------------------------------------------------- */
#ifndef _WIN32
struct lock_thread {
    struct cio_stream *st;
    int iterations;
    int errors;
};

static volatile int held[POOL_SIZE];

static void *lock_worker(void *arg)
{
    int i;
    int slot;
    struct lock_thread *t = arg;

    for (i = 0; i < t->iterations; i++) {
        slot = cio_stream_pool_acquire(t->st);
        if (slot < 0 || slot >= POOL_SIZE) {
            t->errors++;
            continue;
        }

        /* if the slot was already held, the lock is broken */
        if (__sync_fetch_and_add(&held[slot], 1) != 0) {
            t->errors++;
        }
        sched_yield();
        __sync_fetch_and_sub(&held[slot], 1);

        cio_stream_pool_release(t->st, slot);
    }

    return NULL;
}

static void test_pool_lock_threads()
{
    int i;
    pthread_t threads[4];
    int created;
    struct lock_thread args[4];
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    memset((void *) held, 0, sizeof(held));

    created = 0;
    for (i = 0; i < 4; i++) {
        args[i].st = st;
        args[i].iterations = 5000;
        args[i].errors = 0;
        if (pthread_create(&threads[i], NULL, lock_worker,
                           &args[i]) != 0) {
            TEST_CHECK(0);
            break;
        }
        created++;
    }
    for (i = 0; i < created; i++) {
        pthread_join(threads[i], NULL);
        TEST_CHECK(args[i].errors == 0);
    }
    if (created < 4) {
        cio_destroy(ctx);
        return;
    }

    /* pool must be fully free again */
    for (i = 0; i < POOL_SIZE; i++) {
        TEST_CHECK(held[i] == 0);
    }

    /* and allocation must still hand out every slot */
    {
        int slots[POOL_SIZE];

        for (i = 0; i < POOL_SIZE; i++) {
            slots[i] = cio_stream_pool_acquire(st);
            TEST_CHECK(slots[i] >= 0);
        }
        for (i = 0; i < POOL_SIZE; i++) {
            if (slots[i] >= 0) {
                cio_stream_pool_release(st, slots[i]);
            }
        }
    }

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 8. threaded chunk create/write/delete over the pool                       */
/* ------------------------------------------------------------------------- */
struct chunk_thread {
    struct cio_ctx *ctx;
    struct cio_stream *st;
    int tid;
    int iterations;
    int errors;
};

static void *chunk_worker(void *arg)
{
    int i;
    int err;
    char name[64];
    char payload[96];
    char *buf = NULL;
    size_t size = 0;
    struct cio_chunk *chunk;
    struct chunk_thread *t = arg;

    for (i = 0; i < t->iterations; i++) {
        snprintf(name, sizeof(name), "t%d-chunk-%d.flb", t->tid, i);
        snprintf(payload, sizeof(payload), "thread-%d-iteration-%d", t->tid, i);

        chunk = cio_chunk_open(t->ctx, t->st, name, CIO_OPEN, 4096, &err);
        if (!chunk) {
            t->errors++;
            continue;
        }
        if (cio_chunk_write(chunk, payload, strlen(payload)) != CIO_OK) {
            t->errors++;
            cio_chunk_close(chunk, CIO_TRUE);
            continue;
        }
        if (cio_chunk_get_content_copy(chunk, (void **) &buf, &size) != CIO_OK ||
            size != strlen(payload) || memcmp(buf, payload, size) != 0) {
            t->errors++;
        }
        if (buf) {
            free(buf);
            buf = NULL;
        }
        cio_chunk_close(chunk, CIO_TRUE);
    }

    return NULL;
}

static void test_pool_threaded_chunks()
{
    int i;
    int n;
    int created;
    pthread_t threads[2];
    struct chunk_thread args[2];
    struct cio_ctx *ctx;
    struct cio_stream *streams[2];

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(8, 0);
    TEST_CHECK(ctx != NULL);
    /* avoid the global up-chunk counter becoming the bottleneck in this test */
    cio_set_max_chunks_up(ctx, 1024);

    /*
     * Fluent Bit gives each input its own stream, so concurrent input threads
     * never share a stream object; model that here.
     */
    for (i = 0; i < 2; i++) {
        char sname[64];
        snprintf(sname, sizeof(sname), "pool-t%d", i);
        streams[i] = cio_stream_create(ctx, sname, CIO_STORE_FS);
        TEST_CHECK(streams[i] != NULL);
        TEST_CHECK(streams[i]->pool_size == 8);
    }

    created = 0;
    for (i = 0; i < 2; i++) {
        args[i].ctx = ctx;
        args[i].st = streams[i];
        args[i].tid = i;
        args[i].iterations = 30;
        args[i].errors = 0;
        if (pthread_create(&threads[i], NULL, chunk_worker,
                           &args[i]) != 0) {
            TEST_CHECK(0);
            break;
        }
        created++;
    }
    for (i = 0; i < created; i++) {
        pthread_join(threads[i], NULL);
        TEST_CHECK(args[i].errors == 0);
    }
    if (created < 2) {
        cio_destroy(ctx);
        return;
    }

    for (i = 0; i < 2; i++) {
        char sname[64];
        snprintf(sname, sizeof(sname), "pool-t%d", i);
        n = count_stream_files(sname);
        TEST_CHECK(n >= 0 && n <= 8);
    }

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 10b. the max_chunks_up reservation under concurrent opens                  */
/* ------------------------------------------------------------------------- */
struct limit_thread {
    struct cio_ctx *ctx;
    struct cio_stream *st;
    test_barrier_t *barrier;
    struct cio_chunk *chunk;
    int tid;
    int errors;
};

static void *limit_worker(void *arg)
{
    struct limit_thread *t = arg;
    char name[64];
    int err = 0;

    snprintf(name, sizeof(name), "limit-%d.flb", t->tid);

    if (test_barrier_wait(t->barrier) != 0) {
        return NULL;
    }

    t->chunk = cio_chunk_open(t->ctx, t->st, name, CIO_OPEN_RW, 4096, &err);
    if (!t->chunk) {
        t->errors++;
    }

    return NULL;
}

static void test_pool_threaded_max_chunks()
{
    int i;
    int round;
    int ups;
    int created;
    pthread_t threads[8];
    test_barrier_t barrier;
    struct limit_thread args[8];
    struct cio_ctx *ctx;
    struct cio_stream *streams[8];

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(16, 0);
    TEST_CHECK(ctx != NULL);
    cio_set_max_chunks_up(ctx, 4);
    test_barrier_init(&barrier, 8);

    /*
     * Fluent Bit gives each input its own stream; the up-chunk counter and the
     * limit are context-wide, so that is what the threads race on.
     */
    for (i = 0; i < 8; i++) {
        char sname[64];
        snprintf(sname, sizeof(sname), "limit-t%d", i);
        streams[i] = cio_stream_create(ctx, sname, CIO_STORE_FS);
        TEST_CHECK(streams[i] != NULL);

        args[i].ctx = ctx;
        args[i].st = streams[i];
        args[i].barrier = &barrier;
        args[i].chunk = NULL;
        args[i].tid = i;
        args[i].errors = 0;
    }

    for (round = 0; round < 20; round++) {
        ups = 0;
        created = 0;

        for (i = 0; i < 8; i++) {
            args[i].chunk = NULL;
            args[i].errors = 0;
            if (pthread_create(&threads[i], NULL, limit_worker,
                               &args[i]) != 0) {
                TEST_CHECK(0);
                break;
            }
            created++;
        }

        if (created < 8) {
            /* release the started workers so join never waits on a party
             * that cannot arrive; no cancellation while holding the mutex */
            test_barrier_abort(&barrier);
            for (i = 0; i < created; i++) {
                pthread_join(threads[i], NULL);
            }
            break;
        }

        for (i = 0; i < 8; i++) {
            pthread_join(threads[i], NULL);
            TEST_CHECK(args[i].errors == 0);
            if (args[i].chunk != NULL &&
                cio_chunk_is_up(args[i].chunk) == CIO_TRUE) {
                ups++;
            }
        }

        /* exactly max_chunks_up opens must have succeeded, never more */
        TEST_CHECK(ups == 4);
        TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 4);

        for (i = 0; i < 8; i++) {
            if (args[i].chunk) {
                cio_chunk_close(args[i].chunk, CIO_TRUE);
            }
        }
        TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 0);
    }

    test_barrier_destroy(&barrier);
    cio_destroy(ctx);
}
#endif

#ifdef _WIN32
/* ------------------------------------------------------------------------- */
/* 10c. the same max_chunks_up race on the win32 thread/atomic path           */
/* ------------------------------------------------------------------------- */
struct limit_thread_win {
    struct cio_ctx *ctx;
    struct cio_stream *st;
    HANDLE start;
    HANDLE all_ready;
    LONG *ready;
    struct cio_chunk *chunk;
    int tid;
    int errors;
};

static DWORD WINAPI limit_worker_win(LPVOID arg)
{
    struct limit_thread_win *t = arg;
    char name[64];
    int err = 0;

    snprintf(name, sizeof(name), "limit-%d.flb", t->tid);

    /* signal that this worker reached the gate, then wait for the release */
    if (InterlockedIncrement(t->ready) == 8) {
        SetEvent(t->all_ready);
    }

    /* all workers wait on the same gate so their opens overlap */
    if (WaitForSingleObject(t->start, INFINITE) != WAIT_OBJECT_0) {
        t->errors++;
        return 0;
    }

    t->chunk = cio_chunk_open(t->ctx, t->st, name, CIO_OPEN_RW, 4096, &err);
    if (!t->chunk) {
        t->errors++;
    }

    return 0;
}

static void test_pool_threaded_max_chunks_win()
{
    int i;
    int j;
    int round;
    int ups;
    int created;
    LONG ready_count;
    DWORD wait_rc;
    HANDLE threads[8];
    HANDLE start_event;
    HANDLE all_ready;
    struct limit_thread_win args[8];
    struct cio_ctx *ctx;
    struct cio_stream *streams[8];

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(16, 0);
    TEST_CHECK(ctx != NULL);
    if (ctx == NULL) {
        return;
    }
    cio_set_max_chunks_up(ctx, 4);

    start_event = CreateEvent(NULL, TRUE, FALSE, NULL);
    all_ready = CreateEvent(NULL, TRUE, FALSE, NULL);
    TEST_CHECK(start_event != NULL);
    TEST_CHECK(all_ready != NULL);
    if (start_event == NULL || all_ready == NULL) {
        if (start_event != NULL) {
            CloseHandle(start_event);
        }
        if (all_ready != NULL) {
            CloseHandle(all_ready);
        }
        cio_destroy(ctx);
        return;
    }

    for (i = 0; i < 8; i++) {
        char sname[64];
        snprintf(sname, sizeof(sname), "limit-t%d", i);
        streams[i] = cio_stream_create(ctx, sname, CIO_STORE_FS);
        TEST_CHECK(streams[i] != NULL);

        args[i].ctx = ctx;
        args[i].st = streams[i];
        args[i].start = start_event;
        args[i].all_ready = all_ready;
        args[i].ready = &ready_count;
        args[i].chunk = NULL;
        args[i].tid = i;
        args[i].errors = 0;
    }

    for (round = 0; round < 20; round++) {
        ups = 0;
        created = 0;

        ResetEvent(start_event);
        ResetEvent(all_ready);
        ready_count = 0;

        for (i = 0; i < 8; i++) {
            args[i].chunk = NULL;
            args[i].errors = 0;
            threads[i] = CreateThread(NULL, 0, limit_worker_win, &args[i],
                                      0, NULL);
            if (threads[i] == NULL) {
                TEST_CHECK(0);
                break;
            }
            created++;
        }

        if (created == 8) {
            /* do not release the gate until every worker has reached it */
            if (WaitForSingleObject(all_ready, 5000) != WAIT_OBJECT_0) {
                TEST_CHECK(0);
            }
        }

        /* release whatever was created */
        SetEvent(start_event);

        if (created < 8) {
            for (j = 0; j < created; j++) {
                WaitForSingleObject(threads[j], INFINITE);
                CloseHandle(threads[j]);
                if (args[j].chunk != NULL) {
                    cio_chunk_close(args[j].chunk, CIO_TRUE);
                }
            }
            break;
        }

        wait_rc = WaitForMultipleObjects(created, threads, TRUE, INFINITE);
        if (wait_rc == WAIT_FAILED || wait_rc == WAIT_TIMEOUT) {
            TEST_CHECK(0);
            /* do not read worker state until every thread has terminated */
            for (j = 0; j < created; j++) {
                WaitForSingleObject(threads[j], INFINITE);
            }
        }

        for (i = 0; i < created; i++) {
            CloseHandle(threads[i]);
            TEST_CHECK(args[i].errors == 0);
            if (args[i].chunk != NULL &&
                cio_chunk_is_up(args[i].chunk) == CIO_TRUE) {
                ups++;
            }
        }

        TEST_CHECK(ups == 4);
        TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 4);

        for (i = 0; i < created; i++) {
            if (args[i].chunk) {
                cio_chunk_close(args[i].chunk, CIO_TRUE);
            }
        }
        TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 0);
    }

    CloseHandle(all_ready);
    CloseHandle(start_event);
    cio_destroy(ctx);
}
#endif

/* ------------------------------------------------------------------------- */
/* 10. pool size option is clamped to the supported maximum                   */
/* ------------------------------------------------------------------------- */
static void test_pool_option_clamp()
{
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(100000, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    TEST_CHECK(st->pool_size == 4096);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 11. invalid pool sizes fall back to disabled                               */
/* ------------------------------------------------------------------------- */
static void test_pool_option_invalid()
{
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(-5, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    TEST_CHECK(st->pool_size == 0);
    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 12. a single slot still recycles correctly                                 */
/* ------------------------------------------------------------------------- */
static void test_pool_single_slot()
{
    int i;
    int n;
    char name[64];
    char payload[64];
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(1, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    TEST_CHECK(st->pool_size == 1);

    for (i = 0; i < 10; i++) {
        snprintf(name, sizeof(name), "one-%04d.flb", i);
        snprintf(payload, sizeof(payload), "one-%d", i);
        n = write_and_close(ctx, st, name, payload, CIO_TRUE);
        TEST_CHECK(n == 0);
        n = count_stream_files(CIO_POOL_NAME);
        TEST_CHECK(n == 1);
    }

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 13. memory streams ignore the option and keep valid pool state             */
/* ------------------------------------------------------------------------- */
static void test_pool_mem_stream_ignores_option()
{
    int err;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(8, 0);
    TEST_CHECK(ctx != NULL);

    st = cio_stream_create(ctx, "mem-pool-test", CIO_STORE_MEM);
    TEST_CHECK(st != NULL);
    TEST_CHECK(st->pool_size == 0);
    TEST_CHECK(st->pool_busy == NULL);

    err = write_and_close(ctx, st, "mem-chunk.flb", "mem-payload", CIO_TRUE);
    TEST_CHECK(err == 0);

    /* destroy exercises pool_destroy() for the memory stream */
    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 14. delete by logical name resolves the real slot file and frees the slot  */
/* ------------------------------------------------------------------------- */
static void test_pool_delete_by_name()
{
    int err;
    int n;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    /* keep the chunk loaded, then delete it by its logical name */
    chunk = cio_chunk_open(ctx, st, "by-name.flb", CIO_OPEN, 4096, &err);
    TEST_CHECK(chunk != NULL);
    TEST_CHECK(cio_chunk_write(chunk, "by-name-payload", 15) == CIO_OK);
    TEST_CHECK(cio_chunk_delete(ctx, st, "by-name.flb") == CIO_OK);

    /* delete-by-name no longer frees the caller's chunk */
    TEST_CHECK(chunk->name != NULL);

    /* a second delete is a no-op, and the deleted chunk cannot come back up */
    TEST_CHECK(cio_chunk_delete(ctx, st, "by-name.flb") == CIO_OK);
    TEST_CHECK(cio_chunk_up_force(chunk) != CIO_OK);
    TEST_CHECK(cio_chunk_write(chunk, "x", 1) != CIO_OK);

    /*
     * Recreate the same logical name while the deleted handle is still in the
     * stream: delete-by-name must remove the current chunk, not return the
     * stale handle's no-op.
     */
    {
        struct cio_chunk *current;
        struct cio_file *current_cf;

        current = cio_chunk_open(ctx, st, "by-name.flb", CIO_OPEN_RW, 4096,
                                 &err);
        TEST_CHECK(current != NULL);
        TEST_CHECK(cio_chunk_write(current, "current", 7) == CIO_OK);
        TEST_CHECK(cio_chunk_delete(ctx, st, "by-name.flb") == CIO_OK);
        current_cf = (struct cio_file *) current->backend;
        TEST_CHECK(current_cf->file_deleted == CIO_TRUE);
        cio_chunk_close(current, CIO_FALSE);
    }

    /* exactly one (empty) slot file remains, no stale content */
    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n == 1);

    /*
     * Reuse the slot with a new chunk. Deleting the old chunk again must not
     * unlink the new chunk's file.
     */
    {
        struct cio_chunk *next;

        next = cio_chunk_open(ctx, st, "next.flb", CIO_OPEN_RW, 4096, &err);
        TEST_CHECK(next != NULL);
        TEST_CHECK(cio_chunk_write(next, "next-payload", 12) == CIO_OK);

        TEST_CHECK(cio_chunk_delete(ctx, st, "by-name.flb") == CIO_OK);

        cio_chunk_close(chunk, CIO_FALSE);
        TEST_CHECK(cio_chunk_delete(ctx, st, "next.flb") == CIO_OK);
        cio_chunk_close(next, CIO_FALSE);
    }
    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n == 1);

    /* the slot is reusable and the new chunk has no stale data */
    err = write_and_close(ctx, st, "after.flb", "next-payload", CIO_TRUE);
    TEST_CHECK(err == 0);
    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n == 1);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 14b. up-chunk counter balance: limit, failed maps and failed opens         */
/* ------------------------------------------------------------------------- */
static void test_pool_counter_balance()
{
    int err;
    int fd;
    size_t size;
    char *buf = NULL;
    char path[512];
    struct cio_chunk *a;
    struct cio_chunk *b;
    struct cio_chunk *loaded;
    struct cio_ctx *ctx;
    struct cio_stream *st;
    struct cio_options opts;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    cio_set_max_chunks_up(ctx, 1);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    /* A is up, B hits the limit and stays down */
    a = cio_chunk_open(ctx, st, "counter-a.flb", CIO_OPEN_RW, 4096, &err);
    TEST_CHECK(a != NULL && cio_chunk_is_up(a) == CIO_TRUE);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 1);

    b = cio_chunk_open(ctx, st, "counter-b.flb", CIO_OPEN_RW, 4096, &err);
    TEST_CHECK(b != NULL && cio_chunk_is_up(b) == CIO_FALSE);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 1);

    /* a read on a down chunk fails and must not touch the counter */
    TEST_CHECK(cio_meta_size(b) == -1);
    TEST_CHECK(cio_chunk_get_content(b, &buf, &size) != CIO_OK);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 1);

    /* the non-enforced up/down pair stays balanced */
    TEST_CHECK(cio_chunk_up_force(b) == CIO_OK);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 2);
    TEST_CHECK(cio_chunk_down(b) == CIO_OK);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 1);

    cio_chunk_close(b, CIO_TRUE);
    cio_chunk_close(a, CIO_TRUE);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 0);

    /* a failed open of a corrupt slot must not consume an up-slot */
    snprintf(path, sizeof(path), "%s%s/slot-000000.flb",
             pool_env(), CIO_POOL_NAME);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    TEST_CHECK(fd != -1);
    if (fd != -1) {
        TEST_CHECK(write(fd, "garbage-payload", 15) == 15);
        close(fd);
    }
    a = cio_chunk_open(ctx, st, "slot-000000.flb", CIO_OPEN_RD, 0, &err);
    TEST_CHECK(a == NULL);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 0);

    cio_destroy(ctx);
    cio_utils_recursive_delete(pool_env());

    /* pool disabled: delete-by-name keeps stock semantics (chunk untouched) */
    cio_options_init(&opts);
    opts.root_path = pool_env();
    opts.log_cb = log_cb;
    opts.flags = CIO_CHECKSUM;
    ctx = cio_create(&opts);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    cio_set_max_chunks_up(ctx, 8);

    loaded = cio_chunk_open(ctx, st, "loaded.flb", CIO_OPEN_RW, 4096, &err);
    TEST_CHECK(loaded != NULL && cio_chunk_is_up(loaded) == CIO_TRUE);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 1);

    /*
     * Delete-by-name must not close/free a loaded chunk when the pool is
     * disabled (stock semantics); Windows cannot unlink an open file, so only
     * the chunk state is asserted here, not the delete return value.
     */
    cio_chunk_delete(ctx, st, "loaded.flb");
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 1);
    TEST_CHECK(mk_list_size(&st->chunks) == 1);
    TEST_CHECK(cio_chunk_is_up(loaded) == CIO_TRUE);

    cio_chunk_close(loaded, CIO_FALSE);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 0);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 15. a failed truncate keeps the slot busy (no stale data reuse)            */
/* ------------------------------------------------------------------------- */
#ifndef _WIN32
static void test_pool_truncate_failure_keeps_slot()
{
    int err;
    char path[512];
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(1, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    chunk = cio_chunk_open(ctx, st, "keep-slot.flb", CIO_OPEN, 4096, &err);
    TEST_CHECK(chunk != NULL);
    TEST_CHECK(cio_chunk_write(chunk, "data", 4) == CIO_OK);

    /* replace the slot file with a directory so truncation fails */
    snprintf(path, sizeof(path), "%s%s/slot-000000.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(unlink(path) == 0);
    TEST_CHECK(mkdir(path, 0755) == 0);

    /* delete path: truncate fails, so the slot must stay busy */
    cio_chunk_close(chunk, CIO_TRUE);
    TEST_CHECK((st->pool_busy[0] & 0x01) != 0);

    TEST_CHECK(rmdir(path) == 0);
    cio_destroy(ctx);
}
#endif

/* ------------------------------------------------------------------------- */
/* 16. shrinking the pool: stale slots are cleaned, live ones stay usable     */
/* ------------------------------------------------------------------------- */
static void test_pool_shrunk_pool_cleanup()
{
    int i;
    int n;
    int err;
    int fd;
    int recovered;
    size_t size;
    char *buf = NULL;
    char name[64];
    char path[512];
    struct stat sb;
    struct mk_list *head;
    struct mk_list *tmp;
    struct cio_chunk *ch;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    /* phase 1: pool of 8 leaves 8 live slot files behind */
    ctx = pool_ctx_create(8, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    for (i = 0; i < 8; i++) {
        snprintf(name, sizeof(name), "live-%d.flb", i);
        err = write_and_close(ctx, st, name, "shrunk-payload", CIO_FALSE);
        TEST_CHECK(err == 0);
    }
    /* plus one empty slot from an even larger pool */
    snprintf(path, sizeof(path), "%s%s/slot-000099.flb",
             pool_env(), CIO_POOL_NAME);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    TEST_CHECK(fd != -1);
    if (fd != -1) {
        close(fd);
    }
    cio_destroy(ctx);
    TEST_CHECK(count_stream_files(CIO_POOL_NAME) == 9);

    /* phase 2: pool shrunk to 2 */
    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);

    /* the empty out-of-range slot was unlinked during the scan */
    TEST_CHECK(stat(path, &sb) != 0);

    /* every live chunk must have been recovered with readable content */
    TEST_CHECK(mk_list_size(&st->chunks) == 8);
    recovered = 0;
    mk_list_foreach(head, &st->chunks) {
        ch = mk_list_entry(head, struct cio_chunk, _head);
        err = cio_chunk_get_content_copy(ch, (void **) &buf, &size);
        TEST_CHECK(err == CIO_OK);
        if (err == CIO_OK) {
            if (payload_is(buf, size, "shrunk-payload")) {
                recovered++;
            }
            free(buf);
            buf = NULL;
        }
    }
    TEST_CHECK(recovered == 8);

    /* delete all recovered chunks: in-range slots stay, others are unlinked */
    mk_list_foreach_safe(head, tmp, &st->chunks) {
        ch = mk_list_entry(head, struct cio_chunk, _head);
        cio_chunk_close(ch, CIO_TRUE);
    }
    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n == 2);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 17. empty slot left by a crash after truncate is reused                    */
/* ------------------------------------------------------------------------- */
static void test_pool_crash_after_truncate()
{
    int err;
    int n;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    /* phase 1: a delivered chunk leaves an empty slot file behind */
    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    err = write_and_close(ctx, st, "delivered.flb", "delivered", CIO_TRUE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);
    TEST_CHECK(count_stream_files(CIO_POOL_NAME) == 1);

    /* phase 2: scan must treat it as a free slot and reuse it */
    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 0);

    err = write_and_close(ctx, st, "reuse.flb", "reuse-payload", CIO_TRUE);
    TEST_CHECK(err == 0);
    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n == 1);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 18. partial chunk from a crash mid-write is discarded, pool stays usable   */
/* ------------------------------------------------------------------------- */
static void test_pool_crash_mid_write()
{
    int err;
    int fd;
    char path[512];
    struct stat sb;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    /* phase 1: write a valid chunk with the pool disabled */
    ctx = pool_ctx_create(0, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    err = write_and_close(ctx, st, "partial.flb", "partial-payload", CIO_FALSE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);

    snprintf(path, sizeof(path), "%s%s/partial.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(stat(path, &sb) == 0);
    fd = open(path, O_WRONLY);
    TEST_CHECK(fd != -1);
    if (fd != -1) {
#ifdef _WIN32
        TEST_CHECK(_chsize(fd, 5) == 0);
#else
        TEST_CHECK(ftruncate(fd, 5) == 0);
#endif
        close(fd);
    }

    /* phase 2: the partial chunk is dropped, the stream keeps working */
    ctx = pool_ctx_create(2, CIO_DELETE_IRRECOVERABLE);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 0);
    TEST_CHECK(stat(path, &sb) != 0);   /* irrecoverable file removed */

    err = write_and_close(ctx, st, "after.flb", "after-payload", CIO_TRUE);
    TEST_CHECK(err == 0);

    cio_destroy(ctx);
}


/* ------------------------------------------------------------------------- */
/* 21. a corrupt recovered slot is not handed out again (no delete flag)      */
/* ------------------------------------------------------------------------- */
static void test_pool_corrupt_slot_keeps_busy()
{
    int fd;
    int err;
    char path[512];
    char path2[512];
    char garbage[256];
    struct stat sb;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    err = write_and_close(ctx, st, "corrupt-me.flb", "x", CIO_FALSE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);

    /* poison the lowest slot */
    snprintf(path, sizeof(path), "%s%s/slot-000000.flb",
             pool_env(), CIO_POOL_NAME);
    fd = open(path, O_WRONLY | O_TRUNC);
    TEST_CHECK(fd != -1);
    if (fd != -1) {
        memset(garbage, 0x5a, sizeof(garbage));
        TEST_CHECK(write(fd, garbage, sizeof(garbage)) ==
                   (ssize_t) sizeof(garbage));
        close(fd);
    }

    /*
     * Recover with the default flags: the corrupt file is kept, and its slot
     * must stay busy instead of being marked free.
     */
    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 0);

    TEST_CHECK(stat(path, &sb) == 0);
    TEST_CHECK(sb.st_size == sizeof(garbage));

    /* a new chunk must land in slot 1 and work */
    chunk = cio_chunk_open(ctx, st, "fresh.flb", CIO_OPEN, 4096, &err);
    TEST_CHECK(chunk != NULL);
    if (chunk != NULL) {
        TEST_CHECK(cio_chunk_write(chunk, "fresh", 5) == CIO_OK);
        cio_chunk_close(chunk, CIO_TRUE);
    }

    /* slot 0 was never truncated, slot 1 exists */
    TEST_CHECK(stat(path, &sb) == 0);
    TEST_CHECK(sb.st_size == sizeof(garbage));

    snprintf(path2, sizeof(path2), "%s%s/slot-000001.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(stat(path2, &sb) == 0);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 22. canonical slot names are physical, not openable by clients            */
/* ------------------------------------------------------------------------- */
static void test_pool_canonical_name_rejected()
{
    int err;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    err = CIO_OK;
    chunk = cio_chunk_open(ctx, st, "slot-000000.flb", CIO_OPEN, 4096, &err);
    TEST_CHECK(chunk == NULL);
    TEST_CHECK(err != CIO_OK);

    err = write_and_close(ctx, st, "normal.flb", "normal", CIO_TRUE);
    TEST_CHECK(err == 0);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 23. backlog order survives pooled recovery (names embed the write time)   */
/* ------------------------------------------------------------------------- */
static int parse_order_stamp(const char *name,
                             uint64_t *sec, uint64_t *nsec)
{
    const char *p;

    p = strrchr(name, '-');
    if (p == NULL) {
        return -1;
    }

    return sscanf(p + 1, "%" SCNu64 ".%" SCNu64 ".flb", sec, nsec) == 2 ? 0 : -1;
}

static void test_pool_recovery_order()
{
    int err;
    int seen = 0;
    size_t size;
    char *buf = NULL;
    uint64_t sec_a = 0, nsec_a = 0;
    uint64_t sec_b = 0, nsec_b = 0;
    struct mk_list *head;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    err = write_and_close(ctx, st, "first.flb", "payload-a", CIO_FALSE);
    TEST_CHECK(err == 0);
    err = write_and_close(ctx, st, "second.flb", "payload-b", CIO_FALSE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);

    {
        char tpath[512];

        snprintf(tpath, sizeof(tpath), "%s%s/slot-000000.flb",
                 pool_env(), CIO_POOL_NAME);
        set_file_mtime(tpath, 1700000100, 100000000);
        snprintf(tpath, sizeof(tpath), "%s%s/slot-000001.flb",
                 pool_env(), CIO_POOL_NAME);
        set_file_mtime(tpath, 1700000200, 200000000);
    }

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 2);

    mk_list_foreach(head, &st->chunks) {
        chunk = mk_list_entry(head, struct cio_chunk, _head);

        err = cio_chunk_get_content_copy(chunk, (void **) &buf, &size);
        TEST_CHECK(err == CIO_OK);
        if (err != CIO_OK) {
            continue;
        }

        if (size == strlen("payload-a") &&
            memcmp(buf, "payload-a", size) == 0) {
            TEST_CHECK(parse_order_stamp(chunk->name, &sec_a, &nsec_a) == 0);
            seen |= 1;
        }
        else if (size == strlen("payload-b") &&
                 memcmp(buf, "payload-b", size) == 0) {
            TEST_CHECK(parse_order_stamp(chunk->name, &sec_b, &nsec_b) == 0);
            seen |= 2;
        }
        free(buf);
        buf = NULL;
    }

    TEST_CHECK(seen == 3);
    TEST_CHECK((sec_b > sec_a) || (sec_b == sec_a && nsec_b > nsec_a));

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 24. extension-filtered load recovers pooled chunks                        */
/* ------------------------------------------------------------------------- */
static void test_pool_extension_recovery()
{
    int err;
    int found = 0;
    size_t size;
    char *buf = NULL;
    struct mk_list *head;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    err = write_and_close(ctx, st, "data.out", "out-payload", CIO_FALSE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);

    {
        struct stat sb;
        char spath[512];

        snprintf(spath, sizeof(spath), "%s%s/slot-000000.flb",
                 pool_env(), CIO_POOL_NAME);
        TEST_CHECK(stat(spath, &sb) == 0);
        if (sb.st_size <= 0) {
            TEST_CHECK(0);
        }
    }

    /* a client loading ".out" must still get its pooled backlog */
    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".out") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 1);

    mk_list_foreach(head, &st->chunks) {
        chunk = mk_list_entry(head, struct cio_chunk, _head);

        err = cio_chunk_get_content_copy(chunk, (void **) &buf, &size);
        TEST_CHECK(err == CIO_OK);
        if (err == CIO_OK) {
            TEST_CHECK(payload_is(buf, size, "out-payload"));
            found = 1;
            free(buf);
            buf = NULL;
        }
    }
    TEST_CHECK(found == 1);

    cio_destroy(ctx);
}


/* ------------------------------------------------------------------------- */
/* 26. any existing recovered slot that cannot be opened stays busy          */
/* ------------------------------------------------------------------------- */
#ifndef _WIN32
static void test_pool_recovered_slot_open_failure_keeps_busy()
{
    int err;
    char path[512];
    char path2[512];
    struct stat sb;
    off_t keep_size;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    if (geteuid() == 0) {
        printf("skipped: running as root, permissions are not enforced\n");
        return;
    }

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    err = write_and_close(ctx, st, "keep.flb", "keep-payload", CIO_FALSE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);

    snprintf(path, sizeof(path), "%s%s/slot-000000.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(stat(path, &sb) == 0);
    keep_size = sb.st_size;
    TEST_CHECK(chmod(path, 0000) == 0);

    /* scan cannot open the slot (EACCES), but it must not release it */
    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 0);

    TEST_CHECK(chmod(path, 0600) == 0);

    /* the next chunk must use slot 1, never the unrecovered slot 0 */
    chunk = cio_chunk_open(ctx, st, "fresh.flb", CIO_OPEN, 4096, &err);
    TEST_CHECK(chunk != NULL);
    if (chunk != NULL) {
        TEST_CHECK(cio_chunk_write(chunk, "fresh", 5) == CIO_OK);
        cio_chunk_close(chunk, CIO_TRUE);
    }

    TEST_CHECK(stat(path, &sb) == 0);
    TEST_CHECK(sb.st_size == keep_size);

    snprintf(path2, sizeof(path2), "%s%s/slot-000001.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(stat(path2, &sb) == 0);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 27. delete-by-name reports a failed slot recycle                          */
/* ------------------------------------------------------------------------- */
static void test_pool_delete_by_name_truncate_failure()
{
    int err;
    int ret;
    char path[512];
    struct stat sb;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    if (geteuid() == 0) {
        printf("skipped: running as root, permissions are not enforced\n");
        return;
    }

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    chunk = cio_chunk_open(ctx, st, "keep.flb", CIO_OPEN, 4096, &err);
    TEST_CHECK(chunk != NULL);
    TEST_CHECK(cio_chunk_write(chunk, "delete-me", 9) == CIO_OK);

    snprintf(path, sizeof(path), "%s%s/slot-000000.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(chmod(path, 0444) == 0);

    /*
     * Pass the chunk's own name: cio_chunk_close() frees it, so the failure
     * path must not read the caller's pointer after closing.
     */
    ret = cio_chunk_delete(ctx, st, chunk->name);
    TEST_CHECK(ret != CIO_OK);

    /* the file survived and the failed slot must not be reused */
    TEST_CHECK(stat(path, &sb) == 0);
    if (sb.st_size <= 0) {
        TEST_CHECK(0);
    }

    TEST_CHECK(chmod(path, 0600) == 0);
    chunk = cio_chunk_open(ctx, st, "fresh.flb", CIO_OPEN, 4096, &err);
    TEST_CHECK(chunk != NULL);
    if (chunk != NULL) {
        TEST_CHECK(cio_chunk_write(chunk, "fresh", 5) == CIO_OK);
        cio_chunk_close(chunk, CIO_TRUE);
    }
    TEST_CHECK(stat(path, &sb) == 0);
    if (sb.st_size <= 0) {
        TEST_CHECK(0);
    }
    snprintf(path, sizeof(path), "%s%s/slot-000001.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(stat(path, &sb) == 0);

    cio_destroy(ctx);
}
#endif

/* ------------------------------------------------------------------------- */
/* 28. a live chunk's physical slot name cannot be deleted by name           */
/* ------------------------------------------------------------------------- */
static void test_pool_delete_canonical_rejected()
{
    int err;
    int ret;
    size_t size;
    char *buf = NULL;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    chunk = cio_chunk_open(ctx, st, "live.flb", CIO_OPEN, 4096, &err);
    TEST_CHECK(chunk != NULL);
    TEST_CHECK(cio_chunk_write(chunk, "live-data", 9) == CIO_OK);

    ret = cio_chunk_delete(ctx, st, "slot-000000.flb");
    TEST_CHECK(ret == CIO_ERROR);
    TEST_CHECK(mk_list_size(&st->chunks) == 1);

    err = cio_chunk_get_content_copy(chunk, (void **) &buf, &size);
    TEST_CHECK(err == CIO_OK);
    if (err == CIO_OK) {
        TEST_CHECK(payload_is(buf, size, "live-data"));
        free(buf);
    }

    cio_chunk_close(chunk, CIO_TRUE);
    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 29. opt-out restart still recovers pooled ".out" chunks                   */
/* ------------------------------------------------------------------------- */
static void test_pool_extension_recovery_optout()
{
    int err;
    int fd;
    size_t size;
    char *buf = NULL;
    char marker[512];
    struct stat sb;
    struct mk_list *head;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    err = write_and_close(ctx, st, "x.out", "out-payload", CIO_FALSE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);

    snprintf(marker, sizeof(marker), "%s%s/.cio.pool",
             pool_env(), CIO_POOL_NAME);
#ifndef _WIN32
    /* a read-only marker must survive a disabled new-slot allocation */
    TEST_CHECK(chmod(marker, 0000) == 0);
    TEST_CHECK(access(marker, F_OK) == 0);
    if (access(marker, W_OK) != 0) {
        ctx = pool_ctx_create(4, 0);
        TEST_CHECK(ctx != NULL);
        st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
        TEST_CHECK(st != NULL);
        TEST_CHECK(st->pool_size == 0);
        TEST_CHECK(st->pool_artifacts == 1);
        TEST_CHECK(stat(marker, &sb) == 0);
        cio_destroy(ctx);
    }
    TEST_CHECK(chmod(marker, 0600) == 0);
#endif

    /* remove the pool marker: stock scan must ignore/retain canonical files */
    TEST_CHECK(unlink(marker) == 0);
    {
        char epath[512];

        snprintf(epath, sizeof(epath), "%s%s/slot-000001.flb",
                 pool_env(), CIO_POOL_NAME);
        fd = open(epath, O_CREAT | O_TRUNC | O_WRONLY, 0600);
        TEST_CHECK(fd != -1);
        if (fd != -1) {
            close(fd);
        }
    }

    ctx = pool_ctx_create(0, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".out") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 0);
    cio_destroy(ctx);

    ctx = pool_ctx_create(0, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 1);
    {
        char epath[512];

        snprintf(epath, sizeof(epath), "%s%s/slot-000001.flb",
                 pool_env(), CIO_POOL_NAME);
        TEST_CHECK(stat(epath, &sb) == 0);
        TEST_CHECK(sb.st_size == 0);
    }
    mk_list_foreach(head, &st->chunks) {
        chunk = mk_list_entry(head, struct cio_chunk, _head);
        TEST_CHECK(strcmp(chunk->name, "slot-000000.flb") == 0);
    }
    cio_destroy(ctx);

    /* marker present: opt-out recovery preserves extension and alias behavior */
    fd = open(marker, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    TEST_CHECK(fd != -1);
    if (fd != -1) {
        close(fd);
    }

    /* empty slot + read-only scan: must not be deleted */
    {
        char epath[512];
        struct stat sb;

        snprintf(epath, sizeof(epath), "%s%s/slot-000002.flb",
                 pool_env(), CIO_POOL_NAME);
        fd = open(epath, O_CREAT | O_TRUNC | O_WRONLY, 0600);
        TEST_CHECK(fd != -1);
        if (fd != -1) {
            close(fd);
        }

        ctx = pool_ctx_create(0, CIO_OPEN_RD);
        TEST_CHECK(ctx != NULL);
        TEST_CHECK(cio_load(ctx, ".out") == 0);
        TEST_CHECK(stat(epath, &sb) == 0);
        cio_destroy(ctx);
    }

    ctx = pool_ctx_create(0, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".out") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 1);

    mk_list_foreach(head, &st->chunks) {
        chunk = mk_list_entry(head, struct cio_chunk, _head);
        TEST_CHECK(strcmp(chunk->name, "slot-000000.flb") != 0);
        err = cio_chunk_get_content_copy(chunk, (void **) &buf, &size);
        TEST_CHECK(err == CIO_OK);
        if (err == CIO_OK) {
            TEST_CHECK(payload_is(buf, size, "out-payload"));
            free(buf);
            buf = NULL;
        }
    }

    cio_destroy(ctx);
}

static void test_pool_extension_recovery_shrunk()
{
    int i;
    int err;
    int fd;
    char name[64];
    char path[512];
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(8, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    for (i = 0; i < 6; i++) {
        snprintf(name, sizeof(name), "e%d.out", i);
        err = write_and_close(ctx, st, name, "shrunk-payload", CIO_FALSE);
        TEST_CHECK(err == 0);
    }
    cio_destroy(ctx);

    for (i = 0; i < 6; i++) {
        struct stat sb;
        char spath[512];

        snprintf(spath, sizeof(spath), "%s%s/slot-%06d.flb",
                 pool_env(), CIO_POOL_NAME, i);
        TEST_CHECK(stat(spath, &sb) == 0);
        if (sb.st_size <= 0) {
            TEST_CHECK(0);
        }
    }

    /* an empty slot outside the reduced pool must be removed on scan */
    snprintf(path, sizeof(path), "%s%s/slot-000007.flb",
             pool_env(), CIO_POOL_NAME);
    fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    TEST_CHECK(fd != -1);
    if (fd != -1) {
        close(fd);
    }

    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".out") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 6);
    TEST_CHECK(access(path, F_OK) != 0);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 31. real slot reuse: older higher slot must sort before newer lower slot  */
/* ------------------------------------------------------------------------- */
static void test_pool_recovery_order_reuse()
{
    int err;
    size_t size;
    char *buf = NULL;
    uint64_t sec_b = 0, nsec_b = 0;
    uint64_t sec_c = 0, nsec_c = 0;
    int slot_b = -1;
    int slot_c = -1;
    struct mk_list *head;
    struct cio_chunk *chunk;
    struct cio_chunk *chunk_a = NULL;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    /* A in slot 0, B in slot 1, both kept as backlog */
    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    err = write_and_close(ctx, st, "a.flb", "payload-a", CIO_FALSE);
    TEST_CHECK(err == 0);
    err = write_and_close(ctx, st, "b.flb", "payload-b", CIO_FALSE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);

    /* recover, deliver A (frees slot 0), write C into the freed lower slot */
    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 2);

    mk_list_foreach(head, &st->chunks) {
        chunk = mk_list_entry(head, struct cio_chunk, _head);
        err = cio_chunk_get_content_copy(chunk, (void **) &buf, &size);
        TEST_CHECK(err == CIO_OK);
        if (err == CIO_OK) {
            if (size == strlen("payload-a") &&
                memcmp(buf, "payload-a", size) == 0) {
                chunk_a = chunk;
            }
            free(buf);
            buf = NULL;
        }
    }
    TEST_CHECK(chunk_a != NULL);
    if (chunk_a != NULL) {
        cio_chunk_close(chunk_a, CIO_TRUE);
    }

    err = write_and_close(ctx, st, "c.flb", "payload-c", CIO_FALSE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);

    {
        char tpath[512];

        snprintf(tpath, sizeof(tpath), "%s%s/slot-000001.flb",
                 pool_env(), CIO_POOL_NAME);
        set_file_mtime(tpath, 1700000100, 100000000);
        snprintf(tpath, sizeof(tpath), "%s%s/slot-000000.flb",
                 pool_env(), CIO_POOL_NAME);
        set_file_mtime(tpath, 1700000200, 200000000);
    }

    /* now slot 0 has the newer C, slot 1 the older B */
    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 2);

    mk_list_foreach(head, &st->chunks) {
        chunk = mk_list_entry(head, struct cio_chunk, _head);
        err = cio_chunk_get_content_copy(chunk, (void **) &buf, &size);
        TEST_CHECK(err == CIO_OK);
        if (err != CIO_OK) {
            continue;
        }
        if (payload_is(buf, size, "payload-b")) {
            struct cio_file *cf = (struct cio_file *) chunk->backend;

            slot_b = cf->pool_slot;
            TEST_CHECK(parse_order_stamp(chunk->name, &sec_b, &nsec_b) == 0);
        }
        else if (payload_is(buf, size, "payload-c")) {
            struct cio_file *cf = (struct cio_file *) chunk->backend;

            slot_c = cf->pool_slot;
            TEST_CHECK(parse_order_stamp(chunk->name, &sec_c, &nsec_c) == 0);
        }
        free(buf);
        buf = NULL;
    }

    TEST_CHECK(slot_b == 1);
    TEST_CHECK(slot_c == 0);
    TEST_CHECK((sec_b > 0) && (sec_c > 0));
    TEST_CHECK((sec_b < sec_c) || (sec_b == sec_c && nsec_b < nsec_c));

    cio_destroy(ctx);
}


/* ------------------------------------------------------------------------- */
/* 32. a map() failure of a recovered slot keeps it busy                     */
/* ------------------------------------------------------------------------- */
static void test_pool_recovery_map_error_keeps_busy()
{
    int err;
    char path[512];
    char path2[512];
    struct stat sb;
    off_t keep_size;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    err = write_and_close(ctx, st, "keep.flb", "keep-payload", CIO_FALSE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);

    snprintf(path, sizeof(path), "%s%s/slot-000000.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(stat(path, &sb) == 0);
    keep_size = sb.st_size;

    /* open succeeds, mapping fails once with CIO_ERROR */
    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    cio_file_test_map_fail_once = 1;
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    cio_file_test_map_fail_once = 0;
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 0);

    chunk = cio_chunk_open(ctx, st, "fresh.flb", CIO_OPEN, 4096, &err);
    TEST_CHECK(chunk != NULL);
    if (chunk != NULL) {
        TEST_CHECK(cio_chunk_write(chunk, "fresh", 5) == CIO_OK);
        cio_chunk_close(chunk, CIO_TRUE);
    }

    TEST_CHECK(stat(path, &sb) == 0);
    TEST_CHECK(sb.st_size == keep_size);

    snprintf(path2, sizeof(path2), "%s%s/slot-000001.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(stat(path2, &sb) == 0);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 33. out-of-range slot unlink failure is reported, not swallowed           */
/* ------------------------------------------------------------------------- */
#ifndef _WIN32
static void test_pool_delete_out_of_range_unlink_failure()
{
    int i;
    int err;
    int ret;
    char name[64];
    char dir[512];
    char path[512];
    char *dup = NULL;
    struct stat sb;
    off_t keep_size;
    struct cio_file *cf;
    struct mk_list *head;
    struct cio_chunk *chunk;
    struct cio_chunk *victim = NULL;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    if (geteuid() == 0) {
        printf("skipped: running as root, permissions are not enforced\n");
        return;
    }

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(8, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    for (i = 0; i < 6; i++) {
        snprintf(name, sizeof(name), "s%d.flb", i);
        err = write_and_close(ctx, st, name, "shrunk-payload", CIO_FALSE);
        TEST_CHECK(err == 0);
    }
    cio_destroy(ctx);

    /* reload with a smaller pool: slot 5 is a loaded chunk outside the pool */
    ctx = pool_ctx_create(2, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 6);

    mk_list_foreach(head, &st->chunks) {
        chunk = mk_list_entry(head, struct cio_chunk, _head);
        cf = (struct cio_file *) chunk->backend;
        if (cf != NULL && cf->pool_slot == 5) {
            victim = chunk;
            break;
        }
    }
    TEST_CHECK(victim != NULL);
    if (victim == NULL) {
        cio_destroy(ctx);
        return;
    }

    snprintf(path, sizeof(path), "%s%s/slot-000005.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(stat(path, &sb) == 0);
    keep_size = sb.st_size;

    dup = strdup(victim->name);
    TEST_CHECK(dup != NULL);
    if (dup == NULL) {
        cio_destroy(ctx);
        return;
    }

    snprintf(dir, sizeof(dir), "%s%s", pool_env(), CIO_POOL_NAME);
    TEST_CHECK(chmod(dir, 0555) == 0);

    ret = cio_chunk_delete(ctx, st, dup);
    TEST_CHECK(ret != CIO_OK);

    /* restore permissions and verify the file (and its content) survived */
    TEST_CHECK(chmod(dir, 0755) == 0);
    TEST_CHECK(stat(path, &sb) == 0);
    TEST_CHECK(sb.st_size == keep_size);

    free(dup);
    cio_destroy(ctx);
}
#endif


/* ------------------------------------------------------------------------- */
/* 34. recovered non-pooled chunks can be deleted by their logical name      */
/* ------------------------------------------------------------------------- */
static void test_pool_recovery_optout_delete_by_name()
{
    int err;
    int ret;
    char *name = NULL;
    char path[512];
    struct stat sb;
    struct mk_list *head;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    err = write_and_close(ctx, st, "x.flb", "out-payload", CIO_FALSE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);

    snprintf(path, sizeof(path), "%s%s/slot-000000.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(stat(path, &sb) == 0);

    /* marker present: recovered chunk gets a synthetic logical name */
    ctx = pool_ctx_create(0, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);
    TEST_CHECK(mk_list_size(&st->chunks) == 1);

    chunk = NULL;
    mk_list_foreach(head, &st->chunks) {
        chunk = mk_list_entry(head, struct cio_chunk, _head);
        break;
    }
    TEST_CHECK(chunk != NULL);
    if (chunk == NULL) {
        cio_destroy(ctx);
        return;
    }

    name = strdup(chunk->name);
    TEST_CHECK(name != NULL);
    if (name == NULL) {
        cio_destroy(ctx);
        return;
    }
    TEST_CHECK(strcmp(name, "slot-000000.flb") != 0);

    /* a live physical-name open must be refused while the slot is owned */
    {
        struct cio_chunk *dup;

        dup = cio_chunk_open(ctx, st, "slot-000000.flb", CIO_OPEN_RW, 4096,
                             &err);
        TEST_CHECK(dup == NULL);
    }

    /* physical name must not unlink the live recovered chunk */
    ret = cio_chunk_delete(ctx, st, "slot-000000.flb");
    TEST_CHECK(ret == CIO_ERROR);
    TEST_CHECK(stat(path, &sb) == 0);

    ret = cio_chunk_delete(ctx, st, name);
    TEST_CHECK(ret == CIO_OK);
    TEST_CHECK(mk_list_size(&st->chunks) == 1);
    TEST_CHECK(stat(path, &sb) != 0);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 0);

    /* delete no longer frees the caller's chunk */
    cio_chunk_close(chunk, CIO_FALSE);
    TEST_CHECK(mk_list_size(&st->chunks) == 0);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 0);

    free(name);
    cio_destroy(ctx);
}

static void test_pool_stream_disable()
{
    int err;
    char path[512];
    struct stat sb;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    TEST_CHECK(st->pool_size == 4);

    cio_stream_pool_disable(st);
    TEST_CHECK(st->pool_size == 0);

    err = write_and_close(ctx, st, "descriptive.flb", "dlq-data", CIO_FALSE);
    TEST_CHECK(err == 0);

    snprintf(path, sizeof(path), "%s%s/descriptive.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(stat(path, &sb) == 0);

    snprintf(path, sizeof(path), "%s%s/slot-000000.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(stat(path, &sb) != 0);

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 36. a read-only open keeps an ordinary file path (no slot redirect)       */
/* ------------------------------------------------------------------------- */
static void test_pool_read_only_open_keeps_path()
{
    int err;
    int i;
    size_t size;
    char *buf = NULL;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    /* create a legacy file with the pool disabled */
    ctx = pool_ctx_create(0, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    err = write_and_close(ctx, st, "capture.flb", "capture-payload", CIO_FALSE);
    TEST_CHECK(err == 0);
    cio_destroy(ctx);

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    chunk = cio_chunk_open(ctx, st, "capture.flb", CIO_OPEN_RD, 0, &err);
    TEST_CHECK(chunk != NULL);
    if (chunk != NULL) {
        TEST_CHECK(cio_chunk_get_content_copy(chunk, (void **) &buf,
                                              &size) == CIO_OK);
        TEST_CHECK(size == strlen("capture-payload"));
        if (size == strlen("capture-payload")) {
            TEST_CHECK(memcmp(buf, "capture-payload", size) == 0);
        }
        free(buf);
        cio_chunk_close(chunk, CIO_FALSE);
    }

    for (i = 0; i < POOL_SIZE; i++) {
        TEST_CHECK((st->pool_busy[0] & (1 << i)) == 0);
    }

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 37. a bad slot file is quarantined, it must not block new chunks          */
/* ------------------------------------------------------------------------- */
#ifndef _WIN32
static void test_pool_bad_slot_does_not_block()
{
    int err;
    int n;
    char path[512];
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);
    cio_destroy(ctx);

    /* slot 0 becomes a directory: it cannot be opened as a chunk file */
    snprintf(path, sizeof(path), "%s%s/slot-000000.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(mkdir(path, 0700) == 0);

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    TEST_CHECK(cio_load(ctx, ".flb") == 0);
    st = cio_stream_get(ctx, CIO_POOL_NAME);
    TEST_CHECK(st != NULL);

    chunk = cio_chunk_open(ctx, st, "fresh.flb", CIO_OPEN_RW, 4096, &err);
    TEST_CHECK(chunk != NULL);
    if (chunk != NULL) {
        TEST_CHECK(cio_chunk_write(chunk, "fresh", 5) == CIO_OK);
        cio_chunk_close(chunk, CIO_TRUE);
    }

    n = count_stream_files(CIO_POOL_NAME);
    TEST_CHECK(n >= 1);

    cio_destroy(ctx);
    rmdir(path);
}
#endif


/* ------------------------------------------------------------------------- */
/* 38. a failed map rolls back the up reservation (counter stays balanced)   */
/* ------------------------------------------------------------------------- */
static void test_pool_map_failure_rolls_back()
{
    int err;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(0, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    cio_file_test_map_fail_once = 1;
    chunk = cio_chunk_open(ctx, st, "map-fail.flb", CIO_OPEN, 4096, &err);
    cio_file_test_map_fail_once = 0;

    TEST_CHECK(chunk == NULL);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 0);
    TEST_CHECK(cio_chunk_counter_total_up_committed_get(ctx) == 0);

    chunk = cio_chunk_open(ctx, st, "map-ok.flb", CIO_OPEN, 4096, &err);
    TEST_CHECK(chunk != NULL);
    if (chunk != NULL) {
        TEST_CHECK(cio_chunk_counter_total_up_committed_get(ctx) == 1);
        TEST_CHECK(cio_chunk_write(chunk, "ok", 2) == CIO_OK);
        cio_chunk_close(chunk, CIO_TRUE);
    }
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 0);
    TEST_CHECK(cio_chunk_counter_total_up_committed_get(ctx) == 0);

    cio_destroy(ctx);
}


/* ------------------------------------------------------------------------- */
/* 39. pool-enabled storage.path has exactly one writer                      */
/* ------------------------------------------------------------------------- */
static void test_pool_root_lock()
{
    struct cio_ctx *a;
    struct cio_ctx *b;
    struct cio_ctx *c;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    a = pool_ctx_create(4, 0);
    TEST_CHECK(a != NULL);

    /* a second pool-enabled writer on the same root must fail */
    b = pool_ctx_create(4, 0);
    TEST_CHECK(b == NULL);
    if (b != NULL) {
        cio_destroy(b);
    }

    cio_destroy(a);

    /* after the first writer is gone the root is available again */
    c = pool_ctx_create(4, 0);
    TEST_CHECK(c != NULL);
    cio_destroy(c);

    /* pool disabled keeps stock behaviour: no lock */
    a = pool_ctx_create(0, 0);
    b = pool_ctx_create(0, 0);
    TEST_CHECK(a != NULL);
    TEST_CHECK(b != NULL);
    if (a != NULL) {
        cio_destroy(a);
    }
    if (b != NULL) {
        cio_destroy(b);
    }

}


/* ------------------------------------------------------------------------- */
/* 40. reserved slots are not committed chunks (M6) and pool stats are sane  */
/* ------------------------------------------------------------------------- */
static void test_pool_committed_and_stats()
{
    int err;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;
    struct cio_stats stats;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    chunk = cio_chunk_open(ctx, st, "stats.flb", CIO_OPEN_RW, 4096, &err);
    TEST_CHECK(chunk != NULL);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 1);
    TEST_CHECK(cio_chunk_counter_total_up_committed_get(ctx) == 1);

    cio_stats_get(ctx, &stats);
    TEST_CHECK(stats.pool_slots_total == 4);
    TEST_CHECK(stats.pool_slots_busy == 1);
    TEST_CHECK(stats.pool_fallbacks == 0);
    TEST_CHECK(stats.pool_quarantined == 0);

    /* initial map is healthy: down/up must not trip the deferred-slot guard */
    TEST_CHECK(cio_chunk_write(chunk, "data", 4) == CIO_OK);
    TEST_CHECK(cio_chunk_down(chunk) == CIO_OK);
    TEST_CHECK(cio_chunk_up_force(chunk) == CIO_OK);
    TEST_CHECK(cio_chunk_write(chunk, "more", 4) == CIO_OK);

    cio_chunk_close(chunk, CIO_TRUE);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 0);
    TEST_CHECK(cio_chunk_counter_total_up_committed_get(ctx) == 0);

    cio_stats_get(ctx, &stats);
    TEST_CHECK(stats.pool_slots_busy == 0);

    /*
     * A reservation alone must not look like an up chunk: this is what the
     * Fluent Bit pause check uses the committed counter for (M6).
     */
    TEST_CHECK(cio_chunk_counter_total_up_try_inc(ctx) == CIO_TRUE);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 1);
    TEST_CHECK(cio_chunk_counter_total_up_committed_get(ctx) == 0);
    cio_chunk_counter_total_up_sub(ctx);

    cio_destroy(ctx);
}


/* ------------------------------------------------------------------------- */
/* 41. transient new-slot failure releases the slot (does not drain pool)    */
/* ------------------------------------------------------------------------- */
static void test_pool_transient_slot_failure_releases()
{
    int err;
    struct cio_file *cf;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    cio_file_test_map_fail_once = 1;
    chunk = cio_chunk_open(ctx, st, "transient.flb", CIO_OPEN_RW, 4096, &err);
    cio_file_test_map_fail_once = 0;
    TEST_CHECK(chunk != NULL);
    if (chunk != NULL) {
        cf = (struct cio_file *) chunk->backend;
        /* slot 0 was released and retried, not quarantined */
        TEST_CHECK(cf->pool_slot == 0);
        cio_chunk_close(chunk, CIO_TRUE);
    }

    cio_destroy(ctx);
}


/* ------------------------------------------------------------------------- */
/* 42. non-empty free slots are quarantined; retry falls back to a unique name */
/* ------------------------------------------------------------------------- */
static void test_pool_nonempty_slot_fallback()
{
    int err;
    int fd;
    int i;
    char path[512];
    struct stat sb;
    struct cio_file *cf;
    struct cio_chunk *chunk;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    /* slot 0-2 look free in the bitmap but contain backlog bytes */
    for (i = 0; i < 3; i++) {
        snprintf(path, sizeof(path), "%s%s/slot-%06d.flb",
                 pool_env(), CIO_POOL_NAME, i);
        fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
        TEST_CHECK(fd != -1);
        if (fd != -1) {
            TEST_CHECK(write(fd, "stale", 5) == 5);
            close(fd);
        }
    }

    chunk = cio_chunk_open(ctx, st, "fallback.flb", CIO_OPEN_RW, 4096, &err);
    TEST_CHECK(chunk != NULL);
    if (chunk != NULL) {
        cf = (struct cio_file *) chunk->backend;
        TEST_CHECK(cf->pool_slot == -1);
        TEST_CHECK(strstr(cf->path, "fallback.flb") != NULL);
        TEST_CHECK(cio_chunk_write(chunk, "new", 3) == CIO_OK);
        cio_chunk_close(chunk, CIO_TRUE);
    }

    /* the stale slot files were not overwritten */
    snprintf(path, sizeof(path), "%s%s/slot-000000.flb",
             pool_env(), CIO_POOL_NAME);
    TEST_CHECK(stat(path, &sb) == 0);
    TEST_CHECK(sb.st_size == 5);
    TEST_CHECK(cio_chunk_counter_total_up_get(ctx) == 0);
    {
        struct cio_stats stats;

        cio_stats_get(ctx, &stats);
        TEST_CHECK(stats.pool_fallbacks >= 1);
    }

    cio_destroy(ctx);
}

/* ------------------------------------------------------------------------- */
/* 43. a deferred new slot that stopped being empty is refused               */
/* ------------------------------------------------------------------------- */
static void test_pool_deferred_slot_guard()
{
    int err;
    int fd;
    char path[512];
    struct stat sb;
    struct cio_chunk *a;
    struct cio_chunk *b;
    struct cio_ctx *ctx;
    struct cio_stream *st;

    printf("\n");

    cio_utils_recursive_delete(pool_env());

    ctx = pool_ctx_create(4, 0);
    TEST_CHECK(ctx != NULL);
    cio_set_max_chunks_up(ctx, 1);
    st = cio_stream_create(ctx, CIO_POOL_NAME, CIO_STORE_FS);
    TEST_CHECK(st != NULL);

    a = cio_chunk_open(ctx, st, "up.flb", CIO_OPEN_RW, 4096, &err);
    TEST_CHECK(a != NULL);
    b = cio_chunk_open(ctx, st, "down.flb", CIO_OPEN_RW, 4096, &err);
    TEST_CHECK(b != NULL);
    TEST_CHECK(cio_chunk_is_up(b) == CIO_FALSE);

    /* occupy the deferred slot behind chunkio's back */
    snprintf(path, sizeof(path), "%s%s/slot-000001.flb",
             pool_env(), CIO_POOL_NAME);
    fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    TEST_CHECK(fd != -1);
    if (fd != -1) {
        TEST_CHECK(write(fd, "stale", 5) == 5);
        close(fd);
    }

    /* deleting the never-brought-up reservation must not truncate it */
    TEST_CHECK(cio_chunk_delete(ctx, st, "down.flb") != CIO_OK);
    TEST_CHECK(stat(path, &sb) == 0);
    TEST_CHECK(sb.st_size == 5);

    /* production path closes with delete=TRUE before any bring-up */
    cio_chunk_close(b, CIO_TRUE);
    TEST_CHECK(stat(path, &sb) == 0);
    TEST_CHECK(sb.st_size == 5);

    /* second deferred reservation: up-guard path, then deleting close */
    b = cio_chunk_open(ctx, st, "down2.flb", CIO_OPEN_RW, 4096, &err);
    TEST_CHECK(b != NULL);
    TEST_CHECK(cio_chunk_is_up(b) == CIO_FALSE);
    snprintf(path, sizeof(path), "%s%s/slot-000002.flb",
             pool_env(), CIO_POOL_NAME);
    fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    TEST_CHECK(fd != -1);
    if (fd != -1) {
        TEST_CHECK(write(fd, "stale", 5) == 5);
        close(fd);
    }

    cio_chunk_close(a, CIO_TRUE);
    TEST_CHECK(cio_chunk_up_force(b) != CIO_OK);
    cio_chunk_close(b, CIO_TRUE);
    TEST_CHECK(stat(path, &sb) == 0);
    TEST_CHECK(sb.st_size == 5);

    {
        struct cio_stats stats;

        cio_stats_get(ctx, &stats);
        TEST_CHECK(stats.pool_quarantined == 2);
    }

    cio_destroy(ctx);
}

TEST_LIST = {
    {"pool_slot_name_parse", test_pool_slot_name_parse},
    {"pool_disabled_legacy", test_pool_disabled_legacy},
    {"pool_reuse_bounds_files", test_pool_reuse_bounds_files},
    {"pool_backlog_fallback", test_pool_backlog_fallback},
    {"pool_recovery", test_pool_recovery},
    {"pool_recovery_legacy_name", test_pool_recovery_legacy_name},
    {"pool_corrupt_slot", test_pool_corrupt_slot},
    {"pool_corrupt_slot_keeps_busy", test_pool_corrupt_slot_keeps_busy},
    {"pool_canonical_name_rejected", test_pool_canonical_name_rejected},
    {"pool_recovery_order", test_pool_recovery_order},
    {"pool_extension_recovery", test_pool_extension_recovery},
    {"pool_extension_recovery_optout", test_pool_extension_recovery_optout},
    {"pool_recovery_optout_delete_by_name", test_pool_recovery_optout_delete_by_name},
    {"pool_stream_disable", test_pool_stream_disable},
    {"pool_root_lock", test_pool_root_lock},
    {"pool_committed_and_stats", test_pool_committed_and_stats},
    {"pool_transient_slot_failure_releases", test_pool_transient_slot_failure_releases},
    {"pool_nonempty_slot_fallback", test_pool_nonempty_slot_fallback},
    {"pool_deferred_slot_guard", test_pool_deferred_slot_guard},
    {"pool_map_failure_rolls_back", test_pool_map_failure_rolls_back},
    {"pool_read_only_open_keeps_path", test_pool_read_only_open_keeps_path},
#ifndef _WIN32
    {"pool_bad_slot_does_not_block", test_pool_bad_slot_does_not_block},
#endif
    {"pool_extension_recovery_shrunk", test_pool_extension_recovery_shrunk},
    {"pool_delete_canonical_rejected", test_pool_delete_canonical_rejected},
    {"pool_recovery_order_reuse", test_pool_recovery_order_reuse},
    {"pool_recovery_map_error_keeps_busy", test_pool_recovery_map_error_keeps_busy},
#ifndef _WIN32
    {"pool_recovered_slot_open_failure_keeps_busy", test_pool_recovered_slot_open_failure_keeps_busy},
    {"pool_delete_by_name_truncate_failure", test_pool_delete_by_name_truncate_failure},
    {"pool_delete_out_of_range_unlink_failure", test_pool_delete_out_of_range_unlink_failure},
#endif
    {"pool_option_clamp", test_pool_option_clamp},
    {"pool_option_invalid", test_pool_option_invalid},
    {"pool_single_slot", test_pool_single_slot},
    {"pool_mem_stream_ignores_option", test_pool_mem_stream_ignores_option},
    {"pool_delete_by_name", test_pool_delete_by_name},
    {"pool_counter_balance", test_pool_counter_balance},
#ifndef _WIN32
    {"pool_truncate_failure_keeps_slot", test_pool_truncate_failure_keeps_slot},
#endif
    {"pool_shrunk_pool_cleanup", test_pool_shrunk_pool_cleanup},
    {"pool_crash_after_truncate", test_pool_crash_after_truncate},
    {"pool_crash_mid_write", test_pool_crash_mid_write},
#ifndef _WIN32
    {"pool_lock_threads", test_pool_lock_threads},
    {"pool_threaded_chunks", test_pool_threaded_chunks},
    {"pool_threaded_max_chunks", test_pool_threaded_max_chunks},
#endif
#ifdef _WIN32
    {"pool_threaded_max_chunks_win", test_pool_threaded_max_chunks_win},
#endif
    { 0 }
};
