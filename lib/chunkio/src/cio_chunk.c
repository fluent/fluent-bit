/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Chunk I/O
 *  =========
 *  Copyright 2018 Eduardo Silva <eduardo@monkey.io>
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

#include <chunkio/chunkio_compat.h>
#include <chunkio/chunkio.h>
#include <chunkio/cio_version.h>
#include <chunkio/cio_file.h>
#include <chunkio/cio_file_native.h>
#include <chunkio/cio_memfs.h>
#include <chunkio/cio_log.h>
#include <chunkio/cio_error.h>

#include <string.h>
#include "cio_size.h"

struct cio_chunk *cio_chunk_open(struct cio_ctx *ctx, struct cio_stream *st,
                                 const char *name, int flags, size_t size,
                                 int *err)
{
    int len;
    void *backend = NULL;
    struct cio_chunk *ch;

    if (!st) {
        cio_log_error(ctx, "[cio chunk] invalid stream");
        return NULL;
    }

    if (!name) {
        cio_log_error(ctx, "[cio chunk] invalid file name");
        return NULL;
    }

    len = strlen(name);
    if (len == 0) {
        cio_log_error(ctx, "[cio chunk] invalid file name");
        return NULL;
    }
#ifndef CIO_HAVE_BACKEND_FILESYSTEM
    if (st->type == CIO_STORE_FS) {
        cio_log_error(ctx, "[cio chunk] file system backend not supported");
        return NULL;
    }
#endif

    /* allocate chunk context */
    ch = malloc(sizeof(struct cio_chunk));
    if (!ch) {
        cio_errno();
        return NULL;
    }
    ch->name = strdup(name);
    ch->ctx = ctx;
    ch->st = st;
    ch->lock = CIO_FALSE;
    ch->tx_active = CIO_FALSE;
    ch->tx_crc = 0;
    ch->tx_content_length = 0;
    ch->backend = NULL;

    mk_list_add(&ch->_head, &st->chunks);

    cio_error_reset(ch);

    /* create backend context */
    if (st->type == CIO_STORE_FS) {
        int attempt;

        /*
         * A failed new slot is quarantined by the file backend. Retry a
         * writable ordinary open against the next slot so one bad slot file
         * cannot make every new chunk fail.
         */
        for (attempt = 0; attempt < 3; attempt++) {
            backend = cio_file_open(ctx, st, ch, flags, size, err);
            if (backend != NULL) {
                break;
            }
            ch->backend = NULL;
            if (st->pool_size <= 0 || (flags & CIO_OPEN_RW) == 0 ||
                (flags & CIO_OPEN_SCAN) != 0 ||
                cio_stream_pool_slot_from_name(name) >= 0) {
                break;
            }
        }

        /*
         * Bounded slot attempts are followed by one ordinary unique-name
         * attempt, otherwise a chunk can be dropped while the fallback path
         * would have succeeded.
         */
        if (backend == NULL && st->pool_size > 0 &&
            (flags & CIO_OPEN_RW) != 0 && (flags & CIO_OPEN_SCAN) == 0 &&
            (flags & CIO_OPEN_NO_POOL) == 0 &&
            cio_stream_pool_slot_from_name(name) < 0) {
            backend = cio_file_open(ctx, st, ch,
                                    flags | CIO_OPEN_NO_POOL, size, err);
            if (backend == NULL) {
                ch->backend = NULL;
            }
        }
    }
    else if (st->type == CIO_STORE_MEM) {
        *err = CIO_OK;
        backend = cio_memfs_open(ctx, st, ch, flags, size);
    }

    if (!backend) {
        mk_list_del(&ch->_head);
        free(ch->name);
        free(ch);
        return NULL;
    }

    ch->backend = backend;

    /*
     * Count a unique-name fallback once per successfully created chunk: pool
     * exhaustion or unusable slots make the file backend open a non-slot path.
     */
    if (st->type == CIO_STORE_FS && st->pool_size > 0 &&
        (flags & CIO_OPEN_RW) != 0 && (flags & CIO_OPEN_SCAN) == 0 &&
        cio_stream_pool_slot_from_name(name) < 0) {
        struct cio_file *cf = (struct cio_file *) backend;

        if (cf->pool_slot < 0) {
            cio_stream_pool_note_fallback(st);
        }
    }

    /* Adjust counter */
    cio_chunk_counter_total_add(ctx);

    /* Link the chunk state to the proper stream list */
    if (cio_chunk_is_up(ch) == CIO_TRUE) {
        mk_list_add(&ch->_state_head, &st->chunks_up);
    }
    else {
        mk_list_add(&ch->_state_head, &st->chunks_down);
    }

    return ch;
}

void cio_chunk_close(struct cio_chunk *ch, int delete)
{
    int type;
    struct cio_ctx *ctx;

    if (!ch) {
        return;
    }

    cio_error_reset(ch);

    ctx = ch->ctx;
    type = ch->st->type;
    if (type == CIO_STORE_MEM) {
        cio_memfs_close(ch);
    }
    else if (type == CIO_STORE_FS) {
        cio_file_close(ch, delete);
    }

    mk_list_del(&ch->_head);
    mk_list_del(&ch->_state_head);
    free(ch->name);
    free(ch);

    /* Adjust counter */
    cio_chunk_counter_total_sub(ctx);
}

int cio_chunk_delete(struct cio_ctx *ctx, struct cio_stream *st, const char *name)
{
    int result;

    if (st == NULL) {
        cio_log_error(ctx, "[cio chunk] invalid stream");

        return CIO_ERROR;
    }

    if (name == NULL) {
        cio_log_error(ctx, "[cio chunk] invalid file name");

        return CIO_ERROR;
    }

    if (strlen(name) == 0) {
        cio_log_error(ctx, "[cio chunk] invalid file name");

        return CIO_ERROR;
    }

#ifndef CIO_HAVE_BACKEND_FILESYSTEM
    if (st->type == CIO_STORE_FS) {
        cio_log_error(ctx, "[cio chunk] file system backend not supported");

        return CIO_ERROR;
    }
#endif

    if (st->type == CIO_STORE_FS) {
        int slot;
        struct mk_list *head;
        struct cio_chunk *ch;
        struct cio_chunk *loaded;

        /*
         * A pooled chunk's logical name is not its on-disk name, so a delete
         * by logical name must go through the close path to resolve the real
         * slot file and release the slot. Only pooled chunks are closed: for
         * every other loaded chunk the historical behaviour is kept (the file
         * is removed, the chunk object is left for its owner), so callers
         * holding a chunk pointer are unaffected when the pool is disabled.
         *
         * The per-stream chunk lists are not locked: chunkio does not support
         * concurrent operations on one stream (Fluent Bit gives each input
         * thread its own stream). The scan path calls this single-threaded.
         */
        loaded = NULL;
        {
            int deleted_match = 0;

            mk_list_foreach(head, &st->chunks) {
                ch = mk_list_entry(head, struct cio_chunk, _head);
                if (strcmp(ch->name, name) != 0) {
                    continue;
                }
                if (ch->backend != NULL &&
                    ((struct cio_file *) ch->backend)->file_deleted == CIO_TRUE) {
                    deleted_match = 1;
                    continue;
                }
                loaded = ch;
                break;
            }
            if (loaded == NULL && deleted_match == 1) {
                return CIO_OK;
            }
        }

        if (loaded != NULL) {
            struct cio_file *cf = (struct cio_file *) loaded->backend;

            if (cf != NULL && cf->file_deleted == CIO_TRUE) {
                return CIO_OK;
            }

            if (cf != NULL && cf->pool_slot >= 0) {
                int slot = cf->pool_slot;
                int in_pool;
                char *slot_path;

                if (cf->pool_new == CIO_TRUE &&
                    cio_file_pool_slot_reusable(cf) != 1) {
                    cio_file_note_quarantine(cf, st);
                    cio_log_error(ctx, "[cio chunk] deferred slot for %s is "
                                  "not empty, refusing to delete", loaded->name);
                    return CIO_ERROR;
                }

                /*
                 * Duplicate the path before closing: cio_chunk_close() frees
                 * the chunk (including ch->name), and callers commonly pass
                 * ch->name as this argument. Logging/using the caller's
                 * pointer afterwards would be a use-after-free.
                 */
                slot_path = strdup(cf->path);
                if (slot_path == NULL) {
                    cio_errno();

                    return CIO_ERROR;
                }

                in_pool = cio_stream_pool_slot_valid(st, slot);

                /*
                 * Unmap/close before touching the file (truncating or
                 * unlinking a mapped file raises SIGBUS / fails on some
                 * platforms), but keep the chunk object: cio_chunk_delete()
                 * historically leaves loaded chunks for their owner.
                 */
                result = cio_file_detach(loaded);
                if (result != CIO_OK) {
                    free(slot_path);

                    return result;
                }

                /* the file is gone: keep the object but move it to 'down' */
                mk_list_del(&loaded->_state_head);
                mk_list_add(&loaded->_state_head, &st->chunks_down);

                if (in_pool == CIO_TRUE) {
                    result = cio_file_native_truncate_by_path(slot_path);
                }
                else {
                    result = cio_file_native_delete_by_path(slot_path);
                }

                if (result != CIO_OK) {
                    cio_log_error(ctx, "[cio chunk] cannot remove pooled "
                                  "chunk %s, deletion failed", slot_path);
                    free(slot_path);

                    return result;
                }

                free(slot_path);
                cf->file_deleted = CIO_TRUE;
                cf->pool_slot = -1;
                if (in_pool == CIO_TRUE) {
                    cio_stream_pool_release(st, slot);
                }

                return CIO_OK;
            }
        }

        /*
         * Recovered non-pooled chunks (pool disabled at restart) keep a
         * synthetic logical name while their file is still slot-NNNNNN.flb.
         * Resolve the physical path and unlink it after closing, instead of
         * composing a path from the synthetic name.
         */
        if (loaded != NULL) {
            struct cio_file *cf = (struct cio_file *) loaded->backend;

            if (cf != NULL && cf->path != NULL) {
                const char *base = strrchr(cf->path, '/');
#ifdef _WIN32
                const char *bs = strrchr(cf->path, '\\');

                if (bs != NULL && (base == NULL || bs > base)) {
                    base = bs;
                }
#endif
                base = (base != NULL) ? base + 1 : cf->path;

                if (strcmp(base, loaded->name) != 0) {
                    char *phys = strdup(cf->path);

                    if (phys == NULL) {
                        cio_errno();

                        return CIO_ERROR;
                    }

                    result = cio_file_detach(loaded);
                    if (result != CIO_OK) {
                        free(phys);

                        return result;
                    }

                    mk_list_del(&loaded->_state_head);
                    mk_list_add(&loaded->_state_head, &st->chunks_down);

                    result = cio_file_native_delete_by_path(phys);
                    if (result != CIO_OK) {
                        cio_log_error(ctx, "[cio chunk] cannot unlink recovered "
                                      "chunk %s, deletion failed", phys);
                    }
                    else {
                        /* keep the chunk object; close() will skip disk ops */
                        cf->file_deleted = CIO_TRUE;
                    }
                    free(phys);

                    return result;
                }
            }
        }

        /*
         * Canonical slot names are physical names: if a live chunk owns the
         * slot, truncating it here would corrupt that chunk's mapped data.
         * Refuse instead of acting on a file another chunk still owns.
         */
        slot = cio_stream_pool_slot_from_name(name);
        if (slot >= 0) {
            mk_list_foreach(head, &st->chunks) {
                ch = mk_list_entry(head, struct cio_chunk, _head);
                if (ch->backend != NULL &&
                    ((struct cio_file *) ch->backend)->pool_slot == slot) {
                    cio_log_error(ctx, "[cio chunk] refusing to delete %s: "
                                  "slot is owned by a loaded chunk", name);

                    return CIO_ERROR;
                }
            }
        }

        result = cio_file_delete(ctx, st, name);
    }
    else {
        result = CIO_ERROR;
    }

    return result;
}

/*
 * Write at a specific offset of the content area. Offset must be >= 0 and
 * no greater than the current data length.
 */
int cio_chunk_write_at(struct cio_chunk *ch, off_t offset,
                       const void *buf, size_t count)
{
    int type;
    int ret;
    int previous_crc_reset = CIO_FALSE;
    size_t previous_size;
    struct cio_memfs *mf;
    struct cio_file *cf;

    if (ch == NULL || ch->st == NULL ||
        ch->backend == NULL || offset < 0) {
        return CIO_ERROR;
    }

    cio_error_reset(ch);

    type = ch->st->type;
    if (type == CIO_STORE_MEM) {
        mf = ch->backend;
        previous_size = mf->buf_len;
        if ((uintmax_t) offset > previous_size) {
            return CIO_ERROR;
        }

        mf->buf_len = offset;
    }
    else if (type == CIO_STORE_FS) {
        cf = ch->backend;
        previous_size = cf->data_size;
        if ((uintmax_t) offset > previous_size || !(cf->flags & CIO_OPEN_RW)) {
            return CIO_ERROR;
        }

        previous_crc_reset = cf->crc_reset;
        cf->data_size = offset;
        cf->crc_reset = CIO_TRUE;
    }
    else {
        return CIO_ERROR;
    }

    /*
     * By default backends (fs, mem) appends data after the it last position,
     * so we just adjust the content size to the given offset.
     */
    ret = cio_chunk_write(ch, buf, count);
    if (ret != CIO_OK) {
        if (type == CIO_STORE_MEM) {
            mf->buf_len = previous_size;
        }
        else {
            cf->data_size = previous_size;
            cf->crc_reset = previous_crc_reset;
        }
    }

    return ret;
}

int cio_chunk_get_projected_size(struct cio_chunk *ch, size_t count, size_t *size)
{
    int ret;
    size_t current;
    size_t used;
    size_t step;
    size_t alignment;
    size_t prefix;
    size_t physical = 0;
    struct cio_file *cf;
    struct cio_memfs *mf;

    if (ch == NULL || ch->st == NULL ||
        ch->backend == NULL || size == NULL) {
        return CIO_ERROR;
    }

    if (ch->st->type == CIO_STORE_FS) {
        cf = ch->backend;
        if (cio_file_is_up(ch, cf) == CIO_FALSE ||
            cf->data_size > UINT32_MAX ||
            count > UINT32_MAX - cf->data_size) {
            return CIO_ERROR;
        }

        prefix = CIO_FILE_HEADER_MIN + cio_file_st_get_meta_len(cf->map);
        current = cf->alloc_size;
        physical = cf->fs_size;
        if (prefix > current || cf->data_size > current - prefix) {
            return CIO_ERROR;
        }

        used = prefix + cf->data_size;
        step = cf->realloc_size;
        alignment = ch->ctx->page_size;
    }
    else if (ch->st->type == CIO_STORE_MEM) {
        mf = ch->backend;
        current = mf->buf_size;
        used = mf->buf_len;
        step = mf->realloc_size;
        alignment = 1;
        if (used > current) {
            return CIO_ERROR;
        }
    }
    else {
        return CIO_ERROR;
    }

    if (used > PTRDIFF_MAX || count > PTRDIFF_MAX - used) {
        return CIO_ERROR;
    }

    ret = cio_size_grow(current, used + count, step, alignment,
                       (ch->ctx->options.flags & CIO_FIXED_GROWTH) == 0, size);

    /* A failed reservation rollback can leave extra space on disk. */
    if (ret == CIO_OK && *size < physical) {
        *size = physical;
    }

    return ret;
}

int cio_chunk_write(struct cio_chunk *ch, const void *buf, size_t count)
{
    int ret = 0;
    int type;

    cio_error_reset(ch);

    type = ch->st->type;
    if (type == CIO_STORE_MEM) {
        ret = cio_memfs_write(ch, buf, count);
    }
    else if (type == CIO_STORE_FS) {
        ret = cio_file_write(ch, buf, count);
    }

    return ret;
}

int cio_chunk_sync(struct cio_chunk *ch)
{
    int ret = 0;
    int type;

    cio_error_reset(ch);

    type = ch->st->type;
    if (type == CIO_STORE_FS) {
        ret = cio_file_sync(ch);
    }

    return ret;
}

int cio_chunk_get_content(struct cio_chunk *ch, char **buf, size_t *size)
{
    int ret = 0;
    int type;
    struct cio_memfs *mf;
    struct cio_file *cf;

    cio_error_reset(ch);

    type = ch->st->type;
    if (type == CIO_STORE_MEM) {
        mf = ch->backend;
        *size = mf->buf_len;
        *buf = mf->buf_data;
        return ret;
    }
    else if (type == CIO_STORE_FS) {
        cf = ch->backend;
        ret = cio_file_read_prepare(ch->ctx, ch);
        if (ret != CIO_OK) {
            return ret;
        }
        *size = cf->data_size;
        *buf = cio_file_st_get_content(cf->map);
        return ret;
    }

    return CIO_ERROR;
}

/* Using the content of the chunk, generate a copy using the heap */
int cio_chunk_get_content_copy(struct cio_chunk *ch,
                               void **out_buf, size_t *out_size)
{
    int type;

    cio_error_reset(ch);

    type = ch->st->type;
    if (type == CIO_STORE_MEM) {
        return cio_memfs_content_copy(ch, out_buf, out_size);
    }
    else if (type == CIO_STORE_FS) {
        return cio_file_content_copy(ch, out_buf, out_size);
    }

    return CIO_ERROR;
}

size_t cio_chunk_get_content_end_pos(struct cio_chunk *ch)
{
    int type;
    off_t pos = 0;
    struct cio_memfs *mf;
    struct cio_file *cf;

    cio_error_reset(ch);

    type = ch->st->type;
    if (type == CIO_STORE_MEM) {
        mf = ch->backend;
        pos = (off_t) (mf->buf_data + mf->buf_len);
    }
    else if (type == CIO_STORE_FS) {
        cf = ch->backend;
        pos = (off_t) (cio_file_st_get_content(cf->map) + cf->data_size);
    }

    return pos;
}

ssize_t cio_chunk_get_content_size(struct cio_chunk *ch)
{
    int type;
    struct cio_memfs *mf;
    struct cio_file *cf;

    cio_error_reset(ch);

    type = ch->st->type;
    if (type == CIO_STORE_MEM) {
        mf = ch->backend;
        return mf->buf_len;
    }
    else if (type == CIO_STORE_FS) {
        cf = ch->backend;
        return cf->data_size;
    }

    return -1;
}

ssize_t cio_chunk_get_real_size(struct cio_chunk *ch)
{
    int type;
    struct cio_memfs *mf;
    struct cio_file *cf;

    cio_error_reset(ch);

    type = ch->st->type;
    if (type == CIO_STORE_MEM) {
        mf = ch->backend;
        return mf->buf_len;
    }
    else if (type == CIO_STORE_FS) {
        cf = ch->backend;

        /* If the file is not open we need to explicitly get its size */
        if (cf->fs_size == 0) {
            return cio_file_real_size(cf);
        }

        return cf->fs_size;
    }

    return -1;
}

void cio_chunk_close_stream(struct cio_stream *st)
{
    struct mk_list *tmp;
    struct mk_list *head;
    struct cio_chunk *ch;

    mk_list_foreach_safe(head, tmp, &st->chunks) {
        ch = mk_list_entry(head, struct cio_chunk, _head);
        cio_chunk_close(ch, CIO_FALSE);
    }
}

char *cio_chunk_hash(struct cio_chunk *ch)
{
    if (ch->st->type == CIO_STORE_FS) {
        return cio_file_hash(ch->backend);
    }

    return NULL;
}

int cio_chunk_lock(struct cio_chunk *ch)
{
    cio_error_reset(ch);

    if (ch->lock == CIO_TRUE) {
        return CIO_ERROR;
    }

    ch->lock = CIO_TRUE;

    if (cio_chunk_is_up(ch) == CIO_TRUE) {
        return cio_chunk_sync(ch);
    }

    return CIO_OK;
}

int cio_chunk_unlock(struct cio_chunk *ch)
{
    cio_error_reset(ch);

    if (ch->lock == CIO_FALSE) {
        return CIO_ERROR;
    }

    ch->lock = CIO_FALSE;
    return CIO_OK;
}

int cio_chunk_is_locked(struct cio_chunk *ch)
{
    return ch->lock;
}

/*
 * Start a transaction context: it keep a state of the current calculated
 * CRC32 (if enabled) and the current number of bytes in the content
 * area.
 */
int cio_chunk_tx_begin(struct cio_chunk *ch)
{
    int type;
    struct cio_memfs *mf;
    struct cio_file *cf;

    cio_error_reset(ch);

    if (cio_chunk_is_locked(ch)) {
        return CIO_RETRY;
    }

    if (ch->tx_active == CIO_TRUE) {
        return CIO_OK;
    }

    ch->tx_active = CIO_TRUE;
    type = ch->st->type;
    if (type == CIO_STORE_MEM) {
        mf = ch->backend;
        ch->tx_crc = mf->crc_cur;
        ch->tx_content_length = mf->buf_len;
    }
    else if (type == CIO_STORE_FS) {
        cf = ch->backend;
        ch->tx_crc = cf->crc_cur;
        ch->tx_content_length = cf->data_size;
    }

    return CIO_OK;
}

/*
 * Commit transaction changes, reset transaction context and leave new
 * changes in place.
 */
int cio_chunk_tx_commit(struct cio_chunk *ch)
{
    int ret;

    cio_error_reset(ch);

    ret = cio_chunk_sync(ch);
    if (ret == -1) {
        return CIO_ERROR;
    }

    ch->tx_active = CIO_FALSE;
    return CIO_OK;
}

/*
 * Drop changes done since a transaction was initiated */
int cio_chunk_tx_rollback(struct cio_chunk *ch)
{
    int type;
    struct cio_memfs *mf;
    struct cio_file *cf;

    cio_error_reset(ch);

    if (ch->tx_active == CIO_FALSE) {
        return -1;
    }

    type = ch->st->type;
    if (type == CIO_STORE_MEM) {
        mf = ch->backend;
        mf->crc_cur = ch->tx_crc;
        mf->buf_len = ch->tx_content_length;
    }
    else if (type == CIO_STORE_FS) {
        cf = ch->backend;
        if (cio_file_is_up(ch, cf) == CIO_FALSE || !(cf->flags & CIO_OPEN_RW)) {
            return CIO_ERROR;
        }
        cf->crc_cur = ch->tx_crc;
        cf->data_size = ch->tx_content_length;
        cf->synced = CIO_FALSE;
        cf->taint_flag = CIO_TRUE;
        if (!(ch->ctx->options.flags & CIO_CHECKSUM)) {
            cio_file_st_set_content_len(cf->map, cf->data_size);
        }
    }

    ch->tx_active = CIO_FALSE;
    return CIO_OK;
}

/*
 * Determinate if a Chunk content is available in memory for I/O operations. For
 * Memory backend this is always true, for Filesystem backend it checks if the
 * memory map exists and file descriptor is open.
 */
int cio_chunk_is_up(struct cio_chunk *ch)
{
    int type;
    struct cio_file *cf;

    type = ch->st->type;
    if (type == CIO_STORE_MEM) {
        return CIO_TRUE;
    }
    else if (type == CIO_STORE_FS) {
        cf = ch->backend;
        return cio_file_is_up(ch, cf);
    }

    return CIO_FALSE;
}

int cio_chunk_is_file(struct cio_chunk *ch)
{
    int type;

    type = ch->st->type;
    if (type == CIO_STORE_FS) {
        return CIO_TRUE;
    }

    return CIO_FALSE;
}

static inline void chunk_state_sync(struct cio_chunk *ch)
{
    struct cio_stream *st;

    if (!ch) {
        return;
    }

    mk_list_del(&ch->_state_head);
    st = ch->st;
    if (cio_chunk_is_up(ch) == CIO_TRUE) {
        mk_list_add(&ch->_state_head, &st->chunks_up);
    }
    else {
        mk_list_add(&ch->_state_head, &st->chunks_down);
    }
}

int cio_chunk_down(struct cio_chunk *ch)
{
    int ret;
    int type;

    cio_error_reset(ch);

    type = ch->st->type;
    if (type == CIO_STORE_FS) {
        ret = cio_file_down(ch);
        chunk_state_sync(ch);
        return ret;
    }

    return CIO_OK;
}

int cio_chunk_up(struct cio_chunk *ch)
{
    int ret;
    int type;

    cio_error_reset(ch);

    type = ch->st->type;
    if (type == CIO_STORE_FS) {
        ret = cio_file_up(ch);
        chunk_state_sync(ch);
        return ret;
    }

    return CIO_OK;
}

int cio_chunk_up_force(struct cio_chunk *ch)
{
    int ret;
    int type;

    cio_error_reset(ch);

    type = ch->st->type;
    if (type == CIO_STORE_FS) {
        ret = cio_file_up_force(ch);
        chunk_state_sync(ch);
        return ret;
    }

    return CIO_OK;
}

char *cio_version()
{
    return CIO_VERSION_STR;
}

/*
 * Counters API
 */

/*
 * Chunk counters are shared by every stream of a context, and Fluent Bit can
 * update chunks from multiple input threads when inputs run in threaded mode;
 * use atomic operations so concurrent updates cannot be lost. A lost
 * decrement underflows 'total_chunks_up' (0 - 1) and then every new chunk is
 * created 'down' (writes fail with "file is not mmap()ed").
 */
static inline size_t cio_counter_add(size_t *counter)
{
#if defined(_WIN32)
#if defined(_WIN64)
    return (size_t) _InterlockedIncrement64((volatile LONG64 *) counter);
#else
    return (size_t) _InterlockedIncrement((volatile LONG *) counter);
#endif
#else
    return __atomic_add_fetch(counter, 1, __ATOMIC_SEQ_CST);
#endif
}

static inline size_t cio_counter_sub(size_t *counter)
{
#if defined(_WIN32)
#if defined(_WIN64)
    return (size_t) _InterlockedDecrement64((volatile LONG64 *) counter);
#else
    return (size_t) _InterlockedDecrement((volatile LONG *) counter);
#endif
#else
    return __atomic_sub_fetch(counter, 1, __ATOMIC_SEQ_CST);
#endif
}

static inline size_t cio_counter_get(size_t *counter)
{
#if defined(_WIN32)
#if defined(_WIN64)
    return (size_t) _InterlockedCompareExchange64((volatile LONG64 *) counter,
                                                 0, 0);
#else
    return (size_t) _InterlockedCompareExchange((volatile LONG *) counter,
                                                0, 0);
#endif
#else
    return __atomic_load_n(counter, __ATOMIC_RELAXED);
#endif
}

static inline int cio_counter_cas(size_t *counter, size_t *expected,
                                  size_t desired)
{
#if defined(_WIN32)
#if defined(_WIN64)
    LONG64 prev;

    prev = _InterlockedCompareExchange64((volatile LONG64 *) counter,
                                         (LONG64) desired,
                                         (LONG64) *expected);
    if ((size_t) prev == *expected) {
        return 1;
    }
    *expected = (size_t) prev;
    return 0;
#else
    LONG prev;

    prev = _InterlockedCompareExchange((volatile LONG *) counter,
                                       (LONG) desired, (LONG) *expected);
    if ((size_t) prev == *expected) {
        return 1;
    }
    *expected = (size_t) prev;
    return 0;
#endif
#else
    return __atomic_compare_exchange_n(counter, expected, desired, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_RELAXED);
#endif
}

/* Increase the number of total chunks registered (+1) */
size_t cio_chunk_counter_total_add(struct cio_ctx *ctx)
{
    return cio_counter_add(&ctx->total_chunks);
}

/* Decrease the total number of chunks (-1) */
size_t cio_chunk_counter_total_sub(struct cio_ctx *ctx)
{
    return cio_counter_sub(&ctx->total_chunks);
}

/* Increase the number of total chunks up in memory (+1) */
size_t cio_chunk_counter_total_up_add(struct cio_ctx *ctx)
{
    return cio_counter_add(&ctx->total_chunks_up);
}

/* Decrease the total number of chunks up in memory (-1) */
size_t cio_chunk_counter_total_up_sub(struct cio_ctx *ctx)
{
    return cio_counter_sub(&ctx->total_chunks_up);
}

/* Chunks that actually finished mapping (used for pause decisions) */
size_t cio_chunk_counter_total_up_committed_add(struct cio_ctx *ctx)
{
    return cio_counter_add(&ctx->total_chunks_up_committed);
}

size_t cio_chunk_counter_total_up_committed_sub(struct cio_ctx *ctx)
{
    return cio_counter_sub(&ctx->total_chunks_up_committed);
}

size_t cio_chunk_counter_total_up_committed_get(struct cio_ctx *ctx)
{
    return cio_counter_get(&ctx->total_chunks_up_committed);
}

/* Get the number of chunks up in memory */
size_t cio_chunk_counter_total_up_get(struct cio_ctx *ctx)
{
    return cio_counter_get(&ctx->total_chunks_up);
}

/*
 * Try to reserve one 'up' chunk. Returns CIO_TRUE with the counter already
 * incremented, or CIO_FALSE when max_chunks_up is reached. The check and the
 * increment are a single atomic operation so concurrent threads cannot
 * overshoot the configured limit.
 */
int cio_chunk_counter_total_up_try_inc(struct cio_ctx *ctx)
{
    size_t cur;

    do {
        cur = cio_counter_get(&ctx->total_chunks_up);
        if (cur >= ctx->max_chunks_up) {
            return CIO_FALSE;
        }
    } while (cio_counter_cas(&ctx->total_chunks_up, &cur, cur + 1) == 0);

    return CIO_TRUE;
}
