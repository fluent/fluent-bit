/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Chunk I/O
 *  =========
 *  Copyright 2019 Eduardo Silva <eduardo@monkey.io>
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

#ifndef CIO_STREAM_H
#define CIO_STREAM_H

#include <monkey/mk_core/mk_list.h>

struct cio_stream {
    int type;                   /* type: CIO_STORE_FS or CIO_STORE_MEM */
    char *name;                 /* stream name */
    struct mk_list _head;       /* head link to ctx->streams list */
    struct mk_list chunks;      /* list of all chunks in the stream */
    struct mk_list chunks_up;   /* list of chunks who are 'up'   */
    struct mk_list chunks_down; /* list of chunks who are 'down' */
    void *parent;               /* ref to parent ctx */

    /*
     * File-slot pool: when enabled (storage.file_pool_size option), chunkio
     * reuses a bounded set of chunk file names per stream. Chunks are
     * truncated on delete instead of unlinked, so kernel dentry/inode
     * objects are reused and the slab footprint stays bounded instead of
     * growing per chunk.
     *
     * Canonical slot names (slot-NNNNNN.flb) are physical names owned by the
     * stream: only the recovery scan may open them. A recovered chunk keeps
     * its slot file but is given a logical name that embeds the file write
     * time, so name-ordered backlog recovery (Fluent Bit) preserves the
     * original flush order across restarts.
     */
    int pool_size;              /* number of slots (0 = disabled) */
    unsigned char *pool_busy;   /* busy bitmap, one bit per slot */
    int pool_warned;            /* fallback warning already logged */
    size_t pool_fallbacks;      /* chunks created with unique names */
    size_t pool_quarantined;    /* slots kept busy after a failure */
    int pool_artifacts;         /* .cio.pool marker exists for this stream */
    void *pool_lock;            /* opaque lock protecting pool_busy */
};

struct cio_stream *cio_stream_create(struct cio_ctx *ctx, const char *name,
                                     int type);
struct cio_stream *cio_stream_get(struct cio_ctx *ctx, const char *name);
void cio_stream_pool_disable(struct cio_stream *st);
void cio_stream_pool_note_fallback(struct cio_stream *st);
void cio_stream_pool_note_quarantine(struct cio_stream *st);
void cio_stream_pool_stats(struct cio_stream *st, int *total, int *busy,
                           size_t *fallbacks, size_t *quarantined);
int cio_stream_delete(struct cio_stream *st);
void cio_stream_destroy(struct cio_stream *st);
void cio_stream_destroy_all(struct cio_ctx *ctx);
size_t cio_stream_size_chunks_up(struct cio_stream *st);

/* file-slot pool API (used by the filesystem backend) */
int cio_stream_pool_acquire(struct cio_stream *st);
void cio_stream_pool_release(struct cio_stream *st, int slot);
void cio_stream_pool_mark_busy(struct cio_stream *st, int slot);
int cio_stream_pool_slot_from_name(const char *name);
void cio_stream_pool_slot_name(int slot, char *buf, size_t len);
int cio_stream_pool_slot_valid(struct cio_stream *st, int slot);
int cio_stream_pool_exhausted_warned(struct cio_stream *st);

#endif
