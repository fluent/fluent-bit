/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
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

#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_emitter.h>
#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_input_chunk.h>
#include <fluent-bit/flb_input_plugin.h>
#include <fluent-bit/flb_random.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_scheduler.h>
#include <fluent-bit/flb_ring_buffer.h>
#include <fluent-bit/flb_storage.h>

#include <fcntl.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#ifdef FLB_SYSTEM_WINDOWS
#include <io.h>
#endif

#define DEFAULT_EMITTER_RING_BUFFER_FLUSH_FREQUENCY 2000

/* return values */
#define FLB_EMITTER_BUSY     -2

/* retry interval for a spill drain that failed during shutdown */
#define EMITTER_SPILL_RETRY_MS 100

struct em_chunk {
    flb_sds_t tag;
    struct msgpack_sbuffer mp_sbuf;  /* msgpack sbuffer        */
    struct msgpack_packer mp_pck;    /* msgpack packer         */
    struct mk_list _head;
};

struct input_ref {
    struct flb_input_instance *i_ins;
    struct mk_list _head;
};

struct spill_record {
    size_t tag_len;
    size_t size;
};

struct flb_emitter {
    int coll_fd;                        /* collector id */
    size_t pending_bytes;               /* bytes waiting in chunks list */
    struct mk_list chunks;              /* list of all pending chunks */
    FILE *spill;                        /* pending filesystem records beyond the memory limit */
    fpos_t spill_read_pos;
    fpos_t spill_write_pos;
    size_t spill_records;
    struct flb_sched_timer *spill_retry; /* pending shutdown drain retry */
    struct flb_input_instance *ins;     /* input instance */
    struct flb_ring_buffer *msgs;       /* ring buffer for cross-thread messages */
    int ring_buffer_size;               /* size of the ring buffer */
    struct mk_list i_ins_list;          /* instance list of linked/sending inputs */
    int cycle_reported;                 /* self-emission cycle already logged ? */
    int paused;                         /* emitter paused (own or propagated) */
    int propagating;                    /* pause/resume propagation in progress */
    int ingesting;                      /* currently publishing a pending chunk */
    int owner_flush_enabled;             /* owner supports lossless shutdown flush */
    int shutdown_flush_done;            /* owner shutdown hook already invoked */
    int shutdown_flush_active;          /* owner shutdown hook is emitting */
};

static int cb_queue_chunks(struct flb_input_instance *in,
                           struct flb_config *config, void *data);
static void spill_retry_schedule(struct flb_emitter *ctx);

static inline int shutdown_flush_enabled(struct flb_emitter *ctx)
{
    if (ctx->ins->config->is_shutting_down == FLB_TRUE) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

static inline int emitter_is_paused(struct flb_emitter *ctx)
{
    if (ctx->paused == FLB_TRUE || flb_input_buf_paused(ctx->ins) == FLB_TRUE) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

struct em_chunk *em_chunk_create(const char *tag, int tag_len,
                                 struct flb_emitter *ctx)
{
    struct em_chunk *ec;

    ec = flb_calloc(1, sizeof(struct em_chunk));
    if (!ec) {
        flb_errno();
        return NULL;
    }

    ec->tag = flb_sds_create_len(tag, tag_len);
    if (!ec->tag) {
        flb_errno();
        flb_free(ec);
        return NULL;
    }

    msgpack_sbuffer_init(&ec->mp_sbuf);
    msgpack_packer_init(&ec->mp_pck, &ec->mp_sbuf, msgpack_sbuffer_write);

    mk_list_add(&ec->_head, &ctx->chunks);

    return ec;
}

static void em_chunk_destroy(struct flb_emitter *ctx, struct em_chunk *ec)
{
    if (ctx->pending_bytes >= ec->mp_sbuf.size) {
        ctx->pending_bytes -= ec->mp_sbuf.size;
    }
    else {
        ctx->pending_bytes = 0;
    }

    mk_list_del(&ec->_head);
    flb_sds_destroy(ec->tag);
    msgpack_sbuffer_destroy(&ec->mp_sbuf);
    flb_free(ec);
}

static int is_queue_overlimit(struct flb_emitter *ctx, size_t append_size)
{
    /* Let the chunk layer enforce filesystem limits while it can accept data. */
    if (ctx->ins->storage_type == FLB_STORAGE_FS &&
        emitter_is_paused(ctx) == FLB_FALSE) {
        return FLB_FALSE;
    }

    if (ctx->ins->mem_buf_limit == 0) {
        return FLB_FALSE;
    }

    if (ctx->ins->mem_chunks_size + ctx->pending_bytes + append_size >
        ctx->ins->mem_buf_limit) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

static int is_owner_queue_overlimit(struct flb_emitter *ctx, size_t append_size)
{
    size_t limit;

    if (ctx->ins->mem_buf_limit == 0) {
        return FLB_FALSE;
    }

    limit = ctx->ins->mem_buf_limit;
    if (limit < FLB_INPUT_CHUNK_SIZE) {
        limit = FLB_INPUT_CHUNK_SIZE;
    }

    if (ctx->pending_bytes + append_size > limit) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

static FILE *spill_file_create(struct flb_emitter *ctx)
{
    int fd;
    int len;
    char path[PATH_MAX];
    FILE *file;
    uint64_t random;
    struct flb_storage_input *storage = ctx->ins->storage;

    if (flb_random_bytes((unsigned char *) &random, sizeof(random)) != 0) {
        return NULL;
    }
    len = snprintf(path, sizeof(path), "%s" FLB_PATH_SEPARATOR ".emitter-%016" PRIx64,
                   storage->cio->options.root_path, random);
    if (len < 0 || (size_t) len >= sizeof(path)) {
        return NULL;
    }

    /* Put the spill on the configured storage volume and remove it on close. */
#ifdef FLB_SYSTEM_WINDOWS
    fd = _open(path, _O_RDWR | _O_CREAT | _O_EXCL | _O_BINARY | _O_NOINHERIT | _O_TEMPORARY,
               _S_IREAD | _S_IWRITE);
#else
    fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd >= 0 && unlink(path) != 0) {
        close(fd);
        return NULL;
    }
#endif
    if (fd < 0) {
        return NULL;
    }
    file = fdopen(fd, "w+b");
    if (file == NULL) {
        close(fd);
    }
    return file;
}

static int spill_record_write(struct flb_emitter *ctx, const char *tag, size_t tag_len,
                              const char *buf, size_t size)
{
    struct spill_record record = {tag_len, size};
    fpos_t end;

    if (ctx->spill == NULL) {
        ctx->spill = spill_file_create(ctx);
        if (ctx->spill == NULL ||
            fgetpos(ctx->spill, &ctx->spill_read_pos) != 0) {
            goto error;
        }
        ctx->spill_write_pos = ctx->spill_read_pos;
    }

    /* Commit the write cursor only when the complete record has been written. */
    if (fsetpos(ctx->spill, &ctx->spill_write_pos) != 0 ||
        fwrite(&record, sizeof(record), 1, ctx->spill) != 1 ||
        fwrite(tag, 1, tag_len, ctx->spill) != tag_len ||
        fwrite(buf, 1, size, ctx->spill) != size ||
        fflush(ctx->spill) != 0 ||
        fgetpos(ctx->spill, &end) != 0) {
        goto error;
    }
    ctx->spill_write_pos = end;
    ctx->spill_records++;
    return 0;

error:
    flb_plg_error(ctx->ins, "could not write pending record to temporary file");
    if (ctx->spill != NULL) {
        clearerr(ctx->spill);
        if (ctx->spill_records == 0) {
            fclose(ctx->spill);
            ctx->spill = NULL;
        }
    }
    return -1;
}

static int publish_record(struct flb_emitter *ctx, const char *tag, size_t tag_len,
                          const char *buf, size_t size)
{
    int ret;

    ctx->ingesting = FLB_TRUE;
    ret = flb_input_log_append(ctx->ins, tag, tag_len, buf, size);
    ctx->ingesting = FLB_FALSE;

    if (ret == -1) {
        flb_plg_error(ctx->ins, "error registering chunk with tag: %.*s", (int) tag_len, tag);
    }
    return ret;
}

static int spill_record_replay(struct flb_emitter *ctx)
{
    int ret;
    char *data;
    fpos_t next;
    struct spill_record record;

    if (fsetpos(ctx->spill, &ctx->spill_read_pos) != 0 ||
        fread(&record, sizeof(record), 1, ctx->spill) != 1 ||
        record.size > SIZE_MAX - record.tag_len) {
        goto error;
    }

    data = flb_malloc(record.tag_len + record.size);
    if (data == NULL) {
        flb_errno();
        return -1;
    }
    if (fread(data, 1, record.tag_len + record.size, ctx->spill) !=
        record.tag_len + record.size ||
        fgetpos(ctx->spill, &next) != 0) {
        flb_free(data);
        goto error;
    }

    ret = publish_record(ctx, data, record.tag_len, data + record.tag_len, record.size);
    flb_free(data);

    /* Keep the record and its cursor so the next collector run retries it. */
    if (ret != 0) {
        return -1;
    }

    ctx->spill_read_pos = next;
    if (--ctx->spill_records == 0) {
        fclose(ctx->spill);
        ctx->spill = NULL;
    }
    return 0;

error:
    flb_plg_error(ctx->ins, "could not read pending record from temporary file");
    clearerr(ctx->spill);
    return -1;
}

int static do_in_emitter_add_record(struct em_chunk *ec,
                                    struct flb_input_instance *in)
{
    struct flb_emitter *ctx = (struct flb_emitter *) in->context;
    int ret;

    if (emitter_is_paused(ctx) == FLB_TRUE &&
        shutdown_flush_enabled(ctx) == FLB_FALSE) {
        flb_plg_debug(ctx->ins, "_emitter %s paused. Not processing records.",
                         ctx->ins->name);
        return FLB_EMITTER_BUSY;
    }

    /* Associate this backlog chunk to this instance into the engine */
    ret = publish_record(ctx, ec->tag, flb_sds_len(ec->tag),
                         ec->mp_sbuf.data, ec->mp_sbuf.size);
    em_chunk_destroy(ctx, ec);
    return ret;
}

/*
 * Function used by filters to ingest custom records with custom tags, at the
 * moment it's only used by rewrite_tag filter.
 */
int in_emitter_add_record(const char *tag, int tag_len,
                          const char *buf_data, size_t buf_size,
                          struct flb_input_instance *in,
                          struct flb_input_instance *i_ins)
{
    struct em_chunk temporary_chunk;
    struct mk_list *head;
    struct input_ref *i_ref;
    bool ref_found;
    struct mk_list *tmp;
    int ret;

    struct em_chunk *ec;
    struct flb_emitter *ctx;

    ctx = (struct flb_emitter *) in->context;
    ec = NULL;

    /*
     * Reject records that this emitter is trying to send to itself: the filter
     * that owns the emitter matched a record that the emitter injected. Keeping
     * the emitter in its own sender list makes pause/resume recurse into this
     * same instance until the stack is exhausted, and the emission itself is an
     * endless tag rewrite cycle.
     */
    if (i_ins == ctx->ins || ctx->ingesting == FLB_TRUE) {
        if (ctx->cycle_reported == FLB_FALSE) {
            ctx->cycle_reported = FLB_TRUE;
            flb_plg_error(ctx->ins,
                          "emitter cycle detected: the filter attached to this "
                          "emitter matches the records it emits (tag=%.*s), "
                          "the emission is rejected. Adjust the filter 'Match' "
                          "or its rules so emitted records are not processed "
                          "again", tag_len, tag);
        }
        return -1;
    }

    /* Iterate over list of already known (source) inputs */
    /* If new, add it to the list to be able to pause it later on */
    ref_found = false;
    mk_list_foreach_safe(head, tmp, &ctx->i_ins_list) {
        i_ref = mk_list_entry(head, struct input_ref, _head);
        if(i_ref->i_ins == i_ins){
            ref_found = true;
            break;
        }
    }
    if (!ref_found) {
        i_ref = flb_malloc(sizeof(struct input_ref));
        if (!i_ref) {
            flb_errno();
            return -1;
        }
        i_ref->i_ins = i_ins;
        mk_list_add(&i_ref->_head, &ctx->i_ins_list);
        /* If in_emitter is paused, but new input plugin is not paused, pause it */
        if (emitter_is_paused(ctx) == FLB_TRUE &&
            flb_input_buf_paused(i_ins) == FLB_FALSE) {
            flb_input_pause(i_ins);
        }
    }


    /* Use the ring buffer first if it exists */
    if (ctx->msgs && ctx->shutdown_flush_active == FLB_FALSE) {
        /* Restricted by mem_buf_limit */
        if (emitter_is_paused(ctx) == FLB_TRUE &&
            shutdown_flush_enabled(ctx) == FLB_FALSE) {
            flb_plg_debug(ctx->ins,
                          "emitter memory buffer limit reached. Not accepting record.");
            return FLB_EMITTER_BUSY;
        }

        memset(&temporary_chunk, 0, sizeof(struct em_chunk));

        temporary_chunk.tag = flb_sds_create_len(tag, tag_len);

        if (temporary_chunk.tag == NULL) {
            flb_plg_error(ctx->ins,
                          "cannot allocate memory for tag: %s",
                          tag);
            return -1;
        }

        msgpack_sbuffer_init(&temporary_chunk.mp_sbuf);
        msgpack_sbuffer_write(&temporary_chunk.mp_sbuf, buf_data, buf_size);

        return flb_ring_buffer_write(ctx->msgs,
                                     (void *) &temporary_chunk,
                                     sizeof(struct em_chunk));
    }

    /*
     * A callback-owning filter cannot retry its in-flight batch. Allow one
     * input-chunk-sized pending batch while normal chunk accounting pauses
     * the emitter, but retain a hard bound under sustained backpressure.
     */
    if (ctx->spill != NULL ||
        (shutdown_flush_enabled(ctx) == FLB_FALSE &&
         is_queue_overlimit(ctx, buf_size) == FLB_TRUE &&
         (ctx->owner_flush_enabled == FLB_FALSE ||
          is_owner_queue_overlimit(ctx, buf_size) == FLB_TRUE))) {
        if (in->storage_type == FLB_STORAGE_FS) {
            /*
             * Pausing a sender cannot stop its current filter callback. Spill
             * its rewrites and queue later records behind them until replay.
             */
            ret = spill_record_write(ctx, tag, tag_len, buf_data, buf_size);
            if (ret == 0 && shutdown_flush_enabled(ctx) == FLB_TRUE &&
                ctx->shutdown_flush_done == FLB_TRUE && ctx->shutdown_flush_active == FLB_FALSE &&
                cb_queue_chunks(in, in->config, ctx) != 0) {
                spill_retry_schedule(ctx);
            }
            return ret;
        }
        flb_plg_debug(ctx->ins,
                      "emitter memory buffer limit reached. Not accepting record.");
        return FLB_EMITTER_BUSY;
    }

    /* Check if any target chunk already exists */
    mk_list_foreach(head, &ctx->chunks) {
        ec = mk_list_entry(head, struct em_chunk, _head);
        if (flb_sds_cmp(ec->tag, tag, tag_len) != 0) {
            ec = NULL;
            continue;
        }
        break;
    }

    /* No candidate chunk found, so create a new one */
    if (!ec) {
        ec = em_chunk_create(tag, tag_len, ctx);
        if (!ec) {
            flb_plg_error(ctx->ins, "cannot create new chunk for tag: %s",
                      tag);
            return -1;
        }
    }

    /*
     * When the emitter is paused, caller-side filters cannot ask the engine to
     * retry the same record. Keep it in the emitter queue so the collector can
     * ingest it after resume instead of forcing callers to drop or retag it.
     */
    if (emitter_is_paused(ctx) == FLB_TRUE) {
        flb_plg_debug(ctx->ins,
                      "emitter memory buffer limit reached. Buffering record.");
    }

    /* Append raw msgpack data */
    ret = msgpack_sbuffer_write(&ec->mp_sbuf, buf_data, buf_size);
    if (ret != 0) {
        return -1;
    }

    ctx->pending_bytes += buf_size;
    /* A downstream emitter may already have received its shutdown pause. */
    if (shutdown_flush_enabled(ctx) == FLB_TRUE && ctx->shutdown_flush_done == FLB_TRUE) {
        return do_in_emitter_add_record(ec, in);
    }
    return 0;
}

/*
 * Triggered by refresh_interval, it re-scan the path looking for new files
 * that match the original path pattern.
 */
static int in_emitter_ingest_ring_buffer(struct flb_input_instance *in,
                                  struct flb_config *config, void *context)
{
    int ret;
    struct flb_emitter *ctx = (struct flb_emitter *)context;
    struct em_chunk ec;
    (void) config;
    (void) in;


    while ((ret = flb_ring_buffer_read(ctx->msgs, (void *)&ec,
                                       sizeof(struct em_chunk))) == 0) {
        ret = flb_input_log_append(in,
                                   ec.tag, flb_sds_len(ec.tag),
                                   ec.mp_sbuf.data,
                                   ec.mp_sbuf.size);
        flb_sds_destroy(ec.tag);
        msgpack_sbuffer_destroy(&ec.mp_sbuf);
    }
    return ret;
}

/*
 * The collector cannot be resumed once ingestion stops, so nothing else
 * would retry a spill drain that failed during shutdown. Retry it from a
 * timer while the engine flushes during the grace period.
 */
static void cb_spill_retry(struct flb_config *config, void *data)
{
    struct flb_emitter *ctx = data;

    /* A one-shot timer is destroyed by the scheduler after this callback. */
    ctx->spill_retry = NULL;
    if (cb_queue_chunks(ctx->ins, config, ctx) != 0) {
        spill_retry_schedule(ctx);
    }
}

static void spill_retry_schedule(struct flb_emitter *ctx)
{
    int ret;
    struct flb_sched *sched;

    if (ctx->spill == NULL || ctx->spill_retry != NULL) {
        return;
    }

    sched = flb_sched_ctx_get();
    ret = -1;
    if (sched != NULL) {
        ret = flb_sched_timer_cb_create(sched, FLB_SCHED_TIMER_CB_ONESHOT,
                                        EMITTER_SPILL_RETRY_MS, cb_spill_retry,
                                        ctx, &ctx->spill_retry);
    }
    if (ret != 0) {
        ctx->spill_retry = NULL;
        flb_plg_error(ctx->ins, "could not schedule a retry for %zu pending records",
                      ctx->spill_records);
    }
}

static int cb_queue_chunks(struct flb_input_instance *in,
                           struct flb_config *config, void *data)
{
    int ret;
    struct mk_list *tmp;
    struct mk_list *head;
    struct em_chunk *echunk;
    struct flb_emitter *ctx;

    /* Get context */
    ctx = (struct flb_emitter *) data;

    /* Try to enqueue chunks under our limits */
    mk_list_foreach_safe(head, tmp, &ctx->chunks) {
        echunk = mk_list_entry(head, struct em_chunk, _head);

        /* Associate this backlog chunk to this instance into the engine */
        ret = do_in_emitter_add_record(echunk, in);
        if (ret == FLB_EMITTER_BUSY) {
            return 0;
        }
    }

    while (ctx->spill != NULL &&
           (emitter_is_paused(ctx) == FLB_FALSE || shutdown_flush_enabled(ctx) == FLB_TRUE)) {
        if (spill_record_replay(ctx) != 0) {
            return -1;
        }
    }

    return 0;
}

static int in_emitter_start_ring_buffer(struct flb_input_instance *in, struct flb_emitter *ctx)
{
    if (ctx->ring_buffer_size <= 0) {
        return 0;
    }

    if (ctx->msgs != NULL) {
        flb_warn("emitter %s already has a ring buffer",
                  flb_input_name(in));
        return 0;
    }

    ctx->msgs = flb_ring_buffer_create(sizeof(void *) * ctx->ring_buffer_size);
    if (!ctx->msgs) {
        flb_error("emitter %s could not initialize ring buffer",
                  flb_input_name(in));
        return -1;
    }

    ctx->coll_fd = flb_input_set_collector_time(in,
                                                in_emitter_ingest_ring_buffer,
                                                1, 0, in->config);
    return (ctx->coll_fd < 0) ? -1 : 0;
}

/* Initialize plugin */
static int cb_emitter_init(struct flb_input_instance *in,
                           struct flb_config *config, void *data)
{
    struct flb_sched *scheduler;
    struct flb_emitter *ctx;
    struct flb_emitter_callbacks *callbacks;
    char *pause_prop = NULL;
    int ret;

    scheduler = flb_sched_ctx_get();

    ctx = flb_calloc(1, sizeof(struct flb_emitter));
    if (!ctx) {
        flb_errno();
        return -1;
    }
    ctx->ins = in;
    mk_list_init(&ctx->chunks);

    mk_list_init(&ctx->i_ins_list);

    callbacks = (struct flb_emitter_callbacks *) in->data;
    /* Pending records must be published before ingestion stops at shutdown. */
    in->flags |= FLB_INPUT_SHUTDOWN_FLUSH;
    if (callbacks != NULL && callbacks->pause != NULL) {
        ctx->owner_flush_enabled = FLB_TRUE;
    }


    ret = flb_input_config_map_set(in, (void *) ctx);
    if (ret == -1) {
        flb_free(ctx);
        return -1;
    }

    /*
     * The emitter is used internally by filters such as rewrite_tag. When the
     * downstream outputs experience backpressure, the emitter needs to pause
     * its upstream senders to avoid holding an arbitrary number of "up"
     * chunks in memory. Without pausing on the filesystem storage limit, the
     * emitter can continue to accumulate in-memory chunks (for example, in a
     * rewrite_tag pipeline) even though storage.max_chunks_up intends to cap
     * usage. Enable pausing on the storage chunks limit by default when
     * filesystem storage is in use so the configured storage.max_chunks_up
     * limit is honored.
     */
    pause_prop = flb_input_get_property("storage.pause_on_chunks_overlimit", in);
    if (pause_prop == NULL) {
        if (in->storage_type == FLB_STORAGE_FS &&
            in->storage_pause_on_chunks_overlimit == FLB_FALSE) {
            in->storage_pause_on_chunks_overlimit = FLB_TRUE;
            flb_plg_debug(in, "enable pause on storage chunks overlimit for emitter");
        }
    }

    if (in->is_threaded == FLB_TRUE && ctx->ring_buffer_size == 0) {
        ctx->ring_buffer_size = DEFAULT_EMITTER_RING_BUFFER_FLUSH_FREQUENCY;
        flb_plg_debug(in, "threaded: enable emitter ring buffer (size=%u)",
                      ctx->ring_buffer_size);
    }

    if (ctx->ring_buffer_size > 0) {
        ret = in_emitter_start_ring_buffer(in, ctx);
        if (ret == -1) {
            flb_free(ctx);
            return -1;
        }
    }
    else{
        ret = flb_input_set_collector_time(in, cb_queue_chunks, 0, 25000000, config);
        if (ret < 0) {
            flb_error("[in_emitter] could not create collector");
            flb_free(ctx);
            return -1;
        }
        ctx->coll_fd = ret;
    }

    /* export plugin context */
    flb_input_set_context(in, ctx);

    return 0;
}

static void cb_emitter_pause(void *data, struct flb_config *config)
{
    struct flb_emitter_callbacks *callbacks;
    struct flb_emitter *ctx = data;
    struct mk_list *tmp;
    struct mk_list *head;
    struct input_ref *i_ref;

    /*
     * A sender can be another emitter that references this one back, the guard
     * keeps the propagation from recursing into this instance again.
     */
    if (ctx->propagating == FLB_TRUE) {
        return;
    }
    ctx->propagating = FLB_TRUE;

    if (shutdown_flush_enabled(ctx) == FLB_TRUE &&
        ctx->shutdown_flush_done == FLB_FALSE) {
        callbacks = (struct flb_emitter_callbacks *) ctx->ins->data;
        ctx->shutdown_flush_done = FLB_TRUE;

        /* Publish queued records even when this emitter has no owner hook. */
        if (ctx->msgs != NULL) {
            in_emitter_ingest_ring_buffer(ctx->ins, config, ctx);
        }

        if (callbacks != NULL && callbacks->pause != NULL) {
            ctx->shutdown_flush_active = FLB_TRUE;
            callbacks->pause(callbacks->data, config);
            ctx->shutdown_flush_active = FLB_FALSE;
        }
        if (cb_queue_chunks(ctx->ins, config, ctx) != 0) {
            spill_retry_schedule(ctx);
        }
    }

    /* Pause all known senders */
    ctx->paused = FLB_TRUE;
    flb_input_collector_pause(ctx->coll_fd, ctx->ins);
    mk_list_foreach_safe(head, tmp, &ctx->i_ins_list) {
        i_ref = mk_list_entry(head, struct input_ref, _head);
        flb_input_pause(i_ref->i_ins);
    }

    ctx->propagating = FLB_FALSE;
}

static void cb_emitter_resume(void *data, struct flb_config *config)
{
    struct flb_emitter *ctx = data;
    struct mk_list *tmp;
    struct mk_list *head;
    struct input_ref *i_ref;

    if (ctx->propagating == FLB_TRUE) {
        return;
    }
    ctx->propagating = FLB_TRUE;

    /* Resume all known senders */
    flb_input_collector_resume(ctx->coll_fd, ctx->ins);
    if (flb_input_collector_running(ctx->coll_fd, ctx->ins) == FLB_TRUE) {
        ctx->paused = FLB_FALSE;
    }
    mk_list_foreach_safe(head, tmp, &ctx->i_ins_list) {
        i_ref = mk_list_entry(head, struct input_ref, _head);
        flb_input_resume(i_ref->i_ins);
    }

    ctx->propagating = FLB_FALSE;
}

static int cb_emitter_exit(void *data, struct flb_config *config)
{
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_emitter *ctx = data;
    struct em_chunk *echunk;
    struct em_chunk ec;
    struct input_ref *i_ref;
    int ret;

    mk_list_foreach_safe(head, tmp, &ctx->chunks) {
        echunk = mk_list_entry(head, struct em_chunk, _head);
        em_chunk_destroy(ctx, echunk);
    }

    if (ctx->spill_retry != NULL) {
        flb_sched_timer_cb_disable(ctx->spill_retry);
        flb_sched_timer_cb_destroy(ctx->spill_retry);
        ctx->spill_retry = NULL;
    }

    if (ctx->spill != NULL) {
        flb_plg_error(ctx->ins, "%zu pending records were not published before shutdown",
                      ctx->spill_records);
        fclose(ctx->spill);
    }

    if (ctx->msgs) {
        while ((ret = flb_ring_buffer_read(ctx->msgs, (void *)&ec,
                                        sizeof(struct em_chunk))) == 0) {
            flb_sds_destroy(ec.tag);
            msgpack_sbuffer_destroy(&ec.mp_sbuf);
        }
        flb_ring_buffer_destroy(ctx->msgs);
    }

    mk_list_foreach_safe(head,tmp, &ctx->i_ins_list) {
        i_ref = mk_list_entry(head, struct input_ref, _head);
        mk_list_del(&i_ref->_head);
        flb_free(i_ref);
    }


    flb_free(ctx);
    return 0;
}

static struct flb_config_map config_map[] = {
   {
    FLB_CONFIG_MAP_INT, "ring_buffer_size", "0",
    0, FLB_TRUE, offsetof(struct flb_emitter, ring_buffer_size),
    "use a ring buffer to ingest messages for the emitter (required across threads)."
   },
   {0}
};

/* Plugin reference */
struct flb_input_plugin in_emitter_plugin = {
    .name         = "emitter",
    .description  = "Record Emitter",
    .cb_init      = cb_emitter_init,
    .cb_pre_run   = NULL,
    .cb_collect   = NULL,
    .cb_ingest    = NULL,
    .cb_flush_buf = NULL,
    .config_map   = config_map,
    .cb_pause     = cb_emitter_pause,
    .cb_resume    = cb_emitter_resume,
    .cb_exit      = cb_emitter_exit,

    /* This plugin can only be configured and invoked by the Engine only */
    .flags        = FLB_INPUT_PRIVATE
};
