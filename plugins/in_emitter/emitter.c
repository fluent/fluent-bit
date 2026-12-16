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
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_scheduler.h>
#include <fluent-bit/flb_ring_buffer.h>
#include <fluent-bit/flb_storage.h>

#include <sys/types.h>
#include <sys/stat.h>

#define DEFAULT_EMITTER_RING_BUFFER_FLUSH_FREQUENCY 2000

/* return values */
#define FLB_EMITTER_BUSY     -2

struct em_chunk {
    flb_sds_t tag;
    struct msgpack_sbuffer mp_sbuf;  /* msgpack sbuffer        */
    struct msgpack_packer mp_pck;    /* msgpack packer         */
    struct mk_list _head;
};

struct input_ref {
    struct flb_input_instance *i_ins;
    int paused;
    struct mk_list _head;
};

struct flb_emitter {
    int coll_fd;                        /* collector id */
    size_t pending_bytes;               /* bytes waiting in chunks list */
    struct mk_list chunks;              /* list of all pending chunks */
    struct flb_input_instance *ins;     /* input instance */
    struct flb_ring_buffer *msgs;       /* ring buffer for cross-thread messages */
    int ring_buffer_size;               /* size of the ring buffer */
    struct mk_list i_ins_list;          /* instance list of linked/sending inputs */
    int cycle_reported;                 /* self-emission cycle already logged ? */
    int propagating;                    /* pause/resume propagation in progress */
    int ingesting;                      /* currently publishing a pending chunk */
    int owner_flush_enabled;             /* owner supports lossless shutdown flush */
    int shutdown_flush_done;            /* owner shutdown hook already invoked */
    int shutdown_flush_active;          /* owner shutdown hook is emitting */
};

/*
 * Multiple emitters can depend on one source. Keep one hold per sender
 * reference, even when the memory monitor or a buffer limit got there first.
 * Private relays retain their recursive propagation and shutdown semantics.
 */
static void pause_sender(struct input_ref *ref)
{
    uint64_t holds;
    struct flb_input_instance *ins = ref->i_ins;

    if (ins->flags & FLB_INPUT_PRIVATE) {
        flb_input_pause(ins);
    }
    else if (!ref->paused) {
        if (!flb_input_paused(ins)) {
            flb_input_pause(ins);
        }
        ref->paused = FLB_TRUE;
        do {
            holds = cfl_atomic_load(&ins->emitter_pauses);
        } while (!cfl_atomic_compare_exchange(&ins->emitter_pauses, holds, holds + 1));
    }
}

static void resume_sender(struct input_ref *ref)
{
    uint64_t holds;
    struct flb_input_instance *ins = ref->i_ins;

    if (ins->flags & FLB_INPUT_PRIVATE) {
        flb_input_resume(ins);
    }
    else if (ref->paused) {
        ref->paused = FLB_FALSE;
        do {
            holds = cfl_atomic_load(&ins->emitter_pauses);
        } while (!cfl_atomic_compare_exchange(&ins->emitter_pauses, holds, holds - 1));
        if (!flb_input_queue_drain_paused(ins)) {
            flb_input_resume(ins);
        }
    }
}

static inline int shutdown_flush_enabled(struct flb_emitter *ctx)
{
    if (ctx->ins->config->is_shutting_down == FLB_TRUE) {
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

int static do_in_emitter_add_record(struct em_chunk *ec,
                                    struct flb_input_instance *in)
{
    struct flb_emitter *ctx = (struct flb_emitter *) in->context;
    int ret;

    if (flb_input_buf_paused(ctx->ins) == FLB_TRUE &&
        shutdown_flush_enabled(ctx) == FLB_FALSE) {
        flb_plg_debug(ctx->ins, "_emitter %s paused. Not processing records.",
                         ctx->ins->name);
        return FLB_EMITTER_BUSY;
    }

    /* Associate this backlog chunk to this instance into the engine */
    ctx->ingesting = FLB_TRUE;
    ret = flb_input_log_append(in,
                               ec->tag, flb_sds_len(ec->tag),
                               ec->mp_sbuf.data,
                               ec->mp_sbuf.size);
    ctx->ingesting = FLB_FALSE;
    if (ret == -1) {
        flb_plg_error(ctx->ins, "error registering chunk with tag: %s", ec->tag);
        /* Release the echunk */
        em_chunk_destroy(ctx, ec);
        return -1;
    }
    em_chunk_destroy(ctx, ec);
    return 0;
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
        i_ref->paused = FLB_FALSE;
        mk_list_add(&i_ref->_head, &ctx->i_ins_list);
        if (flb_input_buf_paused(ctx->ins)) {
            pause_sender(i_ref);
        }
    }


    /* Use the ring buffer first if it exists */
    if (ctx->msgs && ctx->shutdown_flush_active == FLB_FALSE) {
        /* Restricted by mem_buf_limit */
        if (flb_input_buf_paused(ctx->ins) == FLB_TRUE &&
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
    if (shutdown_flush_enabled(ctx) == FLB_FALSE &&
        is_queue_overlimit(ctx, buf_size) == FLB_TRUE &&
        (ctx->owner_flush_enabled == FLB_FALSE ||
         is_owner_queue_overlimit(ctx, buf_size) == FLB_TRUE)) {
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
    if (flb_input_buf_paused(ctx->ins) == FLB_TRUE) {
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
        if (ret == -1) {
            continue;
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
        cb_queue_chunks(ctx->ins, config, ctx);
    }

    /* Pause all known senders */
    flb_input_collector_pause(ctx->coll_fd, ctx->ins);
    mk_list_foreach_safe(head, tmp, &ctx->i_ins_list) {
        i_ref = mk_list_entry(head, struct input_ref, _head);
        pause_sender(i_ref);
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
    mk_list_foreach_safe(head, tmp, &ctx->i_ins_list) {
        i_ref = mk_list_entry(head, struct input_ref, _head);
        resume_sender(i_ref);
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
