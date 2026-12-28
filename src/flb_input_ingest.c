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

#include <errno.h>
#include <limits.h>
#include <time.h>
#include <string.h>

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_error.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_input_ingest.h>
#include <fluent-bit/flb_input_log.h>
#include <fluent-bit/flb_input_metric.h>
#include <fluent-bit/flb_input_profiles.h>
#include <fluent-bit/flb_input_trace.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_pipe.h>
#include <fluent-bit/flb_ring_buffer.h>
#include <fluent-bit/flb_scheduler.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/http_server/flb_http_server_config.h>

#include <cmetrics/cmt_decode_msgpack.h>
#include <cprofiles/cprof_encode_msgpack.h>

enum flb_input_ingress_event_type {
    FLB_INPUT_INGRESS_LOG = 0,
    FLB_INPUT_INGRESS_METRICS,
    FLB_INPUT_INGRESS_TRACES,
    FLB_INPUT_INGRESS_PROFILES,
    FLB_INPUT_INGRESS_METRIC_SPOOL
};

struct flb_input_ingress_event {
    int type;
    flb_sds_t tag;
    size_t size;
    int metrics_resume;
    size_t metrics_starting_stage;

    union {
        struct {
            void   *buf;
            size_t  size;
            size_t  records;
            int     processed;
            int     resume;
            size_t  starting_stage;
        } log;
        struct flb_input_metric_spool spool;
        struct ctrace *traces;
        struct cprof  *profiles;
    } data;

    struct cfl_list metrics;
    struct mk_list _head;
};

static void flb_input_ingress_event_destroy(struct flb_input_ingress_event *event)
{
    struct cfl_list *iterator;
    struct cfl_list *tmp;
    struct cmt *context;

    if (event == NULL) {
        return;
    }

    if (!mk_list_entry_is_orphan(&event->_head)) {
        mk_list_del(&event->_head);
    }

    if (event->tag != NULL) {
        flb_sds_destroy(event->tag);
    }

    if (event->type == FLB_INPUT_INGRESS_LOG) {
        if (event->data.log.buf != NULL) {
            flb_free(event->data.log.buf);
        }
    }
    else if (event->type == FLB_INPUT_INGRESS_METRICS) {
        cfl_list_foreach_safe(iterator, tmp, &event->metrics) {
            context = cfl_list_entry(iterator, struct cmt, _head);
            cfl_list_del(&context->_head);
            cmt_destroy(context);
        }
    }
    else if (event->type == FLB_INPUT_INGRESS_METRIC_SPOOL && event->data.spool.file != NULL) {
        /* A threaded input has already destroyed its private scheduler on exit. */
        if (event->data.spool.retry_timer && !flb_input_is_threaded(event->data.spool.ins)) {
            flb_sched_timer_cb_destroy(event->data.spool.retry_timer);
        }
        fclose(event->data.spool.file);
    }
    else if (event->type == FLB_INPUT_INGRESS_TRACES) {
        if (event->data.traces != NULL) {
            ctr_destroy(event->data.traces);
        }
    }
    else if (event->type == FLB_INPUT_INGRESS_PROFILES) {
        if (event->data.profiles != NULL) {
            cprof_destroy(event->data.profiles);
        }
    }

    flb_free(event);
}

static size_t flb_input_ingress_event_size(struct flb_input_ingress_event *event)
{
    if (event == NULL) {
        return 0;
    }

    return event->size;
}

static size_t flb_input_ingress_signal_size(size_t payload_size)
{
    if (payload_size > 0) {
        return payload_size;
    }

    /* Callers should provide the source payload size. Keep a non-zero fallback
     * for producers that legitimately build a signal without a wire payload.
     */
    return 64 * 1024;
}

static void flb_input_ingress_signal(struct flb_input_instance *ins)
{
    int result;
    char signal = '.';

    result = flb_pipe_w(ins->ingress_queue_channels[1], &signal, sizeof(signal));
    if (result == -1 && errno != EAGAIN && errno != EWOULDBLOCK) {
        flb_errno();
    }
}

static void flb_input_ingress_update_metrics(struct flb_input_instance *ins)
{
    uint64_t ts;
    char *name;

    if (ins == NULL || ins->cmt == NULL) {
        return;
    }

    ts = cfl_time_now();
    name = (char *) flb_input_name(ins);

    if (ins->cmt_ingress_queue_pending_events != NULL) {
        cmt_gauge_set(ins->cmt_ingress_queue_pending_events,
                      ts,
                      ins->ingress_queue_pending_events,
                      1, (char *[]) {name});
    }

    if (ins->cmt_ingress_queue_pending_bytes != NULL) {
        cmt_gauge_set(ins->cmt_ingress_queue_pending_bytes,
                      ts,
                      ins->ingress_queue_pending_bytes,
                      1, (char *[]) {name});
    }
}

static int flb_input_ingress_busy(struct flb_input_instance *ins,
                                  struct flb_input_ingress_event *event)
{
    struct cmt_counter *counter;
    flb_sds_t input_name;

    counter = ins->cmt_ingress_queue_busy;
    input_name = NULL;

    if (counter != NULL) {
        input_name = flb_sds_create(flb_input_name(ins));
    }

    if (counter != NULL && input_name != NULL) {
        cmt_counter_add(counter, cfl_time_now(), 1, 1, (char *[]) {input_name});
        flb_sds_destroy(input_name);
    }

    flb_input_ingress_event_destroy(event);

    return FLB_INPUT_INGRESS_BUSY;
}

static int flb_input_ingress_enqueue(struct flb_input_instance *ins,
                                     struct flb_input_ingress_event *event)
{
    size_t event_size;
    int queue_is_full;
    int should_signal;
    int wait_result;
    struct timespec deadline;

    if (ins == NULL || event == NULL || ins->ingress_queue_enabled != FLB_TRUE) {
        flb_input_ingress_event_destroy(event);
        return -1;
    }

    event_size = flb_input_ingress_event_size(event);
    if (event->type == FLB_INPUT_INGRESS_METRIC_SPOOL) {
        /* Staging already charged the file. Admit only the remaining payload bytes. */
        event_size -= event->data.spool.bytes;
    }
    should_signal = FLB_FALSE;

    pthread_mutex_lock(&ins->ingress_queue_lock);

    if (ins->ingress_queue_byte_limit > 0 &&
        event_size > ins->ingress_queue_byte_limit) {
        pthread_mutex_unlock(&ins->ingress_queue_lock);
        return flb_input_ingress_busy(ins, event);
    }

    while (ins->ingress_queue_enabled && !ins->ingress_queue_draining) {
        queue_is_full = FLB_FALSE;

        if (ins->ingress_queue_event_limit > 0 &&
            ins->ingress_queue_pending_events >= ins->ingress_queue_event_limit) {
            queue_is_full = FLB_TRUE;
        }

        if (ins->ingress_queue_byte_limit > 0) {
            if (event_size > ins->ingress_queue_byte_limit ||
                ins->ingress_queue_pending_bytes >
                    ins->ingress_queue_byte_limit - event_size) {
                queue_is_full = FLB_TRUE;
            }
        }

        if (queue_is_full == FLB_FALSE) {
            break;
        }

#if defined(FLB_SYSTEM_WINDOWS)
        timespec_get(&deadline, TIME_UTC);
#elif defined(CLOCK_MONOTONIC) && !defined(FLB_SYSTEM_MACOS)
        clock_gettime(CLOCK_MONOTONIC, &deadline);
#else
        clock_gettime(CLOCK_REALTIME, &deadline);
#endif
        deadline.tv_nsec += 100 * 1000 * 1000;
        if (deadline.tv_nsec >= 1000000000) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000;
        }

        wait_result = pthread_cond_timedwait(&ins->ingress_queue_space_available,
                                             &ins->ingress_queue_lock,
                                             &deadline);
        if (wait_result == ETIMEDOUT) {
            pthread_mutex_unlock(&ins->ingress_queue_lock);
            return flb_input_ingress_busy(ins, event);
        }
        else if (wait_result != 0) {
            pthread_mutex_unlock(&ins->ingress_queue_lock);
            flb_input_ingress_event_destroy(event);
            return -1;
        }
    }

    if (!ins->ingress_queue_enabled || ins->ingress_queue_draining) {
        pthread_mutex_unlock(&ins->ingress_queue_lock);

        flb_input_ingress_event_destroy(event);

        return FLB_INPUT_INGRESS_BUSY;
    }

    mk_list_add(&event->_head, &ins->ingress_queue);
    ins->ingress_queue_pending_events++;
    ins->ingress_queue_pending_bytes += event_size;
    flb_input_ingress_update_metrics(ins);

    if (ins->ingress_queue_signal_pending == FLB_FALSE) {
        ins->ingress_queue_signal_pending = FLB_TRUE;
        should_signal = FLB_TRUE;
    }

    pthread_mutex_unlock(&ins->ingress_queue_lock);

    if (should_signal == FLB_TRUE) {
        flb_input_ingress_signal(ins);
    }

    return 0;
}

static struct flb_input_ingress_event *flb_input_ingress_event_create(
    int type,
    const char *tag,
    size_t tag_len)
{
    struct flb_input_ingress_event *event;

    event = flb_calloc(1, sizeof(struct flb_input_ingress_event));
    if (event == NULL) {
        flb_errno();
        return NULL;
    }

    event->type = type;
    cfl_list_init(&event->metrics);
    mk_list_entry_init(&event->_head);

    if (tag != NULL && tag_len > 0) {
        event->tag = flb_sds_create_len(tag, tag_len);
        if (event->tag == NULL) {
            flb_input_ingress_event_destroy(event);
            return NULL;
        }
    }

    return event;
}

int flb_input_ingress_try_resume_log(struct flb_input_instance *ins,
                                     size_t starting_stage,
                                     const char *tag, size_t tag_len,
                                     void **buf, size_t buf_size, size_t records)
{
    int should_signal;
    struct flb_input_ingress_event *event;

    if (ins == NULL || buf == NULL || *buf == NULL || buf_size == 0 ||
        (tag == NULL && tag_len != 0) || tag_len > INT_MAX) {
        return -1;
    }

    /* Allocate only the envelope/tag. Until publication it owns no payload. */
    event = flb_input_ingress_event_create(FLB_INPUT_INGRESS_LOG, tag, tag_len);
    if (event == NULL) {
        return -1;
    }
    event->size = buf_size;
    event->data.log.size = buf_size;
    event->data.log.records = records;
    event->data.log.resume = FLB_TRUE;
    event->data.log.starting_stage = starting_stage;

    pthread_mutex_lock(&ins->ingress_queue_lock);
    if (ins->ingress_queue_enabled != FLB_TRUE) {
        pthread_mutex_unlock(&ins->ingress_queue_lock);
        flb_input_ingress_event_destroy(event);
        return -1;
    }
    if ((ins->ingress_queue_event_limit > 0 &&
         ins->ingress_queue_pending_events >= ins->ingress_queue_event_limit) ||
        (ins->ingress_queue_byte_limit > 0 &&
         (buf_size > ins->ingress_queue_byte_limit ||
          ins->ingress_queue_pending_bytes > ins->ingress_queue_byte_limit - buf_size)) ||
        ins->ingress_queue_pending_bytes > SIZE_MAX - buf_size ||
        ins->ingress_queue_pending_events == SIZE_MAX) {
        pthread_mutex_unlock(&ins->ingress_queue_lock);
        return flb_input_ingress_busy(ins, event);
    }

    event->data.log.buf = *buf;
    *buf = NULL;
    mk_list_add(&event->_head, &ins->ingress_queue);
    ins->ingress_queue_pending_events++;
    ins->ingress_queue_pending_bytes += buf_size;
    flb_input_ingress_update_metrics(ins);
    should_signal = ins->ingress_queue_signal_pending == FLB_FALSE;
    ins->ingress_queue_signal_pending = FLB_TRUE;
    pthread_mutex_unlock(&ins->ingress_queue_lock);

    if (should_signal) {
        flb_input_ingress_signal(ins);
    }
    return 0;
}

int flb_input_ingress_try_resume_metrics(struct flb_input_instance *ins,
                                         size_t starting_stage,
                                         const char *tag, size_t tag_len,
                                         struct cmt **context, size_t payload_size)
{
    int should_signal;
    struct flb_input_ingress_event *event;

    if (ins == NULL || context == NULL || *context == NULL || payload_size == 0 ||
        (tag == NULL && tag_len != 0) || tag_len > INT_MAX) {
        return -1;
    }
    event = flb_input_ingress_event_create(FLB_INPUT_INGRESS_METRICS, tag, tag_len);
    if (event == NULL) {
        return -1;
    }
    event->size = payload_size;
    event->metrics_resume = FLB_TRUE;
    event->metrics_starting_stage = starting_stage;

    pthread_mutex_lock(&ins->ingress_queue_lock);
    if (ins->ingress_queue_enabled != FLB_TRUE) {
        pthread_mutex_unlock(&ins->ingress_queue_lock);
        flb_input_ingress_event_destroy(event);
        return -1;
    }
    if ((ins->ingress_queue_event_limit > 0 &&
         ins->ingress_queue_pending_events >= ins->ingress_queue_event_limit) ||
        (ins->ingress_queue_byte_limit > 0 &&
         (payload_size > ins->ingress_queue_byte_limit ||
          ins->ingress_queue_pending_bytes > ins->ingress_queue_byte_limit - payload_size)) ||
        ins->ingress_queue_pending_bytes > SIZE_MAX - payload_size ||
        ins->ingress_queue_pending_events == SIZE_MAX) {
        pthread_mutex_unlock(&ins->ingress_queue_lock);
        return flb_input_ingress_busy(ins, event);
    }

    if (!cfl_list_entry_is_orphan(&(*context)->_head)) {
        cfl_list_del(&(*context)->_head);
    }
    cfl_list_add(&(*context)->_head, &event->metrics);
    *context = NULL;
    mk_list_add(&event->_head, &ins->ingress_queue);
    ins->ingress_queue_pending_events++;
    ins->ingress_queue_pending_bytes += payload_size;
    flb_input_ingress_update_metrics(ins);
    should_signal = ins->ingress_queue_signal_pending == FLB_FALSE;
    ins->ingress_queue_signal_pending = FLB_TRUE;
    pthread_mutex_unlock(&ins->ingress_queue_lock);

    if (should_signal) {
        flb_input_ingress_signal(ins);
    }
    return 0;
}

static void flb_input_ingress_drain_signal(struct flb_input_instance *ins)
{
    int result;
    char buffer[32];

    do {
        result = flb_pipe_r(ins->ingress_queue_channels[0],
                            buffer,
                            sizeof(buffer));
    }
    while (result > 0);
}

void flb_input_metric_spool_discard(struct flb_input_metric_spool *spool)
{
    struct flb_input_instance *ins = spool->ins;

    if (spool->file != NULL) {
        fclose(spool->file);
        spool->file = NULL;
    }
    if (spool->bytes == 0) {
        return;
    }

    pthread_mutex_lock(&ins->ingress_queue_lock);
    if (ins->ingress_queue_enabled) {
        ins->ingress_queue_pending_bytes -= spool->bytes;
        flb_input_ingress_update_metrics(ins);
        pthread_cond_broadcast(&ins->ingress_queue_space_available);
    }
    spool->bytes = 0;
    pthread_mutex_unlock(&ins->ingress_queue_lock);
}

static int reserve_spool_frame(struct flb_input_metric_spool *spool, size_t size)
{
    struct flb_input_instance *ins = spool->ins;
    size_t limit;

    pthread_mutex_lock(&ins->ingress_queue_lock);
    limit = ins->ingress_queue_byte_limit;
    if (limit == 0) {
        limit = SIZE_MAX;
    }
    if (!ins->ingress_queue_enabled || ins->ingress_queue_draining || size > limit ||
        ins->ingress_queue_pending_bytes > limit - size) {
        pthread_mutex_unlock(&ins->ingress_queue_lock);
        return flb_input_ingress_busy(ins, NULL);
    }
    ins->ingress_queue_pending_bytes += size;
    spool->bytes += size;
    flb_input_ingress_update_metrics(ins);
    pthread_mutex_unlock(&ins->ingress_queue_lock);
    return 0;
}

int flb_input_metric_spool_write(struct flb_input_metric_spool *spool, size_t limit,
                                 struct cmt *context)
{
    char *buffer = NULL;
    size_t length = 0;
    size_t offset = 0;
    size_t available;
    struct cmt *check;
    int result = 0;

    if (spool->validate_context || !flb_metrics_is_empty(context)) {
        result = cmt_encode_msgpack_create(context, &buffer, &length);
    }
    cmt_destroy(context);
    if (result != 0) {
        return -1;
    }
    /* Processor replay requires a decodable context. Reject staging errors
     * before queue admission, even when earlier frames are already on disk.
     */
    if (spool->validate_context) {
        result = cmt_decode_msgpack_create(&check, buffer, length, &offset);
        if (result == 0) {
            cmt_destroy(check);
        }
        if (result != 0 || offset != length) {
            cmt_encode_msgpack_destroy(buffer);
            /* CMetrics reports oversized arrays in locally encoded frames
             * as corrupt input. Retrying the same request cannot help.
             */
            if (result == CMT_DECODE_MSGPACK_CORRUPT_INPUT_DATA_ERROR) {
                return FLB_ERR_PARSE_LIMIT;
            }
            return -1;
        }
    }

    available = limit > spool->bytes ? limit - spool->bytes : 0;
    if (available < sizeof(length) || length > available - sizeof(length)) {
        cmt_encode_msgpack_destroy(buffer);
        return FLB_ERR_PARSE_LIMIT;
    }

    result = reserve_spool_frame(spool, sizeof(length) + length);
    if (result == 0) {
        if (spool->file == NULL) {
            spool->file = tmpfile();
        }
        if (spool->file == NULL || fwrite(&length, sizeof(length), 1, spool->file) != 1 ||
            (length > 0 && fwrite(buffer, 1, length, spool->file) != length)) {
            result = -1;
        }
    }
    cmt_encode_msgpack_destroy(buffer);
    return result;
}

int flb_input_ingress_queue_metric_spool(struct flb_input_instance *ins,
                                         struct flb_input_metric_spool *spool,
                                         size_t payload_size)
{
    struct flb_input_ingress_event *event;
    int result;

    if (fflush(spool->file) != 0 || fseek(spool->file, 0, SEEK_SET) != 0) {
        flb_input_metric_spool_discard(spool);
        return -1;
    }
    event = flb_input_ingress_event_create(FLB_INPUT_INGRESS_METRIC_SPOOL, NULL, 0);
    if (event == NULL) {
        flb_input_metric_spool_discard(spool);
        return -1;
    }
    event->data.spool = *spool;
    spool->file = NULL;
    event->size = payload_size > spool->bytes ? payload_size : spool->bytes;
    result = flb_input_ingress_enqueue(ins, event);
    if (result != 0) {
        flb_input_metric_spool_discard(spool);
    }
    else {
        spool->bytes = 0;
    }
    return result;
}

static void retry_spooled_batch(struct flb_config *config, void *data)
{
    struct flb_input_metric_spool *spool = data;

    (void) config;
    spool->retry_timer = NULL;
    flb_input_ingress_signal(spool->ins);
}

static int append_spooled_batch(struct flb_input_metric_spool *spool, int deferred)
{
    size_t length;
    size_t offset = 0;
    char *buffer;
    struct cmt *context;
    int result = -1;

    if (spool->bytes < sizeof(length) || fread(&length, sizeof(length), 1, spool->file) != 1 ||
        length > spool->bytes - sizeof(length)) {
        return -1;
    }
    if (length == 0) {
        spool->bytes -= sizeof(length);
        return 0;
    }
    buffer = flb_malloc(length);
    if (buffer == NULL) {
        /* Only a failure before reading the body is safe to replay. The epoll
         * backend rounds the first expiry down to a whole second, so request
         * two seconds to guarantee at least one second of recovery time.
         */
        if (deferred && spool->allocation_retries < 3 &&
            fseek(spool->file, -(long) sizeof(length), SEEK_CUR) == 0 &&
            flb_sched_timer_cb_create(flb_sched_ctx_get(), FLB_SCHED_TIMER_CB_ONESHOT, 2000,
                                      retry_spooled_batch, spool, &spool->retry_timer) == 0) {
            spool->allocation_retries++;
            return FLB_RETRY;
        }
        return -1;
    }
    spool->allocation_retries = 0;
    if (fread(buffer, 1, length, spool->file) == length) {
        if (!spool->validate_context) {
            result = flb_input_metrics_append_packed(spool->ins, buffer, length);
        }
        else if (cmt_decode_msgpack_create(&context, buffer, length, &offset) == 0) {
            if (offset == length) {
                result = flb_input_metrics_append(spool->ins, NULL, 0, context);
            }
            cmt_destroy(context);
        }
    }
    flb_free(buffer);
    spool->bytes -= sizeof(length) + length;
    return result == 0 ? 0 : -1;
}

int flb_input_metric_spool_append(struct flb_input_metric_spool *spool)
{
    struct flb_input_metric_spool reader = *spool;

    /* Keep the original byte charge intact until the caller discards the file. */
    if (fflush(reader.file) != 0 || fseek(reader.file, 0, SEEK_SET) != 0) {
        return -1;
    }
    while (reader.bytes > 0) {
        if (append_spooled_batch(&reader, FLB_FALSE) != 0) {
            return -1;
        }
    }
    return 0;
}

static int flb_input_ingress_collector(struct flb_input_instance *ins,
                                       struct flb_config *config,
                                       void *context)
{
    int result;
    struct flb_input_ingress_event *event;
    struct cmt *metrics_context;

    (void) config;
    (void) context;

    flb_input_ingress_drain_signal(ins);
    while (FLB_TRUE) {
        pthread_mutex_lock(&ins->ingress_queue_lock);
        if (mk_list_is_empty(&ins->ingress_queue) == 0) {
            ins->ingress_queue_signal_pending = FLB_FALSE;
            pthread_mutex_unlock(&ins->ingress_queue_lock);
            break;
        }
        /* Pause before invoking downstream processors: a generic append error
         * can follow partial publication and must never be blindly retried. */
        if (flb_input_paused(ins) == FLB_TRUE &&
            (ins->config->is_shutting_down == FLB_FALSE ||
             (ins->flags & FLB_INPUT_SHUTDOWN_FLUSH) == 0)) {
            ins->ingress_queue_signal_pending = FLB_TRUE;
            pthread_mutex_unlock(&ins->ingress_queue_lock);
            flb_input_collector_pause(ins->ingress_queue_collector_id, ins);
            flb_input_ingress_signal(ins);
            return 0;
        }
        event = mk_list_entry_first(&ins->ingress_queue,
                                    struct flb_input_ingress_event, _head);
        mk_list_del(&event->_head);
        mk_list_entry_init(&event->_head);
        /* In-flight events continue counting against queue bounds until their
         * append settles, so concurrent producers cannot overfill a paused queue. */
        pthread_mutex_unlock(&ins->ingress_queue_lock);

        if (event->type == FLB_INPUT_INGRESS_LOG) {
            if (event->data.log.resume == FLB_TRUE) {
                result = flb_input_log_append_skip_processor_stages(
                            ins, event->data.log.starting_stage,
                            event->tag,
                            event->tag != NULL ? flb_sds_len(event->tag) : 0,
                            event->data.log.buf, event->data.log.size);
            }
            else if (event->data.log.processed == FLB_TRUE) {
                result = flb_input_log_append_processed_routed(
                            ins,
                            event->data.log.records,
                            event->tag,
                            event->tag != NULL ? flb_sds_len(event->tag) : 0,
                            event->data.log.buf,
                            event->data.log.size);
            }
            else if (event->data.log.records > 0) {
                result = flb_input_log_append_records(
                            ins,
                            event->data.log.records,
                            event->tag,
                            event->tag != NULL ? flb_sds_len(event->tag) : 0,
                            event->data.log.buf,
                            event->data.log.size);
            }
            else {
                result = flb_input_log_append(
                            ins,
                            event->tag,
                            event->tag != NULL ? flb_sds_len(event->tag) : 0,
                            event->data.log.buf,
                            event->data.log.size);
            }
        }
        else if (event->type == FLB_INPUT_INGRESS_METRICS) {
            if (event->metrics_resume == FLB_TRUE) {
                metrics_context = cfl_list_entry_first(&event->metrics, struct cmt, _head);
                result = flb_input_metrics_append_skip_processor_stages(
                             ins, event->metrics_starting_stage,
                             event->tag,
                             event->tag != NULL ? flb_sds_len(event->tag) : 0,
                             metrics_context);
            }
            else {
                result = flb_input_metrics_append_list(
                             ins,
                             event->tag,
                             event->tag != NULL ? flb_sds_len(event->tag) : 0,
                             &event->metrics);
            }
        }
        else if (event->type == FLB_INPUT_INGRESS_METRIC_SPOOL) {
            result = append_spooled_batch(&event->data.spool, FLB_TRUE);
            if (result == FLB_RETRY || (result == 0 && event->data.spool.bytes > 0)) {
                /* Retain the whole admission charge and honor pause between batches. */
                pthread_mutex_lock(&ins->ingress_queue_lock);
                __mk_list_add(&event->_head, &ins->ingress_queue, ins->ingress_queue.next);
                pthread_mutex_unlock(&ins->ingress_queue_lock);
                /* Keep signal_pending set so producers cannot bypass the retry delay. */
                if (result != FLB_RETRY) {
                    flb_input_ingress_signal(ins);
                }
                return 0;
            }
            fclose(event->data.spool.file);
            event->data.spool.file = NULL;
        }
        else if (event->type == FLB_INPUT_INGRESS_TRACES) {
            result = flb_input_trace_append(ins,
                                            event->tag,
                                            event->tag != NULL ? flb_sds_len(event->tag) : 0,
                                            event->data.traces);

            if (result == 0) {
                event->data.traces = NULL;
            }
        }
        else if (event->type == FLB_INPUT_INGRESS_PROFILES) {
            result = flb_input_profiles_append(ins,
                                               event->tag,
                                               event->tag != NULL ? flb_sds_len(event->tag) : 0,
                                               event->data.profiles);
        }
        else {
            result = -1;
        }


        pthread_mutex_lock(&ins->ingress_queue_lock);
        ins->ingress_queue_pending_events--;
        ins->ingress_queue_pending_bytes -= event->size;
        flb_input_ingress_update_metrics(ins);
        pthread_cond_broadcast(&ins->ingress_queue_space_available);
        pthread_mutex_unlock(&ins->ingress_queue_lock);
        flb_input_ingress_event_destroy(event);
        if (result != 0) {
            flb_error("[input %s] could not ingest deferred worker payload",
                      flb_input_name(ins));
        }
    }
    return 0;
}

int flb_input_ingress_enable(struct flb_input_instance *ins)
{
    int result;

    if (ins == NULL) {
        return -1;
    }

    if (ins->rb != NULL && ins->rb->event_loop == NULL) {
        result = flb_ring_buffer_add_event_loop(ins->rb,
                                                ins->config->evl,
                                                ins->ring_buffer_window);
        if (result != 0) {
            return -1;
        }
    }

    if (ins->ingress_queue_enabled == FLB_TRUE) {
        return 0;
    }

    if (ins->http_server_config != NULL) {
        ins->ingress_queue_event_limit =
            ins->http_server_config->ingress_queue_event_limit;

        if (ins->http_server_config->ingress_queue_byte_limit > 0) {
            ins->ingress_queue_byte_limit =
                ins->http_server_config->ingress_queue_byte_limit;
        }
        else {
            ins->ingress_queue_byte_limit = ins->mem_buf_limit;
        }
    }

    if (ins->mem_buf_limit > 0 &&
        (ins->ingress_queue_byte_limit == 0 ||
         ins->mem_buf_limit < ins->ingress_queue_byte_limit)) {
        ins->ingress_queue_byte_limit = ins->mem_buf_limit;
    }

    result = flb_pipe_create(ins->ingress_queue_channels);
    if (result != 0) {
        return -1;
    }

    flb_pipe_set_nonblocking(ins->ingress_queue_channels[0]);
    flb_pipe_set_nonblocking(ins->ingress_queue_channels[1]);

    ins->ingress_queue_collector_id = flb_input_set_collector_event(
                                        ins,
                                        flb_input_ingress_collector,
                                        ins->ingress_queue_channels[0],
                                        ins->config);
    if (ins->ingress_queue_collector_id < 0) {
        flb_pipe_destroy(ins->ingress_queue_channels);
        ins->ingress_queue_channels[0] = -1;
        ins->ingress_queue_channels[1] = -1;
        return -1;
    }

    ins->ingress_queue_enabled = FLB_TRUE;

    return 0;
}

void flb_input_ingress_destroy(struct flb_input_instance *ins)
{
    struct mk_list *head;
    struct mk_list *tmp;
    struct flb_input_ingress_event *event;

    if (ins == NULL) {
        return;
    }

    pthread_mutex_lock(&ins->ingress_queue_lock);
    ins->ingress_queue_enabled = FLB_FALSE;
    ins->ingress_queue_signal_pending = FLB_FALSE;
    pthread_cond_broadcast(&ins->ingress_queue_space_available);
    mk_list_foreach_safe(head, tmp, &ins->ingress_queue) {
        event = mk_list_entry(head, struct flb_input_ingress_event, _head);
        flb_input_ingress_event_destroy(event);
    }
    ins->ingress_queue_pending_events = 0;
    ins->ingress_queue_pending_bytes = 0;
    flb_input_ingress_update_metrics(ins);
    pthread_mutex_unlock(&ins->ingress_queue_lock);
}

int flb_input_ingress_queue_log(struct flb_input_instance *ins,
                                const char *tag,
                                size_t tag_len,
                                const void *buf,
                                size_t buf_size)
{
    struct flb_input_ingress_event *event;

    if (buf == NULL || buf_size == 0) {
        return -1;
    }

    event = flb_input_ingress_event_create(FLB_INPUT_INGRESS_LOG, tag, tag_len);
    if (event == NULL) {
        return -1;
    }

    event->data.log.buf = flb_malloc(buf_size);
    if (event->data.log.buf == NULL) {
        flb_errno();
        flb_input_ingress_event_destroy(event);
        return -1;
    }

    memcpy(event->data.log.buf, buf, buf_size);
    event->data.log.size = buf_size;
    event->size = buf_size;

    return flb_input_ingress_enqueue(ins, event);
}

int flb_input_ingress_queue_log_take(struct flb_input_instance *ins,
                                     const char *tag,
                                     size_t tag_len,
                                     void *buf,
                                     size_t buf_size,
                                     size_t allocation_size)
{
    return flb_input_ingress_queue_log_take_records(ins,
                                                    0,
                                                    tag,
                                                    tag_len,
                                                    buf,
                                                    buf_size,
                                                    allocation_size);
}

static int flb_input_ingress_queue_log_take_internal(struct flb_input_instance *ins,
                                                     size_t records,
                                                     int processed,
                                                     const char *tag,
                                                     size_t tag_len,
                                                     void *buf,
                                                     size_t buf_size,
                                                     size_t allocation_size)
{
    struct flb_input_ingress_event *event;

    if (buf == NULL || buf_size == 0) {
        if (buf != NULL) {
            flb_free(buf);
        }
        return -1;
    }

    event = flb_input_ingress_event_create(FLB_INPUT_INGRESS_LOG, tag, tag_len);
    if (event == NULL) {
        flb_free(buf);
        return -1;
    }

    event->data.log.buf = buf;
    event->data.log.size = buf_size;
    event->data.log.records = records;
    event->data.log.processed = processed;
    if (allocation_size < buf_size) {
        allocation_size = buf_size;
    }
    event->size = allocation_size;

    return flb_input_ingress_enqueue(ins, event);
}

int flb_input_ingress_queue_log_take_records(struct flb_input_instance *ins,
                                             size_t records,
                                             const char *tag,
                                             size_t tag_len,
                                             void *buf,
                                             size_t buf_size,
                                             size_t allocation_size)
{
    return flb_input_ingress_queue_log_take_internal(ins, records, FLB_FALSE,
                                                     tag, tag_len, buf, buf_size,
                                                     allocation_size);
}

int flb_input_ingress_queue_log_processed_take_records(
                                             struct flb_input_instance *ins,
                                             size_t records,
                                             const char *tag,
                                             size_t tag_len,
                                             void *buf,
                                             size_t buf_size,
                                             size_t allocation_size)
{
    return flb_input_ingress_queue_log_take_internal(ins, records, FLB_TRUE,
                                                     tag, tag_len, buf, buf_size,
                                                     allocation_size);
}

int flb_input_ingress_queue_metrics(struct flb_input_instance *ins,
                                    const char *tag,
                                    size_t tag_len,
                                    struct cmt *cmt,
                                    size_t payload_size)
{
    struct flb_input_ingress_event *event;

    if (cmt == NULL) {
        return -1;
    }

    /* The ingress queue consumes 'cmt' on every return path. */
    event = flb_input_ingress_event_create(FLB_INPUT_INGRESS_METRICS, tag, tag_len);
    if (event == NULL) {
        cmt_destroy(cmt);
        return -1;
    }

    if (!cfl_list_entry_is_orphan(&cmt->_head)) {
        cfl_list_del(&cmt->_head);
    }
    cfl_list_add(&cmt->_head, &event->metrics);
    event->size = flb_input_ingress_signal_size(payload_size);

    return flb_input_ingress_enqueue(ins, event);
}

int flb_input_ingress_queue_metrics_list(struct flb_input_instance *ins,
                                         const char *tag,
                                         size_t tag_len,
                                         struct cfl_list *contexts,
                                         size_t payload_size)
{
    struct cfl_list *iterator;
    struct cfl_list *tmp;
    struct cmt *context;
    struct flb_input_ingress_event *event;

    if (contexts == NULL || cfl_list_is_empty(contexts)) {
        return -1;
    }

    event = flb_input_ingress_event_create(FLB_INPUT_INGRESS_METRICS,
                                           tag, tag_len);
    if (event == NULL) {
        cfl_list_foreach_safe(iterator, tmp, contexts) {
            context = cfl_list_entry(iterator, struct cmt, _head);
            cfl_list_del(&context->_head);
            cmt_destroy(context);
        }
        return -1;
    }

    cfl_list_foreach_safe(iterator, tmp, contexts) {
        context = cfl_list_entry(iterator, struct cmt, _head);
        cfl_list_del(&context->_head);
        cfl_list_add(&context->_head, &event->metrics);
    }
    event->size = flb_input_ingress_signal_size(payload_size);

    return flb_input_ingress_enqueue(ins, event);
}

int flb_input_ingress_queue_traces(struct flb_input_instance *ins,
                                   const char *tag,
                                   size_t tag_len,
                                   struct ctrace *ctr,
                                   size_t payload_size)
{
    struct flb_input_ingress_event *event;

    if (ctr == NULL) {
        return -1;
    }

    /* The ingress queue consumes 'ctr' on every return path. */
    event = flb_input_ingress_event_create(FLB_INPUT_INGRESS_TRACES, tag, tag_len);
    if (event == NULL) {
        ctr_destroy(ctr);
        return -1;
    }

    event->data.traces = ctr;
    event->size = flb_input_ingress_signal_size(payload_size);

    return flb_input_ingress_enqueue(ins, event);
}

int flb_input_ingress_queue_profiles(struct flb_input_instance *ins,
                                     const char *tag,
                                     size_t tag_len,
                                     struct cprof *profile,
                                     size_t payload_size)
{
    struct flb_input_ingress_event *event;

    if (profile == NULL) {
        return -1;
    }

    /* The ingress queue consumes 'profile' on every return path. */
    event = flb_input_ingress_event_create(FLB_INPUT_INGRESS_PROFILES, tag, tag_len);
    if (event == NULL) {
        cprof_destroy(profile);
        return -1;
    }

    event->data.profiles = profile;
    event->size = flb_input_ingress_signal_size(payload_size);

    return flb_input_ingress_enqueue(ins, event);
}
