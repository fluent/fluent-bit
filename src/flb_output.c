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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include <fluent-bit/flb_socket.h>
#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_str.h>
#include <fluent-bit/flb_env.h>
#include <fluent-bit/flb_coro.h>
#include <fluent-bit/flb_output.h>
#include <fluent-bit/flb_oauth2.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_io.h>
#include <fluent-bit/flb_uri.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_macros.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_plugin.h>
#include <fluent-bit/flb_plugin_alias.h>
#include <fluent-bit/flb_plugin_proxy.h>
#include <fluent-bit/flb_http_client_debug.h>
#include <fluent-bit/flb_output_thread.h>
#include <fluent-bit/flb_engine_dispatch.h>
#include <fluent-bit/flb_random.h>
#include <fluent-bit/flb_scheduler.h>
#include <fluent-bit/http_server/flb_http_server_config_map.h>
#include <fluent-bit/flb_mp.h>
#include <fluent-bit/flb_pack.h>
#ifdef __EMSCRIPTEN__
#include <fluent-bit/wasm/flb_wasm_http.h>
#endif

FLB_TLS_DEFINE(struct flb_out_flush_params, out_flush_params);

#define FLB_OUTPUT_THROTTLE_RESUME_BATCH 32

int flb_output_throttle_complete(struct flb_output_flush *out_flush, int result)
{
    uint64_t now_ms;
    uint64_t random_value;
    struct flb_output_instance *ins;
    struct flb_output_throttle_snapshot snapshot;

    ins = out_flush->o_ins;
    now_ms = flb_output_throttle_now_ms();

    if (result == FLB_THROTTLE) {
        flb_output_throttle_snapshot(&ins->throttle, &snapshot);
        if (snapshot.enabled == FLB_FALSE) {
            return FLB_RETRY;
        }

        random_value = 0;
        flb_random_bytes((unsigned char *) &random_value,
                         sizeof(random_value));
        flb_output_throttle_publish(&ins->throttle, now_ms,
                                    out_flush->retry_after_present,
                                    out_flush->retry_after_ms,
                                    random_value);
    }
    else if (result == FLB_OK) {
        flb_output_throttle_success(&ins->throttle, now_ms,
                                    out_flush->admission_generation);
    }

    return result;
}

static int output_throttle_has_pending(struct flb_output_instance *ins)
{
    if (ins->throttle_deferred_count > 0) {
        return FLB_TRUE;
    }

    if ((ins->flags & FLB_OUTPUT_SYNCHRONOUS) &&
        mk_list_is_empty(&ins->singleplex_queue->pending) != 0 &&
        mk_list_is_empty(&ins->singleplex_queue->in_progress) == 0) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

static void output_throttle_wakeup_callback(struct flb_config *config, void *data)
{
    int count;
    int ret;
    size_t pending_count;
    uint64_t generation;
    struct mk_list *head;
    struct mk_list *tmp;
    struct flb_task *task;
    struct flb_task_retry *retry;
    struct flb_task_route *route;
    struct flb_output_instance *ins;

    ins = data;
    ins->throttle_wakeup = NULL;
    ins->throttle_wakeup_pending = FLB_FALSE;
    flb_output_throttle_metrics_update(ins, flb_output_throttle_now_ms());

    if (flb_output_throttle_admit(&ins->throttle,
                                  flb_output_throttle_now_ms(),
                                  &generation) == FLB_FALSE) {
        flb_output_throttle_wakeup_schedule(ins);
        return;
    }

    if ((ins->flags & FLB_OUTPUT_SYNCHRONOUS) &&
        mk_list_is_empty(&ins->singleplex_queue->in_progress) == 0) {
        flb_output_task_singleplex_flush_next(ins->singleplex_queue);
    }

    count = 0;
    pending_count = ins->throttle_deferred_count;
    mk_list_foreach_safe(head, tmp, &ins->throttle_deferred_routes) {
        if (count >= FLB_OUTPUT_THROTTLE_RESUME_BATCH ||
            count >= pending_count) {
            break;
        }

        if ((ins->flags & FLB_OUTPUT_NO_MULTIPLEX) &&
            ins->dispatches_inflight > 0) {
            /* The completing dispatch will resume the next deferred route. */
            return;
        }

        route = mk_list_entry(head, struct flb_task_route, _deferred_head);
        task = route->task;
        retry = flb_task_retry_get(task, ins);

        ret = flb_task_route_resume(task, ins);
        if (ret == -1) {
            continue;
        }

        if (retry != NULL) {
            ret = flb_engine_dispatch_retry(retry, config);
        }
        else {
            if (ins->flags & FLB_OUTPUT_SYNCHRONOUS) {
                ret = flb_output_task_singleplex_enqueue(ins->singleplex_queue,
                                                         NULL, task, ins, config);
            }
            else {
                ret = flb_output_task_flush(task, ins, config);
            }

            if (ret == -1) {
                if (route->dispatch_state == FLB_TASK_ROUTE_DISPATCH_QUEUED) {
                    flb_task_route_unqueue(task, ins);
                    flb_task_users_dec(task, FLB_FALSE);
                }
                flb_task_users_release(task);
            }
        }

        count++;
    }

    if (output_throttle_has_pending(ins) == FLB_TRUE) {
        flb_output_throttle_wakeup_schedule(ins);
    }
}

int flb_output_throttle_wakeup_schedule(struct flb_output_instance *ins)
{
    int delay;
    int ret;
    uint64_t now_ms;
    uint64_t remaining;
    struct flb_output_throttle_snapshot snapshot;

    if (ins == NULL || ins->throttle_wakeup != NULL) {
        return 0;
    }

    if (ins->config == NULL || ins->config->sched == NULL) {
        ins->throttle_wakeup_pending = FLB_TRUE;
        return -1;
    }

    flb_output_throttle_snapshot(&ins->throttle, &snapshot);
    if (snapshot.state == FLB_OUTPUT_THROTTLE_STOPPING) {
        ins->throttle_wakeup_pending = FLB_FALSE;
        return -1;
    }

    now_ms = flb_output_throttle_now_ms();
    if (snapshot.until_ms > now_ms) {
        remaining = snapshot.until_ms - now_ms;
    }
    else {
        remaining = 1;
    }

    if (remaining > INT_MAX) {
        delay = INT_MAX;
    }
    else {
        delay = (int) remaining;
    }

    ret = flb_sched_timer_cb_create(ins->config->sched,
                                    FLB_SCHED_TIMER_CB_ONESHOT,
                                    delay,
                                    output_throttle_wakeup_callback,
                                    ins, &ins->throttle_wakeup);
    if (ret == -1) {
        ins->throttle_wakeup = NULL;
        ins->throttle_wakeup_pending = FLB_TRUE;
        return -1;
    }

    ins->throttle_wakeup_pending = FLB_FALSE;
    return 0;
}

void flb_output_throttle_wakeup_cancel(struct flb_output_instance *ins)
{
    struct flb_sched_timer *timer;

    if (ins == NULL || ins->throttle_wakeup == NULL) {
        if (ins != NULL) {
            ins->throttle_wakeup_pending = FLB_FALSE;
        }
        return;
    }

    timer = ins->throttle_wakeup;
    ins->throttle_wakeup = NULL;
    ins->throttle_wakeup_pending = FLB_FALSE;
    flb_sched_timer_cb_destroy(timer);
}

void flb_output_throttle_wakeup_scan(struct flb_config *config)
{
    uint64_t now_ms;
    struct mk_list *head;
    struct flb_output_instance *ins;
    struct flb_output_throttle_snapshot snapshot;

    now_ms = flb_output_throttle_now_ms();
    mk_list_foreach(head, &config->outputs) {
        ins = mk_list_entry(head, struct flb_output_instance, _head);
        flb_output_throttle_metrics_update(ins, now_ms);
        if (ins->throttle_wakeup_pending == FLB_FALSE) {
            continue;
        }

        flb_output_throttle_snapshot(&ins->throttle, &snapshot);
        if (snapshot.state == FLB_OUTPUT_THROTTLE_STOPPING) {
            ins->throttle_wakeup_pending = FLB_FALSE;
        }
        else if (snapshot.until_ms <= now_ms) {
            output_throttle_wakeup_callback(config, ins);
        }
        else {
            flb_output_throttle_wakeup_schedule(ins);
        }
    }
}

/* Histogram buckets for output latency in seconds */
static const double output_latency_buckets[] = {
    0.5, 1.0, 1.5, 2.5, 5.0, 10.0, 20.0, 30.0
};

static const double output_backpressure_wait_buckets[] = {
    0.010, 0.050, 0.100, 0.250, 0.500, 1.0, 2.0, 5.0, 15.0, 30.0, 60.0
};

void flb_output_throttle_metrics_update(struct flb_output_instance *ins,
                                        uint64_t now_ms)
{
    uint64_t end_ms;
    uint64_t timestamp;
    double active;
    double remaining_seconds;
    char *name;
    struct flb_output_throttle_snapshot snapshot;

    if (ins == NULL || ins->cmt_throttle_active == NULL) {
        return;
    }

    flb_output_throttle_snapshot(&ins->throttle, &snapshot);
    timestamp = cfl_time_now();
    name = (char *) flb_output_name(ins);
    active = 0;
    remaining_seconds = 0;

    if (snapshot.enabled == FLB_TRUE &&
        snapshot.state == FLB_OUTPUT_THROTTLE_COOLDOWN &&
        snapshot.until_ms > now_ms) {
        active = 1;
        remaining_seconds = (double) (snapshot.until_ms - now_ms) / 1000.0;
    }

    if (snapshot.started_ms > ins->throttle_duration_accounted_ms) {
        ins->throttle_duration_accounted_ms = snapshot.started_ms;
    }

    end_ms = now_ms;
    if (end_ms > snapshot.until_ms) {
        end_ms = snapshot.until_ms;
    }

    if (end_ms > ins->throttle_duration_accounted_ms) {
        cmt_counter_add(ins->cmt_throttle_duration, timestamp,
                        (double) (end_ms - ins->throttle_duration_accounted_ms) /
                        1000.0,
                        1, (char *[]) {name});
        ins->throttle_duration_accounted_ms = end_ms;
    }

    cmt_gauge_set(ins->cmt_throttle_active, timestamp, active,
                  1, (char *[]) {name});
    cmt_counter_set(ins->cmt_throttle_events, timestamp,
                    (double) snapshot.events, 1, (char *[]) {name});
    cmt_gauge_set(ins->cmt_throttle_remaining, timestamp, remaining_seconds,
                  1, (char *[]) {name});
    cmt_gauge_set(ins->cmt_throttle_deferred_routes, timestamp,
                  (double) ins->throttle_deferred_count,
                  1, (char *[]) {name});
}

struct flb_config_map output_global_properties[] = {
    {
        FLB_CONFIG_MAP_STR, "match", NULL,
        0, FLB_FALSE, 0,
        "Set a tag pattern to match the records that this output should process. "
        "Supports exact matches or wildcards (e.g., '*')."
    },
#ifdef FLB_HAVE_REGEX
    {
        FLB_CONFIG_MAP_STR, "match_regex", NULL,
        0, FLB_FALSE, 0,
        "Set a regular expression to match tags for output routing. This allows more flexible matching "
        "compared to simple wildcards."
    },
#endif
    {
        FLB_CONFIG_MAP_STR, "alias", NULL,
        0, FLB_FALSE, 0,
        "Sets an alias for the output instance. This is useful when using multiple instances of the same "
        "output plugin. If no alias is set, the instance will be named using the plugin name and a sequence number."
    },
    {
        FLB_CONFIG_MAP_STR, "log_level", "info",
        0, FLB_FALSE, 0,
        "Specifies the log level for this output plugin. If not set, the plugin "
        "will use the global log level defined in the 'service' section. If the global "
        "log level is also not specified, it defaults to 'info'."
    },
    {
        FLB_CONFIG_MAP_TIME, "log_suppress_interval", "0",
        0, FLB_FALSE, 0,
        "Allows suppression of repetitive log messages from the output plugin that appear similar within a specified "
        "time interval. Defaults to 0, meaning no suppression."
    },
    {
        FLB_CONFIG_MAP_STR, "retry_limit", "1",
        0, FLB_FALSE, 0,
        "Set the retry limit for the output plugin when delivery fails. "
        "Accepted values: a positive integer, 'no_limits', 'false', or 'off' to disable retry limits, "
        "or 'no_retries' to disable retries entirely."
    },
    {
        FLB_CONFIG_MAP_BOOL, "throttle", "false",
        0, FLB_FALSE, 0,
        "Enable destination-driven cooldown for this output instance."
    },
    {
        FLB_CONFIG_MAP_INT, "throttle.base", "1",
        0, FLB_FALSE, 0,
        "Minimum local throttle cooldown in seconds."
    },
    {
        FLB_CONFIG_MAP_INT, "throttle.cap", "60",
        0, FLB_FALSE, 0,
        "Maximum local exponential throttle cooldown in seconds."
    },
    {
        FLB_CONFIG_MAP_STR, "tls.windows.certstore_name", NULL,
        0, FLB_FALSE, 0,
        "Sets the certstore name on an output (Windows)"
    },
    {
        FLB_CONFIG_MAP_STR, "tls.windows.use_enterprise_store", NULL,
        0, FLB_FALSE, 0,
        "Sets whether using enterprise certstore or not on an output (Windows)"
    },
    {
        FLB_CONFIG_MAP_STR, "tls.windows.client_thumbprints", NULL,
        0, FLB_FALSE, 0,
        "Comma-separated list of certificate thumbprints (SHA1/SHA256) to trust from the Windows store (Windows)"
    },

    {0}
};

struct mk_list *flb_output_get_global_config_map(struct flb_config *config)
{
    return flb_config_map_create(config, output_global_properties);
}

void flb_output_prepare()
{
    FLB_TLS_INIT(out_flush_params);
}

/* Validate the the output address protocol */
static int check_protocol(const char *prot, const char *output)
{
    int len;
    char *p;

    p = strstr(output, "://");
    if (p && p != output) {
        len = p - output;
    }
    else {
        len = strlen(output);
    }

    /* Output plugin match */
    if (strlen(prot) == (size_t) len &&
        strncasecmp(prot, output, len) == 0) {
        return 1;
    }

    return 0;
}


/* Invoke pre-run call for the output plugin */
void flb_output_pre_run(struct flb_config *config)
{
    struct mk_list *head;
    struct flb_output_instance *ins;
    struct flb_output_plugin *p;

    mk_list_foreach(head, &config->outputs) {
        ins = mk_list_entry(head, struct flb_output_instance, _head);
        p = ins->p;
        if (p->cb_pre_run) {
            p->cb_pre_run(ins->context, config);
        }
    }
}

static void flb_output_free_properties(struct flb_output_instance *ins)
{

    flb_kv_release(&ins->properties);
    flb_kv_release(&ins->net_properties);
    flb_kv_release(&ins->http_server_properties);
    flb_kv_release(&ins->oauth2_properties);

#ifdef FLB_HAVE_TLS
    if (ins->tls_vhost) {
        flb_sds_destroy(ins->tls_vhost);
    }
    if (ins->tls_ca_path) {
        flb_sds_destroy(ins->tls_ca_path);
    }
    if (ins->tls_ca_file) {
        flb_sds_destroy(ins->tls_ca_file);
    }
    if (ins->tls_crt_file) {
        flb_sds_destroy(ins->tls_crt_file);
    }
    if (ins->tls_key_file) {
        flb_sds_destroy(ins->tls_key_file);
    }
    if (ins->tls_key_passwd) {
        flb_sds_destroy(ins->tls_key_passwd);
    }
    if (ins->tls_crl_file) {
        flb_sds_destroy(ins->tls_crl_file);
    }
    if (ins->tls_min_version) {
        flb_sds_destroy(ins->tls_min_version);
    }
    if (ins->tls_max_version) {
        flb_sds_destroy(ins->tls_max_version);
    }
    if (ins->tls_ciphers) {
        flb_sds_destroy(ins->tls_ciphers);
    }
    if (ins->tls_spiffe_fd_path) {
        flb_sds_destroy(ins->tls_spiffe_fd_path);
    }
    if (ins->tls_spiffe_allowed_ids) {
        flb_sds_destroy(ins->tls_spiffe_allowed_ids);
    }
    if (ins->tls_spiffe_allowed_id_prefixes) {
        flb_sds_destroy(ins->tls_spiffe_allowed_id_prefixes);
    }
    if (ins->tls_proxy_ca_path) {
        flb_sds_destroy(ins->tls_proxy_ca_path);
    }
    if (ins->tls_proxy_ca_file) {
        flb_sds_destroy(ins->tls_proxy_ca_file);
    }
# if defined(FLB_SYSTEM_WINDOWS)
    if (ins->tls_win_certstore_name) {
        flb_sds_destroy(ins->tls_win_certstore_name);
    }
    if (ins->tls_win_thumbprints) {
        flb_sds_destroy(ins->tls_win_thumbprints);
    }
# endif
#endif
}

void flb_output_flush_prepare_destroy(struct flb_output_flush *out_flush)
{
    struct flb_output_instance *ins = out_flush->o_ins;
    struct flb_out_thread_instance *th_ins;

    /* Move output coroutine context from active list to the destroy one */
    if (flb_output_is_threaded(ins) == FLB_TRUE) {
        th_ins = flb_output_thread_instance_get();
        pthread_mutex_lock(&th_ins->flush_mutex);
        mk_list_del(&out_flush->_head);
        mk_list_add(&out_flush->_head, &th_ins->flush_list_destroy);
        pthread_mutex_unlock(&th_ins->flush_mutex);
    }
    else {
        mk_list_del(&out_flush->_head);
        mk_list_add(&out_flush->_head, &ins->flush_list_destroy);
    }
}

int flb_output_flush_id_get(struct flb_output_instance *ins)
{
    int id;
    int max = (2 << 13) - 1; /* max for 14 bits */
    struct flb_out_thread_instance *th_ins;

    if (flb_output_is_threaded(ins) == FLB_TRUE) {
        th_ins = flb_output_thread_instance_get();
        id = th_ins->flush_id;
        th_ins->flush_id++;

        /* reset once it reach the maximum allowed */
        if (th_ins->flush_id > max) {
            th_ins->flush_id = 0;
        }
    }
    else {
        id = ins->flush_id;
        ins->flush_id++;

        /* reset once it reach the maximum allowed */
        if (ins->flush_id > max) {
            ins->flush_id = 0;
        }
    }

    return id;
}

void flb_output_coro_add(struct flb_output_instance *ins, struct flb_coro *coro)
{
    struct flb_output_flush *out_flush;

    out_flush = (struct flb_output_flush *) FLB_CORO_DATA(coro);
    mk_list_add(&out_flush->_head, &ins->flush_list);
}

/*
 * Queue a task to be flushed at a later time
 * Deletes retry context if enqueue fails
 */
static int flb_output_task_queue_enqueue(struct flb_task_queue *queue,
                                         struct flb_task_retry *retry,
                                         struct flb_task *task,
                                         struct flb_output_instance *out_ins,
                                         struct flb_config *config)
{
    struct flb_task_enqueued *queued_task;

    queued_task = flb_malloc(sizeof(struct flb_task_enqueued));
    if (!queued_task) {
        flb_errno();
        if (retry) {
            flb_task_retry_destroy(retry);
        }
        return -1;
    }
    queued_task->retry = retry;
    queued_task->out_instance = out_ins;
    queued_task->task = task;
    queued_task->config = config;

    mk_list_add(&queued_task->_head, &queue->pending);
    return 0;
}

/*
 * Pop task from pending queue and flush it
 * Will delete retry context if flush fails
 */
static int flb_output_task_queue_flush_one(struct flb_task_queue *queue)
{
    uint64_t generation;
    struct flb_task_enqueued *queued_task;
    int ret;
    int is_empty;

    is_empty = mk_list_is_empty(&queue->pending) == 0;
    if (is_empty) {
        flb_error("Attempting to flush task from an empty pending queue");
        return -1;
    }

    queued_task = mk_list_entry_first(&queue->pending, struct flb_task_enqueued, _head);

    /* Keep the singleplex owner in place while its output gate is closed. */
    if (flb_output_throttle_admit(&queued_task->out_instance->throttle,
                                  flb_output_throttle_now_ms(),
                                  &generation) == FLB_FALSE) {
        flb_output_throttle_wakeup_schedule(queued_task->out_instance);
        return 0;
    }

    mk_list_del(&queued_task->_head);
    mk_list_add(&queued_task->_head, &queue->in_progress);
    ret = flb_output_task_flush(queued_task->task,
                                queued_task->out_instance,
                                queued_task->config);

    /* Destroy retry context if needed */
    if (ret == -1) {
        if (queued_task->retry) {
            flb_task_retry_destroy(queued_task->retry);
        }
        /* Flush the next task */
        flb_output_task_singleplex_complete(queue);
        flb_output_task_singleplex_flush_next(queue);
        return -1;
    }

    /* The route now has deferred ownership; release this queue node. */
    if (ret == FLB_OUTPUT_DEFERRED) {
        flb_output_task_singleplex_complete(queue);
        flb_output_task_singleplex_flush_next(queue);
    }

    return ret;
}

/*
 * Will either run or queue running a single task
 * Deletes retry context if enqueue fails
 */
int flb_output_task_singleplex_enqueue(struct flb_task_queue *queue,
                                       struct flb_task_retry *retry,
                                       struct flb_task *task,
                                       struct flb_output_instance *out_ins,
                                       struct flb_config *config)
{
    int acquired_owner;
    int ret;
    int is_empty;
    struct flb_task_route *route;

    /*
     * Add temporary user to preserve task while in singleplex queue.
     * Temporary user will be removed when task is removed from queue.
     *
     * Note: if we fail to increment now, then the task may be prematurely
     * deleted if the task's users go to 0 while we are waiting in the
     * queue.
     */
    route = flb_task_route_get(task, out_ins);
    if (route == NULL) {
        if (retry != NULL) {
            flb_task_retry_destroy(retry);
        }
        return -1;
    }

    acquired_owner = FLB_FALSE;
    if (route->dispatch_state == FLB_TASK_ROUTE_DISPATCH_UNQUEUED) {
        ret = flb_task_route_queue(task, out_ins);
        if (ret == -1) {
            if (retry != NULL) {
                flb_task_retry_destroy(retry);
            }
            return -1;
        }
        acquired_owner = FLB_TRUE;
    }
    else if (route->dispatch_state != FLB_TASK_ROUTE_DISPATCH_QUEUED) {
        if (retry != NULL) {
            flb_task_retry_destroy(retry);
        }
        return -1;
    }

    /* Enqueue task */
    ret = flb_output_task_queue_enqueue(queue, retry, task, out_ins, config);
    if (ret == -1) {
        if (acquired_owner == FLB_TRUE) {
            flb_task_route_unqueue(task, out_ins);
            flb_task_users_dec(task, FLB_FALSE);
        }
        return -1;
    }

    /* Launch task if nothing is running */
    is_empty = mk_list_is_empty(&out_ins->singleplex_queue->in_progress) == 0;
    if (is_empty) {
        return flb_output_task_queue_flush_one(out_ins->singleplex_queue);
    }

    return 0;
}

/* Retire the current synchronous queue node without dispatching another. */
void flb_output_task_singleplex_complete(struct flb_task_queue *queue)
{
    int is_empty;
    struct flb_task_enqueued *ended_task;

    /* Remove in progress task */
    is_empty = mk_list_is_empty(&queue->in_progress) == 0;
    if (!is_empty) {
        ended_task = mk_list_entry_first(&queue->in_progress,
                                        struct flb_task_enqueued, _head);
        mk_list_del(&ended_task->_head);
        flb_free(ended_task);
    }
}

/* Flush one pending task. The dequeue path rechecks the output gate. */
int flb_output_task_singleplex_flush_next(struct flb_task_queue *queue)
{
    int ret;
    int is_empty;
    struct flb_task *task;
    struct flb_task_enqueued *queued_task;

    is_empty = mk_list_is_empty(&queue->pending) == 0;
    if (!is_empty) {
        queued_task = mk_list_entry_first(&queue->pending,
                                          struct flb_task_enqueued, _head);
        task = queued_task->task;
        ret = flb_output_task_queue_flush_one(queue);
        if (ret == -1) {
            flb_task_users_release(task);
        }
        return ret;
    }
    return 0;
}

/*
 * No flush could be started for the task on the given output instance (e.g.
 * flb_output_flush_create() failed because the chunk could not be decoded for
 * the processors pipeline). The engine is waiting for a return status for the
 * route, so report FLB_ERROR the same way a flush callback does through
 * flb_output_return(): the engine accounts the dropped chunk and releases its
 * reference to the task, otherwise the task and its chunk are retained forever.
 *
 * The caller must already hold a user reference on the task, it's released by
 * the engine once the status is processed.
 */
int flb_output_task_flush_error(struct flb_task *task,
                                struct flb_output_instance *out_ins)
{
    int n;
    uint32_t set;
    uint64_t val;

    flb_error("[output] chunk '%s' could not be prepared for flushing, "
              "dropping it: task_id=%i, input=%s > output=%s (out_id=%i)",
              flb_input_chunk_get_name(task->ic), task->id,
              flb_input_name(task->i_ins),
              flb_output_name(out_ins), out_ins->id);

    flb_task_acquire_lock(task);
    flb_task_set_route_data(task, out_ins,
                            task->event_chunk->total_events,
                            task->event_chunk->size);
    flb_task_deactivate_route(task, out_ins);
    flb_task_release_lock(task);

    set = FLB_TASK_SET(FLB_ERROR, task->id, out_ins->id);
    val = FLB_BITS_U64_SET(FLB_ENGINE_TASK, set);

    /*
     * Notify the parent event loop about the return status. No coroutine was
     * created, so there is nothing for a worker thread event loop to clean up
     * and the status can go straight to the engine channel.
     */
    n = flb_pipe_w(out_ins->ch_events[1], (void *) &val, sizeof(val));
    if (n == -1) {
        flb_pipe_error();
        return -1;
    }

    return 0;
}

/*
 * Flush a task through the output plugin, either using a worker thread + coroutine
 * or a simple co-routine in the current thread.
 */
int flb_output_task_flush(struct flb_task *task,
                          struct flb_output_instance *out_ins,
                          struct flb_config *config)
{
    int ret;
    uint64_t generation;
    struct flb_task_route *route;
    struct flb_output_dispatch *dispatch;

    route = flb_task_route_get(task, out_ins);
    if (route == NULL) {
        return -1;
    }

    /* Advisory check. The receiver repeats this check authoritatively. */
    if (flb_output_throttle_admit(&out_ins->throttle,
                                  flb_output_throttle_now_ms(),
                                  &generation) == FLB_FALSE) {
        ret = flb_task_route_defer(task, out_ins,
                                   route->dispatch_state ==
                                   FLB_TASK_ROUTE_DISPATCH_QUEUED);
        if (ret == -1) {
            return -1;
        }
        flb_output_throttle_wakeup_schedule(out_ins);
        return FLB_OUTPUT_DEFERRED;
    }

    if (route->dispatch_state == FLB_TASK_ROUTE_DISPATCH_UNQUEUED) {
        ret = flb_task_route_queue(task, out_ins);
        if (ret == -1) {
            return -1;
        }
    }
    else if (route->dispatch_state != FLB_TASK_ROUTE_DISPATCH_QUEUED) {
        return -1;
    }

    dispatch = flb_output_dispatch_create(task, out_ins, config);
    if (dispatch == NULL) {
        flb_task_route_unqueue(task, out_ins);
        flb_task_users_dec(task, FLB_FALSE);
        return -1;
    }

    if (flb_output_is_threaded(out_ins) == FLB_TRUE) {
        /* Dispatch the task to the thread pool */
        ret = flb_output_thread_pool_flush(dispatch);
        if (ret == -1) {
            flb_output_dispatch_destroy(dispatch);
            flb_task_route_unqueue(task, out_ins);
            flb_task_users_dec(task, FLB_FALSE);
            return -1;
        }
        else {
            /* released when the engine processes the return status */
            config->flush_in_flight++;
        }
    }
    else {
        ret = flb_pipe_write_all(config->ch_self_events[1], &dispatch,
                                 sizeof(struct flb_output_dispatch *));
        if (ret != sizeof(struct flb_output_dispatch *)) {
            flb_pipe_error();
            flb_output_dispatch_destroy(dispatch);
            flb_task_route_unqueue(task, out_ins);
            flb_task_users_dec(task, FLB_FALSE);

            return -1;
        }

        /* released when the engine processes the return status */
        config->flush_in_flight++;
    }

    return 0;
}

struct flb_output_dispatch *flb_output_dispatch_create(
                                struct flb_task *task,
                                struct flb_output_instance *out,
                                struct flb_config *config)
{
    struct flb_output_dispatch *dispatch;

    dispatch = flb_malloc(sizeof(struct flb_output_dispatch));
    if (dispatch == NULL) {
        flb_errno();
        return NULL;
    }

    dispatch->magic = FLB_OUTPUT_DISPATCH_MAGIC;
    dispatch->type = FLB_OUTPUT_DISPATCH_TASK;
    dispatch->result = 0;
    dispatch->task = task;
    dispatch->out = out;
    dispatch->config = config;
    mk_list_init(&dispatch->_head);
    return dispatch;
}

void flb_output_dispatch_destroy(struct flb_output_dispatch *dispatch)
{
    dispatch->magic = 0;
    flb_free(dispatch);
}

int flb_output_dispatch_post_result(struct flb_output_dispatch *dispatch,
                                    int result, flb_pipefd_t pipe_fd)
{
    ssize_t written;
    uint32_t set;
    uint64_t value;

    set = FLB_TASK_SET(result, dispatch->task->id, dispatch->out->id);
    value = FLB_BITS_U64_SET(FLB_ENGINE_TASK, set);
    written = flb_pipe_write_all(pipe_fd, &value, sizeof(value));
    if (written != sizeof(value)) {
        flb_pipe_error();
        return -1;
    }

    return 0;
}

int flb_output_instance_destroy(struct flb_output_instance *ins)
{
    struct mk_list *head;
    struct mk_list *tmp;
    struct flb_output_flush *out_flush;

    /* Unlink queued completion events before freeing their owning instance. */
    if (ins->event.status & MK_EVENT_REGISTERED) {
        mk_event_del(ins->config->evl, &ins->event);
    }

    /* The shutdown deadline may leave unstarted or completed flushes queued. */
    mk_list_foreach_safe(head, tmp, &ins->flush_list) {
        out_flush = mk_list_entry(head, struct flb_output_flush, _head);
        flb_output_flush_destroy(out_flush);
    }
    mk_list_foreach_safe(head, tmp, &ins->flush_list_destroy) {
        out_flush = mk_list_entry(head, struct flb_output_flush, _head);
        flb_output_flush_destroy(out_flush);
    }

    flb_output_throttle_metrics_update(ins, flb_output_throttle_now_ms());
    flb_output_throttle_stop(&ins->throttle);
    flb_output_throttle_wakeup_cancel(ins);
    flb_output_deferred_cancel_all(ins);
    if (ins->alias) {
        flb_sds_destroy(ins->alias);
    }

    /* Remove URI context */
    if (ins->host.uri) {
        flb_uri_destroy(ins->host.uri);
    }

    flb_sds_destroy(ins->host.name);
    flb_sds_destroy(ins->host.address);
    flb_sds_destroy(ins->host.listen);
    flb_sds_destroy(ins->match);
#ifdef __EMSCRIPTEN__
    flb_sds_destroy(ins->browser_url);
#endif

#ifdef FLB_HAVE_REGEX
        if (ins->match_regex) {
            flb_regex_destroy(ins->match_regex);
        }
#endif

#ifdef FLB_HAVE_TLS
    if (ins->use_tls == FLB_TRUE) {
        if (ins->tls) {
            flb_tls_destroy(ins->tls);
        }
    }

    if (ins->tls_config_map) {
        flb_config_map_destroy(ins->tls_config_map);
    }
#endif

    /* Remove metrics */
#ifdef FLB_HAVE_METRICS
    if (ins->cmt) {
        cmt_destroy(ins->cmt);
    }

    if (ins->metrics) {
        flb_metrics_destroy(ins->metrics);
    }
#endif

    /* destroy callback context */
    if (ins->callback) {
        flb_callback_destroy(ins->callback);
    }

    /* destroy config map */
    if (ins->config_map) {
        flb_config_map_destroy(ins->config_map);
    }

    if (ins->net_config_map) {
        flb_config_map_destroy(ins->net_config_map);
    }

    if (ins->http_server_config_map) {
        flb_config_map_destroy(ins->http_server_config_map);
    }

    if (ins->http_server_config) {
        flb_free(ins->http_server_config);
    }

    if (ins->oauth2_config_map) {
        flb_config_map_destroy(ins->oauth2_config_map);
    }

    if (ins->event.status & MK_EVENT_REGISTERED) {
        mk_event_del(ins->config->evl, &ins->event);
    }

    if (ins->ch_events[0] > 0) {
        mk_event_closesocket(ins->ch_events[0]);
        ins->ch_events[0] = FLB_UNINITIALIZED_SOCKET;
    }

    if (ins->ch_events[1] > 0) {
        mk_event_closesocket(ins->ch_events[1]);
        ins->ch_events[1] = FLB_UNINITIALIZED_SOCKET;
    }

    /* release properties */
    flb_output_free_properties(ins);

    /* free singleplex queue */
    if (ins->flags & FLB_OUTPUT_SYNCHRONOUS) {
        flb_task_queue_destroy(ins->singleplex_queue);
    }

    mk_list_del(&ins->_head);

    /* processor */
    if (ins->processor) {
        flb_processor_destroy(ins->processor);
    }

    flb_output_throttle_destroy(&ins->throttle);
    flb_free(ins);

    return 0;
}

/* Invoke exit call for the output plugin */
void flb_output_exit(struct flb_config *config)
{
    struct mk_list *tmp;
    struct mk_list *head;
    struct mk_list *flush_tmp;
    struct mk_list *flush_head;
    struct flb_output_instance *ins;
    struct flb_output_plugin *p;
    struct flb_output_flush *out_flush;
    void *params;

    mk_list_foreach_safe(head, tmp, &config->outputs) {
        ins = mk_list_entry(head, struct flb_output_instance, _head);
        p = ins->p;

        if (ins->is_threaded == FLB_FALSE) {
            if (ins->p->cb_worker_exit) {
                ins->p->cb_worker_exit(ins->context, ins->config);
            }
        }

        /* Stop any worker thread */
        if (flb_output_is_threaded(ins) == FLB_TRUE) {
            flb_output_thread_pool_destroy(ins);
        }

        /* Release queued flushes whose output callback has not started. */
        mk_list_foreach_safe(flush_head, flush_tmp, &ins->flush_list) {
            out_flush = mk_list_entry(flush_head, struct flb_output_flush, _head);
            if (flb_task_get_route_status(out_flush->task, ins) == FLB_TASK_ROUTE_ACTIVE) {
                continue;
            }
            if (out_flush->processed_event_chunk) {
                if (out_flush->processed_event_chunk->data != out_flush->task->event_chunk->data) {
                    flb_free(out_flush->processed_event_chunk->data);
                }
                flb_event_chunk_destroy(out_flush->processed_event_chunk);
                /* The flush destructor must not release this chunk again. */
                out_flush->processed_event_chunk = NULL;
            }
            flb_output_flush_destroy(out_flush);
        }

        /* Check a exit callback */
        if (p->cb_exit) {
            p->cb_exit(ins->context, config);
        }

        mk_list_foreach_safe(flush_head, flush_tmp, &ins->flush_list_destroy) {
            out_flush = mk_list_entry(flush_head, struct flb_output_flush, _head);
            flb_output_flush_destroy(out_flush);
        }

        flb_output_instance_destroy(ins);
    }

    params = FLB_TLS_GET(out_flush_params);
    if (params) {
        flb_free(params);
        FLB_TLS_SET(out_flush_params, NULL);
    }
}

static inline int instance_id(struct flb_config *config)
{
    struct flb_output_instance *ins;

    if (mk_list_is_empty(&config->outputs) == 0) {
        return 0;
    }

    ins = mk_list_entry_last(&config->outputs, struct flb_output_instance,
                             _head);
    return (ins->id + 1);
}

struct flb_output_instance *flb_output_get_instance(struct flb_config *config,
                                                    int out_id)
{
    struct mk_list *head;
    struct flb_output_instance *ins;

    mk_list_foreach(head, &config->outputs) {
        ins = mk_list_entry(head, struct flb_output_instance, _head);
        if (ins->id == out_id) {
            break;
        }
        ins = NULL;
    }

    if (!ins) {
        return NULL;
    }

    return ins;
}

/*
 * Invoked everytime a flush callback has finished (returned). This function
 * is called from the event loop.
 */
int flb_output_flush_finished(struct flb_config *config, int out_id)
{
    struct mk_list *tmp;
    struct mk_list *head;
    struct mk_list *list;
    struct flb_output_instance *ins;
    struct flb_output_flush *out_flush;
    struct flb_out_thread_instance *th_ins;

    ins = flb_output_get_instance(config, out_id);
    if (!ins) {
        return -1;
    }

    if (flb_output_is_threaded(ins) == FLB_TRUE) {
        th_ins = flb_output_thread_instance_get();
        list = &th_ins->flush_list_destroy;
    }
    else {
        list = &ins->flush_list_destroy;
    }

    /* Look for output coroutines that needs to be destroyed */
    mk_list_foreach_safe(head, tmp, list) {
        out_flush = mk_list_entry(head, struct flb_output_flush, _head);
        flb_output_flush_destroy(out_flush);
    }

    return 0;
}


/*
 * It validate an output type given the string, it return the
 * proper type and if valid, populate the global config.
 */
struct flb_output_instance *flb_output_new(struct flb_config *config,
                                           const char *output, void *data,
                                           int public_only)
{
    int ret = -1;
    int flags = 0;
    size_t output_name_length;
    const char *alias_target;
    const char *output_name;
    const char *separator;
    struct mk_list *head;
    struct flb_output_plugin *plugin = NULL;
    struct flb_output_instance *instance = NULL;

    if (!output) {
        return NULL;
    }

    output_name = output;

    /* Prefer an exact registered plugin name over an alias with the same name. */
    mk_list_foreach(head, &config->out_plugins) {
        plugin = mk_list_entry(head, struct flb_output_plugin, _head);
        if (!check_protocol(plugin->name, output_name)) {
            plugin = NULL;
            continue;
        }

        if (public_only && plugin->flags & FLB_OUTPUT_PRIVATE) {
            return NULL;
        }
        break;
    }

    if (plugin == NULL) {
        separator = strstr(output, "://");
        if (separator != NULL && separator != output) {
            output_name_length = separator - output;
        }
        else {
            output_name_length = strlen(output);
        }
        alias_target = flb_plugin_alias_get(FLB_PLUGIN_OUTPUT, output,
                                            output_name_length);
        if (alias_target != NULL) {
            output_name = alias_target;

            mk_list_foreach(head, &config->out_plugins) {
                plugin = mk_list_entry(head, struct flb_output_plugin, _head);
                if (!check_protocol(plugin->name, output_name)) {
                    plugin = NULL;
                    continue;
                }

                if (public_only && plugin->flags & FLB_OUTPUT_PRIVATE) {
                    return NULL;
                }
                break;
            }
        }
    }

    if (!plugin) {
        return NULL;
    }

    /* Create and load instance */
    instance = flb_calloc(1, sizeof(struct flb_output_instance));
    if (!instance) {
        flb_errno();
        return NULL;
    }

    instance->ch_events[0] = FLB_UNINITIALIZED_SOCKET;
    instance->ch_events[1] = FLB_UNINITIALIZED_SOCKET;

    instance->http_server_config = flb_calloc(1, sizeof(struct flb_http_server_config));
    if (!instance->http_server_config) {
        flb_errno();
        flb_free(instance);
        return NULL;
    }

    flb_http_server_config_init(instance->http_server_config);

    /* Initialize event type, if not set, default to FLB_OUTPUT_LOGS */
    if (plugin->event_type == 0) {
        instance->event_type = FLB_OUTPUT_LOGS;
    }
    else {
        instance->event_type = plugin->event_type;
    }
    instance->config = config;
    instance->log_level = -1;
    instance->log_suppress_interval = -1;
    instance->test_mode = FLB_FALSE;
    instance->is_threaded = FLB_FALSE;
    instance->tp_workers = plugin->workers;
#ifdef __EMSCRIPTEN__
    /* The browser engine worker executes output coroutines cooperatively. */
    instance->tp_workers = 0;
#endif

    /* Retrieve an instance id for the output instance */
    instance->id = instance_id(config);

    /* format name (with instance id) */
    snprintf(instance->name, sizeof(instance->name) - 1,
             "%s.%i", plugin->name, instance->id);
    instance->p = plugin;
    instance->callback = flb_callback_create(instance->name);
    if (!instance->callback) {
        if (instance->flags & FLB_OUTPUT_SYNCHRONOUS) {
            flb_task_queue_destroy(instance->singleplex_queue);
        }
        flb_free(instance->http_server_config);
        flb_free(instance);
        return NULL;
    }

    if (plugin->type == FLB_OUTPUT_PLUGIN_CORE) {
        instance->context = NULL;
    }
    else {
        struct flb_plugin_proxy_context *ctx;

        ctx = flb_calloc(1, sizeof(struct flb_plugin_proxy_context));
        if (!ctx) {
            flb_errno();
            if (instance->flags & FLB_OUTPUT_SYNCHRONOUS) {
                flb_task_queue_destroy(instance->singleplex_queue);
            }
            flb_free(instance->http_server_config);
            flb_free(instance);
            return NULL;
        }

        ctx->proxy = plugin->proxy;

        instance->context = ctx;
    }

    instance->alias       = NULL;
    instance->flags       = instance->p->flags;
    instance->data        = data;
    instance->match       = NULL;
#ifdef FLB_HAVE_REGEX
    instance->match_regex = NULL;
#endif
    instance->retry_limit = 1;
    instance->retry_limit_is_set = FLB_FALSE;
    instance->host.name   = NULL;
    instance->host.address = NULL;
    instance->net_config_map = NULL;

    /* Storage */
    instance->total_limit_size = -1;

    /* Parent plugin flags */
    flags = instance->flags;
    if (flags & FLB_IO_TCP) {
        instance->use_tls = FLB_FALSE;
    }
    else if (flags & FLB_IO_TLS) {
        instance->use_tls = FLB_TRUE;
    }
    else if (flags & FLB_IO_OPT_TLS) {
        /* TLS must be enabled manually in the config */
        instance->use_tls = FLB_FALSE;
        instance->flags |= FLB_IO_TLS;
    }

#ifdef __EMSCRIPTEN__
    if (instance->flags & FLB_OUTPUT_NET) {
        instance->use_tls = FLB_TRUE;
    }
#endif
#ifdef FLB_HAVE_TLS
    instance->tls                   = NULL;
    instance->tls_debug             = -1;
    instance->tls_verify            = FLB_TRUE;
    instance->tls_verify_hostname   = FLB_FALSE;
    instance->tls_vhost             = NULL;
    instance->tls_ca_path           = NULL;
    instance->tls_ca_file           = NULL;
    instance->tls_crt_file          = NULL;
    instance->tls_key_file          = NULL;
    instance->tls_key_passwd        = NULL;
    instance->tls_crl_file          = NULL;
# if defined(FLB_SYSTEM_WINDOWS)
    instance->tls_win_certstore_name = NULL;
    instance->tls_win_use_enterprise_certstore = FLB_FALSE;
    instance->tls_win_thumbprints = NULL;
# endif
    instance->tls_proxy_verify          = FLB_TRUE;
    instance->tls_proxy_verify_hostname = FLB_TRUE;
    instance->tls_proxy_ca_path         = NULL;
    instance->tls_proxy_ca_file         = NULL;
#endif

    if (plugin->flags & FLB_OUTPUT_NET) {
        if (strstr(output, "://") != NULL) {
            ret = flb_net_host_set(plugin->name, &instance->host, output);
        }
        else {
            ret = flb_net_host_set(plugin->name, &instance->host, output_name);
        }

        if (ret != 0) {
            if ((instance->flags & FLB_OUTPUT_SYNCHRONOUS) &&
                 instance->singleplex_queue != NULL) {
                flb_task_queue_destroy(instance->singleplex_queue);
            }
            if (instance->callback != NULL) {
                flb_callback_destroy(instance->callback);
            }
            if (plugin->type != FLB_OUTPUT_PLUGIN_CORE &&
                instance->context != NULL) {
                flb_free(instance->context);
            }
            flb_free(instance->http_server_config);
            flb_free(instance);
            return NULL;
        }
    }

    /* Create singleplex queue if SYNCHRONOUS mode is used */
    instance->singleplex_queue = NULL;
    if (instance->flags & FLB_OUTPUT_SYNCHRONOUS) {
        instance->singleplex_queue = flb_task_queue_create();
        if (!instance->singleplex_queue) {
            flb_free(instance->http_server_config);
            flb_free(instance);
            flb_errno();
            return NULL;
        }
    }

    flb_kv_init(&instance->properties);
    flb_kv_init(&instance->net_properties);
    flb_kv_init(&instance->http_server_properties);
    flb_kv_init(&instance->oauth2_properties);
    mk_list_init(&instance->upstreams);
    mk_list_init(&instance->flush_list);
    mk_list_init(&instance->flush_list_destroy);

    mk_list_init(&instance->throttle_deferred_routes);
    instance->throttle_deferred_count = 0;
    instance->dispatches_inflight = 0;
    instance->throttle_wakeup = NULL;
    instance->throttle_wakeup_pending = FLB_FALSE;
    instance->throttle_duration_accounted_ms = 0;

    ret = flb_output_throttle_init(&instance->throttle, FLB_FALSE, 1000, 60000);
    if (ret != 0) {
        if (instance->singleplex_queue != NULL) {
            flb_task_queue_destroy(instance->singleplex_queue);
        }
        flb_callback_destroy(instance->callback);
        flb_free(instance->http_server_config);
        flb_free(instance);
        return NULL;
    }

    mk_list_add(&instance->_head, &config->outputs);

    /* processor instance */
    instance->processor = flb_processor_create(config, instance->name, instance, FLB_PLUGIN_OUTPUT);

    /* Tests */
    instance->test_formatter.callback = plugin->test_formatter.callback;
    instance->test_response.callback = plugin->test_response.callback;


    return instance;
}

static inline int prop_key_check(const char *key, const char *kv, int k_len)
{
    int len;

    len = strlen(key);
    if (strncasecmp(key, kv, k_len) == 0 && len == k_len) {
        return 0;
    }

    return -1;
}

/*
 * A property with an empty value is only stored when it belongs to the plugin:
 * the plugin decides what an unset value means. Core properties and the ones
 * owned by shared components (net, oauth2, HTTP server, etc) need a value.
 */
static int property_allows_empty_value(struct flb_output_instance *ins,
                                       const char *k)
{
    if ((ins->p->flags & FLB_OUTPUT_HTTP_SERVER) != 0 &&
        flb_http_server_property_is_allowed(k) == FLB_TRUE) {
        return FLB_FALSE;
    }

    /* plugins without a config map validate their own properties */
    if (ins->p->config_map == NULL) {
        return FLB_TRUE;
    }

    return flb_config_map_property_exists(ins->p->config_map, k);
}

/* Override a configuration property for the given input_instance plugin */
int flb_output_set_property(struct flb_output_instance *ins,
                            const char *k, const char *v)
{
    int len;
    int ret;
    int seconds;
    ssize_t limit;
    flb_sds_t tmp;
    struct flb_kv *kv;
    struct flb_config *config = ins->config;

    len = strlen(k);
    tmp = flb_env_var_translate(config->env, v);
    if (tmp) {
        if (strlen(tmp) == 0) {
            flb_sds_destroy(tmp);
            tmp = NULL;
        }
    }

    /* Check if the key is a known/shared property */
    if (prop_key_check("match", k, len) == 0) {
        flb_utils_set_plugin_string_property("match", &ins->match, tmp);
    }
#ifdef FLB_HAVE_REGEX
    else if (prop_key_check("match_regex", k, len) == 0 && tmp) {
        ins->match_regex = flb_regex_create(tmp);
        flb_sds_destroy(tmp);
    }
#endif
    else if (prop_key_check("alias", k, len) == 0 && tmp) {
        flb_utils_set_plugin_string_property("alias", &ins->alias, tmp);
    }
    else if (prop_key_check("log_level", k, len) == 0 && tmp) {
        ret = flb_log_get_level_str(tmp);
        flb_sds_destroy(tmp);
        if (ret == -1) {
            return -1;
        }
        ins->log_level = ret;
    }
    else if (prop_key_check("log_suppress_interval", k, len) == 0 && tmp) {
        ret = flb_utils_time_to_seconds(tmp);
        flb_sds_destroy(tmp);
        if (ret == -1) {
            return -1;
        }
        ins->log_suppress_interval = ret;
    }
    else if (prop_key_check("host", k, len) == 0) {
        flb_utils_set_plugin_string_property("host", &ins->host.name, tmp);
    }
    else if (prop_key_check("port", k, len) == 0) {
        if (tmp) {
            ins->host.port = atoi(tmp);
            flb_sds_destroy(tmp);
        }
        else {
            ins->host.port = 0;
        }
    }
    else if (prop_key_check("ipv6", k, len) == 0 && tmp) {
        ins->host.ipv6 = flb_utils_bool(tmp);
        flb_sds_destroy(tmp);
    }
    else if (prop_key_check("retry_limit", k, len) == 0) {
        ins->retry_limit_is_set = FLB_TRUE;
        if (tmp) {
            if (strcasecmp(tmp, "no_limits") == 0 ||
                strcasecmp(tmp, "false") == 0 ||
                strcasecmp(tmp, "off") == 0) {
                /* No limits for retries */
                ins->retry_limit = FLB_OUT_RETRY_UNLIMITED;
            }
            else if (strcasecmp(tmp, "no_retries") == 0) {
                ins->retry_limit = FLB_OUT_RETRY_NONE;
            }
            else {
                ins->retry_limit = atoi(tmp);
                if (ins->retry_limit <= 0) {
                    flb_warn("[config] invalid retry_limit. set default.");
                    /* set default when input is invalid number */
                    ins->retry_limit = 1;
                }
            }
            flb_sds_destroy(tmp);
        }
        else {
            ins->retry_limit = 1;
        }
    }
    else if (prop_key_check("throttle", k, len) == 0 && tmp) {
        ret = flb_utils_bool(tmp);
        flb_sds_destroy(tmp);
        if (ret == -1) {
            return -1;
        }
        ins->throttle.enabled = ret;
    }
    else if (prop_key_check("throttle.base", k, len) == 0 && tmp) {
        ret = flb_utils_time_to_seconds_strict(tmp, &seconds);
        flb_sds_destroy(tmp);
        if (ret != 0) {
            return -1;
        }
        ins->throttle.base_ms = (uint64_t) seconds * 1000;
    }
    else if (prop_key_check("throttle.cap", k, len) == 0 && tmp) {
        ret = flb_utils_time_to_seconds_strict(tmp, &seconds);
        flb_sds_destroy(tmp);
        if (ret != 0) {
            return -1;
        }
        ins->throttle.cap_ms = (uint64_t) seconds * 1000;
    }
    else if (strncasecmp("net.", k, 4) == 0 && tmp) {
        kv = flb_kv_item_create(&ins->net_properties, (char *) k, NULL);
        if (!kv) {
            if (tmp) {
                flb_sds_destroy(tmp);
            }
            return -1;
        }
        kv->val = tmp;
    }
    else if (strncasecmp("oauth2", k, 6) == 0 && tmp) {
        kv = flb_kv_item_create(&ins->oauth2_properties, (char *) k, NULL);
        if (!kv) {
            if (tmp) {
                flb_sds_destroy(tmp);
            }
            return -1;
        }
        kv->val = tmp;
    }
    else if ((ins->p->flags & FLB_OUTPUT_HTTP_SERVER) != 0 &&
             flb_http_server_property_is_allowed(k) == FLB_TRUE &&
             tmp != NULL) {
        kv = flb_kv_item_create(&ins->http_server_properties, (char *) k, NULL);
        if (!kv) {
            if (tmp) {
                flb_sds_destroy(tmp);
            }
            return -1;
        }
        kv->val = tmp;
    }
#ifdef FLB_HAVE_HTTP_CLIENT_DEBUG
    else if (strncasecmp("_debug.http.", k, 12) == 0 && tmp) {
        ret = flb_http_client_debug_property_is_valid((char *) k, tmp);
        if (ret == FLB_TRUE) {
            kv = flb_kv_item_create(&ins->properties, (char *) k, NULL);
            if (!kv) {
                if (tmp) {
                    flb_sds_destroy(tmp);
                }
                return -1;
            }
            kv->val = tmp;
        }
        else {
            flb_error("[config] invalid property '%s' on instance '%s'",
                      k, flb_output_name(ins));
            flb_sds_destroy(tmp);
        }
    }
#endif
#ifdef __EMSCRIPTEN__
    else if (prop_key_check("browser.url", k, len) == 0) {
        flb_utils_set_plugin_string_property("browser.url", &ins->browser_url, tmp);
    }
    else if (prop_key_check("tls", k, len) == 0 && tmp) {
        ret = flb_utils_bool(tmp);
        flb_sds_destroy(tmp);
        if (ret != FLB_TRUE || !(ins->flags & FLB_OUTPUT_NET)) {
            flb_error("[output] browser HTTP requires TLS");
            return -1;
        }
        ins->use_tls = FLB_TRUE;
    }
#endif
#ifdef FLB_HAVE_TLS
    else if (prop_key_check("tls", k, len) == 0 && tmp) {
        ins->use_tls = flb_utils_bool(tmp);
        if (ins->use_tls == FLB_TRUE && ((ins->flags & FLB_IO_TLS) == 0)) {
            flb_error("[config] %s does not support TLS", ins->name);
            flb_sds_destroy(tmp);
            return -1;
        }
        flb_sds_destroy(tmp);
    }
    else if (prop_key_check("tls.verify", k, len) == 0 && tmp) {
        ins->tls_verify = flb_utils_bool(tmp);
        flb_sds_destroy(tmp);
    }
    else if (prop_key_check("tls.verify_hostname", k, len) == 0 && tmp) {
        ins->tls_verify_hostname = flb_utils_bool(tmp);
        flb_sds_destroy(tmp);
    }
    else if (prop_key_check("tls.debug", k, len) == 0 && tmp) {
        ins->tls_debug = atoi(tmp);
        flb_sds_destroy(tmp);
    }
    else if (prop_key_check("tls.vhost", k, len) == 0) {
        flb_utils_set_plugin_string_property("tls.vhost", &ins->tls_vhost, tmp);
    }
    else if (prop_key_check("tls.ca_path", k, len) == 0) {
        flb_utils_set_plugin_string_property("tls.ca_path", &ins->tls_ca_path, tmp);
    }
    else if (prop_key_check("tls.ca_file", k, len) == 0) {
        flb_utils_set_plugin_string_property("tls.ca_file", &ins->tls_ca_file, tmp);
    }
    else if (prop_key_check("tls.crt_file", k, len) == 0) {
        flb_utils_set_plugin_string_property("tls.crt_file", &ins->tls_crt_file, tmp);
    }
    else if (prop_key_check("tls.key_file", k, len) == 0) {
        flb_utils_set_plugin_string_property("tls.key_file", &ins->tls_key_file, tmp);
    }
    else if (prop_key_check("tls.key_passwd", k, len) == 0) {
        flb_utils_set_plugin_string_property("tls.key_passwd", &ins->tls_key_passwd, tmp);
    }
    else if (prop_key_check("tls.crl_file", k, len) == 0) {
        flb_utils_set_plugin_string_property("tls.crl_file", &ins->tls_crl_file, tmp);
    }
    else if (prop_key_check("tls.min_version", k, len) == 0) {
        flb_utils_set_plugin_string_property("tls.min_version", &ins->tls_min_version, tmp);
    }
    else if (prop_key_check("tls.max_version", k, len) == 0) {
        flb_utils_set_plugin_string_property("tls.max_version", &ins->tls_max_version, tmp);
    }
    else if (prop_key_check("tls.ciphers", k, len) == 0) {
        flb_utils_set_plugin_string_property("tls.ciphers", &ins->tls_ciphers, tmp);
    }
    else if (strncasecmp("tls.spiffe.", k, 11) == 0 && tmp == NULL) {
        /*
         * No value, e.g. a variable which is not set. To take it as "not
         * configured" would silently drop the restriction it is there for.
         */
        flb_error("[config] %s: configuration property '%s' has an empty value",
                  ins->p->name, k);
        return -1;
    }
    else if (prop_key_check("tls.spiffe.fd_path", k, len) == 0) {
        flb_utils_set_plugin_string_property("tls.spiffe.fd_path", &ins->tls_spiffe_fd_path, tmp);
    }
    else if (prop_key_check("tls.spiffe.allowed_ids", k, len) == 0) {
        /*
         * A second value would replace the first one, which is what a YAML
         * sequence turns into: the list would silently lose entries.
         */
        if (ins->tls_spiffe_allowed_ids != NULL) {
            flb_error("[config] %s: 'tls.spiffe.allowed_ids' is set more than "
                      "once, write the SPIFFE IDs as one comma separated list",
                      ins->p->name);
            flb_sds_destroy(tmp);
            return -1;
        }
        flb_utils_set_plugin_string_property("tls.spiffe.allowed_ids",
                                             &ins->tls_spiffe_allowed_ids, tmp);
    }
    else if (prop_key_check("tls.spiffe.allowed_id_prefixes", k, len) == 0) {
        if (ins->tls_spiffe_allowed_id_prefixes != NULL) {
            flb_error("[config] %s: 'tls.spiffe.allowed_id_prefixes' is set "
                      "more than once, write the prefixes as one comma "
                      "separated list", ins->p->name);
            flb_sds_destroy(tmp);
            return -1;
        }
        flb_utils_set_plugin_string_property("tls.spiffe.allowed_id_prefixes",
                                             &ins->tls_spiffe_allowed_id_prefixes,
                                             tmp);
    }
    else if (prop_key_check("tls.proxy.verify", k, len) == 0 && tmp) {
        ins->tls_proxy_verify = flb_utils_bool(tmp);
        flb_sds_destroy(tmp);
    }
    else if (prop_key_check("tls.proxy.verify_hostname", k, len) == 0 && tmp) {
        ins->tls_proxy_verify_hostname = flb_utils_bool(tmp);
        flb_sds_destroy(tmp);
    }
    else if (prop_key_check("tls.proxy.ca_path", k, len) == 0) {
        flb_utils_set_plugin_string_property("tls.proxy.ca_path", &ins->tls_proxy_ca_path, tmp);
    }
    else if (prop_key_check("tls.proxy.ca_file", k, len) == 0) {
        flb_utils_set_plugin_string_property("tls.proxy.ca_file", &ins->tls_proxy_ca_file, tmp);
    }
#  if defined(FLB_SYSTEM_WINDOWS)
    else if (prop_key_check("tls.windows.certstore_name", k, len) == 0 && tmp) {
        flb_utils_set_plugin_string_property("tls.windows.certstore_name", &ins->tls_win_certstore_name, tmp);
    }
    else if (prop_key_check("tls.windows.use_enterprise_store", k, len) == 0 && tmp) {
        ins->tls_win_use_enterprise_certstore = flb_utils_bool(tmp);
        flb_sds_destroy(tmp);
    }
    else if (prop_key_check("tls.windows.client_thumbprints", k, len) == 0 && tmp) {
        flb_utils_set_plugin_string_property("tls.windows.client_thumbprints", &ins->tls_win_thumbprints, tmp);
    }
#  endif
#endif
    else if (prop_key_check("storage.total_limit_size", k, len) == 0 && tmp) {
        if (strcasecmp(tmp, "off") == 0 ||
            flb_utils_bool(tmp) == FLB_FALSE) {
            /* no limit for filesystem storage */
            limit = -1;
            flb_info("[config] unlimited filesystem buffer for %s plugin",
                     ins->name);
        }
        else {
            limit = flb_utils_size_to_bytes(tmp);
            if (limit == -1) {
                flb_sds_destroy(tmp);
                return -1;
            }

            if (limit == 0) {
                limit = -1;
            }
        }

        flb_sds_destroy(tmp);
        ins->total_limit_size = (size_t) limit;
    }
    else if (prop_key_check("workers", k, len) == 0 && tmp) {
        /* Set the number of workers */
        ins->tp_workers = atoi(tmp);
        flb_sds_destroy(tmp);
    }
    else {
        if (tmp == NULL && property_allows_empty_value(ins, k) == FLB_FALSE) {
            flb_error("[config] %s: configuration property '%s' has an empty value",
                      ins->p->name, k);
            return -1;
        }

        /*
         * Create the property, we don't pass the value since we will
         * map it directly to avoid an extra memory allocation.
         */
        if (flb_config_map_property_has_dynamic_env(ins->p->config_map, k) == FLB_TRUE) {
            if (tmp) {
                flb_sds_destroy(tmp);
            }
            tmp = flb_sds_create(v);
            if (!tmp) {
                return -1;
            }
        }

        kv = flb_kv_item_create(&ins->properties, (char *) k, NULL);
        if (!kv) {
            if (tmp) {
                flb_sds_destroy(tmp);
            }
            return -1;
        }
        kv->val = tmp;
    }

    return 0;
}

/* Configure a default hostname and TCP port if they are not set */
void flb_output_net_default(const char *host, const int port,
                            struct flb_output_instance *ins)
{
    /* Set default network configuration */
    if (!ins->host.name) {
        ins->host.name = flb_sds_create(host);
    }
    if (ins->host.port == 0) {
        ins->host.port = port;
    }
}

/* Add thread pool for output plugin if configured with workers */
int flb_output_enable_multi_threading(struct flb_output_instance *ins, struct flb_config *config)
{
    /* Multi-threading enabled ? (through 'workers' property) */
    if (ins->tp_workers > 0) {
        /*
         * Proxy (Go) outputs reach this function twice: from the proxy
         * cb_init and from flb_output_init_all(). The pool is created once
         * per instance, so flb_output_thread_pool_destroy() stops and joins
         * every worker thread.
         */
        if (ins->tp) {
            return 0;
        }

        if(flb_output_thread_pool_create(config, ins) != 0) {
            flb_output_instance_destroy(ins);
            return -1;
        }
        flb_output_thread_pool_start(ins);
    }

    return 0;
}

/* Return an instance name or alias */
const char *flb_output_name(struct flb_output_instance *ins)
{
    if (ins->alias) {
        return ins->alias;
    }

    return ins->name;
}

const char *flb_output_get_property(const char *key, struct flb_output_instance *ins)
{
    return flb_config_prop_get(key, &ins->properties);
}

#ifdef FLB_HAVE_METRICS
void *flb_output_get_cmt_instance(struct flb_output_instance *ins)
{
    return (void *)ins->cmt;
}
#endif

int flb_output_net_property_check(struct flb_output_instance *ins,
                                  struct flb_config *config)
{
    int ret = 0;

    /* Get Upstream net_setup configmap */
    ins->net_config_map = flb_upstream_get_config_map(config);
    if (!ins->net_config_map) {
        flb_output_instance_destroy(ins);
        return -1;
    }

    /*
     * Validate 'net.*' properties: if the plugin use the Upstream interface,
     * it might receive some networking settings.
     */
    if (mk_list_is_empty(&ins->net_properties) != 0) {
        ret = flb_config_map_properties_check(ins->p->name,
                                              &ins->net_properties,
                                              ins->net_config_map);
        if (ret == -1) {
            if (config->program_name) {
                flb_helper("try the command: %s -o %s -h\n",
                           config->program_name, ins->p->name);
            }
            return -1;
        }
    }

    return 0;
}

int flb_output_oauth2_property_check(struct flb_output_instance *ins,
                                      struct flb_config *config)
{
#ifdef FLB_HAVE_TLS
    int ret = 0;

    /* Get OAuth2 configmap */
    ins->oauth2_config_map = flb_oauth2_get_config_map(config);
    if (!ins->oauth2_config_map) {
        return -1;
    }

    /*
     * Validate 'oauth2*' properties: if the plugin uses OAuth2,
     * it might receive OAuth2 settings.
     */
    if (mk_list_is_empty(&ins->oauth2_properties) != 0) {
        ret = flb_config_map_properties_check(ins->p->name,
                                              &ins->oauth2_properties,
                                              ins->oauth2_config_map);
        if (ret == -1) {
            if (config->program_name) {
                flb_helper("try the command: %s -o %s -h\n",
                           config->program_name, ins->p->name);
            }
            return -1;
        }
    }

    return 0;
#else
    flb_error("OAuth2 requires TLS support");
    return -1;
#endif
}

static int flb_output_http_server_property_check(struct flb_output_instance *ins,
                                                 struct flb_config *config)
{
    int ret = 0;

    if (ins->http_server_config_map == NULL) {
        ins->http_server_config_map = flb_http_server_get_config_map(config);
        if (!ins->http_server_config_map) {
            return -1;
        }
    }

    if (mk_list_is_empty(&ins->http_server_properties) != 0) {
        ret = flb_config_map_properties_check(ins->p->name,
                                              &ins->http_server_properties,
                                              ins->http_server_config_map);
        if (ret == -1) {
            if (config->program_name) {
                flb_helper("try the command: %s -o %s -h\n",
                           config->program_name, ins->p->name);
            }
            return -1;
        }
    }

    return 0;
}

int flb_output_plugin_property_check(struct flb_output_instance *ins,
                                     struct flb_config *config)
{
    int ret = 0;
    struct mk_list *tmp;
    struct mk_list *head;
    struct mk_list *config_map;
    struct flb_kv *kv;
    struct flb_kv *moved;
    struct flb_output_plugin *p = ins->p;

    if ((p->flags & FLB_OUTPUT_HTTP_SERVER) != 0) {
        mk_list_foreach_safe(head, tmp, &ins->properties) {
            kv = mk_list_entry(head, struct flb_kv, _head);

            if (flb_http_server_property_is_allowed(kv->key) == FLB_FALSE) {
                continue;
            }

            moved = flb_kv_item_create(&ins->http_server_properties, kv->key, NULL);
            if (moved == NULL) {
                return -1;
            }

            moved->val = kv->val;
            kv->val = NULL;
            flb_kv_item_destroy(kv);
        }
    }

    if (p->config_map) {
        /*
         * Create a dynamic version of the configmap that will be used by the specific
         * instance in question.
         */
        config_map = flb_config_map_create(config, p->config_map);
        if (!config_map) {
            flb_error("[output] error loading config map for '%s' plugin",
                      p->name);
            return -1;
        }
        ins->config_map = config_map;

        /* Validate incoming properties against config map */
        ret = flb_config_map_properties_check(ins->p->name,
                                              &ins->properties, ins->config_map);
        if (ret == -1) {
            if (config->program_name) {
                flb_helper("try the command: %s -o %s -h\n",
                           config->program_name, ins->p->name);
            }
            return -1;
        }
    }

    return 0;
}

#ifdef FLB_HAVE_TLS
/* Eagerly validate tls.proxy.ca_file/ca_path so a bad path fails init here,
 * instead of being silently ignored later in flb_output_upstream_set(). */
int flb_output_proxy_tls_ca_check(struct flb_output_instance *ins)
{
    struct flb_tls *tls_proxy_validate;

    if (ins->tls_proxy_ca_file == NULL && ins->tls_proxy_ca_path == NULL) {
        return 0;
    }

    tls_proxy_validate = flb_tls_create(FLB_TLS_CLIENT_MODE,
                                        ins->tls_proxy_verify,
                                        0,
                                        NULL,
                                        ins->tls_proxy_ca_path,
                                        ins->tls_proxy_ca_file,
                                        NULL, NULL, NULL);
    if (!tls_proxy_validate) {
        flb_error("[output %s] error initializing TLS context for "
                  "tls.proxy.ca_file/tls.proxy.ca_path",
                  ins->name);
        return -1;
    }

    flb_tls_destroy(tls_proxy_validate);
    return 0;
}
#endif

/* Trigger the output plugins setup callbacks to prepare them. */
int flb_output_init_all(struct flb_config *config)
{
    int ret;
#ifdef FLB_HAVE_METRICS
    char *name;
#endif
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_output_instance *ins;
    struct flb_output_plugin *p;
    uint64_t ts;
    struct cmt_histogram_buckets *buckets;

    /* Retrieve the plugin reference */
    mk_list_foreach_safe(head, tmp, &config->outputs) {
        ins = mk_list_entry(head, struct flb_output_instance, _head);
        if (ins->throttle.cap_ms < ins->throttle.base_ms) {
            flb_error("[output %s] throttle.cap must be greater than or equal to "
                      "throttle.base", ins->name);
            return -1;
        }
        if (ins->log_level == -1) {
            ins->log_level = config->log->level;
        }
        p = ins->p;

        /* Output Events Channel */
        ret = flb_pipe_event_channel_create(config->evl,
                                            &ins->ch_events[0],
                                            &ins->ch_events[1],
                                            ins);
        if (ret != 0) {
            flb_error("could not create events channels for '%s'",
                      flb_output_name(ins));
            flb_output_instance_destroy(ins);
            return -1;
        }
        flb_debug("[%s:%s] created event channels: read=%i write=%i",
                  ins->p->name, flb_output_name(ins),
                  ins->ch_events[0], ins->ch_events[1]);

        /*
         * Note: flb_pipe_event_channel_create() sets a type = MK_EVENT_NOTIFICATION by
         * default, we need to overwrite this value so we can do a clean check
         * into the Engine when the event is triggered.
         */
        ins->event.type = FLB_ENGINE_EV_OUTPUT;

        /* Metrics */
#ifdef FLB_HAVE_METRICS
        /* Get name or alias for the instance */
        name = (char *) flb_output_name(ins);

        /* get timestamp */
        ts = cfl_time_now();

        /* CMetrics */
        ins->cmt = cmt_create();
        if (!ins->cmt) {
            flb_error("[output] could not create cmetrics context");
            return -1;
        }

        /*
         * Register generic output plugin metrics
         */

        /* fluentbit_output_proc_records_total */
        ins->cmt_proc_records = cmt_counter_create(ins->cmt, "fluentbit",
                                                   "output", "proc_records_total",
                                                   "Number of processed output records.",
                                                   1, (char *[]) {"name"});
        cmt_counter_set(ins->cmt_proc_records, ts, 0, 1, (char *[]) {name});


        /* fluentbit_output_proc_bytes_total */
        ins->cmt_proc_bytes = cmt_counter_create(ins->cmt, "fluentbit",
                                                 "output", "proc_bytes_total",
                                                 "Number of processed output bytes.",
                                                 1, (char *[]) {"name"});
        cmt_counter_set(ins->cmt_proc_bytes, ts, 0, 1, (char *[]) {name});


        /* fluentbit_output_errors_total */
        ins->cmt_errors = cmt_counter_create(ins->cmt, "fluentbit",
                                             "output", "errors_total",
                                             "Number of output errors.",
                                             1, (char *[]) {"name"});
        cmt_counter_set(ins->cmt_errors, ts, 0, 1, (char *[]) {name});


        /* fluentbit_output_retries_total */
        ins->cmt_retries = cmt_counter_create(ins->cmt, "fluentbit",
                                             "output", "retries_total",
                                             "Number of output retries.",
                                             1, (char *[]) {"name"});
        cmt_counter_set(ins->cmt_retries, ts, 0, 1, (char *[]) {name});

        /* fluentbit_output_retries_failed_total */
        ins->cmt_retries_failed = cmt_counter_create(ins->cmt, "fluentbit",
                                             "output", "retries_failed_total",
                                             "Number of abandoned batches because "
                                             "the maximum number of re-tries was "
                                             "reached.",
                                             1, (char *[]) {"name"});
        cmt_counter_set(ins->cmt_retries_failed, ts, 0, 1, (char *[]) {name});


        /* fluentbit_output_dropped_records_total */
        ins->cmt_dropped_records = cmt_counter_create(ins->cmt, "fluentbit",
                                             "output", "dropped_records_total",
                                             "Number of dropped records.",
                                             1, (char *[]) {"name"});
        cmt_counter_set(ins->cmt_dropped_records, ts, 0, 1, (char *[]) {name});

        /* fluentbit_output_retried_records_total */
        ins->cmt_retried_records = cmt_counter_create(ins->cmt, "fluentbit",
                                             "output", "retried_records_total",
                                             "Number of retried records.",
                                             1, (char *[]) {"name"});
        cmt_counter_set(ins->cmt_retried_records, ts, 0, 1, (char *[]) {name});

        /* output_upstream_total_connections */
        ins->cmt_upstream_total_connections = cmt_gauge_create(ins->cmt,
                                                               "fluentbit",
                                                               "output",
                                                               "upstream_total_connections",
                                                               "Total Connection count.",
                                                               1, (char *[]) {"name"});
        cmt_gauge_set(ins->cmt_upstream_total_connections,
                      ts,
                      0,
                      1, (char *[]) {name});

        /* output_upstream_total_connections */
        ins->cmt_upstream_busy_connections = cmt_gauge_create(ins->cmt,
                                                              "fluentbit",
                                                              "output",
                                                              "upstream_busy_connections",
                                                              "Busy Connection count.",
                                                              1, (char *[]) {"name"});
        cmt_gauge_set(ins->cmt_upstream_busy_connections,
                      ts,
                      0,
                      1, (char *[]) {name});

        /* output_chunk_available_capacity_percent */
        ins->cmt_chunk_available_capacity_percent = cmt_gauge_create(ins->cmt,
                                                        "fluentbit",
                                                        "output",
                                                        "chunk_available_capacity_percent",
                                                        "Available chunk capacity (percent)",
                                                        1, (char *[]) {"name"});
        cmt_gauge_set(ins->cmt_chunk_available_capacity_percent,
                      ts,
                      100.0,
                      1, (char *[]) {name});

        /* fluentbit_output_latency_seconds */
        buckets = cmt_histogram_buckets_create_size((double *) output_latency_buckets,
                                                    sizeof(output_latency_buckets) / sizeof(double));
        if (!buckets) {
            flb_error("could not create latency histogram buckets for %s", name);
            return -1;
        }

        ins->cmt_latency = cmt_histogram_create(ins->cmt,
                                                "fluentbit",
                                                "output",
                                                "latency_seconds",
                                                "End-to-end latency in seconds",
                                                buckets,
                                                2, (char *[]) {"input", "output"});

        buckets = cmt_histogram_buckets_create_size((double *) output_backpressure_wait_buckets,
                                                    sizeof(output_backpressure_wait_buckets) / sizeof(double));
        if (!buckets) {
            flb_error("could not create backpressure wait histogram buckets for %s", name);
            flb_output_instance_destroy(ins);
            return -1;
        }

        ins->cmt_backpressure_wait = cmt_histogram_create(ins->cmt,
                                                "fluentbit",
                                                "output",
                                                "backpressure_wait_seconds",
                                                "Output backpressure wait in seconds",
                                                buckets,
                                                1, (char *[]) {"output"});

        ins->cmt_throttle_events = cmt_counter_create(ins->cmt, "fluentbit",
                                               "output", "throttle_events_total",
                                               "Number of destination throttle reports.",
                                               1, (char *[]) {"name"});
        ins->cmt_throttle_active = cmt_gauge_create(ins->cmt, "fluentbit",
                                             "output", "throttle_active",
                                             "Whether the output throttle gate is closed.",
                                             1, (char *[]) {"name"});
        ins->cmt_throttle_remaining = cmt_gauge_create(ins->cmt, "fluentbit",
                                                "output",
                                                "throttle_remaining_seconds",
                                                "Remaining output throttle cooldown.",
                                                1, (char *[]) {"name"});
        ins->cmt_throttle_deferred_routes = cmt_gauge_create(ins->cmt,
                                                "fluentbit", "output",
                                                "throttle_deferred_routes",
                                                "Routes awaiting throttle admission.",
                                                1, (char *[]) {"name"});
        ins->cmt_throttle_duration = cmt_counter_create(ins->cmt, "fluentbit",
                                                "output",
                                                "throttle_duration_seconds_total",
                                                "Union of elapsed closed-gate time.",
                                                1, (char *[]) {"name"});
        if (ins->cmt_throttle_events == NULL ||
            ins->cmt_throttle_active == NULL ||
            ins->cmt_throttle_remaining == NULL ||
            ins->cmt_throttle_deferred_routes == NULL ||
            ins->cmt_throttle_duration == NULL) {
            flb_error("could not create throttle metrics for %s", name);
            return -1;
        }

        cmt_counter_set(ins->cmt_throttle_events, ts, 0,
                        1, (char *[]) {name});
        cmt_gauge_set(ins->cmt_throttle_active, ts, 0,
                      1, (char *[]) {name});
        cmt_gauge_set(ins->cmt_throttle_remaining, ts, 0,
                      1, (char *[]) {name});
        cmt_gauge_set(ins->cmt_throttle_deferred_routes, ts, 0,
                      1, (char *[]) {name});
        cmt_counter_set(ins->cmt_throttle_duration, ts, 0,
                        1, (char *[]) {name});

        /* old API */
        ins->metrics = flb_metrics_create(name);
        if (ins->metrics) {
            flb_metrics_add(FLB_METRIC_OUT_OK_RECORDS,
                            "proc_records", ins->metrics);
            flb_metrics_add(FLB_METRIC_OUT_OK_BYTES,
                            "proc_bytes", ins->metrics);
            flb_metrics_add(FLB_METRIC_OUT_ERROR,
                            "errors", ins->metrics);
            flb_metrics_add(FLB_METRIC_OUT_RETRY,
                            "retries", ins->metrics);
            flb_metrics_add(FLB_METRIC_OUT_RETRY_FAILED,
                        "retries_failed", ins->metrics);
            flb_metrics_add(FLB_METRIC_OUT_DROPPED_RECORDS,
                        "dropped_records", ins->metrics);
            flb_metrics_add(FLB_METRIC_OUT_RETRIED_RECORDS,
                        "retried_records", ins->metrics);
        }
#endif

#ifdef FLB_HAVE_TLS
        if (ins->use_tls == FLB_TRUE) {
            if (ins->tls_spiffe_fd_path != NULL &&
                (ins->tls_ca_path != NULL || ins->tls_ca_file != NULL ||
                 ins->tls_crt_file != NULL || ins->tls_key_file != NULL ||
                 ins->tls_key_passwd != NULL)) {
                flb_error("[output %s] 'tls.spiffe.fd_path' cannot be combined "
                          "with tls.ca_path, tls.ca_file, tls.crt_file, "
                          "tls.key_file or tls.key_passwd",
                          ins->name);
                flb_output_instance_destroy(ins);
                return -1;
            }

            if (ins->tls_spiffe_fd_path != NULL) {
                ins->tls = flb_tls_create_spiffe(FLB_TLS_CLIENT_MODE,
                                                 ins->tls_verify,
                                                 ins->tls_debug,
                                                 ins->tls_vhost,
                                                 ins->tls_spiffe_fd_path);
            }
            else {
                ins->tls = flb_tls_create(FLB_TLS_CLIENT_MODE,
                                          ins->tls_verify,
                                          ins->tls_debug,
                                          ins->tls_vhost,
                                          ins->tls_ca_path,
                                          ins->tls_ca_file,
                                          ins->tls_crt_file,
                                          ins->tls_key_file,
                                          ins->tls_key_passwd);
            }
            if (!ins->tls) {
                flb_error("[output %s] error initializing TLS context",
                          ins->name);
                flb_output_instance_destroy(ins);
                return -1;
            }

            if (ins->tls_spiffe_allowed_ids != NULL) {
                ret = flb_tls_set_spiffe_allowed_ids(ins->tls,
                                                     ins->tls_spiffe_allowed_ids);
                if (ret != 0) {
                    flb_error("[output %s] error setting up the allowed "
                              "SPIFFE IDs in TLS context",
                              ins->name);
                    flb_output_instance_destroy(ins);
                    return -1;
                }
            }

            if (ins->tls_spiffe_allowed_id_prefixes != NULL) {
                ret = flb_tls_set_spiffe_allowed_id_prefixes(ins->tls,
                                                             ins->tls_spiffe_allowed_id_prefixes);
                if (ret != 0) {
                    flb_error("[output %s] error setting up the allowed "
                              "SPIFFE ID prefixes in TLS context",
                              ins->name);
                    flb_output_instance_destroy(ins);
                    return -1;
                }
            }

            if (ins->tls_verify_hostname == FLB_TRUE) {
                ret = flb_tls_set_verify_hostname(ins->tls, ins->tls_verify_hostname);
                if (ret == -1) {
                    flb_error("[output %s] error set up to verify hostname in TLS context",
                              ins->name);

                    return -1;
                }
            }

            if (ins->tls_min_version != NULL || ins->tls_max_version != NULL) {
                ret = flb_tls_set_minmax_proto(ins->tls, ins->tls_min_version, ins->tls_max_version);
                if (ret != 0) {
                    flb_error("[output %s] error setting up minmax protocol version of TLS",
                              ins->name);
                    flb_output_instance_destroy(ins);
                    return -1;
                }
            }

            if (ins->tls_ciphers != NULL) {
                ret = flb_tls_set_ciphers(ins->tls, ins->tls_ciphers);
                if (ret != 0) {
                    flb_error("[output %s] error setting up TLS ciphers up to TLSv1.2",
                              ins->name);
                    flb_output_instance_destroy(ins);
                    return -1;
                }
            }

            if (ins->tls_crl_file != NULL) {
                ret = flb_tls_set_crl_file(ins->tls, ins->tls_crl_file);
                if (ret != 0) {
                    flb_error("[output %s] error setting up TLS CRL file",
                              ins->name);
                    flb_output_instance_destroy(ins);
                    return -1;
                }
            }

# if defined (FLB_SYSTEM_WINDOWS)
            if (ins->tls_win_use_enterprise_certstore) {
                ret = flb_tls_set_use_enterprise_store(ins->tls, ins->tls_win_use_enterprise_certstore);
                if (ret == -1) {
                    flb_error("[input %s] error set up to use enterprise certstore in TLS context",
                              ins->name);

                    return -1;
                }
            }

            if (ins->tls_win_thumbprints) {
                ret = flb_tls_set_client_thumbprints(ins->tls, ins->tls_win_thumbprints);
                if (ret == -1) {
                    flb_error("[input %s] error set up to use thumbprints of certificates in TLS context",
                              ins->name);

                    return -1;
                }
            }

            if (ins->tls_win_certstore_name) {
                flb_debug("[output %s] starting to load %s certstore in TLS context",
                          ins->name, ins->tls_win_certstore_name);
                ret = flb_tls_set_certstore_name(ins->tls, ins->tls_win_certstore_name);
                if (ret == -1) {
                    flb_error("[output %s] error specify certstore name in TLS context",
                              ins->name);

                    return -1;
                }

                flb_debug("[output %s] attempting to load %s certstore in TLS context",
                          ins->name, ins->tls_win_certstore_name);
                ret = flb_tls_load_system_certificates(ins->tls);
                if (ret == -1) {
                    flb_error("[output %s] error set up to load certstore with a user-defined name in TLS context",
                              ins->name);

                    return -1;
                }
            }
# endif
        }

        if (flb_output_proxy_tls_ca_check(ins) == -1) {
            flb_output_instance_destroy(ins);
            return -1;
        }
#endif
        /*
         * Before to call the initialization callback, make sure that the received
         * configuration parameters are valid if the plugin is registering a config map.
         */
        if (flb_output_plugin_property_check(ins, config) == -1) {
            flb_output_instance_destroy(ins);
            return -1;
        }

#ifdef FLB_HAVE_TLS
        struct flb_config_map *m;

        /* TLS config map (just for 'help' formatting purposes) */
        ins->tls_config_map = flb_tls_get_config_map(config);
        if (!ins->tls_config_map) {
            flb_output_instance_destroy(ins);
            return -1;
        }

        /* Override first configmap value based on it plugin flag */
        m = mk_list_entry_first(ins->tls_config_map, struct flb_config_map, _head);
        if (p->flags & FLB_IO_TLS) {
            m->value.val.boolean = FLB_TRUE;
        }
        else {
            m->value.val.boolean = FLB_FALSE;
        }
#endif

        /* Init network defaults */
        flb_net_setup_init(&ins->net_setup);

        if (flb_output_net_property_check(ins, config) == -1) {
            flb_output_instance_destroy(ins);
            return -1;
        }

        /* Check OAuth2 properties if any */
        if (mk_list_is_empty(&ins->oauth2_properties) != 0) {
            if (flb_output_oauth2_property_check(ins, config) == -1) {
                flb_output_instance_destroy(ins);
                return -1;
            }
        }

        if ((p->flags & FLB_OUTPUT_HTTP_SERVER) != 0 ||
            mk_list_is_empty(&ins->http_server_properties) != 0) {
            if (flb_output_http_server_property_check(ins, config) == -1) {
                flb_output_instance_destroy(ins);
                return -1;
            }
        }

#ifdef __EMSCRIPTEN__
        if (flb_output_get_property("grpc", ins) &&
            flb_utils_bool(flb_output_get_property("grpc", ins)) == FLB_TRUE) {
            flb_error("[output] browser Fetch does not support native gRPC; use OTLP/HTTP");
            flb_output_instance_destroy(ins);
            return -1;
        }
        if (ins->browser_url && flb_wasm_http_validate(ins->browser_url) != 0) {
            flb_error("[output] browser.url must be an absolute HTTPS URL without credentials or fragments");
            flb_output_instance_destroy(ins);
            return -1;
        }
        if (ins->tp_workers != 0 || mk_list_is_empty(&ins->oauth2_properties) != 0 ||
            flb_output_get_property("proxy", ins)) {
            flb_error("[output] browser transport requires workers=0; proxy and OAuth2 are unsupported");
            flb_output_instance_destroy(ins);
            return -1;
        }
#endif
        /* Initialize plugin through it 'init callback' */
        ret = p->cb_init(ins, config, ins->data);
        if (ret == -1) {
            flb_error("[output] failed to initialize '%s' plugin",
                      p->name);
            flb_output_instance_destroy(ins);
            return -1;
        }

        ins->notification_channel = config->notification_channels[1];

        /* Multi-threading enabled if configured */
        ret = flb_output_enable_multi_threading(ins, config);
        if (ret == -1) {
            flb_error("[output] could not start thread pool for '%s' plugin",
                      flb_output_name(ins));
            return -1;
        }

        if (ins->is_threaded == FLB_FALSE) {
            if (ins->p->cb_worker_init) {
                ret = ins->p->cb_worker_init(ins->context, ins->config);
            }
        }

        ins->processor->notification_channel = ins->notification_channel;

        /* initialize processors */
        ret = flb_processor_init(ins->processor);
        if (ret == -1) {
            flb_error("[output %s] error initializing processor, aborting startup", ins->name);
            return -1;
        }
    }

    return 0;
}

/* Assign an Configuration context to an Output */
void flb_output_set_context(struct flb_output_instance *ins, void *context)
{
    ins->context = context;
}

/* Check that at least one Output is enabled */
int flb_output_check(struct flb_config *config)
{
    if (mk_list_is_empty(&config->outputs) == 0) {
        return -1;
    }
    return 0;
}

/* Check output plugin's log level.
 * Not for core plugins but for Golang plugins.
 * Golang plugins do not have thread-local flb_worker_ctx information. */
int flb_output_log_check(struct flb_output_instance *ins, int l)
{
    if (ins->log_level < l) {
        return FLB_FALSE;
    }

    return FLB_TRUE;
}

/*
 * Output plugins might have enabled certain features that have not been passed
 * directly to the upstream context. In order to avoid let plugins validate specific
 * variables from the instance context like tls, tls.x, keepalive, etc, we populate
 * them directly through this function.
 */
int flb_output_upstream_set(struct flb_upstream *u, struct flb_output_instance *ins)
{
    int flags = 0;

    if (!u) {
        return -1;
    }
#ifdef __EMSCRIPTEN__
    u->browser_url = ins->browser_url;
#endif

    /* TLS */
#ifdef FLB_HAVE_TLS
    if (ins->use_tls == FLB_TRUE) {
        flags |= FLB_IO_TLS;
    }
    else {
        flags |= FLB_IO_TCP;
    }
#else
    flags |= FLB_IO_TCP;
#endif

    /* IPv6 */
    if (ins->host.ipv6 == FLB_TRUE) {
        flags |= FLB_IO_IPV6;
    }
        /* keepalive */
    if (ins->net_setup.keepalive == FLB_TRUE) {
        flags |= FLB_IO_TCP_KA;
    }

    if (ins->net_setup.keepalive == FLB_TRUE) {
        flags |= FLB_IO_TCP_KA;
    }

    /* Set flags */
    flb_stream_enable_flags(&u->base, flags);

    flb_upstream_set_total_connections_label(u,
                                             flb_output_name(ins));

    flb_upstream_set_total_connections_gauge(u,
                                             ins->cmt_upstream_total_connections);

    flb_upstream_set_busy_connections_label(u,
                                            flb_output_name(ins));

    flb_upstream_set_busy_connections_gauge(u,
                                            ins->cmt_upstream_busy_connections);

    /*
     * If the output plugin flush callbacks will run in multiple threads, enable
     * the thread safe mode for the Upstream context.
     */
    if (ins->tp_workers > 0) {
        flb_stream_enable_thread_safety(&u->base);

        mk_list_add(&u->base._head, &ins->upstreams);
    }

    /* Set networking options 'net.*' received through instance properties */
    memcpy(&u->base.net, &ins->net_setup, sizeof(struct flb_net_setup));

    /*
     * If the Upstream was created using a proxy from the environment but the
     * final configuration asks to ignore environment proxy variables, restore
     * the original destination host information.
     */
    if (u->base.net.proxy_env_ignore == FLB_TRUE && u->proxied_host) {
        flb_free(u->tcp_host);
        u->tcp_host = flb_strdup(u->proxied_host);
        u->tcp_port = u->proxied_port;

        flb_free(u->proxied_host);
        u->proxied_host = NULL;
        u->proxied_port = 0;

        /*
         * Credentials are only set when the connection was configured via environment
         * variables. Since we just reverted the upstream to the destination configured
         * by the plugin, drop any credentials that may have been parsed.
         */
        if (u->proxy_username) {
            flb_free(u->proxy_username);
            u->proxy_username = NULL;
        }
        if (u->proxy_password) {
            flb_free(u->proxy_password);
            u->proxy_password = NULL;
        }

#ifdef FLB_HAVE_TLS
        if (u->proxy_tls_context) {
            flb_tls_destroy(u->proxy_tls_context);
            u->proxy_tls_context = NULL;
        }
#endif
    }

#ifdef FLB_HAVE_TLS
    /*
     * If flb_upstream_create() built a proxy TLS context (HTTPS proxy in
     * effect), reconfigure it using this instance's tls.proxy.* settings
     * instead of the hardcoded defaults. Independent from ins->tls*
     * (destination TLS settings) by design.
     */
    if (u->proxy_tls_context != NULL) {
        flb_upstream_proxy_tls_setup(u,
                                     ins->tls_proxy_verify,
                                     ins->tls_proxy_verify_hostname,
                                     ins->tls_proxy_ca_path,
                                     ins->tls_proxy_ca_file);
    }
#endif

    return 0;
}

int flb_output_upstream_ha_set(void *ha, struct flb_output_instance *ins)
{
    struct mk_list *head;
    struct flb_upstream_node *node;
    struct flb_upstream_ha *upstream_ha = ha;

    mk_list_foreach(head, &upstream_ha->nodes) {
        node = mk_list_entry(head, struct flb_upstream_node, _head);
        flb_output_upstream_set(node->u, ins);
    }

    return 0;
}

/*
 * Helper function to set HTTP callbacks using the output instance 'callback'
 * context.
 */
int flb_output_set_http_debug_callbacks(struct flb_output_instance *ins)
{
#ifdef FLB_HAVE_HTTP_CLIENT_DEBUG
    return flb_http_client_debug_setup(ins->callback, &ins->properties);
#else
    return 0;
#endif
}
