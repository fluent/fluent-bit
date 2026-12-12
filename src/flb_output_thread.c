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

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_log.h>
#include <fluent-bit/flb_event_loop.h>
#include <fluent-bit/flb_network.h>
#include <fluent-bit/flb_scheduler.h>
#include <fluent-bit/flb_output_plugin.h>
#include <fluent-bit/flb_output_thread.h>
#include <fluent-bit/flb_thread_pool.h>
#include <fluent-bit/flb_notification.h>
#include <cfl/cfl_atomic.h>

static pthread_once_t local_thread_instance_init = PTHREAD_ONCE_INIT;
FLB_TLS_DEFINE(struct flb_out_thread_instance, local_thread_instance);
static pthread_mutex_t result_fallback_mutex;
static struct mk_list result_fallbacks;

int flb_output_thread_post_dispatch_result(
                                struct flb_out_thread_instance *th_ins,
                                struct flb_output_dispatch *dispatch,
                                int result)
{
    int ret;

    pthread_once(&local_thread_instance_init, flb_output_thread_instance_init);

    ret = flb_output_dispatch_post_result(dispatch, result,
                                          th_ins->ch_thread_events[1]);
    if (ret == 0) {
        return 0;
    }

    flb_plg_warn(th_ins->ins, "could not post dispatch result through worker pipe; "
                 "using parent pipe");
    ret = flb_output_dispatch_post_result(dispatch, result,
                                          th_ins->ins->ch_events[1]);
    if (ret == 0) {
        return 0;
    }

    flb_plg_warn(th_ins->ins, "could not post dispatch result through parent pipe; "
                 "queueing engine-thread recovery");
    dispatch->result = result;
    pthread_mutex_lock(&result_fallback_mutex);
    mk_list_add(&dispatch->_head, &result_fallbacks);
    pthread_mutex_unlock(&result_fallback_mutex);
    return 1;
}

void flb_output_thread_instance_init()
{
    FLB_TLS_INIT(local_thread_instance);
    pthread_mutex_init(&result_fallback_mutex, NULL);
    mk_list_init(&result_fallbacks);
}

struct flb_output_dispatch *flb_output_thread_result_fallback_pop(
                                struct flb_config *config)
{
    struct mk_list *head;
    struct flb_output_dispatch *dispatch;

    pthread_once(&local_thread_instance_init, flb_output_thread_instance_init);
    dispatch = NULL;

    pthread_mutex_lock(&result_fallback_mutex);
    mk_list_foreach(head, &result_fallbacks) {
        dispatch = mk_list_entry(head, struct flb_output_dispatch, _head);
        if (dispatch->config == config) {
            mk_list_del(&dispatch->_head);
            break;
        }
        dispatch = NULL;
    }
    pthread_mutex_unlock(&result_fallback_mutex);

    return dispatch;
}

static void output_thread_dispatch_release(struct flb_output_dispatch *dispatch)
{
    struct flb_task *task;

    task = dispatch->task;
    if (flb_task_route_unqueue(task, dispatch->out) == 0) {
        flb_task_users_dec(task, FLB_FALSE);
    }
    flb_output_dispatch_destroy(dispatch);
}

void flb_output_thread_result_fallback_remove(struct flb_output_instance *ins)
{
    struct mk_list *head;
    struct mk_list *tmp;
    struct flb_output_dispatch *dispatch;

    pthread_once(&local_thread_instance_init, flb_output_thread_instance_init);

    pthread_mutex_lock(&result_fallback_mutex);
    mk_list_foreach_safe(head, tmp, &result_fallbacks) {
        dispatch = mk_list_entry(head, struct flb_output_dispatch, _head);
        if (dispatch->out == ins) {
            mk_list_del(&dispatch->_head);
            output_thread_dispatch_release(dispatch);
        }
    }
    pthread_mutex_unlock(&result_fallback_mutex);
}

struct flb_out_thread_instance *flb_output_thread_instance_get()
{
    struct flb_out_thread_instance *th_ins;

    th_ins = FLB_TLS_GET(local_thread_instance);
    return th_ins;
}

void flb_output_thread_instance_set(struct flb_out_thread_instance *th_ins)
{
    FLB_TLS_SET(local_thread_instance, th_ins);
}

/* Cleanup function that runs every 1.5 second */
static void cb_thread_sched_timer(struct flb_config *ctx, void *data)
{
    (void) ctx;
    struct flb_output_instance *ins;

    /* Upstream connections timeouts handling */
    ins = (struct flb_output_instance *) data;
    flb_upstream_conn_timeouts(&ins->upstreams);
}

static inline int handle_output_event(struct flb_config *config,
                                      int ch_parent, flb_pipefd_t fd)
{
    int ret;
    int bytes;
    int out_id;
    uint32_t type;
    uint32_t key;
    uint64_t val;

    bytes = flb_pipe_read_all(fd, &val, sizeof(val));
    if (bytes != sizeof(val)) {
        flb_pipe_error();
        return -1;
    }

    /* Get type and key */
    type = FLB_BITS_U64_HIGH(val);
    key  = FLB_BITS_U64_LOW(val);

    if (type != FLB_ENGINE_TASK) {
        flb_error("[engine] invalid event type %i for output handler",
                  type);
        return -1;
    }

    ret     = FLB_TASK_RET(key);
    out_id  = FLB_TASK_OUT(key);

    /* DEFERRED has no flush/coroutine context to destroy. */
    if (ret != FLB_OUTPUT_DEFERRED) {
        flb_output_flush_finished(config, out_id);
    }

    /*
     * Notify the parent event loop the return status, just forward the same
     * 64 bits value.
     */
    ret = flb_pipe_write_all(ch_parent, &val, sizeof(val));
    if (ret != sizeof(val)) {
        flb_pipe_error();
        return -1;
    }

    return 0;
}

/*
 * For every upstream registered, creates a local mapping for the thread. This is
 * done to provide local queues of connections so we can use our event loop and I/O
 * totally independently without the need of any syncrhonization across threads
 */
static int upstream_thread_create(struct flb_out_thread_instance *th_ins,
                                  struct flb_output_instance *ins)
{
    struct mk_list *head;
    struct flb_upstream *u;
    struct flb_upstream *th_u;

    mk_list_foreach(head, &ins->upstreams) {
        u = mk_list_entry(head, struct flb_upstream, base._head);

        th_u = flb_calloc(1, sizeof(struct flb_upstream));
        if (!th_u) {
            flb_errno();
            return -1;
        }
        th_u->parent_upstream = u;
        flb_upstream_queue_init(&th_u->queue);
        mk_list_add(&th_u->base._head, &th_ins->upstreams);
    }

    return 0;
}

int count_upstream_busy_connections(struct flb_out_thread_instance *th_ins)
{
    int c = 0;
    struct mk_list *head;
    struct flb_upstream *u;

    mk_list_foreach(head, &th_ins->upstreams) {
        u = mk_list_entry(head, struct flb_upstream, base._head);
        c += mk_list_size(&u->queue.busy_queue);
    }

    return c;
}

static void upstream_thread_destroy(struct flb_out_thread_instance *th_ins)
{
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_upstream *th_u;

    mk_list_foreach_safe(head, tmp, &th_ins->upstreams) {
        th_u = mk_list_entry(head, struct flb_upstream, base._head);
        flb_upstream_destroy(th_u);
    }
}

static void output_thread_wakeup_consume(flb_pipefd_t fd)
{
    int bytes;
    char buffer[64];

    bytes = flb_pipe_r(fd, buffer, sizeof(buffer));
    if (bytes == -1 && !FLB_PIPE_WOULDBLOCK()) {
        flb_pipe_error();
    }
}

static struct flb_output_dispatch *output_thread_dispatch_pop(
                                          struct flb_out_thread_instance *th_ins)
{
    struct flb_output_dispatch *dispatch;

    pthread_mutex_lock(&th_ins->dispatch_mutex);
    if (mk_list_is_empty(&th_ins->dispatch_queue) == 0) {
        dispatch = NULL;
    }
    else {
        dispatch = mk_list_entry_first(&th_ins->dispatch_queue,
                                       struct flb_output_dispatch, _head);
        mk_list_del(&dispatch->_head);
        mk_list_init(&dispatch->_head);
    }
    pthread_mutex_unlock(&th_ins->dispatch_mutex);

    return dispatch;
}

static int output_thread_dispatch_queue_is_empty(
                                    struct flb_out_thread_instance *th_ins)
{
    int result;

    pthread_mutex_lock(&th_ins->dispatch_mutex);
    result = mk_list_is_empty(&th_ins->dispatch_queue) == 0;
    pthread_mutex_unlock(&th_ins->dispatch_mutex);

    return result;
}

static void output_thread_dispatch_process(struct flb_out_thread_instance *th_ins,
                                           struct flb_output_dispatch *dispatch)
{
    int ret;
    uint64_t generation;
    size_t route_status;
    struct flb_output_flush *out_flush;

    if (dispatch->magic != FLB_OUTPUT_DISPATCH_MAGIC ||
        dispatch->type != FLB_OUTPUT_DISPATCH_TASK ||
        dispatch->out != th_ins->ins) {
        flb_plg_error(th_ins->ins, "invalid output dispatch envelope");
        flb_output_dispatch_destroy(dispatch);
        return;
    }

    flb_task_acquire_lock(dispatch->task);
    route_status = flb_task_get_route_status(dispatch->task, dispatch->out);
    flb_task_release_lock(dispatch->task);
    if (route_status == FLB_TASK_ROUTE_DROPPED) {
        ret = flb_output_thread_post_dispatch_result(th_ins, dispatch, FLB_ERROR);
        if (ret == 0) {
            flb_output_dispatch_destroy(dispatch);
        }
        return;
    }

    if (flb_output_throttle_admit(&dispatch->out->throttle,
                                  flb_output_throttle_now_ms(),
                                  &generation) == FLB_FALSE) {
        ret = flb_output_thread_post_dispatch_result(th_ins, dispatch,
                                                     FLB_OUTPUT_DEFERRED);
        if (ret == 0) {
            flb_output_dispatch_destroy(dispatch);
        }
        return;
    }

    out_flush = flb_output_flush_create(dispatch->task,
                                        dispatch->task->i_ins,
                                        dispatch->out,
                                        dispatch->config);
    if (!out_flush) {
        ret = flb_output_thread_post_dispatch_result(th_ins, dispatch, FLB_ERROR);
        if (ret == 0) {
            flb_output_dispatch_destroy(dispatch);
        }
        return;
    }
    out_flush->admission_generation = generation;
    flb_output_dispatch_destroy(dispatch);
    flb_coro_resume(out_flush->coro);
}

static void output_thread_dispatch_drain(struct flb_out_thread_instance *th_ins)
{
    int count;
    struct flb_output_dispatch *dispatch;

    for (count = 0; count < FLB_ENGINE_LOOP_MAX_ITER; count++) {
        dispatch = output_thread_dispatch_pop(th_ins);
        if (dispatch == NULL) {
            break;
        }
        output_thread_dispatch_process(th_ins, dispatch);
    }
}

static void output_thread_dispatch_discard_all(
                                    struct flb_out_thread_instance *th_ins)
{
    struct flb_output_dispatch *dispatch;

    while (FLB_TRUE) {
        dispatch = output_thread_dispatch_pop(th_ins);
        if (dispatch == NULL) {
            break;
        }
        output_thread_dispatch_release(dispatch);
    }
}

static void output_thread_unstarted_destroy(struct flb_out_thread_instance *th_ins)
{
    if (th_ins->notification_channels_initialized == FLB_TRUE) {
        mk_event_channel_destroy(th_ins->evl,
                                 th_ins->notification_channels[0],
                                 th_ins->notification_channels[1],
                                 &th_ins->notification_event);
        th_ins->notification_channels_initialized = FLB_FALSE;
    }

    pthread_mutex_lock(&th_ins->dispatch_mutex);
    th_ins->dispatch_shutdown = FLB_TRUE;
    mk_event_channel_destroy(th_ins->evl,
                             th_ins->ch_parent_events[0],
                             th_ins->ch_parent_events[1],
                             th_ins);
    th_ins->ch_parent_events[0] = FLB_INVALID_SOCKET;
    th_ins->ch_parent_events[1] = FLB_INVALID_SOCKET;
    pthread_mutex_unlock(&th_ins->dispatch_mutex);
    upstream_thread_destroy(th_ins);
    mk_event_loop_destroy(th_ins->evl);
    flb_bucket_queue_destroy(th_ins->evl_bktq);
}

/*
 * This is the worker function that creates an event loop and synchronize
 * messages from the engine like 'flush' requests. Note that the running
 * plugin flush callback has not notion about it threaded context.
 *
 * Each worker spawn a co-routine per flush request.
 */
static void output_thread(void *data)
{
    int ret;
    int running = FLB_TRUE;
    int stopping = FLB_FALSE;
    int thread_channel_initialized = FLB_FALSE;
    int worker_initialized = FLB_FALSE;
    int thread_id;
    char tmp[64];
    struct mk_event event_local;
    struct mk_event *event;
    struct flb_sched *sched;
    struct flb_connection *u_conn;
    struct flb_output_instance *ins;
    struct flb_out_thread_instance *th_ins = data;
    struct flb_out_flush_params *params;
    struct flb_sched_timer_coro_cb_params *sched_params;
    struct flb_net_dns dns_ctx;
    struct flb_notification *notification;

    /* Register thread instance */
    flb_output_thread_instance_set(th_ins);

    ins = th_ins->ins;
    thread_id = th_ins->th->id;

    flb_coro_thread_init();

    flb_net_ctx_init(&dns_ctx);
    flb_net_dns_ctx_set(&dns_ctx);

    /*
     * Expose the event loop to the I/O interfaces: since we are in a separate
     * thread, the upstream connection interfaces need access to the event
     * loop for event notifications. Invoking the flb_engine_evl_set() function
     * it sets the event loop reference in a TLS (thread local storage) variable
     * of the scope of this thread.
     */
    flb_engine_evl_set(th_ins->evl);

    /* Set the upstream queue */
    flb_upstream_list_set(&th_ins->upstreams);

    /* Create a scheduler context */
    sched = flb_sched_create(ins->config, th_ins->evl);
    if (!sched) {
        flb_plg_error(ins, "could not create thread scheduler");
        goto cleanup;
    }
    flb_sched_ctx_set(sched);

    /*
     * Sched a permanent callback triggered every 1.5 second to let other
     * components of this thread run tasks at that interval.
     */
    ret = flb_sched_timer_cb_create(sched,
                                    FLB_SCHED_TIMER_CB_PERM,
                                    1500, cb_thread_sched_timer, ins, NULL);
    if (ret == -1) {
        flb_plg_error(ins, "could not schedule permanent callback");
        goto cleanup;
    }

    snprintf(tmp, sizeof(tmp) - 1, "flb-out-%s-w%i", ins->name, thread_id);
    mk_utils_worker_rename(tmp);

    memset(&event_local, 0, sizeof(struct mk_event));

    /* Channel used by flush callbacks to notify it return status */
    ret = flb_pipe_event_channel_create(th_ins->evl,
                                        &th_ins->ch_thread_events[0],
                                        &th_ins->ch_thread_events[1],
                                        &event_local);
    if (ret == -1) {
        flb_plg_error(th_ins->ins, "could not create thread channel");
        goto cleanup;
    }
    thread_channel_initialized = FLB_TRUE;
    event_local.type = FLB_ENGINE_EV_OUTPUT;

    if (ins->p->cb_worker_init) {
        ret = ins->p->cb_worker_init(ins->context, ins->config);
    }
    worker_initialized = FLB_TRUE;

    flb_plg_info(th_ins->ins, "worker #%i started", thread_id);

    /* Thread event loop */
    while (running) {
        if (cfl_atomic_load(&th_ins->shutdown_requested) == FLB_TRUE) {
            stopping = FLB_TRUE;
        }

        mk_event_wait(th_ins->evl);
        flb_event_priority_live_foreach(event, th_ins->evl_bktq, th_ins->evl,
                                         FLB_ENGINE_LOOP_MAX_ITER) {

            /*
             * FIXME
             * -----
             * - handle return status by plugin flush callback.
             */
            if (event->type == FLB_ENGINE_EV_CORE) {

            }
            else if (event->type & FLB_ENGINE_EV_SCHED) {
                /*
                 * Note that this scheduler event handler has more features
                 * designed to be used from the parent thread, on this specific
                 * use case we just care about simple timers created on this
                 * thread or threaded by some output plugin.
                 */
                flb_sched_event_handler(sched->config, event);
            }
            else if (event->type & FLB_ENGINE_EV_SCHED_CORO) {
                /*
                 * Note that this scheduler event handler has more features
                 * designed to be used from the parent thread, on this specific
                 * use case we just care about simple timers created on this
                 * thread or threaded by some output plugin.
                 */
                flb_sched_event_handler(sched->config, event);

            }
            else if (event->type == FLB_ENGINE_EV_THREAD_OUTPUT) {
                output_thread_wakeup_consume(event->fd);
                output_thread_dispatch_drain(th_ins);
            }
            else if (event->type == FLB_ENGINE_EV_CUSTOM) {
                event->handler(event);
            }
            else if (event->type == FLB_ENGINE_EV_THREAD) {
                /*
                 * Check if we have some co-routine associated to this event,
                 * if so, resume the co-routine
                 */
                u_conn = (struct flb_connection *) event;

                if (u_conn->coroutine) {
                    flb_trace("[engine] resuming coroutine=%p", u_conn->coroutine);
                    flb_coro_resume(u_conn->coroutine);
                }
            }
            else if (event->type == FLB_ENGINE_EV_OUTPUT) {
                /*
                 * The flush callback has finished working and delivered it
                 * return status. At this intermediary step we cleanup the
                 * co-routine resources created before and then forward
                 * the return message to the parent event loop so the Task
                 * can be updated.
                 */
                handle_output_event(th_ins->config, ins->ch_events[1], event->fd);
            }
            else if(event->type == FLB_ENGINE_EV_NOTIFICATION) {
                ret = flb_notification_receive(event->fd, &notification);

                if (ret == 0) {
                    ret = flb_notification_deliver(notification);

                    flb_notification_cleanup(notification);
                }
            }
            else {
                flb_plg_warn(ins, "unhandled event type => %i\n", event->type);
            }
        }

        /* Recover queued dispatches when their advisory wake could not be sent. */
        output_thread_dispatch_drain(th_ins);

        flb_net_dns_lookup_context_cleanup(&dns_ctx);

        /* Destroy upstream connections from the 'pending destroy list' */
        flb_upstream_conn_pending_destroy_list(&th_ins->upstreams);

        flb_sched_timer_cleanup(sched);

        if (cfl_atomic_load(&th_ins->shutdown_requested) == FLB_TRUE) {
            stopping = FLB_TRUE;
        }

        /* Check if we should stop the event loop */
        if (stopping == FLB_TRUE &&
            output_thread_dispatch_queue_is_empty(th_ins) == FLB_TRUE &&
            mk_list_is_empty(&th_ins->flush_list) == 0) {
            /*
             * If there are no busy network connections (and no coroutines) its
             * safe to stop it.
             */
            if (count_upstream_busy_connections(th_ins) == 0) {
                running = FLB_FALSE;
            }
        }
    }

cleanup:
    if (worker_initialized == FLB_TRUE && ins->p->cb_worker_exit) {
        ret = ins->p->cb_worker_exit(ins->context, ins->config);
    }

    if (thread_channel_initialized == FLB_TRUE) {
        mk_event_channel_destroy(th_ins->evl,
                                 th_ins->ch_thread_events[0],
                                 th_ins->ch_thread_events[1],
                                 &event_local);
    }
    /*
     * Final cleanup, destroy all resources associated with:
     *
     * - local upstream maps
     * - available connections, likely these are unused keepalive connections
     * - any 'new' connection in the pending destroy list
     * - event loop context
     * - scheduler context
     * - parameters helper for coroutines
     */
    upstream_thread_destroy(th_ins);
    flb_upstream_conn_active_destroy_list(&th_ins->upstreams);
    flb_upstream_conn_pending_destroy_list(&th_ins->upstreams);

    if (sched != NULL) {
        flb_sched_destroy(sched);
    }
    params = FLB_TLS_GET(out_flush_params);
    if (params) {
        flb_free(params);
        FLB_TLS_SET(out_flush_params, NULL);
    }

    sched_params = (struct flb_sched_timer_coro_cb_params *) FLB_TLS_GET(sched_timer_coro_cb_params);
    if (sched_params != NULL && sched_params->magic == FLB_SCHED_TLS_MAGIC) {
        flb_free(sched_params);
        FLB_TLS_SET(sched_timer_coro_cb_params, NULL);
    }
    pthread_mutex_lock(&th_ins->dispatch_mutex);
    th_ins->dispatch_shutdown = FLB_TRUE;
    mk_event_channel_destroy(th_ins->evl,
                             th_ins->ch_parent_events[0],
                             th_ins->ch_parent_events[1],
                             th_ins);
    th_ins->ch_parent_events[0] = FLB_INVALID_SOCKET;
    th_ins->ch_parent_events[1] = FLB_INVALID_SOCKET;
    pthread_mutex_unlock(&th_ins->dispatch_mutex);

    if (th_ins->notification_channels_initialized == FLB_TRUE) {
        mk_event_channel_destroy(th_ins->evl,
                                 th_ins->notification_channels[0],
                                 th_ins->notification_channels[1],
                                 &th_ins->notification_event);

        th_ins->notification_channels_initialized = FLB_FALSE;
    }

    mk_event_loop_destroy(th_ins->evl);
    flb_bucket_queue_destroy(th_ins->evl_bktq);
    flb_engine_evl_set(NULL);

    flb_plg_info(ins, "thread worker #%i stopped", thread_id);
}

int flb_output_thread_pool_flush(struct flb_output_dispatch *dispatch)
{
    int n;
    char wakeup;
    struct flb_tp_thread *th;
    struct flb_out_thread_instance *th_ins;

    /* Choose the worker that will handle the Task (round-robin) */
    th = flb_tp_thread_get_rr(dispatch->out->tp);
    if (!th) {
        return -1;
    }

    th_ins = th->params.data;

    flb_plg_debug(dispatch->out, "task_id=%i assigned to thread #%i",
                  dispatch->task->id, th->id);

    wakeup = 1;
    pthread_mutex_lock(&th_ins->dispatch_mutex);
    if (th_ins->dispatch_shutdown == FLB_TRUE) {
        pthread_mutex_unlock(&th_ins->dispatch_mutex);
        return -1;
    }
    mk_list_add(&dispatch->_head, &th_ins->dispatch_queue);
    n = flb_pipe_w(th_ins->ch_parent_events[1], &wakeup, sizeof(wakeup));
    pthread_mutex_unlock(&th_ins->dispatch_mutex);

    if (n == -1 && !FLB_PIPE_WOULDBLOCK()) {
        flb_pipe_error();
        flb_plg_warn(th_ins->ins, "could not wake worker thread for dispatch");
    }

    return 0;
}

int flb_output_thread_pool_create(struct flb_config *config,
                                  struct flb_output_instance *ins)
{
    int i;
    int ret;
    struct flb_tp *tp;
    struct flb_tp_thread *th;
    struct mk_event_loop *evl;
    struct flb_bucket_queue *evl_bktq;
    struct flb_out_thread_instance *th_ins;

    /* Create the thread pool context */
    tp = flb_tp_create(config);
    if (!tp) {
        return -1;
    }
    ins->tp = tp;
    ins->is_threaded = FLB_TRUE;

    /*
     * Initialize thread-local-storage, every worker thread has it owns
     * context with relevant info populated inside the thread.
     */
    pthread_once(&local_thread_instance_init, flb_output_thread_instance_init);

    /* Create workers */
    for (i = 0; i < ins->tp_workers; i++) {
        th_ins = flb_malloc(sizeof(struct flb_out_thread_instance));
        if (!th_ins) {
            flb_errno();
            continue;
        }
        memset(th_ins, 0, sizeof(struct flb_out_thread_instance));

        th_ins->config = config;
        th_ins->ins = ins;
        th_ins->flush_id = 0;
        mk_list_init(&th_ins->flush_list);
        mk_list_init(&th_ins->flush_list_destroy);
        pthread_mutex_init(&th_ins->flush_mutex, NULL);
        pthread_mutex_init(&th_ins->dispatch_mutex, NULL);
        mk_list_init(&th_ins->dispatch_queue);
        mk_list_init(&th_ins->upstreams);

        upstream_thread_create(th_ins, ins);

        /* Create the event loop for this thread */
        evl = mk_event_loop_create(64);
        if (!evl) {
            flb_plg_error(ins, "could not create thread event loop");
            upstream_thread_destroy(th_ins);
            pthread_mutex_destroy(&th_ins->dispatch_mutex);
            pthread_mutex_destroy(&th_ins->flush_mutex);
            flb_free(th_ins);
            continue;
        }
        evl_bktq = flb_bucket_queue_create(FLB_ENGINE_PRIORITY_COUNT);
        if (!evl_bktq) {
            flb_plg_error(ins, "could not create thread event loop bucket queue");
            mk_event_loop_destroy(evl);
            upstream_thread_destroy(th_ins);
            pthread_mutex_destroy(&th_ins->dispatch_mutex);
            pthread_mutex_destroy(&th_ins->flush_mutex);
            flb_free(th_ins);
            continue;
        }
        th_ins->evl = evl;
        th_ins->evl_bktq = evl_bktq;

        /*
         * Event loop setup between parent engine and this thread
         *
         *  - FLB engine uses 'ch_parent_events[1]' to dispatch tasks to this thread
         *  - Thread receive message on ch_parent_events[0]
         *
         * The flb_pipe_event_channel_create() will attach the pipe read end ch_parent_events[0]
         * to the local event loop 'evl'.
         */
        ret = flb_pipe_event_channel_create(th_ins->evl,
                                            &th_ins->ch_parent_events[0],
                                            &th_ins->ch_parent_events[1],
                                            th_ins);
        if (ret == -1) {
            flb_plg_error(th_ins->ins, "could not create thread channel");
            mk_event_loop_destroy(th_ins->evl);
            flb_bucket_queue_destroy(th_ins->evl_bktq);
            upstream_thread_destroy(th_ins);
            pthread_mutex_destroy(&th_ins->dispatch_mutex);
            pthread_mutex_destroy(&th_ins->flush_mutex);
            flb_free(th_ins);
            continue;
        }
        ret = flb_pipe_set_nonblocking(th_ins->ch_parent_events[0]);
        if (ret == -1) {
            flb_plg_error(th_ins->ins, "could not configure thread channel");
            mk_event_channel_destroy(th_ins->evl,
                                     th_ins->ch_parent_events[0],
                                     th_ins->ch_parent_events[1],
                                     th_ins);
            mk_event_loop_destroy(th_ins->evl);
            flb_bucket_queue_destroy(th_ins->evl_bktq);
            upstream_thread_destroy(th_ins);
            pthread_mutex_destroy(&th_ins->dispatch_mutex);
            pthread_mutex_destroy(&th_ins->flush_mutex);
            flb_free(th_ins);
            continue;
        }
        ret = flb_pipe_set_nonblocking(th_ins->ch_parent_events[1]);
        if (ret == -1) {
            flb_plg_error(th_ins->ins, "could not configure thread wakeup channel");
            mk_event_channel_destroy(th_ins->evl,
                                     th_ins->ch_parent_events[0],
                                     th_ins->ch_parent_events[1],
                                     th_ins);
            mk_event_loop_destroy(th_ins->evl);
            flb_bucket_queue_destroy(th_ins->evl_bktq);
            upstream_thread_destroy(th_ins);
            pthread_mutex_destroy(&th_ins->dispatch_mutex);
            pthread_mutex_destroy(&th_ins->flush_mutex);
            flb_free(th_ins);
            continue;
        }
        /* Signal type to indicate a "flush" request */
        th_ins->event.type = FLB_ENGINE_EV_THREAD_OUTPUT;
        th_ins->event.priority = FLB_ENGINE_PRIORITY_THREAD;

        if (i == 0) {
            ret = flb_pipe_event_channel_create(th_ins->evl,
                                                &th_ins->notification_channels[0],
                                                &th_ins->notification_channels[1],
                                                &th_ins->notification_event);
            if (ret == -1) {
                flb_plg_error(th_ins->ins, "could not create notification channel");

                mk_event_channel_destroy(th_ins->evl,
                                        th_ins->ch_parent_events[0],
                                        th_ins->ch_parent_events[1],
                                        th_ins);

                mk_event_loop_destroy(th_ins->evl);
                flb_bucket_queue_destroy(th_ins->evl_bktq);
                upstream_thread_destroy(th_ins);
                pthread_mutex_destroy(&th_ins->dispatch_mutex);
                pthread_mutex_destroy(&th_ins->flush_mutex);
                flb_free(th_ins);

                continue;
            }

            th_ins->notification_channels_initialized = FLB_TRUE;
            th_ins->notification_event.type = FLB_ENGINE_EV_NOTIFICATION;

            ins->notification_channel = th_ins->notification_channels[1];
        }

        /* Spawn the thread */
        th = flb_tp_thread_create(tp, output_thread, th_ins, config);
        if (!th) {
            flb_plg_error(ins, "could not register worker thread #%i", i);
            if (th_ins->notification_channels_initialized == FLB_TRUE) {
                mk_event_channel_destroy(th_ins->evl,
                                         th_ins->notification_channels[0],
                                         th_ins->notification_channels[1],
                                         &th_ins->notification_event);
            }
            mk_event_channel_destroy(th_ins->evl,
                                     th_ins->ch_parent_events[0],
                                     th_ins->ch_parent_events[1],
                                     th_ins);
            mk_event_loop_destroy(th_ins->evl);
            flb_bucket_queue_destroy(th_ins->evl_bktq);
            upstream_thread_destroy(th_ins);
            pthread_mutex_destroy(&th_ins->dispatch_mutex);
            pthread_mutex_destroy(&th_ins->flush_mutex);
            flb_free(th_ins);
            continue;
        }
        th_ins->th = th;
    }

    return 0;
}

int flb_output_thread_pool_coros_size(struct flb_output_instance *ins)
{
    int n;
    int size = 0;
    struct mk_list *head;
    struct flb_tp *tp = ins->tp;
    struct flb_tp_thread *th;
    struct flb_out_thread_instance *th_ins;

    /* Signal each worker thread that needs to stop doing work */
    mk_list_foreach(head, &tp->list_threads) {
        th = mk_list_entry(head, struct flb_tp_thread, _head);
        if (th->status != FLB_THREAD_POOL_RUNNING) {
            continue;
        }

        th_ins = th->params.data;

        pthread_mutex_lock(&th_ins->flush_mutex);
        n = mk_list_size(&th_ins->flush_list);
        pthread_mutex_unlock(&th_ins->flush_mutex);

        size += n;
    }

    return size;
}

/*
 * Close dispatch queues, request shutdown, and join every running worker
 * before releasing its state. Retry interrupted wakeups without skipping joins.
 */
void flb_output_thread_pool_destroy(struct flb_output_instance *ins)
{
    int n;
    char wakeup;
    struct flb_tp *tp = ins->tp;
    struct mk_list *head;
    struct flb_out_thread_instance *th_ins;
    struct flb_tp_thread *th;

    if (!tp) {
        return;
    }

    wakeup = 1;

    /* Close dispatch queues and wake every worker before joining. */
    mk_list_foreach(head, &tp->list_threads) {
        th = mk_list_entry(head, struct flb_tp_thread, _head);
        th_ins = th->params.data;
        pthread_mutex_lock(&th_ins->dispatch_mutex);
        if (th_ins->dispatch_shutdown == FLB_FALSE &&
            th->status == FLB_THREAD_POOL_RUNNING) {
            th_ins->dispatch_shutdown = FLB_TRUE;
            cfl_atomic_store(&th_ins->shutdown_requested, FLB_TRUE);
            /* Retry interrupted shutdown wakeups before joining workers. */
            do {
                n = flb_pipe_w(th_ins->ch_parent_events[1], &wakeup, sizeof(wakeup));
#ifdef FLB_SYSTEM_WINDOWS
            } while (n < 0 && WSAGetLastError() == WSAEINTR);
#else
            } while (n < 0 && errno == EINTR);
#endif
        }
        else {
            th_ins->dispatch_shutdown = FLB_TRUE;
            n = sizeof(wakeup);
        }
        pthread_mutex_unlock(&th_ins->dispatch_mutex);
        if (n == -1 && !FLB_PIPE_WOULDBLOCK()) {
            flb_pipe_error();
            flb_plg_warn(th_ins->ins, "could not wake worker thread during shutdown");
        }
    }

    /* Workers also observe shutdown from their periodic scheduler wakeup. */
    mk_list_foreach(head, &tp->list_threads) {
        th = mk_list_entry(head, struct flb_tp_thread, _head);
        th_ins = th->params.data;
        if (th->status == FLB_THREAD_POOL_RUNNING) {
            pthread_join(th->tid, NULL);
            th->status = FLB_THREAD_POOL_STOPPED;
        }
        else {
            output_thread_unstarted_destroy(th_ins);
        }

        output_thread_dispatch_discard_all(th_ins);
        pthread_mutex_destroy(&th_ins->dispatch_mutex);
        pthread_mutex_destroy(&th_ins->flush_mutex);
        flb_free(th_ins);
        th->params.data = NULL;
    }

    /* Release fallback dispatch ownership before the output instance is freed. */
    flb_output_thread_result_fallback_remove(ins);

    flb_tp_destroy(ins->tp);
    ins->tp = NULL;
}

int flb_output_thread_pool_start(struct flb_output_instance *ins)
{
    struct flb_tp *tp = ins->tp;

    flb_tp_thread_start_all(tp);
    return 0;
}
