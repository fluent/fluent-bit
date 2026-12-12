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

#include <monkey/mk_core.h>
#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_io.h>
#include <fluent-bit/flb_str.h>
#include <fluent-bit/flb_slist.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_engine.h>
#include <fluent-bit/tls/flb_tls.h>
#include <fluent-bit/flb_downstream.h>
#include <fluent-bit/flb_connection.h>
#include <fluent-bit/flb_config_map.h>
#include <fluent-bit/flb_coro.h>
#include <fluent-bit/flb_thread_storage.h>

static inline int prepare_destroy_conn_safe(struct flb_connection *connection);
static void resume_pending_event_coroutines(struct flb_downstream *stream);

static void flb_downstream_conn_event_coro_terminate(struct flb_coro *coro)
{
    while (FLB_TRUE) {
        flb_coro_yield(coro, FLB_FALSE);
    }
}

static void flb_downstream_conn_event_loop(struct flb_connection *connection,
                                           struct flb_coro *coro)
{
    while (FLB_TRUE) {
        flb_coro_yield(coro, FLB_FALSE);

        connection->busy_flag = FLB_TRUE;
        connection->event_callback(connection);

        connection->busy_flag = FLB_FALSE;

        /*
         * A pause or shutdown can be requested recursively while ingestion
         * is still using the plugin wrapper. Defer the drop notification
         * until the complete callback has unwound.
         */
        if (connection->event_release_pending == FLB_TRUE) {
            connection->event_release_pending = FLB_FALSE;
            prepare_destroy_conn_safe(connection);
        }

        if (connection->fd == FLB_INVALID_SOCKET) {
            connection->coroutine = NULL;
        }
        else {
            connection->coroutine = coro;
        }
    }
}

/*
 * Tell whether the event coroutine of a connection has to give the event loop
 * a turn before it invokes the event callback again.
 *
 * A callback that finds data available never suspends, so a peer that keeps
 * the socket readable would keep the coroutine running and nothing else that
 * is served by the same event loop would make progress. Every resume grants
 * the coroutine a budget of callback invocations, once it is used the
 * coroutine suspends and it is resumed by the read event of the connection,
 * which the event loop reports again for as long as the socket has data.
 *
 * A positive callback result is the number of bytes it consumed, a large read
 * is accounted as several invocations.
 *
 * The data left in the socket is not touched, so nothing is lost or
 * reordered. The only data that would not raise a read event is what the TLS
 * session has already decrypted, in that case the callback is invoked again.
 */
static int downstream_conn_event_budget_exhausted(
    struct flb_connection *connection,
    int result)
{
    int cost;

    cost = 1;
    if (result > FLB_DOWNSTREAM_EVENT_BUDGET_SIZE) {
        cost = result / FLB_DOWNSTREAM_EVENT_BUDGET_SIZE;
    }

    if (connection->event_budget > cost) {
        connection->event_budget -= cost;

        return FLB_FALSE;
    }

    connection->event_budget = 0;

    /* without a registered read event nothing would resume the coroutine */
    if (!MK_EVENT_IS_REGISTERED((&connection->event)) ||
        (connection->event_registration_mask & MK_EVENT_READ) == 0) {
        return FLB_FALSE;
    }

#ifdef FLB_HAVE_TLS
    if (connection->tls_session != NULL &&
        flb_tls_session_pending(connection->tls_session) > 0) {
        return FLB_FALSE;
    }
#endif

    return FLB_TRUE;
}

static void flb_downstream_conn_async_event_loop(
    struct flb_connection *connection,
    struct flb_coro *coro)
{
    int result;

    while (FLB_TRUE) {
        connection->busy_flag = FLB_TRUE;
        result = connection->event_callback(connection);
        connection->busy_flag = FLB_FALSE;

        if (connection->event_release_pending == FLB_TRUE) {
            connection->event_release_pending = FLB_FALSE;
            prepare_destroy_conn_safe(connection);
        }

        if (connection->fd == FLB_INVALID_SOCKET) {
            connection->coroutine = NULL;
            flb_downstream_conn_event_coro_terminate(coro);
        }

        connection->coroutine = coro;

        if (downstream_conn_event_budget_exhausted(connection,
                                                   result) == FLB_TRUE) {
            flb_coro_yield(coro, FLB_FALSE);

            /* the connection can be released while the coroutine waits */
            if (connection->fd == FLB_INVALID_SOCKET) {
                connection->coroutine = NULL;
                flb_downstream_conn_event_coro_terminate(coro);
            }
        }
    }
}

static void flb_downstream_conn_event_coro(void)
{
    struct flb_coro *coro;
    struct flb_connection *connection;

    coro = flb_coro_get();
    connection = coro->data;

    flb_downstream_conn_event_loop(connection, coro);
}

/* Complete the setup of a socket that was accepted outside this coroutine */
static int downstream_conn_adopted_setup(struct flb_connection *connection,
                                         struct flb_coro *coro)
{
#ifdef FLB_HAVE_TLS
    if (flb_stream_is_secure(connection->stream) &&
        connection->stream->tls_context != NULL) {
        return flb_tls_session_create(connection->stream->tls_context,
                                      connection, coro);
    }
#else
    (void) connection;
    (void) coro;
#endif

    return 0;
}

static void flb_downstream_conn_accept_event_coro(void)
{
    int result;
    struct flb_coro *coro;
    struct flb_connection *connection;

    coro = flb_coro_get();
    connection = coro->data;

    flb_connection_reset_connection_timeout(connection);
    if (connection->fd == FLB_INVALID_SOCKET) {
        result = flb_io_net_accept(connection, coro);
    }
    else {
        /* the socket was accepted by another worker and handed over */
        result = downstream_conn_adopted_setup(connection, coro);
    }
    flb_connection_unset_connection_timeout(connection);

    if (result == 0 &&
        connection->event_release_pending == FLB_FALSE &&
        connection->downstream->paused == FLB_FALSE) {
        result = connection->accept_callback(
                     connection,
                     connection->accept_callback_data);
    }

    if (result == 0 &&
        connection->event_release_pending == FLB_FALSE &&
        connection->fd != FLB_INVALID_SOCKET) {
        flb_connection_reset_io_timeout(connection);

        result = mk_event_add(connection->evl,
                              connection->fd,
                              FLB_ENGINE_EV_THREAD,
                              connection->event_registration_mask,
                              &connection->event);
    }

    connection->busy_flag = FLB_FALSE;

    if (result != 0 ||
        connection->event_release_pending == FLB_TRUE ||
        connection->fd == FLB_INVALID_SOCKET) {
        connection->event_release_pending = FLB_FALSE;
        prepare_destroy_conn_safe(connection);
        connection->coroutine = NULL;
        flb_downstream_conn_event_coro_terminate(coro);
    }

    /*
     * Async connection callbacks own their read wait. Run them continuously
     * so TLS application data buffered during a handshake is consumed without
     * requiring another kernel readiness edge.
     */
    flb_downstream_conn_async_event_loop(connection, coro);
}

#define FLB_DOWNSTREAM_PRESSURE_IDLE_SECONDS 60

/* Config map for Downstream networking setup */
struct flb_config_map downstream_net[] = {
    {
     FLB_CONFIG_MAP_BOOL, "net.share_port", "false",
     0, FLB_TRUE, offsetof(struct flb_net_setup, share_port),
     "Allow multiple plugins to bind to the same port"
    },

    {
     FLB_CONFIG_MAP_INT, "net.backlog", STR(FLB_NETWORK_DEFAULT_BACKLOG_SIZE),
     0, FLB_TRUE, offsetof(struct flb_net_setup, backlog),
     "Set the backlog size for listening sockets"
    },

    {
     FLB_CONFIG_MAP_TIME, "net.io_timeout", "600s",
     0, FLB_TRUE, offsetof(struct flb_net_setup, io_timeout),
     "Set maximum time a connection can stay idle"
    },

    {
     FLB_CONFIG_MAP_INT, "net.max_connections", "64",
     0, FLB_TRUE, offsetof(struct flb_net_setup, max_connections),
     "Set maximum connections per stream listener (0 disables the limit). Above half the limit, "
     "recycle the longest-idle connection per sweep after 60 seconds idle when I/O timeouts are enabled."
    },

    {
     FLB_CONFIG_MAP_TIME, "net.accept_timeout", "10s",
     0, FLB_TRUE, offsetof(struct flb_net_setup, accept_timeout),
     "Set maximum time allowed to establish an incoming connection, this time "
     "includes the TLS handshake"
    },

    {
     FLB_CONFIG_MAP_BOOL, "net.accept_timeout_log_error", "true",
     0, FLB_TRUE, offsetof(struct flb_net_setup, accept_timeout_log_error),
     "On client accept timeout, specify if it should log an error. When "
     "disabled, the timeout is logged as a debug message"
    },

    {
     FLB_CONFIG_MAP_BOOL, "net.keepalive", "true",
     0, FLB_TRUE, offsetof(struct flb_net_setup, keepalive),
     "Enable or disable Keepalive support"
    },

    /* EOF */
    {0}
};

/* Enable thread-safe mode for downstream connection */
void flb_downstream_thread_safe(struct flb_downstream *stream)
{
    flb_stream_enable_thread_safety(&stream->base);
}

struct mk_list *flb_downstream_get_config_map(struct flb_config *config)
{
    return flb_config_map_create(config, downstream_net);
}

/* Initialize any downstream environment context */
void flb_downstream_init()
{
    /* There's nothing to do here yet */
}

int flb_downstream_setup(struct flb_downstream *stream,
                         int transport, int flags,
                         const char *host,
                         unsigned short int port,
                         struct flb_tls *tls,
                         struct flb_config *config,
                         struct flb_net_setup *net_setup)
{
    char port_string[8];

    flb_stream_setup(&stream->base,
                     FLB_DOWNSTREAM,
                     transport,
                     flags,
                     tls,
                     config,
                     net_setup);

    stream->server_fd = FLB_INVALID_SOCKET;
    stream->last_wakeup_warning = 0;
    stream->host = flb_strdup(host);
    stream->port = port;

    if (stream->host == NULL) {
        return -1;
    }

    /* map the net_setup config map coming from the caller */
    stream->net_setup = net_setup;

    mk_list_init(&stream->busy_queue);
    mk_list_init(&stream->destroy_queue);

    snprintf(port_string, sizeof(port_string), "%u", port);

    if (transport == FLB_TRANSPORT_TCP) {
        stream->server_fd = flb_net_server(port_string, host,
                                           net_setup->backlog,
                                           net_setup->share_port);
    }
    else if (transport == FLB_TRANSPORT_UDP) {
        stream->server_fd = flb_net_server_udp(port_string, host, net_setup->share_port);
    }
    else if (transport == FLB_TRANSPORT_UNIX_STREAM) {
        stream->server_fd = flb_net_server_unix(host,
                                                FLB_TRUE,
                                                net_setup->backlog,
                                                net_setup->share_port);
    }
    else if (transport == FLB_TRANSPORT_UNIX_DGRAM) {
        stream->server_fd = flb_net_server_unix(host,
                                                FLB_FALSE,
                                                net_setup->backlog,
                                                net_setup->share_port);
    }

    if (stream->server_fd != -1) {
        flb_debug("[downstream] listening on %s:%s", host, port_string);
    }
    else {
        flb_error("[downstream] could not bind address %s:%s. Aborting",
                  host, port_string);

        return -2;
    }

    if (config != NULL) {
        /*
         * flb_downstream_setup can be called concurrently by multiple HTTP
         * server worker threads, so we must protect the shared list.
         * Since there is no explicit mutex for downstreams, and we only
         * do this at startup, we will just lock the collectors_mutex as
         * a workaround to prevent the data race on aarch64.
         */
        pthread_mutex_lock(&config->collectors_mutex);
        mk_list_add(&stream->base._head, &config->downstreams);
        pthread_mutex_unlock(&config->collectors_mutex);
    }

    return 0;
}

/* Creates a new downstream context */
struct flb_downstream *flb_downstream_create(int transport, int flags,
                                             const char *host,
                                             unsigned short int port,
                                             struct flb_tls *tls,
                                             struct flb_config *config,
                                             struct flb_net_setup *net_setup)
{
    struct flb_downstream *stream;
    int                    result;

    stream = flb_calloc(1, sizeof(struct flb_downstream));

    if (stream == NULL) {
        flb_errno();
    }
    else {
        stream->base.dynamically_allocated = FLB_TRUE;

        result = flb_downstream_setup(stream,
                                      transport, flags,
                                      host, port,
                                      tls,
                                      config,
                                      net_setup);

        if (result != 0) {
            flb_downstream_destroy(stream);

            stream = NULL;
        }
    }

    return stream;
}

/*
 * This function moves the 'downstream connection' into the queue to be
 * destroyed. Note that the caller is responsible to validate and check
 * required mutex if this is being used in multi-worker mode.
 */
static int prepare_destroy_conn(struct flb_connection *connection)
{
    flb_trace("[downstream] destroy connection #%i to %s",
              connection->fd, flb_connection_get_remote_address(connection));

    if (connection->drop_notification_callback != NULL) {
        connection->drop_notification_callback(connection);
    }

    if (MK_EVENT_IS_REGISTERED((&connection->event))) {
        mk_event_del(connection->evl, &connection->event);
    }

    /* This should be != -1 to cover those use cases where stdin, stdout
     * and stderr are closed.
     */

    if (connection->fd != FLB_INVALID_SOCKET) {
#ifdef FLB_HAVE_TLS
        if (connection->tls_session != NULL) {
            flb_tls_session_invalidate(connection->tls_session);
        }
#endif
        flb_socket_close(connection->fd);

        connection->fd = FLB_INVALID_SOCKET;
        connection->event.fd = FLB_INVALID_SOCKET;
    }

    /* remove connection from the queue */
    mk_list_del(&connection->_head);

    /* Add node to destroy queue */
    mk_list_add(&connection->_head, &connection->downstream->destroy_queue);

    /*
     * note: the connection context is destroyed by the engine once all events
     * have been processed.
     */
    return 0;
}

/* 'safe' version of prepare_destroy_conn. It set locks if necessary */
static inline int prepare_destroy_conn_safe(struct flb_connection *connection)
{
    int result;

    /* This used to not wait for the lock in thread safe mode but it makes
     * no sense so I'm changing it (08/28/22) leo
     */

    flb_stream_acquire_lock(connection->stream, FLB_TRUE);

    result = prepare_destroy_conn(connection);

    flb_stream_release_lock(connection->stream);

    return result;
}

static void shutdown_connection(struct flb_connection *connection)
{
    if (connection->fd != FLB_INVALID_SOCKET &&
        connection->shutdown_flag == FLB_FALSE) {
        shutdown(connection->fd, SHUT_RDWR);
        connection->shutdown_flag = FLB_TRUE;
    }
}

static int wake_event_coroutine(struct flb_connection *connection, int error)
{
    int ret;

    connection->net_error = error;
    connection->event_wakeup_pending = FLB_TRUE;
    shutdown_connection(connection);

    /* Thread-owned streams are resumed directly after their lock is released. */
    if (flb_stream_is_thread_safe(connection->stream)) {
        return 0;
    }

    if (!MK_EVENT_IS_REGISTERED((&connection->event))) {
        return 0;
    }

    ret = mk_event_inject(connection->evl,
                          &connection->event,
                          connection->event.mask,
                          FLB_TRUE);
    if (ret == -1 && connection->downstream->last_wakeup_warning != time(NULL)) {
        connection->downstream->last_wakeup_warning = time(NULL);
        flb_warn("[downstream] could not inject wake-up event for connection #%i",
                 connection->fd);
    }

    return ret;
}

static int destroy_conn(struct flb_connection *connection, int force)
{
    /*
     * Normal sweeps defer destruction while a callback or injected event can
     * still reference the connection. Terminal downstream teardown owns the
     * event loop and coroutine stacks, so it must release them immediately.
     */
    if (force == FLB_FALSE &&
        (connection->busy_flag ||
         !mk_list_entry_is_orphan(&connection->event._priority_head))) {
        return 0;
    }

    if (connection->event_coroutine != NULL) {
        flb_trace("[downstream] destroy event coroutine for connection #%i",
                  connection->fd);
        flb_coro_destroy(connection->event_coroutine);
        connection->event_coroutine = NULL;
        connection->coroutine = NULL;
    }

#ifdef FLB_HAVE_TLS
    if (connection->tls_session != NULL) {
        flb_tls_session_destroy(connection->tls_session);
    }
#endif

    mk_list_del(&connection->_head);

    flb_connection_destroy(connection);

    return 0;
}

struct flb_connection *flb_downstream_conn_get(struct flb_downstream *stream)
{
    flb_sockfd_t           connection_fd;
    struct flb_connection *connection;
    int                    transport;
    struct flb_coro       *coroutine;
    int                    result;
    int                    limit_reached;

    transport = stream->base.transport;

    if (stream->paused) {
        if (transport != FLB_TRANSPORT_UDP &&
            transport != FLB_TRANSPORT_UNIX_DGRAM) {
            connection_fd = flb_net_accept(stream->server_fd);
            if (connection_fd >= 0) {
                flb_socket_close(connection_fd);
            }
        }

        return NULL;
    }

    if (transport == FLB_TRANSPORT_UDP ||
        transport == FLB_TRANSPORT_UNIX_DGRAM ) {
        if (stream->dgram_connection != NULL) {
            return stream->dgram_connection;
        }

        connection_fd = stream->server_fd;
    }
    else {
        /*
         * A stream listener that already holds its maximum number of
         * connections takes the new client out of the backlog and closes it,
         * the same way the event based accept path does.
         */
        flb_stream_acquire_lock(&stream->base, FLB_TRUE);
        limit_reached = (stream->net_setup->max_connections > 0 &&
                         mk_list_size(&stream->busy_queue) >=
                         stream->net_setup->max_connections);
        flb_stream_release_lock(&stream->base);

        if (limit_reached) {
            connection_fd = flb_net_accept(stream->server_fd);
            if (connection_fd >= 0) {
                flb_socket_close(connection_fd);
            }

            return NULL;
        }

        connection_fd = FLB_INVALID_SOCKET;
    }

    if (flb_downstream_is_async(stream)) {
        coroutine = flb_coro_get();
    }
    else {
        coroutine = NULL;
    }

    connection = flb_connection_create(connection_fd,
                                       FLB_DOWNSTREAM_CONNECTION,
                                       (void *) stream,
                                       flb_engine_evl_get(),
                                       coroutine);

    if (connection == NULL) {
        return NULL;
    }

    connection->busy_flag = FLB_TRUE;

    flb_stream_acquire_lock(&stream->base, FLB_TRUE);

    /* Link new connection to the busy queue */
    mk_list_add(&connection->_head, &stream->busy_queue);

    flb_stream_release_lock(&stream->base);

    if (transport != FLB_TRANSPORT_UDP &&
        transport != FLB_TRANSPORT_UNIX_DGRAM ) {
        flb_connection_reset_connection_timeout(connection);

        result = flb_io_net_accept(connection, coroutine);

        if (result != 0) {
            flb_connection_reset_connection_timeout(connection);

            flb_debug("[downstream] connection #%i failed",
                      connection->fd);

            prepare_destroy_conn_safe(connection);

            connection->busy_flag = FLB_FALSE;

            return NULL;
        }

        flb_connection_unset_connection_timeout(connection);
    }

    connection->busy_flag = FLB_FALSE;

    flb_connection_reset_io_timeout(connection);

    if (transport == FLB_TRANSPORT_UDP ||
        transport == FLB_TRANSPORT_UNIX_DGRAM) {
        if (stream->dgram_connection == NULL) {
            stream->dgram_connection = connection;
        }
    }

    return connection;
}

void flb_downstream_pause(struct flb_downstream *stream)
{
    if (stream) {
        stream->paused = FLB_TRUE;
    }
}

void flb_downstream_resume(struct flb_downstream *stream)
{
    if (stream) {
        stream->paused = FLB_FALSE;
    }
}

void flb_downstream_destroy(struct flb_downstream *stream)
{
    struct flb_connection *connection;
    struct mk_list        *head;
    struct mk_list        *tmp;

    if (stream != NULL) {
        mk_list_foreach_safe(head, tmp, &stream->busy_queue) {
            connection = mk_list_entry(head, struct flb_connection, _head);

            prepare_destroy_conn(connection);
        }

        mk_list_foreach_safe(head, tmp, &stream->destroy_queue) {
            connection = mk_list_entry(head, struct flb_connection, _head);

            /* No event may retain a connection after terminal cleanup. */
            if (!mk_list_entry_is_orphan(&connection->event._priority_head)) {
                mk_list_del(&connection->event._priority_head);
            }

            /*
             * This is the terminal cleanup: no later sweep will run, so
             * busy connections must be released immediately. This also
             * covers accepts parked in a plugin coroutine (no event
             * coroutine attached) whose connection memory would
             * otherwise leak; the descriptors themselves were already
             * closed by prepare_destroy_conn().
             */
            destroy_conn(connection, FLB_TRUE);
        }

        /* If the simulated UDP connection reference is set then
         * it means that connection was already cleaned up by the
         * preceding code which means server_fd holds a socket
         * reference that has already been closed and we need to
         * honor that.
         */

        if (stream->dgram_connection != NULL) {
            stream->dgram_connection = NULL;
            stream->server_fd = FLB_INVALID_SOCKET;
        }

        if (stream->host != NULL) {
            flb_free(stream->host);
        }

        if (stream->server_fd != FLB_INVALID_SOCKET) {
            flb_socket_close(stream->server_fd);
        }

        if (stream->base.config != NULL) {
            pthread_mutex_lock(&stream->base.config->collectors_mutex);
        }

        if (mk_list_entry_orphan(&stream->base._head) == 0) {
            mk_list_del(&stream->base._head);
        }

        if (stream->base.config != NULL) {
            pthread_mutex_unlock(&stream->base.config->collectors_mutex);
        }

        if (stream->base.dynamically_allocated) {
            flb_free(stream);
        }
    }
}

int flb_downstream_conn_release(struct flb_connection *connection)
{
    int ret;
    int resume;

    resume = FLB_FALSE;
    flb_stream_acquire_lock(connection->stream, FLB_TRUE);

    if (connection->event_coroutine != NULL &&
        connection->busy_flag == FLB_TRUE) {
        connection->event_release_pending = FLB_TRUE;

        if (flb_coro_get() != connection->event_coroutine) {
            wake_event_coroutine(connection, ECANCELED);

            /* an active parent callback resumes the coroutine on return */
            if (connection->event_parent_active == FLB_FALSE) {
                resume = flb_stream_is_thread_safe(connection->stream);
            }
        }

        ret = FLB_DOWNSTREAM_CONN_DEFERRED;
    }
    else {
        prepare_destroy_conn(connection);
        ret = FLB_DOWNSTREAM_CONN_RELEASED;
    }

    flb_stream_release_lock(connection->stream);

    if (resume == FLB_TRUE) {
        flb_downstream_conn_event_resume(connection);
    }

    return ret;
}

int flb_downstream_conn_release_all(struct flb_downstream *stream)
{
    struct flb_connection *connection;
    struct mk_list *head;
    struct mk_list *tmp;

    if (stream == NULL) {
        return -1;
    }

    flb_stream_acquire_lock(&stream->base, FLB_TRUE);

    mk_list_foreach_safe(head, tmp, &stream->busy_queue) {
        connection = mk_list_entry(head, struct flb_connection, _head);

        if (connection->event_coroutine != NULL &&
            connection->busy_flag == FLB_TRUE) {
            connection->event_release_pending = FLB_TRUE;

            if (flb_coro_get() != connection->event_coroutine) {
                wake_event_coroutine(connection, ECANCELED);
            }
        }
        else {
            prepare_destroy_conn(connection);
        }
    }

    flb_stream_release_lock(&stream->base);

    if (flb_stream_is_thread_safe(&stream->base)) {
        resume_pending_event_coroutines(stream);
    }

    return 0;
}

/*
 * Start the accept coroutine of a connection. With an invalid 'fd' the
 * coroutine accepts from the listener, otherwise it adopts 'fd'. An adopted
 * socket is owned by the connection once this function is entered.
 */
static int downstream_conn_event_start(
        struct flb_downstream *stream,
        flb_sockfd_t fd,
        flb_connection_accept_callback accept_callback,
        void *accept_callback_data,
        flb_connection_event_callback event_callback,
        int mask)
{
    int ret;
    size_t stack_size;
    flb_sockfd_t connection_fd;
    struct flb_coro *coro;
    struct flb_connection *connection;
    struct flb_config *config;

    if (stream == NULL || accept_callback == NULL || event_callback == NULL ||
        (mask & (MK_EVENT_READ | MK_EVENT_WRITE)) == 0 ||
        (stream->base.transport != FLB_TRANSPORT_TCP &&
         stream->base.transport != FLB_TRANSPORT_UNIX_STREAM)) {
        if (fd != FLB_INVALID_SOCKET) {
            flb_socket_close(fd);
        }
        return -1;
    }

    if (stream->paused == FLB_TRUE) {
        if (fd != FLB_INVALID_SOCKET) {
            flb_socket_close(fd);
            return 0;
        }

        connection_fd = flb_net_accept(stream->server_fd);
        if (connection_fd >= 0) {
            flb_socket_close(connection_fd);

            return 0;
        }

        return -1;
    }

    config = stream->base.config;
    if (config == NULL || flb_downstream_is_async(stream) == FLB_FALSE) {
        if (fd != FLB_INVALID_SOCKET) {
            flb_socket_close(fd);
        }
        return -1;
    }

    flb_stream_acquire_lock(&stream->base, FLB_TRUE);
    if (stream->net_setup->max_connections > 0 &&
        mk_list_size(&stream->busy_queue) >= stream->net_setup->max_connections) {
        flb_stream_release_lock(&stream->base);

        if (fd == FLB_INVALID_SOCKET) {
            fd = flb_net_accept(stream->server_fd);
        }
        if (fd != FLB_INVALID_SOCKET) {
            flb_socket_close(fd);
        }

        return 0;
    }
    connection = flb_connection_create(fd,
                                       FLB_DOWNSTREAM_CONNECTION,
                                       stream,
                                       flb_engine_evl_get(),
                                       NULL);
    if (connection == NULL) {
        if (fd != FLB_INVALID_SOCKET) {
            flb_socket_close(fd);
        }
        flb_stream_release_lock(&stream->base);
        return -1;
    }

    coro = flb_coro_create(connection);
    if (coro == NULL) {
        if (fd != FLB_INVALID_SOCKET) {
            flb_socket_close(fd);
        }
        flb_connection_destroy(connection);
        flb_stream_release_lock(&stream->base);
        return -1;
    }

    coro->caller = co_active();
    coro->callee = co_create(config->coro_stack_size,
                             flb_downstream_conn_accept_event_coro,
                             &stack_size);
    if (coro->callee == NULL) {
        flb_coro_destroy(coro);
        if (fd != FLB_INVALID_SOCKET) {
            flb_socket_close(fd);
        }
        flb_connection_destroy(connection);
        flb_stream_release_lock(&stream->base);
        return -1;
    }

#ifdef FLB_HAVE_VALGRIND
    coro->valgrind_stack_id = VALGRIND_STACK_REGISTER(
                                  coro->callee,
                                  ((char *) coro->callee) + stack_size);
#endif

    connection->accept_callback = accept_callback;
    connection->accept_callback_data = accept_callback_data;
    connection->event_callback = event_callback;
    connection->event_registration_mask = mask;
    connection->event_coroutine = coro;
    connection->coroutine = coro;
    connection->busy_flag = FLB_TRUE;
    flb_connection_enable_flags(connection, FLB_IO_ASYNC);

    mk_list_add(&connection->_head, &stream->busy_queue);
    flb_stream_release_lock(&stream->base);

    flb_downstream_conn_event_resume(connection);

    ret = 0;
    if (connection->fd == FLB_INVALID_SOCKET &&
        connection->coroutine == NULL) {
        ret = -1;
    }

    return ret;
}

int flb_downstream_conn_event_accept(
        struct flb_downstream *stream,
        flb_connection_accept_callback accept_callback,
        void *accept_callback_data,
        flb_connection_event_callback event_callback,
        int mask)
{
    return downstream_conn_event_start(stream, FLB_INVALID_SOCKET,
                                       accept_callback, accept_callback_data,
                                       event_callback, mask);
}

int flb_downstream_conn_event_adopt(
        struct flb_downstream *stream,
        flb_sockfd_t fd,
        flb_connection_accept_callback accept_callback,
        void *accept_callback_data,
        flb_connection_event_callback event_callback,
        int mask)
{
    if (fd == FLB_INVALID_SOCKET) {
        return -1;
    }

    return downstream_conn_event_start(stream, fd,
                                       accept_callback, accept_callback_data,
                                       event_callback, mask);
}

int flb_downstream_conn_event_register(struct flb_connection *connection,
                                       flb_connection_event_callback callback,
                                       int mask)
{
    int ret;
    size_t stack_size;
    struct flb_coro *coro;
    struct flb_config *config;

    if (connection == NULL || callback == NULL ||
        (mask & (MK_EVENT_READ | MK_EVENT_WRITE)) == 0 ||
        connection->type != FLB_DOWNSTREAM_CONNECTION) {
        return -1;
    }

    if (connection->stream->transport != FLB_TRANSPORT_TCP &&
        connection->stream->transport != FLB_TRANSPORT_UNIX_STREAM) {
        return -1;
    }

    config = connection->stream->config;
    if (config == NULL || connection->event_coroutine != NULL) {
        return -1;
    }

    coro = flb_coro_create(connection);
    if (coro == NULL) {
        return -1;
    }

    coro->caller = co_active();
    coro->callee = co_create(config->coro_stack_size,
                             flb_downstream_conn_event_coro,
                             &stack_size);
    if (coro->callee == NULL) {
        flb_coro_destroy(coro);
        return -1;
    }

#ifdef FLB_HAVE_VALGRIND
    coro->valgrind_stack_id = VALGRIND_STACK_REGISTER(
                                  coro->callee,
                                  ((char *) coro->callee) + stack_size);
#endif

    connection->event_coroutine = coro;
    connection->event_callback = callback;
    connection->coroutine = coro;
    flb_connection_enable_flags(connection, FLB_IO_ASYNC);

    flb_trace("[downstream] register event coroutine for connection #%i",
              connection->fd);

    flb_downstream_conn_event_resume(connection);

    ret = mk_event_add(connection->evl,
                       connection->fd,
                       FLB_ENGINE_EV_THREAD,
                       mask,
                       &connection->event);
    if (ret == -1) {
        flb_connection_disable_flags(connection, FLB_IO_ASYNC);
        connection->event_callback = NULL;
        connection->event_coroutine = NULL;
        connection->coroutine = NULL;
        flb_coro_destroy(coro);
        return -1;
    }

    return 0;
}

int flb_downstream_conn_event_call_parent(
        struct flb_connection *connection,
        flb_connection_event_callback callback,
        void *callback_data)
{
    struct flb_coro *coro;

    if (connection == NULL || callback == NULL) {
        return -1;
    }

    coro = flb_coro_get();
    if (coro == NULL || coro != connection->event_coroutine) {
        return callback(callback_data);
    }

    if (connection->event_parent_callback != NULL) {
        return -1;
    }

    connection->event_parent_callback = callback;
    connection->event_parent_callback_data = callback_data;
    flb_coro_yield(coro, FLB_FALSE);

    return connection->event_parent_callback_result;
}

void flb_downstream_conn_event_resume(struct flb_connection *connection)
{
    int result;
    void *callback_data;
    flb_connection_event_callback callback;
    struct flb_coro *previous_coro;

    previous_coro = flb_coro_get();
    connection->event_wakeup_pending = FLB_FALSE;
    connection->event_budget = FLB_DOWNSTREAM_EVENT_BUDGET;

    while (connection->event_coroutine != NULL) {
        flb_coro_resume(connection->event_coroutine);
        flb_coro_set(previous_coro);

        callback = connection->event_parent_callback;
        if (callback == NULL) {
            break;
        }

        callback_data = connection->event_parent_callback_data;
        connection->event_parent_callback = NULL;
        connection->event_parent_callback_data = NULL;

        /*
         * The callback runs on this stack while the event coroutine is
         * suspended in flb_downstream_conn_event_call_parent() and it can
         * request the release of this connection (e.g. a pause triggered by
         * ingestion). The coroutine must not be resumed until the callback
         * returns, otherwise the plugin wrapper it uses could be dropped.
         */
        connection->event_parent_active = FLB_TRUE;
        result = callback(callback_data);
        connection->event_parent_active = FLB_FALSE;
        connection->event_parent_callback_result = result;
        connection->event_wakeup_pending = FLB_FALSE;
    }

    flb_coro_set(previous_coro);
}

static void resume_pending_event_coroutines(struct flb_downstream *stream)
{
    struct flb_connection *connection;
    struct mk_list *head;

    while (FLB_TRUE) {
        connection = NULL;

        flb_stream_acquire_lock(&stream->base, FLB_TRUE);

        mk_list_foreach(head, &stream->busy_queue) {
            connection = mk_list_entry(head, struct flb_connection, _head);

            /* an active parent callback resumes the coroutine on return */
            if (connection->event_coroutine != NULL &&
                connection->event_parent_active == FLB_FALSE &&
                connection->event_wakeup_pending == FLB_TRUE) {
                connection->event_wakeup_pending = FLB_FALSE;
                break;
            }

            connection = NULL;
        }

        flb_stream_release_lock(&stream->base);

        if (connection == NULL) {
            break;
        }

        flb_downstream_conn_event_resume(connection);
    }
}

int flb_downstream_conn_timeouts_stream(struct flb_downstream *stream)
{
    int                    elapsed_time;
    struct flb_connection *connection;
    const char            *reason;
    const char            *remote_address;
    struct mk_list        *s_head;
    int                    drop;
    int                    inject;
    int                    log_error;
    struct mk_list        *tmp;
    time_t                 now;
    int                    active = 0;
    int                    limit = stream->base.net.max_connections;
    struct flb_connection *oldest = NULL;

    now = time(NULL);

    if (stream->base.transport == FLB_TRANSPORT_UDP ||
        stream->base.transport == FLB_TRANSPORT_UNIX_DGRAM) {
        return 0;
    }

    flb_stream_acquire_lock(&stream->base, FLB_TRUE);

    /* Iterate every busy connection */
    mk_list_foreach_safe(s_head, tmp, &stream->busy_queue) {
        connection = mk_list_entry(s_head, struct flb_connection, _head);

        drop = FLB_FALSE;
        log_error = FLB_TRUE;

        /* Connect timeouts */
        if (connection->net->accept_timeout > 0 &&
            connection->ts_connect_timeout > 0 &&
            connection->ts_connect_timeout <= now) {
            drop = FLB_TRUE;
            reason = "connection timeout";
            elapsed_time = connection->net->accept_timeout;
            log_error = connection->net->accept_timeout_log_error;
        }
        else if (connection->net->io_timeout > 0 &&
                 connection->ts_io_timeout > 0 &&
                 connection->ts_io_timeout <= now) {
            drop = FLB_TRUE;
            reason = "IO timeout";
            elapsed_time = connection->net->io_timeout;
            log_error = connection->net->accept_timeout_log_error &&
                        connection->io_timeout_log_error;
        }

        if (!drop && connection->accept_callback != NULL && connection->net_error == -1 &&
            !connection->event_release_pending && !connection->event_wakeup_pending) {
            active++;
            if (limit > 0 && connection->net->io_timeout > FLB_DOWNSTREAM_PRESSURE_IDLE_SECONDS &&
                connection->ts_io_timeout > 0 && MK_EVENT_IS_REGISTERED((&connection->event)) &&
                connection->ts_io_timeout - connection->net->io_timeout <=
                    now - FLB_DOWNSTREAM_PRESSURE_IDLE_SECONDS &&
                (oldest == NULL || connection->ts_io_timeout < oldest->ts_io_timeout)) {
                oldest = connection;
            }
        }

        if (drop) {
            if (!flb_downstream_is_shutting_down(stream)) {
                remote_address = flb_connection_get_remote_address(connection);

                if (log_error) {
                    flb_error("[downstream] connection #%i from %s timed "
                              "out after %i seconds (%s)",
                              connection->fd,
                              remote_address,
                              elapsed_time,
                              reason);
                }
                else {
                    flb_debug("[downstream] connection #%i from %s timed "
                              "out after %i seconds (%s)",
                              connection->fd,
                              remote_address,
                              elapsed_time,
                              reason);
                }
            }

            if (connection->event_coroutine != NULL &&
                MK_EVENT_IS_REGISTERED((&connection->event))) {
                wake_event_coroutine(connection, ETIMEDOUT);
            }
            else {
                connection->net_error = ETIMEDOUT;
                inject = FLB_FALSE;
                if (connection->event.status != MK_EVENT_NONE) {
                    inject = FLB_TRUE;
                }

                prepare_destroy_conn(connection);
                if (inject == FLB_TRUE) {
                    mk_event_inject(connection->evl,
                                    &connection->event,
                                    connection->event.mask,
                                    FLB_TRUE);
                }
            }
        }
    }

    /* Reclaim gradually so a burst does not disconnect the entire idle pool at once. */
    if (oldest != NULL && active > limit / 2) {
        wake_event_coroutine(oldest, ETIMEDOUT);
    }

    flb_stream_release_lock(&stream->base);

    /*
     * Worker and threaded-input streams own their event loop. Resume timeout
     * wakeups here, after releasing the stream lock, so a maintenance callback
     * cannot leave an injected event to be overwritten by the next wait.
     */
    if (flb_stream_is_thread_safe(&stream->base)) {
        resume_pending_event_coroutines(stream);
    }

    return 0;
}

int flb_downstream_conn_timeouts(struct mk_list *list)
{
    struct flb_downstream *stream;
    struct mk_list        *head;

    /* Iterate all downstream contexts */
    mk_list_foreach(head, list) {
        stream = mk_list_entry(head, struct flb_downstream, base._head);

        flb_downstream_conn_timeouts_stream(stream);
    }

    return 0;
}

int flb_downstream_conn_pending_destroy(struct flb_downstream *stream)
{
    struct flb_connection *connection;
    struct mk_list        *head;
    struct mk_list        *tmp;

    flb_stream_acquire_lock(&stream->base, FLB_TRUE);

    mk_list_foreach_safe(head, tmp, &stream->destroy_queue) {
        connection = mk_list_entry(head, struct flb_connection, _head);

        destroy_conn(connection, FLB_FALSE);
    }

    flb_stream_release_lock(&stream->base);

    return 0;
}

int flb_downstream_conn_pending_destroy_list(struct mk_list *list)
{
    struct flb_downstream *stream;
    struct mk_list        *head;

    /* Iterate all downstream contexts */
    mk_list_foreach(head, list) {
         stream = mk_list_entry(head, struct flb_downstream, base._head);

        flb_downstream_conn_pending_destroy(stream);
    }

    return 0;
}

int flb_downstream_is_async(struct flb_downstream *stream)
{
    return flb_stream_is_async(&stream->base);
}
