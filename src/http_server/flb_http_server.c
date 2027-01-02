/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2015-2022 The Fluent Bit Authors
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

#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_compression.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_engine.h>
#include <fluent-bit/flb_network.h>
#include <fluent-bit/flb_pthread.h>
#include <fluent-bit/flb_downstream_worker.h>
#include <fluent-bit/flb_pipe.h>
#include <fluent-bit/flb_utils.h>
#include <limits.h>
#include <string.h>
#include <stdlib.h>

#include <fluent-bit/http_server/flb_http_server.h>
#include <fluent-bit/http_server/flb_http_server_config_map.h>

#include <fluent-bit/flb_snappy.h>
#include <fluent-bit/flb_gzip.h>
#include <cfl/cfl_atomic.h>

/* PRIVATE */

#define FLB_HTTP_SERVER_ACCEPT_BATCH_SIZE 64

struct flb_http_server_worker_context {
    struct flb_http_server server;
    struct flb_net_setup net_setup;
};

/*
 * Connection balancing between managed workers. Every worker accepts from
 * its own SO_REUSEPORT listener and the kernel spreads connections over
 * those listeners by hash, so a few long-lived connections can pile up on one
 * worker while the others stay idle. The accepting worker therefore hands
 * each new socket to the worker that owns the fewest connections.
 */
struct flb_http_server_handoff {
    struct mk_event         event;          /* must be the first member */
    pthread_mutex_t         lock;
    uint64_t                ready;
    flb_pipefd_t            channel[2];
    flb_sockfd_t           *queue;
    size_t                  queue_length;
    size_t                  queue_size;
    uint64_t                connections;    /* sessions owned by the worker */
    uint64_t                pending;        /* sockets waiting in the queue */
    struct flb_http_server *server;
};

struct flb_http_server_balancer {
    int                             workers;
    uint64_t                        next;
    struct flb_http_server_handoff *slots;
};

static void flb_http_server_runtime_stop(struct flb_http_server *session);

static void flb_http_server_pause_on_event_loop(struct flb_http_server *server);

static void flb_http_server_resume_on_event_loop(struct flb_http_server *server);
static int flb_http_server_running_on_caller_context(
    struct flb_http_server *session)
{
    return session->workers == 1 &&
           session->use_caller_event_loop == FLB_TRUE &&
           session->event_loop != NULL;
}

static const char *flb_http_server_get_alpn_string(struct flb_http_server *session)
{
    if (session == NULL) {
        return NULL;
    }

    if (session->protocol_version == HTTP_PROTOCOL_VERSION_AUTODETECT) {
        return "h2,http/1.1,http/1.0";
    }

    if (session->protocol_version >= HTTP_PROTOCOL_VERSION_20) {
        return "h2";
    }

    if (session->protocol_version == HTTP_PROTOCOL_VERSION_11) {
        return "http/1.1,http/1.0";
    }

    return "http/1.0";
}

static void flb_http_server_connection_drop(struct flb_connection *connection)
{
    struct flb_http_server_session *session;

    if (connection == NULL) {
        return;
    }

    session = connection->user_data;

    if (session != NULL &&
        session->connection == connection) {
        session->connection = NULL;
        session->drop_pending = FLB_FALSE;
        connection->user_data = NULL;

        /* Keep detached sessions off the live list until deferred cleanup. */
        cfl_list_del(&session->_head);
        cfl_list_add(&session->_head, &session->parent->detached_clients);
    }

    connection->drop_notification_callback = NULL;
}

static void flb_http_server_reap_stale_sessions(struct flb_http_server *server)
{
    struct cfl_list                *iterator_backup;
    struct cfl_list                *iterator;
    struct flb_http_server_session *session;

    cfl_list_foreach_safe(iterator,
                          iterator_backup,
                          &server->detached_clients) {
        session = cfl_list_entry(iterator,
                                 struct flb_http_server_session,
                                 _head);

        flb_http_server_session_destroy(session);
    }
}

static void flb_http_server_counter_add(uint64_t *counter, int64_t delta)
{
    uint64_t value;

    while (FLB_TRUE) {
        value = cfl_atomic_load(counter);

        if (delta < 0 && value < (uint64_t) -delta) {
            return;
        }

        if (cfl_atomic_compare_exchange(counter, value, value + delta)) {
            return;
        }
    }
}

/* Charge wire bytes before growing the receive SDS. Keep them charged while
 * the request owns the buffer, including during dispatch on a worker. */
static int http1_buffer_reserve(struct flb_http_server_session *session, size_t length)
{
    struct flb_http_server *server;
    uint64_t used;

    server = session->parent;
    if (server->http1_buffer_counter == NULL) {
        return FLB_TRUE;
    }

    do {
        used = cfl_atomic_load(server->http1_buffer_counter);
        if (used > server->http1_buffer_limit || length > server->http1_buffer_limit - used) {
            return FLB_FALSE;
        }
    } while (!cfl_atomic_compare_exchange(server->http1_buffer_counter, used, used + length));

    session->http1_reserved_bytes += length;
    return FLB_TRUE;
}

static void http1_buffer_release(struct flb_http_server_session *session, size_t remaining)
{
    size_t released;

    if (session->http1_reserved_bytes > remaining) {
        released = session->http1_reserved_bytes - remaining;
        session->http1_reserved_bytes = remaining;
        flb_http_server_counter_add(session->parent->http1_buffer_counter, -(int64_t) released);
    }
}

static int flb_http_server_connection_slot_reserve(struct flb_http_server *server)
{
    uint64_t connection_count;

    if (server->max_connections == 0) {
        return FLB_TRUE;
    }

    while (FLB_TRUE) {
        connection_count = cfl_atomic_load(server->connection_counter);

        if (connection_count >= server->max_connections) {
            return FLB_FALSE;
        }

        if (cfl_atomic_compare_exchange(server->connection_counter,
                                        connection_count,
                                        connection_count + 1)) {
            return FLB_TRUE;
        }
    }
}

static void flb_http_server_connection_slot_release(struct flb_http_server *server)
{
    uint64_t connection_count;

    if (server->max_connections == 0) {
        return;
    }

    while (FLB_TRUE) {
        connection_count = cfl_atomic_load(server->connection_counter);

        if (connection_count == 0) {
            return;
        }

        if (cfl_atomic_compare_exchange(server->connection_counter,
                                        connection_count,
                                        connection_count - 1)) {
            return;
        }
    }
}

static int flb_http_server_apply_options(struct flb_http_server *session,
                                         struct flb_http_server_options *options)
{
    if (session == NULL || options == NULL) {
        return -1;
    }

    session->status = HTTP_SERVER_UNINITIALIZED;
    session->protocol_version = options->protocol_version;
    session->idle_timeout = options->idle_timeout;
    session->flags = options->flags;
    session->request_callback = options->request_callback;
    session->authorization_callback = options->authorization_callback;
    session->user_data = options->user_data;

    session->address = options->address;
    session->port = options->port;
    session->tls_provider = options->tls_provider;
    session->networking_flags = options->networking_flags;
    session->networking_setup = options->networking_setup;
    session->event_loop = options->event_loop;
    session->system_context = options->system_context;

    session->downstream = NULL;
    session->buffer_max_size = options->buffer_max_size;
    session->max_decoded_body_size = options->max_decoded_body_size;
    session->http1_max_header_size = options->http1_max_header_size;
    session->http1_buffer_limit = options->http1_buffer_limit;
    cfl_atomic_store(&session->http1_buffered_bytes, 0);
    session->http1_buffer_counter = &session->http1_buffered_bytes;
    session->buffer_chunk_size = options->buffer_chunk_size;
    session->max_connections = options->max_connections;
    cfl_atomic_store(&session->active_connections, 0);
    if (options->connection_counter != NULL) {
        session->connection_counter = options->connection_counter;
    }
    else {
        session->connection_counter = &session->active_connections;
    }
    session->workers = options->workers;
    session->worker_id = 0;
    session->managed_worker = FLB_FALSE;
    session->use_caller_event_loop = options->use_caller_event_loop;
    session->reuse_port = options->reuse_port;
    session->tls_alpn_configured = FLB_FALSE;
    session->cb_worker_init = options->cb_worker_init;
    session->cb_worker_exit = options->cb_worker_exit;
    session->runtime = NULL;
    session->balancer = NULL;
    session->handoff = NULL;

    cfl_list_init(&session->clients);
    cfl_list_init(&session->detached_clients);

    MK_EVENT_NEW(&session->listener_event);

    session->status = HTTP_SERVER_INITIALIZED;

    return 0;
}

static int flb_http_server_session_read(struct flb_http_server_session *session)
{
    unsigned char *read_buffer;
    size_t sent;
    size_t read_buffer_size;
    ssize_t result;
    const char *busy = "HTTP/1.1 503 Service Unavailable\r\n"
                       "Content-Length: 0\r\n"
                       "Connection: close\r\n\r\n";
    const char *request_too_large = "HTTP/1.1 413 Request Entity Too Large\r\n"
                                    "Content-Length: 0\r\n"
                                    "Connection: close\r\n\r\n";

    read_buffer_size = session->parent->buffer_chunk_size;
    if (read_buffer_size == 0) {
        read_buffer_size = HTTP_SERVER_INITIAL_BUFFER_SIZE;
    }

    /* Limit read-ahead before the HTTP/1 header callback, even when the
     * configured read chunk is large enough for an entire upload. */
    if (session->version <= HTTP_PROTOCOL_VERSION_11 && !session->http1.headers_complete &&
        session->parent->authorization_callback != NULL &&
        read_buffer_size > HTTP_SERVER_DEFAULT_HTTP1_MAX_HEADER_SIZE) {
        read_buffer_size = HTTP_SERVER_DEFAULT_HTTP1_MAX_HEADER_SIZE;
    }

    if (session->read_buffer_size < read_buffer_size) {
        read_buffer = flb_realloc(session->read_buffer, read_buffer_size);
        if (read_buffer == NULL) {
            flb_errno();
            return -1;
        }
        session->read_buffer = read_buffer;
        session->read_buffer_size = read_buffer_size;
    }

    result = flb_io_net_read(session->connection,
                             (void *) session->read_buffer,
                             read_buffer_size);

    if (result <= 0) {
        return -1;
    }

    /* A timeout is an error until the newly received request is fully drained. */
    session->connection->io_timeout_log_error = FLB_TRUE;

    result = (ssize_t) flb_http_server_session_ingest(session,
                                                      session->read_buffer,
                                                      result);

    if (result == HTTP_SERVER_BUFFER_BUDGET_EXCEEDED) {
        flb_io_net_write(session->connection, (void *) busy, strlen(busy), &sent);
        return -1;
    }
    if (result == HTTP_SERVER_BUFFER_LIMIT_EXCEEDED) {
        flb_io_net_write(session->connection,
                         (void *) request_too_large,
                         strlen(request_too_large),
                         &sent);
        return -1;
    }
    else if (result < 0) {
        return -1;
    }

    return 0;
}

static int flb_http_server_session_write(struct flb_http_server_session *session)
{
    size_t data_length;
    size_t data_sent;
    int    result;

    if (session == NULL) {
        return -1;
    }

    if (session->outgoing_data == NULL) {
        return 0;
    }

    data_length = cfl_sds_len(session->outgoing_data);

    if (data_length > 0) {
        result = flb_io_net_write(session->connection,
                                  (void *) session->outgoing_data,
                                  data_length,
                                  &data_sent);

        if (result == -1) {
            return -2;
        }

        if (data_sent < data_length) {
            memmove(session->outgoing_data,
                    &session->outgoing_data[data_sent],
                    data_length - data_sent);

            cfl_sds_set_len(session->outgoing_data,
                            data_length - data_sent);
        }
        else {
            cfl_sds_set_len(session->outgoing_data, 0);
        }
    }

    return 0;
}

/* Connection is a comma-separated list of tokens (RFC 9110). */
static int http_connection_header_has_token(const char *value, const char *token)
{
    size_t token_len;
    const char *cursor;
    const char *start;

    if (value == NULL || token == NULL) {
        return FLB_FALSE;
    }

    token_len = strlen(token);
    cursor = value;

    while (*cursor != '\0') {
        while (*cursor == ' ' || *cursor == '\t' || *cursor == ',') {
            cursor++;
        }

        if (*cursor == '\0') {
            break;
        }

        start = cursor;
        while (*cursor != '\0' && *cursor != ',' &&
               *cursor != ' ' && *cursor != '\t') {
            cursor++;
        }

        if ((size_t) (cursor - start) == token_len &&
            strncasecmp(start, token, token_len) == 0) {
            return FLB_TRUE;
        }
    }

    return FLB_FALSE;
}

static int flb_http_server_should_connection_be_closed(
    struct flb_http_request *request)
{
    char                            *connection_header_value;
    struct flb_http_server_session  *parent_session;
    struct flb_downstream           *downstream;
    int                              keepalive;
    struct flb_http_server          *server;

    keepalive = FLB_FALSE;

    parent_session = (struct flb_http_server_session *) request->stream->parent;

    server = parent_session->parent;
    downstream = server->downstream;

    if (downstream->paused == FLB_TRUE) {
        return FLB_TRUE;
    }

    /* Version behaviors implemented in the following block :
     * HTTP/0.9 keep-alive is opt-in
     * HTTP/1.0 keep-alive is opt-in
     * HTTP/1.1 keep-alive is opt-out
     * HTTP/2   keep-alive is "mandatory"
     */

    if (request->protocol_version >= HTTP_PROTOCOL_VERSION_20) {
        /* HTTP/2 always keeps the connection open */
        return FLB_FALSE;
    }

    /*
      * user config overrides any protocol defaults, this is set
      * with the option 'net.keepalive: off`. This override is only
      * effective less than HTTP/2.
      */
    if (!downstream->net_setup->keepalive) {
        return FLB_TRUE;
    }

    /* Set the defaults per protocol version */
    if (request->protocol_version == HTTP_PROTOCOL_VERSION_09) {
        keepalive = FLB_FALSE;
    }
    else if (request->protocol_version == HTTP_PROTOCOL_VERSION_10) {
        keepalive = FLB_FALSE;
    }
    else if (request->protocol_version == HTTP_PROTOCOL_VERSION_11) {
        keepalive = FLB_TRUE;
    }

    /* Override protocol defaults by checking connection header.
     * HTTP/1.1 keep-alive is the default, so "Connection: close" must
     * opt out. "close" takes precedence when both tokens are present.
     */
    connection_header_value = flb_http_request_get_header(request,
                                                          "connection");
    if (http_connection_header_has_token(connection_header_value, "close")) {
        keepalive = FLB_FALSE;
    }
    else if (http_connection_header_has_token(connection_header_value,
                                              "keep-alive")) {
        keepalive = FLB_TRUE;
    }

    if (keepalive) {
        return FLB_FALSE;
    }

    return FLB_TRUE;
}

struct flb_http_server_request_callback_context {
    flb_http_server_request_processor_callback callback;
    struct flb_http_request *request;
    struct flb_http_response *response;
};

static int flb_http_server_request_callback_dispatch(void *data)
{
    struct flb_http_server_request_callback_context *context;

    context = data;

    return context->callback(context->request, context->response);
}

int flb_http_server_authorize(struct flb_http_server_session *session,
                              struct flb_http_stream *stream)
{
    struct flb_http_server_request_callback_context context;

    context.callback = session->parent->authorization_callback;
    context.request = &stream->request;
    context.response = &stream->response;

    return flb_downstream_conn_event_call_parent(session->connection,
                                                 flb_http_server_request_callback_dispatch,
                                                 &context);
}

static int flb_http_server_session_is_idle(struct flb_http_server_session *session)
{
    if (!cfl_list_is_empty(&session->request_queue) ||
        cfl_sds_len(session->outgoing_data) > 0) {
        return FLB_FALSE;
    }

    if (session->version == HTTP_PROTOCOL_VERSION_AUTODETECT ||
        session->version <= HTTP_PROTOCOL_VERSION_11) {
        return cfl_sds_len(session->incoming_data) == 0;
    }

    /* The HTTP/2 parser can retain an incomplete frame outside these buffers. */
    return FLB_FALSE;
}

static int flb_http_server_inflate_request(struct flb_http_request *request,
                                           struct flb_http_response *response)
{
    struct flb_http_server_session *session;
    size_t budget;
    int result;
    int status;

    session = request->stream->parent;
    budget = session->parent->max_decoded_body_size;
    result = flb_http_request_uncompress_body(request, budget);
    if (result != 0) {
        status = 400;
        if (result == FLB_DECOMPRESSOR_LIMIT_EXCEEDED) {
            status = 413;
        }
        else if (result == FLB_DECOMPRESSOR_ALLOCATION_FAILURE) {
            status = 503;
        }
        flb_http_response_set_status(response, status);
        flb_http_response_commit(response);
    }
    return result;
}

static int flb_http_server_client_activity_event_handler(void *data)
{
    int                             close_connection;
    struct cfl_list                *backup_iterator;
    struct flb_connection          *connection;
    struct cfl_list                *iterator;
    struct flb_http_response       *response;
    struct flb_http_request        *request;
    struct flb_http_server_session *session;
    struct flb_http_server         *server;
    struct flb_http_stream         *stream;
    struct flb_http_server_request_callback_context callback_context;
    int                             result;
    struct mk_event                *event;

    connection = (struct flb_connection *) data;
    if (connection == NULL) {
        return -1;
    }

    event = &connection->event;

    session = (struct flb_http_server_session *) connection->user_data;
    if (session == NULL) {
        return -1;
    }

    if (session->connection == NULL ||
        session->connection->fd == FLB_INVALID_SOCKET) {
        session->drop_pending = FLB_FALSE;
        flb_http_server_session_destroy(session);
        return -1;
    }

    server = session->parent;

    if (event->mask & MK_EVENT_READ &&
        server->downstream != NULL &&
        server->downstream->paused == FLB_TRUE) {
        flb_http_server_session_destroy(session);

        return -1;
    }

    if (event->mask & MK_EVENT_READ) {
        result = flb_http_server_session_read(session);

        if (result != 0) {
            flb_http_server_session_destroy(session);

            return -1;
        }
    }

    close_connection = FLB_FALSE;

    cfl_list_foreach_safe(iterator,
                            backup_iterator,
                            &session->request_queue) {
        request = cfl_list_entry(iterator, struct flb_http_request, _head);

        stream = (struct flb_http_stream *) request->stream;

        if (session->version == HTTP_PROTOCOL_VERSION_20) {
            response = flb_http_response_begin(session, stream);
            if (response == NULL) {
                goto request_complete;
            }
        }
        else {
            response = &stream->response;
            if (session->http1.response_complete) {
                goto request_complete;
            }
        }

        if (request->body != NULL && request->content_length == 0) {
            request->content_length = cfl_sds_len(request->body);
        }

        /* Announce the close before the handler commits the response,
         * otherwise HTTP/1.1 clients that sent "Connection: close"
         * get a keep-alive response and then wait for IO timeout.
         */
        if (request->protocol_version < HTTP_PROTOCOL_VERSION_20 &&
            flb_http_server_should_connection_be_closed(request)) {
            flb_http_response_set_header(response,
                                         "Connection", 0,
                                         "close", 0);
        }

        callback_context.request = request;
        callback_context.response = response;
        if (session->version == HTTP_PROTOCOL_VERSION_20 &&
            server->authorization_callback != NULL &&
            flb_http_server_authorize(session, stream) != 0) {
            goto request_complete;
        }

        if ((server->flags & FLB_HTTP_SERVER_FLAG_AUTO_INFLATE) != 0) {
            result = flb_http_server_inflate_request(request, response);
            if (result != 0) {
                goto request_complete;
            }
        }

        if (server->request_callback != NULL) {
            callback_context.callback = server->request_callback;

            result = flb_downstream_conn_event_call_parent(
                         connection,
                         flb_http_server_request_callback_dispatch,
                         &callback_context);
        }
        else {
            /* Report */
        }

request_complete:
        close_connection = flb_http_server_should_connection_be_closed(request);

        if (session->version == HTTP_PROTOCOL_VERSION_20) {
            /* nghttp2 might still need the response (deferred DATA) */
            flb_http2_server_stream_release(stream);
        }
        else {
            flb_http_request_destroy(&stream->request);
            flb_http_response_destroy(&stream->response);
            http1_buffer_release(session, cfl_sds_len(session->incoming_data));
            if (session->http1.close_after_response) {
                close_connection = FLB_TRUE;
            }
        }
    }

    result = flb_http_server_session_write(session);

    if (result != 0) {
        flb_http_server_session_destroy(session);

        return -4;
    }

    if (close_connection) {
        flb_http_server_session_destroy(session);
    }
    else if (flb_http_server_session_is_idle(session)) {
        connection->io_timeout_log_error = FLB_FALSE;
    }

    return 0;
}

static int flb_http_server_client_connection_initialize(
    struct flb_connection *connection,
    void *data)
{
    struct flb_http_server_session *session;
    struct flb_http_server         *server;
    int                             result;

    server = (struct flb_http_server *) data;

    /* Caller-loop servers have no maintenance; capped workers need free slots. */
    if (server->managed_worker == FLB_FALSE || server->max_connections > 0) {
        flb_http_server_reap_stale_sessions(server);
    }

    if (!flb_http_server_connection_slot_reserve(server)) {
        return -5;
    }

    session = flb_http_server_session_create(server->protocol_version);

    if (session == NULL) {
        flb_http_server_connection_slot_release(server);

        return -2;
    }

    session->parent = server;
    session->connection = connection;
    session->connection_slot_reserved = FLB_TRUE;

    if (server->handoff != NULL) {
        flb_http_server_counter_add(&server->handoff->connections, 1);
        session->balanced_connection = FLB_TRUE;
    }

    if (session->version <= HTTP_PROTOCOL_VERSION_11) {
        session->http1.stream.user_data = server->user_data;
    }

    connection->user_data     = (void *) session;
    connection->drop_notification_callback = flb_http_server_connection_drop;

    cfl_list_add(&session->_head, &server->clients);

    result = flb_http_server_session_write(session);

    if (result != 0) {
        flb_http_server_session_destroy(session);

        return -4;
    }

    if (session->version == HTTP_PROTOCOL_VERSION_AUTODETECT ||
        session->version <= HTTP_PROTOCOL_VERSION_11) {
        connection->io_timeout_log_error = FLB_FALSE;
    }

    return 0;
}

static int flb_http_server_connection_adopt(struct flb_http_server *server,
                                            flb_sockfd_t fd)
{
    return flb_downstream_conn_event_adopt(server->downstream, fd,
                                           flb_http_server_client_connection_initialize,
                                           server,
                                           flb_http_server_client_activity_event_handler,
                                           MK_EVENT_READ);
}

/* Worker owning the fewest connections, rotating the start to break ties */
static struct flb_http_server_handoff *flb_http_server_balancer_pick(
    struct flb_http_server_balancer *balancer)
{
    int i;
    int index;
    int start;
    uint64_t load;
    uint64_t best_load;
    struct flb_http_server_handoff *slot;
    struct flb_http_server_handoff *best;

    best = NULL;
    best_load = 0;
    start = (int) (cfl_atomic_load(&balancer->next) % balancer->workers);
    flb_http_server_counter_add(&balancer->next, 1);

    for (i = 0; i < balancer->workers; i++) {
        index = (start + i) % balancer->workers;
        slot = &balancer->slots[index];

        if (cfl_atomic_load(&slot->ready) == FLB_FALSE) {
            continue;
        }

        load = cfl_atomic_load(&slot->connections) + cfl_atomic_load(&slot->pending);
        if (best == NULL || load < best_load) {
            best = slot;
            best_load = load;
        }
    }

    return best;
}

/* Queue a socket for another worker, the socket is not consumed on failure */
static int flb_http_server_handoff_push(struct flb_http_server_handoff *slot,
                                        flb_sockfd_t fd)
{
    char signal;
    size_t size;
    flb_sockfd_t *queue;

    pthread_mutex_lock(&slot->lock);

    if (slot->ready == FLB_FALSE) {
        pthread_mutex_unlock(&slot->lock);
        return -1;
    }

    if (slot->queue_length == slot->queue_size) {
        size = slot->queue_size == 0 ? 16 : slot->queue_size * 2;
        queue = flb_realloc(slot->queue, size * sizeof(flb_sockfd_t));
        if (queue == NULL) {
            flb_errno();
            pthread_mutex_unlock(&slot->lock);
            return -1;
        }
        slot->queue = queue;
        slot->queue_size = size;
    }

    /* one notification per empty to non-empty transition */
    if (slot->queue_length == 0) {
        signal = 1;
        if (flb_pipe_w(slot->channel[1], &signal, sizeof(signal)) != sizeof(signal)) {
            pthread_mutex_unlock(&slot->lock);
            return -1;
        }
    }

    slot->queue[slot->queue_length++] = fd;
    flb_http_server_counter_add(&slot->pending, 1);

    pthread_mutex_unlock(&slot->lock);

    return 0;
}

/* Runs on the worker owning 'slot' when sockets were queued for it */
static int flb_http_server_handoff_event_handler(void *data)
{
    char signal;
    size_t i;
    size_t length;
    flb_sockfd_t *queue;
    struct flb_http_server_handoff *slot;

    slot = (struct flb_http_server_handoff *) data;

    if (flb_pipe_r(slot->channel[0], &signal, sizeof(signal)) != sizeof(signal)) {
        return -1;
    }

    pthread_mutex_lock(&slot->lock);
    queue = slot->queue;
    length = slot->queue_length;
    slot->queue = NULL;
    slot->queue_length = 0;
    slot->queue_size = 0;
    flb_http_server_counter_add(&slot->pending, -((int64_t) length));
    pthread_mutex_unlock(&slot->lock);

    for (i = 0; i < length; i++) {
        /* the session reserves the slot again while it is set up */
        flb_http_server_connection_slot_release(slot->server);
        flb_http_server_connection_adopt(slot->server, queue[i]);
    }

    if (queue != NULL) {
        flb_free(queue);
    }

    return 0;
}

/* Accept from this worker listener and give each socket to the least loaded worker */
static int flb_http_server_balanced_accept(struct flb_http_server *server)
{
    int accepted;
    flb_sockfd_t fd;
    struct flb_http_server_handoff *target;

    for (accepted = 0; accepted < FLB_HTTP_SERVER_ACCEPT_BATCH_SIZE; accepted++) {
        fd = flb_net_accept(server->downstream->server_fd);
        if (fd == FLB_INVALID_SOCKET) {
            break;
        }

        if (server->downstream->paused == FLB_TRUE) {
            flb_socket_close(fd);
            continue;
        }

        target = flb_http_server_balancer_pick(server->balancer);

        /*
         * A connection limit slot is held while the socket waits for the
         * other worker, so connections are still admitted in accept order.
         * When no slot is free the socket stays here and the session setup
         * rejects it as usual.
         */
        if (target != NULL && target != server->handoff &&
            flb_http_server_connection_slot_reserve(server)) {
            if (flb_http_server_handoff_push(target, fd) == 0) {
                continue;
            }
            flb_http_server_connection_slot_release(server);
        }

        flb_http_server_connection_adopt(server, fd);
    }

    return 0;
}

static int flb_http_server_client_connection_event_handler(void *data)
{
    int accepted_connections;
    int result;
    struct flb_connection *connection;
    struct flb_http_server *server;

    server = (struct flb_http_server *) data;

    if (flb_downstream_is_async(server->downstream) == FLB_FALSE) {
        connection = flb_downstream_conn_get(server->downstream);
        if (connection == NULL) {
            return -1;
        }

        result = flb_http_server_client_connection_initialize(connection, server);
        if (result != 0) {
            if (connection->fd != FLB_INVALID_SOCKET) {
                flb_downstream_conn_release(connection);
            }

            return result;
        }

        result = flb_downstream_conn_event_register(
                     connection,
                     flb_http_server_client_activity_event_handler,
                     MK_EVENT_READ);
        if (result != 0) {
            flb_http_server_session_destroy(connection->user_data);
        }

        return result;
    }

    if (server->balancer != NULL && server->handoff != NULL) {
        return flb_http_server_balanced_accept(server);
    }

    accepted_connections = 0;

    do {
        result = flb_downstream_conn_event_accept(
                     server->downstream,
                     flb_http_server_client_connection_initialize,
                     server,
                     flb_http_server_client_activity_event_handler,
                     MK_EVENT_READ);
        accepted_connections++;
    } while (result == 0 &&
             accepted_connections < FLB_HTTP_SERVER_ACCEPT_BATCH_SIZE);

    /*
     * EAGAIN is the normal termination condition. The batch limit prevents a
     * continuously refilled accept queue from starving control and timeout
     * events; a still-readable listener will be dispatched again.
     */
    return 0;
}

static void flb_http_server_worker_maintenance(struct flb_downstream_worker *worker,
                                               void *worker_context)
{
    struct flb_http_server_worker_context *context;

    (void) worker;

    context = worker_context;

    if (context->server.downstream != NULL) {
        flb_downstream_conn_timeouts_stream(context->server.downstream);
        flb_downstream_conn_pending_destroy(context->server.downstream);
    }

    flb_http_server_reap_stale_sessions(&context->server);
}

static void flb_http_server_balancer_destroy(struct flb_http_server_balancer *balancer)
{
    int i;

    if (balancer == NULL) {
        return;
    }

    for (i = 0; i < balancer->workers; i++) {
        pthread_mutex_destroy(&balancer->slots[i].lock);
    }

    flb_free(balancer->slots);
    flb_free(balancer);
}

static struct flb_http_server_balancer *flb_http_server_balancer_create(int workers)
{
    int i;
    struct flb_http_server_balancer *balancer;

    balancer = flb_calloc(1, sizeof(struct flb_http_server_balancer));
    if (balancer == NULL) {
        flb_errno();
        return NULL;
    }

    balancer->slots = flb_calloc(workers, sizeof(struct flb_http_server_handoff));
    if (balancer->slots == NULL) {
        flb_errno();
        flb_free(balancer);
        return NULL;
    }

    for (i = 0; i < workers; i++) {
        if (pthread_mutex_init(&balancer->slots[i].lock, NULL) != 0) {
            balancer->workers = i;
            flb_http_server_balancer_destroy(balancer);
            return NULL;
        }
        balancer->slots[i].channel[0] = -1;
        balancer->slots[i].channel[1] = -1;
    }
    balancer->workers = workers;

    return balancer;
}

/* Register the handoff channel of a worker, runs on the worker thread */
static int flb_http_server_handoff_attach(struct flb_http_server *server,
                                          struct flb_http_server_balancer *balancer,
                                          int worker_id)
{
    int result;
    struct flb_http_server_handoff *slot;

    if (worker_id < 0 || worker_id >= balancer->workers) {
        return -1;
    }

    slot = &balancer->slots[worker_id];

    result = flb_pipe_create(slot->channel);
    if (result != 0) {
        return -1;
    }

    MK_EVENT_NEW(&slot->event);
    slot->event.type = FLB_ENGINE_EV_CUSTOM;
    slot->event.handler = flb_http_server_handoff_event_handler;

    result = mk_event_add(server->event_loop, slot->channel[0],
                          FLB_ENGINE_EV_CUSTOM, MK_EVENT_READ, &slot->event);
    if (result == -1) {
        flb_pipe_destroy(slot->channel);
        slot->channel[0] = -1;
        slot->channel[1] = -1;
        return -1;
    }

    slot->server = server;
    server->balancer = balancer;
    server->handoff = slot;

    pthread_mutex_lock(&slot->lock);
    cfl_atomic_store(&slot->ready, FLB_TRUE);
    pthread_mutex_unlock(&slot->lock);

    return 0;
}

/* Stop receiving sockets and close the ones still queued, runs on the worker thread */
static void flb_http_server_handoff_detach(struct flb_http_server *server)
{
    size_t i;
    struct flb_http_server_handoff *slot;

    slot = server->handoff;
    if (slot == NULL) {
        return;
    }

    pthread_mutex_lock(&slot->lock);
    cfl_atomic_store(&slot->ready, FLB_FALSE);
    for (i = 0; i < slot->queue_length; i++) {
        flb_http_server_connection_slot_release(server);
        flb_socket_close(slot->queue[i]);
    }
    if (slot->queue != NULL) {
        flb_free(slot->queue);
    }
    slot->queue = NULL;
    slot->queue_length = 0;
    slot->queue_size = 0;
    cfl_atomic_store(&slot->pending, 0);
    pthread_mutex_unlock(&slot->lock);

    mk_event_del(server->event_loop, &slot->event);
    flb_pipe_destroy(slot->channel);
    slot->channel[0] = -1;
    slot->channel[1] = -1;
}

static int flb_http_server_worker_initialize(struct flb_downstream_worker *worker,
                                             struct flb_http_server *parent,
                                             struct flb_http_server_worker_context *context)
{
    int result;
    struct flb_http_server_options options;

    memcpy(&context->net_setup,
           parent->networking_setup,
           sizeof(struct flb_net_setup));
    context->net_setup.share_port = parent->reuse_port;

    flb_http_server_options_init(&options);

    options.protocol_version = parent->protocol_version;
    options.flags = parent->flags;
    options.request_callback = parent->request_callback;
    options.authorization_callback = parent->authorization_callback;
    options.user_data = parent->user_data;
    options.address = parent->address;
    options.port = parent->port;
    options.tls_provider = parent->tls_provider;
    options.networking_flags = parent->networking_flags;
    options.networking_setup = &context->net_setup;
    options.event_loop = flb_downstream_worker_event_loop_get(worker);
    options.system_context = parent->system_context;
    options.idle_timeout = parent->idle_timeout;
    options.buffer_max_size = parent->buffer_max_size;
    options.max_decoded_body_size = parent->max_decoded_body_size;
    options.http1_max_header_size = parent->http1_max_header_size;
    options.http1_buffer_limit = parent->http1_buffer_limit;
    options.buffer_chunk_size = parent->buffer_chunk_size;
    options.max_connections = parent->max_connections;
    options.connection_counter = parent->connection_counter;
    options.workers = 1;
    options.use_caller_event_loop = FLB_TRUE;
    options.reuse_port = parent->reuse_port;
    options.cb_worker_init = parent->cb_worker_init;
    options.cb_worker_exit = parent->cb_worker_exit;

    result = flb_http_server_init_with_options(&context->server, &options);
    if (result != 0) {
        return result;
    }

    context->server.http1_buffer_counter = parent->http1_buffer_counter;
    context->server.managed_worker = FLB_TRUE;

    result = flb_http_server_start(&context->server);
    if (result != 0) {
        flb_http_server_destroy(&context->server);
        return result;
    }

    flb_downstream_thread_safe(context->server.downstream);

    context->server.worker_id = flb_downstream_worker_id_get(worker);
    context->server.workers = parent->workers;

    if (parent->balancer != NULL) {
        result = flb_http_server_handoff_attach(&context->server, parent->balancer,
                                                context->server.worker_id);
        if (result != 0) {
            flb_http_server_destroy(&context->server);
            return result;
        }
    }

    return 0;
}

static int flb_http_server_worker_init(struct flb_downstream_worker *worker,
                                       void *parent,
                                       void **worker_context)
{
    int ret;
    struct flb_http_server *parent_server;
    struct flb_http_server_worker_context *context;

    parent_server = parent;

    context = flb_calloc(1, sizeof(struct flb_http_server_worker_context));
    if (context == NULL) {
        flb_errno();
        return -1;
    }

    ret = flb_http_server_worker_initialize(worker, parent_server, context);
    if (ret != 0) {
        flb_free(context);
        return ret;
    }

    ret = flb_downstream_worker_listener_fd_set(
              worker, context->server.downstream->server_fd);
    if (ret != 0) {
        flb_http_server_handoff_detach(&context->server);
        flb_http_server_destroy(&context->server);
        flb_free(context);
        return ret;
    }

    *worker_context = context;

    return 0;
}

static void flb_http_server_worker_exit(struct flb_downstream_worker *worker,
                                        void *worker_context)
{
    struct flb_http_server_worker_context *context;

    (void) worker;

    context = worker_context;

    flb_http_server_handoff_detach(&context->server);
    flb_http_server_destroy(&context->server);
    flb_free(context);
}

static int flb_http_server_runtime_start(struct flb_http_server *session)
{
    const char *alpn;
    int result;
    struct flb_downstream_worker_options options;

    if (session->tls_provider != NULL &&
        session->tls_alpn_configured == FLB_FALSE) {
        alpn = flb_http_server_get_alpn_string(session);
        result = flb_tls_set_alpn(session->tls_provider, alpn);

        if (result != 0) {
            return -1;
        }

        session->tls_alpn_configured = FLB_TRUE;
    }

    if (session->workers > 1) {
        session->balancer = flb_http_server_balancer_create(session->workers);
        if (session->balancer == NULL) {
            return -1;
        }
    }

    memset(&options, 0, sizeof(struct flb_downstream_worker_options));
    options.workers = session->workers;
    options.parent = session;
    options.cb_init = flb_http_server_worker_init;
    options.cb_exit = flb_http_server_worker_exit;
    options.cb_maintenance = flb_http_server_worker_maintenance;

    result = flb_downstream_worker_runtime_start(&session->runtime, &options);
    if (result != 0) {
        flb_http_server_balancer_destroy(session->balancer);
        session->balancer = NULL;
        return -1;
    }

    session->status = HTTP_SERVER_RUNNING;

    return 0;
}

static void flb_http_server_runtime_stop(struct flb_http_server *session)
{
    flb_downstream_worker_runtime_stop(session->runtime);
    session->runtime = NULL;

    flb_http_server_balancer_destroy(session->balancer);
    session->balancer = NULL;
}

/* HTTP SERVER */

int flb_http_server_init(struct flb_http_server *session,
                         int protocol_version,
                         uint64_t flags,
                         flb_http_server_request_processor_callback request_callback,
                         char *address,
                         unsigned short int port,
                         struct flb_tls *tls_provider,
                         int networking_flags,
                         struct flb_net_setup *networking_setup,
                         struct mk_event_loop *event_loop,
                         struct flb_config *system_context,
                         void *user_data)
{
    struct flb_http_server_options options;

    flb_http_server_options_init(&options);

    options.protocol_version = protocol_version;
    options.flags = flags;
    options.request_callback = request_callback;
    options.user_data = user_data;
    options.address = address;
    options.port = port;
    options.tls_provider = tls_provider;
    options.networking_flags = networking_flags;
    options.networking_setup = networking_setup;
    options.event_loop = event_loop;
    options.system_context = system_context;

    return flb_http_server_init_with_options(session, &options);
}

void flb_http_server_options_init(struct flb_http_server_options *options)
{
    if (options == NULL) {
        return;
    }

    memset(options, 0, sizeof(struct flb_http_server_options));

    options->buffer_max_size = HTTP_SERVER_MAXIMUM_BUFFER_SIZE;
    options->max_decoded_body_size = HTTP_SERVER_DEFAULT_MAX_DECODED_BODY_SIZE;
    options->http1_max_header_size = HTTP_SERVER_DEFAULT_HTTP1_MAX_HEADER_SIZE;
    options->buffer_chunk_size = HTTP_SERVER_INITIAL_BUFFER_SIZE;
    options->idle_timeout = HTTP_SERVER_DEFAULT_IDLE_TIMEOUT;
    options->max_connections = 0;
    options->workers = 1;
    options->use_caller_event_loop = FLB_TRUE;
    options->reuse_port = FLB_FALSE;
}

int flb_http_server_options_init_from_input(struct flb_http_server_options *options,
                                            struct flb_input_instance *input_instance,
                                            int protocol_version,
                                            uint64_t flags,
                                            size_t buffer_max_size,
                                            flb_http_server_request_processor_callback
                                                request_callback,
                                            void *user_data)
{
    if (options == NULL || input_instance == NULL) {
        return -1;
    }

    flb_http_server_options_init(options);

    options->protocol_version = protocol_version;
    options->flags = flags;
    options->request_callback = request_callback;
    options->user_data = user_data;
    options->address = input_instance->host.listen;
    options->port = input_instance->host.port;
    options->tls_provider = input_instance->tls;
    options->networking_flags = input_instance->flags;
    options->networking_setup = &input_instance->net_setup;
    /* Let the HTTP idle timeout apply unless the input overrides it explicitly. */
    if (flb_kv_get_key_value("net.io_timeout", &input_instance->net_properties) == NULL) {
        options->networking_setup->io_timeout = 0;
    }
    options->event_loop = flb_input_event_loop_get(input_instance);
    options->system_context = input_instance->config;
    options->buffer_max_size = buffer_max_size;
    options->buffer_chunk_size = HTTP_SERVER_INITIAL_BUFFER_SIZE;
    options->max_connections = 0;
    options->reuse_port = input_instance->net_setup.share_port;

    return 0;
}

/* The binary-size helper accepts numeric prefixes; require a complete value here. */
static int http_server_size_is_valid(const char *value)
{
    char *suffix;

    strtod(value, &suffix);
    if (suffix == value) {
        return FLB_FALSE;
    }

    return *suffix == '\0' ||
           strcasecmp(suffix, "K") == 0 || strcasecmp(suffix, "KB") == 0 ||
           strcasecmp(suffix, "KiB") == 0 ||
           strcasecmp(suffix, "M") == 0 || strcasecmp(suffix, "MB") == 0 ||
           strcasecmp(suffix, "MiB") == 0 ||
           strcasecmp(suffix, "G") == 0 || strcasecmp(suffix, "GB") == 0 ||
           strcasecmp(suffix, "GiB") == 0;
}

static int http_server_parse_limit(const char *value, size_t *limit)
{
    int64_t bytes;

    if (value == NULL) {
        return 0;
    }

    if (!http_server_size_is_valid(value)) {
        return -1;
    }

    bytes = flb_utils_size_to_binary_bytes(value);
    if (bytes < 0 || (uint64_t) bytes > SIZE_MAX) {
        return -1;
    }
    if (bytes > 0) {
        *limit = (size_t) bytes;
    }
    return 0;
}

/* Without an explicit limit, scale the decoded body budget with the wire limit. */
static size_t http_server_derived_decoded_body_size(size_t buffer_max_size)
{
    if (buffer_max_size >= SIZE_MAX / HTTP_SERVER_DECODED_BODY_SIZE_FACTOR) {
        return SIZE_MAX - 1;
    }

    return buffer_max_size * HTTP_SERVER_DECODED_BODY_SIZE_FACTOR;
}

int flb_input_http_server_options_init(struct flb_http_server_options *options,
                                       struct flb_input_instance *input_instance,
                                       uint64_t flags,
                                       flb_http_server_request_processor_callback request_callback,
                                       void *user_data)
{
    int protocol_version;
    size_t buffer_max_size;
    int result;
    struct flb_http_server_config *server_config;

    if (input_instance == NULL || options == NULL ||
        input_instance->http_server_config == NULL) {
        return -1;
    }

    server_config = input_instance->http_server_config;

    if (server_config != NULL && server_config->http2 == FLB_FALSE) {
        protocol_version = HTTP_PROTOCOL_VERSION_11;
    }
    else {
        protocol_version = HTTP_PROTOCOL_VERSION_AUTODETECT;
    }

    if (server_config != NULL && server_config->buffer_max_size > 0) {
        buffer_max_size = server_config->buffer_max_size;
    }
    else {
        buffer_max_size = HTTP_SERVER_MAXIMUM_BUFFER_SIZE;
    }

    result = flb_http_server_options_init_from_input(options,
                                                     input_instance,
                                                     protocol_version,
                                                     flags,
                                                     buffer_max_size,
                                                     request_callback,
                                                     user_data);
    if (result != 0) {
        return result;
    }

    if (server_config != NULL) {
        options->idle_timeout = server_config->idle_timeout;
        if (flb_kv_get_key_value("http_server.max_decoded_body_size",
                                 &input_instance->http_server_properties) != NULL) {
            options->max_decoded_body_size = server_config->max_decoded_body_size;
        }
        else {
            options->max_decoded_body_size =
                http_server_derived_decoded_body_size(buffer_max_size);
        }
        if (http_server_parse_limit(server_config->http1_max_header_size,
                                    &options->http1_max_header_size) != 0) {
            flb_error("[http_server] invalid http_server.http1_max_header_size");
            return -1;
        }
        if (http_server_parse_limit(server_config->http1_buffer_limit,
                                    &options->http1_buffer_limit) != 0) {
            flb_error("[http_server] invalid http_server.http1_buffer_limit");
            return -1;
        }
        if (server_config->buffer_chunk_size > 0) {
            options->buffer_chunk_size = server_config->buffer_chunk_size;
        }
        options->max_connections = server_config->max_connections;
        options->workers = server_config->workers;
    }

    return 0;
}

int flb_http_server_init_with_options(
    struct flb_http_server *session,
    struct flb_http_server_options *options)
{
    if (session == NULL || options == NULL) {
        return -1;
    }

    if (options->buffer_max_size == 0) {
        options->buffer_max_size = HTTP_SERVER_MAXIMUM_BUFFER_SIZE;
    }

    if (options->max_decoded_body_size == 0) {
        options->max_decoded_body_size = HTTP_SERVER_DEFAULT_MAX_DECODED_BODY_SIZE;
    }
    else if (options->max_decoded_body_size == SIZE_MAX) {
        flb_error("[http server] invalid http_server.max_decoded_body_size");
        return -1;
    }

    if (options->http1_buffer_limit == 0) {
        options->http1_buffer_limit = HTTP_SERVER_DEFAULT_HTTP1_BUFFER_LIMIT;
        if (options->buffer_max_size > options->http1_buffer_limit) {
            options->http1_buffer_limit = options->buffer_max_size;
        }
    }
    else if (options->http1_buffer_limit == SIZE_MAX) {
        flb_error("[http server] invalid http_server.http1_buffer_limit");
        return -1;
    }

    if (options->http1_max_header_size == 0) {
        options->http1_max_header_size = HTTP_SERVER_DEFAULT_HTTP1_MAX_HEADER_SIZE;
    }

    if (options->workers <= 0) {
        options->workers = 1;
    }

    if (options->workers > 1) {
        options->reuse_port = FLB_TRUE;
        options->use_caller_event_loop = FLB_FALSE;
    }

    if (options->reuse_port == FLB_TRUE &&
        options->networking_setup != NULL) {
        options->networking_setup->share_port = FLB_TRUE;
    }

    if (options->networking_setup != NULL &&
        options->networking_setup->io_timeout <= 0 &&
        options->idle_timeout > 0) {
        options->networking_setup->io_timeout = options->idle_timeout;
    }

    return flb_http_server_apply_options(session, options);
}

int flb_http_server_start(struct flb_http_server *session)
{
    const char *alpn;
    int result;

    if (!flb_http_server_running_on_caller_context(session)) {
        return flb_http_server_runtime_start(session);
    }

    if (session->tls_provider != NULL &&
        session->tls_alpn_configured == FLB_FALSE) {
        alpn = flb_http_server_get_alpn_string(session);
        result = flb_tls_set_alpn(session->tls_provider, alpn);

        if (result != 0) {
            return -1;
        }

        session->tls_alpn_configured = FLB_TRUE;
    }

    session->downstream = flb_downstream_create(FLB_TRANSPORT_TCP,
                                                session->networking_flags,
                                                session->address,
                                                session->port,
                                                session->tls_provider,
                                                session->system_context,
                                                session->networking_setup);

    if (session->downstream == NULL) {
        return -1;
    }

    flb_stream_enable_async_mode(&session->downstream->base);

    session->listener_event.type    = FLB_ENGINE_EV_CUSTOM;
    session->listener_event.handler = flb_http_server_client_connection_event_handler;

    /* Register instance into the event loop */
    result = mk_event_add(session->event_loop,
                          session->downstream->server_fd,
                          FLB_ENGINE_EV_CUSTOM,
                          MK_EVENT_READ,
                          &session->listener_event);

    if (result == -1) {
        return -1;
    }

    if (session->cb_worker_init != NULL) {
        result = session->cb_worker_init(session,
                                         session->user_data);

        if (result != 0) {
            mk_event_del(session->event_loop, &session->listener_event);
            flb_downstream_destroy(session->downstream);
            session->downstream = NULL;

            return result;
        }
    }

    session->status = HTTP_SERVER_RUNNING;

    return 0;
}

static void flb_http_server_pause_on_event_loop(struct flb_http_server *server)
{
    struct cfl_list *iterator_backup;
    struct cfl_list *iterator;
    struct flb_http_server_session *session;

    if (server->downstream != NULL) {
        flb_downstream_pause(server->downstream);
    }

    /*
     * Active downstream callbacks may be suspended in asynchronous I/O.
     * Releasing through the downstream interface wakes those coroutines and
     * defers the drop notification until their callbacks have unwound.
     */
    cfl_list_foreach_safe(iterator,
                          iterator_backup,
                          &server->clients) {
        session = cfl_list_entry(iterator,
                                 struct flb_http_server_session,
                                 _head);

        if (session->connection != NULL) {
            session->drop_pending = FLB_TRUE;
        }
    }

    if (server->downstream != NULL) {
        flb_downstream_conn_release_all(server->downstream);
    }
}

static void flb_http_server_resume_on_event_loop(struct flb_http_server *server)
{
    flb_http_server_reap_stale_sessions(server);

    if (server->downstream != NULL) {
        flb_downstream_resume(server->downstream);
    }
}

static void flb_http_server_worker_pause(struct flb_downstream_worker *worker,
                                         void *worker_context,
                                         void *data)
{
    struct flb_http_server_worker_context *context;

    (void) worker;
    (void) data;

    context = worker_context;

    flb_http_server_pause_on_event_loop(&context->server);
}

static void flb_http_server_worker_resume(struct flb_downstream_worker *worker,
                                          void *worker_context,
                                          void *data)
{
    struct flb_http_server_worker_context *context;

    (void) worker;
    (void) data;

    context = worker_context;

    flb_http_server_resume_on_event_loop(&context->server);
}

int flb_http_server_pause(struct flb_http_server *server)
{
    if (server->runtime != NULL) {
        return flb_downstream_worker_runtime_foreach(server->runtime,
                                                     flb_http_server_worker_pause,
                                                     NULL);
    }

    flb_http_server_pause_on_event_loop(server);

    return 0;
}

int flb_http_server_resume(struct flb_http_server *server)
{
    if (server->runtime != NULL) {
        return flb_downstream_worker_runtime_foreach(server->runtime,
                                                     flb_http_server_worker_resume,
                                                     NULL);
    }

    flb_http_server_resume_on_event_loop(server);

    return 0;
}

int flb_http_server_stop(struct flb_http_server *server)
{
    struct cfl_list                *iterator_backup;
    struct cfl_list                *iterator;
    struct flb_http_server_session *session;

    if (server->runtime != NULL) {
        flb_http_server_runtime_stop(server);
        server->status = HTTP_SERVER_STOPPED;
        return 0;
    }

    if (server->status == HTTP_SERVER_RUNNING) {
        if (MK_EVENT_IS_REGISTERED((&server->listener_event))) {
            mk_event_del(server->event_loop, &server->listener_event);
        }

        mk_list_foreach_safe(iterator, iterator_backup, &server->clients) {
            session = cfl_list_entry(iterator,
                                     struct flb_http_server_session,
                                     _head);

            flb_http_server_session_destroy(session);
        }

        flb_http_server_reap_stale_sessions(server);

        if (server->cb_worker_exit != NULL) {
            server->cb_worker_exit(server, server->user_data);
        }

        server->status = HTTP_SERVER_STOPPED;
    }

    return 0;
}

int flb_http_server_destroy(struct flb_http_server *server)
{
    flb_http_server_stop(server);

    if (server->downstream != NULL) {
        flb_downstream_destroy(server->downstream);

        server->downstream = NULL;
    }

    return 0;
}

int flb_http_server_init_on_input(struct flb_http_server *session,
                                  struct flb_input_instance *input_instance,
                                  int protocol_version,
                                  uint64_t flags,
                                  size_t buffer_max_size,
                                  flb_http_server_request_processor_callback request_callback,
                                  void *user_data)
{
    int result;
    struct flb_http_server_options options;

    if (session == NULL || input_instance == NULL) {
        return -1;
    }

    result = flb_http_server_options_init_from_input(&options,
                                                     input_instance,
                                                     protocol_version,
                                                     flags,
                                                     buffer_max_size,
                                                     request_callback,
                                                     user_data);
    if (result != 0) {
        return result;
    }

    result = flb_http_server_init_with_options(session, &options);

    if (result != 0) {
        return result;
    }

    result = flb_http_server_start(session);

    if (result != 0) {
        flb_http_server_destroy(session);
        return result;
    }

    result = 0;

    if (session->runtime == NULL && session->downstream != NULL) {
        result = flb_input_downstream_set(session->downstream, input_instance);

        if (result != 0) {
            flb_http_server_destroy(session);
        }
    }

    return result;
}

void flb_http_server_set_buffer_max_size(struct flb_http_server *server,
                                         size_t size)
{
    server->buffer_max_size = size;
}

size_t flb_http_server_get_buffer_max_size(struct flb_http_server *server)
{
    return server->buffer_max_size;
}

/* HTTP SESSION */

int flb_http_server_session_init(struct flb_http_server_session *session, int version)
{
    int result;

    memset(session, 0, sizeof(struct flb_http_server_session));

    cfl_list_init(&session->request_queue);
    cfl_list_entry_init(&session->_head);

    session->incoming_data = cfl_sds_create_size(HTTP_SERVER_INITIAL_BUFFER_SIZE);

    if (session->incoming_data == NULL) {
        return -1;
    }

    session->outgoing_data = cfl_sds_create_size(HTTP_SERVER_INITIAL_BUFFER_SIZE);

    if (session->outgoing_data == NULL) {
        return -2;
    }

    session->version = version;

    if (session->version == HTTP_PROTOCOL_VERSION_20) {
        result = flb_http2_server_session_init(&session->http2, session);

        if (result != 0) {
            return -3;
        }
    }
    else if (session->version >  HTTP_PROTOCOL_VERSION_AUTODETECT &&
             session->version <= HTTP_PROTOCOL_VERSION_11) {
        result = flb_http1_server_session_init(&session->http1, session);

        if (result != 0) {
            return -4;
        }
    }

    return 0;
}

struct flb_http_server_session *flb_http_server_session_create(int version)
{
    struct flb_http_server_session *session;
    int                  result;

    session = flb_calloc(1, sizeof(struct flb_http_server_session));

    if (session != NULL) {
        result = flb_http_server_session_init(session, version);

        session->releasable = FLB_TRUE;

        if (result != 0) {
            flb_http_server_session_destroy(session);

            session = NULL;
        }
    }

    return session;
}

void flb_http_server_session_destroy(struct flb_http_server_session *session)
{
    struct flb_connection *connection;

    if (session != NULL) {
        if (session->destroying == FLB_TRUE) {
            return;
        }
        session->destroying = FLB_TRUE;

        connection = session->connection;
        session->connection = NULL;

        if (connection != NULL) {
            connection->user_data = NULL;
            connection->drop_notification_callback = NULL;
            session->drop_pending = FLB_FALSE;

            if (connection->fd != FLB_INVALID_SOCKET) {
                flb_downstream_conn_release(connection);
            }
        }

        if (!cfl_list_entry_is_orphan(&session->_head)) {
            cfl_list_del(&session->_head);
        }

        if (session->connection_slot_reserved) {
            flb_http_server_connection_slot_release(session->parent);
            session->connection_slot_reserved = FLB_FALSE;
        }

        if (session->balanced_connection && session->parent->handoff != NULL) {
            flb_http_server_counter_add(&session->parent->handoff->connections, -1);
            session->balanced_connection = FLB_FALSE;
        }

        if (session->incoming_data != NULL) {
            cfl_sds_destroy(session->incoming_data);
        }

        if (session->outgoing_data != NULL) {
            cfl_sds_destroy(session->outgoing_data);
        }

        if (session->read_buffer != NULL) {
            flb_free(session->read_buffer);
        }

        flb_http1_server_session_destroy(&session->http1);
        http1_buffer_release(session, 0);
        flb_http2_server_session_destroy(&session->http2);

        if (session->releasable) {
            flb_free(session);
        }
    }
}

/* Detect the protocol before reserving HTTP/1 bytes. Until the decision,
 * at most one partial HTTP/2 preface fits in the initial receive buffer. */
static int http_server_detect_protocol(cfl_sds_t pending, unsigned char *buffer, size_t length)
{
    static const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    char prefix[sizeof(preface) - 1];
    size_t buffered;

    buffered = cfl_sds_len(pending);
    if (buffered + length < 4) {
        return HTTP_PROTOCOL_VERSION_AUTODETECT;
    }

    if (buffered > sizeof(prefix)) {
        return HTTP_PROTOCOL_VERSION_11;
    }
    if (length > sizeof(prefix) - buffered) {
        length = sizeof(prefix) - buffered;
    }
    memcpy(prefix, pending, buffered);
    memcpy(prefix + buffered, buffer, length);

    if (memcmp(prefix, "PRI ", 4) != 0) {
        return HTTP_PROTOCOL_VERSION_11;
    }
    if (buffered + length < sizeof(prefix)) {
        return HTTP_PROTOCOL_VERSION_AUTODETECT;
    }
    if (memcmp(prefix, preface, sizeof(prefix)) == 0) {
        return HTTP_PROTOCOL_VERSION_20;
    }
    return HTTP_PROTOCOL_VERSION_11;
}

int flb_http_server_session_ingest(struct flb_http_server_session *session,
                                   unsigned char *buffer,
                                   size_t length)
{
    int result;
    int version;
    size_t buffered;
    size_t max_size;
    size_t charge;
    cfl_sds_t resized_buffer;

    buffered = cfl_sds_len(session->incoming_data);
    max_size = flb_http_server_get_buffer_max_size(session->parent);
    if (buffered > max_size || length > max_size - buffered) {
        return HTTP_SERVER_BUFFER_LIMIT_EXCEEDED;
    }

    version = session->version;
    if (version <= HTTP_PROTOCOL_VERSION_11) {
        if (buffered + length > INT_MAX) {
            return HTTP_SERVER_BUFFER_LIMIT_EXCEEDED;
        }

        charge = length;
        if (version == HTTP_PROTOCOL_VERSION_AUTODETECT) {
            version = http_server_detect_protocol(session->incoming_data, buffer, length);
            charge += buffered;
        }

        if (version >= HTTP_PROTOCOL_VERSION_09 && version <= HTTP_PROTOCOL_VERSION_11 &&
            !http1_buffer_reserve(session, charge)) {
            return HTTP_SERVER_BUFFER_BUDGET_EXCEEDED;
        }

        resized_buffer = cfl_sds_cat(session->incoming_data, (const char *) buffer, length);
        if (resized_buffer == NULL) {
            http1_buffer_release(session, buffered);
            return HTTP_SERVER_ALLOCATION_ERROR;
        }
        session->incoming_data = resized_buffer;
    }

    if (session->version == HTTP_PROTOCOL_VERSION_AUTODETECT) {
        session->version = version;
        if (session->version == HTTP_PROTOCOL_VERSION_AUTODETECT) {
            /* Wait for the remainder of a split HTTP/2 connection preface. */
            return HTTP_SERVER_SUCCESS;
        }
        else if (session->version <= HTTP_PROTOCOL_VERSION_11) {
            result = flb_http1_server_session_init(&session->http1, session);

            if (result != 0) {
                return -1;
            }
        }
        else if (session->version == HTTP_PROTOCOL_VERSION_20) {
            result = flb_http2_server_session_init(&session->http2, session);

            if (result != 0) {
                return -1;
            }

            /* Protocol detection may have accumulated the preface over multiple reads. */
            buffer = (unsigned char *) session->incoming_data;
            length = cfl_sds_len(session->incoming_data);
        }
    }

    if (session->version <= HTTP_PROTOCOL_VERSION_11) {
        result = flb_http1_server_session_ingest(&session->http1, buffer, length);
        if (cfl_list_is_empty(&session->request_queue)) {
            /* Leading empty lines may have been discarded. */
            http1_buffer_release(session, cfl_sds_len(session->incoming_data));
        }
        return result;
    }
    else if (session->version == HTTP_PROTOCOL_VERSION_20) {
        return flb_http2_server_session_ingest(&session->http2,
                                               buffer,
                                               length);
    }

    return -1;
}
