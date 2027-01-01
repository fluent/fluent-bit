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

#ifndef FLB_HTTP_SERVER
#define FLB_HTTP_SERVER

#include <fluent-bit/flb_downstream.h>
#include <fluent-bit/flb_hash_table.h>
#include <fluent-bit/tls/flb_tls.h>
#include <fluent-bit/flb_network.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_engine.h>

#include <monkey/mk_core.h>

#include <cfl/cfl_list.h>
#include <cfl/cfl_sds.h>

#include <fluent-bit/flb_http_common.h>
#include <fluent-bit/http_server/flb_http_server_config.h>
#include <fluent-bit/http_server/flb_http_server_http1.h>
#include <fluent-bit/http_server/flb_http_server_http2.h>

#define FLB_HTTP_SERVER_FLAG_KEEPALIVE         (((uint64_t) 1) << 0)
#define FLB_HTTP_SERVER_FLAG_AUTO_DEFLATE      (((uint64_t) 1) << 1)
#define FLB_HTTP_SERVER_FLAG_AUTO_INFLATE      (((uint64_t) 1) << 2)
#define FLB_HTTP_SERVER_FLAG_FIRST_XFF         (((uint64_t) 1) << 3)

#define HTTP_SERVER_SUCCESS                    0
#define HTTP_SERVER_PROVIDER_ERROR            -1
#define HTTP_SERVER_ALLOCATION_ERROR          -2
#define HTTP_SERVER_BUFFER_LIMIT_EXCEEDED     -3
#define HTTP_SERVER_BUFFER_BUDGET_EXCEEDED    -4

#define HTTP_SERVER_UNINITIALIZED              0
#define HTTP_SERVER_INITIALIZED                1
#define HTTP_SERVER_RUNNING                    2
#define HTTP_SERVER_STOPPED                    3

typedef int (*flb_http_server_request_processor_callback)(
                 struct flb_http_request *request,
                 struct flb_http_response *response);

struct flb_http_server;
struct flb_downstream_worker_runtime;

typedef int (*flb_http_server_worker_callback)(struct flb_http_server *server,
                                               void *data);

struct flb_input_instance;

struct flb_http_server_options {
    int                                  protocol_version;
    uint64_t                             flags;
    flb_http_server_request_processor_callback request_callback;
    /* HTTP/1 runs at header completion without a body. Nonzero means response committed. */
    flb_http_server_request_processor_callback authorization_callback;
    void                                *user_data;

    char                                *address;
    unsigned short int                   port;
    struct flb_tls                      *tls_provider;
    int                                  networking_flags;
    struct flb_net_setup                *networking_setup;
    struct mk_event_loop                *event_loop;
    struct flb_config                   *system_context;

    int                                  idle_timeout; /* seconds */
    size_t                               buffer_max_size;
    size_t                               http1_max_header_size;
    size_t                               http1_buffer_limit;
    size_t                               max_decoded_body_size;
    size_t                               buffer_chunk_size;
    size_t                               max_connections;
    uint64_t                            *connection_counter;

    /* Total number of worker listeners to spawn. */
    int                                  workers;

    /*
     * If true and workers == 1, run the server on the caller supplied
     * event loop. Otherwise the server owns the worker thread(s) and the
     * corresponding event loop(s).
     */
    int                                  use_caller_event_loop;

    /*
     * If true, use a shared listener port across internally managed
     * workers. This is forced on automatically when workers > 1.
     */
    int                                  reuse_port;

    flb_http_server_worker_callback      cb_worker_init;
    flb_http_server_worker_callback      cb_worker_exit;
};

struct flb_http_server_balancer;
struct flb_http_server_handoff;

struct flb_http_server {
    /* Internal */
    struct mk_event        listener_event;
    char                  *address;
    unsigned short int     port;
    struct flb_tls        *tls_provider;
    int                    networking_flags;
    struct flb_net_setup  *networking_setup;
    struct mk_event_loop  *event_loop;
    struct flb_config     *system_context;
    /* Internal */

    uint64_t                            flags;
    int                                 status;
    int                                 protocol_version;
    int                                 idle_timeout; /* seconds */
    struct flb_downstream              *downstream;
    struct cfl_list                     clients;
    struct cfl_list                     detached_clients;
    flb_http_server_request_processor_callback request_callback;
    /* HTTP/1 runs at header completion without a body. Nonzero means response committed. */
    flb_http_server_request_processor_callback authorization_callback;
    void                               *user_data;
    size_t                              buffer_max_size;
    size_t                              http1_max_header_size;
    size_t                              http1_buffer_limit;
    uint64_t                            http1_buffered_bytes;
    uint64_t                           *http1_buffer_counter;
    size_t                              max_decoded_body_size;
    size_t                              buffer_chunk_size;
    size_t                              max_connections;
    uint64_t                            active_connections;
    uint64_t                           *connection_counter;
    int                                 workers;
    int                                 worker_id;
    int                                 managed_worker;
    int                                 use_caller_event_loop;
    int                                 reuse_port;
    int                                 tls_alpn_configured;
    flb_http_server_worker_callback     cb_worker_init;
    flb_http_server_worker_callback     cb_worker_exit;
    struct flb_downstream_worker_runtime *runtime;
    /* connection balancing between managed workers */
    struct flb_http_server_balancer     *balancer;
    struct flb_http_server_handoff      *handoff;
};

struct flb_http_server_session {
    struct flb_http1_server_session http1;
    struct flb_http2_server_session http2;

    int                             version;
    struct cfl_list                 request_queue;

    cfl_sds_t                       incoming_data;
    cfl_sds_t                       outgoing_data;
    unsigned char                  *read_buffer;
    size_t                          read_buffer_size;
    size_t                          http1_reserved_bytes;

    int                             releasable;
    int                             drop_pending;
    int                             destroying;
    int                             connection_slot_reserved;
    int                             balanced_connection;

    struct flb_connection          *connection;
    struct flb_http_server         *parent;
    struct cfl_list                 _head;
};

/* COMMON */

static inline int flb_http_server_keep_first_xff(struct flb_http_server_session *session,
                                                 const char *name, size_t length)
{
    return session && session->parent &&
           (session->parent->flags & FLB_HTTP_SERVER_FLAG_FIRST_XFF) &&
           flb_http_server_strncasecmp((const uint8_t *) name, length, "x-forwarded-for", 0) == 0;
}

static inline int flb_http_server_set_request_header(struct flb_http_request *request,
                                                     char *name, size_t name_length,
                                                     char *value, size_t value_length)
{
    struct flb_http_server_session *session;

    /* Validate later fields without replacing the first one in the header table. */
    session = (struct flb_http_server_session *) request->stream->parent;
    if (flb_http_server_keep_first_xff(session, name, name_length) &&
        flb_hash_table_get_ptr(request->headers, name, name_length) != NULL) {
        return flb_http_header_validate(name, name_length, value, value_length);
    }

    return flb_http_request_set_header(request, name, name_length, value, value_length);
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
                         void *user_data);

void flb_http_server_options_init(struct flb_http_server_options *options);


int flb_http_server_options_init_from_input(struct flb_http_server_options *options,
                                            struct flb_input_instance *input_instance,
                                            int protocol_version,
                                            uint64_t flags,
                                            size_t buffer_max_size,
                                            flb_http_server_request_processor_callback
                                                request_callback,
                                            void *user_data);

int flb_input_http_server_options_init(struct flb_http_server_options *options,
                                       struct flb_input_instance *input_instance,
                                       uint64_t flags,
                                       flb_http_server_request_processor_callback request_callback,
                                       void *user_data);

int flb_http_server_init_with_options(struct flb_http_server *session,
                                      struct flb_http_server_options *options);

int flb_http_server_start(struct flb_http_server *session);

int flb_http_server_pause(struct flb_http_server *session);

int flb_http_server_resume(struct flb_http_server *session);

int flb_http_server_stop(struct flb_http_server *session);

int flb_http_server_destroy(struct flb_http_server *session);

int flb_http_server_init_on_input(struct flb_http_server *session,
                                  struct flb_input_instance *input_instance,
                                  int protocol_version,
                                  uint64_t flags,
                                  size_t buffer_max_size,
                                  flb_http_server_request_processor_callback request_callback,
                                  void *user_data);

void flb_http_server_set_buffer_max_size(struct flb_http_server *server, size_t size);

size_t flb_http_server_get_buffer_max_size(struct flb_http_server *server);

/* HTTP SESSION */

int flb_http_server_session_init(struct flb_http_server_session *session, int version);

struct flb_http_server_session *flb_http_server_session_create(int version);

void flb_http_server_session_destroy(struct flb_http_server_session *session);

int flb_http_server_authorize(struct flb_http_server_session *session,
                              struct flb_http_stream *stream);

int flb_http_server_session_ingest(struct flb_http_server_session *session,
                                   unsigned char *buffer,
                                   size_t length);

#endif
