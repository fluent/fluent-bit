/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2026 The Fluent Bit Authors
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

#ifndef FLB_HTTP_SERVER_CONFIG_H
#define FLB_HTTP_SERVER_CONFIG_H

#include <stddef.h>

#define HTTP_SERVER_INITIAL_BUFFER_SIZE        10240
#define HTTP_SERVER_MAXIMUM_BUFFER_SIZE        (10 * (1000 * 1024))
#define HTTP_SERVER_DEFAULT_MAX_DECODED_BODY_SIZE (100 * 1000 * 1000)
/* Inputs derive their decoded body limit from the request buffer limit. */
#define HTTP_SERVER_DECODED_BODY_SIZE_FACTOR   4
#define HTTP_SERVER_DEFAULT_HTTP1_MAX_HEADER_SIZE (32 * 1024)
#define HTTP_SERVER_DEFAULT_HTTP1_MAX_HEADER_SIZE_STR "32KiB"
#define HTTP_SERVER_DEFAULT_MAX_CONNECTIONS    64
#define HTTP_SERVER_DEFAULT_BUFFER_BUDGET      268435456
#define HTTP_SERVER_DEFAULT_REQUEST_TIMEOUT    60
#define HTTP_SERVER_DEFAULT_IDLE_TIMEOUT       10  /* seconds */

#define FLB_HTTP_SERVER_INGRESS_QUEUE_EVENT_LIMIT 8192
#define FLB_HTTP_SERVER_INGRESS_QUEUE_BYTE_LIMIT  (256 * 1024 * 1024)

struct flb_http_server_config {
    int    http2;
    int    idle_timeout; /* seconds */
    size_t buffer_max_size;
    size_t max_decoded_body_size;
    char  *http1_max_header_size;
    size_t buffer_chunk_size;
    size_t max_connections;
    size_t buffer_budget;
    int    request_timeout;
    int    workers;
    size_t ingress_queue_event_limit;
    size_t ingress_queue_byte_limit;
};

void flb_http_server_config_init(struct flb_http_server_config *config);

#endif
