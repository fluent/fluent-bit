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

#include <fluent-bit/http_server/flb_http_server_config_map.h>
#include <string.h>

void flb_http_server_config_init(struct flb_http_server_config *config)
{
    if (config == NULL) {
        return;
    }

    memset(config, 0, sizeof(struct flb_http_server_config));

    config->http2 = FLB_TRUE;
    config->idle_timeout = HTTP_SERVER_DEFAULT_IDLE_TIMEOUT;
    config->buffer_max_size = HTTP_SERVER_MAXIMUM_BUFFER_SIZE;
    config->max_decoded_body_size = HTTP_SERVER_DEFAULT_MAX_DECODED_BODY_SIZE;
    config->http1_max_header_size = HTTP_SERVER_DEFAULT_HTTP1_MAX_HEADER_SIZE_STR;
    config->buffer_chunk_size = HTTP_SERVER_INITIAL_BUFFER_SIZE;
    config->max_connections = HTTP_SERVER_DEFAULT_MAX_CONNECTIONS;
    config->request_timeout = HTTP_SERVER_DEFAULT_REQUEST_TIMEOUT;
    config->buffer_budget = HTTP_SERVER_DEFAULT_BUFFER_BUDGET;
    config->workers = 1;
    config->ingress_queue_event_limit = FLB_HTTP_SERVER_INGRESS_QUEUE_EVENT_LIMIT;
    config->ingress_queue_byte_limit = FLB_HTTP_SERVER_INGRESS_QUEUE_BYTE_LIMIT;
}

#include <string.h>

struct flb_config_map flb_http_server_config_map[] = {
    {
     FLB_CONFIG_MAP_BOOL, "http_server.http2", "true",
     0, FLB_TRUE, offsetof(struct flb_http_server_config, http2),
     "Enable HTTP/2 support for the HTTP server"
    },
    {
     FLB_CONFIG_MAP_TIME, "http_server.idle_timeout", "10s",
     0, FLB_TRUE, offsetof(struct flb_http_server_config, idle_timeout),
     "Set the maximum idle time for accepted HTTP connections. 0 disables it."
    },
    {
     FLB_CONFIG_MAP_TIME, "http_server.request_timeout", STR(HTTP_SERVER_DEFAULT_REQUEST_TIMEOUT),
     0, FLB_TRUE, offsetof(struct flb_http_server_config, request_timeout),
     "Maximum seconds to receive an incomplete HTTP/1 request. 0 disables the deadline."
    },
    {
     FLB_CONFIG_MAP_SIZE, "http_server.buffer_budget", STR(HTTP_SERVER_DEFAULT_BUFFER_BUDGET),
     0, FLB_TRUE, offsetof(struct flb_http_server_config, buffer_budget),
     "Maximum combined session read buffer and HTTP/1 input capacity across server workers. 0 disables the budget."
    },
    {
     FLB_CONFIG_MAP_SIZE, "http_server.buffer_max_size", "4M",
     0, FLB_TRUE, offsetof(struct flb_http_server_config, buffer_max_size),
     "Set the maximum size of the HTTP request buffer"
    },
    {
     FLB_CONFIG_MAP_SIZE, "http_server.max_decoded_body_size", NULL,
     0, FLB_TRUE, offsetof(struct flb_http_server_config, max_decoded_body_size),
     "Set the maximum decoded body size for automatic HTTP decompression. When it is "
     "not set, the limit is four times http_server.buffer_max_size unless the plugin "
     "sets its own default. 0 uses the 100M limit."
    },
    {
     FLB_CONFIG_MAP_STR, "http_server.http1_max_header_size",
     HTTP_SERVER_DEFAULT_HTTP1_MAX_HEADER_SIZE_STR,
     0, FLB_TRUE, offsetof(struct flb_http_server_config, http1_max_header_size),
     "Set the maximum HTTP/1 request line and header size, including CRLF delimiters, "
     "using binary units (e.g. 32KiB or 1MiB). "
     "0 selects the 32 KiB (32768 byte) default. The request buffer limit still applies."
    },
    {
     FLB_CONFIG_MAP_SIZE, "http_server.buffer_chunk_size", STR(HTTP_SERVER_INITIAL_BUFFER_SIZE),
     0, FLB_TRUE, offsetof(struct flb_http_server_config, buffer_chunk_size),
     "Set the buffer chunk size used for HTTP requests"
    },
    {
     FLB_CONFIG_MAP_SIZE, "http_server.max_connections", STR(HTTP_SERVER_DEFAULT_MAX_CONNECTIONS),
     0, FLB_TRUE, offsetof(struct flb_http_server_config, max_connections),
     "Set the maximum number of concurrent active HTTP connections. 0 means unlimited."
    },
    {
     FLB_CONFIG_MAP_INT, "http_server.workers", "1",
     0, FLB_TRUE, offsetof(struct flb_http_server_config, workers),
     "Set the number of HTTP listener workers"
    },
    {
     FLB_CONFIG_MAP_SIZE, "http_server.ingress_queue_event_limit", "8192",
     0, FLB_TRUE, offsetof(struct flb_http_server_config, ingress_queue_event_limit),
     "Set the maximum number of deferred ingress queue events. Applies only when http_server.workers > 1."
    },
    {
     FLB_CONFIG_MAP_SIZE, "http_server.ingress_queue_byte_limit", "256M",
     0, FLB_TRUE, offsetof(struct flb_http_server_config, ingress_queue_byte_limit),
     "Set the maximum number of deferred ingress queue bytes. Applies only when http_server.workers > 1."
    },
    {
     FLB_CONFIG_MAP_BOOL, "http2", "true",
     0, FLB_TRUE, offsetof(struct flb_http_server_config, http2),
     "Compatibility alias for http_server.http2"
    },
    {
     FLB_CONFIG_MAP_SIZE, "buffer_max_size", "4M",
     0, FLB_TRUE, offsetof(struct flb_http_server_config, buffer_max_size),
     "Compatibility alias for http_server.buffer_max_size"
    },
    {
     FLB_CONFIG_MAP_SIZE, "buffer_chunk_size", STR(HTTP_SERVER_INITIAL_BUFFER_SIZE),
     0, FLB_TRUE, offsetof(struct flb_http_server_config, buffer_chunk_size),
     "Compatibility alias for http_server.buffer_chunk_size"
    },
    {
     FLB_CONFIG_MAP_SIZE, "max_connections", STR(HTTP_SERVER_DEFAULT_MAX_CONNECTIONS),
     0, FLB_TRUE, offsetof(struct flb_http_server_config, max_connections),
     "Compatibility alias for http_server.max_connections"
    },
    {
     FLB_CONFIG_MAP_INT, "workers", "1",
     0, FLB_TRUE, offsetof(struct flb_http_server_config, workers),
     "Compatibility alias for http_server.workers"
    },
    {0}
};

struct mk_list *flb_http_server_get_config_map(struct flb_config *config)
{
    return flb_config_map_create(config, flb_http_server_config_map);
}

int flb_http_server_config_map_set(struct flb_config *config,
                                   struct mk_list *properties,
                                   struct mk_list *config_map,
                                   struct flb_http_server_config *context)
{
    return flb_config_map_set(config, properties, config_map, context);
}

int flb_http_server_property_is_allowed(const char *property_name)
{
    if (property_name == NULL) {
        return FLB_FALSE;
    }

    if (strncasecmp("http_server.", property_name, 12) == 0) {
        return FLB_TRUE;
    }

    if (strcasecmp("http2", property_name) == 0 ||
        strcasecmp("buffer_max_size", property_name) == 0 ||
        strcasecmp("buffer_chunk_size", property_name) == 0 ||
        strcasecmp("max_connections", property_name) == 0 ||
        strcasecmp("workers", property_name) == 0) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}
