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


#include <fluent-bit/flb_input_plugin.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_kv.h>

#include <errno.h>
#include <limits.h>
#include <string.h>

#include "opentelemetry.h"
#include "opentelemetry_prot.h"
#include "opentelemetry_config.h"

static int valid_count_limit(struct flb_input_instance *ins, const char *key, int limit)
{
    struct mk_list *head;
    struct flb_kv *kv;
    int key_len = strlen(key);
    char *end;
    long count;

    if (limit <= 0) {
        return FLB_FALSE;
    }

    /* The config map applies every case-insensitive match in order. */
    mk_list_foreach(head, &ins->properties) {
        kv = mk_list_entry(head, struct flb_kv, _head);
        if (kv->val == NULL || flb_sds_casecmp(kv->key, key, key_len) != 0) {
            continue;
        }

        errno = 0;
        count = strtol(kv->val, &end, 10);
        if (errno == ERANGE || *end != '\0' || count <= 0 || count > INT_MAX) {
            return FLB_FALSE;
        }
    }

    return FLB_TRUE;
}

static int in_opentelemetry_init(struct flb_input_instance *ins,
                                 struct flb_config *config, void *data)
{
    int                       ret;
    int64_t                   logs_max_size_bytes;
    const char               *logs_max_size;
    int64_t                   decode_max_size_bytes;
    const char               *decode_max_size;
    struct flb_opentelemetry *ctx;
    struct flb_http_server_options http_server_options;

    (void) config;
    (void) data;

    /* Create context and basic conf */
    ctx = opentelemetry_config_create(ins);
    if (!ctx) {
        return -1;
    }

    /* Populate context with config map defaults and incoming properties */
    ret = flb_input_config_map_set(ins, (void *) ctx);
    if (ret == -1) {
        flb_plg_error(ctx->ins, "configuration error");
        opentelemetry_config_destroy(ctx);
        return -1;
    }

    if (!valid_count_limit(ins, "grpc_max_frames", ctx->grpc_max_frames)) {
        flb_plg_error(ins, "grpc_max_frames must be a positive integer");
        opentelemetry_config_destroy(ctx);
        return -1;
    }

    if (!valid_count_limit(ins, "json_max_tokens", ctx->json_max_tokens)) {
        flb_plg_error(ins, "json_max_tokens must be a positive integer");
        opentelemetry_config_destroy(ctx);
        return -1;
    }

    logs_max_size = flb_input_get_property("logs_max_size", ins);
    logs_max_size_bytes = ctx->logs_max_size;
    if (logs_max_size != NULL) {
        logs_max_size_bytes = flb_utils_size_to_bytes(logs_max_size);
    }
    if (logs_max_size_bytes <= 0 || (uint64_t) logs_max_size_bytes > SIZE_MAX) {
        flb_plg_error(ctx->ins, "logs_max_size must be a valid positive size");
        opentelemetry_config_destroy(ctx);
        return -1;
    }

    decode_max_size = flb_input_get_property("protobuf_decode_max_size", ins);
    decode_max_size_bytes = ctx->protobuf_decode_max_size;
    if (decode_max_size != NULL) {
        decode_max_size_bytes = flb_utils_size_to_bytes(decode_max_size);
    }
    if (decode_max_size_bytes <= 0 || (uint64_t) decode_max_size_bytes > SIZE_MAX) {
        flb_plg_error(ctx->ins, "protobuf_decode_max_size must be a valid positive size");
        opentelemetry_config_destroy(ctx);
        return -1;
    }

    if (ctx->oauth2_cfg.validate) {
        if (!ctx->oauth2_cfg.issuer || !ctx->oauth2_cfg.jwks_url) {
            flb_plg_error(ctx->ins, "oauth2.issuer and oauth2.jwks_url are required when oauth2.validate is enabled");
            opentelemetry_config_destroy(ctx);
            return -1;
        }

        if (ctx->oauth2_cfg.jwks_refresh_interval <= 0) {
            ctx->oauth2_cfg.jwks_refresh_interval = 300;
        }

        ctx->oauth2_ctx = flb_oauth2_jwt_context_create(config, &ctx->oauth2_cfg);
        if (!ctx->oauth2_ctx) {
            flb_plg_error(ctx->ins, "unable to create oauth2 jwt context");
            opentelemetry_config_destroy(ctx);
            return -1;
        }
    }

    /* Set the context */
    flb_input_set_context(ins, ctx);

    ret = flb_input_http_server_options_init(
            &http_server_options,
            ins,
            (FLB_HTTP_SERVER_FLAG_KEEPALIVE | FLB_HTTP_SERVER_FLAG_AUTO_INFLATE),
            opentelemetry_prot_handle_ng,
            ctx);
    if (ret == 0) {
        if (ctx->oauth2_ctx != NULL) {
            http_server_options.authorization_callback = opentelemetry_prot_authorize_ng;
        }
        if (flb_kv_get_key_value("http_server.buffer_max_size", &ins->http_server_properties) == NULL &&
            flb_kv_get_key_value("buffer_max_size", &ins->http_server_properties) == NULL) {
            http_server_options.buffer_max_size = FLB_OTEL_REQUEST_MAX_SIZE;
        }
        ctx->request_max_size = http_server_options.buffer_max_size;
        if (flb_kv_get_key_value("http_server.max_decoded_body_size",
                                 &ins->http_server_properties) == NULL) {
            http_server_options.max_decoded_body_size = ctx->request_max_size;
        }
        if (ctx->request_max_size > SIZE_MAX - FLB_OTEL_HTTP_OVERHEAD_SIZE) {
            flb_plg_error(ctx->ins, "HTTP buffer limit leaves no room for protocol overhead");
            opentelemetry_config_destroy(ctx);
            return -1;
        }
        /* The callback enforces payload bytes independently of protocol overhead. */
        http_server_options.buffer_max_size += FLB_OTEL_HTTP_OVERHEAD_SIZE;
        /* Synchronous JWKS I/O must never block the engine event loop. */
        if (ctx->oauth2_ctx != NULL) {
            http_server_options.use_caller_event_loop = FLB_FALSE;
        }
        if (http_server_options.workers > 1 || !http_server_options.use_caller_event_loop) {
            ret = flb_input_ingress_enable(ins);
        }
    }
    if (ret == 0) {
        ret = flb_http_server_init_with_options(&ctx->http_server,
                                                &http_server_options);

        if (ret == 0) {
            ret = flb_http_server_start(&ctx->http_server);
        }

        if (ret == 0 && ctx->http_server.downstream != NULL) {
            ret = flb_input_downstream_set(ctx->http_server.downstream, ins);
        }
    }

    if (ret != 0) {
        flb_plg_error(ctx->ins,
                      "could not initialize http server on %s:%u. Aborting",
                      ins->host.listen, ins->host.port);

        opentelemetry_config_destroy(ctx);

        return -1;
    }

    flb_plg_info(ctx->ins, "listening on %s:%u with %i worker%s",
                 ins->host.listen,
                 ins->host.port,
                 ctx->http_server.workers,
                 ctx->http_server.workers == 1 ? "" : "s");

    if (ctx->successful_response_code != 200 &&
        ctx->successful_response_code != 201 &&
        ctx->successful_response_code != 204) {
        flb_plg_error(ctx->ins, "%d is not supported response code. Use default 201",
                      ctx->successful_response_code);
        ctx->successful_response_code = 201;
    }

    return 0;
}

static int in_opentelemetry_exit(void *data, struct flb_config *config)
{
    struct flb_opentelemetry *ctx;

    (void) config;

    ctx = data;

    if (ctx != NULL) {
        opentelemetry_config_destroy(ctx);
    }

    return 0;
}

static int in_opentelemetry_pause(void *data, struct flb_config *config)
{
    struct flb_opentelemetry *ctx;

    (void) config;

    ctx = data;

    if (flb_http_server_pause(&ctx->http_server) != 0) {
        flb_plg_error(ctx->ins, "could not pause HTTP server");
        return -1;
    }

    return 0;
}

static int in_opentelemetry_resume(void *data, struct flb_config *config)
{
    struct flb_opentelemetry *ctx;

    (void) config;

    ctx = data;

    if (flb_http_server_resume(&ctx->http_server) != 0) {
        flb_plg_error(ctx->ins, "could not resume HTTP server");
        return -1;
    }

    return 0;
}

/* Configuration properties map */
static struct flb_config_map config_map[] = {
    {
     FLB_CONFIG_MAP_BOOL, "profiles_support", "false",
     0, FLB_TRUE, offsetof(struct flb_opentelemetry, profile_support_enabled),
     "This is an experimental feature whoses specification is not stable yet, " \
     "feel free to test it but please do not enable this in production " \
     "environments"
    },
    {
     FLB_CONFIG_MAP_BOOL, "encode_profiles_as_log", "false",
     0, FLB_TRUE, offsetof(struct flb_opentelemetry, encode_profiles_as_log),
     "Encode profiles received as text and ingest them in the logging pipeline"
    },

    {
     FLB_CONFIG_MAP_STR, "tag_key", NULL,
     0, FLB_TRUE, offsetof(struct flb_opentelemetry, tag_key),
     "Record accessor key to use for generating tags from incoming records"
    },
    {
     FLB_CONFIG_MAP_BOOL, "tag_from_uri", "true",
     0, FLB_TRUE, offsetof(struct flb_opentelemetry, tag_from_uri),
     "If true, tag will be created from uri. e.g. v1_metrics from /v1/metrics ."
    },
    {
     FLB_CONFIG_MAP_INT, "successful_response_code", "201",
     0, FLB_TRUE, offsetof(struct flb_opentelemetry, successful_response_code),
     "Set successful response code. 200, 201 and 204 are supported."
    },
    {
     FLB_CONFIG_MAP_BOOL, "raw_traces", "false",
     0, FLB_TRUE, offsetof(struct flb_opentelemetry, raw_traces),
     "Forward traces without processing"
    },

    {
     FLB_CONFIG_MAP_INT, "grpc_max_frames", "1024",
     0, FLB_TRUE, offsetof(struct flb_opentelemetry, grpc_max_frames),
     "Maximum number of gRPC message frames per request. Must be a positive integer."
    },
    {
     FLB_CONFIG_MAP_INT, "json_max_tokens", "2097152",
     0, FLB_TRUE, offsetof(struct flb_opentelemetry, json_max_tokens),
     "Maximum JSON tokens per request. Each object, array, key and scalar counts once."
    },
    {
     FLB_CONFIG_MAP_SIZE, "protobuf_decode_max_size", "134217728",
     0, FLB_TRUE, offsetof(struct flb_opentelemetry, protobuf_decode_max_size),
     "Maximum estimated protobuf decode bytes per request across all signals and gRPC frames; "
     "also caps cumulative logs arena allocations. Must be positive; default 128 MiB"
    },

    {
     FLB_CONFIG_MAP_SIZE, "logs_max_size", "100M",
     0, FLB_TRUE, offsetof(struct flb_opentelemetry, logs_max_size),
     "Maximum generated MessagePack bytes per logs request, including group metadata"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_metadata_key", "otlp",
     0, FLB_TRUE, offsetof(struct flb_opentelemetry, logs_metadata_key),
     "Key name to store OpenTelemetry logs metadata in the record"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_body_key", NULL,
     0, FLB_TRUE, offsetof(struct flb_opentelemetry, logs_body_key),
     "Key to use for the logs body. If unset, body key-value pairs will be " \
     "used as the log record, and other types will be nested under a key."
    },

    /* EOF */
    {0}
};

/* Plugin reference */
struct flb_input_plugin in_opentelemetry_plugin = {
    .name         = "opentelemetry",
    .description  = "OpenTelemetry",
    .cb_init      = in_opentelemetry_init,
    .cb_pre_run   = NULL,
    .cb_collect   = NULL,
    .cb_flush_buf = NULL,
    .cb_pause_checked = in_opentelemetry_pause,
    .cb_resume_checked = in_opentelemetry_resume,
    .cb_exit      = in_opentelemetry_exit,
    .config_map   = config_map,
    .flags        = FLB_INPUT_NET_SERVER | FLB_INPUT_HTTP_SERVER | FLB_IO_OPT_TLS
};
