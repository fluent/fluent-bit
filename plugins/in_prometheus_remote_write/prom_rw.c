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
#include <fluent-bit/flb_processor.h>

#include "prom_rw.h"
#include "prom_rw_prot.h"
#include "prom_rw_config.h"

static int prom_rw_init(struct flb_input_instance *ins,
                        struct flb_config *config, void *data)
{
    int                       ret;
    struct flb_prom_remote_write *ctx;
    struct flb_http_server_options http_server_options;

    (void) data;

    /* Create context and basic conf */
    ctx = prom_rw_config_create(ins);
    if (!ctx) {
        return -1;
    }

    if (ctx->successful_response_code != 200 &&
        ctx->successful_response_code != 201 &&
        ctx->successful_response_code != 204) {
        flb_plg_error(ctx->ins, "%d is not supported response code. Use default 201",
                      ctx->successful_response_code);
        ctx->successful_response_code = 201;
    }

    /* Only metrics stages require a live context. The configured list is
     * available before processor activation and listener startup.
     */
    ctx->validate_spool = mk_list_size(&ins->processor->metrics) > 0;

    /* Set the context before starting worker listeners so worker threads
     * always see the final plugin context through the HTTP server user_data.
     */
    flb_input_set_context(ins, ctx);

    ret = flb_input_http_server_options_init(&http_server_options,
                                             ins,
                                             (FLB_HTTP_SERVER_FLAG_KEEPALIVE |
                                              FLB_HTTP_SERVER_FLAG_AUTO_INFLATE),
                                             prom_rw_prot_handle_ng,
                                             ctx);
    if (ret == 0) {
        http_server_options.authorization_callback = prom_rw_prot_check_headers;
        /* A single listener runs on the input loop and can append before
         * replying. Both modes use ingress accounting for staged files.
         */
        ret = flb_input_ingress_enable(ins);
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
                      "could not start http server on %s:%u. Aborting",
                      ins->host.listen, ins->host.port);

        prom_rw_config_destroy(ctx);
        return -1;
    }

    flb_plg_info(ctx->ins,
                 "listening on %s:%u with %i worker%s",
                 ins->host.listen,
                 ins->host.port,
                 ctx->http_server.workers,
                 ctx->http_server.workers == 1 ? "" : "s");

    return 0;
}

static int prom_rw_exit(void *data, struct flb_config *config)
{
    struct flb_prom_remote_write *ctx;

    (void) config;

    ctx = data;

    if (ctx != NULL) {
        prom_rw_config_destroy(ctx);
    }

    return 0;
}

static int prom_rw_pause(void *data, struct flb_config *config)
{
    struct flb_prom_remote_write *ctx;

    (void) config;

    ctx = data;
    if (flb_http_server_pause(&ctx->http_server) != 0) {
        flb_plg_error(ctx->ins, "could not pause HTTP server");
        return -1;
    }

    return 0;
}

static int prom_rw_resume(void *data, struct flb_config *config)
{
    struct flb_prom_remote_write *ctx;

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
     FLB_CONFIG_MAP_STR, "uri", NULL,
     0, FLB_TRUE, offsetof(struct flb_prom_remote_write, uri),
     "Specify an optional HTTP URI for the target web server, e.g: /something"
    },

    {
     FLB_CONFIG_MAP_BOOL, "tag_from_uri", "true",
     0, FLB_TRUE, offsetof(struct flb_prom_remote_write, tag_from_uri),
     "If true, tag will be created from uri. e.g. v1_metrics from /v1/metrics ."
    },
    {
     FLB_CONFIG_MAP_INT, "successful_response_code", "201",
     0, FLB_TRUE, offsetof(struct flb_prom_remote_write, successful_response_code),
     "Set successful response code. 200, 201 and 204 are supported."
    },

    {
     FLB_CONFIG_MAP_STR, "max_decode_allocation_size", "64M",
     0, FLB_TRUE, offsetof(struct flb_prom_remote_write, decode_budget_setting),
     "Maximum decoder allocation budget per metrics batch, including shared request metadata."
    },
    {
     FLB_CONFIG_MAP_STR, "max_request_decode_allocation_size", NULL,
     0, FLB_TRUE, offsetof(struct flb_prom_remote_write, request_budget_setting),
     "Cumulative decoder allocation budget per request, including batch retries. "
     "Defaults to the larger of 256M and max_decode_allocation_size."
    },

    /* EOF */
    {0}
};

/* Plugin reference */
struct flb_input_plugin in_prometheus_remote_write_plugin = {
    .name         = "prometheus_remote_write",
    .description  = "Prometheus Remote Write input",
    .cb_init      = prom_rw_init,
    .cb_pre_run   = NULL,
    .cb_collect   = NULL,
    .cb_flush_buf = NULL,
    .cb_pause_checked = prom_rw_pause,
    .cb_resume_checked = prom_rw_resume,
    .cb_exit      = prom_rw_exit,
    .config_map   = config_map,
    .flags        = FLB_INPUT_NET_SERVER | FLB_INPUT_HTTP_SERVER | FLB_IO_OPT_TLS |
                    FLB_INPUT_SHUTDOWN_FLUSH
};
