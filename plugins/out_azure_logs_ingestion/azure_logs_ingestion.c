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

#include <limits.h>

#include <fluent-bit/flb_output_plugin.h>
#include <fluent-bit/flb_http_client.h>
#include <fluent-bit/flb_oauth2.h>
#include <fluent-bit/flb_base64.h>
#include <fluent-bit/flb_crypto.h>
#include <fluent-bit/flb_gzip.h>
#include <fluent-bit/flb_hmac.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_mp.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_log_event_decoder.h>
#include <msgpack.h>

#include "azure_logs_ingestion.h"
#include "azure_logs_ingestion_batch.h"
#include "azure_logs_ingestion_conf.h"

static int validate_batch_config(struct flb_output_instance *ins,
                                 struct flb_config *config,
                                 struct flb_az_li *ctx)
{
    if (ctx->batch_chunk_count < 1 || ctx->batch_chunk_count > 8) {
        flb_plg_error(ins, "batch_chunk_count must be between 1 and 8");
        return -1;
    }
    if (ctx->batch_chunk_count == 1) {
        return 0;
    }
    if (ctx->batch_timeout <= 0 || ctx->batch_timeout > INT_MAX / 1000) {
        flb_plg_error(ins, "batch_timeout must be greater than zero");
        return -1;
    }
    if (config->grace >= 0 && ctx->batch_timeout >= config->grace) {
        flb_plg_error(ins,
                      "batch_timeout must be shorter than the engine grace period");
        return -1;
    }
    if (ins->tp_workers > 0) {
        flb_plg_error(ins, "deferred batching does not support output workers");
        return -1;
    }
    if (config->enable_hot_reload == FLB_TRUE &&
        config->ensure_thread_safety_on_hot_reloading == FLB_FALSE) {
        flb_plg_error(ins,
                      "deferred batching requires thread-safe hot reload");
        return -1;
    }
    return 0;
}

static int cb_azure_logs_ingestion_init(struct flb_output_instance *ins,
                          struct flb_config *config, void *data)
{
    struct flb_az_li *ctx;

    (void) data;

    /* Allocate and initialize a context from configuration */
    ctx = flb_az_li_ctx_create(ins, config);
    if (!ctx) {
        flb_plg_error(ins, "configuration failed");
        return -1;
    }
    if (validate_batch_config(ins, config, ctx) == -1) {
        flb_az_li_ctx_destroy(ctx);
        return -1;
    }
    flb_plg_debug(ins, "batch_chunk_count=%i batch_timeout=%i",
                  ctx->batch_chunk_count, ctx->batch_timeout);
    if (ctx->batch_chunk_count > 1 && az_li_batch_init(ctx) == -1) {
        flb_plg_error(ins, "could not initialize deferred batching");
        flb_az_li_ctx_destroy(ctx);
        return -1;
    }

    return 0;
}

/* A duplicate function copied from the azure log analytics plugin.
    allocates sds string */
static int az_li_format(const void *in_buf, size_t in_bytes,
                        char **out_buf, size_t *out_size,
                        struct flb_az_li *ctx,
                        struct flb_config *config)
{
    int i;
    int ret;
    int array_size = 0;
    int map_size;
    double t;
    struct flb_time tm;
    struct flb_log_event_decoder log_decoder;
    struct flb_log_event log_event;
    msgpack_object map;
    msgpack_object k;
    msgpack_object v;
    msgpack_sbuffer mp_sbuf;
    msgpack_packer mp_pck;
    msgpack_sbuffer tmp_sbuf;
    msgpack_packer tmp_pck;
    flb_sds_t record;
    char time_formatted[32];
    size_t s;
    struct tm tms;
    int len;

    /* Count number of items */
    array_size = flb_mp_count_log_records(in_buf, in_bytes);

    /* Create temporary msgpack buffer */
    msgpack_sbuffer_init(&mp_sbuf);
    msgpack_packer_init(&mp_pck, &mp_sbuf, msgpack_sbuffer_write);
    msgpack_pack_array(&mp_pck, array_size);

    ret = flb_log_event_decoder_init(&log_decoder, (char *) in_buf, in_bytes);
    if (ret != FLB_EVENT_DECODER_SUCCESS) {
        msgpack_sbuffer_destroy(&mp_sbuf);
        return -1;
    }

    while ((ret = flb_log_event_decoder_next(&log_decoder, &log_event)) ==
           FLB_EVENT_DECODER_SUCCESS) {
        flb_time_copy(&tm, &log_event.timestamp);

        /* Create temporary msgpack buffer */
        msgpack_sbuffer_init(&tmp_sbuf);
        msgpack_packer_init(&tmp_pck, &tmp_sbuf, msgpack_sbuffer_write);

        map = *log_event.body;
        map_size = map.via.map.size;

        msgpack_pack_map(&mp_pck, map_size + 1);

        /* Append the time key */
        msgpack_pack_str(&mp_pck, flb_sds_len(ctx->time_key));
        msgpack_pack_str_body(&mp_pck,
                            ctx->time_key,
                            flb_sds_len(ctx->time_key));

        if (ctx->time_generated == FLB_TRUE) {
            /* Append the time value as ISO 8601 */
            gmtime_r(&tm.tm.tv_sec, &tms);
            s = strftime(time_formatted, sizeof(time_formatted) - 1,
                            FLB_PACK_JSON_DATE_ISO8601_FMT, &tms);

            len = snprintf(time_formatted + s,
                            sizeof(time_formatted) - 1 - s,
                            ".%03" PRIu64 "Z",
                            (uint64_t) tm.tm.tv_nsec / 1000000);
            s += len;
            msgpack_pack_str(&mp_pck, s);
            msgpack_pack_str_body(&mp_pck, time_formatted, s);
        }
        else {
            /* Append the time value as millis.nanos */
            t = flb_time_to_double(&tm);
            msgpack_pack_double(&mp_pck, t);
        }

        /* Append original map k/v */
        for (i = 0; i < map_size; i++) {
            k = map.via.map.ptr[i].key;
            v = map.via.map.ptr[i].val;

            msgpack_pack_object(&tmp_pck, k);
            msgpack_pack_object(&tmp_pck, v);
        }
        msgpack_sbuffer_write(&mp_sbuf, tmp_sbuf.data, tmp_sbuf.size);
        msgpack_sbuffer_destroy(&tmp_sbuf);
    }

    record = flb_msgpack_raw_to_json_sds(mp_sbuf.data, mp_sbuf.size,
                                         config->json_escape_unicode);
    if (!record) {
        flb_errno();
        msgpack_sbuffer_destroy(&mp_sbuf);
        flb_log_event_decoder_destroy(&log_decoder);
        return -1;
    }

    msgpack_sbuffer_destroy(&mp_sbuf);
    flb_log_event_decoder_destroy(&log_decoder);

    *out_buf = record;
    *out_size = flb_sds_len(record);

    return 0;
}

/* Gets OAuth token; (allocates sds string everytime, must deallocate) */
flb_sds_t get_az_li_token(struct flb_az_li *ctx)
{
    int ret = 0;
    char* token;
    size_t token_len;
    flb_sds_t token_return = NULL;

    if (pthread_mutex_lock(&ctx->token_mutex)) {
        flb_plg_error(ctx->ins, "error locking mutex");
        return NULL;
    }
    /* Retrieve access token only if expired */
    if (flb_oauth2_token_expired(ctx->u_auth) == FLB_TRUE) {
        flb_plg_debug(ctx->ins, "token expired. getting new token");
        /* Clear any previous oauth2 payload content */
        flb_oauth2_payload_clear(ctx->u_auth);

        ret = flb_oauth2_payload_append(ctx->u_auth, "grant_type", 10,
                                        "client_credentials", 18);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "error appending oauth2 params");
            goto token_cleanup;
        }

        ret = flb_oauth2_payload_append(ctx->u_auth, "scope", 5, FLB_AZ_LI_AUTH_SCOPE,
                                        sizeof(FLB_AZ_LI_AUTH_SCOPE) - 1);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "error appending oauth2 params");
            goto token_cleanup;
        }

        ret = flb_oauth2_payload_append(ctx->u_auth, "client_id", 9,
                                        ctx->client_id, -1);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "error appending oauth2 params");
            goto token_cleanup;
        }

        ret = flb_oauth2_payload_append(ctx->u_auth, "client_secret", 13,
                                        ctx->client_secret, -1);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "error appending oauth2 params");
            goto token_cleanup;
        }

        token = flb_oauth2_token_get(ctx->u_auth);

        /* Copy string to prevent race conditions */
        if (!token) {
            flb_plg_error(ctx->ins, "error retrieving oauth2 access token");
            goto token_cleanup;
        }
        flb_plg_debug(ctx->ins, "got azure token");
    }

    /* Reached this code-block means, got new token or token not expired */
    /* Either way we copy the token to a new string */
    token_len = flb_sds_len(ctx->u_auth->token_type) + 2 +
                    flb_sds_len(ctx->u_auth->access_token);
    flb_plg_debug(ctx->ins, "create token header string");
    /* Now create */
    token_return = flb_sds_create_size(token_len);
    if (!token_return) {
        flb_plg_error(ctx->ins, "error creating token buffer");
        goto token_cleanup;
    }
    flb_sds_snprintf(&token_return, flb_sds_alloc(token_return), "%s %s",
                        ctx->u_auth->token_type, ctx->u_auth->access_token);

token_cleanup:
    if (pthread_mutex_unlock(&ctx->token_mutex)) {
        flb_plg_error(ctx->ins, "error unlocking mutex");
        return NULL;
    }

    return token_return;
}

int az_li_send_payload(struct flb_az_li *ctx, const void *payload,
                       size_t payload_size, struct flb_config *config)
{
    int ret;
    int flush_status;
    int is_compressed;
    size_t b_sent;
    size_t json_payload_size;
    void *final_payload;
    size_t final_payload_size;
    flb_sds_t token;
    flb_sds_t json_payload;
    struct flb_connection *u_conn;
    struct flb_http_client *c;
#ifdef FLB_HAVE_METRICS
    uint64_t metrics_timestamp;
    char *output_name;
#endif

    c = NULL;
    token = NULL;
    json_payload = NULL;
    is_compressed = FLB_FALSE;
    flush_status = FLB_RETRY;

    u_conn = flb_upstream_conn_get(ctx->u_dce);
    if (u_conn == NULL) {
        return FLB_RETRY;
    }

    ret = az_li_format(payload, payload_size,
                       &json_payload, &json_payload_size, ctx, config);
    if (ret == -1) {
        flb_upstream_conn_release(u_conn);
        return FLB_ERROR;
    }

    token = get_az_li_token(ctx);
    if (token == NULL) {
        goto cleanup;
    }

    final_payload = json_payload;
    final_payload_size = json_payload_size;
    if (ctx->compress_enabled == FLB_TRUE) {
        ret = flb_gzip_compress((void *) json_payload, json_payload_size,
                                &final_payload, &final_payload_size);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "cannot gzip payload, disabling compression");
            if (ctx->batch_chunk_count > 1) {
                goto cleanup;
            }
        }
        else {
            is_compressed = FLB_TRUE;
            flb_plg_debug(ctx->ins, "enabled payload gzip compression");
        }
    }

    if (ctx->batch_chunk_count > 1 && final_payload_size > 1048576) {
        flb_plg_warn(ctx->ins,
                     "deferred batch exceeds Azure request limit bytes=%zu",
                     final_payload_size);
        goto cleanup;
    }

    c = flb_http_client(u_conn, FLB_HTTP_POST, ctx->dce_u_url,
                        final_payload, final_payload_size, NULL, 0, NULL, 0);
    if (c == NULL) {
        flb_plg_warn(ctx->ins, "retrying payload bytes=%zu", final_payload_size);
        goto cleanup;
    }

    flb_http_add_header(c, "User-Agent", 10, "Fluent-Bit", 10);
    flb_http_add_header(c, "Content-Type", 12, "application/json", 16);
    if (is_compressed) {
        flb_http_add_header(c, "Content-Encoding", 16, "gzip", 4);
    }
    flb_http_add_header(c, "Authorization", 13, token, flb_sds_len(token));
    flb_http_buffer_size(c, FLB_HTTP_DATA_SIZE_MAX);
    if (ctx->batch_chunk_count > 1 && ctx->ins->net_setup.io_timeout > 0) {
        flb_http_set_response_timeout(c, ctx->ins->net_setup.io_timeout);
        flb_http_set_read_idle_timeout(c, ctx->ins->net_setup.io_timeout);
    }

#ifdef FLB_HAVE_METRICS
    if (ctx->cmt_uncompressed_payload_size != NULL &&
        ctx->cmt_http_payload_size != NULL) {
        metrics_timestamp = cfl_time_now();
        output_name = (char *) flb_output_name(ctx->ins);
        cmt_histogram_observe(ctx->cmt_uncompressed_payload_size,
                              metrics_timestamp,
                              (double) json_payload_size,
                              2, (char *[]) {output_name, ctx->dcr_id});
        cmt_histogram_observe(ctx->cmt_http_payload_size,
                              metrics_timestamp,
                              (double) final_payload_size,
                              2, (char *[]) {output_name, ctx->dcr_id});
    }
#endif

    ret = flb_http_do(c, &b_sent);
    if (ret != 0) {
        flb_plg_warn(ctx->ins, "http_do=%i", ret);
        goto cleanup;
    }
    if (c->resp.status >= 200 && c->resp.status <= 299) {
        flb_plg_info(ctx->ins, "http_status=%i, dcr_id=%s, table=%s",
                     c->resp.status, ctx->dcr_id, ctx->table_name);
        flush_status = FLB_OK;
    }
    else {
        if (c->resp.payload_size > 0) {
            flb_plg_warn(ctx->ins, "http_status=%i:\n%s",
                         c->resp.status, c->resp.payload);
        }
        else {
            flb_plg_warn(ctx->ins, "http_status=%i", c->resp.status);
        }
        flb_plg_debug(ctx->ins, "retrying payload bytes=%zu", final_payload_size);
    }

cleanup:
    if (json_payload != NULL) {
        flb_sds_destroy(json_payload);
    }
    if (is_compressed == FLB_TRUE) {
        flb_free(final_payload);
    }
    if (c != NULL) {
        flb_http_client_destroy(c);
    }
    flb_upstream_conn_release(u_conn);
    if (token != NULL) {
        flb_sds_destroy(token);
    }
    return flush_status;
}

static void cb_azure_logs_ingestion_flush(struct flb_event_chunk *event_chunk,
                           struct flb_output_flush *out_flush,
                           struct flb_input_instance *i_ins,
                           void *out_context,
                           struct flb_config *config)
{
    int result;
    struct flb_az_li *ctx;

    (void) out_flush;
    (void) i_ins;
    ctx = out_context;

    if (ctx->batch_chunk_count > 1) {
        result = az_li_batch_flush(ctx, event_chunk, config);
    }
    else {
        result = az_li_send_payload(ctx, event_chunk->data,
                                    event_chunk->size, config);
    }
    FLB_OUTPUT_RETURN(result);
}

static int cb_azure_logs_ingestion_exit(void *data, struct flb_config *config)
{
    struct flb_az_li *ctx = data;

    (void) config;
    if (!ctx) {
        return 0;
    }

    flb_plg_debug(ctx->ins, "exiting logs ingestion plugin");
    if (ctx->batch != NULL) {
        az_li_batch_destroy(ctx);
    }
    flb_az_li_ctx_destroy(ctx);
    return 0;
}

/* Configuration properties map */
static struct flb_config_map config_map[] = {
    {
     FLB_CONFIG_MAP_STR, "tenant_id", (char *)NULL,
     0, FLB_TRUE, offsetof(struct flb_az_li, tenant_id),
     "Set the tenant ID of the AAD application"
    },
    {
     FLB_CONFIG_MAP_STR, "client_id", (char *)NULL,
     0, FLB_TRUE, offsetof(struct flb_az_li, client_id),
     "Set the client/app ID of the AAD application"
    },
    {
     FLB_CONFIG_MAP_STR, "client_secret", (char *)NULL,
     FLB_CONFIG_MAP_SENSITIVE, FLB_TRUE, offsetof(struct flb_az_li, client_secret),
     "Set the client secret of the AAD application"
    },
    {
     FLB_CONFIG_MAP_STR, "auth_url", (char *)NULL,
     0, FLB_TRUE, offsetof(struct flb_az_li, auth_url_override),
     "[Optional] Override the OAuth2 token endpoint."
    },
    {
     FLB_CONFIG_MAP_STR, "dce_url", (char *)NULL,
     0, FLB_TRUE, offsetof(struct flb_az_li, dce_url),
     "Data Collection Endpoint(DCE) URI (e.g. "
     "https://la-endpoint-q12a.eastus-1.ingest.monitor.azure.com)"
    },
    {
     FLB_CONFIG_MAP_STR, "dcr_id", (char *)NULL,
     0, FLB_TRUE, offsetof(struct flb_az_li, dcr_id),
     "Data Collection Rule (DCR) immutable ID"
    },
    {
     FLB_CONFIG_MAP_STR, "table_name", (char *)NULL,
     0, FLB_TRUE, offsetof(struct flb_az_li, table_name),
     "The name of the custom log table, including '_CL' suffix"
    },
    /* optional params */
    {
     FLB_CONFIG_MAP_STR, "time_key", FLB_AZ_LI_TIME_KEY,
     0, FLB_TRUE, offsetof(struct flb_az_li, time_key),
     "[Optional] Specify the key name where the timestamp will be stored."
    },
    {
     FLB_CONFIG_MAP_BOOL, "time_generated", "false",
     0, FLB_TRUE, offsetof(struct flb_az_li, time_generated),
     "If enabled, will generate a timestamp and append it to JSON. "
     "The key name is set by the 'time_key' parameter"
    },
    {
     FLB_CONFIG_MAP_BOOL, "compress", "false",
     0, FLB_TRUE,  offsetof(struct flb_az_li, compress_enabled),
     "Enable HTTP payload compression (gzip)."
    },
    {
     FLB_CONFIG_MAP_INT, "batch_chunk_count", "1",
     0, FLB_TRUE, offsetof(struct flb_az_li, batch_chunk_count),
     "Number of complete engine chunks combined into one request (1 disables batching)."
    },
    {
     FLB_CONFIG_MAP_TIME, "batch_timeout", "3s",
     0, FLB_TRUE, offsetof(struct flb_az_li, batch_timeout),
     "Wait before sending an underfilled deferred batch; timer resolution may "
     "add up to one second."
    },
    /* EOF */
    {0}
};

struct flb_output_plugin out_azure_logs_ingestion_plugin = {
    .name         = "azure_logs_ingestion",
    .description  = "Send logs to Log Analytics with Log Ingestion API",
    .cb_init      = cb_azure_logs_ingestion_init,
    .cb_flush     = cb_azure_logs_ingestion_flush,
    .cb_exit      = cb_azure_logs_ingestion_exit,

    /* Configuration */
    .config_map     = config_map,

    /* Plugin flags */
    .flags          = FLB_OUTPUT_NET | FLB_IO_TLS,
};
