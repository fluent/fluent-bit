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
#include <fluent-bit/flb_http_client.h>
#include <fluent-bit/flb_log_event_encoder.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_upstream.h>
#include <fluent-bit/tls/flb_tls.h>

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define WATCH_HOST "tools.tensorust.com"
#define WATCH_MAX_BYTES (4 * 1024 * 1024)
#define WATCH_RESPONSE_TIMEOUT_SECONDS 30

struct tensorust {
    flb_sds_t watch_id;
    int interval;
    int timer;
    int initial;
    int busy;
    int have_cursor;
    uint64_t cursor;
    struct flb_tls *tls;
    struct flb_upstream *upstream;
    struct flb_input_instance *ins;
};

static int valid_id(const char *id)
{
    if (!id) {
        return FLB_FALSE;
    }
    if (strcmp(id, "us-software-jobs") == 0 || strcmp(id, "nasa-posts") == 0) {
        return FLB_TRUE;
    }
    return strlen(id) == 34 && strncmp(id, "w-", 2) == 0 &&
           strspn(id + 2, "0123456789abcdef") == 32;
}

static msgpack_object *field(msgpack_object *map, const char *name,
                             msgpack_object_type type)
{
    size_t len;
    size_t i;
    msgpack_object_kv *kv;

    if (map->type != MSGPACK_OBJECT_MAP) {
        return NULL;
    }
    len = strlen(name);
    for (i = 0; i < map->via.map.size; i++) {
        kv = &map->via.map.ptr[i];
        if (kv->key.type == MSGPACK_OBJECT_STR &&
            kv->key.via.str.size == len &&
            memcmp(kv->key.via.str.ptr, name, len) == 0 &&
            kv->val.type == type) {
            return &kv->val;
        }
    }
    return NULL;
}

static int append_event(struct flb_log_event_encoder *encoder, struct tensorust *ctx,
                        msgpack_object *product, msgpack_object *event, int gap)
{
    int ret;

    ret = flb_log_event_encoder_begin_record(encoder);
    if (ret == FLB_EVENT_ENCODER_SUCCESS) {
        ret = flb_log_event_encoder_set_current_timestamp(encoder);
    }
    if (ret == FLB_EVENT_ENCODER_SUCCESS) {
        ret = flb_log_event_encoder_append_body_values(
            encoder,
            FLB_LOG_EVENT_CSTRING_VALUE("watch_id"),
            FLB_LOG_EVENT_CSTRING_VALUE(ctx->watch_id),
            FLB_LOG_EVENT_CSTRING_VALUE("product"),
            FLB_LOG_EVENT_MSGPACK_OBJECT_VALUE(product),
            FLB_LOG_EVENT_CSTRING_VALUE("truncated"),
            FLB_LOG_EVENT_BOOLEAN_VALUE(gap),
            FLB_LOG_EVENT_CSTRING_VALUE("event"),
            FLB_LOG_EVENT_MSGPACK_OBJECT_VALUE(event));
    }
    if (ret == FLB_EVENT_ENCODER_SUCCESS) {
        ret = flb_log_event_encoder_commit_record(encoder);
    }
    return ret;
}

static int process_window(struct tensorust *ctx, msgpack_object *root,
                          struct flb_log_event_encoder *encoder)
{
    size_t i;
    uint64_t sequence;
    msgpack_object *id;
    msgpack_object *product;
    msgpack_object *stale;
    msgpack_object *gap;
    msgpack_object *cursor;
    msgpack_object *events;
    msgpack_object *event;
    msgpack_object *seq;

    id = field(root, "id", MSGPACK_OBJECT_STR);
    product = field(root, "product", MSGPACK_OBJECT_STR);
    stale = field(root, "stale", MSGPACK_OBJECT_BOOLEAN);
    gap = field(root, "truncated", MSGPACK_OBJECT_BOOLEAN);
    cursor = field(root, "cursor", MSGPACK_OBJECT_POSITIVE_INTEGER);
    events = field(root, "events", MSGPACK_OBJECT_ARRAY);
    if (!id || !product || !stale || !gap || !cursor || !events ||
        id->via.str.size != strlen(ctx->watch_id) ||
        memcmp(id->via.str.ptr, ctx->watch_id, id->via.str.size) != 0) {
        return -1;
    }
    if (stale->via.boolean) {
        flb_plg_warn(ctx->ins, "watch sample is stale, retaining cursor");
        return 0;
    }
    if (gap->via.boolean) {
        flb_plg_warn(ctx->ins, "watch history gap, resuming from available events");
    }

    /* A reset can reuse old sequence numbers. The event ID remains stable. */
    sequence = ctx->cursor;
    if (!ctx->have_cursor || gap->via.boolean) {
        sequence = 0;
    }

    /* The API returns newest first. Build one complete chronological batch. */
    for (i = events->via.array.size; i > 0; i--) {
        event = &events->via.array.ptr[i - 1];
        seq = field(event, "seq", MSGPACK_OBJECT_POSITIVE_INTEGER);
        if (!seq || seq->via.u64 <= sequence || seq->via.u64 > cursor->via.u64 ||
            !field(event, "id", MSGPACK_OBJECT_STR) ||
            !field(event, "initial", MSGPACK_OBJECT_BOOLEAN) ||
            !field(event, "item", MSGPACK_OBJECT_MAP)) {
            return -1;
        }
        sequence = seq->via.u64;
        if (append_event(encoder, ctx, product, event, gap->via.boolean) !=
            FLB_EVENT_ENCODER_SUCCESS) {
            return -1;
        }
    }
    if (sequence != cursor->via.u64 && !gap->via.boolean && ctx->have_cursor) {
        return -1;
    }
    if (encoder->output_length > 0 &&
        flb_input_log_append(ctx->ins, NULL, 0, encoder->output_buffer,
                             encoder->output_length) != 0) {
        return -1;
    }
    ctx->cursor = cursor->via.u64;
    ctx->have_cursor = FLB_TRUE;
    return 0;
}

static int decode_window(struct tensorust *ctx, const char *data, size_t size)
{
    int ret;
    int root_type;
    char *buffer;
    size_t bytes;
    size_t offset = 0;
    struct flb_log_event_encoder encoder;
    msgpack_unpacked result;

    ret = flb_pack_json(data, size, &buffer, &bytes, &root_type, NULL);
    if (ret != 0) {
        return -1;
    }
    ret = -1;
    msgpack_unpacked_init(&result);
    if (msgpack_unpack_next(&result, buffer, bytes, &offset) == MSGPACK_UNPACK_SUCCESS &&
        offset == bytes &&
        flb_log_event_encoder_init(&encoder, FLB_LOG_EVENT_FORMAT_DEFAULT) ==
        FLB_EVENT_ENCODER_SUCCESS) {
        ret = process_window(ctx, &result.data, &encoder);
        flb_log_event_encoder_destroy(&encoder);
    }
    msgpack_unpacked_destroy(&result);
    flb_free(buffer);
    return ret;
}

static int fetch_window(struct tensorust *ctx)
{
    int ret = -1;
    size_t sent;
    char path[128];
    struct flb_http_client *client;
    struct flb_connection *conn;

    if (ctx->have_cursor) {
        snprintf(path, sizeof(path), "/watches/%s?format=json&after=%" PRIu64,
                 ctx->watch_id, ctx->cursor);
    }
    else {
        snprintf(path, sizeof(path), "/watches/%s?format=json", ctx->watch_id);
    }
    conn = flb_upstream_conn_get(ctx->upstream);
    if (!conn) {
        return -1;
    }
    client = flb_http_client(conn, FLB_HTTP_GET, path, NULL, 0,
                             WATCH_HOST, 443, NULL, 0);
    if (client) {
        flb_http_buffer_size(client, WATCH_MAX_BYTES);
        flb_http_set_response_timeout(client, WATCH_RESPONSE_TIMEOUT_SECONDS);
        flb_http_add_header(client, "DNT", 3, "1", 1);
        if (flb_http_do(client, &sent) == 0) {
            if (client->resp.status == 200 && client->resp.payload_size > 0) {
                ret = decode_window(ctx, client->resp.payload, client->resp.payload_size);
            }
            else {
                flb_plg_warn(ctx->ins, "unexpected watch response (HTTP %d)",
                             client->resp.status);
            }
        }
        flb_http_client_destroy(client);
    }
    flb_upstream_conn_release(conn);
    return ret;
}

static int cb_collect(struct flb_input_instance *ins, struct flb_config *config,
                      void *data)
{
    int ret;
    struct tensorust *ctx = data;

    if (ctx->initial >= 0) {
        flb_input_collector_delete(ctx->initial, ins);
        ctx->initial = -1;
    }
    if (ctx->busy) {
        FLB_INPUT_RETURN(0);
    }
    ctx->busy = FLB_TRUE;
    ret = fetch_window(ctx);
    ctx->busy = FLB_FALSE;
    if (ret != 0) {
        flb_plg_error(ins, "watch collection failed, retaining cursor");
    }
    FLB_INPUT_RETURN(ret);
}

static int cb_exit(void *data, struct flb_config *config)
{
    struct tensorust *ctx = data;

    if (ctx) {
        if (ctx->upstream) {
            flb_upstream_destroy(ctx->upstream);
        }
        if (ctx->tls) {
            flb_tls_destroy(ctx->tls);
        }
        flb_free(ctx);
    }
    return 0;
}

static int cb_init(struct flb_input_instance *ins, struct flb_config *config,
                   void *data)
{
    struct tensorust *ctx;

    ctx = flb_calloc(1, sizeof(struct tensorust));
    if (!ctx) {
        flb_errno();
        return -1;
    }
    ctx->ins = ins;
    if (flb_input_config_map_set(ins, ctx) != 0 || !valid_id(ctx->watch_id)) {
        flb_plg_error(ins, "watch_id must identify a public Tensorust watch");
        goto error;
    }
    if (ctx->interval < 300) {
        flb_plg_error(ins, "scrape_interval must be at least five minutes");
        goto error;
    }
    ctx->tls = flb_tls_create(FLB_TLS_CLIENT_MODE, FLB_TRUE, 0, WATCH_HOST,
                              NULL, NULL, NULL, NULL, NULL);
    if (!ctx->tls || flb_tls_set_verify_hostname(ctx->tls, FLB_TRUE) != 0) {
        goto error;
    }
    ctx->upstream = flb_upstream_create(config, WATCH_HOST, 443,
                                        FLB_IO_TCP | FLB_IO_TLS, ctx->tls);
    if (!ctx->upstream || flb_input_upstream_set(ctx->upstream, ins) != 0) {
        goto error;
    }

    ctx->timer = flb_input_set_collector_time(ins, cb_collect, ctx->interval, 0, config);
    if (ctx->timer < 0) {
        goto error;
    }
    ctx->initial = flb_input_set_collector_time(ins, cb_collect, 1, 0, config);
    if (ctx->initial < 0) {
        flb_input_collector_delete(ctx->timer, ins);
        goto error;
    }
    flb_input_set_context(ins, ctx);
    return 0;

error:
    cb_exit(ctx, config);
    return -1;
}

static void cb_pause(void *data, struct flb_config *config)
{
    struct tensorust *ctx = data;

    flb_input_collector_pause(ctx->timer, ctx->ins);
    if (ctx->initial >= 0) {
        flb_input_collector_pause(ctx->initial, ctx->ins);
    }
}

static void cb_resume(void *data, struct flb_config *config)
{
    struct tensorust *ctx = data;

    flb_input_collector_resume(ctx->timer, ctx->ins);
    if (ctx->initial >= 0) {
        flb_input_collector_resume(ctx->initial, ctx->ins);
    }
}

static struct flb_config_map config_map[] = {
    {
        FLB_CONFIG_MAP_STR, "watch_id", NULL,
        0, FLB_TRUE, offsetof(struct tensorust, watch_id),
        "Public Tensorust watch ID. Do not supply credentials or a URL."
    },
    {
        FLB_CONFIG_MAP_TIME, "scrape_interval", "1h",
        0, FLB_TRUE, offsetof(struct tensorust, interval),
        "Time between watch reads (minimum 5m)."
    },
    {0}
};

struct flb_input_plugin in_tensorust_plugin = {
    .name        = "tensorust",
    .description = "Collect public job listing and Instagram post change events",
    .cb_init     = cb_init,
    .cb_collect  = cb_collect,
    .cb_pause    = cb_pause,
    .cb_resume   = cb_resume,
    .cb_exit     = cb_exit,
    .config_map  = config_map,
    .flags       = FLB_INPUT_NET | FLB_INPUT_CORO
};
