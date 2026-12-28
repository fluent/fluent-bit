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
#include <fluent-bit/flb_error.h>
#include <fluent-bit/flb_input_ingest.h>
#include <fluent-bit/http_server/flb_http_server.h>

#include <cmetrics/cmt_decode_prometheus_remote_write.h>

#include "prom_rw.h"

static int send_response_ng(struct flb_http_response *response,
                            int http_status,
                            char *message)
{
    flb_http_response_set_status(response, http_status);

    if (http_status == 201) {
        flb_http_response_set_message(response, "Created");
    }
    else if (http_status == 200) {
        flb_http_response_set_message(response, "OK");
    }
    else if (http_status == 204) {
        flb_http_response_set_message(response, "No Content");
    }
    else if (http_status == 400) {
        flb_http_response_set_message(response, "Bad Request");
    }
    else if (http_status == 413) {
        flb_http_response_set_message(response, "Payload Too Large");
    }
    else if (http_status == 500) {
        flb_http_response_set_message(response, "Internal Server Error");
    }
    else if (http_status == 503) {
        flb_http_response_set_message(response, "Service Unavailable");
    }

    if (message != NULL) {
        flb_http_response_set_body(response,
                                   (unsigned char *) message,
                                   strlen(message));
    }

    flb_http_response_commit(response);

    return 0;
}

struct staged_request {
    struct flb_input_metric_spool spool;
    struct cmt *single_batch;
    size_t spool_limit;
    size_t batch_count;
    int status;
};

static int stage_batch(struct cmt *batch, int final, void *user_data)
{
    struct staged_request *request = user_data;
    int result;

    request->batch_count++;
    if (final && request->spool.file == NULL) {
        request->single_batch = batch;
        return 0;
    }
    result = flb_input_metric_spool_write(&request->spool, request->spool_limit, batch);
    if (result != 0) {
        if (result == FLB_ERR_PARSE_LIMIT) {
            request->status = FLB_ERR_PARSE_LIMIT;
        }
        else {
            request->status = result == FLB_INPUT_INGRESS_BUSY ? 503 : 500;
        }
    }
    return result;
}

static int process_payload_metrics_ng(struct flb_prom_remote_write *ctx,
                                      struct flb_http_request *request)
{
    struct staged_request staged = {0};
    size_t length = cfl_sds_len(request->body);
    int result;

    staged.spool.ins = ctx->ins;
    staged.spool.validate_context = ctx->validate_spool;
    staged.spool_limit = ctx->max_request_decode_allocation_size;
    result = cmt_decode_prometheus_remote_write_batches(
                 (const uint8_t *) request->body, length, ctx->max_decode_allocation_size,
                 ctx->max_request_decode_allocation_size, stage_batch, &staged);
    if (result != CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
        flb_input_metric_spool_discard(&staged.spool);
        if (result == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED) {
            return 413;
        }
        if (result == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR) {
            return 503;
        }
        return staged.status ? staged.status : 400;
    }

    if (ctx->http_server.workers == 1) {
        if (ctx->ins->ingress_queue_byte_limit > 0 &&
            length > ctx->ins->ingress_queue_byte_limit) {
            if (staged.single_batch != NULL) {
                cmt_destroy(staged.single_batch);
            }
            flb_input_metric_spool_discard(&staged.spool);
            return 503;
        }

        if (staged.single_batch != NULL) {
            result = flb_input_metrics_append(ctx->ins, NULL, 0, staged.single_batch);
            cmt_destroy(staged.single_batch);
        }
        else {
            result = flb_input_metric_spool_append(&staged.spool);
            flb_input_metric_spool_discard(&staged.spool);
        }
    }
    else if (staged.single_batch != NULL) {
        result = flb_input_ingress_queue_metrics(ctx->ins, NULL, 0, staged.single_batch, length);
    }
    else {
        result = flb_input_ingress_queue_metric_spool(ctx->ins, &staged.spool, length);
    }

    if (result != 0) {
        flb_plg_error(ctx->ins, "could not ingest metrics : %d", result);
        if (result == FLB_INPUT_INGRESS_BUSY) {
            return 503;
        }

        return 500;
    }

    flb_plg_debug(ctx->ins, "admitted %zu bytes in %zu metrics batches", length, staged.batch_count);
    return 0;
}

int prom_rw_prot_check_headers(struct flb_http_request *request,
                               struct flb_http_response *response)
{
    struct flb_prom_remote_write *ctx;

    ctx = response->stream->user_data;

    if (request->path == NULL || request->path[0] != '/') {
        send_response_ng(response, 400, "error: invalid request\n");
        return -1;
    }

    if (ctx->uri != NULL && strcmp(request->path, ctx->uri) != 0) {
        send_response_ng(response, 400, "error: invalid endpoint\n");
        return -1;
    }

    if (request->protocol_version == HTTP_PROTOCOL_VERSION_11 &&
        request->host == NULL) {
        send_response_ng(response, 400, "error: missing host header\n");
        return -1;
    }

    if (request->method != HTTP_METHOD_POST) {
        send_response_ng(response, 400, "error: invalid HTTP method\n");
        return -1;
    }

    return 0;
}

int prom_rw_prot_handle_ng(struct flb_http_request *request,
                           struct flb_http_response *response)
{
    struct flb_prom_remote_write *ctx;
    int                           result;

    ctx = (struct flb_prom_remote_write *) response->stream->user_data;

    if (request->body == NULL || cfl_sds_len(request->body) == 0) {
        send_response_ng(response, 400, "error: invalid payload\n");
        return -1;
    }

    if (cfl_sds_len(request->body) > ctx->http_server.max_decoded_body_size) {
        send_response_ng(response, 413, "error: decoded body exceeds size limit\n");
        return -1;
    }

    result = process_payload_metrics_ng(ctx, request);
    if (result != 0) {
        if (result >= 500) {
            send_response_ng(response, result, "error: could not ingest metrics\n");
        }
        else if (result == FLB_ERR_PARSE_LIMIT) {
            send_response_ng(response, 413, "error: staged batch exceeds replay limits\n");
        }
        else if (result == 413) {
            send_response_ng(response, result, "error: decode allocation budget exceeded\n");
        }
        else {
            send_response_ng(response, result, "error: invalid request\n");
        }
        return -1;
    }

    send_response_ng(response, ctx->successful_response_code, NULL);

    return 0;
}
