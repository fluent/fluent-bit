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

#include <fluent-bit/flb_output_plugin.h>
#include <fluent-bit/flb_input_event.h>
#include <fluent-bit/flb_snappy.h>
#include <fluent-bit/flb_metrics.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_log_event_decoder.h>
#include <fluent-bit/flb_opentelemetry.h>
#include <fluent-bit/flb_ra_key.h>

#include <cfl/cfl.h>
#include <fluent-otel-proto/fluent-otel.h>

#include <fluent-bit/flb_gzip.h>
#include <fluent-bit/flb_zstd.h>
#include <fluent-bit/flb_hash_table.h>
#include <fluent-bit/flb_http_retry_after.h>
#include <fluent-bit/flb_base64.h>

#include <cmetrics/cmetrics.h>
#include <cmetrics/cmt_encode_opentelemetry.h>

#include <ctraces/ctraces.h>
#include <ctraces/ctr_decode_msgpack.h>

#include <cprofiles/cprofiles.h>
#include <cprofiles/cprof_decode_msgpack.h>
#include <cprofiles/cprof_encode_opentelemetry.h>
#ifdef FLB_HAVE_SIGNV4
#ifdef FLB_HAVE_AWS
#include <fluent-bit/flb_signv4.h>
#endif
#endif

#include "opentelemetry.h"
#include "opentelemetry_conf.h"
#include "opentelemetry_utils.h"

#define OTLP_GRPC_STATUS_CANCELLED           1
#define OTLP_GRPC_STATUS_DEADLINE_EXCEEDED   4
#define OTLP_GRPC_STATUS_RESOURCE_EXHAUSTED  8
#define OTLP_GRPC_STATUS_ABORTED            10
#define OTLP_GRPC_STATUS_OUT_OF_RANGE       11
#define OTLP_GRPC_STATUS_UNAVAILABLE        14
#define OTLP_GRPC_STATUS_DATA_LOSS          15
#define OTLP_GRPC_STATUS_UNAUTHENTICATED    16
#define OTLP_GRPC_STATUS_DETAILS_MAX     65536

static int is_http_status_code_retrayable(int http_code)
{
    /*
     * Retrayable HTTP code according to OTLP spec:
     *
     * https://opentelemetry.io/docs/specs/otlp/#retryable-response-codes
     */
    if (http_code == 429 || http_code == 502 ||
        http_code == 503 || http_code == 504) {
        /*
         * a note on HTTP status 500, the document says: "All other 4xx or 5xx
         * response status codes MUST NOT be retried." -- I personally think
         * 500 should be retried in case a proxy fails, but let's honor the docs
         * for now.
         */
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

static int opentelemetry_is_grpc_status_retryable(int status_code)
{
    if (status_code == OTLP_GRPC_STATUS_CANCELLED ||
        status_code == OTLP_GRPC_STATUS_DEADLINE_EXCEEDED ||
        status_code == OTLP_GRPC_STATUS_ABORTED ||
        status_code == OTLP_GRPC_STATUS_OUT_OF_RANGE ||
        status_code == OTLP_GRPC_STATUS_UNAVAILABLE ||
        status_code == OTLP_GRPC_STATUS_DATA_LOSS) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

static int protobuf_read_varint(const unsigned char *buffer, size_t size,
                                size_t *offset, uint64_t *value)
{
    int shift;
    unsigned char byte;
    uint64_t result;

    shift = 0;
    result = 0;
    while (*offset < size && shift < 64) {
        byte = buffer[*offset];
        (*offset)++;
        if (shift == 63 && (byte & 0xfe) != 0) {
            return -1;
        }
        result |= ((uint64_t) (byte & 0x7f)) << shift;
        if ((byte & 0x80) == 0) {
            *value = result;
            return 0;
        }
        shift += 7;
    }

    return -1;
}

static int protobuf_next_field(const unsigned char *buffer, size_t size,
                               size_t *offset, uint64_t *field_number,
                               uint64_t *wire_type, const unsigned char **value,
                               size_t *value_size, uint64_t *varint_value)
{
    uint64_t key;
    uint64_t length;

    *value = NULL;
    *value_size = 0;
    *varint_value = 0;
    if (protobuf_read_varint(buffer, size, offset, &key) != 0) {
        return -1;
    }
    *field_number = key >> 3;
    *wire_type = key & 7;
    if (*field_number == 0) {
        return -1;
    }

    if (*wire_type == 0) {
        return protobuf_read_varint(buffer, size, offset, varint_value);
    }
    if (*wire_type == 1) {
        if (size - *offset < 8) {
            return -1;
        }
        *offset += 8;
        return 0;
    }
    if (*wire_type == 2) {
        if (protobuf_read_varint(buffer, size, offset, &length) != 0 ||
            length > size - *offset) {
            return -1;
        }
        *value = buffer + *offset;
        *value_size = (size_t) length;
        *offset += (size_t) length;
        return 0;
    }
    if (*wire_type == 5) {
        if (size - *offset < 4) {
            return -1;
        }
        *offset += 4;
        return 0;
    }

    return -1;
}

static int protobuf_retry_duration(const unsigned char *buffer, size_t size,
                                   uint64_t *delay_ms)
{
    int seconds_found;
    int nanos_found;
    size_t offset;
    size_t value_size;
    uint64_t field_number;
    uint64_t wire_type;
    uint64_t value;
    uint64_t seconds;
    uint64_t nanos;
    const unsigned char *bytes;

    offset = 0;
    seconds = 0;
    nanos = 0;
    seconds_found = FLB_FALSE;
    nanos_found = FLB_FALSE;
    while (offset < size) {
        if (protobuf_next_field(buffer, size, &offset, &field_number,
                                &wire_type, &bytes, &value_size, &value) != 0) {
            return FLB_RETRY_AFTER_INVALID;
        }
        if (field_number == 1 && wire_type == 0) {
            seconds = value;
            seconds_found = FLB_TRUE;
        }
        else if (field_number == 2 && wire_type == 0) {
            nanos = value;
            nanos_found = FLB_TRUE;
        }
    }

    if (seconds_found == FLB_FALSE && nanos_found == FLB_FALSE) {
        *delay_ms = 0;
        return FLB_RETRY_AFTER_VALID;
    }
    if (seconds > INT64_MAX || nanos > 999999999) {
        return FLB_RETRY_AFTER_INVALID;
    }
    if (seconds > (UINT64_MAX - 999) / 1000) {
        *delay_ms = UINT64_MAX;
        return FLB_RETRY_AFTER_SATURATED;
    }

    *delay_ms = seconds * 1000 + (nanos + 999999) / 1000000;
    return FLB_RETRY_AFTER_VALID;
}

static int protobuf_retry_info(const unsigned char *buffer, size_t size,
                               uint64_t *delay_ms)
{
    size_t offset;
    size_t value_size;
    uint64_t field_number;
    uint64_t wire_type;
    uint64_t value;
    const unsigned char *bytes;

    offset = 0;
    while (offset < size) {
        if (protobuf_next_field(buffer, size, &offset, &field_number,
                                &wire_type, &bytes, &value_size, &value) != 0) {
            return FLB_RETRY_AFTER_INVALID;
        }
        if (field_number == 1 && wire_type == 2) {
            return protobuf_retry_duration(bytes, value_size, delay_ms);
        }
    }

    return FLB_RETRY_AFTER_INVALID;
}

static int protobuf_type_is_retry_info(const unsigned char *value, size_t size)
{
    static const char suffix[] = "/google.rpc.RetryInfo";

    if (size < sizeof(suffix) - 1) {
        return FLB_FALSE;
    }

    return memcmp(value + size - (sizeof(suffix) - 1),
                  suffix, sizeof(suffix) - 1) == 0;
}

static int protobuf_any_retry_info(const unsigned char *buffer, size_t size,
                                   uint64_t *delay_ms)
{
    int retry_info_type;
    size_t offset;
    size_t value_size;
    size_t retry_info_size;
    uint64_t field_number;
    uint64_t wire_type;
    uint64_t value;
    const unsigned char *bytes;
    const unsigned char *retry_info;

    offset = 0;
    retry_info = NULL;
    retry_info_size = 0;
    retry_info_type = FLB_FALSE;
    while (offset < size) {
        if (protobuf_next_field(buffer, size, &offset, &field_number,
                                &wire_type, &bytes, &value_size, &value) != 0) {
            return FLB_RETRY_AFTER_INVALID;
        }
        if (field_number == 1 && wire_type == 2) {
            retry_info_type = protobuf_type_is_retry_info(bytes, value_size);
        }
        else if (field_number == 2 && wire_type == 2) {
            retry_info = bytes;
            retry_info_size = value_size;
        }
    }

    if (retry_info_type == FLB_TRUE && retry_info != NULL) {
        return protobuf_retry_info(retry_info, retry_info_size, delay_ms);
    }

    return FLB_RETRY_AFTER_ABSENT;
}

static int protobuf_status_retry_info(const unsigned char *buffer, size_t size,
                                      uint64_t *delay_ms)
{
    int status;
    size_t offset;
    size_t value_size;
    uint64_t field_number;
    uint64_t wire_type;
    uint64_t value;
    const unsigned char *bytes;

    status = FLB_RETRY_AFTER_ABSENT;
    offset = 0;
    while (offset < size) {
        if (protobuf_next_field(buffer, size, &offset, &field_number,
                                &wire_type, &bytes, &value_size, &value) != 0) {
            return FLB_RETRY_AFTER_INVALID;
        }
        if (field_number == 3 && wire_type == 2) {
            status = protobuf_any_retry_info(bytes, value_size, delay_ms);
            if (status != FLB_RETRY_AFTER_ABSENT) {
                return status;
            }
        }
    }

    return status;
}

static int opentelemetry_parse_grpc_retry_info(cfl_sds_t encoded,
                                               uint64_t *delay_ms)
{
    int result;
    size_t encoded_size;
    size_t padded_size;
    size_t padding_size;
    size_t decoded_size;
    unsigned char *padded;
    unsigned char *decoded;

    if (encoded == NULL) {
        return FLB_RETRY_AFTER_INVALID;
    }

    encoded_size = cfl_sds_len(encoded);
    if (encoded_size == 0 || encoded_size > OTLP_GRPC_STATUS_DETAILS_MAX ||
        encoded_size % 4 == 1) {
        return FLB_RETRY_AFTER_INVALID;
    }

    padding_size = (4 - encoded_size % 4) % 4;
    padded_size = encoded_size + padding_size;
    padded = flb_malloc(padded_size);
    if (padded == NULL) {
        return FLB_RETRY_AFTER_INVALID;
    }
    memcpy(padded, encoded, encoded_size);
    memset(padded + encoded_size, '=', padding_size);

    decoded = flb_malloc(padded_size);
    if (decoded == NULL) {
        flb_free(padded);
        return FLB_RETRY_AFTER_INVALID;
    }
    result = flb_base64_decode(decoded, padded_size, &decoded_size,
                               padded, padded_size);
    flb_free(padded);
    if (result == 0) {
        result = protobuf_status_retry_info(decoded, decoded_size, delay_ms);
    }
    else {
        result = FLB_RETRY_AFTER_INVALID;
    }
    flb_free(decoded);

    return result;
}

static int opentelemetry_lookup_header_value(struct flb_hash_table *table,
                                             const char *name,
                                             cfl_sds_t *out_value)
{
    void   *value;
    size_t  value_length;
    int     result;

    if (table == NULL) {
        return FLB_FALSE;
    }

    result = flb_hash_table_get(table,
                                name,
                                strlen(name),
                                &value,
                                &value_length);

    if (result == -1) {
        return FLB_FALSE;
    }

    *out_value = cfl_sds_create_len((const char *) value, value_length);

    if (*out_value == NULL) {
        return FLB_FALSE;
    }

    return FLB_TRUE;
}

static int64_t opentelemetry_wall_time_ms(void)
{
    time_t wall_time;

    wall_time = time(NULL);
    if (wall_time < 0 || (uint64_t) wall_time > (uint64_t) INT64_MAX / 1000) {
        return 0;
    }

    return (int64_t) wall_time * 1000;
}

static int opentelemetry_parse_retry_after_value(cfl_sds_t value,
                                                 int64_t wall_time_ms,
                                                 uint64_t *delay_ms)
{
    if (value == NULL) {
        return FLB_RETRY_AFTER_ABSENT;
    }

    return flb_http_retry_after_parse(value, cfl_sds_len(value),
                                      wall_time_ms, delay_ms);
}

static int opentelemetry_apply_retry_after_response(
               struct flb_http_response *response,
               struct flb_output_flush *out_flush)
{
    int status;
    int trailer_status;
    int64_t wall_time_ms;
    uint64_t delay_ms;
    uint64_t trailer_delay_ms;
    cfl_sds_t value;

    wall_time_ms = opentelemetry_wall_time_ms();
    delay_ms = 0;
    trailer_delay_ms = 0;
    value = NULL;
    status = FLB_RETRY_AFTER_ABSENT;
    if (opentelemetry_lookup_header_value(response->headers,
                                          "retry-after", &value) == FLB_TRUE) {
        status = opentelemetry_parse_retry_after_value(value, wall_time_ms,
                                                       &delay_ms);
        cfl_sds_destroy(value);
    }

    value = NULL;
    trailer_status = FLB_RETRY_AFTER_ABSENT;
    if (opentelemetry_lookup_header_value(response->trailer_headers,
                                          "retry-after", &value) == FLB_TRUE) {
        trailer_status = opentelemetry_parse_retry_after_value(
                             value, wall_time_ms, &trailer_delay_ms);
        cfl_sds_destroy(value);
    }
    if ((trailer_status == FLB_RETRY_AFTER_VALID ||
         trailer_status == FLB_RETRY_AFTER_SATURATED) &&
        ((status != FLB_RETRY_AFTER_VALID &&
          status != FLB_RETRY_AFTER_SATURATED) ||
         trailer_delay_ms > delay_ms)) {
        status = trailer_status;
        delay_ms = trailer_delay_ms;
    }

    if (status == FLB_RETRY_AFTER_VALID || status == FLB_RETRY_AFTER_SATURATED) {
        flb_output_set_retry_after(out_flush, delay_ms);
    }

    return status;
}

static int opentelemetry_apply_legacy_retry_after(
               struct flb_http_client *client,
               struct flb_output_flush *out_flush)
{
    int status;
    int trailer_status;
    uint64_t delay_ms;
    uint64_t trailer_delay_ms;
    size_t invalid_count;
    size_t trailer_invalid_count;
    int64_t wall_time_ms;

    status = FLB_RETRY_AFTER_ABSENT;
    delay_ms = 0;
    invalid_count = 0;
    wall_time_ms = opentelemetry_wall_time_ms();
    if (client->resp.data != NULL && client->resp.headers_end != NULL) {
        status = flb_http_retry_after_parse_headers(
                     client->resp.data,
                     (size_t) (client->resp.headers_end - client->resp.data),
                     wall_time_ms, &delay_ms, &invalid_count);
    }

    if (client->resp.trailer_buf != NULL && client->resp.trailer_size > 0) {
        trailer_delay_ms = 0;
        trailer_invalid_count = 0;
        trailer_status = flb_http_retry_after_parse_headers(
                             client->resp.trailer_buf,
                             client->resp.trailer_size,
                             wall_time_ms, &trailer_delay_ms,
                             &trailer_invalid_count);
        if ((trailer_status == FLB_RETRY_AFTER_VALID ||
             trailer_status == FLB_RETRY_AFTER_SATURATED) &&
            ((status != FLB_RETRY_AFTER_VALID &&
              status != FLB_RETRY_AFTER_SATURATED) ||
             trailer_delay_ms > delay_ms)) {
            status = trailer_status;
            delay_ms = trailer_delay_ms;
        }
    }

    if (status == FLB_RETRY_AFTER_VALID || status == FLB_RETRY_AFTER_SATURATED) {
        flb_output_set_retry_after(out_flush, delay_ms);
    }

    return status;
}

static int opentelemetry_apply_grpc_retry_info(
               struct flb_http_response *response,
               struct flb_output_flush *out_flush)
{
    int status;
    uint64_t delay_ms;
    cfl_sds_t value;

    value = NULL;
    if (opentelemetry_lookup_header_value(response->trailer_headers,
                                          "grpc-status-details-bin",
                                          &value) == FLB_FALSE) {
        opentelemetry_lookup_header_value(response->headers,
                                          "grpc-status-details-bin",
                                          &value);
    }
    if (value == NULL) {
        return FLB_RETRY_AFTER_ABSENT;
    }

    delay_ms = 0;
    status = opentelemetry_parse_grpc_retry_info(value, &delay_ms);
    cfl_sds_destroy(value);
    if (status == FLB_RETRY_AFTER_VALID || status == FLB_RETRY_AFTER_SATURATED) {
        flb_output_set_retry_after(out_flush, delay_ms);
    }

    return status;
}

static int opentelemetry_check_grpc_status(struct opentelemetry_context *ctx,
                                           struct flb_http_response *response,
                                           struct flb_output_flush *out_flush)
{
    cfl_sds_t grpc_message;
    cfl_sds_t grpc_status_text;
    char     *grpc_status_end;
    long      parsed_grpc_status;
    int      grpc_status;
    int       result;
    int       retry_info_status;

    grpc_message = NULL;
    grpc_status_text = NULL;
    grpc_status = 0;
    result = FLB_OK;
    retry_info_status = FLB_RETRY_AFTER_ABSENT;

    /* ref: https://grpc.io/docs/guides/status-codes/ */
    if (opentelemetry_lookup_header_value(response->trailer_headers,
                                          "grpc-status",
                                          &grpc_status_text) == FLB_FALSE &&
        opentelemetry_lookup_header_value(response->headers,
                                          "grpc-status",
                                          &grpc_status_text) == FLB_FALSE) {

        return FLB_OK;
    }

    grpc_status_end = NULL;
    parsed_grpc_status = strtol(grpc_status_text, &grpc_status_end, 10);
    if (grpc_status_end == grpc_status_text || *grpc_status_end != '\0' ||
        parsed_grpc_status < 0 || parsed_grpc_status > 16) {
        cfl_sds_destroy(grpc_status_text);
        return FLB_ERROR;
    }
    grpc_status = (int) parsed_grpc_status;

    if (opentelemetry_lookup_header_value(response->trailer_headers,
                                          "grpc-message",
                                          &grpc_message) == FLB_FALSE) {
        opentelemetry_lookup_header_value(response->headers,
                                          "grpc-message",
                                          &grpc_message);
    }

    if (grpc_status != 0) {
        if (grpc_message != NULL) {
            flb_plg_error(ctx->ins,
                          "grpc-status=%d, grpc-message=%s",
                          grpc_status,
                          grpc_message);
        }
        else {
            flb_plg_error(ctx->ins, "grpc-status=%d", grpc_status);
        }

        if (grpc_status == OTLP_GRPC_STATUS_UNAUTHENTICATED &&
            ctx->oauth2_ctx != NULL) {
            flb_oauth2_invalidate_token(ctx->oauth2_ctx);
            result = FLB_RETRY;
        }
        else if (grpc_status == OTLP_GRPC_STATUS_RESOURCE_EXHAUSTED ||
                 grpc_status == OTLP_GRPC_STATUS_UNAVAILABLE) {
            retry_info_status = opentelemetry_apply_grpc_retry_info(response,
                                                                    out_flush);
            if (retry_info_status == FLB_RETRY_AFTER_VALID ||
                retry_info_status == FLB_RETRY_AFTER_SATURATED) {
                result = FLB_THROTTLE;
            }
            else if (grpc_status == OTLP_GRPC_STATUS_RESOURCE_EXHAUSTED) {
                result = FLB_ERROR;
            }
            else {
                result = FLB_RETRY;
            }
        }
        else if (opentelemetry_is_grpc_status_retryable(grpc_status)) {
            result = FLB_RETRY;
        }
        else {
            result = FLB_ERROR;
        }
    }

    if (grpc_message != NULL) {
        cfl_sds_destroy(grpc_message);
    }

    if (grpc_status_text != NULL) {
        cfl_sds_destroy(grpc_status_text);
    }

    return result;
}

/*
 * Check the tag with the same rules the HTTP clients apply when the header
 * is added. A tag they would reject, for example one with a control
 * character, is skipped here instead of failing the request on every retry.
 */
static int opentelemetry_tag_is_valid_header_value(struct opentelemetry_context *ctx,
                                                   const char *tag,
                                                   int tag_len)
{
    if (tag == NULL || tag_len <= 0) {
        return FLB_FALSE;
    }

    if (flb_http_header_validate(ctx->header_tag, flb_sds_len(ctx->header_tag),
                                 tag, tag_len) != 0) {
        return FLB_FALSE;
    }

    return FLB_TRUE;
}

int opentelemetry_legacy_post(struct opentelemetry_context *ctx,
                              const void *body, size_t body_len,
                              const char *tag, int tag_len,
                              const char *uri,
                              struct flb_output_flush *out_flush)
{
    size_t                     final_body_len;
    void                      *final_body;
    int                        compressed;
    int                        out_ret;
    size_t                     b_sent;
    struct flb_connection     *u_conn;
    struct mk_list            *head;
    int                        ret;
    struct flb_slist_entry    *key;
    struct flb_slist_entry    *val;
    struct flb_config_map_val *mv;
    struct flb_http_client    *c;
#if defined(FLB_HAVE_SIGNV4) && defined(FLB_HAVE_AWS)
    flb_sds_t                 signature = NULL;
#endif
    int                       retry_after_status;

    compressed = FLB_FALSE;

    u_conn = flb_upstream_conn_get(ctx->u);

    if (u_conn == NULL) {
        flb_plg_error(ctx->ins,
                      "no upstream connections available to %s:%i",
                      ctx->u->tcp_host,
                      ctx->u->tcp_port);

        return FLB_RETRY;
    }

    if (ctx->compress_gzip) {
        ret = flb_gzip_compress((void *) body, body_len,
                                &final_body, &final_body_len);

        if (ret == 0) {
            compressed = FLB_TRUE;
        }
        else {
            flb_plg_error(ctx->ins, "cannot gzip payload, disabling compression");
        }
    }
    else if (ctx->compress_zstd) {
        ret = flb_zstd_compress((void *) body, body_len,
                                &final_body, &final_body_len);

        if (ret == 0) {
            compressed = FLB_TRUE;
        }
        else {
            flb_plg_error(ctx->ins, "cannot zstd payload, disabling compression");
        }
    }
    else {
        final_body = (void *) body;
        final_body_len = body_len;
    }

    /* Create HTTP client context */
    c = flb_http_client(u_conn, FLB_HTTP_POST, uri,
                        final_body, final_body_len,
                        ctx->host, ctx->port,
                        ctx->proxy, 0);

    if (c == NULL) {
        flb_plg_error(ctx->ins, "error initializing http client");

        if (compressed) {
            flb_free(final_body);
        }

        flb_upstream_conn_release(u_conn);

        return FLB_RETRY;
    }

    if (c->proxy.host != NULL) {
        flb_plg_debug(ctx->ins, "[http_client] proxy host: %s port: %i",
                      c->proxy.host, c->proxy.port);
    }

    /* Allow duplicated headers ? */
    flb_http_allow_duplicated_headers(c, FLB_FALSE);

    /*
     * Direct assignment of the callback context to the HTTP client context.
     * This needs to be improved through a more clean API.
     */
    c->cb_ctx = ctx->ins->callback;

    flb_http_add_header(c,
                        FLB_OPENTELEMETRY_CONTENT_TYPE_HEADER_NAME,
                        sizeof(FLB_OPENTELEMETRY_CONTENT_TYPE_HEADER_NAME) - 1,
                        FLB_OPENTELEMETRY_MIME_PROTOBUF_LITERAL,
                        sizeof(FLB_OPENTELEMETRY_MIME_PROTOBUF_LITERAL) - 1);

    /* Basic Auth headers */
    if (ctx->http_user != NULL &&
        ctx->http_passwd != NULL) {
        flb_http_basic_auth(c, ctx->http_user, ctx->http_passwd);
    }

    flb_http_add_header(c, "User-Agent", 10, "Fluent-Bit", 10);

    flb_config_map_foreach(head, mv, ctx->headers) {
        key = mk_list_entry_first(mv->val.list, struct flb_slist_entry, _head);
        val = mk_list_entry_last(mv->val.list, struct flb_slist_entry, _head);

        flb_http_add_header(c,
                            key->str, flb_sds_len(key->str),
                            val->str, flb_sds_len(val->str));
    }

    if (ctx->header_tag != NULL) {
        if (opentelemetry_tag_is_valid_header_value(ctx, tag, tag_len)) {
            flb_http_add_header(c,
                                ctx->header_tag,
                                flb_sds_len(ctx->header_tag),
                                tag, tag_len);
        }
        else {
            flb_plg_warn(ctx->ins, "tag can't be used as a header value, "
                         "skipping header '%s'", ctx->header_tag);
        }
    }

#ifdef FLB_HAVE_SIGNV4
#ifdef FLB_HAVE_AWS
    if (ctx->has_aws_auth == FLB_TRUE) {
        flb_plg_debug(ctx->ins, "signing request with AWS SigV4");
        signature = flb_signv4_do(c,
                                  FLB_TRUE,
                                  FLB_TRUE,
                                  time(NULL),
                                  (char *) ctx->aws_region,
                                  (char *) ctx->aws_service,
                                  0, NULL,
                                  ctx->aws_provider);

        if (!signature) {
            flb_plg_error(ctx->ins, "could not sign request with sigv4");
            out_ret = FLB_RETRY;
            goto cleanup;
        }
        flb_sds_destroy(signature);
        signature = NULL;
    }
#endif
#endif

    if (compressed) {
        if (ctx->compress_gzip) {
            flb_http_set_content_encoding_gzip(c);
        }
        else if (ctx->compress_zstd) {
            flb_http_set_content_encoding_zstd(c);
        }
    }

    /* Map debug callbacks */
    flb_http_client_debug(c, ctx->ins->callback);

    ret = flb_http_do_with_oauth2(c, &b_sent, ctx->oauth2_ctx);

    if (ret == 0) {
        /*
         * Only allow the following HTTP status:
         *
         * - 200: OK
         * - 201: Created
         * - 202: Accepted
         * - 203: no authorative resp
         * - 204: No Content
         * - 205: Reset content
         *
         */
        if (c->resp.status < 200 || c->resp.status > 205) {
            if (ctx->log_response_payload &&
                c->resp.payload != NULL &&
                c->resp.payload_size > 0) {
                flb_plg_error(ctx->ins, "%s:%i, HTTP status=%i\n%.*s",
                              ctx->host, ctx->port,
                              c->resp.status,
                              (int) c->resp.payload_size,
                              c->resp.payload);
            }
            else {
                flb_plg_error(ctx->ins, "%s:%i, HTTP status=%i",
                              ctx->host, ctx->port, c->resp.status);
            }

            /* Retryable status codes according to OTLP spec */
            retry_after_status = FLB_RETRY_AFTER_ABSENT;
            if (c->resp.status == 429 || c->resp.status == 503) {
                retry_after_status = opentelemetry_apply_legacy_retry_after(
                                         c, out_flush);
            }
            if (c->resp.status == 429 ||
                (c->resp.status == 503 &&
                 (retry_after_status == FLB_RETRY_AFTER_VALID ||
                  retry_after_status == FLB_RETRY_AFTER_SATURATED))) {
                out_ret = FLB_THROTTLE;
            }
            else if (is_http_status_code_retrayable(c->resp.status) == FLB_TRUE) {
                out_ret = FLB_RETRY;
            }
            else {
                out_ret = FLB_ERROR;
            }
        }
        else {
            if (ctx->log_response_payload && c->resp.payload != NULL && c->resp.payload_size > 2) {
                flb_plg_info(ctx->ins, "%s:%i, HTTP status=%i%.*s",
                             ctx->host, ctx->port,
                             c->resp.status,
                             (int) c->resp.payload_size,
                             c->resp.payload);
            }
            else {
                flb_plg_info(ctx->ins, "%s:%i, HTTP status=%i",
                             ctx->host, ctx->port,
                             c->resp.status);
            }

            out_ret = FLB_OK;
        }
    }
    else {
        flb_plg_error(ctx->ins, "could not flush records to %s:%i (http_do=%i)",
                      ctx->host, ctx->port, ret);

        out_ret = FLB_RETRY;
    }

cleanup:
    if (compressed) {
        flb_free(final_body);
    }

    /* Destroy HTTP client context */
    flb_http_client_destroy(c);

    /* Release the TCP connection */
    flb_upstream_conn_release(u_conn);

    return out_ret;
}

int opentelemetry_post(struct opentelemetry_context *ctx,
                       const void *body, size_t body_len,
                       const char *tag, int tag_len,
                       const char *http_uri,
                       const char *grpc_uri,
                       struct flb_output_flush *out_flush)
{
    flb_sds_t                 oauth2_token;
    const char               *compression_algorithm;
    uint32_t                  wire_message_length;
    size_t                    grpc_body_length;
    cfl_sds_t                 sds_result;
    cfl_sds_t                 grpc_body;
    struct flb_http_response *response;
    struct flb_http_request  *request;
    int                       out_ret = FLB_RETRY;
    int                       result;
    int                       retry_after_status;

    oauth2_token = NULL;

    if (!ctx->enable_http2_flag) {
        return opentelemetry_legacy_post(ctx,
                                         body, body_len,
                                         tag, tag_len,
                                         http_uri, out_flush);
    }

    compression_algorithm = NULL;

    request = flb_http_client_request_builder(
                    &ctx->http_client,
                    FLB_HTTP_CLIENT_ARGUMENT_METHOD(FLB_HTTP_POST),
                    FLB_HTTP_CLIENT_ARGUMENT_HOST(ctx->host),
                    FLB_HTTP_CLIENT_ARGUMENT_USER_AGENT("Fluent-Bit"),
                    FLB_HTTP_CLIENT_ARGUMENT_HEADERS(
                        FLB_HTTP_CLIENT_HEADER_CONFIG_MAP_LIST,
                        ctx->headers));

    if (request == NULL) {
        flb_plg_error(ctx->ins, "error initializing http request");

        return FLB_RETRY;
    }

    if (ctx->header_tag != NULL) {
        if (opentelemetry_tag_is_valid_header_value(ctx, tag, tag_len)) {
            result = flb_http_request_set_header(request,
                                                 ctx->header_tag,
                                                 flb_sds_len(ctx->header_tag),
                                                 (char *) tag, tag_len);

            if (result != 0) {
                flb_plg_error(ctx->ins, "failed to set header '%s'",
                              ctx->header_tag);
                flb_http_client_request_destroy(request, FLB_TRUE);

                return FLB_RETRY;
            }
        }
        else {
            flb_plg_warn(ctx->ins, "tag can't be used as a header value, "
                         "skipping header '%s'", ctx->header_tag);
        }
    }

    if (request->protocol_version == HTTP_PROTOCOL_VERSION_20 &&
        ctx->enable_grpc_flag) {
        /* nghttp2 does not automatically add the TE header because it is not
         * tied to the gRPC semantics, so we must set the required
         * "te: trailers" header explicitly for gRPC-over-HTTP/2.
         */
        result = flb_http_request_set_header(request,
                                             "te", 2,
                                             "trailers", 8);

        if (result != 0) {
            flb_plg_error(ctx->ins, "failed to set gRPC TE header");
            flb_http_client_request_destroy(request, FLB_TRUE);

            return FLB_RETRY;
        }

        grpc_body = cfl_sds_create_size(body_len + 5);

        if (grpc_body == NULL) {
            flb_http_client_request_destroy(request, FLB_TRUE);

            return FLB_RETRY;
        }

        wire_message_length = (uint32_t) body_len;

        sds_result = cfl_sds_cat(grpc_body, "\x00----", 5);

        if (sds_result == NULL) {
            flb_http_client_request_destroy(request, FLB_TRUE);

            cfl_sds_destroy(grpc_body);

            return FLB_RETRY;
        }

        grpc_body = sds_result;

        ((uint8_t *) grpc_body)[1] = (wire_message_length & 0xFF000000) >> 24;
        ((uint8_t *) grpc_body)[2] = (wire_message_length & 0x00FF0000) >> 16;
        ((uint8_t *) grpc_body)[3] = (wire_message_length & 0x0000FF00) >> 8;
        ((uint8_t *) grpc_body)[4] = (wire_message_length & 0x000000FF) >> 0;

        sds_result = cfl_sds_cat(grpc_body, body, body_len);

        if (sds_result == NULL) {
            flb_http_client_request_destroy(request, FLB_TRUE);

            cfl_sds_destroy(grpc_body);

            return FLB_RETRY;
        }

        grpc_body = sds_result;

        grpc_body_length = cfl_sds_len(grpc_body);

        result = flb_http_request_set_parameters(request,
                    FLB_HTTP_CLIENT_ARGUMENT_URI(grpc_uri),
                    FLB_HTTP_CLIENT_ARGUMENT_CONTENT_TYPE(
                    "application/grpc"),
                    FLB_HTTP_CLIENT_ARGUMENT_BODY(grpc_body,
                                                  grpc_body_length,
                                                  compression_algorithm));

        cfl_sds_destroy(grpc_body);

        if (result  != 0) {
            flb_http_client_request_destroy(request, FLB_TRUE);

            return FLB_RETRY;
        }
    }
    else {
        if (ctx->compress_gzip == FLB_TRUE) {
            compression_algorithm = "gzip";
        }
        else if (ctx->compress_zstd == FLB_TRUE) {
            compression_algorithm = "zstd";
        }

        result = flb_http_request_set_parameters(request,
                        FLB_HTTP_CLIENT_ARGUMENT_URI(http_uri),
                        FLB_HTTP_CLIENT_ARGUMENT_CONTENT_TYPE(
                            FLB_OPENTELEMETRY_MIME_PROTOBUF_LITERAL),
                        FLB_HTTP_CLIENT_ARGUMENT_BODY(body,
                                                      body_len,
                                                      compression_algorithm));

        if (result  != 0) {
            flb_http_client_request_destroy(request, FLB_TRUE);

            return FLB_RETRY;
        }
    }

    if (ctx->oauth2_ctx != NULL && ctx->oauth2_config.enabled == FLB_TRUE) {
        result = flb_oauth2_get_access_token(ctx->oauth2_ctx,
                                             &oauth2_token,
                                             FLB_FALSE);
        if (result != 0 || oauth2_token == NULL) {
            flb_plg_error(ctx->ins, "failed to obtain oauth2 access token");
            flb_http_client_request_destroy(request, FLB_TRUE);

            return FLB_RETRY;
        }

        result = flb_http_request_set_parameters(request,
                    FLB_HTTP_CLIENT_ARGUMENT_BEARER_TOKEN(oauth2_token));

        if (result != 0) {
            flb_plg_error(ctx->ins, "error setting oauth2 authorization data");
            flb_http_client_request_destroy(request, FLB_TRUE);

            return FLB_RETRY;
        }
    }
    else if (ctx->http_user != NULL &&
             ctx->http_passwd != NULL) {
        result = flb_http_request_set_parameters(request,
                    FLB_HTTP_CLIENT_ARGUMENT_BASIC_AUTHORIZATION(
                                                    ctx->http_user,
                                                    ctx->http_passwd));

        if (result  != 0) {
            flb_plg_error(ctx->ins, "error setting http authorization data");
            flb_http_client_request_destroy(request, FLB_TRUE);

            return FLB_RETRY;
        }
    }

#ifdef FLB_HAVE_SIGNV4
#ifdef FLB_HAVE_AWS
    if (ctx->has_aws_auth == FLB_TRUE) {
        result = flb_http_request_perform_signv4_signature(request,
                                                          ctx->aws_region,
                                                          ctx->aws_service,
                                                          ctx->aws_provider);
        if (result != 0) {
            flb_plg_error(ctx->ins, "could not sign request with sigv4");
            flb_http_client_request_destroy(request, FLB_TRUE);
            return FLB_RETRY;
        }
    }
#endif
#endif

    response = flb_http_client_request_execute(request);
    if (response == NULL) {
        result = ((struct flb_http_client_session *)
                  request->stream->parent)->response_limit_exceeded;
        if (result) {
            flb_plg_error(ctx->ins, "HTTP response exceeded configured client limit, "
                          "remote host=%s:%i", ctx->host, ctx->port);
        }
        else {
            flb_plg_warn(ctx->ins, "error performing HTTP request, "
                         "remote host=%s:%i connection error", ctx->host, ctx->port);
        }
        flb_http_client_request_destroy(request, FLB_TRUE);

        return result ? FLB_ERROR : FLB_RETRY;
    }

    if (ctx->oauth2_ctx != NULL && response->status == 401) {
        flb_oauth2_invalidate_token(ctx->oauth2_ctx);
        out_ret = FLB_RETRY;
    }

    /*
     * Only allow the following HTTP status:
     *
     * - 200: OK
     * - 201: Created
     * - 202: Accepted
     * - 203: no authorative resp
     * - 204: No Content
     * - 205: Reset content
     *
     */
    if (response->status < 200 || response->status > 205) {
        if (ctx->log_response_payload &&
            response->body != NULL &&
            cfl_sds_len(response->body) > 0) {
            flb_plg_error(ctx->ins,
                          "%s:%i, HTTP status=%i\n%s",
                          ctx->host,
                          ctx->port,
                          response->status,
                          response->body);
        }
        else {
            flb_plg_error(ctx->ins,
                          "%s:%i, HTTP status=%i",
                          ctx->host,
                          ctx->port,
                          response->status);
        }

        if (ctx->oauth2_ctx != NULL && response->status == 401) {
            /* OAuth2-authenticated 401s should be retried with a fresh token. */
        }
        else {
            retry_after_status = FLB_RETRY_AFTER_ABSENT;
            if (response->status == 429 || response->status == 503) {
                retry_after_status = opentelemetry_apply_retry_after_response(
                                         response, out_flush);
            }
            if (response->status == 429 ||
                (response->status == 503 &&
                 (retry_after_status == FLB_RETRY_AFTER_VALID ||
                  retry_after_status == FLB_RETRY_AFTER_SATURATED))) {
                out_ret = FLB_THROTTLE;
            }
            else if (is_http_status_code_retrayable(response->status) == FLB_TRUE) {
                out_ret = FLB_RETRY;
            }
            else {
                out_ret = FLB_ERROR;
            }
        }
    }
    else {
        if (ctx->log_response_payload &&
            response->body != NULL &&
            cfl_sds_len(response->body) > 0) {
            flb_plg_info(ctx->ins, "%s:%i, HTTP status=%i%s",
                            ctx->host, ctx->port,
                            response->status, response->body);
        }
        else {
            flb_plg_info(ctx->ins, "%s:%i, HTTP status=%i",
                            ctx->host, ctx->port,
                            response->status);
        }

        out_ret = FLB_OK;
    }

    if (ctx->enable_grpc_flag && request->protocol_version == HTTP_PROTOCOL_VERSION_20 && out_ret == FLB_OK) {
        result = opentelemetry_check_grpc_status(ctx, response, out_flush);
        if (result != FLB_OK) {
            out_ret = result;
        }
    }

    flb_http_client_request_destroy(request, FLB_TRUE);

    return out_ret;
}

int otel_process_logs(struct flb_event_chunk *event_chunk,
                      struct flb_output_flush *out_flush,
                      struct flb_input_instance *ins, void *out_context,
                      struct flb_config *config);


static void append_labels(struct opentelemetry_context *ctx,
                          struct cmt *cmt)
{
    struct flb_kv *kv;
    struct mk_list *head;

    mk_list_foreach(head, &ctx->kv_labels) {
        kv = mk_list_entry(head, struct flb_kv, _head);
        cmt_label_add(cmt, kv->key, kv->val);
    }
}

static int opentelemetry_format_test(struct flb_config *config,
                                     struct flb_input_instance *ins,
                                     void *plugin_context,
                                     void *flush_ctx,
                                     int event_type,
                                     const char *tag, int tag_len,
                                     const void *data, size_t bytes,
                                     void **out_data, size_t *out_size)
{
    if (event_type == FLB_INPUT_LOGS) {

    }
    else if (event_type == FLB_INPUT_METRICS) {

    }
    else if (event_type == FLB_INPUT_TRACES) {

    }

    return 0;
}

static int post_metrics_payload(struct opentelemetry_context *ctx,
                                struct flb_event_chunk *event_chunk,
                                flb_sds_t payload,
                                struct flb_output_flush *out_flush)
{
    int result;
    int split_result;
    size_t index;
    struct cmt_opentelemetry_batches *batches;

    if (ctx->metrics_max_datapoints == 0) {
        return opentelemetry_post(ctx,
                                  payload,
                                  flb_sds_len(payload),
                                  event_chunk->tag,
                                  flb_sds_len(event_chunk->tag),
                                  ctx->metrics_uri_sanitized,
                                  ctx->grpc_metrics_uri,
                                  out_flush);
    }

    batches = cmt_encode_opentelemetry_split_payload(
                  payload,
                  flb_sds_len(payload),
                  (size_t) ctx->metrics_max_datapoints,
                  &split_result);
    if (batches == NULL) {
        flb_plg_error(ctx->ins,
                      "could not split metric payload into batches: %i",
                      split_result);
        if (split_result == CMT_ENCODE_OPENTELEMETRY_ALLOCATION_ERROR) {
            return FLB_RETRY;
        }
        return FLB_ERROR;
    }

    result = FLB_OK;
    for (index = 0; index < batches->count; index++) {
        result = opentelemetry_post(ctx,
                                    batches->entries[index].payload,
                                    cfl_sds_len(batches->entries[index].payload),
                                    event_chunk->tag,
                                    flb_sds_len(event_chunk->tag),
                                    ctx->metrics_uri_sanitized,
                                    ctx->grpc_metrics_uri,
                                    out_flush);
        if (result != FLB_OK) {
            if (result == FLB_RETRY && index > 0) {
                flb_plg_warn(ctx->ins,
                             "metric payload partially succeeded (%zu/%zu batches); "
                             "skipping retry to avoid resending accepted data",
                             index,
                             batches->count);
                result = FLB_OK;
            }
            break;
        }
    }

    cmt_encode_opentelemetry_destroy_batches(batches);

    return result;
}

void otel_metrics_apply_cutoff(struct cmt *cmt, int threshold_seconds)
{
    uint64_t threshold_ns;
    uint64_t now;
    uint64_t expiration;

    if (threshold_seconds <= 0) {
        return;
    }
    threshold_ns = (uint64_t) threshold_seconds * 1000000000ULL;
    now = cfl_time_now();
    expiration = (threshold_ns < now) ? (now - threshold_ns) : 0;
    if (expiration > 0) {
        cmt_expire(cmt, expiration);
    }
}

static int process_metrics(struct flb_event_chunk *event_chunk,
                           struct flb_output_flush *out1_flush,
                           struct flb_input_instance *ins, void *out_context,
                           struct flb_config *config)
{
    int c = 0;
    int ok;
    int ret;
    int result;
    cfl_sds_t encoded_chunk;
    flb_sds_t buf = NULL;
    size_t diff = 0;
    size_t off = 0;
    struct cmt *cmt;
    struct opentelemetry_context *ctx = out_context;

    /* Initialize vars */
    ctx = out_context;
    ok = CMT_DECODE_MSGPACK_SUCCESS;
    result = FLB_OK;

    /* Buffer to concatenate multiple metrics contexts */
    buf = flb_sds_create_size(event_chunk->size);
    if (!buf) {
        flb_plg_error(ctx->ins, "could not allocate outgoing buffer");
        return FLB_RETRY;
    }

    flb_plg_debug(ctx->ins, "cmetrics msgpack size: %lu",
                  event_chunk->size);

    /* Decode and encode every CMetric context */
    diff = 0;
    while ((ret = cmt_decode_msgpack_create(&cmt,
                                            (char *) event_chunk->data,
                                            event_chunk->size, &off)) == ok) {
        /* Exclude samples older than the configured cut-off. */
        otel_metrics_apply_cutoff(cmt, ctx->cutoff_threshold);

        /* append labels set by config */
        append_labels(ctx, cmt);

        /* Create a OpenTelemetry payload */
        encoded_chunk = cmt_encode_opentelemetry_create(cmt);
        if (encoded_chunk == NULL) {
            flb_plg_error(ctx->ins,
                          "Error encoding metrics as opentelemetry");
            result = FLB_ERROR;
            cmt_destroy(cmt);
            goto exit;
        }

        flb_plg_debug(ctx->ins, "cmetric_id=%i decoded %lu-%lu payload_size=%lu",
                      c, diff, off, flb_sds_len(encoded_chunk));
        c++;
        diff = off;

        /* concat buffer */
        flb_sds_cat_safe(&buf, encoded_chunk, flb_sds_len(encoded_chunk));

        /* release */
        cmt_encode_opentelemetry_destroy(encoded_chunk);
        cmt_destroy(cmt);
    }

    if (ret == CMT_DECODE_MSGPACK_INSUFFICIENT_DATA && c > 0) {
        flb_plg_debug(ctx->ins, "final payload size: %lu", flb_sds_len(buf));
        if (buf && flb_sds_len(buf) > 0) {
            /* Send HTTP request */
            result = post_metrics_payload(ctx, event_chunk, buf, out1_flush);

            /* Debug http_post() result statuses */
            if (result == FLB_OK) {
                flb_plg_debug(ctx->ins, "http_post result FLB_OK");
            }
            else if (result == FLB_ERROR) {
                flb_plg_debug(ctx->ins, "http_post result FLB_ERROR");
            }
            else if (result == FLB_RETRY) {
                flb_plg_debug(ctx->ins, "http_post result FLB_RETRY");
            }
        }
        flb_sds_destroy(buf);
        buf = NULL;
        return result;
    }
    else {
        flb_plg_error(ctx->ins, "Error decoding msgpack encoded context");
        flb_sds_destroy(buf);
        return FLB_ERROR;
    }

exit:
    if (buf) {
        flb_sds_destroy(buf);
    }
    return result;
}

static int process_traces(struct flb_event_chunk *event_chunk,
                          struct flb_output_flush *out_flush,
                          struct flb_input_instance *ins, void *out_context,
                          struct flb_config *config)
{
    int ret;
    int result;
    cfl_sds_t encoded_chunk;
    flb_sds_t buf = NULL;
    size_t off = 0;
    struct ctrace *ctr;
    struct opentelemetry_context *ctx = out_context;

    /* Initialize vars */
    ctx = out_context;
    result = FLB_OK;

    buf = flb_sds_create_size(event_chunk->size);
    if (!buf) {
        flb_plg_error(ctx->ins, "could not allocate outgoing buffer");
        return FLB_RETRY;
    }

    flb_plg_debug(ctx->ins, "ctraces msgpack size: %lu",
                  event_chunk->size);

    while (off < event_chunk->size) {
        ret = ctr_decode_msgpack_create(&ctr, (char *) event_chunk->data,
                                        event_chunk->size, &off);
        if (ret != CTR_DECODE_MSGPACK_SUCCESS) {
            flb_plg_error(ctx->ins, "could not decode traces msgpack: %d", ret);
            result = FLB_ERROR;
            goto exit;
        }

        /* Create a OpenTelemetry payload */
        encoded_chunk = ctr_encode_opentelemetry_create(ctr);
        if (encoded_chunk == NULL) {
            flb_plg_error(ctx->ins,
                          "Error encoding context as opentelemetry");
            result = FLB_ERROR;
            ctr_destroy(ctr);
            goto exit;
        }

        /* concat buffer */
        ret = flb_sds_cat_safe(&buf, encoded_chunk, flb_sds_len(encoded_chunk));
        if (ret != 0) {
            flb_plg_error(ctx->ins, "Error appending encoded trace to buffer");
            result = FLB_ERROR;
            ctr_encode_opentelemetry_destroy(encoded_chunk);
            ctr_destroy(ctr);
            goto exit;
        }

        /* release */
        ctr_encode_opentelemetry_destroy(encoded_chunk);
        ctr_destroy(ctr);
    }

    flb_plg_debug(ctx->ins, "final payload size: %lu", flb_sds_len(buf));
    if (buf && flb_sds_len(buf) > 0) {
        /* Send HTTP request */
        result = opentelemetry_post(ctx, buf, flb_sds_len(buf),
                                    event_chunk->tag,
                                    flb_sds_len(event_chunk->tag),
                                    ctx->traces_uri_sanitized,
                                    ctx->grpc_traces_uri,
                                    out_flush);

        /* Debug http_post() result statuses */
        if (result == FLB_OK) {
            flb_plg_debug(ctx->ins, "http_post result FLB_OK");
        }
        else if (result == FLB_ERROR) {
            flb_plg_debug(ctx->ins, "http_post result FLB_ERROR");
        }
        else if (result == FLB_RETRY) {
            flb_plg_debug(ctx->ins, "http_post result FLB_RETRY");
        }
    }

exit:
    if (buf) {
        flb_sds_destroy(buf);
    }
    return result;
}

static int process_profiles(struct flb_event_chunk *event_chunk,
                            struct flb_output_flush *out_flush,
                            struct flb_input_instance *ins, void *out_context,
                            struct flb_config *config)
{
    int ret;
    int result;
    cfl_sds_t encoded_chunk;
    flb_sds_t buf = NULL;
    size_t off = 0;
    struct cprof *profiles_context;
    struct opentelemetry_context *ctx = out_context;

    /* Initialize vars */
    ctx = out_context;
    result = FLB_OK;

    buf = flb_sds_create_size(event_chunk->size);
    if (!buf) {
        flb_plg_error(ctx->ins, "could not allocate outgoing buffer");
        return FLB_RETRY;
    }

    flb_plg_debug(ctx->ins, "cprofiles msgpack size: %lu",
                  event_chunk->size);

    while (cprof_decode_msgpack_create(&profiles_context,
                                       (unsigned char *) event_chunk->data,
                                       event_chunk->size, &off) == 0) {
        /* Create a OpenTelemetry payload */
        ret = cprof_encode_opentelemetry_create(&encoded_chunk, profiles_context);
        if (ret != CPROF_ENCODE_OPENTELEMETRY_SUCCESS) {
            flb_plg_error(ctx->ins,
                          "Error encoding context as opentelemetry");
            result = FLB_ERROR;
            cprof_decode_msgpack_destroy(profiles_context);
            goto exit;
        }

        /* concat buffer */
        ret = flb_sds_cat_safe(&buf, encoded_chunk, flb_sds_len(encoded_chunk));
        if (ret != 0) {
            flb_plg_error(ctx->ins, "Error appending encoded profiles to buffer");
            result = FLB_ERROR;
            cprof_encode_opentelemetry_destroy(encoded_chunk);
            cprof_decode_msgpack_destroy(profiles_context);
            goto exit;
        }

        /* release */
        cprof_encode_opentelemetry_destroy(encoded_chunk);
        cprof_decode_msgpack_destroy(profiles_context);
    }

    flb_plg_debug(ctx->ins, "final payload size: %lu", flb_sds_len(buf));
    if (buf && flb_sds_len(buf) > 0) {
        /* Send HTTP request */
        result = opentelemetry_post(ctx, buf, flb_sds_len(buf),
                                    event_chunk->tag,
                                    flb_sds_len(event_chunk->tag),
                                    ctx->profiles_uri_sanitized,
                                    ctx->grpc_profiles_uri,
                                    out_flush);

        /* Debug http_post() result statuses */
        if (result == FLB_OK) {
            flb_plg_debug(ctx->ins, "http_post result FLB_OK");
        }
        else if (result == FLB_ERROR) {
            flb_plg_debug(ctx->ins, "http_post result FLB_ERROR");
        }
        else if (result == FLB_RETRY) {
            flb_plg_debug(ctx->ins, "http_post result FLB_RETRY");
        }
    }

exit:
    if (buf) {
        flb_sds_destroy(buf);
    }
    return result;
}

static int cb_opentelemetry_exit(void *data, struct flb_config *config)
{
    struct mk_list *head;
    struct mk_list *tmp;
    struct flb_connection *connection;
    struct flb_upstream_queue *queue;
    struct opentelemetry_context *ctx;

    ctx = (struct opentelemetry_context *) data;

    /* Worker callbacks have already finished when their pool is joined. */
    if (ctx && ctx->u && !ctx->ins->is_threaded) {
        /* Let callbacks suspended in socket I/O release their HTTP resources. */
        queue = flb_upstream_queue_get(ctx->u);
        mk_list_foreach_safe(head, tmp, &queue->busy_queue) {
            connection = mk_list_entry(head, struct flb_connection, _head);
            if (connection->coroutine && MK_EVENT_IS_REGISTERED((&connection->event))) {
                connection->net_error = ECANCELED;
                connection->recycle = FLB_FALSE;
                shutdown(connection->fd, SHUT_RDWR);
                connection->shutdown_flag = FLB_TRUE;
                mk_event_del(connection->evl, &connection->event);
                flb_coro_resume(connection->coroutine);
            }
        }
    }

    flb_opentelemetry_context_destroy(ctx);

    return 0;
}

static int cb_opentelemetry_init(struct flb_output_instance *ins,
                                 struct flb_config *config,
                                 void *data)
{
    struct opentelemetry_context *ctx;

    ctx = flb_opentelemetry_context_create(ins, config);
    if (!ctx) {
        return -1;
    }

    if (ctx->batch_size <= 0){
        ctx->batch_size = atoi(DEFAULT_LOG_RECORD_BATCH_SIZE);
    }

    if (ctx->metrics_max_datapoints < 0) {
        flb_plg_error(ins, "metrics_max_datapoints must be zero or greater");
        flb_opentelemetry_context_destroy(ctx);
        return -1;
    }

    flb_output_set_context(ins, ctx);

    /*
     * This plugin instance uses the HTTP client interface, let's register
     * it debugging callbacks.
     */
    flb_output_set_http_debug_callbacks(ins);

    return 0;
}

static void cb_opentelemetry_flush(struct flb_event_chunk *event_chunk,
                                   struct flb_output_flush *out_flush,
                                   struct flb_input_instance *ins, void *out_context,
                                   struct flb_config *config)
{
    int result = FLB_RETRY;

    if (event_chunk->type == FLB_INPUT_METRICS){
        result = process_metrics(event_chunk, out_flush, ins, out_context, config);
    }
    else if (event_chunk->type == FLB_INPUT_LOGS){
        result = otel_process_logs(event_chunk, out_flush, ins, out_context, config);
    }
    else if (event_chunk->type == FLB_INPUT_TRACES){
        result = process_traces(event_chunk, out_flush, ins, out_context, config);
    }
    else if (event_chunk->type == FLB_INPUT_PROFILES){
        result = process_profiles(event_chunk, out_flush, ins, out_context, config);
    }

    FLB_OUTPUT_RETURN(result);
}

/* Configuration properties map */
static struct flb_config_map config_map[] = {
    {
     FLB_CONFIG_MAP_SLIST_1, "add_label", NULL,
     FLB_CONFIG_MAP_MULT, FLB_TRUE, offsetof(struct opentelemetry_context,
                                             add_labels),
     "Adds a custom label to the metrics use format: 'add_label name value'"
    },
    {
     FLB_CONFIG_MAP_STR, "http2", "off",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, enable_http2),
     "Enable, disable or force HTTP/2 usage. Accepted values : on, off, force"
    },
    {
     FLB_CONFIG_MAP_BOOL, "grpc", "off",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, enable_grpc_flag),
     "Enable, disable or force gRPC usage. Accepted values : on, off, auto"
    },
    {
     FLB_CONFIG_MAP_STR, "proxy", NULL,
     0, FLB_FALSE, 0,
     "Specify an HTTP Proxy. The expected format of this value is http://host:port. "
    },
    {
     FLB_CONFIG_MAP_STR, "http_user", NULL,
     FLB_CONFIG_MAP_SENSITIVE, FLB_TRUE, offsetof(struct opentelemetry_context, http_user),
     "Set HTTP auth user"
    },
    {
     FLB_CONFIG_MAP_STR, "http_passwd", "",
     FLB_CONFIG_MAP_SENSITIVE, FLB_TRUE, offsetof(struct opentelemetry_context, http_passwd),
     "Set HTTP auth password"
    },
#ifdef FLB_HAVE_SIGNV4
#ifdef FLB_HAVE_AWS
    {
     FLB_CONFIG_MAP_BOOL, "aws_auth", "false",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, has_aws_auth),
     "Enable AWS SigV4 authentication",
    },
    {
     FLB_CONFIG_MAP_STR, "aws_service", "logs",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, aws_service),
     "AWS destination service code, used by SigV4 authentication",
    },
    FLB_AWS_CREDENTIAL_BASE_CONFIG_MAP(FLB_OPENTELEMETRY_AWS_CREDENTIAL_PREFIX),
#endif
#endif
    {
     FLB_CONFIG_MAP_SLIST_1, "header", NULL,
     FLB_CONFIG_MAP_MULT | FLB_CONFIG_MAP_SENSITIVE, FLB_TRUE, offsetof(struct opentelemetry_context, headers),
     "Add a HTTP header key/value pair. Multiple headers can be set"
    },
    {
     FLB_CONFIG_MAP_STR, "header_tag", NULL,
     0, FLB_TRUE, offsetof(struct opentelemetry_context, header_tag),
     "Set a HTTP header whose value is the tag of the records being sent"
    },
    {
     FLB_CONFIG_MAP_STR, "metrics_uri", "/v1/metrics",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, metrics_uri),
     "Specify an optional HTTP URI for the target OTel endpoint."
    },
    {
     FLB_CONFIG_MAP_STR, "grpc_metrics_uri", "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, grpc_metrics_uri),
     "Specify an optional gRPC URI for the target OTel endpoint."
    },
    {
     FLB_CONFIG_MAP_INT, "metrics_max_datapoints", DEFAULT_METRICS_MAX_DATAPOINTS,
     0, FLB_TRUE, offsetof(struct opentelemetry_context, metrics_max_datapoints),
     "Set the maximum number of metric data points per OTLP export request "
     "(0 disables the limit; default: 0)"
    },

    {
     FLB_CONFIG_MAP_INT, "batch_size", DEFAULT_LOG_RECORD_BATCH_SIZE,
      0, FLB_TRUE, offsetof(struct opentelemetry_context, batch_size),
      "Set the maximum number of log records to be flushed at a time"
    },
    {
     FLB_CONFIG_MAP_STR, "compress", NULL,
     0, FLB_FALSE, 0,
     "Set payload compression mechanism. Options available are 'gzip' and 'zstd'."
    },

    /*
     * Logs Properties
     * ---------------
     */
    {
     FLB_CONFIG_MAP_INT, "logs_max_resources", DEFAULT_MAX_RESOURCE_EXPORT,
     0, FLB_TRUE, offsetof(struct opentelemetry_context, max_resources),
     "Set the maximum number of OTLP log resources per export request (0 disables the limit; default: 0)"
    },

    {
     FLB_CONFIG_MAP_INT, "logs_max_scopes", DEFAULT_MAX_SCOPE_EXPORT,
     0, FLB_TRUE, offsetof(struct opentelemetry_context, max_scopes),
     "Set the maximum number of OTLP log scopes per resource (0 disables the limit; default: 0)"
    },

    {
     FLB_CONFIG_MAP_STR, "logs_uri", "/v1/logs",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_uri),
     "Specify an optional HTTP URI for the target OTel endpoint."
    },

    {
     FLB_CONFIG_MAP_STR, "grpc_logs_uri", "/opentelemetry.proto.collector.logs.v1.LogsService/Export",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, grpc_logs_uri),
     "Specify an optional gRPCß URI for the target OTel endpoint."
    },

    {
     FLB_CONFIG_MAP_STR, "logs_body_key", NULL,
     FLB_CONFIG_MAP_MULT, FLB_TRUE, offsetof(struct opentelemetry_context, log_body_key_list_str),
     "Specify an optional HTTP URI for the target OTel endpoint."
    },

    {
     FLB_CONFIG_MAP_BOOL, "logs_body_key_attributes", "false",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_body_key_attributes),
     "If logs_body_key is set and it matched a pattern, this option will include the "
     "remaining fields in the record as attributes."
    },

    {
     FLB_CONFIG_MAP_STR, "traces_uri", "/v1/traces",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, traces_uri),
     "Specify an optional HTTP URI for the target OTel endpoint."
    },
    {
     FLB_CONFIG_MAP_STR, "grpc_traces_uri",
     "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, grpc_traces_uri),
     "Specify an optional gRPC URI for the target OTel endpoint."
    },

    {
     FLB_CONFIG_MAP_STR, "profiles_uri", "/v1development/profiles",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, profiles_uri),
     "Specify an optional HTTP URI for the profiles OTel endpoint."
    },
    {
     FLB_CONFIG_MAP_STR, "grpc_profiles_uri",
     "/opentelemetry.proto.collector.profiles.v1experimental.ProfilesService/Export",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, grpc_profiles_uri),
     "Specify an optional gRPC URI for the profiles OTel endpoint."
    },

    {
     FLB_CONFIG_MAP_BOOL, "log_response_payload", "true",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, log_response_payload),
     "Specify if the response payload should be logged or not"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_metadata_key", "otlp",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_metadata_key),
    },
    {
     FLB_CONFIG_MAP_STR, "logs_observed_timestamp_metadata_key", "$ObservedTimestamp",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_observed_timestamp_metadata_key),
     "Specify an ObservedTimestamp key"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_timestamp_metadata_key", "$Timestamp",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_timestamp_metadata_key),
     "Specify a Timestamp key"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_severity_text_metadata_key", "$SeverityText",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_severity_text_metadata_key),
     "Specify a SeverityText key"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_severity_number_metadata_key", "$SeverityNumber",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_severity_number_metadata_key),
     "Specify a SeverityNumber key"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_trace_flags_metadata_key", "$TraceFlags",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_trace_flags_metadata_key),
     "Specify a TraceFlags key"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_span_id_metadata_key", "$SpanId",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_span_id_metadata_key),
     "Specify a SpanId key"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_trace_id_metadata_key", "$TraceId",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_trace_id_metadata_key),
     "Specify a TraceId key"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_attributes_metadata_key", "$Attributes",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_attributes_metadata_key),
     "Specify an Attributes key"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_instrumentation_scope_metadata_key", "InstrumentationScope",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_instrumentation_scope_metadata_key),
     "Specify an InstrumentationScope key"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_resource_metadata_key", "Resource",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_resource_metadata_key),
     "Specify a Resource key"
    },
        {
     FLB_CONFIG_MAP_STR, "logs_span_id_message_key", "$SpanId",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_span_id_message_key),
     "Specify a SpanId key"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_trace_id_message_key", "$TraceId",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_trace_id_message_key),
     "Specify a TraceId key"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_severity_text_message_key", "$SeverityText",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_severity_text_message_key),
     "Specify a Severity Text key"
    },
    {
     FLB_CONFIG_MAP_STR, "logs_severity_number_message_key", "$SeverityNumber",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, logs_severity_number_message_key),
     "Specify a Severity Number key"
    },
    {
     FLB_CONFIG_MAP_TIME, "cut_off_time", "0",
     0, FLB_TRUE, offsetof(struct opentelemetry_context, cutoff_threshold),
     "Specify an optional filter on metric age. Default 0s"
    },


    /* EOF */
    {0}
};

/* Plugin reference */
struct flb_output_plugin out_opentelemetry_plugin = {
    .name        = "opentelemetry",
    .description = "OpenTelemetry",
    .cb_init     = cb_opentelemetry_init,
    .cb_flush    = cb_opentelemetry_flush,
    .cb_exit     = cb_opentelemetry_exit,
    .config_map  = config_map,
    .event_type  = FLB_OUTPUT_LOGS | FLB_OUTPUT_METRICS | FLB_OUTPUT_TRACES | FLB_OUTPUT_PROFILES,
    .flags       = FLB_OUTPUT_NET | FLB_IO_OPT_TLS,

    .test_formatter.callback = opentelemetry_format_test,
};
