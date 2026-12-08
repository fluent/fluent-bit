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

#include <fluent-bit/flb_aws_credentials.h>
#include <fluent-bit/flb_aws_util.h>
#include <fluent-bit/flb_base64.h>
#include <fluent-bit/flb_config_map.h>
#include <fluent-bit/flb_http_client.h>
#include <fluent-bit/flb_log_event_decoder.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_output.h>
#include <fluent-bit/flb_output_plugin.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/tls/flb_tls.h>

#include <cfl/cfl_atomic.h>
#include <miniz/miniz.h>

#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "s3tables.h"

#define S3TABLES_DEFAULT_MAX_PAYLOAD_SIZE "48M"
#define S3TABLES_DEFAULT_MAX_RECORDS      "500000"
#define S3TABLES_DEFAULT_PORT             443
#define S3TABLES_CRC32_BASE64_SIZE        9

static struct flb_aws_header content_type_header = {
    .key = "Content-Type",
    .key_len = 12,
    .val = "application/x-ndjson",
    .val_len = 20,
};

static uint64_t mock_call_count;

static int s3tables_plugin_under_test(void)
{
    return getenv("FLB_S3TABLES_PLUGIN_UNDER_TEST") != NULL;
}

void s3tables_mock_call_count_reset(void)
{
    cfl_atomic_store(&mock_call_count, 0);
}

int s3tables_mock_call_count_get(void)
{
    return (int) cfl_atomic_load(&mock_call_count);
}

static void s3tables_mock_call_count_increment(void)
{
    uint64_t current;

    do {
        current = cfl_atomic_load(&mock_call_count);
    } while (!cfl_atomic_compare_exchange(&mock_call_count, current,
                                          current + 1));
}

static struct flb_http_client *s3tables_mock_request(int status,
                                                      const char *payload)
{
    struct flb_http_client *client;

    client = flb_calloc(1, sizeof(struct flb_http_client));
    if (client == NULL) {
        flb_errno();
        return NULL;
    }

    mk_list_init(&client->headers);
    client->resp.status = status;
    client->resp.payload = (char *) payload;
    client->resp.payload_size = strlen(payload);

    return client;
}

static int is_retryable_status(int status, const char *payload,
                               size_t payload_size)
{
    if (status == 408 || status == 409 || status == 429 || status == 500 ||
        status == 502 || status == 503 || status == 504) {
        return FLB_TRUE;
    }

    /*
     * An expired or invalid token is reported as 400 or 403. The AWS client
     * refreshes the credentials when it sees one, but it does not replay the
     * request, so retry the chunk to sign it with the refreshed credentials.
     */
    if ((status == 400 || status == 403) && payload != NULL &&
        payload_size > 0 &&
        flb_aws_is_auth_error((char *) payload, payload_size) == FLB_TRUE) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

/*
 * Read acceptedRows from a PutRows response body without allocating memory,
 * so a failed allocation can't be mistaken for a successful response. The
 * body is a small JSON object such as {"acceptedRows":10}. Returns 0 and sets
 * accepted_rows when the field is present and numeric, or -1 otherwise.
 */
static int s3tables_accepted_rows(const char *payload, size_t payload_size,
                                  int64_t *accepted_rows)
{
    static const char key[] = "\"acceptedRows\"";
    const size_t key_size = sizeof(key) - 1;
    const char *cursor;
    const char *end;
    char number[24];
    char *number_end;
    size_t length;
    size_t index;

    if (payload == NULL || payload_size < key_size) {
        return -1;
    }

    end = payload + payload_size;
    cursor = NULL;
    for (index = 0; index + key_size <= payload_size; index++) {
        if (memcmp(payload + index, key, key_size) == 0) {
            cursor = payload + index + key_size;
            break;
        }
    }
    if (cursor == NULL) {
        return -1;
    }

    while (cursor < end && (*cursor == ' ' || *cursor == '\t' ||
                            *cursor == '\r' || *cursor == '\n')) {
        cursor++;
    }
    if (cursor >= end || *cursor != ':') {
        return -1;
    }
    cursor++;
    while (cursor < end && (*cursor == ' ' || *cursor == '\t' ||
                            *cursor == '\r' || *cursor == '\n')) {
        cursor++;
    }

    length = 0;
    while (cursor + length < end && length < sizeof(number) - 1 &&
           cursor[length] >= '0' && cursor[length] <= '9') {
        number[length] = cursor[length];
        length++;
    }
    if (length == 0) {
        return -1;
    }
    number[length] = '\0';

    *accepted_rows = (int64_t) strtoll(number, &number_end, 10);
    return 0;
}

static int table_arn_account_id(const char *table_arn, char account_id[13])
{
    const char *field_start;
    const char *field_end;
    int field;
    size_t length;
    size_t index;

    field_start = table_arn;
    for (field = 0; field < 4; field++) {
        field_end = strchr(field_start, ':');
        if (field_end == NULL) {
            return -1;
        }
        field_start = field_end + 1;
    }

    field_end = strchr(field_start, ':');
    if (field_end == NULL) {
        return -1;
    }

    length = field_end - field_start;
    if (length != 12) {
        return -1;
    }

    for (index = 0; index < length; index++) {
        if (field_start[index] < '0' || field_start[index] > '9') {
            return -1;
        }
    }

    memcpy(account_id, field_start, length);
    account_id[length] = '\0';
    return 0;
}

static char *s3tables_default_endpoint(const char *table_arn, const char *region)
{
    char account_id[13];
    flb_sds_t endpoint;

    if (table_arn_account_id(table_arn, account_id) != 0) {
        return NULL;
    }

    endpoint = flb_sds_create_size(96 + strlen(region));
    if (endpoint == NULL) {
        flb_errno();
        return NULL;
    }

    endpoint = flb_sds_printf(&endpoint,
                              "%s.putrows.s3tables-data.%s.api.aws",
                              account_id, region);
    if (endpoint == NULL) {
        flb_errno();
        return NULL;
    }

    return endpoint;
}

/*
 * Check that a string is a syntactically valid IPv6 address made of up to
 * eight groups of one to four hexadecimal digits, with at most one "::" that
 * stands for the omitted groups. Dotted IPv4 suffixes are not accepted.
 */
static int s3tables_is_ipv6(const char *address, size_t length)
{
    size_t index;
    size_t group_length;
    int groups;
    int compressed;

    if (length < 2) {
        return FLB_FALSE;
    }

    group_length = 0;
    groups = 0;
    compressed = 0;

    for (index = 0; index < length; index++) {
        if (isxdigit((unsigned char) address[index])) {
            group_length++;
            if (group_length > 4) {
                return FLB_FALSE;
            }
        }
        else if (address[index] == ':') {
            if (group_length > 0) {
                groups++;
                group_length = 0;
            }
            else if (index == 0) {
                /* A leading colon must start "::". */
                if (address[1] != ':') {
                    return FLB_FALSE;
                }
            }
            else {
                /* Two colons in a row. ":::" and a second "::" are invalid. */
                compressed++;
                if (compressed > 1 ||
                    (index >= 2 && address[index - 2] == ':')) {
                    return FLB_FALSE;
                }
            }
        }
        else {
            return FLB_FALSE;
        }
    }

    if (group_length > 0) {
        groups++;
    }
    else if (address[length - 2] != ':') {
        /* A trailing colon must end "::". */
        return FLB_FALSE;
    }

    if (compressed == 0) {
        return groups == 8;
    }
    return groups <= 7;
}

/*
 * Split a custom endpoint into a host name and a port. Accepted forms are
 * [https://]host[:port][/], [https://][ipv6][:port][/], and a bare IPv6
 * address, which uses the default port. The returned host has no brackets.
 * The port defaults to 443.
 */
static int s3tables_parse_endpoint(const char *endpoint, flb_sds_t *host,
                                   int *port)
{
    const char *start;
    const char *end;
    const char *host_start;
    const char *host_end;
    const char *port_start;
    const char *colon;
    char *port_end;
    long value;
    int colons;

    start = removeProtocol((char *) endpoint, "https://");
    end = start + strlen(start);
    while (end > start && end[-1] == '/') {
        end--;
    }
    if (end == start || memchr(start, '/', end - start) != NULL) {
        return -1;
    }

    host_start = start;
    host_end = end;
    port_start = NULL;

    if (*start == '[') {
        host_end = memchr(start, ']', end - start);
        if (host_end == NULL) {
            return -1;
        }
        host_start = start + 1;
        if (s3tables_is_ipv6(host_start, host_end - host_start) == FLB_FALSE) {
            return -1;
        }
        if (host_end + 1 < end) {
            if (host_end[1] != ':') {
                return -1;
            }
            port_start = host_end + 2;
        }
    }
    else {
        colons = 0;
        for (colon = start; colon < end; colon++) {
            if (*colon == ':') {
                colons++;
            }
        }
        if (colons == 1) {
            colon = memchr(start, ':', end - start);
            host_end = colon;
            port_start = colon + 1;
        }
        else if (colons > 1 &&
                 s3tables_is_ipv6(start, end - start) == FLB_FALSE) {
            /* Two or more colons without brackets must be a bare IPv6. */
            return -1;
        }
    }

    if (host_end == host_start) {
        return -1;
    }

    if (port_start != NULL) {
        if (port_start == end) {
            return -1;
        }
        value = strtol(port_start, &port_end, 10);
        if (port_end != end || value < 1 || value > 65535) {
            return -1;
        }
        *port = (int) value;
    }

    *host = flb_sds_create_len(host_start, host_end - host_start);
    if (*host == NULL) {
        flb_errno();
        return -1;
    }
    return 0;
}

static int s3tables_checksum(const char *payload, size_t payload_size,
                             char checksum[9])
{
    uint32_t crc;
    unsigned char bytes[4];
    size_t encoded_size;
    int ret;

    crc = mz_crc32(MZ_CRC32_INIT, (const unsigned char *) payload, payload_size);
    bytes[0] = (crc >> 24) & 0xff;
    bytes[1] = (crc >> 16) & 0xff;
    bytes[2] = (crc >> 8) & 0xff;
    bytes[3] = crc & 0xff;

    ret = flb_base64_encode((unsigned char *) checksum,
                            S3TABLES_CRC32_BASE64_SIZE, &encoded_size,
                            bytes, sizeof(bytes));
    if (ret != 0 || encoded_size != 8) {
        return -1;
    }
    checksum[encoded_size] = '\0';
    return 0;
}

static int s3tables_put_rows(struct flb_s3tables *ctx, const char *payload,
                             size_t payload_size, int record_count)
{
    static const char payload_format[] = "JSON";
    static const char checksum_algorithm[] = "CRC32";
    static const char success_payload[] = "{\"acceptedRows\":1}";
    static const char retryable_payload[] =
        "{\"__type\":\"TooManyRequestsException\"}";
    static const char validation_payload[] =
        "{\"__type\":\"ValidationException\"}";
    static const char partial_payload[] = "{\"acceptedRows\":0}";
    static const char auth_payload[] =
        "{\"__type\":\"ExpiredTokenException\"}";
    struct flb_aws_header headers[3];
    struct flb_http_client *response;
    flb_sds_t uri;
    char checksum[9];
    int64_t accepted_rows;
    int retryable;
    int status;

    if (s3tables_checksum(payload, payload_size, checksum) != 0) {
        flb_plg_error(ctx->ins, "could not calculate payload CRC32 checksum");
        return FLB_ERROR;
    }

    if (s3tables_plugin_under_test()) {
        s3tables_mock_call_count_increment();
        if (getenv("TEST_S3TABLES_RETRYABLE_ERROR") != NULL) {
            response = s3tables_mock_request(429, retryable_payload);
        }
        else if (getenv("TEST_S3TABLES_VALIDATION_ERROR") != NULL) {
            response = s3tables_mock_request(400, validation_payload);
        }
        else if (getenv("TEST_S3TABLES_AUTH_ERROR") != NULL) {
            response = s3tables_mock_request(400, auth_payload);
        }
        else if (getenv("TEST_S3TABLES_PARTIAL_ACCEPT") != NULL) {
            response = s3tables_mock_request(200, partial_payload);
        }
        else {
            response = s3tables_mock_request(200, success_payload);
        }
    }
    else {
        uri = flb_sds_create_size(strlen(ctx->table_arn) + 64);
        if (uri == NULL) {
            flb_errno();
            return FLB_RETRY;
        }

        uri = flb_sds_printf(&uri, "/tables/rows?channelId=default&tableArn=%s",
                             ctx->table_arn);
        if (uri == NULL) {
            flb_errno();
            return FLB_RETRY;
        }

        headers[0].key = "x-amz-payload-format";
        headers[0].key_len = 20;
        headers[0].val = (char *) payload_format;
        headers[0].val_len = sizeof(payload_format) - 1;
        headers[1].key = "x-amz-sdk-checksum-algorithm";
        headers[1].key_len = 28;
        headers[1].val = (char *) checksum_algorithm;
        headers[1].val_len = sizeof(checksum_algorithm) - 1;
        headers[2].key = "x-amz-checksum-crc32";
        headers[2].key_len = 20;
        headers[2].val = checksum;
        headers[2].val_len = sizeof(checksum) - 1;

        response = ctx->s3tables_client->client_vtable->request(
            ctx->s3tables_client, FLB_HTTP_POST, uri, payload, payload_size,
            headers, sizeof(headers) / sizeof(headers[0]));
        flb_sds_destroy(uri);
    }

    if (response == NULL) {
        flb_plg_error(ctx->ins, "PutRows request did not receive a response");
        return FLB_RETRY;
    }

    status = response->resp.status;
    if (status == 200) {
        if (s3tables_accepted_rows(response->resp.payload,
                                   response->resp.payload_size,
                                   &accepted_rows) == 0 &&
            accepted_rows < record_count) {
            flb_plg_error(ctx->ins,
                          "PutRows accepted %" PRId64 " of %d records",
                          accepted_rows, record_count);
            flb_http_client_destroy(response);
            return FLB_RETRY;
        }

        flb_plg_debug(ctx->ins, "PutRows accepted %d records", record_count);
        flb_http_client_destroy(response);
        return FLB_OK;
    }

    if (response->resp.payload_size > 0) {
        flb_aws_print_error(response->resp.payload, response->resp.payload_size,
                            "PutRows", ctx->ins);
    }
    else {
        flb_plg_error(ctx->ins, "PutRows returned HTTP status %d", status);
    }

    retryable = is_retryable_status(status, response->resp.payload,
                                    response->resp.payload_size);
    flb_http_client_destroy(response);
    if (retryable == FLB_TRUE) {
        return FLB_RETRY;
    }
    return FLB_ERROR;
}

static int s3tables_flush_payload(struct flb_s3tables *ctx, flb_sds_t *payload,
                                  int *record_count)
{
    int ret;

    if (*record_count == 0) {
        return FLB_OK;
    }

    ret = s3tables_put_rows(ctx, *payload, flb_sds_len(*payload), *record_count);
    if (ret != FLB_OK) {
        return ret;
    }

    /*
     * Reuse the buffer for the next request. Allocating a new one here could
     * fail after PutRows has already accepted this request, and the chunk
     * would then be retried and its rows written twice.
     */
    flb_sds_len_set(*payload, 0);
    (*payload)[0] = '\0';
    *record_count = 0;
    return FLB_OK;
}

static int s3tables_send_chunk(struct flb_s3tables *ctx,
                               struct flb_event_chunk *event_chunk,
                               struct flb_config *config)
{
    struct flb_log_event_decoder decoder;
    struct flb_log_event event;
    flb_sds_t payload;
    flb_sds_t new_payload;
    char *record;
    size_t record_size;
    int decoder_ret;
    int record_count;
    int ret;

    if (event_chunk->type != FLB_EVENT_TYPE_LOGS) {
        flb_plg_error(ctx->ins, "only log events are supported");
        return FLB_ERROR;
    }

    payload = flb_sds_create_size(ctx->max_payload_size);
    if (payload == NULL) {
        flb_errno();
        return FLB_RETRY;
    }

    decoder_ret = flb_log_event_decoder_init(&decoder,
                                             (char *) event_chunk->data,
                                             event_chunk->size);
    if (decoder_ret != FLB_EVENT_DECODER_SUCCESS) {
        flb_plg_error(ctx->ins, "log event decoder initialization error: %d",
                      decoder_ret);
        flb_sds_destroy(payload);
        return FLB_ERROR;
    }

    record_count = 0;
    ret = FLB_OK;
    while ((decoder_ret = flb_log_event_decoder_next(&decoder, &event)) ==
           FLB_EVENT_DECODER_SUCCESS) {
        if (event.body->type != MSGPACK_OBJECT_MAP) {
            flb_plg_error(ctx->ins, "PutRows only accepts log records with map bodies");
            ret = FLB_ERROR;
            break;
        }

        record = flb_msgpack_to_json_str(0, event.body,
                                         config->json_escape_unicode);
        if (record == NULL) {
            /*
             * flb_msgpack_to_json_str() returns NULL on allocation failure,
             * which is transient, and decoded events are always valid
             * msgpack, so retry the chunk instead of dropping it.
             */
            flb_plg_error(ctx->ins, "could not serialize log record as JSON");
            ret = FLB_RETRY;
            break;
        }

        record_size = strlen(record) + 1;
        if (record_size > ctx->max_payload_size) {
            flb_plg_error(ctx->ins,
                          "a single record is larger than max_payload_size");
            flb_free(record);
            ret = FLB_ERROR;
            break;
        }

        if (record_count > 0 &&
            (record_count >= ctx->max_records_per_request ||
             flb_sds_len(payload) + record_size > ctx->max_payload_size)) {
            ret = s3tables_flush_payload(ctx, &payload, &record_count);
            if (ret != FLB_OK) {
                flb_free(record);
                break;
            }
        }

        new_payload = flb_sds_cat(payload, record, record_size - 1);
        flb_free(record);
        if (new_payload == NULL) {
            flb_errno();
            ret = FLB_RETRY;
            break;
        }
        payload = new_payload;

        new_payload = flb_sds_cat(payload, "\n", 1);
        if (new_payload == NULL) {
            flb_errno();
            ret = FLB_RETRY;
            break;
        }
        payload = new_payload;
        record_count++;
    }

    if (ret == FLB_OK && decoder_ret != FLB_EVENT_DECODER_SUCCESS &&
        decoder_ret != FLB_EVENT_DECODER_ERROR_INSUFFICIENT_DATA) {
        flb_plg_error(ctx->ins, "log event decoder error: %d", decoder_ret);
        ret = FLB_ERROR;
    }

    if (ret == FLB_OK) {
        ret = s3tables_flush_payload(ctx, &payload, &record_count);
    }

    flb_log_event_decoder_destroy(&decoder);
    flb_sds_destroy(payload);
    return ret;
}

static int s3tables_create_client(struct flb_s3tables *ctx,
                                  struct flb_config *config)
{
    struct flb_aws_client_generator *generator;
    struct flb_upstream *upstream;
    char *session_name;

    ctx->cred_tls = flb_tls_create(FLB_TLS_CLIENT_MODE, FLB_TRUE,
                                   ctx->ins->tls_debug, ctx->ins->tls_vhost,
                                   ctx->ins->tls_ca_path, ctx->ins->tls_ca_file,
                                   ctx->ins->tls_crt_file, ctx->ins->tls_key_file,
                                   ctx->ins->tls_key_passwd);
    if (ctx->cred_tls == NULL) {
        return -1;
    }
    flb_tls_set_verify_hostname(ctx->cred_tls, ctx->ins->tls_verify_hostname);

    ctx->client_tls = flb_tls_create(FLB_TLS_CLIENT_MODE, ctx->ins->tls_verify,
                                     ctx->ins->tls_debug, ctx->ins->tls_vhost,
                                     ctx->ins->tls_ca_path, ctx->ins->tls_ca_file,
                                     ctx->ins->tls_crt_file, ctx->ins->tls_key_file,
                                     ctx->ins->tls_key_passwd);
    if (ctx->client_tls == NULL) {
        return -1;
    }
    flb_tls_set_verify_hostname(ctx->client_tls, ctx->ins->tls_verify_hostname);
    if (ctx->ins->tls_min_version != NULL || ctx->ins->tls_max_version != NULL) {
        if (flb_tls_set_minmax_proto(ctx->client_tls, ctx->ins->tls_min_version,
                                     ctx->ins->tls_max_version) != 0) {
            flb_plg_error(ctx->ins,
                          "could not apply tls.min_version/tls.max_version");
            return -1;
        }
    }

    ctx->aws_provider = flb_standard_chain_provider_create(
        config, ctx->cred_tls, (char *) ctx->region, ctx->sts_endpoint, NULL,
        flb_aws_client_generator(), (char *) ctx->profile);
    if (ctx->aws_provider == NULL) {
        return -1;
    }

    if (ctx->role_arn != NULL) {
        session_name = flb_sts_session_name();
        if (session_name == NULL) {
            return -1;
        }

        ctx->sts_tls = flb_tls_create(FLB_TLS_CLIENT_MODE, FLB_TRUE,
                                      ctx->ins->tls_debug, ctx->ins->tls_vhost,
                                      ctx->ins->tls_ca_path,
                                      ctx->ins->tls_ca_file,
                                      ctx->ins->tls_crt_file,
                                      ctx->ins->tls_key_file,
                                      ctx->ins->tls_key_passwd);
        if (ctx->sts_tls == NULL) {
            flb_free(session_name);
            return -1;
        }
        flb_tls_set_verify_hostname(ctx->sts_tls, ctx->ins->tls_verify_hostname);

        ctx->base_aws_provider = ctx->aws_provider;
        ctx->aws_provider = flb_sts_provider_create(
            config, ctx->sts_tls, ctx->base_aws_provider,
            (char *) ctx->external_id, (char *) ctx->role_arn, session_name,
            (char *) ctx->region, ctx->sts_endpoint, NULL,
            flb_aws_client_generator());
        flb_free(session_name);
        if (ctx->aws_provider == NULL) {
            return -1;
        }
    }

    ctx->aws_provider->provider_vtable->sync(ctx->aws_provider);
    ctx->aws_provider->provider_vtable->init(ctx->aws_provider);
    ctx->aws_provider->provider_vtable->upstream_set(ctx->aws_provider, ctx->ins);

    generator = flb_aws_client_generator();
    ctx->s3tables_client = generator->create();
    if (ctx->s3tables_client == NULL) {
        return -1;
    }

    ctx->s3tables_client->name = "s3tables_client";
    ctx->s3tables_client->has_auth = FLB_TRUE;
    ctx->s3tables_client->provider = ctx->aws_provider;
    ctx->s3tables_client->region = (char *) ctx->region;
    ctx->s3tables_client->service = "s3tables";
    ctx->s3tables_client->port = ctx->endpoint_port;
    ctx->s3tables_client->flags = FLB_IO_TLS;
    ctx->s3tables_client->static_headers = &content_type_header;
    ctx->s3tables_client->static_headers_len = 1;
    ctx->s3tables_client->retry_requests = ctx->retry_requests;
    ctx->s3tables_client->host = ctx->endpoint;

    upstream = flb_upstream_create(config, ctx->endpoint,
                                   ctx->endpoint_port, FLB_IO_TLS,
                                   ctx->client_tls);
    if (upstream == NULL) {
        return -1;
    }
    ctx->s3tables_client->upstream = upstream;
    flb_output_upstream_set(upstream, ctx->ins);
    return 0;
}

static int cb_s3tables_init(struct flb_output_instance *ins,
                            struct flb_config *config, void *data)
{
    const char *endpoint;
    struct flb_s3tables *ctx;
    int ret;

    (void) data;

    ctx = flb_calloc(1, sizeof(struct flb_s3tables));
    if (ctx == NULL) {
        flb_errno();
        return -1;
    }
    ctx->ins = ins;

    ret = flb_output_config_map_set(ins, ctx);
    if (ret == -1) {
        flb_plg_error(ins, "configuration error");
        goto error;
    }

    if (ctx->region == NULL || ctx->table_arn == NULL) {
        flb_plg_error(ins, "'region' and 'table_arn' are required");
        goto error;
    }
    if (ctx->max_payload_size == 0 ||
        ctx->max_payload_size > S3TABLES_MAX_PAYLOAD_SIZE) {
        flb_plg_error(ins, "max_payload_size must be from 1 byte to 50M");
        goto error;
    }
    if (ctx->max_records_per_request < 1 ||
        ctx->max_records_per_request > S3TABLES_MAX_ROWS) {
        flb_plg_error(ins, "max_records_per_request must be from 1 to 500000");
        goto error;
    }

    ctx->endpoint_port = S3TABLES_DEFAULT_PORT;
    endpoint = flb_output_get_property("endpoint", ins);
    if (endpoint != NULL) {
        if (s3tables_parse_endpoint(endpoint, &ctx->endpoint,
                                    &ctx->endpoint_port) != 0) {
            flb_plg_error(ins, "invalid endpoint '%s'", endpoint);
            goto error;
        }
    }
    else {
        ctx->endpoint = s3tables_default_endpoint(ctx->table_arn, ctx->region);
        if (ctx->endpoint == NULL) {
            flb_plg_error(ins, "could not derive endpoint from table_arn");
            goto error;
        }
    }

    if (s3tables_plugin_under_test()) {
        flb_output_set_context(ins, ctx);
        return 0;
    }

    if (s3tables_create_client(ctx, config) != 0) {
        flb_plg_error(ins, "could not initialize S3 Tables client");
        goto error;
    }

    flb_output_set_context(ins, ctx);
    return 0;

error:
    flb_s3tables_ctx_destroy(ctx);
    return -1;
}

static void cb_s3tables_flush(struct flb_event_chunk *event_chunk,
                              struct flb_output_flush *out_flush,
                              struct flb_input_instance *i_ins,
                              void *out_context, struct flb_config *config)
{
    struct flb_s3tables *ctx;
    int ret;

    (void) out_flush;
    (void) i_ins;

    ctx = out_context;
    ret = s3tables_send_chunk(ctx, event_chunk, config);
    if (ret == FLB_OK) {
        FLB_OUTPUT_RETURN(FLB_OK);
    }
    if (ret == FLB_RETRY) {
        FLB_OUTPUT_RETURN(FLB_RETRY);
    }
    FLB_OUTPUT_RETURN(FLB_ERROR);
}

void flb_s3tables_ctx_destroy(struct flb_s3tables *ctx)
{
    if (ctx == NULL) {
        return;
    }

    /* The client owns the upstream, which uses client_tls. Destroy it first. */
    if (ctx->s3tables_client != NULL) {
        flb_aws_client_destroy(ctx->s3tables_client);
    }
    if (ctx->base_aws_provider != NULL) {
        flb_aws_provider_destroy(ctx->base_aws_provider);
    }
    if (ctx->aws_provider != NULL) {
        flb_aws_provider_destroy(ctx->aws_provider);
    }
    if (ctx->cred_tls != NULL) {
        flb_tls_destroy(ctx->cred_tls);
    }
    if (ctx->sts_tls != NULL) {
        flb_tls_destroy(ctx->sts_tls);
    }
    if (ctx->client_tls != NULL) {
        flb_tls_destroy(ctx->client_tls);
    }
    if (ctx->endpoint != NULL) {
        flb_sds_destroy(ctx->endpoint);
    }
    flb_free(ctx);
}

static int cb_s3tables_exit(void *data, struct flb_config *config)
{
    (void) config;
    flb_s3tables_ctx_destroy(data);
    return 0;
}

static struct flb_config_map config_map[] = {
    {
     FLB_CONFIG_MAP_STR, "region", NULL,
     0, FLB_TRUE, offsetof(struct flb_s3tables, region),
     "AWS Region for the S3 Tables table"
    },
    {
     FLB_CONFIG_MAP_STR, "table_arn", NULL,
     0, FLB_TRUE, offsetof(struct flb_s3tables, table_arn),
     "ARN of the S3 Tables table that receives log rows"
    },
    {
     FLB_CONFIG_MAP_STR, "endpoint", NULL,
     0, FLB_FALSE, 0,
     "Custom S3 Tables PutRows data-plane endpoint"
    },
    {
     FLB_CONFIG_MAP_SIZE, "max_payload_size", S3TABLES_DEFAULT_MAX_PAYLOAD_SIZE,
     0, FLB_TRUE, offsetof(struct flb_s3tables, max_payload_size),
     "Maximum uncompressed payload size per PutRows request; maximum is 50M"
    },
    {
     FLB_CONFIG_MAP_INT, "max_records_per_request", S3TABLES_DEFAULT_MAX_RECORDS,
     0, FLB_TRUE, offsetof(struct flb_s3tables, max_records_per_request),
     "Maximum log records per PutRows request; maximum is 500000"
    },
    {
     FLB_CONFIG_MAP_BOOL, "auto_retry_requests", "true",
     0, FLB_TRUE, offsetof(struct flb_s3tables, retry_requests),
     "Immediately retry transient AWS request errors once"
    },
    {
     FLB_CONFIG_MAP_STR, "role_arn", NULL,
     0, FLB_TRUE, offsetof(struct flb_s3tables, role_arn),
     "ARN of an IAM role to assume for S3 Tables access"
    },
    {
     FLB_CONFIG_MAP_STR, "external_id", NULL,
     0, FLB_TRUE, offsetof(struct flb_s3tables, external_id),
     "External ID used with role_arn"
    },
    {
     FLB_CONFIG_MAP_STR, "sts_endpoint", NULL,
     0, FLB_TRUE, offsetof(struct flb_s3tables, sts_endpoint),
     "Custom endpoint for the AWS STS API"
    },
    {
     FLB_CONFIG_MAP_STR, "profile", NULL,
     0, FLB_TRUE, offsetof(struct flb_s3tables, profile),
     "AWS profile name"
    },
    {0}
};

struct flb_output_plugin out_s3tables_plugin = {
    .name = "s3tables",
    .description = "Send logs to Amazon S3 Tables using PutRows",
    .cb_init = cb_s3tables_init,
    .cb_flush = cb_s3tables_flush,
    .cb_exit = cb_s3tables_exit,
    .workers = 1,
    .flags = 0,
    .event_type = FLB_OUTPUT_LOGS,
    .config_map = config_map,
};
