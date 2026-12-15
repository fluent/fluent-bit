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

#include <stdlib.h>
#include <fluent-bit.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_http_client.h>
#include <fluent-bit/flb_gzip.h>
#include <fluent-bit/flb_snappy.h>
#include <fluent-bit/flb_zstd.h>
#include <fluent-bit/flb_upstream.h>
#include <fluent-bit/flb_engine.h>
#include <monkey/mk_core.h>
#include "flb_tests_runtime.h"

/* A WriteRequest with one time series: rt_metric = 1.0 */
static unsigned char write_request[] = {
    0x0a, 0x29, 0x0a, 0x15, 0x0a, 0x08, 0x5f, 0x5f, 0x6e, 0x61, 0x6d, 0x65, 0x5f, 0x5f,
    0x12, 0x09, 0x72, 0x74, 0x5f, 0x6d, 0x65, 0x74, 0x72, 0x69, 0x63, 0x12, 0x10, 0x09,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x3f, 0x10, 0x80, 0xd0, 0x95, 0xff, 0xbc,
    0x31
};

struct test_ctx {
    flb_ctx_t *flb;
    int i_ffd;
    int o_ffd;
    struct flb_upstream *u;
    struct flb_config *config;
    struct mk_event_loop *evl;
};

static pthread_mutex_t result_mutex = PTHREAD_MUTEX_INITIALIZER;
static int num_output = 0;

static int get_output_num()
{
    int ret;

    pthread_mutex_lock(&result_mutex);
    ret = num_output;
    pthread_mutex_unlock(&result_mutex);

    return ret;
}

static int cb_count(void *record, size_t size, void *data)
{
    (void) size;
    (void) data;

    pthread_mutex_lock(&result_mutex);
    num_output++;
    pthread_mutex_unlock(&result_mutex);

    flb_free(record);
    return 0;
}

static struct test_ctx *test_ctx_create_limits(struct flb_lib_out_cb *cb, int port,
                                               char *buffer_max_size,
                                               char *max_decoded_body_size)
{
    struct test_ctx *ctx;
    char sport[16];
    int ret;

    snprintf(sport, 16, "%d", port);

    ctx = flb_calloc(1, sizeof(struct test_ctx));
    if (!TEST_CHECK(ctx != NULL)) {
        flb_errno();
        return NULL;
    }

    ctx->flb = flb_create();
    flb_service_set(ctx->flb,
                    "Flush", "0.200000000",
                    "Grace", "1",
                    "Log_Level", "error",
                    NULL);

    ctx->i_ffd = flb_input(ctx->flb, (char *) "prometheus_remote_write", NULL);
    TEST_CHECK(ctx->i_ffd >= 0);
    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", sport,
                        "uri", "/api/prom/push",
                        NULL);
    TEST_CHECK(ret == 0);
    if (buffer_max_size != NULL) {
        ret = flb_input_set(ctx->flb, ctx->i_ffd,
                            "http_server.buffer_chunk_size", "16K",
                            "http_server.buffer_max_size", buffer_max_size,
                            NULL);
        TEST_CHECK(ret == 0);
    }
    if (max_decoded_body_size != NULL) {
        ret = flb_input_set(ctx->flb, ctx->i_ffd,
                            "http_server.max_decoded_body_size", max_decoded_body_size,
                            NULL);
        TEST_CHECK(ret == 0);
    }

    ctx->o_ffd = flb_output(ctx->flb, (char *) "lib", (void *) cb);
    TEST_CHECK(ctx->o_ffd >= 0);
    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* HTTP client side */
    ctx->evl = mk_event_loop_create(16);
    TEST_CHECK(ctx->evl != NULL);
    flb_engine_evl_init();
    flb_engine_evl_set(ctx->evl);

    ctx->config = flb_config_init();
    TEST_CHECK(ctx->config != NULL);

    ctx->u = flb_upstream_create(ctx->config, "127.0.0.1", port, 0, NULL);
    TEST_CHECK(ctx->u != NULL);

    return ctx;
}

static struct test_ctx *test_ctx_create(struct flb_lib_out_cb *cb, int port)
{
    return test_ctx_create_limits(cb, port, NULL, NULL);
}

static void test_ctx_destroy(struct test_ctx *ctx)
{
    if (ctx->u != NULL) {
        flb_upstream_destroy(ctx->u);
    }
    if (ctx->config != NULL) {
        flb_config_exit(ctx->config);
    }
    if (ctx->evl != NULL) {
        mk_event_loop_destroy(ctx->evl);
    }

    sleep(1);
    flb_stop(ctx->flb);
    flb_destroy(ctx->flb);
    flb_free(ctx);
}

/* Send one request on its own connection and check the response */
static void check_request(struct test_ctx *ctx, int port, int method, char *uri,
                          char *encoding, void *body, size_t body_len,
                          int expected_status, char *expected_payload)
{
    struct flb_connection *u_conn;
    struct flb_http_client *c;
    size_t b_sent;
    int ret;

    u_conn = flb_upstream_conn_get(ctx->u);
    if (!TEST_CHECK(u_conn != NULL)) {
        TEST_MSG("could not connect to port %d", port);
        return;
    }

    c = flb_http_client(u_conn, method, uri, body, body_len,
                        "127.0.0.1", port, NULL, 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("http client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE,
                              strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              "application/x-protobuf", 22);
    TEST_CHECK(ret == 0);
    ret = flb_http_add_header(c, "Content-Encoding", 16, encoding, strlen(encoding));
    TEST_CHECK(ret == 0);

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(c->resp.status == expected_status)) {
        TEST_MSG("%s (%s): expect: %d, got: %d\n", uri, encoding,
                 expected_status, c->resp.status);
    }
    else if (expected_payload != NULL) {
        if (!TEST_CHECK(c->resp.payload != NULL &&
                        strstr(c->resp.payload, expected_payload) != NULL)) {
            TEST_MSG("%s (%s): expected '%s' in the response body",
                     uri, encoding, expected_payload);
        }
    }

    flb_http_client_destroy(c);
    flb_upstream_conn_release(u_conn);
}

/*
 * Endpoint and method are answered from the request headers: the response
 * must not depend on whether the encoded body can be decoded.
 */
void flb_test_headers_before_decoding()
{
    struct flb_lib_out_cb cb = {0};
    struct test_ctx *ctx;
    int port = 9311;
    int num;
    int ret;
    int i;
    char *uri = "/api/prom/push";
    char *invalid = "this body is not encoded";
    char *encodings[] = {"snappy", "gzip", "zstd"};
    char *snappy_data;
    size_t snappy_size;

    cb.cb = cb_count;
    cb.data = NULL;

    ctx = test_ctx_create(&cb, port);
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    ret = flb_snappy_compress((char *) write_request, sizeof(write_request),
                              &snappy_data, &snappy_size);
    TEST_CHECK(ret == 0);

    for (i = 0; i < 3; i++) {
        check_request(ctx, port, FLB_HTTP_POST, "/unknown", encodings[i],
                      invalid, strlen(invalid), 400, "error: invalid endpoint");
        check_request(ctx, port, FLB_HTTP_PUT, uri, encodings[i],
                      invalid, strlen(invalid), 400, "error: invalid HTTP method");
    }

    /* A body that decodes is rejected the same way and is not ingested */
    check_request(ctx, port, FLB_HTTP_POST, "/unknown", "snappy",
                  snappy_data, snappy_size, 400, "error: invalid endpoint");
    check_request(ctx, port, FLB_HTTP_PUT, uri, "snappy",
                  snappy_data, snappy_size, 400, "error: invalid HTTP method");

    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num == 0)) {
        TEST_MSG("rejected requests were ingested: %d", num);
    }

    /* A write request on the configured endpoint reaches the decoder */
    check_request(ctx, port, FLB_HTTP_POST, uri, "snappy",
                  invalid, strlen(invalid), 400, NULL);
    check_request(ctx, port, FLB_HTTP_POST, uri, "snappy",
                  snappy_data, snappy_size, 201, NULL);

    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0)) {
        TEST_MSG("no outputs");
    }

    flb_free(snappy_data);
    test_ctx_destroy(ctx);
}

/*
 * When http_server.max_decoded_body_size is not set, a decoded body is limited
 * to four times http_server.buffer_max_size. An explicit value replaces it.
 */
static void flb_test_decoded_body_limit(int port, char *limit, int expected_status)
{
    struct flb_lib_out_cb cb = {0};
    struct test_ctx *ctx;
    int num;
    int ret;
    size_t i;
    size_t count;
    char *uri = "/api/prom/push";
    char *large;
    size_t large_size;
    char *snappy_large;
    size_t snappy_large_size;
    void *gz_large;
    size_t gz_large_size;
    void *zstd_large;
    size_t zstd_large_size;
    char *snappy_small;
    size_t snappy_small_size;

    pthread_mutex_lock(&result_mutex);
    num_output = 0;
    pthread_mutex_unlock(&result_mutex);

    cb.cb = cb_count;
    cb.data = NULL;

    ctx = test_ctx_create_limits(&cb, port, "64K", limit);
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    /*
     * Concatenated WriteRequest messages are one valid WriteRequest. 300000
     * decoded bytes are above 4 * 64K and stay small once encoded.
     */
    count = (300000 / sizeof(write_request)) + 1;
    large_size = count * sizeof(write_request);
    large = flb_malloc(large_size);
    if (!TEST_CHECK(large != NULL)) {
        exit(EXIT_FAILURE);
    }
    for (i = 0; i < count; i++) {
        memcpy(large + (i * sizeof(write_request)), write_request, sizeof(write_request));
    }

    ret = flb_snappy_compress(large, large_size, &snappy_large, &snappy_large_size);
    TEST_CHECK(ret == 0);
    ret = flb_gzip_compress(large, large_size, &gz_large, &gz_large_size);
    TEST_CHECK(ret != -1);
    ret = flb_zstd_compress(large, large_size, &zstd_large, &zstd_large_size);
    TEST_CHECK(ret != -1);
    ret = flb_snappy_compress((char *) write_request, sizeof(write_request),
                              &snappy_small, &snappy_small_size);
    TEST_CHECK(ret == 0);
    TEST_CHECK(snappy_large_size < 64000 && gz_large_size < 64000 &&
               zstd_large_size < 64000);

    check_request(ctx, port, FLB_HTTP_POST, uri, "snappy",
                  snappy_large, snappy_large_size, expected_status, NULL);
    check_request(ctx, port, FLB_HTTP_POST, uri, "gzip",
                  gz_large, gz_large_size, expected_status, NULL);
    check_request(ctx, port, FLB_HTTP_POST, uri, "zstd",
                  zstd_large, zstd_large_size, expected_status, NULL);

    flb_time_msleep(1500);

    num = get_output_num();
    if (expected_status == 413) {
        if (!TEST_CHECK(num == 0)) {
            TEST_MSG("rejected requests were ingested: %d", num);
        }
    }
    else if (!TEST_CHECK(num > 0)) {
        TEST_MSG("no outputs");
    }

    /* A body within the limit is accepted */
    pthread_mutex_lock(&result_mutex);
    num_output = 0;
    pthread_mutex_unlock(&result_mutex);

    check_request(ctx, port, FLB_HTTP_POST, uri, "snappy",
                  snappy_small, snappy_small_size, 201, NULL);

    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0)) {
        TEST_MSG("no outputs");
    }

    flb_free(large);
    flb_free(snappy_large);
    flb_free(gz_large);
    flb_free(zstd_large);
    flb_free(snappy_small);
    test_ctx_destroy(ctx);
}

void flb_test_decoded_body_limit_default()
{
    flb_test_decoded_body_limit(9312, NULL, 413);
}

void flb_test_decoded_body_limit_explicit()
{
    flb_test_decoded_body_limit(9313, "1M", 201);
}

TEST_LIST = {
    {"headers_before_decoding", flb_test_headers_before_decoding},
    {"decoded_body_limit_default", flb_test_decoded_body_limit_default},
    {"decoded_body_limit_explicit", flb_test_decoded_body_limit_explicit},
    {NULL, NULL}
};
