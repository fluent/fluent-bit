/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2019-2023 The Fluent Bit Authors
 *  Copyright (C) 2015-2018 Treasure Data Inc.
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
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_http_client.h>
#include <fluent-bit/flb_gzip.h>
#include <fluent-bit/flb_zstd.h>
#include <monkey/mk_core.h>
#include "flb_tests_runtime.h"
#include "../../plugins/in_splunk/splunk_prot.h"

#define JSON_CONTENT_TYPE "application/json"
#define SPLUNK_TEST_TOKEN "runtime-test-token"

struct in_splunk_client_ctx {
    struct flb_upstream      *u;
    struct flb_connection    *u_conn;
    struct flb_config        *config;
    struct mk_event_loop     *evl;
};

struct test_ctx {
    flb_ctx_t *flb;    /* Fluent Bit library context */
    int i_ffd;         /* Input fd  */
    int f_ffd;         /* Filter fd (unused) */
    int o_ffd;         /* Output fd */
    struct in_splunk_client_ctx *httpc;
};


pthread_mutex_t result_mutex = PTHREAD_MUTEX_INITIALIZER;
int num_output = 0;
static int get_output_num()
{
    int ret;
    pthread_mutex_lock(&result_mutex);
    ret = num_output;
    pthread_mutex_unlock(&result_mutex);

    return ret;
}

static void set_output_num(int num)
{
    pthread_mutex_lock(&result_mutex);
    num_output = num;
    pthread_mutex_unlock(&result_mutex);
}

static void clear_output_num()
{
    set_output_num(0);
}

/* Callback to check expected results */
static int cb_check_result_json(void *record, size_t size, void *data)
{
    char *p;
    char *expected;
    char *result;
    int num = get_output_num();

    set_output_num(num+1);

    expected = (char *) data;
    result = (char *) record;

    p = strstr(result, expected);
    TEST_CHECK(p != NULL);

    if (p==NULL) {
        flb_error("Expected to find: '%s' in result '%s'",
                  expected, result);
    }
    /*
     * If you want to debug your test
     *
     * printf("Expect: '%s' in result '%s'", expected, result);
     */
    flb_free(record);
    return 0;
}

struct in_splunk_client_ctx* splunk_client_ctx_create(int port)
{
    struct in_splunk_client_ctx *ret_ctx = NULL;
    struct mk_event_loop *evl = NULL;

    ret_ctx = flb_calloc(1, sizeof(struct in_splunk_client_ctx));
    if (!TEST_CHECK(ret_ctx != NULL)) {
        flb_errno();
        TEST_MSG("flb_calloc(splunk_client_ctx) failed");
        return NULL;
    }

    evl = mk_event_loop_create(16);
    if (!TEST_CHECK(evl != NULL)) {
        TEST_MSG("mk_event_loop failed");
        flb_free(ret_ctx);
        return NULL;
    }
    ret_ctx->evl = evl;
    flb_engine_evl_init();
    flb_engine_evl_set(evl);

    ret_ctx->config = flb_config_init();
    if(!TEST_CHECK(ret_ctx->config != NULL)) {
        TEST_MSG("flb_config_init failed");
        mk_event_loop_destroy(evl);
        flb_free(ret_ctx);
        return NULL;
    }

    ret_ctx->u = flb_upstream_create(ret_ctx->config, "127.0.0.1", port, 0, NULL);
    if (!TEST_CHECK(ret_ctx->u != NULL)) {
        TEST_MSG("flb_upstream_create failed");
        flb_config_exit(ret_ctx->config);
        mk_event_loop_destroy(evl);
        flb_free(ret_ctx);
        return NULL;
    }

    ret_ctx->u_conn = flb_upstream_conn_get(ret_ctx->u);
    TEST_CHECK(ret_ctx->u_conn != NULL);

    ret_ctx->u_conn->upstream = ret_ctx->u;

    return ret_ctx;
}

static struct test_ctx *test_ctx_create(struct flb_lib_out_cb *data)
{
    int i_ffd;
    int o_ffd;
    struct test_ctx *ctx = NULL;

    ctx = flb_calloc(1, sizeof(struct test_ctx));
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("flb_calloc failed");
        flb_errno();
        return NULL;
    }

    /* Service config */
    ctx->flb = flb_create();
    flb_service_set(ctx->flb,
                    "Flush", "0.200000000",
                    "Grace", "1",
                    "Log_Level", "error",
                    NULL);

    /* Input */
    i_ffd = flb_input(ctx->flb, (char *) "splunk", NULL);
    TEST_CHECK(i_ffd >= 0);
    ctx->i_ffd = i_ffd;

    /* Output */
    o_ffd = flb_output(ctx->flb, (char *) "lib", (void *) data);
    ctx->o_ffd = o_ffd;

    return ctx;
}

int splunk_client_ctx_destroy(struct in_splunk_client_ctx* ctx)
{
    if (!TEST_CHECK(ctx != NULL)) {
        return -1;
    }
    if (ctx->u) {
        flb_upstream_destroy(ctx->u);
    }
    if (ctx->config) {
        flb_config_exit(ctx->config);
    }
    if (ctx->evl) {
        mk_event_loop_destroy(ctx->evl);
    }

    flb_free(ctx);
    return 0;
}

static void test_ctx_destroy(struct test_ctx *ctx)
{
    TEST_CHECK(ctx != NULL);
    if (ctx->httpc) {
        splunk_client_ctx_destroy(ctx->httpc);
    }

    sleep(1);
    flb_stop(ctx->flb);
    flb_destroy(ctx->flb);
    flb_free(ctx);
}

void flb_test_splunk_health_endpoint(int port, char *endpoint)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    size_t b_sent;
    char *expected = "{\"text\":\"Success\",\"code\":200}";
    char *buf = NULL;
    char sport[16];

    snprintf(sport, 16, "%d", port);

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", sport,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = splunk_client_ctx_create(port);
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_GET, endpoint, NULL, 0,
                        "127.0.0.1", port, NULL, 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("splunk_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == 200)) {
        TEST_MSG("http response code error. expect: 200, got: %d\n", c->resp.status);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    buf = strstr(c->resp.payload, expected);
    if (!TEST_CHECK(buf != NULL)) {
      TEST_MSG("http request for version info failed");
    }
    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

void flb_test_splunk_health()
{
    flb_test_splunk_health_endpoint(8808, "/services/collector/health");
}

void flb_test_splunk(int port, char *endpoint)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    int num;
    size_t b_sent;
    char *buf = "{\"event\": \"Pony 1 has left the barn\"}{\"event\": \"Pony 2 has left the barn\"}{\"event\": \"Pony 3 has left the barn\", \"nested\": {\"key1\": \"value1\"}}";
    char *expected = "\"event\":";
    char sport[16];
    flb_sds_t target;

    target = flb_sds_create_size(64);
    flb_sds_cat(target, endpoint, strlen(endpoint));

    snprintf(sport, 16, "%d", port);

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", sport,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = splunk_client_ctx_create(port);
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, target, buf, strlen(buf),
                        "127.0.0.1", port, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("splunk_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == 200)) {
        TEST_MSG("http response code error. expect: 200, got: %d\n", c->resp.status);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }
    flb_sds_destroy(target);
    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

void flb_test_splunk_collector()
{
    flb_test_splunk(8809, "/services/collector");
}

void flb_test_splunk_collector_event()
{
    flb_test_splunk(8810, "/services/collector/event");
}

void flb_test_splunk_raw(int port, char *endpoint)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    int num;
    size_t b_sent;
    char *buf = "1, 2, 3... Hello, world!";
    char *expected = "\"log\":";
    char sport[16];

    snprintf(sport, 16, "%d", port);

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", sport,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = splunk_client_ctx_create(port);
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, endpoint, buf, strlen(buf),
                        "127.0.0.1", port, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("splunk_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == 200)) {
        TEST_MSG("http response code error. expect: 200, got: %d\n", c->resp.status);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }
    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

void flb_test_splunk_collector_raw()
{
    flb_test_splunk_raw(8811, "/services/collector/raw");
}

void flb_test_splunk_raw_multilines(int port)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    int num;
    size_t b_sent;
    char *buf = "127.0.0.1 - admin [28/Sep/2016:09:05:26.875 -0700] \"GET /servicesNS/admin/launcher/data/ui/views?count=-1 HTTP/1.0\" 200 126721 - - - 6ms" \
            "127.0.0.1 - admin [28/Sep/2016:09:05:26.917 -0700] \"GET /servicesNS/admin/launcher/data/ui/nav/default HTTP/1.0\" 200 4367 - - - 6ms" \
            "127.0.0.1 - admin [28/Sep/2016:09:05:26.941 -0700] \"GET /services/apps/local?search=disabled%3Dfalse&count=-1 HTTP/1.0\" 200 31930 - - - 4ms" \
            "127.0.0.1 - admin [28/Sep/2016:09:05:26.954 -0700] \"GET /services/apps/local?search=disabled%3Dfalse&count=-1 HTTP/1.0\" 200 31930 - - - 3ms" \
            "127.0.0.1 - admin [28/Sep/2016:09:05:26.968 -0700] \"GET /servicesNS/admin/launcher/data/ui/views?digest=1&count=-1 HTTP/1.0\" 200 58672 - - - 5ms";
    char *expected = "\"log\":";
    char sport[16];

    snprintf(sport, 16, "%d", port);

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", sport,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = splunk_client_ctx_create(port);
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, "/services/collector/raw", buf, strlen(buf),
                        "127.0.0.1", port, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("splunk_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == 200)) {
        TEST_MSG("http response code error. expect: 200, got: %d\n", c->resp.status);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }
    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

void flb_test_splunk_collector_raw_multilines()
{
    flb_test_splunk_raw_multilines(8812);
}

void flb_test_splunk_tag_key()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    int num;
    size_t b_sent;
    int port = 8812;
    char sport[16];

    char *buf = "{\"event\": \"Pony 1 has left the barn\",\"tag\":\"new_tag\"}";

    snprintf(sport, 16, "%d", port);

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"event\":\"Pony 1 has left the barn\",\"tag\":\"new_tag\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", sport,
                        "tag_key", "tag",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "new_tag",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = splunk_client_ctx_create(port);
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, "/services/collector", buf, strlen(buf),
                        "127.0.0.1", port, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("splunk_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == 200)) {
        TEST_MSG("http response code error. expect: 200, got: %d\n", c->resp.status);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }
    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

void flb_test_splunk_gzip(int port, char *endpoint)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    int num;
    size_t b_sent;
    char *buf = "{\"event\": \"Pony 1 has left the barn\"}{\"event\": \"Pony 2 has left the barn\"}{\"event\": \"Pony 3 has left the barn\", \"nested\": {\"key1\": \"value1\"}}";
    char *expected = "\"event\":";
    char sport[16];
    flb_sds_t target;
    void *final_data;
    size_t final_bytes;

    target = flb_sds_create_size(64);
    flb_sds_cat(target, endpoint, strlen(endpoint));

    snprintf(sport, 16, "%d", port);

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", sport,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = splunk_client_ctx_create(port);
    TEST_CHECK(ctx->httpc != NULL);

    ret = flb_gzip_compress((void *) buf, strlen(buf), &final_data, &final_bytes);
    TEST_CHECK(ret != -1);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, target, final_data, final_bytes,
                        "127.0.0.1", port, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    /* Add Content-Encoding: gzip */
    ret = flb_http_add_header(c, "Content-Encoding", 16, "gzip", 4);
    TEST_CHECK(ret == 0);

    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("splunk_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == 200)) {
        TEST_MSG("http response code error. expect: 200, got: %d\n", c->resp.status);
    }
    flb_free(final_data);

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }
    flb_sds_destroy(target);
    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

void flb_test_splunk_collector_gzip()
{
    flb_test_splunk_gzip(8813, "/services/collector");
}

void flb_test_splunk_collector_event_gzip()
{
    flb_test_splunk_gzip(8814, "/services/collector/event");
}

void flb_test_splunk_raw_multilines_gzip(int port)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    int num;
    size_t b_sent;
    char *buf = "127.0.0.1 - admin [28/Sep/2016:09:05:26.875 -0700] \"GET /servicesNS/admin/launcher/data/ui/views?count=-1 HTTP/1.0\" 200 126721 - - - 6ms" \
            "127.0.0.1 - admin [28/Sep/2016:09:05:26.917 -0700] \"GET /servicesNS/admin/launcher/data/ui/nav/default HTTP/1.0\" 200 4367 - - - 6ms" \
            "127.0.0.1 - admin [28/Sep/2016:09:05:26.941 -0700] \"GET /services/apps/local?search=disabled%3Dfalse&count=-1 HTTP/1.0\" 200 31930 - - - 4ms" \
            "127.0.0.1 - admin [28/Sep/2016:09:05:26.954 -0700] \"GET /services/apps/local?search=disabled%3Dfalse&count=-1 HTTP/1.0\" 200 31930 - - - 3ms" \
            "127.0.0.1 - admin [28/Sep/2016:09:05:26.968 -0700] \"GET /servicesNS/admin/launcher/data/ui/views?digest=1&count=-1 HTTP/1.0\" 200 58672 - - - 5ms";
    char *expected = "\"log\":";
    char sport[16];
    void *final_data;
    size_t final_bytes;

    snprintf(sport, 16, "%d", port);

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", sport,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = splunk_client_ctx_create(port);
    TEST_CHECK(ctx->httpc != NULL);

    ret = flb_gzip_compress((void *) buf, strlen(buf), &final_data, &final_bytes);
    TEST_CHECK(ret != -1);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, "/services/collector/raw", final_data, final_bytes,
                        "127.0.0.1", port, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    /* Add Content-Encoding: gzip */
    ret = flb_http_add_header(c, "Content-Encoding", 16, "gzip", 4);
    TEST_CHECK(ret == 0);

    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("splunk_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == 200)) {
        TEST_MSG("http response code error. expect: 200, got: %d\n", c->resp.status);
    }
    flb_free(final_data);

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }
    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

void flb_test_splunk_collector_raw_multilines_gzip()
{
    flb_test_splunk_raw_multilines_gzip(8815);
}

#define SPLUNK_HEC_TOKEN "Splunk b386261b-d949-411a-b4e8-0103211aa7ae"

void flb_test_splunk_auth_header(int port, char *endpoint)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    int num;
    size_t b_sent;
    char *buf = "{\"event\": \"Pony 1 has left the barn\"}{\"event\": \"Pony 2 has left the barn\"}{\"event\": \"Pony 3 has left the barn\", \"nested\": {\"key1\": \"value1\"}}";
    char *expected = "\"@splunk_token\":";
    char sport[16];
    flb_sds_t target;

    target = flb_sds_create_size(64);
    flb_sds_cat(target, endpoint, strlen(endpoint));

    snprintf(sport, 16, "%d", port);

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", sport,
                        NULL);
    TEST_CHECK(ret == 0);
    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "store_token_in_metadata", "false",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = splunk_client_ctx_create(port);
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, target, buf, strlen(buf),
                        "127.0.0.1", port, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_AUTH, strlen(FLB_HTTP_HEADER_AUTH),
                              SPLUNK_HEC_TOKEN, strlen(SPLUNK_HEC_TOKEN));
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("splunk_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == 200)) {
        TEST_MSG("http response code error. expect: 200, got: %d\n", c->resp.status);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }
    flb_sds_destroy(target);
    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

void flb_test_splunk_collector_event_hec_token_key()
{
    flb_test_splunk_auth_header(8816, "/services/collector/event");
}

void flb_test_splunk_collector_raw_hec_token_key()
{
    flb_test_splunk_auth_header(8817, "/services/collector/raw");
}

/* 1.0 endpoints */

void flb_test_splunk_collector_raw_1_0()
{
    flb_test_splunk_raw(8818, "/services/collector/raw/1.0");
}

void flb_test_splunk_collector_event_1_0()
{
    flb_test_splunk(8819, "/services/collector/event/1.0");
}

void flb_test_splunk_health_1_0()
{
    flb_test_splunk_health_endpoint(8825, "/services/collector/health/1.0");
}

void flb_test_splunk_xff_extract()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    int num;
    size_t b_sent;
    char *buf = "{\"event\": \"Pony 1 has left the barn\"}";
    char *expected = "\"xff\":\"203.0.113.1\"";
    char *xff_value = " 203.0.113.1, 70.41.3.18, 150.172.238.178";
    char sport[16];
    int port = 8820;

    snprintf(sport, 16, "%d", port);

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", sport,
                        "add_remote_addr", "true",
                        "remote_addr_key", "xff",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = splunk_client_ctx_create(port);
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, "/services/collector/event",
                        buf, strlen(buf), "127.0.0.1", port, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE,
                              strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    ret = flb_http_add_header(c, SPLUNK_XFF_HEADER,
                              strlen(SPLUNK_XFF_HEADER),
                              xff_value, strlen(xff_value));
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("splunk_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == 200)) {
        TEST_MSG("http response code error. expect: 200, got: %d\n", c->resp.status);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

/* Send one request on its own connection and check the response */
static void splunk_check_request(struct test_ctx *ctx, int port, int method,
                                 char *uri, char *auth, char *encoding,
                                 void *body, size_t body_len,
                                 int expected_status, char *expected_payload)
{
    struct flb_connection *u_conn;
    struct flb_http_client *c;
    size_t b_sent;
    int ret;

    u_conn = flb_upstream_conn_get(ctx->httpc->u);
    if (!TEST_CHECK(u_conn != NULL)) {
        TEST_MSG("could not connect to port %d", port);
        return;
    }

    c = flb_http_client(u_conn, method, uri, body, body_len,
                        "127.0.0.1", port, NULL, 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("splunk_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE,
                              strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    ret = flb_http_add_header(c, "Content-Encoding", 16, encoding, strlen(encoding));
    TEST_CHECK(ret == 0);
    if (auth != NULL) {
        ret = flb_http_add_header(c, FLB_HTTP_HEADER_AUTH, strlen(FLB_HTTP_HEADER_AUTH),
                                  auth, strlen(auth));
        TEST_CHECK(ret == 0);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(c->resp.status == expected_status)) {
        TEST_MSG("%s %s auth='%s' encoding=%s: expect: %d, got: %d\n",
                 method == FLB_HTTP_POST ? "POST" : "PUT", uri,
                 auth != NULL ? auth : "", encoding,
                 expected_status, c->resp.status);
    }
    else if (expected_payload != NULL) {
        if (!TEST_CHECK(c->resp.payload != NULL &&
                        strstr(c->resp.payload, expected_payload) != NULL)) {
            TEST_MSG("%s: expected '%s' in the response body", uri, expected_payload);
        }
    }

    flb_http_client_destroy(c);
    flb_upstream_conn_release(u_conn);
}

static struct test_ctx *splunk_token_ctx_create(struct flb_lib_out_cb *cb_data, int port)
{
    struct test_ctx *ctx;
    char sport[16];
    int ret;

    snprintf(sport, 16, "%d", port);

    clear_output_num();

    ctx = test_ctx_create(cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", sport,
                        "splunk_token", SPLUNK_TEST_TOKEN,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = splunk_client_ctx_create(port);
    TEST_CHECK(ctx->httpc != NULL);

    return ctx;
}

/*
 * A request that carries an encoded body is answered from its Authorization
 * header: the status must not depend on whether the body can be decoded.
 */
void flb_test_splunk_collector_token_before_decoding()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int port = 8821;
    int i;
    int num;
    int ret;
    char *uri = "/services/collector";
    char *buf = "{\"event\": \"Pony 1 has left the barn\"}";
    char *invalid = "this body is not encoded";
    char *encodings[] = {"gzip", "zstd", "snappy"};
    void *gz_data;
    size_t gz_size;

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"event\":";

    ctx = splunk_token_ctx_create(&cb_data, port);

    ret = flb_gzip_compress((void *) buf, strlen(buf), &gz_data, &gz_size);
    TEST_CHECK(ret != -1);

    for (i = 0; i < 3; i++) {
        splunk_check_request(ctx, port, FLB_HTTP_POST, uri, NULL, encodings[i],
                             invalid, strlen(invalid), 401, "\"code\":2");
        splunk_check_request(ctx, port, FLB_HTTP_POST, uri, "Basic dXNlcjpwYXNz", encodings[i],
                             invalid, strlen(invalid), 401, "\"code\":3");
        splunk_check_request(ctx, port, FLB_HTTP_POST, uri, "Splunk other-token", encodings[i],
                             invalid, strlen(invalid), 403, "\"code\":4");
    }

    /* A body that decodes is rejected the same way and is not ingested */
    splunk_check_request(ctx, port, FLB_HTTP_POST, uri, NULL, "gzip",
                         gz_data, gz_size, 401, "\"code\":2");
    splunk_check_request(ctx, port, FLB_HTTP_POST, uri, "Splunk other-token", "gzip",
                         gz_data, gz_size, 403, "\"code\":4");

    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num == 0)) {
        TEST_MSG("rejected requests were ingested: %d", num);
    }

    /* The configured token reaches the decoder */
    splunk_check_request(ctx, port, FLB_HTTP_POST, uri, "Splunk " SPLUNK_TEST_TOKEN, "zstd",
                         invalid, strlen(invalid), 400, NULL);
    splunk_check_request(ctx, port, FLB_HTTP_POST, uri, "Splunk " SPLUNK_TEST_TOKEN, "gzip",
                         gz_data, gz_size, 200, "\"code\":0");

    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0)) {
        TEST_MSG("no outputs");
    }

    flb_free(gz_data);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

/* Method, endpoint and raw Content-Type are checked from the headers as well */
void flb_test_splunk_collector_headers_before_decoding()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int port = 8822;
    int num;
    char *auth = "Splunk " SPLUNK_TEST_TOKEN;
    char *invalid = "this body is not encoded";

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"event\":";

    ctx = splunk_token_ctx_create(&cb_data, port);

    splunk_check_request(ctx, port, FLB_HTTP_PUT, "/services/collector", auth, "gzip",
                         invalid, strlen(invalid), 400, "error: invalid HTTP method");
    splunk_check_request(ctx, port, FLB_HTTP_POST, "/services/unknown", auth, "gzip",
                         invalid, strlen(invalid), 400, "error: invalid HTTP endpoint");
    splunk_check_request(ctx, port, FLB_HTTP_POST, "/services/unknown", auth, "zstd",
                         invalid, strlen(invalid), 400, "error: invalid HTTP endpoint");

    /* Credentials are still checked first */
    splunk_check_request(ctx, port, FLB_HTTP_PUT, "/services/collector", NULL, "gzip",
                         invalid, strlen(invalid), 401, "\"code\":2");
    splunk_check_request(ctx, port, FLB_HTTP_POST, "/services/unknown", "Splunk other-token",
                         "gzip", invalid, strlen(invalid), 403, "\"code\":4");

    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num == 0)) {
        TEST_MSG("rejected requests were ingested: %d", num);
    }

    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

/* Callback to verify that no record of a rejected request is delivered */
static int cb_check_parser_limits(void *record, size_t size, void *data)
{
    char *result;
    int num = get_output_num();

    set_output_num(num + 1);

    result = (char *) record;

    if (!TEST_CHECK(strstr(result, "rejected") == NULL)) {
        TEST_MSG("unexpected record in result '%s'", result);
    }

    flb_free(record);
    return 0;
}

static void splunk_post_expect(struct test_ctx *ctx, int port, const char *uri,
                               const char *content_type, const char *body,
                               int expected_status, const char *expected_payload)
{
    int ret;
    size_t b_sent;
    struct flb_connection *u_conn;
    struct flb_http_client *c;

    u_conn = flb_upstream_conn_get(ctx->httpc->u);
    if (!TEST_CHECK(u_conn != NULL)) {
        TEST_MSG("could not connect to the input");
        return;
    }
    u_conn->upstream = ctx->httpc->u;

    c = flb_http_client(u_conn, FLB_HTTP_POST, uri, body, strlen(body),
                        "127.0.0.1", port, NULL, 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("splunk_client failed");
        flb_upstream_conn_release(u_conn);
        return;
    }

    if (content_type != NULL) {
        ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE,
                                  strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                                  content_type, strlen(content_type));
        TEST_CHECK(ret == 0);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d uri=%s\n", ret, uri);
    }
    else if (!TEST_CHECK(c->resp.status == expected_status)) {
        TEST_MSG("http response code error. uri=%s body=%s expect: %d, got: %d\n",
                 uri, body, expected_status, c->resp.status);
    }
    else if (expected_payload != NULL) {
        if (!TEST_CHECK(c->resp.payload != NULL &&
                        strstr(c->resp.payload, expected_payload) != NULL)) {
            TEST_MSG("http response payload error. uri=%s expect: %s\n",
                     uri, expected_payload);
        }
    }

    flb_http_client_destroy(c);
    flb_upstream_conn_release(u_conn);
}

void flb_test_splunk_parser_limits()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int ret;
    int num;
    int port = 8823;
    char sport[16];
    char *limit_message = "Request exceeds parser limits";
    /* two records, three tokens each */
    char *at_record_limit = "{\"event\": \"accepted 1\"}{\"event\": \"accepted 2\"}";
    char *over_record_limit = "{\"event\": \"rejected 1\"}{\"event\": \"rejected 2\"}"
                              "{\"event\": \"rejected 3\"}";
    char *array_over_record_limit = "[{\"event\": \"rejected 4\"},{\"event\": \"rejected 5\"},"
                                    "{\"event\": \"rejected 6\"}]";
    /* one record, an object with five keys: eleven tokens */
    char *at_token_limit = "{\"event\": \"accepted 3\", \"a\": 1, \"b\": 2, \"c\": 3, \"d\": 4}";
    /* one record, an object with six keys: thirteen tokens */
    char *over_token_limit = "{\"event\": \"rejected 7\", \"a\": 1, \"b\": 2, \"c\": 3,"
                             " \"d\": 4, \"e\": 5}";
    char *nested_over_token_limit = "{\"event\": \"rejected 8\", \"a\": [[[[[[[[[[1]]]]]]]]]]}";

    snprintf(sport, 16, "%d", port);

    clear_output_num();

    cb_data.cb = cb_check_parser_limits;
    cb_data.data = NULL;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", sport,
                        "parser.max_json_tokens", "11",
                        "parser.max_records", "2",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("flb_start failed");
        flb_destroy(ctx->flb);
        flb_free(ctx);
        return;
    }

    ctx->httpc = splunk_client_ctx_create(port);
    if (!TEST_CHECK(ctx->httpc != NULL)) {
        test_ctx_destroy(ctx);
        return;
    }
    flb_upstream_conn_release(ctx->httpc->u_conn);

    /* requests at the limits are accepted */
    splunk_post_expect(ctx, port, "/services/collector", JSON_CONTENT_TYPE,
                       at_record_limit, 200, NULL);
    splunk_post_expect(ctx, port, "/services/collector/event", JSON_CONTENT_TYPE,
                       at_token_limit, 200, NULL);

    /* record limit: concatenated objects and top level array elements */
    splunk_post_expect(ctx, port, "/services/collector", JSON_CONTENT_TYPE,
                       over_record_limit, 413, limit_message);
    splunk_post_expect(ctx, port, "/services/collector/event", JSON_CONTENT_TYPE,
                       array_over_record_limit, 413, limit_message);
    splunk_post_expect(ctx, port, "/services/collector/event/1.0", JSON_CONTENT_TYPE,
                       over_record_limit, 413, limit_message);

    /* a JSON payload sent without a content type takes the same path */
    splunk_post_expect(ctx, port, "/services/collector", NULL,
                       over_record_limit, 413, limit_message);

    /* token limit */
    splunk_post_expect(ctx, port, "/services/collector", JSON_CONTENT_TYPE,
                       over_token_limit, 413, limit_message);
    splunk_post_expect(ctx, port, "/services/collector/event", JSON_CONTENT_TYPE,
                       nested_over_token_limit, 413, limit_message);

    /* the raw endpoint does not parse JSON, the payload is one record */
    splunk_post_expect(ctx, port, "/services/collector/raw", "text/plain",
                       "accepted raw 1\naccepted raw 2\naccepted raw 3", 200, NULL);

    /* the input keeps accepting valid requests */
    splunk_post_expect(ctx, port, "/services/collector", JSON_CONTENT_TYPE,
                       at_record_limit, 200, NULL);

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    test_ctx_destroy(ctx);
}

void flb_test_splunk_parser_limits_default()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int i;
    int ret;
    int num;
    int port = 8824;
    char sport[16];
    flb_sds_t body;

    snprintf(sport, 16, "%d", port);

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"event\":";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", sport,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("flb_start failed");
        flb_destroy(ctx->flb);
        flb_free(ctx);
        return;
    }

    ctx->httpc = splunk_client_ctx_create(port);
    if (!TEST_CHECK(ctx->httpc != NULL)) {
        test_ctx_destroy(ctx);
        return;
    }
    flb_upstream_conn_release(ctx->httpc->u_conn);

    /* a regular batch is far below the default limits */
    body = flb_sds_create_size(8192);
    TEST_CHECK(body != NULL);
    for (i = 0; i < 100; i++) {
        flb_sds_cat_safe(&body, "{\"event\": \"Pony has left the barn\", \"n\": 1}", 43);
    }

    splunk_post_expect(ctx, port, "/services/collector", JSON_CONTENT_TYPE,
                       body, 200, NULL);
    flb_sds_destroy(body);

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    test_ctx_destroy(ctx);
}

void flb_test_splunk_parser_limits_invalid()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int ret;

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"event\":";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", "8823",
                        "parser.max_records", "0",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* The engine does not start with an invalid limit */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret != 0);

    flb_destroy(ctx->flb);
    flb_free(ctx);
}

/* Repeat a payload until the buffer holds at least 'size' bytes */
static char *splunk_repeat_payload(const char *unit, size_t unit_len, size_t size, size_t *out_len)
{
    char *buf;
    size_t count;
    size_t i;

    count = (size / unit_len) + 1;
    buf = flb_malloc(count * unit_len);
    if (!TEST_CHECK(buf != NULL)) {
        exit(EXIT_FAILURE);
    }

    for (i = 0; i < count; i++) {
        memcpy(buf + (i * unit_len), unit, unit_len);
    }
    *out_len = count * unit_len;

    return buf;
}

/*
 * When http_server.max_decoded_body_size is not set, a decoded body is limited
 * to four times http_server.buffer_max_size. An explicit value replaces it.
 */
static void flb_test_splunk_decoded_body_limit(int port, char *limit, int expected_status)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int ret;
    int num;
    char sport[16];
    char *uri = "/services/collector";
    char *unit = "{\"event\": \"Pony 1 has left the barn\"}";
    char *large;
    size_t large_size;
    void *gz_large;
    size_t gz_large_size;
    void *zstd_large;
    size_t zstd_large_size;
    void *gz_small;
    size_t gz_small_size;

    snprintf(sport, 16, "%d", port);

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"event\":";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", sport,
                        "http_server.buffer_chunk_size", "16K",
                        "http_server.buffer_max_size", "64K",
                        NULL);
    TEST_CHECK(ret == 0);
    if (limit != NULL) {
        ret = flb_input_set(ctx->flb, ctx->i_ffd,
                            "http_server.max_decoded_body_size", limit,
                            NULL);
        TEST_CHECK(ret == 0);
    }

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = splunk_client_ctx_create(port);
    TEST_CHECK(ctx->httpc != NULL);

    /* 300000 decoded bytes: above 4 * 64K, a few hundred bytes once encoded */
    large = splunk_repeat_payload(unit, strlen(unit), 300000, &large_size);
    ret = flb_gzip_compress(large, large_size, &gz_large, &gz_large_size);
    TEST_CHECK(ret != -1);
    ret = flb_zstd_compress(large, large_size, &zstd_large, &zstd_large_size);
    TEST_CHECK(ret != -1);
    ret = flb_gzip_compress((void *) unit, strlen(unit), &gz_small, &gz_small_size);
    TEST_CHECK(ret != -1);
    TEST_CHECK(gz_large_size < 64000 && zstd_large_size < 64000);

    splunk_check_request(ctx, port, FLB_HTTP_POST, uri, NULL, "gzip",
                         gz_large, gz_large_size, expected_status, NULL);
    splunk_check_request(ctx, port, FLB_HTTP_POST, uri, NULL, "zstd",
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
    clear_output_num();
    splunk_check_request(ctx, port, FLB_HTTP_POST, uri, NULL, "gzip",
                         gz_small, gz_small_size, 200, "\"code\":0");

    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0)) {
        TEST_MSG("no outputs");
    }

    flb_free(large);
    flb_free(gz_large);
    flb_free(zstd_large);
    flb_free(gz_small);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

void flb_test_splunk_decoded_body_limit_default()
{
    flb_test_splunk_decoded_body_limit(8823, NULL, 413);
}

void flb_test_splunk_decoded_body_limit_explicit()
{
    flb_test_splunk_decoded_body_limit(8824, "1M", 200);
}

TEST_LIST = {
    {"health", flb_test_splunk_health},
    {"health_1.0", flb_test_splunk_health_1_0},
    {"collector", flb_test_splunk_collector},
    {"collector_event", flb_test_splunk_collector_event},
    {"collector_event_1.0", flb_test_splunk_collector_event_1_0},
    {"collector_raw", flb_test_splunk_collector_raw},
    {"collector_raw_1.0", flb_test_splunk_collector_raw_1_0},
    {"collector_raw_multilines", flb_test_splunk_collector_raw_multilines},
    {"collector_gzip", flb_test_splunk_collector_gzip},
    {"collector_event_gzip", flb_test_splunk_collector_event_gzip},
    {"collector_raw_multilines_gzip", flb_test_splunk_collector_raw_multilines_gzip},
    {"tag_key", flb_test_splunk_tag_key},
    {"collector_event_with_auth_key", flb_test_splunk_collector_event_hec_token_key},
    {"collector_raw_with_auth_key", flb_test_splunk_collector_raw_hec_token_key},
    {"collector_xff_extract", flb_test_splunk_xff_extract},
    {"collector_token_before_decoding", flb_test_splunk_collector_token_before_decoding},
    {"collector_headers_before_decoding", flb_test_splunk_collector_headers_before_decoding},
    {"parser_limits", flb_test_splunk_parser_limits},
    {"parser_limits_default", flb_test_splunk_parser_limits_default},
    {"parser_limits_invalid", flb_test_splunk_parser_limits_invalid},
    {"decoded_body_limit_default", flb_test_splunk_decoded_body_limit_default},
    {"decoded_body_limit_explicit", flb_test_splunk_decoded_body_limit_explicit},
    {NULL, NULL}
};
