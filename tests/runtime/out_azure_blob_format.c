/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2015-2024 The Fluent Bit Authors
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

#include <fluent-bit.h>
#include <fluent-bit/flb_pthread.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_time.h>
#include "flb_tests_runtime.h"
#include "out_azure_blob_mock.h"
#include "../../plugins/out_azure_blob/azure_blob.h"

/* Tests for the out_azure_blob 'format', 'json_date_format' and 'log_key' */

#define PAYLOAD "[12345678, {\"log\":\"hello\",\"n\":7}]"

static pthread_mutex_t result_mutex = PTHREAD_MUTEX_INITIALIZER;
static int num_output = 0;

static void set_output_num(int num)
{
    pthread_mutex_lock(&result_mutex);
    num_output = num;
    pthread_mutex_unlock(&result_mutex);
}

static int get_output_num()
{
    int ret;

    pthread_mutex_lock(&result_mutex);
    ret = num_output;
    pthread_mutex_unlock(&result_mutex);

    return ret;
}

static void cb_default(void *ctx, int ffd, int res_ret,
                       void *res_data, size_t res_size, void *data)
{
    flb_sds_t out = res_data;

    TEST_CHECK(strstr(out, "\"@timestamp\":\"1970-") != NULL);
    TEST_CHECK(strstr(out, "\"log\":\"hello\"") != NULL);
    TEST_CHECK(out[flb_sds_len(out) - 1] == '\n');

    set_output_num(get_output_num() + 1);
    flb_sds_destroy(out);
}

static void cb_epoch(void *ctx, int ffd, int res_ret,
                     void *res_data, size_t res_size, void *data)
{
    flb_sds_t out = res_data;

    TEST_CHECK(strstr(out, "\"ts\":12345678") != NULL);
    TEST_CHECK(strstr(out, "1970-") == NULL);

    set_output_num(get_output_num() + 1);
    flb_sds_destroy(out);
}

static void cb_log_key_string(void *ctx, int ffd, int res_ret,
                              void *res_data, size_t res_size, void *data)
{
    flb_sds_t out = res_data;

    TEST_CHECK(strcmp(out, "hello\n") == 0);
    TEST_CHECK(flb_sds_len(out) == 6);

    set_output_num(get_output_num() + 1);
    flb_sds_destroy(out);
}

static void cb_log_key_number(void *ctx, int ffd, int res_ret,
                              void *res_data, size_t res_size, void *data)
{
    flb_sds_t out = res_data;

    TEST_CHECK(strcmp(out, "7\n") == 0);

    set_output_num(get_output_num() + 1);
    flb_sds_destroy(out);
}

static void cb_empty(void *ctx, int ffd, int res_ret,
                     void *res_data, size_t res_size, void *data)
{
    /* no record has the key: nothing to send and no buffer to free */
    TEST_CHECK(res_ret == AZB_FORMAT_EMPTY);
    TEST_CHECK(res_data == NULL);

    set_output_num(get_output_num() + 1);
}

static void cb_json_stream(void *ctx, int ffd, int res_ret,
                           void *res_data, size_t res_size, void *data)
{
    flb_sds_t out = res_data;

    /* two records, concatenated objects and no newline between them */
    TEST_CHECK(strstr(out, "}{") != NULL);

    set_output_num(get_output_num() + 1);
    flb_sds_destroy(out);
}

#define RUN_START_FAILED (-1)
#define RUN_NO_OUTPUT    (-2)

static int run_case(const char *fmt_key, const char *fmt_val,
                    const char *date_fmt, const char *date_key,
                    const char *log_key,
                    void (*cb)(void *, int, int, void *, size_t, void *),
                    int records)
{
    int i;
    int ret;
    int in_ffd;
    int out_ffd;
    flb_ctx_t *ctx;

    set_output_num(0);

    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1",
                    "log_level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "azure_blob", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   "account_name", "acct",
                   "shared_key", "Zm9vYmFy",
                   "container_name", "c",
                   NULL);
    if (fmt_key) {
        flb_output_set(ctx, out_ffd, fmt_key, fmt_val, NULL);
    }
    if (date_fmt) {
        flb_output_set(ctx, out_ffd, "json_date_format", date_fmt, NULL);
    }
    if (date_key) {
        flb_output_set(ctx, out_ffd, "date_key", date_key, NULL);
    }
    if (log_key) {
        flb_output_set(ctx, out_ffd, "log_key", log_key, NULL);
    }

    if (cb) {
        ret = flb_output_set_test(ctx, out_ffd, "formatter", cb, NULL, NULL);
        TEST_CHECK(ret == 0);
    }

    ret = flb_start(ctx);
    if (ret != 0) {
        flb_destroy(ctx);
        return RUN_START_FAILED;
    }

    for (i = 0; i < records; i++) {
        flb_lib_push(ctx, in_ffd, (char *) PAYLOAD, strlen(PAYLOAD));
    }

    flb_time_msleep(1500);
    ret = get_output_num() > 0 ? 0 : RUN_NO_OUTPUT;

    flb_stop(ctx);
    flb_destroy(ctx);

    return ret;
}

void flb_test_format_default()
{
    TEST_CHECK(run_case(NULL, NULL, NULL, NULL, NULL, cb_default, 1) == 0);
}

void flb_test_format_date_epoch()
{
    TEST_CHECK(run_case(NULL, NULL, "epoch", "ts", NULL, cb_epoch, 1) == 0);
}

void flb_test_format_log_key_string()
{
    TEST_CHECK(run_case(NULL, NULL, NULL, NULL, "log",
                        cb_log_key_string, 1) == 0);
}

void flb_test_format_log_key_number()
{
    TEST_CHECK(run_case(NULL, NULL, NULL, NULL, "n",
                        cb_log_key_number, 1) == 0);
}

void flb_test_format_json_stream()
{
    TEST_CHECK(run_case("format", "json_stream", NULL, NULL, NULL,
                        cb_json_stream, 2) == 0);
}

static struct mock_response mock_azure(struct mock_server *srv,
                                       const struct mock_request *req)
{
    struct mock_response resp = {201, ""};

    if (strcmp(req->method, "GET") == 0) {
        /* the container exists */
        resp.status = 200;
    }

    return resp;
}

/* run the real flush path against the mock and return the append requests */
static int run_flush_case(const char *log_key, struct mock_server *srv)
{
    int ret;
    int in_ffd;
    int out_ffd;
    char endpoint[64];
    flb_ctx_t *ctx;

    snprintf(endpoint, sizeof(endpoint), "http://127.0.0.1:%d", srv->port);

    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1",
                    "log_level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "azure_blob", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   "account_name", "devstoreaccount1",
                   "shared_key", "Zm9vYmFy",
                   "container_name", "c",
                   "emulator_mode", "on",
                   "endpoint", endpoint,
                   "log_key", log_key,
                   NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    flb_lib_push(ctx, in_ffd, (char *) PAYLOAD, strlen(PAYLOAD));
    flb_time_msleep(2500);

    flb_stop(ctx);
    flb_destroy(ctx);

    return mock_count(srv, "PUT", "comp=appendblock");
}

void flb_test_flush_log_key_sends_value()
{
    int i;
    int found = 0;
    struct mock_server srv;

    TEST_CHECK(mock_start(&srv, mock_azure, NULL) == 0);
    TEST_CHECK(run_flush_case("log", &srv) == 1);

    for (i = 0; i < srv.count; i++) {
        if (strcmp(srv.requests[i].method, "PUT") == 0 &&
            strstr(srv.requests[i].path, "comp=appendblock") != NULL) {
            TEST_CHECK(strcmp(srv.requests[i].body, "hello\n") == 0);
            found++;
        }
    }
    TEST_CHECK(found == 1);

    mock_stop(&srv);
}

void flb_test_flush_log_key_no_match_sends_nothing()
{
    struct mock_server srv;

    TEST_CHECK(mock_start(&srv, mock_azure, NULL) == 0);

    /* the chunk is dropped: no append, and no retry that sends it later */
    TEST_CHECK(run_flush_case("nope", &srv) == 0);

    mock_stop(&srv);
}

void flb_test_format_log_key_empty()
{
    TEST_CHECK(run_case(NULL, NULL, NULL, NULL, "nope", cb_empty, 1) == 0);
}

void flb_test_format_invalid()
{
    TEST_CHECK(run_case("format", "json", NULL, NULL, NULL, NULL, 0) ==
               RUN_START_FAILED);
}

void flb_test_date_format_invalid()
{
    TEST_CHECK(run_case(NULL, NULL, "nope", NULL, NULL, NULL, 0) ==
               RUN_START_FAILED);
}

TEST_LIST = {
    {"format_default", flb_test_format_default},
    {"format_date_epoch", flb_test_format_date_epoch},
    {"format_log_key_string", flb_test_format_log_key_string},
    {"format_log_key_number", flb_test_format_log_key_number},
    {"format_json_stream", flb_test_format_json_stream},
    {"format_log_key_empty", flb_test_format_log_key_empty},
    {"flush_log_key_sends_value", flb_test_flush_log_key_sends_value},
    {"flush_log_key_no_match_sends_nothing", flb_test_flush_log_key_no_match_sends_nothing},
    {"format_invalid", flb_test_format_invalid},
    {"date_format_invalid", flb_test_date_format_invalid},
    {NULL, NULL}
};
