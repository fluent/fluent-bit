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

#include <fluent-bit.h>

#include <string.h>

#include "../../plugins/out_s3tables/s3tables.h"
#include "flb_tests_runtime.h"

#ifndef FLB_SYSTEM_WINDOWS
#include <unistd.h>
#endif

#define TABLE_ARN \
    "arn:aws:s3tables:us-east-1:123456789012:bucket/test-bucket/table/test-table"

void flb_test_s3tables_success(void);
void flb_test_s3tables_split_requests(void);
void flb_test_s3tables_retryable_error(void);
void flb_test_s3tables_partial_accept(void);
void flb_test_s3tables_auth_error(void);
void flb_test_s3tables_validation_error(void);
void flb_test_s3tables_invalid_max_records(void);
void flb_test_s3tables_endpoint_with_port(void);
void flb_test_s3tables_invalid_endpoint(void);

TEST_LIST = {
    {"success", flb_test_s3tables_success},
    {"split_requests", flb_test_s3tables_split_requests},
    {"retryable_error", flb_test_s3tables_retryable_error},
    {"partial_accept", flb_test_s3tables_partial_accept},
    {"auth_error", flb_test_s3tables_auth_error},
    {"validation_error", flb_test_s3tables_validation_error},
    {"invalid_max_records", flb_test_s3tables_invalid_max_records},
    {"endpoint_with_port", flb_test_s3tables_endpoint_with_port},
    {"invalid_endpoint", flb_test_s3tables_invalid_endpoint},
    {NULL, NULL}
};

/* Optional per-test settings read by create_context() and run_push(). */
static const char *test_max_records = NULL;
static int test_push_count = 1;

/* Wait until the mocked PutRows endpoint was called at least min_calls times. */
static int wait_for_calls(int min_calls, int timeout_seconds)
{
    int waited;

    for (waited = 0; waited < timeout_seconds * 10; waited++) {
        if (s3tables_mock_call_count_get() >= min_calls) {
            return FLB_TRUE;
        }
        flb_time_msleep(100);
    }

    return s3tables_mock_call_count_get() >= min_calls;
}

static flb_ctx_t *create_context(int *input_id, const char *endpoint)
{
    flb_ctx_t *ctx;
    int input;
    int output;

    ctx = flb_create();
    if (ctx == NULL) {
        return NULL;
    }

    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error",
                    "scheduler.base", "1", "scheduler.cap", "2", NULL);

    input = flb_input(ctx, "lib", NULL);
    if (input < 0) {
        flb_destroy(ctx);
        return NULL;
    }
    flb_input_set(ctx, input, "tag", "test", NULL);
    *input_id = input;

    output = flb_output(ctx, "s3tables", NULL);
    if (output < 0) {
        flb_destroy(ctx);
        return NULL;
    }
    flb_output_set(ctx, output, "match", "test", NULL);
    flb_output_set(ctx, output, "region", "us-east-1", NULL);
    flb_output_set(ctx, output, "table_arn", TABLE_ARN, NULL);
    flb_output_set(ctx, output, "Retry_Limit", "2", NULL);
    if (endpoint != NULL) {
        flb_output_set(ctx, output, "endpoint", endpoint, NULL);
    }
    if (test_max_records != NULL) {
        flb_output_set(ctx, output, "max_records_per_request",
                       test_max_records, NULL);
    }

    return ctx;
}

/*
 * Push one record through the output with the mocked PutRows endpoint.
 * min_calls is the number of PutRows calls to wait for. Returns the number of
 * calls seen after a short settle time, so a test can also check that a
 * request was not retried.
 */
static int run_push(const char *endpoint, int min_calls, int settle_seconds,
                    int *started)
{
    flb_ctx_t *ctx;
    int input;
    int ret;
    int calls;
    int i;
    static const char record[] = "[1,{\"message\":\"one\"}]";

    s3tables_mock_call_count_reset();
    *started = FLB_FALSE;

    ctx = create_context(&input, endpoint);
    TEST_CHECK(ctx != NULL);
    if (ctx == NULL) {
        return -1;
    }

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        flb_destroy(ctx);
        return -1;
    }
    *started = FLB_TRUE;

    for (i = 0; i < test_push_count; i++) {
        flb_lib_push(ctx, input, (char *) record, strlen(record));
    }
    wait_for_calls(min_calls, 15);
    sleep(settle_seconds);
    calls = s3tables_mock_call_count_get();

    flb_stop(ctx);
    flb_destroy(ctx);
    return calls;
}

void flb_test_s3tables_success(void)
{
    int started;
    int calls;

    setenv("FLB_S3TABLES_PLUGIN_UNDER_TEST", "true", 1);

    calls = run_push(NULL, 1, 2, &started);
    TEST_CHECK(started == FLB_TRUE);
    /* A successful request is not retried. */
    TEST_CHECK(calls == 1);
    TEST_MSG("calls=%d", calls);

    unsetenv("FLB_S3TABLES_PLUGIN_UNDER_TEST");
}

void flb_test_s3tables_split_requests(void)
{
    int started;
    int calls;

    setenv("FLB_S3TABLES_PLUGIN_UNDER_TEST", "true", 1);

    /* Five records with at most two rows per request need three requests. */
    test_max_records = "2";
    test_push_count = 5;
    calls = run_push(NULL, 3, 2, &started);
    test_max_records = NULL;
    test_push_count = 1;

    TEST_CHECK(started == FLB_TRUE);
    TEST_CHECK(calls == 3);
    TEST_MSG("calls=%d", calls);

    unsetenv("FLB_S3TABLES_PLUGIN_UNDER_TEST");
}

void flb_test_s3tables_retryable_error(void)
{
    int started;
    int calls;

    setenv("FLB_S3TABLES_PLUGIN_UNDER_TEST", "true", 1);
    setenv("TEST_S3TABLES_RETRYABLE_ERROR", "true", 1);

    /* HTTP 429 must be retried, so a second request is required. */
    calls = run_push(NULL, 2, 0, &started);
    TEST_CHECK(started == FLB_TRUE);
    TEST_CHECK(calls >= 2);
    TEST_MSG("calls=%d", calls);

    unsetenv("TEST_S3TABLES_RETRYABLE_ERROR");
    unsetenv("FLB_S3TABLES_PLUGIN_UNDER_TEST");
}

void flb_test_s3tables_partial_accept(void)
{
    int started;
    int calls;

    setenv("FLB_S3TABLES_PLUGIN_UNDER_TEST", "true", 1);
    setenv("TEST_S3TABLES_PARTIAL_ACCEPT", "true", 1);

    /* acceptedRows lower than the rows sent must be retried. */
    calls = run_push(NULL, 2, 0, &started);
    TEST_CHECK(started == FLB_TRUE);
    TEST_CHECK(calls >= 2);
    TEST_MSG("calls=%d", calls);

    unsetenv("TEST_S3TABLES_PARTIAL_ACCEPT");
    unsetenv("FLB_S3TABLES_PLUGIN_UNDER_TEST");
}

void flb_test_s3tables_auth_error(void)
{
    int started;
    int calls;

    setenv("FLB_S3TABLES_PLUGIN_UNDER_TEST", "true", 1);
    setenv("TEST_S3TABLES_AUTH_ERROR", "true", 1);

    /* An expired token response must be retried with refreshed credentials. */
    calls = run_push(NULL, 2, 0, &started);
    TEST_CHECK(started == FLB_TRUE);
    TEST_CHECK(calls >= 2);
    TEST_MSG("calls=%d", calls);

    unsetenv("TEST_S3TABLES_AUTH_ERROR");
    unsetenv("FLB_S3TABLES_PLUGIN_UNDER_TEST");
}

void flb_test_s3tables_validation_error(void)
{
    int started;
    int calls;

    setenv("FLB_S3TABLES_PLUGIN_UNDER_TEST", "true", 1);
    setenv("TEST_S3TABLES_VALIDATION_ERROR", "true", 1);

    /* A 400 validation error is permanent, so the request is sent once. */
    calls = run_push(NULL, 1, 4, &started);
    TEST_CHECK(started == FLB_TRUE);
    TEST_CHECK(calls == 1);
    TEST_MSG("calls=%d", calls);

    unsetenv("TEST_S3TABLES_VALIDATION_ERROR");
    unsetenv("FLB_S3TABLES_PLUGIN_UNDER_TEST");
}

static void check_start_result(const char *endpoint, int expected)
{
    flb_ctx_t *ctx;
    int output;
    int ret;

    setenv("FLB_S3TABLES_PLUGIN_UNDER_TEST", "true", 1);

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);
    if (ctx == NULL) {
        goto cleanup;
    }

    output = flb_output(ctx, "s3tables", NULL);
    TEST_CHECK(output >= 0);
    if (output >= 0) {
        flb_output_set(ctx, output, "match", "*", NULL);
        flb_output_set(ctx, output, "region", "us-east-1", NULL);
        flb_output_set(ctx, output, "table_arn", TABLE_ARN, NULL);
        flb_output_set(ctx, output, "endpoint", endpoint, NULL);
        ret = flb_start(ctx);
        TEST_CHECK(ret == expected);
        TEST_MSG("endpoint=%s ret=%d", endpoint, ret);
        if (ret == 0) {
            flb_stop(ctx);
        }
    }
    flb_destroy(ctx);

cleanup:
    unsetenv("FLB_S3TABLES_PLUGIN_UNDER_TEST");
}

void flb_test_s3tables_endpoint_with_port(void)
{
    check_start_result("https://localhost:8443", 0);
    check_start_result("localhost:8443/", 0);
    check_start_result("https://[::1]:8443", 0);
    check_start_result("[::1]", 0);
    check_start_result("::1", 0);
    check_start_result("2001:db8::1", 0);
    check_start_result("1:2:3:4:5:6:7:8", 0);
    check_start_result("https://[::ffff:127.0.0.1]:8443", 0);
    check_start_result("::ffff:7f00:1", 0);
}

void flb_test_s3tables_invalid_endpoint(void)
{
    check_start_result("https://localhost:notaport", -1);
    check_start_result("https://localhost:70000", -1);
    check_start_result("https://localhost:", -1);
    check_start_result("https://[::1", -1);
    check_start_result("https://[::1]8443", -1);
    check_start_result("https://[::1]:", -1);
    check_start_result("https://[]:8443", -1);
    check_start_result("http://localhost", -1);
    check_start_result("https://localhost/path", -1);
    check_start_result("localhost:8443:443", -1);
    check_start_result("https://[localhost]:8443", -1);
    check_start_result(":::", -1);
    check_start_result("1:::2", -1);
    check_start_result("1::2::3", -1);
    check_start_result("12345::1", -1);
    check_start_result("1:2:3:4:5:6:7:8:9", -1);
    check_start_result("1:2:3:4:5:6:7", -1);
    check_start_result(":1:2", -1);
}

void flb_test_s3tables_invalid_max_records(void)
{
    flb_ctx_t *ctx;
    int output;
    int ret;

    setenv("FLB_S3TABLES_PLUGIN_UNDER_TEST", "true", 1);

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);
    if (ctx == NULL) {
        goto cleanup;
    }

    output = flb_output(ctx, "s3tables", NULL);
    TEST_CHECK(output >= 0);
    if (output >= 0) {
        flb_output_set(ctx, output, "match", "*", NULL);
        flb_output_set(ctx, output, "region", "us-east-1", NULL);
        flb_output_set(ctx, output, "table_arn", TABLE_ARN, NULL);
        flb_output_set(ctx, output, "max_records_per_request", "100001", NULL);
        ret = flb_start(ctx);
        TEST_CHECK(ret == -1);
    }
    flb_destroy(ctx);

cleanup:
    unsetenv("FLB_S3TABLES_PLUGIN_UNDER_TEST");
}
