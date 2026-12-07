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
void flb_test_s3tables_retryable_error(void);
void flb_test_s3tables_invalid_max_records(void);

TEST_LIST = {
    {"success", flb_test_s3tables_success},
    {"retryable_error", flb_test_s3tables_retryable_error},
    {"invalid_max_records", flb_test_s3tables_invalid_max_records},
    {NULL, NULL}
};

static flb_ctx_t *create_context(int *input_id)
{
    flb_ctx_t *ctx;
    int input;
    int output;

    ctx = flb_create();
    if (ctx == NULL) {
        return NULL;
    }

    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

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
    flb_output_set(ctx, output, "Retry_Limit", "1", NULL);

    return ctx;
}

void flb_test_s3tables_success(void)
{
    flb_ctx_t *ctx;
    int input;
    int ret;

    setenv("FLB_S3TABLES_PLUGIN_UNDER_TEST", "true", 1);
    s3tables_mock_call_count_reset();

    ctx = create_context(&input);
    TEST_CHECK(ctx != NULL);
    if (ctx == NULL) {
        goto cleanup;
    }

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(input >= 0);
        if (input >= 0) {
            flb_lib_push(ctx, input, "[1,{\"message\":\"one\"}]",
                         strlen("[1,{\"message\":\"one\"}]"));
            flb_lib_push(ctx, input, "[2,{\"message\":\"two\"}]",
                         strlen("[2,{\"message\":\"two\"}]"));
            sleep(2);
            TEST_CHECK(s3tables_mock_call_count_get() >= 1);
        }
        flb_stop(ctx);
    }
    flb_destroy(ctx);

cleanup:
    unsetenv("FLB_S3TABLES_PLUGIN_UNDER_TEST");
}

void flb_test_s3tables_retryable_error(void)
{
    flb_ctx_t *ctx;
    int input;
    int ret;

    setenv("FLB_S3TABLES_PLUGIN_UNDER_TEST", "true", 1);
    setenv("TEST_S3TABLES_RETRYABLE_ERROR", "true", 1);
    s3tables_mock_call_count_reset();

    ctx = create_context(&input);
    TEST_CHECK(ctx != NULL);
    if (ctx == NULL) {
        goto cleanup;
    }

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(input >= 0);
        if (input >= 0) {
            flb_lib_push(ctx, input, "[1,{\"message\":\"retry\"}]",
                         strlen("[1,{\"message\":\"retry\"}]"));
            sleep(2);
            TEST_CHECK(s3tables_mock_call_count_get() >= 1);
        }
        flb_stop(ctx);
    }
    flb_destroy(ctx);

cleanup:
    unsetenv("TEST_S3TABLES_RETRYABLE_ERROR");
    unsetenv("FLB_S3TABLES_PLUGIN_UNDER_TEST");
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
        flb_output_set(ctx, output, "max_records_per_request", "500001", NULL);
        ret = flb_start(ctx);
        TEST_CHECK(ret == -1);
    }
    flb_destroy(ctx);

cleanup:
    unsetenv("FLB_S3TABLES_PLUGIN_UNDER_TEST");
}
