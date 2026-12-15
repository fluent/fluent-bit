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

#include <fluent-bit.h>
#include <fluent-bit/flb_parser.h>
#include <fluent-bit/flb_time.h>
#include <pthread.h>
#include "flb_tests_runtime.h"

#define OUTPUT_SIZE 4096

static pthread_mutex_t result_mutex = PTHREAD_MUTEX_INITIALIZER;
static char output[OUTPUT_SIZE];
static size_t output_len;

static void clear_output(void)
{
    pthread_mutex_lock(&result_mutex);
    output_len = 0;
    output[0] = '\0';
    pthread_mutex_unlock(&result_mutex);
}

static int output_contains(const char *str)
{
    int found;

    pthread_mutex_lock(&result_mutex);
    found = strstr(output, str) != NULL;
    pthread_mutex_unlock(&result_mutex);

    return found;
}

/* Wait until the collected output holds 'str', up to five seconds */
static int wait_for_output(const char *str)
{
    int i;

    for (i = 0; i < 50; i++) {
        if (output_contains(str)) {
            return 0;
        }
        flb_time_msleep(100);
    }

    return -1;
}

/* Keep a copy of every JSON payload delivered to the lib output */
static int cb_collect_output(void *record, size_t size, void *data)
{
    (void) data;

    pthread_mutex_lock(&result_mutex);
    if (output_len + size < OUTPUT_SIZE) {
        memcpy(output + output_len, record, size);
        output_len += size;
        output[output_len] = '\0';
    }
    pthread_mutex_unlock(&result_mutex);

    flb_free(record);
    return 0;
}

static flb_ctx_t *exec_ctx_create(const char *command, const char *parser,
                                  struct flb_lib_out_cb *cb)
{
    int ret;
    int in_ffd;
    int out_ffd;
    flb_ctx_t *ctx;

    clear_output();

    ctx = flb_create();
    if (!TEST_CHECK(ctx != NULL)) {
        return NULL;
    }
    flb_service_set(ctx, "Flush", "0.2", "Grace", "1", "Log_Level", "error", NULL);

    if (parser != NULL) {
        TEST_CHECK(flb_parser_create(parser, "json", NULL, FLB_FALSE,
                                     NULL, NULL, NULL, MK_FALSE, MK_TRUE,
                                     FLB_FALSE, FLB_FALSE, NULL, 0, NULL,
                                     ctx->config) != NULL);
    }

    in_ffd = flb_input(ctx, (char *) "exec", NULL);
    TEST_CHECK(in_ffd >= 0);
    ret = flb_input_set(ctx, in_ffd,
                        "tag", "test",
                        "command", command,
                        "interval_sec", "1",
                        NULL);
    TEST_CHECK(ret == 0);

    if (parser != NULL) {
        ret = flb_input_set(ctx, in_ffd, "parser", parser, NULL);
        TEST_CHECK(ret == 0);
    }

    cb->cb = cb_collect_output;
    cb->data = NULL;

    out_ffd = flb_output(ctx, (char *) "lib", (void *) cb);
    TEST_CHECK(out_ffd >= 0);
    ret = flb_output_set(ctx, out_ffd,
                         "match", "test",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    return ctx;
}

/* A plain line is stored under the 'exec' key without its line break */
void flb_test_exec_line(void)
{
    flb_ctx_t *ctx;
    struct flb_lib_out_cb cb;

    ctx = exec_ctx_create("printf 'first\\nsecond\\n'", NULL, &cb);
    if (ctx == NULL) {
        return;
    }

    TEST_CHECK(wait_for_output("\"exec\":\"first\"") == 0);
    TEST_CHECK(wait_for_output("\"exec\":\"second\"") == 0);

    flb_stop(ctx);
    flb_destroy(ctx);
}

/*
 * The command output starts with a NUL byte, so the first line read has a
 * string length of zero: it is stored as an empty value and the next line is
 * processed as usual.
 */
void flb_test_exec_empty_line(void)
{
    flb_ctx_t *ctx;
    struct flb_lib_out_cb cb;

    ctx = exec_ctx_create("printf '\\000abc\\nsecond\\n'", NULL, &cb);
    if (ctx == NULL) {
        return;
    }

    TEST_CHECK(wait_for_output("\"exec\":\"\"") == 0);
    TEST_CHECK(wait_for_output("\"exec\":\"second\"") == 0);
    TEST_CHECK(output_contains("abc") == FLB_FALSE);

    flb_stop(ctx);
    flb_destroy(ctx);
}

/* Same output with a parser: the empty line is not a record, the next one is */
void flb_test_exec_empty_line_parser(void)
{
    flb_ctx_t *ctx;
    struct flb_lib_out_cb cb;

    ctx = exec_ctx_create("printf '\\000abc\\n{\"key\":\"second\"}\\n'",
                          "exec_json", &cb);
    if (ctx == NULL) {
        return;
    }

    TEST_CHECK(wait_for_output("\"key\":\"second\"") == 0);
    TEST_CHECK(output_contains("abc") == FLB_FALSE);

    flb_stop(ctx);
    flb_destroy(ctx);
}

TEST_LIST = {
    {"line",              flb_test_exec_line},
    {"empty_line",        flb_test_exec_empty_line},
    {"empty_line_parser", flb_test_exec_empty_line_parser},
    {NULL, NULL}
};
