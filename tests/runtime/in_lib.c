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
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_time.h>
#include <string.h>
#include "flb_tests_runtime.h"

/* Time given to the input to consume what was pushed before the next push */
#define SETTLE_TIME_MS   500
#define WAIT_TIMEOUT_MS  5000
#define RETRY_WAIT_MS    1000

struct test_ctx {
    flb_ctx_t *flb;    /* Fluent Bit library context */
    int i_ffd;         /* Input fd  */
    int o_ffd;         /* Output fd */
};

static pthread_mutex_t result_mutex = PTHREAD_MUTEX_INITIALIZER;
static int count_first = 0;
static int count_second = 0;
static int count_third = 0;
static int count_dropped = 0;

static void clear_counters()
{
    pthread_mutex_lock(&result_mutex);
    count_first = 0;
    count_second = 0;
    count_third = 0;
    count_dropped = 0;
    pthread_mutex_unlock(&result_mutex);
}

static int get_counter(int *counter)
{
    int ret;

    pthread_mutex_lock(&result_mutex);
    ret = *counter;
    pthread_mutex_unlock(&result_mutex);

    return ret;
}

static int count_matches(const char *buf, const char *pattern)
{
    int count = 0;
    const char *p = buf;

    while ((p = strstr(p, pattern)) != NULL) {
        count++;
        p += strlen(pattern);
    }

    return count;
}

/* Count the records delivered to the output by the value of their key */
static int cb_count_records(void *record, size_t size, void *data)
{
    char *buf;

    (void) data;

    buf = flb_malloc(size + 1);
    if (!TEST_CHECK(buf != NULL)) {
        flb_free(record);
        return 0;
    }
    memcpy(buf, record, size);
    buf[size] = '\0';

    pthread_mutex_lock(&result_mutex);
    count_first += count_matches(buf, "\"key\":\"first\"");
    count_second += count_matches(buf, "\"key\":\"second\"");
    count_third += count_matches(buf, "\"key\":\"third\"");
    count_dropped += count_matches(buf, "\"key\":\"dropped\"");
    pthread_mutex_unlock(&result_mutex);

    flb_free(buf);
    flb_free(record);

    return 0;
}

static void wait_for_counter_timeout(int *counter, int expected, int timeout_ms)
{
    int elapsed = 0;

    while (get_counter(counter) < expected && elapsed < timeout_ms) {
        flb_time_msleep(50);
        elapsed += 50;
    }
}

static void wait_for_counter(int *counter, int expected)
{
    wait_for_counter_timeout(counter, expected, WAIT_TIMEOUT_MS);
}

static struct test_ctx *test_ctx_create()
{
    int ret;
    struct test_ctx *ctx;
    struct flb_lib_out_cb cb;

    ctx = flb_calloc(1, sizeof(struct test_ctx));
    if (!TEST_CHECK(ctx != NULL)) {
        return NULL;
    }

    clear_counters();

    cb.cb = cb_count_records;
    cb.data = NULL;

    ctx->flb = flb_create();
    TEST_CHECK(ctx->flb != NULL);

    flb_service_set(ctx->flb,
                    "Flush", "0.2",
                    "Grace", "1",
                    "Log_Level", "error",
                    NULL);

    ctx->i_ffd = flb_input(ctx->flb, (char *) "lib", NULL);
    TEST_CHECK(ctx->i_ffd >= 0);
    flb_input_set(ctx->flb, ctx->i_ffd, "tag", "test", NULL);

    ctx->o_ffd = flb_output(ctx->flb, (char *) "lib", &cb);
    TEST_CHECK(ctx->o_ffd >= 0);
    flb_output_set(ctx->flb, ctx->o_ffd,
                   "match", "test",
                   "format", "json",
                   NULL);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    return ctx;
}

static void test_ctx_destroy(struct test_ctx *ctx)
{
    flb_stop(ctx->flb);
    flb_destroy(ctx->flb);
    flb_free(ctx);
}

static void push(struct test_ctx *ctx, const char *data)
{
    int ret;

    ret = flb_lib_push(ctx->flb, ctx->i_ffd, data, strlen(data));
    TEST_CHECK(ret == (int) strlen(data));
}

/* Several records in one push are all ingested */
void flb_test_multiple_records_one_push()
{
    struct test_ctx *ctx;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        return;
    }

    push(ctx,
         "[1, {\"key\":\"first\"}]"
         "[2, {\"key\":\"second\"}]"
         "[3, {\"key\":\"third\"}]");

    wait_for_counter(&count_third, 1);
    TEST_CHECK(get_counter(&count_first) == 1);
    TEST_CHECK(get_counter(&count_second) == 1);
    TEST_CHECK(get_counter(&count_third) == 1);

    test_ctx_destroy(ctx);
}

/* A record split across several pushes is kept until it is complete */
void flb_test_split_record()
{
    struct test_ctx *ctx;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        return;
    }

    push(ctx, "[1, {\"ke");
    flb_time_msleep(SETTLE_TIME_MS);
    push(ctx, "y\":\"fir");
    flb_time_msleep(SETTLE_TIME_MS);
    TEST_CHECK(get_counter(&count_first) == 0);
    push(ctx, "st\"}]");

    wait_for_counter(&count_first, 1);
    TEST_CHECK(get_counter(&count_first) == 1);

    /* A complete record followed by the beginning of the next one */
    push(ctx, "[2, {\"key\":\"second\"}][3, {\"key\":");
    wait_for_counter(&count_second, 1);
    TEST_CHECK(get_counter(&count_second) == 1);
    flb_time_msleep(SETTLE_TIME_MS);
    TEST_CHECK(get_counter(&count_third) == 0);

    push(ctx, "\"third\"}]");
    wait_for_counter(&count_third, 1);
    TEST_CHECK(get_counter(&count_third) == 1);
    TEST_CHECK(get_counter(&count_first) == 1);
    TEST_CHECK(get_counter(&count_second) == 1);

    test_ctx_destroy(ctx);
}

/*
 * Push a complete record until it reaches the output. A push only confirms
 * the write to the channel: if the input reads this record together with
 * invalid data pushed before, both are discarded and it is pushed again.
 */
static void push_until_ingested(struct test_ctx *ctx, const char *data,
                                int *counter)
{
    int elapsed = 0;

    while (get_counter(counter) == 0 && elapsed < WAIT_TIMEOUT_MS * 2) {
        push(ctx, data);
        wait_for_counter_timeout(counter, 1, RETRY_WAIT_MS);
        elapsed += RETRY_WAIT_MS;
    }
}

/* Invalid data is discarded and the records pushed afterwards are ingested */
void flb_test_invalid_json_recovery()
{
    struct test_ctx *ctx;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        return;
    }

    push(ctx, "[1, {\"key\":\"first\"}]");
    wait_for_counter(&count_first, 1);
    TEST_CHECK(get_counter(&count_first) == 1);

    /* Invalid: there is no open object to close */
    push(ctx, "}");
    flb_time_msleep(SETTLE_TIME_MS);

    push_until_ingested(ctx, "[2, {\"key\":\"second\"}]", &count_second);
    TEST_CHECK(get_counter(&count_second) >= 1);

    /* An incomplete record is buffered, the invalid data drops it */
    push(ctx, "[3, {\"key\":\"dropped\"");
    flb_time_msleep(SETTLE_TIME_MS);
    push(ctx, "]");
    flb_time_msleep(SETTLE_TIME_MS);

    push_until_ingested(ctx, "[4, {\"key\":\"third\"}]", &count_third);
    TEST_CHECK(get_counter(&count_third) >= 1);

    TEST_CHECK(get_counter(&count_first) == 1);
    TEST_CHECK(get_counter(&count_dropped) == 0);

    test_ctx_destroy(ctx);
}

TEST_LIST = {
    {"multiple_records_one_push", flb_test_multiple_records_one_push},
    {"split_record", flb_test_split_record},
    {"invalid_json_recovery", flb_test_invalid_json_recovery},
    {NULL, NULL}
};
