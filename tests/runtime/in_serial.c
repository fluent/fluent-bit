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

#define _XOPEN_SOURCE 600
#define _DEFAULT_SOURCE

#include <fluent-bit.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <termios.h>
#include <unistd.h>
#include <pthread.h>
#include "flb_tests_runtime.h"

struct test_ctx {
    flb_ctx_t *flb;    /* Fluent Bit library context */
    int i_ffd;         /* Input fd  */
    int o_ffd;         /* Output fd */
    int master_fd;     /* pseudo terminal: the test writes here */
    int slave_fd;      /* pseudo terminal: kept open while the plugin reads it */
};

static pthread_mutex_t result_mutex = PTHREAD_MUTEX_INITIALIZER;
static int num_output = 0;
static int num_matches = 0;
static int num_after = 0;
static int num_other = 0;

/* Record written once the input is known to be reading valid data again */
#define RECORD_AFTER   "{\"key\":\"after\"}\n"
#define EXPECTED_AFTER "\"msg\":{\"key\":\"after\"}"

static int get_output_num()
{
    int ret;

    pthread_mutex_lock(&result_mutex);
    ret = num_output;
    pthread_mutex_unlock(&result_mutex);

    return ret;
}

static int get_matches_num()
{
    int ret;

    pthread_mutex_lock(&result_mutex);
    ret = num_matches;
    pthread_mutex_unlock(&result_mutex);

    return ret;
}

static int get_after_num()
{
    int ret;

    pthread_mutex_lock(&result_mutex);
    ret = num_after;
    pthread_mutex_unlock(&result_mutex);

    return ret;
}

static int get_other_num()
{
    int ret;

    pthread_mutex_lock(&result_mutex);
    ret = num_other;
    pthread_mutex_unlock(&result_mutex);

    return ret;
}

static void clear_results()
{
    pthread_mutex_lock(&result_mutex);
    num_output = 0;
    num_matches = 0;
    num_after = 0;
    num_other = 0;
    pthread_mutex_unlock(&result_mutex);
}

/*
 * Count the deliveries, the ones holding the expected string, the ones holding
 * the record written last and the ones holding none of them.
 */
static int cb_count_result_json(void *record, size_t size, void *data)
{
    int known = FLB_FALSE;
    char *expected;
    char *result;

    expected = (char *) data;
    result = (char *) record;

    pthread_mutex_lock(&result_mutex);
    num_output++;
    if (strstr(result, expected) != NULL) {
        num_matches++;
        known = FLB_TRUE;
    }
    if (strstr(result, EXPECTED_AFTER) != NULL) {
        num_after++;
        known = FLB_TRUE;
    }
    if (known == FLB_FALSE) {
        num_other++;
    }
    pthread_mutex_unlock(&result_mutex);

    flb_free(record);
    return 0;
}

static void test_ctx_destroy(struct test_ctx *ctx)
{
    if (ctx->flb != NULL) {
        flb_stop(ctx->flb);
        flb_destroy(ctx->flb);
    }
    if (ctx->slave_fd >= 0) {
        close(ctx->slave_fd);
    }
    if (ctx->master_fd >= 0) {
        close(ctx->master_fd);
    }
    flb_free(ctx);
}

/* Create a pipeline where in_serial reads the slave side of a pseudo terminal */
static struct test_ctx *test_ctx_create(struct flb_lib_out_cb *data)
{
    int ret;
    char *name;
    struct termios tio;
    struct test_ctx *ctx;

    ctx = flb_calloc(1, sizeof(struct test_ctx));
    if (!TEST_CHECK(ctx != NULL)) {
        flb_errno();
        return NULL;
    }
    ctx->master_fd = -1;
    ctx->slave_fd = -1;

    ctx->master_fd = posix_openpt(O_RDWR | O_NOCTTY);
    if (!TEST_CHECK(ctx->master_fd >= 0)) {
        TEST_MSG("posix_openpt failed");
        test_ctx_destroy(ctx);
        return NULL;
    }

    ret = grantpt(ctx->master_fd);
    TEST_CHECK(ret == 0);
    ret = unlockpt(ctx->master_fd);
    TEST_CHECK(ret == 0);

    name = ptsname(ctx->master_fd);
    if (!TEST_CHECK(name != NULL)) {
        TEST_MSG("ptsname failed");
        test_ctx_destroy(ctx);
        return NULL;
    }

    ctx->slave_fd = open(name, O_RDWR | O_NOCTTY);
    if (!TEST_CHECK(ctx->slave_fd >= 0)) {
        TEST_MSG("could not open %s", name);
        test_ctx_destroy(ctx);
        return NULL;
    }

    /* No echo and no line discipline: the plugin gets the bytes as written */
    ret = tcgetattr(ctx->slave_fd, &tio);
    TEST_CHECK(ret == 0);
    cfmakeraw(&tio);
    ret = tcsetattr(ctx->slave_fd, TCSANOW, &tio);
    TEST_CHECK(ret == 0);

    ctx->flb = flb_create();
    flb_service_set(ctx->flb,
                    "Flush", "0.200000000",
                    "Grace", "1",
                    "Log_Level", "error",
                    NULL);

    ctx->i_ffd = flb_input(ctx->flb, (char *) "serial", NULL);
    TEST_CHECK(ctx->i_ffd >= 0);

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "file", name,
                        "bitrate", "9600",
                        "format", "json",
                        NULL);
    TEST_CHECK(ret == 0);

    ctx->o_ffd = flb_output(ctx->flb, (char *) "lib", (void *) data);
    TEST_CHECK(ctx->o_ffd >= 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    return ctx;
}

static int write_serial(struct test_ctx *ctx, const char *buf)
{
    size_t len;
    ssize_t bytes;

    len = strlen(buf);
    bytes = write(ctx->master_fd, buf, len);
    if (!TEST_CHECK(bytes == (ssize_t) len)) {
        TEST_MSG("write failed: %zd of %zu bytes", bytes, len);
        return -1;
    }

    return 0;
}

static void wait_for_matches(int expected)
{
    int i;

    for (i = 0; i < 50 && get_matches_num() < expected; i++) {
        flb_time_msleep(100);
    }
}

static void wait_for_after(int expected)
{
    int i;

    for (i = 0; i < 50 && get_after_num() < expected; i++) {
        flb_time_msleep(100);
    }
}

/*
 * Write a valid record until one reaches the output. Nothing tells the test
 * when the plugin has read what was written before: if a read gets invalid
 * data together with this record, both are discarded and it is written again.
 */
static void write_until_ingested(struct test_ctx *ctx, const char *buf)
{
    int i;
    int ret;
    int tries;

    for (tries = 0; tries < 10 && get_matches_num() == 0; tries++) {
        ret = write_serial(ctx, buf);
        if (ret != 0) {
            return;
        }

        for (i = 0; i < 10 && get_matches_num() == 0; i++) {
            flb_time_msleep(100);
        }
    }
}

void flb_test_json()
{
    int ret;
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;

    clear_results();

    cb_data.cb = cb_count_result_json;
    cb_data.data = "\"msg\":{\"key\":\"valid\"}";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        return;
    }

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_serial(ctx, "{\"key\":\"valid\"}\n");
    TEST_CHECK(ret == 0);

    wait_for_matches(1);

    TEST_CHECK(get_matches_num() == 1);
    TEST_CHECK(get_output_num() == 1);

    test_ctx_destroy(ctx);
}

/* Data that is not JSON must be discarded, the records that follow are read */
void flb_test_json_invalid_data_is_discarded()
{
    int ret;
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;

    clear_results();

    cb_data.cb = cb_count_result_json;
    cb_data.data = "\"msg\":{\"key\":\"valid\"}";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        return;
    }

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_serial(ctx, "{\"key\":1]\n");
    TEST_CHECK(ret == 0);

    /* Usually enough for the plugin to read the invalid data on its own */
    flb_time_msleep(500);
    TEST_CHECK(get_output_num() == 0);

    write_until_ingested(ctx, "{\"key\":\"valid\"}\n");
    TEST_CHECK(get_matches_num() >= 1);

    /*
     * The input is reading valid data again, so the invalid data is gone:
     * the record that follows must be ingested as it is, with no retry.
     */
    ret = write_serial(ctx, RECORD_AFTER);
    TEST_CHECK(ret == 0);

    wait_for_after(1);

    TEST_CHECK(get_after_num() == 1);
    TEST_CHECK(get_other_num() == 0);

    test_ctx_destroy(ctx);
}

TEST_LIST = {
    {"json", flb_test_json},
    {"json_invalid_data_is_discarded", flb_test_json_invalid_data_is_discarded},
    {NULL, NULL}
};
