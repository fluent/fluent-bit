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
#include <fluent-bit/flb_time.h>
#include "flb_tests_runtime.h"

/*
 * Test database shipped with the bundled libmaxminddb sources. The path is
 * based on the source tree: the test data path points to the build tree on
 * Windows, where this file is not copied.
 */
#define GEOIP2_TEST_DB FLB_SOURCE_DIR "/plugins/filter_geoip2/"      \
                       "libmaxminddb-1.12.2/t/maxmind-db/test-data/" \
                       "GeoLite2-City-Test.mmdb"

static pthread_mutex_t result_mutex = PTHREAD_MUTEX_INITIALIZER;
static char *output = NULL;

static int cb_store_output(void *record, size_t size, void *data)
{
    pthread_mutex_lock(&result_mutex);
    if (output == NULL) {
        output = record;
    }
    else {
        flb_free(record);
    }
    pthread_mutex_unlock(&result_mutex);

    return 0;
}

static char *wait_output(int timeout_ms)
{
    int elapsed = 0;
    char *out = NULL;

    while (elapsed < timeout_ms) {
        pthread_mutex_lock(&result_mutex);
        out = output;
        pthread_mutex_unlock(&result_mutex);

        if (out != NULL) {
            break;
        }

        flb_time_msleep(100);
        elapsed += 100;
    }

    return out;
}

/* Run one record through the filter and check the output for a pattern */
static void run_lookup(char *input, char *expected)
{
    int ret;
    int in_ffd;
    int out_ffd;
    int filter_ffd;
    char *out;
    flb_ctx_t *ctx;
    struct flb_lib_out_cb cb_data;

    pthread_mutex_lock(&result_mutex);
    output = NULL;
    pthread_mutex_unlock(&result_mutex);

    cb_data.cb = cb_store_output;
    cb_data.data = NULL;

    ctx = flb_create();
    flb_service_set(ctx, "flush", "0.2", "grace", "1", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    filter_ffd = flb_filter(ctx, (char *) "geoip2", NULL);
    TEST_CHECK(filter_ffd >= 0);
    ret = flb_filter_set(ctx, filter_ffd,
                         "match", "*",
                         "database", GEOIP2_TEST_DB,
                         "lookup_key", "remote_addr",
                         "record", "country remote_addr %{country.iso_code}",
                         NULL);
    TEST_CHECK(ret == 0);

    out_ffd = flb_output(ctx, (char *) "lib", (void *) &cb_data);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", "format", "json", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    flb_lib_push(ctx, in_ffd, input, strlen(input));

    out = wait_output(3000);
    if (TEST_CHECK(out != NULL)) {
        if (!TEST_CHECK(strstr(out, expected) != NULL)) {
            TEST_MSG("expected '%s' in '%s'", expected, out);
        }
    }

    flb_stop(ctx);
    flb_destroy(ctx);

    flb_free(out);
}

/* The address is the last field of the record */
static void flb_test_lookup_last_field(void)
{
    run_lookup("[0, {\"log\":\"hello\",\"remote_addr\":\"81.2.69.142\"}]",
               "\"country\":\"GB\"");
}

static void flb_test_lookup_empty_value(void)
{
    run_lookup("[0, {\"log\":\"hello\",\"remote_addr\":\"\"}]",
               "\"country\":null");
}

/* A record key shorter than the lookup key is not a match */
static void flb_test_lookup_short_key(void)
{
    run_lookup("[0, {\"log\":\"hello\",\"remote\":\"81.2.69.142\"}]",
               "\"country\":null");
}

TEST_LIST = {
    {"lookup_last_field", flb_test_lookup_last_field},
    {"lookup_empty_value", flb_test_lookup_empty_value},
    {"lookup_short_key", flb_test_lookup_short_key},
    {NULL, NULL}
};
