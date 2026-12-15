/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2015-2023 The Fluent Bit Authors
 *  Copyright (C) 2023 SAP SE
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
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include "flb_tests_runtime.h"

/*
* +-------------------------------+-------------------------------+
* |                               |                               |
* |   +--------------------+      |   +--------------------+      |
* |   | INPUTS             |      | ->| INPUT (IN_EMITTER  |      |
* |   |                    |      |/  |            METRICS)|      |
* |   +--------------------+      /   +--------------------+      |
* |            |                 /|            |                  |
* |            v                / |            |                  |
* |   +--------------------+    | |            |                  |
* |   | FILTER (KUBERNETES)|    | |            |                  |
* |   |  (NOT USED IN TEST)|    | |            |                  |
* |   +--------------------+    | |            |                  |
* |            |                | |            |                  |
* |            v                / |            |                  |
* |   +--------------------+   /  |            |                  |
* |   | FILTER (LOG METRIC)|  /   |            |                  |
* |   |                    |-/    |            |                  |
* |   +--------------------+      |            |                  |
* |            |                  |            |                  |
* |            v                  |            v                  |
* |   +--------------------+      |   +--------------------+      |
* |   | OUTPUT             |      |   | OUTPUT (METRICS)   |      |
* |   | (NONE IN THIS TEST)|      |   |                    |      |
* |   +--------------------+      |   +--------------------+      |
* |                               |                               |
* +-------------------------------+-------------------------------+
*/

/* Test functions */
static void test_timer_shutdown(void);
#ifdef FLB_RT_LOG_TO_METRICS_MULTILINE
static void test_timer_shutdown_late_batch(void);
static void test_timer_shutdown_mixed_batches(void);
#endif
static void test_timer_shutdown_after_flush(void);
void flb_test_log_to_metrics_counter_k8s(void);
void flb_test_log_to_metrics_counter(void);
void flb_test_log_to_metrics_counter_k8s_two_tuples(void);
void flb_test_log_to_metrics_gauge(void);
void flb_test_log_to_metrics_histogram(void);
void flb_test_log_to_metrics_reg(void);
void flb_test_log_to_metrics_empty_label_keys_regex(void);
void flb_test_log_to_metrics_label(void);


/* Test data */
#define JSON_MSG1	"["		                \
	"1448403340,"			                \
	"{"				                        \
	"\"message\": \"dummy\","		        \
    "\"kubernetes\":{"                      \
	"\"container_name\": \"mycontainer\","	\
	"\"namespace_name\": \"k8s-dummy\","	\
	"\"docker_id\": \"abc123\","		    \
	"\"pod_name\": \"testpod\","		    \
	"\"pod_id\": \"def456\","	    	    \
    "},"                                    \
	"\"duration\": \"20\","		            \
    "\"color\": \"red\","                   \
    "\"direction\": \"right\""		        \
	"}]"

#define JSON_MSG2	"["		                \
	"1448403341,"		                    \
	"{"				                        \
	"\"message\": \"dummy\","		        \
    "\"kubernetes\":{"                      \
	"\"container_name\": \"mycontainer\","	\
	"\"namespace_name\": \"k8s-dummy\","	\
	"\"docker_id\": \"abc123\","	    	\
	"\"pod_name\": \"testpod\","	        \
	"\"pod_id\": \"def456\","	    	    \
    "},"                                    \
	"\"duration\": \"20\","		            \
	"\"color\": \"red\","		            \
	"\"direction\": \"left\""		        \
	"}]"

#define JSON_MSG3	"["		                \
	"1448403341,"		                    \
	"{"				                        \
	"\"message\": \"hello\","		        \
    "\"kubernetes\":{"                      \
	"\"container_name\": \"mycontainer\","	\
	"\"namespace_name\": \"k8s-dummy\","	\
	"\"docker_id\": \"abc123\","		    \
	"\"pod_name\": \"testpod\","	        \
	"\"pod_id\": \"def456\","	    	    \
    "},"                                    \
	"\"duration\": \"20\","		            \
	"\"color\": \"red\","		            \
	"\"direction\": \"left\""		        \
	"}]"

/* Test list */
TEST_LIST = {
#ifdef FLB_RT_LOG_TO_METRICS_MULTILINE
    {"timer_shutdown_late_batch", test_timer_shutdown_late_batch},
    {"timer_shutdown_mixed_batches", test_timer_shutdown_mixed_batches},
#endif
    {"timer_shutdown", test_timer_shutdown},
    {"timer_shutdown_after_flush", test_timer_shutdown_after_flush},
    {"counter_k8s",            flb_test_log_to_metrics_counter_k8s            },
    {"counter",                flb_test_log_to_metrics_counter                },
    {"counter_k8s_two_tuples", flb_test_log_to_metrics_counter_k8s_two_tuples },
    {"gauge",                  flb_test_log_to_metrics_gauge                  },
    {"histogram",              flb_test_log_to_metrics_histogram              },
    {"counter_regex",          flb_test_log_to_metrics_reg                    },
    {"regex_empty_label_keys", flb_test_log_to_metrics_empty_label_keys_regex },
    {"label",                  flb_test_log_to_metrics_label                  },
    {NULL, NULL}
};

pthread_mutex_t result_mutex = PTHREAD_MUTEX_INITIALIZER;
int data_size = 0;
char output[32768];

static int buffer_contains(const char *buffer, size_t buffer_size,
                           const char *needle)
{
    size_t offset;
    size_t needle_length;

    needle_length = strlen(needle);

    if (needle_length == 0) {
        return FLB_TRUE;
    }

    if (buffer_size < needle_length) {
        return FLB_FALSE;
    }

    for (offset = 0; offset + needle_length <= buffer_size; offset++) {
        if (memcmp(buffer + offset, needle, needle_length) == 0) {
            return FLB_TRUE;
        }
    }

    return FLB_FALSE;
}

static void snapshot_output(char *out_result, size_t *out_size)
{
    pthread_mutex_lock(&result_mutex);
    memcpy(out_result, output, data_size);
    out_result[data_size] = '\0';
    *out_size = (size_t) data_size;
    pthread_mutex_unlock(&result_mutex);
}

static void reset_output_state(void)
{
    pthread_mutex_lock(&result_mutex);
    output[0] = '\0';
    data_size = 0;
    pthread_mutex_unlock(&result_mutex);
}

int callback_test(void* data, size_t size, void* cb_data)
{
    size_t available;
    size_t copy_size;

    if (size > 0) {
        flb_debug("[test_filter_log_to_metrics] received message: %s", (char*)data);
        pthread_mutex_lock(&result_mutex);
            available = sizeof(output) - (size_t) data_size - 1;
            copy_size = available;
            if (copy_size > size) {
                copy_size = size;
            }

            if (copy_size > 0) {
                memcpy(output + data_size, data, copy_size);
                data_size += copy_size;
                output[data_size] = '\0';
            }
        pthread_mutex_unlock(&result_mutex);
    }
    flb_free(data);
    return 0;
}

static void filter_test_destroy(flb_ctx_t *ctx)
{
    sleep(1);
    flb_stop(ctx);
    flb_destroy(ctx);
}

void wait_with_timeout(uint32_t timeout_ms, char *out_result)
{
    struct flb_time start_time;
    struct flb_time end_time;
    struct flb_time diff_time;
    uint64_t elapsed_time_flb = 0;

    (void) out_result;

    flb_time_get(&start_time);

    while (true) {
        flb_time_msleep(100);
        flb_time_get(&end_time);
        flb_time_diff(&end_time, &start_time, &diff_time);
        elapsed_time_flb = flb_time_to_nanosec(&diff_time) / 1000000;

        if (elapsed_time_flb > timeout_ms) {
            // Reached timeout.
            break;
        }
    }
}

#ifdef FLB_RT_LOG_TO_METRICS_MULTILINE
/* The multiline emitter is paused after the metric emitter. The joined
 * record arrives during shutdown, after any earlier count was published.
 */
static void check_timer_shutdown_late_batch(int count_barrier)
{
    int i;
    int input;
    int filter;
    int out;
    size_t size;
    char result[sizeof(output)];
    char batch[] =
        "[1,{\"log\":\"left\",\"partial_message\":\"true\",\"partial_id\":\"id\","
        "\"partial_ordinal\":\"1\",\"partial_last\":\"false\"}]"
        "[2,{\"log\":\"right\",\"partial_message\":\"true\",\"partial_id\":\"id\","
        "\"partial_ordinal\":\"2\",\"partial_last\":\"false\"}]"
        "[3,{\"log\":\"barrier\"}]";
    const char *metric = "\"name\":\"late_count\"";
    char *first;
    char *second;
    char *value;
    struct flb_lib_out_cb cb = {callback_test, NULL};
    flb_ctx_t *ctx;

    reset_output_state();
    ctx = flb_create();
    TEST_ASSERT(ctx != NULL);
    TEST_ASSERT(flb_service_set(ctx, "flush", "0.1", "grace", "1", NULL) == 0);
    input = flb_input(ctx, "lib", NULL);
    TEST_ASSERT(input >= 0);
    TEST_ASSERT(flb_input_set(ctx, input, "tag", "source", NULL) == 0);
    filter = flb_filter(ctx, "log_to_metrics", NULL);
    TEST_ASSERT(filter >= 0);
    TEST_ASSERT(flb_filter_set(ctx, filter,
                               "match", "source",
                               "tag", "metrics",
                               "metric_mode", "counter",
                               "metric_name", "late_count",
                               "metric_description", "Counts joined messages",
                               "regex", count_barrier ? "log ^(barrier|leftright)$" : "log ^leftright$",
                               "flush_interval_sec", "60", NULL) == 0);
    filter = flb_filter(ctx, "multiline", NULL);
    TEST_ASSERT(filter >= 0);
    TEST_ASSERT(flb_filter_set(ctx, filter,
                               "match", "source",
                               "multiline.key_content", "log",
                               "mode", "partial_message",
                               "buffer", "on",
                               "flush_ms", "60000", NULL) == 0);
    out = flb_output(ctx, "lib", &cb);
    TEST_ASSERT(out >= 0);
    TEST_ASSERT(flb_output_set(ctx, out, "match", "*", "format", "json", NULL) == 0);
    TEST_ASSERT(flb_start(ctx) == 0);
    TEST_CHECK(flb_lib_push(ctx, input, batch, strlen(batch)) == strlen(batch));
    for (i = 0; i < 100; i++) {
        snapshot_output(result, &size);
        if (buffer_contains(result, size, "barrier")) {
            break;
        }
        flb_time_msleep(50);
    }
    TEST_CHECK(buffer_contains(result, size, "barrier"));
    TEST_CHECK(!buffer_contains(result, size, "leftright"));
    TEST_CHECK(flb_stop(ctx) == 0);
    snapshot_output(result, &size);
    TEST_CHECK(buffer_contains(result, size, "leftright"));
    first = strstr(result, metric);
    if (TEST_CHECK(first != NULL)) {
        second = strstr(first + strlen(metric), metric);
        value = strstr(first, "\"value\":1.0");
        TEST_CHECK(value != NULL);
        if (count_barrier) {
            if (TEST_CHECK(second != NULL)) {
                TEST_CHECK(value != NULL && value < second);
                TEST_CHECK(strstr(second, "\"value\":2.0") != NULL);
                TEST_CHECK(strstr(second + strlen(metric), metric) == NULL);
            }
        }
        else {
            TEST_CHECK(second == NULL);
        }
    }
    flb_destroy(ctx);
}

static void test_timer_shutdown_late_batch(void)
{
    check_timer_shutdown_late_batch(FLB_FALSE);
}

static void test_timer_shutdown_mixed_batches(void)
{
    check_timer_shutdown_late_batch(FLB_TRUE);
}
#endif

static void check_timer_shutdown(int wait_for_flush)
{
    int i;
    int input;
    int filter;
    int out;
    size_t size;
    char result[sizeof(output)];
    char batch[] = "[1,{\"log\":\"first\"}][2,{\"log\":\"last-record\"}]";
    const char *metric = "\"name\":\"shutdown_count\"";
    char *first;
    struct flb_lib_out_cb cb = {callback_test, NULL};
    flb_ctx_t *ctx;

    reset_output_state();
    ctx = flb_create();
    TEST_ASSERT(ctx != NULL);
    TEST_ASSERT(flb_service_set(ctx, "flush", "0.1", "grace", "1", NULL) == 0);
    input = flb_input(ctx, "lib", NULL);
    TEST_ASSERT(input >= 0);
    TEST_ASSERT(flb_input_set(ctx, input, "tag", "source", NULL) == 0);
    filter = flb_filter(ctx, "log_to_metrics", NULL);
    TEST_ASSERT(filter >= 0);
    TEST_ASSERT(flb_filter_set(ctx, filter,
                               "match", "source",
                               "tag", "metrics",
                               "metric_mode", "counter",
                               "metric_name", "shutdown_count",
                               "metric_description", "Counts records",
                               "flush_interval_sec", wait_for_flush ? "1" : "60", NULL) == 0);
    out = flb_output(ctx, "lib", &cb);
    TEST_ASSERT(out >= 0);
    TEST_ASSERT(flb_output_set(ctx, out, "match", "*", "format", "json", NULL) == 0);
    TEST_ASSERT(flb_start(ctx) == 0);
    TEST_CHECK(flb_lib_push(ctx, input, batch, strlen(batch)) == strlen(batch));

    /* Wait for the batch or the first timer tick, depending on the case. */
    for (i = 0; i < 100; i++) {
        snapshot_output(result, &size);
        if (buffer_contains(result, size, "last-record") &&
            (!wait_for_flush || buffer_contains(result, size, metric))) {
            break;
        }
        flb_time_msleep(50);
    }
    TEST_CHECK(buffer_contains(result, size, "last-record"));
    TEST_CHECK(buffer_contains(result, size, metric) == wait_for_flush);
    TEST_CHECK(flb_stop(ctx) == 0);
    snapshot_output(result, &size);
    first = strstr(result, metric);
    if (TEST_CHECK(first != NULL)) {
        TEST_CHECK(strstr(first + strlen(metric), metric) == NULL);
        TEST_CHECK(strstr(first, "\"value\":2.0") != NULL);
    }
    flb_destroy(ctx);
}

static void test_timer_shutdown(void)
{
    check_timer_shutdown(FLB_FALSE);
}

static void test_timer_shutdown_after_flush(void)
{
    check_timer_shutdown(FLB_TRUE);
}

void flb_test_log_to_metrics_counter_k8s(void)
{
    int ret;
    int i;
    flb_ctx_t *ctx;
    int in_ffd;
    int filter_ffd;
    int out_ffd;
    int result;
    struct flb_lib_out_cb cb_data;
    char *input = JSON_MSG1;
    char finalString[32768] = "";
    size_t finalSize = 0;

    const char *expected = "\"value\":5.0,\"labels\":[\"k8s-dummy\","
                           "\"testpod\",\"mycontainer\",\"abc123\","
                           "\"def456\",\"red\",\"right\"]";
    const char *expected2 = "\"opts\":{\"ns\":\"log_metric\",\"ss\":\"counter\","
                            "\"name\":\"test\",\"desc\":\"Counts messages\","
                            "\"unit\":\"\"}";

    reset_output_state();
    ctx = flb_create();
    flb_service_set(ctx, "Flush", "0.200000000", "Grace", "1", "Log_Level",
                    "error", NULL);

    cb_data.cb = callback_test;
    cb_data.data = NULL;

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    filter_ffd = flb_filter(ctx, (char *) "log_to_metrics", NULL);
    TEST_CHECK(filter_ffd >= 0);
    ret = flb_filter_set(ctx, filter_ffd,
                         "Match", "*",
                         "Tag", "test_metric",
                         "metric_mode", "counter",
                         "metric_name", "test",
                         "metric_description", "Counts messages",
                         "metric_subsystem", "",
                         "kubernetes_mode", "on",
                         "label_field", "color",
                         "label_field", "direction",
                         NULL);

    out_ffd = flb_output(ctx, (char *) "lib", (void *)&cb_data);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd,
                   "match", "*",
                   "format", "json",
                   NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < 5; i++){
        flb_lib_push(ctx, in_ffd, input, strlen(input));
    }
    wait_with_timeout(2000, finalString);
    snapshot_output(finalString, &finalSize);
    result = buffer_contains(finalString, finalSize, expected);
    if (!TEST_CHECK(result == FLB_TRUE)) {
        TEST_MSG("expected substring:\n%s\ngot (%lu bytes):\n%.*s\n",
                 expected, (unsigned long) finalSize, (int) finalSize, finalString);
    }
    result = buffer_contains(finalString, finalSize, expected2);
    if (!TEST_CHECK(result == FLB_TRUE)) {
        TEST_MSG("expected substring:\n%s\ngot (%lu bytes):\n%.*s\n",
                 expected2, (unsigned long) finalSize, (int) finalSize, finalString);
    }

    filter_test_destroy(ctx);

}

void flb_test_log_to_metrics_counter(void)
{
    int ret;
    int i;
    flb_ctx_t *ctx;
    int in_ffd;
    int filter_ffd;
    int out_ffd;
    int result;
    struct flb_lib_out_cb cb_data;
    char *input = JSON_MSG1;
    char finalString[32768] = "";
    size_t finalSize = 0;
    const char *expected = "\"value\":5.0,\"labels\":[\"red\",\"right\"]";
    const char *expected2 = "\"opts\":{\"ns\":\"myns\",\"ss\":\"subsystem\","
                            "\"name\":\"test\",\"desc\":\"Counts messages\","
                            "\"unit\":\"\"}";

    reset_output_state();
    ctx = flb_create();
    flb_service_set(ctx, "Flush", "0.200000000", "Grace", "1", "Log_Level",
                    "error", NULL);

    cb_data.cb = callback_test;
    cb_data.data = NULL;

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    filter_ffd = flb_filter(ctx, (char *) "log_to_metrics", NULL);
    TEST_CHECK(filter_ffd >= 0);
    ret = flb_filter_set(ctx, filter_ffd,
                         "Match", "*",
                         "Tag", "test_metric",
                         "metric_mode", "counter",
                         "metric_name", "test",
                         "metric_description", "Counts messages",
                         "metric_subsystem", "subsystem",
                         "metric_namespace", "myns",
                         "kubernetes_mode", "off",
                         "label_field", "color",
                         "label_field", "direction",
                         NULL);

    out_ffd = flb_output(ctx, (char *) "lib", (void *)&cb_data);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd,
                   "match", "*",
                   "format", "json",
                   NULL);
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < 5; i++){
        flb_lib_push(ctx, in_ffd, input, strlen(input));
    }
    wait_with_timeout(2000, finalString);
    snapshot_output(finalString, &finalSize);
    result = buffer_contains(finalString, finalSize, expected);
    if (!TEST_CHECK(result == FLB_TRUE)) {
        TEST_MSG("expected substring:\n%s\ngot (%lu bytes):\n%.*s\n",
                 expected, (unsigned long) finalSize, (int) finalSize, finalString);
    }
    result = buffer_contains(finalString, finalSize, expected2);
    if (!TEST_CHECK(result == FLB_TRUE)) {
        TEST_MSG("expected substring:\n%s\ngot (%lu bytes):\n%.*s\n",
                 expected2, (unsigned long) finalSize, (int) finalSize, finalString);
    }
    filter_test_destroy(ctx);

}

void flb_test_log_to_metrics_counter_k8s_two_tuples(void)
{
    int ret;
    int i;
    flb_ctx_t *ctx;
    int in_ffd;
    int filter_ffd;
    int out_ffd;
    int result;
    struct flb_lib_out_cb cb_data;
    char *input1 = JSON_MSG1;
    char *input2 = JSON_MSG2;
    char finalString[32768] = "";
    size_t finalSize = 0;
    const char *expected1 = "\"value\":5.0,\"labels\":[\"k8s-dummy\","
                           "\"testpod\",\"mycontainer\",\"abc123\","
                           "\"def456\",\"red\",\"right\"]";
    const char *expected2 = "\"value\":3.0,\"labels\":[\"k8s-dummy\","
                           "\"testpod\",\"mycontainer\",\"abc123\","
                           "\"def456\",\"red\",\"left\"]";


    reset_output_state();
    ctx = flb_create();
    flb_service_set(ctx, "Flush", "0.200000000", "Grace", "1", "Log_Level",
                    "error", NULL);

    cb_data.cb = callback_test;
    cb_data.data = NULL;

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    filter_ffd = flb_filter(ctx, (char *) "log_to_metrics", NULL);
    TEST_CHECK(filter_ffd >= 0);
    ret = flb_filter_set(ctx, filter_ffd,
                         "Match", "*",
                         "Tag", "test_metric",
                         "metric_mode", "counter",
                         "metric_name", "test",
                         "metric_description", "Counts two different messages",
                         "metric_subsystem", "",
                         "kubernetes_mode", "on",
                         "label_field", "color",
                         "label_field", "direction",
                         NULL);

    out_ffd = flb_output(ctx, (char *) "lib", (void *)&cb_data);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd,
                   "match", "*",
                   "format", "json",
                   NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < 5; i++){
        flb_lib_push(ctx, in_ffd, input1, strlen(input1));
    }
    for (i = 0; i < 3; i++){
        flb_lib_push(ctx, in_ffd, input2, strlen(input2));
    }
    wait_with_timeout(2000, finalString);
    snapshot_output(finalString, &finalSize);
    result = buffer_contains(finalString, finalSize, expected1);
    if (!TEST_CHECK(result == FLB_TRUE)) {
        TEST_MSG("expected substring:\n%s\ngot (%lu bytes):\n%.*s\n",
                 expected1, (unsigned long) finalSize, (int) finalSize, finalString);
    }

    result = buffer_contains(finalString, finalSize, expected2);
    if (!TEST_CHECK(result == FLB_TRUE)) {
        TEST_MSG("expected substring:\n%s\ngot (%lu bytes):\n%.*s\n",
                 expected2, (unsigned long) finalSize, (int) finalSize, finalString);
    }

    filter_test_destroy(ctx);

}

void flb_test_log_to_metrics_gauge(void)
{
    int ret;
    flb_ctx_t *ctx;
    int in_ffd;
    int filter_ffd;
    int out_ffd;
    int result;
    struct flb_lib_out_cb cb_data;
    char *input = JSON_MSG1;
    char finalString[32768] = "";
    size_t finalSize = 0;
    const char *expected = "\"value\":20.0,\"labels\":[\"red\",\"right\"]";

    reset_output_state();
    ctx = flb_create();
    flb_service_set(ctx, "Flush", "0.200000000", "Grace", "1", "Log_Level",
                    "error", NULL);

    cb_data.cb = callback_test;
    cb_data.data = NULL;

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    filter_ffd = flb_filter(ctx, (char *) "log_to_metrics", NULL);
    TEST_CHECK(filter_ffd >= 0);
    ret = flb_filter_set(ctx, filter_ffd,
                         "Match", "*",
                         "Tag", "test_metric",
                         "metric_mode", "gauge",
                         "metric_name", "test",
                         "metric_description", "Reports gauge from messages",
                         "metric_subsystem", "",
                         "kubernetes_mode", "off",
                         "value_field", "duration",
                         "label_field", "color",
                         "label_field", "direction",
                         NULL);

    out_ffd = flb_output(ctx, (char *) "lib", (void *)&cb_data);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd,
                   "match", "*",
                   "format", "json",
                   NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    flb_lib_push(ctx, in_ffd, input, strlen(input));

    wait_with_timeout(2000, finalString);
    snapshot_output(finalString, &finalSize);
    result = buffer_contains(finalString, finalSize, expected);
    if (!TEST_CHECK(result == FLB_TRUE)) {
        TEST_MSG("expected substring:\n%s\ngot (%lu bytes):\n%.*s\n",
                 expected, (unsigned long) finalSize, (int) finalSize, finalString);
    }

    filter_test_destroy(ctx);

}


void flb_test_log_to_metrics_histogram(void)
{
    int ret;
    int i;
    flb_ctx_t *ctx;
    int in_ffd;
    int filter_ffd;
    int out_ffd;
    int result;
    struct flb_lib_out_cb cb_data;
    char *input = JSON_MSG1;
    char finalString[32768] = "";
    size_t finalSize = 0;
    const char *expected = "\"histogram\":{\"buckets\":" \
                           "[0,0,0,0,0,0,0,0,0,0,0,5],\"" \
                           "sum\":100.0,\"count\":5},\"" \
                           "labels\":[\"red\",\"right\"]";
    reset_output_state();
    ctx = flb_create();
    flb_service_set(ctx, "Flush", "0.200000000", "Grace", "1", "Log_Level",
                    "error", NULL);

    cb_data.cb = callback_test;
    cb_data.data = NULL;

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    filter_ffd = flb_filter(ctx, (char *) "log_to_metrics", NULL);
    TEST_CHECK(filter_ffd >= 0);
    ret = flb_filter_set(ctx, filter_ffd,
                         "Match", "*",
                         "Tag", "test_metric",
                         "metric_mode", "histogram",
                         "metric_name", "test",
                         "metric_description", "Histogram of duration",
                         "metric_subsystem", "",
                         "kubernetes_mode", "off",
                         "value_field", "duration",
                         "label_field", "color",
                         "label_field", "direction",
                         NULL);

    out_ffd = flb_output(ctx, (char *) "lib", (void *)&cb_data);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd,
                   "match", "*",
                   "format", "json",
                   NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for(i = 0; i < 5; i++){
        flb_lib_push(ctx, in_ffd, input, strlen(input));
    }

    wait_with_timeout(2000, finalString);
    snapshot_output(finalString, &finalSize);
    result = buffer_contains(finalString, finalSize, expected);
    if (!TEST_CHECK(result == FLB_TRUE)) {
        TEST_MSG("expected substring:\n%s\ngot (%lu bytes):\n%.*s\n",
                 expected, (unsigned long) finalSize, (int) finalSize, finalString);
    }
    filter_test_destroy(ctx);

}

void flb_test_log_to_metrics_reg(void)
{
    int ret;
    int i;
    flb_ctx_t *ctx;
    int in_ffd;
    int filter_ffd;
    int out_ffd;
    int result;
    struct flb_lib_out_cb cb_data;
    char *input1 = JSON_MSG1;
    char *input2 = JSON_MSG3;
    char finalString[32768] = "";
    size_t finalSize = 0;
    const char *expected = "\"value\":3.0,\"labels\":[\"red\",\"left\"]";


    reset_output_state();
    ctx = flb_create();
    flb_service_set(ctx, "Flush", "0.200000000", "Grace", "1", "Log_Level",
                    "error", NULL);

    cb_data.cb = callback_test;
    cb_data.data = NULL;

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    filter_ffd = flb_filter(ctx, (char *) "log_to_metrics", NULL);
    TEST_CHECK(filter_ffd >= 0);
    ret = flb_filter_set(ctx, filter_ffd,
                         "Match", "*",
                         "Tag", "test_metric",
                         "metric_mode", "counter",
                         "metric_name", "test",
                         "metric_description", "Counts messages with regex",
                         "metric_subsystem", "",
                         "kubernetes_mode", "off",
                         "label_field", "color",
                         "label_field", "direction",
                         "regex", "message .*el.*",
                         NULL);

    out_ffd = flb_output(ctx, (char *) "lib", (void *)&cb_data);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd,
                   "match", "*",
                   "format", "json",
                   NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);


    for (i = 0; i < 3; i++){
        flb_lib_push(ctx, in_ffd, input1, strlen(input1));
        flb_lib_push(ctx, in_ffd, input2, strlen(input2));
    }
    wait_with_timeout(2000, finalString);
    snapshot_output(finalString, &finalSize);
    result = buffer_contains(finalString, finalSize, expected);
    if (!TEST_CHECK(result == FLB_TRUE)) {
        TEST_MSG("expected substring:\n%s\ngot (%lu bytes):\n%.*s\n",
                 expected, (unsigned long) finalSize, (int) finalSize, finalString);
    }

    filter_test_destroy(ctx);

}

void flb_test_log_to_metrics_empty_label_keys_regex(void)
{
    int ret;
    int i;
    flb_ctx_t *ctx;
    int in_ffd;
    int filter_ffd;
    int out_ffd;
    int result;
    struct flb_lib_out_cb cb_data;
    char *input = JSON_MSG3;
    char finalString[32768] = "";
    size_t finalSize = 0;
    const char *expected = "\"value\":3.0,";


    reset_output_state();
    ctx = flb_create();
    flb_service_set(ctx, "Flush", "0.200000000", "Grace", "1", "Log_Level",
                    "error", NULL);

    cb_data.cb = callback_test;
    cb_data.data = NULL;

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    filter_ffd = flb_filter(ctx, (char *) "log_to_metrics", NULL);
    TEST_CHECK(filter_ffd >= 0);
    ret = flb_filter_set(ctx, filter_ffd,
                         "Match", "*",
                         "Tag", "test_metric",
                         "metric_mode", "counter",
                         "metric_name", "test",
                         "metric_description", "Counts messages with regex",
                         "metric_subsystem", "",
                         "kubernetes_mode", "off",
                         "regex", "message .*el.*",
                         NULL);

    out_ffd = flb_output(ctx, (char *) "lib", (void *)&cb_data);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd,
                   "match", "*",
                   "format", "json",
                   NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);


    for (i = 0; i < 3; i++){
        flb_lib_push(ctx, in_ffd, input, strlen(input));
    }
    wait_with_timeout(2000, finalString);
    snapshot_output(finalString, &finalSize);
    result = buffer_contains(finalString, finalSize, expected);
    if (!TEST_CHECK(result == FLB_TRUE)) {
        TEST_MSG("expected substring:\n%s\ngot (%lu bytes):\n%.*s\n",
                 expected, (unsigned long) finalSize, (int) finalSize, finalString);
    }

    filter_test_destroy(ctx);
}

void flb_test_log_to_metrics_label(void)
{
    int ret;
    int i;
    flb_ctx_t *ctx;
    int in_ffd;
    int filter_ffd;
    int out_ffd;
    int result;
    struct flb_lib_out_cb cb_data;
    char *input = JSON_MSG1;
    char finalString[32768] = "";
    size_t finalSize = 0;
    const char *expected_label_name = ",\"labels\":[\"pod_name\"],";
    const char *expected_label_value = "\"value\":2.0,\"labels\":[\"testpod\"]";

    reset_output_state();
    ctx = flb_create();
    flb_service_set(ctx, "Flush", "0.200000000", "Grace", "1", "Log_Level",
                    "error", NULL);

    cb_data.cb = callback_test;
    cb_data.data = NULL;

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    filter_ffd = flb_filter(ctx, (char *) "log_to_metrics", NULL);
    TEST_CHECK(filter_ffd >= 0);
    ret = flb_filter_set(ctx, filter_ffd,
                         "Match", "*",
                         "Tag", "test_metric",
                         "metric_mode", "counter",
                         "metric_name", "test",
                         "metric_description", "Counts messages",
                         "metric_subsystem", "",
                         "kubernetes_mode", "off",
                         "add_label", "pod_name $kubernetes['pod_name']",
                         NULL);

    out_ffd = flb_output(ctx, (char *) "lib", (void *)&cb_data);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd,
                   "match", "*",
                   "format", "json",
                   NULL);
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < 2; i++){
        flb_lib_push(ctx, in_ffd, input, strlen(input));
    }
    wait_with_timeout(2000, finalString);
    snapshot_output(finalString, &finalSize);
    result = buffer_contains(finalString, finalSize, expected_label_name);
    if (!TEST_CHECK(result == FLB_TRUE)) {
        TEST_MSG("expected substring:\n%s\ngot (%lu bytes):\n%.*s\n",
                 expected_label_name, (unsigned long) finalSize, (int) finalSize, finalString);
    }
    result = buffer_contains(finalString, finalSize, expected_label_value);
    if (!TEST_CHECK(result == FLB_TRUE)) {
        TEST_MSG("expected substring:\n%s\ngot (%lu bytes):\n%.*s\n",
                 expected_label_value, (unsigned long) finalSize, (int) finalSize, finalString);
    }
    filter_test_destroy(ctx);
}
