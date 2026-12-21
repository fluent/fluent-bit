/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit.h>
#include <fluent-bit/flb_engine.h>
#include <fluent-bit/flb_processor.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_time.h>
#include "flb_tests_runtime.h"

struct filter_test {
    flb_ctx_t *flb;    /* Fluent Bit library context */
    int i_ffd;         /* Input fd  */
    int f_ffd;         /* Filter fd */
};

struct filter_test_result {
    char *expected_pattern;     /* string that must occur in output */
    int expected_pattern_index; /* which record to check for the pattern */
    int expected_records;       /* expected number of outputted records */
    int actual_records;         /* actual number of outputted records */
};

struct shutdown_flush_result {
    int records;
    int complete_records;
    int dangling_records;
    int invalid_records;
};

struct backpressure_result {
    int initial_records;
    int resumed_records;
    int premature_records;
    int invalid_records;
};

struct partial_shutdown_result {
    int records;
    int pending_records;
    int barrier_records;
    int invalid_records;
};

pthread_mutex_t result_mutex = PTHREAD_MUTEX_INITIALIZER;
int num_output = 0;

/* Callback to check expected results */
static int cb_check_result(void *record, size_t size, void *data)
{
    char *p;
    struct filter_test_result *expected;
    char *result;

    expected = (struct filter_test_result *) data;
    result = (char *) record;

    if (expected->expected_pattern_index == expected->actual_records) {
        p = strstr(result, expected->expected_pattern);
        TEST_CHECK(p != NULL);

        if (!p) {
            flb_error("Expected to find: '%s' in result '%s'",
                    expected->expected_pattern, result);
        }
        /*
        * If you want to debug your test
        *
        * printf("Expect: '%s' in result '%s'\n", expected->expected_pattern, result);
        */
    }

    expected->actual_records++;

    flb_free(record);
    return 0;
}

static int cb_check_shutdown_flush(void *record, size_t size, void *data)
{
    char *result;
    int has_complete;
    int has_dangling;
    int has_stack_frame;
    struct shutdown_flush_result *expected;

    result = record;
    expected = data;
    has_complete = strstr(result, "first-complete-marker") != NULL;
    has_dangling = strstr(result, "dangling-shutdown-marker") != NULL;
    has_stack_frame = strstr(result, "first-stack-frame") != NULL;

    pthread_mutex_lock(&result_mutex);
    expected->records++;
    if (has_complete && has_stack_frame && !has_dangling) {
        expected->complete_records++;
    }
    else if (has_dangling && !has_complete && !has_stack_frame) {
        expected->dangling_records++;
    }
    else {
        expected->invalid_records++;
    }
    num_output++;
    pthread_mutex_unlock(&result_mutex);

    flb_free(record);
    return 0;
}

static int cb_check_backpressure(void *record, size_t size, void *data)
{
    char *result;
    int has_initial;
    int has_pending;
    int has_continuation;
    struct backpressure_result *expected;

    result = record;
    expected = data;
    has_initial = strstr(result, "backpressure-initial-marker") != NULL;
    has_pending = strstr(result, "backpressure-pending-marker") != NULL;
    has_continuation = strstr(result, "backpressure-resume-frame") != NULL;

    pthread_mutex_lock(&result_mutex);
    if (has_initial && !has_pending) {
        expected->initial_records++;
    }
    else if (has_pending && has_continuation && !has_initial) {
        expected->resumed_records++;
    }
    else if (has_pending) {
        expected->premature_records++;
    }
    else {
        expected->invalid_records++;
    }
    num_output++;
    pthread_mutex_unlock(&result_mutex);

    flb_free(record);
    return 0;
}

static int cb_check_partial_shutdown(void *record, size_t size, void *data)
{
    char *result;
    int has_pending;
    int has_barrier;
    struct partial_shutdown_result *expected;

    result = record;
    expected = data;
    has_pending = strstr(result, "partial-shutdown-one..two") != NULL;
    has_barrier = strstr(result, "partial-shutdown-barrier") != NULL;

    pthread_mutex_lock(&result_mutex);
    expected->records++;
    if (has_pending && !has_barrier) {
        expected->pending_records++;
    }
    else if (has_barrier && !has_pending) {
        expected->barrier_records++;
    }
    else {
        expected->invalid_records++;
    }
    num_output++;
    pthread_mutex_unlock(&result_mutex);

    flb_free(record);
    return 0;
}

struct partial_bounds_result {
    int records;          /* records with the content key */
    int invalid_records;  /* records with a content of unexpected size */
    int partial_keys;     /* records that still have the partial_id key */
    size_t max_size;      /* largest content seen */
    size_t total_size;    /* sum of all the content sizes */
};

/*
 * Collect the size of every 'log' value found in the output. The test
 * content has no characters that need escaping, so the value ends at the
 * next double quote.
 */
static int cb_check_partial_bounds(void *record, size_t size, void *data)
{
    char *p;
    char *end;
    size_t len;
    struct partial_bounds_result *result;

    result = data;
    p = record;

    pthread_mutex_lock(&result_mutex);
    while ((p = strstr(p, "\"partial_id\"")) != NULL) {
        result->partial_keys++;
        p += 12;
    }

    p = record;
    while ((p = strstr(p, "\"log\":\"")) != NULL) {
        p += 7;
        end = strchr(p, '"');
        if (end == NULL) {
            result->invalid_records++;
            break;
        }

        len = end - p;
        result->records++;
        result->total_size += len;
        if (len > result->max_size) {
            result->max_size = len;
        }
        p = end;
    }
    pthread_mutex_unlock(&result_mutex);

    flb_free(record);
    return 0;
}

static struct partial_bounds_result get_partial_bounds_result(
    struct partial_bounds_result *expected)
{
    struct partial_bounds_result result;

    pthread_mutex_lock(&result_mutex);
    result = *expected;
    pthread_mutex_unlock(&result_mutex);

    return result;
}

static struct partial_bounds_result wait_partial_bounds_records(
    struct partial_bounds_result *expected, int records, int timeout_ms)
{
    int elapsed = 0;
    struct partial_bounds_result result;

    result = get_partial_bounds_result(expected);
    while (result.records < records && elapsed < timeout_ms) {
        flb_time_msleep(50);
        elapsed += 50;
        result = get_partial_bounds_result(expected);
    }

    return result;
}

static struct backpressure_result get_backpressure_result(
    struct backpressure_result *expected)
{
    struct backpressure_result result;

    pthread_mutex_lock(&result_mutex);
    result = *expected;
    pthread_mutex_unlock(&result_mutex);

    return result;
}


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

struct str_list {
    size_t size; /* size of lists */
    int ignore_min_line_num; /* ignore line if the length is less than this value */
    char **lists; /* string lists */
};

/* Callback to check expected results */
static int cb_check_str_list(void *record, size_t size, void *data)
{
    char *p;
    char *out_line = record;
    int num = get_output_num();
    int count = 0;
    size_t i;
    struct str_list *l = (struct str_list *)data;

    if (!TEST_CHECK(out_line != NULL)) {
        TEST_MSG("out_line is NULL");
        return -1;
    }

    if (!TEST_CHECK(l != NULL)) {
        TEST_MSG("l is NULL");
        flb_free(out_line);
        return -1;
    }

    if (strlen(out_line) < l->ignore_min_line_num) {
        flb_free(out_line);
        return 0;
    }

    for (i=0; i<l->size; i++) {
        p = strstr(out_line, l->lists[i]);
        if (p != NULL) {
            count++;
        }
    }
    if(!TEST_CHECK(count != 0)) {
        TEST_MSG("%s is not matched", out_line);
    }
    set_output_num(num+count);

    flb_free(out_line);
    return 0;
}

void wait_with_timeout(uint32_t timeout_ms, int *output_num, int expected)
{
    struct flb_time start_time;
    struct flb_time end_time;
    struct flb_time diff_time;
    uint64_t elapsed_time_flb = 0;

    flb_time_get(&start_time);

    while (true) {
        *output_num = get_output_num();

        if (*output_num == expected) {
            break;
        }

        flb_time_msleep(100);
        flb_time_get(&end_time);
        flb_time_diff(&end_time, &start_time, &diff_time);
        elapsed_time_flb = flb_time_to_nanosec(&diff_time) / 1000000;

        if (elapsed_time_flb > timeout_ms) {
            flb_warn("[timeout] elapsed_time: %ld", elapsed_time_flb);
            // Reached timeout.
            break;
        }
    }
}

static void wait_with_timeout_at_least(uint32_t timeout_ms, int *output_num,
                                       int expected)
{
    struct flb_time start_time;
    struct flb_time end_time;
    struct flb_time diff_time;
    uint64_t elapsed_time_flb = 0;

    flb_time_get(&start_time);

    while (true) {
        *output_num = get_output_num();

        if (*output_num >= expected) {
            break;
        }

        flb_time_msleep(100);
        flb_time_get(&end_time);
        flb_time_diff(&end_time, &start_time, &diff_time);
        elapsed_time_flb = flb_time_to_nanosec(&diff_time) / 1000000;

        if (elapsed_time_flb > timeout_ms) {
            flb_warn("[timeout] elapsed_time: %ld", elapsed_time_flb);
            break;
        }
    }
}

static struct filter_test *filter_test_create(struct flb_lib_out_cb *data)
{
    int i_ffd;
    int f_ffd;
    int o_ffd;
    struct filter_test *ctx;

    ctx = flb_malloc(sizeof(struct filter_test));
    if (!ctx) {
        flb_errno();
        return NULL;
    }

    /* Service config */
    ctx->flb = flb_create();
    flb_service_set(ctx->flb,
                    "Flush", "0.200000000",
                    "Grace", "1",
                    NULL);

    /* Input */
    i_ffd = flb_input(ctx->flb, (char *) "lib", NULL);
    TEST_CHECK(i_ffd >= 0);
    flb_input_set(ctx->flb, i_ffd, "tag", "test", NULL);
    ctx->i_ffd = i_ffd;

    /* Filter configuration */
    f_ffd = flb_filter(ctx->flb, (char *) "multiline", NULL);
    TEST_CHECK(f_ffd >= 0);
    flb_filter_set(ctx->flb, f_ffd, "match", "*", NULL);
    ctx->f_ffd = f_ffd;

    /* Output */
    o_ffd = flb_output(ctx->flb, (char *) "lib", (void *) data);
    TEST_CHECK(o_ffd >= 0);
    flb_output_set(ctx->flb, o_ffd,
                   "match", "test*",
                   "format", "json",
                   NULL);

    return ctx;
}

static void filter_test_destroy(struct filter_test *ctx)
{
    flb_stop(ctx->flb);
    flb_destroy(ctx->flb);
    flb_free(ctx);
}

static void flb_test_multiline_buffered_two_output_record()
{
    int len;
    int ret;
    int bytes;
    char *p;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct filter_test_result expected = { 0 };

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "multiline.parser", "go",
                         "buffer", "on",
                         "flush_ms", "1500",
                         "debug_flush", "on",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Prepare output callback with expected result */
    expected.expected_records = 1; /* 1 record with all lines concatenated */
    expected.expected_pattern = "main.main.func1(0xc420024120)";
    expected.expected_pattern_index = 0;
    cb_data.cb = cb_check_result;
    cb_data.data = (void *) &expected;

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* Ingest data samples */
    p = "[0, {\"log\":\"panic: my panic\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    p = "[0, {\"log\":\"\n\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    p = "[0, {\"log\":\"goroutine 4 [running]:\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    p = "[0, {\"log\":\"panic(0x45cb40, 0x47ad70)\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    sleep(1); /* ensure records get sent separately */
    p = "[0, {\"log\":\"  /usr/local/go/src/runtime/panic.go:542 +0x46c fp=0xc42003f7b8 sp=0xc42003f710 pc=0x422f7c\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    p = "[0, {\"log\":\"main.main.func1(0xc420024120)\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);

    /* check number of outputted records */
    sleep(3);
    TEST_CHECK(expected.actual_records == expected.expected_records);
    filter_test_destroy(ctx);
}

static void flb_test_multiline_buffered_one_output_record()
{
    int len;
    int ret;
    int bytes;
    char *p;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct filter_test_result expected = { 0 };

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "multiline.parser", "go",
                         "buffer", "on",
                         "debug_flush", "on",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Prepare output callback with expected result */
    expected.expected_records = 2; /* 1 record with all lines concatenated */
    expected.expected_pattern = "main.main.func1(0xc420024120)";
    cb_data.cb = cb_check_result;
    cb_data.data = (void *) &expected;

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* Ingest data samples */
    p = "[0, {\"log\":\"panic: my panic\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    p = "[0, {\"log\":\"\n\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    p = "[0, {\"log\":\"goroutine 4 [running]:\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    p = "[0, {\"log\":\"panic(0x45cb40, 0x47ad70)\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    sleep(1); /* ensure records get sent separately */
    p = "[0, {\"log\":\"  /usr/local/go/src/runtime/panic.go:542 +0x46c fp=0xc42003f7b8 sp=0xc42003f710 pc=0x422f7c\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    p = "[0, {\"log\":\"main.main.func1(0xc420024120)\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    p = "[0, {\"log\":\"one more line, no multiline\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);

    /* check number of outputted records */
    sleep(2);
    TEST_CHECK(expected.actual_records == expected.expected_records);
    filter_test_destroy(ctx);
}

static void run_multiline_flush_pending_on_shutdown(int emitter_prepaused)
{
    int len;
    int ret;
    int bytes;
    int num;
    char *record;
    struct mk_list *head;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct flb_input_instance *emitter;
    struct flb_input_instance *instance;
    struct shutdown_flush_result expected = {0};

    clear_output_num();

    cb_data.cb = cb_check_shutdown_flush;
    cb_data.data = &expected;

    ctx = filter_test_create(&cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    ret = flb_service_set(ctx->flb,
                          "Flush", "0.100000000",
                          "Grace", "2",
                          NULL);
    TEST_CHECK(ret == 0);

    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "multiline.parser", "java",
                         "buffer", "on",
                         "flush_ms", "60000",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    record = "[0, {\"log\":\"Exception in thread main "
             "java.lang.IllegalStateException: first-complete-marker\"}]";
    len = strlen(record);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, record, len);
    TEST_CHECK(bytes == len);

    record = "[1, {\"log\":\"     at com.example.first-stack-frame\"}]";
    len = strlen(record);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, record, len);
    TEST_CHECK(bytes == len);

    record = "[2, {\"log\":\"Exception in thread main "
             "java.lang.RuntimeException: dangling-shutdown-marker\"}]";
    len = strlen(record);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, record, len);
    TEST_CHECK(bytes == len);

    /* The second start line proves that all three source records were processed. */
    wait_with_timeout(5000, &num, 1);
    TEST_CHECK(num == 1);

    if (emitter_prepaused == FLB_TRUE) {
        emitter = NULL;
        mk_list_foreach(head, &ctx->flb->config->inputs) {
            instance = mk_list_entry(head, struct flb_input_instance, _head);
            if (strcmp(instance->p->name, "emitter") == 0) {
                emitter = instance;
                break;
            }
        }

        TEST_CHECK(emitter != NULL);
        if (emitter != NULL) {
            /* Simulate an emitter already paused by flb_input_chunk_protect(). */
            emitter->mem_buf_status = FLB_INPUT_PAUSED;
        }
    }

    /*
     * Send the shutdown notification separately so the test can observe the
     * shutdown flush before flb_stop() performs platform-specific cleanup.
     * On macOS flb_stop() cancels the engine worker immediately after sending
     * this notification, which can preempt the shutdown pause callback.
     */
    ret = flb_engine_exit(ctx->flb->config);
    TEST_CHECK(ret >= 0);

    wait_with_timeout(5000, &num, 2);
    TEST_CHECK(num == 2);

    ret = flb_stop(ctx->flb);
    TEST_CHECK(ret == 0);

    /* The pending group is emitted once by the shutdown pause hook. */
    TEST_CHECK(get_output_num() == 2);
    TEST_CHECK(expected.records == 2);
    TEST_CHECK(expected.complete_records == 1);
    TEST_CHECK(expected.dangling_records == 1);
    TEST_CHECK(expected.invalid_records == 0);

    flb_destroy(ctx->flb);
    flb_free(ctx);
}

static void flb_test_multiline_flush_pending_on_shutdown()
{
    run_multiline_flush_pending_on_shutdown(FLB_FALSE);
}

static void flb_test_multiline_flush_pending_on_shutdown_when_prepaused()
{
    run_multiline_flush_pending_on_shutdown(FLB_TRUE);
}

static void flb_test_multiline_unbuffered()
{
    int len;
    int ret;
    int bytes;
    char *p;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct filter_test_result expected = { 0 };

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "multiline.parser", "go",
                         "buffer", "off",
                         "debug_flush", "on",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Prepare output callback with expected result */
    expected.expected_records = 6; /* no concatenation */
    expected.expected_pattern = "panic";
    expected.expected_pattern_index = 0;
    cb_data.cb = cb_check_result;
    cb_data.data = (void *) &expected;

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* Ingest data samples */
    p = "[0, {\"log\":\"panic: my panic\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    sleep(1); /* ensure records get sent one by one */
    p = "[0, {\"log\":\"\n\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    sleep(1); /* ensure records get sent one by one */
    p = "[0, {\"log\":\"goroutine 4 [running]:\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    sleep(1); /* ensure records get sent one by one */
    p = "[0, {\"log\":\"panic(0x45cb40, 0x47ad70)\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    sleep(1); /* ensure records get sent one by one */
    p = "[0, {\"log\":\"  /usr/local/go/src/runtime/panic.go:542 +0x46c fp=0xc42003f7b8 sp=0xc42003f710 pc=0x422f7c\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    sleep(1); /* ensure records get sent one by one */
    p = "[0, {\"log\":\"main.main.func1(0xc420024120)\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);

    /* check number of outputted records */
    sleep(2);
    TEST_CHECK(expected.actual_records == expected.expected_records);
    filter_test_destroy(ctx);
}

static void flb_test_multiline_partial_message_concat()
{
    int len;
    int ret;
    int bytes;
    char *p;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct filter_test_result expected = { 0 };

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "mode", "partial_message",
                         "buffer", "on",
                         "debug_flush", "on",
                         "flush_ms", "666",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Prepare output callback with expected result */
    expected.expected_records = 1; /* 1 record with all lines concatenated */
    expected.expected_pattern = "one..two";
    cb_data.cb = cb_check_result;
    cb_data.data = (void *) &expected;

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* Ingest data samples */
    p = "[0, {\"log\":\"one..\", \"partial_message\":\"true\", \"partial_id\": \"1\", \"partial_ordinal\": \"1\", \"partial_last\": \"false\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    p = "[0, {\"log\":\"two..\", \"partial_message\":\"true\", \"partial_id\": \"1\", \"partial_ordinal\": \"2\", \"partial_last\": \"false\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    
    /* check number of outputted records */
    sleep(2);
    TEST_CHECK(expected.actual_records == expected.expected_records);
    filter_test_destroy(ctx);
}

static void flb_test_multiline_partial_message_flush_pending_on_shutdown()
{
    int len;
    int ret;
    int bytes;
    int num;
    char *p;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct partial_shutdown_result expected = {0};

    clear_output_num();
    cb_data.cb = cb_check_partial_shutdown;
    cb_data.data = &expected;

    ctx = filter_test_create(&cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "mode", "partial_message",
                         "buffer", "on",
                         "flush_ms", "60000",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    p = "[0, {\"log\":\"partial-shutdown-one..\", "
        "\"partial_message\":\"true\", \"partial_id\":\"shutdown\", "
        "\"partial_ordinal\":\"1\", \"partial_last\":\"false\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);

    p = "[0, {\"log\":\"two\", \"partial_message\":\"true\", "
        "\"partial_id\":\"shutdown\", \"partial_ordinal\":\"2\", "
        "\"partial_last\":\"false\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);

    /* This output proves the preceding partial fragments were processed. */
    p = "[0, {\"log\":\"partial-shutdown-barrier\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);

    wait_with_timeout(5000, &num, 1);
    TEST_CHECK(num == 1);
    TEST_CHECK(expected.barrier_records == 1);
    TEST_CHECK(expected.pending_records == 0);

    ret = flb_engine_exit(ctx->flb->config);
    TEST_CHECK(ret >= 0);

    wait_with_timeout(5000, &num, 2);
    TEST_CHECK(num == 2);

    ret = flb_stop(ctx->flb);
    TEST_CHECK(ret == 0);

    TEST_CHECK(expected.records == 2);
    TEST_CHECK(expected.pending_records == 1);
    TEST_CHECK(expected.barrier_records == 1);
    TEST_CHECK(expected.invalid_records == 0);

    flb_destroy(ctx->flb);
    flb_free(ctx);
}

static void flb_test_multiline_partial_message_concat_two_ids()
{
    int len;
    int ret;
    int bytes;
    char *p;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct filter_test_result expected = { 0 };

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "mode", "partial_message",
                         "buffer", "on",
                         "debug_flush", "on",
                         "flush_ms", "666",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Prepare output callback with expected result */
    expected.expected_records = 2; /* 2 records, one for each partial_id*/
    expected.expected_pattern = "one..two";
    cb_data.cb = cb_check_result;
    cb_data.data = (void *) &expected;

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* two different partial IDs, interlaced */
    p = "[0, {\"log\":\"one..\", \"partial_message\":\"true\", \"partial_id\": \"1\", \"partial_ordinal\": \"1\", \"partial_last\": \"false\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    p = "[0, {\"log\":\"three..\", \"partial_message\":\"true\", \"partial_id\": \"2\", \"partial_ordinal\": \"1\", \"partial_last\": \"false\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    p = "[0, {\"log\":\"two..\", \"partial_message\":\"true\", \"partial_id\": \"1\", \"partial_ordinal\": \"2\", \"partial_last\": \"true\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    p = "[0, {\"log\":\"two..\", \"partial_message\":\"true\", \"partial_id\": \"2\", \"partial_ordinal\": \"2\", \"partial_last\": \"true\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    
    /* check number of outputted records */
    sleep(2);
    TEST_CHECK(expected.actual_records == expected.expected_records);
    filter_test_destroy(ctx);
}


#define PARTIAL_BOUNDS_FRAGMENT       "0123456789abcdef0123456789abcdef" \
                                     "0123456789abcdef0123456789abcdef"
#define PARTIAL_BOUNDS_FRAGMENT_SIZE  64
#define PARTIAL_BOUNDS_LIMIT          256
#define PARTIAL_BOUNDS_FRAGMENTS      100
#define PARTIAL_BOUNDS_BATCH          10

/*
 * A partial message that never ends: all the fragments have the same
 * partial_id and none of them is the last one. The flush timer is set far
 * away, so the records can only come from the buffer limit.
 */
static void flb_test_multiline_partial_message_buffer_limit()
{
    int i;
    int j;
    int len;
    int ret;
    int bytes;
    int expected_records;
    char one[256];
    char batch[256 * PARTIAL_BOUNDS_BATCH];
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct partial_bounds_result result = { 0 };
    struct partial_bounds_result current;

    ctx = filter_test_create((void *) &cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    ret = flb_service_set(ctx->flb,
                          "multiline_buffer_limit", "256",
                          NULL);
    TEST_CHECK(ret == 0);

    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "mode", "partial_message",
                         "buffer", "on",
                         "flush_ms", "60000",
                         NULL);
    TEST_CHECK(ret == 0);

    cb_data.cb = cb_check_partial_bounds;
    cb_data.data = (void *) &result;

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* several fragments per append, so a limit is also hit inside a chunk */
    for (i = 0; i < PARTIAL_BOUNDS_FRAGMENTS / PARTIAL_BOUNDS_BATCH; i++) {
        batch[0] = '\0';
        for (j = 0; j < PARTIAL_BOUNDS_BATCH; j++) {
            snprintf(one, sizeof(one),
                     "[0, {\"log\":\"%s\", \"partial_message\":\"true\", "
                     "\"partial_id\":\"endless\", "
                     "\"partial_ordinal\":\"%d\", "
                     "\"partial_last\":\"false\"}]",
                     PARTIAL_BOUNDS_FRAGMENT,
                     (i * PARTIAL_BOUNDS_BATCH) + j + 1);
            strcat(batch, one);
        }
        len = strlen(batch);
        bytes = flb_lib_push(ctx->flb, ctx->i_ffd, batch, len);
        TEST_CHECK(bytes == len);
    }

    /* the last fragment: it does not fit either and it closes the message */
    snprintf(one, sizeof(one),
             "[0, {\"log\":\"%s\", \"partial_message\":\"true\", "
             "\"partial_id\":\"endless\", "
             "\"partial_ordinal\":\"%d\", "
             "\"partial_last\":\"true\"}]",
             PARTIAL_BOUNDS_FRAGMENT, PARTIAL_BOUNDS_FRAGMENTS + 1);
    len = strlen(one);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, one, len);
    TEST_CHECK(bytes == len);

    /*
     * Four fragments fit in the limit. Every time a fifth one arrives the
     * four buffered ones are emitted, and the last fragment is emitted on
     * its own because it closes the message.
     */
    expected_records = (PARTIAL_BOUNDS_FRAGMENTS /
                        (PARTIAL_BOUNDS_LIMIT / PARTIAL_BOUNDS_FRAGMENT_SIZE)) + 1;

    current = wait_partial_bounds_records(&result, expected_records, 5000);
    TEST_CHECK(current.records == expected_records);
    TEST_MSG("records: %d, expected: %d", current.records, expected_records);
    TEST_CHECK(current.invalid_records == 0);
    /* no record is larger than the limit and no content is lost */
    TEST_CHECK(current.max_size == PARTIAL_BOUNDS_LIMIT);
    TEST_MSG("max size: %zu, limit: %d", current.max_size, PARTIAL_BOUNDS_LIMIT);
    TEST_CHECK(current.total_size ==
               (size_t) (PARTIAL_BOUNDS_FRAGMENTS + 1) *
               PARTIAL_BOUNDS_FRAGMENT_SIZE);
    TEST_MSG("total size: %zu", current.total_size);

    filter_test_destroy(ctx);
}

/* The default limit does not affect a message that fits in it */
static void flb_test_multiline_partial_message_under_buffer_limit()
{
    int i;
    int len;
    int ret;
    int bytes;
    char one[256];
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct partial_bounds_result result = { 0 };
    struct partial_bounds_result current;

    ctx = filter_test_create((void *) &cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "mode", "partial_message",
                         "buffer", "on",
                         "flush_ms", "60000",
                         NULL);
    TEST_CHECK(ret == 0);

    cb_data.cb = cb_check_partial_bounds;
    cb_data.data = (void *) &result;

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    for (i = 0; i < PARTIAL_BOUNDS_FRAGMENTS; i++) {
        snprintf(one, sizeof(one),
                 "[0, {\"log\":\"%s\", \"partial_message\":\"true\", "
                 "\"partial_id\":\"complete\", "
                 "\"partial_ordinal\":\"%d\", "
                 "\"partial_last\":\"%s\"}]",
                 PARTIAL_BOUNDS_FRAGMENT, i + 1,
                 i == PARTIAL_BOUNDS_FRAGMENTS - 1 ? "true" : "false");
        len = strlen(one);
        bytes = flb_lib_push(ctx->flb, ctx->i_ffd, one, len);
        TEST_CHECK(bytes == len);
    }

    current = wait_partial_bounds_records(&result, 1, 5000);
    TEST_CHECK(current.records == 1);
    TEST_CHECK(current.total_size ==
               (size_t) PARTIAL_BOUNDS_FRAGMENTS * PARTIAL_BOUNDS_FRAGMENT_SIZE);

    filter_test_destroy(ctx);

    current = get_partial_bounds_result(&result);
    TEST_CHECK(current.records == 1);
}

#define PARTIAL_BOUNDS_MAX_PENDING  4
#define PARTIAL_BOUNDS_IDS          20

/*
 * Many partial messages that are open at the same time, each one with its
 * own partial_id. Only 'partial_message.max_pending' of them are buffered,
 * the fragments of the other ones continue as they arrived.
 */
static void flb_test_multiline_partial_message_max_pending()
{
    int i;
    int len;
    int ret;
    int bytes;
    int expected_records;
    char one[256];
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct partial_bounds_result result = { 0 };
    struct partial_bounds_result current;

    ctx = filter_test_create((void *) &cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "mode", "partial_message",
                         "buffer", "on",
                         "flush_ms", "60000",
                         "partial_message.max_pending", "4",
                         NULL);
    TEST_CHECK(ret == 0);

    cb_data.cb = cb_check_partial_bounds;
    cb_data.data = (void *) &result;

    ret = flb_start(ctx->flb);
    if (!TEST_CHECK(ret == 0)) {
        flb_destroy(ctx->flb);
        flb_free(ctx);
        return;
    }

    for (i = 0; i < PARTIAL_BOUNDS_IDS; i++) {
        snprintf(one, sizeof(one),
                 "[0, {\"log\":\"%s\", \"partial_message\":\"true\", "
                 "\"partial_id\":\"id-%d\", "
                 "\"partial_ordinal\":\"1\", "
                 "\"partial_last\":\"false\"}]",
                 PARTIAL_BOUNDS_FRAGMENT, i);
        len = strlen(one);
        bytes = flb_lib_push(ctx->flb, ctx->i_ffd, one, len);
        TEST_CHECK(bytes == len);
    }

    expected_records = PARTIAL_BOUNDS_IDS - PARTIAL_BOUNDS_MAX_PENDING;

    current = wait_partial_bounds_records(&result, expected_records, 5000);
    TEST_CHECK(current.records == expected_records);
    TEST_MSG("records: %d, expected: %d", current.records, expected_records);
    TEST_CHECK(current.invalid_records == 0);

    /* those records are the original fragments, with their partial keys */
    TEST_CHECK(current.partial_keys == expected_records);
    TEST_CHECK(current.max_size == PARTIAL_BOUNDS_FRAGMENT_SIZE);
    TEST_CHECK(current.total_size ==
               (size_t) expected_records * PARTIAL_BOUNDS_FRAGMENT_SIZE);

    /* the first messages are still pending and can be completed */
    for (i = 0; i < PARTIAL_BOUNDS_MAX_PENDING; i++) {
        snprintf(one, sizeof(one),
                 "[0, {\"log\":\"%s\", \"partial_message\":\"true\", "
                 "\"partial_id\":\"id-%d\", "
                 "\"partial_ordinal\":\"2\", "
                 "\"partial_last\":\"true\"}]",
                 PARTIAL_BOUNDS_FRAGMENT, i);
        len = strlen(one);
        bytes = flb_lib_push(ctx->flb, ctx->i_ffd, one, len);
        TEST_CHECK(bytes == len);
    }

    current = wait_partial_bounds_records(&result, PARTIAL_BOUNDS_IDS, 5000);
    TEST_CHECK(current.records == PARTIAL_BOUNDS_IDS);
    TEST_MSG("records: %d, expected: %d", current.records, PARTIAL_BOUNDS_IDS);
    TEST_CHECK(current.partial_keys == expected_records);
    TEST_CHECK(current.max_size == 2 * PARTIAL_BOUNDS_FRAGMENT_SIZE);
    TEST_CHECK(current.total_size ==
               (size_t) (PARTIAL_BOUNDS_IDS + PARTIAL_BOUNDS_MAX_PENDING) *
               PARTIAL_BOUNDS_FRAGMENT_SIZE);

    filter_test_destroy(ctx);
}

/*
 * A negative 'partial_message.max_pending' is rejected when the pipeline
 * starts, both when the plugin runs as a filter and when it runs as a
 * processor of an input, and the instance is released without issues.
 */
static void flb_test_multiline_partial_message_max_pending_invalid()
{
    int ret;
    int i_ffd;
    int o_ffd;
    flb_ctx_t *flb;
    struct flb_processor *proc;
    struct flb_processor_unit *pu;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct partial_bounds_result result = { 0 };

    cb_data.cb = cb_check_partial_bounds;
    cb_data.data = (void *) &result;

    /* filter */
    ctx = filter_test_create((void *) &cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "mode", "partial_message",
                         "buffer", "on",
                         "partial_message.max_pending", "-1",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret != 0);

    flb_destroy(ctx->flb);
    flb_free(ctx);

    /* processor of an input */
    flb = flb_create();
    flb_service_set(flb, "Flush", "0.200000000", "Grace", "1", NULL);

    i_ffd = flb_input(flb, (char *) "lib", NULL);
    TEST_CHECK(i_ffd >= 0);
    flb_input_set(flb, i_ffd, "tag", "test", NULL);

    o_ffd = flb_output(flb, (char *) "lib", (void *) &cb_data);
    TEST_CHECK(o_ffd >= 0);
    flb_output_set(flb, o_ffd, "match", "test*", "format", "json", NULL);

    proc = flb_processor_create(flb->config, "unit_test", NULL, 0);
    TEST_CHECK(proc != NULL);

    pu = flb_processor_unit_create(proc, FLB_PROCESSOR_LOGS, "multiline");
    TEST_CHECK(pu != NULL);
    flb_processor_unit_set_property_str(pu, "multiline.key_content", "log");
    flb_processor_unit_set_property_str(pu, "mode", "partial_message");
    flb_processor_unit_set_property_str(pu, "buffer", "on");
    flb_processor_unit_set_property_str(pu, "partial_message.max_pending", "-1");

    ret = flb_input_set_processor(flb, i_ffd, proc);
    TEST_CHECK(ret == 0);

    ret = flb_start(flb);
    TEST_CHECK(ret != 0);

    flb_destroy(flb);
    TEST_CHECK(result.records == 0);
}

/*
 * create 2 in_lib instances and pass multiline
 * https://github.com/fluent/fluent-bit/issues/5524
*/
static void flb_test_ml_buffered_two_streams()
{
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    int i_ffd_2;
    int ret;
    int i;
    int bytes;
    int len;
    char line_buf[2048] = {0};
    int line_num;
    int num;

    char *expected_strs[] = {"Exception in thread main java.lang.IllegalStateException: ..null property\\n     at com.example.myproject.Author.getBookIds(xx.java:38)\\n     at com.example.myproject.Bootstrap.main(Bootstrap.java:14)\\nCaused by: java.lang.NullPointerException\\n     at com.example.myproject.Book.getId(Book.java:22)\\n     at com.example.myproject.Author.getBookIds(Author.java:35)\\n     ... 1 more",
    "Dec 14 06:41:08 Exception in thread main java.lang.RuntimeException: Something has gone wrong, aborting!\\n    at com.myproject.module.MyProject.badMethod(MyProject.java:22)\\n    at com.myproject.module.MyProject.oneMoreMethod(MyProject.java:18)\\n    at com.myproject.module.MyProject.anotherMethod(MyProject.java:14)\\n    at com.myproject.module.MyProject.someMethod(MyProject.java:10)\\n    at com.myproject.module.MyProject.main(MyProject.java:6)"};
    struct str_list expected = {
                                .size = sizeof(expected_strs)/sizeof(char*),
                                .lists = &expected_strs[0],
                                .ignore_min_line_num = 64,
    };

    char *ml_logs_1[] = {"Exception in thread main java.lang.IllegalStateException: ..null property",
                         "     at com.example.myproject.Author.getBookIds(xx.java:38)",
                         "     at com.example.myproject.Bootstrap.main(Bootstrap.java:14)",
                         "Caused by: java.lang.NullPointerException",
                         "     at com.example.myproject.Book.getId(Book.java:22)",
                         "     at com.example.myproject.Author.getBookIds(Author.java:35)",
                         "     ... 1 more",
                         "single line"};
    char *ml_logs_2[] = {
                         "single line...",
                         "Dec 14 06:41:08 Exception in thread main java.lang.RuntimeException: Something has gone wrong, aborting!",
                         "    at com.myproject.module.MyProject.badMethod(MyProject.java:22)",
                         "    at com.myproject.module.MyProject.oneMoreMethod(MyProject.java:18)",
                         "    at com.myproject.module.MyProject.anotherMethod(MyProject.java:14)",
                         "    at com.myproject.module.MyProject.someMethod(MyProject.java:10)",
                         "    at com.myproject.module.MyProject.main(MyProject.java:6)",
                         "another line..."};

    cb_data.cb = cb_check_str_list;
    cb_data.data = (void *)&expected;

    clear_output_num();

    TEST_CHECK(sizeof(ml_logs_1)/sizeof(char*) == sizeof(ml_logs_2)/sizeof(char*));
    line_num = sizeof(ml_logs_1)/sizeof(char*);

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }
    i_ffd_2 = flb_input(ctx->flb, (char *) "lib", NULL);
    TEST_CHECK(i_ffd_2 >= 0);
    flb_input_set(ctx->flb, i_ffd_2, "tag", "test2", NULL);

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "multiline.parser", "java",
                         "buffer", "on",
                         "debug_flush", "on",
                         NULL);
    TEST_CHECK(ret == 0);


    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    for (i=0; i<line_num; i++) {
        sprintf(&line_buf[0], "[%d, {\"log\":\"%s\"}]", i, ml_logs_1[i]);
        len = strlen(line_buf);
        bytes = flb_lib_push(ctx->flb, ctx->i_ffd, &line_buf[0], len);
        TEST_CHECK(bytes == len);


        sprintf(&line_buf[0], "[%d, {\"log\":\"%s\"}]", i, ml_logs_2[i]);
        len = strlen(line_buf);
        bytes = flb_lib_push(ctx->flb, i_ffd_2, &line_buf[0], len);
        TEST_CHECK(bytes == len);
    }
    sleep(3);

    num = get_output_num();
    if (!TEST_CHECK(num == 2))  {
        TEST_MSG("output error. got %d expect 2", num);
    }

    filter_test_destroy(ctx);
}

static void flb_test_ml_buffered_16_streams()
{
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    int i_ffds[16] = {0};
    int ffd_num = sizeof(i_ffds)/sizeof(int);
    int ret;
    int i;
    int j;
    int bytes;
    int len;
    char line_buf[2048] = {0};
    char tag_buf[32] = {0};
    int line_num;
    int num;

    char *expected_strs[] = {"Exception in thread main java.lang.IllegalStateException: ..null property\\n     at com.example.myproject.Author.getBookIds(xx.java:38)\\n     at com.example.myproject.Bootstrap.main(Bootstrap.java:14)\\nCaused by: java.lang.NullPointerException\\n     at com.example.myproject.Book.getId(Book.java:22)\\n     at com.example.myproject.Author.getBookIds(Author.java:35)\\n     ... 1 more"};

    struct str_list expected = {
                                .size = sizeof(expected_strs)/sizeof(char*),
                                .lists = &expected_strs[0],
                                .ignore_min_line_num = 64,
    };

    char *ml_logs[] = {"Exception in thread main java.lang.IllegalStateException: ..null property",
                       "     at com.example.myproject.Author.getBookIds(xx.java:38)",
                       "     at com.example.myproject.Bootstrap.main(Bootstrap.java:14)",
                       "Caused by: java.lang.NullPointerException",
                       "     at com.example.myproject.Book.getId(Book.java:22)",
                       "     at com.example.myproject.Author.getBookIds(Author.java:35)",
                       "     ... 1 more",
                       "single line"};

    cb_data.cb = cb_check_str_list;
    cb_data.data = (void *)&expected;

    clear_output_num();

    line_num = sizeof(ml_logs)/sizeof(char*);

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    i_ffds[0] = ctx->i_ffd;
    for (i=1; i<ffd_num; i++) {
        i_ffds[i] = flb_input(ctx->flb, (char *) "lib", NULL);
        TEST_CHECK(i_ffds[i] >= 0);
        sprintf(&tag_buf[0], "test%d", i);
        flb_input_set(ctx->flb, i_ffds[i], "tag", tag_buf, NULL);
    }

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "multiline.parser", "java",
                         "buffer", "on",
                         "debug_flush", "on",
                         NULL);
    TEST_CHECK(ret == 0);


    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    for (i=0; i<line_num; i++) {
        sprintf(&line_buf[0], "[%d, {\"log\":\"%s\"}]", i, ml_logs[i]);
        len = strlen(line_buf);
        for (j=0; j<ffd_num; j++)  {
            bytes = flb_lib_push(ctx->flb, i_ffds[j], &line_buf[0], len);
            TEST_CHECK(bytes == len);
        }
    }
    sleep(3);

    num = get_output_num();
    if (!TEST_CHECK(num == ffd_num))  {
        TEST_MSG("output error. got %d expect %d", num, ffd_num);
    }

    filter_test_destroy(ctx);
}

/*
 * Exercise a regular emitter memory-limit pause. The second Java exception
 * remains pending while the emitter drains the first one. It must not be
 * flushed by the shutdown-only pause hook, and it must concatenate normally
 * once the emitter has resumed.
 */
static void flb_test_multiline_buffered_backpressure_does_not_flush()
{
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct backpressure_result expected = {0};
    struct backpressure_result result;
    int i_ffds[16] = {0};
    int ffd_num = sizeof(i_ffds) / sizeof(int);
    int bytes;
    int i;
    int len;
    int num;
    int ret;
    char padding[257];
    char record[1024];
    char tag[32];

    clear_output_num();
    cb_data.cb = cb_check_backpressure;
    cb_data.data = &expected;

    ctx = filter_test_create(&cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    ret = flb_service_set(ctx->flb,
                          "Flush", "0.100000000",
                          "Grace", "2",
                          NULL);
    TEST_CHECK(ret == 0);

    i_ffds[0] = ctx->i_ffd;
    for (i = 1; i < ffd_num; i++) {
        i_ffds[i] = flb_input(ctx->flb, (char *) "lib", NULL);
        TEST_CHECK(i_ffds[i] >= 0);
        snprintf(tag, sizeof(tag), "testbackpressure%d", i);
        flb_input_set(ctx->flb, i_ffds[i], "tag", tag, NULL);
    }

    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "multiline.parser", "java",
                         "buffer", "on",
                         "flush_ms", "60000",
                         "emitter_mem_buf_limit", "1k",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    memset(padding, 'x', sizeof(padding) - 1);
    padding[sizeof(padding) - 1] = '\0';

    for (i = 0; i < ffd_num; i++) {
        snprintf(record, sizeof(record),
                 "[%d, {\"log\":\"Exception in thread main "
                 "java.lang.IllegalStateException: "
                 "backpressure-initial-marker-%d-%s\"}]",
                 i, i, padding);
        len = strlen(record);
        bytes = flb_lib_push(ctx->flb, i_ffds[i], record, len);
        TEST_CHECK(bytes == len);

        snprintf(record, sizeof(record),
                 "[%d, {\"log\":\"     at "
                 "com.example.initial.Frame%d\"}]",
                 i, i);
        len = strlen(record);
        bytes = flb_lib_push(ctx->flb, i_ffds[i], record, len);
        TEST_CHECK(bytes == len);

        snprintf(record, sizeof(record),
                 "[%d, {\"log\":\"Exception in thread main "
                 "java.lang.RuntimeException: backpressure-pending-marker-%d\"}]",
                 i, i);
        len = strlen(record);
        bytes = flb_lib_push(ctx->flb, i_ffds[i], record, len);
        TEST_CHECK(bytes == len);
    }

    /* The 16 emitted first groups exceed the 1 KiB emitter limit and pause it. */
    wait_with_timeout_at_least(10000, &num, ffd_num);
    TEST_CHECK(num >= ffd_num);

    /* Allow the successful output flush to resume the emitter and its senders. */
    flb_time_msleep(500);
    result = get_backpressure_result(&expected);
    TEST_CHECK(result.initial_records == ffd_num);
    TEST_CHECK(result.premature_records == 0);
    TEST_CHECK(result.invalid_records == 0);

    for (i = 0; i < ffd_num; i++) {
        snprintf(record, sizeof(record),
                 "[%d, {\"log\":\"     at "
                 "com.example.backpressure-resume-frame%d\"}]",
                 i, i);
        len = strlen(record);
        bytes = flb_lib_push(ctx->flb, i_ffds[i], record, len);
        TEST_CHECK(bytes == len);

        snprintf(record, sizeof(record),
                 "[%d, {\"log\":\"Exception in thread main "
                 "java.lang.RuntimeException: backpressure-next-marker-%d\"}]",
                 i, i);
        len = strlen(record);
        bytes = flb_lib_push(ctx->flb, i_ffds[i], record, len);
        TEST_CHECK(bytes == len);
    }

    wait_with_timeout_at_least(10000, &num, ffd_num * 2);
    TEST_CHECK(num >= ffd_num * 2);

    result = get_backpressure_result(&expected);
    TEST_CHECK(result.initial_records == ffd_num);
    TEST_CHECK(result.resumed_records == ffd_num);
    TEST_CHECK(result.premature_records == 0);
    TEST_CHECK(result.invalid_records == 0);

    filter_test_destroy(ctx);
}

/* This test will test the pausing of in_emitter */
static void flb_test_ml_buffered_16_streams_pausing()
{
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    int i_ffds[16] = {0};
    int ffd_num = sizeof(i_ffds)/sizeof(int);
    int ret;
    int i;
    int j;
    int bytes;
    int len;
    char line_buf[2048] = {0};
    char tag_buf[32] = {0};
    int line_num;
    int num;

    char *expected_strs[] = {"Exception in thread main java.lang.IllegalStateException: ..null property\\n     at com.example.myproject.Author.getBookIds(xx.java:38)\\n     at com.example.myproject.Bootstrap.main(Bootstrap.java:14)\\nCaused by: java.lang.NullPointerException\\n     at com.example.myproject.Book.getId(Book.java:22)\\n     at com.example.myproject.Author.getBookIds(Author.java:35)\\n     ... 1 more"};

    struct str_list expected = {
                                .size = sizeof(expected_strs)/sizeof(char*),
                                .lists = &expected_strs[0],
                                .ignore_min_line_num = 64,
    };

    char *ml_logs[] = {"Exception in thread main java.lang.IllegalStateException: ..null property",
                       "     at com.example.myproject.Author.getBookIds(xx.java:38)",
                       "     at com.example.myproject.Bootstrap.main(Bootstrap.java:14)",
                       "Caused by: java.lang.NullPointerException",
                       "     at com.example.myproject.Book.getId(Book.java:22)",
                       "     at com.example.myproject.Author.getBookIds(Author.java:35)",
                       "     ... 1 more",
                       "single line"};

    cb_data.cb = cb_check_str_list;
    cb_data.data = (void *)&expected;

    clear_output_num();

    line_num = sizeof(ml_logs)/sizeof(char*);

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data);
    if (!ctx) {
        exit(EXIT_FAILURE);
    }
    flb_service_set(ctx->flb,
                    "Flush", "0.100000000",
                    "Grace", "2",
                    NULL);

    i_ffds[0] = ctx->i_ffd;
    for (i=1; i<ffd_num; i++) {
        i_ffds[i] = flb_input(ctx->flb, (char *) "lib", NULL);
        TEST_CHECK(i_ffds[i] >= 0);
        sprintf(&tag_buf[0], "test%d", i);
        flb_input_set(ctx->flb, i_ffds[i], "tag", tag_buf, NULL);
    }

    /* Configure filter */
    /* Set mem_buf_limit small, so in_emitter will be paused */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "multiline.key_content", "log",
                         "multiline.parser", "java",
                         "buffer", "on",
                         "debug_flush", "on",
                         "emitter_mem_buf_limit", "1k",
                         NULL);
    TEST_CHECK(ret == 0);


    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    for (i=0; i<line_num; i++) {
        sprintf(&line_buf[0], "[%d, {\"log\":\"%s\"}]", i, ml_logs[i]);
        len = strlen(line_buf);
        for (j=0; j<ffd_num; j++)  {
            bytes = flb_lib_push(ctx->flb, i_ffds[j], &line_buf[0], len);
            TEST_CHECK(bytes == len);
        }
    }
    wait_with_timeout(20000, &num, ffd_num);

    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("output error. got %d expect more than 0 records.", num);
        /* The internal flb_lib_push cannot be paused, so records may be lost */
        /* However, there should be at least some records */
    }

    filter_test_destroy(ctx);
}




#define ML_WORKER_STREAMS 6
#define ML_WORKER_ROUNDS 12
#define ML_WORKER_RECORDS (ML_WORKER_STREAMS * ML_WORKER_ROUNDS)
#define ML_WORKER_START "Exception in thread main java.lang.IllegalStateException: worker-"
#define ML_WORKER_FRAME "     at com.example.worker-frame"

struct worker_multiline_result {
    int seen[ML_WORKER_RECORDS];
    int invalid;
    int worker_count;
    pthread_t workers[3];
};

static int cb_check_worker_multiline(void *record, size_t size, void *data)
{
    int i;
    int id;
    int match = FLB_FALSE;
    char expected[160];
    char *marker;
    pthread_t worker;
    struct worker_multiline_result *result = data;

    id = -1;
    marker = strstr(record, ML_WORKER_START);
    if (marker != NULL && sscanf(marker + strlen(ML_WORKER_START), "%d", &id) == 1 &&
        id >= 0 && id < ML_WORKER_RECORDS) {
        snprintf(expected, sizeof(expected), "\"log\":\"%s%d\\n%s\"",
                 ML_WORKER_START, id, ML_WORKER_FRAME);
        match = strstr(record, expected) != NULL;
    }

    worker = pthread_self();
    pthread_mutex_lock(&result_mutex);
    for (i = 0; i < result->worker_count; i++) {
        if (pthread_equal(worker, result->workers[i])) {
            break;
        }
    }
    if (i == result->worker_count && i < 3) {
        result->workers[result->worker_count++] = worker;
    }
    if (match == FLB_TRUE) {
        result->seen[id]++;
    }
    else {
        result->invalid++;
    }
    num_output++;
    pthread_mutex_unlock(&result_mutex);

    flb_free(record);
    return 0;
}

static flb_ctx_t *create_worker_multiline_pipeline(struct flb_lib_out_cb *cb,
                                                  const char *workers,
                                                  const char *flush_ms,
                                                  const char *emitter_limit)
{
    int output;
    flb_ctx_t *flb;
    struct flb_processor *processor;
    struct flb_processor_unit *unit;

    flb = flb_create();
    TEST_ASSERT(flb != NULL);
    TEST_ASSERT(flb_service_set(flb, "flush", "0.05", "grace", "2",
                                "log_level", "error", NULL) == 0);

    output = flb_output(flb, "lib", cb);
    TEST_ASSERT(output >= 0);
    TEST_ASSERT(flb_output_set(flb, output, "match", "worker.*", "format", "json",
                               "workers", workers, NULL) == 0);

    processor = flb_processor_create(flb->config, "worker_multiline", NULL, 0);
    TEST_ASSERT(processor != NULL);
    TEST_ASSERT(flb_output_set_processor(flb, output, processor) == 0);

    unit = flb_processor_unit_create(processor, FLB_PROCESSOR_LOGS, "multiline");
    TEST_ASSERT(unit != NULL);
    TEST_ASSERT(flb_processor_unit_set_property_str(unit, "multiline.parser", "java") == 0);
    TEST_ASSERT(flb_processor_unit_set_property_str(unit, "multiline.key_content", "log") == 0);
    TEST_ASSERT(flb_processor_unit_set_property_str(unit, "buffer", "on") == 0);
    TEST_ASSERT(flb_processor_unit_set_property_str(unit, "flush_ms", flush_ms) == 0);
    if (emitter_limit != NULL) {
        TEST_ASSERT(flb_processor_unit_set_property_str(unit, "emitter_mem_buf_limit",
                                                        emitter_limit) == 0);
    }

    return flb;
}

static void flb_test_multiline_output_workers_timer(void)
{
    int i;
    int id;
    int len;
    int round;
    int records;
    int inputs[ML_WORKER_STREAMS];
    char tag[32];
    char payload[256];
    flb_ctx_t *flb;
    struct worker_multiline_result expected = {0};
    struct flb_lib_out_cb callback = {cb_check_worker_multiline, &expected};

    clear_output_num();
    flb = create_worker_multiline_pipeline(&callback, "3", "500", NULL);
    for (i = 0; i < ML_WORKER_STREAMS; i++) {
        inputs[i] = flb_input(flb, "lib", NULL);
        TEST_ASSERT(inputs[i] >= 0);
        snprintf(tag, sizeof(tag), "worker.%d", i);
        TEST_ASSERT(flb_input_set(flb, inputs[i], "tag", tag, NULL) == 0);
    }
    TEST_ASSERT(flb_start(flb) == 0);

    /*
     * Interleave dispatches on independent streams over several timer ticks.
     * Each pair shares an input chunk. The last pair for every tag has no
     * following start line, so it must be emitted by the timer before stop.
     */
    for (round = 0; round < ML_WORKER_ROUNDS; round++) {
        for (i = 0; i < ML_WORKER_STREAMS; i++) {
            id = round * ML_WORKER_STREAMS + i;
            len = snprintf(payload, sizeof(payload),
                           "[1,{\"log\":\"%s%d\"}][2,{\"log\":\"%s\"}]",
                           ML_WORKER_START, id, ML_WORKER_FRAME);
            TEST_CHECK(flb_lib_push(flb, inputs[i], payload, len) == len);
        }
        flb_time_msleep(110);
    }

    wait_with_timeout(5000, &records, ML_WORKER_RECORDS);
    TEST_CHECK(records == ML_WORKER_RECORDS);
    TEST_CHECK(flb_stop(flb) == 0);
    TEST_CHECK(get_output_num() == ML_WORKER_RECORDS);
    TEST_CHECK(expected.worker_count == 3);
    TEST_CHECK(expected.invalid == 0);
    for (id = 0; id < ML_WORKER_RECORDS; id++) {
        TEST_CHECK(expected.seen[id] == 1);
    }
    flb_destroy(flb);
}

static void flb_test_multiline_output_workers_shutdown(void)
{
    int input;
    int records;
    const char *payload =
        "[1,{\"log\":\"Exception in thread main java.lang.IllegalStateException: "
        "first-complete-marker\"}]"
        "[2,{\"log\":\"     at com.example.first-stack-frame\"}]"
        "[3,{\"log\":\"Exception in thread main java.lang.RuntimeException: "
        "dangling-shutdown-marker\"}]";
    flb_ctx_t *flb;
    struct shutdown_flush_result expected = {0};
    struct flb_lib_out_cb callback = {cb_check_shutdown_flush, &expected};

    clear_output_num();
    flb = create_worker_multiline_pipeline(&callback, "3", "60000", NULL);
    input = flb_input(flb, "lib", NULL);
    TEST_ASSERT(input >= 0);
    TEST_ASSERT(flb_input_set(flb, input, "tag", "worker.shutdown", NULL) == 0);
    TEST_ASSERT(flb_start(flb) == 0);
    TEST_CHECK(flb_lib_push(flb, input, payload, strlen(payload)) == strlen(payload));

    wait_with_timeout(5000, &records, 1);
    TEST_CHECK(records == 1);
    TEST_CHECK(flb_engine_exit(flb->config) >= 0);
    wait_with_timeout(5000, &records, 2);
    TEST_CHECK(records == 2);
    TEST_CHECK(flb_stop(flb) == 0);

    TEST_CHECK(get_output_num() == 2);
    TEST_CHECK(expected.complete_records == 1);
    TEST_CHECK(expected.dangling_records == 1);
    TEST_CHECK(expected.invalid_records == 0);
    flb_destroy(flb);
}

#define ML_QUEUE_GROUPS 600
#define ML_QUEUE_PAD 900
#define ML_QUEUE_LARGE_PAD 300000
#define ML_QUEUE_START "Exception in thread main java.lang.IllegalStateException: queued-"

struct queue_limit_result {
    int seen[ML_QUEUE_GROUPS];
    int invalid;
};

static int cb_check_queue_limit(void *record, size_t size, void *data)
{
    int id;
    char *marker;
    struct queue_limit_result *result = data;

    id = -1;
    marker = strstr(record, ML_QUEUE_START);
    if (marker != NULL &&
        sscanf(marker + strlen(ML_QUEUE_START), "%d", &id) == 1 &&
        id >= 0 && id < ML_QUEUE_GROUPS &&
        strstr(record, "\\n" ML_WORKER_FRAME "\"") == NULL) {
        id = -1;
    }

    pthread_mutex_lock(&result_mutex);
    if (id == 1 && size < ML_QUEUE_LARGE_PAD) {
        result->invalid++;
    }
    else if (id >= 0 && id < ML_QUEUE_GROUPS) {
        result->seen[id]++;
    }
    else {
        result->invalid++;
    }
    num_output++;
    pthread_mutex_unlock(&result_mutex);

    flb_free(record);
    return 0;
}

/*
 * One dispatch completes more records than the private output queue and the
 * emitter can hold. The parser does not keep records refused by its flush
 * callback, so every completed record must stay queued until the emitter
 * accepts it, without being lost or emitted twice.
 */
static void flb_test_multiline_output_queue_limit_retains_records(void)
{
    int i;
    int input;
    int records;
    int len;
    size_t off;
    size_t payload_size;
    int padding;
    char *payload;
    flb_ctx_t *flb;
    struct queue_limit_result *expected;
    struct flb_lib_out_cb callback;

    expected = flb_calloc(1, sizeof(struct queue_limit_result));
    TEST_ASSERT(expected != NULL);
    callback.cb = cb_check_queue_limit;
    callback.data = expected;

    payload_size = (size_t) ML_QUEUE_GROUPS * (ML_QUEUE_PAD + 256) +
                   ML_QUEUE_LARGE_PAD;
    payload = flb_malloc(payload_size);
    TEST_ASSERT(payload != NULL);

    off = 0;
    for (i = 0; i < ML_QUEUE_GROUPS; i++) {
        /* One completed group exceeds the 256 KiB emitter queue on its own. */
        padding = i == 1 ? ML_QUEUE_LARGE_PAD : ML_QUEUE_PAD;
        len = snprintf(payload + off, payload_size - off,
                       "[1,{\"log\":\"%s%d %0*d\"}][2,{\"log\":\"%s\"}]",
                       ML_QUEUE_START, i, padding, 0, ML_WORKER_FRAME);
        TEST_ASSERT(len > 0 && (size_t) len < payload_size - off);
        off += len;
    }

    clear_output_num();
    /* 1k is raised to the input chunk size, below the largest group. */
    flb = create_worker_multiline_pipeline(&callback, "1", "500", "1k");
    input = flb_input(flb, "lib", NULL);
    TEST_ASSERT(input >= 0);
    TEST_ASSERT(flb_input_set(flb, input, "tag", "worker.queue", NULL) == 0);
    TEST_ASSERT(flb_start(flb) == 0);
    TEST_CHECK(flb_lib_push(flb, input, payload, off) == off);

    wait_with_timeout(20000, &records, ML_QUEUE_GROUPS);
    TEST_CHECK(records == ML_QUEUE_GROUPS);
    TEST_CHECK(flb_stop(flb) == 0);

    TEST_CHECK(get_output_num() == ML_QUEUE_GROUPS);
    TEST_CHECK(expected->invalid == 0);
    TEST_MSG("invalid records: %d", expected->invalid);
    for (i = 0; i < ML_QUEUE_GROUPS; i++) {
        if (!TEST_CHECK(expected->seen[i] == 1)) {
            TEST_MSG("record %d seen %d times", i, expected->seen[i]);
            break;
        }
    }

    flb_destroy(flb);
    flb_free(payload);
    flb_free(expected);
}

/* About 1.8MB: several input chunks, the queue stays above its limit. */
#define ML_BYPASS_GROUPS 1600
#define ML_BYPASS_PENDING "Exception in thread main java.lang.IllegalStateException: pending-a"
#define ML_BYPASS_SKIPPED "Exception in thread main java.lang.IllegalStateException: skipped-b"
#define ML_BYPASS_FRAME "     at com.example.late-frame"

struct queue_bypass_result {
    int seen[ML_BYPASS_GROUPS];
    int groups_seen;
    int pending_seen;
    int pending_joined;
    int skipped_seen;
    int skipped_joined;
    int groups_before_skipped;
    int late_seen;
    int boundary_seen;
    int other;
};

static int cb_check_queue_bypass(void *record, size_t size, void *data)
{
    int id;
    char *marker;
    struct queue_bypass_result *result = data;

    id = -1;
    marker = strstr(record, ML_QUEUE_START);
    if (marker != NULL &&
        sscanf(marker + strlen(ML_QUEUE_START), "%d", &id) != 1) {
        id = -1;
    }

    pthread_mutex_lock(&result_mutex);
    if (id >= 0 && id < ML_BYPASS_GROUPS) {
        result->seen[id]++;
        result->groups_seen++;
    }
    else if (strstr(record, ML_BYPASS_PENDING) != NULL) {
        result->pending_seen++;
        if (strstr(record, ML_BYPASS_FRAME) != NULL) {
            result->pending_joined++;
        }
    }
    else if (strstr(record, ML_BYPASS_SKIPPED) != NULL) {
        result->skipped_seen++;
        result->groups_before_skipped = result->groups_seen;
        if (strstr(record, ML_BYPASS_FRAME) != NULL) {
            result->skipped_joined++;
        }
    }
    else if (strstr(record, ML_BYPASS_FRAME) != NULL) {
        result->late_seen++;
    }
    else if (strstr(record, "end-of-bypass") != NULL) {
        result->boundary_seen++;
    }
    else if (strstr(record, ML_WORKER_FRAME) == NULL) {
        /* Filler frames pass through on their own while the queue is full. */
        result->other++;
    }
    num_output++;
    pthread_mutex_unlock(&result_mutex);

    flb_free(record);
    return 0;
}

/*
 * A message is pending when the output queue fills up. Records arriving
 * while the queue is full skip the parser, so a continuation line parsed
 * after the queue drains must not be joined to that earlier message.
 */
static int get_skipped_seen(struct queue_bypass_result *result)
{
    int seen;

    pthread_mutex_lock(&result_mutex);
    seen = result->skipped_seen;
    pthread_mutex_unlock(&result_mutex);

    return seen;
}

static int wait_for_output_at_least(int expected, int timeout_ms)
{
    int elapsed;
    int records;

    for (elapsed = 0; elapsed < timeout_ms; elapsed++) {
        records = get_output_num();
        if (records >= expected) {
            return records;
        }
        flb_time_msleep(1);
    }

    return get_output_num();
}

static int get_groups_seen(struct queue_bypass_result *result)
{
    int seen;

    pthread_mutex_lock(&result_mutex);
    seen = result->groups_seen;
    pthread_mutex_unlock(&result_mutex);

    return seen;
}

/*
 * Message A is pending in its own stream when filler records from another
 * input fill the output queue. B, on A's stream, then skips the parser. A
 * continuation parsed after the queue drains must not be joined to A.
 */
static void flb_test_multiline_output_queue_bypass_resets_pending(void)
{
    int i;
    int input;
    int filler;
    int records;
    int len;
    size_t off;
    size_t payload_size;
    char pad[ML_QUEUE_PAD + 1];
    char *payload;
    flb_ctx_t *flb;
    struct queue_bypass_result *expected;
    struct flb_lib_out_cb callback;
    const char *pending = "[1,{\"log\":\"" ML_BYPASS_PENDING "\"}]";
    const char *skipped = "[3,{\"log\":\"" ML_BYPASS_SKIPPED "\"}]";
    /* End the continuation explicitly before the one-minute parser timeout. */
    const char *late_frame = "[4,{\"log\":\"" ML_BYPASS_FRAME "\"}]"
                             "[5,{\"log\":\"end-of-bypass\"}]";

    expected = flb_calloc(1, sizeof(struct queue_bypass_result));
    TEST_ASSERT(expected != NULL);
    callback.cb = cb_check_queue_bypass;
    callback.data = expected;

    memset(pad, 'x', ML_QUEUE_PAD);
    pad[ML_QUEUE_PAD] = '\0';
    payload_size = (size_t) ML_BYPASS_GROUPS * (ML_QUEUE_PAD + 256) + 256;
    payload = flb_malloc(payload_size);
    TEST_ASSERT(payload != NULL);

    /* Completed groups that fill the output queue. */
    off = 0;
    for (i = 0; i < ML_BYPASS_GROUPS; i++) {
        len = snprintf(payload + off, payload_size - off,
                       "[1,{\"log\":\"%s%d %s\"}][2,{\"log\":\"%s\"}]",
                       ML_QUEUE_START, i, pad, ML_WORKER_FRAME);
        TEST_ASSERT(len > 0 && (size_t) len < payload_size - off);
        off += len;
    }

    clear_output_num();
    flb = create_worker_multiline_pipeline(&callback, "1", "60000", "1k");
    input = flb_input(flb, "lib", NULL);
    TEST_ASSERT(input >= 0);
    TEST_ASSERT(flb_input_set(flb, input, "tag", "worker.bypass", NULL) == 0);
    filler = flb_input(flb, "lib", NULL);
    TEST_ASSERT(filler >= 0);
    TEST_ASSERT(flb_input_set(flb, filler, "tag", "worker.filler", NULL) == 0);
    TEST_ASSERT(flb_start(flb) == 0);

    /* A starts a message that stays pending with flush_ms at one minute. */
    TEST_CHECK(flb_lib_push(flb, input, (char *) pending, strlen(pending)) ==
               strlen(pending));
    flb_time_msleep(500);
    TEST_CHECK(get_output_num() == 0);

    TEST_CHECK(flb_lib_push(flb, filler, payload, off) == off);
    records = wait_for_output_at_least(1, 20000);
    TEST_CHECK(records >= 1);
    TEST_CHECK(flb_lib_push(flb, input, (char *) skipped, strlen(skipped)) ==
               strlen(skipped));

    /*
     * A record that skips the parser is delivered ahead of the queued groups.
     * Parsed normally, it would stay pending, so seeing it here means it took
     * the bypass branch.
     */
    for (i = 0; i < 20000 && get_skipped_seen(expected) == 0; i++) {
        flb_time_msleep(1);
    }
    pthread_mutex_lock(&result_mutex);
    TEST_CHECK(expected->skipped_seen == 1);
    TEST_CHECK(expected->groups_before_skipped < ML_BYPASS_GROUPS);
    TEST_MSG("skipped record delivered after %d of %d queued groups",
             expected->groups_before_skipped, ML_BYPASS_GROUPS);
    pthread_mutex_unlock(&result_mutex);

    /* Once the queue drains, a continuation line reaches the parser again. */
    for (i = 0; i < 20000 && get_groups_seen(expected) < ML_BYPASS_GROUPS; i++) {
        flb_time_msleep(1);
    }
    TEST_CHECK(get_groups_seen(expected) == ML_BYPASS_GROUPS);
    TEST_CHECK(flb_lib_push(flb, input, (char *) late_frame, strlen(late_frame)) ==
               strlen(late_frame));

    /* Shutdown itself flushes pending records and could hide a missing reset. */
    for (i = 0; i < 5000; i++) {
        pthread_mutex_lock(&result_mutex);
        records = expected->late_seen;
        pthread_mutex_unlock(&result_mutex);
        if (records > 0) {
            break;
        }
        flb_time_msleep(1);
    }
    TEST_CHECK(records == 1);
    TEST_MSG("late frame seen alone %d times before shutdown", records);
    TEST_CHECK(flb_engine_exit(flb->config) >= 0);
    TEST_CHECK(flb_stop(flb) == 0);

    TEST_CHECK(expected->pending_seen == 1);
    TEST_CHECK(expected->pending_joined == 0);
    TEST_MSG("pending seen %d, joined to a later frame %d",
             expected->pending_seen, expected->pending_joined);
    TEST_CHECK(expected->skipped_seen == 1);
    TEST_CHECK(expected->skipped_joined == 0);
    TEST_CHECK(expected->boundary_seen == 1);
    TEST_CHECK(expected->late_seen == 1);
    TEST_MSG("late frame seen alone %d times", expected->late_seen);
    TEST_CHECK(expected->other == 0);
    for (i = 0; i < ML_BYPASS_GROUPS; i++) {
        if (!TEST_CHECK(expected->seen[i] == 1)) {
            TEST_MSG("record %d seen %d times", i, expected->seen[i]);
            break;
        }
    }

    flb_destroy(flb);
    flb_free(payload);
    flb_free(expected);
}

TEST_LIST = {
    {"multiline_output_workers_timer", flb_test_multiline_output_workers_timer},
    {"multiline_output_workers_shutdown", flb_test_multiline_output_workers_shutdown},
    {"multiline_output_queue_limit_retains_records",
     flb_test_multiline_output_queue_limit_retains_records},
    {"multiline_output_queue_bypass_resets_pending",
     flb_test_multiline_output_queue_bypass_resets_pending},
    {"ml_buffered_two_streams" , flb_test_ml_buffered_two_streams},
    {"ml_buffered_16_streams" , flb_test_ml_buffered_16_streams},

    {"multiline_buffered_one_record"                      , flb_test_multiline_buffered_one_output_record },
    {"multiline_buffered_two_record"                      , flb_test_multiline_buffered_two_output_record },
    {"multiline_flush_pending_on_shutdown"                , flb_test_multiline_flush_pending_on_shutdown },
    {"multiline_flush_pending_on_shutdown_when_prepaused",
     flb_test_multiline_flush_pending_on_shutdown_when_prepaused},
    {"flb_test_multiline_unbuffered"                      , flb_test_multiline_unbuffered },

    {"flb_test_multiline_partial_message_concat"          , flb_test_multiline_partial_message_concat },
    {"multiline_partial_message_flush_pending_on_shutdown",
     flb_test_multiline_partial_message_flush_pending_on_shutdown},
    {"flb_test_multiline_partial_message_concat_two_ids"  , flb_test_multiline_partial_message_concat_two_ids },
    {"multiline_partial_message_buffer_limit",
     flb_test_multiline_partial_message_buffer_limit},
    {"multiline_partial_message_under_buffer_limit",
     flb_test_multiline_partial_message_under_buffer_limit},
    {"multiline_partial_message_max_pending",
     flb_test_multiline_partial_message_max_pending},
    {"multiline_partial_message_max_pending_invalid",
     flb_test_multiline_partial_message_max_pending_invalid},

    {"multiline_buffered_backpressure_does_not_flush",
     flb_test_multiline_buffered_backpressure_does_not_flush},
    {"ml_buffered_16_streams_pausing" , flb_test_ml_buffered_16_streams_pausing },
    {NULL, NULL}
};
