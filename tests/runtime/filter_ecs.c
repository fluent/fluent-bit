/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit.h>
#include <fluent-bit/flb_sds.h>
#include "flb_tests_runtime.h"

#define ERROR_RESPONSE "NOT FOUND"

/*
 * Task response whose first container has a DockerId shorter than the 12
 * character short ID. It is followed by a valid container that matches the
 * tag: the response must be rejected before reaching it.
 */
#define SHORT_DOCKER_ID_RESPONSE                                           \
    "{\"Arn\": \"arn:aws:ecs:us-west-2:012345678910:task/default/"          \
    "e01d58a8-151b-40e8-bc01-22647b9ecfec\",\"Containers\": [{"            \
    "\"DockerId\": \"79c7\",\"DockerName\": \"ecs-nginx\","              \
    "\"Name\": \"nginx\"},{"                                              \
    "\"DockerId\": \"79c796ed2a7f864f485c76f83f3165488097279d296a7c05bd"   \
    "5201a1c69b2920\",\"DockerName\": \"ecs-nginx-2\","                   \
    "\"Name\": \"nginx\"}],\"Family\": \"nginx-efs\",\"Version\": \"2\"}"


struct filter_test {
    flb_ctx_t *flb;    /* Fluent Bit library context */
    int i_ffd;         /* Input fd  */
    int f_ffd;         /* Filter fd */
};

struct filter_test_result {
    char *expected_pattern;     /* string that must occur in output */
    char *fail_pattern;         /* if this pattern is found in the result, fail test */
    int expected_pattern_index; /* which record to check for the pattern */
    int expected_records;       /* expected number of outputted records */
    int actual_records;         /* actual number of outputted records */
};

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

    if (expected->fail_pattern != NULL) {
        p = strstr(result, expected->fail_pattern);
        TEST_CHECK(p == NULL);
        if (p) {
            flb_error("Should not find: '%s' in result '%s'",
                    expected->fail_pattern, result);
        }
    }

    flb_free(record);
    return 0;
}


struct str_list {
    size_t size; /* size of lists */
    int ignore_min_line_num; /* ignore line if the length is less than this value */
    char **lists; /* string lists */
};


static struct filter_test *filter_test_create(struct flb_lib_out_cb *data,
                                              char *tag)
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
    /* filter relies on the tag container 12 char short container ID */
    flb_input_set(ctx->flb, i_ffd, "tag", tag, NULL);
    ctx->i_ffd = i_ffd;

    /* Filter configuration */
    f_ffd = flb_filter(ctx->flb, (char *) "ecs", NULL);
    TEST_CHECK(f_ffd >= 0);
    flb_filter_set(ctx->flb, f_ffd, "match", "*", NULL);
    ctx->f_ffd = f_ffd;

    /* Output */
    o_ffd = flb_output(ctx->flb, (char *) "lib", (void *) data);
    TEST_CHECK(o_ffd >= 0);
    flb_output_set(ctx->flb, o_ffd,
                   "match", "*",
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

static void flb_test_ecs_filter()
{
    int len;
    int ret;
    int bytes;
    char *p;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct filter_test_result expected = { 0 };

    /* mocks calls- signals that we are in test mode */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "true", 1);

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data, "testprefix-79c796ed2a7f");
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "ecs_tag_prefix", "testprefix-",
                         "ADD", "resource $ClusterName.$TaskID.$ECSContainerName",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Prepare output callback with expected result */
    expected.expected_records = 1; /* 1 record with metadata added */
    expected.expected_pattern = "cluster_name.e01d58a8-151b-40e8-bc01-22647b9ecfec.nginx";
    expected.expected_pattern_index = 0;
    cb_data.cb = cb_check_result;
    cb_data.data = (void *) &expected;

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* Ingest data samples */
    p = "[0, {\"log\":\"error: my error\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);

    /* check number of outputted records */
    sleep(2);
    TEST_CHECK(expected.actual_records == expected.expected_records);
    filter_test_destroy(ctx);

    /* unset env */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "", 1);
}

/* 
 * First release of ECS filter could crash
 * when saving that it faild to get metadata for a tag
 */
static void flb_test_ecs_filter_mark_tag_failed()
{
    int len;
    int ret;
    int bytes;
    char *p;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct filter_test_result expected = { 0 };

    /* mocks calls- signals that we are in test mode */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "true", 1);
    setenv("TEST_TASK_ERROR", ERROR_RESPONSE, 1);

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data, "testprefix-79c796ed2a7f");
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "ecs_tag_prefix", "testprefix-",
                         "ADD", "resource $ClusterName.$TaskID.$ECSContainerName",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Prepare output callback with expected result */
    expected.expected_records = 4; /* 4 records with no metadata */
    expected.expected_pattern = "";
    expected.expected_pattern_index = 0;
    cb_data.cb = cb_check_result;
    cb_data.data = (void *) &expected;

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* Ingest data samples */
    p = "[0, {\"log\":\"error: my error\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    sleep(1);

    p = "[0, {\"log\":\"error: my error\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    sleep(1);

    p = "[0, {\"log\":\"error: my error\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    sleep(1);

    p = "[0, {\"log\":\"error: my error\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);
    sleep(2);

    /* check number of outputted records */
    TEST_CHECK(expected.actual_records == expected.expected_records);
    filter_test_destroy(ctx);

    /* unset env */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "", 1);
    setenv("TEST_TASK_ERROR", "", 1);
}

static void flb_test_ecs_filter_no_prefix()
{
    int len;
    int ret;
    int bytes;
    char *p;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct filter_test_result expected = { 0 };

    /* mocks calls- signals that we are in test mode */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "true", 1);

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data, "79c796ed2a7f");
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "ecs_tag_prefix", "",
                         "ADD", "resource $ClusterName.$TaskID.$ECSContainerName",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Prepare output callback with expected result */
    expected.expected_records = 1; /* 1 record with metadata added */
    expected.expected_pattern = "cluster_name.e01d58a8-151b-40e8-bc01-22647b9ecfec.nginx";
    expected.expected_pattern_index = 0;
    cb_data.cb = cb_check_result;
    cb_data.data = (void *) &expected;

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* Ingest data samples */
    p = "[0, {\"log\":\"error: my error\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);

    /* check number of outputted records */
    sleep(2);
    TEST_CHECK(expected.actual_records == expected.expected_records);
    filter_test_destroy(ctx);

    /* unset env */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "", 1);
}

static void flb_test_ecs_filter_cluster_metadata_only()
{
    int len;
    int ret;
    int bytes;
    char *p;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct filter_test_result expected = { 0 };

    /* mocks calls- signals that we are in test mode */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "true", 1);

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data, "var.lib.ecs.79c796ed2a7f");
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "ecs_tag_prefix", "",
                         "cluster_metadata_only", "on",
                         /* only cluster value will be populated */
                         "ADD", "resource $ClusterName.$TaskID.$ECSContainerName",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Prepare output callback with expected result */
    expected.expected_records = 1; /* 1 record with only cluster metadata values added */
    expected.expected_pattern = "cluster_name..";
    expected.expected_pattern_index = 0;
    cb_data.cb = cb_check_result;
    cb_data.data = (void *) &expected;

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* Ingest data samples */
    p = "[0, {\"log\":\"error: my error\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);

    /* check number of outputted records */
    sleep(2);
    TEST_CHECK(expected.actual_records == expected.expected_records);
    filter_test_destroy(ctx);

    /* unset env */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "", 1);
}

static void flb_test_ecs_filter_cluster_error()
{
    int len;
    int ret;
    int bytes;
    char *p;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct filter_test_result expected = { 0 };

    /* mocks calls- signals that we are in test mode */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "true", 1);
    setenv("TEST_CLUSTER_ERROR", ERROR_RESPONSE, 1);

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data, "79c796ed2a7f");
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "ecs_tag_prefix", "",
                         "ADD", "resource $ClusterName.$TaskID.$ECSContainerName",
                         NULL);
    TEST_CHECK(ret == 0);

    /* this test is mainly for leak checking on error, not for checking result record */
    expected.expected_records = 1; /* 1 record with no metadata  */
    expected.expected_pattern = "";
    expected.expected_pattern_index = 0;
    cb_data.cb = cb_check_result;
    cb_data.data = (void *) &expected;

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* Ingest data samples */
    p = "[0, {\"log\":\"error: my error\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);

    /* check number of outputted records */
    sleep(2);
    TEST_CHECK(expected.actual_records == expected.expected_records);
    filter_test_destroy(ctx);

    /* unset env */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "", 1);
    setenv("TEST_CLUSTER_ERROR", "", 1);
}

static void flb_test_ecs_filter_task_error()
{
    int len;
    int ret;
    int bytes;
    char *p;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct filter_test_result expected = { 0 };

    /* mocks calls- signals that we are in test mode */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "true", 1);
    setenv("TEST_TASK_ERROR", ERROR_RESPONSE, 1);

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data, "79c796ed2a7f");
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "ecs_tag_prefix", "",
                         "ADD", "resource $ClusterName.$TaskID.$ECSContainerName",
                         NULL);
    TEST_CHECK(ret == 0);

    /* this test is mainly for leak checking on error, not for checking result record */
    expected.expected_records = 1; /* 1 record with no metadata  */
    expected.expected_pattern = "";
    expected.expected_pattern_index = 0;
    cb_data.cb = cb_check_result;
    cb_data.data = (void *) &expected;

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* Ingest data samples */
    p = "[0, {\"log\":\"error: my error\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);

    /* check number of outputted records */
    sleep(2);
    TEST_CHECK(expected.actual_records == expected.expected_records);
    filter_test_destroy(ctx);

    /* unset env */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "", 1);
    setenv("TEST_TASK_ERROR", "", 1);
}

/*
 * First release of ECS filter would attach empty values for metadata which could not be fetched
 * This checks the case where task metadata fails to fetch and that the filter thus
 * does not attach the configured `task` key.
 */
static void flb_test_ecs_filter_cluster_meta_nonempty()
{
    int len;
    int ret;
    int bytes;
    char *p;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct filter_test_result expected = { 0 };

    /* mocks calls- signals that we are in test mode */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "true", 1);
    setenv("TEST_TASK_ERROR", ERROR_RESPONSE, 1);

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data, "79c796ed2a7f");
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "ecs_tag_prefix", "",
                         "ADD", "cluster $ClusterName",
                         "ADD", "task $TaskID",
                         "ADD", "container $ECSContainerName",
                         NULL);
    TEST_CHECK(ret == 0);

    /* this test is mainly for leak checking on error, not for checking result record */
    expected.expected_records = 1; /* 1 record  */
    expected.expected_pattern = "cluster"; /* cluster key should be added */
    expected.expected_pattern_index = 0;
    expected.fail_pattern = "task"; /* task key should not be attached */
    cb_data.cb = cb_check_result;
    cb_data.data = (void *) &expected;

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* Ingest data samples */
    p = "[0, {\"log\":\"error: my error\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);

    /* check number of outputted records */
    sleep(2);
    TEST_CHECK(expected.actual_records == expected.expected_records);
    filter_test_destroy(ctx);

    /* unset env */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "", 1);
    setenv("TEST_TASK_ERROR", "", 1);
}

static void flb_test_ecs_filter_short_docker_id()
{
    int len;
    int ret;
    int bytes;
    char *p;
    struct flb_lib_out_cb cb_data;
    struct filter_test *ctx;
    struct filter_test_result expected = { 0 };

    /* mocks calls- signals that we are in test mode */
    setenv("FLB_ECS_PLUGIN_UNDER_TEST", "true", 1);
    setenv("TEST_TASK_RESPONSE", SHORT_DOCKER_ID_RESPONSE, 1);

    /* Create test context */
    ctx = filter_test_create((void *) &cb_data, "79c796ed2a7f");
    if (!ctx) {
        exit(EXIT_FAILURE);
    }

    /* Configure filter */
    ret = flb_filter_set(ctx->flb, ctx->f_ffd,
                         "ecs_tag_prefix", "",
                         "ADD", "resource $ClusterName.$TaskID.$ECSContainerName",
                         NULL);
    TEST_CHECK(ret == 0);

    /* the task response is rejected, the record gets no task metadata */
    expected.expected_records = 1;
    expected.expected_pattern = "\"resource\":\"cluster_name..\"";
    expected.expected_pattern_index = 0;
    cb_data.cb = cb_check_result;
    cb_data.data = (void *) &expected;

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* Ingest data samples */
    p = "[0, {\"log\":\"error: my error\"}]";
    len = strlen(p);
    bytes = flb_lib_push(ctx->flb, ctx->i_ffd, p, len);
    TEST_CHECK(bytes == len);

    /* check number of outputted records */
    sleep(2);
    TEST_CHECK(expected.actual_records == expected.expected_records);
    filter_test_destroy(ctx);
    unsetenv("TEST_TASK_RESPONSE");
}

TEST_LIST = {
    {"flb_test_ecs_filter_cluster_meta_nonempty"  , flb_test_ecs_filter_cluster_meta_nonempty },
    {"flb_test_ecs_filter_mark_tag_failed"  , flb_test_ecs_filter_mark_tag_failed },
    {"flb_test_ecs_filter"  , flb_test_ecs_filter },
    {"flb_test_ecs_filter_no_prefix"  , flb_test_ecs_filter_no_prefix },
    {"flb_test_ecs_filter_cluster_metadata_only"  , flb_test_ecs_filter_cluster_metadata_only },
    {"flb_test_ecs_filter_cluster_error"  , flb_test_ecs_filter_cluster_error },
    {"flb_test_ecs_filter_task_error"  , flb_test_ecs_filter_task_error },
    {"flb_test_ecs_filter_short_docker_id"  , flb_test_ecs_filter_short_docker_id },

    {NULL, NULL}
};
