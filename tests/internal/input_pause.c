/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_input_thread.h>
#include <fluent-bit/flb_socket.h>

#include <cmetrics/cmetrics.h>
#include <cmetrics/cmt_gauge.h>

#include <string.h>

#include "flb_tests_internal.h"

struct input_pause_test_context {
    int pause_calls;
    int resume_calls;
    int result;
};

static int checked_pause(void *data, struct flb_config *config)
{
    struct input_pause_test_context *context;

    (void) config;

    context = data;
    context->pause_calls++;

    return context->result;
}

static int checked_resume(void *data, struct flb_config *config)
{
    struct input_pause_test_context *context;

    (void) config;

    context = data;
    context->resume_calls++;

    return context->result;
}

static int input_pause_test_metrics_init(struct flb_input_instance *instance)
{
    int ret;
    char *label_keys[] = {"name"};
    char *label_values[] = {instance->name};

    instance->cmt = cmt_create();
    if (instance->cmt == NULL) {
        return -1;
    }

    instance->cmt_ingestion_paused = cmt_gauge_create(
        instance->cmt,
        "fluentbit", "input", "ingestion_paused",
        "Is the input paused or not?", 1, label_keys);
    if (instance->cmt_ingestion_paused == NULL) {
        cmt_destroy(instance->cmt);
        instance->cmt = NULL;
        return -1;
    }

    ret = cmt_gauge_set(instance->cmt_ingestion_paused, 0, 0, 1, label_values);
    if (ret != 0) {
        cmt_destroy(instance->cmt);
        instance->cmt = NULL;
        instance->cmt_ingestion_paused = NULL;
    }

    return ret;
}

static double input_pause_test_metric_value(struct flb_input_instance *instance)
{
    int ret;
    double value;
    char *label_values[] = {instance->name};

    value = -1;
    ret = cmt_gauge_get_val(instance->cmt_ingestion_paused, 1, label_values, &value);
    TEST_CHECK(ret == 0);

    return value;
}

static void input_pause_test_metrics_destroy(struct flb_input_instance *instance)
{
    cmt_destroy(instance->cmt);
    instance->cmt = NULL;
    instance->cmt_ingestion_paused = NULL;
}

static void test_checked_pause_resume_result_and_metric()
{
    int ret;
    struct flb_input_plugin plugin;
    struct flb_input_instance instance;
    struct input_pause_test_context context;

    memset(&plugin, 0, sizeof(plugin));
    memset(&instance, 0, sizeof(instance));
    memset(&context, 0, sizeof(context));

    plugin.cb_pause_checked = checked_pause;
    plugin.cb_resume_checked = checked_resume;
    instance.p = &plugin;
    instance.context = &context;
    strncpy(instance.name, "test.0", sizeof(instance.name) - 1);

    ret = input_pause_test_metrics_init(&instance);
    if (!TEST_CHECK(ret == 0)) {
        return;
    }

    context.result = -1;
    ret = flb_input_plugin_pause(&instance);
    TEST_CHECK(ret == -1);
    TEST_CHECK(context.pause_calls == 1);
    TEST_CHECK(input_pause_test_metric_value(&instance) == 0);

    context.result = 0;
    ret = flb_input_plugin_pause(&instance);
    TEST_CHECK(ret == 0);
    TEST_CHECK(context.pause_calls == 2);
    TEST_CHECK(input_pause_test_metric_value(&instance) == 1);

    context.result = -1;
    ret = flb_input_plugin_resume(&instance);
    TEST_CHECK(ret == -1);
    TEST_CHECK(context.resume_calls == 1);
    TEST_CHECK(input_pause_test_metric_value(&instance) == 1);

    context.result = 0;
    ret = flb_input_plugin_resume(&instance);
    TEST_CHECK(ret == 0);
    TEST_CHECK(context.resume_calls == 2);
    TEST_CHECK(input_pause_test_metric_value(&instance) == 0);

    input_pause_test_metrics_destroy(&instance);
}

static void test_threaded_dispatch_failure_preserves_state()
{
    int ret;
    struct flb_input_plugin plugin;
    struct flb_input_instance instance;
    struct flb_input_thread_instance thread_instance;
    struct input_pause_test_context context;

    memset(&plugin, 0, sizeof(plugin));
    memset(&instance, 0, sizeof(instance));
    memset(&thread_instance, 0, sizeof(thread_instance));
    memset(&context, 0, sizeof(context));

    plugin.cb_pause_checked = checked_pause;
    plugin.cb_resume_checked = checked_resume;
    instance.p = &plugin;
    instance.context = &context;
    instance.is_threaded = FLB_TRUE;
    instance.thi = &thread_instance;
    thread_instance.ch_parent_events[1] = FLB_INVALID_SOCKET;
    strncpy(instance.name, "threaded.0", sizeof(instance.name) - 1);

    ret = input_pause_test_metrics_init(&instance);
    if (!TEST_CHECK(ret == 0)) {
        return;
    }

    ret = flb_input_pause(&instance);
    TEST_CHECK(ret == -1);
    TEST_CHECK(context.pause_calls == 0);
    TEST_CHECK(input_pause_test_metric_value(&instance) == 0);

    ret = cmt_gauge_set(instance.cmt_ingestion_paused, 0, 1, 1,
                        (char *[]) {instance.name});
    TEST_CHECK(ret == 0);

    ret = flb_input_resume(&instance);
    TEST_CHECK(ret == -1);
    TEST_CHECK(context.resume_calls == 0);
    TEST_CHECK(input_pause_test_metric_value(&instance) == 1);

    input_pause_test_metrics_destroy(&instance);
}

static void test_shutdown_pause_notification_is_opt_in()
{
    int ret;
    struct flb_config config;
    struct flb_input_plugin plugin;
    struct flb_input_instance instance;
    struct input_pause_test_context context;

    memset(&config, 0, sizeof(config));
    memset(&plugin, 0, sizeof(plugin));
    memset(&instance, 0, sizeof(instance));
    memset(&context, 0, sizeof(context));

    config.is_shutting_down = FLB_TRUE;
    plugin.cb_pause_checked = checked_pause;
    instance.p = &plugin;
    instance.context = &context;
    instance.config = &config;
    instance.mem_buf_status = FLB_INPUT_PAUSED;
    context.result = 0;

    ret = flb_input_pause(&instance);
    TEST_CHECK(ret == -1);
    TEST_CHECK(context.pause_calls == 0);

    instance.flags = FLB_INPUT_SHUTDOWN_FLUSH;
    ret = flb_input_pause(&instance);
    TEST_CHECK(ret == 0);
    TEST_CHECK(context.pause_calls == 1);
}

static void test_shutdown_resumes_only_ingress(void)
{
    struct flb_config config = {0};
    struct flb_input_plugin plugin = {0};
    struct flb_input_instance instance = {0};
    struct flb_input_collector collector = {0};
    struct input_pause_test_context context = {0};
#ifdef _WIN32
    WSADATA wsa_data;

    TEST_ASSERT(WSAStartup(0x0201, &wsa_data) == 0);
#endif

    config.is_running = FLB_TRUE;
    config.is_ingestion_active = FLB_TRUE;
    instance.config = &config;
    instance.p = &plugin;
    instance.context = &context;
    plugin.cb_pause_checked = checked_pause;
    plugin.cb_resume_checked = checked_resume;
    instance.mem_buf_status = FLB_INPUT_RUNNING;
    instance.storage_buf_status = FLB_INPUT_RUNNING;
#ifdef FLB_HAVE_METRICS
    instance.rate_gate_status = FLB_INPUT_RUNNING;
#endif
    instance.ingress_queue_enabled = FLB_TRUE;
    instance.ingress_queue_collector_id = 1;
    mk_list_init(&instance.collectors);
    mk_list_add(&collector._head, &instance.collectors);
    collector.id = instance.ingress_queue_collector_id;
    collector.type = FLB_COLLECT_FD_EVENT;
    collector.evl = mk_event_loop_create(8);
    TEST_ASSERT(collector.evl != NULL);
    TEST_ASSERT(flb_pipe_create(instance.ingress_queue_channels) == 0);
    collector.fd_event = instance.ingress_queue_channels[0];
    TEST_ASSERT(flb_input_collector_start(collector.id, &instance) == 0);

    flb_input_pause_for_limit(&instance);
    TEST_CHECK(context.pause_calls == 1);
    TEST_CHECK(collector.running == FLB_FALSE);
    TEST_CHECK(config.shutdown_flush_pending == FLB_FALSE);

    config.is_ingestion_active = FLB_FALSE;
    config.is_shutting_down = FLB_TRUE;
    instance.mem_buf_status = FLB_INPUT_PAUSED;
    TEST_CHECK(flb_input_resume(&instance) == 0);
    TEST_CHECK(collector.running == FLB_FALSE);
    instance.mem_buf_status = FLB_INPUT_RUNNING;
    TEST_CHECK(flb_input_can_resume(&instance) == FLB_TRUE);
    TEST_CHECK(flb_input_resume(&instance) == 0);
    TEST_CHECK(collector.running == FLB_TRUE);
    TEST_CHECK(context.resume_calls == 0);

    flb_input_pause_for_limit(&instance);
    TEST_CHECK(context.pause_calls == 1);
    TEST_CHECK(config.shutdown_flush_pending == FLB_TRUE);
    config.is_running = FLB_FALSE;
    TEST_CHECK(flb_input_can_resume(&instance) == FLB_FALSE);

    TEST_CHECK(flb_input_collector_pause(collector.id, &instance) == 0);
    mk_event_loop_destroy(collector.evl);
    flb_pipe_destroy(instance.ingress_queue_channels);
#ifdef _WIN32
    WSACleanup();
#endif
}

TEST_LIST = {
    { "shutdown_resumes_only_ingress", test_shutdown_resumes_only_ingress },
    { "checked_pause_resume_result_and_metric",
      test_checked_pause_resume_result_and_metric },
    { "threaded_dispatch_failure_preserves_state",
      test_threaded_dispatch_failure_preserves_state },
    { "shutdown_pause_notification_is_opt_in",
      test_shutdown_pause_notification_is_opt_in },
    { 0 }
};
