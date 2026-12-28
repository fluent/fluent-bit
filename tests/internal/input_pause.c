/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_error.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_input_ingest.h>
#include <fluent-bit/flb_input_thread.h>
#include <fluent-bit/flb_socket.h>

#include <cmetrics/cmetrics.h>
#include <cmetrics/cmt_gauge.h>
#include <cmetrics/cmt_histogram.h>
#include <cmetrics/cmt_mpack_utils_defs.h>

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

static void test_shutdown_drains_paused_ingress(void)
{
    struct flb_config config = {0};
    struct flb_input_plugin plugin = {0};
    struct flb_input_instance ins = {0};
    struct flb_input_metric_spool spool = {0};
    struct flb_input_collector *collector;
    int ret;

    config.evl = mk_event_loop_create(16);
    TEST_ASSERT(config.evl != NULL);
    mk_list_init(&config.inputs);
    ins.config = &config;
    ins.p = &plugin;
    ins.flags = FLB_INPUT_SHUTDOWN_FLUSH;
    ins.mem_buf_status = FLB_INPUT_PAUSED;
    mk_list_add(&ins._head, &config.inputs);
    mk_list_init(&ins.collectors);
    mk_list_init(&ins.ingress_queue);
    pthread_mutex_init(&ins.ingress_queue_lock, NULL);
    pthread_cond_init(&ins.ingress_queue_space_available, NULL);
    TEST_ASSERT(flb_input_ingress_enable(&ins) == 0);
    collector = mk_list_entry_first(&ins.collectors, struct flb_input_collector, _head);

    /* An empty frame lets us exercise the collector without a storage backend. */
    spool.ins = &ins;
    TEST_ASSERT(flb_input_metric_spool_write(&spool, SIZE_MAX, cmt_create()) == 0);
    TEST_ASSERT(flb_input_ingress_queue_metric_spool(&ins, &spool, 1) == 0);
    TEST_CHECK(ins.ingress_queue_pending_events == 1);
    TEST_CHECK(!collector->running);

    config.is_shutting_down = FLB_TRUE;
    TEST_CHECK(flb_input_pause_all(&config) == 1);
    TEST_CHECK(collector->running);
    ret = flb_input_ingress_queue_metrics(&ins, NULL, 0, cmt_create(), 1);
    TEST_CHECK(ret == FLB_INPUT_INGRESS_BUSY);
    TEST_CHECK(ins.ingress_queue_pending_events == 1);
    TEST_CHECK(collector->cb_collect(&ins, &config, NULL) == 0);
    TEST_CHECK(ins.ingress_queue_pending_events == 0);
    TEST_CHECK(ins.ingress_queue_pending_bytes == 0);

    flb_input_ingress_destroy(&ins);
    mk_list_del(&collector->_head);
    flb_input_collector_destroy(collector);
    flb_pipe_destroy(ins.ingress_queue_channels);
    pthread_cond_destroy(&ins.ingress_queue_space_available);
    pthread_mutex_destroy(&ins.ingress_queue_lock);
    mk_event_loop_destroy(config.evl);
}

static void test_metric_spool_readback(void)
{
    struct flb_input_instance ins = {0};
    struct flb_input_metric_spool spool = {0};
    struct cmt *context;
    struct cmt_histogram_buckets *buckets;
    struct cmt_histogram *histogram;
    size_t reserved;
    int ret;

    pthread_mutex_init(&ins.ingress_queue_lock, NULL);
    pthread_cond_init(&ins.ingress_queue_space_available, NULL);
    ins.ingress_queue_enabled = FLB_TRUE;
    spool.ins = &ins;
    spool.validate_context = FLB_TRUE;
    TEST_ASSERT(flb_input_metric_spool_write(&spool, SIZE_MAX, cmt_create()) == 0);
    reserved = spool.bytes;
    TEST_CHECK(reserved > sizeof(size_t));

    /* The writer accepts a bucket array larger than the replay reader allows. */
    context = cmt_create();
    TEST_ASSERT(context != NULL);
    buckets = cmt_histogram_buckets_linear_create(1, 1, CMT_MPACK_MAX_ARRAY_ENTRY_COUNT + 1);
    TEST_ASSERT(buckets != NULL);
    histogram = cmt_histogram_create(context, "test", "input", "size", "Size", buckets, 0, NULL);
    TEST_ASSERT(histogram != NULL);
    TEST_ASSERT(cmt_histogram_observe(histogram, 1, 1, 0, NULL) == 0);
    ret = flb_input_metric_spool_write(&spool, SIZE_MAX, context);
    TEST_CHECK(ret == FLB_ERR_PARSE_LIMIT);
    TEST_CHECK(spool.bytes == reserved);
    TEST_CHECK(ins.ingress_queue_pending_bytes == reserved);
    flb_input_metric_spool_discard(&spool);
    TEST_CHECK(ins.ingress_queue_pending_bytes == 0);
    pthread_cond_destroy(&ins.ingress_queue_space_available);
    pthread_mutex_destroy(&ins.ingress_queue_lock);
}

static void test_metric_spool_reservations(void)
{
    struct flb_input_instance ins = {0};
    struct flb_input_metric_spool first = {0};
    struct flb_input_metric_spool second = {0};
    size_t limit = sizeof(size_t);
    int ret;

    pthread_mutex_init(&ins.ingress_queue_lock, NULL);
    pthread_cond_init(&ins.ingress_queue_space_available, NULL);
    mk_list_init(&ins.ingress_queue);
    ins.ingress_queue_enabled = FLB_TRUE;
    ins.ingress_queue_signal_pending = FLB_TRUE;
    ins.ingress_queue_byte_limit = limit;
    first.ins = &ins;
    second.ins = &ins;

    /* Empty contexts occupy exactly one frame header. */
    ret = flb_input_metric_spool_write(&first, limit, cmt_create());
    TEST_ASSERT(ret == 0);
    TEST_CHECK(ins.ingress_queue_pending_bytes == limit);
    ret = flb_input_metric_spool_write(&second, limit, cmt_create());
    TEST_CHECK(ret == FLB_INPUT_INGRESS_BUSY);
    TEST_CHECK(second.file == NULL);
    flb_input_metric_spool_discard(&first);
    TEST_CHECK(ins.ingress_queue_pending_bytes == 0);

    ret = flb_input_metric_spool_write(&second, limit, cmt_create());
    TEST_ASSERT(ret == 0);
    ret = flb_input_ingress_queue_metric_spool(&ins, &second, limit);
    TEST_CHECK(ret == 0);
    TEST_CHECK(ins.ingress_queue_pending_bytes == limit);
    TEST_CHECK(ins.ingress_queue_pending_events == 1);
    flb_input_ingress_destroy(&ins);
    pthread_cond_destroy(&ins.ingress_queue_space_available);
    pthread_mutex_destroy(&ins.ingress_queue_lock);
}

TEST_LIST = {
    { "shutdown_drains_paused_ingress", test_shutdown_drains_paused_ingress },
    { "metric_spool_readback", test_metric_spool_readback },
    { "metric_spool_reservations", test_metric_spool_reservations },
    { "checked_pause_resume_result_and_metric",
      test_checked_pause_resume_result_and_metric },
    { "threaded_dispatch_failure_preserves_state",
      test_threaded_dispatch_failure_preserves_state },
    { "shutdown_pause_notification_is_opt_in",
      test_shutdown_pause_notification_is_opt_in },
    { 0 }
};
