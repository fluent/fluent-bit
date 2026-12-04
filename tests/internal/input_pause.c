/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_coro.h>
#include <fluent-bit/flb_engine.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_input_chunk.h>
#include <fluent-bit/flb_input_thread.h>
#include <fluent-bit/flb_network.h>
#include <fluent-bit/flb_pthread.h>
#include <fluent-bit/flb_scheduler.h>
#include <fluent-bit/flb_socket.h>
#include <fluent-bit/flb_storage.h>
#include <fluent-bit/flb_time.h>

#include <chunkio/chunkio.h>
#include <cmetrics/cmetrics.h>
#include <cmetrics/cmt_gauge.h>

#include <string.h>

#include "flb_tests_internal.h"

struct input_pause_test_context {
    pthread_mutex_t mu;
    int use_mutex;
    int pause_calls;
    int resume_calls;
    int fail_next_resume;
    int hold_resume_failure;
    int result;
};

static int checked_init(struct flb_input_instance *ins,
                        struct flb_config *config,
                        void *data)
{
    (void) config;

    flb_input_set_context(ins, data);

    return 0;
}

static int checked_pause(void *data, struct flb_config *config)
{
    int ret;
    struct input_pause_test_context *context;

    (void) config;

    context = data;
    if (context->use_mutex == FLB_TRUE) {
        pthread_mutex_lock(&context->mu);
    }

    context->pause_calls++;
    ret = context->result;

    if (context->use_mutex == FLB_TRUE) {
        pthread_mutex_unlock(&context->mu);
    }

    return ret;
}

static int checked_resume(void *data, struct flb_config *config)
{
    int ret;
    struct input_pause_test_context *context;

    (void) config;

    context = data;
    if (context->use_mutex == FLB_TRUE) {
        pthread_mutex_lock(&context->mu);
    }

    context->resume_calls++;
    if (context->hold_resume_failure == FLB_TRUE) {
        ret = -1;
    }
    else if (context->fail_next_resume > 0) {
        context->fail_next_resume--;
        ret = -1;
    }
    else {
        ret = context->result;
    }

    if (context->use_mutex == FLB_TRUE) {
        pthread_mutex_unlock(&context->mu);
    }

    return ret;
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

static void test_set_limits_preserves_paused_status_on_resume_failure()
{
    int ret;
    struct cio_ctx *cio;
    struct cio_options opts;
    struct cio_stream *stream;
    struct flb_config config;
    struct flb_input_plugin plugin;
    struct flb_input_instance instance;
    struct flb_storage_input storage;
    struct input_pause_test_context context;

    memset(&config, 0, sizeof(config));
    memset(&plugin, 0, sizeof(plugin));
    memset(&instance, 0, sizeof(instance));
    memset(&storage, 0, sizeof(storage));
    memset(&context, 0, sizeof(context));

    cio_options_init(&opts);
    cio = cio_create(&opts);
    if (!TEST_CHECK(cio != NULL)) {
        return;
    }
    cio_set_max_chunks_up(cio, 128);

    stream = cio_stream_create(cio, "pause_retry.0", CIO_STORE_MEM);
    if (!TEST_CHECK(stream != NULL)) {
        cio_destroy(cio);
        return;
    }

    config.is_running = FLB_TRUE;
    config.is_ingestion_active = FLB_TRUE;

    plugin.cb_pause_checked = checked_pause;
    plugin.cb_resume_checked = checked_resume;

    storage.type = FLB_STORAGE_MEM;
    storage.cio = cio;
    storage.stream = stream;

    instance.p = &plugin;
    instance.context = &context;
    instance.config = &config;
    instance.storage = &storage;
    instance.mem_buf_limit = 1024;
    instance.mem_buf_status = FLB_INPUT_PAUSED;
    instance.storage_buf_status = FLB_INPUT_RUNNING;
#ifdef FLB_HAVE_METRICS
    instance.rate_gate_status = FLB_INPUT_RUNNING;
#endif
    strncpy(instance.name, "pause_retry.0", sizeof(instance.name) - 1);

    ret = input_pause_test_metrics_init(&instance);
    if (!TEST_CHECK(ret == 0)) {
        cio_destroy(cio);
        return;
    }

    ret = cmt_gauge_set(instance.cmt_ingestion_paused, 0, 1, 1,
                        (char *[]) {instance.name});
    TEST_CHECK(ret == 0);

    /*
     * 1) Memory buffer resume fails -> mem_buf_status must stay PAUSED so the
     * next flb_input_chunk_set_limits() retries instead of stranding the input.
     */
    context.result = -1;
    flb_input_chunk_set_limits(&instance);
    TEST_CHECK(context.resume_calls == 1);
    TEST_CHECK(instance.mem_buf_status == FLB_INPUT_PAUSED);
    TEST_CHECK(input_pause_test_metric_value(&instance) == 1);

    context.result = 0;
    flb_input_chunk_set_limits(&instance);
    TEST_CHECK(context.resume_calls == 2);
    TEST_CHECK(instance.mem_buf_status == FLB_INPUT_RUNNING);
    TEST_CHECK(input_pause_test_metric_value(&instance) == 0);

    /*
     * 2) Storage overlimit resume fails -> storage_buf_status must stay PAUSED
     * and recover on the next flb_input_chunk_set_limits() call.
     */
    storage.type = FLB_STORAGE_FS;
    instance.storage_pause_on_chunks_overlimit = FLB_TRUE;
    instance.storage_buf_status = FLB_INPUT_PAUSED;
    ret = cmt_gauge_set(instance.cmt_ingestion_paused, 0, 1, 1,
                        (char *[]) {instance.name});
    TEST_CHECK(ret == 0);

    context.result = -1;
    flb_input_chunk_set_limits(&instance);
    TEST_CHECK(context.resume_calls == 3);
    TEST_CHECK(instance.storage_buf_status == FLB_INPUT_PAUSED);
    TEST_CHECK(input_pause_test_metric_value(&instance) == 1);

    context.result = 0;
    flb_input_chunk_set_limits(&instance);
    TEST_CHECK(context.resume_calls == 4);
    TEST_CHECK(instance.storage_buf_status == FLB_INPUT_RUNNING);
    TEST_CHECK(input_pause_test_metric_value(&instance) == 0);

    input_pause_test_metrics_destroy(&instance);
    cio_destroy(cio);
}

static void test_threaded_worker_retries_failed_resume()
{
    int ret;
    int waited_ms;
    int pause_calls;
    int resume_calls;
    struct flb_config *config;
    struct flb_input_plugin plugin;
    struct flb_input_instance *ins;
    struct input_pause_test_context context;
#ifdef FLB_SYSTEM_WINDOWS
    WSADATA wsa_data;

    TEST_CHECK(WSAStartup(MAKEWORD(2, 2), &wsa_data) == 0);
#endif

    flb_coro_init();
    flb_engine_evl_init();
    flb_sched_ctx_init();
    flb_net_dns_ctx_init();
    flb_net_lib_init();

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    config->is_running = FLB_TRUE;
    config->is_ingestion_active = FLB_TRUE;

    memset(&plugin, 0, sizeof(plugin));
    plugin.type = FLB_INPUT_PLUGIN_CORE;
    plugin.name = "pause_thread_retry";
    plugin.description = "Threaded pause/resume retry test plugin";
    plugin.cb_init = checked_init;
    plugin.cb_pause_checked = checked_pause;
    plugin.cb_resume_checked = checked_resume;
    mk_list_add(&plugin._head, &config->in_plugins);

    memset(&context, 0, sizeof(context));
    pthread_mutex_init(&context.mu, NULL);
    context.use_mutex = FLB_TRUE;
    context.result = 0;

    ins = flb_input_new(config, "pause_thread_retry", &context, FLB_TRUE);
    if (!TEST_CHECK(ins != NULL)) {
        mk_list_del(&plugin._head);
        pthread_mutex_destroy(&context.mu);
        flb_config_exit(config);
        return;
    }

    ins->is_threaded = FLB_TRUE;
    if (ins->cmt == NULL) {
        ret = input_pause_test_metrics_init(ins);
        TEST_CHECK(ret == 0);
    }

    ret = flb_input_thread_instance_init(config, ins);
    if (!TEST_CHECK(ret == 0)) {
        flb_input_instance_destroy(ins);
        mk_list_del(&plugin._head);
        pthread_mutex_destroy(&context.mu);
        flb_config_exit(config);
        return;
    }

    ret = flb_input_thread_collectors_signal_start(ins);
    TEST_CHECK(ret == 0);

    ret = flb_input_pause(ins);
    TEST_CHECK(ret == 0);

    waited_ms = 0;
    pause_calls = 0;
    while (waited_ms < 1000) {
        pthread_mutex_lock(&context.mu);
        pause_calls = context.pause_calls;
        pthread_mutex_unlock(&context.mu);
        if (pause_calls >= 1 && input_pause_test_metric_value(ins) == 1) {
            break;
        }
        flb_time_msleep(20);
        waited_ms += 20;
    }
    TEST_CHECK(pause_calls == 1);
    TEST_CHECK(input_pause_test_metric_value(ins) == 1);

    /*
     * Hold resume failure until the test observes the initial failed attempt
     * (preventing a race if the periodic worker timer fires immediately after
     * flb_input_resume), then release the gate and verify retry recovery.
     */
    pthread_mutex_lock(&context.mu);
    context.hold_resume_failure = FLB_TRUE;
    pthread_mutex_unlock(&context.mu);

    ret = flb_input_resume(ins);
    TEST_CHECK(ret == 0);

    waited_ms = 0;
    resume_calls = 0;
    while (waited_ms < 1000) {
        pthread_mutex_lock(&context.mu);
        resume_calls = context.resume_calls;
        pthread_mutex_unlock(&context.mu);
        if (resume_calls >= 1) {
            break;
        }
        flb_time_msleep(20);
        waited_ms += 20;
    }
    TEST_CHECK(resume_calls >= 1);
    TEST_CHECK(input_pause_test_metric_value(ins) == 1);

    pthread_mutex_lock(&context.mu);
    pause_calls = context.resume_calls;
    context.hold_resume_failure = FLB_FALSE;
    pthread_mutex_unlock(&context.mu);

    waited_ms = 0;
    while (waited_ms < 3500) {
        pthread_mutex_lock(&context.mu);
        resume_calls = context.resume_calls;
        pthread_mutex_unlock(&context.mu);
        if (resume_calls > pause_calls &&
            input_pause_test_metric_value(ins) == 0) {
            break;
        }
        flb_time_msleep(50);
        waited_ms += 50;
    }
    TEST_CHECK(resume_calls > pause_calls);
    TEST_CHECK(input_pause_test_metric_value(ins) == 0);

    flb_input_thread_instance_exit(ins);
    flb_input_instance_destroy(ins);
    mk_list_del(&plugin._head);
    pthread_mutex_destroy(&context.mu);
    flb_config_exit(config);
}

TEST_LIST = {
    { "checked_pause_resume_result_and_metric",
      test_checked_pause_resume_result_and_metric },
    { "threaded_dispatch_failure_preserves_state",
      test_threaded_dispatch_failure_preserves_state },
    { "shutdown_pause_notification_is_opt_in",
      test_shutdown_pause_notification_is_opt_in },
    { "set_limits_preserves_paused_status_on_resume_failure",
      test_set_limits_preserves_paused_status_on_resume_failure },
    { "threaded_worker_retries_failed_resume",
      test_threaded_worker_retries_failed_resume },
    { 0 }
};
