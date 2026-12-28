/* Deterministic allocation failure tests for the engine release queue. */
#include <poll.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_input_ingest.h>
#include <fluent-bit/flb_input_metric.h>
#include <fluent-bit/flb_pipe.h>
#include <fluent-bit/flb_processor.h>
#include <fluent-bit/flb_scheduler.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_sds.h>
#include <cmetrics/cmetrics.h>
#include "flb_tests_internal.h"

static int fail_envelope;
static int fail_tag;
static int fail_frame;
static int appended;
static int fail_append_at;

void *__real_malloc(size_t size);

void *__wrap_malloc(size_t size)
{
    if (fail_frame && size == 4) {
        fail_frame = 0;
        return NULL;
    }
    return __real_malloc(size);
}

int flb_test_metrics_append_packed(struct flb_input_instance *ins, const char *buf, size_t size)
{
    (void) ins;
    TEST_CHECK(size == 4 && memcmp(buf, "test", 4) == 0);
    appended++;
    return appended == fail_append_at ? -1 : 0;
}

void *__real_calloc(size_t count, size_t size);
flb_sds_t __real_flb_sds_create_len(const char *str, int len);

void *__wrap_calloc(size_t count, size_t size)
{
    if (fail_envelope) {
        fail_envelope = 0;
        return NULL;
    }
    return __real_calloc(count, size);
}

flb_sds_t __wrap_flb_sds_create_len(const char *str, int len)
{
    if (fail_tag) {
        fail_tag = 0;
        return NULL;
    }
    return __real_flb_sds_create_len(str, len);
}

static void test_allocation_failure(void)
{
    struct flb_input_instance ins;
    void *buffer;
    void *original;
    int ret;
    int failure;

    memset(&ins, 0, sizeof(ins));
    pthread_mutex_init(&ins.ingress_queue_lock, NULL);
    pthread_cond_init(&ins.ingress_queue_space_available, NULL);
    mk_list_init(&ins.ingress_queue);
    ins.ingress_queue_enabled = FLB_TRUE;
    ins.ingress_queue_signal_pending = FLB_TRUE;
    buffer = flb_malloc(4);
    TEST_ASSERT(buffer != NULL);
    memcpy(buffer, "test", 4);
    original = buffer;
    for (failure = 0; failure < 2; failure++) {
        fail_envelope = failure == 0;
        fail_tag = failure == 1;
        ret = flb_input_ingress_try_resume_log(&ins, 1, "tag", 3, &buffer, 4, 1);
        TEST_CHECK(ret == -1);
        TEST_CHECK(fail_envelope == 0 && fail_tag == 0);
        TEST_CHECK(buffer == original);
        TEST_CHECK(memcmp(buffer, "test", 4) == 0);
        TEST_CHECK(ins.ingress_queue_pending_events == 0);
        TEST_CHECK(ins.ingress_queue_pending_bytes == 0);
    }
    ret = flb_input_ingress_try_resume_log(&ins, 1, "tag", 3, &buffer, 4, 1);
    TEST_CHECK(ret == 0);
    TEST_CHECK(buffer == NULL);
    flb_input_ingress_destroy(&ins);
    pthread_mutex_destroy(&ins.ingress_queue_lock);
    pthread_cond_destroy(&ins.ingress_queue_space_available);
}

static void test_metrics_ownership(void)
{
    struct flb_input_instance ins;
    struct cmt *context;
    struct cmt *original;
    struct cfl_list contexts;
    int ret;
    int failure;

    memset(&ins, 0, sizeof(ins));
    pthread_mutex_init(&ins.ingress_queue_lock, NULL);
    pthread_cond_init(&ins.ingress_queue_space_available, NULL);
    mk_list_init(&ins.ingress_queue);
    cfl_list_init(&contexts);
    ins.ingress_queue_enabled = FLB_TRUE;
    ins.ingress_queue_signal_pending = FLB_TRUE;
    context = cmt_create();
    TEST_ASSERT(context != NULL);
    original = context;
    cfl_list_add(&context->_head, &contexts);
    for (failure = 0; failure < 2; failure++) {
        fail_envelope = failure == 0;
        fail_tag = failure == 1;
        ret = flb_input_ingress_try_resume_metrics(&ins, 9, "tag", 3, &context, 8);
        TEST_CHECK(ret == -1);
        TEST_CHECK(context == original);
        TEST_CHECK(contexts.next == &context->_head && contexts.prev == &context->_head);
        TEST_CHECK(ins.ingress_queue_pending_events == 0);
    }
    ins.ingress_queue_byte_limit = 4;
    ret = flb_input_ingress_try_resume_metrics(&ins, 9, "tag", 3, &context, 8);
    TEST_CHECK(ret == FLB_INPUT_INGRESS_BUSY);
    TEST_CHECK(context == original);
    TEST_CHECK(contexts.next == &context->_head && contexts.prev == &context->_head);
    ins.ingress_queue_byte_limit = 0;
    ins.ingress_queue_enabled = FLB_FALSE;
    ret = flb_input_ingress_try_resume_metrics(&ins, 9, NULL, 0, &context, 8);
    TEST_CHECK(ret == -1);
    TEST_CHECK(context == original);
    ins.ingress_queue_enabled = FLB_TRUE;
    ret = flb_input_ingress_try_resume_metrics(&ins, 9, "tag", 3, &context, 8);
    TEST_CHECK(ret == 0);
    TEST_CHECK(context == NULL);
    TEST_CHECK(cfl_list_is_empty(&contexts));
    TEST_CHECK(ins.ingress_queue_pending_events == 1);
    TEST_CHECK(ins.ingress_queue_pending_bytes == 8);
    flb_input_ingress_destroy(&ins);
    pthread_mutex_destroy(&ins.ingress_queue_lock);
    pthread_cond_destroy(&ins.ingress_queue_space_available);
}

static void queue_test_frame(struct flb_input_instance *ins)
{
    struct flb_input_metric_spool spool = {0};
    size_t length = 4;

    spool.ins = ins;
    spool.file = tmpfile();
    TEST_ASSERT(spool.file != NULL);
    TEST_ASSERT(fwrite(&length, sizeof(length), 1, spool.file) == 1);
    TEST_ASSERT(fwrite("test", 1, length, spool.file) == length);
    spool.bytes = sizeof(length) + length;
    ins->ingress_queue_pending_bytes += spool.bytes;
    TEST_ASSERT(flb_input_ingress_queue_metric_spool(ins, &spool, length) == 0);
}

static void test_synchronous_frame_failure(void)
{
    struct flb_input_instance ins = {0};
    struct flb_input_metric_spool spool = {0};
    size_t length = 4;
    int i;

    pthread_mutex_init(&ins.ingress_queue_lock, NULL);
    pthread_cond_init(&ins.ingress_queue_space_available, NULL);
    ins.ingress_queue_enabled = FLB_TRUE;
    spool.ins = &ins;
    spool.file = tmpfile();
    TEST_ASSERT(spool.file != NULL);
    for (i = 0; i < 3; i++) {
        TEST_ASSERT(fwrite(&length, sizeof(length), 1, spool.file) == 1);
        TEST_ASSERT(fwrite("test", 1, length, spool.file) == length);
        spool.bytes += sizeof(length) + length;
    }
    ins.ingress_queue_pending_bytes = spool.bytes;

    /* A synchronous caller cannot leave a timer referencing its stack. */
    fail_frame = 1;
    appended = 0;
    TEST_CHECK(flb_input_metric_spool_append(&spool) == -1);
    TEST_CHECK(appended == 0);
    TEST_CHECK(spool.retry_timer == NULL);

    /* A failed second append must stop replay and release all three charges. */
    fail_append_at = 2;
    TEST_CHECK(flb_input_metric_spool_append(&spool) == -1);
    TEST_CHECK(appended == 2);
    TEST_CHECK(spool.bytes == 3 * (sizeof(length) + length));
    flb_input_metric_spool_discard(&spool);
    TEST_CHECK(ins.ingress_queue_pending_bytes == 0);
    TEST_CHECK(ins.ingress_queue_pending_events == 0);
    fail_append_at = 0;
    appended = 0;
    pthread_cond_destroy(&ins.ingress_queue_space_available);
    pthread_mutex_destroy(&ins.ingress_queue_lock);
}

static void test_frame_retry(void)
{
    struct flb_input_instance ins = {0};
    struct flb_config config = {0};
    struct flb_processor processor = {0};
    struct flb_sched sched = {0};
    struct flb_input_collector *collector;
    struct flb_sched_timer *timer;
    struct pollfd fd = {0};
    int attempt;

    flb_sched_ctx_init();
    sched.evl = mk_event_loop_create(16);
    TEST_ASSERT(sched.evl != NULL);
    sched.config = &config;
    mk_list_init(&sched.timers);
    flb_sched_ctx_set(&sched);
    config.evl = sched.evl;
    ins.config = &config;
    ins.processor = &processor;
    ins.mem_buf_status = FLB_INPUT_RUNNING;
    ins.storage_buf_status = FLB_INPUT_RUNNING;
#ifdef FLB_HAVE_METRICS
    ins.rate_gate_status = FLB_INPUT_RUNNING;
#endif
    mk_list_init(&ins.collectors);
    mk_list_init(&ins.ingress_queue);
    pthread_mutex_init(&ins.ingress_queue_lock, NULL);
    pthread_cond_init(&ins.ingress_queue_space_available, NULL);
    TEST_ASSERT(flb_input_ingress_enable(&ins) == 0);
    collector = mk_list_entry_first(&ins.collectors, struct flb_input_collector, _head);

    queue_test_frame(&ins);
    fd.events = POLLIN;
    for (attempt = 0; attempt < 3; attempt++) {
        fail_frame = 1;
        collector->cb_collect(&ins, &config, NULL);
        TEST_ASSERT(fail_frame == 0);
        TEST_CHECK(ins.ingress_queue_pending_bytes == sizeof(size_t) + 4);
        TEST_CHECK(ins.ingress_queue_pending_events == 1);
        TEST_CHECK(appended == 0);
        fd.fd = ins.ingress_queue_channels[0];
        TEST_CHECK(poll(&fd, 1, 0) == 0);
        TEST_ASSERT(mk_list_size(&sched.timers) == 1);
        timer = mk_list_entry_first(&sched.timers, struct flb_sched_timer, _head);
        fd.fd = timer->timer_fd;
        TEST_CHECK(poll(&fd, 1, 100) == 0);
        TEST_ASSERT(poll(&fd, 1, 3000) == 1);
        flb_sched_event_handler(&config, &timer->event);
        fd.fd = ins.ingress_queue_channels[0];
        TEST_CHECK(poll(&fd, 1, 0) == 1);
    }
    collector->cb_collect(&ins, &config, NULL);
    TEST_CHECK(appended == 1);
    TEST_CHECK(ins.ingress_queue_pending_events == 0);
    TEST_CHECK(ins.ingress_queue_pending_bytes == 0);

    /* Shutdown must cancel a pending callback before freeing its spool. */
    queue_test_frame(&ins);
    fail_frame = 1;
    collector->cb_collect(&ins, &config, NULL);
    TEST_ASSERT(mk_list_size(&sched.timers) == 1);
    flb_input_ingress_destroy(&ins);
    TEST_CHECK(mk_list_size(&sched.timers) == 0);
    TEST_CHECK(ins.ingress_queue_pending_bytes == 0);
    flb_pipe_destroy(ins.ingress_queue_channels);
    mk_list_del(&collector->_head);
    flb_free(collector);
    pthread_mutex_destroy(&ins.ingress_queue_lock);
    pthread_cond_destroy(&ins.ingress_queue_space_available);
    flb_sched_ctx_set(NULL);
    mk_event_loop_destroy(sched.evl);
}

TEST_LIST = {
    {"synchronous_frame_failure", test_synchronous_frame_failure},
    {"frame_retry", test_frame_retry},
    {"allocation_failure_preserves_payload", test_allocation_failure},
    {"metrics_ownership_and_allocation_failure", test_metrics_ownership},
    {NULL, NULL}
};
