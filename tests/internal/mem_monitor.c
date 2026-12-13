/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_input_thread.h>
#include <fluent-bit/flb_scheduler.h>
#include <fluent-bit/flb_storage.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_mem_monitor.h>
#include <ctraces/ctraces.h>
#include <cprofiles/cprofiles.h>

#include <stdio.h>
#include <string.h>

#ifdef __linux__
#include <unistd.h>
#include <sys/stat.h>
#endif

#include "flb_tests_internal.h"

#define MB(x) ((uint64_t) (x) * 1000 * 1000)

struct test_context {
    struct flb_config *config;
    struct flb_input_instance *in_local;    /* not a network server */
    struct flb_input_instance *in_server;   /* network server */
    struct flb_mem_monitor *mm;
    uint64_t usage;
    int usage_error;
    int reclaim_calls;
    int reclaim_ret;
    uint64_t reclaim_release;
};

static int cb_test_usage(struct flb_mem_monitor *mm, uint64_t *usage)
{
    struct test_context *ctx = mm->cb_data;

    if (ctx->usage_error) {
        return -1;
    }
    *usage = ctx->usage;
    return 0;
}

static int cb_test_reclaim(struct flb_mem_monitor *mm)
{
    struct test_context *ctx = mm->cb_data;

    ctx->reclaim_calls++;
    if (ctx->reclaim_ret == 0 && ctx->usage >= ctx->reclaim_release) {
        ctx->usage -= ctx->reclaim_release;
    }

    return ctx->reclaim_ret;
}

static int test_context_init(struct test_context *ctx, const char *limit)
{
#ifdef FLB_SYSTEM_WINDOWS
    WSADATA wsa_data;

    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        return -1;
    }
#endif

    memset(ctx, 0, sizeof(struct test_context));
    ctx->reclaim_ret = -1;

    ctx->config = flb_config_init();
    if (ctx->config == NULL) {
        return -1;
    }

    ctx->config->evl = mk_event_loop_create(8);
    if (ctx->config->evl == NULL) {
        flb_config_exit(ctx->config);
        return -1;
    }

    ctx->config->sched = flb_sched_create(ctx->config, ctx->config->evl);
    if (ctx->config->sched == NULL) {
        flb_config_exit(ctx->config);
        return -1;
    }

    ctx->in_local = flb_input_new(ctx->config, "dummy", NULL, FLB_FALSE);
    ctx->in_server = flb_input_new(ctx->config, "tcp", NULL, FLB_FALSE);
    if (ctx->in_local == NULL || ctx->in_server == NULL) {
        flb_input_exit_all(ctx->config);
        flb_config_exit(ctx->config);
        return -1;
    }

    if (limit != NULL) {
        ctx->config->mem_limit = flb_strdup(limit);
    }
    ctx->config->is_running = FLB_TRUE;
    ctx->config->is_ingestion_active = FLB_TRUE;

    ctx->mm = flb_mem_monitor_create(ctx->config);
    if (ctx->mm == NULL) {
        flb_input_exit_all(ctx->config);
        flb_config_exit(ctx->config);
        return -1;
    }

    /* drive the monitor with a known usage value */
    ctx->mm->cb_usage = cb_test_usage;
    ctx->mm->cb_reclaim = cb_test_reclaim;
    ctx->mm->cb_data = ctx;

    return 0;
}

static void test_context_destroy(struct test_context *ctx)
{
    flb_input_exit_all(ctx->config);
    flb_storage_destroy(ctx->config);
    flb_mem_monitor_destroy(ctx->mm);
    flb_config_exit(ctx->config);
#ifdef FLB_SYSTEM_WINDOWS
    WSACleanup();
#endif
}

static void test_parse_size()
{
    int ret;
    uint64_t out;

    ret = flb_mem_monitor_parse_size("512M", 0, &out);
    TEST_CHECK(ret == 0);
    TEST_CHECK(out == MB(512));

    ret = flb_mem_monitor_parse_size("1024", 0, &out);
    TEST_CHECK(ret == 0);
    TEST_CHECK(out == 1024);

    ret = flb_mem_monitor_parse_size("80%", MB(1000), &out);
    TEST_CHECK(ret == 0);
    TEST_CHECK(out == MB(800));

    ret = flb_mem_monitor_parse_size("12.5 % ", MB(1000), &out);
    TEST_CHECK(ret == 0);
    TEST_CHECK(out == MB(125));

    ret = flb_mem_monitor_parse_size("100%", MB(1000), &out);
    TEST_CHECK(ret == 0);
    TEST_CHECK(out == MB(1000));

    /* a percentage needs a known total */
    TEST_CHECK(flb_mem_monitor_parse_size("80%", 0, &out) == -1);

    TEST_CHECK(flb_mem_monitor_parse_size("0%", MB(1000), &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("-5%", MB(1000), &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("101%", MB(1000), &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("%", MB(1000), &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("abc%", MB(1000), &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("10x%", MB(1000), &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("", 0, &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("  ", 0, &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("0", 0, &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("abc", 0, &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("512000000oops1", 0, &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("9223372036854775808", 0, &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("infM", 0, &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("0x10", 0, &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("0.1", 0, &out) == -1);
    TEST_CHECK(flb_mem_monitor_parse_size("1.5 kB ", 0, &out) == 0);
    TEST_CHECK(out == 1500);
    TEST_CHECK(flb_mem_monitor_parse_size("57%", 100, &out) == 0);
    TEST_CHECK(out == 57);
    TEST_CHECK(flb_mem_monitor_parse_size("100%", UINT64_MAX, &out) == 0);
    TEST_CHECK(out == UINT64_MAX);
    TEST_CHECK(flb_mem_monitor_parse_size(NULL, 0, &out) == -1);
}

static void test_set_limits()
{
    int ret;
    struct flb_mem_monitor mm;

    memset(&mm, 0, sizeof(mm));

    ret = flb_mem_monitor_set_limits(&mm, MB(1000), MB(200));
    TEST_CHECK(ret == 0);
    TEST_CHECK(mm.threshold_reclaim == MB(700));
    TEST_CHECK(mm.threshold_throttle == MB(800));
    TEST_CHECK(mm.threshold_refuse == MB(950));
    TEST_CHECK(mm.hysteresis == MB(50));

    /* the reserve can take up to half of the limit */
    TEST_CHECK(flb_mem_monitor_set_limits(&mm, MB(1000), MB(500)) == 0);
    TEST_CHECK(mm.threshold_reclaim == MB(250));

    TEST_CHECK(flb_mem_monitor_set_limits(&mm, MB(1000), MB(501)) == -1);
    TEST_CHECK(flb_mem_monitor_set_limits(&mm, MB(1000), 0) == -1);
    TEST_CHECK(flb_mem_monitor_set_limits(&mm, 0, MB(1)) == -1);
    TEST_CHECK(flb_mem_monitor_set_limits(&mm, UINT64_MAX, UINT64_MAX / 2 + 1) == -1);
    TEST_CHECK(flb_mem_monitor_set_limits(&mm, UINT64_MAX, 100) == 0);
    TEST_CHECK(flb_mem_monitor_state_next(&mm, FLB_MEM_MONITOR_REFUSE, UINT64_MAX - 50) ==
               FLB_MEM_MONITOR_REFUSE);
}

static void test_state_next()
{
    int state;
    struct flb_mem_monitor mm;

    memset(&mm, 0, sizeof(mm));

    /* reclaim >= 700, throttle >= 800, refuse >= 950, hysteresis 50 */
    flb_mem_monitor_set_limits(&mm, MB(1000), MB(200));

    state = FLB_MEM_MONITOR_NORMAL;

    state = flb_mem_monitor_state_next(&mm, state, MB(699));
    TEST_CHECK(state == FLB_MEM_MONITOR_NORMAL);

    state = flb_mem_monitor_state_next(&mm, state, MB(700));
    TEST_CHECK(state == FLB_MEM_MONITOR_RECLAIM);

    state = flb_mem_monitor_state_next(&mm, state, MB(800));
    TEST_CHECK(state == FLB_MEM_MONITOR_THROTTLE);

    /* within the hysteresis margin: no change */
    state = flb_mem_monitor_state_next(&mm, state, MB(751));
    TEST_CHECK(state == FLB_MEM_MONITOR_THROTTLE);

    state = flb_mem_monitor_state_next(&mm, state, MB(749));
    TEST_CHECK(state == FLB_MEM_MONITOR_RECLAIM);

    state = flb_mem_monitor_state_next(&mm, state, MB(651));
    TEST_CHECK(state == FLB_MEM_MONITOR_RECLAIM);

    state = flb_mem_monitor_state_next(&mm, state, MB(649));
    TEST_CHECK(state == FLB_MEM_MONITOR_NORMAL);

    /* escalation can skip states */
    state = flb_mem_monitor_state_next(&mm, state, MB(2000));
    TEST_CHECK(state == FLB_MEM_MONITOR_REFUSE);

    state = flb_mem_monitor_state_next(&mm, state, MB(901));
    TEST_CHECK(state == FLB_MEM_MONITOR_REFUSE);

    state = flb_mem_monitor_state_next(&mm, state, MB(899));
    TEST_CHECK(state == FLB_MEM_MONITOR_THROTTLE);

    /* a large drop goes down several states at once */
    state = FLB_MEM_MONITOR_REFUSE;
    state = flb_mem_monitor_state_next(&mm, state, MB(100));
    TEST_CHECK(state == FLB_MEM_MONITOR_NORMAL);

    /* but never below the state the usage belongs to */
    state = FLB_MEM_MONITOR_REFUSE;
    state = flb_mem_monitor_state_next(&mm, state, MB(710));
    TEST_CHECK(state == FLB_MEM_MONITOR_RECLAIM);
}

static void test_disabled_without_limit()
{
    int ret;
    struct test_context ctx;

    ret = test_context_init(&ctx, NULL);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        return;
    }

    TEST_CHECK(ctx.mm->enabled == FLB_FALSE);

    ctx.usage = MB(100000);
    ret = flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ret == 0);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_NORMAL);
    TEST_CHECK(flb_input_paused(ctx.in_local) == FLB_FALSE);
    TEST_CHECK(flb_input_paused(ctx.in_server) == FLB_FALSE);

    /* nothing gets scheduled when there is no limit */
    TEST_CHECK(flb_mem_monitor_start(ctx.mm) == 0);
    TEST_CHECK(ctx.mm->timer == NULL);

    test_context_destroy(&ctx);
}

static void test_invalid_config()
{
    size_t i;
    struct flb_config *config;
    const char *invalid_intervals[] = {"inf", "nan", "0.5junk", "2147484", "0", "-1", "0x1"};

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (config == NULL) {
        return;
    }

    config->mem_spike_reserve = flb_strdup("50.1%");
    TEST_CHECK(flb_mem_monitor_config_validate(config) == -1);
    config->mem_limit = flb_strdup("100");
    TEST_CHECK(flb_mem_monitor_config_validate(config) == -1);
    flb_free(config->mem_spike_reserve);
    config->mem_spike_reserve = NULL;
    flb_free(config->mem_limit);
    config->mem_limit = flb_strdup("not-a-size");
    TEST_CHECK(flb_mem_monitor_create(config) == NULL);
    TEST_CHECK(flb_mem_monitor_config_validate(config) == -1);

    flb_free(config->mem_limit);
    config->mem_limit = flb_strdup("100M");
    config->mem_spike_reserve = flb_strdup("90%");
    TEST_CHECK(flb_mem_monitor_create(config) == NULL);
    TEST_CHECK(flb_mem_monitor_config_validate(config) == -1);
    flb_free(config->mem_spike_reserve);
    config->mem_spike_reserve = NULL;

    for (i = 0; i < sizeof(invalid_intervals) / sizeof(invalid_intervals[0]); i++) {
        config->mem_check_interval = flb_strdup(invalid_intervals[i]);
        TEST_CHECK(flb_mem_monitor_config_validate(config) == -1);
        flb_free(config->mem_check_interval);
        config->mem_check_interval = NULL;
    }
    config->mem_check_interval = flb_strdup("0.001");
    TEST_CHECK(flb_mem_monitor_config_validate(config) == 0);

    flb_config_exit(config);
}

static void test_inputs_pause_resume()
{
    int ret;
    struct test_context ctx;

    /* reclaim >= 700M, throttle >= 800M, refuse >= 950M */
    ret = test_context_init(&ctx, "1000M");
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        return;
    }

#ifndef __linux__
    /* enforcement needs a platform sampler, enable it by hand elsewhere */
    ctx.mm->enabled = FLB_TRUE;
    flb_mem_monitor_set_limits(ctx.mm, MB(1000), MB(200));
#endif
    TEST_CHECK(ctx.mm->enabled == FLB_TRUE);
    TEST_CHECK(ctx.mm->limit == MB(1000));
    TEST_CHECK((ctx.in_server->p->flags & FLB_INPUT_NET_SERVER) != 0);
    TEST_CHECK((ctx.in_local->p->flags & FLB_INPUT_NET_SERVER) == 0);

    ctx.usage = MB(100);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_NORMAL);
    TEST_CHECK(ctx.mm->paused_inputs == 0);
    TEST_CHECK(ctx.reclaim_calls == 0);

    /* reclaim: nobody is paused */
    ctx.usage = MB(720);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_RECLAIM);
    TEST_CHECK(ctx.reclaim_calls == 1);
    TEST_CHECK(flb_input_paused(ctx.in_local) == FLB_FALSE);
    TEST_CHECK(flb_input_paused(ctx.in_server) == FLB_FALSE);

    /* throttle: only the input that is not a network server is paused */
    ctx.usage = MB(820);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_THROTTLE);
    TEST_CHECK(flb_input_memory_paused(ctx.in_local));
    TEST_CHECK(flb_input_buf_paused(ctx.in_local) == FLB_TRUE);
    TEST_CHECK(flb_input_paused(ctx.in_server) == FLB_FALSE);
    TEST_CHECK(ctx.mm->paused_inputs == 1);

    /* refuse: everything is paused */
    ctx.usage = MB(960);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_REFUSE);
    TEST_CHECK(flb_input_paused(ctx.in_local) == FLB_TRUE);
    TEST_CHECK(flb_input_paused(ctx.in_server) == FLB_TRUE);
    TEST_CHECK(ctx.mm->paused_inputs == 2);

    /* back to throttle: the network server is resumed first */
    ctx.usage = MB(850);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_THROTTLE);
    TEST_CHECK(flb_input_paused(ctx.in_local) == FLB_TRUE);
    TEST_CHECK(flb_input_paused(ctx.in_server) == FLB_FALSE);

    ctx.usage = MB(100);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_NORMAL);
    TEST_CHECK(flb_input_paused(ctx.in_local) == FLB_FALSE);
    TEST_CHECK(flb_input_paused(ctx.in_server) == FLB_FALSE);
    TEST_CHECK(ctx.mm->paused_inputs == 0);

    test_context_destroy(&ctx);
}

/* an input paused by its own buffer limit must not be resumed by the monitor */
static void test_other_pause_reasons_are_kept()
{
    int ret;
    struct test_context ctx;

    ret = test_context_init(&ctx, "1000M");
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        return;
    }

#ifndef __linux__
    ctx.mm->enabled = FLB_TRUE;
    flb_mem_monitor_set_limits(ctx.mm, MB(1000), MB(200));
#endif

    ctx.in_local->mem_buf_status = FLB_INPUT_PAUSED;

    ctx.usage = MB(990);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(flb_input_memory_paused(ctx.in_local));

    ctx.usage = MB(100);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(!flb_input_memory_paused(ctx.in_local));
    TEST_CHECK(ctx.in_local->mem_buf_status == FLB_INPUT_PAUSED);
    TEST_CHECK(flb_input_paused(ctx.in_local) == FLB_TRUE);

    ctx.in_local->mem_buf_status = FLB_INPUT_RUNNING;
    cfl_atomic_store(&ctx.in_local->emitter_pauses, 2);
    ctx.usage = MB(850);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(flb_input_memory_paused(ctx.in_local));
    cfl_atomic_store(&ctx.in_local->emitter_pauses, 1);
    ctx.usage = MB(100);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(!flb_input_memory_paused(ctx.in_local));
    TEST_CHECK(flb_input_paused(ctx.in_local));
    cfl_atomic_store(&ctx.in_local->emitter_pauses, 0);

    /* the monitor does nothing once the service is stopping */
    ctx.config->is_ingestion_active = FLB_FALSE;
    ctx.usage = MB(990);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_NORMAL);
    TEST_CHECK(flb_input_paused(ctx.in_local) == FLB_FALSE);

    test_context_destroy(&ctx);
}

struct transition_counts {
    int pause;
    int resume;
};

static int fail_first_pause(void *data, struct flb_config *config)
{
    struct transition_counts *counts = data;

    (void) config;
    return ++counts->pause == 1 ? -1 : 0;
}

static int fail_first_resume(void *data, struct flb_config *config)
{
    struct transition_counts *counts = data;

    (void) config;
    return ++counts->resume == 1 ? -1 : 0;
}

static void test_pause_transition_retries()
{
    struct test_context ctx;
    struct flb_input_plugin *original;
    struct flb_input_plugin plugin;
    struct transition_counts counts = {0};

    if (!TEST_CHECK(test_context_init(&ctx, "1000M") == 0)) {
        return;
    }
    ctx.mm->enabled = FLB_TRUE;
    flb_mem_monitor_set_limits(ctx.mm, MB(1000), MB(200));
    original = ctx.in_local->p;
    plugin = *original;
    plugin.cb_pause_checked = fail_first_pause;
    plugin.cb_resume_checked = fail_first_resume;
    ctx.in_local->p = &plugin;
    ctx.in_local->context = &counts;

    ctx.usage = MB(850);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(flb_input_memory_paused(ctx.in_local));
    TEST_CHECK(counts.pause == 1);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(counts.pause == 2);

    /* A plugin requesting resume cannot clear the monitor's pause. */
    flb_input_resume(ctx.in_local);
    TEST_CHECK(counts.resume == 0);

    ctx.usage = MB(500);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(counts.resume == 1);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(counts.resume == 2);
    TEST_CHECK(!flb_input_memory_paused(ctx.in_local));

    ctx.in_local->p = original;
    ctx.in_local->context = NULL;
    test_context_destroy(&ctx);
}

static void *try_concurrent_enqueue(void *data)
{
    int ret;
    const char record[] = "\x92\x01\x81\xa1x\x01";
    struct flb_input_instance *ins = data;

    ret = flb_input_chunk_ring_buffer_enqueue_log_routing(
              ins, FLB_INPUT_LOGS, 1, "memory", 6, record, sizeof(record) - 1);
    return ret == -1 ? NULL : ins;
}

static void test_queued_logs_drain_during_pause(void)
{
    const char record[] = "\x92\x01\x81\xa1x\x01";
    struct test_context ctx;
    struct flb_input_chunk *chunk;
    struct flb_input_instance *previous;
    pthread_t worker;
    void *result = NULL;

    if (!TEST_CHECK(test_context_init(&ctx, "1000M") == 0)) {
        return;
    }
    ctx.mm->enabled = FLB_TRUE;
    flb_mem_monitor_set_limits(ctx.mm, MB(1000), MB(200));
    if (!TEST_CHECK(flb_storage_create(ctx.config) == 0) ||
        !TEST_CHECK(flb_input_instance_init(ctx.in_local, ctx.config) == 0)) {
        test_context_destroy(&ctx);
        return;
    }
    ctx.in_local->routable = FLB_TRUE;
    if (!TEST_CHECK(ctx.in_local->rb != NULL)) {
        test_context_destroy(&ctx);
        return;
    }
    TEST_CHECK(flb_input_chunk_ring_buffer_enqueue_log_routing(
                   ctx.in_local, FLB_INPUT_LOGS, 1, "memory", 6,
                   record, sizeof(record) - 1) == 0);

    ctx.usage = MB(850);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(flb_input_memory_paused(ctx.in_local));
    TEST_CHECK(flb_input_chunk_ring_buffer_enqueue_log_routing(
                   ctx.in_local, FLB_INPUT_LOGS, 1, "memory", 6,
                   record, sizeof(record) - 1) == -1);

    flb_input_chunk_ring_buffer_collector(ctx.config, NULL);
    if (TEST_CHECK(mk_list_size(&ctx.in_local->chunks) == 1)) {
        chunk = mk_list_entry_first(&ctx.in_local->chunks, struct flb_input_chunk, _head);
        TEST_CHECK(cio_chunk_get_content_size(chunk->chunk) == sizeof(record) - 1);
    }
    /* A collector that already advanced its source may finish its batch. */
    previous = flb_input_batch_set(ctx.in_local);
    if (TEST_CHECK(pthread_create(&worker, NULL, try_concurrent_enqueue, ctx.in_local) == 0)) {
        TEST_CHECK(pthread_join(worker, &result) == 0);
        TEST_CHECK(result == NULL);
    }
    TEST_CHECK(flb_input_chunk_ring_buffer_enqueue_log_routing(
                   ctx.in_local, FLB_INPUT_LOGS, 1, "memory", 6,
                   record, sizeof(record) - 1) == 0);
    flb_input_batch_set(previous);
    flb_input_chunk_ring_buffer_collector(ctx.config, NULL);
    if (TEST_CHECK(mk_list_size(&ctx.in_local->chunks) == 1)) {
        chunk = mk_list_entry_first(&ctx.in_local->chunks, struct flb_input_chunk, _head);
        TEST_CHECK(cio_chunk_get_content_size(chunk->chunk) == 2 * (sizeof(record) - 1));
    }
    ctx.usage = MB(500);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(!flb_input_memory_paused(ctx.in_local));
    TEST_CHECK(flb_input_chunk_ring_buffer_enqueue_log_routing(
                   ctx.in_local, FLB_INPUT_LOGS, 1, "memory", 6,
                   record, sizeof(record) - 1) == 0);
    flb_input_chunk_ring_buffer_cleanup(ctx.in_local);

    test_context_destroy(&ctx);
}

static void test_initial_check_and_sampling_failure(void)
{
    struct test_context ctx;
    struct flb_sched_timer *timer;

    if (!TEST_CHECK(test_context_init(&ctx, "1000M") == 0)) {
        return;
    }
    ctx.mm->enabled = FLB_TRUE;
    ctx.usage = MB(980);
    TEST_CHECK(flb_mem_monitor_start(ctx.mm) == 0);
    timer = ctx.mm->timer;
    TEST_CHECK(timer != NULL);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_REFUSE);
    TEST_CHECK(ctx.mm->paused_inputs == 2);
    TEST_CHECK(flb_mem_monitor_start(ctx.mm) == 0);
    TEST_CHECK(timer == ctx.mm->timer);
    TEST_CHECK(flb_input_collectors_start(ctx.config) == 0);
    TEST_CHECK(cfl_atomic_load(&ctx.in_local->mem_monitor_transition) == FLB_INPUT_MEMORY_PAUSED);

    /* A failed sample cannot release pressure or cause another reclaim. */
    ctx.usage = MB(100);
    ctx.usage_error = FLB_TRUE;
    TEST_CHECK(flb_mem_monitor_check(ctx.mm) == -1);
    TEST_CHECK(ctx.mm->sample_errors == 1);
    TEST_CHECK(ctx.mm->usage == MB(980));
    TEST_CHECK(ctx.mm->paused_inputs == 2);
    TEST_CHECK(ctx.reclaim_calls == 1);
#ifdef FLB_HAVE_METRICS
    TEST_CHECK(ctx.mm->snapshot.sample_errors == 1);
    TEST_CHECK(ctx.mm->snapshot.usage == MB(980));
    TEST_CHECK(ctx.mm->snapshot.paused_inputs == 2);
#endif
    ctx.usage_error = FLB_FALSE;
    ctx.config->is_shutting_down = FLB_TRUE;
    TEST_CHECK(flb_mem_monitor_check(ctx.mm) == 0);
    TEST_CHECK(ctx.mm->paused_inputs == 2);
    ctx.config->is_shutting_down = FLB_FALSE;
    TEST_CHECK(flb_mem_monitor_check(ctx.mm) == 0);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_NORMAL);
    TEST_CHECK(ctx.mm->paused_inputs == 0);
    TEST_CHECK(ctx.mm->sample_failed == FLB_FALSE);
    TEST_CHECK(ctx.mm->sample_errors == 1);
    test_context_destroy(&ctx);
}

static void test_sustained_recovery(void)
{
    struct test_context ctx;

    if (!TEST_CHECK(test_context_init(&ctx, "1000M") == 0)) {
        return;
    }
    ctx.mm->enabled = FLB_TRUE;
    ctx.usage = MB(980);
    flb_mem_monitor_check(ctx.mm);
    ctx.usage = MB(940);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_REFUSE);
    TEST_CHECK(ctx.mm->recovery_since > 0);

    ctx.usage = MB(950);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.mm->recovery_since == 0);
    ctx.usage = MB(940);
    flb_mem_monitor_check(ctx.mm);
    ctx.mm->recovery_since -= FLB_MEM_MONITOR_RECOVERY_INTERVAL;
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_THROTTLE);
    TEST_CHECK(ctx.mm->paused_inputs == 1);

    ctx.usage = MB(780);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_THROTTLE);
    ctx.usage_error = FLB_TRUE;
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.mm->recovery_since == 0);
    ctx.usage_error = FLB_FALSE;
    flb_mem_monitor_check(ctx.mm);
    ctx.mm->recovery_since -= FLB_MEM_MONITOR_RECOVERY_INTERVAL;
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_RECLAIM);
    TEST_CHECK(ctx.mm->paused_inputs == 0);
    test_context_destroy(&ctx);
}

static void test_threaded_gate_reversal(void)
{
    struct test_context ctx;
    struct flb_input_instance *ins;
    struct flb_input_plugin plugin;
    struct flb_input_plugin *original;
    struct transition_counts counts = {1, 1};
    uint64_t pending;

    if (!TEST_CHECK(test_context_init(&ctx, "1000M") == 0)) {
        return;
    }
    ins = ctx.in_local;
    original = ins->p;
    plugin = *original;
    plugin.cb_pause_checked = fail_first_pause;
    plugin.cb_resume_checked = fail_first_resume;
    ins->p = &plugin;
    ins->context = &counts;

    /* A queued resume must not reopen a gate closed by a newer sample. */
    TEST_CHECK(flb_input_set_memory_pause(ins, FLB_TRUE) == 0);
    pending = FLB_INPUT_MEMORY_PAUSED | FLB_INPUT_MEMORY_PENDING;
    cfl_atomic_store(&ins->mem_monitor_transition, pending);
    TEST_CHECK(flb_input_set_memory_pause(ins, FLB_FALSE) == 0);
    TEST_CHECK(flb_input_set_memory_pause(ins, FLB_TRUE) == 0);
    TEST_CHECK(flb_input_memory_paused(ins));
    TEST_CHECK(cfl_atomic_load(&ins->mem_monitor_transition) == pending);
    TEST_CHECK(flb_input_apply_memory_pause(ins, FLB_FALSE) == 0);
    TEST_CHECK(cfl_atomic_load(&ins->mem_monitor_transition) == FLB_INPUT_MEMORY_PAUSED);
    TEST_CHECK(counts.resume == 1);
    TEST_CHECK(flb_input_set_memory_pause(ins, FLB_FALSE) == 0);
    TEST_CHECK(counts.resume == 2);

    /* Canceling a resume after a failed pause must preserve the retry. */
    pending = FLB_INPUT_MEMORY_FAILED | FLB_INPUT_MEMORY_PENDING;
    cfl_atomic_store(&ins->mem_monitor_transition, pending);
    TEST_CHECK(flb_input_set_memory_pause(ins, FLB_TRUE) == 0);
    TEST_CHECK(flb_input_apply_memory_pause(ins, FLB_FALSE) == 0);
    TEST_CHECK(cfl_atomic_load(&ins->mem_monitor_transition) == FLB_INPUT_MEMORY_FAILED);
    TEST_CHECK(flb_input_set_memory_pause(ins, FLB_TRUE) == 0);
    TEST_CHECK(cfl_atomic_load(&ins->mem_monitor_transition) == FLB_INPUT_MEMORY_PAUSED);
    TEST_CHECK(counts.pause == 3);

    /* A late pause acknowledgement must be followed by a resume. */
    cfl_atomic_store(&ins->mem_monitor_transition, FLB_INPUT_MEMORY_PENDING);
    TEST_CHECK(flb_input_set_memory_pause(ins, FLB_FALSE) == 0);
    TEST_CHECK(!flb_input_memory_paused(ins));
    TEST_CHECK(flb_input_apply_memory_pause(ins, FLB_TRUE) == 0);
    TEST_CHECK(flb_input_set_memory_pause(ins, FLB_FALSE) == 0);
    TEST_CHECK(cfl_atomic_load(&ins->mem_monitor_transition) == FLB_INPUT_MEMORY_RUNNING);
    TEST_CHECK(counts.resume == 3);
    ins->p = original;
    ins->context = NULL;
    test_context_destroy(&ctx);
}

static int collect_noop(struct flb_input_instance *ins, struct flb_config *config, void *data)
{
    return 0;
}

static void test_collectors_without_callbacks(void)
{
    int active;
    int inactive;
    struct test_context ctx;
    struct flb_input_instance *ins;
    struct flb_input_plugin plugin;
    struct flb_input_plugin *original;

    if (!TEST_CHECK(test_context_init(&ctx, "1000M") == 0)) {
        return;
    }
    ins = ctx.in_local;
    original = ins->p;
    plugin = *original;
    plugin.cb_pause = NULL;
    plugin.cb_resume = NULL;
    ins->p = &plugin;
    active = flb_input_set_collector_time(ins, collect_noop, 10, 0, ctx.config);
    inactive = flb_input_set_collector_time(ins, collect_noop, 20, 0, ctx.config);
    TEST_CHECK(active >= 0 && inactive >= 0);
    TEST_CHECK(flb_input_collector_start(active, ins) == 0);
    TEST_CHECK(flb_input_set_memory_pause(ins, FLB_TRUE) == 0);
    TEST_CHECK(!flb_input_collector_running(active, ins));
    TEST_CHECK(!flb_input_collector_running(inactive, ins));

    ins->storage_buf_status = FLB_INPUT_PAUSED;
    TEST_CHECK(flb_input_set_memory_pause(ins, FLB_FALSE) == 0);
    TEST_CHECK(!flb_input_collector_running(active, ins));
    ins->storage_buf_status = FLB_INPUT_RUNNING;
    TEST_CHECK(flb_input_resume(ins) == 0);
    TEST_CHECK(flb_input_collector_running(active, ins));
    TEST_CHECK(!flb_input_collector_running(inactive, ins));
    ins->p = original;
    test_context_destroy(&ctx);
}

static void test_emitter_pause_keeps_unread_records(void)
{
    const char record[] = "[1,{\"log\":\"held\"}]";
    struct test_context ctx;
    struct flb_input_instance *ins;
    struct flb_input_chunk *chunk;

    if (!TEST_CHECK(test_context_init(&ctx, NULL) == 0)) {
        return;
    }
    ins = flb_input_new(ctx.config, "lib", NULL, FLB_FALSE);
    if (!TEST_CHECK(ins != NULL) || !TEST_CHECK(flb_storage_create(ctx.config) == 0) ||
        !TEST_CHECK(flb_input_instance_init(ins, ctx.config) == 0) ||
        !TEST_CHECK(flb_input_collectors_start(ctx.config) == 0)) {
        test_context_destroy(&ctx);
        return;
    }
    ins->routable = FLB_TRUE;

    /* An emitter pauses its sender even when no process limit is configured. */
    TEST_CHECK(flb_input_pause(ins) == 0);
    cfl_atomic_store(&ins->emitter_pauses, 1);
    TEST_CHECK(flb_pipe_w(ins->channel[1], record, sizeof(record) - 1) == sizeof(record) - 1);
    /* A read event may already be queued when the collector is stopped. */
    TEST_CHECK(flb_input_collector_fd(ins->channel[0], ctx.config) == -1);
    TEST_CHECK(mk_list_size(&ins->chunks) == 0);

    cfl_atomic_store(&ins->emitter_pauses, 0);
    TEST_CHECK(flb_input_resume(ins) == 0);
    TEST_CHECK(flb_input_collector_fd(ins->channel[0], ctx.config) == 0);
    if (TEST_CHECK(mk_list_size(&ins->chunks) == 1)) {
        chunk = mk_list_entry_first(&ins->chunks, struct flb_input_chunk, _head);
        TEST_CHECK(cio_chunk_get_content_size(chunk->chunk) > 0);
    }
    test_context_destroy(&ctx);
}

static void test_worker_queue_drain(void)
{
    const char record[] = "\x92\x01\x81\xa1x\x01";
    struct test_context ctx;
    struct transition_counts counts = {0};
    struct flb_input_instance *ins;
    struct flb_input_chunk *chunk;
    struct flb_input_plugin plugin;
    struct flb_input_plugin *original;
    void *context;
    int collector;
    int fd;

    if (!TEST_CHECK(test_context_init(&ctx, "1000M") == 0)) {
        return;
    }
    ins = ctx.in_local;
    if (!TEST_CHECK(flb_storage_create(ctx.config) == 0) ||
        !TEST_CHECK(flb_input_instance_init(ins, ctx.config) == 0) ||
        !TEST_CHECK(flb_input_ingress_enable(ins) == 0) ||
        !TEST_CHECK(flb_input_collectors_start(ctx.config) == 0)) {
        test_context_destroy(&ctx);
        return;
    }
    ins->routable = FLB_TRUE;
    collector = ins->ingress_queue_collector_id;
    fd = ins->ingress_queue_channels[0];
    TEST_CHECK(flb_input_ingress_queue_log(ins, "test", 4, record, sizeof(record) - 1) == 0);
    TEST_CHECK(flb_input_set_memory_pause(ins, FLB_TRUE) == 0);
    TEST_CHECK(flb_input_ingress_queue_log(ins, "test", 4, record, sizeof(record) - 1) ==
               FLB_INPUT_INGRESS_BUSY);
    TEST_CHECK(flb_input_ingress_queue_log_take(ins, "test", 4, flb_strdup(record),
                                               sizeof(record) - 1, sizeof(record) - 1) ==
               FLB_INPUT_INGRESS_BUSY);
    TEST_CHECK(flb_input_ingress_queue_metrics(ins, "test", 4, cmt_create(), 128) ==
               FLB_INPUT_INGRESS_BUSY);
    TEST_CHECK(flb_input_ingress_queue_traces(ins, "test", 4, ctr_create(NULL), 128) ==
               FLB_INPUT_INGRESS_BUSY);
    TEST_CHECK(flb_input_ingress_queue_profiles(ins, "test", 4, cprof_create(), 128) ==
               FLB_INPUT_INGRESS_BUSY);
    TEST_CHECK(ins->ingress_queue_pending_events == 1);
    TEST_CHECK(flb_input_collector_running(collector, ins));

    /* A second limit stalls the drain, then releases just the queue. */
    ins->mem_buf_status = FLB_INPUT_PAUSED;
    TEST_CHECK(flb_input_collector_fd(fd, ctx.config) == 0);
    TEST_CHECK(ins->ingress_queue_pending_events == 1);
    TEST_CHECK(!flb_input_collector_running(collector, ins));
    flb_input_chunk_set_limits(ins);
    TEST_CHECK(flb_input_memory_paused(ins));
    TEST_CHECK(flb_input_collector_running(collector, ins));

    TEST_CHECK(flb_input_collector_fd(fd, ctx.config) == 0);
    TEST_CHECK(ins->ingress_queue_pending_events == 0);
    TEST_CHECK(ins->ingress_queue_pending_bytes == 0);
    if (TEST_CHECK(mk_list_size(&ins->chunks) == 1)) {
        chunk = mk_list_entry_first(&ins->chunks, struct flb_input_chunk, _head);
        TEST_CHECK(cio_chunk_get_content_size(chunk->chunk) == sizeof(record) - 1);
    }
    TEST_CHECK(flb_input_chunk_append_raw(ins, FLB_INPUT_LOGS, 1, "test", 4,
                                          record, sizeof(record) - 1) == -1);
    TEST_CHECK(flb_input_chunk_append_raw_local(ins, FLB_INPUT_LOGS, 1, "test", 4,
                                                record, sizeof(record) - 1) == -1);
    TEST_CHECK(flb_input_set_memory_pause(ins, FLB_FALSE) == 0);
    TEST_CHECK(flb_input_ingress_queue_log(ins, "test", 4, record, sizeof(record) - 1) == 0);
    TEST_CHECK(flb_input_collector_fd(fd, ctx.config) == 0);
    TEST_CHECK(ins->ingress_queue_pending_events == 0);

    /* A failed ordinary resume must keep the worker queue stopped. */
    original = ins->p;
    context = ins->context;
    plugin = *original;
    plugin.cb_resume_checked = fail_first_resume;
    ins->p = &plugin;
    ins->context = &counts;
    TEST_CHECK(flb_input_collector_pause(collector, ins) == 0);
    TEST_CHECK(flb_input_plugin_resume(ins) == -1);
    TEST_CHECK(!flb_input_collector_running(collector, ins));
    TEST_CHECK(flb_input_plugin_resume(ins) == 0);
    TEST_CHECK(flb_input_collector_running(collector, ins));
    ins->p = original;
    ins->context = context;
    test_context_destroy(&ctx);
}

static void test_reclaim_pacing()
{
    int ret;
    struct test_context ctx;

    ret = test_context_init(&ctx, "1000M");
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        return;
    }

#ifndef __linux__
    ctx.mm->enabled = FLB_TRUE;
    flb_mem_monitor_set_limits(ctx.mm, MB(1000), MB(200));
#endif

    /* a reclaim that releases nothing doubles the wait time */
    ctx.usage = MB(720);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.reclaim_calls == 1);
    TEST_CHECK(ctx.mm->reclaim_interval == FLB_MEM_MONITOR_RECLAIM_INTERVAL_MIN * 2);

    /* and it is not retried before that time has passed */
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.reclaim_calls == 1);

    /* an effective reclaim resets the wait time and updates the usage */
    ctx.mm->reclaim_last = 0;
    ctx.reclaim_ret = 0;
    ctx.reclaim_release = MB(100);
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.reclaim_calls == 2);
    TEST_CHECK(ctx.mm->reclaim_count == 2);
    TEST_CHECK(ctx.mm->usage == MB(620));
    TEST_CHECK(ctx.mm->reclaim_interval == FLB_MEM_MONITOR_RECLAIM_INTERVAL_MIN);

    /* Reclaim eliminates the spike before a refused input is paused. */
    ctx.usage = MB(970);
    ctx.reclaim_release = MB(350);
    ctx.mm->reclaim_last = 0;
    flb_mem_monitor_check(ctx.mm);
    TEST_CHECK(ctx.mm->state == FLB_MEM_MONITOR_NORMAL);
    TEST_CHECK(ctx.mm->paused_inputs == 0);

    test_context_destroy(&ctx);
}

#ifdef __linux__
static int write_file(const char *path, const char *content)
{
    FILE *fp;

    fp = fopen(path, "w");
    if (fp == NULL) {
        return -1;
    }
    fputs(content, fp);
    fclose(fp);

    return 0;
}

static void remove_tree(const char *root)
{
    char path[512];

    snprintf(path, sizeof(path), "%s/proc_cgroup", root);
    unlink(path);
    snprintf(path, sizeof(path), "%s/mountinfo", root);
    unlink(path);
    snprintf(path, sizeof(path), "%s/a/b/memory.max", root);
    unlink(path);
    snprintf(path, sizeof(path), "%s/a/memory.max", root);
    unlink(path);
    snprintf(path, sizeof(path), "%s/memory.max", root);
    unlink(path);
    snprintf(path, sizeof(path), "%s/a/b", root);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/a", root);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/memory/pod/memory.limit_in_bytes", root);
    unlink(path);
    snprintf(path, sizeof(path), "%s/memory/memory.limit_in_bytes", root);
    unlink(path);
    snprintf(path, sizeof(path), "%s/memory/pod", root);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/memory", root);
    rmdir(path);
    rmdir(root);
}

static void test_cgroup_limit()
{
    int ret;
    char root[] = "/tmp/flb-mem-monitor-XXXXXX";
    char proc[512];
    char mounts[512];
    char path[512];
    char info[1024];
    uint64_t limit;

    if (!TEST_CHECK(mkdtemp(root) != NULL)) {
        return;
    }

    snprintf(proc, sizeof(proc), "%s/proc_cgroup", root);
    snprintf(mounts, sizeof(mounts), "%s/mountinfo", root);
    snprintf(info, sizeof(info),
             "20 12 0:21 / %s rw - cgroup2 cgroup rw\n"
             "21 12 0:22 / %s/memory rw - cgroup cgroup rw,memory\n", root, root);
    TEST_CHECK(write_file(mounts, info) == 0);

    snprintf(path, sizeof(path), "%s/a", root);
    mkdir(path, 0700);
    snprintf(path, sizeof(path), "%s/a/b", root);
    mkdir(path, 0700);

    /* cgroup v2: no limit anywhere */
    write_file(proc, "0::/a/b\n");
    snprintf(path, sizeof(path), "%s/a/b/memory.max", root);
    write_file(path, "max\n");
    ret = flb_mem_monitor_cgroup_limit(proc, mounts, &limit);
    TEST_CHECK(ret == -1);

    /* cgroup v2: limit in the process group */
    write_file(path, "536870912\n");
    ret = flb_mem_monitor_cgroup_limit(proc, mounts, &limit);
    TEST_CHECK(ret == 0);
    TEST_CHECK(limit == 536870912);

    /* cgroup v2: a parent group is more restrictive */
    snprintf(path, sizeof(path), "%s/a/memory.max", root);
    write_file(path, "268435456\n");
    ret = flb_mem_monitor_cgroup_limit(proc, mounts, &limit);
    TEST_CHECK(ret == 0);
    TEST_CHECK(limit == 268435456);

    /* cgroup v2: namespaced root, the limit is at the mount point */
    write_file(proc, "0::/\n");
    ret = flb_mem_monitor_cgroup_limit(proc, mounts, &limit);
    TEST_CHECK(ret == -1);

    snprintf(path, sizeof(path), "%s/memory.max", root);
    write_file(path, "134217728\n");
    ret = flb_mem_monitor_cgroup_limit(proc, mounts, &limit);
    TEST_CHECK(ret == 0);
    TEST_CHECK(limit == 134217728);

    /* An unrelated mount must not supply the limit. */
    write_file(proc, "0::/not/visible\n");
    ret = flb_mem_monitor_cgroup_limit(proc, mounts, &limit);
    TEST_CHECK(ret == -1);

    /* cgroup v2: nonstandard mount rooted at a delegated subtree */
    snprintf(info, sizeof(info),
             "20 12 0:21 /delegated %s/a rw - cgroup2 cgroup rw\n"
             "21 12 0:22 / %s/memory rw - cgroup cgroup rw,memory\n", root, root);
    TEST_CHECK(write_file(mounts, info) == 0);
    write_file(proc, "0::/delegated/b\n");
    ret = flb_mem_monitor_cgroup_limit(proc, mounts, &limit);
    TEST_CHECK(ret == 0);
    TEST_CHECK(limit == 268435456);

    write_file(proc, "0::/b\n");
    ret = flb_mem_monitor_cgroup_limit(proc, mounts, &limit);
    TEST_CHECK(ret == -1);

    snprintf(path, sizeof(path), "%s/a/b/memory.max", root);
    write_file(path, "0\n");
    write_file(proc, "0::/delegated/b\n");
    ret = flb_mem_monitor_cgroup_limit(proc, mounts, &limit);
    TEST_CHECK(ret == 0);
    TEST_CHECK(limit == 0);

    /* cgroup v1: memory controller, 'unlimited' is a very large number */
    snprintf(path, sizeof(path), "%s/memory", root);
    mkdir(path, 0700);
    snprintf(path, sizeof(path), "%s/memory/pod", root);
    mkdir(path, 0700);

    write_file(proc, "12:cpu,cpuacct:/pod\n5:memory:/pod\n");
    snprintf(path, sizeof(path), "%s/memory/pod/memory.limit_in_bytes", root);
    write_file(path, "9223372036854771712\n");
    ret = flb_mem_monitor_cgroup_limit(proc, mounts, &limit);
    TEST_CHECK(ret == -1);

    write_file(path, "104857600\n");
    ret = flb_mem_monitor_cgroup_limit(proc, mounts, &limit);
    TEST_CHECK(ret == 0);
    TEST_CHECK(limit == 104857600);

    /* A hybrid hierarchy can have the tighter ceiling on either mount. */
    write_file(proc, "0::/delegated/b\n5:cpu,memory:/pod\n");
    TEST_CHECK(flb_mem_monitor_cgroup_limit(proc, mounts, &limit) == 0);
    TEST_CHECK(limit == 0);
    write_file(proc, "0::/delegated/../b\n5:nomemory:/pod\n");
    TEST_CHECK(flb_mem_monitor_cgroup_limit(proc, mounts, &limit) == -1);
    write_file(proc, "5:cpu,memory:/pod\n");
    write_file(path, "104857600trailing\n");
    TEST_CHECK(flb_mem_monitor_cgroup_limit(proc, mounts, &limit) == -1);

    /* missing or malformed process file */
    ret = flb_mem_monitor_cgroup_limit("/nonexistent/cgroup", mounts, &limit);
    TEST_CHECK(ret == -1);

    write_file(proc, "garbage\n0:nopath\n");
    ret = flb_mem_monitor_cgroup_limit(proc, mounts, &limit);
    TEST_CHECK(ret == -1);

    remove_tree(root);
}

static void test_process_usage()
{
    int ret;
    size_t i;
    size_t size = 64 * 1024 * 1024;
    char *buf;
    uint64_t before;
    uint64_t after;
    uint64_t total;

    ret = flb_mem_monitor_process_usage(&before);
    TEST_CHECK(ret == 0);
    TEST_CHECK(before > 0);

    /* touch every page so the memory becomes resident */
    buf = flb_malloc(size);
    TEST_CHECK(buf != NULL);
    if (buf == NULL) {
        return;
    }
    for (i = 0; i < size; i += 1024) {
        buf[i] = (char) i;
    }

    ret = flb_mem_monitor_process_usage(&after);
    TEST_CHECK(ret == 0);
    TEST_CHECK(after >= before + (size / 2));
    TEST_MSG("before=%llu after=%llu buf=%d",
             (unsigned long long) before, (unsigned long long) after, buf[1024]);

    flb_free(buf);

    ret = flb_mem_monitor_system_limit(&total);
    TEST_CHECK(ret == 0);
    TEST_CHECK(total > 0);
}
#endif

TEST_LIST = {
    {"parse_size", test_parse_size},
    {"set_limits", test_set_limits},
    {"state_next", test_state_next},
    {"disabled_without_limit", test_disabled_without_limit},
    {"invalid_config", test_invalid_config},
    {"inputs_pause_resume", test_inputs_pause_resume},
    {"other_pause_reasons_are_kept", test_other_pause_reasons_are_kept},
    {"pause_transition_retries", test_pause_transition_retries},
    {"queued_logs_drain_during_pause", test_queued_logs_drain_during_pause},
    {"initial_check_and_sampling_failure", test_initial_check_and_sampling_failure},
    {"sustained_recovery", test_sustained_recovery},
    {"threaded_gate_reversal", test_threaded_gate_reversal},
    {"collectors_without_callbacks", test_collectors_without_callbacks},
    {"emitter_pause_keeps_unread_records", test_emitter_pause_keeps_unread_records},
    {"worker_queue_drain", test_worker_queue_drain},
    {"reclaim_pacing", test_reclaim_pacing},
#ifdef __linux__
    {"cgroup_limit", test_cgroup_limit},
    {"process_usage", test_process_usage},
#endif
    {0}
};
