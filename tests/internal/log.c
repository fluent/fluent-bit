#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_log.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_worker.h>
#include <fluent-bit/flb_config.h>
#include <inttypes.h>
#include <stdio.h>

#ifndef FLB_SYSTEM_WINDOWS
#include <errno.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>
#endif

#include "flb_tests_internal.h"

#define TIMEOUT             5
#define TEST_RECORD_01      "this is a test message"
#define TEST_RECORD_01_SIZE sizeof(TEST_RECORD_01) - 1

#define TEST_RECORD_02      "other type of message"
#define TEST_RECORD_02_SIZE sizeof(TEST_RECORD_02) - 1

#define TEST_RECORD_03      "third type of message"
#define TEST_RECORD_03_SIZE sizeof(TEST_RECORD_03) - 1

static int check_clock(uint64_t timeout, struct flb_time *tm_start)
{
	struct flb_time tm_now;
	uint64_t diff;
	uint64_t now;
	uint64_t start;

    flb_time_get(&tm_now);
    now = flb_time_to_millisec(&tm_now);
    start = flb_time_to_millisec(tm_start);
    diff = now - start;

    if (!(TEST_CHECK(diff < timeout))) {
        TEST_MSG("clock error, unsuppresed log: now=%" PRIu64 ", start=%" PRIu64 " timeout=%" PRIu64 "(%" PRIu64 "), diff=%" PRIu64,
                 now, start, start + timeout, timeout, diff);
        return -1;
    }

    return 0;
}

static int update_and_check_clock(uint64_t timeout, int ret, struct flb_time *clock)
{
    int ret_val;

    if (ret == FLB_TRUE) {
        return 0;
    }

    /* false means timeout. check interval. */
    ret_val = check_clock(timeout, clock);
    flb_time_get(clock); /* reset clock */

    return ret_val;
}

static void cache_basic_timeout()
{
    int i;
    int ret;
    int ret_1;
    int ret_2;
    uint64_t timeout = 5000;
    struct flb_time clock1;
    struct flb_time clock2;
    struct flb_time start;
    struct flb_log_cache *cache;
    struct flb_log_cache_entry *entry;

    printf("\n");

    cache = flb_log_cache_create(10, 0);
    TEST_CHECK(cache == NULL);

    cache = flb_log_cache_create(5, 4);
    TEST_CHECK(cache != NULL);

    /* cache must be empty */
    entry = flb_log_cache_exists(cache, TEST_RECORD_01, TEST_RECORD_01_SIZE);
    TEST_CHECK(entry == NULL);

    /* upon trying to check for a suppress and if not found, it must be added */
    ret_1 = flb_log_cache_check_suppress(cache, TEST_RECORD_01, TEST_RECORD_01_SIZE);
    TEST_CHECK(ret_1 == FLB_FALSE);

    /* double check that it was added */
    entry = flb_log_cache_exists(cache, TEST_RECORD_01, TEST_RECORD_01_SIZE);
    TEST_CHECK(entry != NULL);

    printf("------------------------\n");

    /* reset */
    flb_log_cache_destroy(cache);

    /* create a new cache */
    cache = flb_log_cache_create(timeout, 4);
    TEST_CHECK(cache != NULL);

    flb_time_get(&clock1);
    ret_1 = flb_log_cache_check_suppress(cache, TEST_RECORD_01, TEST_RECORD_01_SIZE);

    flb_time_get(&clock2);
    ret_2 = flb_log_cache_check_suppress(cache, TEST_RECORD_02, TEST_RECORD_02_SIZE);

    TEST_CHECK(ret_1 == FLB_FALSE);
    TEST_CHECK(ret_2 == FLB_FALSE);

    sleep(1);


    for (i = 1, flb_time_get(&start); i < 10 && flb_time_to_millisec(&start)+(timeout*20) > time(NULL)*1000; i++) {
        ret_1 = flb_log_cache_check_suppress(cache, TEST_RECORD_01, TEST_RECORD_01_SIZE);
        ret = update_and_check_clock(timeout, ret_1, &clock1);
        if (!TEST_CHECK(ret == 0)) {
            TEST_MSG("update_and_check_clock for TEST_RECORD_01 failed. i=%d", i);
        }

        ret_2 = flb_log_cache_check_suppress(cache, TEST_RECORD_02, TEST_RECORD_02_SIZE);
        ret = update_and_check_clock(timeout, ret_2, &clock2);
        if (!TEST_CHECK(ret == 0)) {
            TEST_MSG("update_and_check_clock for TEST_RECORD_02 failed. i=%d", i);
        }

        sleep(1);
    }
    ret_1 = flb_log_cache_check_suppress(cache, TEST_RECORD_01, TEST_RECORD_01_SIZE);
    ret = update_and_check_clock(timeout, ret_1, &clock1);
    TEST_CHECK(ret == 0);

    ret_2 = flb_log_cache_check_suppress(cache, TEST_RECORD_02, TEST_RECORD_02_SIZE);
    ret = update_and_check_clock(timeout, ret_2, &clock2);
    TEST_CHECK(ret == 0);

    flb_log_cache_destroy(cache);
}

static void cache_one_slot()
{
    int i;
    int ret_1;
    int ret_2;
    struct flb_log_cache *cache;

    printf("\n");

    cache = flb_log_cache_create(2, 1);
    TEST_CHECK(cache != NULL);

    for (i = 0; i < 10; i++) {

        if (i == 0) {
            ret_1 = flb_log_cache_check_suppress(cache, TEST_RECORD_01, TEST_RECORD_01_SIZE);
            TEST_CHECK(ret_1 == FLB_FALSE);

            ret_1 = flb_log_cache_check_suppress(cache, TEST_RECORD_01, TEST_RECORD_01_SIZE);
            TEST_CHECK(ret_1 == FLB_TRUE);
        }
        else {
            ret_2 = flb_log_cache_check_suppress(cache, TEST_RECORD_02, TEST_RECORD_02_SIZE);
            ret_1 = flb_log_cache_check_suppress(cache, TEST_RECORD_01, TEST_RECORD_01_SIZE);

            TEST_CHECK(ret_1 == FLB_FALSE);
            TEST_CHECK(ret_2 == FLB_FALSE);
        }

        sleep(1);
    }

    flb_log_cache_destroy(cache);
}

static void check_suppress_interval(int cache_timeout, int suppress_interval,
                                    int message_age, int expected)
{
    int ret;
    struct flb_worker worker = {0};
    struct flb_worker *previous_worker;
    struct flb_log_cache_entry *entry;

    worker.log_cache = flb_log_cache_create(cache_timeout, 1);
    TEST_CHECK(worker.log_cache != NULL);
    if (!worker.log_cache) {
        return;
    }

    previous_worker = flb_worker_get();
    FLB_TLS_SET(flb_worker_ctx, &worker);

    ret = flb_log_suppress_check(suppress_interval, TEST_RECORD_01);
    TEST_CHECK(ret == FLB_FALSE);

    entry = flb_log_cache_exists(worker.log_cache,
                                 TEST_RECORD_01, TEST_RECORD_01_SIZE);
    TEST_CHECK(entry != NULL);
    if (entry) {
        entry->timestamp = time(NULL) - message_age;
    }

    ret = flb_log_suppress_check(suppress_interval, TEST_RECORD_01);
    if (!TEST_CHECK(ret == expected)) {
        TEST_MSG("cache timeout=%d, suppress interval=%d, message age=%d, "
                 "expected=%d, actual=%d",
                 cache_timeout, suppress_interval, message_age, expected, ret);
    }

    FLB_TLS_SET(flb_worker_ctx, previous_worker);
    flb_log_cache_destroy(worker.log_cache);
}

static void suppress_interval_longer_than_cache_timeout()
{
    /* A two-second-old message is still within the configured interval. */
    check_suppress_interval(1, 3, 2, FLB_TRUE);
}

static void suppress_interval_shorter_than_cache_timeout()
{
    /* A two-second-old message is outside the configured interval. */
    check_suppress_interval(3, 1, 2, FLB_FALSE);
}

static void suppress_interval_preserved_during_cache_replacement()
{
    int ret;
    struct flb_worker worker = {0};
    struct flb_worker *previous_worker;
    struct flb_log_cache_entry *entry;

    worker.log_cache = flb_log_cache_create(1, 2);
    TEST_CHECK(worker.log_cache != NULL);
    if (!worker.log_cache) {
        return;
    }

    previous_worker = flb_worker_get();
    FLB_TLS_SET(flb_worker_ctx, &worker);

    ret = flb_log_suppress_check(3, TEST_RECORD_01);
    TEST_CHECK(ret == FLB_FALSE);

    entry = flb_log_cache_exists(worker.log_cache,
                                 TEST_RECORD_01, TEST_RECORD_01_SIZE);
    TEST_CHECK(entry != NULL);
    if (entry) {
        entry->timestamp = time(NULL) - 2;
    }

    ret = flb_log_suppress_check(1, TEST_RECORD_02);
    TEST_CHECK(ret == FLB_FALSE);

    entry = flb_log_cache_exists(worker.log_cache,
                                 TEST_RECORD_02, TEST_RECORD_02_SIZE);
    TEST_CHECK(entry != NULL);
    if (entry) {
        entry->timestamp = time(NULL) - 2;
    }

    ret = flb_log_suppress_check(3, TEST_RECORD_03);
    TEST_CHECK(ret == FLB_FALSE);

    entry = flb_log_cache_exists(worker.log_cache,
                                 TEST_RECORD_03, TEST_RECORD_03_SIZE);
    TEST_CHECK(entry != NULL);

    entry = flb_log_cache_exists(worker.log_cache,
                                 TEST_RECORD_02, TEST_RECORD_02_SIZE);
    TEST_CHECK(entry == NULL);

    ret = flb_log_suppress_check(3, TEST_RECORD_01);
    TEST_CHECK(ret == FLB_TRUE);

    FLB_TLS_SET(flb_worker_ctx, previous_worker);
    flb_log_cache_destroy(worker.log_cache);
}

#define TEST_PIPELINE_LOG "flb_test_log_pipeline.log"

/*
 * Turn the mirrored pipeline on and off while the logger thread is busy
 * mirroring records. A record must never be queued after the pipeline was
 * disabled: it would be left in the queue and leak.
 */
static void pipeline_disable_while_logging()
{
    int i;
    int j;
    size_t stale;
    struct flb_log *log;
    struct flb_config *config;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    log = flb_log_create(config, FLB_LOG_FILE, FLB_LOG_INFO, TEST_PIPELINE_LOG);
    if (!TEST_CHECK(log != NULL)) {
        flb_config_exit(config);
        return;
    }

    /* keep every record in the logger queue instead of printing to stderr */
    pthread_mutex_lock(&log->queue_mutex);
    log->queue_limit = (size_t) 1 << 30;
    pthread_mutex_unlock(&log->queue_mutex);

    stale = 0;
    for (i = 0; i < 20000; i++) {
        /* anything queued now was queued after the last disable */
        pthread_mutex_lock(&log->pipeline_queue.mutex);
        stale += log->pipeline_queue.length;
        pthread_mutex_unlock(&log->pipeline_queue.mutex);

        TEST_CHECK(flb_log_pipeline_enable(config) == 0);
        for (j = 0; j < 20; j++) {
            flb_info("[test] pipeline record %d/%d", i, j);
        }
        flb_log_pipeline_disable(config);
    }

    /* let the logger thread drain its queue */
    flb_time_msleep(500);

    pthread_mutex_lock(&log->pipeline_queue.mutex);
    stale += log->pipeline_queue.length;
    pthread_mutex_unlock(&log->pipeline_queue.mutex);

    if (!TEST_CHECK(stale == 0)) {
        TEST_MSG("%zu records were queued after the pipeline was disabled",
                 stale);
    }

    flb_config_exit(config);
    remove(TEST_PIPELINE_LOG);
}

#ifndef FLB_SYSTEM_WINDOWS
#define TEST_CREATE_LOG "flb_test_log_create.log"

static int fd_is_open(int fd)
{
    return fcntl(fd, F_GETFD) != -1 || errno != EBADF;
}

#define TEST_MAX_FREE_FDS 8

/* Collect the lowest 'count' free descriptor numbers */
static int free_fds_get(int *fds, int count)
{
    int fd;
    int found;

    found = 0;
    for (fd = 0; fd < 4096 && found < count; fd++) {
        if (!fd_is_open(fd)) {
            fds[found++] = fd;
        }
    }

    return found;
}

/* Number of descriptors an event loop takes with the selected backend */
static int event_loop_fds_count()
{
    int i;
    int used;
    int fds[TEST_MAX_FREE_FDS];
    struct mk_event_loop *evl;

    if (free_fds_get(fds, TEST_MAX_FREE_FDS) != TEST_MAX_FREE_FDS) {
        return -1;
    }

    evl = mk_event_loop_create(32);
    if (evl == NULL) {
        return -1;
    }

    used = 0;
    for (i = 0; i < TEST_MAX_FREE_FDS; i++) {
        if (fd_is_open(fds[i])) {
            used++;
        }
    }
    mk_event_loop_destroy(evl);

    return used;
}

/*
 * Make the channel manager pipe fail in flb_log_create(): leave free only
 * the descriptors the event loop takes, one for the log file and one for
 * the pipe, which needs two. The log file must be closed again.
 */
static void create_pipe_failure_closes_sink()
{
    int i;
    int count;
    int evl_fds;
    int free_fds[TEST_MAX_FREE_FDS];
    struct rlimit orig;
    struct rlimit limit;
    struct flb_log *log;
    struct flb_config *config;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    evl_fds = event_loop_fds_count();
    if (!TEST_CHECK(evl_fds >= 0 && evl_fds + 2 <= TEST_MAX_FREE_FDS)) {
        flb_config_exit(config);
        return;
    }

    count = evl_fds + 2;
    if (!TEST_CHECK(free_fds_get(free_fds, count) == count) ||
        !TEST_CHECK(getrlimit(RLIMIT_NOFILE, &orig) == 0)) {
        flb_config_exit(config);
        return;
    }

    limit = orig;
    limit.rlim_cur = free_fds[count - 1] + 1;
    if (!TEST_CHECK(setrlimit(RLIMIT_NOFILE, &limit) == 0)) {
        flb_config_exit(config);
        return;
    }

    log = flb_log_create(config, FLB_LOG_FILE, FLB_LOG_INFO, TEST_CREATE_LOG);

    setrlimit(RLIMIT_NOFILE, &orig);

    if (!TEST_CHECK(log == NULL)) {
        /* the logger owns these descriptors: release it normally */
        flb_config_exit(config);
        remove(TEST_CREATE_LOG);
        return;
    }
    TEST_CHECK(config->log == NULL);
    for (i = 0; i < count; i++) {
        if (!TEST_CHECK(!fd_is_open(free_fds[i]))) {
            TEST_MSG("descriptor %d was left open", free_fds[i]);
            close(free_fds[i]);
        }
    }

    flb_config_exit(config);
    remove(TEST_CREATE_LOG);
}
#endif

TEST_LIST = {
    { "cache_basic_timeout" , cache_basic_timeout },
    { "cache_one_slot"      , cache_one_slot      },
    { "suppress_interval_longer_than_cache_timeout",
      suppress_interval_longer_than_cache_timeout },
    { "suppress_interval_shorter_than_cache_timeout",
      suppress_interval_shorter_than_cache_timeout },
    { "suppress_interval_preserved_during_cache_replacement",
      suppress_interval_preserved_during_cache_replacement },
    { "pipeline_disable_while_logging", pipeline_disable_while_logging },
#ifndef FLB_SYSTEM_WINDOWS
    { "create_pipe_failure_closes_sink", create_pipe_failure_closes_sink },
#endif
    { 0 }
};
