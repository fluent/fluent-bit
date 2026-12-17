/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit.h>
#include <fluent-bit/flb_time.h>
#include <chunkio/cio_utils.h>
#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_error.h>
#include <fluent-bit/flb_metrics.h>

#include "flb_tests_internal.h"

static void test_create_usage()
{
    int ret;
    int id_1;
    int id_2;
    int id_3;
    struct flb_metric *m;
    struct flb_metrics *ctx;

    /* Create and destroy */
    ctx = flb_metrics_create("metrics");
    TEST_CHECK(ctx != NULL);
    ret = flb_metrics_destroy(ctx);
    TEST_CHECK(ret == 0);

    /* Register one metric */
    ctx = flb_metrics_create("metrics");
    id_1 = flb_metrics_add(-1, "sample", ctx);
    TEST_CHECK(id_1 == 0);
    ret = flb_metrics_destroy(ctx);
    TEST_CHECK(ret == 1);

    /* Duplicate metric ID, it should fail */
    ctx = flb_metrics_create("metrics");
    id_1 = flb_metrics_add(-1, "sample 1", ctx);
    id_2 = flb_metrics_add(0, "sample 2", ctx);
    TEST_CHECK(id_2 == -1);
    ret = flb_metrics_destroy(ctx);
    TEST_CHECK(ret == 1);

    /* Auto ID  */
    ctx = flb_metrics_create("ctx");
    id_1 = flb_metrics_add(-1, "sample 1", ctx);
    id_2 = flb_metrics_add(-1, "sample 2", ctx);
    id_3 = flb_metrics_add(-1, "sample 3", ctx);
    TEST_CHECK(id_1 == 0);
    TEST_CHECK(id_2 == 1);
    TEST_CHECK(id_3 == 2);
    ret = flb_metrics_destroy(ctx);
    TEST_CHECK(ret == 3);

    /* Update values */
    ctx = flb_metrics_create("ctx");
    id_1 = flb_metrics_add(-1, "sample 1", ctx);
    id_2 = flb_metrics_add(-1, "sample 2", ctx);
    id_3 = flb_metrics_add(5, "sample 3", ctx);
    TEST_CHECK(id_1 == 0);
    TEST_CHECK(id_2 == 1);
    TEST_CHECK(id_3 == 5);

    ret = flb_metrics_sum(id_1, 2001, ctx);
    TEST_CHECK(ret == 0);

    ret = flb_metrics_sum(id_2, 2017, ctx);
    TEST_CHECK(ret == 0);

    ret = flb_metrics_sum(1234, 0, ctx);
    TEST_CHECK(ret == -1);

    ret = flb_metrics_sum(id_3, 1, ctx);
    TEST_CHECK(ret == 0);

    m = flb_metrics_get_id(id_3, ctx);
    TEST_CHECK(m != NULL);
    TEST_CHECK(m->val == 1);

    ret = flb_metrics_destroy(ctx);
    TEST_CHECK(ret == 3);
}

#if !defined(FLB_SYSTEM_WINDOWS) && defined(FLB_TEST_METRICS_STORAGE_OVERLIMIT)
static void test_storage_overlimit(void)
{
    int i;
    int input;
    int output;
    double value = 0;
    char *name;
    char *path;
    flb_ctx_t *ctx;
    struct flb_input_instance *ins;

    path = flb_test_tmpdir_cat("/flb-metrics-overlimit-XXXXXX");
    TEST_ASSERT(path != NULL);
    TEST_ASSERT(mkdtemp(path) != NULL);
    ctx = flb_create();
    TEST_ASSERT(ctx != NULL);
    TEST_ASSERT(flb_service_set(ctx, "storage.path", path,
                                "storage.max_chunks_up", "1",
                                "storage.metrics", "on",
                                "flush", "30", "grace", "1", NULL) == 0);

    input = flb_input(ctx, "dummy", NULL);
    TEST_ASSERT(input >= 0);
    TEST_ASSERT(flb_input_set(ctx, input, "storage.type", "filesystem",
                              "samples", "1", NULL) == 0);
    output = flb_output(ctx, "null", NULL);
    TEST_ASSERT(output >= 0);
    TEST_ASSERT(flb_output_set(ctx, output, "match", "*", NULL) == 0);
    TEST_ASSERT(flb_start(ctx) == 0);

    ins = flb_input_get_instance(ctx->config, input);
    TEST_ASSERT(ins != NULL);
    name = (char *) flb_input_name(ins);

    /* The first chunk reaches the limit. Storage metrics refresh every 5s. */
    for (i = 0; i < 100; i++) {
        if (cmt_gauge_get_val(ins->cmt_storage_overlimit, 1, &name, &value) == 0 &&
            value == 1.0) {
            break;
        }
        flb_time_msleep(100);
    }
    TEST_CHECK(value == 1.0);

    flb_stop(ctx);
    flb_destroy(ctx);
    cio_utils_recursive_delete(path);
    flb_free(path);
}
#endif

TEST_LIST = {
#if !defined(FLB_SYSTEM_WINDOWS) && defined(FLB_TEST_METRICS_STORAGE_OVERLIMIT)
    { "storage_overlimit", test_storage_overlimit },
#endif
    { "create_usage", test_create_usage},
    { 0 }
};
