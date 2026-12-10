/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <fluent-bit.h>
#include <fluent-bit/flb_scheduler.h>
#include "flb_tests_runtime.h"

/* Test functions */
void flb_test_config_map_opts(void);
void flb_test_empty_values(void);

/* Test list */
TEST_LIST = {
    {"config_map_opts",    flb_test_config_map_opts },
    {"empty_values",       flb_test_empty_values },
    {NULL, NULL}
};

void flb_test_config_map_opts(void)
{
    flb_ctx_t    *ctx    = NULL;
    int in_ffd, r;

    flb_init_env();
    flb_sched_ctx_init();

    ctx = flb_create();
    in_ffd = flb_input(ctx, (char *) "tail", NULL);
    r = flb_input_property_check(ctx, in_ffd, "invalid_option", "invalid value");
    TEST_CHECK(r != 0);

    in_ffd = flb_filter(ctx, (char *) "kubernetes", NULL);
    r = flb_filter_property_check(ctx, in_ffd, "invalid_option", "invalid value");
    TEST_CHECK(r != 0);

    in_ffd = flb_output(ctx, (char *) "stdout", NULL);
    r = flb_output_property_check(ctx, in_ffd, "invalid_option", "invalid value");
    TEST_CHECK(r != 0);

    flb_destroy(ctx);
}

/*
 * Core properties and the ones that belong to a shared component (net, oauth2,
 * HTTP server) need a value. Properties owned by the plugin and the string
 * properties of the instance keep accepting an empty one.
 */
void flb_test_empty_values(void)
{
    int i;
    int ret;
    int in_ffd;
    int out_ffd;
    flb_ctx_t *ctx;
    char *in_keys[] = {"tag", "alias", "log_level", "mem_buf_limit", "storage.type",
                       "threaded", "net.backlog", "oauth2.issuer", NULL};
    char *out_keys[] = {"alias", "log_level", "workers", "net.connect_timeout",
                        "storage.total_limit_size", NULL};
    char *http_server_keys[] = {"http_server.workers", "http_server.http2", "workers",
                                NULL};

    flb_init_env();
    flb_sched_ctx_init();

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);

    in_ffd = flb_input(ctx, (char *) "tail", NULL);
    TEST_CHECK(in_ffd >= 0);

    for (i = 0; in_keys[i] != NULL; i++) {
        ret = flb_input_set(ctx, in_ffd, in_keys[i], "", NULL);
        if (!TEST_CHECK(ret == -1)) {
            TEST_MSG("input property '%s' accepted an empty value", in_keys[i]);
        }

        ret = flb_input_set(ctx, in_ffd, in_keys[i], "${FLB_RT_UNSET_VARIABLE}", NULL);
        if (!TEST_CHECK(ret == -1)) {
            TEST_MSG("input property '%s' accepted an unset variable", in_keys[i]);
        }
    }

    ret = flb_input_set(ctx, in_ffd, "path_key", "", NULL);
    TEST_CHECK(ret == 0);

    ret = flb_input_set(ctx, in_ffd, "host", "", NULL);
    TEST_CHECK(ret == 0);

    out_ffd = flb_output(ctx, (char *) "stdout", NULL);
    TEST_CHECK(out_ffd >= 0);

    for (i = 0; out_keys[i] != NULL; i++) {
        ret = flb_output_set(ctx, out_ffd, out_keys[i], "", NULL);
        if (!TEST_CHECK(ret == -1)) {
            TEST_MSG("output property '%s' accepted an empty value", out_keys[i]);
        }
    }

    ret = flb_output_set(ctx, out_ffd, "format", "", NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx, out_ffd, "host", "", NULL);
    TEST_CHECK(ret == 0);

    /* outputs that expose the shared HTTP server, when the plugin is enabled */
    out_ffd = flb_output(ctx, (char *) "prometheus_exporter", NULL);
    if (out_ffd >= 0) {
        for (i = 0; http_server_keys[i] != NULL; i++) {
            ret = flb_output_set(ctx, out_ffd, http_server_keys[i], "", NULL);
            if (!TEST_CHECK(ret == -1)) {
                TEST_MSG("output property '%s' accepted an empty value",
                         http_server_keys[i]);
            }
        }
    }

    flb_destroy(ctx);
}
