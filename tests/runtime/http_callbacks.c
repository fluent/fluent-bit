/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit.h>
#include <fluent-bit/flb_http_client.h>

#include "flb_tests_runtime.h"

static void debug_cb_request_headers(char *name, void *p1, void *p2)
{
    struct flb_http_client *c = p1;

    fprintf(stderr, "[http] request headers\n%s", c->header_buf);
}

void flb_test_http_callbacks()
{
    int ret;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);

    flb_service_set(ctx,
                    "Flush", "1",
                    "Grace", "5",
                    "Daemon", "false",
                    NULL);

    in_ffd = flb_input(ctx, (char *) "dummy", NULL);
    flb_input_set(ctx, in_ffd, "samples", "1", NULL);

    out_ffd = flb_output(ctx, (char *) "http", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "*",
                   "host", "google.com",
                   "port", "80",
                   "uri" , "/",
                   NULL);

    flb_output_set_callback(ctx, out_ffd, "_debug.http.request_headers",
                            debug_cb_request_headers);
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    sleep(5);

    flb_stop(ctx);
    flb_destroy(ctx);

}

static void count_callback(char *name, void *p1, void *p2)
{
    int *count = p1;

    (*count)++;
}

static void *dispatch_callbacks(void *data)
{
    struct flb_callback *callbacks = data;
    int count = 0;
    int i;

    for (i = 0; i < 1000; i++) {
        if (!flb_callback_exists(callbacks, "_debug.http.request_headers") ||
            flb_callback_do(callbacks, "_debug.http.request_headers", &count, NULL) != 0) {
            return NULL;
        }
    }

    return count == 1000 ? callbacks : NULL;
}

static void test_shared_callbacks(void)
{
    struct flb_callback *callbacks;
    struct flb_hash_table_entry *entry;
    pthread_t workers[2];
    void *result = NULL;
    int ret;
    int i;

    callbacks = flb_callback_create("http");
    if (!TEST_CHECK(callbacks != NULL)) {
        return;
    }
    ret = flb_callback_set(callbacks, "_debug.http.request_headers", count_callback);
    if (!TEST_CHECK(ret >= 0)) {
        flb_callback_destroy(callbacks);
        return;
    }

    for (i = 0; i < 2; i++) {
        if (!TEST_CHECK(pthread_create(&workers[i], NULL, dispatch_callbacks, callbacks) == 0)) {
            break;
        }
    }
    while (i > 0) {
        i--;
        TEST_CHECK(pthread_join(workers[i], &result) == 0);
        TEST_CHECK(result == callbacks);
    }

    entry = mk_list_entry_first(&callbacks->ht->entries, struct flb_hash_table_entry, _head_parent);
    TEST_CHECK(entry->hits == 0);
    TEST_CHECK(flb_callback_do(callbacks, "missing", NULL, NULL) == -1);
    flb_callback_destroy(callbacks);
}

/* Test list */
TEST_LIST = {
    {"shared_callbacks", test_shared_callbacks },
    {"http_callbacks", flb_test_http_callbacks },
    {NULL, NULL}
};
