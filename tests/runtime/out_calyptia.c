/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit.h>
#include <fluent-bit/flb_fstore.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_output.h>
#include <fluent-bit/calyptia/calyptia_constants.h>

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "flb_tests_runtime.h"
#include "../include/flb_tests_tmpdir.h"

#define SESSION_STREAM  "calyptia"

/* Write a session file holding the given JSON content */
static int session_file_write(char *store_path, char *json)
{
    int ret;
    int type;
    char *mp_buf;
    size_t mp_size;
    struct flb_fstore *fs;
    struct flb_fstore_stream *stream;
    struct flb_fstore_file *file;

    fs = flb_fstore_create(store_path, FLB_FSTORE_FS);
    if (!fs) {
        return -1;
    }

    stream = flb_fstore_stream_create(fs, SESSION_STREAM);
    if (!stream) {
        flb_fstore_destroy(fs);
        return -1;
    }

    file = flb_fstore_file_create(fs, stream, CALYPTIA_SESSION_FILE, 1024);
    if (!file) {
        flb_fstore_destroy(fs);
        return -1;
    }

    flb_fstore_file_meta_set(fs, file, "test\n", 5);

    ret = flb_pack_json(json, strlen(json), &mp_buf, &mp_size, &type, NULL);
    if (ret != 0) {
        flb_fstore_destroy(fs);
        return -1;
    }

    ret = flb_fstore_file_append(file, mp_buf, mp_size);
    flb_free(mp_buf);
    flb_fstore_destroy(fs);

    return ret;
}

static void session_store_remove(char *store_path)
{
    char path[PATH_MAX];

    snprintf(path, sizeof(path), "%s/%s/%s",
             store_path, SESSION_STREAM, CALYPTIA_SESSION_FILE);
    unlink(path);

    snprintf(path, sizeof(path), "%s/%s", store_path, SESSION_STREAM);
    flb_test_rmdir(path);
    flb_test_rmdir(store_path);
}

/*
 * Start and stop the plugin with a stored session that only has one of the
 * two expected fields. The registration endpoint is not reachable, so the
 * session information comes only from the store.
 */
static void run_incomplete_session(char *json)
{
    int ret;
    int in_ffd;
    char *store_path;
    flb_ctx_t *ctx;
    struct flb_output_instance *ins;

    store_path = flb_test_tmpdir_cat("/flb-rt-out-calyptia-XXXXXX");
    if (!TEST_CHECK(store_path != NULL)) {
        return;
    }

    if (!TEST_CHECK(mkdtemp(store_path) != NULL)) {
        flb_free(store_path);
        return;
    }

    ret = session_file_write(store_path, json);
    if (!TEST_CHECK(ret == 0)) {
        session_store_remove(store_path);
        flb_free(store_path);
        return;
    }

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* the plugin is private, create the instance through the internal API */
    ins = flb_output_new(ctx->config, "calyptia", NULL, FLB_FALSE);
    if (!TEST_CHECK(ins != NULL)) {
        flb_destroy(ctx);
        session_store_remove(store_path);
        flb_free(store_path);
        return;
    }

    flb_output_set_property(ins, "match", "test");
    flb_output_set_property(ins, "api_key", "test-key");
    flb_output_set_property(ins, "machine_id", "test-machine");
    flb_output_set_property(ins, "store_path", store_path);
    flb_output_set_property(ins, "cloud_host", "127.0.0.1");
    flb_output_set_property(ins, "cloud_port", "1");
    flb_output_set_property(ins, "tls", "off");
    flb_output_set_property(ins, "register_retry_on_flush", "true");

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    session_store_remove(store_path);
    flb_free(store_path);
}

void flb_test_session_only_id(void)
{
    run_incomplete_session("{\"id\":\"test-id\"}");
}

void flb_test_session_only_token(void)
{
    run_incomplete_session("{\"token\":\"test-token\"}");
}

TEST_LIST = {
    {"session_only_id",    flb_test_session_only_id},
    {"session_only_token", flb_test_session_only_token},
    {NULL, NULL}
};
