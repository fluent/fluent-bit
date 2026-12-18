/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2015-2026 The Fluent Bit Authors
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */

#include <fluent-bit.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_mem.h>

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "flb_tests_runtime.h"
#include "../include/flb_tests_tmpdir.h"

struct test_files {
    char *dir;
    char config[PATH_MAX];
    char key[PATH_MAX];
};

static int file_write(char *path, char *content)
{
    FILE *fp;

    fp = fopen(path, "wb");
    if (!fp) {
        return -1;
    }

    fputs(content, fp);
    fclose(fp);

    return 0;
}

static void test_files_remove(struct test_files *files)
{
    if (!files->dir) {
        return;
    }

    unlink(files->config);
    unlink(files->key);
    flb_test_rmdir(files->dir);
    flb_free(files->dir);
    files->dir = NULL;
}

/*
 * Create the configuration file with a DEFAULT profile and the key file it
 * references. The plugin only reads the key content on initialization, so
 * a placeholder is enough.
 */
static int test_files_create(struct test_files *files)
{
    int ret;
    char content[PATH_MAX + 256];

    memset(files, 0, sizeof(struct test_files));

    files->dir = flb_test_tmpdir_cat("/flb-rt-out-oci-logan-XXXXXX");
    if (!files->dir) {
        return -1;
    }

    if (mkdtemp(files->dir) == NULL) {
        flb_free(files->dir);
        files->dir = NULL;
        return -1;
    }

    snprintf(files->config, sizeof(files->config), "%s/config", files->dir);
    snprintf(files->key, sizeof(files->key), "%s/key.pem", files->dir);

    ret = file_write(files->key, "placeholder\n");
    if (ret != 0) {
        test_files_remove(files);
        return -1;
    }

    snprintf(content, sizeof(content),
             "[DEFAULT]\n"
             "user=ocid1.user.oc1..test\n"
             "fingerprint=00:11:22:33:44:55:66:77\n"
             "tenancy=ocid1.tenancy.oc1..test\n"
             "region=us-test-1\n"
             "key_file=%s\n",
             files->key);

    ret = file_write(files->config, content);
    if (ret != 0) {
        test_files_remove(files);
        return -1;
    }

    return 0;
}

static void run_start_stop(char *proxy, int empty_config)
{
    int ret;
    int in_ffd;
    int out_ffd;
    flb_ctx_t *ctx;
    struct test_files files;

    ret = test_files_create(&files);
    if (!TEST_CHECK(ret == 0)) {
        return;
    }

    if (empty_config && !TEST_CHECK(file_write(files.config, "") == 0)) {
        test_files_remove(&files);
        return;
    }

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "oracle_log_analytics", NULL);
    TEST_CHECK(out_ffd >= 0);
    ret = flb_output_set(ctx, out_ffd,
                         "match", "test",
                         "config_file_location", files.config,
                         "namespace", "test-namespace",
                         "oci_la_log_group_id", "ocid1.loganalyticsloggroup.test",
                         "oci_la_log_source_name", "test-source",
                         "tls", "off",
                         NULL);
    TEST_CHECK(ret == 0);

    if (proxy) {
        ret = flb_output_set(ctx, out_ffd, "proxy", proxy, NULL);
        TEST_CHECK(ret == 0);
    }

    ret = flb_start(ctx);
    TEST_CHECK(ret == (empty_config ? -1 : 0));

    if (ret == 0) {
        flb_stop(ctx);
    }
    flb_destroy(ctx);

    test_files_remove(&files);
}

/* The upstream is created with the host and port taken from 'proxy' */
void flb_test_proxy(void)
{
    run_start_stop("http://127.0.0.1:3128", FLB_FALSE);
}

void flb_test_no_proxy(void)
{
    run_start_stop(NULL, FLB_FALSE);
}

static void test_empty_config(void)
{
    run_start_stop(NULL, FLB_TRUE);
}

TEST_LIST = {
    {"proxy",    flb_test_proxy},
    {"no_proxy", flb_test_no_proxy},
    {"empty_config", test_empty_config},
    {NULL, NULL}
};
