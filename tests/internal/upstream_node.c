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

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_hash_table.h>
#include <fluent-bit/flb_upstream_node.h>
#include <fluent-bit/flb_upstream_ha.h>

#include "flb_tests_internal.h"

/*
 * flb_upstream_node_create() takes ownership of the name, host, port and
 * hash table on every path. The tests below never release those arguments
 * after the call: a path that does not release them shows up as a leak in
 * a memory checker, and a path that leaves them to the caller as well would
 * be a second release.
 */

static struct flb_hash_table *properties_create()
{
    int ret;
    struct flb_hash_table *ht;

    ht = flb_hash_table_create(FLB_HASH_TABLE_EVICT_NONE, 4, 4);
    if (!ht) {
        return NULL;
    }

    ret = flb_hash_table_add(ht, "key", 3, "value", 5);
    if (ret == -1) {
        flb_hash_table_destroy(ht);
        return NULL;
    }

    return ht;
}

void test_create_destroy()
{
    const char *value;
    struct flb_config *config;
    struct flb_hash_table *ht;
    struct flb_upstream_node *node;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }
    config->http_proxy = NULL;

    ht = properties_create();
    TEST_CHECK(ht != NULL);

    node = flb_upstream_node_create(flb_sds_create("node"),
                                    flb_sds_create("127.0.0.1"),
                                    flb_sds_create("9999"),
                                    FLB_FALSE, FLB_FALSE, FLB_FALSE, 0,
                                    NULL, NULL, NULL, NULL, NULL, NULL,
                                    ht, config);
    if (TEST_CHECK(node != NULL)) {
        value = flb_upstream_node_get_property("key", node);
        TEST_CHECK(value != NULL && strcmp(value, "value") == 0);

        flb_upstream_node_destroy(node);
    }

    flb_config_exit(config);
}

/* No port: the node is not created and the arguments are released */
void test_create_missing_port()
{
    struct flb_config *config;
    struct flb_hash_table *ht;
    struct flb_upstream_node *node;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }
    config->http_proxy = NULL;

    ht = properties_create();
    TEST_CHECK(ht != NULL);

    node = flb_upstream_node_create(flb_sds_create("node"),
                                    flb_sds_create("127.0.0.1"),
                                    NULL,
                                    FLB_FALSE, FLB_FALSE, FLB_FALSE, 0,
                                    NULL, NULL, NULL, NULL, NULL, NULL,
                                    ht, config);
    TEST_CHECK(node == NULL);

    /* no hash table either */
    node = flb_upstream_node_create(NULL,
                                    NULL,
                                    flb_sds_create("9999"),
                                    FLB_FALSE, FLB_FALSE, FLB_FALSE, 0,
                                    NULL, NULL, NULL, NULL, NULL, NULL,
                                    NULL, config);
    TEST_CHECK(node == NULL);

    flb_config_exit(config);
}

/*
 * The upstream context cannot be created because the proxy set in the
 * configuration is not valid. This happens after the node has received
 * the hash table.
 */
void test_create_upstream_failure()
{
    struct flb_config *config;
    struct flb_hash_table *ht;
    struct flb_upstream_node *node;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }
    config->http_proxy = "://invalid";
    config->no_proxy = NULL;

    ht = properties_create();
    TEST_CHECK(ht != NULL);

    node = flb_upstream_node_create(flb_sds_create("node"),
                                    flb_sds_create("127.0.0.1"),
                                    flb_sds_create("9999"),
                                    FLB_FALSE, FLB_FALSE, FLB_FALSE, 0,
                                    NULL, NULL, NULL, NULL, NULL, NULL,
                                    ht, config);
    TEST_CHECK(node == NULL);

    config->http_proxy = NULL;
    flb_config_exit(config);
}

#ifdef FLB_HAVE_TLS
/* The TLS context cannot be created: the CA file does not exist */
void test_create_tls_failure()
{
    struct flb_config *config;
    struct flb_hash_table *ht;
    struct flb_upstream_node *node;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }
    config->http_proxy = NULL;

    ht = properties_create();
    TEST_CHECK(ht != NULL);

    node = flb_upstream_node_create(flb_sds_create("node"),
                                    flb_sds_create("127.0.0.1"),
                                    flb_sds_create("9999"),
                                    FLB_TRUE, FLB_TRUE, FLB_FALSE, 0,
                                    NULL, NULL,
                                    "/nonexistent/flb-upstream-node-ca.pem",
                                    NULL, NULL, NULL,
                                    ht, config);
    TEST_CHECK(node == NULL);

    flb_config_exit(config);
}
#endif

static void test_file_missing_port(void)
{
    struct flb_config *config;
    struct flb_upstream_ha *ha;

    config = flb_config_init();
    TEST_ASSERT(config != NULL);
    ha = flb_upstream_ha_from_file(FLB_TESTS_DATA_PATH "data/upstream/missing_port.conf", config);
    TEST_CHECK(ha == NULL);
    if (ha) {
        flb_upstream_ha_destroy(ha);
    }
    flb_config_exit(config);
}

TEST_LIST = {
    {"file_missing_port",       test_file_missing_port},
    {"create_destroy",          test_create_destroy},
    {"create_missing_port",     test_create_missing_port},
    {"create_upstream_failure", test_create_upstream_failure},
#ifdef FLB_HAVE_TLS
    {"create_tls_failure",      test_create_tls_failure},
#endif
    {0}
};
