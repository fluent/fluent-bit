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
#include <fluent-bit/flb_upstream_ha.h>
#include <fluent-bit/flb_upstream_node.h>

#include <string.h>

#include "flb_tests_internal.h"

#define UPSTREAM_CLASSIC FLB_TESTS_DATA_PATH "/data/upstream_ha/long_property.conf"
#define UPSTREAM_NO_PORT FLB_TESTS_DATA_PATH "/data/upstream_ha/node_without_port.conf"
#define UPSTREAM_YAML    FLB_TESTS_DATA_PATH "/data/upstream_ha/long_property.yaml"
#define UPSTREAM_SPIFFE_REPEATED FLB_TESTS_DATA_PATH "/data/upstream_ha/spiffe_repeated_list.conf"

/* the property name of the data files (66 characters), in lowercase */
#define LONG_KEY "shared_key_property_name_that_is_longer_than_thirty_two_characters"

/*
 * Node properties that are not known by the upstream layer are stored for
 * the caller plugin with their name in lowercase, whatever its length.
 */
static void check_node_properties(const char *file)
{
    const char *value;
    struct flb_config *config;
    struct flb_upstream_ha *ha;
    struct flb_upstream_node *node;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    ha = flb_upstream_ha_from_file(file, config);
    if (!TEST_CHECK(ha != NULL)) {
        TEST_MSG("could not load %s", file);
        flb_config_exit(config);
        return;
    }

    TEST_CHECK(mk_list_size(&ha->nodes) == 1);

    node = flb_upstream_ha_node_get(ha);
    if (TEST_CHECK(node != NULL)) {
        value = flb_upstream_node_get_property("short_key", node);
        TEST_CHECK(value != NULL && strcmp(value, "short-value") == 0);

        TEST_CHECK(strlen(LONG_KEY) > 32);
        value = flb_upstream_node_get_property(LONG_KEY, node);
        TEST_CHECK(value != NULL && strcmp(value, "long-value") == 0);
    }

    flb_upstream_ha_destroy(ha);
    flb_config_exit(config);
}

void test_long_property_name_classic()
{
    check_node_properties(UPSTREAM_CLASSIC);
}

#ifdef FLB_HAVE_LIBYAML
void test_long_property_name_yaml()
{
    check_node_properties(UPSTREAM_YAML);
}
#endif

/*
 * A node that cannot be created is refused and nothing it read stays
 * allocated: a memory checker reports what is left behind.
 */
void test_node_without_port()
{
    struct flb_config *config;
    struct flb_upstream_ha *ha;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    ha = flb_upstream_ha_from_file(UPSTREAM_NO_PORT, config);
    TEST_CHECK(ha == NULL);
    if (ha != NULL) {
        flb_upstream_ha_destroy(ha);
    }

    flb_config_exit(config);
}

/* The file must be refused: no node is created from it */
static void check_node_refused(const char *file)
{
    struct flb_config *config;
    struct flb_upstream_ha *ha;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    ha = flb_upstream_ha_from_file(file, config);
    TEST_CHECK(ha == NULL);
    if (ha != NULL) {
        flb_upstream_ha_destroy(ha);
    }

    flb_config_exit(config);
}

/*
 * A list of allowed SPIFFE IDs which is given twice would lose one of its
 * values. The node of this file has TLS off, so nothing but the reading of
 * the keys can refuse it.
 */
void test_spiffe_repeated_list()
{
    check_node_refused(UPSTREAM_SPIFFE_REPEATED);
}

TEST_LIST = {
    { "long_property_name_classic", test_long_property_name_classic },
#ifdef FLB_HAVE_LIBYAML
    { "long_property_name_yaml", test_long_property_name_yaml },
#endif
    { "node_without_port", test_node_without_port },
    { "spiffe_repeated_list", test_spiffe_repeated_list },
    { 0 }
};
