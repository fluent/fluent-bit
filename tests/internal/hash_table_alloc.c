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


/* Allocation failure tests for hash table value replacement. */
#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_hash_table.h>
#include <stdlib.h>
#include <string.h>

#include "flb_tests_internal.h"

static int fail_malloc;

void *__real_malloc(size_t size);

void *__wrap_malloc(size_t size)
{
    if (fail_malloc) {
        fail_malloc = 0;
        return NULL;
    }
    return __real_malloc(size);
}

static void test_replace_value_alloc_failure(void)
{
    struct flb_hash_table *ht;
    const char *key = "key";
    void *out_buf;
    size_t out_size;
    int ret;

    ht = flb_hash_table_create(FLB_HASH_TABLE_EVICT_NONE, 16, -1);
    if (!TEST_CHECK(ht != NULL)) {
        return;
    }

    ret = flb_hash_table_add(ht, key, strlen(key), "old_value", 9);
    TEST_CHECK(ret >= 0);

    /* The only allocation of a replacement is the copy of the new value */
    fail_malloc = 1;
    ret = flb_hash_table_add(ht, key, strlen(key), "new_value", 9);
    fail_malloc = 0;
    TEST_CHECK(ret == -1);

    /* The previous value must be intact */
    out_buf = NULL;
    out_size = 0;
    ret = flb_hash_table_get(ht, key, strlen(key), &out_buf, &out_size);
    TEST_CHECK(ret >= 0);
    if (!TEST_CHECK(out_buf != NULL && out_size == 9 &&
                    memcmp(out_buf, "old_value", 9) == 0)) {
        TEST_MSG("Got size=%zu", out_size);
    }

    /* A later replacement must still work and free the old value once */
    ret = flb_hash_table_add(ht, key, strlen(key), "new_value", 9);
    TEST_CHECK(ret >= 0);
    ret = flb_hash_table_get(ht, key, strlen(key), &out_buf, &out_size);
    TEST_CHECK(ret >= 0 && out_size == 9 && memcmp(out_buf, "new_value", 9) == 0);

    flb_hash_table_destroy(ht);
}

TEST_LIST = {
    { "replace_value_alloc_failure", test_replace_value_alloc_failure },
    { 0 }
};
