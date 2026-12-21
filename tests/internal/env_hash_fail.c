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

/* Hash table failure tests for environment variables. */
#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_env.h>
#include <fluent-bit/flb_hash_table.h>
#include <string.h>

#include "flb_tests_internal.h"

static int fail_hash_add;

int __real_flb_hash_table_add(struct flb_hash_table *ht, const char *key,
                              int key_len, void *val, ssize_t val_size);

int __wrap_flb_hash_table_add(struct flb_hash_table *ht, const char *key,
                              int key_len, void *val, ssize_t val_size)
{
    if (fail_hash_add) {
        fail_hash_add = 0;
        return -1;
    }
    return __real_flb_hash_table_add(ht, key, key_len, val, val_size);
}

static void test_env_var_overwrite_hash_failure(void)
{
    struct flb_env *env;
    struct mk_list *head;
    struct flb_env_var *var;
    const char *value;
    int count;
    int ret;

    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        return;
    }

    ret = flb_env_set(env, "HASH_FAIL_VAR", "old_value");
    TEST_CHECK(ret >= 0);

    fail_hash_add = 1;
    ret = flb_env_set(env, "HASH_FAIL_VAR", "new_value");
    fail_hash_add = 0;
    TEST_CHECK(ret == -1);

    /* The previous value must still be readable */
    value = flb_env_get(env, "HASH_FAIL_VAR");
    if (!TEST_CHECK(value != NULL && strcmp(value, "old_value") == 0)) {
        TEST_MSG("Got=%s expect=old_value", value ? value : "(null)");
    }

    count = 0;
    mk_list_foreach(head, &env->vars) {
        var = mk_list_entry(head, struct flb_env_var, _head);
        if (var->name && strcmp(var->name, "HASH_FAIL_VAR") == 0) {
            count++;
            if (!TEST_CHECK(var->value != NULL &&
                            strcmp(var->value, "old_value") == 0)) {
                TEST_MSG("list entry holds %s",
                         var->value ? var->value : "(null)");
            }
        }
    }
    if (!TEST_CHECK(count == 1)) {
        TEST_MSG("expected 1 entry, found %d", count);
    }

    flb_env_destroy(env);
}

TEST_LIST = {
    { "env_var_overwrite_hash_failure", test_env_var_overwrite_hash_failure },
    { 0 }
};
