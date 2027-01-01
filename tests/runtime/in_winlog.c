/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2026 The Fluent Bit Authors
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

#include <fluent-bit/flb_input_plugin.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_sqldb.h>
#include "flb_tests_runtime.h"
#include "../../plugins/in_winlog/winlog.h"

static size_t requested_size;
static int releases;

static void *fail_buffer(size_t size)
{
    requested_size = size;
    return NULL;
}

static void release_context(void *ptr)
{
    releases++;
    flb_free(ptr);
}

#define flb_input_config_map_set(ins, ctx) 0
#define flb_malloc fail_buffer
#define flb_free release_context
#define in_winlog_plugin test_winlog_plugin
#include "../../plugins/in_winlog/in_winlog.c"
#undef flb_input_config_map_set
#undef flb_malloc
#undef flb_free

static void test_buffer_failure(void)
{
    struct flb_input_instance ins = {0};

    TEST_CHECK(in_winlog_init(&ins, NULL, NULL) == -1);
    TEST_CHECK(requested_size == DEFAULT_BUFFER_SIZE);
    TEST_CHECK(releases == 1);
    TEST_CHECK(ins.context == NULL);
}

TEST_LIST = {
    {"buffer_failure", test_buffer_failure},
    {NULL, NULL}
};
