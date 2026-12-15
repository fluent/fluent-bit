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

#include <fluent-bit/flb_lib.h>
#include <fluent-bit/flb_processor.h>
#include <cfl/cfl_arena.h>
#include <cfl/cfl_kvlist.h>
#include <cmetrics/cmetrics.h>

#include "flb_tests_internal.h"

static void processor_envelope_insert_failure(void)
{
    struct flb_config *config;
    struct flb_processor *proc;
    struct cfl_arena *arena;
    struct cmt *input;
    void *output = NULL;
    size_t output_size = 0;

    flb_init_env();
    config = flb_config_init();
    TEST_ASSERT(config != NULL);
    proc = flb_processor_create(config, "envelope", NULL, 0);
    TEST_ASSERT(proc != NULL);
    TEST_ASSERT(flb_processor_unit_create(proc, FLB_PROCESSOR_METRICS,
                                         "opentelemetry_envelope") != NULL);
    TEST_ASSERT(flb_processor_init(proc) == 0);
    input = cmt_create();
    TEST_ASSERT(input != NULL);

    /* An arena parent rejects the heap child. Valgrind checks the child is freed. */
    arena = cfl_arena_create(4096);
    TEST_ASSERT(arena != NULL);
    cfl_kvlist_destroy(input->external_metadata);
    input->external_metadata = cfl_kvlist_create_in(arena);
    TEST_ASSERT(input->external_metadata != NULL);
    TEST_CHECK(flb_processor_run(proc, 0, FLB_PROCESSOR_METRICS, "test", 4,
                                input, 0, &output, &output_size) == FLB_PROCESSOR_FAILURE);
    TEST_CHECK(cfl_kvlist_count(input->external_metadata) == 0);
    TEST_CHECK(output == NULL);

    cmt_destroy(input);
    cfl_arena_destroy(arena);
    flb_processor_destroy(proc);
    flb_config_exit(config);
}

TEST_LIST = {
    {"processor_envelope_insert_failure", processor_envelope_insert_failure},
    {NULL, NULL}
};
