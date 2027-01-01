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
#include <fluent-bit/flb_scheduler.h>
#include <cfl/cfl_kvlist.h>
#include <cfl/cfl_variant.h>

#include "flb_tests_internal.h"
#include "../../plugins/processor_sampling/sampling.h"

static void check_sampling_init(const char *type, const char *key, int expected)
{
    struct flb_config *config;
    struct flb_processor *proc;
    struct flb_processor_unit *unit;
    struct flb_processor_instance *ins;
    struct cfl_kvlist *map;
    struct cfl_variant *settings = NULL;

    flb_init_env();
    config = flb_config_init();
    TEST_ASSERT(config != NULL);
    config->evl = mk_event_loop_create(64);
    TEST_ASSERT(config->evl != NULL);
    config->sched = flb_sched_create(config, config->evl);
    TEST_ASSERT(config->sched != NULL);
    flb_sched_ctx_set(config->sched);
    proc = flb_processor_create(config, "sampling", NULL, 0);
    TEST_ASSERT(proc != NULL);
    unit = flb_processor_unit_create(proc, FLB_PROCESSOR_TRACES, "sampling");
    TEST_ASSERT(unit != NULL);
    TEST_ASSERT(flb_processor_unit_set_property_str(unit, "type", type) == 0);
    if (key) {
        map = cfl_kvlist_create();
        TEST_ASSERT(map != NULL);
        TEST_ASSERT(cfl_kvlist_insert_string(map, (char *) key, "invalid") == 0);
        settings = cfl_variant_create_from_kvlist(map);
        TEST_ASSERT(settings != NULL);
        TEST_ASSERT(flb_processor_unit_set_property(unit, "sampling_settings", settings) == 0);
    }

    ins = unit->ctx;
    TEST_CHECK(flb_processor_init(proc) == expected);
    TEST_CHECK((ins->context != NULL) == (expected == FLB_PROCESSOR_SUCCESS));
    flb_processor_destroy(proc);
    cfl_variant_destroy(settings);
    flb_sched_ctx_set(NULL);
    flb_config_exit(config);
}

/*
 * Create a sampling processor with one string_attribute condition, then
 * check it against a span whose 'http.route' attribute is 'route'.
 */
static int check_string_condition(const char *match_type, const char *value,
                                  const char *route)
{
    int ret = -1;
    struct flb_config *config;
    struct flb_processor *proc;
    struct flb_processor_unit *unit;
    struct flb_processor_instance *ins;
    struct sampling *ctx;
    struct cfl_kvlist *condition;
    struct cfl_array *values;
    struct cfl_array *list;
    struct cfl_variant *conditions;
    struct ctrace *trace;
    struct ctrace_resource_span *resource_span;
    struct ctrace_scope_span *scope_span;
    struct ctrace_span *span;

    flb_init_env();
    config = flb_config_init();
    TEST_ASSERT(config != NULL);
    config->evl = mk_event_loop_create(64);
    TEST_ASSERT(config->evl != NULL);
    config->sched = flb_sched_create(config, config->evl);
    TEST_ASSERT(config->sched != NULL);
    flb_sched_ctx_set(config->sched);
    proc = flb_processor_create(config, "sampling", NULL, 0);
    TEST_ASSERT(proc != NULL);
    unit = flb_processor_unit_create(proc, FLB_PROCESSOR_TRACES, "sampling");
    TEST_ASSERT(unit != NULL);
    TEST_ASSERT(flb_processor_unit_set_property_str(unit, "type", "probabilistic") == 0);

    condition = cfl_kvlist_create();
    TEST_ASSERT(condition != NULL);
    TEST_ASSERT(cfl_kvlist_insert_string(condition, "type", "string_attribute") == 0);
    TEST_ASSERT(cfl_kvlist_insert_string(condition, "key", "http.route") == 0);
    TEST_ASSERT(cfl_kvlist_insert_string(condition, "match_type", (char *) match_type) == 0);
    values = cfl_array_create(1);
    TEST_ASSERT(values != NULL);
    TEST_ASSERT(cfl_array_append_string(values, (char *) value) == 0);
    TEST_ASSERT(cfl_kvlist_insert_array(condition, "values", values) == 0);
    list = cfl_array_create(1);
    TEST_ASSERT(list != NULL);
    TEST_ASSERT(cfl_array_append_kvlist(list, condition) == 0);
    conditions = cfl_variant_create_from_array(list);
    TEST_ASSERT(conditions != NULL);
    TEST_ASSERT(flb_processor_unit_set_property(unit, "conditions", conditions) == 0);
    TEST_ASSERT(flb_processor_init(proc) == FLB_PROCESSOR_SUCCESS);

    ins = unit->ctx;
    ctx = ins->context;
    TEST_ASSERT(ctx != NULL && ctx->sampling_conditions != NULL);

    trace = ctr_create(NULL);
    TEST_ASSERT(trace != NULL);
    resource_span = ctr_resource_span_create(trace);
    TEST_ASSERT(resource_span != NULL);
    scope_span = ctr_scope_span_create(resource_span);
    TEST_ASSERT(scope_span != NULL);
    span = ctr_span_create(trace, scope_span, "request", NULL);
    TEST_ASSERT(span != NULL);
    TEST_ASSERT(ctr_span_set_attribute_string(span, "http.route", (char *) route) == 0);

    ret = sampling_conditions_check(ctx, ctx->sampling_conditions, NULL, span);

    ctr_destroy(trace);
    flb_processor_destroy(proc);
    cfl_variant_destroy(conditions);
    flb_sched_ctx_set(NULL);
    flb_config_exit(config);

    return ret;
}

static void processor_sampling_string_condition(void)
{
    TEST_CHECK(check_string_condition("strict", "/api/users", "/api/users") == FLB_TRUE);
    TEST_CHECK(check_string_condition("strict", "/api/users", "/health") == FLB_FALSE);
    TEST_CHECK(check_string_condition("regex", "^/api/", "/api/users") == FLB_TRUE);
    TEST_CHECK(check_string_condition("regex", "^/api/", "/health") == FLB_FALSE);
}

static void processor_sampling_init(void)
{
    /* Fail during rule validation, then in the backend's boolean conversion. */
    check_sampling_init("probabilistic", "unknown_rule", FLB_PROCESSOR_FAILURE);
    check_sampling_init("tail", "legacy_reconcile", FLB_PROCESSOR_FAILURE);
    check_sampling_init("probabilistic", NULL, FLB_PROCESSOR_SUCCESS);
}

TEST_LIST = {
    {"processor_sampling_string_condition", processor_sampling_string_condition},
    {"processor_sampling_init", processor_sampling_init},
    {NULL, NULL}
};
