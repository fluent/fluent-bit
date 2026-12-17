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

static void processor_sampling_init(void)
{
    /* Fail during rule validation, then in the backend's boolean conversion. */
    check_sampling_init("probabilistic", "unknown_rule", FLB_PROCESSOR_FAILURE);
    check_sampling_init("tail", "legacy_reconcile", FLB_PROCESSOR_FAILURE);
    check_sampling_init("probabilistic", NULL, FLB_PROCESSOR_SUCCESS);
}

static struct cfl_kvlist *attribute_condition(const char *type, const char *key,
                                              const char *match_type)
{
    struct cfl_kvlist *condition;

    condition = cfl_kvlist_create();
    TEST_ASSERT(condition != NULL);
    TEST_ASSERT(cfl_kvlist_insert_string(condition, "type", (char *) type) == 0);
    TEST_ASSERT(cfl_kvlist_insert_string(condition, "key", (char *) key) == 0);
    TEST_ASSERT(cfl_kvlist_insert_string(condition, "match_type", (char *) match_type) == 0);

    return condition;
}

/*
 * Create a sampling processor with one condition, which this function takes
 * ownership of. Return -1 if the processor fails to start, otherwise the
 * result of the condition for a span with 'http.status_code' set to 200 and
 * 'error' set to false.
 */
static int check_attribute_condition(struct cfl_kvlist *condition)
{
    int ret = -1;
    struct flb_config *config;
    struct flb_processor *proc;
    struct flb_processor_unit *unit;
    struct flb_processor_instance *ins;
    struct sampling *ctx;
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

    list = cfl_array_create(1);
    TEST_ASSERT(list != NULL);
    TEST_ASSERT(cfl_array_append_kvlist(list, condition) == 0);
    conditions = cfl_variant_create_from_array(list);
    TEST_ASSERT(conditions != NULL);
    TEST_ASSERT(flb_processor_unit_set_property(unit, "conditions", conditions) == 0);

    if (flb_processor_init(proc) == FLB_PROCESSOR_SUCCESS) {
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
        TEST_ASSERT(ctr_span_set_attribute_int64(span, "http.status_code", 200) == 0);
        TEST_ASSERT(ctr_span_set_attribute_bool(span, "error", FLB_FALSE) == 0);

        ret = sampling_conditions_check(ctx, ctx->sampling_conditions, NULL, span);
        ctr_destroy(trace);
    }

    flb_processor_destroy(proc);
    cfl_variant_destroy(conditions);
    flb_sched_ctx_set(NULL);
    flb_config_exit(config);

    return ret;
}

static void processor_sampling_numeric_condition(void)
{
    struct cfl_kvlist *cond;

    /* exists does not need min_value or max_value */
    cond = attribute_condition("numeric_attribute", "http.status_code", "exists");
    TEST_CHECK(check_attribute_condition(cond) == FLB_TRUE);

    cond = attribute_condition("numeric_attribute", "http.method", "exists");
    TEST_CHECK(check_attribute_condition(cond) == FLB_FALSE);

    /* exists ignores the order of min_value and max_value */
    cond = attribute_condition("numeric_attribute", "http.status_code", "exists");
    TEST_ASSERT(cfl_kvlist_insert_int64(cond, "min_value", 500) == 0);
    TEST_ASSERT(cfl_kvlist_insert_int64(cond, "max_value", 100) == 0);
    TEST_CHECK(check_attribute_condition(cond) == FLB_TRUE);

    /* values that are given are still checked for type */
    cond = attribute_condition("numeric_attribute", "http.status_code", "exists");
    TEST_ASSERT(cfl_kvlist_insert_string(cond, "min_value", "100") == 0);
    TEST_CHECK(check_attribute_condition(cond) == -1);

    /* strict needs both values, in order */
    cond = attribute_condition("numeric_attribute", "http.status_code", "strict");
    TEST_CHECK(check_attribute_condition(cond) == -1);

    cond = attribute_condition("numeric_attribute", "http.status_code", "strict");
    TEST_ASSERT(cfl_kvlist_insert_int64(cond, "min_value", 100) == 0);
    TEST_CHECK(check_attribute_condition(cond) == -1);

    cond = attribute_condition("numeric_attribute", "http.status_code", "strict");
    TEST_ASSERT(cfl_kvlist_insert_int64(cond, "min_value", 500) == 0);
    TEST_ASSERT(cfl_kvlist_insert_int64(cond, "max_value", 100) == 0);
    TEST_CHECK(check_attribute_condition(cond) == -1);

    cond = attribute_condition("numeric_attribute", "http.status_code", "strict");
    TEST_ASSERT(cfl_kvlist_insert_int64(cond, "min_value", 100) == 0);
    TEST_ASSERT(cfl_kvlist_insert_int64(cond, "max_value", 299) == 0);
    TEST_CHECK(check_attribute_condition(cond) == FLB_TRUE);
}

static void processor_sampling_boolean_condition(void)
{
    struct cfl_kvlist *cond;

    /* exists does not need a value */
    cond = attribute_condition("boolean_attribute", "error", "exists");
    TEST_CHECK(check_attribute_condition(cond) == FLB_TRUE);

    cond = attribute_condition("boolean_attribute", "retry", "exists");
    TEST_CHECK(check_attribute_condition(cond) == FLB_FALSE);

    /* a value that is given is still checked for type */
    cond = attribute_condition("boolean_attribute", "error", "exists");
    TEST_ASSERT(cfl_kvlist_insert_string(cond, "value", "true") == 0);
    TEST_CHECK(check_attribute_condition(cond) == -1);

    /* strict needs a value */
    cond = attribute_condition("boolean_attribute", "error", "strict");
    TEST_CHECK(check_attribute_condition(cond) == -1);

    cond = attribute_condition("boolean_attribute", "error", "strict");
    TEST_ASSERT(cfl_kvlist_insert_bool(cond, "value", FLB_FALSE) == 0);
    TEST_CHECK(check_attribute_condition(cond) == FLB_TRUE);
}

/*
 * Rejected string_attribute conditions: run under Valgrind or ASan to check
 * that the key and the values already parsed are freed.
 */
static void processor_sampling_string_condition_errors(void)
{
    struct cfl_kvlist *cond;
    struct cfl_array *values;

    /* a valid pattern followed by an invalid one */
    cond = attribute_condition("string_attribute", "http.route", "regex");
    values = cfl_array_create(2);
    TEST_ASSERT(values != NULL);
    TEST_ASSERT(cfl_array_append_string(values, "^/api/") == 0);
    TEST_ASSERT(cfl_array_append_string(values, "(") == 0);
    TEST_ASSERT(cfl_kvlist_insert_array(cond, "values", values) == 0);
    TEST_CHECK(check_attribute_condition(cond) == -1);

    /* a valid value followed by one that is not a string */
    cond = attribute_condition("string_attribute", "http.route", "strict");
    values = cfl_array_create(2);
    TEST_ASSERT(values != NULL);
    TEST_ASSERT(cfl_array_append_string(values, "/api/users") == 0);
    TEST_ASSERT(cfl_array_append_int64(values, 1) == 0);
    TEST_ASSERT(cfl_kvlist_insert_array(cond, "values", values) == 0);
    TEST_CHECK(check_attribute_condition(cond) == -1);

    /* strict needs values */
    cond = attribute_condition("string_attribute", "http.route", "strict");
    TEST_CHECK(check_attribute_condition(cond) == -1);

    /* an invalid match_type */
    cond = attribute_condition("string_attribute", "http.route", "prefix");
    TEST_CHECK(check_attribute_condition(cond) == -1);
}

TEST_LIST = {
    {"processor_sampling_init", processor_sampling_init},
    {"processor_sampling_numeric_condition", processor_sampling_numeric_condition},
    {"processor_sampling_boolean_condition", processor_sampling_boolean_condition},
    {"processor_sampling_string_condition_errors", processor_sampling_string_condition_errors},
    {NULL, NULL}
};
