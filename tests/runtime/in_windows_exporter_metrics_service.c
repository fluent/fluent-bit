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
#include "flb_tests_runtime.h"
#include "../../plugins/in_windows_exporter_metrics/we_wmi_service.h"
#include "../../plugins/in_windows_exporter_metrics/we_wmi.h"

static int releases;

static void release_clause(flb_sds_t clause)
{
    releases++;
    flb_sds_destroy(clause);
}

#define flb_sds_destroy release_clause
#define we_wmi_service_init test_service_init
#define we_wmi_service_exit test_service_exit
#define we_wmi_service_update test_service_update
int test_service_exit(struct flb_we *ctx);
#include "../../plugins/in_windows_exporter_metrics/we_wmi_service.c"
#undef flb_sds_destroy

static void check_clause(const char *include_json, const char *exclude_json,
                         char *raw, int expected_ret, const char *expected)
{
    struct flb_input_instance ins = {0};
    struct flb_we ctx = {0};
    struct we_wmi_service_counters service = {0};
    struct wmi_query_spec info = {0};
    int type;

    ctx.ins = &ins;
    ctx.wmi_service = &service;
    service.info = &info;
    ctx.raw_where_clause = raw;
    if (include_json) {
        TEST_ASSERT(flb_pack_json(include_json, strlen(include_json), &ctx.service_include_buffer,
                                  &ctx.service_include_buffer_size, &type, NULL) == 0);
    }
    if (exclude_json) {
        TEST_ASSERT(flb_pack_json(exclude_json, strlen(exclude_json), &ctx.service_exclude_buffer,
                                  &ctx.service_exclude_buffer_size, &type, NULL) == 0);
    }

    releases = 0;
    TEST_CHECK(construct_where_clause(&ctx) == expected_ret);
    if (expected) {
        TEST_CHECK(releases == 0);
        TEST_ASSERT(info.where_clause != NULL);
        TEST_CHECK(strcmp(info.where_clause, expected) == 0);
        flb_sds_destroy(info.where_clause);
    }
    else {
        TEST_CHECK(info.where_clause == NULL);
        TEST_CHECK(releases == 1);
    }
    flb_free(ctx.service_include_buffer);
    flb_free(ctx.service_exclude_buffer);
}

static void test_filters(void)
{
    check_clause(NULL, NULL, NULL, 0, NULL);
    check_clause("{}", "{}", NULL, 0, NULL);
    check_clause("{\"Name\":\"A\"}", "{}", NULL, 0, "(Name='A')");
    check_clause("{}", "{\"Name\":\"B\"}", NULL, 0, "(Name!='B')");
    check_clause("{\"Name\":\"A\",\"State\":\"Run%\"}",
                 "{\"Name\":\"B%\",\"State\":\"Stopped\"}", "Started=true", 0,
                 "(Name='A' OR State LIKE 'Run%') AND (NOT Name LIKE 'B%' AND State!='Stopped')"
                 " AND (Started=true)");
    check_clause("{\"Name\":\"A%\",\"State\":1}", NULL, NULL, -2, NULL);
    check_clause(NULL, "{\"Name\":null}", NULL, -2, NULL);
}

TEST_LIST = {
    {"service_filters", test_filters},
    {NULL, NULL}
};
