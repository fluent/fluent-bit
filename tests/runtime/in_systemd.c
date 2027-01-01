/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2015-2022 The Fluent Bit Authors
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
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_record_accessor.h>
#include <fluent-bit/flb_ra_key.h>

#include "flb_tests_runtime.h"

#if defined(FLB_HAVE_SQLDB) && defined(FLB_HAVE_SYSTEMD)
#include <sqlite3.h>
#include <systemd/sd-journal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#endif

static void cb_check_cfl_variant_properties(void *ctx, int ffd,
                                            int res_ret, void *res_data, size_t res_size,
                                            void *data)
{
    flb_sds_t output;
    char *result = NULL;
    int *expected = data;

    TEST_CHECK(res_ret == *expected);
    if (*expected == -1) {
        TEST_CHECK(res_data == NULL);
        TEST_CHECK(res_size == 0);
        return;
    }

    /* Convert from msgpack to JSON */
    TEST_ASSERT(res_data != NULL);
    output = flb_msgpack_raw_to_json_sds(res_data, res_size, FLB_TRUE);
    TEST_ASSERT(output != NULL);

    result = strstr(output, "\"MESSAGE\":\"test native message with multiple values\"");
    if (TEST_CHECK(result != NULL)) {
        TEST_MSG("output:%s\n", output);
    }

    result = strstr(output, "\"KEY\":[\"value1\",\"value4\",\"another\"]");
    if (TEST_CHECK(result != NULL)) {
        TEST_MSG("output:%s\n", output);
    }

    result = strstr(output, "\"KEY2\":[\"value2\",\"value3\",\"value5\",\"value10\",\"final_field\"]");
    if (TEST_CHECK(result != NULL)) {
        TEST_MSG("output:%s\n", output);
    }

    result = strstr(output, "\"KEY3\":[\"howdy\",\"prettygood\",\"wow\"]");
    if (TEST_CHECK(result != NULL)) {
        TEST_MSG("output:%s\n", output);
    }

    flb_sds_destroy(output);
}

void flb_test_duplicated_keys()
{
    int ret;
    int expected = -1;
    int in_ffd;
    int out_ffd;
    flb_ctx_t *ctx;
    char *message = "MESSAGE=test native message with multiple values\nKEY=value1\nKEY=value4\n"
        "KEY2=value2\nKEY=another\nKEY2=value3\nKEY2=value5\nKEY3=howdy\nKEY3=prettygood\nKEY2=value10\n"
        "KEY3=wow\nKEY2=final_field\n";

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx,
                    "flush", "2",
                    "grace", "1",
                    "Log_Level", "error",
                    NULL);

    /* Systemd */
    in_ffd = flb_input(ctx, (char *) "systemd", NULL);
    flb_input_set(ctx, in_ffd,
                  "tag", "test",
                  "Read_From_Tail", "On",
                  NULL);


    out_ffd = flb_output(ctx, (char *) "null", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Enable test mode */
    ret = flb_input_set_test(ctx, in_ffd, "formatter",
                             cb_check_cfl_variant_properties,
                             &expected);
    TEST_CHECK(ret == 0);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* A NULL input makes cfl_utils_split fail before the next valid record. */
    ret = flb_lib_push(ctx, in_ffd, NULL, 0);
    TEST_CHECK(ret == 0);

    expected = 0;
    ret = flb_lib_push(ctx, in_ffd, message, strlen(message));
    TEST_CHECK(ret == 0);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

void flb_test_namespace()
{
    int ret;
    int in_ffd;
    int out_ffd;
    flb_ctx_t *ctx;

    ctx = flb_create();
    TEST_ASSERT(ctx != NULL);

    TEST_CHECK(flb_service_set(ctx,
                               "flush", "2",
                               "grace", "1",
                               "log_level", "error",
                               NULL) == 0);

    in_ffd = flb_input(ctx, (char *) "systemd", NULL);
    TEST_ASSERT(in_ffd >= 0);
    TEST_CHECK(flb_input_set(ctx, in_ffd,
                             "tag", "test",
                             "namespace", "fluent-bit-test-nonexistent",
                             "read_from_tail", "on",
                             NULL) == 0);

    out_ffd = flb_output(ctx, (char *) "null", NULL);
    TEST_ASSERT(out_ffd >= 0);
    TEST_CHECK(flb_output_set(ctx, out_ffd,
                              "match", "test",
                              NULL) == 0);

    ret = flb_start(ctx);
#ifdef FLB_HAVE_SYSTEMD_JOURNAL_NAMESPACE
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        flb_stop(ctx);
    }
#else
    TEST_CHECK(ret == -1);
#endif

    flb_destroy(ctx);
}

void flb_test_namespace_path_conflict()
{
    int in_ffd;
    int out_ffd;
    flb_ctx_t *ctx;

    ctx = flb_create();
    TEST_ASSERT(ctx != NULL);

    TEST_CHECK(flb_service_set(ctx,
                               "flush", "2",
                               "grace", "1",
                               "log_level", "error",
                               NULL) == 0);

    in_ffd = flb_input(ctx, (char *) "systemd", NULL);
    TEST_ASSERT(in_ffd >= 0);
    TEST_CHECK(flb_input_set(ctx, in_ffd,
                             "tag", "test",
                             "path", "/",
                             "namespace", "fluent-bit-test",
                             NULL) == 0);

    out_ffd = flb_output(ctx, (char *) "null", NULL);
    TEST_ASSERT(out_ffd >= 0);
    TEST_CHECK(flb_output_set(ctx, out_ffd,
                              "match", "test",
                              NULL) == 0);

    TEST_CHECK(flb_start(ctx) == -1);
    flb_destroy(ctx);
}

#if defined(FLB_HAVE_SQLDB) && defined(FLB_HAVE_SYSTEMD)
static void remove_db(const char *path)
{
    int i;
    char name[512];
    const char *suffix[] = { "", "-wal", "-shm", "-journal" };

    for (i = 0; i < 4; i++) {
        snprintf(name, sizeof(name), "%s%s", path, suffix[i]);
        unlink(name);
    }
}

/* Returns the number of stored cursor rows, or -1 if the DB cannot be read. */
static int cursor_rows(const char *path, int *null_rows)
{
    int rows = -1;
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;

    *null_rows = 0;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        goto out;
    }
    if (sqlite3_prepare_v2(db,
                           "SELECT COUNT(*), SUM(cursor = '(null)') "
                           "FROM in_systemd_cursor;",
                           -1, &stmt, NULL) != SQLITE_OK) {
        goto out;
    }
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        rows = sqlite3_column_int(stmt, 0);
        *null_rows = sqlite3_column_int(stmt, 1);
    }

out:
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rows;
}

/* Copies the stored cursor into out. Returns 0 when a row was read. */
static int cursor_read(const char *path, char *out, size_t size)
{
    int ret = -1;
    const unsigned char *text;
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;

    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        goto out;
    }
    if (sqlite3_prepare_v2(db, "SELECT cursor FROM in_systemd_cursor;",
                           -1, &stmt, NULL) != SQLITE_OK) {
        goto out;
    }
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        text = sqlite3_column_text(stmt, 0);
        snprintf(out, size, "%s", text ? (const char *) text : "");
        ret = 0;
    }

out:
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return ret;
}

/*
 * Start in_systemd with a DB, optionally write one journal entry matching
 * SYSLOG_IDENTIFIER=fb-rt-match, then stop. Read_From_Tail is on.
 */
static void systemd_run(const char *db_path, const char *filter, int send_entry)
{
    int ret;
    int in_ffd;
    int out_ffd;
    flb_ctx_t *ctx;

    ctx = flb_create();
    TEST_ASSERT(ctx != NULL);
    flb_service_set(ctx, "flush", "1", "grace", "1", "log_level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "systemd", NULL);
    TEST_ASSERT(in_ffd >= 0);
    flb_input_set(ctx, in_ffd,
                  "tag", "test",
                  "read_from_tail", "on",
                  "db", db_path,
                  "db.sync", "off",
                  "systemd_filter", filter,
                  NULL);

    out_ffd = flb_output(ctx, (char *) "null", NULL);
    TEST_ASSERT(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        sleep(1);
        if (send_entry) {
            ret = sd_journal_send("SYSLOG_IDENTIFIER=fb-rt-match",
                                  "MESSAGE=in_systemd runtime test", NULL);
            TEST_CHECK(ret == 0);
        }
        /* journald writes asynchronously; 2s was flaky on a busy host */
        sleep(4);
        flb_stop(ctx);
    }
    flb_destroy(ctx);
}

/* Sparse input: no entry matches, so no NULL cursor may be persisted. */
void flb_test_null_cursor_not_persisted()
{
    int nulls = 0;
    const char *path = "/tmp/fb-rt-null-cursor-a.db";

    remove_db(path);
    systemd_run(path, "SYSLOG_IDENTIFIER=fb-rt-nomatch", 0);

    TEST_CHECK(cursor_rows(path, &nulls) == 0);
    TEST_CHECK(nulls == 0);
    remove_db(path);
}

/* A DB already holding the bad '(null)' cursor must be healed on startup. */
void flb_test_legacy_null_cursor_healed()
{
    int nulls = 0;
    sqlite3 *db = NULL;
    const char *path = "/tmp/fb-rt-null-cursor-b.db";

    remove_db(path);
    TEST_CHECK(sqlite3_open(path, &db) == SQLITE_OK);
    sqlite3_exec(db,
                 "CREATE TABLE in_systemd_cursor (cursor TEXT NOT NULL, updated INTEGER);"
                 "INSERT INTO in_systemd_cursor VALUES ('(null)', 0);",
                 NULL, NULL, NULL);
    sqlite3_close(db);

    systemd_run(path, "SYSLOG_IDENTIFIER=fb-rt-nomatch", 0);

    TEST_CHECK(cursor_rows(path, &nulls) == 0);
    TEST_CHECK(nulls == 0);
    remove_db(path);
}

/* The first valid cursor is stored, then updated in place on later entries. */
void flb_test_cursor_insert_then_update()
{
    int nulls = 0;
    char first[512] = { 0 };
    char second[512] = { 0 };
    const char *path = "/tmp/fb-rt-null-cursor-c.db";

    remove_db(path);

    systemd_run(path, "SYSLOG_IDENTIFIER=fb-rt-match", 1);
    TEST_CHECK(cursor_rows(path, &nulls) == 1);
    TEST_CHECK(nulls == 0);
    TEST_CHECK(cursor_read(path, first, sizeof(first)) == 0);
    TEST_CHECK(strncmp(first, "s=", 2) == 0 && strstr(first, ";i=") != NULL);

    systemd_run(path, "SYSLOG_IDENTIFIER=fb-rt-match", 1);
    TEST_CHECK(cursor_rows(path, &nulls) == 1);
    TEST_CHECK(cursor_read(path, second, sizeof(second)) == 0);
    TEST_CHECK(strcmp(first, second) != 0);

    remove_db(path);
}
#endif

/* Test list */
TEST_LIST = {
    { "duplicated_keys", flb_test_duplicated_keys },
    { "namespace", flb_test_namespace },
    { "namespace_path_conflict", flb_test_namespace_path_conflict },
#if defined(FLB_HAVE_SQLDB) && defined(FLB_HAVE_SYSTEMD)
    { "null_cursor_not_persisted", flb_test_null_cursor_not_persisted },
    { "legacy_null_cursor_healed", flb_test_legacy_null_cursor_healed },
    { "cursor_insert_then_update", flb_test_cursor_insert_then_update },
#endif
    { NULL, NULL}
};
