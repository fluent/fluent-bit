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

#include <stdio.h>
#include <fluent-bit.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_time.h>
#ifdef FLB_HAVE_SQLDB
#include <fluent-bit/flb_sqldb.h>
#endif
#include "flb_tests_runtime.h"

/*
 * Channels that must not exist on the host. The names are deliberately
 * implausible; the tests rely on subscription to them failing with
 * ERROR_EVT_CHANNEL_NOT_FOUND.
 */
#define MISSING_CHANNEL_A "FlbTestMissingChannelA"
#define MISSING_CHANNEL_B "FlbTestMissingChannelB"

/*
 * All channels of the instance are missing and tolerated: the engine must
 * start, survive collection cycles and stop cleanly. Before the fix,
 * ctx->active_channel was NULL and the first collection cycle crashed the
 * process (NULL dereference in mk_list_foreach).
 */
void flb_test_winevtlog_all_channels_missing_ignored(void)
{
    int ret;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);

    in_ffd = flb_input(ctx, (char *) "winevtlog", NULL);
    TEST_CHECK(in_ffd >= 0);
    ret = flb_input_set(ctx, in_ffd,
                        "channels", MISSING_CHANNEL_A,
                        "ignore_missing_channels", "true",
                        "interval_sec", "1",
                        NULL);
    TEST_CHECK(ret == 0);

    out_ffd = flb_output(ctx, (char *) "null", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Let at least two collection cycles run (interval_sec=1) */
    flb_time_msleep(2500);

    flb_stop(ctx);
    flb_destroy(ctx);
}

/* Same as above but with several missing channels in one instance */
void flb_test_winevtlog_multiple_missing_channels_ignored(void)
{
    int ret;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);

    in_ffd = flb_input(ctx, (char *) "winevtlog", NULL);
    TEST_CHECK(in_ffd >= 0);
    ret = flb_input_set(ctx, in_ffd,
                        "channels", MISSING_CHANNEL_A "," MISSING_CHANNEL_B,
                        "ignore_missing_channels", "true",
                        "interval_sec", "1",
                        NULL);
    TEST_CHECK(ret == 0);

    out_ffd = flb_output(ctx, (char *) "null", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    flb_time_msleep(2500);

    flb_stop(ctx);
    flb_destroy(ctx);
}

/*
 * A mix of one existing channel ('Application' always exists on Windows)
 * and one missing channel: the missing one is skipped, the instance keeps
 * working. This was already the behavior before the fix and must not
 * regress.
 */
void flb_test_winevtlog_mixed_channels_ignored(void)
{
    int ret;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);

    in_ffd = flb_input(ctx, (char *) "winevtlog", NULL);
    TEST_CHECK(in_ffd >= 0);
    ret = flb_input_set(ctx, in_ffd,
                        "channels", "Application," MISSING_CHANNEL_A,
                        "ignore_missing_channels", "true",
                        "interval_sec", "1",
                        NULL);
    TEST_CHECK(ret == 0);

    out_ffd = flb_output(ctx, (char *) "null", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    flb_time_msleep(2500);

    flb_stop(ctx);
    flb_destroy(ctx);
}

/*
 * Without ignore_missing_channels, a missing channel must keep failing
 * initialization (documented behavior: "Subscribe at least one").
 */
void flb_test_winevtlog_missing_channel_fails_without_ignore(void)
{
    int ret;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);

    in_ffd = flb_input(ctx, (char *) "winevtlog", NULL);
    TEST_CHECK(in_ffd >= 0);
    ret = flb_input_set(ctx, in_ffd,
                        "channels", MISSING_CHANNEL_A,
                        NULL);
    TEST_CHECK(ret == 0);

    out_ffd = flb_output(ctx, (char *) "null", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret != 0);

    flb_destroy(ctx);
}

#ifdef FLB_HAVE_SQLDB
static void make_winevtlog_test_db_path(char *buf, size_t size,
                                        const char *suffix)
{
    char tmp_dir[MAX_PATH];
    DWORD len;

    len = GetTempPathA(sizeof(tmp_dir), tmp_dir);
    if (len == 0 || len >= sizeof(tmp_dir)) {
        snprintf(buf, size, "flb_winevtlog_%s.db", suffix);
        return;
    }

    snprintf(buf, size, "%sflb_winevtlog_%lu_%s.db",
             tmp_dir, (unsigned long) GetCurrentProcessId(), suffix);
}

static void cleanup_winevtlog_test_db(const char *path)
{
    char sidecar[MAX_PATH + 32];

    remove(path);
    snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
    remove(sidecar);
    snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
    remove(sidecar);
    snprintf(sidecar, sizeof(sidecar), "%s-journal", path);
    remove(sidecar);
}

/*
 * Two threaded winevtlog instances sharing the same SQLite database file while
 * draining existing events with a small read_limit_per_cycle (exercising
 * signal_event re-arming across cycles and shared sqldb locking).
 */
void flb_test_winevtlog_shared_sqlite_threaded_instances(void)
{
    int ret;
    int in_app;
    int in_sys;
    int out_ffd;
    int row_count = -1;
    char db_path[MAX_PATH + 64];
    flb_ctx_t *ctx;
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;

    make_winevtlog_test_db_path(db_path, sizeof(db_path), "shared_threaded");
    cleanup_winevtlog_test_db(db_path);

    ctx = flb_create();
    if (!TEST_CHECK(ctx != NULL)) {
        return;
    }

    in_app = flb_input(ctx, (char *) "winevtlog", NULL);
    TEST_CHECK(in_app >= 0);
    ret = flb_input_set(ctx, in_app,
                        "channels", "Application",
                        "db", db_path,
                        "read_existing_events", "true",
                        "read_limit_per_cycle", "2048",
                        "interval_sec", "0",
                        "interval_nsec", "100000000",
                        "threaded", "true",
                        NULL);
    TEST_CHECK(ret == 0);

    in_sys = flb_input(ctx, (char *) "winevtlog", NULL);
    TEST_CHECK(in_sys >= 0);
    ret = flb_input_set(ctx, in_sys,
                        "channels", "System",
                        "db", db_path,
                        "read_existing_events", "true",
                        "read_limit_per_cycle", "2048",
                        "interval_sec", "0",
                        "interval_nsec", "100000000",
                        "threaded", "true",
                        NULL);
    TEST_CHECK(ret == 0);

    out_ffd = flb_output(ctx, (char *) "null", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    flb_time_msleep(2500);

    flb_stop(ctx);
    flb_destroy(ctx);

    ret = sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL);
    if (TEST_CHECK(ret == SQLITE_OK)) {
        ret = sqlite3_prepare_v2(db,
                                 "SELECT COUNT(*) FROM in_winevtlog_channels;",
                                 -1, &stmt, NULL);
        if (TEST_CHECK(ret == SQLITE_OK)) {
            if (TEST_CHECK(sqlite3_step(stmt) == SQLITE_ROW)) {
                row_count = sqlite3_column_int(stmt, 0);
                TEST_CHECK(row_count >= 0);
            }
            sqlite3_finalize(stmt);
        }
        sqlite3_close(db);
    }

    cleanup_winevtlog_test_db(db_path);
}

/*
 * Verify that stale and malformed bookmarks stored in SQLite fall back cleanly
 * without failing channel startup or clobbering read_existing_events across
 * channels.
 */
void flb_test_winevtlog_stale_bookmark_recovery(void)
{
    int ret;
    int in_ffd;
    int out_ffd;
    char db_path[MAX_PATH + 64];
    char *err_msg = NULL;
    flb_ctx_t *ctx;
    sqlite3 *db = NULL;
    const char *seed_sql =
        "CREATE TABLE IF NOT EXISTS in_winevtlog_channels ("
        "  name TEXT PRIMARY KEY,"
        "  bookmark_xml TEXT,"
        "  time_updated INTEGER,"
        "  created INTEGER"
        ");"
        "INSERT INTO in_winevtlog_channels VALUES ("
        "  'Application',"
        "  '<BookmarkList><Bookmark Channel=\"Application\" "
        "RecordId=\"9223372036854775800\" IsCurrent=\"true\"/></BookmarkList>',"
        "  1, 1"
        ");"
        "INSERT INTO in_winevtlog_channels VALUES ("
        "  'System', '<InvalidBookmarkXml', 1, 1"
        ");";

    make_winevtlog_test_db_path(db_path, sizeof(db_path), "stale_bookmark");
    cleanup_winevtlog_test_db(db_path);

    ret = sqlite3_open(db_path, &db);
    if (!TEST_CHECK(ret == SQLITE_OK)) {
        return;
    }

    ret = sqlite3_exec(db, seed_sql, NULL, NULL, &err_msg);
    if (!TEST_CHECK(ret == SQLITE_OK)) {
        sqlite3_free(err_msg);
        sqlite3_close(db);
        cleanup_winevtlog_test_db(db_path);
        return;
    }
    sqlite3_close(db);

    ctx = flb_create();
    if (!TEST_CHECK(ctx != NULL)) {
        cleanup_winevtlog_test_db(db_path);
        return;
    }

    in_ffd = flb_input(ctx, (char *) "winevtlog", NULL);
    TEST_CHECK(in_ffd >= 0);
    ret = flb_input_set(ctx, in_ffd,
                        "channels", "Application,System",
                        "db", db_path,
                        "read_existing_events", "true",
                        "interval_sec", "1",
                        NULL);
    TEST_CHECK(ret == 0);

    out_ffd = flb_output(ctx, (char *) "null", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    flb_time_msleep(1500);

    flb_stop(ctx);
    flb_destroy(ctx);

    cleanup_winevtlog_test_db(db_path);
}
#endif

/* Test list */
TEST_LIST = {
    {"all_channels_missing_ignored",
     flb_test_winevtlog_all_channels_missing_ignored},
    {"multiple_missing_channels_ignored",
     flb_test_winevtlog_multiple_missing_channels_ignored},
    {"mixed_channels_ignored",
     flb_test_winevtlog_mixed_channels_ignored},
    {"missing_channel_fails_without_ignore",
     flb_test_winevtlog_missing_channel_fails_without_ignore},
#ifdef FLB_HAVE_SQLDB
    {"shared_sqlite_threaded_instances",
     flb_test_winevtlog_shared_sqlite_threaded_instances},
    {"stale_bookmark_recovery",
     flb_test_winevtlog_stale_bookmark_recovery},
#endif
    {NULL, NULL}
};
