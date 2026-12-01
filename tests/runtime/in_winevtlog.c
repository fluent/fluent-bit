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

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <fluent-bit.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_mem.h>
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
struct winevtlog_rt_obs {
    volatile LONG app_records;
    volatile LONG sys_records;
};

static int cb_count_winevtlog_channels(void *record, size_t size, void *data)
{
    char *json;
    struct winevtlog_rt_obs *obs;

    (void) size;

    obs = (struct winevtlog_rt_obs *) data;
    json = (char *) record;

    if (obs != NULL && json != NULL) {
        if (strstr(json, "\"Channel\":\"Application\"") != NULL) {
            InterlockedIncrement(&obs->app_records);
        }
        else if (strstr(json, "\"Channel\":\"System\"") != NULL) {
            InterlockedIncrement(&obs->sys_records);
        }
    }

    flb_free(record);
    return 0;
}

static void emit_test_application_event(const char *msg)
{
    HANDLE evt_src;
    LPCSTR strings[1];

    evt_src = RegisterEventSourceA(NULL, "Application");
    if (evt_src != NULL) {
        strings[0] = msg;
        ReportEventA(evt_src, EVENTLOG_INFORMATION_TYPE, 0, 1000,
                     NULL, 1, 0, strings, NULL);
        DeregisterEventSource(evt_src);
    }
}

#define WINEVTLOG_TEST_STALE_RECORD_ID 9223372036854775800ULL
#define WINEVTLOG_TEST_RECOVERY_MS     10000ULL

static const char *find_xml_attr_value(const char *tag,
                                       const char *tag_end,
                                       const char *attr_name,
                                       size_t *out_len)
{
    size_t name_len;
    char quote;
    const char *p;
    const char *val_start;
    const char *val_end;

    name_len = strlen(attr_name);
    p = tag;

    while (p < tag_end) {
        while (p < tag_end &&
               (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
            p++;
        }
        if (p >= tag_end || *p == '>' || *p == '/') {
            break;
        }

        if ((size_t) (tag_end - p) > name_len &&
            _strnicmp(p, attr_name, name_len) == 0) {
            p += name_len;
            while (p < tag_end &&
                   (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
                p++;
            }
            if (p < tag_end && *p == '=') {
                p++;
                while (p < tag_end &&
                       (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
                    p++;
                }
                if (p < tag_end && (*p == '\'' || *p == '"')) {
                    quote = *p++;
                    val_start = p;
                    val_end = memchr(val_start, quote,
                                     (size_t) (tag_end - val_start));
                    if (val_end != NULL) {
                        *out_len = (size_t) (val_end - val_start);
                        return val_start;
                    }
                }
            }
        }

        while (p < tag_end &&
               *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
            if (*p == '\'' || *p == '"') {
                quote = *p++;
                while (p < tag_end && *p != quote) {
                    p++;
                }
            }
            if (p < tag_end) {
                p++;
            }
        }
    }

    return NULL;
}

static int bookmark_xml_extract_record_id(const char *xml,
                                          const char *channel_name,
                                          unsigned long long *out_record_id)
{
    int all_digits;
    size_t k = 0;
    size_t ch_len = 0;
    size_t rec_len = 0;
    char rec_buf[32];
    char *endp = NULL;
    unsigned long long parsed = 0;
    const char *cursor;
    const char *tag_end;
    const char *ch_val;
    const char *rec_val;

    if (xml == NULL || channel_name == NULL || out_record_id == NULL) {
        return FLB_FALSE;
    }

    if (strstr(xml, "</BookmarkList>") == NULL) {
        return FLB_FALSE;
    }

    cursor = xml;
    while ((cursor = strstr(cursor, "<Bookmark")) != NULL) {
        char next_ch = cursor[9];

        if (next_ch != ' ' && next_ch != '\t' &&
            next_ch != '\r' && next_ch != '\n') {
            cursor += 9;
            continue;
        }

        tag_end = strchr(cursor + 9, '>');
        if (tag_end == NULL) {
            break;
        }

        ch_val = find_xml_attr_value(cursor + 9, tag_end, "Channel", &ch_len);
        rec_val = find_xml_attr_value(cursor + 9, tag_end, "RecordId", &rec_len);
        if (ch_val != NULL && rec_val != NULL &&
            strlen(channel_name) == ch_len &&
            _strnicmp(ch_val, channel_name, ch_len) == 0 &&
            rec_len > 0 && rec_len < sizeof(rec_buf)) {
            memcpy(rec_buf, rec_val, rec_len);
            rec_buf[rec_len] = '\0';
            all_digits = FLB_TRUE;
            for (k = 0; k < rec_len; k++) {
                if (rec_buf[k] < '0' || rec_buf[k] > '9') {
                    all_digits = FLB_FALSE;
                    break;
                }
            }
            if (all_digits == FLB_TRUE) {
                errno = 0;
                parsed = strtoull(rec_buf, &endp, 10);
                if (errno == 0 && endp == rec_buf + rec_len && parsed > 0) {
                    *out_record_id = parsed;
                    return FLB_TRUE;
                }
            }
        }

        cursor = tag_end + 1;
    }

    return FLB_FALSE;
}

static int has_saved_channel_bookmark(const char *db_path,
                                      const char *channel_name,
                                      unsigned long long forbidden_record_id,
                                      const char *forbidden_substr)
{
    int ret;
    int valid = FLB_FALSE;
    unsigned long long record_id = 0;
    const unsigned char *col_xml;
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;

    ret = sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL);
    if (ret != SQLITE_OK) {
        if (db != NULL) {
            sqlite3_close(db);
        }
        return FLB_FALSE;
    }

    sqlite3_busy_timeout(db, 1000);
    ret = sqlite3_prepare_v2(db,
                             "SELECT bookmark_xml FROM in_winevtlog_channels "
                             "WHERE name = ?1 COLLATE NOCASE;",
                             -1, &stmt, NULL);
    if (ret == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, channel_name, -1, SQLITE_STATIC);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            col_xml = sqlite3_column_text(stmt, 0);
            if (col_xml != NULL &&
                bookmark_xml_extract_record_id((const char *) col_xml,
                                               channel_name,
                                               &record_id) == FLB_TRUE) {
                if ((forbidden_record_id == 0 ||
                     record_id != forbidden_record_id) &&
                    (forbidden_substr == NULL ||
                     strstr((const char *) col_xml, forbidden_substr) == NULL)) {
                    valid = FLB_TRUE;
                }
            }
        }
        sqlite3_finalize(stmt);
    }

    sqlite3_close(db);
    return valid;
}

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
    ULONGLONG deadline;
    int observed_before_stop = FLB_FALSE;
    char db_path[MAX_PATH + 64];
    flb_ctx_t *ctx;
    struct winevtlog_rt_obs obs;
    struct flb_lib_out_cb cb_data;

    memset(&obs, 0, sizeof(obs));
    memset(&cb_data, 0, sizeof(cb_data));
    cb_data.cb = cb_count_winevtlog_channels;
    cb_data.data = &obs;

    make_winevtlog_test_db_path(db_path, sizeof(db_path), "shared_threaded");
    cleanup_winevtlog_test_db(db_path);
    emit_test_application_event("flb_winevtlog_shared_sqlite_threaded_probe");

    ctx = flb_create();
    if (!TEST_CHECK(ctx != NULL)) {
        return;
    }
    flb_service_set(ctx, "Flush", "0.2", "Grace", "1", NULL);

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

    out_ffd = flb_output(ctx, (char *) "lib", &cb_data);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", "format", "json", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    deadline = GetTickCount64() + WINEVTLOG_TEST_RECOVERY_MS;
    while (GetTickCount64() < deadline) {
        if (InterlockedCompareExchange(&obs.app_records, 0, 0) > 0 &&
            InterlockedCompareExchange(&obs.sys_records, 0, 0) > 0 &&
            has_saved_channel_bookmark(db_path, "Application",
                                       0, NULL) == FLB_TRUE &&
            has_saved_channel_bookmark(db_path, "System",
                                       0, NULL) == FLB_TRUE) {
            /* SQLite probes can block; re-check the deadline afterwards */
            if (GetTickCount64() < deadline) {
                observed_before_stop = FLB_TRUE;
            }
            break;
        }
        flb_time_msleep(100);
    }

    TEST_CHECK(observed_before_stop == FLB_TRUE);

    flb_stop(ctx);
    flb_destroy(ctx);

    TEST_CHECK(InterlockedCompareExchange(&obs.app_records, 0, 0) > 0);
    TEST_CHECK(InterlockedCompareExchange(&obs.sys_records, 0, 0) > 0);
    TEST_CHECK(has_saved_channel_bookmark(db_path, "Application",
                                          0, NULL) == FLB_TRUE);
    TEST_CHECK(has_saved_channel_bookmark(db_path, "System",
                                          0, NULL) == FLB_TRUE);

    cleanup_winevtlog_test_db(db_path);
}

/*
 * Verify that stale and malformed bookmarks stored in SQLite fall back cleanly
 * without failing channel startup or clobbering read_existing_events across
 * channels, and that both channels deliver historical records and persist fresh
 * bookmarks.
 */
void flb_test_winevtlog_stale_bookmark_recovery(void)
{
    int ret;
    int in_ffd;
    int out_ffd;
    ULONGLONG deadline;
    int recovered_before_stop = FLB_FALSE;
    char db_path[MAX_PATH + 64];
    char *err_msg = NULL;
    flb_ctx_t *ctx;
    sqlite3 *db = NULL;
    struct winevtlog_rt_obs obs;
    struct flb_lib_out_cb cb_data;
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

    memset(&obs, 0, sizeof(obs));
    memset(&cb_data, 0, sizeof(cb_data));
    cb_data.cb = cb_count_winevtlog_channels;
    cb_data.data = &obs;

    make_winevtlog_test_db_path(db_path, sizeof(db_path), "stale_bookmark");
    cleanup_winevtlog_test_db(db_path);
    emit_test_application_event("flb_winevtlog_stale_bookmark_recovery_probe");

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
    flb_service_set(ctx, "Flush", "0.2", "Grace", "1", NULL);

    in_ffd = flb_input(ctx, (char *) "winevtlog", NULL);
    TEST_CHECK(in_ffd >= 0);
    ret = flb_input_set(ctx, in_ffd,
                        "channels", "Application,System",
                        "db", db_path,
                        "read_existing_events", "true",
                        "read_limit_per_cycle", "4096",
                        "interval_sec", "0",
                        "interval_nsec", "100000000",
                        NULL);
    TEST_CHECK(ret == 0);

    out_ffd = flb_output(ctx, (char *) "lib", &cb_data);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", "format", "json", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    deadline = GetTickCount64() + WINEVTLOG_TEST_RECOVERY_MS;
    while (GetTickCount64() < deadline) {
        if (InterlockedCompareExchange(&obs.app_records, 0, 0) > 0 &&
            InterlockedCompareExchange(&obs.sys_records, 0, 0) > 0 &&
            has_saved_channel_bookmark(db_path, "Application",
                                       WINEVTLOG_TEST_STALE_RECORD_ID,
                                       "9223372036854775800") == FLB_TRUE &&
            has_saved_channel_bookmark(db_path, "System",
                                       0, "<InvalidBookmarkXml") == FLB_TRUE) {
            /* SQLite probes can block; re-check the deadline afterwards */
            if (GetTickCount64() < deadline) {
                recovered_before_stop = FLB_TRUE;
            }
            break;
        }
        flb_time_msleep(100);
    }

    TEST_CHECK(recovered_before_stop == FLB_TRUE);

    flb_stop(ctx);
    flb_destroy(ctx);

    TEST_CHECK(InterlockedCompareExchange(&obs.app_records, 0, 0) > 0);
    TEST_CHECK(InterlockedCompareExchange(&obs.sys_records, 0, 0) > 0);
    TEST_CHECK(has_saved_channel_bookmark(db_path, "Application",
                                          WINEVTLOG_TEST_STALE_RECORD_ID,
                                          "9223372036854775800") == FLB_TRUE);
    TEST_CHECK(has_saved_channel_bookmark(db_path, "System",
                                          0, "<InvalidBookmarkXml") == FLB_TRUE);

    cleanup_winevtlog_test_db(db_path);
}

static int file_contains_substring(const char *path, const char *needle)
{
    FILE *fp;
    long sz;
    size_t nread;
    char *buf;
    int found = FLB_FALSE;

    fp = fopen(path, "rb");
    if (fp == NULL) {
        return FLB_FALSE;
    }

    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return FLB_FALSE;
    }
    sz = ftell(fp);
    if (sz <= 0) {
        fclose(fp);
        return FLB_FALSE;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return FLB_FALSE;
    }

    buf = flb_malloc((size_t) sz + 1);
    if (buf == NULL) {
        fclose(fp);
        return FLB_FALSE;
    }

    nread = fread(buf, 1, (size_t) sz, fp);
    fclose(fp);
    buf[nread] = '\0';

    if (strstr(buf, needle) != NULL) {
        found = FLB_TRUE;
    }

    flb_free(buf);
    return found;
}

/*
 * Overlapping subscriptions to the same channel on a shared SQLite database
 * must be rejected during initialization rather than overwriting each other's
 * checkpoints.
 */
void flb_test_winevtlog_duplicate_channel_shared_sqlite_rejected(void)
{
    int ret;
    int in_first;
    int in_second;
    int out_ffd;
    char db_path[MAX_PATH + 64];
    char log_path[MAX_PATH + 64];
    flb_ctx_t *ctx;

    make_winevtlog_test_db_path(db_path, sizeof(db_path), "dup_channel");
    make_winevtlog_test_db_path(log_path, sizeof(log_path), "dup_channel.log");
    cleanup_winevtlog_test_db(db_path);
    remove(log_path);

    /*
     * Control: verify a single input with the exact same configuration starts
     * cleanly and releases its claim on stop.
     */
    ctx = flb_create();
    if (!TEST_CHECK(ctx != NULL)) {
        return;
    }

    in_first = flb_input(ctx, (char *) "winevtlog", NULL);
    TEST_CHECK(in_first >= 0);
    ret = flb_input_set(ctx, in_first,
                        "channels", "Application",
                        "event_query", "*[System[(EventID=1000)]]",
                        "db", db_path,
                        NULL);
    TEST_CHECK(ret == 0);

    out_ffd = flb_output(ctx, (char *) "null", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        flb_stop(ctx);
    }
    flb_destroy(ctx);

    /*
     * Duplicate subscription: two inputs subscribing to the same Windows
     * channel on the same SQLite DB must fail startup with the duplicate-claim
     * diagnostic.
     */
    ctx = flb_create();
    if (!TEST_CHECK(ctx != NULL)) {
        cleanup_winevtlog_test_db(db_path);
        return;
    }
    flb_service_set(ctx, "Log_File", log_path, "Log_Level", "error", NULL);

    in_first = flb_input(ctx, (char *) "winevtlog", NULL);
    TEST_CHECK(in_first >= 0);
    ret = flb_input_set(ctx, in_first,
                        "channels", "Application",
                        "event_query", "*[System[(EventID=1000)]]",
                        "db", db_path,
                        NULL);
    TEST_CHECK(ret == 0);

    in_second = flb_input(ctx, (char *) "winevtlog", NULL);
    TEST_CHECK(in_second >= 0);
    ret = flb_input_set(ctx, in_second,
                        "channels", "Application",
                        "event_query", "*[System[(EventID=1001)]]",
                        "db", db_path,
                        NULL);
    TEST_CHECK(ret == 0);

    out_ffd = flb_output(ctx, (char *) "null", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret != 0);

    flb_destroy(ctx);
    TEST_CHECK(file_contains_substring(
        log_path,
        "already subscribed using the same SQLite database") == FLB_TRUE);

    remove(log_path);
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
    {"duplicate_channel_shared_sqlite_rejected",
     flb_test_winevtlog_duplicate_channel_shared_sqlite_rejected},
#endif
    {NULL, NULL}
};
