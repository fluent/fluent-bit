/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2019-2021 The Fluent Bit Authors
 *  Copyright (C) 2015-2018 Treasure Data Inc.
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

#ifndef FLB_WINEVTLOG_H
#define FLB_WINEVTLOG_H

#include <winevt.h>
#include <fluent-bit/flb_hash_table.h>
#include <fluent-bit/flb_log_event_encoder.h>
#include <fluent-bit/flb_input_plugin.h>

struct winevtlog_session;

struct winevtlog_event_template {
    PWSTR provider_name;
    DWORD event_id;
    DWORD version;
    PWSTR *data_names;
    char *cache_key;
    size_t cache_key_length;
    UINT data_count;
    int valid;
    struct mk_list _head;
};

/* reconnect backoff */
struct winevtlog_backoff {
    DWORD base_ms;
    DWORD max_ms;
    DWORD multiplier_x1000;
    DWORD jitter_pct;
    DWORD max_retries;
};

struct winevtlog_config {
    unsigned int interval_sec;
    unsigned int interval_nsec;
    size_t total_size_threshold;
    int string_inserts;
    int event_data_as_map;
    int event_template_cache_size;
    int read_existing_events;
    int render_event_as_xml;
    int render_event_as_text;
    int use_ansi;
    int ignore_missing_channels;
    flb_sds_t render_event_text_key;
    flb_sds_t event_query;
    flb_sds_t remote_server;
    flb_sds_t remote_domain;
    flb_sds_t remote_username;
    flb_sds_t remote_password;
    struct winevtlog_session *session;

    struct mk_list *active_channel;
    struct flb_sqldb *db;
    flb_pipefd_t coll_fd;
    struct flb_input_instance *ins;
    struct flb_log_event_encoder *log_encoder;
    struct flb_hash_table *event_template_cache;
    struct mk_list event_templates;
    struct winevtlog_backoff backoff;
    flb_sds_t backoff_multiplier_str;
};

/* Some channels has very heavy contents for 10 events at same time.
 * For now, we specify simultaneous subscribe size to 5.
 */
#define SUBSCRIBE_ARRAY_SIZE 5

/*
 * Interval for non-blocking speculative EvtNext polling when signal_event
 * reports WAIT_TIMEOUT, ensuring recovery if an OS wakeup was coalesced.
 */
#define WINEVTLOG_SPECULATIVE_POLL_MS 5000ULL
#define WINEVTLOG_MAX_EVENT_RETRIES   3
#define WINEVTLOG_SAVE_RETRY_MS       1000ULL
#define WINEVTLOG_LOAD_ATTEMPTS       3
#define WINEVTLOG_LOAD_RETRY_MS       200

struct winevtlog_channel {
    EVT_HANDLE subscription;
    EVT_HANDLE bookmark;
    EVT_HANDLE remote;
    HANDLE signal_event;
    EVT_HANDLE events[SUBSCRIBE_ARRAY_SIZE];
    int count;
    int next_event;
    int event_retry_count;
    int bookmark_retry_count;
    int bookmark_recovery_count;
    struct winevtlog_session *session;

    /* reconnect */
    BOOL   cancelled_by_us;
    BOOL   reconnect_needed;
    DWORD  last_error;
    DWORD  retry_attempts;
    ULONGLONG next_retry_deadline;
    ULONGLONG last_pull_tick;
    ULONGLONG prng_state;

    char *name;
    char *query;
    char *saved_bookmark_xml;
    int has_bookmark;
    int bookmark_dirty;
    int db_claimed;
    int save_pending;
    ULONGLONG next_save_retry_tick;
    void *pending_buf;
    size_t pending_len;
    unsigned int saved_time_updated;
    unsigned int time_updated;
    unsigned int time_created;
    struct mk_list _head;
};

#define WINEVTLOG_SESSION_CREATE_OK              0
#define WINEVTLOG_SESSION_ALLOC_FAILED           1
#define WINEVTLOG_SESSION_SERVER_EMPTY           2
#define WINEVTLOG_SESSION_FAILED_TO_CONVERT_WIDE 3

struct winevtlog_session {
    PWSTR server;
    PWSTR domain;
    PWSTR username;
    PWSTR password;
    EVT_RPC_LOGIN_FLAGS flags;
};

struct winevtlog_sqlite_record {
    char *name;
    char *bookmark_xml;
    unsigned int time_updated;
    unsigned int created;
};

/*
 * Open a Windows Event Log channel.
 */
struct winevtlog_channel *winevtlog_open(const char *channel);
void winevtlog_close(struct winevtlog_channel *ch);

/*
 * Read records from a channel.
 */
int winevtlog_read(struct winevtlog_channel *ch,
                   struct winevtlog_config *ctx, unsigned int *read);

/*
 * A bulk API to handle multiple channels at once using mk_list.
 *
 * "channels" are comma-separated names like "Setup,Security".
 */
struct mk_list *winevtlog_open_all(const char *channels, struct winevtlog_config *ctx);
void winevtlog_close_all(struct mk_list *list);

void winevtlog_pack_xml_event(WCHAR *system_xml, WCHAR *message,
                              PEVT_VARIANT string_inserts, UINT count_inserts,
                              struct winevtlog_event_template *event_template,
                              struct winevtlog_channel *ch,
                              struct winevtlog_config *ctx);
void winevtlog_pack_text_event(PEVT_VARIANT system, WCHAR *message,
                               PEVT_VARIANT string_inserts, UINT count_inserts,
                               struct winevtlog_event_template *event_template,
                               struct winevtlog_channel *ch,
                               struct winevtlog_config *ctx);
void winevtlog_pack_event(PEVT_VARIANT system, WCHAR *message,
                          PEVT_VARIANT string_inserts, UINT count_inserts,
                          struct winevtlog_event_template *event_template,
                          struct winevtlog_channel *ch,
                          struct winevtlog_config *ctx);

struct winevtlog_event_template *winevtlog_event_template_get(
        PEVT_VARIANT system, EVT_HANDLE remote,
        struct winevtlog_config *ctx);
void winevtlog_event_template_cache_destroy(struct winevtlog_config *ctx);

/*
 * Save the read offset to disk.
 */
char *winevtlog_normalize_db_path(const char *path);
struct flb_sqldb *winevtlog_open_sqldb(const char *path,
                                       const char *desc,
                                       struct flb_config *config);
int winevtlog_snapshot_checkpoint(struct winevtlog_channel *ch,
                                  struct winevtlog_config *ctx);
int winevtlog_sqlite_claim_channel(struct winevtlog_channel *ch,
                                   struct winevtlog_config *ctx,
                                   struct flb_sqldb *db);
int winevtlog_sqlite_release_channel(struct winevtlog_channel *ch,
                                     struct winevtlog_config *ctx,
                                     struct flb_sqldb *db);
int winevtlog_sqlite_load(struct winevtlog_channel *ch, struct winevtlog_config *ctx, struct flb_sqldb *db);
int winevtlog_sqlite_save(struct winevtlog_channel *ch, struct winevtlog_config *ctx, struct flb_sqldb *db);

/* Non blocking reconnection utilities */
int   winevtlog_try_reconnect(struct winevtlog_channel *ch, struct winevtlog_config *ctx);
void  winevtlog_schedule_retry(struct winevtlog_channel *ch, struct winevtlog_config *ctx);
void  winevtlog_request_cancel(struct winevtlog_channel *ch);

/*
 * SQL templates
 */
#define SQL_CREATE_CHANNELS                                         \
    "CREATE TABLE IF NOT EXISTS in_winevtlog_channels ("               \
    "  name    TEXT PRIMARY KEY,"                                   \
    "  bookmark_xml TEXT,"                                      \
    "  time_updated INTEGER,"                                      \
    "  created INTEGER"                                             \
    ");"

#define SQL_GET_CHANNEL                                             \
    "SELECT name, bookmark_xml, time_updated, created"              \
    " FROM in_winevtlog_channels WHERE name = ?1;"

#define SQL_LIST_CHANNELS                                           \
    "SELECT name, bookmark_xml, time_updated, created"              \
    " FROM in_winevtlog_channels;"

#define SQL_DELETE_CHANNEL                                          \
    "DELETE FROM in_winevtlog_channels WHERE name = ?1;"

/*
 * This uses UPCERT i.e. execute INSERT first and fall back to
 * UPDATE if the entry already exists. It saves the trouble of
 * doing an existence check manually.
 *
 * https://www.sqlite.org/lang_UPSERT.html
 */
#define SQL_UPDATE_CHANNEL                                          \
    "INSERT INTO in_winevtlog_channels"                             \
    "  (name, bookmark_xml, time_updated, created)"                 \
    "  VALUES (?1, ?2, ?3, ?4)"                                     \
    "  ON CONFLICT(name) DO UPDATE"                                 \
    "  SET bookmark_xml = excluded.bookmark_xml,"                   \
    "      time_updated = excluded.time_updated,"                   \
    "      created = excluded.created;"

#define SQL_CREATE_ACTIVE_CHANNELS                                  \
    "CREATE TEMP TABLE IF NOT EXISTS flb_winevtlog_active_channels ("\
    "  name TEXT PRIMARY KEY COLLATE NOCASE"                        \
    ");"

#define SQL_CLAIM_ACTIVE_CHANNEL                                    \
    "INSERT INTO temp.flb_winevtlog_active_channels (name)"         \
    "  VALUES (?1);"

#define SQL_RELEASE_ACTIVE_CHANNEL                                  \
    "DELETE FROM temp.flb_winevtlog_active_channels"                \
    "  WHERE name = ?1 COLLATE NOCASE;"

#endif
