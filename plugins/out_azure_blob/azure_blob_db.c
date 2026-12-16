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

#include <fluent-bit/flb_output_plugin.h>

#ifdef FLB_HAVE_SQLDB

#include <fluent-bit/flb_sqldb.h>

#include "azure_blob_db.h"

#include <string.h>

static int ensure_path_prefix_column(struct flb_azure_blob *ctx, struct flb_sqldb *db)
{
    int ret;
    int found = FLB_FALSE;
    const char *sql = "PRAGMA table_info(out_azure_blob_files);";
    sqlite3_stmt *stmt = NULL;

    ret = sqlite3_prepare_v2(db->handler, sql, -1, &stmt, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot inspect azure blob files schema");
        if (stmt != NULL) {
            sqlite3_finalize(stmt);
        }
        return -1;
    }

    while ((ret = sqlite3_step(stmt)) == SQLITE_ROW) {
        const unsigned char *name = sqlite3_column_text(stmt, 1);

        if (name && strcmp((const char *) name, "path_prefix") == 0) {
            found = FLB_TRUE;
            break;
        }
    }

    sqlite3_finalize(stmt);

    if (found == FLB_TRUE) {
        return 0;
    }

    ret = sqlite3_exec(db->handler,
                       "ALTER TABLE out_azure_blob_files ADD COLUMN path_prefix TEXT;",
                       NULL, NULL, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot add path_prefix column: %s",
                      sqlite3_errmsg(db->handler));
        return -1;
    }

    return 0;
}

static int prepare_stmts(struct flb_sqldb *db, struct flb_azure_blob *ctx)
{
    int ret;

    /* insert */
    ret = sqlite3_prepare_v2(db->handler, SQL_INSERT_FILE, -1,
                             &ctx->stmt_insert_file, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_INSERT_FILE);
        return -1;
    }

    /* delete */
    ret = sqlite3_prepare_v2(db->handler, SQL_DELETE_FILE, -1,
                             &ctx->stmt_delete_file, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_DELETE_FILE);
        return -1;
    }

    /* abort */
    ret = sqlite3_prepare_v2(db->handler, SQL_SET_FILE_ABORTED_STATE, -1,
                             &ctx->stmt_set_file_aborted_state, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_SET_FILE_ABORTED_STATE);
        return -1;
    }

    /* file destination update  */
    ret = sqlite3_prepare_v2(db->handler,
                             SQL_UPDATE_FILE_DESTINATION, -1,
                             &ctx->stmt_update_file_destination,
                             NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_UPDATE_FILE_DESTINATION);
        return -1;
    }

    /* delivery attempt counter update  */
    ret = sqlite3_prepare_v2(db->handler,
                             SQL_UPDATE_FILE_DELIVERY_ATTEMPT_COUNT, -1,
                             &ctx->stmt_update_file_delivery_attempt_count,
                             NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_UPDATE_FILE_DELIVERY_ATTEMPT_COUNT);
        return -1;
    }

    /* get */
    ret = sqlite3_prepare_v2(db->handler, SQL_GET_FILE, -1,
                             &ctx->stmt_get_file, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_GET_FILE);
        return -1;
    }

    /* get next aborted file */
    ret = sqlite3_prepare_v2(db->handler, SQL_GET_NEXT_ABORTED_FILE, -1,
                             &ctx->stmt_get_next_aborted_file, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_GET_NEXT_ABORTED_FILE);
        return -1;
    }

    /* get next stale file */
    ret = sqlite3_prepare_v2(db->handler, SQL_GET_NEXT_STALE_FILE, -1,
                             &ctx->stmt_get_next_stale_file, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_GET_NEXT_STALE_FILE);
        return -1;
    }

    /* reset file upload progress */
    ret = sqlite3_prepare_v2(db->handler, SQL_RESET_FILE_UPLOAD_STATES, -1,
                             &ctx->stmt_reset_file_upload_states, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_RESET_FILE_UPLOAD_STATES);
        return -1;
    }

    /* reset file part upload progress */
    ret = sqlite3_prepare_v2(db->handler, SQL_RESET_FILE_PART_UPLOAD_STATES, -1,
                             &ctx->stmt_reset_file_part_upload_states, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_RESET_FILE_PART_UPLOAD_STATES);
        return -1;
    }

    /* insert blob file part */
    ret = sqlite3_prepare_v2(db->handler, SQL_INSERT_FILE_PART, -1,
                             &ctx->stmt_insert_file_part, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_INSERT_FILE_PART);
        return -1;
    }

    /* update blob part uploaded */
    ret = sqlite3_prepare_v2(db->handler, SQL_UPDATE_FILE_PART_UPLOADED, -1,
                             &ctx->stmt_update_file_part_uploaded, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_UPDATE_FILE_PART_UPLOADED);
        return -1;
    }

    ret = sqlite3_prepare_v2(db->handler, SQL_GET_NEXT_FILE_PART, -1,
                             &ctx->stmt_get_next_file_part, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_GET_NEXT_FILE_PART);
        return -1;
    }

    ret = sqlite3_prepare_v2(db->handler, SQL_UPDATE_FILE_PART_IN_PROGRESS, -1,
                             &ctx->stmt_update_file_part_in_progress, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_UPDATE_FILE_PART_IN_PROGRESS);
        return -1;
    }

    ret = sqlite3_prepare_v2(db->handler,
                             SQL_UPDATE_FILE_PART_DELIVERY_ATTEMPT_COUNT, -1,
                             &ctx->stmt_update_file_part_delivery_attempt_count,
                             NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_UPDATE_FILE_PART_DELIVERY_ATTEMPT_COUNT);
        return -1;
    }

    ret = sqlite3_prepare_v2(db->handler, SQL_GET_OLDEST_FILE_WITH_PARTS_CONCAT, -1,
                             &ctx->stmt_get_oldest_file_with_parts, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_GET_OLDEST_FILE_WITH_PARTS_CONCAT);
        return -1;
    }

    return 0;
}

static int azb_db_lock(struct flb_azure_blob *ctx)
{
    int ret;

    ret = pthread_mutex_lock(&ctx->db_lock);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "cannot lock database mutex");
        return -1;
    }

    return 0;
}

static int azb_db_unlock(struct flb_azure_blob *ctx)
{
    int ret;

    ret = pthread_mutex_unlock(&ctx->db_lock);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "cannot unlock database mutex");
        return -1;
    }

    return 0;
}

/* Reset before the stale/abort/commit selectors can act on blocks uploaded
 * to a different endpoint. Never issue a DELETE at the new endpoint for them. */
static int azb_db_set_destination(struct flb_sqldb *db, const char *destination)
{
    sqlite3_stmt *check;
    char *sql;
    int ret;

    if (flb_blob_db_begin(db) != 0) {
        return -1;
    }
    sql = sqlite3_mprintf(
        "UPDATE out_azure_blob_parts SET delivery_attempts=0, uploaded=0, in_progress=0 "
        "WHERE file_id IN (SELECT id FROM out_azure_blob_files WHERE destination IS NOT %Q);"
        "UPDATE out_azure_blob_files SET destination=%Q, last_delivery_attempt=0, "
        "delivery_attempts=0, aborted=CASE WHEN aborted IN (1, 3) THEN 0 ELSE aborted END "
        "WHERE destination IS NOT %Q AND NOT EXISTS ("
        "SELECT 1 FROM out_azure_blob_parts WHERE file_id=out_azure_blob_files.id "
        "AND (delivery_attempts IS NOT 0 OR uploaded IS NOT 0 OR in_progress IS NOT 0));",
        destination, destination, destination);
    ret = sql ? flb_sqldb_query(db, sql, NULL, NULL) : FLB_ERROR;
    sqlite3_free(sql);
    if (ret != FLB_OK) {
        return flb_blob_db_finish(db, -1);
    }

    /* RAISE(IGNORE) can silently skip either update. Any remaining old
     * destination means the entire transition must be rolled back. */
    ret = sqlite3_prepare_v2(db->handler,
                             "SELECT 1 FROM out_azure_blob_files WHERE destination IS NOT ? LIMIT 1",
                             -1, &check, NULL);
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_text(check, 1, destination, -1, SQLITE_STATIC);
    }
    if (ret == SQLITE_OK) {
        ret = sqlite3_step(check);
    }
    sqlite3_finalize(check);
    return flb_blob_db_finish(db, ret == SQLITE_DONE ? 0 : -1);
}

struct flb_sqldb *azb_db_open(struct flb_azure_blob *ctx, char *db_path)
{
    int ret;
    struct flb_sqldb *db;
    struct flb_output_instance *ins;

    ins = ctx->ins;

    db = flb_blob_db_open_queue(db_path, ins->name, ctx->config, &ctx->queue_owner);
    if (!db) {
        flb_plg_error(ctx->ins, "cannot open database %s", db_path);
        return NULL;
    }

    ret = flb_sqldb_query(db, SQL_CREATE_AZURE_BLOB_FILES, NULL, NULL);
    if (ret != FLB_OK) {
        flb_plg_error(ctx->ins, "cannot create database tables");
        flb_blob_db_close_queue(db, &ctx->queue_owner);
        return NULL;
    }

    ret = flb_sqldb_query(db, SQL_CREATE_AZURE_BLOB_PARTS, NULL, NULL);
    if (ret != FLB_OK) {
        flb_plg_error(ctx->ins, "cannot create database table for parts");
        flb_blob_db_close_queue(db, &ctx->queue_owner);
        return NULL;
    }

    ret = flb_sqldb_query(db, SQL_PRAGMA_FOREIGN_KEYS, NULL, NULL);
    if (ret != FLB_OK) {
        flb_plg_error(ctx->ins, "cannot enable foreign keys");
        flb_blob_db_close_queue(db, &ctx->queue_owner);
        return NULL;
    }

    ret = ensure_path_prefix_column(ctx, db);
    if (ret != 0) {
        flb_blob_db_close_queue(db, &ctx->queue_owner);
        return NULL;
    }

    if (flb_blob_db_ensure_identity(db, "out_azure_blob_files", "out_azure_blob_parts") != 0) {
        flb_plg_error(ctx->ins, "cannot upgrade blob database");
        flb_blob_db_close_queue(db, &ctx->queue_owner);
        return NULL;
    }

    if (ctx->real_endpoint && azb_db_set_destination(db, ctx->real_endpoint) != 0) {
        flb_plg_error(ctx->ins, "cannot reset blob uploads for the configured endpoint");
        flb_blob_db_close_queue(db, &ctx->queue_owner);
        return NULL;
    }

    ret = prepare_stmts(db, ctx);
    if (ret == -1) {
        flb_blob_db_close_queue(db, &ctx->queue_owner);
        return NULL;
    }

    pthread_mutex_init(&ctx->db_lock, NULL);
    return db;
}

int azb_db_close(struct flb_azure_blob *ctx)
{
    if (ctx->db == NULL) {
        return 0;
    }

    /* finalize prepared statements */
    sqlite3_finalize(ctx->stmt_insert_file);
    sqlite3_finalize(ctx->stmt_delete_file);
    sqlite3_finalize(ctx->stmt_set_file_aborted_state);
    sqlite3_finalize(ctx->stmt_get_file);
    sqlite3_finalize(ctx->stmt_update_file_destination);
    sqlite3_finalize(ctx->stmt_update_file_delivery_attempt_count);
    sqlite3_finalize(ctx->stmt_get_next_aborted_file);
    sqlite3_finalize(ctx->stmt_get_next_stale_file);
    sqlite3_finalize(ctx->stmt_reset_file_upload_states);
    sqlite3_finalize(ctx->stmt_reset_file_part_upload_states);

    sqlite3_finalize(ctx->stmt_insert_file_part);
    sqlite3_finalize(ctx->stmt_update_file_part_uploaded);
    sqlite3_finalize(ctx->stmt_update_file_part_in_progress);
    sqlite3_finalize(ctx->stmt_update_file_part_delivery_attempt_count);

    sqlite3_finalize(ctx->stmt_get_next_file_part);
    sqlite3_finalize(ctx->stmt_get_oldest_file_with_parts);

    pthread_mutex_destroy(&ctx->db_lock);

    return flb_blob_db_close_queue(ctx->db, &ctx->queue_owner);
}

int azb_db_file_exists(struct flb_azure_blob *ctx, char *path, uint64_t *id)
{
    int ret;
    int exists = FLB_FALSE;

    azb_db_lock(ctx);

    /* Bind parameters */
    sqlite3_bind_text(ctx->stmt_get_file, 1, path, -1, 0);
    ret = sqlite3_step(ctx->stmt_get_file);
    if (ret == SQLITE_ROW) {
        exists = FLB_TRUE;

        /* id: column 0 */
        *id = sqlite3_column_int64(ctx->stmt_get_file, 0);
    }
    else if (ret == SQLITE_DONE) {
        /* all good */
    }
    else {
        exists = -1;
    }

    sqlite3_clear_bindings(ctx->stmt_get_file);
    sqlite3_reset(ctx->stmt_get_file);

    azb_db_unlock(ctx);

    return exists;
}

int64_t azb_db_file_insert(struct flb_azure_blob *ctx,
                           char *source,
                           char *destination,
                           char *path,
                           char *path_prefix,
                           size_t size,
                           const struct flb_blob_identity *identity)
{
    int ret;
    int64_t id;
    time_t created;

    /* Register the file */
    created = time(NULL);

    /* Bind parameters */
    sqlite3_bind_text(ctx->stmt_insert_file, 1, source, -1, 0);
    sqlite3_bind_text(ctx->stmt_insert_file, 2, destination, -1, 0);
    sqlite3_bind_text(ctx->stmt_insert_file, 3, path, -1, 0);
    sqlite3_bind_int64(ctx->stmt_insert_file, 4, size);
    sqlite3_bind_int64(ctx->stmt_insert_file, 5, created);

    if (path_prefix) {
        sqlite3_bind_text(ctx->stmt_insert_file, 6, path_prefix, -1, 0);
    }
    else {
        sqlite3_bind_null(ctx->stmt_insert_file, 6);
    }
    ret = flb_blob_db_bind_identity(ctx->stmt_insert_file, 7, identity);
    if (ret == SQLITE_OK) {
        ret = sqlite3_step(ctx->stmt_insert_file);
    }
    if (ret != SQLITE_DONE) {
        sqlite3_clear_bindings(ctx->stmt_insert_file);
        sqlite3_reset(ctx->stmt_insert_file);
        flb_plg_error(ctx->ins, "cannot execute insert file '%s'", path);

        return -1;
    }

    sqlite3_clear_bindings(ctx->stmt_insert_file);
    sqlite3_reset(ctx->stmt_insert_file);

    /* Get the database ID for this file */
    id = flb_sqldb_last_id(ctx->db);
    flb_plg_trace(ctx->ins, "db: file '%s' inserted with id=%ld", path, id);

    return id;
}

/* Check that a selected row actually changed, even for RAISE(IGNORE). */
static int run_update(sqlite3_stmt *stmt, int bind_result)
{
    int ret = -1;

    if (bind_result == SQLITE_OK && sqlite3_step(stmt) == SQLITE_DONE &&
        sqlite3_changes(sqlite3_db_handle(stmt)) > 0) {
        ret = 0;
    }
    sqlite3_clear_bindings(stmt);
    sqlite3_reset(stmt);
    return ret;
}

int azb_db_file_delete(struct flb_azure_blob *ctx, uint64_t id, char *path)
{
    sqlite3_stmt *stmt = ctx->stmt_delete_file;
    int ret;

    if (azb_db_lock(ctx) != 0) {
        return -1;
    }
    ret = run_update(stmt, sqlite3_bind_int64(stmt, 1, id));
    azb_db_unlock(ctx);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "db: error deleting entry id=%" PRIu64
                      ", path='%s' from database", id, path);
        return -1;
    }

    flb_plg_debug(ctx->ins, "db: file id=%" PRIu64
                  ", path='%s' deleted from database", id, path);
    return 0;
}

int azb_db_file_set_aborted_state(struct flb_azure_blob *ctx, uint64_t id, uint64_t state)
{
    sqlite3_stmt *stmt = ctx->stmt_set_file_aborted_state;
    int ret;

    if (azb_db_lock(ctx) != 0) {
        return -1;
    }

    ret = sqlite3_bind_int64(stmt, 1, state);
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_int64(stmt, 2, id);
    }
    ret = run_update(stmt, ret);
    azb_db_unlock(ctx);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "cannot update abort state for file id=%" PRIu64, id);
    }
    return ret;
}

int azb_db_file_change_destination(struct flb_azure_blob *ctx, uint64_t id, cfl_sds_t destination)
{
    int ret;

    azb_db_lock(ctx);

    /* Bind parameters */
    sqlite3_bind_text(ctx->stmt_update_file_destination, 1, destination, -1, 0);
    sqlite3_bind_int64(ctx->stmt_update_file_destination, 2, id);

    /* Run the update */
    ret = sqlite3_step(ctx->stmt_update_file_destination);

    sqlite3_clear_bindings(ctx->stmt_update_file_destination);
    sqlite3_reset(ctx->stmt_update_file_destination);

    azb_db_unlock(ctx);

    if (ret != SQLITE_DONE) {
        flb_plg_error(ctx->ins,
                      "cannot update file destination "
                      "count for file id=%" PRIu64, id);

        return -1;
    }

    return 0;
}

/* Charge the file once, on the first attempt at part zero. No delivery
 * decision may use either count until both writes have committed. */
int azb_db_record_attempt(struct flb_azure_blob *ctx, uint64_t file_id, uint64_t part_id,
                          uint64_t previous_attempts)
{
    sqlite3_stmt *stmt;
    int ret;

    if (azb_db_lock(ctx) != 0) {
        return -1;
    }
    if (flb_blob_db_begin(ctx->db) != 0) {
        azb_db_unlock(ctx);
        return -1;
    }

    ret = 0;
    if (part_id == 0 && previous_attempts == 0) {
        stmt = ctx->stmt_update_file_delivery_attempt_count;
        ret = run_update(stmt, sqlite3_bind_int64(stmt, 1, file_id));
    }
    if (ret == 0) {
        stmt = ctx->stmt_update_file_part_delivery_attempt_count;
        ret = sqlite3_bind_int64(stmt, 1, file_id);
        if (ret == SQLITE_OK) {
            ret = sqlite3_bind_int64(stmt, 2, part_id);
        }
        if (ret == SQLITE_OK) {
            ret = sqlite3_bind_int64(stmt, 3, previous_attempts);
        }
        ret = run_update(stmt, ret);
    }

    ret = flb_blob_db_finish(ctx->db, ret);
    azb_db_unlock(ctx);
    return ret;
}

int azb_db_file_get_next_stale(struct flb_azure_blob *ctx, uint64_t *id)
{
    int ret;
    sqlite3_stmt *stmt = ctx->stmt_get_next_stale_file;
    time_t threshold = time(NULL) - ctx->upload_parts_freshness_threshold;

    if (azb_db_lock(ctx) != 0) {
        return -1;
    }
    ret = sqlite3_bind_int64(stmt, 1, threshold);
    if (ret == SQLITE_OK) {
        ret = sqlite3_step(stmt);
    }
    if (ret == SQLITE_ROW) {
        *id = sqlite3_column_int64(stmt, 0);
    }
    sqlite3_clear_bindings(stmt);
    sqlite3_reset(stmt);
    azb_db_unlock(ctx);

    if (ret == SQLITE_DONE) {
        return 0;
    }
    return ret == SQLITE_ROW ? 1 : -1;
}

int azb_db_file_get_next_aborted(struct flb_azure_blob *ctx,
                                 uint64_t *id,
                                 uint64_t *delivery_attempts,
                                 cfl_sds_t *path,
                                 cfl_sds_t *source,
                                 struct flb_blob_identity *identity,
                                 int *abort_state)
{
    int ret;
    char *tmp_source;
    char *tmp_path;
    int exists = FLB_FALSE;

    azb_db_lock(ctx);

    /* Bind parameters */
    ret = sqlite3_step(ctx->stmt_get_next_aborted_file);
    if (ret == SQLITE_ROW) {
        flb_blob_db_get_identity(ctx->stmt_get_next_aborted_file, 4, identity);
        *abort_state = sqlite3_column_int(ctx->stmt_get_next_aborted_file, 8);
        exists = FLB_TRUE;

        /* id: column 0 */
        *id = sqlite3_column_int64(ctx->stmt_get_next_aborted_file, 0);
        *delivery_attempts = sqlite3_column_int64(ctx->stmt_get_next_aborted_file, 1);
        tmp_source = (char *) sqlite3_column_text(ctx->stmt_get_next_aborted_file, 2);
        tmp_path = (char *) sqlite3_column_text(ctx->stmt_get_next_aborted_file, 3);

        *path = cfl_sds_create(tmp_path);

        if (*path == NULL) {
            exists = -1;
        }
        else {
            *source = cfl_sds_create(tmp_source);
            if (*source == NULL) {
                cfl_sds_destroy(*path);
                exists = -1;
            }
        }
    }
    else if (ret == SQLITE_DONE) {
        /* all good */
    }
    else {
        exists = -1;
    }

    sqlite3_clear_bindings(ctx->stmt_get_next_aborted_file);
    sqlite3_reset(ctx->stmt_get_next_aborted_file);

    azb_db_unlock(ctx);

    if (exists == -1) {
        *id = 0;
        *delivery_attempts = 0;
        *path = NULL;
        *source = NULL;
    }

    return exists;
}

int azb_db_file_reset_upload_states(struct flb_azure_blob *ctx, uint64_t id)
{
    sqlite3_stmt *stmt;
    int ret;

    if (azb_db_lock(ctx) != 0) {
        return -1;
    }
    if (flb_blob_db_begin(ctx->db) != 0) {
        azb_db_unlock(ctx);
        return -1;
    }

    /* Expose the file for retry only if all parts were reset. */
    stmt = ctx->stmt_reset_file_part_upload_states;
    ret = run_update(stmt, sqlite3_bind_int64(stmt, 1, id));
    if (ret == 0) {
        stmt = ctx->stmt_reset_file_upload_states;
        ret = run_update(stmt, sqlite3_bind_int64(stmt, 1, id));
    }
    ret = flb_blob_db_finish(ctx->db, ret);
    azb_db_unlock(ctx);
    return ret;
}

int azb_db_file_part_insert(struct flb_azure_blob *ctx, uint64_t file_id,
                            uint64_t part_id,
                            size_t offset_start, size_t offset_end,
                            int64_t *out_id)
{
    int ret;

    /* Bind parameters */
    sqlite3_bind_int64(ctx->stmt_insert_file_part, 1, file_id);
    sqlite3_bind_int64(ctx->stmt_insert_file_part, 2, part_id);
    sqlite3_bind_int64(ctx->stmt_insert_file_part, 3, offset_start);
    sqlite3_bind_int64(ctx->stmt_insert_file_part, 4, offset_end);

    /* Run the insert */
    ret = sqlite3_step(ctx->stmt_insert_file_part);
    if (ret != SQLITE_DONE) {
        sqlite3_clear_bindings(ctx->stmt_insert_file_part);
        sqlite3_reset(ctx->stmt_insert_file_part);
        flb_plg_error(ctx->ins, "cannot execute insert part for file_id=%" PRIu64,
                      file_id);

        return -1;
    }

    sqlite3_clear_bindings(ctx->stmt_insert_file_part);
    sqlite3_reset(ctx->stmt_insert_file_part);

    return 0;
}

static int set_part_in_progress(struct flb_azure_blob *ctx, int in_progress, uint64_t id)
{
    sqlite3_stmt *stmt = ctx->stmt_update_file_part_in_progress;
    int ret;

    ret = sqlite3_bind_int(stmt, 1, in_progress);
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_int64(stmt, 2, id);
    }
    return run_update(stmt, ret);
}

int azb_db_file_part_in_progress(struct flb_azure_blob *ctx, int in_progress, uint64_t id)
{
    int ret;

    if (azb_db_lock(ctx) != 0) {
        return -1;
    }
    ret = set_part_in_progress(ctx, in_progress, id);
    azb_db_unlock(ctx);
    return ret;
}

/*
 * Retrieve the next part file that must be processed. Note tha this function will also lock
 * the file into the database to avoid any concurrency issue if multi workers are in use
 */
int azb_db_file_part_get_next(struct flb_azure_blob *ctx,
                              uint64_t *id, uint64_t *file_id, uint64_t *part_id,
                              off_t *offset_start, off_t *offset_end,
                              uint64_t *part_delivery_attempts,
                              uint64_t *file_delivery_attempts,
                              cfl_sds_t *file_path,
                              cfl_sds_t *destination,
                              cfl_sds_t *path_prefix,
                              struct flb_blob_identity *identity)
{
    int ret;
    char *tmp = NULL;
    char *tmp_destination = NULL;
    char *tmp_prefix = NULL;
    cfl_sds_t path;
    cfl_sds_t local_destination;
    cfl_sds_t local_prefix = NULL;

    if (azb_db_lock(ctx) != 0) {
        return -1;
    }

    *file_path = NULL;
    *destination = NULL;
    *path_prefix = NULL;

    /* Run the query */
    ret = sqlite3_step(ctx->stmt_get_next_file_part);
    if (ret == SQLITE_ROW) {
        flb_blob_db_get_identity(ctx->stmt_get_next_file_part, 11, identity);
        *id = sqlite3_column_int64(ctx->stmt_get_next_file_part, 0);
        *file_id = sqlite3_column_int64(ctx->stmt_get_next_file_part, 1);
        *part_id = sqlite3_column_int64(ctx->stmt_get_next_file_part, 2);
        *offset_start = sqlite3_column_int64(ctx->stmt_get_next_file_part, 3);
        *offset_end = sqlite3_column_int64(ctx->stmt_get_next_file_part, 4);
        *part_delivery_attempts = sqlite3_column_int64(ctx->stmt_get_next_file_part, 5);
        tmp = (char *) sqlite3_column_text(ctx->stmt_get_next_file_part, 6);
        *file_delivery_attempts = sqlite3_column_int64(ctx->stmt_get_next_file_part, 7);
        tmp_destination = (char *) sqlite3_column_text(ctx->stmt_get_next_file_part, 9);
        tmp_prefix = (char *) sqlite3_column_text(ctx->stmt_get_next_file_part, 10);
    }
    else if (ret == SQLITE_DONE) {
        /* no records */
        sqlite3_clear_bindings(ctx->stmt_get_next_file_part);
        sqlite3_reset(ctx->stmt_get_next_file_part);
        azb_db_unlock(ctx);
        return 0;
    }
    else {
        sqlite3_clear_bindings(ctx->stmt_get_next_file_part);
        sqlite3_reset(ctx->stmt_get_next_file_part);
        azb_db_unlock(ctx);
        return -1;
    }

    path = cfl_sds_create(tmp);
    local_destination = cfl_sds_create(tmp_destination);
    if (tmp_prefix) {
        local_prefix = cfl_sds_create(tmp_prefix);
    }
    else {
        local_prefix = NULL;
    }

    sqlite3_clear_bindings(ctx->stmt_get_next_file_part);
    sqlite3_reset(ctx->stmt_get_next_file_part);

    if (path == NULL || local_destination == NULL || (tmp_prefix && local_prefix == NULL)) {
        if (path != NULL) {
            cfl_sds_destroy(path);
        }

        if (local_destination != NULL) {
            cfl_sds_destroy(local_destination);
        }

        if (local_prefix != NULL) {
            cfl_sds_destroy(local_prefix);
        }

        azb_db_unlock(ctx);
        return -1;
    }

    /* set the part flag 'in_progress' to '1' */
    ret = set_part_in_progress(ctx, 1, *id);
    if (ret == -1) {
        cfl_sds_destroy(path);
        cfl_sds_destroy(local_destination);
        if (local_prefix != NULL) {
            cfl_sds_destroy(local_prefix);
        }
        azb_db_unlock(ctx);
        return -1;
    }

    *file_path = path;
    *destination = local_destination;
    *path_prefix = local_prefix;

    azb_db_unlock(ctx);

    return 1;
}

int azb_db_file_part_uploaded(struct flb_azure_blob *ctx, uint64_t id)
{
    sqlite3_stmt *stmt = ctx->stmt_update_file_part_uploaded;
    int ret;

    if (azb_db_lock(ctx) != 0) {
        return -1;
    }
    ret = run_update(stmt, sqlite3_bind_int64(stmt, 1, id));
    azb_db_unlock(ctx);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "cannot update part id=%" PRIu64, id);
    }
    return ret;
}

int azb_db_file_oldest_ready(struct flb_azure_blob *ctx,
                             uint64_t *file_id, cfl_sds_t *path, cfl_sds_t *part_ids, cfl_sds_t *source,
                             cfl_sds_t *path_prefix,
                             struct flb_blob_identity *identity)
{
    int ret;
    char *tmp = NULL;
    uint64_t local_file_id;
    cfl_sds_t local_path = NULL;
    cfl_sds_t local_part_ids = NULL;
    cfl_sds_t local_source = NULL;
    cfl_sds_t local_path_prefix = NULL;

    *file_id = 0;
    *path = NULL;
    *part_ids = NULL;
    *source = NULL;
    *path_prefix = NULL;

    if (azb_db_lock(ctx) != 0) {
        return -1;
    }

    /* Run the query */
    ret = sqlite3_step(ctx->stmt_get_oldest_file_with_parts);
    if (ret == SQLITE_ROW) {
        flb_blob_db_get_identity(ctx->stmt_get_oldest_file_with_parts, 5, identity);
        /* file_id */
        local_file_id = sqlite3_column_int64(ctx->stmt_get_oldest_file_with_parts, 0);
        tmp = (char *) sqlite3_column_text(ctx->stmt_get_oldest_file_with_parts, 1);

        /* path */
        local_path = cfl_sds_create(tmp);
        if (!local_path) {
            ret = -1;
            goto cleanup;
        }

        /* part_ids */
        tmp = (char *) sqlite3_column_text(ctx->stmt_get_oldest_file_with_parts, 2);
        local_part_ids = cfl_sds_create(tmp);
        if (!local_part_ids) {
            ret = -1;
            goto cleanup;
        }

        /* source */
        tmp = (char *) sqlite3_column_text(ctx->stmt_get_oldest_file_with_parts, 3);
        local_source = cfl_sds_create(tmp);
        if (!local_source) {
            ret = -1;
            goto cleanup;
        }

        /* path prefix */
        tmp = (char *) sqlite3_column_text(ctx->stmt_get_oldest_file_with_parts, 4);
        if (tmp) {
            local_path_prefix = cfl_sds_create(tmp);
            if (!local_path_prefix) {
                ret = -1;
                goto cleanup;
            }
        }

        *file_id = local_file_id;
        *path = local_path;
        *part_ids = local_part_ids;
        *source = local_source;
        *path_prefix = local_path_prefix;
        ret = 1;
    }
    else if (ret == SQLITE_DONE) {
        /* no records */
        ret = 0;
    }
    else {
        ret = -1;
    }

cleanup:
    sqlite3_clear_bindings(ctx->stmt_get_oldest_file_with_parts);
    sqlite3_reset(ctx->stmt_get_oldest_file_with_parts);

    if (ret == -1) {
        cfl_sds_destroy(local_path_prefix);
        cfl_sds_destroy(local_source);
        cfl_sds_destroy(local_part_ids);
        cfl_sds_destroy(local_path);
    }

    azb_db_unlock(ctx);

    return ret;
}

#endif
