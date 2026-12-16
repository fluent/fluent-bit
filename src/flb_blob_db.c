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

#include <fluent-bit/flb_blob_db.h>

#ifdef FLB_HAVE_SQLDB
#include <fluent-bit/flb_sqldb.h>

#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_output.h>
#include <sys/stat.h>
#ifdef FLB_SYSTEM_WINDOWS
#include <fluent-bit/flb_file_glob.h>
#endif

/* Catch duplicate outputs before the first one can reconcile a queue for
 * the wrong destination, regardless of their order in the configuration. */
static int queue_used_twice(struct flb_config *config, const char *path)
{
    struct mk_list *head;
    struct flb_output_instance *ins;
    const char *other;
    int matches = 0;
#ifndef FLB_SYSTEM_WINDOWS
    struct stat db;
    struct stat candidate;
    int exists = stat(path, &db) == 0;
#endif

    mk_list_foreach(head, &config->outputs) {
        ins = mk_list_entry(head, struct flb_output_instance, _head);
        if (strcmp(ins->p->name, "s3") == 0) {
            other = flb_output_get_property("blob_database_file", ins);
        }
        else if (strcmp(ins->p->name, "azure_blob") == 0) {
            other = flb_output_get_property("database_file", ins);
        }
        else {
            continue;
        }
        if (!other) {
            continue;
        }
        if (strcmp(other, path) == 0) {
            matches++;
        }
#ifndef FLB_SYSTEM_WINDOWS
        else if (exists && stat(other, &candidate) == 0 &&
                 db.st_dev == candidate.st_dev && db.st_ino == candidate.st_ino) {
            matches++;
        }
#endif
    }
    return matches > 1;
}

/* A path-based lock cannot exclude an owner using a hard link to the
 * same database. Check SQLite's resolved filename before reconciliation. */
static int queue_has_single_link(const char *filename)
{
#ifdef FLB_SYSTEM_WINDOWS
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE handle;
    wchar_t *path;
    int result;

    path = flb_file_win32_utf8_to_wide(filename);
    if (!path) {
        return FLB_FALSE;
    }
    handle = CreateFileW(path, FILE_READ_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    flb_free(path);
    if (handle == INVALID_HANDLE_VALUE) {
        return FLB_FALSE;
    }
    result = GetFileInformationByHandle(handle, &info) && info.nNumberOfLinks == 1;
    CloseHandle(handle);
    return result;
#else
    struct stat st;

    return stat(filename, &st) == 0 && st.st_nlink == 1;
#endif
}

/* Workers own their queue from before reconciliation until the last worker
 * has stopped. Use SQLite's cross-process lock on a separate file so normal
 * queue readers and transactions can still run. Never unlink a lock file:
 * a waiting owner could already have the same file open. */
struct flb_blob_db_owner {
    sqlite3 *lock;
};

struct flb_sqldb *flb_blob_db_open_queue(const char *path, const char *desc,
                                         struct flb_config *config,
                                         struct flb_blob_db_owner **owner)
{
    struct flb_blob_db_owner *claim;
    struct flb_sqldb *db;
    const char *filename;
    char *lock_path;
    int flags;
    int ret;

    db = flb_sqldb_open(path, desc, config);
    if (!db) {
        return NULL;
    }
    filename = sqlite3_db_filename(db->handler, "main");
    if (filename && *filename && !queue_has_single_link(filename)) {
        flb_error("[blob] cannot verify a single link for queue '%s'. "
                  "Use a database file without hard links", path);
        flb_sqldb_close(db);
        return NULL;
    }
    if (queue_used_twice(config, path)) {
        flb_error("[blob] multiple outputs use '%s'. Use a separate database for each output", path);
        flb_sqldb_close(db);
        return NULL;
    }
    claim = flb_calloc(1, sizeof(*claim));
    if (!claim) {
        flb_sqldb_close(db);
        return NULL;
    }
    if (!filename || !*filename) {
        /* In-memory queues can share a connection within one config. */
        ret = sqlite3_exec(db->handler, "CREATE TEMP TABLE flb_blob_owner(id)", NULL, NULL, NULL);
    }
    else {
        flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_PRIVATECACHE;
#ifdef SQLITE_OPEN_NOFOLLOW
        flags |= SQLITE_OPEN_NOFOLLOW;
#endif
        lock_path = sqlite3_mprintf("%s.flb-blob.lock", filename);
        ret = lock_path ? sqlite3_open_v2(lock_path, &claim->lock, flags, NULL) : SQLITE_NOMEM;
        sqlite3_free(lock_path);
        if (ret == SQLITE_OK) {
            ret = sqlite3_exec(claim->lock, "BEGIN EXCLUSIVE", NULL, NULL, NULL);
        }
    }
    if (ret != SQLITE_OK) {
        flb_error("[blob] cannot acquire exclusive queue ownership for '%s' (%s). "
                  "Use a separate database for each output", path, sqlite3_errstr(ret));
        sqlite3_close(claim->lock);
        flb_free(claim);
        flb_sqldb_close(db);
        return NULL;
    }
    *owner = claim;
    return db;
}

int flb_blob_db_close_queue(struct flb_sqldb *db, struct flb_blob_db_owner **owner)
{
    struct flb_blob_db_owner *claim = *owner;
    int ret;

    if (!claim->lock) {
        sqlite3_exec(db->handler, "DROP TABLE temp.flb_blob_owner", NULL, NULL, NULL);
    }
    ret = flb_sqldb_close(db);
    sqlite3_close(claim->lock);
    flb_free(claim);
    *owner = NULL;
    return ret;
}

/*
 * Old rows deliberately keep NULL identity. A current pathname cannot tell
 * us which file was registered before the upgrade.
 */
static int ensure_identity_columns(struct flb_sqldb *db, const char *table)
{
    const char *columns[] = {"dev", "ino", "follow_symlinks", "generation"};
    char *sql;
    size_t i;
    int ret;

    for (i = 0; i < sizeof(columns) / sizeof(columns[0]); i++) {
        ret = sqlite3_table_column_metadata(db->handler, NULL, table, columns[i],
                                            NULL, NULL, NULL, NULL, NULL);
        if (ret == SQLITE_OK) {
            continue;
        }
        sql = sqlite3_mprintf("ALTER TABLE \"%w\" ADD COLUMN \"%w\" %s", table, columns[i],
                              strcmp(columns[i], "generation") == 0 ? "BLOB" : "INTEGER");
        if (sql == NULL) {
            return -1;
        }
        ret = flb_sqldb_query(db, sql, NULL, NULL);
        sqlite3_free(sql);
        if (ret != FLB_OK) {
            return -1;
        }
    }
    return 0;
}

/*
 * Before starting the workers, route legacy uploads through normal rejection.
 * No worker owns a surviving claim at startup, including a pending read retry.
 * Preserve uploaded parts and attempt counts for resumable files.
 */
static int reconcile_blob_uploads(struct flb_sqldb *db, const char *table,
                                  const char *parts_table)
{
    char *sql;
    int ret;

    /* Clear uploaded on rejection: old ready queries ignored aborted. */
    sql = sqlite3_mprintf(
            "UPDATE \"%w\" SET aborted = %d "
            "WHERE typeof(dev) != 'integer' OR typeof(ino) != 'integer' "
            "OR typeof(follow_symlinks) != 'integer' OR follow_symlinks NOT IN (0, 1) "
            "OR typeof(generation) != 'blob' OR length(generation) NOT BETWEEN 1 AND %d; "
            "UPDATE \"%w\" SET in_progress = 0 WHERE in_progress = 1; "
            "UPDATE \"%w\" SET uploaded = 0 "
            "WHERE file_id IN (SELECT id FROM \"%w\" WHERE aborted = %d);",
            table, FLB_BLOB_FILE_REJECTED, FLB_BLOB_FILE_ID_MAX,
            parts_table, parts_table, table, FLB_BLOB_FILE_REJECTED);
    if (sql == NULL) {
        return -1;
    }
    ret = flb_sqldb_query(db, sql, NULL, NULL);
    sqlite3_free(sql);
    return ret == FLB_OK ? 0 : -1;
}

int flb_blob_db_ensure_identity(struct flb_sqldb *db, const char *table,
                                const char *parts_table)
{
    if (flb_sqldb_query(db, "SAVEPOINT blob_identity", NULL, NULL) != FLB_OK) {
        return -1;
    }

    if (ensure_identity_columns(db, table) != 0 ||
        (parts_table && reconcile_blob_uploads(db, table, parts_table) != 0) ||
        flb_sqldb_query(db, "RELEASE blob_identity", NULL, NULL) != FLB_OK) {
        flb_sqldb_query(db, "ROLLBACK TO blob_identity", NULL, NULL);
        flb_sqldb_query(db, "RELEASE blob_identity", NULL, NULL);
        return -1;
    }

    return 0;
}

/* The SQLite connection may be shared with another instance. Keep its
 * recursive mutex across the transaction, inside the normal database lock.
 * Callers must not yield or perform network I/O until finish. */
int flb_blob_db_begin(struct flb_sqldb *db)
{
    if (pthread_mutex_lock(&db->lock) != 0) {
        return -1;
    }
    sqlite3_mutex_enter(sqlite3_db_mutex(db->handler));
    if (flb_sqldb_query(db, "BEGIN IMMEDIATE", NULL, NULL) != FLB_OK) {
        sqlite3_mutex_leave(sqlite3_db_mutex(db->handler));
        pthread_mutex_unlock(&db->lock);
        return -1;
    }
    return 0;
}

int flb_blob_db_finish(struct flb_sqldb *db, int result)
{
    if (result != 0 || flb_sqldb_query(db, "COMMIT", NULL, NULL) != FLB_OK) {
        if (!sqlite3_get_autocommit(db->handler)) {
            flb_sqldb_query(db, "ROLLBACK", NULL, NULL);
        }
        result = -1;
    }
    sqlite3_mutex_leave(sqlite3_db_mutex(db->handler));
    pthread_mutex_unlock(&db->lock);
    return result;
}

int flb_blob_db_bind_identity(sqlite3_stmt *stmt, int index,
                              const struct flb_blob_identity *identity)
{
    int ret;

    ret = sqlite3_bind_int64(stmt, index, (sqlite3_int64) identity->dev);
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_int64(stmt, index + 1, (sqlite3_int64) identity->ino);
    }
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_int(stmt, index + 2, identity->follow_symlinks);
    }
    if (ret != SQLITE_OK) {
        return ret;
    }
    if (!identity->valid) {
        return sqlite3_bind_null(stmt, index + 3);
    }
    if (!identity->file_id_size || identity->file_id_size > sizeof(identity->file_id)) {
        return SQLITE_MISMATCH;
    }
    return sqlite3_bind_blob(stmt, index + 3, identity->file_id, (int) identity->file_id_size,
                             SQLITE_TRANSIENT);
}

void flb_blob_db_get_identity(sqlite3_stmt *stmt, int index,
                              struct flb_blob_identity *identity)
{
    sqlite3_int64 follow;

    memset(identity, 0, sizeof(*identity));
    if (sqlite3_column_type(stmt, index) != SQLITE_INTEGER ||
        sqlite3_column_type(stmt, index + 1) != SQLITE_INTEGER ||
        sqlite3_column_type(stmt, index + 2) != SQLITE_INTEGER ||
        sqlite3_column_type(stmt, index + 3) != SQLITE_BLOB) {
        return;
    }
    follow = sqlite3_column_int64(stmt, index + 2);
    if (follow != 0 && follow != 1) {
        return;
    }
    identity->file_id_size = sqlite3_column_bytes(stmt, index + 3);
    if (identity->file_id_size == 0 || identity->file_id_size > sizeof(identity->file_id)) {
        return;
    }
    memcpy(identity->file_id, sqlite3_column_blob(stmt, index + 3), identity->file_id_size);
    identity->dev = (uint64_t) sqlite3_column_int64(stmt, index);
    identity->ino = (uint64_t) sqlite3_column_int64(stmt, index + 1);
    identity->follow_symlinks = (int) follow;
    identity->valid = FLB_TRUE;
}

static int prepare_stmts(struct flb_blob_db *context)
{
    int result;

    /* insert */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_INSERT_FILE, -1,
                                &context->stmt_insert_file,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_INSERT_FILE;
    }

    /* delete */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_DELETE_FILE, -1,
                                &context->stmt_delete_file,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_DELETE_FILE;
    }

    /* abort */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_SET_FILE_ABORTED_STATE, -1,
                                &context->stmt_set_file_aborted_state,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_ABORT_FILE;
    }


    /* file remote id update  */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_UPDATE_FILE_REMOTE_ID, -1,
                                &context->stmt_update_file_remote_id,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_UPDATE_FILE_REMOTE_ID;
    }

    /* file destination update  */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_UPDATE_FILE_DESTINATION, -1,
                                &context->stmt_update_file_destination,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_UPDATE_FILE_DESTINATION;
    }

    /* delivery attempt counter update  */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_UPDATE_FILE_DELIVERY_ATTEMPT_COUNT, -1,
                                &context->stmt_update_file_delivery_attempt_count,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_UPDATE_FILE_DELIVERY_ATTEMPT_COUNT;
    }

    /* get */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_GET_FILE, -1,
                                &context->stmt_get_file,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_GET_FILE;
    }

    /* get part count */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_GET_FILE_PART_COUNT, -1,
                                &context->stmt_get_file_part_count,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_GET_FILE_PART_COUNT;
    }

    /* get next aborted file */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_GET_NEXT_ABORTED_FILE, -1,
                                &context->stmt_get_next_aborted_file,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_GET_NEXT_ABORTED_FILE;
    }

    /* get next stale file */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_GET_NEXT_STALE_FILE, -1,
                                &context->stmt_get_next_stale_file,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_GET_NEXT_STALE_FILE;
    }

    /* reset file upload progress */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_RESET_FILE_UPLOAD_STATES, -1,
                                &context->stmt_reset_file_upload_states,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_RESET_FILE_UPLOAD_STATES;
    }

    /* reset file part upload progress */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_RESET_FILE_PART_UPLOAD_STATES, -1,
                                &context->stmt_reset_file_part_upload_states,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_RESET_FILE_PART_UPLOAD_STATES;
    }

    /* insert blob file part */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_INSERT_FILE_PART, -1,
                                &context->stmt_insert_file_part,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_INSERT_FILE_PART;
    }

    /* update blob part remote id */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_UPDATE_FILE_PART_REMOTE_ID, -1,
                                &context->stmt_update_file_part_remote_id,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_UPDATE_FILE_PART_REMOTE_ID;
    }

    /* fetch blob part remote id */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_GET_FILE_PART_REMOTE_ID, -1,
                                &context->stmt_fetch_file_part_remote_id,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_FETCH_FILE_PART_REMOTE_ID;
    }

    /* update blob part uploaded */
    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_UPDATE_FILE_PART_UPLOADED, -1,
                                &context->stmt_update_file_part_uploaded,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_UPDATE_FILE_PART_UPLOADED;
    }

    /* get next file part to upload */

    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_GET_NEXT_FILE_PART, -1,
                                &context->stmt_get_next_file_part,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_GET_NEXT_FILE_PART;
    }

    /* update file part upload in progress flag */

    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_UPDATE_FILE_PART_IN_PROGRESS, -1,
                                &context->stmt_update_file_part_in_progress,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_UPDATE_FILE_PART_IN_PROGRESS;
    }

    /* update file part delivery attempt counter */

    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_UPDATE_FILE_PART_DELIVERY_ATTEMPT_COUNT, -1,
                                &context->stmt_update_file_part_delivery_attempt_count,
                                NULL);
    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_UPDATE_FILE_DELIVERY_ATTEMPT_COUNT;
    }

    /* get the oldest (fifo) file available to commit */

    result = sqlite3_prepare_v2(context->db->handler,
                                SQL_GET_OLDEST_FILE_WITH_PARTS_CONCAT, -1,
                                &context->stmt_get_oldest_file_with_parts,
                                NULL);

    if (result != SQLITE_OK) {
        return FLB_BLOB_DB_ERROR_PREPARING_STATEMENT_GET_OLDEST_FILE_WITH_PARTS;
    }

    return FLB_BLOB_DB_SUCCESS;
}

int flb_blob_db_open(struct flb_blob_db *context,
                     struct flb_config *config,
                     char *path)
{
    int               result;
    struct flb_sqldb *db;

    if (context == NULL) {
        return FLB_BLOB_DB_ERROR_INVALID_BLOB_DB_CONTEXT;
    }

    if (config == NULL) {
        return FLB_BLOB_DB_ERROR_INVALID_FLB_CONTEXT;
    }

    if (path == NULL) {
        return FLB_BLOB_DB_ERROR_INVALID_DATABASE_PATH;
    }

    db = flb_blob_db_open_queue(path, "s3", config, &context->queue_owner);

    if (db == NULL) {
        return FLB_BLOB_DB_ERROR_SQLDB_OPEN_FAILURE;
    }

    result = flb_sqldb_query(db, SQL_CREATE_BLOB_FILES, NULL, NULL);

    if (result != FLB_OK) {
        flb_blob_db_close_queue(db, &context->queue_owner);

        return FLB_BLOB_DB_ERROR_FILE_TABLE_CREATION;
    }

    result = flb_sqldb_query(db, SQL_CREATE_BLOB_PARTS, NULL, NULL);

    if (result != FLB_OK) {
        flb_blob_db_close_queue(db, &context->queue_owner);

        return FLB_BLOB_DB_ERROR_PART_TABLE_CREATION;
    }

    if (flb_blob_db_ensure_identity(db, "blob_files", "blob_parts") != 0) {
        flb_blob_db_close_queue(db, &context->queue_owner);
        return FLB_BLOB_DB_ERROR_FILE_TABLE_CREATION;
    }

    result = flb_sqldb_query(db, SQL_PRAGMA_FOREIGN_KEYS, NULL, NULL);

    if (result != FLB_OK) {
        flb_blob_db_close_queue(db, &context->queue_owner);

        return FLB_BLOB_DB_ERROR_SQLDB_FK_INIT_FAILURE;
    }

    result = flb_lock_init(&context->global_lock);

    if (result != 0) {
        flb_blob_db_close_queue(db, &context->queue_owner);

        return FLB_BLOB_DB_ERROR_LOCK_INIT;
    }

    context->db = db;

    result = prepare_stmts(context);

    if (result != FLB_BLOB_DB_SUCCESS) {
        flb_lock_destroy(&context->global_lock);
        flb_blob_db_close_queue(db, &context->queue_owner);

        context->db = NULL;
    }

    return result;
}

int flb_blob_db_close(struct flb_blob_db *context)
{
    int result;

    if (context == NULL) {
        return FLB_BLOB_DB_ERROR_INVALID_BLOB_DB_CONTEXT;
    }

    if (context->db == NULL) {
        return FLB_BLOB_DB_SUCCESS;
    }

    /* finalize prepared statements */
    sqlite3_finalize(context->stmt_insert_file);
    sqlite3_finalize(context->stmt_delete_file);
    sqlite3_finalize(context->stmt_set_file_aborted_state);
    sqlite3_finalize(context->stmt_get_file);
    sqlite3_finalize(context->stmt_get_file_part_count);
    sqlite3_finalize(context->stmt_update_file_remote_id);
    sqlite3_finalize(context->stmt_update_file_destination);
    sqlite3_finalize(context->stmt_update_file_delivery_attempt_count);
    sqlite3_finalize(context->stmt_get_next_aborted_file);
    sqlite3_finalize(context->stmt_get_next_stale_file);
    sqlite3_finalize(context->stmt_reset_file_upload_states);
    sqlite3_finalize(context->stmt_reset_file_part_upload_states);

    sqlite3_finalize(context->stmt_insert_file_part);
    sqlite3_finalize(context->stmt_update_file_part_remote_id);
    sqlite3_finalize(context->stmt_fetch_file_part_remote_id);
    sqlite3_finalize(context->stmt_update_file_part_uploaded);
    sqlite3_finalize(context->stmt_update_file_part_in_progress);
    sqlite3_finalize(context->stmt_update_file_part_delivery_attempt_count);

    sqlite3_finalize(context->stmt_get_next_file_part);
    sqlite3_finalize(context->stmt_get_oldest_file_with_parts);

    flb_lock_destroy(&context->global_lock);

    result = flb_blob_db_close_queue(context->db, &context->queue_owner);

    context->db = NULL;

    return result;
}

int flb_blob_db_lock(struct flb_blob_db *context)
{
    return flb_lock_acquire(&context->global_lock,
                            FLB_LOCK_INFINITE_RETRY_LIMIT,
                            FLB_LOCK_DEFAULT_RETRY_DELAY);
}

int flb_blob_db_unlock(struct flb_blob_db *context)
{
    return flb_lock_release(&context->global_lock,
                            FLB_LOCK_INFINITE_RETRY_LIMIT,
                            FLB_LOCK_DEFAULT_RETRY_DELAY);
}


int flb_blob_db_file_exists(struct flb_blob_db *context,
                            char *path,
                            uint64_t *id)
{
    sqlite3_stmt *statement;
    int           result;
    int           exists;

    statement = context->stmt_get_file;

    flb_sqldb_lock(context->db);

    /* Bind parameters */
    sqlite3_bind_text(statement, 1, path, -1, 0);

    result = sqlite3_step(statement);

    if (result == SQLITE_ROW) {
        exists = FLB_TRUE;

        /* id: column 0 */
        *id = sqlite3_column_int64(statement, 0);
    }
    else if (result == SQLITE_DONE) {
        exists = FLB_FALSE;
    }
    else {
        exists = -1;
    }

    sqlite3_clear_bindings(statement);

    sqlite3_reset(statement);

    flb_sqldb_unlock(context->db);

    return exists;
}

int64_t flb_blob_db_file_insert(struct flb_blob_db *context,
                                char *tag,
                                char *source,
                                char *destination,
                                char *path,
                                size_t size,
                                const struct flb_blob_identity *identity)
{
    sqlite3_stmt *statement;
    time_t        created;
    int           result;
    int64_t       id;

    statement = context->stmt_insert_file;

    created = time(NULL);

    sqlite3_bind_text(statement,  1, tag, -1, 0);
    sqlite3_bind_text(statement,  2, source, -1, 0);
    sqlite3_bind_text(statement,  3, destination, -1, 0);
    sqlite3_bind_text(statement,  4, path, -1, 0);
    sqlite3_bind_int64(statement, 5, size);
    sqlite3_bind_int64(statement, 6, created);
    result = flb_blob_db_bind_identity(statement, 7, identity);
    if (result == SQLITE_OK) {
        result = sqlite3_step(statement);
    }

    sqlite3_clear_bindings(statement);
    sqlite3_reset(statement);

    if (result == SQLITE_DONE) {
        /* Get the database ID for this file */
        id = flb_sqldb_last_id(context->db);
    }
    else {
        context->last_error = result;

        id = FLB_BLOB_DB_ERROR_FILE_INSERT;
    }

    return id;
}

int flb_blob_db_file_delete(struct flb_blob_db *context,
                            uint64_t id)
{
    sqlite3_stmt *statement;
    int           result;

    statement = context->stmt_delete_file;

    flb_sqldb_lock(context->db);

    sqlite3_bind_int64(statement, 1, id);

    result = sqlite3_step(statement);

    if (result != SQLITE_DONE || sqlite3_changes(context->db->handler) != 1) {
        context->last_error = result == SQLITE_DONE ? SQLITE_NOTFOUND : result;

        result = FLB_BLOB_DB_ERROR_FILE_DELETE;
    }
    else {
        result = FLB_BLOB_DB_SUCCESS;
    }

    sqlite3_clear_bindings(statement);
    sqlite3_reset(statement);

    flb_sqldb_unlock(context->db);

    return result;
}

int flb_blob_db_file_set_aborted_state(struct flb_blob_db *context,
                                       uint64_t id,
                                       uint64_t state)
{
    sqlite3_stmt *statement;
    int           result;

    statement = context->stmt_set_file_aborted_state;

    flb_sqldb_lock(context->db);

    sqlite3_bind_int64(statement, 1, state);
    sqlite3_bind_int64(statement, 2, id);

    result = sqlite3_step(statement);

    if (result != SQLITE_DONE || sqlite3_changes(context->db->handler) != 1) {
        context->last_error = result == SQLITE_DONE ? SQLITE_NOTFOUND : result;

        result = FLB_BLOB_DB_ERROR_FILE_ABORT;
    }
    else {
        result = FLB_BLOB_DB_SUCCESS;
    }

    sqlite3_clear_bindings(statement);
    sqlite3_reset(statement);

    flb_sqldb_unlock(context->db);

    return result;
}

int flb_blob_file_change_destination(struct flb_blob_db *context,
                                     uint64_t id,
                                     cfl_sds_t destination)
{
    sqlite3_stmt *statement;
    int           result;

    statement = context->stmt_update_file_destination;

    flb_sqldb_lock(context->db);

    sqlite3_bind_text(statement, 1, destination, -1, 0);
    sqlite3_bind_int64(statement, 2, id);

    result = sqlite3_step(statement);

    if (result != SQLITE_DONE) {
        context->last_error = result;

        result = FLB_BLOB_DB_ERROR_FILE_DESTINATION_CHANGE;
    }
    else {
        result = FLB_BLOB_DB_SUCCESS;
    }

    sqlite3_clear_bindings(statement);
    sqlite3_reset(statement);

    flb_sqldb_unlock(context->db);

    return result;
}

/* Run a bound update inside the caller's transaction. A trigger can
 * suppress a write without returning an SQLite error. */
static int queue_update(struct flb_blob_db *context, sqlite3_stmt *stmt, int ret)
{
    if (ret == SQLITE_OK) {
        ret = sqlite3_step(stmt);
    }
    sqlite3_clear_bindings(stmt);
    sqlite3_reset(stmt);
    if (ret != SQLITE_DONE || sqlite3_changes(context->db->handler) == 0) {
        context->last_error = ret == SQLITE_DONE ? SQLITE_NOTFOUND : ret;
        return -1;
    }
    return 0;
}

static int save_upload_id(struct flb_blob_db *context, uint64_t file_id, const char *remote_id)
{
    sqlite3_stmt *stmt = context->stmt_update_file_remote_id;
    int ret;

    ret = sqlite3_bind_text(stmt, 1, remote_id, -1, SQLITE_STATIC);
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_int64(stmt, 2, file_id);
    }
    return queue_update(context, stmt, ret);
}

int flb_blob_file_update_remote_id(struct flb_blob_db *context, uint64_t id,
                                   const char *remote_id)
{
    if (flb_blob_db_begin(context->db) != 0) {
        return -1;
    }
    return flb_blob_db_finish(context->db, save_upload_id(context, id, remote_id));
}

static int set_attempts(struct flb_blob_db *context, uint64_t file_id, uint64_t part_id,
                        uint64_t file_attempts, uint64_t part_attempts, int update_file)
{
    sqlite3_stmt *stmt;
    int ret;

    if (update_file) {
        stmt = context->stmt_update_file_delivery_attempt_count;
        ret = sqlite3_bind_int64(stmt, 1, file_attempts);
        if (ret == SQLITE_OK) {
            ret = sqlite3_bind_int64(stmt, 2, file_id);
        }
        if (queue_update(context, stmt, ret) != 0) {
            return -1;
        }
    }

    stmt = context->stmt_update_file_part_delivery_attempt_count;
    ret = sqlite3_bind_int64(stmt, 1, part_attempts);
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_int64(stmt, 2, file_id);
    }
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_int64(stmt, 3, part_id);
    }
    return queue_update(context, stmt, ret);
}

int flb_blob_db_record_attempt(struct flb_blob_db *context, uint64_t file_id,
                               uint64_t part_id, uint64_t file_attempts,
                               uint64_t part_attempts)
{
    int ret;

    if (flb_blob_db_begin(context->db) != 0) {
        return -1;
    }
    /* Only the first attempt of the first part starts a file attempt. */
    ret = set_attempts(context, file_id, part_id, file_attempts + 1, part_attempts + 1,
                       part_id == 0 && part_attempts == 0);
    return flb_blob_db_finish(context->db, ret);
}

/* CreateMultipartUpload succeeded but no part was sent. Save the upload ID,
 * restore the original budget and release part zero in one transaction. */
int flb_blob_db_resume_upload(struct flb_blob_db *context, uint64_t file_id, uint64_t id,
                              const char *remote_id, uint64_t file_attempts, uint64_t part_attempts)
{
    sqlite3_stmt *stmt;
    int ret;

    if (flb_blob_db_begin(context->db) != 0) {
        return -1;
    }
    if (save_upload_id(context, file_id, remote_id) != 0 ||
        set_attempts(context, file_id, 0, file_attempts, part_attempts, FLB_TRUE) != 0) {
        return flb_blob_db_finish(context->db, -1);
    }
    stmt = context->stmt_update_file_part_in_progress;
    ret = sqlite3_bind_int(stmt, 1, 0);
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_int64(stmt, 2, id);
    }
    return flb_blob_db_finish(context->db, queue_update(context, stmt, ret));
}

int flb_blob_db_file_get_next_stale(struct flb_blob_db *context,
                                    uint64_t *id,
                                    cfl_sds_t *path,
                                    uint64_t upload_parts_freshness_threshold,
                                    cfl_sds_t *remote_id,
                                    cfl_sds_t *tag,
                                    int *part_count)
{
    time_t        freshness_threshold;
    sqlite3_stmt *statement;
    char         *tmp_remote_id;
    char         *tmp_path;
    char         *tmp_tag;
    int           exists;
    int           result;

    statement = context->stmt_get_next_stale_file;

    flb_sqldb_lock(context->db);

    freshness_threshold  = time(NULL) - upload_parts_freshness_threshold;

    sqlite3_bind_int64(statement, 1, freshness_threshold);

    result = sqlite3_step(statement);

    if (result == SQLITE_ROW) {
        exists = FLB_TRUE;

        *id = sqlite3_column_int64(statement, 0);
        tmp_path = (char *) sqlite3_column_text(statement, 1);
        tmp_remote_id = (char *) sqlite3_column_text(statement, 2);
        tmp_tag = (char *) sqlite3_column_text(statement, 3);

        *path = cfl_sds_create(tmp_path);

        if (*path == NULL) {
            exists = -1;
        }
        else {
            *remote_id = cfl_sds_create(tmp_remote_id);

            if (*remote_id == NULL) {
                exists = -1;
            }
            else {
                *tag = cfl_sds_create(tmp_tag);

                if (*tag == NULL) {
                    exists = -1;
                }
                else {
                    *part_count = flb_blob_db_file_fetch_part_count(context, *id);

                    if (*part_count <= 0) {
                        exists = -1;
                    }
                    else {
                        exists = 1;
                    }

                }
            }
        }
    }
    else if (result == SQLITE_DONE) {
        exists = FLB_FALSE;
    }
    else {
        context->last_error = result;

        exists = -1;
    }

    sqlite3_clear_bindings(statement);
    sqlite3_reset(statement);

    if (exists == -1) {
        if (*path != NULL) {
            cfl_sds_destroy(*path);

            *path = NULL;
        }

        if (*remote_id != NULL) {
            cfl_sds_destroy(*remote_id);

            *remote_id = NULL;
        }

        if (*tag != NULL) {
            cfl_sds_destroy(*tag);

            *tag = NULL;
        }

        *id = 0;
    }

    flb_sqldb_unlock(context->db);

    return exists;
}

int flb_blob_db_file_get_next_aborted(struct flb_blob_db *context,
                                      uint64_t *id,
                                      uint64_t *delivery_attempts,
                                      cfl_sds_t *path,
                                      cfl_sds_t *source,
                                      cfl_sds_t *remote_id,
                                      cfl_sds_t *file_tag,
                                      int *part_count,
                                      struct flb_blob_identity *identity,
                                      int *rejected)
{
    char         *tmp_remote_id;
    char         *tmp_source;
    sqlite3_stmt *statement;
    char         *tmp_path;
    char         *tmp_tag;
    int           result;
    int           exists;

    *path = NULL;
    *source = NULL;
    *remote_id = NULL;
    *file_tag = NULL;

    statement = context->stmt_get_next_aborted_file;

    flb_sqldb_lock(context->db);

    result = sqlite3_step(statement);

    if (result == SQLITE_ROW) {
        flb_blob_db_get_identity(statement, 6, identity);
        *rejected = sqlite3_column_int(statement, 10) == FLB_BLOB_FILE_REJECTED;
        if (sqlite3_column_int(statement, 10) == FLB_BLOB_FILE_READ_FAILED) {
            /* A local access error must never authorize failure cleanup. */
            identity->valid = FLB_FALSE;
        }
        exists = FLB_TRUE;

        *id = sqlite3_column_int64(statement, 0);
        *delivery_attempts = sqlite3_column_int64(statement, 1);
        tmp_source = (char *) sqlite3_column_text(statement, 2);
        tmp_path = (char *) sqlite3_column_text(statement, 3);
        tmp_remote_id = (char *) sqlite3_column_text(statement, 4);
        tmp_tag = (char *) sqlite3_column_text(statement, 5);

        *path = cfl_sds_create(tmp_path);

        if (*path == NULL) {
            exists = -1;
        }
        else {
            *source = cfl_sds_create(tmp_source);

            if (*source == NULL) {
                exists = -1;
            }
            else {
                *remote_id = cfl_sds_create(tmp_remote_id);

                if (*remote_id == NULL) {
                    exists = -1;
                }
                else {
                    *file_tag = cfl_sds_create(tmp_tag);

                    if (*file_tag == NULL) {
                        exists = -1;
                    }
                    else {
                        *part_count = flb_blob_db_file_fetch_part_count(context, *id);

                        if (*part_count < 0 || (*part_count == 0 && !*rejected)) {
                            exists = -1;
                        }
                        else {
                            exists = 1;
                        }
                    }
                }
            }
        }
    }
    else if (result == SQLITE_DONE) {
        exists = FLB_FALSE;
    }
    else {
        context->last_error = result;

        exists = -1;
    }

    sqlite3_clear_bindings(statement);
    sqlite3_reset(statement);

    flb_sqldb_unlock(context->db);

    if (exists == -1) {
        *id = 0;
        *delivery_attempts = 0;

        if (*path != NULL) {
            cfl_sds_destroy(*path);
            *path = NULL;
        }

        if (*source != NULL) {
            cfl_sds_destroy(*source);
            *source = NULL;
        }

        if (*remote_id != NULL) {
            cfl_sds_destroy(*remote_id);
            *remote_id = NULL;
        }

        if (*file_tag != NULL) {
            cfl_sds_destroy(*file_tag);
            *file_tag = NULL;
        }
    }

    return exists;
}


int flb_blob_db_file_reset_upload_states(struct flb_blob_db *context,
                                         uint64_t id)
{
    sqlite3_stmt *stmt;
    int ret;

    if (flb_blob_db_begin(context->db) != 0) {
        return -1;
    }
    stmt = context->stmt_reset_file_part_upload_states;
    ret = sqlite3_bind_int64(stmt, 1, id);
    if (queue_update(context, stmt, ret) != 0) {
        return flb_blob_db_finish(context->db, -1);
    }
    stmt = context->stmt_reset_file_upload_states;
    ret = sqlite3_bind_int64(stmt, 1, id);
    return flb_blob_db_finish(context->db, queue_update(context, stmt, ret));
}

int flb_blob_db_file_part_insert(struct flb_blob_db *context,
                                 uint64_t file_id,
                                 uint64_t part_id,
                                 size_t offset_start,
                                 size_t offset_end,
                                 int64_t *out_id)
{
    sqlite3_stmt *statement;
    int           result;

    statement = context->stmt_insert_file_part;

    sqlite3_bind_int64(statement, 1, file_id);
    sqlite3_bind_int64(statement, 2, part_id);
    sqlite3_bind_int64(statement, 3, offset_start);
    sqlite3_bind_int64(statement, 4, offset_end);

    result = sqlite3_step(statement);

    if (result != SQLITE_DONE) {
        context->last_error = result;

        result = FLB_BLOB_DB_ERROR_FILE_PART_INSERT;

        *out_id = -1;
    }
    else {
        result = FLB_BLOB_DB_SUCCESS;

        *out_id = flb_sqldb_last_id(context->db);
    }

    sqlite3_clear_bindings(statement);
    sqlite3_reset(statement);

    return result;
}

int flb_blob_db_file_part_in_progress(struct flb_blob_db *context,
                                      int in_progress,
                                      uint64_t id)
{
    sqlite3_stmt *statement;
    int           result;

    statement = context->stmt_update_file_part_in_progress;

    flb_sqldb_lock(context->db);

    sqlite3_bind_int(statement, 1, in_progress);
    sqlite3_bind_int64(statement, 2, id);

    result = sqlite3_step(statement);

    if (result != SQLITE_DONE || sqlite3_changes(context->db->handler) != 1) {
        context->last_error = result == SQLITE_DONE ? SQLITE_NOTFOUND : result;

        result = FLB_BLOB_DB_ERROR_FILE_PART_IN_PROGRESS_UPDATE;
    }
    else {
        result = FLB_BLOB_DB_SUCCESS;
    }

    sqlite3_clear_bindings(statement);
    sqlite3_reset(statement);

    flb_sqldb_unlock(context->db);

    return result;
}

int flb_blob_db_file_part_get_next(struct flb_blob_db *context,
                                   uint64_t *id,
                                   uint64_t *file_id,
                                   uint64_t *part_id,
                                   off_t *offset_start,
                                   off_t *offset_end,
                                   uint64_t *part_delivery_attempts,
                                   uint64_t *file_delivery_attempts,
                                   cfl_sds_t *file_path,
                                   cfl_sds_t *destination,
                                   cfl_sds_t *remote_file_id,
                                   cfl_sds_t *tag,
                                   int *part_count,
                                   struct flb_blob_identity *identity)
{
    cfl_sds_t     local_remote_file_id;
    char         *tmp_remote_file_id;
    cfl_sds_t     local_destination;
    char         *tmp_destination;
    int           inner_result;
    sqlite3_stmt *statement;
    cfl_sds_t     local_tag;
    cfl_sds_t     tmp_tag;
    int           result;
    cfl_sds_t     path;
    char         *tmp;

    local_remote_file_id = NULL;
    tmp_remote_file_id = NULL;
    local_destination = NULL;
    tmp_destination = NULL;
    local_tag = NULL;
    tmp_tag = NULL;
    path = NULL;

    tmp_destination = NULL;
    tmp = NULL;

    statement = context->stmt_get_next_file_part;

    flb_sqldb_lock(context->db);

    *file_path = NULL;

    result = sqlite3_step(statement);

    if (result == SQLITE_ROW) {
        flb_blob_db_get_identity(statement, 12, identity);
        *id = sqlite3_column_int64(statement, 0);
        *file_id = sqlite3_column_int64(statement, 1);
        *part_id = sqlite3_column_int64(statement, 2);
        *offset_start = sqlite3_column_int64(statement, 3);
        *offset_end = sqlite3_column_int64(statement, 4);
        *part_delivery_attempts = sqlite3_column_int64(statement, 5);
        tmp = (char *) sqlite3_column_text(statement, 6);
        *file_delivery_attempts = sqlite3_column_int64(statement, 7);
        tmp_destination = (char *) sqlite3_column_text(statement, 9);
        tmp_remote_file_id = (char *) sqlite3_column_text(statement, 10);
        tmp_tag = (char *) sqlite3_column_text(statement, 11);

        path = cfl_sds_create(tmp);
        local_tag = cfl_sds_create(tmp_tag);
        local_destination = cfl_sds_create(tmp_destination);
        local_remote_file_id = cfl_sds_create(tmp_remote_file_id);

        *part_count = flb_blob_db_file_fetch_part_count(context, *file_id);
    }
    else if (result == SQLITE_DONE) {
        /* no records */
        result = 0;
    }
    else {
        context->last_error = result;

        result = -1;
    }

    sqlite3_clear_bindings(statement);
    sqlite3_reset(statement);

    flb_sqldb_unlock(context->db);

    inner_result = -1;

    if (result == SQLITE_ROW) {
        if (path == NULL ||
            local_tag == NULL ||
            local_destination == NULL ||
            local_remote_file_id == NULL) {
            result = FLB_BLOB_DB_ERROR_ALLOCATOR_FAILURE;
        }
        else {
            inner_result = flb_blob_db_file_part_in_progress(context, 1, *id);

            if (inner_result == FLB_BLOB_DB_SUCCESS) {
                *tag = local_tag;
                *file_path = path;
                *destination = local_destination;
                *remote_file_id = local_remote_file_id;
            }
        }
    }

    if (inner_result != FLB_BLOB_DB_SUCCESS ||
        result != SQLITE_ROW) {
        if (path != NULL) {
            cfl_sds_destroy(path);
        }

        if (local_tag != NULL) {
            cfl_sds_destroy(local_tag);
        }

        if (local_destination != NULL) {
            cfl_sds_destroy(local_destination);
        }

        if (local_remote_file_id != NULL) {
            cfl_sds_destroy(local_remote_file_id);
        }
    }

    /* SQLITE_ROW alone does not mean that this worker acquired the part. */
    if (result == 0) {
        return 0;
    }
    return inner_result == FLB_BLOB_DB_SUCCESS ? 1 : -1;
}

/* Never expose an uploaded part without the ETag needed to commit it. */
int flb_blob_db_file_part_uploaded(struct flb_blob_db *context, uint64_t id,
                                   const char *etag)
{
    sqlite3_stmt *stmt;
    int ret;

    if (flb_blob_db_begin(context->db) != 0) {
        return -1;
    }
    if (etag) {
        stmt = context->stmt_update_file_part_remote_id;
        ret = sqlite3_bind_text(stmt, 1, etag, -1, SQLITE_STATIC);
        if (ret == SQLITE_OK) {
            ret = sqlite3_bind_int64(stmt, 2, id);
        }
        if (queue_update(context, stmt, ret) != 0) {
            return flb_blob_db_finish(context->db, -1);
        }
    }
    stmt = context->stmt_update_file_part_uploaded;
    ret = sqlite3_bind_int64(stmt, 1, id);
    return flb_blob_db_finish(context->db, queue_update(context, stmt, ret));
}

int flb_blob_db_file_fetch_oldest_ready(struct flb_blob_db *context,
                                        uint64_t *file_id,
                                        cfl_sds_t *path,
                                        cfl_sds_t *part_ids,
                                        cfl_sds_t *source,
                                        cfl_sds_t *file_remote_id,
                                        cfl_sds_t *file_tag,
                                        int *part_count,
                                        struct flb_blob_identity *identity)
{
    sqlite3_stmt *statement;
    int           result;
    int           ret;
    char         *tmp;

    tmp = NULL;
    *path = NULL;
    *part_ids = NULL;
    *source = NULL;
    *file_remote_id = NULL;
    *file_tag = NULL;

    statement = context->stmt_get_oldest_file_with_parts;

    flb_sqldb_lock(context->db);

    ret = sqlite3_step(statement);

    if (ret == SQLITE_ROW) {
        flb_blob_db_get_identity(statement, 6, identity);
        /* file_id */
        *file_id = sqlite3_column_int64(statement, 0);

        /* path */
        tmp = (char *) sqlite3_column_text(statement, 1);
        *path = cfl_sds_create(tmp);

        /* part_ids */
        tmp = (char *) sqlite3_column_text(statement, 2);
        *part_ids = cfl_sds_create(tmp);

        /* source */
        tmp = (char *) sqlite3_column_text(statement, 3);
        *source = cfl_sds_create(tmp);

        tmp = (char *) sqlite3_column_text(statement, 4);
        *file_remote_id = cfl_sds_create(tmp);

        tmp = (char *) sqlite3_column_text(statement, 5);
        *file_tag = cfl_sds_create(tmp);

        if (*path == NULL ||
            *part_ids == NULL ||
            *source == NULL ||
            *file_remote_id == NULL ||
            *file_tag == NULL) {
            result = -1;
        }
        else{
            *part_count = flb_blob_db_file_fetch_part_count(context, *file_id);

            if (*part_count <= 0) {
                result = -1;
            }
            else {
                result = 1;
            }
        }
    }
    else if (ret == SQLITE_DONE) {
        /* no records */
        result = 0;
    }
    else {
        result = -1;
    }

    sqlite3_clear_bindings(statement);
    sqlite3_reset(statement);

    if (result == -1) {
        if (*path != NULL) {
            cfl_sds_destroy(*path);

            *path = NULL;
        }

        if (*part_ids != NULL) {
            cfl_sds_destroy(*part_ids);

            *part_ids = NULL;
        }

        if (*source != NULL) {
            cfl_sds_destroy(*source);

            *source = NULL;
        }

        if (*file_remote_id != NULL) {
            cfl_sds_destroy(*file_remote_id);

            *file_remote_id = NULL;
        }

        if (*file_tag != NULL) {
            cfl_sds_destroy(*file_tag);

            *file_tag = NULL;
        }
    }

    flb_sqldb_unlock(context->db);

    return result;
}

int flb_blob_db_file_fetch_part_ids(struct flb_blob_db *context,
                                    uint64_t file_id,
                                    cfl_sds_t *remote_id_list,
                                    size_t remote_id_list_size,
                                    int *remote_id_count)
{
    size_t        remote_id_index;
    sqlite3_stmt *statement;
    int           result;
    char         *tmp;

    statement = context->stmt_fetch_file_part_remote_id;

    flb_sqldb_lock(context->db);

    memset(remote_id_list, 0, sizeof(cfl_sds_t) * remote_id_list_size);

    sqlite3_bind_int64(statement, 1, file_id);

    result = -1;

    for (remote_id_index = 0 ; remote_id_index < remote_id_list_size ; remote_id_index++) {
        result = sqlite3_step(statement);

        if (result == SQLITE_ROW) {
            tmp = (char *) sqlite3_column_text(statement, 0);

            remote_id_list[remote_id_index] = flb_sds_create(tmp);

            if (remote_id_list[remote_id_index] == NULL) {
                context->last_error = result;

                result = -1;

                break;
            }
        }
        else if (result == SQLITE_DONE) {
            break;
        }
        else {
            context->last_error = result;

            result = -1;

            break;
        }
    }

    if (result == -1) {
        while (remote_id_index > 0) {
            if (remote_id_list[remote_id_index] != NULL) {
                flb_sds_destroy(remote_id_list[remote_id_index]);
            }

            remote_id_index--;
        }

        if (remote_id_list[remote_id_index] != NULL) {
            flb_sds_destroy(remote_id_list[remote_id_index]);
        }

        memset(remote_id_list, 0, sizeof(cfl_sds_t) * remote_id_list_size);
    }
    else {
        *remote_id_count = (int) remote_id_index;
    }

    sqlite3_clear_bindings(statement);
    sqlite3_reset(statement);

    flb_sqldb_unlock(context->db);

    return result;
}

int flb_blob_db_file_fetch_part_count(struct flb_blob_db *context,
                                      uint64_t file_id)
{
    sqlite3_stmt *statement;
    int           result;

    statement = context->stmt_get_file_part_count;

    sqlite3_bind_int64(statement, 1, file_id);

    result = sqlite3_step(statement);

    if (result == SQLITE_ROW) {
        result = (int) sqlite3_column_int64(statement, 0);
    }
    else {
        context->last_error = result;

        result = -1;
    }

    sqlite3_clear_bindings(statement);
    sqlite3_reset(statement);

    return result;
}

#else

int flb_blob_db_open(struct flb_blob_db *context,
                     struct flb_config *config,
                     char *path)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_close(struct flb_blob_db *context)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_file_exists(struct flb_blob_db *context,
                            char *path,
                            uint64_t *id)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int64_t flb_blob_db_file_insert(struct flb_blob_db *context,
                                char *tag,
                                char *source,
                                char *destination,
                                char *path,
                                size_t size,
                                const struct flb_blob_identity *identity)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_file_delete(struct flb_blob_db *context,
                            uint64_t id)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_file_set_aborted_state(struct flb_blob_db *context,
                                       uint64_t id,
                                       uint64_t state)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_file_change_destination(struct flb_blob_db *context,
                                     uint64_t id,
                                     cfl_sds_t destination)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_record_attempt(struct flb_blob_db *context, uint64_t file_id,
                               uint64_t part_id, uint64_t file_attempts,
                               uint64_t part_attempts)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_file_get_next_aborted(struct flb_blob_db *context,
                                      uint64_t *id,
                                      uint64_t *delivery_attempts,
                                      cfl_sds_t *path,
                                      cfl_sds_t *source,
                                      cfl_sds_t *remote_id,
                                      cfl_sds_t *file_tag,
                                      int *part_count,
                                      struct flb_blob_identity *identity,
                                      int *rejected)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_file_get_next_stale(struct flb_blob_db *context,
                                    uint64_t *id,
                                    cfl_sds_t *path,
                                    uint64_t upload_parts_freshness_threshold,
                                    cfl_sds_t *remote_id,
                                    cfl_sds_t *tag,
                                    int *part_count)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_file_reset_upload_states(struct flb_blob_db *context,
                                         uint64_t id)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_file_part_insert(struct flb_blob_db *context,
                                 uint64_t file_id,
                                 uint64_t part_id,
                                 size_t offset_start,
                                 size_t offset_end,
                                 int64_t *out_id)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_file_part_in_progress(struct flb_blob_db *context,
                                      int in_progress,
                                      uint64_t id)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_file_part_get_next(struct flb_blob_db *context,
                                   uint64_t *id,
                                   uint64_t *file_id,
                                   uint64_t *part_id,
                                   off_t *offset_start,
                                   off_t *offset_end,
                                   uint64_t *part_delivery_attempts,
                                   uint64_t *file_delivery_attempts,
                                   cfl_sds_t *file_path,
                                   cfl_sds_t *destination,
                                   cfl_sds_t *remote_file_id,
                                   cfl_sds_t *tag,
                                   int *part_count,
                                   struct flb_blob_identity *identity)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}


int flb_blob_file_update_remote_id(struct flb_blob_db *context, uint64_t id,
                                   const char *remote_id)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_resume_upload(struct flb_blob_db *context, uint64_t file_id, uint64_t id,
                              const char *remote_id, uint64_t file_attempts, uint64_t part_attempts)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_file_part_uploaded(struct flb_blob_db *context, uint64_t id,
                                   const char *etag)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_file_fetch_oldest_ready(struct flb_blob_db *context,
                                        uint64_t *file_id,
                                        cfl_sds_t *path,
                                        cfl_sds_t *part_ids,
                                        cfl_sds_t *source,
                                        cfl_sds_t *file_remote_id,
                                        cfl_sds_t *file_tag,
                                        int *part_count,
                                        struct flb_blob_identity *identity)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_file_fetch_part_ids(struct flb_blob_db *context,
                                    uint64_t file_id,
                                    cfl_sds_t *remote_id_list,
                                    size_t remote_id_list_size,
                                    int *remote_id_count)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

int flb_blob_db_file_fetch_part_count(struct flb_blob_db *context,
                                      uint64_t file_id)
{
    return FLB_BLOB_DB_ERROR_NO_BACKEND_AVAILABLE;
}

#endif
