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

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_input_plugin.h>
#include <fluent-bit/flb_sqldb.h>

#include "tail_db.h"
#include "tail_sql.h"
#include "tail_file.h"

#include <inttypes.h>
#include <string.h>

struct query_status {
    int id;
    int rows;
    int64_t offset;
};

static int db_apply_migration_if_needed(struct flb_tail_config *ctx,
                                        struct flb_sqldb *db,
                                        const char *sql)
{
    int ret;
    char *err = NULL;

    ret = sqlite3_exec(db->handler, sql, NULL, NULL, &err);
    if (ret != SQLITE_OK) {
        if (err != NULL &&
            (strstr(err, "duplicate column name") != NULL ||
             strstr(err, "already exists") != NULL)) {
            sqlite3_free(err);
            return FLB_OK;
        }

        flb_plg_error(ctx->ins, "db migration failed: %s", err ? err : "unknown error");
        if (err != NULL) {
            sqlite3_free(err);
        }
        return FLB_ERROR;
    }

    return FLB_OK;
}

static inline int tail_db_lock(struct flb_tail_config *ctx)
{
    if (ctx->db == NULL) {
        return 0;
    }

    return flb_sqldb_lock(ctx->db);
}

static inline int tail_db_unlock(struct flb_tail_config *ctx)
{
    if (ctx->db == NULL) {
        return 0;
    }

    return flb_sqldb_unlock(ctx->db);
}

/* Open or create database required by tail plugin */
struct flb_sqldb *flb_tail_db_open(const char *path,
                                   struct flb_input_instance *in,
                                   struct flb_tail_config *ctx,
                                   struct flb_config *config)
{
    int ret;
    char tmp[64];
    struct flb_sqldb *db;

    /* Open/create the database */
    db = flb_sqldb_open(path, in->name, config);
    if (!db) {
        return NULL;
    }

    /* Create table schema if it don't exists */
    ret = flb_sqldb_query(db, SQL_CREATE_FILES, NULL, NULL);
    if (ret != FLB_OK) {
        flb_plg_error(ctx->ins, "db: could not create 'in_tail_files' table");
        flb_sqldb_close(db);
        return NULL;
    }

    if (ctx->db_sync >= 0) {
        snprintf(tmp, sizeof(tmp) - 1, SQL_PRAGMA_SYNC,
                 ctx->db_sync);
        ret = flb_sqldb_query(db, tmp, NULL, NULL);
        if (ret != FLB_OK) {
            flb_plg_error(ctx->ins, "db could not set pragma 'sync'");
            flb_sqldb_close(db);
            return NULL;
        }
    }

    if (ctx->db_locking == FLB_TRUE) {
        ret = flb_sqldb_query(db, SQL_PRAGMA_LOCKING_MODE, NULL, NULL);
        if (ret != FLB_OK) {
            flb_plg_error(ctx->ins, "db: could not set pragma 'locking_mode'");
            flb_sqldb_close(db);
            return NULL;
        }
    }

    if (ctx->db_journal_mode) {
        snprintf(tmp, sizeof(tmp) - 1, SQL_PRAGMA_JOURNAL_MODE,
                 ctx->db_journal_mode);
        ret = flb_sqldb_query(db, tmp, NULL, NULL);
        if (ret != FLB_OK) {
            flb_plg_error(ctx->ins, "db could not set pragma 'journal_mode'");
            flb_sqldb_close(db);
            return NULL;
        }
    }

    ret = db_apply_migration_if_needed(ctx, db,
                                       SQL_ALTER_FILES_ADD_OFFSET_MARKER);
    if (ret != FLB_OK) {
        flb_sqldb_close(db);
        return NULL;
    }

    ret = db_apply_migration_if_needed(ctx, db,
                                       SQL_ALTER_FILES_ADD_OFFSET_MARKER_SIZE);
    if (ret != FLB_OK) {
        flb_sqldb_close(db);
        return NULL;
    }

    return db;
}

int flb_tail_db_close(struct flb_sqldb *db)
{
    flb_sqldb_close(db);
    return 0;
}

static int flb_tail_db_file_delete_by_id(struct flb_tail_config *ctx,
                                         uint64_t id)
{
    int ret;

    /* Bind parameters */
    ret = sqlite3_bind_int64(ctx->stmt_delete_file, 1, id);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "db: error binding id=%"PRIu64", ret=%d", id, ret);
        return -1;
    }

    ret = sqlite3_step(ctx->stmt_delete_file);

    sqlite3_clear_bindings(ctx->stmt_delete_file);
    sqlite3_reset(ctx->stmt_delete_file);

    if (ret != SQLITE_DONE) {
        flb_plg_error(ctx->ins, "db: error deleting stale entry from database:"
                      " id=%"PRIu64, id);
        return -1;
    }

    flb_plg_info(ctx->ins, "db: stale file deleted from database:"
                 " id=%"PRIu64, id);
    return 0;
}

/*
 * Check if an file inode exists in the database.
 * If the 'compare_filename' option is enabled,
 * it checks along with the filename. Return FLB_TRUE or FLB_FALSE
 */
static int db_file_exists(struct flb_tail_file *file,
                          struct flb_tail_config *ctx,
                          uint64_t *id, uint64_t *inode, off_t *offset,
                          uint64_t *offset_marker, size_t *offset_marker_size)
{
    int ret;
    int exists = FLB_FALSE;
    const unsigned char *name;

    /* Bind parameters */
    sqlite3_bind_int64(ctx->stmt_get_file, 1, file->inode);
    ret = sqlite3_step(ctx->stmt_get_file);

    if (ret == SQLITE_ROW) {
        exists = FLB_TRUE;

        /* id: column 0 */
        *id = sqlite3_column_int64(ctx->stmt_get_file, 0);

        /* name: column 1 */
        name = sqlite3_column_text(ctx->stmt_get_file, 1);
        if (ctx->compare_filename && name == NULL) {
            flb_plg_error(ctx->ins, "db: error getting name: id=%"PRIu64, *id);
            return -1;
        }

        /* offset: column 2 */
        *offset = sqlite3_column_int64(ctx->stmt_get_file, 2);

        /* inode: column 3 */
        *inode = sqlite3_column_int64(ctx->stmt_get_file, 3);

        /* offset_marker: column 4 */
        *offset_marker = sqlite3_column_int64(ctx->stmt_get_file, 4);

        /* offset_marker_size: column 5 */
        *offset_marker_size = sqlite3_column_int64(ctx->stmt_get_file, 5);

        /* Checking if the file's name and inode match exactly */
        if (ctx->compare_filename) {
            if (flb_tail_target_file_name_cmp((char *) name, file) != 0) {
                exists = FLB_FALSE;
                flb_plg_debug(ctx->ins, "db: exists stale file from database:"
                             " id=%"PRIu64" inode=%"PRIu64" offset=%"PRIu64
                             " name=%s file_inode=%"PRIu64" file_name=%s",
                             *id, *inode, *offset, name, file->inode,
                             file->name);
            }
        }
    }
    else if (ret == SQLITE_DONE) {
        /* all good */
    }
    else {
        exists = -1;
    }

    sqlite3_clear_bindings(ctx->stmt_get_file);
    sqlite3_reset(ctx->stmt_get_file);

    return exists;

}

static int db_file_insert(struct flb_tail_file *file, struct flb_tail_config *ctx)

{
    int ret;
    time_t created;
    off_t db_offset;

    /* Register the file */
    created = time(NULL);
    db_offset = flb_tail_file_db_offset(file);

    ret = flb_tail_file_update_offset_marker(file);
    if (ret < 0) {
        flb_plg_error(ctx->ins,
                      "db: cannot compute offset marker for insert %s inode=%" PRIu64,
                      file->name, file->inode);
        return -1;
    }

    /* Bind parameters */
    sqlite3_bind_text(ctx->stmt_insert_file, 1, file->name, -1, 0);
    sqlite3_bind_int64(ctx->stmt_insert_file, 2, db_offset);
    sqlite3_bind_int64(ctx->stmt_insert_file, 3, file->inode);
    sqlite3_bind_int64(ctx->stmt_insert_file, 4, created);
    sqlite3_bind_int64(ctx->stmt_insert_file, 5, file->db_offset_marker);
    sqlite3_bind_int64(ctx->stmt_insert_file, 6, file->db_offset_marker_size);

    /* Run the insert */
    ret = sqlite3_step(ctx->stmt_insert_file);
    if (ret != SQLITE_DONE) {
        sqlite3_clear_bindings(ctx->stmt_insert_file);
        sqlite3_reset(ctx->stmt_insert_file);
        flb_plg_error(ctx->ins, "cannot execute insert file %s inode=%" PRIu64,
                      file->name, file->inode);
        return -1;
    }

    sqlite3_clear_bindings(ctx->stmt_insert_file);
    sqlite3_reset(ctx->stmt_insert_file);

    /* Get the database ID for this file */
    return flb_sqldb_last_id(ctx->db);
}

static int stmt_add_param_concat(struct flb_tail_config *ctx,
                                 flb_sds_t *stmt_sql, uint64_t count)
{
    uint64_t idx;
    int ret;

    ret = flb_sds_cat_safe(stmt_sql, SQL_STMT_START_PARAM, SQL_STMT_START_PARAM_LEN);
    if (ret != 0) {
        flb_plg_debug(ctx->ins, "error concatenating stmt_sql: param start");
        return -1;
    }

    for (idx = 1; idx < count; idx++) {
        ret = flb_sds_cat_safe(stmt_sql, SQL_STMT_ADD_PARAM, SQL_STMT_ADD_PARAM_LEN);
        if (ret != 0) {
            flb_plg_debug(ctx->ins, "error concatenating stmt_sql: add param");
            return -1;
        }
    }

    ret = flb_sds_cat_safe(stmt_sql, SQL_STMT_PARAM_END, SQL_STMT_PARAM_END_LEN);
    if (ret != 0) {
        flb_plg_debug(ctx->ins, "error concatenating stmt_sql: param end");
        return -1;
    }

    return 0;
}

/*
 * Scalable stale inode cleanup: use a temp table to avoid SQLite variable limits.
 *
 * The legacy implementation builds:
 *   DELETE ... WHERE inode NOT IN (?,?,?,...);
 * which requires one bound parameter per inode and fails when the number of
 * monitored files exceeds SQLITE_LIMIT_VARIABLE_NUMBER (commonly 32766 in our
 * bundled SQLite, but can vary).
 */
static int flb_tail_db_stale_file_delete_temp_table(struct flb_tail_config *ctx,
                                                    uint64_t file_count,
                                                    int db_locked)
{
    int ret;
    int changes;
    int txn_started = FLB_FALSE;
    sqlite3_stmt *stmt_insert_inode = NULL;
    struct mk_list *head;
    struct mk_list *tmp;
    struct flb_tail_file *file;

    /* If there are no monitored files, delete everything from the DB table. */
    if (file_count == 0) {
        ret = flb_sqldb_query(ctx->db, "DELETE FROM in_tail_files;", NULL, NULL);
        if (ret != FLB_OK) {
            flb_plg_error(ctx->ins, "db: cannot delete all stale inodes (no monitored files)");
            goto error;
        }

        changes = sqlite3_changes(ctx->db->handler);
        flb_plg_info(ctx->ins, "db: delete unmonitored stale inodes from the database: count=%d",
                     changes);
        if (db_locked == FLB_TRUE) {
            tail_db_unlock(ctx);
        }

        return 0;
    }

    /* Create/clear temp table holding current monitored inodes. */
    ret = flb_sqldb_query(ctx->db,
                          "CREATE TEMP TABLE IF NOT EXISTS in_tail_current_inodes ("
                          "  inode INTEGER PRIMARY KEY"
                          ");",
                          NULL, NULL);
    if (ret != FLB_OK) {
        flb_plg_error(ctx->ins, "db: cannot create temp table for inode cleanup");
        goto error;
    }

    ret = flb_sqldb_query(ctx->db, "DELETE FROM in_tail_current_inodes;", NULL, NULL);
    if (ret != FLB_OK) {
        flb_plg_error(ctx->ins, "db: cannot clear temp inode table");
        goto error;
    }

    /* Use a transaction for faster bulk inserts. */
    ret = flb_sqldb_query(ctx->db, "BEGIN;", NULL, NULL);
    if (ret != FLB_OK) {
        flb_plg_error(ctx->ins, "db: cannot begin transaction for temp inode inserts");
        goto error;
    }
    txn_started = FLB_TRUE;

    ret = sqlite3_prepare_v2(ctx->db->handler,
                             "INSERT OR IGNORE INTO in_tail_current_inodes(inode) VALUES (?);",
                             -1, &stmt_insert_inode, 0);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "db: cannot prepare temp inode insert statement, ret=%d", ret);
        goto error;
    }

    mk_list_foreach_safe(head, tmp, &ctx->files_static) {
        file = mk_list_entry(head, struct flb_tail_file, _head);

        ret = sqlite3_bind_int64(stmt_insert_inode, 1, (sqlite3_int64) file->inode);
        if (ret != SQLITE_OK) {
            flb_plg_error(ctx->ins, "db: error binding temp inode insert: inode=%" PRIu64 ", ret=%d",
                          file->inode, ret);
            goto error;
        }

        ret = sqlite3_step(stmt_insert_inode);
        if (ret != SQLITE_DONE) {
            flb_plg_error(ctx->ins, "db: error inserting inode into temp table: inode=%" PRIu64 ", ret=%d",
                          file->inode, ret);
            goto error;
        }

        sqlite3_clear_bindings(stmt_insert_inode);
        sqlite3_reset(stmt_insert_inode);
    }

    sqlite3_finalize(stmt_insert_inode);
    stmt_insert_inode = NULL;

    /* Delete any inode that is not in the current monitored set. */
    ret = flb_sqldb_query(ctx->db,
                          "DELETE FROM in_tail_files "
                          "WHERE inode NOT IN (SELECT inode FROM in_tail_current_inodes);",
                          NULL, NULL);
    if (ret != FLB_OK) {
        flb_plg_error(ctx->ins, "db: cannot delete stale inodes using temp table");
        goto error;
    }

    ret = flb_sqldb_query(ctx->db, "COMMIT;", NULL, NULL);
    if (ret != FLB_OK) {
        flb_plg_error(ctx->ins, "db: cannot commit transaction for temp inode inserts");
        goto error;
    }
    txn_started = FLB_FALSE;

    changes = sqlite3_changes(ctx->db->handler);
    flb_plg_info(ctx->ins, "db: delete unmonitored stale inodes from the database: count=%d",
                 changes);

    if (db_locked == FLB_TRUE) {
        tail_db_unlock(ctx);
    }

    return 0;

error:
    if (stmt_insert_inode) {
        sqlite3_finalize(stmt_insert_inode);
    }

    if (txn_started == FLB_TRUE) {
        /* Best-effort rollback */
        flb_sqldb_query(ctx->db, "ROLLBACK;", NULL, NULL);
    }

    if (db_locked == FLB_TRUE) {
        tail_db_unlock(ctx);
    }

    return -1;
}

/*
 * When rotate_wait expires, the entry of a rotated file that still exists is
 * kept until the scan that follows the purge. If that scan finds the file
 * again under the same name, it resumes from the entry's offset; otherwise
 * the entry is deleted, as it was before.
 */
struct tail_db_rotated_pending {
    uint64_t db_id;
    flb_sds_t name;
    struct mk_list _head;
};

static void rotated_pending_destroy(struct tail_db_rotated_pending *entry)
{
    mk_list_del(&entry->_head);
    flb_sds_destroy(entry->name);
    flb_free(entry);
}

int flb_tail_db_rotated_pending_add(struct flb_tail_file *file,
                                    struct flb_tail_config *ctx)
{
    char *name;
    char *current;
    struct tail_db_rotated_pending *entry;

    name = file->real_name ? file->real_name : file->name;

    /*
     * A rename of a file that is already rotated (e.g. app.log.1 to
     * app.log.2 before rotate_wait expires) is not recorded. Use the name
     * the file has now, and store it in the database entry too, so that the
     * purge scan and db.compare_filename match the file under that name.
     */
    current = flb_tail_file_name(file);
    if (current) {
        if (strcmp(current, name) != 0) {
            flb_tail_db_file_rotate(current, file, ctx);
        }
        name = current;
    }

    entry = flb_calloc(1, sizeof(struct tail_db_rotated_pending));
    if (!entry) {
        flb_errno();
        flb_free(current);
        return -1;
    }

    entry->db_id = file->db_id;
    entry->name = flb_sds_create(name);
    flb_free(current);
    if (!entry->name) {
        flb_free(entry);
        return -1;
    }

    mk_list_add(&entry->_head, &ctx->db_rotated_pending);
    return 0;
}

/*
 * Decide whether 'file' may resume from the kept entry 'id'. An entry that is
 * not kept for the purge scan is always usable. A kept entry is usable only
 * if the file has the same name: the same inode under another name may be a
 * different file. The caller holds the database lock.
 */
static int rotated_pending_claim(struct flb_tail_config *ctx, uint64_t id,
                                 struct flb_tail_file *file)
{
    int ret = FLB_TRUE;
    struct mk_list *tmp;
    struct mk_list *head;
    struct tail_db_rotated_pending *entry;

    mk_list_foreach_safe(head, tmp, &ctx->db_rotated_pending) {
        entry = mk_list_entry(head, struct tail_db_rotated_pending, _head);
        if (entry->db_id != id) {
            continue;
        }

        if (flb_tail_target_file_name_cmp(entry->name, file) != 0) {
            ret = FLB_FALSE;
        }
        rotated_pending_destroy(entry);
        break;
    }

    return ret;
}

/* Delete the kept entries that the purge scan did not claim. */
void flb_tail_db_rotated_pending_flush(struct flb_tail_config *ctx)
{
    int locked;
    struct mk_list *tmp;
    struct mk_list *head;
    struct tail_db_rotated_pending *entry;

    if (mk_list_is_empty(&ctx->db_rotated_pending) == 0) {
        return;
    }

    locked = tail_db_lock(ctx) == 0;
    if (!locked) {
        flb_plg_error(ctx->ins, "db: could not acquire lock");
    }

    mk_list_foreach_safe(head, tmp, &ctx->db_rotated_pending) {
        entry = mk_list_entry(head, struct tail_db_rotated_pending, _head);
        if (locked) {
            flb_tail_db_file_delete_by_id(ctx, entry->db_id);
            flb_plg_debug(ctx->ins, "db: rotated file not picked up again, "
                          "entry deleted: %s", entry->name);
        }
        rotated_pending_destroy(entry);
    }

    if (locked) {
        tail_db_unlock(ctx);
    }
}

int flb_tail_db_file_set(struct flb_tail_file *file,
                         struct flb_tail_config *ctx)
{
    int ret;
    int claimed;
    uint64_t id = 0;
    off_t offset = 0;
    uint64_t inode = 0;
    uint64_t offset_marker = 0;
    size_t offset_marker_size = 0;

    flb_plg_debug(ctx->ins, "db file set called for %s inode=%"PRIu64,
                  file->name, file->inode);

    ret = tail_db_lock(ctx);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "db: could not acquire lock");
        return -1;
    }

    /* Check if the file exists */
    ret = db_file_exists(file, ctx, &id, &inode, &offset,
                         &offset_marker, &offset_marker_size);
    if (ret == -1) {
        flb_plg_error(ctx->ins, "cannot execute query to check inode: %" PRIu64,
                      file->inode);
        tail_db_unlock(ctx);
        return -1;
    }

    if (id > 0) {
        /*
         * Consume the entry kept for the purge scan whenever the lookup
         * returns its row, also when the row is not reused (compare_filename
         * mismatch): the row is then deleted and the insert below may reuse
         * its ID, which the flush after the scan must not delete.
         */
        claimed = rotated_pending_claim(ctx, id, file);
        if (ret == FLB_TRUE && claimed == FLB_FALSE) {
            /* Kept entry of a rotated file, but found under another name */
            flb_tail_db_file_delete_by_id(ctx, id);
            ret = FLB_FALSE;
            id = 0;
        }
    }

    if (ret == FLB_FALSE) {
        /* Delete stale file of same inode */
        if (ctx->compare_filename && id > 0) {
            flb_tail_db_file_delete_by_id(ctx, id);
        }

        /* Get the database ID for this file */
        file->db_id = db_file_insert(file, ctx);
    }
    else {
        file->db_id = id;
        file->offset = offset;
        file->db_offset_marker = offset_marker;
        file->db_offset_marker_size = offset_marker_size;
    }

    tail_db_unlock(ctx);
    return 0;
}

/* Update Offset v2 */
int flb_tail_db_file_offset(struct flb_tail_file *file,
                            struct flb_tail_config *ctx)
{
    int ret;
    off_t db_offset;

    ret = tail_db_lock(ctx);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "db: could not acquire lock");
        return -1;
    }

    db_offset = flb_tail_file_db_offset(file);
    ret = flb_tail_file_update_offset_marker(file);
    if (ret < 0) {
        flb_plg_error(ctx->ins,
                      "db: cannot compute offset marker for update %s inode=%" PRIu64,
                      file->name, file->inode);
        tail_db_unlock(ctx);
        return -1;
    }

    /* Bind parameters */
    sqlite3_bind_int64(ctx->stmt_offset, 1, db_offset);
    sqlite3_bind_int64(ctx->stmt_offset, 2, file->db_offset_marker);
    sqlite3_bind_int64(ctx->stmt_offset, 3, file->db_offset_marker_size);
    sqlite3_bind_int64(ctx->stmt_offset, 4, file->db_id);

    ret = sqlite3_step(ctx->stmt_offset);

    if (ret != SQLITE_DONE) {
        sqlite3_clear_bindings(ctx->stmt_offset);
        sqlite3_reset(ctx->stmt_offset);
        tail_db_unlock(ctx);
        return -1;
    }

    /* Verify number of updated rows */
    ret = sqlite3_changes(ctx->db->handler);
    if (ret == 0) {
        /*
         * 'someone' like you 'the reader' or another user has deleted the database
         * entry, just restore it.
         */
        file->db_id = db_file_insert(file, ctx);
    }

    sqlite3_clear_bindings(ctx->stmt_offset);
    sqlite3_reset(ctx->stmt_offset);

    tail_db_unlock(ctx);
    return 0;
}

/* Mark a file as rotated v2 */
int flb_tail_db_file_rotate(const char *new_name,
                            struct flb_tail_file *file,
                            struct flb_tail_config *ctx)
{
    int ret;

    ret = tail_db_lock(ctx);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "db: could not acquire lock");
        return -1;
    }

    /* Bind parameters */
    sqlite3_bind_text(ctx->stmt_rotate_file, 1, new_name, -1, 0);
    sqlite3_bind_int64(ctx->stmt_rotate_file, 2, file->db_id);

    ret = sqlite3_step(ctx->stmt_rotate_file);

    sqlite3_clear_bindings(ctx->stmt_rotate_file);
    sqlite3_reset(ctx->stmt_rotate_file);

    if (ret != SQLITE_DONE) {
        tail_db_unlock(ctx);
        return -1;
    }

    tail_db_unlock(ctx);
    return 0;
}

/* Delete file entry from the database */
int flb_tail_db_file_delete(struct flb_tail_file *file,
                            struct flb_tail_config *ctx)
{
    int ret;

    ret = tail_db_lock(ctx);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "db: could not acquire lock");
        return -1;
    }

    /* Bind parameters */
    sqlite3_bind_int64(ctx->stmt_delete_file, 1, file->db_id);
    ret = sqlite3_step(ctx->stmt_delete_file);

    sqlite3_clear_bindings(ctx->stmt_delete_file);
    sqlite3_reset(ctx->stmt_delete_file);

    if (ret != SQLITE_DONE) {
        flb_plg_error(ctx->ins, "db: error deleting entry from database: %s",
                      file->name);
        tail_db_unlock(ctx);
        return -1;
    }

    flb_plg_debug(ctx->ins, "db: file deleted from database: %s", file->name);
    tail_db_unlock(ctx);
    return 0;
}

/*
 * Delete stale file from database
 */
int flb_tail_db_stale_file_delete(struct flb_input_instance *ins,
                                  struct flb_config *config,
                                  struct flb_tail_config *ctx)
{
    int ret;
    int result = -1;
    size_t sql_size;
    uint64_t idx;
    uint64_t file_count = ctx->files_static_count;
    int max_vars = -1;
    flb_sds_t stale_delete_sql;
    sqlite3_stmt *stmt_delete_inodes = NULL;
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_tail_file *file;

    if (!ctx->db) {
        return 0;
    }

    ret = tail_db_lock(ctx);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "db: could not acquire lock");
        return -1;
    }

    /*
     * Avoid SQLite variable limits for large monitored file sets.
     *
     * sqlite3_limit(..., SQLITE_LIMIT_VARIABLE_NUMBER, -1) returns the current
     * runtime limit (compile-time hard limit may be higher). If our monitored
     * file count exceeds this, the legacy NOT IN (?,?,...) statement will fail
     * at prepare-time.
     */
    max_vars = sqlite3_limit(ctx->db->handler, SQLITE_LIMIT_VARIABLE_NUMBER, -1);
    if (max_vars > 0 && file_count > (uint64_t) max_vars) {
        flb_plg_warn(ctx->ins,
                     "db: large file set detected (%" PRIu64 " files) exceeds SQLite variable limit (%d); "
                     "using temp-table cleanup for stale inode deletion",
                     file_count, max_vars);
        return flb_tail_db_stale_file_delete_temp_table(ctx, file_count, FLB_TRUE);
    }

    /* Create a stmt sql buffer */
    sql_size = SQL_DELETE_STALE_FILE_START_LEN;
    sql_size += SQL_DELETE_STALE_FILE_WHERE_LEN;
    sql_size += SQL_STMT_START_PARAM_LEN;
    sql_size += SQL_STMT_PARAM_END_LEN;
    sql_size += SQL_STMT_END_LEN;
    if (file_count > 0) {
        /*
         * We already account for the first '?' via SQL_STMT_START_PARAM_LEN.
         * Additional parameters are count-1 occurrences of ",?".
         */
        if (file_count > 1) {
            sql_size += (SQL_STMT_ADD_PARAM_LEN * (file_count - 1));
        }
    }

    stale_delete_sql = flb_sds_create_size(sql_size + 1);
    if (!stale_delete_sql) {
        flb_plg_error(ctx->ins, "cannot allocate buffer for stale_delete_sql:"
                      " size: %zu", sql_size);
        goto cleanup;
    }

    ret = flb_sds_cat_safe(&stale_delete_sql, SQL_DELETE_STALE_FILE_START,
                           SQL_DELETE_STALE_FILE_START_LEN);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "error concatenating stale_delete_sql: start");
        goto cleanup;
    }

    if (file_count > 0) {
        ret = flb_sds_cat_safe(&stale_delete_sql, SQL_DELETE_STALE_FILE_WHERE,
                               SQL_DELETE_STALE_FILE_WHERE_LEN);
        if (ret != 0) {
            flb_plg_error(ctx->ins, "error concatenating stale_delete_sql: where");
            goto cleanup;
        }

        ret = stmt_add_param_concat(ctx, &stale_delete_sql, file_count);
        if (ret != 0) {
            flb_plg_error(ctx->ins, "error concatenating stale_delete_sql: param");
            goto cleanup;
        }
    }

    ret = flb_sds_cat_safe(&stale_delete_sql, SQL_STMT_END, SQL_STMT_END_LEN);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "error concatenating stale_delete_sql: end");
        goto cleanup;
    }

    /* Prepare stmt */
    ret = sqlite3_prepare_v2(ctx->db->handler, stale_delete_sql, -1,
                             &stmt_delete_inodes, 0);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "error preparing database SQL statement:"
                      " stmt_delete_inodes sql:%s, ret=%d", stale_delete_sql,
                      ret);
        goto cleanup;
    }

    /* Bind parameters */
    idx = 1;
    mk_list_foreach_safe(head, tmp, &ctx->files_static) {
        file = mk_list_entry(head, struct flb_tail_file, _head);
        ret = sqlite3_bind_int64(stmt_delete_inodes, idx, file->inode);
        if (ret != SQLITE_OK) {
            flb_plg_error(ctx->ins, "error binding to stmt_delete_inodes:"
                          " inode=%" PRIu64 ", ret=%d", file->inode, ret);
            goto cleanup;
        }
        idx++;
    }

    /* Run the delete inodes */
    ret = sqlite3_step(stmt_delete_inodes);
    if (ret != SQLITE_DONE) {
        flb_plg_error(ctx->ins, "cannot execute delete stale inodes: ret=%d", ret);
        goto cleanup;
    }

    ret = sqlite3_changes(ctx->db->handler);
    flb_plg_info(ctx->ins, "db: delete unmonitored stale inodes from the"
                 " database: count=%d", ret);
    result = 0;

cleanup:
    sqlite3_finalize(stmt_delete_inodes);
    flb_sds_destroy(stale_delete_sql);
    tail_db_unlock(ctx);
    return result;
}
