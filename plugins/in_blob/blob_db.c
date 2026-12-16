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

#include <fluent-bit/flb_input_plugin.h>

#ifdef FLB_HAVE_SQLDB

#include <fluent-bit/flb_sqldb.h>
#include <fluent-bit/flb_random.h>
#ifdef FLB_SYSTEM_WINDOWS
#include <fluent-bit/flb_file_glob.h>
#endif

#include "blob.h"
#include "blob_db.h"

static int prepare_stmts(struct flb_sqldb *db, struct blob_ctx *ctx)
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

    /* get */
    ret = sqlite3_prepare_v2(db->handler, SQL_GET_FILE, -1,
                             &ctx->stmt_get_file, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "cannot prepare SQL statement: %s",
                      SQL_GET_FILE);
        return -1;
    }

    return 0;
}
// static int my_special_callback(void *unused, int count, char **data, char **columns)
// {
//     int idx;

//     printf("There are %d column(s)\n", count);

//     for (idx = 0; idx < count; idx++) {
//         printf("The data in column \"%s\" is: %s\n", columns[idx], data[idx]);
//     }

//     printf("\n");

//     return 0;
// }

#ifndef FLB_SYSTEM_WINDOWS
/* No filesystem action is allowed until a parent token is durable. */
#define CLEANUP_WAIT_PARENT 5

/* Last resort when both journal files are temporarily inaccessible. */
struct pending_cleanup {
    char *path;
    const char *suffix; /* Owned by the input configuration. */
    struct flb_blob_identity identity;
    struct flb_blob_parent_id parent;
    struct cfl_list _head;
};

static const char *cleanup_schema =
    "CREATE TABLE IF NOT EXISTS in_blob_cleanup ("
    "nonce INTEGER PRIMARY KEY, path TEXT NOT NULL, suffix TEXT, "
    "dev INTEGER NOT NULL, ino INTEGER NOT NULL, "
    "follow_symlinks INTEGER NOT NULL, generation BLOB NOT NULL, "
    "parent_id BLOB, stage_id BLOB, phase INTEGER NOT NULL DEFAULT 1)";

static int cleanup_init(struct flb_sqldb *db)
{
    int ret;

    ret = flb_sqldb_query(db, cleanup_schema, NULL, NULL);
    if (ret != FLB_OK) {
        return -1;
    }
    if (sqlite3_table_column_metadata(db->handler, NULL, "in_blob_cleanup", "parent_id",
                                      NULL, NULL, NULL, NULL, NULL) != SQLITE_OK &&
        flb_sqldb_query(db, "ALTER TABLE in_blob_cleanup ADD COLUMN parent_id BLOB",
                        NULL, NULL) != FLB_OK) {
        return -1;
    }
    if (sqlite3_table_column_metadata(db->handler, NULL, "in_blob_cleanup", "stage_id",
                                      NULL, NULL, NULL, NULL, NULL) != SQLITE_OK &&
        flb_sqldb_query(db, "ALTER TABLE in_blob_cleanup ADD COLUMN stage_id BLOB",
                        NULL, NULL) != FLB_OK) {
        return -1;
    }
    /* Existing rows must never restart a move from the original path. */
    if (sqlite3_table_column_metadata(db->handler, NULL, "in_blob_cleanup", "phase",
                                      NULL, NULL, NULL, NULL, NULL) != SQLITE_OK &&
        flb_sqldb_query(db, "ALTER TABLE in_blob_cleanup ADD COLUMN phase INTEGER NOT NULL DEFAULT 1",
                        NULL, NULL) != FLB_OK) {
        return -1;
    }
    return 0;
}

static int cleanup_write(sqlite3_stmt *stmt, int ret)
{
    sqlite3 *db = sqlite3_db_handle(stmt);

    if (ret == SQLITE_OK) {
        sqlite3_mutex_enter(sqlite3_db_mutex(db));
        ret = sqlite3_step(stmt);
        if (ret == SQLITE_DONE && sqlite3_changes(db) != 1) {
            ret = SQLITE_ERROR;
        }
        sqlite3_mutex_leave(sqlite3_db_mutex(db));
    }
    sqlite3_finalize(stmt);
    return ret;
}

static int cleanup_mark_stage(void *data, uint64_t nonce, int phase,
                              const struct flb_blob_parent_id *stage)
{
    struct flb_sqldb *db = data;
    sqlite3_stmt *stmt;
    int ret;

    if (!stage || !stage->size || stage->size > sizeof(stage->data)) {
        return -1;
    }
    ret = sqlite3_prepare_v2(db->handler,
                             "UPDATE in_blob_cleanup SET phase=?,stage_id=? WHERE nonce=?",
                             -1, &stmt, NULL);
    if (ret != SQLITE_OK) {
        return -1;
    }
    ret = sqlite3_bind_int(stmt, 1, phase);
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_blob(stmt, 2, stage->data, (int) stage->size, SQLITE_STATIC);
    }
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_int64(stmt, 3, (sqlite3_int64) nonce);
    }
    return cleanup_write(stmt, ret) == SQLITE_DONE ? 0 : -1;
}

static int cleanup_parent(const char *path, int follow_symlinks,
                          struct flb_blob_parent_id *parent)
{
    if (flb_blob_parent_identity(path, follow_symlinks, parent) == 0) {
        return 0;
    }
    parent->size = 0;
    switch (errno) {
    case EMFILE:
    case ENFILE:
    case EINTR:
    case EAGAIN:
    case ENOMEM:
    case EIO:
    case ESTALE:
        return FLB_BLOB_CLEANUP_PENDING;
    default:
        return -1;
    }
}

static int cleanup_save_parent(struct flb_sqldb *db, uint64_t nonce,
                               const struct flb_blob_parent_id *parent)
{
    sqlite3_stmt *stmt;
    int ret;

    ret = sqlite3_prepare_v2(db->handler,
                             "UPDATE in_blob_cleanup SET phase=?,parent_id=? WHERE nonce=?",
                             -1, &stmt, NULL);
    if (ret != SQLITE_OK) {
        return -1;
    }
    ret = sqlite3_bind_int(stmt, 1, FLB_BLOB_CLEANUP_PREPARED);
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_blob(stmt, 2, parent->data, (int) parent->size, SQLITE_STATIC);
    }
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_int64(stmt, 3, (sqlite3_int64) nonce);
    }
    return cleanup_write(stmt, ret) == SQLITE_DONE ? 0 : -1;
}

static int cleanup_apply(struct blob_ctx *ctx, struct flb_sqldb *db, const char *path,
                         const char *suffix, const struct flb_blob_identity *identity,
                         uint64_t nonce, int phase, const struct flb_blob_parent_id *parent,
                         const struct flb_blob_parent_id *stage)
{
    struct flb_blob_parent_id token;
    sqlite3_stmt *stmt;
    int ret;
    int result = 0;

    if (phase == CLEANUP_WAIT_PARENT) {
        result = cleanup_parent(path, identity->follow_symlinks, &token);
        if (result == 0) {
            if (cleanup_save_parent(db, nonce, &token) != 0) {
                result = FLB_BLOB_CLEANUP_PENDING;
            }
            parent = &token;
            phase = FLB_BLOB_CLEANUP_NEW;
        }
    }

    if (result == 0 && (phase != FLB_BLOB_CLEANUP_FINISHED || stage)) {
        result = flb_blob_file_cleanup_journal(path, suffix, identity, nonce, phase, parent,
                                               stage, cleanup_mark_stage, db);
    }
    if (result == FLB_BLOB_CLEANUP_PENDING) {
        ctx->recover_cleanup = FLB_TRUE;
        flb_plg_warn(ctx->ins, "will retry cleanup of '%s' from journal", path);
        return 0;
    }

    ret = sqlite3_prepare_v2(db->handler, "DELETE FROM in_blob_cleanup WHERE nonce=?",
                             -1, &stmt, NULL);
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_int64(stmt, 1, (sqlite3_int64) nonce);
        ret = cleanup_write(stmt, ret);
    }
    if (ret != SQLITE_DONE) {
        /* Once the stage is gone, a retry needs only the nonce. Do not
         * depend on the original parent still being reachable. */
        ret = sqlite3_prepare_v2(db->handler,
                                 "UPDATE in_blob_cleanup SET stage_id=NULL "
                                 "WHERE nonce=? AND phase=? AND stage_id IS NOT NULL",
                                 -1, &stmt, NULL);
        if (ret == SQLITE_OK) {
            ret = sqlite3_bind_int64(stmt, 1, (sqlite3_int64) nonce);
            if (ret == SQLITE_OK) {
                ret = sqlite3_bind_int(stmt, 2, FLB_BLOB_CLEANUP_FINISHED);
            }
            cleanup_write(stmt, ret);
        }
        ctx->recover_cleanup = FLB_TRUE;
        flb_plg_warn(ctx->ins, "could not remove cleanup record for '%s'", path);
    }
    return result;
}

static int cleanup_insert(sqlite3 *db, uint64_t nonce, const char *path, const char *suffix,
                          const struct flb_blob_identity *identity,
                          const struct flb_blob_parent_id *parent)
{
    sqlite3_stmt *stmt;
    int ret;

    ret = sqlite3_prepare_v2(db,
                             "INSERT INTO in_blob_cleanup "
                             "(nonce,path,suffix,dev,ino,follow_symlinks,generation,parent_id,phase) "
                             "VALUES(?,?,?,?,?,?,?,?,?)", -1, &stmt, NULL);
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_int64(stmt, 1, (sqlite3_int64) nonce);
        if (ret == SQLITE_OK) {
            ret = sqlite3_bind_text(stmt, 2, path, -1, SQLITE_STATIC);
        }
        if (ret == SQLITE_OK) {
            ret = sqlite3_bind_text(stmt, 3, suffix, -1, SQLITE_STATIC);
        }
        if (ret == SQLITE_OK) {
            ret = flb_blob_db_bind_identity(stmt, 4, identity);
        }
        if (ret == SQLITE_OK && parent->size) {
            ret = sqlite3_bind_blob(stmt, 8, parent->data, (int) parent->size, SQLITE_STATIC);
        }
        if (ret == SQLITE_OK) {
            ret = sqlite3_bind_int(stmt, 9, parent->size ? FLB_BLOB_CLEANUP_PREPARED :
                                                         CLEANUP_WAIT_PARENT);
        }
        ret = cleanup_write(stmt, ret);
    }
    return ret;
}

#endif

/* A writer or reader on the input database can prevent committing an
 * accepted delivery or registration. Open the fallback database on demand
 * and during startup if a previous process left pending requests. */
static int open_spool(struct flb_sqldb *db, int create, sqlite3 **spool)
{
    const char *filename;
    char *path;
    int flags;
    int ret;
#ifdef FLB_SYSTEM_WINDOWS
    wchar_t *wide_path;
    DWORD attributes;
    DWORD error;
#else
    struct stat st;
#endif

    *spool = NULL;
    filename = sqlite3_db_filename(db->handler, "main");
    if (!filename || !*filename) {
        return create ? -1 : 0;
    }
    path = sqlite3_mprintf("%s.flb-blob.pending", filename);
    if (!path) {
        return -1;
    }
#ifdef FLB_SYSTEM_WINDOWS
    wide_path = flb_file_win32_utf8_to_wide(path);
    if (!wide_path) {
        sqlite3_free(path);
        return -1;
    }
    attributes = GetFileAttributesW(wide_path);
    error = GetLastError();
    flb_free(wide_path);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        if (!create || error != ERROR_FILE_NOT_FOUND) {
            sqlite3_free(path);
            return error == ERROR_FILE_NOT_FOUND ? 0 : -1;
        }
    }
    else if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        sqlite3_free(path);
        return -1;
    }
#else
    if (lstat(path, &st) == 0) {
        if (!S_ISREG(st.st_mode) || st.st_nlink != 1) {
            sqlite3_free(path);
            return -1;
        }
    }
    else if (!create || errno != ENOENT) {
        ret = errno == ENOENT ? 0 : -1;
        sqlite3_free(path);
        return ret;
    }
#endif
    flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_PRIVATECACHE;
    if (create) {
        flags |= SQLITE_OPEN_CREATE;
    }
#ifdef SQLITE_OPEN_NOFOLLOW
    flags |= SQLITE_OPEN_NOFOLLOW;
#endif
    ret = sqlite3_open_v2(path, spool, flags, NULL);
    sqlite3_free(path);
#ifndef FLB_SYSTEM_WINDOWS
    if (ret == SQLITE_OK) {
        ret = sqlite3_exec(*spool, cleanup_schema, NULL, NULL, NULL);
    }
#endif
    if (ret == SQLITE_OK) {
        ret = sqlite3_exec(*spool, SQL_CREATE_BLOB_FILES, NULL, NULL, NULL);
    }
    if (ret != SQLITE_OK) {
        sqlite3_close(*spool);
        *spool = NULL;
        return -1;
    }
    return 0;
}

static int spool_empty(sqlite3 *spool)
{
    sqlite3_stmt *stmt;
    int ret;

    ret = sqlite3_prepare_v2(spool,
#ifndef FLB_SYSTEM_WINDOWS
                             "SELECT 1 FROM main.in_blob_cleanup UNION ALL "
#endif
                             "SELECT 1 FROM main.in_blob_files LIMIT 1", -1, &stmt, NULL);
    if (ret != SQLITE_OK) {
        return FLB_FALSE;
    }
    ret = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return ret == SQLITE_DONE;
}

/* Transfer by cleanup nonce and scan path before touching the filesystem.
 * Delete only confirmed rows, since an INSERT trigger can silently suppress
 * a write. Closing the connection rolls back any incomplete transfer. */
static int drain_spool(struct flb_sqldb *db)
{
    static const char *transfer =
        "BEGIN IMMEDIATE;"
        "INSERT INTO history.in_blob_files "
        "(path,size,created,dev,ino,follow_symlinks,generation) "
        "SELECT path,size,created,dev,ino,follow_symlinks,generation "
        "FROM main.in_blob_files f WHERE NOT EXISTS "
        "(SELECT 1 FROM history.in_blob_files h WHERE h.path=f.path);"
#ifndef FLB_SYSTEM_WINDOWS
        "INSERT INTO history.in_blob_cleanup "
        "(nonce,path,suffix,dev,ino,follow_symlinks,generation,parent_id,phase) "
        "SELECT nonce,path,suffix,dev,ino,follow_symlinks,generation,parent_id,phase "
        "FROM main.in_blob_cleanup EXCEPT "
        "SELECT nonce,path,suffix,dev,ino,follow_symlinks,generation,parent_id,phase "
        "FROM history.in_blob_cleanup;"
        "DELETE FROM main.in_blob_cleanup WHERE nonce IN "
        "(SELECT nonce FROM history.in_blob_cleanup);"
#endif
        "DELETE FROM main.in_blob_files WHERE path IN "
        "(SELECT path FROM history.in_blob_files);";
    sqlite3 *spool;
    char *sql;
    int ret;

    ret = open_spool(db, FLB_FALSE, &spool);
    if (!spool) {
        return ret;
    }
    if (spool_empty(spool)) {
        sqlite3_close(spool);
        return 0;
    }

    sql = sqlite3_mprintf("ATTACH DATABASE %Q AS history", sqlite3_db_filename(db->handler, "main"));
    ret = sql ? sqlite3_exec(spool, sql, NULL, NULL, NULL) : SQLITE_NOMEM;
    sqlite3_free(sql);
    if (ret == SQLITE_OK) {
        ret = sqlite3_exec(spool, transfer, NULL, NULL, NULL);
    }
    if (ret == SQLITE_OK && spool_empty(spool)) {
        ret = sqlite3_exec(spool, "COMMIT", NULL, NULL, NULL);
    }
    else {
        ret = SQLITE_ERROR;
    }
    sqlite3_close(spool);
    return ret == SQLITE_OK ? 0 : -1;
}

#ifndef FLB_SYSTEM_WINDOWS
static int cleanup_submit(struct blob_ctx *ctx, const char *path, const char *suffix,
                          const struct flb_blob_identity *identity,
                          const struct flb_blob_parent_id *parent)
{
    sqlite3 *spool;
    uint64_t nonce;
    int ret;

    if (flb_random_bytes((unsigned char *) &nonce, sizeof(nonce)) < 0) {
        return FLB_BLOB_CLEANUP_PENDING;
    }
    ret = cleanup_insert(ctx->db->handler, nonce, path, suffix, identity, parent);
    if (ret == SQLITE_DONE) {
        if (!parent->size) {
            ctx->recover_cleanup = FLB_TRUE;
            return 0;
        }
        return cleanup_apply(ctx, ctx->db, path, suffix, identity, nonce,
                             FLB_BLOB_CLEANUP_NEW, parent, NULL);
    }

    switch (ret & 0xff) {
    case SQLITE_BUSY:
    case SQLITE_LOCKED:
    case SQLITE_IOERR:
    case SQLITE_CANTOPEN:
    case SQLITE_FULL:
    case SQLITE_NOMEM:
        break;
    default:
        return -1;
    }

    if (open_spool(ctx->db, FLB_TRUE, &spool) == 0) {
        ret = cleanup_insert(spool, nonce, path, suffix, identity, parent);
        sqlite3_close(spool);
        if (ret == SQLITE_DONE) {
            ctx->pending_spool = FLB_TRUE;
            flb_plg_warn(ctx->ins, "journal unavailable, will retry cleanup of '%s'", path);
            return 0;
        }
    }
    return FLB_BLOB_CLEANUP_PENDING;
}

int blob_db_cleanup(struct blob_ctx *ctx, const char *path, const char *suffix,
                    const struct flb_blob_identity *identity)
{
    struct flb_blob_parent_id parent;
    struct pending_cleanup *pending;
    int ret;

    if (!identity->valid || cleanup_parent(path, identity->follow_symlinks, &parent) == -1) {
        return -1;
    }
    ret = cleanup_submit(ctx, path, suffix, identity, &parent);
    if (ret != FLB_BLOB_CLEANUP_PENDING) {
        return ret;
    }

    pending = flb_malloc(sizeof(*pending));
    if (!pending) {
        return -1;
    }
    pending->path = flb_strdup(path);
    if (!pending->path) {
        flb_free(pending);
        return -1;
    }
    pending->suffix = suffix;
    pending->identity = *identity;
    pending->parent = parent;
    cfl_list_add(&pending->_head, &ctx->pending_cleanup);
    flb_plg_error(ctx->ins, "cannot persist cleanup of '%s', will retry", path);
    return -1;
}

static int cleanup_directory_id(sqlite3_stmt *stmt, int column, struct flb_blob_parent_id *id)
{
    const void *data;

    id->size = 0;
    if (sqlite3_column_type(stmt, column) == SQLITE_NULL) {
        return 0;
    }
    if (sqlite3_column_type(stmt, column) != SQLITE_BLOB) {
        return -1;
    }
    data = sqlite3_column_blob(stmt, column);
    id->size = sqlite3_column_bytes(stmt, column);
    if (!data || !id->size || id->size > sizeof(id->data)) {
        return -1;
    }
    memcpy(id->data, data, id->size);
    return 0;
}

static int recover_cleanup(struct blob_ctx *ctx, struct flb_sqldb *db)
{
    struct flb_blob_identity identity;
    struct flb_blob_parent_id parent;
    struct flb_blob_parent_id stage;
    sqlite3_stmt *stmt;
    const char *path;
    const char *suffix;
    char *saved_path;
    char *saved_suffix;
    sqlite3_int64 nonce;
    sqlite3_int64 phase;
    int ret;

    ret = sqlite3_prepare_v2(db->handler,
                             "SELECT nonce,path,suffix,dev,ino,follow_symlinks,generation,"
                             "parent_id,stage_id,phase FROM in_blob_cleanup "
                             "WHERE nonce>=? ORDER BY nonce",
                             -1, &stmt, NULL);
    if (ret != SQLITE_OK) {
        return -1;
    }
    ctx->recover_cleanup = FLB_FALSE;
    ret = sqlite3_bind_int64(stmt, 1, INT64_MIN);
    while (ret == SQLITE_OK && (ret = sqlite3_step(stmt)) == SQLITE_ROW) {
        nonce = sqlite3_column_int64(stmt, 0);
        path = (const char *) sqlite3_column_text(stmt, 1);
        suffix = (const char *) sqlite3_column_text(stmt, 2);
        phase = sqlite3_column_int64(stmt, 9);
        flb_blob_db_get_identity(stmt, 3, &identity);
        if (!identity.valid || !path || (!suffix && sqlite3_column_type(stmt, 2) != SQLITE_NULL) ||
            cleanup_directory_id(stmt, 7, &parent) != 0 ||
            cleanup_directory_id(stmt, 8, &stage) != 0 ||
            sqlite3_column_type(stmt, 9) != SQLITE_INTEGER ||
            (phase != FLB_BLOB_CLEANUP_PREPARED && phase != FLB_BLOB_CLEANUP_STAGED &&
             phase != FLB_BLOB_CLEANUP_PUBLISHING && phase != FLB_BLOB_CLEANUP_FINISHED &&
             phase != CLEANUP_WAIT_PARENT) ||
            (phase == CLEANUP_WAIT_PARENT && (stage.size || parent.size)) ||
            (phase != CLEANUP_WAIT_PARENT && phase != FLB_BLOB_CLEANUP_STAGED && !parent.size) ||
            (phase == FLB_BLOB_CLEANUP_PUBLISHING && !stage.size)) {
            flb_plg_warn(ctx->ins, "invalid pending cleanup record");
            ret = SQLITE_OK;
            continue;
        }

        /* Finish the read before committing phase changes or deleting the row.
         * Resume after this nonce even if the operation remains pending. */
        saved_path = flb_strdup(path);
        saved_suffix = suffix ? flb_strdup(suffix) : NULL;
        if (!saved_path || (suffix && !saved_suffix)) {
            flb_free(saved_path);
            flb_free(saved_suffix);
            ret = SQLITE_NOMEM;
            break;
        }
        sqlite3_reset(stmt);
        identity.follow_symlinks = identity.follow_symlinks && ctx->follow_symlinks;
        if (cleanup_apply(ctx, db, saved_path, saved_suffix, &identity, (uint64_t) nonce,
                          (int) phase, parent.size ? &parent : NULL,
                          stage.size ? &stage : NULL) != 0) {
            flb_plg_error(ctx->ins, "cannot safely %s registered blob '%s'",
                          saved_suffix ? "rename" : "delete", saved_path);
        }
        flb_free(saved_path);
        flb_free(saved_suffix);
        if (nonce == INT64_MAX) {
            ret = SQLITE_DONE;
            break;
        }
        ret = sqlite3_bind_int64(stmt, 1, nonce + 1);
    }
    sqlite3_finalize(stmt);
    return ret == SQLITE_DONE ? 0 : -1;
}

static void retry_cleanup_writes(struct blob_ctx *ctx, int closing)
{
    struct cfl_list *head;
    struct cfl_list *tmp;
    struct pending_cleanup *pending;
    int ret;

    cfl_list_foreach_safe(head, tmp, &ctx->pending_cleanup) {
        pending = cfl_list_entry(head, struct pending_cleanup, _head);
        ret = cleanup_submit(ctx, pending->path, pending->suffix,
                             &pending->identity, &pending->parent);
        if (ret == FLB_BLOB_CLEANUP_PENDING && !closing) {
            continue;
        }
        if (ret != 0) {
            flb_plg_error(ctx->ins, "cannot safely %s registered blob '%s'",
                          pending->suffix ? "rename" : "delete", pending->path);
        }
        cfl_list_del(head);
        flb_free(pending->path);
        flb_free(pending);
    }
}

#endif

void blob_db_retry_pending(struct blob_ctx *ctx)
{
    if (ctx->pending_spool && drain_spool(ctx->db) == 0) {
        ctx->pending_spool = FLB_FALSE;
#ifndef FLB_SYSTEM_WINDOWS
        ctx->recover_cleanup = FLB_TRUE;
#endif
    }
#ifndef FLB_SYSTEM_WINDOWS
    if (ctx->recover_cleanup && recover_cleanup(ctx, ctx->db) != 0) {
        ctx->recover_cleanup = FLB_TRUE;
        flb_plg_warn(ctx->ins, "cannot read pending cleanup records");
    }
    retry_cleanup_writes(ctx, FLB_FALSE);
#endif
}

struct flb_sqldb *blob_db_open(struct blob_ctx *ctx, char *db_path)
{
    int ret;
    struct flb_sqldb *db;
    struct flb_input_instance *ins;

    ins = ctx->ins;

    db = flb_sqldb_open(db_path, ins->name, ctx->config);
    if (!db) {
        flb_plg_error(ctx->ins, "cannot open database %s", db_path);
        return NULL;
    }

    ret = flb_sqldb_query(db, SQL_CREATE_BLOB_FILES, NULL, NULL);
    if (ret != FLB_OK || flb_blob_db_ensure_identity(db, "in_blob_files", NULL) != 0) {
        flb_plg_error(ctx->ins, "cannot create table 'in_blob_files'");
        flb_sqldb_close(db);
        return NULL;
    }

#ifndef FLB_SYSTEM_WINDOWS
    cfl_list_init(&ctx->pending_cleanup);
    if (cleanup_init(db) != 0) {
        flb_sqldb_close(db);
        return NULL;
    }
#endif
    ctx->pending_spool = drain_spool(db) != 0;
    if (ctx->pending_spool) {
        flb_plg_warn(ctx->ins, "will retry pending blob records");
    }
#ifndef FLB_SYSTEM_WINDOWS
    if (recover_cleanup(ctx, db) != 0) {
        flb_sqldb_close(db);
        return NULL;
    }
#endif

    /* Older paths remain valid scan history. Never reopen them to backfill identity. */
    ret = prepare_stmts(db, ctx);
    if (ret == -1) {
        flb_sqldb_close(db);
        return NULL;
    }

    return db;
}

int blob_db_close(struct blob_ctx *ctx)
{
    int ret;

    if (ctx->db == NULL) {
        return 0;
    }

#ifndef FLB_SYSTEM_WINDOWS
    retry_cleanup_writes(ctx, FLB_TRUE);
#endif

    /* finalize prepared statements */
    if (ctx->stmt_get_file != NULL) {
        sqlite3_finalize(ctx->stmt_get_file);
        ctx->stmt_get_file = NULL;
    }

    if (ctx->stmt_insert_file != NULL) {
        sqlite3_finalize(ctx->stmt_insert_file);
        ctx->stmt_insert_file = NULL;
    }

    ret = flb_sqldb_close(ctx->db);
    ctx->db = NULL;

    return ret;
}

int blob_db_file_exists(struct blob_ctx *ctx, char *path, uint64_t *id)
{
    int ret;
    int exists = FLB_FALSE;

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

    return exists;
}

static int64_t insert_history(sqlite3_stmt *stmt, const char *path, size_t size,
                              const struct flb_blob_identity *identity)
{
    sqlite3 *db = sqlite3_db_handle(stmt);
    int64_t id = -1;
    int ret;

    ret = sqlite3_bind_text(stmt, 1, path, -1, SQLITE_STATIC);
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_int64(stmt, 2, size);
    }
    if (ret == SQLITE_OK) {
        ret = sqlite3_bind_int64(stmt, 3, time(NULL));
    }
    if (ret == SQLITE_OK) {
        ret = flb_blob_db_bind_identity(stmt, 4, identity);
    }
    if (ret == SQLITE_OK && sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1) {
        id = sqlite3_last_insert_rowid(db);
    }
    sqlite3_clear_bindings(stmt);
    sqlite3_reset(stmt);
    return id;
}

int64_t blob_db_file_insert(struct blob_ctx *ctx, char *path, size_t size,
                            const struct flb_blob_identity *identity)
{
    int64_t id;

    id = insert_history(ctx->stmt_insert_file, path, size, identity);
    if (id < 0) {
        flb_plg_error(ctx->ins, "cannot execute insert file '%s'", path);
        return -1;
    }
    flb_plg_trace(ctx->ins, "db: file '%s' inserted with id=%" PRId64, path, id);
    return id;
}

int blob_db_spool_history(struct blob_ctx *ctx, char *path, size_t size,
                          const struct flb_blob_identity *identity)
{
    sqlite3 *spool;
    sqlite3_stmt *stmt;
    int64_t id = -1;

    if (open_spool(ctx->db, FLB_TRUE, &spool) != 0) {
        return -1;
    }
    if (sqlite3_prepare_v2(spool, SQL_INSERT_FILE, -1, &stmt, NULL) == SQLITE_OK) {
        id = insert_history(stmt, path, size, identity);
        sqlite3_finalize(stmt);
    }
    sqlite3_close(spool);
    if (id < 0) {
        return -1;
    }
    ctx->pending_spool = FLB_TRUE;
    return 0;
}

#endif
