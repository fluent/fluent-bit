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

#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_str.h>
#include <fluent-bit/flb_log.h>
#include <fluent-bit/flb_sqldb.h>

static void sqldb_destroy_owner(struct flb_sqldb *owner)
{
    if (owner->handler != NULL) {
        sqlite3_exec(owner->handler, "COMMIT;", NULL, NULL, NULL);
        sqlite3_close(owner->handler);
        owner->handler = NULL;
    }

    flb_free(owner->path);
    flb_free(owner->desc);
    flb_lock_destroy(&owner->lock);
    flb_free(owner);
}

static struct flb_sqldb *sqldb_lock_owner(struct flb_sqldb *db)
{
    if (db == NULL) {
        return NULL;
    }

    if (db->shared == FLB_TRUE && db->parent != NULL) {
        return (struct flb_sqldb *) db->parent;
    }

    return db;
}

/*
 * Open or create a new database. Note that this function will always try to
 * use an open database and share its handler in a new context.
 */
struct flb_sqldb *flb_sqldb_open(const char *path, const char *desc,
                                 struct flb_config *config)
{
    int ret;
    struct mk_list *head;
    struct flb_sqldb *db_temp = NULL;
    struct flb_sqldb *db;
    sqlite3 *sdb = NULL;

    db = flb_calloc(1, sizeof(struct flb_sqldb));
    if (db == NULL) {
        flb_errno();
        return NULL;
    }

    db->parent = NULL;
    db->shared = FLB_FALSE;
    db->closed = FLB_FALSE;
    db->users  = 0;

    ret = flb_lock_init(&db->lock);
    if (ret != 0) {
        flb_free(db);
        return NULL;
    }

    /*
     * The database handler can be shared across different instances of
     * Fluent Bit. Before opening a new one, try to find a database that
     * is already open.
     */
    mk_list_foreach(head, &config->sqldb_list) {
        db_temp = mk_list_entry(head, struct flb_sqldb, _head);

        /* Only lookup original active databases, not shared or closing ones */
        if (db_temp->shared == FLB_TRUE || db_temp->closed == FLB_TRUE) {
            db_temp = NULL;
            continue;
        }

        if (strcmp(db_temp->path, path) == 0) {
            break;
        }
        db_temp = NULL;
    }

    /* Found a database that can be shared */
    if (db_temp) {
        flb_lock_acquire(&db_temp->lock,
                         FLB_LOCK_INFINITE_RETRY_LIMIT,
                         FLB_LOCK_DEFAULT_RETRY_DELAY);
        db_temp->users++;
        flb_lock_release(&db_temp->lock,
                         FLB_LOCK_INFINITE_RETRY_LIMIT,
                         FLB_LOCK_DEFAULT_RETRY_DELAY);

        /* Setup the new context */
        db->handler = db_temp->handler;
        db->shared  = FLB_TRUE;
        db->parent  = db_temp;
    }
    else {
        ret = sqlite3_open(path, &sdb);
        if (ret) {
            flb_error("[sqldb] cannot open database %s", path);
            flb_lock_destroy(&db->lock);
            flb_free(db);
            return NULL;
        }

        sqlite3_busy_timeout(sdb, 5000);
        db->handler = sdb;
    }

    db->path = flb_strdup(path);
    if (db->path == NULL) {
        if (db->shared == FLB_TRUE && db_temp != NULL) {
            flb_lock_acquire(&db_temp->lock,
                             FLB_LOCK_INFINITE_RETRY_LIMIT,
                             FLB_LOCK_DEFAULT_RETRY_DELAY);
            db_temp->users--;
            flb_lock_release(&db_temp->lock,
                             FLB_LOCK_INFINITE_RETRY_LIMIT,
                             FLB_LOCK_DEFAULT_RETRY_DELAY);
        }
        else if (sdb != NULL) {
            sqlite3_close(sdb);
        }
        flb_lock_destroy(&db->lock);
        flb_free(db);
        return NULL;
    }

    db->desc = flb_strdup(desc);
    if (db->desc == NULL) {
        if (db->shared == FLB_TRUE && db_temp != NULL) {
            flb_lock_acquire(&db_temp->lock,
                             FLB_LOCK_INFINITE_RETRY_LIMIT,
                             FLB_LOCK_DEFAULT_RETRY_DELAY);
            db_temp->users--;
            flb_lock_release(&db_temp->lock,
                             FLB_LOCK_INFINITE_RETRY_LIMIT,
                             FLB_LOCK_DEFAULT_RETRY_DELAY);
        }
        else if (sdb != NULL) {
            sqlite3_close(sdb);
        }
        flb_lock_destroy(&db->lock);
        flb_free(db->path);
        flb_free(db);
        return NULL;
    }

    mk_list_add(&db->_head, &config->sqldb_list);

    return db;
}

int flb_sqldb_close(struct flb_sqldb *db)
{
    int destroy_parent = FLB_FALSE;
    int defer_destroy = FLB_FALSE;
    struct flb_sqldb *parent;

    if (db == NULL) {
        return 0;
    }

    mk_list_del(&db->_head);

    if (db->shared == FLB_TRUE) {
        parent = (struct flb_sqldb *) db->parent;
        if (parent != NULL) {
            flb_lock_acquire(&parent->lock,
                             FLB_LOCK_INFINITE_RETRY_LIMIT,
                             FLB_LOCK_DEFAULT_RETRY_DELAY);
            parent->users--;
            if (parent->users <= 0 && parent->closed == FLB_TRUE) {
                destroy_parent = FLB_TRUE;
            }
            flb_lock_release(&parent->lock,
                             FLB_LOCK_INFINITE_RETRY_LIMIT,
                             FLB_LOCK_DEFAULT_RETRY_DELAY);
        }

        flb_free(db->path);
        flb_free(db->desc);
        flb_lock_destroy(&db->lock);
        flb_free(db);

        if (destroy_parent == FLB_TRUE) {
            sqldb_destroy_owner(parent);
        }

        return 0;
    }

    flb_lock_acquire(&db->lock,
                     FLB_LOCK_INFINITE_RETRY_LIMIT,
                     FLB_LOCK_DEFAULT_RETRY_DELAY);
    if (db->users > 0) {
        db->closed = FLB_TRUE;
        defer_destroy = FLB_TRUE;
    }
    flb_lock_release(&db->lock,
                     FLB_LOCK_INFINITE_RETRY_LIMIT,
                     FLB_LOCK_DEFAULT_RETRY_DELAY);

    if (defer_destroy == FLB_TRUE) {
        return 0;
    }

    sqldb_destroy_owner(db);

    return 0;
}

int flb_sqldb_query(struct flb_sqldb *db, const char *sql,
                    int (*callback) (void *, int, char **, char **),
                    void *data)
{
    int ret;
    char *err_msg = NULL;

    ret = sqlite3_exec(db->handler, sql, callback, data, &err_msg);
    if (ret != SQLITE_OK) {
        flb_error("[sqldb] error=%s", err_msg);
        sqlite3_free(err_msg);
        return FLB_ERROR;
    }

    return FLB_OK;
}

int64_t flb_sqldb_last_id(struct flb_sqldb *db)
{
    return sqlite3_last_insert_rowid(db->handler);
}

int flb_sqldb_lock(struct flb_sqldb *db)
{
    struct flb_sqldb *owner;

    owner = sqldb_lock_owner(db);
    if (owner == NULL) {
        return -1;
    }

    return flb_lock_acquire(&owner->lock,
                            FLB_LOCK_INFINITE_RETRY_LIMIT,
                            FLB_LOCK_DEFAULT_RETRY_DELAY);
}

int flb_sqldb_unlock(struct flb_sqldb *db)
{
    struct flb_sqldb *owner;

    owner = sqldb_lock_owner(db);
    if (owner == NULL) {
        return -1;
    }

    return flb_lock_release(&owner->lock,
                            FLB_LOCK_INFINITE_RETRY_LIMIT,
                            FLB_LOCK_DEFAULT_RETRY_DELAY);
}
