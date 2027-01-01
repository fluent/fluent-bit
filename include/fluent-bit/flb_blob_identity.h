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

#ifndef FLB_BLOB_IDENTITY_H
#define FLB_BLOB_IDENTITY_H

#include <fluent-bit/flb_info.h>
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <sys/stat.h>

/* A rejected file is terminal, unlike a retryable aborted upload (1). */
#define FLB_BLOB_FILE_REJECTED 2
/* A local read failure can restart but cannot authorize source cleanup. */
#define FLB_BLOB_FILE_READ_FAILED 3

/* Linux export handles include a 32-bit type and up to 128 opaque bytes.
 * Windows supplies a 128-bit FILE_ID_128. */
#define FLB_BLOB_FILE_ID_MAX 132

struct flb_blob_identity {
    uint64_t dev;
    uint64_t ino;
    int follow_symlinks;
    int valid;
    size_t file_id_size;
    unsigned char file_id[FLB_BLOB_FILE_ID_MAX];
};

#ifdef FLB_SYSTEM_WINDOWS
int flb_blob_identity_from_handle(void *handle, struct flb_blob_identity *identity);
#endif

enum flb_blob_read_result {
    FLB_BLOB_READ_REJECTED = -1,
    FLB_BLOB_READ_OK = 0,
    FLB_BLOB_READ_RETRY = 1
};

int flb_blob_file_open(const char *path, int follow_symlinks, struct stat *st,
                       struct flb_blob_identity *identity);
enum flb_blob_read_result flb_blob_file_read(const char *path,
                                             const struct flb_blob_identity *identity,
                                             int follow_symlinks, off_t start, off_t end,
                                             char **out_buf, size_t *out_size);
int flb_blob_file_cleanup(const char *path, const char *suffix,
                          const struct flb_blob_identity *identity);
#ifndef FLB_SYSTEM_WINDOWS
#define FLB_BLOB_CLEANUP_PENDING -2

/* Existing cleanup journals have only staged intents. */
#define FLB_BLOB_CLEANUP_NEW         0
#define FLB_BLOB_CLEANUP_STAGED      1
#define FLB_BLOB_CLEANUP_PREPARED    2
#define FLB_BLOB_CLEANUP_PUBLISHING  3
#define FLB_BLOB_CLEANUP_FINISHED    4

/* Opaque parent token stored with the cleanup intent. */
struct flb_blob_parent_id {
    unsigned char data[2 * sizeof(uint64_t) + FLB_BLOB_FILE_ID_MAX];
    size_t size;
};

int flb_blob_parent_identity(const char *path, int follow_symlinks,
                             struct flb_blob_parent_id *id);
typedef int (*flb_blob_stage_callback)(void *data, uint64_t nonce, int phase,
                                       const struct flb_blob_parent_id *stage_id);

int flb_blob_file_cleanup_journal(const char *path, const char *suffix,
                                  const struct flb_blob_identity *identity,
                                  uint64_t nonce, int phase,
                                  const struct flb_blob_parent_id *parent_id,
                                  const struct flb_blob_parent_id *stage_id,
                                  flb_blob_stage_callback mark_stage, void *data);
int flb_blob_file_cleanup_stage(const char *path, const char *suffix,
                                const struct flb_blob_identity *identity,
                                uint64_t nonce, int recover,
                                const struct flb_blob_parent_id *parent_id);
#endif

#ifdef FLB_HAVE_SQLDB
#include <sqlite3.h>

struct flb_sqldb;
struct flb_config;
struct flb_blob_db_owner;

struct flb_sqldb *flb_blob_db_open_queue(const char *path, const char *desc,
                                         struct flb_config *config,
                                         struct flb_blob_db_owner **owner);
int flb_blob_db_close_queue(struct flb_sqldb *db, struct flb_blob_db_owner **owner);

/* Serialize a complete queue write, including file and part inserts. */
int flb_blob_db_begin(struct flb_sqldb *db);
int flb_blob_db_finish(struct flb_sqldb *db, int result);

/* Pass NULL for parts_table when upgrading input scan history. */
int flb_blob_db_ensure_identity(struct flb_sqldb *db, const char *table,
                                const char *parts_table);
int flb_blob_db_bind_identity(sqlite3_stmt *stmt, int index,
                              const struct flb_blob_identity *identity);
void flb_blob_db_get_identity(sqlite3_stmt *stmt, int index,
                              struct flb_blob_identity *identity);
#endif

#endif
