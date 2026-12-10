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
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_sqldb.h>
#include <fluent-bit/flb_pthread.h>
#include <fluent-bit/flb_time.h>

#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#include "flb_tests_internal.h"

struct sqldb_lock_probe {
    struct flb_sqldb *db;
    pthread_mutex_t   mu;
    int               started;
    int               go;
    int               active_holders;
    int               overlap_detected;
    int               worker_entries;
};

static void *sqldb_lock_worker(void *arg)
{
    int i;
    int ready;
    struct sqldb_lock_probe *probe;

    probe = (struct sqldb_lock_probe *) arg;

    pthread_mutex_lock(&probe->mu);
    probe->started = FLB_TRUE;
    pthread_mutex_unlock(&probe->mu);

    ready = FLB_FALSE;
    while (ready == FLB_FALSE) {
        pthread_mutex_lock(&probe->mu);
        ready = probe->go;
        pthread_mutex_unlock(&probe->mu);
        if (ready == FLB_FALSE) {
            flb_time_msleep(1);
        }
    }

    for (i = 0; i < 25; i++) {
        if (flb_sqldb_lock(probe->db) == 0) {
            pthread_mutex_lock(&probe->mu);
            probe->active_holders++;
            if (probe->active_holders > 1) {
                probe->overlap_detected = FLB_TRUE;
            }
            pthread_mutex_unlock(&probe->mu);

            flb_time_msleep(2);

            pthread_mutex_lock(&probe->mu);
            if (probe->active_holders > 1) {
                probe->overlap_detected = FLB_TRUE;
            }
            probe->active_holders--;
            probe->worker_entries++;
            pthread_mutex_unlock(&probe->mu);

            flb_sqldb_unlock(probe->db);
        }
    }

    return NULL;
}

static void make_temp_db_path(char *buf, size_t size, const char *suffix)
{
#ifdef _WIN32
    char tmp_dir[MAX_PATH];
    DWORD len;

    len = GetTempPathA(sizeof(tmp_dir), tmp_dir);
    if (len == 0 || len >= sizeof(tmp_dir)) {
        snprintf(buf, size, "flb_sqldb_%s.db", suffix);
        return;
    }
    snprintf(buf, size, "%sflb_sqldb_%lu_%s.db",
             tmp_dir, (unsigned long) GetCurrentProcessId(), suffix);
#else
    snprintf(buf, size, "/tmp/flb_sqldb_%ld_%s.db",
             (long) getpid(), suffix);
#endif
}

static void cleanup_db_files(const char *path)
{
    char sidecar[512];

    remove(path);
    snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
    remove(sidecar);
    snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
    remove(sidecar);
    snprintf(sidecar, sizeof(sidecar), "%s-journal", path);
    remove(sidecar);
}

/*
 * Verify that when two instances open the same database path (shared handler),
 * flb_sqldb_lock() synchronizes on the same underlying lock rather than locking
 * independent per-wrapper locks.
 */
static void test_shared_sqldb_lock_mutual_exclusion(void)
{
    int i;
    int ret;
    int started;
    int overlap;
    int worker_entries;
    int owner_entries;
    int waited_ms;
    char db_path[256];
    pthread_t tid;
    struct flb_config *config;
    struct flb_sqldb *db1;
    struct flb_sqldb *db2;
    struct sqldb_lock_probe probe;

    make_temp_db_path(db_path, sizeof(db_path), "shared_lock");
    cleanup_db_files(db_path);

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    db1 = flb_sqldb_open(db_path, "owner", config);
    if (!TEST_CHECK(db1 != NULL)) {
        flb_config_exit(config);
        cleanup_db_files(db_path);
        return;
    }

    db2 = flb_sqldb_open(db_path, "shared", config);
    if (!TEST_CHECK(db2 != NULL)) {
        flb_sqldb_close(db1);
        flb_config_exit(config);
        cleanup_db_files(db_path);
        return;
    }

    TEST_CHECK(db1->shared == FLB_FALSE);
    TEST_CHECK(db2->shared == FLB_TRUE);
    TEST_CHECK(db1->handler == db2->handler);

    memset(&probe, 0, sizeof(probe));
    probe.db = db2;
    ret = pthread_mutex_init(&probe.mu, NULL);
    if (!TEST_CHECK(ret == 0)) {
        flb_sqldb_close(db2);
        flb_sqldb_close(db1);
        flb_config_exit(config);
        cleanup_db_files(db_path);
        return;
    }

    ret = flb_sqldb_lock(db1);
    if (!TEST_CHECK(ret == 0)) {
        pthread_mutex_destroy(&probe.mu);
        flb_sqldb_close(db2);
        flb_sqldb_close(db1);
        flb_config_exit(config);
        cleanup_db_files(db_path);
        return;
    }

    ret = pthread_create(&tid, NULL, sqldb_lock_worker, &probe);
    if (!TEST_CHECK(ret == 0)) {
        flb_sqldb_unlock(db1);
        pthread_mutex_destroy(&probe.mu);
        flb_sqldb_close(db2);
        flb_sqldb_close(db1);
        flb_config_exit(config);
        cleanup_db_files(db_path);
        return;
    }

    waited_ms = 0;
    started = FLB_FALSE;
    while (waited_ms < 1000) {
        pthread_mutex_lock(&probe.mu);
        started = probe.started;
        pthread_mutex_unlock(&probe.mu);
        if (started == FLB_TRUE) {
            break;
        }
        flb_time_msleep(10);
        waited_ms += 10;
    }
    TEST_CHECK(started == FLB_TRUE);

    /* Release worker to contend against db1 while db1 still holds the lock */
    pthread_mutex_lock(&probe.mu);
    probe.active_holders = 1;
    probe.go = FLB_TRUE;
    pthread_mutex_unlock(&probe.mu);

    flb_time_msleep(25);

    pthread_mutex_lock(&probe.mu);
    TEST_CHECK(probe.worker_entries == 0);
    TEST_CHECK(probe.overlap_detected == FLB_FALSE);
    probe.active_holders = 0;
    pthread_mutex_unlock(&probe.mu);

    ret = flb_sqldb_unlock(db1);
    TEST_CHECK(ret == 0);

    owner_entries = 0;
    for (i = 0; i < 25; i++) {
        if (flb_sqldb_lock(db1) == 0) {
            pthread_mutex_lock(&probe.mu);
            probe.active_holders++;
            if (probe.active_holders > 1) {
                probe.overlap_detected = FLB_TRUE;
            }
            pthread_mutex_unlock(&probe.mu);

            flb_time_msleep(2);

            pthread_mutex_lock(&probe.mu);
            if (probe.active_holders > 1) {
                probe.overlap_detected = FLB_TRUE;
            }
            probe.active_holders--;
            pthread_mutex_unlock(&probe.mu);

            owner_entries++;
            flb_sqldb_unlock(db1);
        }
    }

    pthread_join(tid, NULL);

    pthread_mutex_lock(&probe.mu);
    overlap = probe.overlap_detected;
    worker_entries = probe.worker_entries;
    pthread_mutex_unlock(&probe.mu);

    TEST_CHECK(owner_entries == 25);
    TEST_CHECK(worker_entries == 25);
    TEST_CHECK(overlap == FLB_FALSE);

    pthread_mutex_destroy(&probe.mu);
    flb_sqldb_close(db2);
    flb_sqldb_close(db1);
    flb_config_exit(config);
    cleanup_db_files(db_path);
}

/*
 * Verify that closing the parent handle before a shared child handle does not
 * close the underlying sqlite3 connection or destroy the shared lock until the
 * last shared user closes its handle.
 */
static void test_shared_sqldb_parent_close_order(void)
{
    int ret;
    char db_path[256];
    struct flb_config *config;
    struct flb_sqldb *db1;
    struct flb_sqldb *db2;

    make_temp_db_path(db_path, sizeof(db_path), "close_order");
    cleanup_db_files(db_path);

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    db1 = flb_sqldb_open(db_path, "owner", config);
    db2 = flb_sqldb_open(db_path, "shared", config);
    if (!TEST_CHECK(db1 != NULL && db2 != NULL)) {
        if (db2 != NULL) {
            flb_sqldb_close(db2);
        }
        if (db1 != NULL) {
            flb_sqldb_close(db1);
        }
        flb_config_exit(config);
        cleanup_db_files(db_path);
        return;
    }

    ret = flb_sqldb_query(db1,
                          "CREATE TABLE IF NOT EXISTS t (k TEXT PRIMARY KEY);",
                          NULL, NULL);
    TEST_CHECK(ret == FLB_OK);

    /* Close owner first; shared handle db2 must remain usable */
    ret = flb_sqldb_close(db1);
    TEST_CHECK(ret == 0);

    ret = flb_sqldb_lock(db2);
    TEST_CHECK(ret == 0);
    ret = flb_sqldb_query(db2,
                          "INSERT INTO t (k) VALUES ('alive');",
                          NULL, NULL);
    TEST_CHECK(ret == FLB_OK);
    ret = flb_sqldb_unlock(db2);
    TEST_CHECK(ret == 0);

    ret = flb_sqldb_close(db2);
    TEST_CHECK(ret == 0);

    flb_config_exit(config);
    cleanup_db_files(db_path);
}

TEST_LIST = {
    { "shared_sqldb_lock_mutual_exclusion",
      test_shared_sqldb_lock_mutual_exclusion },
    { "shared_sqldb_parent_close_order",
      test_shared_sqldb_parent_close_order },
    { 0 }
};
