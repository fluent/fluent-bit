/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2019-2020 The Fluent Bit Authors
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
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_socket.h>
#include <fluent-bit/flb_mem.h>

#include <sys/stat.h>
#include <limits.h>

#ifdef FLB_SYSTEM_WINDOWS
#define flb_tls_poll WSAPoll
#else
#include <poll.h>
#define flb_tls_poll poll
#endif

#include "openssl.c"

/* Config map for Upstream networking setup */
struct flb_config_map tls_configmap[] = {
    {
     FLB_CONFIG_MAP_BOOL, "tls", "off",
     0, FLB_FALSE, 0,
     "Enable or disable TLS/SSL support",
    },
    {
     FLB_CONFIG_MAP_BOOL, "tls.verify", "on",
     0, FLB_FALSE, 0,
     "Force certificate validation",
    },
    {
     FLB_CONFIG_MAP_BOOL, "tls.verify_client_cert", "off",
     0, FLB_FALSE, 0,
     "Enable or disable client certificate verification",
    },
    {
     FLB_CONFIG_MAP_INT, "tls.debug", "1",
     0, FLB_FALSE, 0,
     "Set TLS debug verbosity level. It accept the following "
     "values: 0 (No debug), 1 (Error), 2 (State change), 3 "
     "(Informational) and 4 Verbose"
    },
    {
     FLB_CONFIG_MAP_STR, "tls.ca_file", NULL,
     0, FLB_FALSE, 0,
     "Absolute path to CA certificate file"
    },
    {
     FLB_CONFIG_MAP_STR, "tls.ca_path", NULL,
     0, FLB_FALSE, 0,
     "Absolute path to scan for certificate files"
    },
    {
     FLB_CONFIG_MAP_STR, "tls.crt_file", NULL,
     0, FLB_FALSE, 0,
     "Absolute path to Certificate file"
    },
    {
     FLB_CONFIG_MAP_STR, "tls.key_file", NULL,
     0, FLB_FALSE, 0,
     "Absolute path to private Key file"
    },
    {
     FLB_CONFIG_MAP_STR, "tls.key_passwd", NULL,
     FLB_CONFIG_MAP_SENSITIVE, FLB_FALSE, 0,
     "Optional password for tls.key_file file"
    },

    {
     FLB_CONFIG_MAP_STR, "tls.crl_file", NULL,
     0, FLB_FALSE, 0,
     "Absolute path to a Certificate Revocation List (CRL) file in PEM format"
    },

    {
     FLB_CONFIG_MAP_STR, "tls.vhost", NULL,
     0, FLB_FALSE, 0,
     "Hostname to be used for TLS SNI extension"
    },

    {
     FLB_CONFIG_MAP_BOOL, "tls.verify_hostname", "off",
     0, FLB_FALSE, 0,
     "Enable or disable to verify hostname"
    },

    {
     FLB_CONFIG_MAP_STR, "tls.min_version", NULL,
     0, FLB_FALSE, 0,
     "Specify the minimum version of TLS"
    },

    {
     FLB_CONFIG_MAP_STR, "tls.max_version", NULL,
     0, FLB_FALSE, 0,
     "Specify the maximum version of TLS"
    },

    {
     FLB_CONFIG_MAP_STR, "tls.ciphers", NULL,
     0, FLB_FALSE, 0,
     "Specify TLS ciphers up to TLSv1.2"
    },

    {
     FLB_CONFIG_MAP_STR, "tls.spiffe.fd_path", NULL,
     0, FLB_FALSE, 0,
     "Absolute path to a SPIFFE Filesystem Delivery credential folder. The "
     "certificate, private key and per trust domain bundles are loaded from "
     "it and reloaded when they rotate. It cannot be combined with "
     "tls.ca_file, tls.ca_path, tls.crt_file, tls.key_file or tls.key_passwd"
    },

    {
     FLB_CONFIG_MAP_CLIST, "tls.spiffe.allowed_ids", NULL,
     0, FLB_FALSE, 0,
     "Comma separated list of SPIFFE IDs. The peer certificate must carry "
     "one of them as its URI SAN"
    },

    {
     FLB_CONFIG_MAP_CLIST, "tls.spiffe.allowed_id_prefixes", NULL,
     0, FLB_FALSE, 0,
     "Comma separated list of SPIFFE ID prefixes. A peer is also accepted if "
     "its SPIFFE ID is one of them followed by more path segments"
    },

    {
     FLB_CONFIG_MAP_STR, "tls.proxy.ca_file", NULL,
     0, FLB_FALSE, 0,
     "Absolute path to CA certificate file used to verify the HTTPS proxy "
     "certificate. Independent from tls.ca_file (destination CA)"
    },

    {
     FLB_CONFIG_MAP_STR, "tls.proxy.ca_path", NULL,
     0, FLB_FALSE, 0,
     "Absolute path to scan for CA certificate files used to verify the "
     "HTTPS proxy certificate"
    },

    {
     FLB_CONFIG_MAP_BOOL, "tls.proxy.verify", "on",
     0, FLB_FALSE, 0,
     "Force HTTPS proxy certificate validation"
    },

    {
     FLB_CONFIG_MAP_BOOL, "tls.proxy.verify_hostname", "on",
     0, FLB_FALSE, 0,
     "Enable or disable HTTPS proxy hostname verification"
    },

    /* EOF */
    {0}
};

struct mk_list *flb_tls_get_config_map(struct flb_config *config)
{
    struct mk_list *config_map;

    config_map = flb_config_map_create(config, tls_configmap);
    return config_map;
}


static inline void io_tls_backup_event(struct flb_connection *connection,
                                       struct mk_event *backup)
{
    if (connection != NULL && backup != NULL) {
        memcpy(backup, &connection->event, sizeof(struct mk_event));
    }
}

static inline int io_tls_restore_event(struct flb_connection *connection,
                                       struct mk_event *backup)
{
    int result;

    if (connection == NULL || backup == NULL) {
        return -1;
    }

    if (MK_EVENT_IS_REGISTERED((&connection->event))) {
        result = mk_event_del(connection->evl, &connection->event);
        if (result == -1) {
            return -1;
        }
    }

    if (MK_EVENT_IS_REGISTERED(backup)) {
        connection->event.priority = backup->priority;
        connection->event.handler = backup->handler;

        result = mk_event_add(connection->evl,
                              connection->fd,
                              backup->type,
                              backup->mask,
                              &connection->event);
        if (result == -1) {
            return -1;
        }
    }

    return 0;
}


static inline int io_tls_event_switch(struct flb_tls_session *session,
                                      int mask)
{
    struct mk_event_loop *event_loop;
    struct mk_event      *event;
    int                   ret;

    event = &session->connection->event;
    event_loop = session->connection->evl;

    if ((event->mask & mask) == 0) {
        ret = mk_event_add(event_loop,
                           event->fd,
                           FLB_ENGINE_EV_THREAD,
                           mask, event);

        event->priority = FLB_ENGINE_PRIORITY_CONNECT;

        if (ret == -1) {
            flb_error("[io_tls] error changing mask to %i", mask);

            return -1;
        }
    }

    return 0;
}

int flb_tls_load_system_certificates(struct flb_tls *tls)
{
    int ret;

    ret = load_system_certificates(tls->ctx);
    if (ret == 0) {
        tls->system_certificates_loaded = FLB_TRUE;
    }

    return ret;
}

static int tls_file_status_get(const char *path,
                               struct flb_tls_file_status *status)
{
    struct stat st;

    memset(status, 0, sizeof(struct flb_tls_file_status));

    if (path == NULL) {
        return 0;
    }

    if (stat(path, &st) != 0) {
        status->exists = FLB_FALSE;
        return -1;
    }

    status->exists = FLB_TRUE;
    status->size = (uint64_t) st.st_size;
#ifdef FLB_SYSTEM_LINUX
    status->device = (uint64_t) st.st_dev;
    status->inode = (uint64_t) st.st_ino;
    status->mtime_nsec = (uint64_t) st.st_mtim.tv_nsec;
    status->ctime_nsec = (uint64_t) st.st_ctim.tv_nsec;
#else
    status->device = 0;
    status->inode = 0;
    status->mtime_nsec = 0;
    status->ctime_nsec = 0;
#endif
    status->mtime = (uint64_t) st.st_mtime;
    status->ctime = (uint64_t) st.st_ctime;

    return 0;
}

static int tls_file_status_changed(struct flb_tls_file_status *current,
                                   struct flb_tls_file_status *previous)
{
    if (current->exists != previous->exists ||
        current->size != previous->size ||
        current->device != previous->device ||
        current->inode != previous->inode ||
        current->mtime != previous->mtime ||
        current->mtime_nsec != previous->mtime_nsec ||
        current->ctime != previous->ctime ||
        current->ctime_nsec != previous->ctime_nsec) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

static void tls_file_status_refresh(struct flb_tls *tls)
{
    tls_file_status_get(tls->ca_path, &tls->ca_path_status);
    tls_file_status_get(tls->ca_file, &tls->ca_file_status);
    tls_file_status_get(tls->crt_file, &tls->crt_file_status);
    tls_file_status_get(tls->key_file, &tls->key_file_status);
}

static int tls_file_status_has_changed(
    struct flb_tls *tls,
    struct flb_tls_file_status *ca_path_status,
    struct flb_tls_file_status *ca_file_status,
    struct flb_tls_file_status *crt_file_status,
    struct flb_tls_file_status *key_file_status)
{
    tls_file_status_get(tls->ca_path, ca_path_status);
    tls_file_status_get(tls->ca_file, ca_file_status);
    tls_file_status_get(tls->crt_file, crt_file_status);
    tls_file_status_get(tls->key_file, key_file_status);

    if (tls_file_status_changed(ca_path_status, &tls->ca_path_status) == FLB_TRUE ||
        tls_file_status_changed(ca_file_status, &tls->ca_file_status) == FLB_TRUE ||
        tls_file_status_changed(crt_file_status, &tls->crt_file_status) == FLB_TRUE ||
        tls_file_status_changed(key_file_status, &tls->key_file_status) == FLB_TRUE) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

static int tls_should_reload_context(
    struct flb_tls *tls,
    struct flb_tls_file_status *ca_path_status,
    struct flb_tls_file_status *ca_file_status,
    struct flb_tls_file_status *crt_file_status,
    struct flb_tls_file_status *key_file_status)
{
    if (tls_file_status_has_changed(tls,
                                    ca_path_status,
                                    ca_file_status,
                                    crt_file_status,
                                    key_file_status) == FLB_TRUE) {
        return FLB_TRUE;
    }

#if defined(FLB_SYSTEM_WINDOWS) || defined(FLB_SYSTEM_MACOS)
    /*
     * macOS Keychain and Windows CertStore do not expose a portable file
     * metadata handle for us to watch. Refresh store-backed contexts before
     * each new TLS session so rotations/imports become visible without a
     * process restart.
     */
    if (tls->system_certificates_loaded == FLB_TRUE) {
        return FLB_TRUE;
    }
#endif

    return FLB_FALSE;
}

static int tls_store_string(char **slot, const char *value)
{
    char *tmp;

    if (*slot != NULL) {
        flb_free(*slot);
        *slot = NULL;
    }

    if (value == NULL) {
        return 0;
    }

    tmp = flb_strdup(value);
    if (tmp == NULL) {
        flb_errno();
        return -1;
    }

    *slot = tmp;

    return 0;
}

struct flb_tls *flb_tls_create(int mode,
                               int verify,
                               int debug,
                               const char *vhost,
                               const char *ca_path,
                               const char *ca_file,
                               const char *crt_file,
                               const char *key_file,
                               const char *key_passwd)
{
    void *backend;
    struct flb_tls *tls;

    /* Assuming the TLS role based on the connection direction is wrong
     * but it's something we'll accept for the moment.
     */

    backend = tls_context_create(verify, debug, mode,
                                 vhost, ca_path, ca_file,
                                 crt_file, key_file, key_passwd);
    if (!backend) {
        flb_error("[tls] could not create TLS backend");
        return NULL;
    }

    tls = flb_calloc(1, sizeof(struct flb_tls));
    if (!tls) {
        flb_errno();
        tls_context_destroy(backend);
        return NULL;
    }

    tls->ctx = backend;
    tls->api = &tls_openssl;
    pthread_mutex_init(&tls->reload_mutex, NULL);

    tls->verify = verify;
    tls->debug = debug;
    tls->mode = mode;
    tls->verify_hostname = FLB_FALSE;
    tls->system_certificates_loaded = FLB_FALSE;
#if defined(FLB_SYSTEM_WINDOWS)
    if (ca_path == NULL && ca_file == NULL &&
        (mode == FLB_TLS_CLIENT_MODE || mode == FLB_TLS_CLIENT_MODE_DGRAM)) {
        tls->system_certificates_loaded = FLB_TRUE;
    }
#elif defined(FLB_SYSTEM_MACOS)
    if (ca_path == NULL && ca_file == NULL && mode == FLB_TLS_CLIENT_MODE) {
        tls->system_certificates_loaded = FLB_TRUE;
    }
#endif
#if defined(FLB_SYSTEM_WINDOWS)
    tls->certstore_name = NULL;
    tls->use_enterprise_store = FLB_FALSE;
    tls->client_thumbprints = NULL;
#endif

    if (tls_store_string(&tls->vhost, vhost) != 0 ||
        tls_store_string(&tls->ca_path, ca_path) != 0 ||
        tls_store_string(&tls->ca_file, ca_file) != 0 ||
        tls_store_string(&tls->crt_file, crt_file) != 0 ||
        tls_store_string(&tls->key_file, key_file) != 0 ||
        tls_store_string(&tls->key_passwd, key_passwd) != 0) {
        flb_tls_destroy(tls);
        return NULL;
    }

    tls_file_status_refresh(tls);

    return tls;
}

struct flb_tls *flb_tls_create_spiffe(int mode,
                                      int verify,
                                      int debug,
                                      const char *vhost,
                                      const char *spiffe_fd_path)
{
    void *backend;
    struct flb_tls *tls;
    struct flb_tls_spiffe_snapshot *snapshot;

    if (spiffe_fd_path == NULL) {
        return NULL;
    }

    /* An empty path would be taken for the root of the filesystem */
    if (spiffe_fd_path[0] == '\0') {
        flb_error("[tls] spiffe: the path of the credential folder is empty");
        return NULL;
    }

    snapshot = flb_tls_spiffe_snapshot_load(spiffe_fd_path);
    if (snapshot == NULL) {
        flb_error("[tls] spiffe: could not read the credential bundle '%s' "
                  "from '%s'", FLB_TLS_SPIFFE_CREDENTIAL_FILE, spiffe_fd_path);
        return NULL;
    }

    backend = tls_context_create_spiffe(verify, debug, mode, vhost, snapshot);
    if (!backend) {
        flb_error("[tls] spiffe: could not create TLS backend from '%s'",
                  spiffe_fd_path);
        flb_tls_spiffe_snapshot_destroy(snapshot);
        return NULL;
    }

    tls = flb_calloc(1, sizeof(struct flb_tls));
    if (!tls) {
        flb_errno();
        tls_context_destroy(backend);
        flb_tls_spiffe_snapshot_destroy(snapshot);
        return NULL;
    }

    tls->ctx = backend;
    tls->api = &tls_openssl;
    pthread_mutex_init(&tls->reload_mutex, NULL);

    tls->verify = verify;
    tls->debug = debug;
    tls->mode = mode;
    tls->verify_hostname = FLB_FALSE;
    tls->system_certificates_loaded = FLB_FALSE;
    tls->spiffe_snapshot = snapshot;
    tls->spiffe_redacted = FLB_FALSE;
    tls->spiffe_refresh_interval = FLB_TLS_SPIFFE_REFRESH_INTERVAL;
    tls->spiffe_last_check = time(NULL);

    if (tls_store_string(&tls->vhost, vhost) != 0 ||
        tls_store_string(&tls->spiffe_fd_path, spiffe_fd_path) != 0) {
        flb_tls_destroy(tls);
        return NULL;
    }

    return tls;
}

static int tls_spiffe_allowed_set(struct flb_tls *tls, const char *ids,
                                  int prefixes)
{
    int ret;
    char *copy;
    char **slot;

    if (!tls || !tls->ctx || ids == NULL) {
        return -1;
    }

    if (tls->verify == FLB_FALSE) {
        flb_error("[tls] '%s' requires 'tls.verify' to be enabled",
                  prefixes ? "tls.spiffe.allowed_id_prefixes" :
                  "tls.spiffe.allowed_ids");
        return -1;
    }

    /*
     * The saved string is what a reload applies again. Get it first: on any
     * failure neither the saved list nor the one in use have changed.
     */
    copy = flb_strdup(ids);
    if (copy == NULL) {
        flb_errno();
        return -1;
    }

    ret = tls_context_set_spiffe_allowed_ids(tls->ctx, ids, prefixes);
    if (ret != 0) {
        flb_free(copy);
        return ret;
    }

    slot = prefixes ? &tls->spiffe_allowed_id_prefixes :
                      &tls->spiffe_allowed_ids;
    if (*slot != NULL) {
        flb_free(*slot);
    }
    *slot = copy;

    /*
     * A server cannot check the SPIFFE ID of a client which sends no
     * certificate, so require one.
     */
    if (tls->mode == FLB_TLS_SERVER_MODE) {
        return flb_tls_set_verify_client(tls, FLB_TRUE);
    }

    return 0;
}

int flb_tls_set_spiffe_allowed_ids(struct flb_tls *tls, const char *ids)
{
    return tls_spiffe_allowed_set(tls, ids, FLB_FALSE);
}

int flb_tls_set_spiffe_allowed_id_prefixes(struct flb_tls *tls,
                                           const char *prefixes)
{
    return tls_spiffe_allowed_set(tls, prefixes, FLB_TRUE);
}

/*
 * SPIFFE credential folders are checked by content: providers such as
 * spiffefs do not update file timestamps, so stat(2) cannot tell a rotation.
 * The caller must hold the reload mutex.
 */
static int tls_spiffe_reload_if_needed(struct flb_tls *tls)
{
    int ret;
    time_t now;
    struct flb_tls_spiffe_snapshot *previous;
    struct flb_tls_spiffe_snapshot *snapshot;

    now = time(NULL);
    if (tls->spiffe_refresh_interval > 0 &&
        now >= tls->spiffe_last_check &&
        now - tls->spiffe_last_check < tls->spiffe_refresh_interval) {
        return 0;
    }
    tls->spiffe_last_check = now;

    snapshot = flb_tls_spiffe_snapshot_load(tls->spiffe_fd_path);
    if (snapshot == NULL) {
        /* It can be a remount or a provider restart: keep what we have */
        flb_warn("[tls] spiffe: could not read the credential bundle from "
                 "'%s', keeping the current one", tls->spiffe_fd_path);
        return -1;
    }

    if (flb_tls_spiffe_snapshot_equal(snapshot,
                                      tls->spiffe_snapshot) == FLB_TRUE) {
        /* Same content as the loaded one: a redaction, if any, is over */
        tls->spiffe_redacted = FLB_FALSE;
        flb_tls_spiffe_snapshot_destroy(snapshot);
        return 0;
    }

    if (snapshot->credential_size == 0) {
        /* An empty credential bundle is a deliberate redaction */
        if (tls->spiffe_redacted == FLB_FALSE) {
            flb_error("[tls] spiffe: the credential bundle in '%s' was "
                      "redacted, new TLS sessions are rejected",
                      tls->spiffe_fd_path);
        }
        tls->spiffe_redacted = FLB_TRUE;
        flb_tls_spiffe_snapshot_destroy(snapshot);
        return -1;
    }

    previous = tls->spiffe_snapshot;
    tls->spiffe_snapshot = snapshot;

    ret = tls->api->context_reload(tls);
    if (ret != 0) {
        /* Keep the last good context, the folder is read again later */
        tls->spiffe_snapshot = previous;
        flb_tls_spiffe_snapshot_destroy(snapshot);
        flb_error("[tls] spiffe: detected changes in '%s' but reload failed",
                  tls->spiffe_fd_path);
        return -1;
    }

    tls->spiffe_redacted = FLB_FALSE;
    flb_tls_spiffe_snapshot_destroy(previous);
    flb_info("[tls] spiffe: reloaded credentials from '%s'", tls->spiffe_fd_path);

    return 1;
}

/* The redaction state is written by the reload, under its mutex */
static int tls_spiffe_is_redacted(struct flb_tls *tls)
{
    int redacted;

    if (tls->spiffe_fd_path == NULL) {
        return FLB_FALSE;
    }

    pthread_mutex_lock(&tls->reload_mutex);
    redacted = tls->spiffe_redacted;
    pthread_mutex_unlock(&tls->reload_mutex);

    return redacted;
}

int flb_tls_reload_if_needed(struct flb_tls *tls)
{
    int ret;
    struct flb_tls_file_status ca_path_status;
    struct flb_tls_file_status ca_file_status;
    struct flb_tls_file_status crt_file_status;
    struct flb_tls_file_status key_file_status;

    if (tls == NULL || tls->ctx == NULL || tls->api == NULL ||
        tls->api->context_reload == NULL) {
        return 0;
    }

    pthread_mutex_lock(&tls->reload_mutex);

    if (tls->spiffe_fd_path != NULL) {
        ret = tls_spiffe_reload_if_needed(tls);
        pthread_mutex_unlock(&tls->reload_mutex);
        return ret;
    }

    if (tls_should_reload_context(tls,
                                  &ca_path_status,
                                  &ca_file_status,
                                  &crt_file_status,
                                  &key_file_status) == FLB_FALSE) {
        pthread_mutex_unlock(&tls->reload_mutex);
        return 0;
    }

    ret = tls->api->context_reload(tls);
    if (ret != 0) {
        pthread_mutex_unlock(&tls->reload_mutex);
        flb_error("[tls] detected certificate file changes but reload failed");
        return -1;
    }

    /*
     * Commit the snapshot that triggered this reload. If a file changes while
     * the backend is loading it, the next session will observe the newer
     * metadata and reload again instead of treating unseen contents as loaded.
     */
    tls->ca_path_status = ca_path_status;
    tls->ca_file_status = ca_file_status;
    tls->crt_file_status = crt_file_status;
    tls->key_file_status = key_file_status;
    pthread_mutex_unlock(&tls->reload_mutex);
    flb_info("[tls] reloaded TLS certificate configuration");

    return 1;
}

int flb_tls_set_minmax_proto(struct flb_tls *tls,
                             const char *min_version, const char *max_version)
{
    int ret;

    if (tls->ctx) {
        ret = tls->api->set_minmax_proto(tls, min_version, max_version);
        if (ret != 0) {
            return ret;
        }

        if (tls_store_string(&tls->min_version, min_version) != 0 ||
            tls_store_string(&tls->max_version, max_version) != 0) {
            return -1;
        }

        return ret;
    }

    return 0;
}

int flb_tls_set_ciphers(struct flb_tls *tls, const char *ciphers)
{
    int ret;

    if (tls->ctx) {
        ret = tls->api->set_ciphers(tls, ciphers);
        if (ret != 0) {
            return ret;
        }

        if (tls_store_string(&tls->ciphers, ciphers) != 0) {
            return -1;
        }

        return ret;
    }

    return 0;
}

int flb_tls_init()
{
    return tls_init();
}

int flb_tls_destroy(struct flb_tls *tls)
{
    if (tls->ctx) {
        tls->api->context_destroy(tls->ctx);
    }

    if (tls->vhost != NULL) {
        flb_free(tls->vhost);
    }
    if (tls->ca_path != NULL) {
        flb_free(tls->ca_path);
    }
    if (tls->ca_file != NULL) {
        flb_free(tls->ca_file);
    }
    if (tls->crt_file != NULL) {
        flb_free(tls->crt_file);
    }
    if (tls->key_file != NULL) {
        flb_free(tls->key_file);
    }
    if (tls->key_passwd != NULL) {
        flb_free(tls->key_passwd);
    }
    if (tls->crl_file != NULL) {
        flb_free(tls->crl_file);
    }
    if (tls->alpn != NULL) {
        flb_free(tls->alpn);
    }
    if (tls->min_version != NULL) {
        flb_free(tls->min_version);
    }
    if (tls->max_version != NULL) {
        flb_free(tls->max_version);
    }
    if (tls->ciphers != NULL) {
        flb_free(tls->ciphers);
    }
    if (tls->spiffe_fd_path != NULL) {
        flb_free(tls->spiffe_fd_path);
    }
    if (tls->spiffe_allowed_ids != NULL) {
        flb_free(tls->spiffe_allowed_ids);
    }
    if (tls->spiffe_allowed_id_prefixes != NULL) {
        flb_free(tls->spiffe_allowed_id_prefixes);
    }
    if (tls->spiffe_snapshot != NULL) {
        flb_tls_spiffe_snapshot_destroy(tls->spiffe_snapshot);
    }

#if defined(FLB_SYSTEM_WINDOWS)
    if (tls->certstore_name) {
        flb_free(tls->certstore_name);
    }
    if (tls->client_thumbprints) {
        flb_free(tls->client_thumbprints);
    }
#endif

    pthread_mutex_destroy(&tls->reload_mutex);

    flb_free(tls);

    return 0;
}

int flb_tls_set_alpn(struct flb_tls *tls, const char *alpn)
{
    int ret;

    if (tls->ctx) {
        ret = tls->api->context_alpn_set(tls->ctx, alpn);
        if (ret != 0) {
            return ret;
        }

        if (tls_store_string(&tls->alpn, alpn) != 0) {
            return -1;
        }

        return ret;
    }

    return 0;
}

int flb_tls_set_verify_client(struct flb_tls *tls, int verify_client)
{
    if (!tls) {
        return -1;
    }

    tls->verify_client = verify_client;
#if defined(FLB_SYSTEM_WINDOWS) || defined(FLB_SYSTEM_MACOS)
    if (verify_client == FLB_TRUE && tls->ca_path == NULL && tls->ca_file == NULL &&
        tls->spiffe_fd_path == NULL) {
        tls->system_certificates_loaded = FLB_TRUE;
    }
#endif

    if (tls->ctx && tls->api->context_set_verify_client) {
        return tls->api->context_set_verify_client(tls->ctx, verify_client);
    }

    return 0;
}

int flb_tls_set_crl_file(struct flb_tls *tls, const char *crl_file)
{
    int ret;

    if (!tls) {
        return -1;
    }

    if (tls->ctx && tls->api->context_set_crl_file) {
        ret = tls->api->context_set_crl_file(tls->ctx, crl_file);
        if (ret != 0) {
            return ret;
        }

        if (tls_store_string(&tls->crl_file, crl_file) != 0) {
            return -1;
        }

        return ret;
    }

    return 0;
}

int flb_tls_set_verify_hostname(struct flb_tls *tls, int verify_hostname)
{
    if (!tls) {
        return -1;
    }

    tls->verify_hostname = !!verify_hostname;

    return 0;
}

#if defined(FLB_SYSTEM_WINDOWS)
int flb_tls_set_certstore_name(struct flb_tls *tls, const char *certstore_name)
{
    int ret;

    if (tls) {
        ret = tls->api->set_certstore_name(tls, certstore_name);
        if (ret != 0) {
            return ret;
        }

        if (tls_store_string(&tls->certstore_name, certstore_name) != 0) {
            return -1;
        }

        return ret;
    }

    return 0;
}

int flb_tls_set_use_enterprise_store(struct flb_tls *tls, int use_enterprise)
{
    int ret;

    if (tls) {
        ret = tls->api->set_use_enterprise_store(tls, use_enterprise);
        if (ret != 0) {
            return ret;
        }

        tls->use_enterprise_store = use_enterprise;

        return ret;
    }

    return 0;
}

int flb_tls_set_client_thumbprints(struct flb_tls *tls, const char *thumbprints) {
    int ret;

    if (tls && tls->api->set_client_thumbprints) {
        ret = tls->api->set_client_thumbprints(tls, thumbprints);
        if (ret != 0) {
            return ret;
        }

        if (tls_store_string(&tls->client_thumbprints, thumbprints) != 0) {
            return -1;
        }

        return ret;
    }
    return -1;
}
#endif

/* Wait without resetting the deadline after a TLS retry or an interrupted poll. */
static int tls_net_wait(struct flb_tls_session *session, int operation, time_t deadline)
{
    struct pollfd event;
    time_t remaining;
    int timeout;
    int ret;

    event.fd = session->connection->fd;
    event.events = operation == FLB_TLS_WANT_WRITE ? POLLOUT : POLLIN;

    while (1) {
        timeout = -1;
        if (deadline > 0) {
            remaining = deadline - time(NULL);
            if (remaining <= 0) {
                session->connection->net_error = ETIMEDOUT;
                return -1;
            }
            timeout = remaining > INT_MAX / 1000 ? INT_MAX : (int) remaining * 1000;
        }

        event.revents = 0;
        ret = flb_tls_poll(&event, 1, timeout);
        if (ret > 0) {
            return 0;
        }
        if (ret == 0) {
            session->connection->net_error = ETIMEDOUT;
            return -1;
        }
#ifdef FLB_SYSTEM_WINDOWS
        if (WSAGetLastError() != WSAEINTR) {
#else
        if (errno != EINTR) {
#endif
            return -1;
        }
    }
}

int flb_tls_net_read(struct flb_tls_session *session, void *buf, size_t len)
{
    time_t timeout_timestamp;
    struct flb_tls *tls;
    int ret;
    int bounded;

    tls = session->tls;
    bounded = session->connection->net->io_timeout > 0;
    timeout_timestamp = 0;

    if (bounded) {
        timeout_timestamp = time(NULL) + session->connection->net->io_timeout;
        /* A partial TLS record must not hide the deadline inside SSL_read. */
        if (flb_net_socket_nonblocking(session->connection->fd) != 0) {
            return -1;
        }
    }

    while (1) {
        if (bounded && time(NULL) >= timeout_timestamp) {
            session->connection->net_error = ETIMEDOUT;
            ret = -1;
            break;
        }

        ret = tls->api->net_read(session, buf, len);
        if (ret != FLB_TLS_WANT_READ && ret != FLB_TLS_WANT_WRITE) {
            if (ret == 0) {
                ret = -1;
            }
            break;
        }

        if (bounded && tls_net_wait(session, ret, timeout_timestamp) != 0) {
            ret = -1;
            break;
        }
    }

    if (bounded && flb_net_socket_blocking(session->connection->fd) != 0) {
        return -1;
    }

    return ret;
}

int flb_tls_net_read_async(struct flb_coro *co,
                           struct flb_tls_session *session,
                           void *buf, size_t len)
{
    int             event_restore_needed;
    struct mk_event event_backup;
    struct flb_tls *tls;
    int             ret;

    tls = session->tls;

    event_restore_needed = FLB_FALSE;

    io_tls_backup_event(session->connection, &event_backup);

 retry_read:
    ret = tls->api->net_read(session, buf, len);

    if (ret == FLB_TLS_WANT_READ) {
        event_restore_needed = FLB_TRUE;

        session->connection->coroutine = co;

        ret = io_tls_event_switch(session, MK_EVENT_READ);
        if (ret == -1) {
            goto read_finished;
        }

        flb_coro_yield(co, FLB_FALSE);

        if (session->connection->net_error != -1) {
            ret = -1;
            goto read_finished;
        }

        goto retry_read;
    }
    else if (ret == FLB_TLS_WANT_WRITE) {
        event_restore_needed = FLB_TRUE;

        session->connection->coroutine = co;

        ret = io_tls_event_switch(session, MK_EVENT_WRITE);
        if (ret == -1) {
            goto read_finished;
        }

        flb_coro_yield(co, FLB_FALSE);

        if (session->connection->net_error != -1) {
            ret = -1;
            goto read_finished;
        }

        goto retry_read;
    }
read_finished:
    /* We want this field to hold NULL at all times unless we are explicitly
     * waiting to be resumed.
     */
    session->connection->coroutine = NULL;

    if (ret <= 0) {
        ret = -1;
    }

    if (event_restore_needed) {
        /* If we enter here it means we registered this connection
         * in the event loop, in which case we need to unregister it
         * and restore the original registration if there was one.
         *
         * We do it conditionally because in those cases in which
         * send succeeds on the first try we don't touch the event
         * and it wouldn't make sense to unregister and register for
         * the same event.
         */

        if (io_tls_restore_event(session->connection, &event_backup) == -1) {
            ret = -1;
        }
    }

    return ret;
}

static uint64_t tls_monotonic_now_ms(void)
{
#ifdef FLB_SYSTEM_WINDOWS
    return (uint64_t) GetTickCount64();
#else
    struct timespec now;
    uint64_t seconds;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0) {
        return (uint64_t) time(NULL) * 1000;
    }

    seconds = (uint64_t) now.tv_sec;
    if (seconds > UINT64_MAX / 1000) {
        return UINT64_MAX;
    }

    return seconds * 1000 + (uint64_t) now.tv_nsec / 1000000;
#endif
}

static int tls_net_wait_ms(struct flb_tls_session *session, int operation,
                           uint64_t deadline_ms)
{
    struct pollfd event;
    uint64_t now_ms;
    uint64_t remaining_ms;
    int timeout;
    int ret;

    event.fd = session->connection->fd;
    event.events = operation == FLB_TLS_WANT_WRITE ? POLLOUT : POLLIN;

    while (1) {
        timeout = -1;
        if (deadline_ms > 0) {
            now_ms = tls_monotonic_now_ms();
            if (now_ms >= deadline_ms) {
                session->connection->net_error = ETIMEDOUT;
                return -1;
            }
            remaining_ms = deadline_ms - now_ms;
            timeout = remaining_ms > (uint64_t) INT_MAX ? INT_MAX : (int) remaining_ms;
        }

        event.revents = 0;
        ret = flb_tls_poll(&event, 1, timeout);
        if (ret > 0) {
            return 0;
        }
        if (ret == 0) {
            session->connection->net_error = ETIMEDOUT;
            return -1;
        }
#ifdef FLB_SYSTEM_WINDOWS
        if (WSAGetLastError() != WSAEINTR) {
#else
        if (errno != EINTR) {
#endif
            return -1;
        }
    }
}

static uint64_t tls_deadline_after_ms(uint64_t timeout_ms)
{
    uint64_t now_ms;

    now_ms = tls_monotonic_now_ms();
    if (now_ms > UINT64_MAX - timeout_ms) {
        return UINT64_MAX;
    }

    return now_ms + timeout_ms;
}

static uint64_t tls_openssl_bio_progress(BIO *bio, int is_write)
{
    SSL *wrapped_ssl;
    BIO *next;
    int depth;

    depth = 0;
    while (bio != NULL && depth < 8) {
        wrapped_ssl = NULL;
        if (BIO_method_type(bio) == BIO_TYPE_SSL &&
            BIO_get_ssl(bio, &wrapped_ssl) == 1 &&
            wrapped_ssl != NULL) {
            bio = is_write ? SSL_get_wbio(wrapped_ssl) : SSL_get_rbio(wrapped_ssl);
            depth++;
            continue;
        }

        next = BIO_next(bio);
        if (next == NULL) {
            return is_write ? (uint64_t) BIO_number_written(bio)
                            : (uint64_t) BIO_number_read(bio);
        }

        bio = next;
        depth++;
    }

    return 0;
}

static uint64_t tls_session_io_progress(struct flb_tls_session *session)
{
    uint64_t progress;
    struct tls_context *ctx;
    struct tls_session *backend_session;
    SSL *ssl;

    if (session == NULL || session->tls == NULL ||
        session->tls->api != &tls_openssl || session->ptr == NULL) {
        return 0;
    }

    backend_session = (struct tls_session *) session->ptr;
    ctx = backend_session->parent;
    if (ctx == NULL) {
        return 0;
    }

    pthread_mutex_lock(&ctx->mutex);
    progress = 0;
    ssl = backend_session->ssl;
    if (ssl != NULL) {
        progress = tls_openssl_bio_progress(SSL_get_wbio(ssl), FLB_TRUE) +
                   tls_openssl_bio_progress(SSL_get_rbio(ssl), FLB_FALSE);
    }
    pthread_mutex_unlock(&ctx->mutex);

    return progress;
}

#define FLB_TLS_SYNC_WRITE_CHUNK_SIZE 16384

int flb_tls_net_write(struct flb_tls_session *session,
                      const void *data, size_t len, size_t *out_len)
{
    int             bounded;
    int             ret;
    int             saved_errno;
    size_t          to_write;
    size_t          total;
    uint64_t        timeout_ms;
    uint64_t        deadline_ms;
    uint64_t        io_progress_before;
    uint64_t        io_progress_after;
    struct flb_tls *tls;

    total = 0;
    ret = 0;
    tls = session->tls;
    bounded = session->connection != NULL &&
              session->connection->net != NULL &&
              session->connection->net->io_timeout > 0;
    timeout_ms = 0;
    deadline_ms = 0;
    io_progress_before = 0;
    io_progress_after = 0;

    if (len == 0) {
        *out_len = 0;
        return 0;
    }

    if (bounded) {
        timeout_ms = (uint64_t) session->connection->net->io_timeout * 1000;
        deadline_ms = tls_deadline_after_ms(timeout_ms);
        /*
         * Drive bounded writes through nonblocking SSL_write and poll() so an
         * idle peer hits io_timeout instead of looping on FLB_TLS_WANT_WRITE.
         */
        if (flb_net_socket_nonblocking(session->connection->fd) != 0) {
            *out_len = 0;
            return -1;
        }
    }

    while (total < len) {
        if (bounded && tls_monotonic_now_ms() >= deadline_ms) {
            session->connection->net_error = ETIMEDOUT;
            ret = -1;
            break;
        }

        to_write = len - total;
        if (bounded && to_write > FLB_TLS_SYNC_WRITE_CHUNK_SIZE) {
            to_write = FLB_TLS_SYNC_WRITE_CHUNK_SIZE;
        }

        if (bounded) {
            io_progress_before = tls_session_io_progress(session);
        }

        ret = tls->api->net_write(session,
                                  (unsigned char *) data + total,
                                  to_write);

        if (ret == FLB_TLS_WANT_WRITE || ret == FLB_TLS_WANT_READ) {
            if (bounded) {
                io_progress_after = tls_session_io_progress(session);
                if (io_progress_after != io_progress_before) {
                    deadline_ms = tls_deadline_after_ms(timeout_ms);
                }
                if (tls_net_wait_ms(session, ret, deadline_ms) != 0) {
                    ret = -1;
                    break;
                }
            }
            continue;
        }
        else if (ret <= 0) {
            ret = -1;
            break;
        }

        /* Update counter and refresh the idle deadline on forward progress */
        total += ret;
        if (bounded) {
            deadline_ms = tls_deadline_after_ms(timeout_ms);
        }
    }

    if (bounded) {
        saved_errno = errno;
        if (flb_net_socket_blocking(session->connection->fd) != 0) {
            *out_len = total;
            return -1;
        }
        if (ret < 0 && session->connection->net_error == ETIMEDOUT) {
            errno = ETIMEDOUT;
        }
        else {
            errno = saved_errno;
        }
    }

    *out_len = total;

    if (ret < 0) {
        return -1;
    }

    if (total > INT_MAX) {
        return INT_MAX;
    }

    return (int) total;
}

int flb_tls_net_write_async(struct flb_coro *co,
                            struct flb_tls_session *session,
                            const void *data, size_t len, size_t *out_len)
{
    int             event_restore_needed;
    struct mk_event event_backup;
    size_t          total;
    int             ret;
    struct flb_tls *tls;

    total = 0;
    tls = session->tls;

    event_restore_needed = FLB_FALSE;

    io_tls_backup_event(session->connection, &event_backup);

retry_write:
    session->connection->coroutine = co;

    ret = tls->api->net_write(session,
                              (unsigned char *) data + total,
                              len - total);

    if (ret == FLB_TLS_WANT_WRITE) {
        event_restore_needed = FLB_TRUE;

        ret = io_tls_event_switch(session, MK_EVENT_WRITE);
        if (ret == -1) {
            session->connection->coroutine = NULL;
            *out_len = total;
            io_tls_restore_event(session->connection, &event_backup);
            return -1;
        }

        flb_coro_yield(co, FLB_FALSE);

        if (session->connection->net_error != -1) {
            session->connection->coroutine = NULL;
            *out_len = total;
            io_tls_restore_event(session->connection, &event_backup);
            return -1;
        }

        goto retry_write;
    }
    else if (ret == FLB_TLS_WANT_READ) {
        event_restore_needed = FLB_TRUE;

        ret = io_tls_event_switch(session, MK_EVENT_READ);
        if (ret == -1) {
            session->connection->coroutine = NULL;
            *out_len = total;
            io_tls_restore_event(session->connection, &event_backup);
            return -1;
        }

        flb_coro_yield(co, FLB_FALSE);

        if (session->connection->net_error != -1) {
            session->connection->coroutine = NULL;
            *out_len = total;
            io_tls_restore_event(session->connection, &event_backup);
            return -1;
        }

        goto retry_write;
    }
    else if (ret < 0) {
        /* We want this field to hold NULL at all times unless we are explicitly
         * waiting to be resumed.
         */

        session->connection->coroutine = NULL;
        *out_len = total;

        io_tls_restore_event(session->connection, &event_backup);

        return -1;
    }

    /* Update counter and check if we need to continue writing */
    total += ret;

    if (total < len) {
        event_restore_needed = FLB_TRUE;

        ret = io_tls_event_switch(session, MK_EVENT_WRITE);
        if (ret == -1) {
            session->connection->coroutine = NULL;
            *out_len = total;
            io_tls_restore_event(session->connection, &event_backup);
            return -1;
        }

        flb_coro_yield(co, FLB_FALSE);

        if (session->connection->net_error != -1) {
            session->connection->coroutine = NULL;
            *out_len = total;
            io_tls_restore_event(session->connection, &event_backup);
            return -1;
        }

        goto retry_write;
    }

    /* We want this field to hold NULL at all times unless we are explicitly
     * waiting to be resumed.
     */

    session->connection->coroutine = NULL;

    *out_len = total;

    if (event_restore_needed) {
        /* If we enter here it means we registered this connection
         * in the event loop, in which case we need to unregister it
         * and restore the original registration if there was one.
         *
         * We do it conditionally because in those cases in which
         * send succeeds on the first try we don't touch the event
         * and it wouldn't make sense to unregister and register for
         * the same event.
         */

        if (io_tls_restore_event(session->connection, &event_backup) == -1) {
            return -1;
        }
    }

    return total;
}

int flb_tls_client_session_create(struct flb_tls *tls,
                                  struct flb_connection *u_conn,
                                  struct flb_coro *co)
{
    return flb_tls_session_create(tls, u_conn, co);
}

int flb_tls_server_session_create(struct flb_tls *tls,
                                  struct flb_connection *connection,
                                  struct flb_coro *co)
{
    return flb_tls_session_create(tls, connection, co);
}

/* Create a TLS session (server) */
int flb_tls_session_create(struct flb_tls *tls,
                           struct flb_connection *connection,
                           struct flb_coro *co)
{
    int                     event_restore_needed;
    struct mk_event         event_backup;
    struct flb_tls_session *session;
    int                     result;
    char                   *vhost;
    int                     flag;
    int                     restore_blocking;

    result = flb_tls_reload_if_needed(tls);
#ifdef FLB_SYSTEM_WINDOWS
    if (result < 0 && tls->system_certificates_loaded && !tls->ca_file && !tls->ca_path) {
        return -1;
    }
#endif

    if (tls_spiffe_is_redacted(tls) == FLB_TRUE) {
        /* The SPIFFE credential was redacted: it must not be used anymore */
        return -1;
    }

    session = flb_calloc(1, sizeof(struct flb_tls_session));

    if (session == NULL) {
        return -1;
    }

    vhost = NULL;

    if (connection->type == FLB_UPSTREAM_CONNECTION) {
        if (tls->vhost != NULL) {
            /*
             * An explicit vhost in the TLS context takes priority. This
             * covers the HTTPS proxy case where the proxy TLS context has
             * its own vhost (= tcp_host) and must not fall through to
             * proxied_host which belongs to the inner destination.
             * Leave vhost as NULL so net_handshake() picks up tls->vhost.
             */
        }
        else if (connection->upstream->proxied_host != NULL) {
            vhost = flb_rtrim(connection->upstream->proxied_host, '.');
        }
        else {
            vhost = flb_rtrim(connection->upstream->tcp_host, '.');
        }
    }

    /* Create TLS session */
    session->ptr = tls->api->session_create(tls, connection->fd);

    if (session->ptr == NULL) {
        flb_error("[tls] could not create TLS session for %s",
                  flb_connection_get_remote_address(connection));

        if (vhost != NULL) {
            flb_free(vhost);
        }

        flb_free(session);

        return -1;
    }

    /*
     * If an existing TLS session is already active on this connection
     * (e.g. the proxy TLS session for an HTTPS proxy), chain the new
     * session's I/O through it.  The inner (destination) TLS handshake
     * data must travel inside the outer (proxy) TLS tunnel rather than
     * going directly to the raw socket.
     */
    if (connection->tls_session != NULL &&
        tls->api->session_set_outer != NULL) {
        result = tls->api->session_set_outer(session->ptr,
                                             connection->tls_session->ptr);
        if (result != 0) {
            flb_error("[tls] failed to chain TLS session over proxy tunnel for %s",
                      flb_connection_get_remote_address(connection));

            if (vhost != NULL) {
                flb_free(vhost);
            }

            tls->api->session_destroy(session->ptr);
            flb_free(session);
            return -1;
        }

        /*
         * The outer backend session ptr is now owned by the inner session
         * (via outer_session).  Release the outer flb_tls_session wrapper
         * without going through flb_tls_session_destroy, which would free
         * the backend ptr we just transferred.
         */
        flb_free(connection->tls_session);
        connection->tls_session = NULL;
    }

    session->tls = tls;
    session->connection = connection;

    result = 0;

    event_restore_needed = FLB_FALSE;

    io_tls_backup_event(session->connection, &event_backup);

    restore_blocking = connection->type == FLB_UPSTREAM_CONNECTION &&
                       !flb_upstream_is_async(connection->upstream);
    if (restore_blocking && flb_net_socket_nonblocking(connection->fd) != 0) {
        result = -1;
        goto cleanup;
    }

 retry_handshake:
    result = tls->api->net_handshake(tls, vhost, session->ptr);

    if (result != 0) {
        if (result != FLB_TLS_WANT_READ && result != FLB_TLS_WANT_WRITE) {
            result = -1;

            goto cleanup;
        }

        flag = 0;

        if (result == FLB_TLS_WANT_WRITE) {
            flag = MK_EVENT_WRITE;
        }
        else if (result == FLB_TLS_WANT_READ) {
            flag = MK_EVENT_READ;
        }

        /*
         * If there are no coroutine thread context (th == NULL) it means this
         * TLS handshake is happening from synchronous code. Wait for socket
         * readiness without blocking inside the TLS backend.
         *
         * In the other case for an async socket 'th' is NOT NULL so the code
         * is under a coroutine context and it can yield.
         */
        if (co == NULL || !flb_upstream_is_async(connection->upstream)) {
            flb_trace("[io_tls] server handshake connection #%i in process to %s",
                      connection->fd,
                      flb_connection_get_remote_address(connection));

            result = tls_net_wait(session, result, connection->ts_connect_timeout);
            if (result != 0) {
                if (connection->net_error == ETIMEDOUT) {
                    flb_error("[io_tls] handshake connection #%i to %s timed out after "
                              "%i seconds", connection->fd,
                              flb_connection_get_remote_address(connection),
                              connection->net->connect_timeout);
                }

                result = -1;

                goto cleanup;
            }

            goto retry_handshake;
        }

        event_restore_needed = FLB_TRUE;

        /*
         * FIXME: if we need multiple reads we are invoking the same
         * system call multiple times.
         */

        result = mk_event_add(connection->evl,
                              connection->fd,
                              FLB_ENGINE_EV_THREAD,
                              flag,
                              &connection->event);

        connection->event.priority = FLB_ENGINE_PRIORITY_CONNECT;

        if (result == -1) {
            goto cleanup;
        }

        connection->coroutine = co;

        flb_coro_yield(co, FLB_FALSE);

        /* We want this field to hold NULL at all times unless we are explicitly
         * waiting to be resumed.
         */

        connection->coroutine = NULL;

        /* This check's purpose is to abort when a timeout is detected.
         */
        if (connection->net_error == -1) {
            goto retry_handshake;
        }
        else {
            result = -1;
        }
    }

cleanup:
    if (restore_blocking && flb_net_socket_blocking(connection->fd) != 0) {
        result = -1;
    }

    if (event_restore_needed) {
        /* If we enter here it means we registered this connection
         * in the event loop, in which case we need to unregister it
         * and restore the original registration if there was one.
         *
         * We do it conditionally because in those cases in which
         * send succeeds on the first try we don't touch the event
         * and it wouldn't make sense to unregister and register for
         * the same event.
         */

        if (io_tls_restore_event(session->connection, &event_backup) == -1 &&
            result == 0) {
            result = -1;
        }
    }

    if (result != 0) {
        flb_tls_session_destroy(session);
    }
    else {
        connection->tls_session = session;
    }

    if (vhost != NULL) {
        flb_free(vhost);
    }

    return result;
}

const char *flb_tls_session_get_alpn(struct flb_tls_session *session)
{
    if (session->ptr != NULL) {
        return session->tls->api->session_alpn_get(session);
    }

    return NULL;
}

int flb_tls_session_destroy(struct flb_tls_session *session)
{
    int ret;

    session->connection->tls_session = NULL;

    if (session->ptr != NULL) {
        ret = session->tls->api->session_destroy(session->ptr);

        if (ret == -1) {
            return -1;
        }

        flb_free(session);
    }

    return 0;
}

/*
 * Return the number of decrypted bytes buffered by the session that the
 * caller has not read yet, or zero when there are none. The socket does not
 * report a read event for this data.
 */
int flb_tls_session_pending(struct flb_tls_session *session)
{
    int ret;

    if (session == NULL || session->tls == NULL || session->ptr == NULL ||
        session->tls->api->net_pending == NULL) {
        return 0;
    }

    ret = session->tls->api->net_pending(session);
    if (ret < 0) {
        return 0;
    }

    return ret;
}

int flb_tls_session_invalidate(struct flb_tls_session *session)
{
    if (session == NULL || session->tls == NULL) {
        return -1;
    }

    if (session->ptr != NULL && session->tls->api->session_invalidate != NULL) {
        session->tls->api->session_invalidate(session->ptr);
    }

    return 0;
}
