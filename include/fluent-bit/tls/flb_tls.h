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

#ifndef FLB_TLS_H
#define FLB_TLS_H

#ifdef FLB_HAVE_TLS

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_coro.h>
#include <fluent-bit/flb_pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define FLB_TLS_ALPN_MAX_LENGTH 16

#define FLB_TLS_CLIENT   "Fluent Bit"

/* TLS backend return status on read/write */
#define FLB_TLS_WANT_READ   -0x7e4
#define FLB_TLS_WANT_WRITE  -0x7e6

/* Cert Flags */
#define FLB_TLS_CA_ROOT          1
#define FLB_TLS_CERT             2
#define FLB_TLS_PRIV_KEY         4

#define FLB_TLS_UNKNOWN_CONNECTION    0
#define FLB_TLS_UPSTREAM_CONNECTION   1
#define FLB_TLS_DOWNSTREAM_CONNECTION 2

#define FLB_TLS_CLIENT_MODE 0
#define FLB_TLS_SERVER_MODE 1
#define FLB_TLS_CLIENT_MODE_DGRAM 2
#define FLB_TLS_SERVER_MODE_DGRAM 3

struct flb_tls;
struct flb_connection;
struct flb_tls_spiffe_snapshot;

struct flb_tls_file_status {
    int exists;
    uint64_t size;
    uint64_t device;
    uint64_t inode;
    uint64_t mtime;
    uint64_t mtime_nsec;
    uint64_t ctime;
    uint64_t ctime_nsec;
};

struct flb_tls_session {
    /* opaque data type for backend session context */
    void                  *ptr;
    struct flb_tls        *tls;
    struct flb_connection *connection;
};

/*
 * Structure to connect a backend API library: every backend provided by
 * mbedtls.c or openssl.c use this structure to register it self.
 */
struct flb_tls_backend {
    /* library backend name */
    char *name;

    /* create backend context */
    void *(*context_create) (int, int, int,
                             const char *, const char *,
                             const char *, const char *,
                             const char *, const char *);

    /* reload backend context */
    int (*context_reload) (struct flb_tls *);

    /* destroy backend context */
    void (*context_destroy) (void *);

    /* Additional settings */
    int (*context_alpn_set) (void *, const char *);
    int (*context_set_verify_client) (void *, int);
    int (*context_set_crl_file) (void *, const char *);

    /* TLS Protocol version */
    int (*set_minmax_proto) (struct flb_tls *tls, const char *, const char *);
    /* TLS Ciphers */
    int (*set_ciphers) (struct flb_tls *tls, const char *);

    /* Session management */
    void *(*session_create) (struct flb_tls *, int);
    void (*session_invalidate) (void *);
    int (*session_destroy) (void *);
    const char *(*session_alpn_get) (void *);
    /*
     * Chain an inner TLS session's I/O through an outer TLS session.
     * Used for TLS-in-TLS when connecting through an HTTPS proxy: after
     * HTTP CONNECT is established over the proxy TLS, the destination TLS
     * handshake data must be sent through (and encrypted by) the proxy TLS.
     * Optional: may be NULL if the backend does not support it.
     */
    int (*session_set_outer) (void *inner, void *outer);

    /* I/O */
    int (*net_read) (struct flb_tls_session *, void *, size_t);
    int (*net_write) (struct flb_tls_session *, const void *data,
                      size_t len);
    int (*net_handshake) (struct flb_tls *, char *, void *);
    /* Decrypted bytes buffered by the session and not read yet (optional) */
    int (*net_pending) (struct flb_tls_session *);

#if defined(FLB_SYSTEM_WINDOWS)
    int (*set_certstore_name)(struct flb_tls *tls, const char *certstore_name);
    int (*set_use_enterprise_store)(struct flb_tls *tls, int use_enterprise);
    int (*set_client_thumbprints)(struct flb_tls *tls, const char *thumbprints);
#endif
};

/* Main TLS context */
struct flb_tls {
    int verify;                       /* FLB_TRUE | FLB_FALSE      */
    int verify_client;                /* Verify client certificate */
    int debug;                        /* Debug level               */
    char *vhost;                      /* Virtual hostname for SNI  */
    char *ca_path;                    /* Path to certificates      */
    char *ca_file;                    /* CA root cert              */
    char *crt_file;                   /* Certificate               */
    char *key_file;                   /* Cert Key                  */
    char *key_passwd;                 /* Cert Key Password         */
    char *crl_file;                   /* Certificate revocation list */
    char *alpn;                       /* ALPN protocol list        */
    char *min_version;                /* Minimum TLS version       */
    char *max_version;                /* Maximum TLS version       */
    char *ciphers;                    /* TLS ciphers               */
    struct flb_tls_file_status ca_path_status;
    struct flb_tls_file_status ca_file_status;
    struct flb_tls_file_status crt_file_status;
    struct flb_tls_file_status key_file_status;
    int mode;                         /* Client or Server          */
    int verify_hostname;              /* Verify hostname           */
    int system_certificates_loaded;    /* System certs loaded       */

    /* SPIFFE Filesystem Delivery */
    char *spiffe_fd_path;             /* SPIFFE credential folder  */
    char *spiffe_allowed_ids;         /* Allowed peer SPIFFE IDs   */
    char *spiffe_allowed_id_prefixes; /* Allowed peer ID prefixes  */
    struct flb_tls_spiffe_snapshot *spiffe_snapshot; /* loaded folder content */
    int spiffe_redacted;              /* Credential was redacted   */
    int spiffe_refresh_interval;      /* Seconds between checks    */
    time_t spiffe_last_check;         /* Last folder check         */
#if defined(FLB_SYSTEM_WINDOWS)
    char *certstore_name;             /* Windows CertStore Name    */
    int use_enterprise_store;         /* Use Enterprise store or not */
    char *client_thumbprints;         /* Allowed client thumbprints */
#endif

    /* Bakend library for TLS */
    void *ctx;                        /* TLS context created */
    struct flb_tls_backend *api;      /* backend API */
    pthread_mutex_t reload_mutex;     /* protects reload state */
};

int flb_tls_init();

struct flb_tls *flb_tls_create(int mode,
                               int verify,
                               int debug,
                               const char *vhost,
                               const char *ca_path,
                               const char *ca_file, const char *crt_file,
                               const char *key_file, const char *key_passwd);

/*
 * Create a TLS context which takes its certificate, private key and trust
 * bundles from a SPIFFE Filesystem Delivery credential folder.
 */
struct flb_tls *flb_tls_create_spiffe(int mode,
                                      int verify,
                                      int debug,
                                      const char *vhost,
                                      const char *spiffe_fd_path);

/* Comma separated list of SPIFFE IDs the peer certificate must match */
int flb_tls_set_spiffe_allowed_ids(struct flb_tls *tls, const char *ids);

/*
 * Comma separated list of SPIFFE ID prefixes: the peer is also accepted if
 * its SPIFFE ID is one of them followed by more path segments.
 */
int flb_tls_set_spiffe_allowed_id_prefixes(struct flb_tls *tls,
                                           const char *prefixes);

int flb_tls_destroy(struct flb_tls *tls);

int flb_tls_reload_if_needed(struct flb_tls *tls);

int flb_tls_set_alpn(struct flb_tls *tls, const char *alpn);
int flb_tls_set_verify_client(struct flb_tls *tls, int verify_client);
int flb_tls_set_crl_file(struct flb_tls *tls, const char *crl_file);

int flb_tls_set_verify_hostname(struct flb_tls *tls, int verify_hostname);
#if defined(FLB_SYSTEM_WINDOWS)
int flb_tls_set_certstore_name(struct flb_tls *tls, const char *certstore_name);
int flb_tls_set_use_enterprise_store(struct flb_tls *tls, int use_enterprise);
int flb_tls_set_client_thumbprints(struct flb_tls *tls, const char *thumbprints);
#endif

int flb_tls_load_system_certificates(struct flb_tls *tls);
int flb_tls_set_minmax_proto(struct flb_tls *tls,
                             const char *min_version, const char *max_version);
int flb_tls_set_ciphers(struct flb_tls *tls, const char *ciphers);

struct mk_list *flb_tls_get_config_map(struct flb_config *config);

int flb_tls_session_destroy(struct flb_tls_session *session);
int flb_tls_session_invalidate(struct flb_tls_session *session);

int flb_tls_session_create(struct flb_tls *tls,
                           struct flb_connection *connection,
                           struct flb_coro *co);

const char *flb_tls_session_get_alpn(struct flb_tls_session *session);

int flb_tls_session_pending(struct flb_tls_session *session);

int flb_tls_net_read(struct flb_tls_session *session,
                     void *buf,
                     size_t len);

int flb_tls_net_read_async(struct flb_coro *th,
                           struct flb_tls_session *session,
                           void *buf, size_t len);

int flb_tls_net_write(struct flb_tls_session *session,
                      const void *data, size_t len, size_t *out_len);

int flb_tls_net_write_async(struct flb_coro *th,
                            struct flb_tls_session *session,
                            const void *data, size_t len, size_t *out_len);


#endif
#endif
