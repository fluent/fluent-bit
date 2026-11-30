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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_str.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/tls/flb_tls.h>
#include <fluent-bit/tls/flb_tls_info.h>
#include <fluent-bit/tls/flb_tls_spiffe.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>

#ifdef FLB_SYSTEM_MACOS
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <unistd.h>
#endif

#ifdef FLB_SYSTEM_WINDOWS
    #define strtok_r(str, delimiter, context) \
            strtok_s(str, delimiter, context)
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <wincrypt.h>
    #ifndef CERT_FIND_SHA256_HASH
        /* Older SDKs may not define this */
        #define CERT_FIND_SHA256_HASH  0x0001000d
    #endif
#else
    #include <arpa/inet.h>
#endif

/*
 * OPENSSL_VERSION_NUMBER has the following semantics
 *
 *     0x010100000L   M = major  F = fix    S = status
 *       MMNNFFPPS    N = minor  P = patch
 */
#define OPENSSL_1_1_0 0x010100000L

#ifdef _MSC_VER
#define WINDOWS_ROOT_LOOKUP_INTERVAL_MS 60000
#endif

/* OpenSSL library context */
struct tls_context {
    int debug_level;
    SSL_CTX *ctx;
    int mode;
    char *alpn;
#if defined(FLB_SYSTEM_WINDOWS)
    HANDLE root_worker;
    ULONGLONG next_root_lookup;
    int auto_root_update;
    char *certstore_name;
    int use_enterprise_store;
    CRYPT_HASH_BLOB *allowed_thumbprints;
    size_t allowed_thumbprints_count;
#endif
    pthread_mutex_t mutex;
};

struct tls_session {
    SSL *ssl;
    int fd;
    char alpn[FLB_TLS_ALPN_MAX_LENGTH];
    int continuation_flag;
    struct tls_context *parent;    /* parent struct tls_context ref */
    struct tls_session *outer_session; /* outer TLS session for TLS-in-TLS (HTTPS proxy) */
};

static int host_is_ip_literal(const char *hostname, char *normalized, size_t normalized_size)
{
    char buffer[256];
    size_t hostname_len;
    size_t lookup_len;
    const char *lookup;
    const char *bracket_end;
    const char *zone_id;
    struct in_addr addr4;
    struct in6_addr addr6;
    int ret;

    if (hostname == NULL || hostname[0] == '\0') {
        return FLB_FALSE;
    }

    ret = FLB_FALSE;
    lookup = hostname;
    hostname_len = strlen(hostname);

    if (hostname[0] == '[') {
        bracket_end = strchr(hostname + 1, ']');
        if (bracket_end == NULL) {
            return FLB_FALSE;
        }

        lookup = hostname + 1;
        lookup_len = bracket_end - lookup;
    }
    else {
        lookup_len = hostname_len;
    }

    zone_id = memchr(lookup, '%', lookup_len);
    if (zone_id != NULL) {
        lookup_len = zone_id - lookup;
    }

    if (lookup_len == 0 || lookup_len >= sizeof(buffer)) {
        return FLB_FALSE;
    }

    memcpy(buffer, lookup, lookup_len);
    buffer[lookup_len] = '\0';

    if (inet_pton(AF_INET, buffer, &addr4) == 1) {
        ret = FLB_TRUE;
    }

    if (inet_pton(AF_INET6, buffer, &addr6) == 1) {
        ret = FLB_TRUE;
    }

    if (ret != FLB_TRUE) {
        return FLB_FALSE;
    }

    if (normalized != NULL) {
        if (normalized_size <= lookup_len) {
            return FLB_FALSE;
        }

        memcpy(normalized, buffer, lookup_len + 1);
    }

    return FLB_TRUE;
}

static void setup_sni(struct tls_session *session, const char *hostname)
{
    if (host_is_ip_literal(hostname, NULL, 0) == FLB_TRUE) {
        return;
    }

    SSL_set_tlsext_host_name(session->ssl, hostname);
}

static int tls_init(void)
{
/*
 * Explicit initialization is needed for older versions of
 * OpenSSL (before v1.1.0).
 *
 * https://wiki.openssl.org/index.php/Library_Initialization
 */
#if OPENSSL_VERSION_NUMBER < OPENSSL_1_1_0
    OPENSSL_add_all_algorithms_noconf();
    SSL_load_error_strings();
    SSL_library_init();
#endif

    return 0;
}

static void tls_info_callback(const SSL *s, int where, int ret)
{
    int w;
    int fd;
    const char *str;

    fd = SSL_get_fd(s);
    w = where & ~SSL_ST_MASK;
    if (w & SSL_ST_CONNECT) {
        str = "SSL_connect";
    }
    else if (w & SSL_ST_ACCEPT) {
        str = "SSL_accept";
    }
    else {
        str = "undefined";
    }

    if (where & SSL_CB_LOOP) {
        flb_debug("[tls] connection #%i %s: %s",
                  fd, str, SSL_state_string_long(s));
    }
    else if (where & SSL_CB_ALERT) {
        str = (where & SSL_CB_READ) ? "read" : "write";
        flb_debug("[tls] connection #%i SSL3 alert %s:%s:%s",
                  fd, str,
                  SSL_alert_type_string_long(ret),
                  SSL_alert_desc_string_long(ret));
    }
    else if (where & SSL_CB_EXIT) {
        if (ret == 0) {
            flb_error("[tls] connection #%i %s: failed in %s",
                      fd, str, SSL_state_string_long(s));
        }
        else if (ret < 0) {
            ret = SSL_get_error(s, ret);
            if (ret == SSL_ERROR_WANT_WRITE) {
                flb_debug("[tls] connection #%i WANT_WRITE", fd);
            }
            else if (ret == SSL_ERROR_WANT_READ) {
                flb_debug("[tls] connection #%i WANT_READ", fd);
            }
            else {
                flb_error("[tls] connection #%i %s: error in %s",
                          fd, str, SSL_state_string_long(s));
            }
        }
    }
}

static void tls_context_destroy(void *ctx_backend)
{
    struct tls_context *ctx = ctx_backend;

    pthread_mutex_lock(&ctx->mutex);

    SSL_CTX_free(ctx->ctx);

    if (ctx->alpn != NULL) {
        flb_free(ctx->alpn);

        ctx->alpn = NULL;
    }

#if defined(FLB_SYSTEM_WINDOWS)
    if (ctx->root_worker != NULL) {
        WaitForSingleObject(ctx->root_worker, INFINITE);
        CloseHandle(ctx->root_worker);
    }
    if (ctx->certstore_name != NULL) {
        flb_free(ctx->certstore_name);

        ctx->certstore_name = NULL;
    }
    if (ctx->allowed_thumbprints) {
        /* We allocated each blob->pbData; free them too */
        for (size_t i = 0; i < ctx->allowed_thumbprints_count; i++) {
            if (ctx->allowed_thumbprints[i].pbData) {
                flb_free(ctx->allowed_thumbprints[i].pbData);
            }
        }
        flb_free(ctx->allowed_thumbprints);
        ctx->allowed_thumbprints = NULL;
        ctx->allowed_thumbprints_count = 0;
    }
#endif

    pthread_mutex_unlock(&ctx->mutex);

    flb_free(ctx);
}

static int tls_context_server_alpn_select_callback(SSL *ssl,
                                                   const unsigned char **out,
                                                   unsigned char *outlen,
                                                   const unsigned char *in,
                                                   unsigned int inlen,
                                                   void *arg)
{
    int                 result;
    struct tls_context *ctx;

    ctx = (struct tls_context *) arg;

    result = SSL_TLSEXT_ERR_NOACK;

    if (ctx->alpn != NULL) {
        result = SSL_select_next_proto((unsigned char **) out,
                                       outlen,
                                       (const unsigned char *) &ctx->alpn[1],
                                       (unsigned int) ctx->alpn[0],
                                       in,
                                       inlen);

        if (result == OPENSSL_NPN_NEGOTIATED) {
            result = SSL_TLSEXT_ERR_OK;
        }
        else if (result == OPENSSL_NPN_NO_OVERLAP) {
            result = SSL_TLSEXT_ERR_ALERT_FATAL;
        }
    }

    return result;
}

int tls_context_alpn_set(void *ctx_backend, const char *alpn)
{
    size_t              wire_format_alpn_index;
    size_t              wire_format_alpn_length;
    size_t              alpn_token_length;
    unsigned int        active_alpn_length;
    char               *active_alpn;
    char               *alpn_token_context;
    char               *alpn_working_copy;
    char               *new_alpn;
    char               *wire_format_alpn;
    char               *alpn_token;
    int                 result;
    struct tls_context *ctx;

    ctx = (struct tls_context *) ctx_backend;

    result = 0;
    new_alpn = NULL;

    if (alpn != NULL) {
        wire_format_alpn = flb_calloc(strlen(alpn) + 3,
                                      sizeof(char));

        if (wire_format_alpn == NULL) {
            return -1;
        }

        alpn_working_copy = strdup(alpn);

        if (alpn_working_copy == NULL) {
            flb_free(wire_format_alpn);

            return -1;
        }

        wire_format_alpn_index = 1;
        alpn_token_context = NULL;

        alpn_token = strtok_r(alpn_working_copy,
                              ",",
                              &alpn_token_context);

        while (alpn_token != NULL) {
            alpn_token_length = strlen(alpn_token);
            wire_format_alpn_length = wire_format_alpn_index - 1;

            if (alpn_token_length > 255) {
                flb_error("[tls] error: alpn token length exceeds 255 bytes");

                free(alpn_working_copy);
                flb_free(wire_format_alpn);
                return -1;
            }

            if (wire_format_alpn_length + alpn_token_length + 1 > 255) {
                flb_error("[tls] error: alpn wire format length exceeds "
                          "255 bytes");

                free(alpn_working_copy);
                flb_free(wire_format_alpn);
                return -1;
            }

            wire_format_alpn[wire_format_alpn_index] = \
                (char) alpn_token_length;

            memcpy(&wire_format_alpn[wire_format_alpn_index + 1],
                   alpn_token,
                   alpn_token_length);

            wire_format_alpn_index += alpn_token_length + 1;

            alpn_token = strtok_r(NULL,
                                  ",",
                                  &alpn_token_context);
        }

        if (wire_format_alpn_index > 1) {
            if (wire_format_alpn_index - 1 > 255) {
                flb_error("[tls] error: alpn wire format length exceeds "
                          "255 bytes");

                free(alpn_working_copy);
                flb_free(wire_format_alpn);
                return -1;
            }

            wire_format_alpn[0] = (char) (wire_format_alpn_index - 1);
            new_alpn = wire_format_alpn;
        }
        else {
            flb_free(wire_format_alpn);
        }

        free(alpn_working_copy);
    }

    active_alpn = ctx->alpn;

    if (alpn != NULL) {
        active_alpn = new_alpn;
    }

    if (ctx->mode == FLB_TLS_SERVER_MODE) {
        SSL_CTX_set_alpn_select_cb(
            ctx->ctx,
            tls_context_server_alpn_select_callback,
            ctx);
    }
    else {
        if (active_alpn == NULL) {
            result = -1;
        }
        else {
            active_alpn_length =
                (unsigned int) ((const unsigned char *) active_alpn)[0];

            if (SSL_CTX_set_alpn_protos(
                     ctx->ctx,
                     (const unsigned char *) &active_alpn[1],
                     active_alpn_length) != 0) {
                result = -1;
            }
        }
    }

    if (result == 0 && alpn != NULL) {
        if (ctx->alpn != NULL) {
            flb_free(ctx->alpn);
        }

        ctx->alpn = new_alpn;
        new_alpn = NULL;
    }

    if (new_alpn != NULL) {
        flb_free(new_alpn);
    }

    return result;
}

static int tls_context_set_verify_client(void *ctx_backend, int verify_client)
{
    struct tls_context *ctx = ctx_backend;
    int mode;

    if (ctx->mode == FLB_TLS_SERVER_MODE && verify_client == FLB_TRUE) {
        mode = SSL_CTX_get_verify_mode(ctx->ctx);

        /*
         * SSL_VERIFY_FAIL_IF_NO_PEER_CERT is only honored together with
         * SSL_VERIFY_PEER: without it the server never sends a certificate
         * request, so a context created with 'tls.verify off' would silently
         * accept any client. An explicit 'tls.verify_client_cert on' always
         * requires and verifies the client certificate.
         */
        if ((mode & SSL_VERIFY_PEER) == 0) {
            flb_warn("[tls] 'tls.verify_client_cert' is enabled, client "
                     "certificates will be required and verified even "
                     "though 'tls.verify' is off");
        }

        mode |= SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        SSL_CTX_set_verify(ctx->ctx, mode, NULL);
    }

    return 0;
}

static int tls_context_set_crl_file(void *ctx_backend, const char *crl_file)
{
    struct tls_context *ctx = ctx_backend;
    X509_STORE *store;
    X509_CRL *crl;
    BIO *bio;
    char err_buf[256];
    int loaded = 0;

    if (crl_file == NULL) {
        return 0;
    }

    pthread_mutex_lock(&ctx->mutex);

    store = SSL_CTX_get_cert_store(ctx->ctx);
    if (store == NULL) {
        flb_error("[tls] could not retrieve certificate store for CRL");
        pthread_mutex_unlock(&ctx->mutex);
        return -1;
    }

    bio = BIO_new_file(crl_file, "r");
    if (bio == NULL) {
        ERR_error_string_n(ERR_get_error(), err_buf, sizeof(err_buf) - 1);
        flb_error("[tls] crl_file '%s': %s", crl_file, err_buf);
        pthread_mutex_unlock(&ctx->mutex);
        return -1;
    }

    while ((crl = PEM_read_bio_X509_CRL(bio, NULL, NULL, NULL)) != NULL) {
        if (X509_STORE_add_crl(store, crl) != 1) {
            ERR_error_string_n(ERR_get_error(), err_buf, sizeof(err_buf) - 1);
            flb_warn("[tls] could not add CRL from '%s': %s", crl_file, err_buf);
        }
        else {
            loaded++;
        }
        X509_CRL_free(crl);
    }
    BIO_free(bio);

    /* PEM_read_bio_X509_CRL leaves a benign EOF error on the stack */
    ERR_clear_error();

    if (loaded == 0) {
        flb_error("[tls] no CRL entries loaded from '%s'", crl_file);
        pthread_mutex_unlock(&ctx->mutex);
        return -1;
    }

    if (X509_STORE_set_flags(store,
                             X509_V_FLAG_CRL_CHECK |
                             X509_V_FLAG_CRL_CHECK_ALL) != 1) {
        ERR_error_string_n(ERR_get_error(), err_buf, sizeof(err_buf) - 1);
        flb_error("[tls] could not enable CRL checking for '%s': %s",
                  crl_file, err_buf);
        pthread_mutex_unlock(&ctx->mutex);
        return -1;
    }

    pthread_mutex_unlock(&ctx->mutex);

    flb_debug("[tls] loaded %i CRL entrie(s) from '%s'", loaded, crl_file);

    return 0;
}

#ifdef _MSC_VER
/* Parse certstore_name prefix like
 *
 *   "My"                        -> no prefix, leave location untouched
 *   "CurrentUser\\My"           -> CERT_SYSTEM_STORE_CURRENT_USER, "My"
 *   "HKCU\\My"                  -> CERT_SYSTEM_STORE_CURRENT_USER, "My"
 *   "LocalMachine\\My"          -> CERT_SYSTEM_STORE_LOCAL_MACHINE, "My"
 *   "HKLM\\My"                  -> CERT_SYSTEM_STORE_LOCAL_MACHINE, "My"
 *   "LocalMachineEnterprise\\My"-> CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE, "My"
 *   "HKLME\\My"                 -> CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE, "My"
 *
 * Also accepts '/' as separator.
 *
 * If no known prefix is found, *store_name_out is left as-is and *location_flags
 * is not modified (so legacy behavior is preserved).
 */
static int windows_resolve_certstore_location(const char *configured_name,
                                              DWORD *location_flags,
                                              const char **store_name_out)
{
    const char *name;
    const char *sep;
    size_t prefix_len;
    char prefix_buf[32];
    size_t i;
    size_t len = 0;
    char c;

    if (!configured_name || !*configured_name) {
        return FLB_FALSE;
    }

    name = configured_name;
    len = strlen(name);

    /* Optional "Cert:\" prefix (PowerShell style) */
    if (len >= 6 &&
        strncasecmp(name, "cert:", 5) == 0 &&
        (name[5] == '\\' || name[5] == '/')) {
        name += 6;
    }

    /* Find first '\' or '/' separator */
    sep = name;
    while (*sep != '\0' && *sep != '\\' && *sep != '/') {
        sep++;
    }

    if (*sep == '\0') {
        /* No prefix, only store name (e.g. "My" or "Root")
         * -> keep legacy behavior (location_flags unchanged).
         */
        *store_name_out = name;

        return FLB_FALSE;
    }

    /* Copy and lowercase prefix into buffer */
    prefix_len = (size_t)(sep - name);
    if (prefix_len >= sizeof(prefix_buf)) {
        prefix_len = sizeof(prefix_buf) - 1;
    }

    for (i = 0; i < prefix_len; i++) {
        c = (char) name[i];

        if (c >= 'A' && c <= 'Z') {
            c = (char) (c - 'A' + 'a');
        }
        prefix_buf[i] = c;
    }
    prefix_buf[prefix_len] = '\0';

    /* Default: keep *location_flags as-is */
    if (strcmp(prefix_buf, "currentuser") == 0 ||
        strcmp(prefix_buf, "hkcu") == 0) {
        *location_flags = CERT_SYSTEM_STORE_CURRENT_USER;
    }
    else if (strcmp(prefix_buf, "localmachine") == 0 ||
             strcmp(prefix_buf, "hklm") == 0) {
        *location_flags = CERT_SYSTEM_STORE_LOCAL_MACHINE;
    }
    else if (strcmp(prefix_buf, "localmachineenterprise") == 0 ||
             strcmp(prefix_buf, "hklme") == 0) {
        *location_flags = CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE;
    }
    else {
        /* Unknown prefix -> treat entire string as store name */
        *store_name_out = configured_name;

        return FLB_FALSE;
    }

    /* Store name part after the separator "\" or "/" */
    *store_name_out = sep + 1;

    return FLB_TRUE;
}

/* The worker owns the end certificate and its memory store. It never touches
 * OpenSSL, a connection, or the TLS context. Windows policy governs root updates.
 */
static DWORD WINAPI windows_resolve_peer_chain(void *arg)
{
    PCCERT_CONTEXT leaf = arg;
    HCERTSTORE peers = leaf->hCertStore;
    CERT_CHAIN_PARA params = {0};
    PCCERT_CHAIN_CONTEXT chain;
    DWORD status;

    params.cbSize = sizeof(params);
    if (CertGetCertificateChain(NULL, leaf, NULL, peers, &params, CERT_CHAIN_DISABLE_AIA,
                                NULL, &chain)) {
        status = chain->TrustStatus.dwErrorStatus;
        CertFreeCertificateChain(chain);
    }
    else {
        status = GetLastError();
    }
    CertFreeCertificateContext(leaf);
    CertCloseStore(peers, 0);
    return status;
}

static int windows_add_peer(HCERTSTORE peers, X509 *cert, PCCERT_CONTEXT *result)
{
    unsigned char *der = NULL;
    int length;
    int ret;

    length = i2d_X509(cert, &der);
    ret = length > 0 && CertAddEncodedCertificateToStore(peers, X509_ASN_ENCODING, der,
                                                         length, CERT_STORE_ADD_ALWAYS, result);
    OPENSSL_free(der);
    return ret;
}

/* Called under the TLS mutex. Retain OpenSSL's verdict and only schedule work
 * when the chain lacks a trusted issuer. Each context has at most one worker.
 */
static int windows_verify_peer(int ok, X509_STORE_CTX *store_ctx)
{
    int i;
    int error;
    SSL *ssl;
    struct tls_context *ctx;
    ULONGLONG now;
    HCERTSTORE peers;
    PCCERT_CONTEXT leaf = NULL;
    STACK_OF(X509) *untrusted;
    X509 *target;

    if (ok) {
        return ok;
    }
    error = X509_STORE_CTX_get_error(store_ctx);
    if (error != X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY &&
        error != X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT &&
        error != X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN &&
        error != X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT) {
        return ok;
    }

    ssl = X509_STORE_CTX_get_ex_data(store_ctx, SSL_get_ex_data_X509_STORE_CTX_idx());
    if (ssl == NULL) {
        return ok;
    }
    ctx = SSL_get_app_data(ssl);
    now = GetTickCount64();
    if (ctx == NULL || ctx->root_worker != NULL || now < ctx->next_root_lookup) {
        return ok;
    }
    ctx->next_root_lookup = now + WINDOWS_ROOT_LOOKUP_INTERVAL_MS;
#if OPENSSL_VERSION_NUMBER < OPENSSL_1_1_0
    untrusted = store_ctx->untrusted;
    target = store_ctx->cert;
#else
    untrusted = X509_STORE_CTX_get0_untrusted(store_ctx);
    target = X509_STORE_CTX_get0_cert(store_ctx);
#endif
    ERR_set_mark();
    peers = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    if (peers != NULL && windows_add_peer(peers, target, &leaf)) {
        for (i = 0; i < sk_X509_num(untrusted); i++) {
            if (sk_X509_value(untrusted, i) != target &&
                !windows_add_peer(peers, sk_X509_value(untrusted, i), NULL)) {
                break;
            }
        }
        if (i >= sk_X509_num(untrusted)) {
            ctx->root_worker = CreateThread(NULL, 0, windows_resolve_peer_chain, (void *) leaf,
                                            0, NULL);
        }
    }
    ERR_pop_to_mark();
    if (ctx->root_worker == NULL) {
        flb_warn("[tls] could not start Windows certificate chain lookup");
        if (leaf != NULL) {
            CertFreeCertificateContext(leaf);
        }
        if (peers != NULL) {
            CertCloseStore(peers, 0);
        }
    }
    else {
        flb_debug("[tls] scheduled Windows certificate chain lookup");
    }
    return ok;
}

static int windows_cert_disallowed(HCERTSTORE disallowed, PCCERT_CONTEXT cert)
{
    PCCERT_CONTEXT match;
    DWORD error;

    match = CertFindCertificateInStore(disallowed, X509_ASN_ENCODING, 0,
                                       CERT_FIND_EXISTING, cert, NULL);
    if (match != NULL) {
        CertFreeCertificateContext(match);
        return FLB_TRUE;
    }
    error = GetLastError();
    if (error != CRYPT_E_NOT_FOUND) {
        flb_warn("[tls] failed to check the Windows Disallowed store: %lu", error);
        return FLB_TRUE;
    }
    return FLB_FALSE;
}

static int windows_import_system_certificates(struct tls_context *ctx, HCERTSTORE disallowed)
{
    int ret;
    HANDLE win_store;
    unsigned long err;
    PCCERT_CONTEXT win_cert = NULL;
    const unsigned char *win_cert_data;
    X509_STORE *ossl_store = SSL_CTX_get_cert_store(ctx->ctx);
    X509 *ossl_cert;
    char *configured_name = "Root";
    const char *store_name = "Root";
    DWORD store_location = CERT_SYSTEM_STORE_CURRENT_USER;
    int has_location_prefix = FLB_FALSE;

    /* Check if OpenSSL certificate store is available */
    if (!ossl_store) {
        flb_error("[tls] failed to retrieve openssl certificate store.");
        return -1;
    }

    if (ctx->certstore_name) {
        configured_name = ctx->certstore_name;
        store_name = ctx->certstore_name;
    }

    /* First, resolve explicit prefix if present */
    has_location_prefix = windows_resolve_certstore_location(configured_name,
                                                             &store_location,
                                                             &store_name);

    /* Backward compatibility:
     * If no prefix was given (store_name == configured_name) and
     * use_enterprise_store is set, override location accordingly.
     */
    if (has_location_prefix == FLB_FALSE && ctx->use_enterprise_store) {
        store_location = CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE;
    }

    /* Open the Windows certificate store for the resolved location */
    if (store_location == CERT_SYSTEM_STORE_CURRENT_USER) {
        /* Keep using CertOpenSystemStoreA for current user to avoid
         * changing existing behavior.
         */
        win_store = CertOpenSystemStoreA(0, store_name);
    }
    else {
        win_store = CertOpenStore(CERT_STORE_PROV_SYSTEM,
                                  0,
                                  0,
                                  store_location,
                                  store_name);
    }

    if (win_store == NULL) {
        flb_error("[tls] cannot open windows certificate store: %lu", GetLastError());
        return -1;
    }

    if (ctx->allowed_thumbprints_count > 0) {
        size_t loaded = 0;
        DWORD find_type = 0;
        size_t i;

        for (i = 0; i < ctx->allowed_thumbprints_count; i++) {
            find_type = (ctx->allowed_thumbprints[i].cbData == 20)
                         ? CERT_FIND_SHA1_HASH
                         : CERT_FIND_SHA256_HASH;

            win_cert = NULL;
            while ((win_cert = CertFindCertificateInStore(win_store,
                                                          X509_ASN_ENCODING,
                                                          0,
                                                          find_type,
                                                          &ctx->allowed_thumbprints[i],
                                                          win_cert)) != NULL) {

                if (windows_cert_disallowed(disallowed, win_cert)) {
                    continue;
                }
                win_cert_data = win_cert->pbCertEncoded;
                ossl_cert = d2i_X509(NULL, &win_cert_data, win_cert->cbCertEncoded);
                if (!ossl_cert) {
                    flb_debug("[tls] parse failed for matched certificate (thumbprint idx %zu)", i);
                    continue;
                }

                ret = X509_STORE_add_cert(ossl_store, ossl_cert);
                if (ret != 1) {
                    unsigned long err = ERR_get_error();
                    if (ERR_GET_REASON(err) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
                        flb_debug("[tls] certificate already present (thumbprint idx %zu).", i);
                    }
                    else {
                        flb_warn("[tls] add_cert failed: %s", ERR_error_string(err, NULL));
                    }
                }
                else {
                    loaded++;
                }
                X509_free(ossl_cert);
            }
        }

        if (!CertCloseStore(win_store, 0)) {
            flb_error("[tls] cannot close windows certificate store: %lu", GetLastError());
            return -1;
        }

        if (loaded == 0) {
            flb_warn("[tls] no certificates loaded by thumbprint from '%s'.", configured_name);
        }
        else {
            flb_debug("[tls] loaded %zu certificate(s) by thumbprint from '%s'.", loaded, configured_name);
        }
        return 0;
    }

    /* Iterate over certificates in the store */
    while ((win_cert = CertEnumCertificatesInStore(win_store, win_cert)) != NULL) {
        if (windows_cert_disallowed(disallowed, win_cert)) {
            continue;
        }
        /* Check if the certificate is encoded in ASN.1 DER format */
        if (win_cert->dwCertEncodingType & X509_ASN_ENCODING) {
            /*
             * Decode the certificate into X509 struct.
             *
             * The additional pointer variable is necessary per OpenSSL docs because the
             * pointer is incremented by d2i_X509.
             */
            win_cert_data = win_cert->pbCertEncoded;
            ossl_cert = d2i_X509(NULL, &win_cert_data, win_cert->cbCertEncoded);

            if (!ossl_cert) {
                flb_debug("[tls] cannot parse a certificate, error code: %lu, skipping...", ERR_get_error());
                continue;
            }

            /* Add X509 struct to the openssl cert store */
            ret = X509_STORE_add_cert(ossl_store, ossl_cert);
            if (!ret) {
                err = ERR_get_error();
                if (err == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
                    flb_debug("[tls] certificate already exists in the store, skipping.");
                }
                else {
                    flb_warn("[tls] failed to add certificate to openssl store. error code: %lu - %s",
                             err, ERR_error_string(err, NULL));
                }
            }
            X509_free(ossl_cert);
        }
    }

    /* Check for errors during enumeration */
    if (GetLastError() != CRYPT_E_NOT_FOUND) {
        flb_error("[tls] error occurred while enumerating certificates: %lu", GetLastError());
        CertCloseStore(win_store, 0);
        return -1;
    }

    /* Close the Windows system certificate store */
    if (!CertCloseStore(win_store, 0)) {
        flb_error("[tls] cannot close windows certificate store: %lu", GetLastError());
        return -1;
    }

    flb_debug("[tls] successfully loaded certificates from windows system %s store.",
              configured_name);
    return 0;
}

static int windows_load_system_certificates(struct tls_context *ctx)
{
    int ret;
    HCERTSTORE disallowed;

    disallowed = CertOpenSystemStoreA(0, "Disallowed");
    if (disallowed == NULL) {
        flb_error("[tls] cannot open Windows Disallowed store: %lu", GetLastError());
        return -1;
    }
    ret = windows_import_system_certificates(ctx, disallowed);
    CertCloseStore(disallowed, 0);
    return ret;
}
#endif

#ifdef FLB_SYSTEM_MACOS
/* macOS-specific system certificate loading */
static int macos_load_system_certificates(struct tls_context *ctx)
{
    X509_STORE *store = NULL;
    X509 *x509 = NULL;
    SecCertificateRef cert = NULL;
    CFArrayRef certs = NULL;
    CFDataRef certData = NULL;
    CFIndex i = 0;
    const unsigned char *data = NULL;
    char *subject = NULL;
    char *issuer = NULL;
    OSStatus status;
    unsigned long err;
    int ret = -1;
    unsigned long loaded_cert_count = 0;

    /* Retrieve system certificates from macOS Keychain */
    status = SecTrustSettingsCopyCertificates(kSecTrustSettingsDomainSystem, &certs);
    if (status != errSecSuccess || !certs) {
        flb_debug("[tls] failed to load system certificates from keychain, status: %d", status);
        return -1;
    }

    flb_debug("[tls] attempting to load certificates from system keychain of macOS");

    /* Get the SSL context's certificate store */
    store = SSL_CTX_get_cert_store(ctx->ctx);
    if (!store) {
        flb_debug("[tls] failed to get certificate store from SSL context");
        CFRelease(certs);
        return -1;
    }

    /* Load each certificate into the X509 store */
    for (i = 0; i < CFArrayGetCount(certs); i++) {
        cert = (SecCertificateRef) CFArrayGetValueAtIndex(certs, i);
        if (!cert) {
            flb_debug("[tls] invalid certificate reference at index %ld, skipping", i);
            continue;
        }

        certData = SecCertificateCopyData(cert);
        if (!certData) {
            flb_debug("[tls] failed to retrieve data for certificate %ld from keychain, skipping", i);
            continue;
        }

        /* Convert certificate data to X509 */
        data = CFDataGetBytePtr(certData);
        x509 = d2i_X509(NULL, &data, CFDataGetLength(certData));
        CFRelease(certData);

        if (!x509) {
            flb_debug("[tls] failed to parse certificate %ld from keychain, skipping", i);
            continue;
        }

        subject = X509_NAME_oneline(X509_get_subject_name(x509), NULL, 0);
        issuer = X509_NAME_oneline(X509_get_issuer_name(x509), NULL, 0);
        if (subject && issuer) {
            flb_debug("[tls] certificate %ld details - subject: %s, issuer: %s", i, subject, issuer);
        }

        /* Attempt to add certificate to trusted store */
        ret = X509_STORE_add_cert(store, x509);
        if (ret != 1) {
            err = ERR_get_error();
            if (ERR_GET_REASON(err) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
                flb_debug("[tls] certificate %ld already exists in the trusted store (duplicate)", i);
            } else {
                flb_debug("[tls] failed to add certificate %ld to trusted store, error code: %lu", i, err);
            }
            X509_free(x509);
            continue;
        }

        loaded_cert_count++;
        flb_debug("[tls] successfully loaded and added certificate %ld to trusted store", i);

        if (subject) {
            OPENSSL_free(subject);
        }
        if (issuer) {
            OPENSSL_free(issuer);
        }
        X509_free(x509);
    }

    CFRelease(certs);
    flb_debug("[tls] finished loading keychain certificates, total loaded: %lu", loaded_cert_count);
    return 0;
}
#endif

static int load_system_certificates(struct tls_context *ctx)
{
    int ret;
    const char *ca_file = FLB_DEFAULT_SEARCH_CA_BUNDLE;

    (void) ret;
    (void) ca_file;

    /* For Windows use specific API to read the certs store */
#ifdef _MSC_VER
    return windows_load_system_certificates(ctx);
#elif defined(__APPLE__)
    return macos_load_system_certificates(ctx);
#else
    if (access(ca_file, R_OK) != 0) {
        ca_file = NULL;
    }

    ret = SSL_CTX_load_verify_locations(ctx->ctx, ca_file, FLB_DEFAULT_CA_DIR);

    if (ret != 1) {
        ERR_print_errors_fp(stderr);
    }
    return 0;
#endif
}

#ifdef FLB_HAVE_DEV
/* This is not thread safe */
static void ssl_key_logger(const SSL *ssl, const char *line)
{
    char *key_log_filename;
    FILE *key_log_file;

    key_log_filename = getenv("SSLKEYLOGFILE");

    if (key_log_filename == NULL) {
        return;
    }

    key_log_file = fopen(key_log_filename, "a");

    if (key_log_file == NULL) {
        return;
    }

    setvbuf(key_log_file, NULL, 0, _IOLBF);

    fprintf(key_log_file, "%s\n", line);

    fclose(key_log_file);
}
#endif

static void *tls_context_create_with_ca(int verify,
                                        int debug,
                                        int mode,
                                        const char *vhost,
                                        const char *ca_path,
                                        const char *ca_file,
                                        const char *crt_file,
                                        const char *key_file,
                                        const char *key_passwd,
                                        int load_default_ca)
{
    int ret;
    SSL_CTX *ssl_ctx;
    struct tls_context *ctx;
#ifdef _MSC_VER
    const char *auto_root_update;
#endif
    char err_buf[256];
    char *key_log_filename;

    /*
     * Init library ? based in the documentation on OpenSSL >= 1.1.0 is not longer
     * necessary since the library will initialize it self:
     *
     * https://wiki.openssl.org/index.php/Library_Initialization
     */

    /* Create OpenSSL context */
#if OPENSSL_VERSION_NUMBER < OPENSSL_1_1_0
    /*
     * SSLv23_method() is actually an equivalent of TLS_client_method()
     * in OpenSSL v1.0.x.
     *
     * https://www.openssl.org/docs/man1.0.2/man3/SSLv23_method.html
     */
    if (mode == FLB_TLS_SERVER_MODE_DGRAM ||
        mode == FLB_TLS_CLIENT_MODE_DGRAM) {
#ifndef OPENSSL_NO_DTLS
        if (mode == FLB_TLS_SERVER_MODE_DGRAM) {
            ssl_ctx = SSL_CTX_new(DTLSv1_server_method());
        }
        else {
            ssl_ctx = SSL_CTX_new(DTLSv1_client_method());
        }
#else
        flb_error("[openssl] DTLS mode requested but this OpenSSL build "
                  "does not provide DTLS support");
        return NULL;
#endif
    }
    else if (mode == FLB_TLS_SERVER_MODE) {
        ssl_ctx = SSL_CTX_new(SSLv23_server_method());
    }
    else {
        ssl_ctx = SSL_CTX_new(SSLv23_client_method());
    }

#else
    if (mode == FLB_TLS_SERVER_MODE) {
        ssl_ctx = SSL_CTX_new(TLS_server_method());
    }
    else if (mode == FLB_TLS_SERVER_MODE_DGRAM) {
        ssl_ctx = SSL_CTX_new(DTLS_server_method());
    }
    else if (mode == FLB_TLS_CLIENT_MODE_DGRAM) {
        ssl_ctx = SSL_CTX_new(DTLS_client_method());
    }
    else {
        ssl_ctx = SSL_CTX_new(TLS_client_method());
    }
#endif

    if (!ssl_ctx) {
        flb_error("[openssl] could not create context");
        return NULL;
    }

    ctx = flb_calloc(1, sizeof(struct tls_context));
    if (!ctx) {
        flb_errno();
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }

#ifdef FLB_HAVE_DEV
    key_log_filename = getenv("SSLKEYLOGFILE");

    if (key_log_filename != NULL) {
        SSL_CTX_set_keylog_callback(ssl_ctx, ssl_key_logger);
    }
#endif


    ctx->ctx = ssl_ctx;
    ctx->mode = mode;
    ctx->alpn = NULL;
    ctx->debug_level = debug;
#ifdef _MSC_VER
    auto_root_update = getenv("FLB_WINDOWS_AUTO_ROOT_UPDATE");
    ctx->auto_root_update = auto_root_update == NULL || flb_utils_bool(auto_root_update) == FLB_TRUE;
#endif
#if defined(FLB_SYSTEM_WINDOWS)
    ctx->certstore_name = NULL;
    ctx->use_enterprise_store = 0;
    ctx->allowed_thumbprints = NULL;
    ctx->allowed_thumbprints_count = 0;
#endif
    pthread_mutex_init(&ctx->mutex, NULL);

    /* Verify peer: by default OpenSSL always verify peer */
    if (verify == FLB_FALSE) {
        SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_NONE, NULL);
    }
    else {
        int verify_flags = SSL_VERIFY_PEER;
        SSL_CTX_set_verify(ssl_ctx, verify_flags, NULL);
    }

    /* ca_path | ca_file */
    if (ca_path) {
        ret = SSL_CTX_load_verify_locations(ctx->ctx, NULL, ca_path);
        if (ret != 1) {
            ERR_error_string_n(ERR_get_error(), err_buf, sizeof(err_buf)-1);
            flb_error("[tls] ca_path '%s' %lu: %s",
                      ca_path, ERR_get_error(), err_buf);
            goto error;
        }
    }
    else if (ca_file) {
        ret = SSL_CTX_load_verify_locations(ctx->ctx, ca_file, NULL);
        if (ret != 1) {
            ERR_error_string_n(ERR_get_error(), err_buf, sizeof(err_buf)-1);
            flb_error("[tls] ca_file '%s' %lu: %s",
                      ca_file, ERR_get_error(), err_buf);
            goto error;
        }
    }
    else if (load_default_ca) {
        load_system_certificates(ctx);
    }

    /* crt_file */
    if (crt_file) {
        ret = SSL_CTX_use_certificate_chain_file(ssl_ctx, crt_file);
        if (ret != 1) {
            ERR_error_string_n(ERR_get_error(), err_buf, sizeof(err_buf)-1);
            flb_error("[tls] crt_file '%s' %lu: %s",
                      crt_file, ERR_get_error(), err_buf);
            goto error;
        }
    }

    /* key_file */
    if (key_file) {
        if (key_passwd) {
            SSL_CTX_set_default_passwd_cb_userdata(ssl_ctx,
                                                   (void *) key_passwd);
        }
        ret = SSL_CTX_use_PrivateKey_file(ssl_ctx, key_file,
                                          SSL_FILETYPE_PEM);
        if (ret != 1) {
            ERR_error_string_n(ERR_get_error(), err_buf, sizeof(err_buf)-1);
            flb_error("[tls] key_file '%s' %lu: %s",
                      key_file, ERR_get_error(), err_buf);
        }

        /* Make sure the key and certificate file match */
        if (SSL_CTX_check_private_key(ssl_ctx) != 1) {
            flb_error("[tls] private_key '%s' and password don't match",
                      key_file);
            goto error;
        }
    }

    return ctx;

 error:
    tls_context_destroy(ctx);
    return NULL;
}

static void *tls_context_create(int verify, int debug, int mode, const char *vhost,
                                const char *ca_path, const char *ca_file, const char *crt_file,
                                const char *key_file, const char *key_passwd)
{
    return tls_context_create_with_ca(verify, debug, mode, vhost, ca_path, ca_file,
                                      crt_file, key_file, key_passwd, FLB_TRUE);
}

/*
 * SPIFFE support
 * --------------
 * A context can carry a 'tls_spiffe_state' attached to its SSL_CTX. It holds
 * the trust bundles read from a SPIFFE credential folder (one set of trust
 * anchors per trust domain, never merged) and the list of SPIFFE IDs the peer
 * is allowed to present. The state is owned by the SSL_CTX, so sessions which
 * were created before a context reload keep a valid reference to it.
 */
#if OPENSSL_VERSION_NUMBER >= OPENSSL_1_1_0

struct tls_spiffe_bundle {
    char *trust_domain;
    STACK_OF(X509) *anchors;
    struct mk_list _head;
};

struct tls_spiffe_state {
    int use_bundles;             /* verify against per trust domain bundles */
    struct mk_list bundles;      /* struct tls_spiffe_bundle */
    struct mk_list *allowed_ids; /* struct flb_split_entry, exact match */
    struct mk_list *allowed_prefixes; /* struct flb_split_entry, prefixes */
};

static int tls_spiffe_ex_index = -1;
static pthread_once_t tls_spiffe_ex_once = PTHREAD_ONCE_INIT;

static void tls_spiffe_state_destroy(struct tls_spiffe_state *state)
{
    struct mk_list *tmp;
    struct mk_list *head;
    struct tls_spiffe_bundle *bundle;

    if (state == NULL) {
        return;
    }

    mk_list_foreach_safe(head, tmp, &state->bundles) {
        bundle = mk_list_entry(head, struct tls_spiffe_bundle, _head);
        mk_list_del(&bundle->_head);
        sk_X509_pop_free(bundle->anchors, X509_free);
        flb_free(bundle->trust_domain);
        flb_free(bundle);
    }

    if (state->allowed_ids != NULL) {
        flb_utils_split_free(state->allowed_ids);
    }
    if (state->allowed_prefixes != NULL) {
        flb_utils_split_free(state->allowed_prefixes);
    }

    flb_free(state);
}

static void tls_spiffe_ex_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
                               int idx, long argl, void *argp)
{
    (void) parent;
    (void) ad;
    (void) idx;
    (void) argl;
    (void) argp;

    tls_spiffe_state_destroy(ptr);
}

static void tls_spiffe_ex_init(void)
{
    tls_spiffe_ex_index = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL,
                                                   tls_spiffe_ex_free);
}

/* Never prompt on the terminal for a passphrase */
static int tls_spiffe_passwd_callback(char *buf, int size, int rwflag, void *u)
{
    (void) buf;
    (void) size;
    (void) rwflag;
    (void) u;

    return 0;
}

/*
 * Read every remaining CERTIFICATE block into 'out'. Returns 0 on success,
 * 1 if the content is not valid (no certificate or something which cannot be
 * parsed) and -1 on a resource failure, which says nothing about the content.
 */
static int tls_spiffe_certs_read(BIO *bio, STACK_OF(X509) **out)
{
    X509 *cert;
    unsigned long err;
    STACK_OF(X509) *certs;

    certs = sk_X509_new_null();
    if (certs == NULL) {
        return -1;
    }

    ERR_clear_error();

    while ((cert = PEM_read_bio_X509(bio, NULL,
                                     tls_spiffe_passwd_callback, NULL)) != NULL) {
        if (sk_X509_push(certs, cert) == 0) {
            X509_free(cert);
            sk_X509_pop_free(certs, X509_free);
            return -1;
        }
    }

    /* The loop is expected to stop because there are no more PEM blocks */
    err = ERR_peek_last_error();
    if (ERR_GET_LIB(err) != ERR_LIB_PEM ||
        ERR_GET_REASON(err) != PEM_R_NO_START_LINE) {
        sk_X509_pop_free(certs, X509_free);
        if (ERR_GET_REASON(err) == ERR_R_MALLOC_FAILURE) {
            return -1;
        }
        return 1;
    }
    ERR_clear_error();

    if (sk_X509_num(certs) == 0) {
        sk_X509_free(certs);
        return 1;
    }

    *out = certs;

    return 0;
}

/*
 * Load the credential bundle: a PKCS#8 'PRIVATE KEY' block followed by the
 * certificate chain in leaf to root order. Key and chain come from the same
 * buffer, which was read in one cycle, so they always belong together.
 */
static int tls_spiffe_credential_load(SSL_CTX *ssl_ctx,
                                      const char *data, size_t size)
{
    int ret;
    BIO *bio;
    X509 *cert;
    EVP_PKEY *key;
    STACK_OF(X509) *certs;
    const char *header = "-----BEGIN PRIVATE KEY-----";

    while (size > 0 && isspace((unsigned char) *data)) {
        data++;
        size--;
    }

    if (size == 0) {
        flb_error("[tls] spiffe: the credential bundle is empty (redacted)");
        return -1;
    }

    if (size < strlen(header) || strncmp(data, header, strlen(header)) != 0) {
        flb_error("[tls] spiffe: the credential bundle does not start with "
                  "a PRIVATE KEY block");
        return -1;
    }

    bio = BIO_new_mem_buf(data, (int) size);
    if (bio == NULL) {
        return -1;
    }

    key = PEM_read_bio_PrivateKey(bio, NULL, tls_spiffe_passwd_callback, NULL);
    if (key == NULL) {
        flb_error("[tls] spiffe: could not parse the credential bundle "
                  "private key");
        BIO_free(bio);
        return -1;
    }

    certs = NULL;
    ret = tls_spiffe_certs_read(bio, &certs);
    BIO_free(bio);

    if (ret != 0) {
        flb_error("[tls] spiffe: could not parse the credential bundle "
                  "certificate chain");
        EVP_PKEY_free(key);
        return -1;
    }

    /* Leaf */
    cert = sk_X509_shift(certs);
    ret = SSL_CTX_use_certificate(ssl_ctx, cert);
    X509_free(cert);

    /* Intermediates: ownership moves to the context on success */
    while (ret == 1 && (cert = sk_X509_shift(certs)) != NULL) {
        ret = SSL_CTX_add0_chain_cert(ssl_ctx, cert);
        if (ret != 1) {
            X509_free(cert);
        }
    }
    sk_X509_pop_free(certs, X509_free);

    if (ret == 1) {
        ret = SSL_CTX_use_PrivateKey(ssl_ctx, key);
    }
    EVP_PKEY_free(key);

    if (ret != 1 || SSL_CTX_check_private_key(ssl_ctx) != 1) {
        flb_error("[tls] spiffe: the credential bundle private key and "
                  "certificate don't match");
        ERR_clear_error();
        return -1;
    }

    return 0;
}

static int tls_spiffe_bundles_load(struct tls_spiffe_state *state,
                                   struct flb_tls_spiffe_snapshot *snapshot)
{
    int ret;
    BIO *bio;
    struct mk_list *head;
    struct tls_spiffe_bundle *bundle;
    struct flb_tls_spiffe_bundle *entry;

    mk_list_foreach(head, &snapshot->bundles) {
        entry = mk_list_entry(head, struct flb_tls_spiffe_bundle, _head);

        if (entry->size == 0) {
            /* Redacted: the trust domain is no longer trusted */
            flb_debug("[tls] spiffe: trust bundle for '%s' is redacted",
                      entry->trust_domain);
            continue;
        }

        bundle = flb_calloc(1, sizeof(struct tls_spiffe_bundle));
        if (bundle == NULL) {
            flb_errno();
            return -1;
        }

        bio = BIO_new_mem_buf(entry->data, (int) entry->size);
        if (bio == NULL) {
            flb_free(bundle);
            return -1;
        }

        ret = tls_spiffe_certs_read(bio, &bundle->anchors);
        BIO_free(bio);

        if (ret < 0) {
            /*
             * Not a statement about the content: fail the load, so the
             * previous context is kept and the folder is read again. To
             * drop the trust domain here would be final, as its file is not
             * going to change.
             */
            flb_free(bundle);
            return -1;
        }
        else if (ret > 0) {
            /*
             * Only this trust domain is affected. Failing the whole load
             * would keep the previous context, and with it any trust domain
             * which has been redacted since.
             */
            flb_error("[tls] spiffe: could not parse the trust bundle for "
                      "'%s', the trust domain is not trusted",
                      entry->trust_domain);
            flb_free(bundle);
            continue;
        }

        bundle->trust_domain = flb_strdup(entry->trust_domain);
        if (bundle->trust_domain == NULL) {
            flb_errno();
            sk_X509_pop_free(bundle->anchors, X509_free);
            flb_free(bundle);
            return -1;
        }

        mk_list_add(&bundle->_head, &state->bundles);
    }

    return 0;
}

static struct tls_spiffe_bundle *tls_spiffe_bundle_get(struct tls_spiffe_state *state,
                                                       const char *trust_domain,
                                                       size_t len)
{
    struct mk_list *head;
    struct tls_spiffe_bundle *bundle;

    mk_list_foreach(head, &state->bundles) {
        bundle = mk_list_entry(head, struct tls_spiffe_bundle, _head);
        if (strlen(bundle->trust_domain) == len &&
            strncmp(bundle->trust_domain, trust_domain, len) == 0) {
            return bundle;
        }
    }

    return NULL;
}

/*
 * Copy the SPIFFE ID of a peer certificate into 'out'. Returns the ID length
 * or -1 if the certificate is not an X.509-SVID a peer can authenticate with:
 *
 * - it carries exactly one URI SAN, which is its SPIFFE ID;
 * - the SPIFFE ID has a path, an ID without one names a trust domain;
 * - it is not a signing certificate: the CA flag is not set and neither are
 *   the keyCertSign and cRLSign key usages.
 */
static int tls_spiffe_cert_id(X509 *cert, char *out, size_t out_size)
{
    int i;
    int len;
    int count;
    uint32_t usage;
    size_t td_len;
    const char *td;
    GENERAL_NAME *name;
    GENERAL_NAMES *names;
    const unsigned char *data;

    names = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
    if (names == NULL) {
        return -1;
    }

    len = -1;
    count = 0;
    for (i = 0; i < sk_GENERAL_NAME_num(names); i++) {
        name = sk_GENERAL_NAME_value(names, i);
        if (name->type != GEN_URI) {
            continue;
        }

        count++;
        data = ASN1_STRING_get0_data(name->d.uniformResourceIdentifier);
        len = ASN1_STRING_length(name->d.uniformResourceIdentifier);

        if (data == NULL || len <= 0 || (size_t) len >= out_size) {
            len = -1;
            break;
        }

        memcpy(out, data, len);
        out[len] = '\0';
    }

    GENERAL_NAMES_free(names);

    if (count != 1 || len < 0) {
        return -1;
    }

    /* This also rejects an ID with an embedded NUL byte */
    if (flb_tls_spiffe_id_parse(out, len, &td, &td_len) != 0) {
        return -1;
    }

    /* Nothing after the trust domain: not the ID of a workload */
    if (td + td_len == out + len) {
        return -1;
    }

    if (X509_check_ca(cert) != 0) {
        return -1;
    }

    /* UINT32_MAX means there is no key usage extension */
    usage = X509_get_key_usage(cert);
    if (usage != UINT32_MAX &&
        (usage & (KU_KEY_CERT_SIGN | KU_CRL_SIGN)) != 0) {
        return -1;
    }

    return len;
}

/*
 * Certificate verification callback: it replaces the default chain
 * verification of a context which has a SPIFFE state.
 */
static int tls_spiffe_verify_callback(X509_STORE_CTX *store_ctx, void *arg)
{
    int ret;
    int id_len;
    SSL *ssl;
    X509 *cert;
    size_t td_len;
    const char *td;
    char id[FLB_TLS_SPIFFE_ID_MAX_LENGTH + 1];
    struct tls_spiffe_bundle *bundle;
    struct tls_spiffe_state *state = arg;

    ssl = X509_STORE_CTX_get_ex_data(store_ctx,
                                     SSL_get_ex_data_X509_STORE_CTX_idx());
    if (ssl != NULL && (SSL_get_verify_mode(ssl) & SSL_VERIFY_PEER) == 0) {
        /* 'tls.verify off': the result would be ignored anyway */
        return 1;
    }

    cert = X509_STORE_CTX_get0_cert(store_ctx);
    id_len = -1;
    if (cert != NULL) {
        id_len = tls_spiffe_cert_id(cert, id, sizeof(id));
    }

    if (state->use_bundles == FLB_TRUE) {
        if (id_len < 0) {
            flb_error("[tls] spiffe: the peer certificate is not a valid "
                      "X.509-SVID");
            X509_STORE_CTX_set_error(store_ctx,
                                     X509_V_ERR_APPLICATION_VERIFICATION);
            return 0;
        }

        /*
         * The trust domain of the (still unverified) peer selects the one
         * bundle its chain is verified against.
         */
        flb_tls_spiffe_id_parse(id, id_len, &td, &td_len);
        bundle = tls_spiffe_bundle_get(state, td, td_len);
        if (bundle == NULL) {
            flb_error("[tls] spiffe: no trust bundle for the trust domain "
                      "of peer '%s'", id);
            X509_STORE_CTX_set_error(store_ctx,
                                     X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
            return 0;
        }

        X509_STORE_CTX_set0_trusted_stack(store_ctx, bundle->anchors);

        /* A trust anchor may be an intermediate certificate */
        X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(store_ctx),
                                    X509_V_FLAG_PARTIAL_CHAIN);
    }

    ret = X509_verify_cert(store_ctx);
    if (ret <= 0) {
        if (state->use_bundles == FLB_TRUE) {
            flb_error("[tls] spiffe: could not verify peer '%s': %s", id,
                      X509_verify_cert_error_string(
                          X509_STORE_CTX_get_error(store_ctx)));
        }
        return 0;
    }

    /* With no list at all, any verified identity is accepted */
    if (state->allowed_ids != NULL || state->allowed_prefixes != NULL) {
        if (id_len < 0) {
            flb_error("[tls] spiffe: the peer certificate has no valid "
                      "SPIFFE ID");
            X509_STORE_CTX_set_error(store_ctx,
                                     X509_V_ERR_APPLICATION_VERIFICATION);
            return 0;
        }

        if (flb_tls_spiffe_ids_match(state->allowed_ids,
                                     id, id_len) == FLB_FALSE &&
            flb_tls_spiffe_id_prefixes_match(state->allowed_prefixes,
                                             id, id_len) == FLB_FALSE) {
            flb_error("[tls] spiffe: peer '%s' is not in the list of "
                      "allowed SPIFFE IDs", id);
            X509_STORE_CTX_set_error(store_ctx,
                                     X509_V_ERR_APPLICATION_VERIFICATION);
            return 0;
        }
    }

    return 1;
}

/* Get the SPIFFE state of a context, creating it if it does not exist */
static struct tls_spiffe_state *tls_spiffe_state_get(struct tls_context *ctx)
{
    struct tls_spiffe_state *state;

    pthread_once(&tls_spiffe_ex_once, tls_spiffe_ex_init);
    if (tls_spiffe_ex_index < 0) {
        return NULL;
    }

    state = SSL_CTX_get_ex_data(ctx->ctx, tls_spiffe_ex_index);
    if (state != NULL) {
        return state;
    }

    state = flb_calloc(1, sizeof(struct tls_spiffe_state));
    if (state == NULL) {
        flb_errno();
        return NULL;
    }
    mk_list_init(&state->bundles);

    if (SSL_CTX_set_ex_data(ctx->ctx, tls_spiffe_ex_index, state) != 1) {
        tls_spiffe_state_destroy(state);
        return NULL;
    }

    SSL_CTX_set_cert_verify_callback(ctx->ctx,
                                     tls_spiffe_verify_callback, state);

    return state;
}

/*
 * Set the SPIFFE IDs allowed for the peer: the list of exact IDs or, if
 * 'prefixes' is set, the list of ID prefixes.
 */
static int tls_context_set_spiffe_allowed_ids(void *ctx_backend,
                                              const char *ids, int prefixes)
{
    struct mk_list *list;
    struct mk_list **slot;
    struct tls_spiffe_state *state;
    struct tls_context *ctx = ctx_backend;

    list = flb_tls_spiffe_ids_parse(ids);
    if (list == NULL) {
        flb_error("[tls] spiffe: invalid list of allowed SPIFFE %s",
                  prefixes ? "ID prefixes" : "IDs");
        return -1;
    }

    pthread_mutex_lock(&ctx->mutex);

    state = tls_spiffe_state_get(ctx);
    if (state == NULL) {
        pthread_mutex_unlock(&ctx->mutex);
        flb_utils_split_free(list);
        return -1;
    }

    slot = prefixes ? &state->allowed_prefixes : &state->allowed_ids;
    if (*slot != NULL) {
        flb_utils_split_free(*slot);
    }
    *slot = list;

    pthread_mutex_unlock(&ctx->mutex);

    return 0;
}

static void *tls_context_create_spiffe(int verify, int debug, int mode,
                                       const char *vhost,
                                       struct flb_tls_spiffe_snapshot *snapshot)
{
    struct tls_context *ctx;
    struct tls_spiffe_state *state;

    /* No CA or certificate files and no system store: all comes from SPIFFE */
    ctx = tls_context_create_with_ca(verify, debug, mode, vhost,
                                     NULL, NULL, NULL, NULL, NULL, FLB_FALSE);
    if (ctx == NULL) {
        return NULL;
    }

    state = tls_spiffe_state_get(ctx);
    if (state == NULL) {
        tls_context_destroy(ctx);
        return NULL;
    }
    state->use_bundles = FLB_TRUE;

    if (tls_spiffe_bundles_load(state, snapshot) != 0 ||
        tls_spiffe_credential_load(ctx->ctx, snapshot->credential,
                                   snapshot->credential_size) != 0) {
        tls_context_destroy(ctx);
        return NULL;
    }

    return ctx;
}

#else /* OpenSSL < 1.1.0 */

static int tls_context_set_spiffe_allowed_ids(void *ctx_backend,
                                              const char *ids, int prefixes)
{
    (void) ctx_backend;
    (void) ids;
    (void) prefixes;

    flb_error("[tls] spiffe: OpenSSL >= 1.1.0 is required");
    return -1;
}

static void *tls_context_create_spiffe(int verify, int debug, int mode,
                                       const char *vhost,
                                       struct flb_tls_spiffe_snapshot *snapshot)
{
    (void) verify;
    (void) debug;
    (void) mode;
    (void) vhost;
    (void) snapshot;

    flb_error("[tls] spiffe: OpenSSL >= 1.1.0 is required");
    return NULL;
}

#endif

#if !defined(TLS1_3_VERSION)
#  define TLS1_3_VERSION 0x0304
#endif

struct tls_proto_def {
    char *name;
    int ver;
};

struct tls_proto_options {
    int ver;
    int no_opt;
};

static int parse_proto_version(const char *proto_ver)
{
    int i;
    struct tls_proto_def defs[] = {
        { "SSLv2", SSL2_VERSION },
        { "SSLv3", SSL3_VERSION },
        { "TLSv1", TLS1_VERSION },
        { "TLSv1.1", TLS1_1_VERSION },
        { "TLSv1.2", TLS1_2_VERSION },
#if defined(TLS1_3_VERSION)
        { "TLSv1.3", TLS1_3_VERSION },
#endif
        { NULL, 0 },
    };

    if (proto_ver == NULL) {
        return 0;
    }

    for (i = 0; defs[i].name != NULL; i++) {
        if (strncasecmp(defs[i].name, proto_ver, strlen(proto_ver)) == 0) {
            return defs[i].ver;
        }
    }

    return -1;
}

#if defined(TLS1_3_VERSION)
#define DEFAULT_MAX_VERSION TLS1_3_VERSION
#else
#define DEFAULT_MAX_VERSION TLS1_2_VERSION
#endif

static int tls_set_minmax_proto(struct flb_tls *tls,
                                const char *min_version,
                                const char *max_version)
{
    int i;
    unsigned long sum = 0, opts = 0;
    int min = TLS1_1_VERSION;
    int max = DEFAULT_MAX_VERSION;
    int val = -1;
    struct tls_context *ctx = tls->ctx;

    struct tls_proto_options tls_options[] = {
        { SSL2_VERSION, SSL_OP_NO_SSLv2 },
        { SSL3_VERSION, SSL_OP_NO_SSLv3 },
        { TLS1_VERSION, SSL_OP_NO_TLSv1 },
        { TLS1_1_VERSION, SSL_OP_NO_TLSv1_1 },
        { TLS1_2_VERSION, SSL_OP_NO_TLSv1_2 },
#if defined(TLS1_3_VERSION) && defined(SSL_OP_NO_TLSv1_3)
        { TLS1_3_VERSION, SSL_OP_NO_TLSv1_3 },
#endif
    };

    if (!ctx) {
        return -1;
    }

    val = parse_proto_version(min_version);
    if (val >= 0) {
        min = val;
    }

    val = parse_proto_version(max_version);
    if (val >= 0) {
        max = val;
    }

    pthread_mutex_lock(&ctx->mutex);

    for (i = 0; i < sizeof(tls_options) / sizeof(struct tls_proto_options); i++) {
        sum |= tls_options[i].no_opt;
        if ((min && min > tls_options[i].ver) ||
            (max && max < tls_options[i].ver)) {
            opts |= tls_options[i].no_opt;
        }
    }
    SSL_CTX_clear_options(ctx->ctx, sum);
    SSL_CTX_set_options(ctx->ctx, opts);

    pthread_mutex_unlock(&ctx->mutex);

    return 0;
}

static int tls_set_ciphers(struct flb_tls *tls, const char *ciphers)
{
    struct tls_context *ctx = tls->ctx;
    int ret;

    pthread_mutex_lock(&ctx->mutex);

    ret = SSL_CTX_set_cipher_list(ctx->ctx, ciphers);

    pthread_mutex_unlock(&ctx->mutex);

    if (ret == 0) {
        return -1;
    }

    return 0;
}

#if defined(FLB_SYSTEM_WINDOWS)
static int tls_set_certstore_name(struct flb_tls *tls, const char *certstore_name)
{
    struct tls_context *ctx = tls->ctx;
    char *name;

    name = flb_strdup(certstore_name);
    if (name == NULL) {
        return -1;
    }
    pthread_mutex_lock(&ctx->mutex);
    flb_free(ctx->certstore_name);
    ctx->certstore_name = name;
    pthread_mutex_unlock(&ctx->mutex);

    return 0;
}

static int tls_set_use_enterprise_store(struct flb_tls *tls, int use_enterprise)
{
    struct tls_context *ctx = tls->ctx;

    pthread_mutex_lock(&ctx->mutex);

    ctx->use_enterprise_store = !!use_enterprise;

    pthread_mutex_unlock(&ctx->mutex);

    return 0;
}

static int hex_nibble(int c) {
    if      (c >= '0' && c <= '9') {
        return c - '0';
    }
    else if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    else if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static char *compact_hex(const char *s) {
    size_t n = 0;
    size_t i;
    char *out = flb_calloc(1, strlen(s) + 1);

    if (!out) {
        return NULL;
    }

    for (i = 0; s[i]; i++) {
        int c = s[i];
        if ((c >= '0' && c <= '9') ||
            (c >= 'a' && c <= 'f') ||
            (c >= 'A' && c <= 'F')) {
            out[n++] = (char)c;
        }
    }
    out[n] = '\0';
    return out;
}

static unsigned char *hex_to_bytes(const char *hex, size_t *out_len) {
    unsigned char *buf = NULL;
    size_t i;
    size_t len = strlen(hex);
    if (len % 2 != 0) {
        return NULL;
    }

    buf = flb_calloc(1, len / 2);
    if (!buf) {
        return NULL;
    }

    for (i = 0; i < len; i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i+1]);
        if (hi < 0 || lo < 0) {
            flb_free(buf);
            return NULL;
        }
        buf[i/2] = (unsigned char)((hi << 4) | lo);
    }
    *out_len = len / 2;
    return buf;
}

static int windows_set_allowed_thumbprints(struct tls_context *ctx, const char *thumbprints)
{
    char *token_ctx = NULL, *tok = NULL;
    size_t cap = 4, count = 0;
    char *hex = NULL;
    struct cfl_list *kvs;
    struct cfl_list *head;
    struct cfl_split_entry *cur;
    CRYPT_HASH_BLOB *arr;
    size_t bytes_len = 0;
    unsigned char *bytes = NULL;

    if (!thumbprints || !*thumbprints) {
        return 0;
    }

    arr = flb_calloc(cap, sizeof(*arr));
    if (!arr) {
        return -1;
    }

    kvs = cfl_utils_split(thumbprints, ',', -1);
    cfl_list_foreach(head, kvs) {
        cur = cfl_list_entry(head, struct cfl_split_entry, _head);
        tok = cur->value;
        hex = compact_hex(tok);
        if (hex && *hex) {
            bytes = hex_to_bytes(hex, &bytes_len);
            if (bytes && (bytes_len == 20 || bytes_len == 32)) {
                if (count == cap) {
                    cap *= 2;
                    CRYPT_HASH_BLOB *tmp = flb_realloc(arr, cap * sizeof(*arr));
                    if (!tmp) {
                        flb_free(bytes);
                        break;
                    }
                    arr = tmp;
                }
                arr[count].cbData = (DWORD)bytes_len;
                arr[count].pbData = bytes;
                count++;
            }
            else {
                flb_warn("[tls] ignoring thumbprint '%s' (length must be 40 or 64 hex chars after stripping).", tok);
                if (bytes) {
                    flb_free(bytes);
                }
            }
        }
        if (hex) {
            flb_free(hex);
        }
    }
    cfl_utils_split_free(kvs);

    if (count == 0) {
        if (arr) {
            flb_free(arr);
        }
        flb_warn("[tls] no valid thumbprints parsed.");
        return -1;
    }

    ctx->allowed_thumbprints = arr;
    ctx->allowed_thumbprints_count = count;
    flb_debug("[tls] parsed %zu allowed thumbprint(s).", count);

    return 0;
}

static int tls_set_client_thumbprints(struct flb_tls *tls, const char *thumbprints) {
    struct tls_context *ctx = tls->ctx;
    int rc = 0;

    pthread_mutex_lock(&ctx->mutex);

    if (ctx->allowed_thumbprints || ctx->allowed_thumbprints_count) {
        pthread_mutex_unlock(&ctx->mutex);
        return -1;
    }
    rc = windows_set_allowed_thumbprints(ctx, thumbprints);
    pthread_mutex_unlock(&ctx->mutex);
    return rc;
}

#endif

static int tls_context_reload(struct flb_tls *tls)
{
    SSL_CTX *old_ssl_ctx;
    struct tls_context *ctx;
    struct tls_context *new_ctx;
    struct flb_tls tmp_tls;

    ctx = tls->ctx;

    if (tls->spiffe_snapshot != NULL) {
        new_ctx = tls_context_create_spiffe(tls->verify,
                                            tls->debug,
                                            tls->mode,
                                            tls->vhost,
                                            tls->spiffe_snapshot);
    }
    else {
        /*
         * The configured system store is loaded below, after applying its
         * settings.
         */
        new_ctx = tls_context_create_with_ca(tls->verify,
                                             tls->debug,
                                             tls->mode,
                                             tls->vhost,
                                             tls->ca_path,
                                             tls->ca_file,
                                             tls->crt_file,
                                             tls->key_file,
                                             tls->key_passwd,
                                             !tls->system_certificates_loaded);
    }
    if (new_ctx == NULL) {
        return -1;
    }

    memset(&tmp_tls, 0, sizeof(struct flb_tls));
    tmp_tls.ctx = new_ctx;

    if (tls->verify_client == FLB_TRUE &&
        tls_context_set_verify_client(new_ctx, tls->verify_client) != 0) {
        tls_context_destroy(new_ctx);
        return -1;
    }

    if ((tls->min_version != NULL || tls->max_version != NULL) &&
        tls_set_minmax_proto(&tmp_tls, tls->min_version, tls->max_version) != 0) {
        tls_context_destroy(new_ctx);
        return -1;
    }

    if (tls->ciphers != NULL &&
        tls_set_ciphers(&tmp_tls, tls->ciphers) != 0) {
        tls_context_destroy(new_ctx);
        return -1;
    }

    if (tls->alpn != NULL &&
        tls_context_alpn_set(new_ctx, tls->alpn) != 0) {
        tls_context_destroy(new_ctx);
        return -1;
    }

    if (tls->crl_file != NULL &&
        tls_context_set_crl_file(new_ctx, tls->crl_file) != 0) {
        tls_context_destroy(new_ctx);
        return -1;
    }

    if (tls->spiffe_allowed_ids != NULL &&
        tls_context_set_spiffe_allowed_ids(new_ctx,
                                           tls->spiffe_allowed_ids,
                                           FLB_FALSE) != 0) {
        tls_context_destroy(new_ctx);
        return -1;
    }

    if (tls->spiffe_allowed_id_prefixes != NULL &&
        tls_context_set_spiffe_allowed_ids(new_ctx,
                                           tls->spiffe_allowed_id_prefixes,
                                           FLB_TRUE) != 0) {
        tls_context_destroy(new_ctx);
        return -1;
    }

#if defined(FLB_SYSTEM_WINDOWS)
    if (tls->certstore_name != NULL &&
        tls_set_certstore_name(&tmp_tls, tls->certstore_name) != 0) {
        tls_context_destroy(new_ctx);
        return -1;
    }

    if (tls->use_enterprise_store == FLB_TRUE &&
        tls_set_use_enterprise_store(&tmp_tls, tls->use_enterprise_store) != 0) {
        tls_context_destroy(new_ctx);
        return -1;
    }

    if (tls->client_thumbprints != NULL &&
        tls_set_client_thumbprints(&tmp_tls, tls->client_thumbprints) != 0) {
        tls_context_destroy(new_ctx);
        return -1;
    }
#endif

    if (tls->system_certificates_loaded == FLB_TRUE &&
        load_system_certificates(new_ctx) != 0) {
        tls_context_destroy(new_ctx);
        return -1;
    }

    pthread_mutex_lock(&ctx->mutex);
    old_ssl_ctx = ctx->ctx;
    ctx->ctx = new_ctx->ctx;
    new_ctx->ctx = old_ssl_ctx;

    if (tls->alpn != NULL && tls->mode == FLB_TLS_SERVER_MODE) {
        SSL_CTX_set_alpn_select_cb(ctx->ctx,
                                   tls_context_server_alpn_select_callback,
                                   ctx);
    }

    pthread_mutex_unlock(&ctx->mutex);

    tls_context_destroy(new_ctx);

    return 0;
}

static void *tls_session_create(struct flb_tls *tls,
                                int fd)
{
    struct tls_session *session;
    struct tls_context *ctx = tls->ctx;
    SSL *ssl;
#ifdef _MSC_VER
    DWORD status;
#endif

    session = flb_calloc(1, sizeof(struct tls_session));
    if (!session) {
        flb_errno();
        return NULL;
    }
    session->parent = ctx;

    pthread_mutex_lock(&ctx->mutex);
    ssl = SSL_new(ctx->ctx);

    if (!ssl) {
        flb_error("[openssl] could create new SSL context");
        flb_free(session);
        pthread_mutex_unlock(&ctx->mutex);
        return NULL;
    }

    session->continuation_flag = FLB_FALSE;
    session->ssl = ssl;
    session->fd = fd;
    SSL_set_fd(ssl, fd);
#ifdef _MSC_VER
    if (ctx->root_worker != NULL && WaitForSingleObject(ctx->root_worker, 0) == WAIT_OBJECT_0) {
        if (GetExitCodeThread(ctx->root_worker, &status)) {
            if (status == 0) {
                flb_info("[tls] Windows resolved the peer certificate chain");
            }
            else {
                flb_debug("[tls] Windows certificate chain lookup returned 0x%08lx", status);
            }
        }
        CloseHandle(ctx->root_worker);
        ctx->root_worker = NULL;
    }
    if (ctx->auto_root_update && tls->system_certificates_loaded && !tls->ca_file && !tls->ca_path &&
        (SSL_get_verify_mode(ssl) & SSL_VERIFY_PEER)) {
        if (SSL_set_app_data(ssl, ctx) != 1) {
            SSL_free(ssl);
            flb_free(session);
            pthread_mutex_unlock(&ctx->mutex);
            return NULL;
        }
        SSL_set_verify(ssl, SSL_get_verify_mode(ssl), windows_verify_peer);
    }
#endif

    /*
     * TLS Debug Levels:
     *
     *  0: No debug,
     *  1: Error
     *  2: State change
     *  3: Informational
     *  4: Verbose
     */
    if (tls->debug == 1) {
        SSL_set_info_callback(session->ssl, tls_info_callback);
    }
    pthread_mutex_unlock(&ctx->mutex);
    return session;
}

/*
 * Chain inner TLS session I/O through an outer TLS session.
 * Used for TLS-in-TLS when connecting through an HTTPS proxy: the inner
 * (destination) SSL object's BIO is replaced with a BIO_f_ssl wrapper
 * around the outer (proxy) SSL object, so all inner TLS bytes flow
 * through the already-established outer TLS tunnel.
 */
static int tls_session_set_outer(void *inner_ptr, void *outer_ptr)
{
    struct tls_session *inner = (struct tls_session *) inner_ptr;
    struct tls_session *outer = (struct tls_session *) outer_ptr;
    BIO *bio;

    bio = BIO_new(BIO_f_ssl());
    if (!bio) {
        flb_error("[tls] could not create BIO for TLS-in-TLS tunnel");
        return -1;
    }

    /*
     * BIO_NOCLOSE: the outer SSL object must NOT be freed when this BIO
     * is freed; we manage its lifecycle via inner->outer_session.
     */
    BIO_set_ssl(bio, outer->ssl, BIO_NOCLOSE);
    SSL_set_bio(inner->ssl, bio, bio);
    inner->outer_session = outer;
    return 0;
}

static int tls_session_destroy(void *session)
{
    struct tls_session *ptr = session;
    struct tls_context *ctx;
    struct tls_context *outer_ctx;

    if (!ptr) {
        return 0;
    }
    ctx = ptr->parent;

    pthread_mutex_lock(&ctx->mutex);

    if (ptr->fd >= 0 && flb_socket_error(ptr->fd) == 0) {
        SSL_shutdown(ptr->ssl);
    }

    SSL_free(ptr->ssl);

    /*
     * If this session was chained over an outer TLS session (HTTPS proxy),
     * BIO_NOCLOSE ensured SSL_free above did not free the outer SSL object.
     * Free it explicitly now, under its own context mutex.
     */
    if (ptr->outer_session != NULL) {
        /* After session_set_outer(), the outer backend session is owned only
         * by the inner session; no path should independently use it or acquire
         * outer-context then inner-context locks for the same chained pair.
         */
        outer_ctx = ptr->outer_session->parent;
        pthread_mutex_lock(&outer_ctx->mutex);
        SSL_free(ptr->outer_session->ssl);
        flb_free(ptr->outer_session);
        pthread_mutex_unlock(&outer_ctx->mutex);
    }

    flb_free(ptr);

    pthread_mutex_unlock(&ctx->mutex);

    return 0;
}

static void tls_session_invalidate(void *session)
{
    struct tls_session *ptr = session;
    struct tls_context *ctx;

    if (ptr == NULL) {
        return;
    }

    ctx = ptr->parent;
    if (ctx == NULL) {
        ptr->fd = -1;
        return;
    }

    pthread_mutex_lock(&ctx->mutex);

    if (ptr->fd >= 0 && flb_socket_error(ptr->fd) == 0) {
        SSL_shutdown(ptr->ssl);
    }

    ptr->fd = -1;

    pthread_mutex_unlock(&ctx->mutex);
}

static const char *tls_session_alpn_get(void *session_)
{
    const unsigned char    *backend_alpn_buffer;
    unsigned int            backend_alpn_length;
    struct tls_session     *backend_session;
    struct flb_tls_session *session;

    session = (struct flb_tls_session *) session_;
    backend_session = (struct tls_session *) session->ptr;

    if (backend_session->alpn[0] == '\0') {
        backend_alpn_buffer = NULL;

        SSL_get0_alpn_selected(backend_session->ssl,
                               &backend_alpn_buffer,
                               &backend_alpn_length);

        if (backend_alpn_buffer != NULL) {
            if (backend_alpn_length >= FLB_TLS_ALPN_MAX_LENGTH) {
                backend_alpn_length = FLB_TLS_ALPN_MAX_LENGTH - 1;
            }

            strncpy(backend_session->alpn,
                    (char *) backend_alpn_buffer,
                    backend_alpn_length);
        }
    }

    return backend_session->alpn;
}

static void tls_log_io_error(int ssl_error, int saved_errno)
{
    unsigned long err_code;
    char err_buf[256];

    err_code = ERR_get_error();

    if (err_code != 0) {
        ERR_error_string_n(err_code, err_buf, sizeof(err_buf) - 1);
        flb_error("[tls] error: %s", err_buf);
    }
    else if (ssl_error == SSL_ERROR_SYSCALL && saved_errno != 0) {
        flb_error("[tls] syscall error: %s", strerror(saved_errno));
    }
    else if (ssl_error == SSL_ERROR_SYSCALL) {
        flb_error("[tls] error: unexpected EOF");
    }
    else {
        flb_error("[tls] unknown error (ssl_error=%d)", ssl_error);
    }
}

static int tls_net_read(struct flb_tls_session *session,
                        void *buf, size_t len)
{
    int ret;
    int ssl_ret;
    int saved_errno;
    struct tls_context *ctx;
    struct tls_session *backend_session;

    if (session->ptr == NULL) {
        flb_error("[tls] error: uninitialized backend session");

        return -1;
    }

    backend_session = (struct tls_session *) session->ptr;

    ctx = backend_session->parent;

    pthread_mutex_lock(&ctx->mutex);

    ERR_clear_error();

    errno = 0;
    ret = SSL_read(backend_session->ssl, buf, len);
    saved_errno = errno;

    if (ret <= 0) {
        ssl_ret = SSL_get_error(backend_session->ssl, ret);

        if (ssl_ret == SSL_ERROR_WANT_READ) {
            ret = FLB_TLS_WANT_READ;
        }
        else if (ssl_ret == SSL_ERROR_WANT_WRITE) {
            ret = FLB_TLS_WANT_WRITE;
        }
        else if (ssl_ret == SSL_ERROR_SYSCALL) {
            tls_log_io_error(ssl_ret, saved_errno);

            /* According to the documentation these are non-recoverable
             * errors so we don't need to screen them before saving them
             * to the net_error field.
             */

            if (saved_errno != 0) {
                session->connection->net_error = saved_errno;
            }
            else {
                session->connection->net_error = ECONNRESET;
            }

            ret = -1;
        }
        else if (ssl_ret == SSL_ERROR_ZERO_RETURN) {
            flb_debug("[tls] connection closed by the remote peer "
                      "(close_notify)");

            /*
             * The peer performed a clean TLS shutdown, so this session
             * is finished. Flag the connection as errored so it is not
             * reused: a reused session would keep hitting the cached
             * shutdown state and fail every subsequent read identically.
             * For a pooled upstream connection this makes
             * flb_upstream_conn_release() destroy it instead of
             * returning it to the keepalive pool.
             */
            session->connection->net_error = ECONNRESET;

            ret = -1;
        }
        else {
            tls_log_io_error(ssl_ret, saved_errno);
            session->connection->net_error = ECONNRESET;

            ret = -1;
        }
    }

    pthread_mutex_unlock(&ctx->mutex);
    return ret;
}

/*
 * Return the number of decrypted bytes the session holds that have not been
 * read yet. No socket readiness event is reported for this data.
 */
static int tls_net_pending(struct flb_tls_session *session)
{
    int ret;
    struct tls_context *ctx;
    struct tls_session *backend_session;

    if (session->ptr == NULL) {
        return 0;
    }

    backend_session = (struct tls_session *) session->ptr;

    ctx = backend_session->parent;

    pthread_mutex_lock(&ctx->mutex);
    ret = SSL_pending(backend_session->ssl);
    pthread_mutex_unlock(&ctx->mutex);

    return ret;
}

static int tls_net_write(struct flb_tls_session *session,
                         const void *data, size_t len)
{
    int ret;
    int ssl_ret;
    int saved_errno;
    size_t total = 0;
    struct tls_context *ctx;
    struct tls_session *backend_session;

    if (session->ptr == NULL) {
        flb_error("[tls] error: uninitialized backend session");

        return -1;
    }

    backend_session = (struct tls_session *) session->ptr;
    ctx = backend_session->parent;

    pthread_mutex_lock(&ctx->mutex);

    ERR_clear_error();

    errno = 0;
    ret = SSL_write(backend_session->ssl,
                    (unsigned char *) data + total,
                    len - total);
    saved_errno = errno;

    if (ret <= 0) {
        ssl_ret = SSL_get_error(backend_session->ssl, ret);

        if (ssl_ret == SSL_ERROR_WANT_WRITE) {
            ret = FLB_TLS_WANT_WRITE;
        }
        else if (ssl_ret == SSL_ERROR_WANT_READ) {
            ret = FLB_TLS_WANT_READ;
        }
        else if (ssl_ret == SSL_ERROR_SYSCALL) {
            tls_log_io_error(ssl_ret, saved_errno);

            /* According to the documentation these are non-recoverable
             * errors so we don't need to screen them before saving them
             * to the net_error field.
             */

            if (saved_errno != 0) {
                session->connection->net_error = saved_errno;
            }
            else {
                session->connection->net_error = ECONNRESET;
            }

            ret = -1;
        }
        else if (ssl_ret == SSL_ERROR_ZERO_RETURN) {
            flb_debug("[tls] connection closed by the remote peer "
                      "(close_notify)");

            /*
             * The peer performed a clean TLS shutdown, so this session
             * is finished. Flag the connection as errored so it is not
             * reused: a reused session would keep hitting the cached
             * shutdown state and fail every subsequent operation
             * identically. For a pooled upstream connection this makes
             * flb_upstream_conn_release() destroy it instead of
             * returning it to the keepalive pool.
             */
            session->connection->net_error = ECONNRESET;

            ret = -1;
        }
        else {
            tls_log_io_error(ssl_ret, saved_errno);
            session->connection->net_error = ECONNRESET;

            ret = -1;
        }
    }

    pthread_mutex_unlock(&ctx->mutex);

    /* Update counter and check if we need to continue writing */
    return ret;
}

int setup_hostname_validation(struct tls_session *session, const char *hostname)
{
    X509_VERIFY_PARAM *param;
    char normalized_ip[256];
    int ret;

    param = SSL_get0_param(session->ssl);

    if (!param) {
        flb_error("[tls] error: ssl context is invalid");
        return -1;
    }

    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (host_is_ip_literal(hostname, normalized_ip, sizeof(normalized_ip)) == FLB_TRUE) {
        ret = X509_VERIFY_PARAM_set1_ip_asc(param, normalized_ip);
    }
    else {
        ret = X509_VERIFY_PARAM_set1_host(param, hostname, 0);
    }

    if (!ret) {
        flb_error("[tls] error: hostname parameter vailidation is failed : %s",
                  hostname);
        return -1;
    }

    return 0;
}

static int tls_net_handshake(struct flb_tls *tls,
                             char *vhost,
                             void *ptr_session)
{
    int ret = 0;
    int ssl_error = 0;
    long ssl_code = 0;
    unsigned long err_code = 0;
    char err_buf[256];
    struct tls_session *session = ptr_session;
    struct tls_context *ctx;
    const char *x509_err;

    ctx = session->parent;
    pthread_mutex_lock(&ctx->mutex);

    if (!session->continuation_flag) {
        if (tls->mode == FLB_TLS_CLIENT_MODE ||
            tls->mode == FLB_TLS_CLIENT_MODE_DGRAM) {
            SSL_set_connect_state(session->ssl);

            if (ctx->alpn != NULL) {
                ret = SSL_set_alpn_protos(session->ssl,
                                          (const unsigned char *) &ctx->alpn[1],
                                          (unsigned int) ctx->alpn[0]);

                if (ret != 0) {
                    flb_error("[tls] error: alpn setup failed : %d", ret);
                    pthread_mutex_unlock(&ctx->mutex);
                    return -1;
                }
            }
        }
        else if (tls->mode == FLB_TLS_SERVER_MODE ||
                 tls->mode == FLB_TLS_SERVER_MODE_DGRAM) {
            SSL_set_accept_state(session->ssl);
        }
        else {
            flb_error("[tls] error: invalid tls mode : %d", tls->mode);
            pthread_mutex_unlock(&ctx->mutex);
            return -1;
        }

        if (vhost != NULL) {
            setup_sni(session, vhost);
        }
        else if (tls->vhost) {
            setup_sni(session, tls->vhost);
        }
    }

    if (tls->verify == FLB_TRUE &&
        tls->verify_hostname == FLB_TRUE) {
        if (vhost != NULL) {
            ret = setup_hostname_validation(session, vhost);
        }
        else if (tls->vhost) {
            ret = setup_hostname_validation(session, tls->vhost);
        }

        if (ret != 0) {
            pthread_mutex_unlock(&ctx->mutex);
            return -1;
        }
    }

    ERR_clear_error();

    if (tls->mode == FLB_TLS_CLIENT_MODE ||
        tls->mode == FLB_TLS_CLIENT_MODE_DGRAM) {
        ret = SSL_connect(session->ssl);
    }
    else if (tls->mode == FLB_TLS_SERVER_MODE ||
             tls->mode == FLB_TLS_SERVER_MODE_DGRAM) {
        ret = SSL_accept(session->ssl);
    }

    if (ret != 1) {
        ssl_error = SSL_get_error(session->ssl, ret);

        if (ssl_error != SSL_ERROR_WANT_READ &&
            ssl_error != SSL_ERROR_WANT_WRITE) {
            /* The SSL_ERROR_SYSCALL with errno value of 0 indicates unexpected
             *  EOF from the peer. This is fixed in OpenSSL 3.0.
             */

            if (ssl_error == SSL_ERROR_SYSCALL &&
                ERR_peek_error() == 0 &&
                errno == 0) {
                ssl_code = SSL_get_verify_result(session->ssl);
                if (ssl_code != X509_V_OK) {
                    /* Refer to: https://x509errors.org/ */
                    x509_err = X509_verify_cert_error_string(ssl_code);
                    flb_error("[tls] certificate verification failed, reason: %s (X509 code: %ld)", x509_err, ssl_code);
                }
                else {
                    flb_error("[tls] error: unexpected EOF");
                }
            }
            else {
                err_code = ERR_get_error();

                if (err_code != 0) {
                    ERR_error_string_n(err_code, err_buf, sizeof(err_buf)-1);
                    flb_error("[tls] error: %s", err_buf);
                }
                else {
                    flb_error("[tls] error: tls handshake failed (ssl_error=%d)",
                              ssl_error);
                }
            }

            pthread_mutex_unlock(&ctx->mutex);

            return -1;
        }

        if (ssl_error == SSL_ERROR_WANT_WRITE) {
            pthread_mutex_unlock(&ctx->mutex);

            session->continuation_flag = FLB_TRUE;

            return FLB_TLS_WANT_WRITE;
        }
        else if (ssl_error == SSL_ERROR_WANT_READ) {
            pthread_mutex_unlock(&ctx->mutex);

            session->continuation_flag = FLB_TRUE;

            return FLB_TLS_WANT_READ;
        }
    }

    session->continuation_flag = FLB_FALSE;

    pthread_mutex_unlock(&ctx->mutex);
    flb_trace("[tls] connection and handshake OK");
    return 0;
}

/* OpenSSL backend registration */
static struct flb_tls_backend tls_openssl = {
    .name                 = "openssl",
    .context_create       = tls_context_create,
    .context_reload       = tls_context_reload,
    .context_destroy      = tls_context_destroy,
    .context_alpn_set     = tls_context_alpn_set,
    .context_set_verify_client = tls_context_set_verify_client,
    .context_set_crl_file = tls_context_set_crl_file,
    .session_alpn_get     = tls_session_alpn_get,
    .set_minmax_proto     = tls_set_minmax_proto,
    .set_ciphers          = tls_set_ciphers,
    .session_create       = tls_session_create,
    .session_invalidate   = tls_session_invalidate,
    .session_destroy      = tls_session_destroy,
    .session_set_outer    = tls_session_set_outer,
    .net_read             = tls_net_read,
    .net_write            = tls_net_write,
    .net_handshake        = tls_net_handshake,
    .net_pending          = tls_net_pending,
#if defined(FLB_SYSTEM_WINDOWS)
    .set_certstore_name   = tls_set_certstore_name,
    .set_use_enterprise_store = tls_set_use_enterprise_store,
    .set_client_thumbprints   = tls_set_client_thumbprints,
#endif
};
