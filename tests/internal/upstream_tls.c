/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_upstream.h>
#include <fluent-bit/flb_upstream_conn.h>
#include <fluent-bit/flb_connection.h>
#include <fluent-bit/flb_pipe.h>
#include <fluent-bit/flb_socket.h>
#include <fluent-bit/tls/flb_tls.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_env.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_http_client.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_output.h>
#include <fluent-bit/flb_time.h>

#include "flb_tests_internal.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#ifdef FLB_HAVE_TLS

#ifdef FLB_SYSTEM_WINDOWS
#include <fluent-bit/flb_compat.h>
#else
#include <fcntl.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <openssl/bio.h>
#define FLB_TEST_HAVE_PROXY_STUB
#endif

struct test_backend_ctx {
    int invalidate_calls;
    int destroy_calls;
};

/* Private upstream lifetime must not affect engine-owned upstream traversal. */
void test_upstream_create_thread_safe_is_detached()
{
    int i;
    struct flb_config *config;
    struct flb_upstream *engine_upstream;
    struct flb_upstream *worker_upstream;

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (config == NULL) {
        return;
    }

    engine_upstream = flb_upstream_create(config, "127.0.0.1", 80, FLB_IO_TCP, NULL);
    TEST_CHECK(engine_upstream != NULL);
    if (engine_upstream == NULL) {
        flb_config_exit(config);
        return;
    }

    for (i = 0; i < 1000; i++) {
        worker_upstream = flb_upstream_create_thread_safe(config, "127.0.0.1", 80,
                                                          FLB_IO_TCP, NULL);
        TEST_CHECK(worker_upstream != NULL);
        if (worker_upstream == NULL) {
            break;
        }
        TEST_CHECK(flb_stream_is_thread_safe(&worker_upstream->base) == FLB_TRUE);
        TEST_CHECK(mk_list_entry_orphan(&worker_upstream->base._head) != 0);
        TEST_CHECK(config->upstreams.next == &engine_upstream->base._head);
        TEST_CHECK(config->upstreams.prev == &engine_upstream->base._head);
        flb_upstream_destroy(worker_upstream);
        TEST_CHECK(config->upstreams.next == &engine_upstream->base._head);
        TEST_CHECK(config->upstreams.prev == &engine_upstream->base._head);
    }

    flb_upstream_destroy(engine_upstream);
    flb_config_exit(config);
}

void test_upstream_url_tls_scheme(void)
{
    int i;
    struct flb_config *config;
    struct flb_upstream *upstream;
    struct flb_tls tls = {0};
    const char *urls[] = {
        "https://example.com",
        "https://example.com:8443"
    };
    int ports[] = {443, 8443};

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (config == NULL) {
        return;
    }

    for (i = 0; i < 2; i++) {
        upstream = flb_upstream_create_url(config, urls[i], FLB_IO_TCP, &tls);
        TEST_CHECK(upstream != NULL);
        if (upstream != NULL) {
            TEST_CHECK(flb_stream_is_secure(&upstream->base) == FLB_TRUE);
            TEST_CHECK(upstream->tcp_port == ports[i]);
            flb_upstream_destroy(upstream);
        }

        upstream = flb_upstream_create_url(config, urls[i], FLB_IO_TCP, NULL);
        TEST_CHECK(upstream == NULL);
    }

    upstream = flb_upstream_create_url(config, "http://example.com", FLB_IO_TCP, NULL);
    TEST_CHECK(upstream != NULL);
    if (upstream != NULL) {
        TEST_CHECK(flb_stream_is_secure(&upstream->base) == FLB_FALSE);
        TEST_CHECK(upstream->tcp_port == 80);
        flb_upstream_destroy(upstream);
    }

    flb_config_exit(config);
}

static int copy_file(const char *src, const char *dst)
{
    FILE *in;
    FILE *out;
    char buf[4096];
    size_t bytes;

    in = fopen(src, "rb");
    if (in == NULL) {
        return -1;
    }

    out = fopen(dst, "wb");
    if (out == NULL) {
        fclose(in);
        return -1;
    }

    while ((bytes = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, bytes, out) != bytes) {
            fclose(out);
            fclose(in);
            return -1;
        }
    }

    if (ferror(in)) {
        fclose(out);
        fclose(in);
        return -1;
    }

    fclose(out);
    fclose(in);

    return 0;
}

static int append_file(const char *path, const char *data)
{
    FILE *out;

    out = fopen(path, "ab");
    if (out == NULL) {
        return -1;
    }

    if (fwrite(data, 1, strlen(data), out) != strlen(data)) {
        fclose(out);
        return -1;
    }

    fclose(out);

    return 0;
}

static int reload_mutation_count;

static int test_reload_and_mutate_key(struct flb_tls *tls)
{
    reload_mutation_count++;

    return append_file(tls->key_file, "\n");
}

static void test_session_invalidate(void *session)
{
    struct test_backend_ctx *ctx = session;

    if (ctx != NULL) {
        ctx->invalidate_calls++;
    }
}

static int test_session_destroy(void *session)
{
    struct test_backend_ctx *ctx = session;

    if (ctx != NULL) {
        ctx->destroy_calls++;
    }

    return 0;
}

static int setup_conn(struct flb_connection *conn,
                      struct flb_upstream *upstream,
                      struct flb_config *config,
                      flb_pipefd_t *socket_pair)
{
    if (flb_pipe_create(socket_pair) != 0) {
        return -1;
    }

    config->is_shutting_down    = FLB_FALSE;
    upstream->base.config       = config;
    upstream->base.net.keepalive = FLB_FALSE;
    upstream->tcp_host          = "example";
    upstream->tcp_port          = 443;
    flb_upstream_queue_init(&upstream->queue);

    conn->fd          = socket_pair[0];
    conn->event.fd    = conn->fd;
    conn->event.status = 0;
    conn->stream      = (struct flb_stream *) upstream;
    conn->net         = &upstream->base.net;
    conn->net_error   = 0;

    mk_list_init(&conn->_head);
    mk_list_add(&conn->_head, &upstream->queue.busy_queue);

    return 0;
}

void test_prepare_destroy_conn_marks_tls_session_stale(void)
{
    struct test_backend_ctx backend_session = {0};
    struct flb_tls_backend backend_api = {0};
    struct flb_tls tls_context = {0};
    struct flb_tls_session tls_session = {0};
    struct flb_connection conn = {0};
    struct flb_upstream upstream = {0};
    struct flb_config config = {0};
    flb_pipefd_t socket_pair[2];

#ifdef FLB_SYSTEM_WINDOWS
    WSADATA wsa_data;
    WSAStartup(0x0201, &wsa_data);
#endif

    TEST_CHECK(setup_conn(&conn, &upstream, &config, socket_pair) == 0);

    backend_api.session_invalidate = test_session_invalidate;
    tls_context.api = &backend_api;
    tls_session.ptr = &backend_session;
    tls_session.tls = &tls_context;
    tls_session.connection = &conn;
    conn.tls_session = &tls_session;

    TEST_CHECK(flb_upstream_conn_release(&conn) == 0);

    TEST_CHECK(backend_session.invalidate_calls == 1);
    TEST_CHECK(conn.fd == -1);
    TEST_CHECK(conn.event.fd == -1);
    TEST_CHECK(mk_list_size(&upstream.queue.destroy_queue) == 1);
    TEST_CHECK(conn.shutdown_flag == FLB_TRUE);

    flb_pipe_close(socket_pair[1]);

#ifdef FLB_SYSTEM_WINDOWS
    WSACleanup();
#endif
}

void test_tls_session_destroy_no_double_free(void)
{
    struct test_backend_ctx backend_session = {0};
    struct flb_tls_backend backend_api = {0};
    struct flb_tls tls_context = {0};
    struct flb_tls_session *tls_session;
    struct flb_connection *conn;
    struct flb_upstream upstream = {0};
    struct flb_config config = {0};
    flb_pipefd_t socket_pair[2];

#ifdef FLB_SYSTEM_WINDOWS
    WSADATA wsa_data;
    WSAStartup(0x0201, &wsa_data);
#endif

    /* heap-allocate conn to match production; pending_destroy calls flb_free on it */
    conn = flb_calloc(1, sizeof(struct flb_connection));
    TEST_CHECK(conn != NULL);
    conn->dynamically_allocated = FLB_TRUE;
    TEST_CHECK(setup_conn(conn, &upstream, &config, socket_pair) == 0);

    backend_api.session_invalidate = test_session_invalidate;
    backend_api.session_destroy    = test_session_destroy;
    tls_context.api = &backend_api;

    /* heap-allocated to match production; flb_tls_session_destroy calls flb_free */
    tls_session = flb_calloc(1, sizeof(struct flb_tls_session));
    TEST_CHECK(tls_session != NULL);
    tls_session->ptr        = &backend_session;
    tls_session->tls        = &tls_context;
    tls_session->connection = conn;
    conn->tls_session       = tls_session;

    /* explicit destroy before release — the fix */
    TEST_CHECK(flb_tls_session_destroy(tls_session) == 0);
    TEST_CHECK(conn->tls_session == NULL);

    TEST_CHECK(flb_upstream_conn_release(conn) == 0);

    /* pending_destroy must not double-free the already-destroyed session */
    TEST_CHECK(flb_upstream_conn_pending_destroy(&upstream) == 0);
    TEST_CHECK(backend_session.destroy_calls == 1);

    flb_pipe_close(socket_pair[1]);

#ifdef FLB_SYSTEM_WINDOWS
    WSACleanup();
#endif
}

/*
 * Verify that flb_upstream_create creates a proxy_tls_context with
 * verify_hostname enabled when an https:// proxy is configured.
 */
void test_upstream_create_https_proxy_sets_tls_context(void)
{
    struct flb_config *config;
    struct flb_upstream *u;

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (config == NULL) {
        return;
    }

    config->http_proxy = "https://proxy.example.com:8080";

    u = flb_upstream_create(config, "dest.example.com", 443,
                            FLB_IO_TLS, NULL);
    TEST_CHECK(u != NULL);
    if (u == NULL) {
        config->http_proxy = NULL;
        flb_config_exit(config);
        return;
    }

    TEST_CHECK(u->proxy_tls_context != NULL);
    TEST_MSG("proxy_tls_context should be non-NULL for https:// proxy");

    if (u->proxy_tls_context != NULL) {
        TEST_CHECK(u->proxy_tls_context->verify_hostname == FLB_TRUE);
        TEST_MSG("proxy_tls_context should have verify_hostname enabled");
    }

    config->http_proxy = NULL;
    flb_upstream_destroy(u);
    flb_config_exit(config);
}

/*
 * Verify that flb_upstream_create does NOT create a proxy_tls_context
 * when a plain http:// proxy is configured.
 */
void test_upstream_create_http_proxy_no_tls_context(void)
{
    struct flb_config *config;
    struct flb_upstream *u;

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (config == NULL) {
        return;
    }

    config->http_proxy = "http://proxy.example.com:3128";

    u = flb_upstream_create(config, "dest.example.com", 80,
                            FLB_IO_TCP, NULL);
    TEST_CHECK(u != NULL);
    if (u == NULL) {
        config->http_proxy = NULL;
        flb_config_exit(config);
        return;
    }

    TEST_CHECK(u->proxy_tls_context == NULL);
    TEST_MSG("proxy_tls_context should be NULL for plain http:// proxy");

    config->http_proxy = NULL;
    flb_upstream_destroy(u);
    flb_config_exit(config);
}

void test_tls_reload_when_certificate_file_changes(void)
{
    int ret;
    char src_crt[4096];
    char src_key[4096];
    char *dst_crt;
    char *dst_key;
    struct flb_tls *tls;

    snprintf(src_crt, sizeof(src_crt), "%sdata/tls/certificate.pem",
             FLB_TESTS_DATA_PATH);
    snprintf(src_key, sizeof(src_key), "%sdata/tls/private_key.pem",
             FLB_TESTS_DATA_PATH);

    dst_crt = flb_test_tmpdir_cat("/flb_tls_reload_certificate.pem");
    dst_key = flb_test_tmpdir_cat("/flb_tls_reload_private_key.pem");
    TEST_CHECK(dst_crt != NULL);
    TEST_CHECK(dst_key != NULL);

    TEST_CHECK(copy_file(src_crt, dst_crt) == 0);
    TEST_CHECK(copy_file(src_key, dst_key) == 0);

    tls = flb_tls_create(FLB_TLS_SERVER_MODE,
                         FLB_TRUE,
                         0,
                         NULL,
                         NULL,
                         NULL,
                         dst_crt,
                         dst_key,
                         NULL);
    TEST_CHECK(tls != NULL);

    TEST_CHECK(flb_tls_reload_if_needed(tls) == 0);

    TEST_CHECK(append_file(dst_key, "\n") == 0);
    ret = flb_tls_reload_if_needed(tls);
    TEST_CHECK(ret == 1);

    flb_tls_destroy(tls);
    remove(dst_crt);
    remove(dst_key);
    flb_free(dst_crt);
    flb_free(dst_key);
}

#ifdef FLB_SYSTEM_LINUX
void test_tls_reload_when_certificate_file_is_replaced(void)
{
    char src_crt[4096];
    char src_key[4096];
    char *dst_crt;
    char *dst_key;
    char *replacement_key;
    struct stat st;
    struct flb_tls *tls;

    snprintf(src_crt, sizeof(src_crt), "%sdata/tls/certificate.pem",
             FLB_TESTS_DATA_PATH);
    snprintf(src_key, sizeof(src_key), "%sdata/tls/private_key.pem",
             FLB_TESTS_DATA_PATH);

    dst_crt = flb_test_tmpdir_cat("/flb_tls_replace_certificate.pem");
    dst_key = flb_test_tmpdir_cat("/flb_tls_replace_private_key.pem");
    replacement_key = flb_test_tmpdir_cat("/flb_tls_replacement_private_key.pem");
    TEST_CHECK(dst_crt != NULL);
    TEST_CHECK(dst_key != NULL);
    TEST_CHECK(replacement_key != NULL);

    TEST_CHECK(copy_file(src_crt, dst_crt) == 0);
    TEST_CHECK(copy_file(src_key, dst_key) == 0);
    TEST_CHECK(copy_file(src_key, replacement_key) == 0);

    tls = flb_tls_create(FLB_TLS_SERVER_MODE,
                         FLB_TRUE,
                         0,
                         NULL,
                         NULL,
                         NULL,
                         dst_crt,
                         dst_key,
                         NULL);
    TEST_CHECK(tls != NULL);

    TEST_CHECK(rename(replacement_key, dst_key) == 0);
    TEST_CHECK(stat(dst_key, &st) == 0);

    /* Make the inode the only observable difference from the cached status. */
    tls->key_file_status.size = (uint64_t) st.st_size;
    tls->key_file_status.device = (uint64_t) st.st_dev;
    tls->key_file_status.mtime = (uint64_t) st.st_mtime;
    tls->key_file_status.ctime = (uint64_t) st.st_ctime;
    tls->key_file_status.mtime_nsec = (uint64_t) st.st_mtim.tv_nsec;
    tls->key_file_status.ctime_nsec = (uint64_t) st.st_ctim.tv_nsec;

    TEST_CHECK(tls->key_file_status.inode != (uint64_t) st.st_ino);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == 1);

    flb_tls_destroy(tls);
    remove(dst_crt);
    remove(dst_key);
    remove(replacement_key);
    flb_free(dst_crt);
    flb_free(dst_key);
    flb_free(replacement_key);
}
#endif

void test_tls_reload_does_not_hide_concurrent_file_change(void)
{
    char src_crt[4096];
    char src_key[4096];
    char *dst_crt;
    char *dst_key;
    struct flb_tls_backend test_backend = {0};
    struct flb_tls_backend *openssl_backend;
    struct flb_tls *tls;

    snprintf(src_crt, sizeof(src_crt), "%sdata/tls/certificate.pem",
             FLB_TESTS_DATA_PATH);
    snprintf(src_key, sizeof(src_key), "%sdata/tls/private_key.pem",
             FLB_TESTS_DATA_PATH);

    dst_crt = flb_test_tmpdir_cat("/flb_tls_concurrent_certificate.pem");
    dst_key = flb_test_tmpdir_cat("/flb_tls_concurrent_private_key.pem");
    TEST_CHECK(dst_crt != NULL);
    TEST_CHECK(dst_key != NULL);

    TEST_CHECK(copy_file(src_crt, dst_crt) == 0);
    TEST_CHECK(copy_file(src_key, dst_key) == 0);

    tls = flb_tls_create(FLB_TLS_SERVER_MODE,
                         FLB_TRUE,
                         0,
                         NULL,
                         NULL,
                         NULL,
                         dst_crt,
                         dst_key,
                         NULL);
    TEST_CHECK(tls != NULL);

    openssl_backend = tls->api;
    test_backend.context_reload = test_reload_and_mutate_key;
    tls->api = &test_backend;
    reload_mutation_count = 0;

    TEST_CHECK(append_file(dst_key, "\n") == 0);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == 1);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == 1);
    TEST_CHECK(reload_mutation_count == 2);

    tls->api = openssl_backend;
    flb_tls_destroy(tls);
    remove(dst_crt);
    remove(dst_key);
    flb_free(dst_crt);
    flb_free(dst_key);
}

void test_tls_reload_reapplies_crl_file(void)
{
    char src_crt[4096];
    char src_key[4096];
    char *dst_crt;
    char *dst_key;
    struct flb_tls *tls;

    snprintf(src_crt, sizeof(src_crt), "%sdata/tls/certificate.pem",
             FLB_TESTS_DATA_PATH);
    snprintf(src_key, sizeof(src_key), "%sdata/tls/private_key.pem",
             FLB_TESTS_DATA_PATH);

    dst_crt = flb_test_tmpdir_cat("/flb_tls_crl_reload_certificate.pem");
    dst_key = flb_test_tmpdir_cat("/flb_tls_crl_reload_private_key.pem");
    TEST_CHECK(dst_crt != NULL);
    TEST_CHECK(dst_key != NULL);

    TEST_CHECK(copy_file(src_crt, dst_crt) == 0);
    TEST_CHECK(copy_file(src_key, dst_key) == 0);

    tls = flb_tls_create(FLB_TLS_SERVER_MODE,
                         FLB_TRUE,
                         0,
                         NULL,
                         NULL,
                         NULL,
                         dst_crt,
                         dst_key,
                         NULL);
    TEST_CHECK(tls != NULL);

    /*
     * A missing stored CRL makes reapplication observable: the reload must
     * fail instead of silently replacing the context without CRL checking.
     */
    tls->crl_file = flb_strdup("/nonexistent/fluent-bit-crl.pem");
    TEST_CHECK(tls->crl_file != NULL);

    TEST_CHECK(append_file(dst_key, "\n") == 0);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == -1);

    flb_tls_destroy(tls);
    remove(dst_crt);
    remove(dst_key);
    flb_free(dst_crt);
    flb_free(dst_key);
}

/*
 * Verify that flb_upstream_proxy_tls_setup() is a safe no-op when the
 * upstream has no HTTPS proxy in effect (proxy_tls_context == NULL).
 */
void test_upstream_proxy_tls_setup_noop_without_proxy(void)
{
    struct flb_config *config;
    struct flb_upstream *u;

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (config == NULL) {
        return;
    }

    u = flb_upstream_create(config, "dest.example.com", 80, FLB_IO_TCP, NULL);
    TEST_CHECK(u != NULL);
    if (u == NULL) {
        flb_config_exit(config);
        return;
    }

    TEST_CHECK(u->proxy_tls_context == NULL);
    TEST_CHECK(flb_upstream_proxy_tls_setup(u, FLB_TRUE, FLB_TRUE, NULL, NULL) == 0);
    TEST_CHECK(u->proxy_tls_context == NULL);

    flb_upstream_destroy(u);
    flb_config_exit(config);
}

/*
 * Verify that flb_upstream_proxy_tls_setup() rebuilds the proxy TLS context
 * using the caller-supplied ca_file/verify/verify_hostname instead of the
 * hardcoded defaults set by flb_upstream_create(), and that these settings
 * are independent from the destination TLS context.
 */
void test_upstream_proxy_tls_setup_configures_ca(void)
{
    struct flb_config *config;
    struct flb_upstream *u;
    char ca_file[4096];

    snprintf(ca_file, sizeof(ca_file), "%sdata/tls/certificate.pem",
             FLB_TESTS_DATA_PATH);

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (config == NULL) {
        return;
    }

    config->http_proxy = "https://proxy.example.com:8080";
    u = flb_upstream_create(config, "dest.example.com", 443, FLB_IO_TLS, NULL);
    config->http_proxy = NULL;

    TEST_CHECK(u != NULL);
    if (u == NULL) {
        flb_config_exit(config);
        return;
    }

    TEST_CHECK(u->proxy_tls_context != NULL);
    if (u->proxy_tls_context == NULL) {
        flb_upstream_destroy(u);
        flb_config_exit(config);
        return;
    }

    /* Hardcoded defaults from flb_upstream_create(): no CA, verify_hostname on. */
    TEST_CHECK(u->proxy_tls_context->ca_file == NULL);
    TEST_CHECK(u->proxy_tls_context->verify_hostname == FLB_TRUE);

    TEST_CHECK(flb_upstream_proxy_tls_setup(u, FLB_TRUE, FLB_FALSE,
                                            NULL, ca_file) == 0);

    TEST_CHECK(u->proxy_tls_context != NULL);
    if (u->proxy_tls_context != NULL) {
        TEST_CHECK(u->proxy_tls_context->ca_file != NULL);
        TEST_MSG("proxy_tls_context->ca_file should reflect tls.proxy.ca_file");
        if (u->proxy_tls_context->ca_file != NULL) {
            TEST_CHECK(strcmp(u->proxy_tls_context->ca_file, ca_file) == 0);
        }
        TEST_CHECK(u->proxy_tls_context->verify_hostname == FLB_FALSE);
        TEST_MSG("proxy_tls_context->verify_hostname should reflect tls.proxy.verify_hostname");

        /* The vhost is reused from the proxy hostname, independent of any
         * destination tls.vhost setting. */
        TEST_CHECK(u->proxy_tls_context->vhost != NULL);
        if (u->proxy_tls_context->vhost != NULL) {
            TEST_CHECK(strcmp(u->proxy_tls_context->vhost, "proxy.example.com") == 0);
        }
    }

    flb_upstream_destroy(u);
    flb_config_exit(config);
}

/* Invalid tls.proxy.ca_file/ca_path must fail output init. */
void test_output_proxy_tls_ca_check(void)
{
    struct flb_output_instance ins = {0};
    char valid_ca_file[4096];

    snprintf(valid_ca_file, sizeof(valid_ca_file), "%sdata/tls/proxy_stub_certificate.pem",
             FLB_TESTS_DATA_PATH);

    snprintf(ins.name, sizeof(ins.name), "test");
    ins.tls_proxy_verify = FLB_TRUE;

    /* No proxy CA configured: nothing to validate. */
    ins.tls_proxy_ca_file = NULL;
    ins.tls_proxy_ca_path = NULL;
    TEST_CHECK(flb_output_proxy_tls_ca_check(&ins) == 0);

    /* Invalid ca_file: must fail so the caller aborts output init. */
    ins.tls_proxy_ca_file = "/this/path/does/not/exist.pem";
    TEST_CHECK(flb_output_proxy_tls_ca_check(&ins) == -1);

    /* Valid ca_file: must succeed. */
    ins.tls_proxy_ca_file = valid_ca_file;
    TEST_CHECK(flb_output_proxy_tls_ca_check(&ins) == 0);
}

/*
 * Verify that the connection-scoped FLB_IO_PROXY_TLS flag (set by the fixed
 * flb_io.c proxy-connect path) never leaks into the shared stream's flags.
 * This directly protects flb_http_client.c's Host-header logic, which reads
 * the stream's FLB_IO_TLS flag to decide whether to omit the port.
 */
void test_io_proxy_tls_flag_does_not_leak_to_stream(void)
{
    struct flb_connection conn = {0};
    struct flb_upstream upstream = {0};
    struct flb_config config = {0};
    flb_pipefd_t socket_pair[2];

#ifdef FLB_SYSTEM_WINDOWS
    WSADATA wsa_data;
    WSAStartup(0x0201, &wsa_data);
#endif

    TEST_CHECK(setup_conn(&conn, &upstream, &config, socket_pair) == 0);

    /* Simulate what flb_io_net_connect() now does for an HTTPS proxy leg. */
    flb_connection_enable_flags(&conn, FLB_IO_PROXY_TLS);

    TEST_CHECK(flb_stream_get_flag_status(&upstream.base, FLB_IO_TLS) == FLB_FALSE);
    TEST_MSG("the shared stream must never observe FLB_IO_PROXY_TLS as FLB_IO_TLS");

    TEST_CHECK((flb_connection_get_flags(&conn) & FLB_IO_PROXY_TLS) != 0);
    TEST_CHECK((flb_connection_get_flags(&conn) & FLB_IO_TLS) == 0);

    flb_pipe_close(socket_pair[1]);
    flb_pipe_close(conn.fd);

#ifdef FLB_SYSTEM_WINDOWS
    WSACleanup();
#endif
}

/*
 * Regression test for the exact scenario edsiper flagged: a plain HTTP
 * destination on port 443 reached through an HTTPS proxy must keep ":443"
 * in its Host header. Before the fix, flb_io_net_connect() enabled
 * FLB_IO_TLS on the shared destination stream merely because the proxy leg
 * was TLS, which made flb_http_client.c's is_https_default_port check treat
 * the destination as HTTPS-on-default-port and drop the port.
 *
 * This test never performs any I/O: add_host_and_content_length() queues
 * the computed Host header onto flb_http_client's headers list at
 * flb_http_client() call time, before any network access is attempted.
 */
void test_http_client_host_header_not_polluted_by_proxy_tls(void)
{
    struct flb_connection conn = {0};
    struct flb_upstream upstream = {0};
    struct flb_config config = {0};
    struct flb_http_client *c;
    struct flb_kv *kv;
    struct mk_list *head;
    int found_with_port = FLB_FALSE;
    int found_without_port = FLB_FALSE;

    config.is_shutting_down  = FLB_FALSE;
    upstream.base.config     = &config;
    upstream.base.type       = FLB_UPSTREAM;
    upstream.base.transport  = FLB_TRANSPORT_TCP;
    /* Intentionally no FLB_IO_TLS here: this reproduces the fixed state
     * where only the proxy leg is TLS and the destination stream flags
     * are left untouched. */

    conn.type   = FLB_UPSTREAM_CONNECTION;
    conn.fd     = -1;
    conn.stream = (struct flb_stream *) &upstream;
    conn.net    = &upstream.base.net;

    c = flb_http_client(&conn, FLB_HTTP_GET, "/", NULL, 0,
                        "dest.example.com", 443, NULL, 0);
    TEST_CHECK(c != NULL);
    if (c == NULL) {
        return;
    }

    mk_list_foreach(head, &c->headers) {
        kv = mk_list_entry(head, struct flb_kv, _head);
        if (flb_sds_casecmp(kv->key, "Host", 4) == 0) {
            if (strcmp(kv->val, "dest.example.com:443") == 0) {
                found_with_port = FLB_TRUE;
            }
            else if (strcmp(kv->val, "dest.example.com") == 0) {
                found_without_port = FLB_TRUE;
            }
        }
    }

    TEST_CHECK(found_with_port == FLB_TRUE);
    TEST_MSG("Host header should retain :443 for a plain HTTP destination reached through an HTTPS proxy");
    TEST_CHECK(found_without_port == FLB_FALSE);
    TEST_MSG("Host header must not drop :443 due to proxy-only TLS being mistaken for destination TLS");

    flb_http_client_destroy(c);
}

#ifdef FLB_TEST_HAVE_PROXY_STUB
/*
 * Minimal loopback "HTTPS CONNECT proxy" used to exercise the real
 * flb_io_net_connect() path end-to-end: TCP connect, proxy TLS handshake,
 * HTTP CONNECT tunneling, and (optionally) a second, nested TLS handshake
 * for the destination leg, mirroring what a real HTTPS destination behind
 * an HTTPS proxy looks like on the wire.
 */
struct https_proxy_stub {
    int listen_fd;
    int port;
    pthread_t thread;
    SSL_CTX *ssl_ctx;
    int nested_tls;   /* also perform an inner TLS handshake after CONNECT */
    int outer_ok;     /* outer handshake + CONNECT ack completed */
    int inner_ok;     /* nested_tls only: inner handshake + echo round-trip ok */
};

static void *https_proxy_stub_thread(void *arg)
{
    struct https_proxy_stub *stub = (struct https_proxy_stub *) arg;
    int fd;
    SSL *ssl;
    char buf[1024];
    int n;

    fd = accept(stub->listen_fd, NULL, NULL);
    if (fd < 0) {
        return NULL;
    }

    ssl = SSL_new(stub->ssl_ctx);
    if (!ssl) {
        close(fd);
        return NULL;
    }
    SSL_set_fd(ssl, fd);

    if (SSL_accept(ssl) <= 0) {
        SSL_free(ssl);
        close(fd);
        return NULL;
    }

    /* Read (and discard) the CONNECT request. */
    n = SSL_read(ssl, buf, sizeof(buf) - 1);
    if (n <= 0) {
        SSL_free(ssl);
        close(fd);
        return NULL;
    }

    /* Acknowledge the tunnel. */
    n = SSL_write(ssl, "HTTP/1.1 200 Connection Established\r\n\r\n", 40);
    if (n <= 0) {
        SSL_free(ssl);
        close(fd);
        return NULL;
    }

    stub->outer_ok = FLB_TRUE;

    if (stub->nested_tls) {
        BIO *bio;
        SSL *inner_ssl;

        /*
         * Layer a second, inner TLS server handshake on top of the
         * already-established outer TLS stream, mirroring what
         * tls_session_set_outer()/BIO_f_ssl() do on the client side in
         * src/tls/openssl.c for the destination leg of TLS-in-TLS.
         */
        bio = BIO_new(BIO_f_ssl());
        if (bio != NULL) {
            BIO_set_ssl(bio, ssl, BIO_NOCLOSE);

            inner_ssl = SSL_new(stub->ssl_ctx);
            if (inner_ssl != NULL) {
                SSL_set_bio(inner_ssl, bio, bio);

                if (SSL_accept(inner_ssl) > 0) {
                    n = SSL_read(inner_ssl, buf, sizeof(buf) - 1);
                    if (n > 0) {
                        buf[n] = '\0';
                        if (strcmp(buf, "ping") == 0 &&
                            SSL_write(inner_ssl, "pong", 4) > 0) {
                            stub->inner_ok = FLB_TRUE;
                        }
                    }
                    SSL_shutdown(inner_ssl);
                }

                /* Frees 'bio' too; BIO_NOCLOSE above keeps 'ssl' alive. */
                SSL_free(inner_ssl);
            }
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);

    return NULL;
}

static int start_https_proxy_stub(struct https_proxy_stub *stub,
                                  const char *crt_file, const char *key_file,
                                  int nested_tls)
{
    struct sockaddr_in addr;
    socklen_t addr_len;
    int fd;
    int one = 1;

    memset(stub, 0, sizeof(*stub));
    stub->listen_fd = -1;
    stub->nested_tls = nested_tls;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    if (bind(fd, (struct sockaddr *) &addr, sizeof(addr)) != 0 ||
        listen(fd, 1) != 0) {
        close(fd);
        return -1;
    }

    addr_len = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *) &addr, &addr_len) != 0) {
        close(fd);
        return -1;
    }

    stub->listen_fd = fd;
    stub->port = ntohs(addr.sin_port);

    /*
     * TLS_server_method() requires OpenSSL >= 1.1.0; older builds (e.g. the
     * system OpenSSL on CentOS 7) only have the versioned SSLv23_*_method()
     * API, which src/tls/openssl.c already falls back to for the same
     * reason.
     */
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    stub->ssl_ctx = SSL_CTX_new(SSLv23_server_method());
#else
    stub->ssl_ctx = SSL_CTX_new(TLS_server_method());
#endif
    if (!stub->ssl_ctx) {
        close(fd);
        stub->listen_fd = -1;
        return -1;
    }

    if (SSL_CTX_use_certificate_file(stub->ssl_ctx, crt_file, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(stub->ssl_ctx, key_file, SSL_FILETYPE_PEM) != 1) {
        SSL_CTX_free(stub->ssl_ctx);
        stub->ssl_ctx = NULL;
        close(fd);
        stub->listen_fd = -1;
        return -1;
    }

    if (pthread_create(&stub->thread, NULL, https_proxy_stub_thread, stub) != 0) {
        SSL_CTX_free(stub->ssl_ctx);
        stub->ssl_ctx = NULL;
        close(fd);
        stub->listen_fd = -1;
        return -1;
    }

    return 0;
}

static void stop_https_proxy_stub(struct https_proxy_stub *stub)
{
    if (stub->listen_fd >= 0) {
        pthread_join(stub->thread, NULL);
        close(stub->listen_fd);
        stub->listen_fd = -1;
    }
    if (stub->ssl_ctx != NULL) {
        SSL_CTX_free(stub->ssl_ctx);
        stub->ssl_ctx = NULL;
    }
}

static struct flb_connection *build_proxy_test_connection(struct flb_upstream *u)
{
    struct flb_connection *conn;

    conn = flb_calloc(1, sizeof(struct flb_connection));
    if (conn == NULL) {
        return NULL;
    }

    conn->type                 = FLB_UPSTREAM_CONNECTION;
    conn->fd                   = -1;
    conn->event.fd              = -1;
    conn->dynamically_allocated = FLB_TRUE;
    conn->stream                = (struct flb_stream *) u;
    conn->net                   = &u->base.net;

    mk_list_init(&conn->_head);
    flb_upstream_queue_init(&u->queue);
    mk_list_add(&conn->_head, &u->queue.busy_queue);

    return conn;
}

static void destroy_proxy_test_connection(struct flb_connection *conn)
{
    if (conn == NULL) {
        return;
    }

    if (conn->fd > 0) {
        flb_socket_close(conn->fd);
        conn->fd = -1;
        conn->event.fd = -1;
    }

    /*
     * Do not free 'conn' here: build_proxy_test_connection() registered it
     * in u->queue.busy_queue with dynamically_allocated = TRUE, so
     * flb_upstream_destroy(u) will walk the queue and destroy/free it
     * (including any live tls_session) via destroy_conn(). Freeing it here
     * too would double-free the connection once flb_upstream_destroy() is
     * called.
     */
}

/*
 * A plain HTTP destination (no destination TLS context) reached through a
 * trusted HTTPS proxy: the proxy CONNECT tunnel must succeed once
 * tls.proxy.ca_file names a CA that trusts the proxy certificate, and the
 * connection must come back with FLB_IO_PROXY_TLS set while the shared
 * stream's FLB_IO_TLS flag stays untouched. Uses port 443 to also cover
 * edsiper's literal "plain HTTP destination on port 443" scenario.
 */
void test_proxy_connect_trusted_ca_succeeds(void)
{
    struct https_proxy_stub stub;
    struct flb_config *config;
    struct flb_upstream *u;
    struct flb_connection *conn;
    char crt_file[4096];
    char key_file[4096];
    char proxy_url[64];
    int ret;

    snprintf(crt_file, sizeof(crt_file), "%sdata/tls/proxy_stub_certificate.pem",
             FLB_TESTS_DATA_PATH);
    snprintf(key_file, sizeof(key_file), "%sdata/tls/proxy_stub_private_key.pem",
             FLB_TESTS_DATA_PATH);

    TEST_CHECK(start_https_proxy_stub(&stub, crt_file, key_file, FLB_FALSE) == 0);
    if (stub.listen_fd < 0) {
        return;
    }

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (config == NULL) {
        stop_https_proxy_stub(&stub);
        return;
    }

    snprintf(proxy_url, sizeof(proxy_url), "https://127.0.0.1:%d", stub.port);
    config->http_proxy = proxy_url;
    u = flb_upstream_create(config, "dest.example.com", 443, FLB_IO_TCP, NULL);
    config->http_proxy = NULL;

    TEST_CHECK(u != NULL);
    if (u == NULL) {
        flb_config_exit(config);
        stop_https_proxy_stub(&stub);
        return;
    }

    /* Trust the stub's self-signed certificate; hostname verification is
     * left off since the cert's CN does not match 127.0.0.1. */
    TEST_CHECK(flb_upstream_proxy_tls_setup(u, FLB_TRUE, FLB_FALSE,
                                            NULL, crt_file) == 0);

    conn = build_proxy_test_connection(u);
    TEST_CHECK(conn != NULL);
    if (conn != NULL) {
        ret = flb_io_net_connect(conn, NULL);
        TEST_CHECK(ret == 0);
        TEST_MSG("expected proxy CONNECT with a trusted CA to succeed");

        if (ret == 0) {
            TEST_CHECK((flb_connection_get_flags(conn) & FLB_IO_PROXY_TLS) != 0);
            TEST_CHECK(flb_stream_get_flag_status(&u->base, FLB_IO_TLS) == FLB_FALSE);
            TEST_MSG("destination stream must not be marked TLS by the proxy-only handshake");
        }

        destroy_proxy_test_connection(conn);
    }

    stop_https_proxy_stub(&stub);
    TEST_CHECK(stub.outer_ok == FLB_TRUE);

    flb_upstream_destroy(u);
    flb_config_exit(config);
}

/*
 * An HTTPS proxy whose certificate is not trusted (no tls.proxy.ca_file
 * configured, so verification falls back to the system trust store, which
 * does not know this self-signed test certificate) must cause the connect
 * to fail before any CONNECT request is sent.
 */
void test_proxy_connect_untrusted_ca_rejected(void)
{
    struct https_proxy_stub stub;
    struct flb_config *config;
    struct flb_upstream *u;
    struct flb_connection *conn;
    char crt_file[4096];
    char key_file[4096];
    char proxy_url[64];
    int ret;

    snprintf(crt_file, sizeof(crt_file), "%sdata/tls/proxy_stub_certificate.pem",
             FLB_TESTS_DATA_PATH);
    snprintf(key_file, sizeof(key_file), "%sdata/tls/proxy_stub_private_key.pem",
             FLB_TESTS_DATA_PATH);

    TEST_CHECK(start_https_proxy_stub(&stub, crt_file, key_file, FLB_FALSE) == 0);
    if (stub.listen_fd < 0) {
        return;
    }

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (config == NULL) {
        stop_https_proxy_stub(&stub);
        return;
    }

    snprintf(proxy_url, sizeof(proxy_url), "https://127.0.0.1:%d", stub.port);
    config->http_proxy = proxy_url;
    u = flb_upstream_create(config, "dest.example.com", 443, FLB_IO_TCP, NULL);
    config->http_proxy = NULL;

    TEST_CHECK(u != NULL);
    if (u == NULL) {
        flb_config_exit(config);
        stop_https_proxy_stub(&stub);
        return;
    }

    /* No CA configured: verification falls back to the system trust store,
     * which must not trust this self-signed test certificate. */
    TEST_CHECK(flb_upstream_proxy_tls_setup(u, FLB_TRUE, FLB_FALSE,
                                            NULL, NULL) == 0);

    conn = build_proxy_test_connection(u);
    TEST_CHECK(conn != NULL);
    if (conn != NULL) {
        ret = flb_io_net_connect(conn, NULL);
        TEST_CHECK(ret == -1);
        TEST_MSG("expected proxy CONNECT with an untrusted CA to be rejected");

        destroy_proxy_test_connection(conn);
    }

    stop_https_proxy_stub(&stub);
    TEST_CHECK(stub.outer_ok == FLB_FALSE);

    flb_upstream_destroy(u);
    flb_config_exit(config);
}

/*
 * End-to-end nested TLS-in-TLS coverage for an HTTPS destination reached
 * through an HTTPS proxy: after the outer proxy handshake and CONNECT ack,
 * flb_tls_session_create() must automatically chain a second, inner
 * destination TLS handshake through the outer session (session_set_outer),
 * and application data must round-trip correctly through both layers.
 */
void test_proxy_connect_https_destination_nested_tls(void)
{
    struct https_proxy_stub stub;
    struct flb_config *config;
    struct flb_tls *dest_tls;
    struct flb_upstream *u;
    struct flb_connection *conn;
    char crt_file[4096];
    char key_file[4096];
    char proxy_url[64];
    size_t out_len;
    char buf[16];
    int ret;

    snprintf(crt_file, sizeof(crt_file), "%sdata/tls/proxy_stub_certificate.pem",
             FLB_TESTS_DATA_PATH);
    snprintf(key_file, sizeof(key_file), "%sdata/tls/proxy_stub_private_key.pem",
             FLB_TESTS_DATA_PATH);

    TEST_CHECK(start_https_proxy_stub(&stub, crt_file, key_file, FLB_TRUE) == 0);
    if (stub.listen_fd < 0) {
        return;
    }

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (config == NULL) {
        stop_https_proxy_stub(&stub);
        return;
    }

    /* Destination TLS context: the same self-signed cert acts as its own
     * CA. Hostname verification is left off since the cert's CN does not
     * match 127.0.0.1. */
    dest_tls = flb_tls_create(FLB_TLS_CLIENT_MODE, FLB_TRUE, 0, NULL,
                              NULL, crt_file, NULL, NULL, NULL);
    TEST_CHECK(dest_tls != NULL);
    if (dest_tls == NULL) {
        flb_config_exit(config);
        stop_https_proxy_stub(&stub);
        return;
    }

    snprintf(proxy_url, sizeof(proxy_url), "https://127.0.0.1:%d", stub.port);
    config->http_proxy = proxy_url;
    u = flb_upstream_create(config, "dest.example.com", 443, FLB_IO_TLS, dest_tls);
    config->http_proxy = NULL;

    TEST_CHECK(u != NULL);
    if (u == NULL) {
        flb_tls_destroy(dest_tls);
        flb_config_exit(config);
        stop_https_proxy_stub(&stub);
        return;
    }

    TEST_CHECK(flb_upstream_proxy_tls_setup(u, FLB_TRUE, FLB_FALSE,
                                            NULL, crt_file) == 0);

    conn = build_proxy_test_connection(u);
    TEST_CHECK(conn != NULL);
    if (conn != NULL) {
        ret = flb_io_net_connect(conn, NULL);
        TEST_CHECK(ret == 0);
        TEST_MSG("expected proxy CONNECT + nested destination TLS handshake to succeed");

        if (ret == 0) {
            TEST_CHECK((flb_connection_get_flags(conn) & FLB_IO_PROXY_TLS) != 0);

            ret = flb_io_net_write(conn, "ping", 4, &out_len);
            TEST_CHECK(ret >= 0 && out_len == 4);

            if (ret >= 0 && out_len == 4) {
                memset(buf, 0, sizeof(buf));
                ret = flb_io_net_read(conn, buf, 4);
                TEST_CHECK(ret == 4);
                TEST_CHECK(strncmp(buf, "pong", 4) == 0);
                TEST_MSG("application data should round-trip through both TLS layers");
            }
        }

        destroy_proxy_test_connection(conn);
    }

    stop_https_proxy_stub(&stub);
    TEST_CHECK(stub.outer_ok == FLB_TRUE);
    TEST_CHECK(stub.inner_ok == FLB_TRUE);
    TEST_MSG("nested destination TLS handshake and encrypted echo should both succeed");

    /*
     * flb_upstream_destroy() only owns/frees proxy_tls_context; the
     * destination TLS context passed into flb_upstream_create() (dest_tls)
     * is owned by the caller, matching production where it belongs to the
     * output instance (ins->tls) and is freed independently.
     */
    flb_upstream_destroy(u);
    flb_tls_destroy(dest_tls);
    flb_config_exit(config);
}
#endif /* FLB_TEST_HAVE_PROXY_STUB */

/*
 * CRL (tls.crl_file) dispatch. These use a mock TLS backend (same approach as
 * the session tests above) to exercise the flb_tls_set_crl_file() wrapper
 * without any real OpenSSL context, certificates or network I/O.
 */
struct crl_mock_ctx {
    int calls;
    int ret;          /* value the mock returns */
};

static const char *crl_mock_last_path;

static int crl_mock_set_crl_file(void *ctx_backend, const char *crl_file)
{
    struct crl_mock_ctx *m = ctx_backend;

    m->calls++;
    crl_mock_last_path = crl_file;   /* wrapper forwards the pointer as-is */

    return m->ret;
}

/* A NULL tls context must be rejected */
void test_crl_set_null_tls(void)
{
    TEST_CHECK(flb_tls_set_crl_file(NULL, "x.pem") == -1);
}

/* The wrapper forwards ctx + path to the backend and propagates success */
void test_crl_dispatch_success(void)
{
    struct crl_mock_ctx mock = {0};
    struct flb_tls_backend api = {0};
    struct flb_tls tls = {0};
    const char *path = "/etc/crl.pem";

    mock.ret = 0;
    api.context_set_crl_file = crl_mock_set_crl_file;
    tls.api = &api;
    tls.ctx = &mock;
    crl_mock_last_path = NULL;

    TEST_CHECK(flb_tls_set_crl_file(&tls, path) == 0);
    TEST_CHECK(mock.calls == 1);
    TEST_CHECK(crl_mock_last_path == path);
    TEST_CHECK(tls.crl_file != NULL);
    TEST_CHECK(tls.crl_file != path);
    TEST_CHECK(strcmp(tls.crl_file, path) == 0);

    flb_free(tls.crl_file);
}

/* The wrapper propagates a backend failure */
void test_crl_dispatch_error(void)
{
    struct crl_mock_ctx mock = {0};
    struct flb_tls_backend api = {0};
    struct flb_tls tls = {0};

    mock.ret = -1;
    api.context_set_crl_file = crl_mock_set_crl_file;
    tls.api = &api;
    tls.ctx = &mock;

    TEST_CHECK(flb_tls_set_crl_file(&tls, "/bad.pem") == -1);
    TEST_CHECK(mock.calls == 1);
}

/* A backend without CRL support is a graceful no-op (backend not called) */
void test_crl_dispatch_unsupported(void)
{
    struct crl_mock_ctx mock = {0};
    struct flb_tls_backend api = {0};   /* context_set_crl_file stays NULL */
    struct flb_tls tls = {0};

    tls.api = &api;
    tls.ctx = &mock;

    TEST_CHECK(flb_tls_set_crl_file(&tls, "/whatever.pem") == 0);
    TEST_CHECK(mock.calls == 0);
}

struct groups_mock_ctx {
    int calls;
    int ret;
    const char *last_groups;
};

static int groups_mock_set_groups(struct flb_tls *tls, const char *groups)
{
    struct groups_mock_ctx *m = tls->ctx;

    m->calls++;
    m->last_groups = groups;

    return m->ret;
}

/* A supplied value must survive expansion and be nonempty on both paths. */
void test_groups_property(void)
{
    struct flb_input_plugin input_plugin = {0};
    struct flb_output_plugin output_plugin = {0};
    struct flb_input_instance input = {.name = "http.0"};
    struct flb_output_instance output = {.name = "http.0"};
    struct flb_config *config;
    const char *groups = "X25519MLKEM768:X25519";

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    input.config = config;
    input.p = &input_plugin;
    output.config = config;
    output.p = &output_plugin;

    TEST_CHECK(flb_input_set_property(&input, "tls.groups", "") == -1);
    TEST_CHECK(flb_output_set_property(&output, "tls.groups", "") == -1);
    TEST_CHECK(input.tls_groups == NULL);
    TEST_CHECK(output.tls_groups == NULL);

    TEST_CHECK(flb_env_set(config->env, "FLB_TEST_TLS_GROUPS", groups) >= 0);
    TEST_CHECK(flb_input_set_property(&input, "tls.groups", "${FLB_TEST_TLS_GROUPS}") == 0);
    TEST_CHECK(flb_output_set_property(&output, "tls.groups", "${FLB_TEST_TLS_GROUPS}") == 0);
    TEST_CHECK(input.tls_groups && strcmp(input.tls_groups, groups) == 0);
    TEST_CHECK(output.tls_groups && strcmp(output.tls_groups, groups) == 0);

    flb_sds_destroy(input.tls_groups);
    flb_sds_destroy(output.tls_groups);
    flb_config_exit(config);
}

/* Reject incomplete contexts and missing or empty lists before dispatch. */
void test_groups_set_null(void)
{
    struct groups_mock_ctx mock = {0};
    struct flb_tls_backend api = {0};
    struct flb_tls tls = {0};

    api.set_groups = groups_mock_set_groups;
    tls.ctx = &mock;

    TEST_CHECK(flb_tls_set_groups(NULL, "X25519") == -1);
    TEST_CHECK(flb_tls_set_groups(&tls, "X25519") == -1);
    tls.api = &api;
    TEST_CHECK(flb_tls_set_groups(&tls, NULL) == -1);
    TEST_CHECK(flb_tls_set_groups(&tls, "") == -1);
    tls.ctx = NULL;
    TEST_CHECK(flb_tls_set_groups(&tls, "X25519") == -1);
    TEST_CHECK(mock.calls == 0);
    TEST_CHECK(tls.groups == NULL);
}

/* The list reaches the backend as is and a private copy is kept for reloads */
void test_groups_dispatch_success(void)
{
    struct groups_mock_ctx mock = {0};
    struct flb_tls_backend api = {0};
    struct flb_tls tls = {0};
    const char *groups = "X25519MLKEM768:X25519";

    mock.ret = 0;
    api.set_groups = groups_mock_set_groups;
    tls.api = &api;
    tls.ctx = &mock;

    TEST_CHECK(flb_tls_set_groups(&tls, groups) == 0);
    TEST_CHECK(mock.calls == 1);
    TEST_CHECK(mock.last_groups == groups);
    TEST_CHECK(tls.groups != NULL);
    TEST_CHECK(tls.groups != groups);
    if (tls.groups != NULL) {
        TEST_CHECK(strcmp(tls.groups, groups) == 0);
        TEST_CHECK(flb_tls_set_groups(&tls, tls.groups) == 0);
        TEST_CHECK(mock.calls == 2);
        TEST_CHECK(tls.groups && strcmp(tls.groups, groups) == 0);
    }

    flb_free(tls.groups);
}

/* A list the backend rejects is an error and it is not remembered */
void test_groups_dispatch_error(void)
{
    struct groups_mock_ctx mock = {0};
    struct flb_tls_backend api = {0};
    struct flb_tls tls = {0};

    mock.ret = -1;
    api.set_groups = groups_mock_set_groups;
    tls.api = &api;
    tls.ctx = &mock;

    TEST_CHECK(flb_tls_set_groups(&tls, "NOTAGROUP") == -1);
    TEST_CHECK(mock.calls == 1);
    TEST_CHECK(tls.groups == NULL);
}

/* A backend without groups support must fail: the option is never ignored */
void test_groups_dispatch_unsupported(void)
{
    struct groups_mock_ctx mock = {0};
    struct flb_tls_backend api = {0};   /* set_groups stays NULL */
    struct flb_tls tls = {0};

    tls.api = &api;
    tls.ctx = &mock;

    TEST_CHECK(flb_tls_set_groups(&tls, "X25519") == -1);
    TEST_CHECK(mock.calls == 0);
    TEST_CHECK(tls.groups == NULL);
}

/* The real backend accepts a known list and rejects an unknown group */
void test_groups_backend_valid_and_invalid(void)
{
    struct flb_tls *tls;

    if (!TEST_CHECK(flb_tls_init() == 0)) {
        return;
    }

    tls = flb_tls_create(FLB_TLS_CLIENT_MODE,
                         FLB_FALSE,
                         0,
                         NULL,
                         NULL,
                         NULL,
                         NULL,
                         NULL,
                         NULL);
    TEST_CHECK(tls != NULL);
    if (tls == NULL) {
        return;
    }

    TEST_CHECK(tls->groups == NULL);

    TEST_CHECK(flb_tls_set_groups(tls, "P-256:P-384") == 0);
    TEST_CHECK(tls->groups != NULL);
    if (tls->groups != NULL) {
        TEST_CHECK(strcmp(tls->groups, "P-256:P-384") == 0);
    }

    /* a rejected list leaves the previous one in place */
    TEST_CHECK(flb_tls_set_groups(tls, "flb-not-a-group") == -1);
    TEST_CHECK(tls->groups != NULL);
    if (tls->groups != NULL) {
        TEST_CHECK(strcmp(tls->groups, "P-256:P-384") == 0);
    }

    /* one unknown name invalidates the whole list */
    TEST_CHECK(flb_tls_set_groups(tls, "P-256:flb-not-a-group") == -1);

    flb_tls_destroy(tls);
}

/* A context rebuilt on certificate rotation must get the groups again */
void test_tls_reload_reapplies_groups(void)
{
    char src_crt[4096];
    char src_key[4096];
    char *dst_crt;
    char *dst_key;
    struct flb_tls *tls = NULL;

    if (!TEST_CHECK(flb_tls_init() == 0)) {
        return;
    }

    snprintf(src_crt, sizeof(src_crt), "%sdata/tls/certificate.pem",
             FLB_TESTS_DATA_PATH);
    snprintf(src_key, sizeof(src_key), "%sdata/tls/private_key.pem",
             FLB_TESTS_DATA_PATH);

    dst_crt = flb_test_tmpdir_cat("/flb_tls_groups_reload_certificate.pem");
    dst_key = flb_test_tmpdir_cat("/flb_tls_groups_reload_private_key.pem");
    if (!TEST_CHECK(dst_crt != NULL) || !TEST_CHECK(dst_key != NULL) ||
        !TEST_CHECK(copy_file(src_crt, dst_crt) == 0) ||
        !TEST_CHECK(copy_file(src_key, dst_key) == 0)) {
        goto cleanup;
    }

    tls = flb_tls_create(FLB_TLS_SERVER_MODE,
                         FLB_TRUE,
                         0,
                         NULL,
                         NULL,
                         NULL,
                         dst_crt,
                         dst_key,
                         NULL);
    if (!TEST_CHECK(tls != NULL)) {
        goto cleanup;
    }

    /* A valid list survives the reload. */
    if (!TEST_CHECK(flb_tls_set_groups(tls, "P-256") == 0) ||
        !TEST_CHECK(append_file(dst_key, "\n") == 0) ||
        !TEST_CHECK(flb_tls_reload_if_needed(tls) == 1)) {
        goto cleanup;
    }
    TEST_CHECK(tls->groups != NULL && strcmp(tls->groups, "P-256") == 0);

    /*
     * An unknown stored group makes reapplication observable: the reload
     * must fail instead of silently replacing the context with one that
     * uses the default groups.
     */
    flb_free(tls->groups);
    tls->groups = flb_strdup("flb-not-a-group");
    if (!TEST_CHECK(tls->groups != NULL) || !TEST_CHECK(append_file(dst_key, "\n") == 0)) {
        goto cleanup;
    }
    TEST_CHECK(flb_tls_reload_if_needed(tls) == -1);

cleanup:
    if (tls) {
        flb_tls_destroy(tls);
    }
    if (dst_crt) {
        remove(dst_crt);
        flb_free(dst_crt);
    }
    if (dst_key) {
        remove(dst_key);
        flb_free(dst_key);
    }
}

struct tls_write_mock_ctx {
    int calls;
};

static int tls_write_mock_net_write(struct flb_tls_session *session,
                                    const void *data, size_t len)
{
    struct tls_write_mock_ctx *mock;

    (void) data;
    (void) len;

    mock = (struct tls_write_mock_ctx *) session->ptr;
    mock->calls++;

    return -1;
}

void test_tls_sync_write_zero_len(void)
{
    int ret;
    size_t written;
    struct tls_write_mock_ctx mock = {0};
    struct flb_tls_backend api = {0};
    struct flb_tls tls = {0};
    struct flb_tls_session session = {0};

    api.net_write = tls_write_mock_net_write;
    tls.api = &api;
    session.tls = &tls;
    session.ptr = &mock;

    written = 42;
    ret = flb_tls_net_write(&session, "", 0, &written);
    TEST_CHECK(ret == 0);
    TEST_CHECK(written == 0);
    TEST_CHECK(mock.calls == 0);
}

#ifdef FLB_TEST_HAVE_PROXY_STUB
struct tls_write_test_server {
    int listen_fd;
    int port;
    int release_pipe[2];
    int stall_mode;
    size_t expected_bytes;
    size_t received_bytes;
    int payload_valid;
    SSL_CTX *ssl_ctx;
    pthread_t thread;
};

static void *tls_write_test_server_thread(void *arg)
{
    int fd;
    int n;
    int buf_size;
    char ch;
    unsigned char buf[16384];
    size_t i;
    size_t batch;
    SSL *ssl;
    struct tls_write_test_server *srv;

    srv = (struct tls_write_test_server *) arg;
    buf_size = 4096;

    fd = accept(srv->listen_fd, NULL, NULL);
    if (fd < 0) {
        return NULL;
    }

    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_size, sizeof(buf_size));

    ssl = SSL_new(srv->ssl_ctx);
    if (ssl == NULL) {
        close(fd);
        return NULL;
    }

    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) != 1) {
        SSL_free(ssl);
        close(fd);
        return NULL;
    }

    if (srv->stall_mode == FLB_TRUE) {
        /* Hold the peer socket open without draining until the test signals exit. */
        while (read(srv->release_pipe[0], &ch, 1) < 0 && errno == EINTR) {
        }
    }
    else {
        srv->payload_valid = FLB_TRUE;
        batch = 0;

        while (srv->received_bytes < srv->expected_bytes) {
            n = SSL_read(ssl, buf, sizeof(buf));
            if (n <= 0) {
                srv->payload_valid = FLB_FALSE;
                break;
            }

            for (i = 0; i < (size_t) n; i++) {
                if (buf[i] != (unsigned char) ((srv->received_bytes + i) & 0xff)) {
                    srv->payload_valid = FLB_FALSE;
                    break;
                }
            }

            srv->received_bytes += (size_t) n;
            batch += (size_t) n;

            /* Pace reads so the transfer spans longer than io_timeout without stalling. */
            if (batch >= 262144 && srv->received_bytes < srv->expected_bytes) {
                flb_time_msleep(300);
                batch = 0;
            }
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);

    return NULL;
}

static int start_tls_write_test_server(struct tls_write_test_server *srv,
                                       const char *crt_file,
                                       const char *key_file,
                                       int stall_mode,
                                       size_t expected_bytes)
{
    int fd;
    int one;
    int buf_size;
    struct sockaddr_in addr;
    socklen_t addr_len;

    memset(srv, 0, sizeof(*srv));
    srv->listen_fd = -1;
    srv->release_pipe[0] = -1;
    srv->release_pipe[1] = -1;
    srv->stall_mode = stall_mode;
    srv->expected_bytes = expected_bytes;
    one = 1;
    buf_size = 4096;

    if (pipe(srv->release_pipe) != 0) {
        return -1;
    }

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        close(srv->release_pipe[0]);
        close(srv->release_pipe[1]);
        srv->release_pipe[0] = -1;
        srv->release_pipe[1] = -1;
        return -1;
    }

    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_size, sizeof(buf_size));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    if (bind(fd, (struct sockaddr *) &addr, sizeof(addr)) != 0 ||
        listen(fd, 1) != 0) {
        close(fd);
        close(srv->release_pipe[0]);
        close(srv->release_pipe[1]);
        srv->release_pipe[0] = -1;
        srv->release_pipe[1] = -1;
        return -1;
    }

    addr_len = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *) &addr, &addr_len) != 0) {
        close(fd);
        close(srv->release_pipe[0]);
        close(srv->release_pipe[1]);
        srv->release_pipe[0] = -1;
        srv->release_pipe[1] = -1;
        return -1;
    }

    srv->listen_fd = fd;
    srv->port = ntohs(addr.sin_port);

#if OPENSSL_VERSION_NUMBER < 0x10100000L
    srv->ssl_ctx = SSL_CTX_new(SSLv23_server_method());
#else
    srv->ssl_ctx = SSL_CTX_new(TLS_server_method());
#endif
    if (srv->ssl_ctx == NULL) {
        close(fd);
        close(srv->release_pipe[0]);
        close(srv->release_pipe[1]);
        srv->listen_fd = -1;
        srv->release_pipe[0] = -1;
        srv->release_pipe[1] = -1;
        return -1;
    }

    if (SSL_CTX_use_certificate_file(srv->ssl_ctx, crt_file, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(srv->ssl_ctx, key_file, SSL_FILETYPE_PEM) != 1) {
        SSL_CTX_free(srv->ssl_ctx);
        srv->ssl_ctx = NULL;
        close(fd);
        close(srv->release_pipe[0]);
        close(srv->release_pipe[1]);
        srv->listen_fd = -1;
        srv->release_pipe[0] = -1;
        srv->release_pipe[1] = -1;
        return -1;
    }

    if (pthread_create(&srv->thread, NULL, tls_write_test_server_thread, srv) != 0) {
        SSL_CTX_free(srv->ssl_ctx);
        srv->ssl_ctx = NULL;
        close(fd);
        close(srv->release_pipe[0]);
        close(srv->release_pipe[1]);
        srv->listen_fd = -1;
        srv->release_pipe[0] = -1;
        srv->release_pipe[1] = -1;
        return -1;
    }

    return 0;
}

static void stop_tls_write_test_server(struct tls_write_test_server *srv)
{
    char ch;

    ch = 'x';
    if (srv->release_pipe[1] >= 0) {
        if (write(srv->release_pipe[1], &ch, 1) < 0) {
            /* Ignore write errors during test teardown. */
        }
        close(srv->release_pipe[1]);
        srv->release_pipe[1] = -1;
    }

    if (srv->listen_fd >= 0) {
        shutdown(srv->listen_fd, SHUT_RDWR);
        pthread_join(srv->thread, NULL);
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }

    if (srv->release_pipe[0] >= 0) {
        close(srv->release_pipe[0]);
        srv->release_pipe[0] = -1;
    }

    if (srv->ssl_ctx != NULL) {
        SSL_CTX_free(srv->ssl_ctx);
        srv->ssl_ctx = NULL;
    }
}

/* Synchronous TLS writes must time out when the peer stops reading. */
void test_tls_sync_write_stalled_peer_timeout(void)
{
    int ret;
    int flags;
    int buf_size;
    size_t payload_len;
    size_t written;
    double elapsed;
    char crt_file[4096];
    char key_file[4096];
    unsigned char *payload;
    struct flb_time start;
    struct flb_time end;
    struct flb_config *config;
    struct flb_tls *tls;
    struct flb_upstream *u;
    struct flb_connection *conn;
    struct tls_write_test_server srv;

    payload_len = 2 * 1024 * 1024;
    buf_size = 4096;
    written = 0;

    snprintf(crt_file, sizeof(crt_file), "%sdata/tls/proxy_stub_certificate.pem",
             FLB_TESTS_DATA_PATH);
    snprintf(key_file, sizeof(key_file), "%sdata/tls/proxy_stub_private_key.pem",
             FLB_TESTS_DATA_PATH);

    payload = flb_calloc(1, payload_len);
    TEST_CHECK(payload != NULL);
    if (payload == NULL) {
        return;
    }

    if (!TEST_CHECK(start_tls_write_test_server(&srv, crt_file, key_file,
                                                FLB_TRUE, 0) == 0)) {
        flb_free(payload);
        return;
    }

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (config == NULL) {
        stop_tls_write_test_server(&srv);
        flb_free(payload);
        return;
    }

    tls = flb_tls_create(FLB_TLS_CLIENT_MODE, FLB_FALSE, 0, NULL,
                         NULL, NULL, NULL, NULL, NULL);
    TEST_CHECK(tls != NULL);
    if (tls == NULL) {
        flb_config_exit(config);
        stop_tls_write_test_server(&srv);
        flb_free(payload);
        return;
    }

    u = flb_upstream_create(config, "127.0.0.1", srv.port, FLB_IO_TLS, tls);
    TEST_CHECK(u != NULL);
    if (u == NULL) {
        flb_tls_destroy(tls);
        flb_config_exit(config);
        stop_tls_write_test_server(&srv);
        flb_free(payload);
        return;
    }

    flb_stream_disable_async_mode(&u->base);
    u->base.net.io_timeout = 1;

    conn = build_proxy_test_connection(u);
    TEST_CHECK(conn != NULL);
    if (conn != NULL) {
        conn->net_error = -1;
        ret = flb_io_net_connect(conn, NULL);
        TEST_CHECK(ret == 0);
        if (ret == 0) {
            setsockopt(conn->fd, SOL_SOCKET, SO_SNDBUF, &buf_size, sizeof(buf_size));

            flb_time_get(&start);
            ret = flb_io_net_write(conn, payload, payload_len, &written);
            flb_time_get(&end);

            TEST_CHECK(ret == -1);
            TEST_CHECK(conn->net_error == ETIMEDOUT);
            TEST_CHECK(errno == ETIMEDOUT);
            /*
             * Only complete write units are reported: with these socket
             * buffers the first one may not fit before the peer stalls.
             */
            TEST_CHECK(written < payload_len);

            elapsed = flb_time_to_double(&end) - flb_time_to_double(&start);
            TEST_CHECK(elapsed >= 0.5 && elapsed < 5.0);
            TEST_MSG("stalled TLS write of %zu bytes returned after %.3f seconds",
                     written, elapsed);

            flags = fcntl(conn->fd, F_GETFL, 0);
            TEST_CHECK(flags != -1 && (flags & O_NONBLOCK) == 0);
        }

        destroy_proxy_test_connection(conn);
    }

    stop_tls_write_test_server(&srv);
    flb_upstream_destroy(u);
    flb_tls_destroy(tls);
    flb_config_exit(config);
    flb_free(payload);
}

/* Continuous forward progress must refresh the idle write deadline. */
void test_tls_sync_write_slow_progress_succeeds(void)
{
    int ret;
    int flags;
    int buf_size;
    size_t i;
    size_t payload_len;
    size_t written;
    double elapsed;
    char crt_file[4096];
    char key_file[4096];
    unsigned char *payload;
    struct flb_time start;
    struct flb_time end;
    struct flb_config *config;
    struct flb_tls *tls;
    struct flb_upstream *u;
    struct flb_connection *conn;
    struct tls_write_test_server srv;

    payload_len = 2 * 1024 * 1024;
    buf_size = 4096;
    written = 0;

    snprintf(crt_file, sizeof(crt_file), "%sdata/tls/proxy_stub_certificate.pem",
             FLB_TESTS_DATA_PATH);
    snprintf(key_file, sizeof(key_file), "%sdata/tls/proxy_stub_private_key.pem",
             FLB_TESTS_DATA_PATH);

    payload = flb_malloc(payload_len);
    TEST_CHECK(payload != NULL);
    if (payload == NULL) {
        return;
    }

    for (i = 0; i < payload_len; i++) {
        payload[i] = (unsigned char) (i & 0xff);
    }

    if (!TEST_CHECK(start_tls_write_test_server(&srv, crt_file, key_file,
                                                FLB_FALSE, payload_len) == 0)) {
        flb_free(payload);
        return;
    }

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (config == NULL) {
        stop_tls_write_test_server(&srv);
        flb_free(payload);
        return;
    }

    tls = flb_tls_create(FLB_TLS_CLIENT_MODE, FLB_FALSE, 0, NULL,
                         NULL, NULL, NULL, NULL, NULL);
    TEST_CHECK(tls != NULL);
    if (tls == NULL) {
        flb_config_exit(config);
        stop_tls_write_test_server(&srv);
        flb_free(payload);
        return;
    }

    u = flb_upstream_create(config, "127.0.0.1", srv.port, FLB_IO_TLS, tls);
    TEST_CHECK(u != NULL);
    if (u == NULL) {
        flb_tls_destroy(tls);
        flb_config_exit(config);
        stop_tls_write_test_server(&srv);
        flb_free(payload);
        return;
    }

    flb_stream_disable_async_mode(&u->base);
    u->base.net.io_timeout = 1;

    conn = build_proxy_test_connection(u);
    TEST_CHECK(conn != NULL);
    if (conn != NULL) {
        conn->net_error = -1;
        ret = flb_io_net_connect(conn, NULL);
        TEST_CHECK(ret == 0);
        if (ret == 0) {
            setsockopt(conn->fd, SOL_SOCKET, SO_SNDBUF, &buf_size, sizeof(buf_size));

            flb_time_get(&start);
            ret = flb_io_net_write(conn, payload, payload_len, &written);
            flb_time_get(&end);

            TEST_CHECK(ret == (int) payload_len);
            TEST_CHECK(written == payload_len);
            TEST_CHECK(conn->net_error == -1);

            elapsed = flb_time_to_double(&end) - flb_time_to_double(&start);
            TEST_CHECK(elapsed >= 1.0);
            TEST_MSG("slow TLS write of %zu bytes completed in %.3f seconds",
                     written, elapsed);

            flags = fcntl(conn->fd, F_GETFL, 0);
            TEST_CHECK(flags != -1 && (flags & O_NONBLOCK) == 0);
        }

        /*
         * A completed write only means the kernel took the payload: let the
         * peer read the tail before closing, a close could discard it.
         */
        if (written == payload_len) {
            stop_tls_write_test_server(&srv);
        }

        destroy_proxy_test_connection(conn);
    }

    stop_tls_write_test_server(&srv);
    TEST_CHECK(srv.received_bytes == payload_len);
    TEST_CHECK(srv.payload_valid == FLB_TRUE);

    flb_upstream_destroy(u);
    flb_tls_destroy(tls);
    flb_config_exit(config);
    flb_free(payload);
}

struct tls_subrecord_peer {
    int fd;
    size_t expected_bytes;
    size_t received_bytes;
    int payload_valid;
    SSL_CTX *ssl_ctx;
};

static void *tls_subrecord_peer_thread(void *arg)
{
    int n;
    int raw_n;
    int buf_size;
    unsigned char raw_buf[1024];
    unsigned char plain_buf[4096];
    size_t i;
    BIO *rbio;
    BIO *wbio;
    SSL *ssl;
    struct tls_subrecord_peer *peer;

    peer = (struct tls_subrecord_peer *) arg;
    buf_size = 4096;

    ssl = SSL_new(peer->ssl_ctx);
    if (ssl == NULL) {
        return NULL;
    }

    SSL_set_fd(ssl, peer->fd);
    if (SSL_accept(ssl) != 1) {
        SSL_free(ssl);
        return NULL;
    }

    setsockopt(peer->fd, SOL_SOCKET, SO_RCVBUF, &buf_size, sizeof(buf_size));

    /*
     * Switch reads to a memory BIO fed from paced raw recv() calls so the
     * underlying socket genuinely drains 1 KiB every 100 ms instead of
     * letting SSL_read() pull a full 16 KiB record at once and then idle.
     */
    rbio = BIO_new(BIO_s_mem());
    wbio = BIO_new_socket(peer->fd, BIO_NOCLOSE);
    if (rbio == NULL || wbio == NULL) {
        BIO_free(rbio);
        BIO_free(wbio);
        SSL_free(ssl);
        return NULL;
    }
    SSL_set_bio(ssl, rbio, wbio);

    peer->payload_valid = FLB_TRUE;
    while (peer->received_bytes < peer->expected_bytes) {
        flb_time_msleep(100);
        raw_n = recv(peer->fd, raw_buf, sizeof(raw_buf), 0);
        if (raw_n <= 0) {
            peer->payload_valid = FLB_FALSE;
            break;
        }

        if (BIO_write(rbio, raw_buf, raw_n) != raw_n) {
            peer->payload_valid = FLB_FALSE;
            break;
        }

        while (peer->received_bytes < peer->expected_bytes) {
            n = SSL_read(ssl, plain_buf, sizeof(plain_buf));
            if (n > 0) {
                for (i = 0; i < (size_t) n; i++) {
                    if (plain_buf[i] != (unsigned char) ((peer->received_bytes + i) & 0xff)) {
                        peer->payload_valid = FLB_FALSE;
                        break;
                    }
                }
                peer->received_bytes += (size_t) n;
            }
            else {
                if (SSL_get_error(ssl, n) == SSL_ERROR_WANT_READ) {
                    break;
                }
                peer->payload_valid = FLB_FALSE;
                break;
            }
        }

        if (peer->payload_valid == FLB_FALSE) {
            break;
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);

    return NULL;
}

/* Partial socket progress within a single 16 KiB TLS record must refresh the deadline. */
void test_tls_sync_write_subrecord_progress_succeeds(void)
{
    int ret;
    int flags;
    int buf_size;
    int pair[2];
    size_t i;
    size_t payload_len;
    size_t written;
    double elapsed;
    char crt_file[4096];
    char key_file[4096];
    unsigned char *payload;
    pthread_t peer_thread;
    SSL_CTX *ssl_ctx;
    struct flb_time start;
    struct flb_time end;
    struct flb_config *config;
    struct flb_tls *tls;
    struct flb_upstream *u;
    struct flb_connection *conn;
    struct tls_subrecord_peer peer;

    payload_len = 32 * 1024;
    buf_size = 4096;
    written = 0;
    memset(&peer, 0, sizeof(peer));

    snprintf(crt_file, sizeof(crt_file), "%sdata/tls/proxy_stub_certificate.pem",
             FLB_TESTS_DATA_PATH);
    snprintf(key_file, sizeof(key_file), "%sdata/tls/proxy_stub_private_key.pem",
             FLB_TESTS_DATA_PATH);

    payload = flb_malloc(payload_len);
    TEST_CHECK(payload != NULL);
    if (payload == NULL) {
        return;
    }

    for (i = 0; i < payload_len; i++) {
        payload[i] = (unsigned char) (i & 0xff);
    }

    if (!TEST_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0)) {
        flb_free(payload);
        return;
    }

#if OPENSSL_VERSION_NUMBER < 0x10100000L
    ssl_ctx = SSL_CTX_new(SSLv23_server_method());
#else
    ssl_ctx = SSL_CTX_new(TLS_server_method());
#endif
    TEST_CHECK(ssl_ctx != NULL);
    if (ssl_ctx == NULL) {
        close(pair[0]);
        close(pair[1]);
        flb_free(payload);
        return;
    }

    if (!TEST_CHECK(SSL_CTX_use_certificate_file(ssl_ctx, crt_file,
                                                 SSL_FILETYPE_PEM) == 1 &&
                    SSL_CTX_use_PrivateKey_file(ssl_ctx, key_file,
                                                SSL_FILETYPE_PEM) == 1)) {
        SSL_CTX_free(ssl_ctx);
        close(pair[0]);
        close(pair[1]);
        flb_free(payload);
        return;
    }

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (config == NULL) {
        SSL_CTX_free(ssl_ctx);
        close(pair[0]);
        close(pair[1]);
        flb_free(payload);
        return;
    }

    tls = flb_tls_create(FLB_TLS_CLIENT_MODE, FLB_FALSE, 0, NULL,
                         NULL, NULL, NULL, NULL, NULL);
    TEST_CHECK(tls != NULL);
    if (tls == NULL) {
        flb_config_exit(config);
        SSL_CTX_free(ssl_ctx);
        close(pair[0]);
        close(pair[1]);
        flb_free(payload);
        return;
    }

    u = flb_upstream_create(config, "127.0.0.1", 443, FLB_IO_TLS, tls);
    TEST_CHECK(u != NULL);
    if (u == NULL) {
        flb_tls_destroy(tls);
        flb_config_exit(config);
        SSL_CTX_free(ssl_ctx);
        close(pair[0]);
        close(pair[1]);
        flb_free(payload);
        return;
    }

    flb_stream_disable_async_mode(&u->base);
    u->base.net.io_timeout = 1;

    peer.fd = pair[1];
    peer.expected_bytes = payload_len;
    peer.ssl_ctx = ssl_ctx;

    if (!TEST_CHECK(pthread_create(&peer_thread, NULL,
                                   tls_subrecord_peer_thread, &peer) == 0)) {
        flb_upstream_destroy(u);
        flb_tls_destroy(tls);
        flb_config_exit(config);
        SSL_CTX_free(ssl_ctx);
        close(pair[0]);
        close(pair[1]);
        flb_free(payload);
        return;
    }

    conn = build_proxy_test_connection(u);
    TEST_CHECK(conn != NULL);
    if (conn != NULL) {
        conn->fd = pair[0];
        conn->event.fd = pair[0];
        conn->net_error = -1;
        conn->ts_connect_timeout = time(NULL) + 5;

        ret = flb_tls_session_create(tls, conn, NULL);
        TEST_CHECK(ret == 0);
        if (ret == 0) {
            setsockopt(conn->fd, SOL_SOCKET, SO_SNDBUF, &buf_size, sizeof(buf_size));

            flb_time_get(&start);
            ret = flb_io_net_write(conn, payload, payload_len, &written);
            flb_time_get(&end);

            TEST_CHECK(ret == (int) payload_len);
            TEST_CHECK(written == payload_len);
            TEST_CHECK(conn->net_error == -1);

            elapsed = flb_time_to_double(&end) - flb_time_to_double(&start);
            TEST_CHECK(elapsed >= 1.5);
            TEST_MSG("sub-record slow TLS write of %zu bytes completed in %.3f seconds",
                     written, elapsed);

            flags = fcntl(conn->fd, F_GETFL, 0);
            TEST_CHECK(flags != -1 && (flags & O_NONBLOCK) == 0);
        }

        destroy_proxy_test_connection(conn);
    }
    else {
        close(pair[0]);
    }

    pthread_join(peer_thread, NULL);
    close(pair[1]);
    TEST_CHECK(peer.received_bytes == payload_len);
    TEST_CHECK(peer.payload_valid == FLB_TRUE);

    flb_upstream_destroy(u);
    flb_tls_destroy(tls);
    flb_config_exit(config);
    SSL_CTX_free(ssl_ctx);
    flb_free(payload);
}
#endif
#endif

TEST_LIST = {
#ifdef FLB_HAVE_TLS
    {"upstream_create_thread_safe_is_detached", test_upstream_create_thread_safe_is_detached},
    {"upstream_url_tls_scheme", test_upstream_url_tls_scheme},
    {"prepare_destroy_conn_marks_tls_session_stale", test_prepare_destroy_conn_marks_tls_session_stale},
    {"tls_session_destroy_no_double_free", test_tls_session_destroy_no_double_free},
    {"upstream_create_https_proxy_sets_tls_context", test_upstream_create_https_proxy_sets_tls_context},
    {"upstream_create_http_proxy_no_tls_context", test_upstream_create_http_proxy_no_tls_context},
    {"tls_reload_when_certificate_file_changes", test_tls_reload_when_certificate_file_changes},
#ifdef FLB_SYSTEM_LINUX
    {"tls_reload_when_certificate_file_is_replaced", test_tls_reload_when_certificate_file_is_replaced},
#endif
    {"tls_reload_does_not_hide_concurrent_file_change",
     test_tls_reload_does_not_hide_concurrent_file_change},
    {"tls_reload_reapplies_crl_file", test_tls_reload_reapplies_crl_file},
    {"upstream_proxy_tls_setup_noop_without_proxy", test_upstream_proxy_tls_setup_noop_without_proxy},
    {"upstream_proxy_tls_setup_configures_ca", test_upstream_proxy_tls_setup_configures_ca},
    {"output_proxy_tls_ca_check", test_output_proxy_tls_ca_check},
    {"io_proxy_tls_flag_does_not_leak_to_stream", test_io_proxy_tls_flag_does_not_leak_to_stream},
    {"http_client_host_header_not_polluted_by_proxy_tls",
     test_http_client_host_header_not_polluted_by_proxy_tls},
#ifdef FLB_TEST_HAVE_PROXY_STUB
    {"proxy_connect_trusted_ca_succeeds", test_proxy_connect_trusted_ca_succeeds},
    {"proxy_connect_untrusted_ca_rejected", test_proxy_connect_untrusted_ca_rejected},
    {"proxy_connect_https_destination_nested_tls", test_proxy_connect_https_destination_nested_tls},
    {"tls_sync_write_stalled_peer_timeout", test_tls_sync_write_stalled_peer_timeout},
    {"tls_sync_write_slow_progress_succeeds", test_tls_sync_write_slow_progress_succeeds},
    {"tls_sync_write_subrecord_progress_succeeds", test_tls_sync_write_subrecord_progress_succeeds},
#endif
    {"crl_set_null_tls", test_crl_set_null_tls},
    {"crl_dispatch_success", test_crl_dispatch_success},
    {"crl_dispatch_error", test_crl_dispatch_error},
    {"crl_dispatch_unsupported", test_crl_dispatch_unsupported},
    {"groups_property", test_groups_property},
    {"groups_set_null", test_groups_set_null},
    {"groups_dispatch_success", test_groups_dispatch_success},
    {"groups_dispatch_error", test_groups_dispatch_error},
    {"groups_dispatch_unsupported", test_groups_dispatch_unsupported},
    {"groups_backend_valid_and_invalid", test_groups_backend_valid_and_invalid},
    {"tls_reload_reapplies_groups", test_tls_reload_reapplies_groups},
    {"tls_sync_write_zero_len", test_tls_sync_write_zero_len},
#endif
    {0}
};
