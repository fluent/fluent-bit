/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_error.h>
#include <fluent-bit/flb_socket.h>
#include <fluent-bit/flb_http_client.h>
#include <fluent-bit/flb_kv.h>

#ifndef FLB_SYSTEM_WINDOWS
#include <unistd.h>
#endif

#include "flb_tests_internal.h"

#ifdef FLB_TEST_HTTP_REALLOC_WRAP
static void *fail_realloc_for;

void *__real_realloc(void *ptr, size_t size);

void *__wrap_realloc(void *ptr, size_t size)
{
    if (fail_realloc_for != NULL && ptr == fail_realloc_for) {
        fail_realloc_for = NULL;
        errno = ENOMEM;
        return NULL;
    }
    return __real_realloc(ptr, size);
}
#endif

struct test_ctx {
    struct flb_upstream   *u;
    struct flb_connection *u_conn;
    struct flb_config     *config;
};

struct test_ctx* test_ctx_create()
{
    struct test_ctx *ret_ctx = NULL;

    ret_ctx = flb_malloc(sizeof(struct test_ctx));
    if (!TEST_CHECK(ret_ctx != NULL)) {
        flb_errno();
        TEST_MSG("flb_malloc(test_ctx) failed");
        return NULL;
    }
    ret_ctx->u = NULL;
    ret_ctx->u_conn = NULL;

    ret_ctx->config = flb_config_init();
    if(!TEST_CHECK(ret_ctx->config != NULL)) {
        TEST_MSG("flb_config_init failed");
        flb_free(ret_ctx);
        return NULL;
    }

    ret_ctx->u = flb_upstream_create(ret_ctx->config, "127.0.0.1", 80, FLB_IO_TCP_KA, NULL);
    if (!TEST_CHECK(ret_ctx->u != NULL)) {
        TEST_MSG("flb_upstream_create failed");
        flb_config_exit(ret_ctx->config);
        flb_free(ret_ctx);
        return NULL;
    }

    ret_ctx->u_conn = flb_calloc(1, sizeof(struct flb_connection));
    if(!TEST_CHECK(ret_ctx->u_conn != NULL)) {
        flb_errno();
        TEST_MSG("flb_malloc(flb_connection) failed");
        flb_upstream_destroy(ret_ctx->u);
        flb_config_exit(ret_ctx->config);
        flb_free(ret_ctx);
        return NULL;
    }

    ret_ctx->u_conn->upstream = ret_ctx->u;

    return ret_ctx;
}

int test_ctx_destroy(struct test_ctx* ctx)
{
    if (!TEST_CHECK(ctx != NULL)) {
        return -1;
    }
    if (ctx->u_conn) {
        flb_free(ctx->u_conn);
    }
    if (ctx->u) {
        flb_upstream_destroy(ctx->u);
    }
    if (ctx->config) {
        flb_config_exit(ctx->config);
    }

    flb_free(ctx);
    return 0;
}

void test_http_buffer_increase()
{
    int ret;
    size_t s;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    struct flb_http_client_response *resp;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    /* Create HTTP client instance */
    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, 0);
    TEST_CHECK(c != NULL);

    /* Do buffer tests */
    resp = &c->resp;
    TEST_CHECK(resp->data_len == 0);
    TEST_CHECK(resp->data_size == FLB_HTTP_DATA_SIZE_MAX);
    TEST_CHECK(resp->data_size_max == FLB_HTTP_DATA_SIZE_MAX);

    /* Invalid size */
    ret = flb_http_buffer_size(c, 1);
    TEST_CHECK(ret == -1);

    /* Increase max size to 8KB */
    flb_http_buffer_size(c, 8192);

    /* Request to allocate +4KB */
    ret = flb_http_buffer_increase(c, 4096, &s);
    TEST_CHECK(ret == 0);
    TEST_CHECK(s == 4096);

    /* Request to allocate 1 byte, it should fail */
    ret = flb_http_buffer_increase(c, 1, &s);
    TEST_CHECK(ret == -1);

    /* Test unlimited */
    flb_http_buffer_size(c, 0);
    ret = flb_http_buffer_increase(c, 1, &s);
    TEST_CHECK(ret == 0 && s == 1);

    /* Payload test */
    memcpy(c->resp.data, "00abc11def22ghi__PAYLOAD__8yz9900", 33);
    c->resp.data[33] = '\0';
    c->resp.data_len = 33;
    c->resp.payload = c->resp.data + 15;
    c->resp.payload_size = 11;

    ret = flb_http_buffer_increase(c, 819200, &s);
    TEST_CHECK(ret == 0);

    ret = strncmp(c->resp.payload, "__PAYLOAD__", 11);
    TEST_CHECK(ret == 0);

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_add_get_header()
{
    struct test_ctx *ctx;
    struct flb_http_client *c;
    flb_sds_t ret_str;
    char *ua = "Fluent-Bit";
    char *host = "127.0.0.1:80";
    int ret;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    /* Create HTTP client instance */
    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, 0);
    if(!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* Check User-Agent */
    ret = flb_http_add_header(c, "User-Agent", 10, ua, strlen(ua));
    TEST_CHECK(ret == 0);

    ret_str = flb_http_get_header(c, "User-Agent", 10);
    if (!TEST_CHECK(ret_str != NULL)) {
        TEST_MSG("flb_http_get_header failed");
        flb_http_client_destroy(c);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    if (!TEST_CHECK(flb_sds_cmp(ret_str, ua, strlen(ua)) == 0)) {
        TEST_MSG("strcmp failed. got=%s expect=%s", ret_str, ua);
    }
    flb_sds_destroy(ret_str);


    /* Check Host */
    ret_str = flb_http_get_header(c, "Host", 4);
    if (!TEST_CHECK(ret_str != NULL)) {
        TEST_MSG("flb_http_get_header failed");
        flb_http_client_destroy(c);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    if (!TEST_CHECK(flb_sds_cmp(ret_str, host, strlen(host)) == 0)) {
        TEST_MSG("strcmp failed. got=%s expect=%s", ret_str, host);
    }

    flb_sds_destroy(ret_str);
    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_set_keepalive()
{
    struct test_ctx *ctx;
    struct flb_http_client *c;
    flb_sds_t ret_str;
    int ret;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    /* Create HTTP client instance */
    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, 0);
    if(!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* Set keepalive header */
    ret = flb_http_set_keepalive(c);
    TEST_CHECK(ret == 0);

    ret_str = flb_http_get_header(c, FLB_HTTP_HEADER_CONNECTION,
                                  strlen(FLB_HTTP_HEADER_CONNECTION));
    if (!TEST_CHECK(ret_str != NULL)) {
        TEST_MSG("flb_get_header failed");
        flb_http_client_destroy(c);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* Compare */
    if (!TEST_CHECK(flb_sds_cmp(ret_str, FLB_HTTP_HEADER_KA, strlen(FLB_HTTP_HEADER_KA)) == 0)) {
        TEST_MSG("strcmp failed. got=%s expect=%s", ret_str, FLB_HTTP_HEADER_KA);
    }
    flb_sds_destroy(ret_str);
    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_strip_port_from_host()
{
    struct test_ctx *ctx;
    struct flb_http_client *c;
    flb_sds_t ret_str;
    char *host_port = "127.0.0.1:80";
    char *host = "127.0.0.1";
    int ret;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    /* Create HTTP client instance */
    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, 0);
    if(!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* Check Host. It should contain port number */
    ret_str = flb_http_get_header(c, "Host", 4);
    if (!TEST_CHECK(ret_str != NULL)) {
        TEST_MSG("flb_http_get_header failed");
        flb_http_client_destroy(c);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    if (!TEST_CHECK(flb_sds_cmp(ret_str, host_port, strlen(host_port)) == 0)) {
        TEST_MSG("strcmp failed. got=%s expect=%s", ret_str, host_port);
    }
    flb_sds_destroy(ret_str);


    ret = flb_http_strip_port_from_host(c);
    TEST_CHECK(ret == 0);

    /* Check Host. Port number should be removed. */
    ret_str = flb_http_get_header(c, "Host", 4);
    if (!TEST_CHECK(ret_str != NULL)) {
        TEST_MSG("flb_http_get_header failed");
        flb_http_client_destroy(c);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    if (!TEST_CHECK(flb_sds_cmp(ret_str, host, strlen(host)) == 0)) {
        TEST_MSG("strcmp failed. got=%s expect=%s", ret_str, host);
    }

    flb_sds_destroy(ret_str);
    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_encoding_gzip()
{
    struct test_ctx *ctx;
    struct flb_http_client *c;
    flb_sds_t ret_str;
    char *gzip = "gzip";
    int ret;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    /* Create HTTP client instance */
    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, 0);
    if(!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* Check encoding. It should be error */
    ret_str = flb_http_get_header(c, FLB_HTTP_HEADER_CONTENT_ENCODING,
                                  strlen(FLB_HTTP_HEADER_CONTENT_ENCODING));
    if (!TEST_CHECK(ret_str == NULL)) {
        TEST_MSG("Got encoding? Header:%s", ret_str);
        flb_sds_destroy(ret_str);
        flb_http_client_destroy(c);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    ret = flb_http_set_content_encoding_gzip(c);
    TEST_CHECK(ret == 0);

    /* Check Encoding */
    ret_str = flb_http_get_header(c, FLB_HTTP_HEADER_CONTENT_ENCODING,
                                  strlen(FLB_HTTP_HEADER_CONTENT_ENCODING));
    if (!TEST_CHECK(ret_str != NULL)) {
        TEST_MSG("flb_http_get_header failed");
        flb_http_client_destroy(c);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    if (!TEST_CHECK(flb_sds_cmp(ret_str, gzip, strlen(gzip)) == 0)) {
        TEST_MSG("strcmp failed. got=%s expect=%s", ret_str, gzip);
    }

    flb_sds_destroy(ret_str);
    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_add_basic_auth_header()
{
    struct test_ctx *ctx;
    struct flb_http_client *c;
    flb_sds_t ret_str;
    char *expect = "Basic dXNlcjpwYXNzd29yZA=="; /* user:password in base64 */
    char *auth = FLB_HTTP_HEADER_AUTH;
    const char *user = "user";
    char *passwd = "password";
    int ret;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    /* Create HTTP client instance */
    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, 0);
    if(!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* Check Autholization. It should be error. */
    ret_str = flb_http_get_header(c, auth, strlen(auth));
    if (!TEST_CHECK(ret_str == NULL)) {
        TEST_MSG("Got auth? Header:%s", ret_str);
        flb_sds_destroy(ret_str);
        flb_http_client_destroy(c);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    ret = flb_http_basic_auth(c, user, passwd);
    TEST_CHECK(ret == 0);

    /* Check Autholization. */
    ret_str = flb_http_get_header(c, auth, strlen(auth));
    if (!TEST_CHECK(ret_str != NULL)) {
        TEST_MSG("flb_http_get_header failed");
        flb_http_client_destroy(c);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    if (!TEST_CHECK(flb_sds_cmp(ret_str, expect, strlen(expect)) == 0)) {
        TEST_MSG("strcmp failed. got=%s expect=%s", ret_str, expect);
    }

    flb_sds_destroy(ret_str);
    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_add_proxy_auth_header()
{
    struct test_ctx *ctx;
    struct flb_http_client *c;
    flb_sds_t ret_str;
    char *expect = "Basic dXNlcjpwYXNzd29yZA=="; /* user:password in base64 */
    char *auth = FLB_HTTP_HEADER_PROXY_AUTH;
    const char *user = "user";
    char *passwd = "password";
    int ret;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    /* Create HTTP client instance */
    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, 0);
    if(!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* Check autholization header. It should be error. */
    ret_str = flb_http_get_header(c, auth, strlen(auth));
    if (!TEST_CHECK(ret_str == NULL)) {
        TEST_MSG("Got auth? Header:%s", ret_str);
        flb_sds_destroy(ret_str);
        flb_http_client_destroy(c);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    ret = flb_http_proxy_auth(c, user, passwd);
    TEST_CHECK(ret == 0);

    /* Check autholization header. */
    ret_str = flb_http_get_header(c, auth, strlen(auth));
    if (!TEST_CHECK(ret_str != NULL)) {
        TEST_MSG("flb_http_get_header failed");
        flb_http_client_destroy(c);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    if (!TEST_CHECK(flb_sds_cmp(ret_str, expect, strlen(expect)) == 0)) {
        TEST_MSG("strcmp failed. got=%s expect=%s", ret_str, expect);
    }

    flb_sds_destroy(ret_str);
    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

/* Helper function to verify Host header value */
static void check_host_header(struct flb_http_client *c, const char *expected)
{
    flb_sds_t ret_str = flb_http_get_header(c, "Host", 4);
    if (!TEST_CHECK(ret_str != NULL)) {
        TEST_MSG("flb_http_get_header failed");
        exit(EXIT_FAILURE);
    }

    if (!TEST_CHECK(flb_sds_cmp(ret_str, expected, strlen(expected)) == 0)) {
        TEST_MSG("strcmp failed. got=%s expect=%s", ret_str, expected);
    }

    flb_sds_destroy(ret_str);
}

/* Helper to test basic host header formatting */
static void test_host_header_format(const char *host, int port, const char *expected)
{
    struct test_ctx *ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    struct flb_http_client *c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", 
                                                 NULL, 0, host, port, NULL, 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    check_host_header(c, expected);
    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

/* Helper to test TLS host header formatting */
static void test_tls_host_header_format(const char *host, int port, const char *expected)
{
    struct test_ctx *ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    struct flb_upstream *u_tls = flb_upstream_create(ctx->config, host, port, FLB_IO_TLS, NULL);
    if (!TEST_CHECK(u_tls != NULL)) {
        TEST_MSG("flb_upstream_create failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    struct flb_connection *u_conn_tls = flb_calloc(1, sizeof(struct flb_connection));
    if (!TEST_CHECK(u_conn_tls != NULL)) {
        TEST_MSG("flb_calloc failed");
        flb_upstream_destroy(u_tls);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }
    u_conn_tls->upstream = u_tls;

    struct flb_http_client *c = flb_http_client(u_conn_tls, FLB_HTTP_GET, "/",
                                                 NULL, 0, host, port, NULL, 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        flb_free(u_conn_tls);
        flb_upstream_destroy(u_tls);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    check_host_header(c, expected);
    flb_http_client_destroy(c);
    flb_free(u_conn_tls);
    flb_upstream_destroy(u_tls);
    test_ctx_destroy(ctx);
}

void test_http_ipv6_host_header()
{
    test_host_header_format("::1", 8080, "[::1]:8080");
}

void test_http_ipv6_bracketed_host_header()
{
    test_host_header_format("[::1]", 8080, "[::1]:8080");
}

void test_http_ipv4_host_header()
{
    test_host_header_format("192.168.1.1", 8080, "192.168.1.1:8080");
}

void test_http_domain_host_header()
{
    test_host_header_format("example.com", 8080, "example.com:8080");
}

void test_https_default_port_host_header()
{
    test_tls_host_header_format("example.com", 443, "example.com");
}

/* Test various IPv6 address formats */
void test_ipv6_formats_host_header()
{
    size_t index;
    struct {
        const char *input;
        const char *expected;
    } test_cases[] = {
        {"2001:db8::1", "[2001:db8::1]:8080"},
        {"2001:0db8:0000:0000:0000:0000:0000:0001", "[2001:0db8:0000:0000:0000:0000:0000:0001]:8080"},
        {"::ffff:192.0.2.1", "[::ffff:192.0.2.1]:8080"},
        {"fe80::1", "[fe80::1]:8080"},
        {"::1", "[::1]:8080"},
        {"::", "[::]:8080"},
        {NULL, NULL}
    };

    for (index = 0; test_cases[index].input != NULL; index++) {
        test_host_header_format(test_cases[index].input, 8080, test_cases[index].expected);
    }
}

void test_http_port_80_host_header()
{
    test_host_header_format("example.com", 80, "example.com:80");
}

void test_port_443_without_tls_host_header()
{
    test_host_header_format("example.com", 443, "example.com:443");
}

void test_ipv6_zone_id_host_header()
{
    test_host_header_format("fe80::1%eth0", 8080, "[fe80::1]:8080");
}

void test_https_non_standard_port_host_header()
{
    test_tls_host_header_format("example.com", 8443, "example.com:8443");
}

void test_ipv6_bracketed_zone_id_host_header()
{
    /* Already bracketed input - zone ID detection only works on unbracketed addresses,
     * so this passes through as-is. In practice, bracketed input shouldn't have zone IDs. */
    test_host_header_format("[fe80::1%eth0]", 8080, "[fe80::1%eth0]:8080");
}

void test_https_ipv6_default_port_host_header()
{
    test_tls_host_header_format("::1", 443, "[::1]");
}

void test_https_ipv6_non_standard_port_host_header()
{
    test_tls_host_header_format("::1", 8443, "[::1]:8443");
}

void test_https_ipv6_zone_id_default_port_host_header()
{
    test_tls_host_header_format("fe80::1%eth0", 443, "[fe80::1]");
}

void test_https_ipv6_zone_id_non_standard_port_host_header()
{
    test_tls_host_header_format("fe80::1%eth0", 8443, "[fe80::1]:8443");
}

static void append_response_fragment(struct flb_http_client *c,
                                     const char *fragment)
{
    size_t length;

    length = strlen(fragment);
    memcpy(c->resp.data + c->resp.data_len, fragment, length);
    c->resp.data_len += length;
    c->resp.data[c->resp.data_len] = '\0';
}

static void fill_response_buffer(struct flb_http_client *c, size_t target_size)
{
    memset(c->resp.data + c->resp.data_len, 'x', target_size - c->resp.data_len);
    c->resp.data_len = target_size;
    c->resp.data[target_size] = '\0';
}

static void test_http_response_buffer_limit_boundary(void)
{
    size_t i;
    size_t sent = 0;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    char header[100];
    const size_t wire_sizes[] = {4094, 4095, 4096};
    const size_t received_sizes[] = {4094, 4095, 4095};
    const char *prefix = "HTTP/1.1 400 Bad Request\r\n";
    const char *length_header = "Content-Length: 0000\r\n\r\n";

    ctx = test_ctx_create();
    TEST_ASSERT(ctx != NULL);
    for (i = 0; i < sizeof(wire_sizes) / sizeof(wire_sizes[0]); i++) {
        c = flb_http_dummy_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                                  "127.0.0.1", 80, NULL, FLB_HTTP_11);
        TEST_ASSERT(c != NULL);
        TEST_ASSERT(flb_http_buffer_size(c, 4096) == 0);
        TEST_CHECK(c->resp.buffer_limit_reached == FLB_FALSE);
        snprintf(header, sizeof(header), "%sContent-Length: %zu\r\n\r\n", prefix,
                 wire_sizes[i] - strlen(prefix) - strlen(length_header));
        append_response_fragment(c, header);
        TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
        fill_response_buffer(c, received_sizes[i]);

        if (wire_sizes[i] <= received_sizes[i]) {
            TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_OK);
            TEST_CHECK(flb_http_response_status_at_buffer_limit(c) == 0);
        }
        else {
            TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
            ctx->u_conn->recycle = FLB_TRUE;
            TEST_CHECK(flb_http_get_response_data(c, 0) == FLB_HTTP_ERROR);
            TEST_CHECK(c->resp.buffer_limit_reached == FLB_TRUE);
            TEST_CHECK(flb_http_response_status_at_buffer_limit(c) == 400);
            TEST_CHECK(ctx->u_conn->recycle == FLB_FALSE);

            /* A rejected request must clear the result from the previous read. */
            TEST_CHECK(flb_http_add_header(c, "X-Test", 6, "bad\r\nvalue", 10) == -1);
            TEST_CHECK(flb_http_do_request(c, &sent) == FLB_HTTP_ERROR);
            TEST_CHECK(sent == 0);
            TEST_CHECK(c->resp.buffer_limit_reached == FLB_FALSE);
            TEST_CHECK(flb_http_response_status_at_buffer_limit(c) == 0);
        }
        flb_http_client_destroy(c);
    }
    test_ctx_destroy(ctx);
}

static void test_http_response_buffer_limit_framing(void)
{
    size_t i;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    const char *status_line = "HTTP/1.1 400 Bad Request\r\n";
    const struct {
        const char *name;
        const char *status;
        const char *headers_and_prefix;
        int verified_status;
    } cases[] = {
        {"chunked", status_line, "Transfer-Encoding: chunked\r\n\r\n2000\r\n", 400},
        {"incomplete chunk-size", status_line, "Transfer-Encoding: chunked\r\n\r\n", 0},
        {"empty reason phrase", "HTTP/1.1 400 \r\n", "Content-Length: 8192\r\n\r\n", 400},
        {"incomplete headers", status_line, "Content-Length: 8192\r\nX-Pending: ", 0},
        {"malformed status line", "NOPE/1.1 400 Bad Request\r\n",
         "Content-Length: 8192\r\n\r\n", 0},
        {"invalid header name", status_line, "Bad Name: x\r\nContent-Length: 8192\r\n\r\n", 0},
        {"invalid length", status_line, "Content-Length: 8192x\r\n\r\n", 0},
        {"duplicate lengths", status_line, "Content-Length: 8192\r\nContent-Length: 9000\r\n\r\n", 0},
        {"conflicting framing", status_line, "Content-Length: 8192\r\nTransfer-Encoding: chunked\r\n\r\n", 0}
    };

    ctx = test_ctx_create();
    TEST_ASSERT(ctx != NULL);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        c = flb_http_dummy_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                                  "127.0.0.1", 80, NULL, FLB_HTTP_11);
        TEST_ASSERT(c != NULL);
        TEST_ASSERT(flb_http_buffer_size(c, 4096) == 0);
        append_response_fragment(c, cases[i].status);
        TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
        TEST_CHECK(c->resp.status == 400);
        TEST_CHECK(flb_http_response_status_at_buffer_limit(c) == 0);

        append_response_fragment(c, cases[i].headers_and_prefix);
        fill_response_buffer(c, 4095);
        TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
        TEST_MSG("%s", cases[i].name);
        TEST_CHECK(flb_http_get_response_data(c, 0) == FLB_HTTP_ERROR);
        TEST_CHECK(c->resp.buffer_limit_reached == FLB_TRUE);
        TEST_CHECK(flb_http_response_status_at_buffer_limit(c) == cases[i].verified_status);
        TEST_MSG("%s", cases[i].name);
        flb_http_client_destroy(c);
    }
    test_ctx_destroy(ctx);
}

static void test_http_response_buffer_limit_body_semantics(void)
{
    size_t i;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    const struct {
        int method;
        const char *status_line;
        int parse_result;
        int verified_status;
    } cases[] = {
        {FLB_HTTP_HEAD, "HTTP/1.1 400 Bad Request\r\n", FLB_HTTP_MORE, 0},
        {FLB_HTTP_GET, "HTTP/1.1 204 No Content\r\n", FLB_HTTP_OK, 0},
        {FLB_HTTP_GET, "HTTP/1.1 304 Not Modified\r\n", FLB_HTTP_MORE, 0},
        {FLB_HTTP_CONNECT, "HTTP/1.1 200 Connection Established\r\n", FLB_HTTP_MORE, 0},
        {FLB_HTTP_CONNECT, "HTTP/1.1 400 Bad Request\r\n", FLB_HTTP_MORE, 400},
        {FLB_HTTP_POST, "HTTP/1.1 400 Bad Request\r\n", FLB_HTTP_MORE, 400}
    };

    ctx = test_ctx_create();
    TEST_ASSERT(ctx != NULL);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        c = flb_http_client(ctx->u_conn, cases[i].method, "/", NULL, 0,
                            "127.0.0.1", 80, NULL, FLB_HTTP_11);
        TEST_ASSERT(c != NULL);
        append_response_fragment(c, cases[i].status_line);
        append_response_fragment(c, "Content-Length: 8192\r\nX-Pad: ");
        fill_response_buffer(c, 4091);
        append_response_fragment(c, "\r\n\r\n");

        TEST_CHECK(flb_http_client_process_response_buffer(c) == cases[i].parse_result);
        TEST_MSG("method %d, %s", cases[i].method, cases[i].status_line);
        TEST_CHECK(flb_http_get_response_data(c, 0) == FLB_HTTP_ERROR);
        TEST_CHECK(c->resp.buffer_limit_reached == FLB_TRUE);
        TEST_CHECK(flb_http_response_status_at_buffer_limit(c) == cases[i].verified_status);
        TEST_MSG("method %d, %s", cases[i].method, cases[i].status_line);
        flb_http_client_destroy(c);
    }
    test_ctx_destroy(ctx);
}

static void test_http_response_buffer_limit_chunked(void)
{
    size_t i;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    const struct {
        const char *first_chunk;
        const char *suffix;
        int trailer_pending;
        int verified_status;
    } cases[] = {
        {"1\r\na\r\n", "2000\r\n", FLB_FALSE, 400},
        {"1\r\na\r\n", "40;extension=", FLB_FALSE, 0},
        /* The 4031-byte body fills the buffer before its terminating CRLF. */
        {"1\r\na\r\n", "fbf\r\n", FLB_FALSE, 0},
        {"1\r\na\r\n", "0\r\nX-Trailer: ", FLB_TRUE, 0},
        {"1\r\na\r\n", "2000;name=\r\n", FLB_FALSE, 0},
        {"1\r\na\r\n", "2000;=value\r\n", FLB_FALSE, 0},
        {"1\r\na\r\n", "2000;name=\"unterminated\r\n", FLB_FALSE, 0},
        {"1;name=\r\na\r\n", "2000\r\n", FLB_FALSE, 0},
        {"1;name=token\r\na\r\n", "2000 ; flag ; name = \"a;b\\\"c\"\r\n", FLB_FALSE, 400}
    };

    ctx = test_ctx_create();
    TEST_ASSERT(ctx != NULL);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                            "127.0.0.1", 80, NULL, FLB_HTTP_11);
        TEST_ASSERT(c != NULL);
        append_response_fragment(c, "HTTP/1.1 400 Bad Request\r\n"
                                    "Transfer-Encoding: chunked\r\n\r\n");
        append_response_fragment(c, cases[i].first_chunk);
        append_response_fragment(c, "2\r\nbc\r\n");
        TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_CHUNK_AVAILABLE);
        TEST_CHECK(c->resp.chunk_processed_end == c->resp.headers_end + 3);
        TEST_CHECK(c->resp.payload_size == 3);
        TEST_CHECK(memcmp(c->resp.payload, "abc", 3) == 0);

        append_response_fragment(c, cases[i].suffix);
        TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
        TEST_CHECK(c->resp.chunked_trailer_pending == cases[i].trailer_pending);
        fill_response_buffer(c, 4095);
        TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
        TEST_CHECK(flb_http_get_response_data(c, 0) == FLB_HTTP_ERROR);
        TEST_CHECK(c->resp.buffer_limit_reached == FLB_TRUE);
        TEST_CHECK(flb_http_response_status_at_buffer_limit(c) == cases[i].verified_status);
        TEST_MSG("case %zu", i);
        flb_http_client_destroy(c);
    }
    test_ctx_destroy(ctx);
}

static void append_chunked_response_headers(struct flb_http_client *c)
{
    append_response_fragment(c, "HTTP/1.1 400 Bad Request\r\n"
                                "Transfer-Encoding: chunked\r\n\r\n");
}

static void check_chunked_response_at_buffer_limit(struct flb_http_client *c,
                                                    int expected_status,
                                                    const char *name)
{
    int status;

    TEST_CHECK(flb_http_get_response_data(c, 0) == FLB_HTTP_ERROR);
    TEST_CHECK(c->resp.buffer_limit_reached == FLB_TRUE);
    status = flb_http_response_status_at_buffer_limit(c);
    TEST_CHECK(status == expected_status);
    TEST_MSG("%s: verified status %d, expected %d", name, status, expected_status);
}

static void test_http_response_buffer_limit_chunk_size_line(void)
{
    size_t i;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    char size_line[128];
    const struct {
        const char *name;
        const char *prefix;
        const char *suffix;
        int verified_status;
    } cases[] = {
        {"plain hexadecimal", "", "\r\n", 400},
        {"leading space", " ", "\r\n", 0},
        {"leading tab with extension", "\t", ";flag\r\n", 0},
        {"trailing space", "", " \r\n", 0},
        {"trailing tab", "", "\t\r\n", 0},
        {"extension flag", "", ";flag\r\n", 400},
        {"BWS around separators", "", " \t; \tflag \t; name \t= \ttoken\r\n", 400},
        {"token value", "", ";name_1=token-1.2\r\n", 400},
        {"empty quoted value", "", ";name=\"\"\r\n", 400},
        {"quoted text and escapes", "", ";name=\"a;b=\t c\\\"d\\\\e\\/f\"\r\n", 400},
        {"multiple extensions", "", ";name=token \t;flag;quoted=\"x\";last\r\n", 400},
        {"empty extension", "", ";\r\n", 0},
        {"empty extension name", "", ";=value\r\n", 0},
        {"missing value", "", ";name= \t\r\n", 0},
        {"missing value before extension", "", ";name=;flag\r\n", 0},
        {"invalid name token", "", ";na/me\r\n", 0},
        {"invalid value token", "", ";name=a/b\r\n", 0},
        {"missing semicolon", "", ";flag next=token\r\n", 0},
        {"unterminated quote", "", ";name=\"abc\r\n", 0},
        {"dangling quoted escape", "", ";name=\"abc\\\r\n", 0},
        {"text after quoted value", "", ";name=\"abc\"def\r\n", 0},
        {"trailing BWS after flag", "", ";flag \t\r\n", 0},
        {"trailing BWS after token", "", ";name=token \t\r\n", 0},
        {"trailing BWS after quote", "", ";name=\"abc\" \t\r\n", 0}
    };

    ctx = test_ctx_create();
    TEST_ASSERT(ctx != NULL);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                            "127.0.0.1", 80, NULL, FLB_HTTP_11);
        TEST_ASSERT(c != NULL);
        append_chunked_response_headers(c);
        snprintf(size_line, sizeof(size_line), "%s2aBc%s", cases[i].prefix, cases[i].suffix);
        append_response_fragment(c, size_line);
        fill_response_buffer(c, 4095);
        TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
        check_chunked_response_at_buffer_limit(c, cases[i].verified_status, cases[i].name);
        TEST_MSG("current chunk");
        flb_http_client_destroy(c);

        c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                            "127.0.0.1", 80, NULL, FLB_HTTP_11);
        TEST_ASSERT(c != NULL);
        append_chunked_response_headers(c);
        snprintf(size_line, sizeof(size_line), "%sA%s", cases[i].prefix, cases[i].suffix);
        append_response_fragment(c, size_line);
        append_response_fragment(c, "0123456789\r\n");
        TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_CHUNK_AVAILABLE);
        TEST_CHECK(c->resp.chunk_processed_end == c->resp.headers_end + 10);

        append_response_fragment(c, "1\r\na\r\n");
        TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_CHUNK_AVAILABLE);
        TEST_CHECK(c->resp.chunk_processed_end == c->resp.headers_end + 11);
        append_response_fragment(c, "2000\r\n");
        fill_response_buffer(c, 4095);
        TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
        check_chunked_response_at_buffer_limit(c, cases[i].verified_status, cases[i].name);
        TEST_MSG("consumed chunk followed by a valid chunk and an oversized chunk");
        flb_http_client_destroy(c);

        c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                            "127.0.0.1", 80, NULL, FLB_HTTP_11);
        TEST_ASSERT(c != NULL);
        append_chunked_response_headers(c);
        append_response_fragment(c, size_line);
        append_response_fragment(c, "0123456789\r\n000\r\n\r\n");
        TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_OK);
        TEST_CHECK(c->resp.payload_size == 10);
        TEST_CHECK(memcmp(c->resp.payload, "0123456789", 10) == 0);
        TEST_MSG("complete response: %s", cases[i].name);
        flb_http_client_destroy(c);
    }
    test_ctx_destroy(ctx);
}

static void test_http_response_buffer_limit_chunk_size_boundaries(void)
{
    size_t i;
    int digits;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    char leading_zeroes[128];
    char max_frame[128];
    char frame_overflow[128];
    char size_overflow[128];
    char size_max[128];
    const struct {
        const char *size_line;
        int parse_result;
        int verified_status;
    } cases[] = {
        {leading_zeroes, FLB_HTTP_MORE, 400},
        {max_frame, FLB_HTTP_MORE, 400},
        {frame_overflow, FLB_HTTP_ERROR, 0},
        {size_max, FLB_HTTP_ERROR, 0},
        {size_overflow, FLB_HTTP_ERROR, 0},
        {"\r\n", FLB_HTTP_ERROR, 0},
        {";flag\r\n", FLB_HTTP_ERROR, 0},
        {"+2000\r\n", FLB_HTTP_ERROR, 0},
        {"0x2000\r\n", FLB_HTTP_ERROR, 0},
        {"20 00\r\n", FLB_HTTP_ERROR, 0},
        {"200g\r\n", FLB_HTTP_ERROR, 0},
        /* The legacy parser rejects some RFC-valid extension octets. */
        {"2000;flag!\r\n", FLB_HTTP_ERROR, 0},
        {"2000;name=\"[x]\"\r\n", FLB_HTTP_ERROR, 0},
        {"2000;name=\"\x80\"\r\n", FLB_HTTP_ERROR, 0},
        {"2000;name=\"\x7f\"\r\n", FLB_HTTP_ERROR, 0},
        {"2000;name=\"\\\x01\"\r\n", FLB_HTTP_ERROR, 0}
    };

    digits = snprintf(size_max, sizeof(size_max), "%zx\r\n", SIZE_MAX) - 2;
    snprintf(leading_zeroes, sizeof(leading_zeroes), "%0*zx\r\n", digits + 8, (size_t) 0x2000);
    /* Count both CRLFs in the legacy parser's maximum representable frame. */
    snprintf(max_frame, sizeof(max_frame), "%zx\r\n", SIZE_MAX - digits - 4);
    snprintf(frame_overflow, sizeof(frame_overflow), "%zx\r\n", SIZE_MAX - digits - 3);
    snprintf(size_overflow, sizeof(size_overflow), "1%0*zx\r\n", digits, (size_t) 0);

    ctx = test_ctx_create();
    TEST_ASSERT(ctx != NULL);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                            "127.0.0.1", 80, NULL, FLB_HTTP_11);
        TEST_ASSERT(c != NULL);
        append_chunked_response_headers(c);
        append_response_fragment(c, cases[i].size_line);
        fill_response_buffer(c, 4095);
        TEST_CHECK(flb_http_client_process_response_buffer(c) == cases[i].parse_result);
        TEST_MSG("size line %zu", i);
        if (cases[i].parse_result == FLB_HTTP_MORE) {
            check_chunked_response_at_buffer_limit(c, cases[i].verified_status, cases[i].size_line);
        }
        else {
            TEST_CHECK(c->resp.buffer_limit_reached == FLB_FALSE);
            TEST_CHECK(flb_http_response_status_at_buffer_limit(c) == 0);
        }
        flb_http_client_destroy(c);
    }

    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    TEST_ASSERT(c != NULL);
    append_chunked_response_headers(c);
    append_response_fragment(c, "2000;name=");
    fill_response_buffer(c, 4094);
    TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
    check_chunked_response_at_buffer_limit(c, 0, "no size-line CRLF");
    append_response_fragment(c, "\r");
    TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
    check_chunked_response_at_buffer_limit(c, 0, "partial size-line CRLF");
    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

static void test_http_response_buffer_limit_chunk_body(void)
{
    size_t i;
    size_t received;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    char size_line[16];
    const char headers[] = "HTTP/1.1 400 Bad Request\r\n"
                           "Transfer-Encoding: chunked\r\n\r\n";
    const struct {
        size_t body_end;
        int verified_status;
    } cases[] = {{4094, 0}, {4095, 0}, {4096, 400}};

    ctx = test_ctx_create();
    TEST_ASSERT(ctx != NULL);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        /* Each body size has three hex digits on the wire. */
        snprintf(size_line, sizeof(size_line), "%zx\r\n",
                 cases[i].body_end - (sizeof(headers) - 1) - (sizeof("000\r\n") - 1));

        for (received = 4094; received <= 4095; received++) {
            c = flb_http_client(ctx->u_conn, FLB_HTTP_POST, "/", NULL, 0,
                                "127.0.0.1", 80, NULL, FLB_HTTP_11);
            TEST_ASSERT(c != NULL);
            TEST_ASSERT(flb_http_buffer_size(c, 4096) == 0);
            append_response_fragment(c, headers);
            append_response_fragment(c, size_line);
            fill_response_buffer(c, received);
            if (received > cases[i].body_end) {
                c->resp.data[cases[i].body_end] = '\r';
            }

            TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
            TEST_CHECK(flb_http_get_response_data(c, 0) == FLB_HTTP_ERROR);
            TEST_CHECK(c->resp.buffer_limit_reached == FLB_TRUE);
            TEST_CHECK(flb_http_response_status_at_buffer_limit(c) == cases[i].verified_status);
            TEST_MSG("chunk body end %zu, received %zu", cases[i].body_end, received);
            flb_http_client_destroy(c);
        }
    }
    test_ctx_destroy(ctx);
}

#ifndef FLB_SYSTEM_WINDOWS
static void test_http_response_buffer_limit_chunk_size_reset(void)
{
    int pair[2];
    size_t sent = 0;
    struct test_ctx *ctx;
    struct flb_http_client *c;

    ctx = test_ctx_create();
    TEST_ASSERT(ctx != NULL);
    TEST_ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    ctx->u_conn->fd = pair[0];
    ctx->u_conn->stream = &ctx->u->base;
    flb_stream_disable_async_mode(&ctx->u->base);
    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    TEST_ASSERT(c != NULL);

    append_chunked_response_headers(c);
    append_response_fragment(c, "1;name=\r\na\r\n");
    TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_CHUNK_AVAILABLE);
    append_response_fragment(c, "2000\r\n");
    fill_response_buffer(c, 4095);
    TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
    check_chunked_response_at_buffer_limit(c, 0, "first response has invalid consumed framing");

    TEST_CHECK(flb_http_do_request(c, &sent) == FLB_HTTP_MORE);
    TEST_CHECK(sent > 0);
    TEST_CHECK(c->resp.buffer_limit_reached == FLB_FALSE);
    append_chunked_response_headers(c);
    append_response_fragment(c, "1;flag\r\na\r\n");
    TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_CHUNK_AVAILABLE);
    append_response_fragment(c, "2000\r\n");
    fill_response_buffer(c, 4095);
    TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
    check_chunked_response_at_buffer_limit(c, 400, "next response has valid framing");

    flb_http_client_destroy(c);
    flb_socket_close(pair[0]);
    flb_socket_close(pair[1]);
    test_ctx_destroy(ctx);
}

static void check_http_response_buffer_limit_last_byte(const char *header,
                                                       int eof, int verified_status)
{
    int ret;
    int pair[2];
    struct test_ctx *ctx;
    struct flb_http_client *c;

    ctx = test_ctx_create();
    TEST_ASSERT(ctx != NULL);
    TEST_ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    ctx->u_conn->fd = pair[0];
    ctx->u_conn->stream = &ctx->u->base;
    flb_stream_disable_async_mode(&ctx->u->base);
    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    TEST_ASSERT(c != NULL);

    append_response_fragment(c, header);
    fill_response_buffer(c, 4094);
    TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
    if (eof) {
        flb_socket_close(pair[1]);
    }
    else {
        TEST_ASSERT(send(pair[1], "z", 1, 0) == 1);
    }
    ctx->u_conn->recycle = FLB_TRUE;

    /* The default HTTP timeouts are disabled. Bound the test if EOF spins. */
    alarm(3);
    ret = flb_http_get_response_data(c, 0);
    alarm(0);
    TEST_CHECK(ret == FLB_HTTP_ERROR);
    TEST_MSG("%s returned %d (%s)", header, ret, eof ? "peer closed" : "one byte queued");
    TEST_CHECK(c->resp.data_len == 4094);
    TEST_CHECK(c->resp.buffer_limit_reached == FLB_TRUE);
    TEST_CHECK(flb_http_response_status_at_buffer_limit(c) == verified_status);
    TEST_CHECK(ctx->u_conn->recycle == FLB_FALSE);

    flb_http_client_destroy(c);
    flb_socket_close(pair[0]);
    if (!eof) {
        flb_socket_close(pair[1]);
    }
    test_ctx_destroy(ctx);
}

static void test_http_response_buffer_limit_last_byte(void)
{
    check_http_response_buffer_limit_last_byte(
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 4045\r\n\r\n", FLB_FALSE, 0);
    check_http_response_buffer_limit_last_byte(
        "HTTP/1.1 400\r\nContent-Length: 4057\r\n\r\n", FLB_FALSE, 0);
    check_http_response_buffer_limit_last_byte(
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 4046\r\n\r\n", FLB_FALSE, 400);
}

static void test_http_response_buffer_limit_eof(void)
{
    check_http_response_buffer_limit_last_byte(
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 4045\r\n\r\n", FLB_TRUE, 0);
}
#endif

static void test_http_response_timeout_before_buffer_limit(void)
{
    struct test_ctx *ctx;
    struct flb_http_client *c;

    ctx = test_ctx_create();
    TEST_ASSERT(ctx != NULL);
    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    TEST_ASSERT(c != NULL);
    append_response_fragment(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 8192\r\n\r\nx");
    TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
    TEST_CHECK(c->resp.status == 400);
    TEST_CHECK(flb_http_set_response_timeout(c, 1) == 0);
    c->ts_start = time(NULL) - 1;
    ctx->u_conn->recycle = FLB_TRUE;

    TEST_CHECK(flb_http_get_response_data(c, 0) == FLB_HTTP_ERROR);
    TEST_CHECK(c->resp.buffer_limit_reached == FLB_FALSE);
    TEST_CHECK(flb_http_response_status_at_buffer_limit(c) == 0);
    TEST_CHECK(ctx->u_conn->recycle == FLB_FALSE);

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

#ifdef FLB_TEST_HTTP_REALLOC_WRAP
static void test_http_response_buffer_allocation_failure(void)
{
    int ret;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    char *data;

    ctx = test_ctx_create();
    TEST_ASSERT(ctx != NULL);
    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    TEST_ASSERT(c != NULL);
    TEST_ASSERT(flb_http_buffer_size(c, 8192) == 0);
    append_response_fragment(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 16384\r\n\r\n");
    fill_response_buffer(c, 4095);
    TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);
    TEST_CHECK(c->resp.status == 400);
    ctx->u_conn->recycle = FLB_TRUE;

    data = c->resp.data;
    fail_realloc_for = data;
    ret = flb_http_get_response_data(c, 0);
    TEST_CHECK(fail_realloc_for == NULL);
    fail_realloc_for = NULL;
    TEST_CHECK(ret == FLB_HTTP_ERROR);
    TEST_CHECK(c->resp.data == data && c->resp.data_size == 4096);
    TEST_CHECK(c->resp.buffer_limit_reached == FLB_FALSE);
    TEST_CHECK(flb_http_response_status_at_buffer_limit(c) == 0);
    TEST_CHECK(ctx->u_conn->recycle == FLB_FALSE);

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}
#endif

void test_http_response_header_lookup()
{
    int ret;
    flb_sds_t value;
    struct test_ctx *ctx;
    struct flb_http_client *c;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    append_response_fragment(c,
                             "HTTP/1.1 204 No Content\r\n"
                             "X-Trace: abc123\r\n"
                             "\r\n");

    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_OK);

    value = flb_http_get_response_header(c, "X-Trace", 7);
    TEST_CHECK(value != NULL);
    if (value != NULL) {
        TEST_CHECK(strcmp(value, "abc123") == 0);
        flb_sds_destroy(value);
    }

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_response_chunked_trailers()
{
    int ret;
    flb_sds_t value;
    struct test_ctx *ctx;
    struct flb_http_client *c;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    append_response_fragment(c,
                             "HTTP/1.1 200 OK\r\n"
                             "Transfer-Encoding: chunked\r\n"
                             "Trailer: Expires, X-Trace\r\n"
                             "\r\n"
                             "4;foo=bar\r\n"
                             "Wiki\r\n"
                             "5\r\n"
                             "pedia\r\n"
                             "0;done=yes\r\n"
                             "Expires: tomorrow\r\n"
                             "X-Trace: abc\r\n"
                             "\r\n");

    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_OK);
    TEST_CHECK(c->resp.payload_size == strlen("Wikipedia"));
    TEST_CHECK(strncmp(c->resp.payload, "Wikipedia", strlen("Wikipedia")) == 0);

    value = flb_http_get_response_header(c, "Transfer-Encoding", 17);
    TEST_CHECK(value != NULL);
    if (value != NULL) {
        TEST_CHECK(strcmp(value, "chunked") == 0);
        flb_sds_destroy(value);
    }

    value = flb_http_get_response_header(c, "Expires", 7);
    TEST_CHECK(value != NULL);
    if (value != NULL) {
        TEST_CHECK(strcmp(value, "tomorrow") == 0);
        flb_sds_destroy(value);
    }

    value = flb_http_get_response_header(c, "X-Trace", 7);
    TEST_CHECK(value != NULL);
    if (value != NULL) {
        TEST_CHECK(strcmp(value, "abc") == 0);
        flb_sds_destroy(value);
    }

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_response_chunked_incremental()
{
    int ret;
    flb_sds_t value;
    struct test_ctx *ctx;
    struct flb_http_client *c;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    append_response_fragment(c,
                             "HTTP/1.1 200 OK\r\n"
                             "Transfer-Encoding: chunked\r\n"
                             "\r\n"
                             "4\r\n"
                             "Wi");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_MORE);

    append_response_fragment(c, "ki\r\n5\r\npedia\r\n");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_CHUNK_AVAILABLE);
    TEST_CHECK(c->resp.payload_size == strlen("Wikipedia"));
    TEST_CHECK(strncmp(c->resp.payload, "Wikipedia", strlen("Wikipedia")) == 0);

    append_response_fragment(c, "0\r\n");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_MORE);

    append_response_fragment(c, "X-Trace: stream\r\n\r\n");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_OK);

    value = flb_http_get_response_header(c, "X-Trace", 7);
    TEST_CHECK(value != NULL);
    if (value != NULL) {
        TEST_CHECK(strcmp(value, "stream") == 0);
        flb_sds_destroy(value);
    }

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_response_chunked_invalid_trailer()
{
    int ret;
    struct test_ctx *ctx;
    struct flb_http_client *c;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    append_response_fragment(c,
                             "HTTP/1.1 200 OK\r\n"
                             "Transfer-Encoding: chunked\r\n"
                             "\r\n"
                             "4\r\n"
                             "Wiki\r\n"
                             "0\r\n"
                             "Broken-Trailer\r\n"
                             "\r\n");

    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_ERROR);

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_response_chunked_empty_terminal_split()
{
    int ret;
    struct test_ctx *ctx;
    struct flb_http_client *c;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    append_response_fragment(c,
                             "HTTP/1.1 200 OK\r\n"
                             "Transfer-Encoding: chunked\r\n"
                             "\r\n"
                             "4\r\n"
                             "Wiki\r\n"
                             "0\r\n");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_MORE || ret == FLB_HTTP_CHUNK_AVAILABLE);

    append_response_fragment(c, "\r\n");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_OK);
    TEST_CHECK(c->resp.payload_size == strlen("Wiki"));
    TEST_CHECK(strncmp(c->resp.payload, "Wiki", strlen("Wiki")) == 0);

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_response_chunked_uppercase_hex_whitespace()
{
    int ret;
    struct test_ctx *ctx;
    struct flb_http_client *c;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    append_response_fragment(c,
                             "HTTP/1.1 200 OK\r\n"
                             "Transfer-Encoding: chunked\r\n"
                             "\r\n"
                             "  A ;foo=bar\r\n"
                             "0123456789\r\n"
                             "0\r\n\r\n");

    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_OK);
    TEST_CHECK(c->resp.payload_size == strlen("0123456789"));
    TEST_CHECK(strncmp(c->resp.payload, "0123456789", strlen("0123456789")) == 0);

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_response_chunked_multi_stage_trailers()
{
    int ret;
    flb_sds_t value;
    struct test_ctx *ctx;
    struct flb_http_client *c;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    append_response_fragment(c,
                             "HTTP/1.1 200 OK\r\n"
                             "Transfer-Encoding: chunked\r\n"
                             "\r\n"
                             "4\r\n"
                             "Wiki\r\n"
                             "0\r\n"
                             "X-One: 1\r\n");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_CHUNK_AVAILABLE);

    append_response_fragment(c, "X-Two: 2\r\n");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_MORE);

    append_response_fragment(c, "\r\n");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_OK);

    value = flb_http_get_response_header(c, "X-One", 5);
    TEST_CHECK(value != NULL);
    if (value != NULL) {
        TEST_CHECK(strcmp(value, "1") == 0);
        flb_sds_destroy(value);
    }

    value = flb_http_get_response_header(c, "X-Two", 5);
    TEST_CHECK(value != NULL);
    if (value != NULL) {
        TEST_CHECK(strcmp(value, "2") == 0);
        flb_sds_destroy(value);
    }

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_response_chunked_partial_trailer_preserves_chunk_available()
{
    int ret;
    struct test_ctx *ctx;
    struct flb_http_client *c;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    append_response_fragment(c,
                             "HTTP/1.1 200 OK\r\n"
                             "Transfer-Encoding: chunked\r\n"
                             "\r\n"
                             "4\r\n"
                             "Wiki\r\n"
                             "0\r\n"
                             "X-Trace: partial");

    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_CHUNK_AVAILABLE);
    TEST_CHECK(c->resp.payload_size == strlen("Wiki"));
    TEST_CHECK(strncmp(c->resp.payload, "Wiki", strlen("Wiki")) == 0);

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_response_chunked_invalid_size_suffix()
{
    int ret;
    struct test_ctx *ctx;
    struct flb_http_client *c;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    append_response_fragment(c,
                             "HTTP/1.1 200 OK\r\n"
                             "Transfer-Encoding: chunked\r\n"
                             "\r\n"
                             "1g\r\n"
                             "A\r\n"
                             "0\r\n\r\n");

    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_ERROR);

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_response_chunked_oversized_length()
{
    int ret;
    struct test_ctx *ctx;
    struct flb_http_client *c;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    append_response_fragment(c,
                             "HTTP/1.1 200 OK\r\n"
                             "Transfer-Encoding: chunked\r\n"
                             "\r\n"
                             "ffffffffffffffffffffffffffffffff\r\n");

    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_ERROR);

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

void test_http_timeout_setters_preserve_upstream_io_timeout()
{
    struct test_ctx *ctx;
    struct flb_http_client *c;

    ctx = test_ctx_create();
    if (!TEST_CHECK(ctx != NULL)) {
        exit(EXIT_FAILURE);
    }

    ctx->u->base.net.io_timeout = 10;

    c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, FLB_HTTP_11);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("flb_http_client failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    TEST_CHECK(flb_http_set_response_timeout(c, 5) == 0);
    TEST_CHECK(ctx->u->base.net.io_timeout == 10);
    TEST_CHECK(c->u_conn->net->io_timeout == 5);

    TEST_CHECK(flb_http_set_read_idle_timeout(c, 3) == 0);
    TEST_CHECK(ctx->u->base.net.io_timeout == 10);
    TEST_CHECK(c->u_conn->net->io_timeout == 3);

    TEST_CHECK(flb_http_set_response_timeout(c, 8) == 0);
    TEST_CHECK(ctx->u->base.net.io_timeout == 10);
    TEST_CHECK(c->u_conn->net->io_timeout == 3);

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

static void test_http_request_target_validation(void)
{
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int i;
    char target[] = "/badXtarget";
    const char *valid[] = {"/", "/pods/a-b.c", "/search?q=a%20b&n=1"};

    ctx = test_ctx_create();
    TEST_ASSERT(ctx != NULL);
    for (i = 1; i <= 0x7f; i++) {
        if (i > 0x20 && i != 0x7f) {
            continue;
        }
        target[4] = i;
        c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, target,
                            NULL, 0, NULL, 0, NULL, 0);
        TEST_CHECK(c == NULL);
        if (c != NULL) {
            flb_http_client_destroy(c);
        }
    }
    for (i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        c = flb_http_client(ctx->u_conn, FLB_HTTP_GET, valid[i],
                            NULL, 0, NULL, 0, NULL, 0);
        TEST_CHECK(c != NULL);
        if (c != NULL) {
            flb_http_client_destroy(c);
        }
    }
    test_ctx_destroy(ctx);
}

void test_http_header_validation(void)
{
    unsigned int byte;
    int expected;
    size_t sent;
    char name[] = "X-Test";
    char value[] = "aXb";
    struct test_ctx *ctx;
    struct flb_http_client *client;
    struct flb_http_request *request;
    struct flb_kv *header;

    ctx = test_ctx_create();
    TEST_ASSERT(ctx != NULL);
    ctx->u_conn->stream = &ctx->u->base;
    for (byte = 0; byte <= 255; byte++) {
        value[1] = (char) byte;
        expected = (byte < 0x20 && byte != '\t') || byte == 0x7f ? -1 : 0;
        client = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0, NULL, 0, NULL, 0);
        request = flb_http_request_create();
        TEST_ASSERT(client != NULL);
        TEST_ASSERT(request != NULL);
        TEST_CHECK(flb_http_add_header(client, name, 6, value, 3) == expected);
        TEST_CHECK(flb_http_request_set_header(request, name, 6, value, 3) == expected);
        if (expected == -1) {
            sent = 0;
            TEST_CHECK(flb_http_do_request(client, &sent) == FLB_HTTP_ERROR);
            TEST_CHECK(sent == 0);
            TEST_CHECK(flb_http_request_commit(request) == -1);
        }
        flb_http_request_destroy(request);
        flb_free(request);
        flb_http_client_destroy(client);
    }
    for (byte = 0; byte <= 255; byte++) {
        name[2] = (char) byte;
        expected = ((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
                    (byte >= '0' && byte <= '9') ||
                    (byte != 0 && strchr("!#$%&'*+-.^_`|~", byte) != NULL)) ? 0 : -1;
        TEST_CHECK(flb_http_header_validate(name, 6, "ok", 2) == expected);
        client = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0, NULL, 0, NULL, 0);
        request = flb_http_request_create();
        TEST_ASSERT(client != NULL);
        TEST_ASSERT(request != NULL);
        TEST_CHECK(flb_http_add_header(client, name, 6, "ok", 2) == expected);
        TEST_CHECK(flb_http_request_set_header(request, name, 6, "ok", 2) == expected);
        flb_http_request_destroy(request);
        flb_free(request);
        flb_http_client_destroy(client);
    }
    TEST_CHECK(flb_http_header_validate("", 0, "ok", 2) == -1);
    TEST_CHECK(flb_http_header_validate(NULL, 1, "ok", 2) == -1);
    TEST_CHECK(flb_http_header_validate("X", 1, NULL, 1) == -1);
    TEST_CHECK(flb_http_header_validate("X", 1, "", 0) == 0);
    TEST_CHECK(flb_http_header_validate("X", 1, "acme\r\nX-Evil: yes", 17) == -1);
    TEST_CHECK(flb_http_header_validate("X", 1, "acme\r\n\r\n", 8) == -1);
    client = flb_http_client(ctx->u_conn, FLB_HTTP_GET, "/", NULL, 0, NULL, 0, NULL, 0);
    TEST_ASSERT(client != NULL);
    header = flb_kv_item_create_len(&client->headers, "X-Test", 6, "bad\r\nvalue", 10);
    TEST_ASSERT(header != NULL);
    sent = 0;
    TEST_CHECK(flb_http_do_request(client, &sent) == FLB_HTTP_ERROR);
    TEST_CHECK(sent == 0);
    flb_http_client_destroy(client);

    request = flb_http_request_create();
    TEST_ASSERT(request != NULL);
    TEST_CHECK(flb_http_request_set_header(request, "X-Test", 0, "", 0) == 0);
    TEST_CHECK(strcmp(flb_http_request_get_header(request, "x-test"), "") == 0);
    TEST_CHECK(flb_http_request_set_header(request, "X-Test", 0, "safe", 0) == 0);
    TEST_CHECK(flb_http_request_set_header(request, "X-Test", 0, "bad\n", 0) == -1);
    TEST_CHECK(strcmp(flb_http_request_get_header(request, "x-test"), "safe") == 0);
    flb_http_request_destroy(request);
    flb_free(request);
    test_ctx_destroy(ctx);
}

void test_http1_header_serialization_validation(void)
{
    struct flb_http_request *request;
    struct flb_http_client_session session = {0};
    struct flb_http_stream stream = {0};

    request = flb_http_request_create();
    TEST_ASSERT(request != NULL);
    stream.parent = &session;
    request->stream = &stream;
    request->protocol_version = HTTP_PROTOCOL_VERSION_11;
    request->method = HTTP_METHOD_GET;
    request->path = cfl_sds_create("/");
    TEST_ASSERT(request->path != NULL);
    TEST_CHECK(flb_hash_table_add(request->headers, "X-Test", 6, "bad\r\nvalue", 10) >= 0);
    TEST_CHECK(flb_http1_request_commit(request) == -6);
    TEST_CHECK(session.outgoing_data == NULL);
    flb_hash_table_del(request->headers, "X-Test");
    request->host = cfl_sds_create("localhost\r\nX-Evil: yes");
    TEST_ASSERT(request->host != NULL);
    TEST_CHECK(flb_http1_request_commit(request) == -7);
    TEST_CHECK(session.outgoing_data == NULL);
    flb_http_request_destroy(request);
    flb_free(request);

    request = flb_http_request_create();
    TEST_ASSERT(request != NULL);
    request->stream = &stream;
    request->protocol_version = HTTP_PROTOCOL_VERSION_20;
    stream.role = HTTP_STREAM_ROLE_SERVER;
    TEST_CHECK(flb_http_request_set_header(request, ":method", 0, "GET", 0) == 0);
    TEST_CHECK(flb_http_request_set_header(request, ":path", 0, "/", 0) == 0);
    stream.role = HTTP_STREAM_ROLE_CLIENT;
    TEST_CHECK(flb_http_request_set_header(request, ":method", 0, "GET", 0) == -1);
    flb_http_request_destroy(request);
    flb_free(request);
}

void test_http1_empty_header_serialization(void)
{
    struct flb_http_request *request;
    struct flb_http_client_session session = {0};
    struct flb_http_stream stream = {0};
    const char expected[] = "GET / HTTP/1.1\r\nX-Empty: \r\n\r\n";

    request = flb_http_request_create();
    TEST_ASSERT(request != NULL);
    stream.parent = &session;
    stream.role = HTTP_STREAM_ROLE_CLIENT;
    session.http1.parent = &session;
    session.outgoing_data = cfl_sds_create("");
    TEST_ASSERT(session.outgoing_data != NULL);
    request->stream = &stream;
    request->protocol_version = HTTP_PROTOCOL_VERSION_11;
    request->method = HTTP_METHOD_GET;
    request->path = cfl_sds_create("/");
    TEST_ASSERT(request->path != NULL);

    TEST_CHECK(flb_http_request_set_header(request, "X-Empty", 0, "", 0) == 0);
    TEST_CHECK(flb_http1_request_commit(request) == 0);
    TEST_CHECK(cfl_sds_len(session.outgoing_data) == sizeof(expected) - 1);
    TEST_CHECK(strcmp(session.outgoing_data, expected) == 0);

    /* Replacing a nonempty value must preserve the same empty wire value. */
    TEST_CHECK(flb_http_request_set_header(request, "X-Empty", 0, "value", 0) == 0);
    TEST_CHECK(flb_http_request_set_header(request, "X-Empty", 0, "", 0) == 0);
    cfl_sds_len_set(session.outgoing_data, 0);
    TEST_CHECK(flb_http1_request_commit(request) == 0);
    TEST_CHECK(cfl_sds_len(session.outgoing_data) == sizeof(expected) - 1);
    TEST_CHECK(strcmp(session.outgoing_data, expected) == 0);

    cfl_sds_destroy(session.outgoing_data);
    flb_http_request_destroy(request);
    flb_free(request);
}

TEST_LIST = {
    { "http1_empty_header_serialization", test_http1_empty_header_serialization},
    { "http1_header_serialization_validation", test_http1_header_serialization_validation},
    { "header_validation", test_http_header_validation},
    { "request_target_validation", test_http_request_target_validation},
    { "http_buffer_increase"  , test_http_buffer_increase},
    { "add_get_header"        , test_http_add_get_header},
    { "set_keepalive"         , test_http_set_keepalive},
    { "strip_port_from_host"  , test_http_strip_port_from_host},
    { "encoding_gzip"         , test_http_encoding_gzip},
    { "add_basic_auth_header" , test_http_add_basic_auth_header},
    { "add_proxy_auth_header" , test_http_add_proxy_auth_header},
    { "ipv6_host_header"      , test_http_ipv6_host_header},
    { "ipv6_bracketed_host_header", test_http_ipv6_bracketed_host_header},
    { "ipv4_host_header"      , test_http_ipv4_host_header},
    { "domain_host_header"    , test_http_domain_host_header},
    { "https_default_port_host_header", test_https_default_port_host_header},
    { "ipv6_formats_host_header", test_ipv6_formats_host_header},
    { "http_port_80_host_header", test_http_port_80_host_header},
    { "port_443_without_tls_host_header", test_port_443_without_tls_host_header},
    { "ipv6_zone_id_host_header", test_ipv6_zone_id_host_header},
    { "https_non_standard_port_host_header", test_https_non_standard_port_host_header},
    { "ipv6_bracketed_zone_id_host_header", test_ipv6_bracketed_zone_id_host_header},
    { "https_ipv6_default_port_host_header", test_https_ipv6_default_port_host_header},
    { "https_ipv6_non_standard_port_host_header", test_https_ipv6_non_standard_port_host_header},
    { "https_ipv6_zone_id_default_port_host_header", test_https_ipv6_zone_id_default_port_host_header},
    { "https_ipv6_zone_id_non_standard_port_host_header", test_https_ipv6_zone_id_non_standard_port_host_header},
    { "response_header_lookup", test_http_response_header_lookup},
    { "response_buffer_limit_boundary", test_http_response_buffer_limit_boundary},
    { "response_buffer_limit_framing", test_http_response_buffer_limit_framing},
    { "response_buffer_limit_body_semantics", test_http_response_buffer_limit_body_semantics},
    { "response_buffer_limit_chunked", test_http_response_buffer_limit_chunked},
    { "response_buffer_limit_chunk_size_line", test_http_response_buffer_limit_chunk_size_line},
    { "response_buffer_limit_chunk_size_boundaries", test_http_response_buffer_limit_chunk_size_boundaries},
    { "response_buffer_limit_chunk_body", test_http_response_buffer_limit_chunk_body},
#ifndef FLB_SYSTEM_WINDOWS
    { "response_buffer_limit_chunk_size_reset", test_http_response_buffer_limit_chunk_size_reset},
    { "response_buffer_limit_last_byte", test_http_response_buffer_limit_last_byte},
    { "response_buffer_limit_eof", test_http_response_buffer_limit_eof},
#endif
    { "response_timeout_before_buffer_limit", test_http_response_timeout_before_buffer_limit},
#ifdef FLB_TEST_HTTP_REALLOC_WRAP
    { "response_buffer_allocation_failure", test_http_response_buffer_allocation_failure},
#endif
    { "response_chunked_trailers", test_http_response_chunked_trailers},
    { "response_chunked_incremental", test_http_response_chunked_incremental},
    { "response_chunked_invalid_trailer", test_http_response_chunked_invalid_trailer},
    { "response_chunked_empty_terminal_split", test_http_response_chunked_empty_terminal_split},
    { "response_chunked_uppercase_hex_whitespace", test_http_response_chunked_uppercase_hex_whitespace},
    { "response_chunked_multi_stage_trailers", test_http_response_chunked_multi_stage_trailers},
    { "response_chunked_partial_trailer_preserves_chunk_available", test_http_response_chunked_partial_trailer_preserves_chunk_available},
    { "response_chunked_invalid_size_suffix", test_http_response_chunked_invalid_size_suffix},
    { "response_chunked_oversized_length", test_http_response_chunked_oversized_length},
    { "timeout_setters_preserve_upstream_io_timeout", test_http_timeout_setters_preserve_upstream_io_timeout},
    { 0 }
};
