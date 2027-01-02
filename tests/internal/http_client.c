/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <errno.h>

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_error.h>
#include <fluent-bit/flb_socket.h>
#include <fluent-bit/flb_http_client.h>
#include <fluent-bit/flb_kv.h>

#include "flb_tests_internal.h"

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

/*
 * A streaming caller consumes the decoded payload while the buffer still ends
 * with the first hex digit of the next chunk-size line ("1" of "1a\r\n").
 * Consuming must leave that digit undecoded, so the next chunk is parsed as
 * 0x1a bytes and not as a 0xa-byte chunk followed by garbage.
 */
void test_http_response_chunked_consume_keeps_partial_size_line()
{
    int ret;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    const char *next = "abcdefghijklmnopqrstuvwxy\n";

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
                             "6\r\nline1\n\r\n"
                             "1");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_CHUNK_AVAILABLE);
    TEST_CHECK(c->resp.chunk_processed_end - c->resp.payload == 6);
    TEST_CHECK(strncmp(c->resp.payload, "line1\n", 6) == 0);

    ret = flb_http_client_consume_payload(c, 6);
    TEST_CHECK(ret == FLB_HTTP_OK);
    TEST_CHECK(c->resp.payload_size == 1);
    TEST_CHECK(c->resp.chunk_processed_end == c->resp.payload);
    TEST_MSG("undecoded bytes marked as decoded: %ld",
             (long) (c->resp.chunk_processed_end - c->resp.payload));

    append_response_fragment(c, "a\r\nabcdefghijklmnopqrstuvwxy\n\r\n");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_CHUNK_AVAILABLE);
    TEST_MSG("ret=%d (expected FLB_HTTP_CHUNK_AVAILABLE=%d)", ret, FLB_HTTP_CHUNK_AVAILABLE);
    TEST_CHECK(c->resp.payload_size == strlen(next));
    TEST_CHECK(c->resp.chunk_processed_end - c->resp.payload == (ssize_t) strlen(next));
    TEST_CHECK(strncmp(c->resp.payload, next, strlen(next)) == 0);

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

/* Consuming the whole decoded payload leaves the decoder ready for the next chunk. */
void test_http_response_chunked_consume_full_payload()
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
                             "6\r\nline1\n\r\n");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_CHUNK_AVAILABLE);

    ret = flb_http_client_consume_payload(c, 6);
    TEST_CHECK(ret == FLB_HTTP_OK);
    TEST_CHECK(c->resp.payload_size == 0);
    TEST_CHECK(c->resp.chunk_processed_end == c->resp.payload);

    append_response_fragment(c, "6\r\nline2\n\r\n");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_CHUNK_AVAILABLE);
    TEST_CHECK(c->resp.payload_size == 6);
    TEST_CHECK(strncmp(c->resp.payload, "line2\n", 6) == 0);

    /* consuming more than the payload is rejected */
    ret = flb_http_client_consume_payload(c, 7);
    TEST_CHECK(ret == FLB_HTTP_ERROR);

    flb_http_client_destroy(c);
    test_ctx_destroy(ctx);
}

/*
 * The last chunk and the start of the trailer section arrive with a data
 * chunk. Consuming the decoded payload must keep the pending trailer bytes
 * right after it, so the trailer is parsed once the rest arrives.
 */
void test_http_response_chunked_consume_keeps_partial_trailer()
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
                             "6\r\nline1\n\r\n"
                             "0\r\n"
                             "X-Check: a\r");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_CHUNK_AVAILABLE);
    TEST_CHECK(c->resp.payload_size == 6);
    TEST_CHECK(strncmp(c->resp.payload, "line1\n", 6) == 0);

    ret = flb_http_client_consume_payload(c, 6);
    TEST_CHECK(ret == FLB_HTTP_OK);
    TEST_CHECK(c->resp.payload_size == 0);
    TEST_CHECK(c->resp.chunk_processed_end == c->resp.payload);
    TEST_CHECK(strncmp(c->resp.payload, "X-Check: a\r", 11) == 0);
    TEST_MSG("pending trailer bytes were not kept after the payload");

    append_response_fragment(c, "\n\r\n");
    ret = flb_http_client_process_response_buffer(c);
    TEST_CHECK(ret == FLB_HTTP_OK);
    TEST_MSG("ret=%d (expected FLB_HTTP_OK=%d)", ret, FLB_HTTP_OK);
    TEST_CHECK(c->resp.payload_size == 0);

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

static void test_http_response_buffer_limit(void)
{
    size_t sent = 0;
    size_t header_size;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    struct flb_http_client_response *resp;
#ifndef FLB_SYSTEM_WINDOWS
    int pair[2];
    const char next_response[] = "HTTP/1.1 204 No Content\r\n\r\n";
#endif

    ctx = test_ctx_create();
    TEST_ASSERT(ctx != NULL);
    c = flb_http_client(ctx->u_conn, FLB_HTTP_POST, "/", NULL, 0,
                        "127.0.0.1", 80, NULL, 0);
    TEST_ASSERT(c != NULL);
    resp = &c->resp;
    TEST_CHECK(resp->buffer_limit_reached == FLB_FALSE);

    append_response_fragment(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 8192\r\n\r\n");
    header_size = resp->data_len;
    resp->data_len = resp->data_size - 2;
    memset(resp->data + header_size, 'x', resp->data_len - header_size);
    resp->data[resp->data_len] = '\0';
    TEST_CHECK(flb_http_client_process_response_buffer(c) == FLB_HTTP_MORE);

    ctx->u_conn->net_error = -1;
    ctx->u_conn->recycle = FLB_TRUE;
    TEST_CHECK(flb_http_get_response_data(c, 0) == FLB_HTTP_ERROR);
    TEST_CHECK(resp->buffer_limit_reached == FLB_TRUE);
    TEST_CHECK(ctx->u_conn->recycle == FLB_FALSE);
    TEST_CHECK(resp->data_len == resp->data_size - 2);

    /* A recorded I/O timeout also excludes an otherwise identical cap failure. */
    ctx->u_conn->net_error = ETIMEDOUT;
    ctx->u_conn->recycle = FLB_TRUE;
    TEST_CHECK(flb_http_get_response_data(c, 0) == FLB_HTTP_ERROR);
    TEST_CHECK(resp->buffer_limit_reached == FLB_FALSE);
    TEST_CHECK(ctx->u_conn->recycle == FLB_FALSE);

    ctx->u_conn->net_error = -1;
    ctx->u_conn->recycle = FLB_TRUE;
    TEST_CHECK(flb_http_get_response_data(c, 0) == FLB_HTTP_ERROR);
    TEST_CHECK(resp->buffer_limit_reached == FLB_TRUE);
    TEST_CHECK(ctx->u_conn->recycle == FLB_FALSE);

    /* Expired budgets still take precedence for the failure marker. */
    TEST_CHECK(flb_http_set_response_timeout(c, 1) == 0);
    c->ts_start = time(NULL) - 1;
    TEST_CHECK(flb_http_get_response_data(c, 0) == FLB_HTTP_ERROR);
    TEST_CHECK(resp->buffer_limit_reached == FLB_FALSE);
    TEST_CHECK(flb_http_set_response_timeout(c, 0) == 0);
    TEST_CHECK(flb_http_set_read_idle_timeout(c, 1) == 0);
    c->last_read_ts = time(NULL) - 1;
    TEST_CHECK(flb_http_get_response_data(c, 0) == FLB_HTTP_ERROR);
    TEST_CHECK(resp->buffer_limit_reached == FLB_FALSE);

    /* A timeout with room to read must also leave the marker clear. */
    resp->data_len = header_size;
    resp->data[header_size] = '\0';
    TEST_CHECK(flb_http_get_response_data(c, 0) == FLB_HTTP_ERROR);
    TEST_CHECK(resp->buffer_limit_reached == FLB_FALSE);
    TEST_CHECK(flb_http_set_read_idle_timeout(c, 0) == 0);

    c->invalid_header = FLB_TRUE;
    resp->buffer_limit_reached = FLB_TRUE;
    TEST_CHECK(flb_http_do_request(c, &sent) == FLB_HTTP_ERROR);
    TEST_CHECK(resp->buffer_limit_reached == FLB_FALSE);
    c->invalid_header = FLB_FALSE;

#ifndef FLB_SYSTEM_WINDOWS
    /* A new connection can carry the next request on the same client. */
    TEST_ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    ctx->u_conn->fd = pair[0];
    ctx->u_conn->stream = &ctx->u->base;
    flb_stream_disable_async_mode(&ctx->u->base);
    TEST_ASSERT(send(pair[1], next_response, sizeof(next_response) - 1, 0) ==
                sizeof(next_response) - 1);
    resp->buffer_limit_reached = FLB_TRUE;
    TEST_CHECK(flb_http_do(c, &sent) == 0);
    TEST_CHECK(sent > 0);
    TEST_CHECK(resp->buffer_limit_reached == FLB_FALSE);
    TEST_CHECK(resp->status == 204);
    flb_socket_close(pair[0]);
    flb_socket_close(pair[1]);
#endif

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

struct http2_test {
    struct test_ctx *ctx;
    struct flb_http_client_ng client;
    struct flb_http_client_session session;
    struct flb_http_stream *stream;
    nghttp2_session *server;
    unsigned char pending[1024];
    size_t pending_size;
};

/* Buffer complete frames so the test controls the boundaries between reads. */
static void http2_collect(struct http2_test *test)
{
    const uint8_t *data;
    ssize_t size;

    while ((size = nghttp2_session_mem_send(test->server, &data)) > 0) {
        TEST_ASSERT((size_t) size <= sizeof(test->pending) - test->pending_size);
        memcpy(test->pending + test->pending_size, data, size);
        test->pending_size += size;
    }
    TEST_ASSERT(size == 0);
}

static void http2_ingest(struct http2_test *test)
{
    int ret;

    http2_collect(test);
    TEST_ASSERT(test->pending_size > 0);
    ret = flb_http2_client_session_ingest(&test->session.http2, test->pending, test->pending_size);
    TEST_CHECK(ret == HTTP_CLIENT_SUCCESS);
    TEST_MSG("ingest returned %d", ret);
    test->pending_size = 0;
}

static void http2_test_init(struct http2_test *test, int keep_upload_open)
{
    int ret;
    ssize_t consumed;
    struct flb_http_request *request;
    nghttp2_session_callbacks *callbacks;
    nghttp2_settings_entry window = {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 0};

    memset(test, 0, sizeof(*test));

    test->ctx = test_ctx_create();
    TEST_ASSERT(test->ctx != NULL);
    ret = flb_http_client_ng_init(&test->client, NULL, test->ctx->u, HTTP_PROTOCOL_VERSION_20, 0);
    TEST_ASSERT(ret == 0);
    ret = flb_http_client_session_init(&test->session, &test->client, HTTP_PROTOCOL_VERSION_20,
                                       test->ctx->u_conn);
    TEST_ASSERT(ret == 0);
    TEST_ASSERT(nghttp2_session_callbacks_new(&callbacks) == 0);
    ret = nghttp2_session_server_new(&test->server, callbacks, NULL);
    nghttp2_session_callbacks_del(callbacks);
    TEST_ASSERT(ret == 0);

    /* A zero stream window lets the server reply before the POST body is sent. */
    ret = nghttp2_submit_settings(test->server, NGHTTP2_FLAG_NONE, &window,
                                  keep_upload_open ? 1 : 0);
    TEST_ASSERT(ret == 0);
    http2_ingest(test);

    request = flb_http_client_request_begin(&test->session);
    TEST_ASSERT(request != NULL);
    test->stream = request->stream;
    request->host = cfl_sds_create("localhost");
    request->port = 80;
    request->path = cfl_sds_create("/");
    request->method = HTTP_METHOD_GET;
    if (keep_upload_open) {
        request->method = HTTP_METHOD_POST;
        TEST_ASSERT(flb_http_request_set_body(request, (unsigned char *) "x", 1, NULL) == 0);
    }
    TEST_ASSERT(flb_http2_request_commit(request) == 0);
    TEST_ASSERT(test->stream->id == 1);
    consumed = nghttp2_session_mem_recv(test->server, (uint8_t *) test->session.outgoing_data,
                                        cfl_sds_len(test->session.outgoing_data));
    TEST_ASSERT(consumed == (ssize_t) cfl_sds_len(test->session.outgoing_data));
    TEST_ASSERT(nghttp2_session_get_stream_remote_close(test->server, 1) == !keep_upload_open);
}

static void http2_test_destroy(struct http2_test *test)
{
    nghttp2_session_del(test->server);
    flb_http_stream_destroy(test->stream);
    TEST_CHECK(cfl_list_is_empty(&test->session.response_queue));
    /* The test context owns the mock connection. */
    test->session.connection = NULL;
    flb_http_client_session_destroy(&test->session);
    flb_http_client_ng_destroy(&test->client);
    test_ctx_destroy(test->ctx);
}

static void http2_start_response(struct http2_test *test)
{
    int ret;
    nghttp2_nv headers[] = {
        {(uint8_t *) ":status", (uint8_t *) "200", 7, 3, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) "content-length", (uint8_t *) "6", 14, 1, NGHTTP2_NV_FLAG_NONE}
    };

    ret = nghttp2_submit_headers(test->server, NGHTTP2_FLAG_NONE, 1, NULL, headers, 2, NULL);
    TEST_ASSERT(ret == 0);
    http2_collect(test);
}

static ssize_t http2_read_data(nghttp2_session *session, int32_t stream_id, uint8_t *buf,
                               size_t length, uint32_t *flags, nghttp2_data_source *source,
                               void *user_data)
{
    size_t size;

    size = strlen(source->ptr);
    TEST_ASSERT(size <= length);
    memcpy(buf, source->ptr, size);
    *flags = NGHTTP2_DATA_FLAG_EOF;
    return size;
}

static void http2_data(struct http2_test *test, const char *body, uint8_t flags)
{
    nghttp2_data_provider provider;

    provider.source.ptr = (void *) body;
    provider.read_callback = http2_read_data;
    TEST_ASSERT(nghttp2_submit_data(test->server, flags, 1, &provider) == 0);
    http2_collect(test);
}

static void http2_check_complete(struct http2_test *test, int status)
{
    struct cfl_list *queue = &test->session.response_queue;
    struct cfl_list *entry = &test->stream->response._head;

    TEST_CHECK(test->stream->status == HTTP_STREAM_STATUS_CLOSED);
    TEST_CHECK(test->stream->response.status == status);
    /* Check both links directly. Walking a double-inserted entry would hang. */
    TEST_CHECK(queue->next == entry && queue->prev == entry);
    TEST_CHECK(entry->next == queue && entry->prev == queue);
}

static void http2_check_body(struct http2_test *test)
{
    struct flb_http_response *response = &test->stream->response;

    http2_check_complete(test, 200);
    TEST_CHECK(response->content_length == 6);
    TEST_CHECK(response->body_read_offset == 6);
    TEST_MSG("received %zu of 6 bytes", response->body_read_offset);
    TEST_CHECK(response->body != NULL && strcmp(response->body, "abcdef") == 0);
}

static void test_http2_multi_frame(void)
{
    int split;
    struct http2_test test = {0};

    for (split = 0; split <= 1; split++) {
        TEST_CASE(split ? "separate ingests" : "one ingest");
        http2_test_init(&test, FLB_FALSE);
        http2_start_response(&test);
        http2_data(&test, "abc", NGHTTP2_FLAG_NONE);
        if (split) {
            http2_ingest(&test);
            TEST_CHECK(test.stream->status == HTTP_STREAM_STATUS_RECEIVING_DATA);
            TEST_CHECK(cfl_list_is_empty(&test.session.response_queue));
            TEST_CHECK(test.stream->response.body_read_offset == 3);
        }
        http2_data(&test, "def", NGHTTP2_FLAG_END_STREAM);
        http2_ingest(&test);
        http2_check_body(&test);
        http2_test_destroy(&test);
    }
}

static void test_http2_single_frame(void)
{
    struct http2_test test = {0};

    http2_test_init(&test, FLB_FALSE);
    http2_start_response(&test);
    http2_data(&test, "abcdef", NGHTTP2_FLAG_END_STREAM);
    http2_ingest(&test);
    http2_check_body(&test);
    http2_test_destroy(&test);
}

static void test_http2_trailers(void)
{
    char *status;
    struct http2_test test = {0};
    nghttp2_nv trailer = {(uint8_t *) "grpc-status", (uint8_t *) "0", 11, 1, NGHTTP2_NV_FLAG_NONE};

    http2_test_init(&test, FLB_FALSE);
    http2_start_response(&test);
    http2_data(&test, "abcdef", NGHTTP2_FLAG_NONE);
    http2_ingest(&test);
    TEST_CHECK(test.stream->status == HTTP_STREAM_STATUS_RECEIVING_DATA);
    TEST_CHECK(cfl_list_is_empty(&test.session.response_queue));
    TEST_CHECK(flb_http_response_get_header(&test.stream->response, "grpc-status") == NULL);

    TEST_ASSERT(nghttp2_submit_trailer(test.server, 1, &trailer, 1) == 0);
    http2_ingest(&test);
    http2_check_body(&test);
    status = flb_http_response_get_header(&test.stream->response, "grpc-status");
    TEST_CHECK(status != NULL && strcmp(status, "0") == 0);
    http2_test_destroy(&test);
}

static void http2_check_error(struct http2_test *test)
{
    TEST_CHECK(test->stream->status == HTTP_STREAM_STATUS_ERROR);
    TEST_MSG("stream status was %d", test->stream->status);
    TEST_CHECK(cfl_list_is_empty(&test->session.response_queue));
    TEST_CHECK(cfl_list_entry_is_orphan(&test->stream->response._head));
}

static void http2_reset(struct http2_test *test, uint32_t code)
{
    TEST_ASSERT(nghttp2_submit_rst_stream(test->server, NGHTTP2_FLAG_NONE, 1, code) == 0);
    http2_ingest(test);
}

static void test_http2_abnormal_close(void)
{
    int ret;
    struct http2_test test = {0};

    TEST_CASE("REFUSED_STREAM before headers");
    http2_test_init(&test, FLB_FALSE);
    http2_reset(&test, NGHTTP2_REFUSED_STREAM);
    http2_check_error(&test);
    http2_test_destroy(&test);

    TEST_CASE("INTERNAL_ERROR after partial body");
    http2_test_init(&test, FLB_FALSE);
    http2_start_response(&test);
    http2_data(&test, "abc", NGHTTP2_FLAG_NONE);
    http2_reset(&test, NGHTTP2_INTERNAL_ERROR);
    TEST_CHECK(test.stream->response.status == 200);
    TEST_CHECK(test.stream->response.body_read_offset == 3);
    http2_check_error(&test);
    http2_test_destroy(&test);

    TEST_CASE("NO_ERROR before END_STREAM");
    http2_test_init(&test, FLB_FALSE);
    http2_start_response(&test);
    http2_reset(&test, NGHTTP2_NO_ERROR);
    http2_check_error(&test);
    http2_test_destroy(&test);

    TEST_CASE("GOAWAY rejects stream 1");
    http2_test_init(&test, FLB_FALSE);
    ret = nghttp2_submit_goaway(test.server, NGHTTP2_FLAG_NONE, 0, NGHTTP2_NO_ERROR, NULL, 0);
    TEST_ASSERT(ret == 0);
    http2_ingest(&test);
    http2_check_error(&test);
    http2_test_destroy(&test);

    TEST_CASE("END_STREAM before Content-Length");
    http2_test_init(&test, FLB_FALSE);
    http2_start_response(&test);
    http2_data(&test, "abc", NGHTTP2_FLAG_END_STREAM);
    http2_ingest(&test);
    http2_check_error(&test);
    http2_test_destroy(&test);
}

static void test_http2_headers_only(void)
{
    struct http2_test test = {0};
    struct cfl_list requests;
    struct cfl_list responses;
    nghttp2_nv header = {(uint8_t *) ":status", (uint8_t *) "204", 7, 3, NGHTTP2_NV_FLAG_NONE};

    http2_test_init(&test, FLB_FALSE);
    /* Only the response should move to the completion queue. */
    cfl_list_init(&requests);
    cfl_list_init(&responses);
    cfl_list_add(&test.stream->request._head, &requests);
    cfl_list_add(&test.stream->response._head, &responses);
    TEST_ASSERT(nghttp2_submit_response(test.server, 1, &header, 1, NULL) == 0);
    http2_ingest(&test);
    http2_check_complete(&test, 204);
    TEST_CHECK(requests.next == &test.stream->request._head);
    TEST_CHECK(cfl_list_is_empty(&responses));
    http2_test_destroy(&test);
}

static void http2_check_early_response(uint32_t code)
{
    struct http2_test test = {0};
    nghttp2_nv header = {(uint8_t *) ":status", (uint8_t *) "413", 7, 3, NGHTTP2_NV_FLAG_NONE};

    http2_test_init(&test, FLB_TRUE);
    TEST_ASSERT(nghttp2_submit_response(test.server, 1, &header, 1, NULL) == 0);
    http2_ingest(&test);
    TEST_CHECK(test.stream->status == HTTP_STREAM_STATUS_READY);
    TEST_CHECK(test.stream->response.status == 413);
    TEST_CHECK(test.session.response_queue.next == &test.stream->response._head);

    http2_reset(&test, code);
    if (code == NGHTTP2_NO_ERROR) {
        http2_check_complete(&test, 413);
    }
    else {
        http2_check_error(&test);
    }
    http2_test_destroy(&test);
}

static void test_http2_early_response(void)
{
    TEST_CASE("NO_ERROR after 413");
    http2_check_early_response(NGHTTP2_NO_ERROR);
    TEST_CASE("CANCEL after 413");
    http2_check_early_response(NGHTTP2_CANCEL);
}

TEST_LIST = {
    { "http2_multi_frame", test_http2_multi_frame},
    { "http2_single_frame", test_http2_single_frame},
    { "http2_trailers", test_http2_trailers},
    { "http2_abnormal_close", test_http2_abnormal_close},
    { "http2_headers_only", test_http2_headers_only},
    { "http2_early_response", test_http2_early_response},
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
    { "response_buffer_limit", test_http_response_buffer_limit},
    { "response_chunked_trailers", test_http_response_chunked_trailers},
    { "response_chunked_incremental", test_http_response_chunked_incremental},
    { "response_chunked_invalid_trailer", test_http_response_chunked_invalid_trailer},
    { "response_chunked_empty_terminal_split", test_http_response_chunked_empty_terminal_split},
    { "response_chunked_uppercase_hex_whitespace", test_http_response_chunked_uppercase_hex_whitespace},
    { "response_chunked_multi_stage_trailers", test_http_response_chunked_multi_stage_trailers},
    { "response_chunked_partial_trailer_preserves_chunk_available", test_http_response_chunked_partial_trailer_preserves_chunk_available},
    { "response_chunked_invalid_size_suffix", test_http_response_chunked_invalid_size_suffix},
    { "response_chunked_oversized_length", test_http_response_chunked_oversized_length},
    { "response_chunked_consume_keeps_partial_size_line", test_http_response_chunked_consume_keeps_partial_size_line},
    { "response_chunked_consume_full_payload", test_http_response_chunked_consume_full_payload},
    { "response_chunked_consume_keeps_partial_trailer", test_http_response_chunked_consume_keeps_partial_trailer},
    { "timeout_setters_preserve_upstream_io_timeout", test_http_timeout_setters_preserve_upstream_io_timeout},
    { 0 }
};
