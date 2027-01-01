/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2019-2022 The Fluent Bit Authors
 *  Copyright (C) 2015-2018 Treasure Data Inc.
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

#include <stdlib.h>
#include <fcntl.h>
#include <string.h>
#ifndef _WIN32
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <unistd.h>
#endif

#include <fluent-bit.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_http_client.h>
#include <fluent-bit/flb_gzip.h>
#include <fluent-bit/flb_zstd.h>
#include <fluent-bit/flb_network.h>
#include <monkey/mk_core.h>
#include "flb_tests_runtime.h"

#ifdef FLB_HAVE_TLS
#include <openssl/ssl.h>
#endif

#define JSON_CONTENT_TYPE "application/json"
#define JSON_CHARSET_CONTENT_TYPE "application/json; charset=utf-8"

#ifdef FLB_HAVE_TLS
#define MOCK_JWKS_BODY "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"test\",\"n\":\"xCUx72fXOyrjUZiiPJZIa7HtYHdQo_LAAkYG3yAcl1mwmh8pXrXB71xSDBI5SZDtKW4g6FEzYmP0jv3xwBdrZO2HQYwdxpCLhiMKEF0neC5w4NsjFlZKpnO53GN5W_c95bEhlVbh7O2q3PZVDhF5x9bdjlDS84NA0CY2l10UbSvIz12XR8uXqt6w9WVznrCe7ucSex3YPBTwll8Tm5H1rs1tPSx_9D0CJtZvxhKfgJtDyJJmV9syI6hlRgXnAsOonycOGSLryaIBtttxKUwy6QQkA-qSLZe2EcG2XoeBy10geOZ4WKGRiGubuuDpB1yFFy4mXQULJF6anO2osE31SQ\",\"e\":\"AQAB\"}]}"
#define MOCK_VALID_JWT "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3QiLCJ0eXAiOiJKV1QifQ.eyJleHAiOjE4OTM0NTYwMDAsImlzcyI6Imlzc3VlciIsImF1ZCI6ImF1ZGllbmNlIiwiYXpwIjoiY2xpZW50MSJ9.TqWs06LUpQa0FGLejnOkWAD6v562d5CUh2NwsJ7iAuae9-WNFBKU6mP1zAaoafla6o5npee7RfbSzZNFI4PKhqAj69789JjAYV7IW-GSuMwJejHdVOWmCc5lmcZPH0EVxEkHA6lFQxYQwDCrfQ8Sd4Q3vYCV6sLPENcuNpQi9ytjVjaZs_7ONH2oA-sZ7EUchqJJoIBPfjit2yYsq9NeemxCzYMtngiC-IX12eEfaQ1cVYPIjhhN_NaMvapznp-BW4gnXkNoAZ1S-p1axWWY-6UgRdMYOr0Hy5PHQ9fCuHJ6Z-blYdtuGavCUGHK5ghX-JdH1WJ51F89992dQ5yF_w"

struct jwks_mock_server {
    flb_sockfd_t listen_fd;
    int port;
    int stop;
    pthread_t thread;
    SSL_CTX *tls;
};

static void jwks_mock_send_response(SSL *session)
{
    char buffer[2048];
    int len;
    int sent;
    int total;

    len = snprintf(buffer, sizeof(buffer),
             "HTTP/1.1 200 OK\r\n"
             "Content-Length: %zu\r\n"
             "Content-Type: application/json\r\n"
             "Connection: close\r\n\r\n"
             "%s",
             strlen(MOCK_JWKS_BODY), MOCK_JWKS_BODY);

    printf("jwks_mock_send_response: Sending %d bytes (Content-Length: %zu)\n", len, strlen(MOCK_JWKS_BODY));
    fflush(stdout);

    total = 0;
    while (total < len) {
        sent = SSL_write(session, buffer + total, len - total);
        if (sent <= 0) {
            break;
        }
        total += sent;
    }
}

static void *jwks_mock_server_thread(void *data)
{
    struct jwks_mock_server *server = (struct jwks_mock_server *) data;
    fd_set rfds;
    struct timeval tv;
    flb_sockfd_t client_fd;
    SSL *session;
    char request[2048];
    int total;
    int bytes;

    client_fd = FLB_INVALID_SOCKET;
    while (!server->stop) {
        FD_ZERO(&rfds);
        FD_SET(server->listen_fd, &rfds);
        tv.tv_sec = 0;
        tv.tv_usec = 200000;

        if (select((int) (server->listen_fd + 1), &rfds, NULL, NULL, &tv) <= 0) {
            continue;
        }

        client_fd = accept(server->listen_fd, NULL, NULL);
        if (client_fd == FLB_INVALID_SOCKET) {
            continue;
        }

        flb_net_socket_blocking(client_fd);
        session = SSL_new(server->tls);
        if (!session || SSL_set_fd(session, (int) client_fd) != 1 || SSL_accept(session) != 1) {
            SSL_free(session);
            flb_socket_close(client_fd);
            continue;
        }

        memset(request, 0, sizeof(request));
        total = 0;
        while (total < sizeof(request) - 1) {
            bytes = SSL_read(session, request + total, (int) (sizeof(request) - 1 - total));
            if (bytes <= 0) {
                break;
            }

            total += bytes;
            request[total] = '\0';
            if (strstr(request, "\r\n\r\n") != NULL) {
                break;
            }
        }

        jwks_mock_send_response(session);
        SSL_shutdown(session);
        SSL_free(session);
        flb_socket_close(client_fd);
    }

    return NULL;
}

static int jwks_mock_server_start(struct jwks_mock_server *server)
{
    int on = 1;
    struct sockaddr_in addr;
    socklen_t len;
    int flags;

    memset(server, 0, sizeof(struct jwks_mock_server));
    server->listen_fd = FLB_INVALID_SOCKET;

#ifdef _WIN32
    {
        WSADATA wsa_data;
        WSAStartup(0x0201, &wsa_data);
    }
#endif
    server->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server->listen_fd == FLB_INVALID_SOCKET) {
#ifdef _WIN32
        fprintf(stderr, "socket failed with WSAGetLastError: %d\n", WSAGetLastError());
#else
        perror("socket");
#endif
        return -1;
    }

    setsockopt(server->listen_fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&on, sizeof(on));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    if (bind(server->listen_fd, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
#ifdef _WIN32
        fprintf(stderr, "bind failed with WSAGetLastError: %d\n", WSAGetLastError());
#else
        perror("bind");
#endif
        flb_socket_close(server->listen_fd);
        return -1;
    }

    len = sizeof(addr);
    if (getsockname(server->listen_fd, (struct sockaddr *) &addr, &len) < 0) {
#ifdef _WIN32
        fprintf(stderr, "getsockname failed with WSAGetLastError: %d\n", WSAGetLastError());
#else
        perror("getsockname");
#endif
        flb_socket_close(server->listen_fd);
        return -1;
    }

    server->port = ntohs(addr.sin_port);

    if (listen(server->listen_fd, 4) < 0) {
#ifdef _WIN32
        fprintf(stderr, "listen failed with WSAGetLastError: %d\n", WSAGetLastError());
#else
        perror("listen");
#endif
        flb_socket_close(server->listen_fd);
        return -1;
    }

#ifndef _WIN32
    flags = fcntl(server->listen_fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(server->listen_fd, F_SETFL, flags | O_NONBLOCK);
    }
#else
    {
        u_long mode = 1;
        ioctlsocket(server->listen_fd, FIONBIO, &mode);
    }
#endif

#if OPENSSL_VERSION_NUMBER < 0x10100000L
    /* The mock starts before Fluent Bit initializes OpenSSL. */
    SSL_library_init();
    server->tls = SSL_CTX_new(SSLv23_server_method());
#else
    server->tls = SSL_CTX_new(TLS_server_method());
#endif
    if (!server->tls ||
        SSL_CTX_use_certificate_chain_file(server->tls, JWKS_TLS_DIR "/certificate.pem") != 1 ||
        SSL_CTX_use_PrivateKey_file(server->tls, JWKS_TLS_DIR "/private_key.pem",
                                    SSL_FILETYPE_PEM) != 1) {
        SSL_CTX_free(server->tls);
        flb_socket_close(server->listen_fd);
        return -1;
    }

    if (pthread_create(&server->thread, NULL, jwks_mock_server_thread, server) != 0) {
        SSL_CTX_free(server->tls);
        perror("pthread_create");
        flb_socket_close(server->listen_fd);
        return -1;
    }

    return 0;
}

static void jwks_mock_server_stop(struct jwks_mock_server *server)
{
    if (server->listen_fd == FLB_INVALID_SOCKET) {
        return;
    }

    server->stop = 1;
    pthread_join(server->thread, NULL);
    SSL_CTX_free(server->tls);
    flb_socket_close(server->listen_fd);
    server->listen_fd = FLB_INVALID_SOCKET;
}
#endif

struct http_client_ctx {
    struct flb_upstream      *u;
    struct flb_connection    *u_conn;
    struct flb_config        *config;
    struct mk_event_loop     *evl;
};

struct test_ctx {
    flb_ctx_t *flb;    /* Fluent Bit library context */
    int i_ffd;         /* Input fd  */
    int f_ffd;         /* Filter fd (unused) */
    int o_ffd;         /* Output fd */
    struct http_client_ctx *httpc;
};


pthread_mutex_t result_mutex = PTHREAD_MUTEX_INITIALIZER;
int num_output = 0;
static int get_output_num()
{
    int ret;
    pthread_mutex_lock(&result_mutex);
    ret = num_output;
    pthread_mutex_unlock(&result_mutex);

    return ret;
}

static void set_output_num(int num)
{
    pthread_mutex_lock(&result_mutex);
    num_output = num;
    pthread_mutex_unlock(&result_mutex);
}

static void clear_output_num()
{
    set_output_num(0);
}

/* Callback to check expected results */
static int cb_check_result_json(void *record, size_t size, void *data)
{
    char *p;
    char *expected;
    char *result;
    int num = get_output_num();

    set_output_num(num+1);

    expected = (char *) data;
    result = (char *) record;

    p = strstr(result, expected);
    TEST_CHECK(p != NULL);

    if (p==NULL) {
        flb_error("Expected to find: '%s' in result '%s'",
                  expected, result);
    }
    /*
     * If you want to debug your test
     *
     * printf("Expect: '%s' in result '%s'", expected, result);
     */
    flb_free(record);
    return 0;
}

struct http_client_ctx* http_client_ctx_create()
{
    struct http_client_ctx *ret_ctx = NULL;
    struct mk_event_loop *evl = NULL;

#ifdef _WIN32
    WSADATA wsa_data;
    WSAStartup(0x0201, &wsa_data);
#endif

    ret_ctx = flb_calloc(1, sizeof(struct http_client_ctx));
    if (!TEST_CHECK(ret_ctx != NULL)) {
        flb_errno();
        TEST_MSG("flb_calloc(http_client_ctx) failed");
        return NULL;
    }

    evl = mk_event_loop_create(16);
    if (!TEST_CHECK(evl != NULL)) {
        TEST_MSG("mk_event_loop failed");
        flb_free(ret_ctx);
        return NULL;
    }
    ret_ctx->evl = evl;
    flb_engine_evl_init();
    flb_engine_evl_set(evl);

    ret_ctx->config = flb_config_init();
    if(!TEST_CHECK(ret_ctx->config != NULL)) {
        TEST_MSG("flb_config_init failed");
        mk_event_loop_destroy(evl);
        flb_free(ret_ctx);
        return NULL;
    }

    ret_ctx->u = flb_upstream_create(ret_ctx->config, "127.0.0.1", 9880, 0, NULL);
    if (!TEST_CHECK(ret_ctx->u != NULL)) {
        TEST_MSG("flb_upstream_create failed");
        flb_config_exit(ret_ctx->config);
        mk_event_loop_destroy(evl);
        flb_free(ret_ctx);
        return NULL;
    }

    ret_ctx->u_conn = flb_upstream_conn_get(ret_ctx->u);
    TEST_CHECK(ret_ctx->u_conn != NULL);

    ret_ctx->u_conn->upstream = ret_ctx->u;

    return ret_ctx;
}

static struct test_ctx *test_ctx_create(struct flb_lib_out_cb *data)
{
    int i_ffd;
    int o_ffd;
    struct test_ctx *ctx = NULL;

    ctx = flb_calloc(1, sizeof(struct test_ctx));
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("flb_calloc failed");
        flb_errno();
        return NULL;
    }

    /* Service config */
    ctx->flb = flb_create();
    flb_service_set(ctx->flb,
                    "Flush", "0.200000000",
                    "Grace", "1",
                    "Log_Level", "error",
                    NULL);

    /* Input */
    i_ffd = flb_input(ctx->flb, (char *) "http", NULL);
    TEST_CHECK(i_ffd >= 0);
    ctx->i_ffd = i_ffd;

    /* Output */
    o_ffd = flb_output(ctx->flb, (char *) "lib", (void *) data);
    ctx->o_ffd = o_ffd;

    return ctx;
}

int http_client_ctx_destroy(struct http_client_ctx* ctx)
{
    if (!TEST_CHECK(ctx != NULL)) {
        return -1;
    }
    if (ctx->u) {
        flb_upstream_destroy(ctx->u);
    }
    if (ctx->config) {
        flb_config_exit(ctx->config);
    }
    if (ctx->evl) {
        mk_event_loop_destroy(ctx->evl);
    }

    flb_free(ctx);
    return 0;
}

static void test_ctx_destroy(struct test_ctx *ctx)
{
    TEST_CHECK(ctx != NULL);
    if (ctx->httpc) {
        http_client_ctx_destroy(ctx->httpc);
    }

    flb_time_msleep(1000);
    flb_stop(ctx->flb);
    flb_destroy(ctx->flb);
    flb_free(ctx);
}

static int send_raw_http_request(const char *request,
                                 char *response,
                                 size_t response_size)
{
    struct sockaddr_in address;
    struct timeval timeout;
    fd_set read_fds;
    flb_sockfd_t fd;
    size_t request_length;
    size_t request_offset;
    int ret;
    int written;
    int received;
    int response_length;

    if (response_size < 2) {
        return -1;
    }

    response[0] = '\0';
    request_length = strlen(request);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == FLB_INVALID_SOCKET) {
        return -1;
    }

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(9880);

    ret = connect(fd, (struct sockaddr *) &address, sizeof(address));
    if (ret != 0) {
        flb_socket_close(fd);
        return -1;
    }

    request_offset = 0;
    while (request_offset < request_length) {
        written = send(fd,
                       request + request_offset,
                       (int) (request_length - request_offset),
                       0);
        if (written <= 0) {
            flb_socket_close(fd);
            return -1;
        }
        request_offset += (size_t) written;
    }

    response_length = 0;
    while (response_length < (int) response_size - 1) {
        FD_ZERO(&read_fds);
        FD_SET(fd, &read_fds);
        timeout.tv_sec = 2;
        timeout.tv_usec = 0;

        ret = select((int) (fd + 1), &read_fds, NULL, NULL, &timeout);
        if (ret <= 0) {
            flb_socket_close(fd);
            return -1;
        }

        received = recv(fd,
                        response + response_length,
                        (int) response_size - 1 - response_length,
                        0);
        if (received <= 0) {
            break;
        }

        response_length += received;
        response[response_length] = '\0';
        if (strstr(response, "\r\n") != NULL) {
            break;
        }
    }

    flb_socket_close(fd);
    response[response_length] = '\0';

    if (response_length > 0 && strstr(response, "\r\n") == NULL) {
        return -1;
    }

    return response_length;
}

static int send_empty_header_request(void)
{
    const char *body = "{\"test\":\"msg\"}";
    const char *request_template =
        "POST / HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Content-Length: %zu\r\n"
        "Content-Type: application/json\r\n"
        "X-Empty:\r\n"
        "X-Empty-Whitespace: \t\r\n"
        "\r\n"
        "%s";
    char request[512];
    char response[256];
    int ret;
    int response_length;

    ret = snprintf(request, sizeof(request), request_template,
                   strlen(body), body);
    if (ret <= 0 || (size_t) ret >= sizeof(request)) {
        return -1;
    }

    response_length = send_raw_http_request(request, response, sizeof(response));
    if (response_length <= 0) {
        return -1;
    }

    return strstr(response, "HTTP/1.1 201") != NULL ? 0 : -1;
}

static int send_invalid_header_request(void)
{
    const char *body = "{\"test\":\"msg\"}";
    const char *request_template =
        "POST / HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Content-Length: %zu\r\n"
        "Content-Type: application/json\r\n"
        "Upgrade:\r\n"
        "\r\n"
        "%s";
    char request[512];
    char response[256];
    int ret;
    int response_length;

    ret = snprintf(request, sizeof(request), request_template,
                   strlen(body), body);
    if (ret <= 0 || (size_t) ret >= sizeof(request)) {
        return -1;
    }

    response_length = send_raw_http_request(request, response, sizeof(response));
    if (response_length < 0) {
        return -1;
    }
    if (response_length == 0) {
        return 0;
    }

    return strstr(response, "HTTP/1.1 4") != NULL ? 0 : -1;
}

void flb_test_http(void)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    int num;
    size_t b_sent;

    char *buf = "{\"test\":\"msg\"}";

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = http_client_ctx_create();
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, "/", buf, strlen(buf),
                        "127.0.0.1", 9880, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("http_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == 201)) {
        TEST_MSG("http response code error. expect: 201, got: %d\n", c->resp.status);
    }

    /* Ensure the first request has reached the callback before the regression. */
    flb_time_msleep(1500);
    num = get_output_num();
    TEST_CHECK(num > 0);

    TEST_CHECK(send_empty_header_request() == 0);

    /* waiting to flush */
    flb_time_msleep(1500);

    if (!TEST_CHECK(get_output_num() > num)) {
        TEST_MSG("empty-header request did not reach the callback");
    }

    num = get_output_num();
    TEST_CHECK(send_invalid_header_request() == 0);
    /* Observe the same full dispatch and flush window as accepted requests. */
    flb_time_msleep(1500);
    TEST_CHECK(get_output_num() == num);

    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}
void flb_test_http_successful_response_code(char *response_code)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    int num;
    size_t b_sent;

    char *buf = "{\"test\":\"msg\"}";

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "successful_response_code", response_code,
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = http_client_ctx_create();
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, "/", buf, strlen(buf),
                        "127.0.0.1", 9880, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("http_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == atoi(response_code))) {
        TEST_MSG("http response code error. expect: %d, got: %d\n", atoi(response_code), c->resp.status);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }
    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

void flb_test_http_json_charset_header(char *response_code)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    int num;
    size_t b_sent;

    char *buf = "[{\"test\":\"msg\"}]";

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "http2", "off",
                        "successful_response_code", response_code,
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = http_client_ctx_create();
    TEST_CHECK(ctx->httpc != NULL);

    flb_time_msleep(1500);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, "/", buf, strlen(buf),
                        "127.0.0.1", 9880, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CHARSET_CONTENT_TYPE, strlen(JSON_CHARSET_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("http_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == atoi(response_code))) {
        TEST_MSG("http response code error. expect: %d, got: %d\n", atoi(response_code), c->resp.status);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }
    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

void flb_test_http_successful_response_code_200(void)
{
    flb_test_http_successful_response_code("200");
    flb_test_http_json_charset_header("200");
}

void flb_test_http_successful_response_code_204(void)
{
    flb_test_http_successful_response_code("204");
    flb_test_http_json_charset_header("204");
}

void flb_test_http_failure_400_bad_json(void) {
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    size_t b_sent;

    char *buf = "\"INVALIDJSON";

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd, NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = http_client_ctx_create();
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, "/", buf, strlen(buf),
                        "127.0.0.1", 9880, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("http_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == 400)) {
        TEST_MSG("http response code error. expect: %d, got: %d\n", 400, c->resp.status);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

static void test_http_json_payload(char *buf, int expected_status, int expected_num)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    int num;
    size_t b_sent;

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd, NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = http_client_ctx_create();
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, "/", buf, strlen(buf),
                        "127.0.0.1", 9880, NULL, 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("http_client failed");
        exit(EXIT_FAILURE);
    }
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == expected_status)) {
        TEST_MSG("http response code error. expect: %d, got: %d\n",
                 expected_status, c->resp.status);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num == expected_num))  {
        TEST_MSG("output number error. expect: %d, got: %d", expected_num, num);
    }

    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

static void test_http_failure_400_invalid_array(char *buf)
{
    /* nothing from the rejected payload must reach the output */
    test_http_json_payload(buf, 400, 0);
}

void flb_test_http_failure_400_array_of_scalars(void)
{
    test_http_failure_400_invalid_array("[1,2,3]");
}

void flb_test_http_failure_400_mixed_array(void)
{
    test_http_failure_400_invalid_array("[{\"test\":\"msg\"},2]");
}

void flb_test_http_failure_400_map_then_invalid_array(void)
{
    test_http_failure_400_invalid_array("{\"test\":\"msg\"}\n[1]");
}

void flb_test_http_failure_400_array_then_invalid_array(void)
{
    test_http_failure_400_invalid_array("[{\"test\":\"msg\"}]\n[1]");
}

void flb_test_http_concatenated_arrays(void)
{
    test_http_json_payload("[{\"test\":\"msg\"}]\n[{\"test\":\"msg\"}]", 201, 2);
}

void flb_test_http_failure_400_bad_disk_write(void)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    size_t b_sent;

    char *buf = "{\"foo\": \"bar\"}";

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_service_set(ctx->flb,
                          "storage.path", "/tmp/http-input-test-404-bad-write",
                          NULL);
    TEST_CHECK(ret == 0);

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "storage.type", "filesystem",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    flb_time_msleep(5000);

    rmdir("/tmp/http-input-test-404-bad-write.fail/http.0");
    rmdir("/tmp/http-input-test-404-bad-write.fail");

    rename("/tmp/http-input-test-404-bad-write",
           "/tmp/http-input-test-404-bad-write.fail");

    ctx->httpc = http_client_ctx_create();
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, "/", buf, strlen(buf),
                        "127.0.0.1", 9880, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("http_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == 400)) {
        TEST_MSG("http response code error. expect: %d, got: %d\n", 400, c->resp.status);
    }

    rename("/tmp/http-input-test-404-bad-write.fail",
           "/tmp/http-input-test-404-bad-write");

    /* waiting to flush */
    flb_time_msleep(1500);

    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

void test_http_tag_key(char *input)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    int num;
    size_t b_sent;

    char *buf = input;

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "tag_key", "tag",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "new_tag",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = http_client_ctx_create();
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, "/", buf, strlen(buf),
                        "127.0.0.1", 9880, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("http_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == 201)) {
        TEST_MSG("http response code error. expect: 201, got: %d\n", c->resp.status);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }
    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

void flb_test_http_tag_key_with_map_input(void)
{
    test_http_tag_key("{\"tag\":\"new_tag\",\"test\":\"msg\"}");
}

void flb_test_http_tag_key_with_array_input(void)
{
    test_http_tag_key("[{\"tag\":\"new_tag\",\"test\":\"msg\"}]");
}

#ifdef FLB_HAVE_TLS
void flb_test_http_oauth2_requires_token(void)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    struct jwks_mock_server jwks;
    char jwks_url[64];
    int ret;
    size_t b_sent;

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    if (!TEST_CHECK(jwks_mock_server_start(&jwks) == 0)) {
        TEST_MSG("unable to start mock jwks server");
        return;
    }

    snprintf(jwks_url, sizeof(jwks_url), "https://127.0.0.1:%d/jwks", jwks.port);

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        jwks_mock_server_stop(&jwks);
        return;
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "oauth2.validate", "true",
                        "oauth2.issuer", "issuer",
                        "oauth2.jwks_url", jwks_url,
                        "oauth2.jwks_ca_file", JWKS_TLS_DIR "/certificate.pem",
                        "oauth2.allowed_audience", "audience",
                        "oauth2.allowed_clients", "client1",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = http_client_ctx_create();
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, "/", "{\"test\":\"msg\"}", 15,
                        "127.0.0.1", 9880, NULL, 0);
    TEST_CHECK(c != NULL);

    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);

    ret = flb_http_do(c, &b_sent);
    TEST_CHECK(ret == 0);
    TEST_CHECK(c->resp.status == 401);

    flb_time_msleep(500);
    TEST_CHECK(get_output_num() == 0);

    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
    jwks_mock_server_stop(&jwks);
}

void flb_test_http_oauth2_accepts_valid_token(void)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    struct jwks_mock_server jwks;
    char jwks_url[64];
    int ret;
    size_t b_sent;

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    if (!TEST_CHECK(jwks_mock_server_start(&jwks) == 0)) {
        TEST_MSG("unable to start mock jwks server");
        return;
    }

    snprintf(jwks_url, sizeof(jwks_url), "https://127.0.0.1:%d/jwks", jwks.port);

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        jwks_mock_server_stop(&jwks);
        return;
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "oauth2.validate", "true",
                        "oauth2.issuer", "issuer",
                        "oauth2.jwks_url", jwks_url,
                        "oauth2.jwks_ca_file", JWKS_TLS_DIR "/certificate.pem",
                        "oauth2.allowed_audience", "audience",
                        "oauth2.allowed_clients", "client1",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = http_client_ctx_create();
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, "/", "{\"test\":\"msg\"}", 15,
                        "127.0.0.1", 9880, NULL, 0);
    TEST_CHECK(c != NULL);

    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);

    ret = flb_http_add_header(c, FLB_HTTP_HEADER_AUTH, strlen(FLB_HTTP_HEADER_AUTH),
                              "Bearer " MOCK_VALID_JWT,
                              strlen("Bearer " MOCK_VALID_JWT));
    TEST_CHECK(ret == 0);

    ret = flb_http_do(c, &b_sent);
    TEST_CHECK(ret == 0);
    TEST_CHECK(c->resp.status == 201);

    flb_time_msleep(1500);
    TEST_CHECK(get_output_num() > 0);

    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
    jwks_mock_server_stop(&jwks);
}
#endif

void test_http_add_remote_addr(char *input, char *xff_content, char *expected_ip, char *http2_cfg)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_http_client *c;
    int ret;
    int num;
    size_t b_sent;
    char expected_buffer[64];

    char *buf = input;

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    ret = snprintf(expected_buffer, sizeof(expected_buffer),"\"test\":\"msg\",\"REMOTE_ADDR\":\"%s\"", expected_ip);

    if(!TEST_CHECK(ret > 0)) {
        TEST_MSG("snprintf failed");
        exit(EXIT_FAILURE);
    }
    cb_data.data = expected_buffer;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "add_remote_addr", "true",
                        "http2", http2_cfg,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = http_client_ctx_create();
    TEST_CHECK(ctx->httpc != NULL);

    c = flb_http_client(ctx->httpc->u_conn, FLB_HTTP_POST, "/", buf, strlen(buf),
                        "127.0.0.1", 9880, NULL, 0);
    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE, strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("http_client failed");
        exit(EXIT_FAILURE);
    }

    /* Add XFF header (undefined in the flb_http_client) */
    ret = flb_http_add_header(c, "X-Forwarded-For", strlen("X-Forwarded-For"),
                              xff_content, strlen(xff_content));
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("http_client failed (XFF header)");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(b_sent > 0)){
        TEST_MSG("b_sent size error. b_sent = %lu\n", b_sent);
    }
    else if (!TEST_CHECK(c->resp.status == 201)) {
        TEST_MSG("http response code error. expect: 201, got: %d\n", c->resp.status);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }
    flb_http_client_destroy(c);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

/* Test if remote_addr injection is skipped if remote_addr_key is already present */
void flb_test_http_remote_addr_skip_colliding_ng(void)
{
    test_http_add_remote_addr("{\"test\":\"msg\",\"REMOTE_ADDR\":\"old\"}", "1.2.3.4, 5.6.7.8", "old", "true");
}

/* Test flow through next gen http server */
void flb_test_http_remote_addr_map_ng(void)
{
    test_http_add_remote_addr("{\"test\":\"msg\"}", "1.2.3.4, 5.6.7.8", "1.2.3.4", "true");
}

void flb_test_http_remote_addr_array_ng(void)
{
    test_http_add_remote_addr("[{\"test\":\"msg\"}]", "1.2.3.4, 5.6.7.8", "1.2.3.4", "true");
}

/* Test flow through legacy http server (monkey) */
void flb_test_http_remote_addr_map(void)
{
    test_http_add_remote_addr("{\"test\":\"msg\"}", "1.2.3.4, 5.6.7.8", "1.2.3.4", "false");
}

void flb_test_http_remote_addr_array(void)
{
    test_http_add_remote_addr("[{\"test\":\"msg\"}]", "1.2.3.4, 5.6.7.8", "1.2.3.4", "false");
}

/* HTTP server properties, and their aliases, are rejected when they are empty */
void flb_test_http_server_empty_property(void)
{
    int i;
    int ret;
    int in_ffd;
    flb_ctx_t *ctx;
    char *keys[] = {"http_server.workers", "http_server.http2",
                    "http_server.buffer_max_size", "http_server.max_connections",
                    "http_server.idle_timeout", "buffer_max_size", "workers", "http2",
                    NULL};

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);

    in_ffd = flb_input(ctx, (char *) "http", NULL);
    TEST_CHECK(in_ffd >= 0);

    for (i = 0; keys[i] != NULL; i++) {
        ret = flb_input_set(ctx, in_ffd, keys[i], "", NULL);
        if (!TEST_CHECK(ret == -1)) {
            TEST_MSG("property '%s' accepted an empty value", keys[i]);
        }

        ret = flb_input_set(ctx, in_ffd, keys[i], "${FLB_RT_UNSET_VARIABLE}", NULL);
        if (!TEST_CHECK(ret == -1)) {
            TEST_MSG("property '%s' accepted an unset variable", keys[i]);
        }
    }

    /* a property owned by the plugin keeps accepting an empty value */
    ret = flb_input_set(ctx, in_ffd, "tag_key", "", NULL);
    TEST_CHECK(ret == 0);

    ret = flb_input_set(ctx, in_ffd, "http_server.workers", "2", NULL);
    TEST_CHECK(ret == 0);

    flb_destroy(ctx);
}

#ifdef FLB_HAVE_TLS
/*
 * Start a http input with a set of oauth2 properties and report whether the
 * engine started. The oauth2 settings only apply with oauth2.validate enabled.
 */
static int oauth2_settings_start(const char *validate, const char *issuer,
                                 const char *jwks_url, const char *audience)
{
    int ret;
    int in_ffd;
    int out_ffd;
    flb_ctx_t *ctx;

    ctx = flb_create();
    if (!TEST_CHECK(ctx != NULL)) {
        return -1;
    }

    flb_service_set(ctx, "Flush", "0.2", "Grace", "1", "Log_Level", "off", NULL);

    in_ffd = flb_input(ctx, (char *) "http", NULL);
    TEST_CHECK(in_ffd >= 0);

    ret = flb_input_set(ctx, in_ffd, "listen", "127.0.0.1", "port", "19880", NULL);
    TEST_CHECK(ret == 0);

    if (validate != NULL) {
        ret = flb_input_set(ctx, in_ffd, "oauth2.validate", validate, NULL);
        TEST_CHECK(ret == 0);
    }
    if (issuer != NULL) {
        ret = flb_input_set(ctx, in_ffd, "oauth2.issuer", issuer, NULL);
        TEST_CHECK(ret == 0);
    }
    if (jwks_url != NULL) {
        ret = flb_input_set(ctx, in_ffd, "oauth2.jwks_url", jwks_url, NULL);
        TEST_CHECK(ret == 0);
    }
    if (audience != NULL) {
        ret = flb_input_set(ctx, in_ffd, "oauth2.allowed_audience", audience, NULL);
        TEST_CHECK(ret == 0);
    }

    out_ffd = flb_output(ctx, (char *) "null", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", NULL);

    ret = flb_start(ctx);
    if (ret == 0) {
        flb_stop(ctx);
    }
    flb_destroy(ctx);

    return ret;
}

void flb_test_http_oauth2_settings_need_validate(void)
{
    const char *jwks_url = "https://127.0.0.1:1/jwks";

    /* no oauth2 settings: starts as before */
    TEST_CHECK(oauth2_settings_start(NULL, NULL, NULL, NULL) == 0);

    /* settings without oauth2.validate describe a validation that never runs */
    TEST_CHECK(oauth2_settings_start(NULL, "issuer", NULL, NULL) != 0);
    TEST_CHECK(oauth2_settings_start(NULL, NULL, jwks_url, NULL) != 0);
    TEST_CHECK(oauth2_settings_start(NULL, NULL, NULL, "audience") != 0);
    TEST_CHECK(oauth2_settings_start(NULL, "issuer", jwks_url, "audience") != 0);

    /* an explicit oauth2.validate decides: disabled keeps them inactive */
    TEST_CHECK(oauth2_settings_start("false", "issuer", jwks_url, "audience") == 0);
    TEST_CHECK(oauth2_settings_start("false", NULL, NULL, NULL) == 0);

    /* enabled with the full set starts */
    TEST_CHECK(oauth2_settings_start("true", "issuer", jwks_url, "audience") == 0);
    TEST_CHECK(oauth2_settings_start("true", "issuer", "HTTPS://idp.example/keys", "audience") == 0);
    TEST_CHECK(oauth2_settings_start("true", "issuer", "http://127.0.0.1/keys", "audience") == 0);
    TEST_CHECK(oauth2_settings_start("true", "issuer", "htps://idp:443/keys", "audience") != 0);
}
#endif

/* Repeat a payload until the buffer holds at least 'size' bytes */
static char *http_repeat_payload(const char *unit, size_t unit_len, size_t size, size_t *out_len)
{
    char *buf;
    size_t count;
    size_t i;

    count = (size / unit_len) + 1;
    buf = flb_malloc(count * unit_len);
    if (!TEST_CHECK(buf != NULL)) {
        exit(EXIT_FAILURE);
    }

    for (i = 0; i < count; i++) {
        memcpy(buf + (i * unit_len), unit, unit_len);
    }
    *out_len = count * unit_len;

    return buf;
}

/* Send one encoded request on its own connection and check the status */
static void http_check_encoded_request(struct test_ctx *ctx, char *encoding,
                                       void *body, size_t body_len, int expected_status)
{
    struct flb_connection *u_conn;
    struct flb_http_client *c;
    size_t b_sent;
    int ret;

    u_conn = flb_upstream_conn_get(ctx->httpc->u);
    if (!TEST_CHECK(u_conn != NULL)) {
        TEST_MSG("could not connect");
        return;
    }

    c = flb_http_client(u_conn, FLB_HTTP_POST, "/", body, body_len,
                        "127.0.0.1", 9880, NULL, 0);
    if (!TEST_CHECK(c != NULL)) {
        TEST_MSG("http_client failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_http_add_header(c, FLB_HTTP_HEADER_CONTENT_TYPE,
                              strlen(FLB_HTTP_HEADER_CONTENT_TYPE),
                              JSON_CONTENT_TYPE, strlen(JSON_CONTENT_TYPE));
    TEST_CHECK(ret == 0);
    ret = flb_http_add_header(c, "Content-Encoding", 16, encoding, strlen(encoding));
    TEST_CHECK(ret == 0);

    ret = flb_http_do(c, &b_sent);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("ret error. ret=%d\n", ret);
    }
    else if (!TEST_CHECK(c->resp.status == expected_status)) {
        TEST_MSG("%s: expect: %d, got: %d\n", encoding, expected_status, c->resp.status);
    }

    flb_http_client_destroy(c);
    flb_upstream_conn_release(u_conn);
}

/*
 * When http_server.max_decoded_body_size is not set, a decoded body is limited
 * to four times http_server.buffer_max_size. An explicit value replaces it.
 */
static void flb_test_http_decoded_body_limit(char *limit, int expected_status)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int ret;
    int num;
    char *unit = "{\"test\":\"msg\"}\n";
    char *large;
    size_t large_size;
    void *gz_large;
    size_t gz_large_size;
    void *zstd_large;
    size_t zstd_large_size;
    void *gz_small;
    size_t gz_small_size;

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "http_server.buffer_chunk_size", "16K",
                        "http_server.buffer_max_size", "64K",
                        NULL);
    TEST_CHECK(ret == 0);
    if (limit != NULL) {
        ret = flb_input_set(ctx->flb, ctx->i_ffd,
                            "http_server.max_decoded_body_size", limit,
                            NULL);
        TEST_CHECK(ret == 0);
    }

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ctx->httpc = http_client_ctx_create();
    TEST_CHECK(ctx->httpc != NULL);

    /* 300000 decoded bytes: above 4 * 64K, a few hundred bytes once encoded */
    large = http_repeat_payload(unit, strlen(unit), 300000, &large_size);
    ret = flb_gzip_compress(large, large_size, &gz_large, &gz_large_size);
    TEST_CHECK(ret != -1);
    ret = flb_zstd_compress(large, large_size, &zstd_large, &zstd_large_size);
    TEST_CHECK(ret != -1);
    ret = flb_gzip_compress(unit, strlen(unit), &gz_small, &gz_small_size);
    TEST_CHECK(ret != -1);
    TEST_CHECK(gz_large_size < 64000 && zstd_large_size < 64000);

    http_check_encoded_request(ctx, "gzip", gz_large, gz_large_size, expected_status);
    http_check_encoded_request(ctx, "zstd", zstd_large, zstd_large_size, expected_status);

    flb_time_msleep(1500);

    num = get_output_num();
    if (expected_status == 413) {
        if (!TEST_CHECK(num == 0)) {
            TEST_MSG("rejected requests were ingested: %d", num);
        }
    }
    else if (!TEST_CHECK(num > 0)) {
        TEST_MSG("no outputs");
    }

    /* A body within the limit is accepted */
    clear_output_num();
    http_check_encoded_request(ctx, "gzip", gz_small, gz_small_size, 201);

    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0)) {
        TEST_MSG("no outputs");
    }

    flb_free(large);
    flb_free(gz_large);
    flb_free(zstd_large);
    flb_free(gz_small);
    flb_upstream_conn_release(ctx->httpc->u_conn);
    test_ctx_destroy(ctx);
}

void flb_test_http_decoded_body_limit_default(void)
{
    flb_test_http_decoded_body_limit(NULL, 413);
}

void flb_test_http_decoded_body_limit_explicit(void)
{
    flb_test_http_decoded_body_limit("1M", 201);
}

TEST_LIST = {
    {"http", flb_test_http},
    {"successful_response_code_200", flb_test_http_successful_response_code_200},
    {"successful_response_code_204", flb_test_http_successful_response_code_204},
    {"failure_response_code_400_bad_json", flb_test_http_failure_400_bad_json},
    {"failure_response_code_400_bad_disk_write", flb_test_http_failure_400_bad_disk_write},
    {"tag_key_with_map_input", flb_test_http_tag_key_with_map_input},
    {"tag_key_with_array_input", flb_test_http_tag_key_with_array_input},
#ifdef FLB_HAVE_TLS
    {"oauth2_requires_token", flb_test_http_oauth2_requires_token},
    {"oauth2_accepts_valid_token", flb_test_http_oauth2_accepts_valid_token},
#endif
    {"add_remote_addr_skip_colliding_ng", flb_test_http_remote_addr_skip_colliding_ng},
    {"add_remote_addr_map_ng", flb_test_http_remote_addr_map_ng},
    {"add_remote_addr_array_ng", flb_test_http_remote_addr_array_ng},
    {"add_remote_addr_map", flb_test_http_remote_addr_map},
    {"add_remote_addr_array", flb_test_http_remote_addr_array},
    {"failure_response_code_400_array_of_scalars", flb_test_http_failure_400_array_of_scalars},
    {"failure_response_code_400_mixed_array", flb_test_http_failure_400_mixed_array},
    {"failure_response_code_400_map_then_invalid_array", flb_test_http_failure_400_map_then_invalid_array},
    {"failure_response_code_400_array_then_invalid_array", flb_test_http_failure_400_array_then_invalid_array},
    {"concatenated_arrays", flb_test_http_concatenated_arrays},
    {"http_server_empty_property", flb_test_http_server_empty_property},
#ifdef FLB_HAVE_TLS
    {"oauth2_settings_need_validate", flb_test_http_oauth2_settings_need_validate},
#endif
    {"decoded_body_limit_default", flb_test_http_decoded_body_limit_default},
    {"decoded_body_limit_explicit", flb_test_http_decoded_body_limit_explicit},
    {NULL, NULL}
};
