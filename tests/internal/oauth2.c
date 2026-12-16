/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_pthread.h>
#include <fluent-bit/flb_socket.h>
#include <fluent-bit/flb_network.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_http_client.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_oauth2.h>
#include <fluent-bit/flb_output.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_upstream.h>
#include <fluent-bit/flb_base64.h>
#include <fluent-bit/flb_kv.h>

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <limits.h>

#ifndef _WIN32
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#else
#include <winsock2.h>
#include <ws2tcpip.h>
#include <fluent-bit/flb_compat.h>
#endif

#include "flb_tests_internal.h"

#define MOCK_BODY_SIZE 16384
#define MOCK_RESPONSE_SIZE (64 * 1024 + 1024)
#define MOCK_RESPONSE_FORMAT "HTTP/1.1 %d\r\n" \
                             "Content-Length: %d\r\n" \
                             "Content-Type: application/json\r\n" \
                             "Connection: close\r\n\r\n" \
                             "%s"
#define TEST_CERT_FILENAME "oauth2_private_key_jwt_test_cert.pem"
#define TEST_KEY_FILENAME  "oauth2_private_key_jwt_test_key.pem"

static const char *TEST_PRIVATE_KEY_PEM =
"-----BEGIN PRIVATE KEY-----\n"
"MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDQ2q+ICzQ7U1dm\n"
"sEQVvbQjVlv3iZITTrXcX0Hkxu5qh/L41QIG3ZKEkih3S0rDtumiHUDrQVlG9Ioz\n"
"9s7zOY3sbwEC1c9UzqowI0urm9wJVkC8rDPhKTCD6pAAMwP27npxSmI6EfFRCefg\n"
"42z5o/KKZGBzrR9FK+Mbik821eLJG67bT4ElclnSeIUC8+/rUgAMygCLH+o2BsTn\n"
"BklBqDdnOTzMKOkH/rp8eC2EXimyokWb/jVUfMG6dw8Dg3WNNKIZ5Ye756qjdOsY\n"
"lV6ptQpbyKK2RBDxK5yJnqP30IMHOcDvf4Ohko4jZpKB9gdC58Lqi5w/J1pI3gO4\n"
"WUQxmcmVAgMBAAECggEADRIamSuGVc4l8qXGZQvtyaZedBP2geHTrNqDT7OJeT5P\n"
"3PXLvi1Ava49/RVHtQ7t+TjWdsKsuS2VtqHUGtG3yZu61vgVlSun6AJVeoRzFVyC\n"
"CazHRGilAiR8ZZ7LuTj8jbmHgzXbQeSaT+87wzXY+INGrAaiJdyUxoT15yskmcxW\n"
"L7qxnXimxvGjYLn67xOJwhN6/JP+L1DV1TE6l9aSDlYAXR6Mb3mXDDcvaVDsddGF\n"
"uoDyErJKANy37DlsC6GIkDoq/lR8GI0yy4pUzrwP2ANWNlG+hExhksrw9+e8sTgL\n"
"GFIOZLTvL1GU5k3kspDOQakHZz80YuQBgYfQvRptsQKBgQD635AKe2LbduqnG2vQ\n"
"8Y7BUTAaUuVftfL2XeuNZ4kuBq7cqBrNIrPZWIEmkuU4imNhQ3gCpmQ5XXbQqfqz\n"
"DbE6p8eBMtK1K3iyN7P5myP94PlzJ0VPbcKt24xILrAkw3ePObgPaVzGIcWAR38k\n"
"ZpNRlN1LDy3mjbj44AYNEQUKeQKBgQDVH00ock5kwtO4vniBxuUtt59zTsscmOry\n"
"NGbdHZ03sh1qZpijZlYc6ocLZ+rdkxpwIA7SfOOnV+5v6WnI1Hzuj4A5P66J3GT/\n"
"UNjiamuQHFzDSbdEtaFNWr7EV6QXbNBP1ZoYY5GiKpa6SoSuFyAuJVJfxov3PGpU\n"
"rlx/oPXw/QKBgQD6iFionx/SW6dqyo+ZUiJmHFYVc8NtGZ9ROeoKhOMR+8qUwaxC\n"
"P+2rmB8iDoCrPkiQ0Xf/7XsZbqVBLP8X4QykrvklpUOXeZpHICmzk6MV3p4+yXEG\n"
"KW7JgP9O9pEhpbK4bcPKYEYt93vs53mpOGbWifuVAcus+stGfzKLyftmwQKBgQCa\n"
"mohojPNdmQ/p9xKIYnaigZBEH6asaioV5fmw8ei5HJbGNwMHlhdmBqRMm+f/MNV+\n"
"/WKDQ2IKZXls6dB5hdvTW3pTDWVaUO1bYZTUOwsokcqhSHqQd4o6CVhWKpW5AJDl\n"
"OTj99E0TbP3GyoQRnmkT0LM/E1M52TPxlkM3utZvKQKBgFoEeP8L8gO9Tvc4TaBp\n"
"S6arcO3FIObR8Hb9FxHu+lK+M/y+y77PmrHr2l1BFkiX8dWPk9OZLsC6tno6PfCn\n"
"dooXSFG+U6C+kDQjwtXQCXMW6Vry7AuRY8dbaHH0f1o2fePM08ZdzcHlwWQmwGsL\n"
"mzHuWItixgGqYX2cs3yslCQ/\n"
"-----END PRIVATE KEY-----\n";

static const char *TEST_CERT_PEM =
"-----BEGIN CERTIFICATE-----\n"
"MIIDFTCCAf2gAwIBAgIUIg54y3h7UiGzRc50dFWpdMdzLqYwDQYJKoZIhvcNAQEL\n"
"BQAwGjEYMBYGA1UEAwwPZmxiLW9hdXRoMi10ZXN0MB4XDTI2MDIyMDIxNDIwMloX\n"
"DTI2MDIyMTIxNDIwMlowGjEYMBYGA1UEAwwPZmxiLW9hdXRoMi10ZXN0MIIBIjAN\n"
"BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0NqviAs0O1NXZrBEFb20I1Zb94mS\n"
"E0613F9B5Mbuaofy+NUCBt2ShJIod0tKw7bpoh1A60FZRvSKM/bO8zmN7G8BAtXP\n"
"VM6qMCNLq5vcCVZAvKwz4Skwg+qQADMD9u56cUpiOhHxUQnn4ONs+aPyimRgc60f\n"
"RSvjG4pPNtXiyRuu20+BJXJZ0niFAvPv61IADMoAix/qNgbE5wZJQag3Zzk8zCjp\n"
"B/66fHgthF4psqJFm/41VHzBuncPA4N1jTSiGeWHu+eqo3TrGJVeqbUKW8iitkQQ\n"
"8SuciZ6j99CDBznA73+DoZKOI2aSgfYHQufC6oucPydaSN4DuFlEMZnJlQIDAQAB\n"
"o1MwUTAdBgNVHQ4EFgQUWcCHMz10eB1evM0LeU9OCOMIwXkwHwYDVR0jBBgwFoAU\n"
"WcCHMz10eB1evM0LeU9OCOMIwXkwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0B\n"
"AQsFAAOCAQEAKoZHiuU2UzO1RRmQD5js3HEuTd1YrMtGzm/k2D6YDrTWDH0au7vj\n"
"DitXp41XqE0t4BOPoF+Ee9FJDRViKLCEIEnqX+KtJzoNuHgaOFAva6Ja5uxj+ws1\n"
"iJnhj1Dwg50mhLsIe4Mb8tVvZPsEKVo5szFlJLi4KNMtIwCVmSS68bdGcGYB6ia1\n"
"6i07IhmDRGJr5Mi2b+8maDLVKzrNp7caF19vnNI7juaQXbIutGKLXAmZlgvmd4EL\n"
"TnkYGS36JMp9WK7IoLpvdn28KyV4LRysFJITxpBuM3MvinVlhSioDxzunLuNvjNm\n"
"gDmvspwf6GKRi6hV6WhahalSGz8itHJ5VQ==\n"
"-----END CERTIFICATE-----\n";

struct oauth2_mock_server {
    flb_sockfd_t listen_fd;
    int port;
    int stop;
    int token_requests;
    int resource_requests;
    int resource_challenge;
    int expires_in;
    const char *token_response_body;
    char latest_token[64];
    char latest_token_request[MOCK_BODY_SIZE];
    int token_user_agent_seen;
    char token_user_agent[256];
    pthread_t thread;
#ifdef _WIN32
    int wsa_initialized;
#endif
};

static void compose_http_response(flb_sockfd_t fd, int status, const char *body)
{
    char buffer[MOCK_RESPONSE_SIZE];
    int body_len = 0;
    ssize_t sent = 0;
    ssize_t total = 0;
    ssize_t len;

    if (body != NULL) {
        body_len = strlen(body);
    }

    snprintf(buffer, sizeof(buffer), MOCK_RESPONSE_FORMAT,
             status, body_len, body ? body : "");

    len = strlen(buffer);
    /* Ensure we send all data - loop until complete */
    while (total < len) {
        sent = send(fd, buffer + total, len - total, 0);
        if (sent <= 0) {
            break;
        }
        total += sent;
    }
}

static int request_content_length(const char *request)
{
    int len;
    const char *p;

    p = strstr(request, "Content-Length:");
    if (!p) {
        return 0;
    }

    p += sizeof("Content-Length:") - 1;
    while (*p == ' ') {
        p++;
    }

    len = atoi(p);
    if (len < 0) {
        len = 0;
    }

    return len;
}

static int request_header_value(const char *request, const char *header_name,
                                char *out, size_t out_size)
{
    int header_len;
    const char *end;
    const char *start;
    size_t value_len;

    start = strstr(request, header_name);
    if (!start) {
        return -1;
    }

    header_len = strlen(header_name);
    start += header_len;
    while (*start == ' ') {
        start++;
    }

    end = strstr(start, "\r\n");
    if (!end) {
        return -1;
    }

    value_len = end - start;
    if (value_len >= out_size) {
        return -1;
    }

    memcpy(out, start, value_len);
    out[value_len] = '\0';

    return 0;
}

static void handle_token_request(struct oauth2_mock_server *server, flb_sockfd_t fd,
                                 const char *request)
{
    int ret;
    char payload[MOCK_BODY_SIZE];
    char *body;
    size_t body_len;

    server->token_requests++;
    snprintf(server->latest_token, sizeof(server->latest_token),
             "mock-token-%d", server->token_requests);

    server->token_user_agent_seen = FLB_FALSE;
    server->token_user_agent[0] = '\0';
    ret = request_header_value(request,
                               "User-Agent:",
                               server->token_user_agent,
                               sizeof(server->token_user_agent));
    if (ret == 0) {
        server->token_user_agent_seen = FLB_TRUE;
    }

    body = strstr(request, "\r\n\r\n");
    if (body) {
        body += 4;
        body_len = strlen(body);
        if (body_len >= sizeof(server->latest_token_request)) {
            body_len = sizeof(server->latest_token_request) - 1;
        }
        memcpy(server->latest_token_request, body, body_len);
        server->latest_token_request[body_len] = '\0';
    }
    else {
        server->latest_token_request[0] = '\0';
    }

    if (server->token_response_body != NULL) {
        compose_http_response(fd, 200, server->token_response_body);
        return;
    }

    snprintf(payload, sizeof(payload),
             "{\"access_token\":\"%s\",\"token_type\":\"Bearer\","\
             "\"expires_in\":%d}",
             server->latest_token, server->expires_in);

    compose_http_response(fd, 200, payload);
}

static void handle_resource_request(struct oauth2_mock_server *server, flb_sockfd_t fd,
                                    const char *request)
{
    int authorized = 0;
    const char *auth;

    server->resource_requests++;

    if (server->resource_challenge > 0) {
        server->resource_challenge--;
        compose_http_response(fd, 401, "");
        return;
    }

    auth = strstr(request, "Authorization: ");
    if (auth && strstr(auth, server->latest_token)) {
        authorized = 1;
    }

    if (authorized) {
        compose_http_response(fd, 200, "{\"ok\":true}");
    }
    else {
        compose_http_response(fd, 401, "");
    }
}

static void *oauth2_mock_server_thread(void *data)
{
    int content_len;
    struct oauth2_mock_server *server = (struct oauth2_mock_server *) data;
    const char *headers_end;
    flb_sockfd_t client_fd;
    fd_set rfds;
    struct timeval tv;
    char buffer[MOCK_BODY_SIZE];
    ssize_t total;
    ssize_t n;

    while (!server->stop) {
        FD_ZERO(&rfds);
        FD_SET(server->listen_fd, &rfds);
        tv.tv_sec = 0;
        tv.tv_usec = 200000;

        if (select((int)(server->listen_fd + 1), &rfds, NULL, NULL, &tv) <= 0) {
            continue;
        }

        client_fd = accept(server->listen_fd, NULL, NULL);
        if (client_fd == FLB_INVALID_SOCKET) {
            continue;
        }

        /* Read the full HTTP request - loop until we get the complete request */
        memset(buffer, 0, sizeof(buffer));
        total = 0;

        /* Make socket blocking for both read and write to ensure reliable operation */
        flb_net_socket_blocking(client_fd);

        /* Read until we get headers first */
        while (total < sizeof(buffer) - 1) {
            n = recv(client_fd, buffer + total, (int)(sizeof(buffer) - 1 - total), 0);
            if (n <= 0) {
                /* Connection closed or error */
                break;
            }
            total += n;
            /* Check if we've received the complete HTTP request */
            if (strstr(buffer, "\r\n\r\n") != NULL) {
                break;
            }
        }

        headers_end = strstr(buffer, "\r\n\r\n");
        if (headers_end != NULL) {
            content_len = request_content_length(buffer);
            while (content_len > 0 && total < sizeof(buffer) - 1) {
                if (total >= ((headers_end - buffer) + 4 + content_len)) {
                    break;
                }
                n = recv(client_fd, buffer + total,
                         (int)(sizeof(buffer) - 1 - total), 0);
                if (n <= 0) {
                    break;
                }
                total += n;
            }
            buffer[total] = '\0';
        }

        if (strstr(buffer, "/token")) {
            handle_token_request(server, client_fd, buffer);
        }
        else if (strstr(buffer, "/resource")) {
            handle_resource_request(server, client_fd, buffer);
        }

        flb_socket_close(client_fd);
    }

    return NULL;
}

static int oauth2_mock_server_start_with_body(struct oauth2_mock_server *server,
                                             int expires_in, int resource_challenge,
                                             const char *token_response_body)
{
    int on = 1;
    struct sockaddr_in addr;
    socklen_t len;
#ifdef _WIN32
    WSADATA wsa_data;
    int wsa_result;
#endif

    memset(server, 0, sizeof(struct oauth2_mock_server));
    server->expires_in = expires_in;
    server->resource_challenge = resource_challenge;
    server->token_response_body = token_response_body;

#ifdef _WIN32
    /* Initialize Winsock on Windows */
    wsa_result = WSAStartup(MAKEWORD(2, 2), &wsa_data);
    if (wsa_result != 0) {
        flb_errno();
        return -1;
    }
    server->wsa_initialized = 1;
#endif

    server->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server->listen_fd == FLB_INVALID_SOCKET) {
        flb_errno();
#ifdef _WIN32
        if (server->wsa_initialized) {
            WSACleanup();
            server->wsa_initialized = 0;
        }
#endif
        return -1;
    }

    setsockopt(server->listen_fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&on, sizeof(on));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    if (bind(server->listen_fd, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
        flb_errno();
        flb_socket_close(server->listen_fd);
#ifdef _WIN32
        if (server->wsa_initialized) {
            WSACleanup();
            server->wsa_initialized = 0;
        }
#endif
        return -1;
    }

    if (listen(server->listen_fd, 4) < 0) {
        flb_errno();
        flb_socket_close(server->listen_fd);
#ifdef _WIN32
        if (server->wsa_initialized) {
            WSACleanup();
            server->wsa_initialized = 0;
        }
#endif
        return -1;
    }

    len = sizeof(addr);
    memset(&addr, 0, sizeof(addr));
    if (getsockname(server->listen_fd, (struct sockaddr *) &addr, &len) < 0) {
        flb_errno();
        flb_socket_close(server->listen_fd);
#ifdef _WIN32
        if (server->wsa_initialized) {
            WSACleanup();
            server->wsa_initialized = 0;
        }
#endif
        return -1;
    }

    server->port = ntohs(addr.sin_port);
    if (server->port == 0) {
        flb_errno();
        flb_socket_close(server->listen_fd);
#ifdef _WIN32
        if (server->wsa_initialized) {
            WSACleanup();
            server->wsa_initialized = 0;
        }
#endif
        return -1;
    }

    flb_net_socket_nonblocking(server->listen_fd);

    if (pthread_create(&server->thread, NULL, oauth2_mock_server_thread, server) != 0) {
        printf("pthread_create failed: %s\n", strerror(errno));
        flb_socket_close(server->listen_fd);
#ifdef _WIN32
        if (server->wsa_initialized) {
            WSACleanup();
            server->wsa_initialized = 0;
        }
#endif
        return -1;
    }
    printf("server started on port %d\n", server->port);
    return 0;
}

static int oauth2_mock_server_start(struct oauth2_mock_server *server, int expires_in,
                                    int resource_challenge)
{
    return oauth2_mock_server_start_with_body(server, expires_in, resource_challenge, NULL);
}

static int oauth2_mock_server_wait_ready(struct oauth2_mock_server *server)
{
    /* On macOS, we need to give the server thread time to start and enter
     * its select() loop. A simple delay is sufficient since pthread_create
     * returns when the thread is created, but the thread may not have
     * started executing yet. */
    int retries = 50;
    flb_sockfd_t test_fd;
    struct sockaddr_in addr;
    int ret;

    while (retries-- > 0) {
        /* Check if server is listening by attempting a non-blocking connect */
        test_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (test_fd != FLB_INVALID_SOCKET) {
            memset(&addr, 0, sizeof(addr));
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = htons(server->port);

            flb_net_socket_nonblocking(test_fd);

            ret = connect(test_fd, (struct sockaddr *) &addr, sizeof(addr));

            /* If connect succeeds or is in progress, server is ready */
#ifdef _WIN32
            if (ret == 0 || (ret < 0 && WSAGetLastError() == WSAEWOULDBLOCK)) {
#else
            if (ret == 0 || (ret < 0 && (errno == EINPROGRESS || errno == EWOULDBLOCK))) {
#endif
                flb_socket_close(test_fd);
                /* Give the server thread one more moment to be fully ready */
                flb_time_msleep(10);
                return 0;
            }

            flb_socket_close(test_fd);
        }

        flb_time_msleep(20);
    }

    return -1;
}

static void oauth2_mock_server_stop(struct oauth2_mock_server *server)
{
    if (server->listen_fd != FLB_INVALID_SOCKET) {
        server->stop = 1;
        shutdown(server->listen_fd, SHUT_RDWR);
        pthread_join(server->thread, NULL);
        flb_socket_close(server->listen_fd);
        server->listen_fd = FLB_INVALID_SOCKET;
    }
#ifdef _WIN32
    if (server->wsa_initialized) {
        WSACleanup();
        server->wsa_initialized = 0;
    }
#endif
}

static struct flb_oauth2 *create_oauth_ctx_with_user_agent(struct flb_config *config,
                                                           struct oauth2_mock_server *server,
                                                           int refresh_skew,
                                                           const char *user_agent)
{
    struct flb_oauth2_config cfg;
    struct flb_oauth2 *ctx;
    struct flb_output_instance ins = {0};

    ins.config = config;

    memset(&cfg, 0, sizeof(cfg));
    cfg.enabled = FLB_TRUE;
    cfg.token_url = flb_sds_create_size(64);
    cfg.auth_method = FLB_OAUTH2_AUTH_METHOD_BASIC;
    cfg.refresh_skew = refresh_skew;
    cfg.client_id = flb_sds_create("id");
    cfg.client_secret = flb_sds_create("secret");
    if (user_agent) {
        cfg.user_agent = flb_sds_create(user_agent);
    }

    flb_sds_printf(&cfg.token_url, "http://127.0.0.1:%d/token", server->port);

    ctx = flb_oauth2_create_from_config(&ins, &cfg);

    flb_oauth2_config_destroy(&cfg);

    return ctx;
}

static struct flb_oauth2 *create_oauth_ctx(struct flb_config *config,
                                           struct oauth2_mock_server *server,
                                           int refresh_skew)
{
    return create_oauth_ctx_with_user_agent(config, server, refresh_skew, NULL);
}

void test_user_agent_header_optional(void)
{
    int ret;
    flb_sds_t token = NULL;
    struct flb_config *config;
    struct flb_oauth2 *ctx;
    struct oauth2_mock_server server;

    config = flb_config_init();
    TEST_CHECK(config != NULL);

    ret = oauth2_mock_server_start(&server, 3600, 0);
    TEST_CHECK(ret == 0);

    ctx = create_oauth_ctx(config, &server, 58);
    TEST_CHECK(ctx != NULL);

#ifdef FLB_SYSTEM_MACOS
    ret = oauth2_mock_server_wait_ready(&server);
    TEST_CHECK(ret == 0);
#endif

    ret = flb_oauth2_get_access_token(ctx, &token, FLB_FALSE);
    TEST_CHECK(ret == 0);
    TEST_CHECK(server.token_user_agent_seen == FLB_FALSE);

    flb_oauth2_destroy(ctx);
    oauth2_mock_server_stop(&server);

    ret = oauth2_mock_server_start(&server, 3600, 0);
    TEST_CHECK(ret == 0);

    ctx = create_oauth_ctx_with_user_agent(config, &server, 58,
                                           "oauth2-agent-test/1.0");
    TEST_CHECK(ctx != NULL);

#ifdef FLB_SYSTEM_MACOS
    ret = oauth2_mock_server_wait_ready(&server);
    TEST_CHECK(ret == 0);
#endif

    ret = flb_oauth2_get_access_token(ctx, &token, FLB_FALSE);
    TEST_CHECK(ret == 0);
    TEST_CHECK(server.token_user_agent_seen == FLB_TRUE);
    TEST_CHECK(strcmp(server.token_user_agent, "oauth2-agent-test/1.0") == 0);

    flb_oauth2_destroy(ctx);
    oauth2_mock_server_stop(&server);
    flb_config_exit(config);
}

static struct flb_oauth2 *create_legacy_oauth_ctx(struct flb_config *config,
                                                  struct oauth2_mock_server *server)
{
    flb_sds_t token_url;
    struct flb_oauth2 *ctx;
    struct flb_output_instance ins = {0};

    ins.config = config;

    token_url = flb_sds_create_size(64);
    TEST_CHECK(token_url != NULL);
    if (!token_url) {
        return NULL;
    }

    flb_sds_printf(&token_url, "http://127.0.0.1:%d/token", server->port);

    ctx = flb_oauth2_create(&ins, token_url, 300);
    flb_sds_destroy(token_url);

    return ctx;
}

static int write_text_file(const char *path, const char *content)
{
    FILE *fp;
    size_t expected;
    size_t written;

    fp = fopen(path, "wb");
    if (!fp) {
        return -1;
    }

    expected = strlen(content);
    written = fwrite(content, 1, expected, fp);
    fclose(fp);

    if (written != expected) {
        return -1;
    }

    return 0;
}

static int test_setup_private_key_jwt_files(char *key_path, size_t key_path_size,
                                            char *cert_path, size_t cert_path_size)
{
    char *tmpdir;
    int ret;

    tmpdir = flb_test_env_tmpdir();
    TEST_CHECK(tmpdir != NULL);
    if (!tmpdir) {
        return -1;
    }

    ret = snprintf(key_path, key_path_size, "%s/%s.%d",
                   tmpdir, TEST_KEY_FILENAME, (int) getpid());
    if (ret < 0 || (size_t) ret >= key_path_size) {
        flb_free(tmpdir);
        return -1;
    }

    ret = snprintf(cert_path, cert_path_size, "%s/%s.%d",
                   tmpdir, TEST_CERT_FILENAME, (int) getpid());
    if (ret < 0 || (size_t) ret >= cert_path_size) {
        flb_free(tmpdir);
        return -1;
    }

    flb_free(tmpdir);

    ret = write_text_file(key_path, TEST_PRIVATE_KEY_PEM);
    if (ret != 0) {
        return -1;
    }

    ret = write_text_file(cert_path, TEST_CERT_PEM);
    if (ret != 0) {
        unlink(key_path);
        return -1;
    }

    return 0;
}

static int test_setup_authorization_details_file(char *path, size_t path_size,
                                                 const char *details)
{
    int ret;
    char *tmpdir;

    tmpdir = flb_test_env_tmpdir();
    if (!tmpdir) {
        return -1;
    }

    ret = snprintf(path, path_size, "%s/oauth2_authorization_details.%d.json",
                   tmpdir, (int) getpid());
    flb_free(tmpdir);
    if (ret < 0 || (size_t) ret >= path_size) {
        return -1;
    }

    return write_text_file(path, details);
}

static void test_cleanup_private_key_jwt_files(const char *key_path,
                                               const char *cert_path)
{
    unlink(key_path);
    unlink(cert_path);
}

static int extract_form_value(const char *body, const char *key, char *out,
                              size_t out_size)
{
    int key_len;
    const char *end;
    const char *start;
    size_t val_len;
    char pattern[128];

    key_len = snprintf(pattern, sizeof(pattern), "%s=", key);
    if (key_len <= 0 || key_len >= (int) sizeof(pattern)) {
        return -1;
    }

    start = strstr(body, pattern);
    if (!start) {
        return -1;
    }
    start += key_len;

    end = strchr(start, '&');
    if (!end) {
        end = start + strlen(start);
    }

    val_len = end - start;
    if (val_len >= out_size) {
        return -1;
    }

    memcpy(out, start, val_len);
    out[val_len] = '\0';

    return 0;
}

static int base64_url_decode(const char *input, char *out, size_t out_size)
{
    int pad;
    int ret;
    int in_len;
    size_t decoded_size;
    size_t i;
    size_t normalized_len;
    unsigned char *decoded = NULL;
    unsigned char *normalized = NULL;

    if (!input || !out || out_size == 0) {
        return -1;
    }

    in_len = strlen(input);
    pad = (4 - (in_len % 4)) % 4;
    normalized_len = in_len + pad;

    normalized = flb_calloc(1, normalized_len + 1);
    if (!normalized) {
        flb_errno();
        return -1;
    }

    memcpy(normalized, input, in_len);
    for (i = 0; i < (size_t) in_len; i++) {
        if (normalized[i] == '-') {
            normalized[i] = '+';
        }
        else if (normalized[i] == '_') {
            normalized[i] = '/';
        }
    }

    for (i = 0; i < (size_t) pad; i++) {
        normalized[in_len + i] = '=';
    }

    decoded = flb_calloc(1, normalized_len + 1);
    if (!decoded) {
        flb_errno();
        flb_free(normalized);
        return -1;
    }

    ret = flb_base64_decode(decoded, normalized_len, &decoded_size,
                            normalized, normalized_len);
    flb_free(normalized);
    if (ret != 0) {
        flb_free(decoded);
        return -1;
    }

    if (decoded_size >= out_size) {
        flb_free(decoded);
        return -1;
    }

    memcpy(out, decoded, decoded_size);
    out[decoded_size] = '\0';
    flb_free(decoded);

    return 0;
}

static int base64_url_decode_bytes(const char *input, unsigned char *out,
                                   size_t out_size, size_t *decoded_size)
{
    int pad;
    int ret;
    int in_len;
    size_t i;
    size_t normalized_len;
    unsigned char *normalized = NULL;

    if (!input || !out || !decoded_size || out_size == 0) {
        return -1;
    }

    in_len = strlen(input);
    pad = (4 - (in_len % 4)) % 4;
    normalized_len = in_len + pad;

    normalized = flb_calloc(1, normalized_len + 1);
    if (!normalized) {
        flb_errno();
        return -1;
    }

    memcpy(normalized, input, in_len);
    for (i = 0; i < (size_t) in_len; i++) {
        if (normalized[i] == '-') {
            normalized[i] = '+';
        }
        else if (normalized[i] == '_') {
            normalized[i] = '/';
        }
    }

    for (i = 0; i < (size_t) pad; i++) {
        normalized[in_len + i] = '=';
    }

    ret = flb_base64_decode(out, out_size, decoded_size,
                            normalized, normalized_len);
    flb_free(normalized);

    if (ret != 0) {
        return -1;
    }

    return 0;
}

static int parse_jwt_header(const char *jwt, char *header_json,
                            size_t header_json_size)
{
    const char *dot;
    size_t header_len;
    char header_b64[4096];

    dot = strchr(jwt, '.');
    if (!dot) {
        return -1;
    }

    header_len = dot - jwt;
    if (header_len == 0 || header_len >= sizeof(header_b64)) {
        return -1;
    }

    memcpy(header_b64, jwt, header_len);
    header_b64[header_len] = '\0';

    return base64_url_decode(header_b64, header_json, header_json_size);
}

static struct flb_oauth2 *create_private_key_jwt_ctx(struct flb_config *config,
                                                     struct oauth2_mock_server *server,
                                                     const char *key_path,
                                                     const char *cert_path,
                                                     const char *header_name)
{
    struct flb_oauth2 *ctx;
    struct flb_oauth2_config cfg;
    struct flb_output_instance ins = {0};

    ins.config = config;

    memset(&cfg, 0, sizeof(cfg));

    cfg.enabled = FLB_TRUE;
    cfg.token_url = flb_sds_create_size(64);
    cfg.auth_method = FLB_OAUTH2_AUTH_METHOD_PRIVATE_KEY_JWT;
    cfg.client_id = flb_sds_create("id");
    cfg.resource = flb_sds_create("urn:resource:test");
    cfg.jwt_key_file = flb_sds_create(key_path);
    cfg.jwt_cert_file = flb_sds_create(cert_path);
    cfg.jwt_header = flb_sds_create(header_name);
    cfg.jwt_ttl = 300;

    flb_sds_printf(&cfg.token_url, "http://127.0.0.1:%d/token", server->port);
    cfg.jwt_aud = flb_sds_create(cfg.token_url);

    ctx = flb_oauth2_create_from_config(&ins, &cfg);
    flb_oauth2_config_destroy(&cfg);

    return ctx;
}

static void destroy_parse_ctx(struct flb_oauth2 *ctx)
{
    flb_sds_destroy(ctx->access_token);
    flb_sds_destroy(ctx->token_type);
}

static void populate_parse_ctx(struct flb_oauth2 *ctx,
                               const char *access_token,
                               const char *token_type,
                               uint64_t expires_in)
{
    ctx->access_token = flb_sds_create(access_token);
    ctx->token_type = flb_sds_create(token_type);
    ctx->expires_in = expires_in;
}

void test_parse_refreshes_token_transactionally(void)
{
    int ret;
    struct flb_oauth2 ctx = {0};
    const char *payload = "{\"access_token\":\"new-token\","
                          "\"token_type\":\"Bearer\","
                          "\"expires_in\":3600}";

    populate_parse_ctx(&ctx, "old-token", "OldBearer", 1200);
    ctx.refresh_skew = FLB_OAUTH2_DEFAULT_SKEW_SECS;

    ret = flb_oauth2_parse_json_response(payload, strlen(payload), &ctx);

    TEST_CHECK(ret == 0);
    TEST_CHECK(strcmp(ctx.access_token, "new-token") == 0);
    TEST_CHECK(strcmp(ctx.token_type, "Bearer") == 0);
    TEST_CHECK(ctx.expires_in == 3240);

    destroy_parse_ctx(&ctx);
}

void test_parse_accepts_quoted_expires_in(void)
{
    int ret;
    struct flb_oauth2 ctx = {0};
    const char *payload = "{\"access_token\":\"quoted-token\","
                          "\"token_type\":\"Bearer\","
                          "\"expires_in\":\"3600\"}";

    ctx.refresh_skew = FLB_OAUTH2_DEFAULT_SKEW_SECS;
    ret = flb_oauth2_parse_json_response(payload, strlen(payload), &ctx);

    TEST_CHECK(ret == 0);
    TEST_CHECK(strcmp(ctx.access_token, "quoted-token") == 0);
    TEST_CHECK(strcmp(ctx.token_type, "Bearer") == 0);
    TEST_CHECK(ctx.expires_in == 3240);

    destroy_parse_ctx(&ctx);
}

void test_parse_duplicate_keys_last_wins(void)
{
    int ret;
    struct flb_oauth2 ctx = {0};
    const char *payload = "{\"access_token\":\"first\","
                          "\"token_type\":\"Bearer\","
                          "\"expires_in\":3600,"
                          "\"access_token\":\"second\"}";

    ctx.refresh_skew = FLB_OAUTH2_DEFAULT_SKEW_SECS;
    ret = flb_oauth2_parse_json_response(payload, strlen(payload), &ctx);

    TEST_CHECK(ret == 0);
    TEST_CHECK(strcmp(ctx.access_token, "second") == 0);
    TEST_CHECK(strcmp(ctx.token_type, "Bearer") == 0);
    TEST_CHECK(ctx.expires_in == 3240);

    destroy_parse_ctx(&ctx);
}

void test_parse_ignores_nested_fields(void)
{
    int ret;
    size_t index;
    struct flb_oauth2 ctx;
    const char *payloads[] = {
        /* Nested fields must not override top-level token fields. */
        "{\"access_token\":\"root-token\",\"token_type\":\"Bearer\",\"expires_in\":3600,"
        "\"extra\":{\"access_token\":\"nested-token\","
        "\"token_type\":\"NestedBearer\",\"expires_in\":7200}}",
        /* A nested string array must not consume following top-level fields. */
        "{\"access_token\":\"root-token\","
        "\"authorization_details\":[{\"privileges\":[\"USE CATALOG\"]}],"
        "\"token_type\":\"Bearer\",\"expires_in\":3600}"
    };

    for (index = 0; index < sizeof(payloads) / sizeof(payloads[0]); index++) {
        memset(&ctx, 0, sizeof(ctx));
        ctx.refresh_skew = FLB_OAUTH2_DEFAULT_SKEW_SECS;

        ret = flb_oauth2_parse_json_response(payloads[index], strlen(payloads[index]), &ctx);
        TEST_CHECK(ret == 0);
        if (ret == 0) {
            TEST_CHECK(strcmp(ctx.access_token, "root-token") == 0);
            TEST_CHECK(strcmp(ctx.token_type, "Bearer") == 0);
            TEST_CHECK(ctx.expires_in == 3240);
        }

        destroy_parse_ctx(&ctx);
    }
}

void test_parse_grows_token_buffer(void)
{
    int i;
    int ret;
    size_t index;
    size_t payload_size;
    /*
     * Extra fields:  12  13  124  125   8192
     * JSMN tokens:   31  33  255  257  16391
     */
    int extra_fields[] = {12, 13, 124, 125, 8192};
    const char extra_field[] = "\"extra\":0,";
    const char token_fields[] = "\"access_token\":\"grown-token\","
                                "\"token_type\":\"Bearer\",\"expires_in\":3600}";
    flb_sds_t payload;
    struct flb_oauth2 ctx = {0};

    for (index = 0; index < sizeof(extra_fields) / sizeof(extra_fields[0]); index++) {
        memset(&ctx, 0, sizeof(ctx));
        populate_parse_ctx(&ctx, "old-token", "OldBearer", 1200);

        payload_size = 1 + extra_fields[index] * strlen(extra_field) + strlen(token_fields);
        payload = flb_sds_create_size(payload_size);
        TEST_CHECK(payload != NULL);
        if (payload == NULL) {
            destroy_parse_ctx(&ctx);
            break;
        }

        payload = flb_sds_cat(payload, "{", 1);
        for (i = 0; i < extra_fields[index]; i++) {
            payload = flb_sds_cat(payload, extra_field, strlen(extra_field));
        }
        payload = flb_sds_cat(payload, token_fields, strlen(token_fields));

        ret = flb_oauth2_parse_json_response(payload, flb_sds_len(payload), &ctx);
        TEST_CHECK(ret == 0);
        if (ret == 0) {
            TEST_CHECK(strcmp(ctx.access_token, "grown-token") == 0);
            TEST_CHECK(strcmp(ctx.token_type, "Bearer") == 0);
            TEST_CHECK(ctx.expires_in == 3240);
        }
        destroy_parse_ctx(&ctx);
        flb_sds_destroy(payload);
    }
}

void test_parse_rejects_invalid_after_growth(void)
{
    int ret;
    size_t index;
    char payload[257];
    char endings[] = {'[', '}'};
    struct flb_oauth2 ctx = {0};

    populate_parse_ctx(&ctx, "old-token", "Bearer", 1200);
    for (index = 0; index < sizeof(endings); index++) {
        memset(payload, '[', sizeof(payload));
        payload[sizeof(payload) - 1] = endings[index];
        ret = flb_oauth2_parse_json_response(payload, sizeof(payload), &ctx);
        TEST_CHECK(ret == -1);
        TEST_CHECK(strcmp(ctx.access_token, "old-token") == 0);
        TEST_CHECK(strcmp(ctx.token_type, "Bearer") == 0);
        TEST_CHECK(ctx.expires_in == 1200);
    }
    destroy_parse_ctx(&ctx);
}

void test_parse_rejects_invalid_input_size(void)
{
    int ret;
    size_t index;
    size_t sizes[] = {0, (size_t) INT_MAX + 1};
    const char *payload = "{\"access_token\":\"new-token\","
                          "\"token_type\":\"Bearer\",\"expires_in\":3600}";
    struct flb_oauth2 ctx = {0};

    populate_parse_ctx(&ctx, "old-token", "Bearer", 1200);
    for (index = 0; index < sizeof(sizes) / sizeof(sizes[0]); index++) {
        ret = flb_oauth2_parse_json_response(payload, sizes[index], &ctx);
        TEST_CHECK(ret == -1);
        TEST_CHECK(strcmp(ctx.access_token, "old-token") == 0);
        TEST_CHECK(strcmp(ctx.token_type, "Bearer") == 0);
        TEST_CHECK(ctx.expires_in == 1200);
    }
    destroy_parse_ctx(&ctx);
}

void test_parse_rejects_missing_required_fields(void)
{
    int index;
    int ret;
    struct flb_oauth2 ctx;
    const char *payloads[] = {
        "{\"token_type\":\"Bearer\",\"expires_in\":3600}",
        "{\"access_token\":\"new-token\",\"expires_in\":3600}",
        "{\"access_token\":\"new-token\",\"token_type\":\"Bearer\"}",
        "{\"error\":\"invalid_request\"}"
    };

    for (index = 0; index < 4; index++) {
        memset(&ctx, 0, sizeof(ctx));
        populate_parse_ctx(&ctx, "old-token", "OldBearer", 1200);
        ctx.refresh_skew = FLB_OAUTH2_DEFAULT_SKEW_SECS;

        ret = flb_oauth2_parse_json_response(payloads[index],
                                             strlen(payloads[index]),
                                             &ctx);

        TEST_CHECK(ret == -1);
        TEST_CHECK(strcmp(ctx.access_token, "old-token") == 0);
        TEST_CHECK(strcmp(ctx.token_type, "OldBearer") == 0);
        TEST_CHECK(ctx.expires_in == 1200);

        destroy_parse_ctx(&ctx);
    }
}

void test_parse_rejects_invalid_expires_in(void)
{
    int index;
    int ret;
    struct flb_oauth2 ctx;
    const char *payloads[] = {
        "{\"access_token\":\"t\",\"token_type\":\"Bearer\",\"expires_in\":\"\"}",
        "{\"access_token\":\"t\",\"token_type\":\"Bearer\",\"expires_in\":-1}",
        "{\"access_token\":\"t\",\"token_type\":\"Bearer\",\"expires_in\":\"3600x\"}",
        "{\"access_token\":\"t\",\"token_type\":\"Bearer\",\"expires_in\":0}",
        "{\"access_token\":\"t\",\"token_type\":\"Bearer\",\"expires_in\":50}",
        "{\"access_token\":\"t\",\"token_type\":\"Bearer\",\"expires_in\":66}",
        /* over FLB_OAUTH2_MAX_EXPIRES_IN: unsafe for time_t arithmetic */
        "{\"access_token\":\"t\",\"token_type\":\"Bearer\",\"expires_in\":315360001}",
        "{\"access_token\":\"t\",\"token_type\":\"Bearer\",\"expires_in\":999999999999}",
        "{\"access_token\":\"t\",\"token_type\":\"Bearer\",\"expires_in\":18446744073709551615}",
        /* a valid duplicate must not mask a later oversized value */
        "{\"access_token\":\"t\",\"token_type\":\"Bearer\","
        "\"expires_in\":3600,\"expires_in\":999999999999}",
        /* nor a later over-length value stopped before conversion */
        "{\"access_token\":\"t\",\"token_type\":\"Bearer\","
        "\"expires_in\":3600,"
        "\"expires_in\":\"99999999999999999999999999999999\"}"
    };

    for (index = 0; index < (int) (sizeof(payloads) / sizeof(payloads[0])); index++) {
        memset(&ctx, 0, sizeof(ctx));
        populate_parse_ctx(&ctx, "old-token", "OldBearer", 1200);
        ctx.refresh_skew = FLB_OAUTH2_DEFAULT_SKEW_SECS;

        ret = flb_oauth2_parse_json_response(payloads[index],
                                             strlen(payloads[index]),
                                             &ctx);

        TEST_CHECK(ret == -1);
        TEST_CHECK(strcmp(ctx.access_token, "old-token") == 0);
        TEST_CHECK(strcmp(ctx.token_type, "OldBearer") == 0);
        TEST_CHECK(ctx.expires_in == 1200);

        destroy_parse_ctx(&ctx);
    }
}

void test_parse_accepts_max_expires_in(void)
{
    int ret;
    struct flb_oauth2 ctx = {0};
    /* exactly FLB_OAUTH2_MAX_EXPIRES_IN must still be accepted */
    const char *payload = "{\"access_token\":\"t\","
                          "\"token_type\":\"Bearer\","
                          "\"expires_in\":315360000}";

    ctx.refresh_skew = FLB_OAUTH2_DEFAULT_SKEW_SECS;
    ret = flb_oauth2_parse_json_response(payload, strlen(payload), &ctx);

    TEST_CHECK(ret == 0);
    TEST_CHECK(ctx.expires_in ==
               FLB_OAUTH2_MAX_EXPIRES_IN - (FLB_OAUTH2_MAX_EXPIRES_IN / 10));

    destroy_parse_ctx(&ctx);
}

void test_response_buffer_limit(void)
{
    int ret;
    size_t index;
    size_t body_size;
    size_t token_size;
    size_t response_size;
    size_t response_sizes[] = {4 * 1024, 64 * 1024 - 1, 64 * 1024};
    const char *prefix = "{\"access_token\":\"";
    const char *suffix = "\",\"token_type\":\"Bearer\",\"expires_in\":3600}";
    char *body;
    flb_sds_t token;
    struct flb_config *config;
    struct flb_oauth2 *ctx;
    struct oauth2_mock_server server;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    for (index = 0; index < sizeof(response_sizes) / sizeof(response_sizes[0]); index++) {
        response_size = response_sizes[index];

        /* These sizes retain the same Content-Length digit count after subtracting headers. */
        body_size = response_size - snprintf(NULL, 0, MOCK_RESPONSE_FORMAT,
                                              200, (int) response_size, "");
        TEST_CHECK(body_size + snprintf(NULL, 0, MOCK_RESPONSE_FORMAT,
                                         200, (int) body_size, "") == response_size);
        token_size = body_size - strlen(prefix) - strlen(suffix);
        body = flb_malloc(body_size + 1);
        if (!TEST_CHECK(body != NULL)) {
            break;
        }
        memcpy(body, prefix, strlen(prefix));
        memset(body + strlen(prefix), 'x', token_size);
        memcpy(body + strlen(prefix) + token_size, suffix, strlen(suffix) + 1);

        ret = oauth2_mock_server_start_with_body(&server, 3600, 0, body);
        if (!TEST_CHECK(ret == 0)) {
            flb_free(body);
            break;
        }

        ctx = create_oauth_ctx(config, &server, FLB_OAUTH2_DEFAULT_SKEW_SECS);
        if (TEST_CHECK(ctx != NULL)) {
#ifdef FLB_SYSTEM_MACOS
            ret = oauth2_mock_server_wait_ready(&server);
            TEST_CHECK(ret == 0);
#endif
            token = NULL;
            ret = flb_oauth2_get_access_token(ctx, &token, FLB_FALSE);

            /* The 64 KiB response buffer also needs one byte for the terminating NUL. */
            if (response_size < 64 * 1024) {
                TEST_CHECK(ret == 0);
                if (TEST_CHECK(token != NULL)) {
                    TEST_CHECK(flb_sds_len(token) == token_size);
                    TEST_CHECK(strspn(token, "x") == token_size);
                }
            }
            else {
                TEST_CHECK(ret == -1);
                TEST_CHECK(token == NULL);
                TEST_CHECK(ctx->access_token == NULL);
            }

            flb_oauth2_destroy(ctx);
        }

        oauth2_mock_server_stop(&server);
        flb_free(body);
    }

    flb_config_exit(config);
}

void test_authorization_details_config(void)
{
    int ret;
    int force_refresh;
    int requests;
    size_t index;
    char path[512];
    char token_url[128];
    char form_value[256];
    char details[] = "[\n{\"type\":\"test\",\"name\":\"R&D && %26+\"}\n]";
    char file_details[] = " \t\r\n[\n{\"type\":\"test\",\"name\":\"R&D && %26+\"}\n]\r\n\t ";
    const char *encoded_details =
        "%5B%0A%7B%22type%22%3A%22test%22%2C%22name%22%3A%22"
        "R%26D%20%26%26%20%2526%2B%22%7D%0A%5D";
    flb_sds_t token;
    struct flb_config *config;
    struct flb_oauth2_config cfg;
    struct flb_oauth2 *ctx;
    struct oauth2_mock_server server;
    struct mk_list properties;
    struct mk_list *map;
    struct flb_output_instance ins = {0};
    struct {
        char *property;
        char *value;
    } cases[] = {
        {NULL, NULL},
        {"oauth2.authorization_details", details},
        {"oauth2.authorization_details_file", path}
    };

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }
    ins.config = config;

    ret = test_setup_authorization_details_file(path, sizeof(path), file_details);
    if (!TEST_CHECK(ret == 0)) {
        flb_config_exit(config);
        return;
    }

    ret = oauth2_mock_server_start(&server, 3600, 0);
    if (!TEST_CHECK(ret == 0)) {
        unlink(path);
        flb_config_exit(config);
        return;
    }
    snprintf(token_url, sizeof(token_url), "http://127.0.0.1:%d/token", server.port);

#ifdef FLB_SYSTEM_MACOS
    ret = oauth2_mock_server_wait_ready(&server);
    TEST_CHECK(ret == 0);
#endif

    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
        memset(&cfg, 0, sizeof(cfg));
        flb_kv_init(&properties);
        flb_kv_item_create(&properties, "oauth2.enable", "true");
        flb_kv_item_create(&properties, "oauth2.token_url", token_url);
        flb_kv_item_create(&properties, "oauth2.client_id", "id");
        flb_kv_item_create(&properties, "oauth2.client_secret", "secret");
        if (cases[index].property) {
            flb_kv_item_create(&properties, cases[index].property, cases[index].value);
        }

        map = flb_oauth2_get_config_map(config);
        if (!TEST_CHECK(map != NULL)) {
            flb_kv_release(&properties);
            break;
        }
        ret = flb_config_map_set(config, &properties, map, &cfg);
        TEST_CHECK(ret == 0);
        ctx = flb_oauth2_create_from_config(&ins, &cfg);
        if (cfg.authorization_details_file) {
            /* Both the initial request and refresh must use the cached contents. */
            TEST_CHECK(unlink(path) == 0);
        }
        flb_config_map_destroy(map);
        flb_kv_release(&properties);
        if (!TEST_CHECK(ctx != NULL)) {
            continue;
        }

        if (cases[index].value) {
            if (TEST_CHECK(ctx->cfg.authorization_details != NULL)) {
                TEST_CHECK(strcmp(ctx->cfg.authorization_details, details) == 0);
            }
        }
        else {
            TEST_CHECK(ctx->cfg.authorization_details == NULL);
        }

        for (force_refresh = FLB_FALSE; force_refresh <= FLB_TRUE; force_refresh++) {
            token = NULL;
            requests = server.token_requests;
            ret = flb_oauth2_get_access_token(ctx, &token, force_refresh);
            TEST_CHECK(ret == 0);
            TEST_CHECK(token != NULL);
            TEST_CHECK(server.token_requests == requests + 1);

            form_value[0] = '\0';
            ret = extract_form_value(server.latest_token_request, "authorization_details",
                                     form_value, sizeof(form_value));
            if (cases[index].value) {
                TEST_CHECK(ret == 0);
                TEST_CHECK(strcmp(form_value, encoded_details) == 0);
            }
            else {
                TEST_CHECK(ret == -1);
            }
        }
        flb_oauth2_destroy(ctx);
    }

    unlink(path);
    oauth2_mock_server_stop(&server);
    flb_config_exit(config);
}

void test_authorization_details_invalid_config(void)
{
    int ret;
    size_t index;
    char path[512];
    const char *empty_contents[] = {"", " \t\r\n"};
    struct flb_config *config;
    struct flb_oauth2_config cfg = {0};
    struct flb_oauth2 *ctx;
    struct flb_output_instance ins = {0};

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }
    ins.config = config;

    ret = test_setup_authorization_details_file(path, sizeof(path), "[]");
    if (!TEST_CHECK(ret == 0)) {
        flb_config_exit(config);
        return;
    }
    cfg.token_url = flb_sds_create("http://127.0.0.1:1/token");
    cfg.authorization_details = flb_sds_create("[]");
    cfg.authorization_details_file = flb_sds_create(path);

    /* Both sources must be rejected even when the file is readable. */
    ctx = flb_oauth2_create_from_config(&ins, &cfg);
    TEST_CHECK(ctx == NULL);
    flb_oauth2_destroy(ctx);

    /* A missing file must fail initialization, not silently omit the parameter. */
    TEST_CHECK(unlink(path) == 0);
    flb_sds_destroy(cfg.authorization_details);
    cfg.authorization_details = NULL;
    ctx = flb_oauth2_create_from_config(&ins, &cfg);
    TEST_CHECK(ctx == NULL);
    flb_oauth2_destroy(ctx);

    /* Empty and whitespace-only files must fail initialization. */
    for (index = 0; index < sizeof(empty_contents) / sizeof(empty_contents[0]); index++) {
        ret = write_text_file(path, empty_contents[index]);
        TEST_CHECK(ret == 0);
        ctx = flb_oauth2_create_from_config(&ins, &cfg);
        TEST_CHECK(ctx == NULL);
        flb_oauth2_destroy(ctx);
    }
    TEST_CHECK(unlink(path) == 0);

    flb_oauth2_config_destroy(&cfg);
    flb_config_exit(config);
}

void test_response_oversized_rejects_complete_prefix(void)
{
    int ret;
    size_t body_size = 70000;
    const char *json = "{\"access_token\":\"prefix-token\","
                       "\"token_type\":\"Bearer\",\"expires_in\":3600}";
    char *body;
    flb_sds_t token;
    struct flb_config *config;
    struct flb_oauth2 *ctx;
    struct oauth2_mock_server server;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    /* A complete token object followed by padding beyond the 64 KiB buffer. */
    body = flb_malloc(body_size + 1);
    if (!TEST_CHECK(body != NULL)) {
        flb_config_exit(config);
        return;
    }
    memset(body, ' ', body_size);
    memcpy(body, json, strlen(json));
    body[body_size] = '\0';

    ret = oauth2_mock_server_start_with_body(&server, 3600, 0, body);
    if (!TEST_CHECK(ret == 0)) {
        flb_free(body);
        flb_config_exit(config);
        return;
    }

    ctx = create_oauth_ctx(config, &server, FLB_OAUTH2_DEFAULT_SKEW_SECS);
    if (TEST_CHECK(ctx != NULL)) {
#ifdef FLB_SYSTEM_MACOS
        ret = oauth2_mock_server_wait_ready(&server);
        TEST_CHECK(ret == 0);
#endif
        token = NULL;
        ret = flb_oauth2_get_access_token(ctx, &token, FLB_FALSE);

        /* The response was not read completely, so it must not yield a token. */
        TEST_CHECK(ret == -1);
        TEST_CHECK(token == NULL);
        TEST_CHECK(ctx->access_token == NULL);
        flb_oauth2_destroy(ctx);
    }

    oauth2_mock_server_stop(&server);
    flb_free(body);
    flb_config_exit(config);
}

void test_caching_and_refresh(void)
{
    int ret;
    flb_sds_t token = NULL;
    struct flb_config *config;
    struct flb_oauth2 *ctx;
    struct oauth2_mock_server server;

    config = flb_config_init();
    TEST_CHECK(config != NULL);

    ret = oauth2_mock_server_start(&server, 3600, 0);
    TEST_CHECK(ret == 0);

    ctx = create_oauth_ctx(config, &server, 58);
    TEST_CHECK(ctx != NULL);

#ifdef FLB_SYSTEM_MACOS
    /* On macOS, wait for the server thread to be ready to accept connections.
     * This ensures the server has entered its select() loop before we make requests. */
    ret = oauth2_mock_server_wait_ready(&server);
    TEST_CHECK(ret == 0);
    /* Give the server a moment to finish processing the test connection */
    flb_time_msleep(50);
#endif

    ret = flb_oauth2_get_access_token(ctx, &token, FLB_FALSE);
    TEST_CHECK(ret == 0);
    TEST_CHECK(strcmp(token, "mock-token-1") == 0);
    TEST_CHECK(server.token_requests == 1);

    ret = flb_oauth2_get_access_token(ctx, &token, FLB_FALSE);
    TEST_CHECK(ret == 0);
    TEST_CHECK(strcmp(token, "mock-token-1") == 0);
    TEST_CHECK(server.token_requests == 1);

    /* Exercise the refresh boundary without a one-second cache lifetime. */
    ctx->expires_at = time(NULL) + ctx->refresh_skew;

    ret = flb_oauth2_get_access_token(ctx, &token, FLB_FALSE);
    TEST_CHECK(ret == 0);
    TEST_CHECK(strcmp(token, "mock-token-2") == 0);
    TEST_CHECK(server.token_requests == 2);

    flb_oauth2_destroy(ctx);
    oauth2_mock_server_stop(&server);
    flb_config_exit(config);
}

static void check_legacy_manual_payload_flow(int jwt_bearer)
{
    int ret;
    char *token;
    struct flb_config *config;
    struct flb_oauth2 *ctx;
    struct oauth2_mock_server server;

    config = flb_config_init();
    TEST_CHECK(config != NULL);

    ret = oauth2_mock_server_start(&server, 3600, 0);
    TEST_CHECK(ret == 0);

    ctx = create_legacy_oauth_ctx(config, &server);
    TEST_CHECK(ctx != NULL);

#ifdef FLB_SYSTEM_MACOS
    ret = oauth2_mock_server_wait_ready(&server);
    TEST_CHECK(ret == 0);
#endif

    TEST_CHECK(ctx->cfg.enabled == FLB_TRUE);
    flb_oauth2_payload_clear(ctx);

    ret = flb_oauth2_payload_append(ctx, "grant_type", -1,
                                    jwt_bearer ? "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"
                                               : "client_credentials", -1);
    TEST_CHECK(ret == 0);

    if (jwt_bearer) {
        ret = flb_oauth2_payload_append(ctx, "assertion", -1, "header.payload.signature", -1);
        TEST_CHECK(ret == 0);
    }
    else {
        ret = flb_oauth2_payload_append(ctx, "client_id", -1, "legacy-id", -1);
        TEST_CHECK(ret == 0);
        ret = flb_oauth2_payload_append(ctx, "client_secret", -1, "legacy-secret", -1);
        TEST_CHECK(ret == 0);
    }

    token = flb_oauth2_token_get(ctx);
    TEST_CHECK(token != NULL);
    TEST_CHECK(server.token_requests == 1);
    if (token != NULL) {
        TEST_CHECK(strcmp(token, "mock-token-1") == 0);
    }
    TEST_CHECK(strstr(server.latest_token_request,
                      jwt_bearer ? "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"
                                 : "grant_type=client_credentials") != NULL);
    if (jwt_bearer) {
        TEST_CHECK(strstr(server.latest_token_request,
                          "assertion=header.payload.signature") != NULL);
    }
    else {
        TEST_CHECK(strstr(server.latest_token_request, "client_id=legacy-id") != NULL);
        TEST_CHECK(strstr(server.latest_token_request, "client_secret=legacy-secret") != NULL);
    }

    flb_oauth2_destroy(ctx);
    oauth2_mock_server_stop(&server);
    flb_config_exit(config);
}

void test_legacy_create_manual_payload_flow(void)
{
    check_legacy_manual_payload_flow(FLB_FALSE);
}

void test_legacy_create_jwt_bearer_flow(void)
{
    check_legacy_manual_payload_flow(FLB_TRUE);
}

void test_private_key_jwt_body(void)
{
    int ret;
    flb_sds_t token = NULL;
    char cert_path[256];
    char key_path[256];
    struct flb_config *config;
    struct flb_oauth2 *ctx;
    struct oauth2_mock_server server;

    config = flb_config_init();
    TEST_CHECK(config != NULL);

    ret = test_setup_private_key_jwt_files(key_path, sizeof(key_path),
                                           cert_path, sizeof(cert_path));
    TEST_CHECK(ret == 0);

    ret = oauth2_mock_server_start(&server, 3600, 0);
    TEST_CHECK(ret == 0);

    ctx = create_private_key_jwt_ctx(config, &server, key_path, cert_path, "kid");
    TEST_CHECK(ctx != NULL);

#ifdef FLB_SYSTEM_MACOS
    ret = oauth2_mock_server_wait_ready(&server);
    TEST_CHECK(ret == 0);
#endif

    ret = flb_oauth2_get_access_token(ctx, &token, FLB_FALSE);
    TEST_CHECK(ret == 0);
    TEST_CHECK(token != NULL);

    TEST_CHECK(strstr(server.latest_token_request,
                      "grant_type=client_credentials") != NULL);
    TEST_CHECK(strstr(server.latest_token_request,
                      "resource=urn%3Aresource%3Atest") != NULL);
    TEST_CHECK(strstr(server.latest_token_request,
                      "client_assertion_type="
                      "urn%3Aietf%3Aparams%3Aoauth%3A"
                      "client-assertion-type%3Ajwt-bearer") != NULL);
    TEST_CHECK(strstr(server.latest_token_request, "client_assertion=") != NULL);

    flb_oauth2_destroy(ctx);
    oauth2_mock_server_stop(&server);
    test_cleanup_private_key_jwt_files(key_path, cert_path);
    flb_config_exit(config);
}

void test_private_key_jwt_x5t_header(void)
{
    int ret;
    char *x5t_end;
    char *x5t_start;
    flb_sds_t token = NULL;
    char cert_path[256];
    char key_path[256];
    char x5t_b64[256];
    char assertion[8192];
    char header_json[4096];
    size_t decoded_len;
    unsigned char decoded_digest[64];
    struct flb_config *config;
    struct flb_oauth2 *ctx;
    struct oauth2_mock_server server;

    config = flb_config_init();
    TEST_CHECK(config != NULL);

    ret = test_setup_private_key_jwt_files(key_path, sizeof(key_path),
                                           cert_path, sizeof(cert_path));
    TEST_CHECK(ret == 0);

    ret = oauth2_mock_server_start(&server, 3600, 0);
    TEST_CHECK(ret == 0);

    ctx = create_private_key_jwt_ctx(config, &server, key_path, cert_path, "x5t");
    TEST_CHECK(ctx != NULL);

#ifdef FLB_SYSTEM_MACOS
    ret = oauth2_mock_server_wait_ready(&server);
    TEST_CHECK(ret == 0);
#endif

    ret = flb_oauth2_get_access_token(ctx, &token, FLB_FALSE);
    TEST_CHECK(ret == 0);
    TEST_CHECK(token != NULL);

    ret = extract_form_value(server.latest_token_request, "client_assertion",
                             assertion, sizeof(assertion));
    TEST_CHECK(ret == 0);

    ret = parse_jwt_header(assertion, header_json, sizeof(header_json));
    TEST_CHECK(ret == 0);
    TEST_CHECK(strstr(header_json, "\"x5t\":\"") != NULL);

    x5t_start = strstr(header_json, "\"x5t\":\"");
    TEST_CHECK(x5t_start != NULL);
    if (x5t_start != NULL) {
        x5t_start += 7;
        x5t_end = strchr(x5t_start, '"');
        TEST_CHECK(x5t_end != NULL);
        if (x5t_end != NULL) {
            TEST_CHECK((size_t) (x5t_end - x5t_start) < sizeof(x5t_b64));
            if ((size_t) (x5t_end - x5t_start) < sizeof(x5t_b64)) {
                memcpy(x5t_b64, x5t_start, x5t_end - x5t_start);
                x5t_b64[x5t_end - x5t_start] = '\0';

                ret = base64_url_decode_bytes(x5t_b64, decoded_digest,
                                              sizeof(decoded_digest), &decoded_len);
                TEST_CHECK(ret == 0);
                TEST_CHECK(decoded_len == 20);
            }
        }
    }

    flb_oauth2_destroy(ctx);
    oauth2_mock_server_stop(&server);
    test_cleanup_private_key_jwt_files(key_path, cert_path);
    flb_config_exit(config);
}

void test_hostname_verification_from_output_instance(void)
{
    int verify_hostname;
    struct flb_config *config;
    struct flb_oauth2 *ctx;
    struct flb_output_instance ins = {0};
    struct flb_oauth2_config cfg = {0};

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (!config) {
        return;
    }

    ins.config = config;
    cfg.enabled = FLB_TRUE;
    cfg.token_url = flb_sds_create("https://localhost/token");
    TEST_CHECK(cfg.token_url != NULL);
    if (!cfg.token_url) {
        flb_config_exit(config);
        return;
    }

    for (verify_hostname = FLB_FALSE; verify_hostname <= FLB_TRUE; verify_hostname++) {
        ins.tls_verify_hostname = verify_hostname;

        ctx = flb_oauth2_create(&ins, cfg.token_url, 300);
        TEST_CHECK(ctx != NULL);
        if (ctx) {
            TEST_CHECK(ctx->tls->verify_hostname == verify_hostname);
            flb_oauth2_destroy(ctx);
        }

        ctx = flb_oauth2_create_from_config(&ins, &cfg);
        TEST_CHECK(ctx != NULL);
        if (ctx) {
            TEST_CHECK(ctx->tls->verify_hostname == verify_hostname);
            flb_oauth2_destroy(ctx);
        }
    }

    flb_oauth2_config_destroy(&cfg);
    flb_config_exit(config);
}

TEST_LIST = {
    {"hostname_verification_from_output_instance",
     test_hostname_verification_from_output_instance},
    {"parse_refreshes_token_transactionally",
     test_parse_refreshes_token_transactionally},
    {"parse_accepts_quoted_expires_in", test_parse_accepts_quoted_expires_in},
    {"parse_duplicate_keys_last_wins", test_parse_duplicate_keys_last_wins},
    {"parse_ignores_nested_fields", test_parse_ignores_nested_fields},
    {"parse_grows_token_buffer", test_parse_grows_token_buffer},
    {"parse_rejects_invalid_after_growth", test_parse_rejects_invalid_after_growth},
    {"parse_rejects_invalid_input_size", test_parse_rejects_invalid_input_size},
    {"parse_rejects_missing_required_fields",
     test_parse_rejects_missing_required_fields},
    {"parse_rejects_invalid_expires_in", test_parse_rejects_invalid_expires_in},
    {"parse_accepts_max_expires_in", test_parse_accepts_max_expires_in},
    {"response_buffer_limit", test_response_buffer_limit},
    {"response_oversized_rejects_complete_prefix", test_response_oversized_rejects_complete_prefix},
    {"authorization_details_config", test_authorization_details_config},
    {"authorization_details_invalid_config", test_authorization_details_invalid_config},
    {"caching_and_refresh", test_caching_and_refresh},
    {"user_agent_header_optional", test_user_agent_header_optional},
    {"legacy_create_manual_payload_flow", test_legacy_create_manual_payload_flow},
    {"legacy_create_jwt_bearer_flow", test_legacy_create_jwt_bearer_flow},
    {"private_key_jwt_body", test_private_key_jwt_body},
    {"private_key_jwt_x5t_header", test_private_key_jwt_x5t_header},
    {0}
};
