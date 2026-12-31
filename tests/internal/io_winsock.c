/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_network.h>
#include <fluent-bit/flb_io.h>
#include <fluent-bit/flb_stream.h>

#include "flb_tests_internal.h"

static void test_winsock_send_error(void)
{
    WSADATA wsa;
    struct flb_stream stream = {0};
    struct flb_connection connection = {0};
    size_t written;
    int ret;
    int i;

    TEST_ASSERT(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    connection.fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    TEST_ASSERT(connection.fd != FLB_INVALID_SOCKET);
    connection.stream = &stream;
    MK_EVENT_NEW(&connection.event);

    /* An unconnected TCP socket reliably fails send() in either I/O mode. */
    for (i = 0; i < 2; i++) {
        connection.flags = i ? FLB_IO_ASYNC : 0;
        connection.net_error = -1;
        written = 1;
        errno = 0;
        ret = flb_io_net_write(&connection, "x", 1, &written);
        TEST_CHECK(ret == -1);
        TEST_CHECK(written == 0);
        TEST_CHECK(connection.net_error == WSAENOTCONN);
    }

    flb_socket_close(connection.fd);
    WSACleanup();
}

static void test_socket_pending_error(void)
{
    WSADATA wsa;
    SOCKET fd;
    int error;

    TEST_ASSERT(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    TEST_ASSERT(fd != INVALID_SOCKET);

    WSASetLastError(WSAEWOULDBLOCK);
    error = flb_socket_pending_error(fd);
    TEST_CHECK(error == 0);

    closesocket(fd);
    error = flb_socket_pending_error(INVALID_SOCKET);
    TEST_CHECK(error == WSAENOTSOCK);
    WSACleanup();
}

static void test_peer_reset(void)
{
    WSADATA wsa;
    struct sockaddr_in address = {0};
    int address_len = sizeof(address);
    struct linger reset = {1, 0};
    struct flb_stream stream = {0};
    struct flb_connection connection = {0};
    struct timeval timeout = {5, 0};
    fd_set readable;
    SOCKET listener;
    SOCKET peer;
    size_t written = 1;

    TEST_ASSERT(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    TEST_ASSERT(listener != INVALID_SOCKET);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    TEST_ASSERT(bind(listener, (struct sockaddr *) &address, sizeof(address)) == 0);
    TEST_ASSERT(getsockname(listener, (struct sockaddr *) &address, &address_len) == 0);
    TEST_ASSERT(listen(listener, 1) == 0);

    connection.fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    TEST_ASSERT(connection.fd != INVALID_SOCKET);
    TEST_ASSERT(connect(connection.fd, (struct sockaddr *) &address, address_len) == 0);
    peer = accept(listener, NULL, NULL);
    TEST_ASSERT(peer != INVALID_SOCKET);
    TEST_ASSERT(setsockopt(peer, SOL_SOCKET, SO_LINGER, (const char *) &reset, sizeof(reset)) == 0);
    closesocket(peer);
    closesocket(listener);

    /* Wait for the reset without consuming the pending socket error. */
    FD_ZERO(&readable);
    FD_SET(connection.fd, &readable);
    TEST_ASSERT(select(0, &readable, NULL, NULL, &timeout) == 1);
    connection.stream = &stream;
    connection.flags = FLB_IO_ASYNC;
    connection.net_error = -1;
    MK_EVENT_NEW(&connection.event);
    TEST_CHECK(flb_io_net_write(&connection, "x", 1, &written) == -1);
    TEST_CHECK(written == 0);
    TEST_CHECK(connection.net_error == WSAECONNRESET);

    closesocket(connection.fd);
    WSACleanup();
}

TEST_LIST = {
    { "winsock_send_error", test_winsock_send_error },
    { "socket_pending_error", test_socket_pending_error },
    { "peer_reset", test_peer_reset },
    { 0 }
};
