/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_downstream.h>
#include <fluent-bit/flb_connection.h>
#include <fluent-bit/flb_network.h>
#ifdef FLB_SYSTEM_WINDOWS
#include <fluent-bit/flb_compat.h>
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#endif

#include <string.h>

#include "flb_tests_internal.h"

static int downstream_test_network_init(void)
{
#ifdef FLB_SYSTEM_WINDOWS
    int ret;
    WSADATA wsa_data;

    ret = WSAStartup(MAKEWORD(2, 2), &wsa_data);
    TEST_CHECK(ret == 0);
    return ret;
#else
    return 0;
#endif
}

static void downstream_test_network_cleanup(void)
{
#ifdef FLB_SYSTEM_WINDOWS
    WSACleanup();
#endif
}

static unsigned short int get_listener_port(flb_sockfd_t server_fd)
{
    struct sockaddr_in address;
    socklen_t address_size;

    address_size = sizeof(address);
    if (getsockname(server_fd, (struct sockaddr *) &address,
                    &address_size) != 0) {
        return 0;
    }

    return ntohs(address.sin_port);
}

/*
 * A connection whose accept is still in progress (busy_flag set, e.g.
 * parked in a plugin coroutine while completing a TLS handshake) must be
 * released by flb_downstream_destroy(): this is the terminal cleanup and
 * no later sweep runs. Memory and descriptor release is validated by
 * running this test under valgrind.
 */
void test_destroy_releases_busy_connection(void)
{
    struct flb_config *config;
    struct flb_downstream *stream;
    struct flb_connection *connection;
    struct flb_net_setup net_setup;
    struct sockaddr_in address;
    unsigned short int port;
    flb_sockfd_t client_fd;
    int ret;

    if (!TEST_CHECK(downstream_test_network_init() == 0)) {
        return;
    }

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    if (config == NULL) {
        downstream_test_network_cleanup();
        return;
    }

    flb_net_setup_init(&net_setup);

    /* port 0: the operating system assigns a free port */
    stream = flb_downstream_create(FLB_TRANSPORT_TCP, FLB_IO_TCP,
                                   "127.0.0.1", 0, NULL, config,
                                   &net_setup);
    TEST_CHECK(stream != NULL);
    if (stream == NULL) {
        flb_config_exit(config);
        downstream_test_network_cleanup();
        return;
    }

    port = get_listener_port(stream->server_fd);
    TEST_CHECK(port != 0);

    client_fd = socket(AF_INET, SOCK_STREAM, 0);
    TEST_CHECK(client_fd != FLB_INVALID_SOCKET);

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = inet_addr("127.0.0.1");

    ret = connect(client_fd, (struct sockaddr *) &address, sizeof(address));
    TEST_CHECK(ret == 0);

    connection = flb_downstream_conn_get(stream);
    TEST_CHECK(connection != NULL);

    if (connection != NULL) {
        /* simulate an accept still in progress at teardown time */
        connection->busy_flag = FLB_TRUE;
    }

    flb_downstream_destroy(stream);

    if (client_fd != FLB_INVALID_SOCKET) {
        flb_socket_close(client_fd);
    }

    flb_config_exit(config);

    downstream_test_network_cleanup();
}

TEST_LIST = {
    { "destroy_releases_busy_connection",
      test_destroy_releases_busy_connection },
    { NULL, NULL }
};
