/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_downstream.h>
#include <fluent-bit/flb_connection.h>
#include <fluent-bit/flb_network.h>
#include <fluent-bit/flb_engine.h>
#include <fluent-bit/flb_coro.h>
#include <fluent-bit/flb_io.h>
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

static flb_sockfd_t downstream_test_connect(unsigned short int port)
{
    int ret;
    flb_sockfd_t fd;
    struct sockaddr_in address;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == FLB_INVALID_SOCKET) {
        return FLB_INVALID_SOCKET;
    }

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = inet_addr("127.0.0.1");

    ret = connect(fd, (struct sockaddr *) &address, sizeof(address));
    if (ret != 0) {
        flb_socket_close(fd);
        return FLB_INVALID_SOCKET;
    }

    return fd;
}

/*
 * flb_downstream_conn_get() honors net.max_connections on a stream listener:
 * a client above the limit is taken out of the backlog and closed, and a new
 * one is accepted again once a connection has been released.
 */
void test_conn_get_honors_max_connections(void)
{
    int i;
    int ret;
    char byte;
    unsigned short int port;
    flb_sockfd_t clients[3];
    struct flb_config *config;
    struct flb_downstream *stream;
    struct flb_connection *first;
    struct flb_connection *connection;
    struct flb_net_setup net_setup;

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
    net_setup.max_connections = 1;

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

    for (i = 0; i < 3; i++) {
        clients[i] = FLB_INVALID_SOCKET;
    }

    /* the first client fits in the limit */
    clients[0] = downstream_test_connect(port);
    TEST_CHECK(clients[0] != FLB_INVALID_SOCKET);

    first = flb_downstream_conn_get(stream);
    TEST_CHECK(first != NULL);
    TEST_CHECK(mk_list_size(&stream->busy_queue) == 1);

    /* the second one is over the limit: no connection and the peer is closed */
    clients[1] = downstream_test_connect(port);
    TEST_CHECK(clients[1] != FLB_INVALID_SOCKET);

    connection = flb_downstream_conn_get(stream);
    TEST_CHECK(connection == NULL);
    TEST_CHECK(mk_list_size(&stream->busy_queue) == 1);

    if (connection != NULL) {
        connection->busy_flag = FLB_FALSE;
    }
    else if (clients[1] != FLB_INVALID_SOCKET) {
        /* only wait for the close when the client was refused */
        ret = recv(clients[1], &byte, 1, 0);
        TEST_CHECK(ret <= 0);
    }

    /* releasing the first connection makes room for a new client */
    if (first != NULL) {
        first->busy_flag = FLB_FALSE;
        flb_downstream_conn_release(first);
    }
    TEST_CHECK(mk_list_size(&stream->busy_queue) == 0);

    clients[2] = downstream_test_connect(port);
    TEST_CHECK(clients[2] != FLB_INVALID_SOCKET);

    connection = flb_downstream_conn_get(stream);
    TEST_CHECK(connection != NULL);
    if (connection != NULL) {
        connection->busy_flag = FLB_FALSE;
    }

    flb_downstream_destroy(stream);

    for (i = 0; i < 3; i++) {
        if (clients[i] != FLB_INVALID_SOCKET) {
            flb_socket_close(clients[i]);
        }
    }

    flb_config_exit(config);

    downstream_test_network_cleanup();
}

#define EVENT_BUDGET_TEST_BYTES  (FLB_DOWNSTREAM_EVENT_BUDGET * 4)

struct event_budget_test {
    struct flb_connection *connection;
    int calls;
    int errors;
    /* value reported by the event callback, zero reports the bytes read */
    int result;
};

static int event_budget_accept(struct flb_connection *connection, void *data)
{
    struct event_budget_test *context;

    context = (struct event_budget_test *) data;
    context->connection = connection;
    connection->user_data = context;

    return 0;
}

/* consume one byte per invocation, as a plugin with a tiny read buffer */
static int event_budget_read(void *data)
{
    char byte;
    ssize_t bytes;
    struct flb_connection *connection;
    struct event_budget_test *context;

    connection = (struct flb_connection *) data;
    context = (struct event_budget_test *) connection->user_data;

    bytes = flb_io_net_read(connection, &byte, 1);
    if (bytes != 1) {
        context->errors++;

        return -1;
    }

    context->calls++;

    if (context->result != 0) {
        return context->result;
    }

    return (int) bytes;
}

/*
 * Wait for the next event of the loop and, when it belongs to the connection
 * of the test, resume its event coroutine the way the engine does. Returns
 * the number of events reported.
 */
static int event_budget_dispatch(struct mk_event_loop *event_loop,
                                 struct event_budget_test *context,
                                 int timeout)
{
    int events;
    struct mk_event *event;

    events = 0;

    mk_event_wait_2(event_loop, timeout);
    mk_event_foreach(event, event_loop) {
        events++;

        if (event == &context->connection->event) {
            flb_downstream_conn_event_resume(context->connection);
        }
    }

    return events;
}

/*
 * Serve a client that has EVENT_BUDGET_TEST_BYTES ready to be read with an
 * event callback that reports 'result'. Every resume of the event coroutine
 * must invoke the callback 'expected_calls' times and then return to the
 * caller, and the event loop must keep reporting the connection while it has
 * data.
 */
static void event_budget_run(int result, int expected_calls)
{
    int ret;
    int resumes;
    char payload[EVENT_BUDGET_TEST_BYTES];
    unsigned short int port;
    flb_sockfd_t client_fd;
    struct sockaddr_in address;
    struct flb_config *config;
    struct mk_event_loop *event_loop;
    struct flb_downstream *stream;
    struct flb_net_setup net_setup;
    struct event_budget_test context;

    memset(&context, 0, sizeof(context));
    context.result = result;
    client_fd = FLB_INVALID_SOCKET;
    stream = NULL;

    if (!TEST_CHECK(downstream_test_network_init() == 0)) {
        return;
    }

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        downstream_test_network_cleanup();
        return;
    }

    event_loop = mk_event_loop_create(8);
    if (!TEST_CHECK(event_loop != NULL)) {
        flb_config_exit(config);
        downstream_test_network_cleanup();
        return;
    }

    flb_engine_evl_set(event_loop);
    flb_coro_thread_init();

    flb_net_setup_init(&net_setup);

    stream = flb_downstream_create(FLB_TRANSPORT_TCP, FLB_IO_TCP,
                                   "127.0.0.1", 0, NULL, config,
                                   &net_setup);
    if (!TEST_CHECK(stream != NULL)) {
        goto cleanup;
    }

    flb_stream_enable_async_mode(&stream->base);

    port = get_listener_port(stream->server_fd);
    TEST_CHECK(port != 0);

    client_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (!TEST_CHECK(client_fd != FLB_INVALID_SOCKET)) {
        goto cleanup;
    }

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = inet_addr("127.0.0.1");

    ret = connect(client_fd, (struct sockaddr *) &address, sizeof(address));
    if (!TEST_CHECK(ret == 0)) {
        goto cleanup;
    }

    memset(payload, 'a', sizeof(payload));
    ret = send(client_fd, payload, sizeof(payload), 0);
    if (!TEST_CHECK(ret == sizeof(payload))) {
        goto cleanup;
    }

    /* the accept resumes the event coroutine for the first time */
    ret = flb_downstream_conn_event_accept(stream, event_budget_accept,
                                           &context, event_budget_read,
                                           MK_EVENT_READ);
    if (!TEST_CHECK(ret == 0) || !TEST_CHECK(context.connection != NULL)) {
        goto cleanup;
    }

    TEST_CHECK(context.calls == expected_calls);
    TEST_MSG("callback invocations in the first resume: %d, expected %d",
             context.calls, expected_calls);

    /* the data left in the socket keeps the connection reported */
    resumes = 1;
    while (context.calls < EVENT_BUDGET_TEST_BYTES && context.errors == 0) {
        ret = event_budget_dispatch(event_loop, &context, 2000);
        if (!TEST_CHECK(ret == 1)) {
            TEST_MSG("no event reported after %d callback invocations",
                     context.calls);
            break;
        }

        resumes++;
        TEST_CHECK(context.calls == resumes * expected_calls);
        TEST_MSG("callback invocations after %d resumes: %d, expected %d",
                 resumes, context.calls, resumes * expected_calls);
    }

    TEST_CHECK(context.errors == 0);
    TEST_CHECK(context.calls == EVENT_BUDGET_TEST_BYTES);
    TEST_CHECK(resumes == EVENT_BUDGET_TEST_BYTES / expected_calls);

    /* everything was consumed, the connection is not reported anymore */
    ret = event_budget_dispatch(event_loop, &context, 50);
    TEST_CHECK(ret == 0);
    TEST_CHECK(context.calls == EVENT_BUDGET_TEST_BYTES);

    /* new data resumes the connection */
    ret = send(client_fd, payload, 1, 0);
    TEST_CHECK(ret == 1);

    ret = event_budget_dispatch(event_loop, &context, 2000);
    TEST_CHECK(ret == 1);
    TEST_CHECK(context.errors == 0);
    TEST_CHECK(context.calls == EVENT_BUDGET_TEST_BYTES + 1);

cleanup:
    if (stream != NULL) {
        flb_downstream_destroy(stream);
    }

    if (client_fd != FLB_INVALID_SOCKET) {
        flb_socket_close(client_fd);
    }

    flb_engine_evl_set(NULL);
    mk_event_loop_destroy(event_loop);
    flb_config_exit(config);

    downstream_test_network_cleanup();
}

/*
 * An event callback that always finds data must not keep the event coroutine
 * running: every resume grants FLB_DOWNSTREAM_EVENT_BUDGET invocations.
 */
void test_event_callbacks_are_bounded_per_resume(void)
{
    event_budget_run(0, FLB_DOWNSTREAM_EVENT_BUDGET);
}

/*
 * A callback that reports a large amount of consumed data is accounted as
 * one invocation per FLB_DOWNSTREAM_EVENT_BUDGET_SIZE bytes.
 */
void test_event_callback_cost_follows_consumed_bytes(void)
{
    event_budget_run(FLB_DOWNSTREAM_EVENT_BUDGET_SIZE *
                     (FLB_DOWNSTREAM_EVENT_BUDGET / 2),
                     2);
}

TEST_LIST = {
    { "destroy_releases_busy_connection",
      test_destroy_releases_busy_connection },
    { "conn_get_honors_max_connections",
      test_conn_get_honors_max_connections },
    { "event_callbacks_are_bounded_per_resume",
      test_event_callbacks_are_bounded_per_resume },
    { "event_callback_cost_follows_consumed_bytes",
      test_event_callback_cost_follows_consumed_bytes },
    { NULL, NULL }
};
