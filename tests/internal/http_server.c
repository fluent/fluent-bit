/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_compression.h>
#include <fluent-bit/flb_snappy.h>
#include <fluent-bit/flb_zstd.h>
#include <fluent-bit/flb_engine.h>
#include <fluent-bit/flb_http_common.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_io.h>
#include <fluent-bit/flb_network.h>
#include <fluent-bit/flb_pthread.h>
#include <fluent-bit/flb_socket.h>
#include <fluent-bit/http_server/flb_http_server.h>
#include <fluent-bit/http_server/flb_http_server_config_map.h>
#include <fluent-bit/http_server/flb_hs.h>
#include <msgpack.h>

#include <string.h>
#include <cfl/cfl_atomic.h>

#include "flb_tests_internal.h"
#include "../../src/http_server/api/v1/health.h"

#define TEST_HTTP_SERVER_HOST "127.0.0.1"
#define TEST_HTTP_SERVER_WORKERS 2

struct test_http_server_context {
    pthread_mutex_t lock;
    int init_calls;
    int exit_calls;
    int request_calls;
    int exit_thread_mismatches;
    int expected_idle_timeout;
    int idle_timeout_mismatches;
    int managed_worker_mismatches;
    struct flb_http_server *initialized_servers[TEST_HTTP_SERVER_WORKERS];
    pthread_t initialized_threads[TEST_HTTP_SERVER_WORKERS];
};


static void test_http_server_context_init(struct test_http_server_context *context)
{
    memset(context, 0, sizeof(struct test_http_server_context));
    pthread_mutex_init(&context->lock, NULL);
}

static void test_http_server_context_destroy(struct test_http_server_context *context)
{
    pthread_mutex_destroy(&context->lock);
}

static int test_http_server_worker_init(struct flb_http_server *server, void *data)
{
    struct test_http_server_context *context;

    context = data;

    pthread_mutex_lock(&context->lock);

    if (server->networking_setup == NULL ||
        server->networking_setup->io_timeout != context->expected_idle_timeout) {
        context->idle_timeout_mismatches++;
    }

    if (server->managed_worker != FLB_TRUE) {
        context->managed_worker_mismatches++;
    }

    if (context->init_calls < TEST_HTTP_SERVER_WORKERS) {
        context->initialized_servers[context->init_calls] = server;
        context->initialized_threads[context->init_calls] = pthread_self();
    }

    context->init_calls++;
    pthread_mutex_unlock(&context->lock);

    return 0;
}

static int test_http_server_worker_exit(struct flb_http_server *server, void *data)
{
    int index;
    int matching_thread;
    struct test_http_server_context *context;

    context = data;
    matching_thread = FLB_FALSE;

    pthread_mutex_lock(&context->lock);

    for (index = 0; index < context->init_calls &&
                    index < TEST_HTTP_SERVER_WORKERS; index++) {
        if (context->initialized_servers[index] == server &&
            pthread_equal(context->initialized_threads[index], pthread_self())) {
            matching_thread = FLB_TRUE;
            break;
        }
    }

    if (matching_thread == FLB_FALSE) {
        context->exit_thread_mismatches++;
    }

    context->exit_calls++;
    pthread_mutex_unlock(&context->lock);

    return 0;
}

static int test_http_server_request_handler(struct flb_http_request *request,
                                            struct flb_http_response *response)
{
    struct test_http_server_context *context;
    struct flb_http_server_session *session;

    session = (struct flb_http_server_session *) request->stream->parent;
    context = session->parent->user_data;

    pthread_mutex_lock(&context->lock);
    context->request_calls++;
    pthread_mutex_unlock(&context->lock);

    flb_http_response_set_status(response, 200);
    flb_http_response_set_body(response,
                               (unsigned char *) "ok",
                               2);

    return flb_http_response_commit(response);
}

static int test_http_server_network_init(void)
{
#ifdef FLB_SYSTEM_WINDOWS
    WSADATA wsa_data;
    int ret;

    ret = WSAStartup(MAKEWORD(2, 2), &wsa_data);
    TEST_CHECK(ret == 0);
    return ret;
#else
    return 0;
#endif
}

static void test_http_server_network_cleanup(void)
{
#ifdef FLB_SYSTEM_WINDOWS
    WSACleanup();
#endif
}

static int test_http_server_reserve_port(void)
{
    int ret;
    socklen_t address_length;
    flb_sockfd_t socket_fd;
    struct sockaddr_in address;

    socket_fd = flb_net_server("0", TEST_HTTP_SERVER_HOST,
                               FLB_NETWORK_DEFAULT_BACKLOG_SIZE, FLB_FALSE);
    if (socket_fd == FLB_INVALID_SOCKET) {
        return -1;
    }

    memset(&address, 0, sizeof(address));
    address_length = sizeof(address);
    ret = getsockname(socket_fd, (struct sockaddr *) &address, &address_length);
    flb_socket_close(socket_fd);
    if (ret != 0) {
        return -1;
    }

    return ntohs(address.sin_port);
}

void test_http_server_options_defaults()
{
    struct flb_http_server_options options;
    struct flb_http_server_config config;

    flb_http_server_options_init(&options);
    flb_http_server_config_init(&config);

    TEST_CHECK(options.workers == 1);
    TEST_CHECK(options.use_caller_event_loop == FLB_TRUE);
    TEST_CHECK(options.reuse_port == FLB_FALSE);
    TEST_CHECK(options.idle_timeout == HTTP_SERVER_DEFAULT_IDLE_TIMEOUT);
    TEST_CHECK(options.buffer_max_size == HTTP_SERVER_MAXIMUM_BUFFER_SIZE);
    TEST_CHECK(options.max_decoded_body_size == HTTP_SERVER_DEFAULT_MAX_DECODED_BODY_SIZE);
    TEST_CHECK(options.http1_max_header_size == HTTP_SERVER_DEFAULT_HTTP1_MAX_HEADER_SIZE);
    TEST_CHECK(options.max_connections == 0);
    TEST_CHECK(config.http2 == FLB_TRUE);
    TEST_CHECK(config.idle_timeout == HTTP_SERVER_DEFAULT_IDLE_TIMEOUT);
    TEST_CHECK(config.buffer_max_size == HTTP_SERVER_MAXIMUM_BUFFER_SIZE);
    TEST_CHECK(config.max_decoded_body_size == HTTP_SERVER_DEFAULT_MAX_DECODED_BODY_SIZE);
    TEST_CHECK(strcmp(config.http1_max_header_size, "32KiB") == 0);
    TEST_CHECK(config.max_connections == 0);
    TEST_CHECK(flb_http_server_property_is_allowed("http_server.idle_timeout") == FLB_TRUE);
    TEST_CHECK(flb_http_server_property_is_allowed("idle_timeout") == FLB_FALSE);
}

void test_http_server_rejects_invalid_decoded_body_limit()
{
    struct flb_http_server server;
    struct flb_http_server_options options;

    flb_http_server_options_init(&options);
    options.max_decoded_body_size = SIZE_MAX;

    TEST_CHECK(flb_http_server_init_with_options(&server, &options) == -1);
}

/*
 * Inputs derive the decoded body limit from the request buffer limit unless
 * http_server.max_decoded_body_size is set.
 */
void test_http_server_input_decoded_body_limit()
{
    struct flb_config *config;
    struct flb_input_instance *ins;
    struct flb_http_server_options options;
    int ret;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    ins = flb_input_new(config, "http", NULL, FLB_FALSE);
    if (ins == NULL) {
        /* the http input is optional: nothing to check in a build without it */
        flb_config_exit(config);
        return;
    }

    ins->http_server_config->buffer_max_size = 4000000;
    ret = flb_input_http_server_options_init(&options, ins, 0, NULL, NULL);
    TEST_CHECK(ret == 0);
    TEST_CHECK(options.buffer_max_size == 4000000);
    TEST_CHECK(options.max_decoded_body_size ==
               4000000 * HTTP_SERVER_DECODED_BODY_SIZE_FACTOR);

    ins->http_server_config->buffer_max_size = 1024;
    ret = flb_input_http_server_options_init(&options, ins, 0, NULL, NULL);
    TEST_CHECK(ret == 0);
    TEST_CHECK(options.max_decoded_body_size ==
               1024 * HTTP_SERVER_DECODED_BODY_SIZE_FACTOR);

    /* The derived value saturates below the value reserved for invalid sizes */
    ins->http_server_config->buffer_max_size = SIZE_MAX / 2;
    ret = flb_input_http_server_options_init(&options, ins, 0, NULL, NULL);
    TEST_CHECK(ret == 0);
    TEST_CHECK(options.max_decoded_body_size == SIZE_MAX - 1);

    /* An explicit value is used as is; the field mirrors the config map result */
    ret = flb_input_set_property(ins, "http_server.max_decoded_body_size", "8192");
    TEST_CHECK(ret == 0);
    ins->http_server_config->buffer_max_size = 4000000;
    ins->http_server_config->max_decoded_body_size = 8192;
    ret = flb_input_http_server_options_init(&options, ins, 0, NULL, NULL);
    TEST_CHECK(ret == 0);
    TEST_CHECK(options.max_decoded_body_size == 8192);

    /* An explicit zero is kept, so the server applies its 100M limit */
    ins->http_server_config->max_decoded_body_size = 0;
    ret = flb_input_http_server_options_init(&options, ins, 0, NULL, NULL);
    TEST_CHECK(ret == 0);
    TEST_CHECK(options.max_decoded_body_size == 0);

    flb_input_instance_destroy(ins);
    flb_config_exit(config);
}

void test_http_server_options_multi_worker_magic()
{
    struct flb_config *config;
    struct flb_net_setup net_setup;
    struct flb_http_server server;
    struct flb_http_server_options options;
    int ret;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    flb_net_setup_init(&net_setup);
    flb_http_server_options_init(&options);

    options.protocol_version = HTTP_PROTOCOL_VERSION_AUTODETECT;
    options.request_callback = test_http_server_request_handler;
    options.address = (char *) TEST_HTTP_SERVER_HOST;
    options.port = 10001;
    options.networking_flags = FLB_IO_TCP;
    options.networking_setup = &net_setup;
    options.system_context = config;
    options.workers = 2;
    options.max_connections = 7;

    ret = flb_http_server_init_with_options(&server, &options);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        flb_config_exit(config);
        return;
    }
    TEST_CHECK(server.workers == 2);
    TEST_CHECK(server.reuse_port == FLB_TRUE);
    TEST_CHECK(server.use_caller_event_loop == FLB_FALSE);
    TEST_CHECK(server.idle_timeout == HTTP_SERVER_DEFAULT_IDLE_TIMEOUT);
    TEST_CHECK(net_setup.share_port == FLB_TRUE);
    TEST_CHECK(server.max_connections == 7);

    flb_http_server_destroy(&server);
    flb_config_exit(config);
}

void test_http_server_managed_worker_contract()
{
    struct flb_config *config;
    struct flb_net_setup net_setup;
    struct flb_http_server server;
    struct flb_http_server_options options;
    struct test_http_server_context context;
    int ret;
    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    test_http_server_context_init(&context);

    flb_net_setup_init(&net_setup);
    flb_http_server_options_init(&options);

    options.protocol_version = HTTP_PROTOCOL_VERSION_AUTODETECT;
    options.request_callback = test_http_server_request_handler;
    options.user_data = &context;
    options.address = (char *) TEST_HTTP_SERVER_HOST;
    options.port = 10002;
    options.networking_flags = FLB_IO_TCP;
    options.networking_setup = &net_setup;
    options.system_context = config;
    options.workers = 2;
    options.max_connections = 3;
    options.cb_worker_init = test_http_server_worker_init;
    options.cb_worker_exit = test_http_server_worker_exit;

    ret = flb_http_server_init_with_options(&server, &options);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        test_http_server_context_destroy(&context);
        flb_config_exit(config);
        return;
    }
    TEST_CHECK(server.workers == 2);
    TEST_CHECK(server.use_caller_event_loop == FLB_FALSE);
    TEST_CHECK(server.reuse_port == FLB_TRUE);
    TEST_CHECK(server.idle_timeout == HTTP_SERVER_DEFAULT_IDLE_TIMEOUT);
    TEST_CHECK(server.max_connections == 3);
    TEST_CHECK(server.cb_worker_init == test_http_server_worker_init);
    TEST_CHECK(server.cb_worker_exit == test_http_server_worker_exit);
    TEST_CHECK(context.request_calls == 0);
    TEST_CHECK(context.init_calls == 0);
    TEST_CHECK(context.exit_calls == 0);

    flb_http_server_destroy(&server);
    test_http_server_context_destroy(&context);
    flb_config_exit(config);
}

void test_http_server_worker_exit_runs_on_worker_thread()
{
    int port;
    int ret;
    struct flb_config *config;
    struct flb_net_setup net_setup;
    struct flb_http_server server;
    struct flb_http_server_options options;
    struct test_http_server_context context;

    ret = test_http_server_network_init();
    if (ret != 0) {
        return;
    }

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        test_http_server_network_cleanup();
        return;
    }

    test_http_server_context_init(&context);
    context.expected_idle_timeout = HTTP_SERVER_DEFAULT_IDLE_TIMEOUT;

    port = test_http_server_reserve_port();
    if (!TEST_CHECK(port > 0)) {
        test_http_server_context_destroy(&context);
        flb_config_exit(config);
        test_http_server_network_cleanup();
        return;
    }

    flb_net_setup_init(&net_setup);
    flb_http_server_options_init(&options);

    options.protocol_version = HTTP_PROTOCOL_VERSION_AUTODETECT;
    options.request_callback = test_http_server_request_handler;
    options.user_data = &context;
    options.address = (char *) TEST_HTTP_SERVER_HOST;
    options.port = port;
    options.networking_flags = FLB_IO_TCP;
    options.networking_setup = &net_setup;
    options.system_context = config;
    options.workers = TEST_HTTP_SERVER_WORKERS;
    options.cb_worker_init = test_http_server_worker_init;
    options.cb_worker_exit = test_http_server_worker_exit;

    ret = flb_http_server_init_with_options(&server, &options);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        ret = flb_http_server_start(&server);
#if defined(SO_REUSEPORT) && !defined(FLB_SYSTEM_WINDOWS)
        TEST_CHECK(ret == 0);

        if (ret == 0) {
            TEST_CHECK(context.init_calls == TEST_HTTP_SERVER_WORKERS);

            flb_http_server_destroy(&server);

            TEST_CHECK(context.exit_calls == TEST_HTTP_SERVER_WORKERS);
            TEST_CHECK(context.exit_thread_mismatches == 0);
            TEST_CHECK(context.idle_timeout_mismatches == 0);
            TEST_CHECK(context.managed_worker_mismatches == 0);
        }
        else {
            flb_http_server_destroy(&server);
        }
#else
        TEST_CHECK(ret != 0);
        flb_http_server_destroy(&server);
#endif
    }

    test_http_server_context_destroy(&context);
    flb_config_exit(config);
    test_http_server_network_cleanup();
}

void test_http_server_single_managed_worker_start()
{
    int port;
    int ret;
    struct flb_config *config;
    struct flb_net_setup net_setup;
    struct flb_http_server server;
    struct flb_http_server_options options;
    struct test_http_server_context context;

    ret = test_http_server_network_init();
    if (ret != 0) {
        return;
    }

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        test_http_server_network_cleanup();
        return;
    }

    test_http_server_context_init(&context);
    context.expected_idle_timeout = HTTP_SERVER_DEFAULT_IDLE_TIMEOUT;

    port = test_http_server_reserve_port();
    if (!TEST_CHECK(port > 0)) {
        test_http_server_context_destroy(&context);
        flb_config_exit(config);
        test_http_server_network_cleanup();
        return;
    }

    flb_net_setup_init(&net_setup);
    flb_http_server_options_init(&options);

    options.protocol_version = HTTP_PROTOCOL_VERSION_AUTODETECT;
    options.request_callback = test_http_server_request_handler;
    options.user_data = &context;
    options.address = (char *) TEST_HTTP_SERVER_HOST;
    options.port = port;
    options.networking_flags = FLB_IO_TCP;
    options.networking_setup = &net_setup;
    options.system_context = config;
    options.workers = 1;
    options.use_caller_event_loop = FLB_FALSE;
    options.cb_worker_init = test_http_server_worker_init;
    options.cb_worker_exit = test_http_server_worker_exit;

    ret = flb_http_server_init_with_options(&server, &options);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(server.reuse_port == FLB_FALSE);

        ret = flb_http_server_start(&server);
        TEST_CHECK(ret == 0);
        if (ret == 0) {
            TEST_CHECK(context.init_calls == 1);
            TEST_CHECK(context.idle_timeout_mismatches == 0);
            TEST_CHECK(context.managed_worker_mismatches == 0);
        }

        flb_http_server_destroy(&server);

        if (ret == 0) {
            TEST_CHECK(context.exit_calls == 1);
            TEST_CHECK(context.exit_thread_mismatches == 0);
        }
    }

    test_http_server_context_destroy(&context);
    flb_config_exit(config);
    test_http_server_network_cleanup();
}

void test_http_server_workers_reject_distinct_ephemeral_ports()
{
    int ret;
    struct flb_config *config;
    struct flb_net_setup net_setup;
    struct flb_http_server server;
    struct flb_http_server_options options;

    ret = test_http_server_network_init();
    if (ret != 0) {
        return;
    }

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        test_http_server_network_cleanup();
        return;
    }

    flb_net_setup_init(&net_setup);
    flb_http_server_options_init(&options);

    options.protocol_version = HTTP_PROTOCOL_VERSION_AUTODETECT;
    options.request_callback = test_http_server_request_handler;
    options.address = (char *) TEST_HTTP_SERVER_HOST;
    options.port = 0;
    options.networking_flags = FLB_IO_TCP;
    options.networking_setup = &net_setup;
    options.system_context = config;
    options.workers = 2;

    ret = flb_http_server_init_with_options(&server, &options);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        ret = flb_http_server_start(&server);
        TEST_CHECK(ret != 0);
        flb_http_server_destroy(&server);
    }

    flb_config_exit(config);
    test_http_server_network_cleanup();
}

void test_http_server_idle_timeout_applies_to_networking_setup()
{
    struct flb_config *config;
    struct flb_net_setup net_setup;
    struct flb_http_server server;
    struct flb_http_server_options options;
    int ret;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    flb_net_setup_init(&net_setup);
    flb_http_server_options_init(&options);

    options.protocol_version = HTTP_PROTOCOL_VERSION_AUTODETECT;
    options.request_callback = test_http_server_request_handler;
    options.address = (char *) TEST_HTTP_SERVER_HOST;
    options.port = 10003;
    options.networking_flags = FLB_IO_TCP;
    options.networking_setup = &net_setup;
    options.system_context = config;
    options.idle_timeout = 17;

    ret = flb_http_server_init_with_options(&server, &options);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        flb_config_exit(config);
        return;
    }

    TEST_CHECK(net_setup.io_timeout == 17);
    TEST_CHECK(server.idle_timeout == 17);

    flb_http_server_destroy(&server);
    flb_config_exit(config);
}

void test_http_server_explicit_network_timeout_is_preserved()
{
    struct flb_config *config;
    struct flb_net_setup net_setup;
    struct flb_http_server server;
    struct flb_http_server_options options;
    int ret;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    flb_net_setup_init(&net_setup);
    flb_http_server_options_init(&options);

    net_setup.io_timeout = 23;

    options.protocol_version = HTTP_PROTOCOL_VERSION_AUTODETECT;
    options.request_callback = test_http_server_request_handler;
    options.address = (char *) TEST_HTTP_SERVER_HOST;
    options.port = 10004;
    options.networking_flags = FLB_IO_TCP;
    options.networking_setup = &net_setup;
    options.system_context = config;
    options.idle_timeout = 17;

    ret = flb_http_server_init_with_options(&server, &options);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        flb_config_exit(config);
        return;
    }

    TEST_CHECK(net_setup.io_timeout == 23);
    TEST_CHECK(server.idle_timeout == 17);

    flb_http_server_destroy(&server);
    flb_config_exit(config);
}

void test_http_server_multi_worker_disabled_idle_timeout_is_preserved()
{
    int port;
    struct flb_config *config;
    struct flb_net_setup net_setup;
    struct flb_http_server server;
    struct flb_http_server_options options;
    struct test_http_server_context context;
    int ret;

    ret = test_http_server_network_init();
    if (ret != 0) {
        return;
    }

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        test_http_server_network_cleanup();
        return;
    }

    flb_net_setup_init(&net_setup);
    flb_http_server_options_init(&options);
    test_http_server_context_init(&context);
    context.expected_idle_timeout = 0;

    port = test_http_server_reserve_port();
    if (!TEST_CHECK(port > 0)) {
        test_http_server_context_destroy(&context);
        flb_config_exit(config);
        test_http_server_network_cleanup();
        return;
    }

    options.protocol_version = HTTP_PROTOCOL_VERSION_AUTODETECT;
    options.request_callback = test_http_server_request_handler;
    options.address = (char *) TEST_HTTP_SERVER_HOST;
    options.port = port;
    options.networking_flags = FLB_IO_TCP;
    options.networking_setup = &net_setup;
    options.system_context = config;
    options.workers = 2;
    options.idle_timeout = 0;
    options.user_data = &context;
    options.cb_worker_init = test_http_server_worker_init;
    options.cb_worker_exit = test_http_server_worker_exit;

    ret = flb_http_server_init_with_options(&server, &options);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        test_http_server_context_destroy(&context);
        flb_config_exit(config);
        test_http_server_network_cleanup();
        return;
    }

    TEST_CHECK(server.idle_timeout == 0);
    TEST_CHECK(net_setup.io_timeout == 0);

    ret = flb_http_server_start(&server);
#if defined(SO_REUSEPORT) && !defined(FLB_SYSTEM_WINDOWS)
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        flb_http_server_destroy(&server);
        flb_config_exit(config);
        test_http_server_network_cleanup();
        return;
    }

    TEST_CHECK(context.init_calls == TEST_HTTP_SERVER_WORKERS);
    TEST_CHECK(context.idle_timeout_mismatches == 0);
    TEST_CHECK(context.managed_worker_mismatches == 0);

    flb_http_server_destroy(&server);
    TEST_CHECK(context.exit_calls == TEST_HTTP_SERVER_WORKERS);
    TEST_CHECK(context.exit_thread_mismatches == 0);
#else
    TEST_CHECK(ret != 0);
    flb_http_server_destroy(&server);
#endif
    test_http_server_context_destroy(&context);
    flb_config_exit(config);
    test_http_server_network_cleanup();
}

static void test_http_server_detached_session_reaping(int managed_worker, size_t max_connections)
{
    int ret;
    int index;
    int port;
    flb_sockfd_t client_fds[2] = {FLB_INVALID_SOCKET, FLB_INVALID_SOCKET};
    struct flb_connection dropped_connection;
    flb_connection_drop_notification_callback drop_callback;
    struct flb_http_server_session *live_session;
    struct sockaddr_in address;
    struct flb_config *config;
    struct mk_event_loop *event_loop;
    struct flb_net_setup net_setup;
    struct flb_http_server server;
    struct flb_http_server_options options;
    struct flb_http_server_session *session;

    if (test_http_server_network_init() != 0) {
        return;
    }

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        test_http_server_network_cleanup();
        return;
    }

    event_loop = mk_event_loop_create(32);
    if (!TEST_CHECK(event_loop != NULL)) {
        flb_config_exit(config);
        test_http_server_network_cleanup();
        return;
    }
    flb_engine_evl_set(event_loop);
    flb_coro_thread_init();
    memset(&server, 0, sizeof(server));

    port = test_http_server_reserve_port();
    if (!TEST_CHECK(port > 0)) {
        goto cleanup;
    }

    flb_net_setup_init(&net_setup);
    flb_http_server_options_init(&options);
    options.protocol_version = HTTP_PROTOCOL_VERSION_11;
    options.address = (char *) TEST_HTTP_SERVER_HOST;
    options.port = port;
    options.networking_flags = FLB_IO_TCP;
    options.networking_setup = &net_setup;
    options.system_context = config;
    options.event_loop = event_loop;
    options.max_connections = max_connections;

    ret = flb_http_server_init_with_options(&server, &options);
    if (!TEST_CHECK(ret == 0)) {
        goto cleanup;
    }

    ret = flb_http_server_start(&server);
    if (!TEST_CHECK(ret == 0)) {
        flb_http_server_destroy(&server);
        goto cleanup;
    }
    TEST_CHECK(server.runtime == NULL);
    TEST_CHECK(server.managed_worker == FLB_FALSE);
    /* Exercise the accept policy used by each kind of event-loop owner. */
    server.managed_worker = managed_worker;

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    for (index = 0; index < 2; index++) {
        client_fds[index] = flb_net_socket_create(AF_INET, FLB_FALSE);
        if (!TEST_CHECK(client_fds[index] != FLB_INVALID_SOCKET)) {
            goto server_cleanup;
        }
        ret = connect(client_fds[index], (struct sockaddr *) &address, sizeof(address));
        if (!TEST_CHECK(ret == 0)) {
            goto server_cleanup;
        }

        /* Leave the second connection queued until after the drop notifications. */
        if (index == 0) {
            ret = server.listener_event.handler(&server);
            TEST_CHECK(ret == 0);
        }
    }
    if (!TEST_CHECK(cfl_list_size(&server.clients) == 1)) {
        goto server_cleanup;
    }
    live_session = cfl_list_entry_first(&server.clients, struct flb_http_server_session, _head);
    drop_callback = live_session->connection->drop_notification_callback;

    /* Deliver the same notification used after downstream callbacks unwind. */
    for (index = 0; index < 3; index++) {
        session = flb_http_server_session_create(HTTP_PROTOCOL_VERSION_11);
        if (!TEST_CHECK(session != NULL)) {
            goto server_cleanup;
        }
        memset(&dropped_connection, 0, sizeof(dropped_connection));
        dropped_connection.fd = FLB_INVALID_SOCKET;
        dropped_connection.user_data = session;
        dropped_connection.drop_notification_callback = drop_callback;
        session->parent = &server;
        session->connection = &dropped_connection;
        session->drop_pending = FLB_TRUE;
        session->connection_slot_reserved = FLB_TRUE;
        if (max_connections > 0) {
            cfl_atomic_store(server.connection_counter, index + 2);
        }
        cfl_list_add(&session->_head, &server.clients);
        drop_callback(&dropped_connection);
        TEST_CHECK(session->connection == NULL);
        TEST_CHECK(session->drop_pending == FLB_FALSE);
        TEST_CHECK(dropped_connection.user_data == NULL);
        TEST_CHECK(dropped_connection.drop_notification_callback == NULL);
        drop_callback(&dropped_connection);
        TEST_CHECK(cfl_list_size(&server.clients) == 1);
        TEST_CHECK(cfl_list_size(&server.detached_clients) == index + 1);
    }

    ret = server.listener_event.handler(&server);
    TEST_CHECK(ret == 0);
    TEST_CHECK(cfl_list_size(&server.clients) == 2);
    TEST_CHECK(live_session->connection != NULL);
    if (managed_worker == FLB_TRUE && max_connections == 0) {
        /* Uncapped workers leave detached sessions for maintenance or shutdown. */
        TEST_CHECK(cfl_list_size(&server.detached_clients) == 3);
        session = cfl_list_entry_first(&server.detached_clients,
                                       struct flb_http_server_session, _head);
        flb_http_server_session_destroy(session);
        TEST_CHECK(cfl_list_size(&server.detached_clients) == 2);
    }
    else {
        TEST_CHECK(cfl_list_size(&server.detached_clients) == 0);
    }
    if (max_connections > 0) {
        TEST_CHECK(cfl_atomic_load(server.connection_counter) == 2);
    }

server_cleanup:
    flb_http_server_destroy(&server);
    TEST_CHECK(cfl_list_size(&server.clients) == 0);
    TEST_CHECK(cfl_list_size(&server.detached_clients) == 0);
    TEST_CHECK(cfl_atomic_load(server.connection_counter) == 0);
    for (index = 0; index < 2; index++) {
        if (client_fds[index] != FLB_INVALID_SOCKET) {
            flb_socket_close(client_fds[index]);
        }
    }

cleanup:
    flb_engine_evl_set(NULL);
    mk_event_loop_destroy(event_loop);
    flb_config_exit(config);
    test_http_server_network_cleanup();
}

void test_http_server_accept_reaps_stale_sessions_without_limit()
{
    test_http_server_detached_session_reaping(FLB_FALSE, 0);
}

void test_http_server_accept_reaps_stale_sessions_with_limit()
{
    test_http_server_detached_session_reaping(FLB_FALSE, 4);
}

void test_http_server_managed_accept_defers_uncapped_reaping()
{
    test_http_server_detached_session_reaping(FLB_TRUE, 0);
}

void test_http_server_managed_accept_reclaims_connection_slots()
{
    test_http_server_detached_session_reaping(FLB_TRUE, 4);
}

void test_http_server_session_destroy_with_closed_connection()
{
    struct flb_connection connection;
    struct flb_http_server_session *session;

    memset(&connection, 0, sizeof(struct flb_connection));
    connection.fd = FLB_INVALID_SOCKET;

    session = flb_http_server_session_create(HTTP_PROTOCOL_VERSION_11);
    if (!TEST_CHECK(session != NULL)) {
        return;
    }

    session->connection = &connection;
    connection.user_data = session;

    flb_http_server_session_destroy(session);

    TEST_CHECK(connection.user_data == NULL);
}

void test_http_server_session_destroy_clears_drop_pending()
{
    struct flb_connection connection;
    struct flb_http_server_session *session;

    memset(&connection, 0, sizeof(struct flb_connection));
    connection.fd = FLB_INVALID_SOCKET;

    session = flb_http_server_session_create(HTTP_PROTOCOL_VERSION_11);
    if (!TEST_CHECK(session != NULL)) {
        return;
    }

    session->connection = &connection;
    session->drop_pending = FLB_TRUE;
    session->releasable = FLB_FALSE;
    connection.user_data = session;

    flb_http_server_session_destroy(session);

    TEST_CHECK(connection.user_data == NULL);
    TEST_CHECK(session->drop_pending == FLB_FALSE);

    flb_free(session);
}

void test_http_server_session_destroy_is_reentrant_safe()
{
    struct flb_connection connection;
    struct flb_http_server_session *session;

    memset(&connection, 0, sizeof(struct flb_connection));
    connection.fd = FLB_INVALID_SOCKET;

    session = flb_http_server_session_create(HTTP_PROTOCOL_VERSION_11);
    if (!TEST_CHECK(session != NULL)) {
        return;
    }

    session->connection = &connection;
    session->releasable = FLB_FALSE;
    session->destroying = FLB_TRUE;
    connection.user_data = session;

    flb_http_server_session_destroy(session);

    TEST_CHECK(session->connection == &connection);
    TEST_CHECK(connection.user_data == session);

    session->destroying = FLB_FALSE;
    flb_http_server_session_destroy(session);

    TEST_CHECK(connection.user_data == NULL);
    TEST_CHECK(session->connection == NULL);

    flb_free(session);
}

static void prepare_hs_pack_metrics_payload(msgpack_sbuffer *sbuf, int value)
{
    msgpack_packer pck;

    msgpack_sbuffer_init(sbuf);
    msgpack_packer_init(&pck, sbuf, msgpack_sbuffer_write);
    msgpack_pack_map(&pck, 1);
    msgpack_pack_str(&pck, 5);
    msgpack_pack_str_body(&pck, "value", 5);
    msgpack_pack_int(&pck, value);
}

void test_http_server_hs_buf_push_during_read_keeps_payload()
{
    int ret;
    struct flb_config *config;
    struct flb_hs *hs;
    msgpack_sbuffer sbuf;

    config = flb_config_init();
    if (!TEST_CHECK(config != NULL)) {
        return;
    }

    hs = flb_hs_create(TEST_HTTP_SERVER_HOST, "2020", config);
    if (!TEST_CHECK(hs != NULL)) {
        flb_config_exit(config);
        return;
    }

    prepare_hs_pack_metrics_payload(&sbuf, 1);
    ret = flb_hs_push_pipeline_metrics(hs, sbuf.data, sbuf.size);
    msgpack_sbuffer_destroy(&sbuf);
    TEST_CHECK(ret == 0);

    /* a request is reading the payload while the next push arrives */
    ret = flb_hs_buf_acquire(&hs->metrics, FLB_TRUE, FLB_TRUE);
    TEST_CHECK(ret == 0);

    prepare_hs_pack_metrics_payload(&sbuf, 2);
    flb_hs_push_pipeline_metrics(hs, sbuf.data, sbuf.size);
    msgpack_sbuffer_destroy(&sbuf);

    flb_hs_buf_release(&hs->metrics, NULL);

    /* the previous payload must still be served after the reader is done */
    ret = flb_hs_buf_acquire(&hs->metrics, FLB_TRUE, FLB_TRUE);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(hs->metrics.data != NULL &&
                   strstr(hs->metrics.data, "\"value\":1") != NULL);
        flb_hs_buf_release(&hs->metrics, NULL);
    }

    /* with no readers left the next push replaces it */
    prepare_hs_pack_metrics_payload(&sbuf, 3);
    ret = flb_hs_push_pipeline_metrics(hs, sbuf.data, sbuf.size);
    msgpack_sbuffer_destroy(&sbuf);
    TEST_CHECK(ret == 0);
    TEST_CHECK(hs->metrics.data != NULL &&
               strstr(hs->metrics.data, "\"value\":3") != NULL);

    flb_hs_destroy(hs);
    flb_config_exit(config);
}

static int count_http1_authorizations(struct flb_http_request *request,
                                      struct flb_http_response *response)
{
    struct flb_http_server_session *session;
    int *calls;

    session = request->stream->parent;
    calls = request->stream->user_data;
    (*calls)++;
    TEST_CHECK(session->http1.inner_parser.chunk_total_size_received == 0);
    TEST_CHECK(request->body == NULL);
    TEST_CHECK(strcmp(request->path, "/logs") == 0);
    TEST_CHECK(strcmp(flb_http_request_get_header(request, "authorization"), "test") == 0);
    return 0;
}

void test_http1_coalesced_chunked_body(void)
{
    struct flb_http_server server;
    struct flb_http_server_options options;
    struct flb_http_server_session *session;
    struct flb_connection connection;
    unsigned char request[] = "POST /logs HTTP/1.1\r\nHost: local\r\nAuthorization: test\r\n"
                              "Transfer-Encoding: chunked\r\n\r\n"
                              "3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
    int calls = 0;

    memset(&connection, 0, sizeof(connection));
    connection.fd = FLB_INVALID_SOCKET;
    flb_http_server_options_init(&options);
    options.authorization_callback = count_http1_authorizations;
    options.user_data = &calls;
    TEST_ASSERT(flb_http_server_init_with_options(&server, &options) == 0);
    session = flb_http_server_session_create(HTTP_PROTOCOL_VERSION_AUTODETECT);
    TEST_ASSERT(session != NULL);
    session->parent = &server;
    session->connection = &connection;

    /* Force both chunks into the same read as the headers. */
    TEST_ASSERT(flb_http_server_session_ingest(session, request, sizeof(request) - 1) == 0);
    TEST_CHECK(calls == 1);
    TEST_CHECK(!cfl_list_is_empty(&session->request_queue));
    TEST_ASSERT(session->http1.stream.request.body != NULL);
    TEST_CHECK(strcmp(session->http1.stream.request.body, "abcde") == 0);
    flb_http_server_session_destroy(session);
}

void test_http1_body_ownership(void)
{
    struct flb_http_server server;
    struct flb_http_server_options options;
    struct flb_http_server_session *session;
    struct flb_connection connection;
    unsigned char *headers[] = {
        (unsigned char *) "POST /logs HTTP/1.1\r\nHost: local\r\nAuthorization: test\r\n"
                          "Content-Length: 16384\r\n\r\n",
        (unsigned char *) "POST /logs HTTP/1.1\r\nHost: local\r\nAuthorization: test\r\n"
                          "Transfer-Encoding: chunked\r\n\r\n"
    };
    unsigned char payload[16384];
    unsigned char suffix[] = "\r\nGET /next";
    unsigned char final[32];
    cfl_sds_t buffer;
    size_t length;
    int chunked;
    int calls;

    memset(&connection, 0, sizeof(connection));
    connection.fd = FLB_INVALID_SOCKET;
    flb_http_server_options_init(&options);
    options.authorization_callback = count_http1_authorizations;
    options.user_data = &calls;
    TEST_ASSERT(flb_http_server_init_with_options(&server, &options) == 0);
    TEST_CHECK(server.http1_buffer_limit == HTTP_SERVER_DEFAULT_HTTP1_BUFFER_LIMIT);
    memset(payload, 'a', sizeof(payload) / 2);
    memset(payload + sizeof(payload) / 2, 'b', sizeof(payload) / 2);

    for (chunked = 0; chunked <= 1; chunked++) {
        calls = 0;
        session = flb_http_server_session_create(HTTP_PROTOCOL_VERSION_AUTODETECT);
        TEST_ASSERT(session != NULL);
        session->parent = &server;
        session->connection = &connection;
        length = strlen((char *) headers[chunked]);
        TEST_ASSERT(flb_http_server_session_ingest(session, headers[chunked], length) == 0);
        TEST_CHECK(calls == 1);
        TEST_CHECK(cfl_list_is_empty(&session->request_queue));

        if (chunked) {
            TEST_ASSERT(flb_http_server_session_ingest(session, (unsigned char *) "2000\r\n", 6) == 0);
        }
        TEST_ASSERT(flb_http_server_session_ingest(session, payload, 8192) == 0);
        if (chunked) {
            TEST_ASSERT(flb_http_server_session_ingest(session, (unsigned char *) "\r\n2000\r\n", 8) == 0);
        }
        TEST_ASSERT(flb_http_server_session_ingest(session, payload + 8192, 8191) == 0);
        TEST_CHECK(cfl_list_is_empty(&session->request_queue));

        /* Leave capacity for the final fragment so we can assert ownership. */
        buffer = cfl_sds_increase(session->incoming_data, sizeof(final));
        TEST_ASSERT(buffer != NULL);
        session->incoming_data = buffer;
        length = snprintf((char *) final, sizeof(final), "b%s%s",
                          chunked ? "\r\n0\r\n\r\n" : "", suffix);
        TEST_ASSERT(flb_http_server_session_ingest(session, final, length) == 0);
        TEST_CHECK(calls == 1);
        TEST_CHECK(!cfl_list_is_empty(&session->request_queue));
        TEST_CHECK(session->http1.stream.request.body == buffer);
        TEST_CHECK(cfl_sds_len(buffer) == sizeof(payload));
        TEST_CHECK(memcmp(buffer, payload, sizeof(payload)) == 0);
        TEST_CHECK(cfl_sds_alloc(session->incoming_data) == HTTP_SERVER_INITIAL_BUFFER_SIZE);
        TEST_CHECK(strcmp(session->incoming_data, "GET /next") == 0);
        TEST_CHECK(server.http1_buffered_bytes >= sizeof(payload));
        flb_http_server_session_destroy(session);
        TEST_CHECK(server.http1_buffered_bytes == 0);
    }
}

void test_http1_buffer_limit(void)
{
    struct flb_http_server server;
    struct flb_http_server_options options;
    struct flb_http_server_session *session;
    unsigned char partial[] = "POST / HTTP/1.1\r\nHost: local\r\nContent-Length: 3\r\n\r\na";
    size_t length;

    length = sizeof(partial) - 1;
    flb_http_server_options_init(&options);
    options.http1_buffer_limit = length;
    TEST_ASSERT(flb_http_server_init_with_options(&server, &options) == 0);
    session = flb_http_server_session_create(HTTP_PROTOCOL_VERSION_AUTODETECT);
    TEST_ASSERT(session != NULL);
    session->parent = &server;
    TEST_ASSERT(flb_http_server_session_ingest(session, partial, 2) == 0);
    TEST_ASSERT(flb_http_server_session_ingest(session, partial + 2, length - 2) == 0);
    TEST_CHECK(server.http1_buffered_bytes == length);
    TEST_CHECK(flb_http_server_session_ingest(session, partial, 1) ==
               HTTP_SERVER_BUFFER_BUDGET_EXCEEDED);
    TEST_CHECK(cfl_sds_len(session->incoming_data) == length);
    flb_http_server_session_destroy(session);
    TEST_CHECK(server.http1_buffered_bytes == 0);
}

void test_http1_header_limit_binary_units(void)
{
    struct flb_config config;
    struct flb_input_instance input;
    struct flb_http_server_config server_config;
    struct flb_http_server_options options;
    struct {
        char *value;
        size_t expected;
    } cases[] = {
        {"32KiB", 32768},
        {"64KiB", 65536},
        {"64kib", 65536},
        {"1.5KiB", 1536},
        {"1MiB", 1024 * 1024},
        {"1GiB", 1024 * 1024 * 1024},
        {"65536", 65536},
        {"0", 32768}
    };
    char *invalid_values[] = {
        "invalid", "-1", "bogus123", "64KiB5", "32KiBgarbage", "64 KiB", "",
        "NaN", "Infinity", "1e999", "9223372036854775808"
    };
    size_t index;
    int result;

    memset(&config, 0, sizeof(config));
    memset(&input, 0, sizeof(input));
    mk_list_init(&input.net_properties);
    mk_list_init(&input.http_server_properties);
    flb_http_server_config_init(&server_config);
    input.config = &config;
    input.http_server_config = &server_config;

    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
        server_config.http1_max_header_size = cases[index].value;
        result = flb_input_http_server_options_init(&options, &input, 0, NULL, NULL);
        TEST_CHECK(result == 0);
        TEST_CHECK(options.http1_max_header_size == cases[index].expected);
    }

    for (index = 0; index < sizeof(invalid_values) / sizeof(invalid_values[0]); index++) {
        server_config.http1_max_header_size = invalid_values[index];
        TEST_CHECK_(flb_input_http_server_options_init(&options, &input, 0, NULL, NULL) == -1,
                    "accepted invalid header limit: %s", invalid_values[index]);
    }
}

void test_http1_rejects_invalid_partial_request_line(void)
{
    struct flb_http_server server;
    struct flb_http_server_session *session;
    struct {
        char *data;
        int expected;
    } cases[] = {
        {"ABCDEFGHIJK", HTTP_SERVER_SUCCESS},
        {"ABCDEFGHIJKL", HTTP_SERVER_PROVIDER_ERROR},
        {"GET\r", HTTP_SERVER_PROVIDER_ERROR},
        {"GET\n", HTTP_SERVER_PROVIDER_ERROR},
        {"GET /bad\r", HTTP_SERVER_PROVIDER_ERROR},
        {"GET /bad\n", HTTP_SERVER_PROVIDER_ERROR},
        {"GET /query?q=x\n", HTTP_SERVER_PROVIDER_ERROR},
        {"GET /good", HTTP_SERVER_SUCCESS},
        {"GET /good HTTP/1", HTTP_SERVER_SUCCESS},
        {"GET /good HTTP/1.", HTTP_SERVER_SUCCESS},
        {"GET /good HTTP/1.0\r\n", HTTP_SERVER_SUCCESS},
        {"GET /good X", HTTP_SERVER_SUCCESS},
        {"GET /good XXXXXX", HTTP_SERVER_SUCCESS},
        {"GET /good XXXXXXX", HTTP_SERVER_PROVIDER_ERROR},
        {"GET /good http/1.", HTTP_SERVER_PROVIDER_ERROR},
        {"GET /good HTTP/2.", HTTP_SERVER_PROVIDER_ERROR},
        {"GET /query?q=x HTTP/2.", HTTP_SERVER_PROVIDER_ERROR},
        {"GET /good HTTP/1.1\r\n", HTTP_SERVER_SUCCESS},
        {"GET /good HTTP/1.1\r\nHost: localhost\r\n", HTTP_SERVER_SUCCESS}
    };
    size_t index;
    size_t offset;
    size_t length;
    int fragmented;
    int result;

    memset(&server, 0, sizeof(server));
    server.buffer_max_size = HTTP_SERVER_MAXIMUM_BUFFER_SIZE;
    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
        length = strlen(cases[index].data);
        for (fragmented = 0; fragmented <= 1; fragmented++) {
            session = flb_http_server_session_create(HTTP_PROTOCOL_VERSION_11);
            if (!TEST_CHECK(session != NULL)) {
                return;
            }
            session->parent = &server;
            for (offset = 0; offset < length; offset += fragmented ? 1 : length) {
                result = flb_http_server_session_ingest(session,
                             (unsigned char *) cases[index].data + offset,
                             fragmented ? 1 : length);
                if (fragmented && offset + 1 < length) {
                    TEST_CHECK(result == HTTP_SERVER_SUCCESS);
                }
            }
            TEST_CHECK_(result == cases[index].expected, "request line: %s", cases[index].data);
            if (result == HTTP_SERVER_PROVIDER_ERROR) {
                TEST_CHECK(session->http1.stream.status == HTTP_STREAM_STATUS_ERROR);
            }
            flb_http_server_session_destroy(session);
        }
    }
}

/*
 * An empty line inside the method must not be taken as the end of the header
 * block: the rest of the request line would reach the parser unbounded.
 */
void test_http1_rejects_line_break_in_method(void)
{
    struct flb_http_server server;
    struct flb_http_server_session *session;
    const char *prefix = "X\r\n\r\nGET /?";
    unsigned char *request;
    size_t fragments[] = {1, 1024, 64 * 1024};
    size_t index;
    size_t offset;
    size_t length;
    size_t size;
    int result;

    size = 64 * 1024;
    request = flb_malloc(size);
    if (!TEST_CHECK(request != NULL)) {
        return;
    }
    memset(request, 'a', size);
    memcpy(request, prefix, strlen(prefix));

    memset(&server, 0, sizeof(server));
    server.buffer_max_size = HTTP_SERVER_MAXIMUM_BUFFER_SIZE;

    for (index = 0; index < sizeof(fragments) / sizeof(fragments[0]); index++) {
        session = flb_http_server_session_create(HTTP_PROTOCOL_VERSION_11);
        if (!TEST_CHECK(session != NULL)) {
            flb_free(request);
            return;
        }
        session->parent = &server;

        result = HTTP_SERVER_SUCCESS;
        for (offset = 0; offset < size && result == HTTP_SERVER_SUCCESS; offset += length) {
            length = fragments[index];
            if (length > size - offset) {
                length = size - offset;
            }
            result = flb_http_server_session_ingest(session, request + offset, length);
        }

        TEST_CHECK_(result == HTTP_SERVER_PROVIDER_ERROR, "fragment size: %zu", fragments[index]);
        /* the line break is within the first fragment for every size */
        TEST_CHECK(offset == fragments[index] * (fragments[index] == 1 ? 2 : 1));
        TEST_CHECK(session->http1.headers_complete == FLB_FALSE);
        TEST_CHECK(session->http1.stream.status == HTTP_STREAM_STATUS_ERROR);
        flb_http_server_session_destroy(session);
    }

    flb_free(request);
}

/* Exercise every delimiter split and SDS growth without timing assertions. */
static void check_http1_fragmented_header_limit(size_t header_limit)
{
    struct flb_http_server server;
    struct flb_http_server_session *session;
    unsigned char *request;
    const char *prefix = "GET /health HTTP/1.1\r\nHost: localhost\r\nX-Pad: ";
    size_t fragments[] = {1, 1024, header_limit};
    size_t index;
    size_t offset;
    size_t length;
    int result;
    int over;

    memset(&server, 0, sizeof(server));
    server.buffer_max_size = 64 * 1024 * 1024;
    server.http1_max_header_size = header_limit;
    request = flb_malloc(header_limit + 1);
    if (!TEST_CHECK(request != NULL)) {
        return;
    }

    for (over = 0; over <= 1; over++) {
        memset(request, 'a', header_limit + 1);
        memcpy(request, prefix, strlen(prefix));
        memcpy(request + header_limit - 4 + over, "\r\n\r\n", 4);

        for (index = 0; index < sizeof(fragments) / sizeof(fragments[0]); index++) {
            session = flb_http_server_session_create(HTTP_PROTOCOL_VERSION_11);
            if (!TEST_CHECK(session != NULL)) {
                flb_free(request);
                return;
            }
            session->parent = &server;

            for (offset = 0; offset < header_limit; offset += length) {
                length = fragments[index];
                if (length > header_limit - offset) {
                    length = header_limit - offset;
                }
                result = flb_http_server_session_ingest(session, request + offset, length);
                if (offset + length < header_limit) {
                    TEST_CHECK(result == HTTP_SERVER_SUCCESS);
                    TEST_CHECK(session->http1.header_scan_offset == offset + length);
                    TEST_CHECK(session->http1.headers_complete == FLB_FALSE);
                    TEST_CHECK(cfl_list_is_empty(&session->request_queue));
                }
            }

            if (over) {
                TEST_CHECK(result == HTTP_SERVER_PROVIDER_ERROR);
                TEST_CHECK(session->http1.stream.status == HTTP_STREAM_STATUS_ERROR);
            }
            else {
                TEST_CHECK(result == HTTP_SERVER_SUCCESS);
                TEST_CHECK(session->http1.stream.status == HTTP_STREAM_STATUS_READY);
                TEST_CHECK(session->http1.header_scan_offset == 0);
                TEST_CHECK(session->http1.headers_complete == FLB_FALSE);
            }
            flb_http_server_session_destroy(session);
        }
    }
    flb_free(request);
}

void test_http1_fragmented_header_limit(void)
{
    check_http1_fragmented_header_limit(HTTP_SERVER_DEFAULT_HTTP1_MAX_HEADER_SIZE);
    check_http1_fragmented_header_limit(64 * 1024);
    check_http1_fragmented_header_limit(8 * 1024);
}

static void test_http_body_inflation_budget(void)
{
    struct flb_http_request request = {0};
    struct flb_http_response response = {0};
    struct flb_http_stream stream = {0};
    struct flb_http_server_session session = {0};
    const char *encodings[] = {"gzip", "zstd", "snappy"};
    char original[32769];
    char *compressed;
    cfl_sds_t saved;
    size_t compressed_size;
    size_t budget;
    int index;
    int result;

    session.version = HTTP_PROTOCOL_VERSION_11;
    stream.role = HTTP_STREAM_ROLE_SERVER;
    stream.parent = &session;
    memset(original, 'x', sizeof(original));
    for (index = 0; index < 3; index++) {
        if (index == 0) {
            result = flb_gzip_compress(original, sizeof(original),
                                       (void **) &compressed, &compressed_size);
        }
        else if (index == 1) {
            result = flb_zstd_compress(original, sizeof(original),
                                       (void **) &compressed, &compressed_size);
        }
        else {
            result = flb_snappy_compress(original, sizeof(original),
                                         &compressed, &compressed_size);
        }
        TEST_ASSERT(result == 0);
        for (budget = sizeof(original) - 1; budget <= sizeof(original) + 1; budget++) {
            TEST_ASSERT(flb_http_request_init(&request) == 0);
            request.body = cfl_sds_create_len(compressed, compressed_size);
            saved = request.body;
            request.content_length = compressed_size;
            flb_http_request_set_header(&request, "Content-Encoding", 0, encodings[index], 0);
            result = flb_http_request_uncompress_body(&request, budget);
            if (budget < sizeof(original)) {
                TEST_CHECK(result == FLB_DECOMPRESSOR_LIMIT_EXCEEDED);
                TEST_CHECK(request.body == saved);
                TEST_CHECK(request.content_length == compressed_size);
                TEST_CHECK(flb_http_request_get_header(&request, "Content-Encoding") != NULL);
            }
            else {
                TEST_CHECK(result == 0);
                TEST_CHECK(request.content_length == sizeof(original));
                TEST_CHECK(cfl_sds_len(request.body) == sizeof(original));
                TEST_CHECK(memcmp(request.body, original, sizeof(original)) == 0);
                TEST_CHECK(flb_http_request_get_header(&request, "Content-Encoding") == NULL);
            }
            flb_http_request_destroy(&request);
        }
        TEST_ASSERT(flb_http_response_init(&response) == 0);
        response.stream = &stream;
        response.body = cfl_sds_create_len(compressed, compressed_size);
        flb_http_response_set_header(&response, "Content-Encoding", 0, encodings[index], 0);
        TEST_CHECK(flb_http_response_uncompress_body(&response, 0) ==
                   FLB_DECOMPRESSOR_LIMIT_EXCEEDED);
        TEST_CHECK(flb_http_response_uncompress_body(&response, sizeof(original)) == 0);
        TEST_CHECK(cfl_sds_len(response.body) == sizeof(original));
        flb_http_response_destroy(&response);
        flb_free(compressed);
    }

    TEST_ASSERT(flb_http_request_init(&request) == 0);
    request.body = cfl_sds_create("broken");
    flb_http_request_set_header(&request, "Content-Encoding", 0, "gzip", 0);
    TEST_CHECK(flb_http_request_uncompress_body(&request, 1024) < 0);
    TEST_CHECK(strcmp(request.body, "broken") == 0);
    flb_http_request_destroy(&request);
}

static void test_http_body_inflation_limit(void)
{
    struct flb_http_request request;
    char input[32768];
    char *encoded;
    char *encodings[] = {"gzip", "zstd", "snappy"};
    size_t encoded_size;
    size_t limits[] = {sizeof(input) - 1, sizeof(input), sizeof(input) + 1};
    size_t i;
    size_t j;
    int ret;

    memset(input, 'a', sizeof(input));
    for (i = 0; i < 3; i++) {
        encoded = NULL;
        if (i == 0) {
            ret = flb_gzip_compress(input, sizeof(input), (void **) &encoded, &encoded_size);
        }
        else if (i == 1) {
            ret = flb_zstd_compress(input, sizeof(input), (void **) &encoded, &encoded_size);
        }
        else {
            ret = flb_snappy_compress(input, sizeof(input), &encoded, &encoded_size);
        }
        TEST_ASSERT(ret == 0);
        for (j = 0; j < 3; j++) {
            memset(&request, 0, sizeof(request));
            TEST_ASSERT(flb_http_request_init(&request) == 0);
            request.body = cfl_sds_create_len(encoded, encoded_size);
            TEST_ASSERT(request.body != NULL);
            TEST_ASSERT(flb_http_request_set_header(&request, "Content-Encoding", 0,
                                                    encodings[i], 0) == 0);
            ret = flb_http_request_uncompress_body(&request, limits[j]);
            if (j == 0) {
                TEST_CHECK(ret == FLB_DECOMPRESSOR_LIMIT_EXCEEDED);
                TEST_CHECK(cfl_sds_len(request.body) == encoded_size);
                TEST_CHECK(memcmp(request.body, encoded, encoded_size) == 0);
            }
            else {
                TEST_CHECK(ret == 0);
                TEST_CHECK(request.content_length == sizeof(input));
                TEST_CHECK(cfl_sds_len(request.body) == sizeof(input));
                TEST_CHECK(memcmp(request.body, input, sizeof(input)) == 0);
                TEST_CHECK(flb_http_request_get_header(&request, "Content-Encoding") == NULL);
            }
            flb_http_request_destroy(&request);
        }
        /* A failed decoder must not dispatch the original compressed body. */
        memset(&request, 0, sizeof(request));
        TEST_ASSERT(flb_http_request_init(&request) == 0);
        request.body = cfl_sds_create_len(encoded, encoded_size / 2);
        flb_http_request_set_header(&request, "Content-Encoding", 0, encodings[i], 0);
        TEST_CHECK(flb_http_request_uncompress_body(&request, sizeof(input)) != 0);
        flb_http_request_destroy(&request);
        flb_free(encoded);
    }
}

static void test_http_request_compression_roundtrip(void)
{
    struct flb_http_request request;
    char *encodings[] = {"gzip", "zstd"};
    unsigned char payload[4096];
    size_t index;

    memset(payload, 'x', sizeof(payload));
    for (index = 0; index < sizeof(encodings) / sizeof(encodings[0]); index++) {
        memset(&request, 0, sizeof(request));
        TEST_ASSERT(flb_http_request_init(&request) == 0);
        request.body = cfl_sds_create_len((char *) payload, sizeof(payload));
        TEST_ASSERT(request.body != NULL);
        TEST_ASSERT(flb_http_request_compress_body(&request, encodings[index]) == 0);
        TEST_CHECK(flb_http_request_uncompress_body(&request, sizeof(payload)) == 0);
        TEST_CHECK(cfl_sds_len(request.body) == sizeof(payload));
        TEST_CHECK(memcmp(request.body, payload, sizeof(payload)) == 0);
        TEST_CHECK(request.content_length == sizeof(payload));
        TEST_CHECK(flb_http_request_get_header(&request, "Content-Encoding") == NULL);
        flb_http_request_destroy(&request);
    }
}

static void test_http_response_set_body_resets_read_offset(void)
{
    int ret;
    struct flb_http_response response;

    memset(&response, 0, sizeof(response));
    TEST_ASSERT(flb_http_response_init(&response) == 0);

    ret = flb_http_response_set_body(&response, (unsigned char *) "first body", 10);
    TEST_ASSERT(ret == 0);
    TEST_CHECK(response.body_read_offset == 0);

    /* the first body was fully consumed before being replaced */
    response.body_read_offset = cfl_sds_len(response.body);

    ret = flb_http_response_set_body(&response, (unsigned char *) "next", 4);
    TEST_ASSERT(ret == 0);
    TEST_CHECK(cfl_sds_len(response.body) == 4);
    TEST_CHECK(response.body_read_offset == 0);

    flb_http_response_destroy(&response);
}

static void test_http_response_append_to_body_keeps_read_offset(void)
{
    int ret;
    struct flb_http_response response;

    memset(&response, 0, sizeof(response));
    TEST_ASSERT(flb_http_response_init(&response) == 0);

    /* a receiver counts the fragment before appending it to an empty body */
    response.body_read_offset = 5;

    ret = flb_http_response_append_to_body(&response, (unsigned char *) "first", 5);
    TEST_ASSERT(ret == 0);
    TEST_CHECK(cfl_sds_len(response.body) == 5);
    TEST_CHECK(response.body_read_offset == 5);

    response.body_read_offset += 6;

    ret = flb_http_response_append_to_body(&response, (unsigned char *) "second", 6);
    TEST_ASSERT(ret == 0);
    TEST_CHECK(cfl_sds_len(response.body) == 11);
    TEST_CHECK(response.body_read_offset == 11);

    flb_http_response_destroy(&response);
}

/* Pack the metrics layout read by the health check for one output */
static void health_metrics_pack(msgpack_sbuffer *sbuf, uint64_t errors,
                                uint64_t retries_failed)
{
    msgpack_packer pck;

    msgpack_sbuffer_init(sbuf);
    msgpack_packer_init(&pck, sbuf, msgpack_sbuffer_write);

    msgpack_pack_map(&pck, 1);
    msgpack_pack_str(&pck, 6);
    msgpack_pack_str_body(&pck, "output", 6);

    msgpack_pack_map(&pck, 1);
    msgpack_pack_str(&pck, 6);
    msgpack_pack_str_body(&pck, "null.0", 6);

    msgpack_pack_map(&pck, 2);
    msgpack_pack_str(&pck, 6);
    msgpack_pack_str_body(&pck, "errors", 6);
    msgpack_pack_uint64(&pck, errors);
    msgpack_pack_str(&pck, 14);
    msgpack_pack_str_body(&pck, "retries_failed", 14);
    msgpack_pack_uint64(&pck, retries_failed);
}

/* Error counts above INT_MAX must not wrap and report a healthy state */
void test_health_counters_above_int_max()
{
    int ret;
    uint64_t errors;
    msgpack_sbuffer sbuf;
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_hs_hc_buf *buf;
    struct flb_hs hs;
    struct flb_hs_health_state state;

    memset(&hs, 0, sizeof(hs));
    mk_list_init(&hs.health_metrics);
    pthread_mutex_init(&hs.health_metrics_lock, NULL);
    hs.health_counter.error_limit = 5;
    hs.health_counter.retry_failure_limit = 5;
    hs.health_counter.period_limit = 60;

    health_metrics_pack(&sbuf, 0, 0);
    ret = flb_hs_push_health_metrics(&hs, sbuf.data, sbuf.size);
    msgpack_sbuffer_destroy(&sbuf);
    TEST_CHECK(ret == 0);

    errors = (uint64_t) INT32_MAX + 2;
    health_metrics_pack(&sbuf, errors, 0);
    ret = flb_hs_push_health_metrics(&hs, sbuf.data, sbuf.size);
    msgpack_sbuffer_destroy(&sbuf);
    TEST_CHECK(ret == 0);

    ret = flb_hs_health_state_get(&hs, &state);
    TEST_CHECK(ret == 0);
    if (!TEST_CHECK(state.healthy == FLB_FALSE)) {
        TEST_MSG("%llu errors in the period reported as healthy",
                 (unsigned long long) errors);
    }
    TEST_CHECK(state.errors == errors);
    TEST_CHECK(state.retries_failed == 0);

    mk_list_foreach_safe(head, tmp, &hs.health_metrics) {
        buf = mk_list_entry(head, struct flb_hs_hc_buf, _head);
        mk_list_del(&buf->_head);
        flb_free(buf);
    }
    pthread_mutex_destroy(&hs.health_metrics_lock);
}

TEST_LIST = {
    { "health_counters_above_int_max", test_health_counters_above_int_max },
    { "http_response_set_body_resets_read_offset",
      test_http_response_set_body_resets_read_offset },
    { "http_response_append_to_body_keeps_read_offset",
      test_http_response_append_to_body_keeps_read_offset },
    { "http_request_compression_roundtrip", test_http_request_compression_roundtrip },
    { "http_server_rejects_invalid_decoded_body_limit",
      test_http_server_rejects_invalid_decoded_body_limit },
    { "http_server_input_decoded_body_limit",
      test_http_server_input_decoded_body_limit },
    { "http_body_inflation_limit", test_http_body_inflation_limit },
    { "http_body_inflation_budget", test_http_body_inflation_budget },
    { "http1_rejects_invalid_partial_request_line", test_http1_rejects_invalid_partial_request_line },
    { "http1_coalesced_chunked_body", test_http1_coalesced_chunked_body },
    { "http1_body_ownership", test_http1_body_ownership },
    { "http1_buffer_limit", test_http1_buffer_limit },
    { "http1_header_limit_binary_units", test_http1_header_limit_binary_units },
    { "http1_rejects_line_break_in_method", test_http1_rejects_line_break_in_method },
    { "http1_fragmented_header_limit", test_http1_fragmented_header_limit },
    { "http_server_accept_reaps_stale_sessions_with_limit",
      test_http_server_accept_reaps_stale_sessions_with_limit },
    { "http_server_managed_accept_defers_uncapped_reaping",
      test_http_server_managed_accept_defers_uncapped_reaping },
    { "http_server_managed_accept_reclaims_connection_slots",
      test_http_server_managed_accept_reclaims_connection_slots },
    { "http_server_accept_reaps_stale_sessions_without_limit",
      test_http_server_accept_reaps_stale_sessions_without_limit },
    { "http_server_options_defaults", test_http_server_options_defaults },
    { "http_server_options_multi_worker_magic", test_http_server_options_multi_worker_magic },
    { "http_server_managed_worker_contract", test_http_server_managed_worker_contract },
    { "http_server_worker_exit_runs_on_worker_thread",
      test_http_server_worker_exit_runs_on_worker_thread },
    { "http_server_single_managed_worker_start",
      test_http_server_single_managed_worker_start },
    { "http_server_workers_reject_distinct_ephemeral_ports",
      test_http_server_workers_reject_distinct_ephemeral_ports },
    { "http_server_idle_timeout_applies_to_networking_setup",
      test_http_server_idle_timeout_applies_to_networking_setup },
    { "http_server_explicit_network_timeout_is_preserved",
      test_http_server_explicit_network_timeout_is_preserved },
    { "http_server_multi_worker_disabled_idle_timeout_is_preserved",
      test_http_server_multi_worker_disabled_idle_timeout_is_preserved },
    { "http_server_session_destroy_with_closed_connection",
      test_http_server_session_destroy_with_closed_connection },
    { "http_server_session_destroy_clears_drop_pending",
      test_http_server_session_destroy_clears_drop_pending },
    { "http_server_session_destroy_is_reentrant_safe",
      test_http_server_session_destroy_is_reentrant_safe },
    { "http_server_hs_buf_push_during_read_keeps_payload",
      test_http_server_hs_buf_push_during_read_keeps_payload },
    { 0 }
};
