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
#include <fluent-bit.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_downstream.h>
#ifdef FLB_HAVE_SQLDB
#include <fluent-bit/flb_sqldb.h>
#endif
#include <monkey/mk_core.h>
#include <monkey/mk_lib.h>

#ifndef _WIN32
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#endif
#include <fluent-bit/flb_socket.h>

#include "flb_tests_runtime.h"
#include "../include/flb_tests_tmpdir.h"

#define JSON_CONTENT_TYPE "application/json"

#define KUBE_API_HOST "127.0.0.1"
#define KUBE_API_PORT 8449

#define V1_EVENTS   "/v1/api/events"
#define IN_KUBERNETES_EVENTS_DATA_PATH FLB_TESTS_DATA_PATH "/data/in_kubernetes_events"
#define KUBE_TOKEN_FILE FLB_TESTS_DATA_PATH "/data/in_kubernetes_events/token"

struct test_ctx {
    flb_ctx_t *flb;    /* Fluent Bit library context */
    int i_ffd;         /* Input fd  */
    int f_ffd;         /* Filter fd (unused) */
    int o_ffd;         /* Output fd */

};

struct test_k8s_server_ctx {
    mk_ctx_t *ctx;             /* Monkey HTTP Context */
    int vid;                   /* Virtual Host ID     */
    int mq_id;                 /* Message Queue ID    */
    struct mk_event_loop  *evl;
    char json_input_file[1024];
    char json_input_file_to_stream[1024];
    int chunk_size;            /* send messages in http chunks of this size, if 0 send all data */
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

static flb_sds_t read_file(const char *filename)
{
    int fd = -1;
    struct stat sb;
    int ret;
    flb_sds_t payload = NULL;

#ifdef FLB_SYSTEM_WINDOWS
    fd = open(filename, O_RDONLY | O_BINARY, 0);
#else
    fd = open(filename, O_RDONLY, 0);
#endif
    if (fd != -1) {
        if (fstat(fd, &sb) == 0) {
            payload = flb_sds_create_size(sb.st_size+1);
            if (!payload) {
                flb_errno();
            }
            else {
                ret = read(fd, payload, sb.st_size);
                if (ret != sb.st_size) {
                    flb_error("Problem reading file: %s", filename);
                }
                payload[sb.st_size] = '\0';
            }
        }
        close(fd);
    } else {
        flb_error("Unable to open test file: %s", filename);
    }

    return payload;
}

/* Callback to check expected results */
static int cb_check_result_json(void *record, size_t size, void *data)
{
    char *p = NULL;
    flb_sds_t expected;
    char *result;
    int num = get_output_num();
    flb_sds_t filename = NULL;

    set_output_num(num+1);

    /* Note this is probably confusing, but we expected 1 record from the event list, and 1 record from the stream
     * these should be output num 0 and num 1 respectively, each json file should have a corresponding .out
     */
    struct test_k8s_server_ctx *k8s_server = data;
    if (num == 0) {
        filename = flb_sds_create_len(k8s_server->json_input_file, strlen(k8s_server->json_input_file)-5); //remove .json
    } else {
        filename = flb_sds_create_len(k8s_server->json_input_file_to_stream, strlen(k8s_server->json_input_file_to_stream)-5);
    }
    filename = flb_sds_cat(filename, ".out", 4);

    result = (char *) record;
    expected = read_file(filename);

    p = strstr(result, expected);
    TEST_CHECK(p != NULL);

    if (p == NULL) {
        flb_error("Expected to find: '%s' \nin result '%s'",
                  expected, result);
    }

    flb_free(record);
    if (expected) {
        flb_sds_destroy(expected);
    }
    if (filename) {
        flb_sds_destroy(filename);
    }
    return 0;
}

static void cb_root(mk_request_t *request, void *data)
{
    flb_sds_t payload;
    struct test_k8s_server_ctx *server = data;

    if (request->query_string.data && strstr(request->query_string.data, "watch=1") != NULL) {
        mk_http_status(request, 200);
        mk_http_header(request, "Content-Type", 12, JSON_CONTENT_TYPE, 16);

        if(strlen(server->json_input_file_to_stream) > 0) {
            payload = read_file(server->json_input_file_to_stream);
            char* start = payload;
            int maxSize = server->chunk_size;
            int totalSent = 0;
            while(totalSent < strlen(payload)) {
                if(strlen(start) < server->chunk_size) {
                    maxSize = strlen(start);
                }
                mk_http_send(request, start, maxSize, NULL);

                start += maxSize;
                totalSent += maxSize;

                flb_time_msleep(300);
            }

            // ensure we send an end of json delimeter so kubernetes_events plugin knows there's a json message
            if(payload[strlen(payload)-1] != '\n') {
                mk_http_send(request, "\n", 1, NULL);
            }
            flb_sds_destroy(payload);
        }

        mk_http_done(request);  /* this will end the connection and send the end-chunk */
    }
    else {
        payload = read_file(server->json_input_file);

        /* we don't use chunk_size in the non-streamed requests, but we could */
        mk_http_status(request, 200);
        mk_http_header(request, "Content-Type", 12, JSON_CONTENT_TYPE, 16);
        mk_http_send(request, payload, strlen(payload), NULL);
        mk_http_done(request);

        flb_sds_destroy(payload);
    }

}

struct test_k8s_server_ctx *initialize_mock_k8s_api(const char* filename, 
        const char* stream_filename, int chunk_size) 
{
    int vid;
    char tmp[32];
    struct test_k8s_server_ctx *server;

    server = flb_calloc(1, sizeof(struct test_k8s_server_ctx));
    if (!server) {
        flb_errno();
        return NULL;
    }

    sprintf(server->json_input_file, "%s/%s.json",
                   IN_KUBERNETES_EVENTS_DATA_PATH, filename);

    /* setup info for streamed events, if any */
    server->chunk_size = chunk_size;
    if (strlen(stream_filename) > 0) {
        sprintf(server->json_input_file_to_stream, "%s/%s.json",
                   IN_KUBERNETES_EVENTS_DATA_PATH, stream_filename);
    } else {
        memset(server->json_input_file_to_stream, 0, sizeof(server->json_input_file_to_stream));
    }

    /* Create HTTP server context */
    server->ctx = mk_create();
    if (!server->ctx) {
        flb_error("[http_server] could not create context");
        flb_free(server);
        return NULL;
    }

    /* Compose listen address */
    snprintf(tmp, sizeof(tmp) -1, "%s:%d", KUBE_API_HOST, KUBE_API_PORT);
    mk_config_set(server->ctx, "Listen", tmp, NULL);
    vid = mk_vhost_create(server->ctx, NULL);
    server->vid = vid;

    /* Setup virtual host */
    mk_vhost_set(server->ctx, vid, "Name", "kubernetes-api", NULL);

    /* Root */
    mk_vhost_handler(server->ctx, vid, "/", cb_root, server);

    mk_start(server->ctx);

    return server;
}

static struct test_ctx *test_ctx_create_url(struct flb_lib_out_cb *data,
                                            const char *kube_url,
                                            const char *interval_sec)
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
                    "Grace", "3",
                    "Log_Level", "debug",
                    NULL);

    /* Input */
    i_ffd = flb_input(ctx->flb, (char *) "kubernetes_events", NULL);
    TEST_CHECK(i_ffd >= 0);
    ctx->i_ffd = i_ffd;

    TEST_CHECK(flb_input_set(ctx->flb, i_ffd, 
              "kube_url", kube_url,
              "kube_token_file", KUBE_TOKEN_FILE,
              "kube_retention_time", "3650d",
              "tls", "off",
              "interval_sec", interval_sec,
              "interval_nsec", "0",
              NULL) == 0);

    /* Output */
    o_ffd = flb_output(ctx->flb, (char *) "lib", (void *) data);
    ctx->o_ffd = o_ffd;

    flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);

    return ctx;
}

static struct test_ctx *test_ctx_create(struct flb_lib_out_cb *data)
{
    char kube_url[512] = {0};

    sprintf(kube_url, "http://%s:%d", KUBE_API_HOST, KUBE_API_PORT);
    return test_ctx_create_url(data, kube_url, "1");
}

#ifdef FLB_HAVE_SQLDB
/* Create test context with additional config options for config parameter testing */
static struct test_ctx *test_ctx_create_with_config(struct flb_lib_out_cb *data,
                                                    const char *db_sync,
                                                    const char *db_locking,
                                                    const char *db_journal_mode,
                                                    const char *db_path)
{
    int i_ffd;
    int o_ffd;
    int ret;
    struct test_ctx *ctx = NULL;
    char kube_url[512] = {0};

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
                    "Grace", "3",
                    "Log_Level", "debug",
                    NULL);

    /* Input */
    i_ffd = flb_input(ctx->flb, (char *) "kubernetes_events", NULL);
    TEST_CHECK(i_ffd >= 0);
    ctx->i_ffd = i_ffd;

    sprintf(kube_url, "http://%s:%d", KUBE_API_HOST, KUBE_API_PORT);
    ret = flb_input_set(ctx->flb, i_ffd,
                        "kube_url", kube_url,
                        "kube_token_file", KUBE_TOKEN_FILE,
                        "kube_retention_time", "3650d",
                        "tls", "off",
                        "interval_sec", "1",
                        "interval_nsec", "0",
                        NULL);
    TEST_CHECK(ret == 0);

    /* Set optional config parameters if provided */
    if (db_sync) {
        ret = flb_input_set(ctx->flb, i_ffd, "db.sync", db_sync, NULL);
        TEST_CHECK(ret == 0);
    }
    if (db_locking) {
        ret = flb_input_set(ctx->flb, i_ffd, "db.locking", db_locking, NULL);
        TEST_CHECK(ret == 0);
    }
    if (db_journal_mode) {
        ret = flb_input_set(ctx->flb, i_ffd, "db.journal_mode", db_journal_mode, NULL);
        TEST_CHECK(ret == 0);
    }
    if (db_path) {
        ret = flb_input_set(ctx->flb, i_ffd, "db", db_path, NULL);
        TEST_CHECK(ret == 0);
    }

    /* Output */
    o_ffd = flb_output(ctx->flb, (char *) "lib", (void *) data);
    ctx->o_ffd = o_ffd;

    flb_output_set(ctx->flb, ctx->o_ffd,
                   "match", "*",
                   "format", "json",
                   NULL);

    return ctx;
}
#endif

static void test_ctx_destroy(struct test_ctx *ctx)
{
    TEST_CHECK(ctx != NULL);

    flb_stop(ctx->flb);
    flb_destroy(ctx->flb);
    flb_free(ctx);

}

static void mock_k8s_api_destroy(struct test_k8s_server_ctx* server)
{
    TEST_CHECK(server != NULL);
    mk_stop(server->ctx);
    mk_destroy(server->ctx);
    flb_free(server);
}

void flb_test_events_v1_with_lastTimestamp()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int ret;
    int num;
    const char *filename = "eventlist_v1_with_lastTimestamp";
    int trys;

    clear_output_num();

    struct test_k8s_server_ctx* k8s_server = initialize_mock_k8s_api(
        filename, "", 0
    );

    cb_data.cb = cb_check_result_json;
    cb_data.data = (void *)k8s_server;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    // waiting to flush
    for (trys = 0; trys < 5 && get_output_num() <= 0; trys++) {
        flb_time_msleep(1000);
    }

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }
    mock_k8s_api_destroy(k8s_server);
    test_ctx_destroy(ctx);
}

void flb_test_events_v1_with_creationTimestamp()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int ret;
    int num;
    const char *filename = "eventlist_v1_with_creationTimestamp";
    int trys;

    clear_output_num();

    struct test_k8s_server_ctx* k8s_server = initialize_mock_k8s_api(
        filename, "", 0
    );

    cb_data.cb = cb_check_result_json;
    cb_data.data = (void *)k8s_server;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    // waiting to flush
    for (trys = 0; trys < 5 && get_output_num() <= 0; trys++) {
        flb_time_msleep(1000);
    }

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }
    mock_k8s_api_destroy(k8s_server);
    test_ctx_destroy(ctx);
}

void flb_test_events_with_chunkedrecv()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int trys;

    int ret;
    int num;
    const char *filename = "eventlist_v1_with_lastTimestamp";
    const char *stream_filename = "watch_v1_with_lastTimestamp";

    clear_output_num();

    struct test_k8s_server_ctx* k8s_server = initialize_mock_k8s_api(
        filename, stream_filename, 1000
    );

    cb_data.cb = cb_check_result_json;
    cb_data.data = (void *)k8s_server;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    // waiting to flush
    for (trys = 0; trys < 5 && get_output_num() <= 1; trys++) {
        flb_time_msleep(1000);
    }

    num = get_output_num();
    if (!TEST_CHECK(num >= 2))  {
        TEST_MSG("2 output records are expected found %d", num);
    }

    mock_k8s_api_destroy(k8s_server);
    test_ctx_destroy(ctx);
}

/*
 * Raw HTTP mock for the watch stream tests. Unlike the monkey based mock, it
 * controls where chunks and socket writes start and end: it answers the LIST
 * with no events, sends 'writes' on the watch (the second one only once event
 * 'wait_event' is ingested), and keeps the watch open until the test stops it.
 */
#define WATCH_LIST_BODY \
    "{\"kind\":\"EventList\",\"apiVersion\":\"v1\"," \
    "\"metadata\":{\"resourceVersion\":\"100\"},\"items\":[]}"

#define WATCH_RESPONSE_HEADERS \
    "HTTP/1.1 200 OK\r\n" \
    "Content-Type: application/json\r\n" \
    "Transfer-Encoding: chunked\r\n" \
    "\r\n"

#define WATCH_EVENT_FORMAT \
    "{\"type\":\"ADDED\",\"object\":{\"metadata\":{\"uid\":\"watch-event-%d\"," \
    "\"resourceVersion\":\"%d\",\"creationTimestamp\":\"2024-07-31T18:26:51Z\"}}}"

#define WATCH_MALFORMED_LINE "{\"type\":\"ADDED\",\"object\":{this is not json}}"

struct watch_server {
    int listen_fd;
    int port;
    int stop;               /* set by the test, guarded by result_mutex */
    pthread_t thread;
    flb_sds_t writes[2];    /* watch response body, one send() each */
    int wait_event;         /* event to wait for before the second write */
};

/* first arrival time (ms) of each watch event, 0 if not ingested */
static uint64_t watch_event_ms[8];
static struct flb_lib_out_cb watch_cb;

/* wait up to timeout_ms for a watch event, returns its arrival time or 0 */
static uint64_t wait_watch_event(int id, int timeout_ms)
{
    int waited;
    uint64_t ms = 0;

    for (waited = 0; ms == 0 && waited <= timeout_ms; waited += 100) {
        pthread_mutex_lock(&result_mutex);
        ms = watch_event_ms[id];
        pthread_mutex_unlock(&result_mutex);
        if (ms == 0) {
            flb_time_msleep(100);
        }
    }

    return ms;
}

static int watch_server_stopped(struct watch_server *server)
{
    int stop;

    pthread_mutex_lock(&result_mutex);
    stop = server->stop;
    pthread_mutex_unlock(&result_mutex);

    return stop;
}

/* wait until fd is readable, returns -1 once the test stops the server */
static int watch_wait_readable(struct watch_server *server, int fd)
{
    fd_set fds;
    struct timeval timeout;

    while (watch_server_stopped(server) == FLB_FALSE) {
        FD_ZERO(&fds);
        FD_SET(fd, &fds);
        timeout.tv_sec = 0;
        timeout.tv_usec = 100000;
        if (select(fd + 1, &fds, NULL, NULL, &timeout) > 0) {
            return 0;
        }
    }

    return -1;
}

static void *watch_server_thread(void *data)
{
    int i;
    int fd;
    size_t used = 0;
    ssize_t bytes;
    char buf[4096];
    struct watch_server *server = data;

    if (watch_wait_readable(server, server->listen_fd) != 0) {
        return NULL;
    }
    fd = accept(server->listen_fd, NULL, NULL);
    if (fd == -1) {
        return NULL;
    }

    /*
     * LIST and watch are sequential GETs on the same connection. Wait for
     * each complete header before deciding which response to send.
     */
    while (used < sizeof(buf) - 1 && watch_wait_readable(server, fd) == 0) {
        bytes = recv(fd, buf + used, sizeof(buf) - used - 1, 0);
        if (bytes <= 0) {
            break;
        }
        used += bytes;
        buf[used] = '\0';
        if (strstr(buf, "\r\n\r\n") == NULL) {
            continue;
        }
        used = 0;

        if (strstr(buf, "watch=1") == NULL) {
            snprintf(buf, sizeof(buf), "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n%s",
                     strlen(WATCH_LIST_BODY), WATCH_LIST_BODY);
            send(fd, buf, strlen(buf), 0);
            continue;
        }

        send(fd, WATCH_RESPONSE_HEADERS, strlen(WATCH_RESPONSE_HEADERS), 0);
        for (i = 0; i < 2 && server->writes[i] != NULL; i++) {
            if (i > 0) {
                wait_watch_event(server->wait_event, 10000);
            }
            send(fd, server->writes[i], flb_sds_len(server->writes[i]), 0);
        }
    }

    flb_socket_close(fd);
    return NULL;
}

static int watch_server_start(struct watch_server *server)
{
    socklen_t length;
    struct sockaddr_in address;
#ifdef _WIN32
    WSADATA wsa_data;

    /* the mock starts before flb_create() initializes Winsock */
    WSAStartup(0x0201, &wsa_data);
#endif

    server->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server->listen_fd == -1) {
        return -1;
    }

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    length = sizeof(address);
    if (bind(server->listen_fd, (struct sockaddr *) &address, sizeof(address)) == -1 ||
        listen(server->listen_fd, 4) == -1 ||
        getsockname(server->listen_fd, (struct sockaddr *) &address, &length) == -1) {
        flb_socket_close(server->listen_fd);
        return -1;
    }
    server->port = ntohs(address.sin_port);

    if (pthread_create(&server->thread, NULL, watch_server_thread, server) != 0) {
        flb_socket_close(server->listen_fd);
        return -1;
    }

    return 0;
}

static void watch_server_stop(struct watch_server *server)
{
    pthread_mutex_lock(&result_mutex);
    server->stop = FLB_TRUE;
    pthread_mutex_unlock(&result_mutex);

    pthread_join(server->thread, NULL);
    flb_socket_close(server->listen_fd);
}

static int cb_watch_record(void *record, size_t size, void *data)
{
    int id;
    char *p;
    struct flb_time now;
    const char *marker = "\"uid\":\"watch-event-";

    flb_time_get(&now);
    p = strstr((char *) record, marker);
    if (p != NULL) {
        id = atoi(p + strlen(marker));
        pthread_mutex_lock(&result_mutex);
        if (id > 0 && id < 8 && watch_event_ms[id] == 0) {
            watch_event_ms[id] = flb_time_to_nanosec(&now) / 1000000;
        }
        pthread_mutex_unlock(&result_mutex);
    }

    flb_free(record);
    return 0;
}

static flb_sds_t watch_event(int id)
{
    flb_sds_t event = flb_sds_create_size(256);

    flb_sds_printf(&event, WATCH_EVENT_FORMAT, id, 100 + id);
    return event;
}

/* frame 'body' as a single HTTP chunk */
static flb_sds_t watch_chunk(const char *body)
{
    flb_sds_t chunk = flb_sds_create_size(strlen(body) + 16);

    flb_sds_printf(&chunk, "%zx\r\n%s\r\n", strlen(body), body);
    return chunk;
}

static struct test_ctx *watch_test_start(struct watch_server *server,
                                         const char *interval_sec)
{
    char kube_url[64];
    struct test_ctx *ctx;

    pthread_mutex_lock(&result_mutex);
    memset(watch_event_ms, 0, sizeof(watch_event_ms));
    pthread_mutex_unlock(&result_mutex);

    if (!TEST_CHECK(watch_server_start(server) == 0)) {
        return NULL;
    }

    snprintf(kube_url, sizeof(kube_url), "http://127.0.0.1:%d", server->port);
    watch_cb.cb = cb_watch_record;
    watch_cb.data = NULL;
    ctx = test_ctx_create_url(&watch_cb, kube_url, interval_sec);
    if (!TEST_CHECK(ctx != NULL)) {
        watch_server_stop(server);
        return NULL;
    }
    TEST_CHECK(flb_start(ctx->flb) == 0);

    return ctx;
}

/* stop the server first so the plugin is not left waiting on the watch */
static void watch_test_stop(struct watch_server *server, struct test_ctx *ctx)
{
    watch_server_stop(server);
    test_ctx_destroy(ctx);
}

/*
 * Chunk A ends in the middle of event 2, and the first write also carries the
 * size line of chunk B. Event 2 must be ingested as soon as the rest of chunk
 * B arrives, not on the next collector tick. The rest is only sent once event
 * 1 is ingested, so the plugin cannot get both writes in a single read.
 */
void flb_test_events_watch_line_split_across_chunks()
{
    size_t half;
    uint64_t first_ms;
    uint64_t second_ms;
    flb_sds_t event_1 = watch_event(1);
    flb_sds_t event_2 = watch_event(2);
    struct test_ctx *ctx;
    struct watch_server server = {0};

    half = flb_sds_len(event_2) / 2;
    server.writes[0] = flb_sds_create_size(1024);
    flb_sds_printf(&server.writes[0], "%zx\r\n%s\n%.*s\r\n%zx\r\n%.8s",
                   flb_sds_len(event_1) + 1 + half, event_1, (int) half, event_2,
                   flb_sds_len(event_2) - half + 1, event_2 + half);
    server.writes[1] = flb_sds_create_size(1024);
    flb_sds_printf(&server.writes[1], "%s\n\r\n", event_2 + half + 8);
    server.wait_event = 1;

    /* the collector tick after the one that opens the watch is 4 seconds away */
    ctx = watch_test_start(&server, "4");
    if (ctx != NULL) {
        first_ms = wait_watch_event(1, 10000);
        second_ms = wait_watch_event(2, 6000);
        if (TEST_CHECK(first_ms > 0 && second_ms > 0)) {
            TEST_CHECK(second_ms - first_ms < 2000);
            TEST_MSG("event 2 was ingested %d ms after event 1",
                     (int) (second_ms - first_ms));
        }
        watch_test_stop(&server, ctx);
    }

    flb_sds_destroy(server.writes[0]);
    flb_sds_destroy(server.writes[1]);
    flb_sds_destroy(event_1);
    flb_sds_destroy(event_2);
}

/* a malformed line is skipped and the event after it is still ingested */
void flb_test_events_watch_malformed_line()
{
    flb_sds_t body = flb_sds_create_size(1024);
    flb_sds_t event_1 = watch_event(1);
    flb_sds_t event_2 = watch_event(2);
    struct test_ctx *ctx;
    struct watch_server server = {0};

    flb_sds_printf(&body, "%s\n" WATCH_MALFORMED_LINE "\n%s\n", event_1, event_2);
    server.writes[0] = watch_chunk(body);

    ctx = watch_test_start(&server, "1");
    if (ctx != NULL) {
        TEST_CHECK(wait_watch_event(1, 5000) > 0);
        TEST_CHECK(wait_watch_event(2, 3000) > 0);
        TEST_MSG("the event after the malformed line was not ingested");
        watch_test_stop(&server, ctx);
    }

    flb_sds_destroy(server.writes[0]);
    flb_sds_destroy(body);
    flb_sds_destroy(event_1);
    flb_sds_destroy(event_2);
}

/* lines ending in "\r\n", and a blank "\r\n" line, are all accepted */
void flb_test_events_watch_crlf_lines()
{
    flb_sds_t body = flb_sds_create_size(1024);
    flb_sds_t event_1 = watch_event(1);
    flb_sds_t event_2 = watch_event(2);
    flb_sds_t event_3 = watch_event(3);
    struct test_ctx *ctx;
    struct watch_server server = {0};

    flb_sds_printf(&body, "%s\r\n%s\r\n\r\n%s\r\n", event_1, event_2, event_3);
    server.writes[0] = watch_chunk(body);

    ctx = watch_test_start(&server, "1");
    if (ctx != NULL) {
        TEST_CHECK(wait_watch_event(1, 5000) > 0);
        TEST_CHECK(wait_watch_event(2, 3000) > 0);
        TEST_CHECK(wait_watch_event(3, 3000) > 0);
        TEST_MSG("an event around the \\r\\n lines was not ingested");
        watch_test_stop(&server, ctx);
    }

    flb_sds_destroy(server.writes[0]);
    flb_sds_destroy(body);
    flb_sds_destroy(event_1);
    flb_sds_destroy(event_2);
    flb_sds_destroy(event_3);
}

/* a line that is valid JSON but not an object is skipped */
void flb_test_events_watch_non_object_line()
{
    flb_sds_t body = flb_sds_create_size(1024);
    flb_sds_t event_1 = watch_event(1);
    flb_sds_t event_2 = watch_event(2);
    struct test_ctx *ctx;
    struct watch_server server = {0};

    flb_sds_printf(&body, "%s\n[{\"type\":\"ADDED\"}]\n%s\n", event_1, event_2);
    server.writes[0] = watch_chunk(body);

    ctx = watch_test_start(&server, "1");
    if (ctx != NULL) {
        TEST_CHECK(wait_watch_event(1, 5000) > 0);
        TEST_CHECK(wait_watch_event(2, 3000) > 0);
        TEST_MSG("the event after the non object line was not ingested");
        watch_test_stop(&server, ctx);
    }

    flb_sds_destroy(server.writes[0]);
    flb_sds_destroy(body);
    flb_sds_destroy(event_1);
    flb_sds_destroy(event_2);
}

/*
 * The server ends the watch in the same write that carries the last event.
 * The LIST of the mock never returns it, so it can only come from the watch.
 */
void flb_test_events_watch_event_with_end_of_stream()
{
    flb_sds_t body = flb_sds_create_size(1024);
    flb_sds_t event_1 = watch_event(1);
    struct test_ctx *ctx;
    struct watch_server server = {0};

    flb_sds_printf(&body, "%s\n", event_1);
    server.writes[0] = watch_chunk(body);
    flb_sds_cat_safe(&server.writes[0], "0\r\n\r\n", 5);

    ctx = watch_test_start(&server, "1");
    if (ctx != NULL) {
        TEST_CHECK(wait_watch_event(1, 5000) > 0);
        TEST_MSG("the event sent with the end of the watch was not ingested");
        watch_test_stop(&server, ctx);
    }

    flb_sds_destroy(server.writes[0]);
    flb_sds_destroy(body);
    flb_sds_destroy(event_1);
}

/*
 * Stop the service while the collector is still waiting on an open watch. The
 * suspended collector coroutine has to be released with the instance: nothing
 * is checked here beyond a clean stop, the memory checker reports the leak.
 */
void flb_test_events_watch_stop_with_open_watch()
{
    flb_sds_t body = flb_sds_create_size(1024);
    flb_sds_t event_1 = watch_event(1);
    struct test_ctx *ctx;
    struct watch_server server = {0};

    flb_sds_printf(&body, "%s\n", event_1);
    server.writes[0] = watch_chunk(body);

    ctx = watch_test_start(&server, "1");
    if (ctx != NULL) {
        TEST_CHECK(wait_watch_event(1, 5000) > 0);

        /* the watch stays open until the mock is stopped, after the service */
        test_ctx_destroy(ctx);
        watch_server_stop(&server);
    }

    flb_sds_destroy(server.writes[0]);
    flb_sds_destroy(body);
    flb_sds_destroy(event_1);
}

#ifdef FLB_HAVE_SQLDB
static int database_contains_index(sqlite3 *database, const char *index_name)
{
    int ret;
    int result;
    sqlite3_stmt *statement;
    const char *query;

    result = FLB_FALSE;
    statement = NULL;
    query = "SELECT 1 FROM sqlite_master "
            "WHERE type='index' AND tbl_name='in_kubernetes_events' AND name=?1;";

    ret = sqlite3_prepare_v2(database, query, -1, &statement, NULL);
    if (ret != SQLITE_OK) {
        TEST_MSG("could not prepare index lookup: %s", sqlite3_errmsg(database));
        return FLB_FALSE;
    }

    ret = sqlite3_bind_text(statement, 1, index_name, -1, SQLITE_STATIC);
    if (ret == SQLITE_OK && sqlite3_step(statement) == SQLITE_ROW) {
        result = FLB_TRUE;
    }

    sqlite3_finalize(statement);
    return result;
}

static int create_legacy_database(const char *path)
{
    int ret;
    char *error_message;
    sqlite3 *database;
    const char *schema;

    database = NULL;
    error_message = NULL;
    schema = "CREATE TABLE in_kubernetes_events ("
             "id INTEGER PRIMARY KEY,"
             "uid TEXT NOT NULL,"
             "resourceVersion INTEGER NOT NULL,"
             "created INTEGER NOT NULL);"
             "INSERT INTO in_kubernetes_events (uid, resourceVersion, created) "
             "VALUES ('duplicate', 1, 1), ('duplicate', 2, 2);";

    ret = sqlite3_open(path, &database);
    if (ret != SQLITE_OK) {
        if (database != NULL) {
            TEST_MSG("could not create legacy database: %s", sqlite3_errmsg(database));
        }
        else {
            TEST_MSG("could not create legacy database");
        }
        sqlite3_close(database);
        return -1;
    }

    ret = sqlite3_exec(database, schema, NULL, NULL, &error_message);
    if (ret != SQLITE_OK) {
        TEST_MSG("could not create legacy schema: %s", error_message);
        sqlite3_free(error_message);
        sqlite3_close(database);
        return -1;
    }

    sqlite3_close(database);
    return 0;
}

static void test_database_indexes(int legacy_database)
{
    int ret;
    int path_length;
    char db_path[PATH_MAX];
    char *temp_directory;
    sqlite3 *database;
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;

    database = NULL;
    ctx = NULL;
    temp_directory = flb_test_tmpdir_cat("/flb-kubernetes-events-XXXXXX");
    if (!TEST_CHECK(temp_directory != NULL)) {
        return;
    }

    if (!TEST_CHECK(mkdtemp(temp_directory) != NULL)) {
        flb_free(temp_directory);
        return;
    }

    path_length = snprintf(db_path, sizeof(db_path), "%s/events.db", temp_directory);
    if (!TEST_CHECK(path_length > 0 && (size_t) path_length < sizeof(db_path))) {
        flb_test_rmdir(temp_directory);
        flb_free(temp_directory);
        return;
    }

    if (legacy_database == FLB_TRUE && !TEST_CHECK(create_legacy_database(db_path) == 0)) {
        remove(db_path);
        flb_test_rmdir(temp_directory);
        flb_free(temp_directory);
        return;
    }

    cb_data.cb = NULL;
    cb_data.data = NULL;
    ctx = test_ctx_create_with_config(&cb_data,
                                      NULL,      /* db.sync */
                                      NULL,      /* db.locking */
                                      "DELETE",  /* db.journal_mode */
                                      db_path);  /* db */
    if (!TEST_CHECK(ctx != NULL)) {
        remove(db_path);
        flb_test_rmdir(temp_directory);
        flb_free(temp_directory);
        return;
    }

    ret = flb_start(ctx->flb);
    if (!TEST_CHECK(ret == 0)) {
        flb_destroy(ctx->flb);
        flb_free(ctx);
        remove(db_path);
        flb_test_rmdir(temp_directory);
        flb_free(temp_directory);
        return;
    }
    test_ctx_destroy(ctx);

    ret = sqlite3_open_v2(db_path, &database, SQLITE_OPEN_READONLY, NULL);
    if (ret != SQLITE_OK) {
        if (database != NULL) {
            TEST_CHECK_(ret == SQLITE_OK, "could not open database: %s",
                        sqlite3_errmsg(database));
        }
        else {
            TEST_CHECK_(ret == SQLITE_OK, "could not open database");
        }
    }
    else {
        TEST_CHECK(database_contains_index(database,
                                           "idx_in_kubernetes_events_uid") == FLB_TRUE);
        TEST_CHECK(database_contains_index(database,
                                           "idx_in_kubernetes_events_created") == FLB_TRUE);
    }

    sqlite3_close(database);
    remove(db_path);
    flb_test_rmdir(temp_directory);
    flb_free(temp_directory);
}

void flb_test_database_indexes_created()
{
    test_database_indexes(FLB_FALSE);
}

void flb_test_database_indexes_migrated()
{
    test_database_indexes(FLB_TRUE);
}

/* Test valid db.sync values */
void flb_test_config_db_sync_values()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int ret;
    const char *sync_values[] = {"extra", "full", "normal", "off", NULL};
    int i;

    cb_data.cb = NULL;
    cb_data.data = NULL;

    for (i = 0; sync_values[i] != NULL; i++) {
        ctx = test_ctx_create_with_config(&cb_data,
                                          sync_values[i],  /* db.sync */
                                          NULL,            /* db.locking */
                                          NULL,            /* db.journal_mode */
                                          NULL);           /* db */
        if (!TEST_CHECK(ctx != NULL)) {
            TEST_MSG("test_ctx_create_with_config failed for db.sync=%s", sync_values[i]);
            continue;
        }

        ret = flb_start(ctx->flb);
        TEST_CHECK(ret == 0);
        if (ret != 0) {
            TEST_MSG("flb_start failed for db.sync=%s", sync_values[i]);
        }

        flb_stop(ctx->flb);
        flb_destroy(ctx->flb);
        flb_free(ctx);
    }
}

/* Test valid db.journal_mode values */
void flb_test_config_db_journal_mode_values()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int ret;
    const char *journal_modes[] = {"DELETE", "TRUNCATE", "PERSIST", "MEMORY", "WAL", "OFF", NULL};
    int i;

    cb_data.cb = NULL;
    cb_data.data = NULL;

    for (i = 0; journal_modes[i] != NULL; i++) {
        ctx = test_ctx_create_with_config(&cb_data,
                                          NULL,              /* db.sync */
                                          NULL,              /* db.locking */
                                          journal_modes[i],  /* db.journal_mode */
                                          NULL);             /* db */
        if (!TEST_CHECK(ctx != NULL)) {
            TEST_MSG("test_ctx_create_with_config failed for db.journal_mode=%s", journal_modes[i]);
            continue;
        }

        ret = flb_start(ctx->flb);
        TEST_CHECK(ret == 0);
        if (ret != 0) {
            TEST_MSG("flb_start failed for db.journal_mode=%s", journal_modes[i]);
        }

        flb_stop(ctx->flb);
        flb_destroy(ctx->flb);
        flb_free(ctx);
    }
}

/* Test valid db.locking values */
void flb_test_config_db_locking_values()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int ret;
    const char *locking_values[] = {"true", "false", NULL};
    int i;

    cb_data.cb = NULL;
    cb_data.data = NULL;

    for (i = 0; locking_values[i] != NULL; i++) {
        ctx = test_ctx_create_with_config(&cb_data,
                                          NULL,              /* db.sync */
                                          locking_values[i], /* db.locking */
                                          NULL,              /* db.journal_mode */
                                          NULL);             /* db */
        if (!TEST_CHECK(ctx != NULL)) {
            TEST_MSG("test_ctx_create_with_config failed for db.locking=%s", locking_values[i]);
            continue;
        }

        ret = flb_start(ctx->flb);
        TEST_CHECK(ret == 0);
        if (ret != 0) {
            TEST_MSG("flb_start failed for db.locking=%s", locking_values[i]);
        }

        flb_stop(ctx->flb);
        flb_destroy(ctx->flb);
        flb_free(ctx);
    }
}
#endif

TEST_LIST = {
    {"events_v1_with_lastTimestamp", flb_test_events_v1_with_lastTimestamp},
    {"events_v1_with_creationTimestamp", flb_test_events_v1_with_creationTimestamp},
    //{"events_v1_with_chunkedrecv", flb_test_events_with_chunkedrecv},
    {"events_watch_line_split_across_chunks", flb_test_events_watch_line_split_across_chunks},
    {"events_watch_malformed_line", flb_test_events_watch_malformed_line},
    {"events_watch_crlf_lines", flb_test_events_watch_crlf_lines},
    {"events_watch_non_object_line", flb_test_events_watch_non_object_line},
    {"events_watch_event_with_end_of_stream", flb_test_events_watch_event_with_end_of_stream},
    {"events_watch_stop_with_open_watch", flb_test_events_watch_stop_with_open_watch},
#ifdef FLB_HAVE_SQLDB
    {"database_indexes_created", flb_test_database_indexes_created},
    {"database_indexes_migrated", flb_test_database_indexes_migrated},
    {"config_db_sync_values", flb_test_config_db_sync_values},
    {"config_db_journal_mode_values", flb_test_config_db_journal_mode_values},
    {"config_db_locking_values", flb_test_config_db_locking_values},
#endif
    {NULL, NULL}
};
