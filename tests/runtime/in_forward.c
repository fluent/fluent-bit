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

#include <fluent-bit.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_socket.h>
#include <fluent-bit/flb_gzip.h>
#include <fluent-bit/flb_zstd.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_hash.h>
#include <fluent-bit/flb_crypto.h>
#include <sys/types.h>
#include <sys/stat.h>
#ifdef FLB_HAVE_UNIX_SOCKET
#include <sys/socket.h>
#include <sys/un.h>
#endif
#ifndef _WIN32
#include <netinet/in.h>
#include <arpa/inet.h>
#endif
#include <fcntl.h>
#include "flb_tests_runtime.h"

struct test_ctx {
    flb_ctx_t *flb;    /* Fluent Bit library context */
    int i_ffd;         /* Input fd  */
    int f_ffd;         /* Filter fd (unused) */
    int o_ffd;         /* Output fd */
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

static int cb_count_only(void *record, size_t size, void *data)
{
    int n = get_output_num();
    set_output_num(n + 1);
    flb_free(record);
    return 0;
}

static int create_simple_json(char **out_buf, size_t *size)
{
    int root_type;
    int ret;
    char json[] = "[\"test\", 1234567890,{\"test\":\"msg\"} ]";

    ret = flb_pack_json(&json[0], strlen(json), out_buf, size, &root_type, NULL);
    TEST_CHECK(ret==0);

    return ret;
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

static struct test_ctx *test_ctx_create(struct flb_lib_out_cb *data)
{
    int i_ffd;
    int o_ffd;
    struct test_ctx *ctx = NULL;
    const char *port;

    ctx = flb_malloc(sizeof(struct test_ctx));
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("malloc failed");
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
    i_ffd = flb_input(ctx->flb, (char *) "forward", NULL);
    TEST_CHECK(i_ffd >= 0);
    ctx->i_ffd = i_ffd;
    port = getenv("FLB_TEST_FORWARD_PORT");
    if (port) {
        TEST_CHECK(flb_input_set(ctx->flb, i_ffd, "port", port, NULL) == 0);
    }

    /* Output */
    o_ffd = flb_output(ctx->flb, (char *) "lib", (void *) data);
    ctx->o_ffd = o_ffd;

    return ctx;
}

static void test_ctx_destroy(struct test_ctx *ctx)
{
    TEST_CHECK(ctx != NULL);

    sleep(1);
    flb_stop(ctx->flb);
    flb_destroy(ctx->flb);
    flb_free(ctx);
}

#define DEFAULT_HOST "127.0.0.1"
#define DEFAULT_PORT 24224
static flb_sockfd_t connect_tcp(char *in_host, int in_port)
{
    int port = in_port;
    char *host = in_host;
    flb_sockfd_t fd;
    int ret;
    struct sockaddr_in addr;

    if (host == NULL) {
        host = DEFAULT_HOST;
    }
    if (port < 0) {
        port = DEFAULT_PORT;
        if (getenv("FLB_TEST_FORWARD_PORT")) {
            port = atoi(getenv("FLB_TEST_FORWARD_PORT"));
        }
    }

    memset(&addr, 0, sizeof(addr));
    fd = socket(PF_INET, SOCK_STREAM, 0);
    if (!TEST_CHECK(fd >= 0)) {
        TEST_MSG("failed to socket. host=%s port=%d errno=%d", host, port, errno);
        return -1;
    }

    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr(host);
    addr.sin_port = htons(port);

    ret = connect(fd, (const struct sockaddr *)&addr, sizeof(addr));
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("failed to connect. host=%s port=%d errno=%d", host, port, errno);
        flb_socket_close(fd);
        return -1;
    }
    return fd;
}

void flb_test_forward()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;

    char *buf;
    size_t size;

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "test",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* use default host/port */
    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        exit(EXIT_FAILURE);
    }
    create_simple_json(&buf, &size);
    w_size = send(fd, buf, size, 0);
    flb_free(buf);
    if (!TEST_CHECK(w_size == size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

void flb_test_forward_port()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;

    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;
    char *port = "24000";

    char *buf;
    size_t size;

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", port,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "test",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* use default host */
    fd = connect_tcp(NULL, atoi(port));
    if (!TEST_CHECK(fd >= 0)) {
        exit(EXIT_FAILURE);
    }

    create_simple_json(&buf, &size);
    w_size = send(fd, buf, size, 0);
    flb_free(buf);
    if (!TEST_CHECK(w_size == size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

void flb_test_tag_prefix()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    char *tag_prefix = "tag_";
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;

    char *buf;
    size_t size;

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }
    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "tag_prefix", tag_prefix,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "tag_test", /*tag_prefix + "test"*/
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* use default host/port */
    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        exit(EXIT_FAILURE);
    }

    create_simple_json(&buf, &size);
    w_size = send(fd, buf, size, 0);
    flb_free(buf);
    if (!TEST_CHECK(w_size == size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

#ifdef FLB_HAVE_UNIX_SOCKET
void flb_test_unix_path()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct sockaddr_un sun;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;
    char *unix_path = "in_forward_unix";

    char *buf;
    size_t size;

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "unix_path", unix_path,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "test",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* waiting to create socket */
    flb_time_msleep(200);

    memset(&sun, 0, sizeof(sun));
    fd = socket(AF_LOCAL, SOCK_STREAM, 0);
    if (!TEST_CHECK(fd >= 0)) {
        TEST_MSG("failed to socket %s, errno=%d", unix_path, errno);
        unlink(unix_path);
        exit(EXIT_FAILURE);
    }

    sun.sun_family = AF_LOCAL;
    strcpy(sun.sun_path, unix_path);
    ret = connect(fd, (const struct sockaddr *)&sun, sizeof(sun));
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("failed to connect, errno=%d", errno);
        flb_socket_close(fd);
        unlink(unix_path);
        exit(EXIT_FAILURE);
    }
    create_simple_json(&buf, &size);
    w_size = send(fd, buf, size, 0);
    flb_free(buf);
    if (!TEST_CHECK(w_size == size)) {
        TEST_MSG("failed to write to %s", unix_path);
        flb_socket_close(fd);
        unlink(unix_path);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}


void flb_test_unix_perm()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct sockaddr_un sun;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;
    char *unix_path = "in_forward_unix";
    struct stat sb;

    char *buf;
    size_t size;

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "unix_path", unix_path,
                        "unix_perm", "0600",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "test",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* waiting to create socket */
    flb_time_msleep(200);

    memset(&sun, 0, sizeof(sun));
    fd = socket(AF_LOCAL, SOCK_STREAM, 0);
    if (!TEST_CHECK(fd >= 0)) {
        TEST_MSG("failed to socket %s, errno=%d", unix_path, errno);
        unlink(unix_path);
        exit(EXIT_FAILURE);
    }

    sun.sun_family = AF_LOCAL;
    strcpy(sun.sun_path, unix_path);
    ret = connect(fd, (const struct sockaddr *)&sun, sizeof(sun));
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("failed to connect, errno=%d", errno);
        flb_socket_close(fd);
        unlink(unix_path);
        exit(EXIT_FAILURE);
    }
    create_simple_json(&buf, &size);
    w_size = send(fd, buf, size, 0);
    flb_free(buf);
    if (!TEST_CHECK(w_size == size)) {
        TEST_MSG("failed to write to %s", unix_path);
        flb_socket_close(fd);
        unlink(unix_path);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }


    /* File permission */
    ret = lstat(unix_path, &sb);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("stat failed. errno=%d", errno);
                test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }
    TEST_CHECK(S_ISSOCK(sb.st_mode));

#ifndef _WIN32
    if (!TEST_CHECK((sb.st_mode & S_IRWXO) == 0)) {
        TEST_MSG("Permssion(others) error. val=0x%x",sb.st_mode & S_IRWXO);
    }
    if (!TEST_CHECK((sb.st_mode & S_IRWXG) == 0)) {
        TEST_MSG("Permssion(group) error. val=0x%x",sb.st_mode & S_IRWXG);
    }
    if (!TEST_CHECK((sb.st_mode & S_IRWXU) == (S_IRUSR | S_IWUSR))) {
        TEST_MSG("Permssion(user) error. val=0x%x",sb.st_mode & S_IRWXU);
    }
#endif

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

void flb_test_unix_symlink_refused()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct stat sb;
    int fd;
    int ret;
    const char *unix_path = "in_forward_symlink";
    const char *victim_path = "in_forward_symlink_victim";

    fd = open(victim_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    TEST_CHECK(fd >= 0);
    if (fd < 0) {
        return;
    }
    fchmod(fd, 0600);
    close(fd);
    unlink(unix_path);
    ret = symlink(victim_path, unix_path);
    TEST_CHECK(ret == 0);

    cb_data.cb = cb_check_result_json;
    cb_data.data = "";
    ctx = test_ctx_create(&cb_data);
    TEST_CHECK(ctx != NULL);
    if (ctx != NULL) {
        ret = flb_input_set(ctx->flb, ctx->i_ffd,
                            "unix_path", unix_path, "unix_perm", "0666", NULL);
        TEST_CHECK(ret == 0);
        ret = flb_start(ctx->flb);
        TEST_CHECK(ret != 0);
        if (ret == 0) {
            flb_stop(ctx->flb);
        }
        flb_destroy(ctx->flb);
        flb_free(ctx);
    }
    ret = stat(victim_path, &sb);
    TEST_CHECK(ret == 0 && (sb.st_mode & 0777) == 0600);
    unlink(unix_path);
    unlink(victim_path);
}
#endif /* FLB_HAVE_UNIX_SOCKET */

/*
 * Creates a forward-protocol-compliant, Gzip-compressed MessagePack payload.
 * The final structure is: [tag, compressed_events, {options}]
 */
static int create_simple_json_gzip(msgpack_sbuffer *sbuf)
{
    int ret;
    char *event_buf;
    size_t event_size;
    char *compressed_buf;
    size_t compressed_size;
    int root_type;
    msgpack_packer pck;

    char *tag = "test";
    char event_json[] = "[1234567890,{\"test\":\"msg\"}]";

    ret = flb_pack_json(event_json, strlen(event_json),
                        &event_buf, &event_size, &root_type, NULL);
    if (!TEST_CHECK(ret == 0)) {
        return -1;
    }

    ret = flb_gzip_compress(event_buf, event_size,
                            (void **)&compressed_buf, &compressed_size);
    if (!TEST_CHECK(ret == 0)) {
        flb_free(event_buf);
        return -1;
    }
    flb_free(event_buf);

    /* Create temporary msgpack buffer */
    msgpack_packer_init(&pck, sbuf, msgpack_sbuffer_write);

    msgpack_pack_array(&pck, 3);
    msgpack_pack_str_with_body(&pck, tag, strlen(tag));
    msgpack_pack_bin_with_body(&pck, compressed_buf, compressed_size);
    msgpack_pack_map(&pck, 2);
    msgpack_pack_str_with_body(&pck, "compressed", 10);
    msgpack_pack_str_with_body(&pck, "gzip", 4);
    msgpack_pack_str_with_body(&pck, "size", 4);
    msgpack_pack_uint64(&pck, event_size);

    flb_free(compressed_buf);

    return 0;
}

void flb_test_forward_gzip()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;

    msgpack_sbuffer sbuf;

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "test",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        exit(EXIT_FAILURE);
    }

    msgpack_sbuffer_init(&sbuf);
    create_simple_json_gzip(&sbuf);

    w_size = send(fd, sbuf.data, sbuf.size, 0);
    if (!TEST_CHECK(w_size == sbuf.size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        msgpack_sbuffer_destroy(&sbuf);
        exit(EXIT_FAILURE);
    }

    msgpack_sbuffer_destroy(&sbuf);

    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

/*
 * Creates a forward-protocol-compliant, Zstd-compressed MessagePack payload.
 * The final structure is: [tag, compressed_events, {options}]
 */
static int create_simple_json_zstd(msgpack_sbuffer *sbuf)
{
    int ret;
    char *event_buf;
    size_t event_size;
    char *compressed_buf;
    size_t compressed_size;
    int root_type;
    msgpack_packer pck;

    char *tag = "test";
    char event_json[] = "[1234567890,{\"test\":\"msg\"}]";

    ret = flb_pack_json(event_json, strlen(event_json),
                        &event_buf, &event_size, &root_type, NULL);
    if (!TEST_CHECK(ret == 0)) {
        return -1;
    }

    ret = flb_zstd_compress(event_buf, event_size,
                            (void **)&compressed_buf, &compressed_size);
    if (!TEST_CHECK(ret == 0)) {
        flb_free(event_buf);
        return -1;
    }
    flb_free(event_buf);

    /* Create temporary msgpack buffer */
    msgpack_packer_init(&pck, sbuf, msgpack_sbuffer_write);

    msgpack_pack_array(&pck, 3);
    msgpack_pack_str_with_body(&pck, tag, strlen(tag));
    msgpack_pack_bin_with_body(&pck, compressed_buf, compressed_size);
    msgpack_pack_map(&pck, 2);
    msgpack_pack_str_with_body(&pck, "compressed", 10);
    msgpack_pack_str_with_body(&pck, "zstd", 4);
    msgpack_pack_str_with_body(&pck, "size", 4);
    msgpack_pack_uint64(&pck, event_size);

    flb_free(compressed_buf);

    return 0;
}

/*
 * Creates an uncompressed PackedForward frame with a payload large enough to
 * exercise input size boundary checks.
 *
 * Final structure: [tag, packed_entries, {}]
 */
static int create_large_packedforward(msgpack_sbuffer *sbuf,
                                      size_t entry_count,
                                      size_t message_len)
{
    size_t index;
    msgpack_packer pck;
    msgpack_sbuffer entries;
    char *message;

    message = flb_malloc(message_len);
    if (!TEST_CHECK(message != NULL)) {
        flb_errno();
        return -1;
    }

    for (index = 0; index < message_len; index++) {
        message[index] = (char) ('a' + (index % 26));
    }

    msgpack_sbuffer_init(&entries);
    msgpack_packer_init(&pck, &entries, msgpack_sbuffer_write);

    for (index = 0; index < entry_count; index++) {
        msgpack_pack_array(&pck, 2);
        msgpack_pack_uint64(&pck, 1234567890 + index);
        msgpack_pack_map(&pck, 1);
        msgpack_pack_str_with_body(&pck, "test", 4);
        msgpack_pack_str_with_body(&pck, message, message_len);
    }

    msgpack_packer_init(&pck, sbuf, msgpack_sbuffer_write);
    msgpack_pack_array(&pck, 3);
    msgpack_pack_str_with_body(&pck, "test", 4);
    msgpack_pack_bin_with_body(&pck, entries.data, entries.size);
    msgpack_pack_map(&pck, 0);

    msgpack_sbuffer_destroy(&entries);
    flb_free(message);

    return 0;
}

/*
 * Creates a compressed PackedForward frame where compressed input can be much
 * smaller than decompressed output.
 *
 * Final structure: [tag, gzip(entries), {"compressed":"gzip","size":N}]
 */
static int create_large_compressed_packedforward(msgpack_sbuffer *sbuf,
                                                 size_t entry_count,
                                                 size_t message_len)
{
    int ret;
    msgpack_sbuffer entries;
    msgpack_packer pck;
    char *compressed_buf;
    size_t compressed_size;

    msgpack_sbuffer_init(&entries);
    ret = create_large_packedforward(&entries, entry_count, message_len);
    if (!TEST_CHECK(ret == 0)) {
        msgpack_sbuffer_destroy(&entries);
        return -1;
    }

    /* extract only packed entries from [tag, entries, {}] */
    {
        msgpack_unpacked result;
        size_t off;
        msgpack_object root;
        msgpack_object payload;

        msgpack_unpacked_init(&result);
        off = 0;
        ret = msgpack_unpack_next(&result, entries.data, entries.size, &off);
        if (!TEST_CHECK(ret == MSGPACK_UNPACK_SUCCESS)) {
            msgpack_unpacked_destroy(&result);
            msgpack_sbuffer_destroy(&entries);
            return -1;
        }

        root = result.data;
        payload = root.via.array.ptr[1];
        ret = flb_gzip_compress(payload.via.bin.ptr, payload.via.bin.size,
                                (void **) &compressed_buf, &compressed_size);

        msgpack_unpacked_destroy(&result);
    }

    if (!TEST_CHECK(ret == 0)) {
        msgpack_sbuffer_destroy(&entries);
        return -1;
    }

    msgpack_packer_init(&pck, sbuf, msgpack_sbuffer_write);
    msgpack_pack_array(&pck, 3);
    msgpack_pack_str_with_body(&pck, "test", 4);
    msgpack_pack_bin_with_body(&pck, compressed_buf, compressed_size);
    msgpack_pack_map(&pck, 2);
    msgpack_pack_str_with_body(&pck, "compressed", 10);
    msgpack_pack_str_with_body(&pck, "gzip", 4);
    msgpack_pack_str_with_body(&pck, "size", 4);
    msgpack_pack_uint64(&pck, entries.size);

    flb_free(compressed_buf);
    msgpack_sbuffer_destroy(&entries);

    return 0;
}

void flb_test_forward_zstd()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;

    msgpack_sbuffer sbuf;

    clear_output_num();

    cb_data.cb = cb_check_result_json;
    cb_data.data = "\"test\":\"msg\"";

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "test",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        exit(EXIT_FAILURE);
    }

    msgpack_sbuffer_init(&sbuf);
    create_simple_json_zstd(&sbuf);

    w_size = send(fd, sbuf.data, sbuf.size, 0);
    if (!TEST_CHECK(w_size == sbuf.size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        msgpack_sbuffer_destroy(&sbuf);
        exit(EXIT_FAILURE);
    }

    msgpack_sbuffer_destroy(&sbuf);

    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

void flb_test_forward_packedforward_payload_exceeds_limit()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;
    msgpack_sbuffer sbuf;

    clear_output_num();

    cb_data.cb = cb_count_only;
    cb_data.data = NULL;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "buffer_chunk_size", "1K",
                        "buffer_max_size", "1K",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "test",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    msgpack_sbuffer_init(&sbuf);
    ret = create_large_packedforward(&sbuf, 16, 128);
    TEST_CHECK(ret == 0);

    w_size = send(fd, sbuf.data, sbuf.size, 0);
    if (!TEST_CHECK(w_size == (ssize_t) sbuf.size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        msgpack_sbuffer_destroy(&sbuf);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    msgpack_sbuffer_destroy(&sbuf);

    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num == 0)) {
        TEST_MSG("expected oversized PackedForward payload to be rejected");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

void flb_test_forward_decompressed_payload_exceeds_limit()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;
    msgpack_sbuffer sbuf;

    clear_output_num();

    cb_data.cb = cb_count_only;
    cb_data.data = NULL;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "buffer_chunk_size", "512",
                        "buffer_max_size", "1K",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "test",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    msgpack_sbuffer_init(&sbuf);
    ret = create_large_compressed_packedforward(&sbuf, 32, 128);
    TEST_CHECK(ret == 0);

    w_size = send(fd, sbuf.data, sbuf.size, 0);
    if (!TEST_CHECK(w_size == (ssize_t) sbuf.size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        msgpack_sbuffer_destroy(&sbuf);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    msgpack_sbuffer_destroy(&sbuf);

    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num == 0)) {
        TEST_MSG("expected oversized decompressed payload to be rejected");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

void flb_test_threaded_forward_issue_10946()
{
    struct flb_lib_out_cb cb = {0};
    flb_ctx_t *ctx;
    int in_ffd, out_ffd, ret;
    int out_count;
    flb_sockfd_t fd;
    char *buf;
    size_t size;
    int root_type;
    struct flb_processor *proc;
    struct flb_processor_unit *pu;
    struct cfl_variant v_key = {
        .type = CFL_VARIANT_STRING,
        .data.as_string = "log"
    };
    struct cfl_variant v_mode = {
        .type = CFL_VARIANT_STRING,
        .data.as_string = "partial_message"
    };
    char *json = "[\"logs\",1234567890,{\"log\":\"hello\"}]";

    clear_output_num();

    cb.cb   = cb_count_only;
    cb.data = &out_count;

    /* Service */
    ctx = flb_create();
    TEST_CHECK(ctx != NULL);
    flb_service_set(ctx,
                    "Flush", "0.200000000",
                    "Grace", "1",
                    "Log_Level", "error",
                    NULL);

    in_ffd = flb_input(ctx, (char *) "forward", NULL);
    TEST_CHECK(in_ffd >= 0);
    if (getenv("FLB_TEST_FORWARD_PORT")) {
        ret = flb_input_set(ctx, in_ffd, "port", getenv("FLB_TEST_FORWARD_PORT"), NULL);
        TEST_CHECK(ret == 0);
    }
    ret = flb_input_set(ctx, in_ffd,
                        "tag", "logs",
                        "threaded", "true",
                        NULL);
    TEST_CHECK(ret == 0);

    /* Attach a logs-processor: multiline (minimal settings).
     * This mirrors the YAML:
     *   processors.logs:
     *     - name: multiline
     *       multiline.key_content: log
     *       mode: partial_message
     */
    proc = flb_processor_create(ctx->config, "ut", NULL, 0);
    TEST_CHECK(proc != NULL);

    pu = flb_processor_unit_create(proc, FLB_PROCESSOR_LOGS, "multiline");
    TEST_CHECK(pu != NULL);

    ret = flb_processor_unit_set_property(pu, "multiline.key_content", &v_key);
    TEST_CHECK(ret == 0);

    ret = flb_processor_unit_set_property(pu, "mode", &v_mode);
    TEST_CHECK(ret == 0);

    ret = flb_input_set_processor(ctx, in_ffd, proc);
    TEST_CHECK(ret == 0);

    /* Output: lib -> count arrivals of tag 'logs' (after processors) */
    out_ffd = flb_output(ctx, (char *) "lib", (void *) &cb);
    TEST_CHECK(out_ffd >= 0);
    ret = flb_output_set(ctx, out_ffd,
                         "match", "logs",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start engine */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Send a single Forward frame to 'logs' */
    fd = connect_tcp(NULL, -1);
    TEST_CHECK(fd >= 0);

    /* ["logs", 1234567890, {"log":"hello"}] */
    ret = flb_pack_json(json, strlen(json), &buf, &size, &root_type, NULL);
    TEST_CHECK(ret == 0);
    TEST_CHECK(send(fd, buf, size, 0) == (ssize_t) size);
    flb_free(buf);

    /* Give it a moment to flush */
    flb_time_msleep(1500);

    /* With the fix, at least one record must arrive */
    out_count = get_output_num();
    TEST_CHECK(out_count > 0);
    if (!TEST_CHECK(out_count > 0)) {
        TEST_MSG("no outputs with threaded+multiline; emitter RB/collector likely missing");
    }

    /* Cleanup */
    flb_socket_close(fd);
    flb_stop(ctx);
    flb_destroy(ctx);
}

static flb_ctx_t *fw_make_ctx_with_forward(int *in_ffd_out, int *out_ffd_out)
{
    struct flb_lib_out_cb cb = {0};
    flb_ctx_t *ctx;
    int in_ffd, out_ffd, ret;

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);
    if (!ctx) { return NULL; }

    flb_service_set(ctx,
                    "Flush", "0.200000000",
                    "Grace", "1",
                    "Log_Level", "error",
                    NULL);

    /* forward input */
    in_ffd = flb_input(ctx, (char *) "forward", NULL);
    TEST_CHECK(in_ffd >= 0);
    if (getenv("FLB_TEST_FORWARD_PORT")) {
        ret = flb_input_set(ctx, in_ffd, "port", getenv("FLB_TEST_FORWARD_PORT"), NULL);
        TEST_CHECK(ret == 0);
    }
    if (in_ffd < 0) { flb_destroy(ctx); return NULL; }

    /* lib output: count only (no payload check) */
    cb.cb   = cb_count_only;
    cb.data = NULL;
    out_ffd = flb_output(ctx, (char *) "lib", (void *) &cb);
    TEST_CHECK(out_ffd >= 0);
    if (out_ffd < 0) {
        flb_destroy(ctx);
        return NULL;
    }
    ret = flb_output_set(ctx, out_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    if (in_ffd_out)  *in_ffd_out  = in_ffd;
    if (out_ffd_out) *out_ffd_out = out_ffd;
    return ctx;
}

/* 1) users-only => must fail to start (fail-close) */
void flb_test_fw_auth_users_only_fail_start()
{
    flb_ctx_t *ctx;
    int in_ffd, out_ffd, ret;

    ctx = fw_make_ctx_with_forward(&in_ffd, &out_ffd);
    TEST_CHECK(ctx != NULL);
    if (!ctx) {
        return;
    }

    ret = flb_input_set(ctx, in_ffd,
                        "tag", "test",
                        "security.users", "alice s3cr3t",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx);
    TEST_CHECK(ret != 0);
    if (ret == 0) {
        TEST_MSG("users-only config unexpectedly started; fail-close not enforced");
        flb_stop(ctx);
    }
    flb_destroy(ctx);
}

/* 2) empty_shared_key + users => start OK */
void flb_test_fw_auth_empty_shared_key_plus_users_start_ok()
{
    flb_ctx_t *ctx;
    int in_ffd, out_ffd, ret;

    ctx = fw_make_ctx_with_forward(&in_ffd, &out_ffd);
    TEST_CHECK(ctx != NULL);
    if (!ctx) { return; }

    ret = flb_input_set(ctx, in_ffd,
                        "tag", "test",
                        "empty_shared_key", "true",
                        "security.users", "alice s3cr3t",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        flb_stop(ctx);
    }
    flb_destroy(ctx);
}

/* 3) shared_key only => start OK (backward compatible) */
void flb_test_fw_auth_shared_key_only_start_ok()
{
    flb_ctx_t *ctx;
    int in_ffd, out_ffd, ret;

    ctx = fw_make_ctx_with_forward(&in_ffd, &out_ffd);
    TEST_CHECK(ctx != NULL);
    if (!ctx) { return; }

    ret = flb_input_set(ctx, in_ffd,
                        "tag", "test",
                        "shared_key", "k",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        flb_stop(ctx);
    }
    flb_destroy(ctx);
}

/* 4) shared_key + users => start OK (both checks) */
void flb_test_fw_auth_shared_key_plus_users_start_ok()
{
    flb_ctx_t *ctx;
    int in_ffd, out_ffd, ret;

    ctx = fw_make_ctx_with_forward(&in_ffd, &out_ffd);
    TEST_CHECK(ctx != NULL);
    if (!ctx) { return; }

    ret = flb_input_set(ctx, in_ffd,
                        "tag", "test",
                        "shared_key", "k",
                        "security.users", "alice s3cr3t",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        flb_stop(ctx);
    }
    flb_destroy(ctx);
}

#define STREAM_DURATION_MS    4000
#define STREAM_MIN_FLUSHES    2
#define STREAM_BLOCK_RECORDS  1024

static int cb_count_flush(void *record, size_t size, void *data)
{
    (void) size;
    (void) data;

    set_output_num(get_output_num() + 1);
    flb_free(record);

    return 0;
}

/* Write the same block back-to-back on a connection for the given time */
static int stream_blocks(flb_sockfd_t fd, const char *block, size_t size,
                         int milliseconds)
{
    size_t off;
    ssize_t bytes;
    uint64_t end;
    struct flb_time tm;

    flb_time_get(&tm);
    end = flb_time_to_nanosec(&tm) + ((uint64_t) milliseconds * 1000000);

    do {
        off = 0;
        while (off < size) {
            bytes = send(fd, block + off, size - off, 0);
            if (bytes <= 0) {
                return -1;
            }
            off += bytes;
        }
        flb_time_get(&tm);
    } while (flb_time_to_nanosec(&tm) < end);

    return 0;
}

/*
 * A client that keeps writing on one connection must not hold the event loop:
 * the records of another input have to be collected and flushed while the
 * stream is active.
 */
void flb_test_forward_sustained_stream()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int in_ffd;
    int out_ffd;
    int before;
    int flushes;
    size_t size;
    size_t record_size;
    char *block;
    int root_type;
    char *record;
    char json[] = "[\"stream\", 1234567890, {\"test\":\"msg\"}]";

    clear_output_num();

    cb_data.cb = cb_count_flush;
    cb_data.data = NULL;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    /* only the records of the second input reach the test callback */
    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "dummy",
                         NULL);
    TEST_CHECK(ret == 0);

    in_ffd = flb_input(ctx->flb, (char *) "dummy", NULL);
    TEST_CHECK(in_ffd >= 0);
    ret = flb_input_set(ctx->flb, in_ffd,
                        "tag", "dummy",
                        "rate", "20",
                        NULL);
    TEST_CHECK(ret == 0);

    out_ffd = flb_output(ctx->flb, (char *) "null", NULL);
    TEST_CHECK(out_ffd >= 0);
    ret = flb_output_set(ctx->flb, out_ffd,
                         "match", "stream",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* message mode: the tag of the records is part of every entry */
    ret = flb_pack_json(&json[0], strlen(json), &record, &record_size,
                        &root_type, NULL);
    if (!TEST_CHECK(ret == 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* a block of complete records, so every write ends on a record boundary */
    size = record_size * STREAM_BLOCK_RECORDS;
    block = flb_malloc(size);
    if (!TEST_CHECK(block != NULL)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }
    for (ret = 0; ret < STREAM_BLOCK_RECORDS; ret++) {
        memcpy(block + (ret * record_size), record, record_size);
    }
    flb_free(record);

    /* use default host/port */
    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        flb_free(block);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    before = get_output_num();
    ret = stream_blocks(fd, block, size, STREAM_DURATION_MS);
    flushes = get_output_num() - before;

    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("failed to send, errno=%d", errno);
    }

    if (!TEST_CHECK(flushes >= STREAM_MIN_FLUSHES)) {
        TEST_MSG("only %d flushes observed while the stream was active",
                 flushes);
    }

    flb_free(block);
    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

#define FW_HANDSHAKE_PORT       "24124"
#define FW_HANDSHAKE_SHARED_KEY "k"
#define FW_HANDSHAKE_HOSTNAME   "client"
#define FW_HANDSHAKE_SALT       "0123456789abcdef"

/*
 * Read one MessagePack object of the handshake. Returns 0 on success, -1 if
 * the peer closed the connection first and -2 on timeout or any other error.
 */
static int fw_handshake_read(flb_sockfd_t fd, char *buf, size_t size, size_t *out_len)
{
    int ret;
    size_t off;
    size_t len = 0;
    ssize_t bytes;
    fd_set rfds;
    struct timeval tv;
    msgpack_unpacked result;

    while (len < size) {
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        tv.tv_sec = 5;
        tv.tv_usec = 0;

        ret = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (ret <= 0) {
            return -2;
        }

        bytes = recv(fd, buf + len, size - len, 0);
        if (bytes <= 0) {
            return -1;
        }
        len += bytes;

        off = 0;
        msgpack_unpacked_init(&result);
        ret = msgpack_unpack_next(&result, buf, len, &off);
        msgpack_unpacked_destroy(&result);
        if (ret == MSGPACK_UNPACK_SUCCESS) {
            *out_len = len;
            return 0;
        }
    }

    return -2;
}

/* Check that a handshake message starts with the given command */
static int fw_handshake_is_command(msgpack_object root, size_t fields, const char *cmd)
{
    msgpack_object type;

    if (root.type != MSGPACK_OBJECT_ARRAY || root.via.array.size != fields) {
        return FLB_FALSE;
    }

    type = root.via.array.ptr[0];
    if (type.type != MSGPACK_OBJECT_STR || type.via.str.size != strlen(cmd) ||
        memcmp(type.via.str.ptr, cmd, strlen(cmd)) != 0) {
        return FLB_FALSE;
    }

    return FLB_TRUE;
}

/*
 * Run a shared_key handshake where the PING digest is the expected one
 * followed by 'extra' additional bytes. Returns 1 if the server replied
 * with a successful PONG, 0 if it refused the handshake (the connection
 * was closed or the PONG reports a failure) and -1 on a test error.
 */
static int fw_handshake_with_digest_suffix(int port, int extra)
{
    int i;
    int ret;
    int accepted = 0;
    ssize_t bytes;
    size_t off = 0;
    size_t len = 0;
    char buf[1024];
    char digest[128 + 16];
    uint8_t hash[64];
    size_t length_entries[4];
    unsigned char *data_entries[4];
    static char map[] = "0123456789abcdef";
    flb_sockfd_t fd;
    msgpack_unpacked result;
    msgpack_object root;
    msgpack_object key;
    msgpack_object val;
    msgpack_object nonce;
    msgpack_sbuffer sbuf;
    msgpack_packer pck;

    if (extra < 0 || extra > 16) {
        return -1;
    }

    fd = connect_tcp(NULL, port);
    if (fd < 0) {
        return -1;
    }

    /* HELO: ["HELO", {"nonce": ..., "auth": ...}] */
    ret = fw_handshake_read(fd, buf, sizeof(buf), &len);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("no HELO received");
        flb_socket_close(fd);
        return -1;
    }

    nonce.type = MSGPACK_OBJECT_NIL;
    msgpack_unpacked_init(&result);
    ret = msgpack_unpack_next(&result, buf, len, &off);
    root = result.data;
    if (ret == MSGPACK_UNPACK_SUCCESS &&
        fw_handshake_is_command(root, 2, "HELO") == FLB_TRUE &&
        root.via.array.ptr[1].type == MSGPACK_OBJECT_MAP) {
        for (i = 0; i < root.via.array.ptr[1].via.map.size; i++) {
            key = root.via.array.ptr[1].via.map.ptr[i].key;
            val = root.via.array.ptr[1].via.map.ptr[i].val;
            if (key.type == MSGPACK_OBJECT_STR && key.via.str.size == 5 &&
                memcmp(key.via.str.ptr, "nonce", 5) == 0) {
                nonce = val;
            }
        }
    }

    if (!TEST_CHECK(nonce.type == MSGPACK_OBJECT_STR && nonce.via.str.size > 0)) {
        TEST_MSG("no nonce in HELO");
        msgpack_unpacked_destroy(&result);
        flb_socket_close(fd);
        return -1;
    }

    /* sha512_hex(shared_key_salt + hostname + nonce + shared_key) */
    data_entries[0]   = (unsigned char *) FW_HANDSHAKE_SALT;
    length_entries[0] = strlen(FW_HANDSHAKE_SALT);
    data_entries[1]   = (unsigned char *) FW_HANDSHAKE_HOSTNAME;
    length_entries[1] = strlen(FW_HANDSHAKE_HOSTNAME);
    data_entries[2]   = (unsigned char *) nonce.via.str.ptr;
    length_entries[2] = nonce.via.str.size;
    data_entries[3]   = (unsigned char *) FW_HANDSHAKE_SHARED_KEY;
    length_entries[3] = strlen(FW_HANDSHAKE_SHARED_KEY);

    ret = flb_hash_simple_batch(FLB_HASH_SHA512, 4, data_entries, length_entries,
                                hash, sizeof(hash));
    msgpack_unpacked_destroy(&result);
    if (!TEST_CHECK(ret == FLB_CRYPTO_SUCCESS)) {
        flb_socket_close(fd);
        return -1;
    }

    for (i = 0; i < 64; i++) {
        digest[i * 2]     = map[hash[i] >> 4];
        digest[i * 2 + 1] = map[hash[i] & 0x0f];
    }
    memset(digest + 128, '0', extra);

    /* PING: [type, hostname, shared_key_salt, shared_key_hexdigest, user, pass] */
    msgpack_sbuffer_init(&sbuf);
    msgpack_packer_init(&pck, &sbuf, msgpack_sbuffer_write);
    ret = msgpack_pack_array(&pck, 6);
    ret |= msgpack_pack_str_with_body(&pck, "PING", 4);
    ret |= msgpack_pack_str_with_body(&pck, FW_HANDSHAKE_HOSTNAME,
                                      strlen(FW_HANDSHAKE_HOSTNAME));
    ret |= msgpack_pack_str_with_body(&pck, FW_HANDSHAKE_SALT, strlen(FW_HANDSHAKE_SALT));
    ret |= msgpack_pack_str_with_body(&pck, digest, 128 + extra);
    ret |= msgpack_pack_str_with_body(&pck, "", 0);
    ret |= msgpack_pack_str_with_body(&pck, "", 0);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("could not pack the PING message");
        msgpack_sbuffer_destroy(&sbuf);
        flb_socket_close(fd);
        return -1;
    }

    bytes = send(fd, sbuf.data, sbuf.size, 0);
    ret = (bytes == (ssize_t) sbuf.size);
    msgpack_sbuffer_destroy(&sbuf);
    if (!TEST_CHECK(ret)) {
        TEST_MSG("could not send the whole PING message");
        flb_socket_close(fd);
        return -1;
    }

    /* PONG: [type, auth_result, reason, hostname, shared_key_hexdigest] */
    ret = fw_handshake_read(fd, buf, sizeof(buf), &len);
    if (ret == -2) {
        /* neither a PONG nor a closed connection: not a rejection */
        TEST_CHECK(ret != -2);
        TEST_MSG("no PONG and connection still open");
        accepted = -1;
    }
    else if (ret == 0) {
        off = 0;
        msgpack_unpacked_init(&result);
        ret = msgpack_unpack_next(&result, buf, len, &off);
        root = result.data;
        if (ret == MSGPACK_UNPACK_SUCCESS &&
            fw_handshake_is_command(root, 5, "PONG") == FLB_TRUE &&
            root.via.array.ptr[1].type == MSGPACK_OBJECT_BOOLEAN) {
            accepted = root.via.array.ptr[1].via.boolean ? 1 : 0;
        }
        else {
            TEST_CHECK(0);
            TEST_MSG("the reply to PING is not a PONG message");
            accepted = -1;
        }
        msgpack_unpacked_destroy(&result);
    }

    flb_socket_close(fd);

    return accepted;
}

/* The PING shared_key digest must have the exact SHA-512 hex length */
void flb_test_fw_auth_shared_key_digest_length()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    char *port = FW_HANDSHAKE_PORT;
    int ret;

    clear_output_num();

    cb_data.cb = cb_count_only;
    cb_data.data = NULL;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    if (getenv("FLB_TEST_FORWARD_PORT")) {
        port = getenv("FLB_TEST_FORWARD_PORT");
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "port", port,
                        "shared_key", FW_HANDSHAKE_SHARED_KEY,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "*",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    if (!TEST_CHECK(ret == 0)) {
        /* nothing to stop: a failed start has already joined the worker */
        TEST_MSG("could not start, is port %s in use?", port);
        flb_destroy(ctx->flb);
        flb_free(ctx);
        return;
    }

    /* digest followed by extra bytes: no successful PONG */
    ret = fw_handshake_with_digest_suffix(atoi(port), 1);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("PING with a 129 bytes digest: ret=%d", ret);
    }

    ret = fw_handshake_with_digest_suffix(atoi(port), 16);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("PING with a 144 bytes digest: ret=%d", ret);
    }

    /* exact digest: the handshake completes */
    ret = fw_handshake_with_digest_suffix(atoi(port), 0);
    if (!TEST_CHECK(ret == 1)) {
        TEST_MSG("PING with a valid digest: ret=%d", ret);
    }

    test_ctx_destroy(ctx);
}

TEST_LIST = {
    {"forward", flb_test_forward},
    {"forward_port", flb_test_forward_port},
    {"tag_prefix", flb_test_tag_prefix},
#ifdef FLB_HAVE_UNIX_SOCKET
    {"unix_path", flb_test_unix_path},
    {"unix_perm", flb_test_unix_perm},
    {"unix_symlink_refused", flb_test_unix_symlink_refused},
#endif
    {"forward_gzip", flb_test_forward_gzip},
    {"forward_zstd", flb_test_forward_zstd},
    {"forward_packedforward_payload_exceeds_limit", flb_test_forward_packedforward_payload_exceeds_limit},
    {"forward_decompressed_payload_exceeds_limit", flb_test_forward_decompressed_payload_exceeds_limit},
    {"issue_10946", flb_test_threaded_forward_issue_10946},
    {"sustained_stream", flb_test_forward_sustained_stream},
    {"fw_auth_users_only_fail_start", flb_test_fw_auth_users_only_fail_start},
    {"fw_auth_empty_shared_key_plus_users_start_ok", flb_test_fw_auth_empty_shared_key_plus_users_start_ok},
    {"fw_auth_shared_key_only_start_ok", flb_test_fw_auth_shared_key_only_start_ok},
    {"fw_auth_shared_key_plus_users_start_ok", flb_test_fw_auth_shared_key_plus_users_start_ok},
    {"fw_auth_shared_key_digest_length", flb_test_fw_auth_shared_key_digest_length},
    {NULL, NULL}
};
