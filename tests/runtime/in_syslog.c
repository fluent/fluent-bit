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
#include <fluent-bit/flb_socket.h>
#include <fluent-bit/flb_parser.h>
#include <sys/types.h>
#include <sys/stat.h>
#ifdef FLB_HAVE_UNIX_SOCKET
#include <sys/socket.h>
#include <sys/un.h>
#endif
#ifndef _WIN32
#include <sys/select.h>
#endif
#include <fcntl.h>
#include <limits.h>
#include "flb_tests_runtime.h"

#define DPATH            FLB_TESTS_DATA_PATH "/data/common"

/* Examples from RFCs */
#define RFC5424_EXAMPLE_1 "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - 'su root' failed for lonvick on /dev/pts/8\n"
#define RFC3164_EXAMPLE_1 "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8\n"

char *RFC5424_EXPECTED_STRS_1[] = {"\"pri\":\"34\"", "\"message\":\"'su root' failed for lonvick on /dev/pts/8\"",
                                   "\"host\":\"mymachine.example.com\"", "\"msgid\":\"ID47\"","\"time\":\"2003-10-11T22:14:15.003Z\"",
                                   "\"ident\":\"su\""
};

char *RFC5424_EXPECTED_STRS_TCP[] = {"\"pri\":\"34\"", "\"message\":\"'su root' failed for lonvick on /dev/pts/8\"",
                                     "\"host\":\"mymachine.example.com\"", "\"msgid\":\"ID47\"","\"time\":\"2003-10-11T22:14:15.003Z\"",
                                     "\"ident\":\"su\"",
                                     "\"source_host\":\"tcp://"
};

char *RFC5424_EXPECTED_STRS_UDP[] = {"\"pri\":\"34\"", "\"message\":\"'su root' failed for lonvick on /dev/pts/8\"",
                                     "\"host\":\"mymachine.example.com\"", "\"msgid\":\"ID47\"","\"time\":\"2003-10-11T22:14:15.003Z\"",
                                     "\"ident\":\"su\"",
                                     "\"source_host\":\"udp://"
};

char *RFC3164_EXPECTED_STRS_1[] = {"\"pri\":\"34\"", "\"message\":\"'su root' failed for lonvick on /dev/pts/8\"",
                                   "\"host\":\"mymachine\"", "\"time\":\"Oct 11 22:14:15\"", "\"ident\":\"su\""
};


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

struct str_list {
    size_t size;
    char **lists;
};

/* Callback to check expected results */
static int cb_check_json_str_list(void *record, size_t size, void *data)
{
    char *p;
    char *result;
    int num = get_output_num();
    size_t i;
    struct str_list *l = (struct str_list*)data;

    if (!TEST_CHECK(l != NULL)) {
        flb_error("Data is NULL");
        flb_free(record);
        return 0;
    }
    set_output_num(num+1);

    result = (char *) record;

    for (i=0; i<l->size; i++) {
        p = strstr(result, l->lists[i]);
        if(!TEST_CHECK(p != NULL)) {
            flb_error("Expected to find: '%s' in result '%s'",
                      l->lists[i], result);
        }
    }
    flb_free(record);
    return 0;
}

static struct test_ctx *test_ctx_create(struct flb_lib_out_cb *data)
{
    int i_ffd;
    int o_ffd;
    int ret;
    struct test_ctx *ctx = NULL;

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
                    "Parsers_File", DPATH "/parsers.conf",
                    NULL);

    /* Input */
    i_ffd = flb_input(ctx->flb, (char *) "syslog", NULL);
    TEST_CHECK(i_ffd >= 0);
    ctx->i_ffd = i_ffd;

    /* Output */
    o_ffd = flb_output(ctx->flb, (char *) "lib", (void *) data);
    ctx->o_ffd = o_ffd;
    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    return ctx;
}

#define PARSER_NAME_RFC5424 "syslog-rfc5424"
#define PARSER_NAME_RFC3164 "syslog-rfc3164"

static void test_ctx_destroy(struct test_ctx *ctx)
{
    TEST_CHECK(ctx != NULL);

    sleep(1);
    flb_stop(ctx->flb);
    flb_destroy(ctx->flb);
    flb_free(ctx);
}

#define DEFAULT_HOST "127.0.0.1"
#define DEFAULT_PORT 5140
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

#ifdef FLB_HAVE_UNIX_SOCKET
static flb_sockfd_t connect_tcp_unix(char *path)
{
    flb_sockfd_t fd;
    struct sockaddr_un sun;
    int ret;

    if (!TEST_CHECK(path != NULL)) {
        TEST_MSG("path is NULL");
        return -1;
    }

    memset(&sun, 0, sizeof(sun));
    fd = socket(AF_LOCAL, SOCK_STREAM, 0);
    if (!TEST_CHECK(fd >= 0)) {
        TEST_MSG("failed to socket. path=%s errno=%d", path, errno);
        return -1;
    }

    sun.sun_family = AF_LOCAL;
    strcpy(sun.sun_path, path);
    ret = connect(fd, (const struct sockaddr *)&sun, sizeof(sun));
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("failed to connect. path=%s errno=%d", path, errno);
        flb_socket_close(fd);
        return -1;
    }
    return fd;
}

static flb_sockfd_t init_udp_unix(char *path, struct sockaddr_un *sun)
{
    flb_sockfd_t fd;
    int ret;

    if (!TEST_CHECK(path != NULL)) {
        TEST_MSG("path is NULL");
        return -1;
    }
    if (!TEST_CHECK(sun != NULL)) {
        TEST_MSG("sun is NULL");
        return -1;
    }

    memset(sun, 0, sizeof(struct sockaddr_un));
    fd = socket(AF_LOCAL, SOCK_DGRAM, 0);
    if (!TEST_CHECK(fd >= 0)) {
        TEST_MSG("failed to socket. path=%s errno=%d", path, errno);
        return -1;
    }

    sun->sun_family = AF_LOCAL;
    strcpy(sun->sun_path, path);
    ret = connect(fd, (const struct sockaddr *)sun, sizeof(struct sockaddr_un));
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("failed to connect. path=%s errno=%d", path, errno);
        flb_socket_close(fd);
        return -1;
    }
    return fd;
}
#endif

static int init_udp(char *in_host, int in_port, struct sockaddr_in *addr)
{
    int port = in_port;
    char *host = in_host;
    flb_sockfd_t fd;

    if (host == NULL) {
        host = DEFAULT_HOST;
    }
    if (port < 0) {
        port = DEFAULT_PORT;
    }

    memset(addr, 0, sizeof(struct sockaddr_in));
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (!TEST_CHECK(fd >= 0)) {
        TEST_MSG("failed to socket. host=%s port=%d errno=%d", host, port, errno);
        return -1;
    }

    addr->sin_family = AF_INET;
    addr->sin_addr.s_addr = inet_addr(host);
    addr->sin_port = htons(port);

    return fd;
}

/* Copy src into dst, stripping a single trailing '\n' if present; return len */
static size_t rstrip_nl_copy(char *dst, size_t dstsz, const char *src)
{
    size_t n = strlen(src);
    if (n > 0 && src[n - 1] == '\n') {
        n -= 1;
    }
    if (n + 1 > dstsz) {
        n = dstsz - 1;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
    return n;
}

/* Build one octet-counted frame into 'out' as: "<len> " + msg [+ '\n' if add_lf] */
/* Returns total bytes written (excluding terminal '\0' in 'out') */
static size_t build_octet_frame(char *out, size_t outsz,
                                const char *msg, int add_lf)
{
    char tmp[2048];
    size_t mlen = 0;
    char hdr[64];
    int  hlen = 0;
    size_t need = 0;

    mlen = rstrip_nl_copy(tmp, sizeof(tmp), msg);
    hlen = snprintf(hdr, sizeof(hdr), "%zu ", mlen);
    need = (size_t)hlen + mlen + (add_lf ? 1 : 0);

    if (need + 1 > outsz) {
        /* truncate conservatively if buffer too small (shouldn't happen in tests) */
        need = outsz - 1;
        add_lf = 0;
        if ((size_t)hlen > need) {
            hlen = (int)need;
        }
    }

    memcpy(out, hdr, hlen);
    memcpy(out + hlen, tmp, mlen);
    if (add_lf) {
        out[hlen + mlen] = '\n';
    }
    out[need] = '\0';
    return need;
}

/* Build two consecutive octet-counted frames into one buffer */
static size_t build_two_frames(char *out, size_t outsz,
                               const char *msg1, const char *msg2,
                               int add_lf_for_each)
{
    size_t off = 0;
    off += build_octet_frame(out + off, outsz - off, msg1, add_lf_for_each);
    off += build_octet_frame(out + off, outsz - off, msg2, add_lf_for_each);
    return off;
}

void flb_test_syslog_tcp()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;

    struct str_list expected = {
                                .size = sizeof(RFC5424_EXPECTED_STRS_1)/sizeof(char*),
                                .lists = &RFC5424_EXPECTED_STRS_1[0],
    };

    char *buf = RFC5424_EXAMPLE_1;
    size_t size = strlen(buf);

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "mode", "tcp",
                        "parser", PARSER_NAME_RFC5424,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* use default host/port */
    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    w_size = send(fd, buf, size, 0);
    if (!TEST_CHECK(w_size == size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

void flb_test_syslog_tcp_port()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;
    char *port = "15140";

    struct str_list expected = {
                                .size = sizeof(RFC5424_EXPECTED_STRS_1)/sizeof(char*),
                                .lists = &RFC5424_EXPECTED_STRS_1[0],
    };

    char *buf = RFC5424_EXAMPLE_1;
    size_t size = strlen(buf);

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "mode", "tcp",
                        "Port", port,
                        "parser", PARSER_NAME_RFC5424,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* use default host/port */
    fd = connect_tcp(NULL, atoi(port));
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    w_size = send(fd, buf, size, 0);
    if (!TEST_CHECK(w_size == size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

void flb_test_syslog_tcp_source_address()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;

    struct str_list expected = {
                                .size = sizeof(RFC5424_EXPECTED_STRS_TCP)/sizeof(char*),
                                .lists = &RFC5424_EXPECTED_STRS_TCP[0],
    };

    char *buf = RFC5424_EXAMPLE_1;
    size_t size = strlen(buf);

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "mode", "tcp",
                        "source_address_key", "source_host",
                        "parser", PARSER_NAME_RFC5424,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* use default host/port */
    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    w_size = send(fd, buf, size, 0);
    if (!TEST_CHECK(w_size == size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

void flb_test_syslog_unknown_mode()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int ret;

    struct str_list expected = {
                                .size = sizeof(RFC5424_EXPECTED_STRS_1)/sizeof(char*),
                                .lists = &RFC5424_EXPECTED_STRS_1[0],
    };


    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "mode", "UNKNOWN",
                        "parser", PARSER_NAME_RFC5424,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    if(!TEST_CHECK(ret != 0)) {
        TEST_MSG("flb_start should be failed");
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* free ctx directly to avoid calling flb_stop */
    flb_destroy(ctx->flb);
    flb_free(ctx);
}

#ifdef FLB_HAVE_UNIX_SOCKET
void flb_test_syslog_unix_perm()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    int ret;
    char *unix_path = "in_syslog_unix";
    struct stat sb;
    struct str_list expected = {
                                .size = sizeof(RFC5424_EXPECTED_STRS_1)/sizeof(char*),
                                .lists = &RFC5424_EXPECTED_STRS_1[0],
    };


    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "path", unix_path,
                        "unix_perm", "0600",
                        "parser", PARSER_NAME_RFC5424,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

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

    test_ctx_destroy(ctx);
}

void flb_test_syslog_unix_symlink_refused()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct stat sb;
    int fd;
    int ret;
    const char *unix_path = "in_syslog_symlink";
    const char *victim_path = "in_syslog_symlink_victim";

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

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = NULL;
    ctx = test_ctx_create(&cb_data);
    TEST_CHECK(ctx != NULL);
    if (ctx != NULL) {
        ret = flb_input_set(ctx->flb, ctx->i_ffd,
                            "path", unix_path, "unix_perm", "0666",
                            "parser", PARSER_NAME_RFC5424, NULL);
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
#endif

void flb_test_syslog_udp()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct sockaddr_in addr;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;

    struct str_list expected = {
                                .size = sizeof(RFC5424_EXPECTED_STRS_1)/sizeof(char*),
                                .lists = &RFC5424_EXPECTED_STRS_1[0],
    };

    char *buf = RFC5424_EXAMPLE_1;
    size_t size = strlen(buf);

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "mode", "udp",
                        "parser", PARSER_NAME_RFC5424,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* use default host/port */
    fd = init_udp(NULL, -1, &addr);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    w_size = sendto(fd, buf, size, 0, (const struct sockaddr *)&addr, sizeof(addr));
    if (!TEST_CHECK(w_size == size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

void flb_test_syslog_udp_port()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct sockaddr_in addr;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;
    char *port = "15140";

    struct str_list expected = {
                                .size = sizeof(RFC5424_EXPECTED_STRS_1)/sizeof(char*),
                                .lists = &RFC5424_EXPECTED_STRS_1[0],
    };

    char *buf = RFC5424_EXAMPLE_1;
    size_t size = strlen(buf);

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "mode", "udp",
                        "Port", port,
                        "parser", PARSER_NAME_RFC5424,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* use default host/port */
    fd = init_udp(NULL, atoi(port), &addr);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    w_size = sendto(fd, buf, size, 0, (const struct sockaddr *)&addr, sizeof(addr));
    if (!TEST_CHECK(w_size == size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

void flb_test_syslog_udp_source_address()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct sockaddr_in addr;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;

    struct str_list expected = {
                                .size = sizeof(RFC5424_EXPECTED_STRS_UDP)/sizeof(char*),
                                .lists = &RFC5424_EXPECTED_STRS_UDP[0],
    };

    char *buf = RFC5424_EXAMPLE_1;
    size_t size = strlen(buf);

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "mode", "udp",
                        "source_address_key", "source_host",
                        "parser", PARSER_NAME_RFC5424,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* use default host/port */
    fd = init_udp(NULL, -1, &addr);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    w_size = sendto(fd, buf, size, 0, (const struct sockaddr *)&addr, sizeof(addr));
    if (!TEST_CHECK(w_size == size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

#ifdef FLB_HAVE_UNIX_SOCKET
void flb_test_syslog_tcp_unix()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;
    char *unix_path = "in_syslog_unix";

    struct str_list expected = {
                                .size = sizeof(RFC5424_EXPECTED_STRS_1)/sizeof(char*),
                                .lists = &RFC5424_EXPECTED_STRS_1[0],
    };

    char *buf = RFC5424_EXAMPLE_1;
    size_t size = strlen(buf);

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "mode", "unix_tcp",
                        "path", unix_path,
                        "parser", PARSER_NAME_RFC5424,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* use default host/port */
    fd = connect_tcp_unix(unix_path);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    w_size = send(fd, buf, size, 0);
    if (!TEST_CHECK(w_size == size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

void flb_test_syslog_udp_unix()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct sockaddr_un sun;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;
    char *unix_path = "in_syslog_unix";

    struct str_list expected = {
                                .size = sizeof(RFC5424_EXPECTED_STRS_1)/sizeof(char*),
                                .lists = &RFC5424_EXPECTED_STRS_1[0],
    };

    char *buf = RFC5424_EXAMPLE_1;
    size_t size = strlen(buf);

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "mode", "unix_udp",
                        "path", unix_path,
                        "parser", PARSER_NAME_RFC5424,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    fd = init_udp_unix(unix_path, &sun);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    w_size = sendto(fd, buf, size, 0, (const struct sockaddr *)&sun, sizeof(sun));
    if (!TEST_CHECK(w_size == size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}
#endif

void flb_test_syslog_rfc3164()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;

    struct str_list expected = {
                                .size = sizeof(RFC3164_EXPECTED_STRS_1)/sizeof(char*),
                                .lists = &RFC3164_EXPECTED_STRS_1[0],
    };

    char *buf = RFC3164_EXAMPLE_1;
    size_t size = strlen(buf);

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "mode", "tcp",
                        "parser", PARSER_NAME_RFC3164,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* use default host/port */
    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    w_size = send(fd, buf, size, 0);
    if (!TEST_CHECK(w_size == size)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

void flb_test_syslog_tcp_octet_counting()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;

    struct str_list expected = {
        .size  = sizeof(RFC5424_EXPECTED_STRS_1)/sizeof(char*),
        .lists = &RFC5424_EXPECTED_STRS_1[0],
    };

    char frame[4096];
    size_t fsize = 0;

    fsize = build_octet_frame(frame, sizeof(frame), RFC5424_EXAMPLE_1, /*add_lf=*/0);
    clear_output_num();
    cb_data.cb   = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "mode", "tcp",
                        "format", "octet_counting",
                        "parser", PARSER_NAME_RFC5424,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    w_size = send(fd, frame, fsize, 0);
    if (!TEST_CHECK(w_size == (ssize_t)fsize)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    flb_time_msleep(500);
    num = get_output_num();
    if (!TEST_CHECK(num > 0)) {
        TEST_MSG("no outputs (octet_counting single)");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

/* -------- TCP + RFC6587 octet-counting: frame with trailing LF -------- */
void flb_test_syslog_tcp_octet_counting_lf()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;

    struct str_list expected = {
        .size  = sizeof(RFC5424_EXPECTED_STRS_1)/sizeof(char*),
        .lists = &RFC5424_EXPECTED_STRS_1[0],
    };

    char frame[4096];
    size_t fsize = 0;

    fsize = build_octet_frame(frame, sizeof(frame), RFC5424_EXAMPLE_1, /*add_lf=*/1);
    clear_output_num();
    cb_data.cb   = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "mode", "tcp",
                        "format", "octet_counting",
                        "parser", PARSER_NAME_RFC5424,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    w_size = send(fd, frame, fsize, 0);
    if (!TEST_CHECK(w_size == (ssize_t)fsize)) {
        TEST_MSG("failed to send, errno=%d", errno);
        flb_socket_close(fd);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    flb_time_msleep(500);
    num = get_output_num();
    if (!TEST_CHECK(num > 0)) {
        TEST_MSG("no outputs (octet_counting + LF)");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

/* -------- TCP + RFC6587 octet-counting: fragmented send (header then body) -------- */
void flb_test_syslog_tcp_octet_counting_fragmented()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;

    struct str_list expected = {
        .size  = sizeof(RFC5424_EXPECTED_STRS_1)/sizeof(char*),
        .lists = &RFC5424_EXPECTED_STRS_1[0],
    };

    char msg[2048];
    size_t mlen = 0;
    char hdr[64];
    int  hlen = 0;

    mlen = rstrip_nl_copy(msg, sizeof(msg), RFC5424_EXAMPLE_1);
    hlen = snprintf(hdr, sizeof(hdr), "%zu ", mlen);

    clear_output_num();
    cb_data.cb   = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "mode", "tcp",
                        "format", "octet_counting",
                        "parser", PARSER_NAME_RFC5424,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* Send header only first */
    w_size = send(fd, hdr, (size_t)hlen, 0);
    if (!TEST_CHECK(w_size == hlen)) {
        TEST_MSG("failed to send header, errno=%d", errno);
        flb_socket_close(fd);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }
    /* Give the input a moment to hit 'need more bytes' path */
    flb_time_msleep(50);

    /* Now send body */
    w_size = send(fd, msg, mlen, 0);
    if (!TEST_CHECK(w_size == (ssize_t)mlen)) {
        TEST_MSG("failed to send body, errno=%d", errno);
        flb_socket_close(fd);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    flb_time_msleep(500);
    num = get_output_num();
    if (!TEST_CHECK(num > 0)) {
        TEST_MSG("no outputs (octet_counting fragmented)");
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

/* -------- TCP + RFC6587 octet-counting: two frames back-to-back -------- */
void flb_test_syslog_tcp_octet_counting_multi()
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    flb_sockfd_t fd;
    int ret;
    int num;
    ssize_t w_size;

    struct str_list expected = {
        .size  = sizeof(RFC5424_EXPECTED_STRS_1)/sizeof(char*),
        .lists = &RFC5424_EXPECTED_STRS_1[0],
    };

    char frames[8192];
    size_t fsize = 0;

    fsize = build_two_frames(frames, sizeof(frames),
                             RFC5424_EXAMPLE_1, RFC5424_EXAMPLE_1,
                             /*add_lf_for_each=*/0);

    clear_output_num();
    cb_data.cb   = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "mode", "tcp",
                        "format", "octet_counting",
                        "parser", PARSER_NAME_RFC5424,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    w_size = send(fd, frames, fsize, 0);
    if (!TEST_CHECK(w_size == (ssize_t)fsize)) {
        TEST_MSG("failed to send frames, errno=%d", errno);
        flb_socket_close(fd);
        test_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    flb_time_msleep(500);
    num = get_output_num();
    if (!TEST_CHECK(num >= 2)) {
        TEST_MSG("expected at least 2 outputs (octet_counting multi), got %d", num);
    }

    flb_socket_close(fd);
    test_ctx_destroy(ctx);
}

/* Check every record in order, including unexpected truncated duplicates. */
static int cb_check_stream_records(void *record, size_t size, void *data)
{
    struct str_list *expected = data;
    int index;

    pthread_mutex_lock(&result_mutex);
    index = num_output++;
    if (TEST_CHECK(index < expected->size)) {
        TEST_CHECK(strstr(record, expected->lists[index]) != NULL);
        TEST_MSG("record %d: expected %s, got %.*s", index,
                 expected->lists[index], (int) size, (char *) record);
    }
    pthread_mutex_unlock(&result_mutex);
    flb_free(record);
    return 0;
}

static void wait_stream_records(int count)
{
    int attempt;

    for (attempt = 0; attempt < 100 && get_output_num() < count; attempt++) {
        flb_time_msleep(50);
    }
    TEST_CHECK(get_output_num() == count);
}

static void check_stream_framing(const char *payload, size_t size, int invalid_length)
{
    struct flb_lib_out_cb cb_data;
    struct test_ctx *ctx;
    struct flb_parser *parser;
    flb_sockfd_t fd;
    fd_set read_fds;
    struct timeval timeout;
    char byte;
    int ret;
    char *newline_records[] = {"\"message\":\"first\"", "\"message\":\"second\"",
                               "\"message\":\"partial\""};
    char *octet_records[] = {"\"message\":\"hello\"", "\"message\":\"world\""};
    struct str_list expected;

    expected.size = invalid_length ? 2 : 3;
    expected.lists = invalid_length ? octet_records : newline_records;
    clear_output_num();
    cb_data.cb = cb_check_stream_records;
    cb_data.data = &expected;
    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        return;
    }

    parser = flb_parser_create("stream_passthrough", "regex", "^(?<message>.*)$",
                               FLB_TRUE, NULL, NULL, NULL, FLB_FALSE, FLB_TRUE,
                               FLB_FALSE, FLB_FALSE, NULL, 0, NULL, ctx->flb->config);
    if (!TEST_CHECK(parser != NULL)) {
        test_ctx_destroy(ctx);
        return;
    }
    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                       "mode", "tcp", "parser", "stream_passthrough",
                       "buffer_chunk_size", invalid_length ? "256" : "8",
                       "buffer_max_size", "256",
                       "format", invalid_length ? "octet_counting" : "newline", NULL);
    TEST_CHECK(ret == 0);
    ret = flb_start(ctx->flb);
    if (!TEST_CHECK(ret == 0)) {
        test_ctx_destroy(ctx);
        return;
    }
    fd = connect_tcp(NULL, -1);
    if (!TEST_CHECK(fd >= 0)) {
        test_ctx_destroy(ctx);
        return;
    }
    TEST_CHECK(send(fd, payload, size, 0) == (ssize_t) size);

    if (invalid_length) {
        /* Bound the wait: the broken implementation leaves the socket open. */
        FD_ZERO(&read_fds);
        FD_SET(fd, &read_fds);
        timeout.tv_sec = 5;
        timeout.tv_usec = 0;
        ret = select((int) (fd + 1), &read_fds, NULL, NULL, &timeout);
        if (TEST_CHECK(ret == 1)) {
            TEST_CHECK(recv(fd, &byte, 1, 0) == 0);
        }
        flb_socket_close(fd);
        wait_stream_records(1);
        /* Only the malformed connection is rejected; a new one still works. */
        fd = connect_tcp(NULL, -1);
        if (TEST_CHECK(fd >= 0)) {
            TEST_CHECK(send(fd, "5 world", 7, 0) == 7);
        }
    }
    else {
        wait_stream_records(2);
        /* Complete the partial message retained after the empty delimiters. */
        TEST_CHECK(send(fd, "tial\n\n", 6, 0) == 6);
    }
    wait_stream_records((int) expected.size);
    if (fd >= 0) {
        flb_socket_close(fd);
    }
    test_ctx_destroy(ctx);
    TEST_CHECK(get_output_num() == expected.size);
}

void flb_test_syslog_tcp_empty_lines(void)
{
    const char payload[] = "\n\nfirst\n\n\nsecond\npar";

    check_stream_framing(payload, sizeof(payload) - 1, FLB_FALSE);
}

void flb_test_syslog_tcp_empty_nul_frames(void)
{
    const char payload[] = "\0\0first\0\0\0second\0par";

    check_stream_framing(payload, sizeof(payload) - 1, FLB_FALSE);
}

void flb_test_syslog_tcp_zero_octet_count(void)
{
    const char payload[] = "5 hello0 7 goodbye";

    check_stream_framing(payload, sizeof(payload) - 1, FLB_TRUE);
}

void flb_test_syslog_tcp_missing_octet_count(void)
{
    const char payload[] = "5 hello 7 goodbye";

    check_stream_framing(payload, sizeof(payload) - 1, FLB_TRUE);
}

void flb_test_syslog_tcp_octet_counting_leading_zero(void)
{
    const char payload[] = "5 hello01 7 goodbye";

    check_stream_framing(payload, sizeof(payload) - 1, FLB_TRUE);
}

void flb_test_syslog_buffer_limits(void)
{
    flb_ctx_t *ctx;
    int input;
    int ret;
    size_t i;
    char limit[32];
    char above_limit[32];
    struct {
        char *chunk;
        char *maximum;
        int valid;
    } cases[] = {
        {"0", "0", FLB_FALSE},
        {"1", "0", FLB_FALSE},
        {"-1", "0", FLB_FALSE},
        {above_limit, "0", FLB_FALSE},
        {"3000000000", "0", FLB_FALSE},
        {"4294967296", "0", FLB_FALSE},
        {"4294967304", "0", FLB_FALSE},
        {"-4294967288", "0", FLB_FALSE},
        {"8", above_limit, FLB_FALSE},
        {"8", "4294967296", FLB_FALSE},
        {"8", "4294967304", FLB_FALSE},
        {"8", "-4294967296", FLB_FALSE},
        {"8", "-1", FLB_FALSE},
        {"2147483648", "4294967296", FLB_FALSE},
        {"2", "0", FLB_TRUE},
        {"1k", "2k", FLB_TRUE},
        {"8", limit, FLB_TRUE},
        {limit, "0", FLB_TRUE}
    };

    snprintf(limit, sizeof(limit), "%i", INT_MAX);
    snprintf(above_limit, sizeof(above_limit), "%zu", (size_t) INT_MAX + 1);

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        ctx = flb_create();
        if (!TEST_CHECK(ctx != NULL)) {
            return;
        }
        flb_service_set(ctx, "Log_Level", "error", "Grace", "1",
                        "Parsers_File", DPATH "/parsers.conf", NULL);
        input = flb_input(ctx, "syslog", NULL);
        TEST_CHECK(input >= 0);
        ret = flb_input_set(ctx, input, "mode", "tcp", "listen", "127.0.0.1",
                            "port", "0", "parser", PARSER_NAME_RFC5424,
                            "buffer_chunk_size", cases[i].chunk,
                            "buffer_max_size", cases[i].maximum, NULL);
        TEST_CHECK(ret == 0);

        /* TCP allocates its buffer only on accept: test large limits cheaply. */
        ret = flb_start(ctx);
        TEST_CHECK(cases[i].valid ? ret == 0 : ret != 0);
        TEST_MSG("chunk=%s maximum=%s start=%i", cases[i].chunk, cases[i].maximum, ret);
        if (ret == 0) {
            flb_stop(ctx);
        }
        flb_destroy(ctx);
    }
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
void flb_test_syslog_tcp_sustained_stream()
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
    char *record = RFC3164_EXAMPLE_1;

    clear_output_num();

    cb_data.cb = cb_count_flush;
    cb_data.data = NULL;

    ctx = test_ctx_create(&cb_data);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "tag", "stream",
                        "mode", "tcp",
                        "parser", PARSER_NAME_RFC3164,
                        NULL);
    TEST_CHECK(ret == 0);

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

    record_size = strlen(record);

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

TEST_LIST = {
    {"syslog_buffer_limits", flb_test_syslog_buffer_limits},
    {"syslog_tcp_octet_counting_leading_zero", flb_test_syslog_tcp_octet_counting_leading_zero},
    {"syslog_tcp_empty_lines", flb_test_syslog_tcp_empty_lines},
    {"syslog_tcp_empty_nul_frames", flb_test_syslog_tcp_empty_nul_frames},
    {"syslog_tcp_zero_octet_count", flb_test_syslog_tcp_zero_octet_count},
    {"syslog_tcp_missing_octet_count", flb_test_syslog_tcp_missing_octet_count},
    {"syslog_tcp", flb_test_syslog_tcp},
    {"syslog_udp", flb_test_syslog_udp},
    {"syslog_tcp_port", flb_test_syslog_tcp_port},
    {"syslog_tcp_source_address", flb_test_syslog_tcp_source_address},
    {"syslog_udp_port", flb_test_syslog_udp_port},
    {"syslog_udp_source_address", flb_test_syslog_udp_source_address},
    {"syslog_unknown_mode", flb_test_syslog_unknown_mode},
#ifdef FLB_HAVE_UNIX_SOCKET
    {"syslog_unix_perm", flb_test_syslog_unix_perm},
    {"syslog_unix_symlink_refused", flb_test_syslog_unix_symlink_refused},
#endif
    {"syslog_rfc3164", flb_test_syslog_rfc3164},
#ifdef FLB_HAVE_UNIX_SOCKET
    {"syslog_tcp_unix", flb_test_syslog_tcp_unix},
#ifndef FLB_SYSTEM_MACOS
    {"syslog_udp_unix", flb_test_syslog_udp_unix},
#endif
#endif
    {"syslog_tcp_octet_counting", flb_test_syslog_tcp_octet_counting},
    {"syslog_tcp_octet_counting_lf", flb_test_syslog_tcp_octet_counting_lf},
    {"syslog_tcp_octet_counting_fragmented", flb_test_syslog_tcp_octet_counting_fragmented},
    {"syslog_tcp_octet_counting_multi", flb_test_syslog_tcp_octet_counting_multi},
    {"syslog_tcp_sustained_stream", flb_test_syslog_tcp_sustained_stream},
    {NULL, NULL}
};
