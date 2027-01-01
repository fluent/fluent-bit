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

/*
Approach for this tests is basing on filter_kubernetes tests
*/

#include <fluent-bit.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_pthread.h>
#include <fluent-bit/flb_compat.h>
#ifdef FLB_HAVE_UNICODE_ENCODER
#include <fluent-bit/flb_unicode.h>
#endif
#include <stdlib.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <string.h>
#ifdef _WIN32
#include <io.h>
#include <sys/utime.h>
#include <fluent-bit/flb_file.h>
#include "../../plugins/in_tail/win32/interface.h"
#endif
#include "flb_tests_runtime.h"
#ifdef __linux__
#include "../../plugins/in_tail/tail_file.h"
#endif

#ifdef _WIN32
#define fsync _commit
#ifndef S_IRUSR
#define S_IRUSR _S_IREAD
#endif
#ifndef S_IWUSR
#define S_IWUSR _S_IWRITE
#endif
#ifndef S_IRGRP
#define S_IRGRP 0
#endif
#ifndef S_IWGRP
#define S_IWGRP 0
#endif
#ifndef S_IRWXU
#define S_IRWXU (S_IRUSR | S_IWUSR)
#endif
#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif

static int flb_test_utimensat(int dirfd, const char *path,
                              const struct timespec times[2], int flags)
{
    struct _utimbuf tm;

    (void) dirfd;
    (void) flags;

    tm.actime = times[0].tv_sec;
    tm.modtime = times[1].tv_sec;

    return _utime(path, &tm);
}

#define utimensat flb_test_utimensat
#endif

#ifndef FLB_SYSTEM_WINDOWS
#include "../../plugins/in_tail/tail_config.h"
#include "../../plugins/in_tail/tail_file_internal.h"
#endif

#define NEW_LINE "\n"
#define PATH_SEPARATOR "/"

#define DPATH_COMMON       FLB_TESTS_DATA_PATH "/data/common"

#ifdef _WIN32
    #define TIME_EPSILON_MS 30
#else
    #define TIME_EPSILON_MS 10
#endif

struct test_tail_ctx {
    flb_ctx_t *flb;    /* Fluent Bit library context */
    int i_ffd;         /* Input fd  */
    int o_ffd;         /* Output fd */
    char **filepaths;
    int *fds;
    int fd_num;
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

static int cb_count_msgpack(void *record, size_t size, void *data)
{
    msgpack_unpacked result;
    size_t off = 0;

    /* Iterate each item array and apply rules */
    msgpack_unpacked_init(&result);
    while (msgpack_unpack_next(&result, record, size, &off) == MSGPACK_UNPACK_SUCCESS) {
        pthread_mutex_lock(&result_mutex);
        num_output++;
        /*
        msgpack_object_print(stdout, result.data);
        puts(NEW_LINE);
        */
        pthread_mutex_unlock(&result_mutex);
    }
    msgpack_unpacked_destroy(&result);

    flb_free(record);
    return 0;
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
        TEST_MSG("Data is NULL");
        flb_free(record);
        return 0;
    }


    set_output_num(num+1);

    result = (char *) record;

    for (i=0; i<l->size; i++) {
        p = strstr(result, l->lists[i]);
        if(!TEST_CHECK(p != NULL)) {
            TEST_MSG("Expected to find: '%s' in result '%s'",
                      l->lists[i], result);
        }
    }

    flb_free(record);
    return 0;
}

static struct test_tail_ctx *test_tail_ctx_create(struct flb_lib_out_cb *data,
                                                  char **paths, int path_num, int override)
{
    int i_ffd;
    int o_ffd;
    int i;
    int j;
    int fd;
    int o_flags;
    struct test_tail_ctx *ctx = NULL;

    if (!TEST_CHECK(data != NULL)){
        TEST_MSG("data is NULL");
        return NULL;
    }

    ctx = flb_malloc(sizeof(struct test_tail_ctx));
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("malloc failed");
        flb_errno();
        return NULL;
    }
    ctx->fds = NULL;
    ctx->filepaths = NULL;
    ctx->fd_num = path_num;

    /* Service config */
    ctx->flb = flb_create();
    flb_service_set(ctx->flb,
                    "Flush", "0.200000000",
                    "Grace", "1",
                    "Log_Level", "info",
                    "Parsers_File", DPATH_COMMON "/parsers.conf",
                    NULL);

    /* Input */
    i_ffd = flb_input(ctx->flb, (char *) "tail", NULL);
    TEST_CHECK(i_ffd >= 0);
    ctx->i_ffd = i_ffd;

    /* Output */
    o_ffd = flb_output(ctx->flb, (char *) "lib", (void *) data);
    ctx->o_ffd = o_ffd;

    /* open() flags */
    o_flags = O_RDWR | O_CREAT;
#ifdef FLB_SYSTEM_WINDOWS
    o_flags |= O_BINARY;
#endif

    if (paths != NULL) {
        ctx->fds = flb_malloc(sizeof(int) * path_num);
        ctx->filepaths = paths;
        if (!TEST_CHECK(ctx->fds != NULL)) {
            TEST_MSG("malloc failed");
            flb_destroy(ctx->flb);
            flb_free(ctx);
            flb_errno();
            return NULL;
        }

        for (i=0; i<path_num; i++) {
            if (override) {
                unlink(paths[i]);
            }
            else {
                o_flags |= O_APPEND;
            }

            fd = open(paths[i], o_flags, S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP);
            if (!TEST_CHECK(fd >= 0)) {
                TEST_MSG("open failed. errno=%d path[%d]=%s", errno, i, paths[i]);
                flb_destroy(ctx->flb);
                for (j=0; j<i; j++) {
                    close(ctx->fds[j]);
                }
                flb_free(ctx->fds);
                flb_free(ctx);
                flb_errno();
                return NULL;
            }
            ctx->fds[i] = fd;
        }
    }

    return ctx;
}

static void test_tail_ctx_destroy(struct test_tail_ctx *ctx)
{
    int i;
    TEST_CHECK(ctx != NULL);

    if (ctx->fds != NULL) {
        for (i=0; i <ctx->fd_num; i++) {
            close(ctx->fds[i]);
            unlink(ctx->filepaths[i]);
        }
        flb_free(ctx->fds);
    }

    sleep(1);
    flb_stop(ctx->flb);
    flb_destroy(ctx->flb);
    flb_free(ctx);
}

static ssize_t write_msg(struct test_tail_ctx *ctx, char *msg, size_t msg_len)
{
    int i;
    ssize_t w_byte;

    for (i = 0; i <ctx->fd_num; i++) {
        flb_time_msleep(100);
        w_byte = write(ctx->fds[i], msg, msg_len);
        if (!TEST_CHECK(w_byte == msg_len)) {
            TEST_MSG("write failed ret=%ld", w_byte);
            return -1;
        }
        /* new line */
        w_byte = write(ctx->fds[i], NEW_LINE, strlen(NEW_LINE));
        if (!TEST_CHECK(w_byte == strlen(NEW_LINE))) {
            TEST_MSG("write failed ret=%ld", w_byte);
            return -1;
        }
        fsync(ctx->fds[i]);
        flb_time_msleep(100);
    }
    return w_byte;
}


#define DPATH            FLB_TESTS_DATA_PATH "/data/tail"
#define MAX_LINES        32

int64_t result_time;
struct tail_test_result {
    const char *target;
    int   nMatched;
    int   nNotMatched;
    int   nLines;
};

struct tail_file_lines {
  char *lines[MAX_LINES];
  int lines_c;
};

void wait_with_timeout(uint32_t timeout_ms, struct tail_test_result *result, int nExpected)
{
    struct flb_time start_time;
    struct flb_time end_time;
    struct flb_time diff_time;
    uint64_t elapsed_time_flb = 0;

    flb_time_get(&start_time);

    while (true) {
        if (result->nMatched == nExpected) {
            break;
        }

        flb_time_msleep(100);
        flb_time_get(&end_time);
        flb_time_diff(&end_time, &start_time, &diff_time);
        elapsed_time_flb = flb_time_to_nanosec(&diff_time) / 1000000;

        if (elapsed_time_flb > timeout_ms - TIME_EPSILON_MS) {
            flb_warn("[timeout] elapsed_time: %ld", elapsed_time_flb);
            // Reached timeout.
            break;
        }
    }
}

void wait_num_with_timeout(uint32_t timeout_ms, int *output_num)
{
    struct flb_time start_time;
    struct flb_time end_time;
    struct flb_time diff_time;
    uint64_t elapsed_time_flb = 0;

    flb_time_get(&start_time);

    while (true) {
        *output_num = get_output_num();

        if (*output_num > 0) {
            break;
        }

        flb_time_msleep(100);
        flb_time_get(&end_time);
        flb_time_diff(&end_time, &start_time, &diff_time);
        elapsed_time_flb = flb_time_to_nanosec(&diff_time) / 1000000;

        if (elapsed_time_flb > timeout_ms) {
            flb_warn("[timeout] elapsed_time: %ld", elapsed_time_flb);
            /* Reached timeout. */
            break;
        }
    }
}

void wait_expected_num_with_timeout(uint32_t timeout_ms, int expected_num, int *output_num)
{
    struct flb_time start_time;
    struct flb_time end_time;
    struct flb_time diff_time;
    uint64_t elapsed_time_flb = 0;

    flb_time_get(&start_time);

    while (true) {
        *output_num = get_output_num();

        if (*output_num >= expected_num) {
            break;
        }

        flb_time_msleep(100);
        flb_time_get(&end_time);
        flb_time_diff(&end_time, &start_time, &diff_time);
        elapsed_time_flb = flb_time_to_nanosec(&diff_time) / 1000000;

        if (elapsed_time_flb > timeout_ms) {
            flb_warn("[timeout] elapsed_time: %ld", elapsed_time_flb);
            /* Reached timeout. */
            break;
        }
    }
}

static inline int64_t set_result(int64_t v)
{
#ifdef _WIN32
    return InterlockedExchange64((volatile LONG64 *)&result_time, v);
#else
    int64_t old = __sync_lock_test_and_set(&result_time, v);
    return old;
#endif
}


static int file_to_buf(const char *path, char **out_buf, size_t *out_size)
{
    int ret;
    long bytes;
    char *buf;
    FILE *fp;
    struct stat st;
    const char *file_mode = "r";

#ifdef FLB_SYSTEM_WINDOWS
    file_mode = "rb";
#endif

    ret = stat(path, &st);
    if (ret == -1) {
        return -1;
    }

    fp = fopen(path, file_mode);
    if (!fp) {
        return -1;
    }

    buf = flb_malloc(st.st_size+1);
    if (!buf) {
        flb_errno();
        fclose(fp);
        return -1;
    }

    bytes = fread(buf, st.st_size, 1, fp);
    if (bytes != 1) {
        flb_errno();
        flb_free(buf);
        fclose(fp);
        return -1;
    }

    fclose(fp);
    buf[st.st_size] = '\0';
    *out_buf = buf;
    *out_size = st.st_size;

    return 0;
}

/* Given a target, lookup the .out file and return it content in a tail_file_lines structure */
static struct tail_file_lines *get_out_file_content(const char *target)
{
    int ret;
    char file[PATH_MAX];
    char *p;
    char *out_buf;
    size_t out_size;
    struct tail_file_lines *file_lines = flb_malloc(sizeof (struct tail_file_lines));
    file_lines->lines_c = 0;

    snprintf(file, sizeof(file) - 1, DPATH "/out/%s.out", target);

    ret = file_to_buf(file, &out_buf, &out_size);
    TEST_CHECK_(ret == 0, "getting output file content: %s", file);
    if (ret != 0) {
        file_lines->lines_c = 0;
        return file_lines;
    }

    file_lines->lines[file_lines->lines_c++] = out_buf;

    int i;
    for (i=0; i<out_size; i++) {
      // Nullify \n and \r characters
      p = (char *)(out_buf + i);
      if (*p == '\n' || *p == '\r') {
        *p = '\0';

        if (i == out_size - 1) {
          break;
        }

        if (*++p != '\0' && *p != '\n' && *p != '\r' && file_lines->lines_c < MAX_LINES) {
          file_lines->lines[file_lines->lines_c++] = p;
        }
      }
    }

    return file_lines;
}

static int cb_check_result(void *record, size_t size, void *data)
{
    struct tail_test_result *result;
    struct tail_file_lines *out;

    result = (struct tail_test_result *) data;

    char *check;

    out = get_out_file_content(result->target);
    if (!out->lines_c) {
        goto exit;
    }
    /*
      * Our validation is: check that the one of the output lines
      * in the output record.
      */
    int i;
    result->nLines = out->lines_c;
    for (i=0; i<out->lines_c; i++) {
      check = strstr(record, out->lines[i]);
      if (check != NULL) {
          result->nMatched++;
          goto exit;
      }
    }
    result->nNotMatched++;
exit:
    if (size > 0) {
        flb_free(record);
    }
    if (out->lines_c) {
        flb_free(out->lines[0]);
        flb_free(out);
    }
    return 0;
}

void do_test(char *system, const char *target, int tExpected, int nExpected, ...)
{
    int64_t ret;
    flb_ctx_t    *ctx    = NULL;
    int in_ffd;
    int out_ffd;
    va_list va;
    char *key;
    char *value;
    char path[PATH_MAX];
    struct tail_test_result result = {0};

    result.nMatched = 0;
    result.target = target;

    struct flb_lib_out_cb cb;
    cb.cb   = cb_check_result;
    cb.data = &result;

    /* initialize */
    set_result(0);

    ctx = flb_create();

    ret = flb_service_set(ctx,
                          "Log_Level", "error",
                          "Parsers_File", DPATH "/parsers.conf",
                          NULL);
    TEST_CHECK_(ret == 0, "setting service options");

    in_ffd = flb_input(ctx, (char *) system, NULL);
    TEST_CHECK(in_ffd >= 0);
    TEST_CHECK(flb_input_set(ctx, in_ffd, "tag", "test", NULL) == 0);

    /* Compose path based on target */
    snprintf(path, sizeof(path) - 1, DPATH "/log/%s.log", target);
    TEST_CHECK_(access(path, R_OK) == 0, "accessing log file: %s", path);

    TEST_CHECK(flb_input_set(ctx, in_ffd,
                             "path"          , path,
                             "docker_mode"   , "on",
                             "parser"        , "docker",
                             "read_from_head", "true",
                             NULL) == 0);

    va_start(va, nExpected);
    while ((key = va_arg(va, char *))) {
        value = va_arg(va, char *);
        TEST_CHECK(value != NULL);
        TEST_CHECK(flb_input_set(ctx, in_ffd, key, value, NULL) == 0);
    }
    va_end(va);

    out_ffd = flb_output(ctx, (char *) "lib", &cb);
    TEST_CHECK(out_ffd >= 0);
    TEST_CHECK(flb_output_set(ctx, out_ffd,
                              "match", "test",
                              "format", "json",
                              NULL) == 0);

    TEST_CHECK(flb_service_set(ctx, "Flush", "0.5",
                                    "Grace", "1",
                                    NULL) == 0);

    /* Start test */
    /* Start the engine */
    ret = flb_start(ctx);
    TEST_CHECK_(ret == 0, "starting engine");

    /* Poll for up to 5 seconds or until we got a match */
    for (ret = 0; ret < tExpected && result.nMatched < nExpected; ret++) {
        usleep(1000);
    }

    /* Wait until matching nExpected results */
    wait_with_timeout(5000, &result, nExpected);

    TEST_CHECK(result.nMatched == nExpected);
    TEST_MSG("result.nMatched: %i\nnExpected: %i", result.nMatched, nExpected);

    ret = flb_stop(ctx);
    TEST_CHECK_(ret == 0, "stopping engine");

    if (ctx) {
        flb_destroy(ctx);
    }
}

void flb_test_in_tail_dockermode()
{
    do_test("tail", "dockermode", 20000, 3,
            NULL);
}

void flb_test_in_tail_dockermode_splitted_line()
{
    do_test("tail", "dockermode_splitted_line", 20000, 2,
            NULL);
}

void flb_test_in_tail_dockermode_multiple_lines()
{
    do_test("tail", "dockermode_multiple_lines", 20000, 2,
            "Docker_Mode_Parser", "docker_multiline",
            NULL);
}

void flb_test_in_tail_dockermode_splitted_multiple_lines()
{
    do_test("tail", "dockermode_splitted_multiple_lines", 20000, 2,
            "Docker_Mode_Parser", "docker_multiline",
            NULL);
}

void flb_test_in_tail_dockermode_firstline_detection()
{
    do_test("tail", "dockermode_firstline_detection", 20000, 5,
            "Docker_Mode_Parser", "docker_multiline",
            NULL);
}

void do_test_generic_enctype(char *system, const char *target, const char *enc, int tExpected, int nExpected, ...)
{
    int64_t ret;
    flb_ctx_t    *ctx    = NULL;
    int in_ffd;
    int out_ffd;
    va_list va;
    char *key;
    char *value;
    char path[PATH_MAX];
    struct tail_test_result result = {0};

    result.nMatched = 0;
    result.target = target;

    struct flb_lib_out_cb cb;
    cb.cb   = cb_check_result;
    cb.data = &result;

    /* initialize */
    set_result(0);

    ctx = flb_create();

    ret = flb_service_set(ctx,
                          "Log_Level", "error",
                          "Parsers_File", DPATH "/parsers.conf",
                          NULL);
    TEST_CHECK_(ret == 0, "setting service options");

    in_ffd = flb_input(ctx, (char *) system, NULL);
    TEST_CHECK(in_ffd >= 0);
    TEST_CHECK(flb_input_set(ctx, in_ffd, "tag", "test", NULL) == 0);

    /* Compose path based on target */
    snprintf(path, sizeof(path) - 1, DPATH "/log/%s.log", target);
    TEST_CHECK_(access(path, R_OK) == 0, "accessing log file: %s", path);

    TEST_CHECK(flb_input_set(ctx, in_ffd,
                             "path"          , path,
                             "generic.encoding", enc,
                             "read_from_head", "true",
                             NULL) == 0);

    va_start(va, nExpected);
    while ((key = va_arg(va, char *))) {
        value = va_arg(va, char *);
        TEST_CHECK(value != NULL);
        TEST_CHECK(flb_input_set(ctx, in_ffd, key, value, NULL) == 0);
    }
    va_end(va);

    out_ffd = flb_output(ctx, (char *) "lib", &cb);
    TEST_CHECK(out_ffd >= 0);
    TEST_CHECK(flb_output_set(ctx, out_ffd,
                              "match", "test",
                              "format", "json",
                              NULL) == 0);

    TEST_CHECK(flb_service_set(ctx, "Flush", "0.5",
                                    "Grace", "1",
                                    NULL) == 0);

    /* Start test */
    /* Start the engine */
    ret = flb_start(ctx);
    TEST_CHECK_(ret == 0, "starting engine");

    /* Poll for up to 5 seconds or until we got a match */
    for (ret = 0; ret < tExpected && result.nMatched < nExpected; ret++) {
        usleep(1000);
    }

    /* Wait until matching nExpected results */
    wait_with_timeout(5000, &result, nExpected);

    TEST_CHECK(result.nMatched == nExpected);
    TEST_MSG("result.nMatched: %i\nnExpected: %i", result.nMatched, nExpected);

    ret = flb_stop(ctx);
    TEST_CHECK_(ret == 0, "stopping engine");

    if (ctx) {
        flb_destroy(ctx);
    }
}

void flb_test_in_tail_generic_enc_big5()
{
    do_test_generic_enctype("tail", "generic_enc_big5", "BIG5",
                            20000, 10, NULL);
}

void flb_test_in_tail_generic_enc_gb18030()
{
    do_test_generic_enctype("tail", "generic_enc_gb18030", "GB18030",
                            20000, 12, NULL);
}

void flb_test_in_tail_generic_enc_gbk()
{
    do_test_generic_enctype("tail", "generic_enc_gbk", "GBK",
                            20000, 11, NULL);
}

void flb_test_in_tail_generic_enc_sjis()
{
    do_test_generic_enctype("tail", "generic_enc_sjis", "ShiftJIS",
                            20000, 11, NULL);
}

void flb_test_in_tail_generic_enc_win1250()
{
    do_test_generic_enctype("tail", "generic_enc_win1250", "WIN1250",
                            20000, 6, NULL);
}

void flb_test_in_tail_generic_enc_win1251()
{
    do_test_generic_enctype("tail", "generic_enc_win1251", "WIN1251",
                            20000, 9, NULL);
}

void flb_test_in_tail_generic_enc_win1252()
{
    do_test_generic_enctype("tail", "generic_enc_win1252", "WIN1252",
                            20000, 14, NULL);
}

void flb_test_in_tail_generic_enc_win1253()
{
    do_test_generic_enctype("tail", "generic_enc_win1253", "WIN1253",
                            20000, 8, NULL);
}

void flb_test_in_tail_generic_enc_win1254()
{
    do_test_generic_enctype("tail", "generic_enc_win1254", "WIN1254",
                            20000, 13, NULL);
}

void flb_test_in_tail_generic_enc_win1255()
{
    do_test_generic_enctype("tail", "generic_enc_win1255", "WIN1255",
                            20000, 8, NULL);
}

void flb_test_in_tail_generic_enc_win1256()
{
    do_test_generic_enctype("tail", "generic_enc_win1256", "WIN1256",
                            20000, 8, NULL);
}

#ifdef FLB_HAVE_UNICODE_ENCODER
void do_test_unicode(char *system, const char *target, int nExpected, ...)
{
    int64_t ret;
    flb_ctx_t    *ctx    = NULL;
    int in_ffd;
    int out_ffd;
    va_list va;
    char *key;
    char *value;
    char path[PATH_MAX];
    int num;
    int unused;

    struct flb_lib_out_cb cb;

    /* For UTF-16LE/BE encodings, there are test cases that include
     * multibyte characters. We didn't fully support for escaping
     * Unicode code points especially SIMD enabled situations.
     * So, it's just counting for the consumed record(s) here.
     */
    cb.cb   = cb_count_msgpack;
    cb.data = &unused;

    ctx = flb_create();

    ret = flb_service_set(ctx,
                          "Log_Level", "error",
                          NULL);
    TEST_CHECK_(ret == 0, "setting service options");

    in_ffd = flb_input(ctx, (char *) system, NULL);
    TEST_CHECK(in_ffd >= 0);
    TEST_CHECK(flb_input_set(ctx, in_ffd, "tag", "test", NULL) == 0);

    /* Compose path based on target */
    snprintf(path, sizeof(path) - 1, DPATH "/log/%s.log", target);
    TEST_CHECK_(access(path, R_OK) == 0, "accessing log file: %s", path);

    TEST_CHECK(flb_input_set(ctx, in_ffd,
                             "path"          , path,
                             "read_from_head", "true",
                             NULL) == 0);

    va_start(va, nExpected);
    while ((key = va_arg(va, char *))) {
        value = va_arg(va, char *);
        TEST_CHECK(value != NULL);
        TEST_CHECK(flb_input_set(ctx, in_ffd, key, value, NULL) == 0);
    }
    va_end(va);

    out_ffd = flb_output(ctx, (char *) "lib", &cb);
    TEST_CHECK(out_ffd >= 0);
    TEST_CHECK(flb_output_set(ctx, out_ffd,
                              "match", "test",
                              "format", "json",
                              NULL) == 0);

    TEST_CHECK(flb_service_set(ctx, "Flush", "0.5",
                                    "Grace", "1",
                                    NULL) == 0);

    /* Start test */
    /* Start the engine */
    ret = flb_start(ctx);
    TEST_CHECK_(ret == 0, "starting engine");

    /* /\* Poll for up to 5 seconds or until we got a match *\/ */
    /* for (ret = 0; result.nMatched <= nExpected; ret++) { */
    /*     usleep(1000); */
    /* } */

    /* waiting to flush */
    wait_num_with_timeout(5000, &num);
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no output");
    }

    ret = flb_stop(ctx);
    TEST_CHECK_(ret == 0, "stopping engine");

    if (ctx) {
        flb_destroy(ctx);
    }
}

void flb_test_in_tail_utf16le_c()
{
    do_test_unicode("tail", "unicode_c", 1,
                    "Unicode.Encoding", "auto",
                    NULL);
}

void flb_test_in_tail_utf16be_c()
{
    do_test_unicode("tail", "unicode_be_c", 1,
                    "Unicode.Encoding", "auto",
                    NULL);
}

void flb_test_in_tail_utf16le_j()
{
    do_test_unicode("tail", "unicode_j", 1,
                    "Unicode.Encoding", "auto",
                    NULL);
}

void flb_test_in_tail_utf16be_j()
{
    do_test_unicode("tail", "unicode_be_j", 1,
                    "Unicode.Encoding", "auto",
                    NULL);
}

void flb_test_in_tail_utf16le_subdivision_flags()
{
    do_test_unicode("tail", "unicode_subdivision_flags", 1,
                    "Unicode.Encoding", "auto",
                    NULL);
}

void flb_test_in_tail_utf16be_subdivision_flags()
{
    do_test_unicode("tail", "unicode_subdivision_flags_be", 1,
                    "Unicode.Encoding", "auto",
                    NULL);
}
#endif

int write_long_lines(int fd) {
    ssize_t ret;
    int i;
    const char* data = "0123456789abcdef" "0123456789abcdef";
    size_t len = strlen(data);

    for (i=0; i<1024; i++) {
        ret = write(fd, data, strlen(data));
        if (ret < 0) {
            flb_errno();
            return -1;
        }
        else if(ret != len) {
            write(fd, &data[ret], len-ret);
        }
    }

    write(fd, "\n", 1);
    return 0;
}

void flb_test_in_tail_skip_long_lines()
{
    int64_t ret;
    flb_ctx_t    *ctx    = NULL;
    int in_ffd;
    int out_ffd;
    char path[PATH_MAX];
    struct tail_test_result result = {0};
    int fd;

    char *target = "skip_long_lines";
    int nExpected = 2;
    int nExpectedNotMatched = 0;
    int nExpectedLines = 2;

    result.nMatched = 0;
    result.target = target;

    struct flb_lib_out_cb cb;
    cb.cb   = cb_check_result;
    cb.data = &result;

    /* initialize */
    set_result(0);

    ctx = flb_create();

    ret = flb_service_set(ctx,
                          "Log_Level", "error",
                          NULL);
    TEST_CHECK_(ret == 0, "setting service options");

    in_ffd = flb_input(ctx, "tail", NULL);
    TEST_CHECK(in_ffd >= 0);
    TEST_CHECK(flb_input_set(ctx, in_ffd, "tag", "test", NULL) == 0);

    /* Compose path based on target */
    snprintf(path, sizeof(path) - 1, DPATH "/log/%s.log", target);
    fd = creat(path, S_IRWXU | S_IRGRP);
    TEST_CHECK(fd >= 0);

    /* Write log
         =======
         before_long_line
         (long line which should be skipped)
         after_long_line
         =======

      Output should be "before_long_line" and "after_long_line"
     */
    write(fd, "before_long_line\n", strlen("before_long_line\n"));
    write_long_lines(fd);
    write(fd, "after_long_line\n", strlen("after_long_line\n"));
    close(fd);

    TEST_CHECK_(access(path, R_OK) == 0, "accessing log file: %s", path);

    TEST_CHECK(flb_input_set(ctx, in_ffd,
                             "path"          , path,
                             "read_from_head", "true",
                             "skip_long_lines", "on",
                             NULL) == 0);

    out_ffd = flb_output(ctx, (char *) "lib", &cb);
    TEST_CHECK(out_ffd >= 0);
    TEST_CHECK(flb_output_set(ctx, out_ffd,
                              "match", "test",
                              "format", "json",
                              NULL) == 0);

    TEST_CHECK(flb_service_set(ctx, "Flush", "0.5",
                                    "Grace", "1",
                                    NULL) == 0);

    /* Start test */
    /* Start the engine */
    ret = flb_start(ctx);
    TEST_CHECK_(ret == 0, "starting engine");

    wait_with_timeout(5000, &result, nExpected);

    TEST_CHECK(result.nMatched == nExpected);
    TEST_MSG("result.nMatched: %i\nnExpected: %i", result.nMatched, nExpected);
    TEST_CHECK(result.nNotMatched == nExpectedNotMatched);
    TEST_MSG("result.nNotMatched: %i\nnExpectedNotMatched: %i", result.nNotMatched, nExpectedNotMatched);
    TEST_CHECK(result.nLines == nExpectedLines);
    TEST_MSG("result.nLines: %i\nnExpectedLines: %i", result.nLines, nExpectedLines);

    ret = flb_stop(ctx);
    TEST_CHECK_(ret == 0, "stopping engine");

    if (ctx) {
        flb_destroy(ctx);
    }

    unlink(path);
}

static int write_long_ascii_line(int fd, size_t total_bytes)
{
    const char *chunk = "0123456789abcdef0123456789abcdef"; /* 32 bytes */
    size_t chunk_len = strlen(chunk);
    size_t written = 0;
    ssize_t ret;
    size_t rest = 0;

    while (written + chunk_len <= total_bytes) {
        ret = write(fd, chunk, chunk_len);
        if (ret < 0) {
            flb_errno();
            return -1;
        }
        written += (size_t) ret;
    }
    if (written < total_bytes) {
        rest = total_bytes - written;
        ret = write(fd, chunk, rest);
        if (ret < 0) {
            flb_errno();
            return -1;
        }
        written += (size_t) ret;
    }
    if (write(fd, "\n", 1) != 1) {
        flb_errno();
        return -1;
    }
    return 0;
}

static int write_long_utf8_line(int fd, size_t total_bytes)
{
    const char *u8_aa = "あ";
    size_t u8_len = strlen(u8_aa); /* 3 */
    size_t written = 0;
    ssize_t ret;
    const char *ascii = "XYZ";
    size_t rest = 0;

    while (written + u8_len <= total_bytes) {
        ret = write(fd, u8_aa, u8_len);
        if (ret < 0) {
            flb_errno();
            return -1;
        }
        written += (size_t) ret;
    }

    if (written < total_bytes) {
        rest = total_bytes - written;
        if (rest > strlen(ascii)) {
            rest = strlen(ascii);
        }
        ret = write(fd, ascii, rest);
        if (ret < 0) {
            flb_errno();
            return -1;
        }
        written += (size_t) ret;
    }
    if (write(fd, "\n", 1) != 1) {
        flb_errno();
        return -1;
    }
    return 0;
}

void flb_test_in_tail_truncate_long_lines()
{
    int64_t ret;
    flb_ctx_t    *ctx = NULL;
    int in_ffd, out_ffd;
    char path[PATH_MAX];
    int fd;

    const char *target = "truncate_long_lines_basic";
    int nExpected = 3;              /* before + truncated long line + after */

    struct flb_lib_out_cb cb;
    int unused = 0;
    int num = 0;

    cb.cb   = cb_count_msgpack;
    cb.data = &unused;

    clear_output_num();

    ctx = flb_create();
    TEST_CHECK_(ctx != NULL, "flb_create failed");

    TEST_CHECK_(flb_service_set(ctx, "Log_Level", "error", NULL) == 0,
                "setting service options");

    in_ffd = flb_input(ctx, "tail", NULL);
    TEST_CHECK(in_ffd >= 0);
    TEST_CHECK(flb_input_set(ctx, in_ffd, "tag", "test", NULL) == 0);

    snprintf(path, sizeof(path) - 1, DPATH "/log/%s.log", target);
    fd = creat(path, S_IRWXU | S_IRGRP);
    TEST_CHECK(fd >= 0);

    write(fd, "before_long_line\n", strlen("before_long_line\n"));

    TEST_CHECK(write_long_ascii_line(fd, 10 * 1024) == 0);

    write(fd, "after_long_line\n", strlen("after_long_line\n"));
    close(fd);

    TEST_CHECK_(access(path, R_OK) == 0, "accessing log file: %s", path);

    TEST_CHECK(flb_input_set(ctx, in_ffd,
                             "path", path,
                             "read_from_head", "true",
                             "truncate_long_lines", "on",
                             "skip_long_lines", "off",
                             "Buffer_Chunk_Size", "1k",
                             "Buffer_Max_Size",   "4k",
                             NULL) == 0);

    out_ffd = flb_output(ctx, "lib", &cb);
    TEST_CHECK(out_ffd >= 0);
    TEST_CHECK(flb_output_set(ctx, out_ffd,
                              "match", "test",
                              NULL) == 0);

    TEST_CHECK(flb_service_set(ctx, "Flush", "0.5",
                                    "Grace", "1",
                                    NULL) == 0);

    ret = flb_start(ctx);
    TEST_CHECK_(ret == 0, "starting engine");

    wait_expected_num_with_timeout(5000, nExpected, &num);

    num = get_output_num();
    TEST_CHECK(num == nExpected);
    TEST_MSG("output count (truncate basic): got=%d expected=%d", num, nExpected);

    ret = flb_stop(ctx);
    TEST_CHECK_(ret == 0, "stopping engine");

    if (ctx) {
        flb_destroy(ctx);
    }

    unlink(path);
}

void flb_test_in_tail_truncate_long_lines_utf8()
{
    int64_t ret;
    flb_ctx_t    *ctx = NULL;
    int in_ffd, out_ffd;
    char path[PATH_MAX];
    int fd;

    const char *target = "truncate_long_lines_utf8";
    int nExpected = 1;

    struct flb_lib_out_cb cb;
    int unused = 0;
    int num = 0;

    cb.cb   = cb_count_msgpack;
    cb.data = &unused;

    clear_output_num();

    ctx = flb_create();
    TEST_CHECK_(ctx != NULL, "flb_create failed");

    TEST_CHECK_(flb_service_set(ctx, "Log_Level", "error", NULL) == 0,
                "setting service options");

    in_ffd = flb_input(ctx, "tail", NULL);
    TEST_CHECK(in_ffd >= 0);
    TEST_CHECK(flb_input_set(ctx, in_ffd, "tag", "test", NULL) == 0);

    snprintf(path, sizeof(path) - 1, DPATH "/log/%s.log", target);
    fd = creat(path, S_IRWXU | S_IRGRP);
    TEST_CHECK(fd >= 0);

    TEST_CHECK(write_long_utf8_line(fd, 10 * 1024) == 0);
    close(fd);

    TEST_CHECK_(access(path, R_OK) == 0, "accessing log file: %s", path);

    TEST_CHECK(flb_input_set(ctx, in_ffd,
                             "path", path,
                             "read_from_head", "true",
                             "truncate_long_lines", "on",
                             "skip_long_lines", "off",
                             "Buffer_Chunk_Size", "1k",
                             "Buffer_Max_Size",   "4k",
                             NULL) == 0);

    out_ffd = flb_output(ctx, "lib", &cb);
    TEST_CHECK(out_ffd >= 0);
    TEST_CHECK(flb_output_set(ctx, out_ffd,
                              "match", "test",
                              NULL) == 0);

    TEST_CHECK(flb_service_set(ctx, "Flush", "0.5",
                                    "Grace", "1",
                                    NULL) == 0);

    ret = flb_start(ctx);
    TEST_CHECK_(ret == 0, "starting engine");

    wait_num_with_timeout(5000, &num);

    num = get_output_num();
    TEST_CHECK(num == nExpected);
    TEST_MSG("output count (truncate utf8): got=%d expected=%d", num, nExpected);

    ret = flb_stop(ctx);
    TEST_CHECK_(ret == 0, "stopping engine");

    if (ctx) {
        flb_destroy(ctx);
    }

    unlink(path);
}

/*
 * test case for https://github.com/fluent/fluent-bit/issues/3943
 *
 * test to read the lines "CRLF + empty_line + LF"
 */
void flb_test_in_tail_issue_3943()
{
    int64_t ret;
    flb_ctx_t    *ctx    = NULL;
    int in_ffd;
    int out_ffd;
    char path[PATH_MAX];
    struct tail_test_result result = {0};

    char *target = "3943";
    int nExpected = 2;
    int nExpectedNotMatched = 0;
    int nExpectedLines = 2;

    result.nMatched = 0;
    result.target = target;

    struct flb_lib_out_cb cb;
    cb.cb   = cb_check_result;
    cb.data = &result;

    /* initialize */
    set_result(0);

    ctx = flb_create();

    ret = flb_service_set(ctx,
                          "Log_Level", "error",
                          NULL);
    TEST_CHECK_(ret == 0, "setting service options");

    in_ffd = flb_input(ctx, "tail", NULL);
    TEST_CHECK(in_ffd >= 0);
    TEST_CHECK(flb_input_set(ctx, in_ffd, "tag", "test", NULL) == 0);

    snprintf(path, sizeof(path) - 1, DPATH "/log/%s.log", target);
    TEST_CHECK_(access(path, R_OK) == 0, "accessing log file: %s", path);

    TEST_CHECK(flb_input_set(ctx, in_ffd,
                             "path"          , path,
                             "read_from_head", "true",
                             NULL) == 0);

    out_ffd = flb_output(ctx, (char *) "lib", &cb);
    TEST_CHECK(out_ffd >= 0);
    TEST_CHECK(flb_output_set(ctx, out_ffd,
                              "match", "test",
                              "format", "json",
                              NULL) == 0);

    TEST_CHECK(flb_service_set(ctx, "Flush", "0.5",
                                    "Grace", "1",
                                    NULL) == 0);

    /* Start test */
    /* Start the engine */
    ret = flb_start(ctx);
    TEST_CHECK_(ret == 0, "starting engine");

    wait_with_timeout(3000, &result, nExpected);

    TEST_CHECK(result.nMatched == nExpected);
    TEST_MSG("result.nMatched: %i\nnExpected: %i", result.nMatched, nExpected);
    TEST_CHECK(result.nNotMatched == nExpectedNotMatched);
    TEST_MSG("result.nNotMatched: %i\nnExpectedNotMatched: %i", result.nNotMatched, nExpectedNotMatched);
    TEST_CHECK(result.nLines == nExpectedLines);
    TEST_MSG("result.nLines: %i\nnExpectedLines: %i", result.nLines, nExpectedLines);

    ret = flb_stop(ctx);
    TEST_CHECK_(ret == 0, "stopping engine");

    if (ctx) {
        flb_destroy(ctx);
    }
}

void flb_test_in_tail_multiline_json_and_regex()
{
    int64_t ret;
    int in_ffd;
    int out_ffd;
    int n_expected;
    int t_expected;
    char *target;
    char path[PATH_MAX];
    struct tail_test_result result = {0};
    flb_ctx_t *ctx;

    target = "multiline_001";
    result.nMatched = 0;
    result.target = target;

    struct flb_lib_out_cb cb;
    cb.cb   = cb_check_result;
    cb.data = &result;

    /* initialize */
    set_result(0);

    ctx = flb_create();

    TEST_CHECK(flb_service_set(ctx, "Flush", "0.5",
                                    "Grace", "5",
                                    NULL) == 0);

    ret = flb_service_set(ctx,
                          "Log_Level", "info",
                          "Parsers_File", DPATH "/parsers_multiline_json.conf",
                          NULL);
    TEST_CHECK_(ret == 0, "setting service options");

    in_ffd = flb_input(ctx, (char *) "tail", NULL);
    TEST_CHECK(in_ffd >= 0);
    TEST_CHECK(flb_input_set(ctx, in_ffd, "tag", "test", NULL) == 0);

    /* Compose path based on target */
    snprintf(path, sizeof(path) - 1, DPATH "/log/%s.log", target);
    TEST_CHECK_(access(path, R_OK) == 0, "accessing log file: %s", path);

    TEST_CHECK(flb_input_set(ctx, in_ffd,
                             "path"            , path,
                             "read_from_head"  , "true",
                             "multiline.parser", "multiline-json-regex",
                             NULL) == 0);


    out_ffd = flb_output(ctx, (char *) "lib", &cb);
    TEST_CHECK(out_ffd >= 0);
    TEST_CHECK(flb_output_set(ctx, out_ffd,
                              "match", "test",
                              "format", "json",
                              NULL) == 0);

    /* Start test */
    /* Start the engine */
    ret = flb_start(ctx);
    TEST_CHECK_(ret == 0, "starting engine");

    /* Expect 1 final record */
    n_expected = 1;
    t_expected = 5000;

    /* Poll for up to 5 seconds or until we got a match */
    for (ret = 0; ret < t_expected && result.nMatched < n_expected; ret++) {
        usleep(1000);
    }
    wait_with_timeout(5000, &result, n_expected);

    TEST_CHECK(result.nMatched == n_expected);
    TEST_MSG("result.nMatched: %i\nnExpected: %i", result.nMatched, n_expected);

    ret = flb_stop(ctx);
    TEST_CHECK_(ret == 0, "stopping engine");

    if (ctx) {
        flb_destroy(ctx);
    }
}

void flb_test_path_comma()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"a.log", "b.log", "c.log", "d.log"};
    char *path = "a.log, b.log, c.log, d.log";
    char *msg = "hello world";
    int ret;
    int num;
    int unused;

    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char*), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", path,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num == sizeof(file)/sizeof(char*)))  {
        TEST_MSG("output num error. expect=%lu got=%d", sizeof(file)/sizeof(char*), num);
    }

    test_tail_ctx_destroy(ctx);
}

void flb_test_path_key()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"path_key.log"};
    char *path_key = "path_key_is";
    char *msg = "hello world";
    int ret;
    int num;

    char *expected_strs[] = {path_key, msg, file[0]};
    struct str_list expected = {
                                .size = sizeof(expected_strs)/sizeof(char*),
                                .lists = &expected_strs[0],
    };

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char*), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", file[0],
                        "path_key", path_key,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    test_tail_ctx_destroy(ctx);
}

void flb_test_exclude_path()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *exclude_path = "ep_ignore*.txt";
    char *path = "ep_*.txt";
    char *file[] = {"ep_ignore_1.txt", "ep_ignore_2.txt", "ep_file1.txt", "ep_file2.txt", "ep_file3.txt"};
    char *msg = "hello world";
    int unused;
    int ret;
    int num;

    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char*), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", path,
                        "exclude_path", exclude_path,
                        NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num == 3 /* 3files. "ep_file1.txt", "ep_file2.txt", "ep_file3.txt" */))  {
        TEST_MSG("output num error. expect=3 got=%d", num);
    }

    test_tail_ctx_destroy(ctx);
}

#ifdef _WIN32
static void flb_test_windows_native_handles(void)
{
    const char *path = FLB_TESTS_DATA_PATH "/data/tail/parsers.conf";
    const int handle_limit = 8193;
    const int descriptor_limit = 16384;
    const int64_t large_offset = INT64_C(1) << 32;
    int descriptors = 0;
    int opened = 0;
    int *fds;
    int fd;
    HANDLE *handles;
    HANDLE handle;
    struct win32_stat info;
    char buf[3];

    fds = flb_malloc(descriptor_limit * sizeof(*fds));
    handles = flb_malloc(handle_limit * sizeof(*handles));
    if (!TEST_CHECK(fds != NULL && handles != NULL)) {
        goto cleanup;
    }

    while (descriptors < descriptor_limit) {
        fd = _open("NUL", _O_RDONLY);
        if (fd == -1) {
            break;
        }
        fds[descriptors++] = fd;
    }
    if (!TEST_CHECK(descriptors > 0 && descriptors < descriptor_limit && errno == EMFILE)) {
        goto cleanup;
    }

    /* Hold more handles than the CRT supports while its descriptor table is full. */
    while (opened < handle_limit) {
        switch (opened % 4) {
        case 0:
            handle = win32_open(path, FLB_FALSE);
            break;
        case 1:
            handle = win32_open(path, FLB_TRUE);
            break;
        case 2:
            handle = flb_file_open_safe_for_read(path, CP_ACP);
            break;
        default:
            handle = flb_file_open_safe_for_read(path, CP_UTF8);
            break;
        }

        if (!TEST_CHECK(handle != INVALID_HANDLE_VALUE)) {
            TEST_MSG("opened=%d errno=%d", opened, errno);
            goto cleanup;
        }
        handles[opened++] = handle;
    }

    TEST_CHECK(win32_fstat(handle, &info) == 0);
    TEST_CHECK(win32_seek(handle, large_offset, SEEK_SET) == large_offset);
    TEST_CHECK(win32_read(handle, buf, sizeof(buf)) == 0);
    TEST_CHECK(win32_seek(handle, 0, SEEK_SET) == 0);
    if (TEST_CHECK(LockFile(handles[0], 0, 0, sizeof(buf), 0) != 0)) {
        TEST_CHECK(win32_read(handle, buf, sizeof(buf)) == -1 && errno == EACCES);
        TEST_CHECK(UnlockFile(handles[0], 0, 0, sizeof(buf), 0) != 0);
    }
    if (TEST_CHECK(win32_read(handle, buf, sizeof(buf)) == sizeof(buf))) {
        TEST_CHECK(memcmp(buf, "[PA", sizeof(buf)) == 0);
    }

cleanup:
    while (opened > 0) {
        TEST_CHECK(CloseHandle(handles[--opened]) != 0);
    }
    while (descriptors > 0) {
        _close(fds[--descriptors]);
    }
    flb_free(handles);
    flb_free(fds);
}

void flb_test_windows_extended_path_prefixes(void)
{
    size_t length;
    wchar_t local_path[] = L"\\\\?\\C:\\logs\\unicode.log";
    wchar_t unc_path[] = L"\\\\?\\UNC\\server\\share\\unicode.log";
    const wchar_t expected_local_path[] = L"C:\\logs\\unicode.log";
    const wchar_t expected_unc_path[] = L"\\\\server\\share\\unicode.log";

    length = win32_remove_extended_path_prefix(local_path, wcslen(local_path));
    TEST_CHECK(length == wcslen(expected_local_path));
    TEST_CHECK(wcscmp(local_path, expected_local_path) == 0);

    length = win32_remove_extended_path_prefix(unc_path, wcslen(unc_path));
    TEST_CHECK(length == wcslen(expected_unc_path));
    TEST_CHECK(wcscmp(unc_path, expected_unc_path) == 0);
}
#endif

void flb_test_offset_key()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"offset_key.log"};
    char *offset_key = "OffsetKey";
    char *msg_before_tail = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    char *msg_after_tail = "test test";
    char expected_msg[1024] = {0};
    int ret;
    int num;

    char *expected_strs[] = {msg_after_tail, &expected_msg[0]};
    struct str_list expected = {
                                .size = sizeof(expected_strs)/sizeof(char*),
                                .lists = &expected_strs[0],
    };

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ret = snprintf(&expected_msg[0], sizeof(expected_msg), "\"%s\":%ld", offset_key, strlen(msg_before_tail)+strlen(NEW_LINE));
    if(!TEST_CHECK(ret >= 0)) {
        TEST_MSG("snprintf failed");
        exit(EXIT_FAILURE);
    }


    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", file[0],
                        "offset_key", offset_key,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg_before_tail, strlen(msg_before_tail));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg_after_tail, strlen(msg_after_tail));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    test_tail_ctx_destroy(ctx);
}

void flb_test_multiline_offset_key()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"multiline_offset.log"};
    char *offset_key = "OffsetKey";
    char *msg_before_tail = "[2025-06-16 20:42:22,291] INFO - aaaaaaaaaaa";
    char *msg_before_tail2 = "[2025-06-16 20:42:22,500] Error";
    char *msg_final = "[2025-06-16 20:45:29,234] Fatal";
    char expected_msg[1024] = {0};
    int ret;
    int num;

    char *expected_strs[] = {msg_final, &expected_msg[0]};
    struct str_list expected = {
                                .size = sizeof(expected_strs)/sizeof(char*),
                                .lists = &expected_strs[0],
    };

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    // multiline offset is at the end of the message
    ret = snprintf(&expected_msg[0], sizeof(expected_msg), "\"%s\":%ld", offset_key, strlen(msg_before_tail)+strlen(NEW_LINE)+strlen(msg_before_tail2)+strlen(NEW_LINE)+strlen(msg_final)+strlen(NEW_LINE));
    if(!TEST_CHECK(ret >= 0)) {
        TEST_MSG("snprintf failed");
        exit(EXIT_FAILURE);
    }

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_service_set(ctx->flb, "Parsers_File", DPATH "/parsers_multiline.conf", NULL);
    TEST_CHECK(ret == 0);

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", file[0],
                        "offset_key", offset_key,
                        "multiline.parser", "multiline-regex",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg_before_tail, strlen(msg_before_tail));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    ret = write_msg(ctx, msg_before_tail2, strlen(msg_before_tail2));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg_final, strlen(msg_final));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* wait up to 5s for at least one output */
    wait_num_with_timeout(5000, &num);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    test_tail_ctx_destroy(ctx);
}

void flb_test_skip_empty_lines()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"skip_empty_lines.log"};
    char *empty_lines[] = {NEW_LINE, NEW_LINE};
    char *msg = "lalala";
    int ret;
    int num;
    int i;

    char *expected_strs[] = {msg};
    struct str_list expected = {
                                .size = sizeof(expected_strs)/sizeof(char*),
                                .lists = &expected_strs[0],
    };

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", file[0],
                        "skip_empty_lines", "true",
                        "Read_From_Head", "true",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    for (i=0; i<sizeof(empty_lines)/sizeof(char*); i++) {
        ret = write_msg(ctx, empty_lines[i], strlen(empty_lines[i]));
        if (!TEST_CHECK(ret > 0)) {
            test_tail_ctx_destroy(ctx);
            exit(EXIT_FAILURE);
        }
    }

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* wait for the record, the tail input can take longer than a fixed delay */
    wait_expected_num_with_timeout(5000, 1, &num);
    if (!TEST_CHECK(num == 1))  {
        TEST_MSG("output error: expect=1 got=%d", num);
    }

    test_tail_ctx_destroy(ctx);
}

void flb_test_skip_empty_lines_crlf()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"skip_empty_lines_crlf.log"};
    char *empty_lines[] = {"\r\n", "\r\n"};
    char *msg = "lalala";
    int ret;
    int num;
    int i;

    char *expected_strs[] = {msg};
    struct str_list expected = {
                                .size = sizeof(expected_strs)/sizeof(char*),
                                .lists = &expected_strs[0],
    };

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", file[0],
                        "skip_empty_lines", "true",
                        "Read_From_Head", "true",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    for (i=0; i<sizeof(empty_lines)/sizeof(char*); i++) {
        ret = write_msg(ctx, empty_lines[i], strlen(empty_lines[i]));
        if (!TEST_CHECK(ret > 0)) {
            test_tail_ctx_destroy(ctx);
            exit(EXIT_FAILURE);
        }
    }

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* wait for the record, the tail input can take longer than a fixed delay */
    wait_expected_num_with_timeout(5000, 1, &num);
    if (!TEST_CHECK(num == 1))  {
        TEST_MSG("output error: expect=1 got=%d", num);
    }

    test_tail_ctx_destroy(ctx);
}

static int ignore_older(int expected, char *ignore_older)
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    struct timespec times[2];
    struct flb_time tm;
    char *file[] = {"time_now.log", "time_30m.log", "time_3h.log", "time_3d.log"};
    char *path = "time_*.log";
    char *msg = "hello world";
    int ret;
    int num;
    int unused;

    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        return -1;
    }

    times[0].tv_nsec = 0;
    times[1].tv_nsec = 0;

    flb_time_get(&tm);
    times[0].tv_sec = tm.tm.tv_sec - 3 * 24 * 60 * 60;
    times[1].tv_sec = tm.tm.tv_sec - 3 * 24 * 60 * 60;
    ret = utimensat(AT_FDCWD, file[3], times, 0);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("utimensat failed. errno=%d file=%s", errno, file[3]);
        return -1;
    }

    times[0].tv_sec = tm.tm.tv_sec - 3 * 60 * 60;
    times[1].tv_sec = tm.tm.tv_sec - 3 * 60 * 60;
    ret = utimensat(AT_FDCWD, file[2], times, 0);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("utimensat failed. errno=%d file=%s", errno, file[2]);
        return -1;
    }

    times[0].tv_sec = tm.tm.tv_sec - 30 * 60;
    times[1].tv_sec = tm.tm.tv_sec - 30 * 60;
    ret = utimensat(AT_FDCWD, file[1], times, 0);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("utimensat failed. errno=%d file=%s", errno, file[1]);
        return -1;
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", path,
                        "ignore_older", ignore_older,
                        NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        return -1;
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num == expected))  {
        TEST_MSG("output num error. expect=%d got=%d", expected, num);
        return -1;
    }

    test_tail_ctx_destroy(ctx);
    return 0;
}

void flb_test_ignore_older()
{
    int ret;
    char *ignore_olders[] = {"10m", "40m", "4h", "4d"};
    int expecteds[] = {1/*10m*/, 2/*10m, 40m*/, 3/*10m, 40m, 4h*/, 4 /*all*/};
    int i;

    TEST_CHECK(sizeof(ignore_olders)/sizeof(char*) == sizeof(expecteds)/sizeof(int));

    for (i=0; i<sizeof(expecteds)/sizeof(int); i++) {
        ret = ignore_older(expecteds[i], ignore_olders[i]);
        if (!TEST_CHECK(ret == 0)) {
            TEST_MSG("case %d failed. ignore_older=%s", i, ignore_olders[i]);
            exit(EXIT_FAILURE);
        }
    }
}

void flb_test_in_tail_ignore_active_older_files()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"source_file.log"};
    char *path = "source_file.log";
    char *msg = "TEST LINE";
    const int expected = 1;
    int ret;
    int num;
    int unused;

    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        return;
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", path,
                        "ignore_older", "2s",
                        "read_from_head", "on",
                        "ignore_active_older_files", "on",
                        NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);

    if (!TEST_CHECK(ret == 0)) {
        test_tail_ctx_destroy(ctx);

        return;
    }

    ret = write_msg(ctx, msg, strlen(msg));

    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);

        return;
    }

    /* waiting to flush */
    flb_time_msleep(6000);

    ret = write_msg(ctx, msg, strlen(msg));

    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);

        return;
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num == expected))  {
        TEST_MSG("output num error. expect=%d got=%d", expected, num);
    }

    test_tail_ctx_destroy(ctx);
}

/*
 * Verify that a file excluded by ignore_active_older_files is re-picked up
 * once its mtime is refreshed by a new write.
 *
 * Sequence:
 *   1. Write msg1  → engine reads it (count = 1)
 *   2. Wait 4 s    → purge fires (rotate_wait=1s), file is >2s old; inode
 *                    registered as aged-out and file removed from monitoring
 *   3. Write msg2  → mtime is now fresh
 *   4. Wait 3 s    → scan fires (refresh_interval=1s), sees fresh mtime;
 *                    unregisters aged-out entry and re-adds file at the
 *                    stored offset (file->offset saved at age-out time);
 *                    engine reads only msg2 (count += 1)
 *   5. Assert count == 2
 */
void flb_test_in_tail_ignore_active_older_files_reread_on_update()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"source_file_reread.log"};
    char *path = "source_file_reread.log";
    char *msg = "TEST LINE";
    const int expected = 2;
    const int expected_before_rotate = 1;
    int ret;
    int num;
    int unused;

    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        return;
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path",                               path,
                        "ignore_older",                      "2s",
                        "rotate_wait",                       "1s",
                        "refresh_interval",                  "1s",
                        "read_newly_discovered_files_from_head", "false",
                        "ignore_active_older_files",         "on",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    if (!TEST_CHECK(ret == 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }

    /* Write first message and allow it to be flushed */
    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }

    /* Wait until msg1 is consumed before starting the aging clock. */
    wait_expected_num_with_timeout(5000, expected_before_rotate, &num);
    if (!TEST_CHECK(num == expected_before_rotate)) {
        TEST_MSG("msg1 not consumed in time. got=%d", num);
        test_tail_ctx_destroy(ctx);
        return;
    }

    /*
     * Wait long enough for the purge callback (rotate_wait=1s) to fire and
     * detect that the file's mtime is older than ignore_older=2s, which
     * removes the file from monitoring and registers its inode as aged-out.
     */
    flb_time_msleep(4000);

    /* Append new content: this updates mtime so the file is no longer old */
    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }

    /*
     * Wait for the scan callback (refresh_interval=1s) to re-evaluate the
     * aged-out entry, find the fresh mtime, unregister the entry, and
     * re-add the file.  The file is re-added at the stored offset (the read
     * position saved when the file was aged out), so only msg2 — the content
     * that refreshed the mtime — is flushed (count += 1).
     */
    wait_expected_num_with_timeout(5000, expected, &num);

    if (!TEST_CHECK(num == expected)) {
        TEST_MSG("output num error. expect=%d got=%d", expected, num);
    }

    test_tail_ctx_destroy(ctx);
}

void flb_test_in_tail_ignore_active_older_files_reread_on_update_default_read_from_head()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"source_file_reread_default.log"};
    char *path = "source_file_reread_default.log";
    char *msg = "TEST LINE";
    const int expected = 2;
    const int expected_before_rotate = 1;
    int ret;
    int num;
    int unused;

    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        return;
    }

    /*
     * Do not set read_newly_discovered_files_from_head — leave it at its
     * default (true).  The fix in set_file_position must honour the saved
     * offset even when ctx->read_from_head is true, so only msg2 is flushed
     * on re-pickup rather than replaying msg1 from the start.
     */
    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path",                      path,
                        "ignore_older",              "2s",
                        "rotate_wait",               "1s",
                        "refresh_interval",          "1s",
                        "ignore_active_older_files", "on",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    if (!TEST_CHECK(ret == 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }

    /* Write first message and allow it to be flushed */
    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }

    /* Wait until msg1 is consumed before starting the aging clock. */
    wait_expected_num_with_timeout(5000, expected_before_rotate, &num);
    if (!TEST_CHECK(num == expected_before_rotate)) {
        TEST_MSG("msg1 not consumed in time. got=%d", num);
        test_tail_ctx_destroy(ctx);
        return;
    }

    /*
     * Wait long enough for the purge callback (rotate_wait=1s) to fire and
     * age out the file.
     */
    flb_time_msleep(4000);

    /* Append new content: updates mtime so the file is no longer old */
    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }

    /*
     * The scan callback re-adds the file from the stored offset.  With the
     * default read_newly_discovered_files_from_head=true, set_file_position
     * must still seek to the saved offset so msg1 is not replayed.
     * Total expected: 1 (msg1) + 1 (msg2) = 2.
     */
    wait_expected_num_with_timeout(5000, expected, &num);

    if (!TEST_CHECK(num == expected)) {
        TEST_MSG("output num error. expect=%d got=%d", expected, num);
    }

    test_tail_ctx_destroy(ctx);
}

#ifndef FLB_SYSTEM_WINDOWS
void flb_test_in_tail_purge_deleted_file_with_pending_bytes()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    struct flb_input_instance *ins;
    struct flb_tail_config *tail_ctx;
    struct mk_list *head;
    char *file[] = {"/tmp/source_file_deleted_pending.log"};
    char *path = "/tmp/source_file_deleted_pending.log";
    char *msg1 = "LINE 1 BEFORE UNLINK";
    char *msg2 = "LINE 2 BEFORE UNLINK WITH PENDING";
    char *msg3 = "LINE 3 STILL UNREAD BEFORE PURGE";
    const int expected_before_unlink = 1;
    const int expected_total = 3;
    int ret;
    int num;
    int unused;
    int i;
    int purged;

    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        return;
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "path",                               path,
                        "rotate_wait",                       "1s",
                        "refresh_interval",                  "1s",
                        "read_newly_discovered_files_from_head", "true",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    if (!TEST_CHECK(ret == 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }

    head = ctx->flb->config->inputs.next;
    ins = mk_list_entry(head, struct flb_input_instance, _head);

    ret = write_msg(ctx, msg1, strlen(msg1));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }

    wait_expected_num_with_timeout(5000, expected_before_unlink, &num);
    if (!TEST_CHECK(num == expected_before_unlink)) {
        TEST_MSG("msg1 not consumed in time. got=%d", num);
        test_tail_ctx_destroy(ctx);
        return;
    }

    /* Pause input ingestion to simulate heavy load / buffer pause while new data arrives */
    ret = flb_input_pause(ins);
    TEST_CHECK(ret == 0);

    /* Append more messages into the open file while paused */
    ret = write_msg(ctx, msg2, strlen(msg2));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }
    ret = write_msg(ctx, msg3, strlen(msg3));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }

    /* Unlink the file from filesystem (st_nlink == 0) while bytes are pending */
    ret = unlink(path);
    TEST_CHECK(ret == 0);

    /* Wait long enough for purge timer (rotate_wait = 1s) to fire while paused */
    flb_time_msleep(2500);

    /* Resume input ingestion */
    ret = flb_input_resume(ins);
    TEST_CHECK(ret == 0);

    /* Verify all pending data was preserved and read through the unlinked descriptor */
    wait_expected_num_with_timeout(5000, expected_total, &num);
    if (!TEST_CHECK(num == expected_total)) {
        TEST_MSG("output num error. expect=%d got=%d", expected_total, num);
    }

    /* Wait for purge timer to fire now that file is fully drained */
    tail_ctx = ins->context;
    purged = FLB_FALSE;
    for (i = 0; i < 50; i++) {
        flb_time_msleep(100);
        if (mk_list_size(&tail_ctx->files_event) == 0) {
            purged = FLB_TRUE;
            break;
        }
    }
    if (!TEST_CHECK(purged == FLB_TRUE)) {
        TEST_MSG("drained deleted file was not purged from monitored list");
    }

    test_tail_ctx_destroy(ctx);
}

void flb_test_in_tail_purge_deleted_file_stat()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    struct flb_input_instance *ins;
    struct flb_tail_config *tail_ctx;
    struct mk_list *head;
    char *file[] = {"/tmp/source_file_deleted_pending_stat.log"};
    char *path = "/tmp/source_file_deleted_pending_stat.log";
    char *msg1 = "LINE 1 BEFORE UNLINK";
    char *msg2 = "LINE 2 BEFORE UNLINK WITH PENDING";
    char *msg3 = "LINE 3 STILL UNREAD BEFORE PURGE";
    const int expected_before_unlink = 1;
    const int expected_total = 3;
    int ret;
    int num;
    int unused;
    int i;
    int purged;

    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        return;
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "path",                               path,
                        "inotify_watcher",                   "false",
                        "rotate_wait",                       "1s",
                        "refresh_interval",                  "1s",
                        "read_newly_discovered_files_from_head", "true",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    if (!TEST_CHECK(ret == 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }

    head = ctx->flb->config->inputs.next;
    ins = mk_list_entry(head, struct flb_input_instance, _head);

    ret = write_msg(ctx, msg1, strlen(msg1));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }

    wait_expected_num_with_timeout(5000, expected_before_unlink, &num);
    if (!TEST_CHECK(num == expected_before_unlink)) {
        TEST_MSG("msg1 not consumed in time. got=%d", num);
        test_tail_ctx_destroy(ctx);
        return;
    }

    ret = flb_input_pause(ins);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg2, strlen(msg2));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }
    ret = write_msg(ctx, msg3, strlen(msg3));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }

    ret = unlink(path);
    TEST_CHECK(ret == 0);

    flb_time_msleep(2500);

    ret = flb_input_resume(ins);
    TEST_CHECK(ret == 0);

    wait_expected_num_with_timeout(5000, expected_total, &num);
    if (!TEST_CHECK(num == expected_total)) {
        TEST_MSG("output num error. expect=%d got=%d", expected_total, num);
    }

    tail_ctx = ins->context;
    purged = FLB_FALSE;
    for (i = 0; i < 50; i++) {
        flb_time_msleep(100);
        if (mk_list_size(&tail_ctx->files_event) == 0 &&
            mk_list_size(&tail_ctx->files_static) == 0) {
            purged = FLB_TRUE;
            break;
        }
    }
    if (!TEST_CHECK(purged == FLB_TRUE)) {
        TEST_MSG("drained deleted file was not purged from monitored list in stat mode");
    }

    test_tail_ctx_destroy(ctx);
}

void flb_test_in_tail_deleted_file_no_newline_drain()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    struct flb_input_instance *ins;
    struct flb_tail_config *tail_ctx;
    struct mk_list *head;
    char *file[] = {"/tmp/source_file_deleted_no_newline.log"};
    char *path = "/tmp/source_file_deleted_no_newline.log";
    char *msg1 = "LINE 1 WITH NEWLINE";
    char *msg_partial = "PARTIAL LINE NO NEWLINE";
    const int expected = 1;
    int ret;
    int num;
    int unused;
    int i;
    int purged;

    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        return;
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "path",                               path,
                        "rotate_wait",                       "1s",
                        "refresh_interval",                  "1s",
                        "read_newly_discovered_files_from_head", "true",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    if (!TEST_CHECK(ret == 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }

    head = ctx->flb->config->inputs.next;
    ins = mk_list_entry(head, struct flb_input_instance, _head);

    ret = write_msg(ctx, msg1, strlen(msg1));
    TEST_CHECK(ret > 0);

    wait_expected_num_with_timeout(5000, expected, &num);
    TEST_CHECK(num == expected);

    /* Write partial line without trailing newline */
    ret = write(ctx->fds[0], msg_partial, strlen(msg_partial));
    TEST_CHECK(ret > 0);

    /* Unlink file */
    ret = unlink(path);
    TEST_CHECK(ret == 0);

    /* Wait for purge timer: file should be purged despite buf_len > 0 and NOT hang */
    tail_ctx = ins->context;
    purged = FLB_FALSE;
    for (i = 0; i < 50; i++) {
        flb_time_msleep(100);
        if (mk_list_size(&tail_ctx->files_event) == 0) {
            purged = FLB_TRUE;
            break;
        }
    }
    if (!TEST_CHECK(purged == FLB_TRUE)) {
        TEST_MSG("deleted file with partial line at EOF hung and was not purged");
    }

    test_tail_ctx_destroy(ctx);
}

void flb_test_in_tail_stat_truncation()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    struct flb_input_instance *ins;
    struct flb_tail_config *tail_ctx;
    struct flb_tail_file *f;
    struct mk_list *head;
    char *file[] = {"/tmp/source_file_stat_truncation.log"};
    char *path = "/tmp/source_file_stat_truncation.log";
    char *msg1 = "FIRST LINE BEFORE TRUNCATION";
    char *msg2 = "SECOND LINE AFTER TRUNCATION";
    const int expected = 2;
    int ret;
    int num;
    int unused;
    int i;

    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        return;
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "path",                               path,
                        "inotify_watcher",                   "false",
                        "refresh_interval",                  "1s",
                        "read_newly_discovered_files_from_head", "true",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    if (!TEST_CHECK(ret == 0)) {
        test_tail_ctx_destroy(ctx);
        return;
    }

    head = ctx->flb->config->inputs.next;
    ins = mk_list_entry(head, struct flb_input_instance, _head);
    tail_ctx = ins->context;

    ret = write_msg(ctx, msg1, strlen(msg1));
    TEST_CHECK(ret > 0);

    wait_expected_num_with_timeout(5000, 1, &num);
    TEST_CHECK(num == 1);

    /* Truncate the file to 0 */
    ret = ftruncate(ctx->fds[0], 0);
    TEST_CHECK(ret == 0);
    lseek(ctx->fds[0], 0, SEEK_SET);

    /* Wait until stat mode has processed the zero-length file before rewriting */
    f = NULL;
    for (i = 0; i < 50; i++) {
        flb_time_msleep(100);
        if (mk_list_size(&tail_ctx->files_event) > 0) {
            f = mk_list_entry_first(&tail_ctx->files_event, struct flb_tail_file, _head);
            if (f->offset == 0) {
                break;
            }
        }
    }
    if (!TEST_CHECK(f != NULL && f->offset == 0)) {
        TEST_MSG("stat mode did not process zero-length truncation in time");
    }

    /* Write new message after truncation */
    ret = write_msg(ctx, msg2, strlen(msg2));
    TEST_CHECK(ret > 0);

    /* Verify msg2 is read and processed after truncation in stat mode */
    wait_expected_num_with_timeout(5000, expected, &num);
    if (!TEST_CHECK(num == expected)) {
        TEST_MSG("output num error after truncation. expect=%d got=%d", expected, num);
    }

    test_tail_ctx_destroy(ctx);
    unlink(path);
}
#endif

void flb_test_inotify_watcher_false()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"inotify_watcher_false.log"};
    char *msg = "hello world";
    int ret;
    int num;

    char *expected_strs[] = {msg};
    struct str_list expected = {
                                .size = sizeof(expected_strs)/sizeof(char*),
                                .lists = &expected_strs[0],
    };

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", file[0],
                        "inotify_watcher", "false",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(1500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no output");
    }

    test_tail_ctx_destroy(ctx);
}

#ifdef FLB_HAVE_INOTIFY
static int wait_tail_collectors_state(struct flb_tail_config *tail_ctx,
                                      struct flb_input_instance *ins,
                                      int expected)
{
    int i;
    int fs_running;
    int progress_running;

    for (i = 0; i < 50; i++) {
        fs_running = flb_input_collector_running(tail_ctx->coll_fd_fs1, ins);
        progress_running = flb_input_collector_running(tail_ctx->coll_fd_progress_check,
                                                       ins);
        if (fs_running == expected && progress_running == expected) {
            return 0;
        }

        flb_time_msleep(100);
    }

    return -1;
}

void flb_test_inotify_pause_collectors()
{
    int ret;
    struct mk_list *head;
    struct flb_input_instance *ins;
    struct flb_tail_config *tail_ctx;
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"inotify_pause_collectors.log"};

    cb_data.cb = cb_count_msgpack;
    cb_data.data = NULL;

    ctx = test_tail_ctx_create(&cb_data, &file[0], 1, FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "path", file[0],
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    head = ctx->flb->config->inputs.next;
    ins = mk_list_entry(head, struct flb_input_instance, _head);
    tail_ctx = ins->context;

    TEST_CHECK(flb_input_collector_running(tail_ctx->coll_fd_fs1, ins) == FLB_TRUE);
    TEST_CHECK(flb_input_collector_running(tail_ctx->coll_fd_progress_check,
                                           ins) == FLB_TRUE);

    ret = flb_input_pause(ins);
    TEST_CHECK(ret == 0);
    TEST_CHECK(flb_input_collector_running(tail_ctx->coll_fd_fs1, ins) == FLB_FALSE);
    TEST_CHECK(flb_input_collector_running(tail_ctx->coll_fd_progress_check,
                                           ins) == FLB_FALSE);

    ret = flb_input_resume(ins);
    TEST_CHECK(ret == 0);
    TEST_CHECK(flb_input_collector_running(tail_ctx->coll_fd_fs1, ins) == FLB_TRUE);
    TEST_CHECK(flb_input_collector_running(tail_ctx->coll_fd_progress_check,
                                           ins) == FLB_TRUE);

    test_tail_ctx_destroy(ctx);
}

void flb_test_inotify_threaded_pause_collectors()
{
    int ret;
    struct mk_list *head;
    struct flb_input_instance *ins;
    struct flb_tail_config *tail_ctx;
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"inotify_threaded_pause_collectors.log"};

    cb_data.cb = cb_count_msgpack;
    cb_data.data = NULL;

    ctx = test_tail_ctx_create(&cb_data, &file[0], 1, FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->i_ffd,
                        "path", file[0],
                        "threaded", "true",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    head = ctx->flb->config->inputs.next;
    ins = mk_list_entry(head, struct flb_input_instance, _head);
    tail_ctx = ins->context;

    ret = wait_tail_collectors_state(tail_ctx, ins, FLB_TRUE);
    TEST_CHECK(ret == 0);

    ret = flb_input_pause(ins);
    TEST_CHECK(ret == 0);
    ret = wait_tail_collectors_state(tail_ctx, ins, FLB_FALSE);
    TEST_CHECK(ret == 0);

    ret = flb_input_resume(ins);
    TEST_CHECK(ret == 0);
    ret = wait_tail_collectors_state(tail_ctx, ins, FLB_TRUE);
    TEST_CHECK(ret == 0);

    test_tail_ctx_destroy(ctx);
}
#endif

#ifdef FLB_HAVE_REGEX
void flb_test_parser()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"parser.log"};
    /* https://httpd.apache.org/docs/2.4/en/logs.html */
    char *msg = "127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] \"GET /apache_pb.gif HTTP/1.0\" 200 2326";
    int ret;
    int num;

    char *expected_strs[] = {"\"method\":\"GET\"", "\"host\":\"127.0.0.1\"","\"user\":\"frank\"",
                             "\"path\":\"/apache_pb.gif\"","\"code\":\"200\"","\"size\":\"2326\""};
    struct str_list expected = {
                                .size = sizeof(expected_strs)/sizeof(char*),
                                .lists = &expected_strs[0],
    };

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", file[0],
                        "parser", "apache2",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* Wait for collection and output on slower runners. */
    wait_num_with_timeout(5000, &num);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    test_tail_ctx_destroy(ctx);
}

void flb_test_tag_regex()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"aa_bb_cc.log"};
    char *tag_regex = "(?<first>[a-z]+)_(?<second>[a-z]+)_(?<third>[a-z]+)\\.log";
    char *tag = "<first>.<second>.<third>"; /* tag will be "aa.bb.cc" */
    char *msg = "hello world";
    int ret;
    int num;

    char *expected_strs[] = {msg};
    struct str_list expected = {
                                .size = sizeof(expected_strs)/sizeof(char*),
                                .lists = &expected_strs[0],
    };

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", file[0],
                        "tag", tag,
                        "tag_regex", tag_regex,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", "aa.bb.cc",
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    test_tail_ctx_destroy(ctx);
}

void flb_test_tag_regex_repeated_capture()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_bb.log"};
    char *tag_regex = "(?<first>[a-z]+)_(?<second>[a-z]+)\\.log";
    /* the composed tag is longer than the template plus the file name */
    char *tag = "<first>.<first>.<first>.<second>.<missing>";
    char *expected_tag = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa."
                         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa."
                         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa."
                         "bb._";
    char *msg = "hello world";
    int ret;
    int num;

    char *expected_strs[] = {msg};
    struct str_list expected = {
                                .size = sizeof(expected_strs)/sizeof(char*),
                                .lists = &expected_strs[0],
    };

    clear_output_num();

    cb_data.cb = cb_check_json_str_list;
    cb_data.data = &expected;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_TRUE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", file[0],
                        "tag", tag,
                        "tag_regex", tag_regex,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         "match", expected_tag,
                         "format", "json",
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no outputs");
    }

    test_tail_ctx_destroy(ctx);
}
#endif /* FLB_HAVE_REGEX */

#ifdef FLB_HAVE_SQLDB
void flb_test_db()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *file[] = {"test_db.log"};
    char *db = "test_db.db";
    char *msg_init = "hello world";
    char *msg = "hello db";
    char *msg_end = "hello db end";
    int i;
    int ret;
    int num;
    int unused;

    unlink(db);

    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_FALSE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", file[0],
                        "db", db,
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg_init, strlen(msg_init));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        unlink(db);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no output");
    }

    if (ctx->fds != NULL) {
        for (i=0; i<ctx->fd_num; i++) {
            close(ctx->fds[i]);
        }
        flb_free(ctx->fds);
    }
    flb_stop(ctx->flb);
    flb_destroy(ctx->flb);
    flb_free(ctx);

    /* re-init to use db */
    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data, &file[0], sizeof(file)/sizeof(char *), FLB_FALSE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        unlink(db);
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", file[0],
                        "db", db,
                        "db.sync", "full",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg, strlen(msg));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        unlink(db);
        exit(EXIT_FAILURE);
    }

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* waiting to flush */
    flb_time_msleep(500);

    ret = write_msg(ctx, msg_end, strlen(msg_end));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        unlink(db);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num == 2))  {
        /* 2 = msg + msg_end */
        TEST_MSG("num error. expect=2 got=%d", num);
    }

    test_tail_ctx_destroy(ctx);
    unlink(db);
}

void flb_test_db_delete_stale_file()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *org_file[] = {"test_db.log", "test_db_stale.log"};
    char *tmp_file[] = {"test_db.log"};
    char *path = "test_db.log, test_db_stale.log";
    char *move_file[] = {"test_db_stale.log", "test_db_stale_new.log"};
    char *new_file[] = {"test_db.log", "test_db_stale_new.log"};
    char *new_path = "test_db.log, test_db_stale_new.log";
    char *db = "test_db.db";
    char *msg_init = "hello world";
    char *msg_end = "hello db end";
    int i;
    int ret;
    int num;
    int unused;

    unlink(db);

    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data,
                               &org_file[0],
                               sizeof(org_file)/sizeof(char *),
                               FLB_FALSE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", path,
                        "read_from_head", "true",
                        "db", db,
                        "db.sync", "full",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg_init, strlen(msg_init));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        unlink(db);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no output");
    }

    if (ctx->fds != NULL) {
        for (i=0; i<ctx->fd_num; i++) {
            close(ctx->fds[i]);
        }
        flb_free(ctx->fds);
    }
    flb_stop(ctx->flb);
    flb_destroy(ctx->flb);
    flb_free(ctx);

    /* re-init to use db */
    clear_output_num();

    /*
     * Changing the file name from 'test_db_stale.log' to
     * 'test_db_stale_new.log.' In this scenario, it is assumed that the
     * file was deleted after the FluentBit was terminated. However, since
     * the FluentBit was shutdown, the inode remains in the database.
     * The reason for renaming is to preserve the existing file for later use.
     */
    ret = rename(move_file[0], move_file[1]);
    TEST_CHECK(ret == 0);

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data,
                               &tmp_file[0],
                               sizeof(tmp_file)/sizeof(char *),
                               FLB_FALSE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        unlink(db);
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", path,
                        "read_from_head", "true",
                        "db", db,
                        "db.sync", "full",
                        NULL);
    TEST_CHECK(ret == 0);

    /*
     * Start the engine
     * FluentBit will delete stale inodes.
     */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* waiting to flush */
    flb_time_msleep(500);

    if (ctx->fds != NULL) {
        for (i=0; i<ctx->fd_num; i++) {
            close(ctx->fds[i]);
        }
        flb_free(ctx->fds);
    }
    flb_stop(ctx->flb);
    flb_destroy(ctx->flb);
    flb_free(ctx);

    /* re-init to use db */
    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data,
                               &new_file[0],
                               sizeof(new_file)/sizeof(char *),
                               FLB_FALSE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        unlink(db);
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", new_path,
                        "read_from_head", "true",
                        "db", db,
                        "db.sync", "full",
                        NULL);
    TEST_CHECK(ret == 0);

    /*
     * Start the engine
     * 'test_db_stale_new.log.' is a new file.
     * The inode of 'test_db_stale.log' was deleted previously.
     * So, it reads from the beginning of the file.
     */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* waiting to flush */
    flb_time_msleep(500);

    ret = write_msg(ctx, msg_end, strlen(msg_end));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        unlink(db);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num == 3))  {
        /* 3 =
         * test_db.log : "hello db end"
         * test_db_stale.log : "msg_init" + "hello db end"
         */
        TEST_MSG("num error. expect=3 got=%d", num);
    }

    test_tail_ctx_destroy(ctx);
    unlink(db);
}

void flb_test_db_compare_filename()
{
    struct flb_lib_out_cb cb_data;
    struct test_tail_ctx *ctx;
    char *org_file[] = {"test_db.log"};
    char *moved_file[] = {"test_db_moved.log"};
    char *db = "test_db.db";
    char *msg_init = "hello world";
    char *msg_moved = "hello world moved";
    char *msg_end = "hello db end";
    int i;
    int ret;
    int num;
    int unused;

    unlink(db);

    clear_output_num();

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data,
                               &org_file[0],
                               sizeof(org_file)/sizeof(char *),
                               FLB_FALSE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", org_file[0],
                        "read_from_head", "true",
                        "db", db,
                        "db.sync", "full",
                        "db.compare_filename", "true",
                        NULL);
    TEST_CHECK(ret == 0);

    ret = flb_output_set(ctx->flb, ctx->o_ffd,
                         NULL);
    TEST_CHECK(ret == 0);

    /* Start the engine */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    ret = write_msg(ctx, msg_init, strlen(msg_init));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        unlink(db);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num > 0))  {
        TEST_MSG("no output");
    }

    if (ctx->fds != NULL) {
        for (i=0; i<ctx->fd_num; i++) {
            close(ctx->fds[i]);
        }
        flb_free(ctx->fds);
    }
    flb_stop(ctx->flb);
    flb_destroy(ctx->flb);
    flb_free(ctx);

    /* re-init to use db */
    clear_output_num();

    /*
     * Changing the file name from 'test_db.log' to 'test_db_moved.log.'
     * In this scenario, it is assumed that the FluentBit has been terminated,
     * and the file has been recreated with the same inode, with offsets equal
     * to or greater than the previous file.
     */
    ret = rename(org_file[0], moved_file[0]);
    TEST_CHECK(ret == 0);

    cb_data.cb = cb_count_msgpack;
    cb_data.data = &unused;

    ctx = test_tail_ctx_create(&cb_data,
                               &moved_file[0],
                               sizeof(moved_file)/sizeof(char *),
                               FLB_FALSE);
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("test_ctx_create failed");
        unlink(db);
        exit(EXIT_FAILURE);
    }

    ret = flb_input_set(ctx->flb, ctx->o_ffd,
                        "path", moved_file[0],
                        "read_from_head", "true",
                        "db", db,
                        "db.sync", "full",
                        "db.compare_filename", "true",
                        NULL);
    TEST_CHECK(ret == 0);

    /*
     * Start the engine
     * The file has been newly created, and due to the 'db.compare_filename'
     * option being set to true, it compares filenames to consider it a new
     * file even if the inode is the same. If the option is set to false,
     * it can be assumed to be the same file as before.
     */
    ret = flb_start(ctx->flb);
    TEST_CHECK(ret == 0);

    /* waiting to flush */
    flb_time_msleep(500);

    ret = write_msg(ctx, msg_moved, strlen(msg_moved));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        unlink(db);
        exit(EXIT_FAILURE);
    }

    ret = write_msg(ctx, msg_end, strlen(msg_end));
    if (!TEST_CHECK(ret > 0)) {
        test_tail_ctx_destroy(ctx);
        unlink(db);
        exit(EXIT_FAILURE);
    }

    /* waiting to flush */
    flb_time_msleep(500);

    num = get_output_num();
    if (!TEST_CHECK(num == 3))  {
        /* 3 = msg_init + msg_moved + msg_end */
        TEST_MSG("num error. expect=3 got=%d", num);
    }

    test_tail_ctx_destroy(ctx);
    unlink(db);
}
#endif /* FLB_HAVE_SQLDB */

/* Test list */
#ifdef __linux__
static void flb_test_file_name_truncated(void)
{
    char directory[] = "/tmp/flb-tail-name-XXXXXX";
    char component[241];
    int directories[19];
    int i;
    size_t remaining;
    size_t depth;
    char *name;
    struct flb_tail_file file = {0};

    TEST_ASSERT(mkdtemp(directory) != NULL);
    directories[0] = open(directory, O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(directories[0] >= 0);
    memset(component, 'a', sizeof(component) - 1);
    component[sizeof(component) - 1] = '\0';
    for (i = 1; i < 19; i++) {
        TEST_ASSERT(mkdirat(directories[i - 1], component, 0700) == 0);
        directories[i] = openat(directories[i - 1], component, O_RDONLY | O_DIRECTORY);
        TEST_ASSERT(directories[i] >= 0);
    }
    file.fd = openat(directories[18], "log", O_CREAT | O_RDWR, 0600);
    TEST_ASSERT(file.fd >= 0);
    name = flb_tail_file_name(&file);
    TEST_CHECK(name == NULL);
    flb_free(name);
    close(file.fd);
    TEST_CHECK(unlinkat(directories[18], "log", 0) == 0);

    /* Leave exactly one byte for the pathname terminator. */
    remaining = PATH_MAX - 2 - strlen(directory);
    depth = remaining / sizeof(component);
    TEST_ASSERT(depth < sizeof(directories) / sizeof(directories[0]));
    remaining %= sizeof(component);
    TEST_ASSERT(remaining > 0);
    component[remaining] = '\0';
    file.fd = openat(directories[depth], component, O_CREAT | O_RDWR, 0600);
    TEST_ASSERT(file.fd >= 0);
    name = flb_tail_file_name(&file);
    TEST_CHECK(name != NULL && strlen(name) == PATH_MAX - 1);
    flb_free(name);
    close(file.fd);
    TEST_CHECK(unlinkat(directories[depth], component, 0) == 0);
    component[remaining] = 'a';

    for (i = 18; i > 0; i--) {
        close(directories[i]);
        TEST_CHECK(unlinkat(directories[i - 1], component, AT_REMOVEDIR) == 0);
    }
    close(directories[0]);
    TEST_CHECK(rmdir(directory) == 0);
}
#endif

TEST_LIST = {
#ifdef __linux__
    {"file_name_truncated", flb_test_file_name_truncated},
#endif
    {"issue_3943", flb_test_in_tail_issue_3943},
    /* Properties */
    {"skip_long_lines", flb_test_in_tail_skip_long_lines},
    {"truncate_long_lines",          flb_test_in_tail_truncate_long_lines},
    {"truncate_long_lines_utf8",     flb_test_in_tail_truncate_long_lines_utf8},
    {"path_comma", flb_test_path_comma},
    {"path_key", flb_test_path_key},
    {"exclude_path", flb_test_exclude_path},
#ifdef _WIN32
    {"windows_native_handles", flb_test_windows_native_handles},
    {"windows_extended_path_prefixes", flb_test_windows_extended_path_prefixes},
#endif
    {"offset_key", flb_test_offset_key},
    {"multiline_offset_key", flb_test_multiline_offset_key},
    {"skip_empty_lines", flb_test_skip_empty_lines},
    {"skip_empty_lines_crlf", flb_test_skip_empty_lines_crlf},
    {"ignore_older", flb_test_ignore_older},
    {"ignore_active_older_files", flb_test_in_tail_ignore_active_older_files},
    {"ignore_active_older_files_reread_on_update", flb_test_in_tail_ignore_active_older_files_reread_on_update},
    {"ignore_active_older_files_reread_on_update_default_read_from_head", flb_test_in_tail_ignore_active_older_files_reread_on_update_default_read_from_head},
#ifndef FLB_SYSTEM_WINDOWS
    {"purge_deleted_file_with_pending_bytes", flb_test_in_tail_purge_deleted_file_with_pending_bytes},
    {"purge_deleted_file_stat", flb_test_in_tail_purge_deleted_file_stat},
    {"deleted_file_no_newline_drain", flb_test_in_tail_deleted_file_no_newline_drain},
    {"stat_truncation", flb_test_in_tail_stat_truncation},
#endif
#ifdef FLB_HAVE_INOTIFY
    {"inotify_watcher_false", flb_test_inotify_watcher_false},
    {"inotify_pause_collectors", flb_test_inotify_pause_collectors},
    {"inotify_threaded_pause_collectors", flb_test_inotify_threaded_pause_collectors},
#endif /* FLB_HAVE_INOTIFY */

#ifdef FLB_HAVE_REGEX
    {"parser", flb_test_parser},
    {"tag_regex", flb_test_tag_regex},
    {"tag_regex_repeated_capture", flb_test_tag_regex_repeated_capture},
#endif /* FLB_HAVE_INOTIFY */

#ifdef FLB_HAVE_SQLDB
    {"db", flb_test_db},
    {"db_delete_stale_file", flb_test_db_delete_stale_file},
    {"db_compare_filename", flb_test_db_compare_filename},
#endif

#ifdef FLB_HAVE_UNICODE_ENCODER
    {"utf16le_c", flb_test_in_tail_utf16le_c},
    {"utf16be_c", flb_test_in_tail_utf16be_c},
    {"utf16le_j", flb_test_in_tail_utf16le_j},
    {"utf16be_j", flb_test_in_tail_utf16be_j},
    {"utf16le_subdivision_flags", flb_test_in_tail_utf16le_subdivision_flags},
    {"utf16be_subdivision_flags", flb_test_in_tail_utf16be_subdivision_flags},
#endif

#ifdef in_tail
    {"in_tail_dockermode",                          flb_test_in_tail_dockermode},
    {"in_tail_dockermode_splitted_line",            flb_test_in_tail_dockermode_splitted_line},
    {"in_tail_dockermode_multiple_lines",           flb_test_in_tail_dockermode_multiple_lines},
    {"in_tail_dockermode_splitted_multiple_lines",  flb_test_in_tail_dockermode_splitted_multiple_lines},
    {"in_tail_dockermode_firstline_detection",      flb_test_in_tail_dockermode_firstline_detection},
    {"in_tail_multiline_json_and_regex",            flb_test_in_tail_multiline_json_and_regex},
    {"in_tail_generic_enc_big5",                    flb_test_in_tail_generic_enc_big5},
    {"in_tail_generic_enc_gb18030",                 flb_test_in_tail_generic_enc_gb18030},
    {"in_tail_generic_enc_gbk",                     flb_test_in_tail_generic_enc_gbk},
    {"in_tail_generic_enc_sjis",                    flb_test_in_tail_generic_enc_sjis},
    {"in_tail_generic_enc_win1250",                 flb_test_in_tail_generic_enc_win1250},
    {"in_tail_generic_enc_win1251",                 flb_test_in_tail_generic_enc_win1251},
    {"in_tail_generic_enc_win1252",                 flb_test_in_tail_generic_enc_win1252},
    {"in_tail_generic_enc_win1253",                 flb_test_in_tail_generic_enc_win1253},
    {"in_tail_generic_enc_win1254",                 flb_test_in_tail_generic_enc_win1254},
    {"in_tail_generic_enc_win1255",                 flb_test_in_tail_generic_enc_win1255},
    {"in_tail_generic_enc_win1256",                 flb_test_in_tail_generic_enc_win1256},
#endif
    {NULL, NULL}
};
