/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2019-2020 The Fluent Bit Authors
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
#include <stdlib.h>
#ifndef _WIN32
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_network.h>
#include <string.h>
#ifdef __linux__
#include <dirent.h>
#endif

#include "flb_tests_runtime.h"

/* Test data*/

/* Test functions*/
void flb_test_engine_wildcard(void);
void flb_test_engine_input_threaded_after_start(void);
void flb_test_engine_input_tls_settings_without_tls(void);
void flb_test_engine_input_tls_settings_with_tls(void);
#ifdef __linux__
void flb_test_engine_descriptors_released(void);
#endif

/* Test list */
TEST_LIST = {
    {"wildcard",    flb_test_engine_wildcard },
    {"input_threaded_after_start", flb_test_engine_input_threaded_after_start },
    {"input_tls_settings_without_tls", flb_test_engine_input_tls_settings_without_tls },
    {"input_tls_settings_with_tls", flb_test_engine_input_tls_settings_with_tls },
#ifdef __linux__
    {"descriptors_released", flb_test_engine_descriptors_released },
#endif
    {NULL, NULL}
};

#define MAX_WAIT_TIME 1500
int64_t result_time;
static inline int64_t set_result(int64_t v)
{
#ifdef _WIN32
    return InterlockedExchange64((volatile LONG64 *)&result_time, v);
#else
    int64_t old = __sync_lock_test_and_set(&result_time, v);
    return old;
#endif
}

static inline int64_t get_result(void)
{
#ifdef _WIN32
    return InterlockedCompareExchange64((volatile LONG64 *)&result_time, 0, 0);
#else
    int64_t old = __sync_fetch_and_add(&result_time, 0);
    return old;
#endif
}

static inline int64_t time_in_ms()
{
    struct flb_time s;
    flb_time_get(&s);
    return flb_time_to_millisec(&s);
}

int callback_test(void* data, size_t size, void* cb_data)
{
    if (size > 0) {
        flb_lib_free(data);
        set_result(time_in_ms()); /* success */
    }
    return 0;
}

int check_routing(const char* tag,
                  const char* match,
                  const char* match_regex,
                  bool expect)
{
    int in_ffd;
    int out_ffd;
    int64_t ret;
    int64_t start;
    flb_ctx_t    *ctx    = NULL;
    char         *str    = (char*)"[1, {\"key\":\"value\"}]";

    struct flb_lib_out_cb cb;
    cb.cb   = callback_test;
    cb.data = NULL;

    /* initialize */
    ctx = flb_create();

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", tag, NULL);

    out_ffd = flb_output(ctx, (char *) "lib", &cb);
    TEST_CHECK(out_ffd >= 0);
    if (match) {
        flb_output_set(ctx, out_ffd, "match", match, NULL);
    }
    if (match_regex) {
        flb_output_set(ctx, out_ffd, "match_regex", match_regex, NULL);
    }

    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Daemon", "false", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* start test */
    flb_lib_push(ctx, in_ffd, str, strlen(str));
    set_result(0);
    start = time_in_ms();
    while ( (ret = get_result()) == 0 && (time_in_ms() - start < MAX_WAIT_TIME))
        usleep(10);

    if (expect ? ret == 0 : ret > 0) {
        flb_error("Mismatch: tag:%s, match:%s, match_regex:%s, expect:%s\n",
                    tag,
                    match ? match : "null",
                    match_regex ? match_regex : "null",
                    expect ? "true" : "false");
    }
    TEST_CHECK(expect ? ret > 0 : ret == 0);

    /* finalize */
    flb_stop(ctx);
    flb_destroy(ctx);

    return 0;
}

void flb_test_engine_wildcard(void)
{
    struct test_wildcard_fmt {
        const char* tag;
        const char* match;
        const char* match_regex;
        bool        expect;
    };
    int i = 0;

    struct test_wildcard_fmt checklist[] =
    {
        {"cpu.rpi","cpu.rpi", NULL, true  },
        {"cpu.rpi","cpu.ard", NULL, false },
        {"cpu.rpi","cpu.*",   NULL, true  },
        {"cpu.rpi","*",       NULL, true  },
        {"cpu.rpi","*.*",     NULL, true  },
        {"cpu.rpi","*.rpi",   NULL, true  },
        {"cpu.rpi","mem.*",   NULL, false },
        {"cpu.rpi","*u.r*",   NULL, true  },
        {"cpu.rpi",NULL,      "[a-z]*", true  },
        {"cpu.rpi",NULL,      "[A-Z]*", false },
        {NULL, NULL, NULL, 0}
    };

    while(checklist[i].tag != NULL){
        check_routing(checklist[i].tag,
                      checklist[i].match,
                      checklist[i].match_regex,
                      checklist[i].expect);
        i++;
    }
}

/*
 * The threading model of an input is resolved on initialization, changing
 * the 'threaded' property of a running instance must be rejected.
 */
void flb_test_engine_input_threaded_after_start(void)
{
    int ret;
    int in_ffd;
    int out_ffd;
    int64_t start;
    flb_ctx_t *ctx;
    char *str = (char *) "[1, {\"key\":\"value\"}]";
    struct flb_lib_out_cb cb;

    cb.cb   = callback_test;
    cb.data = NULL;

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "lib", &cb);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* a different threading model is rejected */
    ret = flb_input_set(ctx, in_ffd, "threaded", "on", NULL);
    TEST_CHECK(ret == -1);

    /* the current value is accepted */
    ret = flb_input_set(ctx, in_ffd, "threaded", "off", NULL);
    TEST_CHECK(ret == 0);

    /* the instance keeps working */
    set_result(0);
    flb_lib_push(ctx, in_ffd, str, strlen(str));
    start = time_in_ms();
    while (get_result() == 0 && (time_in_ms() - start < MAX_WAIT_TIME)) {
        usleep(10);
    }
    TEST_CHECK(get_result() > 0);

    flb_stop(ctx);
    flb_destroy(ctx);
}

#ifdef FLB_HAVE_TLS
/* Start a lib input with TLS off and one TLS setting, return flb_start() */
static int start_input_with_tls_setting(const char *key, const char *value)
{
    int ret;
    int in_ffd;
    int out_ffd;
    flb_ctx_t *ctx;
    struct flb_lib_out_cb cb;

    cb.cb = callback_test;
    cb.data = NULL;

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);
    flb_service_set(ctx, "Flush", "0.200000000", "Grace", "1", "Log_Level", "error",
                    NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    ret = flb_input_set(ctx, in_ffd, "tag", "test", key, value, NULL);
    TEST_CHECK(ret == 0);

    out_ffd = flb_output(ctx, (char *) "lib", &cb);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", NULL);

    ret = flb_start(ctx);
    if (ret == 0) {
        flb_stop(ctx);
    }
    flb_destroy(ctx);

    return ret;
}
#endif

/*
 * TLS version and cipher settings on an input with TLS off would be ignored,
 * so the engine must refuse to start.
 */
void flb_test_engine_input_tls_settings_without_tls(void)
{
#ifdef FLB_HAVE_TLS
    int ret;

    ret = start_input_with_tls_setting("tls.min_version", "TLSv1.2");
    TEST_CHECK_(ret == -1, "tls.min_version without tls: flb_start() = %d", ret);

    ret = start_input_with_tls_setting("tls.max_version", "TLSv1.3");
    TEST_CHECK_(ret == -1, "tls.max_version without tls: flb_start() = %d", ret);

    ret = start_input_with_tls_setting("tls.ciphers", "HIGH");
    TEST_CHECK_(ret == -1, "tls.ciphers without tls: flb_start() = %d", ret);
#endif
}

#if defined(FLB_HAVE_TLS) && defined(FLB_RT_CORE_ENGINE_IN_TCP)
#define TLS_CERTIFICATE_FILE FLB_TESTS_DATA_PATH "/data/tls/certificate.pem"
#define TLS_PRIVATE_KEY_FILE FLB_TESTS_DATA_PATH "/data/tls/private_key.pem"

/* Ask the system for a free loopback TCP port, return it or -1 */
static int get_free_port(void)
{
    int port;
    flb_sockfd_t fd;
    socklen_t len;
    struct sockaddr_in addr;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == FLB_INVALID_SOCKET) {
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    len = sizeof(addr);
    if (bind(fd, (struct sockaddr *) &addr, sizeof(addr)) != 0 ||
        getsockname(fd, (struct sockaddr *) &addr, &len) != 0) {
        flb_socket_close(fd);
        return -1;
    }

    port = ntohs(addr.sin_port);
    flb_socket_close(fd);

    return port;
}
#endif

/* The same settings on an input with TLS on still apply and start */
void flb_test_engine_input_tls_settings_with_tls(void)
{
#if defined(FLB_HAVE_TLS) && defined(FLB_RT_CORE_ENGINE_IN_TCP)
    int ret;
    int port;
    int in_ffd;
    int out_ffd;
    char port_str[16];
    flb_ctx_t *ctx;
    struct flb_lib_out_cb cb;

    cb.cb = callback_test;
    cb.data = NULL;

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);
    flb_service_set(ctx, "Flush", "0.200000000", "Grace", "1", "Log_Level", "error",
                    NULL);

    port = get_free_port();
    if (!TEST_CHECK(port > 0)) {
        TEST_MSG("could not get a free port");
        flb_destroy(ctx);
        return;
    }
    snprintf(port_str, sizeof(port_str), "%d", port);

    in_ffd = flb_input(ctx, (char *) "tcp", NULL);
    TEST_CHECK(in_ffd >= 0);
    ret = flb_input_set(ctx, in_ffd,
                        "tag", "test",
                        "listen", "127.0.0.1",
                        "port", port_str,
                        "tls", "on",
                        "tls.verify", "off",
                        "tls.crt_file", TLS_CERTIFICATE_FILE,
                        "tls.key_file", TLS_PRIVATE_KEY_FILE,
                        "tls.min_version", "TLSv1.2",
                        "tls.max_version", "TLSv1.3",
                        "tls.ciphers", "HIGH",
                        NULL);
    TEST_CHECK(ret == 0);

    out_ffd = flb_output(ctx, (char *) "lib", &cb);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    if (ret == 0) {
        flb_stop(ctx);
    }
    flb_destroy(ctx);
#endif
}

#ifdef __linux__
/* Number of descriptors currently open by this process */
static int count_open_descriptors(void)
{
    int count = 0;
    DIR *dir;
    struct dirent *entry;

    dir = opendir("/proc/self/fd");
    if (dir == NULL) {
        return -1;
    }

    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] != '.') {
            count++;
        }
    }
    closedir(dir);

    return count;
}

/* Run one context with a lib input and a lib output from start to end */
static void run_lib_pipeline(void)
{
    int ret;
    int in_ffd;
    int out_ffd;
    int64_t start;
    flb_ctx_t *ctx;
    char *str = (char *) "[1, {\"key\":\"value\"}]";
    struct flb_lib_out_cb cb;

    cb.cb = callback_test;
    cb.data = NULL;

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "lib", &cb);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);

    flb_service_set(ctx, "Flush", "0.2", "Grace", "1", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    set_result(0);
    ret = flb_lib_push(ctx, in_ffd, str, strlen(str));
    TEST_CHECK(ret == (int) strlen(str));

    start = time_in_ms();
    while (get_result() == 0 && (time_in_ms() - start < MAX_WAIT_TIME)) {
        usleep(1000);
    }
    TEST_CHECK(get_result() > 0);

    flb_stop(ctx);
    flb_destroy(ctx);
}

/*
 * Every descriptor opened for a context, the data channel of the lib input
 * included, must be closed once the context is destroyed.
 */
void flb_test_engine_descriptors_released(void)
{
    int i;
    int base;
    int current;

    /* The first run opens what the process keeps for its whole lifetime */
    run_lib_pipeline();

    base = count_open_descriptors();
    if (!TEST_CHECK(base > 0)) {
        TEST_MSG("could not count the open descriptors");
        return;
    }

    for (i = 0; i < 5; i++) {
        run_lib_pipeline();

        current = count_open_descriptors();
        if (!TEST_CHECK(current == base)) {
            TEST_MSG("open descriptors: %d, expected %d (run %d)",
                     current, base, i + 1);
        }
    }
}
#endif
