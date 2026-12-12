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

#include <string.h>
#include <onigmo.h>
#include <fluent-bit/flb_regex.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_parser.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_thread_storage.h>
#include "flb_tests_internal.h"

#define DEFAULT_PARSERS FLB_TESTS_DATA_PATH "/../../conf/parsers.conf"

struct kv_list {
    int index;
    size_t size;
    char **lists;
};
static void cb_kv(const char *name, const char *value,
                  size_t vlen, void *data)
{
    size_t len;
    struct kv_list *l = (struct kv_list*)data;

    if (!TEST_CHECK(name != NULL && value != NULL && data != NULL)) {
        TEST_MSG("input is NULL");
        return;
    }
    len = strlen(name);

    if (!TEST_CHECK(len == strlen(l->lists[l->index * 2]))) {
        TEST_MSG("name: lenght error. got:%zu expect:%zu", len, strlen(l->lists[l->index * 2]));
        TEST_MSG("name: got:%s expect:%s", name, l->lists[l->index * 2]);
        goto cb_kv_end;
    }
    if (!TEST_CHECK(strncmp(name, l->lists[l->index * 2], len) == 0)) {
        TEST_MSG("name: mismatch. got:%s expect:%s", name, l->lists[l->index * 2]);
        goto cb_kv_end;
    }

    if (!TEST_CHECK(vlen == strlen(l->lists[l->index * 2+1]))) {
        TEST_MSG("value: lenght error. got:%zu expect:%zu", vlen, strlen(l->lists[l->index * 2+1]));
        TEST_MSG("value: got:%s expect:%s", value, l->lists[l->index * 2+1]);
        goto cb_kv_end;
    }
    if (!TEST_CHECK(strncmp(value, l->lists[l->index * 2+1], vlen) == 0)) {
        TEST_MSG("value: mismatch. got:%s expect:%s", value, l->lists[l->index * 2+1]);
        goto cb_kv_end;
    }
 cb_kv_end:
    l->index++;
}

static void test_basic()
{
    struct flb_regex *regex = NULL;
    struct flb_regex_search result;
    int ret;
    ssize_t size;
    const char *input = "string 1234 2022/10/24";

    char *expected_strs[] = {"str","string", "num","1234", "time","2022/10/24"};
    struct kv_list expected = {
        .index = 0,
        .size = sizeof(expected_strs)/sizeof(char *),
        .lists = &expected_strs[0],
    };

    regex = flb_regex_create("/(?<str>[a-z]+) (?<num>\\d+) (?<time>\\d{4}/\\d{2}/\\d{2})/");
    if (!TEST_CHECK(regex != NULL)) {
        TEST_MSG("flb_regex_create failed");
        exit(1);
    }

    size = flb_regex_do(regex, input, strlen(input), &result);
    if (!TEST_CHECK(size >= 0)) {
        TEST_MSG("flb_regex_do failed");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_parse(regex, &result, cb_kv, &expected);
    if (!TEST_CHECK(ret != -1)) {
        TEST_MSG("flb_regex_parse failed");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_destroy(regex);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("flb_regex_destroy failed");
        exit(1);
    }
}

/* test uri to check if misunderstanding "/pattern/option" */
static void test_uri()
{
    struct flb_regex *regex = NULL;
    struct flb_regex_search result;
    int ret;
    ssize_t size;
    const char *input = "/uri/is/hoge";

    char *expected_strs[] = {"middle","is"};
    struct kv_list expected = {
        .index = 0,
        .size = sizeof(expected_strs)/sizeof(char *),
        .lists = &expected_strs[0],
    };

    regex = flb_regex_create("/uri/(?<middle>[a-z]+)/hoge");
    if (!TEST_CHECK(regex != NULL)) {
        TEST_MSG("flb_regex_create failed");
        exit(1);
    }

    size = flb_regex_do(regex, input, strlen(input), &result);
    if (!TEST_CHECK(size >= 0)) {
        TEST_MSG("flb_regex_do failed");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_parse(regex, &result, cb_kv, &expected);
    if (!TEST_CHECK(ret != -1)) {
        TEST_MSG("flb_regex_parse failed");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_destroy(regex);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("flb_regex_destroy failed");
        exit(1);
    }
}

/* test "/pattern/i"  */
static void test_option_ignore_case()
{
    struct flb_regex *regex = NULL;
    struct flb_regex_search result;
    int ret;
    ssize_t size;
    const char *input = "STRING";

    char *expected_strs[] = {"str","STRING"};
    struct kv_list expected = {
        .index = 0,
        .size = sizeof(expected_strs)/sizeof(char *),
        .lists = &expected_strs[0],
    };

    regex = flb_regex_create("/(?<str>[a-z]+)/i");
    if (!TEST_CHECK(regex != NULL)) {
        TEST_MSG("flb_regex_create failed");
        exit(1);
    }

    size = flb_regex_do(regex, input, strlen(input), &result);
    if (!TEST_CHECK(size >= 0)) {
        TEST_MSG("flb_regex_do failed");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_parse(regex, &result, cb_kv, &expected);
    if (!TEST_CHECK(ret != -1)) {
        TEST_MSG("flb_regex_parse failed");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_destroy(regex);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("flb_regex_destroy failed");
        exit(1);
    }
}

/* test "/pattern/m" */
static void test_option_multiline()
{
    struct flb_regex *regex = NULL;
    struct flb_regex_search result;
    int ret;
    ssize_t size;
    const char *input = "string\n1234\nstring";

    char *expected_strs[] = {"full_str","string\n1234\nstring"};
    struct kv_list expected = {
        .index = 0,
        .size = sizeof(expected_strs)/sizeof(char *),
        .lists = &expected_strs[0],
    };

    regex = flb_regex_create("/(?<full_str>.+)/m");
    if (!TEST_CHECK(regex != NULL)) {
        TEST_MSG("flb_regex_create failed");
        exit(1);
    }

    size = flb_regex_do(regex, input, strlen(input), &result);
    if (!TEST_CHECK(size >= 0)) {
        TEST_MSG("flb_regex_do failed");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_parse(regex, &result, cb_kv, &expected);
    if (!TEST_CHECK(ret != -1)) {
        TEST_MSG("flb_regex_parse failed");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_destroy(regex);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("flb_regex_destroy failed");
        exit(1);
    }
}

/* test "/pattern/x" */
static void test_option_extend()
{
    struct flb_regex *regex = NULL;
    struct flb_regex_search result;
    int ret;
    ssize_t size;
    const char *input = "3.14";

    char *expected_strs[] = {"pi","3.14"};
    struct kv_list expected = {
        .index = 0,
        .size = sizeof(expected_strs)/sizeof(char *),
        .lists = &expected_strs[0],
    };

    regex = flb_regex_create("/(?<pi>\\d  \\. 14)/x");
    if (!TEST_CHECK(regex != NULL)) {
        TEST_MSG("flb_regex_create failed");
        exit(1);
    }

    size = flb_regex_do(regex, input, strlen(input), &result);
    if (!TEST_CHECK(size >= 0)) {
        TEST_MSG("flb_regex_do failed");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_parse(regex, &result, cb_kv, &expected);
    if (!TEST_CHECK(ret != -1)) {
        TEST_MSG("flb_regex_parse failed");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_destroy(regex);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("flb_regex_destroy failed");
        exit(1);
    }
}

/* test "/pattern/ix" */
static void test_option_i_x()
{
    struct flb_regex *regex = NULL;
    struct flb_regex_search result;
    int ret;
    ssize_t size;
    const char *input = "3.14pi";

    char *expected_strs[] = {"full_str","3.14pi"};
    struct kv_list expected = {
        .index = 0,
        .size = sizeof(expected_strs)/sizeof(char *),
        .lists = &expected_strs[0],
    };

    regex = flb_regex_create("/(?<full_str>\\d  \\. 14PI)/ix");
    if (!TEST_CHECK(regex != NULL)) {
        TEST_MSG("flb_regex_create failed");
        exit(1);
    }

    size = flb_regex_do(regex, input, strlen(input), &result);
    if (!TEST_CHECK(size >= 0)) {
        TEST_MSG("flb_regex_do failed");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_parse(regex, &result, cb_kv, &expected);
    if (!TEST_CHECK(ret != -1)) {
        TEST_MSG("flb_regex_parse failed");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_destroy(regex);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("flb_regex_destroy failed");
        exit(1);
    }
}

static void test_literal_slash()
{
    struct flb_regex *regex = NULL;
    int ret;

    regex = flb_regex_create("/");
    if (!TEST_CHECK(regex != NULL)) {
        TEST_MSG("flb_regex_create failed");
        exit(1);
    }

    ret = flb_regex_match(regex, (unsigned char *) "/tmp", 4);
    if (!TEST_CHECK(ret == 1)) {
        TEST_MSG("literal slash did not match");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_match(regex, (unsigned char *) "tmp", 3);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("literal slash matched string without slash");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_destroy(regex);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("flb_regex_destroy failed");
        exit(1);
    }
}

static void test_slash_delimited_pattern()
{
    struct flb_regex *regex = NULL;
    int ret;

    regex = flb_regex_create("/tmp/");
    if (!TEST_CHECK(regex != NULL)) {
        TEST_MSG("flb_regex_create failed");
        exit(1);
    }

    ret = flb_regex_match(regex, (unsigned char *) "tmp", 3);
    if (!TEST_CHECK(ret == 1)) {
        TEST_MSG("slash-delimited pattern did not match");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_destroy(regex);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("flb_regex_destroy failed");
        exit(1);
    }
}

static void test_slash_delimited_literal_slashes()
{
    struct flb_regex *regex = NULL;
    int ret;

    regex = flb_regex_create("//tmp//");
    if (!TEST_CHECK(regex != NULL)) {
        TEST_MSG("flb_regex_create failed");
        exit(1);
    }

    ret = flb_regex_match(regex, (unsigned char *) "/tmp/", 5);
    if (!TEST_CHECK(ret == 1)) {
        TEST_MSG("slash-delimited literal slash pattern did not match");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_match(regex, (unsigned char *) "tmp", 3);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("slash-delimited literal slash pattern matched string without slashes");
        flb_regex_destroy(regex);
        exit(1);
    }

    ret = flb_regex_destroy(regex);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("flb_regex_destroy failed");
        exit(1);
    }
}

static void test_operation_limit(void)
{
    struct flb_regex *regex;
    struct flb_regex_search result;
    char text[65];

    TEST_CHECK(flb_regex_init() == 0);
    TEST_CHECK(onig_get_match_operation_limit() == 10000000UL);
    memset(text, 'a', sizeof(text) - 2);
    text[sizeof(text) - 2] = '!';
    text[sizeof(text) - 1] = '\0';
    regex = flb_regex_create("^(a+)+\\1$");
    TEST_ASSERT(regex != NULL);
    TEST_CHECK(flb_regex_match(regex, (unsigned char *) text, strlen(text)) ==
               ONIGERR_MATCH_OPERATION_LIMIT_OVER);
    TEST_CHECK(flb_regex_do(regex, text, strlen(text), &result) ==
               ONIGERR_MATCH_OPERATION_LIMIT_OVER);
    TEST_CHECK(result.region == NULL);
    TEST_CHECK(flb_regex_match(regex, (unsigned char *) "aaaa", 4) == 1);
    TEST_CHECK(flb_regex_match(regex, (unsigned char *) "!", 1) == 0);
    flb_regex_destroy(regex);
}

static void test_operation_limit_linear(void)
{
    struct flb_regex *regex;
    struct flb_regex_search result;
    const char *prefix = "2026-11-05T00:00:00Z stdout F ";
    char *text;
    size_t length = 600000;
    size_t prefix_length;

    TEST_CHECK(flb_regex_init() == 0);
    text = flb_malloc(length);
    TEST_ASSERT(text != NULL);
    prefix_length = strlen(prefix);
    memcpy(text, prefix, prefix_length);
    memset(text + prefix_length, 'a', length - prefix_length);
    /* Same expression as the built-in CRI multiline parser. */
    regex = flb_regex_create("^(?<time>.+?) (?<stream>stdout|stderr) (?<_p>F|P) (?<log>.*)$");
    TEST_ASSERT(regex != NULL);
    TEST_CHECK(flb_regex_do(regex, text, length, &result) == 4);
    if (result.region != NULL) {
        flb_regex_results_release(&result);
    }
    flb_regex_destroy(regex);
    flb_free(text);
}

static void test_cached_operation_limit(void)
{
    struct flb_regex *regex;
    struct flb_regex_search result;
    char text[1002];

    TEST_CHECK(flb_regex_init() == 0);
    memset(text, 'a', sizeof(text) - 2);
    text[sizeof(text) - 2] = '!';
    text[sizeof(text) - 1] = '\0';
    regex = flb_regex_create("^(a+)+$");
    TEST_ASSERT(regex != NULL);
    TEST_CHECK(flb_regex_match(regex, (unsigned char *) text, strlen(text)) == 0);
    TEST_CHECK(flb_regex_do(regex, text, strlen(text), &result) == -1);
    TEST_CHECK(result.region == NULL);
    TEST_CHECK(flb_regex_match(regex, (unsigned char *) "aaaa", 4) == 1);
    flb_regex_destroy(regex);
}

struct regex_init_worker {
    struct flb_regex *regex;
    int failed;
};

static void *regex_init_match_worker(void *data)
{
    struct regex_init_worker *worker = data;
    int i;

    for (i = 0; i < 2000; i++) {
        if (onig_get_match_operation_limit() != 10000000UL ||
            flb_regex_match(worker->regex, (unsigned char *) "aaaaaaaaaaaaaaab", 16) != 1) {
            worker->failed = 1;
            break;
        }
    }
    return NULL;
}

static void test_operation_limit_initialization(void)
{
    struct regex_init_worker worker = {0};
    struct flb_config *config;
    pthread_t thread;
    unsigned long saved_limit;
    int i;

    /* The budget exists even before the first explicit backend init. */
    saved_limit = onig_get_match_operation_limit();
    TEST_CHECK(saved_limit == 10000000UL);
    TEST_CHECK(flb_regex_init() == 0);
    worker.regex = flb_regex_create("^(a|aa){3,10}b$");
    TEST_ASSERT(worker.regex != NULL);
    TEST_ASSERT(pthread_create(&thread, NULL, regex_init_match_worker, &worker) == 0);
    for (i = 0; i < 2000; i++) {
        TEST_CHECK(flb_regex_init() == 0);
    }
    TEST_CHECK(pthread_join(thread, NULL) == 0);
    TEST_CHECK(worker.failed == 0);
    flb_regex_destroy(worker.regex);

    /* Sequential overrides must not be overwritten by context creation. */
    onig_set_match_operation_limit(saved_limit - 1);
    config = flb_config_init();
    TEST_CHECK(config != NULL);
    TEST_CHECK(onig_get_match_operation_limit() == saved_limit - 1);
    if (config != NULL) {
        flb_config_exit(config);
    }
    onig_set_match_operation_limit(saved_limit);
}

struct parser_sample {
    const char *parser;         /* parser expected to match the whole line */
    const char *line;
};

/*
 * One complete line for each regex parser of conf/parsers.conf, followed by
 * short lines that stop right after a quote, a bracket or a separator.
 */
static struct parser_sample parser_samples[] = {
    { "apache",
      "192.168.2.20 - - [09/Dec/2026:08:15:42 +0000] \"GET /cgi-bin/try/ HTTP/1.0\" 200 3395" },
    { "apache2",
      "10.1.2.3 - joe [09/Dec/2026:08:15:42 +0000] \"POST /api/v1/items HTTP/1.1\" 201 512 "
      "\"http://example.test/start\" \"curl/8.5.0\"" },
    { "apache_error",
      "[Wed Dec 09 08:15:42.123456 2026] [core:error] [pid 4242] [client 10.1.2.3:51234] "
      "File does not exist: /var/www/favicon.ico" },
    { "nginx",
      "10.1.2.3 example.test joe [09/Dec/2026:08:15:42 +0000] \"GET /index.html HTTP/1.1\" "
      "200 1024 \"-\" \"Mozilla/5.0\"" },
    { "k8s-nginx-ingress",
      "10.1.2.3 - joe [09/Dec/2026:08:15:42 +0000] \"GET /healthz HTTP/1.1\" 200 2 \"-\" "
      "\"kube-probe/1.30\" 120 0.003 [default-web-80] [] 10.2.0.7:8080 2 0.002 200 6f1c2d3e4a5b" },
    { "docker-daemon",
      "time=\"2026-12-09T08:15:42.123456789Z\" level=info msg=\"containerd successfully booted\"" },
    { "syslog-rfc5424",
      "<34>1 2026-12-09T08:15:42.003Z host1.example.test su 4242 ID47 - "
      "'su root' failed on /dev/pts/8" },
    { "syslog-rfc3164-local",
      "<13>Dec  9 08:15:42 cron[4242]: job started" },
    { "syslog-rfc3164",
      "<13>Dec  9 08:15:42 host1 cron[4242]: job started" },
    { "mongodb",
      "2026-12-09T08:15:42.123 I NETWORK  [conn12] end connection 10.1.2.3:51234 "
      "(3 connections now open) 12ms" },
    { "envoy",
      "[2026-12-09T08:15:42.123Z] \"GET /status HTTP/1.1\" 200 - 0 135 4 3 \"10.1.2.3\" "
      "\"curl/8.5.0\" \"6f1c2d3e-0000-4a5b-8c7d-1234567890ab\" \"example.test\" "
      "\"10.2.0.7:8080\"" },
    { "istio-envoy-proxy",
      "[2026-12-09T08:15:42.123Z] \"GET /status HTTP/1.1\" 200 - via_upstream - \"-\" 0 135 4 3 "
      "\"10.1.2.3\" \"curl/8.5.0\" \"6f1c2d3e-0000-4a5b-8c7d-1234567890ab\" \"example.test\" "
      "\"10.2.0.7:8080\" outbound|8080||web.default.svc.cluster.local 10.2.0.9:41234 "
      "10.2.0.7:8080 10.1.2.3:0 - default" },
    { "cri",
      "2026-12-09T08:15:42.123456789+00:00 stdout F service is ready" },
    { "kube-custom",
      "kube.var.log.containers.web-5d4f8c7b6-x2k9q_default_web-"
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.log" },
    { "kmsg-netfilter-log",
      "<4>1 2026-12-09T08:15:42.123456+00:00 host1 kernel - - - [12345.678901] FW-DROP: "
      "IN=eth0 OUT= MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:08:00 SRC=10.1.2.3 DST=10.2.0.7 "
      "LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=54321 DF PROTO=TCP SPT=51234 DPT=22 WINDOW=64240 "
      "RES=0x00 SYN URGP=0" },
    { NULL, "\"" },
    { NULL, "a \"" },
    { NULL, "a b c [d] \"" },
    { NULL, "a b c [d] \"GET /\"" },
    { NULL, "a b c [d] \"GET / HTTP/1.1\" 200 2 \"" },
    { NULL, "a b c [d] \"GET / HTTP/1.1\" 200 2 \"-\" \"" },
    { NULL, "[d] \"" },
    { NULL, "[d] \"GET / HTTP/1.1\" 200 - 0 0 0 0 \"" },
    { NULL, "time=\"" },
    { NULL, "time=\"t\" level=info msg=\"" },
    { NULL, "time=\"t\" level=info msg=\"m\"" },
    { NULL, "<1>" },
    { NULL, "<1>1 t h a 1 m [" },
    { NULL, "t stdout F " },
    { NULL, "t I c [" },
    { NULL, "a_b_c-" },
    { NULL, "\xc3" },
    { NULL, "a \"\xe2\x82" },
    { 0 }
};

/*
 * Run the expression of every regex parser on the first 'length' bytes of
 * 'line'. The subject lives in a heap buffer of exactly that size, with no
 * terminator, so the end of the subject is the end of the allocation.
 *
 * A complete line also goes through the parser it was written for, which has
 * to accept it.
 */
static void run_parsers_on_subject(struct flb_config *config, const char *parser,
                                   const char *line, size_t length, int complete)
{
    int ret;
    ssize_t matches;
    char *subject;
    void *out_buf;
    size_t out_size;
    struct flb_time out_time;
    struct flb_regex_search result;
    struct mk_list *head;
    struct flb_parser *p;

    subject = flb_malloc(length);
    TEST_ASSERT(subject != NULL);
    memcpy(subject, line, length);

    mk_list_foreach(head, &config->parsers) {
        p = mk_list_entry(head, struct flb_parser, _head);
        if (p->type != FLB_PARSER_REGEX) {
            continue;
        }

        result.region = NULL;
        matches = flb_regex_do(p->regex, subject, length, &result);
        if (result.region != NULL) {
            flb_regex_results_release(&result);
        }

        if (!complete || parser == NULL || strcmp(parser, p->name) != 0) {
            continue;
        }

        if (!TEST_CHECK(matches >= 0)) {
            TEST_MSG("expression of parser '%s' did not match its sample line", p->name);
        }

        out_buf = NULL;
        out_size = 0;
        flb_time_zero(&out_time);

        ret = flb_parser_do(p, subject, length, &out_buf, &out_size, &out_time);
        if (!TEST_CHECK(ret >= 0)) {
            TEST_MSG("parser '%s' did not accept its sample line", p->name);
        }
        if (out_buf != NULL) {
            flb_free(out_buf);
        }
    }

    flb_free(subject);
}

static void test_default_parsers_unterminated_subject(void)
{
    int ret;
    int regex_parsers = 0;
    int matched;
    size_t length;
    size_t line_length;
    struct flb_config *config;
    struct mk_list *head;
    struct flb_parser *p;
    struct parser_sample *sample;

    config = flb_config_init();
    TEST_ASSERT(config != NULL);

    ret = flb_parser_conf_file(DEFAULT_PARSERS, config);
    TEST_ASSERT(ret == 0);

    /* Every regex parser of the file needs a sample line */
    mk_list_foreach(head, &config->parsers) {
        p = mk_list_entry(head, struct flb_parser, _head);
        if (p->type != FLB_PARSER_REGEX) {
            continue;
        }
        regex_parsers++;

        matched = FLB_FALSE;
        for (sample = parser_samples; sample->line != NULL; sample++) {
            if (sample->parser != NULL && strcmp(sample->parser, p->name) == 0) {
                matched = FLB_TRUE;
                break;
            }
        }
        if (!TEST_CHECK(matched == FLB_TRUE)) {
            TEST_MSG("no sample line for parser '%s'", p->name);
        }
    }
    TEST_CHECK(regex_parsers > 0);

    /* Each sample is cut at every length, so the subject ends at every byte */
    for (sample = parser_samples; sample->line != NULL; sample++) {
        line_length = strlen(sample->line);
        for (length = 1; length <= line_length; length++) {
            run_parsers_on_subject(config, sample->parser, sample->line, length,
                                   length == line_length);
        }
    }

    flb_parser_exit(config);
    flb_config_exit(config);
}

/*
 * The parse depth limit also counts groups that hold an empty alternative:
 * 100 nested groups with three quantifiers each go over the default limit,
 * while the same shape with a few levels keeps working.
 */
static void test_parse_depth_empty_alternatives(void)
{
    int i;
    ssize_t ret;
    char *p;
    char pattern[2048];
    struct flb_regex *regex;
    struct flb_regex_search result;

    p = pattern;
    *p++ = '/';
    for (i = 0; i < 100; i++) {
        memcpy(p, "(?:", 3);
        p += 3;
    }
    *p++ = 'a';
    for (i = 0; i < 100; i++) {
        memcpy(p, "||){2}{3}{4}", 12);
        p += 12;
    }
    *p++ = '/';
    *p = '\0';

    regex = flb_regex_create(pattern);
    if (!TEST_CHECK(regex == NULL)) {
        TEST_MSG("a pattern over the parse depth limit was accepted");
        flb_regex_destroy(regex);
    }

    regex = flb_regex_create("/^(?:(?:a||b){2}||c)d$/");
    if (!TEST_CHECK(regex != NULL)) {
        TEST_MSG("flb_regex_create failed");
        return;
    }

    ret = flb_regex_do(regex, "abd", 3, &result);
    TEST_CHECK(ret >= 0);

    ret = flb_regex_do(regex, "d", 1, &result);
    TEST_CHECK(ret >= 0);

    ret = flb_regex_do(regex, "abx", 3, &result);
    TEST_CHECK(ret < 0);

    flb_regex_destroy(regex);
}

TEST_LIST = {
    { "default_parsers_unterminated_subject", test_default_parsers_unterminated_subject},
    { "parse_depth_empty_alternatives", test_parse_depth_empty_alternatives},
    { "operation_limit_initialization", test_operation_limit_initialization},
    { "cached_operation_limit", test_cached_operation_limit},
    { "operation_limit_linear", test_operation_limit_linear},
    { "operation_limit", test_operation_limit},
    { "basic" , test_basic},
    { "uri" , test_uri},
    { "option_ignore_case", test_option_ignore_case},
    { "option_multiline" , test_option_multiline},
    { "option_extend" , test_option_extend},
    { "option_i_x" , test_option_i_x},
    { "literal_slash" , test_literal_slash},
    { "slash_delimited_pattern" , test_slash_delimited_pattern},
    { "slash_delimited_literal_slashes" , test_slash_delimited_literal_slashes},
    { 0 }
};
