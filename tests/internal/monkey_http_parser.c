/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2015-2026 The Fluent Bit Authors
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
#include <stdlib.h>

#include <monkey/mk_http.h>
#include <monkey/mk_http_parser.h>

#include "flb_tests_internal.h"

#define TEST_BUF_SIZE 4096

static const char headers[] =
    "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";

/* Full chunked request: headers + "77\r\n" + 119 'A's + "\r\n0\r\n\r\n" */
static size_t build_full_request(char *buf)
{
    size_t hlen = strlen(headers);
    size_t i;

    memcpy(buf, headers, hlen);
    memcpy(buf + hlen, "77\r\n", 4);
    for (i = 0; i < 119; i++) {
        buf[hlen + 4 + i] = 'A';
    }
    memcpy(buf + hlen + 4 + 119, "\r\n0\r\n\r\n", 7);
    return hlen + 4 + 119 + 7;
}

static void parser_fresh(struct mk_http_request *req,
                         struct mk_http_parser *parser,
                         struct mk_http_session *session,
                         struct mk_server *server)
{
    memset(req, 0, sizeof(*req));
    memset(parser, 0, sizeof(*parser));
    memset(session, 0, sizeof(*session));
    memset(server, 0, sizeof(*server));
    req->session = session;

    /*
     * A zeroed server has workers == 0, so mk_http_error() is a no-op and
     * the parser can be driven without a running Monkey server.
     */
    mk_http_parser_init(parser);
}

/*
 * Regression test for https://github.com/fluent/fluent-bit/issues/12649:
 * when a chunked request arrives in two reads and the first read ends with
 * a lone '\r' as the last logical byte of the chunk-size line, the CRLF
 * search must not match against a '\n' sitting just past the logical end
 * of the buffer. The request is incomplete and the parser must return
 * PENDING instead of reading out of bounds.
 */
void chunked_split_read_slack_cr()
{
    struct mk_http_request req;
    struct mk_http_parser parser;
    struct mk_http_session session;
    struct mk_server server;
    char *buf;
    size_t hlen = strlen(headers);
    size_t total;
    size_t first_len;
    int ret;

    buf = malloc(TEST_BUF_SIZE);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("malloc failed");
        return;
    }

    total = build_full_request(buf);
    first_len = hlen + 3; /* headers + "77\r" */

    /*
     * Only the first read is in the buffer. The byte just past its logical
     * length is '\n' (the first byte of the second read already present in
     * the allocation) and everything after it is garbage: the genuine chunk
     * data has not arrived yet.
     */
    memset(buf + first_len + 1, 'X', 512);

    parser_fresh(&req, &parser, &session, &server);
    ret = mk_http_parser(&req, &parser, buf, (int) first_len, &server);
    if (!TEST_CHECK(ret == MK_HTTP_PARSER_PENDING)) {
        TEST_MSG("split read ending with lone CR should be PENDING, got %d",
                 ret);
        free(buf);
        return;
    }

    /* The second read delivers the rest of the request. */
    build_full_request(buf);
    ret = mk_http_parser(&req, &parser, buf, (int) total, &server);
    if (!TEST_CHECK(ret == MK_HTTP_PARSER_OK)) {
        TEST_MSG("completed split read should be OK, got %d", ret);
    }

    free(buf);
}

/*
 * Companion to chunked_split_read_slack_cr(): the same split read, but
 * the allocation is exactly the first read's length -- there is no slack
 * byte at all past the lone '\r'. The CRLF search must not even *read*
 * the byte just past the logical end while probing a candidate that
 * starts on the last byte. Under ASan, an unbounded search aborts here
 * with a heap-buffer-overflow inside the search helper; without ASan
 * this still asserts the observable behavior: PENDING for the split
 * read, and a fresh parse of the completed request returns OK.
 */
void chunked_split_read_exact_fit_cr()
{
    struct mk_http_request req;
    struct mk_http_parser parser;
    struct mk_http_session session;
    struct mk_server server;
    char *buf;
    size_t hlen = strlen(headers);
    size_t total;
    size_t first_len;
    int ret;

    first_len = hlen + 3; /* headers + "77\r" */

    /* Exact-fit allocation: not a single byte past the first read. */
    buf = malloc(first_len);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("malloc failed");
        return;
    }

    memcpy(buf, headers, hlen);
    memcpy(buf + hlen, "77\r", 3);

    parser_fresh(&req, &parser, &session, &server);
    ret = mk_http_parser(&req, &parser, buf, (int) first_len, &server);
    if (!TEST_CHECK(ret == MK_HTTP_PARSER_PENDING)) {
        TEST_MSG("exact-fit split read ending with lone CR should be "
                 "PENDING, got %d", ret);
        free(buf);
        return;
    }

    free(buf);

    /* The completed request parses cleanly. */
    buf = malloc(TEST_BUF_SIZE);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("malloc failed");
        return;
    }

    total = build_full_request(buf);
    parser_fresh(&req, &parser, &session, &server);
    ret = mk_http_parser(&req, &parser, buf, (int) total, &server);
    if (!TEST_CHECK(ret == MK_HTTP_PARSER_OK)) {
        TEST_MSG("completed request should be OK, got %d", ret);
    }

    free(buf);
}

void chunked_unsplit()
{
    struct mk_http_request req;
    struct mk_http_parser parser;
    struct mk_http_session session;
    struct mk_server server;
    char *buf;
    size_t total;
    int ret;

    buf = malloc(TEST_BUF_SIZE);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("malloc failed");
        return;
    }

    total = build_full_request(buf);
    parser_fresh(&req, &parser, &session, &server);
    ret = mk_http_parser(&req, &parser, buf, (int) total, &server);
    if (!TEST_CHECK(ret == MK_HTTP_PARSER_OK)) {
        TEST_MSG("unsplit chunked request should be OK, got %d", ret);
    }

    free(buf);
}

void chunked_split_sweep()
{
    struct mk_http_request req;
    struct mk_http_parser parser;
    struct mk_http_session session;
    struct mk_server server;
    char *buf;
    size_t total;
    size_t split;
    int ret;

    buf = malloc(TEST_BUF_SIZE);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("malloc failed");
        return;
    }

    total = build_full_request(buf);
    for (split = 1; split < total; split++) {
        char saved;

        parser_fresh(&req, &parser, &session, &server);

        /* NUL-terminate after the first read, as the server does. */
        saved = buf[split];
        buf[split] = '\0';
        ret = mk_http_parser(&req, &parser, buf, (int) split, &server);
        buf[split] = saved;
        if (!TEST_CHECK(ret == MK_HTTP_PARSER_PENDING)) {
            TEST_MSG("split=%zu: first call should be PENDING, got %d",
                     split, ret);
            break;
        }

        buf[total] = '\0';
        ret = mk_http_parser(&req, &parser, buf, (int) total, &server);
        if (!TEST_CHECK(ret == MK_HTTP_PARSER_OK)) {
            TEST_MSG("split=%zu: second call should be OK, got %d",
                     split, ret);
            break;
        }
    }

    free(buf);
}

void chunked_bad_delimiter()
{
    struct mk_http_request req;
    struct mk_http_parser parser;
    struct mk_http_session session;
    struct mk_server server;
    char *buf;
    size_t hlen = strlen(headers);
    size_t total;
    int ret;

    buf = malloc(TEST_BUF_SIZE);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("malloc failed");
        return;
    }

    total = build_full_request(buf);
    memcpy(buf + hlen + 4 + 119, "XX0\r\n\r\n", 7);

    parser_fresh(&req, &parser, &session, &server);
    ret = mk_http_parser(&req, &parser, buf, (int) total, &server);
    if (!TEST_CHECK(ret == MK_HTTP_PARSER_ERROR)) {
        TEST_MSG("bad chunk delimiter should be ERROR, got %d", ret);
    }

    free(buf);
}

void chunked_bad_hex()
{
    struct mk_http_request req;
    struct mk_http_parser parser;
    struct mk_http_session session;
    struct mk_server server;
    char *buf;
    size_t hlen = strlen(headers);
    size_t total;
    int ret;

    buf = malloc(TEST_BUF_SIZE);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("malloc failed");
        return;
    }

    total = build_full_request(buf);
    memcpy(buf + hlen, "zz\r\n", 4);

    parser_fresh(&req, &parser, &session, &server);
    ret = mk_http_parser(&req, &parser, buf, (int) total, &server);
    if (!TEST_CHECK(ret == MK_HTTP_PARSER_ERROR)) {
        TEST_MSG("bad chunk-size hex should be ERROR, got %d", ret);
    }

    free(buf);
}

void chunked_multi_chunk()
{
    struct mk_http_request req;
    struct mk_http_parser parser;
    struct mk_http_session session;
    struct mk_server server;
    static const char multi[] =
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
        "5\r\nhello\r\n5\r\n worl\r\n0\r\n\r\n";
    char *buf;
    int ret;

    buf = malloc(TEST_BUF_SIZE);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("malloc failed");
        return;
    }

    memcpy(buf, multi, sizeof(multi) - 1);
    parser_fresh(&req, &parser, &session, &server);
    ret = mk_http_parser(&req, &parser, buf, (int) (sizeof(multi) - 1),
                         &server);
    if (!TEST_CHECK(ret == MK_HTTP_PARSER_OK)) {
        TEST_MSG("multi-chunk request should be OK, got %d", ret);
    }

    free(buf);
}

void chunked_decode()
{
    struct mk_http_request req;
    struct mk_http_parser parser;
    struct mk_http_session session;
    struct mk_server server;
    char *buf;
    char out[256];
    size_t total;
    size_t out_len = 0;
    int ret;
    int dret;

    buf = malloc(TEST_BUF_SIZE);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("malloc failed");
        return;
    }

    total = build_full_request(buf);
    parser_fresh(&req, &parser, &session, &server);
    ret = mk_http_parser(&req, &parser, buf, (int) total, &server);
    if (!TEST_CHECK(ret == MK_HTTP_PARSER_OK)) {
        TEST_MSG("parse should be OK, got %d", ret);
        free(buf);
        return;
    }

    memset(out, 0, sizeof(out));
    dret = mk_http_parser_chunked_decode_buf(&parser, buf, total,
                                             out, sizeof(out), &out_len);
    if (!TEST_CHECK(dret == 0)) {
        TEST_MSG("chunked decode should return 0, got %d", dret);
        free(buf);
        return;
    }
    if (!TEST_CHECK(out_len == 119)) {
        TEST_MSG("decoded length should be 119, got %zu", out_len);
        free(buf);
        return;
    }
    if (!TEST_CHECK(memcmp(out, "AAAAAAAAAA", 10) == 0)) {
        TEST_MSG("decoded content mismatch");
    }

    free(buf);
}

void chunked_split_at_body_start()
{
    struct mk_http_request req;
    struct mk_http_parser parser;
    struct mk_http_session session;
    struct mk_server server;
    char *buf;
    size_t hlen = strlen(headers);
    size_t total;
    int ret;

    buf = malloc(TEST_BUF_SIZE);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("malloc failed");
        return;
    }

    /* First read ends exactly at the blank-line LF: zero body bytes. */
    total = build_full_request(buf);
    parser_fresh(&req, &parser, &session, &server);
    ret = mk_http_parser(&req, &parser, buf, (int) hlen, &server);
    if (!TEST_CHECK(ret == MK_HTTP_PARSER_PENDING)) {
        TEST_MSG("zero-body split should be PENDING, got %d", ret);
        free(buf);
        return;
    }

    ret = mk_http_parser(&req, &parser, buf, (int) total, &server);
    if (!TEST_CHECK(ret == MK_HTTP_PARSER_OK)) {
        TEST_MSG("completed split should be OK, got %d", ret);
    }

    free(buf);
}

void chunked_split_at_size_crlf()
{
    struct mk_http_request req;
    struct mk_http_parser parser;
    struct mk_http_session session;
    struct mk_server server;
    char *buf;
    size_t hlen = strlen(headers);
    size_t total;
    int ret;

    buf = malloc(TEST_BUF_SIZE);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("malloc failed");
        return;
    }

    /* First read ends right after the chunk-size CRLF. */
    total = build_full_request(buf);
    parser_fresh(&req, &parser, &session, &server);
    ret = mk_http_parser(&req, &parser, buf, (int) (hlen + 4), &server);
    if (!TEST_CHECK(ret == MK_HTTP_PARSER_PENDING)) {
        TEST_MSG("size-CRLF split should be PENDING, got %d", ret);
        free(buf);
        return;
    }

    ret = mk_http_parser(&req, &parser, buf, (int) total, &server);
    if (!TEST_CHECK(ret == MK_HTTP_PARSER_OK)) {
        TEST_MSG("completed split should be OK, got %d", ret);
    }

    free(buf);
}

TEST_LIST = {
    { "chunked_split_read_slack_cr", chunked_split_read_slack_cr },
    { "chunked_split_read_exact_fit_cr", chunked_split_read_exact_fit_cr },
    { "chunked_unsplit", chunked_unsplit },
    { "chunked_split_sweep", chunked_split_sweep },
    { "chunked_bad_delimiter", chunked_bad_delimiter },
    { "chunked_bad_hex", chunked_bad_hex },
    { "chunked_multi_chunk", chunked_multi_chunk },
    { "chunked_decode", chunked_decode },
    { "chunked_split_at_body_start", chunked_split_at_body_start },
    { "chunked_split_at_size_crlf", chunked_split_at_size_crlf },
    { 0 }
};
