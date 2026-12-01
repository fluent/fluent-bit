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

/*
 * This is a very simple HTTP Client interface which aims to provide an
 * easy way to issue HTTP requests and handle reponses from the input/output
 * plugins.
 *
 * It scope is:
 *
 * - Use upstream connections.
 * - Support 'retry' in case the HTTP server timeouts a connection.
 * - Get return Status, Headers and Body content if found.
 * - If Upstream supports keepalive, adjust headers
 */

#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <string.h>

#ifdef FLB_SYSTEM_WINDOWS
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_log.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_lock.h>
#include <fluent-bit/flb_oauth2.h>
#include <fluent-bit/flb_http_common.h>
#include <fluent-bit/flb_http_client.h>
#include <fluent-bit/flb_http_client_debug.h>
#include <fluent-bit/flb_network.h>
#include <fluent-bit/flb_upstream_ha.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_base64.h>
#include <fluent-bit/tls/flb_tls.h>
#include <time.h>
#include <fluent-bit/flb_signv4_ng.h>
#ifdef __EMSCRIPTEN__
#include <fluent-bit/wasm/flb_wasm_http.h>
#endif

void flb_http_client_debug(struct flb_http_client *c,
                           struct flb_callback *cb_ctx)
{
#ifdef FLB_HAVE_HTTP_CLIENT_DEBUG
    if (cb_ctx) {
        flb_http_client_debug_enable(c, cb_ctx);
    }
#endif
}

/*
 * Removes the port from the host header
 */
int flb_http_strip_port_from_host(struct flb_http_client *c)
{
    struct mk_list *head;
    struct flb_kv *kv;
    char *out_host;
    struct flb_upstream *u;

    u = c->u_conn->upstream;

    if (!c->host) {
        if (!u->proxied_host) {
            out_host = u->tcp_host;
        } else {
            out_host = u->proxied_host;
        }
    } else {
        out_host = (char *) c->host;
    }

    mk_list_foreach(head, &c->headers) {
        kv = mk_list_entry(head, struct flb_kv, _head);
        if (strcasecmp("Host", kv->key) == 0) {
            flb_sds_destroy(kv->val);
            kv->val = NULL;
            kv->val = flb_sds_create(out_host);
            if (!kv->val) {
                flb_errno();
                return -1;
            }
            return 0;
        }
    }

    return -1;
}

int flb_http_allow_duplicated_headers(struct flb_http_client *c, int allow)
{
    if (allow != FLB_TRUE && allow != FLB_FALSE) {
        return -1;
    }

    c->allow_dup_headers = allow;
    return 0;
}

/* check if there is enough space in the client header buffer */
static int header_available(struct flb_http_client *c, int bytes)
{
    int available;

    available = c->header_size - c->header_len;
    if (available < bytes) {
        return -1;
    }

    return 0;
}

/* Try to find a header value in the buffer */
static int header_lookup(struct flb_http_client *c,
                         const char *header, int header_len,
                         const char **out_val, int *out_len)
{
    char *p;
    char *crlf;
    char *end;

    if (!c->resp.data) {
        return FLB_HTTP_MORE;
    }

    /* Lookup the beginning of the header */
    p = strcasestr(c->resp.data, header);
    end = strstr(c->resp.data, "\r\n\r\n");
    if (!p) {
        if (end) {
            /* The headers are complete but the header is not there */
            return FLB_HTTP_NOT_FOUND;
        }

        /* We need more data */
        return FLB_HTTP_MORE;
    }

    /* Exclude matches in the body */
    if (end && p > end) {
        return FLB_HTTP_NOT_FOUND;
    }

    /* Lookup CRLF (end of line \r\n) */
    crlf = strstr(p, "\r\n");
    if (!crlf) {
        return FLB_HTTP_MORE;
    }

    p += header_len;

    *out_val = p;
    *out_len = (crlf - p);

    return FLB_HTTP_OK;
}

/* HTTP/1.1: Check if we have a Chunked Transfer Encoding */
static int check_chunked_encoding(struct flb_http_client *c)
{
    int ret;
    int len;
    const char *header = NULL;

    ret = header_lookup(c, "Transfer-Encoding: ", 19,
                        &header, &len);
    if (ret == FLB_HTTP_NOT_FOUND) {
        /* If the header is missing, this is fine */
        c->resp.chunked_encoding = FLB_FALSE;
        return FLB_HTTP_OK;
    }
    else if (ret == FLB_HTTP_MORE) {
        return FLB_HTTP_MORE;
    }

    if (strncasecmp(header, "chunked", len) == 0) {
        c->resp.chunked_encoding = FLB_TRUE;
    }

    return FLB_HTTP_OK;
}

/* Check response for a 'Content-Length' header */
static int check_content_length(struct flb_http_client *c)
{
    int ret;
    int len;
    const char *header;
    char tmp[256];

    if (c->resp.status == 204) {
        c->resp.content_length = -1;
        return FLB_HTTP_OK;
    }

    ret = header_lookup(c, "Content-Length: ", 16,
                        &header, &len);
    if (ret == FLB_HTTP_MORE) {
        return FLB_HTTP_MORE;
    }
    else if (ret == FLB_HTTP_NOT_FOUND) {
        return FLB_HTTP_NOT_FOUND;
    }

    if (len > sizeof(tmp) - 1) {
        /* Value too long */
        return FLB_HTTP_ERROR;
    }

    /* Copy to temporary buffer */
    memcpy(tmp, header, len);
    tmp[len] = '\0';

    c->resp.content_length = atoi(tmp);
    return FLB_HTTP_OK;
}

/* Check response for a 'Connection' header */
static int check_connection(struct flb_http_client *c)
{
    int ret;
    int len;
    const char *header;
    char *buf;

    ret = header_lookup(c, "Connection: ", 12,
                        &header, &len);
    if (ret == FLB_HTTP_NOT_FOUND) {
        return FLB_HTTP_NOT_FOUND;
    }
    else if (ret == FLB_HTTP_MORE) {
        return FLB_HTTP_MORE;
    }

    buf = flb_malloc(len + 1);
    if (!buf) {
        flb_errno();
        return FLB_HTTP_ERROR;
    }

    memcpy(buf, header, len);
    buf[len] = '\0';

    if (strncasecmp(buf, "close", 5) == 0) {
        c->resp.connection_close = FLB_TRUE;
    }
    else if (strcasestr(buf, "keep-alive")) {
        c->resp.connection_close = FLB_FALSE;
    }
    flb_free(buf);
    return FLB_HTTP_OK;

}

static inline void consume_bytes(char *buf, int bytes, int length)
{
    memmove(buf, buf + bytes, length - bytes);
}

static inline void http_client_response_reset(struct flb_http_client *c)
{
    c->resp.data_len = 0;
    c->resp.status = 0;
    c->resp.content_length = -1;
    c->resp.chunked_encoding = FLB_FALSE;
    c->resp.connection_close = -1;
    c->resp.invalid_chunk_size_line = FLB_FALSE;
    c->resp.chunked_trailer_pending = FLB_FALSE;
    c->resp.headers_end = NULL;
    c->resp.payload = NULL;
    c->resp.payload_size = 0;
    c->resp.chunk_processed_end = NULL;
    if (c->resp.trailer_buf != NULL) {
        flb_free(c->resp.trailer_buf);
        c->resp.trailer_buf = NULL;
    }
    c->resp.trailer_size = 0;
}

static char *chunked_line_end(char *buf, size_t length)
{
    size_t index;

    if (length < 2) {
        return NULL;
    }

    for (index = 0; index + 1 < length; index++) {
        if (buf[index] == '\r' && buf[index + 1] == '\n') {
            return &buf[index];
        }
    }

    return NULL;
}

static const char *chunked_skip_whitespace(const char *cursor, const char *end)
{
    while (cursor < end && (*cursor == ' ' || *cursor == '\t')) {
        cursor++;
    }
    return cursor;
}

static const char *chunked_extension_token_end(const char *start, const char *end)
{
    const char *cursor = start;

    while (cursor < end && *cursor != ' ' && *cursor != '\t' &&
           *cursor != ';' && *cursor != '=') {
        cursor++;
    }
    if (flb_http_header_validate(start, cursor - start, "", 0) != 0) {
        return NULL;
    }
    return cursor;
}

static const char *chunked_extension_value_end(const char *cursor, const char *end)
{
    if (cursor == end || *cursor != '"') {
        return chunked_extension_token_end(cursor, end);
    }

    /* The chunk-size parser has already checked the allowed bytes. */
    cursor++;
    while (cursor < end && *cursor != '"') {
        if (*cursor == '\\') {
            cursor++;
            if (cursor == end) {
                return NULL;
            }
        }
        cursor++;
    }
    return cursor == end ? NULL : cursor + 1;
}

/* Check the size line before CRLF for status verification only. */
static int chunked_size_line_valid(const char *line, const char *end)
{
    const char *cursor;

    cursor = line;
    while (cursor < end && ((*cursor >= '0' && *cursor <= '9') ||
                            (*cursor >= 'a' && *cursor <= 'f') ||
                            (*cursor >= 'A' && *cursor <= 'F'))) {
        cursor++;
    }
    if (cursor == line) {
        return FLB_FALSE;
    }
    if (cursor == end) {
        return FLB_TRUE;
    }

    /* Whitespace after the size is only allowed before an extension. */
    cursor = chunked_skip_whitespace(cursor, end);
    while (cursor < end && *cursor == ';') {
        cursor = chunked_skip_whitespace(cursor + 1, end);
        cursor = chunked_extension_token_end(cursor, end);
        if (!cursor || cursor == end) {
            return cursor != NULL;
        }
        cursor = chunked_skip_whitespace(cursor, end);
        if (cursor == end || *cursor != '=') {
            continue;
        }

        cursor = chunked_skip_whitespace(cursor + 1, end);
        cursor = chunked_extension_value_end(cursor, end);
        if (!cursor || cursor == end) {
            return cursor != NULL;
        }
        cursor = chunked_skip_whitespace(cursor, end);
    }

    return FLB_FALSE;
}

static int chunked_trailer_store(struct flb_http_client *c,
                                 const char *buf, size_t size)
{
    if (c->resp.trailer_buf != NULL) {
        flb_free(c->resp.trailer_buf);
        c->resp.trailer_buf = NULL;
        c->resp.trailer_size = 0;
    }

    if (size == 0) {
        return 0;
    }

    c->resp.trailer_buf = flb_malloc(size + 1);
    if (c->resp.trailer_buf == NULL) {
        flb_errno();
        return -1;
    }

    memcpy(c->resp.trailer_buf, buf, size);
    c->resp.trailer_buf[size] = '\0';
    c->resp.trailer_size = size;

    return 0;
}

static int chunked_trailer_block_size(char *buf, size_t length,
                                      size_t *out_size,
                                      size_t *out_trailer_size)
{
    char   *line;
    char   *cursor;
    size_t  line_length;
    size_t  trailer_length;

    cursor = buf;
    trailer_length = 0;

    while (1) {
        line = chunked_line_end(cursor, length - (cursor - buf));
        if (line == NULL) {
            return FLB_HTTP_MORE;
        }

        line_length = line - cursor;

        if (line_length == 0) {
            *out_size = (line + 2) - buf;
            *out_trailer_size = trailer_length;
            return FLB_HTTP_OK;
        }

        if (memchr(cursor, ':', line_length) == NULL) {
            return FLB_HTTP_ERROR;
        }

        trailer_length += line_length + 2;
        cursor = line + 2;
    }
}

static int chunked_data_size(char *buf, size_t length,
                             size_t *out_size, int *body_incomplete)
{
    char   *cursor;
    char   *line_end;
    int     extension_started;
    size_t  digit;
    size_t  digit_count;
    size_t  line_length;
    size_t  total_size;
    size_t  value;

    line_end = chunked_line_end(buf, length);
    if (line_end == NULL) {
        return FLB_HTTP_MORE;
    }

    line_length = line_end - buf;
    if (line_length == 0) {
        return FLB_HTTP_ERROR;
    }

    cursor = buf;
    while (line_length > 0 && (*cursor == ' ' || *cursor == '\t')) {
        cursor++;
        line_length--;
    }

    errno = 0;
    digit_count = 0;
    extension_started = FLB_FALSE;
    value = 0;

    while (digit_count < line_length) {
        if (*cursor >= '0' && *cursor <= '9') {
            digit = *cursor - '0';
        }
        else if (*cursor >= 'a' && *cursor <= 'f') {
            digit = (*cursor - 'a') + 10;
        }
        else if (*cursor >= 'A' && *cursor <= 'F') {
            digit = (*cursor - 'A') + 10;
        }
        else {
            break;
        }

        if (value > ((SIZE_MAX - digit) / 16)) {
            return FLB_HTTP_ERROR;
        }

        value = (value * 16) + digit;
        digit_count++;
        cursor++;
    }

    if (digit_count == 0) {
        return FLB_HTTP_ERROR;
    }

    while (digit_count < line_length && (*cursor == ' ' || *cursor == '\t')) {
        digit_count++;
        cursor++;
    }

    if (digit_count < line_length && *cursor == ';') {
        cursor++;
        digit_count++;
        extension_started = FLB_TRUE;
    }

    while (digit_count < line_length) {
        if (extension_started == FLB_FALSE) {
            if (*cursor != ' ' && *cursor != '\t') {
                return FLB_HTTP_ERROR;
            }
        }
        else if (*cursor != ' ' && *cursor != '\t' && *cursor != ';' &&
                 *cursor != '=' && *cursor != '"' && *cursor != '\\' &&
                 *cursor != '/' && *cursor != ',' && *cursor != '_' &&
                 *cursor != '-' && *cursor != '.' && *cursor != ':' &&
                 *cursor != '(' && *cursor != ')' &&
                 !(*cursor >= '0' && *cursor <= '9') &&
                 !(*cursor >= 'a' && *cursor <= 'z') &&
                 !(*cursor >= 'A' && *cursor <= 'Z')) {
            return FLB_HTTP_ERROR;
        }

        digit_count++;
        cursor++;
    }

    total_size = (line_end + 2) - buf;
    if (value == 0) {
        *out_size = total_size;
        return FLB_HTTP_OK;
    }

    if (value > (SIZE_MAX - total_size - 2)) {
        return FLB_HTTP_ERROR;
    }

    total_size += value + 2;
    *out_size = total_size;

    if (length < total_size) {
        if (body_incomplete) {
            *body_incomplete = length < total_size - 2;
        }
        return FLB_HTTP_MORE;
    }

    if (value > (length - ((line_end + 2) - buf) - 2)) {
        return FLB_HTTP_MORE;
    }

    if (line_end[2 + value] != '\r' || line_end[3 + value] != '\n') {
        return FLB_HTTP_ERROR;
    }

    return FLB_HTTP_OK;
}

static flb_sds_t raw_header_lookup(const char *buf, size_t len,
                                   const char *key, size_t key_len)
{
    const char *line_end;
    const char *cursor;
    const char *value;
    size_t      line_len;
    size_t      offset;

    cursor = buf;
    offset = 0;

    while (offset + 1 < len) {
        line_end = NULL;

        while (offset + 1 < len) {
            if (buf[offset] == '\r' && buf[offset + 1] == '\n') {
                line_end = &buf[offset];
                break;
            }

            offset++;
        }

        if (line_end == NULL) {
            break;
        }

        line_len = line_end - cursor;
        if (line_len == 0) {
            break;
        }

        if (line_len > key_len &&
            cursor[key_len] == ':' &&
            strncasecmp(cursor, key, key_len) == 0) {
            value = cursor + key_len + 1;

            while (value < line_end && (*value == ' ' || *value == '\t')) {
                value++;
            }

            return flb_sds_create_len(value, line_end - value);
        }

        cursor = line_end + 2;
        offset = cursor - buf;
    }

    return NULL;
}

static int process_chunked_data(struct flb_http_client *c)
{
    char   *cursor;
    char   *payload_end;
    long    available;
    size_t  chunk_data_size;
    size_t  chunk_header_size;
    size_t  chunk_size_line_length;
    size_t  trailer_bytes;
    size_t  trailer_raw_size;
    int     found_full_chunk;
    int     ret;
    struct flb_http_client_response *r;

    r = &c->resp;
    found_full_chunk = FLB_FALSE;

    while (1) {
        cursor = r->chunk_processed_end;
        available = r->data_len - (cursor - r->data);
        if (available <= 0) {
            break;
        }

        if (r->chunked_trailer_pending == FLB_TRUE) {
            ret = chunked_trailer_block_size(cursor, available,
                                             &trailer_bytes,
                                             &trailer_raw_size);
            if (ret != FLB_HTTP_OK) {
                if (found_full_chunk == FLB_TRUE && ret == FLB_HTTP_MORE) {
                    return FLB_HTTP_CHUNK_AVAILABLE;
                }
                return ret;
            }

            if (chunked_trailer_store(c, cursor, trailer_raw_size) != 0) {
                return FLB_HTTP_ERROR;
            }

            consume_bytes(cursor, trailer_bytes, available);
            r->data_len -= trailer_bytes;
            r->data[r->data_len] = '\0';
            r->payload_size = r->data_len - (r->headers_end - r->data);
            r->chunked_trailer_pending = FLB_FALSE;

            return FLB_HTTP_OK;
        }

        ret = chunked_data_size(cursor, available, &chunk_header_size, NULL);
        if (ret != FLB_HTTP_OK) {
            if (found_full_chunk == FLB_TRUE && ret == FLB_HTTP_MORE) {
                return FLB_HTTP_CHUNK_AVAILABLE;
            }
            return ret;
        }

        payload_end = chunked_line_end(cursor, available) + 2;
        chunk_size_line_length = payload_end - cursor;

        if (!r->invalid_chunk_size_line &&
            !chunked_size_line_valid(cursor, payload_end - 2)) {
            /* The size line is removed below. Preserve its verification result. */
            r->invalid_chunk_size_line = FLB_TRUE;
        }
        consume_bytes(cursor, payload_end - cursor, available);
        r->data_len -= (payload_end - cursor);
        r->data[r->data_len] = '\0';

        available = r->data_len - (cursor - r->data);
        if (chunk_header_size == chunk_size_line_length) {
            r->chunked_trailer_pending = FLB_TRUE;
            if (r->chunk_processed_end != NULL) {
                r->payload_size = r->chunk_processed_end - r->headers_end;
            }
            continue;
        }

        chunk_data_size = chunk_header_size - chunk_size_line_length - 2;

        consume_bytes(cursor + chunk_data_size, 2, available - chunk_data_size);
        r->data_len -= 2;
        r->data[r->data_len] = '\0';
        r->chunk_processed_end = cursor + chunk_data_size;
        r->payload_size = r->data_len - (r->headers_end - r->data);
        found_full_chunk = FLB_TRUE;
    }

    if (found_full_chunk == FLB_TRUE) {
        return FLB_HTTP_CHUNK_AVAILABLE;
    }

    return FLB_HTTP_MORE;
}

static int process_data(struct flb_http_client *c)
{
    int ret;
    char code[4];
    char *tmp;

    if (c->resp.data_len < 15) {
        /* we need more data */
        return FLB_HTTP_MORE;
    }

    /* HTTP response status */
    if (c->resp.status <= 0) {
        memcpy(code, c->resp.data + 9, 3);
        code[3] = '\0';
        c->resp.status = atoi(code);
        if (c->resp.status < 100 || c->resp.status > 599) {
            return FLB_HTTP_ERROR;
        }
    }

    /* Try to lookup content length */
    if (c->resp.content_length == -1 && c->resp.chunked_encoding == FLB_FALSE) {
        ret = check_content_length(c);
        if (ret == FLB_HTTP_ERROR) {
            return FLB_HTTP_ERROR;
        }
    }

    /* Chunked encoding for HTTP/1.1 (no content length of course) */
    if ((c->flags & FLB_HTTP_11) && c->resp.content_length == -1) {
        if (c->resp.chunked_encoding == FLB_FALSE) {
            ret = check_chunked_encoding(c);
            if (ret == FLB_HTTP_ERROR) {
                return FLB_HTTP_ERROR;
            }
        }
    }

    if (!c->resp.headers_end) {
        tmp = strstr(c->resp.data, "\r\n\r\n");
        if (tmp) {
            c->resp.headers_end = tmp + 4;
            if (c->resp.chunked_encoding == FLB_TRUE) {
                c->resp.chunk_processed_end = c->resp.headers_end;
            }

            /* Mark the payload */
            if ((tmp - c->resp.data + 4) < c->resp.data_len) {
                c->resp.payload = tmp += 4;
                c->resp.payload_size = (c->resp.data_len - (tmp - c->resp.data));
            }
        }
        else {
            return FLB_HTTP_MORE;
        }
    }

    /* Re-check if an ending exists, if so process payload if required */
    if (c->resp.headers_end) {
        /* Mark the payload */
        if (!c->resp.payload &&
            c->resp.headers_end - c->resp.data < c->resp.data_len) {
            c->resp.payload = c->resp.headers_end;
            c->resp.payload_size = (c->resp.data_len - (c->resp.headers_end - c->resp.data));
        }

        if (c->resp.content_length >= 0) {
            c->resp.payload_size = c->resp.data_len;
            c->resp.payload_size -= (c->resp.headers_end - c->resp.data);
            if (c->resp.payload_size >= c->resp.content_length) {
                return FLB_HTTP_OK;
            }
        }
        else if (c->resp.chunked_encoding == FLB_TRUE) {
            ret = process_chunked_data(c);
            if (ret == FLB_HTTP_ERROR) {
                return FLB_HTTP_ERROR;
            }
            else if (ret == FLB_HTTP_OK || ret == FLB_HTTP_CHUNK_AVAILABLE) {
                return ret;
            }
        }
        else {
            return FLB_HTTP_OK;
        }
    }
    else if (c->resp.headers_end && c->resp.content_length <= 0) {
        return FLB_HTTP_OK;
    }

    return FLB_HTTP_MORE;
}

#if defined FLB_HAVE_TESTS_OSSFUZZ
int fuzz_process_data(struct flb_http_client *c);
int fuzz_process_data(struct flb_http_client *c) {
	return process_data(c);
}

int fuzz_check_connection(struct flb_http_client *c);
int fuzz_check_connection(struct flb_http_client *c) {
    return check_connection(c);
}

#endif

static int proxy_parse(const char *proxy, struct flb_http_client *c)
{
    int len;
    int port;
    int off = 0;
    const char *s;
    const char *e;
    const char *host;

    len = strlen(proxy);
    if (len < 7) {
        return -1;
    }

    /* Protocol lookup */
    if (strncmp(proxy, "http://", 7) == 0) {
        port = 80;
        off = 7;
        c->proxy.type = FLB_HTTP_PROXY_HTTP;
    }
    else if (strncmp(proxy, "https://", 8) == 0) {
        port = 443;
        off = 8;
        c->proxy.type = FLB_HTTP_PROXY_HTTPS;
    }
    else {
        return -1;
    }

    /* Separate host/ip from port if any */
    s = proxy + off;
    if (*s == '[') {
        /* IPv6 address (RFC 3986) */
        e = strchr(++s, ']');
        if (!e) {
            return -1;
        }
        host = strndup(s, e - s);
        s = e + 1;
    } else {
        e = s;
        while (!(*e == '\0' || *e == ':' || *e == '/')) {
            ++e;
        }
        if (e == s) {
            return -1;
        }
        host = strndup(s, e - s);
        s = e;
    }
    if (*s == ':') {
        port = atoi(++s);
    }

    flb_trace("[http_client] proxy type=%i host=%s port=%i",
              c->proxy.type, host, port);

    c->proxy.host = host;
    c->proxy.port = port;

    return 0;
}

static int add_host_and_content_length(struct flb_http_client *c)
{
    int len;
    flb_sds_t tmp;
    flb_sds_t host;
    char *out_host;
    int out_port;
    size_t size;
    struct flb_upstream *u = c->u_conn->upstream;

    if (!c->host) {
        if (u->proxied_host) {
            out_host = u->proxied_host;
        }
        else {
            out_host = u->tcp_host;
        }
    }
    else {
        out_host = (char *) c->host;
    }

    len = strlen(out_host);
    host = flb_sds_create_size(len + 32);
    if (!host) {
        flb_error("[http_client] cannot create temporal buffer");
        return -1;
    }

    if (c->port == 0) {
        if (u->proxied_port != 0 ) {
            out_port = u->proxied_port;
        }
        else {
            out_port = u->tcp_port;
        }
    }
    else {
        out_port = c->port;
    }

    /* Check if out_host is an unbracketed IPv6 address */
    struct in6_addr addr;
    char *zone_id;
    char addr_buf[INET6_ADDRSTRLEN];
    int is_ipv6 = 0;
    int is_https_default_port;
    const char *host_for_header;

    if (out_host && out_host[0] != '[') {
        /* Strip zone ID if present (e.g., fe80::1%eth0 -> fe80::1) */
        zone_id = strchr(out_host, '%');
        if (zone_id) {
            len = zone_id - out_host;
            if (len < INET6_ADDRSTRLEN) {
                memcpy(addr_buf, out_host, len);
                addr_buf[len] = '\0';
                is_ipv6 = (inet_pton(AF_INET6, addr_buf, &addr) == 1);
            }
        }
        else {
            is_ipv6 = (inet_pton(AF_INET6, out_host, &addr) == 1);
        }
    }

    /* Use stripped address (without zone ID) for Host header if zone ID was present */
    host_for_header = (is_ipv6 && zone_id) ? addr_buf : out_host;

    /* Check if connection uses TLS and port is 443 (HTTPS default) */
    is_https_default_port = flb_stream_get_flag_status(&u->base, FLB_IO_TLS) && out_port == 443;

    if (is_https_default_port) {
        if (is_ipv6) {
            /* IPv6 address needs brackets for RFC compliance */
            tmp = flb_sds_printf(&host, "[%s]", host_for_header);
        }
        else {
            /* HTTPS on default port 443 - omit port from Host header */
            tmp = flb_sds_copy(host, out_host, strlen(out_host));
        }
    }
    else {
        if (is_ipv6) {
            /* IPv6 address needs brackets when combined with port */
            tmp = flb_sds_printf(&host, "[%s]:%i", host_for_header, out_port);
        }
        else {
            /* IPv4 address, domain name, or already bracketed IPv6 */
            tmp = flb_sds_printf(&host, "%s:%i", out_host, out_port);
        }
    }

    if (!tmp) {
        flb_sds_destroy(host);
        flb_error("[http_client] cannot compose temporary host header");
        return -1;
    }
    host = tmp;
    tmp = NULL;

    flb_http_add_header(c, "Host", 4, host, flb_sds_len(host));
    flb_sds_destroy(host);

    /* Content-Length */
    if (c->body_len >= 0) {
        size = 32;
        tmp = flb_malloc(size);
        if (!tmp) {
            flb_errno();
            return -1;
        }
        len = snprintf(tmp, size - 1, "%i", c->body_len);
        flb_http_add_header(c, "Content-Length", 14, tmp, len);
        flb_free(tmp);
    }

    return 0;
}

struct flb_http_client *create_http_client(struct flb_connection *u_conn,
                                           int method, const char *uri,
                                           const char *body, size_t body_len,
                                           const char *host, int port,
                                           const char *proxy, int flags)
{
    int ret;
    char *p;
    char *buf = NULL;
    char *str_method = NULL;
    char *fmt_plain =                           \
        "%s %s HTTP/1.%i\r\n";
    char *fmt_proxy =                           \
        "%s http://%s:%i%s HTTP/1.%i\r\n"
        "Proxy-Connection: KeepAlive\r\n";
    // TODO: IPv6 should have the format of [ip]:port
    char *fmt_connect =                           \
        "%s %s:%i HTTP/1.%i\r\n"
        "Proxy-Connection: KeepAlive\r\n";

    struct flb_http_client *c;

    /* Request targets must not contain HTTP whitespace or control bytes. */
    if (uri == NULL) {
        return NULL;
    }
    for (p = (char *) uri; *p; p++) {
        if ((unsigned char) *p <= 0x20 || (unsigned char) *p == 0x7f) {
            flb_error("[http_client] invalid character in request target");
            return NULL;
        }
    }

    switch (method) {
    case FLB_HTTP_GET:
        str_method = "GET";
        break;
    case FLB_HTTP_POST:
        str_method = "POST";
        break;
    case FLB_HTTP_PUT:
        str_method = "PUT";
        break;
    case FLB_HTTP_DELETE:
        str_method = "DELETE";
        break;
    case FLB_HTTP_HEAD:
        str_method = "HEAD";
        break;
    case FLB_HTTP_CONNECT:
        str_method = "CONNECT";
        break;
    case FLB_HTTP_PATCH:
        str_method = "PATCH";
        break;
    };

    buf = flb_calloc(1, FLB_HTTP_BUF_SIZE);
    if (!buf) {
        flb_errno();
        return NULL;
    }

    /* FIXME: handler for HTTPS proxy */
    if (proxy) {
        flb_debug("[http_client] using http_proxy %s for header", proxy);
        ret = snprintf(buf, FLB_HTTP_BUF_SIZE,
                       fmt_proxy,
                       str_method,
                       host,
                       port,
                       uri,
                       flags & FLB_HTTP_10 ? 0 : 1);
    }
    else if (method == FLB_HTTP_CONNECT) {
        flb_debug("[http_client] using HTTP CONNECT for proxy: proxy host %s, proxy port %i", host, port);
        ret = snprintf(buf, FLB_HTTP_BUF_SIZE,
                       fmt_connect,
                       str_method,
                       host,
                       port,
                       flags & FLB_HTTP_10 ? 0 : 1);
    }
    else {
        flb_debug("[http_client] not using http_proxy for header");
        ret = snprintf(buf, FLB_HTTP_BUF_SIZE,
                       fmt_plain,
                       str_method,
                       uri,
                       flags & FLB_HTTP_10 ? 0 : 1);
    }

    if (ret == -1) {
        flb_errno();
        flb_free(buf);
        return NULL;
    }

    c = flb_calloc(1, sizeof(struct flb_http_client));
    if (!c) {
        flb_free(buf);
        return NULL;
    }

    c->u_conn = u_conn;
    if (u_conn) {
        c->original_net_setup = u_conn->net;

        if (u_conn->net != NULL) {
            c->request_net_setup = *u_conn->net;
        }
        else if (u_conn->upstream != NULL) {
            c->request_net_setup = u_conn->upstream->base.net;
            c->original_net_setup = &u_conn->upstream->base.net;
        }

        if (c->original_net_setup != NULL) {
            c->u_conn->net = &c->request_net_setup;
        }
    }
    else {
        /* For dummy client */
        c->original_net_setup = NULL;
        memset(&c->request_net_setup, 0, sizeof(c->request_net_setup));
    }
    c->method      = method;
    c->uri         = uri;
    c->host        = host;
    c->port        = port;
    c->header_buf  = buf;
    c->header_size = FLB_HTTP_BUF_SIZE;
    c->header_len  = ret;
    c->base_header_len = ret;
    c->flags       = flags;
    c->allow_dup_headers = FLB_TRUE;
    mk_list_init(&c->headers);

    /* Check if we have a query string */
    p = strchr(uri, '?');
    if (p) {
        p++;
        c->query_string = p;
    }

    /* Response */
    c->resp.content_length = -1;
    c->resp.connection_close = -1;

    if (body && body_len > 0) {
        c->body_buf = body;
        c->body_len = body_len;
    }

    /* 'Read' buffer size */
    c->resp.data = flb_malloc(FLB_HTTP_DATA_SIZE_MAX);
    if (!c->resp.data) {
        flb_errno();
        flb_http_client_destroy(c);
        return NULL;
    }
    c->resp.data[0] = '\0';
    c->resp.data_len  = 0;
    c->resp.data_size = FLB_HTTP_DATA_SIZE_MAX;
    c->resp.data_size_max = FLB_HTTP_DATA_SIZE_MAX;

    /* Tests */
    c->test_mode = FLB_FALSE;
    c->test_response.callback = NULL;

    return c;
}

struct flb_http_client *flb_http_dummy_client(struct flb_connection *u_conn,
                                              int method, const char *uri,
                                              const char *body, size_t body_len,
                                              const char *host, int port,
                                              const char *proxy, int flags)
{
    struct flb_http_client *c;

    c = create_http_client(u_conn, method, uri,
                           body, body_len,
                           host, port,
                           proxy, flags);

    if (!c) {
        return NULL;
    }

    return c;
}

struct flb_http_client *flb_http_client(struct flb_connection *u_conn,
                                        int method, const char *uri,
                                        const char *body, size_t body_len,
                                        const char *host, int port,
                                        const char *proxy, int flags)
{
    int ret;
    struct flb_http_client *c;

    c = create_http_client(u_conn, method, uri,
                           body, body_len,
                           host, port,
                           proxy, flags);

    if (!c) {
        return NULL;
    }

    /* Is Upstream connection using keepalive mode ? */
    if (flb_stream_get_flag_status(&u_conn->upstream->base, FLB_IO_TCP_KA)) {
        c->flags |= FLB_HTTP_KA;
    }

    if ((flags & FLB_HTTP_10) == 0) {
        c->flags |= FLB_HTTP_11;
    }

#ifdef __EMSCRIPTEN__
    /* Fetch supplies Host and Content-Length; do not manufacture wire headers. */
    ret = 0;
#else
    ret = add_host_and_content_length(c);
#endif
    if (ret != 0) {
        flb_http_client_destroy(c);
        return NULL;
    }

    /* Check proxy data */
    if (proxy) {
        flb_debug("[http_client] Using http_proxy: %s", proxy);
        ret = proxy_parse(proxy, c);
        if (ret != 0) {
            flb_debug("[http_client] Something wrong with the http_proxy parsing");
            flb_http_client_destroy(c);
            return NULL;
        }
    }

    return c;
}

/*
 * By default the HTTP client have a fixed buffer to read a response for a
 * simple request. But in certain situations the caller might expect a
 * larger response that exceed the buffer limit.
 *
 * This function allows to set a maximum buffer size for the client
 * response where:
 *
 *   1. size =  0  no limit, read as much as possible.
 *   2. size =  N: specific limit, upon reach limit discard data (default: 4KB)
 */
int flb_http_buffer_size(struct flb_http_client *c, size_t size)
{
    if (size < c->resp.data_size_max && size != 0) {
        flb_error("[http] requested buffer size %lu (bytes) needs to be greater than "
                  "minimum size allowed %lu (bytes)",
                  size, c->resp.data_size_max);
        return -1;
    }

    c->resp.data_size_max = size;
    return 0;
}

size_t flb_http_buffer_available(struct flb_http_client *c)
{
    return (c->resp.data_size - c->resp.data_len);
}

/*
 * Increase the read buffer size based on the limits set by default or manually
 * through the flb_http_buffer_size() function.
 *
 * The parameter 'size' is the amount of extra memory requested.
 */
int flb_http_buffer_increase(struct flb_http_client *c, size_t size,
                             size_t *out_size)
{
    ssize_t off_payload = -1;
    ssize_t off_headers_end = -1;
    ssize_t off_chunk_processed_end = -1;
    char *tmp;
    size_t new_size;
    size_t allocated;

    *out_size = 0;
    new_size = c->resp.data_size + size;

    /* Limit exceeded, adjust */
    if (c->resp.data_size_max != 0) {
        if (new_size > c->resp.data_size_max) {
            new_size = c->resp.data_size_max;
            if (new_size <= c->resp.data_size) {
                /* Can't expand the buffer any further. */
                return -1;
            }
        }
    }


    if (c->resp.headers_end) {
        off_headers_end = c->resp.headers_end - c->resp.data;
    }
    if (c->resp.chunk_processed_end) {
        off_chunk_processed_end = c->resp.chunk_processed_end - c->resp.data;
    }

    /*
     * The payload is a reference to a position of 'data' buffer,
     * we need to adjust the pointer after a memory buffer size change.
     * Note that the pointer can be set while payload_size is zero (e.g.
     * a chunked response whose first chunk is the last-chunk, or after
     * the caller consumed the whole payload), so check the pointer and
     * not the size.
     */
    if (c->resp.payload) {
        off_payload = c->resp.payload - c->resp.data;
    }

    tmp = flb_realloc(c->resp.data, new_size);
    if (!tmp) {
        flb_errno();
        return -1;
    }
    else {
        allocated = new_size - c->resp.data_size;
        c->resp.data = tmp;
        c->resp.data_size = new_size;

        if (off_headers_end >= 0) {
            c->resp.headers_end = c->resp.data + off_headers_end;
        }
        if (off_chunk_processed_end >= 0) {
            c->resp.chunk_processed_end = c->resp.data + off_chunk_processed_end;
        }
        if (off_payload >= 0) {
            c->resp.payload = c->resp.data + off_payload;
        }
    }

    *out_size = allocated;
    return 0;
}


/* Append a custom HTTP header to the request */
int flb_http_add_header(struct flb_http_client *c,
                        const char *key, size_t key_len,
                        const char *val, size_t val_len)
{
    struct flb_kv *kv;
    struct mk_list *tmp;
    struct mk_list *head;

    if (flb_http_header_validate(key, key_len, val, val_len) != 0) {
        /* Callers may ignore errors: never send a request missing this field. */
        c->invalid_header = FLB_TRUE;
        return -1;
    }

    if (val_len < 1) {
        return -1;
    }

    /* Check any previous header to avoid duplicates */
    if (c->allow_dup_headers == FLB_FALSE) {
        mk_list_foreach_safe(head, tmp, &c->headers) {
            kv = mk_list_entry(head, struct flb_kv, _head);
            if (flb_sds_casecmp(kv->key, key, key_len) == 0) {
                /* the header already exists, remove it */
                flb_kv_item_destroy(kv);
                break;
            }
        }
    }

    /* register new header in the temporal kv list */
    kv = flb_kv_item_create_len(&c->headers,
                                (char *) key, key_len, (char *) val, val_len);
    if (!kv) {
        return -1;
    }

    return 0;
}

int flb_http_remove_header(struct flb_http_client *c,
                          const char *key, size_t key_len)
{
    int removed = 0;
    struct flb_kv *kv;
    struct mk_list *tmp;
    struct mk_list *head;

    mk_list_foreach_safe(head, tmp, &c->headers) {
        kv = mk_list_entry(head, struct flb_kv, _head);
        if (flb_sds_casecmp(kv->key, key, key_len) == 0) {
            flb_kv_item_destroy(kv);
            removed++;
        }
    }

    return removed;
}

/*
 * flb_http_get_header looks up a first value of request header.
 * The return value should be destroyed after using.
 * The return value is NULL, if the value is not found.
 */
flb_sds_t flb_http_get_header(struct flb_http_client *c,
                              const char *key, size_t key_len)
{
    flb_sds_t ret_str;
    struct flb_kv *kv;
    struct mk_list *head = NULL;
    struct mk_list *tmp  = NULL;

    mk_list_foreach_safe(head, tmp, &c->headers) {
        kv = mk_list_entry(head, struct flb_kv, _head);
        if (flb_sds_casecmp(kv->key, key, key_len) == 0) {
            ret_str = flb_sds_create(kv->val);
            return ret_str;
        }
    }

    return NULL;
}

flb_sds_t flb_http_get_response_header(struct flb_http_client *c,
                                       const char *key, size_t key_len)
{
    flb_sds_t value;
    size_t    header_size;

    if (c == NULL || c->resp.data == NULL || c->resp.headers_end == NULL) {
        return NULL;
    }

    header_size = c->resp.headers_end - c->resp.data;
    value = raw_header_lookup(c->resp.data, header_size, key, key_len);
    if (value != NULL) {
        return value;
    }

    if (c->resp.trailer_buf == NULL || c->resp.trailer_size == 0) {
        return NULL;
    }

    return raw_header_lookup(c->resp.trailer_buf, c->resp.trailer_size,
                             key, key_len);
}

int flb_http_client_process_response_buffer(struct flb_http_client *c)
{
    if (c == NULL) {
        return FLB_HTTP_ERROR;
    }

    return process_data(c);
}

/* Return a verified final status, or zero when the limited response is ambiguous. */
int flb_http_response_status_at_buffer_limit(struct flb_http_client *c)
{
    int ret;
    int status;
    int content_length = -1;
    int chunked = FLB_FALSE;
    int body_incomplete = FLB_FALSE;
    size_t length;
    size_t capacity;
    size_t chunk_size;
    char *line;
    char *end;
    char *value;
    char *p;
    struct flb_http_client_response *r = &c->resp;

    if (!r->buffer_limit_reached || !r->headers_end) {
        return 0;
    }

    line = r->data;
    end = chunked_line_end(line, r->headers_end - line);
    if (!end || end - line < 13 || memcmp(line, "HTTP/1.", 7) != 0 ||
        (line[7] != '0' && line[7] != '1') || line[8] != ' ' ||
        line[9] < '2' || line[9] > '5' ||
        line[10] < '0' || line[10] > '9' ||
        line[11] < '0' || line[11] > '9' || line[12] != ' ') {
        return 0;
    }

    status = (line[9] - '0') * 100 + (line[10] - '0') * 10 + line[11] - '0';
    if (status != r->status || c->method == FLB_HTTP_HEAD ||
        status == 204 || status == 304 ||
        (c->method == FLB_HTTP_CONNECT && status / 100 == 2)) {
        return 0;
    }
    for (p = line + 13; p < end; p++) {
        if (((unsigned char) *p < 0x20 && *p != '\t') || *p == 0x7f) {
            return 0;
        }
    }

    /* The legacy parser's header lookup is permissive. Check full field names
     * and require a single, unambiguous framing header for this decision. */
    for (line = end + 2; line < r->headers_end - 2; line = end + 2) {
        end = chunked_line_end(line, r->headers_end - line);
        if (!end) {
            return 0;
        }

        value = memchr(line, ':', end - line);
        if (!value || flb_http_header_validate(line, value - line,
                                               value + 1, end - value - 1) != 0) {
            return 0;
        }

        length = value - line;
        value++;
        while (value < end && (*value == ' ' || *value == '\t')) {
            value++;
        }
        p = end;
        while (p > value && (p[-1] == ' ' || p[-1] == '\t')) {
            p--;
        }

        if (length == 14 && strncasecmp(line, "Content-Length", length) == 0) {
            if (content_length != -1 || chunked || value == p) {
                return 0;
            }
            content_length = 0;
            for (; value < p; value++) {
                if (*value < '0' || *value > '9' ||
                    content_length > (INT_MAX - (*value - '0')) / 10) {
                    return 0;
                }
                content_length = content_length * 10 + (*value - '0');
            }
        }
        else if (length == 17 &&
                 strncasecmp(line, "Transfer-Encoding", length) == 0) {
            if (content_length != -1 || chunked || r->data[7] != '1' ||
                p - value != 7 || strncasecmp(value, "chunked", 7) != 0) {
                return 0;
            }
            chunked = FLB_TRUE;
        }
    }

    /* Include the final usable byte even when the read stops before using it. */
    capacity = r->data_size - 1;
    if (content_length > 0 && content_length == r->content_length &&
        (size_t) content_length > capacity - (r->headers_end - r->data)) {
        return status;
    }
    if (chunked && r->chunked_encoding && r->chunk_processed_end &&
        !r->chunked_trailer_pending && !r->invalid_chunk_size_line) {
        /*
         * Require a parsed size for the current chunk with body bytes still
         * outstanding. Pending sizes, delimiters, and trailers are ambiguous
         * even after one or more chunks have been processed.
         */
        line = r->chunk_processed_end;
        length = r->data_len - (line - r->data);
        ret = chunked_data_size(line, length, &chunk_size, &body_incomplete);
        /* For an incomplete body, chunk_size includes the trailing CRLF. */
        if (ret == FLB_HTTP_MORE && body_incomplete &&
            chunk_size - 2 > capacity - (line - r->data) &&
            chunked_size_line_valid(line, chunked_line_end(line, length))) {
            return status;
        }
    }

    return 0;
}

static int http_header_push(struct flb_http_client *c, struct flb_kv *header)
{
    char *tmp;
    const char *key;
    const char *val;
    size_t key_len;
    size_t val_len;
    size_t required;
    size_t new_size;

    key = header->key;
    key_len = flb_sds_len(header->key);
    val = header->val;
    val_len = flb_sds_len(header->val);

    if (flb_http_header_validate(key, key_len, val, val_len) != 0) {
        return -1;
    }

    /*
     * The new header will need enough space in the buffer:
     *
     * key      : length of the key
     * separator: ': ' (2 bytes)
     * val      : length of the key value
     * CRLF     : '\r\n' (2 bytes)
     */
    required = key_len + 2 + val_len + 2;

    if (header_available(c, required) != 0) {
        if (required < 512) {
            new_size = c->header_size + 512;
        }
        else {
            new_size = c->header_size + required;
        }
        tmp = flb_realloc(c->header_buf, new_size);
        if (!tmp) {
            flb_errno();
            return -1;
        }
        c->header_buf  = tmp;
        c->header_size = new_size;
    }

    /* append the header key */
    memcpy(c->header_buf + c->header_len,
           key, key_len);
    c->header_len += key_len;

    /* append the separator */
    c->header_buf[c->header_len++] = ':';
    c->header_buf[c->header_len++] = ' ';

    /* append the header value */
    memcpy(c->header_buf + c->header_len,
           val, val_len);
    c->header_len += val_len;

    /* Append the ending header CRLF */
    c->header_buf[c->header_len++] = '\r';
    c->header_buf[c->header_len++] = '\n';

    return 0;
}

static int http_headers_compose(struct flb_http_client *c)
{
    int ret;
    struct mk_list *head;
    struct flb_kv *header;

    /* Push header list to one buffer */
    mk_list_foreach(head, &c->headers) {
        header = mk_list_entry(head, struct flb_kv, _head);
        ret = http_header_push(c, header);
        if (ret != 0) {
            flb_error("[http_client] cannot compose request headers");
            return -1;
        }
    }

    return 0;
}

static void http_headers_destroy(struct flb_http_client *c)
{
    flb_kv_release(&c->headers);
}

int flb_http_set_keepalive(struct flb_http_client *c)
{
#ifdef __EMSCRIPTEN__
    /* Connection reuse belongs to the browser. */
    return 0;
#endif
    /* check if 'keepalive' mode is enabled in the Upstream connection */
    if (flb_stream_is_keepalive(c->u_conn->stream) == FLB_FALSE) {
        return -1;
    }

    /* append header */
    return flb_http_add_header(c,
                               FLB_HTTP_HEADER_CONNECTION,
                               sizeof(FLB_HTTP_HEADER_CONNECTION) - 1,
                               FLB_HTTP_HEADER_KA,
                               sizeof(FLB_HTTP_HEADER_KA) - 1);
}

/* Adds a header specifying that the payload is compressed with gzip */
int flb_http_set_content_encoding_gzip(struct flb_http_client *c)
{
    int ret;

    ret = flb_http_add_header(c,
                              FLB_HTTP_HEADER_CONTENT_ENCODING,
                              sizeof(FLB_HTTP_HEADER_CONTENT_ENCODING) - 1,
                              "gzip", 4);
    return ret;
}

int flb_http_set_content_encoding_zstd(struct flb_http_client *c)
{
    int ret;

    ret = flb_http_add_header(c,
                              FLB_HTTP_HEADER_CONTENT_ENCODING,
                              sizeof(FLB_HTTP_HEADER_CONTENT_ENCODING) - 1,
                              "zstd", 4);
    return ret;
}

int flb_http_set_content_encoding_snappy(struct flb_http_client *c)
{
    int ret;

    ret = flb_http_add_header(c,
                              FLB_HTTP_HEADER_CONTENT_ENCODING,
                              sizeof(FLB_HTTP_HEADER_CONTENT_ENCODING) - 1,
                              "snappy", 6);
    return ret;
}

static int http_client_clamp_connection_io_timeout(struct flb_http_client *c,
                                                   int timeout)
{
    struct flb_net_setup *net_setup;

    if (c == NULL || c->u_conn == NULL || timeout <= 0) {
        return timeout;
    }

    net_setup = c->original_net_setup;
    if (net_setup == NULL) {
        net_setup = c->u_conn->net;
    }

    if (net_setup == NULL) {
        return timeout;
    }

    if (net_setup->io_timeout > 0 && net_setup->io_timeout < timeout) {
        return net_setup->io_timeout;
    }

    return timeout;
}

static void http_client_update_connection_io_timeout(struct flb_http_client *c)
{
    struct flb_net_setup *net_setup;
    int effective_timeout;

    if (c == NULL || c->u_conn == NULL) {
        return;
    }

    net_setup = c->original_net_setup;
    if (net_setup == NULL) {
        net_setup = c->u_conn->net;
    }
    if (net_setup == NULL && c->u_conn->upstream != NULL) {
        net_setup = &c->u_conn->upstream->base.net;
    }
    if (net_setup == NULL) {
        return;
    }

    effective_timeout = net_setup->io_timeout;

    if (c->response_timeout > 0) {
        effective_timeout = http_client_clamp_connection_io_timeout(c,
                                                                    c->response_timeout);
    }

    if (c->read_idle_timeout > 0) {
        if (effective_timeout > 0) {
            effective_timeout = http_client_clamp_connection_io_timeout(c,
                                                                        c->read_idle_timeout < effective_timeout ?
                                                                        c->read_idle_timeout :
                                                                        effective_timeout);
        }
        else {
            effective_timeout = http_client_clamp_connection_io_timeout(c,
                                                                        c->read_idle_timeout);
        }
    }

    c->request_net_setup.io_timeout = effective_timeout;

    if (c->u_conn->fd > 0) {
        flb_net_socket_set_rcvtimeout(c->u_conn->fd,
                                      c->request_net_setup.io_timeout);
    }
}

static void http_client_bind_connection(struct flb_http_client *c,
                                        struct flb_connection *u_conn)
{
    c->u_conn = u_conn;
    c->original_net_setup = NULL;

    if (u_conn == NULL) {
        return;
    }

    c->original_net_setup = u_conn->net;

    if (c->original_net_setup == NULL && u_conn->upstream != NULL) {
        c->original_net_setup = &u_conn->upstream->base.net;
    }

    if (c->original_net_setup != NULL) {
        c->request_net_setup = *c->original_net_setup;
        c->u_conn->net = &c->request_net_setup;
        http_client_update_connection_io_timeout(c);
    }
}

static void http_client_unbind_connection(struct flb_http_client *c)
{
    if (c == NULL || c->u_conn == NULL) {
        return;
    }

    if (c->original_net_setup != NULL && c->u_conn->net == &c->request_net_setup) {
        c->u_conn->net = c->original_net_setup;

        if (c->u_conn->fd > 0) {
            flb_net_socket_set_rcvtimeout(c->u_conn->fd,
                                          c->original_net_setup->io_timeout);
        }
    }

    c->u_conn = NULL;
    c->original_net_setup = NULL;
}

void flb_http_client_detach_connection(struct flb_http_client *c)
{
    http_client_unbind_connection(c);
}

int flb_http_set_read_idle_timeout(struct flb_http_client *c, int timeout)
{
    c->read_idle_timeout = timeout;
    http_client_update_connection_io_timeout(c);
    return 0;
}

int flb_http_set_response_timeout(struct flb_http_client *c, int timeout)
{
    c->response_timeout = timeout;
    http_client_update_connection_io_timeout(c);
    return 0;
}

int flb_http_set_callback_context(struct flb_http_client *c,
                                  struct flb_callback *cb_ctx)
{
    c->cb_ctx = cb_ctx;
    return 0;
}

int flb_http_set_response_test(struct flb_http_client *c, char *test_name,
                               const void *data, size_t len,
                               int status,
                               void (*resp_callback) (void *, int, void *, size_t, void *),
                               void *resp_callback_data)
{
    if (!c) {
        return -1;
    }

    /*
     * Enabling a test, set the http_client instance in 'test' mode, so no real
     * http request is invoked, only the desired implemented test.
     */

    /* Response test */
    if (strcmp(test_name, "response") == 0) {
        c->test_mode = FLB_TRUE;
        c->test_response.rt_ctx = c;
        c->test_response.rt_status = status;
        c->test_response.rt_resp_callback = resp_callback;
        c->test_response.rt_data = resp_callback_data;
        if (data != NULL && len > 0) {
            c->resp.payload = (char *)data;
            c->resp.payload_size = len;
            c->resp.status = status;
        }
    }
    else {
        return -1;
    }

    return 0;
}

static int flb_http_run_response_test(struct flb_http_client *c,
                                      const void *data, size_t len)
{
    int ret = 0;
    void *out_buf = NULL;
    size_t out_size = 0;
    struct flb_test_http_response  *htr;

    if (!c) {
        return -1;
    }

    htr = &c->test_response;

    /* Invoke the output plugin formatter test callback */
    ret = htr->callback(c,
                        data, len,
                        &out_buf, &out_size);

    /* Call the runtime test callback checker */
    if (htr->rt_resp_callback) {
        htr->rt_resp_callback(htr->rt_ctx,
                              ret,
                              out_buf, out_size,
                              htr->rt_data);
    }
    else {
        flb_free(out_buf);
    }

    return 0;
}

/* Push some response into the http client */
static int flb_http_stub_response(struct flb_http_client *c)
{
    int ret = 0;

    if (!c) {
        return -1;
    }

    /* If http client's test_responses is registered, run the stub. */
    if (c->test_response.callback != NULL && c->resp.payload != NULL) {
        ret = flb_http_run_response_test(c, c->resp.payload, c->resp.payload_size);
    }

    return ret;
}

int flb_http_add_auth_header(struct flb_http_client *c,
                             const char *user, const char *passwd, const char *header) {
    int ret;
    int len_u;
    int len_p;
    int len_h;
    int len_out;
    char tmp[1024];
    char *p;
    size_t b64_len;

    /*
     * We allow a max of 255 bytes for user and password (255 each), meaning
     * we need at least:
     *
     * 'Basic base64(user : passwd)' => ~688 bytes
     *
     */

    len_u = strlen(user);

    if (passwd) {
        len_p = strlen(passwd);
    }
    else {
        len_p = 0;
    }

    p = flb_malloc(len_u + len_p + 2);
    if (!p) {
        flb_errno();
        return -1;
    }

    memcpy(p, user, len_u);
    p[len_u] = ':';
    len_out = len_u + 1;

    if (passwd) {
        memcpy(p + len_out, passwd, len_p);
        len_out += len_p;
    }
    p[len_out] = '\0';

    memcpy(tmp, "Basic ", 6);
    ret = flb_base64_encode((unsigned char *) tmp + 6, sizeof(tmp) - 7, &b64_len,
                                (unsigned char *) p, len_out);
    if (ret != 0) {
        flb_free(p);
        return -1;
    }

    flb_free(p);
    b64_len += 6;

    len_h = strlen(header);
    ret = flb_http_add_header(c,
                              header,
                              len_h,
                              tmp, b64_len);
    return ret;
}

int flb_http_basic_auth(struct flb_http_client *c,
                        const char *user, const char *passwd)
{
    return flb_http_add_auth_header(c, user, passwd, FLB_HTTP_HEADER_AUTH);
}

int flb_http_proxy_auth(struct flb_http_client *c,
                        const char *user, const char *passwd)
{
    return flb_http_add_auth_header(c, user, passwd, FLB_HTTP_HEADER_PROXY_AUTH);
}

int flb_http_bearer_auth(struct flb_http_client *c, const char *token)
{
    flb_sds_t header_buffer;
    flb_sds_t header_line;
    int       result;

    result = -1;

    if (token == NULL) {
        token = "";

        /* Shouldn't we log this and return instead of sending
         * a malformed value?
         */
    }

    header_buffer = flb_sds_create_size(strlen(token) + 64);

    if (header_buffer == NULL) {
        return -1;
    }

    header_line = flb_sds_printf(&header_buffer, "Bearer %s", token);

    if (header_line != NULL) {
        result = flb_http_add_header(c,
                                     FLB_HTTP_HEADER_AUTH,
                                     strlen(FLB_HTTP_HEADER_AUTH),
                                     header_line,
                                     flb_sds_len(header_line));
    }

    flb_sds_destroy(header_buffer);

    return result;
}

/* flb_http_do_request only sends the http request the data.
*  This is useful for processing the chunked responses on your own.
*  If you do not want to process the response on your own or expect
*  all response data before you process data, use flb_http_do instead.
*/
int flb_http_do_request(struct flb_http_client *c, size_t *bytes)
{
    int ret;
    int crlf = 2;
    int new_size;
    size_t bytes_header = 0;
    size_t bytes_body = 0;
    char *tmp;

    c->resp.buffer_limit_reached = FLB_FALSE;
    if (c->invalid_header) {
        return FLB_HTTP_ERROR;
    }

#ifdef __EMSCRIPTEN__
    flb_error("[http_client] browser streaming requests are unsupported; use flb_http_do");
    return FLB_HTTP_ERROR;
#endif
    c->header_len = c->base_header_len;

    /* Try to add keep alive header */
    flb_http_set_keepalive(c);

    /* Append pending headers */
    ret = http_headers_compose(c);
    if (ret == -1) {
        return FLB_HTTP_ERROR;
    }

    /* check enough space for the ending CRLF */
    if (header_available(c, crlf) != 0) {
        new_size = c->header_size + 2;
        tmp = flb_realloc(c->header_buf, new_size);
        if (!tmp) {
            flb_errno();
            return FLB_HTTP_ERROR;
        }
        c->header_buf  = tmp;
        c->header_size = new_size;
    }

    /* Append the ending header CRLF */
    c->header_buf[c->header_len++] = '\r';
    c->header_buf[c->header_len++] = '\n';

#ifdef FLB_HAVE_HTTP_CLIENT_DEBUG
    /* debug: request_headers callback */
    flb_http_client_debug_cb(c, "_debug.http.request_headers");

    /* debug: request_payload callback */
    if (c->body_len > 0) {
        flb_http_client_debug_cb(c, "_debug.http.request_payload");
    }
#endif

    /* Write the header */
    ret = flb_io_net_write(c->u_conn,
                           c->header_buf, c->header_len,
                           &bytes_header);
    if (ret == -1) {
        /* errno might be changed from the original call */
        if (errno != 0) {
            flb_errno();
        }
        return FLB_HTTP_ERROR;
    }

    if (c->body_len > 0) {
        ret = flb_io_net_write(c->u_conn,
                               c->body_buf, c->body_len,
                               &bytes_body);
        if (ret == -1) {
            flb_errno();
            return FLB_HTTP_ERROR;
        }
    }

    /* number of sent bytes */
    *bytes = (bytes_header + bytes_body);

    /* Initialize timeout tracking */
    c->ts_start = time(NULL);
    c->last_read_ts = c->ts_start;

    /* prep c->resp for incoming data */
    http_client_response_reset(c);

    /* at this point we've sent our request so we expect more data in response*/
    return FLB_HTTP_MORE;
}

static int http_client_response_timeout_reached(struct flb_http_client *c,
                                                time_t now)
{
    if (c->response_timeout > 0 && (now - c->ts_start) >= c->response_timeout) {
        flb_error("[http_client] response timeout reached (elapsed=%lds, limit=%ds)",
                  (long) (now - c->ts_start), c->response_timeout);
        flb_upstream_conn_recycle(c->u_conn, FLB_FALSE);
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

static int http_client_read_idle_timeout_reached(struct flb_http_client *c,
                                                 time_t now)
{
    if (c->read_idle_timeout > 0 && (now - c->last_read_ts) >= c->read_idle_timeout) {
        flb_error("[http_client] read idle timeout reached (idle=%lds, limit=%ds)",
                  (long) (now - c->last_read_ts), c->read_idle_timeout);
        flb_upstream_conn_recycle(c->u_conn, FLB_FALSE);
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

int flb_http_get_response_data(struct flb_http_client *c, size_t bytes_consumed)
{
    /* returns
     *  FLB_HTTP_MORE - if we are waiting for more data to be received
     *  FLB_HTTP_CHUNK_AVAILABLE - if this is a chunked transfer and one or more chunks
     *                 have been received and it is not the end of the stream
     *  FLB_HTTP_OK - if we have collected all response data and no errors were thrown
     *                (in chunked transfers this means we've received the end chunk
     *                and any remaining data to process from the end of stream, will be
     *                contained in the response payload)
     *  FLB_HTTP_ERROR - for any error
     */
    int ret = FLB_HTTP_MORE;
    int r_bytes;
    ssize_t available;
    size_t out_size;
    time_t now;
    int timeout;
    int remaining;

    c->resp.buffer_limit_reached = FLB_FALSE;
#ifdef __EMSCRIPTEN__
    flb_error("[http_client] browser streaming responses are unsupported; use flb_http_do");
    return FLB_HTTP_ERROR;
#endif
    /* If the caller has consumed some of the payload (via bytes_consumed)
     * we consume those bytes off the payload
     */
    if( bytes_consumed > 0 ) {
        if(bytes_consumed > c->resp.payload_size) {
            flb_error("[http_client] attempting to consume more bytes than "
                      "available. Attempted bytes_consumed=%zu payload_size=%zu ",
                        bytes_consumed,
                        c->resp.payload_size);
            return FLB_HTTP_ERROR;
        }

        c->resp.payload_size -= bytes_consumed;
        c->resp.data_len -= bytes_consumed;
        memmove(c->resp.payload, c->resp.payload+bytes_consumed, c->resp.payload_size);
        c->resp.chunk_processed_end = c->resp.payload+c->resp.payload_size;
        c->resp.data[c->resp.data_len] = '\0';
    }

    while (ret == FLB_HTTP_MORE) {
        available = flb_http_buffer_available(c) - 1;
        if (available <= 1) {
            /*
             * If there is no more space available on our buffer, try to
             * increase it.
             */
            ret = flb_http_buffer_increase(c, FLB_HTTP_DATA_CHUNK,
                                           &out_size);
            if (ret == -1) {
                c->resp.buffer_limit_reached = c->resp.data_size_max != 0 &&
                                               c->resp.data_size >= c->resp.data_size_max;
                /*
                 * We could not allocate more space, let the caller handle
                 * this.
                 */
                flb_warn("[http_client] cannot increase buffer: current=%zu "
                         "requested=%zu max=%zu", c->resp.data_size,
                         c->resp.data_size + FLB_HTTP_DATA_CHUNK,
                         c->resp.data_size_max);
                flb_upstream_conn_recycle(c->u_conn, FLB_FALSE);
                return FLB_HTTP_ERROR;
            }
            available = flb_http_buffer_available(c) - 1;
        }
        now = time(NULL);

        if (http_client_response_timeout_reached(c, now) == FLB_TRUE) {
            return FLB_HTTP_ERROR;
        }

        if (http_client_read_idle_timeout_reached(c, now) == FLB_TRUE) {
            return FLB_HTTP_ERROR;
        }

        /* Each blocking read shares the remaining total response budget. */
        timeout = c->original_net_setup != NULL ? c->original_net_setup->io_timeout :
                  c->request_net_setup.io_timeout;
        if (c->response_timeout > 0) {
            remaining = c->response_timeout - (int) (now - c->ts_start);
            if (timeout <= 0 || remaining < timeout) {
                timeout = remaining;
            }
        }
        if (c->read_idle_timeout > 0) {
            remaining = c->read_idle_timeout - (int) (now - c->last_read_ts);
            if (timeout <= 0 || remaining < timeout) {
                timeout = remaining;
            }
        }
        c->request_net_setup.io_timeout = timeout;
        if (flb_net_socket_set_rcvtimeout(c->u_conn->fd, timeout) != 0) {
            flb_upstream_conn_recycle(c->u_conn, FLB_FALSE);
            return FLB_HTTP_ERROR;
        }

        r_bytes = flb_io_net_read(c->u_conn,
                                  c->resp.data + c->resp.data_len,
                                  available);
        if (r_bytes <= 0) {
            now = time(NULL);

            if (c->flags & FLB_HTTP_10) {
                return FLB_HTTP_OK;
            }

            if (http_client_response_timeout_reached(c, now) == FLB_TRUE) {
                return FLB_HTTP_ERROR;
            }

            if (http_client_read_idle_timeout_reached(c, now) == FLB_TRUE) {
                return FLB_HTTP_ERROR;
            }

            if (c->u_conn != NULL && c->u_conn->net_error == ETIMEDOUT) {
                flb_error("[http_client] upstream I/O timeout reached while "
                          "waiting for response from %s:%i",
                          c->u_conn->upstream->tcp_host,
                          c->u_conn->upstream->tcp_port);
                flb_upstream_conn_recycle(c->u_conn, FLB_FALSE);
                return FLB_HTTP_ERROR;
            }
        }

        /* Always append a NULL byte */
        if (r_bytes >= 0) {
            c->resp.data_len += r_bytes;
            c->resp.data[c->resp.data_len] = '\0';

            if (r_bytes > 0) {
                c->last_read_ts = now;
            }

            ret = process_data(c);
            if (ret == FLB_HTTP_ERROR) {
                flb_warn("[http_client] malformed HTTP response from %s:%i on "
                         "connection #%i",
                         c->u_conn->upstream->tcp_host,
                         c->u_conn->upstream->tcp_port,
                         c->u_conn->fd);
                return FLB_HTTP_ERROR;
            }
        }
        else {
            flb_error("[http_client] broken connection to %s:%i ?",
                      c->u_conn->upstream->tcp_host,
                      c->u_conn->upstream->tcp_port);
            return FLB_HTTP_ERROR;
        }
    }

    return ret;
}

int flb_http_do(struct flb_http_client *c, size_t *bytes)
{
    int ret;

    c->resp.buffer_limit_reached = FLB_FALSE;
    if (c->test_mode == FLB_TRUE) {
        return flb_http_stub_response(c);
    }
#ifdef __EMSCRIPTEN__
    return flb_wasm_http_execute(c, bytes);
#endif

    ret = flb_http_do_request(c, bytes);
    if (ret != 0) {
        return ret;
    }

    /* Read the server response, we need at least 19 bytes */
    while (ret == FLB_HTTP_MORE || ret == FLB_HTTP_CHUNK_AVAILABLE) {
        /*
         * flb_http_do does not consume any bytes during processing
         * so we always pass 0 consumed_bytes because we fetch until
         * the end chunk before returning to the caller
         */
        ret = flb_http_get_response_data(c, 0);
    }


    if (ret != FLB_HTTP_OK) {
        return ret;
    }

    /* Check 'Connection' response header */
    ret = check_connection(c);
    if (ret == FLB_HTTP_ERROR) {
        return ret;
    }
    else if (ret == FLB_HTTP_OK) {
        /*
         * If the server replied that the connection will be closed
         * and our Upstream connection is in keepalive mode, we must
         * inactivate the connection.
         */
        if (c->resp.connection_close == FLB_TRUE) {
            /* Do not recycle the connection (no more keepalive) */
            flb_upstream_conn_recycle(c->u_conn, FLB_FALSE);
            flb_debug("[http_client] server %s:%i will close connection #%i",
                      c->u_conn->upstream->tcp_host,
                      c->u_conn->upstream->tcp_port,
                      c->u_conn->fd);
        }
    }
    else if (ret == FLB_HTTP_NOT_FOUND) {
        /* Connection header not found, continue normally */
    }

#ifdef FLB_HAVE_HTTP_CLIENT_DEBUG
    flb_http_client_debug_cb(c, "_debug.http.response_headers");
    if (c->resp.payload_size > 0) {
        flb_http_client_debug_cb(c, "_debug.http.response_payload");
    }
#endif

    return 0;
}

int flb_http_do_with_oauth2(struct flb_http_client *c, size_t *bytes,
                            struct flb_oauth2 *oauth2)
{
#ifdef __EMSCRIPTEN__
    if (oauth2) {
        flb_error("[http_client] OAuth2 is not supported by the browser transport");
        return -1;
    }
    return flb_http_do(c, bytes);
#else
    int ret;
    flb_sds_t token = NULL;
    struct flb_connection *old_conn;
    struct flb_upstream *u;

    if (!oauth2 || oauth2->cfg.enabled == FLB_FALSE) {
        return flb_http_do(c, bytes);
    }

    flb_http_allow_duplicated_headers(c, FLB_FALSE);

    ret = flb_oauth2_get_access_token(oauth2, &token, FLB_FALSE);
    if (ret != 0 || token == NULL) {
        return -1;
    }

    flb_http_remove_header(c, FLB_HTTP_HEADER_AUTH, strlen(FLB_HTTP_HEADER_AUTH));
    ret = flb_http_bearer_auth(c, token);
    if (ret != 0) {
        return ret;
    }

    ret = flb_http_do(c, bytes);
    if (ret != 0) {
        return ret;
    }

    if (c->resp.status == 401) {
        flb_info("[http_client] 401 received; refreshing OAuth2 token and retrying once");
        flb_oauth2_invalidate_token(oauth2);

        /* If connection was closed, get a new one */
        if (c->resp.connection_close == FLB_TRUE && c->u_conn) {
            u = c->u_conn->upstream;
            old_conn = c->u_conn;
            http_client_unbind_connection(c);
            flb_upstream_conn_release(old_conn);
            http_client_bind_connection(c, flb_upstream_conn_get(u));
            if (!c->u_conn) {
                return -1;
            }
        }

        ret = flb_oauth2_get_access_token(oauth2, &token, FLB_TRUE);
        if (ret != 0 || token == NULL) {
            return -1;
        }

        flb_http_remove_header(c, FLB_HTTP_HEADER_AUTH, strlen(FLB_HTTP_HEADER_AUTH));
        ret = flb_http_bearer_auth(c, token);
        if (ret != 0) {
            return ret;
        }

        ret = flb_http_do(c, bytes);
    }

    return ret;
#endif
}

/*
 * flb_http_client_proxy_connect opens a tunnel to a proxy server via
 * http `CONNECT` method. This is needed for https traffic through a
 * http proxy.
 * More: https://developer.mozilla.org/en-US/docs/Web/HTTP/Methods/CONNECT
 */
int flb_http_client_proxy_connect(struct flb_connection *u_conn)
{
    struct flb_upstream *u = u_conn->upstream;
    struct flb_http_client *c;
    size_t b_sent;
    int ret = -1;

    /* Don't pass proxy when using FLB_HTTP_CONNECT */
    flb_debug("[upstream] establishing http tunneling to proxy: host %s port %d", u->tcp_host, u->tcp_port);
    c = flb_http_client(u_conn, FLB_HTTP_CONNECT, "", NULL,
                        0, u->proxied_host, u->proxied_port, NULL, 0);

    /* Setup proxy's username and password */
    if (u->proxy_username && u->proxy_password) {
        flb_debug("[upstream] proxy uses username %s password %s", u->proxy_username, u->proxy_password);
        flb_http_proxy_auth(c, u->proxy_username, u->proxy_password);
    }

    flb_http_buffer_size(c, 4192);

    flb_http_add_header(c, "User-Agent", 10, "Fluent-Bit", 10);

    /* Send HTTP request */
    ret = flb_http_do(c, &b_sent);

    /* Validate HTTP response */
    if (ret != 0) {
        flb_error("[upstream] error in flb_establish_proxy: %d", ret);
        ret = -1;
    }
    else {
        /* The request was issued successfully, validate the 'error' field */
        flb_debug("[upstream] proxy returned %d", c->resp.status);
        if (c->resp.status == 200) {
            ret = 0;
        }
        else {
            flb_error("flb_establish_proxy error: %s", c->resp.payload);
            ret = -1;
        }
    }

    /* Cleanup */
    flb_http_client_destroy(c);

    return ret;
}

void flb_http_client_destroy(struct flb_http_client *c)
{
    http_client_unbind_connection(c);
    http_headers_destroy(c);
    flb_free(c->resp.data);
    flb_free(c->resp.trailer_buf);
    flb_free(c->header_buf);
    flb_free((void *)c->proxy.host);
    flb_free(c);
}


















#ifndef __EMSCRIPTEN__
static int flb_http_client_session_read(struct flb_http_client_session *session);
static int flb_http_client_session_write(struct flb_http_client_session *session);
#endif










int flb_http_client_ng_init(struct flb_http_client_ng *client,
                            struct flb_upstream_ha *upstream_ha,
                            struct flb_upstream *upstream,
                            int protocol_version,
                            uint64_t flags)
{
    memset(client, 0, sizeof(struct flb_http_client_ng));

    cfl_list_init(&client->sessions);
    flb_lock_init(&client->lock);
#ifdef __EMSCRIPTEN__
    /* Fetch owns protocol negotiation; an explicit HTTP/2 requirement cannot be honored. */
    if (protocol_version != HTTP_PROTOCOL_VERSION_AUTODETECT &&
        protocol_version != HTTP_PROTOCOL_VERSION_11 &&
        protocol_version != HTTP_PROTOCOL_VERSION_10) {
        flb_error("[http_client] browser transport cannot force an HTTP protocol version");
        return -1;
    }
#endif
    client->temporary_buffer = cfl_sds_create_size(HTTP_CLIENT_TEMPORARY_BUFFER_SIZE);

    if (client->temporary_buffer == NULL) {
        return -1;
    }

    client->protocol_version = protocol_version;
    client->max_response_size = FLB_HTTP_CLIENT_NG_RESPONSE_SIZE_MAX;
    client->max_header_size = FLB_HTTP_CLIENT_NG_HEADER_SIZE_MAX;
    client->max_wire_size = FLB_HTTP_CLIENT_NG_WIRE_SIZE_MAX;
    client->max_header_count = FLB_HTTP_CLIENT_NG_HEADER_COUNT_MAX;
    client->response_timeout = FLB_HTTP_CLIENT_NG_RESPONSE_TIMEOUT;
    client->upstream_ha = upstream_ha;
    client->upstream = upstream;
    client->flags = flags;

#ifndef __EMSCRIPTEN__
    if (protocol_version == HTTP_PROTOCOL_VERSION_AUTODETECT) {
        if (upstream->base.tls_context != NULL) {
            flb_tls_set_alpn(upstream->base.tls_context, "h2,http/1.1,http/1.0");
        }
    }
    else if (protocol_version == HTTP_PROTOCOL_VERSION_20) {
        if (upstream->base.tls_context != NULL) {
            flb_tls_set_alpn(upstream->base.tls_context, "h2");
        }
    }
    else if (protocol_version == HTTP_PROTOCOL_VERSION_11) {
        if (upstream->base.tls_context != NULL) {
            flb_tls_set_alpn(upstream->base.tls_context, "http/1.1,http/1.0");
        }
    }
    else if (protocol_version <= HTTP_PROTOCOL_VERSION_10) {
        if (upstream->base.tls_context != NULL) {
            flb_tls_set_alpn(upstream->base.tls_context, "http/1.0");
        }
    }

#endif

    return 0;
}

struct flb_http_client_ng *flb_http_client_ng_create(
                                struct flb_upstream_ha *upstream_ha,
                                struct flb_upstream *upstream,
                                int protocol_version,
                                uint64_t flags)
{
    struct flb_http_client_ng *client;
    int                        result;

    client = flb_calloc(1, sizeof(struct flb_http_client_ng));

    if (client != NULL) {
        result = flb_http_client_ng_init(client,
                                         upstream_ha,
                                         upstream,
                                         protocol_version,
                                         flags);

        client->releasable = FLB_TRUE;

        if (result != 0) {
            flb_http_client_ng_destroy(client);

            client = NULL;
        }
    }

    return client;
}

void flb_http_client_ng_destroy(struct flb_http_client_ng *client)
{
    struct cfl_list                *iterator_backup;
    struct cfl_list                *iterator;
    struct flb_http_client_session *session;

    flb_lock_acquire(&client->lock,
                     FLB_LOCK_INFINITE_RETRY_LIMIT,
                     FLB_LOCK_DEFAULT_RETRY_DELAY);

    if (client->temporary_buffer != NULL) {
        cfl_sds_destroy(client->temporary_buffer);

        client->temporary_buffer = NULL;
    }

    cfl_list_foreach_safe(iterator,
                          iterator_backup,
                          &client->sessions) {
        session = cfl_list_entry(iterator,
                                 struct flb_http_client_session,
                                 _head);

        flb_http_client_session_destroy(session);
    }

    flb_lock_release(&client->lock,
                     FLB_LOCK_INFINITE_RETRY_LIMIT,
                     FLB_LOCK_DEFAULT_RETRY_DELAY);

    flb_lock_destroy(&client->lock);
#ifdef __EMSCRIPTEN__
    if (client->releasable) {
        flb_free(client);
    }
#endif
}

int flb_http_client_session_init(struct flb_http_client_session *session,
                                 struct flb_http_client_ng *client,
                                 int protocol_version,
                                 struct flb_connection  *connection)
{
#ifndef __EMSCRIPTEN__
    int result;
#endif

    memset(session, 0, sizeof(struct flb_http_client_session));

    session->parent = client;
    session->protocol_version = protocol_version;
    session->connection = connection;
    session->stream_sequence_number = 1;

    cfl_list_init(&session->streams);
    cfl_list_init(&session->response_queue);

    cfl_list_entry_init(&session->_head);

#ifdef __EMSCRIPTEN__
    if (protocol_version != HTTP_PROTOCOL_VERSION_AUTODETECT &&
        protocol_version != HTTP_PROTOCOL_VERSION_11 &&
        protocol_version != HTTP_PROTOCOL_VERSION_10) {
        return -1;
    }
#endif
    session->incoming_data = cfl_sds_create_size(1);

    if (session->incoming_data == NULL) {
        return -1;
    }

    session->outgoing_data = cfl_sds_create_size(1);

    if (session->outgoing_data == NULL) {
        return -1;
    }

#ifndef __EMSCRIPTEN__
    if (session->protocol_version == HTTP_PROTOCOL_VERSION_11 ||
        session->protocol_version == HTTP_PROTOCOL_VERSION_10) {
        session->http1.parent = session;

        result = flb_http1_client_session_init(&session->http1);

        if (result != 0) {
            return result;
        }
    }
    else if (session->protocol_version == HTTP_PROTOCOL_VERSION_20) {
        session->http2.parent = session;

        result = flb_http2_client_session_init(&session->http2);

        if (result != 0) {
            return result;
        }
    }
    else {
        return -1;
    }
#else
    /* This is the message model, not the browser's negotiated wire version. */
    session->protocol_version = HTTP_PROTOCOL_VERSION_11;
#endif

    return 0;
}

struct flb_http_client_session *flb_http_client_session_create(struct flb_http_client_ng *client,
                                                               int protocol_version,
                                                               struct flb_connection  *connection)
{
    struct flb_http_client_session *session;
    int                             result;

    session = flb_calloc(1, sizeof(struct flb_http_client_session));

    if (session != NULL) {
        if (client != NULL) {
            flb_lock_acquire(&client->lock,
                            FLB_LOCK_INFINITE_RETRY_LIMIT,
                            FLB_LOCK_DEFAULT_RETRY_DELAY);
        }

        result = flb_http_client_session_init(session,
                                              client,
                                              protocol_version,
                                              connection);

        if (client != NULL) {
            flb_lock_release(&client->lock,
                            FLB_LOCK_INFINITE_RETRY_LIMIT,
                            FLB_LOCK_DEFAULT_RETRY_DELAY);
        }

        session->releasable = FLB_TRUE;

        if (result != 0) {
            /* Ownership of the connection transfers only on success. */
            session->connection = NULL;
            flb_http_client_session_destroy(session);

            session = NULL;
        }
#ifdef __EMSCRIPTEN__
        else if (client != NULL) {
            cfl_list_add(&session->_head, &client->sessions);
        }
#endif
    }

    return session;
}

struct flb_http_client_session *flb_http_client_session_begin(struct flb_http_client_ng *client)
{
    int                             protocol_version;
    struct flb_upstream_node       *upstream_node;
    struct flb_connection          *connection;
#ifndef __EMSCRIPTEN__
    struct flb_upstream            *upstream;
#endif
    struct flb_http_client_session *session;
#ifndef __EMSCRIPTEN__
    const char                     *alpn;
#endif

    if (client->upstream_ha != NULL) {
        upstream_node = flb_upstream_ha_node_get(client->upstream_ha);

        if (upstream_node == NULL) {
            return NULL;
        }

#ifndef __EMSCRIPTEN__
        upstream = upstream_node->u;
#endif

        connection = flb_upstream_conn_get(upstream_node->u);
    }
    else {
        upstream_node = NULL;

#ifndef __EMSCRIPTEN__
        upstream = client->upstream;
#endif

        connection = flb_upstream_conn_get(client->upstream);
    }

    if (connection == NULL) {
        return NULL;
    }

    protocol_version = client->protocol_version;

#ifndef __EMSCRIPTEN__
    if (protocol_version == HTTP_PROTOCOL_VERSION_AUTODETECT) {
        if (connection->tls_session != NULL) {
            alpn = flb_tls_session_get_alpn(connection->tls_session);

            if (alpn != NULL) {
                if (strcasecmp(alpn, "h2") == 0) {
                    protocol_version = HTTP_PROTOCOL_VERSION_20;
                }
                else if (strcasecmp(alpn, "http/1.1") == 0) {
                    protocol_version = HTTP_PROTOCOL_VERSION_11;
                }
                else if (strcasecmp(alpn, "http/1.0") == 0) {
                    protocol_version = HTTP_PROTOCOL_VERSION_10;
                }
            }
        }
    }

    if (protocol_version == HTTP_PROTOCOL_VERSION_AUTODETECT) {
        protocol_version = HTTP_PROTOCOL_VERSION_11;
    }

    if (protocol_version == HTTP_PROTOCOL_VERSION_20) {
        flb_stream_disable_keepalive(&upstream->base);
        flb_upstream_conn_recycle(connection, FLB_FALSE);
    }
#endif

    session = flb_http_client_session_create(client, protocol_version, connection);

    if (session == NULL) {
        flb_upstream_conn_release(connection);
        return NULL;
    }

    session->upstream_node = upstream_node;

    return session;
}

void flb_http_client_session_destroy(struct flb_http_client_session *session)
{
    struct cfl_list         *iterator_backup;
    struct cfl_list         *iterator;
    struct flb_http_stream  *stream;

    if (session != NULL) {
        cfl_list_foreach_safe(iterator,
                              iterator_backup,
                              &session->streams) {
            stream = cfl_list_entry(iterator, struct flb_http_stream, _head);

            flb_http_stream_destroy(stream);
        }

        if (session->connection != NULL) {
            if (session->original_net_setup != NULL) {
                session->connection->net = session->original_net_setup;
                if (session->connection->fd > 0) {
                    flb_net_socket_set_rcvtimeout(
                        session->connection->fd,
                        session->original_net_setup->io_timeout);
                }
                if (session->original_net_setup->io_timeout > 0) {
                    flb_connection_reset_io_timeout(session->connection);
                }
                else {
                    flb_connection_unset_io_timeout(session->connection);
                }
            }
            flb_upstream_conn_release(session->connection);
        }

        if (!cfl_list_entry_is_orphan(&session->_head)) {
            cfl_list_del(&session->_head);
        }

        if (session->incoming_data != NULL) {
            cfl_sds_destroy(session->incoming_data);
        }

        if (session->outgoing_data != NULL) {
            cfl_sds_destroy(session->outgoing_data);
        }

#ifndef __EMSCRIPTEN__
        flb_http1_client_session_destroy(&session->http1);
        flb_http2_client_session_destroy(&session->http2);
#endif

        if (session->releasable) {
            flb_free(session);
        }
    }
}

struct flb_http_request *flb_http_client_request_begin(struct flb_http_client_session *session)
{
    int                     stream_id;
    struct flb_http_stream *stream;
#ifndef __EMSCRIPTEN__
    int                     result;
#endif

    stream_id = session->stream_sequence_number;
    session->stream_sequence_number += 2;

    stream = flb_http_stream_create(session,
                                    stream_id,
                                    HTTP_STREAM_ROLE_CLIENT,
                                    session);

    if (stream == NULL) {
        return NULL;
    }

    stream->request.protocol_version = session->protocol_version;

#ifndef __EMSCRIPTEN__
    if (stream->request.protocol_version == HTTP_PROTOCOL_VERSION_20) {
        result = flb_http2_request_begin(&stream->request);
    }
    else if (stream->request.protocol_version == HTTP_PROTOCOL_VERSION_11 ||
             stream->request.protocol_version == HTTP_PROTOCOL_VERSION_10) {
        result = flb_http1_request_begin(&stream->request);
    }
    else {
        result = -1;
    }

    if (result != 0) {
        flb_http_stream_destroy(stream);

        return NULL;
    }
#endif

    cfl_list_add(&stream->_head, &session->streams);

    return &stream->request;
}

#ifndef __EMSCRIPTEN__
static int flb_http_client_session_arm_timeout(struct flb_http_client_session *session)
{
    struct flb_connection *connection;
    time_t                 elapsed;
    time_t                 now;
    int                    timeout;

    connection = session->connection;
    now = time(NULL);

    if (session->response_start == 0) {
        session->response_start = now;
        session->original_net_setup = connection->net;
        if (session->original_net_setup == NULL) {
            return -1;
        }

        session->request_net_setup = *session->original_net_setup;
        connection->net = &session->request_net_setup;
    }

    elapsed = now - session->response_start;
    if (elapsed >= session->parent->response_timeout) {
        flb_upstream_conn_recycle(connection, FLB_FALSE);
        return -1;
    }

    if (elapsed < 0) {
        elapsed = 0;
    }

    timeout = session->parent->response_timeout - (int) elapsed;
    if (session->original_net_setup->io_timeout > 0 &&
        session->original_net_setup->io_timeout < timeout) {
        timeout = session->original_net_setup->io_timeout;
    }

    session->request_net_setup.io_timeout = timeout;
    if (connection->fd > 0) {
        flb_net_socket_set_rcvtimeout(connection->fd, timeout);
    }

    /* Async reads and writes use this timestamp while their coroutine yields. */
    flb_connection_reset_io_timeout(connection);

    return 0;
}

static int flb_http_client_session_deadline_reached(struct flb_http_client_session *session)
{
    if (time(NULL) - session->response_start >= session->parent->response_timeout) {
        flb_upstream_conn_recycle(session->connection, FLB_FALSE);
        return FLB_TRUE;
    }

    return FLB_FALSE;
}
#endif

struct flb_http_response *flb_http_client_request_execute_step(
                            struct flb_http_request *request)
{
#ifdef __EMSCRIPTEN__
    return flb_wasm_http_request_execute(request);
#else
    struct flb_http_response       *response;
    struct flb_http_client_session *session;
    int                             result;

    session = (struct flb_http_client_session *) request->stream->parent;
    response = &request->stream->response;

    /* We allow this to enable request mocking, there is no
     * other legitimate use for it.
     */
    if (session->connection == NULL) {
        return response;
    }

    if (session->outgoing_data != NULL &&
        cfl_sds_len(session->outgoing_data) > 0)
    {
        result = flb_http_client_session_write(session);

        if (result != 0) {
            return NULL;
        }

        result = flb_http_client_session_read(session);

        if (result != 0) {
            return NULL;
        }
    }

    if (request->stream->status == HTTP_STREAM_STATUS_SENDING_HEADERS) {
        result = flb_http_request_commit(request);

        if (result != 0) {
            return NULL;
        }

        result = flb_http_client_session_write(session);

        if (result != 0) {
            return NULL;
        }

        request->stream->status = HTTP_STREAM_STATUS_RECEIVING_HEADERS;
    }
    else if (request->stream->status == HTTP_STREAM_STATUS_RECEIVING_HEADERS ||
             request->stream->status == HTTP_STREAM_STATUS_RECEIVING_DATA ) {
        result = flb_http_client_session_read(session);

        if (result != 0) {
            return NULL;
        }

        if (session->outgoing_data != NULL &&
            cfl_sds_len(session->outgoing_data) > 0)
        {
            result = flb_http_client_session_write(session);

            if (result != 0) {
                return NULL;
            }
        }
    }

    if (request->stream->status != HTTP_STREAM_STATUS_RECEIVING_HEADERS &&
        request->stream->status != HTTP_STREAM_STATUS_RECEIVING_DATA &&
        request->stream->status != HTTP_STREAM_STATUS_CLOSED &&
        request->stream->status != HTTP_STREAM_STATUS_READY ) {
        return NULL;
    }

    return response;
#endif
}

struct flb_http_response *flb_http_client_request_execute(struct flb_http_request *request)
{
    struct flb_http_response *response;

    do {
        response = flb_http_client_request_execute_step(request);
    } while (response != NULL &&
             request->stream->status != HTTP_STREAM_STATUS_READY &&
             request->stream->status != HTTP_STREAM_STATUS_CLOSED);

    return response;
}

#ifndef __EMSCRIPTEN__
static int flb_http_client_session_read(struct flb_http_client_session *session)
{
    ssize_t result;

    if (flb_http_client_session_arm_timeout(session) != 0) {
        return -1;
    }

    result = flb_io_net_read(session->connection,
                             (void *) session->parent->temporary_buffer,
                             cfl_sds_avail(session->parent->temporary_buffer));

    if (result <= 0) {
        return -1;
    }

    if (flb_http_client_session_deadline_reached(session)) {
        return -1;
    }

    result = (ssize_t) flb_http_client_session_ingest(
                            session,
                            (unsigned char *) session->parent->temporary_buffer,
                            result);

    if (result < 0) {
        flb_upstream_conn_recycle(session->connection, FLB_FALSE);
        return -2;
    }

    return 0;
}
#endif


void flb_http_client_request_destroy(struct flb_http_request *request,
                                     int destroy_session)
{
    if (destroy_session == FLB_TRUE) {
        flb_http_client_session_destroy((struct flb_http_client_session *)
                                         request->stream->parent);
    }
    else {
#ifdef __EMSCRIPTEN__
        flb_http_stream_destroy(request->stream);
#else
        flb_http_request_destroy(request);
#endif
    }
}


#ifndef __EMSCRIPTEN__
static int flb_http_client_session_write(struct flb_http_client_session *session)
{
    size_t data_length;
    size_t data_sent;
    int    result;

    if (session == NULL) {
        return -1;
    }

    if (session->outgoing_data == NULL) {
        return 0;
    }

    data_length = cfl_sds_len(session->outgoing_data);

    if (data_length > 0) {
        if (flb_http_client_session_arm_timeout(session) != 0) {
            return -2;
        }

        result = flb_io_net_write(session->connection,
                                  (void *) session->outgoing_data,
                                  data_length,
                                  &data_sent);

        if (result == -1) {
            return -2;
        }

        if (flb_http_client_session_deadline_reached(session)) {
            return -2;
        }


        if (data_sent < data_length) {
            memmove(session->outgoing_data,
                    &session->outgoing_data[data_sent],
                    data_length - data_sent);

            cfl_sds_set_len(session->outgoing_data,
                            data_length - data_sent);
        }
        else {
            cfl_sds_set_len(session->outgoing_data, 0);
        }
    }

    return 0;
}
#endif

int flb_http_client_session_ingest(struct flb_http_client_session *session,
                                   unsigned char *buffer,
                                   size_t length)
{
#ifndef __EMSCRIPTEN__
    struct cfl_list        *iterator;
    struct flb_http_stream *stream;

    /* This independent budget includes chunk and HTTP/2 frame overhead. */
    if (session->received_bytes > session->parent->max_wire_size ||
        length > session->parent->max_wire_size - session->received_bytes) {
        session->response_limit_exceeded = FLB_TRUE;
        cfl_list_foreach(iterator, &session->streams) {
            stream = cfl_list_entry(iterator, struct flb_http_stream, _head);
            stream->status = HTTP_STREAM_STATUS_ERROR;
        }

        if (session->connection != NULL) {
            flb_upstream_conn_recycle(session->connection, FLB_FALSE);
        }
        return -1;
    }

    session->received_bytes += length;

    if (session->protocol_version == HTTP_PROTOCOL_VERSION_11 ||
        session->protocol_version == HTTP_PROTOCOL_VERSION_10) {
        return flb_http1_client_session_ingest(&session->http1,
                                               buffer,
                                               length);
    }
    else if (session->protocol_version == HTTP_PROTOCOL_VERSION_20) {
        return flb_http2_client_session_ingest(&session->http2,
                                               buffer,
                                               length);
    }
#endif

    return -20;
}

static int flb_http_encode_basic_auth_value(cfl_sds_t *output_buffer,
                                            char *username,
                                            char *password)
{
    size_t    encoded_value_length;
    cfl_sds_t encoded_value;
    cfl_sds_t sds_result;
    cfl_sds_t raw_value;
    int       result;

    *output_buffer = NULL;

    raw_value = cfl_sds_create_size(strlen(username) +
                                    strlen(password) + 2);

    if (raw_value == NULL) {
        return -1;
    }

    sds_result = cfl_sds_printf(&raw_value,
                                "%s:%s",
                                username,
                                password);

    if (sds_result == NULL) {
        cfl_sds_destroy(raw_value);

        return -1;
    }

    encoded_value = cfl_sds_create_size(cfl_sds_len(raw_value) * 2 + 1);

    if (encoded_value == NULL) {
        cfl_sds_destroy(raw_value);

        return -1;
    }

    result = flb_base64_encode((unsigned char *) encoded_value,
                                cfl_sds_alloc(encoded_value),
                                &encoded_value_length,
                                (unsigned char *) raw_value,
                                cfl_sds_len(raw_value));

    if (result == 0) {
        *output_buffer = cfl_sds_create_size(cfl_sds_len(encoded_value) + 6);

        if (*output_buffer != NULL) {
            sds_result = cfl_sds_printf(output_buffer, "Basic %s", encoded_value);

            if (sds_result != NULL) {
                *output_buffer = sds_result;
            }
            else {
                cfl_sds_destroy(*output_buffer);
                *output_buffer = NULL;

                result = -1;
            }
        }
        else {
            result = -1;
        }
    }
    else {
        result = -1;
    }

    cfl_sds_destroy(encoded_value);
    cfl_sds_destroy(raw_value);

    return result;
}

static int flb_http_encode_bearer_auth_value(cfl_sds_t *output_buffer,
                                             char *token)
{
    cfl_sds_t sds_result;

    *output_buffer = NULL;

    *output_buffer = cfl_sds_create_size(strlen(token) + 9);

    if (*output_buffer == NULL) {
        return -1;
    }

    sds_result = cfl_sds_printf(output_buffer,
                                "Bearer %s",
                                token);

    if (sds_result == NULL) {
        cfl_sds_destroy(*output_buffer);
        *output_buffer = NULL;

        return -1;
    }

    *output_buffer = sds_result;

    return 0;
}


int flb_http_request_set_authorization(struct flb_http_request *request,
                                       int type, ...)
{
    cfl_sds_t   header_value;
    const char *header_name;
    va_list     arguments;
    char       *username;
    char       *password;
    int         result;
    char       *token;

    va_start(arguments, type);

    if (type == HTTP_WWW_AUTHORIZATION_SCHEME_BASIC) {
        header_name = "authorization";

        username = va_arg(arguments, char *);
        password = va_arg(arguments, char *);

        result = flb_http_encode_basic_auth_value(&header_value,
                                                  username,
                                                  password);

        if (result != 0) {
            va_end(arguments);

            return -1;
        }
    }
    else if (type == HTTP_WWW_AUTHORIZATION_SCHEME_BEARER) {
        header_name = "authorization";

        token = va_arg(arguments, char *);

        result = flb_http_encode_bearer_auth_value(&header_value,
                                                   token);

        if (result != 0) {
            va_end(arguments);

            return -1;
        }
    }
    else if (type == HTTP_PROXY_AUTHORIZATION_SCHEME_BASIC) {
        header_name = "proxy-authorization";

        username = va_arg(arguments, char *);
        password = va_arg(arguments, char *);

        result = flb_http_encode_basic_auth_value(&header_value,
                                                  username,
                                                  password);

        if (result != 0) {
            va_end(arguments);

            return -1;
        }
    }
    else if (type == HTTP_PROXY_AUTHORIZATION_SCHEME_BEARER) {
        header_name = "proxy-authorization";

        token = va_arg(arguments, char *);

        result = flb_http_encode_bearer_auth_value(&header_value,
                                                   token);

        if (result != 0) {
            va_end(arguments);

            return -1;
        }
    }
    else {
        va_end(arguments);

        return -1;
    }

    va_end(arguments);

    result = flb_http_request_set_header(request,
                                         (char *) header_name, 0,
                                         (char *) header_value, 0);

    cfl_sds_destroy(header_value);

    if (result != 0) {
        result = -1;
    }

    return result;
}




int flb_http_request_set_parameters_internal(
    struct flb_http_request *request,
    va_list arguments)
{
    char                           *compression_algorithm;
    struct flb_config_map_val      *config_map_list_entry;
    int                             failure_detected;
    size_t                          header_data_type;
    char                           *content_type;
    char                           *bearer_token;
    struct flb_aws_provider        *aws_provider;
    struct flb_slist_entry         *header_value;
    char                          **header_array;
    char                           *aws_service;
    struct mk_list                 *header_list;
    struct flb_slist_entry         *header_name;
    char                           *aws_region;
    size_t                          value_type;
    char                           *user_agent;
    struct mk_list                 *iterator;
    size_t                          body_len;
    char                           *username;
    char                           *password;
    int                             result;
    size_t                          index;
    size_t                          method;
    char                           *host;
    unsigned char                  *body;
    char                           *uri;
    char                           *url;

    failure_detected = FLB_FALSE;

    do {
        value_type = va_arg(arguments, size_t);

        if (value_type == FLB_HTTP_CLIENT_ARGUMENT_TYPE_METHOD) {
            method = va_arg(arguments, size_t);

            result = flb_http_request_set_method(request, (int) method);
            if (result != 0) {
                flb_debug("http request method error");

                failure_detected = FLB_TRUE;
            }
        }
        else if (value_type == FLB_HTTP_CLIENT_ARGUMENT_TYPE_HOST) {
            host = va_arg(arguments, char *);

            result = flb_http_request_set_host(request, host);
            if (result != 0) {
                flb_debug("http request host error");

                failure_detected = FLB_TRUE;
            }
        }
        else if (value_type == FLB_HTTP_CLIENT_ARGUMENT_TYPE_URL) {
            url = va_arg(arguments, char *);

            result = flb_http_request_set_url(request, url);
            if (result != 0) {
                flb_debug("http request URL error");

                failure_detected = FLB_TRUE;
            }
        }
        else if (value_type == FLB_HTTP_CLIENT_ARGUMENT_TYPE_URI) {
            uri = va_arg(arguments, char *);

            result = flb_http_request_set_uri(request, uri);
            if (result != 0) {
                flb_debug("http request URI error");

                failure_detected = FLB_TRUE;
            }
        }
        else if (value_type == FLB_HTTP_CLIENT_ARGUMENT_TYPE_USER_AGENT) {
            user_agent = va_arg(arguments, char *);

            result = flb_http_request_set_user_agent(request, user_agent);
            if (result != 0) {
                flb_debug("http request user agent error");

                failure_detected = FLB_TRUE;
            }
        }
        else if (value_type == FLB_HTTP_CLIENT_ARGUMENT_TYPE_CONTENT_TYPE) {
            content_type = va_arg(arguments, char *);

            result = flb_http_request_set_content_type(request, content_type);

            if (result != 0) {
                flb_debug("http request : error setting content type");

                failure_detected = FLB_TRUE;
            }
        }
        else if (value_type == FLB_HTTP_CLIENT_ARGUMENT_TYPE_BODY) {
            body = va_arg(arguments, unsigned char *);
            body_len = va_arg(arguments, size_t);
            compression_algorithm = va_arg(arguments, char *);

            result = flb_http_request_set_body(request,
                                               body,
                                               body_len,
                                               compression_algorithm);

            if (result != 0) {
                flb_debug("http request body error");

                failure_detected = FLB_TRUE;
            }
        }
        else if (value_type == FLB_HTTP_CLIENT_ARGUMENT_TYPE_HEADERS) {
            header_data_type = va_arg(arguments, size_t);

            if (header_data_type == FLB_HTTP_CLIENT_HEADER_ARRAY) {
                header_array = va_arg(arguments, char **);
                if (header_array != NULL) {
                    for (index = 0 ;
                        header_array[index+0] != NULL &&
                        header_array[index+1] != NULL;
                        index += 2) {
                        result = flb_http_request_set_header(request,
                                                             header_array[index+0], 0,
                                                             header_array[index+1], 0);

                        if (result != 0) {
                            flb_debug("http request header addition error");

                            failure_detected = FLB_TRUE;

                            break;
                        }
                    }
                }
            }
            else if (header_data_type == FLB_HTTP_CLIENT_HEADER_CONFIG_MAP_LIST) {
                header_list = va_arg(arguments, struct mk_list *);

                flb_config_map_foreach(iterator, config_map_list_entry, header_list) {
                    header_name = mk_list_entry_first(config_map_list_entry->val.list,
                                                      struct flb_slist_entry,
                                                      _head);

                    header_value = mk_list_entry_last(config_map_list_entry->val.list,
                                                      struct flb_slist_entry,
                                                      _head);

                    result = flb_http_request_set_header(request,
                                                         header_name->str, 0,
                                                         header_value->str, 0);

                    if (result != 0) {
                        flb_debug("http request header addition error");

                        failure_detected = FLB_TRUE;

                        break;
                    }
                }
            }
            else {
                failure_detected = FLB_TRUE;
            }
        }
        else if (value_type == FLB_HTTP_CLIENT_ARGUMENT_TYPE_AUTH_BASIC) {
            username = va_arg(arguments, char *);
            password = va_arg(arguments, char *);

            result = flb_http_request_set_authorization(
                        request,
                        HTTP_WWW_AUTHORIZATION_SCHEME_BASIC,
                        username,
                        password);

            if (result != 0) {
                flb_debug("http request basic authorization error");

                failure_detected = FLB_TRUE;
            }
        }
        else if (value_type == FLB_HTTP_CLIENT_ARGUMENT_TYPE_AUTH_BEARER_TOKEN) {
            bearer_token = va_arg(arguments, char *);

            result = flb_http_request_set_authorization(
                        request,
                        HTTP_WWW_AUTHORIZATION_SCHEME_BEARER,
                        bearer_token);

            if (result != 0) {
                flb_debug("http request bearer authorization error");

                failure_detected = FLB_TRUE;
            }
        }
        else if (value_type == FLB_HTTP_CLIENT_ARGUMENT_TYPE_AUTH_SIGNV4) {
            aws_region = va_arg(arguments, char *);
            aws_service = va_arg(arguments, char *);
            aws_provider = va_arg(arguments, struct flb_aws_provider *);

            result = flb_http_request_perform_signv4_signature(request,
                                                               aws_region,
                                                               aws_service,
                                                               aws_provider);

            if (result != 0) {
                flb_debug("http request signv4 authorization error");

                failure_detected = FLB_TRUE;
            }
        }
    } while (!failure_detected &&
             value_type != FLB_HTTP_CLIENT_ARGUMENT_TYPE_TERMINATOR);

    if (failure_detected) {
        return -1;
    }

    return 0;
}

int flb_http_request_set_parameters_unsafe(
    struct flb_http_request *request,
    ...)
{
    va_list arguments;
    int     result;

    va_start(arguments, request);

    result = flb_http_request_set_parameters_internal(request, arguments);

    va_end(arguments);

    return result;
}

struct flb_http_request *flb_http_client_request_builder_unsafe(
    struct flb_http_client_ng *client,
    ...)
{
    va_list                         arguments;
    struct flb_http_request        *request;
    struct flb_http_client_session *session;
    int                             result;

    session = flb_http_client_session_begin(client);

    if (session == NULL) {
        flb_debug("http session creation error");

        return NULL;
    }

    request = flb_http_client_request_begin(session);

    if (request == NULL) {
        flb_debug("http request creation error");

        flb_http_client_session_destroy(session);

        return NULL;
    }

    flb_http_request_set_port(request, session->connection->upstream->tcp_port);

    va_start(arguments, client);

    result = flb_http_request_set_parameters_internal(request, arguments);

    va_end(arguments);

    if (result != 0) {
        flb_http_client_session_destroy(session);

        /*
         * The request instance is recursively disposed of
         */
        request = NULL;
    }

    return request;
}
