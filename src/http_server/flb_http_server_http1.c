/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2015-2022 The Fluent Bit Authors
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

#include <fluent-bit/http_server/flb_http_server.h>
#include <string.h>

/* PRIVATE */

static void dummy_mk_http_session_init(struct mk_http_session *session,
                                       struct mk_server *server)
{
    session->_sched_init = MK_TRUE;
    session->pipelined   = MK_FALSE;
    session->counter_connections = 0;
    session->close_now = MK_FALSE;
    session->status = MK_REQUEST_STATUS_INCOMPLETE;
    session->server = server;
    session->socket = -1;

    /* creation time in unix time */
    session->init_time = time(NULL);

    session->channel = mk_channel_new(MK_CHANNEL_SOCKET, -1);
    session->channel->io = session->server->network;

    /* Init session request list */
    mk_list_init(&session->request_list);

    /* Initialize the parser */
    mk_http_parser_init(&session->parser);
}

static void dummy_mk_http_request_init(struct mk_http_session *session,
                                       struct mk_http_request *request)
{
    if (request->stream.channel != NULL) {
        mk_stream_release(&request->stream);
    }

    memset(request, 0, sizeof(struct mk_http_request));

    mk_http_request_init(session, request, session->server);
}

/* Monkey exports this iterator but only declares its copying wrapper in
 * mk_http_parser.h. The wrapper uses memcpy, which cannot compact in place. */
int mk_http_parser_read_chunked_content(struct mk_http_parser *parser,
                                        char *buffer, size_t length,
                                        int (*callback)(char *, size_t, char *, size_t, size_t *),
                                        char *output, size_t capacity, size_t *written);

static int http1_move_chunk(char *chunk, size_t length, char *output,
                            size_t capacity, size_t *written)
{
    if (length > capacity - *written) {
        return -1;
    }

    memmove(output + *written, chunk, length);
    *written += length;
    return 0;
}

/* Discard a consumed prefix and any extra CRLFs before the next request.
 * Retain at most the initial allocation or the actual pipelined suffix. */
static int http1_consume(struct flb_http1_server_session *session, size_t offset)
{
    cfl_sds_t buffer;
    cfl_sds_t next;
    size_t length;
    size_t remaining;
    size_t capacity;
    int transferred;

    buffer = session->parent->incoming_data;
    length = cfl_sds_len(buffer);
    if (offset > length) {
        return -1;
    }

    while (offset + 1 < length && buffer[offset] == '\r' && buffer[offset + 1] == '\n') {
        offset += 2;
    }

    if (offset == 0) {
        return 0;
    }

    remaining = length - offset;
    capacity = remaining > HTTP_SERVER_INITIAL_BUFFER_SIZE ?
               remaining : HTTP_SERVER_INITIAL_BUFFER_SIZE;
    transferred = session->stream.request.body == buffer;
    next = buffer;

    if (transferred || cfl_sds_alloc(buffer) > capacity) {
        next = cfl_sds_create_size(capacity);
        if (next == NULL) {
            return -1;
        }
    }

    if (remaining > 0) {
        memmove(next, buffer + offset, remaining);
    }
    cfl_sds_set_len(next, remaining);
    session->parent->incoming_data = next;

    if (next != buffer && !transferred) {
        cfl_sds_destroy(buffer);
    }

    return 0;
}

static int http1_session_process_headers(struct flb_http1_server_session *session)
{
    struct mk_list         *iterator;
    struct mk_http_header  *header;
    int                     result;

    result = flb_http_request_init(&session->stream.request);

    if (result != 0) {
        return -1;
    }

    session->stream.request.stream = &session->stream;

    if (session->inner_request.uri_processed.data != NULL) {
        session->stream.request.path = \
            cfl_sds_create_len(session->inner_request.uri_processed.data,
                               session->inner_request.uri_processed.len);
    }
    else {
        session->stream.request.path = \
            cfl_sds_create_len(session->inner_request.uri.data,
                               session->inner_request.uri.len);
    }

    if (session->stream.request.path == NULL) {
        return -1;
    }

    if (session->inner_request.query_string.len > 0) {
        session->stream.request.query_string =
            cfl_sds_create_len(session->inner_request.query_string.data,
                               session->inner_request.query_string.len);
        if (session->stream.request.query_string == NULL) {
            return -1;
        }
    }

    result = flb_http_request_normalize(&session->stream.request);
    if (result != 0) {
        return -1;
    }

    switch (session->inner_request.protocol) {
        case MK_HTTP_PROTOCOL_09:
            session->stream.request.protocol_version = HTTP_PROTOCOL_VERSION_09;
            break;
        case MK_HTTP_PROTOCOL_10:
            session->stream.request.protocol_version = HTTP_PROTOCOL_VERSION_10;
            break;
        case MK_HTTP_PROTOCOL_11:
            session->stream.request.protocol_version = HTTP_PROTOCOL_VERSION_11;
            break;
        default:
            session->stream.request.protocol_version = HTTP_PROTOCOL_VERSION_10;
    }

    switch (session->inner_request.method) {
        case MK_METHOD_GET:
            session->stream.request.method = HTTP_METHOD_GET;
            break;
        case MK_METHOD_POST:
            session->stream.request.method = HTTP_METHOD_POST;
            break;
        case MK_METHOD_HEAD:
            session->stream.request.method = HTTP_METHOD_HEAD;
            break;
        case MK_METHOD_PUT:
            session->stream.request.method = HTTP_METHOD_PUT;
            break;
        case MK_METHOD_DELETE:
            session->stream.request.method = HTTP_METHOD_DELETE;
            break;
        case MK_METHOD_OPTIONS:
            session->stream.request.method = HTTP_METHOD_OPTIONS;
            break;
        default:
            session->stream.request.method = HTTP_METHOD_UNKNOWN;
            break;
    }

    if (session->inner_parser.header_content_length > 0) {
        session->stream.request.content_length = session->inner_parser.header_content_length;
    }

    mk_list_foreach(iterator,
                    &session->inner_parser.header_list) {
        header = mk_list_entry(iterator, struct mk_http_header, _head);

        /* An empty first forwarded field must not promote the next address. */
        if (header->key.data != NULL && header->key.len > 0 && header->val.data != NULL &&
            (header->val.len > 0 ||
             flb_http_server_keep_first_xff(session->parent, header->key.data, header->key.len))) {

            if (flb_http_server_strncasecmp(
                    (const uint8_t *) header->key.data,
                    header->key.len,
                    "host", 0) == 0) {
                session->stream.request.host = \
                    cfl_sds_create_len((const char *) header->val.data,
                                       header->val.len);

                if (session->stream.request.host == NULL) {
                    return -1;
                }
            }
            else if (flb_http_server_strncasecmp(
                        (const uint8_t *) header->key.data,
                        header->key.len,
                        "content-type", 0) == 0) {
                session->stream.request.content_type = \
                    cfl_sds_create_len((const char *) header->val.data,
                                       header->val.len);

                if (session->stream.request.content_type == NULL) {
                    return -1;
                }
            }

            result = flb_http_server_set_request_header(&session->stream.request,
                                                        header->key.data, header->key.len,
                                                        header->val.len == 0 ? "" : header->val.data,
                                                        header->val.len);

            if (result != 0) {
                return -1;
            }
        }
    }

    if (session->stream.request.host == NULL) {
        session->stream.request.host = cfl_sds_create("");

        if (session->stream.request.host == NULL) {
            return -1;
        }
    }

    if (flb_http1_response_begin(session, &session->stream) == NULL) {
        return -1;
    }

    session->response_complete = FLB_FALSE;
    if (session->parent->parent->authorization_callback != NULL &&
        flb_http_server_authorize(session->parent, &session->stream) != 0) {
        /* Some plugins also answer bodyless health checks in this callback. */
        session->response_complete = FLB_TRUE;
        if (cfl_sds_len(session->parent->outgoing_data) == 0) {
            return -1;
        }
    }

    return 0;
}

static int http1_session_process_body(struct flb_http1_server_session *session)
{
    cfl_sds_t buffer;
    cfl_sds_t body;
    size_t request_length;
    size_t body_length;
    size_t written;
    int chunked;
    int result;

    buffer = session->parent->incoming_data;
    chunked = mk_http_parser_is_content_chunked(&session->inner_parser);
    if (!chunked && session->inner_parser.header_content_length <= 0) {
        return http1_consume(session, session->header_scan_offset);
    }

    request_length = mk_http_parser_request_size(&session->inner_parser, buffer,
                                                  cfl_sds_len(buffer));
    body_length = mk_http_parser_content_length(&session->inner_parser);
    if (request_length > cfl_sds_len(buffer) || request_length < session->header_scan_offset ||
        body_length == 0 || body_length > request_length - session->header_scan_offset) {
        return -1;
    }

    /* Transfer large bodies to the request. The output cursor always trails
     * the input cursor, so compaction cannot overwrite subsequent chunks. */
    if (body_length > HTTP_SERVER_INITIAL_BUFFER_SIZE) {
        body = buffer;
    }
    else {
        body = cfl_sds_create_size(body_length);
        if (body == NULL) {
            return -1;
        }
    }

    if (chunked) {
        written = 0;
        result = mk_http_parser_read_chunked_content(&session->inner_parser, buffer,
                                                     cfl_sds_len(buffer), http1_move_chunk,
                                                     body, body_length, &written);
        if (result != MK_HTTP_PARSER_OK || written != body_length) {
            if (body != buffer) {
                cfl_sds_destroy(body);
            }
            return -1;
        }
    }
    else {
        memmove(body, session->inner_request.data.data, body_length);
    }

    session->stream.request.body = body;
    if (http1_consume(session, request_length) != 0) {
        if (body == buffer) {
            session->stream.request.body = NULL;
        }
        return -1;
    }

    cfl_sds_set_len(body, body_length);
    return 0;
}

static void http1_queue_request(struct flb_http1_server_session *session)
{
    session->stream.status = HTTP_STREAM_STATUS_READY;

    if (!cfl_list_entry_is_orphan(&session->stream.request._head)) {
        cfl_list_del(&session->stream.request._head);
    }

    cfl_list_add(&session->stream.request._head,
                 &session->parent->request_queue);
}

/* RESPONSE */

struct flb_http_response *flb_http1_response_begin(
                                struct flb_http1_server_session *session,
                                struct flb_http_stream *stream)
{
    int result;

    result = flb_http_response_init(&stream->response);

    if (result != 0) {
        return NULL;
    }

    stream->response.stream = stream;

    return &stream->response;
}

int flb_http1_response_commit(struct flb_http_response *response)
{
    struct mk_list                  *header_iterator;
    cfl_sds_t                        response_buffer;
    struct flb_http_server_session  *parent_session;
    struct flb_hash_table_entry     *header_entry;
    cfl_sds_t                        sds_result;
    struct flb_http1_server_session *session;
    struct flb_http_stream          *stream;
    char                            *header_value;

    parent_session = (struct flb_http_server_session *) response->stream->parent;

    if (parent_session == NULL) {
        return -1;
    }

    session = &parent_session->http1;

    if (session == NULL) {
        return -1;
    }

    stream  = (struct flb_http_stream *) response->stream;

    if (stream == NULL) {
        return -2;
    }

    /* An early reply must never turn an unread body into another request. */
    if (session->headers_complete &&
        (session->inner_parser.level == REQ_LEVEL_BODY || response->status >= 400)) {
        session->close_after_response = FLB_TRUE;
        if (flb_http_response_set_header(response, "connection", 0, "close", 0) != 0) {
            return -1;
        }
    }

    response_buffer = cfl_sds_create_size(128);

    if (response_buffer == NULL) {
        return -3;
    }

    if (response->message != NULL) {
        sds_result = cfl_sds_printf(&response_buffer, "HTTP/1.1 %d %s\r\n", response->status, response->message);
    }
    else {
        sds_result = cfl_sds_printf(&response_buffer, "HTTP/1.1 %d\r\n", response->status);
    }

    if (sds_result == NULL) {
        cfl_sds_destroy(response_buffer);

        return -4;
    }

    header_value = flb_http_response_get_header(response, "server");
    if (header_value != NULL) {
        sds_result = cfl_sds_printf(&response_buffer,
                                    "server: %s\r\n",
                                    header_value);

        if (sds_result == NULL) {
            cfl_sds_destroy(response_buffer);

            return -5;
        }
    }

    header_value = flb_http_response_get_header(response, "x-http-engine");
    if (header_value != NULL) {
        sds_result = cfl_sds_printf(&response_buffer,
                                    "x-http-engine: %s\r\n",
                                    header_value);

        if (sds_result == NULL) {
            cfl_sds_destroy(response_buffer);

            return -6;
        }
    }

    mk_list_foreach(header_iterator, &response->headers->entries) {
        header_entry = mk_list_entry(header_iterator,
                                     struct flb_hash_table_entry,
                                     _head_parent);

        if (header_entry == NULL) {
            cfl_sds_destroy(response_buffer);

            return -7;
        }

        if ((header_entry->key_len == strlen("server") &&
             strncasecmp((const char *) header_entry->key,
                         "server",
                         header_entry->key_len) == 0) ||
            (header_entry->key_len == strlen("x-http-engine") &&
             strncasecmp((const char *) header_entry->key,
                         "x-http-engine",
                         header_entry->key_len) == 0)) {
            continue;
        }

        sds_result = cfl_sds_printf(&response_buffer,
                                    "%.*s: %.*s\r\n",
                                    (int) header_entry->key_len,
                                    (const char *) header_entry->key,
                                    (int) header_entry->val_size,
                                    (const char *) header_entry->val);

        if (sds_result == NULL) {
            cfl_sds_destroy(response_buffer);

            return -8;
        }
    }

    sds_result = cfl_sds_cat(response_buffer, "\r\n", 2);

    if (sds_result == NULL) {
        cfl_sds_destroy(response_buffer);

        return -9;
    }
    response_buffer = sds_result;

    response_buffer = sds_result;

    if (response->body != NULL && response->stream->request.method != HTTP_METHOD_HEAD) {
        sds_result = cfl_sds_cat(response_buffer,
                                 response->body,
                                 cfl_sds_len(response->body));

        if (sds_result == NULL) {
            cfl_sds_destroy(response_buffer);

            return -10;
        }

        response_buffer = sds_result;
    }

    sds_result = cfl_sds_cat(session->parent->outgoing_data,
                             response_buffer,
                             cfl_sds_len(response_buffer));

    cfl_sds_destroy(response_buffer);

    if (sds_result == NULL) {
        return -11;
    }

    session->parent->outgoing_data = sds_result;

    return 0;
}


int flb_http1_response_set_header(struct flb_http_response *response,
                              char *name, size_t name_length,
                              char *value, size_t value_length)
{
    int result;

    result = flb_hash_table_add(response->headers,
                                (const char *) name, (int) name_length,
                                (void *) value, (ssize_t) value_length);

    if (result < 0) {
        return -1;
    }

    return 0;
}

int flb_http1_response_set_status(struct flb_http_response *response,
                              int status)
{
    return 0;
}

int flb_http1_response_set_body(struct flb_http_response *response,
                            unsigned char *body, size_t body_length)
{
    return 0;
}

/* SESSION */

int flb_http1_server_session_init(struct flb_http1_server_session *session,
                       struct flb_http_server_session *parent)
{
    void *user_data;
    int   result;

    if (parent != NULL && parent->parent != NULL) {
        user_data = parent->parent->user_data;
    }
    else {
        user_data = NULL;
    }

    session->initialized = FLB_TRUE;
    session->header_scan_offset = 0;
    session->request_line_version_offset = 0;
    session->request_line_state = MK_ST_REQ_METHOD;
    session->headers_complete = FLB_FALSE;

    dummy_mk_http_session_init(&session->inner_session, &session->inner_server);

    memset(&session->inner_request, 0, sizeof(struct mk_http_request));
    dummy_mk_http_request_init(&session->inner_session, &session->inner_request);

    mk_http_parser_init(&session->inner_parser);

    result = flb_http_stream_init(&session->stream, parent, 0, HTTP_STREAM_ROLE_SERVER,
                                  user_data);

    if (result != 0) {
        return -1;
    }

    session->parent = parent;

    return 0;
}

void flb_http1_server_session_destroy(struct flb_http1_server_session *session)
{
    if (session->initialized) {
        if (session->inner_session.channel != NULL) {
            mk_channel_release(session->inner_session.channel);

            session->inner_session.channel = NULL;
        }

        flb_http_stream_destroy(&session->stream);

        session->initialized = FLB_FALSE;
    }
}

int flb_http1_server_session_ingest(struct flb_http1_server_session *session,
                                    unsigned char *buffer,
                                    size_t length)
{
    int result;
    int first_parse;
    size_t parse_length;
    size_t available;
    size_t header_limit;
    size_t offset;
    char *data;
    char saved_byte;

    /*
     * Wait for a complete, bounded header block before invoking Monkey. Keep
     * only an offset across reads: incoming_data can move when the SDS grows.
     * Each new byte is examined once, even when CRLFCRLF spans several reads.
     */
    first_parse = !session->headers_complete;
    if (first_parse) {
        if (session->header_scan_offset == 0) {
            /* a new request starts here, empty lines before it are ignored */
            if (http1_consume(session, 0) != 0) {
                return HTTP_SERVER_ALLOCATION_ERROR;
            }

            /* a lone CR can be the first half of an empty line, wait for more */
            if (cfl_sds_len(session->parent->incoming_data) == 1 &&
                session->parent->incoming_data[0] == '\r') {
                return HTTP_SERVER_SUCCESS;
            }
        }

        header_limit = HTTP_SERVER_DEFAULT_HTTP1_MAX_HEADER_SIZE;
        if (session->parent->parent != NULL &&
            session->parent->parent->http1_max_header_size > 0) {
            header_limit = session->parent->parent->http1_max_header_size;
        }

        data = session->parent->incoming_data;
        available = cfl_sds_len(session->parent->incoming_data);

        while (session->header_scan_offset < available &&
               session->header_scan_offset < header_limit) {
            offset = ++session->header_scan_offset;

            /* Preserve early request-line rejection while scanning only new bytes. */
            if (session->request_line_state == MK_ST_REQ_METHOD) {
                if (data[offset - 1] == ' ') {
                    session->request_line_state = MK_ST_REQ_URI;
                }
                else if (data[offset - 1] == '\r' || data[offset - 1] == '\n') {
                    /*
                     * A line break cannot be part of the method. Accepting
                     * it would let an empty line inside the request line
                     * pass as the end of the header block.
                     */
                    session->stream.status = HTTP_STREAM_STATUS_ERROR;
                    return HTTP_SERVER_PROVIDER_ERROR;
                }
                else if (offset > 11) {
                    /* Monkey rejects a non-space method byte at index > 10. */
                    session->stream.status = HTTP_STREAM_STATUS_ERROR;
                    return HTTP_SERVER_PROVIDER_ERROR;
                }
            }
            else if (session->request_line_state == MK_ST_REQ_URI) {
                if (data[offset - 1] == ' ') {
                    session->request_line_state = MK_ST_REQ_PROT_VERSION;
                    session->request_line_version_offset = offset;
                }
                else if (data[offset - 1] == '\r' || data[offset - 1] == '\n') {
                    session->stream.status = HTTP_STREAM_STATUS_ERROR;
                    return HTTP_SERVER_PROVIDER_ERROR;
                }
            }
            else if (session->request_line_state == MK_ST_REQ_PROT_VERSION &&
                     offset - session->request_line_version_offset == 7) {
                /* Reject an invalid protocol as soon as its prefix is available. */
                if (memcmp(data + session->request_line_version_offset, "HTTP/1.", 7) != 0) {
                    session->stream.status = HTTP_STREAM_STATUS_ERROR;
                    return HTTP_SERVER_PROVIDER_ERROR;
                }
                session->request_line_state = MK_ST_FIRST_CONTINUE;
            }

            if (offset >= 4 && memcmp(data + offset - 4, "\r\n\r\n", 4) == 0) {
                session->headers_complete = FLB_TRUE;
                break;
            }
        }

        if (!session->headers_complete) {
            if (session->header_scan_offset == header_limit) {
                session->stream.status = HTTP_STREAM_STATUS_ERROR;
                return HTTP_SERVER_PROVIDER_ERROR;
            }

            return HTTP_SERVER_SUCCESS;
        }
    }

    data = session->parent->incoming_data;
    available = cfl_sds_len(data);
    parse_length = available;
    if (first_parse && session->parent->parent->authorization_callback != NULL) {
        /* Validate framing with the same parser, even for a coalesced body. */
        parse_length = session->header_scan_offset;
    }

    for (;;) {
        /*
         * Monkey uses a NUL-terminated search when no chunk bytes remain.
         * Hide any coalesced body until the header-only parse returns.
         */
        if (parse_length < available) {
            saved_byte = data[parse_length];
            data[parse_length] = '\0';
        }

        result = mk_http_parser(&session->inner_request, &session->inner_parser,
                                data, parse_length, &session->inner_server);

        if (parse_length < available) {
            data[parse_length] = saved_byte;
        }

        if (result != MK_HTTP_PARSER_OK &&
            (result != MK_HTTP_PARSER_PENDING || session->inner_parser.level != REQ_LEVEL_BODY)) {
            goto error;
        }

        /* The copied headers and callback result survive receive SDS moves.
         * No Monkey pointers survive a read, and authorization runs only once. */
        if (first_parse && http1_session_process_headers(session) != 0) {
            goto error;
        }

        if (result == MK_HTTP_PARSER_OK || session->response_complete) {
            if (!session->close_after_response && http1_session_process_body(session) != 0) {
                goto error;
            }

            http1_queue_request(session);
            session->header_scan_offset = 0;
            session->request_line_version_offset = 0;
            session->request_line_state = MK_ST_REQ_METHOD;
            session->headers_complete = FLB_FALSE;
        }

        dummy_mk_http_request_init(&session->inner_session, &session->inner_request);
        mk_http_parser_init(&session->inner_parser);

        if (result == MK_HTTP_PARSER_OK || session->response_complete || parse_length == available) {
            return HTTP_SERVER_SUCCESS;
        }

        /* Authorized body bytes arrived in the same read as the headers. */
        first_parse = FLB_FALSE;
        parse_length = available;
    }

error:
    session->stream.status = HTTP_STREAM_STATUS_ERROR;
    return HTTP_SERVER_PROVIDER_ERROR;
}
