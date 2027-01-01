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

#include <fluent-bit/flb_input_plugin.h>
#include <fluent-bit/flb_error.h>
#include <fluent-bit/flb_hash_table.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_log_event_decoder.h>
#include <fluent-bit/flb_output.h>
#include <fluent-bit/flb_processor.h>
#include <fluent-bit/flb_storage.h>

#include <ctype.h>
#include <limits.h>

#include <fluent-bit/flb_record_accessor.h>
#include <fluent-bit/flb_ra_key.h>

#include <monkey/monkey.h>
#include <monkey/mk_core.h>

#include "http.h"

#define HTTP_CONTENT_JSON       0
#define HTTP_CONTENT_URLENCODED 1

/* Bound each copy while allowing IPv6 zone identifiers and [address]:port. */
#define HTTP_REMOTE_ADDR_MAX_LENGTH 128
#define HTTP_ENRICHED_PAYLOAD_TOO_LARGE -413

static int process_pack_ng(struct flb_http *ctx, flb_sds_t tag, char *buf, size_t size,
                           const msgpack_object_kv *remote_addr,
                           struct flb_log_event_encoder *encoder);

static int content_type_is_json(const char *content_type)
{
    const char *separator;
    size_t media_type_length;

    if (content_type == NULL) {
        return FLB_FALSE;
    }

    separator = strchr(content_type, ';');
    if (separator == NULL) {
        return strcasecmp(content_type, "application/json") == 0;
    }

    media_type_length = separator - content_type;

    while (media_type_length > 0 &&
           isspace((unsigned char) content_type[media_type_length - 1])) {
        media_type_length--;
    }

    if (media_type_length != strlen("application/json")) {
        return FLB_FALSE;
    }

    return strncasecmp(content_type, "application/json", media_type_length) == 0;
}

static int content_type_is_urlencoded(const char *content_type)
{
    const char *separator;
    size_t media_type_length;

    if (content_type == NULL) {
        return FLB_FALSE;
    }

    separator = strchr(content_type, ';');
    if (separator == NULL) {
        return strcasecmp(content_type,
                          "application/x-www-form-urlencoded") == 0;
    }

    media_type_length = separator - content_type;

    while (media_type_length > 0 &&
           isspace((unsigned char) content_type[media_type_length - 1])) {
        media_type_length--;
    }

    if (media_type_length != strlen("application/x-www-form-urlencoded")) {
        return FLB_FALSE;
    }

    return strncasecmp(content_type,
                       "application/x-www-form-urlencoded",
                       media_type_length) == 0;
}

static inline char hex2nibble(char c)
{
    if ((c >= 0x30) && (c <= '9')) {
        return c - 0x30;
    }

    /* 0x30-0x39 are digits, 0x41-0x46 A-F, so there is a gap at 0x40 */
    if ((c >= 'A') && (c <= 'F')) {
        return (c - 'A') + 10;
    }
    if ((c >= 'a') && (c <= 'f')) {
        return (c - 'a') + 10;
    }
    return 0;
}

static int sds_uri_decode(flb_sds_t s)
{
    char buf[1024];
    char *optr;
    char *iptr;


    for (optr = buf, iptr = s; iptr < s + flb_sds_len(s) && optr-buf < sizeof(buf); iptr++) {
        if (*iptr == '%') {
            if (iptr + 2 >= (s + flb_sds_len(s))) {
                return -1;
            }
            if (!isxdigit((unsigned char) *(iptr + 1)) ||
                !isxdigit((unsigned char) *(iptr + 2))) {
                return -1;
            }
            *optr++ = hex2nibble(*(iptr+1)) << 4 | hex2nibble(*(iptr+2));
            iptr+=2;
        }
        else if (*iptr == '+') {
            *optr++ = ' ';
        }
        else {
            *optr++ = *iptr;
        }
    }

    memcpy(s, buf, optr-buf);
    s[optr-buf] = '\0';
    flb_sds_len_set(s, (optr-buf));

    return 0;
}

static void sanitize_tag(flb_sds_t tag)
{
    size_t i;

    if (!tag) {
        return;
    }

    for (i = 0; i < flb_sds_len(tag); i++) {
        if (!isalnum(tag[i]) && tag[i] != '_' && tag[i] != '.') {
            tag[i] = '_';
        }
    }
}

static flb_sds_t get_health_message(void)
{
    char time_str[128];
    flb_sds_t message;
    struct tm tm_time;
    struct flb_time tm;

    flb_time_get(&tm);
    gmtime_r(&tm.tm.tv_sec, &tm_time);

    snprintf(time_str,
             sizeof(time_str),
             "%04d-%02d-%02dT%02d:%02d:%02d.%09ldZ",
             tm_time.tm_year + 1900,
             tm_time.tm_mon + 1,
             tm_time.tm_mday,
             tm_time.tm_hour,
             tm_time.tm_min,
             tm_time.tm_sec,
             tm.tm.tv_nsec);

    message = flb_sds_create_size(256);
    if (message == NULL) {
        return NULL;
    }

    flb_sds_printf(&message,
                   "{\n"
                   "  \"status\": \"ok\",\n"
                   "  \"message\": \"I can only show you the door. You're the one that has to walk through it.\",\n"
                   "  \"timestamp\": \"%s\"\n"
                   "}\n",
                   time_str);

    return message;
}

/* implements functionality to get tag from key in record */
static flb_sds_t tag_key(struct flb_http *ctx, msgpack_object *map)
{
    struct flb_ra_value *ra_val;
    flb_sds_t tag = NULL;

    /* If no record accessor is configured, return NULL */
    if (!ctx->ra_tag_key) {
        return NULL;
    }

    /* Use record accessor to get the value */
    ra_val = flb_ra_get_value_object(ctx->ra_tag_key, *map);
    if (!ra_val) {
        flb_plg_debug(ctx->ins, "Could not find tag_key %s in record", ctx->tag_key);
        return NULL;
    }

    /* Convert the value to string */
    if (ra_val->type == FLB_RA_STRING) {
        tag = flb_sds_create_len(ra_val->o.via.str.ptr, ra_val->o.via.str.size);
        if (tag) {
            sanitize_tag(tag);
        }
    }
    else {
        flb_plg_debug(ctx->ins, "tag_key %s value is not a string", ctx->tag_key);
    }

    /* Clean up the record accessor value */
    flb_ra_key_value_destroy(ra_val);

    return tag;
}

/* Extract the client IP address from the X-Forwarded-For header */
static int get_remote_addr(struct flb_http_request *request, msgpack_object_str *address)
{
    static const char header[] = "x-forwarded-for";
    const char *start;
    size_t length;

    /* The request table is case-insensitive and hashes this short key on the stack. */
    start = flb_hash_table_get_ptr(request->headers, header, sizeof(header) - 1);
    if (!start) {
        return 0;
    }

    length = strcspn(start, ",");
    while (length > 0 && isspace((unsigned char) *start)) {
        start++;
        length--;
    }
    while (length > 0 && isspace((unsigned char) start[length - 1])) {
        length--;
    }

    if (length > HTTP_REMOTE_ADDR_MAX_LENGTH) {
        return -1;
    }
    address->ptr = start;
    address->size = length;
    return 0;
}

/* Extend the unpacked map for the encoder without repacking its values. */
static int set_record_body(struct flb_log_event_encoder *encoder, msgpack_object *record,
                           const msgpack_object_kv *remote_addr)
{
    int ret;
    size_t i;
    size_t count;
    msgpack_object *key;
    msgpack_object_kv *fields;
    msgpack_object body;

    if (!remote_addr || record->type != MSGPACK_OBJECT_MAP) {
        return flb_log_event_encoder_set_body_from_msgpack_object(encoder, record);
    }

    count = record->via.map.size;
    for (i = 0; i < count; i++) {
        key = &record->via.map.ptr[i].key;
        if (key->type == MSGPACK_OBJECT_STR && key->via.str.size == remote_addr->key.via.str.size &&
            memcmp(key->via.str.ptr, remote_addr->key.via.str.ptr, key->via.str.size) == 0) {
            return flb_log_event_encoder_set_body_from_msgpack_object(encoder, record);
        }
    }

    if (count == UINT32_MAX) {
        return -1;
    }

    fields = flb_calloc(count + 1, sizeof(*fields));
    if (!fields) {
        return -1;
    }
    if (count > 0) {
        memcpy(fields, record->via.map.ptr, count * sizeof(*fields));
    }
    fields[count] = *remote_addr;
    body = *record;
    body.via.map.ptr = fields;
    body.via.map.size++;
    ret = flb_log_event_encoder_set_body_from_msgpack_object(encoder, &body);
    flb_free(fields);
    return ret;
}

static int ingest_record(struct flb_http *ctx, flb_sds_t tag, msgpack_object *record,
                         const char *buffer, size_t size)
{
    int ret;
    flb_sds_t record_tag;

    record_tag = record->type == MSGPACK_OBJECT_MAP ? tag_key(ctx, record) : NULL;
    if (record_tag) {
        tag = record_tag;
    }

    ret = http_ingest_logs(ctx, tag, tag ? flb_sds_len(tag) : 0, buffer, size);
    flb_sds_destroy(record_tag);
    return ret;
}

static int has_filesystem_output_limit(struct flb_input_instance *ins)
{
    struct mk_list *head;
    struct flb_output_instance *output;

    if (ins->storage_type == FLB_STORAGE_FS) {
        mk_list_foreach(head, &ins->config->outputs) {
            output = mk_list_entry(head, struct flb_output_instance, _head);
            if (output->total_limit_size != SIZE_MAX) {
                return FLB_TRUE;
            }
        }
    }

    return FLB_FALSE;
}

static int ingest_enriched_batch(struct flb_http *ctx, flb_sds_t tag, msgpack_sbuffer *batch,
                                 int maps_only)
{
    int ret = 0;
    size_t offset = 0;
    size_t start;
    msgpack_unpacked event;

    /* A classic filter can discard earlier changes when a later record fails. */
    if (maps_only && !ctx->tag_key && !ctx->ins->rate_gate_enabled &&
        ctx->ins->mem_buf_limit == 0 && !flb_processor_is_active(ctx->ins->processor) &&
        mk_list_is_empty(&ctx->ins->config->filters) == 0 &&
        (!http_uses_worker_ingress_queue(ctx) || ctx->ins->ingress_queue_byte_limit == 0 ||
         batch->size <= ctx->ins->ingress_queue_byte_limit) &&
        !has_filesystem_output_limit(ctx->ins)) {
        return http_ingest_logs(ctx, tag, tag ? flb_sds_len(tag) : 0, batch->data, batch->size);
    }

    /*
     * Split the encoder's [header, body] pairs without requiring map bodies.
     * Array elements that cannot be enriched still pass through unchanged.
     */
    msgpack_unpacked_init(&event);
    while (offset < batch->size) {
        start = offset;
        ret = msgpack_unpack_next(&event, batch->data, batch->size, &offset);
        if (ret != MSGPACK_UNPACK_SUCCESS || event.data.type != MSGPACK_OBJECT_ARRAY ||
            event.data.via.array.size != FLB_LOG_EVENT_EXPECTED_ROOT_ELEMENT_COUNT) {
            ret = -1;
            break;
        }
        ret = ingest_record(ctx, tag, &event.data.via.array.ptr[1], batch->data + start,
                            offset - start);
        if (ret != 0) {
            break;
        }
    }
    msgpack_unpacked_destroy(&event);
    return ret;
}

static ssize_t parse_payload_urlencoded(struct flb_http *ctx,
                                        struct flb_log_event_encoder *encoder,
                                        flb_sds_t tag,
                                        char *payload, size_t size,
                                        const msgpack_object_kv *remote_addr)
{
    int i;
    int idx = 0;
    int ret = -1;
    int len;
    struct mk_list *kvs;
    struct mk_list *head = NULL;
    struct mk_list *tmp;
    struct flb_split_entry *cur = NULL;
    char **keys = NULL;
    char **vals = NULL;
    char *sep;
    char *start;
    msgpack_packer pck;
    msgpack_sbuffer sbuf;
    const char *field_name;
    size_t offset;
    int fields = 1;

    if (size >= INT_MAX) {
        return FLB_ERR_PARSE_LIMIT;
    }
    for (offset = 0; offset < size; offset++) {
        if (payload[offset] == '&') {
            if (fields >= ctx->ins->parser_limits.max_form_fields) {
                return FLB_ERR_PARSE_LIMIT;
            }
            fields++;
        }
    }

    /* initialize buffers */
    msgpack_sbuffer_init(&sbuf);
    msgpack_packer_init(&pck, &sbuf, msgpack_sbuffer_write);

    kvs = flb_utils_split(payload, '&', -1 );
    if (kvs == NULL) {
        goto split_error;
    }

    keys = flb_calloc(mk_list_size(kvs), sizeof(char *));
    if (keys == NULL) {
        goto keys_calloc_error;
    }

    vals = flb_calloc(mk_list_size(kvs), sizeof(char *));
    if (vals == NULL) {
        goto vals_calloc_error;
    }

    mk_list_foreach_safe(head, tmp, kvs) {
        cur = mk_list_entry(head, struct flb_split_entry, _head);
        if (cur->value[0] == '\n') {
            start = &cur->value[1];
        }
        else {
            start = cur->value;
        }

        if (!start || *start == '=' || strlen(start) == 0) {
            flb_utils_split_free_entry(cur);
            continue;
        }

        sep = strchr(start, '=');
        if (sep) {
            len = sep - start;
        }
        else {
            /* if no separator is found, just skip the content */
            flb_utils_split_free_entry(cur);
            continue;
        }

        keys[idx] = flb_sds_create_len(start, len);
        len++;

        if (start[len] == '\0') {
            vals[idx] = flb_sds_create("");
        }
        else {
            vals[idx] = flb_sds_create(start + len);
        }

        flb_sds_trim(keys[idx]);
        flb_sds_trim(vals[idx]);
        idx++;
    }

    if (mk_list_size(kvs) == 0) {
        goto decode_error;
    }

    msgpack_pack_map(&pck, mk_list_size(kvs));
    for (i = 0; i < idx; i++) {
        msgpack_pack_str(&pck, flb_sds_len(keys[i]));
        msgpack_pack_str_body(&pck, keys[i], flb_sds_len(keys[i]));

        if (sds_uri_decode(vals[i]) != 0) {
            field_name = keys[i] ? keys[i] : "";
            flb_plg_warn(ctx->ins,
                         "invalid percent-encoding for field '%s', keeping raw value",
                         field_name);
        }
        msgpack_pack_str(&pck, flb_sds_len(vals[i]));
        msgpack_pack_str_body(&pck, vals[i], flb_sds_len(vals[i]));
    }

    ret = process_pack_ng(ctx, tag, sbuf.data, sbuf.size, remote_addr, encoder);

decode_error:
    /* only the first 'idx' entries were populated */
    for (i = 0; i < idx; i++) {
        if (keys[i]) {
            flb_sds_destroy(keys[i]);
        }
        if (vals[i]) {
            flb_sds_destroy(vals[i]);
        }
    }
    flb_free(vals);
vals_calloc_error:
    flb_free(keys);
keys_calloc_error:
    flb_utils_split_free(kvs);
split_error:
    msgpack_sbuffer_destroy(&sbuf);
    return ret;
}

/* New gen HTTP server */

static int send_response_ng(struct flb_http_response *response,
                            int http_status,
                            const char *message)
{
    struct mk_list            *header_iterator;
    struct flb_slist_entry    *header_value;
    struct flb_slist_entry    *header_name;
    struct flb_config_map_val *header_pair;
    struct flb_http           *context;

    context = (struct flb_http *) response->stream->user_data;

    flb_http_response_set_status(response, http_status);

    if (http_status == 201) {
        flb_http_response_set_message(response, "Created");
    }
    else if (http_status == 200) {
        flb_http_response_set_message(response, "OK");
    }
    else if (http_status == 204) {
        flb_http_response_set_message(response, "No Content");
    }
    else if (http_status == 400) {
        flb_http_response_set_message(response, "Bad Request");
    }
    else if (http_status == 500) {
        flb_http_response_set_message(response, "Internal Server Error");
    }
    else if (http_status == 401) {
        flb_http_response_set_message(response, "Unauthorized");
    }
    else if (http_status == 503) {
        flb_http_response_set_message(response, "Service Unavailable");
    }
    else if (http_status == 413) {
        flb_http_response_set_message(response, "Payload Too Large");
    }

    if (http_status == 200 ||
        http_status == 201 ||
        http_status == 204) {

        flb_config_map_foreach(header_iterator,
                               header_pair,
                               context->success_headers) {
            header_name = mk_list_entry_first(header_pair->val.list,
                                            struct flb_slist_entry,
                                            _head);

            header_value = mk_list_entry_last(header_pair->val.list,
                                            struct flb_slist_entry,
                                            _head);

            flb_http_response_set_header(response,
                                        header_name->str, 0,
                                        header_value->str, 0);
        }
    }

    if (message != NULL) {
        flb_http_response_set_body(response,
                                   (unsigned char *) message,
                                   strlen(message));
    }

    flb_http_response_commit(response);

    return 0;
}

static int process_pack_ng(struct flb_http *ctx, flb_sds_t tag, char *buf, size_t size,
                           const msgpack_object_kv *remote_addr,
                           struct flb_log_event_encoder *encoder)
{
    int ret = 0;
    int maps_only = FLB_TRUE;
    size_t off = 0;
    size_t i;
    size_t count;
    size_t limit;
    msgpack_unpacked result;
    msgpack_object *records;
    msgpack_sbuffer batch;
    struct flb_time tm;

    flb_time_get(&tm);
    /* Budget encoded events only, since roots after the first array are ignored. */
    limit = flb_http_server_get_buffer_max_size(&ctx->http_server);
    msgpack_sbuffer_init(&batch);
    msgpack_unpacked_init(&result);

    while (off < size) {
        if (msgpack_unpack_next(&result, buf, size, &off) != MSGPACK_UNPACK_SUCCESS) {
            ret = -1;
            break;
        }

        if (result.data.type == MSGPACK_OBJECT_MAP) {
            records = &result.data;
            count = 1;
        }
        else if (result.data.type == MSGPACK_OBJECT_ARRAY) {
            records = result.data.via.array.ptr;
            count = result.data.via.array.size;
        }
        else {
            flb_plg_error(ctx->ins, "skip record from invalid type: %i", result.data.type);
            ret = -1;
            break;
        }

        for (i = 0; i < count; i++) {
            /* Every enriched map carries the key, including on collision. */
            if (remote_addr && records[i].type == MSGPACK_OBJECT_MAP &&
                remote_addr->key.via.str.size > limit - batch.size) {
                ret = HTTP_ENRICHED_PAYLOAD_TOO_LARGE;
                break;
            }
            if (flb_log_event_encoder_begin_record(encoder) != FLB_EVENT_ENCODER_SUCCESS ||
                flb_log_event_encoder_set_timestamp(encoder, &tm) != FLB_EVENT_ENCODER_SUCCESS ||
                set_record_body(encoder, &records[i], remote_addr) != FLB_EVENT_ENCODER_SUCCESS ||
                flb_log_event_encoder_commit_record(encoder) != FLB_EVENT_ENCODER_SUCCESS) {
                ret = -1;
                break;
            }

            if (!remote_addr) {
                ret = ingest_record(ctx, tag, &records[i], encoder->output_buffer,
                                    encoder->output_length);
            }
            else if (encoder->output_length > limit - batch.size) {
                ret = HTTP_ENRICHED_PAYLOAD_TOO_LARGE;
            }
            else {
                if (records[i].type != MSGPACK_OBJECT_MAP) {
                    maps_only = FLB_FALSE;
                }
                ret = msgpack_sbuffer_write(&batch, encoder->output_buffer, encoder->output_length);
            }
            if (ret != 0) {
                break;
            }
            flb_log_event_encoder_reset(encoder);
        }
        if (ret != 0 || result.data.type == MSGPACK_OBJECT_ARRAY) {
            break;
        }
    }
    msgpack_unpacked_destroy(&result);

    if (ret == 0 && batch.size > 0) {
        ret = ingest_enriched_batch(ctx, tag, &batch, maps_only);
    }
    msgpack_sbuffer_destroy(&batch);
    return ret;
}

static ssize_t parse_payload_json_ng(flb_sds_t tag,
                                     struct flb_http_request *request,
                                     const msgpack_object_kv *remote_addr,
                                     struct flb_log_event_encoder *encoder)
{
    int ret;
    int out_size;
    char *pack;
    struct flb_pack_state pack_state;
    struct flb_http *ctx;
    char *payload;
    size_t size;

    ctx = (struct flb_http *) request->stream->user_data;
    payload = (char *) request->body;
    size = cfl_sds_len(request->body);

    /* Initialize packer */
    ret = flb_pack_state_init(&pack_state);
    if (ret != 0) {
        return -1;
    }

    /* Pack JSON as msgpack */
    ret = flb_pack_json_state_limit(payload, size, &pack, &out_size, &pack_state,
                                    ctx->ins->parser_limits.max_json_tokens,
                                    ctx->ins->parser_limits.max_records);
    flb_pack_state_reset(&pack_state);

    /* Handle exceptions */
    if (ret == FLB_ERR_JSON_PART) {
        flb_plg_warn(ctx->ins, "JSON data is incomplete, skipping");
        return -1;
    }
    else if (ret == FLB_ERR_JSON_INVAL) {
        flb_plg_warn(ctx->ins, "invalid JSON message, skipping");
        return -1;
    }
    else if (ret != 0) {
        return ret;
    }

    /* Process the packaged JSON and return the last byte used */
    ret = process_pack_ng(ctx, tag, pack, out_size, remote_addr, encoder);
    flb_free(pack);

    return ret;
}

static int process_payload_ng(flb_sds_t tag,
                              struct flb_http_request *request,
                              const char **error_message)
{
    int type = -1;
    int ret;
    msgpack_object_kv address = {0};
    const msgpack_object_kv *remote_addr = NULL;
    size_t key_len;
    struct flb_log_event_encoder encoder;
    struct flb_http *ctx;

    ctx = (struct flb_http *) request->stream->user_data;

    if (request->content_type == NULL) {
        *error_message = "error: header 'Content-Type' is not set\n";
        return -1;
    }

    if (content_type_is_json(request->content_type)) {
        type = HTTP_CONTENT_JSON;
    }

    if (content_type_is_urlencoded(request->content_type)) {
        type = HTTP_CONTENT_URLENCODED;
    }

    if (type == -1) {
        *error_message = "error: invalid 'Content-Type'\n";
        return -1;
    }

    if (request->body == NULL ||
        cfl_sds_len(request->body) == 0) {
        *error_message = "error: no payload found\n";
        return -1;
    }

    if (ctx->add_remote_addr && ctx->remote_addr_key) {
        if (get_remote_addr(request, &address.val.via.str) != 0) {
            *error_message = "error: first X-Forwarded-For address is too long\n";
            return -1;
        }
        if (address.val.via.str.size > 0) {
            key_len = strlen(ctx->remote_addr_key);
            if (key_len > UINT32_MAX) {
                return HTTP_ENRICHED_PAYLOAD_TOO_LARGE;
            }
            address.key.type = MSGPACK_OBJECT_STR;
            address.key.via.str.ptr = ctx->remote_addr_key;
            address.key.via.str.size = key_len;
            address.val.type = MSGPACK_OBJECT_STR;
            remote_addr = &address;
        }
    }

    ret = flb_log_event_encoder_init(&encoder, FLB_LOG_EVENT_FORMAT_DEFAULT);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_plg_error(ctx->ins, "error initializing event encoder : %d", ret);
        return -1;
    }

    if (type == HTTP_CONTENT_JSON) {
        ret = parse_payload_json_ng(tag, request, remote_addr, &encoder);
    }
    else {
        ret = parse_payload_urlencoded(ctx, &encoder, tag, request->body,
                                       cfl_sds_len(request->body), remote_addr);
    }

    flb_log_event_encoder_destroy(&encoder);

    return ret;
}

static int request_has_body(struct flb_http_request *request)
{
    if (request->body != NULL && cfl_sds_len(request->body) > 0) {
        return FLB_TRUE;
    }

    if (request->content_length > 0 ||
        flb_http_request_get_header(request, "transfer-encoding") != NULL) {
        return FLB_TRUE;
    }

    if (flb_http_request_get_header(request, "content-encoding") != NULL) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

int http_prot_authorize_ng(struct flb_http_request *request,
                            struct flb_http_response *response)
{
    struct flb_http *ctx;
    const char *auth_header;
    size_t auth_len = 0;
    int ret;

    ctx = (struct flb_http *) response->stream->user_data;
    if (ctx->enable_health_endpoint == FLB_TRUE && request->method == HTTP_METHOD_GET &&
        request->path != NULL && strcmp(request->path, "/health") == 0) {
        /*
         * The health endpoint takes no input: answer here, before the server
         * decodes the request body, when the request carries one.
         */
        if (request_has_body(request)) {
            send_response_ng(response, 400,
                             "error: health endpoint does not accept a request body\n");
            return -1;
        }

        return 0;
    }

    if (ctx->oauth2_ctx) {
        auth_header = flb_http_request_get_header(request, "authorization");
        if (auth_header != NULL) {
            auth_len = strlen(auth_header);
        }

        ret = flb_oauth2_jwt_validate(ctx->oauth2_ctx, auth_header, auth_len);
        if (ret != FLB_OAUTH2_JWT_OK) {
            flb_plg_error(ctx->ins, "OAuth2 validation failed: %s (rejecting request with 401)",
                         flb_oauth2_jwt_status_message(ret));
            send_response_ng(response, 401, NULL);
            return -1;
        }
    }
    return 0;
}

int http_prot_handle_ng(struct flb_http_request *request,
                        struct flb_http_response *response)
{
    int                             i;
    int                             ret;
    int                             len;
    const char                     *error_message;
    flb_sds_t                       health;
    flb_sds_t                       tag;
    struct flb_http                *ctx;

    ctx = (struct flb_http *) response->stream->user_data;
    if (request->path == NULL || request->path[0] != '/') {
        send_response_ng(response, 400, "error: invalid request\n");
        return -1;
    }

    /* Compose the query string using the URI */
    len = cfl_sds_len(request->path);

    if (len == 1) {
        tag = NULL; /* use default tag */
    }
    else {
        tag = flb_sds_create(&request->path[1]);

        if (tag == NULL) {
            return -1;
        }

        /* Sanitize, only allow alphanum chars */
        for (i = 0; i < flb_sds_len(tag); i++) {
            if (!isalnum(tag[i]) && tag[i] != '_' && tag[i] != '.') {
                tag[i] = '_';
            }
        }
    }

    /* ToDo: Fix me */
    /* HTTP/1.1 needs Host header */
    if (request->protocol_version == HTTP_PROTOCOL_VERSION_11 &&
        request->host == NULL) {
        flb_sds_destroy(tag);
        send_response_ng(response, 400, "error: missing host header\n");
        return -1;
    }

    if (ctx->enable_health_endpoint == FLB_TRUE &&
        request->method == HTTP_METHOD_GET &&
        strcmp(request->path, "/health") == 0) {
        flb_sds_destroy(tag);

        health = get_health_message();
        if (health == NULL) {
            send_response_ng(response, 500, "error: unable to compose health payload\n");
            return -1;
        }

        send_response_ng(response, 200, health);
        flb_sds_destroy(health);

        return 0;
    }

    if (request->method != HTTP_METHOD_POST) {
        send_response_ng(response, 400, "error: invalid HTTP method\n");
        flb_sds_destroy(tag);

        return -1;
    }

    error_message = "error: unable to process records\n";
    ret = process_payload_ng(tag, request, &error_message);
    flb_sds_destroy(tag);

    if (ret == 0) {
        send_response_ng(response, ctx->successful_response_code, NULL);
    }
    else if (ret == HTTP_ENRICHED_PAYLOAD_TOO_LARGE) {
        send_response_ng(response, 413, "error: enriched records exceed http_server.buffer_max_size\n");
    }
    else if (ret == FLB_ERR_PARSE_LIMIT) {
        send_response_ng(response, 413, "error: request exceeds parser limits\n");
    }
    else if (ret == FLB_INPUT_INGRESS_BUSY) {
        send_response_ng(response, 503, "error: deferred ingress queue is full\n");
    }
    else {
        send_response_ng(response, 400, error_message);
    }

    return ret;
}
