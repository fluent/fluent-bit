/*-*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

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

#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_error.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_pack_json.h>
#include <fluent-bit/flb_unescape.h>
#include <fluent-bit/flb_simd.h>

#include <fluent-bit/flb_log_event_encoder.h>
#include <fluent-bit/flb_log_event_decoder.h>

/* cmetrics */
#include <cmetrics/cmetrics.h>
#include <cmetrics/cmt_decode_msgpack.h>
#include <cmetrics/cmt_encode_text.h>

#include <msgpack.h>
#include <msgpack/unpack_define.h>
#include <math.h>
#include <float.h>
#include <jsmn/jsmn.h>
#ifdef FLB_HAVE_YYJSON
#include <yyjson.h>
#endif

#define try_to_write_str  flb_utils_write_str

/*
 * Keep traversal state on the heap: output coroutines have small stacks.
 * Preserve the nesting limit and truncate deeper containers to JSON null.
 */
#define FLB_PACK_JSON_MAX_DEPTH  512
#define FLB_PACK_PRUNE_INITIAL_DEPTH 32

/*
 * Kept for the 'json.convert_nan_to_null' service option. The JSON writer
 * always emits null for NaN and Infinity, since JSON cannot represent them.
 */
static int convert_nan_to_null = FLB_FALSE;

static int flb_pack_set_null_as_nan(int b) {
    if (b == FLB_TRUE || b == FLB_FALSE) {
        convert_nan_to_null = b;
    }
    return convert_nan_to_null;
}

/* -----------------------------------------------------------------------------
 * SIMD helpers
 * -----------------------------------------------------------------------------
 *
 * json_find_escapable_simd:
 *   Returns a pointer to the first byte in s[0..n) that requires JSON string
 *   escaping (any of '"' or '\' or control chars < 0x20). If none, returns NULL.
 *
 *   Fast-path skips whole vector-width blocks when there is no match. On hit,
 *   it falls back to a short scalar check within the block to find the exact
 *   offending index. Works with SSE2 / NEON / RVV through flb_simd.h.
 */
static inline const char *json_find_escapable_simd(const char *s, size_t n)
{
    const char *p = s;
    uint8_t c;
#ifdef FLB_HAVE_SIMD
    const size_t vlen = FLB_SIMD_VEC8_INST_LEN;
    flb_vector8 dq = flb_vector8_broadcast((uint8_t)'"');
    flb_vector8 bs = flb_vector8_broadcast((uint8_t)'\\');
    size_t i;

    while (n >= vlen) {
        flb_vector8 v; 
        flb_vector8_load(&v, (const uint8_t*)p);
        /* If neither '"' nor '\' appears in this block, it is very likely
         * safe; control chars are rare, handle them in the fallback check. */
        bool has_dq = flb_vector8_is_highbit_set(flb_vector8_eq(v, dq));
        bool has_bs = flb_vector8_is_highbit_set(flb_vector8_eq(v, bs));
        if (has_dq || has_bs) {
            /* Narrow down to the exact position in this block */
            for (i = 0; i < vlen; i++) {
                c = (uint8_t)p[i];
                if (c == '"' || c == '\\' || c < 0x20) {
                    return p + i;
                }
            }
        }
        p += vlen;
        n -= vlen;
    }
#endif
    /* Scalar tail / generic fallback, also checks control chars */
    while (n--) {
        c = (uint8_t)*p;
        if (c == '"' || c == '\\' || c < 0x20) {
            return p;
        }
        p++;
    }
    return NULL;
}

static int json_tokenise(const char *js, size_t len, struct flb_pack_state *state,
                         int limit)
{
    int ret;
    int capacity;
    int max_tokens;
    int new_tokens;
    int request_limit = FLB_FALSE;
    size_t new_size;
    void *tmp;

    max_tokens = state->tokens_max;
    if (max_tokens <= 0 || max_tokens > FLB_PACK_JSON_TOKENS_MAX) {
        max_tokens = FLB_PACK_JSON_TOKENS_MAX;
    }

    /*
     * A caller that sets its own limit gets FLB_ERR_PARSE_LIMIT when the
     * document needs more tokens, also when its limit is above the limit of
     * the state. INT_MAX means that the caller did not set a limit.
     */
    if (limit < INT_MAX) {
        request_limit = FLB_TRUE;
        if (limit < max_tokens) {
            max_tokens = limit;
        }
    }

    /* The parser never gets more tokens than the limit allows */
    capacity = state->tokens_size;
    if (capacity > max_tokens) {
        capacity = max_tokens;
    }

    ret = jsmn_parse(&state->parser, js, len, state->tokens, capacity);

    while (ret == JSMN_ERROR_NOMEM) {
        if (state->tokens_size >= max_tokens) {
            if (request_limit == FLB_TRUE) {
                return FLB_ERR_PARSE_LIMIT;
            }

            /*
             * More data can not make this document fit, report it as a
             * document that can not be converted so the callers discard it.
             */
            flb_warn("[json tokenise] the limit of %i tokens was reached",
                     max_tokens);
            return FLB_ERR_JSON_INVAL;
        }

        /*
         * Double the capacity so the number of reallocations stays
         * logarithmic on the number of tokens, never above the limit.
         */
        if (state->tokens_size > max_tokens / 2) {
            new_tokens = max_tokens;
        }
        else if (state->tokens_size > 0) {
            new_tokens = state->tokens_size * 2;
        }
        else {
            new_tokens = 256;
        }

        if ((size_t) new_tokens > SIZE_MAX / sizeof(jsmntok_t)) {
            return -1;
        }
        new_size = (size_t) new_tokens * sizeof(jsmntok_t);

        tmp = flb_realloc(state->tokens, new_size);
        if (!tmp) {
            flb_errno();
            return -1;
        }
        state->tokens = tmp;
        state->tokens_size = new_tokens;

        ret = jsmn_parse(&state->parser, js, len,
                         state->tokens, state->tokens_size);
    }


    if (ret == JSMN_ERROR_INVAL) {
        return FLB_ERR_JSON_INVAL;
    }

    if (ret == JSMN_ERROR_PART) {
        /* This is a partial JSON message, just stop */
        flb_trace("[json tokenise] incomplete");
        return FLB_ERR_JSON_PART;
    }

    /* always use jsmn_parser.toknext to count tokens */
    state->tokens_count = state->parser.toknext;
    return 0;
}

int flb_json_tokenise(const char *js, size_t len, struct flb_pack_state *state)
{
    return json_tokenise(js, len, state, INT_MAX);
}

static inline int is_float(const char *buf, int len)
{
    const char *end = buf + len;
    const char *p = buf;

#ifdef FLB_HAVE_SIMD
    {
        const size_t vlen = FLB_SIMD_VEC8_INST_LEN;
        flb_vector8 vdot = flb_vector8_broadcast((uint8_t)'.');
        flb_vector8 ve   = flb_vector8_broadcast((uint8_t)'e');
        flb_vector8 vE   = flb_vector8_broadcast((uint8_t)'E');
        flb_vector8 v;
        char c;
        const char *q;
        size_t i;

        while ((size_t)(end - p) >= vlen) {
            flb_vector8_load(&v, (const uint8_t *)p);

            /* If the block contains '.', it's definitely a float */
            if (flb_vector8_is_highbit_set(flb_vector8_eq(v, vdot))) {
                return 1;
            }

            /* If the block contains 'e' or 'E', check the immediate next char. */
            if (flb_vector8_is_highbit_set(flb_vector8_eq(v, ve)) ||
                flb_vector8_is_highbit_set(flb_vector8_eq(v, vE))) {
                /* Narrow inside this vector to the first e/E and verify next char */
                for (i = 0; i < vlen; i++) {
                    c = p[i];
                    if (c == 'e' || c == 'E') {
                        q = p + i + 1;
                        if (q < end) {
                            char next = *q;
                            if (next == '+' || next == '-' ||
                                (unsigned)(next - '0') <= 9) {
                                return 1;
                            }
                        }
                        /* Not signed exponent here; fall through to precise check below.
                           Set p at the e/E position so the scalar loop sees it. */
                        p += i;
                        goto scalar_check;
                    }
                }
                /* Should not reach (we had a mask), but continue safely */
            }

            /* No candidates in this block; skip it entirely */
            p += vlen;
        }
    }
#endif

scalar_check:
    /* Precise scalar check for the remaining tail (and for cases we broke early). */
    while (p < end) {
        if (*p == '.') {
            return 1;
        }
        if ((*p == 'e' || *p == 'E') && (p + 1) < end) {
            char next = p[1];
            if (next == '-' || next == '+' ||
                (unsigned)(next - '0') <= 9) {
                return 1;
            }
        }
        p++;
    }

    return 0;
}

static inline void pack_numeric_token(msgpack_packer *pck, const char *p, int flen)
{
    long long val;
    unsigned long long u_val;

    if (is_float(p, flen)) {
        msgpack_pack_double(pck, strtod(p, NULL));
        return;
    }

    errno = 0;

    if (*p == '-') {
        val = strtoll(p, NULL, 10);

        if (errno == ERANGE) {
            msgpack_pack_double(pck, strtod(p, NULL));
        }
        else {
            msgpack_pack_int64(pck, val);
        }
    }
    else {
        u_val = strtoull(p, NULL, 10);

        if (errno == ERANGE) {
            msgpack_pack_double(pck, strtod(p, NULL));
        }
        else if (u_val <= LLONG_MAX) {
            msgpack_pack_int64(pck, (long long)u_val);
        }
        else {
            msgpack_pack_uint64(pck, u_val);
        }
    }
}

/* Sanitize incoming JSON string */
static inline int pack_string_token(struct flb_pack_state *state,
                                    const char *str, int len,
                                    msgpack_packer *pck)
{
    int s;
    int out_len;
    char *tmp;
    char *out_buf;

    /* Fast path: if the JSON string does not contain '"' or '\' or any control
     * chars (<0x20), we can pack it as-is without unescaping. */
    const char *bad = json_find_escapable_simd(str, (size_t)len);
    if (bad == NULL) {
        msgpack_pack_str(pck, len);
        msgpack_pack_str_body(pck, str, len);
        return len;
    }

    /* Slow path: unescape into a temporary buffer as before. */
    if (state->buf_size < len + 1) {
        s = len + 1;
        tmp = flb_realloc(state->buf_data, s);
        if (!tmp) {
            flb_errno();
            return -1;
        }
        state->buf_data = tmp;
        state->buf_size = s;
    }
    out_buf = state->buf_data;

    /* Always decode UTF-8 escape sequences and specials when needed */
    out_len = flb_unescape_string_utf8(str, len, out_buf);

    /* Pack the decoded text */
    msgpack_pack_str(pck, out_len);
    msgpack_pack_str_body(pck, out_buf, out_len);

    return out_len;
}

/* Convert a yyjson value to msgpack */
#ifdef FLB_HAVE_YYJSON
static int yyjson_val_to_msgpack(yyjson_val *val, msgpack_packer *pck, size_t depth)
{
    size_t idx;
    size_t max;
    yyjson_val *key;
    yyjson_val *tmp;
    const char *k;
    size_t klen;

    /* Bound recursion before entering a container, as the unpacker does. */
    if (yyjson_is_ctn(val) && depth >= MSGPACK_EMBED_STACK_SIZE) {
        return -1;
    }

    switch (yyjson_get_type(val)) {
    case YYJSON_TYPE_OBJ:
        if (msgpack_pack_map(pck, yyjson_obj_size(val)) != 0) {
            return -1;
        }
        yyjson_obj_foreach(val, idx, max, key, tmp) {
            k = yyjson_get_str(key);
            klen = yyjson_get_len(key);
            if (msgpack_pack_str(pck, klen) != 0 ||
                msgpack_pack_str_body(pck, k, klen) != 0 ||
                yyjson_val_to_msgpack(tmp, pck, depth + 1) != 0) {
                return -1;
            }
        }
        return 0;
    case YYJSON_TYPE_ARR:
        if (msgpack_pack_array(pck, yyjson_arr_size(val)) != 0) {
            return -1;
        }
        yyjson_arr_foreach(val, idx, max, tmp) {
            if (yyjson_val_to_msgpack(tmp, pck, depth + 1) != 0) {
                return -1;
            }
        }
        return 0;
    case YYJSON_TYPE_STR:
        if (msgpack_pack_str(pck, yyjson_get_len(val)) != 0) {
            return -1;
        }
        return msgpack_pack_str_body(pck, yyjson_get_str(val), yyjson_get_len(val));
    case YYJSON_TYPE_BOOL:
        if (yyjson_get_bool(val)) {
            return msgpack_pack_true(pck);
        }
        return msgpack_pack_false(pck);
    case YYJSON_TYPE_NUM:
        if (yyjson_is_int(val)) {
            if (yyjson_is_sint(val)) {
                return msgpack_pack_int64(pck, yyjson_get_sint(val));
            }
            return msgpack_pack_uint64(pck, yyjson_get_uint(val));
        }
        return msgpack_pack_double(pck, yyjson_get_real(val));
    default:
        return msgpack_pack_nil(pck);
    }
}

static inline int yyjson_root_type(yyjson_val *val)
{
    switch (yyjson_get_type(val)) {
    case YYJSON_TYPE_OBJ:
        return JSMN_OBJECT;
    case YYJSON_TYPE_ARR:
        return JSMN_ARRAY;
    case YYJSON_TYPE_STR:
        return JSMN_STRING;
    default:
        return JSMN_PRIMITIVE;
    }
}

static int pack_json_to_msgpack_yyjson(const char *js, size_t len, char **buffer,
                                       size_t *size, int *root_type, int *records,
                                       size_t *consumed)
{
    int count_records = 0;
    size_t read_bytes;
    yyjson_read_err err;
    yyjson_doc *doc = NULL;
    yyjson_val *root;
    msgpack_sbuffer sbuf;
    msgpack_packer pck;
    char *start, *end, *insitu_buf;

    if (!js || !buffer || !size || len > SIZE_MAX - YYJSON_PADDING_SIZE || len == 0) {
        return -1;
    }

    /*
     * This is the tricky part, if we want to take advantage of SIMD we need to add
     * padding to the buffer (INSITU), otherwise trusting the caller it's a bit risky.
     *
     * An extra optimization would be to provide a specific API for callers who are aware about
     * padding and buffer states, or use a pool allocator. While this is a good optimization,
     * it's not a priority for now, we are already gaining around 50% perf improvement with this
     * implementation compared to the previous one.
     */
    insitu_buf = flb_malloc(len + YYJSON_PADDING_SIZE);
    if (!insitu_buf) {
        flb_errno();
        return -1;
    }
    memcpy(insitu_buf, js, len);
    memset(insitu_buf + len, 0, YYJSON_PADDING_SIZE);

    start = insitu_buf;
    end   = insitu_buf + len;

    msgpack_sbuffer_init(&sbuf);
    msgpack_packer_init(&pck, &sbuf, msgpack_sbuffer_write);

    while (start < end) {
        /* Skip leading whitespace/newlines between JSON values */
        while (start < end && (*start == ' ' || *start == '\t' ||
                               *start == '\n' || *start == '\r')) {
            start++;
        }
        if (start >= end) {
            /* only whitespace remains */
            break;
        }

        doc = yyjson_read_opts(start, (size_t)(end - start),
                               YYJSON_READ_STOP_WHEN_DONE | YYJSON_READ_INSITU |
                               YYJSON_READ_ALLOW_INVALID_UNICODE | YYJSON_READ_REPLACE_INVALID_UNICODE,
                               NULL, &err);
        if (!doc) {
            /* If we already parsed something, treat trailing junk/whitespace as done */
            if (count_records > 0) {
                break;
            }
            flb_debug("[yyjson->msgpack] read error code=%d msg=%s pos=%zu",
                      err.code, err.msg, err.pos);
            msgpack_sbuffer_clear(&sbuf);
            msgpack_sbuffer_destroy(&sbuf);
            flb_free(insitu_buf);
            return -1;
        }

        read_bytes = yyjson_doc_get_read_size(doc);
        if (read_bytes == 0) {
            yyjson_doc_free(doc);
            doc = NULL;
            /* No progress; if nothing parsed yet, error; else stop */
            if (count_records == 0) {
                msgpack_sbuffer_clear(&sbuf);
                msgpack_sbuffer_destroy(&sbuf);
                flb_free(insitu_buf);
                return -1;
            }
            break;
        }

        root = yyjson_doc_get_root(doc);
        if (!root) {
            yyjson_doc_free(doc);
            doc = NULL;
            msgpack_sbuffer_clear(&sbuf);
            msgpack_sbuffer_destroy(&sbuf);
            flb_free(insitu_buf);
            return -1;
        }

        if (yyjson_val_to_msgpack(root, &pck, 0) != 0) {
            yyjson_doc_free(doc);
            msgpack_sbuffer_destroy(&sbuf);
            flb_free(insitu_buf);
            return -1;
        }

        if (root_type && count_records == 0) {
            *root_type = yyjson_root_type(root);
        }

        yyjson_doc_free(doc);
        doc = NULL;
        count_records++;

        /* Move to the next value in the stream */
        start += read_bytes;
    }

    if (records) {
        *records = count_records;
    }
    if (consumed) {
        *consumed = (size_t) (start - insitu_buf);
    }

    /* caller owns and must free with the same allocator */
    *buffer = sbuf.data;
    *size   = sbuf.size;

    flb_free(insitu_buf);
    return 0;
}
#endif

/* Receive a tokenized JSON message and convert it to MsgPack */
static char *tokens_to_msgpack(struct flb_pack_state *state,
                               const char *js,
                               int *out_size, int *last_byte,
                               int *out_records)
{
    int i;
    int flen;
    int arr_size;
    int records = 0;
    const char *p;
    char *buf = NULL;
    const jsmntok_t *t;
    msgpack_packer pck;
    msgpack_sbuffer sbuf;
    jsmntok_t *tokens;

    tokens = state->tokens;
    arr_size = state->tokens_count;

    if (arr_size == 0) {
        return NULL;
    }

    /* initialize buffers */
    msgpack_sbuffer_init(&sbuf);
    msgpack_packer_init(&pck, &sbuf, msgpack_sbuffer_write);

    for (i = 0; i < arr_size ; i++) {
        t = &tokens[i];

        if (t->start < 0 || t->end <= 0) {
            msgpack_sbuffer_destroy(&sbuf);
            return NULL;
        }

        if (t->parent == -1) {
            *last_byte = t->end;
            records++;
        }

        flen = (t->end - t->start);
        switch (t->type) {
        case JSMN_OBJECT:
            msgpack_pack_map(&pck, t->size);
            break;
        case JSMN_ARRAY:
            msgpack_pack_array(&pck, t->size);
            break;
        case JSMN_STRING:
            if (pack_string_token(state, js + t->start, flen, &pck) < 0) {
                msgpack_sbuffer_destroy(&sbuf);
                return NULL;
            }
            break;
        case JSMN_PRIMITIVE:
            p = js + t->start;
            if (*p == 'f') {
                msgpack_pack_false(&pck);
            }
            else if (*p == 't') {
                msgpack_pack_true(&pck);
            }
            else if (*p == 'n') {
                msgpack_pack_nil(&pck);
            }
            else {
                pack_numeric_token(&pck, p, flen);
            }
            break;
        case JSMN_UNDEFINED:
            msgpack_sbuffer_destroy(&sbuf);
            return NULL;
        }
    }

    *out_size = sbuf.size;
    *out_records = records;
    buf = sbuf.data;

    return buf;
}

/*
 * It parse a JSON string and convert it to MessagePack format, this packer is
 * useful when a complete JSON message exists, otherwise it will fail until
 * the message is complete.
 *
 * This routine do not keep a state in the parser, do not use it for big
 * JSON messages.
 */
static int pack_json_to_msgpack(const char *js, size_t len, char **buffer,
                                size_t *size, int *root_type, int *records,
                                size_t *consumed)
{
    int ret = -1;
    int n_records;
    int out;
    int last;
    char *buf = NULL;
    struct flb_pack_state state;

    ret = flb_pack_state_init(&state);
    if (ret != 0) {
        return -1;
    }
    ret = flb_json_tokenise(js, len, &state);
    if (ret != 0) {
        ret = -1;
        goto flb_pack_json_end;
    }

    if (state.tokens_count == 0) {
        ret = -1;
        goto flb_pack_json_end;
    }

    buf = tokens_to_msgpack(&state, js, &out, &last, &n_records);
    if (!buf) {
        ret = -1;
        goto flb_pack_json_end;
    }

    *root_type = state.tokens[0].type;
    *size = out;
    *buffer = buf;
    *records = n_records;

    if (consumed != NULL) {
        *consumed = last;
    }

    ret = 0;

 flb_pack_json_end:
    if (ret != 0 && buf) {
        flb_free(buf);
    }
    flb_pack_state_reset(&state);
    return ret;
}

int flb_pack_json_legacy(const char *js, size_t len, char **buffer, size_t *size,
                         int *root_type, size_t *consumed)
{
    int records;

    return pack_json_to_msgpack(js, len, buffer, size, root_type,
                                &records, consumed);
}

int flb_pack_json_recs_legacy(const char *js, size_t len, char **buffer, size_t *size,
                              int *root_type, int *out_records, size_t *consumed)
{
    return pack_json_to_msgpack(js, len, buffer, size, root_type,
                                out_records, consumed);
}

/* Pack unlimited serialized JSON messages into msgpack */
int flb_pack_json(const char *js, size_t len, char **buffer, size_t *size,
                  int *root_type, size_t *consumed)
{
    int records;

    return flb_pack_json_recs_ext(js, len, buffer, size, root_type,
                                  &records, consumed, NULL);
}

/*
 * Pack unlimited serialized JSON messages into msgpack, finally it writes on
 * 'out_records' the number of messages.
 */
int flb_pack_json_recs(const char *js, size_t len, char **buffer, size_t *size,
                       int *root_type, int *out_records, size_t *consumed)
{
    return flb_pack_json_recs_ext(js, len, buffer, size, root_type,
                                  out_records, consumed, NULL);
}

/* Pack a JSON message using yyjson */
#ifdef FLB_HAVE_YYJSON
int flb_pack_json_yyjson(const char *js, size_t len, char **buffer, size_t *size,
                         int *root_type, size_t *consumed)
{
    int records;

    return pack_json_to_msgpack_yyjson(js, len, buffer, size, root_type, &records, consumed);
}

int flb_pack_json_recs_yyjson(const char *js, size_t len, char **buffer, size_t *size,
                              int *root_type, int *out_records, size_t *consumed)
{
    return pack_json_to_msgpack_yyjson(js, len, buffer, size, root_type, out_records, consumed);
}
#endif

/* Initialize a JSON packer state */
int flb_pack_state_init(struct flb_pack_state *s)
{
    int tokens = 256;
    size_t size = 256;

    jsmn_init(&s->parser);

    size = sizeof(jsmntok_t) * tokens;
    s->tokens = flb_malloc(size);
    if (!s->tokens) {
        flb_errno();
        return -1;
    }
    s->tokens_size   = tokens;
    s->tokens_max    = FLB_PACK_JSON_TOKENS_MAX;
    s->tokens_count  = 0;
    s->last_byte     = 0;
    s->multiple      = FLB_FALSE;

    s->buf_data = flb_malloc(size);
    if (!s->buf_data) {
        flb_errno();
        flb_free(s->tokens);
        s->tokens = NULL;
        return -1;
    }
    s->buf_size = size;
    s->buf_len = 0;

    return 0;
}

void flb_pack_state_reset(struct flb_pack_state *s)
{
    flb_free(s->tokens);
    s->tokens = NULL;
    s->tokens_size  = 0;
    s->tokens_count = 0;
    s->last_byte    = 0;
    s->buf_size     = 0;
    flb_free(s->buf_data);
    s->buf_data = NULL;
}


/*
 * It parse a JSON string and convert it to MessagePack format. The main
 * difference of this function and the previous flb_pack_json() is that it
 * keeps a parser and tokens state, allowing to process big messages and
 * resume the parsing process instead of start from zero.
 */
int flb_pack_json_state(const char *js, size_t len,
                        char **buffer, int *size,
                        struct flb_pack_state *state)
{
    return flb_pack_json_state_limit(js, len, buffer, size, state, INT_MAX, 0);
}

int flb_pack_json_state_limit(const char *js, size_t len, char **buffer, int *size,
                              struct flb_pack_state *state, int max_tokens, int max_records)
{
    int ret;
    int out;
    int delim = 0;
    int last =  0;
    int records;
    char *buf;
    jsmntok_t *t;
    int i;
    int remaining = max_records;
    int count;

    if (max_tokens <= 0 || max_records < 0) {
        return -1;
    }
    if (len > INT_MAX || state->parser.toknext > (unsigned int) max_tokens) {
        return FLB_ERR_PARSE_LIMIT;
    }
    ret = json_tokenise(js, len, state, max_tokens);
    state->multiple = FLB_TRUE;
    if (ret == FLB_ERR_JSON_PART && state->multiple == FLB_TRUE) {
        /*
         * If the caller enabled 'multiple' flag, it means that the incoming
         * JSON message may have multiple messages concatenated and likely
         * the last one is only incomplete.
         *
         * The following routine aims to determinate how many JSON messages
         * are OK in the array of tokens, if any, process them and adjust
         * the JSMN context/buffers.
         */

        /*
         * jsmn_parse updates jsmn_parser members. (state->parser)
         * A member 'toknext' points next incomplete object token.
         * We use toknext - 1 as an index of last member of complete JSON.
         */
        int found = 0;

        if (state->parser.toknext == 0) {
            return ret;
        }

        for (i = (int)state->parser.toknext - 1; i >= 1; i--) {
            t = &state->tokens[i];

            if (t->parent == -1 && (t->end != 0)) {
                found++;
                delim = i;
                break;
            }
        }

        if (found == 0) {
            return ret; /* FLB_ERR_JSON_PART */
        }
        state->tokens_count += delim;
    }
    else if (ret != 0) {
        return ret;
    }

    if (state->tokens_count == 0 || state->tokens == NULL) {
        state->last_byte = last;
        return FLB_ERR_JSON_INVAL;
    }

    /* Check the complete batch before any record can reach the input. */
    if (max_records > 0) {
        for (i = 0; i < state->tokens_count; i++) {
            t = &state->tokens[i];
            if (t->parent == -1) {
                count = t->type == JSMN_ARRAY ? t->size : 1;
                if (count > remaining) {
                    return FLB_ERR_PARSE_LIMIT;
                }
                remaining -= count;
            }
        }
    }

    buf = tokens_to_msgpack(state, js, &out, &last, &records);
    if (!buf) {
        return -1;
    }

    *size = out;
    *buffer = buf;
    state->last_byte = last;

    return 0;
}

int flb_metadata_pop_from_msgpack(msgpack_object **metadata, msgpack_unpacked *upk,
                                  msgpack_object **map)
{
    if (metadata == NULL || upk == NULL) {
        return -1;
    }

    if (upk->data.type != MSGPACK_OBJECT_ARRAY) {
        return -1;
    }

    *metadata = &upk->data.via.array.ptr[0].via.array.ptr[1];
    *map = &upk->data.via.array.ptr[1];

    return 0;
}

static int pack_print_fluent_record(size_t cnt, msgpack_unpacked result)
{
    msgpack_object  *metadata;
    msgpack_object   root;
    msgpack_object  *obj;
    struct flb_time  tms;
    msgpack_object   o;

    root = result.data;
    if (root.type != MSGPACK_OBJECT_ARRAY) {
        return -1;
    }

    o = root.via.array.ptr[0];
    if (o.type != MSGPACK_OBJECT_ARRAY) {
        return -1;
    }

    /* decode expected timestamp only (integer, float or ext) */
    o = o.via.array.ptr[0];
    if (o.type != MSGPACK_OBJECT_POSITIVE_INTEGER &&
        o.type != MSGPACK_OBJECT_FLOAT &&
        o.type != MSGPACK_OBJECT_EXT) {
        return -1;
    }

    /* This is a Fluent Bit record, just do the proper unpacking/printing */
    flb_time_pop_from_msgpack(&tms, &result, &obj);
    flb_metadata_pop_from_msgpack(&metadata, &result, &obj);

    fprintf(stdout, "[%zd] [[%"PRId64".%09lu, ", cnt, (int64_t) tms.tm.tv_sec, tms.tm.tv_nsec);

    msgpack_object_print(stdout, *metadata);

    fprintf(stdout, "], ");

    msgpack_object_print(stdout, *obj);

    fprintf(stdout, "]\n");

    return 0;
}

void flb_pack_print(const char *data, size_t bytes)
{
    int ret;
    msgpack_unpacked result;
    size_t off = 0, cnt = 0;

    msgpack_unpacked_init(&result);
    while (msgpack_unpack_next(&result, data, bytes, &off) == MSGPACK_UNPACK_SUCCESS) {
        /* Check if we are processing an internal Fluent Bit record */
        ret = pack_print_fluent_record(cnt, result);
        if (ret == 0) {
            continue;
        }

        printf("[%zd] ", cnt++);
        msgpack_object_print(stdout, result.data);
        printf("\n");
    }
    msgpack_unpacked_destroy(&result);
}

void flb_pack_print_metrics(const char *data, size_t bytes)
{
    int ret;
    size_t off = 0;
    cfl_sds_t text;
    struct cmt *cmt = NULL;

    /* get cmetrics context */
    ret = cmt_decode_msgpack_create(&cmt, (char *) data, bytes, &off);
    if (ret != 0) {
        flb_error("could not process metrics payload");
        return;
    }

    /* convert to text representation */
    text = cmt_encode_text_create(cmt);

    /* destroy cmt context */
    cmt_destroy(cmt);

    printf("%s", text);
    fflush(stdout);

    cmt_encode_text_destroy(text);
}

static inline int try_to_write(char *buf, int *off, size_t left,
                               const char *str, size_t str_len)
{
    if (str_len <= 0){
        str_len = strlen(str);
    }
    if (left < *off + str_len) {
        return FLB_FALSE;
    }
    memcpy(buf+*off, str, str_len);
    *off += str_len;
    return FLB_TRUE;
}


/*
 * Check if a key exists in the map using the 'offset' as an index to define
 * which element needs to start looking from
 */
static inline int key_exists_in_map(msgpack_object key, msgpack_object map, int offset)
{
    int i;
    msgpack_object p;

    if (key.type != MSGPACK_OBJECT_STR) {
        return FLB_FALSE;
    }

    for (i = offset; i < map.via.map.size; i++) {
        p = map.via.map.ptr[i].key;
        if (p.type != MSGPACK_OBJECT_STR) {
            continue;
        }

        if (key.via.str.size != p.via.str.size) {
            continue;
        }

        if (p.via.str.size == 0 ||
            (p.via.str.ptr != NULL &&
             memcmp(key.via.str.ptr, p.via.str.ptr, p.via.str.size) == 0)) {
            return FLB_TRUE;
        }
    }

    return FLB_FALSE;
}

/*
 * Log the maximum-nesting-depth truncation warning at most once per
 * top-level msgpack2json() conversion, regardless of how many separate
 * branches in the structure end up being truncated.
 */
static void msgpack2json_depth_warn(int *warned)
{
    if (warned != NULL && *warned == FLB_FALSE) {
        flb_warn("[pack] msgpack to JSON conversion exceeded the maximum "
                 "nesting depth (%d), truncating remaining structure",
                 FLB_PACK_JSON_MAX_DEPTH);
        *warned = FLB_TRUE;
    }
}

/*
 * Shortest "%g" representation that parses back to the same double, used when
 * the yyjson number writer is not available. Integer-valued doubles keep a
 * trailing ".0" so the float type survives, as the yyjson writer does.
 */
static int double_to_str_printf(double val, char *buf, size_t size)
{
    int len;
    int precision;

    if (val == floor(val) && fabs(val) < 1e15) {
        return snprintf(buf, size, "%.1f", val);
    }

    /*
     * 15 digits always describe a normal double without noise. A subnormal
     * holds fewer, so its shortest form is searched from a single digit
     * (4.9e-324 is "5e-324", not "4.94065645841247e-324").
     */
    precision = 15;
    if (fabs(val) < DBL_MIN) {
        precision = 1;
    }

    len = -1;
    for (; precision <= 17; precision++) {
        len = snprintf(buf, size, "%.*g", precision, val);
        if (len < 0 || (size_t) len >= size) {
            return -1;
        }

        if (strtod(buf, NULL) == val) {
            break;
        }
    }

    /*
     * A large integer-valued double can be printed with digits only, which
     * is read back as an integer: mark it as a float.
     */
    if (strpbrk(buf, ".eE") == NULL) {
        if ((size_t) len + 2 >= size) {
            return -1;
        }

        buf[len++] = '.';
        buf[len++] = '0';
        buf[len] = '\0';
    }

    return len;
}

int flb_pack_double_to_str(double val, char *out_buf, size_t buf_size)
{
    int len;
    char tmp[64];
#ifdef FLB_HAVE_YYJSON
    char *end;
    yyjson_val num;
#endif

    if (out_buf == NULL || buf_size == 0) {
        return -1;
    }

    len = -1;

    if (isnan(val)) {
        /* the sign of a NaN carries no meaning, never print "-nan" */
        len = snprintf(tmp, sizeof(tmp), "nan");
    }
    else if (isinf(val)) {
        len = snprintf(tmp, sizeof(tmp), "%s", val < 0 ? "-inf" : "inf");
    }
    else {
#ifdef FLB_HAVE_YYJSON
        /*
         * Let the yyjson number writer produce the shortest representation
         * that round-trips (e.g. 0.072 -> "0.072"), it needs up to 40 bytes.
         * The value is zeroed first because yyjson_set_real() inspects the
         * existing tag before overwriting it.
         */
        memset(&num, 0, sizeof(num));
        yyjson_set_real(&num, val);

        end = yyjson_write_number(&num, tmp);
        if (end != NULL) {
            len = (int) (end - tmp);
        }
#endif

        if (len < 0) {
            len = double_to_str_printf(val, tmp, sizeof(tmp));
        }
    }

    /* a cut number is a different number: fail instead of truncating */
    if (len < 0 || (size_t) len >= buf_size) {
        return -1;
    }

    memcpy(out_buf, tmp, len);
    out_buf[len] = '\0';

    return len;
}

int flb_pack_double_to_text(double val, char *out_buf, size_t buf_size)
{
    int len;
    char tmp[64];

    if (out_buf == NULL || buf_size == 0) {
        return -1;
    }

    len = flb_pack_double_to_str(val, tmp, sizeof(tmp));

    /* only an integer-valued double ends with ".0" */
    if (len > 2 && tmp[len - 2] == '.' && tmp[len - 1] == '0') {
        len -= 2;
    }

    /* the size is checked on the final text, without the marker */
    if (len < 0 || (size_t) len >= buf_size) {
        return -1;
    }

    memcpy(out_buf, tmp, len);
    out_buf[len] = '\0';

    return len;
}

static int msgpack2json_scalar(char *buf, int *off, size_t left,
                              const msgpack_object *o, int escape_unicode)
{
    int i;
    int ret = FLB_FALSE;
    int loop;

    switch(o->type) {
    case MSGPACK_OBJECT_NIL:
        ret = try_to_write(buf, off, left, "null", 4);
        break;

    case MSGPACK_OBJECT_BOOLEAN:
        ret = try_to_write(buf, off, left,
                           (o->via.boolean ? "true":"false"),0);

        break;

    case MSGPACK_OBJECT_POSITIVE_INTEGER:
        {
            char temp[32] = {0};
            i = snprintf(temp, sizeof(temp)-1, "%"PRIu64, o->via.u64);
            ret = try_to_write(buf, off, left, temp, i);
        }
        break;

    case MSGPACK_OBJECT_NEGATIVE_INTEGER:
        {
            char temp[32] = {0};
            i = snprintf(temp, sizeof(temp)-1, "%"PRId64, o->via.i64);
            ret = try_to_write(buf, off, left, temp, i);
        }
        break;
    case MSGPACK_OBJECT_FLOAT32:
    case MSGPACK_OBJECT_FLOAT64:
        {
            char temp[64] = {0};
            if (!isfinite(o->via.f64)) {
                /* JSON has no token for NaN or Infinity */
                i = snprintf(temp, sizeof(temp)-1, "null");
            }
            else {
                i = flb_pack_double_to_str(o->via.f64, temp, sizeof(temp));
                if (i < 0) {
                    goto msg2json_end;
                }
            }
            ret = try_to_write(buf, off, left, temp, i);
        }
        break;

    case MSGPACK_OBJECT_STR:
        if (o->via.str.size != 0 && o->via.str.ptr == NULL) {
            errno = EINVAL;
            return -1;
        }
        if (try_to_write(buf, off, left, "\"", 1) &&
            (o->via.str.size > 0 ?
             try_to_write_str(buf, off, left, o->via.str.ptr, o->via.str.size, escape_unicode)
             : 1/* nothing to do */) &&
            try_to_write(buf, off, left, "\"", 1)) {
            ret = FLB_TRUE;
        }
        break;

    case MSGPACK_OBJECT_BIN:
        if (o->via.bin.size != 0 && o->via.bin.ptr == NULL) {
            errno = EINVAL;
            return -1;
        }
        if (try_to_write(buf, off, left, "\"", 1) &&
            (o->via.bin.size > 0 ?
             try_to_write_str(buf, off, left, o->via.bin.ptr, o->via.bin.size, escape_unicode)
              : 1 /* nothing to do */) &&
            try_to_write(buf, off, left, "\"", 1)) {
            ret = FLB_TRUE;
        }
        break;

    case MSGPACK_OBJECT_EXT:
        if (o->via.ext.size > INT_MAX ||
            (o->via.ext.size != 0 && o->via.ext.ptr == NULL)) {
            errno = EINVAL;
            return -1;
        }
        if (!try_to_write(buf, off, left, "\"", 1)) {
            goto msg2json_end;
        }
        /* ext body. fortmat is similar to printf(1) */
        {
            char temp[32] = {0};
            int  len;
            loop = o->via.ext.size;
            for(i=0; i<loop; i++) {
                len = snprintf(temp, sizeof(temp)-1, "\\x%02x", (char)o->via.ext.ptr[i]);
                if (!try_to_write(buf, off, left, temp, len)) {
                    goto msg2json_end;
                }
            }
        }
        if (!try_to_write(buf, off, left, "\"", 1)) {
            goto msg2json_end;
        }
        ret = FLB_TRUE;
        break;

    default:
        flb_warn("[%s] unknown msgpack type %i", __FUNCTION__, o->type);
        errno = EINVAL;
        return -1;
    }

 msg2json_end:
    return ret;
}

struct msgpack_json_frame {
    const msgpack_object *object;
    uint32_t index;
    int packed;
    int value;
};

/* 1: complete, 0: output buffer too small, -1: terminal conversion error. */
static int msgpack2json(char *buf, int *off, size_t left,
                       const msgpack_object *o, int escape_unicode)
{
    struct msgpack_json_frame *frames;
    struct msgpack_json_frame *frame;
    const msgpack_object *container;
    const msgpack_object *key;
    uint32_t count;
    int depth = 0;
    int warned = FLB_FALSE;
    int quote_key;
    int ret;

    if (o->type != MSGPACK_OBJECT_ARRAY && o->type != MSGPACK_OBJECT_MAP) {
        return msgpack2json_scalar(buf, off, left, o, escape_unicode);
    }

    frames = flb_calloc(FLB_PACK_JSON_MAX_DEPTH, sizeof(*frames));
    if (frames == NULL) {
        errno = ENOMEM;
        return -1;
    }

    while (1) {
        if (o->type == MSGPACK_OBJECT_ARRAY || o->type == MSGPACK_OBJECT_MAP) {
            count = o->type == MSGPACK_OBJECT_ARRAY ? o->via.array.size : o->via.map.size;
            if (count > INT_MAX ||
                (count != 0 && o->type == MSGPACK_OBJECT_ARRAY && o->via.array.ptr == NULL) ||
                (count != 0 && o->type == MSGPACK_OBJECT_MAP && o->via.map.ptr == NULL)) {
                errno = EINVAL;
                ret = -1;
                break;
            }
            if (count != 0 && depth == FLB_PACK_JSON_MAX_DEPTH) {
                msgpack2json_depth_warn(&warned);
                ret = try_to_write(buf, off, left, "null", 4);
            }
            else {
                ret = try_to_write(buf, off, left,
                                   o->type == MSGPACK_OBJECT_ARRAY ? "[" : "{", 1);
                if (ret == 0) {
                    break;
                }
                if (count != 0) {
                    frame = &frames[depth++];
                    frame->object = o;
                    frame->index = 0;
                    frame->packed = 0;
                    frame->value = FLB_FALSE;
                    goto next_child;
                }
                ret = try_to_write(buf, off, left,
                                   o->type == MSGPACK_OBJECT_ARRAY ? "]" : "}", 1);
            }
        }
        else {
            quote_key = depth > 0 && frames[depth - 1].object->type == MSGPACK_OBJECT_MAP &&
                        !frames[depth - 1].value && o->type != MSGPACK_OBJECT_STR &&
                        o->type != MSGPACK_OBJECT_BIN && o->type != MSGPACK_OBJECT_EXT;
            if (quote_key && !try_to_write(buf, off, left, "\"", 1)) {
                ret = 0;
                break;
            }
            ret = msgpack2json_scalar(buf, off, left, o, escape_unicode);
            if (ret > 0 && quote_key) {
                ret = try_to_write(buf, off, left, "\"", 1);
            }
        }
        if (ret <= 0) {
            break;
        }

        /* Resume the parent without consuming another C stack frame. */
        while (depth > 0) {
            frame = &frames[depth - 1];
            if (frame->object->type == MSGPACK_OBJECT_MAP && !frame->value) {
                ret = try_to_write(buf, off, left, ":", 1);
                if (ret == 0) {
                    goto done;
                }
                frame->value = FLB_TRUE;
                o = &frame->object->via.map.ptr[frame->index].val;
                goto visit;
            }
            frame->index++;
            frame->packed++;
            frame->value = FLB_FALSE;

next_child:
            container = frame->object;
            count = container->type == MSGPACK_OBJECT_ARRAY ?
                    container->via.array.size : container->via.map.size;
            if (container->type == MSGPACK_OBJECT_MAP) {
                while (frame->index < count) {
                    key = &container->via.map.ptr[frame->index].key;
                    if (key->type == MSGPACK_OBJECT_ARRAY || key->type == MSGPACK_OBJECT_MAP) {
                        errno = EINVAL;
                        ret = -1;
                        goto done;
                    }
                    if (key->type == MSGPACK_OBJECT_STR && key->via.str.size != 0 &&
                        key->via.str.ptr == NULL) {
                        errno = EINVAL;
                        ret = -1;
                        goto done;
                    }
                    if (!key_exists_in_map(*key, *container, frame->index + 1)) {
                        break;
                    }
                    frame->index++;
                }
            }
            if (frame->index < count) {
                if (frame->packed > 0 && !try_to_write(buf, off, left, ",", 1)) {
                    ret = 0;
                    goto done;
                }
                o = container->type == MSGPACK_OBJECT_ARRAY ?
                    &container->via.array.ptr[frame->index] :
                    &container->via.map.ptr[frame->index].key;
                goto visit;
            }
            ret = try_to_write(buf, off, left,
                               container->type == MSGPACK_OBJECT_ARRAY ? "]" : "}", 1);
            if (ret == 0) {
                goto done;
            }
            depth--;
        }
        break;
visit:
        continue;
    }
done:
    flb_free(frames);
    return ret;
}

/*
 * Internal variant used by the growing-buffer wrappers: characters written
 * on success, zero if the buffer is too small, or a negative value for a
 * terminal conversion error.
 */
static int msgpack_to_json_buf(char *json_str, size_t json_size,
                               const msgpack_object *obj, int escape_unicode)
{
    int ret = -1;
    int off = 0;

    if (json_str == NULL || obj == NULL || json_size == 0 || json_size > INT_MAX) {
        errno = EINVAL;
        return -1;
    }

    ret = msgpack2json(json_str, &off, json_size - 1, obj, escape_unicode);
    json_str[off] = '\0';
    return ret > 0 ? off : ret;
}

/**
 *  convert msgpack to JSON string.
 *  This API is similar to snprintf.
 *
 *  @param  json_str  The buffer to fill JSON string.
 *  @param  json_size The size of json_str.
 *  @param  data      The msgpack_unpacked data.
 *  @return success   ? a number characters filled : negative value
 *          (including when the buffer is too small)
 */
int flb_msgpack_to_json(char *json_str, size_t json_size,
                        const msgpack_object *obj, int escape_unicode)
{
    int ret;

    ret = msgpack_to_json_buf(json_str, json_size, obj, escape_unicode);
    return ret > 0 ? ret : -1;
}

flb_sds_t flb_msgpack_raw_to_json_sds(const void *in_buf, size_t in_size, int escape_unicode)
{
    int ret;
    size_t off = 0;
    size_t out_size;
    size_t realloc_size;

    msgpack_unpacked result;
    msgpack_object *root;
    flb_sds_t out_buf;
    flb_sds_t tmp_buf;

    /* buffer size strategy */
    out_size = in_size * FLB_MSGPACK_TO_JSON_INIT_BUFFER_SIZE;
    realloc_size = in_size * FLB_MSGPACK_TO_JSON_REALLOC_BUFFER_SIZE;
    if (realloc_size < 256) {
        realloc_size = 256;
    }

    out_buf = flb_sds_create_size(out_size);
    if (!out_buf) {
        flb_errno();
        return NULL;
    }

    msgpack_unpacked_init(&result);
    ret = msgpack_unpack_next(&result, in_buf, in_size, &off);
    if (ret != MSGPACK_UNPACK_SUCCESS) {
        flb_sds_destroy(out_buf);
        msgpack_unpacked_destroy(&result);
        return NULL;
    }

    root = &result.data;
    while (1) {
        ret = msgpack_to_json_buf(out_buf, out_size, root, escape_unicode);
        if (ret < 0) {
            flb_sds_destroy(out_buf);
            msgpack_unpacked_destroy(&result);
            return NULL;
        }
        if (ret == 0) {
            realloc_size *= 2;
            tmp_buf = flb_sds_increase(out_buf, realloc_size);
            if (tmp_buf) {
                out_buf = tmp_buf;
                out_size = flb_sds_alloc(out_buf);
            }
            else {
                flb_errno();
                flb_sds_destroy(out_buf);
                msgpack_unpacked_destroy(&result);
                return NULL;
            }
        }
        else {
            break;
        }
    }

    msgpack_unpacked_destroy(&result);
    flb_sds_len_set(out_buf, ret);

    return out_buf;
}

/*
 * Given a 'format' string type, return it integer representation. This
 * is used by output plugins that uses pack functions to convert
 * msgpack records to JSON.
 */
int flb_pack_to_json_format_type(const char *str)
{
    if (strcasecmp(str, "msgpack") == 0) {
        return FLB_PACK_JSON_FORMAT_NONE;
    }
    else if (strcasecmp(str, "json") == 0) {
        return FLB_PACK_JSON_FORMAT_JSON;
    }
    else if (strcasecmp(str, "json_stream") == 0) {
        return FLB_PACK_JSON_FORMAT_STREAM;
    }
    else if (strcasecmp(str, "json_lines") == 0) {
        return FLB_PACK_JSON_FORMAT_LINES;
    }
    else if (strcasecmp(str, "otlp_json") == 0) {
        return FLB_PACK_JSON_FORMAT_OTLP;
    }
    else if (strcasecmp(str, "otlp_json_pretty") == 0) {
        return FLB_PACK_JSON_FORMAT_OTLP_PRETTY;
    }

    return -1;
}

/* Given a 'date string type', return it integer representation */
int flb_pack_to_json_date_type(const char *str)
{
    if (strcasecmp(str, "double") == 0) {
        return FLB_PACK_JSON_DATE_DOUBLE;
    }
    else if (strcasecmp(str, "java_sql_timestamp") == 0) {
        return FLB_PACK_JSON_DATE_JAVA_SQL_TIMESTAMP;
    }
    else if (strcasecmp(str, "iso8601") == 0) {
        return FLB_PACK_JSON_DATE_ISO8601;
    }
    else if (strcasecmp(str, "epoch") == 0) {
        return FLB_PACK_JSON_DATE_EPOCH;
    }
    else if (strcasecmp(str, "epoch_ms") == 0 ||
             strcasecmp(str, "epoch_millis") == 0 ||
             strcasecmp(str, "epoch_milliseconds") == 0) {
        return FLB_PACK_JSON_DATE_EPOCH_MS;
    }

    return -1;
}


static int msgpack_pack_formatted_datetime(flb_sds_t out_buf, char time_formatted[], int max_len,
                                           msgpack_packer* tmp_pck, struct flb_time* tms,
                                           const char *date_format,
                                           const char *time_format)
{
    int len;
    size_t s;
    struct tm tm;

    gmtime_r(&tms->tm.tv_sec, &tm);

    s = strftime(time_formatted, max_len,
                 date_format, &tm);
    if (!s) {
        flb_debug("strftime failed in flb_pack_msgpack_to_json_format");
        return 1;
    }

    /* Format the time, use microsecond precision not nanoseconds */
    max_len -= s;
    len = snprintf(&time_formatted[s],
                    max_len,
                    time_format,
                    (uint64_t) tms->tm.tv_nsec / 1000);
    if (len >= max_len) {
        flb_debug("snprintf: %d >= %d in flb_pack_msgpack_to_json_format", len, max_len);
        return 2;
    }
    s += len;
    msgpack_pack_str(tmp_pck, s);
    msgpack_pack_str_body(tmp_pck, time_formatted, s);
    return 0;
}

struct msgpack_prune_frame {
    const msgpack_object *object;
    uint32_t index;
    size_t depth;
    size_t start_offset;
    size_t child_offset;
    struct flb_mp_map_header header;
};

struct msgpack_prune_context {
    msgpack_packer *packer;
    msgpack_sbuffer *sbuffer;
    struct msgpack_prune_frame *frames;
    size_t frame_capacity;
};

static int msgpack_prune_context_init(struct msgpack_prune_context *context,
                                      msgpack_packer *packer,
                                      msgpack_sbuffer *sbuffer)
{
    context->packer = packer;
    context->sbuffer = sbuffer;
    context->frame_capacity = FLB_PACK_PRUNE_INITIAL_DEPTH;
    context->frames = flb_calloc(context->frame_capacity,
                                 sizeof(struct msgpack_prune_frame));
    if (context->frames == NULL) {
        flb_errno();
        return -1;
    }

    return 0;
}

static void msgpack_prune_context_destroy(struct msgpack_prune_context *context)
{
    flb_free(context->frames);
    context->frames = NULL;
}

static int msgpack_prune_context_reserve(struct msgpack_prune_context *context,
                                         size_t required_capacity)
{
    size_t new_capacity;
    struct msgpack_prune_frame *frames;

    if (required_capacity <= context->frame_capacity) {
        return 0;
    }
    if (required_capacity > FLB_PACK_JSON_MAX_DEPTH) {
        return -1;
    }

    new_capacity = context->frame_capacity * 2;
    if (new_capacity < required_capacity) {
        new_capacity = required_capacity;
    }
    if (new_capacity > FLB_PACK_JSON_MAX_DEPTH) {
        new_capacity = FLB_PACK_JSON_MAX_DEPTH;
    }

    frames = flb_realloc(context->frames,
                         new_capacity * sizeof(struct msgpack_prune_frame));
    if (frames == NULL) {
        flb_errno();
        return -1;
    }

    context->frames = frames;
    context->frame_capacity = new_capacity;
    return 0;
}

static int msgpack_prune_pack_scalar(msgpack_packer *packer,
                                     const msgpack_object *object)
{
    if (object->type == MSGPACK_OBJECT_MAP ||
        object->type == MSGPACK_OBJECT_ARRAY) {
        return -1;
    }

    return msgpack_pack_object(packer, *object);
}

/*
 * Repack an object while omitting map entries whose value becomes an empty
 * map. The traversal is iterative because output coroutines have constrained
 * stacks. Empty maps used as array elements are omitted; the remaining
 * elements retain their relative order.
 *
 * Containers at the JSON serializer's maximum depth become nil, matching the
 * serializer's existing truncation behavior without invoking msgpack-c's
 * recursive object packer.
 */
static int msgpack_prune_pack_object(struct msgpack_prune_context *context,
                                     const msgpack_object *object,
                                     size_t initial_depth,
                                     int *empty_map)
{
    int ret;
    int current_empty;
    uint32_t count;
    size_t frame_count;
    size_t object_depth;
    size_t root_offset;
    const msgpack_object *current;
    struct msgpack_prune_frame *frame;

    if (context == NULL || context->packer == NULL ||
        context->sbuffer == NULL || context->frames == NULL ||
        object == NULL || empty_map == NULL) {
        return -1;
    }

    root_offset = context->sbuffer->size;
    frame_count = 0;
    object_depth = initial_depth;
    current = object;
    current_empty = FLB_FALSE;

visit:
    if (current->type == MSGPACK_OBJECT_MAP) {
        count = current->via.map.size;
        if (count != 0 && current->via.map.ptr == NULL) {
            goto error;
        }
        if (count == 0) {
            current_empty = FLB_TRUE;
            goto complete;
        }
        if (object_depth >= FLB_PACK_JSON_MAX_DEPTH) {
            ret = msgpack_pack_nil(context->packer);
            if (ret != 0) {
                goto error;
            }
            current_empty = FLB_FALSE;
            goto complete;
        }
        ret = msgpack_prune_context_reserve(context, frame_count + 1);
        if (ret != 0) {
            goto error;
        }

        frame = &context->frames[frame_count++];
        frame->object = current;
        frame->index = 0;
        frame->depth = object_depth;
        frame->start_offset = context->sbuffer->size;

        ret = flb_mp_map_header_init(&frame->header, context->packer);
        if (ret != 0) {
            goto error;
        }

        frame->child_offset = context->sbuffer->size;
        ret = msgpack_prune_pack_scalar(
                context->packer, &current->via.map.ptr[0].key);
        if (ret != 0) {
            goto error;
        }

        current = &current->via.map.ptr[0].val;
        object_depth = frame->depth + 1;
        goto visit;
    }

    if (current->type == MSGPACK_OBJECT_ARRAY) {
        count = current->via.array.size;
        if (count != 0 && current->via.array.ptr == NULL) {
            goto error;
        }
        if (count == 0) {
            ret = msgpack_pack_array(context->packer, 0);
            if (ret != 0) {
                goto error;
            }
            current_empty = FLB_FALSE;
            goto complete;
        }
        if (object_depth >= FLB_PACK_JSON_MAX_DEPTH) {
            ret = msgpack_pack_nil(context->packer);
            if (ret != 0) {
                goto error;
            }
            current_empty = FLB_FALSE;
            goto complete;
        }
        ret = msgpack_prune_context_reserve(context, frame_count + 1);
        if (ret != 0) {
            goto error;
        }

        frame = &context->frames[frame_count++];
        frame->object = current;
        frame->index = 0;
        frame->depth = object_depth;
        frame->start_offset = context->sbuffer->size;

        ret = flb_mp_array_header_init(&frame->header, context->packer);
        if (ret != 0) {
            goto error;
        }

        frame->child_offset = context->sbuffer->size;
        current = &current->via.array.ptr[0];
        object_depth = frame->depth + 1;
        goto visit;
    }

    ret = msgpack_prune_pack_scalar(context->packer, current);
    if (ret != 0) {
        goto error;
    }
    current_empty = FLB_FALSE;

complete:
    if (frame_count == 0) {
        *empty_map = current_empty;
        return 0;
    }

    frame = &context->frames[frame_count - 1];
    if (frame->object->type == MSGPACK_OBJECT_MAP) {
        if (current_empty == FLB_TRUE) {
            context->sbuffer->size = frame->child_offset;
        }
        else {
            flb_mp_map_header_append(&frame->header);
        }

        frame->index++;
        if (frame->index < frame->object->via.map.size) {
            frame->child_offset = context->sbuffer->size;
            ret = msgpack_prune_pack_scalar(
                    context->packer,
                    &frame->object->via.map.ptr[frame->index].key);
            if (ret != 0) {
                goto error;
            }

            current = &frame->object->via.map.ptr[frame->index].val;
            object_depth = frame->depth + 1;
            goto visit;
        }

        flb_mp_map_header_end(&frame->header);
        current_empty = frame->header.entries == 0;
        if (current_empty == FLB_TRUE) {
            context->sbuffer->size = frame->start_offset;
        }
        frame_count--;
        goto complete;
    }

    if (current_empty == FLB_TRUE) {
        context->sbuffer->size = frame->child_offset;
    }
    else {
        flb_mp_array_header_append(&frame->header);
    }

    frame->index++;
    if (frame->index < frame->object->via.array.size) {
        frame->child_offset = context->sbuffer->size;
        current = &frame->object->via.array.ptr[frame->index];
        object_depth = frame->depth + 1;
        goto visit;
    }

    flb_mp_array_header_end(&frame->header);
    current_empty = FLB_FALSE;
    frame_count--;
    goto complete;

error:
    context->sbuffer->size = root_offset;
    return -1;
}

static int msgpack_prune_pack_map_entry(
                                  struct msgpack_prune_context *context,
                                  struct flb_mp_map_header *map_header,
                                  const msgpack_object *key,
                                  const msgpack_object *value,
                                  size_t value_depth)
{
    int ret;
    int empty_map;
    size_t entry_offset;

    entry_offset = context->sbuffer->size;
    ret = msgpack_prune_pack_scalar(context->packer, key);
    if (ret != 0) {
        context->sbuffer->size = entry_offset;
        return -1;
    }

    ret = msgpack_prune_pack_object(context, value, value_depth, &empty_map);
    if (ret != 0) {
        context->sbuffer->size = entry_offset;
        return -1;
    }

    if (empty_map == FLB_TRUE) {
        context->sbuffer->size = entry_offset;
    }
    else {
        flb_mp_map_header_append(map_header);
    }

    return 0;
}

static int msgpack_prune_pack_string_map_entry(
                                  struct msgpack_prune_context *context,
                                  struct flb_mp_map_header *map_header,
                                  const char *key,
                                  size_t key_length,
                                  const msgpack_object *value,
                                  size_t value_depth)
{
    msgpack_object key_object;

    key_object.type = MSGPACK_OBJECT_STR;
    key_object.via.str.ptr = key;
    key_object.via.str.size = key_length;

    return msgpack_prune_pack_map_entry(context, map_header, &key_object,
                                        value, value_depth);
}

flb_sds_t flb_pack_msgpack_to_json_format_ex(const char *data, uint64_t bytes,
                                             int json_format, int date_format,
                                             flb_sds_t date_key,
                                             int escape_unicode,
                                             int omit_empty_objects)
{
    int i;
    int ret;
    int decoder_initialized;
    char time_formatted[38];
    size_t internal_entry_offset;
    flb_sds_t out_tmp;
    flb_sds_t out_js;
    flb_sds_t out_buf = NULL;
    msgpack_sbuffer tmp_sbuf;
    msgpack_packer tmp_pck;
    msgpack_object *k;
    msgpack_object *v;
    struct flb_time tms;
    struct flb_log_event_decoder log_decoder;
    struct flb_log_event log_event;
    struct flb_mp_map_header mh_array;
    struct flb_mp_map_header mh_map;
    struct flb_mp_map_header mh_internal;
    struct msgpack_prune_context prune_context;

    decoder_initialized = FLB_FALSE;
    memset(&prune_context, 0, sizeof(prune_context));

    /* For json lines and streams mode we need a pre-allocated buffer */
    if (json_format == FLB_PACK_JSON_FORMAT_LINES ||
        json_format == FLB_PACK_JSON_FORMAT_STREAM) {
        out_buf = flb_sds_create_size(bytes + bytes / 4);
        if (!out_buf) {
            flb_errno();
            return NULL;
        }
    }

    /* Create temporary msgpack buffer */
    msgpack_sbuffer_init(&tmp_sbuf);
    msgpack_packer_init(&tmp_pck, &tmp_sbuf, msgpack_sbuffer_write);

    ret = flb_log_event_decoder_init(&log_decoder, (char *) data, bytes);
    if (ret != FLB_EVENT_DECODER_SUCCESS) {
        flb_error("Log event decoder initialization error : %d", ret);
        if (out_buf) {
            flb_sds_destroy(out_buf);
        }
        msgpack_sbuffer_destroy(&tmp_sbuf);
        return NULL;
    }
    decoder_initialized = FLB_TRUE;

    if (omit_empty_objects == FLB_TRUE) {
        ret = msgpack_prune_context_init(&prune_context, &tmp_pck, &tmp_sbuf);
        if (ret != 0) {
            goto error;
        }
    }

    /*
     * If the format is the original msgpack style of one big array,
     * registrate the array, otherwise is not necessary. FYI, original format:
     *
     * [
     *   [timestamp, map],
     *   [timestamp, map],
     *   [T, M]...
     * ]
     */
    if (json_format == FLB_PACK_JSON_FORMAT_JSON) {
        /* register the array. Note must be finalized with flb_mp_map_header_end() */
        flb_mp_array_header_init(&mh_array, &tmp_pck);
    }

    /* Iterate log records */
    while ((ret = flb_log_event_decoder_next(&log_decoder, &log_event)) == FLB_EVENT_DECODER_SUCCESS) {
        if (json_format == FLB_PACK_JSON_FORMAT_JSON) {
            /* register a new entry for the array entry */
            flb_mp_array_header_append(&mh_array);
        }
        tms = log_event.timestamp;

        /* initialize the map for the record key/values */
        flb_mp_map_header_init(&mh_map, &tmp_pck);

        /* date key */
        if (date_key != NULL) {
            flb_mp_array_header_append(&mh_map);

            /* Append date key */
            msgpack_pack_str(&tmp_pck, flb_sds_len(date_key));
            msgpack_pack_str_body(&tmp_pck, date_key, flb_sds_len(date_key));

            /* Append date value */
            switch (date_format) {
            case FLB_PACK_JSON_DATE_DOUBLE:
                msgpack_pack_double(&tmp_pck, flb_time_to_double(&tms));
                break;
            case FLB_PACK_JSON_DATE_JAVA_SQL_TIMESTAMP:
                if (msgpack_pack_formatted_datetime(out_buf, time_formatted, sizeof(time_formatted), &tmp_pck, &tms,
                                                    FLB_PACK_JSON_DATE_JAVA_SQL_TIMESTAMP_FMT, ".%06" PRIu64)) {
                    goto error;
                }
                break;
            case FLB_PACK_JSON_DATE_ISO8601:
                if (msgpack_pack_formatted_datetime(out_buf, time_formatted, sizeof(time_formatted), &tmp_pck, &tms,
                                                    FLB_PACK_JSON_DATE_ISO8601_FMT, ".%06" PRIu64 "Z")) {
                    goto error;
                }
                break;
            case FLB_PACK_JSON_DATE_EPOCH:
                msgpack_pack_uint64(&tmp_pck, (long long unsigned)(tms.tm.tv_sec));
                break;
            case FLB_PACK_JSON_DATE_EPOCH_MS:
                msgpack_pack_uint64(&tmp_pck, flb_time_to_millisec(&tms));
                break;
            }
        }

        /* register __internal__ data that comes from the group information */
        if ((log_event.group_attributes && log_event.group_attributes->type == MSGPACK_OBJECT_MAP && log_event.group_attributes->via.map.size > 0) ||
            (log_event.metadata && log_event.metadata->type == MSGPACK_OBJECT_MAP && log_event.metadata->via.map.size > 0)) {

            if (omit_empty_objects == FLB_FALSE) {
                flb_mp_map_header_append(&mh_map);
            }
            else {
                internal_entry_offset = tmp_sbuf.size;
            }
            msgpack_pack_str(&tmp_pck, 12);
            msgpack_pack_str_body(&tmp_pck, "__internal__", 12);

            ret = flb_mp_map_header_init(&mh_internal, &tmp_pck);
            if (ret != 0) {
                goto error;
            }

            /*
             * group metadata: the JSON export of this record do not aim to be re-assembled into a Fluent pipeline,
             * actually it is a generic JSON representation of the log record. For this reason, we need to add the group
             * metadata to the JSON output.
             *
             * Just leaving this code commented as a reference...
             */

            /*
             * if (log_event.group_metadata != NULL) {
             *    flb_mp_map_header_append(&mh_internal);
             *    msgpack_pack_str(&tmp_pck, 14);
             *    msgpack_pack_str_body(&tmp_pck, "group_metadata", 14);
             *    msgpack_pack_object(&tmp_pck, *log_event.group_metadata);
             * }
             */

            /* Append group attributes */
            if (log_event.group_attributes != NULL) {
                if (omit_empty_objects == FLB_FALSE) {
                    flb_mp_map_header_append(&mh_internal);
                    msgpack_pack_str(&tmp_pck, 16);
                    msgpack_pack_str_body(&tmp_pck, "group_attributes", 16);
                    msgpack_pack_object(&tmp_pck, *log_event.group_attributes);
                }
                else {
                    ret = msgpack_prune_pack_string_map_entry(
                            &prune_context, &mh_internal,
                            "group_attributes", 16,
                            log_event.group_attributes, 2);
                    if (ret != 0) {
                        goto error;
                    }
                }
            }

            /* log/record metadata if exists */
            if (log_event.metadata != NULL) {
                if (omit_empty_objects == FLB_FALSE) {
                    flb_mp_map_header_append(&mh_internal);
                    msgpack_pack_str(&tmp_pck, 12);
                    msgpack_pack_str_body(&tmp_pck, "log_metadata", 12);
                    msgpack_pack_object(&tmp_pck, *log_event.metadata);
                }
                else {
                    ret = msgpack_prune_pack_string_map_entry(
                            &prune_context, &mh_internal,
                            "log_metadata", 12,
                            log_event.metadata, 2);
                    if (ret != 0) {
                        goto error;
                    }
                }
            }

            /* finalize the internal map */
            flb_mp_map_header_end(&mh_internal);
            if (omit_empty_objects == FLB_TRUE &&
                mh_internal.entries == 0) {
                tmp_sbuf.size = internal_entry_offset;
            }
            else if (omit_empty_objects == FLB_TRUE) {
                flb_mp_map_header_append(&mh_map);
            }
        }

        /* Append keys/values from the log body */
        if (log_event.body != NULL) {
            if (log_event.body->type == MSGPACK_OBJECT_MAP) {
                for (i = 0; i < log_event.body->via.map.size; i++) {
                    k = &log_event.body->via.map.ptr[i].key;
                    v = &log_event.body->via.map.ptr[i].val;

                    if (omit_empty_objects == FLB_FALSE) {
                        flb_mp_map_header_append(&mh_map);
                        msgpack_pack_object(&tmp_pck, *k);
                        msgpack_pack_object(&tmp_pck, *v);
                    }
                    else {
                        ret = msgpack_prune_pack_map_entry(
                                &prune_context, &mh_map, k, v, 1);
                        if (ret != 0) {
                            goto error;
                        }
                    }
                }

                flb_mp_map_header_end(&mh_map);
            }
            else {
                if (omit_empty_objects == FLB_FALSE) {
                    /* for any other data type, nest the content inside log */
                    flb_mp_map_header_append(&mh_map);
                    msgpack_pack_str(&tmp_pck, 4);
                    msgpack_pack_str_body(&tmp_pck, "log", 3);
                    msgpack_pack_object(&tmp_pck, *log_event.body);
                }
                else {
                    ret = msgpack_prune_pack_string_map_entry(
                            &prune_context, &mh_map, "log", 3,
                            log_event.body, 1);
                    if (ret != 0) {
                        goto error;
                    }
                }

                flb_mp_map_header_end(&mh_map);
            }
        }

        /*
         * If the format is the original msgpack style, just continue since
         * we don't care about separator or JSON convertion at this point.
         */
        if (json_format == FLB_PACK_JSON_FORMAT_JSON) {
            continue;
        }

        /*
         * Here we handle two types of records concatenation:
         *
         * FLB_PACK_JSON_FORMAT_LINES: add  breakline (\n) after each record
         *
         *
         *     {'ts':abc,'k1':1}
         *     {'ts':abc,'k1':2}
         *     {N}
         *
         * FLB_PACK_JSON_FORMAT_STREAM: no separators, e.g:
         *
         *     {'ts':abc,'k1':1}{'ts':abc,'k1':2}{N}
         */
        if (json_format == FLB_PACK_JSON_FORMAT_LINES ||
            json_format == FLB_PACK_JSON_FORMAT_STREAM) {

            /* Encode current record into JSON in a temporary variable */
            out_js = flb_msgpack_raw_to_json_sds(tmp_sbuf.data, tmp_sbuf.size, escape_unicode);
            if (!out_js) {
                goto error;
            }

            /*
             * One map record has been converted, now append it to the
             * outgoing out_buf sds variable.
             */
            out_tmp = flb_sds_cat(out_buf, out_js, flb_sds_len(out_js));
            if (!out_tmp) {
                flb_sds_destroy(out_js);
                goto error;
            }

            /* Release temporary json sds buffer */
            flb_sds_destroy(out_js);

            /* If a realloc happened, check the returned address */
            if (out_tmp != out_buf) {
                out_buf = out_tmp;
            }

            /* Append the breakline only for json lines mode */
            if (json_format == FLB_PACK_JSON_FORMAT_LINES) {
                out_tmp = flb_sds_cat(out_buf, "\n", 1);
                if (!out_tmp) {
                    goto error;
                }
                if (out_tmp != out_buf) {
                    out_buf = out_tmp;
                }
            }
            msgpack_sbuffer_clear(&tmp_sbuf);
        }
    }

    /* destroy the decoder */
    flb_log_event_decoder_destroy(&log_decoder);
    decoder_initialized = FLB_FALSE;

    /* finalize the main array */
    if (json_format == FLB_PACK_JSON_FORMAT_JSON) {
        flb_mp_array_header_end(&mh_array);
    }

    /* Format to JSON */
    if (json_format == FLB_PACK_JSON_FORMAT_JSON) {
        out_buf = flb_msgpack_raw_to_json_sds(tmp_sbuf.data, tmp_sbuf.size, escape_unicode);
        msgpack_sbuffer_destroy(&tmp_sbuf);
        if (!out_buf) {
            msgpack_prune_context_destroy(&prune_context);
            return NULL;
        }
    }
    else {
        msgpack_sbuffer_destroy(&tmp_sbuf);
    }

    if (out_buf && flb_sds_len(out_buf) == 0) {
        flb_sds_destroy(out_buf);
        msgpack_prune_context_destroy(&prune_context);
        return NULL;
    }

    msgpack_prune_context_destroy(&prune_context);
    return out_buf;

error:
    msgpack_prune_context_destroy(&prune_context);
    if (decoder_initialized == FLB_TRUE) {
        flb_log_event_decoder_destroy(&log_decoder);
    }
    msgpack_sbuffer_destroy(&tmp_sbuf);
    if (out_buf != NULL) {
        flb_sds_destroy(out_buf);
    }
    return NULL;
}

flb_sds_t flb_pack_msgpack_to_json_format(const char *data, uint64_t bytes,
                                          int json_format, int date_format,
                                          flb_sds_t date_key,
                                          int escape_unicode)
{
    return flb_pack_msgpack_to_json_format_ex(
            data, bytes, json_format, date_format, date_key,
            escape_unicode, FLB_FALSE);
}

/**
 *  convert msgpack to JSON string.
 *  This API is similar to snprintf.
 *  @param  size     Estimated length of json str.
 *  @param  data     The msgpack_unpacked data.
 *  @return success  ? allocated json str ptr : NULL
 */
char *flb_msgpack_to_json_str(size_t size, const msgpack_object *obj, int escape_unicode)
{
    int ret;
    char *buf = NULL;
    char *tmp;

    if (obj == NULL) {
        return NULL;
    }

    if (size <= 0) {
        size = 128;
    }

    buf = flb_malloc(size);
    if (!buf) {
        flb_errno();
        return NULL;
    }

    while (1) {
        ret = msgpack_to_json_buf(buf, size, obj, escape_unicode);
        if (ret < 0) {
            flb_free(buf);
            return NULL;
        }
        if (ret == 0) {
            /* buffer is small. retry.*/
            size *= 2;
            tmp = flb_realloc(buf, size);
            if (tmp) {
                buf = tmp;
            }
            else {
                flb_free(buf);
                flb_errno();
                return NULL;
            }
        }
        else {
            break;
        }
    }

    return buf;
}

int flb_pack_time_now(msgpack_packer *pck)
{
    int ret;
    struct flb_time t;

    flb_time_get(&t);
    ret = flb_time_append_to_msgpack(&t, pck, 0);

    return ret;
}

int flb_msgpack_expand_map(char *map_data, size_t map_size,
                           msgpack_object_kv **kv_arr, size_t kv_arr_len,
                           char** out_buf, size_t *out_size)
{
    msgpack_sbuffer sbuf;
    msgpack_packer  pck;
    msgpack_unpacked result;
    size_t off = 0;
    char *ret_buf;
    size_t map_num;
    size_t i;
    size_t len;

    if (map_data == NULL){
        return -1;
    }

    msgpack_unpacked_init(&result);
    if ((i=msgpack_unpack_next(&result, map_data, map_size, &off)) !=
        MSGPACK_UNPACK_SUCCESS ) {
        msgpack_unpacked_destroy(&result);
        return -1;
    }
    if (result.data.type != MSGPACK_OBJECT_MAP) {
        msgpack_unpacked_destroy(&result);
        return -1;
    }

    len = result.data.via.map.size;

    /*
     * Guard len + kv_arr_len from overflowing size_t.
     *
     * Using `kv_arr_len > SIZE_MAX - len` makes the boundary explicit:
     * equality is allowed (sum == SIZE_MAX), only strictly larger values fail.
     */
    if (kv_arr_len > SIZE_MAX - len) {
        msgpack_unpacked_destroy(&result);
        return -1;
    }

    map_num = kv_arr_len + len;

    if (map_num > UINT32_MAX) {
        msgpack_unpacked_destroy(&result);
        return -1;
    }

    msgpack_sbuffer_init(&sbuf);
    msgpack_packer_init(&pck, &sbuf, msgpack_sbuffer_write);
    msgpack_pack_map(&pck, (uint32_t) map_num);

    for (i=0; i<len; i++) {
        msgpack_pack_object(&pck, result.data.via.map.ptr[i].key);
        msgpack_pack_object(&pck, result.data.via.map.ptr[i].val);
    }
    for (i=0; i<kv_arr_len; i++){
        msgpack_pack_object(&pck, kv_arr[i]->key);
        msgpack_pack_object(&pck, kv_arr[i]->val);
    }
    msgpack_unpacked_destroy(&result);

    *out_size = sbuf.size;
    ret_buf  = flb_malloc(sbuf.size);
    *out_buf = ret_buf;
    if (*out_buf == NULL) {
        flb_errno();
        msgpack_sbuffer_destroy(&sbuf);
        return -1;
    }
    memcpy(*out_buf, sbuf.data, sbuf.size);
    msgpack_sbuffer_destroy(&sbuf);

    return 0;
}

int flb_pack_init(struct flb_config *config)
{
    int ret;

    if (config == NULL) {
        return -1;
    }
    ret = flb_pack_set_null_as_nan(config->convert_nan_to_null);

    return ret;
}
