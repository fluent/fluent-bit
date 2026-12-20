/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2026 The Fluent Bit Authors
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
#include <fluent-bit/flb_input_log.h>
#include <fluent-bit/flb_log_event_decoder.h>
#include "flb_tests_runtime.h"

static int capture_batch(struct flb_input_instance *ins, const char *tag, size_t tag_len,
                         const void *buf, size_t size);

/* Exercise the private decoder with real encoders and a controlled append result. */
#define flb_input_log_append capture_batch
#define in_tensorust_plugin test_tensorust_plugin
#include "../../plugins/in_tensorust/tensorust.c"
#undef in_tensorust_plugin
#undef flb_input_log_append

#define WINDOW(cursor, stale, gap, events)                                          \
    "{\"id\":\"nasa-posts\",\"product\":\"instagram-posts\",\"cursor\":" #cursor   \
    ",\"stale\":" #stale ",\"truncated\":" #gap ",\"events\":[" events "]}"
#define EVENT(seq, initial)                                                       \
    "{\"seq\":" #seq ",\"initial\":" #initial ",\"id\":\"e" #seq "\",\"item\":{}}"

struct capture {
    int fail;
    int calls;
    int count;
    uint64_t seq[3];
    int truncated;
};

static int capture_batch(struct flb_input_instance *ins, const char *tag, size_t tag_len,
                         const void *buf, size_t size)
{
    int ret;
    struct capture *out = ins->context;
    struct flb_log_event_decoder decoder;
    struct flb_log_event record;
    msgpack_object *event;
    msgpack_object *seq;
    msgpack_object *gap;

    out->calls++;
    if (out->fail) {
        return -1;
    }
    ret = flb_log_event_decoder_init(&decoder, (char *) buf, size);
    TEST_ASSERT(ret == FLB_EVENT_DECODER_SUCCESS);
    while (flb_log_event_decoder_next(&decoder, &record) == FLB_EVENT_DECODER_SUCCESS) {
        event = field(record.body, "event", MSGPACK_OBJECT_MAP);
        gap = field(record.body, "truncated", MSGPACK_OBJECT_BOOLEAN);
        TEST_ASSERT(event && gap);
        seq = field(event, "seq", MSGPACK_OBJECT_POSITIVE_INTEGER);
        TEST_ASSERT(seq && out->count < 3);
        out->seq[out->count++] = seq->via.u64;
        out->truncated = gap->via.boolean;
    }
    flb_log_event_decoder_destroy(&decoder);
    return 0;
}

static int read_window(struct tensorust *ctx, const char *json)
{
    return decode_window(ctx, json, strlen(json));
}

static void test_chronological_batches(void)
{
    struct capture out = {0};
    struct flb_input_instance ins = {.context = &out};
    struct tensorust ctx = {.watch_id = "nasa-posts", .ins = &ins};

    TEST_CHECK((test_tensorust_plugin.flags & FLB_INPUT_NET) != 0);
    TEST_CHECK(read_window(&ctx, WINDOW(2, false, false, EVENT(2, true) "," EVENT(1, true))) == 0);
    TEST_CHECK(ctx.have_cursor && ctx.cursor == 2);
    TEST_CHECK(out.calls == 1 && out.count == 2 && !out.truncated);
    TEST_CHECK(out.seq[0] == 1 && out.seq[1] == 2);
    TEST_CHECK(read_window(&ctx, WINDOW(2, false, false, "")) == 0);
    TEST_CHECK(read_window(&ctx, WINDOW(3, true, false, EVENT(3, false))) == 0);
    TEST_CHECK(out.calls == 1 && ctx.cursor == 2);
    TEST_CHECK(read_window(&ctx, WINDOW(3, false, false, EVENT(3, false))) == 0);
    TEST_CHECK(out.calls == 2 && out.count == 3 && out.seq[2] == 3 && ctx.cursor == 3);
}

static void test_gap_and_reset(void)
{
    struct capture out = {0};
    struct flb_input_instance ins = {.context = &out};
    struct tensorust ctx = {.watch_id = "nasa-posts", .ins = &ins, .cursor = 2, .have_cursor = 1};

    TEST_CHECK(read_window(&ctx, WINDOW(7, false, true, EVENT(7, false))) == 0);
    TEST_CHECK(out.count == 1 && out.seq[0] == 7 && out.truncated && ctx.cursor == 7);
    TEST_CHECK(read_window(&ctx, WINDOW(1, false, true, EVENT(1, true))) == 0);
    TEST_CHECK(out.count == 2 && out.seq[1] == 1 && out.truncated && ctx.cursor == 1);
}

static void test_reject_and_retry(void)
{
    struct capture out = {0};
    struct flb_input_instance ins = {.context = &out};
    struct tensorust ctx = {.watch_id = "nasa-posts", .ins = &ins, .cursor = 2, .have_cursor = 1};
    const char *next = WINDOW(3, false, false, EVENT(3, false));

    TEST_CHECK(read_window(&ctx, "{}") != 0);
    TEST_CHECK(read_window(&ctx, WINDOW(3, false, false, "")) != 0);
    TEST_CHECK(read_window(&ctx, WINDOW(3, false, false, EVENT(4, false))) != 0);
    TEST_CHECK(read_window(&ctx, WINDOW(4, false, false, "{}," EVENT(3, false))) != 0);
    TEST_CHECK(out.calls == 0 && ctx.cursor == 2);
    out.fail = 1;
    TEST_CHECK(read_window(&ctx, next) != 0);
    TEST_CHECK(out.calls == 1 && ctx.cursor == 2);
    out.fail = 0;
    TEST_CHECK(read_window(&ctx, next) == 0);
    TEST_CHECK(out.calls == 2 && out.count == 1 && out.seq[0] == 3 && ctx.cursor == 3);
}

TEST_LIST = {
    {"chronological_batches", test_chronological_batches},
    {"gap_and_reset", test_gap_and_reset},
    {"reject_and_retry", test_reject_and_retry},
    {0}
};
