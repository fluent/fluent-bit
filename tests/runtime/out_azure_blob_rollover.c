/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2015-2024 The Fluent Bit Authors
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
#include <fluent-bit/flb_time.h>
#include "flb_tests_runtime.h"
#include "out_azure_blob_mock.h"

/* Tests for 'append_rollover' using a mock Azure Blob server */

#define PAYLOAD "[12345678, {\"log\":\"hello\"}]"

#define FULL_BODY \
    "<?xml version=\"1.0\" encoding=\"utf-8\"?><Error>" \
    "<Code>BlockCountExceedsLimit</Code>" \
    "<Message>The committed block count cannot exceed the maximum limit " \
    "of 50,000 blocks.</Message></Error>"

enum scenario {
    FULL_THEN_FREE,      /* base is full, '.rollover-1' does not exist */
    CREATE_RACE,         /* as above, but the conditional create gets 412 */
    MANY_FULL,           /* base and '.rollover-1' to '-3' are full */
    ALWAYS_FULL          /* every blob is full */
};

static int is_append(const struct mock_request *req)
{
    return strcmp(req->method, "PUT") == 0 &&
           strstr(req->path, "comp=appendblock") != NULL;
}

static struct mock_response mock_azure(struct mock_server *srv,
                                       const struct mock_request *req)
{
    int n;
    int *state = srv->user_data;
    struct mock_response resp = {201, ""};
    struct mock_response full = {409, FULL_BODY};
    struct mock_response missing = {404, ""};

    if (strcmp(req->method, "GET") == 0) {
        resp.status = 200;
        return resp;
    }

    if (!is_append(req)) {
        /* create blob: with the conditional header a racing worker wins */
        if (state[0] == CREATE_RACE &&
            strstr(req->headers, "If-None-Match: *") != NULL) {
            resp.status = 412;
        }
        return resp;
    }

    if (state[0] == ALWAYS_FULL) {
        return full;
    }

    if (strstr(req->path, ".rollover-") == NULL) {
        return full;
    }

    if (state[0] == MANY_FULL) {
        for (n = 1; n <= 3; n++) {
            char key[32];

            snprintf(key, sizeof(key), ".rollover-%d?", n);
            if (strstr(req->path, key) != NULL) {
                return full;
            }
        }
        return resp;
    }

    /* FULL_THEN_FREE and CREATE_RACE: the successor starts missing and is
     * found once it has been created */
    if (state[1] == 0) {
        state[1] = 1;
        return missing;
    }

    return resp;
}

static void run(struct mock_server *srv, const char *rollover, int wait_ms)
{
    int ret;
    int in_ffd;
    int out_ffd;
    char endpoint[64];
    flb_ctx_t *ctx;

    snprintf(endpoint, sizeof(endpoint), "http://127.0.0.1:%d", srv->port);

    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1",
                    "scheduler.base", "1", "scheduler.cap", "1",
                    "log_level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "azure_blob", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   "account_name", "devstoreaccount1",
                   "shared_key", "Zm9vYmFy",
                   "container_name", "c",
                   "emulator_mode", "on",
                   "endpoint", endpoint,
                   "append_rollover", rollover,
                   "retry_limit", "1",
                   NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    flb_lib_push(ctx, in_ffd, (char *) PAYLOAD, strlen(PAYLOAD));
    flb_time_msleep(wait_ms);

    flb_stop(ctx);
    flb_destroy(ctx);
}

void flb_test_rollover_to_new_blob()
{
    int i;
    int created = 0;
    int state[2] = {FULL_THEN_FREE, 0};
    struct mock_server srv;

    TEST_CHECK(mock_start(&srv, mock_azure, state) == 0);
    run(&srv, "on", 2500);

    /* full base blob, missing successor, then the successor accepts it */
    TEST_CHECK(mock_count(&srv, "PUT", "/test?comp=appendblock") == 1);
    TEST_CHECK(mock_count(&srv, "PUT", "/test.rollover-1?comp=appendblock") ==
               2);

    /* the successor is created without clearing an existing blob */
    for (i = 0; i < srv.count; i++) {
        if (strcmp(srv.requests[i].method, "PUT") == 0 &&
            strstr(srv.requests[i].path, "comp=") == NULL &&
            strstr(srv.requests[i].path, "rollover-1") != NULL) {
            TEST_CHECK(strstr(srv.requests[i].headers,
                              "If-None-Match: *") != NULL);
            created++;
        }
        if (is_append(&srv.requests[i]) &&
            strstr(srv.requests[i].path, "rollover-1") != NULL &&
            srv.requests[i].body_len > 0) {
            TEST_CHECK(strstr(srv.requests[i].body, "hello") != NULL);
        }
    }
    TEST_CHECK(created == 1);

    mock_stop(&srv);
}

void flb_test_rollover_create_race()
{
    int state[2] = {CREATE_RACE, 0};
    struct mock_server srv;

    TEST_CHECK(mock_start(&srv, mock_azure, state) == 0);
    run(&srv, "on", 2500);

    /* 412 means another worker created the blob: append to it, no failure */
    TEST_CHECK(mock_count(&srv, "PUT", "/test.rollover-1?comp=appendblock") ==
               2);
    TEST_CHECK(mock_count(&srv, "PUT", "/test.rollover-2") == 0);

    mock_stop(&srv);
}

void flb_test_rollover_skips_full_blobs()
{
    int state[2] = {MANY_FULL, 0};
    struct mock_server srv;

    TEST_CHECK(mock_start(&srv, mock_azure, state) == 0);
    run(&srv, "on", 2500);

    /* one flush walks past every full blob and lands on the first free one */
    TEST_CHECK(mock_count(&srv, "PUT", "/test.rollover-3?comp=appendblock") ==
               1);
    TEST_CHECK(mock_count(&srv, "PUT", "/test.rollover-4?comp=appendblock") ==
               1);

    mock_stop(&srv);
}

void flb_test_rollover_remembers_position()
{
    int state[2] = {ALWAYS_FULL, 0};
    int first;
    int total;
    struct mock_server srv;

    TEST_CHECK(mock_start(&srv, mock_azure, state) == 0);
    run(&srv, "on", 8000);

    /*
     * Every blob is full. The flush is retried, and the retry must continue
     * from the position reached instead of starting at the base blob again,
     * so the base blob is tried exactly once.
     */
    first = mock_count(&srv, "PUT", "/test?comp=appendblock");
    total = mock_count(&srv, "PUT", "comp=appendblock");
    TEST_CHECK(first == 1);
    /* the first attempt walks 129 blobs and the retry walks 129 more */
    TEST_CHECK(total > 129);

    mock_stop(&srv);
}

void flb_test_rollover_disabled()
{
    int state[2] = {FULL_THEN_FREE, 0};
    struct mock_server srv;

    TEST_CHECK(mock_start(&srv, mock_azure, state) == 0);
    run(&srv, "off", 2500);

    /* default behaviour: no move to another blob */
    TEST_CHECK(mock_count(&srv, "PUT", ".rollover-") == 0);
    TEST_CHECK(mock_count(&srv, "PUT", "/test?comp=appendblock") >= 1);

    mock_stop(&srv);
}

TEST_LIST = {
    {"rollover_to_new_blob", flb_test_rollover_to_new_blob},
    {"rollover_create_race", flb_test_rollover_create_race},
    {"rollover_skips_full_blobs", flb_test_rollover_skips_full_blobs},
    {"rollover_remembers_position", flb_test_rollover_remembers_position},
    {"rollover_disabled", flb_test_rollover_disabled},
    {NULL, NULL}
};
