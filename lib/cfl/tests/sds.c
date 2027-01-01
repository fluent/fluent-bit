/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  CFL
 *  ===
 *  Copyright (C) 2022 The CFL Authors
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

#include <cfl/cfl.h>
#include <stddef.h>
#include <string.h>
#include "cfl_tests_internal.h"

static void test_sds_header_compatibility()
{
    cfl_sds_t s;
    struct cfl_sds *head;

    TEST_CHECK(CFL_SDS_HEADER_SIZE == sizeof(uint64_t) * 2);
    TEST_CHECK(offsetof(struct cfl_sds, buf) == CFL_SDS_HEADER_SIZE);

    s = cfl_sds_create_size(64);
    TEST_CHECK(s != NULL);
    if (s == NULL) {
        return;
    }

    head = CFL_SDS_HEADER(s);
    TEST_CHECK(head->len == 0);
    TEST_CHECK(head->alloc == 64);
    TEST_CHECK(head->buf == s);
    cfl_sds_destroy(s);
}

static void test_sds_usage()
{
    cfl_sds_t s;

    s = cfl_sds_create("test");
    TEST_CHECK(s != NULL);
    TEST_CHECK(cfl_sds_len(s) == 4);
    TEST_CHECK(cfl_sds_alloc(s) == 4);
    TEST_CHECK(strcmp("test", s) == 0);

    s = cfl_sds_cat(s, ",cat message", 12);
    TEST_CHECK(strcmp("test,cat message", s) == 0);

    cfl_sds_destroy(s);
}

static void test_sds_printf()
{
    int len;
    cfl_sds_t s;
    cfl_sds_t tmp;
    char *str = "0123456789ABCDEFGHIJQLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvewxyz";

    s = cfl_sds_create_size(10);
    tmp = cfl_sds_printf(&s, "%s=%s", str, str);

    len = (strlen(str) * 2) + 1;
    TEST_CHECK(tmp == s);
    TEST_CHECK(cfl_sds_len(s) == len);
    cfl_sds_destroy(s);

    s = cfl_sds_create("prefix");
    TEST_CHECK(s != NULL);

    tmp = cfl_sds_printf(&s, "-%s", str);
    TEST_CHECK(tmp == s);
    TEST_CHECK(cfl_sds_len(s) == strlen("prefix-") + strlen(str));
    TEST_CHECK(strncmp(s, "prefix-", strlen("prefix-")) == 0);
    TEST_CHECK(strcmp(s + strlen("prefix-"), str) == 0);

    cfl_sds_destroy(s);
}

static void test_sds_invalid_inputs()
{
    cfl_sds_t s;
    cfl_sds_t tmp;

    tmp = cfl_sds_create_len("x", -1);
    TEST_CHECK(tmp == NULL);

    s = cfl_sds_create("test");
    TEST_CHECK(s != NULL);
    TEST_CHECK(cfl_sds_len(s) == 4);

    tmp = cfl_sds_cat(s, "x", -1);
    TEST_CHECK(tmp == NULL);
    TEST_CHECK(cfl_sds_len(s) == 4);

    tmp = cfl_sds_cat(NULL, "x", 1);
    TEST_CHECK(tmp == NULL);

    tmp = cfl_sds_cat(s, NULL, 1);
    TEST_CHECK(tmp == NULL);
    TEST_CHECK(cfl_sds_len(s) == 4);

    cfl_sds_set_len(s, 100);
    TEST_CHECK(cfl_sds_len(s) == 4);

    tmp = cfl_sds_printf(NULL, "%s", "x");
    TEST_CHECK(tmp == NULL);

    tmp = cfl_sds_printf(&s, NULL);
    TEST_CHECK(tmp == NULL);
    TEST_CHECK(cfl_sds_len(s) == 4);

    cfl_sds_cat_safe(NULL, "x", 1);
    cfl_sds_destroy(s);
}

static void test_sds_self_append()
{
    cfl_sds_t s;
    cfl_sds_t tmp;

    s = cfl_sds_create("abcdef");
    TEST_CHECK(s != NULL);

    tmp = cfl_sds_cat(s, s, cfl_sds_len(s));
    TEST_CHECK(tmp != NULL);
    s = tmp;

    TEST_CHECK(cfl_sds_len(s) == 12);
    TEST_CHECK(strcmp("abcdefabcdef", s) == 0);

    cfl_sds_destroy(s);
}

static void test_sds_rejects_oversized_in_buffer_slice()
{
    cfl_sds_t s;
    cfl_sds_t tmp;

    s = cfl_sds_create("abcdef");
    TEST_CHECK(s != NULL);

    tmp = cfl_sds_cat(s, s + 4, 4);
    TEST_CHECK(tmp == NULL);
    TEST_CHECK(cfl_sds_len(s) == 6);
    TEST_CHECK(strcmp("abcdef", s) == 0);

    cfl_sds_destroy(s);
}

static void test_sds_in_buffer_slice_boundaries()
{
    cfl_sds_t s;
    cfl_sds_t tmp;

    s = cfl_sds_create("abcdef");
    TEST_CHECK(s != NULL);
    if (s == NULL) {
        return;
    }

    tmp = cfl_sds_cat(s, s + 4, 2);
    TEST_CHECK(tmp != NULL);
    if (tmp == NULL) {
        cfl_sds_destroy(s);
        return;
    }
    s = tmp;

    TEST_CHECK(cfl_sds_len(s) == 8);
    TEST_CHECK(strcmp("abcdefef", s) == 0);
    cfl_sds_destroy(s);

    s = cfl_sds_create("abcdef");
    TEST_CHECK(s != NULL);
    if (s == NULL) {
        return;
    }

    tmp = cfl_sds_cat(s, s + 5, 2);
    TEST_CHECK(tmp == NULL);
    TEST_CHECK(cfl_sds_len(s) == 6);
    TEST_CHECK(strcmp("abcdef", s) == 0);
    cfl_sds_destroy(s);

    s = cfl_sds_create("abcdef");
    TEST_CHECK(s != NULL);
    if (s == NULL) {
        return;
    }

    tmp = cfl_sds_cat(s, s + cfl_sds_alloc(s), 1);
    TEST_CHECK(tmp == NULL);
    TEST_CHECK(cfl_sds_len(s) == 6);
    TEST_CHECK(strcmp("abcdef", s) == 0);
    cfl_sds_destroy(s);
}

/* Appending to an arena string many times leaves a bounded amount behind. */
static void test_sds_arena_growth(void)
{
    int index;
    char seed[1100];
    cfl_sds_t string;
    cfl_sds_t grown;
    struct cfl_arena *arena;

    memset(seed, 'a', sizeof(seed));
    arena = cfl_arena_create(65536);
    TEST_CHECK(arena != NULL);
    string = cfl_sds_create_len_in(arena, seed, sizeof(seed));
    TEST_CHECK(string != NULL);

    for (index = 0; index < 20000 && string != NULL; index++) {
        grown = cfl_sds_cat(string, "b", 1);
        TEST_CHECK(grown != NULL);
        string = grown;
    }
    TEST_CHECK(string != NULL && cfl_sds_len(string) == sizeof(seed) + 20000);
    TEST_CHECK(string != NULL && string[sizeof(seed) + 19999] == 'b' && string[0] == 'a');

    /* a 21 KiB string: one copy per append would be hundreds of megabytes */
    TEST_CHECK(cfl_arena_bytes_reserved(arena) < 1024 * 1024);
    TEST_MSG("reserved %zu bytes", cfl_arena_bytes_reserved(arena));

    cfl_arena_destroy(arena);
}

TEST_LIST = {
    {"test_sds_arena_growth", test_sds_arena_growth},
    { "sds_header_compatibility", test_sds_header_compatibility},
    { "sds_usage" , test_sds_usage},
    { "sds_printf", test_sds_printf},
    { "sds_invalid_inputs", test_sds_invalid_inputs},
    { "sds_self_append", test_sds_self_append},
    { "sds_rejects_oversized_in_buffer_slice", test_sds_rejects_oversized_in_buffer_slice},
    { "sds_in_buffer_slice_boundaries", test_sds_in_buffer_slice_boundaries},
    { 0 }
};
