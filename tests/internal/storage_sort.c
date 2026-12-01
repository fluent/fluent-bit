/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_storage.h>

#include <chunkio/cio_chunk.h>

#include "flb_tests_internal.h"

static void check_first(const char *expected, const char *other)
{
    struct cio_chunk a;
    struct cio_chunk b;
    struct cio_chunk *arr[2];

    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));

    a.name = (char *) expected;
    b.name = (char *) other;
    arr[0] = &a;
    arr[1] = &b;

    qsort(arr, 2, sizeof(struct cio_chunk *), flb_storage_chunk_cmp);
    TEST_CHECK(strcmp(arr[0]->name, expected) == 0);
}

/* nsec comparison must be numeric, not lexicographic */
static void test_nsec_numeric()
{
    check_first("100-1700000100.9.flb", "100-1700000100.10.flb");
}

/* pooled names must sort by the timestamp suffix, not by slot number */
static void test_slot_names()
{
    check_first("slot-000001-1700000100.0.flb",
                "slot-000000-1700000200.0.flb");
    check_first("slot-000005-1600000000.0.flb",
                "slot-000002-1700000000.0.flb");

    /* pooled slot vs valid timestamp-bearing fallback name, both orders */
    check_first("12345-1700000100.0.flb",
                "slot-000000-1700000200.0.flb");
    check_first("slot-000000-1700000100.0.flb",
                "12345-1700000200.0.flb");
}

static void test_valid_before_invalid()
{
    check_first("100-1700000100.0.flb", "legacy.flb");
    /* trailing junk must not parse as a valid timestamp */
    check_first("100-1700000100.0.flb", "legacy-1.0junk.flb");
}

static void test_equal_timestamp()
{
    struct cio_chunk a;
    struct cio_chunk b;
    struct cio_chunk *arr[2];

    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));

    a.name = "slot-000000-1700000000.123.flb";
    b.name = "slot-000001-1700000000.123.flb";

    /* equal timestamps fall back to a deterministic lexical order */
    arr[0] = &a;
    arr[1] = &b;
    TEST_CHECK(flb_storage_chunk_cmp(&arr[0], &arr[1]) < 0);

    arr[0] = &b;
    arr[1] = &a;
    TEST_CHECK(flb_storage_chunk_cmp(&arr[0], &arr[1]) > 0);
}

TEST_LIST = {
    { "storage_sort_nsec_numeric",   test_nsec_numeric },
    { "storage_sort_slot_names",     test_slot_names },
    { "storage_sort_valid_invalid",  test_valid_before_invalid },
    { "storage_sort_equal_timestamp", test_equal_timestamp },
    { NULL, NULL }
};
