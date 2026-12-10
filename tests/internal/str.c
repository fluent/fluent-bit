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

#include <fluent-bit/flb_str.h>
#include "flb_tests_internal.h"

#include <float.h>
#include <math.h>
#include <string.h>

/*
 * Whatever digits a value needs, the text must read back as the same double:
 * losing bits here is how a record ends up holding a different number than the
 * one that was ingested.
 */
void test_print_double_round_trip()
{
    int i;
    int len;
    int count;
    char buf[64];
    double values[] = {
        0.0, -0.0, 1.0, 3.0, -7.0, 0.1, 1.3, 2.5, 0.30000000000000004,
        1.0 / 3.0, 123456789.5, 1e3, 1e18, -1e18, 1e-3, 1e300, -1e300,
        DBL_MAX, -DBL_MAX, DBL_MIN, 5e-324, 1e-300, 3.141592653589793
    };

    count = (int) (sizeof(values) / sizeof(values[0]));

    for (i = 0; i < count; i++) {
        memset(buf, 0, sizeof(buf));
        len = flb_str_print_double(buf, sizeof(buf), values[i],
                                   FLB_DOUBLE_FMT_PLAIN);

        if (!TEST_CHECK(len > 0 && (size_t) len < sizeof(buf))) {
            TEST_MSG("value %d wrote %d bytes into a %zu byte buffer",
                     i, len, sizeof(buf));
            continue;
        }

        if (!TEST_CHECK(strtod(buf, NULL) == values[i])) {
            TEST_MSG("value %d printed as '%s' reads back differently",
                     i, buf);
        }
    }
}

/*
 * The 16-digit form is not enough for every double. DBL_MAX is the smallest
 * common example: it needs all 17 digits to survive a round trip.
 */
void test_print_double_escalates_precision()
{
    char buf[64];

    memset(buf, 0, sizeof(buf));
    flb_str_print_double(buf, sizeof(buf), DBL_MAX, FLB_DOUBLE_FMT_PLAIN);

    if (!TEST_CHECK(strcmp(buf, "1.7976931348623157e+308") == 0)) {
        TEST_MSG("expected the full 17-digit form, got '%s'", buf);
    }
}

/* Integral values keep a fractional digit only in decimal mode */
void test_print_double_decimal_mode()
{
    char buf[64];

    memset(buf, 0, sizeof(buf));
    flb_str_print_double(buf, sizeof(buf), 3.0, FLB_DOUBLE_FMT_PLAIN);
    TEST_CHECK(strcmp(buf, "3") == 0);

    memset(buf, 0, sizeof(buf));
    flb_str_print_double(buf, sizeof(buf), 3.0, FLB_DOUBLE_FMT_DECIMAL);
    TEST_CHECK(strcmp(buf, "3.0") == 0);

    memset(buf, 0, sizeof(buf));
    flb_str_print_double(buf, sizeof(buf), -2.5, FLB_DOUBLE_FMT_DECIMAL);
    TEST_CHECK(strcmp(buf, "-2.5") == 0);
}

/*
 * Casting to long long is undefined once the magnitude reaches |LLONG_MAX|, so
 * integral values that large must fall through to the plain form instead of
 * being expanded into a huge fixed-point number.
 */
void test_print_double_decimal_out_of_integer_range()
{
    char buf[64];

    memset(buf, 0, sizeof(buf));
    flb_str_print_double(buf, sizeof(buf), 1e300, FLB_DOUBLE_FMT_DECIMAL);
    TEST_CHECK(strcmp(buf, "1e+300") == 0);

    memset(buf, 0, sizeof(buf));
    flb_str_print_double(buf, sizeof(buf), 1e20, FLB_DOUBLE_FMT_DECIMAL);
    if (!TEST_CHECK(strlen(buf) < 16)) {
        TEST_MSG("expected compact form, got '%s'", buf);
    }

    /* the largest double strictly below |LLONG_MAX| is still integral */
    memset(buf, 0, sizeof(buf));
    flb_str_print_double(buf, sizeof(buf), 9223372036854774784.0,
                         FLB_DOUBLE_FMT_DECIMAL);
    if (!TEST_CHECK(strstr(buf, ".") != NULL && strstr(buf, "e") == NULL)) {
        TEST_MSG("expected fixed-point form, got '%s'", buf);
    }

    /* 2^63 is not representable as a long long, so it stays in plain form */
    memset(buf, 0, sizeof(buf));
    flb_str_print_double(buf, sizeof(buf), 9223372036854775807.0,
                         FLB_DOUBLE_FMT_DECIMAL);
    if (!TEST_CHECK(strstr(buf, "e") != NULL)) {
        TEST_MSG("expected scientific form, got '%s'", buf);
    }
}

/*
 * Non-finite values are written with the names every writer shares. The
 * rendering mode must not change them: "nan"/"inf" from snprintf() is what
 * made sinks reject the document.
 */
void test_print_double_non_finite()
{
    int len;
    char buf[64];

    memset(buf, 0, sizeof(buf));
    len = flb_str_print_double(buf, sizeof(buf), NAN, FLB_DOUBLE_FMT_DECIMAL);
    if (!TEST_CHECK(strcmp(buf, "NaN") == 0)) {
        TEST_MSG("got '%s', expected 'NaN'", buf);
    }
    TEST_CHECK(len == 3);

    memset(buf, 0, sizeof(buf));
    len = flb_str_print_double(buf, sizeof(buf), NAN, FLB_DOUBLE_FMT_PLAIN);
    TEST_CHECK(strcmp(buf, "NaN") == 0);

    memset(buf, 0, sizeof(buf));
    len = flb_str_print_double(buf, sizeof(buf), INFINITY,
                               FLB_DOUBLE_FMT_PLAIN);
    if (!TEST_CHECK(strcmp(buf, "Infinity") == 0)) {
        TEST_MSG("got '%s', expected 'Infinity'", buf);
    }
    TEST_CHECK(len == 8);

    memset(buf, 0, sizeof(buf));
    len = flb_str_print_double(buf, sizeof(buf), -INFINITY,
                               FLB_DOUBLE_FMT_DECIMAL);
    if (!TEST_CHECK(strcmp(buf, "-Infinity") == 0)) {
        TEST_MSG("got '%s', expected '-Infinity'", buf);
    }
    TEST_CHECK(len == 9);
}

/* The mapper behind those names: NULL for anything finite */
void test_non_finite_name()
{
    const char *name;
    size_t length;

    name = flb_double_non_finite_name(NAN, &length);
    TEST_CHECK(name != NULL && strcmp(name, "NaN") == 0 && length == 3);

    name = flb_double_non_finite_name(INFINITY, &length);
    TEST_CHECK(name != NULL && strcmp(name, "Infinity") == 0 && length == 8);

    name = flb_double_non_finite_name(-INFINITY, &length);
    TEST_CHECK(name != NULL && strcmp(name, "-Infinity") == 0 && length == 9);

    /* zero keeps its sign out of the picture: both are finite numbers */
    TEST_CHECK(flb_double_non_finite_name(0.0, &length) == NULL);
    TEST_CHECK(flb_double_non_finite_name(-0.0, &length) == NULL);
    TEST_CHECK(flb_double_non_finite_name(DBL_MAX, &length) == NULL);
}

/* The helper reports bad arguments instead of writing through them */
void test_print_double_bad_arguments()
{
    char buf[8];

    TEST_CHECK(flb_str_print_double(NULL, sizeof(buf), 1.0,
                                    FLB_DOUBLE_FMT_PLAIN) == -1);
    TEST_CHECK(flb_str_print_double(buf, 0, 1.0, FLB_DOUBLE_FMT_PLAIN) == -1);
}

void test_print_double_range_helper()
{
    TEST_CHECK(flb_double_in_llong_range(3.0) == FLB_TRUE);
    /* -2^63 is representable as int64_t, +2^63 is not */
    TEST_CHECK(flb_double_in_llong_range(-9223372036854775808.0) == FLB_TRUE);
    TEST_CHECK(flb_double_in_llong_range(9223372036854775808.0) == FLB_FALSE);
    /* the largest double strictly below 2^63 still converts */
    TEST_CHECK(flb_double_in_llong_range(9223372036854774784.0) == FLB_TRUE);
    TEST_CHECK(flb_double_in_llong_range(NAN) == FLB_FALSE);
    TEST_CHECK(flb_double_in_llong_range(INFINITY) == FLB_FALSE);
}

void test_print_double_uint_range_helper()
{
    TEST_CHECK(flb_double_in_uint64_range(0.0) == FLB_TRUE);
    TEST_CHECK(flb_double_in_uint64_range(-0.0) == FLB_TRUE);
    TEST_CHECK(flb_double_in_uint64_range(3.0) == FLB_TRUE);

    /*
     * UINT64_MAX is not representable: it rounds up to exactly 2^64, so the
     * largest double that converts is 2^64 - 2048 and the bound stays strict.
     */
    TEST_CHECK(flb_double_in_uint64_range(18446744073709549568.0) == FLB_TRUE);
    TEST_CHECK(flb_double_in_uint64_range(18446744073709551616.0) == FLB_FALSE);

    /* negative values are undefined for the unsigned cast, not wrapped */
    TEST_CHECK(flb_double_in_uint64_range(-1.0) == FLB_FALSE);
    TEST_CHECK(flb_double_in_uint64_range(NAN) == FLB_FALSE);
    TEST_CHECK(flb_double_in_uint64_range(INFINITY) == FLB_FALSE);
    TEST_CHECK(flb_double_in_uint64_range(-INFINITY) == FLB_FALSE);
}

TEST_LIST = {
    {"print_double_round_trip", test_print_double_round_trip},
    {"print_double_escalates_precision", test_print_double_escalates_precision},
    {"print_double_decimal_mode", test_print_double_decimal_mode},
    {"print_double_decimal_out_of_integer_range",
     test_print_double_decimal_out_of_integer_range},
    {"print_double_non_finite", test_print_double_non_finite},
    {"non_finite_name", test_non_finite_name},
    {"print_double_bad_arguments", test_print_double_bad_arguments},
    {"print_double_range_helper", test_print_double_range_helper},
    {"print_double_uint_range_helper", test_print_double_uint_range_helper},
    {0}
};
