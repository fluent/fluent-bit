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

#ifndef FLB_STR_H
#define FLB_STR_H

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_macros.h>
#include <fluent-bit/flb_mem.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

/*
 * Rendering modes for flb_str_print_double(). FLB_DOUBLE_FMT_DECIMAL keeps one
 * fractional digit when the value is integral so a float stays recognisable as
 * such ("3.0"), which is how log records have always shown them.
 * FLB_DOUBLE_FMT_PLAIN prints the shortest representation instead.
 */
#define FLB_DOUBLE_FMT_PLAIN    0
#define FLB_DOUBLE_FMT_DECIMAL  1

/*
 * Casting a double to long long is undefined for non-finite values and once the
 * magnitude reaches |LLONG_MAX|, so callers using that cast to detect an
 * integral value must check the range first.
 *
 * The bounds are deliberately asymmetric: -2^63 is exactly representable both as
 * a double and as int64_t, while +2^63 is not representable as int64_t at all
 * (the largest double below it is 2^63 - 1024).
 */
static inline int flb_double_in_llong_range(double value)
{
    return isfinite(value) &&
           value >= -9223372036854775808.0 &&
           value < 9223372036854775808.0;
}

/*
 * Same rule for uint64_t: the cast is undefined below zero and at or above 2^64.
 * (double) UINT64_MAX rounds up to exactly 2^64, so the bound has to be written
 * as a literal and kept strict (`<`, not `<=`) or the largest value is rejected.
 */
static inline int flb_double_in_uint64_range(double value)
{
    return isfinite(value) &&
           value >= 0.0 &&
           value < 18446744073709551616.0;
}

/*
 * Canonical text for a non-finite double, or NULL when the value is finite.
 * JSON has no number token for these and ProtoJSON spells them with exactly
 * these names, which is what the project emits wherever a double becomes text:
 * snprintf() renders "nan"/"inf", tokens most parsers reject outright. The
 * lengths come from the literals so they cannot drift out of sync.
 */
static inline const char *flb_double_non_finite_name(double value, size_t *length)
{
    if (isnan(value)) {
        *length = sizeof("NaN") - 1;
        return "NaN";
    }

    if (isinf(value)) {
        if (value < 0) {
            *length = sizeof("-Infinity") - 1;
            return "-Infinity";
        }

        *length = sizeof("Infinity") - 1;
        return "Infinity";
    }

    return NULL;
}

/*
 * Write `value` into `buf`, returning the length it needs, like snprintf(). The
 * 16-digit form covers common values and only doubles that would lose bits
 * escalate to 17 digits, so the text always reads back as the same value.
 *
 * Non-finite values are written with the canonical names above. A caller that
 * must emit JSON null instead resolves those before reaching here.
 */
static inline int flb_str_print_double(char *buf, size_t buf_size, double value,
                                       int mode)
{
    const char *non_finite;
    size_t      non_finite_length;
    int         len;

    if (buf == NULL || buf_size == 0) {
        return -1;
    }

    non_finite = flb_double_non_finite_name(value, &non_finite_length);
    if (non_finite != NULL) {
        return snprintf(buf, buf_size, "%.*s", (int) non_finite_length,
                        non_finite);
    }

    if (mode == FLB_DOUBLE_FMT_DECIMAL && flb_double_in_llong_range(value) &&
        value == (double)(long long int) value) {
        return snprintf(buf, buf_size, "%.1f", value);
    }

    len = snprintf(buf, buf_size, "%.16g", value);

    if (isfinite(value) && len > 0 && (size_t) len < buf_size &&
        strtod(buf, NULL) != value) {
        len = snprintf(buf, buf_size, "%.17g", value);
    }

    return len;
}

static inline char *flb_strndup(const char *s, size_t n)
{
    char *str;

    str = (char *) flb_malloc(n + 1);
    if (!str) {
        return NULL;
    }
    memcpy(str, s, n);
    str[n] = '\0';

    return str;
}

static inline char *flb_strdup(const char *s)
{
    return flb_strndup(s, strlen(s));
}

/* emptyval checks whether a string has a non-null value "". */
static inline int flb_str_emptyval(const char *s)
{
    if (s != NULL && strcmp(s, "") == 0) {
        return FLB_TRUE;
    }
    return FLB_FALSE;
}

/*
 Trim the `c` character sequence to the right of the `*str` string and return a copy.
 * @param *str Source string;
 * @param c Character to be trimmed.
 * @returns a new string, which is a trimmed copy of `*str`.
*/
static inline char *flb_rtrim(const char *str, char c) {
    ssize_t pos = strlen(str);

    while(c == str[--pos]);

    if (pos < 0){
        return NULL;
    }

    return flb_strndup(str, pos+1);
}

#endif
