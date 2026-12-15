/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  CMetrics
 *  ========
 *  Copyright 2026 The CMetrics Authors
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

#ifndef CMT_ENCODE_VALUE_H
#define CMT_ENCODE_VALUE_H

#include <math.h>
#include <stddef.h>
#include <stdio.h>

/*
 * Token styles available for non-finite doubles. Every text protocol spells
 * them differently, so each encoder picks the one matching its format.
 */
#define CMT_DOUBLE_NAME_JSON        0   /* ProtoJSON: "Infinity", "-Infinity" */
#define CMT_DOUBLE_NAME_PROMETHEUS  1   /* exposition format: "+Inf", "-Inf" */

/*
 * Canonical text for a non-finite double, or NULL when the value is finite.
 * snprintf() renders these as "nan"/"inf", which no consumer of our output
 * formats accepts: Prometheus requires exactly NaN/+Inf/-Inf in sample values,
 * and a bare nan/inf token makes a JSON document unparseable, so every encoder
 * must resolve them before formatting a number. Lengths come from the literals
 * so they cannot drift out of sync with the returned pointer.
 */
static inline const char *cmt_double_non_finite_name(double value, int style,
                                                     size_t *length)
{
    if (isnan(value)) {
        *length = sizeof("NaN") - 1;
        return "NaN";
    }

    if (!isinf(value)) {
        *length = 0;
        return NULL;
    }

    if (style == CMT_DOUBLE_NAME_PROMETHEUS) {
        if (value < 0) {
            *length = sizeof("-Inf") - 1;
            return "-Inf";
        }

        *length = sizeof("+Inf") - 1;
        return "+Inf";
    }

    if (value < 0) {
        *length = sizeof("-Infinity") - 1;
        return "-Infinity";
    }

    *length = sizeof("Infinity") - 1;
    return "Infinity";
}

/*
 * Write `value` into `buf` with `format`, a conversion that takes one double
 * such as "%g" or "%.17g", and return the length like snprintf(). A non-finite
 * value is written with the canonical name for `style` instead, so an encoder
 * keeps the rendering it has always used for finite numbers while never
 * emitting the "nan"/"inf" tokens its format cannot carry. An encoder whose
 * format cannot represent these values at all must check them with
 * cmt_double_non_finite_name() first and leave them out.
 */
static inline int cmt_double_snprintf(char *buf, size_t buf_size, double value,
                                      int style, const char *format)
{
    const char *name;
    size_t      name_length;

    name = cmt_double_non_finite_name(value, style, &name_length);

    if (name != NULL) {
        return snprintf(buf, buf_size, "%.*s", (int) name_length, name);
    }

    return snprintf(buf, buf_size, format, value);
}

#endif
