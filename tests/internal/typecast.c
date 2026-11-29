/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2019-2021 The Fluent Bit Authors
 *  Copyright (C) 2015-2018 Treasure Data Inc.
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

#include <fluent-bit/flb_typecast.h>
#include "flb_tests_internal.h"
#include <inttypes.h>
#include <math.h>
#include <msgpack.h>
#include <string.h>

void str_to_int()
{
    char *input = "1234";
        
    msgpack_sbuffer sbuf;
    msgpack_packer  pck;
    msgpack_unpacked result;
    size_t off = 0;

    struct flb_typecast_rule *rule = NULL;
    struct flb_typecast_value *val = NULL;

    /* create input object */
    msgpack_sbuffer_init(&sbuf);
    msgpack_packer_init(&pck, &sbuf, msgpack_sbuffer_write);

    msgpack_pack_str(&pck, strlen(input));
    msgpack_pack_str_body(&pck, input, strlen(input));

    msgpack_unpacked_init(&result);
    msgpack_unpack_next(&result, sbuf.data, sbuf.size, &off);

    /* create rule */
    rule = flb_typecast_rule_create("string", 6, "int", 3);
    if (!TEST_CHECK(rule != NULL)) {
        TEST_MSG("failed to create rule");
        exit(EXIT_FAILURE);
    }

    val = flb_typecast_value_create(result.data, rule);
    if(!TEST_CHECK(val != NULL)){
        TEST_MSG("failed to create value");
        exit(EXIT_FAILURE);
    }

    TEST_CHECK(val->type == FLB_TYPECAST_TYPE_INT);
    if(!TEST_CHECK(val->val.i_num == 1234)) {
        TEST_MSG("got %ld. expect 1234", val->val.i_num);
    }

    flb_typecast_rule_destroy(rule);
    flb_typecast_value_destroy(val);

    msgpack_sbuffer_destroy(&sbuf);
    msgpack_unpacked_destroy(&result);
}

void int_to_str()
{
    int input = 1234;
        
    msgpack_sbuffer sbuf;
    msgpack_packer  pck;
    msgpack_unpacked result;
    size_t off = 0;

    struct flb_typecast_rule *rule = NULL;
    struct flb_typecast_value *val = NULL;

    /* create input object */
    msgpack_sbuffer_init(&sbuf);
    msgpack_packer_init(&pck, &sbuf, msgpack_sbuffer_write);

    msgpack_pack_int64(&pck, input);

    msgpack_unpacked_init(&result);
    msgpack_unpack_next(&result, sbuf.data, sbuf.size, &off);

    /* create rule */
    rule = flb_typecast_rule_create("int", 3, "string", 6);
    if (!TEST_CHECK(rule != NULL)) {
        TEST_MSG("failed to create rule");
        exit(EXIT_FAILURE);
    }

    val = flb_typecast_value_create(result.data, rule);
    if(!TEST_CHECK(val != NULL)){
        TEST_MSG("failed to create value");
        exit(EXIT_FAILURE);
    }

    TEST_CHECK(val->type == FLB_TYPECAST_TYPE_STR);
    if(!TEST_CHECK(!strcmp(val->val.str, "1234"))) {
        TEST_MSG("got %s. expect \"1234\"", val->val.str);
    }

    flb_typecast_rule_destroy(rule);
    flb_typecast_value_destroy(val);

    msgpack_sbuffer_destroy(&sbuf);
    msgpack_unpacked_destroy(&result);
}

void bool_to_str()
{
    msgpack_sbuffer sbuf;
    msgpack_packer  pck;
    msgpack_unpacked result;
    size_t off = 0;

    struct flb_typecast_rule *rule = NULL;
    struct flb_typecast_value *val = NULL;

    /* create input object */
    msgpack_sbuffer_init(&sbuf);
    msgpack_packer_init(&pck, &sbuf, msgpack_sbuffer_write);

    msgpack_pack_true(&pck);

    msgpack_unpacked_init(&result);
    msgpack_unpack_next(&result, sbuf.data, sbuf.size, &off);

    /* create rule */
    rule = flb_typecast_rule_create("bool", 4, "string", 6);
    if (!TEST_CHECK(rule != NULL)) {
        TEST_MSG("failed to create rule");
        exit(EXIT_FAILURE);
    }

    val = flb_typecast_value_create(result.data, rule);
    if(!TEST_CHECK(val != NULL)){
        TEST_MSG("failed to create value");
        exit(EXIT_FAILURE);
    }

    TEST_CHECK(val->type == FLB_TYPECAST_TYPE_STR);
    if(!TEST_CHECK(!strcmp(val->val.str, "true"))) {
        TEST_MSG("got %s. expect \"true\"", val->val.str);
    }

    flb_typecast_rule_destroy(rule);
    flb_typecast_value_destroy(val);

    msgpack_sbuffer_destroy(&sbuf);
    msgpack_unpacked_destroy(&result);
}

void str_to_bool()
{
    char *input = "true";
        
    msgpack_sbuffer sbuf;
    msgpack_packer  pck;
    msgpack_unpacked result;
    size_t off = 0;

    struct flb_typecast_rule *rule = NULL;
    struct flb_typecast_value *val = NULL;

    /* create input object */
    msgpack_sbuffer_init(&sbuf);
    msgpack_packer_init(&pck, &sbuf, msgpack_sbuffer_write);

    msgpack_pack_str(&pck, strlen(input));
    msgpack_pack_str_body(&pck, input, strlen(input));

    msgpack_unpacked_init(&result);
    msgpack_unpack_next(&result, sbuf.data, sbuf.size, &off);

    /* create rule */
    rule = flb_typecast_rule_create("string", 6, "bool", 4);
    if (!TEST_CHECK(rule != NULL)) {
        TEST_MSG("failed to create rule");
        exit(EXIT_FAILURE);
    }

    val = flb_typecast_value_create(result.data, rule);
    if(!TEST_CHECK(val != NULL)){
        TEST_MSG("failed to create value");
        exit(EXIT_FAILURE);
    }

    TEST_CHECK(val->type == FLB_TYPECAST_TYPE_BOOL);
    if(!TEST_CHECK(val->val.boolean == FLB_TRUE)) {
        TEST_MSG("got %d. expect FLB_TRUE", val->val.boolean);
    }

    flb_typecast_rule_destroy(rule);
    flb_typecast_value_destroy(val);

    msgpack_sbuffer_destroy(&sbuf);
    msgpack_unpacked_destroy(&result);
}

void str_to_hex()
{
    char *input = "0xdeadbeef";
        
    msgpack_sbuffer sbuf;
    msgpack_packer  pck;
    msgpack_unpacked result;
    size_t off = 0;

    struct flb_typecast_rule *rule = NULL;
    struct flb_typecast_value *val = NULL;

    /* create input object */
    msgpack_sbuffer_init(&sbuf);
    msgpack_packer_init(&pck, &sbuf, msgpack_sbuffer_write);

    msgpack_pack_str(&pck, strlen(input));
    msgpack_pack_str_body(&pck, input, strlen(input));

    msgpack_unpacked_init(&result);
    msgpack_unpack_next(&result, sbuf.data, sbuf.size, &off);

    /* create rule */
    rule = flb_typecast_rule_create("string", 6, "hex", 3);
    if (!TEST_CHECK(rule != NULL)) {
        TEST_MSG("failed to create rule");
        exit(EXIT_FAILURE);
    }

    val = flb_typecast_value_create(result.data, rule);
    if(!TEST_CHECK(val != NULL)){
        TEST_MSG("failed to create value");
        exit(EXIT_FAILURE);
    }

    TEST_CHECK(val->type == FLB_TYPECAST_TYPE_HEX);
    if(!TEST_CHECK(val->val.ui_num == 0xdeadbeef)) {
        TEST_MSG("got 0x%lx. expect 0xdeadbeef", val->val.ui_num);
    }

    flb_typecast_rule_destroy(rule);
    flb_typecast_value_destroy(val);

    msgpack_sbuffer_destroy(&sbuf);
    msgpack_unpacked_destroy(&result);
}

void str_to_float()
{
    char *input = "1234.567";
        
    msgpack_sbuffer sbuf;
    msgpack_packer  pck;
    msgpack_unpacked result;
    size_t off = 0;

    struct flb_typecast_rule *rule = NULL;
    struct flb_typecast_value *val = NULL;

    /* create input object */
    msgpack_sbuffer_init(&sbuf);
    msgpack_packer_init(&pck, &sbuf, msgpack_sbuffer_write);

    msgpack_pack_str(&pck, strlen(input));
    msgpack_pack_str_body(&pck, input, strlen(input));

    msgpack_unpacked_init(&result);
    msgpack_unpack_next(&result, sbuf.data, sbuf.size, &off);

    /* create rule */
    rule = flb_typecast_rule_create("string", 6, "float", 5);
    if (!TEST_CHECK(rule != NULL)) {
        TEST_MSG("failed to create rule");
        exit(EXIT_FAILURE);
    }

    val = flb_typecast_value_create(result.data, rule);
    if(!TEST_CHECK(val != NULL)){
        TEST_MSG("failed to create value");
        exit(EXIT_FAILURE);
    }

    TEST_CHECK(val->type == FLB_TYPECAST_TYPE_FLOAT);
    if(!TEST_CHECK(val->val.d_num == 1234.567)) {
        TEST_MSG("got %f. expect 1234.567", val->val.d_num);
    }

    flb_typecast_rule_destroy(rule);
    flb_typecast_value_destroy(val);

    msgpack_sbuffer_destroy(&sbuf);
    msgpack_unpacked_destroy(&result);
}

void float_to_str()
{
    double input = 1234.567;
        
    msgpack_sbuffer sbuf;
    msgpack_packer  pck;
    msgpack_unpacked result;
    size_t off = 0;

    struct flb_typecast_rule *rule = NULL;
    struct flb_typecast_value *val = NULL;

    /* create input object */
    msgpack_sbuffer_init(&sbuf);
    msgpack_packer_init(&pck, &sbuf, msgpack_sbuffer_write);

    msgpack_pack_float(&pck, input);

    msgpack_unpacked_init(&result);
    msgpack_unpack_next(&result, sbuf.data, sbuf.size, &off);

    /* create rule */
    rule = flb_typecast_rule_create("float", 5, "string", 6);
    if (!TEST_CHECK(rule != NULL)) {
        TEST_MSG("failed to create rule");
        exit(EXIT_FAILURE);
    }

    val = flb_typecast_value_create(result.data, rule);
    if(!TEST_CHECK(val != NULL)){
        TEST_MSG("failed to create value");
        exit(EXIT_FAILURE);
    }

    TEST_CHECK(val->type == FLB_TYPECAST_TYPE_STR);
    if(!TEST_CHECK(strstr(val->val.str, "1234.567") != NULL)) {
        TEST_MSG("got %s. expect \"1234.567\"", val->val.str);
    }

    flb_typecast_rule_destroy(rule);
    flb_typecast_value_destroy(val);

    msgpack_sbuffer_destroy(&sbuf);
    msgpack_unpacked_destroy(&result);
}

/*
 * Convert `input` as a float to `to_type`. Returns the converted value, or NULL
 * when the conversion was refused.
 */
static struct flb_typecast_value *convert_double(double input, const char *to_type)
{
    msgpack_sbuffer sbuf;
    msgpack_packer  pck;
    msgpack_unpacked result;
    size_t off = 0;
    struct flb_typecast_rule *rule = NULL;
    struct flb_typecast_value *val = NULL;

    msgpack_sbuffer_init(&sbuf);
    msgpack_packer_init(&pck, &sbuf, msgpack_sbuffer_write);
    msgpack_pack_double(&pck, input);

    msgpack_unpacked_init(&result);
    msgpack_unpack_next(&result, sbuf.data, sbuf.size, &off);

    rule = flb_typecast_rule_create((char *) "float", 5, (char *) to_type,
                                    strlen(to_type));
    if (rule != NULL) {
        val = flb_typecast_value_create(result.data, rule);
        flb_typecast_rule_destroy(rule);
    }

    msgpack_sbuffer_destroy(&sbuf);
    msgpack_unpacked_destroy(&result);

    return val;
}

/* Values that do fit narrow as they always did: truncation towards zero */
void float_to_int_in_range()
{
    struct flb_typecast_value *val;

    val = convert_double(1234.9, "int");
    if (!TEST_CHECK(val != NULL)) {
        TEST_MSG("1234.9 should convert to int");
    }
    else {
        TEST_CHECK(val->type == FLB_TYPECAST_TYPE_INT);
        if (!TEST_CHECK(val->val.i_num == 1234)) {
            TEST_MSG("got %" PRId64 ". expect 1234", val->val.i_num);
        }
        flb_typecast_value_destroy(val);
    }

    val = convert_double(-0.5, "int");
    if (!TEST_CHECK(val != NULL)) {
        TEST_MSG("-0.5 should convert to int");
    }
    else {
        if (!TEST_CHECK(val->val.i_num == 0)) {
            TEST_MSG("got %" PRId64 ". expect 0", val->val.i_num);
        }
        flb_typecast_value_destroy(val);
    }

    /* the largest double strictly below 2^63 is still representable */
    val = convert_double(9223372036854774784.0, "int");
    if (!TEST_CHECK(val != NULL)) {
        TEST_MSG("2^63 - 1024 should convert to int");
    }
    else {
        if (!TEST_CHECK(val->val.i_num == 9223372036854774784LL)) {
            TEST_MSG("got %" PRId64 ". expect 9223372036854774784",
                     val->val.i_num);
        }
        flb_typecast_value_destroy(val);
    }

    val = convert_double(1234.9, "uint");
    if (!TEST_CHECK(val != NULL)) {
        TEST_MSG("1234.9 should convert to uint");
    }
    else {
        if (!TEST_CHECK(val->val.ui_num == 1234)) {
            TEST_MSG("got %" PRIu64 ". expect 1234", val->val.ui_num);
        }
        flb_typecast_value_destroy(val);
    }
}

/*
 * Narrowing a double that does not fit the target type is undefined behaviour,
 * so it must be refused rather than produce an arbitrary number: NaN and +/-Inf
 * never fit, and neither does anything past the range. The caller keeps the
 * original value when this fails.
 */
void float_to_int_rejects_unrepresentable()
{
    struct flb_typecast_value *val;
    size_t i;
    double rejected[] = {
        NAN, INFINITY, -INFINITY,
        9223372036854775808.0,     /* exactly 2^63 */
        1e300, -1e300
    };

    for (i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
        val = convert_double(rejected[i], "int");
        if (!TEST_CHECK(val == NULL)) {
            TEST_MSG("%g converted to %" PRId64, rejected[i], val->val.i_num);
            flb_typecast_value_destroy(val);
        }
    }
}

void float_to_uint_rejects_unrepresentable()
{
    struct flb_typecast_value *val;
    size_t i;
    double rejected[] = {
        NAN, INFINITY, -INFINITY,
        -1.0,                      /* negative: undefined for the unsigned cast */
        18446744073709551616.0,    /* exactly 2^64, one past UINT64_MAX */
        1e300
    };

    for (i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
        val = convert_double(rejected[i], "uint");
        if (!TEST_CHECK(val == NULL)) {
            TEST_MSG("%g converted to %" PRIu64, rejected[i], val->val.ui_num);
            flb_typecast_value_destroy(val);
        }
    }

    /* 2^64 - 2048 is the largest double that still fits */
    val = convert_double(18446744073709549568.0, "uint");
    if (!TEST_CHECK(val != NULL)) {
        TEST_MSG("2^64 - 2048 should convert to uint");
    }
    else {
        flb_typecast_value_destroy(val);
    }
}

/*
 * A refused conversion must also leave the packer untouched: filter_type_converter
 * reuses one temporary buffer across entries and only clears it on success, so a
 * partial write would land in the next record's value.
 */
void float_to_int_rejection_writes_nothing()
{
    msgpack_sbuffer input_buf;
    msgpack_sbuffer output_buf;
    msgpack_packer pck;
    msgpack_unpacked result;
    struct flb_typecast_rule *rule;
    size_t off = 0;

    msgpack_sbuffer_init(&input_buf);
    msgpack_packer_init(&pck, &input_buf, msgpack_sbuffer_write);
    msgpack_pack_double(&pck, INFINITY);

    msgpack_unpacked_init(&result);
    msgpack_unpack_next(&result, input_buf.data, input_buf.size, &off);

    rule = flb_typecast_rule_create((char *) "float", 5, (char *) "int", 3);
    if (!TEST_CHECK(rule != NULL)) {
        exit(EXIT_FAILURE);
    }

    /* the packer writes into a separate buffer, which must stay empty */
    msgpack_sbuffer_init(&output_buf);
    msgpack_packer_init(&pck, &output_buf, msgpack_sbuffer_write);

    TEST_CHECK(flb_typecast_pack(result.data, rule, &pck) == -1);
    if (!TEST_CHECK(output_buf.size == 0)) {
        TEST_MSG("refused conversion wrote %zu bytes", output_buf.size);
    }

    flb_typecast_rule_destroy(rule);
    msgpack_sbuffer_destroy(&output_buf);
    msgpack_sbuffer_destroy(&input_buf);
    msgpack_unpacked_destroy(&result);
}

TEST_LIST = {
    {"str_to_int",     str_to_int},
    {"int_to_str",     int_to_str},
    {"str_to_float",   str_to_float},
    {"float_to_str",   float_to_str},
    {"bool_to_str",    bool_to_str},
    {"str_to_bool",    str_to_bool},
    {"float_to_int_in_range", float_to_int_in_range},
    {"float_to_int_rejects_unrepresentable",
     float_to_int_rejects_unrepresentable},
    {"float_to_uint_rejects_unrepresentable",
     float_to_uint_rejects_unrepresentable},
    {"float_to_int_rejection_writes_nothing",
     float_to_int_rejection_writes_nothing},
    {"str_to_hex",     str_to_hex},
    {NULL, NULL}
};
