/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  CMetrics
 *  ========
 *  Copyright 2021-2022 The CMetrics Authors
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
#ifdef __GNUC__
#define _GNU_SOURCE
#endif

#include <cmetrics/cmetrics.h>
#include <cmetrics/cmt_gauge.h>
#include <cmetrics/cmt_counter.h>
#include <cmetrics/cmt_summary.h>
#include <cmetrics/cmt_histogram.h>
#include <cmetrics/cmt_exp_histogram.h>
#include <cmetrics/cmt_metric.h>
#include <cmetrics/cmt_map.h>
#include <cmetrics/cmt_encode_msgpack.h>
#include <cmetrics/cmt_decode_msgpack.h>
#include <cmetrics/cmt_encode_prometheus_remote_write.h>
#include <cmetrics/cmt_encode_prometheus.h>
#include <cmetrics/cmt_encode_opentelemetry.h>
#include <cmetrics/cmt_encode_text.h>
#include <cmetrics/cmt_encode_influx.h>
#include <cmetrics/cmt_encode_splunk_hec.h>
#include <cmetrics/cmt_encode_cloudwatch_emf.h>

#include <limits.h>
#include <mpack/mpack.h>

#include "cmt_tests.h"

static struct cmt *generate_simple_encoder_test_data()
{
    double val;
    uint64_t ts;
    struct cmt *cmt;
    struct cmt_counter *c;

    cmt = cmt_create();

    c = cmt_counter_create(cmt, "kubernetes", "network", "load", "Network load",
                           2, (char *[]) {"hostname", "app"});

    ts = 0;

    cmt_counter_get_val(c, 0, NULL, &val);
    cmt_counter_inc(c, ts, 0, NULL);
    cmt_counter_add(c, ts, 2, 0, NULL);
    cmt_counter_get_val(c, 0, NULL, &val);

    cmt_counter_inc(c, ts, 2, (char *[]) {"localhost", "cmetrics"});
    cmt_counter_get_val(c, 2, (char *[]) {"localhost", "cmetrics"}, &val);
    cmt_counter_add(c, ts, 10.55, 2, (char *[]) {"localhost", "test"});
    cmt_counter_get_val(c, 2, (char *[]) {"localhost", "test"}, &val);
    cmt_counter_set(c, ts, 12.15, 2, (char *[]) {"localhost", "test"});
    cmt_counter_set(c, ts, 1, 2, (char *[]) {"localhost", "test"});

    return cmt;
}

static struct cmt *generate_encoder_test_data_with_timestamp(uint64_t ts)
{
    double                        quantiles[5];
    struct cmt_histogram_buckets *buckets;
    double                        val;
    struct cmt                   *cmt;
    struct cmt_gauge             *g1;
    struct cmt_counter           *c1;
    struct cmt_summary           *s1;
    struct cmt_histogram         *h1;

    cmt = cmt_create();

    c1 = cmt_counter_create(cmt, "kubernetes", "network", "load_counter", "Network load counter",
                            2, (char *[]) {"hostname", "app"});

    cmt_counter_get_val(c1, 0, NULL, &val);
    cmt_counter_inc(c1, ts, 0, NULL);
    cmt_counter_add(c1, ts, 2, 0, NULL);
    cmt_counter_get_val(c1, 0, NULL, &val);

    cmt_counter_inc(c1, ts, 2, (char *[]) {"localhost", "cmetrics"});
    cmt_counter_get_val(c1, 2, (char *[]) {"localhost", "cmetrics"}, &val);
    cmt_counter_add(c1, ts, 10.55, 2, (char *[]) {"localhost", "test"});
    cmt_counter_get_val(c1, 2, (char *[]) {"localhost", "test"}, &val);
    cmt_counter_set(c1, ts, 12.15, 2, (char *[]) {"localhost", "test"});
    cmt_counter_set(c1, ts, 1, 2, (char *[]) {"localhost", "test"});

    g1 = cmt_gauge_create(cmt, "kubernetes", "network", "load_gauge", "Network load gauge", 0, NULL);

    cmt_gauge_get_val(g1, 0, NULL, &val);
    cmt_gauge_set(g1, ts, 2.0, 0, NULL);
    cmt_gauge_get_val(g1, 0, NULL, &val);
    cmt_gauge_inc(g1, ts, 0, NULL);
    cmt_gauge_get_val(g1, 0, NULL, &val);
    cmt_gauge_sub(g1, ts, 2, 0, NULL);
    cmt_gauge_get_val(g1, 0, NULL, &val);
    cmt_gauge_dec(g1, ts, 0, NULL);
    cmt_gauge_get_val(g1, 0, NULL, &val);
    cmt_gauge_inc(g1, ts, 0, NULL);

    buckets = cmt_histogram_buckets_create(3, 0.05, 5.0, 10.0);

    h1 = cmt_histogram_create(cmt,
                              "k8s", "network", "load_histogram", "Network load histogram",
                              buckets,
                              1, (char *[]) {"my_label"});

    cmt_histogram_observe(h1, ts, 0.001, 0, NULL);
    cmt_histogram_observe(h1, ts, 0.020, 0, NULL);
    cmt_histogram_observe(h1, ts, 5.0, 0, NULL);
    cmt_histogram_observe(h1, ts, 8.0, 0, NULL);
    cmt_histogram_observe(h1, ts, 1000, 0, NULL);

    cmt_histogram_observe(h1, ts, 0.001, 1, (char *[]) {"my_val"});
    cmt_histogram_observe(h1, ts, 0.020, 1, (char *[]) {"my_val"});
    cmt_histogram_observe(h1, ts, 5.0, 1, (char *[]) {"my_val"});
    cmt_histogram_observe(h1, ts, 8.0, 1, (char *[]) {"my_val"});
    cmt_histogram_observe(h1, ts, 1000, 1, (char *[]) {"my_val"});;

    quantiles[0] = 0.1;
    quantiles[1] = 0.2;
    quantiles[2] = 0.3;
    quantiles[3] = 0.4;
    quantiles[4] = 0.5;

    s1 = cmt_summary_create(cmt,
                            "k8s", "disk", "load_summary", "Disk load summary",
                            5, quantiles,
                            1, (char *[]) {"my_label"});

    quantiles[0] = 1.1;
    quantiles[1] = 2.2;
    quantiles[2] = 3.3;
    quantiles[3] = 4.4;
    quantiles[4] = 5.5;

    cmt_summary_set_default(s1, ts, quantiles, 51.612894511314444, 10, 0, NULL);

    quantiles[0] = 11.11;
    quantiles[1] = 0;
    quantiles[2] = 33.33;
    quantiles[3] = 44.44;
    quantiles[4] = 55.55;

    cmt_summary_set_default(s1, ts, quantiles, 51.612894511314444, 10, 1, (char *[]) {"my_val"});

    return cmt;
}

static struct cmt *generate_encoder_test_data()
{
    return generate_encoder_test_data_with_timestamp(0);
}

/*
 * perform the following data encoding and compare msgpack buffsers
 *
 * CMT -> MSGPACK -> CMT -> MSGPACK
 *          |                  |
 *          |---> compare <----|
 */

void test_cmt_to_msgpack()
{
    int ret;
    size_t offset = 0;
    char *mp1_buf = NULL;
    size_t mp1_size = 0;
    char *mp2_buf = NULL;
    size_t mp2_size = 0;
    struct cmt *cmt1 = NULL;
    struct cmt *cmt2 = NULL;

    cmt_initialize();

    /* Generate context with data */
    cmt1 = generate_encoder_test_data();
    TEST_CHECK(cmt1 != NULL);

    /* CMT1 -> Msgpack */
    ret = cmt_encode_msgpack_create(cmt1, &mp1_buf, &mp1_size);
    TEST_CHECK(ret == 0);

    /* Msgpack -> CMT2 */
    ret = cmt_decode_msgpack_create(&cmt2, mp1_buf, mp1_size, &offset);
    TEST_CHECK(ret == 0);

    /* CMT2 -> Msgpack */
    ret = cmt_encode_msgpack_create(cmt2, &mp2_buf, &mp2_size);
    TEST_CHECK(ret == 0);

    /* Compare msgpacks */
    TEST_CHECK(mp1_size == mp2_size);
    if (mp1_size == mp2_size) {
        TEST_CHECK(memcmp(mp1_buf, mp2_buf, mp1_size) == 0);
    }

    cmt_destroy(cmt1);
    cmt_decode_msgpack_destroy(cmt2);
    cmt_encode_msgpack_destroy(mp1_buf);
    cmt_encode_msgpack_destroy(mp2_buf);
}

void test_cmt_msgpack_metric_unit_roundtrip()
{
    int ret;
    size_t offset;
    char *mp_buf;
    size_t mp_size;
    struct cmt *cmt1;
    struct cmt *cmt2;
    struct cmt_counter *counter;

    cmt_initialize();

    offset = 0;
    mp_buf = NULL;
    mp_size = 0;
    cmt1 = generate_simple_encoder_test_data();
    TEST_CHECK(cmt1 != NULL);
    if (cmt1 == NULL) {
        return;
    }

    counter = cfl_list_entry_first(&cmt1->counters, struct cmt_counter, _head);
    TEST_CHECK(counter != NULL);
    if (counter == NULL) {
        cmt_destroy(cmt1);
        return;
    }

    counter->map->unit = cfl_sds_create("seconds");
    TEST_CHECK(counter->map->unit != NULL);
    if (counter->map->unit == NULL) {
        cmt_destroy(cmt1);
        return;
    }

    ret = cmt_encode_msgpack_create(cmt1, &mp_buf, &mp_size);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        cmt_destroy(cmt1);
        return;
    }

    cmt2 = NULL;
    ret = cmt_decode_msgpack_create(&cmt2, mp_buf, mp_size, &offset);
    TEST_CHECK(ret == 0);
    TEST_CHECK(cmt2 != NULL);
    if (ret == 0 && cmt2 != NULL) {
        counter = cfl_list_entry_first(&cmt2->counters, struct cmt_counter, _head);
        TEST_CHECK(counter != NULL);
        if (counter != NULL) {
            TEST_CHECK(counter->map != NULL);
            if (counter->map != NULL) {
                TEST_CHECK(counter->map->unit != NULL);
                if (counter->map->unit != NULL) {
                    TEST_CHECK(strcmp(counter->map->unit, "seconds") == 0);
                }
            }
        }
    }

    cmt_destroy(cmt1);
    cmt_decode_msgpack_destroy(cmt2);
    cmt_encode_msgpack_destroy(mp_buf);
}

/*
 * Encode a context, corrupt the last metric in the msgpack packet
 * and invoke the decoder to verify if there are any leaks.
 *
 * CMT -> MSGPACK -> CMT
 *
 * Note: this function is meant to be executed in linux while using
 * valgrind
 */

void test_cmt_to_msgpack_cleanup_on_error()
{
#ifdef __linux__
    int ret;
    size_t offset = 0;
    char *mp1_buf = NULL;
    size_t mp1_size = 0;
    struct cmt *cmt1 = NULL;
    struct cmt *cmt2 = NULL;
    char *key_buffer = NULL;
    char *key_haystack = NULL;

    cmt_initialize();

    /* Generate context with data */
    cmt1 = generate_encoder_test_data();
    TEST_CHECK(cmt1 != NULL);

    /* CMT1 -> Msgpack */
    ret = cmt_encode_msgpack_create(cmt1, &mp1_buf, &mp1_size);
    TEST_CHECK(ret == 0);

    key_haystack = &mp1_buf[mp1_size - 32];
    key_buffer = memmem(key_haystack, 32, "hash", 4);

    TEST_CHECK(key_buffer != NULL);

    /* This turns the last 'hash' entry into 'hasq' which causes
     * the map consumer in the decoder to detect an unprocessed entry
     * and abort in `unpack_metric` which means a lot of allocations
     * have been made including but not limited to temporary
     * histogram bucket arrays and completely decoded histograms
     */
    key_buffer[3] = 'q';

    /* Msgpack -> CMT2 */
    ret = cmt_decode_msgpack_create(&cmt2, mp1_buf, mp1_size, &offset);

    cmt_destroy(cmt1);
    cmt_encode_msgpack_destroy(mp1_buf);

    TEST_CHECK(ret != 0);
    TEST_CHECK(cmt2 == NULL);

#endif
}

enum malformed_msgpack_payload {
    MSGPACK_MALFORMED_DUPLICATE_TYPE,
    MSGPACK_MALFORMED_INVALID_AGGREGATION_TYPE,
    MSGPACK_MALFORMED_INVALID_VALUE_TYPE,
    MSGPACK_MALFORMED_MISSING_NAME,
    MSGPACK_MALFORMED_MISSING_DESCRIPTION,
    MSGPACK_MALFORMED_EXP_HIST_SCALE_OVERFLOW
};

static void pack_msgpack_context_meta(mpack_writer_t *writer)
{
    mpack_write_cstr(writer, "meta");
    mpack_start_map(writer, 3);

    mpack_write_cstr(writer, "cmetrics");
    mpack_start_map(writer, 0);
    mpack_finish_map(writer);

    mpack_write_cstr(writer, "external");
    mpack_start_map(writer, 0);
    mpack_finish_map(writer);

    mpack_write_cstr(writer, "processing");
    mpack_start_map(writer, 1);
    mpack_write_cstr(writer, "static_labels");
    mpack_start_array(writer, 0);
    mpack_finish_array(writer);
    mpack_finish_map(writer);

    mpack_finish_map(writer);
}

static void pack_msgpack_opts(mpack_writer_t *writer, int include_name)
{
    mpack_start_map(writer, include_name ? 5 : 4);

    mpack_write_cstr(writer, "ns");
    mpack_write_cstr(writer, "test");
    mpack_write_cstr(writer, "ss");
    mpack_write_cstr(writer, "msgpack");

    if (include_name) {
        mpack_write_cstr(writer, "name");
        mpack_write_cstr(writer, "malformed");
    }

    mpack_write_cstr(writer, "desc");
    mpack_write_cstr(writer, "malformed msgpack");
    mpack_write_cstr(writer, "unit");
    mpack_write_cstr(writer, "");

    mpack_finish_map(writer);
}

static void pack_msgpack_opts_without_description(mpack_writer_t *writer)
{
    mpack_start_map(writer, 4);

    mpack_write_cstr(writer, "ns");
    mpack_write_cstr(writer, "test");
    mpack_write_cstr(writer, "ss");
    mpack_write_cstr(writer, "msgpack");
    mpack_write_cstr(writer, "name");
    mpack_write_cstr(writer, "malformed");
    mpack_write_cstr(writer, "unit");
    mpack_write_cstr(writer, "");

    mpack_finish_map(writer);
}

static void pack_msgpack_basic_meta(mpack_writer_t *writer,
                                    enum malformed_msgpack_payload payload_type)
{
    int include_name;

    include_name = (payload_type != MSGPACK_MALFORMED_MISSING_NAME);

    mpack_write_cstr(writer, "meta");

    if (payload_type == MSGPACK_MALFORMED_DUPLICATE_TYPE) {
        mpack_start_map(writer, 6);

        mpack_write_cstr(writer, "ver");
        mpack_write_uint(writer, MSGPACK_ENCODER_VERSION);
        mpack_write_cstr(writer, "type");
        mpack_write_uint(writer, CMT_COUNTER);
        mpack_write_cstr(writer, "type");
        mpack_write_uint(writer, CMT_GAUGE);
    }
    else {
        mpack_start_map(writer, payload_type == MSGPACK_MALFORMED_EXP_HIST_SCALE_OVERFLOW ? 4 : 5);

        mpack_write_cstr(writer, "ver");
        mpack_write_uint(writer, MSGPACK_ENCODER_VERSION);
        mpack_write_cstr(writer, "type");
        if (payload_type == MSGPACK_MALFORMED_EXP_HIST_SCALE_OVERFLOW) {
            mpack_write_uint(writer, CMT_EXP_HISTOGRAM);
        }
        else {
            mpack_write_uint(writer, CMT_COUNTER);
        }
    }

    mpack_write_cstr(writer, "opts");
    if (payload_type == MSGPACK_MALFORMED_MISSING_DESCRIPTION) {
        pack_msgpack_opts_without_description(writer);
    }
    else {
        pack_msgpack_opts(writer, include_name);
    }

    mpack_write_cstr(writer, "labels");
    mpack_start_array(writer, 0);
    mpack_finish_array(writer);

    if (payload_type == MSGPACK_MALFORMED_INVALID_AGGREGATION_TYPE) {
        mpack_write_cstr(writer, "aggregation_type");
        mpack_write_uint(writer, 127);
    }
    else if (payload_type != MSGPACK_MALFORMED_EXP_HIST_SCALE_OVERFLOW) {
        mpack_write_cstr(writer, "aggregation_type");
        mpack_write_uint(writer, CMT_AGGREGATION_TYPE_CUMULATIVE);
    }

    mpack_finish_map(writer);
}

static void pack_msgpack_basic_value(mpack_writer_t *writer,
                                     enum malformed_msgpack_payload payload_type)
{
    if (payload_type == MSGPACK_MALFORMED_EXP_HIST_SCALE_OVERFLOW) {
        mpack_start_map(writer, 3);
        mpack_write_cstr(writer, "ts");
        mpack_write_uint(writer, 0);
        mpack_write_cstr(writer, "exp_histogram");
        mpack_start_map(writer, 10);
        mpack_write_cstr(writer, "scale");
        mpack_write_i64(writer, (int64_t) INT_MAX + 1);
        mpack_write_cstr(writer, "zero_count");
        mpack_write_uint(writer, 0);
        mpack_write_cstr(writer, "zero_threshold");
        mpack_write_double(writer, 0.0);
        mpack_write_cstr(writer, "positive_offset");
        mpack_write_int(writer, 0);
        mpack_write_cstr(writer, "positive_buckets");
        mpack_start_array(writer, 0);
        mpack_finish_array(writer);
        mpack_write_cstr(writer, "negative_offset");
        mpack_write_int(writer, 0);
        mpack_write_cstr(writer, "negative_buckets");
        mpack_start_array(writer, 0);
        mpack_finish_array(writer);
        mpack_write_cstr(writer, "count");
        mpack_write_uint(writer, 0);
        mpack_write_cstr(writer, "sum_set");
        mpack_write_uint(writer, 0);
        mpack_write_cstr(writer, "sum");
        mpack_write_uint(writer, 0);
        mpack_finish_map(writer);
        mpack_write_cstr(writer, "hash");
        mpack_write_uint(writer, 0);
        mpack_finish_map(writer);

        return;
    }

    if (payload_type == MSGPACK_MALFORMED_INVALID_VALUE_TYPE) {
        mpack_start_map(writer, 5);
    }
    else {
        mpack_start_map(writer, 3);
    }

    mpack_write_cstr(writer, "ts");
    mpack_write_uint(writer, 0);
    mpack_write_cstr(writer, "value");
    mpack_write_double(writer, 1.0);

    if (payload_type == MSGPACK_MALFORMED_INVALID_VALUE_TYPE) {
        mpack_write_cstr(writer, "value_type");
        mpack_write_uint(writer, 127);
        mpack_write_cstr(writer, "value_int64");
        mpack_write_i64(writer, 1);
    }

    mpack_write_cstr(writer, "hash");
    mpack_write_uint(writer, 0);
    mpack_finish_map(writer);
}

static char *generate_malformed_msgpack_payload(size_t *out_size,
                                                enum malformed_msgpack_payload payload_type)
{
    char *data;
    size_t size;
    mpack_writer_t writer;

    data = NULL;
    size = 0;

    mpack_writer_init_growable(&writer, &data, &size);

    mpack_start_map(&writer, 2);
    pack_msgpack_context_meta(&writer);

    mpack_write_cstr(&writer, "metrics");
    mpack_start_array(&writer, 1);
    mpack_start_map(&writer, 2);
    pack_msgpack_basic_meta(&writer, payload_type);
    mpack_write_cstr(&writer, "values");
    mpack_start_array(&writer, 1);
    pack_msgpack_basic_value(&writer, payload_type);
    mpack_finish_array(&writer);
    mpack_finish_map(&writer);
    mpack_finish_array(&writer);
    mpack_finish_map(&writer);

    if (mpack_writer_destroy(&writer) != mpack_ok) {
        return NULL;
    }

    *out_size = size;

    return data;
}

static void assert_malformed_msgpack_rejected(enum malformed_msgpack_payload payload_type)
{
    int ret;
    char *payload;
    size_t offset;
    size_t payload_size;
    struct cmt *decoded;

    offset = 0;
    payload_size = 0;
    decoded = (struct cmt *) 0x1;

    payload = generate_malformed_msgpack_payload(&payload_size, payload_type);
    TEST_CHECK(payload != NULL);
    if (payload == NULL) {
        return;
    }

    ret = cmt_decode_msgpack_create(&decoded, payload, payload_size, &offset);
    TEST_CHECK(ret != CMT_DECODE_MSGPACK_SUCCESS);
    TEST_MSG("malformed payload type: %d", payload_type);
    TEST_CHECK(decoded == NULL);

    cmt_encode_msgpack_destroy(payload);
}

void test_cmt_msgpack_rejects_malformed_fields()
{
    assert_malformed_msgpack_rejected(MSGPACK_MALFORMED_DUPLICATE_TYPE);
    assert_malformed_msgpack_rejected(MSGPACK_MALFORMED_INVALID_AGGREGATION_TYPE);
    assert_malformed_msgpack_rejected(MSGPACK_MALFORMED_INVALID_VALUE_TYPE);
    assert_malformed_msgpack_rejected(MSGPACK_MALFORMED_MISSING_NAME);
    assert_malformed_msgpack_rejected(MSGPACK_MALFORMED_MISSING_DESCRIPTION);
    assert_malformed_msgpack_rejected(MSGPACK_MALFORMED_EXP_HIST_SCALE_OVERFLOW);
}

void test_cmt_msgpack_null_label_roundtrip()
{
    int ret;
    char *mp_buf;
    size_t mp_size;
    size_t offset;
    cfl_sds_t result;
    struct cmt *cmt1;
    struct cmt *cmt2;
    struct cmt_counter *counter;

    mp_buf = NULL;
    mp_size = 0;
    offset = 0;
    result = NULL;
    cmt2 = NULL;

    cmt1 = cmt_create();
    TEST_CHECK(cmt1 != NULL);
    if (cmt1 == NULL) {
        return;
    }

    counter = cmt_counter_create(cmt1, "test", "msgpack", "labels",
                                 "testing msgpack labels",
                                 3, (char *[]) {"A", "B", "C"});
    TEST_CHECK(counter != NULL);
    if (counter == NULL) {
        cmt_destroy(cmt1);
        return;
    }

    cmt_counter_inc(counter, 0, 3, (char *[]) {NULL, "", NULL});
    cmt_counter_inc(counter, 0, 3, (char *[]) {NULL, "", NULL});
    cmt_counter_inc(counter, 0, 3, (char *[]) {NULL, "b", NULL});
    cmt_counter_inc(counter, 0, 3, (char *[]) {"a", "b", "c"});

    ret = cmt_encode_msgpack_create(cmt1, &mp_buf, &mp_size);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        cmt_destroy(cmt1);
        return;
    }

    ret = cmt_decode_msgpack_create(&cmt2, mp_buf, mp_size, &offset);
    TEST_CHECK(ret == 0);
    TEST_CHECK(cmt2 != NULL);
    if (ret == 0 && cmt2 != NULL) {
        result = cmt_encode_prometheus_create(cmt2, CMT_TRUE);
        TEST_CHECK(result != NULL);

        if (result != NULL) {
            TEST_CHECK(strstr(result, "test_msgpack_labels{B=\"\"} 2 0\n") != NULL);
            TEST_CHECK(strstr(result, "test_msgpack_labels{B=\"b\"} 1 0\n") != NULL);
            TEST_CHECK(strstr(result, "test_msgpack_labels{A=\"a\",B=\"b\",C=\"c\"} 1 0\n") != NULL);
            TEST_CHECK(strstr(result, "A=\"\"") == NULL);
            TEST_CHECK(strstr(result, "C=\"\"") == NULL);
        }
    }

    if (result != NULL) {
        cfl_sds_destroy(result);
    }

    cmt_destroy(cmt1);
    cmt_decode_msgpack_destroy(cmt2);
    cmt_encode_msgpack_destroy(mp_buf);
}

/*
 * perform the following data encoding and compare msgpack buffsers
 *
 * CMT -> MSGPACK -> CMT -> TEXT
 * CMT -> TEXT
 *          |                  |
 *          |---> compare <----|
 */
void test_cmt_to_msgpack_integrity()
{
    int ret;
    size_t offset = 0;
    char *mp1_buf = NULL;
    size_t mp1_size = 0;
    char *text1_buf = NULL;
    size_t text1_size = 0;
    char *text2_buf = NULL;
    size_t text2_size = 0;
    struct cmt *cmt1 = NULL;
    struct cmt *cmt2 = NULL;

    /* Generate context with data */
    cmt1 = generate_encoder_test_data();
    TEST_CHECK(cmt1 != NULL);

    /* CMT1 -> Msgpack */
    ret = cmt_encode_msgpack_create(cmt1, &mp1_buf, &mp1_size);
    TEST_CHECK(ret == 0);

    /* Msgpack -> CMT2 */
    ret = cmt_decode_msgpack_create(&cmt2, mp1_buf, mp1_size, &offset);
    TEST_CHECK(ret == 0);

    /* CMT1 -> Text */
    text1_buf = cmt_encode_text_create(cmt1);
    TEST_CHECK(text1_buf != NULL);
    text1_size = cfl_sds_len(text1_buf);

    /* CMT2 -> Text */
    text2_buf = cmt_encode_text_create(cmt2);
    TEST_CHECK(text2_buf != NULL);
    text2_size = cfl_sds_len(text2_buf);

    /* Compare msgpacks */
    TEST_CHECK(text1_size == text2_size);
    TEST_CHECK(memcmp(text1_buf, text2_buf, text1_size) == 0);

    cmt_destroy(cmt1);

    cmt_decode_msgpack_destroy(cmt2);
    cmt_encode_msgpack_destroy(mp1_buf);

    cmt_encode_text_destroy(text1_buf);
    cmt_encode_text_destroy(text2_buf);
}

void test_cmt_msgpack_partial_processing()
{
    int ret = 0;
    int iteration = 0;
    size_t offset = 0;
    char *mp1_buf = NULL;
    size_t mp1_size = 0;
    struct cmt *cmt1 = NULL;
    struct cmt *cmt2 = NULL;
    double base_counter_value = 0;
    size_t expected_gauge_count = 0;
    double current_counter_value = 0;
    size_t expected_counter_count = 0;
    struct cmt_counter *first_counter = NULL;
    cfl_sds_t serialized_data_buffer = NULL;
    size_t serialized_data_buffer_length = 0;

    /* Generate an encoder context with more than one counter */
    cmt1 = generate_encoder_test_data();
    TEST_CHECK(NULL != cmt1);

    /* Find the first counter so we can get its value before re-encoding it N times
     * for the test, that way we can ensure that the decoded contexts we get in the
     * next phase are individual ones and not just a glitch
     */

    first_counter = cfl_list_entry_first(&cmt1->counters, struct cmt_counter, _head);
    TEST_CHECK(NULL != first_counter);

    ret = cmt_counter_get_val(first_counter, 0, NULL, &base_counter_value);
    TEST_CHECK(0 == ret);

    expected_counter_count = cfl_list_size(&cmt1->counters);
    expected_gauge_count = cfl_list_size(&cmt1->gauges);

    /* Since we are modifying the counter on each iteration we have to re-encode it */
    for (iteration = 0 ;
         iteration < MSGPACK_PARTIAL_PROCESSING_ELEMENT_COUNT ;
         iteration++) {

        ret = cmt_counter_inc(first_counter, 0, 0, NULL);
        TEST_CHECK(0 == ret);

        ret = cmt_encode_msgpack_create(cmt1, &mp1_buf, &mp1_size);
        TEST_CHECK(0 == ret);

        if (NULL == serialized_data_buffer) {
            serialized_data_buffer = cfl_sds_create_len(mp1_buf, mp1_size);
            TEST_CHECK(NULL != serialized_data_buffer);
        }
        else {
            cfl_sds_cat_safe(&serialized_data_buffer, mp1_buf, mp1_size);
            /* TEST_CHECK(0 == ret); */
        }

        cmt_encode_msgpack_destroy(mp1_buf);
    }

    cmt_destroy(cmt1);

    /* In this phase we invoke the decoder with until it retunrs an error indicating that
     * there is not enough data in the input buffer, for each cycle we compare the value
     * for the first counter which should be be incremental.
     *
     * We also check that the iteration count matches the pre established count.
     */

    ret = 0;
    offset = 0;
    iteration = 0;
    serialized_data_buffer_length = cfl_sds_len(serialized_data_buffer);

    while (CMT_DECODE_MSGPACK_SUCCESS == ret) {
        ret = cmt_decode_msgpack_create(&cmt2, serialized_data_buffer,
                                        serialized_data_buffer_length, &offset);

        if (CMT_DECODE_MSGPACK_INSUFFICIENT_DATA == ret) {
            break;
        }
        else if (CMT_DECODE_MSGPACK_SUCCESS != ret) {
            break;
        }

        TEST_CHECK(0 == ret);

        first_counter = cfl_list_entry_first(&cmt2->counters, struct cmt_counter, _head);
        TEST_CHECK(NULL != first_counter);

        ret = cmt_counter_get_val(first_counter, 0, NULL, &current_counter_value);
        TEST_CHECK(0 == ret);

        TEST_CHECK(base_counter_value == (current_counter_value - iteration - 1));

        TEST_CHECK(expected_counter_count == cfl_list_size(&cmt2->counters));
        TEST_CHECK(expected_gauge_count == cfl_list_size(&cmt2->gauges));

        cmt_decode_msgpack_destroy(cmt2);

        iteration++;
    }

    TEST_CHECK(MSGPACK_PARTIAL_PROCESSING_ELEMENT_COUNT == iteration);

    cfl_sds_destroy(serialized_data_buffer);
}

void test_cmt_to_msgpack_stability()
{
    int ret = 0;
    int iteration = 0;
    size_t offset = 0;
    char *mp1_buf = NULL;
    size_t mp1_size = 0;
    struct cmt *cmt1 = NULL;
    struct cmt *cmt2 = NULL;

    for (iteration = 0 ; iteration < MSGPACK_STABILITY_TEST_ITERATION_COUNT ; iteration++) {
        cmt1 = generate_encoder_test_data();
        TEST_CHECK(cmt1 != NULL);

        ret = cmt_encode_msgpack_create(cmt1, &mp1_buf, &mp1_size);
        TEST_CHECK(ret == 0);

        offset = 0;
        ret = cmt_decode_msgpack_create(&cmt2, mp1_buf, mp1_size, &offset);
        TEST_CHECK(ret == 0);

        cmt_destroy(cmt1);
        cmt_decode_msgpack_destroy(cmt2);
        cmt_encode_msgpack_destroy(mp1_buf);
    }

}

void test_cmt_to_msgpack_labels()
{
    int ret;
    size_t offset = 0;
    char *mp1_buf = NULL;
    size_t mp1_size = 1;
    char *mp2_buf = NULL;
    size_t mp2_size = 2;
    struct cmt *cmt1 = NULL;
    struct cmt *cmt2 = NULL;
    cfl_sds_t text_result;
    const char expected_text[] = "1970-01-01T00:00:00.000000000Z kubernetes_network_load{dev=\"Calyptia\",lang=\"C\"} = 3\n" \
                                 "1970-01-01T00:00:00.000000000Z kubernetes_network_load{dev=\"Calyptia\",lang=\"C\",hostname=\"localhost\",app=\"cmetrics\"} = 1\n" \
                                 "1970-01-01T00:00:00.000000000Z kubernetes_network_load{dev=\"Calyptia\",lang=\"C\",hostname=\"localhost\",app=\"test\"} = 12.15\n";

    cmt_initialize();

    /* Generate context with data */
    cmt1 = generate_simple_encoder_test_data();
    TEST_CHECK(NULL != cmt1);

    /* CMT1 -> Msgpack */
    ret = cmt_encode_msgpack_create(cmt1, &mp1_buf, &mp1_size);
    TEST_CHECK(0 == ret);

    /* Msgpack -> CMT2 */
    ret = cmt_decode_msgpack_create(&cmt2, mp1_buf, mp1_size, &offset);
    TEST_CHECK(0 == ret);

    /* CMT2 -> Msgpack */
    ret = cmt_encode_msgpack_create(cmt2, &mp2_buf, &mp2_size);
    TEST_CHECK(0 == ret);

    /* Compare msgpacks */
    TEST_CHECK(mp1_size == mp2_size);
    TEST_CHECK(0 == memcmp(mp1_buf, mp2_buf, mp1_size));

    /* append static labels */
    cmt_label_add(cmt2, "dev", "Calyptia");
    cmt_label_add(cmt2, "lang", "C");

    text_result = cmt_encode_text_create(cmt2);
    TEST_CHECK(NULL != text_result);
    TEST_CHECK(0 == strcmp(text_result, expected_text));

    cmt_destroy(cmt1);
    cmt_encode_text_destroy(text_result);
    cmt_decode_msgpack_destroy(cmt2);
    cmt_encode_msgpack_destroy(mp1_buf);
    cmt_encode_msgpack_destroy(mp2_buf);
}

void test_prometheus_remote_write()
{
    struct cmt *cmt;
    cfl_sds_t   payload;
    FILE       *sample_file;
    uint64_t    ts;

    ts = cfl_time_now();

    cmt_initialize();

    cmt = generate_encoder_test_data_with_timestamp(ts);

    payload = cmt_encode_prometheus_remote_write_create(cmt);
    TEST_CHECK(NULL != payload);

    if (payload == NULL) {
        cmt_destroy(cmt);

        return;
    }

    printf("\n\nDumping remote write payload to prometheus_remote_write_payload.bin, in order to test it \
we need to compress it using snappys scmd :\n\
scmd -c prometheus_remote_write_payload.bin prometheus_remote_write_payload.snp\n\n\
and then send it using curl :\n\
curl -v 'http://localhost:9090/receive' -H 'Content-Type: application/x-protobuf' \
-H 'X-Prometheus-Remote-Write-Version: 0.1.0' -H 'User-Agent: metrics-worker' \
--data-binary '@prometheus_remote_write_payload.snp'\n\n");

    sample_file = fopen("prometheus_remote_write_payload.bin", "wb+");
    if (sample_file != NULL) {
        fwrite(payload, 1, cfl_sds_len(payload), sample_file);
        fclose(sample_file);
    }

    cmt_encode_prometheus_remote_write_destroy(payload);

    cmt_destroy(cmt);
}

void test_prometheus_remote_write_with_outdated_timestamps()
{
    struct cmt *cmt;
    cfl_sds_t   payload;
    uint64_t    ts;

    ts = cfl_time_now() - CMT_ENCODE_PROMETHEUS_REMOTE_WRITE_CUTOFF_THRESHOLD * 1.5;

    cmt_initialize();

    cmt = generate_encoder_test_data_with_timestamp(ts);

    payload = cmt_encode_prometheus_remote_write_create(cmt);
    TEST_CHECK(NULL != payload);

    if (payload == NULL) {
        cmt_destroy(cmt);

        return;
    }

    TEST_CHECK(0 == cfl_sds_len(payload));

    cmt_encode_prometheus_remote_write_destroy(payload);

    cmt_destroy(cmt);
}

static int remote_write_contains_series(Prometheus__WriteRequest *request,
                                        const char *metric_name,
                                        const char *label_name,
                                        const char *label_value)
{
    size_t series_index;
    size_t label_index;
    int metric_matches;
    int label_matches;
    Prometheus__Label *label;

    for (series_index = 0; series_index < request->n_timeseries; series_index++) {
        metric_matches = CMT_FALSE;
        label_matches = label_name == NULL;

        for (label_index = 0;
             label_index < request->timeseries[series_index]->n_labels;
             label_index++) {
            label = request->timeseries[series_index]->labels[label_index];
            if (label == NULL || label->name == NULL || label->value == NULL) {
                continue;
            }

            if (strcmp(label->name, "__name__") == 0 &&
                strcmp(label->value, metric_name) == 0) {
                metric_matches = CMT_TRUE;
            }

            if (label_name != NULL && strcmp(label->name, label_name) == 0 &&
                strcmp(label->value, label_value) == 0) {
                label_matches = CMT_TRUE;
            }
        }

        if (metric_matches && label_matches) {
            return CMT_TRUE;
        }
    }

    return CMT_FALSE;
}

static Prometheus__WriteRequest *decode_remote_write_payload(cfl_sds_t payload)
{
    if (payload == NULL) {
        return NULL;
    }

    return prometheus__write_request__unpack(NULL, cfl_sds_len(payload),
                                             (uint8_t *) payload);
}

void test_prometheus_remote_write_labels_are_sorted()
{
    cfl_sds_t                 payload;
    struct cmt                *cmt;
    Prometheus__WriteRequest  *request;
    size_t                     series_index;
    size_t                     label_index;

    cmt_initialize();

    cmt = generate_encoder_test_data_with_timestamp(cfl_time_now());
    TEST_ASSERT(cmt != NULL);

    payload = cmt_encode_prometheus_remote_write_create(cmt);
    TEST_ASSERT(payload != NULL);

    request = decode_remote_write_payload(payload);
    TEST_ASSERT(request != NULL);

    for (series_index = 0; series_index < request->n_timeseries; series_index++) {
        Prometheus__TimeSeries *series = request->timeseries[series_index];

        for (label_index = 1; label_index < series->n_labels; label_index++) {
            TEST_CHECK(strcmp(series->labels[label_index - 1]->name,
                              series->labels[label_index]->name) < 0);
        }
    }

    prometheus__write_request__free_unpacked(request, NULL);
    cmt_encode_prometheus_remote_write_destroy(payload);
    cmt_destroy(cmt);
}

void test_prometheus_remote_write_skips_only_stale_samples()
{
    uint64_t                  now;
    cfl_sds_t                 payload;
    struct cmt               *cmt;
    struct cmt_counter       *counter;
    Prometheus__WriteRequest *request;

    now = cfl_time_now();
    cmt = cmt_create();
    TEST_ASSERT(cmt != NULL);

    counter = cmt_counter_create(cmt, "test", "remote", "mixed",
                                 "Mixed timestamp samples", 1,
                                 (char *[]) {"state"});
    TEST_ASSERT(counter != NULL);
    TEST_ASSERT(cmt_counter_set(counter,
                               now - CMT_ENCODE_PROMETHEUS_REMOTE_WRITE_CUTOFF_THRESHOLD - 1,
                               1, 1, (char *[]) {"stale"}) == 0);
    TEST_ASSERT(cmt_counter_set(counter, now, 2, 1,
                               (char *[]) {"fresh"}) == 0);

    payload = cmt_encode_prometheus_remote_write_create(cmt);
    request = decode_remote_write_payload(payload);
    TEST_ASSERT(request != NULL);
    TEST_CHECK(remote_write_contains_series(request, "test_remote_mixed",
                                            "state", "stale") == CMT_FALSE);
    TEST_CHECK(remote_write_contains_series(request, "test_remote_mixed",
                                            "state", "fresh") == CMT_TRUE);

    prometheus__write_request__free_unpacked(request, NULL);
    cmt_encode_prometheus_remote_write_destroy(payload);
    cmt_destroy(cmt);
}

void test_prometheus_remote_write_continues_after_stale_family()
{
    uint64_t                  now;
    cfl_sds_t                 payload;
    struct cmt               *cmt;
    struct cmt_counter       *counter;
    struct cmt_gauge         *gauge;
    Prometheus__WriteRequest *request;

    now = cfl_time_now();
    cmt = cmt_create();
    TEST_ASSERT(cmt != NULL);

    counter = cmt_counter_create(cmt, "test", "remote", "stale_counter",
                                 "Stale counter", 0, NULL);
    TEST_ASSERT(counter != NULL);
    TEST_ASSERT(cmt_counter_set(counter,
                               now - CMT_ENCODE_PROMETHEUS_REMOTE_WRITE_CUTOFF_THRESHOLD - 1,
                               1, 0, NULL) == 0);

    gauge = cmt_gauge_create(cmt, "test", "remote", "fresh_gauge",
                             "Fresh gauge", 0, NULL);
    TEST_ASSERT(gauge != NULL);
    TEST_ASSERT(cmt_gauge_set(gauge, now, 2, 0, NULL) == 0);

    payload = cmt_encode_prometheus_remote_write_create(cmt);
    request = decode_remote_write_payload(payload);
    TEST_ASSERT(request != NULL);
    TEST_CHECK(remote_write_contains_series(request, "test_remote_stale_counter",
                                            NULL, NULL) == CMT_FALSE);
    TEST_CHECK(remote_write_contains_series(request, "test_remote_fresh_gauge",
                                            NULL, NULL) == CMT_TRUE);

    prometheus__write_request__free_unpacked(request, NULL);
    cmt_encode_prometheus_remote_write_destroy(payload);
    cmt_destroy(cmt);
}

void test_prometheus_remote_write_preserves_future_samples()
{
    uint64_t                  now;
    cfl_sds_t                 payload;
    struct cmt               *cmt;
    struct cmt_counter       *counter;
    Prometheus__WriteRequest *request;

    now = cfl_time_now();
    cmt = cmt_create();
    TEST_ASSERT(cmt != NULL);

    counter = cmt_counter_create(cmt, "test", "remote", "future",
                                 "Future timestamp", 0, NULL);
    TEST_ASSERT(counter != NULL);
    TEST_ASSERT(cmt_counter_set(counter, now + 1000000000, 1, 0, NULL) == 0);

    payload = cmt_encode_prometheus_remote_write_create(cmt);
    request = decode_remote_write_payload(payload);
    TEST_ASSERT(request != NULL);
    TEST_CHECK(remote_write_contains_series(request, "test_remote_future",
                                            NULL, NULL) == CMT_TRUE);

    prometheus__write_request__free_unpacked(request, NULL);
    cmt_encode_prometheus_remote_write_destroy(payload);
    cmt_destroy(cmt);
}

void test_prometheus_remote_write_skips_only_stale_histograms()
{
    uint64_t                      now;
    cfl_sds_t                     payload;
    struct cmt                   *cmt;
    struct cmt_histogram         *histogram;
    struct cmt_histogram_buckets *buckets;
    Prometheus__WriteRequest     *request;

    now = cfl_time_now();
    cmt = cmt_create();
    TEST_ASSERT(cmt != NULL);

    buckets = cmt_histogram_buckets_create(1, 1.0);
    TEST_ASSERT(buckets != NULL);
    histogram = cmt_histogram_create(cmt, "test", "remote", "mixed_histogram",
                                     "Mixed histogram timestamps", buckets,
                                     1, (char *[]) {"state"});
    TEST_ASSERT(histogram != NULL);

    TEST_ASSERT(cmt_histogram_observe(
                    histogram,
                    now - CMT_ENCODE_PROMETHEUS_REMOTE_WRITE_CUTOFF_THRESHOLD - 1,
                    0.5, 1, (char *[]) {"stale"}) == 0);
    TEST_ASSERT(cmt_histogram_observe(histogram, now, 0.5, 1,
                                     (char *[]) {"fresh"}) == 0);

    payload = cmt_encode_prometheus_remote_write_create(cmt);
    request = decode_remote_write_payload(payload);
    TEST_ASSERT(request != NULL);
    TEST_CHECK(remote_write_contains_series(
                   request, "test_remote_mixed_histogram_bucket",
                   "state", "stale") == CMT_FALSE);
    TEST_CHECK(remote_write_contains_series(
                   request, "test_remote_mixed_histogram_bucket",
                   "state", "fresh") == CMT_TRUE);

    prometheus__write_request__free_unpacked(request, NULL);
    cmt_encode_prometheus_remote_write_destroy(payload);
    cmt_destroy(cmt);
}

void test_opentelemetry()
{
    cfl_sds_t payload;
    struct cmt *cmt;
    FILE *sample_file;

    cmt_initialize();

    cmt = generate_encoder_test_data();

    payload = cmt_encode_opentelemetry_create(cmt);
    TEST_CHECK(NULL != payload);

    if (payload == NULL) {
        cmt_destroy(cmt);

        return;
    }

    printf("\n\nDumping remote write payload to opentelemetry_payload.bin, in order to test it \
we need to send it to our opentelemetry http endpoint using curl :\n\
curl -v 'http://localhost:9090/v1/metrics' -H 'Content-Type: application/x-protobuf' \
-H 'User-Agent: metrics-worker' \
--data-binary '@opentelemetry_payload.bin'\n\n");

    sample_file = fopen("opentelemetry_payload.bin", "wb+");
    if (sample_file != NULL) {
        fwrite(payload, 1, cfl_sds_len(payload), sample_file);
        fclose(sample_file);
    }

    cmt_encode_opentelemetry_destroy(payload);

    cmt_destroy(cmt);
}

void test_cloudwatch_emf()
{
    int ret;
    struct cmt *cmt;
    FILE *sample_file;
    char *mp_buf = NULL;
    size_t mp_size = 0;
    int wrap_array = CMT_TRUE;

    cmt_initialize();

    cmt = generate_encoder_test_data();

    cmt_label_add(cmt, "format", "EMF");
    cmt_label_add(cmt, "dev", "CMetrics Authors");

    ret = cmt_encode_cloudwatch_emf_create(cmt, &mp_buf, &mp_size, wrap_array);
    TEST_CHECK(0 == ret);

    if (ret != 0) {
        cmt_destroy(cmt);

        return;
    }

    printf("\n\nDumping cloudwatch EMF payload to cloudwatch_emf_payload.bin, in order to test it \
we need to encode it as JSON and to send AWS Cloudwatch with out_cloudwatch plugin on \
fluent-bit\n\n");

    sample_file = fopen("cloudwatch_emf_payload.bin", "wb+");
    if (sample_file != NULL) {
        fwrite(mp_buf, 1, mp_size, sample_file);
        fclose(sample_file);
    }

    cmt_encode_cloudwatch_emf_destroy(mp_buf);

    cmt_destroy(cmt);
}

void test_prometheus()
{
    uint64_t ts;
    cfl_sds_t text;
    struct cmt *cmt;
    struct cmt_counter *c;

    char *out1 = "# HELP cmt_labels_test \"Static\\\\ labels \\ntest\n"
                 "# TYPE cmt_labels_test counter\n"
                 "cmt_labels_test 1 0\n"
                 "cmt_labels_test{host=\"calyptia.com\",app=\"cmetrics\"} 2 0\n"
                 "cmt_labels_test{host=\"\\\"calyptia.com\\\"\",app=\"cme\\\\tr\\nics\"} 1 0\n";

    char *out2 = "# HELP cmt_labels_test \"Static\\\\ labels \\ntest\n"
        "# TYPE cmt_labels_test counter\n"
        "cmt_labels_test{dev=\"Calyptia\",lang=\"C\\\"\\\\\\n\"} 1 0\n"
        "cmt_labels_test{dev=\"Calyptia\",lang=\"C\\\"\\\\\\n\",host=\"calyptia.com\",app=\"cmetrics\"} 2 0\n"
        "cmt_labels_test{dev=\"Calyptia\",lang=\"C\\\"\\\\\\n\",host=\"\\\"calyptia.com\\\"\",app=\"cme\\\\tr\\nics\"} 1 0\n";

    cmt_initialize();

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    c = cmt_counter_create(cmt, "cmt", "labels", "test", "\"Static\\ labels \ntest",
                           2, (char *[]) {"host", "app"});

    ts = 0;
    cmt_counter_inc(c, ts, 0, NULL);
    cmt_counter_inc(c, ts, 2, (char *[]) {"calyptia.com", "cmetrics"});
    cmt_counter_inc(c, ts, 2, (char *[]) {"calyptia.com", "cmetrics"});
    cmt_counter_inc(c, ts, 2, (char *[]) {"\"calyptia.com\"", "cme\\tr\nics"});

    /* Encode to prometheus (no static labels) */
    text = cmt_encode_prometheus_create(cmt, CMT_TRUE);
    printf("\n%s\n", text);
    TEST_CHECK(strcmp(text, out1) == 0);
    cmt_encode_prometheus_destroy(text);

    /* append static labels */
    cmt_label_add(cmt, "dev", "Calyptia");
    cmt_label_add(cmt, "lang", "C\"\\\n");

    text = cmt_encode_prometheus_create(cmt, CMT_TRUE);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out2) == 0);
    cmt_encode_prometheus_destroy(text);

    cmt_destroy(cmt);
}

void test_prometheus_histogram_bucket_decimal_label()
{
    uint64_t ts;
    cfl_sds_t text;
    struct cmt *cmt;
    struct cmt_histogram *h;
    struct cmt_histogram_buckets *buckets;

    cmt_initialize();

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);
    if (cmt == NULL) {
        return;
    }

    buckets = cmt_histogram_buckets_create(1, 1000000.0);
    TEST_CHECK(buckets != NULL);
    if (buckets == NULL) {
        cmt_destroy(cmt);
        return;
    }

    h = cmt_histogram_create(cmt, "cmt", "labels", "bucket", "Bucket label",
                             buckets, 0, NULL);
    TEST_CHECK(h != NULL);
    if (h == NULL) {
        cmt_destroy(cmt);
        return;
    }

    ts = 0;
    cmt_histogram_observe(h, ts, 42.0, 0, NULL);

    text = cmt_encode_prometheus_create(cmt, CMT_TRUE);
    TEST_CHECK(text != NULL);
    if (text != NULL) {
        TEST_CHECK(strstr(text, "cmt_labels_bucket_bucket{le=\"1000000.0\"}") != NULL);
        TEST_CHECK(strstr(text, "cmt_labels_bucket_bucket{le=\"1e+06\"}") == NULL);
        cmt_encode_prometheus_destroy(text);
    }

    cmt_destroy(cmt);
}

void test_prometheus_invalid_name_chars()
{
    uint64_t ts;
    cfl_sds_t text;
    struct cmt *cmt;
    struct cmt_gauge *g;

    cmt_initialize();

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);
    if (cmt == NULL) {
        return;
    }

    /* names cannot be escaped: bytes outside the allowed set become '_' */
    g = cmt_gauge_create(cmt, "", "", "9tenant.metric\nforged{a=\"b\"} 1",
                         "Invalid name", 1, (char *[]) {"k\nINJECTED 42"});
    TEST_CHECK(g != NULL);
    if (g == NULL) {
        cmt_destroy(cmt);
        return;
    }

    ts = 0;
    cmt_gauge_set(g, ts, 7, 1, (char *[]) {"v"});

    text = cmt_encode_prometheus_create(cmt, CMT_FALSE);
    TEST_CHECK(text != NULL);
    if (text != NULL) {
        TEST_CHECK(strcmp(text,
                          "# HELP _9tenant_metric_forged_a__b___1 Invalid name\n"
                          "# TYPE _9tenant_metric_forged_a__b___1 gauge\n"
                          "_9tenant_metric_forged_a__b___1{k_INJECTED_42=\"v\"} 7\n") == 0);
        cmt_encode_prometheus_destroy(text);
    }

    cmt_destroy(cmt);
}

void test_prometheus_sanitized_name_collisions()
{
    uint64_t ts;
    cfl_sds_t text;
    struct cmt *cmt;
    struct cmt_counter *dotted;
    struct cmt_counter *underscored;
    struct cmt_counter *empty;
    struct cmt_gauge *idle;
    struct cmt_gauge *labels;
    struct cmt_counter *valid;
    struct cmt_gauge *changed;

    cmt_initialize();

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);
    if (cmt == NULL) {
        return;
    }

    /* distinct names that are written under the same sanitized name */
    dotted = cmt_counter_create(cmt, "", "", "cpu.total", "dotted", 0, NULL);
    underscored = cmt_counter_create(cmt, "", "", "cpu_total", "underscored", 0, NULL);

    /* a map without samples writes nothing and must not claim its name */
    empty = cmt_counter_create(cmt, "", "", "idle.metric", "empty",
                               1, (char *[]) {"k"});
    idle = cmt_gauge_create(cmt, "", "", "idle_metric", "idle", 0, NULL);

    /* a valid name written first and a later name changed by sanitizing */
    valid = cmt_counter_create(cmt, "", "", "mem_used", "valid", 0, NULL);
    changed = cmt_gauge_create(cmt, "", "", "mem.used", "changed", 0, NULL);

    /* static and api defined label keys that sanitize to the same name */
    labels = cmt_gauge_create(cmt, "", "", "req", "labels",
                              3, (char *[]) {"a.b", "c", "a_b"});

    TEST_CHECK(dotted != NULL && underscored != NULL && empty != NULL &&
               idle != NULL && labels != NULL && valid != NULL &&
               changed != NULL);
    if (dotted == NULL || underscored == NULL || empty == NULL ||
        idle == NULL || labels == NULL || valid == NULL || changed == NULL) {
        cmt_destroy(cmt);
        return;
    }

    TEST_CHECK(cmt_label_add(cmt, "a-b", "s") == 0);

    ts = 0;
    cmt_counter_set(dotted, ts, 1, 0, NULL);
    cmt_counter_set(underscored, ts, 2, 0, NULL);
    cmt_gauge_set(idle, ts, 3, 0, NULL);
    cmt_gauge_set(labels, ts, 4, 3, (char *[]) {"x", "z", "y"});
    cmt_counter_set(valid, ts, 5, 0, NULL);
    cmt_gauge_set(changed, ts, 6, 0, NULL);

    text = cmt_encode_prometheus_create(cmt, CMT_FALSE);
    TEST_CHECK(text != NULL);
    if (text != NULL) {
        TEST_CHECK(strcmp(text,
                          "# HELP cpu_total dotted\n"
                          "# TYPE cpu_total counter\n"
                          "cpu_total{a_b=\"s\"} 1\n"
                          "# HELP mem_used valid\n"
                          "# TYPE mem_used counter\n"
                          "mem_used{a_b=\"s\"} 5\n"
                          "# HELP idle_metric idle\n"
                          "# TYPE idle_metric gauge\n"
                          "idle_metric{a_b=\"s\"} 3\n"
                          "# HELP req labels\n"
                          "# TYPE req gauge\n"
                          "req{a_b=\"s;x;y\",c=\"z\"} 4\n") == 0);
        cmt_encode_prometheus_destroy(text);
    }

    cmt_destroy(cmt);
}

void test_text()
{
    uint64_t ts;
    cfl_sds_t text;
    struct cmt *cmt;
    struct cmt_counter *c;

    char *out1 = \
        "1970-01-01T00:00:00.000000000Z cmt_labels_test = 1\n"
        "1970-01-01T00:00:00.000000000Z cmt_labels_test{host=\"calyptia.com\",app=\"cmetrics\"} = 2\n";

    char *out2 = \
        "1970-01-01T00:00:00.000000000Z cmt_labels_test{dev=\"Calyptia\",lang=\"C\"} = 1\n"
        "1970-01-01T00:00:00.000000000Z cmt_labels_test{dev=\"Calyptia\",lang=\"C\",host=\"calyptia.com\",app=\"cmetrics\"} = 2\n";

    cmt_initialize();

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    c = cmt_counter_create(cmt, "cmt", "labels", "test", "Static labels test",
                           2, (char *[]) {"host", "app"});

    ts = 0;
    cmt_counter_inc(c, ts, 0, NULL);
    cmt_counter_inc(c, ts, 2, (char *[]) {"calyptia.com", "cmetrics"});
    cmt_counter_inc(c, ts, 2, (char *[]) {"calyptia.com", "cmetrics"});

    /* Encode to prometheus (no static labels) */
    text = cmt_encode_text_create(cmt);
    printf("\n%s\n", text);
    TEST_CHECK(strcmp(text, out1) == 0);
    cmt_encode_text_destroy(text);

    /* append static labels */
    cmt_label_add(cmt, "dev", "Calyptia");
    cmt_label_add(cmt, "lang", "C");

    text = cmt_encode_text_create(cmt);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out2) == 0);
    cmt_encode_text_destroy(text);

    cmt_destroy(cmt);
}

void test_influx()
{
    uint64_t ts;
    cfl_sds_t text;
    struct cmt *cmt;
    struct cmt_counter *c1;
    struct cmt_counter *c2;

    char *out1 = \
        "cmt_labels test=1 1435658235000000123\n"
        "cmt_labels,host=calyptia.com,app=cmetrics test=2 1435658235000000123\n"
        "cmt,host=aaa,app=bbb nosubsystem=1 1435658235000000123\n";

    char *out2 = \
        "cmt_labels,dev=Calyptia,lang=C test=1 1435658235000000123\n"
        "cmt_labels,dev=Calyptia,lang=C,host=calyptia.com,app=cmetrics test=2 1435658235000000123\n"
        "cmt,dev=Calyptia,lang=C,host=aaa,app=bbb nosubsystem=1 1435658235000000123\n";

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    c1 = cmt_counter_create(cmt, "cmt", "labels", "test", "Static labels test",
                            2, (char *[]) {"host", "app"});

    ts = 1435658235000000123;
    cmt_counter_inc(c1, ts, 0, NULL);
    cmt_counter_inc(c1, ts, 2, (char *[]) {"calyptia.com", "cmetrics"});
    cmt_counter_inc(c1, ts, 2, (char *[]) {"calyptia.com", "cmetrics"});

    c2 = cmt_counter_create(cmt, "cmt", "", "nosubsystem", "No subsystem",
                            2, (char *[]) {"host", "app"});

    cmt_counter_inc(c2, ts, 2, (char *[]) {"aaa", "bbb"});

    /* Encode to prometheus (no static labels) */
    text = cmt_encode_influx_create(cmt);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out1) == 0);
    cmt_encode_influx_destroy(text);

    /* append static labels */
    cmt_label_add(cmt, "dev", "Calyptia");
    cmt_label_add(cmt, "lang", "C");

    text = cmt_encode_influx_create(cmt);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out2) == 0);
    cmt_encode_influx_destroy(text);

    cmt_destroy(cmt);
}

void test_influx_without_namespaces()
{
    uint64_t ts;
    cfl_sds_t text;
    struct cmt *cmt;
    struct cmt_counter *c1;
    struct cmt_counter *c2;

    char *out1 = \
        "test=1 1435658235000000123\n"
        "host=calyptia.com,app=cmetrics test=2 1435658235000000123\n"
        "host=aaa,app=bbb nosubsystem=1 1435658235000000123\n";

    char *out2 = \
        "dev=Calyptia,lang=C test=1 1435658235000000123\n"
        "dev=Calyptia,lang=C,host=calyptia.com,app=cmetrics test=2 1435658235000000123\n"
        "dev=Calyptia,lang=C,host=aaa,app=bbb nosubsystem=1 1435658235000000123\n";

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    c1 = cmt_counter_create(cmt, "", "", "test", "Static labels test",
                            2, (char *[]) {"host", "app"});

    ts = 1435658235000000123;
    cmt_counter_inc(c1, ts, 0, NULL);
    cmt_counter_inc(c1, ts, 2, (char *[]) {"calyptia.com", "cmetrics"});
    cmt_counter_inc(c1, ts, 2, (char *[]) {"calyptia.com", "cmetrics"});

    c2 = cmt_counter_create(cmt, "", "", "nosubsystem", "No subsystem",
                            2, (char *[]) {"host", "app"});

    cmt_counter_inc(c2, ts, 2, (char *[]) {"aaa", "bbb"});

    /* Encode to prometheus (no static labels) */
    text = cmt_encode_influx_create(cmt);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out1) == 0);
    cmt_encode_influx_destroy(text);

    /* append static labels */
    cmt_label_add(cmt, "dev", "Calyptia");
    cmt_label_add(cmt, "lang", "C");

    text = cmt_encode_influx_create(cmt);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out2) == 0);
    cmt_encode_influx_destroy(text);

    cmt_destroy(cmt);
}

void test_splunk_hec()
{
    uint64_t ts;
    cfl_sds_t text;
    struct cmt *cmt;
    struct cmt_counter *c1;
    struct cmt_counter *c2;
    const char *host = "localhost", *index = "fluent-bit-metrics", *source = "fluent-bit-cmetrics", *source_type = "cmetrics";

    char *out1 = \
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:labels.test\":1.0}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:labels.test\":2.0,\"host\":\"calyptia.com\",\"app\":\"cmetrics\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:nosubsystem\":1.0,\"host\":\"aaa\",\"app\":\"bbb\"}}";

    char *out2 = \
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"fields\":{\"metric_name:labels.test\":1.0,\"dev\":\"Calyptia\",\"lang\":\"C\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"fields\":{\"metric_name:labels.test\":2.0,\"dev\":\"Calyptia\",\"lang\":\"C\",\"host\":\"calyptia.com\",\"app\":\"cmetrics\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"fields\":{\"metric_name:nosubsystem\":1.0,\"dev\":\"Calyptia\",\"lang\":\"C\",\"host\":\"aaa\",\"app\":\"bbb\"}}";

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    c1 = cmt_counter_create(cmt, "cmt", "labels", "test", "Static labels test",
                            2, (char *[]) {"host", "app"});

    ts = 1435658235000000123;
    cmt_counter_inc(c1, ts, 0, NULL);
    cmt_counter_inc(c1, ts, 2, (char *[]) {"calyptia.com", "cmetrics"});
    cmt_counter_inc(c1, ts, 2, (char *[]) {"calyptia.com", "cmetrics"});

    c2 = cmt_counter_create(cmt, "cmt", "", "nosubsystem", "No subsystem",
                            2, (char *[]) {"host", "app"});

    cmt_counter_inc(c2, ts, 2, (char *[]) {"aaa", "bbb"});

    /* Encode to splunk hec (no static labels) */
    text = cmt_encode_splunk_hec_create(cmt, host, index, source, source_type);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out1) == 0);
    cmt_encode_splunk_hec_destroy(text);

    /* append static labels */
    cmt_label_add(cmt, "dev", "Calyptia");
    cmt_label_add(cmt, "lang", "C");

    text = cmt_encode_splunk_hec_create(cmt, host, index, NULL, NULL);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out2) == 0);
    cmt_encode_splunk_hec_destroy(text);

    cmt_destroy(cmt);
}


void test_splunk_hec_floating_point()
{
    uint64_t ts;
    cfl_sds_t text;
    struct cmt *cmt;
    struct cmt_counter *c1;
    struct cmt_counter *c2;
    const char *host = "localhost", *index = "fluent-bit-metrics", *source = "fluent-bit-cmetrics", *source_type = "cmetrics";

    char *out1 = \
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:labels.test\":0.0}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:labels.test\":2340000000000.0,\"host\":\"calyptia.com\",\"app\":\"cmetrics\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:nosubsystem\":0.0}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:nosubsystem\":5000000000000000.0,\"host\":\"aaa\",\"app\":\"bbb\"}}";
    char *out2 = \
       "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"fields\":{\"metric_name:labels.test\":0.0,\"dev\":\"Calyptia\",\"lang\":\"C\"}}"
       "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"fields\":{\"metric_name:labels.test\":2340000000000.0,\"dev\":\"Calyptia\",\"lang\":\"C\",\"host\":\"calyptia.com\",\"app\":\"cmetrics\"}}"
       "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"fields\":{\"metric_name:nosubsystem\":0.0,\"dev\":\"Calyptia\",\"lang\":\"C\"}}"
       "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"fields\":{\"metric_name:nosubsystem\":5000000000000000.0,\"dev\":\"Calyptia\",\"lang\":\"C\",\"host\":\"aaa\",\"app\":\"bbb\"}}";

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    c1 = cmt_counter_create(cmt, "cmt", "labels", "test", "Static labels test",
                            2, (char *[]) {"host", "app"});

    ts = 1435658235000000123;
    cmt_counter_set(c1, ts, 0, 0, NULL);
    cmt_counter_add(c1, ts, 2e+10, 2, (char *[]) {"calyptia.com", "cmetrics"});
    cmt_counter_add(c1, ts, 2.32e+12, 2, (char *[]) {"calyptia.com", "cmetrics"});

    c2 = cmt_counter_create(cmt, "cmt", "", "nosubsystem", "No subsystem",
                            2, (char *[]) {"host", "app"});

    cmt_counter_set(c2, ts, 0, 0, NULL);
    cmt_counter_add(c2, ts, 5e+15, 2, (char *[]) {"aaa", "bbb"});

    /* Encode to splunk hec (no static labels) */
    text = cmt_encode_splunk_hec_create(cmt, host, index, source, source_type);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out1) == 0);
    cmt_encode_splunk_hec_destroy(text);

    /* append static labels */
    cmt_label_add(cmt, "dev", "Calyptia");
    cmt_label_add(cmt, "lang", "C");

    text = cmt_encode_splunk_hec_create(cmt, host, index, NULL, NULL);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out2) == 0);
    cmt_encode_splunk_hec_destroy(text);

    cmt_destroy(cmt);
}

/* values to observe in a histogram */
double hist_observe_values[10] = {
                                  0.0 , 1.02, 2.04, 3.06,
                                  4.08, 5.10, 6.12, 7.14,
                                  8.16, 9.18
                                 };

static int histogram_observe_all(struct cmt_histogram *h,
                                 uint64_t timestamp,
                                 int labels_count, char **labels_vals)
{
    int i;
    double val;

    for (i = 0; i < sizeof(hist_observe_values)/(sizeof(double)); i++) {
        val = hist_observe_values[i];
        cmt_histogram_observe(h, timestamp, val, labels_count, labels_vals);
    }

    return i;
}

void test_splunk_hec_histogram()
{
    uint64_t ts;
    cfl_sds_t text;
    struct cmt *cmt;
    struct cmt_histogram *h;
    struct cmt_histogram_buckets *buckets;
    const char *host = "localhost", *index = "fluent-bit-metrics", *source = "fluent-bit-cmetrics", *source_type = "cmetrics";

    char *out1 =
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"0.005\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"0.01\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"0.025\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"0.05\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"0.1\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"0.25\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"0.5\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"1.0\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":3.0,\"le\":\"2.5\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":5.0,\"le\":\"5.0\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":10.0,\"le\":\"10.0\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":10.0,\"le\":\"+Inf\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_sum\":45.9,\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_count\":10.0,\"metric_type\":\"Histogram\"}}";
    char *out2 =
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"0.005\",\"static\":\"test\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"0.01\",\"static\":\"test\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"0.025\",\"static\":\"test\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"0.05\",\"static\":\"test\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"0.1\",\"static\":\"test\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"0.25\",\"static\":\"test\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"0.5\",\"static\":\"test\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":1.0,\"le\":\"1.0\",\"static\":\"test\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":3.0,\"le\":\"2.5\",\"static\":\"test\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":5.0,\"le\":\"5.0\",\"static\":\"test\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":10.0,\"le\":\"10.0\",\"static\":\"test\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_bucket\":10.0,\"le\":\"+Inf\",\"static\":\"test\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_sum\":45.9,\"static\":\"test\",\"metric_type\":\"Histogram\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_count\":10.0,\"static\":\"test\",\"metric_type\":\"Histogram\"}}";

    cmt_initialize();

    /* CMetrics context */
    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    /* Timestamp */
    ts = 1435658235000000123;

    /* Create buckets */
    buckets = cmt_histogram_buckets_create(11,
                                           0.005, 0.01, 0.025, 0.05,
                                           0.1, 0.25, 0.5, 1.0, 2.5,
                                           5.0, 10.0);
    TEST_CHECK(buckets != NULL);

    /* Create a gauge metric type */
    h = cmt_histogram_create(cmt,
                             "k8s", "network", "load", "Network load",
                             buckets,
                             1, (char *[]) {"my_label"});
    TEST_CHECK(h != NULL);

    /* no labels */
    histogram_observe_all(h, ts, 0, NULL);
    text = cmt_encode_splunk_hec_create(cmt, host, index, source, source_type);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out1) == 0);
    cmt_encode_splunk_hec_destroy(text);

    /* static label: register static label for the context */
    cmt_label_add(cmt, "static", "test");
    text = cmt_encode_splunk_hec_create(cmt, host, index, source, source_type);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out2) == 0);
    cmt_encode_splunk_hec_destroy(text);

    /* defined labels: add a custom label value */
    histogram_observe_all(h, ts, 1, (char *[]) {"val"});
    text = cmt_encode_splunk_hec_create(cmt, host, index, source, source_type);
    printf("%s\n", text);
    cmt_encode_splunk_hec_destroy(text);

    cmt_destroy(cmt);
}

void test_splunk_hec_summary()
{
    double sum;
    uint64_t count;
    uint64_t ts;
    double q[6];
    double r[6];
    cfl_sds_t text;
    struct cmt *cmt;
    struct cmt_summary *s;
    const char *host = "localhost", *index = "fluent-bit-metrics", *source = "fluent-bit-cmetrics", *source_type = "cmetrics";

    char *out1 =
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_sum\":51.612894511314444,\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_count\":10.0,\"metric_type\":\"Summary\"}}";
    char *out2 =
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load\":1.0,\"qt\":\"0.1\",\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load\":2.0,\"qt\":\"0.2\",\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load\":3.0,\"qt\":\"0.3\",\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load\":4.0,\"qt\":\"0.4\",\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load\":5.0,\"qt\":\"0.5\",\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load\":6.0,\"qt\":\"1.0\",\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_sum\":51.612894511314444,\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_count\":10.0,\"metric_type\":\"Summary\"}}";
    char *out3 =
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load\":1.0,\"qt\":\"0.1\",\"static\":\"test\",\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load\":2.0,\"qt\":\"0.2\",\"static\":\"test\",\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load\":3.0,\"qt\":\"0.3\",\"static\":\"test\",\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load\":4.0,\"qt\":\"0.4\",\"static\":\"test\",\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load\":5.0,\"qt\":\"0.5\",\"static\":\"test\",\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load\":6.0,\"qt\":\"1.0\",\"static\":\"test\",\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_sum\":51.612894511314444,\"static\":\"test\",\"metric_type\":\"Summary\"}}"
        "{\"host\":\"localhost\",\"time\":1435658235.000000123,\"event\":\"metric\",\"index\":\"fluent-bit-metrics\",\"source\":\"fluent-bit-cmetrics\",\"sourcetype\":\"cmetrics\",\"fields\":{\"metric_name:network.load_count\":10.0,\"static\":\"test\",\"metric_type\":\"Summary\"}}";

    cmt_initialize();

    /* Timestamp */
    ts = 1435658235000000123;

    /* CMetrics context */
    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    /* set quantiles, no labels */
    q[0] = 0.1;
    q[1] = 0.2;
    q[2] = 0.3;
    q[3] = 0.4;
    q[4] = 0.5;
    q[5] = 1.0;

    r[0] = 1;
    r[1] = 2;
    r[2] = 3;
    r[3] = 4;
    r[4] = 5;
    r[5] = 6;

    /* Create a gauge metric type */
    s = cmt_summary_create(cmt,
                           "k8s", "network", "load", "Network load",
                           6, q,
                           1, (char *[]) {"my_label"});
    TEST_CHECK(s != NULL);

    count = 10;
    sum   = 51.612894511314444;

    /* no quantiles, no labels */
    cmt_summary_set_default(s, ts, NULL, sum, count, 0, NULL);
    text = cmt_encode_splunk_hec_create(cmt, host, index, source, source_type);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out1) == 0);
    cmt_encode_splunk_hec_destroy(text);

    cmt_summary_set_default(s, ts, r, sum, count, 0, NULL);
    text = cmt_encode_splunk_hec_create(cmt, host, index, source, source_type);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out2) == 0);
    cmt_encode_splunk_hec_destroy(text);

    /* static label: register static label for the context */
    cmt_label_add(cmt, "static", "test");
    text = cmt_encode_splunk_hec_create(cmt, host, index, source, source_type);
    printf("%s\n", text);
    TEST_CHECK(strcmp(text, out3) == 0);
    cmt_encode_splunk_hec_destroy(text);

    cmt_destroy(cmt);
}


static struct cmt_map_label *make_test_label(const char *value)
{
    struct cmt_map_label *label;

    label = calloc(1, sizeof(struct cmt_map_label));
    TEST_ASSERT(label != NULL);
    label->name = cfl_sds_create(value);
    TEST_ASSERT(label->name != NULL);
    return label;
}

void test_prometheus_remote_write_extra_label_value()
{
    struct cmt *cmt;
    struct cmt_histogram *h;
    struct cmt_histogram_buckets *buckets;
    struct cmt_summary *s;
    struct cmt_exp_histogram *eh;
    struct cmt_metric *metric;
    struct cmt_map_label *extra;
    cfl_sds_t payload;
    double quantiles[1] = {0.5};
    double qvalues[1] = {1.0};
    uint64_t pos_buckets[1] = {1};
    uint64_t ts;

    cmt_initialize();
    ts = cfl_time_now();

    /* Histogram: 1 declared label key, 2 label values on sample */
    cmt = cmt_create();
    TEST_ASSERT(cmt != NULL);
    buckets = cmt_histogram_buckets_create(1, 1.0);
    TEST_ASSERT(buckets != NULL);
    h = cmt_histogram_create(cmt, "ns", "ss", "h", "desc", buckets,
                             1, (char *[]) {"k"});
    TEST_ASSERT(h != NULL);
    TEST_ASSERT(cmt_histogram_observe(h, ts, 0.5, 1, (char *[]) {"v0"}) == 0);
    metric = cfl_list_entry_first(&h->map->metrics, struct cmt_metric, _head);
    extra = make_test_label("v1");
    cfl_list_add(&extra->_head, &metric->labels);

    payload = cmt_encode_prometheus_remote_write_create(cmt);
    TEST_CHECK(payload == NULL);
    if (payload != NULL) {
        cmt_encode_prometheus_remote_write_destroy(payload);
    }
    cmt_destroy(cmt);

    /* Summary: 1 declared label key, 2 label values on sample */
    cmt = cmt_create();
    TEST_ASSERT(cmt != NULL);
    s = cmt_summary_create(cmt, "ns", "ss", "s", "desc", 1, quantiles,
                           1, (char *[]) {"k"});
    TEST_ASSERT(s != NULL);
    TEST_ASSERT(cmt_summary_set_default(s, ts, qvalues, 1.0, 1,
                                        1, (char *[]) {"v0"}) == 0);
    metric = cfl_list_entry_first(&s->map->metrics, struct cmt_metric, _head);
    extra = make_test_label("v1");
    cfl_list_add(&extra->_head, &metric->labels);

    payload = cmt_encode_prometheus_remote_write_create(cmt);
    TEST_CHECK(payload == NULL);
    if (payload != NULL) {
        cmt_encode_prometheus_remote_write_destroy(payload);
    }
    cmt_destroy(cmt);

    /* Exponential histogram: 1 declared label key, 2 label values on sample */
    cmt = cmt_create();
    TEST_ASSERT(cmt != NULL);
    eh = cmt_exp_histogram_create(cmt, "ns", "ss", "eh", "desc",
                                  1, (char *[]) {"k"});
    TEST_ASSERT(eh != NULL);
    TEST_ASSERT(cmt_exp_histogram_set_default(eh, ts, 0, 0, 0.0,
                                              0, 1, pos_buckets,
                                              0, 0, NULL,
                                              CMT_TRUE, 1.0, 1,
                                              1, (char *[]) {"v0"}) == 0);
    metric = cfl_list_entry_first(&eh->map->metrics, struct cmt_metric, _head);
    extra = make_test_label("v1");
    cfl_list_add(&extra->_head, &metric->labels);

    payload = cmt_encode_prometheus_remote_write_create(cmt);
    TEST_CHECK(payload == NULL);
    if (payload != NULL) {
        cmt_encode_prometheus_remote_write_destroy(payload);
    }
    cmt_destroy(cmt);
}

void test_encode_null_output_args(void)
{
    struct cmt *cmt;
    char *buf = NULL;
    size_t sz = 0;

    cmt = cmt_create();
    TEST_ASSERT(cmt != NULL);

    TEST_CHECK(cmt_encode_msgpack_create(cmt, NULL, &sz) != 0);
    TEST_CHECK(cmt_encode_msgpack_create(cmt, &buf, NULL) != 0);
    TEST_CHECK(cmt_encode_cloudwatch_emf_create(cmt, NULL, &sz, 0) != 0);
    TEST_CHECK(cmt_encode_cloudwatch_emf_create(cmt, &buf, NULL, 0) != 0);

    cmt_destroy(cmt);
}

TEST_LIST = {
    {"cmt_msgpack_cleanup_on_error",   test_cmt_to_msgpack_cleanup_on_error},
    {"cmt_msgpack_rejects_malformed_fields", test_cmt_msgpack_rejects_malformed_fields},
    {"cmt_msgpack_null_label_roundtrip", test_cmt_msgpack_null_label_roundtrip},
    {"cmt_msgpack_partial_processing", test_cmt_msgpack_partial_processing},
    {"prometheus_remote_write",        test_prometheus_remote_write},
    {"prometheus_remote_write_labels_are_sorted", test_prometheus_remote_write_labels_are_sorted},
    {"prometheus_remote_write_old_cmt",test_prometheus_remote_write_with_outdated_timestamps},
    {"prometheus_remote_write_skips_only_stale_samples", test_prometheus_remote_write_skips_only_stale_samples},
    {"prometheus_remote_write_continues_after_stale_family", test_prometheus_remote_write_continues_after_stale_family},
    {"prometheus_remote_write_preserves_future_samples", test_prometheus_remote_write_preserves_future_samples},
    {"prometheus_remote_write_skips_only_stale_histograms", test_prometheus_remote_write_skips_only_stale_histograms},
    {"prometheus_remote_write_extra_label_value", test_prometheus_remote_write_extra_label_value},
    {"cmt_msgpack_stability",          test_cmt_to_msgpack_stability},
    {"cmt_msgpack_integrity",          test_cmt_to_msgpack_integrity},
    {"cmt_msgpack_labels",             test_cmt_to_msgpack_labels},
    {"cmt_msgpack_metric_unit_roundtrip", test_cmt_msgpack_metric_unit_roundtrip},
    {"cmt_msgpack",                    test_cmt_to_msgpack},
    {"opentelemetry",                  test_opentelemetry},
    {"cloudwatch_emf",                 test_cloudwatch_emf},
    {"prometheus",                     test_prometheus},
    {"prometheus_histogram_bucket_decimal_label", test_prometheus_histogram_bucket_decimal_label},
    {"prometheus_invalid_name_chars",  test_prometheus_invalid_name_chars},
    {"prometheus_sanitized_name_collisions", test_prometheus_sanitized_name_collisions},
    {"text",                           test_text},
    {"influx",                         test_influx},
    {"influx_without_namespaces",      test_influx_without_namespaces},
    {"encode_null_output_args",        test_encode_null_output_args},
    {"splunk_hec",                     test_splunk_hec},
    {"splunk_hec_floating_point",      test_splunk_hec_floating_point},
    {"splunk_hec_histogram",           test_splunk_hec_histogram},
    {"splunk_hec_summary",             test_splunk_hec_summary},
    { 0 }
};
