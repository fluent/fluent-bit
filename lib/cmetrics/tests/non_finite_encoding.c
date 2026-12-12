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

/*
 * A double can hold NaN and the infinities, and every text encoder has to
 * decide what to do with them: snprintf() renders "nan"/"inf", which is not a
 * valid token in any format we emit. These checks pin down the contract per
 * format, so a future change cannot quietly reintroduce an unparseable payload.
 */

#include <math.h>
#include <string.h>

#include <cmetrics/cmetrics.h>
#include <cmetrics/cmt_gauge.h>
#include <cmetrics/cmt_summary.h>
#include <cmetrics/cmt_histogram.h>
#include <cmetrics/cmt_encode_prometheus.h>
#include <cmetrics/cmt_encode_influx.h>
#include <cmetrics/cmt_encode_splunk_hec.h>
#include <cmetrics/cmt_encode_prometheus_remote_write.h>
#include <cmetrics/cmt_encode_text.h>

#include <cfl/cfl_time.h>

#ifdef CMT_HAVE_PROMETHEUS_TEXT_DECODER
#include <cmetrics/cmt_decode_prometheus.h>
#endif

#include "cmt_tests.h"

#define NF_TIMESTAMP 1700000000000000000ULL

/*
 * One gauge per non-finite value plus one finite reference gauge. The names are
 * chosen so that no output can accidentally contain the lowercase tokens the
 * checks below look for, and the finite sibling proves a non-finite sample is
 * handled on its own instead of taking the rest of the context with it.
 */
static struct cmt *create_context_with_non_finite_gauges(void)
{
    struct cmt *cmt;
    struct cmt_gauge *gauge;

    cmt_initialize();

    cmt = cmt_create();
    if (cmt == NULL) {
        return NULL;
    }

    gauge = cmt_gauge_create(cmt, "cmttest", "nf", "alpha", "sample alpha", 0, NULL);
    if (gauge != NULL) {
        cmt_gauge_set(gauge, NF_TIMESTAMP, NAN, 0, NULL);
    }

    gauge = cmt_gauge_create(cmt, "cmttest", "nf", "bravo", "sample bravo", 0, NULL);
    if (gauge != NULL) {
        cmt_gauge_set(gauge, NF_TIMESTAMP, INFINITY, 0, NULL);
    }

    gauge = cmt_gauge_create(cmt, "cmttest", "nf", "charlie", "sample charlie", 0, NULL);
    if (gauge != NULL) {
        cmt_gauge_set(gauge, NF_TIMESTAMP, -INFINITY, 0, NULL);
    }

    gauge = cmt_gauge_create(cmt, "cmttest", "nf", "delta", "sample delta", 0, NULL);
    if (gauge != NULL) {
        cmt_gauge_set(gauge, NF_TIMESTAMP, 1.5, 0, NULL);
    }

    return cmt;
}

/* No encoder may leak the spelling snprintf() uses for these values */
static void assert_no_snprintf_tokens(cfl_sds_t buf)
{
    TEST_CHECK(strstr(buf, "nan") == NULL);
    TEST_CHECK(strstr(buf, "inf") == NULL);
    TEST_CHECK(strstr(buf, "-inf") == NULL);
}

/*
 * The exposition format defines NaN/+Inf/-Inf as the only spellings for these
 * sample values, so a scraper can read them back.
 */
void test_prometheus_tokens(void)
{
    cfl_sds_t buf;
    struct cmt *cmt;

    cmt = create_context_with_non_finite_gauges();
    TEST_CHECK(cmt != NULL);

    buf = cmt_encode_prometheus_create(cmt, CMT_TRUE);
    TEST_CHECK(buf != NULL);

    if (buf != NULL) {
        TEST_CHECK(strstr(buf, "cmttest_nf_alpha NaN") != NULL);
        TEST_CHECK(strstr(buf, "cmttest_nf_bravo +Inf") != NULL);
        TEST_CHECK(strstr(buf, "cmttest_nf_charlie -Inf") != NULL);
        TEST_CHECK(strstr(buf, "cmttest_nf_delta 1.5") != NULL);

        assert_no_snprintf_tokens(buf);

        cmt_encode_prometheus_destroy(buf);
    }

    cmt_destroy(cmt);
}

/*
 * JSON has no number token for a non-finite double: a bare nan/inf makes the
 * whole event unparseable, so HEC rejects it. The values go out as quoted names
 * and every other metric in the payload survives.
 */
void test_splunk_hec_quotes_names(void)
{
    cfl_sds_t buf;
    struct cmt *cmt;

    cmt = create_context_with_non_finite_gauges();
    TEST_CHECK(cmt != NULL);

    buf = cmt_encode_splunk_hec_create(cmt, "localhost", NULL, NULL, NULL);
    TEST_CHECK(buf != NULL);

    if (buf != NULL) {
        TEST_CHECK(strstr(buf, "\"NaN\"") != NULL);
        TEST_CHECK(strstr(buf, "\"Infinity\"") != NULL);
        TEST_CHECK(strstr(buf, "\"-Infinity\"") != NULL);
        TEST_CHECK(strstr(buf, "1.5") != NULL);

        assert_no_snprintf_tokens(buf);

        cmt_encode_splunk_hec_destroy(buf);
    }

    cmt_destroy(cmt);
}

/*
 * Line protocol cannot express a non-finite float at all: influxd refuses the
 * entire write request when one number does not parse. A scalar sample with no
 * representation is left out, and so are the fields that would carry it, while
 * the finite samples of the same context still reach the server.
 */
void test_influx_drops_unrepresentable_samples(void)
{
    cfl_sds_t buf;
    struct cmt *cmt;

    cmt = create_context_with_non_finite_gauges();
    TEST_CHECK(cmt != NULL);

    buf = cmt_encode_influx_create(cmt);
    TEST_CHECK(buf != NULL);

    if (buf != NULL) {
        /* Only the finite sample is carried */
        TEST_CHECK(strstr(buf, "delta=1.5") != NULL);
        TEST_CHECK(strstr(buf, "alpha") == NULL);
        TEST_CHECK(strstr(buf, "bravo") == NULL);
        TEST_CHECK(strstr(buf, "charlie") == NULL);

        assert_no_snprintf_tokens(buf);

        cmt_encode_influx_destroy(buf);
    }

    cmt_destroy(cmt);
}

/*
 * A histogram keeps its bucket counts when only the sum is non-finite, and a
 * summary keeps its count when the quantiles and the sum are not finite: both
 * still produce a point with at least one field.
 */
void test_influx_keeps_point_with_valid_fields(void)
{
    double quantiles[1];
    double quantile_values[1];
    cfl_sds_t buf;
    struct cmt *cmt;
    struct cmt_summary *summary;
    struct cmt_histogram *histogram;
    struct cmt_histogram_buckets *buckets;

    cmt_initialize();

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    /* Histogram: observing a NaN value poisons only the sum */
    buckets = cmt_histogram_buckets_create(2, 1.0, 2.0);
    TEST_CHECK(buckets != NULL);

    histogram = cmt_histogram_create(cmt, "cmttest", "nf", "echo",
                                     "sample echo", buckets, 0, NULL);
    TEST_CHECK(histogram != NULL);

    if (histogram != NULL) {
        cmt_histogram_observe(histogram, NF_TIMESTAMP, NAN, 0, NULL);
    }

    /* Summary: quantile values and sum are both non-finite */
    quantiles[0] = 0.5;
    quantile_values[0] = NAN;

    summary = cmt_summary_create(cmt, "cmttest", "nf", "foxtrot",
                                 "sample foxtrot", 1, quantiles, 0, NULL);
    TEST_CHECK(summary != NULL);

    if (summary != NULL) {
        cmt_summary_set_default(summary, NF_TIMESTAMP, quantile_values,
                                NAN, 7, 0, NULL);
    }

    buf = cmt_encode_influx_create(cmt);
    TEST_CHECK(buf != NULL);

    if (buf != NULL) {
        /* The bucket counts and the sample count are still written */
        TEST_CHECK(strstr(buf, "1=") != NULL);
        TEST_CHECK(strstr(buf, "count=1") != NULL);
        TEST_CHECK(strstr(buf, "count=7") != NULL);

        /* ...and no field carries a value that influxd cannot parse */
        TEST_CHECK(strstr(buf, "sum=") == NULL);
        assert_no_snprintf_tokens(buf);

        cmt_encode_influx_destroy(buf);
    }

    cmt_destroy(cmt);
}

/*
 * A summary sum is a double: it must reach HEC with its fractional part and
 * sign intact. It used to be funnelled through a uint64_t, which truncated
 * every value and turned a negative or non-finite sum into garbage.
 */
void test_splunk_hec_keeps_summary_sum_precision(void)
{
    double quantiles[1];
    double quantile_values[1];
    cfl_sds_t buf;
    struct cmt *cmt;
    struct cmt_summary *summary;

    cmt_initialize();

    quantiles[0] = 0.5;
    quantile_values[0] = 3.25;

    /* Positive fractional sum */
    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    summary = cmt_summary_create(cmt, "cmttest", "nf", "golf",
                                 "sample golf", 1, quantiles, 0, NULL);
    TEST_CHECK(summary != NULL);

    if (summary != NULL) {
        cmt_summary_set_default(summary, NF_TIMESTAMP, quantile_values, 45.9, 7, 0, NULL);
    }

    buf = cmt_encode_splunk_hec_create(cmt, "localhost", NULL, NULL, NULL);
    TEST_CHECK(buf != NULL);

    if (buf != NULL) {
        TEST_CHECK(strstr(buf, "45.9") != NULL);
        TEST_CHECK(strstr(buf, "45.0") == NULL);
        cmt_encode_splunk_hec_destroy(buf);
    }

    cmt_destroy(cmt);

    /* Negative sum */
    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    summary = cmt_summary_create(cmt, "cmttest", "nf", "hotel",
                                 "sample hotel", 1, quantiles, 0, NULL);
    TEST_CHECK(summary != NULL);

    if (summary != NULL) {
        cmt_summary_set_default(summary, NF_TIMESTAMP, quantile_values, -12.5, 3, 0, NULL);
    }

    buf = cmt_encode_splunk_hec_create(cmt, "localhost", NULL, NULL, NULL);
    TEST_CHECK(buf != NULL);

    if (buf != NULL) {
        TEST_CHECK(strstr(buf, "-12.5") != NULL);
        cmt_encode_splunk_hec_destroy(buf);
    }

    cmt_destroy(cmt);
}

/*
 * JSON numbers must read back as what was recorded. "%g" kept six significant
 * digits, so a byte counter lost its tail, and appending ".0" to a value that
 * %g rendered in scientific notation produced "1e-07.0", which is not a number
 * at all and made the whole event unparseable.
 */
void test_splunk_hec_number_precision(void)
{
    cfl_sds_t buf;
    struct cmt *cmt;
    struct cmt_gauge *gauge;

    /* Value with more than six significant digits */
    cmt_initialize();

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    gauge = cmt_gauge_create(cmt, "cmttest", "nf", "india", "sample india", 0, NULL);
    TEST_CHECK(gauge != NULL);

    if (gauge != NULL) {
        cmt_gauge_set(gauge, NF_TIMESTAMP, 1234567890.0, 0, NULL);
    }

    buf = cmt_encode_splunk_hec_create(cmt, "localhost", NULL, NULL, NULL);
    TEST_CHECK(buf != NULL);

    if (buf != NULL) {
        TEST_CHECK(strstr(buf, "nf.india\":1234567890.0}") != NULL);
        TEST_CHECK(strstr(buf, "1.234568e+09") == NULL);
        cmt_encode_splunk_hec_destroy(buf);
    }

    cmt_destroy(cmt);

    /* Small value: %g switches to scientific notation below 1e-4 */
    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    gauge = cmt_gauge_create(cmt, "cmttest", "nf", "juliet", "sample juliet", 0, NULL);
    TEST_CHECK(gauge != NULL);

    if (gauge != NULL) {
        cmt_gauge_set(gauge, NF_TIMESTAMP, 1e-7, 0, NULL);
    }

    buf = cmt_encode_splunk_hec_create(cmt, "localhost", NULL, NULL, NULL);
    TEST_CHECK(buf != NULL);

    if (buf != NULL) {
        /* No ".0" glued onto an exponential form: that is not a JSON number */
        TEST_CHECK(strstr(buf, "e-07.0") == NULL);
        TEST_CHECK(strstr(buf, "9.9999999999999995e-08}") != NULL);
        cmt_encode_splunk_hec_destroy(buf);
    }

    cmt_destroy(cmt);
}

static int buffer_contains(const char *buf, size_t buf_len, const char *needle)
{
    size_t i;
    size_t needle_len = strlen(needle);

    if (buf == NULL || buf_len < needle_len) {
        return 0;
    }

    for (i = 0; i + needle_len <= buf_len; i++) {
        if (memcmp(buf + i, needle, needle_len) == 0) {
            return 1;
        }
    }

    return 0;
}

/*
 * Remote write carries bucket bounds as label values, so they follow the
 * exposition spelling even though the sample value itself is a protobuf double.
 */
void test_remote_write_bucket_bound_label(void)
{
    uint64_t now;
    cfl_sds_t buf;
    struct cmt *cmt;
    struct cmt_histogram *histogram;
    struct cmt_histogram_buckets *buckets;

    cmt_initialize();

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    buckets = cmt_histogram_buckets_create(2, 1.0, NAN);
    TEST_CHECK(buckets != NULL);

    histogram = cmt_histogram_create(cmt, "cmttest", "nf", "lima",
                                     "sample lima", buckets, 0, NULL);
    TEST_CHECK(histogram != NULL);

    /*
     * Remote write drops samples older than its staleness cutoff, so this case
     * needs a current timestamp rather than the one used by the other cases.
     */
    now = cfl_time_now();

    if (histogram != NULL) {
        cmt_histogram_observe(histogram, now, 0.5, 0, NULL);
    }

    buf = cmt_encode_prometheus_remote_write_create(cmt);
    TEST_CHECK(buf != NULL);

    if (buf != NULL) {
        TEST_CHECK(buffer_contains(buf, cfl_sds_len(buf), "NaN") == 1);
        TEST_CHECK(buffer_contains(buf, cfl_sds_len(buf), "nan") == 0);
        cmt_encode_prometheus_remote_write_destroy(buf);
    }

    cmt_destroy(cmt);
}

/* The human readable format uses the same tokens as the exposition format */
void test_text_tokens(void)
{
    cfl_sds_t buf;
    struct cmt *cmt;

    cmt = create_context_with_non_finite_gauges();
    TEST_CHECK(cmt != NULL);

    buf = cmt_encode_text_create(cmt);
    TEST_CHECK(buf != NULL);

    if (buf != NULL) {
        TEST_CHECK(strstr(buf, "alpha = NaN") != NULL);
        TEST_CHECK(strstr(buf, "bravo = +Inf") != NULL);
        TEST_CHECK(strstr(buf, "charlie = -Inf") != NULL);
        TEST_CHECK(strstr(buf, "delta = 1.5") != NULL);

        assert_no_snprintf_tokens(buf);

        cmt_encode_text_destroy(buf);
    }

    cmt_destroy(cmt);
}

#ifdef CMT_HAVE_PROMETHEUS_TEXT_DECODER
/*
 * What we emit must read back as what we parsed: encode, decode and encode
 * again have to produce the same text, otherwise a scraper that forwards our
 * output would see different values than the pipeline produced.
 */
void test_prometheus_round_trip(void)
{
    cfl_sds_t first;
    cfl_sds_t second;
    struct cmt *cmt;
    struct cmt *decoded;

    cmt = create_context_with_non_finite_gauges();
    TEST_CHECK(cmt != NULL);

    first = cmt_encode_prometheus_create(cmt, CMT_TRUE);
    TEST_CHECK(first != NULL);

    if (first != NULL) {
        decoded = NULL;

        TEST_CHECK(cmt_decode_prometheus_create(&decoded, first,
                                                cfl_sds_len(first), NULL) == 0);

        if (decoded != NULL) {
            second = cmt_encode_prometheus_create(decoded, CMT_TRUE);
            TEST_CHECK(second != NULL);

            if (second != NULL) {
                TEST_CHECK(strcmp(second, first) == 0);
                cmt_encode_prometheus_destroy(second);
            }

            cmt_decode_prometheus_destroy(decoded);
        }

        cmt_encode_prometheus_destroy(first);
    }

    cmt_destroy(cmt);
}
#endif

TEST_LIST = {
    {"prometheus_tokens", test_prometheus_tokens},
    {"splunk_hec_quotes_names", test_splunk_hec_quotes_names},
    {"influx_drops_unrepresentable_samples", test_influx_drops_unrepresentable_samples},
    {"influx_keeps_point_with_valid_fields", test_influx_keeps_point_with_valid_fields},
    {"splunk_hec_keeps_summary_sum_precision", test_splunk_hec_keeps_summary_sum_precision},
    {"splunk_hec_number_precision", test_splunk_hec_number_precision},
    {"remote_write_bucket_bound_label", test_remote_write_bucket_bound_label},
    {"text_tokens", test_text_tokens},
#ifdef CMT_HAVE_PROMETHEUS_TEXT_DECODER
    {"prometheus_round_trip", test_prometheus_round_trip},
#endif
    { 0 }
};
