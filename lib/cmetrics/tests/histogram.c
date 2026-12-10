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

#include <cmetrics/cmetrics.h>
#include <cmetrics/cmt_histogram.h>
#include <cmetrics/cmt_encode_prometheus.h>
#include <cmetrics/cmt_encode_cloudwatch_emf.h>
#include <cmetrics/cmt_map.h>
#include "cmt_tests.h"

#include <math.h>
#include <float.h>
#include <stdbool.h>

/* values to observe in a histogram */
double hist_observe_values[10] = {
                                  0.0 , 1.02, 2.04, 3.06,
                                  4.08, 5.10, 6.12, 7.14,
                                  8.16, 9.18
                                 };

/*
 * histogram bucket values: the values computed in the buckets,
 * all of them are uint64_t.
 *
 * Note that on all examples we use the default buckets values, created manually
 * and through the API:
 *
 * - 11 bucket values
 * -  1 +Inf bucket value
 */
uint64_t hist_buckets_values[12] = {1, 1, 1, 1, 1, 1, 1, 1,
                                    3, 5, 10, 10};

/* histogram _count value */
uint64_t hist_count = 10;

/* histogram _sum value */
double hist_sum = 45.9;

bool fequal(double a, double b)
{
    return (fabs(a - b) < (DBL_EPSILON * fabs(a + b)));
}

static void histogram_check(struct cmt_histogram *h,
                            int labels_count, char **labels_vals)
{
    int i;
    int ret;
    uint64_t val;
    struct cmt_metric *metric;

    /* retrieve the metric context */
    metric = cmt_map_metric_get(&h->opts, h->map,
                                labels_count, labels_vals, CMT_TRUE);
    TEST_CHECK(metric != NULL);

    /* check bucket values */
    for (i = 0; i < (sizeof(hist_buckets_values)/sizeof(uint64_t)); i++) {
        val = cmt_metric_hist_get_value(metric, i);
        TEST_CHECK(val == hist_buckets_values[i]);
    }

    /* check _count */
    TEST_CHECK(hist_count == cmt_metric_hist_get_count_value(metric));

    /* check _sum */
    ret = fequal(hist_sum, cmt_metric_hist_get_sum_value(metric));
    TEST_CHECK(ret != 0);
}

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

static void prometheus_encode_test(struct cmt *cmt)
{
    cfl_sds_t buf;

    buf = cmt_encode_prometheus_create(cmt, CMT_FALSE);
    printf("\n%s\n", buf);
    cmt_encode_prometheus_destroy(buf);
}

void test_histogram_non_finite_bucket_labels()
{
    /*
     * Cover non-finite bucket bounds: the exposition format spells them
     * -Inf/NaN/+Inf, exactly like the implicit top bucket, and never with the
     * "inf"/"nan" that snprintf() produces nor with a ".0" suffix.
     */
    uint64_t ts;
    cfl_sds_t buf;
    struct cmt *cmt;
    struct cmt_histogram *h;
    struct cmt_histogram_buckets *buckets;

    cmt_initialize();

    ts = 0;
    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    buckets = cmt_histogram_buckets_create(3, -INFINITY, NAN, INFINITY);
    TEST_CHECK(buckets != NULL);

    h = cmt_histogram_create(cmt,
                             "cm", "encoding", "non_finite_bucket",
                             "Histogram non-finite bucket label",
                             buckets,
                             0, NULL);
    TEST_CHECK(h != NULL);

    cmt_histogram_observe(h, ts, 42.0, 0, NULL);

    buf = cmt_encode_prometheus_create(cmt, CMT_TRUE);
    TEST_CHECK(buf != NULL);
    if (buf != NULL) {
        TEST_CHECK(strstr(buf,
                          "cm_encoding_non_finite_bucket_bucket{le=\"-Inf\"} 0 0") != NULL);
        TEST_CHECK(strstr(buf,
                          "cm_encoding_non_finite_bucket_bucket{le=\"NaN\"} 1 0") != NULL);
        TEST_CHECK(strstr(buf,
                          "cm_encoding_non_finite_bucket_bucket{le=\"+Inf\"} 1 0") != NULL);
        TEST_CHECK(strstr(buf, "le=\"-inf\"") == NULL);
        TEST_CHECK(strstr(buf, "le=\"nan\"") == NULL);
        TEST_CHECK(strstr(buf, "le=\"inf\"") == NULL);
        TEST_CHECK(strstr(buf, "le=\"-Inf.0\"") == NULL);
        TEST_CHECK(strstr(buf, "le=\"NaN.0\"") == NULL);
        TEST_CHECK(strstr(buf, "le=\"+Inf.0\"") == NULL);
        cmt_encode_prometheus_destroy(buf);
    }

    cmt_destroy(cmt);
}


void test_histogram()
{
    uint64_t ts;
    struct cmt *cmt;
    struct cmt_histogram *h;
    struct cmt_histogram_buckets *buckets;

    cmt_initialize();

    /* Timestamp */
    ts = cfl_time_now();

    /* CMetrics context */
    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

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
    histogram_check(h, 0, NULL);
    prometheus_encode_test(cmt);

    /* static label: register static label for the context */
    cmt_label_add(cmt, "static", "test");
    histogram_check(h, 0, NULL);
    prometheus_encode_test(cmt);

    /* defined labels: add a custom label value */
    histogram_observe_all(h, ts, 1, (char *[]) {"val"});
    histogram_check(h, 1, (char *[]) {"val"});
    prometheus_encode_test(cmt);

    cmt_destroy(cmt);
}

void test_set_defaults()
{
    uint64_t ts;
    struct cmt *cmt;
    struct cmt_histogram *h;
    struct cmt_histogram_buckets *buckets;

    cmt_initialize();

    /* Timestamp */
    ts = cfl_time_now();

    /* CMetrics context */
    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    /* Create buckets */
    buckets = cmt_histogram_buckets_default_create();
    TEST_CHECK(buckets != NULL);

    /* Create a gauge metric type */
    h = cmt_histogram_create(cmt,
                             "k8s", "network", "load", "Network load",
                             buckets,
                             1, (char *[]) {"my_label"});
    TEST_CHECK(h != NULL);

    /* set default buckets values / no labels */
    cmt_histogram_set_default(h, ts,
                              hist_buckets_values,
                              hist_sum, hist_count, 0, NULL);
    histogram_check(h, 0, NULL);
    prometheus_encode_test(cmt);

    /* static label: register static label for the context */
    cmt_label_add(cmt, "static", "test");
    histogram_check(h, 0, NULL);
    prometheus_encode_test(cmt);

    /* perform observation with labels */
    histogram_observe_all(h, ts, 1, (char *[]) {"val"});
    histogram_check(h, 1, (char *[]) {"val"});
    prometheus_encode_test(cmt);

    cmt_destroy(cmt);
}

void test_prometheus_large_integer_bucket_precision()
{
    int ret;
    uint64_t ts;
    cfl_sds_t buf;
    struct cmt *cmt;
    struct cmt_histogram *h;
    struct cmt_histogram_buckets *buckets;
    uint64_t bucket_values[9] = {0};
    double bucket_bounds[8] = {
        100.0, 1024.0, 2048.0, 4096.0,
        100.0 * 1024.0, 1024.0 * 1024.0,
        4.0 * 1024.0 * 1024.0, 10.0 * 1024.0 * 1024.0
    };

    cmt_initialize();

    ts = cfl_time_now();

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);

    buckets = cmt_histogram_buckets_create_size(bucket_bounds,
                                                sizeof(bucket_bounds) / sizeof(double));
    TEST_CHECK(buckets != NULL);

    h = cmt_histogram_create(cmt,
                             "k8s", "network", "record_sizes", "Record sizes",
                             buckets,
                             0, NULL);
    TEST_CHECK(h != NULL);

    ret = cmt_histogram_set_default(h, ts,
                                    bucket_values,
                                    0.0, 0, 0, NULL);
    TEST_CHECK(ret == 0);

    buf = cmt_encode_prometheus_create(cmt, CMT_FALSE);
    TEST_CHECK(buf != NULL);

    TEST_CHECK(strstr(buf, "k8s_network_record_sizes_bucket{le=\"1048576.0\"}") != NULL);
    TEST_CHECK(strstr(buf, "k8s_network_record_sizes_bucket{le=\"4194304.0\"}") != NULL);
    TEST_CHECK(strstr(buf, "k8s_network_record_sizes_bucket{le=\"10485760.0\"}") != NULL);
    TEST_CHECK(strstr(buf, "k8s_network_record_sizes_bucket{le=\"1.04858e+06\"}") == NULL);
    TEST_CHECK(strstr(buf, "k8s_network_record_sizes_bucket{le=\"4.1943e+06\"}") == NULL);
    TEST_CHECK(strstr(buf, "k8s_network_record_sizes_bucket{le=\"1.04858e+07\"}") == NULL);

    cmt_encode_prometheus_destroy(buf);
    cmt_destroy(cmt);
}

static int emf_read_double(char *buf, size_t size, char *key, double *value)
{
    size_t   index;
    size_t   key_length;
    uint64_t bits;
    int      byte;

    key_length = strlen(key);

    for (index = 0; index + key_length + 10 <= size; index++) {
        if ((unsigned char) buf[index] == (0xa0 | key_length) &&
            memcmp(&buf[index + 1], key, key_length) == 0 &&
            (unsigned char) buf[index + 1 + key_length] == 0xcb) {
            bits = 0;
            for (byte = 0; byte < 8; byte++) {
                bits = (bits << 8) |
                       (unsigned char) buf[index + 2 + key_length + byte];
            }
            memcpy(value, &bits, sizeof(double));
            return 0;
        }
    }

    return -1;
}

/* Min / Max of a large histogram must be computed without sorting all the
 * bucket counters, and keep reporting the same values
 */
void test_cloudwatch_emf_min_max()
{
    int                           ret;
    size_t                        index;
    size_t                        bucket_count;
    size_t                        out_size;
    double                        value;
    double                       *bounds;
    uint64_t                     *counts;
    char                         *out_buf;
    struct cmt                   *cmt;
    struct cmt_histogram         *histogram;
    struct cmt_histogram_buckets *buckets;

    cmt_initialize();

    bucket_count = 65534;
    bounds = calloc(bucket_count, sizeof(double));
    counts = calloc(bucket_count + 1, sizeof(uint64_t));
    TEST_ASSERT(bounds != NULL && counts != NULL);

    for (index = 0; index < bucket_count; index++) {
        bounds[index] = (double) (index + 1);
        counts[index] = 10 + (index % 1000);
    }
    counts[1234] = 3;
    counts[4321] = 5000;
    counts[bucket_count] = 9000;

    cmt = cmt_create();
    TEST_ASSERT(cmt != NULL);

    buckets = cmt_histogram_buckets_create_size(bounds, bucket_count);
    TEST_ASSERT(buckets != NULL);

    histogram = cmt_histogram_create(cmt, "test", "emf", "large", "help",
                                     buckets, 0, NULL);
    TEST_ASSERT(histogram != NULL);

    ret = cmt_histogram_set_default(histogram, 1, counts, 1.0, 9000, 0, NULL);
    TEST_CHECK(ret == 0);

    ret = cmt_encode_cloudwatch_emf_create(cmt, &out_buf, &out_size, CMT_FALSE);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(emf_read_double(out_buf, out_size, "Min", &value) == 0);
        TEST_CHECK(value == 3.0);
        TEST_MSG("Min=%f", value);

        /* the second highest counter of the sorted set is reported */
        TEST_CHECK(emf_read_double(out_buf, out_size, "Max", &value) == 0);
        TEST_CHECK(value == 5000.0);
        TEST_MSG("Max=%f", value);

        cmt_encode_cloudwatch_emf_destroy(out_buf);
    }

    cmt_destroy(cmt);
    free(bounds);
    free(counts);
}

TEST_LIST = {
    {"non_finite_bucket_labels"                 , test_histogram_non_finite_bucket_labels},
    {"histogram"                                , test_histogram},
    {"set_defaults"                             , test_set_defaults},
    {"prometheus_large_integer_bucket_precision", test_prometheus_large_integer_bucket_precision},
    {"cloudwatch_emf_min_max"                   , test_cloudwatch_emf_min_max},
    { 0 }
};
