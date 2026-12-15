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
 * Release paths of the OTLP decoder when a metric cannot be registered.
 *
 * This test is linked with '-Wl,--wrap=cfl_sds_create' (see CMakeLists.txt),
 * which routes the calls the library makes to cfl_sds_create() through the
 * wrapper below. The wrapper reports a failed allocation for one selected
 * string, which is the only way to reach these paths with a valid payload.
 */

#include <cmetrics/cmetrics.h>
#include <cmetrics/cmt_histogram.h>
#include <cmetrics/cmt_decode_opentelemetry.h>
#include <cmetrics/cmt_encode_msgpack.h>
#include <fluent-otel-proto/fluent-otel.h>

#include <stdlib.h>
#include <string.h>

#include "cmt_tests.h"

#define METRIC_NAME        "decode_failure_metric"
#define METRIC_DESCRIPTION "decode failure description"
#define METRIC_UNIT        "decode_failure_unit"

#define KIND_GAUGE         0
#define KIND_SUM           1
#define KIND_HISTOGRAM     2
#define KIND_EXP_HISTOGRAM 3
#define KIND_SUMMARY       4
#define KIND_COUNT         5

static const char *failing_string = NULL;
static int         failed_calls = 0;

cfl_sds_t __real_cfl_sds_create(const char *str);

cfl_sds_t __wrap_cfl_sds_create(const char *str)
{
    if (failing_string != NULL && str != NULL &&
        strcmp(str, failing_string) == 0) {
        failed_calls++;

        return NULL;
    }

    return __real_cfl_sds_create(str);
}

static cfl_sds_t generate_payload(int kind)
{
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest request;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics               resource_metrics;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics                  scope_metrics;
    Opentelemetry__Proto__Metrics__V1__Metric                        metric;
    Opentelemetry__Proto__Metrics__V1__Gauge                         gauge;
    Opentelemetry__Proto__Metrics__V1__Sum                           sum;
    Opentelemetry__Proto__Metrics__V1__Histogram                     histogram;
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogram          exp_histogram;
    Opentelemetry__Proto__Metrics__V1__Summary                       summary;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint               number_point;
    Opentelemetry__Proto__Metrics__V1__HistogramDataPoint            histogram_point;
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogramDataPoint exp_histogram_point;
    Opentelemetry__Proto__Metrics__V1__SummaryDataPoint              summary_point;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint              *number_point_list[1];
    Opentelemetry__Proto__Metrics__V1__HistogramDataPoint           *histogram_point_list[1];
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogramDataPoint *exp_histogram_point_list[1];
    Opentelemetry__Proto__Metrics__V1__SummaryDataPoint             *summary_point_list[1];
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics              *resource_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics                 *scope_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__Metric                       *metric_list[1];
    double                                                           bounds[2] = {1.0, 2.0};
    uint64_t                                                         counts[3] = {1, 2, 3};
    size_t                                                           payload_size;
    unsigned char                                                   *packed_payload;
    cfl_sds_t                                                        payload;

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__init(&request);
    opentelemetry__proto__metrics__v1__resource_metrics__init(&resource_metrics);
    opentelemetry__proto__metrics__v1__scope_metrics__init(&scope_metrics);
    opentelemetry__proto__metrics__v1__metric__init(&metric);
    opentelemetry__proto__metrics__v1__gauge__init(&gauge);
    opentelemetry__proto__metrics__v1__sum__init(&sum);
    opentelemetry__proto__metrics__v1__histogram__init(&histogram);
    opentelemetry__proto__metrics__v1__exponential_histogram__init(&exp_histogram);
    opentelemetry__proto__metrics__v1__summary__init(&summary);
    opentelemetry__proto__metrics__v1__number_data_point__init(&number_point);
    opentelemetry__proto__metrics__v1__histogram_data_point__init(&histogram_point);
    opentelemetry__proto__metrics__v1__exponential_histogram_data_point__init(&exp_histogram_point);
    opentelemetry__proto__metrics__v1__summary_data_point__init(&summary_point);

    number_point.time_unix_nano = 1;
    number_point.value_case = OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_DOUBLE;
    number_point.as_double = 1.5;
    number_point_list[0] = &number_point;

    histogram_point.time_unix_nano = 1;
    histogram_point.count = 6;
    histogram_point.has_sum = CMT_TRUE;
    histogram_point.sum = 7.0;
    histogram_point.n_explicit_bounds = 2;
    histogram_point.explicit_bounds = bounds;
    histogram_point.n_bucket_counts = 3;
    histogram_point.bucket_counts = counts;
    histogram_point_list[0] = &histogram_point;

    exp_histogram_point.time_unix_nano = 1;
    exp_histogram_point.count = 1;
    exp_histogram_point.zero_count = 1;
    exp_histogram_point_list[0] = &exp_histogram_point;

    summary_point.time_unix_nano = 1;
    summary_point.count = 1;
    summary_point.sum = 1.0;
    summary_point_list[0] = &summary_point;

    metric.name = METRIC_NAME;
    metric.description = METRIC_DESCRIPTION;
    metric.unit = METRIC_UNIT;

    if (kind == KIND_GAUGE) {
        gauge.n_data_points = 1;
        gauge.data_points = number_point_list;
        metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE;
        metric.gauge = &gauge;
    }
    else if (kind == KIND_SUM) {
        sum.n_data_points = 1;
        sum.data_points = number_point_list;
        sum.is_monotonic = CMT_TRUE;
        sum.aggregation_temporality =
            OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE;
        metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_SUM;
        metric.sum = &sum;
    }
    else if (kind == KIND_HISTOGRAM) {
        histogram.n_data_points = 1;
        histogram.data_points = histogram_point_list;
        histogram.aggregation_temporality =
            OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE;
        metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_HISTOGRAM;
        metric.histogram = &histogram;
    }
    else if (kind == KIND_EXP_HISTOGRAM) {
        exp_histogram.n_data_points = 1;
        exp_histogram.data_points = exp_histogram_point_list;
        exp_histogram.aggregation_temporality =
            OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE;
        metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_EXPONENTIAL_HISTOGRAM;
        metric.exponential_histogram = &exp_histogram;
    }
    else {
        summary.n_data_points = 1;
        summary.data_points = summary_point_list;
        metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_SUMMARY;
        metric.summary = &summary;
    }

    metric_list[0] = &metric;
    scope_metrics.n_metrics = 1;
    scope_metrics.metrics = metric_list;

    scope_metrics_list[0] = &scope_metrics;
    resource_metrics.n_scope_metrics = 1;
    resource_metrics.scope_metrics = scope_metrics_list;

    resource_metrics_list[0] = &resource_metrics;
    request.n_resource_metrics = 1;
    request.resource_metrics = resource_metrics_list;

    payload_size = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__get_packed_size(&request);
    packed_payload = calloc(1, payload_size);
    if (packed_payload == NULL) {
        return NULL;
    }

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__pack(&request,
                                                                                         packed_payload);

    payload = cfl_sds_create_len((char *) packed_payload, payload_size);
    free(packed_payload);

    return payload;
}

/* Decode the payload while the allocation of 'string' is reported as failed.
 * Returns the decoder result, 'failures' gets the number of rejected calls.
 */
static int decode_payload(cfl_sds_t payload, const char *string, int *failures)
{
    int              ret;
    size_t           offset;
    char            *msgpack_buffer;
    size_t           msgpack_size;
    struct cmt      *context;
    struct cfl_list  result_list;

    offset = 0;
    failed_calls = 0;
    failing_string = string;

    ret = cmt_decode_opentelemetry_create(&result_list, payload, cfl_sds_len(payload),
                                          &offset);

    failing_string = NULL;
    *failures = failed_calls;

    if (ret != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        return ret;
    }

    context = cfl_list_entry_first(&result_list, struct cmt, _head);
    ret = cmt_encode_msgpack_create(context, &msgpack_buffer, &msgpack_size);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        cmt_encode_msgpack_destroy(msgpack_buffer);
    }

    cmt_decode_opentelemetry_destroy(&result_list);

    return CMT_DECODE_OPENTELEMETRY_SUCCESS;
}

static void check_kind(int kind)
{
    const char *strings[] = {METRIC_NAME, METRIC_DESCRIPTION, METRIC_UNIT};
    cfl_sds_t   payload;
    size_t      index;
    int         failures;
    int         ret;

    payload = generate_payload(kind);
    TEST_ASSERT(payload != NULL);

    /* control: the payload is valid */
    ret = decode_payload(payload, NULL, &failures);
    TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_SUCCESS);
    TEST_CHECK(failures == 0);

    /* the metric cannot be created (name, description) or completed (unit) */
    for (index = 0; index < sizeof(strings) / sizeof(strings[0]); index++) {
        ret = decode_payload(payload, strings[index], &failures);
        TEST_CHECK(ret != CMT_DECODE_OPENTELEMETRY_SUCCESS);
        TEST_MSG("kind: %d, string: %s, result: %d", kind, strings[index], ret);
        TEST_CHECK(failures > 0);
        TEST_MSG("kind: %d, string: %s was not requested", kind, strings[index]);
    }

    /* the decoder keeps working after the failures */
    ret = decode_payload(payload, NULL, &failures);
    TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_SUCCESS);

    cfl_sds_destroy(payload);
}

static void test_histogram_registration_failure(void)
{
    cmt_initialize();

    check_kind(KIND_HISTOGRAM);
}

static void test_other_types_registration_failure(void)
{
    int kind;

    cmt_initialize();

    for (kind = 0; kind < KIND_COUNT; kind++) {
        if (kind != KIND_HISTOGRAM) {
            check_kind(kind);
        }
    }
}

/* the bucket layout of a decoded histogram comes from its data points */
static void test_histogram_buckets_from_data_point(void)
{
    cfl_sds_t             payload;
    size_t                offset;
    struct cmt           *context;
    struct cmt_histogram *histogram;
    struct cfl_list       result_list;
    int                   ret;

    cmt_initialize();

    payload = generate_payload(KIND_HISTOGRAM);
    TEST_ASSERT(payload != NULL);

    offset = 0;
    ret = cmt_decode_opentelemetry_create(&result_list, payload, cfl_sds_len(payload),
                                          &offset);
    TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_SUCCESS);
    if (ret == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        context = cfl_list_entry_first(&result_list, struct cmt, _head);
        TEST_CHECK(cfl_list_size(&context->histograms) == 1);
        if (cfl_list_size(&context->histograms) == 1) {
            histogram = cfl_list_entry_first(&context->histograms,
                                             struct cmt_histogram, _head);
            TEST_CHECK(histogram->buckets != NULL);
            if (histogram->buckets != NULL) {
                TEST_CHECK(histogram->buckets->count == 2);
                if (histogram->buckets->count == 2) {
                    TEST_CHECK(histogram->buckets->upper_bounds[0] == 1.0);
                    TEST_CHECK(histogram->buckets->upper_bounds[1] == 2.0);
                }
            }
        }
        cmt_decode_opentelemetry_destroy(&result_list);
    }

    cfl_sds_destroy(payload);
}

TEST_LIST = {
    {"histogram_registration_failure",    test_histogram_registration_failure},
    {"other_types_registration_failure",  test_other_types_registration_failure},
    {"histogram_buckets_from_data_point", test_histogram_buckets_from_data_point},
    { 0 }
};
