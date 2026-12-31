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

#include <cmetrics/cmetrics.h>
#include <inttypes.h>
#include <cmetrics/cmt_gauge.h>
#include <cmetrics/cmt_counter.h>
#include <cmetrics/cmt_untyped.h>
#include <cmetrics/cmt_summary.h>
#include <cmetrics/cmt_histogram.h>
#include <cmetrics/cmt_exp_histogram.h>
#include <cmetrics/cmt_map.h>
#include <cmetrics/cmt_cat.h>
#include <cmetrics/cmt_otlp_metadata.h>
#include <cmetrics/cmt_variant_utils.h>
#include <cmetrics/cmt_metric.h>
#include <cmetrics/cmt_encode_text.h>
#include <cmetrics/cmt_encode_prometheus.h>
#include <cmetrics/cmt_decode_opentelemetry.h>
#include <cmetrics/cmt_encode_opentelemetry.h>
#include <cmetrics/cmt_encode_msgpack.h>
#include <cmetrics/cmt_decode_msgpack.h>
#include <cfl/cfl_time.h>

#include "cmt_tests.h"

static struct cmt *generate_api_test_data()
{
    double                        quantiles[5];
    struct cmt_histogram_buckets *buckets;
    double                        val;
    uint64_t                      ts;
    uint64_t                      exp_positive[3] = {3, 5, 7};
    uint64_t                      exp_negative[2] = {2, 1};
    struct cmt                   *cmt;
    struct cmt_counter           *counter;
    struct cmt_gauge             *gauge;
    struct cmt_summary           *summary;
    struct cmt_histogram         *histogram;
    struct cmt_untyped           *untyped;
    struct cmt_exp_histogram     *exp_histogram;

    ts = 123456789;
    cmt = cmt_create();
    if (cmt == NULL) {
        return NULL;
    }

    counter = cmt_counter_create(cmt, "kubernetes", "network", "load_counter", "Network load counter",
                                 2, (char *[]) {"hostname", "app"});
    if (counter == NULL) {
        cmt_destroy(cmt);
        return NULL;
    }

    cmt_counter_get_val(counter, 0, NULL, &val);
    cmt_counter_inc(counter, ts, 0, NULL);
    cmt_counter_add(counter, ts, 2, 0, NULL);
    cmt_counter_inc(counter, ts, 2, (char *[]) {"localhost", "cmetrics"});
    cmt_counter_add(counter, ts, 10.55, 2, (char *[]) {"localhost", "test"});
    cmt_counter_set(counter, ts, 12.15, 2, (char *[]) {"localhost", "test"});

    gauge = cmt_gauge_create(cmt, "kubernetes", "network", "load_gauge", "Network load gauge", 0, NULL);
    if (gauge == NULL) {
        cmt_destroy(cmt);
        return NULL;
    }

    cmt_gauge_set(gauge, ts, 2.0, 0, NULL);
    cmt_gauge_inc(gauge, ts, 0, NULL);
    cmt_gauge_sub(gauge, ts, 5.0, 0, NULL);
    gauge->map->unit = cfl_sds_create("bytes");
    if (gauge->map->unit == NULL) {
        cmt_destroy(cmt);
        return NULL;
    }

    untyped = cmt_untyped_create(cmt, "kubernetes", "network", "load_untyped", "Network load untyped", 0, NULL);
    if (untyped == NULL) {
        cmt_destroy(cmt);
        return NULL;
    }
    cmt_untyped_set(untyped, ts, -7.0, 0, NULL);

    buckets = cmt_histogram_buckets_create(3, 0.05, 5.0, 10.0);
    histogram = cmt_histogram_create(cmt,
                                     "k8s", "network", "load_histogram", "Network load histogram",
                                     buckets,
                                     1, (char *[]) {"my_label"});
    if (histogram == NULL) {
        cmt_destroy(cmt);
        return NULL;
    }

    cmt_histogram_observe(histogram, ts, 0.001, 0, NULL);
    cmt_histogram_observe(histogram, ts, 8.0, 0, NULL);
    cmt_histogram_observe(histogram, ts, 1000, 1, (char *[]) {"my_val"});

    quantiles[0] = 0.1;
    quantiles[1] = 0.2;
    quantiles[2] = 0.3;
    quantiles[3] = 0.4;
    quantiles[4] = 0.5;

    summary = cmt_summary_create(cmt,
                                 "k8s", "disk", "load_summary", "Disk load summary",
                                 5, quantiles,
                                 1, (char *[]) {"my_label"});
    if (summary == NULL) {
        cmt_destroy(cmt);
        return NULL;
    }

    quantiles[0] = 11.11;
    quantiles[1] = 22.22;
    quantiles[2] = 33.33;
    quantiles[3] = 44.44;
    quantiles[4] = 55.55;
    cmt_summary_set_default(summary, ts, quantiles, 51.612894511314444, 10, 1, (char *[]) {"my_val"});

    exp_histogram = cmt_exp_histogram_create(cmt, "cm", "native", "exp_hist", "native exp histogram",
                                             1, (char *[]) {"endpoint"});
    if (exp_histogram == NULL) {
        cmt_destroy(cmt);
        return NULL;
    }

    cmt_exp_histogram_set_default(exp_histogram,
                                  ts,
                                  2,
                                  11,
                                  0.5,
                                  -2,
                                  3,
                                  exp_positive,
                                  -1,
                                  2,
                                  exp_negative,
                                  CMT_TRUE,
                                  42.25,
                                  29,
                                  1,
                                  (char *[]) {"api"});

    return cmt;
}

static int compare_text_lines(const void *a, const void *b)
{
    const char *line_a;
    const char *line_b;

    line_a = *(const char * const *) a;
    line_b = *(const char * const *) b;

    return strcmp(line_a, line_b);
}

static char *duplicate_test_string(const char *source)
{
#ifdef _WIN32
    return _strdup(source);
#else
    return strdup(source);
#endif
}

static char *tokenize_test_string(char *source,
                                  const char *delimiters,
                                  char **context)
{
#ifdef _WIN32
    return strtok_s(source, delimiters, context);
#else
    return strtok_r(source, delimiters, context);
#endif
}

static int are_texts_equivalent_ignoring_line_order(const char *left, const char *right)
{
    char   *left_copy;
    char   *right_copy;
    char   *saveptr;
    char   *line;
    char  **left_lines;
    char  **right_lines;
    size_t  left_count;
    size_t  right_count;
    size_t  index;
    size_t  max_lines;

    if (left == NULL || right == NULL) {
        return CMT_FALSE;
    }

    left_copy = duplicate_test_string(left);
    right_copy = duplicate_test_string(right);
    if (left_copy == NULL || right_copy == NULL) {
        free(left_copy);
        free(right_copy);
        return CMT_FALSE;
    }

    max_lines = 1;
    for (index = 0; left[index] != '\0'; index++) {
        if (left[index] == '\n') {
            max_lines++;
        }
    }
    for (index = 0; right[index] != '\0'; index++) {
        if (right[index] == '\n') {
            max_lines++;
        }
    }

    left_lines = calloc(max_lines, sizeof(char *));
    right_lines = calloc(max_lines, sizeof(char *));
    if (left_lines == NULL || right_lines == NULL) {
        free(left_lines);
        free(right_lines);
        free(left_copy);
        free(right_copy);
        return CMT_FALSE;
    }

    left_count = 0;
    saveptr = NULL;
    line = tokenize_test_string(left_copy, "\n", &saveptr);
    while (line != NULL) {
        left_lines[left_count++] = line;
        line = tokenize_test_string(NULL, "\n", &saveptr);
    }

    right_count = 0;
    saveptr = NULL;
    line = tokenize_test_string(right_copy, "\n", &saveptr);
    while (line != NULL) {
        right_lines[right_count++] = line;
        line = tokenize_test_string(NULL, "\n", &saveptr);
    }

    if (left_count != right_count) {
        free(left_lines);
        free(right_lines);
        free(left_copy);
        free(right_copy);
        return CMT_FALSE;
    }

    qsort(left_lines, left_count, sizeof(char *), compare_text_lines);
    qsort(right_lines, right_count, sizeof(char *), compare_text_lines);

    for (index = 0; index < left_count; index++) {
        if (strcmp(left_lines[index], right_lines[index]) != 0) {
            free(left_lines);
            free(right_lines);
            free(left_copy);
            free(right_copy);
            return CMT_FALSE;
        }
    }

    free(left_lines);
    free(right_lines);
    free(left_copy);
    free(right_copy);

    return CMT_TRUE;
}

static Opentelemetry__Proto__Metrics__V1__Metric *find_otlp_metric_by_name(
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *service_request,
    char *name)
{
    size_t resource_index;
    size_t scope_index;
    size_t metric_index;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *resource_metrics;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *scope_metrics;
    Opentelemetry__Proto__Metrics__V1__Metric *metric;

    if (service_request == NULL || name == NULL) {
        return NULL;
    }

    for (resource_index = 0;
         resource_index < service_request->n_resource_metrics;
         resource_index++) {
        resource_metrics = service_request->resource_metrics[resource_index];

        for (scope_index = 0;
             scope_index < resource_metrics->n_scope_metrics;
             scope_index++) {
            scope_metrics = resource_metrics->scope_metrics[scope_index];

            for (metric_index = 0;
                 metric_index < scope_metrics->n_metrics;
                 metric_index++) {
                metric = scope_metrics->metrics[metric_index];

                if (metric->name != NULL &&
                    strcmp(metric->name, name) == 0) {
                    return metric;
                }
            }
        }
    }

    return NULL;
}

static cfl_sds_t generate_exponential_histogram_otlp_payload()
{
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest   request;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics                           resource_metrics;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics                              scope_metrics;
    Opentelemetry__Proto__Metrics__V1__Metric                                    metric;
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogram                      exponential_histogram;
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogramDataPoint             data_point;
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogramDataPoint__Buckets    positive_buckets;
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogramDataPoint__Buckets    negative_buckets;
    Opentelemetry__Proto__Metrics__V1__Exemplar                                  exemplar;
    Opentelemetry__Proto__Common__V1__KeyValue                                   metric_metadata_kv;
    Opentelemetry__Proto__Common__V1__AnyValue                                   metric_metadata_value;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics                          *resource_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics                             *scope_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__Metric                                   *metric_list[1];
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogramDataPoint            *data_point_list[1];
    Opentelemetry__Proto__Metrics__V1__Exemplar                                 *exemplar_list[1];
    Opentelemetry__Proto__Common__V1__KeyValue                                  *metric_metadata_list[1];
    uint64_t                                                                      positive_bucket_counts[2];
    uint64_t                                                                      negative_bucket_counts[1];
    uint8_t                                                                       span_id[8];
    uint8_t                                                                       trace_id[16];
    size_t                                                                        payload_size;
    unsigned char                                                                *packed_payload;
    cfl_sds_t                                                                     payload;

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__init(&request);
    opentelemetry__proto__metrics__v1__resource_metrics__init(&resource_metrics);
    opentelemetry__proto__metrics__v1__scope_metrics__init(&scope_metrics);
    opentelemetry__proto__metrics__v1__metric__init(&metric);
    opentelemetry__proto__metrics__v1__exponential_histogram__init(&exponential_histogram);
    opentelemetry__proto__metrics__v1__exponential_histogram_data_point__init(&data_point);
    opentelemetry__proto__metrics__v1__exponential_histogram_data_point__buckets__init(&positive_buckets);
    opentelemetry__proto__metrics__v1__exponential_histogram_data_point__buckets__init(&negative_buckets);
    opentelemetry__proto__metrics__v1__exemplar__init(&exemplar);
    opentelemetry__proto__common__v1__key_value__init(&metric_metadata_kv);
    opentelemetry__proto__common__v1__any_value__init(&metric_metadata_value);

    positive_bucket_counts[0] = 3;
    positive_bucket_counts[1] = 2;
    negative_bucket_counts[0] = 1;

    positive_buckets.offset = 0;
    positive_buckets.n_bucket_counts = 2;
    positive_buckets.bucket_counts = positive_bucket_counts;

    negative_buckets.offset = 0;
    negative_buckets.n_bucket_counts = 1;
    negative_buckets.bucket_counts = negative_bucket_counts;

    memset(span_id, 0xAB, sizeof(span_id));
    memset(trace_id, 0xCD, sizeof(trace_id));

    exemplar.time_unix_nano = 5;
    exemplar.span_id.data = span_id;
    exemplar.span_id.len = sizeof(span_id);
    exemplar.trace_id.data = trace_id;
    exemplar.trace_id.len = sizeof(trace_id);
    exemplar.value_case = OPENTELEMETRY__PROTO__METRICS__V1__EXEMPLAR__VALUE_AS_DOUBLE;
    exemplar.as_double = 3.25;
    exemplar_list[0] = &exemplar;

    data_point.time_unix_nano = 1;
    data_point.start_time_unix_nano = 123;
    data_point.count = 7;
    data_point.has_sum = CMT_TRUE;
    data_point.sum = 8.0;
    data_point.scale = 0;
    data_point.zero_count = 1;
    data_point.zero_threshold = 0.0;
    data_point.flags = OPENTELEMETRY__PROTO__METRICS__V1__DATA_POINT_FLAGS__DATA_POINT_FLAGS_NO_RECORDED_VALUE_MASK;
    data_point.has_min = CMT_TRUE;
    data_point.min = -2.5;
    data_point.has_max = CMT_TRUE;
    data_point.max = 4.5;
    data_point.positive = &positive_buckets;
    data_point.negative = &negative_buckets;
    data_point.exemplars = exemplar_list;
    data_point.n_exemplars = 1;

    metric_metadata_value.value_case = OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_STRING_VALUE;
    metric_metadata_value.string_value = "decode-roundtrip";
    metric_metadata_kv.key = "origin";
    metric_metadata_kv.value = &metric_metadata_value;
    metric_metadata_list[0] = &metric_metadata_kv;

    data_point_list[0] = &data_point;
    exponential_histogram.n_data_points = 1;
    exponential_histogram.data_points = data_point_list;
    exponential_histogram.aggregation_temporality =
        OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE;

    metric.name = "exp_hist";
    metric.n_metadata = 1;
    metric.metadata = metric_metadata_list;
    metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_EXPONENTIAL_HISTOGRAM;
    metric.exponential_histogram = &exponential_histogram;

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

static cfl_sds_t generate_gauge_int_otlp_payload_with_unit()
{
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest request;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics resource_metrics;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics scope_metrics;
    Opentelemetry__Proto__Metrics__V1__Metric metric;
    Opentelemetry__Proto__Metrics__V1__Gauge gauge;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint data_point;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *resource_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *scope_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__Metric *metric_list[1];
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *data_point_list[1];
    size_t payload_size;
    unsigned char *packed_payload;
    cfl_sds_t payload;

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__init(&request);
    opentelemetry__proto__metrics__v1__resource_metrics__init(&resource_metrics);
    opentelemetry__proto__metrics__v1__scope_metrics__init(&scope_metrics);
    opentelemetry__proto__metrics__v1__metric__init(&metric);
    opentelemetry__proto__metrics__v1__gauge__init(&gauge);
    opentelemetry__proto__metrics__v1__number_data_point__init(&data_point);

    data_point.time_unix_nano = 123;
    data_point.start_time_unix_nano = 0;
    data_point.value_case = OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT;
    data_point.as_int = -7;

    data_point_list[0] = &data_point;
    gauge.n_data_points = 1;
    gauge.data_points = data_point_list;

    metric.name = "g_int";
    metric.unit = "bytes";
    metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE;
    metric.gauge = &gauge;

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

static cfl_sds_t generate_gauge_int_otlp_payload_with_attribute(char *attribute_key,
                                                                int include_value)
{
    static uint8_t zero_length_bytes_value[1] = {'x'};
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest request;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics resource_metrics;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics scope_metrics;
    Opentelemetry__Proto__Metrics__V1__Metric metric;
    Opentelemetry__Proto__Metrics__V1__Gauge gauge;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint data_point;
    Opentelemetry__Proto__Common__V1__KeyValue attribute;
    Opentelemetry__Proto__Common__V1__AnyValue attribute_value;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *resource_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *scope_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__Metric *metric_list[1];
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *data_point_list[1];
    Opentelemetry__Proto__Common__V1__KeyValue *attribute_list[1];
    size_t payload_size;
    unsigned char *packed_payload;
    cfl_sds_t payload;

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__init(&request);
    opentelemetry__proto__metrics__v1__resource_metrics__init(&resource_metrics);
    opentelemetry__proto__metrics__v1__scope_metrics__init(&scope_metrics);
    opentelemetry__proto__metrics__v1__metric__init(&metric);
    opentelemetry__proto__metrics__v1__gauge__init(&gauge);
    opentelemetry__proto__metrics__v1__number_data_point__init(&data_point);
    opentelemetry__proto__common__v1__key_value__init(&attribute);
    opentelemetry__proto__common__v1__any_value__init(&attribute_value);

    if (include_value == 2) {
        attribute_value.value_case =
            OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_BYTES_VALUE;
        attribute_value.bytes_value.data = zero_length_bytes_value;
        attribute_value.bytes_value.len = 0;
        attribute.value = &attribute_value;
    }
    else if (include_value) {
        attribute_value.value_case =
            OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_STRING_VALUE;
        attribute_value.string_value = "value";
        attribute.value = &attribute_value;
    }

    attribute.key = attribute_key;
    attribute_list[0] = &attribute;

    data_point.time_unix_nano = 123;
    data_point.value_case =
        OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT;
    data_point.as_int = 1;
    data_point.n_attributes = 1;
    data_point.attributes = attribute_list;

    data_point_list[0] = &data_point;
    gauge.n_data_points = 1;
    gauge.data_points = data_point_list;

    metric.name = "g_attr";
    metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE;
    metric.gauge = &gauge;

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

static cfl_sds_t generate_gauge_int_otlp_payload_with_many_attributes(size_t attribute_count)
{
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest request;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics resource_metrics;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics scope_metrics;
    Opentelemetry__Proto__Metrics__V1__Metric metric;
    Opentelemetry__Proto__Metrics__V1__Gauge gauge;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint data_point;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *resource_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *scope_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__Metric *metric_list[1];
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *data_point_list[1];
    Opentelemetry__Proto__Common__V1__KeyValue *attribute_list;
    Opentelemetry__Proto__Common__V1__KeyValue **attribute_ptr_list;
    Opentelemetry__Proto__Common__V1__AnyValue *attribute_value_list;
    char (*attribute_key_list)[32];
    char (*attribute_value_text_list)[32];
    size_t payload_size;
    size_t index;
    unsigned char *packed_payload;
    cfl_sds_t payload;

    attribute_list = calloc(attribute_count, sizeof(Opentelemetry__Proto__Common__V1__KeyValue));
    attribute_ptr_list = calloc(attribute_count, sizeof(Opentelemetry__Proto__Common__V1__KeyValue *));
    attribute_value_list = calloc(attribute_count, sizeof(Opentelemetry__Proto__Common__V1__AnyValue));
    attribute_key_list = calloc(attribute_count, sizeof(*attribute_key_list));
    attribute_value_text_list = calloc(attribute_count, sizeof(*attribute_value_text_list));

    if (attribute_list == NULL || attribute_ptr_list == NULL ||
        attribute_value_list == NULL || attribute_key_list == NULL ||
        attribute_value_text_list == NULL) {
        free(attribute_list);
        free(attribute_ptr_list);
        free(attribute_value_list);
        free(attribute_key_list);
        free(attribute_value_text_list);

        return NULL;
    }

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__init(&request);
    opentelemetry__proto__metrics__v1__resource_metrics__init(&resource_metrics);
    opentelemetry__proto__metrics__v1__scope_metrics__init(&scope_metrics);
    opentelemetry__proto__metrics__v1__metric__init(&metric);
    opentelemetry__proto__metrics__v1__gauge__init(&gauge);
    opentelemetry__proto__metrics__v1__number_data_point__init(&data_point);

    for (index = 0; index < attribute_count; index++) {
        opentelemetry__proto__common__v1__key_value__init(&attribute_list[index]);
        opentelemetry__proto__common__v1__any_value__init(&attribute_value_list[index]);

        snprintf(attribute_key_list[index], sizeof(attribute_key_list[index]),
                 "attr_%03zu", index);
        snprintf(attribute_value_text_list[index], sizeof(attribute_value_text_list[index]),
                 "value_%03zu", index);

        attribute_value_list[index].value_case =
            OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_STRING_VALUE;
        attribute_value_list[index].string_value = attribute_value_text_list[index];
        attribute_list[index].key = attribute_key_list[index];
        attribute_list[index].value = &attribute_value_list[index];
        attribute_ptr_list[index] = &attribute_list[index];
    }

    data_point.time_unix_nano = 123;
    data_point.value_case =
        OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT;
    data_point.as_int = 1;
    data_point.n_attributes = attribute_count;
    data_point.attributes = attribute_ptr_list;

    data_point_list[0] = &data_point;
    gauge.n_data_points = 1;
    gauge.data_points = data_point_list;

    metric.name = "g_many_attrs";
    metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE;
    metric.gauge = &gauge;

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
        payload = NULL;
    }
    else {
        opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__pack(&request,
                                                                                             packed_payload);
        payload = cfl_sds_create_len((char *) packed_payload, payload_size);
        free(packed_payload);
    }

    free(attribute_list);
    free(attribute_ptr_list);
    free(attribute_value_list);
    free(attribute_key_list);
    free(attribute_value_text_list);

    return payload;
}

static cfl_sds_t generate_invalid_otlp_metric_payload(int include_name,
                                                      int include_data)
{
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest request;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics resource_metrics;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics scope_metrics;
    Opentelemetry__Proto__Metrics__V1__Metric metric;
    Opentelemetry__Proto__Metrics__V1__Gauge gauge;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *resource_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *scope_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__Metric *metric_list[1];
    size_t payload_size;
    unsigned char *packed_payload;
    cfl_sds_t payload;

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__init(&request);
    opentelemetry__proto__metrics__v1__resource_metrics__init(&resource_metrics);
    opentelemetry__proto__metrics__v1__scope_metrics__init(&scope_metrics);
    opentelemetry__proto__metrics__v1__metric__init(&metric);
    opentelemetry__proto__metrics__v1__gauge__init(&gauge);

    if (include_name) {
        metric.name = "invalid_metric";
    }

    if (include_data) {
        metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE;
        metric.gauge = &gauge;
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

static cfl_sds_t generate_sum_non_monotonic_int_otlp_payload()
{
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest request;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics resource_metrics;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics scope_metrics;
    Opentelemetry__Proto__Metrics__V1__Metric metric;
    Opentelemetry__Proto__Metrics__V1__Sum sum;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint data_point;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *resource_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *scope_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__Metric *metric_list[1];
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *data_point_list[1];
    size_t payload_size;
    unsigned char *packed_payload;
    cfl_sds_t payload;

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__init(&request);
    opentelemetry__proto__metrics__v1__resource_metrics__init(&resource_metrics);
    opentelemetry__proto__metrics__v1__scope_metrics__init(&scope_metrics);
    opentelemetry__proto__metrics__v1__metric__init(&metric);
    opentelemetry__proto__metrics__v1__sum__init(&sum);
    opentelemetry__proto__metrics__v1__number_data_point__init(&data_point);

    data_point.time_unix_nano = 321;
    data_point.start_time_unix_nano = 100;
    data_point.value_case = OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT;
    data_point.as_int = -7;

    data_point_list[0] = &data_point;
    sum.n_data_points = 1;
    sum.data_points = data_point_list;
    sum.aggregation_temporality =
        OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE;
    sum.is_monotonic = CMT_FALSE;

    metric.name = "sum_non_monotonic_int";
    metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_SUM;
    metric.sum = &sum;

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

static cfl_sds_t generate_gauge_large_int_otlp_payload()
{
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest request;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics resource_metrics;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics scope_metrics;
    Opentelemetry__Proto__Metrics__V1__Metric metric;
    Opentelemetry__Proto__Metrics__V1__Gauge gauge;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint data_point;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *resource_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *scope_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__Metric *metric_list[1];
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *data_point_list[1];
    size_t payload_size;
    unsigned char *packed_payload;
    cfl_sds_t payload;

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__init(&request);
    opentelemetry__proto__metrics__v1__resource_metrics__init(&resource_metrics);
    opentelemetry__proto__metrics__v1__scope_metrics__init(&scope_metrics);
    opentelemetry__proto__metrics__v1__metric__init(&metric);
    opentelemetry__proto__metrics__v1__gauge__init(&gauge);
    opentelemetry__proto__metrics__v1__number_data_point__init(&data_point);

    data_point.time_unix_nano = 456;
    data_point.start_time_unix_nano = 0;
    data_point.value_case = OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT;
    data_point.as_int = 9007199254740993LL;

    data_point_list[0] = &data_point;
    gauge.n_data_points = 1;
    gauge.data_points = data_point_list;

    metric.name = "g_int_large";
    metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE;
    metric.gauge = &gauge;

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

void test_opentelemetry_encode_multi_resource_scope_containers()
{
    struct cmt *cmt;
    struct cmt_gauge *gauge;
    struct cfl_array *resource_metrics_list;
    struct cfl_array *scope_metrics_list;
    struct cfl_kvlist *resource_entry;
    struct cfl_kvlist *scope_entry;
    struct cfl_kvlist *rm_root;
    struct cfl_kvlist *rm_meta;
    struct cfl_kvlist *sm_root;
    struct cfl_kvlist *sm_meta;
    cfl_sds_t payload;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *service_request;

    cmt_initialize();

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);
    if (cmt == NULL) {
        return;
    }

    gauge = cmt_gauge_create(cmt, "ns", "sub", "multi_container_gauge", "g", 0, NULL);
    TEST_CHECK(gauge != NULL);
    if (gauge == NULL) {
        cmt_destroy(cmt);
        return;
    }
    cmt_gauge_set(gauge, 123, 1.5, 0, NULL);

    resource_metrics_list = cfl_array_create(2);
    TEST_CHECK(resource_metrics_list != NULL);
    if (resource_metrics_list == NULL) {
        cmt_destroy(cmt);
        return;
    }

    resource_entry = cfl_kvlist_create();
    rm_root = cfl_kvlist_create();
    rm_meta = cfl_kvlist_create();
    cfl_kvlist_insert_string(rm_meta, "schema_url", "rm-schema-1");
    cfl_kvlist_insert_kvlist(rm_root, "metadata", rm_meta);
    cfl_kvlist_insert_kvlist(resource_entry, "resource_metrics", rm_root);

    scope_metrics_list = cfl_array_create(2);
    scope_entry = cfl_kvlist_create();
    sm_root = cfl_kvlist_create();
    sm_meta = cfl_kvlist_create();
    cfl_kvlist_insert_string(sm_meta, "schema_url", "sm-schema-1");
    cfl_kvlist_insert_kvlist(sm_root, "metadata", sm_meta);
    cfl_kvlist_insert_kvlist(scope_entry, "scope_metrics", sm_root);
    cfl_array_append_kvlist(scope_metrics_list, scope_entry);

    scope_entry = cfl_kvlist_create();
    sm_root = cfl_kvlist_create();
    sm_meta = cfl_kvlist_create();
    cfl_kvlist_insert_string(sm_meta, "schema_url", "sm-schema-2");
    cfl_kvlist_insert_kvlist(sm_root, "metadata", sm_meta);
    cfl_kvlist_insert_kvlist(scope_entry, "scope_metrics", sm_root);
    cfl_array_append_kvlist(scope_metrics_list, scope_entry);

    cfl_kvlist_insert_array(resource_entry, "scope_metrics_list", scope_metrics_list);
    cfl_array_append_kvlist(resource_metrics_list, resource_entry);

    resource_entry = cfl_kvlist_create();
    rm_root = cfl_kvlist_create();
    rm_meta = cfl_kvlist_create();
    cfl_kvlist_insert_string(rm_meta, "schema_url", "rm-schema-2");
    cfl_kvlist_insert_kvlist(rm_root, "metadata", rm_meta);
    cfl_kvlist_insert_kvlist(resource_entry, "resource_metrics", rm_root);

    scope_metrics_list = cfl_array_create(1);
    scope_entry = cfl_kvlist_create();
    sm_root = cfl_kvlist_create();
    sm_meta = cfl_kvlist_create();
    cfl_kvlist_insert_string(sm_meta, "schema_url", "sm-schema-3");
    cfl_kvlist_insert_kvlist(sm_root, "metadata", sm_meta);
    cfl_kvlist_insert_kvlist(scope_entry, "scope_metrics", sm_root);
    cfl_array_append_kvlist(scope_metrics_list, scope_entry);
    cfl_kvlist_insert_array(resource_entry, "scope_metrics_list", scope_metrics_list);
    cfl_array_append_kvlist(resource_metrics_list, resource_entry);

    cfl_kvlist_insert_array(cmt->external_metadata, "resource_metrics_list", resource_metrics_list);

    payload = cmt_encode_opentelemetry_create(cmt);
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        service_request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
            NULL, cfl_sds_len(payload), (uint8_t *) payload);
        TEST_CHECK(service_request != NULL);
        if (service_request != NULL) {
            TEST_CHECK(service_request->n_resource_metrics == 2);
            if (service_request->n_resource_metrics == 2) {
                TEST_CHECK(service_request->resource_metrics[0]->n_scope_metrics == 2);
                TEST_CHECK(service_request->resource_metrics[1]->n_scope_metrics == 1);
                TEST_CHECK(strcmp(service_request->resource_metrics[0]->schema_url, "rm-schema-1") == 0);
                TEST_CHECK(strcmp(service_request->resource_metrics[1]->schema_url, "rm-schema-2") == 0);
                TEST_CHECK(strcmp(service_request->resource_metrics[0]->scope_metrics[0]->schema_url, "sm-schema-1") == 0);
                TEST_CHECK(strcmp(service_request->resource_metrics[0]->scope_metrics[1]->schema_url, "sm-schema-2") == 0);
                TEST_CHECK(strcmp(service_request->resource_metrics[1]->scope_metrics[0]->schema_url, "sm-schema-3") == 0);
                TEST_CHECK(service_request->resource_metrics[0]->scope_metrics[0]->n_metrics == 1);
                TEST_CHECK(service_request->resource_metrics[0]->scope_metrics[1]->n_metrics == 0);
                TEST_CHECK(service_request->resource_metrics[1]->scope_metrics[0]->n_metrics == 0);
            }

            opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(service_request, NULL);
        }

        cmt_encode_opentelemetry_destroy(payload);
    }

    cmt_destroy(cmt);
}

void test_opentelemetry_encode_scope_attributes_cleanup()
{
    struct cmt *cmt;
    struct cmt_gauge *gauge;
    struct cfl_array *resource_metrics_list;
    struct cfl_array *scope_metrics_list;
    struct cfl_kvlist *resource_entry;
    struct cfl_kvlist *scope_entry;
    struct cfl_kvlist *scope_root;
    struct cfl_kvlist *scope_metadata;
    struct cfl_kvlist *scope_attributes;
    cfl_sds_t payload;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *request;

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);
    if (cmt == NULL) {
        return;
    }

    gauge = cmt_gauge_create(cmt, "ns", "sub", "scope_attributes", "g",
                             0, NULL);
    TEST_CHECK(gauge != NULL);
    if (gauge == NULL) {
        cmt_destroy(cmt);
        return;
    }
    cmt_gauge_set(gauge, 123, 1.5, 0, NULL);

    resource_metrics_list = cfl_array_create(1);
    scope_metrics_list = cfl_array_create(2);
    TEST_CHECK(resource_metrics_list != NULL && scope_metrics_list != NULL);
    if (resource_metrics_list == NULL || scope_metrics_list == NULL) {
        if (resource_metrics_list != NULL) {
            cfl_array_destroy(resource_metrics_list);
        }
        if (scope_metrics_list != NULL) {
            cfl_array_destroy(scope_metrics_list);
        }
        cmt_destroy(cmt);
        return;
    }

    scope_entry = cfl_kvlist_create();
    scope_root = cfl_kvlist_create();
    scope_metadata = cfl_kvlist_create();
    scope_attributes = cfl_kvlist_create();
    cfl_kvlist_insert_string(scope_metadata, "name", "empty-attributes");
    cfl_kvlist_insert_kvlist(scope_root, "metadata", scope_metadata);
    cfl_kvlist_insert_kvlist(scope_root, "attributes", scope_attributes);
    cfl_kvlist_insert_kvlist(scope_entry, "scope", scope_root);
    cfl_array_append_kvlist(scope_metrics_list, scope_entry);

    scope_entry = cfl_kvlist_create();
    scope_root = cfl_kvlist_create();
    scope_metadata = cfl_kvlist_create();
    scope_attributes = cfl_kvlist_create();
    cfl_kvlist_insert_string(scope_metadata, "name", "populated-attributes");
    cfl_kvlist_insert_string(scope_attributes, "language", "c");
    cfl_kvlist_insert_int64(scope_attributes, "generation", 2);
    cfl_kvlist_insert_kvlist(scope_root, "metadata", scope_metadata);
    cfl_kvlist_insert_kvlist(scope_root, "attributes", scope_attributes);
    cfl_kvlist_insert_kvlist(scope_entry, "scope", scope_root);
    cfl_array_append_kvlist(scope_metrics_list, scope_entry);

    resource_entry = cfl_kvlist_create();
    cfl_kvlist_insert_array(resource_entry, "scope_metrics_list",
                            scope_metrics_list);
    cfl_array_append_kvlist(resource_metrics_list, resource_entry);
    cfl_kvlist_insert_array(cmt->external_metadata, "resource_metrics_list",
                            resource_metrics_list);

    payload = cmt_encode_opentelemetry_create(cmt);
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
                      NULL, cfl_sds_len(payload), (uint8_t *) payload);
        TEST_CHECK(request != NULL);
        if (request != NULL) {
            TEST_CHECK(request->n_resource_metrics == 1);
            TEST_CHECK(request->resource_metrics[0]->n_scope_metrics == 2);
            TEST_CHECK(request->resource_metrics[0]->scope_metrics[0]->scope->n_attributes == 0);
            TEST_CHECK(request->resource_metrics[0]->scope_metrics[1]->scope->n_attributes == 2);
            TEST_CHECK(strcmp(request->resource_metrics[0]->scope_metrics[1]->scope->attributes[0]->key,
                              "language") == 0);
            TEST_CHECK(strcmp(request->resource_metrics[0]->scope_metrics[1]->scope->attributes[1]->key,
                              "generation") == 0);
            opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(
                request, NULL);
        }
        cmt_encode_opentelemetry_destroy(payload);
    }

    cmt_destroy(cmt);
}

/*
 * Scope and resource entries that only carry metadata, with no attributes
 * list, are encoded with an empty attribute set.
 */
void test_opentelemetry_encode_metadata_without_attributes()
{
    struct cmt *cmt;
    struct cmt_gauge *gauge;
    struct cfl_kvlist *scope_root;
    struct cfl_kvlist *scope_metadata;
    struct cfl_kvlist *resource_root;
    struct cfl_kvlist *resource_metadata;
    cfl_sds_t payload;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *request;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *resource_metrics;

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);
    if (cmt == NULL) {
        return;
    }

    gauge = cmt_gauge_create(cmt, "ns", "sub", "metadata_only", "g", 0, NULL);
    TEST_CHECK(gauge != NULL);
    if (gauge == NULL) {
        cmt_destroy(cmt);
        return;
    }
    cmt_gauge_set(gauge, 123, 1.5, 0, NULL);

    scope_root = cfl_kvlist_create();
    scope_metadata = cfl_kvlist_create();
    resource_root = cfl_kvlist_create();
    resource_metadata = cfl_kvlist_create();
    TEST_CHECK(scope_root != NULL && scope_metadata != NULL &&
               resource_root != NULL && resource_metadata != NULL);
    if (scope_root == NULL || scope_metadata == NULL ||
        resource_root == NULL || resource_metadata == NULL) {
        if (scope_root != NULL) {
            cfl_kvlist_destroy(scope_root);
        }
        if (scope_metadata != NULL) {
            cfl_kvlist_destroy(scope_metadata);
        }
        if (resource_root != NULL) {
            cfl_kvlist_destroy(resource_root);
        }
        if (resource_metadata != NULL) {
            cfl_kvlist_destroy(resource_metadata);
        }
        cmt_destroy(cmt);
        return;
    }

    cfl_kvlist_insert_string(scope_metadata, "name", "metadata-only");
    cfl_kvlist_insert_string(scope_metadata, "version", "1.0");
    cfl_kvlist_insert_kvlist(scope_root, "metadata", scope_metadata);
    cfl_kvlist_insert_kvlist(cmt->external_metadata, "scope", scope_root);

    cfl_kvlist_insert_int64(resource_metadata, "dropped_attributes_count", 3);
    cfl_kvlist_insert_kvlist(resource_root, "metadata", resource_metadata);
    cfl_kvlist_insert_kvlist(cmt->external_metadata, "resource", resource_root);

    payload = cmt_encode_opentelemetry_create(cmt);
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
                      NULL, cfl_sds_len(payload), (uint8_t *) payload);
        TEST_CHECK(request != NULL);
        if (request != NULL) {
            TEST_CHECK(request->n_resource_metrics == 1);
            if (request->n_resource_metrics == 1) {
                resource_metrics = request->resource_metrics[0];

                TEST_CHECK(resource_metrics->resource != NULL);
                if (resource_metrics->resource != NULL) {
                    TEST_CHECK(resource_metrics->resource->n_attributes == 0);
                    TEST_CHECK(resource_metrics->resource->dropped_attributes_count == 3);
                }

                TEST_CHECK(resource_metrics->n_scope_metrics == 1);
                if (resource_metrics->n_scope_metrics == 1) {
                    TEST_CHECK(resource_metrics->scope_metrics[0]->scope != NULL);
                    if (resource_metrics->scope_metrics[0]->scope != NULL) {
                        TEST_CHECK(resource_metrics->scope_metrics[0]->scope->n_attributes == 0);
                        TEST_CHECK(strcmp(resource_metrics->scope_metrics[0]->scope->name,
                                          "metadata-only") == 0);
                        TEST_CHECK(strcmp(resource_metrics->scope_metrics[0]->scope->version,
                                          "1.0") == 0);
                    }
                }
            }
            opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(
                request, NULL);
        }
        cmt_encode_opentelemetry_destroy(payload);
    }

    cmt_destroy(cmt);
}

void test_opentelemetry_api_full_roundtrip_with_msgpack()
{
    int ret;
    size_t offset;
    size_t msgpack_offset;
    cfl_sds_t otlp_payload_1;
    cfl_sds_t otlp_payload_2;
    cfl_sds_t reference_text;
    cfl_sds_t result_text;
    char *msgpack_buffer;
    size_t msgpack_size;
    struct cfl_list decoded_list_1;
    struct cfl_list decoded_list_2;
    struct cmt *api_context;
    struct cmt *decoded_context_1;
    struct cmt *decoded_context_2;
    struct cmt_gauge *roundtrip_gauge;
    struct cmt *msgpack_context;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *service_request;
    Opentelemetry__Proto__Metrics__V1__Metric *metric;

    cmt_initialize();

    api_context = generate_api_test_data();
    TEST_CHECK(api_context != NULL);
    if (api_context == NULL) {
        return;
    }

    reference_text = cmt_encode_text_create(api_context);
    TEST_CHECK(reference_text != NULL);

    otlp_payload_1 = cmt_encode_opentelemetry_create(api_context);
    TEST_CHECK(otlp_payload_1 != NULL);
    if (otlp_payload_1 == NULL) {
        cmt_encode_text_destroy(reference_text);
        cmt_destroy(api_context);
        return;
    }

    offset = 0;
    ret = cmt_decode_opentelemetry_create(&decoded_list_1, otlp_payload_1, cfl_sds_len(otlp_payload_1), &offset);
    TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_SUCCESS);
    if (ret != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        cmt_encode_opentelemetry_destroy(otlp_payload_1);
        cmt_encode_text_destroy(reference_text);
        cmt_destroy(api_context);
        return;
    }

    decoded_context_1 = cfl_list_entry_first(&decoded_list_1, struct cmt, _head);
    TEST_CHECK(decoded_context_1 != NULL);
    if (decoded_context_1 == NULL) {
        cmt_decode_opentelemetry_destroy(&decoded_list_1);
        cmt_encode_opentelemetry_destroy(otlp_payload_1);
        cmt_encode_text_destroy(reference_text);
        cmt_destroy(api_context);
        return;
    }

    ret = cmt_encode_msgpack_create(decoded_context_1, &msgpack_buffer, &msgpack_size);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        cmt_decode_opentelemetry_destroy(&decoded_list_1);
        cmt_encode_opentelemetry_destroy(otlp_payload_1);
        cmt_encode_text_destroy(reference_text);
        cmt_destroy(api_context);
        return;
    }

    msgpack_offset = 0;
    msgpack_context = NULL;
    ret = cmt_decode_msgpack_create(&msgpack_context, msgpack_buffer, msgpack_size, &msgpack_offset);
    TEST_CHECK(ret == 0);
    if (ret != 0 || msgpack_context == NULL) {
        cmt_encode_msgpack_destroy(msgpack_buffer);
        cmt_decode_opentelemetry_destroy(&decoded_list_1);
        cmt_encode_opentelemetry_destroy(otlp_payload_1);
        cmt_encode_text_destroy(reference_text);
        cmt_destroy(api_context);
        return;
    }

    roundtrip_gauge = cfl_list_entry_first(&msgpack_context->gauges, struct cmt_gauge, _head);
    TEST_CHECK(roundtrip_gauge != NULL);
    if (roundtrip_gauge != NULL) {
        TEST_CHECK(roundtrip_gauge->map != NULL);
        if (roundtrip_gauge->map != NULL) {
            TEST_CHECK(roundtrip_gauge->map->unit != NULL);
            if (roundtrip_gauge->map->unit != NULL) {
                TEST_CHECK(strcmp(roundtrip_gauge->map->unit, "bytes") == 0);
            }
        }
    }

    otlp_payload_2 = cmt_encode_opentelemetry_create(msgpack_context);
    TEST_CHECK(otlp_payload_2 != NULL);
    if (otlp_payload_2 == NULL) {
        cmt_decode_msgpack_destroy(msgpack_context);
        cmt_encode_msgpack_destroy(msgpack_buffer);
        cmt_decode_opentelemetry_destroy(&decoded_list_1);
        cmt_encode_opentelemetry_destroy(otlp_payload_1);
        cmt_encode_text_destroy(reference_text);
        cmt_destroy(api_context);
        return;
    }

    service_request =
        opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
            NULL, cfl_sds_len(otlp_payload_2), (uint8_t *) otlp_payload_2);
    TEST_CHECK(service_request != NULL);
    if (service_request != NULL) {
        metric = find_otlp_metric_by_name(service_request,
                                          "kubernetes_network_load_gauge");
        TEST_CHECK(metric != NULL);
        if (metric != NULL) {
            TEST_CHECK(metric->unit != NULL);
            if (metric->unit != NULL) {
                TEST_CHECK(strcmp(metric->unit, "bytes") == 0);
            }
        }

        opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(
            service_request, NULL);
    }

    offset = 0;
    ret = cmt_decode_opentelemetry_create(&decoded_list_2, otlp_payload_2, cfl_sds_len(otlp_payload_2), &offset);
    TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_SUCCESS);
    if (ret == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        decoded_context_2 = cfl_list_entry_first(&decoded_list_2, struct cmt, _head);
        TEST_CHECK(decoded_context_2 != NULL);

        if (decoded_context_2 != NULL) {
            result_text = cmt_encode_text_create(decoded_context_2);
            TEST_CHECK(result_text != NULL);

            if (result_text != NULL && reference_text != NULL) {
                TEST_CHECK(are_texts_equivalent_ignoring_line_order(reference_text,
                                                                     result_text) == CMT_TRUE);
                cmt_encode_text_destroy(result_text);
            }
        }

        cmt_decode_opentelemetry_destroy(&decoded_list_2);
    }

    cmt_encode_opentelemetry_destroy(otlp_payload_2);
    cmt_decode_msgpack_destroy(msgpack_context);
    cmt_encode_msgpack_destroy(msgpack_buffer);
    cmt_decode_opentelemetry_destroy(&decoded_list_1);
    cmt_encode_opentelemetry_destroy(otlp_payload_1);
    cmt_encode_text_destroy(reference_text);
    cmt_destroy(api_context);
}

void test_opentelemetry_gauge_int_and_unit_decode()
{
    cfl_sds_t payload;
    struct cfl_list decoded_context_list;
    struct cmt *decoded_context;
    struct cmt_gauge *gauge;
    double val;
    size_t offset;
    int result;

    cmt_initialize();

    payload = generate_gauge_int_otlp_payload_with_unit();
    TEST_CHECK(payload != NULL);

    if (payload == NULL) {
        return;
    }

    offset = 0;
    result = cmt_decode_opentelemetry_create(&decoded_context_list,
                                             payload,
                                             cfl_sds_len(payload),
                                             &offset);
    TEST_CHECK(result == CMT_DECODE_OPENTELEMETRY_SUCCESS);

    if (result != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        cfl_sds_destroy(payload);
        return;
    }

    decoded_context = cfl_list_entry_first(&decoded_context_list, struct cmt, _head);
    TEST_CHECK(decoded_context != NULL);

    if (decoded_context != NULL) {
        TEST_CHECK(cfl_list_size(&decoded_context->gauges) == 1);
        gauge = cfl_list_entry_first(&decoded_context->gauges, struct cmt_gauge, _head);
        TEST_CHECK(gauge != NULL);

        if (gauge != NULL) {
            TEST_CHECK(gauge->map != NULL);
            if (gauge->map != NULL) {
                TEST_CHECK(gauge->map->unit != NULL);
                if (gauge->map->unit != NULL) {
                    TEST_CHECK(strcmp(gauge->map->unit, "bytes") == 0);
                }
            }

            result = cmt_gauge_get_val(gauge, 0, NULL, &val);
            TEST_CHECK(result == 0);
            if (result == 0) {
                TEST_CHECK(val == -7.0);
            }
        }
    }

    cmt_decode_opentelemetry_destroy(&decoded_context_list);
    cfl_sds_destroy(payload);
}

void test_opentelemetry_exponential_histogram()
{
    cfl_sds_t       payload;
    cfl_sds_t       first_prometheus_context;
    cfl_sds_t       first_text_context;
    cfl_sds_t       second_payload;
    cfl_sds_t       second_prometheus_context;
    struct cfl_list first_decoded_context_list;
    struct cfl_list second_decoded_context_list;
    struct cmt     *first_decoded_context;
    struct cmt     *second_decoded_context;
    size_t          offset;
    int             result;

    cmt_initialize();

    payload = generate_exponential_histogram_otlp_payload();
    TEST_CHECK(payload != NULL);

    if (payload == NULL) {
        return;
    }

    offset = 0;
    result = cmt_decode_opentelemetry_create(&first_decoded_context_list,
                                             payload,
                                             cfl_sds_len(payload),
                                             &offset);
    TEST_CHECK(result == CMT_DECODE_OPENTELEMETRY_SUCCESS);

    if (result != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        cfl_sds_destroy(payload);
        return;
    }

    first_decoded_context = cfl_list_entry_first(&first_decoded_context_list, struct cmt, _head);
    TEST_CHECK(first_decoded_context != NULL);

    if (first_decoded_context == NULL) {
        cmt_decode_opentelemetry_destroy(&first_decoded_context_list);
        cfl_sds_destroy(payload);
        return;
    }

    first_prometheus_context = cmt_encode_prometheus_create(first_decoded_context, CMT_TRUE);
    TEST_CHECK(first_prometheus_context != NULL);

    if (first_prometheus_context != NULL) {
        TEST_CHECK(strstr(first_prometheus_context, "exp_hist_bucket{le=\"-1.0\"} 1 0") != NULL);
        TEST_CHECK(strstr(first_prometheus_context, "exp_hist_bucket{le=\"0.0\"} 2 0") != NULL);
        TEST_CHECK(strstr(first_prometheus_context, "exp_hist_bucket{le=\"2.0\"} 5 0") != NULL);
        TEST_CHECK(strstr(first_prometheus_context, "exp_hist_bucket{le=\"4.0\"} 7 0") != NULL);
        TEST_CHECK(strstr(first_prometheus_context, "exp_hist_bucket{le=\"+Inf\"} 7 0") != NULL);
        TEST_CHECK(strstr(first_prometheus_context, "exp_hist_sum 8 0") != NULL);
        TEST_CHECK(strstr(first_prometheus_context, "exp_hist_count 7 0") != NULL);
    }

    first_text_context = cmt_encode_text_create(first_decoded_context);
    TEST_CHECK(first_text_context != NULL);
    if (first_text_context != NULL) {
        TEST_CHECK(strstr(first_text_context, "exemplars=[") != NULL);
        TEST_CHECK(strstr(first_text_context, "as_double=3.25") != NULL);
        TEST_CHECK(strstr(first_text_context, "time_unix_nano=5") != NULL);
        cmt_encode_text_destroy(first_text_context);
    }

    second_payload = cmt_encode_opentelemetry_create(first_decoded_context);
    TEST_CHECK(second_payload != NULL);

    if (second_payload != NULL) {
        Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *service_request;
        Opentelemetry__Proto__Metrics__V1__Metric *roundtrip_metric;
        Opentelemetry__Proto__Metrics__V1__ExponentialHistogramDataPoint *roundtrip_dp;

        offset = 0;
        result = cmt_decode_opentelemetry_create(&second_decoded_context_list,
                                                 second_payload,
                                                 cfl_sds_len(second_payload),
                                                 &offset);
        TEST_CHECK(result == CMT_DECODE_OPENTELEMETRY_SUCCESS);

        if (result == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
            second_decoded_context = cfl_list_entry_first(&second_decoded_context_list, struct cmt, _head);
            TEST_CHECK(second_decoded_context != NULL);

            if (second_decoded_context != NULL) {
                second_prometheus_context = cmt_encode_prometheus_create(second_decoded_context, CMT_TRUE);
                TEST_CHECK(second_prometheus_context != NULL);

                if (second_prometheus_context != NULL && first_prometheus_context != NULL) {
                    TEST_CHECK(strcmp(first_prometheus_context, second_prometheus_context) == 0);
                    cmt_encode_prometheus_destroy(second_prometheus_context);
                }
            }

            cmt_decode_opentelemetry_destroy(&second_decoded_context_list);
        }

        service_request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
            NULL, cfl_sds_len(second_payload), (uint8_t *) second_payload);
        TEST_CHECK(service_request != NULL);

        if (service_request != NULL &&
            service_request->n_resource_metrics == 1 &&
            service_request->resource_metrics[0]->n_scope_metrics == 1 &&
            service_request->resource_metrics[0]->scope_metrics[0]->n_metrics == 1) {
            roundtrip_metric = service_request->resource_metrics[0]->scope_metrics[0]->metrics[0];
            TEST_CHECK(roundtrip_metric->n_metadata == 1);
            if (roundtrip_metric->n_metadata == 1) {
                TEST_CHECK(strcmp(roundtrip_metric->metadata[0]->key, "origin") == 0);
            }

            TEST_CHECK(roundtrip_metric->data_case ==
                       OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_EXPONENTIAL_HISTOGRAM);
            if (roundtrip_metric->data_case ==
                OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_EXPONENTIAL_HISTOGRAM) {
                roundtrip_dp = roundtrip_metric->exponential_histogram->data_points[0];
                TEST_CHECK(roundtrip_dp->start_time_unix_nano == 123);
                TEST_CHECK(roundtrip_dp->flags ==
                           OPENTELEMETRY__PROTO__METRICS__V1__DATA_POINT_FLAGS__DATA_POINT_FLAGS_NO_RECORDED_VALUE_MASK);
                TEST_CHECK(roundtrip_dp->has_min == CMT_TRUE);
                TEST_CHECK(roundtrip_dp->has_max == CMT_TRUE);
                TEST_CHECK(roundtrip_dp->min == -2.5);
                TEST_CHECK(roundtrip_dp->max == 4.5);
                TEST_CHECK(roundtrip_dp->n_exemplars == 1);
            }
        }

        if (service_request != NULL) {
            opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(service_request, NULL);
        }

        cmt_encode_opentelemetry_destroy(second_payload);
    }

    if (first_prometheus_context != NULL) {
        cmt_encode_prometheus_destroy(first_prometheus_context);
    }

    cmt_decode_opentelemetry_destroy(&first_decoded_context_list);
    cfl_sds_destroy(payload);
}

void test_opentelemetry_sum_non_monotonic_int_roundtrip()
{
    cfl_sds_t payload;
    cfl_sds_t encoded_payload;
    struct cfl_list decoded_context_list;
    struct cmt *decoded_context;
    struct cmt_counter *counter;
    double value;
    size_t offset;
    int result;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *service_request;
    Opentelemetry__Proto__Metrics__V1__Metric *roundtrip_metric;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *roundtrip_dp;

    cmt_initialize();

    payload = generate_sum_non_monotonic_int_otlp_payload();
    TEST_CHECK(payload != NULL);
    if (payload == NULL) {
        return;
    }

    offset = 0;
    result = cmt_decode_opentelemetry_create(&decoded_context_list,
                                             payload,
                                             cfl_sds_len(payload),
                                             &offset);
    TEST_CHECK(result == CMT_DECODE_OPENTELEMETRY_SUCCESS);
    if (result != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        cfl_sds_destroy(payload);
        return;
    }

    decoded_context = cfl_list_entry_first(&decoded_context_list, struct cmt, _head);
    TEST_CHECK(decoded_context != NULL);

    if (decoded_context != NULL) {
        TEST_CHECK(cfl_list_size(&decoded_context->counters) == 1);
        counter = cfl_list_entry_first(&decoded_context->counters, struct cmt_counter, _head);
        TEST_CHECK(counter != NULL);

        if (counter != NULL) {
            TEST_CHECK(counter->allow_reset == CMT_TRUE);
            result = cmt_counter_get_val(counter, 0, NULL, &value);
            TEST_CHECK(result == 0);
            if (result == 0) {
                TEST_CHECK(value == -7.0);
            }
        }

        encoded_payload = cmt_encode_opentelemetry_create(decoded_context);
        TEST_CHECK(encoded_payload != NULL);
        if (encoded_payload != NULL) {
            service_request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
                NULL, cfl_sds_len(encoded_payload), (uint8_t *) encoded_payload);
            TEST_CHECK(service_request != NULL);

            if (service_request != NULL &&
                service_request->n_resource_metrics == 1 &&
                service_request->resource_metrics[0]->n_scope_metrics == 1 &&
                service_request->resource_metrics[0]->scope_metrics[0]->n_metrics == 1) {
                roundtrip_metric = service_request->resource_metrics[0]->scope_metrics[0]->metrics[0];
                TEST_CHECK(roundtrip_metric->data_case ==
                           OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_SUM);
                if (roundtrip_metric->data_case ==
                    OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_SUM) {
                    TEST_CHECK(roundtrip_metric->sum->is_monotonic == CMT_FALSE);
                    TEST_CHECK(roundtrip_metric->sum->aggregation_temporality ==
                               OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE);
                    TEST_CHECK(roundtrip_metric->sum->n_data_points == 1);
                    roundtrip_dp = roundtrip_metric->sum->data_points[0];
                    TEST_CHECK(roundtrip_dp->value_case ==
                               OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT);
                    TEST_CHECK(roundtrip_dp->as_int == -7);
                }
            }

            if (service_request != NULL) {
                opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(service_request, NULL);
            }

            cmt_encode_opentelemetry_destroy(encoded_payload);
        }
    }

    cmt_decode_opentelemetry_destroy(&decoded_context_list);
    cfl_sds_destroy(payload);
}

void test_opentelemetry_large_int_roundtrip_with_msgpack()
{
    cfl_sds_t payload;
    cfl_sds_t encoded_payload;
    char *msgpack_buffer;
    size_t msgpack_size;
    size_t offset;
    size_t msgpack_offset;
    int result;
    struct cfl_list decoded_context_list;
    struct cmt *decoded_context;
    struct cmt *msgpack_context;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *service_request;
    Opentelemetry__Proto__Metrics__V1__Metric *roundtrip_metric;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *roundtrip_dp;

    cmt_initialize();

    payload = generate_gauge_large_int_otlp_payload();
    TEST_CHECK(payload != NULL);
    if (payload == NULL) {
        return;
    }

    offset = 0;
    result = cmt_decode_opentelemetry_create(&decoded_context_list,
                                             payload,
                                             cfl_sds_len(payload),
                                             &offset);
    TEST_CHECK(result == CMT_DECODE_OPENTELEMETRY_SUCCESS);
    if (result != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        cfl_sds_destroy(payload);
        return;
    }

    decoded_context = cfl_list_entry_first(&decoded_context_list, struct cmt, _head);
    TEST_CHECK(decoded_context != NULL);
    if (decoded_context == NULL) {
        cmt_decode_opentelemetry_destroy(&decoded_context_list);
        cfl_sds_destroy(payload);
        return;
    }

    result = cmt_encode_msgpack_create(decoded_context, &msgpack_buffer, &msgpack_size);
    TEST_CHECK(result == 0);
    if (result != 0) {
        cmt_decode_opentelemetry_destroy(&decoded_context_list);
        cfl_sds_destroy(payload);
        return;
    }

    msgpack_offset = 0;
    msgpack_context = NULL;
    result = cmt_decode_msgpack_create(&msgpack_context, msgpack_buffer, msgpack_size, &msgpack_offset);
    TEST_CHECK(result == 0);
    if (result != 0 || msgpack_context == NULL) {
        cmt_encode_msgpack_destroy(msgpack_buffer);
        cmt_decode_opentelemetry_destroy(&decoded_context_list);
        cfl_sds_destroy(payload);
        return;
    }

    encoded_payload = cmt_encode_opentelemetry_create(msgpack_context);
    TEST_CHECK(encoded_payload != NULL);
    if (encoded_payload != NULL) {
        service_request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
            NULL, cfl_sds_len(encoded_payload), (uint8_t *) encoded_payload);
        TEST_CHECK(service_request != NULL);

        if (service_request != NULL &&
            service_request->n_resource_metrics == 1 &&
            service_request->resource_metrics[0]->n_scope_metrics == 1 &&
            service_request->resource_metrics[0]->scope_metrics[0]->n_metrics == 1) {
            roundtrip_metric = service_request->resource_metrics[0]->scope_metrics[0]->metrics[0];
            TEST_CHECK(roundtrip_metric->data_case ==
                       OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE);
            if (roundtrip_metric->data_case ==
                OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE &&
                roundtrip_metric->gauge->n_data_points == 1) {
                roundtrip_dp = roundtrip_metric->gauge->data_points[0];
                TEST_CHECK(roundtrip_dp->value_case ==
                           OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT);
                TEST_CHECK(roundtrip_dp->as_int == 9007199254740993LL);
            }
        }

        if (service_request != NULL) {
            opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(service_request, NULL);
        }
        cmt_encode_opentelemetry_destroy(encoded_payload);
    }

    cmt_decode_msgpack_destroy(msgpack_context);
    cmt_encode_msgpack_destroy(msgpack_buffer);
    cmt_decode_opentelemetry_destroy(&decoded_context_list);
    cfl_sds_destroy(payload);
}

/* Regression: decoding a histogram with an unrecognised AnyValue type must not crash.
 *
 * An attribute with AnyValue.value_case = NOT_SET (or any unrecognised value) caused
 * decode_data_point_labels to pass NULL to append_new_metric_label_value, leaving
 * label->name as NULL; compute_metric_hash then called cfl_sds_len(NULL) and segfaulted.
 *
 * otlp_null_label_histogram.bin: single-resource ExportMetricsServiceRequest with one
 * Histogram data point whose sole attribute has value_case = NOT_SET.
 */
static void test_opentelemetry_histogram_null_label_no_crash(void)
{
    struct cfl_list result_list;
    cfl_sds_t       payload;
    size_t          offset;
    int             ret;

    payload = read_file(CMT_TESTS_DATA_PATH "/otlp_null_label_histogram.bin");
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        offset = 0;
        ret = cmt_decode_opentelemetry_create(&result_list,
                                              payload, cfl_sds_len(payload),
                                              &offset);
        TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_SUCCESS);

        if (ret == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
            cmt_decode_opentelemetry_destroy(&result_list);
        }
        cfl_sds_destroy(payload);
    }
}

static void test_opentelemetry_missing_attribute_key_rejected(void)
{
    struct cfl_list result_list;
    cfl_sds_t       payload;
    size_t          offset;
    int             ret;

    payload = generate_gauge_int_otlp_payload_with_attribute(NULL, CMT_TRUE);
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        offset = 0;
        ret = cmt_decode_opentelemetry_create(&result_list,
                                              payload, cfl_sds_len(payload),
                                              &offset);
        TEST_CHECK(ret != CMT_DECODE_OPENTELEMETRY_SUCCESS);
        cfl_sds_destroy(payload);
    }
}

static void test_opentelemetry_missing_attribute_value_no_crash(void)
{
    struct cfl_list result_list;
    struct cmt     *decoded_context;
    struct cmt_gauge *gauge;
    struct cmt_metric *metric;
    struct cmt_map_label *label_value;
    cfl_sds_t       encoded_payload;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *service_request;
    Opentelemetry__Proto__Metrics__V1__Metric *roundtrip_metric;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *roundtrip_dp;
    cfl_sds_t       payload;
    size_t          offset;
    int             ret;

    payload = generate_gauge_int_otlp_payload_with_attribute("missing_value", CMT_FALSE);
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        offset = 0;
        ret = cmt_decode_opentelemetry_create(&result_list,
                                              payload, cfl_sds_len(payload),
                                              &offset);
        TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_SUCCESS);
        if (ret == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
            decoded_context = cfl_list_entry_first(&result_list, struct cmt, _head);
            TEST_CHECK(decoded_context != NULL);
            if (decoded_context != NULL) {
                gauge = cfl_list_entry_first(&decoded_context->gauges,
                                             struct cmt_gauge, _head);
                TEST_CHECK(gauge != NULL);
                if (gauge != NULL) {
                    metric = cfl_list_entry_first(&gauge->map->metrics,
                                                  struct cmt_metric, _head);
                    TEST_CHECK(metric != NULL);
                    if (metric != NULL) {
                        label_value = cfl_list_entry_first(&metric->labels,
                                                           struct cmt_map_label, _head);
                        TEST_CHECK(label_value != NULL);
                        if (label_value != NULL) {
                            TEST_CHECK(label_value->name == NULL);
                        }
                    }
                }

                encoded_payload = cmt_encode_opentelemetry_create(decoded_context);
                TEST_CHECK(encoded_payload != NULL);
                if (encoded_payload != NULL) {
                    service_request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
                        NULL, cfl_sds_len(encoded_payload), (uint8_t *) encoded_payload);
                    TEST_CHECK(service_request != NULL);

                    if (service_request != NULL &&
                        service_request->n_resource_metrics == 1 &&
                        service_request->resource_metrics[0]->n_scope_metrics == 1 &&
                        service_request->resource_metrics[0]->scope_metrics[0]->n_metrics == 1) {
                        roundtrip_metric = service_request->resource_metrics[0]->scope_metrics[0]->metrics[0];
                        TEST_CHECK(roundtrip_metric->data_case ==
                                   OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE);
                        if (roundtrip_metric->data_case ==
                            OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE) {
                            TEST_CHECK(roundtrip_metric->gauge->n_data_points == 1);
                            roundtrip_dp = roundtrip_metric->gauge->data_points[0];
                            TEST_CHECK(roundtrip_dp->n_attributes == 0);
                        }
                    }

                    if (service_request != NULL) {
                        opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(service_request, NULL);
                    }
                    cmt_encode_opentelemetry_destroy(encoded_payload);
                }
            }
            cmt_decode_opentelemetry_destroy(&result_list);
        }
        cfl_sds_destroy(payload);
    }
}

static void test_opentelemetry_zero_length_bytes_attribute(void)
{
    struct cfl_list result_list;
    struct cmt     *decoded_context;
    struct cmt_gauge *gauge;
    struct cmt_metric *metric;
    struct cmt_map_label *label_value;
    cfl_sds_t       encoded_payload;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *service_request;
    Opentelemetry__Proto__Metrics__V1__Metric *roundtrip_metric;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *roundtrip_dp;
    Opentelemetry__Proto__Common__V1__KeyValue *attribute;
    cfl_sds_t       payload;
    size_t          offset;
    int             ret;

    payload = generate_gauge_int_otlp_payload_with_attribute("empty_bytes", 2);
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        offset = 0;
        ret = cmt_decode_opentelemetry_create(&result_list,
                                              payload, cfl_sds_len(payload),
                                              &offset);
        TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_SUCCESS);
        if (ret == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
            decoded_context = cfl_list_entry_first(&result_list, struct cmt, _head);
            TEST_CHECK(decoded_context != NULL);
            if (decoded_context != NULL) {
                TEST_CHECK(cfl_list_size(&decoded_context->gauges) == 1);
                gauge = cfl_list_entry_first(&decoded_context->gauges,
                                             struct cmt_gauge, _head);
                TEST_CHECK(gauge != NULL);
                if (gauge != NULL) {
                    TEST_CHECK(cfl_list_size(&gauge->map->metrics) == 1);
                    metric = cfl_list_entry_first(&gauge->map->metrics,
                                                  struct cmt_metric, _head);
                    TEST_CHECK(metric != NULL);
                    if (metric != NULL) {
                        label_value = cfl_list_entry_first(&metric->labels,
                                                           struct cmt_map_label, _head);
                        TEST_CHECK(label_value != NULL);
                        if (label_value != NULL) {
                            TEST_CHECK(label_value->name != NULL);
                            if (label_value->name != NULL) {
                                TEST_CHECK(cfl_sds_len(label_value->name) == 0);
                            }
                        }
                    }
                }

                encoded_payload = cmt_encode_opentelemetry_create(decoded_context);
                TEST_CHECK(encoded_payload != NULL);
                if (encoded_payload != NULL) {
                    service_request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
                        NULL, cfl_sds_len(encoded_payload), (uint8_t *) encoded_payload);
                    TEST_CHECK(service_request != NULL);

                    if (service_request != NULL &&
                        service_request->n_resource_metrics == 1 &&
                        service_request->resource_metrics[0]->n_scope_metrics == 1 &&
                        service_request->resource_metrics[0]->scope_metrics[0]->n_metrics == 1) {
                        roundtrip_metric = service_request->resource_metrics[0]->scope_metrics[0]->metrics[0];
                        TEST_CHECK(roundtrip_metric->data_case ==
                                   OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE);
                        if (roundtrip_metric->data_case ==
                            OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE) {
                            TEST_CHECK(roundtrip_metric->gauge->n_data_points == 1);
                            roundtrip_dp = roundtrip_metric->gauge->data_points[0];
                            TEST_CHECK(roundtrip_dp->n_attributes == 1);
                            if (roundtrip_dp->n_attributes == 1) {
                                attribute = roundtrip_dp->attributes[0];
                                TEST_CHECK(strcmp(attribute->key, "empty_bytes") == 0);
                                TEST_CHECK(attribute->value->value_case ==
                                           OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_BYTES_VALUE);
                                TEST_CHECK(attribute->value->bytes_value.len == 0);
                            }
                        }
                    }

                    if (service_request != NULL) {
                        opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(service_request, NULL);
                    }
                    cmt_encode_opentelemetry_destroy(encoded_payload);
                }
            }
            cmt_decode_opentelemetry_destroy(&result_list);
        }
        cfl_sds_destroy(payload);
    }
}

static void test_opentelemetry_many_attributes(void)
{
    struct cfl_list result_list;
    struct cmt     *decoded_context;
    struct cmt_gauge *gauge;
    struct cmt_metric *metric;
    cfl_sds_t       payload;
    size_t          offset;
    int             ret;

    payload = generate_gauge_int_otlp_payload_with_many_attributes(130);
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        offset = 0;
        ret = cmt_decode_opentelemetry_create(&result_list,
                                              payload, cfl_sds_len(payload),
                                              &offset);
        TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_SUCCESS);
        if (ret == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
            decoded_context = cfl_list_entry_first(&result_list, struct cmt, _head);
            TEST_CHECK(decoded_context != NULL);
            if (decoded_context != NULL) {
                gauge = cfl_list_entry_first(&decoded_context->gauges,
                                             struct cmt_gauge, _head);
                TEST_CHECK(gauge != NULL);
                if (gauge != NULL) {
                    TEST_CHECK(gauge->map->label_count == 130);
                    metric = cfl_list_entry_first(&gauge->map->metrics,
                                                  struct cmt_metric, _head);
                    TEST_CHECK(metric != NULL);
                    if (metric != NULL) {
                        TEST_CHECK(cfl_list_size(&metric->labels) == 130);
                    }
                }
            }
            cmt_decode_opentelemetry_destroy(&result_list);
        }
        cfl_sds_destroy(payload);
    }
}

#define LABEL_LAYOUT_MAX_ATTRIBUTES 4

struct label_layout_point {
    size_t attribute_count;
    char  *keys[LABEL_LAYOUT_MAX_ATTRIBUTES];
    char  *values[LABEL_LAYOUT_MAX_ATTRIBUTES];
};

/* One int gauge named g_layout, point i has the value and timestamp i + 1. */
static cfl_sds_t generate_gauge_otlp_payload_from_points(struct label_layout_point *points,
                                                         size_t point_count)
{
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest request;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics resource_metrics;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics scope_metrics;
    Opentelemetry__Proto__Metrics__V1__Metric metric;
    Opentelemetry__Proto__Metrics__V1__Gauge gauge;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *resource_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *scope_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__Metric *metric_list[1];
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *data_points;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint **data_point_list;
    Opentelemetry__Proto__Common__V1__KeyValue *attributes;
    Opentelemetry__Proto__Common__V1__KeyValue **attribute_list;
    Opentelemetry__Proto__Common__V1__AnyValue *attribute_values;
    size_t payload_size;
    size_t point_index;
    size_t index;
    size_t slot;
    unsigned char *packed_payload;
    cfl_sds_t payload;

    payload = NULL;
    data_points = calloc(point_count, sizeof(*data_points));
    data_point_list = calloc(point_count, sizeof(*data_point_list));
    attributes = calloc(point_count * LABEL_LAYOUT_MAX_ATTRIBUTES, sizeof(*attributes));
    attribute_list = calloc(point_count * LABEL_LAYOUT_MAX_ATTRIBUTES, sizeof(*attribute_list));
    attribute_values = calloc(point_count * LABEL_LAYOUT_MAX_ATTRIBUTES,
                              sizeof(*attribute_values));

    if (data_points != NULL && data_point_list != NULL && attributes != NULL &&
        attribute_list != NULL && attribute_values != NULL) {
        opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__init(&request);
        opentelemetry__proto__metrics__v1__resource_metrics__init(&resource_metrics);
        opentelemetry__proto__metrics__v1__scope_metrics__init(&scope_metrics);
        opentelemetry__proto__metrics__v1__metric__init(&metric);
        opentelemetry__proto__metrics__v1__gauge__init(&gauge);

        for (point_index = 0; point_index < point_count; point_index++) {
            opentelemetry__proto__metrics__v1__number_data_point__init(&data_points[point_index]);

            for (index = 0; index < points[point_index].attribute_count; index++) {
                slot = point_index * LABEL_LAYOUT_MAX_ATTRIBUTES + index;

                opentelemetry__proto__common__v1__key_value__init(&attributes[slot]);
                opentelemetry__proto__common__v1__any_value__init(&attribute_values[slot]);

                attribute_values[slot].value_case =
                    OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_STRING_VALUE;
                attribute_values[slot].string_value = points[point_index].values[index];
                attributes[slot].key = points[point_index].keys[index];
                attributes[slot].value = &attribute_values[slot];
                attribute_list[slot] = &attributes[slot];
            }

            data_points[point_index].time_unix_nano = point_index + 1;
            data_points[point_index].value_case =
                OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT;
            data_points[point_index].as_int = (int64_t) (point_index + 1);
            data_points[point_index].n_attributes = points[point_index].attribute_count;
            data_points[point_index].attributes =
                &attribute_list[point_index * LABEL_LAYOUT_MAX_ATTRIBUTES];
            data_point_list[point_index] = &data_points[point_index];
        }

        gauge.n_data_points = point_count;
        gauge.data_points = data_point_list;

        metric.name = "g_layout";
        metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE;
        metric.gauge = &gauge;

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
        if (packed_payload != NULL) {
            opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__pack(&request,
                                                                                                 packed_payload);
            payload = cfl_sds_create_len((char *) packed_payload, payload_size);
            free(packed_payload);
        }
    }

    free(data_points);
    free(data_point_list);
    free(attributes);
    free(attribute_list);
    free(attribute_values);

    return payload;
}

/* Decode a payload that holds a single gauge and hand out its map. */
static struct cmt_map *decode_single_gauge_map(struct cfl_list *result_list,
                                               cfl_sds_t payload)
{
    struct cmt       *context;
    struct cmt_gauge *gauge;
    size_t            offset;
    int               ret;

    offset = 0;
    ret = cmt_decode_opentelemetry_create(result_list, payload,
                                          cfl_sds_len(payload), &offset);
    if (!TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_SUCCESS)) {
        return NULL;
    }

    context = cfl_list_entry_first(result_list, struct cmt, _head);
    if (!TEST_CHECK(cfl_list_size(&context->gauges) == 1)) {
        cmt_decode_opentelemetry_destroy(result_list);
        return NULL;
    }

    gauge = cfl_list_entry_first(&context->gauges, struct cmt_gauge, _head);

    return gauge->map;
}

/* CMT_TRUE when the labels of the list are the expected ones, in order; a
 * NULL entry stands for a placeholder without a value. */
static int label_list_matches(struct cfl_list *labels, char **expected, size_t count)
{
    struct cmt_map_label *label;
    struct cfl_list      *head;
    size_t                position;

    position = 0;
    cfl_list_foreach(head, labels) {
        label = cfl_list_entry(head, struct cmt_map_label, _head);

        if (position >= count) {
            return CMT_FALSE;
        }

        if (expected[position] == NULL) {
            if (label->name != NULL) {
                return CMT_FALSE;
            }
        }
        else if (label->name == NULL || strcmp(label->name, expected[position]) != 0) {
            return CMT_FALSE;
        }

        position++;
    }

    return position == count;
}

static void test_opentelemetry_data_point_many_attributes(void)
{
    struct cfl_list       result_list;
    struct cmt_map       *map;
    struct cmt_map_label *label;
    struct cmt_metric    *metric;
    struct cfl_list      *head;
    cfl_sds_t             payload;
    char                  expected[32];
    size_t                attribute_count;
    size_t                position;
    int                   mismatches;

    cmt_initialize();

    attribute_count = 5000;
    payload = generate_gauge_int_otlp_payload_with_many_attributes(attribute_count);
    if (!TEST_CHECK(payload != NULL)) {
        return;
    }

    map = decode_single_gauge_map(&result_list, payload);
    if (map != NULL) {
        TEST_CHECK(map->label_count == attribute_count);
        TEST_CHECK(cfl_list_size(&map->label_keys) == attribute_count);

        position = 0;
        mismatches = 0;
        cfl_list_foreach(head, &map->label_keys) {
            label = cfl_list_entry(head, struct cmt_map_label, _head);
            snprintf(expected, sizeof(expected), "attr_%03zu", position);
            if (label->name == NULL || strcmp(label->name, expected) != 0) {
                mismatches++;
            }
            position++;
        }
        TEST_CHECK(mismatches == 0);

        TEST_CHECK(cfl_list_size(&map->metrics) == 1);
        metric = cfl_list_entry_first(&map->metrics, struct cmt_metric, _head);
        TEST_CHECK(cfl_list_size(&metric->labels) == attribute_count);

        position = 0;
        mismatches = 0;
        cfl_list_foreach(head, &metric->labels) {
            label = cfl_list_entry(head, struct cmt_map_label, _head);
            snprintf(expected, sizeof(expected), "value_%03zu", position);
            if (label->name == NULL || strcmp(label->name, expected) != 0) {
                mismatches++;
            }
            position++;
        }
        TEST_CHECK(mismatches == 0);

        cmt_decode_opentelemetry_destroy(&result_list);
    }

    cfl_sds_destroy(payload);
}

/*
 * The keys of a metric keep the order in which its points first bring them.
 * Every point holds one label per key known once it is decoded: its value, or
 * a placeholder for a key it does not carry. A key repeated in one point keeps
 * its position and takes the last value.
 */
static void test_opentelemetry_data_point_label_layout(void)
{
    struct label_layout_point  mixed[4] = {
        { 2, { "a", "b" },           { "a0", "b0" } },
        { 2, { "c", "b" },           { "c1", "b1" } },
        { 4, { "c", "d", "a", "c" }, { "c2", "d2", "a2", "c2-last" } },
        { 1, { "b" },                { "b3" } }
    };
    char                      *mixed_keys[4] = { "a", "b", "c", "d" };
    char                      *mixed_labels[4][4] = {
        { "a0", "b0", NULL, NULL },
        { NULL, "b1", "c1", NULL },
        { "a2", NULL, "c2-last", "d2" },
        { NULL, "b3", NULL, NULL }
    };
    size_t                     mixed_label_counts[4] = { 2, 3, 4, 4 };
    char                      *rotating_keys[5] = { "k0", "k1", "k2", "k3", "k4" };
    char                      *expected[5];
    struct label_layout_point *rotating;
    struct cfl_list            result_list;
    struct cmt_map            *map;
    struct cmt_metric         *metric;
    struct cfl_list           *head;
    cfl_sds_t                  payload;
    cfl_sds_t                  text;
    size_t                     point_count;
    size_t                     known_keys;
    size_t                     index;
    size_t                     key;
    int                        mismatches;

    cmt_initialize();

    /* mixed and sparse keys, one repeated key */
    payload = generate_gauge_otlp_payload_from_points(mixed, 4);
    if (!TEST_CHECK(payload != NULL)) {
        return;
    }

    map = decode_single_gauge_map(&result_list, payload);
    if (map != NULL) {
        TEST_CHECK(map->label_count == 4);
        TEST_CHECK(label_list_matches(&map->label_keys, mixed_keys, 4));
        TEST_CHECK(cfl_list_size(&map->metrics) == 4);

        index = 0;
        cfl_list_foreach(head, &map->metrics) {
            metric = cfl_list_entry(head, struct cmt_metric, _head);

            if (index < 4) {
                TEST_CHECK(label_list_matches(&metric->labels, mixed_labels[index],
                                              mixed_label_counts[index]));
                TEST_MSG("point %zu", index);
                TEST_CHECK(cmt_metric_get_timestamp(metric) == index + 1);
            }
            index++;
        }

        text = cmt_encode_prometheus_create(cfl_list_entry_first(&result_list,
                                                                 struct cmt, _head),
                                            CMT_FALSE);
        TEST_CHECK(text != NULL);
        if (text != NULL) {
            TEST_CHECK(strcmp(text,
                              "# HELP g_layout -\n"
                              "# TYPE g_layout gauge\n"
                              "g_layout{a=\"a0\",b=\"b0\"} 1\n"
                              "g_layout{b=\"b1\",c=\"c1\"} 2\n"
                              "g_layout{a=\"a2\",c=\"c2-last\",d=\"d2\"} 3\n"
                              "g_layout{b=\"b3\"} 4\n") == 0);
            TEST_MSG("%s", text);
            cmt_encode_prometheus_destroy(text);
        }

        cmt_decode_opentelemetry_destroy(&result_list);
    }

    cfl_sds_destroy(payload);

    /* many points over a few keys: point i carries k<i % 5> and k<(i + 1) % 5> */
    point_count = 500;
    rotating = calloc(point_count, sizeof(struct label_layout_point));
    if (!TEST_CHECK(rotating != NULL)) {
        return;
    }

    for (index = 0; index < point_count; index++) {
        rotating[index].attribute_count = 2;
        rotating[index].keys[0] = rotating_keys[index % 5];
        rotating[index].values[0] = "first";
        rotating[index].keys[1] = rotating_keys[(index + 1) % 5];
        rotating[index].values[1] = "second";
    }

    payload = generate_gauge_otlp_payload_from_points(rotating, point_count);
    free(rotating);
    if (!TEST_CHECK(payload != NULL)) {
        return;
    }

    map = decode_single_gauge_map(&result_list, payload);
    if (map != NULL) {
        TEST_CHECK(map->label_count == 5);
        TEST_CHECK(label_list_matches(&map->label_keys, rotating_keys, 5));
        TEST_CHECK(cfl_list_size(&map->metrics) == point_count);

        index = 0;
        mismatches = 0;
        cfl_list_foreach(head, &map->metrics) {
            metric = cfl_list_entry(head, struct cmt_metric, _head);

            /* k0 and k1 come with the first point, one more key per point
             * until all five are known */
            known_keys = index + 2 < 5 ? index + 2 : 5;

            for (key = 0; key < 5; key++) {
                expected[key] = NULL;
            }
            expected[index % 5] = "first";
            expected[(index + 1) % 5] = "second";

            if (!label_list_matches(&metric->labels, expected, known_keys)) {
                mismatches++;
            }
            index++;
        }
        TEST_CHECK(mismatches == 0);

        cmt_decode_opentelemetry_destroy(&result_list);
    }

    cfl_sds_destroy(payload);
}

/* Elapsed nanoseconds of the fastest of three decodes of the payload. */
static uint64_t time_opentelemetry_decode(cfl_sds_t payload)
{
    struct cfl_list result_list;
    uint64_t        started;
    uint64_t        elapsed;
    uint64_t        best;
    size_t          offset;
    int             round;
    int             ret;

    best = UINT64_MAX;

    for (round = 0; round < 3; round++) {
        offset = 0;
        started = cfl_time_now();
        ret = cmt_decode_opentelemetry_create(&result_list, payload,
                                              cfl_sds_len(payload), &offset);
        elapsed = cfl_time_now() - started;

        TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_SUCCESS);
        if (ret == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
            cmt_decode_opentelemetry_destroy(&result_list);
        }

        if (elapsed < best) {
            best = elapsed;
        }
    }

    return best;
}

/*
 * Decoding time must grow with the number of attributes of a data point, not
 * with its square: four times the attributes take about four times as long
 * with a linear decoder and sixteen times with a quadratic one.
 */
static void test_opentelemetry_data_point_attribute_scaling(void)
{
    cfl_sds_t small_payload;
    cfl_sds_t large_payload;
    uint64_t  small_time;
    uint64_t  large_time;

    cmt_initialize();

    small_payload = generate_gauge_int_otlp_payload_with_many_attributes(10000);
    large_payload = generate_gauge_int_otlp_payload_with_many_attributes(40000);

    if (TEST_CHECK(small_payload != NULL) && TEST_CHECK(large_payload != NULL)) {
        small_time = time_opentelemetry_decode(small_payload);
        large_time = time_opentelemetry_decode(large_payload);

        if (small_time == 0) {
            small_time = 1;
        }

        TEST_CHECK(large_time / small_time < 10);
        TEST_MSG("10000 attributes: %" PRIu64 " ns, 40000 attributes: %" PRIu64 " ns",
                 small_time, large_time);
    }

    if (small_payload != NULL) {
        cfl_sds_destroy(small_payload);
    }
    if (large_payload != NULL) {
        cfl_sds_destroy(large_payload);
    }
}

/*
 * point_count points of one gauge, each with a single attribute. Point i
 * carries the key k<i % key_count>, so with key_count == point_count every
 * point brings a key no earlier point has.
 */
static cfl_sds_t generate_gauge_otlp_payload_with_keys_per_point(size_t point_count,
                                                                 size_t key_count)
{
    struct label_layout_point *points;
    char                     (*names)[24];
    cfl_sds_t                  payload;
    size_t                     index;

    payload = NULL;
    points = calloc(point_count, sizeof(struct label_layout_point));
    names = calloc(key_count, sizeof(*names));

    if (points != NULL && names != NULL) {
        for (index = 0; index < key_count; index++) {
            snprintf(names[index], sizeof(names[index]), "k%zu", index);
        }

        for (index = 0; index < point_count; index++) {
            points[index].attribute_count = 1;
            points[index].keys[0] = names[index % key_count];
            points[index].values[0] = "v";
        }

        payload = generate_gauge_otlp_payload_from_points(points, point_count);
    }

    free(points);
    free(names);

    return payload;
}

/*
 * A data point holds a placeholder label for every key of its metric that it
 * does not carry. A point may need CMT_DECODE_OPENTELEMETRY_MAX_ABSENT_LABELS
 * of them, one more rejects the payload.
 */
static void test_opentelemetry_data_point_absent_label_limit(void)
{
    struct cfl_list       result_list;
    struct cmt_map       *map;
    struct cmt_metric    *metric;
    struct cmt_map_label *label;
    struct cfl_list      *head;
    struct cfl_list      *label_head;
    cfl_sds_t             payload;
    size_t                point_count;
    size_t                key_count;
    size_t                expected_labels;
    size_t                position;
    size_t                labels;
    size_t                values;
    size_t                offset;
    size_t                index;
    int                   mismatches;
    int                   ret;

    cmt_initialize();

    point_count = 1000;

    /* every point lacks at most the limit: all the points are decoded */
    key_count = CMT_DECODE_OPENTELEMETRY_MAX_ABSENT_LABELS + 1;
    payload = generate_gauge_otlp_payload_with_keys_per_point(point_count, key_count);
    if (!TEST_CHECK(payload != NULL)) {
        return;
    }

    map = decode_single_gauge_map(&result_list, payload);
    if (map != NULL) {
        TEST_CHECK(map->label_count == key_count);
        TEST_CHECK(cfl_list_size(&map->label_keys) == key_count);
        TEST_CHECK(cfl_list_size(&map->metrics) == point_count);

        index = 0;
        mismatches = 0;
        cfl_list_foreach(head, &map->metrics) {
            metric = cfl_list_entry(head, struct cmt_metric, _head);

            /* one more key per point until all of them are known, and the
             * value of the point at the position of its key */
            expected_labels = index + 1 < key_count ? index + 1 : key_count;
            position = 0;
            labels = 0;
            values = 0;

            cfl_list_foreach(label_head, &metric->labels) {
                label = cfl_list_entry(label_head, struct cmt_map_label, _head);

                if (label->name != NULL) {
                    values++;
                    if (position != index % key_count || strcmp(label->name, "v") != 0) {
                        mismatches++;
                    }
                }
                position++;
                labels++;
            }

            if (labels != expected_labels || values != 1) {
                mismatches++;
            }
            index++;
        }
        TEST_CHECK(mismatches == 0);

        cmt_decode_opentelemetry_destroy(&result_list);
    }

    cfl_sds_destroy(payload);

    /* one more key: the points decoded once all the keys are known lack one
     * label more than the limit */
    key_count = CMT_DECODE_OPENTELEMETRY_MAX_ABSENT_LABELS + 2;
    payload = generate_gauge_otlp_payload_with_keys_per_point(point_count, key_count);
    if (!TEST_CHECK(payload != NULL)) {
        return;
    }

    offset = 0;
    ret = cmt_decode_opentelemetry_create(&result_list, payload,
                                          cfl_sds_len(payload), &offset);
    TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_LABEL_LIMIT_ERROR);
    TEST_MSG("ret=%d", ret);
    if (ret == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        cmt_decode_opentelemetry_destroy(&result_list);
    }

    cfl_sds_destroy(payload);
}

/*
 * When every data point of a metric brings a key of its own, the labels of
 * the metric would grow with the square of the number of points. The payload
 * is rejected as soon as a point lacks too many of the keys, in a time that
 * does not depend on the points that follow.
 */
static void test_opentelemetry_data_point_new_key_per_point(void)
{
    struct cfl_list result_list;
    cfl_sds_t       payload;
    uint64_t        started;
    uint64_t        ended;
    uint64_t        elapsed;
    size_t          point_count;
    size_t          offset;
    int             ret;

    cmt_initialize();

    point_count = 20000;
    payload = generate_gauge_otlp_payload_with_keys_per_point(point_count, point_count);
    if (!TEST_CHECK(payload != NULL)) {
        return;
    }

    TEST_CHECK(cfl_sds_len(payload) > 500000);
    TEST_MSG("payload size: %zu", cfl_sds_len(payload));

    offset = 0;
    started = cfl_time_now();
    ret = cmt_decode_opentelemetry_create(&result_list, payload,
                                          cfl_sds_len(payload), &offset);
    ended = cfl_time_now();
    /* the wall clock can be set back while the decoder runs */
    elapsed = ended > started ? ended - started : 0;

    TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_LABEL_LIMIT_ERROR);
    TEST_MSG("ret=%d", ret);
    if (ret == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        cmt_decode_opentelemetry_destroy(&result_list);
    }

    /* a few milliseconds are enough, the bound leaves room for slow hosts
     * and for memory checkers */
    TEST_CHECK(elapsed < 5000000000ULL);
    TEST_MSG("%zu points: %" PRIu64 " ns", point_count, elapsed);

    cfl_sds_destroy(payload);
}

static void test_opentelemetry_missing_metric_name_rejected(void)
{
    struct cfl_list result_list;
    cfl_sds_t       payload;
    size_t          offset;
    int             ret;

    payload = generate_invalid_otlp_metric_payload(CMT_FALSE, CMT_TRUE);
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        offset = 0;
        ret = cmt_decode_opentelemetry_create(&result_list,
                                              payload, cfl_sds_len(payload),
                                              &offset);
        TEST_CHECK(ret != CMT_DECODE_OPENTELEMETRY_SUCCESS);
        cfl_sds_destroy(payload);
    }
}

static void test_opentelemetry_missing_metric_data_rejected(void)
{
    struct cfl_list result_list;
    cfl_sds_t       payload;
    size_t          offset;
    int             ret;

    payload = generate_invalid_otlp_metric_payload(CMT_TRUE, CMT_FALSE);
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        offset = 0;
        ret = cmt_decode_opentelemetry_create(&result_list,
                                              payload, cfl_sds_len(payload),
                                              &offset);
        TEST_CHECK(ret != CMT_DECODE_OPENTELEMETRY_SUCCESS);
        cfl_sds_destroy(payload);
    }
}

static void test_opentelemetry_omitted_null_key_label_encoded(void)
{
    int ret;
    cfl_sds_t payload;
    struct cmt *cmt;
    struct cmt_counter *counter;
    struct cmt_map_label *label_key;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *request;

    cmt = cmt_create();
    TEST_CHECK(cmt != NULL);
    if (cmt == NULL) {
        return;
    }

    counter = cmt_counter_create(cmt, "test", "otlp", "labels",
                                 "testing otlp labels",
                                 1, (char *[]) {"A"});
    TEST_CHECK(counter != NULL);
    if (counter == NULL) {
        cmt_destroy(cmt);
        return;
    }

    ret = cmt_counter_inc(counter, 0, 1, (char *[]) {NULL});
    TEST_CHECK(ret == 0);

    label_key = cfl_list_entry_first(&counter->map->label_keys,
                                     struct cmt_map_label, _head);
    TEST_CHECK(label_key != NULL);
    if (label_key != NULL) {
        cfl_sds_destroy(label_key->name);
        label_key->name = NULL;
    }

    payload = cmt_encode_opentelemetry_create(cmt);
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        request =
            opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(NULL,
                                                                                                  cfl_sds_len(payload),
                                                                                                  (uint8_t *) payload);
        TEST_CHECK(request != NULL);
        if (request != NULL) {
            TEST_CHECK(request->n_resource_metrics == 1);
            TEST_CHECK(request->resource_metrics[0]->n_scope_metrics == 1);
            TEST_CHECK(request->resource_metrics[0]->scope_metrics[0]->n_metrics == 1);
            TEST_CHECK(request->resource_metrics[0]->scope_metrics[0]->metrics[0]->sum->n_data_points == 1);
            TEST_CHECK(request->resource_metrics[0]->scope_metrics[0]->metrics[0]->sum->data_points[0]->n_attributes == 0);
            opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(request, NULL);
        }
        cmt_encode_opentelemetry_destroy(payload);
    }

    cmt_destroy(cmt);
}

static void test_opentelemetry_data_point_batches(void)
{
    int index;
    int result;
    int ret;
    int seen[11];
    size_t batch_index;
    size_t resource_index;
    size_t scope_index;
    size_t metric_index;
    size_t point_index;
    size_t total_data_points;
    uint64_t timestamp;
    cfl_sds_t payload;
    char *label_keys[] = {"series"};
    char *label_values[1];
    char *series[] = {
        "series-0", "series-1", "series-2", "series-3", "series-4", "series-5",
        "series-6", "series-7", "series-8", "series-9", "series-10"
    };
    struct cmt *context;
    struct cmt_gauge *gauge;
    struct cmt_opentelemetry_batches *batches;
    Opentelemetry__Proto__Metrics__V1__Metric *metric;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *scope;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *resource;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *point;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *decoded;

    memset(seen, 0, sizeof(seen));
    context = cmt_create();
    TEST_CHECK(context != NULL);
    if (context == NULL) {
        return;
    }

    gauge = cmt_gauge_create(context,
                             "test",
                             "batch",
                             "value",
                             "batching test",
                             1,
                             label_keys);
    TEST_CHECK(gauge != NULL);
    if (gauge == NULL) {
        cmt_destroy(context);
        return;
    }

    for (index = 0; index < 11; index++) {
        label_values[0] = series[index];
        ret = cmt_gauge_set(gauge,
                            (uint64_t) index + 1,
                            (double) index,
                            1,
                            label_values);
        TEST_CHECK(ret == 0);
    }

    batches = cmt_encode_opentelemetry_create_batches(context, 4, &result);
    TEST_CHECK(result == CMT_ENCODE_OPENTELEMETRY_SUCCESS);
    TEST_CHECK(batches != NULL);
    if (batches == NULL) {
        cmt_destroy(context);
        return;
    }

    TEST_CHECK(batches->count == 3);
    TEST_CHECK(batches->entries[0].data_point_count == 4);
    TEST_CHECK(batches->entries[1].data_point_count == 4);
    TEST_CHECK(batches->entries[2].data_point_count == 3);

    total_data_points = 0;
    for (batch_index = 0; batch_index < batches->count; batch_index++) {
        decoded =
            opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
                NULL,
                cfl_sds_len(batches->entries[batch_index].payload),
                (uint8_t *) batches->entries[batch_index].payload);
        TEST_CHECK(decoded != NULL);
        if (decoded == NULL) {
            continue;
        }

        for (resource_index = 0;
             resource_index < decoded->n_resource_metrics;
             resource_index++) {
            resource = decoded->resource_metrics[resource_index];
            for (scope_index = 0; scope_index < resource->n_scope_metrics; scope_index++) {
                scope = resource->scope_metrics[scope_index];
                for (metric_index = 0; metric_index < scope->n_metrics; metric_index++) {
                    metric = scope->metrics[metric_index];
                    TEST_CHECK(metric->data_case ==
                               OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE);
                    if (metric->data_case !=
                        OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE) {
                        continue;
                    }

                    TEST_CHECK(strcmp(metric->name, "test_batch_value") == 0);
                    TEST_CHECK(strcmp(metric->description, "batching test") == 0);
                    for (point_index = 0;
                         point_index < metric->gauge->n_data_points;
                         point_index++) {
                        point = metric->gauge->data_points[point_index];
                        timestamp = point->time_unix_nano;
                        TEST_CHECK(timestamp >= 1 && timestamp <= 11);
                        if (timestamp >= 1 && timestamp <= 11) {
                            seen[timestamp - 1]++;
                        }
                        total_data_points++;
                    }
                }
            }
        }

        opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(
            decoded,
            NULL);
    }

    TEST_CHECK(total_data_points == 11);
    for (index = 0; index < 11; index++) {
        TEST_CHECK(seen[index] == 1);
    }

    cmt_encode_opentelemetry_destroy_batches(batches);

    batches = cmt_encode_opentelemetry_create_batches(context, 11, &result);
    TEST_CHECK(result == CMT_ENCODE_OPENTELEMETRY_SUCCESS);
    TEST_CHECK(batches != NULL);
    if (batches != NULL) {
        TEST_CHECK(batches->count == 1);
        TEST_CHECK(batches->entries[0].data_point_count == 11);
        cmt_encode_opentelemetry_destroy_batches(batches);
    }

    payload = cmt_encode_opentelemetry_create(context);
    TEST_CHECK(payload != NULL);
    if (payload == NULL) {
        cmt_destroy(context);
        return;
    }

    batches = cmt_encode_opentelemetry_split_payload(payload,
                                                     cfl_sds_len(payload),
                                                     0,
                                                     &result);
    TEST_CHECK(result == CMT_ENCODE_OPENTELEMETRY_SUCCESS);
    TEST_CHECK(batches != NULL);
    if (batches != NULL) {
        TEST_CHECK(batches->count == 1);
        TEST_CHECK(batches->entries[0].data_point_count == 11);
        TEST_CHECK(cfl_sds_len(batches->entries[0].payload) == cfl_sds_len(payload));
        TEST_CHECK(memcmp(batches->entries[0].payload,
                          payload,
                          cfl_sds_len(payload)) == 0);
        cmt_encode_opentelemetry_destroy_batches(batches);
    }
    cmt_encode_opentelemetry_destroy(payload);

    cmt_destroy(context);

    batches = cmt_encode_opentelemetry_create_batches(NULL, 4, &result);
    TEST_CHECK(batches == NULL);
    TEST_CHECK(result == CMT_ENCODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR);

    batches = cmt_encode_opentelemetry_split_payload(NULL, 0, 4, &result);
    TEST_CHECK(batches == NULL);
    TEST_CHECK(result == CMT_ENCODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR);

    batches = cmt_encode_opentelemetry_split_payload("invalid", 7, 4, &result);
    TEST_CHECK(batches == NULL);
    TEST_CHECK(result == CMT_ENCODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR);
}

static void test_opentelemetry_batches_empty_context(void)
{
    int result;
    const char empty_payload = '\0';
    struct cmt *context;
    struct cmt_opentelemetry_batches *batches;

    batches = cmt_encode_opentelemetry_split_payload(&empty_payload,
                                                     0,
                                                     0,
                                                     &result);
    TEST_CHECK(result == CMT_ENCODE_OPENTELEMETRY_SUCCESS);
    TEST_CHECK(batches != NULL);
    if (batches != NULL) {
        TEST_CHECK(batches->count == 1);
        if (batches->count == 1) {
            TEST_CHECK(batches->entries[0].data_point_count == 0);
            TEST_CHECK(cfl_sds_len(batches->entries[0].payload) == 0);
        }
        cmt_encode_opentelemetry_destroy_batches(batches);
    }

    context = cmt_create();
    TEST_CHECK(context != NULL);
    if (context == NULL) {
        return;
    }

    batches = cmt_encode_opentelemetry_create_batches(context, 4, &result);
    TEST_CHECK(result == CMT_ENCODE_OPENTELEMETRY_SUCCESS);
    TEST_CHECK(batches != NULL);
    if (batches != NULL) {
        TEST_CHECK(batches->count <= 1);
        if (batches->count == 1) {
            TEST_CHECK(batches->entries[0].data_point_count == 0);
        }
        cmt_encode_opentelemetry_destroy_batches(batches);
    }

    cmt_destroy(context);
}

static void test_opentelemetry_batches_all_metric_types(void)
{
    int result;
    int type_index;
    int type_seen[5];
    int point_seen[5][3];
    size_t batch_index;
    size_t metric_index;
    size_t point_index;
    size_t data_point_index;
    size_t payload_size;
    size_t total_data_points;
    uint64_t timestamp;
    cfl_sds_t payload;
    const char *metric_names[] = {
        "gauge", "sum", "histogram", "exponential_histogram", "summary"
    };
    Opentelemetry__Proto__Metrics__V1__Metric metrics[5];
    Opentelemetry__Proto__Metrics__V1__Metric *metric_entries[5];
    Opentelemetry__Proto__Metrics__V1__Gauge gauge;
    Opentelemetry__Proto__Metrics__V1__Sum sum;
    Opentelemetry__Proto__Metrics__V1__Histogram histogram;
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogram exp_histogram;
    Opentelemetry__Proto__Metrics__V1__Summary summary;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint gauge_point_values[3];
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint sum_point_values[3];
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *gauge_points[3];
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *sum_points[3];
    Opentelemetry__Proto__Metrics__V1__HistogramDataPoint histogram_point_values[3];
    Opentelemetry__Proto__Metrics__V1__HistogramDataPoint *histogram_points[3];
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogramDataPoint
        exp_histogram_point_values[3];
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogramDataPoint
        *exp_histogram_points[3];
    Opentelemetry__Proto__Metrics__V1__SummaryDataPoint summary_point_values[3];
    Opentelemetry__Proto__Metrics__V1__SummaryDataPoint *summary_points[3];
    Opentelemetry__Proto__Resource__V1__Resource resource_metadata;
    Opentelemetry__Proto__Common__V1__InstrumentationScope scope_metadata;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics scope;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *scopes[1];
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics resource;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *resources[1];
    Opentelemetry__Proto__Metrics__V1__Metric *metric;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *decoded_scope;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *decoded_resource;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest request;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *decoded;
    struct cmt_opentelemetry_batches *batches;

    memset(type_seen, 0, sizeof(type_seen));
    memset(point_seen, 0, sizeof(point_seen));

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__init(
        &request);
    opentelemetry__proto__metrics__v1__resource_metrics__init(&resource);
    opentelemetry__proto__metrics__v1__scope_metrics__init(&scope);
    opentelemetry__proto__metrics__v1__gauge__init(&gauge);
    opentelemetry__proto__metrics__v1__sum__init(&sum);
    opentelemetry__proto__metrics__v1__histogram__init(&histogram);
    opentelemetry__proto__metrics__v1__exponential_histogram__init(&exp_histogram);
    opentelemetry__proto__metrics__v1__summary__init(&summary);
    opentelemetry__proto__resource__v1__resource__init(&resource_metadata);
    opentelemetry__proto__common__v1__instrumentation_scope__init(&scope_metadata);

    for (metric_index = 0; metric_index < 5; metric_index++) {
        opentelemetry__proto__metrics__v1__metric__init(&metrics[metric_index]);
        metric_entries[metric_index] = &metrics[metric_index];
        metrics[metric_index].name = (char *) metric_names[metric_index];
        metrics[metric_index].description = "batch preservation test";
        metrics[metric_index].unit = "1";
    }

    for (point_index = 0; point_index < 3; point_index++) {
        opentelemetry__proto__metrics__v1__number_data_point__init(
            &gauge_point_values[point_index]);
        opentelemetry__proto__metrics__v1__number_data_point__init(
            &sum_point_values[point_index]);
        opentelemetry__proto__metrics__v1__histogram_data_point__init(
            &histogram_point_values[point_index]);
        opentelemetry__proto__metrics__v1__exponential_histogram_data_point__init(
            &exp_histogram_point_values[point_index]);
        opentelemetry__proto__metrics__v1__summary_data_point__init(
            &summary_point_values[point_index]);

        gauge_points[point_index] = &gauge_point_values[point_index];
        gauge_point_values[point_index].time_unix_nano = 1000 + point_index;
        gauge_point_values[point_index].value_case =
            OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT;
        gauge_point_values[point_index].as_int = 10 + point_index;

        sum_points[point_index] = &sum_point_values[point_index];
        sum_point_values[point_index].time_unix_nano = 2000 + point_index;
        sum_point_values[point_index].value_case =
            OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_DOUBLE;
        sum_point_values[point_index].as_double = 20.5 + point_index;

        histogram_points[point_index] = &histogram_point_values[point_index];
        histogram_point_values[point_index].time_unix_nano = 3000 + point_index;
        histogram_point_values[point_index].count = 30 + point_index;

        exp_histogram_points[point_index] = &exp_histogram_point_values[point_index];
        exp_histogram_point_values[point_index].time_unix_nano = 4000 + point_index;
        exp_histogram_point_values[point_index].count = 40 + point_index;
        exp_histogram_point_values[point_index].scale = 4 + point_index;

        summary_points[point_index] = &summary_point_values[point_index];
        summary_point_values[point_index].time_unix_nano = 5000 + point_index;
        summary_point_values[point_index].count = 50 + point_index;
        summary_point_values[point_index].sum = 50.5 + point_index;
    }

    gauge.n_data_points = 3;
    gauge.data_points = gauge_points;
    metrics[0].data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE;
    metrics[0].gauge = &gauge;

    sum.n_data_points = 3;
    sum.data_points = sum_points;
    sum.aggregation_temporality =
        OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_DELTA;
    sum.is_monotonic = CMT_TRUE;
    metrics[1].data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_SUM;
    metrics[1].sum = &sum;

    histogram.n_data_points = 3;
    histogram.data_points = histogram_points;
    histogram.aggregation_temporality =
        OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE;
    metrics[2].data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_HISTOGRAM;
    metrics[2].histogram = &histogram;

    exp_histogram.n_data_points = 3;
    exp_histogram.data_points = exp_histogram_points;
    exp_histogram.aggregation_temporality =
        OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_DELTA;
    metrics[3].data_case =
        OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_EXPONENTIAL_HISTOGRAM;
    metrics[3].exponential_histogram = &exp_histogram;

    summary.n_data_points = 3;
    summary.data_points = summary_points;
    metrics[4].data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_SUMMARY;
    metrics[4].summary = &summary;

    scope_metadata.name = "splitter scope";
    scope_metadata.version = "2.0.0";
    scope_metadata.dropped_attributes_count = 9;
    scope.scope = &scope_metadata;
    scope.schema_url = "https://example.com/scope/2.0.0";
    scope.n_metrics = 5;
    scope.metrics = metric_entries;
    scopes[0] = &scope;

    resource_metadata.dropped_attributes_count = 7;
    resource.resource = &resource_metadata;
    resource.schema_url = "https://example.com/resource/1.0.0";
    resource.n_scope_metrics = 1;
    resource.scope_metrics = scopes;
    resources[0] = &resource;
    request.n_resource_metrics = 1;
    request.resource_metrics = resources;

    payload_size =
        opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__get_packed_size(
            &request);
    payload = cfl_sds_create_size(payload_size);
    TEST_CHECK(payload != NULL);
    if (payload == NULL) {
        return;
    }

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__pack(
        &request,
        (uint8_t *) payload);
    cfl_sds_len_set(payload, payload_size);

    batches = cmt_encode_opentelemetry_split_payload(payload,
                                                     payload_size,
                                                     2,
                                                     &result);
    cfl_sds_destroy(payload);
    TEST_CHECK(result == CMT_ENCODE_OPENTELEMETRY_SUCCESS);
    TEST_CHECK(batches != NULL);
    if (batches == NULL) {
        return;
    }

    TEST_CHECK(batches->count == 8);
    total_data_points = 0;

    for (batch_index = 0; batch_index < batches->count; batch_index++) {
        TEST_CHECK(batches->entries[batch_index].data_point_count ==
                   (batch_index < 7 ? 2 : 1));

        decoded =
            opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
                NULL,
                cfl_sds_len(batches->entries[batch_index].payload),
                (uint8_t *) batches->entries[batch_index].payload);
        TEST_CHECK(decoded != NULL);
        if (decoded == NULL) {
            continue;
        }

        TEST_CHECK(decoded->n_resource_metrics == 1);
        decoded_resource = decoded->resource_metrics[0];
        TEST_CHECK(decoded_resource->resource != NULL);
        TEST_CHECK(decoded_resource->schema_url != NULL);
        if (decoded_resource->resource != NULL) {
            TEST_CHECK(decoded_resource->resource->dropped_attributes_count == 7);
        }
        if (decoded_resource->schema_url != NULL) {
            TEST_CHECK(strcmp(decoded_resource->schema_url,
                              "https://example.com/resource/1.0.0") == 0);
        }

        TEST_CHECK(decoded_resource->n_scope_metrics == 1);
        decoded_scope = decoded_resource->scope_metrics[0];
        TEST_CHECK(decoded_scope->scope != NULL);
        TEST_CHECK(decoded_scope->schema_url != NULL);
        if (decoded_scope->scope != NULL) {
            TEST_CHECK(strcmp(decoded_scope->scope->name, "splitter scope") == 0);
            TEST_CHECK(strcmp(decoded_scope->scope->version, "2.0.0") == 0);
            TEST_CHECK(decoded_scope->scope->dropped_attributes_count == 9);
        }
        if (decoded_scope->schema_url != NULL) {
            TEST_CHECK(strcmp(decoded_scope->schema_url,
                              "https://example.com/scope/2.0.0") == 0);
        }

        for (metric_index = 0;
             metric_index < decoded_scope->n_metrics;
             metric_index++) {
            metric = decoded_scope->metrics[metric_index];
            type_index = -1;

            if (metric->data_case ==
                OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE) {
                type_index = 0;
                for (point_index = 0;
                     point_index < metric->gauge->n_data_points;
                     point_index++) {
                    timestamp = metric->gauge->data_points[point_index]->time_unix_nano;
                    TEST_CHECK(metric->gauge->data_points[point_index]->value_case ==
                               OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT);
                    data_point_index = timestamp - 1000;
                    TEST_CHECK(data_point_index < 3);
                    if (data_point_index < 3) {
                        point_seen[type_index][data_point_index]++;
                    }
                }
                total_data_points += metric->gauge->n_data_points;
            }
            else if (metric->data_case ==
                     OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_SUM) {
                type_index = 1;
                TEST_CHECK(metric->sum->aggregation_temporality == sum.aggregation_temporality);
                TEST_CHECK(metric->sum->is_monotonic == sum.is_monotonic);
                for (point_index = 0;
                     point_index < metric->sum->n_data_points;
                     point_index++) {
                    timestamp = metric->sum->data_points[point_index]->time_unix_nano;
                    data_point_index = timestamp - 2000;
                    TEST_CHECK(data_point_index < 3);
                    if (data_point_index < 3) {
                        point_seen[type_index][data_point_index]++;
                    }
                }
                total_data_points += metric->sum->n_data_points;
            }
            else if (metric->data_case ==
                     OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_HISTOGRAM) {
                type_index = 2;
                TEST_CHECK(metric->histogram->aggregation_temporality ==
                           histogram.aggregation_temporality);
                for (point_index = 0;
                     point_index < metric->histogram->n_data_points;
                     point_index++) {
                    timestamp = metric->histogram->data_points[point_index]->time_unix_nano;
                    data_point_index = timestamp - 3000;
                    TEST_CHECK(data_point_index < 3);
                    if (data_point_index < 3) {
                        point_seen[type_index][data_point_index]++;
                    }
                }
                total_data_points += metric->histogram->n_data_points;
            }
            else if (metric->data_case ==
                     OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_EXPONENTIAL_HISTOGRAM) {
                type_index = 3;
                TEST_CHECK(metric->exponential_histogram->aggregation_temporality ==
                           exp_histogram.aggregation_temporality);
                for (point_index = 0;
                     point_index < metric->exponential_histogram->n_data_points;
                     point_index++) {
                    timestamp = metric->exponential_histogram->data_points[point_index]->time_unix_nano;
                    data_point_index = timestamp - 4000;
                    TEST_CHECK(data_point_index < 3);
                    if (data_point_index < 3) {
                        point_seen[type_index][data_point_index]++;
                    }
                }
                total_data_points += metric->exponential_histogram->n_data_points;
            }
            else if (metric->data_case ==
                     OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_SUMMARY) {
                type_index = 4;
                for (point_index = 0;
                     point_index < metric->summary->n_data_points;
                     point_index++) {
                    timestamp = metric->summary->data_points[point_index]->time_unix_nano;
                    data_point_index = timestamp - 5000;
                    TEST_CHECK(data_point_index < 3);
                    if (data_point_index < 3) {
                        point_seen[type_index][data_point_index]++;
                    }
                }
                total_data_points += metric->summary->n_data_points;
            }

            TEST_CHECK(type_index >= 0);
            if (type_index >= 0) {
                type_seen[type_index]++;
                TEST_CHECK(strcmp(metric->name, metric_names[type_index]) == 0);
                TEST_CHECK(strcmp(metric->description, "batch preservation test") == 0);
                TEST_CHECK(strcmp(metric->unit, "1") == 0);
            }
        }

        opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(
            decoded,
            NULL);
    }

    TEST_CHECK(total_data_points == 15);
    for (type_index = 0; type_index < 5; type_index++) {
        TEST_CHECK(type_seen[type_index] == 2);
        for (point_index = 0; point_index < 3; point_index++) {
            TEST_CHECK(point_seen[type_index][point_index] == 1);
        }
    }

    cmt_encode_opentelemetry_destroy_batches(batches);
}

/* Build an OTLP request holding one histogram or summary metric with two
 * data points, the first one carrying 'first_count' bounds (or quantiles)
 * and the second one 'second_count'. For histograms 'with_counts' selects
 * whether bucket counts (one per bound plus +Inf) are sent at all.
 */
static cfl_sds_t generate_layout_otlp_payload(int summary_metric,
                                              size_t first_count,
                                              size_t second_count,
                                              size_t with_counts,
                                              size_t second_offset)
{
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest request;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics      resource_metrics;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics         scope_metrics;
    Opentelemetry__Proto__Metrics__V1__Metric               metric;
    Opentelemetry__Proto__Metrics__V1__Histogram            histogram;
    Opentelemetry__Proto__Metrics__V1__Summary              summary;
    Opentelemetry__Proto__Metrics__V1__HistogramDataPoint   histogram_points[2];
    Opentelemetry__Proto__Metrics__V1__SummaryDataPoint     summary_points[2];
    Opentelemetry__Proto__Metrics__V1__SummaryDataPoint__ValueAtQuantile quantiles[64];
    Opentelemetry__Proto__Metrics__V1__SummaryDataPoint__ValueAtQuantile *quantile_list[64];
    Opentelemetry__Proto__Metrics__V1__HistogramDataPoint  *histogram_point_list[2];
    Opentelemetry__Proto__Metrics__V1__SummaryDataPoint    *summary_point_list[2];
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics     *resource_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics        *scope_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__Metric              *metric_list[1];
    double                                                  bounds[64];
    uint64_t                                                counts[65];
    size_t                                                  point_counts[2];
    size_t                                                  point_offsets[2];
    size_t                                                  index;
    size_t                                                  point;
    size_t                                                  payload_size;
    unsigned char                                          *packed_payload;
    cfl_sds_t                                               payload;

    if (first_count > 64 || second_count + second_offset > 64 ||
        with_counts > 1) {
        return NULL;
    }

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__init(&request);
    opentelemetry__proto__metrics__v1__resource_metrics__init(&resource_metrics);
    opentelemetry__proto__metrics__v1__scope_metrics__init(&scope_metrics);
    opentelemetry__proto__metrics__v1__metric__init(&metric);
    opentelemetry__proto__metrics__v1__histogram__init(&histogram);
    opentelemetry__proto__metrics__v1__summary__init(&summary);

    for (index = 0 ; index < 64 ; index++) {
        bounds[index] = (double) index;
        counts[index] = 7;
        opentelemetry__proto__metrics__v1__summary_data_point__value_at_quantile__init(
            &quantiles[index]);
        quantiles[index].quantile = (double) index / 64.0;
        quantiles[index].value = 7.0;
        quantile_list[index] = &quantiles[index];
    }
    counts[64] = 7;

    point_counts[0] = first_count;
    point_counts[1] = second_count;

    /* a non zero offset makes the second point use different bound and
     * quantile values while keeping the same count
     */
    point_offsets[0] = 0;
    point_offsets[1] = second_offset;

    for (point = 0 ; point < 2 ; point++) {
        opentelemetry__proto__metrics__v1__histogram_data_point__init(&histogram_points[point]);
        histogram_points[point].time_unix_nano = 1;
        histogram_points[point].count = 7;
        histogram_points[point].has_sum = CMT_TRUE;
        histogram_points[point].sum = 7.0;
        histogram_points[point].n_explicit_bounds = point_counts[point];
        histogram_points[point].explicit_bounds = bounds + point_offsets[point];
        histogram_points[point].n_bucket_counts = 0;
        if (with_counts > 0) {
            histogram_points[point].n_bucket_counts = point_counts[point] + 1;
        }
        histogram_points[point].bucket_counts = counts;
        histogram_point_list[point] = &histogram_points[point];

        opentelemetry__proto__metrics__v1__summary_data_point__init(&summary_points[point]);
        summary_points[point].time_unix_nano = 1;
        summary_points[point].count = 7;
        summary_points[point].sum = 7.0;
        summary_points[point].n_quantile_values = point_counts[point];
        summary_points[point].quantile_values = quantile_list + point_offsets[point];
        summary_point_list[point] = &summary_points[point];
    }

    if (summary_metric) {
        summary.n_data_points = 2;
        summary.data_points = summary_point_list;
        metric.name = "layout_summary";
        metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_SUMMARY;
        metric.summary = &summary;
    }
    else {
        histogram.n_data_points = 2;
        histogram.data_points = histogram_point_list;
        histogram.aggregation_temporality =
            OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE;
        metric.name = "layout_histogram";
        metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_HISTOGRAM;
        metric.histogram = &histogram;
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

/* Decode the payload and, when accepted, run the msgpack encoder over it:
 * the encoder walks the metric wide bucket / quantile layout of every
 * sample, so any per sample storage that is smaller is read out of bounds.
 */
static int decode_and_encode_layout_payload(cfl_sds_t payload)
{
    int              ret;
    size_t           offset;
    char            *msgpack_buffer;
    size_t           msgpack_size;
    struct cmt      *context;
    struct cfl_list  result_list;

    offset = 0;
    ret = cmt_decode_opentelemetry_create(&result_list, payload, cfl_sds_len(payload),
                                          &offset);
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

static void test_opentelemetry_histogram_layout_mismatch(void)
{
    int       ret;
    cfl_sds_t payload;

    cmt_initialize();

    /* control: both points use the same layout */
    payload = generate_layout_otlp_payload(CMT_FALSE, 64, 64, 1, 0);
    TEST_ASSERT(payload != NULL);
    ret = decode_and_encode_layout_payload(payload);
    TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_SUCCESS);
    cfl_sds_destroy(payload);

    /* bucket_counts missing while bounds are present must be rejected */
    payload = generate_layout_otlp_payload(CMT_FALSE, 64, 64, 0, 0);
    TEST_ASSERT(payload != NULL);
    ret = decode_and_encode_layout_payload(payload);
    TEST_CHECK(ret != CMT_DECODE_OPENTELEMETRY_SUCCESS);
    cfl_sds_destroy(payload);

    /* second point with a different number of bounds must be rejected */
    payload = generate_layout_otlp_payload(CMT_FALSE, 64, 1, 1, 0);
    TEST_ASSERT(payload != NULL);
    ret = decode_and_encode_layout_payload(payload);
    TEST_CHECK(ret != CMT_DECODE_OPENTELEMETRY_SUCCESS);
    cfl_sds_destroy(payload);

    /* second point with the same number of bounds but different values
     * must be rejected
     */
    payload = generate_layout_otlp_payload(CMT_FALSE, 63, 63, 1, 1);
    TEST_ASSERT(payload != NULL);
    ret = decode_and_encode_layout_payload(payload);
    TEST_CHECK(ret != CMT_DECODE_OPENTELEMETRY_SUCCESS);
    cfl_sds_destroy(payload);
}

static void test_opentelemetry_summary_layout_mismatch(void)
{
    int       ret;
    cfl_sds_t payload;

    cmt_initialize();

    /* control: both points use the same layout */
    payload = generate_layout_otlp_payload(CMT_TRUE, 64, 64, 0, 0);
    TEST_ASSERT(payload != NULL);
    ret = decode_and_encode_layout_payload(payload);
    TEST_CHECK(ret == CMT_DECODE_OPENTELEMETRY_SUCCESS);
    cfl_sds_destroy(payload);

    /* second point without quantile values must be rejected */
    payload = generate_layout_otlp_payload(CMT_TRUE, 64, 0, 0, 0);
    TEST_ASSERT(payload != NULL);
    ret = decode_and_encode_layout_payload(payload);
    TEST_CHECK(ret != CMT_DECODE_OPENTELEMETRY_SUCCESS);
    cfl_sds_destroy(payload);

    /* second point with the same number of quantiles but different values
     * must be rejected
     */
    payload = generate_layout_otlp_payload(CMT_TRUE, 63, 63, 0, 1);
    TEST_ASSERT(payload != NULL);
    ret = decode_and_encode_layout_payload(payload);
    TEST_CHECK(ret != CMT_DECODE_OPENTELEMETRY_SUCCESS);
    cfl_sds_destroy(payload);
}

static void test_otlp_unsigned_attribute_preserves_signed_range(void)
{
    struct cmt *ctx;
    struct cmt_gauge *gauge;
    struct cfl_kvlist *attrs;
    cfl_sds_t wire;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *request;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *point;

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    gauge = cmt_gauge_create(ctx, "", "", "uint_attributes", "uint attributes", 0, NULL);
    TEST_ASSERT(gauge != NULL);
    TEST_ASSERT(cmt_gauge_set(gauge, 100, 42, 0, NULL) == 0);
    gauge->map->metric.otlp_metadata = cfl_kvlist_create();
    TEST_ASSERT(gauge->map->metric.otlp_metadata != NULL);
    attrs = cfl_kvlist_create();
    TEST_ASSERT(attrs != NULL);
    TEST_ASSERT(cfl_kvlist_insert_uint64(attrs, "small", 3) == 0);
    TEST_ASSERT(cfl_kvlist_insert_uint64(attrs, "maximum", INT64_MAX) == 0);
    TEST_ASSERT(cfl_kvlist_insert_kvlist(gauge->map->metric.otlp_metadata, "attributes", attrs) == 0);
    TEST_ASSERT(cmt_otlp_capture_labels(gauge->map, &gauge->map->metric) == 0);
    wire = cmt_encode_opentelemetry_create(ctx);
    TEST_CHECK(wire != NULL);
    if (wire != NULL) {
        request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
            NULL, cfl_sds_len(wire), (const uint8_t *) wire);
        TEST_ASSERT(request != NULL);
        point = request->resource_metrics[0]->scope_metrics[0]->metrics[0]->gauge->data_points[0];
        TEST_ASSERT(point->n_attributes == 2);
        TEST_CHECK(point->attributes[0]->value->value_case ==
                   OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_INT_VALUE);
        TEST_CHECK(point->attributes[0]->value->int_value == 3);
        TEST_CHECK(point->attributes[1]->value->int_value == INT64_MAX);
        opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(request, NULL);
        cmt_encode_opentelemetry_destroy(wire);
    }
    cmt_destroy(ctx);
}

/* Metadata deeper than the msgpack nesting limit stays usable. */
static void test_otlp_metadata_deep_nesting(void)
{
    int depth;
    int found = 0;
    struct cfl_list *head;
    struct cmt_gauge *entry;
    char *buffer;
    size_t size;
    size_t offset;
    struct cmt *ctx;
    struct cmt *copy;
    struct cmt *decoded;
    struct cmt_gauge *gauge;
    struct cmt_gauge *shallow;
    struct cmt_metric *sample;
    struct cfl_kvlist *inner;
    struct cfl_kvlist *outer;
    char *labels[] = {"a"};

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    gauge = cmt_gauge_create(ctx, "", "", "deep", "deep", 1, (char *[]) {"k"});
    shallow = cmt_gauge_create(ctx, "", "", "shallow", "shallow", 0, NULL);
    TEST_ASSERT(gauge != NULL && shallow != NULL);
    TEST_ASSERT(cmt_gauge_set(gauge, 1000, 7, 1, labels) == 0);
    TEST_ASSERT(cmt_gauge_set(shallow, 1000, 9, 0, NULL) == 0);

    /* a point whose metadata nests 40 maps deep */
    sample = cfl_list_entry_first(&gauge->map->metrics, struct cmt_metric, _head);
    inner = cfl_kvlist_create();
    TEST_ASSERT(inner != NULL);
    TEST_ASSERT(cfl_kvlist_insert_string(inner, "leaf", "value") == 0);
    for (depth = 0; depth < 40; depth++) {
        outer = cfl_kvlist_create();
        TEST_ASSERT(outer != NULL);
        TEST_ASSERT(cfl_kvlist_insert_kvlist(outer, "nested", inner) == 0);
        inner = outer;
    }
    sample->otlp_metadata = inner;

    shallow->map->metric.otlp_metadata = cfl_kvlist_create();
    TEST_ASSERT(shallow->map->metric.otlp_metadata != NULL);
    TEST_ASSERT(cfl_kvlist_insert_uint64(shallow->map->metric.otlp_metadata,
                                         "start_time_unix_nano", 500) == 0);

    /* copying a context copies the deep metadata too */
    copy = cmt_create();
    TEST_ASSERT(copy != NULL);
    TEST_CHECK(cmt_cat(copy, ctx) == 0);
    gauge = cfl_list_entry_first(&copy->gauges, struct cmt_gauge, _head);
    sample = cfl_list_entry_first(&gauge->map->metrics, struct cmt_metric, _head);
    TEST_CHECK(sample->otlp_metadata != NULL &&
               cfl_kvlist_fetch(sample->otlp_metadata, "nested") != NULL);
    cmt_destroy(copy);

    /* a msgpack round trip skips only the point it cannot read back */
    TEST_ASSERT(cmt_encode_msgpack_create(ctx, &buffer, &size) == 0);
    offset = 0;
    decoded = NULL;
    TEST_ASSERT(cmt_decode_msgpack_create(&decoded, buffer, size, &offset) == 0);
    cfl_list_foreach(head, &decoded->gauges) {
        entry = cfl_list_entry(head, struct cmt_gauge, _head);
        if (strcmp(entry->opts.name, "shallow") == 0) {
            found++;
            TEST_CHECK(entry->map->metric.otlp_metadata != NULL &&
                       cfl_kvlist_fetch(entry->map->metric.otlp_metadata,
                                        "start_time_unix_nano") != NULL);
        }
        else if (strcmp(entry->opts.name, "deep") == 0) {
            found++;
            sample = cfl_list_entry_first(&entry->map->metrics, struct cmt_metric, _head);
            TEST_CHECK(sample->otlp_metadata == NULL);
            TEST_CHECK(cmt_metric_get_value(sample) == 7);
        }
    }
    TEST_CHECK(found == 2);
    cmt_decode_msgpack_destroy(decoded);
    cmt_encode_msgpack_destroy(buffer);
    cmt_destroy(ctx);
}

/* Older readers find point metadata in the external tree, keyed by series. */
static void test_otlp_metadata_legacy_external_tree(void)
{
    char key[64];
    char *buffer = NULL;
    size_t size = 0;
    mpack_writer_t writer;
    mpack_reader_t reader;
    struct cmt *ctx;
    struct cmt_gauge *gauge;
    struct cmt_metric *sample;
    struct cfl_kvlist *family;
    struct cfl_kvlist *metadata;
    struct cfl_kvlist *external = NULL;
    struct cfl_variant *node;
    struct cfl_variant *point;
    char *labels[] = {"a"};

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    gauge = cmt_gauge_create(ctx, "", "", "legacy", "legacy", 1, (char *[]) {"k"});
    TEST_ASSERT(gauge != NULL);
    TEST_ASSERT(cmt_gauge_set(gauge, 1000, 7, 1, labels) == 0);
    sample = cfl_list_entry_first(&gauge->map->metrics, struct cmt_metric, _head);
    TEST_ASSERT(sample != NULL);

    sample->otlp_metadata = cfl_kvlist_create();
    TEST_ASSERT(sample->otlp_metadata != NULL);
    TEST_ASSERT(cfl_kvlist_insert_uint64(sample->otlp_metadata, "start_time_unix_nano", 500) == 0);
    TEST_ASSERT(cfl_kvlist_insert_uint64(sample->otlp_metadata, "flags", 1) == 0);
    TEST_ASSERT(cfl_kvlist_insert_string(sample->otlp_metadata, "number_value_case", "double") == 0);
    TEST_ASSERT(cmt_otlp_capture_labels(gauge->map, sample) == 0);

    gauge->map->otlp_metadata = cfl_kvlist_create();
    metadata = cfl_kvlist_create();
    TEST_ASSERT(gauge->map->otlp_metadata != NULL && metadata != NULL);
    TEST_ASSERT(cfl_kvlist_insert_string(metadata, "unit.source", "otlp") == 0);
    TEST_ASSERT(cfl_kvlist_insert_kvlist(gauge->map->otlp_metadata, "metadata", metadata) == 0);

    mpack_writer_init_growable(&writer, &buffer, &size);
    TEST_ASSERT(cmt_otlp_metadata_pack_external(&writer, ctx) == 0);
    TEST_ASSERT(mpack_writer_destroy(&writer) == mpack_ok);
    mpack_reader_init_data(&reader, buffer, size);
    TEST_ASSERT(unpack_cfl_kvlist(&reader, &external) == 0);
    mpack_reader_destroy(&reader);
    free(buffer);

    node = cfl_kvlist_fetch(external, "otlp");
    TEST_ASSERT(node != NULL && node->type == CFL_VARIANT_KVLIST);
    node = cfl_kvlist_fetch(node->data.as_kvlist, "metrics");
    TEST_ASSERT(node != NULL && node->type == CFL_VARIANT_KVLIST);
    node = cfl_kvlist_fetch(node->data.as_kvlist, "gauge");
    TEST_ASSERT(node != NULL && node->type == CFL_VARIANT_KVLIST);
    node = cfl_kvlist_fetch(node->data.as_kvlist, "legacy");
    TEST_ASSERT(node != NULL && node->type == CFL_VARIANT_KVLIST);
    family = node->data.as_kvlist;

    node = cfl_kvlist_fetch(family, "metadata");
    TEST_ASSERT(node != NULL && node->type == CFL_VARIANT_KVLIST);
    TEST_CHECK(cfl_kvlist_fetch(node->data.as_kvlist, "unit.source") != NULL);

    node = cfl_kvlist_fetch(family, "datapoints");
    TEST_ASSERT(node != NULL && node->type == CFL_VARIANT_KVLIST);
    snprintf(key, sizeof(key), "%" PRIx64 ":%" PRIu64,
             sample->hash, cmt_metric_get_timestamp(sample));
    point = cfl_kvlist_fetch(node->data.as_kvlist, key);
    TEST_ASSERT(point != NULL && point->type == CFL_VARIANT_KVLIST);
    node = cfl_kvlist_fetch(point->data.as_kvlist, "start_time_unix_nano");
    TEST_CHECK(node != NULL && node->data.as_uint64 == 500);
    node = cfl_kvlist_fetch(point->data.as_kvlist, "flags");
    TEST_CHECK(node != NULL && node->data.as_uint64 == 1);
    /* only the keys older readers use are written */
    TEST_CHECK(cfl_kvlist_fetch(point->data.as_kvlist, "attributes") == NULL);

    /* the context itself is unchanged */
    TEST_CHECK(cfl_kvlist_fetch(ctx->external_metadata, "otlp") == NULL);

    cfl_kvlist_destroy(external);
    cmt_destroy(ctx);
}

/* Typed attributes without an OTLP form keep the label derived attributes. */
static void test_otlp_unrepresentable_attribute_keeps_point(void)
{
    struct cmt *ctx;
    struct cmt_gauge *gauge;
    struct cfl_kvlist *attrs;
    cfl_sds_t wire;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *request;
    Opentelemetry__Proto__Metrics__V1__Metric *metric;

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    gauge = cmt_gauge_create(ctx, "", "", "huge_attribute", "huge attribute", 0, NULL);
    TEST_ASSERT(gauge != NULL);
    TEST_ASSERT(cmt_gauge_set(gauge, 100, 42, 0, NULL) == 0);
    gauge->map->metric.otlp_metadata = cfl_kvlist_create();
    TEST_ASSERT(gauge->map->metric.otlp_metadata != NULL);
    attrs = cfl_kvlist_create();
    TEST_ASSERT(attrs != NULL);
    TEST_ASSERT(cfl_kvlist_insert_uint64(attrs, "huge", UINT64_MAX) == 0);
    TEST_ASSERT(cfl_kvlist_insert_kvlist(gauge->map->metric.otlp_metadata, "attributes", attrs) == 0);
    TEST_ASSERT(cmt_otlp_capture_labels(gauge->map, &gauge->map->metric) == 0);

    wire = cmt_encode_opentelemetry_create(ctx);
    TEST_ASSERT(wire != NULL);
    request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
        NULL, cfl_sds_len(wire), (const uint8_t *) wire);
    TEST_ASSERT(request != NULL);
    TEST_ASSERT(request->n_resource_metrics == 1);
    metric = request->resource_metrics[0]->scope_metrics[0]->metrics[0];
    TEST_CHECK(strcmp(metric->name, "huge_attribute") == 0);
    TEST_ASSERT(metric->gauge->n_data_points == 1);
    TEST_CHECK(metric->gauge->data_points[0]->as_double == 42);
    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(request, NULL);
    cmt_encode_opentelemetry_destroy(wire);
    cmt_destroy(ctx);
}

/* Repeated label-less points of one metric are the same series: the last one
 * replaces the static sample, as released versions behave. */
static cfl_sds_t generate_repeated_unlabeled_points_payload()
{
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest request;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics resource_metrics;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics scope_metrics;
    Opentelemetry__Proto__Metrics__V1__Metric gauge_metric;
    Opentelemetry__Proto__Metrics__V1__Metric histogram_metric;
    Opentelemetry__Proto__Metrics__V1__Gauge gauge;
    Opentelemetry__Proto__Metrics__V1__Histogram histogram;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint number_points[2];
    Opentelemetry__Proto__Metrics__V1__HistogramDataPoint histogram_points[2];
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *resource_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *scope_metrics_list[1];
    Opentelemetry__Proto__Metrics__V1__Metric *metric_list[2];
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *number_point_list[2];
    Opentelemetry__Proto__Metrics__V1__HistogramDataPoint *histogram_point_list[2];
    uint64_t first_buckets[] = {5, 1, 3};
    uint64_t second_buckets[] = {1, 1, 1};
    double bounds[] = {1.0, 2.0};
    size_t payload_size;
    size_t index;
    unsigned char *packed_payload;
    cfl_sds_t payload;

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__init(&request);
    opentelemetry__proto__metrics__v1__resource_metrics__init(&resource_metrics);
    opentelemetry__proto__metrics__v1__scope_metrics__init(&scope_metrics);
    opentelemetry__proto__metrics__v1__metric__init(&gauge_metric);
    opentelemetry__proto__metrics__v1__metric__init(&histogram_metric);
    opentelemetry__proto__metrics__v1__gauge__init(&gauge);
    opentelemetry__proto__metrics__v1__histogram__init(&histogram);

    for (index = 0; index < 2; index++) {
        opentelemetry__proto__metrics__v1__number_data_point__init(&number_points[index]);
        number_points[index].time_unix_nano = index + 1;
        number_points[index].flags = index;
        number_points[index].value_case =
            OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_DOUBLE;
        number_points[index].as_double = index + 1.0;
        number_point_list[index] = &number_points[index];

        opentelemetry__proto__metrics__v1__histogram_data_point__init(&histogram_points[index]);
        histogram_points[index].time_unix_nano = index + 1;
        histogram_points[index].n_bucket_counts = 3;
        histogram_points[index].bucket_counts = index == 0 ? first_buckets : second_buckets;
        histogram_points[index].n_explicit_bounds = 2;
        histogram_points[index].explicit_bounds = bounds;
        histogram_points[index].count = index == 0 ? 9 : 3;
        histogram_points[index].has_sum = 1;
        histogram_points[index].sum = 1.0;
        histogram_point_list[index] = &histogram_points[index];
    }

    gauge.n_data_points = 2;
    gauge.data_points = number_point_list;
    gauge_metric.name = "u";
    gauge_metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE;
    gauge_metric.gauge = &gauge;

    histogram.n_data_points = 2;
    histogram.data_points = histogram_point_list;
    histogram.aggregation_temporality =
        OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE;
    histogram_metric.name = "h";
    histogram_metric.data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_HISTOGRAM;
    histogram_metric.histogram = &histogram;

    metric_list[0] = &gauge_metric;
    metric_list[1] = &histogram_metric;
    scope_metrics.n_metrics = 2;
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

static void test_opentelemetry_repeated_unlabeled_points_last_wins(void)
{
    cfl_sds_t payload;
    cfl_sds_t encoded;
    size_t offset;
    int result;
    struct cfl_list decoded_context_list;
    struct cmt *decoded_context;
    struct cmt_gauge *gauge;
    struct cmt_histogram *histogram;
    struct cfl_variant *flags;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *request;
    Opentelemetry__Proto__Metrics__V1__Metric *metric;

    payload = generate_repeated_unlabeled_points_payload();
    TEST_ASSERT(payload != NULL);

    offset = 0;
    result = cmt_decode_opentelemetry_create(&decoded_context_list, payload,
                                             cfl_sds_len(payload), &offset);
    TEST_ASSERT(result == CMT_DECODE_OPENTELEMETRY_SUCCESS);

    decoded_context = cfl_list_entry_first(&decoded_context_list, struct cmt, _head);
    TEST_ASSERT(decoded_context != NULL);

    gauge = cfl_list_entry_first(&decoded_context->gauges, struct cmt_gauge, _head);
    TEST_ASSERT(gauge != NULL);
    TEST_CHECK(cfl_list_size(&gauge->map->metrics) == 0);
    TEST_CHECK(gauge->map->metric_static_set == CMT_TRUE);
    TEST_CHECK(cmt_metric_get_value(&gauge->map->metric) == 2.0);
    TEST_CHECK(cmt_metric_get_timestamp(&gauge->map->metric) == 2);
    flags = cfl_kvlist_fetch(gauge->map->metric.otlp_metadata, "flags");
    TEST_ASSERT(flags != NULL);
    TEST_CHECK(flags->type == CFL_VARIANT_UINT && flags->data.as_uint64 == 1);

    histogram = cfl_list_entry_first(&decoded_context->histograms, struct cmt_histogram, _head);
    TEST_ASSERT(histogram != NULL);
    TEST_CHECK(cfl_list_size(&histogram->map->metrics) == 0);
    TEST_CHECK(cmt_metric_hist_get_value(&histogram->map->metric, 0) == 1);
    TEST_CHECK(cmt_metric_hist_get_value(&histogram->map->metric, 1) == 2);
    TEST_CHECK(cmt_metric_hist_get_value(&histogram->map->metric, 2) == 3);
    TEST_CHECK(cmt_metric_hist_get_count_value(&histogram->map->metric) == 3);

    encoded = cmt_encode_opentelemetry_create(decoded_context);
    TEST_ASSERT(encoded != NULL);
    request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
                  NULL, cfl_sds_len(encoded), (const uint8_t *) encoded);
    TEST_ASSERT(request != NULL);

    metric = find_otlp_metric_by_name(request, "u");
    TEST_ASSERT(metric != NULL && metric->gauge != NULL);
    TEST_CHECK(metric->gauge->n_data_points == 1);
    TEST_CHECK(metric->gauge->data_points[0]->as_double == 2.0);

    metric = find_otlp_metric_by_name(request, "h");
    TEST_ASSERT(metric != NULL && metric->histogram != NULL);
    TEST_CHECK(metric->histogram->n_data_points == 1);
    TEST_CHECK(metric->histogram->data_points[0]->n_bucket_counts == 3);
    TEST_CHECK(metric->histogram->data_points[0]->bucket_counts[0] == 1);
    TEST_CHECK(metric->histogram->data_points[0]->bucket_counts[1] == 1);
    TEST_CHECK(metric->histogram->data_points[0]->bucket_counts[2] == 1);

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(request, NULL);
    cmt_encode_opentelemetry_destroy(encoded);
    cmt_decode_opentelemetry_destroy(&decoded_context_list);
    cfl_sds_destroy(payload);
}

/* Empty nested AnyValues are optional metadata, not allocation failures. */
static void test_otlp_nested_empty_attributes_keep_point(void)
{
    int mode;
    size_t offset;
    size_t size;
    int result;
    cfl_sds_t payload;
    cfl_sds_t wire;
    struct cfl_list contexts;
    struct cmt *ctx;
    struct cmt_gauge *gauge;
    struct cmt_metric *sample;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *request;
    Opentelemetry__Proto__Common__V1__AnyValue empty;
    Opentelemetry__Proto__Common__V1__AnyValue nested;
    Opentelemetry__Proto__Common__V1__AnyValue *items[] = {&empty};
    Opentelemetry__Proto__Common__V1__ArrayValue array;
    Opentelemetry__Proto__Common__V1__KeyValue entry;
    Opentelemetry__Proto__Common__V1__KeyValue *entries[] = {&entry};
    Opentelemetry__Proto__Common__V1__KeyValueList kvlist;
    Opentelemetry__Proto__Common__V1__KeyValue *attribute;
    Opentelemetry__Proto__Common__V1__AnyValue *original;
    Opentelemetry__Proto__Metrics__V1__Metric *metric;

    /* An array containing an empty value, a kvlist with no value, and a
     * kvlist containing an explicitly empty value must all remain usable. */
    for (mode = 0; mode < 3; mode++) {
        payload = generate_gauge_int_otlp_payload_with_many_attributes(2);
        TEST_ASSERT(payload != NULL);
        request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
            NULL, cfl_sds_len(payload), (const uint8_t *) payload);
        TEST_ASSERT(request != NULL);
        cfl_sds_destroy(payload);
        attribute = request->resource_metrics[0]->scope_metrics[0]->metrics[0]->gauge->data_points[0]->attributes[0];
        original = attribute->value;
        opentelemetry__proto__common__v1__any_value__init(&empty);
        opentelemetry__proto__common__v1__any_value__init(&nested);
        opentelemetry__proto__common__v1__array_value__init(&array);
        opentelemetry__proto__common__v1__key_value__init(&entry);
        opentelemetry__proto__common__v1__key_value_list__init(&kvlist);
        array.n_values = 1;
        array.values = items;
        entry.key = "empty";
        entry.value = mode == 2 ? &empty : NULL;
        kvlist.n_values = 1;
        kvlist.values = entries;
        if (mode == 0) {
            nested.value_case = OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_ARRAY_VALUE;
            nested.array_value = &array;
        }
        else {
            nested.value_case = OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_KVLIST_VALUE;
            nested.kvlist_value = &kvlist;
        }
        attribute->value = &nested;
        size = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__get_packed_size(request);
        payload = cfl_sds_create_size(size);
        TEST_ASSERT(payload != NULL);
        opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__pack(request, (uint8_t *) payload);
        cfl_sds_len_set(payload, size);
        attribute->value = original;
        opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(request, NULL);

        offset = 0;
        result = cmt_decode_opentelemetry_create(&contexts, payload, size, &offset);
        TEST_CHECK(result == CMT_DECODE_OPENTELEMETRY_SUCCESS);
        if (result == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
            ctx = cfl_list_entry_first(&contexts, struct cmt, _head);
            TEST_ASSERT(ctx != NULL);
            gauge = cfl_list_entry_first(&ctx->gauges, struct cmt_gauge, _head);
            TEST_ASSERT(gauge != NULL);
            sample = cfl_list_entry_first(&gauge->map->metrics, struct cmt_metric, _head);
            TEST_ASSERT(sample != NULL);
            TEST_CHECK(cmt_metric_get_int64_value(sample) == 1);
            TEST_CHECK(cmt_metric_get_timestamp(sample) == 123);
            TEST_CHECK(cfl_kvlist_fetch(sample->otlp_metadata, "attributes") == NULL);
            wire = cmt_encode_opentelemetry_create(ctx);
            TEST_ASSERT(wire != NULL);
            request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
                NULL, cfl_sds_len(wire), (const uint8_t *) wire);
            TEST_ASSERT(request != NULL);
            metric = find_otlp_metric_by_name(request, "g_many_attrs");
            TEST_ASSERT(metric != NULL && metric->gauge->n_data_points == 1);
            TEST_CHECK(metric->gauge->data_points[0]->as_int == 1);
            TEST_ASSERT(metric->gauge->data_points[0]->n_attributes == 1);
            TEST_CHECK(strcmp(metric->gauge->data_points[0]->attributes[0]->key, "attr_001") == 0);
            TEST_CHECK(metric->gauge->data_points[0]->attributes[0]->value->value_case ==
                       OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_STRING_VALUE);
            TEST_CHECK(strcmp(metric->gauge->data_points[0]->attributes[0]->value->string_value,
                              "value_001") == 0);
            opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(request, NULL);
            cmt_encode_opentelemetry_destroy(wire);
            cmt_decode_opentelemetry_destroy(&contexts);
        }
        cfl_sds_destroy(payload);
    }
}

static void test_otlp_restore_preserves_legacy_only_family(void)
{
    struct cmt *ctx;
    struct cmt *decoded;
    struct cmt_gauge *legacy;
    struct cmt_gauge *native;
    struct cfl_kvlist *external = NULL;
    struct cfl_variant *node;
    mpack_writer_t writer;
    mpack_reader_t reader;
    char *buffer = NULL;
    size_t size = 0;
    size_t offset = 0;
    cfl_sds_t wire;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *request;
    Opentelemetry__Proto__Metrics__V1__Metric *metric;

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    legacy = cmt_gauge_create(ctx, "", "", "legacy_only", "legacy", 0, NULL);
    native = cmt_gauge_create(ctx, "", "", "native", "native", 0, NULL);
    TEST_ASSERT(legacy != NULL && native != NULL);
    TEST_ASSERT(cmt_gauge_set(legacy, 100, 7, 0, NULL) == 0);
    TEST_ASSERT(cmt_gauge_set(native, 200, 9, 0, NULL) == 0);
    legacy->map->metric.otlp_metadata = cfl_kvlist_create();
    TEST_ASSERT(legacy->map->metric.otlp_metadata != NULL);
    TEST_ASSERT(cfl_kvlist_insert_uint64(legacy->map->metric.otlp_metadata, "flags", 1) == 0);

    /* Build an external legacy tree, then leave this family with no native
     * metadata. The other family forces a native sidecar for both maps. */
    mpack_writer_init_growable(&writer, &buffer, &size);
    TEST_ASSERT(cmt_otlp_metadata_pack_external(&writer, ctx) == 0);
    TEST_ASSERT(mpack_writer_destroy(&writer) == mpack_ok);
    mpack_reader_init_data(&reader, buffer, size);
    TEST_ASSERT(unpack_cfl_kvlist(&reader, &external) == 0);
    TEST_ASSERT(mpack_reader_destroy(&reader) == mpack_ok);
    free(buffer);
    cfl_kvlist_destroy(ctx->external_metadata);
    ctx->external_metadata = external;
    cfl_kvlist_destroy(legacy->map->metric.otlp_metadata);
    legacy->map->metric.otlp_metadata = NULL;
    native->map->metric.otlp_metadata = cfl_kvlist_create();
    TEST_ASSERT(native->map->metric.otlp_metadata != NULL);
    TEST_ASSERT(cfl_kvlist_insert_uint64(native->map->metric.otlp_metadata, "flags", 2) == 0);

    TEST_ASSERT(cmt_encode_msgpack_create(ctx, &buffer, &size) == 0);
    TEST_ASSERT(cmt_decode_msgpack_create(&decoded, buffer, size, &offset) == 0);
    node = cfl_kvlist_fetch(decoded->external_metadata, "otlp");
    TEST_ASSERT(node != NULL);
    node = cfl_kvlist_fetch(node->data.as_kvlist, "metrics");
    TEST_ASSERT(node != NULL);
    node = cfl_kvlist_fetch(node->data.as_kvlist, "gauge");
    TEST_ASSERT(node != NULL);
    TEST_CHECK(cfl_kvlist_fetch(node->data.as_kvlist, "legacy_only") != NULL);
    TEST_CHECK(cfl_kvlist_fetch(node->data.as_kvlist, "native") == NULL);

    wire = cmt_encode_opentelemetry_create(decoded);
    TEST_ASSERT(wire != NULL);
    request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
        NULL, cfl_sds_len(wire), (const uint8_t *) wire);
    TEST_ASSERT(request != NULL);
    metric = find_otlp_metric_by_name(request, "legacy_only");
    TEST_ASSERT(metric != NULL && metric->gauge->n_data_points == 1);
    TEST_CHECK(metric->gauge->data_points[0]->flags == 1);
    metric = find_otlp_metric_by_name(request, "native");
    TEST_ASSERT(metric != NULL && metric->gauge->n_data_points == 1);
    TEST_CHECK(metric->gauge->data_points[0]->flags == 2);
    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(request, NULL);
    cmt_encode_opentelemetry_destroy(wire);
    cmt_decode_msgpack_destroy(decoded);
    cmt_encode_msgpack_destroy(buffer);
    cmt_destroy(ctx);
}

/*
 * Released readers decode the sidecar and the legacy tree as opaque context
 * metadata and write them back unchanged, even after editing points. These
 * helpers capture both as such a relay would see them.
 */
static struct cfl_kvlist *relay_snapshot(struct cmt *ctx, int internal)
{
    struct cfl_kvlist *copy = NULL;
    mpack_writer_t writer;
    mpack_reader_t reader;
    char *buffer = NULL;
    size_t size = 0;
    int result;

    mpack_writer_init_growable(&writer, &buffer, &size);
    if (internal) {
        result = cmt_otlp_metadata_pack(&writer, ctx);
    }
    else {
        result = cmt_otlp_metadata_pack_external(&writer, ctx);
    }
    if (mpack_writer_destroy(&writer) != mpack_ok || result != 0) {
        free(buffer);
        return NULL;
    }
    mpack_reader_init_data(&reader, buffer, size);
    result = unpack_cfl_kvlist(&reader, &copy);
    if (mpack_reader_destroy(&reader) != mpack_ok || result != 0) {
        cfl_kvlist_destroy(copy);
        copy = NULL;
    }
    free(buffer);
    return copy;
}

/* Replace native metadata with the captured opaque copies, as a released
 * relay holds nothing else. */
static void relay_install(struct cmt *ctx, struct cmt_map *map,
                          struct cfl_kvlist *internal, struct cfl_kvlist *external)
{
    struct cfl_list *head;
    struct cmt_metric *sample;

    cfl_kvlist_destroy(map->otlp_metadata);
    map->otlp_metadata = NULL;
    cfl_kvlist_destroy(map->metric.otlp_metadata);
    map->metric.otlp_metadata = NULL;
    cfl_list_foreach(head, &map->metrics) {
        sample = cfl_list_entry(head, struct cmt_metric, _head);
        cfl_kvlist_destroy(sample->otlp_metadata);
        sample->otlp_metadata = NULL;
    }
    cfl_kvlist_destroy(ctx->internal_metadata);
    ctx->internal_metadata = internal;
    cfl_kvlist_destroy(ctx->external_metadata);
    ctx->external_metadata = external;
}

/* Remove the point identifiers, producing a v2.3.0 sidecar. */
static void relay_strip_point_ids(struct cfl_kvlist *internal)
{
    struct cfl_variant *families;
    size_t index;

    families = cfl_kvlist_fetch(internal, "__cmetrics_native_metadata_v1");
    TEST_ASSERT(families != NULL && families->type == CFL_VARIANT_ARRAY);
    for (index = 0; index < families->data.as_array->entry_count; index++) {
        cfl_kvlist_remove(families->data.as_array->entries[index]->data.as_kvlist,
                          "point_ids");
    }
}

static struct cmt_gauge *relay_gauge(struct cmt *ctx, uint64_t flags_a, uint64_t flags_b,
                                     int family_metadata)
{
    struct cmt_gauge *gauge;
    struct cmt_metric *sample;
    struct cfl_kvlist *metadata;
    char *values[2][1] = {{"a"}, {"b"}};
    uint64_t flags[2];
    int index;

    flags[0] = flags_a;
    flags[1] = flags_b;
    gauge = cmt_gauge_create(ctx, "", "", "relay", "relay", 1, (char *[]) {"site"});
    TEST_ASSERT(gauge != NULL);
    for (index = 0; index < 2; index++) {
        TEST_ASSERT(cmt_gauge_set(gauge, 100, index + 1, 1, values[index]) == 0);
        sample = cmt_map_metric_get(&gauge->opts, gauge->map, 1, values[index], CMT_FALSE);
        TEST_ASSERT(sample != NULL);
        sample->otlp_metadata = cfl_kvlist_create();
        TEST_ASSERT(sample->otlp_metadata != NULL);
        TEST_ASSERT(cfl_kvlist_insert_uint64(sample->otlp_metadata, "flags", flags[index]) == 0);
    }
    if (family_metadata) {
        gauge->map->otlp_metadata = cfl_kvlist_create();
        metadata = cfl_kvlist_create();
        TEST_ASSERT(gauge->map->otlp_metadata != NULL && metadata != NULL);
        TEST_ASSERT(cfl_kvlist_insert_string(metadata, "owner", "relay") == 0);
        TEST_ASSERT(cfl_kvlist_insert_kvlist(gauge->map->otlp_metadata, "metadata", metadata) == 0);
    }
    return gauge;
}

static struct cmt *relay_round_trip(struct cmt *ctx, char **buffer)
{
    struct cmt *decoded = NULL;
    size_t size;
    size_t offset = 0;

    TEST_ASSERT(cmt_encode_msgpack_create(ctx, buffer, &size) == 0);
    TEST_ASSERT(cmt_decode_msgpack_create(&decoded, *buffer, size, &offset) == 0);
    TEST_CHECK(offset == size);
    return decoded;
}

static int relay_otlp_flags(struct cmt *ctx, char *site, uint32_t *flags)
{
    cfl_sds_t wire;
    size_t index;
    int found = CMT_FALSE;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *request;
    Opentelemetry__Proto__Metrics__V1__Metric *metric;
    Opentelemetry__Proto__Metrics__V1__NumberDataPoint *point;

    wire = cmt_encode_opentelemetry_create(ctx);
    TEST_ASSERT(wire != NULL);
    request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
        NULL, cfl_sds_len(wire), (const uint8_t *) wire);
    TEST_ASSERT(request != NULL);
    metric = find_otlp_metric_by_name(request, "relay");
    TEST_ASSERT(metric != NULL && metric->gauge != NULL);
    for (index = 0; index < metric->gauge->n_data_points; index++) {
        point = metric->gauge->data_points[index];
        if (point->n_attributes == 1 &&
            strcmp(point->attributes[0]->value->string_value, site) == 0) {
            *flags = point->flags;
            found = CMT_TRUE;
        }
    }
    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(request, NULL);
    cmt_encode_opentelemetry_destroy(wire);
    return found;
}

/* A released relay replaces series "a" with "c" without updating the sidecar.
 * Metadata recorded for "a" must not be attached to another series. */
static void test_otlp_restore_binds_points_by_identity(void)
{
    struct cmt *ctx;
    struct cmt *decoded;
    struct cmt_gauge *gauge;
    struct cfl_kvlist *internal;
    struct cfl_kvlist *external;
    char *buffer;
    uint32_t flags;

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    gauge = relay_gauge(ctx, 1, 0, CMT_FALSE);
    internal = relay_snapshot(ctx, CMT_TRUE);
    external = relay_snapshot(ctx, CMT_FALSE);
    TEST_ASSERT(internal != NULL && external != NULL);

    relay_install(ctx, gauge->map, internal, external);
    cmt_map_metric_destroy(cmt_map_metric_get(&gauge->opts, gauge->map, 1,
                                              (char *[]) {"a"}, CMT_FALSE));
    TEST_ASSERT(cmt_gauge_set(gauge, 100, 3, 1, (char *[]) {"c"}) == 0);

    decoded = relay_round_trip(ctx, &buffer);
    TEST_CHECK(relay_otlp_flags(decoded, "b", &flags) && flags == 0);
    TEST_CHECK(relay_otlp_flags(decoded, "c", &flags) && flags == 0);
    cmt_decode_msgpack_destroy(decoded);
    cmt_encode_msgpack_destroy(buffer);
    cmt_destroy(ctx);
}

/* A released relay records a new observation for "b" without updating the
 * sidecar. Metadata of the previous observation must not be restored. */
static void test_otlp_restore_drops_stale_observation(void)
{
    struct cmt *ctx;
    struct cmt *decoded;
    struct cmt_gauge *gauge;
    struct cfl_kvlist *internal;
    struct cfl_kvlist *external;
    char *buffer;
    uint32_t flags;

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    gauge = relay_gauge(ctx, 0, 1, CMT_FALSE);
    internal = relay_snapshot(ctx, CMT_TRUE);
    external = relay_snapshot(ctx, CMT_FALSE);
    TEST_ASSERT(internal != NULL && external != NULL);

    relay_install(ctx, gauge->map, internal, external);
    TEST_ASSERT(cmt_gauge_set(gauge, 200, 9, 1, (char *[]) {"b"}) == 0);

    decoded = relay_round_trip(ctx, &buffer);
    TEST_CHECK(relay_otlp_flags(decoded, "a", &flags) && flags == 0);
    TEST_CHECK(relay_otlp_flags(decoded, "b", &flags) && flags == 0);
    cmt_decode_msgpack_destroy(decoded);
    cmt_encode_msgpack_destroy(buffer);
    cmt_destroy(ctx);
}

/* A relay that reverses a large family must not make restoration scan the
 * identifiers once per point, and every point keeps its own metadata. */
static void test_otlp_restore_binds_reordered_points(void)
{
    struct cmt *ctx;
    struct cmt *decoded;
    struct cmt_gauge *gauge;
    struct cmt_metric *sample;
    struct cfl_kvlist *internal;
    struct cfl_kvlist *external;
    struct cfl_variant *flags;
    struct cfl_list reversed;
    struct cfl_list *head;
    struct cfl_list *tmp;
    struct cmt_map_label *label;
    char value[16];
    char *values[1] = {value};
    char *buffer;
    int index;
    int bound = 0;
    const int count = 2000;

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    gauge = cmt_gauge_create(ctx, "", "", "relay", "relay", 1, (char *[]) {"site"});
    TEST_ASSERT(gauge != NULL);
    for (index = 0; index < count; index++) {
        snprintf(value, sizeof(value), "%d", index);
        TEST_ASSERT(cmt_gauge_set(gauge, 100, index, 1, values) == 0);
        sample = cmt_map_metric_get(&gauge->opts, gauge->map, 1, values, CMT_FALSE);
        TEST_ASSERT(sample != NULL);
        sample->otlp_metadata = cfl_kvlist_create();
        TEST_ASSERT(sample->otlp_metadata != NULL);
        TEST_ASSERT(cfl_kvlist_insert_uint64(sample->otlp_metadata, "flags", index) == 0);
    }
    internal = relay_snapshot(ctx, CMT_TRUE);
    external = relay_snapshot(ctx, CMT_FALSE);
    TEST_ASSERT(internal != NULL && external != NULL);
    relay_install(ctx, gauge->map, internal, external);

    cfl_list_init(&reversed);
    cfl_list_foreach_safe(head, tmp, &gauge->map->metrics) {
        cfl_list_del(head);
        cfl_list_prepend(head, &reversed);
    }
    cfl_list_foreach_safe(head, tmp, &reversed) {
        cfl_list_del(head);
        cfl_list_add(head, &gauge->map->metrics);
    }

    decoded = relay_round_trip(ctx, &buffer);
    gauge = cfl_list_entry_first(&decoded->gauges, struct cmt_gauge, _head);
    cfl_list_foreach(head, &gauge->map->metrics) {
        sample = cfl_list_entry(head, struct cmt_metric, _head);
        label = cfl_list_entry_first(&sample->labels, struct cmt_map_label, _head);
        flags = cfl_kvlist_fetch(sample->otlp_metadata, "flags");
        if (flags != NULL &&
            (uint64_t) (flags->type == CFL_VARIANT_UINT ? flags->data.as_uint64 :
                        (uint64_t) flags->data.as_int64) == strtoull(label->name, NULL, 10)) {
            bound++;
        }
    }
    TEST_CHECK(bound == count);
    cmt_decode_msgpack_destroy(decoded);
    cmt_encode_msgpack_destroy(buffer);
    cmt_destroy(ctx);
}

/* The series hash concatenates label values without boundaries, so these
 * two series share it. A released relay drops the first: its metadata must
 * not move to the survivor. */
static void test_otlp_restore_binds_points_by_label_values(void)
{
    struct cmt *ctx;
    struct cmt *decoded;
    struct cmt_gauge *gauge;
    struct cmt_metric *first;
    struct cmt_metric *second;
    struct cfl_kvlist *internal;
    struct cfl_kvlist *external;
    struct cfl_variant *flags;
    char *buffer;
    char *a[] = {"ab", "c"};
    char *b[] = {"a", "bc"};

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    gauge = cmt_gauge_create(ctx, "", "", "relay", "relay", 2, (char *[]) {"x", "y"});
    TEST_ASSERT(gauge != NULL);
    TEST_ASSERT(cmt_gauge_set(gauge, 100, 1, 2, a) == 0);
    TEST_ASSERT(cmt_gauge_set(gauge, 100, 2, 2, b) == 0);
    first = cmt_map_metric_get(&gauge->opts, gauge->map, 2, a, CMT_FALSE);
    second = cmt_map_metric_get(&gauge->opts, gauge->map, 2, b, CMT_FALSE);
    TEST_ASSERT(first != NULL && second != NULL && first != second);
    TEST_ASSERT(first->hash == second->hash);
    first->otlp_metadata = cfl_kvlist_create();
    second->otlp_metadata = cfl_kvlist_create();
    TEST_ASSERT(first->otlp_metadata != NULL && second->otlp_metadata != NULL);
    TEST_ASSERT(cfl_kvlist_insert_uint64(first->otlp_metadata, "flags", 1) == 0);
    TEST_ASSERT(cfl_kvlist_insert_uint64(second->otlp_metadata, "flags", 0) == 0);

    internal = relay_snapshot(ctx, CMT_TRUE);
    external = relay_snapshot(ctx, CMT_FALSE);
    TEST_ASSERT(internal != NULL && external != NULL);
    relay_install(ctx, gauge->map, internal, external);
    cmt_map_metric_destroy(first);

    decoded = relay_round_trip(ctx, &buffer);
    gauge = cfl_list_entry_first(&decoded->gauges, struct cmt_gauge, _head);
    TEST_ASSERT(cfl_list_size(&gauge->map->metrics) == 1);
    second = cfl_list_entry_first(&gauge->map->metrics, struct cmt_metric, _head);
    flags = cfl_kvlist_fetch(second->otlp_metadata, "flags");
    TEST_ASSERT(flags != NULL);
    TEST_CHECK((flags->type == CFL_VARIANT_UINT && flags->data.as_uint64 == 0) ||
               (flags->type == CFL_VARIANT_INT && flags->data.as_int64 == 0));
    cmt_decode_msgpack_destroy(decoded);
    cmt_encode_msgpack_destroy(buffer);
    cmt_destroy(ctx);
}

/* One window of series "a" at time 100, as an OTLP point with its own
 * start time. */
static struct cmt *relay_window(uint64_t start, uint64_t flags, double value)
{
    struct cmt *ctx;
    struct cmt_gauge *gauge;
    struct cmt_metric *sample;

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    gauge = cmt_gauge_create(ctx, "", "", "relay", "relay", 1, (char *[]) {"site"});
    TEST_ASSERT(gauge != NULL);
    TEST_ASSERT(cmt_gauge_set(gauge, 100, value, 1, (char *[]) {"a"}) == 0);
    sample = cmt_map_metric_get(&gauge->opts, gauge->map, 1, (char *[]) {"a"}, CMT_FALSE);
    TEST_ASSERT(sample != NULL);
    cmt_metric_set_start_timestamp(sample, start);
    sample->otlp_metadata = cfl_kvlist_create();
    TEST_ASSERT(sample->otlp_metadata != NULL);
    TEST_ASSERT(cfl_kvlist_insert_uint64(sample->otlp_metadata, "flags", flags) == 0);
    return ctx;
}

/* Series "a" with point metadata nested beyond the decoder's depth limit,
 * relayed by a released reader, optionally after changing its value at the
 * same time. */
static struct cmt *relay_unreadable(int change_value, char **buffer)
{
    struct cmt *ctx;
    struct cmt_gauge *gauge;
    struct cmt_metric *sample;
    struct cfl_kvlist *inner;
    struct cfl_kvlist *outer;
    struct cfl_kvlist *internal;
    struct cfl_kvlist *external;
    struct cmt *decoded;
    int depth;

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    gauge = relay_gauge(ctx, 1, 0, CMT_FALSE);
    sample = cmt_map_metric_get(&gauge->opts, gauge->map, 1, (char *[]) {"a"}, CMT_FALSE);
    TEST_ASSERT(sample != NULL);
    inner = cfl_kvlist_create();
    TEST_ASSERT(inner != NULL);
    TEST_ASSERT(cfl_kvlist_insert_string(inner, "leaf", "v") == 0);
    for (depth = 0; depth < 40; depth++) {
        outer = cfl_kvlist_create();
        TEST_ASSERT(outer != NULL);
        TEST_ASSERT(cfl_kvlist_insert_kvlist(outer, "nested", inner) == 0);
        inner = outer;
    }
    TEST_ASSERT(cfl_kvlist_insert_kvlist(sample->otlp_metadata, "nested", inner) == 0);

    internal = relay_snapshot(ctx, CMT_TRUE);
    external = relay_snapshot(ctx, CMT_FALSE);
    TEST_ASSERT(internal != NULL && external != NULL);
    relay_install(ctx, gauge->map, internal, external);
    if (change_value) {
        TEST_ASSERT(cmt_gauge_set(gauge, 100, 99, 1, (char *[]) {"a"}) == 0);
    }
    decoded = relay_round_trip(ctx, buffer);
    cmt_destroy(ctx);
    return decoded;
}

enum shared_key_sidecar {
    SHARED_KEY_CURRENT,       /* restored */
    SHARED_KEY_V230,          /* no identifiers, point count changed: skipped */
    SHARED_KEY_NEW_FAMILY     /* relay added a family: rejected */
};

/* A released relay adds a series whose labels share the series hash of a
 * recorded point, at the same time. That point's legacy entry, its only
 * readable metadata, can belong to either: neither may take it, whether the
 * native sidecar is restored, skipped or rejected. */
static void check_shared_legacy_key(enum shared_key_sidecar sidecar)
{
    struct cmt *ctx;
    struct cmt *decoded;
    struct cmt_gauge *gauge;
    struct cmt_gauge *added;
    struct cmt_metric *sample;
    struct cfl_kvlist *inner;
    struct cfl_kvlist *outer;
    struct cfl_kvlist *internal;
    struct cfl_kvlist *external;
    cfl_sds_t wire;
    char *buffer;
    char *a[] = {"ab", "c"};
    char *b[] = {"a", "bc"};
    size_t index;
    int depth;
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *request;
    Opentelemetry__Proto__Metrics__V1__Metric *metric;

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    gauge = cmt_gauge_create(ctx, "", "", "relay", "relay", 2, (char *[]) {"x", "y"});
    TEST_ASSERT(gauge != NULL);
    TEST_ASSERT(cmt_gauge_set(gauge, 100, 1, 2, a) == 0);
    sample = cmt_map_metric_get(&gauge->opts, gauge->map, 2, a, CMT_FALSE);
    TEST_ASSERT(sample != NULL);
    sample->otlp_metadata = cfl_kvlist_create();
    TEST_ASSERT(sample->otlp_metadata != NULL);
    TEST_ASSERT(cfl_kvlist_insert_uint64(sample->otlp_metadata, "flags", 1) == 0);
    inner = cfl_kvlist_create();
    TEST_ASSERT(inner != NULL);
    TEST_ASSERT(cfl_kvlist_insert_string(inner, "leaf", "v") == 0);
    for (depth = 0; depth < 40; depth++) {
        outer = cfl_kvlist_create();
        TEST_ASSERT(outer != NULL);
        TEST_ASSERT(cfl_kvlist_insert_kvlist(outer, "nested", inner) == 0);
        inner = outer;
    }
    TEST_ASSERT(cfl_kvlist_insert_kvlist(sample->otlp_metadata, "nested", inner) == 0);

    internal = relay_snapshot(ctx, CMT_TRUE);
    external = relay_snapshot(ctx, CMT_FALSE);
    TEST_ASSERT(internal != NULL && external != NULL);
    if (sidecar == SHARED_KEY_V230) {
        relay_strip_point_ids(internal);
    }
    relay_install(ctx, gauge->map, internal, external);
    TEST_ASSERT(cmt_gauge_set(gauge, 100, 2, 2, b) == 0);
    TEST_ASSERT(cmt_map_metric_get(&gauge->opts, gauge->map, 2, b, CMT_FALSE)->hash ==
                sample->hash);
    if (sidecar == SHARED_KEY_NEW_FAMILY) {
        added = cmt_gauge_create(ctx, "", "", "added", "added", 0, NULL);
        TEST_ASSERT(added != NULL);
        TEST_ASSERT(cmt_gauge_set(added, 100, 3, 0, NULL) == 0);
    }

    decoded = relay_round_trip(ctx, &buffer);
    wire = cmt_encode_opentelemetry_create(decoded);
    TEST_ASSERT(wire != NULL);
    request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
        NULL, cfl_sds_len(wire), (const uint8_t *) wire);
    TEST_ASSERT(request != NULL);
    metric = find_otlp_metric_by_name(request, "relay");
    TEST_ASSERT(metric != NULL && metric->gauge->n_data_points == 2);
    for (index = 0; index < metric->gauge->n_data_points; index++) {
        TEST_CHECK_(metric->gauge->data_points[index]->flags == 0,
                    "sidecar %d: point %g takes no shared legacy flags", sidecar,
                    metric->gauge->data_points[index]->as_double);
    }
    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(request, NULL);
    cmt_encode_opentelemetry_destroy(wire);
    cmt_decode_msgpack_destroy(decoded);
    cmt_encode_msgpack_destroy(buffer);
    cmt_destroy(ctx);
}

static void test_otlp_restore_drops_shared_legacy_key(void)
{
    check_shared_legacy_key(SHARED_KEY_CURRENT);
    check_shared_legacy_key(SHARED_KEY_V230);
    check_shared_legacy_key(SHARED_KEY_NEW_FAMILY);
}

/* Native point metadata that cannot be read back leaves the point its
 * legacy entry, but only while its identity still matches: a changed value
 * must not take the flags recorded for the old one. */
static void test_otlp_restore_keeps_legacy_when_native_unreadable(void)
{
    struct cmt *decoded;
    char *buffer;
    uint32_t flags = 0;

    decoded = relay_unreadable(CMT_FALSE, &buffer);
    TEST_CHECK(relay_otlp_flags(decoded, "a", &flags) && flags == 1);
    cmt_decode_msgpack_destroy(decoded);
    cmt_encode_msgpack_destroy(buffer);

    decoded = relay_unreadable(CMT_TRUE, &buffer);
    TEST_CHECK(relay_otlp_flags(decoded, "a", &flags) && flags == 0);
    cmt_decode_msgpack_destroy(decoded);
    cmt_encode_msgpack_destroy(buffer);
}

/* A released relay changes the value of series "b" without changing its
 * time. The metadata recorded for the old value must not describe the new
 * one, from the sidecar or from the legacy tree. */
static void test_otlp_restore_drops_changed_value(void)
{
    struct cmt *ctx;
    struct cmt *decoded;
    struct cmt_gauge *gauge;
    struct cfl_kvlist *internal;
    struct cfl_kvlist *external;
    char *buffer;
    uint32_t flags;

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    gauge = relay_gauge(ctx, 1, 1, CMT_FALSE);
    internal = relay_snapshot(ctx, CMT_TRUE);
    external = relay_snapshot(ctx, CMT_FALSE);
    TEST_ASSERT(internal != NULL && external != NULL);

    relay_install(ctx, gauge->map, internal, external);
    TEST_ASSERT(cmt_gauge_set(gauge, 100, 42, 1, (char *[]) {"b"}) == 0);

    decoded = relay_round_trip(ctx, &buffer);
    TEST_CHECK(relay_otlp_flags(decoded, "a", &flags) && flags == 1);
    TEST_CHECK(relay_otlp_flags(decoded, "b", &flags) && flags == 0);
    cmt_decode_msgpack_destroy(decoded);
    cmt_encode_msgpack_destroy(buffer);
    cmt_destroy(ctx);
}

/* Two windows of one series differ only by start time. A released relay
 * drops the first: its metadata must not move to the survivor. */
static void test_otlp_restore_binds_points_by_start_time(void)
{
    struct cmt *ctx;
    struct cmt *window;
    struct cmt *decoded;
    struct cmt_gauge *gauge;
    struct cmt_metric *first;
    struct cfl_kvlist *internal;
    struct cfl_kvlist *external;
    char *buffer;
    uint32_t flags;

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    window = relay_window(10, 1, 1.0);
    TEST_ASSERT(cmt_cat(ctx, window) == 0);
    cmt_destroy(window);
    window = relay_window(20, 0, 2.0);
    TEST_ASSERT(cmt_cat(ctx, window) == 0);
    cmt_destroy(window);

    gauge = cfl_list_entry_first(&ctx->gauges, struct cmt_gauge, _head);
    TEST_ASSERT(cfl_list_size(&gauge->map->metrics) == 2);
    internal = relay_snapshot(ctx, CMT_TRUE);
    external = relay_snapshot(ctx, CMT_FALSE);
    TEST_ASSERT(internal != NULL && external != NULL);

    relay_install(ctx, gauge->map, internal, external);
    first = cfl_list_entry_first(&gauge->map->metrics, struct cmt_metric, _head);
    TEST_ASSERT(cmt_metric_get_start_timestamp(first) == 10);
    cmt_map_metric_destroy(first);

    decoded = relay_round_trip(ctx, &buffer);
    TEST_CHECK(relay_otlp_flags(decoded, "a", &flags) && flags == 0);
    cmt_decode_msgpack_destroy(decoded);
    cmt_encode_msgpack_destroy(buffer);
    cmt_destroy(ctx);
}

/* A v2.3.0 sidecar binds by position. When a released relay removed a series,
 * its points are not restored, and the legacy tree must still provide what
 * released readers provide, even though family metadata was restored. */
static void test_otlp_restore_keeps_unbound_legacy_points(void)
{
    struct cmt *ctx;
    struct cmt *decoded;
    struct cmt_gauge *gauge;
    struct cmt_gauge *result;
    struct cfl_kvlist *internal;
    struct cfl_kvlist *external;
    char *buffer;
    uint32_t flags;

    ctx = cmt_create();
    TEST_ASSERT(ctx != NULL);
    gauge = relay_gauge(ctx, 0, 1, CMT_TRUE);
    internal = relay_snapshot(ctx, CMT_TRUE);
    external = relay_snapshot(ctx, CMT_FALSE);
    TEST_ASSERT(internal != NULL && external != NULL);
    relay_strip_point_ids(internal);

    relay_install(ctx, gauge->map, internal, external);
    cmt_map_metric_destroy(cmt_map_metric_get(&gauge->opts, gauge->map, 1,
                                              (char *[]) {"a"}, CMT_FALSE));

    decoded = relay_round_trip(ctx, &buffer);
    result = cfl_list_entry_first(&decoded->gauges, struct cmt_gauge, _head);
    TEST_CHECK(result->map->otlp_metadata != NULL);
    TEST_CHECK(relay_otlp_flags(decoded, "b", &flags) && flags == 1);
    cmt_decode_msgpack_destroy(decoded);
    cmt_encode_msgpack_destroy(buffer);
    cmt_destroy(ctx);
}

static void test_resource_expansion_budget(void)
{
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest request;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics group;
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics scope;
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *groups[] = {&group, &group};
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *scopes[] = {&scope, &scope};
    Opentelemetry__Proto__Resource__V1__Resource resource;
    Opentelemetry__Proto__Common__V1__AnyValue value;
    Opentelemetry__Proto__Common__V1__KeyValue attribute;
    Opentelemetry__Proto__Common__V1__KeyValue *attributes[] = {&attribute};
    struct cmt_decode_opentelemetry_options options = CMT_DECODE_OPENTELEMETRY_OPTIONS_INIT;
    struct cfl_list contexts;
    size_t url_size = 1024 * 1024;
    size_t size;
    size_t offset;
    char *url;
    char *buffer;
    int result;
    int extra;

    opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__init(&request);
    opentelemetry__proto__metrics__v1__resource_metrics__init(&group);
    opentelemetry__proto__metrics__v1__scope_metrics__init(&scope);
    request.resource_metrics = groups;
    request.n_resource_metrics = 2;
    group.scope_metrics = scopes;
    group.n_scope_metrics = 2;
    opentelemetry__proto__resource__v1__resource__init(&resource);
    opentelemetry__proto__common__v1__key_value__init(&attribute);
    opentelemetry__proto__common__v1__any_value__init(&value);
    value.value_case = OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_STRING_VALUE;
    value.string_value = "v";
    attribute.key = "k";
    attribute.value = &value;
    resource.attributes = attributes;
    resource.n_attributes = 1;
    group.resource = &resource;
    url_size -= protobuf_c_message_get_packed_size(&resource.base);
    url = malloc(url_size + 1);
    TEST_ASSERT(url != NULL);
    memset(url, 'x', url_size);
    url[url_size] = '\0';
    group.schema_url = url;

    /* Both groups fit exactly. Growing each attribute by one byte exceeds the sum. */
    for (extra = 0; extra <= 1; extra++) {
        value.string_value = extra == 0 ? "v" : "vv";
        size = protobuf_c_message_get_packed_size(&request.base);
        buffer = malloc(size);
        if (!TEST_CHECK(buffer != NULL)) {
            free(url);
            return;
        }
        protobuf_c_message_pack(&request.base, (unsigned char *) buffer);
        offset = 0;
        result = cmt_decode_opentelemetry_create(&contexts, buffer, size, &offset);
        if (extra == 0) {
            TEST_CHECK(result == CMT_DECODE_OPENTELEMETRY_SUCCESS);
            TEST_CHECK(cfl_list_size(&contexts) == 4);
        }
        else {
            TEST_CHECK(result == CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR);
            TEST_CHECK(cfl_list_is_empty(&contexts));
        }
        cmt_decode_opentelemetry_destroy(&contexts);
        TEST_CHECK(cmt_decode_opentelemetry_set_resource_budget(&options, 0) ==
                   CMT_DECODE_OPENTELEMETRY_SUCCESS);
        offset = 0;
        result = cmt_decode_opentelemetry_create_with_options(&contexts, buffer, size, &offset, &options);
        TEST_CHECK(result == CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR);
        TEST_CHECK(cfl_list_is_empty(&contexts));
        cmt_decode_opentelemetry_destroy(&contexts);

        TEST_CHECK(cmt_decode_opentelemetry_set_resource_budget(
                       &options, CMT_DECODE_OPENTELEMETRY_DEFAULT_RESOURCE_BUDGET + 2) ==
                   CMT_DECODE_OPENTELEMETRY_SUCCESS);
        offset = 0;
        result = cmt_decode_opentelemetry_create_with_options(&contexts, buffer, size, &offset, &options);
        TEST_CHECK(result == CMT_DECODE_OPENTELEMETRY_SUCCESS);
        TEST_CHECK(cfl_list_size(&contexts) == 4);
        cmt_decode_opentelemetry_destroy(&contexts);
        free(buffer);
    }
    free(url);
}

TEST_LIST = {
    {"resource_expansion_budget", test_resource_expansion_budget},
    {"otlp_restore_binds_points_by_identity", test_otlp_restore_binds_points_by_identity},
    {"otlp_restore_drops_stale_observation", test_otlp_restore_drops_stale_observation},
    {"otlp_restore_drops_changed_value", test_otlp_restore_drops_changed_value},
    {"otlp_restore_keeps_legacy_when_native_unreadable", test_otlp_restore_keeps_legacy_when_native_unreadable},
    {"otlp_restore_drops_shared_legacy_key", test_otlp_restore_drops_shared_legacy_key},
    {"otlp_restore_binds_points_by_start_time", test_otlp_restore_binds_points_by_start_time},
    {"otlp_restore_binds_points_by_label_values", test_otlp_restore_binds_points_by_label_values},
    {"otlp_restore_binds_reordered_points", test_otlp_restore_binds_reordered_points},
    {"otlp_restore_keeps_unbound_legacy_points", test_otlp_restore_keeps_unbound_legacy_points},
    {"otlp_nested_empty_attributes_keep_point", test_otlp_nested_empty_attributes_keep_point},
    {"otlp_restore_preserves_legacy_only_family", test_otlp_restore_preserves_legacy_only_family},
    {"otlp_unrepresentable_attribute_keeps_point", test_otlp_unrepresentable_attribute_keeps_point},
    {"otlp_metadata_legacy_external_tree", test_otlp_metadata_legacy_external_tree},
    {"otlp_metadata_deep_nesting", test_otlp_metadata_deep_nesting},
    {"repeated_unlabeled_points_last_wins", test_opentelemetry_repeated_unlabeled_points_last_wins},
    {"otlp_unsigned_attribute_signed_range", test_otlp_unsigned_attribute_preserves_signed_range},
    {"opentelemetry_api_full_roundtrip_with_msgpack", test_opentelemetry_api_full_roundtrip_with_msgpack},
    {"opentelemetry_encode_multi_resource_scope_containers", test_opentelemetry_encode_multi_resource_scope_containers},
    {"opentelemetry_encode_scope_attributes_cleanup", test_opentelemetry_encode_scope_attributes_cleanup},
    {"opentelemetry_encode_metadata_without_attributes", test_opentelemetry_encode_metadata_without_attributes},
    {"opentelemetry_exponential_histogram",           test_opentelemetry_exponential_histogram},
    {"opentelemetry_gauge_int_and_unit_decode",       test_opentelemetry_gauge_int_and_unit_decode},
    {"opentelemetry_sum_non_monotonic_int_roundtrip", test_opentelemetry_sum_non_monotonic_int_roundtrip},
    {"opentelemetry_large_int_roundtrip_with_msgpack", test_opentelemetry_large_int_roundtrip_with_msgpack},
    {"opentelemetry_histogram_null_label_no_crash",   test_opentelemetry_histogram_null_label_no_crash},
    {"opentelemetry_missing_attribute_key_rejected",   test_opentelemetry_missing_attribute_key_rejected},
    {"opentelemetry_missing_attribute_value_no_crash", test_opentelemetry_missing_attribute_value_no_crash},
    {"opentelemetry_zero_length_bytes_attribute",      test_opentelemetry_zero_length_bytes_attribute},
    {"opentelemetry_many_attributes",                  test_opentelemetry_many_attributes},
    {"opentelemetry_data_point_many_attributes",       test_opentelemetry_data_point_many_attributes},
    {"opentelemetry_data_point_label_layout",          test_opentelemetry_data_point_label_layout},
    {"opentelemetry_data_point_attribute_scaling",     test_opentelemetry_data_point_attribute_scaling},
    {"opentelemetry_data_point_absent_label_limit",    test_opentelemetry_data_point_absent_label_limit},
    {"opentelemetry_data_point_new_key_per_point",     test_opentelemetry_data_point_new_key_per_point},
    {"opentelemetry_missing_metric_name_rejected",     test_opentelemetry_missing_metric_name_rejected},
    {"opentelemetry_missing_metric_data_rejected",     test_opentelemetry_missing_metric_data_rejected},
    {"opentelemetry_omitted_null_key_label_encoded",   test_opentelemetry_omitted_null_key_label_encoded},
    {"opentelemetry_data_point_batches",               test_opentelemetry_data_point_batches},
    {"opentelemetry_batches_empty_context",            test_opentelemetry_batches_empty_context},
    {"opentelemetry_batches_all_metric_types",         test_opentelemetry_batches_all_metric_types},
    {"opentelemetry_histogram_layout_mismatch",        test_opentelemetry_histogram_layout_mismatch},
    {"opentelemetry_summary_layout_mismatch",          test_opentelemetry_summary_layout_mismatch},
    { 0 }
};
