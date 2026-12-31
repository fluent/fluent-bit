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
#include <cmetrics/cmt_counter.h>
#include <cmetrics/cmt_gauge.h>
#include <cmetrics/cmt_histogram.h>
#include <cmetrics/cmt_map.h>
#include <cmetrics/cmt_metric.h>
#include <cmetrics/cmt_encode_prometheus.h>
#include <cmetrics/cmt_encode_prometheus_remote_write.h>
#include <cmetrics/cmt_decode_prometheus_remote_write.h>
#include <cmetrics/cmt_decode_statsd.h>
#include <cmetrics/cmt_cat.h>
#include <cfl/cfl_time.h>

#include <inttypes.h>

#include "cmt_tests.h"

static cfl_sds_t generate_remote_write_payload(char *extra_label_name,
                                               char *extra_label_value)
{
    Prometheus__WriteRequest request;
    Prometheus__TimeSeries time_series;
    Prometheus__Label name_label;
    Prometheus__Label extra_label;
    Prometheus__Sample sample;
    Prometheus__TimeSeries *time_series_list[1];
    Prometheus__Label *label_list[2];
    Prometheus__Sample *sample_list[1];
    size_t payload_size;
    unsigned char *packed_payload;
    cfl_sds_t payload;

    prometheus__write_request__init(&request);
    prometheus__time_series__init(&time_series);
    prometheus__label__init(&name_label);
    prometheus__label__init(&extra_label);
    prometheus__sample__init(&sample);

    name_label.name = "__name__";
    name_label.value = "rw_metric";
    extra_label.name = extra_label_name;
    extra_label.value = extra_label_value;

    label_list[0] = &name_label;
    label_list[1] = &extra_label;
    time_series.n_labels = 2;
    time_series.labels = label_list;

    sample.value = 1.0;
    sample.timestamp = 123;
    sample_list[0] = &sample;
    time_series.n_samples = 1;
    time_series.samples = sample_list;

    time_series_list[0] = &time_series;
    request.n_timeseries = 1;
    request.timeseries = time_series_list;

    payload_size = prometheus__write_request__get_packed_size(&request);
    packed_payload = calloc(1, payload_size);
    if (packed_payload == NULL) {
        return NULL;
    }

    prometheus__write_request__pack(&request, packed_payload);
    payload = cfl_sds_create_len((char *) packed_payload, payload_size);
    free(packed_payload);

    return payload;
}

static cfl_sds_t generate_remote_write_out_of_order_metadata_payload()
{
    Prometheus__WriteRequest request;
    Prometheus__MetricMetadata metadata;
    Prometheus__MetricMetadata duplicate;
    Prometheus__TimeSeries gauge_series;
    Prometheus__TimeSeries counter_series;
    Prometheus__Label gauge_name_label;
    Prometheus__Label counter_name_label;
    Prometheus__Sample gauge_sample;
    Prometheus__Sample counter_sample;
    Prometheus__MetricMetadata *metadata_list[2];
    Prometheus__TimeSeries *time_series_list[2];
    Prometheus__Label *gauge_label_list[1];
    Prometheus__Label *counter_label_list[1];
    Prometheus__Sample *gauge_sample_list[1];
    Prometheus__Sample *counter_sample_list[1];
    size_t payload_size;
    unsigned char *packed_payload;
    cfl_sds_t payload;

    prometheus__write_request__init(&request);
    prometheus__metric_metadata__init(&metadata);
    prometheus__time_series__init(&gauge_series);
    prometheus__time_series__init(&counter_series);
    prometheus__label__init(&gauge_name_label);
    prometheus__label__init(&counter_name_label);
    prometheus__sample__init(&gauge_sample);
    prometheus__sample__init(&counter_sample);

    metadata.type = PROMETHEUS__METRIC_METADATA__METRIC_TYPE__COUNTER;
    metadata.metric_family_name = "rw_counter";
    metadata.help = "remote write counter";
    metadata_list[0] = &metadata;
    /* Duplicate names retain the first metadata entry in wire order. */
    duplicate = metadata;
    duplicate.type = PROMETHEUS__METRIC_METADATA__METRIC_TYPE__GAUGE;
    metadata_list[1] = &duplicate;
    request.n_metadata = 2;
    request.metadata = metadata_list;

    gauge_name_label.name = "__name__";
    gauge_name_label.value = "rw_gauge";
    gauge_label_list[0] = &gauge_name_label;
    gauge_series.n_labels = 1;
    gauge_series.labels = gauge_label_list;
    gauge_sample.value = 1.0;
    gauge_sample.timestamp = 123;
    gauge_sample_list[0] = &gauge_sample;
    gauge_series.n_samples = 1;
    gauge_series.samples = gauge_sample_list;

    counter_name_label.name = "__name__";
    counter_name_label.value = "rw_counter";
    counter_label_list[0] = &counter_name_label;
    counter_series.n_labels = 1;
    counter_series.labels = counter_label_list;
    counter_sample.value = 2.0;
    counter_sample.timestamp = 124;
    counter_sample_list[0] = &counter_sample;
    counter_series.n_samples = 1;
    counter_series.samples = counter_sample_list;

    time_series_list[0] = &gauge_series;
    time_series_list[1] = &counter_series;
    request.n_timeseries = 2;
    request.timeseries = time_series_list;

    payload_size = prometheus__write_request__get_packed_size(&request);
    packed_payload = calloc(1, payload_size);
    if (packed_payload == NULL) {
        return NULL;
    }

    prometheus__write_request__pack(&request, packed_payload);
    payload = cfl_sds_create_len((char *) packed_payload, payload_size);
    free(packed_payload);

    return payload;
}

static cfl_sds_t generate_remote_write_sparse_metadata_histogram_payload()
{
    Prometheus__WriteRequest request;
    Prometheus__MetricMetadata metadata;
    Prometheus__TimeSeries gauge_series;
    Prometheus__TimeSeries histogram_series;
    Prometheus__Label gauge_name_label;
    Prometheus__Label histogram_name_label;
    Prometheus__Sample sample;
    Prometheus__Histogram histogram;
    Prometheus__BucketSpan span;
    Prometheus__MetricMetadata *metadata_list[1];
    Prometheus__TimeSeries *time_series_list[2];
    Prometheus__Label *gauge_label_list[1];
    Prometheus__Label *histogram_label_list[1];
    Prometheus__Sample *sample_list[1];
    Prometheus__Histogram *histogram_list[1];
    Prometheus__BucketSpan *span_list[1];
    double positive_counts[3] = {1.0, 2.0, 3.0};
    size_t payload_size;
    unsigned char *packed_payload;
    cfl_sds_t payload;

    prometheus__write_request__init(&request);
    prometheus__metric_metadata__init(&metadata);
    prometheus__time_series__init(&gauge_series);
    prometheus__time_series__init(&histogram_series);
    prometheus__label__init(&gauge_name_label);
    prometheus__label__init(&histogram_name_label);
    prometheus__sample__init(&sample);
    prometheus__histogram__init(&histogram);
    prometheus__bucket_span__init(&span);

    metadata.type = PROMETHEUS__METRIC_METADATA__METRIC_TYPE__GAUGE;
    metadata.metric_family_name = "rw_gauge";
    metadata.help = "remote write gauge";
    metadata_list[0] = &metadata;
    request.n_metadata = 1;
    request.metadata = metadata_list;

    gauge_name_label.name = "__name__";
    gauge_name_label.value = "rw_gauge";
    gauge_label_list[0] = &gauge_name_label;
    gauge_series.n_labels = 1;
    gauge_series.labels = gauge_label_list;

    sample.value = 1.0;
    sample.timestamp = 123;
    sample_list[0] = &sample;
    gauge_series.n_samples = 1;
    gauge_series.samples = sample_list;

    histogram_name_label.name = "__name__";
    histogram_name_label.value = "rw_native_hist";
    histogram_label_list[0] = &histogram_name_label;
    histogram_series.n_labels = 1;
    histogram_series.labels = histogram_label_list;

    span.offset = 1;
    span.length = 3;
    span_list[0] = &span;
    histogram.n_positive_spans = 1;
    histogram.positive_spans = span_list;
    histogram.n_positive_counts = 3;
    histogram.positive_counts = positive_counts;
    histogram.sum = 6.0;
    histogram.timestamp = 456;
    histogram.count_case = PROMETHEUS__HISTOGRAM__COUNT_COUNT_INT;
    histogram.count_int = 6;

    histogram_list[0] = &histogram;
    histogram_series.n_histograms = 1;
    histogram_series.histograms = histogram_list;

    time_series_list[0] = &gauge_series;
    time_series_list[1] = &histogram_series;
    request.n_timeseries = 2;
    request.timeseries = time_series_list;

    payload_size = prometheus__write_request__get_packed_size(&request);
    packed_payload = calloc(1, payload_size);
    if (packed_payload == NULL) {
        return NULL;
    }

    prometheus__write_request__pack(&request, packed_payload);
    payload = cfl_sds_create_len((char *) packed_payload, payload_size);
    free(packed_payload);

    return payload;
}


void test_prometheus_remote_write()
{
    int ret;
    struct cmt *decoded_context = NULL;
    cfl_sds_t payload = read_file(CMT_TESTS_DATA_PATH "/remote_write_dump_originally_from_node_exporter.bin");

    cmt_initialize();

    ret = cmt_decode_prometheus_remote_write_create(&decoded_context, payload, cfl_sds_len(payload));
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS);

    if (decoded_context != NULL) {
        cmt_decode_prometheus_remote_write_destroy(decoded_context);
        decoded_context = NULL;
    }

    cfl_sds_destroy(payload);
}

static void test_remote_write_unpack_budget(void)
{
    struct cmt *context = NULL;
    cfl_sds_t payload;
    int ret;

    /* An empty WriteRequest needs exactly one allocation. */
    ret = cmt_decode_prometheus_remote_write_create_with_budget(
              &context, "", 0, sizeof(Prometheus__WriteRequest) - 1);
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED);
    TEST_CHECK(context == NULL);

    ret = cmt_decode_prometheus_remote_write_create_with_budget(
              &context, "", 0, sizeof(Prometheus__WriteRequest));
    TEST_ASSERT(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS);
    cmt_decode_prometheus_remote_write_destroy(context);
    context = NULL;

    payload = generate_remote_write_payload("zone", "west");
    TEST_ASSERT(payload != NULL);
    ret = cmt_decode_prometheus_remote_write_create_with_budget(
              &context, payload, cfl_sds_len(payload),
              sizeof(Prometheus__WriteRequest) + sizeof(void *) + sizeof(Prometheus__TimeSeries));
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED);
    TEST_CHECK(context == NULL);
    cfl_sds_destroy(payload);
}

static void *count_unpack_bytes(void *data, size_t size)
{
    size_t *bytes = data;

    *bytes += size;
    return malloc(size);
}

static void free_unpack_bytes(void *data, void *ptr)
{
    (void) data;
    free(ptr);
}

static void test_remote_write_model_budget(void)
{
    size_t unpack_bytes = 0;
    ProtobufCAllocator allocator = {count_unpack_bytes, free_unpack_bytes, &unpack_bytes};
    Prometheus__WriteRequest *write;
    struct cmt *context = NULL;
    cfl_sds_t payload;
    int ret;

    payload = generate_remote_write_payload("zone", "west");
    if (!TEST_CHECK(payload != NULL)) {
        return;
    }
    write = prometheus__write_request__unpack(&allocator, cfl_sds_len(payload),
                                              (const uint8_t *) payload);
    if (!TEST_CHECK(write != NULL)) {
        cfl_sds_destroy(payload);
        return;
    }
    prometheus__write_request__free_unpacked(write, &allocator);

    /* Enough for protobuf, but not for the populated gauge. */
    ret = cmt_decode_prometheus_remote_write_create_with_budget(
              &context, payload, cfl_sds_len(payload), unpack_bytes);
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED);
    TEST_CHECK(context == NULL);

    ret = cmt_decode_prometheus_remote_write_create(&context, payload, cfl_sds_len(payload));
    if (TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS)) {
        cmt_decode_prometheus_remote_write_destroy(context);
    }
    cfl_sds_destroy(payload);
}

#define LABEL_INDEX_TEST_LABELS 256

/* One gauge series with a single sample and many distinct labels */
static cfl_sds_t generate_remote_write_many_labels_payload(void)
{
    Prometheus__WriteRequest request;
    Prometheus__TimeSeries time_series;
    Prometheus__Sample sample;
    Prometheus__TimeSeries *time_series_list[1];
    Prometheus__Sample *sample_list[1];
    Prometheus__Label *labels;
    Prometheus__Label **label_list;
    char (*names)[16];
    unsigned char *packed_payload;
    cfl_sds_t payload = NULL;
    size_t payload_size;
    size_t i;

    labels = calloc(LABEL_INDEX_TEST_LABELS, sizeof(*labels));
    label_list = calloc(LABEL_INDEX_TEST_LABELS, sizeof(*label_list));
    names = calloc(LABEL_INDEX_TEST_LABELS, sizeof(*names));
    if (labels == NULL || label_list == NULL || names == NULL) {
        goto done;
    }

    prometheus__write_request__init(&request);
    prometheus__time_series__init(&time_series);
    prometheus__sample__init(&sample);

    for (i = 0; i < LABEL_INDEX_TEST_LABELS; i++) {
        prometheus__label__init(&labels[i]);
        if (i == 0) {
            labels[i].name = "__name__";
            labels[i].value = "rw_metric";
        }
        else {
            snprintf(names[i], sizeof(names[i]), "k%zu", i);
            labels[i].name = names[i];
            labels[i].value = "v";
        }
        label_list[i] = &labels[i];
    }
    time_series.n_labels = LABEL_INDEX_TEST_LABELS;
    time_series.labels = label_list;

    sample.value = 1.0;
    sample.timestamp = 123;
    sample_list[0] = &sample;
    time_series.n_samples = 1;
    time_series.samples = sample_list;

    time_series_list[0] = &time_series;
    request.n_timeseries = 1;
    request.timeseries = time_series_list;

    payload_size = prometheus__write_request__get_packed_size(&request);
    packed_payload = calloc(1, payload_size);
    if (packed_payload != NULL) {
        prometheus__write_request__pack(&request, packed_payload);
        payload = cfl_sds_create_len((char *) packed_payload, payload_size);
        free(packed_payload);
    }

done:
    free(names);
    free(label_list);
    free(labels);

    return payload;
}

/*
 * The label index and the values array used to resolve the labels of a
 * series are part of the budget: a series with many labels and one sample
 * needs room for them on top of the unpacked request and the label copies.
 */
static void test_remote_write_label_index_budget(void)
{
    size_t unpack_bytes = 0;
    ProtobufCAllocator allocator = {count_unpack_bytes, free_unpack_bytes, &unpack_bytes};
    Prometheus__WriteRequest *write;
    struct cmt *context = NULL;
    cfl_sds_t payload;
    size_t label_copies;
    size_t lookup;
    size_t budget;
    int ret;

    payload = generate_remote_write_many_labels_payload();
    if (!TEST_CHECK(payload != NULL)) {
        return;
    }
    write = prometheus__write_request__unpack(&allocator, cfl_sds_len(payload),
                                              (const uint8_t *) payload);
    if (!TEST_CHECK(write != NULL)) {
        cfl_sds_destroy(payload);
        return;
    }
    prometheus__write_request__free_unpacked(write, &allocator);

    /* a key and a value per label, without their text */
    label_copies = LABEL_INDEX_TEST_LABELS * 2 *
                   (sizeof(struct cmt_map_label) + CFL_SDS_HEADER_SIZE + 1);
    /* a table of two slots per label, each four words, and a value pointer */
    lookup = LABEL_INDEX_TEST_LABELS * 2 * 4 * sizeof(size_t) +
             LABEL_INDEX_TEST_LABELS * sizeof(char *);

    budget = unpack_bytes + label_copies + lookup;
    ret = cmt_decode_prometheus_remote_write_create_with_budget(
              &context, payload, cfl_sds_len(payload), budget);
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED);
    TEST_MSG("ret=%d budget=%zu", ret, budget);
    if (ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
        cmt_decode_prometheus_remote_write_destroy(context);
        context = NULL;
    }

    /* the text of the labels and the metric itself fit in a few more KiB */
    budget += 16384;
    ret = cmt_decode_prometheus_remote_write_create_with_budget(
              &context, payload, cfl_sds_len(payload), budget);
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS);
    TEST_MSG("ret=%d budget=%zu", ret, budget);
    if (ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
        cmt_decode_prometheus_remote_write_destroy(context);
    }

    cfl_sds_destroy(payload);
}

void test_prometheus_remote_write_missing_label_name_rejected()
{
    int ret;
    struct cmt *decoded_context = NULL;
    cfl_sds_t payload;

    cmt_initialize();

    payload = generate_remote_write_payload(NULL, "value");
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        ret = cmt_decode_prometheus_remote_write_create(&decoded_context,
                                                        payload,
                                                        cfl_sds_len(payload));
        TEST_CHECK(ret != CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS);
        if (decoded_context != NULL) {
            cmt_decode_prometheus_remote_write_destroy(decoded_context);
            decoded_context = NULL;
        }
        cfl_sds_destroy(payload);
    }
}

void test_prometheus_remote_write_missing_label_value_no_crash()
{
    int ret;
    struct cmt *decoded_context = NULL;
    cfl_sds_t payload;
    cfl_sds_t encoded_payload;

    cmt_initialize();

    payload = generate_remote_write_payload("zone", NULL);
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        ret = cmt_decode_prometheus_remote_write_create(&decoded_context,
                                                        payload,
                                                        cfl_sds_len(payload));
        TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS);
        if (ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
            encoded_payload = cmt_encode_prometheus_remote_write_create(decoded_context);
            TEST_CHECK(encoded_payload != NULL);
            if (encoded_payload != NULL) {
                cmt_encode_prometheus_remote_write_destroy(encoded_payload);
            }
        }
        if (decoded_context != NULL) {
            cmt_decode_prometheus_remote_write_destroy(decoded_context);
            decoded_context = NULL;
        }
        cfl_sds_destroy(payload);
    }
}

void test_prometheus_remote_write_sparse_metadata_histogram()
{
    int ret;
    struct cmt_metric *metric;
    struct cmt_histogram *histogram;
    struct cmt *decoded_context = NULL;
    cfl_sds_t payload;

    cmt_initialize();

    payload = generate_remote_write_sparse_metadata_histogram_payload();
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        ret = cmt_decode_prometheus_remote_write_create(&decoded_context,
                                                        payload,
                                                        cfl_sds_len(payload));
        TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS);
        if (ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
            TEST_CHECK(cfl_list_size(&decoded_context->gauges) == 1);
            TEST_CHECK(cfl_list_size(&decoded_context->histograms) == 1);

            histogram = cfl_list_entry_first(&decoded_context->histograms,
                                             struct cmt_histogram, _head);
            TEST_CHECK(histogram != NULL);
            if (histogram != NULL) {
                TEST_CHECK(histogram->buckets != NULL);
                if (histogram->buckets != NULL) {
                    TEST_CHECK(histogram->buckets->count == 3);
                    TEST_CHECK(histogram->buckets->upper_bounds[0] == 1.0);
                    TEST_CHECK(histogram->buckets->upper_bounds[1] == 2.0);
                    TEST_CHECK(histogram->buckets->upper_bounds[2] == 3.0);
                }

                TEST_CHECK(cfl_list_size(&histogram->map->metrics) == 1);
                metric = cfl_list_entry_first(&histogram->map->metrics,
                                              struct cmt_metric, _head);
                TEST_CHECK(metric != NULL);
                if (metric != NULL) {
                    TEST_CHECK(metric->hist_buckets != NULL);
                    if (metric->hist_buckets != NULL) {
                        TEST_CHECK(cmt_metric_hist_get_value(metric, 0) == 1);
                        TEST_CHECK(cmt_metric_hist_get_value(metric, 1) == 2);
                        TEST_CHECK(cmt_metric_hist_get_value(metric, 2) == 3);
                    }
                    TEST_CHECK(cmt_metric_hist_get_count_value(metric) == 6);
                }
            }
        }
        if (decoded_context != NULL) {
            cmt_decode_prometheus_remote_write_destroy(decoded_context);
            decoded_context = NULL;
        }
        cfl_sds_destroy(payload);
    }
}

void test_prometheus_remote_write_metadata_matched_by_name()
{
    int ret;
    struct cmt *decoded_context = NULL;
    struct cmt_counter *counter;
    struct cmt_gauge *gauge;
    cfl_sds_t payload;

    cmt_initialize();

    payload = generate_remote_write_out_of_order_metadata_payload();
    TEST_CHECK(payload != NULL);
    if (payload != NULL) {
        ret = cmt_decode_prometheus_remote_write_create(&decoded_context,
                                                        payload,
                                                        cfl_sds_len(payload));
        TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS);
        if (ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
            TEST_CHECK(cfl_list_size(&decoded_context->gauges) == 1);
            TEST_CHECK(cfl_list_size(&decoded_context->counters) == 1);

            gauge = cfl_list_entry_first(&decoded_context->gauges,
                                         struct cmt_gauge, _head);
            counter = cfl_list_entry_first(&decoded_context->counters,
                                           struct cmt_counter, _head);
            TEST_CHECK(gauge != NULL);
            TEST_CHECK(counter != NULL);
            if (gauge != NULL) {
                TEST_CHECK(strcmp(gauge->opts.name, "rw_gauge") == 0);
            }
            if (counter != NULL) {
                TEST_CHECK(strcmp(counter->opts.name, "rw_counter") == 0);
            }
        }
        if (decoded_context != NULL) {
            cmt_decode_prometheus_remote_write_destroy(decoded_context);
            decoded_context = NULL;
        }
        cfl_sds_destroy(payload);
    }
}

static cfl_sds_t generate_remote_write_metadata_samples_payload(
                     Prometheus__MetricMetadata__MetricType type);

static cfl_sds_t generate_remote_write_histogram_metadata_samples_payload()
{
    return generate_remote_write_metadata_samples_payload(
               PROMETHEUS__METRIC_METADATA__METRIC_TYPE__HISTOGRAM);
}

/* A series of plain samples whose metadata declares the given type */
static cfl_sds_t generate_remote_write_metadata_samples_payload(
                     Prometheus__MetricMetadata__MetricType type)
{
    Prometheus__WriteRequest request;
    Prometheus__MetricMetadata metadata;
    Prometheus__TimeSeries series;
    Prometheus__Label name_label;
    Prometheus__Sample sample;
    Prometheus__MetricMetadata *metadata_list[1];
    Prometheus__TimeSeries *time_series_list[1];
    Prometheus__Label *label_list[1];
    Prometheus__Sample *sample_list[1];
    size_t payload_size;
    unsigned char *packed_payload;
    cfl_sds_t payload;

    prometheus__write_request__init(&request);
    prometheus__metric_metadata__init(&metadata);
    prometheus__time_series__init(&series);
    prometheus__label__init(&name_label);
    prometheus__sample__init(&sample);

    metadata.type = type;
    metadata.metric_family_name = "foo";
    metadata.help = "h";
    metadata_list[0] = &metadata;
    request.n_metadata = 1;
    request.metadata = metadata_list;

    name_label.name = "__name__";
    name_label.value = "foo";
    label_list[0] = &name_label;
    series.n_labels = 1;
    series.labels = label_list;
    sample.value = 3.5;
    sample.timestamp = 1700000000000;
    sample_list[0] = &sample;
    series.n_samples = 1;
    series.samples = sample_list;

    time_series_list[0] = &series;
    request.n_timeseries = 1;
    request.timeseries = time_series_list;

    payload_size = prometheus__write_request__get_packed_size(&request);
    packed_payload = calloc(1, payload_size);
    if (packed_payload == NULL) {
        return NULL;
    }

    prometheus__write_request__pack(&request, packed_payload);
    payload = cfl_sds_create_len((char *) packed_payload, payload_size);
    free(packed_payload);

    return payload;
}

void test_prometheus_remote_write_histogram_metadata_samples()
{
    int ret;
    struct cmt *decoded_context = NULL;
    struct cmt *copy;
    cfl_sds_t payload;

    cmt_initialize();

    payload = generate_remote_write_histogram_metadata_samples_payload();
    TEST_CHECK(payload != NULL);
    if (payload == NULL) {
        return;
    }

    ret = cmt_decode_prometheus_remote_write_create(&decoded_context,
                                                    payload,
                                                    cfl_sds_len(payload));
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS);
    if (ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
        /* no histogram without buckets must be created */
        TEST_CHECK(cfl_list_size(&decoded_context->histograms) == 0);
        TEST_CHECK(cfl_list_size(&decoded_context->gauges) == 1);

        copy = cmt_create();
        TEST_CHECK(copy != NULL);
        if (copy != NULL) {
            TEST_CHECK(cmt_cat(copy, decoded_context) == 0);
            cmt_destroy(copy);
        }
        cmt_decode_prometheus_remote_write_destroy(decoded_context);
    }
    cfl_sds_destroy(payload);
}

/*
 * One time series: __name__, label_count labels named l<i> with value v<i>
 * and sample_count samples. When repeated_value is not NULL the label l0 is
 * sent once more, at the end, with that value.
 */
static cfl_sds_t generate_remote_write_series_payload(size_t label_count,
                                                      size_t sample_count,
                                                      char *repeated_value)
{
    Prometheus__WriteRequest request;
    Prometheus__TimeSeries time_series;
    Prometheus__TimeSeries *time_series_list[1];
    Prometheus__Label *labels;
    Prometheus__Label **label_list;
    Prometheus__Sample *samples;
    Prometheus__Sample **sample_list;
    char (*names)[24];
    char (*values)[24];
    size_t total_labels;
    size_t payload_size;
    size_t index;
    unsigned char *packed_payload;
    cfl_sds_t payload;

    total_labels = label_count + 1;
    if (repeated_value != NULL) {
        total_labels++;
    }

    payload = NULL;
    labels = calloc(total_labels, sizeof(Prometheus__Label));
    label_list = calloc(total_labels, sizeof(Prometheus__Label *));
    samples = calloc(sample_count, sizeof(Prometheus__Sample));
    sample_list = calloc(sample_count, sizeof(Prometheus__Sample *));
    names = calloc(label_count, sizeof(*names));
    values = calloc(label_count, sizeof(*values));

    if (labels != NULL && label_list != NULL && samples != NULL &&
        sample_list != NULL && names != NULL && values != NULL) {
        prometheus__write_request__init(&request);
        prometheus__time_series__init(&time_series);

        prometheus__label__init(&labels[0]);
        labels[0].name = "__name__";
        labels[0].value = "rw_series";
        label_list[0] = &labels[0];

        for (index = 0; index < label_count; index++) {
            snprintf(names[index], sizeof(names[index]), "l%zu", index);
            snprintf(values[index], sizeof(values[index]), "v%zu", index);

            prometheus__label__init(&labels[index + 1]);
            labels[index + 1].name = names[index];
            labels[index + 1].value = values[index];
            label_list[index + 1] = &labels[index + 1];
        }

        if (repeated_value != NULL) {
            prometheus__label__init(&labels[label_count + 1]);
            labels[label_count + 1].name = names[0];
            labels[label_count + 1].value = repeated_value;
            label_list[label_count + 1] = &labels[label_count + 1];
        }

        for (index = 0; index < sample_count; index++) {
            prometheus__sample__init(&samples[index]);
            samples[index].value = (double) (index + 1);
            samples[index].timestamp = (int64_t) (index + 1);
            sample_list[index] = &samples[index];
        }

        time_series.n_labels = total_labels;
        time_series.labels = label_list;
        time_series.n_samples = sample_count;
        time_series.samples = sample_list;

        time_series_list[0] = &time_series;
        request.n_timeseries = 1;
        request.timeseries = time_series_list;

        payload_size = prometheus__write_request__get_packed_size(&request);
        packed_payload = calloc(1, payload_size);
        if (packed_payload != NULL) {
            prometheus__write_request__pack(&request, packed_payload);
            payload = cfl_sds_create_len((char *) packed_payload, payload_size);
            free(packed_payload);
        }
    }

    free(labels);
    free(label_list);
    free(samples);
    free(sample_list);
    free(names);
    free(values);

    return payload;
}

/*
 * The decoded series is a gauge whose keys are __name__, l0, l1, ... in wire
 * order. Check every sample of the map against that layout.
 */
static void check_remote_write_series(struct cmt *context,
                                      size_t label_count,
                                      size_t sample_count,
                                      char *first_label_value)
{
    struct cmt_gauge *gauge;
    struct cmt_map_label *label;
    struct cmt_metric *metric;
    struct cfl_list *metric_head;
    struct cfl_list *head;
    char expected[24];
    size_t position;
    size_t metric_count;
    int mismatches;

    if (!TEST_CHECK(cfl_list_size(&context->gauges) == 1)) {
        return;
    }

    gauge = cfl_list_entry_first(&context->gauges, struct cmt_gauge, _head);

    TEST_CHECK(gauge->map->label_count == label_count + 1);
    TEST_CHECK(cfl_list_size(&gauge->map->label_keys) == label_count + 1);

    position = 0;
    mismatches = 0;
    cfl_list_foreach(head, &gauge->map->label_keys) {
        label = cfl_list_entry(head, struct cmt_map_label, _head);

        if (position == 0) {
            snprintf(expected, sizeof(expected), "__name__");
        }
        else {
            snprintf(expected, sizeof(expected), "l%zu", position - 1);
        }

        if (label->name == NULL || strcmp(label->name, expected) != 0) {
            mismatches++;
        }
        position++;
    }
    TEST_CHECK(mismatches == 0);

    metric_count = 0;
    cfl_list_foreach(metric_head, &gauge->map->metrics) {
        metric = cfl_list_entry(metric_head, struct cmt_metric, _head);

        TEST_CHECK(cfl_list_size(&metric->labels) == label_count + 1);
        TEST_CHECK(cmt_metric_get_timestamp(metric) ==
                   (metric_count + 1) * 1000000);
        TEST_CHECK(cmt_metric_get_value(metric) == (double) (metric_count + 1));

        position = 0;
        mismatches = 0;
        cfl_list_foreach(head, &metric->labels) {
            label = cfl_list_entry(head, struct cmt_map_label, _head);

            if (position == 0) {
                snprintf(expected, sizeof(expected), "rw_series");
            }
            else if (position == 1 && first_label_value != NULL) {
                snprintf(expected, sizeof(expected), "%s", first_label_value);
            }
            else {
                snprintf(expected, sizeof(expected), "v%zu", position - 1);
            }

            if (label->name == NULL || strcmp(label->name, expected) != 0) {
                mismatches++;
            }
            position++;
        }
        TEST_CHECK(mismatches == 0);

        metric_count++;
    }

    TEST_CHECK(metric_count == sample_count);
}

static void decode_and_check_remote_write_series(size_t label_count,
                                                 size_t sample_count,
                                                 char *repeated_value)
{
    struct cmt *context;
    cfl_sds_t payload;
    int ret;

    context = NULL;
    payload = generate_remote_write_series_payload(label_count, sample_count,
                                                   repeated_value);
    if (!TEST_CHECK(payload != NULL)) {
        return;
    }

    ret = cmt_decode_prometheus_remote_write_create(&context, payload,
                                                    cfl_sds_len(payload));
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS);
    if (ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
        check_remote_write_series(context, label_count, sample_count,
                                  repeated_value);
        cmt_decode_prometheus_remote_write_destroy(context);
    }

    cfl_sds_destroy(payload);
}

/* Elapsed nanoseconds of the fastest of three decodes of the payload. */
static uint64_t time_remote_write_decode(cfl_sds_t payload)
{
    struct cmt *context;
    uint64_t started;
    uint64_t elapsed;
    uint64_t best;
    int round;
    int ret;

    best = UINT64_MAX;

    for (round = 0; round < 3; round++) {
        context = NULL;
        started = cfl_time_now();
        ret = cmt_decode_prometheus_remote_write_create(&context, payload,
                                                        cfl_sds_len(payload));
        elapsed = cfl_time_now() - started;

        TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS);
        if (ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
            cmt_decode_prometheus_remote_write_destroy(context);
        }

        if (elapsed < best) {
            best = elapsed;
        }
    }

    return best;
}

void test_prometheus_remote_write_many_labels()
{
    cmt_initialize();

    /* a series with far more labels than the old 127 limit */
    decode_and_check_remote_write_series(3000, 1, NULL);

    /* a repeated name keeps its first position and takes the last value */
    decode_and_check_remote_write_series(3000, 1, "repeated");
    decode_and_check_remote_write_series(1, 1, "repeated");
}

void test_prometheus_remote_write_samples_share_labels()
{
    cmt_initialize();

    /* every sample of a series carries the same label values */
    decode_and_check_remote_write_series(3, 1, NULL);
    decode_and_check_remote_write_series(3, 5, NULL);
    decode_and_check_remote_write_series(40, 200, NULL);
    decode_and_check_remote_write_series(40, 200, "repeated");

    /* a series without labels other than its name */
    decode_and_check_remote_write_series(0, 4, NULL);
}

/*
 * Decoding time must grow with the number of labels of a series, not with
 * its square: four times the labels take about four times as long with a
 * linear decoder and sixteen times with a quadratic one.
 */
void test_prometheus_remote_write_label_scaling()
{
    cfl_sds_t small_payload;
    cfl_sds_t large_payload;
    uint64_t small_time;
    uint64_t large_time;

    cmt_initialize();

    small_payload = generate_remote_write_series_payload(10000, 1, NULL);
    large_payload = generate_remote_write_series_payload(40000, 1, NULL);

    if (TEST_CHECK(small_payload != NULL) && TEST_CHECK(large_payload != NULL)) {
        small_time = time_remote_write_decode(small_payload);
        large_time = time_remote_write_decode(large_payload);

        if (small_time == 0) {
            small_time = 1;
        }

        TEST_CHECK(large_time / small_time < 10);
        TEST_MSG("10000 labels: %" PRIu64 " ns, 40000 labels: %" PRIu64 " ns",
                 small_time, large_time);
    }

    if (small_payload != NULL) {
        cfl_sds_destroy(small_payload);
    }
    if (large_payload != NULL) {
        cfl_sds_destroy(large_payload);
    }
}

void test_statsd()
{
    int ret;
    struct cmt *decoded_context;
    cfl_sds_t payload = read_file(CMT_TESTS_DATA_PATH "/statsd_payload.txt");
    size_t len = 0;
    cfl_sds_t text = NULL;
    int flags = 0;

    /* For strtok_r, fill the last byte as \0. */
    len = cfl_sds_len(payload);
    cfl_sds_set_len(payload, len + 1);
    payload[len] = '\0';

    cmt_initialize();

    flags |= CMT_DECODE_STATSD_GAUGE_OBSERVER;

    ret = cmt_decode_statsd_create(&decoded_context, payload, cfl_sds_len(payload), flags);
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS);
    text = cmt_encode_prometheus_create(decoded_context, CMT_FALSE);

    printf("%s\n", text);
    cmt_encode_prometheus_destroy(text);

    cmt_decode_statsd_destroy(decoded_context);

    cfl_sds_destroy(payload);
}


static int decode_statsd_text(char *text, struct cmt **out_context)
{
    int        ret;
    cfl_sds_t  payload;

    payload = cfl_sds_create(text);
    if (payload == NULL) {
        return -1;
    }

    *out_context = NULL;
    ret = cmt_decode_statsd_create(out_context, payload, cfl_sds_len(payload),
                                   CMT_DECODE_STATSD_GAUGE_OBSERVER);
    cfl_sds_destroy(payload);

    return ret;
}

static cfl_sds_t create_statsd_tagged_line(size_t tag_count)
{
    size_t    index;
    cfl_sds_t line;
    cfl_sds_t tmp;
    char      tag[64];

    line = cfl_sds_create("foo:1|c|#");
    if (line == NULL) {
        return NULL;
    }

    for (index = 0 ; index < tag_count ; index++) {
        snprintf(tag, sizeof(tag) - 1, "%sk%zu:v%zu", index > 0 ? "," : "",
                 index, index);
        tmp = cfl_sds_cat(line, tag, strlen(tag));
        if (tmp == NULL) {
            cfl_sds_destroy(line);
            return NULL;
        }
        line = tmp;
    }

    return line;
}

void test_statsd_many_tags()
{
    int                 ret;
    struct cmt         *context;
    struct cmt_counter *counter;
    struct cmt_metric  *metric;
    cfl_sds_t           line;

    cmt_initialize();

    /* every distinct tag must be kept */
    line = create_statsd_tagged_line(17);
    TEST_ASSERT(line != NULL);
    ret = decode_statsd_text(line, &context);
    cfl_sds_destroy(line);
    TEST_CHECK(ret == CMT_DECODE_STATSD_SUCCESS);
    if (ret == CMT_DECODE_STATSD_SUCCESS) {
        counter = cfl_list_entry_first(&context->counters, struct cmt_counter, _head);
        TEST_CHECK(cfl_list_size(&counter->map->label_keys) == 17);
        metric = cfl_list_entry_first(&counter->map->metrics, struct cmt_metric, _head);
        TEST_CHECK(cfl_list_size(&metric->labels) == 17);
        cmt_decode_statsd_destroy(context);
    }

    /* the label limit must be enforced without a double free */
    line = create_statsd_tagged_line(129);
    TEST_ASSERT(line != NULL);
    ret = decode_statsd_text(line, &context);
    cfl_sds_destroy(line);
    TEST_CHECK(ret != CMT_DECODE_STATSD_SUCCESS);
    if (ret == CMT_DECODE_STATSD_SUCCESS) {
        cmt_decode_statsd_destroy(context);
    }

    /* repeated tag keys must not leak the previous value */
    ret = decode_statsd_text("foo:1|g|#k:a,k:b", &context);
    TEST_CHECK(ret == CMT_DECODE_STATSD_SUCCESS);
    if (ret == CMT_DECODE_STATSD_SUCCESS) {
        cmt_decode_statsd_destroy(context);
    }
}

void test_statsd_malformed_lines()
{
    int         index;
    int         ret;
    struct cmt *context;
    char       *lines[] = {
        "hello",
        "foo:1|c\n\n",
        "\nfoo:1|c",
        "foo:1|c|#bar",
        "foo:1|c|#bar,k:v",
        "foo:1|c|#k:v,bar",
        NULL
    };

    cmt_initialize();

    /* malformed lines and tags must be skipped, not retried forever */
    for (index = 0 ; lines[index] != NULL ; index++) {
        ret = decode_statsd_text(lines[index], &context);
        TEST_CHECK(ret == CMT_DECODE_STATSD_SUCCESS);
        TEST_MSG("line %d", index);
        if (ret == CMT_DECODE_STATSD_SUCCESS) {
            cmt_decode_statsd_destroy(context);
        }
    }
}

struct batch_counts {
    int batches;
    int finals;
    int after_final;
    int gauges;
    int counters;
};

static int count_batch(struct cmt *batch, int final, void *data)
{
    struct batch_counts *counts = data;

    counts->batches++;
    counts->after_final += counts->finals;
    counts->finals += final;
    counts->gauges += cfl_list_size(&batch->gauges);
    counts->counters += cfl_list_size(&batch->counters);
    cmt_destroy(batch);
    return 0;
}

static void test_remote_write_batches(void)
{
    struct batch_counts counts = {0};
    cfl_sds_t payload;
    uint8_t *body;
    size_t size;
    size_t i;
    int ret;

    payload = generate_remote_write_out_of_order_metadata_payload();
    if (!TEST_CHECK(payload != NULL)) {
        return;
    }
    size = cfl_sds_len(payload);
    body = malloc(size * 8);
    if (!TEST_CHECK(body != NULL)) {
        cfl_sds_destroy(payload);
        return;
    }
    for (i = 0; i < 8; i++) {
        memcpy(body + i * size, payload, size);
    }
    ret = cmt_decode_prometheus_remote_write_batches(body, size * 8, 6144, 131072,
                                                     count_batch, &counts);
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS);
    TEST_CHECK(counts.finals == 1);
    TEST_CHECK(counts.after_final == 0);
    TEST_CHECK(counts.batches >= 3);
    TEST_CHECK(counts.gauges == 8);
    TEST_CHECK(counts.counters == 8);

    memset(&counts, 0, sizeof(counts));
    ret = cmt_decode_prometheus_remote_write_batches(body, size * 8, 6144, 6144,
                                                     count_batch, &counts);
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED);
    TEST_CHECK(counts.finals == 0);
    free(body);
    cfl_sds_destroy(payload);
}

/* The envelope is checked before any batch is delivered */
static void test_remote_write_batches_malformed(void)
{
    struct batch_counts counts = {0};
    cfl_sds_t payload;
    uint8_t *body;
    size_t size;
    int ret;

    payload = generate_remote_write_out_of_order_metadata_payload();
    if (!TEST_CHECK(payload != NULL)) {
        return;
    }
    size = cfl_sds_len(payload);
    /* room for a length prefix padded to six bytes */
    body = malloc(size + 5);
    if (!TEST_CHECK(body != NULL) || !TEST_CHECK(size > 8 && size < 16384)) {
        free(body);
        cfl_sds_destroy(payload);
        return;
    }

    /* control: the complete request */
    ret = cmt_decode_prometheus_remote_write_batches((uint8_t *) payload, size, 65536, 65536,
                                                     count_batch, &counts);
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS);
    TEST_CHECK(counts.batches == 1 && counts.finals == 1);

    /* the last field ends before its declared length */
    memset(&counts, 0, sizeof(counts));
    ret = cmt_decode_prometheus_remote_write_batches((uint8_t *) payload, size - 1, 65536, 65536,
                                                     count_batch, &counts);
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNPACK_ERROR);
    TEST_CHECK(counts.batches == 0);

    /* the input ends inside the length prefix of the first field */
    memset(&counts, 0, sizeof(counts));
    body[0] = payload[0];
    body[1] = 0x80;
    ret = cmt_decode_prometheus_remote_write_batches(body, 2, 65536, 65536,
                                                     count_batch, &counts);
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNPACK_ERROR);
    TEST_CHECK(counts.batches == 0);

    /*
     * A single series whose length prefix is padded to six bytes: the value
     * is right, the whole request decoder refuses the prefix and so does the
     * batch one.
     */
    cfl_sds_destroy(payload);
    payload = generate_remote_write_payload("zone", "west");
    if (!TEST_CHECK(payload != NULL)) {
        free(body);
        return;
    }
    size = cfl_sds_len(payload);
    if (TEST_CHECK(size > 2 && size - 2 < 128 && (uint8_t) payload[1] == size - 2)) {
        body[0] = payload[0];
        body[1] = payload[1] | 0x80;
        body[2] = 0x80;
        body[3] = 0x80;
        body[4] = 0x80;
        body[5] = 0x80;
        body[6] = 0x00;
        memcpy(body + 7, payload + 2, size - 2);

        memset(&counts, 0, sizeof(counts));
        ret = cmt_decode_prometheus_remote_write_batches(body, size + 5, 65536, 65536,
                                                         count_batch, &counts);
        TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNPACK_ERROR);
        TEST_CHECK(counts.batches == 0);
    }

    /* the same series behind a field key padded to six bytes */
    body[0] = payload[0] | 0x80;
    body[1] = 0x80;
    body[2] = 0x80;
    body[3] = 0x80;
    body[4] = 0x80;
    body[5] = 0x00;
    memcpy(body + 6, payload + 1, size - 1);

    memset(&counts, 0, sizeof(counts));
    ret = cmt_decode_prometheus_remote_write_batches(body, size + 5, 65536, 65536,
                                                     count_batch, &counts);
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNPACK_ERROR);
    TEST_CHECK(counts.batches == 0);

    free(body);
    cfl_sds_destroy(payload);
}

/*
 * A series that does not fit in the current batch is decoded again in the
 * next one. The attempt that failed built no model, so the request budget
 * only has to cover the two models and the protobuf storage of the three
 * attempts.
 */
static void test_remote_write_batches_retry_budget(void)
{
    size_t series_bytes = 0;
    ProtobufCAllocator allocator = {count_unpack_bytes, free_unpack_bytes, &series_bytes};
    struct batch_counts counts = {0};
    Prometheus__TimeSeries *series;
    cfl_sds_t payload;
    uint8_t *body;
    size_t single;
    size_t size;
    int ret;

    payload = generate_remote_write_payload("zone", "west");
    if (!TEST_CHECK(payload != NULL)) {
        return;
    }
    size = cfl_sds_len(payload);
    body = malloc(size * 2);
    if (!TEST_CHECK(body != NULL) ||
        !TEST_CHECK(size > 2 && size - 2 < 128 && (uint8_t) payload[1] == size - 2)) {
        free(body);
        cfl_sds_destroy(payload);
        return;
    }
    memcpy(body, payload, size);
    memcpy(body + size, payload, size);

    /* protobuf storage of one series */
    series = prometheus__time_series__unpack(&allocator, size - 2,
                                             (const uint8_t *) payload + 2);
    if (!TEST_CHECK(series != NULL)) {
        free(body);
        cfl_sds_destroy(payload);
        return;
    }
    prometheus__time_series__free_unpacked(series, &allocator);

    /* smallest budget that decodes one series: its protobuf storage and model */
    ret = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED;
    for (single = series_bytes; single < 65536; single++) {
        memset(&counts, 0, sizeof(counts));
        ret = cmt_decode_prometheus_remote_write_batches((uint8_t *) payload, size,
                                                         single, single,
                                                         count_batch, &counts);
        if (ret != CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED) {
            break;
        }
    }
    if (TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) &&
        TEST_CHECK(single > series_bytes)) {
        /* the second series is unpacked in the first batch, one byte short
         * of its model */
        memset(&counts, 0, sizeof(counts));
        ret = cmt_decode_prometheus_remote_write_batches(body, size * 2,
                                                         single * 2 - 1,
                                                         single * 2 + series_bytes,
                                                         count_batch, &counts);
        TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS);
        TEST_MSG("ret=%d single=%zu series_bytes=%zu", ret, single, series_bytes);
        TEST_CHECK(counts.batches == 2);
        TEST_CHECK(counts.finals == 1 && counts.after_final == 0);
        TEST_CHECK(counts.gauges == 2);
    }

    free(body);
    cfl_sds_destroy(payload);
}

/* A series of a type that is not decoded takes no model budget */
static void test_remote_write_unsupported_type_budget(void)
{
    size_t unpack_bytes = 0;
    ProtobufCAllocator allocator = {count_unpack_bytes, free_unpack_bytes, &unpack_bytes};
    Prometheus__WriteRequest *write;
    struct cmt *context = NULL;
    cfl_sds_t payload;
    int ret;

    payload = generate_remote_write_metadata_samples_payload(
                  PROMETHEUS__METRIC_METADATA__METRIC_TYPE__SUMMARY);
    if (!TEST_CHECK(payload != NULL)) {
        return;
    }
    write = prometheus__write_request__unpack(&allocator, cfl_sds_len(payload),
                                              (const uint8_t *) payload);
    if (!TEST_CHECK(write != NULL)) {
        cfl_sds_destroy(payload);
        return;
    }
    prometheus__write_request__free_unpacked(write, &allocator);

    /* room for the request and the metadata index, not for a metric */
    ret = cmt_decode_prometheus_remote_write_create_with_budget(
              &context, payload, cfl_sds_len(payload), unpack_bytes + 64);
    TEST_CHECK(ret == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_DECODE_ERROR);
    TEST_MSG("ret=%d", ret);
    TEST_CHECK(context == NULL);

    cfl_sds_destroy(payload);
}

void test_statsd_in_size_bounds(void)
{
    const char *sample = "gorets:1|c|#env:prod";
    size_t len = strlen(sample);
    char *buf;
    struct cmt *cmt = NULL;
    int ret;

    /* Non-NUL-terminated exact-size buffer must not over-read */
    buf = malloc(len);
    TEST_ASSERT(buf != NULL);
    memcpy(buf, sample, len);

    ret = cmt_decode_statsd_create(&cmt, buf, len, 0);
    TEST_CHECK(ret == CMT_DECODE_STATSD_SUCCESS);
    TEST_ASSERT(cmt != NULL);
    TEST_CHECK(cfl_list_size(&cmt->counters) == 1);
    cmt_decode_statsd_destroy(cmt);
    free(buf);

    /* Zero-length input succeeds with an empty context */
    cmt = NULL;
    ret = cmt_decode_statsd_create(&cmt, NULL, 0, 0);
    TEST_CHECK(ret == CMT_DECODE_STATSD_SUCCESS);
    TEST_ASSERT(cmt != NULL);
    cmt_decode_statsd_destroy(cmt);

    /* Invalid NULL arguments are rejected */
    ret = cmt_decode_statsd_create(NULL, (char *) sample, len, 0);
    TEST_CHECK(ret == CMT_DECODE_STATSD_INVALID_ARGUMENT_ERROR);

    cmt = NULL;
    ret = cmt_decode_statsd_create(&cmt, NULL, 5, 0);
    TEST_CHECK(ret == CMT_DECODE_STATSD_INVALID_ARGUMENT_ERROR);
    TEST_CHECK(cmt == NULL);
}

TEST_LIST = {
    {"remote_write_batches", test_remote_write_batches},
    {"remote_write_batches_malformed", test_remote_write_batches_malformed},
    {"remote_write_batches_retry_budget", test_remote_write_batches_retry_budget},
    {"remote_write_unsupported_type_budget", test_remote_write_unsupported_type_budget},
    {"remote_write_model_budget", test_remote_write_model_budget},
    {"remote_write_label_index_budget", test_remote_write_label_index_budget},
    {"remote_write_unpack_budget", test_remote_write_unpack_budget},
    {"prometheus_remote_write", test_prometheus_remote_write},
    {"prometheus_remote_write_missing_label_name_rejected", test_prometheus_remote_write_missing_label_name_rejected},
    {"prometheus_remote_write_missing_label_value_no_crash", test_prometheus_remote_write_missing_label_value_no_crash},
    {"prometheus_remote_write_sparse_metadata_histogram", test_prometheus_remote_write_sparse_metadata_histogram},
    {"prometheus_remote_write_metadata_matched_by_name", test_prometheus_remote_write_metadata_matched_by_name},
    {"prometheus_remote_write_histogram_metadata_samples",
     test_prometheus_remote_write_histogram_metadata_samples},
    {"prometheus_remote_write_many_labels", test_prometheus_remote_write_many_labels},
    {"prometheus_remote_write_samples_share_labels", test_prometheus_remote_write_samples_share_labels},
    {"prometheus_remote_write_label_scaling", test_prometheus_remote_write_label_scaling},
    {"statsd", test_statsd},
    {"statsd_many_tags", test_statsd_many_tags},
    {"statsd_malformed_lines", test_statsd_malformed_lines},
    {"statsd_in_size_bounds", test_statsd_in_size_bounds},
    { 0 }
};
