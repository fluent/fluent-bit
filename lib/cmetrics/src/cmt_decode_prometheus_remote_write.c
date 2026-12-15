/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  CMetrics
 *  ========
 *  Copyright 2021-2024 The CMetrics Authors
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
#include <cmetrics/cmt_metric.h>
#include <cmetrics/cmt_map.h>
#include <cmetrics/cmt_counter.h>
#include <cmetrics/cmt_summary.h>
#include <cmetrics/cmt_histogram.h>
#include <cmetrics/cmt_gauge.h>
#include <cmetrics/cmt_untyped.h>
#include <cmetrics/cmt_decode_prometheus_remote_write.h>
#include "cmt_label_index.h"

#include <stdint.h>
#include <limits.h>

struct decode_budget {
    size_t remaining;
    int exceeded;
};

/* Charge before allocating. Dividing first also checks the product for overflow. */
static int reserve_bytes(struct decode_budget *budget, size_t count, size_t size)
{
    if (count != 0 && size > budget->remaining / count) {
        budget->exceeded = 1;
        return 0;
    }

    budget->remaining -= count * size;
    return 1;
}

static void *budget_alloc(void *data, size_t size)
{
    struct decode_budget *budget = data;

    if (!reserve_bytes(budget, 1, size)) {
        return NULL;
    }

    return malloc(size);
}

static void budget_free(void *data, void *ptr)
{
    (void) data;
    free(ptr);
}

static char *cmt_metric_name_from_labels(Prometheus__TimeSeries *ts)
{
    int i;
    int count;

    if (ts == NULL || ts->labels == NULL) {
        return NULL;
    }

    count = ts->n_labels;
    for (i = 0; i < count; i++) {
        if (ts->labels[i] == NULL ||
            ts->labels[i]->name == NULL ||
            ts->labels[i]->name[0] == '\0') {
            continue;
        }

        if (strncmp("__name__", ts->labels[i]->name, 8) == 0) {
            if (ts->labels[i]->value == NULL) {
                return NULL;
            }

            return ts->labels[i]->value;
        }
    }

    return NULL;
}

static struct cmt_map_label *create_map_label(char *caption, size_t length)
{
    struct cmt_map_label *map_label;

    if (caption == NULL) {
        return NULL;
    }

    map_label = calloc(1, sizeof(struct cmt_map_label));
    if (!map_label) {
        return NULL;
    }

    if (map_label != NULL) {
        if (length == 0) {
            length = strlen(caption);
        }

        map_label->name = cfl_sds_create_len(caption, length);

        if (map_label->name == NULL) {
            cmt_errno();

            free(map_label);

            map_label = NULL;
        }
    }

    return map_label;
}

static int append_new_metric_label_value(struct cmt_metric *metric, char *name, size_t length)
{
    struct cmt_map_label *label;

    label = create_map_label(name, length);

    if (label == NULL) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
    }

    cfl_list_add(&label->_head, &metric->labels);

    return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;
}

/*
 * Resolve the label names of a time series once, for all of its samples, and
 * return the label values in map key order (a repeated name keeps its first
 * position and its last value). Names are looked up through a hashed index,
 * so a series costs O(labels) however many label names it carries.
 */
static int resolve_labels(struct cmt_map *map,
                          size_t n_labels,
                          Prometheus__Label **labels,
                          char ***out_values,
                          size_t *out_count)
{
    char                 **values;
    size_t                 prom_label_index;
    size_t                 map_label_index;
    size_t                 label_index;
    struct cmt_label_index index;
    Prometheus__Label     *label;
    int                    result;

    *out_values = NULL;
    *out_count = 0;

    if (n_labels == 0) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;
    }

    if (labels == NULL) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    }

    if (cmt_label_index_init(&index, map) != 0) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
    }

    if (cmt_label_index_reserve(&index, n_labels) != 0) {
        cmt_label_index_destroy(&index);
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
    }

    if (n_labels > SIZE_MAX / sizeof(char *) - index.key_count) {
        cmt_label_index_destroy(&index);
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    }

    values = calloc(index.key_count + n_labels, sizeof(char *));

    if (values == NULL) {
        cmt_label_index_destroy(&index);
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
    }

    result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;

    for (prom_label_index = 0;
         prom_label_index < n_labels;
         prom_label_index++) {

        label = labels[prom_label_index];
        if (label == NULL || label->name == NULL || label->name[0] == '\0') {
            result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
            break;
        }

        if (!cmt_label_index_lookup(&index, label->name, &label_index) &&
            cmt_label_index_append(&index, map, label->name, &label_index) != 0) {
            result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
            break;
        }

        values[label_index] = label->value != NULL ? label->value : "";
    }

    if (result != CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
        cmt_label_index_destroy(&index);
        free(values);

        return result;
    }

    for (map_label_index = 0 ;
         map_label_index < index.key_count ;
         map_label_index++) {
        if (values[map_label_index] == NULL) {
            values[map_label_index] = "";
        }
    }

    *out_values = values;
    *out_count = index.key_count;

    cmt_label_index_destroy(&index);

    return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;
}

static int append_label_values(struct cmt_metric *metric,
                               char **values,
                               size_t value_count)
{
    size_t index;
    int    result;

    result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;

    for (index = 0 ;
         result == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS &&
         index < value_count ;
         index++) {
        result = append_new_metric_label_value(metric, values[index], 0);
    }

    return result;
}

static int decode_numerical_samples(struct cmt *cmt,
                                    struct cmt_map *map,
                                    size_t n_samples,
                                    Prometheus__Sample *sample,
                                    char **label_values,
                                    size_t label_value_count)
{
    int                static_metric_detected;
    struct cmt_metric *metric;
    int                result;

    static_metric_detected = CMT_FALSE;

    result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;

    if (n_samples == 0) {
        if (map->metric_static_set == CMT_FALSE) {
            static_metric_detected = CMT_TRUE;
        }
    }

    if (static_metric_detected == CMT_FALSE) {
        metric = calloc(1, sizeof(struct cmt_metric));

        if (metric == NULL) {
            return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
        }

        cfl_list_init(&metric->labels);

        result = append_label_values(metric, label_values, label_value_count);

        if (result) {
            destroy_label_list(&metric->labels);

            free(metric);
        }
        else {
            cfl_list_add(&metric->_head, &map->metrics);
        }
    }
    else {
        metric = &map->metric;

        map->metric_static_set = CMT_TRUE;
    }

    if (result == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
        cmt_metric_set(metric, sample->timestamp * 1000000, sample->value);
    }

    return result;
}

static int decode_numerical_time_series(struct cmt *cmt,
                                        struct cmt_map *map,
                                        size_t ts_count,
                                        Prometheus__TimeSeries *ts)
{
    size_t              index;
    int                 result;
    char              **label_values;
    size_t              label_value_count;
    Prometheus__Sample *sample = NULL;

    result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;
    label_values = NULL;
    label_value_count = 0;

    if (ts->n_samples > 0) {
        result = resolve_labels(map, ts->n_labels, ts->labels,
                                &label_values, &label_value_count);
    }

    for (index = 0;
         result == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS &&
         index < ts->n_samples;
         index++) {
        sample = ts->samples[index];
        result = decode_numerical_samples(cmt, map,
                                          ts->n_samples, sample,
                                          label_values, label_value_count);
    }

    free(label_values);

    return result;
}

static int decode_counter_entry(struct cmt *cmt,
                                void *instance,
                                Prometheus__TimeSeries *ts)
{
    struct cmt_counter *counter;
    int                 result;

    result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;

    counter = (struct cmt_counter *) instance;

    counter->map->metric_static_set = 0;

    result = decode_numerical_time_series(cmt,
                                          counter->map,
                                          ts->n_samples,
                                          ts);

    return result;
}

static int decode_gauge_entry(struct cmt *cmt,
                              void *instance,
                              Prometheus__TimeSeries *ts)
{
    struct cmt_gauge *gauge;
    int               result;

    result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;

    gauge = (struct cmt_gauge *) instance;

    gauge->map->metric_static_set = 0;

    result = decode_numerical_time_series(cmt,
                                          gauge->map,
                                          ts->n_samples,
                                          ts);

    return result;
}

static int decode_untyped_entry(struct cmt *cmt,
                                void *instance,
                                Prometheus__TimeSeries *ts)
{
    struct cmt_untyped *untyped;
    int                 result;

    result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;

    untyped = (struct cmt_untyped *) instance;

    untyped->map->metric_static_set = 0;

    result = decode_numerical_time_series(cmt,
                                          untyped->map,
                                          ts->n_samples,
                                          ts);

    return result;
}

static int decode_histogram_points(struct cmt *cmt,
                                   struct cmt_map *map,
                                   size_t n_histograms,
                                   Prometheus__Histogram *hist,
                                   char **label_values,
                                   size_t label_value_count)
{
    int                   i;
    int                   bucket_index;
    size_t                count_index;
    size_t                count_size;
    size_t                span_index;
    int                   static_metric_detected;
    struct cmt_histogram *histogram;
    struct cmt_metric    *metric;
    int                   result;
    double               *spans;

    static_metric_detected = CMT_FALSE;

    result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;

    histogram = (struct cmt_histogram *) map->parent;

    if (hist == NULL) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    }

    if (hist->n_negative_spans > 0 && hist->negative_spans == NULL) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    }

    if (hist->n_positive_spans > 0 && hist->positive_spans == NULL) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    }

    if (hist->n_negative_counts > 0 && hist->negative_counts == NULL) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    }

    if (hist->n_positive_counts > 0 && hist->positive_counts == NULL) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    }

    if (hist->n_negative_counts > INT_MAX ||
        hist->n_positive_counts > INT_MAX) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    }

    if (histogram->buckets == NULL) {
        if (hist->n_negative_spans > 0) {
            count_size = hist->n_negative_counts;
            spans = calloc(count_size, sizeof(double));
            if (spans == NULL) {
                return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
            }

            bucket_index = 0;
            count_index = 0;
            for (span_index = 0; span_index < hist->n_negative_spans; span_index++) {
                if (hist->negative_spans[span_index] == NULL) {
                    free(spans);
                    return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
                }

                bucket_index += hist->negative_spans[span_index]->offset;

                for (i = 0; i < hist->negative_spans[span_index]->length; i++) {
                    if (count_index >= count_size) {
                        break;
                    }

                    spans[count_index++] = (double) bucket_index++;
                }
            }

            histogram->buckets = cmt_histogram_buckets_create_size(spans,
                                                                   count_index);
            free(spans);
        }
        else if (hist->n_positive_spans > 0) {
            count_size = hist->n_positive_counts;
            spans = calloc(count_size, sizeof(double));
            if (spans == NULL) {
                return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
            }

            bucket_index = 0;
            count_index = 0;
            for (span_index = 0; span_index < hist->n_positive_spans; span_index++) {
                if (hist->positive_spans[span_index] == NULL) {
                    free(spans);
                    return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
                }

                bucket_index += hist->positive_spans[span_index]->offset;

                for (i = 0; i < hist->positive_spans[span_index]->length; i++) {
                    if (count_index >= count_size) {
                        break;
                    }

                    spans[count_index++] = (double) bucket_index++;
                }
            }

            histogram->buckets = cmt_histogram_buckets_create_size(spans,
                                                                   count_index);
            free(spans);
        }

        if (histogram->buckets == NULL) {
            return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
        }
    }

    if (n_histograms == 0) {
        if (map->metric_static_set == CMT_FALSE) {
            static_metric_detected = CMT_TRUE;
        }
    }

    if (static_metric_detected == CMT_FALSE) {
        metric = calloc(1, sizeof(struct cmt_metric));

        if (metric == NULL) {
            return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
        }

        cfl_list_init(&metric->labels);

        result = append_label_values(metric, label_values, label_value_count);

        if (result) {
            destroy_label_list(&metric->labels);

            free(metric);

            return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_DECODE_ERROR;
        }
        else {
            cfl_list_add(&metric->_head, &map->metrics);
        }
    }
    else {
        metric = &map->metric;

        map->metric_static_set = CMT_TRUE;
    }

    if (metric->hist_buckets == NULL) {
        if (histogram->buckets->count >= INT_MAX) {
            if (static_metric_detected == CMT_FALSE) {
                destroy_label_list(&metric->labels);

                cfl_list_del(&metric->_head);

                free(metric);
            }

            return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
        }

        metric->hist_buckets = calloc(histogram->buckets->count + 1,
                                      sizeof(uint64_t));
        if (metric->hist_buckets == NULL) {
            if (static_metric_detected == CMT_FALSE) {
                if (metric->hist_buckets != NULL) {
                    free(metric->hist_buckets);
                }

                destroy_label_list(&metric->labels);

                cfl_list_del(&metric->_head);

                free(metric);
            }

            return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
        }
    }

    if (result == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
        if (hist->n_negative_spans > 0) {
            for (i = 0; i < hist->n_negative_counts &&
                        (size_t) i < histogram->buckets->count; i++) {
                cmt_metric_hist_set(metric, hist->timestamp * 1000000,
                                    i, hist->negative_counts[i]);
            }
        }
        else if (hist->n_positive_spans > 0) {
            for (i = 0; i < hist->n_positive_counts &&
                        (size_t) i < histogram->buckets->count; i++) {
                cmt_metric_hist_set(metric, hist->timestamp * 1000000,
                                    i, hist->positive_counts[i]);
            }
        }
        else {
            if (static_metric_detected == CMT_FALSE) {
                if (metric->hist_buckets != NULL) {
                    free(metric->hist_buckets);
                }

                destroy_label_list(&metric->labels);

                cfl_list_del(&metric->_head);

                free(metric);
            }

            return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_DECODE_ERROR;
        }
    }

    cmt_metric_hist_sum_set(metric, hist->timestamp * 1000000, hist->sum);
    if (hist->count_case == PROMETHEUS__HISTOGRAM__COUNT_COUNT_INT) {
        cmt_metric_hist_count_set(metric, hist->timestamp * 1000000,
                                  hist->count_int);
    }
    else if (hist->count_case == PROMETHEUS__HISTOGRAM__COUNT_COUNT_FLOAT) {
        cmt_metric_hist_count_set(metric, hist->timestamp * 1000000,
                                  hist->count_float);
    }
    else {
        if (static_metric_detected == CMT_FALSE) {
            if (metric->hist_buckets != NULL) {
                free(metric->hist_buckets);
            }

            destroy_label_list(&metric->labels);

            cfl_list_del(&metric->_head);

            free(metric);
        }

        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_DECODE_ERROR;
    }

    return result;
}

static int decode_histogram_time_series(struct cmt *cmt,
                                        struct cmt_map *map,
                                        size_t hist_count,
                                        Prometheus__TimeSeries *ts)
{
    size_t index;
    int    result;
    char **label_values;
    size_t label_value_count;
    Prometheus__Histogram *histogram = NULL;

    result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;
    label_values = NULL;
    label_value_count = 0;

    if (hist_count > 0 && ts->histograms == NULL) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    }

    if (hist_count > 0) {
        result = resolve_labels(map, ts->n_labels, ts->labels,
                                &label_values, &label_value_count);
    }

    for (index = 0; result == 0 && index < hist_count; index++) {
        histogram = ts->histograms[index];
        result = decode_histogram_points(cmt, map,
                                         ts->n_histograms,
                                         histogram,
                                         label_values,
                                         label_value_count);
    }

    free(label_values);

    return result;
}

static int decode_histogram_entry(struct cmt *cmt,
                                  void *instance,
                                  Prometheus__TimeSeries *ts)
{
    struct cmt_histogram *histogram;
    int                   result;

    result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;

    histogram = (struct cmt_histogram *) instance;

    histogram->map->metric_static_set = 0;

    result = decode_histogram_time_series(cmt,
                                          histogram->map,
                                          ts->n_histograms,
                                          ts);

    return result;
}

/* Reserve the model storage before calling the metric constructors. The map
 * owns its keys once per series and each point owns a copy of its values.
 * Count duplicate keys conservatively. resolve_labels() runs once per series
 * on a map without keys: include its label index and its values array.
 */
static int reserve_series(struct decode_budget *budget, Prometheus__TimeSeries *ts,
                          const char *name, const char *description)
{
    union {
        struct cmt_counter counter;
        struct cmt_gauge gauge;
        struct cmt_untyped untyped;
        struct cmt_histogram histogram;
    } family;
    const size_t string_header = CFL_SDS_HEADER_SIZE + 1;
    const size_t label_bytes = sizeof(struct cmt_map_label) + string_header;
    Prometheus__Histogram *first;
    Prometheus__Label *label;
    size_t points;
    size_t buckets;
    size_t capacity;
    size_t i;

    /* Empty namespace/subsystem, name, description, and fqname (resized once). */
    if (!reserve_bytes(budget, 1, sizeof(family) + sizeof(struct cmt_map) + 6 * string_header) ||
        !reserve_bytes(budget, 2, strlen(name)) ||
        !reserve_bytes(budget, 1, strlen(description))) {
        return 0;
    }

    points = ts->n_samples;
    if (ts->n_histograms != 0) {
        points = ts->n_histograms;
        first = ts->histograms[0];
        buckets = first->n_negative_spans ? first->n_negative_counts : first->n_positive_counts;
        /* The constructor creates default bounds (11 plus infinity). The first
         * point replaces them with native bounds shared by subsequent points.
         */
        if (!reserve_bytes(budget, 2, sizeof(struct cmt_histogram_buckets)) ||
            !reserve_bytes(budget, 13, sizeof(double)) ||
            !reserve_bytes(budget, buckets, 2 * sizeof(double)) ||
            !reserve_bytes(budget, points, sizeof(uint64_t)) ||
            !reserve_bytes(budget, points, buckets * sizeof(uint64_t))) {
            return 0;
        }
    }

    if (!reserve_bytes(budget, points, sizeof(struct cmt_metric))) {
        return 0;
    }

    if (points != 0 && ts->n_labels != 0) {
        capacity = cmt_label_index_reserved_capacity(NULL, ts->n_labels);
        if (capacity == 0) {
            budget->exceeded = 1;
            return 0;
        }

        if (!reserve_bytes(budget, capacity, sizeof(struct cmt_label_index_entry)) ||
            !reserve_bytes(budget, ts->n_labels, sizeof(char *))) {
            return 0;
        }
    }

    for (i = 0; points != 0 && i < ts->n_labels; i++) {
        label = ts->labels[i];
        if (!reserve_bytes(budget, 1, label_bytes) ||
            !reserve_bytes(budget, 1, label->name ? strlen(label->name) : 0) ||
            !reserve_bytes(budget, points, label_bytes) ||
            !reserve_bytes(budget, points, label->value ? strlen(label->value) : 0)) {
            return 0;
        }
    }

    return 1;
}

struct metadata_entry {
    const char *name;
    size_t position;
};

static int compare_metadata(const void *left, const void *right)
{
    const struct metadata_entry *a = left;
    const struct metadata_entry *b = right;
    int order;

    order = strcmp(a->name, b->name);
    if (order != 0) {
        return order;
    }
    return (a->position > b->position) - (a->position < b->position);
}

static Prometheus__MetricMetadata *find_metadata(Prometheus__WriteRequest *write,
                                                 struct metadata_entry *entries,
                                                 size_t count, const char *name)
{
    size_t low = 0;
    size_t high = count;
    size_t mid;

    /* Lower bound preserves the first wire entry when family names repeat. */
    while (low < high) {
        mid = low + (high - low) / 2;
        if (strcmp(entries[mid].name, name) < 0) {
            low = mid + 1;
        }
        else {
            high = mid;
        }
    }
    if (low < count && strcmp(entries[low].name, name) == 0) {
        return write->metadata[entries[low].position];
    }
    return NULL;
}

static int decode_metrics_entry(struct cmt *cmt,
                                Prometheus__WriteRequest *write,
                                struct decode_budget *budget,
                                struct metadata_entry *entries, size_t entry_count)
{
    size_t i;
    char *metric_name = NULL;
    char *metric_subsystem   = NULL;
    char *metric_namespace   = NULL;
    char *metric_description = NULL;
    void *instance;
    int   result;
    size_t hist_count;
    size_t before;
    Prometheus__MetricMetadata             *metadata = NULL;
    Prometheus__MetricMetadata__MetricType  type;
    Prometheus__TimeSeries                 *ts = NULL;

    result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;

    if (write->n_timeseries > 0 && write->timeseries == NULL) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    }

    for (i = 0; i < write->n_timeseries; i++) {
        ts = write->timeseries[i];
        if (ts == NULL) {
            return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_DECODE_ERROR;
        }

        hist_count = ts->n_histograms;

        metric_name = cmt_metric_name_from_labels(ts);
        if (metric_name == NULL) {
            continue;
        }

        metadata = find_metadata(write, entries, entry_count, metric_name);

        if (hist_count > 0) {
            type = PROMETHEUS__METRIC_METADATA__METRIC_TYPE__HISTOGRAM;
            metric_description = metadata != NULL ? metadata->help : "-";
            if (metric_description == NULL) {
                metric_description = "-";
            }
        }
        else if (metadata == NULL) {
            type = PROMETHEUS__METRIC_METADATA__METRIC_TYPE__GAUGE;
            metric_description = "-";
        }
        else if (metadata->type == PROMETHEUS__METRIC_METADATA__METRIC_TYPE__HISTOGRAM) {
            /* the series only carries plain samples, there are no native
             * histogram points to build the buckets from: decode it as a
             * gauge instead of creating a histogram without buckets */
            type = PROMETHEUS__METRIC_METADATA__METRIC_TYPE__GAUGE;
            metric_description = metadata->help;
            if (metric_description == NULL) {
                metric_description = "-";
            }
        }
        else {
            type = metadata->type;
            metric_description = metadata->help;
            if (metric_description == NULL) {
                metric_description = "-";
            }
        }

        metric_namespace = "";
        metric_subsystem = "";

        /* no model is built for the other types */
        if (type != PROMETHEUS__METRIC_METADATA__METRIC_TYPE__COUNTER &&
            type != PROMETHEUS__METRIC_METADATA__METRIC_TYPE__GAUGE &&
            type != PROMETHEUS__METRIC_METADATA__METRIC_TYPE__UNKNOWN &&
            type != PROMETHEUS__METRIC_METADATA__METRIC_TYPE__HISTOGRAM) {
            result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNSUPPORTED_METRIC_TYPE;
            continue;
        }

        /* a series that does not fit allocates no model: give back what
         * its reservation took before it failed */
        before = budget->remaining;
        if (!reserve_series(budget, ts, metric_name, metric_description)) {
            budget->remaining = before;
            return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED;
        }

        switch (type) {
        case PROMETHEUS__METRIC_METADATA__METRIC_TYPE__COUNTER:
            instance = cmt_counter_create(cmt,
                                          metric_namespace,
                                          metric_subsystem,
                                          metric_name,
                                          metric_description,
                                          0, NULL);

            if (instance == NULL) {
                return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
            }

            result = decode_counter_entry(cmt, instance, ts);

            if (result) {
                cmt_counter_destroy(instance);
            }
            break;
        case PROMETHEUS__METRIC_METADATA__METRIC_TYPE__GAUGE:
            instance = cmt_gauge_create(cmt,
                                        metric_namespace,
                                        metric_subsystem,
                                        metric_name,
                                        metric_description,
                                        0, NULL);

            if (instance == NULL) {
                return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
            }

            result = decode_gauge_entry(cmt, instance, ts);

            if (result) {
                cmt_gauge_destroy(instance);
            }
            break;
        case PROMETHEUS__METRIC_METADATA__METRIC_TYPE__UNKNOWN:
            instance = cmt_untyped_create(cmt,
                                          metric_namespace,
                                          metric_subsystem,
                                          metric_name,
                                          metric_description,
                                          0, NULL);

            if (instance == NULL) {
                return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
            }

            result = decode_untyped_entry(cmt, instance, ts);

            if (result) {
                cmt_untyped_destroy(instance);
            }
            break;
        case PROMETHEUS__METRIC_METADATA__METRIC_TYPE__HISTOGRAM:
            instance = cmt_histogram_create(cmt,
                                            metric_namespace,
                                            metric_subsystem,
                                            metric_name,
                                            metric_description,
                                            NULL,
                                            0, NULL);

            if (instance == NULL) {
                return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
            }

            cmt_histogram_buckets_destroy(((struct cmt_histogram *) instance)->buckets);
            ((struct cmt_histogram *) instance)->buckets = NULL;

            result = decode_histogram_entry(cmt, instance, ts);

            if (result) {
                cmt_histogram_destroy(instance);
            }
            break;
        /* case PROMETHEUS__METRIC_METADATA__METRIC_TYPE__SUMMARY: */

        default:
            result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNSUPPORTED_METRIC_TYPE;
            break;
        }

    }

    return result;
}

static int decode_request(struct cmt *cmt, Prometheus__WriteRequest *write,
                          struct decode_budget *budget)
{
    struct metadata_entry *entries = NULL;
    size_t entry_count = 0;
    size_t i;
    int result;

    if (write->n_metadata > 0 && write->metadata == NULL) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    }

    if (write->n_timeseries > 0 && write->n_metadata > 0) {
        if (!reserve_bytes(budget, write->n_metadata, sizeof(*entries))) {
            return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED;
        }
        entries = malloc(write->n_metadata * sizeof(*entries));
        if (entries == NULL) {
            return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
        }
        for (i = 0; i < write->n_metadata; i++) {
            if (write->metadata[i] && write->metadata[i]->metric_family_name) {
                entries[entry_count].name = write->metadata[i]->metric_family_name;
                entries[entry_count].position = i;
                entry_count++;
            }
        }
        qsort(entries, entry_count, sizeof(*entries), compare_metadata);
    }

    result = decode_metrics_entry(cmt, write, budget, entries, entry_count);
    free(entries);
    return result;
}

/* Only the WriteRequest envelope is scanned here. Generated protobuf-c
 * decoders validate the contents of individual series and metadata fields.
 */
struct wire_field {
    unsigned number;
    const uint8_t *data;
    size_t size;
};

/* protobuf-c reads a field key of at most five bytes, and a length prefix of
 * at most five bytes and INT_MAX */
#define WIRE_KEY_MAX_BYTES 5
#define WIRE_LENGTH_PREFIX_MAX_BYTES 5

static int read_varint(const uint8_t **pos, const uint8_t *end, uint64_t *out)
{
    unsigned shift;
    uint8_t byte;
    uint64_t value = 0;

    for (shift = 0; shift < 64 && *pos < end; shift += 7) {
        byte = *(*pos)++;
        if (shift == 63 && byte > 1) {
            return -1;
        }
        value |= (uint64_t) (byte & 127) << shift;
        if (!(byte & 128)) {
            *out = value;
            return 0;
        }
    }
    return -1;
}

static int next_field(const uint8_t **pos, const uint8_t *end, struct wire_field *field)
{
    const uint8_t *prefix;
    uint64_t key;
    uint64_t size;
    uint64_t value;

    prefix = *pos;
    if (read_varint(pos, end, &key) ||
        (size_t) (*pos - prefix) > WIRE_KEY_MAX_BYTES ||
        key < 8 || key > UINT32_MAX) {
        return -1;
    }
    field->number = (unsigned) (key >> 3);
    if ((field->number == 1 || field->number == 3) && (key & 7) != 2) {
        return -1;
    }
    switch (key & 7) {
    case 0:
        if (read_varint(pos, end, &value)) {
            return -1;
        }
        size = 0;
        break;
    case 1:
        size = 8;
        break;
    case 2:
        prefix = *pos;
        if (read_varint(pos, end, &size) ||
            (size_t) (*pos - prefix) > WIRE_LENGTH_PREFIX_MAX_BYTES ||
            size > INT_MAX) {
            return -1;
        }
        break;
    case 5:
        size = 4;
        break;
    default:
        return -1;
    }
    if (size > (size_t) (end - *pos)) {
        return -1;
    }
    field->data = *pos;
    field->size = (size_t) size;
    *pos += field->size;
    return 0;
}

static int decode_one_series(struct cmt *cmt, struct wire_field *field,
                             struct decode_budget *budget, Prometheus__WriteRequest *write,
                             struct metadata_entry *entries, size_t count)
{
    ProtobufCAllocator allocator = {budget_alloc, budget_free, budget};
    Prometheus__TimeSeries *series;
    int result;

    series = prometheus__time_series__unpack(&allocator, field->size, field->data);
    if (series == NULL) {
        return budget->exceeded ? CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED :
                                  CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNPACK_ERROR;
    }
    write->n_timeseries = 1;
    write->timeseries = &series;
    result = decode_metrics_entry(cmt, write, budget, entries, count);
    write->timeseries = NULL;
    prometheus__time_series__free_unpacked(series, &allocator);
    return result;
}

int cmt_decode_prometheus_remote_write_batches(const uint8_t *data, size_t size,
                                               size_t batch_budget, size_t request_budget,
                                               cmt_remote_write_batch_callback callback,
                                               void *user_data)
{
    Prometheus__WriteRequest write = PROMETHEUS__WRITE_REQUEST__INIT;
    struct decode_budget budget = {batch_budget, 0};
    ProtobufCAllocator allocator = {budget_alloc, budget_free, &budget};
    struct metadata_entry *entries = NULL;
    Prometheus__MetricMetadata *metadata;
    struct cmt *batch = NULL;
    struct wire_field field;
    const uint8_t *end;
    const uint8_t *pos;
    size_t metadata_count = 0;
    size_t entry_count = 0;
    size_t available;
    size_t remaining;
    size_t before;
    size_t i;
    int has_series = 0;
    int result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNPACK_ERROR;

    if (data == NULL || callback == NULL || size > PTRDIFF_MAX ||
        batch_budget == 0 || request_budget < batch_budget) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    }
    end = data + size;
    pos = data;
    while (pos < end) {
        if (next_field(&pos, end, &field)) {
            goto done;
        }
        if (field.number == 3) {
            metadata_count++;
        }
    }

    /* Metadata can follow the series that reference it. Keep one shared
     * index and deduct its cost from every batch's available space.
     */
    if (metadata_count > 0) {
        if (!reserve_bytes(&budget, metadata_count, sizeof(*entries) + sizeof(*write.metadata))) {
            result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED;
            goto done;
        }
        entries = malloc(metadata_count * sizeof(*entries));
        write.metadata = malloc(metadata_count * sizeof(*write.metadata));
        if (entries == NULL || write.metadata == NULL) {
            result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
            goto done;
        }
        pos = data;
        while (pos < end) {
            if (next_field(&pos, end, &field)) {
                goto done;
            }
            if (field.number != 3) {
                continue;
            }
            metadata = prometheus__metric_metadata__unpack(&allocator, field.size, field.data);
            if (metadata == NULL) {
                if (budget.exceeded) {
                    result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED;
                }
                goto done;
            }
            if (metadata->metric_family_name != NULL) {
                entries[entry_count].name = metadata->metric_family_name;
                entries[entry_count++].position = write.n_metadata;
            }
            write.metadata[write.n_metadata++] = metadata;
        }
        qsort(entries, entry_count, sizeof(*entries), compare_metadata);
    }

    available = budget.remaining;
    remaining = request_budget - (batch_budget - available);
    batch = cmt_create();
    if (batch == NULL) {
        result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
        goto done;
    }
    pos = data;
    while (pos < end) {
        if (next_field(&pos, end, &field)) {
            result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNPACK_ERROR;
            goto done;
        }
        if (field.number != 1) {
            continue;
        }
        for (;;) {
            before = budget.remaining;
            result = decode_one_series(batch, &field, &budget, &write, entries, entry_count);
            remaining -= before - budget.remaining;
            if (result == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
                has_series = 1;
                break;
            }
            if (result != CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED ||
                !has_series || remaining <= budget.remaining) {
                goto done;
            }
            if (callback(batch, 0, user_data) != 0) {
                batch = NULL;
                result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BATCH_ERROR;
                goto done;
            }
            batch = cmt_create();
            if (batch == NULL) {
                result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
                goto done;
            }
            budget.remaining = remaining < available ? remaining : available;
            budget.exceeded = 0;
            has_series = 0;
        }
    }
    result = callback(batch, 1, user_data) == 0 ? CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS :
                                                  CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BATCH_ERROR;
    batch = NULL;

done:
    if (batch != NULL) {
        cmt_destroy(batch);
    }
    for (i = 0; i < write.n_metadata; i++) {
        prometheus__metric_metadata__free_unpacked(write.metadata[i], &allocator);
    }
    free(write.metadata);
    free(entries);
    return result;
}

int cmt_decode_prometheus_remote_write_create(struct cmt **out_cmt, char *in_buf, size_t in_size)
{
    return cmt_decode_prometheus_remote_write_create_with_budget(
               out_cmt, in_buf, in_size, CMT_DECODE_PROMETHEUS_REMOTE_WRITE_DEFAULT_BUDGET);
}

int cmt_decode_prometheus_remote_write_create_with_budget(struct cmt **out_cmt,
                                                         char *in_buf, size_t in_size,
                                                         size_t budget)
{
    struct decode_budget      state = {budget, 0};
    ProtobufCAllocator        allocator = {budget_alloc, budget_free, &state};
    int                       result;
    Prometheus__WriteRequest *write  = NULL;
    struct cmt               *cmt    = NULL;

    cmt = cmt_create();

    if (cmt == NULL) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
    }

    write = prometheus__write_request__unpack(&allocator,
                                              in_size,
                                              (uint8_t *) in_buf);
    if (write == NULL) {
        cmt_destroy(cmt);
        if (state.exceeded) {
            return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED;
        }
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNPACK_ERROR;
    }

    result = decode_request(cmt, write, &state);
    if (result != CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
        cmt_destroy(cmt);
        prometheus__write_request__free_unpacked(write, &allocator);
        if (result == CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED) {
            return result;
        }
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_DECODE_ERROR;
    }

    prometheus__write_request__free_unpacked(write, &allocator);

    *out_cmt = cmt;

    return result;
}

void cmt_decode_prometheus_remote_write_destroy(struct cmt *cmt)
{
    cmt_destroy(cmt);
}
