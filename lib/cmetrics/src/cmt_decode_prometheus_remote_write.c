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

static void *__cmt_allocator_alloc(void *data, size_t size) {
    return malloc(size);
}
static void __cmt_allocator_free(void *data, void *ptr) {
    free(ptr);
}

static ProtobufCAllocator __cmt_allocator = {
  .alloc = __cmt_allocator_alloc,
  .free = __cmt_allocator_free,
  .allocator_data = NULL
};

#define cmt_system_allocator __cmt_allocator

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

            return strdup(ts->labels[i]->value);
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

static int decode_metrics_entry(struct cmt *cmt,
                                Prometheus__WriteRequest *write)
{
    int   i;
    int   j;
    char *metric_name = NULL;
    char *metric_subsystem   = NULL;
    char *metric_namespace   = NULL;
    char *metric_description = NULL;
    void *instance;
    int   result;
    int   ts_count = 0;
    int   hist_count = 0;
    int   meta_count = 0;
    Prometheus__MetricMetadata             *metadata = NULL;
    Prometheus__MetricMetadata__MetricType  type;
    Prometheus__TimeSeries                 *ts = NULL;

    result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS;

    ts_count = write->n_timeseries;
    if (ts_count > 0 && write->timeseries == NULL) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    }

    if (write->n_metadata > 0 && write->metadata == NULL) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    }

    for (i = 0; i < ts_count; i++) {
        ts = write->timeseries[i];
        if (ts == NULL) {
            return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_DECODE_ERROR;
        }

        meta_count = write->n_metadata;
        hist_count = ts->n_histograms;
        metadata = NULL;

        metric_name = cmt_metric_name_from_labels(ts);
        if (metric_name == NULL) {
            continue;
        }

        for (j = 0; j < meta_count; j++) {
            if (write->metadata[j] == NULL ||
                write->metadata[j]->metric_family_name == NULL) {
                continue;
            }

            if (strcmp(write->metadata[j]->metric_family_name, metric_name) == 0) {
                metadata = write->metadata[j];
                break;
            }
        }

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

        switch (type) {
        case PROMETHEUS__METRIC_METADATA__METRIC_TYPE__COUNTER:
            instance = cmt_counter_create(cmt,
                                          metric_namespace,
                                          metric_subsystem,
                                          metric_name,
                                          metric_description,
                                          0, NULL);

            if (instance == NULL) {
                free(metric_name);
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
                free(metric_name);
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
                free(metric_name);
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
                free(metric_name);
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

        free(metric_name);
    }

    return result;
}

int cmt_decode_prometheus_remote_write_create(struct cmt **out_cmt, char *in_buf, size_t in_size)
{
    int                       result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR;
    Prometheus__WriteRequest *write  = NULL;
    struct cmt               *cmt    = NULL;

    cmt = cmt_create();

    if (cmt == NULL) {
        return CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR;
    }

    write = prometheus__write_request__unpack(&cmt_system_allocator,
                                              in_size,
                                              (uint8_t *) in_buf);
    if (write == NULL) {
        result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNPACK_ERROR;
        cmt_destroy(cmt);
        return result;
    }

    result = decode_metrics_entry(cmt, write);
    if (result != CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS) {
        cmt_destroy(cmt);
        prometheus__write_request__free_unpacked(write, &cmt_system_allocator);
        result = CMT_DECODE_PROMETHEUS_REMOTE_WRITE_DECODE_ERROR;

        return result;
    }

    prometheus__write_request__free_unpacked(write, &cmt_system_allocator);

    *out_cmt = cmt;

    return result;
}

void cmt_decode_prometheus_remote_write_destroy(struct cmt *cmt)
{
    cmt_destroy(cmt);
}
