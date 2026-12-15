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

#include "cmt_protobuf.h"
#include <cmetrics/cmetrics.h>
#include <cmetrics/cmt_metric.h>
#include <cmetrics/cmt_otlp_metadata.h>
#include <cmetrics/cmt_map.h>
#include <cmetrics/cmt_gauge.h>
#include <cmetrics/cmt_counter.h>
#include <cmetrics/cmt_summary.h>
#include <cmetrics/cmt_histogram.h>
#include <cmetrics/cmt_exp_histogram.h>
#include <cmetrics/cmt_untyped.h>
#include <cmetrics/cmt_atomic.h>
#include <cmetrics/cmt_compat.h>
#include <cmetrics/cmt_decode_opentelemetry.h>
#include "cmt_label_index.h"

#include <math.h>
#include <inttypes.h>
#include <stdint.h>
#include <limits.h>
#include <string.h>

/* Distinguish absent optional values from allocation failures. */
#define CLONE_UNSUPPORTED_VALUE -1

static struct cfl_variant *clone_variant(Opentelemetry__Proto__Common__V1__AnyValue *source,
                                          int *status);

static int clone_array(struct cfl_array *target,
                       Opentelemetry__Proto__Common__V1__ArrayValue *source);
static int clone_array_entry(struct cfl_array *target,
                             Opentelemetry__Proto__Common__V1__AnyValue *source);
static int clone_kvlist(struct cfl_kvlist *target,
                                Opentelemetry__Proto__Common__V1__KeyValueList *source);
static int clone_kvlist_entry(struct cfl_kvlist *target,
                           Opentelemetry__Proto__Common__V1__KeyValue *source);

static struct cmt_map_label *create_label(char *caption, size_t length);
static int append_new_metric_label_value(struct cmt_metric *metric, char *name, size_t length);
static int decode_metric_unit(struct cmt_map *map, char *unit);
static uint64_t compute_metric_hash(struct cmt_map *map, struct cmt_metric *sample);
static struct cfl_kvlist *get_or_create_metric_metadata_context(struct cmt *cmt, struct cmt_map *map);
static struct cfl_kvlist *get_or_create_data_point_metadata_context(struct cmt *cmt,
                                                                     struct cmt_map *map,
                                                                     struct cmt_metric *sample,
                                                                     uint64_t timestamp);
static int clone_exemplars_to_kvlist(struct cfl_kvlist *target,
                                     Opentelemetry__Proto__Metrics__V1__Exemplar **exemplars,
                                     size_t exemplar_count);

static struct cfl_variant *clone_variant(Opentelemetry__Proto__Common__V1__AnyValue *source,
                                          int *status)
{
    struct cfl_kvlist  *new_child_kvlist;
    struct cfl_array   *new_child_array;
    struct cfl_variant *result_instance = NULL;
    int                 result;

    *status = CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
    if (source == NULL || source->value_case ==
        OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE__NOT_SET) {
        *status = CLONE_UNSUPPORTED_VALUE;
        return NULL;
    }
    if (source->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_STRING_VALUE) {
        result_instance = cfl_variant_create_from_string(source->string_value);
    }
    else if (source->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_STRING_VALUE_STRINDEX) {
        result_instance = cfl_variant_create_from_string("");
    }
    else if (source->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_BOOL_VALUE) {
        result_instance = cfl_variant_create_from_bool(source->bool_value);
    }
    else if (source->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_INT_VALUE) {
        result_instance = cfl_variant_create_from_int64(source->int_value);
    }
    else if (source->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_DOUBLE_VALUE) {
        result_instance = cfl_variant_create_from_double(source->double_value);
    }
    else if (source->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_KVLIST_VALUE) {
        new_child_kvlist = cfl_kvlist_create();
        if (new_child_kvlist == NULL) {
            return NULL;
        }

        result_instance = cfl_variant_create_from_kvlist(new_child_kvlist);

        if (result_instance == NULL) {
            cfl_kvlist_destroy(new_child_kvlist);

            return NULL;
        }

        result = clone_kvlist(new_child_kvlist, source->kvlist_value);
        if (result) {
            cfl_variant_destroy(result_instance);
            *status = result;

            return NULL;
        }
    }
    else if (source->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_ARRAY_VALUE) {
        new_child_array = cfl_array_create(source->array_value->n_values);

        if (new_child_array == NULL) {
            return NULL;
        }

        result_instance = cfl_variant_create_from_array(new_child_array);
        if (result_instance == NULL) {
            cfl_array_destroy(new_child_array);

            return NULL;
        }

        result = clone_array(new_child_array, source->array_value);
        if (result) {
            cfl_variant_destroy(result_instance);
            *status = result;

            return NULL;
        }
    }
    else if (source->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_BYTES_VALUE) {
        result_instance = cfl_variant_create_from_bytes((char *) source->bytes_value.data, source->bytes_value.len,
                                                        CFL_FALSE);
    }
    else {
        *status = CLONE_UNSUPPORTED_VALUE;
    }

    if (result_instance != NULL) {
        *status = CMT_DECODE_OPENTELEMETRY_SUCCESS;
    }

    return result_instance;
}

static int clone_array(struct cfl_array *target,
                       Opentelemetry__Proto__Common__V1__ArrayValue *source)
{
    int    result;
    size_t index;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;

    for (index = 0 ;
         result == CMT_DECODE_OPENTELEMETRY_SUCCESS &&
         index < source->n_values ;
         index++) {
        result = clone_array_entry(target, source->values[index]);
    }

    return result;
}

static int clone_array_entry(struct cfl_array *target,
                             Opentelemetry__Proto__Common__V1__AnyValue *source)
{
    struct cfl_variant *new_child_instance;
    int                 result;

    if (source != NULL &&
        source->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_STRING_VALUE_STRINDEX) {
        return CMT_DECODE_OPENTELEMETRY_SUCCESS;
    }

    new_child_instance = clone_variant(source, &result);
    if (new_child_instance == NULL) {
        return result;
    }

    result = cfl_array_append(target, new_child_instance);
    if (result) {
        cfl_variant_destroy(new_child_instance);
        return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
    }

    return CMT_DECODE_OPENTELEMETRY_SUCCESS;
}

static int clone_kvlist(struct cfl_kvlist *target,
                        Opentelemetry__Proto__Common__V1__KeyValueList *source)
{
    int    result;
    size_t index;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;

    for (index = 0 ;
         result == CMT_DECODE_OPENTELEMETRY_SUCCESS &&
         index < source->n_values ;
         index++) {
        result = clone_kvlist_entry(target, source->values[index]);
    }

    return result;
}

static int clone_kvlist_entry(struct cfl_kvlist *target,
                              Opentelemetry__Proto__Common__V1__KeyValue *source)
{
    struct cfl_variant *new_child_instance;
    int                 result;

    if (source == NULL) {
        return CMT_DECODE_OPENTELEMETRY_SUCCESS;
    }

    if (source->value != NULL &&
        source->value->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_STRING_VALUE_STRINDEX) {
        return CMT_DECODE_OPENTELEMETRY_SUCCESS;
    }

    new_child_instance = clone_variant(source->value, &result);

    if (new_child_instance == NULL) {
        return result;
    }

    result = cfl_kvlist_insert(target, source->key, new_child_instance);

    if (result) {
        cfl_variant_destroy(new_child_instance);

        return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
    }

    return CMT_DECODE_OPENTELEMETRY_SUCCESS;
}

struct cfl_kvlist *get_or_create_external_metadata_kvlist(
    struct cfl_kvlist *root, char *key)
{
    struct cfl_variant *entry_variant;
    struct cfl_kvlist  *entry_kvlist;
    int                 result;

    entry_variant = cfl_kvlist_fetch(root, key);

    if (entry_variant == NULL) {
        entry_kvlist = cfl_kvlist_create();

        if (entry_kvlist == NULL) {
            return NULL;
        }

        result = cfl_kvlist_insert_kvlist(root,
                                          key,
                                          entry_kvlist);

        if (result != 0) {
            cfl_kvlist_destroy(entry_kvlist);

            return NULL;
        }
    }
    else {
        entry_kvlist = entry_variant->data.as_kvlist;
    }

    return entry_kvlist;
}

static struct cmt_map_label *create_label(char *caption, size_t length)
{
    struct cmt_map_label *instance;

    instance = calloc(1, sizeof(struct cmt_map_label));

    if (instance != NULL) {
        if (caption != NULL) {
            if (length == (size_t) -1) {
                length = strlen(caption);
            }

            instance->name = cfl_sds_create_len(caption, length);

            if (instance->name == NULL) {
                cmt_errno();

                free(instance);

                instance = NULL;
            }
        }
    }

    return instance;
}

static int decode_metric_unit(struct cmt_map *map, char *unit)
{
    if (map == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    if (map->unit != NULL) {
        cfl_sds_destroy(map->unit);
        map->unit = NULL;
    }

    if (unit == NULL || unit[0] == '\0') {
        return CMT_DECODE_OPENTELEMETRY_SUCCESS;
    }

    map->unit = cfl_sds_create(unit);
    if (map->unit == NULL) {
        return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
    }

    return CMT_DECODE_OPENTELEMETRY_SUCCESS;
}

static uint64_t compute_metric_hash(struct cmt_map *map, struct cmt_metric *sample)
{
    struct cfl_list *head;
    struct cmt_map_label *label_value;
    cfl_hash_state_t state;

    if (sample == NULL || map == NULL ||
        map->opts == NULL || map->opts->fqname == NULL) {
        return 0;
    }

    if (cfl_list_size(&sample->labels) == 0) {
        return 0;
    }

    cfl_hash_64bits_reset(&state);
    cfl_hash_64bits_update(&state, map->opts->fqname, cfl_sds_len(map->opts->fqname));

    cfl_list_foreach(head, &sample->labels) {
        label_value = cfl_list_entry(head, struct cmt_map_label, _head);
        if (label_value->name == NULL) {
            continue;
        }
        cfl_hash_64bits_update(&state, label_value->name, cfl_sds_len(label_value->name));
    }

    return cfl_hash_64bits_digest(&state);
}

static struct cfl_kvlist *get_or_create_metric_metadata_context(struct cmt *cmt, struct cmt_map *map)
{
    if (!map->otlp_metadata) {
        map->otlp_metadata = cfl_kvlist_create();
    }
    return map->otlp_metadata;
}

static struct cfl_kvlist *get_or_create_data_point_metadata_context(struct cmt *cmt,
                                                                     struct cmt_map *map,
                                                                     struct cmt_metric *sample,
                                                                     uint64_t timestamp)
{
    if (sample == NULL) {
        return NULL;
    }
    if (sample->hash == 0 && cfl_list_size(&sample->labels) > 0) {
        sample->hash = compute_metric_hash(map, sample);
    }
    if (sample->otlp_metadata == NULL) {
        sample->otlp_metadata = cfl_kvlist_create();
        if (sample->otlp_metadata && cmt_otlp_capture_labels(map, sample) != 0) {
            return NULL;
        }
    }
    return sample->otlp_metadata;
}

/* Keep telemetry attributes typed; string labels remain available to native exporters. */
static int clone_point_attributes(struct cfl_kvlist *metadata,
                                  Opentelemetry__Proto__Common__V1__KeyValue **attributes,
                                  size_t count)
{
    struct cfl_kvlist *copy;
    size_t index;
    int result;

    copy = cfl_kvlist_create();
    if (copy == NULL) {
        return -1;
    }
    for (index = 0; index < count; index++) {
        if (attributes[index] != NULL &&
            (attributes[index]->value == NULL ||
             attributes[index]->value->value_case ==
             OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE__NOT_SET)) {
            continue;
        }
        result = clone_kvlist_entry(copy, attributes[index]);
        if (result == CLONE_UNSUPPORTED_VALUE) {
            /* A partial typed tree would change the attributes. Retain the
             * label-derived representation when any nested value is absent. */
            cfl_kvlist_destroy(copy);
            return 0;
        }
        if (attributes[index] == NULL || result != 0) {
            cfl_kvlist_destroy(copy);
            return -1;
        }
    }
    if (cfl_kvlist_insert_kvlist(metadata, "attributes", copy) != 0) {
        cfl_kvlist_destroy(copy);
        return -1;
    }
    return 0;
}

static int clone_exemplars_to_kvlist(struct cfl_kvlist *target,
                                     Opentelemetry__Proto__Metrics__V1__Exemplar **exemplars,
                                     size_t exemplar_count)
{
    size_t index;
    size_t entry_index;
    int result;
    struct cfl_array *array;
    struct cfl_kvlist *entry;
    struct cfl_kvlist *filtered_attributes;

    if (target == NULL || exemplars == NULL || exemplar_count == 0) {
        return 0;
    }

    array = cfl_array_create(exemplar_count);
    if (array == NULL) {
        return -1;
    }

    for (index = 0 ; index < exemplar_count ; index++) {
        entry = cfl_kvlist_create();
        if (entry == NULL) {
            cfl_array_destroy(array);
            return -1;
        }

        result = cfl_kvlist_insert_uint64(entry, "time_unix_nano", exemplars[index]->time_unix_nano);
        if (result != 0) {
            cfl_kvlist_destroy(entry);
            cfl_array_destroy(array);
            return -1;
        }

        if (exemplars[index]->span_id.len > 0) {
            result = cfl_kvlist_insert_bytes(entry, "span_id",
                                             (char *) exemplars[index]->span_id.data,
                                             exemplars[index]->span_id.len, CFL_FALSE);
            if (result != 0) {
                cfl_kvlist_destroy(entry);
                cfl_array_destroy(array);
                return -1;
            }
        }

        if (exemplars[index]->trace_id.len > 0) {
            result = cfl_kvlist_insert_bytes(entry, "trace_id",
                                             (char *) exemplars[index]->trace_id.data,
                                             exemplars[index]->trace_id.len, CFL_FALSE);
            if (result != 0) {
                cfl_kvlist_destroy(entry);
                cfl_array_destroy(array);
                return -1;
            }
        }

        if (exemplars[index]->value_case == OPENTELEMETRY__PROTO__METRICS__V1__EXEMPLAR__VALUE_AS_DOUBLE) {
            result = cfl_kvlist_insert_double(entry, "as_double", exemplars[index]->as_double);
            if (result != 0) {
                cfl_kvlist_destroy(entry);
                cfl_array_destroy(array);
                return -1;
            }
        }
        else if (exemplars[index]->value_case == OPENTELEMETRY__PROTO__METRICS__V1__EXEMPLAR__VALUE_AS_INT) {
            result = cfl_kvlist_insert_int64(entry, "as_int", exemplars[index]->as_int);
            if (result != 0) {
                cfl_kvlist_destroy(entry);
                cfl_array_destroy(array);
                return -1;
            }
        }

        if (exemplars[index]->n_filtered_attributes > 0) {
            filtered_attributes = cfl_kvlist_create();
            if (filtered_attributes == NULL) {
                cfl_kvlist_destroy(entry);
                cfl_array_destroy(array);
                return -1;
            }

            for (entry_index = 0 ; entry_index < exemplars[index]->n_filtered_attributes ; entry_index++) {
                result = clone_kvlist_entry(filtered_attributes, exemplars[index]->filtered_attributes[entry_index]);
                if (result != 0) {
                    cfl_kvlist_destroy(filtered_attributes);
                    cfl_kvlist_destroy(entry);
                    cfl_array_destroy(array);
                    return -1;
                }
            }

            result = cfl_kvlist_insert_kvlist(entry, "filtered_attributes", filtered_attributes);
            if (result != 0) {
                cfl_kvlist_destroy(filtered_attributes);
                cfl_kvlist_destroy(entry);
                cfl_array_destroy(array);
                return -1;
            }
        }

        result = cfl_array_append_kvlist(array, entry);
        if (result != 0) {
            cfl_kvlist_destroy(entry);
            cfl_array_destroy(array);
            return -1;
        }
    }

    result = cfl_kvlist_insert_array(target, "exemplars", array);
    if (result != 0) {
        cfl_array_destroy(array);
        return -1;
    }

    return 0;
}

static int append_new_metric_label_value(struct cmt_metric *metric, char *name, size_t length)
{
    struct cmt_map_label *label;

    label = create_label(name, length);

    if (label == NULL) {
        return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
    }

    cfl_list_add(&label->_head, &metric->labels);

    return CMT_DECODE_OPENTELEMETRY_SUCCESS;
}

static int decode_data_point_labels(struct cmt *cmt,
                                    struct cmt_map *map,
                                    struct cmt_label_index *label_index_map,
                                    struct cmt_metric *metric,
                                    size_t attribute_count,
                                    Opentelemetry__Proto__Common__V1__KeyValue **attribute_list)
{
    char                                        dummy_label_value[32];
    void                                      **value_index_list;
    size_t                                      alloc_count;
    size_t                                      attribute_index;
    size_t                                      map_label_index;
    size_t                                      map_label_count;
    size_t                                      present_count;
    size_t                                      label_index;
    Opentelemetry__Proto__Common__V1__KeyValue *attribute;
    int                                         result;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;
    present_count = 0;

    if (attribute_count == 0) {
        return result;
    }

    if (attribute_list == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    map_label_count = label_index_map->key_count;
    if (attribute_count > SIZE_MAX - map_label_count) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    alloc_count = map_label_count + attribute_count;
    value_index_list = calloc(alloc_count, sizeof(void *));

    if (value_index_list == NULL) {
        return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
    }

    for (attribute_index = 0 ;
         result == CMT_DECODE_OPENTELEMETRY_SUCCESS &&
         attribute_index < attribute_count ;
         attribute_index++) {

        attribute = attribute_list[attribute_index];
        if (attribute == NULL || attribute->key == NULL || attribute->key[0] == '\0') {
            result = CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
            break;
        }

        if (!cmt_label_index_lookup(label_index_map, attribute->key, &label_index) &&
            cmt_label_index_append(label_index_map, map, attribute->key,
                                   &label_index) != 0) {
            result = CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
            break;
        }

        if (label_index >= alloc_count) {
            result = CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
            break;
        }

        if (value_index_list[label_index] == NULL) {
            present_count++;
        }

        value_index_list[label_index] = (void *) attribute;
    }

    map_label_count = label_index_map->key_count;

    /*
     * The keys this point does not carry take one placeholder label each.
     * Without a limit, points that each bring keys of their own make the
     * labels of a metric grow with the square of the number of points.
     */
    if (result == CMT_DECODE_OPENTELEMETRY_SUCCESS &&
        map_label_count - present_count > CMT_DECODE_OPENTELEMETRY_MAX_ABSENT_LABELS) {
        result = CMT_DECODE_OPENTELEMETRY_LABEL_LIMIT_ERROR;
    }

    for (map_label_index = 0 ;
         result == CMT_DECODE_OPENTELEMETRY_SUCCESS &&
         map_label_index < map_label_count ;
         map_label_index++) {

        if (map_label_index >= alloc_count) {
            result = CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
            break;
        }

        if (value_index_list[map_label_index] != NULL) {
            attribute = (Opentelemetry__Proto__Common__V1__KeyValue *)
                            value_index_list[map_label_index];

            if (attribute->value == NULL) {
                result = append_new_metric_label_value(metric, NULL, 0);
                continue;
            }

            if (attribute->value->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_STRING_VALUE) {
                if (attribute->value->string_value == NULL) {
                    result = append_new_metric_label_value(metric, NULL, 0);
                }
                else {
                    result = append_new_metric_label_value(metric,
                                                           attribute->value->string_value,
                                                           (size_t) -1);
                }
            }
            else if (attribute->value->value_case ==
                     OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_STRING_VALUE_STRINDEX) {
                result = append_new_metric_label_value(metric, NULL, 0);
            }
            else if (attribute->value->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_BYTES_VALUE) {
                if (attribute->value->bytes_value.data == NULL &&
                    attribute->value->bytes_value.len > 0) {
                    result = CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
                }
                else {
                    result = append_new_metric_label_value(metric,
                                                           attribute->value->bytes_value.data != NULL ?
                                                           (char *) attribute->value->bytes_value.data : "",
                                                           attribute->value->bytes_value.len);
                }
            }
            else if (attribute->value->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_BOOL_VALUE) {
                snprintf(dummy_label_value, sizeof(dummy_label_value) - 1, "%d", attribute->value->bool_value);

                result = append_new_metric_label_value(metric, dummy_label_value, (size_t) -1);
            }
            else if (attribute->value->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_INT_VALUE) {
                snprintf(dummy_label_value, sizeof(dummy_label_value) - 1, "%" PRIi64, attribute->value->int_value);

                result = append_new_metric_label_value(metric, dummy_label_value, (size_t) -1);
            }
            else if (attribute->value->value_case == OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_DOUBLE_VALUE) {
                snprintf(dummy_label_value, sizeof(dummy_label_value) - 1, "%.17g", attribute->value->double_value);

                result = append_new_metric_label_value(metric, dummy_label_value, (size_t) -1);
            }
            else {
                result = append_new_metric_label_value(metric, NULL, 0);
            }
        }
        else {
            result = append_new_metric_label_value(metric, NULL, 0);
        }
    }

    free(value_index_list);

    return result;
}

/* A repeated label-less point replaces the static sample's previous point. */
static void reset_static_data_point(struct cmt_map *map)
{
    struct cmt_metric *metric;
    struct cmt_histogram *histogram;

    metric = &map->metric;

    if (metric->otlp_metadata != NULL) {
        cfl_kvlist_destroy(metric->otlp_metadata);
        metric->otlp_metadata = NULL;
    }

    if (map->type == CMT_HISTOGRAM && metric->hist_buckets != NULL) {
        histogram = (struct cmt_histogram *) map->parent;
        memset(metric->hist_buckets, 0,
               sizeof(uint64_t) * (histogram->buckets->count + 1));
    }
    else if (map->type == CMT_SUMMARY && metric->sum_quantiles != NULL) {
        memset(metric->sum_quantiles, 0,
               sizeof(uint64_t) * metric->sum_quantiles_count);
    }
}

static int decode_numerical_data_point(struct cmt *cmt,
                                       struct cmt_map *map,
                                       struct cmt_label_index *label_index_map,
                                       Opentelemetry__Proto__Metrics__V1__NumberDataPoint *data_point)
{
    int                static_metric_detected;
    struct cmt_metric *sample;
    int                result;

    static_metric_detected = CMT_FALSE;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;

    if (data_point->n_attributes == 0) {
        /* Label-less points always target the static sample, the last
         * one wins, as released versions behave. */
        static_metric_detected = CMT_TRUE;
    }

    if (static_metric_detected == CMT_FALSE) {
        sample = calloc(1, sizeof(struct cmt_metric));

        if (sample == NULL) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }

        cfl_list_init(&sample->labels);

        result = decode_data_point_labels(cmt,
                                          map,
                                          label_index_map,
                                          sample,
                                          data_point->n_attributes,
                                          data_point->attributes);

        if (result) {
            destroy_label_list(&sample->labels);

            free(sample);
        }
        else {
            cfl_list_add(&sample->_head, &map->metrics);
        }
    }
    else {
        sample = &map->metric;
        if (map->metric_static_set) {
            reset_static_data_point(map);
        }
        map->metric_static_set = CMT_TRUE;
    }

    if (result == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        struct cfl_kvlist *point_metadata;
        int number_value_case;

        number_value_case = -1;

        if (data_point->value_case == OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT) {
            number_value_case = OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT;

            if (map->type == CMT_COUNTER &&
                ((struct cmt_counter *) map->parent)->allow_reset == CMT_FALSE &&
                data_point->as_int < 0) {
                cmt_metric_set_double(sample, data_point->time_unix_nano, 0.0);
            }
            else {
                cmt_metric_set_int64(sample, data_point->time_unix_nano, data_point->as_int);
            }
        }
        else if (data_point->value_case == OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_DOUBLE) {
            number_value_case = OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_DOUBLE;
            cmt_metric_set_double(sample, data_point->time_unix_nano, data_point->as_double);
        }
        else {
            return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
        }

        point_metadata = get_or_create_data_point_metadata_context(cmt, map, sample, data_point->time_unix_nano);
        if (point_metadata == NULL || clone_point_attributes(point_metadata, data_point->attributes,
                                                            data_point->n_attributes) != 0) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }
        if (point_metadata != NULL) {
            cfl_kvlist_insert_uint64(point_metadata, "start_time_unix_nano", data_point->start_time_unix_nano);
            cfl_kvlist_insert_uint64(point_metadata, "flags", data_point->flags);
            if (number_value_case == OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT) {
                cfl_kvlist_insert_string(point_metadata, "number_value_case", "int");
            }
            else {
                cfl_kvlist_insert_string(point_metadata, "number_value_case", "double");
            }
            clone_exemplars_to_kvlist(point_metadata, data_point->exemplars, data_point->n_exemplars);
        }

        if (data_point->start_time_unix_nano > 0) {
            cmt_metric_set_start_timestamp(sample, data_point->start_time_unix_nano);
        }
        else {
            cmt_metric_unset_start_timestamp(sample);
        }
    }

    return result;
}

static int decode_numerical_data_point_list(struct cmt *cmt,
                                            struct cmt_map *map,
                                            size_t data_point_count,
                                            Opentelemetry__Proto__Metrics__V1__NumberDataPoint **data_point_list)
{
    struct cmt_label_index label_index_map;
    size_t index;
    int    result;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;

    if (data_point_count > 0 && data_point_list == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    if (cmt_label_index_init(&label_index_map, map) != 0) {
        return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
    }

    for (index = 0 ;
         result == 0 &&
         index < data_point_count ; index++) {
        if (data_point_list[index] == NULL) {
            result = CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
            break;
        }

        result = decode_numerical_data_point(cmt, map, &label_index_map,
                                             data_point_list[index]);
    }

    cmt_label_index_destroy(&label_index_map);

    return result;
}

static int decode_summary_data_point(struct cmt *cmt,
                                     struct cmt_map *map,
                                     struct cmt_label_index *label_index_map,
                                     Opentelemetry__Proto__Metrics__V1__SummaryDataPoint *data_point)
{
    int                 static_metric_detected;
    struct cmt_summary *summary;
    struct cmt_metric  *sample;
    int                 result;
    size_t              index;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;

    summary = (struct cmt_summary *) map->parent;

    if (data_point->n_quantile_values > 0 && data_point->quantile_values == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    if (summary->quantiles == NULL) {
        summary->quantiles = calloc(data_point->n_quantile_values,
                                    sizeof(double));

        if (summary->quantiles == NULL) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }

        summary->quantiles_count = data_point->n_quantile_values;

        for (index = 0 ;
             index < data_point->n_quantile_values ;
             index++) {
            if (data_point->quantile_values[index] == NULL) {
                return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
            }

            summary->quantiles[index] = data_point->quantile_values[index]->quantile;
        }
    }
    else {
        /* the quantile layout is defined by the first data point and every
         * sample is sized and read using it
         */
        if (data_point->n_quantile_values != summary->quantiles_count) {
            return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
        }

        for (index = 0 ;
             index < data_point->n_quantile_values ;
             index++) {
            if (data_point->quantile_values[index] == NULL ||
                data_point->quantile_values[index]->quantile !=
                summary->quantiles[index]) {
                return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
            }
        }
    }

    static_metric_detected = CMT_FALSE;

    if (data_point->n_attributes == 0) {
        /* Label-less points always target the static sample, the last
         * one wins, as released versions behave. */
        static_metric_detected = CMT_TRUE;
    }

    if (static_metric_detected == CMT_FALSE) {
        sample = calloc(1, sizeof(struct cmt_metric));

        if (sample == NULL) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }

        cfl_list_init(&sample->labels);

        result = decode_data_point_labels(cmt,
                                          map,
                                          label_index_map,
                                          sample,
                                          data_point->n_attributes,
                                          data_point->attributes);

        if (result) {
            destroy_label_list(&sample->labels);

            free(sample);

            return result;
        }
        else {
            cfl_list_add(&sample->_head, &map->metrics);
        }
    }
    else {
        sample = &map->metric;
        if (map->metric_static_set) {
            reset_static_data_point(map);
        }
        map->metric_static_set = CMT_TRUE;
    }

    if (result == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        struct cfl_kvlist *point_metadata;

        if (cmt_atomic_load(&sample->sum_quantiles_set) == CMT_FALSE) {
            sample->sum_quantiles = calloc(summary->quantiles_count,
                                           sizeof(uint64_t));

            if (sample->sum_quantiles == NULL) {
                return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
            }

            cmt_atomic_store(&sample->sum_quantiles_set, CMT_TRUE);
            sample->sum_quantiles_count = summary->quantiles_count;
        }

        for (index = 0 ;
             index < data_point->n_quantile_values ;
             index++) {
            cmt_summary_quantile_set(sample, data_point->time_unix_nano,
                                     index, data_point->quantile_values[index]->value);
        }

        cmt_summary_sum_set(sample, data_point->time_unix_nano, data_point->sum);
        cmt_summary_count_set(sample, data_point->time_unix_nano,
                              data_point->count);

        point_metadata = get_or_create_data_point_metadata_context(cmt, map, sample, data_point->time_unix_nano);
        if (point_metadata == NULL || clone_point_attributes(point_metadata, data_point->attributes,
                                                            data_point->n_attributes) != 0) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }
        if (point_metadata != NULL) {
            cfl_kvlist_insert_uint64(point_metadata, "start_time_unix_nano", data_point->start_time_unix_nano);
            cfl_kvlist_insert_uint64(point_metadata, "flags", data_point->flags);
        }

        if (data_point->start_time_unix_nano > 0) {
            cmt_metric_set_start_timestamp(sample, data_point->start_time_unix_nano);
        }
        else {
            cmt_metric_unset_start_timestamp(sample);
        }
    }

    return result;
}

static int decode_summary_data_point_list(struct cmt *cmt,
                                          struct cmt_map *map,
                                          size_t data_point_count,
                                          Opentelemetry__Proto__Metrics__V1__SummaryDataPoint **data_point_list)
{
    struct cmt_label_index label_index_map;
    size_t index;
    int    result;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;

    if (data_point_count > 0 && data_point_list == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    if (cmt_label_index_init(&label_index_map, map) != 0) {
        return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
    }

    for (index = 0 ;
         result == CMT_DECODE_OPENTELEMETRY_SUCCESS &&
         index < data_point_count ; index++) {
        if (data_point_list[index] == NULL) {
            result = CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
            break;
        }

        result = decode_summary_data_point(cmt, map, &label_index_map,
                                           data_point_list[index]);
    }

    cmt_label_index_destroy(&label_index_map);

    return result;
}

static int decode_histogram_data_point(struct cmt *cmt,
                                       struct cmt_map *map,
                                       struct cmt_label_index *label_index_map,
                                       Opentelemetry__Proto__Metrics__V1__HistogramDataPoint *data_point)
{
    int                   static_metric_detected;
    struct cmt_histogram *histogram;
    uint64_t cumulative = 0;
    struct cmt_metric    *sample;
    int                   result;
    size_t                index;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;

    histogram = (struct cmt_histogram *) map->parent;

    if (data_point->n_explicit_bounds > 0 && data_point->explicit_bounds == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    if (data_point->n_bucket_counts > 0 && data_point->bucket_counts == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    if (data_point->n_bucket_counts > INT_MAX) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    /* bucket_counts carries one entry per bound plus the +Inf bucket, it can
     * only be empty when explicit_bounds is empty too
     */
    if ((data_point->n_bucket_counts > 0 || data_point->n_explicit_bounds > 0) &&
        data_point->n_bucket_counts != data_point->n_explicit_bounds + 1) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    if (histogram->buckets == NULL) {
        histogram->buckets = cmt_histogram_buckets_create_size(data_point->explicit_bounds,
                                                               data_point->n_explicit_bounds);

        if (histogram->buckets == NULL) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }
    }
    else {
        /* the bucket layout is defined by the first data point and every
         * sample is sized and read using it
         */
        if (data_point->n_explicit_bounds != histogram->buckets->count) {
            return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
        }

        for (index = 0 ;
             index < data_point->n_explicit_bounds ;
             index++) {
            if (data_point->explicit_bounds[index] !=
                histogram->buckets->upper_bounds[index]) {
                return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
            }
        }
    }

    static_metric_detected = CMT_FALSE;

    if (data_point->n_attributes == 0) {
        /* Label-less points always target the static sample, the last
         * one wins, as released versions behave. */
        static_metric_detected = CMT_TRUE;
    }

    if (static_metric_detected == CMT_FALSE) {
        sample = calloc(1, sizeof(struct cmt_metric));

        if (sample == NULL) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }

        cfl_list_init(&sample->labels);

        result = decode_data_point_labels(cmt,
                                          map,
                                          label_index_map,
                                          sample,
                                          data_point->n_attributes,
                                          data_point->attributes);

        if (result != 0) {
            destroy_label_list(&sample->labels);

            free(sample);

            return result;
        }
        else {
            cfl_list_add(&sample->_head, &map->metrics);
        }
    }
    else {
        sample = &map->metric;
        if (map->metric_static_set) {
            reset_static_data_point(map);
        }
        map->metric_static_set = CMT_TRUE;
    }

    if (result == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        struct cfl_kvlist *point_metadata;

        if (sample->hist_buckets == NULL) {
            /* size the storage from the metric layout, the encoders read
             * buckets->count + 1 entries even when the data point carries
             * fewer bucket counts
             */
            sample->hist_buckets = calloc(histogram->buckets->count + 1,
                                          sizeof(uint64_t));

            if (sample->hist_buckets == NULL) {
                return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
            }
        }

        for (index = 0 ;
             index < data_point->n_bucket_counts;
             index++) {
            if (UINT64_MAX - cumulative < data_point->bucket_counts[index]) {
                return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
            }
            cumulative += data_point->bucket_counts[index];
            cmt_metric_hist_set(sample, data_point->time_unix_nano, index, cumulative);
        }

        cmt_metric_hist_sum_set(sample, data_point->time_unix_nano,
                                data_point->sum);
        cmt_metric_hist_count_set(sample, data_point->time_unix_nano,
                                  data_point->count);

        point_metadata = get_or_create_data_point_metadata_context(cmt, map, sample, data_point->time_unix_nano);
        if (point_metadata == NULL || clone_point_attributes(point_metadata, data_point->attributes,
                                                            data_point->n_attributes) != 0) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }
        if (point_metadata != NULL) {
            cfl_kvlist_insert_uint64(point_metadata, "start_time_unix_nano", data_point->start_time_unix_nano);
            cfl_kvlist_insert_uint64(point_metadata, "flags", data_point->flags);
            cfl_kvlist_insert_bool(point_metadata, "has_sum", data_point->has_sum ? CFL_TRUE : CFL_FALSE);
            if (data_point->has_min) {
                cfl_kvlist_insert_bool(point_metadata, "has_min", CFL_TRUE);
                cfl_kvlist_insert_double(point_metadata, "min", data_point->min);
            }
            if (data_point->has_max) {
                cfl_kvlist_insert_bool(point_metadata, "has_max", CFL_TRUE);
                cfl_kvlist_insert_double(point_metadata, "max", data_point->max);
            }
            clone_exemplars_to_kvlist(point_metadata, data_point->exemplars, data_point->n_exemplars);
        }

        if (data_point->start_time_unix_nano > 0) {
            cmt_metric_set_start_timestamp(sample, data_point->start_time_unix_nano);
        }
        else {
            cmt_metric_unset_start_timestamp(sample);
        }
    }

    return result;
}

static int decode_histogram_data_point_list(struct cmt *cmt,
                                            struct cmt_map *map,
                                            size_t data_point_count,
                                            Opentelemetry__Proto__Metrics__V1__HistogramDataPoint **data_point_list)
{
    struct cmt_label_index label_index_map;
    size_t index;
    int    result;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;

    if (data_point_count > 0 && data_point_list == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    if (cmt_label_index_init(&label_index_map, map) != 0) {
        return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
    }

    for (index = 0 ;
         result == 0 &&
         index < data_point_count ; index++) {
        if (data_point_list[index] == NULL) {
            result = CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
            break;
        }

        result = decode_histogram_data_point(cmt, map, &label_index_map,
                                             data_point_list[index]);
    }

    cmt_label_index_destroy(&label_index_map);

    return result;
}

static int decode_counter_entry(struct cmt *cmt,
    void *instance,
    Opentelemetry__Proto__Metrics__V1__Sum *metric)
{
    struct cmt_counter *counter;
    int                 result;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;

    counter = (struct cmt_counter *) instance;

    counter->map->metric_static_set = 0;
    counter->allow_reset = !metric->is_monotonic;

    result = decode_numerical_data_point_list(cmt,
                                              counter->map,
                                              metric->n_data_points,
                                              metric->data_points);

    if (result == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        if (metric->aggregation_temporality == OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_DELTA) {
            counter->aggregation_type = CMT_AGGREGATION_TYPE_DELTA;
        }
        else  if (metric->aggregation_temporality == OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE) {
            counter->aggregation_type = CMT_AGGREGATION_TYPE_CUMULATIVE;
        }
        else {
            counter->aggregation_type = CMT_AGGREGATION_TYPE_UNSPECIFIED;
        }

    }

    return result;
}

static int decode_gauge_entry(struct cmt *cmt,
    void *instance,
    Opentelemetry__Proto__Metrics__V1__Gauge *metric)
{
    struct cmt_gauge *gauge;
    int               result;

    gauge = (struct cmt_gauge *) instance;

    gauge->map->metric_static_set = 0;

    result = decode_numerical_data_point_list(cmt,
                                              gauge->map,
                                              metric->n_data_points,
                                              metric->data_points);

    return result;
}

static int decode_summary_entry(struct cmt *cmt,
    void *instance,
    Opentelemetry__Proto__Metrics__V1__Summary *metric)
{
    struct cmt_summary *summary;
    int                 result;

    summary = (struct cmt_summary *) instance;

    if (summary->quantiles != NULL) {
        free(summary->quantiles);
    }

    summary->quantiles = NULL;
    summary->quantiles_count = 0;
    summary->map->metric_static_set = 0;

    result = decode_summary_data_point_list(cmt,
                                            summary->map,
                                            metric->n_data_points,
                                            metric->data_points);

    return result;
}

static int decode_histogram_entry(struct cmt *cmt,
    void *instance,
    Opentelemetry__Proto__Metrics__V1__Histogram *metric)
{
    struct cmt_histogram *histogram;
    int                   result;

    histogram = (struct cmt_histogram *) instance;

    /* The histogram is created with the default buckets, which it owns. The
     * layout is defined by the first data point, so release them here and let
     * decode_histogram_data_point() attach the ones from the payload.
     */
    if (histogram->buckets != NULL) {
        cmt_histogram_buckets_destroy(histogram->buckets);
    }

    histogram->buckets = NULL;
    histogram->map->metric_static_set = 0;

    result = decode_histogram_data_point_list(cmt,
                                              histogram->map,
                                              metric->n_data_points,
                                              metric->data_points);

    if (result == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        if (metric->aggregation_temporality == OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_DELTA) {
            histogram->aggregation_type = CMT_AGGREGATION_TYPE_DELTA;
        }
        else  if (metric->aggregation_temporality == OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE) {
            histogram->aggregation_type = CMT_AGGREGATION_TYPE_CUMULATIVE;
        }
        else {
            histogram->aggregation_type = CMT_AGGREGATION_TYPE_UNSPECIFIED;
        }
    }

    return result;
}

static int decode_exponential_histogram_data_point(struct cmt *cmt,
                                                   struct cmt_map *map,
                                                   struct cmt_label_index *label_index_map,
                                                   Opentelemetry__Proto__Metrics__V1__ExponentialHistogramDataPoint *data_point)
{
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogramDataPoint__Buckets *positive;
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogramDataPoint__Buckets *negative;
    uint64_t            *old_positive_buckets;
    uint64_t            *old_negative_buckets;
    uint64_t            *new_positive_buckets;
    uint64_t            *new_negative_buckets;
    struct cmt_metric *sample;
    int                static_metric_detected;
    int                result;
    size_t             index;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;
    positive = data_point->positive;
    negative = data_point->negative;
    new_positive_buckets = NULL;
    new_negative_buckets = NULL;

    if (positive != NULL &&
        positive->n_bucket_counts > 0 &&
        positive->bucket_counts == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    if (negative != NULL &&
        negative->n_bucket_counts > 0 &&
        negative->bucket_counts == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    static_metric_detected = CMT_FALSE;

    if (data_point->n_attributes == 0) {
        /* Label-less points always target the static sample, the last
         * one wins, as released versions behave. */
        static_metric_detected = CMT_TRUE;
    }

    if (static_metric_detected == CMT_FALSE) {
        sample = calloc(1, sizeof(struct cmt_metric));

        if (sample == NULL) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }

        cfl_list_init(&sample->labels);

        result = decode_data_point_labels(cmt,
                                          map,
                                          label_index_map,
                                          sample,
                                          data_point->n_attributes,
                                          data_point->attributes);

        if (result != 0) {
            destroy_label_list(&sample->labels);
            free(sample);
            return result;
        }
        else {
            cfl_list_add(&sample->_head, &map->metrics);
        }
    }
    else {
        sample = &map->metric;
        if (map->metric_static_set) {
            reset_static_data_point(map);
        }
        map->metric_static_set = CMT_TRUE;
    }

    if (positive != NULL && positive->n_bucket_counts > 0) {
        new_positive_buckets = calloc(positive->n_bucket_counts, sizeof(uint64_t));
        if (new_positive_buckets == NULL) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }
        for (index = 0 ; index < positive->n_bucket_counts ; index++) {
            new_positive_buckets[index] = positive->bucket_counts[index];
        }
    }

    if (negative != NULL && negative->n_bucket_counts > 0) {
        new_negative_buckets = calloc(negative->n_bucket_counts, sizeof(uint64_t));
        if (new_negative_buckets == NULL) {
            free(new_positive_buckets);
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }
        for (index = 0 ; index < negative->n_bucket_counts ; index++) {
            new_negative_buckets[index] = negative->bucket_counts[index];
        }
    }

    cmt_metric_exp_hist_lock(sample);

    old_positive_buckets = sample->exp_hist_positive_buckets;
    old_negative_buckets = sample->exp_hist_negative_buckets;

    sample->exp_hist_positive_buckets = new_positive_buckets;
    sample->exp_hist_positive_count =
        positive != NULL ? positive->n_bucket_counts : 0;
    sample->exp_hist_positive_offset =
        positive != NULL ? positive->offset : 0;

    sample->exp_hist_negative_buckets = new_negative_buckets;
    sample->exp_hist_negative_count =
        negative != NULL ? negative->n_bucket_counts : 0;
    sample->exp_hist_negative_offset =
        negative != NULL ? negative->offset : 0;

    sample->exp_hist_scale = data_point->scale;
    sample->exp_hist_zero_count = data_point->zero_count;
    sample->exp_hist_zero_threshold = data_point->zero_threshold;
    cmt_metric_set_exp_hist_count(sample, data_point->count);
    cmt_metric_set_exp_hist_sum(sample, data_point->has_sum ? CMT_TRUE : CMT_FALSE,
                                data_point->sum);
    cmt_metric_set_timestamp(sample, data_point->time_unix_nano);

    cmt_metric_exp_hist_unlock(sample);

    if (old_positive_buckets != NULL) {
        free(old_positive_buckets);
    }
    if (old_negative_buckets != NULL) {
        free(old_negative_buckets);
    }

    {
        struct cfl_kvlist *point_metadata;

        point_metadata = get_or_create_data_point_metadata_context(cmt, map, sample, data_point->time_unix_nano);
        if (point_metadata == NULL || clone_point_attributes(point_metadata, data_point->attributes,
                                                            data_point->n_attributes) != 0) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }
        if (point_metadata != NULL) {
            cfl_kvlist_insert_uint64(point_metadata, "start_time_unix_nano", data_point->start_time_unix_nano);
            cfl_kvlist_insert_uint64(point_metadata, "flags", data_point->flags);
            cfl_kvlist_insert_bool(point_metadata, "has_sum", data_point->has_sum ? CFL_TRUE : CFL_FALSE);
            if (data_point->has_min) {
                cfl_kvlist_insert_bool(point_metadata, "has_min", CFL_TRUE);
                cfl_kvlist_insert_double(point_metadata, "min", data_point->min);
            }
            if (data_point->has_max) {
                cfl_kvlist_insert_bool(point_metadata, "has_max", CFL_TRUE);
                cfl_kvlist_insert_double(point_metadata, "max", data_point->max);
            }
            clone_exemplars_to_kvlist(point_metadata, data_point->exemplars, data_point->n_exemplars);
        }

        if (data_point->start_time_unix_nano > 0) {
            cmt_metric_set_start_timestamp(sample, data_point->start_time_unix_nano);
        }
        else {
            cmt_metric_unset_start_timestamp(sample);
        }
    }

    return result;
}

static int decode_exponential_histogram_data_point_list(
    struct cmt *cmt,
    struct cmt_map *map,
    size_t data_point_count,
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogramDataPoint **data_point_list)
{
    struct cmt_label_index label_index_map;
    size_t index;
    int    result;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;

    if (data_point_count > 0 && data_point_list == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    if (cmt_label_index_init(&label_index_map, map) != 0) {
        return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
    }

    for (index = 0 ;
         result == CMT_DECODE_OPENTELEMETRY_SUCCESS &&
         index < data_point_count ;
         index++) {
        if (data_point_list[index] == NULL) {
            result = CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
            break;
        }

        result = decode_exponential_histogram_data_point(cmt, map, &label_index_map,
                                                         data_point_list[index]);
    }

    cmt_label_index_destroy(&label_index_map);

    return result;
}

static int decode_exponential_histogram_entry(struct cmt *cmt,
    void *instance,
    Opentelemetry__Proto__Metrics__V1__ExponentialHistogram *metric)
{
    struct cmt_exp_histogram *exp_histogram;
    int                       result;

    exp_histogram = (struct cmt_exp_histogram *) instance;

    exp_histogram->map->metric_static_set = 0;

    result = decode_exponential_histogram_data_point_list(cmt,
                                                          exp_histogram->map,
                                                          metric->n_data_points,
                                                          metric->data_points);

    if (result == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        if (metric->aggregation_temporality == OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_DELTA) {
            exp_histogram->aggregation_type = CMT_AGGREGATION_TYPE_DELTA;
        }
        else  if (metric->aggregation_temporality == OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE) {
            exp_histogram->aggregation_type = CMT_AGGREGATION_TYPE_CUMULATIVE;
        }
        else {
            exp_histogram->aggregation_type = CMT_AGGREGATION_TYPE_UNSPECIFIED;
        }
    }

    return result;
}

static int decode_metrics_entry(struct cmt *cmt,
    Opentelemetry__Proto__Metrics__V1__Metric *metric)
{
    char *metric_description;
    char *metric_namespace;
    char *metric_subsystem;
    char *metric_name;
    char *metric_unit;
    struct cmt_map *map;
    void *instance;
    int   result;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;

    if (metric == NULL || metric->name == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    metric_name = metric->name;
    metric_unit = metric->unit;
    metric_namespace = "";
    metric_subsystem = "";
    metric_description = metric->description;

    if (metric_description == NULL) {
        metric_description = "-";
    }
    else if (strlen(metric_description) == 0) {
        metric_description = "-";
    }

    if (metric->data_case == OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_SUM) {
        if (metric->sum == NULL) {
            return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
        }

        instance = cmt_counter_create(cmt,
                                      metric_namespace,
                                      metric_subsystem,
                                      metric_name,
                                      metric_description,
                                      0, NULL);

        if (instance == NULL) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }

        map = ((struct cmt_counter *) instance)->map;
        result = decode_metric_unit(map, metric_unit);
        if (result != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
            cmt_counter_destroy(instance);
            return result;
        }

        result = decode_counter_entry(cmt, instance, metric->sum);

        if (result) {
            cmt_counter_destroy(instance);
        }
        else if (metric->n_metadata > 0) {
            struct cfl_kvlist *metric_context;
            struct cfl_kvlist *metric_metadata;
            size_t index;

            metric_context = get_or_create_metric_metadata_context(cmt, ((struct cmt_counter *) instance)->map);
            if (metric_context != NULL) {
                metric_metadata = get_or_create_external_metadata_kvlist(metric_context, "metadata");
                if (metric_metadata != NULL) {
                    for (index = 0; index < metric->n_metadata; index++) {
                        clone_kvlist_entry(metric_metadata, metric->metadata[index]);
                    }
                }
            }
        }
    }
    else if (metric->data_case == OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_GAUGE) {
        if (metric->gauge == NULL) {
            return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
        }

        instance = cmt_gauge_create(cmt,
                                    metric_namespace,
                                    metric_subsystem,
                                    metric_name,
                                    metric_description,
                                    0, NULL);

        if (instance == NULL) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }

        map = ((struct cmt_gauge *) instance)->map;
        result = decode_metric_unit(map, metric_unit);
        if (result != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
            cmt_gauge_destroy(instance);
            return result;
        }

        result = decode_gauge_entry(cmt, instance, metric->gauge);

        if (result) {
            cmt_gauge_destroy(instance);
        }
        else if (metric->n_metadata > 0) {
            struct cfl_kvlist *metric_context;
            struct cfl_kvlist *metric_metadata;
            size_t index;

            metric_context = get_or_create_metric_metadata_context(cmt, ((struct cmt_gauge *) instance)->map);
            if (metric_context != NULL) {
                metric_metadata = get_or_create_external_metadata_kvlist(metric_context, "metadata");
                if (metric_metadata != NULL) {
                    for (index = 0; index < metric->n_metadata; index++) {
                        clone_kvlist_entry(metric_metadata, metric->metadata[index]);
                    }
                }
            }
        }
    }
    else if (metric->data_case == OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_SUMMARY) {
        if (metric->summary == NULL) {
            return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
        }

        instance = cmt_summary_create(cmt,
                                      metric_namespace,
                                      metric_subsystem,
                                      metric_name,
                                      metric_description,
                                      1, (double []) { 0.0 },
                                      0, NULL);

        if (instance == NULL) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }

        map = ((struct cmt_summary *) instance)->map;
        result = decode_metric_unit(map, metric_unit);
        if (result != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
            cmt_summary_destroy(instance);
            return result;
        }

        /* We are forced to create at least one quantile by the constructor but we
         * don't know the details about it at the moment so we just leave it "open"
         */

        result = decode_summary_entry(cmt, instance, metric->summary);

        if (result) {
            cmt_summary_destroy(instance);
        }
        else if (metric->n_metadata > 0) {
            struct cfl_kvlist *metric_context;
            struct cfl_kvlist *metric_metadata;
            size_t index;

            metric_context = get_or_create_metric_metadata_context(cmt, ((struct cmt_summary *) instance)->map);
            if (metric_context != NULL) {
                metric_metadata = get_or_create_external_metadata_kvlist(metric_context, "metadata");
                if (metric_metadata != NULL) {
                    for (index = 0; index < metric->n_metadata; index++) {
                        clone_kvlist_entry(metric_metadata, metric->metadata[index]);
                    }
                }
            }
        }
    }
    else if (metric->data_case == OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_HISTOGRAM) {
        if (metric->histogram == NULL) {
            return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
        }

        instance = cmt_histogram_create(cmt,
                                        metric_namespace,
                                        metric_subsystem,
                                        metric_name,
                                        metric_description,
                                        NULL,
                                        0, NULL);

        if (instance == NULL) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }

        map = ((struct cmt_histogram *) instance)->map;
        result = decode_metric_unit(map, metric_unit);
        if (result != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
            cmt_histogram_destroy(instance);
            return result;
        }

        result = decode_histogram_entry(cmt, instance, metric->histogram);

        if (result) {
            cmt_histogram_destroy(instance);
        }
        else if (metric->n_metadata > 0) {
            struct cfl_kvlist *metric_context;
            struct cfl_kvlist *metric_metadata;
            size_t index;

            metric_context = get_or_create_metric_metadata_context(cmt, ((struct cmt_histogram *) instance)->map);
            if (metric_context != NULL) {
                metric_metadata = get_or_create_external_metadata_kvlist(metric_context, "metadata");
                if (metric_metadata != NULL) {
                    for (index = 0; index < metric->n_metadata; index++) {
                        clone_kvlist_entry(metric_metadata, metric->metadata[index]);
                    }
                }
            }
        }
    }
    else if (metric->data_case == OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_EXPONENTIAL_HISTOGRAM) {
        if (metric->exponential_histogram == NULL) {
            return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
        }

        instance = cmt_exp_histogram_create(cmt,
                                            metric_namespace,
                                            metric_subsystem,
                                            metric_name,
                                            metric_description,
                                            0, NULL);

        if (instance == NULL) {
            return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }

        map = ((struct cmt_exp_histogram *) instance)->map;
        result = decode_metric_unit(map, metric_unit);
        if (result != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
            cmt_exp_histogram_destroy(instance);
            return result;
        }

        result = decode_exponential_histogram_entry(cmt,
                                                    instance,
                                                    metric->exponential_histogram);

        if (result) {
            cmt_exp_histogram_destroy(instance);
        }
        else if (metric->n_metadata > 0) {
            struct cfl_kvlist *metric_context;
            struct cfl_kvlist *metric_metadata;
            size_t index;

            metric_context = get_or_create_metric_metadata_context(cmt, ((struct cmt_exp_histogram *) instance)->map);
            if (metric_context != NULL) {
                metric_metadata = get_or_create_external_metadata_kvlist(metric_context, "metadata");
                if (metric_metadata != NULL) {
                    for (index = 0; index < metric->n_metadata; index++) {
                        clone_kvlist_entry(metric_metadata, metric->metadata[index]);
                    }
                }
            }
        }
    }
    else {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    return result;
}

static int decode_scope_metadata_and_attributes(struct cfl_kvlist *external_metadata,
    Opentelemetry__Proto__Common__V1__InstrumentationScope *scope)
{
    struct cfl_kvlist *attributes;
    struct cfl_kvlist *metadata;
    int                result;
    size_t             index;
    struct cfl_kvlist *root;

    root = get_or_create_external_metadata_kvlist(external_metadata, "scope");

    if (root == NULL) {
        return -1;
    }

    metadata = get_or_create_external_metadata_kvlist(root, "metadata");

    if (metadata == NULL) {
        return -2;
    }

    attributes = get_or_create_external_metadata_kvlist(root, "attributes");

    if (attributes == NULL) {
        return -3;
    }

    if (scope == NULL) {
        return 0;
    }

    if (scope->name != NULL) {
        result = cfl_kvlist_insert_string(metadata, "name", scope->name);

        if (result != 0) {
            return -4;
        }
    }

    if (scope->version != NULL) {
        result = cfl_kvlist_insert_string(metadata, "version", scope->version);

        if (result != 0) {
            return -5;
        }
    }

    result = cfl_kvlist_insert_int64(metadata, "dropped_attributes_count", scope->dropped_attributes_count);

    if (result != 0) {
        return -6;
    }

    for (index = 0 ;
         result == CMT_DECODE_OPENTELEMETRY_SUCCESS &&
         index < scope->n_attributes ;
         index++) {
         result = clone_kvlist_entry(attributes,
                                     scope->attributes[index]);
    }

    if (result != 0) {
        return -7;
    }

    return 0;
}

static int decode_scope_metrics_metadata(struct cfl_kvlist *external_metadata,
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *scope_metrics)
{
    struct cfl_kvlist *scope_metrics_metadata;
    struct cfl_kvlist *scope_metrics_root;
    int                result;

    scope_metrics_root = get_or_create_external_metadata_kvlist(external_metadata, "scope_metrics");

    if (scope_metrics_root == NULL) {
        return -1;
    }

    scope_metrics_metadata = get_or_create_external_metadata_kvlist(scope_metrics_root, "metadata");

    if (scope_metrics_metadata == NULL) {
        return -2;
    }

    if (scope_metrics == NULL) {
        return 0;
    }

    if (scope_metrics->schema_url != NULL) {
        result = cfl_kvlist_insert_string(scope_metrics_metadata, "schema_url", scope_metrics->schema_url);

        if (result != 0) {
            return -3;
        }
    }

    return 0;
}

static int decode_scope_metrics_entry(struct cfl_list *context_list,
    Opentelemetry__Proto__Metrics__V1__ScopeMetrics *metrics)
{
    struct cmt *context;
    int         result;
    size_t      index;

    if (metrics == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    context = cmt_create();

    if (context == NULL) {
        return CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
    }

    cfl_list_add(&context->_head, context_list);

    result = cfl_kvlist_insert_string(context->internal_metadata,
                                      "producer",
                                      "opentelemetry");

    if (result != 0) {
        result = CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
    }

    if (result == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        result = decode_scope_metadata_and_attributes(context->external_metadata,
                                                      metrics->scope);

        if (result != 0) {
            result = CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }
    }

    if (result == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        result = decode_scope_metrics_metadata(context->external_metadata,
                                               metrics);

        if (result != 0) {
            result = CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
        }
    }

    if (result != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        return result;
    }

    if (metrics->n_metrics > 0 && metrics->metrics == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    for (index = 0 ;
         result == CMT_DECODE_OPENTELEMETRY_SUCCESS &&
         index < metrics->n_metrics ;
         index++) {
        result = decode_metrics_entry(context,
                                      metrics->metrics[index]);
    }

    return result;
}


static int decode_resource_metadata_and_attributes(struct cfl_kvlist *external_metadata,
    Opentelemetry__Proto__Resource__V1__Resource *resource)
{
    struct cfl_kvlist *attributes;
    struct cfl_kvlist *metadata;
    int                result;
    size_t             index;
    struct cfl_kvlist *root;

    root = get_or_create_external_metadata_kvlist(external_metadata, "resource");

    if (root == NULL) {
        return -1;
    }

    metadata = get_or_create_external_metadata_kvlist(root, "metadata");

    if (metadata == NULL) {
        return -2;
    }

    attributes = get_or_create_external_metadata_kvlist(root, "attributes");

    if (attributes == NULL) {
        return -3;
    }

    if (resource == NULL) {
        return 0;
    }

    result = cfl_kvlist_insert_int64(metadata, "dropped_attributes_count", (int64_t) resource->dropped_attributes_count);

    if (result != 0) {
        return -4;
    }

    for (index = 0 ;
         result == CMT_DECODE_OPENTELEMETRY_SUCCESS &&
         index < resource->n_attributes ;
         index++) {
         result = clone_kvlist_entry(attributes,
                                     resource->attributes[index]);
    }

    if (result != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        return -5;
    }

    return 0;
}

static int decode_resource_metrics_metadata(struct cfl_kvlist *external_metadata,
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *resource_metrics)
{
    struct cfl_kvlist *resource_metrics_metadata;
    struct cfl_kvlist *resource_metrics_root;
    int                result;

    resource_metrics_root = get_or_create_external_metadata_kvlist(external_metadata, "resource_metrics");

    if (resource_metrics_root == NULL) {
        return -1;
    }

    resource_metrics_metadata = get_or_create_external_metadata_kvlist(resource_metrics_root, "metadata");

    if (resource_metrics_metadata == NULL) {
        return -2;
    }

    if (resource_metrics == NULL) {
        return 0;
    }

    if (resource_metrics->schema_url != NULL) {
        result = cfl_kvlist_insert_string(resource_metrics_metadata, "schema_url", resource_metrics->schema_url);

        if (result != 0) {
            return -3;
        }
    }

    return 0;
}

static int decode_resource_metrics_entry(
    struct cfl_list *context_list,
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *resource_metrics)
{
    struct cmt *context;
    int         result;
    size_t      index;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;

    if (resource_metrics == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    if (resource_metrics->n_scope_metrics > 0 &&
        resource_metrics->scope_metrics == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    for (index = 0 ;
         result == CMT_DECODE_OPENTELEMETRY_SUCCESS &&
         index < resource_metrics->n_scope_metrics ;
         index++) {
        result = decode_scope_metrics_entry(context_list,
                    resource_metrics->scope_metrics[index]);

        if (result == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
            context = cfl_list_entry_last(context_list, struct cmt, _head);

            if (context != NULL) {
                if (resource_metrics->resource != NULL) {
                    result = decode_resource_metadata_and_attributes(context->external_metadata,
                                                                     resource_metrics->resource);

                    if (result != 0) {
                        result = CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
                    }
                }

                if (result == CMT_DECODE_OPENTELEMETRY_SUCCESS) {
                    result = decode_resource_metrics_metadata(context->external_metadata,
                                                              resource_metrics);

                    if (result != 0) {
                        result = CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR;
                    }
                }
            }
        }
    }

    return result;
}

static void destroy_context_list(struct cfl_list *context_list)
{
    struct cfl_list *iterator;
    struct cmt      *context;
    struct cfl_list *tmp;

    cfl_list_foreach_safe(iterator, tmp, context_list) {
        context = cfl_list_entry(iterator, struct cmt, _head);

        cfl_list_del(&context->_head);

        cmt_destroy(context);
    }
}

/*
 * Bound the extra copies made when scopes share a resource. The packed size
 * includes keys, nested values and byte strings. It measures metadata volume,
 * not heap usage. The first copy is already proportional to the input.
 */
static int validate_resource_expansion(
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *request,
    size_t remaining)
{
    Opentelemetry__Proto__Metrics__V1__ResourceMetrics *metrics;
    size_t resource_size;
    size_t schema_size;
    size_t copies;
    size_t index;

    for (index = 0; index < request->n_resource_metrics; index++) {
        metrics = request->resource_metrics[index];
        if (metrics == NULL) {
            return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
        }
        if (metrics->n_scope_metrics < 2) {
            continue;
        }

        copies = metrics->n_scope_metrics - 1;
        resource_size = 0;
        if (metrics->resource != NULL) {
            resource_size = opentelemetry__proto__resource__v1__resource__get_packed_size(metrics->resource);
        }
        schema_size = metrics->schema_url != NULL ? strlen(metrics->schema_url) : 0;
        if (resource_size > remaining / copies || schema_size > remaining / copies - resource_size) {
            return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
        }
        remaining -= (resource_size + schema_size) * copies;
    }

    return CMT_DECODE_OPENTELEMETRY_SUCCESS;
}

static int decode_service_request(struct cfl_list *context_list,
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *service_request,
    size_t resource_budget)
{
    int    result;
    size_t index;

    result = CMT_DECODE_OPENTELEMETRY_SUCCESS;

    if (service_request->n_resource_metrics > 0) {
        if (service_request->resource_metrics == NULL) {
            return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
        }

        result = validate_resource_expansion(service_request, resource_budget);
        if (result != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
            return result;
        }

        for (index = 0 ;
             result == CMT_DECODE_OPENTELEMETRY_SUCCESS &&
             index < service_request->n_resource_metrics ;
             index++) {

            result = decode_resource_metrics_entry(context_list,
                                                   service_request->resource_metrics[index]);
        }
    }

    return result;
}

int cmt_decode_opentelemetry_create(struct cfl_list *result_context_list,
                                    char *in_buf, size_t in_size,
                                    size_t *offset)
{
    return cmt_decode_opentelemetry_create_with_options(result_context_list, in_buf, in_size, offset, NULL);
}

int cmt_decode_opentelemetry_set_resource_budget(struct cmt_decode_opentelemetry_options *options,
                                                 size_t bytes)
{
    if (options == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }
    options->resource_budget = bytes;
    return CMT_DECODE_OPENTELEMETRY_SUCCESS;
}

int cmt_decode_opentelemetry_create_with_options(struct cfl_list *result_context_list,
                                                 char *in_buf, size_t in_size, size_t *offset,
                                                 const struct cmt_decode_opentelemetry_options *options)
{
    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest *service_request;
    int                                                                        result;

    result = CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;

    if (result_context_list == NULL) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    cfl_list_init(result_context_list);

    if (in_buf == NULL || offset == NULL || *offset > in_size) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    if (cmt_protobuf_validate(
            &opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__descriptor,
            &in_buf[*offset], in_size - *offset) != 0) {
        return CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR;
    }

    service_request = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(NULL, in_size - *offset,
                                                                                                           (unsigned char *) &in_buf[*offset]);

    if (service_request != NULL) {
        result = decode_service_request(result_context_list, service_request,
                                        options ? options->resource_budget :
                                                  CMT_DECODE_OPENTELEMETRY_DEFAULT_RESOURCE_BUDGET);

        opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(service_request, NULL);
    }

    if (result != CMT_DECODE_OPENTELEMETRY_SUCCESS) {
        destroy_context_list(result_context_list);
    }

    return result;
}

void cmt_decode_opentelemetry_destroy(struct cfl_list *context_list)
{
    if (context_list != NULL) {
        destroy_context_list(context_list);
    }
}
