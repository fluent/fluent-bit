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


#ifndef CMT_DECODE_OPENTELEMETRY_H
#define CMT_DECODE_OPENTELEMETRY_H

#include <cmetrics/cmetrics.h>
#include <opentelemetry/proto/metrics/v1/metrics.pb-c.h>
#include <opentelemetry/proto/collector/metrics/v1/metrics_service.pb-c.h>

#define CMT_DECODE_OPENTELEMETRY_SUCCESS                0
#define CMT_DECODE_OPENTELEMETRY_ALLOCATION_ERROR       1
#define CMT_DECODE_OPENTELEMETRY_INVALID_ARGUMENT_ERROR 2
#define CMT_DECODE_OPENTELEMETRY_KVLIST_ACCESS_ERROR    3
#define CMT_DECODE_OPENTELEMETRY_ARRAY_ACCESS_ERROR     4
#define CMT_DECODE_OPENTELEMETRY_LABEL_LIMIT_ERROR      5

/*
 * A data point holds one label for every key its metric knows by the time the
 * point is decoded: the value of an attribute it carries, or a placeholder for
 * a key that only other points of the metric carry. Placeholders are the one
 * part of a decoded point that is not backed by bytes of the payload, so their
 * number is limited per data point. A payload with a point that needs more of
 * them is rejected with CMT_DECODE_OPENTELEMETRY_LABEL_LIMIT_ERROR.
 *
 * The number of attributes of a point and the number of label keys of a metric
 * are not limited: a point that carries most of the keys of its metric decodes
 * whatever their count.
 */
#define CMT_DECODE_OPENTELEMETRY_MAX_ABSENT_LABELS      128

struct cmt_opentelemetry_decode_context {
    struct cmt        *cmt;
    struct cmt_map    *map;
    struct cmt_metric *metric;
    char             **namespace_identifiers;
    char             **subsystem_identifiers;
};

#define CMT_DECODE_OPENTELEMETRY_DEFAULT_RESOURCE_BUDGET (2U * 1024U * 1024U)

struct cmt_decode_opentelemetry_options {
    size_t resource_budget;
};

#define CMT_DECODE_OPENTELEMETRY_OPTIONS_INIT { CMT_DECODE_OPENTELEMETRY_DEFAULT_RESOURCE_BUDGET }

/* Set the repeated resource metadata budget in bytes. Zero permits only zero-cost copies. */
int cmt_decode_opentelemetry_set_resource_budget(struct cmt_decode_opentelemetry_options *options,
                                                 size_t bytes);

/* A NULL options pointer selects the same default as cmt_decode_opentelemetry_create. */
int cmt_decode_opentelemetry_create_with_options(struct cfl_list *result_context_list,
                                                 char *in_buf, size_t in_size, size_t *offset,
                                                 const struct cmt_decode_opentelemetry_options *options);

/*
 * The decoder accepts up to 2 MiB of repeated resource metadata per request.
 * Each scope after the first in a ResourceMetrics contributes the packed
 * resource size plus the resource schema URL length. Exceeding the limit
 * returns INVALID_ARGUMENT_ERROR with an empty result list.
 */
int cmt_decode_opentelemetry_create(struct cfl_list *result_context_list,
                                    char *in_buf, size_t in_size,
                                    size_t *offset);

void cmt_decode_opentelemetry_destroy(struct cfl_list *context_list);

#endif
