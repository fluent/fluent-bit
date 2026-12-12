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


#ifndef CMT_DECODE_PROMETHEUS_REMOTE_WRITE_H
#define CMT_DECODE_PROMETHEUS_REMOTE_WRITE_H

#include <cmetrics/cmetrics.h>
#include <prometheus_remote_write/remote.pb-c.h>

#define CMT_DECODE_PROMETHEUS_REMOTE_WRITE_SUCCESS                 0
#define CMT_DECODE_PROMETHEUS_REMOTE_WRITE_ALLOCATION_ERROR        1
#define CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNEXPECTED_ERROR        2
#define CMT_DECODE_PROMETHEUS_REMOTE_WRITE_INVALID_ARGUMENT_ERROR  3
#define CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNEXPECTED_METRIC_TYPE  4
#define CMT_DECODE_PROMETHEUS_REMOTE_WRITE_DECODE_ERROR            5
#define CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNPACK_ERROR            6
#define CMT_DECODE_PROMETHEUS_REMOTE_WRITE_UNSUPPORTED_METRIC_TYPE 7

#define CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BUDGET_EXCEEDED         8
#define CMT_DECODE_PROMETHEUS_REMOTE_WRITE_DEFAULT_BUDGET          64000000

#define CMT_DECODE_PROMETHEUS_REMOTE_WRITE_BATCH_ERROR             9

/* The callback owns each context on every return path. Early batches are
 * provisional until this function succeeds. A nonzero callback result aborts.
 * Metadata is shared across batches and must fit alongside a single series.
 * The request budget includes allocations spent retrying a series at a boundary.
 */
typedef int (*cmt_remote_write_batch_callback)(struct cmt *batch, int final, void *user_data);

int cmt_decode_prometheus_remote_write_batches(const uint8_t *data, size_t size,
                                               size_t batch_budget, size_t request_budget,
                                               cmt_remote_write_batch_callback callback,
                                               void *user_data);

/* Per-request budget for protobuf unpack allocations and conservative reservations
 * for metric families, labels, samples and histogram buckets. Excludes the input
 * buffer, fixed context setup and allocator overhead. Exhaustion yields no model.
 */
int cmt_decode_prometheus_remote_write_create_with_budget(struct cmt **out_cmt,
                                                         char *in_buf, size_t in_size,
                                                         size_t budget);
int cmt_decode_prometheus_remote_write_create(struct cmt **out_cmt, char *in_buf, size_t in_size);
void cmt_decode_prometheus_remote_write_destroy(struct cmt *cmt);

#endif
