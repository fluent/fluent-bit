/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2015-2026 The Fluent Bit Authors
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

#ifndef FLB_INPUT_INGEST_H
#define FLB_INPUT_INGEST_H

#include <stdio.h>
#include <fluent-bit/flb_input.h>

/* A sequence of length-prefixed CMetrics MessagePack contexts in a temporary
 * file. The queue takes ownership of the file on every return path.
 */
struct flb_input_metric_spool {
    struct flb_input_instance *ins;
    int validate_context;
    unsigned int allocation_retries;
    struct flb_sched_timer *retry_timer;
    FILE *file;
    size_t bytes;
};

/* Replay synchronously on the input loop. The caller still owns the spool
 * and must discard it to release the entire reservation on success or error.
 */
int flb_input_metric_spool_append(struct flb_input_metric_spool *spool);
void flb_input_metric_spool_discard(struct flb_input_metric_spool *spool);

/* Consumes context on every return path. */
int flb_input_metric_spool_write(struct flb_input_metric_spool *spool, size_t limit,
                                 struct cmt *context);
int flb_input_ingress_queue_metric_spool(struct flb_input_instance *ins,
                                         struct flb_input_metric_spool *spool,
                                         size_t payload_size);

#endif
