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

#ifndef FLB_INPUT_LOG_H
#define FLB_INPUT_LOG_H

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_input.h>

int flb_input_log_append(struct flb_input_instance *ins,
                         const char *tag, size_t tag_len,
                         const void *buf, size_t buf_size);

int flb_input_log_append_records(struct flb_input_instance *ins,
                                 size_t records,
                                 const char *tag, size_t tag_len,
                                 const void *buf, size_t buf_size);
int flb_input_log_append_from_ring(struct flb_input_instance *ins, size_t stage,
                                   size_t records, int exact_records,
                                   const char *tag, size_t tag_len,
                                   const void *buf, size_t buf_size);

int flb_input_log_append_skip_processor_stages(struct flb_input_instance *ins,
                                               size_t processor_starting_stage,
                                               const char *tag,
                                               size_t tag_len,
                                               const void *buf,
                                               size_t buf_size);

int flb_input_log_append_processed(struct flb_input_instance *ins,
                                   size_t records,
                                   const char *tag,
                                   size_t tag_len,
                                   const void *buf,
                                   size_t buf_size);
int flb_input_log_append_processed_routed(struct flb_input_instance *ins,
                                          size_t records,
                                          const char *tag,
                                          size_t tag_len,
                                          const void *buf,
                                          size_t buf_size);

struct flb_mp_chunk_cobj;
int flb_input_log_chunk_supported(struct flb_input_instance *ins,
                                  int worker_thread);
int flb_input_log_append_chunk(struct flb_input_instance *ins,
                               const char *tag, size_t tag_len,
                               struct flb_mp_chunk_cobj *chunk,
                               int worker_thread);
#endif
