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

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_log.h>
#include <fluent-bit/flb_env.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_event.h>
#include <fluent-bit/flb_processor.h>
#include <fluent-bit/flb_log_view.h>
#include <fluent-bit/flb_processor_plugin.h>
#include <fluent-bit/flb_filter.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_mp_chunk.h>
#include <fluent-bit/flb_log_event_decoder.h>
#include <fluent-bit/flb_log_event_encoder.h>
#include <fluent-bit/flb_conditionals.h>
#include <fluent-bit/flb_mp.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_output.h>
#include <fluent-bit/flb_plugin.h>
#include <fluent-bit/flb_plugin_alias.h>
#include <cfl/cfl.h>
#include <cmetrics/cmt_gauge.h>

/* Config-map binding clears kv->val for borrowed variants. Preserve the source
 * reference for repeatable preflight, and never free it as an SDS on teardown. */
struct processor_variant_property {
    struct flb_kv *property;
    struct cfl_variant *value;
    struct mk_list _head;
};

static void processor_restore_variant_properties(struct flb_processor_instance *ins)
{
    struct mk_list *head;
    struct processor_variant_property *entry;

    mk_list_foreach(head, &ins->variant_properties) {
        entry = mk_list_entry(head, struct processor_variant_property, _head);
        entry->property->val = (void *) entry->value;
    }
}

struct flb_config_map processor_global_properties[] = {
    {
        FLB_CONFIG_MAP_STR, "alias", NULL,
        0, FLB_FALSE, 0,
        "Sets an alias for the processor instance. This is useful when using multiple instances of the same "
        "processor plugin. If no alias is set, the instance will be named using the plugin name and a sequence number."
    },
    {
        FLB_CONFIG_MAP_STR, "log_level", "info",
        0, FLB_FALSE, 0,
        "Specifies the log level for this processor plugin. If not set, the plugin "
        "will use the global log level defined in the 'service' section. If the global "
        "log level is also not specified, it defaults to 'info'."
    },

    {0}
};

static const char *processor_metrics_scope(struct flb_processor *proc)
{
    if (proc->source_plugin_type == FLB_PLUGIN_INPUT) {
        return "input";
    }
    else if (proc->source_plugin_type == FLB_PLUGIN_OUTPUT) {
        return "output";
    }

    return "unknown";
}

static const char *processor_metrics_owner(struct flb_processor *proc)
{
    struct flb_input_instance *in;
    struct flb_output_instance *out;

    if (proc->source_plugin_type == FLB_PLUGIN_INPUT) {
        in = proc->data;
        if (in != NULL) {
            return flb_input_name(in);
        }
    }
    else if (proc->source_plugin_type == FLB_PLUGIN_OUTPUT) {
        out = proc->data;
        if (out != NULL) {
            return flb_output_name(out);
        }
    }

    return "unknown";
}

static struct cmt *processor_metrics_context(struct flb_processor *proc)
{
    struct flb_input_instance *in;
    struct flb_output_instance *out;

    if (proc->source_plugin_type == FLB_PLUGIN_INPUT) {
        in = proc->data;
        if (in != NULL) {
            return in->cmt;
        }
    }
    else if (proc->source_plugin_type == FLB_PLUGIN_OUTPUT) {
        out = proc->data;
        if (out != NULL) {
            return out->cmt;
        }
    }

    return NULL;
}

static const char *processor_signal_type_to_string(int type)
{
    if (type == FLB_PROCESSOR_LOGS) {
        return "logs";
    }
    else if (type == FLB_PROCESSOR_METRICS) {
        return "metrics";
    }
    else if (type == FLB_PROCESSOR_TRACES) {
        return "traces";
    }
    else if (type == FLB_PROCESSOR_PROFILES) {
        return "profiles";
    }

    return "unknown";
}

static int processor_metrics_register(struct flb_processor *proc)
{
    struct cmt *cmt;

    if (proc == NULL) {
        return -1;
    }

    if (proc->cmt_invocations != NULL) {
        return 0;
    }

    cmt = processor_metrics_context(proc);
    if (cmt == NULL) {
        return 0;
    }

    proc->cmt_invocations = cmt_counter_create(cmt,
                                               "fluentbit",
                                               "processor",
                                               "invocations_total",
                                               "Total number of processor unit invocations.",
                                               5,
                                               (char *[]) {"scope", "owner",
                                                           "processor", "stage",
                                                           "signal"});
    if (proc->cmt_invocations == NULL) {
        return -1;
    }

    proc->cmt_errors = cmt_counter_create(cmt,
                                          "fluentbit",
                                          "processor",
                                          "errors_total",
                                          "Total number of processor unit errors.",
                                          5,
                                          (char *[]) {"scope", "owner",
                                                      "processor", "stage",
                                                      "signal"});
    if (proc->cmt_errors == NULL) {
        return -1;
    }

    proc->cmt_items_in = cmt_counter_create(cmt,
                                            "fluentbit",
                                            "processor",
                                            "items_in_total",
                                            "Total number of items seen by processor units.",
                                            5,
                                            (char *[]) {"scope", "owner",
                                                        "processor", "stage",
                                                        "signal"});
    if (proc->cmt_items_in == NULL) {
        return -1;
    }

    proc->cmt_items_out = cmt_counter_create(cmt,
                                             "fluentbit",
                                             "processor",
                                             "items_out_total",
                                             "Total number of items produced by processor units.",
                                             5,
                                             (char *[]) {"scope", "owner",
                                                         "processor", "stage",
                                                         "signal"});
    if (proc->cmt_items_out == NULL) {
        return -1;
    }

    proc->cmt_items_drop = cmt_counter_create(cmt,
                                              "fluentbit",
                                              "processor",
                                              "items_drop_total",
                                              "Total number of items dropped by processor units.",
                                              5,
                                              (char *[]) {"scope", "owner",
                                                          "processor", "stage",
                                                          "signal"});
    if (proc->cmt_items_drop == NULL) {
        return -1;
    }

    proc->cmt_items_add = cmt_counter_create(cmt,
                                             "fluentbit",
                                             "processor",
                                             "items_add_total",
                                             "Total number of items added by processor units.",
                                             5,
                                             (char *[]) {"scope", "owner",
                                                         "processor", "stage",
                                                         "signal"});
    if (proc->cmt_items_add == NULL) {
        return -1;
    }

    proc->cmt_items_held = cmt_counter_create(cmt, "fluentbit", "processor",
        "items_held_total", "Total logical logs admitted to retention.", 5,
        (char *[]) {"scope", "owner", "processor", "stage", "signal"});
    proc->cmt_items_held_current = cmt_gauge_create(cmt, "fluentbit", "processor",
        "items_held_current", "Logical logs currently owned by a processor.", 5,
        (char *[]) {"scope", "owner", "processor", "stage", "signal"});
    proc->cmt_accounting_errors = cmt_counter_create(cmt, "fluentbit", "processor",
        "accounting_errors_total", "Invalid processor retention accounting operations.", 5,
        (char *[]) {"scope", "owner", "processor", "stage", "signal"});
    if (proc->cmt_items_held == NULL || proc->cmt_items_held_current == NULL ||
        proc->cmt_accounting_errors == NULL) {
        return -1;
    }

    return 0;
}

static struct flb_processor *processor_hold_parent(struct flb_processor_instance *ins)
{
    if (ins == NULL || ins->pu == NULL) {
        return NULL;
    }
    return ins->pu->parent;
}

static void processor_hold_labels(struct flb_processor_instance *ins,
                                   char *stage, char **labels)
{
    struct flb_processor *proc;

    proc = processor_hold_parent(ins);
    snprintf(stage, 32, "%zu", ins->pu->stage);
    labels[0] = (char *) processor_metrics_scope(proc);
    labels[1] = (char *) processor_metrics_owner(proc);
    labels[2] = (char *) ins->pu->name;
    labels[3] = stage;
    labels[4] = "logs";
}

/* Materialize settlement series before a holder can transfer any ownership. */
static int processor_hold_prepare(struct flb_processor_instance *ins)
{
    struct flb_processor *proc;
    char stage[32];
    char *labels[5];
    uint64_t now;

    proc = processor_hold_parent(ins);
    if (proc == NULL || proc->source_plugin_type != FLB_PLUGIN_INPUT ||
        ins->event_type != FLB_PROCESSOR_LOGS || proc->cmt_items_held == NULL) {
        return 0;
    }
    processor_hold_labels(ins, stage, labels);
    now = cfl_time_now();
    if (cmt_counter_add(proc->cmt_items_held, now, 0, 5, labels) != 0 ||
        cmt_gauge_set(proc->cmt_items_held_current, now, 0, 5, labels) != 0 ||
        cmt_counter_add(proc->cmt_accounting_errors, now, 0, 5, labels) != 0 ||
        cmt_counter_add(proc->cmt_items_out, now, 0, 5, labels) != 0 ||
        cmt_counter_add(proc->cmt_items_drop, now, 0, 5, labels) != 0) {
        return -1;
    }
    return 0;
}

static int processor_hold_error(struct flb_processor_instance *ins)
{
    struct flb_processor *proc;
    char stage[32];
    char *labels[5];

    proc = processor_hold_parent(ins);
    if (ins != NULL && !ins->accounting_error_logged) {
        ins->accounting_error_logged = FLB_TRUE;
        flb_error("[processor] invalid retention accounting operation for '%s'", ins->name);
    }
    if (proc != NULL && proc->cmt_accounting_errors != NULL &&
        proc->source_plugin_type == FLB_PLUGIN_INPUT && ins->event_type == FLB_PROCESSOR_LOGS) {
        processor_hold_labels(ins, stage, labels);
        cmt_counter_inc(proc->cmt_accounting_errors, cfl_time_now(), 5, labels);
    }
    return -1;
}

static int processor_hold_valid(struct flb_processor_instance *ins)
{
    struct flb_processor *proc;

    proc = processor_hold_parent(ins);
    return proc != NULL && proc->source_plugin_type == FLB_PLUGIN_INPUT &&
           ins->pu->unit_type == FLB_PROCESSOR_UNIT_NATIVE && ins->event_type == FLB_PROCESSOR_LOGS && ins->p != NULL &&
           !(ins->p->flags & FLB_PROCESSOR_FLAG_LOGS_WORKER_SAFE);
}

int flb_processor_log_hold(struct flb_processor_instance *ins, size_t records)
{
    struct flb_processor *proc;
    char stage[32];
    char *labels[5];
    uint64_t now;

    if (!processor_hold_valid(ins) || !ins->log_callback_active || ins->input_stopped ||
        ins->log_held_delta > ins->log_hold_limit ||
        records > ins->log_hold_limit - ins->log_held_delta ||
        records > SIZE_MAX - ins->log_held_current) {
        return processor_hold_error(ins);
    }
    ins->log_held_delta += records;
    ins->log_held_current += records;
    proc = processor_hold_parent(ins);
    if (proc->cmt_items_held != NULL) {
        processor_hold_labels(ins, stage, labels);
        now = cfl_time_now();
        cmt_counter_add(proc->cmt_items_held, now, records, 5, labels);
        cmt_gauge_set(proc->cmt_items_held_current, now, ins->log_held_current, 5, labels);
    }
    return 0;
}

static int processor_log_settle(struct flb_processor_instance *ins, size_t records, int drop)
{
    struct flb_processor *proc;
    char stage[32];
    char *labels[5];
    uint64_t now;

    if (!processor_hold_valid(ins) || records > ins->log_held_current ||
        (ins->input_stopped && !drop)) {
        return processor_hold_error(ins);
    }
    ins->log_held_current -= records;
    proc = processor_hold_parent(ins);
    if (proc->cmt_items_held != NULL) {
        processor_hold_labels(ins, stage, labels);
        now = cfl_time_now();
        cmt_counter_add(drop ? proc->cmt_items_drop : proc->cmt_items_out, now, records, 5, labels);
        cmt_gauge_set(proc->cmt_items_held_current, now, ins->log_held_current, 5, labels);
    }
    return 0;
}

int flb_processor_log_release(struct flb_processor_instance *ins, size_t records)
{
    return processor_log_settle(ins, records, FLB_FALSE);
}

int flb_processor_log_discard(struct flb_processor_instance *ins, size_t records)
{
    return processor_log_settle(ins, records, FLB_TRUE);
}

static void processor_log_begin(struct flb_processor_instance *ins, int records)
{
    ins->log_callback_active = FLB_TRUE;
    ins->log_hold_limit = records > 0 ? records : 0;
    ins->log_held_delta = 0;
}

static size_t processor_log_end(struct flb_processor_instance *ins)
{
    ins->log_callback_active = FLB_FALSE;
    return ins->log_held_delta;
}

static void processor_metrics_update(struct flb_processor *proc,
                                     struct flb_processor_unit *pu,
                                     const char *scope,
                                     const char *owner,
                                     const char *signal,
                                     int in_items,
                                     int out_items,
                                     size_t held_items,
                                     int item_metrics_available,
                                     int error)
{
    char stage_label[32];
    char *labels[5];
    double produced;

    if (proc == NULL || pu == NULL || proc->cmt_invocations == NULL) {
        return;
    }
    snprintf(stage_label, sizeof(stage_label) - 1, "%zu", pu->stage);
    stage_label[sizeof(stage_label) - 1] = '\0';

    labels[0] = (char *) scope;
    labels[1] = (char *) owner;
    labels[2] = (char *) pu->name;
    labels[3] = (char *) stage_label;
    labels[4] = (char *) signal;

    cmt_counter_inc(proc->cmt_invocations, cfl_time_now(), 5, labels);

    if (error == FLB_TRUE) {
        cmt_counter_inc(proc->cmt_errors, cfl_time_now(), 5, labels);
    }

    if (item_metrics_available == FLB_TRUE && in_items >= 0 && out_items >= 0) {
        cmt_counter_add(proc->cmt_items_in, cfl_time_now(), in_items, 5, labels);
        cmt_counter_add(proc->cmt_items_out, cfl_time_now(), out_items, 5, labels);

        produced = (double) out_items + (double) held_items;
        if (in_items > produced) {
            cmt_counter_add(proc->cmt_items_drop, cfl_time_now(),
                            (in_items - produced),
                            5, labels);
        }
        else if (produced > in_items) {
            cmt_counter_add(proc->cmt_items_add, cfl_time_now(),
                            (produced - in_items),
                            5, labels);
        }
    }
}

static int append_raw_record_to_encoder(struct flb_log_event_encoder *encoder,
                                        char *record_base,
                                        size_t record_length)
{
    int ret;

    ret = flb_log_event_encoder_emit_raw_record(encoder,
                                                record_base,
                                                record_length);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        return -1;
    }

    return 0;
}

static int append_buffer_records_to_encoder(struct flb_log_event_encoder *encoder,
                                            void *buf,
                                            size_t size)
{
    int ret;
    struct flb_log_event_decoder decoder;
    struct flb_log_event log_event;

    ret = flb_log_event_decoder_init(&decoder, buf, size);
    if (ret != FLB_EVENT_DECODER_SUCCESS) {
        return -1;
    }

    while ((ret = flb_log_event_decoder_next(&decoder, &log_event)) ==
           FLB_EVENT_DECODER_SUCCESS) {
        ret = append_raw_record_to_encoder(encoder,
                                           decoder.record_base,
                                           decoder.record_length);
        if (ret != 0) {
            flb_log_event_decoder_destroy(&decoder);
            return -1;
        }
    }

    if (ret == FLB_EVENT_DECODER_ERROR_INSUFFICIENT_DATA &&
        decoder.offset == size) {
        ret = FLB_EVENT_DECODER_SUCCESS;
    }

    flb_log_event_decoder_destroy(&decoder);

    if (ret != FLB_EVENT_DECODER_SUCCESS) {
        return -1;
    }

    return 0;
}

static int evaluate_condition_for_log_event(struct flb_condition *condition,
                                            struct flb_log_event *log_event)
{
    int ret;
    struct flb_mp_chunk_record record = {0};

    record.cobj_metadata = flb_mp_object_to_cfl(log_event->metadata);
    if (!record.cobj_metadata) {
        return FLB_FALSE;
    }

    record.cobj_record = flb_mp_object_to_cfl(log_event->body);
    if (!record.cobj_record) {
        cfl_object_destroy(record.cobj_metadata);
        return FLB_FALSE;
    }

    ret = flb_condition_evaluate(condition, &record);

    cfl_object_destroy(record.cobj_record);
    cfl_object_destroy(record.cobj_metadata);

    return ret;
}

static int run_filter_with_condition(struct flb_filter_instance *f_ins,
                                     struct flb_condition *condition,
                                     void *in_buf,
                                     size_t in_size,
                                     const char *tag,
                                     int tag_len,
                                     void **out_buf,
                                     size_t *out_size,
                                     struct flb_processor *proc)
{
    int ret;
    int filter_ret;
    int modified;
    int condition_match;
    size_t record_buf_size;
    void *record_buf;
    void *tmp_record_buf;
    size_t tmp_record_size;
    struct flb_log_event log_event;
    struct flb_log_event_decoder decoder;
    struct flb_log_event_encoder record_encoder;
    struct flb_log_event_encoder final_encoder;

    *out_buf = NULL;
    *out_size = 0;
    modified = FLB_FALSE;

    ret = flb_log_event_decoder_init(&decoder, in_buf, in_size);
    if (ret != FLB_EVENT_DECODER_SUCCESS) {
        return FLB_FILTER_NOTOUCH;
    }

    ret = flb_log_event_encoder_init(&final_encoder,
                                     FLB_LOG_EVENT_FORMAT_DEFAULT);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_decoder_destroy(&decoder);
        return FLB_FILTER_NOTOUCH;
    }

    while ((ret = flb_log_event_decoder_next(&decoder, &log_event)) ==
           FLB_EVENT_DECODER_SUCCESS) {
        condition_match = evaluate_condition_for_log_event(condition, &log_event);

        if (condition_match == FLB_FALSE) {
            ret = append_raw_record_to_encoder(&final_encoder,
                                               decoder.record_base,
                                               decoder.record_length);
            if (ret != 0) {
                flb_log_event_decoder_destroy(&decoder);
                flb_log_event_encoder_destroy(&final_encoder);
                return FLB_FILTER_NOTOUCH;
            }
            continue;
        }

        ret = flb_log_event_encoder_init(&record_encoder,
                                         FLB_LOG_EVENT_FORMAT_DEFAULT);
        if (ret != FLB_EVENT_ENCODER_SUCCESS) {
            flb_log_event_decoder_destroy(&decoder);
            flb_log_event_encoder_destroy(&final_encoder);
            return FLB_FILTER_NOTOUCH;
        }

        ret = append_raw_record_to_encoder(&record_encoder,
                                           decoder.record_base,
                                           decoder.record_length);
        if (ret != 0) {
            flb_log_event_encoder_destroy(&record_encoder);
            flb_log_event_decoder_destroy(&decoder);
            flb_log_event_encoder_destroy(&final_encoder);
            return FLB_FILTER_NOTOUCH;
        }

        record_buf = record_encoder.output_buffer;
        record_buf_size = record_encoder.output_length;
        flb_log_event_encoder_claim_internal_buffer_ownership(&record_encoder);
        flb_log_event_encoder_destroy(&record_encoder);

        tmp_record_buf = NULL;
        tmp_record_size = 0;

        filter_ret = f_ins->p->cb_filter(record_buf, record_buf_size,
                                         tag, tag_len,
                                         &tmp_record_buf, &tmp_record_size,
                                         f_ins,
                                         proc->data,
                                         f_ins->context,
                                         proc->config);

        flb_free(record_buf);

        if (filter_ret == FLB_FILTER_MODIFIED) {
            modified = FLB_TRUE;

            if (tmp_record_size > 0) {
                ret = append_buffer_records_to_encoder(&final_encoder,
                                                       tmp_record_buf,
                                                       tmp_record_size);
                if (tmp_record_buf != NULL) {
                    flb_free(tmp_record_buf);
                }
                if (ret != 0) {
                    flb_log_event_decoder_destroy(&decoder);
                    flb_log_event_encoder_destroy(&final_encoder);
                    return FLB_FILTER_NOTOUCH;
                }
            }
            else if (tmp_record_buf != NULL) {
                flb_free(tmp_record_buf);
            }
        }
        else {
            if (tmp_record_buf != NULL) {
                flb_free(tmp_record_buf);
            }

            ret = append_raw_record_to_encoder(&final_encoder,
                                               decoder.record_base,
                                               decoder.record_length);
            if (ret != 0) {
                flb_log_event_decoder_destroy(&decoder);
                flb_log_event_encoder_destroy(&final_encoder);
                return FLB_FILTER_NOTOUCH;
            }
        }
    }

    if (ret == FLB_EVENT_DECODER_ERROR_INSUFFICIENT_DATA &&
        decoder.offset == in_size) {
        ret = FLB_EVENT_DECODER_SUCCESS;
    }

    flb_log_event_decoder_destroy(&decoder);

    if (ret != FLB_EVENT_DECODER_SUCCESS) {
        flb_log_event_encoder_destroy(&final_encoder);
        return FLB_FILTER_NOTOUCH;
    }

    if (modified == FLB_FALSE) {
        flb_log_event_encoder_destroy(&final_encoder);
        return FLB_FILTER_NOTOUCH;
    }

    *out_buf = final_encoder.output_buffer;
    *out_size = final_encoder.output_length;
    flb_log_event_encoder_claim_internal_buffer_ownership(&final_encoder);
    flb_log_event_encoder_destroy(&final_encoder);

    return FLB_FILTER_MODIFIED;
}

struct mk_list *flb_processor_get_global_config_map(struct flb_config *config)
{
    return flb_config_map_create(config, processor_global_properties);
}


static int acquire_lock(pthread_mutex_t *lock,
                        size_t retry_limit,
                        size_t retry_delay)
{
    size_t retry_count;
    int    result;

    retry_count = 0;

    do {
        result = pthread_mutex_lock(lock);

        if (result != 0) {

            if (result == EAGAIN) {
                retry_count++;

                usleep(retry_delay);
            }
            else {
                break;
            }
        }
    }
    while (result != 0 &&
           retry_count < retry_limit);

    if (result != 0) {
        return FLB_FALSE;
    }

    return FLB_TRUE;
}

static int release_lock(pthread_mutex_t *lock,
                        size_t retry_limit,
                        size_t retry_delay)
{
    size_t retry_count;
    int    result;

    retry_count = 0;

    do {
        result = pthread_mutex_unlock(lock);

        if (result != 0) {

            if (result == EAGAIN) {
                retry_count++;

                usleep(retry_delay);
            }
            else {
                break;
            }
        }
    }
    while (result != 0 &&
           retry_count < retry_limit);

    if (result != 0) {
        return FLB_FALSE;
    }

    return FLB_TRUE;
}

/*
 * A processor creates a chain of processing units for different telemetry data
 * types such as logs, metrics, traces and profiles.
 *
 * From a design perspective, a Processor can be run independently from inputs, outputs
 * or unit tests directly.
 */
struct flb_processor *flb_processor_create(struct flb_config *config,
                                           char *name,
                                           void *source_plugin_instance,
                                           int source_plugin_type)
{
    struct flb_processor *proc;

    proc = flb_calloc(1, sizeof(struct flb_processor));

    if (!proc) {
        flb_errno();
        return NULL;
    }

    proc->config = config;
    proc->is_active = FLB_FALSE;
    proc->data = source_plugin_instance;
    proc->source_plugin_type = source_plugin_type;

    /* lists for types */
    mk_list_init(&proc->logs);
    mk_list_init(&proc->metrics);
    mk_list_init(&proc->traces);
    mk_list_init(&proc->profiles);

    return proc;
}

struct flb_processor_unit *flb_processor_unit_create(struct flb_processor *proc,
                                                     int event_type,
                                                     char *unit_name)
{
    int result;
    int native_plugin_found;
    struct mk_list *head;
    int    filter_event_type;
    const char *alias_target;
    const char *effective_unit_name;
    struct flb_filter_plugin *f = NULL;
    struct flb_filter_instance *f_ins;
    struct flb_config *config = proc->config;
    struct flb_processor_unit *pu = NULL;
    struct flb_processor_instance *processor_instance;
    struct flb_processor_plugin *processor_plugin;

    effective_unit_name = unit_name;

    /*
     * Looking the processor unit by using it's name and type, the first list we
     * will iterate are the common pipeline filters.
     */
    mk_list_foreach(head, &config->filter_plugins) {
        f = mk_list_entry(head, struct flb_filter_plugin, _head);

        filter_event_type = f->event_type;

        if (filter_event_type == 0) {
            filter_event_type = FLB_FILTER_LOGS;
        }

        /* skip filters which don't handle the required type */
        if ((event_type & filter_event_type) != 0) {
            if (strcasecmp(f->name, effective_unit_name) == 0) {
                break;
            }
        }

        f = NULL;
    }

    /* A processor unit may be either a filter or a native processor. */
    native_plugin_found = FLB_FALSE;
    if (f == NULL) {
        mk_list_foreach(head, &config->processor_plugins) {
            processor_plugin = mk_list_entry(head, struct flb_processor_plugin, _head);
            if (strcasecmp(processor_plugin->name, unit_name) == 0) {
                native_plugin_found = FLB_TRUE;
                break;
            }
        }
    }

    /* Prefer exact registered names before falling back to aliases. */
    if (f == NULL && native_plugin_found == FLB_FALSE) {
        alias_target = flb_plugin_alias_get(FLB_PLUGIN_FILTER, unit_name,
                                            strlen(unit_name));
        if (alias_target != NULL) {
            effective_unit_name = alias_target;

            mk_list_foreach(head, &config->filter_plugins) {
                f = mk_list_entry(head, struct flb_filter_plugin, _head);

                filter_event_type = f->event_type;
                if (filter_event_type == 0) {
                    filter_event_type = FLB_FILTER_LOGS;
                }

                if ((event_type & filter_event_type) != 0 &&
                    strcasecmp(f->name, effective_unit_name) == 0) {
                    break;
                }
                f = NULL;
            }
        }

        if (f == NULL) {
            effective_unit_name = unit_name;
            alias_target = flb_plugin_alias_get(FLB_PLUGIN_PROCESSOR, unit_name,
                                                strlen(unit_name));
            if (alias_target != NULL) {
                effective_unit_name = alias_target;
            }
        }
    }

    /* allocate and initialize processor unit context */
    pu = flb_calloc(1, sizeof(struct flb_processor_unit));

    if (!pu) {
        flb_errno();
        return NULL;
    }

    pu->parent = proc;
    pu->event_type = event_type;
    pu->name = flb_sds_create(effective_unit_name);
    pu->condition = NULL;

    if (!pu->name) {
        flb_free(pu);
        return NULL;
    }
    mk_list_init(&pu->unused_list);

    result = pthread_mutex_init(&pu->lock, NULL);

    if (result != 0) {
        flb_sds_destroy(pu->name);
        flb_free(pu);
        return NULL;
    }

    /* If we matched a pipeline filter, create the speacial processing unit for it */
    if (f) {
        /* create an instance of the filter */
        f_ins = flb_filter_new(config, effective_unit_name, NULL);

        if (!f_ins) {
            pthread_mutex_destroy(&pu->lock);
            flb_sds_destroy(pu->name);
            flb_free(pu);

            return NULL;
        }

        f_ins->parent_processor = (void *) pu;

        /* matching rule: just set to workaround the pipeline initializer */
        f_ins->match = flb_sds_create("*");

        if (f_ins->match == NULL) {
            flb_filter_instance_destroy(f_ins);

            pthread_mutex_destroy(&pu->lock);
            flb_sds_destroy(pu->name);
            flb_free(pu);

            return NULL;
        }

        /* unit type and context */
        pu->unit_type = FLB_PROCESSOR_UNIT_FILTER;
        pu->ctx = f_ins;

        /*
         * The filter was added to the linked list config->filters, since this filter
         * won't run as part of the normal pipeline, we just unlink the node.
         */
        mk_list_del(&f_ins->_head);

        /* link the filter to the unused list */
        mk_list_add(&f_ins->_head, &pu->unused_list);
    }
    else {
        pu->unit_type = FLB_PROCESSOR_UNIT_NATIVE;

        /* create an instance of the processor */
        processor_instance = flb_processor_instance_create(config,
                                                           pu,
                                                           pu->event_type,
                                                           (char *) effective_unit_name, NULL);

        if (processor_instance == NULL) {
            flb_error("[processor] error creating processor '%s': plugin doesn't exist or failed to initialize", unit_name);

            pthread_mutex_destroy(&pu->lock);
            flb_sds_destroy(pu->name);
            flb_free(pu);

            return NULL;
        }

        /* unit type and context */
        pu->ctx = (void *) processor_instance;
    }

    /* Link the processor unit to the proper list */
    if (event_type == FLB_PROCESSOR_LOGS) {
        mk_list_add(&pu->_head, &proc->logs);
    }
    else if (event_type == FLB_PROCESSOR_METRICS) {
        mk_list_add(&pu->_head, &proc->metrics);
    }
    else if (event_type == FLB_PROCESSOR_TRACES) {
        mk_list_add(&pu->_head, &proc->traces);
    }
    else if (event_type == FLB_PROCESSOR_PROFILES) {
        mk_list_add(&pu->_head, &proc->profiles);
    }

    pu->stage = proc->stage_count;
    proc->stage_count++;

    return pu;
}

/* Parse and set a condition property for a processor unit */
static int flb_processor_unit_set_condition(struct flb_processor_unit *pu, struct cfl_variant *v)
{
    struct cfl_variant *val;
    struct cfl_variant *rule_val;
    struct cfl_kvlist *kvlist;
    struct flb_condition *condition;
    enum flb_rule_operator rule_op;
    enum flb_condition_operator cond_op;
    const char *field;
    const char *operator;
    void *value = NULL;
    int value_count;
    enum record_context_type context;
    int i;
    int j;
    int ret;
    struct cfl_variant *array_val;
    int is_array_value = 0;

    flb_debug("[processor] processing condition property for processor unit '%s'", pu->name);

    /* Conditions must be specified as key-value maps */
    if (v->type != CFL_VARIANT_KVLIST) {
        flb_error("[processor] condition must be a map");
        return -1;
    }

    kvlist = v->data.as_kvlist;

    /* First check for operator (AND/OR) */
    val = cfl_kvlist_fetch(kvlist, "op");
    if (val != NULL && val->type == CFL_VARIANT_STRING) {
        if (strcasecmp(val->data.as_string, "and") == 0) {
            cond_op = FLB_COND_OP_AND;
        }
        else if (strcasecmp(val->data.as_string, "or") == 0) {
            cond_op = FLB_COND_OP_OR;
        }
        else {
            flb_error("[processor] invalid condition operator '%s', must be 'and' or 'or'",
                        val->data.as_string);
            return -1;
        }
    }
    else {
        /* Default to AND if not specified */
        cond_op = FLB_COND_OP_AND;
    }

    /* Create a condition with the specified operator */
    condition = flb_condition_create(cond_op);
    if (!condition) {
        flb_error("[processor] error creating condition");
        return -1;
    }

    /* Look for the rules array */
    val = cfl_kvlist_fetch(kvlist, "rules");
    if (!val || val->type != CFL_VARIANT_ARRAY || val->data.as_array->entry_count == 0) {
        flb_error("[processor] condition requires a non-empty 'rules' array");
        flb_condition_destroy(condition);
        return -1;
    }

    /* Process each rule in the array */
    flb_debug("[processor] processing %zu rule(s) for condition", val->data.as_array->entry_count);
    for (i = 0; i < val->data.as_array->entry_count; i++) {
        rule_val = val->data.as_array->entries[i];

        if (rule_val->type != CFL_VARIANT_KVLIST) {
            flb_error("[processor] each rule must be a map");
            flb_condition_destroy(condition);
            return -1;
        }

        flb_debug("[processor] processing rule #%d", i+1);

        kvlist = rule_val->data.as_kvlist;

        /* Extract field */
        rule_val = cfl_kvlist_fetch(kvlist, "field");
        if (!rule_val || rule_val->type != CFL_VARIANT_STRING) {
            flb_error("[processor] rule missing 'field' property");
            flb_condition_destroy(condition);
            return -1;
        }
        field = rule_val->data.as_string;
        flb_debug("[processor] condition rule field: '%s'", field);

        /* Extract operator */
        rule_val = cfl_kvlist_fetch(kvlist, "op");
        if (!rule_val || rule_val->type != CFL_VARIANT_STRING) {
            flb_error("[processor] rule missing 'op' property");
            flb_condition_destroy(condition);
            return -1;
        }
        operator = rule_val->data.as_string;
        flb_debug("[processor] condition rule operator: '%s'", operator);

        /* Determine rule operator */
        if (strcasecmp(operator, "eq") == 0) {
            rule_op = FLB_RULE_OP_EQ;
        }
        else if (strcasecmp(operator, "neq") == 0) {
            rule_op = FLB_RULE_OP_NEQ;
        }
        else if (strcasecmp(operator, "gt") == 0) {
            rule_op = FLB_RULE_OP_GT;
        }
        else if (strcasecmp(operator, "lt") == 0) {
            rule_op = FLB_RULE_OP_LT;
        }
        else if (strcasecmp(operator, "gte") == 0) {
            rule_op = FLB_RULE_OP_GTE;
        }
        else if (strcasecmp(operator, "lte") == 0) {
            rule_op = FLB_RULE_OP_LTE;
        }
        else if (strcasecmp(operator, "regex") == 0) {
            rule_op = FLB_RULE_OP_REGEX;
        }
        else if (strcasecmp(operator, "not_regex") == 0) {
            rule_op = FLB_RULE_OP_NOT_REGEX;
        }
        else if (strcasecmp(operator, "in") == 0) {
            rule_op = FLB_RULE_OP_IN;
        }
        else if (strcasecmp(operator, "not_in") == 0) {
            rule_op = FLB_RULE_OP_NOT_IN;
        }
        else {
            flb_error("[processor] invalid rule operator '%s'", operator);
            flb_condition_destroy(condition);
            return -1;
        }

        /* Extract value */
        rule_val = cfl_kvlist_fetch(kvlist, "value");
        if (!rule_val) {
            flb_error("[processor] rule missing 'value' property");
            flb_condition_destroy(condition);
            return -1;
        }

        /* Handle different value types */
        value = NULL;
        value_count = 1;

        /* Check that IN and NOT_IN operators only work with array values */
        if ((rule_op == FLB_RULE_OP_IN || rule_op == FLB_RULE_OP_NOT_IN) &&
            rule_val->type != CFL_VARIANT_ARRAY) {
            flb_error("[processor] 'in' and 'not_in' operators require array values, got %d type instead",
                    rule_val->type);
            flb_condition_destroy(condition);
            return -1;
        }

        if (rule_val->type == CFL_VARIANT_STRING) {
            value = rule_val->data.as_string;
            flb_debug("[processor] condition rule value (string): %s",
                        (char *)value);
        }
        else if (rule_val->type == CFL_VARIANT_INT) {
            value = &rule_val->data.as_int64;
            flb_debug("[processor] condition rule value (int): %lld",
                    rule_val->data.as_int64);
        }
        else if (rule_val->type == CFL_VARIANT_UINT) {
            value = &rule_val->data.as_uint64;
            flb_debug("[processor] condition rule value (uint): %lu",
                    (unsigned long)rule_val->data.as_uint64);
        }
        else if (rule_val->type == CFL_VARIANT_DOUBLE) {
            value = &rule_val->data.as_double;
            flb_debug("[processor] condition rule value (double): %f",
                    rule_val->data.as_double);
        }
        else if (rule_val->type == CFL_VARIANT_ARRAY) {
            /* For IN and NOT_IN operators, we need to handle arrays */
            if (rule_op != FLB_RULE_OP_IN && rule_op != FLB_RULE_OP_NOT_IN) {
                flb_error("[processor] array values can only be used with 'in' or 'not_in' operators");
                flb_condition_destroy(condition);
                return -1;
            }

            /* Extract all string values from the array */
            value = flb_calloc(rule_val->data.as_array->entry_count, sizeof(flb_sds_t));
            if (!value) {
                flb_errno();
                flb_condition_destroy(condition);
                return -1;
            }

            /* Mark that we've allocated an array value */
            is_array_value = 1;

            for (j = 0; j < rule_val->data.as_array->entry_count; j++) {
                array_val = rule_val->data.as_array->entries[j];
                if (array_val->type != CFL_VARIANT_STRING) {
                    flb_error("[processor] array values must be strings");
                    flb_free(value);
                    flb_condition_destroy(condition);
                    return -1;
                }

                ((flb_sds_t *)value)[j] = flb_sds_create(array_val->data.as_string);
            }

            value_count = rule_val->data.as_array->entry_count;
        }
        else {
            flb_error("[processor] unsupported value type for rule");
            flb_condition_destroy(condition);
            return -1;
        }

        /* Determine context (body or metadata) */
        rule_val = cfl_kvlist_fetch(kvlist, "context");
        if (rule_val && rule_val->type == CFL_VARIANT_STRING) {
            if (strcasecmp(rule_val->data.as_string, "metadata") == 0) {
                context = RECORD_CONTEXT_METADATA;
            }
            else {
                context = RECORD_CONTEXT_BODY;
            }
        }
        else {
            /* Default to body context */
            context = RECORD_CONTEXT_BODY;
        }

        flb_debug("[processor] adding rule: field='%s', op=%d, context=%d",
                field, rule_op, context);

        /* Add rule to the condition */
        ret = flb_condition_add_rule(condition, field, rule_op, value, value_count, context);

        /*
         * Free array value if we allocated it. For 'in' and 'not_in' operators,
         * flb_condition_add_rule makes its own copy of the strings in the array,
         * so we need to free our copies whether or not the rule was added successfully.
         */
        if (is_array_value) {
            for (j = 0; j < value_count; j++) {
                flb_sds_destroy(((flb_sds_t *)value)[j]);
            }
            flb_free(value);
            is_array_value = 0;
        }

        if (ret != FLB_TRUE) {
            flb_error("[processor] error adding rule to condition (ret=%d)", ret);
            flb_condition_destroy(condition);
            return -1;
        }
        else {
            flb_debug("[processor] successfully added rule to condition");
        }
    }

    /* Assign the created condition to the processor unit */
    if (pu->condition != NULL) {
        flb_condition_destroy(pu->condition);
    }
    pu->condition = condition;

    return 0;
}

int flb_processor_unit_set_property(struct flb_processor_unit *pu, const char *k, struct cfl_variant *v)
{
    int i;
    int ret;
    char buf[64];
    flb_sds_t str_val;
    struct cfl_variant *val;

    /* Handle the "condition" property for processor units */
    if (strcasecmp(k, "condition") == 0) {
        return flb_processor_unit_set_condition(pu, v);
    }

    /* Handle normal properties */
    if (pu->unit_type == FLB_PROCESSOR_UNIT_FILTER) {
        if (v->type == CFL_VARIANT_STRING) {
            return flb_filter_set_property(pu->ctx, k, v->data.as_string);
        }
        else if (v->type == CFL_VARIANT_ARRAY) {
            for (i = 0; i < v->data.as_array->entry_count; i++) {
                val = v->data.as_array->entries[i];

                if (val->type == CFL_VARIANT_STRING) {
                    ret = flb_filter_set_property(pu->ctx, k, val->data.as_string);
                }
                else if (val->type == CFL_VARIANT_INT) {
                    snprintf(buf, sizeof(buf), "%" PRId64, val->data.as_int64);
                    str_val = flb_sds_create(buf);
                    ret = (str_val != NULL) ? flb_filter_set_property(pu->ctx, k, str_val) : -1;
                    flb_sds_destroy(str_val);
                }
                else if (val->type == CFL_VARIANT_UINT) {
                    snprintf(buf, sizeof(buf), "%" PRIu64, val->data.as_uint64);
                    str_val = flb_sds_create(buf);
                    ret = (str_val != NULL) ? flb_filter_set_property(pu->ctx, k, str_val) : -1;
                    flb_sds_destroy(str_val);
                }
                else if (val->type == CFL_VARIANT_DOUBLE) {
                    snprintf(buf, sizeof(buf), "%g", val->data.as_double);
                    str_val = flb_sds_create(buf);
                    ret = (str_val != NULL) ? flb_filter_set_property(pu->ctx, k, str_val) : -1;
                    flb_sds_destroy(str_val);
                }
                else {
                    flb_error("[processor] property '%s': array element type %d not supported for filter",
                              k, val->type);
                    return -1;
                }

                if (ret == -1) {
                    return ret;
                }
            }
            return 0;
        }
    }

    return flb_processor_instance_set_property(
            (struct flb_processor_instance *) pu->ctx,
            k, v);
}

int flb_processor_unit_set_property_str(struct flb_processor_unit *pu, const char *k, const char *v)
{
    int ret;
    struct cfl_variant *val;

    if (!pu || !k || !v) {
        return -1;
    }

    val = cfl_variant_create_from_string((char *) v);
    if (!val) {
        return -1;
    }

    ret = flb_processor_unit_set_property(pu, k, val);
    cfl_variant_destroy(val);

    return ret;
}

void flb_processor_unit_destroy(struct flb_processor_unit *pu)
{
    struct flb_processor *proc = pu->parent;
    struct flb_config *config = proc->config;

    if (pu->unit_type == FLB_PROCESSOR_UNIT_FILTER) {
        flb_filter_instance_exit(pu->ctx, config);
        flb_filter_instance_destroy(pu->ctx);
    }
    else {
        flb_processor_instance_exit(
            (struct flb_processor_instance *) pu->ctx,
            config);

        flb_processor_instance_destroy(
            (struct flb_processor_instance *) pu->ctx);
    }

    pthread_mutex_destroy(&pu->lock);

    /* Free the condition if it exists */
    if (pu->condition) {
        flb_condition_destroy(pu->condition);
    }

    flb_sds_destroy(pu->name);
    flb_free(pu);
}

/* Initialize a specific unit */
int flb_processor_unit_init(struct flb_processor_unit *pu)
{
    int ret = -1;
    struct flb_config;
    struct flb_processor *proc = pu->parent;

    if (pu->unit_type == FLB_PROCESSOR_UNIT_FILTER) {
        ret = flb_filter_init(proc->config, pu->ctx);

        if (ret == -1) {
            flb_error("[processor] error initializing unit filter %s", pu->name);
            return -1;
        }

        ((struct flb_filter_instance *) pu->ctx)->notification_channel = \
            proc->notification_channel;
    }
    else {
        ret = flb_processor_instance_init(
                (struct flb_processor_instance *) pu->ctx,
                proc->data,
                0,
                proc->config);

        if (ret == -1) {
            flb_error("[processor] error initializing unit native processor "
                      "%s", pu->name);

            return -1;
        }

        ((struct flb_processor_instance *) pu->ctx)->notification_channel = \
            proc->notification_channel;
    }

    return ret;
}

/* Validate configuration without initializing any processing unit. */
static int processor_unit_preflight(struct flb_processor_unit *unit)
{
    int ret;
    int saved_level;
    struct mk_list *saved_map;
    struct flb_processor *proc;
    struct flb_processor_instance *ins;
    struct flb_filter_instance *filter;
    const char *active;

    proc = unit->parent;
    if (unit->unit_type == FLB_PROCESSOR_UNIT_FILTER) {
        filter = unit->ctx;
        saved_map = filter->config_map;
        filter->config_map = NULL;
        ret = flb_filter_plugin_property_check(filter, proc->config);
        active = flb_filter_get_property("active", filter);
        if (ret == 0 && filter->p->cb_pre_run != NULL &&
            !(active != NULL && (strcasecmp(active, "false") == 0 || strcmp(active, "0") == 0))) {
            ret = filter->p->cb_pre_run(filter, proc->config, filter->data);
        }
        if (filter->config_map) {
            flb_config_map_destroy(filter->config_map);
        }
        filter->config_map = saved_map;
        return ret;
    }

    ins = unit->ctx;
    if (ins->context || ins->cmt) {
        flb_error("[processor] preflight cannot validate an initialized unit");
        return -1;
    }
    saved_map = ins->config_map;
    saved_level = ins->log_level;
    ins->config_map = NULL;
    if (ins->log_level == -1) {
        ins->log_level = proc->config->verbose;
    }
    ret = flb_processor_instance_check_properties(ins, proc->config);
    if (ret == 0 && (ins->p->flags & FLB_PROCESSOR_FLAG_PREFLIGHT) &&
        ins->p->cb_preflight) {
        ret = ins->p->cb_preflight(ins, proc->config);
    }
    if (ins->config_map) {
        flb_config_map_destroy(ins->config_map);
    }
    ins->config_map = saved_map;
    ins->log_level = saved_level;
    processor_restore_variant_properties(ins);
    return ret;
}

int flb_processor_preflight(struct flb_processor *proc)
{
    int ret;
    size_t i;
    struct mk_list *lists[4];
    struct mk_list *head;
    struct flb_processor_unit *unit;

    if (!proc) {
        return 0;
    }
    if (proc->is_active) {
        flb_error("[processor] preflight requires an inactive pipeline");
        return -1;
    }
    lists[0] = &proc->logs;
    lists[1] = &proc->metrics;
    lists[2] = &proc->traces;
    lists[3] = &proc->profiles;
    for (i = 0; i < 4; i++) {
        mk_list_foreach(head, lists[i]) {
            unit = mk_list_entry(head, struct flb_processor_unit, _head);
            ret = processor_unit_preflight(unit);
            if (ret != 0) {
                flb_error("[processor] preflight failed for unit '%s'", unit->name);
                return -1;
            }
        }
    }
    return 0;
}

/* Called by input lifecycle paths on the owner thread, never by an output. */
void flb_processor_input_stop(struct flb_processor *proc)
{
    size_t i;
    int ret;
    struct mk_list *lists[4];
    struct mk_list *head;
    struct flb_processor_unit *unit;
    struct flb_processor_instance *ins;

    if (proc == NULL || proc->source_plugin_type != FLB_PLUGIN_INPUT) {
        return;
    }
    lists[0] = &proc->logs;
    lists[1] = &proc->metrics;
    lists[2] = &proc->traces;
    lists[3] = &proc->profiles;
    for (i = 0; i < 4; i++) {
        mk_list_foreach(head, lists[i]) {
            unit = mk_list_entry(head, struct flb_processor_unit, _head);
            if (unit->unit_type != FLB_PROCESSOR_UNIT_NATIVE) {
                continue;
            }
            ins = unit->ctx;
            if (ins->input_stopped || ins->context == NULL ||
                !(ins->p->flags & FLB_PROCESSOR_FLAG_INPUT_STOP) ||
                ins->p->cb_input_stop == NULL) {
                continue;
            }
            ins->input_stopped = FLB_TRUE;
            ret = ins->p->cb_input_stop(ins, ins->context);
            if (ret != 0) {
                flb_error("[processor] input stop failed for unit '%s'", unit->name);
            }
        }
    }
}

/* Initialize the processor and all the units */
int flb_processor_init(struct flb_processor *proc)
{
    int ret;
    int count = 0;
    struct mk_list *head;
    struct flb_processor_unit *pu;

    ret = processor_metrics_register(proc);
    if (ret != 0) {
        flb_error("[processor] could not register processor metrics");
        return -1;
    }

    /* Go through every unit and initialize it */
    mk_list_foreach(head, &proc->logs) {
        pu = mk_list_entry(head, struct flb_processor_unit, _head);
        ret = flb_processor_unit_init(pu);

        if (ret == -1) {
            flb_error("[processor] initialization of processor unit '%s' failed", pu->name);
            return -1;
        }
        count++;
    }

    mk_list_foreach(head, &proc->metrics) {
        pu = mk_list_entry(head, struct flb_processor_unit, _head);
        ret = flb_processor_unit_init(pu);

        if (ret == -1) {
            flb_error("[processor] initialization of processor unit '%s' failed", pu->name);
            return -1;
        }
        count++;
    }

    mk_list_foreach(head, &proc->traces) {
        pu = mk_list_entry(head, struct flb_processor_unit, _head);
        ret = flb_processor_unit_init(pu);

        if (ret == -1) {
            flb_error("[processor] initialization of processor unit '%s' failed", pu->name);
            return -1;
        }
        count++;
    }

    mk_list_foreach(head, &proc->profiles) {
        pu = mk_list_entry(head, struct flb_processor_unit, _head);
        ret = flb_processor_unit_init(pu);

        if (ret == -1) {
            flb_error("[processor] initialization of processor unit '%s' failed", pu->name);
            return -1;
        }
        count++;
    }

    if (count > 0) {
        proc->is_active = FLB_TRUE;
    }
    return 0;
}

int flb_processor_is_active(struct flb_processor *proc)
{
    if (proc->is_active) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

#include <fluent-bit/flb_pack.h>

/*
 * A native segment shares one representation. Only optimize it when every
 * unit accepts the same raw callback; otherwise keep the existing CFL chain.
 */
static int run_logs_raw_segment(struct flb_processor *proc,
                                struct flb_processor_unit *first,
                                const void *data, size_t bytes, int records,
                                const char *tag, size_t tag_len,
                                void **out_buf, size_t *out_size,
                                struct mk_list **last)
{
    int result;
    int out_records;
    int error;
    size_t count;
    size_t index;
    size_t locked;
    struct mk_list *head;
    struct flb_processor_unit *unit;
    struct flb_processor_instance *initial;
    struct flb_processor_instance *single;
    struct flb_processor_instance **instances;
    const char *scope;
    const char *owner;

    initial = first->ctx;
    if (first->condition != NULL || !initial->logs_raw_enabled ||
        initial->p->cb_process_logs_raw == NULL) {
        return FLB_PROCESSOR_RAW_UNSUPPORTED;
    }
    count = 0;
    for (head = &first->_head; head != &proc->logs; head = head->next) {
        unit = mk_list_entry(head, struct flb_processor_unit, _head);
        if (unit->unit_type == FLB_PROCESSOR_UNIT_FILTER) {
            break;
        }
        if (unit->condition != NULL ||
            !((struct flb_processor_instance *) unit->ctx)->logs_raw_enabled ||
            ((struct flb_processor_instance *) unit->ctx)->p->cb_process_logs_raw !=
            initial->p->cb_process_logs_raw) {
            return FLB_PROCESSOR_RAW_UNSUPPORTED;
        }
        count++;
    }
    single = initial;
    instances = &single;
    if (count > 1) {
        instances = flb_calloc(count, sizeof(struct flb_processor_instance *));
        if (instances == NULL) {
            flb_errno();
            return FLB_PROCESSOR_RAW_UNSUPPORTED;
        }
    }
    index = 0;
    locked = 0;
    result = FLB_PROCESSOR_FAILURE;
    for (head = &first->_head; index < count; head = head->next) {
        unit = mk_list_entry(head, struct flb_processor_unit, _head);
        instances[index] = unit->ctx;
        if (acquire_lock(&unit->lock, FLB_PROCESSOR_LOCK_RETRY_LIMIT,
                         FLB_PROCESSOR_LOCK_RETRY_DELAY) != FLB_TRUE) {
            goto cleanup;
        }
        locked++;
        index++;
        *last = head;
    }
    result = initial->p->cb_process_logs_raw(instances, count, data, bytes,
                                            out_buf, out_size, tag, tag_len);
    if (result == FLB_PROCESSOR_RAW_MODIFIED) {
        /* A fused segment cannot attribute additions/drops to individual units. */
        if (*out_buf == NULL || *out_buf == data ||
            flb_mp_count_log_records(*out_buf, *out_size) != records) {
            if (*out_buf != data) {
                flb_free(*out_buf);
            }
            *out_buf = NULL;
            *out_size = 0;
            result = FLB_PROCESSOR_FAILURE;
        }
    }
    else if (*out_buf != NULL || *out_size != 0 ||
             (result != FLB_PROCESSOR_RAW_NOTOUCH &&
              result != FLB_PROCESSOR_RAW_UNSUPPORTED)) {
        if (*out_buf != data) {
            flb_free(*out_buf);
        }
        *out_buf = NULL;
        *out_size = 0;
        result = FLB_PROCESSOR_FAILURE;
    }

cleanup:
    scope = processor_metrics_scope(proc);
    owner = processor_metrics_owner(proc);
    error = (result == FLB_PROCESSOR_FAILURE);
    out_records = records;
    for (index = 0; index < locked; index++) {
        unit = instances[index]->pu;
        if (result != FLB_PROCESSOR_RAW_UNSUPPORTED) {
            processor_metrics_update(proc, unit, scope, owner, "logs",
                                     records, out_records, 0, FLB_TRUE, error);
        }
        release_lock(&unit->lock, FLB_PROCESSOR_LOCK_RETRY_LIMIT,
                     FLB_PROCESSOR_LOCK_RETRY_DELAY);
    }
    if (count > 1) {
        flb_free(instances);
    }
    return result;
}

/*
 * Decoder and encoder owned by one processor run. The decoded chunk lives
 * across several units, so it must not borrow the first unit's decoder: its
 * lock is released before the next units run and another worker thread
 * could reset it while records are still being decoded.
 */
struct chunk_codec {
    int ready;
    struct flb_log_event_decoder decoder;
    struct flb_log_event_encoder encoder;
};

static int chunk_codec_prepare(struct chunk_codec *codec)
{
    if (codec->ready) {
        return 0;
    }

    if (flb_log_event_decoder_init(&codec->decoder, NULL, 0) != FLB_EVENT_DECODER_SUCCESS) {
        return -1;
    }
    /* chunks keep group markers as records, like processor instance decoders */
    flb_log_event_decoder_read_groups(&codec->decoder, FLB_TRUE);

    if (flb_log_event_encoder_init(&codec->encoder,
                                   FLB_LOG_EVENT_FORMAT_DEFAULT) != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_decoder_destroy(&codec->decoder);
        return -1;
    }

    codec->ready = FLB_TRUE;
    return 0;
}

static void chunk_codec_destroy(struct chunk_codec *codec)
{
    if (!codec->ready) {
        return;
    }

    flb_log_event_decoder_destroy(&codec->decoder);
    flb_log_event_encoder_destroy(&codec->encoder);
    codec->ready = FLB_FALSE;
}

#define CHUNK_MATERIALIZE_OK       0
#define CHUNK_MATERIALIZE_PARTIAL  1

/*
 * Decode every record while the per-run codec is private to this call. Keep
 * the decoded prefix on an error, matching the former lazy callback behavior.
 * record_next() does not distinguish malformed input from allocation/CFL
 * conversion failures, so all three use prefix semantics here.
 */
static int chunk_cobj_materialize(struct flb_mp_chunk_cobj *chunk_cobj)
{
    int ret;
    int records;
    struct flb_mp_chunk_record *record;

    while (1) {
        ret = flb_mp_chunk_cobj_record_next(chunk_cobj, &record);
        if (ret == FLB_MP_CHUNK_RECORD_EOF) {
            return CHUNK_MATERIALIZE_OK;
        }
        else if (ret != FLB_MP_CHUNK_RECORD_OK) {
            records = flb_mp_chunk_cobj_count_log_records(chunk_cobj);
            flb_warn("[processor] failed to decode record, processing %d decoded records",
                     records);
            flb_log_event_decoder_reset(chunk_cobj->log_decoder, NULL, 0);
            chunk_cobj->record_pos = NULL;
            return CHUNK_MATERIALIZE_PARTIAL;
        }
    }
}

/*
 * Large log buffers, such as complete chunks reaching output processors, are
 * processed in windows when every native unit of the run is record local:
 * each window is decoded, processed by all the units, encoded and released
 * before the next one, so decoded records never hold more than one window.
 * Windows only close outside groups, keeping every group in one window.
 */
#define FLB_PROCESSOR_LOG_WINDOW_BYTES    65536
#define FLB_PROCESSOR_LOG_WINDOW_RECORDS  1024

#define LOG_WINDOWS_DONE    0
#define LOG_WINDOWS_SKIP    1
#define LOG_WINDOWS_ERROR  -1

struct log_window_unit {
    struct flb_processor_unit *pu;
    int in_items;
    int out_items;
    size_t held_items;
    int error;
};

/* last unit of the native run starting at 'head' if windows can be used */
static struct mk_list *log_window_run_end(struct mk_list *head, struct mk_list *list,
                                          int *units)
{
    struct mk_list *last = NULL;
    struct flb_processor_unit *pu;
    struct flb_processor_instance *p_ins;

    *units = 0;
    for (; head != list; head = head->next) {
        pu = mk_list_entry(head, struct flb_processor_unit, _head);
        if (pu->unit_type == FLB_PROCESSOR_UNIT_FILTER) {
            break;
        }

        p_ins = pu->ctx;
        if (p_ins->p->cb_process_logs == NULL ||
            (p_ins->p->flags & FLB_PROCESSOR_FLAG_LOG_WINDOWS) == 0) {
            return NULL;
        }

        last = head;
        (*units)++;
    }

    return last;
}

struct log_window {
    size_t end;
    int records;
};

/* window boundaries for the complete buffer, NULL if one window is enough */
static struct log_window *log_windows_scan(void *data, size_t data_size, int *count)
{
    int records;
    int capacity = 0;
    size_t offset = 0;
    size_t end;
    struct log_window *tmp;
    struct log_window *windows = NULL;

    *count = 0;
    while (offset < data_size) {
        if (flb_mp_log_window_next(data, data_size, offset,
                                   FLB_PROCESSOR_LOG_WINDOW_BYTES,
                                   FLB_PROCESSOR_LOG_WINDOW_RECORDS,
                                   &end, &records) != 0) {
            /* Let the final window preserve records before a corrupt tail. */
            end = data_size;
            records = 0;
        }

        if (*count == capacity) {
            capacity = capacity ? capacity * 2 : 32;
            tmp = flb_realloc(windows, sizeof(struct log_window) * capacity);
            if (!tmp) {
                flb_errno();
                flb_free(windows);
                return NULL;
            }
            windows = tmp;
        }

        windows[*count].end = end;
        windows[*count].records = records;
        (*count)++;
        offset = end;
    }

    if (*count < 2) {
        flb_free(windows);
        return NULL;
    }

    return windows;
}

/* TRUE when a decoded chunk holds group markers */
static int chunk_has_group_markers(struct flb_mp_chunk_cobj *chunk)
{
    int type;
    struct cfl_list *head;
    struct flb_mp_chunk_record *record;

    cfl_list_foreach(head, &chunk->records) {
        record = cfl_list_entry(head, struct flb_mp_chunk_record, _head);
        if (flb_log_event_decoder_get_record_type(&record->event, &type) == 0 &&
            (type == FLB_LOG_EVENT_GROUP_START || type == FLB_LOG_EVENT_GROUP_END)) {
            return FLB_TRUE;
        }
    }

    return FLB_FALSE;
}

/*
 * Group boundary flags of the processor input, scanned once and only when a
 * chunk to normalize has group markers: plain logs never pay for the scan.
 */
static int input_group_flags(int *cache, void *data, size_t data_size)
{
    if (*cache < 0) {
        *cache = flb_mp_log_group_boundaries(data, data_size);
    }
    return *cache;
}

static int run_log_windows(struct flb_processor *proc, struct chunk_codec *codec,
                           struct mk_list *first, int unit_count,
                           const char *tag, size_t tag_len,
                           void *data, size_t data_size,
                           void **out_buf, size_t *out_size,
                           int *out_records, int *out_normalized,
                           void *input, size_t input_size, int *group_flags,
                           const char *metrics_scope,
                           const char *metrics_owner,
                           const char *metrics_signal)
{
    int i;
    int w;
    int ret;
    int result = LOG_WINDOWS_ERROR;
    int records;
    int total_records = 0;
    int normalized = FLB_TRUE;
    int window_count;
    int window_flags;
    int input_flags;
    int seen_start = FLB_FALSE;
    size_t offset;
    struct mk_list *head;
    struct log_window *windows;
    struct log_window_unit *units;
    struct flb_processor_instance *p_ins;
    struct flb_mp_chunk_cobj *chunk_cobj = NULL;

    windows = log_windows_scan(data, data_size, &window_count);
    if (!windows) {
        return LOG_WINDOWS_SKIP;
    }

    units = flb_calloc(unit_count, sizeof(struct log_window_unit));
    if (!units) {
        flb_errno();
        flb_free(windows);
        return LOG_WINDOWS_SKIP;
    }

    if (chunk_codec_prepare(codec) != 0) {
        flb_free(units);
        flb_free(windows);
        return LOG_WINDOWS_SKIP;
    }

    head = first;
    for (i = 0; i < unit_count; i++) {
        units[i].pu = mk_list_entry(head, struct flb_processor_unit, _head);
        head = head->next;
    }

    offset = 0;
    for (w = 0; w < window_count; w++) {
        flb_log_event_decoder_reset(&codec->decoder, (char *) data + offset,
                                    windows[w].end - offset);
        chunk_cobj = flb_mp_chunk_cobj_create(&codec->encoder, &codec->decoder);
        if (!chunk_cobj) {
            goto error;
        }

        ret = chunk_cobj_materialize(chunk_cobj);
        if (ret == CHUNK_MATERIALIZE_PARTIAL) {
            units[0].error = FLB_TRUE;
        }

        records = flb_mp_chunk_cobj_count_log_records(chunk_cobj);
        for (i = 0; i < unit_count; i++) {
            p_ins = units[i].pu->ctx;

            ret = acquire_lock(&units[i].pu->lock,
                               FLB_PROCESSOR_LOCK_RETRY_LIMIT,
                               FLB_PROCESSOR_LOCK_RETRY_DELAY);
            if (ret != FLB_TRUE) {
                units[i].error = FLB_TRUE;
                goto error;
            }

            chunk_cobj->condition = units[i].pu->condition;
            processor_log_begin(p_ins, records);
            ret = p_ins->p->cb_process_logs(p_ins, chunk_cobj, tag, tag_len);
            units[i].held_items += processor_log_end(p_ins);
            if (ret != FLB_PROCESSOR_SUCCESS) {
                units[i].error = FLB_TRUE;
                flb_warn("[processor] failed to process chunk");
            }
            chunk_cobj->record_pos = NULL;
            chunk_cobj->condition = NULL;

            release_lock(&units[i].pu->lock,
                         FLB_PROCESSOR_LOCK_RETRY_LIMIT,
                         FLB_PROCESSOR_LOCK_RETRY_DELAY);

            units[i].in_items += records;
            records = flb_mp_chunk_cobj_count_log_records(chunk_cobj);
            units[i].out_items += records;
        }

        /*
         * Boundary markers of the input stay with the window holding them: a
         * leading end until a group starts, the open group in the last window.
         */
        window_flags = 0;
        if (chunk_has_group_markers(chunk_cobj)) {
            input_flags = input_group_flags(group_flags, input, input_size);
            if (!seen_start) {
                window_flags |= input_flags & FLB_MP_GROUPS_KEEP_LEADING_END;
            }
            if (w == window_count - 1) {
                window_flags |= input_flags & FLB_MP_GROUPS_KEEP_TRAILING_OPEN;
            }
        }
        /* only inputs opening with a continued group need the start count */
        if (*group_flags > 0 && (*group_flags & FLB_MP_GROUPS_KEEP_LEADING_END) &&
            !seen_start &&
            flb_mp_log_group_starts((char *) data + offset, windows[w].end - offset) > 0) {
            seen_start = FLB_TRUE;
        }

        if (flb_mp_chunk_cobj_normalize_groups_ex(chunk_cobj, window_flags) != 0) {
            normalized = FLB_FALSE;
        }
        total_records += flb_mp_chunk_cobj_count_log_records(chunk_cobj);

        if (cfl_list_size(&chunk_cobj->records) > 0 &&
            flb_mp_chunk_cobj_encode_append(chunk_cobj) != 0) {
            goto error;
        }

        flb_mp_chunk_cobj_destroy(chunk_cobj);
        chunk_cobj = NULL;
        offset = windows[w].end;
    }

    if (total_records == 0 || codec->encoder.output_length == 0) {
        flb_log_event_encoder_reset(&codec->encoder);
        *out_buf = NULL;
        *out_size = 0;
        total_records = 0;
    }
    else {
        *out_buf = codec->encoder.output_buffer;
        *out_size = codec->encoder.output_length;
        flb_log_event_encoder_claim_internal_buffer_ownership(&codec->encoder);
    }

    *out_records = total_records;
    *out_normalized = normalized;
    result = LOG_WINDOWS_DONE;
    goto exit;

error:
    if (chunk_cobj) {
        flb_mp_chunk_cobj_destroy(chunk_cobj);
    }
    flb_log_event_encoder_reset(&codec->encoder);

exit:
    flb_log_event_decoder_reset(&codec->decoder, NULL, 0);

    for (i = 0; i < unit_count; i++) {
        processor_metrics_update(proc, units[i].pu,
                                 metrics_scope, metrics_owner, metrics_signal,
                                 units[i].in_items, units[i].out_items, units[i].held_items,
                                 FLB_TRUE, units[i].error);
    }
    flb_free(units);
    flb_free(windows);

    return result;
}

int flb_processor_run(struct flb_processor *proc,
                      size_t starting_stage,
                      int type,
                      const char *tag, size_t tag_len,
                      void *data, size_t data_size,
                      void **out_buf, size_t *out_size)
{
    return flb_processor_run_with_count(proc, starting_stage, type, tag, tag_len,
                                        data, data_size, out_buf, out_size, -1, NULL);
}

/*
 * Run processor units for a tag and signal. Data contains MessagePack logs,
 * or a CMetrics, CTraces or CProfiles context for the other signal types.
 */
static int processor_run(struct flb_processor *proc, struct chunk_codec *codec,
                                 struct flb_mp_chunk_cobj *input_chunk,
                                 size_t starting_stage,
                                 int type,
                                 const char *tag, size_t tag_len,
                                 void *data, size_t data_size,
                                 void **out_buf, size_t *out_size,
                                 int input_records, int *output_records)
{
    int ret;
    int pu_error;
    int unit_in_items;
    int unit_out_items;
    size_t unit_held_items;
    int item_metrics_available;
    int finalize;
    int raw_result;
    int unit_lock_held;
    int log_buffer_normalized = FLB_FALSE;
    int group_markers = 0;
    int log_buffer_records = input_records;
    void *cur_buf = NULL;
    size_t cur_size;
    void *tmp_buf = NULL;
    size_t tmp_size;
    struct mk_list *head;
    struct mk_list *list = NULL;
    struct flb_processor_unit *pu;
    struct flb_processor_unit *pu_next;
    struct flb_filter_instance *f_ins;
    struct flb_processor_instance *p_ins;
    struct flb_mp_chunk_cobj *chunk_cobj = NULL;
    struct mk_list *raw_last;
    struct mk_list *run_end;
    int run_units;
    int window_records;
    int window_normalized;
    int group_flags = -1;
    const char *metrics_scope;
    const char *metrics_owner;
    const char *metrics_signal;
#ifdef FLB_HAVE_METRICS
    int in_records = 0;
    int out_records = 0;
    int diff = 0;
    uint64_t ts;
    char *name;
#endif

    if (output_records) {
        *output_records = -1;
    }

    if (type == FLB_PROCESSOR_LOGS) {
        list = &proc->logs;
    }
    else if (type == FLB_PROCESSOR_METRICS) {
        list = &proc->metrics;
    }
    else if (type == FLB_PROCESSOR_TRACES) {
        list = &proc->traces;
    }
    else if (type == FLB_PROCESSOR_PROFILES) {
        list = &proc->profiles;
    }

    metrics_scope = processor_metrics_scope(proc);
    metrics_owner = processor_metrics_owner(proc);
    metrics_signal = processor_signal_type_to_string(type);

#ifdef FLB_HAVE_METRICS
    /* timestamp */
    ts = cfl_time_now();
#endif

    /* set current data buffer */
    cur_buf = data;
    cur_size = data_size;

    /* a chunk built by the caller replaces the msgpack decoding step */
    if (input_chunk) {
        if (chunk_codec_prepare(codec) != 0) {
            flb_mp_chunk_cobj_destroy(input_chunk);
            return -1;
        }
        flb_log_event_decoder_reset(&codec->decoder, NULL, 0);
        input_chunk->log_encoder = &codec->encoder;
        input_chunk->log_decoder = &codec->decoder;
        chunk_cobj = input_chunk;
    }

    /* iterate list units */
    mk_list_foreach(head, list) {
        pu = mk_list_entry(head, struct flb_processor_unit, _head);

        /* This is meant to be used when filters or processors re-inject
         * records in the pipeline. This way we can ensure that they will
         * continue the process at the right stage.
         */
        if (pu->stage < starting_stage) {
            continue;
        }

        tmp_buf = NULL;
        tmp_size = 0;
        pu_error = FLB_FALSE;
        unit_lock_held = FLB_FALSE;
        unit_in_items = -1;
        unit_out_items = -1;
        unit_held_items = 0;
        item_metrics_available = FLB_FALSE;

        if (type == FLB_PROCESSOR_LOGS) {
            if (chunk_cobj != NULL &&
                chunk_cobj->log_decoder->offset == chunk_cobj->log_decoder->length) {
                unit_in_items = flb_mp_chunk_cobj_count_log_records(chunk_cobj);
            }
            else if (!chunk_cobj && log_buffer_records >= 0) {
                unit_in_items = log_buffer_records;
            }
            else {
                unit_in_items = flb_mp_count_log_records(cur_buf, cur_size);
            }
            unit_out_items = unit_in_items;
            item_metrics_available = FLB_TRUE;
        }

        if (type == FLB_PROCESSOR_LOGS && chunk_cobj == NULL &&
            pu->unit_type == FLB_PROCESSOR_UNIT_NATIVE) {
            raw_last = head;
            raw_result = run_logs_raw_segment(proc, pu, cur_buf, cur_size, unit_in_items,
                                              tag, tag_len, &tmp_buf, &tmp_size, &raw_last);
            if (raw_result == FLB_PROCESSOR_FAILURE) {
                if (cur_buf != data) {
                    flb_free(cur_buf);
                }
                return -1;
            }
            if (raw_result != FLB_PROCESSOR_RAW_UNSUPPORTED) {
                if (raw_result == FLB_PROCESSOR_RAW_MODIFIED) {
                    if (cur_buf != data) {
                        flb_free(cur_buf);
                    }
                    cur_buf = tmp_buf;
                    cur_size = tmp_size;
                }
                log_buffer_records = unit_in_items;
                head = raw_last;
                continue;
            }
        }

        /* large buffers run record local native units in bounded windows */
        if (type == FLB_PROCESSOR_LOGS && chunk_cobj == NULL &&
            pu->unit_type == FLB_PROCESSOR_UNIT_NATIVE &&
            cur_size > FLB_PROCESSOR_LOG_WINDOW_BYTES) {
            run_end = log_window_run_end(head, list, &run_units);
            if (run_end != NULL) {
                ret = run_log_windows(proc, codec, head, run_units, tag, tag_len,
                                      cur_buf, cur_size, &tmp_buf, &tmp_size,
                                      &window_records, &window_normalized,
                                      data, data_size, &group_flags,
                                      metrics_scope, metrics_owner, metrics_signal);
                if (ret == LOG_WINDOWS_ERROR) {
                    if (cur_buf != data) {
                        flb_free(cur_buf);
                    }
                    return -1;
                }
                else if (ret == LOG_WINDOWS_DONE) {
                    if (cur_buf != data) {
                        flb_free(cur_buf);
                    }

                    if (tmp_buf == NULL) {
                        *out_buf = NULL;
                        *out_size = 0;
                        if (output_records) {
                            *output_records = 0;
                        }
                        return 0;
                    }

                    cur_buf = tmp_buf;
                    cur_size = tmp_size;
                    log_buffer_records = window_records;
                    log_buffer_normalized = window_normalized;

                    /* continue after the last unit of the run */
                    head = run_end;
                    continue;
                }
            }
        }

        /*
         * The decoder and CFL chunk belong to this processor_run() call, not
         * to a processor instance. Materialize the complete input before
         * taking the unit lock so concurrent calls do not serialize codec
         * work behind an otherwise record-local callback.
         */
        if (type == FLB_PROCESSOR_LOGS && chunk_cobj == NULL &&
            pu->unit_type == FLB_PROCESSOR_UNIT_NATIVE) {
            p_ins = pu->ctx;

            if (p_ins->p->cb_process_logs != NULL) {
                if (chunk_codec_prepare(codec) != 0) {
                    if (cur_buf != data) {
                        flb_free(cur_buf);
                    }
                    return -1;
                }

                flb_log_event_decoder_reset(&codec->decoder, cur_buf, cur_size);
                chunk_cobj = flb_mp_chunk_cobj_create(&codec->encoder, &codec->decoder);
                if (chunk_cobj == NULL) {
                    flb_log_event_decoder_reset(&codec->decoder, NULL, 0);
                    if (cur_buf != data) {
                        flb_free(cur_buf);
                    }
                    return -1;
                }

                ret = chunk_cobj_materialize(chunk_cobj);
                if (ret == CHUNK_MATERIALIZE_PARTIAL) {
                    pu_error = FLB_TRUE;
                }
            }
        }

        ret = acquire_lock(&pu->lock,
                           FLB_PROCESSOR_LOCK_RETRY_LIMIT,
                           FLB_PROCESSOR_LOCK_RETRY_DELAY);

        if (ret != FLB_TRUE) {
            if (chunk_cobj) {
                flb_mp_chunk_cobj_destroy(chunk_cobj);
            }
            return -1;
        }
        unit_lock_held = FLB_TRUE;

        /* run the unit */
        if (pu->unit_type == FLB_PROCESSOR_UNIT_FILTER) {
            /* get the filter context */
            f_ins = pu->ctx;

            if (type == FLB_PROCESSOR_LOGS && pu->condition != NULL) {
                ret = run_filter_with_condition(f_ins,
                                                pu->condition,
                                                cur_buf,
                                                cur_size,
                                                tag,
                                                tag_len,
                                                &tmp_buf,
                                                &tmp_size,
                                                proc);
            }
            else {
                /* run the filtering callback */
                ret = f_ins->p->cb_filter(cur_buf, cur_size,    /* msgpack buffer */
                                          tag, tag_len,         /* tag */
                                          &tmp_buf, &tmp_size,  /* output buffer */
                                          f_ins,                /* filter instance */
                                          proc->data,           /* (input/output) instance context */
                                          f_ins->context,       /* filter context */
                                          proc->config);
            }
#ifdef FLB_HAVE_METRICS
            name = (char *) (flb_filter_name(f_ins));
            if (log_buffer_records >= 0) {
                in_records = log_buffer_records;
            }
            else {
                in_records = flb_mp_count_log_records(cur_buf, cur_size);
            }
            cmt_counter_add(f_ins->cmt_records, ts, in_records,
                    1, (char *[]) {name});
            cmt_counter_add(f_ins->cmt_bytes, ts, tmp_size,
                    1, (char *[]) {name});

            flb_metrics_sum(FLB_METRIC_N_RECORDS, in_records, f_ins->metrics);
            flb_metrics_sum(FLB_METRIC_N_BYTES, tmp_size, f_ins->metrics);
#endif
            /*
             * The cb_filter() function return status tells us if something changed
             * during it process. The possible values are:
             *
             * - FLB_FILTER_MODIFIED: the record was modified and the output buffer
             *                        contains the new record.
             *
             * - FLB_FILTER_NOTOUCH: the record was not modified.
             *
             */
            if (ret == FLB_FILTER_MODIFIED) {

                /* release intermediate buffer */
                if (cur_buf != data) {
                    flb_free(cur_buf);
                }

                /*
                 * if the content has been modified and the returned size is zero, it means
                 * the whole content has been dropped, on this case we just return since
                 * no more data exists to be processed.
                 */
                if (tmp_size == 0) {
                    flb_free(tmp_buf);
                    *out_buf = NULL;
                    *out_size = 0;
                    unit_out_items = 0;

#ifdef FLB_HAVE_METRICS
                    /* cmetrics */
                    cmt_counter_add(f_ins->cmt_drop_records, ts, in_records,
                                    1, (char *[]) {name});

                    /* [OLD] Summarize all records removed */
                    flb_metrics_sum(FLB_METRIC_N_DROPPED,
                                    in_records, f_ins->metrics);
#endif
                    processor_metrics_update(proc, pu,
                                             metrics_scope,
                                             metrics_owner,
                                             metrics_signal,
                                             unit_in_items,
                                             unit_out_items,
                                             unit_held_items,
                                             item_metrics_available,
                                             pu_error);
                    release_lock(&pu->lock,
                                 FLB_PROCESSOR_LOCK_RETRY_LIMIT,
                                 FLB_PROCESSOR_LOCK_RETRY_DELAY);

                    return 0;
                }

                /* set new buffer */
                cur_buf = tmp_buf;
                cur_size = tmp_size;

                /*
                 * A buffer with no group markers has no groups to normalize,
                 * the scan that counts the records reports them.
                 */
                if (flb_mp_scan_log_events(tmp_buf, tmp_size, &out_records,
                                           &group_markers) == 0) {
                    log_buffer_normalized = group_markers == 0;
                }
                else {
                    out_records = flb_mp_count_log_records(tmp_buf, tmp_size);
                    log_buffer_normalized = FLB_FALSE;
                }
                log_buffer_records = out_records;
                unit_out_items = out_records;
#ifdef FLB_HAVE_METRICS
                    if (out_records > in_records) {
                        diff = (out_records - in_records);

                        /* cmetrics */
                        cmt_counter_add(f_ins->cmt_add_records, ts, diff,
                                    1, (char *[]) {name});

                        /* [OLD] Summarize new records */
                        flb_metrics_sum(FLB_METRIC_N_ADDED,
                                        diff, f_ins->metrics);
                    }
                    else if (out_records < in_records) {
                        diff = (in_records - out_records);

                        /* cmetrics */
                        cmt_counter_add(f_ins->cmt_drop_records, ts, diff,
                                    1, (char *[]) {name});

                        /* [OLD] Summarize dropped records */
                        flb_metrics_sum(FLB_METRIC_N_DROPPED,
                                        diff, f_ins->metrics);
                    }
#endif

            }
            else if (ret == FLB_FILTER_NOTOUCH) {
                /* keep original data, do nothing */
                unit_out_items = unit_in_items;
            }
        }
        else {
            /* get the processor context */
            p_ins = pu->ctx;

            ret = 0;

            /* run the process callback */
            if (type == FLB_PROCESSOR_LOGS) {
                if (p_ins->p->cb_process_logs != NULL) {

                    /* Set the processor condition if it exists */
                    if (pu->condition) {
                        flb_debug("[processor] setting condition for chunk processing (pu=%s)", pu->name);
                        chunk_cobj->condition = pu->condition;
                    }
                    else {
                        flb_debug("[processor] no condition set for processor unit (pu=%s)", pu->name);
                    }

                    /* Invoke processor plugin callback */
                    processor_log_begin(p_ins, flb_mp_chunk_cobj_count_log_records(chunk_cobj));
                    ret = p_ins->p->cb_process_logs(p_ins, chunk_cobj, tag, tag_len);
                    unit_held_items = processor_log_end(p_ins);
                    if (ret != FLB_PROCESSOR_SUCCESS) {
                        pu_error = FLB_TRUE;
                        flb_warn("[processor] failed to process chunk");
                    }
                    chunk_cobj->record_pos = NULL;

                    /* Clear the condition after processing */
                    chunk_cobj->condition = NULL;
                    release_lock(&pu->lock,
                                 FLB_PROCESSOR_LOCK_RETRY_LIMIT,
                                 FLB_PROCESSOR_LOCK_RETRY_DELAY);
                    unit_lock_held = FLB_FALSE;
                    finalize = FLB_FALSE;

                    /* is this processing_unit the last one from the list ? */
                    if (head->next == list ) {
                        finalize = FLB_TRUE;
                    }
                    else {
                        pu_next = mk_list_entry(head->next, struct flb_processor_unit, _head);
                        if (pu_next->unit_type == FLB_PROCESSOR_UNIT_FILTER) {
                            /*
                             * The next iterationm requires a raw msgpack buffer, let's do the
                             * encoding.
                             */
                            finalize = FLB_TRUE;
                        }
                    }

                    if (finalize == FLB_TRUE) {
                        /*
                         * The encoder preserves normalized groups and the logical
                         * count. Reuse them until a filter replaces this serialized
                         * buffer.
                         */
                        /* keep only the boundary markers the input already had */
                        log_buffer_normalized =
                            flb_mp_chunk_cobj_normalize_groups_ex(chunk_cobj,
                                chunk_has_group_markers(chunk_cobj) ?
                                input_group_flags(&group_flags, data, data_size) : 0) == 0;
                        log_buffer_records = flb_mp_chunk_cobj_count_log_records(chunk_cobj);

                        if (cfl_list_size(&chunk_cobj->records) == 0) {
                            if (output_records) {
                                *output_records = 0;
                            }
                            flb_log_event_encoder_reset(&codec->encoder);
                            flb_mp_chunk_cobj_destroy(chunk_cobj);

                            *out_buf = NULL;
                            *out_size = 0;
                            unit_out_items = 0;

                            processor_metrics_update(proc, pu,
                                                     metrics_scope,
                                                     metrics_owner,
                                                     metrics_signal,
                                                     unit_in_items,
                                                     unit_out_items,
                                                     unit_held_items,
                                                     item_metrics_available,
                                                     pu_error);
                            return 0;
                        }

                        /* encode chunk_cobj as msgpack */
                        ret = flb_mp_chunk_cobj_encode(chunk_cobj, (char **) &tmp_buf, &tmp_size);
                        if (ret != 0) {
                            flb_log_event_decoder_reset(&codec->decoder, NULL, 0);
                            flb_log_event_encoder_reset(&codec->encoder);
                            flb_mp_chunk_cobj_destroy(chunk_cobj);

                            if (cur_buf != data) {
                                flb_free(cur_buf);
                            }

                            pu_error = FLB_TRUE;
                            processor_metrics_update(proc, pu,
                                                     metrics_scope,
                                                     metrics_owner,
                                                     metrics_signal,
                                                     unit_in_items,
                                                     unit_out_items,
                                                     unit_held_items,
                                                     item_metrics_available,
                                                     pu_error);
                            return -1;
                        }

                        if (cur_buf != data) {
                            flb_free(cur_buf);
                        }

                        cur_buf = tmp_buf;
                        cur_size = tmp_size;


                        flb_log_event_decoder_reset(&codec->decoder, NULL, 0);
                        flb_log_event_encoder_claim_internal_buffer_ownership(&codec->encoder);
                        flb_mp_chunk_cobj_destroy(chunk_cobj);
                        chunk_cobj = NULL;
                    }

                    if (chunk_cobj != NULL) {
                        unit_out_items = flb_mp_chunk_cobj_count_log_records(chunk_cobj);
                    }
                    else if (cur_buf != NULL) {
                        if (log_buffer_records >= 0) {
                            unit_out_items = log_buffer_records;
                        }
                        else {
                            unit_out_items = flb_mp_count_log_records(cur_buf, cur_size);
                        }
                    }
                }
            }
            else if (type == FLB_PROCESSOR_METRICS) {

                if (p_ins->p->cb_process_metrics != NULL) {
                    ret = p_ins->p->cb_process_metrics(p_ins,
                                                       (struct cmt *) cur_buf,
                                                       (struct cmt **) &tmp_buf,
                                                       tag,
                                                       tag_len);

                    if (ret != FLB_PROCESSOR_SUCCESS) {
                        pu_error = FLB_TRUE;
                        processor_metrics_update(proc, pu,
                                                 metrics_scope,
                                                 metrics_owner,
                                                 metrics_signal,
                                                 unit_in_items,
                                                 unit_out_items,
                                                 unit_held_items,
                                                 item_metrics_available,
                                                 pu_error);
                        release_lock(&pu->lock,
                                     FLB_PROCESSOR_LOCK_RETRY_LIMIT,
                                     FLB_PROCESSOR_LOCK_RETRY_DELAY);

                        if (cur_buf != data) {
                            cmt_destroy(cur_buf);
                        }

                        if (out_buf != NULL) {
                            *out_buf = NULL;
                        }
                        if (out_size != NULL) {
                            *out_size = 0;
                        }

                        return -1;
                    }

                    if (cur_buf != data && cur_buf != tmp_buf) {
                        cmt_destroy(cur_buf);
                    }

                    if (tmp_buf != NULL) {
                        cur_buf = tmp_buf;
                    }
                }
            }
            else if (type == FLB_PROCESSOR_TRACES) {
                if (p_ins->p->cb_process_traces != NULL) {
                    tmp_buf = NULL;
                    out_size = NULL;
                    ret = p_ins->p->cb_process_traces(p_ins,
                                                      (struct ctrace *) cur_buf,
                                                      (struct ctrace **) &tmp_buf,
                                                      tag,
                                                      tag_len);
                    if (ret == FLB_PROCESSOR_FAILURE) {
                        pu_error = FLB_TRUE;
                        processor_metrics_update(proc, pu,
                                                 metrics_scope,
                                                 metrics_owner,
                                                 metrics_signal,
                                                 unit_in_items,
                                                 unit_out_items,
                                                 unit_held_items,
                                                 item_metrics_available,
                                                 pu_error);
                        release_lock(&pu->lock,
                                     FLB_PROCESSOR_LOCK_RETRY_LIMIT,
                                     FLB_PROCESSOR_LOCK_RETRY_DELAY);

                        return -1;
                    }
                    else if (ret == FLB_PROCESSOR_SUCCESS) {
                        if (tmp_buf == NULL) {
                            /*
                             * the processsor ran successfuly but there is no
                             * trace output, that means that the invoked processor
                             * will enqueue the trace through a different mechanism,
                             * we just return saying nothing else is needed.
                             */
                            processor_metrics_update(proc, pu,
                                                     metrics_scope,
                                                     metrics_owner,
                                                     metrics_signal,
                                                     unit_in_items,
                                                     unit_out_items,
                                                     unit_held_items,
                                                     item_metrics_available,
                                                     pu_error);
                            release_lock(&pu->lock,
                                         FLB_PROCESSOR_LOCK_RETRY_LIMIT,
                                         FLB_PROCESSOR_LOCK_RETRY_DELAY);
                            return 0;
                        }
                    }

                }
            }
            else if (type == FLB_PROCESSOR_PROFILES) {
                if (p_ins->p->cb_process_profiles != NULL) {
                    ret = p_ins->p->cb_process_profiles(p_ins,
                                                        (struct cprof *) cur_buf,
                                                        tag,
                                                        tag_len);

                    if (ret != FLB_PROCESSOR_SUCCESS) {
                        pu_error = FLB_TRUE;
                        processor_metrics_update(proc, pu,
                                                 metrics_scope,
                                                 metrics_owner,
                                                 metrics_signal,
                                                 unit_in_items,
                                                 unit_out_items,
                                                 unit_held_items,
                                                 item_metrics_available,
                                                 pu_error);
                        release_lock(&pu->lock,
                                     FLB_PROCESSOR_LOCK_RETRY_LIMIT,
                                     FLB_PROCESSOR_LOCK_RETRY_DELAY);

                        return -1;
                    }
                }
            }
        }

        processor_metrics_update(proc, pu,
                                 metrics_scope,
                                 metrics_owner,
                                 metrics_signal,
                                 unit_in_items,
                                 unit_out_items,
                                 unit_held_items,
                                 item_metrics_available,
                                 pu_error);
        if (unit_lock_held == FLB_TRUE) {
            release_lock(&pu->lock,
                         FLB_PROCESSOR_LOCK_RETRY_LIMIT,
                         FLB_PROCESSOR_LOCK_RETRY_DELAY);
        }
    }

    /* set output buffer */
    if (type == FLB_PROCESSOR_LOGS &&
        cur_buf != NULL && !log_buffer_normalized) {
        ret = flb_mp_normalize_log_buffer_groups_msgpack_ex(cur_buf, cur_size,
                                                            (char **) &tmp_buf, &tmp_size,
                                                            input_group_flags(&group_flags,
                                                                              data,
                                                                              data_size));
        if (ret == 0) {
            if (cur_buf != data) {
                flb_free(cur_buf);
            }

            cur_buf = tmp_buf;
            cur_size = tmp_size;
            log_buffer_records = -1;
        }
    }

    if (type == FLB_PROCESSOR_LOGS && cur_buf != NULL && log_buffer_records < 0) {
        log_buffer_records = flb_mp_count_log_records(cur_buf, cur_size);
    }

    if (type == FLB_PROCESSOR_LOGS && (cur_buf == NULL || log_buffer_records == 0)) {
        if (cur_buf != data) {
            flb_free(cur_buf);
        }

        if (out_buf != NULL) {
            *out_buf = NULL;
        }

        if (out_size != NULL) {
            *out_size = 0;
        }

        if (output_records) {
            *output_records = 0;
        }

        return 0;
    }

    if (out_buf != NULL) {
        *out_buf = cur_buf;
    }

    if (out_size != NULL) {
        *out_size = cur_size;
    }

    if (output_records && type == FLB_PROCESSOR_LOGS) {
        *output_records = log_buffer_records;
    }

    return 0;
}

int flb_processor_run_with_count(struct flb_processor *proc,
                                 size_t starting_stage,
                                 int type,
                                 const char *tag, size_t tag_len,
                                 void *data, size_t data_size,
                                 void **out_buf, size_t *out_size,
                                 int input_records, int *output_records)
{
    int ret;
    struct chunk_codec codec;

    codec.ready = FLB_FALSE;
    ret = processor_run(proc, &codec, NULL, starting_stage, type, tag, tag_len,
                        data, data_size, out_buf, out_size,
                        input_records, output_records);
    chunk_codec_destroy(&codec);

    return ret;
}

/*
 * A logs chunk built directly as CFL records can enter the pipeline when the
 * every unit is a native processor that processes logs. A worker thread also
 * requires every unit to be worker-safe. The whole chain is checked before
 * any unit runs so fallback can never execute an already-processed prefix a
 * second time. Filters are excluded even in non-worker callers because mixed
 * native/filter chains cross a serialization boundary between units.
 */
int flb_processor_logs_chunk_supported(struct flb_processor *proc,
                                       int worker_thread)
{
    struct mk_list *head;
    struct flb_processor_unit *pu;
    struct flb_processor_instance *p_ins;

    if (!proc || !proc->is_active || mk_list_is_empty(&proc->logs) == 0) {
        return FLB_FALSE;
    }

    mk_list_foreach(head, &proc->logs) {
        pu = mk_list_entry(head, struct flb_processor_unit, _head);
        if (pu->unit_type == FLB_PROCESSOR_UNIT_FILTER) {
            return FLB_FALSE;
        }

        p_ins = pu->ctx;
        if (p_ins->p->cb_process_logs == NULL) {
            return FLB_FALSE;
        }
        if (worker_thread == FLB_TRUE &&
            (p_ins->p->flags & FLB_PROCESSOR_FLAG_LOGS_WORKER_SAFE) == 0) {
            return FLB_FALSE;
        }
    }

    return FLB_TRUE;
}

/*
 * Run the logs processors over a chunk of CFL records. The chunk is always
 * consumed. On success the output buffer is owned by the caller, it is NULL
 * with a zero size when every record was dropped.
 */
int flb_processor_run_logs_chunk(struct flb_processor *proc,
                                 const char *tag, size_t tag_len,
                                 struct flb_mp_chunk_cobj *chunk,
                                 int worker_thread,
                                 void **out_buf, size_t *out_size,
                                 int *output_records)
{
    int ret;
    struct chunk_codec codec;

    *out_buf = NULL;
    *out_size = 0;
    if (output_records) {
        *output_records = -1;
    }

    if (!chunk) {
        return -1;
    }

    if (flb_processor_logs_chunk_supported(proc, worker_thread) == FLB_FALSE) {
        flb_mp_chunk_cobj_destroy(chunk);
        return -1;
    }

    codec.ready = FLB_FALSE;
    ret = processor_run(proc, &codec, chunk, 0, FLB_PROCESSOR_LOGS, tag, tag_len,
                        NULL, 0, out_buf, out_size, -1, output_records);
    chunk_codec_destroy(&codec);

    return ret;
}

/*
 * EXPERIMENTAL record views. The chain qualifies as a whole or not at all, so
 * a data source never mixes view and CFL execution for one batch.
 */
void flb_processor_instance_set_edit(struct flb_processor_instance *ins, int map, int action,
                                     const char *key, size_t key_len,
                                     const char *value, size_t value_len)
{
    /* 'key' and 'value' are borrowed: they must outlive the instance */
    ins->edit.map = map;
    ins->edit.action = action;
    ins->edit.key = key;
    ins->edit.key_len = key_len;
    ins->edit.value = value;
    ins->edit.value_len = value_len;
}

static struct mk_list *views_units(struct flb_processor *proc, int type)
{
    if (type == FLB_PROCESSOR_LOGS) {
        return &proc->logs;
    }

    /* other signals have no source that exposes views yet */
    return NULL;
}

static const char *views_signal(int type)
{
    if (type == FLB_PROCESSOR_LOGS) {
        return "logs";
    }

    return "unknown";
}

int flb_processor_views_supported(struct flb_processor *proc, int type, int maps)
{
    size_t count = 0;
    struct mk_list *units;
    struct mk_list *head;
    struct flb_processor_unit *pu;
    struct flb_processor_instance *p_ins;

    if (!proc || !proc->is_active) {
        return FLB_FALSE;
    }

    units = views_units(proc, type);
    if (units == NULL || mk_list_is_empty(units) == 0) {
        return FLB_FALSE;
    }

    mk_list_foreach(head, units) {
        pu = mk_list_entry(head, struct flb_processor_unit, _head);
        if (pu->unit_type == FLB_PROCESSOR_UNIT_FILTER || pu->condition != NULL ||
            count == FLB_PROCESSOR_VIEWS_UNITS) {
            return FLB_FALSE;
        }

        p_ins = pu->ctx;
        if (p_ins->edit.map == 0 || (p_ins->edit.map & ~maps) != 0) {
            return FLB_FALSE;
        }
        count++;
    }

    return FLB_TRUE;
}

int flb_processor_views_begin(struct flb_processor *proc, int type, int maps,
                              struct flb_processor_views *session)
{
    struct mk_list *head;
    struct flb_processor_unit *pu;

    memset(session, 0, sizeof(struct flb_processor_views));
    if (flb_processor_views_supported(proc, type, maps) == FLB_FALSE) {
        return -1;
    }

    session->proc = proc;
    session->type = type;
    mk_list_foreach(head, views_units(proc, type)) {
        pu = mk_list_entry(head, struct flb_processor_unit, _head);
        if (acquire_lock(&pu->lock, FLB_PROCESSOR_LOCK_RETRY_LIMIT,
                         FLB_PROCESSOR_LOCK_RETRY_DELAY) != FLB_TRUE) {
            flb_processor_views_cancel(session);
            return -1;
        }
        session->instances[session->count++] = pu->ctx;
        session->locked++;
    }

    return 0;
}

static int views_apply(const struct flb_processor_edit *edit, struct cfl_view *view)
{
    int64_t match;

    match = cfl_view_find(view, edit->key, edit->key_len);
    if (edit->action == FLB_PROCESSOR_EDIT_INSERT) {
        /* insert requires the key to be missing, it is silent otherwise */
        if (match < 0) {
            return cfl_view_append_string(view, edit->key, edit->key_len,
                                          edit->value, edit->value_len);
        }
    }
    else if (edit->action == FLB_PROCESSOR_EDIT_UPSERT) {
        if (match >= 0) {
            cfl_view_remove_at(view, (size_t) match);
        }
        return cfl_view_append_string(view, edit->key, edit->key_len,
                                      edit->value, edit->value_len);
    }
    else if (edit->action == FLB_PROCESSOR_EDIT_DELETE) {
        if (match >= 0) {
            return cfl_view_remove_at(view, (size_t) match);
        }
    }
    else if (edit->action == FLB_PROCESSOR_EDIT_RENAME) {
        if (match >= 0) {
            return cfl_view_rename_at(view, (size_t) match, edit->value, edit->value_len);
        }
    }
    else {
        return -1;
    }

    return 0;
}

int flb_processor_views_edit(struct flb_processor_views *session, int map,
                             struct cfl_view *view)
{
    size_t index;
    const struct flb_processor_edit *edit;

    if (view == NULL) {
        return 0;
    }

    /* in chain order, like the units run on CFL objects */
    for (index = 0; index < session->count; index++) {
        edit = &session->instances[index]->edit;
        if (edit->map == map && views_apply(edit, view) != 0) {
            return -1;
        }
    }

    return 0;
}

int flb_processor_views_log_record(void *session, struct flb_log_view *record)
{
    return flb_processor_views_edit(session, FLB_PROCESSOR_MAP_OTEL_LOG_ATTRIBUTES,
                                    record->otel_log_attributes);
}

static void views_release(struct flb_processor_views *session, int account,
                          int records, int error)
{
    size_t index;
    const char *scope;
    const char *owner;
    struct flb_processor_unit *pu;

    if (session->proc == NULL) {
        return;
    }

    scope = processor_metrics_scope(session->proc);
    owner = processor_metrics_owner(session->proc);
    for (index = 0; index < session->locked; index++) {
        pu = session->instances[index]->pu;
        if (account) {
            processor_metrics_update(session->proc, pu, scope, owner,
                                     views_signal(session->type),
                                     records, error ? 0 : records, 0, FLB_TRUE,
                                     error ? FLB_TRUE : FLB_FALSE);
        }
        release_lock(&pu->lock, FLB_PROCESSOR_LOCK_RETRY_LIMIT,
                     FLB_PROCESSOR_LOCK_RETRY_DELAY);
    }
    session->proc = NULL;
    session->locked = 0;
}

void flb_processor_views_end(struct flb_processor_views *session, int records, int error)
{
    views_release(session, session->locked == session->count, records, error);
}

void flb_processor_views_cancel(struct flb_processor_views *session)
{
    views_release(session, FLB_FALSE, 0, FLB_FALSE);
}

void flb_processor_destroy(struct flb_processor *proc)
{
    struct mk_list *head;
    struct mk_list *tmp;
    struct flb_processor_unit *pu;

    mk_list_foreach_safe(head, tmp, &proc->logs) {
        pu = mk_list_entry(head, struct flb_processor_unit, _head);
        mk_list_del(&pu->_head);
        flb_processor_unit_destroy(pu);
    }

    mk_list_foreach_safe(head, tmp, &proc->metrics) {
        pu = mk_list_entry(head, struct flb_processor_unit, _head);
        mk_list_del(&pu->_head);
        flb_processor_unit_destroy(pu);
    }

    mk_list_foreach_safe(head, tmp, &proc->traces) {
        pu = mk_list_entry(head, struct flb_processor_unit, _head);
        mk_list_del(&pu->_head);
        flb_processor_unit_destroy(pu);
    }

    mk_list_foreach_safe(head, tmp, &proc->profiles) {
        pu = mk_list_entry(head, struct flb_processor_unit, _head);
        mk_list_del(&pu->_head);
        flb_processor_unit_destroy(pu);
    }

    flb_free(proc);
}


static int load_from_config_format_group(struct flb_processor *proc, int type, struct cfl_variant *val)
{
    int i;
    int ret;
    char *name;
    struct cfl_variant *tmp;
    struct cfl_array *array;
    struct cfl_kvlist *kvlist;
    struct cfl_kvpair *pair = NULL;
    struct cfl_list *head;
    struct cfl_list *tmp2;
    struct flb_processor_unit *pu;
    struct flb_filter_instance *f_ins;

    if (val->type != CFL_VARIANT_ARRAY) {
        return -1;
    }

    array = val->data.as_array;
    for (i = 0; i < array->entry_count; i++) {
        /* every entry in the array must be a map */
        tmp = array->entries[i];

        if (tmp->type != CFL_VARIANT_KVLIST) {
            return -1;
        }

        kvlist = tmp->data.as_kvlist;

        /* get the processor name, this is a mandatory config field */
        tmp = cfl_kvlist_fetch(kvlist, "name");

        if (!tmp) {
            flb_error("[processor] configuration missing required 'name' field");
            return -1;
        }

        /* create the processor unit and load all the properties */
        name = tmp->data.as_string;
        pu = flb_processor_unit_create(proc, type, name);

        if (!pu) {
            return -1;
        }

        /* Handle condition property first if it exists */
        tmp = cfl_kvlist_fetch(kvlist, "condition");
        if (tmp) {
            ret = flb_processor_unit_set_property(pu, "condition", tmp);
            if (ret == -1) {
                flb_error("[processor] failed to set condition for processor '%s'", name);
                return -1;
            }
        }

        /* iterate list of properties and set each one (skip name and condition) */
        cfl_list_foreach_safe(head, tmp2, &kvlist->list) {
            pair = cfl_list_entry(head, struct cfl_kvpair, _head);

            if (strcmp(pair->key, "name") == 0 ||
                strcmp(pair->key, "condition") == 0) {
                continue;
            }

            /* If filter plugin in processor unit has its own match rule,
             * we must release the pre-allocated '*' match at first.
             */
            if (pu->unit_type == FLB_PROCESSOR_UNIT_FILTER) {

                if (strcmp(pair->key, "match") == 0) {
                    f_ins = (struct flb_filter_instance *)pu->ctx;

                    if (f_ins->match != NULL) {
                        flb_sds_destroy(f_ins->match);
                        f_ins->match = NULL;
                    }
                }
            }

            ret = flb_processor_unit_set_property(pu, pair->key, pair->val);

            if (ret == -1) {
                flb_error("cannot set property '%s' for processor '%s'", pair->key, name);
                return -1;
            }
        }
    }

    return 0;

}

/* Load processors into an input instance */
int flb_processors_load_from_config_format_group(struct flb_processor *proc, struct flb_cf_group *g)
{
    int ret;
    struct cfl_variant *val;

    /* logs */
    val = cfl_kvlist_fetch(g->properties, "logs");

    if (val) {
        ret = load_from_config_format_group(proc, FLB_PROCESSOR_LOGS, val);

        if (ret == -1) {
            flb_error("failed to load 'logs' processors");
            return -1;
        }
    }

    /* metrics */
    val = cfl_kvlist_fetch(g->properties, "metrics");

    if (val) {
        ret = load_from_config_format_group(proc, FLB_PROCESSOR_METRICS, val);

        if (ret == -1) {
            flb_error("failed to load 'metrics' processors");
            return -1;
        }
    }

    /* traces */
    val = cfl_kvlist_fetch(g->properties, "traces");
    if (val) {
        ret = load_from_config_format_group(proc, FLB_PROCESSOR_TRACES, val);

        if (ret == -1) {
            flb_error("failed to load 'traces' processors");
            return -1;
        }
    }

    /* profiles */
    val = cfl_kvlist_fetch(g->properties, "profiles");
    if (val) {
        ret = load_from_config_format_group(proc, FLB_PROCESSOR_PROFILES, val);

        if (ret == -1) {
            flb_error("failed to load 'profiles' processors");
            return -1;
        }
    }

    return 0;
}








static inline int prop_key_check(const char *key, const char *kv, int k_len)
{
    int len;

    len = strlen(key);

    if (strncasecmp(key, kv, k_len) == 0 && len == k_len) {
        return 0;
    }

    return -1;
}

int flb_processor_instance_set_property(struct flb_processor_instance *ins,
                                        const char *k, struct cfl_variant *v)
{
    int len;
    int ret;
    struct flb_kv *kv;
    struct processor_variant_property *borrowed;
    cfl_sds_t tmp = NULL;

    len = strlen(k);

    /* Special handling for condition property */
    if (prop_key_check("condition", k, len) == 0) {
        /* When condition is passed to a processor instance, forward it to the parent processor unit */
        if (ins->pu) {
            ret = flb_processor_unit_set_property(ins->pu, k, v);
            if (ret == -1) {
                flb_error("[processor] error setting condition for processor unit");
                return -1;
            }
            return 0;
        }
    }

    if (v->type == CFL_VARIANT_STRING) {
        tmp = flb_env_var_translate(ins->config->env, v->data.as_string);

        if (!tmp) {
            return -1;
        }
    }

    if (prop_key_check("alias", k, len) == 0 && tmp) {
        ins->alias = tmp;
    }
    else if (prop_key_check("log_level", k, len) == 0 && tmp) {
        ret = flb_log_get_level_str(tmp);
        flb_sds_destroy(tmp);

        if (ret == -1) {
            return -1;
        }
        ins->log_level = ret;
    }
    else {
        if (v->type == CFL_VARIANT_STRING &&
            flb_config_map_property_has_dynamic_env(ins->p->config_map, k) == FLB_TRUE) {
            flb_sds_destroy(tmp);
            tmp = flb_sds_create(v->data.as_string);
            if (!tmp) {
                return -1;
            }
        }

        /*
         * Create the property, we don't pass the value since we will
         * map it directly to avoid an extra memory allocation.
         */
        kv = flb_kv_item_create(&ins->properties, (char *) k, NULL);

        if (!kv) {
            if (tmp) {
                flb_sds_destroy(tmp);
            }
            return -1;
        }


        if (v->type == CFL_VARIANT_STRING) {
            kv->val = tmp;
        }
        else {
            borrowed = flb_calloc(1, sizeof(struct processor_variant_property));
            if (!borrowed) {
                flb_kv_item_destroy(kv);
                return -1;
            }
            borrowed->property = kv;
            borrowed->value = v;
            mk_list_add(&borrowed->_head, &ins->variant_properties);
            kv->val = (void *) v;
        }
    }

    return 0;
}

const char *flb_processor_instance_get_property(
                const char *key,
                struct flb_processor_instance *ins)
{
    return flb_kv_get_key_value(key, &ins->properties);
}

struct flb_processor_instance *flb_processor_instance_create(struct flb_config *config,
                                                             struct flb_processor_unit *pu,
                                                             int event_type,
                                                             const char *name, void *data)
{
    struct flb_processor_instance *instance;
    struct flb_processor_plugin   *plugin;
    struct mk_list                *head;
    int                            id;

    if (name == NULL) {
        return NULL;
    }

    mk_list_foreach(head, &config->processor_plugins) {
        plugin = mk_list_entry(head, struct flb_processor_plugin, _head);

        if (strcasecmp(plugin->name, name) == 0) {
            break;
        }
        plugin = NULL;
    }

    if (!plugin) {
        return NULL;
    }

    instance = flb_calloc(1, sizeof(struct flb_processor_instance));
    if (!instance) {
        flb_errno();
        return NULL;
    }
    instance->config = config;

    /* Get an ID */
    id =  0;

    /* format name (with instance id) */
    snprintf(instance->name, sizeof(instance->name) - 1,
             "%s.%i", plugin->name, id);

    instance->id         = id;
    instance->event_type = event_type;
    instance->alias = NULL;
    instance->p     = plugin;
    instance->data  = data;
    instance->log_level = -1;
    instance->pu = pu;

    mk_list_init(&instance->properties);
    mk_list_init(&instance->variant_properties);

    instance->log_encoder = flb_log_event_encoder_create(FLB_LOG_EVENT_FORMAT_DEFAULT);
    if (instance->log_encoder == NULL) {
        flb_plg_error(instance, "log event encoder initialization error");
        flb_processor_instance_destroy(instance);
        instance = NULL;
    }


    instance->log_decoder = flb_log_event_decoder_create(NULL, 0);
    if (instance->log_decoder == NULL) {
        flb_plg_error(instance, "log event decoder initialization error");
        flb_processor_instance_destroy(instance);
        instance = NULL;
    }
    flb_log_event_decoder_read_groups(instance->log_decoder, FLB_TRUE);

    return instance;
}

void flb_processor_instance_exit(struct flb_processor_instance *ins, struct flb_config *config)
{
    struct flb_processor_plugin *plugin;

    plugin = ins->p;

    if (plugin->cb_exit != NULL && ins->context != NULL) {
        plugin->cb_exit(ins, ins->context);
    }
}

const char *flb_processor_instance_get_name(struct flb_processor_instance *ins)
{
    if (ins->alias) {
        return ins->alias;
    }

    return ins->name;
}

int flb_processor_instance_check_properties(
        struct flb_processor_instance *ins,
        struct flb_config *config)
{
    int ret = 0;
    struct mk_list *config_map;
    struct flb_processor_plugin *p = ins->p;
    struct mk_list *head;
    struct mk_list *tmp;
    struct flb_kv *kv;
    int has_condition = FLB_FALSE;

    /* Check if there's a condition property and temporarily remove it */
    mk_list_foreach_safe(head, tmp, &ins->properties) {
        kv = mk_list_entry(head, struct flb_kv, _head);

        if (strcasecmp(kv->key, "condition") == 0) {
            has_condition = FLB_TRUE;
            mk_list_del(&kv->_head);
            break;
        }
    }

    if (p->config_map) {
        /*
         * Create a dynamic version of the configmap that will be used by the specific
         * instance in question.
         */
        config_map = flb_config_map_create(config, p->config_map);

        if (!config_map) {
            flb_error("[native processor] error loading config map for '%s' plugin",
                      p->name);

            /* Put the condition property back */
            if (has_condition) {
                mk_list_add(&kv->_head, &ins->properties);
            }

            return -1;
        }
        ins->config_map = config_map;

        /* Validate incoming properties against config map */
        ret = flb_config_map_properties_check(ins->p->name,
                                              &ins->properties,
                                              ins->config_map);

        /* Put the condition property back */
        if (has_condition) {
            mk_list_add(&kv->_head, &ins->properties);
        }

        if (ret == -1) {
            if (config->program_name) {
                flb_helper("try the command: %s -F %s -h\n",
                           config->program_name, ins->p->name);
            }
            return -1;
        }
    }
    else if (has_condition) {
        /* Put the condition property back if no config map */
        mk_list_add(&kv->_head, &ins->properties);
    }

    return 0;
}

int flb_processor_instance_init(
        struct flb_processor_instance *ins,
        void *source_plugin_instance,
        int source_plugin_type,
        struct flb_config *config)
{
    int ret;
    char *name;
    struct flb_processor_plugin *p;

    if (ins->log_level == -1 &&
        config->log != NULL) {
        ins->log_level = config->log->level;
    }

    p = ins->p;

    /* Get name or alias for the instance */
    name = (char *) flb_processor_instance_get_name(ins);

    /* CMetrics */
    ins->cmt = cmt_create();

    if (!ins->cmt) {
        flb_error("[processor] could not create cmetrics context: %s",
                  name);
        return -1;
    }

    /*
     * Before to call the initialization callback, make sure that the received
     * configuration parameters are valid if the plugin is registering a config map.
     */
    if (flb_processor_instance_check_properties(ins, config) == -1) {
        return -1;
    }

    if (processor_hold_prepare(ins) != 0) {
        flb_error("[processor] could not prepare retention accounting series");
        return -1;
    }

    /* Initialize the input */
    if (p->cb_init != NULL) {
        ret = p->cb_init(ins,
                         source_plugin_instance,
                         source_plugin_type,
                         config);

        if (ret != 0) {
            flb_error("[processor] failed initialize processor %s", ins->name);
            return -1;
        }
    }

    return 0;
}

void flb_processor_instance_set_context(struct flb_processor_instance *ins, void *context)
{
    ins->context = context;
}

void flb_processor_instance_destroy(struct flb_processor_instance *ins)
{
    struct mk_list *head;
    struct mk_list *tmp;
    struct processor_variant_property *entry;

    if (ins == NULL) {
        return;
    }

    /* destroy config map */
    if (ins->config_map != NULL) {
        flb_config_map_destroy(ins->config_map);
    }

    mk_list_foreach_safe(head, tmp, &ins->variant_properties) {
        entry = mk_list_entry(head, struct processor_variant_property, _head);
        entry->property->val = NULL;
        mk_list_del(&entry->_head);
        flb_free(entry);
    }

    /* release properties */
    flb_kv_release(&ins->properties);

    /* Remove metrics */
#ifdef FLB_HAVE_METRICS
    if (ins->cmt != NULL) {
        cmt_destroy(ins->cmt);
    }
#endif

    if (ins->alias != NULL) {
        flb_sds_destroy(ins->alias);
    }

    if (ins->log_encoder != NULL) {
        flb_log_event_encoder_destroy(ins->log_encoder);
    }

    if (ins->log_decoder != NULL) {
        flb_log_event_decoder_destroy(ins->log_decoder);
    }

    flb_free(ins);
}
