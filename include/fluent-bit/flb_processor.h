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

#ifndef FLB_PROCESSOR_H
#define FLB_PROCESSOR_H

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_config_map.h>
#include <fluent-bit/flb_config_format.h>

#include <ctraces/ctraces.h>
#include <cmetrics/cmetrics.h>
#include <cprofiles/cprofiles.h>

struct cfl_view;
struct flb_log_view;

/* Processor plugin result values */
#define FLB_PROCESSOR_SUCCESS        0
#define FLB_PROCESSOR_FAILURE       -1

/*
 * Optional raw callbacks execute a complete native segment in configuration
 * order and preserve record cardinality. All units must use the same callback
 * and enable logs_raw_enabled during init, with no conditions. The runner
 * locks all participating units and accounts
 * for each separately. Existing CFL callbacks remain the fallback for the whole
 * segment. Raw callbacks never modify or release the input buffer.
 * MODIFIED transfers a separately allocated output buffer to the caller.
 * NOTOUCH, UNSUPPORTED and FAILURE leave output NULL/zero. UNSUPPORTED must
 * discard any partial output and invoke no externally visible side effects.
 */
#define FLB_PROCESSOR_RAW_NOTOUCH      0
#define FLB_PROCESSOR_RAW_MODIFIED     1
#define FLB_PROCESSOR_RAW_UNSUPPORTED  2

/* Processor event types */
#define FLB_PROCESSOR_LOGS           1
#define FLB_PROCESSOR_METRICS        2
#define FLB_PROCESSOR_TRACES         4
#define FLB_PROCESSOR_PROFILES       8

/* Type of processor unit: 'pipeline filter' or 'native unit' */
#define FLB_PROCESSOR_UNIT_NATIVE    0
#define FLB_PROCESSOR_UNIT_FILTER    1

/*
 * Plugin flags
 *
 * FLB_PROCESSOR_FLAG_LOG_WINDOWS: the logs callback only depends on each
 * record and its group, so the processor chain can run it over large buffers
 * in group aligned windows.
 *
 * FLB_PROCESSOR_FLAG_LOGS_WORKER_SAFE: the logs callback is safe to invoke
 * from an input protocol worker. It must not depend on the caller's event
 * loop, scheduler, coroutine or thread-local state, emit records through
 * thread-bound APIs, or require ordering between independently received
 * batches.
 */
#define FLB_PROCESSOR_FLAG_LOG_WINDOWS 1
#define FLB_PROCESSOR_FLAG_LOGS_WORKER_SAFE (1 << 1)
/* Declares the appended cb_preflight descriptor extension. */
#define FLB_PROCESSOR_FLAG_PREFLIGHT (1 << 2)
#define FLB_PROCESSOR_FLAG_INPUT_STOP (1 << 3)

/*
 * EXPERIMENTAL: declared edits.
 *
 * A processor instance whose whole job is a fixed edit of a key/value map can
 * declare it during init with flb_processor_instance_set_edit(). A data source
 * that exposes that map as a CFL view (see cfl_view.h) then applies the edit
 * itself, without materializing CFL objects and without calling the plugin.
 * The declaration names a map, not a signal, so it is the same for every
 * signal. The callbacks of the plugin stay the reference: they run whenever
 * the source, or another unit of the chain, does not support the declared
 * path, and must produce the same result.
 */
#define FLB_PROCESSOR_MAP_OTEL_LOG_ATTRIBUTES  (1 << 0)

#define FLB_PROCESSOR_EDIT_INSERT  1    /* add the key when it is missing */
#define FLB_PROCESSOR_EDIT_UPSERT  2    /* add the key, replacing its value */
#define FLB_PROCESSOR_EDIT_DELETE  3    /* remove the key */
#define FLB_PROCESSOR_EDIT_RENAME  4    /* rename the key to 'value' */

struct flb_processor_edit {
    int map;                               /* FLB_PROCESSOR_MAP_*, 0 when unset */
    int action;                            /* FLB_PROCESSOR_EDIT_* */
    const char *key;
    size_t key_len;
    const char *value;
    size_t value_len;
};

/* The current values mean the processor stack will
 * wait for 2 seconds at most in 50 millisecond increments
 * for each processor unit.
 *
 * This is the worst case scenario and in reality there will
 * be no wait in 99.9% of the cases.
 */
#define FLB_PROCESSOR_LOCK_RETRY_LIMIT 40
#define FLB_PROCESSOR_LOCK_RETRY_DELAY 50000

/* These forward definitions are necessary in order to avoid
 * inclussion conflicts.
 */

struct flb_log_event;
struct flb_input_instance;
struct flb_log_event_decoder;
struct flb_log_event_encoder;
struct flb_processor_instance;
struct flb_condition;
struct flb_mp_chunk_cobj;

struct flb_processor_unit {
    int event_type;
    int unit_type;
    flb_sds_t name;
    size_t stage;

    /*
     * Opaque data type for custom reference (for pipeline filters this
     * contains the filter instance context.
     */
    void *ctx;

    /* Conditional processing: if set, determines if the processor should
     * be applied to a specific record
     */
    struct flb_condition *condition;

    /* This lock is meant to cover the case where two output plugin
     * worker threads flb_output_flush_create calls overlap which
     * could cause flb_processor_run to be invoked by both of them
     * at the same time with the same context.
     *
     * This could cause certain non thread aware filters such as
     * filter_lua to modify internal structures leading to corruption
     * and crashes.
    */
    pthread_mutex_t lock;
    /*
     * pipeline filters needs to be linked somewhere since the destroy
     * function will do the mk_list_del(). To avoid corruptions we link
     * normal filters here, this list is never iterated or used besides
     * for this purpose.
     */
    struct mk_list unused_list;

    /* link to struct flb_processor->(logs, metrics, traces, profiles) list */
    struct mk_list _head;

    /* link to parent processor */
    void *parent;
};

struct flb_processor {
    int is_active;

    /* user-defined processor name */
    flb_sds_t name;

    /* lists for different types */
    struct mk_list logs;
    struct mk_list metrics;
    struct mk_list traces;
    struct mk_list profiles;

    size_t stage_count;
    /*
     * opaque data type to reference anything specific from the caller, for input
     * plugins this will contain the input instance context.
     */
    void *data;
    int source_plugin_type;

    flb_pipefd_t notification_channel;

    /*
     * Processor chain accounting metrics
     * ----------------------------------
     * These counters are registered in the owner context metrics (input/output)
     * and updated per processor unit execution.
     */
    struct cmt_counter *cmt_invocations;
    struct cmt_counter *cmt_errors;
    struct cmt_counter *cmt_items_in;
    struct cmt_counter *cmt_items_out;
    struct cmt_counter *cmt_items_drop;
    struct cmt_counter *cmt_items_add;

    /* Fluent Bit context */
    struct flb_config *config;

    /* Appended accounting extensions preserve existing DSO offsets. */
    struct cmt_counter *cmt_items_held;
    struct cmt_gauge *cmt_items_held_current;
    struct cmt_counter *cmt_accounting_errors;
};

struct flb_processor_plugin {
    int flags;             /* FLB_PROCESSOR_FLAG_* capabilities  */
    char *name;            /* Processor short name               */
    char *description;     /* Description                        */

    /* Config map */
    struct flb_config_map *config_map;

    /* Callbacks */
    int (*cb_init) (struct flb_processor_instance *,
                    void *,
                    int,
                    struct flb_config *);

    int (*cb_process_logs) (struct flb_processor_instance *,
                            void *,       /* struct flb_mp_chunk_cobj_create */
                            const char *,
                            int);

    int (*cb_process_logs_raw) (struct flb_processor_instance **, size_t,
                                const void *, size_t,
                                void **, size_t *,
                                const char *, int);

    int (*cb_process_metrics) (struct flb_processor_instance *,
                               struct cmt *, /* in */
                               struct cmt **, /* out */
                               const char *,
                               int);

    int (*cb_process_traces) (struct flb_processor_instance *,
                              struct ctrace *,
                              struct ctrace **,
                              const char *,
                              int);

    int (*cb_process_profiles) (struct flb_processor_instance *,
                              struct cprof *,
                              const char *,
                              int);

    int (*cb_exit) (struct flb_processor_instance *, void *);

    /* Notification: this callback will be invoked anytime a notification is received*/
    int (*cb_notification) (struct flb_processor_instance *, struct flb_config *, void *);

    struct mk_list _head;  /* Link to parent list (config->filters) */

    /*
     * Optional extension, enabled only by FLB_PROCESSOR_FLAG_PREFLIGHT.
     * Configuration-only validation: the config map is temporary.
     * Do not start collectors, register metrics or retain instance context.
     * Release all temporary resources before returning; may run more than once.
     */
    int (*cb_preflight) (struct flb_processor_instance *, struct flb_config *);

    /* Optional INPUT_STOP extension, input-only. Runs once on the input owner
     * thread before the input cb_exit and before scheduler destruction, also
     * for partially initialized chains and reload. Cancel admissions/timers
     * (flb_sched_timer_invalidate), discard/count pending data. Do not append,
     * enter another unit's VM or free context: processor cb_exit owns cleanup.
     * A nonzero result is logged but cannot interrupt shutdown. */
    int (*cb_input_stop) (struct flb_processor_instance *, void *);

};

struct flb_processor_instance {
    int id;                                /* instance id              */
    int log_level;                         /* instance log level       */
    int event_type;                        /* event type               */
    int logs_raw_enabled;                  /* set during init for compatible configurations */
    char name[32];                         /* numbered name            */
    char *alias;                           /* alias name               */
    void *context;                         /* Instance local context   */
    void *data;
    struct flb_processor_unit *pu;         /* processor unit linked to */
    struct flb_processor_plugin *p;        /* original plugin          */
    struct mk_list properties;             /* config properties        */
    struct mk_list *config_map;            /* configuration map        */

    struct flb_log_event_decoder *log_decoder;
    struct flb_log_event_encoder *log_encoder;

    /*
     * CMetrics
     * --------
     */
    struct cmt *cmt;                      /* parent context               */

    flb_pipefd_t notification_channel;

    /* Keep a reference to the original context this instance belongs to */
    struct flb_config *config;

    /* Appended to preserve existing DSO field offsets. */
    struct mk_list variant_properties;     /* borrowed typed values    */
    int input_stopped;                     /* owner-thread stop guard  */
    int log_callback_active;
    int accounting_error_logged;
    size_t log_hold_limit;
    size_t log_held_delta;
    size_t log_held_current;
    struct flb_processor_edit edit;        /* declared edit, map 0 when there is none */
};


/* Processor stack */

struct flb_processor *flb_processor_create(struct flb_config *config,
                                           char *name,
                                           void *source_plugin_instance,
                                           int source_plugin_type);

int flb_processor_is_active(struct flb_processor *proc);
void flb_processor_input_stop(struct flb_processor *proc);

/* Owner-thread log retention accounting, for non-worker-safe input processors.
 * HOLD reports committed native ownership during a CFL log callback only;
 * exclude group markers. Release follows successful engine queue transfer.
 * Discard settles a policy/shutdown loss, including from cb_input_stop.
 * Failure preserves inventory, logs once and counts accounting errors. These
 * functions never transfer payloads, append or stop the input. */
int flb_processor_log_hold(struct flb_processor_instance *ins, size_t records);
int flb_processor_log_release(struct flb_processor_instance *ins, size_t records);
int flb_processor_log_discard(struct flb_processor_instance *ins, size_t records);

int flb_processor_init(struct flb_processor *proc);
int flb_processor_preflight(struct flb_processor *proc);
void flb_processor_destroy(struct flb_processor *proc);

int flb_processor_run(struct flb_processor *proc,
                      size_t starting_stage,
                      int type,
                      const char *tag, size_t tag_len,
                      void *data, size_t data_size,
                      void **out_buf, size_t *out_size);


/* Carry known logical log counts through the pipeline. -1 means unknown. */
int flb_processor_run_with_count(struct flb_processor *proc, size_t starting_stage, int type,
                                 const char *tag, size_t tag_len, void *data, size_t data_size,
                                 void **out_buf, size_t *out_size,
                                 int input_records, int *output_records);

/* Run the logs processors over a chunk of CFL records, consuming the chunk */
int flb_processor_logs_chunk_supported(struct flb_processor *proc,
                                       int worker_thread);
int flb_processor_run_logs_chunk(struct flb_processor *proc,
                                 const char *tag, size_t tag_len,
                                 struct flb_mp_chunk_cobj *chunk,
                                 int worker_thread,
                                 void **out_buf, size_t *out_size,
                                 int *output_records);

/*
 * EXPERIMENTAL: apply the declared edits of a processor chain to map views.
 *
 * 'type' selects the chain (FLB_PROCESSOR_LOGS, ...) and 'maps' are the
 * FLB_PROCESSOR_MAP_* views the data source can expose. The source checks the
 * whole chain with flb_processor_views_supported() before decoding anything,
 * then brackets one batch with begin/end and calls flb_processor_views_edit()
 * for every map of every record. Units stay locked between begin and end, and
 * end accounts the batch on each unit like one invocation of its callback. A
 * source that gives the batch up and hands it to another path, which accounts
 * it there, ends the session with flb_processor_views_cancel() instead.
 */
#define FLB_PROCESSOR_VIEWS_UNITS 8

struct flb_processor_views {
    struct flb_processor *proc;
    int type;
    size_t count;
    size_t locked;
    struct flb_processor_instance *instances[FLB_PROCESSOR_VIEWS_UNITS];
};

void flb_processor_instance_set_edit(struct flb_processor_instance *ins, int map, int action,
                                     const char *key, size_t key_len,
                                     const char *value, size_t value_len);
int flb_processor_views_supported(struct flb_processor *proc, int type, int maps);
int flb_processor_views_begin(struct flb_processor *proc, int type, int maps,
                              struct flb_processor_views *session);
int flb_processor_views_edit(struct flb_processor_views *session, int map,
                             struct cfl_view *view);
void flb_processor_views_end(struct flb_processor_views *session, int records, int error);
void flb_processor_views_cancel(struct flb_processor_views *session);

/* flb_log_view_editor callback: 'session' is a struct flb_processor_views */
int flb_processor_views_log_record(void *session, struct flb_log_view *record);

struct flb_processor_unit *flb_processor_unit_create(struct flb_processor *proc,
                                                     int event_type,
                                                     char *unit_name);
void flb_processor_unit_destroy(struct flb_processor_unit *pu);
int flb_processor_unit_set_property(struct flb_processor_unit *pu, const char *k, struct cfl_variant *v);
int flb_processor_unit_set_property_str(struct flb_processor_unit *pu, const char *k, const char *v);

int flb_processors_load_from_config_format_group(struct flb_processor *proc, struct flb_cf_group *g);

/* Processor plugin instance */
struct flb_processor_instance *flb_processor_instance_create(struct flb_config *config,
                                                             struct flb_processor_unit *pu,
                                                             int event_type,
                                                             const char *name, void *data);

void flb_processor_instance_destroy(
        struct flb_processor_instance *ins);

int flb_processor_instance_init(
        struct flb_processor_instance *ins,
        void *source_plugin_instance,
        int source_plugin_type,
        struct flb_config *config);

void flb_processor_instance_exit(
        struct flb_processor_instance *ins,
        struct flb_config *config);

void flb_processor_instance_set_context(
        struct flb_processor_instance *ins,
        void *context);

int flb_processor_instance_check_properties(
        struct flb_processor_instance *ins,
        struct flb_config *config);

int flb_processor_instance_set_property(
        struct flb_processor_instance *ins,
        const char *k, struct cfl_variant *v);

const char *flb_processor_instance_get_property(
                const char *key,
                struct flb_processor_instance *ins);

const char *flb_processor_instance_get_name(
                struct flb_processor_instance *ins);

static inline int flb_processor_instance_config_map_set(
                    struct flb_processor_instance *ins,
                    void *context)
{
    return flb_config_map_set(ins->config, &ins->properties, ins->config_map, context);
}

static inline
struct flb_input_instance *flb_processor_get_input_instance(struct flb_processor_unit *pu)
{
        struct flb_processor *processor;
        struct flb_input_instance *ins;

        processor = (struct flb_processor *) pu->parent;
        ins = (struct flb_input_instance *) processor->data;

        return ins;
}

struct mk_list *flb_processor_get_global_config_map(struct flb_config *config);

#endif
