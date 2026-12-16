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
#include <fluent-bit/flb_filter_plugin.h>
#include <fluent-bit/flb_filter.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_parser.h>
#include <fluent-bit/flb_plugin.h>
#include <fluent-bit/flb_processor.h>
#include <fluent-bit/flb_unescape.h>
#include <fluent-bit/flb_log_event_decoder.h>
#include <fluent-bit/flb_log_event_encoder.h>

#include "kube_conf.h"
#include "kube_meta.h"
#include "kube_regex.h"
#include "kube_property.h"
#include "kubernetes_aws.h"

#include <stdio.h>
#include <errno.h>
#include <msgpack.h>
#include <sys/stat.h>

/* Merge status used by merge_log_handler() */
#define MERGE_NONE        0 /* keep the original log value */
#define MERGE_PARSED      1 /* merge parsed string (log_buf)             */
#define FLB_KUBE_LOCAL_LOGS_INPUT "fluentbit_logs"

static int wait_for_pod_service_map_refresh(struct flb_kube *ctx)
{
    int ret;
    int shutdown;
    struct flb_time current_time;
    struct timespec deadline;

    pthread_mutex_lock(&ctx->aws_pod_service_mutex);

    flb_time_get(&current_time);
    deadline = current_time.tm;
    deadline.tv_sec += ctx->aws_pod_service_map_refresh_interval;

    while (!ctx->aws_pod_service_shutdown) {
        ret = pthread_cond_timedwait(&ctx->aws_pod_service_cond,
                                     &ctx->aws_pod_service_mutex,
                                     &deadline);
        if (ret == ETIMEDOUT) {
            break;
        }
        else if (ret != 0) {
            flb_plg_error(ctx->ins,
                          "Failed waiting for pod service map refresh");
            break;
        }
    }

    shutdown = ctx->aws_pod_service_shutdown;
    pthread_mutex_unlock(&ctx->aws_pod_service_mutex);

    return shutdown;
}

static void *update_pod_service_map(void *arg)
{
    struct flb_kube *ctx;

    ctx = arg;

    flb_engine_evl_init();
    ctx->aws_pod_service_event_loop = mk_event_loop_create(256);
    if (ctx->aws_pod_service_event_loop == NULL) {
        flb_plg_error(ctx->ins,
                      "Failed to create event loop for pod service map");
        return NULL;
    }
    flb_engine_evl_set(ctx->aws_pod_service_event_loop);

    while (1) {
        fetch_pod_service_map(ctx,
                              ctx->aws_pod_association_endpoint,
                              &ctx->aws_pod_service_mutex);
        flb_plg_debug(ctx->ins,
                      "Updating pod to service map after %d seconds",
                      ctx->aws_pod_service_map_refresh_interval);

        if (wait_for_pod_service_map_refresh(ctx)) {
            break;
        }
    }

    return NULL;
}

static int get_stream(msgpack_object *body, int journal_mode)
{
    msgpack_object *stream;

    stream = flb_kube_meta_field(body, "stream");
    if (stream == NULL && journal_mode) {
        stream = flb_kube_meta_field(body, "STREAM");
    }
    if (stream == NULL) {
        return FLB_KUBE_PROP_NO_STREAM;
    }

    if (stream->type == MSGPACK_OBJECT_STR && stream->via.str.size == 6) {
        if (memcmp(stream->via.str.ptr, "stdout", 6) == 0) {
            return FLB_KUBE_PROP_STREAM_STDOUT;
        }
        if (memcmp(stream->via.str.ptr, "stderr", 6) == 0) {
            return FLB_KUBE_PROP_STREAM_STDERR;
        }
    }

    return FLB_KUBE_PROP_STREAM_UNKNOWN;
}

static int should_exclude(int pod_property, int namespace_property)
{
    if (pod_property != FLB_KUBE_PROP_UNDEF) {
        return pod_property == FLB_KUBE_PROP_TRUE;
    }

    return namespace_property == FLB_KUBE_PROP_TRUE;
}

static int value_trim_size(msgpack_object o)
{
    int i;
    int size = o.via.str.size;

    for (i = size - 1; i > 0; i--) {
        if (o.via.str.ptr[i] == '\n') {
            size -= 1;
            continue;
        }

        if (o.via.str.ptr[i - 1] == '\\' &&
            (o.via.str.ptr[i] == 'n' || o.via.str.ptr[i] == 'r')) {
            size -= 2;
            i--;
        }
        else {
            break;
        }
    }

    return size;
}

static int merge_log_handler(msgpack_object o,
                             struct flb_parser *parser,
                             void **out_buf, size_t *out_size,
                             struct flb_time *log_time,
                             struct flb_kube *ctx)
{
    int ret;
    size_t new_size;
    int root_type = FLB_PACK_JSON_UNDEFINED;
    int records = 0;
    char *tmp;

    /* Reset vars */
    *out_buf = NULL;
    *out_size = 0;

    /* Reserve one extra byte for the string terminator. */
    if (o.via.str.size >= ctx->unesc_buf_size) {
        new_size = (size_t) o.via.str.size + 1;
        tmp = flb_realloc(ctx->unesc_buf, new_size);
        if (tmp) {
            ctx->unesc_buf = tmp;
            ctx->unesc_buf_size = new_size;
        }
        else {
            flb_errno();
            return MERGE_NONE;
        }
    }

    /* Copy the string value and append the required NULL byte */
    ctx->unesc_buf_len = o.via.str.size;
    memcpy(ctx->unesc_buf, o.via.str.ptr, o.via.str.size);
    ctx->unesc_buf[ctx->unesc_buf_len] = '\0';

    /* An annotation takes precedence over the configured merge parser. */
    if (parser == NULL) {
        parser = ctx->merge_parser;
    }

    if (parser) {
        ret = flb_parser_do(parser, ctx->unesc_buf, ctx->unesc_buf_len,
                            out_buf, out_size, log_time);
        if (ret < 0) {
            return MERGE_NONE;
        }
        if (flb_time_to_nanosec(log_time) == 0L) {
            flb_time_get(log_time);
        }
        return MERGE_PARSED;
    }

    ret = flb_pack_json_recs(ctx->unesc_buf, ctx->unesc_buf_len,
                             (char **) out_buf, out_size, &root_type, &records, NULL);
    if (ret != 0) {
        return MERGE_NONE;
    }

    if (root_type != FLB_PACK_JSON_OBJECT || records != 1) {
        flb_plg_debug(ctx->ins, "cannot merge JSON, type=%i records=%i", root_type, records);
        flb_free(*out_buf);
        *out_buf = NULL;
        return MERGE_NONE;
    }

    return MERGE_PARSED;
}

static const struct {
    const char *attribute;
    const char *field;
} otel_metadata_fields[] = {
    {"k8s.namespace.name", "namespace_name"},
    {"k8s.pod.name", "pod_name"},
    {"k8s.pod.uid", "pod_id"},
    {"k8s.pod.ip", "pod_ip"},
    {"k8s.node.name", "host"},
    {"k8s.container.name", "container_name"},
    {"container.id", "docker_id"},
};

static const char otel_pod_label[] = "k8s.pod.label.";
static const char otel_pod_annotation[] = "k8s.pod.annotation.";

static const char *otel_metadata_field(const char *attribute)
{
    size_t i;

    for (i = 0; i < sizeof(otel_metadata_fields) / sizeof(otel_metadata_fields[0]); i++) {
        if (strcmp(attribute, otel_metadata_fields[i].attribute) == 0) {
            return otel_metadata_fields[i].field;
        }
    }

    return NULL;
}

static int otel_attribute_has_prefix(const char *attribute, const char *prefix, size_t len)
{
    return strncmp(attribute, prefix, len) == 0 && attribute[len] != '\0';
}

static int validate_otel_projection(struct flb_kube *ctx)
{
    struct mk_list *head;
    struct mk_list *previous;
    struct flb_config_map_val *entry;
    struct flb_config_map_val *other;

    if (ctx->otel_resource_attributes == NULL ||
        mk_list_is_empty(ctx->otel_resource_attributes) == 0) {
        ctx->otel_resource_attributes = NULL;
        return 0;
    }

    if (ctx->dummy_meta || ctx->namespace_metadata_only) {
        flb_plg_error(ctx->ins, "otel_resource_attributes requires pod metadata "
                      "with Dummy_Meta and Namespace_Metadata_Only disabled");
        return -1;
    }

    flb_config_map_foreach(head, entry, ctx->otel_resource_attributes) {
        if (strchr(entry->val.str, ',') != NULL) {
            flb_plg_error(ctx->ins, "otel_resource_attributes expects one attribute per list item");
            return -1;
        }
        if (otel_metadata_field(entry->val.str) == NULL &&
            !otel_attribute_has_prefix(entry->val.str, otel_pod_label, sizeof(otel_pod_label) - 1) &&
            !otel_attribute_has_prefix(entry->val.str, otel_pod_annotation,
                                       sizeof(otel_pod_annotation) - 1)) {
            flb_plg_error(ctx->ins, "unsupported OTLP resource attribute '%s'", entry->val.str);
            return -1;
        }

        flb_config_map_foreach(previous, other, ctx->otel_resource_attributes) {
            if (previous == head) {
                break;
            }
            if (strcmp(entry->val.str, other->val.str) == 0) {
                flb_plg_error(ctx->ins, "duplicate OTLP resource attribute '%s'", entry->val.str);
                return -1;
            }
        }
    }

    /* A fresh container ID must not inherit a previous resource's metadata. */
    ctx->cache_use_docker_id = FLB_TRUE;

    return 0;
}

static int cb_kube_init(struct flb_filter_instance *f_ins,
                        struct flb_config *config,
                        void *data)
{
    int ret;
    struct flb_kube *ctx;
    (void) data;

    /* Create configuration context */
    ctx = flb_kube_conf_create(f_ins, config);
    if (!ctx) {
        return -1;
    }

    if (validate_otel_projection(ctx) != 0) {
        flb_kube_conf_destroy(ctx);
        return -1;
    }

    f_ins->track_log_groups = ctx->otel_resource_attributes != NULL;
    f_ins->enforce_exclusions = f_ins->track_log_groups &&
                                (ctx->k8s_logging_exclude || ctx->namespace_exclude);

    /* Initialize regex context */
    ret = flb_kube_regex_init(ctx);
    if (ret == -1) {
        flb_kube_conf_destroy(ctx);
        return -1;
    }

    /* Set context */
    flb_filter_set_context(f_ins, ctx);

    /*
     * Get Kubernetes Metadata: we gather this at the beginning
     * as we need this information to process logs in Kubernetes
     * environment, otherwise the service should not start.
     */
    flb_kube_meta_init(ctx, config);

    if (ctx->aws_use_pod_association) {
        ret = pthread_mutex_init(&ctx->aws_pod_service_mutex, NULL);
        if (ret != 0) {
            flb_plg_error(ctx->ins,
                          "Failed to initialize pod service map mutex");
            flb_kube_conf_destroy(ctx);
            return -1;
        }

        ret = pthread_cond_init(&ctx->aws_pod_service_cond, NULL);
        if (ret != 0) {
            flb_plg_error(ctx->ins,
                          "Failed to initialize pod service map condition");
            pthread_mutex_destroy(&ctx->aws_pod_service_mutex);
            flb_kube_conf_destroy(ctx);
            return -1;
        }
        ctx->aws_pod_service_sync_initialized = FLB_TRUE;

        ret = pthread_create(&ctx->aws_pod_service_thread,
                             NULL,
                             update_pod_service_map,
                             ctx);
        if (ret != 0) {
            flb_plg_error(ctx->ins,
                          "Failed to create pod service map background thread");
            pthread_cond_destroy(&ctx->aws_pod_service_cond);
            pthread_mutex_destroy(&ctx->aws_pod_service_mutex);
            ctx->aws_pod_service_sync_initialized = FLB_FALSE;
        }
        else {
            ctx->aws_pod_service_thread_created = FLB_TRUE;
        }
    }

    return 0;
}

static msgpack_object *find_otel_attribute(msgpack_object *map, const char *attribute)
{
    const char *field;

    if (otel_attribute_has_prefix(attribute, otel_pod_label, sizeof(otel_pod_label) - 1)) {
        return flb_kube_meta_field(flb_kube_meta_field(map, "labels"),
                                   attribute + sizeof(otel_pod_label) - 1);
    }
    if (otel_attribute_has_prefix(attribute, otel_pod_annotation,
                                  sizeof(otel_pod_annotation) - 1)) {
        return flb_kube_meta_field(flb_kube_meta_field(map, "annotations"),
                                   attribute + sizeof(otel_pod_annotation) - 1);
    }

    field = otel_metadata_field(attribute);
    return flb_kube_meta_field(map, field);
}

static msgpack_object *journal_container_id(msgpack_object *body)
{
    msgpack_object *id;

    id = flb_kube_meta_field(body, "CONTAINER_ID_FULL");
    if (id == NULL) {
        id = flb_kube_meta_field(body, "container_id_full");
    }
    if (!id || id->type != MSGPACK_OBJECT_STR || id->via.str.size == 0) {
        return NULL;
    }

    return id;
}

static int begin_otel_resource(struct flb_log_event_encoder *encoder, struct flb_kube *ctx,
                               msgpack_object *metadata, msgpack_object *journal_body)
{
    int ret = 0;
    int started = FLB_FALSE;
    msgpack_object *value;
    struct mk_list *head;
    struct flb_config_map_val *entry;

    if (metadata->type != MSGPACK_OBJECT_NIL && metadata->type != MSGPACK_OBJECT_MAP) {
        return -1;
    }

    flb_config_map_foreach(head, entry, ctx->otel_resource_attributes) {
        if (journal_body != NULL && strcmp(entry->val.str, "container.id") == 0) {
            value = journal_container_id(journal_body);
        }
        else {
            value = find_otel_attribute(metadata, entry->val.str);
        }
        if (value == NULL || value->type != MSGPACK_OBJECT_STR) {
            continue;
        }

        if (!started) {
            ret = flb_log_event_encoder_group_init(encoder);
            if (ret == 0) {
                ret = flb_log_event_encoder_append_metadata_values(encoder,
                                                                   FLB_LOG_EVENT_CSTRING_VALUE("schema"),
                                                                   FLB_LOG_EVENT_CSTRING_VALUE("otlp"),
                                                                   FLB_LOG_EVENT_CSTRING_VALUE("resource_id"),
                                                                   FLB_LOG_EVENT_INT64_VALUE(0),
                                                                   FLB_LOG_EVENT_CSTRING_VALUE("scope_id"),
                                                                   FLB_LOG_EVENT_INT64_VALUE(0));
            }
            if (ret == 0) {
                ret = flb_log_event_encoder_append_body_cstring(encoder, "resource");
            }
            if (ret == 0) {
                ret = flb_log_event_encoder_body_begin_map(encoder);
            }
            if (ret == 0) {
                ret = flb_log_event_encoder_append_body_cstring(encoder, "attributes");
            }
            if (ret == 0) {
                ret = flb_log_event_encoder_body_begin_map(encoder);
            }
            if (ret != 0) {
                break;
            }
            started = FLB_TRUE;
        }

        ret = flb_log_event_encoder_append_body_values(encoder,
                                                       FLB_LOG_EVENT_CSTRING_VALUE(entry->val.str),
                                                       FLB_LOG_EVENT_MSGPACK_OBJECT_VALUE(value));
        if (ret != 0) {
            break;
        }
    }

    if (ret == 0 && started) {
        ret = flb_log_event_encoder_body_commit_map(encoder);
        if (ret == 0) {
            ret = flb_log_event_encoder_body_commit_map(encoder);
        }
        if (ret == 0) {
            ret = flb_log_event_encoder_group_header_end(encoder);
        }
    }

    if (ret != 0) {
        return -1;
    }

    return started;
}

/* A pod's current image and ID need not describe an older journal entry. */
static int append_journal_metadata(struct flb_log_event_encoder *encoder,
                                   msgpack_object *metadata, msgpack_object *body)
{
    int ret;
    size_t i;
    msgpack_object *id;
    msgpack_object *cached_id;
    msgpack_object *image;
    msgpack_object *hash;
    msgpack_object_kv *entry;

    if (metadata->type != MSGPACK_OBJECT_MAP) {
        return -1;
    }

    id = journal_container_id(body);
    cached_id = flb_kube_meta_field(metadata, "docker_id");
    if (id && cached_id && msgpack_object_equal(*id, *cached_id)) {
        return flb_log_event_encoder_append_body_msgpack_object(encoder, metadata);
    }

    image = flb_kube_meta_field(metadata, "container_image");
    hash = flb_kube_meta_field(metadata, "container_hash");
    ret = flb_log_event_encoder_body_begin_map(encoder);
    for (i = 0; i < metadata->via.map.size && ret == FLB_EVENT_ENCODER_SUCCESS; i++) {
        entry = &metadata->via.map.ptr[i];
        if (&entry->val == cached_id || &entry->val == image || &entry->val == hash) {
            continue;
        }
        ret = flb_log_event_encoder_append_body_msgpack_object(encoder, &entry->key);
        if (ret == FLB_EVENT_ENCODER_SUCCESS) {
            ret = flb_log_event_encoder_append_body_msgpack_object(encoder, &entry->val);
        }
    }
    if (ret == FLB_EVENT_ENCODER_SUCCESS && id) {
        ret = flb_log_event_encoder_append_body_values(encoder,
                                                       FLB_LOG_EVENT_CSTRING_VALUE("docker_id"),
                                                       FLB_LOG_EVENT_MSGPACK_OBJECT_VALUE(id));
    }
    if (ret == FLB_EVENT_ENCODER_SUCCESS) {
        ret = flb_log_event_encoder_body_commit_map(encoder);
    }

    return ret;
}

static int append_merged_log(struct flb_log_event_encoder *encoder,
                             struct flb_kube *ctx, msgpack_object_map *map, int trim)
{
    int ret = FLB_EVENT_ENCODER_SUCCESS;
    size_t i;
    msgpack_object_kv *entry;

    if (map->size == 0) {
        return FLB_EVENT_ENCODER_SUCCESS;
    }

    if (ctx->merge_log_key) {
        ret = flb_log_event_encoder_append_body_string(encoder, ctx->merge_log_key,
                                                       flb_sds_len(ctx->merge_log_key));
        if (ret == FLB_EVENT_ENCODER_SUCCESS) {
            ret = flb_log_event_encoder_body_begin_map(encoder);
        }
    }

    for (i = 0; i < map->size && ret == FLB_EVENT_ENCODER_SUCCESS; i++) {
        entry = &map->ptr[i];
        ret = flb_log_event_encoder_append_body_msgpack_object(encoder, &entry->key);
        if (ret != FLB_EVENT_ENCODER_SUCCESS) {
            break;
        }

        if (trim && entry->val.type == MSGPACK_OBJECT_STR) {
            ret = flb_log_event_encoder_append_body_string(encoder, (char *) entry->val.via.str.ptr,
                                                           value_trim_size(entry->val));
        }
        else {
            ret = flb_log_event_encoder_append_body_msgpack_object(encoder, &entry->val);
        }
    }

    if (ctx->merge_log_key && ret == FLB_EVENT_ENCODER_SUCCESS) {
        ret = flb_log_event_encoder_body_commit_map(encoder);
    }

    return ret;
}

static int pack_map_content(struct flb_log_event_encoder *encoder,
                            msgpack_object *body, msgpack_object *metadata,
                            const char *kube_buf, size_t kube_size,
                            const char *namespace_buf, size_t namespace_size,
                            struct flb_time *timestamp,
                            struct flb_parser *parser,
                            struct flb_kube *ctx)
{
    int ret;
    size_t i;
    size_t off = 0;
    size_t log_size = 0;
    void *log_buf = NULL;
    msgpack_unpacked result;
    msgpack_object *log = NULL;
    msgpack_object_map *merged = NULL;
    msgpack_object_kv *entry;
    struct flb_time log_time;

    msgpack_unpacked_init(&result);
    if (ctx->merge_log) {
        log = flb_kube_meta_field(body, "log");
    }

    if (log && log->type == MSGPACK_OBJECT_MAP) {
        merged = &log->via.map;
    }
    else if (log && log->type == MSGPACK_OBJECT_STR) {
        flb_time_zero(&log_time);
        ret = merge_log_handler(*log, parser, &log_buf, &log_size, &log_time, ctx);
        if (ret == MERGE_PARSED) {
            ret = msgpack_unpack_next(&result, log_buf, log_size, &off);
            if (ret == MSGPACK_UNPACK_SUCCESS && off == log_size &&
                result.data.type == MSGPACK_OBJECT_MAP) {
                merged = &result.data.via.map;
                if (flb_time_to_nanosec(&log_time) != 0) {
                    timestamp = &log_time;
                }
            }
        }
        else {
            log_buf = NULL;
        }
    }

    ret = flb_log_event_encoder_set_timestamp(encoder, timestamp);
    for (i = 0; i < body->via.map.size && ret == FLB_EVENT_ENCODER_SUCCESS; i++) {
        entry = &body->via.map.ptr[i];
        /* Keep the original value whenever it could not be merged. */
        if (&entry->val == log && merged && !ctx->keep_log) {
            continue;
        }

        ret = flb_log_event_encoder_append_body_values(encoder,
                                                       FLB_LOG_EVENT_MSGPACK_OBJECT_VALUE(&entry->key),
                                                       FLB_LOG_EVENT_MSGPACK_OBJECT_VALUE(&entry->val));
    }

    if (merged && ret == FLB_EVENT_ENCODER_SUCCESS) {
        ret = append_merged_log(encoder, ctx, merged, log_buf != NULL && ctx->merge_log_trim);
    }
    msgpack_unpacked_destroy(&result);
    flb_free(log_buf);

    if (ret != FLB_EVENT_ENCODER_SUCCESS ||
        (ctx->otel_resource_attributes != NULL && !ctx->otel_keep_metadata)) {
        return ret;
    }

    /* Each cache lookup already limits its result to the first packed map. */
    if (kube_buf && kube_size > 0) {
        ret = flb_log_event_encoder_append_body_cstring(encoder, "kubernetes");
        if (ret != FLB_EVENT_ENCODER_SUCCESS) {
            return ret;
        }
        if (ctx->use_journal && ctx->otel_resource_attributes) {
            ret = append_journal_metadata(encoder, metadata, body);
        }
        else {
            ret = flb_log_event_encoder_append_body_raw_msgpack(encoder, (char *) kube_buf, kube_size);
        }
    }

    if (ret == FLB_EVENT_ENCODER_SUCCESS && namespace_buf && namespace_size > 0) {
        ret = flb_log_event_encoder_append_body_cstring(encoder, "kubernetes_namespace");
        if (ret == FLB_EVENT_ENCODER_SUCCESS) {
            ret = flb_log_event_encoder_append_body_raw_msgpack(encoder, (char *) namespace_buf,
                                                                namespace_size);
        }
    }

    return ret;
}

static int cb_kube_filter(const void *data, size_t bytes,
                          const char *tag, int tag_len,
                          void **out_buf, size_t *out_bytes,
                          struct flb_filter_instance *f_ins,
                          struct flb_input_instance *i_ins,
                          void *filter_context,
                          struct flb_config *config)
{
    int ret;
    int32_t record_type;
    int group_open = FLB_FALSE;
    int input_group;
    int resource_checked = FLB_FALSE;
    int journal_mode;
    int pass_through;
    int prefix_needs_group_end = FLB_FALSE;
    size_t checked_prefix = 0;
    size_t complete_prefix = 0;
    size_t off = 0;
    size_t group_header_size = 0;
    const char *group_header = NULL;
    char *dummy_cache_buf = NULL;
    const char *cache_buf = NULL;
    size_t cache_size = 0;
    const char *namespace_cache_buf = NULL;
    size_t namespace_cache_size = 0;
    struct flb_parser *parser = NULL;
    struct flb_kube *ctx = filter_context;
    struct flb_processor_unit *unit = f_ins->parent_processor;
    struct flb_processor *processor;
    struct flb_kube_meta meta = {0};
    struct flb_kube_props props = {0};
    struct flb_kube_meta namespace_meta = {0};
    struct flb_kube_props namespace_props = {0};
    struct flb_log_event_encoder log_encoder;
    struct flb_log_event_decoder log_decoder;
    struct flb_log_event log_event;

    /* Output processors pass an output instance in the input argument. */
    if (unit != NULL) {
        processor = unit->parent;
        if (processor->source_plugin_type != FLB_PLUGIN_INPUT) {
            i_ins = NULL;
        }
    }

    journal_mode = ctx->use_journal && !ctx->dummy_meta;
    input_group = ctx->otel_resource_attributes != NULL && f_ins->input_log_group_open;
    if (!journal_mode) {
        if (ctx->dummy_meta == FLB_TRUE) {
            ret = flb_kube_dummy_meta_get(&dummy_cache_buf, &cache_size);
            cache_buf = dummy_cache_buf;
        }
        else if (i_ins != NULL && i_ins->p != NULL &&
                 strcmp(i_ins->p->name, FLB_KUBE_LOCAL_LOGS_INPUT) == 0) {
            ret = flb_kube_meta_get_local(ctx,
                                          &cache_buf, &cache_size,
                                          &namespace_cache_buf,
                                          &namespace_cache_size,
                                          &meta, &props,
                                          &namespace_meta, &namespace_props);
        }
        else {
            /* Check if we have some cached metadata for the incoming events */
            ret = flb_kube_meta_get(ctx,
                                    tag, tag_len,
                                    data, bytes,
                                    &cache_buf, &cache_size,
                                    &namespace_cache_buf, &namespace_cache_size,
                                    &meta, &props,
                                    &namespace_meta, &namespace_props);
        }
        if (ret == -1) {
            flb_kube_meta_release(&meta);
            flb_kube_prop_destroy(&props);
            flb_kube_meta_release(&namespace_meta);
            flb_kube_prop_destroy(&namespace_props);
            flb_free(dummy_cache_buf);
            return FLB_FILTER_NOTOUCH;
        }
    }

    ret = flb_log_event_decoder_init(&log_decoder, (char *) data, bytes);

    if (ret != FLB_EVENT_DECODER_SUCCESS) {
        flb_plg_error(ctx->ins,
                      "Log event decoder initialization error : %d", ret);

        flb_kube_meta_release(&meta);
        flb_kube_prop_destroy(&props);
        flb_kube_meta_release(&namespace_meta);
        flb_kube_prop_destroy(&namespace_props);
        flb_free(dummy_cache_buf);

        goto filter_failed;
    }

    ret = flb_log_event_encoder_init(&log_encoder,
                                     FLB_LOG_EVENT_FORMAT_DEFAULT);

    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_plg_error(ctx->ins,
                      "Log event encoder initialization error : %d", ret);

        flb_log_event_decoder_destroy(&log_decoder);
        flb_kube_meta_release(&meta);
        flb_kube_prop_destroy(&props);
        flb_kube_meta_release(&namespace_meta);
        flb_kube_prop_destroy(&namespace_props);
        flb_free(dummy_cache_buf);

        goto filter_failed;
    }

    if (ctx->otel_resource_attributes != NULL) {
        flb_log_event_decoder_read_groups(&log_decoder, FLB_TRUE);
    }

    while ((ret = flb_log_event_decoder_next(
                    &log_decoder,
                    &log_event)) == FLB_EVENT_DECODER_SUCCESS) {
        off = log_decoder.offset;
        if (ctx->otel_resource_attributes != NULL) {
            if (flb_log_event_decoder_get_record_type(&log_event, &record_type) != 0) {
                goto notouch;
            }
            if (record_type == FLB_LOG_EVENT_GROUP_START) {
                if (group_open && flb_log_event_encoder_group_end(&log_encoder) != 0) {
                    goto notouch;
                }
                group_open = FLB_FALSE;
                input_group = FLB_TRUE;
                group_header = log_decoder.record_base;
                group_header_size = log_decoder.record_length;
                resource_checked = FLB_FALSE;
                continue;
            }
            if (record_type == FLB_LOG_EVENT_GROUP_END) {
                if (input_group && group_header == NULL &&
                    flb_log_event_encoder_emit_raw_record(&log_encoder, log_decoder.record_base,
                                                          log_decoder.record_length) != 0) {
                    goto notouch;
                }
                input_group = FLB_FALSE;
                group_header = NULL;
                checked_prefix = log_encoder.output_length;
                complete_prefix = checked_prefix;
                prefix_needs_group_end = FLB_FALSE;
                continue;
            }
        }
        pass_through = FLB_FALSE;
        /* A journal batch can contain records from multiple pods and the host. */
        if (journal_mode) {
            cache_buf = NULL;
            cache_size = 0;
            namespace_cache_buf = NULL;
            namespace_cache_size = 0;
            ret = flb_kube_meta_get(ctx,
                                    tag, tag_len,
                                    log_decoder.record_base, log_decoder.record_length,
                                    &cache_buf, &cache_size,
                                    &namespace_cache_buf, &namespace_cache_size,
                                    &meta, &props,
                                    &namespace_meta, &namespace_props);
            if (ret == -1) {
                ret = FLB_EVENT_ENCODER_SUCCESS;
                if (ctx->otel_resource_attributes != NULL) {
                    pass_through = FLB_TRUE;
                    goto emit_record;
                }
                goto record_cleanup;
            }
        }

        parser = NULL;

        switch (get_stream(log_event.body, journal_mode)) {
        case FLB_KUBE_PROP_STREAM_STDOUT:
            {
                if (should_exclude(props.stdout_exclude,
                                   namespace_props.stdout_exclude)) {
                    goto record_cleanup;
                }
                if (props.stdout_parser != NULL) {
                    parser = flb_parser_get(props.stdout_parser, config);
                }
            }
            break;
        case FLB_KUBE_PROP_STREAM_STDERR:
            {
                if (should_exclude(props.stderr_exclude,
                                   namespace_props.stderr_exclude)) {
                    goto record_cleanup;
                }
                if (props.stderr_parser != NULL) {
                    parser = flb_parser_get(props.stderr_parser, config);
                }
            }
            break;
        default:
            {
                if (should_exclude(props.stdout_exclude,
                                   namespace_props.stdout_exclude) &&
                    should_exclude(props.stderr_exclude,
                                   namespace_props.stderr_exclude)) {
                    goto record_cleanup;
                }
                if (props.stdout_parser && props.stderr_parser &&
                    strcmp(props.stdout_parser, props.stderr_parser) == 0) {
                    parser = flb_parser_get(props.stdout_parser, config);
                }
            }
            break;
        }

        if (ctx->otel_resource_attributes != NULL && !input_group &&
            (journal_mode || !resource_checked)) {
            ret = begin_otel_resource(&log_encoder, ctx, &meta.pod_metadata.data,
                                      journal_mode ? log_event.body : NULL);
            if (ret < 0) {
                goto notouch;
            }
            group_open = ret;
            resource_checked = FLB_TRUE;
        }

emit_record:
        if (group_header != NULL) {
            ret = flb_log_event_encoder_emit_raw_record(&log_encoder, group_header,
                                                        group_header_size);
            if (ret != 0) {
                goto notouch;
            }
            group_header = NULL;
        }

        if (pass_through ||
            (ctx->otel_resource_attributes && !ctx->merge_log && !ctx->otel_keep_metadata)) {
            /* Projection by itself changes only the surrounding resource group. */
            ret = flb_log_event_encoder_emit_raw_record(&log_encoder, log_decoder.record_base,
                                                        log_decoder.record_length);
        }
        else {
            ret = flb_log_event_encoder_begin_record(&log_encoder);
            if (ret != FLB_EVENT_ENCODER_SUCCESS) {
                goto record_cleanup;
            }

            if (ctx->otel_resource_attributes != NULL) {
                ret = flb_log_event_encoder_set_metadata_from_msgpack_object(&log_encoder,
                                                                             log_event.metadata);
                if (ret != FLB_EVENT_ENCODER_SUCCESS) {
                    goto notouch;
                }
            }

            ret = pack_map_content(&log_encoder, log_event.body, &meta.pod_metadata.data,
                                   cache_buf, cache_size, namespace_cache_buf, namespace_cache_size,
                                   &log_event.timestamp, parser, ctx);
            if (ret != FLB_EVENT_ENCODER_SUCCESS) {
                goto notouch;
            }

            ret = flb_log_event_encoder_commit_record(&log_encoder);
            if (ret != FLB_EVENT_ENCODER_SUCCESS) {
                flb_log_event_encoder_rollback_record(&log_encoder);
            }
        }

        if (ret == FLB_EVENT_ENCODER_SUCCESS) {
            checked_prefix = log_encoder.output_length;
            prefix_needs_group_end = group_open;
            if (journal_mode && group_open) {
                ret = flb_log_event_encoder_group_end(&log_encoder);
                group_open = FLB_FALSE;
                if (ret == FLB_EVENT_ENCODER_SUCCESS) {
                    checked_prefix = log_encoder.output_length;
                    prefix_needs_group_end = FLB_FALSE;
                }
            }
            if (!prefix_needs_group_end) {
                complete_prefix = checked_prefix;
            }
        }

record_cleanup:
        if (journal_mode) {
            flb_kube_meta_release(&meta);
            flb_kube_prop_destroy(&props);
            flb_kube_meta_release(&namespace_meta);
            flb_kube_prop_destroy(&namespace_props);
            memset(&meta, 0, sizeof(meta));
            memset(&namespace_meta, 0, sizeof(namespace_meta));
        }

        if (ret != FLB_EVENT_ENCODER_SUCCESS) {
            if (ctx->otel_resource_attributes != NULL) {
                goto notouch;
            }
            break;
        }
    }

    if (ctx->otel_resource_attributes != NULL &&
        (off != bytes ||
         (group_open && flb_log_event_encoder_group_end(&log_encoder) != 0) ||
         (group_header != NULL &&
          flb_log_event_encoder_emit_raw_record(&log_encoder, group_header, group_header_size) != 0))) {
        goto notouch;
    }

    /* Release meta fields */
    if (!journal_mode) {
        flb_kube_meta_release(&meta);
        flb_kube_prop_destroy(&props);
        flb_kube_meta_release(&namespace_meta);
        flb_kube_prop_destroy(&namespace_props);
    }

    if (ctx->dummy_meta == FLB_TRUE) {
        flb_free(dummy_cache_buf);
    }

    *out_buf   = log_encoder.output_buffer;
    *out_bytes = log_encoder.output_length;

    flb_log_event_encoder_claim_internal_buffer_ownership(&log_encoder);

    flb_log_event_decoder_destroy(&log_decoder);
    flb_log_event_encoder_destroy(&log_encoder);

    return FLB_FILTER_MODIFIED;

notouch:
    /* Without exclusions the entire original batch is safe to forward. */
    if (f_ins->enforce_exclusions && checked_prefix > 0) {
        /*
         * Complete only groups created here. The input can continue its own
         * group in a later append.
         */
        log_encoder.buffer.size = checked_prefix;
        log_encoder.output_length = checked_prefix;
        log_encoder.output_buffer = log_encoder.buffer.data;
        if (prefix_needs_group_end && flb_log_event_encoder_group_end(&log_encoder) != 0) {
            log_encoder.output_length = complete_prefix;
            log_encoder.output_buffer = log_encoder.buffer.data;
        }
        if (log_encoder.output_length > 0) {
            flb_plg_error(ctx->ins, "keeping completed logs after Kubernetes resource encoding failed");
            *out_buf = log_encoder.output_buffer;
            *out_bytes = log_encoder.output_length;
            flb_log_event_encoder_claim_internal_buffer_ownership(&log_encoder);
            ret = FLB_FILTER_MODIFIED;
            goto failed_cleanup;
        }
    }
    ret = FLB_FILTER_NOTOUCH;

failed_cleanup:
    flb_log_event_decoder_destroy(&log_decoder);
    flb_log_event_encoder_destroy(&log_encoder);
    flb_free(dummy_cache_buf);
    flb_kube_meta_release(&meta);
    flb_kube_prop_destroy(&props);
    flb_kube_meta_release(&namespace_meta);
    flb_kube_prop_destroy(&namespace_props);

    if (ret == FLB_FILTER_MODIFIED) {
        return ret;
    }

filter_failed:
    if (f_ins->enforce_exclusions) {
        /* A failed rewrite cannot return records that the configured policy excludes. */
        flb_plg_error(ctx->ins, "dropping log batch after Kubernetes resource encoding failed");
        *out_buf = NULL;
        *out_bytes = 0;
        return FLB_FILTER_MODIFIED;
    }

    if (ctx->otel_resource_attributes != NULL) {
        flb_plg_error(ctx->ins, "resource encoding failed, forwarding original logs");
    }
    return FLB_FILTER_NOTOUCH;
}

static int cb_kube_exit(void *data, struct flb_config *config)
{
    struct flb_kube *ctx;

    ctx = data;

    if (ctx->aws_pod_service_thread_created) {
        pthread_mutex_lock(&ctx->aws_pod_service_mutex);
        ctx->aws_pod_service_shutdown = FLB_TRUE;
        pthread_cond_signal(&ctx->aws_pod_service_cond);
        pthread_mutex_unlock(&ctx->aws_pod_service_mutex);

        pthread_join(ctx->aws_pod_service_thread, NULL);
        ctx->aws_pod_service_thread_created = FLB_FALSE;
    }

    if (ctx->aws_pod_service_event_loop) {
        mk_event_loop_destroy(ctx->aws_pod_service_event_loop);
        ctx->aws_pod_service_event_loop = NULL;
    }

    if (ctx->aws_pod_service_sync_initialized) {
        pthread_cond_destroy(&ctx->aws_pod_service_cond);
        pthread_mutex_destroy(&ctx->aws_pod_service_mutex);
        ctx->aws_pod_service_sync_initialized = FLB_FALSE;
    }

    flb_kube_conf_destroy(ctx);

    return 0;
}

/* Configuration properties map */
static struct flb_config_map config_map[] = {

    {
     FLB_CONFIG_MAP_STR, "otel_resource_attributes", NULL,
     FLB_CONFIG_MAP_MULT, FLB_TRUE, offsetof(struct flb_kube, otel_resource_attributes),
     "List of Kubernetes attributes to emit as OTLP log resources."
    },

    {
     FLB_CONFIG_MAP_BOOL, "otel_keep_metadata", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, otel_keep_metadata),
     "With OTLP resource projection enabled, also append the legacy Kubernetes body maps."
    },

    /* Buffer size for HTTP Client when reading responses from API Server */
    {
     FLB_CONFIG_MAP_SIZE, "buffer_size", "32K",
     0, FLB_TRUE, offsetof(struct flb_kube, buffer_size),
     "buffer size to receive response from API server",
    },

    /* TLS: set debug 'level' */
    {
     FLB_CONFIG_MAP_INT, "tls.debug", "0",
     0, FLB_TRUE, offsetof(struct flb_kube, tls_debug),
     "set TLS debug level: 0 (no debug), 1 (error), "
     "2 (state change), 3 (info) and 4 (verbose)"
    },

    /* TLS: enable verification */
    {
     FLB_CONFIG_MAP_BOOL, "tls.verify", "true",
     0, FLB_TRUE, offsetof(struct flb_kube, tls_verify),
     "enable or disable verification of TLS peer certificate"
    },

    /* TLS: set tls.vhost feature */
    {
     FLB_CONFIG_MAP_STR, "tls.vhost", NULL,
     0, FLB_TRUE, offsetof(struct flb_kube, tls_vhost),
     "set optional TLS virtual host"
    },

    /* TLS: set tls.hostame_verification feature */
    {
     FLB_CONFIG_MAP_BOOL, "tls.verify_hostname", "off",
     0, FLB_TRUE, offsetof(struct flb_kube, tls_verify_hostname),
     "enable or disable to verify hostname"
    },

    /* Merge structured record as independent keys */
    {
     FLB_CONFIG_MAP_BOOL, "merge_log", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, merge_log),
     "merge 'log' key content as individual keys"
    },

    /* Optional parser for 'log' key content */
    {
     FLB_CONFIG_MAP_STR, "merge_parser", NULL,
     0, FLB_FALSE, 0,
     "specify a 'parser' name to parse the 'log' key content"
    },

    /* New key name to merge the structured content of 'log' */
    {
     FLB_CONFIG_MAP_STR, "merge_log_key", NULL,
     0, FLB_TRUE, offsetof(struct flb_kube, merge_log_key),
     "set the 'key' name where the content of 'key' will be placed. Only "
     "used if the option 'merge_log' is enabled"
    },

    /* On merge, trim field values (remove possible ending \n or \r) */
    {
     FLB_CONFIG_MAP_BOOL, "merge_log_trim", "true",
     0, FLB_TRUE, offsetof(struct flb_kube, merge_log_trim),
     "remove ending '\\n' or '\\r' characters from the log content"
    },

    /* Keep original log key after successful merging/parsing */
    {
     FLB_CONFIG_MAP_BOOL, "keep_log", "true",
     0, FLB_TRUE, offsetof(struct flb_kube, keep_log),
     "keep original log content if it was successfully parsed and merged"
    },

    /* Full Kubernetes API server URL */
    {
     FLB_CONFIG_MAP_STR, "kube_url", "https://kubernetes.default.svc",
     0, FLB_FALSE, 0,
     "Kubernetes API server URL"
    },

    /*
     * If set, meta-data load will be attempted from files in this dir,
     * falling back to API if not existing.
     */
    {
     FLB_CONFIG_MAP_STR, "kube_meta_preload_cache_dir", NULL,
     0, FLB_TRUE, offsetof(struct flb_kube, meta_preload_cache_dir),
     "set directory with metadata files"
    },

    /* Kubernetes TLS: CA file */
    {
     FLB_CONFIG_MAP_STR, "kube_ca_file", FLB_KUBE_CA,
     0, FLB_TRUE, offsetof(struct flb_kube, tls_ca_file),
     "Kubernetes TLS CA file"
    },

    /* Kubernetes TLS: CA certs path */
    {
     FLB_CONFIG_MAP_STR, "kube_ca_path", NULL,
     0, FLB_TRUE, offsetof(struct flb_kube, tls_ca_path),
     "Kubernetes TLS ca path"
    },

    /* Kubernetes Tag prefix */
    {
     FLB_CONFIG_MAP_STR, "kube_tag_prefix", FLB_KUBE_TAG_PREFIX,
     0, FLB_TRUE, offsetof(struct flb_kube, kube_tag_prefix),
     "prefix used in tag by the input plugin"
    },

    /* Kubernetes Namespace file */
    {
     FLB_CONFIG_MAP_STR, "kube_namespace_file", FLB_KUBE_NAMESPACE,
     0, FLB_TRUE, offsetof(struct flb_kube, namespace_file),
     "Kubernetes namespace file"
    },

    /* Kubernetes Token file */
    {
     FLB_CONFIG_MAP_STR, "kube_token_file", FLB_KUBE_TOKEN,
     0, FLB_TRUE, offsetof(struct flb_kube, token_file),
     "Kubernetes authorization token file"
    },

    /* Kubernetes Token command */
    {
     FLB_CONFIG_MAP_STR, "kube_token_command", NULL,
     FLB_CONFIG_MAP_SENSITIVE, FLB_FALSE, 0,
     "command to get Kubernetes authorization token"
    },

    /* Include Kubernetes Labels in the final record ? */
    {
     FLB_CONFIG_MAP_BOOL, "labels", "true",
     0, FLB_TRUE, offsetof(struct flb_kube, labels),
     "include Kubernetes labels on every record"
    },

    /* Include Kubernetes Annotations in the final record ? */
    {
     FLB_CONFIG_MAP_BOOL, "annotations", "true",
     0, FLB_TRUE, offsetof(struct flb_kube, annotations),
     "include Kubernetes annotations on every record"
    },

    /* Include Kubernetes OwnerReferences in the final record ? */
    {
     FLB_CONFIG_MAP_BOOL, "owner_references", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, owner_references),
     "include Kubernetes owner references on every record"
    },

    /* Include Kubernetes Namespace Labels in the final record ? */
    {
     FLB_CONFIG_MAP_BOOL, "namespace_labels", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, namespace_labels),
     "include Kubernetes namespace labels on every record"
    },
    /* Include Kubernetes Namespace Annotations in the final record ? */
    {
     FLB_CONFIG_MAP_BOOL, "namespace_annotations", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, namespace_annotations),
     "include Kubernetes namespace annotations on every record"
    },
    /* Allow Kubernetes Namespaces to exclude their Pods' logs ? */
    {
     FLB_CONFIG_MAP_BOOL, "namespace_exclude", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, namespace_exclude),
     "allow namespaces to exclude their pods' logs via the fluentbit.io/exclude "
     "annotation (requires access to the namespaces API)"
    },
    /* Ignore pod metadata entirely, useful for fetching only namespace meta */
    {
     FLB_CONFIG_MAP_BOOL, "namespace_metadata_only", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, namespace_metadata_only),
     "ignore pod metadata entirely and only fetch namespace metadata"
    },

    /*
     * The Application may 'propose' special configuration keys
     * to the logging agent (Fluent Bit) through the annotations
     * set in the Pod definition, e.g:
     *
     *  "annotations": {
     *      "logging": {"parser": "apache"}
     *  }
     *
     * As of now, Fluent Bit/filter_kubernetes supports the following
     * options under the 'logging' map value:
     *
     * - k8s-logging.parser:  propose Fluent Bit to parse the content
     *                        using the  pre-defined parser in the
     *                        value (e.g: apache).
     * - k8s-logging.exclude: Fluent Bit allows Pods to exclude themselves
     *
     * By default all options are disabled, so each option needs to
     * be enabled manually.
     */
    {
     FLB_CONFIG_MAP_BOOL, "k8s-logging.parser", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, k8s_logging_parser),
     "allow Pods to suggest a parser"
    },
    {
     FLB_CONFIG_MAP_BOOL, "k8s-logging.exclude", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, k8s_logging_exclude),
     "allow Pods to exclude themselves from the logging pipeline"
    },

    /* Use Systemd Journal mode ? */
    {
     FLB_CONFIG_MAP_BOOL, "use_journal", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, use_journal),
     "use Journald (Systemd) mode"
    },

    /* Custom Tag Regex */
    {
     FLB_CONFIG_MAP_STR, "regex_parser", NULL,
     0, FLB_FALSE, 0,
     "optional regex parser to extract metadata from container name or container log file name"
    },

    /* Generate dummy metadata (only for test/dev purposes) */
    {
     FLB_CONFIG_MAP_BOOL, "dummy_meta", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, dummy_meta),
     "use 'dummy' metadata, do not talk to API server"
    },

    /*
     * Poll DNS status to mitigate unreliable network issues.
     * See fluent/fluent-bit/2144.
     */
    {
     FLB_CONFIG_MAP_INT, "dns_retries", "6",
     0, FLB_TRUE, offsetof(struct flb_kube, dns_retries),
     "dns lookup retries N times until the network start working"
    },

    {
     FLB_CONFIG_MAP_TIME, "dns_wait_time", "30",
     0, FLB_TRUE, offsetof(struct flb_kube, dns_wait_time),
     "dns interval between network status checks"
    },
    /* Fetch K8s meta when docker_id has changed */
    {
     FLB_CONFIG_MAP_BOOL, "cache_use_docker_id", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, cache_use_docker_id),
     "fetch K8s meta when docker_id is changed"
    },

    {
     FLB_CONFIG_MAP_BOOL, "use_tag_for_meta", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, use_tag_for_meta),
     "use tag associated to retrieve metadata instead of kube-server"
    },

    /*
     * Enable the feature for using kubelet to get pods information
     */
    {
     FLB_CONFIG_MAP_BOOL, "use_kubelet", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, use_kubelet),
     "use kubelet to get metadata instead of kube-server"
    },
    /*
     * The kubelet host for /pods endpoint, default is 127.0.0.1
     * Will only check when "use_kubelet" config is set to true
     */
    {
     FLB_CONFIG_MAP_STR, "kubelet_host", "127.0.0.1",
     0, FLB_TRUE, offsetof(struct flb_kube, kubelet_host),
     "kubelet host to connect with when using kubelet"
    },
    /*
     * The kubelet port for /pods endpoint, default is 10250
     * Will only check when "use_kubelet" config is set to true
     */
    {
     FLB_CONFIG_MAP_INT, "kubelet_port", "10250",
     0, FLB_TRUE, offsetof(struct flb_kube, kubelet_port),
     "kubelet port to connect with when using kubelet"
    },
    {
     FLB_CONFIG_MAP_TIME, "kube_token_ttl", "10m",
     0, FLB_TRUE, offsetof(struct flb_kube, kube_token_ttl),
     "kubernetes token ttl, until it is reread from the token file. Default: 10m"
    },
    /*
     * Set TTL for K8s cached metadata 
     */
    {
     FLB_CONFIG_MAP_TIME, "kube_meta_cache_ttl", "0",
     0, FLB_TRUE, offsetof(struct flb_kube, kube_meta_cache_ttl),
     "configurable TTL for K8s cached metadata. " 
     "By default, it is set to 0 which means TTL for cache entries is disabled and " 
     "cache entries are evicted at random when capacity is reached. " 
     "In order to enable this option, you should set the number to a time interval. " 
     "For example, set this value to 60 or 60s and cache entries " 
     "which have been created more than 60s will be evicted"
    },
    {
     FLB_CONFIG_MAP_TIME, "kube_meta_namespace_cache_ttl", "15m",
     0, FLB_TRUE, offsetof(struct flb_kube, kube_meta_namespace_cache_ttl),
     "configurable TTL for K8s cached namespace metadata. "
     "By default, it is set to 15m and cached entries will be evicted after 15m."
     "Setting this to 0 will disable the cache TTL and "
     "will evict entries once the cache reaches capacity."
    },

    /*
     * Enable pod to service name association logics
     * This can be configured with endpoint that returns a response with the corresponding
     * podname in relation to the service name. For example, if there is a pod named "petclinic-12345"
     * then in order to associate a service name to pod "petclinic-12345", the JSON response to the endpoint
     * must follow the below patterns
     * {
     *   "petclinic-12345": {
     *      "ServiceName":"petclinic",
     *      "Environment":"default"
     *   }
     * }
     */
    {
     FLB_CONFIG_MAP_BOOL, "aws_use_pod_association", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, aws_use_pod_association),
     "use custom endpoint to get pod to service name mapping"
    },
    {
     FLB_CONFIG_MAP_BOOL, "use_pod_association", "false",
     0, FLB_TRUE, offsetof(struct flb_kube, aws_use_pod_association),
     "use custom endpoint to get pod to service name mapping. "
     "this config option is kept for backward compatibility for "
     "AWS Observability users and will be deprecated in favor of "
     "aws_use_pod_association."
    },
    /*
     * The host used for pod to service name association , default is 127.0.0.1
     * Will only check when "use_pod_association" config is set to true
     */
    {
     FLB_CONFIG_MAP_STR, "aws_pod_association_host", "cloudwatch-agent.amazon-cloudwatch",
     0, FLB_TRUE, offsetof(struct flb_kube, aws_pod_association_host),
     "host to connect with when performing pod to service name association"
    },
    /*
     * The endpoint used for pod to service name association, default is /kubernetes/pod-to-service-env-map
     * Will only check when "use_pod_association" config is set to true
     */
    {
     FLB_CONFIG_MAP_STR, "aws_pod_association_endpoint", "/kubernetes/pod-to-service-env-map",
     0, FLB_TRUE, offsetof(struct flb_kube, aws_pod_association_endpoint),
     "endpoint to connect with when performing pod to service name association"
    },
    /*
     * The port for pod to service name association endpoint, default is 4311
     * Will only check when "use_pod_association" config is set to true
     */
    {
     FLB_CONFIG_MAP_INT, "aws_pod_association_port", "4311",
     0, FLB_TRUE, offsetof(struct flb_kube, aws_pod_association_port),
     "port to connect with when performing pod to service name association"
    },
    {
     FLB_CONFIG_MAP_INT, "aws_pod_service_map_ttl", "0",
     0, FLB_TRUE, offsetof(struct flb_kube, aws_pod_service_map_ttl),
     "configurable TTL for pod to service map storage. "
     "By default, it is set to 0 which means TTL for cache entries is disabled and "
     "cache entries are evicted at random when capacity is reached. "
     "In order to enable this option, you should set the number to a time interval. "
     "For example, set this value to 60 or 60s and cache entries "
     "which have been created more than 60s will be evicted"
    },
    {
     FLB_CONFIG_MAP_INT, "aws_pod_service_map_refresh_interval", "60",
     0, FLB_TRUE, offsetof(struct flb_kube, aws_pod_service_map_refresh_interval),
     "Refresh interval for the pod to service map storage."
     "By default, it is set to refresh every 60 seconds"
    },
    {
     FLB_CONFIG_MAP_STR, "aws_pod_service_preload_cache_dir", NULL,
     0, FLB_TRUE, offsetof(struct flb_kube, aws_pod_service_preload_cache_path),
     "set directory with pod to service map files"
    },
    {
     FLB_CONFIG_MAP_STR, "aws_pod_association_host_server_ca_file", "/etc/amazon-cloudwatch-observability-agent-server-cert/tls-ca.crt",
     0, FLB_TRUE, offsetof(struct flb_kube, aws_pod_association_host_server_ca_file),
     "TLS CA certificate path for communication with agent server"
    },
    {
     FLB_CONFIG_MAP_STR, "aws_pod_association_host_client_cert_file", "/etc/amazon-cloudwatch-observability-agent-client-cert/client.crt",
     0, FLB_TRUE, offsetof(struct flb_kube, aws_pod_association_host_client_cert_file),
     "Client Certificate path for enabling mTLS on calls to agent server"
    },
    {
     FLB_CONFIG_MAP_STR, "aws_pod_association_host_client_key_file", "/etc/amazon-cloudwatch-observability-agent-client-cert/client.key",
     0, FLB_TRUE, offsetof(struct flb_kube, aws_pod_association_host_client_key_file),
     "Client Certificate Key path for enabling mTLS on calls to agent server"
    },
    {
     FLB_CONFIG_MAP_INT, "aws_pod_association_host_tls_debug", "0",
     0, FLB_TRUE, offsetof(struct flb_kube, aws_pod_association_host_tls_debug),
     "set TLS debug level: 0 (no debug), 1 (error), "
     "2 (state change), 3 (info) and 4 (verbose)"
    },
    {
     FLB_CONFIG_MAP_BOOL, "aws_pod_association_host_tls_verify", "true",
     0, FLB_TRUE, offsetof(struct flb_kube, aws_pod_association_host_tls_verify),
     "enable or disable verification of TLS peer certificate"
    },
    {
     FLB_CONFIG_MAP_STR, "set_platform", NULL,
     0, FLB_TRUE, offsetof(struct flb_kube, set_platform),
     "Set the platform that kubernetes is in. Possible values are k8s and eks"
     "This should only be used for testing purpose"
    },
    /* EOF */
    {0}
};

struct flb_filter_plugin filter_kubernetes_plugin = {
    .name         = "kubernetes",
    .description  = "Filter to append Kubernetes metadata",
    .cb_init      = cb_kube_init,
    .cb_filter    = cb_kube_filter,
    .cb_exit      = cb_kube_exit,
    .config_map   = config_map,
    .flags        = 0
};
