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

static int get_stream(msgpack_object *body)
{
    msgpack_object *stream;

    stream = flb_kube_meta_field(body, "stream");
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
                            msgpack_object *body,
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

    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        return ret;
    }

    /* Each cache lookup already limits its result to the first packed map. */
    if (kube_buf && kube_size > 0) {
        ret = flb_log_event_encoder_append_body_cstring(encoder, "kubernetes");
        if (ret == FLB_EVENT_ENCODER_SUCCESS) {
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
    size_t pre = 0;
    size_t off = 0;
    char *dummy_cache_buf = NULL;
    const char *cache_buf = NULL;
    size_t cache_size = 0;
    const char *namespace_cache_buf = NULL;
    size_t namespace_cache_size = 0;
    struct flb_parser *parser = NULL;
    struct flb_kube *ctx = filter_context;
    struct flb_kube_meta meta = {0};
    struct flb_kube_props props = {0};
    struct flb_kube_meta namespace_meta = {0};
    struct flb_kube_props namespace_props = {0};
    struct flb_log_event_encoder log_encoder;
    struct flb_log_event_decoder log_decoder;
    struct flb_log_event log_event;

    (void) f_ins;
    (void) i_ins;
    (void) config;

    if (ctx->use_journal == FLB_FALSE || ctx->dummy_meta == FLB_TRUE) {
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

        return FLB_FILTER_NOTOUCH;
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

        return FLB_FILTER_NOTOUCH;
    }

    while ((ret = flb_log_event_decoder_next(
                    &log_decoder,
                    &log_event)) == FLB_EVENT_DECODER_SUCCESS) {
        off = log_decoder.offset;
        /*
         * Journal entries can be origined by different Pods, so we are forced
         * to parse and check it metadata.
         *
         * note: when the source is in_tail the situation is different since all
         * records passed to the filter have a unique source log file.
         */
        if (ctx->use_journal == FLB_TRUE && ctx->dummy_meta == FLB_FALSE) {
            ret = flb_kube_meta_get(ctx,
                                    tag, tag_len,
                                    (char *) data + pre, off - pre,
                                    &cache_buf, &cache_size,
                                    &namespace_cache_buf, &namespace_cache_size,
                                    &meta, &props,
                                    &namespace_meta, &namespace_props);
            if (ret == -1) {
                continue;
            }

            pre = off;
        }

        parser = NULL;

        switch (get_stream(log_event.body)) {
        case FLB_KUBE_PROP_STREAM_STDOUT:
            {
                if (should_exclude(props.stdout_exclude,
                                   namespace_props.stdout_exclude)) {
                    /* Skip this record */
                    if (ctx->use_journal == FLB_TRUE) {
                        flb_kube_meta_release(&meta);
                        flb_kube_prop_destroy(&props);
                        flb_kube_meta_release(&namespace_meta);
                        flb_kube_prop_destroy(&namespace_props);
                    }
                    continue;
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
                    /* Skip this record */
                    if (ctx->use_journal == FLB_TRUE) {
                        flb_kube_meta_release(&meta);
                        flb_kube_prop_destroy(&props);
                        flb_kube_meta_release(&namespace_meta);
                        flb_kube_prop_destroy(&namespace_props);
                    }
                    continue;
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
                    if (ctx->use_journal == FLB_TRUE) {
                        flb_kube_meta_release(&meta);
                        flb_kube_prop_destroy(&props);
                        flb_kube_meta_release(&namespace_meta);
                        flb_kube_prop_destroy(&namespace_props);
                    }
                    continue;
                }
                if (props.stdout_parser && props.stderr_parser &&
                    strcmp(props.stdout_parser, props.stderr_parser) == 0) {
                    parser = flb_parser_get(props.stdout_parser, config);
                }
            }
            break;
        }

        ret = flb_log_event_encoder_begin_record(&log_encoder);

        if (ret != FLB_EVENT_ENCODER_SUCCESS) {
            goto record_cleanup;
        }

        ret = pack_map_content(&log_encoder, log_event.body, cache_buf, cache_size,
                               namespace_cache_buf, namespace_cache_size,
                               &log_event.timestamp, parser, ctx);
        if (ret != 0) {
            flb_log_event_decoder_destroy(&log_decoder);
            flb_log_event_encoder_destroy(&log_encoder);

            if (ctx->dummy_meta == FLB_TRUE) {
                flb_free(dummy_cache_buf);
            }

            flb_kube_meta_release(&meta);
            flb_kube_prop_destroy(&props);
            flb_kube_meta_release(&namespace_meta);
            flb_kube_prop_destroy(&namespace_props);

            return FLB_FILTER_NOTOUCH;
        }

        ret = flb_log_event_encoder_commit_record(&log_encoder);

        if (ret != FLB_EVENT_ENCODER_SUCCESS) {
            flb_log_event_encoder_rollback_record(&log_encoder);
        }

record_cleanup:
        if (ctx->use_journal == FLB_TRUE) {
            flb_kube_meta_release(&meta);
            flb_kube_prop_destroy(&props);
            flb_kube_meta_release(&namespace_meta);
            flb_kube_prop_destroy(&namespace_props);
        }

        if (ret != FLB_EVENT_ENCODER_SUCCESS) {
            break;
        }
    }

    /* Release meta fields */
    if (ctx->use_journal == FLB_FALSE) {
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
     0, FLB_FALSE, 0,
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
