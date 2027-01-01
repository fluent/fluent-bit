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

#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <stddef.h>
#include <limits.h>
#include <errno.h>

#include <monkey/mk_core.h>
#include <fluent-bit/flb_socket.h>
#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_str.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_env.h>
#include <fluent-bit/flb_meta.h>
#include <fluent-bit/flb_macros.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_parser.h>
#include <fluent-bit/flb_plugin.h>
#include <fluent-bit/flb_plugins.h>
#include <fluent-bit/flb_slist.h>
#include <fluent-bit/flb_kernel.h>
#include <fluent-bit/flb_worker.h>
#include <fluent-bit/flb_scheduler.h>
#include <fluent-bit/flb_http_server.h>
#include <fluent-bit/flb_plugin.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_config_format.h>
#include <fluent-bit/multiline/flb_ml.h>
#include <fluent-bit/flb_bucket_queue.h>
#include <fluent-bit/flb_router.h>
#include <fluent-bit/flb_hash_table.h>

const char *FLB_CONF_ENV_LOGLEVEL = "FLB_LOG_LEVEL";

int flb_regex_init();

struct flb_service_config service_configs[] = {
    {FLB_CONF_STR_HTTP_CLIENT_MAX_RESPONSE_SIZE,
     FLB_CONF_TYPE_SIZE,
     offsetof(struct flb_config, http_client_max_response_size)},

    {FLB_CONF_STR_HTTP_CLIENT_MAX_HEADER_SIZE,
     FLB_CONF_TYPE_SIZE,
     offsetof(struct flb_config, http_client_max_header_size)},

    {FLB_CONF_STR_HTTP_CLIENT_MAX_WIRE_SIZE,
     FLB_CONF_TYPE_SIZE,
     offsetof(struct flb_config, http_client_max_wire_size)},

    {FLB_CONF_STR_HTTP_CLIENT_MAX_HEADER_COUNT,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, http_client_max_header_count)},

    {FLB_CONF_STR_HTTP_CLIENT_RESPONSE_TIMEOUT,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, http_client_response_timeout)},

    {FLB_CONF_STR_FLUSH,
     FLB_CONF_TYPE_DOUBLE,
     offsetof(struct flb_config, flush)},

    {FLB_CONF_STR_FLUSH_ADAPTIVE,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, flush_adaptive)},

    {FLB_CONF_STR_FLUSH_ADAPTIVE_MIN,
     FLB_CONF_TYPE_DOUBLE,
     offsetof(struct flb_config, flush_adaptive_min_interval)},

    {FLB_CONF_STR_FLUSH_ADAPTIVE_MAX,
     FLB_CONF_TYPE_DOUBLE,
     offsetof(struct flb_config, flush_adaptive_max_interval)},

    {FLB_CONF_STR_FLUSH_ADAPTIVE_LOW,
     FLB_CONF_TYPE_DOUBLE,
     offsetof(struct flb_config, flush_adaptive_low_pressure)},

    {FLB_CONF_STR_FLUSH_ADAPTIVE_MEDIUM,
     FLB_CONF_TYPE_DOUBLE,
     offsetof(struct flb_config, flush_adaptive_medium_pressure)},

    {FLB_CONF_STR_FLUSH_ADAPTIVE_HIGH,
     FLB_CONF_TYPE_DOUBLE,
     offsetof(struct flb_config, flush_adaptive_high_pressure)},

    {FLB_CONF_STR_FLUSH_ADAPTIVE_UP_STEPS,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, flush_adaptive_up_steps)},

    {FLB_CONF_STR_FLUSH_ADAPTIVE_DOWN_STEPS,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, flush_adaptive_down_steps)},

    {FLB_CONF_STR_GRACE,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, grace)},

    {FLB_CONF_STR_CONV_NAN,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, convert_nan_to_null)},

    {FLB_CONF_STR_FIPS_MODE,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, fips_mode)},

    {FLB_CONF_STR_DAEMON,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, daemon)},

    {FLB_CONF_STR_LOGFILE,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, log_file)},

    {FLB_CONF_STR_PARSERS_FILE,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, parsers_file)},

    {FLB_CONF_STR_PLUGINS_FILE,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, plugins_file)},

    {FLB_CONF_STR_LOGLEVEL,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, log)},

#ifdef FLB_HAVE_HTTP_SERVER
    {FLB_CONF_STR_HTTP_SERVER,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, http_server)},

    {FLB_CONF_STR_HTTP_LISTEN,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, http_listen)},

    {FLB_CONF_STR_HTTP_PORT,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, http_port)},

     {FLB_CONF_STR_HEALTH_CHECK,
      FLB_CONF_TYPE_BOOL,
      offsetof(struct flb_config, health_check)},

    {FLB_CONF_STR_HC_ERRORS_COUNT,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, hc_errors_count)},

    {FLB_CONF_STR_HC_RETRIES_FAILURE_COUNT,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, hc_retry_failure_count)},

    {FLB_CONF_STR_HC_PERIOD,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, health_check_period)},

#endif
    /* DNS*/
    {FLB_CONF_DNS_MODE,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, dns_mode)},

    {FLB_CONF_DNS_RESOLVER,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, dns_resolver)},

    {FLB_CONF_DNS_PREFER_IPV4,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, dns_prefer_ipv4)},

    {FLB_CONF_DNS_PREFER_IPV6,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, dns_prefer_ipv6)},

    /* Storage */
    {FLB_CONF_STORAGE_PATH,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, storage_path)},
    {FLB_CONF_STORAGE_SYNC,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, storage_sync)},
    {FLB_CONF_STORAGE_METRICS,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, storage_metrics)},
    {FLB_CONF_STORAGE_CHECKSUM,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, storage_checksum)},
    {FLB_CONF_STORAGE_BL_MEM_LIMIT,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, storage_bl_mem_limit)},
    {FLB_CONF_STORAGE_BL_FLUSH_ON_SHUTDOWN,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, storage_bl_flush_on_shutdown)},
    {FLB_CONF_STORAGE_MAX_CHUNKS_UP,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, storage_max_chunks_up)},
    {FLB_CONF_STORAGE_FILE_POOL_SIZE,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, storage_file_pool_size)},
    {FLB_CONF_STORAGE_DELETE_IRRECOVERABLE_CHUNKS,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, storage_del_bad_chunks)},
    {FLB_CONF_STORAGE_TRIM_FILES,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, storage_trim_files)},
    {FLB_CONF_STORAGE_TYPE,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, storage_type)},
    {FLB_CONF_STORAGE_INHERIT,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, storage_inherit)},
    /* Storage / DLQ */
    {FLB_CONF_STORAGE_KEEP_REJECTED,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, storage_keep_rejected)},
    {FLB_CONF_STORAGE_REJECTED_PATH,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, storage_rejected_path)},
    {FLB_CONF_STORAGE_REJECTED_LIMIT,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, storage_rejected_limit)},

    /*
     * Telemetry tag-records metrics are configured exclusively through the
     * nested 'telemetry' YAML block (see config_apply_telemetry_block); there
     * is intentionally no flat dotted-key service property for them.
     */

    /* Coroutines */
    {FLB_CONF_STR_CORO_STACK_SIZE,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, coro_stack_size)},

    {FLB_CONF_STR_MULTILINE_BUFFER_LIMIT,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, multiline_buffer_limit)},

    /* Scheduler */
    {FLB_CONF_STR_SCHED_CAP,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, sched_cap)},
    {FLB_CONF_STR_SCHED_BASE,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, sched_base)},

    /* Escape UNicode inside of JSON */
    {FLB_CONF_UNICODE_STR_JSON_ESCAPE,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, json_escape_unicode)},

#ifdef FLB_HAVE_STREAM_PROCESSOR
    {FLB_CONF_STR_STREAMS_FILE,
     FLB_CONF_TYPE_STR,
     offsetof(struct flb_config, stream_processor_file)},
    {FLB_CONF_STR_STREAMS_STR_CONV,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, stream_processor_str_conv)},
#endif

#ifdef FLB_HAVE_CHUNK_TRACE
    {FLB_CONF_STR_ENABLE_CHUNK_TRACE,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, enable_chunk_trace)},
#endif

#ifdef FLB_SYSTEM_WINDOWS
    {FLB_CONF_STR_WINDOWS_MAX_STDIO,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, win_maxstdio)},
#endif
    {FLB_CONF_STR_HOT_RELOAD,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, enable_hot_reload)},

    {FLB_CONF_STR_HOT_RELOAD_ENSURE_THREAD_SAFETY,
     FLB_CONF_TYPE_BOOL,
     offsetof(struct flb_config, ensure_thread_safety_on_hot_reloading)},

    {FLB_CONF_STR_HOT_RELOAD_TIMEOUT,
     FLB_CONF_TYPE_INT,
     offsetof(struct flb_config, hot_reload_watchdog_timeout_seconds)},

    {NULL, FLB_CONF_TYPE_OTHER, 0} /* end of array */
};


struct flb_config *flb_config_init()
{
    int ret;
    struct flb_config *config;
    struct flb_cf *cf;
    struct flb_cf_section *section;

    config = flb_calloc(1, sizeof(struct flb_config));
    if (!config) {
        flb_errno();
        return NULL;
    }

    config->ch_data[0] = FLB_UNINITIALIZED_SOCKET;
    config->ch_data[1] = FLB_UNINITIALIZED_SOCKET;
    config->ch_manager[0] = FLB_UNINITIALIZED_SOCKET;
    config->ch_manager[1] = FLB_UNINITIALIZED_SOCKET;
    config->ch_notif[0] = FLB_UNINITIALIZED_SOCKET;
    config->ch_notif[1] = FLB_UNINITIALIZED_SOCKET;

    /* Prepare worker TLS before any config-time logging checks. */
    flb_worker_init(config);

    MK_EVENT_ZERO(&config->ch_event);
    MK_EVENT_ZERO(&config->event_flush);
    MK_EVENT_ZERO(&config->event_shutdown);

    /* is data ingestion active ? */
    config->is_ingestion_active = FLB_TRUE;

    /* Is the engine (event loop) actively running ? */
    config->is_running = FLB_TRUE;

    /* Initialize config_format context */
    cf = flb_cf_create();
    if (!cf) {
        flb_free(config);
        return NULL;
    }
    config->cf_main = cf;

    section = flb_cf_section_create(cf, "service", 0);
    if (!section) {
        flb_cf_destroy(cf);
        flb_free(config);
        return NULL;
    }

    /* Flush */
    config->flush        = FLB_CONFIG_FLUSH_SECS;
    config->http_client_max_response_size = 4 * 1024 * 1024;
    config->http_client_max_header_size = 65536;
    config->http_client_max_wire_size = 64 * 1024 * 1024;
    config->http_client_max_header_count = 100;
    config->http_client_response_timeout = 30;
    config->flush_adaptive = FLB_FALSE;
    config->flush_adaptive_min_interval = 0.5;
    config->flush_adaptive_max_interval = 2.0;
    config->flush_adaptive_low_pressure = 25.0;
    config->flush_adaptive_medium_pressure = 50.0;
    config->flush_adaptive_high_pressure = 75.0;
    config->flush_adaptive_up_steps = 2;
    config->flush_adaptive_down_steps = 3;
    config->flush_adaptive_level = 1;
    config->flush_adaptive_hits = 0;
    config->flush_adaptive_direction = 0;
    config->flush_adaptive_current_interval = FLB_CONFIG_FLUSH_SECS;
    config->daemon       = FLB_FALSE;
    config->init_time    = time(NULL);
    config->kernel       = flb_kernel_info();
    config->verbose      = 3;
    config->grace        = 5;
    config->grace_count  = 0;
    config->grace_input  = config->grace / 2;
    config->exit_status_code = 0;

    /* json */
    config->convert_nan_to_null = FLB_FALSE;

    /* FIPS */
    config->fips_mode = FLB_FALSE;
    config->fips_mode_active = FLB_FALSE;

#ifdef FLB_HAVE_HTTP_SERVER
    config->http_ctx                     = NULL;
    config->http_server                  = FLB_FALSE;
    config->http_listen                  = flb_strdup(FLB_CONFIG_HTTP_LISTEN);
    config->http_port                    = flb_strdup(FLB_CONFIG_HTTP_PORT);
    config->health_check                 = FLB_FALSE;
    config->hc_errors_count              = HC_ERRORS_COUNT_DEFAULT;
    config->hc_retry_failure_count       = HC_RETRY_FAILURE_COUNTS_DEFAULT;
    config->health_check_period          = HEALTH_CHECK_PERIOD;
#endif

    config->http_proxy = getenv("HTTP_PROXY");
    if (flb_str_emptyval(config->http_proxy) == FLB_TRUE) {
        config->http_proxy = getenv("http_proxy");
        if (flb_str_emptyval(config->http_proxy) == FLB_TRUE) {
            /* Proxy should not be set when `HTTP_PROXY` or `http_proxy` are set to "" */
            config->http_proxy = NULL;
        }
    }
    config->no_proxy = getenv("NO_PROXY");
    if (flb_str_emptyval(config->no_proxy) == FLB_TRUE || config->http_proxy == NULL) {
        config->no_proxy = getenv("no_proxy");
        if (flb_str_emptyval(config->no_proxy) == FLB_TRUE || config->http_proxy == NULL) {
            /* NoProxy  should not be set when `NO_PROXY` or `no_proxy` are set to "" or there is no Proxy. */
            config->no_proxy = NULL;
        }
    }

    /* Routing */
    config->router = flb_router_create(config);
    if (!config->router) {
        flb_error("[config] could not create router");
        if (config->kernel) {
            flb_kernel_destroy(config->kernel);
        }
#ifdef FLB_HAVE_HTTP_SERVER
        if (config->http_listen) {
            flb_free(config->http_listen);
        }

        if (config->http_port) {
            flb_free(config->http_port);
        }
#endif
        flb_cf_destroy(cf);
        flb_free(config);
        return NULL;
    }
    ret = flb_routes_mask_set_size(1, config->router);
    if (ret != 0) {
        flb_error("[config] routing mask dimensioning failed");
        flb_router_destroy(config->router);
        if (config->kernel) {
            flb_kernel_destroy(config->kernel);
        }
#ifdef FLB_HAVE_HTTP_SERVER
        if (config->http_listen) {
            flb_free(config->http_listen);
        }

        if (config->http_port) {
            flb_free(config->http_port);
        }
#endif
        flb_cf_destroy(cf);
        flb_free(config);
        return NULL;
    }

    config->cio          = NULL;
    config->storage_path = NULL;
    config->storage_input_plugin = NULL;
    config->storage_metrics = FLB_TRUE;
    config->storage_type = NULL;
    config->storage_inherit = FLB_FALSE;
    config->storage_bl_flush_on_shutdown = FLB_FALSE;
    config->storage_rejected_path = NULL;
    config->storage_rejected_limit = NULL;
    config->telemetry_metrics_logs_tag_records = FLB_FALSE;
    config->telemetry_metrics_logs_tag_records_max_series = 500;
    config->telemetry_metrics_logs_tag_records_max_tag_length = 128;
    config->telemetry_metrics_logs_tag_records_series_count = 0;
    config->telemetry_metrics_logs_tag_records_ht =
        flb_hash_table_create(FLB_HASH_TABLE_EVICT_NONE, 512, 0);
    if (!config->telemetry_metrics_logs_tag_records_ht) {
        flb_router_destroy(config->router);
        if (config->kernel) {
            flb_kernel_destroy(config->kernel);
        }
#ifdef FLB_HAVE_HTTP_SERVER
        if (config->http_listen) {
            flb_free(config->http_listen);
        }

        if (config->http_port) {
            flb_free(config->http_port);
        }
#endif
        flb_cf_destroy(cf);
        flb_free(config);
        return NULL;
    }
    pthread_mutex_init(&config->telemetry_metrics_logs_tag_records_lock, NULL);
    config->telemetry_metrics_logs_tag_records_lock_inited = FLB_TRUE;
    config->sched_cap  = FLB_SCHED_CAP;
    config->sched_base = FLB_SCHED_BASE;
    config->json_escape_unicode = FLB_TRUE;
    config->flush_in_flight_limit = FLB_CONFIG_FLUSH_IN_FLIGHT_LIMIT;

    /* reload */
    config->ensure_thread_safety_on_hot_reloading = FLB_TRUE;
    config->hot_reloaded_count = 0;
    config->shutdown_by_hot_reloading = FLB_FALSE;
    config->hot_reloading = FLB_FALSE;
    config->hot_reload_succeeded = FLB_FALSE;
    config->hot_reload_watchdog_timeout_seconds = 0;

#ifdef FLB_SYSTEM_WINDOWS
    config->win_maxstdio = 512;
#endif

#ifdef FLB_HAVE_SQLDB
    mk_list_init(&config->sqldb_list);
#endif

#ifdef FLB_HAVE_LUA
    mk_list_init(&config->luajit_list);
#endif

#ifdef FLB_HAVE_STREAM_PROCESSOR
    flb_slist_create(&config->stream_processor_tasks);
    config->stream_processor_str_conv = FLB_TRUE;
#endif

    flb_slist_create(&config->external_plugins);

    /* Set default coroutines stack size */
    config->coro_stack_size = FLB_CORO_STACK_SIZE_BYTE;
    if (config->coro_stack_size < getpagesize()) {
        flb_info("[config] changing coro_stack_size from %u to %u bytes",
                 config->coro_stack_size, getpagesize());
        config->coro_stack_size = (unsigned int)getpagesize();
    }

    /* collectors */
    pthread_mutex_init(&config->collectors_mutex, NULL);

    /* Initialize linked lists */
    mk_list_init(&config->processor_plugins);
    mk_list_init(&config->custom_plugins);
    mk_list_init(&config->in_plugins);
    mk_list_init(&config->parser_plugins);
    mk_list_init(&config->filter_plugins);
    mk_list_init(&config->out_plugins);
    mk_list_init(&config->customs);
    mk_list_init(&config->inputs);
    mk_list_init(&config->parsers);
    mk_list_init(&config->filters);
    mk_list_init(&config->outputs);
    mk_list_init(&config->proxies);
    cfl_list_init(&config->input_routes);
    mk_list_init(&config->workers);
    mk_list_init(&config->upstreams);
    mk_list_init(&config->downstreams);
    mk_list_init(&config->cmetrics);
    mk_list_init(&config->cf_parsers_list);

    /* Initialize multiline-parser list. We need this here, because from now
     * on we use flb_config_exit to cleanup the config, which requires
     * the config->multiline_parsers list to be initialized. */
    mk_list_init(&config->multiline_parsers);
    config->multiline_buffer_limit = flb_strdup(FLB_ML_BUFFER_LIMIT_DEFAULT_STR);
    if (config->multiline_buffer_limit == NULL) {
        flb_errno();
        flb_config_exit(config);
        return NULL;
    }

    /* Task map */
    ret = flb_config_task_map_resize(config, FLB_CONFIG_DEFAULT_TASK_MAP_SIZE);

    if (ret != 0) {
        flb_error("[config] task map resize failed");
        flb_config_exit(config);
        return NULL;
    }

    /* Environment */
    config->env = flb_env_create();
    if (config->env == NULL) {
        flb_error("[config] environment creation failed");
        flb_config_exit(config);
        return NULL;
    }

    /* Multiline core */
    ret = flb_ml_init(config);
    if (ret == -1) {
        flb_error("[config] multiline core initialization failed");
        flb_config_exit(config);
        return NULL;
    }

    /* Register static plugins */
    ret = flb_plugins_register(config);
    if (ret == -1) {
        flb_error("[config] plugins registration failed");
        flb_config_exit(config);
        return NULL;
    }

    /* Create environment for dynamic plugins */
    config->dso_plugins = flb_plugin_create();

    /* Ignoring SIGPIPE on Windows (scary) */
#ifndef _WIN32
    /* Ignore SIGPIPE */
    signal(SIGPIPE, SIG_IGN);
#endif

#ifdef FLB_HAVE_REGEX
    /* Regex support */
    flb_regex_init();
#endif

    return config;
}

void flb_config_exit(struct flb_config *config)
{
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_cf *cf;

    if (config->log) {
        flb_log_destroy(config->log, config);
    }

    if (config->log_file) {
        flb_free(config->log_file);
    }

    if (config->parsers_file) {
        flb_free(config->parsers_file);
    }

    if (config->plugins_file) {
        flb_free(config->plugins_file);
    }

    if (config->kernel) {
        flb_kernel_destroy(config->kernel);
    }

    /* The manager channel owns ch_event.fd; do not close the alias. */
    if (config->ch_data[0] > 0) {
        flb_pipe_close(config->ch_data[0]);
        config->ch_data[0] = FLB_UNINITIALIZED_SOCKET;
    }
    if (config->ch_data[1] > 0) {
        flb_pipe_close(config->ch_data[1]);
        config->ch_data[1] = FLB_UNINITIALIZED_SOCKET;
    }

    /* Channel manager */
    if (config->ch_manager[0] > 0) {
        mk_event_closesocket(config->ch_manager[0]);
    }
    if (config->ch_manager[1] > 0 &&
        config->ch_manager[1] != config->ch_manager[0]) {
        mk_event_closesocket(config->ch_manager[1]);
    }
    config->ch_manager[0] = FLB_UNINITIALIZED_SOCKET;
    config->ch_manager[1] = FLB_UNINITIALIZED_SOCKET;
    config->ch_event.fd = FLB_UNINITIALIZED_SOCKET;

    /* Channel notifications */
    if (config->ch_notif[0] > 0) {
        mk_event_closesocket(config->ch_notif[0]);
    }
    if (config->ch_notif[1] > 0 &&
        config->ch_notif[1] != config->ch_notif[0]) {
        mk_event_closesocket(config->ch_notif[1]);
    }
    config->ch_notif[0] = FLB_UNINITIALIZED_SOCKET;
    config->ch_notif[1] = FLB_UNINITIALIZED_SOCKET;

    /* free heap-owned multiline_buffer_limit if set */
    if (config->multiline_buffer_limit) {
        flb_free(config->multiline_buffer_limit);
        config->multiline_buffer_limit = NULL;
    }

    if (config->env) {
        flb_env_destroy(config->env);
    }

    if (config->telemetry_metrics_logs_tag_records_ht) {
        flb_hash_table_destroy(config->telemetry_metrics_logs_tag_records_ht);
    }
    if (config->telemetry_metrics_logs_tag_records_lock_inited == FLB_TRUE) {
        pthread_mutex_destroy(&config->telemetry_metrics_logs_tag_records_lock);
    }

    /* Program name */
    if (config->program_name) {
        flb_sds_destroy(config->program_name);
    }

    /* Conf path */
    if (config->conf_path) {
        flb_free(config->conf_path);
    }

    /* conf path file (file system config path) */
    if (config->conf_path_file) {
        flb_sds_destroy(config->conf_path_file);
    }
    if (config->hot_reload_config_file) {
        fclose(config->hot_reload_config_file);
    }

    /* Working directory */
    if (config->workdir) {
        flb_free(config->workdir);
    }

    /* Workers */
    flb_worker_exit(config);

    /* Event flush */
    if (config->evl) {
        if (config->event_flush.status != MK_EVENT_NONE) {
            mk_event_timeout_destroy(config->evl, &config->event_flush);
        }
    }

    /* Release scheduler */
    if (config->sched) {
        flb_sched_destroy(config->sched);
    }

#ifdef FLB_HAVE_HTTP_SERVER
    if (config->http_listen) {
        flb_free(config->http_listen);
    }

    if (config->http_port) {
        flb_free(config->http_port);
    }
#endif

#ifdef FLB_HAVE_PARSER
    /* parsers */
    flb_parser_exit(config);
#endif

    if (config->dns_mode) {
        flb_free(config->dns_mode);
    }
    if (config->dns_resolver) {
        flb_free(config->dns_resolver);
    }

    if (config->storage_type) {
        flb_free(config->storage_type);
    }
    if (config->storage_path) {
        flb_free(config->storage_path);
    }
    if (config->storage_sync) {
        flb_free(config->storage_sync);
    }
    if (config->storage_bl_mem_limit) {
        flb_free(config->storage_bl_mem_limit);
    }
    if (config->storage_rejected_path) {
        flb_free(config->storage_rejected_path);
    }
    if (config->storage_rejected_limit) {
        flb_free(config->storage_rejected_limit);
    }

#ifdef FLB_HAVE_STREAM_PROCESSOR
    if (config->stream_processor_file) {
        flb_free(config->stream_processor_file);
    }

    flb_slist_destroy(&config->stream_processor_tasks);
#endif

    flb_slist_destroy(&config->external_plugins);

    if (config->evl) {
        mk_event_loop_destroy(config->evl);
    }
    if (config->evl_bktq) {
        flb_bucket_queue_destroy(config->evl_bktq);
    }

    flb_plugins_unregister(config);

    /* Descriptor destruction callbacks may reside in the shared objects. */
    if (config->dso_plugins) {
        flb_plugin_destroy(config->dso_plugins);
    }

    if (config->cf_main) {
        flb_cf_destroy(config->cf_main);
    }

    /* cf_opts' lifetime should differ from config's lifetime.
     * This member should be storing just for the cf_opts reference.
     * Don't destroy it here.
     */

    /* remove parsers */
    mk_list_foreach_safe(head, tmp, &config->cf_parsers_list) {
        cf = mk_list_entry(head, struct flb_cf, _head);
        mk_list_del(&cf->_head);
        flb_cf_destroy(cf);
    }

    /* release task map */
    flb_config_task_map_resize(config, 0);

    flb_router_destroy(config->router);

    /* Clean up router input routes */
    flb_router_routes_destroy(&config->input_routes);

    flb_free(config);
}

const char *flb_config_prop_get(const char *key, struct mk_list *list)
{
    return flb_kv_get_key_value(key, list);
}

static inline int prop_key_check(const char *key, const char *kv, int k_len)
{
    size_t len;

    len = strnlen(key,256);
    if (strncasecmp(key, kv, k_len) == 0 && len == k_len) {
        return 0;
    }
    return -1;
}

static int set_log_level(struct flb_config *config, const char *v_str)
{
    if (v_str != NULL) {
        if (strcasecmp(v_str, "error") == 0) {
            config->verbose = 1;
        }
        else if (strcasecmp(v_str, "warn") == 0 ||
                 strcasecmp(v_str, "warning") == 0) {
            config->verbose = 2;
        }
        else if (strcasecmp(v_str, "info") == 0) {
            config->verbose = 3;
        }
        else if (strcasecmp(v_str, "debug") == 0) {
            config->verbose = 4;
        }
        else if (strcasecmp(v_str, "trace") == 0) {
            config->verbose = 5;
        }
        else if (strcasecmp(v_str, "off") == 0) {
            config->verbose = FLB_LOG_OFF;
        }
        else {
            return -1;
        }
    }
    else if (config->log) {
        config->verbose = 3;
    }
    return 0;
}

int set_log_level_from_env(struct flb_config *config)
{
    const char *val = NULL;
    val = flb_env_get(config->env, FLB_CONF_ENV_LOGLEVEL);
    if (val) {
        return set_log_level(config, val);
    }
    return -1;
}

int flb_config_service_property_is_valid(const char *k)
{
    int i = 0;
    size_t len;
    char *key;

    len = strnlen(k, 256);
    key = service_configs[0].key;

    while (key != NULL) {
        if (prop_key_check(key, k, len) == 0) {
            return FLB_TRUE;
        }

        key = service_configs[++i].key;
    }

    return FLB_FALSE;
}

static int set_storage_file_pool_size(struct flb_config *config, const char *v)
{
    char *tmp;
    char *start;
    char *end;
    long value;

    if (v == NULL) {
        return -1;
    }

    tmp = flb_env_var_translate(config->env, v);
    if (tmp == NULL) {
        return -1;
    }

    start = tmp;
    while (*start == ' ' || *start == '\t') {
        start++;
    }

    if (strncasecmp(start, "default", 7) == 0) {
        end = start + 7;
        while (*end == ' ' || *end == '\t') {
            end++;
        }
        if (*end == '\0') {
            config->storage_file_pool_size = FLB_STORAGE_FILE_POOL_SIZE_DEFAULT;
            flb_sds_destroy(tmp);
            return 0;
        }
    }

    errno = 0;
    value = strtol(start, &end, 10);
    if (errno != 0 || end == start) {
        flb_error("[config] storage.file_pool_size must be 0, 1024, 2048, "
                  "4096 or 'default'");
        flb_sds_destroy(tmp);
        return -1;
    }
    while (*end == ' ' || *end == '\t') {
        end++;
    }
    if (*end != '\0' ||
        (value != 0 && value != 1024 && value != 2048 && value != 4096)) {
        flb_error("[config] storage.file_pool_size must be 0, 1024, 2048, "
                  "4096 or 'default'");
        flb_sds_destroy(tmp);
        return -1;
    }
    config->storage_file_pool_size = (int) value;
    flb_sds_destroy(tmp);

    return 0;
}

int flb_config_set_property(struct flb_config *config,
                            const char *k, const char *v)
{
    int i=0;
    int ret = -1;
    int *i_val;
    size_t *size_val;
    int64_t parsed_size;
    long parsed_int;
    char *endptr;
    double *d_val;
    char **s_val;
    size_t len = strnlen(k, 256);
    char *key = service_configs[0].key;
    flb_sds_t tmp = NULL;

    while (key != NULL) {
        if (prop_key_check(key, k,len) == 0) {
            if (!strncasecmp(key, FLB_CONF_STR_LOGLEVEL, 256)) {
                #ifndef FLB_HAVE_STATIC_CONF
                if (set_log_level_from_env(config) < 0) {
                #endif
                    tmp = flb_env_var_translate(config->env, v);
                    if (tmp) {
                        ret = set_log_level(config, tmp);
                        flb_sds_destroy(tmp);
                        tmp = NULL;
                    }
                    else {
                        ret = set_log_level(config, v);
                    }
                #ifndef FLB_HAVE_STATIC_CONF
                }
                else {
                    /*
                     * FLB_LOG_LEVEL was set in the environment and already
                     * applied by set_log_level_from_env(), which takes
                     * precedence over the config value. Record success so the
                     * caller does not treat this path as a fatal error.
                     */
                    ret = 0;
                }
                #endif
            }
            else if (!strncasecmp(key, FLB_CONF_STR_PARSERS_FILE, 32)) {
#ifdef FLB_HAVE_PARSER
                tmp = flb_env_var_translate(config->env, v);
                ret = flb_parser_conf_file(tmp, config);
                flb_sds_destroy(tmp);
                tmp = NULL;
#endif
            }
            else if (!strncasecmp(key, FLB_CONF_STR_PLUGINS_FILE, 32)) {
                tmp = flb_env_var_translate(config->env, v);
                ret = flb_plugin_load_config_file(tmp, config);
                flb_sds_destroy(tmp);
                tmp = NULL;
            }
            else if (!strncasecmp(key, FLB_CONF_STORAGE_FILE_POOL_SIZE, 256)) {
                ret = set_storage_file_pool_size(config, v);
            }
            else {
                ret = 0;
                tmp = flb_env_var_translate(config->env, v);
                if (tmp == NULL) {
                    /*
                     * Translation can fail, e.g. on excessive nested
                     * default expansion: report a configuration error
                     * instead of dereferencing NULL below.
                     */
                    flb_error("[config] could not translate value of '%s'", k);
                    return -1;
                }
                switch(service_configs[i].type) {
                case FLB_CONF_TYPE_INT:
                    i_val  = (int*)((char*)config + service_configs[i].offset);
                    if (strncasecmp(key, "http_client.", 12) == 0) {
                        errno = 0;
                        parsed_int = strtol(tmp, &endptr, 10);
                        if (errno != 0 || endptr == tmp || *endptr != '\0' ||
                            parsed_int <= 0 || parsed_int > INT_MAX) {
                            ret = -1;
                        }
                        else {
                            *i_val = (int) parsed_int;
                        }
                    }
                    else {
                        *i_val = atoi(tmp);
                    }
                    flb_sds_destroy(tmp);
                    tmp = NULL;
                    break;
                case FLB_CONF_TYPE_SIZE:
                    parsed_size = flb_utils_size_to_bytes(tmp);
                    if (parsed_size <= 0 || parsed_size > UINT32_MAX ||
                        (strcmp(key, FLB_CONF_STR_HTTP_CLIENT_MAX_HEADER_SIZE) == 0 &&
                         parsed_size < 32)) {
                        ret = -1;
                    }
                    else {
                        size_val = (size_t *) ((char *) config + service_configs[i].offset);
                        *size_val = (size_t) parsed_size;
                    }
                    flb_sds_destroy(tmp);
                    tmp = NULL;
                    break;
                case FLB_CONF_TYPE_DOUBLE:
                    d_val  = (double*)((char*)config + service_configs[i].offset);
                    *d_val = atof(tmp);
                    flb_sds_destroy(tmp);
                    break;
                case FLB_CONF_TYPE_BOOL:
                    i_val = (int*)((char*)config+service_configs[i].offset);
                    *i_val = flb_utils_bool(tmp);
                    flb_sds_destroy(tmp);
                    break;
                case FLB_CONF_TYPE_STR:
                    s_val = (char**)((char*)config+service_configs[i].offset);
                    if ( *s_val != NULL ) {
                        flb_free(*s_val); /* release before overwriting */
                    }

                    *s_val = flb_strdup(tmp);
                    flb_sds_destroy(tmp);
                    break;
                default:
                    ret = -1;
                }
            }

            if (ret < 0) {
                if (tmp) {
                    flb_sds_destroy(tmp);
                }
                return -1;
            }
            return 0;
        }
        key = service_configs[++i].key;
    }

    flb_warn("[config] unknown service property '%s', it has been ignored", k);
    return 0;
}

int flb_config_set_program_name(struct flb_config *config, char *name)
{
    config->program_name = flb_sds_create(name);

    if (!config->program_name) {
        return -1;
    }

    return 0;
}

/* Parse a scalar variant as a boolean (accepts bool, int, or string). */
static int variant_as_bool(struct flb_config *config,
                           struct cfl_variant *v, int *out)
{
    int ret;
    flb_sds_t tmp;

    switch (v->type) {
    case CFL_VARIANT_BOOL:
        *out = v->data.as_bool ? FLB_TRUE : FLB_FALSE;
        return 0;
    case CFL_VARIANT_INT:
        /* only 0/1 are valid numeric booleans (reject e.g. 2 or -1) */
        if (v->data.as_int64 != 0 && v->data.as_int64 != 1) {
            return -1;
        }
        *out = v->data.as_int64 ? FLB_TRUE : FLB_FALSE;
        return 0;
    case CFL_VARIANT_UINT:
        if (v->data.as_uint64 != 0 && v->data.as_uint64 != 1) {
            return -1;
        }
        *out = v->data.as_uint64 ? FLB_TRUE : FLB_FALSE;
        return 0;
    case CFL_VARIANT_STRING:
        tmp = flb_env_var_translate(config->env, v->data.as_string);
        if (!tmp) {
            return -1;
        }
        ret = flb_utils_bool(tmp);
        flb_sds_destroy(tmp);
        if (ret == -1) {
            return -1;
        }
        *out = ret;
        return 0;
    default:
        return -1;
    }
}

/* Parse a scalar variant as an int (accepts int, uint, or string). */
static int variant_as_int(struct flb_config *config,
                          struct cfl_variant *v, int *out)
{
    flb_sds_t tmp;
    char *end;
    long val;

    switch (v->type) {
    case CFL_VARIANT_INT:
        if (v->data.as_int64 < INT_MIN || v->data.as_int64 > INT_MAX) {
            return -1;
        }
        *out = (int) v->data.as_int64;
        return 0;
    case CFL_VARIANT_UINT:
        if (v->data.as_uint64 > (uint64_t) INT_MAX) {
            return -1;
        }
        *out = (int) v->data.as_uint64;
        return 0;
    case CFL_VARIANT_STRING:
        tmp = flb_env_var_translate(config->env, v->data.as_string);
        if (!tmp) {
            return -1;
        }
        errno = 0;
        end = NULL;
        val = strtol(tmp, &end, 10);
        /*
         * Require a complete, in-range integer string: reject empty input,
         * trailing characters (e.g. "10abc"), and overflow. A typo must not
         * silently become 0 and disable a cardinality guard.
         */
        if (end == NULL || end == tmp || *end != '\0' ||
            errno == ERANGE || val < INT_MIN || val > INT_MAX) {
            flb_sds_destroy(tmp);
            return -1;
        }
        flb_sds_destroy(tmp);
        *out = (int) val;
        return 0;
    default:
        return -1;
    }
}

/*
 * Reject any key in 'kvlist' that is not in the NULL-terminated 'allowed'
 * list. This catches typos in the parent maps (e.g. 'metricz' or 'tag_record')
 * that would otherwise look configured to the user but silently do nothing.
 */
static int reject_unknown_keys(struct cfl_kvlist *kvlist, const char *path,
                               const char **allowed)
{
    int i;
    int ok;
    struct cfl_list *head;
    struct cfl_kvpair *kv;

    cfl_list_foreach(head, &kvlist->list) {
        kv = cfl_list_entry(head, struct cfl_kvpair, _head);

        ok = FLB_FALSE;
        for (i = 0; allowed[i] != NULL; i++) {
            if (strcasecmp(kv->key, allowed[i]) == 0) {
                ok = FLB_TRUE;
                break;
            }
        }

        if (!ok) {
            flb_error("[config] unknown '%s' option '%s'", path, kv->key);
            return -1;
        }
    }

    return 0;
}

/*
 * Navigate telemetry > metrics > logs > tag_records.
 *
 *   returns  1  -> '*out' is set to the tag_records node
 *            0  -> the block stops short of tag_records (nothing to configure)
 *           -1  -> a known intermediate node has the wrong shape, or any map
 *                  along the path contains an unknown key (malformed)
 *
 * This is intentionally a nested-block-only API: there is no flat dotted-key
 * variant (e.g. "telemetry.metrics.logs.tag_records: true" is not honored).
 * 'telemetry' must already be validated as a map by the caller.
 */
static int telemetry_logs_tag_records(struct cfl_variant *telemetry,
                                      struct cfl_variant **out)
{
    static const char *telemetry_keys[] = {"metrics", NULL};
    static const char *metrics_keys[]   = {"logs", NULL};
    static const char *logs_keys[]      = {"tag_records", NULL};
    struct cfl_variant *metrics;
    struct cfl_variant *logs;
    struct cfl_variant *tag_records;

    *out = NULL;

    if (reject_unknown_keys(telemetry->data.as_kvlist,
                            "telemetry", telemetry_keys) != 0) {
        return -1;
    }

    metrics = cfl_kvlist_fetch(telemetry->data.as_kvlist, "metrics");
    if (!metrics) {
        return 0;
    }
    if (metrics->type != CFL_VARIANT_KVLIST) {
        flb_error("[config] 'telemetry.metrics' must be a map");
        return -1;
    }

    if (reject_unknown_keys(metrics->data.as_kvlist,
                            "telemetry.metrics", metrics_keys) != 0) {
        return -1;
    }

    logs = cfl_kvlist_fetch(metrics->data.as_kvlist, "logs");
    if (!logs) {
        return 0;
    }
    if (logs->type != CFL_VARIANT_KVLIST) {
        flb_error("[config] 'telemetry.metrics.logs' must be a map");
        return -1;
    }

    if (reject_unknown_keys(logs->data.as_kvlist,
                            "telemetry.metrics.logs", logs_keys) != 0) {
        return -1;
    }

    tag_records = cfl_kvlist_fetch(logs->data.as_kvlist, "tag_records");
    if (!tag_records) {
        return 0;
    }

    *out = tag_records;
    return 1;
}

/* Apply a service-level 'telemetry' block (master switch + global limits). */
static int config_apply_telemetry_block(struct flb_config *config,
                                        struct cfl_variant *telemetry)
{
    int ret;
    int b;
    int n;
    struct cfl_variant *tag_records;
    struct cfl_list *head;
    struct cfl_kvpair *kv;

    if (telemetry->type != CFL_VARIANT_KVLIST) {
        flb_error("[config] 'telemetry' must be a map");
        return -1;
    }

    ret = telemetry_logs_tag_records(telemetry, &tag_records);
    if (ret <= 0) {
        /* 0 = nothing to configure, -1 = malformed (already logged) */
        return ret;
    }

    /* tag_records is always a map; the 'enabled' key is the on/off toggle */
    if (tag_records->type != CFL_VARIANT_KVLIST) {
        flb_error("[config] 'telemetry.metrics.logs.tag_records' must be a map "
                  "with an 'enabled' key");
        return -1;
    }

    /* apply known keys, reject unknown ones (catch typos) */
    cfl_list_foreach(head, &tag_records->data.as_kvlist->list) {
        kv = cfl_list_entry(head, struct cfl_kvpair, _head);

        if (strcasecmp(kv->key, "enabled") == 0) {
            if (variant_as_bool(config, kv->val, &b) != 0) {
                flb_error("[config] invalid "
                          "'telemetry.metrics.logs.tag_records.enabled'");
                return -1;
            }
            config->telemetry_metrics_logs_tag_records = b;
        }
        else if (strcasecmp(kv->key, "max_series") == 0) {
            if (variant_as_int(config, kv->val, &n) != 0) {
                flb_error("[config] invalid "
                          "'telemetry.metrics.logs.tag_records.max_series'");
                return -1;
            }
            config->telemetry_metrics_logs_tag_records_max_series = n;
        }
        else if (strcasecmp(kv->key, "max_tag_length") == 0) {
            if (variant_as_int(config, kv->val, &n) != 0) {
                flb_error("[config] invalid "
                          "'telemetry.metrics.logs.tag_records.max_tag_length'");
                return -1;
            }
            config->telemetry_metrics_logs_tag_records_max_tag_length = n;
        }
        else {
            flb_error("[config] unknown "
                      "'telemetry.metrics.logs.tag_records' option '%s'",
                      kv->key);
            return -1;
        }
    }

    return 0;
}

/*
 * Apply an input-level 'telemetry' block. Inputs only support the 'enabled'
 * toggle of telemetry.metrics.logs.tag_records (the global limits are
 * service-only). tag_records is always a map, like the service section.
 */
static int input_apply_telemetry_block(struct flb_input_instance *ins,
                                       struct cfl_variant *telemetry)
{
    int ret;
    int b;
    struct cfl_variant *tag_records;
    struct cfl_variant *enabled;
    struct cfl_list *head;
    struct cfl_kvpair *kv;

    if (telemetry->type != CFL_VARIANT_KVLIST) {
        flb_error("[config] 'telemetry' must be a map");
        return -1;
    }

    ret = telemetry_logs_tag_records(telemetry, &tag_records);
    if (ret <= 0) {
        return ret;
    }

    if (tag_records->type != CFL_VARIANT_KVLIST) {
        flb_error("[config] 'telemetry.metrics.logs.tag_records' must be a map "
                  "with an 'enabled' key on input '%s'", flb_input_name(ins));
        return -1;
    }

    /* only 'enabled' is valid per input (limits are service-only) */
    enabled = NULL;
    cfl_list_foreach(head, &tag_records->data.as_kvlist->list) {
        kv = cfl_list_entry(head, struct cfl_kvpair, _head);
        if (strcasecmp(kv->key, "enabled") == 0) {
            enabled = kv->val;
        }
        else {
            flb_error("[config] 'telemetry.metrics.logs.tag_records.%s' is "
                      "service-level only, not supported on input '%s'",
                      kv->key, flb_input_name(ins));
            return -1;
        }
    }

    if (!enabled) {
        return 0;
    }

    if (variant_as_bool(ins->config, enabled, &b) != 0) {
        flb_error("[config] invalid 'telemetry.metrics.logs.tag_records.enabled' "
                  "on input '%s'", flb_input_name(ins));
        return -1;
    }

    ins->telemetry_metrics_logs_tag_records = b;
    return 0;
}

static int configure_plugins_type(struct flb_config *config, struct flb_cf *cf, enum section_type type)
{
    int ret;
    char *tmp;
    char *name = NULL;
    char *s_type;
    struct mk_list *list;
    struct mk_list *head;
    struct cfl_list *h_prop;
    struct cfl_kvpair *kv;
    struct cfl_variant *val;
    struct flb_cf_section *s;
    struct flb_cf_group *processors = NULL;
    int i;
    void *ins = NULL;

    if (type == FLB_CF_CUSTOM) {
        s_type = "custom";
        list = &cf->customs;
    }
    else if (type == FLB_CF_INPUT) {
        s_type = "input";
        list = &cf->inputs;
    }
    else if (type == FLB_CF_FILTER) {
        s_type = "filter";
        list = &cf->filters;
    }
    else if (type == FLB_CF_OUTPUT) {
        s_type = "output";
        list = &cf->outputs;
    }
    else {
        goto error;
    }

    mk_list_foreach(head, list) {
        s = mk_list_entry(head, struct flb_cf_section, _head_section);
        name = flb_cf_section_property_get_string(cf, s, "name");
        if (!name) {
            flb_error("[config] section '%s' is missing the 'name' property",
                      s_type);
            goto error;
        }

        /* translate the variable */
        tmp = flb_env_var_translate(config->env, name);

        /* create an instance of the plugin */
        ins = NULL;
        if (type == FLB_CF_CUSTOM) {
            ins = flb_custom_new(config, tmp, NULL);
        }
        else if (type == FLB_CF_INPUT) {
            ins = flb_input_new(config, tmp, NULL, FLB_TRUE);
        }
        else if (type == FLB_CF_FILTER) {
            ins = flb_filter_new(config, tmp, NULL);
        }
        else if (type == FLB_CF_OUTPUT) {
            ins = flb_output_new(config, tmp, NULL, FLB_TRUE);
        }
        flb_sds_destroy(tmp);

        /* validate the instance creation */
        if (!ins) {
            flb_error("[config] section '%s' tried to instance a plugin name "
                      "that doesn't exist", name);
            goto error;
        }

        /*
         * iterate section properties and populate instance by using specific
         * api function.
         */
        cfl_list_foreach(h_prop, &s->properties->list) {
            kv = cfl_list_entry(h_prop, struct cfl_kvpair, _head);
            if (strcasecmp(kv->key, "name") == 0) {
                continue;
            }
            /* The router reads routed input processor sequences after plugin setup. */
            if (type == FLB_CF_INPUT && kv->val->type == CFL_VARIANT_ARRAY &&
                strcasecmp(kv->key, "processors") == 0 && cfl_kvlist_fetch(s->properties, "routes")) {
                continue;
            }
            if (strcasecmp(kv->key, "routes") == 0) {
                continue;
            }

            /* set ret to -1 to ensure that we treat any unhandled plugin or
             * value types as errors.
             */
            ret = -1;

            if (type == FLB_CF_CUSTOM) {
                if (kv->val->type == CFL_VARIANT_STRING) {
                    ret = flb_custom_set_property(ins, kv->key, kv->val->data.as_string);
                } else if (kv->val->type == CFL_VARIANT_ARRAY) {
                    for (i = 0; i < kv->val->data.as_array->entry_count; i++) {
                        val = kv->val->data.as_array->entries[i];
                        ret = flb_custom_set_property(ins, kv->key, val->data.as_string);
                        if (ret == -1) {
                            break;
                        }
                    }
                }
            }
            else if (type == FLB_CF_INPUT) {
                 if (kv->val->type == CFL_VARIANT_STRING) {
                    ret = flb_input_set_property(ins, kv->key, kv->val->data.as_string);
                } else if (kv->val->type == CFL_VARIANT_ARRAY) {
                    for (i = 0; i < kv->val->data.as_array->entry_count; i++) {
                        val = kv->val->data.as_array->entries[i];
                        ret = flb_input_set_property(ins, kv->key, val->data.as_string);
                        if (ret == -1) {
                            break;
                        }
                    }
                } else if (kv->val->type == CFL_VARIANT_KVLIST) {
                    /* nested map blocks: only 'telemetry' is recognized */
                    if (strcasecmp(kv->key, "telemetry") == 0) {
                        ret = input_apply_telemetry_block(ins, kv->val);
                    }
                }
            }
            else if (type == FLB_CF_FILTER) {
                 if (kv->val->type == CFL_VARIANT_STRING) {
                    ret = flb_filter_set_property(ins, kv->key, kv->val->data.as_string);
                } else if (kv->val->type == CFL_VARIANT_ARRAY) {
                    for (i = 0; i < kv->val->data.as_array->entry_count; i++) {
                        val = kv->val->data.as_array->entries[i];
                        ret = flb_filter_set_property(ins, kv->key, val->data.as_string);
                        if (ret == -1) {
                            break;
                        }
                    }
                }
            }
            else if (type == FLB_CF_OUTPUT) {
                 if (kv->val->type == CFL_VARIANT_STRING) {
                    ret = flb_output_set_property(ins, kv->key, kv->val->data.as_string);
                } else if (kv->val->type == CFL_VARIANT_ARRAY) {
                    for (i = 0; i < kv->val->data.as_array->entry_count; i++) {
                        val = kv->val->data.as_array->entries[i];
                        ret = flb_output_set_property(ins, kv->key, val->data.as_string);
                        if (ret == -1) {
                            break;
                        }
                    }
                }
            }

            if (ret == -1) {
                flb_error("[config] could not configure property '%s' on "
                          "%s plugin with section name '%s'",
                          kv->key, s_type, name);
                goto error;
            }
        }

        /* Processors */
        processors = flb_cf_group_get(cf, s, "processors");
        if (processors) {
            if (type == FLB_CF_INPUT) {
                ret = flb_processors_load_from_config_format_group(((struct flb_input_instance *) ins)->processor, processors);
                if (ret == -1) {
                    goto error;
                }
            }
            else if (type == FLB_CF_OUTPUT) {
                ret = flb_processors_load_from_config_format_group(((struct flb_output_instance *) ins)->processor, processors);
                if (ret == -1) {
                    goto error;
                }
            }
            else {
                flb_error("[config] section '%s' does not support processors", s_type);
            }
        }

        flb_sds_destroy(name);
    }

    return 0;

error:
    if (name != NULL) {
        flb_sds_destroy(name);
    }
    if (ins != NULL) {
        if (type == FLB_CF_CUSTOM) {
            flb_custom_instance_destroy(ins);
        }
        else if (type == FLB_CF_INPUT) {
            flb_input_instance_destroy(ins);
        }
        else if (type == FLB_CF_FILTER) {
            flb_filter_instance_destroy(ins);
        }
        else if (type == FLB_CF_OUTPUT) {
            flb_output_instance_destroy(ins);
        }
    }
    return -1;
}

static int set_service_property(struct flb_config *config,
                                struct cfl_kvpair *kv)
{
    if (kv->val->type == CFL_VARIANT_STRING) {
        /*
         * The 'telemetry' settings are configured exclusively as a nested
         * block. Reject a bare scalar ("telemetry: x") or a flat dotted key
         * ("telemetry.metrics.logs.tag_records: true") explicitly, instead of
         * letting it fall through and be silently ignored as an unknown key.
         */
        if (strcasecmp(kv->key, "telemetry") == 0 ||
            strncasecmp(kv->key, "telemetry.", 10) == 0) {
            flb_error("[config] '%s' must be configured as a nested 'telemetry' "
                      "block", kv->key);
            return -1;
        }
        return flb_config_set_property(config, kv->key,
                                       kv->val->data.as_string);
    }

    if (kv->val->type == CFL_VARIANT_KVLIST) {
        /* nested map blocks: only 'telemetry' is recognized */
        if (strcasecmp(kv->key, "telemetry") == 0) {
            return config_apply_telemetry_block(config, kv->val);
        }

        flb_error("[config] unsupported nested service property '%s'", kv->key);
        return -1;
    }

    flb_error("[config] unsupported value type for service property '%s'",
              kv->key);
    return -1;
}

/* Load a struct flb_config_format context into a flb_config instance */
int flb_config_load_config_format(struct flb_config *config, struct flb_cf *cf)
{
    int ret;
    flb_debug("[config] starting configuration loading");
    struct flb_cf_env_var *env_var;
    struct flb_kv *kv;
    struct mk_list *head;
    struct cfl_kvpair *ckv;
    struct cfl_list *chead;
    struct flb_cf_section *s;

    /* Process config environment vars */
    mk_list_foreach(head, &cf->env) {
        env_var = mk_list_entry(head, struct flb_cf_env_var, _head);
        ret = flb_env_set_extended(config->env,
                                   env_var->name, env_var->value,
                                   env_var->uri,
                                   env_var->refresh_interval);
        if (ret == -1) {
            flb_error("could not set config environment variable '%s'", env_var->name);
            return -1;
        }
    }

    /* Process all meta commands */
    mk_list_foreach(head, &cf->metas) {
        kv = mk_list_entry(head, struct flb_kv, _head);
        flb_meta_run(config, kv->key, kv->val);
    }

    /* Validate sections */
    mk_list_foreach(head, &cf->sections) {
        s = mk_list_entry(head, struct flb_cf_section, _head);

        if (strcasecmp(s->name, "env") == 0 ||
            strcasecmp(s->name, "service") == 0 ||
            strcasecmp(s->name, "custom") == 0 ||
            strcasecmp(s->name, "input") == 0 ||
            strcasecmp(s->name, "filter") == 0 ||
            strcasecmp(s->name, "output") == 0) {

            /* continue on valid sections */
            continue;
        }

        /* Extra sanity checks */
        if (strcasecmp(s->name, "parser") == 0 ||
            strcasecmp(s->name, "multiline_parser") == 0) {

            /*
             * Classic mode configuration don't allow parser or multiline_parser
             * to be defined in the main configuration file.
             */
            if (cf->format == FLB_CF_CLASSIC) {
                fprintf(stderr,
                        "Sections 'multiline_parser' and 'parser' are not valid in "
                        "the main configuration file. It belongs to \n"
                        "the 'parsers_file' configuration files.\n");
                return -1;
            }
            else {
                /* Yaml allow parsers definitions in any Yaml file, all good */
            }
        }

        if (s->type == FLB_CF_OTHER &&
            strcasecmp(s->name, "processor") != 0) {
            flb_warn("[config] unknown configuration section '%s', it has been ignored",
                     s->name);
        }
    }

    /* Read main 'service' section */
    s = cf->service;
    if (s) {
        /* Iterate properties */
        cfl_list_foreach(chead, &s->properties->list) {
            ckv = cfl_list_entry(chead, struct cfl_kvpair, _head);
            if (set_service_property(config, ckv) == -1) {
                flb_error("[config] could not configure service property '%s'",
                          ckv->key);
                return -1;
            }
        }
    }

    ret = flb_parser_load_parser_definitions("", cf, config);
    if (ret == -1) {
        return -1;
    }

    ret = flb_parser_load_multiline_parser_definitions("", cf, config);
    if (ret == -1) {
        return -1;
    }

    ret = flb_plugin_load_config_format(cf, config);
    if (ret == -1) {
        return -1;
    }

    ret = configure_plugins_type(config, cf, FLB_CF_CUSTOM);
    if (ret == -1) {
        return -1;
    }

    ret = configure_plugins_type(config, cf, FLB_CF_INPUT);
    if (ret == -1) {
        return -1;
    }
    ret = configure_plugins_type(config, cf, FLB_CF_FILTER);
    if (ret == -1) {
        return -1;
    }
    ret = configure_plugins_type(config, cf, FLB_CF_OUTPUT);
    if (ret == -1) {
        return -1;
    }

    /* Parse new router configuration */
    ret = flb_router_config_parse(cf, &config->input_routes, config);
    if (ret == -1) {
        flb_debug("[router] router configuration parsing failed");
        return -1;
    }

    return 0;
}

int flb_config_task_map_resize(struct flb_config *config, size_t new_size)
{
    struct flb_task_map *new_task_map;

    if (new_size == config->task_map_size) {
        return 0;
    }

    if (new_size == 0) {
        if (config->task_map != NULL) {
            flb_free(config->task_map);

            config->task_map = NULL;
            config->task_map_size = 0;
        }

        return 0;
    }

    if (config->task_map == NULL) {
        new_task_map = flb_calloc(new_size, sizeof(struct flb_task_map));
    }
    else {
        new_task_map = flb_realloc(config->task_map, new_size * sizeof(struct flb_task_map));
    }

    if (new_task_map == NULL) {
        flb_errno();

        return -1;
    }

    if (new_size > config->task_map_size) {
        memset(&new_task_map[config->task_map_size],
               0,
               (new_size - config->task_map_size) * sizeof(struct flb_task_map));
    }

    config->task_map = new_task_map;
    config->task_map_size = new_size;

    return 0;
}

int flb_config_task_map_grow(struct flb_config *config)
{
    if (config->task_map_size >= FLB_CONFIG_DEFAULT_TASK_MAP_SIZE_LIMIT) {
        return -1;
    }

    return flb_config_task_map_resize(config,
                                      config->task_map_size + FLB_CONFIG_DEFAULT_TASK_MAP_SIZE_GROWTH_SiZE);
}
