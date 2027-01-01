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


#include <fluent-bit/flb_error.h>
#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_lib.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_filter.h>
#include <fluent-bit/flb_output.h>
#include <fluent-bit/flb_custom.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_config_format.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_plugin.h>
#include <fluent-bit/flb_reload.h>
#include <fluent-bit/flb_supervisor.h>
#include <fluent-bit/flb_processor.h>
#include <fluent-bit/flb_time.h>

#include <cfl/cfl.h>
#include <cfl/cfl_sds.h>
#include <cfl/cfl_variant.h>
#include <cfl/cfl_kvlist.h>

#include <fluent-bit/flb_pthread.h>
#ifdef FLB_HAVE_TLS
#include <fluent-bit/flb_oauth2_jwt.h>
#endif
#include <stdlib.h>

#ifdef FLB_HAVE_TLS
static int check_input_oauth2_config(struct flb_input_instance *ins, struct flb_config *config)
{
    int ret;
    struct flb_oauth2_jwt_cfg cfg = {0};
    struct flb_oauth2_jwt_ctx *ctx;

    ret = flb_input_oauth2_jwt_property_check(ins, config);
    if (ret != 0) {
        return -1;
    }

    ret = flb_config_map_set(config, &ins->oauth2_jwt_properties, ins->oauth2_jwt_config_map, &cfg);
    if (ret != 0 || !cfg.validate) {
        return ret;
    }

    if (!cfg.issuer) {
        flb_error("[reload] oauth2.issuer is required when oauth2.validate is enabled");
        return -1;
    }

    /* Run startup validation before stopping the old pipeline. Keys are fetched on demand. */
    ctx = flb_oauth2_jwt_context_create(config, &cfg);
    if (!ctx) {
        return -1;
    }
    flb_oauth2_jwt_context_destroy(ctx);
    return 0;
}
#endif

static int flb_input_propery_check_all(struct flb_config *config)
{
    int ret;
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_input_instance *ins;
    struct flb_input_plugin *p;

    /* Iterate all active input instance plugins */
    mk_list_foreach_safe(head, tmp, &config->inputs) {
        ins = mk_list_entry(head, struct flb_input_instance, _head);
        p = ins->p;

        /* Skip pseudo input plugins */
        if (!p) {
            continue;
        }

        /* Check net property */
        ret = flb_input_net_property_check(ins, config);
        if (ret == -1) {
            return -1;
        }

        /* Check plugin property */
        ret = flb_input_plugin_property_check(ins, config);
        if (ret == -1) {
            return -1;
        }

#ifdef FLB_HAVE_TLS
        /* Use the same OAuth2 option names and policy checks as input startup. */
        if (mk_list_is_empty(&ins->oauth2_jwt_properties) != 0) {
            ret = check_input_oauth2_config(ins, config);
            if (ret == -1) {
                return -1;
            }
            flb_config_map_destroy(ins->oauth2_jwt_config_map);
            ins->oauth2_jwt_config_map = NULL;
        }
#endif

        /* destroy net config map (will be recreated at flb_start) */
        if (ins->net_config_map) {
            flb_config_map_destroy(ins->net_config_map);
            ins->net_config_map = NULL;
        }

        /* destroy config map (will be recreated at flb_start) */
        if (ins->config_map) {
            flb_config_map_destroy(ins->config_map);
            ins->config_map = NULL;
        }
    }

    return 0;
}

static int flb_output_propery_check_all(struct flb_config *config)
{
    int ret;
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_output_instance *ins;

    /* Iterate all active input instance plugins */
    mk_list_foreach_safe(head, tmp, &config->outputs) {
        ins = mk_list_entry(head, struct flb_output_instance, _head);

        /* Check net property */
        ret = flb_output_net_property_check(ins, config);
        if (ret == -1) {
            return -1;
        }

        /* Check plugin property */
        ret = flb_output_plugin_property_check(ins, config);
        if (ret == -1) {
            return -1;
        }

        /* destroy net config map (will be recreated at flb_start) */
        if (ins->net_config_map) {
            flb_config_map_destroy(ins->net_config_map);
            ins->net_config_map = NULL;
        }

        /* destroy config map (will be recreated at flb_start) */
        if (ins->config_map) {
            flb_config_map_destroy(ins->config_map);
            ins->config_map = NULL;
        }
    }

    return 0;
}

static int flb_filter_propery_check_all(struct flb_config *config)
{
    int ret;
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_filter_instance *ins;
    struct flb_filter_plugin *p;

    /* Iterate all active input instance plugins */
    mk_list_foreach_safe(head, tmp, &config->filters) {
        ins = mk_list_entry(head, struct flb_filter_instance, _head);

        if (flb_filter_match_property_existence(ins) == FLB_FALSE) {
            flb_error("[filter] NO match rule for %s filter instance, halting to reload.",
                     ins->name);
            return -1;
        }

        /* Check plugin property */
        ret = flb_filter_plugin_property_check(ins, config);
        if (ret == -1) {
            return -1;
        }

        /* Check actual values with additional validator */
        p = ins->p;
        /* Run pre_run callback for the filter */
        if (p->cb_pre_run) {
            ret = p->cb_pre_run(ins, config, ins->data);
            if (ret != 0) {
                flb_error("Failed pre_run callback on filter %s", ins->name);
                return -1;
            }
        }

        /* destroy config map (will be recreated at flb_start) */
        if (ins->config_map) {
            flb_config_map_destroy(ins->config_map);
            ins->config_map = NULL;
        }
    }

    return 0;
}

static int flb_custom_propery_check_all(struct flb_config *config)
{
    int ret;
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_custom_instance *ins;

    /* Iterate all active input instance plugins */
    mk_list_foreach_safe(head, tmp, &config->customs) {
        ins = mk_list_entry(head, struct flb_custom_instance, _head);

        /* Check plugin property */
        ret = flb_custom_plugin_property_check(ins, config);
        if (ret == -1) {
            return -1;
        }

        /* destroy config map (will be recreated at flb_start) */
        if (ins->config_map) {
            flb_config_map_destroy(ins->config_map);
            ins->config_map = NULL;
        }

        /* destroy net config map (will be recreated at flb_start) */
        if (ins->net_config_map) {
            flb_config_map_destroy(ins->net_config_map);
            ins->net_config_map = NULL;
        }
    }

    return 0;
}

static int processor_property_check_all(struct flb_config *config)
{
    struct mk_list *head;
    struct flb_input_instance *input;
    struct flb_output_instance *output;

    mk_list_foreach(head, &config->inputs) {
        input = mk_list_entry(head, struct flb_input_instance, _head);
        if (flb_processor_preflight(input->processor) != 0) {
            return -1;
        }
    }
    mk_list_foreach(head, &config->outputs) {
        output = mk_list_entry(head, struct flb_output_instance, _head);
        if (flb_processor_preflight(output->processor) != 0) {
            return -1;
        }
    }
    return 0;
}

int flb_reload_property_check_all(struct flb_config *config)
{
    int ret = 0;

    /* Check properties of custom plugins */
    ret = flb_custom_propery_check_all(config);
    if (ret == -1) {
        flb_error("[reload] check properties for custom plugins is failed");

        return -1;
    }

    /* Check properties of input plugins */
    ret = flb_input_propery_check_all(config);
    if (ret == -1) {
        flb_error("[reload] check properties for input plugins is failed");

        return -1;
    }

    /* Check properties of filter plugins */
    ret = flb_filter_propery_check_all(config);
    if (ret == -1) {
        flb_error("[reload] check properties and additonal vaildations for filter plugins is failed");

        return -1;
    }

    /* Check properties of output plugins */
    ret = flb_output_propery_check_all(config);
    if (ret == -1) {
        flb_error("[reload] check properties for output plugins is failed");

        return -1;
    }

    if (processor_property_check_all(config) != 0) {
        flb_error("[reload] processor configuration preflight failed");
        return -1;
    }

    return 0;
}

/*
 * Hot reload
 * ----------
 * Reload a Fluent Bit instance by using a new 'config_format' context.
 *
 *  1. As a first step, the config format is validated against the 'config maps',
 *     this will check that all configuration properties are valid.
 */

static int recreate_cf_section(struct flb_cf_section *s, struct flb_cf *cf)
{
    struct mk_list *head;
    struct cfl_list *p_head;
    struct cfl_kvpair *kv;
    struct flb_cf_group *g;
    struct flb_cf_section *new_s;
    struct flb_cf_group *new_g;
    struct cfl_variant *var = NULL;

    new_s = flb_cf_section_create(cf, s->name, flb_sds_len(s->name));
    if (!cfl_list_is_empty(&s->properties->list)) {
        cfl_list_foreach(p_head, &s->properties->list) {
            var = NULL;
            kv = cfl_list_entry(p_head, struct cfl_kvpair, _head);
            var = flb_cf_section_property_add(cf, new_s->properties,
                                              kv->key, cfl_sds_len(kv->key),
                                              kv->val->data.as_string, cfl_sds_len(kv->val->data.as_string));

            if (var == NULL) {
                flb_error("[reload] recreating section '%s' property '%s' is failed", s->name, kv->key);
                return -1;
            }
        }
    }

    if (mk_list_is_empty(&s->groups) == 0) {
        return 0;
    }

    mk_list_foreach(head, &s->groups) {
        g = mk_list_entry(head, struct flb_cf_group, _head);
        new_g = flb_cf_group_create(cf, new_s, g->name, flb_sds_len(g->name));

        if (!cfl_list_is_empty(&g->properties->list)) {
            cfl_list_foreach(p_head, &g->properties->list) {
                var = NULL;
                kv = cfl_list_entry(p_head, struct cfl_kvpair, _head);
                var = flb_cf_section_property_add(cf, new_g->properties,
                                                  kv->key, cfl_sds_len(kv->key),
                                                  kv->val->data.as_string, cfl_sds_len(kv->val->data.as_string));
                if (var == NULL) {
                    flb_error("[reload] recreating group '%s' property '%s' is failed", g->name, kv->key);
                    return -1;
                }
            }
        }
    }

    return 0;
}

int flb_reload_reconstruct_cf(struct flb_cf *src_cf, struct flb_cf *dest_cf)
{
    struct mk_list *head;
    struct flb_cf_section *s;
    struct flb_cf_env_var *ev;
    struct flb_kv *kv;

    mk_list_foreach(head, &src_cf->sections) {
        s = mk_list_entry(head, struct flb_cf_section, _head);
        if (recreate_cf_section(s, dest_cf) != 0) {
            return -1;
        }
    }

    /* Copy and store env. (For yaml cf.) */
    mk_list_foreach(head, &src_cf->env) {
        ev = mk_list_entry(head, struct flb_cf_env_var, _head);
        if (!flb_cf_env_var_add(dest_cf,
                                ev->name, ev->name ? flb_sds_len(ev->name) : 0,
                                ev->value, ev->value ? flb_sds_len(ev->value) : 0,
                                ev->uri, ev->uri ? flb_sds_len(ev->uri) : 0,
                                ev->refresh_interval)) {
            return -1;
        }

    }

    /* Copy and store metas. (For old fluent-bit cf.) */
    mk_list_foreach(head, &src_cf->metas) {
        kv = mk_list_entry(head, struct flb_kv, _head);
        if (!flb_kv_item_create_len(&dest_cf->metas,
                                    kv->key, cfl_sds_len(kv->key),
                                    kv->val, cfl_sds_len(kv->val))) {
            return -1;
        }

    }

    return 0;
}

#ifdef FLB_HAVE_STREAM_PROCESSOR
static int flb_reload_reconstruct_sp(struct flb_config *src, struct flb_config *dest)
{
    struct mk_list *head;
    struct flb_slist_entry *e;

    /* Check for pre-configured Tasks (command line) */
    mk_list_foreach(head, &src->stream_processor_tasks) {
        e = mk_list_entry(head, struct flb_slist_entry, _head);
        flb_slist_add(&dest->stream_processor_tasks, e->str);
    }

    return 0;
}
#endif

static int flb_reload_reinstantiate_external_plugins(struct flb_config *src, struct flb_config *dest)
{
    int ret;
    struct mk_list *head;
    struct flb_slist_entry *e;

    /* Check for pre-configured Tasks (command line) */
    mk_list_foreach(head, &src->external_plugins) {
        e = mk_list_entry(head, struct flb_slist_entry, _head);
        flb_info("[reload] slist externals %s", e->str);
        /* Load the new config format context to config context. */
        ret = flb_plugin_load_router(e->str, dest);
        if (ret != 0) {
            return -1;
        }
        flb_slist_add(&dest->external_plugins, e->str);
    }

    return 0;
}

struct flb_reload_watchdog_ctx {
    pthread_t tid;
    int timeout_seconds;
    volatile int should_stop;
};

static void *hot_reload_watchdog_thread(void *arg)
{
    int elapsed_ms = 0;
    int timeout_ms;
    struct flb_reload_watchdog_ctx *ctx = (struct flb_reload_watchdog_ctx *)arg;

    timeout_ms = ctx->timeout_seconds * 1000;

    /* Check should_stop flag every 100ms while tracking elapsed time */
    while (elapsed_ms < timeout_ms) {
        if (ctx->should_stop) {
            /* Clean shutdown requested */
            return NULL;
        }
        flb_time_msleep(100);
        elapsed_ms += 100;
    }

    /* Only abort if we timed out, not if cleanly signaled to stop */
    flb_error("[hot_reload_watchdog] Hot reload timeout exceeded (%d seconds), "
                "aborting to prevent indefinite hang", ctx->timeout_seconds);
    abort();
}

static struct flb_reload_watchdog_ctx *flb_reload_watchdog_start(struct flb_config *config)
{
    struct flb_reload_watchdog_ctx *watchdog_ctx;
    int ret;

    if (config->hot_reload_watchdog_timeout_seconds <= 0) {
        flb_debug("[reload] Hot reload watchdog disabled");
        return NULL;
    }

    watchdog_ctx = flb_malloc(sizeof(struct flb_reload_watchdog_ctx));
    if (!watchdog_ctx) {
        flb_errno();
        return NULL;
    }
    watchdog_ctx->timeout_seconds = config->hot_reload_watchdog_timeout_seconds;
    watchdog_ctx->should_stop = 0;

    ret = pthread_create(&watchdog_ctx->tid, NULL, hot_reload_watchdog_thread, watchdog_ctx);
    if (ret != 0) {
        flb_error("[reload] Failed to create hot reload watchdog thread: %d", ret);
        flb_free(watchdog_ctx);
        return NULL;
    }

    flb_debug("[reload] Hot reload watchdog thread started");
    return watchdog_ctx;
}

static void flb_reload_watchdog_cleanup(struct flb_reload_watchdog_ctx *watchdog_ctx)
{
    if (!watchdog_ctx) {
        return;
    }

    /* Signal thread to stop cooperatively */
    watchdog_ctx->should_stop = 1;

    /* Wait for graceful thread exit */
    pthread_join(watchdog_ctx->tid, NULL);
    flb_debug("[reload] Hot reload watchdog thread stopped");

    flb_free(watchdog_ctx);
}

int flb_reload_schedule(struct flb_config *config, const char *path, FILE *stream,
                        unsigned int delay_seconds)
{
    flb_sds_t copy;

    if (!config || !path || !*path) {
        return -1;
    }
    copy = flb_sds_create(path);
    if (!copy) {
        return -1;
    }

    pthread_mutex_lock(&config->reload_mutex);
    if (config->hot_reloading || config->pending_reload_path || config->reload_cleanup_pending) {
        pthread_mutex_unlock(&config->reload_mutex);
        flb_sds_destroy(copy);
        return -1;
    }
    config->pending_reload_path = copy;
    config->hot_reload_config_file = stream;
    config->pending_reload_at = flb_time_now() + delay_seconds;
    pthread_mutex_unlock(&config->reload_mutex);
    return 0;
}

void flb_reload_cleanup_complete(struct flb_config *config)
{
    pthread_mutex_lock(&config->reload_mutex);
    config->reload_cleanup_pending = FLB_FALSE;
    pthread_mutex_unlock(&config->reload_mutex);
}

int flb_reload_pending(struct flb_config *config)
{
    int ready;

    pthread_mutex_lock(&config->reload_mutex);
    ready = config->pending_reload_path && flb_time_now() >= config->pending_reload_at;
    pthread_mutex_unlock(&config->reload_mutex);
    return ready;
}

int flb_reload_in_progress(struct flb_config *config)
{
    int active;

    pthread_mutex_lock(&config->reload_mutex);
    active = config->hot_reloading;
    pthread_mutex_unlock(&config->reload_mutex);
    return active;
}

static void finish_reload(struct flb_config *config, int succeeded)
{
    pthread_mutex_lock(&config->reload_mutex);
    config->hot_reloading = FLB_FALSE;
    config->hot_reload_succeeded = succeeded;
    pthread_mutex_unlock(&config->reload_mutex);
}

static int reload_config(flb_ctx_t *ctx, struct flb_cf *cf_opts, flb_sds_t file, FILE *stream)
{
    int ret;
    struct flb_config *old_config = ctx->config;
    struct flb_config *new_config;
    flb_ctx_t *new_ctx = NULL;
    struct flb_cf *new_cf;
    struct flb_cf *loaded_cf;
    struct flb_cf *original_cf;
    int verbose;
    int reloaded_count = 0;
    struct flb_reload_watchdog_ctx *watchdog_ctx = NULL;

    /* Normally, we should create a service section before using this cf
     * context. However, this context of config format will be used
     * for copying contents from other one. So, we just need to create
     * a new cf instance here.
     */
    new_cf = flb_cf_create();
    if (!new_cf) {
        flb_sds_destroy(file);
        return FLB_RELOAD_HALTED;
    }

    flb_info("reloading instance pid=%lu tid=%p",
             (long unsigned int) getpid(),
             (void *) pthread_self());

    /* Start the watchdog thread */
    watchdog_ctx = flb_reload_watchdog_start(old_config);

    if (cf_opts != NULL) {
        if (flb_reload_reconstruct_cf(cf_opts, new_cf) != 0) {
            if (file != NULL) {
                flb_sds_destroy(file);
            }
            flb_cf_destroy(new_cf);
            flb_error("[reload] reconstruct cf failed");
            flb_reload_watchdog_cleanup(watchdog_ctx);
            return FLB_RELOAD_HALTED;
        }
    }

    /* Create another instance */
    new_ctx = flb_create();
    if (new_ctx == NULL) {
        if (file != NULL) {
            flb_sds_destroy(file);
        }
        flb_cf_destroy(new_cf);
        flb_error("[reload] creating flb context is failed. Reloading is halted");
        flb_reload_watchdog_cleanup(watchdog_ctx);
        return FLB_RELOAD_HALTED;
    }

    new_config = new_ctx->config;

    if (old_config->conf_path) {
        new_config->conf_path = flb_strdup(old_config->conf_path);
        if (!new_config->conf_path) {
            if (file != NULL) {
                flb_sds_destroy(file);
            }
            flb_cf_destroy(new_cf);
            flb_destroy(new_ctx);
            flb_error("[reload] copying configuration path failed. Reloading is halted");
            flb_reload_watchdog_cleanup(watchdog_ctx);
            return FLB_RELOAD_HALTED;
        }
    }

    /* Inherit verbose from the old ctx instance */
    verbose = ctx->config->verbose;
    new_config->verbose = verbose;
    /* Increment and store the number of hot reloaded times */
    reloaded_count = ctx->config->hot_reloaded_count + 1;
    /* Mark hot reloading */
    new_config->hot_reloading = FLB_TRUE;

#ifdef FLB_HAVE_STREAM_PROCESSOR
    /* Inherit stream processor definitions from command line */
    flb_reload_reconstruct_sp(old_config, new_config);
#endif

    /* Create another config format context */
    if (file != NULL) {
        new_cf->entry_file = stream;
        if (new_cf->entry_file != NULL) {
            rewind(new_cf->entry_file);
        }
        loaded_cf = flb_cf_create_from_file(new_cf, file);
        new_cf->entry_file = NULL;

        if (!loaded_cf) {
            flb_sds_destroy(file);
            flb_cf_destroy(new_cf);
            flb_destroy(new_ctx);
            flb_reload_watchdog_cleanup(watchdog_ctx);
            return FLB_RELOAD_HALTED;
        }

        new_cf = loaded_cf;
    }

    /* Load external plugins via command line */
    if (mk_list_is_empty(&old_config->external_plugins) != 0) {
        ret = flb_reload_reinstantiate_external_plugins(old_config, new_config);
        if (ret == -1) {
            if (file != NULL) {
                flb_sds_destroy(file);
            }
            flb_cf_destroy(new_cf);
            flb_destroy(new_ctx);
            flb_error("[reload] reloaded config is invalid. Reloading is halted");
            flb_reload_watchdog_cleanup(watchdog_ctx);
            return FLB_RELOAD_HALTED;
        }
    }

    /* Load the new config format context to config context. */
    ret = flb_config_load_config_format(new_config, new_cf);
    if (ret != 0) {
        flb_sds_destroy(file);
        flb_cf_destroy(new_cf);
        flb_destroy(new_ctx);

        flb_error("[reload] reloaded config format is invalid. Reloading is halted");
        flb_reload_watchdog_cleanup(watchdog_ctx);
        return FLB_RELOAD_HALTED;
    }

    if (new_config->fips_mode != old_config->fips_mode) {
        if (file != NULL) {
            flb_sds_destroy(file);
        }
        flb_cf_destroy(new_cf);
        flb_destroy(new_ctx);

        flb_error("[reload] security.fips_mode cannot be changed by hot reload");
        flb_reload_watchdog_cleanup(watchdog_ctx);
        return FLB_RELOAD_HALTED;
    }

    /* Validate plugin properites before fluent-bit stops the old context. */
    ret = flb_reload_property_check_all(new_config);
    if (ret != 0) {
        flb_sds_destroy(file);
        flb_cf_destroy(new_cf);
        flb_destroy(new_ctx);

        flb_error("[reload] reloaded config is invalid. Reloading is halted");
        flb_reload_watchdog_cleanup(watchdog_ctx);
        return FLB_RELOAD_HALTED;
    }

    /* Delete the original context of config format before replacing
     * with the new one. */
    original_cf = new_config->cf_main;
    flb_cf_destroy(original_cf);

    new_config->cf_main = new_cf;
    new_config->cf_opts = cf_opts;

    if (file != NULL) {
        new_config->conf_path_file = file;
    }

    /*
     * The new configuration passed every check and the old context is
     * replaced from here on: only now change how it shuts down. A reload
     * halted earlier leaves the running context as it was.
     */
    flb_supervisor_child_signal_shutdown(old_config->grace, old_config->grace_input);
    if (old_config->ensure_thread_safety_on_hot_reloading) {
        old_config->grace = -1;
    }
    old_config->shutdown_by_hot_reloading = FLB_TRUE;

    flb_info("[reload] stop everything of the old context");
    flb_stop(ctx);
    new_config->prior_reload_exit_status = old_config->exit_status_code;
    flb_destroy(ctx);

    flb_info("[reload] start everything");

    new_config->hot_reloaded_count = reloaded_count;
    ret = flb_start(new_ctx);

    if (ret != 0) {
        /*
         * 'ctx' and its config were already destroyed above, so do not
         * dereference old_config here.
         */
        finish_reload(new_config, FLB_FALSE);
        flb_destroy(new_ctx);

        flb_error("[reload] loaded configuration contains error(s). Reloading is aborted");
        flb_reload_watchdog_cleanup(watchdog_ctx);
        return FLB_RELOAD_ABORTED;
    }

    flb_debug("[reload] hot reloaded %d time(s)", reloaded_count);
    finish_reload(new_config, FLB_TRUE);
    
    /* Cancel the watchdog thread since reload completed successfully */
    flb_debug("[reload] cleanup watchdog");
    flb_reload_watchdog_cleanup(watchdog_ctx);

    flb_info("[reload] successful reload done.");
    return 0;
}

int flb_reload(flb_ctx_t *ctx, struct flb_cf *cf_opts)
{
    struct flb_config *config;
    flb_sds_t file = NULL;
    FILE *stream = NULL;
    int previous_success;
    int ret;

    if (!ctx || !ctx->config) {
        flb_error("[reload] given flb context is NULL");
        return FLB_RELOAD_INVALID_CONTEXT;
    }

    config = ctx->config;
    /* Claim the path and its pinned stream together. The old config may be
     * destroyed inside reload_config, including on a failed restart. */
    pthread_mutex_lock(&config->reload_mutex);
    if (config->hot_reloading || config->reload_cleanup_pending) {
        pthread_mutex_unlock(&config->reload_mutex);
        return FLB_RELOAD_IN_PROGRESS;
    }

    previous_success = config->hot_reload_succeeded;
    if (config->pending_reload_path) {
        /* Fleet has already entered the candidate directory. Reloading the
         * active file now would discard that directory during startup. */
        if (flb_time_now() < config->pending_reload_at) {
            pthread_mutex_unlock(&config->reload_mutex);
            return FLB_RELOAD_IN_PROGRESS;
        }

        file = config->pending_reload_path;
        stream = config->hot_reload_config_file;
        /* Only a halted reload leaves this config alive. Keep other reloads
         * out until the producer has restored the working directory. */
        config->reload_cleanup_pending = FLB_TRUE;
        config->pending_reload_path = NULL;
        config->hot_reload_config_file = NULL;
        /* A failed Fleet update must never commit the new revision. */
        previous_success = FLB_FALSE;
    }
    else if (config->enable_hot_reload != FLB_TRUE) {
        pthread_mutex_unlock(&config->reload_mutex);
        flb_warn("[reload] hot reloading is not enabled");
        return FLB_RELOAD_NOT_ENABLED;
    }
    else if (config->conf_path_file) {
        file = flb_sds_create(config->conf_path_file);
        if (!file) {
            pthread_mutex_unlock(&config->reload_mutex);
            return FLB_RELOAD_HALTED;
        }
    }
    config->hot_reloading = FLB_TRUE;
    pthread_mutex_unlock(&config->reload_mutex);

    ret = reload_config(ctx, cf_opts, file, stream);
    /* Only a halt before replacement leaves the old config alive. */
    if (ret == FLB_RELOAD_HALTED) {
        finish_reload(config, previous_success);
    }
    if (stream) {
        fclose(stream);
    }
    return ret;
}
