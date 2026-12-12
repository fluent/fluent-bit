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
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_engine.h>
#include <fluent-bit/flb_downstream.h>
#include <fluent-bit/flb_downstream_worker.h>
#include <fluent-bit/flb_input_plugin.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_network.h>
#include <msgpack.h>

#ifdef FLB_HAVE_UNIX_SOCKET
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#endif

#include "fw.h"
#include "fw_conn.h"
#include "fw_config.h"

static int in_fw_collect(struct flb_input_instance *ins,
                         struct flb_config *config, void *in_context);
static int in_fw_collect_ctx(struct flb_in_fw_config *ctx);
static void delete_users(struct flb_in_fw_config *ctx);
static int setup_users(struct flb_in_fw_config *ctx,
                       struct flb_input_instance *ins);

#ifdef FLB_HAVE_UNIX_SOCKET
static int remove_existing_socket_file(char *socket_path)
{
    struct stat file_data;
    int         result;

    result = lstat(socket_path, &file_data);

    if (result == -1) {
        if (errno == ENOENT) {
            return 0;
        }

        flb_errno();

        return -1;
    }

    if (S_ISSOCK(file_data.st_mode) == 0) {
        return -2;
    }

    result = unlink(socket_path);

    if (result != 0) {
        return -3;
    }

    return 0;
}

static int fw_unix_create(struct flb_in_fw_config *ctx)
{
    int ret;
    char staging_dir[sizeof(((struct sockaddr_un *) 0)->sun_path) + sizeof(".fb-XXXXXX/s")];
    char staging_path[sizeof(((struct sockaddr_un *) 0)->sun_path) + sizeof(".fb-XXXXXX/s")];
    const char *separator;
    size_t parent_length;
    const char *bind_path;
    int staging_fd;
    struct stat staging_stat;

    if (strlen(ctx->unix_path) >= sizeof(((struct sockaddr_un *) 0)->sun_path)) {
        flb_plg_error(ctx->ins, "configured unix socket path is too long: '%s'", ctx->unix_path);
        return -1;
    }

    ret = remove_existing_socket_file(ctx->unix_path);

    if (ret != 0) {
        if (ret == -2) {
            flb_plg_error(ctx->ins,
                          "%s exists and it is not a unix socket. Aborting",
                          ctx->unix_path);
        }
        else {
            flb_plg_error(ctx->ins,
                          "could not remove existing unix socket %s. Aborting",
                          ctx->unix_path);
        }

        return -1;
    }

    /* A socket descriptor's mode is not the mode of its filesystem entry. */
    bind_path = ctx->unix_path;
    staging_fd = -1;
    if (ctx->unix_perm_str) {
        separator = strrchr(ctx->unix_path, '/');
        parent_length = separator == NULL ? 0 : separator - ctx->unix_path + 1;
        ret = snprintf(staging_dir, sizeof(staging_dir), "%.*s.fb-XXXXXX",
                       (int) parent_length, ctx->unix_path);
        if (ret < 0) {
            flb_plg_error(ctx->ins, "could not format staging directory for unix socket '%s'",
                          ctx->unix_path);
            return -1;
        }
        if ((size_t) ret >= sizeof(staging_dir)) {
            flb_plg_error(ctx->ins, "staging directory path is too long for unix socket '%s'",
                          ctx->unix_path);
            return -1;
        }
        if (mkdtemp(staging_dir) == NULL) {
            flb_errno();
            flb_plg_error(ctx->ins, "could not create staging directory '%s' for unix socket '%s'",
                          staging_dir, ctx->unix_path);
            return -1;
        }
        staging_fd = open(staging_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        if (staging_fd < 0) {
            flb_errno();
            flb_plg_error(ctx->ins, "could not open staging directory '%s' for unix socket '%s'",
                          staging_dir, ctx->unix_path);
            goto staging_setup_error;
        }
        if (fstat(staging_fd, &staging_stat) != 0) {
            flb_errno();
            flb_plg_error(ctx->ins, "could not stat staging directory '%s' for unix socket '%s'",
                          staging_dir, ctx->unix_path);
            goto staging_setup_error;
        }
        if (staging_stat.st_uid != geteuid()) {
            flb_plg_error(ctx->ins, "staging directory '%s' has the wrong owner for unix socket '%s'",
                          staging_dir, ctx->unix_path);
            goto staging_setup_error;
        }
        if (fchmod(staging_fd, 0700) != 0 || fstat(staging_fd, &staging_stat) != 0) {
            flb_errno();
            flb_plg_error(ctx->ins, "could not normalize staging directory '%s'", staging_dir);
            goto staging_setup_error;
        }
        if ((staging_stat.st_mode & 0777) != 0700) {
            flb_plg_error(ctx->ins, "staging directory '%s' has unsafe mode for unix socket '%s'",
                          staging_dir, ctx->unix_path);
            goto staging_setup_error;
        }
        ret = snprintf(staging_path, sizeof(staging_path), "%s/s", staging_dir);
        if (ret < 0) {
            flb_plg_error(ctx->ins, "could not format staging socket path in '%s' for '%s'",
                          staging_dir, ctx->unix_path);
            goto staging_setup_error;
        }
        if ((size_t) ret >= sizeof(staging_path)) {
            flb_plg_error(ctx->ins, "staging socket path in '%s' is too long for '%s'",
                          staging_dir, ctx->unix_path);
            goto staging_setup_error;
        }
        bind_path = staging_path;
    }

    ctx->downstream = flb_downstream_create(FLB_TRANSPORT_UNIX_STREAM,
                                            ctx->ins->flags,
                                            bind_path,
                                            0,
                                            ctx->ins->tls,
                                            ctx->ins->config,
                                            &ctx->ins->net_setup);

    if (ctx->downstream == NULL) {
        if (ctx->unix_perm_str) {
            unlinkat(staging_fd, "s", 0);
            close(staging_fd);
            rmdir(staging_dir);
        }
        return -1;
    }

    if (ctx->unix_perm_str) {
        if (fchmodat(staging_fd, "s", ctx->unix_perm, 0) ||
            renameat(staging_fd, "s", AT_FDCWD, ctx->unix_path)) {
            flb_errno();

            flb_plg_error(ctx->ins, "cannot set permission on '%s' to %04o",
                          ctx->unix_path, ctx->unix_perm);

            unlinkat(staging_fd, "s", 0);
            close(staging_fd);
            rmdir(staging_dir);
            return -1;
        }
        close(staging_fd);
        rmdir(staging_dir);
    }

    return 0;

staging_setup_error:
    if (staging_fd >= 0) {
        close(staging_fd);
    }
    rmdir(staging_dir);
    return -1;
}
#endif

/*
 * For a server event, the collection event means a new client have arrived, we
 * accept the connection and create a new FW instance which will wait for
 * MessagePack records.
 */
static int in_fw_collect(struct flb_input_instance *ins,
                         struct flb_config *config, void *in_context)
{
    (void) ins;
    (void) config;

    return in_fw_collect_ctx(in_context);
}

static int in_fw_conn_is_paused(struct flb_in_fw_config *ctx)
{
    if (ctx->is_paused == FLB_TRUE ||
        ctx->state == FW_INSTANCE_STATE_PAUSED ||
        ctx->downstream->paused == FLB_TRUE) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

/*
 * Accept callback: invoked from the connection event coroutine once the
 * socket has been accepted and the TLS handshake (if any) completed. A
 * non-zero return value makes the downstream release the connection.
 */
static int in_fw_conn_accept(struct flb_connection *connection, void *data)
{
    struct fw_conn          *conn;
    struct flb_in_fw_config *ctx;

    ctx = data;

    if (!ctx->ins->config->is_ingestion_active) {
        return -1;
    }

    if (in_fw_conn_is_paused(ctx)) {
        flb_plg_trace(ctx->ins, "TCP connection will be closed FD=%i",
                      connection->fd);
        return -1;
    }

    flb_plg_trace(ctx->ins, "new TCP connection arrived FD=%i", connection->fd);

    conn = fw_conn_add(connection, ctx);
    if (!conn) {
        flb_plg_error(ctx->ins, "could not accept new connection");
        return -1;
    }

    /*
     * The secure forward HELO write can suspend this coroutine, the plugin
     * might have been paused and its connections closed meanwhile. The
     * wrapper is released by the drop notification.
     */
    if (in_fw_conn_is_paused(ctx)) {
        flb_plg_trace(ctx->ins, "TCP connection will be closed FD=%i",
                      connection->fd);
        return -1;
    }

    return 0;
}

static int in_fw_collect_ctx(struct flb_in_fw_config *ctx)
{
    int ret;

    /*
     * Accept the client in its own event coroutine so the TLS handshake
     * yields back to the event loop while it waits for the peer instead of
     * blocking it.
     */
    ret = flb_downstream_conn_event_accept(ctx->downstream,
                                           in_fw_conn_accept,
                                           ctx,
                                           fw_conn_event,
                                           MK_EVENT_READ);
    if (ret != 0) {
        /*
         * accept(2) and handshake failures are reported by the core, this
         * also covers a client which was rejected or served and closed
         * before the accept coroutine suspended.
         */
        flb_plg_trace(ctx->ins, "no new connection accepted");
    }

    return 0;
}

static void delete_users(struct flb_in_fw_config *ctx)
{
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_in_fw_user *user;

    mk_list_foreach_safe(head, tmp, &ctx->users) {
        user = mk_list_entry(head, struct flb_in_fw_user, _head);
        flb_sds_destroy(user->name);
        flb_sds_destroy(user->password);
        mk_list_del(&user->_head);
        flb_free(user);
    }
}

static int setup_users(struct flb_in_fw_config *ctx,
                       struct flb_input_instance *ins)
{
    flb_sds_t tmp;
    struct mk_list *head;
    struct mk_list *split;
    struct flb_split_entry *sentry;
    struct flb_kv *kv;
    struct flb_in_fw_user *user;

    /* Iterate all input properties */
    mk_list_foreach(head, &ins->properties) {
        kv = mk_list_entry(head, struct flb_kv, _head);

        /* Create a new user */
        user = flb_malloc(sizeof(struct flb_in_fw_user));
        if (!user) {
            flb_errno();
            return -1;
        }

        /* Get the type */
        if (strcasecmp(kv->key, "security.users") != 0) {
            /* Other property. Skip */
            flb_free(user);
            continue;
        }

        /* As a value we expect a pair of a username and a passowrd */
        split = flb_utils_split(kv->val, ' ', 1);
        if (split == NULL) {
            flb_plg_error(ctx->ins,
                          "invalid value, expected username and password");
            delete_users(ctx);
            flb_free(user);
            return -1;
        }

        if (mk_list_size(split) != 2) {
            flb_plg_error(ctx->ins,
                          "invalid value, expected username and password");
            delete_users(ctx);
            flb_free(user);
            flb_utils_split_free(split);
            return -1;
        }

        /* Get first value (user's name) */
        sentry = mk_list_entry_first(split, struct flb_split_entry, _head);
        tmp = flb_sds_create_len(sentry->value, sentry->len);
        if (tmp == NULL) {
            delete_users(ctx);
            flb_free(user);
            flb_utils_split_free(split);
            return -1;
        }
        user->name = tmp;

        /* Get remaining content (password) */
        sentry = mk_list_entry_last(split, struct flb_split_entry, _head);
        tmp = flb_sds_create_len(sentry->value, sentry->len);
        if (tmp == NULL) {
            delete_users(ctx);
            flb_sds_destroy(user->name);
            flb_free(user);
            flb_utils_split_free(split);
            return -1;
        }
        user->password = tmp;

        /* Release split - only after both allocations succeed */
        flb_utils_split_free(split);

        /* Link to parent list */
        mk_list_add(&user->_head, &ctx->users);
    }

    return 0;
}

static int in_fw_worker_listener_event(void *data)
{
    struct mk_event *event;

    event = data;

    return in_fw_collect_ctx(event->data);
}

static int in_fw_start_tcp_listener(struct flb_in_fw_config *ctx,
                                    struct flb_config *config,
                                    struct flb_net_setup *net_setup,
                                    struct mk_event_loop *event_loop,
                                    int use_collector)
{
    int ret;
    unsigned short int port;

    port = (unsigned short int) strtoul(ctx->tcp_port, NULL, 10);

    ctx->downstream = flb_downstream_create(FLB_TRANSPORT_TCP,
                                            ctx->ins->flags,
                                            ctx->listen,
                                            port,
                                            ctx->ins->tls,
                                            config,
                                            net_setup);

    if (ctx->downstream == NULL) {
        flb_plg_error(ctx->ins,
                      "could not initialize downstream on %s:%s. Aborting",
                      ctx->listen, ctx->tcp_port);
        return -1;
    }

    flb_input_downstream_set(ctx->downstream, ctx->ins);
    flb_net_socket_nonblocking(ctx->downstream->server_fd);

    /* Connections are accepted and served from event coroutines */
    flb_stream_enable_async_mode(&ctx->downstream->base);

    if (use_collector == FLB_TRUE) {
        ret = flb_input_set_collector_socket(ctx->ins,
                                             in_fw_collect,
                                             ctx->downstream->server_fd,
                                             config);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "could not set server socket collector");
            return -1;
        }

        ctx->coll_fd = ret;
    }
    else {
        ctx->event_loop = event_loop;
        MK_EVENT_NEW(&ctx->listener_event);
        ctx->listener_event.type = FLB_ENGINE_EV_CUSTOM;
        ctx->listener_event.data = ctx;
        ctx->listener_event.handler = in_fw_worker_listener_event;

        ret = mk_event_add(event_loop,
                           ctx->downstream->server_fd,
                           FLB_ENGINE_EV_CUSTOM,
                           MK_EVENT_READ,
                           &ctx->listener_event);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "could not register forward worker listener");
            return -1;
        }

        ctx->listener_registered = FLB_TRUE;
    }

    return 0;
}

static int in_fw_worker_init(struct flb_downstream_worker *worker,
                             void *parent,
                             void **worker_context)
{
    int ret;
    struct flb_in_fw_config *ctx;
    struct flb_in_fw_config *parent_ctx;

    parent_ctx = parent;

    ctx = fw_config_init(parent_ctx->ins);
    if (ctx == NULL) {
        return -1;
    }

    *worker_context = ctx;

    ctx->state = FW_INSTANCE_STATE_RUNNING;
    ctx->coll_fd = -1;
    ctx->ins = parent_ctx->ins;
    ctx->workers = parent_ctx->workers;
    ctx->worker_id = flb_downstream_worker_id_get(worker);
    ctx->use_ingress_queue = FLB_TRUE;
    ctx->is_paused = FLB_FALSE;
    ctx->net_setup = parent_ctx->ins->net_setup;
    ctx->net_setup.share_port = FLB_TRUE;
    mk_list_init(&ctx->connections);
    mk_list_init(&ctx->users);

    ret = setup_users(ctx, parent_ctx->ins);
    if (ret == -1) {
        return -1;
    }

    ret = in_fw_start_tcp_listener(ctx,
                                   parent_ctx->ins->config,
                                   &ctx->net_setup,
                                   flb_downstream_worker_event_loop_get(worker),
                                   FLB_FALSE);
    if (ret == 0) {
        flb_downstream_thread_safe(ctx->downstream);
        ret = flb_downstream_worker_listener_fd_set(
                  worker, ctx->downstream->server_fd);
    }

    return ret;
}

static void in_fw_worker_exit(struct flb_downstream_worker *worker,
                              void *worker_context)
{
    struct flb_in_fw_config *ctx;

    (void) worker;

    ctx = worker_context;

    delete_users(ctx);
    fw_conn_del_all(ctx);
    fw_config_destroy(ctx);
}

static void in_fw_worker_maintenance(struct flb_downstream_worker *worker,
                                     void *worker_context)
{
    struct flb_in_fw_config *ctx;

    (void) worker;

    ctx = worker_context;

    if (ctx->downstream != NULL) {
        flb_downstream_conn_timeouts_stream(ctx->downstream);
        flb_downstream_conn_pending_destroy(ctx->downstream);
    }
}

static int in_fw_workers_start(struct flb_in_fw_config *ctx)
{
    struct flb_downstream_worker_options options;

    memset(&options, 0, sizeof(struct flb_downstream_worker_options));
    options.workers = ctx->workers;
    options.parent = ctx;
    options.cb_init = in_fw_worker_init;
    options.cb_exit = in_fw_worker_exit;
    options.cb_maintenance = in_fw_worker_maintenance;

    return flb_downstream_worker_runtime_start(&ctx->runtime, &options);
}

static void in_fw_workers_stop(struct flb_in_fw_config *ctx)
{
    flb_downstream_worker_runtime_stop(ctx->runtime);
    ctx->runtime = NULL;
}

static void in_fw_worker_pause(struct flb_downstream_worker *worker,
                               void *worker_context,
                               void *data)
{
    struct flb_in_fw_config *ctx;

    (void) worker;
    (void) data;

    ctx = worker_context;

    if (ctx->downstream != NULL) {
        flb_downstream_pause(ctx->downstream);
        ctx->is_paused = FLB_TRUE;
        ctx->state = FW_INSTANCE_STATE_PAUSED;
        fw_conn_del_all(ctx);
    }
}

static void in_fw_worker_resume(struct flb_downstream_worker *worker,
                                void *worker_context,
                                void *data)
{
    struct flb_in_fw_config *ctx;

    (void) worker;
    (void) data;

    ctx = worker_context;

    if (ctx->downstream != NULL) {
        flb_downstream_resume(ctx->downstream);
        ctx->is_paused = FLB_FALSE;
        ctx->state = FW_INSTANCE_STATE_RUNNING;
    }
}

/* Initialize plugin */
static int in_fw_init(struct flb_input_instance *ins,
                      struct flb_config *config, void *data)
{
    int                      ret;
    struct flb_in_fw_config *ctx;

    (void) data;

    /* Allocate space for the configuration */
    ctx = fw_config_init(ins);
    if (!ctx) {
        return -1;
    }

    ctx->state = FW_INSTANCE_STATE_RUNNING;
    ctx->coll_fd = -1;
    ctx->ins = ins;
    mk_list_init(&ctx->connections);
    mk_list_init(&ctx->users);

    /* Set the context */
    flb_input_set_context(ins, ctx);

    /* Set plugin ingestion to active */
    ctx->is_paused = FLB_FALSE;

    if (ctx->workers <= 0) {
        ctx->workers = 1;
    }

    /* Unix Socket mode */
    if (ctx->unix_path) {
        if (ctx->workers > 1) {
            flb_plg_error(ctx->ins, "workers is not supported with unix_path");
            fw_config_destroy(ctx);
            return -1;
        }

#ifndef FLB_HAVE_UNIX_SOCKET
        flb_plg_error(ctx->ins, "unix address is not supported %s:%s. Aborting",
                      ctx->listen, ctx->tcp_port);
        fw_config_destroy(ctx);
        return -1;
#else
        ret = fw_unix_create(ctx);
        if (ret != 0) {
            flb_plg_error(ctx->ins, "could not listen on unix://%s",
                          ctx->unix_path);
            fw_config_destroy(ctx);
            return -1;
        }
        flb_plg_info(ctx->ins, "listening on unix://%s", ctx->unix_path);
#endif
    }
    else {
        /* TCP listener startup happens after security.users validation. */
    }

    /* Load users */
    ret = setup_users(ctx, ins);
    if (ret == -1) {
        fw_config_destroy(ctx);
        return -1;
    }

    /* Users-only configuration must be rejected unless a (possibly empty) shared key is enabled. */
    if (mk_list_size(&ctx->users) > 0 &&
        ctx->shared_key == NULL &&
        ctx->empty_shared_key == FLB_FALSE) {
        flb_plg_error(ctx->ins, "security.users is set but no shared_key or empty_shared_key");
        delete_users(ctx);
        fw_config_destroy(ctx);
        return -1;
    }

    ret = pthread_mutex_init(&ctx->conn_mutex, NULL);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "could not initialize connection mutex");
        delete_users(ctx);
        fw_config_destroy(ctx);
        return -1;
    }
    ctx->conn_mutex_initialized = FLB_TRUE;

    if (ctx->unix_path) {
        flb_input_downstream_set(ctx->downstream, ctx->ins);
        flb_net_socket_nonblocking(ctx->downstream->server_fd);

        /* Connections are accepted and served from event coroutines */
        flb_stream_enable_async_mode(&ctx->downstream->base);

        ret = flb_input_set_collector_socket(ins,
                                             in_fw_collect,
                                             ctx->downstream->server_fd,
                                             config);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "could not set server socket collector");
            delete_users(ctx);
            fw_config_destroy(ctx);
            return -1;
        }

        ctx->coll_fd = ret;
    }
    else {
        if (ctx->workers > 1) {
            ret = flb_input_ingress_enable(ins);
            if (ret != 0) {
                delete_users(ctx);
                fw_config_destroy(ctx);
                return -1;
            }

            ret = in_fw_workers_start(ctx);
            if (ret != 0) {
                flb_plg_error(ctx->ins,
                              "could not start forward listener workers on %s:%s. Aborting",
                              ctx->listen, ctx->tcp_port);
                delete_users(ctx);
                fw_config_destroy(ctx);
                return -1;
            }
        }
        else {
            ret = in_fw_start_tcp_listener(ctx, config, &ins->net_setup, NULL, FLB_TRUE);
            if (ret != 0) {
                delete_users(ctx);
                fw_config_destroy(ctx);
                return -1;
            }
        }

        flb_plg_info(ctx->ins,
                     "listening on %s:%s with %i worker%s",
                     ctx->listen, ctx->tcp_port, ctx->workers,
                     ctx->workers == 1 ? "" : "s");
    }

    return 0;
}

static void in_fw_pause(void *data, struct flb_config *config)
{
    int ret;
    struct flb_in_fw_config *ctx = data;

    if (config->is_running == FLB_TRUE) {
        /*
         * This is the case when we are not in a shutdown phase, but
         * backpressure built up, and the plugin needs to
         * pause the ingestion. The plugin should close all the connections
         * and wait for the ingestion to resume.
         */
        if (ctx->runtime != NULL) {
            /*
             * Publish the request before blocking on the workers: a worker
             * waiting for space in the ingress queue (drained by this
             * thread) would otherwise never get back to its event loop to
             * acknowledge the pause.
             */
            cfl_atomic_store(&ctx->pause_requested, FLB_TRUE);

            ret = flb_downstream_worker_runtime_foreach(ctx->runtime,
                                                        in_fw_worker_pause,
                                                        NULL);
            if (ret != 0) {
                flb_plg_error(ctx->ins, "could not pause all downstream workers");
            }
        }
        else {
            flb_input_collector_pause(ctx->coll_fd, ctx->ins);
        }

        ret = pthread_mutex_lock(&ctx->conn_mutex);
        if (ret != 0) {
            flb_plg_error(ctx->ins, "cannot lock collector mutex");
            return;
        }

        ctx->state = FW_INSTANCE_STATE_PAUSED;
        ctx->is_paused = FLB_TRUE;
        fw_conn_del_all(ctx);
        ret = pthread_mutex_unlock(&ctx->conn_mutex);
        if (ret != 0) {
            flb_plg_error(ctx->ins, "cannot unlock collector mutex");
            return;
        }
    }

    /*
     * If the plugin is paused AND the ingestion not longer active,
     * it means we are in a shutdown phase. This plugin can safetly
     * close the socket server collector.
     *
     * This socket stop is a workaround since the server API will be
     * refactored shortly.
     */
    if (config->is_ingestion_active == FLB_FALSE) {
        fw_conn_del_all(ctx);
    }

    ctx->state = FW_INSTANCE_STATE_PAUSED;
}

static void in_fw_resume(void *data, struct flb_config *config) {
    int ret;
    struct flb_in_fw_config *ctx = data;

    if (config->is_running == FLB_TRUE) {
        if (ctx->runtime != NULL) {
            /*
             * Workers are resumed one at a time: clear the request first so
             * the ones already resumed do not observe a stale pause.
             */
            cfl_atomic_store(&ctx->pause_requested, FLB_FALSE);

            ret = flb_downstream_worker_runtime_foreach(ctx->runtime,
                                                        in_fw_worker_resume,
                                                        NULL);
            if (ret != 0) {
                flb_plg_error(ctx->ins, "could not resume all downstream workers");
            }
        }
        else {
            flb_input_collector_resume(ctx->coll_fd, ctx->ins);
        }

        ret = pthread_mutex_lock(&ctx->conn_mutex);
        if (ret != 0) {
            flb_plg_error(ctx->ins, "cannot lock collector mutex");
            return;
        }

        ctx->is_paused = FLB_FALSE;
        ret = pthread_mutex_unlock(&ctx->conn_mutex);
        if (ret != 0) {
            flb_plg_error(ctx->ins, "cannot unlock collector mutex");
            return;
        }

        ctx->state = FW_INSTANCE_STATE_RUNNING;
    }
}


static int in_fw_exit(void *data, struct flb_config *config)
{
    (void) *config;
    struct flb_in_fw_config *ctx = data;

    if (!ctx) {
        return 0;
    }

    delete_users(ctx);
    in_fw_workers_stop(ctx);
    fw_conn_del_all(ctx);
    fw_config_destroy(ctx);
    return 0;
}

/* Configuration properties map */
static struct flb_config_map config_map[] = {
   {
    FLB_CONFIG_MAP_STR, "tag_prefix", NULL,
    0, FLB_TRUE, offsetof(struct flb_in_fw_config, tag_prefix),
    "Prefix incoming tag with the defined value."
   },
   {
    FLB_CONFIG_MAP_STR, "shared_key", NULL,
    FLB_CONFIG_MAP_SENSITIVE, FLB_TRUE, offsetof(struct flb_in_fw_config, shared_key),
    "Shared key for secure forward authentication."
   },
   {
    FLB_CONFIG_MAP_STR, "self_hostname", NULL,
    0, FLB_FALSE, 0,
    "Hostname used in the handshake process for secure forward authentication."
   },
   {
    FLB_CONFIG_MAP_STR, "security.users", NULL,
    FLB_CONFIG_MAP_MULT | FLB_CONFIG_MAP_SENSITIVE, FLB_FALSE, 0,
    "Specify username and password pairs."
   },
   {
    FLB_CONFIG_MAP_STR, "unix_path", NULL,
    0, FLB_TRUE, offsetof(struct flb_in_fw_config, unix_path),
    "The path to unix socket to receive a Forward message."
   },
   {
    FLB_CONFIG_MAP_STR, "unix_perm", (char *)NULL,
    0, FLB_TRUE, offsetof(struct flb_in_fw_config, unix_perm_str),
    "Set the permissions for the UNIX socket."
   },
   {
    FLB_CONFIG_MAP_SIZE, "buffer_chunk_size", FLB_IN_FW_CHUNK_SIZE,
    0, FLB_TRUE, offsetof(struct flb_in_fw_config, buffer_chunk_size),
    "The buffer memory size used to receive a Forward message."
   },
   {
    FLB_CONFIG_MAP_SIZE, "buffer_max_size", FLB_IN_FW_CHUNK_MAX_SIZE,
    0, FLB_TRUE, offsetof(struct flb_in_fw_config, buffer_max_size),
    "The maximum buffer memory size used to receive a Forward message."
   },
   {
    FLB_CONFIG_MAP_SIZE, "msgpack_memory_limit", "0",
    0, FLB_TRUE, offsetof(struct flb_in_fw_config, msgpack_memory_limit),
    "Maximum decoded MessagePack zone memory. Zero uses the greater of 65536 "
    "bytes and 16 times buffer_max_size; an explicit size overrides this budget. "
    "Includes the outer frame and cumulative PackedForward log entry zones, "
    "including retained group records and zone overhead."
   },
   {
    FLB_CONFIG_MAP_SIZE, "signal_object_memory_limit", "100M",
    0, FLB_TRUE, offsetof(struct flb_in_fw_config, signal_object_memory_limit),
    "Maximum estimated decoded object memory for a PackedForward metrics or traces "
    "payload. Each MessagePack root, array element, and map entry is charged "
    "1024 bytes. This is independent of msgpack_memory_limit and is not an "
    "exact heap limit."
   },
   {
    FLB_CONFIG_MAP_BOOL, "empty_shared_key", "false",
    0, FLB_TRUE, offsetof(struct flb_in_fw_config, empty_shared_key),
    "Enable an empty string as the shared key for authentication."
   },
   {
    FLB_CONFIG_MAP_INT, "workers", "1",
    0, FLB_TRUE, offsetof(struct flb_in_fw_config, workers),
    "Set the number of Forward listener workers"
   },
   {0}
};

/* Plugin reference */
struct flb_input_plugin in_forward_plugin = {
    .name         = "forward",
    .description  = "Fluentd in-forward",
    .cb_init      = in_fw_init,
    .cb_pre_run   = NULL,
    .cb_collect   = in_fw_collect,
    .cb_flush_buf = NULL,
    .cb_pause     = in_fw_pause,
    .cb_resume    = in_fw_resume,
    .cb_exit      = in_fw_exit,
    .config_map   = config_map,
    .flags        = FLB_INPUT_NET_SERVER | FLB_IO_OPT_TLS
};
