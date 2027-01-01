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

#include <fluent-bit/flb_input_plugin.h>
#include <fluent-bit/flb_network.h>
#include <msgpack.h>

#include <sys/stat.h>
#include <sys/un.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>

#ifdef FLB_SYSTEM_LINUX
#include <sys/syscall.h>
#include <linux/fs.h>
#endif

#include "unix_socket.h"
#include "unix_socket_conn.h"
#include "unix_socket_config.h"

/*
 * For a server event, the collection event means a new client have arrived, we
 * accept the connection and create a new UNIX SOCKET instance which will wait for
 * JSON map messages.
 */
static int in_unix_socket_collect(struct flb_input_instance *in,
                                  struct flb_config *config, void *in_context)
{
    struct flb_connection            *connection;
    struct unix_socket_conn          *conn;
    struct flb_in_unix_socket_config *ctx;

    ctx = in_context;

    connection = flb_downstream_conn_get(ctx->downstream);

    if (connection == NULL) {
        flb_plg_error(ctx->ins, "could not accept new connection");

        return -1;
    }

    if (ctx->dgram_mode_flag) {
        return unix_socket_conn_event(connection);
    }
    else {
        flb_plg_trace(ctx->ins, "new UNIX SOCKET connection arrived FD=%i", connection->fd);

        conn = unix_socket_conn_add(connection, ctx);

        if (conn == NULL) {
            flb_plg_error(ctx->ins, "could not accept new connection");

            flb_downstream_conn_release(connection);

            return -1;
        }
    }

    return 0;
}

static int remove_existing_socket_file(char *socket_path, int stream_mode)
{
    struct stat file_data;
    int         result;
    int         fd;
    int         saved_errno;
    struct stat current;
    struct sockaddr_un address;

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

    fd = socket(AF_UNIX, stream_mode ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (fd == -1) {
        return -3;
    }
    if (flb_net_socket_nonblocking(fd) == -1) {
        close(fd);
        return -3;
    }
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    strcpy(address.sun_path, socket_path);
    result = connect(fd, (struct sockaddr *) &address,
                     offsetof(struct sockaddr_un, sun_path) + strlen(socket_path) + 1);
    saved_errno = errno;
    close(fd);
    /* Only a refused connection establishes that the old socket is stale. */
    if (result == 0 || saved_errno != ECONNREFUSED) {
        errno = EADDRINUSE;
        return -3;
    }
    if (lstat(socket_path, &current) == -1 ||
        current.st_dev != file_data.st_dev || current.st_ino != file_data.st_ino) {
        errno = EADDRINUSE;
        return -3;
    }
    result = unlink(socket_path);

    if (result != 0) {
        return -3;
    }

    return 0;
}

/* Never replace a path created after the initial occupied-path check. */
static int publish_socket(int staging_fd, const char *listen_path)
{
#if defined(FLB_SYSTEM_LINUX) && defined(SYS_renameat2) && defined(RENAME_NOREPLACE)
    /* Use the syscall directly to support libc versions without renameat2(). */
    return syscall(SYS_renameat2, staging_fd, "s", AT_FDCWD, listen_path, RENAME_NOREPLACE);
#elif defined(FLB_SYSTEM_MACOS) && defined(RENAME_EXCL)
    return renameatx_np(staging_fd, "s", AT_FDCWD, listen_path, RENAME_EXCL);
#else
    errno = ENOTSUP;
    return -1;
#endif
}

/* Initialize plugin */
static int in_unix_socket_init(struct flb_input_instance *in,
                      struct flb_config *config, void *data)
{
    struct flb_connection            *connection;
    int                               mode;
    struct flb_in_unix_socket_config *ctx;
    int                               ret;
    struct flb_tls                   *tls;
    char staging_dir[sizeof(((struct sockaddr_un *) 0)->sun_path) + sizeof(".fb-XXXXXX/s")];
    char staging_path[sizeof(((struct sockaddr_un *) 0)->sun_path) + sizeof(".fb-XXXXXX/s")];
    const char                       *separator;
    size_t                            parent_length;
    const char                       *bind_path;
    int                               staging_fd;
    struct stat                       staging_stat;

    (void) data;

    ctx = unix_socket_config_init(in);

    if (ctx == NULL) {
        return -1;
    }

    ctx->collector_id = -1;
    ctx->ins = in;

    mk_list_init(&ctx->connections);

#if !(defined(FLB_SYSTEM_LINUX) && defined(SYS_renameat2) && defined(RENAME_NOREPLACE)) && \
    !(defined(FLB_SYSTEM_MACOS) && defined(RENAME_EXCL))
    if (ctx->socket_permissions != NULL) {
        flb_plg_error(in, "socket_permissions requires exclusive rename support on this platform");
        unix_socket_config_destroy(ctx);
        return -1;
    }
#endif

    /* Set the context */
    flb_input_set_context(in, ctx);

    if (strlen(ctx->listen) >= sizeof(((struct sockaddr_un *) 0)->sun_path)) {
        flb_plg_error(ctx->ins, "configured unix socket path is too long: '%s'", ctx->listen);
        unix_socket_config_destroy(ctx);
        return -1;
    }

    mode = FLB_TRANSPORT_UNIX_STREAM;

    if (ctx->socket_mode != NULL &&
        strcasecmp(ctx->socket_mode, "DGRAM") == 0) {
        mode = FLB_TRANSPORT_UNIX_DGRAM;
        ctx->dgram_mode_flag = FLB_TRUE;
        tls = NULL;
    }
    else {
        tls = in->tls;
    }

    /* A socket descriptor's mode is not the mode of its filesystem entry. */
    bind_path = ctx->listen;
    staging_fd = -1;
    if (ctx->socket_permissions != NULL) {
        separator = strrchr(ctx->listen, '/');
        parent_length = separator == NULL ? 0 : separator - ctx->listen + 1;
        ret = snprintf(staging_dir, sizeof(staging_dir), "%.*s.fb-XXXXXX",
                       (int) parent_length, ctx->listen);
        if (ret < 0) {
            flb_plg_error(ctx->ins, "could not format staging directory for unix socket '%s'",
                          ctx->listen);
            unix_socket_config_destroy(ctx);
            return -1;
        }
        if ((size_t) ret >= sizeof(staging_dir)) {
            flb_plg_error(ctx->ins, "staging directory path is too long for unix socket '%s'",
                          ctx->listen);
            unix_socket_config_destroy(ctx);
            return -1;
        }
        if (mkdtemp(staging_dir) == NULL) {
            flb_errno();
            flb_plg_error(ctx->ins, "could not create staging directory '%s' for unix socket '%s'",
                          staging_dir, ctx->listen);
            unix_socket_config_destroy(ctx);
            return -1;
        }
        staging_fd = open(staging_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        if (staging_fd < 0) {
            flb_errno();
            flb_plg_error(ctx->ins, "could not open staging directory '%s' for unix socket '%s'",
                          staging_dir, ctx->listen);
            goto staging_setup_error;
        }
        if (fstat(staging_fd, &staging_stat) != 0) {
            flb_errno();
            flb_plg_error(ctx->ins, "could not stat staging directory '%s' for unix socket '%s'",
                          staging_dir, ctx->listen);
            goto staging_setup_error;
        }
        if (staging_stat.st_uid != geteuid()) {
            flb_plg_error(ctx->ins, "staging directory '%s' has the wrong owner for unix socket '%s'",
                          staging_dir, ctx->listen);
            goto staging_setup_error;
        }
        if (fchmod(staging_fd, 0700) != 0 || fstat(staging_fd, &staging_stat) != 0) {
            flb_errno();
            flb_plg_error(ctx->ins, "could not normalize staging directory '%s'", staging_dir);
            goto staging_setup_error;
        }
        if ((staging_stat.st_mode & 0777) != 0700) {
            flb_plg_error(ctx->ins, "staging directory '%s' has unsafe mode for unix socket '%s'",
                          staging_dir, ctx->listen);
            goto staging_setup_error;
        }
        ret = snprintf(staging_path, sizeof(staging_path), "%s/s", staging_dir);
        if (ret < 0) {
            flb_plg_error(ctx->ins, "could not format staging socket path in '%s' for '%s'",
                          staging_dir, ctx->listen);
            goto staging_setup_error;
        }
        if ((size_t) ret >= sizeof(staging_path)) {
            flb_plg_error(ctx->ins, "staging socket path in '%s' is too long for '%s'",
                          staging_dir, ctx->listen);
            goto staging_setup_error;
        }
        bind_path = staging_path;
    }

    ret = remove_existing_socket_file(ctx->listen, mode == FLB_TRANSPORT_UNIX_STREAM);

    if (ret != 0) {
        if (ret == -2) {
            flb_plg_error(ctx->ins,
                          "%s exists and it is not a unix socket. Aborting",
                          ctx->listen);
        }
        else {
            flb_plg_error(ctx->ins,
                          "could not remove existing unix socket %s. Aborting",
                          ctx->listen);
        }

        if (staging_fd >= 0) {
            close(staging_fd);
            rmdir(staging_dir);
        }
        unix_socket_config_destroy(ctx);

        return -1;
    }

    ctx->downstream = flb_downstream_create(mode,
                                            in->flags,
                                            bind_path,
                                            0,
                                            tls,
                                            config,
                                            &in->net_setup);

    if (ctx->downstream == NULL) {
        if (ctx->socket_permissions != NULL) {
            unlinkat(staging_fd, "s", 0);
            close(staging_fd);
            rmdir(staging_dir);
        }
        flb_plg_error(ctx->ins,
                      "could not initialize downstream on unix://%s. Aborting",
                      ctx->listen);

        unix_socket_config_destroy(ctx);

        return -1;
    }

    if (lstat(bind_path, &ctx->socket_stat) == -1) {
        flb_errno();
        if (staging_fd >= 0) {
            unlinkat(staging_fd, "s", 0);
            close(staging_fd);
            rmdir(staging_dir);
        }
        unix_socket_config_destroy(ctx);
        return -1;
    }

    flb_input_downstream_set(ctx->downstream, ctx->ins);

    if (ctx->socket_permissions != NULL) {
        ret = fchmodat(staging_fd, "s", ctx->socket_acl, 0);
        if (ret != 0) {
            flb_errno();
            flb_plg_error(ctx->ins, "cannot set permission on '%s' to %04o",
                          ctx->listen, ctx->socket_acl);
        }
        else {
            ret = publish_socket(staging_fd, ctx->listen);
            if (ret != 0) {
                flb_errno();
                flb_plg_error(ctx->ins, "cannot publish unix socket '%s' without replacing an existing path",
                              ctx->listen);
            }
        }

        if (ret != 0) {
            unlinkat(staging_fd, "s", 0);
            close(staging_fd);
            rmdir(staging_dir);
            unix_socket_config_destroy(ctx);

            return -1;
        }
        close(staging_fd);
        rmdir(staging_dir);
    }

    ctx->socket_published = FLB_TRUE;

    if (ctx->dgram_mode_flag) {
        connection = flb_downstream_conn_get(ctx->downstream);

        if (connection == NULL) {
            flb_plg_error(ctx->ins, "could not get DGRAM server dummy "
                                    "connection");

            unix_socket_config_destroy(ctx);

            return -1;
        }

        ctx->dummy_conn = unix_socket_conn_add(connection, ctx);

        if (ctx->dummy_conn == NULL) {
            flb_plg_error(ctx->ins, "could not track DGRAM server dummy "
                                    "connection");

            unix_socket_config_destroy(ctx);

            return -1;
        }
    }

    /* Collect upon data available on the standard input */
    ret = flb_input_set_collector_socket(in,
                                         in_unix_socket_collect,
                                         ctx->downstream->server_fd,
                                         config);
    if (ret == -1) {
        flb_plg_error(ctx->ins,
                      "Could not set collector for IN_UNIX_SOCKET "
                      "input plugin");

        unix_socket_config_destroy(ctx);

        return -1;
    }

    ctx->collector_id = ret;
    ctx->collector_event = flb_input_collector_get_event(ret, in);

    if (ret == -1) {
        flb_plg_error(ctx->ins, "Could not get collector event");

        unix_socket_config_destroy(ctx);

        return -1;
    }

    return 0;

staging_setup_error:
    if (staging_fd >= 0) {
        close(staging_fd);
    }
    rmdir(staging_dir);
    unix_socket_config_destroy(ctx);
    return -1;
}

static int in_unix_socket_exit(void *data, struct flb_config *config)
{
    struct mk_list                   *head;
    struct unix_socket_conn          *conn;
    struct flb_in_unix_socket_config *ctx;
    struct mk_list                   *tmp;

    (void) *config;

    ctx = data;

    mk_list_foreach_safe(head, tmp, &ctx->connections) {
        conn = mk_list_entry(head, struct unix_socket_conn, _head);

        unix_socket_conn_del(conn);
    }

    unix_socket_config_destroy(ctx);

    return 0;
}

static struct flb_config_map config_map[] = {
    {
     FLB_CONFIG_MAP_STR, "socket_mode", (char *)NULL,
     0, FLB_TRUE, offsetof(struct flb_in_unix_socket_config, socket_mode),
     "Unix socket mode : STREAM or DGRAM"
    },
    {
     FLB_CONFIG_MAP_STR, "socket_path", (char *)NULL,
     0, FLB_TRUE, offsetof(struct flb_in_unix_socket_config, listen),
     "Unix socket path"
    },
    {
     FLB_CONFIG_MAP_STR, "socket_permissions", (char *)NULL,
     0, FLB_TRUE, offsetof(struct flb_in_unix_socket_config, socket_permissions),
     "Set the permissions for the UNIX socket"
    },
    {
     FLB_CONFIG_MAP_STR, "format", (char *)NULL,
     0, FLB_TRUE, offsetof(struct flb_in_unix_socket_config, format_name),
     "Set the format: json or none"
    },
    {
     FLB_CONFIG_MAP_STR, "separator", (char *)NULL,
     0, FLB_TRUE, offsetof(struct flb_in_unix_socket_config, raw_separator),
     "Set separator"
    },
    {
      FLB_CONFIG_MAP_STR, "chunk_size", (char *)NULL,
      0, FLB_TRUE, offsetof(struct flb_in_unix_socket_config, chunk_size_str),
      "Set the chunk size"
    },
    {
      FLB_CONFIG_MAP_STR, "buffer_size", (char *)NULL,
      0, FLB_TRUE, offsetof(struct flb_in_unix_socket_config, buffer_size_str),
      "Set the buffer size"
    },
    /* EOF */
    {0}
};

/* Plugin reference */
/*
 * Stop reading while ingestion is paused, so a hot reload can drain. Stream
 * connections are only removed from the event loop: a pause can come from a
 * chunk append inside their read callback, so they can't be released here.
 */
static void in_unix_socket_pause(void *data, struct flb_config *config)
{
    struct mk_list                   *head;
    struct unix_socket_conn          *conn;
    struct flb_in_unix_socket_config *ctx = data;

    (void) config;

    flb_input_collector_pause(ctx->collector_id, ctx->ins);

    if (ctx->dgram_mode_flag || ctx->paused) {
        return;
    }

    mk_list_foreach(head, &ctx->connections) {
        conn = mk_list_entry(head, struct unix_socket_conn, _head);
        mk_event_del(flb_engine_evl_get(), &conn->connection->event);
        /* Not reading is not idleness: keep the downstream from expiring it */
        flb_connection_unset_io_timeout(conn->connection);
    }

    ctx->paused = FLB_TRUE;
}

static void in_unix_socket_resume(void *data, struct flb_config *config)
{
    struct mk_list                   *head;
    struct mk_list                   *tmp;
    struct unix_socket_conn          *conn;
    struct flb_in_unix_socket_config *ctx = data;

    (void) config;

    if (ctx->paused) {
        mk_list_foreach_safe(head, tmp, &ctx->connections) {
            conn = mk_list_entry(head, struct unix_socket_conn, _head);
            if (mk_event_add(flb_engine_evl_get(), conn->connection->fd,
                             FLB_ENGINE_EV_CUSTOM, MK_EVENT_READ,
                             &conn->connection->event) == -1) {
                /* Close it so the client can reconnect */
                flb_plg_error(ctx->ins, "could not resume connection FD=%i",
                              conn->connection->fd);
                unix_socket_conn_del(conn);
                continue;
            }
            flb_connection_reset_io_timeout(conn->connection);
        }

        ctx->paused = FLB_FALSE;
    }

    flb_input_collector_resume(ctx->collector_id, ctx->ins);
}

struct flb_input_plugin in_unix_socket_plugin = {
    .name         = "unix_socket",
    .description  = "UNIX_SOCKET",
    .cb_init      = in_unix_socket_init,
    .cb_pre_run   = NULL,
    .cb_collect   = in_unix_socket_collect,
    .cb_flush_buf = NULL,
    .cb_exit      = in_unix_socket_exit,
    .cb_pause     = in_unix_socket_pause,
    .cb_resume    = in_unix_socket_resume,
    .config_map   = config_map,
    .flags        = FLB_INPUT_NET_SERVER | FLB_IO_OPT_TLS
};
