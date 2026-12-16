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
#include <fluent-bit/flb_input_plugin.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_engine.h>
#include <fluent-bit/flb_network.h>
#include <fluent-bit/flb_downstream.h>

#include "fw.h"
#include "fw_prot.h"
#include "fw_conn.h"

static void fw_conn_drop(struct flb_connection *connection);

static int fw_conn_event_internal(struct flb_connection *connection)
{
    int ret;
    ssize_t bytes;
    size_t read_bytes;
    size_t available;
    size_t size;
    size_t target;
    char *tmp;
    struct fw_conn *conn;
    struct mk_event *event;
    struct flb_in_fw_config *ctx;

    conn = connection->user_data;

    /*
     * The wrapper may have already been released by the engine drop
     * notification (e.g. a queued/injected event that fires after an IO
     * timeout closed the connection). Nothing to do in that case.
     */
    if (conn == NULL) {
        return 0;
    }

    ctx = conn->ctx;

    event = &connection->event;

    if (event->mask & MK_EVENT_READ) {
        if (conn->handshake_status == FW_HANDSHAKE_PINGPONG) {
            flb_plg_trace(ctx->ins, "handshake status = %d", conn->handshake_status);

            ret = fw_prot_secure_forward_handshake(ctx->ins, conn);
            if (ret == -1) {
                flb_plg_trace(ctx->ins, "fd=%i closed connection", event->fd);
                fw_conn_del(conn);

                return -1;
            }

            conn->handshake_status = FW_HANDSHAKE_ESTABLISHED;
            return 0;
        }

        flb_plg_trace(ctx->ins, "handshake status = %d", conn->handshake_status);

        available = (conn->buf_size - conn->buf_len);
        if (available < 1) {
            if (conn->buf_size >= ctx->buffer_max_size) {
                flb_plg_warn(ctx->ins, "fd=%i incoming data exceed limit (%zu bytes)",
                             event->fd, (ctx->buffer_max_size));
                fw_conn_del(conn);
                return -1;
            }
            else if (conn->buf_size == 0) {
                /* Start small until the peer supplies a full buffer. */
                size = ctx->buffer_chunk_size < 4096 ? ctx->buffer_chunk_size : 4096;
                if (size > ctx->buffer_max_size) {
                    size = ctx->buffer_max_size;
                }
            }
            else if (ctx->buffer_chunk_size > ctx->buffer_max_size - conn->buf_size) {
                /* no space to add buffer_chunk_size */
                /* set maximum size */
                size = ctx->buffer_max_size;
            }
            else {
                size = conn->buf_size + ctx->buffer_chunk_size;
            }
            tmp = flb_realloc(conn->buf, size);
            if (!tmp) {
                flb_errno();
                fw_conn_del(conn);
                return -1;
            }
            flb_plg_trace(ctx->ins, "fd=%i buffer realloc %zu -> %zu",
                          event->fd, conn->buf_size, size);

            conn->buf = tmp;
            conn->buf_size = size;
            available = (conn->buf_size - conn->buf_len);
        }

        bytes = flb_io_net_read(connection,
                                (void *) &conn->buf[conn->buf_len],
                                available);

        if (bytes > 0) {
            read_bytes = (size_t) bytes;
            flb_plg_trace(ctx->ins, "read()=%zd pre_len=%zu now_len=%zu",
                          bytes, conn->buf_len, conn->buf_len + read_bytes);
            conn->buf_len += read_bytes;

            ret = fw_prot_process(ctx->ins, conn);
            if (ret == -1) {
                fw_conn_del(conn);
                return -1;
            }
            /*
             * Complete records may have drained the buffer even though the read
             * filled it. Grow active streams toward the configured chunk size.
             */
            target = ctx->buffer_chunk_size;
            if (target > ctx->buffer_max_size) {
                target = ctx->buffer_max_size;
            }
            if (read_bytes == available && conn->buf_size < target) {
                size = conn->buf_size;
                if (size > target - conn->buf_size) {
                    size = target - conn->buf_size;
                }
                tmp = flb_realloc(conn->buf, conn->buf_size + size);
                if (tmp != NULL) {
                    conn->buf = tmp;
                    conn->buf_size += size;
                }
            }
            return bytes;
        }
        else {
            flb_plg_trace(ctx->ins, "fd=%i closed connection", event->fd);
            fw_conn_del(conn);
            return -1;
        }
    }

    /*
     * The event coroutine invokes this callback in a loop, a callback that
     * neither reads nor releases the connection would spin forever.
     */
    flb_plg_trace(ctx->ins, "fd=%i hangup", event->fd);
    fw_conn_del(conn);
    return -1;
}

/* Callback invoked every time an event is triggered for a connection */
int fw_conn_event(void *data)
{
    struct flb_in_fw_config *ctx;
    struct fw_conn          *conn;
    int                      result;
    struct flb_connection   *connection;
    int                      state_backup;

    connection = (struct flb_connection *) data;

    conn = connection->user_data;

    /*
     * The wrapper may have already been released by the engine drop
     * notification (e.g. an injected event firing after an IO timeout).
     */
    if (conn == NULL) {
        return 0;
    }

    ctx = conn->ctx;

    state_backup = ctx->state;

    ctx->state = FW_INSTANCE_STATE_PROCESSING_PACKET;

    result = fw_conn_event_internal(connection);

    if (ctx->state == FW_INSTANCE_STATE_PROCESSING_PACKET) {
        ctx->state = state_backup;
    }
    else if (ctx->state == FW_INSTANCE_STATE_PAUSED) {
        fw_conn_del_all(ctx);
    }

    return result;
}

/*
 * Create a new Forward request instance. It runs from the downstream event
 * coroutine of the connection once it has been accepted: the downstream
 * registers the connection into the event loop and invokes fw_conn_event()
 * after this function succeeds.
 */
struct fw_conn *fw_conn_add(struct flb_connection *connection, struct flb_in_fw_config *ctx)
{
    struct fw_conn *conn;
    int             ret;
    struct flb_in_fw_helo *helo = NULL;

    conn = flb_calloc(1, sizeof(struct fw_conn));
    if (!conn) {
        flb_errno();

        return NULL;
    }

    conn->handshake_status = FW_HANDSHAKE_ESTABLISHED;
    /*
     * Always force the secure-forward handshake when:
     *  - a shared key is configured, or
     *  - empty_shared_key is enabled (empty string shared key), or
     *  - user authentication is configured (users > 0).
     *
     * This closes the gap where "users-only" previously skipped authentication entirely.
     */
    conn->handshake_status = FW_HANDSHAKE_ESTABLISHED; /* default */
    if (ctx->shared_key != NULL ||
        ctx->empty_shared_key == FLB_TRUE ||
        mk_list_size(&ctx->users) > 0) {
        conn->handshake_status = FW_HANDSHAKE_HELO;
        helo = flb_calloc(1, sizeof(struct flb_in_fw_helo));
        if (!helo) {
            flb_errno();
            flb_free(conn);
            return NULL;
        }

        ret = fw_prot_secure_forward_handshake_start(ctx->ins, connection, helo);
        if (ret != 0) {
            flb_free(helo);
            flb_free(conn);

            return NULL;
        }

        conn->handshake_status = FW_HANDSHAKE_PINGPONG;
    }

    conn->connection = connection;
    conn->helo       = helo;

    /* Connection info */
    conn->ctx     = ctx;
    conn->buf_len = 0;
    conn->rest    = 0;
    conn->status  = FW_NEW;

    conn->in       = ctx->ins;

    conn->compression_type = FLB_COMPRESSION_ALGORITHM_NONE;
    conn->d_ctx = NULL;

    /* Set data for the event-loop */
    connection->user_data = conn;

    mk_list_add(&conn->_head, &ctx->connections);

    /*
     * Install the drop notification callback only after all fallible setup
     * has succeeded. If an earlier allocation fails, conn
     * is freed and the caller releases the connection; installing the
     * callback before that point would make prepare_destroy_conn() invoke
     * fw_conn_drop() on the freed wrapper (use-after-free/double-free).
     */
    connection->drop_notification_callback = fw_conn_drop;

    return conn;
}

/*
 * Free the plugin-side connection wrapper. This does NOT release the
 * underlying downstream connection; the caller decides whether the engine
 * (drop notification) or the plugin (fw_conn_del) owns that release.
 */
static void fw_conn_release(struct fw_conn *conn)
{
    /* Release resources */
    mk_list_del(&conn->_head);

    /* Release decompression context if it exists */
    if (conn->d_ctx) {
        flb_decompression_context_destroy(conn->d_ctx);
    }

    if (conn->helo != NULL) {
        if (conn->helo->nonce != NULL) {
            flb_sds_destroy(conn->helo->nonce);
        }
        if (conn->helo->salt != NULL) {
            flb_sds_destroy(conn->helo->salt);
        }
        flb_free(conn->helo);
    }
    flb_mp_preflight_destroy(conn->preflight);
    flb_free(conn->buf);
    flb_free(conn);
}

/*
 * Invoked by the engine (via prepare_destroy_conn) when the underlying
 * connection is being destroyed out from under the plugin, e.g. on an IO
 * timeout. Detach and free the wrapper here so it is never left in
 * ctx->connections pointing at a freed connection, which would otherwise
 * cause a use-after-free on the next fw_conn_del_all (shutdown/pause).
 */
static void fw_conn_drop(struct flb_connection *connection)
{
    struct fw_conn *conn;

    if (connection == NULL) {
        return;
    }

    conn = connection->user_data;

    /* The engine owns the connection release from this point on */
    connection->drop_notification_callback = NULL;
    connection->user_data = NULL;

    if (conn != NULL) {
        flb_plg_trace(conn->ctx->ins, "drop connection fd=%i", connection->fd);
        conn->connection = NULL;
        fw_conn_release(conn);
    }
}

int fw_conn_del(struct fw_conn *conn)
{
    int ret;
    struct flb_connection *connection = conn->connection;

    /*
     * Downstream may need to wake a callback suspended in asynchronous I/O
     * before releasing it. Keep the wrapper alive until that callback
     * unwinds; the drop notification owns wrapper cleanup in both the
     * immediate and deferred paths.
     */
    if (connection != NULL) {
        ret = flb_downstream_conn_release(connection);
        if (ret == FLB_DOWNSTREAM_CONN_DEFERRED) {
            return 0;
        }

        return 0;
    }

    fw_conn_release(conn);

    return 0;
}

int fw_conn_del_all(struct flb_in_fw_config *ctx)
{
    struct mk_list *tmp;
    struct mk_list *head;
    struct fw_conn *conn;

    /*
     * On thread-safe downstreams, releasing a busy connection resumes its
     * coroutine inline and fw_conn_event() may call back into this function
     * while the outer walk is in progress. A nested walk would release the
     * entry saved by the outer iterator, so let the outer walk finish the job.
     */
    if (ctx->conn_del_all_active == FLB_TRUE) {
        return 0;
    }

    ctx->conn_del_all_active = FLB_TRUE;

    mk_list_foreach_safe(head, tmp, &ctx->connections) {
        conn = mk_list_entry(head, struct fw_conn, _head);
        fw_conn_del(conn);
    }

    ctx->conn_del_all_active = FLB_FALSE;

    return 0;
}
