/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2015-2024 The Fluent Bit Authors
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

/*
 * A tiny Azure Blob Storage mock for the out_azure_blob runtime tests. It
 * listens on 127.0.0.1, records every request and lets the test decide the
 * answer, so the real flush and send path can be tested without Azure.
 */

#ifndef FLB_TESTS_OUT_AZURE_BLOB_MOCK_H
#define FLB_TESTS_OUT_AZURE_BLOB_MOCK_H

#include <pthread.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#define MOCK_MAX_REQUESTS 1024
#define MOCK_MAX_HEADER   8192

struct mock_request {
    char method[16];
    char path[512];
    char *headers;
    char *body;
    size_t body_len;
};

struct mock_response {
    int status;
    const char *body;
};

struct mock_server;

typedef struct mock_response (*mock_handler_fn)(struct mock_server *srv,
                                                const struct mock_request *req);

struct mock_server {
    int listen_fd;
    int port;
    int stop;                 /* protected by lock */
    int active;               /* running connection threads, protected by lock */
    pthread_t thread;
    pthread_mutex_t lock;
    mock_handler_fn handler;
    void *user_data;
    int count;
    struct mock_request requests[MOCK_MAX_REQUESTS];
};

static int mock_stopped(struct mock_server *srv)
{
    int stopped;

    pthread_mutex_lock(&srv->lock);
    stopped = srv->stop;
    pthread_mutex_unlock(&srv->lock);

    return stopped;
}

static const char *mock_status_text(int status)
{
    switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 202: return "Accepted";
    case 404: return "Not Found";
    case 409: return "Conflict";
    default: return "Error";
    }
}

/* read until the buffer holds the full header, returns header length or -1 */
static int mock_read_header(int fd, char *buf, size_t size, size_t *have)
{
    char *end;
    ssize_t n;

    *have = 0;
    while (*have < size - 1) {
        buf[*have] = '\0';
        end = strstr(buf, "\r\n\r\n");
        if (end) {
            return (int) (end - buf) + 4;
        }
        n = recv(fd, buf + *have, size - 1 - *have, 0);
        if (n <= 0) {
            return -1;
        }
        *have += (size_t) n;
    }

    return -1;
}

static void mock_record(struct mock_server *srv, const struct mock_request *req)
{
    pthread_mutex_lock(&srv->lock);
    if (srv->count < MOCK_MAX_REQUESTS) {
        srv->requests[srv->count] = *req;
        srv->count++;
    }
    else {
        free(req->headers);
        free(req->body);
    }
    pthread_mutex_unlock(&srv->lock);
}

static void mock_serve_connection(struct mock_server *srv, int fd)
{
    int hdr_len;
    size_t have;
    size_t content_length;
    size_t got;
    char *cl;
    char *p;
    char buf[MOCK_MAX_HEADER];
    char out[512];
    struct mock_request req;
    struct mock_response resp;
    ssize_t n;
    size_t body_len;

    while (!mock_stopped(srv)) {
        hdr_len = mock_read_header(fd, buf, sizeof(buf), &have);
        if (hdr_len < 0) {
            break;
        }

        memset(&req, 0, sizeof(req));
        if (sscanf(buf, "%15s %511s", req.method, req.path) != 2) {
            break;
        }

        content_length = 0;
        cl = strcasestr(buf, "\r\nContent-Length:");
        if (cl && cl < buf + hdr_len) {
            content_length = (size_t) strtoul(cl + 17, NULL, 10);
        }

        req.headers = strndup(buf, (size_t) hdr_len);
        req.body = calloc(1, content_length + 1);
        if (!req.body) {
            break;
        }
        req.body_len = content_length;

        /* bytes of the body that arrived together with the header */
        got = have - (size_t) hdr_len;
        if (got > content_length) {
            got = content_length;
        }
        memcpy(req.body, buf + hdr_len, got);
        while (got < content_length) {
            n = recv(fd, req.body + got, content_length - got, 0);
            if (n <= 0) {
                break;
            }
            got += (size_t) n;
        }

        /* the handler sees the request after it is recorded */
        mock_record(srv, &req);
        resp = srv->handler(srv, &req);

        body_len = resp.body ? strlen(resp.body) : 0;
        snprintf(out, sizeof(out),
                 "HTTP/1.1 %d %s\r\nContent-Length: %zu\r\n"
                 "Content-Type: application/xml\r\n\r\n",
                 resp.status, mock_status_text(resp.status), body_len);
        p = out;
        if (send(fd, p, strlen(p), 0) < 0) {
            break;
        }
        if (body_len > 0 && send(fd, resp.body, body_len, 0) < 0) {
            break;
        }
    }

    close(fd);
}

struct mock_conn {
    struct mock_server *srv;
    int fd;
};

static void *mock_conn_thread(void *data)
{
    struct mock_conn *conn = data;
    struct mock_server *srv = conn->srv;

    mock_serve_connection(srv, conn->fd);
    free(conn);

    pthread_mutex_lock(&srv->lock);
    srv->active--;
    pthread_mutex_unlock(&srv->lock);

    return NULL;
}

static void *mock_accept_thread(void *data)
{
    int fd;
    struct pollfd pfd;
    struct mock_conn *conn;
    pthread_t th;
    struct mock_server *srv = data;

    pfd.fd = srv->listen_fd;
    pfd.events = POLLIN;

    while (!mock_stopped(srv)) {
        if (poll(&pfd, 1, 100) <= 0) {
            continue;
        }
        fd = accept(srv->listen_fd, NULL, NULL);
        if (fd < 0) {
            continue;
        }
        conn = malloc(sizeof(*conn));
        if (!conn) {
            close(fd);
            continue;
        }
        conn->srv = srv;
        conn->fd = fd;
        pthread_mutex_lock(&srv->lock);
        srv->active++;
        pthread_mutex_unlock(&srv->lock);
        if (pthread_create(&th, NULL, mock_conn_thread, conn) != 0) {
            pthread_mutex_lock(&srv->lock);
            srv->active--;
            pthread_mutex_unlock(&srv->lock);
            close(fd);
            free(conn);
            continue;
        }
        pthread_detach(th);
    }

    return NULL;
}

static int mock_start(struct mock_server *srv, mock_handler_fn handler,
                      void *user_data)
{
    int opt = 1;
    socklen_t len;
    struct sockaddr_in addr;

    memset(srv, 0, sizeof(*srv));
    srv->handler = handler;
    srv->user_data = user_data;
    pthread_mutex_init(&srv->lock, NULL);

    srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (srv->listen_fd < 0) {
        return -1;
    }
    setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(srv->listen_fd, (struct sockaddr *) &addr, sizeof(addr)) != 0 ||
        listen(srv->listen_fd, 16) != 0) {
        close(srv->listen_fd);
        return -1;
    }

    len = sizeof(addr);
    getsockname(srv->listen_fd, (struct sockaddr *) &addr, &len);
    srv->port = ntohs(addr.sin_port);

    return pthread_create(&srv->thread, NULL, mock_accept_thread, srv);
}

static void mock_stop(struct mock_server *srv)
{
    int i;
    int active;

    pthread_mutex_lock(&srv->lock);
    srv->stop = 1;
    pthread_mutex_unlock(&srv->lock);
    pthread_join(srv->thread, NULL);
    close(srv->listen_fd);

    /* wait for the detached connection threads before freeing the state */
    do {
        pthread_mutex_lock(&srv->lock);
        active = srv->active;
        pthread_mutex_unlock(&srv->lock);
        if (active > 0) {
            usleep(10000);
        }
    } while (active > 0);

    for (i = 0; i < srv->count; i++) {
        free(srv->requests[i].headers);
        free(srv->requests[i].body);
    }
    pthread_mutex_destroy(&srv->lock);
}

/* number of recorded requests with this method whose path has this text */
static int mock_count(struct mock_server *srv, const char *method,
                      const char *path_part)
{
    int i;
    int n = 0;

    pthread_mutex_lock(&srv->lock);
    for (i = 0; i < srv->count; i++) {
        if (strcmp(srv->requests[i].method, method) == 0 &&
            strstr(srv->requests[i].path, path_part) != NULL) {
            n++;
        }
    }
    pthread_mutex_unlock(&srv->lock);

    return n;
}

#endif
