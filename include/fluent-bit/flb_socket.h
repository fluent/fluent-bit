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

#ifndef FLB_SOCKET_H
#define FLB_SOCKET_H

#include <fluent-bit/flb_compat.h>

#ifdef _WIN32
#include <event.h>

#define flb_sockfd_t         evutil_socket_t

#define flb_socket_close(fd) evutil_closesocket(fd)
#define flb_socket_error(fd) evutil_socket_geterror(fd)

#define FLB_EINPROGRESS(e)   ((e) == WSAEWOULDBLOCK)
#define FLB_SOCKET_ERRNO()   WSAGetLastError()
#define FLB_ERR_WOULDBLOCK(e) ((e) == WSAEWOULDBLOCK)

#define FLB_INVALID_SOCKET   ((flb_sockfd_t) -1)

/* A writable notification concerns the socket, not the thread's last error. */
static inline int flb_socket_pending_error(flb_sockfd_t fd)
{
    int error;
    int len = sizeof(error);

    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *) &error, &len) == SOCKET_ERROR) {
        return WSAGetLastError();
    }

    return error;
}
#else
#include <sys/types.h>
#include <sys/socket.h>

#define flb_sockfd_t         int

#define flb_socket_close(fd) close(fd)

#define FLB_EINPROGRESS(e)   ((e) == EINTR || (e) == EINPROGRESS)
#define FLB_SOCKET_ERRNO()   errno
#define FLB_ERR_WOULDBLOCK(e) ((e) == EAGAIN || (e) == EWOULDBLOCK)

#define FLB_INVALID_SOCKET   ((flb_sockfd_t) -1)

int flb_socket_error(int fd);
#define flb_socket_pending_error(fd) flb_socket_error(fd)

#endif

#define FLB_WOULDBLOCK() FLB_ERR_WOULDBLOCK(FLB_SOCKET_ERRNO())

/* Descriptor fields that do not own an open socket or channel. */
#define FLB_UNINITIALIZED_SOCKET FLB_INVALID_SOCKET

#endif
