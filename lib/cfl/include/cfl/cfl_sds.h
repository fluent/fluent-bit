/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  CFL
 *  ===
 *  Copyright (C) 2022 The CFL Authors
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

#ifndef CFL_SDS_H
#define CFL_SDS_H

/*
 * This interface is a minimized version of Fluent Bit SDS just for easily
 * string storage
 */

#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <stdint.h>
typedef char *cfl_sds_t;

struct cfl_arena;

#define CFL_SDS_HEADER_SIZE (sizeof(uint64_t) + sizeof(uint64_t))

#pragma pack(push, 1)
struct cfl_sds {
    uint64_t len;        /* used */
    uint64_t alloc;      /* excluding the header and null terminator */
    char buf[];
};
#pragma pack(pop)

#define CFL_SDS_HEADER(s)  ((struct cfl_sds *) (s - CFL_SDS_HEADER_SIZE))

size_t cfl_sds_alloc(cfl_sds_t s);

static inline void cfl_sds_len_set(cfl_sds_t s, size_t len)
{
    struct cfl_sds *head;

    if (s == NULL) {
        return;
    }

    head = CFL_SDS_HEADER(s);
    if (len > cfl_sds_alloc(s)) {
        return;
    }

    head->len = len;
    s[len] = '\0';
}

size_t cfl_sds_avail(cfl_sds_t s);
cfl_sds_t cfl_sds_increase(cfl_sds_t s, size_t len);
size_t cfl_sds_len(cfl_sds_t s);
cfl_sds_t cfl_sds_create_len(const char *str, int len);
cfl_sds_t cfl_sds_create_len_in(struct cfl_arena *arena,
                                const char *str, int len);
cfl_sds_t cfl_sds_create(const char *str);
void cfl_sds_destroy(cfl_sds_t s);
cfl_sds_t cfl_sds_cat(cfl_sds_t s, const char *str, int len);
cfl_sds_t cfl_sds_create_size(size_t size);
void cfl_sds_set_len(cfl_sds_t s, size_t len);
void cfl_sds_cat_safe(cfl_sds_t *buf, const char *str, int len);

/*
 * Append formatted text. The string can move when it grows, so no argument
 * may point into '*sds' itself; cfl_sds_cat() is the call that accepts a
 * source inside the string it appends to.
 */
cfl_sds_t cfl_sds_printf(cfl_sds_t *sds, const char *fmt, ...);

#endif
