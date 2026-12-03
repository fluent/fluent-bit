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

#ifndef CFL_ARRAY_H
#define CFL_ARRAY_H

#include <stdio.h>
#include <stddef.h>
#include <stdint.h>

#include <cfl/cfl_variant.h>

struct cfl_kvlist;
struct cfl_arena;

struct cfl_array {
    int                  resizable;
    struct cfl_variant **entries;
    size_t               slot_count;
    size_t               entry_count;
    struct cfl_variant  *owner;
    struct cfl_array    *parent_array;
    struct cfl_kvlist   *parent_kvlist;
    struct cfl_arena *arena;

    /*
     * Deepest chain of containers this one has held, itself included. It
     * bounds how deep a graph can get, and it does not go down when a nested
     * container is removed.
     */
    size_t               nesting;
};

struct cfl_array *cfl_array_create(size_t slot_count);
struct cfl_array *cfl_array_create_in(struct cfl_arena *arena,
                                      size_t slot_count);
struct cfl_array *cfl_array_create_like(struct cfl_array *parent,
                                        size_t slot_count);
void cfl_array_destroy(struct cfl_array *array);

static inline struct cfl_variant *cfl_array_fetch_by_index(struct cfl_array *array,
                                                           size_t position)
{
    if (array == NULL) {
        return NULL;
    }

    if (position >= array->entry_count) {
        return NULL;
    }

    return array->entries[position];
}

static inline size_t cfl_array_size(struct cfl_array *array)
{
    if (array == NULL) {
        return 0;
    }

    return array->entry_count;
}

/*
 * Append APIs take ownership of the value on success. A raw array or kvlist
 * must have one owning variant at a time. To move an existing kvpair value,
 * detach it with cfl_kvpair_take_value() before reinserting it. Do not leave
 * the same variant pointer attached to multiple live containers.
 */
int cfl_array_append(struct cfl_array *array, struct cfl_variant *value);
int cfl_array_append_string(struct cfl_array *array, char *value);
int cfl_array_append_string_s(struct cfl_array *array, char *str, size_t str_len, int referenced);
int cfl_array_append_bytes(struct cfl_array *array, char *value, size_t length, int referenced);
int cfl_array_append_reference(struct cfl_array *array, void *value);
int cfl_array_append_bool(struct cfl_array *array, int value);
int cfl_array_append_int64(struct cfl_array *array, int64_t value);
int cfl_array_append_uint64(struct cfl_array *array, uint64_t value);
int cfl_array_append_double(struct cfl_array *array, double value);
int cfl_array_append_null(struct cfl_array *array);
int cfl_array_append_array(struct cfl_array *array, struct cfl_array *value);
int cfl_array_append_new_array(struct cfl_array *array, size_t size);
int cfl_array_append_kvlist(struct cfl_array *array, struct cfl_kvlist *value);

int cfl_array_resizable(struct cfl_array *array, int v);
int cfl_array_remove_by_index(struct cfl_array *array, size_t position);
int cfl_array_remove_by_reference(struct cfl_array *array, struct cfl_variant *value);

int cfl_array_print(FILE *fp, struct cfl_array *array);

#endif
