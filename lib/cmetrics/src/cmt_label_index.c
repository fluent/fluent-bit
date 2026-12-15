/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  CMetrics
 *  ========
 *  Copyright 2021-2026 The CMetrics Authors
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

#include <cmetrics/cmetrics.h>
#include <cmetrics/cmt_map.h>
#include "cmt_label_index.h"
#include <cfl/cfl_hash.h>
#include <cfl/cfl_time.h>

#include <stdint.h>

#define CMT_LABEL_INDEX_INITIAL_CAPACITY 16

/*
 * Label names come from the wire. The hash is seeded per index with values
 * that are not known outside the process (the index address and the clock in
 * nanoseconds), so names cannot be prepared in advance to share a slot.
 */
static uint64_t index_seed(struct cmt_label_index *index)
{
    uint64_t seed[2];

    seed[0] = (uint64_t) (uintptr_t) index;
    seed[1] = cfl_time_now();

    return cfl_hash_64bits(seed, sizeof(seed));
}

static uint64_t name_hash(struct cmt_label_index *index, const char *name,
                          size_t length)
{
    return XXH3_64bits_withSeed(name, length, index->seed);
}

static size_t slot_of(struct cmt_label_index *index, uint64_t hash)
{
    return (size_t) hash & (index->capacity - 1);
}

static void place(struct cmt_label_index *index,
                  struct cmt_label_index_entry *entry)
{
    size_t slot;

    slot = slot_of(index, entry->hash);
    while (index->entries[slot].name != NULL) {
        slot = (slot + 1) & (index->capacity - 1);
    }
    index->entries[slot] = *entry;
}

/* move the entries to a table of the given capacity, a power of two */
static int resize(struct cmt_label_index *index, size_t capacity)
{
    struct cmt_label_index_entry *old_entries;
    size_t                        old_capacity;
    size_t                        slot;

    if (capacity > SIZE_MAX / sizeof(struct cmt_label_index_entry)) {
        return -1;
    }

    old_entries = index->entries;
    old_capacity = index->capacity;

    index->entries = calloc(capacity, sizeof(struct cmt_label_index_entry));
    if (index->entries == NULL) {
        cmt_errno();
        index->entries = old_entries;
        return -1;
    }
    index->capacity = capacity;

    for (slot = 0; slot < old_capacity; slot++) {
        if (old_entries[slot].name != NULL) {
            place(index, &old_entries[slot]);
        }
    }
    free(old_entries);

    return 0;
}

static int grow(struct cmt_label_index *index)
{
    size_t capacity;

    capacity = index->capacity ? index->capacity * 2 :
                                 CMT_LABEL_INDEX_INITIAL_CAPACITY;
    if (capacity < index->capacity) {
        return -1;
    }

    return resize(index, capacity);
}

static int insert(struct cmt_label_index *index, const char *name, size_t position)
{
    struct cmt_label_index_entry entry;

    /* keep the load factor at or below 1/2 */
    if ((index->count + 1) * 2 > index->capacity && grow(index) != 0) {
        return -1;
    }

    entry.name = name;
    entry.length = strlen(name);
    entry.hash = name_hash(index, name, entry.length);
    entry.position = position;
    place(index, &entry);
    index->count++;

    return 0;
}

int cmt_label_index_init(struct cmt_label_index *index, struct cmt_map *map)
{
    struct cfl_list      *head;
    struct cmt_map_label *label;
    size_t                position;

    index->entries = NULL;
    index->capacity = 0;
    index->count = 0;
    index->key_count = 0;
    index->seed = index_seed(index);

    if (map == NULL) {
        return 0;
    }

    cfl_list_foreach(head, &map->label_keys) {
        label = cfl_list_entry(head, struct cmt_map_label, _head);
        /* the first key of a name wins, as in a walk of the key list */
        if (label->name != NULL &&
            !cmt_label_index_lookup(index, label->name, &position) &&
            insert(index, label->name, index->key_count) != 0) {
            cmt_label_index_destroy(index);
            return -1;
        }
        index->key_count++;
    }

    return 0;
}

size_t cmt_label_index_reserved_capacity(struct cmt_label_index *index, size_t count)
{
    size_t capacity;
    size_t used;

    used = index != NULL ? index->count : 0;
    if (count > (SIZE_MAX / 4) - used) {
        return 0;
    }
    count += used;

    capacity = CMT_LABEL_INDEX_INITIAL_CAPACITY;
    if (index != NULL && index->capacity != 0) {
        capacity = index->capacity;
    }
    while (count * 2 > capacity) {
        capacity *= 2;
    }

    return capacity;
}

int cmt_label_index_reserve(struct cmt_label_index *index, size_t count)
{
    size_t capacity;

    capacity = cmt_label_index_reserved_capacity(index, count);
    if (capacity == 0) {
        return -1;
    }

    if (capacity == index->capacity) {
        return 0;
    }

    return resize(index, capacity);
}

void cmt_label_index_destroy(struct cmt_label_index *index)
{
    free(index->entries);
    index->entries = NULL;
    index->capacity = 0;
    index->count = 0;
    index->key_count = 0;
}

int cmt_label_index_lookup(struct cmt_label_index *index, const char *name,
                           size_t *position)
{
    struct cmt_label_index_entry *entry;
    uint64_t                      hash;
    size_t                        length;
    size_t                        slot;

    if (index->count == 0) {
        return CMT_FALSE;
    }

    length = strlen(name);
    hash = name_hash(index, name, length);
    slot = slot_of(index, hash);

    while (index->entries[slot].name != NULL) {
        entry = &index->entries[slot];
        if (entry->hash == hash && entry->length == length &&
            memcmp(entry->name, name, length) == 0) {
            *position = entry->position;
            return CMT_TRUE;
        }
        slot = (slot + 1) & (index->capacity - 1);
    }

    return CMT_FALSE;
}

int cmt_label_index_append(struct cmt_label_index *index, struct cmt_map *map,
                           const char *name, size_t *position)
{
    struct cmt_map_label *label;

    label = calloc(1, sizeof(struct cmt_map_label));
    if (label == NULL) {
        cmt_errno();
        return -1;
    }

    label->name = cfl_sds_create(name);
    if (label->name == NULL) {
        cmt_errno();
        free(label);
        return -1;
    }

    if (insert(index, label->name, index->key_count) != 0) {
        cfl_sds_destroy(label->name);
        free(label);
        return -1;
    }

    cfl_list_add(&label->_head, &map->label_keys);
    map->label_count++;

    *position = index->key_count++;

    return 0;
}
