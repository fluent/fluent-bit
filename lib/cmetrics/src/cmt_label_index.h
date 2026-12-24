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

#ifndef CMT_LABEL_INDEX_H
#define CMT_LABEL_INDEX_H

#include <cmetrics/cmetrics.h>
#include <cmetrics/cmt_map.h>

/*
 * Name -> position index over the label keys of a map, used by the decoders
 * to resolve label names from the wire in constant time instead of walking
 * map->label_keys for every label.
 */

struct cmt_label_index_entry {
    const char *name;   /* borrowed from the map key */
    size_t      length;
    uint64_t    hash;
    size_t      position;
};

struct cmt_label_index {
    struct cmt_label_index_entry *entries;
    size_t                        capacity;
    size_t                        count;
    size_t                        key_count;  /* keys in the map */
    uint64_t                      seed;
};

/*
 * Index the keys the map already holds (none when map is NULL). While the
 * index is in use, new keys are added to the map with cmt_label_index_append()
 * only.
 */
int cmt_label_index_init(struct cmt_label_index *index, struct cmt_map *map);
void cmt_label_index_destroy(struct cmt_label_index *index);

/*
 * Make room for count more keys, so adding them does not grow the index
 * step by step: 0, or -1 when the memory cannot be allocated. Optional.
 */
int cmt_label_index_reserve(struct cmt_label_index *index, size_t count);

/*
 * Slots the index has once it is reserved for count more keys (index may be
 * NULL for an empty one), or 0 when that many keys cannot be indexed. The
 * table takes this many struct cmt_label_index_entry.
 */
size_t cmt_label_index_reserved_capacity(struct cmt_label_index *index, size_t count);

/* CMT_TRUE and the key position when the map has the key, CMT_FALSE otherwise */
int cmt_label_index_lookup(struct cmt_label_index *index, const char *name,
                           size_t *position);

/* Append a new key to the map and index it: 0 and its position, or -1 */
int cmt_label_index_append(struct cmt_label_index *index, struct cmt_map *map,
                           const char *name, size_t *position);

#endif
