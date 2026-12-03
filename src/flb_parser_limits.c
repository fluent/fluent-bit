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

#include <errno.h>
#include <limits.h>
#include <stdlib.h>

#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_config_map.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_parser_limits.h>

static struct flb_config_map parser_config_map[] = {
    /* JSON-only inputs start at the first common option. */
    {
     FLB_CONFIG_MAP_INT, "parser.max_form_fields", "16384",
     0, FLB_TRUE, offsetof(struct flb_parser_limits, max_form_fields),
     "Maximum number of ampersand-separated fields per form request."
    },
    {
     FLB_CONFIG_MAP_INT, "parser.max_json_tokens", "1048576",
     0, FLB_TRUE, offsetof(struct flb_parser_limits, max_json_tokens),
     "Maximum number of JSON tokens per request."
    },
    {
     FLB_CONFIG_MAP_INT, "parser.max_records", "65536",
     0, FLB_TRUE, offsetof(struct flb_parser_limits, max_records),
     "Maximum records per request. Top-level array elements count individually. "
     "Bulk action and source documents each count once."
    },
    {0}
};

struct mk_list *flb_parser_limits_get_config_map(struct flb_config *config,
                                                 int input_flags)
{
    if (input_flags & FLB_INPUT_FORM_LIMIT) {
        return flb_config_map_create(config, parser_config_map);
    }
    return flb_config_map_create(config, &parser_config_map[1]);
}

int flb_parser_limits_configure(struct flb_input_instance *ins)
{
    int ret;
    long value;
    char *end;
    struct flb_kv *kv;
    struct mk_list *head;
    struct mk_list *map;

    map = flb_parser_limits_get_config_map(ins->config, ins->p->flags);
    if (!map) {
        return -1;
    }

    ret = flb_config_map_properties_check(ins->p->name, &ins->parser_properties, map);
    if (ret == 0) {
        mk_list_foreach(head, &ins->parser_properties) {
            kv = mk_list_entry(head, struct flb_kv, _head);
            errno = 0;
            value = kv->val ? strtol(kv->val, &end, 10) : 0;
            if (value < 1 || value > INT_MAX || errno == ERANGE || *end != '\0') {
                flb_error("[config] %s: %s must be a positive integer up to %d",
                          ins->p->name, kv->key, INT_MAX);
                ret = -1;
                break;
            }
        }
    }
    if (ret == 0) {
        ret = flb_config_map_set(ins->config, &ins->parser_properties, map, &ins->parser_limits);
    }
    flb_config_map_destroy(map);
    return ret;
}
