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
#include <string.h>

#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_config_map.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_parser_limits.h>

struct parser_limit_strings {
    flb_sds_t max_form_fields;
    flb_sds_t max_json_tokens;
    flb_sds_t max_records;
};

#define PARSER_LIMIT_UNITS " Accepts an integer count with an optional binary suffix (KiB, MiB, GiB)."

static struct flb_config_map parser_config_map[] = {
    /* JSON-only inputs start at the first common option. */
    {
     FLB_CONFIG_MAP_STR, "parser.max_form_fields", "16KiB",
     0, FLB_TRUE, offsetof(struct parser_limit_strings, max_form_fields),
     "Maximum number of ampersand-separated fields per form request." PARSER_LIMIT_UNITS
    },
    {
     FLB_CONFIG_MAP_STR, "parser.max_json_tokens", "1MiB",
     0, FLB_TRUE, offsetof(struct parser_limit_strings, max_json_tokens),
     "Maximum number of JSON tokens per request." PARSER_LIMIT_UNITS
    },
    {
     FLB_CONFIG_MAP_STR, "parser.max_records", "64KiB",
     0, FLB_TRUE, offsetof(struct parser_limit_strings, max_records),
     "Maximum records per request. Top-level array elements count individually. "
     "Bulk action and source documents each count once." PARSER_LIMIT_UNITS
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

static int parse_limit(const char *name, const char *text, int *result)
{
    char *suffix;
    long count;
    int64_t value;

    if (text != NULL) {
        errno = 0;
        count = strtol(text, &suffix, 10);
        /* The size helper accepts numeric prefixes. Require a complete integer
         * followed only by suffix letters before delegating unit conversion. */
        if (errno == 0 && count > 0 && count <= INT_MAX &&
            suffix[strspn(suffix, "kKmMgGiIbB")] == '\0') {
            value = flb_utils_size_to_binary_bytes(text);
            if (value > 0 && value <= INT_MAX) {
                *result = (int) value;
                return 0;
            }
        }
    }

    flb_error("[config] parser.%s must be a positive count up to %d"
              " (binary suffixes KiB, MiB, GiB are supported)", name, INT_MAX);
    return -1;
}

int flb_parser_limits_configure(struct flb_input_instance *ins)
{
    int ret;
    struct mk_list *map;
    struct parser_limit_strings raw = {0};
    struct flb_parser_limits limits = {0};

    map = flb_parser_limits_get_config_map(ins->config, ins->p->flags);
    if (!map) {
        return -1;
    }

    ret = flb_config_map_properties_check(ins->p->name, &ins->parser_properties, map);
    if (ret == 0) {
        ret = flb_config_map_set(ins->config, &ins->parser_properties, map, &raw);
    }
    if (ret == 0) {
        ret = parse_limit("max_json_tokens", raw.max_json_tokens, &limits.max_json_tokens);
    }
    if (ret == 0) {
        ret = parse_limit("max_records", raw.max_records, &limits.max_records);
    }
    if (ret == 0 && (ins->p->flags & FLB_INPUT_FORM_LIMIT)) {
        ret = parse_limit("max_form_fields", raw.max_form_fields, &limits.max_form_fields);
    }

    if (ret == 0) {
        ins->parser_limits = limits;
    }
    flb_config_map_destroy(map);
    return ret;
}
