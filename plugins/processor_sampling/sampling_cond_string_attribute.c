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

#include <fluent-bit/flb_processor_plugin.h>
#include <fluent-bit/flb_regex.h>

#include "sampling.h"
#include "sampling_cond_attribute.h"

struct sampling_condition *cond_string_attr_create(struct sampling *ctx,
                                                   struct sampling_conditions *sampling_conditions,
                                                   struct cfl_variant *settings)
{
    int i;
    struct cfl_variant *var;
    struct cfl_variant *var_value;
    struct attribute_value *str_val;
    struct cond_attribute *cond;
    struct sampling_condition *sampling_condition;
    struct sampling_condition failed_condition;

    cond = flb_calloc(1, sizeof(struct cond_attribute));
    if (!cond) {
        flb_errno();
        return NULL;
    }
    cond->attribute_type = ATTRIBUTE_TYPE_STRING;
    cond->match_type = MATCH_TYPE_STRICT;
    cfl_list_init(&cond->list_values);

    /* key */
    var = cfl_kvlist_fetch(settings->data.as_kvlist, "key");
    if (var) {
        if (var->type != CFL_VARIANT_STRING) {
            flb_plg_error(ctx->ins, "key must be a string");
            goto error;
        }
        cond->key = cfl_sds_create_len(var->data.as_string,
                                       cfl_sds_len(var->data.as_string));
        if (!cond->key) {
            goto error;
        }
    }
    else {
        flb_plg_error(ctx->ins, "missing 'key' in condition");
        goto error;
    }

    /* match_type */
    var = cfl_kvlist_fetch(settings->data.as_kvlist, "match_type");
    if (var) {
        if (var->type != CFL_VARIANT_STRING) {
            flb_plg_error(ctx->ins, "match_type must be a string");
            goto error;
        }

        if (strcasecmp(var->data.as_string, "strict") == 0) {
            cond->match_type = MATCH_TYPE_STRICT;
        }
        else if (strcasecmp(var->data.as_string, "exists") == 0) {
            cond->match_type = MATCH_TYPE_EXISTS;
        }
        else if (strcasecmp(var->data.as_string, "regex") == 0) {
            cond->match_type = MATCH_TYPE_REGEX;
        }
        else {
            flb_plg_error(ctx->ins, "invalid match_type '%s'", var->data.as_string);
            goto error;
        }
    }

    /* values */
    var = cfl_kvlist_fetch(settings->data.as_kvlist, "values");
    if (var) {
        if (var->type != CFL_VARIANT_ARRAY) {
            flb_plg_error(ctx->ins, "values must be an array");
            goto error;
        }

        /* iterate values */
        for (i = 0; i < var->data.as_array->entry_count; i++) {
            var_value = var->data.as_array->entries[i];
            if (var_value->type != CFL_VARIANT_STRING) {
                flb_plg_error(ctx->ins, "value must be an string");
                goto error;
            }

            str_val = flb_calloc(1, sizeof(struct attribute_value));
            if (!str_val) {
                flb_errno();
                goto error;
            }

            if (cond->match_type == MATCH_TYPE_REGEX) {
                str_val->regex_value = flb_regex_create(var_value->data.as_string);
                if (!str_val->regex_value) {
                    flb_free(str_val);
                    goto error;
                }
            }
            else {
                str_val->value = cfl_sds_create_len(var_value->data.as_string,
                                                    cfl_sds_len(var_value->data.as_string));
                if (!str_val->value) {
                    flb_free(str_val);
                    goto error;
                }
            }

            cfl_list_add(&str_val->_head, &cond->list_values);
        }
    }
    else {
        if (cond->match_type != MATCH_TYPE_EXISTS) {
            flb_plg_error(ctx->ins, "missing 'values' in condition");
            goto error;
        }
    }

    sampling_condition = flb_calloc(1, sizeof(struct sampling_condition));
    if (!sampling_condition) {
        flb_errno();
        goto error;
    }
    sampling_condition->type = SAMPLING_COND_STRING_ATTRIBUTE;
    sampling_condition->type_context = cond;
    cfl_list_add(&sampling_condition->_head, &sampling_conditions->list);

    return sampling_condition;

error:
    /* free the key and the values parsed so far, then the condition */
    failed_condition.type_context = cond;
    cond_attr_destroy(&failed_condition);
    return NULL;
}

void cond_string_attr_destroy(struct sampling_condition *sampling_condition)
{
    cond_attr_destroy(sampling_condition);
}
