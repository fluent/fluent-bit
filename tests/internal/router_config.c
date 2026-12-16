/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <string.h>

#include <fluent-bit/flb_config_format.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_env.h>
#include <fluent-bit/flb_router.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_log_event_encoder.h>
#include <fluent-bit/flb_event.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_mp.h>
#include <fluent-bit/flb_opentelemetry.h>
#include <fluent-bit/config_format/flb_cf.h>

#include <cfl/cfl.h>
#include <cfl/cfl_array.h>
#include <cfl/cfl_kvlist.h>
#include <cfl/cfl_variant.h>
#include <cfl/cfl_sds.h>
#include <cfl/cfl_object.h>

#include "flb_tests_internal.h"

#ifdef _WIN32
#define FLB_ROUTER_TEST_FILE(name) \
    FLB_TESTS_DATA_PATH "\\data\\config_format\\yaml\\routing\\" name
#else
#define FLB_ROUTER_TEST_FILE(name) \
    FLB_TESTS_DATA_PATH "/data/config_format/yaml/routing/" name
#endif

static struct cfl_variant *clone_variant(struct cfl_variant *var);

static int build_log_chunk(const char *level,
                           struct flb_log_event_encoder *encoder,
                           struct flb_event_chunk *chunk)
{
    int ret;

    if (!level || !encoder || !chunk) {
        return -1;
    }

    ret = flb_log_event_encoder_init(encoder, FLB_LOG_EVENT_FORMAT_DEFAULT);
    TEST_CHECK(ret == FLB_EVENT_ENCODER_SUCCESS);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        return -1;
    }

    ret = flb_log_event_encoder_begin_record(encoder);
    TEST_CHECK(ret == FLB_EVENT_ENCODER_SUCCESS);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_set_current_timestamp(encoder);
    TEST_CHECK(ret == FLB_EVENT_ENCODER_SUCCESS);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_append_body_values(
        encoder,
        FLB_LOG_EVENT_STRING_VALUE("level", 5),
        FLB_LOG_EVENT_CSTRING_VALUE(level));
    TEST_CHECK(ret == FLB_EVENT_ENCODER_SUCCESS);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_commit_record(encoder);
    TEST_CHECK(ret == FLB_EVENT_ENCODER_SUCCESS);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    memset(chunk, 0, sizeof(*chunk));
    chunk->type = FLB_EVENT_TYPE_LOGS;
    chunk->data = encoder->output_buffer;
    chunk->size = encoder->output_length;
    chunk->total_events = 1;

    return 0;
}

static int build_log_chunk_with_metadata(const char *metadata_key,
                                         const char *metadata_value,
                                         const char *body_key,
                                         const char *body_value,
                                         struct flb_log_event_encoder *encoder,
                                         struct flb_event_chunk *chunk)
{
    int ret;

    if (!encoder || !chunk) {
        return -1;
    }

    ret = flb_log_event_encoder_init(encoder, FLB_LOG_EVENT_FORMAT_DEFAULT);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        return -1;
    }

    ret = flb_log_event_encoder_begin_record(encoder);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_set_current_timestamp(encoder);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    if (metadata_key && metadata_value) {
        ret = flb_log_event_encoder_append_metadata_values(
            encoder,
            FLB_LOG_EVENT_STRING_VALUE(metadata_key, strlen(metadata_key)),
            FLB_LOG_EVENT_CSTRING_VALUE(metadata_value));
        if (ret != FLB_EVENT_ENCODER_SUCCESS) {
            flb_log_event_encoder_destroy(encoder);
            return -1;
        }
    }

    if (body_key && body_value) {
        ret = flb_log_event_encoder_append_body_values(
            encoder,
            FLB_LOG_EVENT_STRING_VALUE(body_key, strlen(body_key)),
            FLB_LOG_EVENT_CSTRING_VALUE(body_value));
        if (ret != FLB_EVENT_ENCODER_SUCCESS) {
            flb_log_event_encoder_destroy(encoder);
            return -1;
        }
    }

    ret = flb_log_event_encoder_commit_record(encoder);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    memset(chunk, 0, sizeof(*chunk));
    chunk->type = FLB_EVENT_TYPE_LOGS;
    chunk->data = encoder->output_buffer;
    chunk->size = encoder->output_length;
    chunk->total_events = 1;

    return 0;
}

static int build_log_group_chunk(const char *group_metadata_key,
                                 const char *group_metadata_value,
                                 const char *group_attribute_key,
                                 const char *group_attribute_value,
                                 const char *record_body_key,
                                 const char *record_body_value,
                                 struct flb_log_event_encoder *encoder,
                                 struct flb_event_chunk *chunk)
{
    int ret;

    if (!encoder || !chunk) {
        return -1;
    }

    ret = flb_log_event_encoder_init(encoder, FLB_LOG_EVENT_FORMAT_DEFAULT);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        return -1;
    }

    ret = flb_log_event_encoder_group_init(encoder);
    if (ret != 0) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_append_metadata_values(
        encoder,
        FLB_LOG_EVENT_STRING_VALUE(group_metadata_key, strlen(group_metadata_key)),
        FLB_LOG_EVENT_CSTRING_VALUE(group_metadata_value));
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_append_body_values(
        encoder,
        FLB_LOG_EVENT_STRING_VALUE(group_attribute_key, strlen(group_attribute_key)),
        FLB_LOG_EVENT_CSTRING_VALUE(group_attribute_value));
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_group_header_end(encoder);
    if (ret != 0) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_begin_record(encoder);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_set_current_timestamp(encoder);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_append_body_values(
        encoder,
        FLB_LOG_EVENT_STRING_VALUE(record_body_key, strlen(record_body_key)),
        FLB_LOG_EVENT_CSTRING_VALUE(record_body_value));
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_commit_record(encoder);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_group_end(encoder);
    if (ret != 0) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    memset(chunk, 0, sizeof(*chunk));
    chunk->type = FLB_EVENT_TYPE_LOGS;
    chunk->data = encoder->output_buffer;
    chunk->size = encoder->output_length;
    chunk->total_events = 1;

    return 0;
}

static int build_log_chunk_with_otel(const char *service_name,
                                     const char *scope_name,
                                     const char *scope_version,
                                     const char *scope_attribute_key,
                                     const char *scope_attribute_value,
                                     struct flb_log_event_encoder *encoder,
                                     struct flb_event_chunk *chunk)
{
    char *otlp_json = NULL;
    int ret;
    int error_status = 0;
    size_t json_len;
    const char *attr_key = scope_attribute_key;

    if (!encoder || !chunk) {
        return -1;
    }

    ret = flb_log_event_encoder_init(encoder, FLB_LOG_EVENT_FORMAT_FLUENT_BIT_V2);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        return -1;
    }

    /* Extract attribute key from "scope.attr" format if needed */
    if (strncmp(scope_attribute_key, "scope.", 6) == 0) {
        attr_key = scope_attribute_key + 6; /* Skip "scope." prefix */
    }

    /* Build OTLP JSON format with nested structure for service.name */
    /* Note: We create a nested service object to match $service['name'] accessor */
    json_len = snprintf(NULL, 0,
        "{"
        "\"resourceLogs\":["
        "{"
        "\"resource\":{"
        "\"attributes\":["
        "{\"key\":\"service\",\"value\":{\"kvlistValue\":{\"values\":[{\"key\":\"name\",\"value\":{\"stringValue\":\"%s\"}}]}}}"
        "]"
        "},"
        "\"scopeLogs\":["
        "{"
        "\"scope\":{"
        "\"name\":\"%s\","
        "\"version\":\"%s\","
        "\"attributes\":["
        "{\"key\":\"scope\",\"value\":{\"kvlistValue\":{\"values\":[{\"key\":\"%s\",\"value\":{\"stringValue\":\"%s\"}}]}}}"
        "]"
        "},"
        "\"logRecords\":["
        "{"
        "\"timeUnixNano\":\"1728172800000000000\","
        "\"severityNumber\":9,"
        "\"severityText\":\"INFO\","
        "\"body\":{\"stringValue\":\"test log\"}"
        "}"
        "]"
        "}"
        "]"
        "}"
        "]"
        "}",
        service_name, scope_name, scope_version, attr_key, scope_attribute_value);

    otlp_json = flb_malloc(json_len + 1);
    if (!otlp_json) {
        return -1;
    }

    snprintf(otlp_json, json_len + 1,
        "{"
        "\"resourceLogs\":["
        "{"
        "\"resource\":{"
        "\"attributes\":["
        "{\"key\":\"service\",\"value\":{\"kvlistValue\":{\"values\":[{\"key\":\"name\",\"value\":{\"stringValue\":\"%s\"}}]}}}"
        "]"
        "},"
        "\"scopeLogs\":["
        "{"
        "\"scope\":{"
        "\"name\":\"%s\","
        "\"version\":\"%s\","
        "\"attributes\":["
        "{\"key\":\"scope\",\"value\":{\"kvlistValue\":{\"values\":[{\"key\":\"%s\",\"value\":{\"stringValue\":\"%s\"}}]}}}"
        "]"
        "},"
        "\"logRecords\":["
        "{"
        "\"timeUnixNano\":\"1728172800000000000\","
        "\"severityNumber\":9,"
        "\"severityText\":\"INFO\","
        "\"body\":{\"stringValue\":\"test log\"}"
        "}"
        "]"
        "}"
        "]"
        "}"
        "]"
        "}",
        service_name, scope_name, scope_version, attr_key, scope_attribute_value);

    /* Convert OTLP JSON to msgpack using the actual converter */
    ret = flb_opentelemetry_logs_json_to_msgpack(encoder, otlp_json, json_len, NULL, &error_status);
    flb_free(otlp_json);

    if (ret != 0) {
        return -1;
    }

    /* Set up the chunk from the encoder output */
    memset(chunk, 0, sizeof(*chunk));
    chunk->type = FLB_EVENT_TYPE_LOGS;
    chunk->data = encoder->output_buffer;
    chunk->size = encoder->output_length;
    /* Count actual events in the buffer */
    chunk->total_events = flb_mp_count(encoder->output_buffer, encoder->output_length);

    return 0;
}

static void free_route_condition(struct flb_route_condition *condition)
{
    struct cfl_list *tmp;
    struct cfl_list *head;
    struct flb_route_condition_rule *rule;
    size_t idx;

    if (!condition) {
        return;
    }

    if (condition->compiled) {
        flb_condition_destroy(condition->compiled);
    }

    cfl_list_foreach_safe(head, tmp, &condition->rules) {
        rule = cfl_list_entry(head, struct flb_route_condition_rule, _head);
        cfl_list_del(&rule->_head);

        if (rule->field) {
            flb_sds_destroy(rule->field);
        }
        if (rule->op) {
            flb_sds_destroy(rule->op);
        }
        if (rule->value) {
            flb_sds_destroy(rule->value);
        }
        if (rule->values) {
            for (idx = 0; idx < rule->values_count; idx++) {
                if (rule->values[idx]) {
                    flb_sds_destroy(rule->values[idx]);
                }
            }
            flb_free(rule->values);
        }

        flb_free(rule);
    }

    flb_free(condition);
}


static struct cfl_array *clone_array(struct cfl_array *array)
{
    struct cfl_array *copy;
    struct cfl_variant *entry;
    struct cfl_variant *entry_copy;
    size_t idx;

    if (!array) {
        return NULL;
    }

    copy = cfl_array_create(cfl_array_size(array));
    if (!copy) {
        return NULL;
    }

    for (idx = 0; idx < cfl_array_size(array); idx++) {
        entry = cfl_array_fetch_by_index(array, idx);
        entry_copy = clone_variant(entry);
        if (!entry_copy) {
            cfl_array_destroy(copy);
            return NULL;
        }

        if (cfl_array_append(copy, entry_copy) != 0) {
            cfl_variant_destroy(entry_copy);
            cfl_array_destroy(copy);
            return NULL;
        }
    }

    return copy;
}

static struct cfl_kvlist *clone_kvlist(struct cfl_kvlist *kvlist)
{
    struct cfl_kvlist *copy;
    struct cfl_list *head;
    struct cfl_kvpair *pair;
    struct cfl_variant *value_copy;

    if (!kvlist) {
        return NULL;
    }

    copy = cfl_kvlist_create();
    if (!copy) {
        return NULL;
    }

    cfl_list_foreach(head, &kvlist->list) {
        pair = cfl_list_entry(head, struct cfl_kvpair, _head);
        value_copy = clone_variant(pair->val);
        if (!value_copy) {
            cfl_kvlist_destroy(copy);
            return NULL;
        }

        if (cfl_kvlist_insert_s(copy,
                                pair->key,
                                cfl_sds_len(pair->key),
                                value_copy) != 0) {
            cfl_variant_destroy(value_copy);
            cfl_kvlist_destroy(copy);
            return NULL;
        }
    }

    return copy;
}

static struct cfl_variant *clone_variant(struct cfl_variant *var)
{
    struct cfl_array *array_copy;
    struct cfl_kvlist *kvlist_copy;
    int referenced;

    array_copy = NULL;
    kvlist_copy = NULL;
    referenced = CFL_FALSE;

    if (!var) {
        return NULL;
    }

    switch (var->type) {
    case CFL_VARIANT_STRING:
        referenced = (var->referenced == CFL_TRUE) ? CFL_TRUE : CFL_FALSE;
        return cfl_variant_create_from_string_s(var->data.as_string,
                                                cfl_sds_len(var->data.as_string),
                                                referenced);
    case CFL_VARIANT_BYTES:
        referenced = (var->referenced == CFL_TRUE) ? CFL_TRUE : CFL_FALSE;
        return cfl_variant_create_from_bytes(var->data.as_bytes,
                                             cfl_variant_size_get(var),
                                             referenced);
    case CFL_VARIANT_BOOL:
        return cfl_variant_create_from_bool(var->data.as_bool);
    case CFL_VARIANT_INT:
        return cfl_variant_create_from_int64(var->data.as_int64);
    case CFL_VARIANT_UINT:
        return cfl_variant_create_from_uint64(var->data.as_uint64);
    case CFL_VARIANT_DOUBLE:
        return cfl_variant_create_from_double(var->data.as_double);
    case CFL_VARIANT_NULL:
        return cfl_variant_create_from_null();
    case CFL_VARIANT_ARRAY:
        array_copy = clone_array(var->data.as_array);
        if (!array_copy) {
            return NULL;
        }
        return cfl_variant_create_from_array(array_copy);
    case CFL_VARIANT_KVLIST:
        kvlist_copy = clone_kvlist(var->data.as_kvlist);
        if (!kvlist_copy) {
            return NULL;
        }
        return cfl_variant_create_from_kvlist(kvlist_copy);
    case CFL_VARIANT_REFERENCE:
        return cfl_variant_create_from_reference(var->data.as_reference);
    default:
        break;
    }

    return NULL;
}

static struct flb_cf *cf_from_inputs_variant(struct cfl_variant *inputs)
{
    struct flb_cf *cf;
    struct cfl_array *array;
    size_t idx;

    if (!inputs || inputs->type != CFL_VARIANT_ARRAY) {
        return NULL;
    }

    cf = flb_cf_create();
    if (!cf) {
        return NULL;
    }

    array = inputs->data.as_array;
    for (idx = 0; idx < cfl_array_size(array); idx++) {
        struct cfl_variant *entry;
        struct cfl_kvlist *copy;
        struct flb_cf_section *section;

        entry = cfl_array_fetch_by_index(array, idx);
        if (!entry || entry->type != CFL_VARIANT_KVLIST) {
            flb_cf_destroy(cf);
            return NULL;
        }

        copy = clone_kvlist(entry->data.as_kvlist);
        if (!copy) {
            flb_cf_destroy(cf);
            return NULL;
        }

        section = flb_cf_section_create(cf, "input", 5);
        if (!section) {
            cfl_kvlist_destroy(copy);
            flb_cf_destroy(cf);
            return NULL;
        }

        cfl_kvlist_destroy(section->properties);
        section->properties = copy;
    }

    return cf;
}

static struct flb_cf *load_cf_from_yaml(const char *path)
{
    return flb_cf_yaml_create(NULL, (char *) path, NULL, 0);
}

static struct cfl_variant *create_inputs_variant()
{
    struct cfl_array *inputs;
    struct cfl_kvlist *input;
    struct cfl_array *processors;
    struct cfl_kvlist *proc;
    struct cfl_kvlist *routes;
    struct cfl_array *log_routes;
    struct cfl_kvlist *route;
    struct cfl_kvlist *condition;
    struct cfl_array *rules;
    struct cfl_kvlist *rule_kv;
    struct cfl_variant *rule_variant;
    struct cfl_array *outputs;
    struct cfl_kvlist *to;
    struct cfl_kvlist *output_obj;
    struct cfl_kvlist *default_condition;
    struct cfl_variant *inputs_variant;

    inputs = cfl_array_create(1);
    TEST_CHECK(inputs != NULL);
    if (!inputs) {
        return NULL;
    }

    input = cfl_kvlist_create();
    TEST_CHECK(input != NULL);
    if (!input) {
        cfl_array_destroy(inputs);
        return NULL;
    }

    TEST_CHECK(cfl_kvlist_insert_string(input, "name", "opentelemetry") == 0);

    processors = cfl_array_create(1);
    TEST_CHECK(processors != NULL);
    proc = cfl_kvlist_create();
    TEST_CHECK(proc != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(proc, "name", "parser") == 0);
    TEST_CHECK(cfl_kvlist_insert_string(proc, "parser", "json") == 0);
    TEST_CHECK(cfl_array_append(processors, cfl_variant_create_from_kvlist(proc)) == 0);
    TEST_CHECK(cfl_kvlist_insert_array(input, "processors", processors) == 0);

    routes = cfl_kvlist_create();
    TEST_CHECK(routes != NULL);
    log_routes = cfl_array_create(2);
    TEST_CHECK(log_routes != NULL);

    /* error_logs route */
    route = cfl_kvlist_create();
    TEST_CHECK(route != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(route, "name", "error_logs") == 0);

    condition = cfl_kvlist_create();
    TEST_CHECK(condition != NULL);
    rules = cfl_array_create(3);
    TEST_CHECK(rules != NULL);

    rule_kv = cfl_kvlist_create();
    TEST_CHECK(rule_kv != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(rule_kv, "field", "$level") == 0);
    TEST_CHECK(cfl_kvlist_insert_string(rule_kv, "op", "eq") == 0);
    TEST_CHECK(cfl_kvlist_insert_string(rule_kv, "value", "error") == 0);
    rule_variant = cfl_variant_create_from_kvlist(rule_kv);
    TEST_CHECK(rule_variant != NULL);
    TEST_CHECK(cfl_array_append(rules, rule_variant) == 0);

    /* numeric rule values reach the condition as their shortest text */
    rule_kv = cfl_kvlist_create();
    TEST_CHECK(rule_kv != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(rule_kv, "field", "$ratio") == 0);
    TEST_CHECK(cfl_kvlist_insert_string(rule_kv, "op", "gt") == 0);
    TEST_CHECK(cfl_kvlist_insert_double(rule_kv, "value", 0.1) == 0);
    rule_variant = cfl_variant_create_from_kvlist(rule_kv);
    TEST_CHECK(rule_variant != NULL);
    TEST_CHECK(cfl_array_append(rules, rule_variant) == 0);

    rule_kv = cfl_kvlist_create();
    TEST_CHECK(rule_kv != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(rule_kv, "field", "$count") == 0);
    TEST_CHECK(cfl_kvlist_insert_string(rule_kv, "op", "gte") == 0);
    TEST_CHECK(cfl_kvlist_insert_double(rule_kv, "value", 5.0) == 0);
    rule_variant = cfl_variant_create_from_kvlist(rule_kv);
    TEST_CHECK(rule_variant != NULL);
    TEST_CHECK(cfl_array_append(rules, rule_variant) == 0);

    TEST_CHECK(cfl_kvlist_insert_array(condition, "rules", rules) == 0);
    TEST_CHECK(cfl_kvlist_insert_kvlist(route, "condition", condition) == 0);

    outputs = cfl_array_create(1);
    TEST_CHECK(outputs != NULL);
    TEST_CHECK(cfl_array_append_string(outputs, "loki") == 0);
    to = cfl_kvlist_create();
    TEST_CHECK(to != NULL);
    TEST_CHECK(cfl_kvlist_insert_array(to, "outputs", outputs) == 0);
    TEST_CHECK(cfl_kvlist_insert_kvlist(route, "to", to) == 0);

    TEST_CHECK(cfl_array_append(log_routes, cfl_variant_create_from_kvlist(route)) == 0);

    /* default route */
    route = cfl_kvlist_create();
    TEST_CHECK(route != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(route, "name", "default") == 0);

    default_condition = cfl_kvlist_create();
    TEST_CHECK(default_condition != NULL);
    TEST_CHECK(cfl_kvlist_insert_bool(default_condition, "default", 1) == 0);
    TEST_CHECK(cfl_kvlist_insert_kvlist(route, "condition", default_condition) == 0);

    outputs = cfl_array_create(1);
    TEST_CHECK(outputs != NULL);
    output_obj = cfl_kvlist_create();
    TEST_CHECK(output_obj != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(output_obj, "name", "elasticsearch") == 0);
    TEST_CHECK(cfl_kvlist_insert_string(output_obj, "fallback", "s3_backup") == 0);
    TEST_CHECK(cfl_array_append(outputs, cfl_variant_create_from_kvlist(output_obj)) == 0);

    to = cfl_kvlist_create();
    TEST_CHECK(to != NULL);
    TEST_CHECK(cfl_kvlist_insert_array(to, "outputs", outputs) == 0);
    TEST_CHECK(cfl_kvlist_insert_kvlist(route, "to", to) == 0);

    TEST_CHECK(cfl_array_append(log_routes, cfl_variant_create_from_kvlist(route)) == 0);

    TEST_CHECK(cfl_kvlist_insert_array(routes, "logs", log_routes) == 0);
    TEST_CHECK(cfl_kvlist_insert_kvlist(input, "routes", routes) == 0);
    TEST_CHECK(cfl_array_append(inputs, cfl_variant_create_from_kvlist(input)) == 0);

    inputs_variant = cfl_variant_create_from_array(inputs);
    TEST_CHECK(inputs_variant != NULL);

    return inputs_variant;
}
static struct cfl_variant *create_duplicate_route_inputs()
{
    struct cfl_array *inputs;
    struct cfl_kvlist *input;
    struct cfl_kvlist *routes;
    struct cfl_array *log_routes;
    struct cfl_kvlist *route;
    struct cfl_kvlist *condition;
    struct cfl_kvlist *to;
    struct cfl_array *outputs;
    int idx;

    inputs = cfl_array_create(1);
    TEST_CHECK(inputs != NULL);
    if (!inputs) {
        return NULL;
    }

    input = cfl_kvlist_create();
    TEST_CHECK(input != NULL);
    if (!input) {
        cfl_array_destroy(inputs);
        return NULL;
    }

    TEST_CHECK(cfl_kvlist_insert_string(input, "name", "duplicate") == 0);

    routes = cfl_kvlist_create();
    TEST_CHECK(routes != NULL);
    log_routes = cfl_array_create(2);
    TEST_CHECK(log_routes != NULL);

    for (idx = 0; idx < 2; idx++) {
        route = cfl_kvlist_create();
        TEST_CHECK(route != NULL);
        TEST_CHECK(cfl_kvlist_insert_string(route, "name", "dup") == 0);

        condition = cfl_kvlist_create();
        TEST_CHECK(condition != NULL);
        TEST_CHECK(cfl_kvlist_insert_bool(condition, "default", 1) == 0);
        TEST_CHECK(cfl_kvlist_insert_kvlist(route, "condition", condition) == 0);

        outputs = cfl_array_create(1);
        TEST_CHECK(outputs != NULL);
        if (idx == 0) {
            TEST_CHECK(cfl_array_append_string(outputs, "primary") == 0);
        }
        else {
            TEST_CHECK(cfl_array_append_string(outputs, "secondary") == 0);
        }

        to = cfl_kvlist_create();
        TEST_CHECK(to != NULL);
        TEST_CHECK(cfl_kvlist_insert_array(to, "outputs", outputs) == 0);
        TEST_CHECK(cfl_kvlist_insert_kvlist(route, "to", to) == 0);

        TEST_CHECK(cfl_array_append(log_routes, cfl_variant_create_from_kvlist(route)) == 0);
    }

    TEST_CHECK(cfl_kvlist_insert_array(routes, "logs", log_routes) == 0);
    TEST_CHECK(cfl_kvlist_insert_kvlist(input, "routes", routes) == 0);
    TEST_CHECK(cfl_array_append(inputs, cfl_variant_create_from_kvlist(input)) == 0);

    return cfl_variant_create_from_array(inputs);
}

static struct cfl_variant *create_single_route_inputs(const char *name,
                                                      const char *alias,
                                                      const char *output_name)
{
    struct cfl_array *inputs;
    struct cfl_kvlist *input;
    struct cfl_kvlist *routes;
    struct cfl_array *log_routes;
    struct cfl_kvlist *route;
    struct cfl_kvlist *condition;
    struct cfl_kvlist *to;
    struct cfl_array *outputs;

    inputs = cfl_array_create(1);
    TEST_CHECK(inputs != NULL);
    if (!inputs) {
        return NULL;
    }

    input = cfl_kvlist_create();
    TEST_CHECK(input != NULL);
    if (!input) {
        cfl_array_destroy(inputs);
        return NULL;
    }

    TEST_CHECK(cfl_kvlist_insert_string(input, "name", (char *) name) == 0);
    if (alias != NULL) {
        TEST_CHECK(cfl_kvlist_insert_string(input, "alias",
                                            (char *) alias) == 0);
    }

    routes = cfl_kvlist_create();
    TEST_CHECK(routes != NULL);
    log_routes = cfl_array_create(1);
    TEST_CHECK(log_routes != NULL);

    route = cfl_kvlist_create();
    TEST_CHECK(route != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(route, "name", "default_route") == 0);

    condition = cfl_kvlist_create();
    TEST_CHECK(condition != NULL);
    TEST_CHECK(cfl_kvlist_insert_bool(condition, "default", 1) == 0);
    TEST_CHECK(cfl_kvlist_insert_kvlist(route, "condition", condition) == 0);

    outputs = cfl_array_create(1);
    TEST_CHECK(outputs != NULL);
    TEST_CHECK(cfl_array_append_string(outputs, (char *) output_name) == 0);

    to = cfl_kvlist_create();
    TEST_CHECK(to != NULL);
    TEST_CHECK(cfl_kvlist_insert_array(to, "outputs", outputs) == 0);
    TEST_CHECK(cfl_kvlist_insert_kvlist(route, "to", to) == 0);

    TEST_CHECK(cfl_array_append(log_routes,
                                cfl_variant_create_from_kvlist(route)) == 0);
    TEST_CHECK(cfl_kvlist_insert_array(routes, "logs", log_routes) == 0);
    TEST_CHECK(cfl_kvlist_insert_kvlist(input, "routes", routes) == 0);
    TEST_CHECK(cfl_array_append(inputs,
                                cfl_variant_create_from_kvlist(input)) == 0);

    return cfl_variant_create_from_array(inputs);
}

static struct cfl_variant *create_mixed_instance_route_inputs()
{
    struct cfl_array *inputs;
    struct cfl_array *rules;
    struct cfl_kvlist *input;
    struct cfl_kvlist *routes;
    struct cfl_array *log_routes;
    struct cfl_kvlist *route;
    struct cfl_kvlist *condition;
    struct cfl_kvlist *rule;
    struct cfl_kvlist *to;
    struct cfl_array *outputs;

    inputs = cfl_array_create(3);
    TEST_CHECK(inputs != NULL);
    if (!inputs) {
        return NULL;
    }

    input = cfl_kvlist_create();
    TEST_CHECK(input != NULL);
    if (!input) {
        cfl_array_destroy(inputs);
        return NULL;
    }
    TEST_CHECK(cfl_kvlist_insert_string(input, "name", "dummy") == 0);
    TEST_CHECK(cfl_kvlist_insert_string(input, "alias", "dummy1") == 0);
    TEST_CHECK(cfl_array_append(inputs, cfl_variant_create_from_kvlist(input)) == 0);

    input = cfl_kvlist_create();
    TEST_CHECK(input != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(input, "name", "dummy") == 0);
    TEST_CHECK(cfl_kvlist_insert_string(input, "alias", "dummy2") == 0);
    TEST_CHECK(cfl_array_append(inputs, cfl_variant_create_from_kvlist(input)) == 0);

    input = cfl_kvlist_create();
    TEST_CHECK(input != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(input, "name", "dummy") == 0);

    routes = cfl_kvlist_create();
    TEST_CHECK(routes != NULL);
    log_routes = cfl_array_create(2);
    TEST_CHECK(log_routes != NULL);

    route = cfl_kvlist_create();
    TEST_CHECK(route != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(route, "name", "topic1") == 0);

    condition = cfl_kvlist_create();
    TEST_CHECK(condition != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(condition, "op", "and") == 0);
    rules = cfl_array_create(1);
    TEST_CHECK(rules != NULL);
    rule = cfl_kvlist_create();
    TEST_CHECK(rule != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(rule, "field", "$topic") == 0);
    TEST_CHECK(cfl_kvlist_insert_string(rule, "op", "eq") == 0);
    TEST_CHECK(cfl_kvlist_insert_string(rule, "value", "topic1") == 0);
    TEST_CHECK(cfl_array_append(rules, cfl_variant_create_from_kvlist(rule)) == 0);
    TEST_CHECK(cfl_kvlist_insert_array(condition, "rules", rules) == 0);
    outputs = cfl_array_create(1);
    TEST_CHECK(outputs != NULL);
    TEST_CHECK(cfl_kvlist_insert_kvlist(route, "condition", condition) == 0);

    TEST_CHECK(cfl_array_append_string(outputs, "stdout1") == 0);
    to = cfl_kvlist_create();
    TEST_CHECK(to != NULL);
    TEST_CHECK(cfl_kvlist_insert_array(to, "outputs", outputs) == 0);
    TEST_CHECK(cfl_kvlist_insert_kvlist(route, "to", to) == 0);
    TEST_CHECK(cfl_array_append(log_routes, cfl_variant_create_from_kvlist(route)) == 0);

    route = cfl_kvlist_create();
    TEST_CHECK(route != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(route, "name", "topic2") == 0);

    condition = cfl_kvlist_create();
    TEST_CHECK(condition != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(condition, "op", "and") == 0);
    rules = cfl_array_create(1);
    TEST_CHECK(rules != NULL);
    rule = cfl_kvlist_create();
    TEST_CHECK(rule != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(rule, "field", "$topic") == 0);
    TEST_CHECK(cfl_kvlist_insert_string(rule, "op", "eq") == 0);
    TEST_CHECK(cfl_kvlist_insert_string(rule, "value", "topic2") == 0);
    TEST_CHECK(cfl_array_append(rules, cfl_variant_create_from_kvlist(rule)) == 0);
    TEST_CHECK(cfl_kvlist_insert_array(condition, "rules", rules) == 0);
    outputs = cfl_array_create(1);
    TEST_CHECK(outputs != NULL);
    TEST_CHECK(cfl_kvlist_insert_kvlist(route, "condition", condition) == 0);

    TEST_CHECK(cfl_array_append_string(outputs, "stdout2") == 0);
    to = cfl_kvlist_create();
    TEST_CHECK(to != NULL);
    TEST_CHECK(cfl_kvlist_insert_array(to, "outputs", outputs) == 0);
    TEST_CHECK(cfl_kvlist_insert_kvlist(route, "to", to) == 0);
    TEST_CHECK(cfl_array_append(log_routes, cfl_variant_create_from_kvlist(route)) == 0);

    TEST_CHECK(cfl_kvlist_insert_array(routes, "logs", log_routes) == 0);
    TEST_CHECK(cfl_kvlist_insert_kvlist(input, "routes", routes) == 0);
    TEST_CHECK(cfl_array_append(inputs, cfl_variant_create_from_kvlist(input)) == 0);

    return cfl_variant_create_from_array(inputs);
}
void test_router_config_parse_basic()
{
    struct cfl_list routes;
    struct cfl_variant *inputs;
    struct flb_cf *cf;
    struct flb_input_routes *input_routes;
    struct flb_route *first_route;
    struct flb_route *second_route;
    struct flb_route_output *output;
    struct flb_route_condition_rule *rule;
    struct cfl_list *head;
    struct cfl_list *route_head;
    int idx;
    int ret;
    static const char *expected_values[] = {"error", "0.1", "5"};

    cfl_list_init(&routes);

    inputs = create_inputs_variant();
    TEST_CHECK(inputs != NULL);
    if (!inputs) {
        return;
    }

    cf = cf_from_inputs_variant(inputs);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        cfl_variant_destroy(inputs);
        return;
    }

    ret = flb_router_config_parse(cf, &routes, NULL);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(cfl_list_size(&routes) == 1);
        head = routes.next;
        input_routes = cfl_list_entry(head, struct flb_input_routes, _head);
        TEST_CHECK(strcmp(input_routes->input_name, "opentelemetry") == 0);
        TEST_CHECK(cfl_list_size(&input_routes->processors) == 1);
        TEST_CHECK(cfl_list_size(&input_routes->routes) == 2);

        route_head = input_routes->routes.next;
        first_route = cfl_list_entry(route_head, struct flb_route, _head);
        TEST_CHECK(strcmp(first_route->name, "error_logs") == 0);
        TEST_CHECK(first_route->signals == FLB_ROUTER_SIGNAL_LOGS);
        TEST_CHECK(first_route->condition != NULL);

        idx = 0;
        cfl_list_foreach(head, &first_route->condition->rules) {
            rule = cfl_list_entry(head, struct flb_route_condition_rule, _head);
            if (TEST_CHECK(idx < 3) && TEST_CHECK(rule->value != NULL)) {
                if (!TEST_CHECK(strcmp(rule->value, expected_values[idx]) == 0)) {
                    TEST_MSG("rule %d: expected %s, got %s",
                             idx, expected_values[idx], rule->value);
                }
            }
            idx++;
        }
        TEST_CHECK(idx == 3);

        TEST_CHECK(cfl_list_size(&first_route->outputs) == 1);
        output = cfl_list_entry(first_route->outputs.next,
                                struct flb_route_output, _head);
        TEST_CHECK(strcmp(output->name, "loki") == 0);

        route_head = route_head->next;
        second_route = cfl_list_entry(route_head, struct flb_route, _head);
        TEST_CHECK(second_route->condition != NULL);
        TEST_CHECK(second_route->condition->is_default == FLB_TRUE);
        TEST_CHECK(cfl_list_size(&second_route->outputs) == 1);
        TEST_CHECK(second_route->signals == FLB_ROUTER_SIGNAL_LOGS);
        output = cfl_list_entry(second_route->outputs.next,
                                struct flb_route_output, _head);
        TEST_CHECK(strcmp(output->fallback, "s3_backup") == 0);

        flb_router_routes_destroy(&routes);
    }

    if (ret != 0) {
        cfl_list_init(&routes);
    }

    flb_cf_destroy(cf);
    cfl_variant_destroy(inputs);
}

void test_router_config_duplicate_route()
{
    struct cfl_list routes;
    struct cfl_variant *inputs;
    struct flb_cf *cf;
    int ret;

    cfl_list_init(&routes);

    inputs = create_duplicate_route_inputs();
    TEST_CHECK(inputs != NULL);
    if (!inputs) {
        return;
    }

    cf = cf_from_inputs_variant(inputs);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        cfl_variant_destroy(inputs);
        return;
    }

    ret = flb_router_config_parse(cf, &routes, NULL);
    TEST_CHECK(ret != 0);
    TEST_CHECK(cfl_list_is_empty(&routes) == 1);

    flb_cf_destroy(cf);
    cfl_variant_destroy(inputs);
}

void test_router_config_parse_file_basic()
{
    struct cfl_list routes;
    struct flb_cf *cf;
    struct flb_input_routes *input_routes;
    struct cfl_list *routes_head;
    struct cfl_list *route_head;
    struct flb_route *route;
    struct flb_route_output *output;
    int seen_error;
    int seen_metrics;
    int seen_default;
    int ret;

    cf = load_cf_from_yaml(FLB_ROUTER_TEST_FILE("basic.yaml"));
    TEST_CHECK(cf != NULL);
    if (!cf) {
        return;
    }

    cfl_list_init(&routes);
    seen_error = FLB_FALSE;
    seen_metrics = FLB_FALSE;
    seen_default = FLB_FALSE;

    ret = flb_router_config_parse(cf, &routes, NULL);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        routes_head = routes.next;
        input_routes = cfl_list_entry(routes_head, struct flb_input_routes, _head);
        TEST_CHECK(strcmp(input_routes->input_name, "opentelemetry") == 0);
        TEST_CHECK(cfl_list_size(&input_routes->routes) == 3);

        cfl_list_foreach(route_head, &input_routes->routes) {
            route = cfl_list_entry(route_head, struct flb_route, _head);
            if (strcmp(route->name, "error_logs") == 0) {
                seen_error = FLB_TRUE;
                TEST_CHECK(route->signals == FLB_ROUTER_SIGNAL_LOGS);
                output = cfl_list_entry(route->outputs.next,
                                        struct flb_route_output, _head);
                TEST_CHECK(strcmp(output->name, "loki") == 0);
                TEST_CHECK(strcmp(output->fallback, "s3_backup") == 0);
            }
            else if (strcmp(route->name, "metrics_above_threshold") == 0) {
                seen_metrics = FLB_TRUE;
                TEST_CHECK(route->signals == FLB_ROUTER_SIGNAL_METRICS);
            }
            else if (strcmp(route->name, "default") == 0) {
                seen_default = FLB_TRUE;
                TEST_CHECK(route->condition != NULL);
                TEST_CHECK(route->signals == FLB_ROUTER_SIGNAL_LOGS);
                TEST_CHECK(route->condition->is_default == FLB_TRUE);
                output = cfl_list_entry(route->outputs.next,
                                        struct flb_route_output, _head);
                TEST_CHECK(strcmp(output->name, "elasticsearch") == 0);
            }
        }

        TEST_CHECK(seen_error == FLB_TRUE);
        TEST_CHECK(seen_metrics == FLB_TRUE);
        TEST_CHECK(seen_default == FLB_TRUE);

        flb_router_routes_destroy(&routes);
    }

    flb_cf_destroy(cf);
}

void test_router_config_parse_file_multi_signal()
{
    struct cfl_list routes;
    struct flb_cf *cf;
    struct flb_input_routes *input_routes;
    struct flb_route *route;
    struct flb_route_output *output;
    struct cfl_list *route_head;
    struct cfl_list *output_head;
    int seen_multi;
    int seen_default;
    int outputs;
    int ret;

    cf = load_cf_from_yaml(FLB_ROUTER_TEST_FILE("multi_signal.yaml"));
    TEST_CHECK(cf != NULL);
    if (!cf) {
        return;
    }

    cfl_list_init(&routes);
    seen_multi = FLB_FALSE;
    seen_default = FLB_FALSE;

    ret = flb_router_config_parse(cf, &routes, NULL);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        input_routes = cfl_list_entry(routes.next, struct flb_input_routes, _head);
        TEST_CHECK(strcmp(input_routes->input_name, "telemetry") == 0);

        cfl_list_foreach(route_head, &input_routes->routes) {
            route = cfl_list_entry(route_head, struct flb_route, _head);
            if (strcmp(route->name, "service_checkout") == 0) {
                seen_multi = FLB_TRUE;
                TEST_CHECK(route->signals ==
                           (FLB_ROUTER_SIGNAL_LOGS | FLB_ROUTER_SIGNAL_TRACES));
            }
            else if (strcmp(route->name, "catch_all") == 0) {
                seen_default = FLB_TRUE;
                TEST_CHECK(route->condition != NULL &&
                           route->condition->is_default == FLB_TRUE);
                TEST_CHECK(route->signals == FLB_ROUTER_SIGNAL_LOGS);

                outputs = 0;
                cfl_list_foreach(output_head, &route->outputs) {
                    output = cfl_list_entry(output_head, struct flb_route_output, _head);
                    outputs++;
                    if (strcmp(output->name, "s3_archive") == 0) {
                        TEST_CHECK(strcmp(output->fallback, "glacier") == 0);
                    }
                }
                TEST_CHECK(outputs == 2);
            }
        }

        TEST_CHECK(seen_multi == FLB_TRUE);
        TEST_CHECK(seen_default == FLB_TRUE);

        flb_router_routes_destroy(&routes);
    }

    flb_cf_destroy(cf);
}

void test_router_config_parse_file_metrics()
{
    struct cfl_list routes;
    struct flb_cf *cf;
    struct flb_input_routes *input_routes;
    struct flb_route *route;
    struct flb_route_output *output;
    int ret;

    cf = load_cf_from_yaml(FLB_ROUTER_TEST_FILE("metrics.yaml"));
    TEST_CHECK(cf != NULL);
    if (!cf) {
        return;
    }

    cfl_list_init(&routes);

    ret = flb_router_config_parse(cf, &routes, NULL);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        input_routes = cfl_list_entry(routes.next, struct flb_input_routes, _head);
        TEST_CHECK(strcmp(input_routes->input_name, "metrics") == 0);
        TEST_CHECK(cfl_list_size(&input_routes->routes) == 1);

        route = cfl_list_entry(input_routes->routes.next,
                               struct flb_route, _head);
        TEST_CHECK(strcmp(route->name, "cpu_hot") == 0);
        TEST_CHECK(route->signals == FLB_ROUTER_SIGNAL_METRICS);

        output = cfl_list_entry(route->outputs.next,
                                struct flb_route_output, _head);
        TEST_CHECK(strcmp(output->name, "prometheus_remote") == 0);
        TEST_CHECK(strcmp(output->fallback, "s3_backup") == 0);

        flb_router_routes_destroy(&routes);
    }

    flb_cf_destroy(cf);
}

void test_router_config_parse_file_contexts()
{
    struct cfl_list routes;
    struct flb_cf *cf;
    struct flb_input_routes *input_routes;
    struct flb_route *route;
    struct flb_route_condition_rule *rule;
    struct cfl_list *head;
    enum record_context_type expected[3] = {
        RECORD_CONTEXT_METADATA,
        RECORD_CONTEXT_GROUP_ATTRIBUTES,
        RECORD_CONTEXT_OTEL_RESOURCE_ATTRIBUTES
    };
    size_t idx;
    int ret;

    cf = load_cf_from_yaml(FLB_ROUTER_TEST_FILE("context.yaml"));
    TEST_CHECK(cf != NULL);
    if (!cf) {
        return;
    }

    cfl_list_init(&routes);

    ret = flb_router_config_parse(cf, &routes, NULL);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        flb_cf_destroy(cf);
        return;
    }

    input_routes = cfl_list_entry(routes.next, struct flb_input_routes, _head);
    TEST_CHECK(strcmp(input_routes->input_name, "dummy") == 0);

    route = cfl_list_entry(input_routes->routes.next, struct flb_route, _head);
    TEST_CHECK(route->condition != NULL);

    idx = 0;
    cfl_list_foreach(head, &route->condition->rules) {
        rule = cfl_list_entry(head, struct flb_route_condition_rule, _head);
        TEST_CHECK(idx < sizeof(expected) / sizeof(expected[0]));
        if (idx < sizeof(expected) / sizeof(expected[0])) {
            TEST_CHECK(rule->context == expected[idx]);
        }
        idx++;
    }
    TEST_CHECK(idx == sizeof(expected) / sizeof(expected[0]));

    flb_router_routes_destroy(&routes);
    flb_cf_destroy(cf);
}

static void setup_test_instances(struct flb_config *config,
                                 struct flb_input_instance *input,
                                 struct flb_input_plugin *input_plugin,
                                 const char *input_alias,
                                 const char *input_type,
                                 struct flb_output_instance *output,
                                 struct flb_output_plugin *output_plugin,
                                 const char *output_alias,
                                 const char *output_type)
{
    memset(config, 0, sizeof(struct flb_config));
    mk_list_init(&config->inputs);
    mk_list_init(&config->outputs);
    cfl_list_init(&config->input_routes);

    memset(input, 0, sizeof(struct flb_input_instance));
    mk_list_init(&input->_head);
    cfl_list_init(&input->routes_direct);
    cfl_list_init(&input->routes);
    mk_list_init(&input->tasks);
    mk_list_init(&input->chunks);
    mk_list_init(&input->collectors);
    snprintf(input->name, sizeof(input->name), "%s.0", input_type);
    if (input_alias) {
        input->alias = flb_sds_create(input_alias);
        TEST_CHECK(input->alias != NULL);
    }
    else {
        input->alias = NULL;
    }
    input_plugin->name = (char *) input_type;
    input->p = input_plugin;
    mk_list_add(&input->_head, &config->inputs);

    memset(output, 0, sizeof(struct flb_output_instance));
    mk_list_init(&output->_head);
    mk_list_init(&output->properties);
    mk_list_init(&output->net_properties);
    snprintf(output->name, sizeof(output->name), "%s.0", output_type);
    if (output_alias) {
        output->alias = flb_sds_create(output_alias);
        TEST_CHECK(output->alias != NULL);
    }
    else {
        output->alias = NULL;
    }
    output->event_type = FLB_OUTPUT_LOGS;
    output_plugin->name = (char *) output_type;
    output->p = output_plugin;
    mk_list_add(&output->_head, &config->outputs);
}

void test_router_apply_config_success()
{
    struct flb_config config;
    struct flb_input_instance input;
    struct flb_output_instance output;
    struct flb_input_routes input_routes;
    struct flb_route route;
    struct flb_route_output route_output;
    struct flb_input_plugin input_plugin;
    struct flb_output_plugin output_plugin;
    struct flb_router_path *path;

    setup_test_instances(&config, &input, &input_plugin, "dummy", "dummy",
                         &output, &output_plugin, "printme", "stdout");

    memset(&input_routes, 0, sizeof(input_routes));
    cfl_list_init(&input_routes._head);
    cfl_list_init(&input_routes.routes);
    input_routes.input_name = flb_sds_create("dummy");
    input_routes.plugin_name = flb_sds_create("dummy");
    input_routes.has_alias = FLB_FALSE;
    cfl_list_add(&input_routes._head, &config.input_routes);

    memset(&route, 0, sizeof(route));
    cfl_list_init(&route._head);
    cfl_list_init(&route.outputs);
    route.name = flb_sds_create("error_logs");
    route.signals = FLB_ROUTER_SIGNAL_LOGS;
    cfl_list_add(&route._head, &input_routes.routes);

    memset(&route_output, 0, sizeof(route_output));
    cfl_list_init(&route_output._head);
    route_output.name = flb_sds_create("printme");
    cfl_list_add(&route_output._head, &route.outputs);

    TEST_CHECK(flb_router_apply_config(&config) == 0);
    TEST_CHECK(cfl_list_size(&input.routes_direct) == 1);

    path = cfl_list_entry(input.routes_direct.next, struct flb_router_path, _head);
    TEST_CHECK(path->ins == &output);
    TEST_CHECK(route_output.status == FLB_ROUTE_OUTPUT_CONNECTED);
    TEST_CHECK(route_output.used_fallback == FLB_FALSE);

    flb_router_exit(&config);

    flb_sds_destroy(input.alias);
    flb_sds_destroy(output.alias);
    flb_sds_destroy(input_routes.input_name);
    flb_sds_destroy(input_routes.plugin_name);
    flb_sds_destroy(route.name);
    flb_sds_destroy(route_output.name);
}

void test_router_apply_config_missing_output()
{
    struct flb_config config;
    struct flb_input_instance input;
    struct flb_output_instance output;
    struct flb_input_routes input_routes;
    struct flb_route route;
    struct flb_route_output route_output;
    struct flb_input_plugin input_plugin;
    struct flb_output_plugin output_plugin;

    setup_test_instances(&config, &input, &input_plugin, "dummy", "dummy",
                         &output, &output_plugin, "printme", "stdout");

    memset(&input_routes, 0, sizeof(input_routes));
    cfl_list_init(&input_routes._head);
    cfl_list_init(&input_routes.routes);
    input_routes.input_name = flb_sds_create("dummy");
    input_routes.plugin_name = flb_sds_create("dummy");
    input_routes.has_alias = FLB_FALSE;
    cfl_list_add(&input_routes._head, &config.input_routes);

    memset(&route, 0, sizeof(route));
    cfl_list_init(&route._head);
    cfl_list_init(&route.outputs);
    route.name = flb_sds_create("error_logs");
    route.signals = FLB_ROUTER_SIGNAL_LOGS;
    cfl_list_add(&route._head, &input_routes.routes);

    memset(&route_output, 0, sizeof(route_output));
    cfl_list_init(&route_output._head);
    route_output.name = flb_sds_create("unknown");
    cfl_list_add(&route_output._head, &route.outputs);

    TEST_CHECK(flb_router_apply_config(&config) == 0);

    /* When output is missing, no routes should be created */
    TEST_CHECK(cfl_list_is_empty(&input.routes_direct));
    TEST_CHECK(route_output.status == FLB_ROUTE_OUTPUT_NOT_FOUND);

    flb_router_exit(&config);

    flb_sds_destroy(input.alias);
    flb_sds_destroy(output.alias);
    flb_sds_destroy(input_routes.input_name);
    flb_sds_destroy(input_routes.plugin_name);
    flb_sds_destroy(route.name);
    flb_sds_destroy(route_output.name);
}

void test_router_apply_config_rejects_incompatible_output_signal()
{
    struct flb_config config;
    struct flb_input_instance input;
    struct flb_output_instance output;
    struct flb_input_routes input_routes;
    struct flb_route route;
    struct flb_route_output route_output;
    struct flb_input_plugin input_plugin;
    struct flb_output_plugin output_plugin;

    setup_test_instances(&config, &input, &input_plugin, "dummy", "dummy",
                         &output, &output_plugin, "printme", "stdout");

    memset(&input_routes, 0, sizeof(input_routes));
    cfl_list_init(&input_routes._head);
    cfl_list_init(&input_routes.routes);
    input_routes.input_name = flb_sds_create("dummy");
    input_routes.plugin_name = flb_sds_create("dummy");
    input_routes.has_alias = FLB_FALSE;
    cfl_list_add(&input_routes._head, &config.input_routes);

    memset(&route, 0, sizeof(route));
    cfl_list_init(&route._head);
    cfl_list_init(&route.outputs);
    route.name = flb_sds_create("metrics_only");
    route.signals = FLB_ROUTER_SIGNAL_METRICS;
    cfl_list_add(&route._head, &input_routes.routes);

    memset(&route_output, 0, sizeof(route_output));
    cfl_list_init(&route_output._head);
    route_output.name = flb_sds_create("printme");
    cfl_list_add(&route_output._head, &route.outputs);

    TEST_CHECK(flb_router_apply_config(&config) == 0);
    TEST_CHECK(cfl_list_is_empty(&input.routes_direct));
    TEST_CHECK(route_output.status == FLB_ROUTE_OUTPUT_SIGNAL_NOT_SUPPORTED);

    flb_router_exit(&config);

    flb_sds_destroy(input.alias);
    flb_sds_destroy(output.alias);
    flb_sds_destroy(input_routes.input_name);
    flb_sds_destroy(input_routes.plugin_name);
    flb_sds_destroy(route.name);
    flb_sds_destroy(route_output.name);
}

void test_router_apply_config_uses_input_alias()
{
    struct flb_config config;
    struct flb_input_instance input_one;
    struct flb_input_instance input_two;
    struct flb_output_instance output_one;
    struct flb_output_instance output_two;
    struct flb_input_routes routes_one;
    struct flb_input_routes routes_two;
    struct flb_route route_one;
    struct flb_route route_two;
    struct flb_route_output route_output_one;
    struct flb_route_output route_output_two;
    struct flb_input_plugin input_plugin;
    struct flb_output_plugin output_plugin_one;
    struct flb_output_plugin output_plugin_two;
    struct flb_router_path *path;

    memset(&config, 0, sizeof(config));
    mk_list_init(&config.inputs);
    mk_list_init(&config.outputs);
    cfl_list_init(&config.input_routes);

    memset(&input_one, 0, sizeof(input_one));
    mk_list_init(&input_one._head);
    cfl_list_init(&input_one.routes_direct);
    cfl_list_init(&input_one.routes);
    mk_list_init(&input_one.tasks);
    mk_list_init(&input_one.chunks);
    mk_list_init(&input_one.collectors);
    snprintf(input_one.name, sizeof(input_one.name), "dummy.0");
    input_one.alias = flb_sds_create("input_one");
    input_one.p = &input_plugin;
    input_one.config = &config;
    mk_list_add(&input_one._head, &config.inputs);

    memset(&input_two, 0, sizeof(input_two));
    mk_list_init(&input_two._head);
    cfl_list_init(&input_two.routes_direct);
    cfl_list_init(&input_two.routes);
    mk_list_init(&input_two.tasks);
    mk_list_init(&input_two.chunks);
    mk_list_init(&input_two.collectors);
    snprintf(input_two.name, sizeof(input_two.name), "dummy.1");
    input_two.alias = flb_sds_create("input_two");
    input_two.p = &input_plugin;
    input_two.config = &config;
    mk_list_add(&input_two._head, &config.inputs);

    memset(&input_plugin, 0, sizeof(input_plugin));
    input_plugin.name = "dummy";

    memset(&output_one, 0, sizeof(output_one));
    mk_list_init(&output_one._head);
    mk_list_init(&output_one.properties);
    mk_list_init(&output_one.net_properties);
    snprintf(output_one.name, sizeof(output_one.name), "stdout.0");
    output_one.alias = flb_sds_create("print_one");
    output_one.event_type = FLB_OUTPUT_LOGS;
    output_one.p = &output_plugin_one;
    mk_list_add(&output_one._head, &config.outputs);

    memset(&output_two, 0, sizeof(output_two));
    mk_list_init(&output_two._head);
    mk_list_init(&output_two.properties);
    mk_list_init(&output_two.net_properties);
    snprintf(output_two.name, sizeof(output_two.name), "stdout.1");
    output_two.alias = flb_sds_create("print_two");
    output_two.event_type = FLB_OUTPUT_LOGS;
    output_two.p = &output_plugin_two;
    mk_list_add(&output_two._head, &config.outputs);

    memset(&output_plugin_one, 0, sizeof(output_plugin_one));
    output_plugin_one.name = "stdout";
    memset(&output_plugin_two, 0, sizeof(output_plugin_two));
    output_plugin_two.name = "stdout";

    memset(&routes_one, 0, sizeof(routes_one));
    cfl_list_init(&routes_one._head);
    cfl_list_init(&routes_one.routes);
    routes_one.input_name = flb_sds_create("input_one");
    routes_one.plugin_name = flb_sds_create("dummy");
    routes_one.has_alias = FLB_TRUE;
    cfl_list_add(&routes_one._head, &config.input_routes);

    memset(&route_one, 0, sizeof(route_one));
    cfl_list_init(&route_one._head);
    cfl_list_init(&route_one.outputs);
    route_one.name = flb_sds_create("route_one");
    route_one.signals = FLB_ROUTER_SIGNAL_LOGS;
    cfl_list_add(&route_one._head, &routes_one.routes);

    memset(&route_output_one, 0, sizeof(route_output_one));
    cfl_list_init(&route_output_one._head);
    route_output_one.name = flb_sds_create("print_one");
    cfl_list_add(&route_output_one._head, &route_one.outputs);

    memset(&routes_two, 0, sizeof(routes_two));
    cfl_list_init(&routes_two._head);
    cfl_list_init(&routes_two.routes);
    routes_two.input_name = flb_sds_create("input_two");
    routes_two.plugin_name = flb_sds_create("dummy");
    routes_two.has_alias = FLB_TRUE;
    cfl_list_add(&routes_two._head, &config.input_routes);

    memset(&route_two, 0, sizeof(route_two));
    cfl_list_init(&route_two._head);
    cfl_list_init(&route_two.outputs);
    route_two.name = flb_sds_create("route_two");
    route_two.signals = FLB_ROUTER_SIGNAL_LOGS;
    cfl_list_add(&route_two._head, &routes_two.routes);

    memset(&route_output_two, 0, sizeof(route_output_two));
    cfl_list_init(&route_output_two._head);
    route_output_two.name = flb_sds_create("print_two");
    cfl_list_add(&route_output_two._head, &route_two.outputs);

    TEST_CHECK(flb_router_apply_config(&config) == 0);

    TEST_CHECK(cfl_list_size(&input_one.routes_direct) == 1);
    path = cfl_list_entry(input_one.routes_direct.next, struct flb_router_path, _head);
    TEST_CHECK(path->ins == &output_one);

    TEST_CHECK(cfl_list_size(&input_two.routes_direct) == 1);
    path = cfl_list_entry(input_two.routes_direct.next, struct flb_router_path, _head);
    TEST_CHECK(path->ins == &output_two);

    flb_router_exit(&config);

    flb_sds_destroy(input_one.alias);
    flb_sds_destroy(input_two.alias);
    flb_sds_destroy(output_one.alias);
    flb_sds_destroy(output_two.alias);
    flb_sds_destroy(routes_one.input_name);
    flb_sds_destroy(routes_one.plugin_name);
    flb_sds_destroy(routes_two.input_name);
    flb_sds_destroy(routes_two.plugin_name);
    flb_sds_destroy(route_one.name);
    flb_sds_destroy(route_two.name);
    flb_sds_destroy(route_output_one.name);
    flb_sds_destroy(route_output_two.name);
}

void test_router_apply_config_distinct_instances_without_alias()
{
    struct flb_config config;
    struct flb_input_instance input_one;
    struct flb_input_instance input_two;
    struct flb_output_instance output_one;
    struct flb_output_instance output_two;
    struct flb_input_routes routes_one;
    struct flb_input_routes routes_two;
    struct flb_route route_one;
    struct flb_route route_two;
    struct flb_route_output route_output_one;
    struct flb_route_output route_output_two;
    struct flb_input_plugin input_plugin;
    struct flb_output_plugin output_plugin_one;
    struct flb_output_plugin output_plugin_two;
    struct flb_router_path *path;

    memset(&config, 0, sizeof(config));
    mk_list_init(&config.inputs);
    mk_list_init(&config.outputs);
    cfl_list_init(&config.input_routes);

    memset(&input_one, 0, sizeof(input_one));
    mk_list_init(&input_one._head);
    cfl_list_init(&input_one.routes_direct);
    cfl_list_init(&input_one.routes);
    mk_list_init(&input_one.tasks);
    mk_list_init(&input_one.chunks);
    mk_list_init(&input_one.collectors);
    snprintf(input_one.name, sizeof(input_one.name), "dummy.0");
    input_one.p = &input_plugin;
    input_one.config = &config;
    mk_list_add(&input_one._head, &config.inputs);

    memset(&input_two, 0, sizeof(input_two));
    mk_list_init(&input_two._head);
    cfl_list_init(&input_two.routes_direct);
    cfl_list_init(&input_two.routes);
    mk_list_init(&input_two.tasks);
    mk_list_init(&input_two.chunks);
    mk_list_init(&input_two.collectors);
    snprintf(input_two.name, sizeof(input_two.name), "dummy.1");
    input_two.p = &input_plugin;
    input_two.config = &config;
    mk_list_add(&input_two._head, &config.inputs);

    memset(&input_plugin, 0, sizeof(input_plugin));
    input_plugin.name = "dummy";

    memset(&output_one, 0, sizeof(output_one));
    mk_list_init(&output_one._head);
    mk_list_init(&output_one.properties);
    mk_list_init(&output_one.net_properties);
    snprintf(output_one.name, sizeof(output_one.name), "stdout.0");
    output_one.alias = flb_sds_create("print_one");
    output_one.event_type = FLB_OUTPUT_LOGS;
    output_one.p = &output_plugin_one;
    mk_list_add(&output_one._head, &config.outputs);

    memset(&output_two, 0, sizeof(output_two));
    mk_list_init(&output_two._head);
    mk_list_init(&output_two.properties);
    mk_list_init(&output_two.net_properties);
    snprintf(output_two.name, sizeof(output_two.name), "stdout.1");
    output_two.alias = flb_sds_create("print_two");
    output_two.event_type = FLB_OUTPUT_LOGS;
    output_two.p = &output_plugin_two;
    mk_list_add(&output_two._head, &config.outputs);

    memset(&output_plugin_one, 0, sizeof(output_plugin_one));
    output_plugin_one.name = "stdout";
    memset(&output_plugin_two, 0, sizeof(output_plugin_two));
    output_plugin_two.name = "stdout";

    memset(&routes_one, 0, sizeof(routes_one));
    cfl_list_init(&routes_one._head);
    cfl_list_init(&routes_one.routes);
    routes_one.input_name = flb_sds_create("dummy");
    routes_one.plugin_name = flb_sds_create("dummy");
    routes_one.has_alias = FLB_FALSE;
    cfl_list_add(&routes_one._head, &config.input_routes);

    memset(&route_one, 0, sizeof(route_one));
    cfl_list_init(&route_one._head);
    cfl_list_init(&route_one.outputs);
    route_one.name = flb_sds_create("route_one");
    route_one.signals = FLB_ROUTER_SIGNAL_LOGS;
    cfl_list_add(&route_one._head, &routes_one.routes);

    memset(&route_output_one, 0, sizeof(route_output_one));
    cfl_list_init(&route_output_one._head);
    route_output_one.name = flb_sds_create("print_one");
    cfl_list_add(&route_output_one._head, &route_one.outputs);

    memset(&routes_two, 0, sizeof(routes_two));
    cfl_list_init(&routes_two._head);
    cfl_list_init(&routes_two.routes);
    routes_two.input_name = flb_sds_create("dummy");
    routes_two.plugin_name = flb_sds_create("dummy");
    routes_two.has_alias = FLB_FALSE;
    cfl_list_add(&routes_two._head, &config.input_routes);

    memset(&route_two, 0, sizeof(route_two));
    cfl_list_init(&route_two._head);
    cfl_list_init(&route_two.outputs);
    route_two.name = flb_sds_create("route_two");
    route_two.signals = FLB_ROUTER_SIGNAL_LOGS;
    cfl_list_add(&route_two._head, &routes_two.routes);

    memset(&route_output_two, 0, sizeof(route_output_two));
    cfl_list_init(&route_output_two._head);
    route_output_two.name = flb_sds_create("print_two");
    cfl_list_add(&route_output_two._head, &route_two.outputs);

    TEST_CHECK(flb_router_apply_config(&config) == 0);

    TEST_CHECK(cfl_list_size(&input_one.routes_direct) == 1);
    path = cfl_list_entry(input_one.routes_direct.next, struct flb_router_path, _head);
    TEST_CHECK(path->ins == &output_one);

    TEST_CHECK(cfl_list_size(&input_two.routes_direct) == 1);
    path = cfl_list_entry(input_two.routes_direct.next, struct flb_router_path, _head);
    TEST_CHECK(path->ins == &output_two);

    TEST_CHECK(routes_one.instance == &input_one);
    TEST_CHECK(routes_two.instance == &input_two);

    flb_router_exit(&config);

    flb_sds_destroy(output_one.alias);
    flb_sds_destroy(output_two.alias);
    flb_sds_destroy(routes_one.input_name);
    flb_sds_destroy(routes_one.plugin_name);
    flb_sds_destroy(routes_two.input_name);
    flb_sds_destroy(routes_two.plugin_name);
    flb_sds_destroy(route_one.name);
    flb_sds_destroy(route_two.name);
    flb_sds_destroy(route_output_one.name);
    flb_sds_destroy(route_output_two.name);
}

void test_router_apply_config_routes_bind_to_exact_section_without_alias()
{
    struct flb_config config;
    struct flb_input_instance input_one;
    struct flb_input_instance input_two;
    struct flb_input_instance input_three;
    struct flb_output_instance output_one;
    struct flb_output_instance output_two;
    struct flb_input_plugin input_plugin;
    struct flb_output_plugin output_plugin_one;
    struct flb_output_plugin output_plugin_two;
    struct flb_cf *cf;
    struct cfl_variant *inputs;
    struct flb_input_routes *input_routes;
    struct cfl_list *head;
    struct flb_router_path *path;
    int found_output_one;
    int found_output_two;
    int ret;

    memset(&config, 0, sizeof(config));
    mk_list_init(&config.inputs);
    mk_list_init(&config.outputs);
    cfl_list_init(&config.input_routes);

    memset(&input_plugin, 0, sizeof(input_plugin));
    input_plugin.name = "dummy";

    memset(&input_one, 0, sizeof(input_one));
    mk_list_init(&input_one._head);
    cfl_list_init(&input_one.routes_direct);
    cfl_list_init(&input_one.routes);
    mk_list_init(&input_one.tasks);
    mk_list_init(&input_one.chunks);
    mk_list_init(&input_one.collectors);
    snprintf(input_one.name, sizeof(input_one.name), "dummy.0");
    input_one.alias = flb_sds_create("dummy1");
    input_one.p = &input_plugin;
    input_one.config = &config;
    mk_list_add(&input_one._head, &config.inputs);

    memset(&input_two, 0, sizeof(input_two));
    mk_list_init(&input_two._head);
    cfl_list_init(&input_two.routes_direct);
    cfl_list_init(&input_two.routes);
    mk_list_init(&input_two.tasks);
    mk_list_init(&input_two.chunks);
    mk_list_init(&input_two.collectors);
    snprintf(input_two.name, sizeof(input_two.name), "dummy.1");
    input_two.alias = flb_sds_create("dummy2");
    input_two.p = &input_plugin;
    input_two.config = &config;
    mk_list_add(&input_two._head, &config.inputs);

    memset(&input_three, 0, sizeof(input_three));
    mk_list_init(&input_three._head);
    cfl_list_init(&input_three.routes_direct);
    cfl_list_init(&input_three.routes);
    mk_list_init(&input_three.tasks);
    mk_list_init(&input_three.chunks);
    mk_list_init(&input_three.collectors);
    snprintf(input_three.name, sizeof(input_three.name), "dummy.2");
    input_three.p = &input_plugin;
    input_three.config = &config;
    mk_list_add(&input_three._head, &config.inputs);

    memset(&output_plugin_one, 0, sizeof(output_plugin_one));
    output_plugin_one.name = "stdout";
    memset(&output_plugin_two, 0, sizeof(output_plugin_two));
    output_plugin_two.name = "stdout";

    memset(&output_one, 0, sizeof(output_one));
    mk_list_init(&output_one._head);
    mk_list_init(&output_one.properties);
    mk_list_init(&output_one.net_properties);
    snprintf(output_one.name, sizeof(output_one.name), "stdout.0");
    output_one.alias = flb_sds_create("stdout1");
    output_one.event_type = FLB_OUTPUT_LOGS;
    output_one.p = &output_plugin_one;
    mk_list_add(&output_one._head, &config.outputs);

    memset(&output_two, 0, sizeof(output_two));
    mk_list_init(&output_two._head);
    mk_list_init(&output_two.properties);
    mk_list_init(&output_two.net_properties);
    snprintf(output_two.name, sizeof(output_two.name), "stdout.1");
    output_two.alias = flb_sds_create("stdout2");
    output_two.event_type = FLB_OUTPUT_LOGS;
    output_two.p = &output_plugin_two;
    mk_list_add(&output_two._head, &config.outputs);

    inputs = create_mixed_instance_route_inputs();
    TEST_CHECK(inputs != NULL);
    if (!inputs) {
        goto cleanup;
    }

    cf = cf_from_inputs_variant(inputs);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        cfl_variant_destroy(inputs);
        goto cleanup;
    }

    ret = flb_router_config_parse(cf, &config.input_routes, &config);
    TEST_CHECK(ret == 0);
    TEST_CHECK(cfl_list_size(&config.input_routes) == 1);

    input_routes = cfl_list_entry(config.input_routes.next,
                                  struct flb_input_routes, _head);
    TEST_CHECK(input_routes->instance == &input_three);
    TEST_CHECK(input_routes->has_alias == FLB_FALSE);

    ret = flb_router_apply_config(&config);
    TEST_CHECK(ret == 0);
    TEST_CHECK(cfl_list_is_empty(&input_one.routes_direct));
    TEST_CHECK(cfl_list_is_empty(&input_two.routes_direct));
    TEST_CHECK(cfl_list_size(&input_three.routes_direct) == 2);
    found_output_one = FLB_FALSE;
    found_output_two = FLB_FALSE;

    cfl_list_foreach(head, &input_three.routes_direct) {
        path = cfl_list_entry(head, struct flb_router_path, _head);

        if (path->ins == &output_one) {
            found_output_one = FLB_TRUE;
        }
        else if (path->ins == &output_two) {
            found_output_two = FLB_TRUE;
        }
    }

    TEST_CHECK(found_output_one == FLB_TRUE);
    TEST_CHECK(found_output_two == FLB_TRUE);

    flb_router_exit(&config);
    flb_router_routes_destroy(&config.input_routes);
    flb_cf_destroy(cf);
    cfl_variant_destroy(inputs);

cleanup:
    flb_sds_destroy(input_one.alias);
    flb_sds_destroy(input_two.alias);
    flb_sds_destroy(output_one.alias);
    flb_sds_destroy(output_two.alias);
}

void test_router_route_default_precedence()
{
    struct cfl_list routes;
    struct flb_cf *cf;
    struct flb_input_routes *input_routes;
    struct flb_route *route;
    struct flb_route_output *output;
    struct flb_event_chunk chunk;
    int ret;
    int match;

    cf = flb_cf_yaml_create(NULL, (char *) FLB_ROUTER_TEST_FILE("precedence.yaml"), NULL, 0);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        return;
    }

    cfl_list_init(&routes);

    ret = flb_router_config_parse(cf, &routes, NULL);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        flb_cf_destroy(cf);
        return;
    }

    input_routes = cfl_list_entry(routes.next, struct flb_input_routes, _head);
    TEST_CHECK(strcmp(input_routes->input_name, "lib") == 0);

    route = cfl_list_entry(input_routes->routes.next, struct flb_route, _head);
    TEST_CHECK(route->condition != NULL);
    TEST_CHECK(route->condition->is_default == FLB_TRUE);

    memset(&chunk, 0, sizeof(chunk));
    chunk.type = FLB_EVENT_TYPE_LOGS;

    TEST_CHECK(flb_route_condition_eval(&chunk, NULL, route) == FLB_TRUE);

    output = cfl_list_entry(route->outputs.next, struct flb_route_output, _head);
    TEST_CHECK(strcmp(output->name, "lib_route") == 0);

    match = flb_router_match("lib.input", strlen("lib.input"), "does-not-match", NULL);
    TEST_CHECK(match == FLB_FALSE);

    flb_router_routes_destroy(&routes);
    flb_cf_destroy(cf);
}

static void test_router_condition_eval_logs_metadata_context()
{
    struct flb_route route;
    struct flb_route_condition *condition;
    struct flb_route_condition_rule *rule;
    struct flb_log_event_encoder encoder;
    struct flb_event_chunk chunk;
    struct flb_router_chunk_context context;
    int ret;

    memset(&route, 0, sizeof(route));
    cfl_list_init(&route.outputs);
    cfl_list_init(&route.processors);

    condition = flb_calloc(1, sizeof(struct flb_route_condition));
    TEST_CHECK(condition != NULL);
    if (!condition) {
        return;
    }

    cfl_list_init(&condition->rules);
    condition->op = FLB_COND_OP_AND;
    condition->compiled_status = 0;
    condition->compiled = NULL;
    condition->is_default = FLB_FALSE;

    rule = flb_calloc(1, sizeof(struct flb_route_condition_rule));
    TEST_CHECK(rule != NULL);
    if (!rule) {
        free_route_condition(condition);
        return;
    }

    cfl_list_init(&rule->_head);
    rule->field = flb_sds_create("$source");
    rule->op = flb_sds_create("eq");
    rule->value = flb_sds_create("app");
    rule->context = RECORD_CONTEXT_METADATA;
    TEST_CHECK(rule->field != NULL && rule->op != NULL && rule->value != NULL);
    if (!rule->field || !rule->op || !rule->value) {
        if (rule->field) {
            flb_sds_destroy(rule->field);
        }
        if (rule->op) {
            flb_sds_destroy(rule->op);
        }
        if (rule->value) {
            flb_sds_destroy(rule->value);
        }
        flb_free(rule);
        free_route_condition(condition);
        return;
    }

    cfl_list_add(&rule->_head, &condition->rules);

    route.condition = condition;
    route.signals = FLB_ROUTER_SIGNAL_LOGS;

    flb_router_chunk_context_init(&context);

    ret = build_log_chunk_with_metadata("source", "app", "level", "info",
                                        &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_TRUE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    ret = build_log_chunk_with_metadata("source", "other", "level", "info",
                                        &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_FALSE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    flb_router_chunk_context_destroy(&context);
    free_route_condition(condition);
}

static void test_router_condition_eval_logs_group_context()
{
    struct flb_route route;
    struct flb_route_condition *condition;
    struct flb_route_condition_rule *rule;
    struct flb_log_event_encoder encoder;
    struct flb_event_chunk chunk;
    struct flb_router_chunk_context context;
    int ret;

    memset(&route, 0, sizeof(route));
    cfl_list_init(&route.outputs);
    cfl_list_init(&route.processors);

    condition = flb_calloc(1, sizeof(struct flb_route_condition));
    TEST_CHECK(condition != NULL);
    if (!condition) {
        return;
    }

    cfl_list_init(&condition->rules);
    condition->op = FLB_COND_OP_AND;
    condition->compiled_status = 0;
    condition->compiled = NULL;
    condition->is_default = FLB_FALSE;

    rule = flb_calloc(1, sizeof(struct flb_route_condition_rule));
    TEST_CHECK(rule != NULL);
    if (!rule) {
        free_route_condition(condition);
        return;
    }

    cfl_list_init(&rule->_head);
    rule->field = flb_sds_create("$tenant");
    rule->op = flb_sds_create("eq");
    rule->value = flb_sds_create("acme");
    rule->context = RECORD_CONTEXT_GROUP_METADATA;
    TEST_CHECK(rule->field != NULL && rule->op != NULL && rule->value != NULL);
    if (!rule->field || !rule->op || !rule->value) {
        if (rule->field) {
            flb_sds_destroy(rule->field);
        }
        if (rule->op) {
            flb_sds_destroy(rule->op);
        }
        if (rule->value) {
            flb_sds_destroy(rule->value);
        }
        flb_free(rule);
        free_route_condition(condition);
        return;
    }

    cfl_list_add(&rule->_head, &condition->rules);

    route.condition = condition;
    route.signals = FLB_ROUTER_SIGNAL_LOGS;

    flb_router_chunk_context_init(&context);

    ret = build_log_group_chunk("tenant", "acme", "service", "frontend",
                                "message", "hello", &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_TRUE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    ret = build_log_group_chunk("tenant", "other", "service", "frontend",
                                "message", "hello", &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_FALSE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    flb_router_chunk_context_destroy(&context);
    free_route_condition(condition);

    /* Group attributes context */
    memset(&route, 0, sizeof(route));
    cfl_list_init(&route.outputs);
    cfl_list_init(&route.processors);

    condition = flb_calloc(1, sizeof(struct flb_route_condition));
    TEST_CHECK(condition != NULL);
    if (!condition) {
        return;
    }

    cfl_list_init(&condition->rules);
    condition->op = FLB_COND_OP_AND;
    condition->compiled_status = 0;
    condition->compiled = NULL;
    condition->is_default = FLB_FALSE;

    rule = flb_calloc(1, sizeof(struct flb_route_condition_rule));
    TEST_CHECK(rule != NULL);
    if (!rule) {
        free_route_condition(condition);
        return;
    }

    cfl_list_init(&rule->_head);
    rule->field = flb_sds_create("$service");
    rule->op = flb_sds_create("eq");
    rule->value = flb_sds_create("frontend");
    rule->context = RECORD_CONTEXT_GROUP_ATTRIBUTES;
    TEST_CHECK(rule->field != NULL && rule->op != NULL && rule->value != NULL);
    if (!rule->field || !rule->op || !rule->value) {
        if (rule->field) {
            flb_sds_destroy(rule->field);
        }
        if (rule->op) {
            flb_sds_destroy(rule->op);
        }
        if (rule->value) {
            flb_sds_destroy(rule->value);
        }
        flb_free(rule);
        free_route_condition(condition);
        return;
    }

    cfl_list_add(&rule->_head, &condition->rules);

    route.condition = condition;
    route.signals = FLB_ROUTER_SIGNAL_LOGS;

    flb_router_chunk_context_init(&context);

    ret = build_log_group_chunk("tenant", "acme", "service", "frontend",
                                "message", "hello", &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_TRUE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    ret = build_log_group_chunk("tenant", "acme", "service", "backend",
                                "message", "hello", &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_FALSE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    flb_router_chunk_context_destroy(&context);
    free_route_condition(condition);
}

static void test_router_condition_eval_logs_otel_contexts()
{
    struct flb_route route;
    struct flb_route_condition *condition;
    struct flb_route_condition_rule *rule;
    struct flb_log_event_encoder encoder;
    struct flb_event_chunk chunk;
    struct flb_router_chunk_context context;
    int ret;

    flb_router_chunk_context_init(&context);

    /* Resource attributes context */
    memset(&route, 0, sizeof(route));
    cfl_list_init(&route.outputs);
    cfl_list_init(&route.processors);

    condition = flb_calloc(1, sizeof(struct flb_route_condition));
    TEST_CHECK(condition != NULL);
    if (!condition) {
        flb_router_chunk_context_destroy(&context);
        return;
    }

    cfl_list_init(&condition->rules);
    condition->op = FLB_COND_OP_AND;
    condition->compiled_status = 0;
    condition->compiled = NULL;
    condition->is_default = FLB_FALSE;

    rule = flb_calloc(1, sizeof(struct flb_route_condition_rule));
    TEST_CHECK(rule != NULL);
    if (!rule) {
        free_route_condition(condition);
        flb_router_chunk_context_destroy(&context);
        return;
    }

    cfl_list_init(&rule->_head);
    rule->field = flb_sds_create("$service['name']");
    rule->op = flb_sds_create("eq");
    rule->value = flb_sds_create("backend");
    rule->context = RECORD_CONTEXT_OTEL_RESOURCE_ATTRIBUTES;
    TEST_CHECK(rule->field != NULL && rule->op != NULL && rule->value != NULL);
    if (!rule->field || !rule->op || !rule->value) {
        if (rule->field) {
            flb_sds_destroy(rule->field);
        }
        if (rule->op) {
            flb_sds_destroy(rule->op);
        }
        if (rule->value) {
            flb_sds_destroy(rule->value);
        }
        flb_free(rule);
        free_route_condition(condition);
        flb_router_chunk_context_destroy(&context);
        return;
    }

    cfl_list_add(&rule->_head, &condition->rules);

    route.condition = condition;
    route.signals = FLB_ROUTER_SIGNAL_LOGS;

    ret = build_log_chunk_with_otel("backend", "demo", "1.0.0",
                                    "scope.attr", "enabled",
                                    &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_TRUE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    ret = build_log_chunk_with_otel("api", "demo", "1.0.0",
                                    "scope.attr", "enabled",
                                    &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_FALSE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    free_route_condition(condition);

    /* Scope metadata context */
    memset(&route, 0, sizeof(route));
    cfl_list_init(&route.outputs);
    cfl_list_init(&route.processors);

    condition = flb_calloc(1, sizeof(struct flb_route_condition));
    TEST_CHECK(condition != NULL);
    if (!condition) {
        flb_router_chunk_context_destroy(&context);
        return;
    }

    cfl_list_init(&condition->rules);
    condition->op = FLB_COND_OP_AND;
    condition->compiled_status = 0;
    condition->compiled = NULL;
    condition->is_default = FLB_FALSE;

    rule = flb_calloc(1, sizeof(struct flb_route_condition_rule));
    TEST_CHECK(rule != NULL);
    if (!rule) {
        free_route_condition(condition);
        flb_router_chunk_context_destroy(&context);
        return;
    }

    cfl_list_init(&rule->_head);
    rule->field = flb_sds_create("$name");
    rule->op = flb_sds_create("eq");
    rule->value = flb_sds_create("demo");
    rule->context = RECORD_CONTEXT_OTEL_SCOPE_METADATA;
    TEST_CHECK(rule->field != NULL && rule->op != NULL && rule->value != NULL);
    if (!rule->field || !rule->op || !rule->value) {
        if (rule->field) {
            flb_sds_destroy(rule->field);
        }
        if (rule->op) {
            flb_sds_destroy(rule->op);
        }
        if (rule->value) {
            flb_sds_destroy(rule->value);
        }
        flb_free(rule);
        free_route_condition(condition);
        flb_router_chunk_context_destroy(&context);
        return;
    }

    cfl_list_add(&rule->_head, &condition->rules);

    route.condition = condition;
    route.signals = FLB_ROUTER_SIGNAL_LOGS;

    ret = build_log_chunk_with_otel("backend", "demo", "1.0.0",
                                    "scope.attr", "enabled",
                                    &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_TRUE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    ret = build_log_chunk_with_otel("backend", "other", "1.0.0",
                                    "scope.attr", "enabled",
                                    &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_FALSE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    free_route_condition(condition);

    /* Scope attributes context */
    memset(&route, 0, sizeof(route));
    cfl_list_init(&route.outputs);
    cfl_list_init(&route.processors);

    condition = flb_calloc(1, sizeof(struct flb_route_condition));
    TEST_CHECK(condition != NULL);
    if (!condition) {
        flb_router_chunk_context_destroy(&context);
        return;
    }

    cfl_list_init(&condition->rules);
    condition->op = FLB_COND_OP_AND;
    condition->compiled_status = 0;
    condition->compiled = NULL;
    condition->is_default = FLB_FALSE;

    rule = flb_calloc(1, sizeof(struct flb_route_condition_rule));
    TEST_CHECK(rule != NULL);
    if (!rule) {
        free_route_condition(condition);
        flb_router_chunk_context_destroy(&context);
        return;
    }

    cfl_list_init(&rule->_head);
    rule->field = flb_sds_create("$scope['attr']");
    rule->op = flb_sds_create("eq");
    rule->value = flb_sds_create("enabled");
    rule->context = RECORD_CONTEXT_OTEL_SCOPE_ATTRIBUTES;
    TEST_CHECK(rule->field != NULL && rule->op != NULL && rule->value != NULL);
    if (!rule->field || !rule->op || !rule->value) {
        if (rule->field) {
            flb_sds_destroy(rule->field);
        }
        if (rule->op) {
            flb_sds_destroy(rule->op);
        }
        if (rule->value) {
            flb_sds_destroy(rule->value);
        }
        flb_free(rule);
        free_route_condition(condition);
        flb_router_chunk_context_destroy(&context);
        return;
    }

    cfl_list_add(&rule->_head, &condition->rules);

    route.condition = condition;
    route.signals = FLB_ROUTER_SIGNAL_LOGS;

    ret = build_log_chunk_with_otel("backend", "demo", "1.0.0",
                                    "scope.attr", "enabled",
                                    &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_TRUE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    ret = build_log_chunk_with_otel("backend", "demo", "1.0.0",
                                    "scope.attr", "disabled",
                                    &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_FALSE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    free_route_condition(condition);
    flb_router_chunk_context_destroy(&context);
}

static void test_router_condition_eval_logs_match()
{
    struct flb_route route;
    struct flb_route_condition *condition;
    struct flb_route_condition_rule *rule;
    struct flb_log_event_encoder encoder;
    struct flb_event_chunk chunk;
    struct flb_router_chunk_context context;
    int ret;

    memset(&route, 0, sizeof(route));
    cfl_list_init(&route.outputs);
    cfl_list_init(&route.processors);

    condition = flb_calloc(1, sizeof(struct flb_route_condition));
    TEST_CHECK(condition != NULL);
    if (!condition) {
        return;
    }

    cfl_list_init(&condition->rules);
    condition->op = FLB_COND_OP_AND;
    condition->compiled_status = 0;
    condition->compiled = NULL;
    condition->is_default = FLB_FALSE;

    rule = flb_calloc(1, sizeof(struct flb_route_condition_rule));
    TEST_CHECK(rule != NULL);
    if (!rule) {
        free_route_condition(condition);
        return;
    }

    cfl_list_init(&rule->_head);
    rule->field = flb_sds_create("$level");
    rule->op = flb_sds_create("eq");
    rule->value = flb_sds_create("error");
    TEST_CHECK(rule->field != NULL && rule->op != NULL && rule->value != NULL);
    if (!rule->field || !rule->op || !rule->value) {
        if (rule->field) {
            flb_sds_destroy(rule->field);
        }
        if (rule->op) {
            flb_sds_destroy(rule->op);
        }
        if (rule->value) {
            flb_sds_destroy(rule->value);
        }
        flb_free(rule);
        free_route_condition(condition);
        return;
    }

    cfl_list_add(&rule->_head, &condition->rules);

    route.condition = condition;
    route.signals = FLB_ROUTER_SIGNAL_LOGS;

    flb_router_chunk_context_init(&context);

    ret = build_log_chunk("error", &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_TRUE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    ret = build_log_chunk("info", &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_FALSE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    flb_router_chunk_context_destroy(&context);
    free_route_condition(condition);
}

static void test_router_condition_eval_logs_in_operator()
{
    struct flb_route route;
    struct flb_route_condition *condition;
    struct flb_route_condition_rule *rule;
    struct flb_log_event_encoder encoder;
    struct flb_event_chunk chunk;
    struct flb_router_chunk_context context;
    int ret;

    memset(&route, 0, sizeof(route));
    cfl_list_init(&route.outputs);
    cfl_list_init(&route.processors);

    condition = flb_calloc(1, sizeof(struct flb_route_condition));
    TEST_CHECK(condition != NULL);
    if (!condition) {
        return;
    }

    cfl_list_init(&condition->rules);
    condition->op = FLB_COND_OP_AND;
    condition->compiled_status = 0;
    condition->compiled = NULL;
    condition->is_default = FLB_FALSE;

    rule = flb_calloc(1, sizeof(struct flb_route_condition_rule));
    TEST_CHECK(rule != NULL);
    if (!rule) {
        free_route_condition(condition);
        return;
    }

    cfl_list_init(&rule->_head);
    rule->field = flb_sds_create("$level");
    rule->op = flb_sds_create("in");
    TEST_CHECK(rule->field != NULL && rule->op != NULL);
    if (!rule->field || !rule->op) {
        if (rule->field) {
            flb_sds_destroy(rule->field);
        }
        if (rule->op) {
            flb_sds_destroy(rule->op);
        }
        flb_free(rule);
        free_route_condition(condition);
        return;
    }

    rule->values_count = 2;
    rule->values = flb_calloc(rule->values_count, sizeof(flb_sds_t));
    TEST_CHECK(rule->values != NULL);
    if (!rule->values) {
        free_route_condition(condition);
        flb_sds_destroy(rule->field);
        flb_sds_destroy(rule->op);
        flb_free(rule);
        return;
    }

    rule->values[0] = flb_sds_create("error");
    rule->values[1] = flb_sds_create("fatal");
    TEST_CHECK(rule->values[0] != NULL && rule->values[1] != NULL);
    if (!rule->values[0] || !rule->values[1]) {
        if (rule->values[0]) {
            flb_sds_destroy(rule->values[0]);
        }
        if (rule->values[1]) {
            flb_sds_destroy(rule->values[1]);
        }
        flb_free(rule->values);
        flb_sds_destroy(rule->field);
        flb_sds_destroy(rule->op);
        flb_free(rule);
        free_route_condition(condition);
        return;
    }

    cfl_list_add(&rule->_head, &condition->rules);

    route.condition = condition;
    route.signals = FLB_ROUTER_SIGNAL_LOGS;

    flb_router_chunk_context_init(&context);

    ret = build_log_chunk("fatal", &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_TRUE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    ret = build_log_chunk("debug", &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_condition_eval_logs(&chunk, &context, &route) == FLB_FALSE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    flb_router_chunk_context_destroy(&context);
    free_route_condition(condition);
}

static void test_router_path_should_route_condition()
{
    struct flb_router_path path;
    struct flb_route route;
    struct flb_route_condition *condition;
    struct flb_route_condition_rule *rule;
    struct flb_log_event_encoder encoder;
    struct flb_event_chunk chunk;
    struct flb_router_chunk_context context;
    int ret;

    memset(&route, 0, sizeof(route));
    cfl_list_init(&route.outputs);
    cfl_list_init(&route.processors);

    condition = flb_calloc(1, sizeof(struct flb_route_condition));
    TEST_CHECK(condition != NULL);
    if (!condition) {
        return;
    }

    cfl_list_init(&condition->rules);
    condition->op = FLB_COND_OP_AND;
    condition->compiled_status = 0;
    condition->compiled = NULL;
    condition->is_default = FLB_FALSE;

    rule = flb_calloc(1, sizeof(struct flb_route_condition_rule));
    TEST_CHECK(rule != NULL);
    if (!rule) {
        free_route_condition(condition);
        return;
    }

    cfl_list_init(&rule->_head);
    rule->field = flb_sds_create("$level");
    rule->op = flb_sds_create("eq");
    rule->value = flb_sds_create("error");
    TEST_CHECK(rule->field != NULL && rule->op != NULL && rule->value != NULL);
    if (!rule->field || !rule->op || !rule->value) {
        if (rule->field) {
            flb_sds_destroy(rule->field);
        }
        if (rule->op) {
            flb_sds_destroy(rule->op);
        }
        if (rule->value) {
            flb_sds_destroy(rule->value);
        }
        flb_free(rule);
        free_route_condition(condition);
        return;
    }

    cfl_list_add(&rule->_head, &condition->rules);

    route.condition = condition;
    route.signals = FLB_ROUTER_SIGNAL_LOGS;

    memset(&path, 0, sizeof(path));
    path.route = &route;

    flb_router_chunk_context_init(&context);

    ret = build_log_chunk("error", &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_router_path_should_route(&chunk, &context, &path) == FLB_TRUE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    ret = build_log_chunk("info", &encoder, &chunk);
    TEST_CHECK(ret == 0);
    if (ret == 0) {
        TEST_CHECK(flb_router_path_should_route(&chunk, &context, &path) == FLB_FALSE);
    }
    flb_router_chunk_context_reset(&context);
    flb_log_event_encoder_destroy(&encoder);

    flb_router_chunk_context_destroy(&context);
    free_route_condition(condition);
}

/* An input is connected to an output once: a later route naming it owns nothing */
void test_router_apply_config_reports_output_status()
{
    struct flb_config config;
    struct flb_input_instance input;
    struct flb_output_instance output;
    struct flb_input_routes input_routes;
    struct flb_route first;
    struct flb_route second;
    struct flb_route_output first_output;
    struct flb_route_output second_output;
    struct flb_route_output fallback_output;
    struct flb_input_plugin input_plugin;
    struct flb_output_plugin output_plugin;

    setup_test_instances(&config, &input, &input_plugin, "dummy", "dummy",
                         &output, &output_plugin, "printme", "stdout");

    memset(&input_routes, 0, sizeof(input_routes));
    cfl_list_init(&input_routes._head);
    cfl_list_init(&input_routes.routes);
    input_routes.input_name = flb_sds_create("dummy");
    input_routes.plugin_name = flb_sds_create("dummy");
    input_routes.has_alias = FLB_FALSE;
    cfl_list_add(&input_routes._head, &config.input_routes);

    memset(&first, 0, sizeof(first));
    cfl_list_init(&first._head);
    cfl_list_init(&first.outputs);
    first.name = flb_sds_create("first");
    first.signals = FLB_ROUTER_SIGNAL_LOGS;
    cfl_list_add(&first._head, &input_routes.routes);

    memset(&second, 0, sizeof(second));
    cfl_list_init(&second._head);
    cfl_list_init(&second.outputs);
    second.name = flb_sds_create("second");
    second.signals = FLB_ROUTER_SIGNAL_LOGS;
    cfl_list_add(&second._head, &input_routes.routes);

    /* resolved through its fallback, since 'unknown' does not exist */
    memset(&fallback_output, 0, sizeof(fallback_output));
    cfl_list_init(&fallback_output._head);
    fallback_output.name = flb_sds_create("unknown");
    fallback_output.fallback = flb_sds_create("printme");
    cfl_list_add(&fallback_output._head, &first.outputs);

    memset(&first_output, 0, sizeof(first_output));
    cfl_list_init(&first_output._head);
    first_output.name = flb_sds_create("printme");
    cfl_list_add(&first_output._head, &first.outputs);

    memset(&second_output, 0, sizeof(second_output));
    cfl_list_init(&second_output._head);
    second_output.name = flb_sds_create("printme");
    cfl_list_add(&second_output._head, &second.outputs);

    TEST_CHECK(fallback_output.status == FLB_ROUTE_OUTPUT_PENDING);
    TEST_CHECK(flb_router_apply_config(&config) == 0);

    TEST_CHECK(cfl_list_size(&input.routes_direct) == 1);
    TEST_CHECK(fallback_output.status == FLB_ROUTE_OUTPUT_CONNECTED);
    TEST_CHECK(fallback_output.used_fallback == FLB_TRUE);
    TEST_CHECK(first_output.status == FLB_ROUTE_OUTPUT_ALREADY_CONNECTED);
    TEST_CHECK(first_output.used_fallback == FLB_FALSE);
    TEST_CHECK(second_output.status == FLB_ROUTE_OUTPUT_ALREADY_CONNECTED);

    flb_router_exit(&config);

    flb_sds_destroy(input.alias);
    flb_sds_destroy(output.alias);
    flb_sds_destroy(input_routes.input_name);
    flb_sds_destroy(input_routes.plugin_name);
    flb_sds_destroy(first.name);
    flb_sds_destroy(second.name);
    flb_sds_destroy(fallback_output.name);
    flb_sds_destroy(fallback_output.fallback);
    flb_sds_destroy(first_output.name);
    flb_sds_destroy(second_output.name);
}

static struct cfl_variant *condition_variant(const char *op, const char *field)
{
    struct cfl_kvlist *condition;
    struct cfl_kvlist *rule;
    struct cfl_array *rules;

    condition = cfl_kvlist_create();
    TEST_CHECK(condition != NULL);
    if (op) {
        TEST_CHECK(cfl_kvlist_insert_string(condition, "op", (char *) op) == 0);
    }
    if (field) {
        rules = cfl_array_create(1);
        rule = cfl_kvlist_create();
        TEST_CHECK(rules != NULL && rule != NULL);
        TEST_CHECK(cfl_kvlist_insert_string(rule, "field", (char *) field) == 0);
        TEST_CHECK(cfl_kvlist_insert_string(rule, "op", "eq") == 0);
        TEST_CHECK(cfl_kvlist_insert_string(rule, "value", "error") == 0);
        TEST_CHECK(cfl_array_append_kvlist(rules, rule) == 0);
        TEST_CHECK(cfl_kvlist_insert_array(condition, "rules", rules) == 0);
    }
    return cfl_variant_create_from_kvlist(condition);
}

/* A condition can be built outside a configuration, with the reason when refused */
static void test_router_condition_create_reports_error()
{
    struct cfl_variant *variant;
    struct flb_route_condition *condition;
    const char *error;

    variant = condition_variant("and", "$level");
    error = "unset";
    condition = flb_router_condition_create(variant, FLB_ROUTER_SIGNAL_LOGS, &error);
    TEST_CHECK(condition != NULL);
    TEST_CHECK(error == NULL);
    if (condition) {
        TEST_CHECK(cfl_list_size(&condition->rules) == 1);
        flb_router_condition_destroy(condition);
    }
    cfl_variant_destroy(variant);

    variant = condition_variant(NULL, NULL);
    error = NULL;
    condition = flb_router_condition_create(variant, FLB_ROUTER_SIGNAL_LOGS, &error);
    TEST_CHECK(condition == NULL);
    TEST_CHECK(error != NULL &&
               strcmp(error, "a condition needs 'rules' or 'default: true'") == 0);
    cfl_variant_destroy(variant);

    variant = condition_variant("xor", "$level");
    error = NULL;
    condition = flb_router_condition_create(variant, FLB_ROUTER_SIGNAL_LOGS, &error);
    TEST_CHECK(condition == NULL);
    TEST_CHECK(error != NULL &&
               strcmp(error, "condition 'op' must be 'and' or 'or'") == 0);
    cfl_variant_destroy(variant);

    /* a rule refused after it was parsed is released with the condition */
    variant = condition_variant(NULL, "$metric.name");
    error = NULL;
    condition = flb_router_condition_create(variant, FLB_ROUTER_SIGNAL_LOGS, &error);
    TEST_CHECK(condition == NULL);
    TEST_CHECK(error != NULL &&
               strcmp(error, "a rule 'field' is not valid for the route signal") == 0);
    cfl_variant_destroy(variant);

    variant = cfl_variant_create_from_string("level");
    error = NULL;
    condition = flb_router_condition_create(variant, FLB_ROUTER_SIGNAL_LOGS, &error);
    TEST_CHECK(condition == NULL);
    TEST_CHECK(error != NULL && strcmp(error, "a condition must be a map") == 0);
    cfl_variant_destroy(variant);

    /* the reason is optional */
    variant = condition_variant(NULL, NULL);
    TEST_CHECK(flb_router_condition_create(variant, FLB_ROUTER_SIGNAL_LOGS, NULL) == NULL);
    cfl_variant_destroy(variant);
}

static void init_test_input_instance(struct flb_config *config,
                                     struct flb_input_instance *input,
                                     struct flb_input_plugin *plugin,
                                     const char *instance_name)
{
    memset(input, 0, sizeof(struct flb_input_instance));
    mk_list_init(&input->_head);
    cfl_list_init(&input->routes_direct);
    cfl_list_init(&input->routes);
    mk_list_init(&input->tasks);
    mk_list_init(&input->chunks);
    mk_list_init(&input->collectors);
    snprintf(input->name, sizeof(input->name), "%s", instance_name);
    input->p = plugin;
    input->config = config;
    mk_list_add(&input->_head, &config->inputs);
}

/*
 * An input instance created through the API before the configuration is
 * loaded occupies the head of config->inputs: the configuration section
 * must not bind to it when it belongs to a different plugin.
 */
void test_router_config_parse_skips_pre_existing_instance()
{
    struct flb_config config;
    struct flb_input_instance pre_existing;
    struct flb_input_instance config_input;
    struct flb_output_instance output;
    struct flb_input_plugin tail_plugin;
    struct flb_input_plugin dummy_plugin;
    struct flb_output_plugin output_plugin;
    struct flb_cf *cf;
    struct cfl_variant *inputs;
    struct flb_input_routes *input_routes;
    int ret;

    memset(&config, 0, sizeof(config));
    mk_list_init(&config.inputs);
    mk_list_init(&config.outputs);
    cfl_list_init(&config.input_routes);

    /* instance created through the API before loading the configuration */
    memset(&tail_plugin, 0, sizeof(tail_plugin));
    tail_plugin.name = "tail";
    init_test_input_instance(&config, &pre_existing, &tail_plugin, "tail.0");

    /* instance created for the configuration input section */
    memset(&dummy_plugin, 0, sizeof(dummy_plugin));
    dummy_plugin.name = "dummy";
    init_test_input_instance(&config, &config_input, &dummy_plugin, "dummy.0");

    memset(&output_plugin, 0, sizeof(output_plugin));
    output_plugin.name = "stdout";
    memset(&output, 0, sizeof(output));
    mk_list_init(&output._head);
    mk_list_init(&output.properties);
    mk_list_init(&output.net_properties);
    snprintf(output.name, sizeof(output.name), "stdout.0");
    output.alias = flb_sds_create("primary");
    output.event_type = FLB_OUTPUT_LOGS;
    output.p = &output_plugin;
    mk_list_add(&output._head, &config.outputs);

    inputs = create_single_route_inputs("dummy", NULL, "primary");
    TEST_CHECK(inputs != NULL);
    if (!inputs) {
        flb_sds_destroy(output.alias);
        return;
    }

    cf = cf_from_inputs_variant(inputs);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        cfl_variant_destroy(inputs);
        flb_sds_destroy(output.alias);
        return;
    }

    ret = flb_router_config_parse(cf, &config.input_routes, &config);
    TEST_CHECK(ret == 0);
    TEST_CHECK(cfl_list_size(&config.input_routes) == 1);

    if (cfl_list_size(&config.input_routes) == 1) {
        input_routes = cfl_list_entry(config.input_routes.next,
                                      struct flb_input_routes, _head);
        /* must bind the config-created instance, not the API instance */
        TEST_CHECK(input_routes->instance == &config_input);
        TEST_CHECK(input_routes->instance != &pre_existing);
    }

    flb_router_routes_destroy(&config.input_routes);
    flb_cf_destroy(cf);
    cfl_variant_destroy(inputs);
    flb_sds_destroy(output.alias);
}

/*
 * When a pre-existing API instance uses the same plugin as the
 * configuration section, the section must still bind the instance that
 * was created for it (the most recently registered one), not the
 * pre-existing instance occupying its positional index.
 */
void test_router_config_parse_pre_existing_same_plugin()
{
    struct flb_config config;
    struct flb_input_instance pre_existing;
    struct flb_input_instance config_input;
    struct flb_output_instance output;
    struct flb_input_plugin dummy_plugin;
    struct flb_output_plugin output_plugin;
    struct flb_cf *cf;
    struct cfl_variant *inputs;
    struct flb_input_routes *input_routes;
    int ret;

    memset(&config, 0, sizeof(config));
    mk_list_init(&config.inputs);
    mk_list_init(&config.outputs);
    cfl_list_init(&config.input_routes);

    memset(&dummy_plugin, 0, sizeof(dummy_plugin));
    dummy_plugin.name = "dummy";

    /* instance created through the API before loading the configuration */
    init_test_input_instance(&config, &pre_existing, &dummy_plugin, "dummy.0");

    /* instance created for the configuration input section */
    init_test_input_instance(&config, &config_input, &dummy_plugin, "dummy.1");

    memset(&output_plugin, 0, sizeof(output_plugin));
    output_plugin.name = "stdout";
    memset(&output, 0, sizeof(output));
    mk_list_init(&output._head);
    mk_list_init(&output.properties);
    mk_list_init(&output.net_properties);
    snprintf(output.name, sizeof(output.name), "stdout.0");
    output.alias = flb_sds_create("primary");
    output.event_type = FLB_OUTPUT_LOGS;
    output.p = &output_plugin;
    mk_list_add(&output._head, &config.outputs);

    inputs = create_single_route_inputs("dummy", NULL, "primary");
    TEST_CHECK(inputs != NULL);
    if (!inputs) {
        flb_sds_destroy(output.alias);
        return;
    }

    cf = cf_from_inputs_variant(inputs);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        cfl_variant_destroy(inputs);
        flb_sds_destroy(output.alias);
        return;
    }

    ret = flb_router_config_parse(cf, &config.input_routes, &config);
    TEST_CHECK(ret == 0);
    TEST_CHECK(cfl_list_size(&config.input_routes) == 1);

    if (cfl_list_size(&config.input_routes) == 1) {
        input_routes = cfl_list_entry(config.input_routes.next,
                                      struct flb_input_routes, _head);
        TEST_CHECK(input_routes->instance == &config_input);
        TEST_CHECK(input_routes->instance != &pre_existing);
    }

    flb_router_routes_destroy(&config.input_routes);
    flb_cf_destroy(cf);
    cfl_variant_destroy(inputs);
    flb_sds_destroy(output.alias);
}

/*
 * The section plugin name must be resolved the same way instance
 * creation resolves it: environment variables expanded and the plugin
 * name matched case-insensitively.
 */
void test_router_config_parse_resolves_env_name()
{
    struct flb_config config;
    struct flb_input_instance config_input;
    struct flb_output_instance output;
    struct flb_input_plugin dummy_plugin;
    struct flb_output_plugin output_plugin;
    struct flb_env *env;
    struct flb_cf *cf;
    struct cfl_variant *inputs;
    struct flb_input_routes *input_routes;
    int ret;

    memset(&config, 0, sizeof(config));
    mk_list_init(&config.inputs);
    mk_list_init(&config.outputs);
    cfl_list_init(&config.input_routes);

    env = flb_env_create();
    TEST_CHECK(env != NULL);
    if (!env) {
        return;
    }
    TEST_CHECK(flb_env_set(env, "INPUT_PLUGIN", "dummy") >= 0);
    config.env = env;

    memset(&dummy_plugin, 0, sizeof(dummy_plugin));
    dummy_plugin.name = "dummy";
    init_test_input_instance(&config, &config_input, &dummy_plugin, "dummy.0");

    memset(&output_plugin, 0, sizeof(output_plugin));
    output_plugin.name = "stdout";
    memset(&output, 0, sizeof(output));
    mk_list_init(&output._head);
    mk_list_init(&output.properties);
    mk_list_init(&output.net_properties);
    snprintf(output.name, sizeof(output.name), "stdout.0");
    output.alias = flb_sds_create("primary");
    output.event_type = FLB_OUTPUT_LOGS;
    output.p = &output_plugin;
    mk_list_add(&output._head, &config.outputs);

    inputs = create_single_route_inputs("${INPUT_PLUGIN}", NULL, "primary");
    TEST_CHECK(inputs != NULL);
    if (!inputs) {
        flb_sds_destroy(output.alias);
        flb_env_destroy(env);
        return;
    }

    cf = cf_from_inputs_variant(inputs);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        cfl_variant_destroy(inputs);
        flb_sds_destroy(output.alias);
        flb_env_destroy(env);
        return;
    }

    ret = flb_router_config_parse(cf, &config.input_routes, &config);
    TEST_CHECK(ret == 0);
    TEST_CHECK(cfl_list_size(&config.input_routes) == 1);

    if (cfl_list_size(&config.input_routes) == 1) {
        input_routes = cfl_list_entry(config.input_routes.next,
                                      struct flb_input_routes, _head);
        TEST_CHECK(input_routes->instance == &config_input);
        TEST_CHECK(strcmp(input_routes->plugin_name, "dummy") == 0);
    }

    flb_router_routes_destroy(&config.input_routes);
    flb_cf_destroy(cf);
    cfl_variant_destroy(inputs);
    flb_sds_destroy(output.alias);
    flb_env_destroy(env);
}

/* plugin names are matched case-insensitively, like instance creation */
void test_router_config_parse_name_case_insensitive()
{
    struct flb_config config;
    struct flb_input_instance config_input;
    struct flb_output_instance output;
    struct flb_input_plugin dummy_plugin;
    struct flb_output_plugin output_plugin;
    struct flb_cf *cf;
    struct cfl_variant *inputs;
    struct flb_input_routes *input_routes;
    int ret;

    memset(&config, 0, sizeof(config));
    mk_list_init(&config.inputs);
    mk_list_init(&config.outputs);
    cfl_list_init(&config.input_routes);

    memset(&dummy_plugin, 0, sizeof(dummy_plugin));
    dummy_plugin.name = "dummy";
    init_test_input_instance(&config, &config_input, &dummy_plugin, "dummy.0");

    memset(&output_plugin, 0, sizeof(output_plugin));
    output_plugin.name = "stdout";
    memset(&output, 0, sizeof(output));
    mk_list_init(&output._head);
    mk_list_init(&output.properties);
    mk_list_init(&output.net_properties);
    snprintf(output.name, sizeof(output.name), "stdout.0");
    output.alias = flb_sds_create("primary");
    output.event_type = FLB_OUTPUT_LOGS;
    output.p = &output_plugin;
    mk_list_add(&output._head, &config.outputs);

    inputs = create_single_route_inputs("DUMMY", NULL, "primary");
    TEST_CHECK(inputs != NULL);
    if (!inputs) {
        flb_sds_destroy(output.alias);
        return;
    }

    cf = cf_from_inputs_variant(inputs);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        cfl_variant_destroy(inputs);
        flb_sds_destroy(output.alias);
        return;
    }

    ret = flb_router_config_parse(cf, &config.input_routes, &config);
    TEST_CHECK(ret == 0);
    TEST_CHECK(cfl_list_size(&config.input_routes) == 1);

    if (cfl_list_size(&config.input_routes) == 1) {
        input_routes = cfl_list_entry(config.input_routes.next,
                                      struct flb_input_routes, _head);
        TEST_CHECK(input_routes->instance == &config_input);
    }

    flb_router_routes_destroy(&config.input_routes);
    flb_cf_destroy(cf);
    cfl_variant_destroy(inputs);
    flb_sds_destroy(output.alias);
}

/* aliases carrying environment variables must bind the right instance */
void test_router_config_parse_resolves_env_alias()
{
    struct flb_config config;
    struct flb_input_instance input_one;
    struct flb_input_instance input_two;
    struct flb_output_instance output;
    struct flb_input_plugin dummy_plugin;
    struct flb_output_plugin output_plugin;
    struct flb_env *env;
    struct flb_cf *cf;
    struct cfl_variant *inputs;
    struct flb_input_routes *input_routes;
    int ret;

    memset(&config, 0, sizeof(config));
    mk_list_init(&config.inputs);
    mk_list_init(&config.outputs);
    cfl_list_init(&config.input_routes);

    env = flb_env_create();
    TEST_CHECK(env != NULL);
    if (!env) {
        return;
    }
    TEST_CHECK(flb_env_set(env, "ROUTE_ALIAS", "second") >= 0);
    config.env = env;

    memset(&dummy_plugin, 0, sizeof(dummy_plugin));
    dummy_plugin.name = "dummy";

    /* pre-existing API instance shifting the positional index */
    init_test_input_instance(&config, &input_one, &dummy_plugin, "dummy.0");
    input_one.alias = flb_sds_create("first");

    init_test_input_instance(&config, &input_two, &dummy_plugin, "dummy.1");
    input_two.alias = flb_sds_create("second");

    memset(&output_plugin, 0, sizeof(output_plugin));
    output_plugin.name = "stdout";
    memset(&output, 0, sizeof(output));
    mk_list_init(&output._head);
    mk_list_init(&output.properties);
    mk_list_init(&output.net_properties);
    snprintf(output.name, sizeof(output.name), "stdout.0");
    output.alias = flb_sds_create("primary");
    output.event_type = FLB_OUTPUT_LOGS;
    output.p = &output_plugin;
    mk_list_add(&output._head, &config.outputs);

    inputs = create_single_route_inputs("dummy", "${ROUTE_ALIAS}", "primary");
    TEST_CHECK(inputs != NULL);
    if (!inputs) {
        flb_sds_destroy(output.alias);
        flb_sds_destroy(input_one.alias);
        flb_sds_destroy(input_two.alias);
        flb_env_destroy(env);
        return;
    }

    cf = cf_from_inputs_variant(inputs);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        cfl_variant_destroy(inputs);
        flb_sds_destroy(output.alias);
        flb_sds_destroy(input_one.alias);
        flb_sds_destroy(input_two.alias);
        flb_env_destroy(env);
        return;
    }

    ret = flb_router_config_parse(cf, &config.input_routes, &config);
    TEST_CHECK(ret == 0);
    TEST_CHECK(cfl_list_size(&config.input_routes) == 1);

    if (cfl_list_size(&config.input_routes) == 1) {
        input_routes = cfl_list_entry(config.input_routes.next,
                                      struct flb_input_routes, _head);
        TEST_CHECK(input_routes->instance == &input_two);
        TEST_CHECK(input_routes->has_alias == FLB_TRUE);
        TEST_CHECK(strcmp(input_routes->input_name, "second") == 0);
    }

    flb_router_routes_destroy(&config.input_routes);
    flb_cf_destroy(cf);
    cfl_variant_destroy(inputs);
    flb_sds_destroy(output.alias);
    flb_sds_destroy(input_one.alias);
    flb_sds_destroy(input_two.alias);
    flb_env_destroy(env);
}

TEST_LIST = {
    { "parse_basic", test_router_config_parse_basic },
    { "duplicate_route", test_router_config_duplicate_route },
    { "parse_basic_file", test_router_config_parse_file_basic },
    { "parse_multi_signal_file", test_router_config_parse_file_multi_signal },
    { "parse_metrics_file", test_router_config_parse_file_metrics },
    { "parse_contexts_file", test_router_config_parse_file_contexts },
    { "apply_config_success", test_router_apply_config_success },
    { "apply_config_missing_output", test_router_apply_config_missing_output },
    { "apply_config_rejects_incompatible_output_signal", test_router_apply_config_rejects_incompatible_output_signal },
    { "apply_config_uses_input_alias", test_router_apply_config_uses_input_alias },
    { "apply_config_distinct_instances_without_alias", test_router_apply_config_distinct_instances_without_alias },
    { "apply_config_routes_bind_to_exact_section_without_alias",
      test_router_apply_config_routes_bind_to_exact_section_without_alias },
    { "parse_skips_pre_existing_instance",
      test_router_config_parse_skips_pre_existing_instance },
    { "parse_pre_existing_same_plugin",
      test_router_config_parse_pre_existing_same_plugin },
    { "parse_resolves_env_name",
      test_router_config_parse_resolves_env_name },
    { "parse_name_case_insensitive",
      test_router_config_parse_name_case_insensitive },
    { "parse_resolves_env_alias",
      test_router_config_parse_resolves_env_alias },
    { "apply_config_reports_output_status", test_router_apply_config_reports_output_status },
    { "route_default_precedence", test_router_route_default_precedence },
    { "condition_create_reports_error", test_router_condition_create_reports_error },
    { "condition_eval_logs_metadata_context", test_router_condition_eval_logs_metadata_context },
    { "condition_eval_logs_group_context", test_router_condition_eval_logs_group_context },
    { "condition_eval_logs_otel_contexts", test_router_condition_eval_logs_otel_contexts },
    { "condition_eval_logs_match", test_router_condition_eval_logs_match },
    { "condition_eval_logs_in_operator", test_router_condition_eval_logs_in_operator },
    { "path_should_route_condition", test_router_path_should_route_condition },
    { 0 }
};
