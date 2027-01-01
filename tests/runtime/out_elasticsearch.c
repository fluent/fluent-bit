/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit.h>
#include "flb_tests_runtime.h"
#include "../include/flb_tests_tmpdir.h"
#include <stdio.h>
#include <stdarg.h>
#include <unistd.h>

/* Test data */
#include "data/es/json_es.h" /* JSON_ES */
#include "../../plugins/out_es/es.h"

static void *cb_check_drop_unrecoverable_records(
                        struct flb_config *config,
                        struct flb_input_instance *ins,
                        void *plugin_context, void *flush_ctx)
{
    struct flb_elasticsearch *ctx = plugin_context;

    (void) config;
    (void) ins;

    TEST_CHECK(ctx->drop_unrecoverable_records == FLB_TRUE);
    return flush_ctx;
}

static void cb_check_http_api_key(void *ctx, int ffd,
                                int res_ret, void *res_data,
                                size_t res_size, void *data)
{
    char *api_key = data;

    TEST_CHECK(api_key != NULL);
    TEST_CHECK(strlen(api_key) > 0);

    TEST_CHECK(strcmp(api_key, "my-api-key-for-elasticsearch") == 0);

    flb_free(res_data);
}


static void cb_check_write_op_index(void *ctx, int ffd,
                                    int res_ret, void *res_data,
                                    size_t res_size, void *data)
{
    char *p;
    char *out_js = res_data;
    char *index_line = "{\"index\":{";

    p = strstr(out_js, index_line);
    TEST_CHECK(p == out_js);

    flb_free(res_data);
}

static void cb_check_write_op_create(void *ctx, int ffd,
                                     int res_ret, void *res_data,
                                     size_t res_size, void *data)
{
    char *p;
    char *out_js = res_data;
    char *index_line = "{\"create\":{";

    p = strstr(out_js, index_line);
    TEST_CHECK(p == out_js);

    flb_free(res_data);
}

static void cb_check_write_op_update(void *ctx, int ffd,
                                     int res_ret, void *res_data,
                                     size_t res_size, void *data)
{
    char *p;
    char *b;
    char *out_js = res_data;
    char *index_line = "{\"update\":{";
    char *body = "{\"doc\":";

    p = strstr(out_js, index_line);
    TEST_CHECK(p == out_js);
    b = strstr(out_js, body);
    TEST_CHECK(b != NULL);

    flb_free(res_data);
}

static void cb_check_write_op_upsert(void *ctx, int ffd,
                                     int res_ret, void *res_data,
                                     size_t res_size, void *data)
{
    char *p;
    char *b;
    char *out_js = res_data;
    char *index_line = "{\"update\":{";
    char *body = "{\"doc_as_upsert\":true,\"doc\":";

    p = strstr(out_js, index_line);
    TEST_CHECK(p == out_js);
    b = strstr(out_js, body);
    TEST_CHECK(b != NULL);

    flb_free(res_data);
}

static void cb_check_index_type(void *ctx, int ffd,
                                int res_ret, void *res_data, size_t res_size,
                                void *data)
{
    char *p;
    char *out_js = res_data;
    char *index_line = "{\"create\":{\"_index\":\"index_test\",\"_type\":\"type_test\"}";

    p = strstr(out_js, index_line);
    TEST_CHECK(p != NULL);

    flb_free(res_data);
}

static void cb_check_node_index_type(void *ctx, int ffd,
                                     int res_ret, void *res_data, size_t res_size,
                                     void *data)
{
    char *index_match;
    char *type_match;
    char *out_js = res_data;
    char *index_line = "\"_index\":\"another_index_test\"";
    char *type_line = "\"_type\":\"another_type_test\"";

    index_match = strstr(out_js, index_line);
    if (!TEST_CHECK(index_match != NULL)) {
        TEST_MSG("Got: %s", out_js);
    }

    type_match = strstr(out_js, type_line);
    if (!TEST_CHECK(type_match != NULL)) {
        TEST_MSG("Got: %s", out_js);
    }

    flb_free(res_data);
}

static void cb_check_logstash_format(void *ctx, int ffd,
                                     int res_ret, void *res_data, size_t res_size,
                                     void *data)
{
    char *p;
    char *out_js = res_data;
    char *index_line = "{\"create\":{\"_index\":\"prefix-2015-11-24\",\"_type\":\"_doc\"}";

    p = strstr(out_js, index_line);
    if(!TEST_CHECK(p != NULL)) {
        TEST_MSG("Got: %s", out_js);
    }
    flb_free(res_data);
}

static void cb_check_logstash_prefix_separator(void *ctx, int ffd,
                                               int res_ret, void *res_data, size_t res_size,
                                               void *data)
{
    char *p;
    char *out_js = res_data;
    char *index_line = "{\"create\":{\"_index\":\"prefixSEP2015-11-24\",\"_type\":\"_doc\"}";

    p = strstr(out_js, index_line);
    if(!TEST_CHECK(p != NULL)) {
        TEST_MSG("Got: %s", out_js);
    }
    flb_free(res_data);
}

static void cb_check_logstash_format_nanos(void *ctx, int ffd,
                                           int res_ret, void *res_data, size_t res_size,
                                           void *data)
{
    char *p;
    char *out_js = res_data;
    char *index_line = "\"@timestamp\":\"2015-11-24T22:15:40.000000000Z\"";

    p = strstr(out_js, index_line);
    TEST_CHECK(p != NULL);
    flb_free(res_data);
}

static void cb_check_tag_key(void *ctx, int ffd,
                             int res_ret, void *res_data, size_t res_size,
                             void *data)
{
    char *p;
    char *out_js = res_data;
    char *record = "\"mytag\":\"test\"";

    p = strstr(out_js, record);
    TEST_CHECK(p != NULL);
    flb_free(res_data);
}

static void cb_check_replace_dots(void *ctx, int ffd,
                                  int res_ret, void *res_data, size_t res_size,
                                  void *data)
{
    char *p;
    char *out_js = res_data;
    char *record = "\"_o_k\":[{\"_b_ar\"";

    p = strstr(out_js, record);
    TEST_CHECK(p != NULL);
    flb_free(res_data);
}

static void cb_check_id_key(void *ctx, int ffd,
                            int res_ret, void *res_data, size_t res_size,
                            void *data)
{
    char *p;
    char *out_js = res_data;
    char *record = "\"_id\":\"some string\""; // see data/es/json_es.h

    p = strstr(out_js, record);
    TEST_CHECK(p != NULL);
    flb_free(res_data);
}

static int count_payload_str(char *buf, size_t size, const char *str)
{
    size_t len = strlen(str);
    size_t i;
    int count = 0;

    for (i = 0; i + len <= size; i++) {
        if (memcmp(buf + i, str, len) == 0) {
            count++;
        }
    }

    return count;
}

static void cb_check_id_key_not_reused(void *ctx, int ffd,
                                       int res_ret, void *res_data,
                                       size_t res_size, void *data)
{
    char *body = res_data;
    char *record = "\"_id\":\"some string\""; // see data/es/json_es.h

    TEST_CHECK(count_payload_str(body, res_size, record) == 1);
    TEST_CHECK(count_payload_str(body, res_size, "\"key_0\":2") > 0);
    flb_free(res_data);
}

static void cb_check_id_key_index_formatted(void *ctx, int ffd,
                                            int res_ret, void *res_data,
                                            size_t res_size, void *data)
{
    char *body = res_data;

    TEST_CHECK(count_payload_str(body, res_size,
                                 "\"_id\":\"some string\"") > 0);
    TEST_CHECK(count_payload_str(body, res_size, "%Y") == 0);
    flb_free(res_data);
}

static void cb_check_generate_id_index_formatted(void *ctx, int ffd,
                                                 int res_ret, void *res_data,
                                                 size_t res_size, void *data)
{
    char *body = res_data;

    TEST_CHECK(count_payload_str(body, res_size, "\"_index\":\"test-") > 0);
    TEST_CHECK(count_payload_str(body, res_size, "%Y") == 0);
    flb_free(res_data);
}

static void cb_check_empty_bulk(void *ctx, int ffd,
                                int res_ret, void *res_data, size_t res_size,
                                void *data)
{
    TEST_CHECK(res_ret == 0);
    TEST_CHECK(res_size == 0);
    flb_free(res_data);
}

void flb_test_write_operation_index()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "write_operation", "index",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_write_op_index,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

void flb_test_write_operation_create()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "write_operation", "create",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_write_op_create,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}


void flb_test_write_operation_update()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "Write_Operation", "Update",
                   "Generate_Id", "True",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_write_op_update,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}


void flb_test_write_operation_upsert()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "Write_Operation", "Upsert",
                   "Generate_Id", "True",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_write_op_upsert,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

void flb_test_null_index()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "index", "",
                   "type", "type_test",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_index_type,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == -1);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

static void check_index_type(char *output_name, int use_properties)
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, output_name, NULL);
    TEST_ASSERT(out_ffd >= 0);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    if (use_properties) {
        flb_output_set(ctx, out_ffd, "index", "index_test", "type", "type_test", NULL);
    }

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_index_type,
                              NULL, NULL);
    TEST_CHECK(ret == 0);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

static void flb_test_index_type(void)
{
    check_index_type("es", FLB_TRUE);
}

static void flb_test_uri_index_type(void)
{
    check_index_type("es://127.0.0.1:9200/index_test/type_test", FLB_FALSE);
}

void flb_test_logstash_format()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "logstash_format", "on",
                   "logstash_prefix", "prefix",
                   "logstash_dateformat", "%Y-%m-%d",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_logstash_format,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

void flb_test_logstash_format_nanos()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "logstash_format", "on",
                   "logstash_prefix", "prefix",
                   "logstash_dateformat", "%Y-%m-%d",
                   "time_key_nanos", "on",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_logstash_format_nanos,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

void flb_test_tag_key()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "include_tag_key", "on",
                   "tag_key", "mytag",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_tag_key,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

void flb_test_replace_dots()
{
    int ret;
    int size = sizeof(JSON_DOTS) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "replace_dots", "on",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_replace_dots,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) JSON_DOTS, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

void flb_test_id_key()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "id_key", "key_2",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_id_key,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

/* https://github.com/fluent/fluent-bit/issues/12986 */
void flb_test_id_key_not_reused()
{
    int ret;
    int size = sizeof(JSON_ES_ID_AND_NO_ID) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "id_key", "key_2",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_id_key_not_reused,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest both records in one push */
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES_ID_AND_NO_ID, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

/* https://github.com/fluent/fluent-bit/issues/12986 */
void flb_test_id_key_index_formatted()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "index", "test-%Y",
                   "id_key", "key_2",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_id_key_index_formatted,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

/* https://github.com/fluent/fluent-bit/issues/12986 */
void flb_test_generate_id_index_formatted()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "index", "test-%Y",
                   "generate_id", "on",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_generate_id_index_formatted,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

/* no check */
static void cb_check_nothing(void *ctx, int ffd,
                            int res_ret, void *res_data, size_t res_size,
                            void *data)
{
    flb_free(res_data);
}

/* https://github.com/fluent/fluent-bit/issues/3905 */
void flb_test_div0()
{
    int ret;
    char record[8000];
    char record_header[] = "[1448403340,{\"key\":\"";
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    int i;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_nothing,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* create json */
    strncpy(&record[0], &record_header[0], strlen(record_header));
    for(i=strlen(record_header); i<sizeof(record)-4; i++) {
        record[i] = 'a';
    }
    record[sizeof(record)-4] = '"';
    record[sizeof(record)-3] = '}';
    record[sizeof(record)-2] = ']';
    record[sizeof(record)-1] = '\0';
    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) &record[0], strlen(record));

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

void flb_test_http_api_key()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    char *api_key = "my-api-key-for-elasticsearch";

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Configure http_api_key */
    flb_output_set(ctx, out_ffd,
                   "http_api_key", api_key,
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_http_api_key,
                              api_key, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}


static void cb_check_long_index(void *ctx, int ffd,
                                int res_ret, void *res_data, size_t res_size,
                                void *data)
{
    char *p;
    char *out_js = res_data;
    char long_index[256] = {0};
    int i;

    for (i=0; i<sizeof(long_index)-1; i++) {
        long_index[i] = '0' + (i%10);
    }

    p = strstr(out_js, &long_index[0]);
    TEST_CHECK(p != NULL);
    flb_free(res_data);
}

/* https://github.com/fluent/fluent-bit/issues/4311 */
void flb_test_long_index()
{
    int ret;
    int size = sizeof(JSON_ES) -1;
    char long_index[256] = {0};
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    int i;

    for (i=0; i<sizeof(long_index)-1; i++) {
        long_index[i] = '0' + (i%10);
    }

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   "generate_id", "true",
                   "index", &long_index[0],
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_long_index,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *)JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

void flb_test_logstash_prefix_separator()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "logstash_format", "on",
                   "logstash_prefix", "prefix",
                   "logstash_prefix_separator", "SEP",
                   "logstash_dateformat", "%Y-%m-%d",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_test(ctx, out_ffd, "formatter",
                              cb_check_logstash_prefix_separator,
                              NULL, NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

static void cb_check_response_success(void *ctx, int ffd,
                                     int res_ret, void *res_data,
                                     size_t res_size, void *data)
{
    TEST_CHECK(res_ret == 1);
}

void flb_test_response_success()
{
    int ret;
    char *response = "{\"took\":1,\"errors\":false,\"items\":[]}";
    int size = 37;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "write_operation", "create",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_http_test(ctx, out_ffd, "response",
                                   cb_check_response_success,
                                   NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    ret = flb_lib_response(ctx, out_ffd, 200, response, size);
    TEST_CHECK(ret == 0);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

void flb_test_response_successes()
{
    int ret;
    char *response = JSON_RESPONSE_SUCCESSES;
    int size = JSON_RESPONSE_SUCCESSES_SIZE;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "write_operation", "create",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_http_test(ctx, out_ffd, "response",
                                   cb_check_response_success,
                                   NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    ret = flb_lib_response(ctx, out_ffd, 200, response, size);
    TEST_CHECK(ret == 0);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

static void cb_check_response_partially_success(void *ctx, int ffd,
                                                int res_ret, void *res_data,
                                                size_t res_size, void *data)
{
    int composed_ret = 0;
    composed_ret |= (1 << 0);
    composed_ret |= (1 << 7);

    TEST_CHECK(res_ret == composed_ret);
    /* Check whether contains a success flag or not */
    TEST_CHECK((res_ret & (1 << 0)));
}

void flb_test_response_partially_success()
{
    int ret;
    char *response = JSON_RESPONSE_PARTIALLY_SUCCESS;
    int size = JSON_RESPONSE_PARTIALLY_SUCCESS_SIZE;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    /* Elasticsearch output */
    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   NULL);

    /* Override defaults of index and type */
    flb_output_set(ctx, out_ffd,
                   "write_operation", "create",
                   NULL);

    /* Enable test mode */
    ret = flb_output_set_http_test(ctx, out_ffd, "response",
                                   cb_check_response_partially_success,
                                   NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* Ingest data sample */
    ret = flb_lib_response(ctx, out_ffd, 200, response, size);
    TEST_CHECK(ret == 0);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

static int create_upstream_file_va(char *path, size_t size,
                                   const char *first_property,
                                   va_list args)
{
#ifndef _WIN32
    int fd;
#else
    FILE *fp;
    size_t written;
#endif
    char *tmp_path;
    size_t content_len;
    const char *property;
    const char *value;
    int ret;
    flb_sds_t content = NULL;
    flb_sds_t tmp_content = NULL;
    const char *base_content =
        "[UPSTREAM]\n"
        "    name es_cluster\n"
        "\n"
        "[NODE]\n"
        "    name es_node_1\n"
        "    host 127.0.0.1\n"
        "    port 9200\n";

    content = flb_sds_create(base_content);
    if (content == NULL) {
        return -1;
    }

    property = first_property;
    while (property != NULL) {
        value = va_arg(args, const char *);
        if (value == NULL) {
            flb_sds_destroy(content);
            return -1;
        }

        tmp_content = flb_sds_printf(&content, "    %s %s\n", property, value);
        if (tmp_content == NULL) {
            if (content != NULL) {
                flb_sds_destroy(content);
            }
            return -1;
        }
        content = tmp_content;

        property = va_arg(args, const char *);
    }

    tmp_path = flb_test_tmpdir_cat("/flb-es-upstream-XXXXXX");
    if (tmp_path == NULL) {
        flb_sds_destroy(content);
        return -1;
    }

    if (strlen(tmp_path) + 1 > size) {
        flb_free(tmp_path);
        flb_sds_destroy(content);
        return -1;
    }

    strncpy(path, tmp_path, size);
    flb_free(tmp_path);

#ifndef _WIN32
    fd = mkstemp(path);
    if (fd == -1) {
        flb_sds_destroy(content);
        return -1;
    }

    content_len = flb_sds_len(content);
    ret = write(fd, content, content_len);
    close(fd);
    flb_sds_destroy(content);
    if (ret != (int) content_len) {
        unlink(path);
        return -1;
    }
#else
    if (_mktemp_s(path, size) != 0) {
        flb_sds_destroy(content);
        return -1;
    }

    fp = fopen(path, "wb");
    if (fp == NULL) {
        flb_sds_destroy(content);
        return -1;
    }

    content_len = flb_sds_len(content);
    written = fwrite(content, 1, content_len, fp);
    ret = fclose(fp);
    flb_sds_destroy(content);
    if (written != content_len || ret != 0) {
        unlink(path);
        return -1;
    }
#endif

    return 0;
}

static flb_ctx_t *create_upstream_test_ctx(char *upstream_file,
                                           size_t upstream_file_size,
                                           int *in_ffd,
                                           int *out_ffd,
                                           const char *first_property, ...)
{
    int ret;
    flb_ctx_t *ctx;
    va_list args;

    va_start(args, first_property);
    ret = create_upstream_file_va(upstream_file, upstream_file_size,
                                  first_property, args);
    va_end(args);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        return NULL;
    }

    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    *in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, *in_ffd, "tag", "test", NULL);

    *out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, *out_ffd,
                   "match", "test",
                   "upstream", upstream_file,
                   NULL);

    return ctx;
}

static void *cb_upstream_flush_ctx(struct flb_config *config,
                                   struct flb_input_instance *ins,
                                   void *plugin_context,
                                   void *flush_ctx)
{
    struct flb_elasticsearch *ctx = plugin_context;

    (void) config;
    (void) ins;
    (void) flush_ctx;

    if (ctx->ha_mode != FLB_TRUE || ctx->ha == NULL) {
        return NULL;
    }

    return flb_upstream_ha_node_get(ctx->ha);
}

void flb_test_upstream_write_operation()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    int in_ffd;
    int out_ffd;
    char upstream_file[256];
    flb_ctx_t *ctx;

    ctx = create_upstream_test_ctx(upstream_file, sizeof(upstream_file),
                                   &in_ffd, &out_ffd,
                                   "write_operation", "upsert",
                                   "generate_id", "on", NULL);
    if (!ctx) {
        return;
    }
    (void) in_ffd;

    flb_output_set(ctx, out_ffd,
                   "write_operation", "create",
                   "generate_id", "off",
                   NULL);

    ret = flb_output_set_test_with_ctx_callback(ctx, out_ffd, "formatter",
                                                cb_check_write_op_upsert,
                                                NULL, NULL,
                                                cb_upstream_flush_ctx);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
    unlink(upstream_file);
}

void flb_test_upstream_update_unsafe_id()
{
    int ret;
    int in_ffd;
    int out_ffd;
    char upstream_file[256];
    char input[] = "[1448403340,{\"key_2\":\"unsafe\\\\id\"}]";
    flb_ctx_t *ctx;

    ctx = create_upstream_test_ctx(upstream_file, sizeof(upstream_file),
                                   &in_ffd, &out_ffd,
                                   "write_operation", "update",
                                   "id_key", "key_2", NULL);
    if (!ctx) {
        return;
    }

    ret = flb_output_set_test_with_ctx_callback(ctx, out_ffd, "formatter",
                                                cb_check_empty_bulk,
                                                NULL, NULL,
                                                cb_upstream_flush_ctx);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    flb_lib_push(ctx, in_ffd, input, sizeof(input) - 1);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
    unlink(upstream_file);
}

void flb_test_upstream_null_index()
{
    int ret;
    int in_ffd;
    int out_ffd;
    char upstream_file[256];
    flb_ctx_t *ctx;

    ctx = create_upstream_test_ctx(upstream_file, sizeof(upstream_file),
                                   &in_ffd, &out_ffd,
                                   "generate_id", "off", NULL);
    if (!ctx) {
        return;
    }

    flb_output_set(ctx, out_ffd,
                   "index", "",
                   "type", "type_test",
                   NULL);

    ret = flb_output_set_test_with_ctx_callback(ctx, out_ffd, "formatter",
                                                cb_check_index_type,
                                                NULL, NULL,
                                                cb_upstream_flush_ctx);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx);
    TEST_CHECK(ret == -1);

    flb_stop(ctx);
    flb_destroy(ctx);
    unlink(upstream_file);
}

void flb_test_upstream_index_type()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    int in_ffd;
    int out_ffd;
    char upstream_file[256];
    flb_ctx_t *ctx;

    ctx = create_upstream_test_ctx(upstream_file, sizeof(upstream_file),
                                   &in_ffd, &out_ffd,
                                   "index", "another_index_test",
                                   "type", "another_type_test", NULL);
    if (!ctx) {
        return;
    }

    flb_output_set(ctx, out_ffd,
                   "index", "index_test",
                   "type", "type_test",
                   NULL);

    ret = flb_output_set_test_with_ctx_callback(ctx, out_ffd, "formatter",
                                                cb_check_node_index_type,
                                                NULL, NULL,
                                                cb_upstream_flush_ctx);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
    unlink(upstream_file);
}

void flb_test_upstream_logstash_format()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    int in_ffd;
    int out_ffd;
    char upstream_file[256];
    flb_ctx_t *ctx;

    ctx = create_upstream_test_ctx(upstream_file, sizeof(upstream_file),
                                   &in_ffd, &out_ffd,
                                   "logstash_format", "on",
                                   "logstash_prefix", "prefix",
                                   "logstash_prefix_separator", "SEP",
                                   "logstash_dateformat", "%Y-%m-%d",
                                   NULL);
    if (!ctx) {
        return;
    }

    flb_output_set(ctx, out_ffd,
                   "logstash_format", "off",
                   "logstash_prefix", "logstash",
                   "logstash_prefix_separator", "-",
                   "logstash_dateformat", "%Y.%m.%d",
                   NULL);

    ret = flb_output_set_test_with_ctx_callback(ctx, out_ffd, "formatter",
                                                cb_check_logstash_prefix_separator,
                                                NULL, NULL,
                                                cb_upstream_flush_ctx);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
    unlink(upstream_file);
}

void flb_test_upstream_replace_dots()
{
    int ret;
    int size = sizeof(JSON_DOTS) - 1;
    int in_ffd;
    int out_ffd;
    char upstream_file[256];
    flb_ctx_t *ctx;

    ctx = create_upstream_test_ctx(upstream_file, sizeof(upstream_file),
                                   &in_ffd, &out_ffd,
                                   "replace_dots", "on", NULL);
    if (!ctx) {
        return;
    }

    flb_output_set(ctx, out_ffd,
                   "replace_dots", "off",
                   NULL);

    ret = flb_output_set_test_with_ctx_callback(ctx, out_ffd, "formatter",
                                                cb_check_replace_dots,
                                                NULL, NULL,
                                                cb_upstream_flush_ctx);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    flb_lib_push(ctx, in_ffd, (char *) JSON_DOTS, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
    unlink(upstream_file);
}

void flb_test_upstream_id_key()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    int in_ffd;
    int out_ffd;
    char upstream_file[256];
    flb_ctx_t *ctx;

    ctx = create_upstream_test_ctx(upstream_file, sizeof(upstream_file),
                                   &in_ffd, &out_ffd,
                                   "id_key", "key_2", NULL);
    if (!ctx) {
        return;
    }

    flb_output_set(ctx, out_ffd,
                   "id_key", "key_2",
                   NULL);

    ret = flb_output_set_test_with_ctx_callback(ctx, out_ffd, "formatter",
                                                cb_check_id_key,
                                                NULL, NULL,
                                                cb_upstream_flush_ctx);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
    unlink(upstream_file);
}

void flb_test_drop_unrecoverable_records_config()
{
    int ret;
    int size = sizeof(JSON_ES) - 1;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   "drop_unrecoverable_records", "on",
                   NULL);

    ret = flb_output_set_test_with_ctx_callback(
              ctx, out_ffd, "formatter", cb_check_write_op_create,
              NULL, NULL, cb_check_drop_unrecoverable_records);
    TEST_CHECK(ret == 0);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    flb_lib_push(ctx, in_ffd, (char *) JSON_ES, size);

    sleep(2);
    flb_stop(ctx);
    flb_destroy(ctx);
}

/*
 * A cloud_id whose base64 payload decodes to 256 bytes used to fill the
 * decode buffer without a terminator and overflow the host buffer.
 */
void flb_test_cloud_id_oversized()
{
    int ret;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    const char *cloud_id = "test:"
    "ciRCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC"
    "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC"
    "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC"
    "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC"
    "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC"
    "QkJCQkJCQkJCQkJCQkJCQg==";

    ctx = flb_create();
    flb_service_set(ctx, "flush", "1", "grace", "1", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "es", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   "cloud_id", cloud_id,
                   NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret != 0);

    flb_destroy(ctx);
}

/* Test list */
TEST_LIST = {
    {"long_index"            , flb_test_long_index },
    {"div0_error"            , flb_test_div0 },
    {"write_operation_index" , flb_test_write_operation_index },
    {"write_operation_create", flb_test_write_operation_create },
    {"write_operation_update", flb_test_write_operation_update },
    {"write_operation_upsert", flb_test_write_operation_upsert },
    {"index_type"            , flb_test_index_type },
    {"uri_index_type"        , flb_test_uri_index_type },
    {"logstash_format"       , flb_test_logstash_format },
    {"logstash_format_nanos" , flb_test_logstash_format_nanos },
    {"tag_key"               , flb_test_tag_key },
    {"replace_dots"          , flb_test_replace_dots },
    {"id_key"                , flb_test_id_key },
    {"id_key_not_reused"     , flb_test_id_key_not_reused },
    {"id_key_index_formatted", flb_test_id_key_index_formatted },
    {"generate_id_index_formatted", flb_test_generate_id_index_formatted },
    {"http_api_key"          , flb_test_http_api_key },
    {"logstash_prefix_separator" , flb_test_logstash_prefix_separator },
    {"response_success"      , flb_test_response_success },
    {"response_successes", flb_test_response_successes },
    {"response_partially_success" , flb_test_response_partially_success },
    {"upstream_write_operation"  , flb_test_upstream_write_operation },
    {"upstream_update_unsafe_id" , flb_test_upstream_update_unsafe_id },
    {"upstream_null_index"       , flb_test_upstream_null_index },
    {"upstream_index_type"       , flb_test_upstream_index_type },
    {"upstream_logstash_format"  , flb_test_upstream_logstash_format },
    {"upstream_replace_dots"     , flb_test_upstream_replace_dots },
    {"upstream_id_key"           , flb_test_upstream_id_key },
    {"drop_unrecoverable_records_config",
     flb_test_drop_unrecoverable_records_config},
    {"cloud_id_oversized"        , flb_test_cloud_id_oversized },
    {NULL, NULL}
};
