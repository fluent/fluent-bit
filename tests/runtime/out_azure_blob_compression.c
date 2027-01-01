/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2015-2024 The Fluent Bit Authors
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

#include <string.h>

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_upstream.h>
#include <fluent-bit/flb_http_client.h>
#include <fluent-bit/flb_compression.h>
#include <fluent-bit/flb_coro.h>
#include <fluent-bit/flb_oauth2.h>
#include <monkey/mk_lib.h>

#include "flb_tests_runtime.h"

#include "../../plugins/out_azure_blob/azure_blob.h"
#include "../../plugins/out_azure_blob/azure_blob_blockblob.h"
#include "../../plugins/out_azure_blob/azure_blob_http.h"

struct azure_blob_fixture {
    struct flb_config *config;
    struct flb_upstream *upstream;
    struct flb_connection *connection;
};

static int azure_blob_fixture_init(struct azure_blob_fixture *fixture)
{
    memset(fixture, 0, sizeof(*fixture));

    fixture->config = flb_config_init();
    if (!TEST_CHECK(fixture->config != NULL)) {
        TEST_MSG("flb_config_init failed");
        return -1;
    }

    fixture->upstream = flb_upstream_create(fixture->config, "127.0.0.1",
                                            80, FLB_IO_TCP, NULL);
    if (!TEST_CHECK(fixture->upstream != NULL)) {
        TEST_MSG("flb_upstream_create failed");
        flb_config_exit(fixture->config);
        fixture->config = NULL;
        return -1;
    }

    fixture->connection = flb_calloc(1, sizeof(struct flb_connection));
    if (!TEST_CHECK(fixture->connection != NULL)) {
        flb_errno();
        TEST_MSG("flb_calloc(flb_connection) failed");
        flb_upstream_destroy(fixture->upstream);
        fixture->upstream = NULL;
        flb_config_exit(fixture->config);
        fixture->config = NULL;
        return -1;
    }

    fixture->connection->upstream = fixture->upstream;
    return 0;
}

static void azure_blob_fixture_destroy(struct azure_blob_fixture *fixture)
{
    if (fixture->connection != NULL) {
        flb_free(fixture->connection);
    }

    if (fixture->upstream != NULL) {
        flb_upstream_destroy(fixture->upstream);
    }

    if (fixture->config != NULL) {
        flb_config_exit(fixture->config);
    }
}

static int azure_blob_ctx_init(struct flb_azure_blob *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->base_uri = flb_sds_create("/");
    if (!TEST_CHECK(ctx->base_uri != NULL)) {
        TEST_MSG("flb_sds_create failed for base_uri");
        return -1;
    }
    ctx->container_name = flb_sds_create("container");
    if (!TEST_CHECK(ctx->container_name != NULL)) {
        TEST_MSG("flb_sds_create failed for container_name");
        flb_sds_destroy(ctx->base_uri);
        ctx->base_uri = NULL;
        return -1;
    }
    ctx->btype = AZURE_BLOB_BLOCKBLOB;
    ctx->atype = AZURE_BLOB_AUTH_KEY;

    return 0;
}

static void azure_blob_ctx_destroy(struct flb_azure_blob *ctx)
{
    if (ctx->base_uri != NULL) {
        flb_sds_destroy(ctx->base_uri);
    }

    if (ctx->container_name != NULL) {
        flb_sds_destroy(ctx->container_name);
    }
}

static void test_block_blob_extension_zstd()
{
    struct flb_azure_blob ctx;
    flb_sds_t uri;
    int ret;

    ret = azure_blob_ctx_init(&ctx);
    if (ret != 0) {
        return;
    }
    ctx.compress_blob = FLB_TRUE;
    ctx.compression = FLB_COMPRESSION_ALGORITHM_ZSTD;

    uri = azb_block_blob_uri(&ctx, NULL, "file", "block", 123, "rand");
    TEST_CHECK(uri != NULL);
    TEST_CHECK(strstr(uri, ".zst?blockid=") != NULL);

    flb_sds_destroy(uri);
    azure_blob_ctx_destroy(&ctx);
}

static void test_block_blob_extension_gzip_default()
{
    struct flb_azure_blob ctx;
    flb_sds_t uri;
    int ret;

    ret = azure_blob_ctx_init(&ctx);
    if (ret != 0) {
        return;
    }
    ctx.compress_blob = FLB_TRUE;
    ctx.compression = FLB_COMPRESSION_ALGORITHM_NONE;

    /* When no explicit algorithm is configured, gzip remains the
     * fallback to preserve legacy behavior. */

    uri = azb_block_blob_uri(&ctx, NULL, "file", "block", 123, "rand");
    TEST_CHECK(uri != NULL);
    TEST_CHECK(strstr(uri, ".gz?blockid=") != NULL);

    flb_sds_destroy(uri);
    azure_blob_ctx_destroy(&ctx);
}

static void test_block_blob_extension_disabled()
{
    struct flb_azure_blob ctx;
    flb_sds_t uri;
    int ret;

    ret = azure_blob_ctx_init(&ctx);
    if (ret != 0) {
        return;
    }
    ctx.compress_blob = FLB_FALSE;
    ctx.compression = FLB_COMPRESSION_ALGORITHM_ZSTD;

    uri = azb_block_blob_uri(&ctx, NULL, "file", "block", 123, "rand");
    TEST_CHECK(uri != NULL);
    TEST_CHECK(strstr(uri, ".gz?blockid=") == NULL);
    TEST_CHECK(strstr(uri, ".zst?blockid=") == NULL);

    flb_sds_destroy(uri);
    azure_blob_ctx_destroy(&ctx);
}

static void test_http_headers_zstd_encoding()
{
    struct azure_blob_fixture fixture;
    struct flb_http_client *client;
    struct flb_azure_blob ctx;
    struct flb_output_instance ins;
    flb_sds_t header;
    int ret;

    ret = azure_blob_fixture_init(&fixture);
    if (!TEST_CHECK(ret == 0)) {
        return;
    }

    client = flb_http_client(fixture.connection, FLB_HTTP_PUT, "/resource",
                              NULL, 0, "localhost", 80, NULL, 0);
    TEST_CHECK(client != NULL);
    if (client == NULL) {
        azure_blob_fixture_destroy(&fixture);
        return;
    }

    memset(&ins, 0, sizeof(ins));
    ret = azure_blob_ctx_init(&ctx);
    if (ret != 0) {
        flb_http_client_destroy(client);
        azure_blob_fixture_destroy(&fixture);
        return;
    }
    ctx.ins = &ins;
    ctx.atype = AZURE_BLOB_AUTH_SAS;

    ret = azb_http_client_setup(&ctx, client, 1, FLB_FALSE,
                                AZURE_BLOB_CT_JSON,
                                AZURE_BLOB_CE_ZSTD);
    TEST_CHECK(ret == 0);

    header = flb_http_get_header(client, "Content-Encoding", 16);
    TEST_CHECK(header != NULL);
    if (header != NULL) {
        TEST_CHECK(strcmp(header, "zstd") == 0);
        flb_sds_destroy(header);
    }

    header = flb_http_get_header(client, "Content-Type", 12);
    TEST_CHECK(header != NULL);
    if (header != NULL) {
        TEST_CHECK(strcmp(header, "application/json") == 0);
        flb_sds_destroy(header);
    }

    flb_http_client_destroy(client);
    azure_blob_ctx_destroy(&ctx);
    azure_blob_fixture_destroy(&fixture);
}

static void test_http_headers_zstd_content_type()
{
    struct azure_blob_fixture fixture;
    struct flb_http_client *client;
    struct flb_azure_blob ctx;
    struct flb_output_instance ins;
    flb_sds_t header;
    int ret;

    ret = azure_blob_fixture_init(&fixture);
    if (!TEST_CHECK(ret == 0)) {
        return;
    }

    client = flb_http_client(fixture.connection, FLB_HTTP_PUT, "/resource",
                              NULL, 0, "localhost", 80, NULL, 0);
    TEST_CHECK(client != NULL);
    if (client == NULL) {
        azure_blob_fixture_destroy(&fixture);
        return;
    }

    memset(&ins, 0, sizeof(ins));
    ret = azure_blob_ctx_init(&ctx);
    if (ret != 0) {
        flb_http_client_destroy(client);
        azure_blob_fixture_destroy(&fixture);
        return;
    }
    ctx.ins = &ins;
    ctx.atype = AZURE_BLOB_AUTH_SAS;

    ret = azb_http_client_setup(&ctx, client, 1, FLB_FALSE,
                                AZURE_BLOB_CT_ZSTD,
                                AZURE_BLOB_CE_NONE);
    TEST_CHECK(ret == 0);

    header = flb_http_get_header(client, "Content-Type", 12);
    TEST_CHECK(header != NULL);
    if (header != NULL) {
        TEST_CHECK(strcmp(header, "application/zstd") == 0);
        flb_sds_destroy(header);
    }

    flb_http_client_destroy(client);
    azure_blob_ctx_destroy(&ctx);
    azure_blob_fixture_destroy(&fixture);
}

static void test_compression_strategy_precedence()
{
    struct flb_azure_blob ctx;
    int ret;
    int algorithm;
    int prefer_blob;

    ret = azure_blob_ctx_init(&ctx);
    if (ret != 0) {
        return;
    }

    ctx.compress_blob = FLB_TRUE;
    ctx.compression = FLB_COMPRESSION_ALGORITHM_ZSTD;
    ret = azb_select_compression_strategy(&ctx, &algorithm, &prefer_blob);
    TEST_CHECK(ret == 0);
    TEST_CHECK(algorithm == FLB_COMPRESSION_ALGORITHM_ZSTD);
    TEST_CHECK(prefer_blob == FLB_TRUE);

    ctx.compress_blob = FLB_TRUE;
    ctx.compression = FLB_COMPRESSION_ALGORITHM_NONE;
    ret = azb_select_compression_strategy(&ctx, &algorithm, &prefer_blob);
    TEST_CHECK(ret == 0);
    TEST_CHECK(algorithm == FLB_COMPRESSION_ALGORITHM_GZIP);
    TEST_CHECK(prefer_blob == FLB_TRUE);

    ctx.compress_blob = FLB_FALSE;
    ctx.compression = FLB_COMPRESSION_ALGORITHM_ZSTD;
    ret = azb_select_compression_strategy(&ctx, &algorithm, &prefer_blob);
    TEST_CHECK(ret == 0);
    TEST_CHECK(algorithm == FLB_COMPRESSION_ALGORITHM_ZSTD);
    TEST_CHECK(prefer_blob == FLB_FALSE);

    ctx.compress_blob = FLB_FALSE;
    ctx.compression = FLB_COMPRESSION_ALGORITHM_NONE;
    ret = azb_select_compression_strategy(&ctx, &algorithm, &prefer_blob);
    TEST_CHECK(ret == 0);
    TEST_CHECK(algorithm == FLB_COMPRESSION_ALGORITHM_NONE);
    TEST_CHECK(prefer_blob == FLB_FALSE);

    azure_blob_ctx_destroy(&ctx);
}

#ifdef FLB_HAVE_TLS
#define AZURE_AUTH_TEST_PORT 29483

struct azure_auth_mock {
    int token_requests;
    int storage_requests;
};

static const char *azure_expected_bearer[] = {
    "Bearer first", "Bearer first", "Bearer second", "Bearer second"
};

static void azure_mock_token(mk_request_t *request, void *data)
{
    struct azure_auth_mock *mock = data;
    char *response;

    mock->token_requests++;
    if (mock->token_requests == 1) {
        response = "{\"access_token\":\"first\",\"token_type\":\"Bearer\",\"expires_in\":3600}";
    }
    else if (mock->token_requests == 2) {
        response = "{\"access_token\":\"second\",\"token_type\":\"Bearer\",\"expires_in\":3600}";
    }
    else {
        response = "{}";
    }
    mk_http_status(request, mock->token_requests <= 2 ? 200 : 400);
    mk_http_send(request, response, strlen(response), NULL);
    mk_http_done(request);
}

static void azure_mock_storage(mk_request_t *request, void *data)
{
    struct azure_auth_mock *mock = data;
    struct mk_http_header *header;
    const char *expected;
    int index;
    int status = 403;

    index = mock->storage_requests++;
    if (index < 4) {
        expected = azure_expected_bearer[index];
        header = mk_http_header_get(MK_HEADER_AUTHORIZATION, request, NULL, 0);
        if (header != NULL && header->val.len == strlen(expected) &&
            memcmp(header->val.data, expected, header->val.len) == 0) {
            status = index % 2 == 0 ? 201 : 401;
        }
    }
    mk_http_status(request, status);
    mk_http_send(request, "{}", 2, NULL);
    mk_http_done(request);
}

static void test_service_principal_refresh_after_unauthorized(void)
{
    int index;
    int ret;
    int status[] = {201, 401, 201, 401};
    char listen[32];
    char url[64];
    size_t bytes;
    flb_sds_t header;
    mk_ctx_t *server;
    struct azure_auth_mock mock = {0};
    struct azure_blob_fixture fixture;
    struct flb_azure_blob ctx = {0};
    struct flb_oauth2_config oauth2 = {0};
    struct flb_output_instance *ins;
    struct flb_http_client *client;
    struct flb_upstream *storage;
    struct flb_connection *connection;

    flb_coro_init();
    flb_coro_thread_init();
    if (azure_blob_fixture_init(&fixture) != 0) {
        return;
    }
    server = mk_create();
    if (!TEST_CHECK(server != NULL)) {
        goto cleanup_fixture;
    }
    snprintf(listen, sizeof(listen), "127.0.0.1:%d", AZURE_AUTH_TEST_PORT);
    snprintf(url, sizeof(url), "http://%s/token", listen);
    if (!TEST_CHECK(mk_config_set(server, "Listen", listen, NULL) == 0)) {
        goto cleanup_server;
    }
    ret = mk_vhost_create(server, NULL);
    if (!TEST_CHECK(ret >= 0) ||
        !TEST_CHECK(mk_vhost_handler(server, ret, "/token", azure_mock_token, &mock) == 0) ||
        !TEST_CHECK(mk_vhost_handler(server, ret, "/blob", azure_mock_storage, &mock) == 0) ||
        !TEST_CHECK(mk_vhost_handler(server, ret, "/container/tag.rand.123",
                                     azure_mock_storage, &mock) == 0) ||
        !TEST_CHECK(mk_start(server) == 0)) {
        goto cleanup_server;
    }

    ins = flb_output_new(fixture.config, "azure_blob", NULL, FLB_FALSE);
    if (!TEST_CHECK(ins != NULL)) {
        goto stop_server;
    }
    if (azure_blob_ctx_init(&ctx) != 0) {
        goto cleanup_output;
    }
    ctx.ins = ins;
    ctx.atype = AZURE_BLOB_AUTH_SERVICE_PRINCIPAL;
    if (!TEST_CHECK(pthread_mutex_init(&ctx.token_mutex, NULL) == 0)) {
        goto cleanup_ctx;
    }
    oauth2.enabled = FLB_TRUE;
    oauth2.auth_method = FLB_OAUTH2_AUTH_METHOD_POST;
    oauth2.token_url = url;
    oauth2.client_id = "mock-client";
    oauth2.client_secret = "mock-form-value";
    ctx.o = flb_oauth2_create_from_config(ins, &oauth2);
    if (!TEST_CHECK(ctx.o != NULL)) {
        goto cleanup_mutex;
    }
    storage = flb_upstream_create(fixture.config, "127.0.0.1", AZURE_AUTH_TEST_PORT,
                                  FLB_IO_TCP, NULL);
    if (!TEST_CHECK(storage != NULL)) {
        goto cleanup_oauth;
    }
    ctx.u = storage;

    for (index = 0; index < 5; index++) {
        if (index == 3) {
            ret = azb_block_blob_commit_block(&ctx, NULL, "block-id",
                                              "tag", 123, "rand");
            TEST_CHECK(ret == FLB_RETRY);
            continue;
        }

        connection = flb_upstream_conn_get(storage);
        if (!TEST_CHECK(connection != NULL)) {
            break;
        }
        client = flb_http_client(connection, FLB_HTTP_PUT, "/blob",
                                 NULL, 0, NULL, 0, NULL, 0);
        if (!TEST_CHECK(client != NULL)) {
            flb_upstream_conn_release(connection);
            break;
        }
        ret = azb_http_client_setup(&ctx, client, 0, FLB_FALSE,
                                    AZURE_BLOB_CT_NONE, AZURE_BLOB_CE_NONE);
        header = flb_http_get_header(client, "Authorization", 13);
        if (index == 4) {
            TEST_CHECK(ret != 0);
            TEST_CHECK(header == NULL);
        }
        else if (TEST_CHECK(ret == 0)) {
            TEST_CHECK(header != NULL && strcmp(header, azure_expected_bearer[index]) == 0);
            TEST_CHECK(azb_http_do(&ctx, client, &bytes) == 0);
            TEST_CHECK(client->resp.status == status[index]);
        }
        flb_sds_destroy(header);
        flb_http_client_destroy(client);
        flb_upstream_conn_release(connection);
    }

    flb_upstream_destroy(storage);
cleanup_oauth:
    flb_oauth2_destroy(ctx.o);
cleanup_mutex:
    pthread_mutex_destroy(&ctx.token_mutex);
cleanup_ctx:
    azure_blob_ctx_destroy(&ctx);
cleanup_output:
    flb_output_instance_destroy(ins);
stop_server:
    mk_stop(server);
    TEST_CHECK(mock.token_requests == 3);
    TEST_CHECK(mock.storage_requests == 4);
cleanup_server:
    mk_destroy(server);
cleanup_fixture:
    azure_blob_fixture_destroy(&fixture);
}
#endif

TEST_LIST = {
    {"block_blob_extension_zstd", test_block_blob_extension_zstd},
    {"block_blob_extension_gzip_default", test_block_blob_extension_gzip_default},
    {"block_blob_extension_disabled", test_block_blob_extension_disabled},
    {"http_headers_zstd_encoding", test_http_headers_zstd_encoding},
    {"http_headers_zstd_content_type", test_http_headers_zstd_content_type},
    {"compression_strategy_precedence", test_compression_strategy_precedence},
#ifdef FLB_HAVE_TLS
    {"service_principal_refresh_after_unauthorized", test_service_principal_refresh_after_unauthorized},
#endif
    { 0 }
};
