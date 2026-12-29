/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_aws_credentials.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_http_client.h>
#include <fluent-bit/tls/flb_tls.h>
#include <fluent-bit/flb_aws_util.h>
#include <fluent-bit/flb_output.h>

#include <monkey/mk_core.h>
#include <string.h>
#ifndef FLB_SYSTEM_WINDOWS
#include <unistd.h>
#endif

#include "flb_tests_internal.h"

#include "../include/aws_client_mock.h"
#include "../include/aws_client_mock.c"

#define AWS_TEST_DATA_PATH(FILE_PATH) FLB_TESTS_DATA_PATH "data/aws_credentials/" FILE_PATH

#ifdef FLB_SYSTEM_WINDOWS
static int flb_test_setenv(const char *name, const char *value, int overwrite)
{
    if (overwrite == 0 && getenv(name) != NULL) {
        return 0;
    }

    return _putenv_s(name, value);
}

static int flb_test_unsetenv(const char *name)
{
    return _putenv_s(name, "");
}
#else
#define flb_test_setenv(name, value, overwrite) setenv(name, value, overwrite)
#define flb_test_unsetenv(name) unsetenv(name)
#endif

#define ACCESS_KEY_HTTP "http_akid"
#define SECRET_KEY_HTTP "http_skid"
#define TOKEN_HTTP      "http_token"

#define HTTP_CREDENTIALS_RESPONSE "{\n\
    \"AccessKeyId\": \"http_akid\",\n\
    \"Expiration\": \"2099-10-24T23:00:23Z\",\n\
    \"RoleArn\": \"TASK_ROLE_ARN\",\n\
    \"SecretAccessKey\": \"http_skid\",\n\
    \"Token\": \"http_token\"\n\
}"

#define TEST_AUTHORIZATION_TOKEN_FILE AWS_TEST_DATA_PATH("container_authorization_token.txt")

/*
 * Unexpected/invalid HTTP response. The goal of this is not to test anything
 * that might happen in production, but rather to test the error handling
 * code for the providers. This helps ensure all code paths are tested and
 * the error handling code does not introduce memory leaks.
 */
#define HTTP_RESPONSE_MALFORMED  "{\n\
    \"AccessKeyId\": \"http_akid\",\n\
    \"partially-correct\": \"json\",\n\
    \"RoleArn\": \"TASK_ROLE_ARN\",\n\
    \"but incomplete\": \"and not terminated with a closing brace\",\n\
    \"Token\": \"http_token\""


/*
 * Global Variable that allows us to check the number of calls
 * made in each test
 */
int g_request_count;

struct flb_http_client *request_happy_case(struct flb_aws_client *aws_client,
                                           int method, const char *uri)
{
    struct flb_http_client *c = NULL;

    TEST_CHECK(method == FLB_HTTP_GET);

    TEST_CHECK(strstr(uri, "happy-case") != NULL);

    /* create an http client so that we can set the response */
    c = flb_calloc(1, sizeof(struct flb_http_client));
    if (!c) {
        flb_errno();
        return NULL;
    }
    mk_list_init(&c->headers);

    c->resp.status = 200;
    c->resp.payload = HTTP_CREDENTIALS_RESPONSE;
    c->resp.payload_size = strlen(HTTP_CREDENTIALS_RESPONSE);

    return c;
}

/* unexpected output test- see description for HTTP_RESPONSE_MALFORMED */
struct flb_http_client *request_malformed(struct flb_aws_client *aws_client,
                                          int method, const char *uri)
{
    struct flb_http_client *c = NULL;

    TEST_CHECK(method == FLB_HTTP_GET);

    TEST_CHECK(strstr(uri, "malformed") != NULL);

    /* create an http client so that we can set the response */
    c = flb_calloc(1, sizeof(struct flb_http_client));
    if (!c) {
        flb_errno();
        return NULL;
    }
    mk_list_init(&c->headers);

    c->resp.status = 200;
    c->resp.payload = HTTP_RESPONSE_MALFORMED;
    c->resp.payload_size = strlen(HTTP_RESPONSE_MALFORMED);

    return c;
}

struct flb_http_client *request_error_case(struct flb_aws_client *aws_client,
                                           int method, const char *uri)
{
    struct flb_http_client *c = NULL;

    TEST_CHECK(method == FLB_HTTP_GET);

    TEST_CHECK(strstr(uri, "error-case") != NULL);

    /* create an http client so that we can set the response */
    c = flb_calloc(1, sizeof(struct flb_http_client));
    if (!c) {
        flb_errno();
        return NULL;
    }
    mk_list_init(&c->headers);

    c->resp.status = 400;
    c->resp.payload = NULL;
    c->resp.payload_size = 0;

    return c;
}

/* test/mock version of the flb_aws_client request function */
struct flb_http_client *test_http_client_request(struct flb_aws_client *aws_client,
                                                 int method, const char *uri,
                                                 const char *body, size_t body_len,
                                                 struct flb_aws_header *dynamic_headers,
                                                 size_t dynamic_headers_len)
{
    g_request_count++;
    /*
     * route to the correct test case fn using the uri
     */
    if (strstr(uri, "happy-case") != NULL) {
        return request_happy_case(aws_client, method, uri);
    } else if (strstr(uri, "error-case") != NULL) {
        return request_error_case(aws_client, method, uri);
    } else if (strstr(uri, "malformed") != NULL) {
        return request_malformed(aws_client, method, uri);
    }

    /* uri should match one of the above conditions */
    flb_errno();
    return NULL;

}

/* Test/mock flb_aws_client */
static struct flb_aws_client_vtable test_vtable = {
    .request = test_http_client_request,
};

struct flb_aws_client *test_http_client_create()
{
    struct flb_aws_client *client = flb_calloc(1,
                                                sizeof(struct flb_aws_client));
    if (!client) {
        flb_errno();
        return NULL;
    }
    client->client_vtable = &test_vtable;
    return client;
}

/* Generator that returns clients with the test vtable */
static struct flb_aws_client_generator test_generator = {
    .create = test_http_client_create,
};

struct flb_aws_client_generator *generator_in_test()
{
    return &test_generator;
}

/* http and ecs providers */
static void test_http_provider()
{
    struct flb_aws_provider *provider;
    struct flb_aws_credentials *creds;
    int ret;
    struct flb_config *config;

    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/happy-case", 1);

    g_request_count = 0;

    config = flb_config_init();

    if (config == NULL) {
        return;
    }

    provider = flb_http_provider_create(config, generator_in_test());

    TEST_ASSERT(provider != NULL);

    /* repeated calls to get credentials should return the same set */
    creds = provider->provider_vtable->get_credentials(provider);
    if (!creds) {
        flb_errno();
        flb_config_exit(config);
        return;
    }
    TEST_CHECK(strcmp(ACCESS_KEY_HTTP, creds->access_key_id) == 0);
    TEST_CHECK(strcmp(SECRET_KEY_HTTP, creds->secret_access_key) == 0);
    TEST_CHECK(strcmp(TOKEN_HTTP, creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    creds = provider->provider_vtable->get_credentials(provider);
    if (!creds) {
        flb_errno();
        flb_config_exit(config);
        return;
    }
    TEST_CHECK(strcmp(ACCESS_KEY_HTTP, creds->access_key_id) == 0);
    TEST_CHECK(strcmp(SECRET_KEY_HTTP, creds->secret_access_key) == 0);
    TEST_CHECK(strcmp(TOKEN_HTTP, creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    /* refresh should return 0 (success) */
    ret = provider->provider_vtable->refresh(provider);
    TEST_CHECK(ret == 0);

    /*
     * Request count should be 2:
     * - One for the first call to get_credentials (2nd should hit cred cache)
     * - One for the call to refresh
     */
    TEST_CHECK(g_request_count == 2);

    flb_aws_provider_destroy(provider);
    flb_config_exit(config);
}

static void test_http_provider_error_case()
{
    struct flb_aws_provider *provider;
    struct flb_aws_credentials *creds;
    int ret;
    struct flb_config *config;

    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/error-case", 1);

    g_request_count = 0;

    config = flb_config_init();

    if (config == NULL) {
        return;
    }

    provider = flb_http_provider_create(config, generator_in_test());
    TEST_ASSERT(provider != NULL);

    /* get_credentials will fail */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_CHECK(creds == NULL);

    creds = provider->provider_vtable->get_credentials(provider);
    TEST_CHECK(creds == NULL);

    /* refresh should return -1 (failure) */
    ret = provider->provider_vtable->refresh(provider);
    TEST_CHECK(ret < 0);

    /*
     * Request count should be 3:
     * - Each call to get_credentials and refresh invokes the client's
     * request method and returns a request failure.
     */
    TEST_CHECK(g_request_count == 3);


    flb_aws_provider_destroy(provider);
    flb_config_exit(config);
}

static void test_http_provider_malformed_response()
{
    struct flb_aws_provider *provider;
    struct flb_aws_credentials *creds;
    int ret;
    struct flb_config *config;

    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/malformed", 1);

    g_request_count = 0;

    config = flb_config_init();

    if (config == NULL) {
        return;
    }

    mk_list_init(&config->upstreams);

    provider = flb_http_provider_create(config, generator_in_test());

    TEST_ASSERT(provider != NULL);

    /* get_credentials will fail */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_CHECK(creds == NULL);

    creds = provider->provider_vtable->get_credentials(provider);
    TEST_CHECK(creds == NULL);

    /* refresh should return -1 (failure) */
    ret = provider->provider_vtable->refresh(provider);
    TEST_CHECK(ret < 0);

    /*
     * Request count should be 3:
     * - Each call to get_credentials and refresh invokes the client's
     * request method and returns a request failure.
     */
    TEST_CHECK(g_request_count == 3);

    flb_aws_provider_destroy(provider);
    flb_config_exit(config);
}

/*
 * Setup test & Initialize test environment
 */
void setup_test(struct flb_aws_client_mock_request_chain *request_chain,
                struct flb_aws_provider **out_provider, struct flb_config **out_config) {
    struct flb_aws_provider *provider;
    struct flb_config *config;

    /* Initialize test environment */
    config = flb_config_init();
    TEST_ASSERT(config != NULL);

    flb_aws_client_mock_configure_generator(request_chain);

    /* Init provider */
    provider = flb_http_provider_create(config, flb_aws_client_get_mock_generator());
    TEST_ASSERT(provider != NULL);

    *out_config = config;
    *out_provider = provider;
}

/* Test clean up */
void cleanup_test(struct flb_aws_provider *provider, struct flb_config *config) {
    flb_aws_client_mock_destroy_generator();
    if (provider != NULL) {
        ((struct flb_aws_provider_http *) (provider->implementation))->client = NULL;
        flb_aws_provider_destroy(provider);
        provider = NULL;
    }
    if (config != NULL) {
        flb_config_exit(config);
        config = NULL;
    }
}

static void test_http_provider_ecs_case()
{
    struct flb_aws_provider *provider;
    struct flb_aws_credentials *creds;
    struct flb_config *config;
    int ret;

    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/iam_credentials/pod1", 1);

    setup_test(FLB_AWS_CLIENT_MOCK(
        response(
            expect(URI, "/iam_credentials/pod1"),
            expect(METHOD, FLB_HTTP_GET),
            expect(HEADER_COUNT, 0),
            set(STATUS, 200),
            set(PAYLOAD, "{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : \"2021-09-16T18:29:09Z\",\n"
                "  \"Type\" : \"AWS-HMAC\",\n  \"AccessKeyId\" : \"XACCESSEKSXXX\",\n  \"SecretAccessKey\""
                " : \"XSECRETEKSXXXXXXXXXXXXXX\",\n  \"Token\" : \"XTOKENEKSXXXXXXXXXXXXXXX==\",\n"
                "  \"Expiration\" : \"2099-09-17T00:41:00Z\"\n}"),
            set(PAYLOAD_SIZE, 257)
        ),
        response(
            expect(URI, "/iam_credentials/pod1"),
            expect(METHOD, FLB_HTTP_GET),
            set(STATUS, 200),
            set(PAYLOAD, "{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : \"2021-09-16T18:29:09Z\",\n"
                "  \"Type\" : \"AWS-HMAC\",\n  \"AccessKeyId\" : \"YACCESSEKSXXX\",\n  \"SecretAccessKey\""
                " : \"YSECRETEKSXXXXXXXXXXXXXX\",\n  \"Token\" : \"YTOKENEKSXXXXXXXXXXXXXXX==\",\n"
                "  \"Expiration\" : \"2099-09-17T00:41:00Z\"\n}"), /* Expires in 2099. */
            set(PAYLOAD_SIZE, 257)
        )
    ), &provider, &config);

    flb_time_msleep(1000);

    /* Repeated calls to get credentials should return the same set */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_ASSERT(creds != NULL);
    TEST_CHECK(strcmp("XACCESSEKSXXX", creds->access_key_id) == 0);
    TEST_CHECK(strcmp("XSECRETEKSXXXXXXXXXXXXXX", creds->secret_access_key) == 0);
    TEST_CHECK(strcmp("XTOKENEKSXXXXXXXXXXXXXXX==", creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    /* Retrieve from cache */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_ASSERT(creds != NULL);
    TEST_CHECK(strcmp("XACCESSEKSXXX", creds->access_key_id) == 0);
    TEST_CHECK(strcmp("XSECRETEKSXXXXXXXXXXXXXX", creds->secret_access_key) == 0);
    TEST_CHECK(strcmp("XTOKENEKSXXXXXXXXXXXXXXX==", creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    /* refresh should return 0 (success) */
    ret = provider->provider_vtable->refresh(provider);
    TEST_CHECK(ret == 0);

    /* Retrieve refreshed credentials from cache */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_ASSERT(creds != NULL);
    TEST_CHECK(strcmp("YACCESSEKSXXX", creds->access_key_id) == 0);
    TEST_CHECK(strcmp("YSECRETEKSXXXXXXXXXXXXXX", creds->secret_access_key) == 0);
    TEST_CHECK(strcmp("YTOKENEKSXXXXXXXXXXXXXXX==", creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    /* Check we have exhausted our response list */
    TEST_CHECK(flb_aws_client_mock_generator_count_unused_requests() == 0);

    cleanup_test(provider, config);
}

static void test_http_provider_eks_with_token()
{
    struct flb_aws_provider *provider;
    struct flb_aws_credentials *creds;
    struct flb_config *config;
    int ret;

    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/iam_credentials/pod1", 1);
    flb_test_setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", "password", 1);

    setup_test(FLB_AWS_CLIENT_MOCK(
        response(
            expect(URI, "/iam_credentials/pod1"),
            expect(METHOD, FLB_HTTP_GET),
            expect(HEADER, "Authorization", "password"),
            set(STATUS, 200),
            set(PAYLOAD, "{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : \"2021-09-16T18:29:09Z\",\n"
                "  \"Type\" : \"AWS-HMAC\",\n  \"AccessKeyId\" : \"XACCESSEKSXXX\",\n  \"SecretAccessKey\""
                " : \"XSECRETEKSXXXXXXXXXXXXXX\",\n  \"Token\" : \"XTOKENEKSXXXXXXXXXXXXXXX==\",\n"
                "  \"Expiration\" : \"2099-09-17T00:41:00Z\"\n}"),
            set(PAYLOAD_SIZE, 257)
        ),
        response(
            expect(URI, "/iam_credentials/pod1"),
            expect(METHOD, FLB_HTTP_GET),
            expect(HEADER, "Authorization", "password"),
            set(STATUS, 200),
            set(PAYLOAD, "{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : \"2021-09-16T18:29:09Z\",\n"
                "  \"Type\" : \"AWS-HMAC\",\n  \"AccessKeyId\" : \"YACCESSEKSXXX\",\n  \"SecretAccessKey\""
                " : \"YSECRETEKSXXXXXXXXXXXXXX\",\n  \"Token\" : \"YTOKENEKSXXXXXXXXXXXXXXX==\",\n"
                "  \"Expiration\" : \"2099-09-17T00:41:00Z\"\n}"),
            set(PAYLOAD_SIZE, 257)
        )
    ), &provider, &config);

    flb_time_msleep(1000);

    /* Repeated calls to get credentials should return the same set */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_ASSERT(creds != NULL);
    TEST_CHECK(strcmp("XACCESSEKSXXX", creds->access_key_id) == 0);
    TEST_CHECK(strcmp("XSECRETEKSXXXXXXXXXXXXXX", creds->secret_access_key) == 0);
    TEST_CHECK(strcmp("XTOKENEKSXXXXXXXXXXXXXXX==", creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    /* Retrieve from cache */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_ASSERT(creds != NULL);
    TEST_CHECK(strcmp("XACCESSEKSXXX", creds->access_key_id) == 0);
    TEST_CHECK(strcmp("XSECRETEKSXXXXXXXXXXXXXX", creds->secret_access_key) == 0);
    TEST_CHECK(strcmp("XTOKENEKSXXXXXXXXXXXXXXX==", creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    /* refresh should return 0 (success) */
    ret = provider->provider_vtable->refresh(provider);
    TEST_CHECK(ret == 0);

    /* Retrieve refreshed credentials from cache */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_ASSERT(creds != NULL);
    TEST_CHECK(strcmp("YACCESSEKSXXX", creds->access_key_id) == 0);
    TEST_CHECK(strcmp("YSECRETEKSXXXXXXXXXXXXXX", creds->secret_access_key) == 0);
    TEST_CHECK(strcmp("YTOKENEKSXXXXXXXXXXXXXXX==", creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    /* Check we have exhausted our response list */
    TEST_CHECK(flb_aws_client_mock_generator_count_unused_requests() == 0);

    cleanup_test(provider, config);
}

static void test_http_provider_eks_with_token_file()
{
    struct flb_aws_provider *provider;
    struct flb_aws_credentials *creds;
    struct flb_config *config;
    int ret;

    /* tests validation of valid non-default  local loopback IP */
    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://127.0.0.7:80/iam_credentials/pod1", 1);
    flb_test_setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", TEST_AUTHORIZATION_TOKEN_FILE, 1);

    setup_test(FLB_AWS_CLIENT_MOCK(
        response(
            expect(URI, "/iam_credentials/pod1"),
            expect(METHOD, FLB_HTTP_GET),
            expect(HEADER, "Authorization", "local-http-credential-server-authorization-token"),
            set(STATUS, 200),
            set(PAYLOAD, "{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : \"2021-09-16T18:29:09Z\",\n"
                "  \"Type\" : \"AWS-HMAC\",\n  \"AccessKeyId\" : \"XACCESSEKSXXX\",\n  \"SecretAccessKey\""
                " : \"XSECRETEKSXXXXXXXXXXXXXX\",\n  \"Token\" : \"XTOKENEKSXXXXXXXXXXXXXXX==\",\n"
                "  \"Expiration\" : \"2099-09-17T00:41:00Z\"\n}"),
            set(PAYLOAD_SIZE, 257)
        ),
        response(
            expect(URI, "/iam_credentials/pod1"),
            expect(METHOD, FLB_HTTP_GET),
            expect(HEADER, "Authorization", "local-http-credential-server-authorization-token"),
            set(STATUS, 200),
            set(PAYLOAD, "{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : \"2021-09-16T18:29:09Z\",\n"
                "  \"Type\" : \"AWS-HMAC\",\n  \"AccessKeyId\" : \"YACCESSEKSXXX\",\n  \"SecretAccessKey\""
                " : \"YSECRETEKSXXXXXXXXXXXXXX\",\n  \"Token\" : \"YTOKENEKSXXXXXXXXXXXXXXX==\",\n"
                "  \"Expiration\" : \"2099-09-17T00:41:00Z\"\n}"),
            set(PAYLOAD_SIZE, 257)
        )
    ), &provider, &config);

    flb_time_msleep(1000);

    /* Repeated calls to get credentials should return the same set */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_ASSERT(creds != NULL);
    TEST_CHECK(strcmp("XACCESSEKSXXX", creds->access_key_id) == 0);
    TEST_CHECK(strcmp("XSECRETEKSXXXXXXXXXXXXXX", creds->secret_access_key) == 0);
    TEST_CHECK(strcmp("XTOKENEKSXXXXXXXXXXXXXXX==", creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    /* Retrieve from cache */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_ASSERT(creds != NULL);
    TEST_CHECK(strcmp("XACCESSEKSXXX", creds->access_key_id) == 0);
    TEST_CHECK(strcmp("XSECRETEKSXXXXXXXXXXXXXX", creds->secret_access_key) == 0);
    TEST_CHECK(strcmp("XTOKENEKSXXXXXXXXXXXXXXX==", creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    /* refresh should return 0 (success) */
    ret = provider->provider_vtable->refresh(provider);
    TEST_CHECK(ret == 0);

    /* Retrieve refreshed credentials from cache */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_ASSERT(creds != NULL);
    TEST_CHECK(strcmp("YACCESSEKSXXX", creds->access_key_id) == 0);
    TEST_CHECK(strcmp("YSECRETEKSXXXXXXXXXXXXXX", creds->secret_access_key) == 0);
    TEST_CHECK(strcmp("YTOKENEKSXXXXXXXXXXXXXXX==", creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    /* Check we have exhausted our response list */
    TEST_CHECK(flb_aws_client_mock_generator_count_unused_requests() == 0);

    cleanup_test(provider, config);
}


static void test_http_provider_https_endpoint()
{
    struct flb_aws_provider *provider;
    struct flb_aws_provider_http *implementation;
    struct flb_aws_credentials *creds;
    struct flb_config *config;
    struct flb_stream *stream;
    int ret;

    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "https://customers-vpc-credential-vending-server/iam_credentials/pod1", 1);
    flb_test_setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", TEST_AUTHORIZATION_TOKEN_FILE, 1);

    setup_test(FLB_AWS_CLIENT_MOCK(
        response(
            expect(URI, "/iam_credentials/pod1"),
            expect(METHOD, FLB_HTTP_GET),
            expect(HEADER, "Authorization", "local-http-credential-server-authorization-token"),
            set(STATUS, 200),
            set(PAYLOAD, "{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : \"2021-09-16T18:29:09Z\",\n"
                "  \"Type\" : \"AWS-HMAC\",\n  \"AccessKeyId\" : \"XACCESSEKSXXX\",\n  \"SecretAccessKey\""
                " : \"XSECRETEKSXXXXXXXXXXXXXX\",\n  \"Token\" : \"XTOKENEKSXXXXXXXXXXXXXXX==\",\n"
                "  \"Expiration\" : \"2099-09-17T00:41:00Z\"\n}"),
            set(PAYLOAD_SIZE, 257)
        ),
        response(
            expect(URI, "/iam_credentials/pod1"),
            expect(METHOD, FLB_HTTP_GET),
            expect(HEADER, "Authorization", "local-http-credential-server-authorization-token"),
            set(STATUS, 200),
            set(PAYLOAD, "{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : \"2021-09-16T18:29:09Z\",\n"
                "  \"Type\" : \"AWS-HMAC\",\n  \"AccessKeyId\" : \"YACCESSEKSXXX\",\n  \"SecretAccessKey\""
                " : \"YSECRETEKSXXXXXXXXXXXXXX\",\n  \"Token\" : \"YTOKENEKSXXXXXXXXXXXXXXX==\",\n"
                "  \"Expiration\" : \"2099-09-17T00:41:00Z\"\n}"),
            set(PAYLOAD_SIZE, 257)
        )
    ), &provider, &config);

    implementation = provider->implementation;
    stream = &implementation->client->upstream->base;
    TEST_CHECK(flb_stream_is_secure(stream) == FLB_TRUE);
    TEST_CHECK(stream->tls_context != NULL);
    if (stream->tls_context != NULL) {
        TEST_CHECK(stream->tls_context->verify == FLB_TRUE);
        TEST_CHECK(stream->tls_context->verify_hostname == FLB_FALSE);
        TEST_CHECK(stream->tls_context->vhost != NULL &&
                   strcmp(stream->tls_context->vhost,
                          "customers-vpc-credential-vending-server") == 0);
    }

    flb_time_msleep(1000);

    /* Repeated calls to get credentials should return the same set */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_ASSERT(creds != NULL);
    TEST_CHECK(strcmp("XACCESSEKSXXX", creds->access_key_id) == 0);
    TEST_CHECK(strcmp("XSECRETEKSXXXXXXXXXXXXXX", creds->secret_access_key) == 0);
    TEST_CHECK(strcmp("XTOKENEKSXXXXXXXXXXXXXXX==", creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    /* Retrieve from cache */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_ASSERT(creds != NULL);
    TEST_CHECK(strcmp("XACCESSEKSXXX", creds->access_key_id) == 0);
    TEST_CHECK(strcmp("XSECRETEKSXXXXXXXXXXXXXX", creds->secret_access_key) == 0);
    TEST_CHECK(strcmp("XTOKENEKSXXXXXXXXXXXXXXX==", creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    /* refresh should return 0 (success) */
    ret = provider->provider_vtable->refresh(provider);
    TEST_CHECK(ret == 0);

    /* Retrieve refreshed credentials from cache */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_ASSERT(creds != NULL);
    TEST_CHECK(strcmp("YACCESSEKSXXX", creds->access_key_id) == 0);
    TEST_CHECK(strcmp("YSECRETEKSXXXXXXXXXXXXXX", creds->secret_access_key) == 0);
    TEST_CHECK(strcmp("YTOKENEKSXXXXXXXXXXXXXXX==", creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    /* Check we have exhausted our response list */
    TEST_CHECK(flb_aws_client_mock_generator_count_unused_requests() == 0);

    cleanup_test(provider, config);
}

static void test_http_provider_chain_hostname_verification(void)
{
    size_t index;
    int found;
    int verify_hostname[] = {FLB_FALSE, FLB_TRUE};
    struct flb_config *config;
    struct flb_aws_provider *provider;
    struct flb_upstream *upstream;
    struct mk_list *head;
    struct flb_tls *endpoint_tls;
    struct flb_tls tls = {0};
    const char *host = "container-credentials.example";

    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "", 1);
    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI",
                    "https://container-credentials.example/credentials", 1);

    config = flb_config_init();
    TEST_ASSERT(config != NULL);

    for (index = 0; index < sizeof(verify_hostname) / sizeof(verify_hostname[0]); index++) {
        tls.verify_hostname = verify_hostname[index];
        provider = flb_standard_chain_provider_create(config, &tls, "us-west-2", NULL,
                                                      NULL, flb_aws_client_generator(), NULL);
        TEST_CHECK(provider != NULL);
        if (provider == NULL) {
            break;
        }

        found = FLB_FALSE;
        mk_list_foreach(head, &config->upstreams) {
            upstream = mk_list_entry(head, struct flb_upstream, base._head);
            endpoint_tls = upstream->base.tls_context;
            if (endpoint_tls != NULL && endpoint_tls->vhost != NULL &&
                strcmp(endpoint_tls->vhost, host) == 0) {
                found = FLB_TRUE;
                TEST_CHECK(flb_stream_is_secure(&upstream->base) == FLB_TRUE);
                TEST_CHECK(endpoint_tls->verify == FLB_TRUE);
                TEST_CHECK(endpoint_tls->verify_hostname == verify_hostname[index]);
                break;
            }
        }
        TEST_CHECK(found == FLB_TRUE);
        flb_aws_provider_destroy(provider);
    }

    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "", 1);
    flb_config_exit(config);
}

static void test_http_provider_server_failure()
{
    struct flb_aws_provider *provider;
    struct flb_aws_credentials *creds;
    struct flb_config *config;
    int ret;

    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "https://customers-vpc-credential-vending-server/iam_credentials/pod1", 1);
    flb_test_setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", TEST_AUTHORIZATION_TOKEN_FILE, 1);

    setup_test(FLB_AWS_CLIENT_MOCK(
        response(
            expect(URI, "/iam_credentials/pod1"),
            expect(METHOD, FLB_HTTP_GET),
            expect(HEADER, "Authorization", "local-http-credential-server-authorization-token"),
            set(STATUS, 400),
            set(PAYLOAD, "{\"Message\": \"Invalid Authorization token\",\"Code\": \"ClientError\"}"),
            set(PAYLOAD_SIZE, 64)
        ),
        response(
            expect(URI, "/iam_credentials/pod1"),
            expect(METHOD, FLB_HTTP_GET),
            expect(HEADER, "Authorization", "local-http-credential-server-authorization-token"),
            set(STATUS, 500),
            set(PAYLOAD, "{\"Message\": \"Internal Server Error\",\"Code\": \"ServerError\"}"),
            set(PAYLOAD_SIZE, 58)
        )
    ), &provider, &config);

    flb_time_msleep(1000);

    /* Endpoint failure, no creds returnd */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_ASSERT(creds == NULL);

    /* refresh should return 0 (success) */
    ret = provider->provider_vtable->refresh(provider);
    TEST_CHECK(ret != 0);

    /* Check we have exhausted our response list */
    TEST_CHECK(flb_aws_client_mock_generator_count_unused_requests() == 0);

    cleanup_test(provider, config);
}

static void test_http_validator_invalid_host()
{
    struct flb_aws_provider *provider;
    struct flb_config *config;

    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://104.156.107.142:80/iam_credentials/pod1", 1);
    flb_test_setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", "password", 1);

    flb_aws_client_mock_configure_generator(NULL);

    config = flb_calloc(1, sizeof(struct flb_config));
    TEST_ASSERT(config != NULL);
    mk_list_init(&config->upstreams);

    /* provider creation will fail with error message indicating host was invalid */
    provider = flb_http_provider_create(config, flb_aws_client_get_mock_generator());
    TEST_ASSERT(provider == NULL);

    flb_aws_client_mock_destroy_generator();
    flb_free(config);
}

static void test_http_validator_rejects_host_lookalikes()
{
    const char *uris[] = {
        "http://127.attacker.example/credentials",
        "http://127.1.attacker.example/credentials",
        "http://169.254.170.2.attacker.example/credentials",
        "http://169.254.170.23.attacker.example/credentials",
        "http://localhost.attacker.example/2016-11-01/credentialprovider/",
        "http://169.254.170.20/credentials",
        "http://[::1:2]/credentials",
        "http://[fd00:ec2::23:1]/credentials",
        "http://[::ffff:127.0.0.1]/credentials",
        "http://[2001:db8:fe80::1]/credentials",
        "httpx://127.0.0.1/credentials",
        NULL
    };
    struct flb_aws_provider *provider;
    struct flb_config *config;
    int index;

    flb_aws_client_mock_configure_generator(NULL);

    config = flb_calloc(1, sizeof(struct flb_config));
    TEST_ASSERT(config != NULL);
    mk_list_init(&config->upstreams);

    for (index = 0; uris[index] != NULL; index++) {
        flb_test_setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", uris[index], 1);
        provider = flb_http_provider_create(config, flb_aws_client_get_mock_generator());
        TEST_CHECK(provider == NULL);
        if (provider != NULL) {
            flb_aws_provider_destroy(provider);
        }
    }

    flb_aws_client_mock_destroy_generator();
    flb_free(config);
}

static void test_http_validator_accepts_allowed_addresses()
{
    const char *uris[] = {
        "http://127.0.0.7/credentials",
        "http://169.254.170.2/credentials",
        "http://169.254.170.23/credentials",
        "http://[::1]/credentials",
        "http://[fd00:ec2::23]/credentials",
        "http://[fe80::1]/credentials",
        NULL
    };
    struct flb_aws_provider *provider;
    struct flb_config *config;
    int index;

    config = flb_config_init();
    TEST_ASSERT(config != NULL);

    for (index = 0; uris[index] != NULL; index++) {
        flb_test_setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", uris[index], 1);
        provider = flb_http_provider_create(config, generator_in_test());
        TEST_ASSERT(provider != NULL);
        flb_aws_provider_destroy(provider);
    }

    flb_config_exit(config);
}

static void test_http_validator_invalid_port()
{
    struct flb_aws_provider *provider;
    struct flb_config *config;

    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://104.156.107.142:AA/iam_credentials/pod1", 1);
    flb_test_setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", "password", 1);

    flb_aws_client_mock_configure_generator(NULL);

    config = flb_calloc(1, sizeof(struct flb_config));
    TEST_ASSERT(config != NULL);
    TEST_ASSERT(config != NULL);

    mk_list_init(&config->upstreams);

    /* provider creation will fail with error message indicating port was invalid */
    provider = flb_http_provider_create(config, flb_aws_client_get_mock_generator());
    TEST_ASSERT(provider == NULL);

    flb_aws_client_mock_destroy_generator();
    flb_free(config);
}

static void test_http_validator_greengrass_valid()
{
    struct flb_aws_provider *provider;
    struct flb_aws_provider_http *implementation;
    struct flb_aws_credentials *creds;
    struct flb_config *config;

    /* Test valid Greengrass URL with localhost and correct path */
    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://localhost:8080/2016-11-01/credentialprovider/", 1);
    flb_test_setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", "greengrass-token", 1);

    setup_test(FLB_AWS_CLIENT_MOCK(
        response(
            expect(URI, "/2016-11-01/credentialprovider/"),
            expect(METHOD, FLB_HTTP_GET),
            expect(HEADER, "Authorization", "greengrass-token"),
            set(STATUS, 200),
            set(PAYLOAD, "{\n  \"Code\" : \"Success\",\n  \"LastUpdated\" : \"2021-09-16T18:29:09Z\",\n"
                "  \"Type\" : \"AWS-HMAC\",\n  \"AccessKeyId\" : \"GREENGRASSACCESSKEY\",\n  \"SecretAccessKey\""
                " : \"GREENGRASSSECRETKEY\",\n  \"Token\" : \"GREENGRASSTOKEN\",\n"
                "  \"Expiration\" : \"2099-09-17T00:41:00Z\"\n}"),
            set(PAYLOAD_SIZE, 257)
        )
    ), &provider, &config);

    implementation = provider->implementation;
    TEST_CHECK(strcmp(implementation->host, "127.0.0.1") == 0);

    flb_time_msleep(1000);

    /* Should successfully get credentials */
    creds = provider->provider_vtable->get_credentials(provider);
    TEST_ASSERT(creds != NULL);
    TEST_CHECK(strcmp("GREENGRASSACCESSKEY", creds->access_key_id) == 0);
    TEST_CHECK(strcmp("GREENGRASSSECRETKEY", creds->secret_access_key) == 0);
    TEST_CHECK(strcmp("GREENGRASSTOKEN", creds->session_token) == 0);

    flb_aws_credentials_destroy(creds);

    /* Check we have exhausted our response list */
    TEST_CHECK(flb_aws_client_mock_generator_count_unused_requests() == 0);

    cleanup_test(provider, config);
}

static void test_http_validator_greengrass_invalid_host()
{
    struct flb_aws_provider *provider;
    struct flb_config *config;

    /* Test invalid Greengrass URL - correct path but wrong host */
    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://example.com:8080/2016-11-01/credentialprovider/", 1);
    flb_test_setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", "greengrass-token", 1);

    flb_aws_client_mock_configure_generator(NULL);

    config = flb_calloc(1, sizeof(struct flb_config));
    TEST_ASSERT(config != NULL);
    mk_list_init(&config->upstreams);

    /* provider creation will fail because host is not localhost */
    provider = flb_http_provider_create(config, flb_aws_client_get_mock_generator());
    TEST_ASSERT(provider == NULL);

    flb_aws_client_mock_destroy_generator();
    flb_free(config);
}

static void test_http_validator_greengrass_invalid_path()
{
    struct flb_aws_provider *provider;
    struct flb_config *config;

    /* Test invalid Greengrass URL - localhost but wrong path */
    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://localhost:8080/invalid/path", 1);
    flb_test_setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", "greengrass-token", 1);

    flb_aws_client_mock_configure_generator(NULL);

    config = flb_calloc(1, sizeof(struct flb_config));
    TEST_ASSERT(config != NULL);
    mk_list_init(&config->upstreams);

    /* provider creation will fail because path doesn't match Greengrass pattern */
    provider = flb_http_provider_create(config, flb_aws_client_get_mock_generator());
    TEST_ASSERT(provider == NULL);

    flb_aws_client_mock_destroy_generator();
    flb_free(config);
}

static void test_http_validator_greengrass_invalid_path_prefix()
{
    struct flb_aws_provider *provider;
    struct flb_config *config;

    /* Test invalid Greengrass URL - localhost but path has Greengrass pattern in middle, not at start */
    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://localhost:8080/prefix/2016-11-01/credentialprovider/", 1);
    flb_test_setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN", "greengrass-token", 1);

    flb_aws_client_mock_configure_generator(NULL);

    config = flb_calloc(1, sizeof(struct flb_config));
    TEST_ASSERT(config != NULL);
    mk_list_init(&config->upstreams);

    /* provider creation will fail because path doesn't start with Greengrass pattern */
    provider = flb_http_provider_create(config, flb_aws_client_get_mock_generator());
    TEST_ASSERT(provider == NULL);

    flb_aws_client_mock_destroy_generator();
    flb_free(config);
}

static void test_http_mock_optional_values()
{
    struct flb_aws_client_mock_request_chain *chain;

    TEST_CHECK(FLB_AWS_CLIENT_MOCK_COUNT64() == 0);
    TEST_CHECK(FLB_AWS_CLIENT_MOCK_COUNT64("one") == 1);
    TEST_CHECK(FLB_AWS_CLIENT_MOCK_COUNT64("one", "two") == 2);

    chain = FLB_AWS_CLIENT_MOCK(
        response(expect(METHOD, FLB_HTTP_GET), set(STATUS, 200)),
        response(expect(HEADER, "Authorization", "test-token"))
    );

    TEST_CHECK(chain->length == 2);
    TEST_CHECK(chain->responses[0].length == 2);
    TEST_CHECK(chain->responses[1].length == 1);
    TEST_CHECK(chain->responses[0].config_parameters[0].config_value_2 == NULL);
    TEST_CHECK(chain->responses[0].config_parameters[1].config_value_2 == NULL);
    TEST_CHECK(strcmp(chain->responses[1].config_parameters[0].config_value_2,
                      "test-token") == 0);
}

/*
 * upstream_set() turns TLS off while it configures the plain-HTTP
 * credentials upstream. It must give the output instance back its own
 * 'tls' setting instead of forcing it on.
 */
static void check_upstream_set_keeps_use_tls(int use_tls)
{
    struct flb_aws_provider *http_provider;
    struct flb_output_instance *ins;
    struct flb_config *cfg;

    cfg = flb_config_init();
    if (!TEST_CHECK(cfg != NULL)) {
        return;
    }

    http_provider = flb_http_provider_create(cfg, flb_aws_client_generator());
    if (!TEST_CHECK(http_provider != NULL)) {
        flb_config_exit(cfg);
        return;
    }

    ins = flb_output_new(cfg, "null", NULL, FLB_FALSE);
    if (!TEST_CHECK(ins != NULL)) {
        flb_aws_provider_destroy(http_provider);
        flb_config_exit(cfg);
        return;
    }

    ins->use_tls = use_tls;
    http_provider->provider_vtable->upstream_set(http_provider, ins);
    TEST_CHECK(ins->use_tls == use_tls);

    /* the provider upstream is linked to the instance, destroy it first */
    flb_aws_provider_destroy(http_provider);
    flb_output_instance_destroy(ins);
    flb_config_exit(cfg);
}

static void test_http_provider_upstream_set_keeps_use_tls()
{
    flb_test_setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/iam_credentials/pod1", 1);

    /* upstream_set() initializes the upstream mutex, so call it once per provider */
    check_upstream_set_keeps_use_tls(FLB_FALSE);
    check_upstream_set_keeps_use_tls(FLB_TRUE);

    flb_test_unsetenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI");
}

TEST_LIST = {
    { "test_http_mock_optional_values", test_http_mock_optional_values},
    { "test_http_provider", test_http_provider},
    { "test_http_provider_error_case", test_http_provider_error_case},
    { "test_http_provider_malformed_response",test_http_provider_malformed_response},
    { "test_http_provider_ecs_case", test_http_provider_ecs_case},
    { "test_http_provider_eks_with_token", test_http_provider_eks_with_token},
    { "test_http_provider_eks_with_token_file", test_http_provider_eks_with_token_file},
    { "test_http_provider_https_endpoint", test_http_provider_https_endpoint},
    { "test_http_provider_chain_hostname_verification",
      test_http_provider_chain_hostname_verification},
    { "test_http_provider_server_failure", test_http_provider_server_failure},
    { "test_http_validator_invalid_host", test_http_validator_invalid_host},
    { "test_http_validator_rejects_host_lookalikes", test_http_validator_rejects_host_lookalikes},
    { "test_http_validator_accepts_allowed_addresses", test_http_validator_accepts_allowed_addresses},
    { "test_http_validator_invalid_port", test_http_validator_invalid_port},
    { "test_http_validator_greengrass_valid", test_http_validator_greengrass_valid},
    { "test_http_validator_greengrass_invalid_host", test_http_validator_greengrass_invalid_host},
    { "test_http_validator_greengrass_invalid_path", test_http_validator_greengrass_invalid_path},
    { "test_http_validator_greengrass_invalid_path_prefix", test_http_validator_greengrass_invalid_path_prefix},
    { "test_http_provider_upstream_set_keeps_use_tls",
      test_http_provider_upstream_set_keeps_use_tls},
    { 0 }
};
