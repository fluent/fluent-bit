/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_kafka.h>
#include <fluent-bit/flb_aws_credentials.h>
#include <fluent-bit/aws/flb_aws_msk_iam.h>
#include <fluent-bit/tls/flb_tls.h>

#include <string.h>

#include "flb_tests_internal.h"

#define CLUSTER_ARN  "arn:aws:kafka:us-east-1:123456789012:cluster/test/abcd-1"
#define CA_FILE      FLB_TESTS_DATA_PATH "data/tls/certificate.pem"
#define MISSING_FILE FLB_TESTS_DATA_PATH "data/tls/does_not_exist.pem"

struct msk_iam_test {
    struct flb_config *config;
    rd_kafka_conf_t *kconf;
    struct flb_kafka_opaque *opaque;
    struct flb_aws_msk_iam *msk_iam;
};

static void msk_iam_test_destroy(struct msk_iam_test *t)
{
    if (t->msk_iam) {
        flb_aws_msk_iam_destroy(t->msk_iam);
    }
    if (t->kconf) {
        rd_kafka_conf_destroy(t->kconf);
    }
    if (t->opaque) {
        flb_kafka_opaque_destroy(t->opaque);
    }
    if (t->config) {
        flb_config_exit(t->config);
    }
}

static int msk_iam_test_create(struct msk_iam_test *t)
{
    memset(t, 0, sizeof(struct msk_iam_test));

    t->config = flb_config_init();
    if (!TEST_CHECK(t->config != NULL)) {
        return -1;
    }

    t->kconf = rd_kafka_conf_new();
    t->opaque = flb_kafka_opaque_create();
    if (!TEST_CHECK(t->kconf != NULL) || !TEST_CHECK(t->opaque != NULL)) {
        msk_iam_test_destroy(t);
        return -1;
    }

    t->msk_iam = flb_aws_msk_iam_register_oauth_cb(t->config, t->kconf,
                                                   CLUSTER_ARN, t->opaque);
    if (!TEST_CHECK(t->msk_iam != NULL)) {
        msk_iam_test_destroy(t);
        return -1;
    }

    return 0;
}

/* Without explicit settings the provider verifies its HTTPS endpoints */
static void test_provider_default_tls()
{
    struct msk_iam_test t;
    struct flb_aws_provider *provider;

    if (msk_iam_test_create(&t) != 0) {
        return;
    }

    provider = flb_aws_msk_iam_provider_create(t.msk_iam);
    if (TEST_CHECK(provider != NULL)) {
        if (TEST_CHECK(provider->cred_tls != NULL)) {
            TEST_CHECK(provider->cred_tls->mode == FLB_TLS_CLIENT_MODE);
            TEST_CHECK(provider->cred_tls->verify == FLB_TRUE);
            TEST_CHECK(provider->cred_tls->verify_hostname == FLB_FALSE);
        }
        flb_aws_provider_destroy(provider);
    }

    msk_iam_test_destroy(&t);
}

/* The instance TLS settings reach the provider TLS context */
static void test_provider_tls_settings()
{
    int ret;
    struct msk_iam_test t;
    struct flb_aws_msk_iam_tls tls = {0};
    struct flb_aws_provider *provider;

    if (msk_iam_test_create(&t) != 0) {
        return;
    }

    tls.verify = FLB_TRUE;
    tls.verify_hostname = FLB_TRUE;
    tls.debug = -1;
    tls.ca_file = CA_FILE;

    ret = flb_aws_msk_iam_set_tls(t.msk_iam, &tls);
    TEST_CHECK(ret == 0);

    provider = flb_aws_msk_iam_provider_create(t.msk_iam);
    if (TEST_CHECK(provider != NULL)) {
        if (TEST_CHECK(provider->cred_tls != NULL)) {
            TEST_CHECK(provider->cred_tls->verify == FLB_TRUE);
            TEST_CHECK(provider->cred_tls->verify_hostname == FLB_TRUE);
            TEST_CHECK(provider->cred_tls->ca_file != NULL &&
                       strcmp(provider->cred_tls->ca_file, CA_FILE) == 0);
        }
        flb_aws_provider_destroy(provider);
    }

    /* each provider owns a separate context */
    provider = flb_aws_msk_iam_provider_create(t.msk_iam);
    if (TEST_CHECK(provider != NULL)) {
        TEST_CHECK(provider->cred_tls != NULL);
        flb_aws_provider_destroy(provider);
    }

    msk_iam_test_destroy(&t);
}

/* No provider is created when the TLS context cannot be set up */
static void test_provider_tls_error()
{
    int ret;
    struct msk_iam_test t;
    struct flb_aws_msk_iam_tls tls = {0};
    struct flb_aws_provider *provider;

    if (msk_iam_test_create(&t) != 0) {
        return;
    }

    tls.verify = FLB_TRUE;
    tls.debug = -1;
    tls.ca_file = MISSING_FILE;

    ret = flb_aws_msk_iam_set_tls(t.msk_iam, &tls);
    TEST_CHECK(ret == 0);

    provider = flb_aws_msk_iam_provider_create(t.msk_iam);
    TEST_CHECK(provider == NULL);
    if (provider) {
        flb_aws_provider_destroy(provider);
    }

    TEST_CHECK(flb_aws_msk_iam_set_tls(NULL, &tls) == -1);
    TEST_CHECK(flb_aws_msk_iam_set_tls(t.msk_iam, NULL) == -1);
    TEST_CHECK(flb_aws_msk_iam_provider_create(NULL) == NULL);

    msk_iam_test_destroy(&t);
}

TEST_LIST = {
    { "provider_default_tls", test_provider_default_tls },
    { "provider_tls_settings", test_provider_tls_settings },
    { "provider_tls_error", test_provider_tls_error },
    { 0 }
};
