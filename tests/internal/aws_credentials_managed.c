/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_output.h>
#include <fluent-bit/flb_aws_credentials.h>

#include <stdlib.h>
#include <string.h>

#include "flb_tests_internal.h"

#define ACCESS_KEY "akid"
#define SECRET_KEY "skid"

#define AWS_ACCESS_KEY_ID              "AWS_ACCESS_KEY_ID"
#define AWS_SECRET_ACCESS_KEY          "AWS_SECRET_ACCESS_KEY"
#define EKS_POD_EXECUTION_ROLE         "EKS_POD_EXECUTION_ROLE"

#define ROLE_ARN   "arn:aws:iam::123456789012:role/test"

/* Config key prefix, kept in a fixed-size zero-padded buffer */
static char key_prefix[32] = "aws_";

static int session_name_fail;

char *__real_flb_sts_session_name(void);

/* Linked with -Wl,--wrap: lets a test fail the session name generation */
char *__wrap_flb_sts_session_name(void)
{
    if (session_name_fail == FLB_TRUE) {
        return NULL;
    }

    return __real_flb_sts_session_name();
}

struct managed_test {
    struct flb_config *config;
    struct flb_output_instance *ins;
};

static void managed_test_destroy(struct managed_test *t)
{
    unsetenv(AWS_ACCESS_KEY_ID);
    unsetenv(AWS_SECRET_ACCESS_KEY);

    if (t->ins) {
        flb_output_instance_destroy(t->ins);
    }
    if (t->config) {
        flb_config_exit(t->config);
    }
}

static int managed_test_create(struct managed_test *t)
{
    int ret;

    memset(t, 0, sizeof(struct managed_test));

    t->config = flb_config_init();
    if (!TEST_CHECK(t->config != NULL)) {
        return -1;
    }

    t->ins = flb_output_new(t->config, "null", NULL, FLB_FALSE);
    if (!TEST_CHECK(t->ins != NULL)) {
        managed_test_destroy(t);
        return -1;
    }

    /* keep the standard chain on the environment provider */
    unsetenv(EKS_POD_EXECUTION_ROLE);
    setenv(AWS_ACCESS_KEY_ID, ACCESS_KEY, 1);
    setenv(AWS_SECRET_ACCESS_KEY, SECRET_KEY, 1);

    ret = flb_output_set_property(t->ins, "aws_region", "us-west-2");
    if (!TEST_CHECK(ret == 0)) {
        managed_test_destroy(t);
        return -1;
    }

    return 0;
}

/* Without a role the standard chain is returned as the managed provider */
static void test_managed_chain_provider()
{
    struct managed_test t;
    struct flb_aws_provider *provider;
    struct flb_aws_credentials *creds;

    if (managed_test_create(&t) != 0) {
        return;
    }

    session_name_fail = FLB_FALSE;
    provider = flb_managed_chain_provider_create(t.ins, t.config, key_prefix, NULL,
                                                 flb_aws_client_generator());
    if (TEST_CHECK(provider != NULL)) {
        TEST_CHECK(provider->base_aws_provider == NULL);
        TEST_CHECK(provider->cred_tls != NULL);

        creds = provider->provider_vtable->get_credentials(provider);
        if (TEST_CHECK(creds != NULL)) {
            TEST_CHECK(strcmp(ACCESS_KEY, creds->access_key_id) == 0);
            flb_aws_credentials_destroy(creds);
        }
        flb_aws_provider_destroy(provider);
    }

    managed_test_destroy(&t);
}

/*
 * With a role configured, a failure before the STS provider exists must
 * release the standard chain and its TLS context exactly once.
 */
static void test_managed_chain_provider_role_arn_error()
{
    int ret;
    struct managed_test t;
    struct flb_aws_provider *provider;

    if (managed_test_create(&t) != 0) {
        return;
    }

    ret = flb_output_set_property(t.ins, "aws_role_arn", ROLE_ARN);
    TEST_CHECK(ret == 0);

    session_name_fail = FLB_TRUE;
    provider = flb_managed_chain_provider_create(t.ins, t.config, key_prefix, NULL,
                                                 flb_aws_client_generator());
    session_name_fail = FLB_FALSE;

    TEST_CHECK(provider == NULL);
    if (provider) {
        flb_aws_provider_destroy(provider);
    }

    managed_test_destroy(&t);
}

TEST_LIST = {
    { "managed_chain_provider", test_managed_chain_provider },
    { "managed_chain_provider_role_arn_error",
      test_managed_chain_provider_role_arn_error },
    { 0 }
};
