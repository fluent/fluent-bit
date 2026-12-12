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

#ifndef FLB_AWS_MSK_IAM_H
#define FLB_AWS_MSK_IAM_H

#include <fluent-bit/flb_aws_credentials.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_kafka.h>
#include <rdkafka.h>

struct flb_aws_msk_iam;
struct flb_aws_provider;

struct flb_msk_iam_cb {
    void *plugin_ctx;
    struct flb_aws_msk_iam *iam;
    char *broker_host;  /* Store the actual broker hostname */
};

/*
 * Register the oauthbearer refresh callback for MSK IAM authentication.
 * Returns context pointer on success or NULL on failure.
 */
struct flb_aws_msk_iam *flb_aws_msk_iam_register_oauth_cb(struct flb_config *config,
                                                          rd_kafka_conf_t *kconf,
                                                          const char *cluster_arn,
                                                          struct flb_kafka_opaque *opaque);
void flb_aws_msk_iam_destroy(struct flb_aws_msk_iam *ctx);

/*
 * TLS settings for the HTTPS endpoints used by the credential provider chain.
 * String members are borrowed: they must stay valid for the context lifetime.
 */
struct flb_aws_msk_iam_tls {
    int verify;
    int verify_hostname;
    int debug;
    const char *vhost;
    const char *ca_path;
    const char *ca_file;
    const char *crt_file;
    const char *key_file;
    const char *key_passwd;
};

/* Replace the default TLS settings (peer verification with system CAs). */
int flb_aws_msk_iam_set_tls(struct flb_aws_msk_iam *ctx,
                            const struct flb_aws_msk_iam_tls *tls);

/*
 * Create the credential provider used by the token refresh callback. The
 * provider owns a client TLS context built from the configured settings.
 */
struct flb_aws_provider *flb_aws_msk_iam_provider_create(struct flb_aws_msk_iam *ctx);

#endif
