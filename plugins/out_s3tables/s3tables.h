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

#ifndef FLB_OUT_S3TABLES_H
#define FLB_OUT_S3TABLES_H

#include <fluent-bit/flb_aws_credentials.h>
#include <fluent-bit/flb_aws_util.h>
#include <fluent-bit/flb_output_plugin.h>
#include <fluent-bit/flb_sds.h>

#define S3TABLES_MAX_PAYLOAD_SIZE 52428800
#define S3TABLES_MAX_ROWS         500000

struct flb_s3tables {
    const char *table_arn;
    const char *region;
    const char *role_arn;
    const char *external_id;
    const char *profile;
    flb_sds_t endpoint;
    char *sts_endpoint;
    size_t max_payload_size;
    int max_records_per_request;
    int retry_requests;
    int endpoint_port;

    struct flb_tls *cred_tls;
    struct flb_tls *sts_tls;
    struct flb_tls *client_tls;
    struct flb_aws_provider *aws_provider;
    struct flb_aws_provider *base_aws_provider;
    struct flb_aws_client *s3tables_client;
    struct flb_output_instance *ins;
};

void flb_s3tables_ctx_destroy(struct flb_s3tables *ctx);
void s3tables_mock_call_count_reset(void);
int s3tables_mock_call_count_get(void);

#endif
