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

#include <fluent-bit/flb_output_plugin.h>
#include <fluent-bit/flb_env.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_slist.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_opentelemetry.h>
#include <fluent-bit/flb_config_map.h>
#include <fluent-bit/flb_aws_util.h>
#include <fluent-bit/aws/flb_aws_compress.h>
#include <fluent-bit/flb_hash.h>
#include <fluent-bit/flb_random.h>
#include <fluent-bit/flb_crypto.h>
#include <fluent-bit/flb_signv4.h>
#include <fluent-bit/flb_scheduler.h>
#include <fluent-bit/flb_plugin.h>
#include <fluent-bit/flb_gzip.h>
#include <fluent-bit/flb_base64.h>
#include <fluent-bit/flb_log_event_decoder.h>
#include <fluent-bit/flb_input_blob.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/stat.h>
#ifndef FLB_SYSTEM_WINDOWS
#include <dirent.h>
#endif

#include <msgpack.h>

#include <fluent-bit/flb_hash_table.h>
#include "s3.h"
#include "s3_store.h"
#include <fluent-bit/aws/flb_aws_compress.h>

#define DEFAULT_S3_PORT 443
#define DEFAULT_S3_INSECURE_PORT 80

/* thread_local_storage for workers */

struct worker_info {
    int active_upload;
};

FLB_TLS_DEFINE(struct worker_info, s3_worker_info);

struct s3_test_env_entry {
    char *name;
    char *value;
    struct mk_list _head;
};

static pthread_mutex_t s3_test_env_mutex = PTHREAD_MUTEX_INITIALIZER;
static struct mk_list s3_test_env = {&s3_test_env, &s3_test_env};

/* Values remain immutable until reset, after all test workers have stopped. */
char *flb_s3_test_env_get(const char *name)
{
    struct mk_list *head;
    struct s3_test_env_entry *entry;
    char *value;

    pthread_mutex_lock(&s3_test_env_mutex);
    mk_list_foreach_r(head, &s3_test_env) {
        entry = mk_list_entry(head, struct s3_test_env_entry, _head);
        if (strcmp(entry->name, name) == 0) {
            value = entry->value;
            pthread_mutex_unlock(&s3_test_env_mutex);
            return value;
        }
    }
    pthread_mutex_unlock(&s3_test_env_mutex);
    return getenv(name);
}

int flb_s3_test_env_set(const char *name, const char *value, int overwrite)
{
    struct s3_test_env_entry *entry;
    struct s3_test_env_entry *previous;
    struct mk_list *head;

    entry = flb_calloc(1, sizeof(*entry));
    if (entry == NULL) {
        return -1;
    }
    entry->name = flb_strdup(name);
    entry->value = value == NULL ? NULL : flb_strdup(value);
    if (entry->name == NULL || (value != NULL && entry->value == NULL)) {
        flb_free(entry->name);
        flb_free(entry->value);
        flb_free(entry);
        return -1;
    }

    pthread_mutex_lock(&s3_test_env_mutex);
    if (!overwrite) {
        mk_list_foreach_r(head, &s3_test_env) {
            previous = mk_list_entry(head, struct s3_test_env_entry, _head);
            if (strcmp(previous->name, name) == 0) {
                if (previous->value != NULL) {
                    pthread_mutex_unlock(&s3_test_env_mutex);
                    flb_free(entry->name);
                    flb_free(entry->value);
                    flb_free(entry);
                    return 0;
                }
                break;
            }
        }
    }
    mk_list_add(&entry->_head, &s3_test_env);
    pthread_mutex_unlock(&s3_test_env_mutex);
    return 0;
}

int flb_s3_test_env_unset(const char *name)
{
    return flb_s3_test_env_set(name, NULL, 1);
}

void flb_s3_test_env_reset(void)
{
    struct mk_list *head;
    struct mk_list *tmp;
    struct s3_test_env_entry *entry;

    pthread_mutex_lock(&s3_test_env_mutex);
    mk_list_foreach_safe(head, tmp, &s3_test_env) {
        entry = mk_list_entry(head, struct s3_test_env_entry, _head);
        mk_list_del(&entry->_head);
        flb_free(entry->name);
        flb_free(entry->value);
        flb_free(entry);
    }
    pthread_mutex_unlock(&s3_test_env_mutex);
}

static int s3_timer_create(struct flb_s3 *ctx);

static int construct_request_buffer(struct flb_s3 *ctx, flb_sds_t new_data,
                                    struct s3_file *chunk,
                                    char **out_buf, size_t *out_size);

static int s3_put_object(struct flb_s3 *ctx, const char *tag, time_t file_first_log_time,
                         char *body, size_t body_size, struct s3_file *chunk);

static int put_all_chunks(struct flb_s3 *ctx, int cleanup_empty_streams);

static void cb_s3_upload(struct flb_config *ctx, void *data);

static struct multipart_upload *get_upload(struct flb_s3 *ctx,
                                           const char *tag, int tag_len);

static struct multipart_upload *create_upload(struct flb_s3 *ctx,
                                              const char *tag, int tag_len,
                                              time_t file_first_log_time);

static void remove_from_queue(struct upload_queue *entry);
static void s3_chunk_retry_exhausted_cleanup(struct flb_s3 *ctx,
                                             struct s3_file *chunk_file);
static int s3_get_retry_exhausted_action(const char *value);
static void s3_upload_queue(struct flb_config *config, void *out_context);
static void cb_s3_upload_queue(struct flb_config *config, void *out_context);
static void s3_upload_queue_retry_cancel(struct flb_s3 *ctx);
static void s3_upload_queue_release(struct flb_s3 *ctx);
static int enqueue_oldest_timed_out_chunk(struct flb_s3 *ctx, time_t now,
                                          int skip_held_tags);
static void complete_pending_uploads(struct flb_s3 *ctx);
static void complete_pending_uploads_once(struct flb_s3 *ctx, int *checked);
static int s3_uploader_timer_create(struct flb_s3 *ctx);
static int s3_uploader_part_pending(struct flb_s3 *ctx, const char *upload_id);

/* Claims keep a tag's chunks and multipart state owned across unlocked I/O. */
struct s3_upload_claim {
    const char *tag;
    int tag_len;
    struct mk_list _head;
};

static int s3_tag_busy(struct flb_s3 *ctx, const char *tag, int tag_len)
{
    struct mk_list *head;
    struct s3_upload_claim *claim;

    mk_list_foreach(head, &ctx->upload_claims) {
        claim = mk_list_entry(head, struct s3_upload_claim, _head);
        if (ctx->key_fmt_has_seq_index ||
            (claim->tag_len == tag_len && memcmp(claim->tag, tag, tag_len) == 0)) {
            return FLB_TRUE;
        }
    }
    return FLB_FALSE;
}

static void s3_claim_start(struct flb_s3 *ctx, struct s3_upload_claim *claim,
                           const char *tag, int tag_len)
{
    claim->tag = tag;
    claim->tag_len = tag_len;
    mk_list_add(&claim->_head, &ctx->upload_claims);
}

static void s3_claim_end(struct s3_upload_claim *claim)
{
    mk_list_del(&claim->_head);
}

/* Providers return owned credentials, but copying their cache must not race refresh. */
static struct flb_aws_credentials *s3_get_credentials(struct flb_aws_provider *provider)
{
    struct flb_s3 *ctx = provider->implementation;
    struct flb_aws_credentials *credentials;

    pthread_mutex_lock(&ctx->files_mutex);
    credentials = ctx->provider->provider_vtable->get_credentials(ctx->provider);
    pthread_mutex_unlock(&ctx->files_mutex);

    return credentials;
}

static int s3_refresh_credentials(struct flb_aws_provider *provider)
{
    struct flb_s3 *ctx = provider->implementation;
    int ret;

    pthread_mutex_lock(&ctx->files_mutex);
    ret = ctx->provider->provider_vtable->refresh(ctx->provider);
    pthread_mutex_unlock(&ctx->files_mutex);

    return ret;
}

static struct flb_aws_provider_vtable s3_request_provider_vtable = {
    .get_credentials = s3_get_credentials,
    .refresh = s3_refresh_credentials
};

/* Snapshot mutable client state while allowing independent network requests. */
static struct flb_http_client *s3_request_do(struct flb_s3 *ctx,
                                             int method, const char *uri,
                                             const char *body, size_t body_size,
                                             struct flb_aws_header *headers, size_t headers_count,
                                             int *deferred, char *presigned_host,
                                             const char *presigned_authority,
                                             struct flb_upstream *upstream)
{
    uint64_t generation;
    struct flb_aws_client client;
    struct flb_aws_provider provider = {0};
    struct flb_http_client *response;

    *deferred = !s3_uploader_admit(ctx, &generation);
    if (*deferred) {
        return NULL;
    }

    /* Only credential acquisition/refresh use the shared synchronous provider. */
    provider.provider_vtable = &s3_request_provider_vtable;
    provider.implementation = ctx;
    client = *ctx->s3_client;
    if (presigned_host != NULL) {
        client.host = presigned_host;
        client.host_header = presigned_authority;
        client.port = 0;
        client.upstream = upstream;
        client.has_auth = FLB_FALSE;
    }
    if (ctx->uploader_gate_initialized) {
        /* Every uploader retry needs its own admission decision. */
        client.retry_requests = FLB_FALSE;
    }
    client.provider = &provider;
    pthread_mutex_unlock(&ctx->files_mutex);
    response = client.client_vtable->request(&client, method, uri, body, body_size,
                                             headers, headers_count);
    pthread_mutex_lock(&ctx->files_mutex);
    if (s3_uploader_response(ctx, response, generation)) {
        *deferred = FLB_TRUE;
        flb_http_client_destroy(response);
        response = NULL;
    }
    if (ctx->s3_client->extra_user_agent == NULL) {
        ctx->s3_client->extra_user_agent = client.extra_user_agent;
    }
    else if (client.extra_user_agent != ctx->s3_client->extra_user_agent) {
        flb_sds_destroy(client.extra_user_agent);
    }
    if (client.refresh_limit > ctx->s3_client->refresh_limit) {
        ctx->s3_client->refresh_limit = client.refresh_limit;
    }
    return response;
}

struct flb_http_client *s3_request(struct flb_s3 *ctx,
                                  int method, const char *uri,
                                  const char *body, size_t body_size,
                                  struct flb_aws_header *headers, size_t headers_count,
                                  int *deferred)
{
    return s3_request_do(ctx, method, uri, body, body_size, headers, headers_count,
                         deferred, NULL, NULL, NULL);
}

struct flb_http_client *s3_presigned_request(struct flb_s3 *ctx,
                                            int method, const char *url,
                                            const char *body, size_t body_size,
                                            struct flb_aws_header *headers, size_t headers_count,
                                            int *deferred)
{
    int ret;
    int flags;
    long port_number;
    size_t authority_len;
    const char *authority;
    flb_sds_t host_header = NULL;
    char *end;
    char *scheme = NULL;
    char *host = NULL;
    char *port = NULL;
    char *uri = NULL;
    struct flb_http_client *response = NULL;
    struct flb_output_instance *ins = ctx->ins;
    struct flb_tls *tls = NULL;
    struct flb_upstream *upstream;
    struct flb_upstream worker_upstream;
    struct mk_list *worker_upstreams;

    *deferred = FLB_FALSE;
    ret = flb_utils_url_split(url, &scheme, &host, &port, &uri);
    if (ret != 0 || scheme == NULL || host == NULL || host[0] == '\0' || uri == NULL) {
        flb_plg_error(ins, "Invalid presigned S3 URL");
        goto cleanup;
    }

    if (strcasecmp(scheme, "https") == 0) {
        flags = FLB_IO_TLS;
        port_number = 443;
    }
    else if (strcasecmp(scheme, "http") == 0) {
        flags = FLB_IO_TCP;
        port_number = 80;
    }
    else {
        flb_plg_error(ins, "Unsupported scheme in presigned S3 URL");
        goto cleanup;
    }

    /* Preserve the signed authority, including IPv6 brackets and explicit ports. */
    authority = url + strlen(scheme) + 3;
    authority_len = strcspn(authority, "/?#");
    if (authority_len == 0 || authority[authority_len - 1] == ':' ||
        memchr(authority, '@', authority_len) != NULL) {
        flb_plg_error(ins, "Invalid authority in presigned S3 URL");
        goto cleanup;
    }

    if (port != NULL) {
        port_number = strtol(port, &end, 10);
        if (port[0] < '0' || port[0] > '9' || *end != '\0' ||
            port_number < 1 || port_number > 65535) {
            flb_plg_error(ins, "Invalid port in presigned S3 URL");
            goto cleanup;
        }
    }

    host_header = flb_sds_create_len(authority, authority_len);
    if (host_header == NULL) {
        goto cleanup;
    }

    if (flags == FLB_IO_TLS) {
        tls = flb_tls_create(FLB_TLS_CLIENT_MODE, ins->tls_verify, ins->tls_debug, host,
                             ins->tls_ca_path, ins->tls_ca_file, ins->tls_crt_file,
                             ins->tls_key_file, ins->tls_key_passwd);
        if (tls == NULL) {
            flb_plg_error(ins, "Could not create TLS context for presigned S3 URL");
            goto cleanup;
        }
        flb_tls_set_verify_hostname(tls, ins->tls_verify_hostname);
    }

    /* Keep each signed endpoint and its connections private to this request. */
    upstream = flb_upstream_create_thread_safe(ins->config, host, (int) port_number, flags, tls);
    if (upstream == NULL) {
        goto cleanup;
    }

    upstream->base.net = ctx->s3_client->upstream->base.net;
    upstream->base.net.keepalive = FLB_FALSE;
    flb_stream_disable_keepalive(&upstream->base);
    flb_stream_disable_async_mode(&upstream->base);

    if (upstream->base.net.proxy_env_ignore && upstream->proxied_host != NULL) {
        flb_free(upstream->tcp_host);
        upstream->tcp_host = upstream->proxied_host;
        upstream->tcp_port = upstream->proxied_port;
        upstream->proxied_host = NULL;
        upstream->proxied_port = 0;
    }

#ifdef FLB_HAVE_TLS
    if (upstream->proxied_host != NULL &&
        flb_upstream_proxy_tls_setup(upstream, ins->tls_proxy_verify,
                                     ins->tls_proxy_verify_hostname,
                                     ins->tls_proxy_ca_path, ins->tls_proxy_ca_file) != 0) {
        flb_upstream_destroy(upstream);
        goto cleanup;
    }
#endif

    /* In output workers the lookup uses the current worker's upstream list. */
    worker_upstreams = flb_upstream_list_get();
    if (worker_upstreams != NULL) {
        flb_upstream_queue_init(&worker_upstream.queue);
        worker_upstream.parent_upstream = upstream;
        mk_list_add(&worker_upstream.base._head, worker_upstreams);
    }

    response = s3_request_do(ctx, method, uri, body, body_size, headers, headers_count,
                             deferred, host, host_header, upstream);
    flb_upstream_destroy(upstream);
    if (worker_upstreams != NULL) {
        mk_list_del(&worker_upstream.base._head);
    }

cleanup:
    if (tls != NULL) {
        flb_tls_destroy(tls);
    }
    flb_sds_destroy(host_header);
    flb_free(scheme);
    flb_free(host);
    flb_free(port);
    flb_free(uri);
    return response;
}

static struct flb_http_client *s3_blob_request(struct flb_s3 *ctx, int method,
                                              const char *uri, const char *body, size_t body_size,
                                              struct flb_aws_header *headers, size_t headers_count,
                                              int *deferred)
{
    struct flb_http_client *response;

    /* Blob PutObject enters without files_mutex; multipart callers already own it. */
    pthread_mutex_lock(&ctx->files_mutex);
    if (ctx->authorization_endpoint_url != NULL) {
        response = s3_presigned_request(ctx, method, uri, body, body_size,
                                        headers, headers_count, deferred);
    }
    else {
        response = s3_request(ctx, method, uri, body, body_size, headers, headers_count, deferred);
    }
    pthread_mutex_unlock(&ctx->files_mutex);
    return response;
}

static int blob_initialize_authorization_endpoint_upstream(struct flb_s3 *context);

static flb_sds_t s3_format_event_chunk(struct flb_s3 *ctx,
                                       struct flb_event_chunk *event_chunk,
                                       struct flb_config *config);

/*
 * enable_parquet_format - configure context for Parquet output
 *
 * Sets the S3 format to Parquet and forces PutObject mode.
 * Returns 0 on success, -1 if Parquet support was not compiled in.
 */
static int enable_parquet_format(struct flb_s3 *ctx)
{
#ifdef FLB_HAVE_ARROW_PARQUET
    ctx->s3_format = FLB_S3_FORMAT_PARQUET;
    ctx->use_put_object = FLB_TRUE;
    return 0;
#else
    flb_plg_error(ctx->ins,
                  "parquet format requires parquet-glib at compile time");
    return -1;
#endif
}

/*
 * enable_arrow_format - configure context for Apache Arrow output
 *
 * Sets the S3 format to Arrow and forces PutObject mode. Columnar formats
 * must be written as a single complete object, so multipart upload is not
 * supported.
 * Returns 0 on success, -1 if Arrow support was not compiled in.
 */
static int enable_arrow_format(struct flb_s3 *ctx)
{
#ifdef FLB_HAVE_ARROW
    ctx->s3_format = FLB_S3_FORMAT_ARROW;
    ctx->use_put_object = FLB_TRUE;
    return 0;
#else
    flb_plg_error(ctx->ins,
                  "arrow format requires arrow-glib at compile time");
    return -1;
#endif
}

/*
 * parse_output_format - resolve format string to format constant
 *
 * Returns FLB_S3_FORMAT_PARQUET for "parquet" and FLB_S3_FORMAT_ARROW for
 * "arrow", otherwise delegates to flb_pack_to_json_format_type for JSON
 * format types.
 */
static int parse_output_format(const char *format)
{
    if (strcasecmp(format, "parquet") == 0) {
        return FLB_S3_FORMAT_PARQUET;
    }
    if (strcasecmp(format, "arrow") == 0) {
        return FLB_S3_FORMAT_ARROW;
    }
    return flb_pack_to_json_format_type(format);
}

/*
 * validate_format_compression - check a codec is valid for a columnar format
 *
 * Compression is an axis applied on top of the format, but each columnar
 * format only accepts a subset of codecs:
 *   - Parquet: none, snappy, gzip, zstd (page-level codec).
 *   - Arrow/Feather: none, zstd (Arrow IPC only supports ZSTD).
 *
 * Returns 0 if the FLB_AWS_COMPRESS_* codec is valid for s3_format, else -1.
 */
static int validate_format_compression(int s3_format, int compression_type)
{
    if (s3_format == FLB_S3_FORMAT_PARQUET) {
        switch (compression_type) {
        case FLB_AWS_COMPRESS_NONE:
        case FLB_AWS_COMPRESS_SNAPPY:
        case FLB_AWS_COMPRESS_GZIP:
        case FLB_AWS_COMPRESS_ZSTD:
            return 0;
        default:
            return -1;
        }
    }
    if (s3_format == FLB_S3_FORMAT_ARROW) {
        switch (compression_type) {
        case FLB_AWS_COMPRESS_NONE:
        case FLB_AWS_COMPRESS_ZSTD:
            return 0;
        default:
            return -1;
        }
    }
    return -1;
}

/*
 * s3_format_is_columnar - report whether a format compresses internally
 *
 * Columnar formats (Parquet, Arrow) embed compression inside the file, so the
 * 'compression' codec is applied by the format writer and the uploaded object
 * must NOT carry a byte-level Content-Encoding header.
 */
static int s3_format_is_columnar(int s3_format)
{
    return (s3_format == FLB_S3_FORMAT_PARQUET ||
            s3_format == FLB_S3_FORMAT_ARROW);
}

/*
 * s3_format_to_aws_compress_format - convert an S3 output format to the
 * aws-compress columnar format identifier
 *
 * Translates FLB_S3_FORMAT_* to the FLB_AWS_COMPRESS_FORMAT_* identifier
 * consumed by flb_aws_compression_compress_columnar(), keeping the
 * compression layer decoupled from the plugin's format enum. Returns -1 for
 * any format that is not a known columnar format, so a future format added to
 * s3_format_is_columnar() but not mapped here fails loudly instead of being
 * silently emitted as Arrow.
 */
static int s3_format_to_aws_compress_format(int s3_format)
{
    if (s3_format == FLB_S3_FORMAT_PARQUET) {
        return FLB_AWS_COMPRESS_FORMAT_PARQUET;
    }
    if (s3_format == FLB_S3_FORMAT_ARROW) {
        return FLB_AWS_COMPRESS_FORMAT_ARROW;
    }
    return -1;
}

static struct flb_aws_header *get_content_encoding_header(int compression_type)
{
    static struct flb_aws_header gzip_header = {
        .key = "Content-Encoding",
        .key_len = 16,
        .val = "gzip",
        .val_len = 4,
    };

    static struct flb_aws_header zstd_header = {
        .key = "Content-Encoding",
        .key_len = 16,
        .val = "zstd",
        .val_len = 4,
    };

    static struct flb_aws_header snappy_header = {
        .key = "Content-Encoding",
        .key_len = 16,
        .val = "snappy",
        .val_len = 6,
    };

    switch (compression_type) {
        case FLB_AWS_COMPRESS_GZIP:
            return &gzip_header;
        case FLB_AWS_COMPRESS_ZSTD:
            return &zstd_header;
        case FLB_AWS_COMPRESS_SNAPPY:
            return &snappy_header;
        default:
            return NULL;
    }
}

static struct flb_aws_header content_type_header = {
    .key = "Content-Type",
    .key_len = 12,
    .val = "",
    .val_len = 0,
};

static struct flb_aws_header canned_acl_header = {
    .key = "x-amz-acl",
    .key_len = 9,
    .val = "",
    .val_len = 0,
};

static struct flb_aws_header content_md5_header = {
    .key = "Content-MD5",
    .key_len = 11,
    .val = "",
    .val_len = 0,
};

static struct flb_aws_header storage_class_header = {
    .key = "x-amz-storage-class",
    .key_len = 19,
    .val = "",
    .val_len = 0,
};

static char *mock_error_response(char *error_env_var)
{
    char *err_val = NULL;
    char *error = NULL;
    int len = 0;

    err_val = flb_s3_test_env_get(error_env_var);
    if (err_val != NULL && strlen(err_val) > 0) {
        error = flb_calloc(strlen(err_val) + 1, sizeof(char));
        if (error == NULL) {
            flb_errno();
            return NULL;
        }

        len = strlen(err_val);
        memcpy(error, err_val, len);
        error[len] = '\0';
        return error;
    }

    return NULL;
}

int s3_plugin_under_test()
{
    if (flb_s3_test_env_get("FLB_S3_PLUGIN_UNDER_TEST") != NULL) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

int create_headers(struct flb_s3 *ctx, char *body_md5,
                   struct flb_aws_header **headers, int *num_headers,
                   int multipart_upload)
{
    int n = 0;
    int headers_len = 0;
    struct flb_aws_header *s3_headers = NULL;
    struct flb_aws_header *encoding_header = NULL;

    if (ctx->content_type != NULL) {
        headers_len++;
    }
    if (!s3_format_is_columnar(ctx->s3_format) &&
        (ctx->compression == FLB_AWS_COMPRESS_GZIP ||
         ctx->compression == FLB_AWS_COMPRESS_ZSTD ||
         ctx->compression == FLB_AWS_COMPRESS_SNAPPY)) {
        headers_len++;
    }
    if (ctx->canned_acl != NULL) {
        headers_len++;
    }
    if (body_md5 != NULL && strlen(body_md5) && multipart_upload == FLB_FALSE) {
        headers_len++;
    }
    if (ctx->storage_class != NULL) {
        headers_len++;
    }
    if (headers_len == 0) {
        *num_headers = headers_len;
        *headers = s3_headers;
        return 0;
    }

    s3_headers = flb_calloc(headers_len, sizeof(struct flb_aws_header));
    if (s3_headers == NULL) {
        flb_errno();
        return -1;
    }

    if (ctx->content_type != NULL) {
        s3_headers[n] = content_type_header;
        s3_headers[n].val = ctx->content_type;
        s3_headers[n].val_len = strlen(ctx->content_type);
        n++;
    }
    if (!s3_format_is_columnar(ctx->s3_format) &&
        (ctx->compression == FLB_AWS_COMPRESS_GZIP ||
         ctx->compression == FLB_AWS_COMPRESS_ZSTD ||
         ctx->compression == FLB_AWS_COMPRESS_SNAPPY)) {
        encoding_header = get_content_encoding_header(ctx->compression);

        if (encoding_header == NULL) {
            flb_errno();
            flb_free(s3_headers);
            return -1;
        }
        s3_headers[n] = *encoding_header;
        n++;
    }
    if (ctx->canned_acl != NULL) {
        s3_headers[n] = canned_acl_header;
        s3_headers[n].val = ctx->canned_acl;
        s3_headers[n].val_len = strlen(ctx->canned_acl);
        n++;
    }
    if (body_md5 != NULL && strlen(body_md5) && multipart_upload == FLB_FALSE) {
        s3_headers[n] = content_md5_header;
        s3_headers[n].val = body_md5;
        s3_headers[n].val_len = strlen(body_md5);
        n++;
    }
    if (ctx->storage_class != NULL) {
        s3_headers[n] = storage_class_header;
        s3_headers[n].val = ctx->storage_class;
        s3_headers[n].val_len = strlen(ctx->storage_class);
    }

    *num_headers = headers_len;
    *headers = s3_headers;
    return 0;
};

/*
 * Track mock API call counts in synchronized test state
 * so tests can assert the exact number of S3 API attempts.
 */
static void mock_s3_call_increment_counter(char *api)
{
    char env_var[64];
    char *val;
    int count;
    char buf[16];

    snprintf(env_var, sizeof(env_var), "TEST_%s_CALL_COUNT", api);
    val = flb_s3_test_env_get(env_var);
    count = val ? atoi(val) : 0;
    count++;
    snprintf(buf, sizeof(buf), "%d", count);
    flb_s3_test_env_set(env_var, buf, 1);
}

static void mock_s3_call_record_uri(char *api, char *uri)
{
    char count_env_var[64];
    char uri_env_var[64];
    char *count;

    if (flb_s3_test_env_get("TEST_RECORD_S3_URIS") == NULL) {
        return;
    }

    snprintf(count_env_var, sizeof(count_env_var), "TEST_%s_CALL_COUNT", api);
    count = flb_s3_test_env_get(count_env_var);
    if (count == NULL) {
        return;
    }

    snprintf(uri_env_var, sizeof(uri_env_var), "TEST_%s_URI_%s", api, count);
    flb_s3_test_env_set(uri_env_var, uri, 1);
}

struct flb_http_client *mock_s3_call(char *error_env_var, char *api)
{
    /* create an http client so that we can set the response */
    struct flb_http_client *c = NULL;
    char *error = mock_error_response(error_env_var);
    char *resp;
    int len;

    mock_s3_call_increment_counter(api);

    c = flb_calloc(1, sizeof(struct flb_http_client));
    if (!c) {
        flb_errno();
        flb_free(error);
        return NULL;
    }
    mk_list_init(&c->headers);

    if (error != NULL) {
        c->resp.status = 400;
        /* resp.data is freed on destroy, payload is supposed to reference it */
        c->resp.data = error;
        c->resp.payload = c->resp.data;
        c->resp.payload_size = strlen(error);
    }
    else {
        c->resp.status = 200;
        c->resp.payload = "";
        c->resp.payload_size = 0;
        if (strcmp(api, "CreateMultipartUpload") == 0) {
            /* mocked success response */
            c->resp.payload = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<InitiateMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\n"
              "<Bucket>example-bucket</Bucket>\n"
              "<Key>example-object</Key>\n"
              "<UploadId>VXBsb2FkIElEIGZvciA2aWWpbmcncyBteS1tb3ZpZS5tMnRzIHVwbG9hZA</UploadId>\n"
            "</InitiateMultipartUploadResult>";
            c->resp.payload_size = strlen(c->resp.payload);
        }
        else if (strcmp(api, "AbortMultipartUpload") == 0) {
            /* mocked success response */
            c->resp.status = 204;
            resp =            "Date:  Mon, 1 Nov 2010 20:34:56 GMT\n"
                              "ETag: \"b54357faf0632cce46e942fa68356b38\"\n"
                              "Content-Length: 0\n"
                              "Connection: keep-alive\n"
                              "Server: AmazonS3";
            /* since etag is in the headers, this code uses resp.data */
            len = strlen(resp);
            c->resp.data = flb_calloc(len + 1, sizeof(char));
            if (!c->resp.data) {
                flb_errno();
                flb_free(c);
                return NULL;
            }
            memcpy(c->resp.data, resp, len);
            c->resp.data[len] = '\0';
            c->resp.data_size = len;
        }
        else if (strcmp(api, "UploadPart") == 0) {
            /* mocked success response */
            resp =            "Date:  Mon, 1 Nov 2010 20:34:56 GMT\n"
                              "ETag: \"b54357faf0632cce46e942fa68356b38\"\n"
                              "Content-Length: 0\n"
                              "Connection: keep-alive\n"
                              "Server: AmazonS3";
            /* since etag is in the headers, this code uses resp.data */
            len = strlen(resp);
            c->resp.data = flb_calloc(len + 1, sizeof(char));
            if (!c->resp.data) {
                flb_errno();
                flb_free(c);
                return NULL;
            }
            memcpy(c->resp.data, resp, len);
            c->resp.data[len] = '\0';
            c->resp.data_size = len;
        }
        else {
            c->resp.payload = "";
            c->resp.payload_size = 0;
        }
    }

    return c;
}

static struct flb_http_client *mock_s3_call_for_tag(char *error_env_var,
                                                    char *error_tag_env_var,
                                                    char *api,
                                                    const char *tag,
                                                    int tag_len)
{
    char *error_tag;

    error_tag = flb_s3_test_env_get(error_tag_env_var);
    if (error_tag != NULL &&
        (strlen(error_tag) != tag_len || memcmp(error_tag, tag, tag_len) != 0)) {
        return mock_s3_call("TEST_S3_OTHER_TAG_ERROR", api);
    }

    return mock_s3_call(error_env_var, api);
}

static flb_sds_t concat_path(char *p1, char *p2)
{
    flb_sds_t dir;
    flb_sds_t tmp;

    dir = flb_sds_create_size(64);

    tmp = flb_sds_printf(&dir, "%s/%s", p1, p2);
    if (!tmp) {
        flb_errno();
        flb_sds_destroy(dir);
        return NULL;
    }
    dir = tmp;

    return dir;
}

static flb_sds_t create_buffer_path(struct flb_s3 *ctx)
{
#ifdef FLB_SYSTEM_WINDOWS
    char *temp_dir;
    flb_sds_t dir;
    flb_sds_t tmp;

    if (strcmp(ctx->store_dir, "/tmp/fluent-bit/s3") == 0) {
        temp_dir = getenv("TEMP");
        if (temp_dir == NULL) {
            temp_dir = getenv("TMP");
        }

        if (temp_dir != NULL) {
            dir = flb_sds_create_size(64);
            tmp = flb_sds_printf(&dir, "%s/fluent-bit/s3/%s",
                                 temp_dir, ctx->bucket);
            if (tmp == NULL) {
                flb_errno();
                flb_sds_destroy(dir);
                return NULL;
            }

            return tmp;
        }
    }
#endif

    return concat_path(ctx->store_dir, ctx->bucket);
}

/* Reads in index value from metadata file and sets seq_index to value */
static int read_seq_index(char *seq_index_file, uint64_t *seq_index)
{
    FILE *fp;
    int ret;

    fp = fopen(seq_index_file, "r");
    if (fp == NULL) {
        flb_errno();
        return -1;
    }

    ret = fscanf(fp, "%"PRIu64, seq_index);
    if (ret != 1) {
        fclose(fp);
        flb_errno();
        return -1;
    }

    fclose(fp);
    return 0;
}

/* Writes index value to metadata file */
static int write_seq_index(char *seq_index_file, uint64_t seq_index)
{
    FILE *fp;
    int ret;

    fp = fopen(seq_index_file, "w+");
    if (fp == NULL) {
        flb_errno();
        return -1;
    }

    ret = fprintf(fp, "%"PRIu64, seq_index);
    if (ret < 0) {
        fclose(fp);
        flb_errno();
        return -1;
    }

    fclose(fp);
    return 0;
}

static int write_seq_index_atomic(const char *seq_index_file, uint64_t seq_index)
{
    FILE *fp;
    int ret;
    uint64_t suffix;
    flb_sds_t temp_path;

    if (flb_random_bytes((unsigned char *) &suffix, sizeof(suffix)) != 0) {
        return -1;
    }

    temp_path = flb_sds_create_size(strlen(seq_index_file) + sizeof(".tmp.") + 16);
    if (temp_path == NULL) {
        return -1;
    }

    if (!flb_sds_printf(&temp_path, "%s.tmp.%016" PRIx64, seq_index_file, suffix)) {
        flb_sds_destroy(temp_path);
        return -1;
    }

    fp = fopen(temp_path, "wx");
    if (fp == NULL) {
        flb_errno();
        flb_sds_destroy(temp_path);
        return -1;
    }

    ret = 0;
    if (fprintf(fp, "%" PRIu64, seq_index) < 0 || fflush(fp) != 0) {
        ret = -1;
    }
    if (fclose(fp) != 0) {
        ret = -1;
    }
    if (ret == 0) {
#ifdef FLB_SYSTEM_WINDOWS
        ret = MoveFileExA(temp_path, seq_index_file, MOVEFILE_REPLACE_EXISTING) ? 0 : -1;
#else
        ret = rename(temp_path, seq_index_file);
#endif
    }
    if (ret != 0) {
        remove(temp_path);
    }

    flb_sds_destroy(temp_path);
    return ret;
}

static int prepare_tag_seq_index(struct flb_s3 *ctx,
                                 const char *tag, size_t tag_len,
                                 uint64_t *value, flb_sds_t *file_path)
{
    int ret;
    int output_id_len;
    size_t i;
    size_t path_size;
    unsigned char tag_digest[32];
    char tag_digest_hex[65];
    flb_sds_t path;
    flb_sds_t tmp;

    *file_path = NULL;

    ret = flb_hash_simple(FLB_HASH_SHA256,
                          (unsigned char *) tag, tag_len,
                          tag_digest, sizeof(tag_digest));
    if (ret != FLB_CRYPTO_SUCCESS) {
        flb_plg_error(ctx->ins, "Failed to hash tag for sequential index metadata");
        return -1;
    }

    for (i = 0; i < sizeof(tag_digest); i++) {
        snprintf(tag_digest_hex + (i * 2), 3, "%02x",
                 (unsigned int) tag_digest[i]);
    }
    tag_digest_hex[64] = '\0';

    output_id_len = snprintf(NULL, 0, "%d", ctx->ins->id);
    if (output_id_len < 0) {
        flb_plg_error(ctx->ins,
                      "Failed to format output ID for sequential index metadata");
        return -1;
    }

    /* SDS allocates the terminating NUL separately. */
    path_size = flb_sds_len(ctx->metadata_dir) +
                (sizeof("/seq_index_") - 1) +
                (size_t) output_id_len +
                1 +                              /* digest separator */
                (sizeof(tag_digest_hex) - 1);

    path = flb_sds_create_size(path_size);
    if (path == NULL) {
        flb_errno();
        return -1;
    }

    tmp = flb_sds_printf(&path, "%s/seq_index_%d_%s",
                         ctx->metadata_dir, ctx->ins->id, tag_digest_hex);
    if (tmp == NULL) {
        flb_errno();
        flb_sds_destroy(path);
        return -1;
    }
    path = tmp;

    if (access(path, F_OK) != 0) {
        if (errno != ENOENT) {
            flb_plg_error(ctx->ins,
                          "Failed to access sequential index metadata file %s",
                          path);
            flb_sds_destroy(path);
            return -1;
        }

        /* Start beyond keys previously allocated by the shared counter. */
        *value = ctx->seq_index;
        ret = write_seq_index_atomic(path, *value);
        if (ret < 0) {
            flb_plg_error(ctx->ins,
                          "Failed to initialize sequential index metadata file %s",
                          path);
            flb_sds_destroy(path);
            return -1;
        }
    }
    else {
        ret = read_seq_index(path, value);
        if (ret < 0) {
            flb_plg_error(ctx->ins,
                          "Failed to read sequential index metadata file %s",
                          path);
            flb_sds_destroy(path);
            return -1;
        }
    }

    if (*value < ctx->seq_index) {
        *value = ctx->seq_index;
    }
    *file_path = path;
    return 0;
}

static int write_selected_seq_index(struct flb_s3 *ctx, char *path, uint64_t index)
{
    if (ctx->index_per_tag == FLB_TRUE) {
        return write_seq_index_atomic(path, index);
    }

    return write_seq_index(path, index);
}

static int check_tag_seq_index(struct flb_s3 *ctx, const char *name,
                               const char *prefix, size_t prefix_len, uint64_t *highest)
{
    int ret;
    uint64_t value;
    const char *hash;
    flb_sds_t path;

    if (strncmp(name, prefix, prefix_len) != 0) {
        return 0;
    }

    hash = name + prefix_len;
    if (strlen(hash) != 64 || strspn(hash, "0123456789abcdef") != 64) {
        return 0;
    }

    path = flb_sds_create_size(flb_sds_len(ctx->metadata_dir) + strlen(name) + 2);
    if (path == NULL) {
        return -1;
    }
    if (flb_sds_printf(&path, "%s/%s", ctx->metadata_dir, name) == NULL) {
        flb_sds_destroy(path);
        return -1;
    }
    ret = read_seq_index(path, &value);
    if (ret < 0) {
        flb_plg_error(ctx->ins, "Failed to read sequential index metadata file %s", path);
    }
    else if (value == UINT64_MAX) {
        flb_plg_error(ctx->ins, "Sequential index exhausted in metadata file %s", path);
        ret = -1;
    }
    else if (value > *highest) {
        *highest = value;
    }
    flb_sds_destroy(path);
    return ret;
}

static int reconcile_shared_seq_index(struct flb_s3 *ctx)
{
    int ret = 0;
    char prefix[32];
    size_t prefix_len;
    uint64_t highest = ctx->seq_index;
#ifdef FLB_SYSTEM_WINDOWS
    flb_sds_t pattern;
    HANDLE handle;
    WIN32_FIND_DATAA entry;
#else
    DIR *dir;
    struct dirent *entry;
#endif

    prefix_len = snprintf(prefix, sizeof(prefix), "seq_index_%d_", ctx->ins->id);
#ifdef FLB_SYSTEM_WINDOWS
    pattern = flb_sds_create(ctx->metadata_dir);
    if (pattern == NULL) {
        return -1;
    }
    if (flb_sds_cat_safe(&pattern, "\\*", 2) < 0) {
        flb_sds_destroy(pattern);
        return -1;
    }
    handle = FindFirstFileA(pattern, &entry);
    if (handle == INVALID_HANDLE_VALUE) {
        ret = GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : -1;
        flb_sds_destroy(pattern);
        return ret;
    }
    flb_sds_destroy(pattern);
    do {
        ret = check_tag_seq_index(ctx, entry.cFileName, prefix, prefix_len, &highest);
        if (ret < 0) {
            break;
        }
    } while (FindNextFileA(handle, &entry));
    if (ret == 0 && GetLastError() != ERROR_NO_MORE_FILES) {
        ret = -1;
    }
    FindClose(handle);
#else
    dir = opendir(ctx->metadata_dir);
    if (dir == NULL) {
        return -1;
    }
    for (;;) {
        errno = 0;
        entry = readdir(dir);
        if (entry == NULL) {
            ret = errno == 0 ? 0 : -1;
            break;
        }
        ret = check_tag_seq_index(ctx, entry->d_name, prefix, prefix_len, &highest);
        if (ret < 0) {
            break;
        }
    }
    closedir(dir);
#endif
    if (ret < 0) {
        return -1;
    }
    if (highest > ctx->seq_index) {
        ret = write_seq_index_atomic(ctx->seq_index_file, highest);
        if (ret < 0) {
            return -1;
        }
        ctx->seq_index = highest;
    }
    return 0;
}

static int init_seq_index(void *context) {
    int ret;
    const char *tmp;
    char tmp_buf[1024];
    struct flb_s3 *ctx = context;

    ctx->key_fmt_has_seq_index = FLB_TRUE;

    ctx->stream_metadata = flb_fstore_stream_create(ctx->fs, "sequence");
    if (!ctx->stream_metadata) {
        flb_plg_error(ctx->ins, "could not initialize metadata stream");
        flb_fstore_destroy(ctx->fs);
        ctx->fs = NULL;
        return -1;
    }

    /* Construct directories and file path names */
    ctx->metadata_dir = flb_sds_create(ctx->stream_metadata->path);
    if (ctx->metadata_dir == NULL) {
        flb_plg_error(ctx->ins, "Failed to create metadata path");
        flb_errno();
        return -1;
    }
    tmp = "/index_metadata";
    ret = flb_sds_cat_safe(&ctx->metadata_dir, tmp, strlen(tmp));
    if (ret < 0) {
        flb_plg_error(ctx->ins, "Failed to create metadata path");
        flb_errno();
        return -1;
    }

    ctx->seq_index_file = flb_sds_create(ctx->metadata_dir);
    if (ctx->seq_index_file == NULL) {
        flb_plg_error(ctx->ins, "Failed to create sequential index file path");
        flb_errno();
        return -1;
    }
    tmp = "/seq_index_";
    ret = flb_sds_cat_safe(&ctx->seq_index_file, tmp, strlen(tmp));
    if (ret < 0) {
        flb_plg_error(ctx->ins, "Failed to create sequential index file path");
        flb_errno();
        return -1;
    }

    sprintf(tmp_buf, "%d", ctx->ins->id);
    ret = flb_sds_cat_safe(&ctx->seq_index_file, tmp_buf, strlen(tmp_buf));
    if (ret < 0) {
        flb_plg_error(ctx->ins, "Failed to create sequential index file path");
        flb_errno();
        return -1;
    }

    /* Create directory path if it doesn't exist */
#ifdef FLB_SYSTEM_WINDOWS
    ret = mkdir(ctx->metadata_dir);
#else
    ret = mkdir(ctx->metadata_dir, 0700);
#endif
    if (ret < 0 && errno != EEXIST) {
        flb_plg_error(ctx->ins, "Failed to create metadata directory");
        return -1;
    }

    /* Check if index file doesn't exist and set index value */
    if (access(ctx->seq_index_file, F_OK) != 0) {
        ctx->seq_index = 0;
        ret = write_seq_index(ctx->seq_index_file, ctx->seq_index);
        if (ret < 0) {
            flb_plg_error(ctx->ins, "Failed to write to sequential index metadata file");
            return -1;
        }
    }
    else {
        ret = read_seq_index(ctx->seq_index_file, &ctx->seq_index);
        if (ret < 0) {
            flb_plg_error(ctx->ins, "Failed to read from sequential index "
                          "metadata file");
            return -1;
        }
        flb_plg_info(ctx->ins, "Successfully recovered index. "
                     "Continuing at index=%"PRIu64, ctx->seq_index);
    }
    if (ctx->index_per_tag == FLB_FALSE && reconcile_shared_seq_index(ctx) < 0) {
        flb_plg_error(ctx->ins, "Failed to reconcile shared sequential index with per-tag metadata");
        return -1;
    }
    return 0;
}

void multipart_upload_destroy(struct multipart_upload *m_upload)
{
    int i;
    flb_sds_t etag;

    if (!m_upload) {
        return;
    }

    flb_sds_destroy(m_upload->pending_etag);
    if (m_upload->s3_key) {
        flb_sds_destroy(m_upload->s3_key);
    }
    if (m_upload->tag) {
        flb_sds_destroy(m_upload->tag);
    }
    if (m_upload->upload_id) {
        flb_sds_destroy(m_upload->upload_id);
    }

    for (i = 0; i < m_upload->part_number && i < S3_MAX_PARTS; i++) {
        etag = m_upload->etags[i];
        if (etag) {
            flb_sds_destroy(etag);
        }
    }

    flb_free(m_upload);
}

static void s3_context_destroy(struct flb_s3 *ctx)
{
    struct mk_list *head;
    struct mk_list *tmp;
    struct multipart_upload *m_upload;
    struct upload_queue *upload_contents;

    if (!ctx) {
        return;
    }

    s3_uploader_destroy(ctx);

    if (ctx->base_provider) {
        flb_aws_provider_destroy(ctx->base_provider);
    }

    if (ctx->provider) {
        flb_aws_provider_destroy(ctx->provider);
    }

    if (ctx->provider_tls) {
        flb_tls_destroy(ctx->provider_tls);
    }

    if (ctx->sts_provider_tls) {
        flb_tls_destroy(ctx->sts_provider_tls);
    }

    if (ctx->s3_client) {
        flb_aws_client_destroy(ctx->s3_client);
    }

    if (ctx->client_tls) {
        flb_tls_destroy(ctx->client_tls);
    }

    if (ctx->free_endpoint == FLB_TRUE) {
        flb_free(ctx->endpoint);
    }

    if (ctx->buffer_dir) {
        flb_sds_destroy(ctx->buffer_dir);
    }

    if (ctx->metadata_dir) {
        flb_sds_destroy(ctx->metadata_dir);
    }

    if (ctx->seq_index_file) {
        flb_sds_destroy(ctx->seq_index_file);
    }

    if (ctx->authorization_endpoint_upstream != NULL) {
        flb_upstream_destroy(ctx->authorization_endpoint_upstream);
    }

    if (ctx->authorization_endpoint_tls_context != NULL) {
        flb_tls_destroy(ctx->authorization_endpoint_tls_context);
    }

    /* Remove uploads */
    mk_list_foreach_safe(head, tmp, &ctx->uploads) {
        m_upload = mk_list_entry(head, struct multipart_upload, _head);
        mk_list_del(&m_upload->_head);
        multipart_upload_destroy(m_upload);
    }

    mk_list_foreach_safe(head, tmp, &ctx->upload_queue) {
        upload_contents = mk_list_entry(head, struct upload_queue, _head);
        remove_from_queue(upload_contents);
    }

    if (ctx->files_mutex_initialized == FLB_TRUE) {
        pthread_mutex_destroy(&ctx->files_mutex);
    }

    flb_free(ctx);
}

static int s3_init_user_agent(struct flb_config *config)
{
    const char *value;

    if (flb_env_get(config->env, "FLB_AWS_USER_AGENT") != NULL) {
        return 0;
    }
    value = flb_env_get(config->env, "k8s");
    if (getenv("ECS_CONTAINER_METADATA_URI_V4") != NULL) {
        value = "ecs";
    }
    else if (value != NULL && strcasecmp(value, "enabled") == 0) {
        value = "k8s";
    }
    else {
        value = "none";
    }
    return flb_env_set(config->env, "FLB_AWS_USER_AGENT", value);
}

static int cb_s3_init(struct flb_output_instance *ins,
                      struct flb_config *config, void *data)
{
    int ret;
    int action;
    flb_sds_t tmp_sds;
    char *role_arn = NULL;
    char *session_name;
    const char *tmp;
    struct flb_s3 *ctx = NULL;
    struct flb_aws_client_generator *generator;
    (void) data;
    char *ep;
    struct flb_split_entry *tok;
    struct mk_list *split;
    int list_size;

    if (s3_init_user_agent(config) < 0) {
        return -1;
    }

    FLB_TLS_INIT(s3_worker_info);

    ctx = flb_calloc(1, sizeof(struct flb_s3));
    if (!ctx) {
        flb_errno();
        return -1;
    }
    ctx->ins = ins;

    ret = pthread_mutex_init(&ctx->files_mutex, NULL);
    if (ret != 0) {
        flb_free(ctx);
        return -1;
    }
    ctx->files_mutex_initialized = FLB_TRUE;

    mk_list_init(&ctx->pending_checkpoints);
    mk_list_init(&ctx->uploads);
    mk_list_init(&ctx->upload_queue);
    mk_list_init(&ctx->upload_claims);

    ctx->retry_time = 0;
    ctx->upload_queue_success = FLB_FALSE;
    ctx->out_format = FLB_PACK_JSON_FORMAT_LINES;
    ctx->s3_format = FLB_S3_FORMAT_JSON_LINES;

    /*
     * The engine default retry_limit (1) is too low for S3's internal
     * retry system — partially uploaded multipart data is wasted when
     * retries are exhausted too early. Default to MAX_UPLOAD_ERRORS (5)
     * unless the user explicitly configured retry_limit.
     */
    if (ctx->ins->retry_limit_is_set == FLB_FALSE) {
        ctx->ins->retry_limit = MAX_UPLOAD_ERRORS;
    }
    else if (ctx->ins->retry_limit < 0) {
        flb_plg_warn(ctx->ins,
                     "retry_limit set to unlimited, capping to %d",
                     MAX_UPLOAD_ERRORS);
        ctx->ins->retry_limit = MAX_UPLOAD_ERRORS;
    }

    /* Export context */
    flb_output_set_context(ins, ctx);

    /* initialize config map */
    ret = flb_output_config_map_set(ins, (void *) ctx);
    if (ret == -1) {
        return -1;
    }

    if (ctx->index_per_tag == FLB_TRUE &&
        strstr(ctx->s3_key_format, "$INDEX") == NULL) {
        flb_plg_error(ctx->ins,
                      "'index_per_tag' requires '$INDEX' in 's3_key_format'");
        s3_context_destroy(ctx);
        flb_output_set_context(ins, NULL);
        return -1;
    }

    if (config->fips_mode_active == FLB_TRUE && ctx->send_content_md5 == FLB_TRUE) {
        flb_plg_error(ctx->ins,
                      "send_content_md5 uses MD5 and is not available "
                      "when security.fips_mode is enabled");
        s3_context_destroy(ctx);
        flb_output_set_context(ins, NULL);
        return -1;
    }

    action = s3_get_retry_exhausted_action(ctx->retry_exhausted_action_str);
    if (action == -1) {
        flb_plg_error(ctx->ins,
                      "invalid retry_exhausted_action value '%s'",
                      ctx->retry_exhausted_action_str ? ctx->retry_exhausted_action_str : "(null)");
        return -1;
    }
    ctx->retry_exhausted_action = action;

    /* the check against -1 is works here because size_t is unsigned
     * and (int) -1 == unsigned max value
     * Fluent Bit uses -1 (which becomes max value) to indicate undefined
     */
    if (ctx->ins->total_limit_size != -1) {
        flb_plg_warn(ctx->ins, "Please use 'store_dir_limit_size' with s3 output instead of 'storage.total_limit_size'. "
                     "S3 has its own buffer files located in the store_dir.");
    }

    /* Format key */
    tmp = flb_output_get_property("format", ins);
    if (tmp) {
        ret = parse_output_format(tmp);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "invalid format '%s'", tmp);
            return -1;
        }

        if (ret == FLB_S3_FORMAT_PARQUET) {
            if (ctx->log_key != NULL) {
                flb_plg_error(ctx->ins,
                              "'log_key' is not supported when format is "
                              "parquet");
                return -1;
            }
            if (enable_parquet_format(ctx) == -1) {
                s3_context_destroy(ctx);
                flb_output_set_context(ins, NULL);
                return -1;
            }
        }
        else if (ret == FLB_S3_FORMAT_ARROW) {
            if (ctx->log_key != NULL) {
                flb_plg_error(ctx->ins,
                              "'log_key' is not supported when format is "
                              "arrow");
                return -1;
            }
            if (enable_arrow_format(ctx) == -1) {
                s3_context_destroy(ctx);
                flb_output_set_context(ins, NULL);
                return -1;
            }
        }
        else if (ret == FLB_PACK_JSON_FORMAT_JSON) {
            flb_plg_warn(ctx->ins,
                         "'json' format is implicitly interpreted as "
                         "'json_lines'. Now interpreted as 'json_lines' "
                         "explicitly");
            ctx->out_format = FLB_PACK_JSON_FORMAT_LINES;
        }
        else if (ret == FLB_PACK_JSON_FORMAT_LINES ||
                 ret == FLB_PACK_JSON_FORMAT_OTLP) {
            ctx->out_format = ret;

            if (ret == FLB_PACK_JSON_FORMAT_OTLP && ctx->log_key != NULL) {
                flb_plg_error(ctx->ins,
                              "'log_key' is not supported when format is "
                              "otlp_json or otlp_json_pretty");
                return -1;
            }
        }
        else {
            flb_plg_error(ctx->ins, "unsupported format '%s'", tmp);
            return -1;
        }
    }

    /* Date key */
    ctx->date_key = ctx->json_date_key;
    tmp = flb_output_get_property("json_date_key", ins);
    if (tmp) {
        /* Just check if we have to disable it */
        if (flb_utils_bool(tmp) == FLB_FALSE) {
            ctx->date_key = NULL;
        }
    }

    /* Date format for JSON output */
    ctx->json_date_format = FLB_PACK_JSON_DATE_ISO8601;
    tmp = flb_output_get_property("json_date_format", ins);
    if (tmp) {
        ret = flb_pack_to_json_date_type(tmp);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "invalid json_date_format '%s'. ", tmp);
            return -1;
        }
        else {
            ctx->json_date_format = ret;
        }
    }

    tmp = flb_output_get_property("bucket", ins);
    if (!tmp) {
        flb_plg_error(ctx->ins, "'bucket' is a required parameter");
        return -1;
    }

    /*
     * store_dir is the user input, buffer_dir is what the code uses
     * We append the bucket name to the dir, to support multiple instances
     * of this plugin using the same buffer dir
     */
    tmp_sds = create_buffer_path(ctx);
    if (!tmp_sds) {
        flb_plg_error(ctx->ins, "Could not construct buffer path");
        return -1;
    }
    ctx->buffer_dir = tmp_sds;

    /* Initialize local storage */
    ret = s3_store_init(ctx);
    if (ret == -1) {
        flb_plg_error(ctx->ins, "Failed to initialize S3 storage: %s",
                      ctx->store_dir);
        return -1;
    }

    tmp = flb_output_get_property("s3_key_format", ins);
    if (tmp) {
        if (tmp[0] != '/') {
            flb_plg_error(ctx->ins, "'s3_key_format' must start with a '/'");
            return -1;
        }
        if (strstr((char *) tmp, "$INDEX")) {
            ret = init_seq_index(ctx);
            if (ret < 0) {
                return -1;
            }
        }
        if (strstr((char *) tmp, "$UUID")) {
            ctx->key_fmt_has_uuid = FLB_TRUE;
        }
    }

    /* validate 'total_file_size' */
    if (ctx->file_size <= 0) {
        flb_plg_error(ctx->ins, "Failed to parse total_file_size %s", tmp);
        return -1;
    }
    if (ctx->file_size < 1000000) {
        flb_plg_error(ctx->ins, "total_file_size must be at least 1MB");
        return -1;
    }
    if (ctx->file_size > MAX_FILE_SIZE) {
        flb_plg_error(ctx->ins, "Max total_file_size is %s bytes", MAX_FILE_SIZE_STR);
        return -1;
    }
    flb_plg_info(ctx->ins, "Using upload size %lu bytes", ctx->file_size);

    tmp = flb_output_get_property("compression", ins);
    if (tmp) {
        if (strcasecmp(tmp, "parquet") == 0) {
            if (ctx->log_key != NULL) {
                flb_plg_error(ctx->ins,
                              "'log_key' is not supported when format is "
                              "parquet");
                return -1;
            }
            flb_plg_warn(ctx->ins,
                         "'compression=parquet' is deprecated. "
                         "Use 'format parquet' with 'compression' set to "
                         "the desired page-level codec (snappy, zstd, gzip)");
            if (enable_parquet_format(ctx) == -1) {
                return -1;
            }
        }
        else if (strcasecmp(tmp, "arrow") == 0) {
            if (ctx->log_key != NULL) {
                flb_plg_error(ctx->ins,
                              "'log_key' is not supported when format is "
                              "arrow");
                return -1;
            }
            flb_plg_warn(ctx->ins,
                         "'compression=arrow' is deprecated. "
                         "Use 'format arrow' with 'compression' set to "
                         "the desired codec (zstd)");
            if (enable_arrow_format(ctx) == -1) {
                return -1;
            }
        }
        else {
            /*
             * 'none' explicitly selects no compression. It is not part of the
             * compression dispatch table (which reserves 0/NONE as a footer),
             * so accept it here and map it to FLB_AWS_COMPRESS_NONE.
             */
            if (strcasecmp(tmp, "none") == 0) {
                ret = FLB_AWS_COMPRESS_NONE;
            }
            else {
                ret = flb_aws_compression_get_type(tmp);
                if (ret == -1) {
                    flb_plg_error(ctx->ins, "unknown compression: %s", tmp);
                    return -1;
                }
            }

            if (ctx->s3_format == FLB_S3_FORMAT_PARQUET ||
                ctx->s3_format == FLB_S3_FORMAT_ARROW) {
                /*
                 * For columnar formats, 'compression' selects the codec
                 * applied inside the format (page-level for Parquet, IPC
                 * buffer compression for Arrow) rather than a byte-level
                 * wrap of the uploaded object. The Content-Encoding header
                 * is intentionally not emitted for these formats.
                 */
                if (validate_format_compression(ctx->s3_format, ret) != 0) {
                    flb_plg_error(ctx->ins,
                                  "'%s' is not a supported compression codec "
                                  "for the configured format (parquet "
                                  "supports snappy, gzip, zstd; arrow "
                                  "supports zstd)", tmp);
                    return -1;
                }
            }
            ctx->compression = ret;
        }
    }

    tmp = flb_output_get_property("content_type", ins);
    if (tmp) {
        ctx->content_type = (char *) tmp;
    }

    if (s3_plugin_under_test() == FLB_TRUE) {
        goto skip_size_validation;
    }

    if (ctx->use_put_object == FLB_FALSE && ctx->file_size < 2 * MIN_CHUNKED_UPLOAD_SIZE) {
            flb_plg_info(ctx->ins,
                         "total_file_size is less than 10 MB, will use PutObject API");
            ctx->use_put_object = FLB_TRUE;
    }

    if (ctx->use_put_object == FLB_FALSE) {
        /* upload_chunk_size */
        if (ctx->upload_chunk_size <= 0) {
            flb_plg_error(ctx->ins, "Failed to parse upload_chunk_size %s", tmp);
            return -1;
        }
        if (ctx->upload_chunk_size > ctx->file_size) {
            flb_plg_error(ctx->ins,
                          "upload_chunk_size can not be larger than total_file_size");
            return -1;
        }
        if (ctx->upload_chunk_size < MIN_CHUNKED_UPLOAD_SIZE) {
            flb_plg_error(ctx->ins, "upload_chunk_size must be at least 5,242,880 bytes");
            return -1;
        }
        if (ctx->compression != FLB_AWS_COMPRESS_NONE) {
            if(ctx->upload_chunk_size > MAX_CHUNKED_UPLOAD_COMPRESS_SIZE) {
                flb_plg_error(ctx->ins, "upload_chunk_size in compressed multipart upload cannot exceed 5GB");
                return -1;
            }
        } else {
            if (ctx->upload_chunk_size > MAX_CHUNKED_UPLOAD_SIZE) {
                flb_plg_error(ctx->ins, "Max upload_chunk_size is 50MB");
                return -1;
            }
        }
    }

    if (ctx->upload_chunk_size != MIN_CHUNKED_UPLOAD_SIZE &&
        (ctx->upload_chunk_size * 2) > ctx->file_size) {
        flb_plg_error(ctx->ins, "total_file_size is less than 2x upload_chunk_size");
        return -1;
    }

    if (ctx->use_put_object == FLB_TRUE) {
        /*
         * code internally uses 'upload_chunk_size' as the unit for each Put,
         * regardless of which API is used to send data
         */
        ctx->upload_chunk_size = ctx->file_size;
        if (ctx->file_size > MAX_FILE_SIZE_PUT_OBJECT) {
            flb_plg_error(ctx->ins, "Max total_file_size is 50M when use_put_object is enabled");
            return -1;
        }
    }

skip_size_validation:
    tmp = flb_output_get_property("endpoint", ins);
    if (tmp) {
        ctx->insecure = strncmp(tmp, "http://", 7) == 0 ? FLB_TRUE : FLB_FALSE;
        if (ctx->insecure == FLB_TRUE) {
          ep = removeProtocol((char *) tmp, "http://");
        }
        else {
          ep = removeProtocol((char *) tmp, "https://");
        }

        split = flb_utils_split((const char *)ep, ':', 1);
        if (!split) {
          flb_errno();
          return -1;
        }
        list_size = mk_list_size(split);
        if (list_size > 2) {
          flb_plg_error(ctx->ins, "Failed to split endpoint");
          flb_utils_split_free(split);
          return -1;
        }

        tok = mk_list_entry_first(split, struct flb_split_entry, _head);
        ctx->endpoint = flb_strndup(tok->value, tok->len);
        if (!ctx->endpoint) {
            flb_errno();
            flb_utils_split_free(split);
            return -1;
        }
        ctx->free_endpoint = FLB_TRUE;
        if (list_size == 2) {
          tok = mk_list_entry_next(&tok->_head, struct flb_split_entry, _head, split);
          ctx->port = atoi(tok->value);
        }
        else {
          ctx->port = ctx->insecure == FLB_TRUE ? DEFAULT_S3_INSECURE_PORT : DEFAULT_S3_PORT;
        }
        flb_utils_split_free(split);
    }
    else {
        /* default endpoint for the given region */
        ctx->endpoint = flb_aws_endpoint("s3", ctx->region);
        ctx->insecure = FLB_FALSE;
        ctx->port = DEFAULT_S3_PORT;
        ctx->free_endpoint = FLB_TRUE;
        if (!ctx->endpoint) {
            flb_plg_error(ctx->ins,  "Could not construct S3 endpoint");
            return -1;
        }
    }

    tmp = flb_output_get_property("sts_endpoint", ins);
    if (tmp) {
        ctx->sts_endpoint = (char *) tmp;
    }

    tmp = flb_output_get_property("canned_acl", ins);
    if (tmp) {
        ctx->canned_acl = (char *) tmp;
    }

    tmp = flb_output_get_property("storage_class", ins);
    if (tmp) {
        ctx->storage_class = (char *) tmp;
    }

    if (ctx->insecure == FLB_FALSE) {
        ctx->client_tls = flb_tls_create(FLB_TLS_CLIENT_MODE,
                                         ins->tls_verify,
                                         ins->tls_debug,
                                         ins->tls_vhost,
                                         ins->tls_ca_path,
                                         ins->tls_ca_file,
                                         ins->tls_crt_file,
                                         ins->tls_key_file,
                                         ins->tls_key_passwd);
        if (!ctx->client_tls) {
            flb_plg_error(ctx->ins, "Failed to create tls context");
            return -1;
        }
        flb_tls_set_verify_hostname(ctx->client_tls, ins->tls_verify_hostname);
    }

    /* AWS provider needs a separate TLS instance */
    ctx->provider_tls = flb_tls_create(FLB_TLS_CLIENT_MODE,
                                       FLB_TRUE,
                                       ins->tls_debug,
                                       ins->tls_vhost,
                                       ins->tls_ca_path,
                                       ins->tls_ca_file,
                                       ins->tls_crt_file,
                                       ins->tls_key_file,
                                       ins->tls_key_passwd);
    if (!ctx->provider_tls) {
        flb_errno();
        return -1;
    }
    flb_tls_set_verify_hostname(ctx->provider_tls, ins->tls_verify_hostname);

    ctx->provider = flb_standard_chain_provider_create(config,
                                                       ctx->provider_tls,
                                                       ctx->region,
                                                       ctx->sts_endpoint,
                                                       NULL,
                                                       flb_aws_client_generator(),
                                                       ctx->profile);

    if (!ctx->provider) {
        flb_plg_error(ctx->ins, "Failed to create AWS Credential Provider");
        return -1;
    }

    tmp = flb_output_get_property("role_arn", ins);
    if (tmp) {
        /* Use the STS Provider */
        ctx->base_provider = ctx->provider;
        role_arn = (char *) tmp;

        /* STS provider needs yet another separate TLS instance */
        ctx->sts_provider_tls = flb_tls_create(FLB_TLS_CLIENT_MODE,
                                               FLB_TRUE,
                                               ins->tls_debug,
                                               ins->tls_vhost,
                                               ins->tls_ca_path,
                                               ins->tls_ca_file,
                                               ins->tls_crt_file,
                                               ins->tls_key_file,
                                               ins->tls_key_passwd);

        if (!ctx->sts_provider_tls) {
            flb_errno();
            return -1;
        }
        flb_tls_set_verify_hostname(ctx->sts_provider_tls, ins->tls_verify_hostname);

        session_name = flb_sts_session_name();
        if (!session_name) {
            flb_plg_error(ctx->ins, "Failed to create aws iam role "
                      "session name");
            flb_errno();
            return -1;
        }

        ctx->provider = flb_sts_provider_create(config,
                                                ctx->sts_provider_tls,
                                                ctx->base_provider,
                                                ctx->external_id,
                                                role_arn,
                                                session_name,
                                                ctx->region,
                                                ctx->sts_endpoint,
                                                NULL,
                                                flb_aws_client_generator());
        flb_free(session_name);
        if (!ctx->provider) {
            flb_plg_error(ctx->ins, "Failed to create AWS STS Credential "
                         "Provider");
            return -1;
        }
    }

    /* read any remaining buffers from previous (failed) executions */
    ctx->has_old_buffers = s3_store_has_data(ctx);
    ctx->has_old_uploads = s3_store_has_uploads(ctx);

    /* Multipart */
    if (multipart_read_uploads_from_fs(ctx) < 0) {
        return -1;
    }

    if (mk_list_size(&ctx->uploads) > 0) {
        /* note that these should be sent */
        ctx->has_old_uploads = FLB_TRUE;
    }

    /* create S3 client */
    generator = flb_aws_client_generator();
    ctx->s3_client = generator->create();
    if (!ctx->s3_client) {
        return -1;
    }
    ctx->s3_client->name = "s3_client";
    ctx->s3_client->has_auth = FLB_TRUE;
    ctx->s3_client->provider = ctx->provider;
    ctx->s3_client->region = ctx->region;
    ctx->s3_client->service = "s3";
    ctx->s3_client->port = ctx->port;
    ctx->s3_client->flags = 0;
    ctx->s3_client->proxy = NULL;
    ctx->s3_client->s3_mode = S3_MODE_SIGNED_PAYLOAD;
    ctx->s3_client->retry_requests = ctx->retry_requests;

    if (ctx->insecure == FLB_TRUE) {
        ctx->s3_client->upstream = flb_upstream_create(config, ctx->endpoint, ctx->port,
                                                       FLB_IO_TCP, NULL);
    } else {
        ctx->s3_client->upstream = flb_upstream_create(config, ctx->endpoint, ctx->port,
                                                       FLB_IO_TLS, ctx->client_tls);
    }
    if (!ctx->s3_client->upstream) {
        flb_plg_error(ctx->ins, "Connection initialization error");
        return -1;
    }

    flb_output_upstream_set(ctx->s3_client->upstream, ctx->ins);
    if (ctx->uploader_gate_initialized && ctx->s3_client->upstream->base.net.io_timeout <= 0) {
        /* A synchronous request needs a finite idle timeout while workers drain. */
        ctx->s3_client->upstream->base.net.io_timeout = S3_UPLOADER_IO_TIMEOUT;
    }

    ctx->s3_client->host = ctx->endpoint;

    /* set to sync mode and initialize credentials */
    ctx->provider->provider_vtable->sync(ctx->provider);
    ctx->provider->provider_vtable->init(ctx->provider);

    ctx->timer_created = FLB_FALSE;
    if (s3_plugin_under_test() == FLB_TRUE) {
        ctx->timer_ms = (int) (ctx->upload_timeout * 1000 / 6);
        if (ctx->timer_ms < 100) {
            ctx->timer_ms = 100;
        }
    }
    else {
        ctx->timer_ms = (int) (ctx->upload_timeout / 6) * 1000;
        if (ctx->timer_ms > UPLOAD_TIMER_MAX_WAIT) {
            ctx->timer_ms = UPLOAD_TIMER_MAX_WAIT;
        }
        else if (ctx->timer_ms < UPLOAD_TIMER_MIN_WAIT) {
            ctx->timer_ms = UPLOAD_TIMER_MIN_WAIT;
        }
    }

    /*
     * Log uploads use synchronous I/O. Upload claims protect borrowed objects
     * while the store mutex is released for compression and network requests.
     */
    flb_stream_disable_async_mode(&ctx->s3_client->upstream->base);

    if (ctx->authorization_endpoint_url != NULL) {
        ret = blob_initialize_authorization_endpoint_upstream(ctx);

        if (ret != 0) {
            flb_plg_error(ctx->ins,
                          "Failed to initialize authorization endpoint upstream");

            return -1;
        }

        ctx->s3_client->has_auth = FLB_FALSE;
    }

    /* clean up any old buffers found on startup */
    if (!ctx->uploader_gate_initialized && ctx->has_old_buffers == FLB_TRUE) {
        flb_plg_info(ctx->ins,
                     "Sending locally buffered data from previous "
                     "executions to S3; buffer=%s",
                     ctx->fs->root_path);
        ctx->has_old_buffers = FLB_FALSE;
        pthread_mutex_lock(&ctx->files_mutex);
        ret = put_all_chunks(ctx, FLB_TRUE);
        pthread_mutex_unlock(&ctx->files_mutex);
        if (ret < 0) {
            ctx->has_old_buffers = FLB_TRUE;
            flb_plg_error(ctx->ins,
                          "Failed to send locally buffered data left over "
                          "from previous executions; will retry. Buffer=%s",
                          ctx->fs->root_path);
        }
    }

    /* clean up any old uploads found on start up */
    if (!ctx->uploader_gate_initialized && ctx->has_old_uploads == FLB_TRUE) {
        flb_plg_info(ctx->ins,
                     "Completing multipart uploads from previous "
                     "executions to S3; buffer=%s",
                     ctx->stream_upload->path);
        ctx->has_old_uploads = FLB_FALSE;

        /*
         * we don't need to worry if this fails; it will retry each
         * time the upload callback is called
         */
         cb_s3_upload(config, ctx);
    }

    /* this is done last since in the previous block we make calls to AWS */
    ctx->provider->provider_vtable->upstream_set(ctx->provider, ctx->ins);

    /* database file for blob signal handling */
    if (ctx->blob_database_file != NULL) {
        ret = flb_blob_db_open(&ctx->blob_db,
                               config,
                               ctx->blob_database_file);

        if (ret != FLB_BLOB_DB_SUCCESS) {
            return -1;
        }
    }

    if (ctx->uploader_gate_initialized && ins->tp_workers == 0 &&
        s3_uploader_timer_create(ctx) < 0) {
        return -1;
    }
    return 0;
}

/* worker initialization, used for our internal timers */
static int cb_s3_worker_init(void *data, struct flb_config *config)
{
    int ret;
    struct worker_info *info;
    struct flb_s3 *ctx = data;

    flb_plg_info(ctx->ins, "initializing worker");

    info = FLB_TLS_GET(s3_worker_info);
    if (!info) {
        /* initialize worker global info */
        info = flb_calloc(1, sizeof(struct worker_info));
        if (!info) {
            flb_errno();
            return -1;
        }
        info->active_upload = FLB_FALSE;
        FLB_TLS_SET(s3_worker_info, info);
    }

    ret = s3_timer_create(ctx);
    if (ret == -1) {
        flb_plg_error(ctx->ins, "failed to create upload timer");
        return -1;
    }

    if (ctx->uploader_gate_initialized) {
        pthread_mutex_lock(&ctx->files_mutex);
        ret = s3_uploader_timer_create(ctx);
        pthread_mutex_unlock(&ctx->files_mutex);
        if (ret < 0) {
            return -1;
        }
    }

    return 0;
}

/* worker teardown */
static int cb_s3_worker_exit(void *data, struct flb_config *config)
{
    struct worker_info *info;
    struct flb_s3 *ctx = data;

    if (!ctx) {
        return 0;
    }

    flb_plg_info(ctx->ins, "terminating worker");

    /* Do not leave a shared pointer into this worker's retiring scheduler. */
    pthread_mutex_lock(&ctx->files_mutex);
    s3_upload_queue_retry_cancel(ctx);
    pthread_mutex_unlock(&ctx->files_mutex);

    info = FLB_TLS_GET(s3_worker_info);
    if (info != NULL) {
        flb_free(info);
        FLB_TLS_SET(s3_worker_info, NULL);
    }

    return 0;
}

/*
 * return value is one of FLB_OK, FLB_RETRY, FLB_ERROR
 *
 * Chunk is allowed to be NULL
 */
static int upload_data_owned(struct flb_s3 *ctx, struct s3_file *chunk,
                       struct multipart_upload *m_upload,
                       char *body, size_t body_size,
                       const char *tag, int tag_len)
{
    int init_upload = FLB_FALSE;
    int complete_upload = FLB_FALSE;
    int size_check = FLB_FALSE;
    int part_num_check = FLB_FALSE;
    int timeout_check = FLB_FALSE;
    int payload_needs_free = FLB_FALSE;
    int ret;
    void *payload_buf = NULL;
    size_t payload_size = 0;
    size_t preCompress_size = 0;
    time_t file_first_log_time = time(NULL);
    struct s3_retry_state part = {0};

    /*
     * When chunk does not exist, file_first_log_time will be the current time.
     * This is only for unit tests and prevents unit tests from segfaulting when chunk is
     * NULL because if so chunk->first_log_time will be NULl either and will cause
     * segfault during the process of put_object upload or mutipart upload.
     */
    if (chunk != NULL) {
        file_first_log_time = chunk->first_log_time;
    }

#ifdef FLB_HAVE_ARROW
    if (s3_format_is_columnar(ctx->s3_format)) {
        pthread_mutex_unlock(&ctx->files_mutex);
        ret = flb_aws_compression_compress_columnar(
                    s3_format_to_aws_compress_format(ctx->s3_format),
                    body, body_size, &payload_buf,
                    &payload_size, ctx->compression);
        pthread_mutex_lock(&ctx->files_mutex);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "Failed to convert data to columnar "
                          "format");
            if (chunk != NULL) {
                s3_store_file_unlock(chunk);
                chunk->failures += 1;
            }
            return FLB_RETRY;
        }
        preCompress_size = body_size;
        body = (void *) payload_buf;
        body_size = payload_size;
        payload_needs_free = FLB_TRUE;
    }
    else
#endif
    if (ctx->compression != FLB_AWS_COMPRESS_NONE) {
        pthread_mutex_unlock(&ctx->files_mutex);
        ret = flb_aws_compression_compress(ctx->compression, body, body_size,
                                           &payload_buf, &payload_size);
        pthread_mutex_lock(&ctx->files_mutex);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "Failed to compress data");
            if (chunk != NULL) {
                s3_store_file_unlock(chunk);
                chunk->failures += 1;
            }
            return FLB_RETRY;
        }
        else {
            preCompress_size = body_size;
            body = (void *) payload_buf;
            body_size = payload_size;
            payload_needs_free = FLB_TRUE;
        }
    }

    if (chunk != NULL && chunk->part_upload_id != NULL) {
        goto multipart;
    }

    if (ctx->use_put_object == FLB_TRUE || (chunk != NULL && chunk->retry.uri != NULL)) {
        goto put_object;
    }

    if (s3_plugin_under_test() == FLB_TRUE) {
        init_upload = FLB_TRUE;
        complete_upload = FLB_TRUE;
        if (ctx->use_put_object == FLB_TRUE) {
            goto put_object;
        }
        else {
            goto multipart;
        }
    }

    if (m_upload == NULL) {
        if (chunk != NULL && time(NULL) >
            (chunk->create_time + ctx->upload_timeout + ctx->retry_time)) {
            /* timeout already reached, just PutObject */
            goto put_object;
        }
        else if (body_size >= ctx->file_size) {
            /* already big enough, just use PutObject API */
            goto put_object;
        }
        else if (body_size > MIN_CHUNKED_UPLOAD_SIZE ||
                 (ctx->uploader_gate_initialized && body_size == MIN_CHUNKED_UPLOAD_SIZE)) {
            init_upload = FLB_TRUE;
            goto multipart;
        }
        else {
            if ((ctx->use_put_object == FLB_FALSE && (ctx->compression == FLB_AWS_COMPRESS_GZIP || ctx->compression == FLB_AWS_COMPRESS_ZSTD))) {
                flb_plg_info(ctx->ins, "Pre-compression upload_chunk_size= %zu, After compression, chunk is only %zu bytes, "
                                       "the chunk was too small, using PutObject to upload", preCompress_size, body_size);
            }
            goto put_object;
        }
    }
    else {
        goto multipart;
    }

put_object:

    /*
     * remove chunk from buffer list
     */
    ret = s3_put_object(ctx, tag, file_first_log_time, body, body_size, chunk);
    if (payload_needs_free) {
        flb_free(payload_buf);
    }
    if (ret < 0) {
        /* re-add chunk to list */
        if (chunk) {
            s3_store_file_unlock(chunk);
            if (ret != S3_UPLOAD_DEFERRED) {
                chunk->failures += 1;
            }
        }
        return ret == S3_UPLOAD_DEFERRED ? ret : FLB_RETRY;
    }

    /* data was sent successfully- delete the local buffer */
    if (chunk && s3_store_file_delete(ctx, chunk) < 0) {
        return S3_UPLOAD_DEFERRED;
    }
    return FLB_OK;

multipart:
    /* A reserved part is still the final part when its encoded body is small. */
    if (body_size < MIN_CHUNKED_UPLOAD_SIZE) {
        complete_upload = FLB_TRUE;
    }

    if (init_upload == FLB_TRUE) {
        m_upload = create_upload(ctx, tag, tag_len, file_first_log_time);
        if (!m_upload) {
            flb_plg_error(ctx->ins, "Could not find or create upload for tag %s", tag);
            if (chunk) {
                s3_store_file_unlock(chunk);
                chunk->failures += 1;
            }
            if (payload_needs_free) {
                flb_free(payload_buf);
            }
            return FLB_RETRY;
        }
    }

    if (m_upload->upload_state == MULTIPART_UPLOAD_STATE_NOT_CREATED) {
        ret = create_multipart_upload(ctx, m_upload, NULL);
        if (ret < 0) {
            flb_plg_error(ctx->ins, "Could not initiate multipart upload");
            if (chunk) {
                s3_store_file_unlock(chunk);
                if (ret != S3_UPLOAD_DEFERRED) {
                    chunk->failures += 1;
                }
            }
            if (payload_needs_free) {
                flb_free(payload_buf);
            }
            return ret == S3_UPLOAD_DEFERRED ? ret : FLB_RETRY;
        }
        m_upload->upload_state = MULTIPART_UPLOAD_STATE_CREATED;
    }

    if (ctx->uploader_gate_initialized && chunk != NULL && chunk->part_upload_id == NULL) {
        part.uri = flb_sds_create(m_upload->upload_id);
        part.failures = m_upload->part_number;
        chunk->part_upload_id = part.uri;
        chunk->part_number = part.failures;
        if (part.uri == NULL ||
            s3_uploader_state_write(ctx, "part", chunk->fsf->name, &part) < 0) {
            s3_store_file_unlock(chunk);
            if (payload_needs_free) {
                flb_free(payload_buf);
            }
            return part.uri == NULL ? FLB_RETRY : S3_UPLOAD_DEFERRED;
        }
    }
    ret = upload_part(ctx, m_upload, body, body_size, NULL);
    if (ret < 0) {
        if (payload_needs_free) {
            flb_free(payload_buf);
        }
        if (ret == S3_UPLOAD_GONE && chunk != NULL && chunk->part_upload_id != NULL) {
            flb_plg_warn(ctx->ins, "Multipart upload %s no longer exists; replaying buffer %s",
                         m_upload->upload_id, chunk->fsf->name);
            s3_uploader_state_delete(ctx, "part", chunk->fsf->name);
            flb_sds_destroy(chunk->part_upload_id);
            chunk->part_upload_id = NULL;
            chunk->part_number = 0;
            m_upload->upload_state = MULTIPART_UPLOAD_STATE_COMPLETE_IN_PROGRESS;
            s3_store_file_unlock(chunk);
            return S3_UPLOAD_GONE;
        }
        if (ret != S3_UPLOAD_DEFERRED && !ctx->uploader_gate_initialized) {
            m_upload->upload_errors += 1;
        }
        /* re-add chunk to list */
        if (chunk) {
            s3_store_file_unlock(chunk);
            if (ret != S3_UPLOAD_DEFERRED) {
                chunk->failures += 1;
            }
        }
        return ret == S3_UPLOAD_DEFERRED ? ret : FLB_RETRY;
    }
    m_upload->part_number += 1;
    /* data was sent successfully- delete the local buffer */
    if (chunk) {
        ret = s3_store_file_delete(ctx, chunk);
        chunk = NULL;
    }
    if (payload_needs_free) {
        flb_free(payload_buf);
    }
    if (m_upload->bytes >= ctx->file_size) {
        size_check = FLB_TRUE;
        flb_plg_info(ctx->ins, "Will complete upload for %s because uploaded data is greater"
                     " than size set by total_file_size", m_upload->s3_key);
    }
    if (m_upload->part_number >= 10000) {
        part_num_check = FLB_TRUE;
        flb_plg_info(ctx->ins, "Will complete upload for %s because 10,000 chunks "
                     "(the API limit) have been uploaded", m_upload->s3_key);
    }
    if (time(NULL) >
        (m_upload->init_time + ctx->upload_timeout + ctx->retry_time)) {
        timeout_check = FLB_TRUE;
        flb_plg_info(ctx->ins, "Will complete upload for %s because upload_timeout"
                     " has elapsed", m_upload->s3_key);
    }
    if (size_check || part_num_check || timeout_check || m_upload->restored) {
        complete_upload = FLB_TRUE;
    }

    if (complete_upload == FLB_TRUE) {
        /* mark for completion- the upload timer will handle actual completion */
        m_upload->upload_state = MULTIPART_UPLOAD_STATE_COMPLETE_IN_PROGRESS;
    }

    return ret < 0 ? S3_UPLOAD_DEFERRED : FLB_OK;
}

static int upload_data(struct flb_s3 *ctx, struct s3_file *chunk,
                       struct multipart_upload *m_upload,
                       char *body, size_t body_size, const char *tag, int tag_len)
{
    int ret;
    struct s3_upload_claim claim;

    s3_claim_start(ctx, &claim, tag, tag_len);
    ret = upload_data_owned(ctx, chunk, m_upload, body, body_size, tag, tag_len);
    s3_claim_end(&claim);
    return ret;
}

/*
 * Attempts to send all chunks to S3 using PutObject
 * Used on shut down to try to send all buffered data
 * Used on start up to try to send any leftover buffers from previous executions
 */
static int put_all_chunks(struct flb_s3 *ctx, int cleanup_empty_streams)
{
    int result = 0;
    struct s3_file *chunk;
    struct mk_list *stream_tmp;
    struct mk_list *tmp;
    struct mk_list *head;
    struct mk_list *f_head;
    struct flb_fstore_file *fsf;
    struct flb_fstore_stream *fs_stream;
    void *payload_buf = NULL;
    size_t payload_size = 0;
    char *buffer = NULL;
    size_t buffer_size;
    int ret;
    uint64_t scan_id;
    struct s3_upload_claim claim;

    scan_id = ++ctx->upload_scan_id;

restart:
    mk_list_foreach_safe(head, stream_tmp, &ctx->fs->streams) {
        /* skip multi upload stream */
        fs_stream = mk_list_entry(head, struct flb_fstore_stream, _head);
        if (fs_stream == ctx->stream_upload) {
            continue;
        }
        if (fs_stream == ctx->stream_quarantine) {
            continue;
        }
        /* skip metadata stream */
        if (fs_stream == ctx->stream_metadata) {
            continue;
        }

        mk_list_foreach_safe(f_head, tmp, &fs_stream->files) {
            fsf = mk_list_entry(f_head, struct flb_fstore_file, _head);
            chunk = fsf->data;

            /* Locked chunks are being processed, skip */
            if (chunk->locked == FLB_TRUE || chunk->upload_scan_id >= scan_id ||
                s3_tag_busy(ctx, (const char *) fsf->meta_buf, fsf->meta_size)) {
                continue;
            }

            if (chunk->failures > ctx->ins->retry_limit) {
                flb_plg_warn(ctx->ins,
                             "Chunk for tag %s failed to send %d/%d times, will not retry",
                             (char *) fsf->meta_buf, chunk->failures, ctx->ins->retry_limit);
                s3_chunk_retry_exhausted_cleanup(ctx, chunk);
                continue;
            }

            chunk->upload_scan_id = scan_id;
            ret = construct_request_buffer(ctx, NULL, chunk,
                                           &buffer, &buffer_size);
            if (ret < 0) {
                flb_plg_error(ctx->ins,
                              "Could not construct request buffer for %s",
                              chunk->file_path);
                result = -1;
                if (ctx->preserve_data_ordering == FLB_TRUE ||
                    ctx->key_fmt_has_seq_index == FLB_TRUE) {
                    return result;
                }
                continue;
            }

            s3_claim_start(ctx, &claim, (const char *) fsf->meta_buf, fsf->meta_size);
            pthread_mutex_unlock(&ctx->files_mutex);
#ifdef FLB_HAVE_ARROW
            if (s3_format_is_columnar(ctx->s3_format)) {
                ret = flb_aws_compression_compress_columnar(
                            s3_format_to_aws_compress_format(ctx->s3_format),
                            buffer, buffer_size,
                            &payload_buf, &payload_size,
                            ctx->compression);
                if (ret == -1) {
                    flb_plg_error(ctx->ins,
                                  "Failed to convert to columnar format, "
                                  "uploading raw data to prevent data loss");
                }
                else {
                    flb_free(buffer);
                    buffer = (void *) payload_buf;
                    buffer_size = payload_size;
                }
            }
            else
#endif
            if (ctx->compression != FLB_AWS_COMPRESS_NONE) {
                ret = flb_aws_compression_compress(ctx->compression,
                                                  buffer, buffer_size,
                                                  &payload_buf,
                                                  &payload_size);
                if (ret == -1) {
                    flb_plg_error(ctx->ins,
                                  "Failed to compress data, uploading "
                                  "uncompressed data to prevent data loss");
                }
                else {
                    flb_plg_info(ctx->ins,
                                 "Pre-compression chunk size is %zu, "
                                 "After compression, chunk is %zu bytes",
                                 buffer_size, payload_size);
                    flb_free(buffer);
                    buffer = (void *) payload_buf;
                    buffer_size = payload_size;
                }
            }

            pthread_mutex_lock(&ctx->files_mutex);
            ret = s3_put_object(ctx, (const char *)
                                fsf->meta_buf,
                                chunk->create_time, buffer, buffer_size, chunk);
            flb_free(buffer);
            s3_claim_end(&claim);
            if (ret < 0) {
                s3_store_file_unlock(chunk);
                chunk->failures += 1;
                result = -1;
                if (ctx->preserve_data_ordering == FLB_TRUE ||
                    ctx->key_fmt_has_seq_index == FLB_TRUE) {
                    return result;
                }
                goto restart;
            }

            /* data was sent successfully- delete the local buffer */
            s3_store_file_delete(ctx, chunk);
            goto restart;
        }

        if (cleanup_empty_streams == FLB_TRUE &&
            fs_stream != ctx->stream_active &&
            mk_list_is_empty(&fs_stream->files) == 0) {
            flb_fstore_stream_destroy(fs_stream, FLB_TRUE);
        }
    }

    return result;
}

/*
 * Either new_data or chunk can be NULL, but not both
 */
static int construct_request_buffer(struct flb_s3 *ctx, flb_sds_t new_data,
                                    struct s3_file *chunk,
                                    char **out_buf, size_t *out_size)
{
    char *body;
    char *tmp;
    size_t body_size = 0;
    char *buffered_data = NULL;
    size_t buffer_size = 0;
    int ret;

    if (s3_plugin_under_test() == FLB_TRUE &&
        flb_s3_test_env_get("TEST_CONSTRUCT_REQUEST_BUFFER_ERROR") != NULL) {
        return -1;
    }

    if (new_data == NULL && chunk == NULL) {
        flb_plg_error(ctx->ins, "[construct_request_buffer] Something went wrong"
                      " both chunk and new_data are NULL");
        return -1;
    }

    if (chunk) {
        ret = s3_store_file_read(ctx, chunk, &buffered_data, &buffer_size);
        if (ret < 0) {
            flb_plg_error(ctx->ins, "Could not read locally buffered data %s",
                          chunk->file_path);
            return -1;
        }

        /*
         * lock the chunk from buffer list
         */
        s3_store_file_lock(chunk);
        body = buffered_data;
        body_size = buffer_size;
    }

    /*
     * If new data is arriving, increase the original 'buffered_data' size
     * to append the new one.
     */
    if (new_data) {
        body_size += flb_sds_len(new_data);

        tmp = flb_realloc(buffered_data, body_size + 1);
        if (!tmp) {
            flb_errno();
            flb_free(buffered_data);
            if (chunk) {
                s3_store_file_unlock(chunk);
            }
            return -1;
        }
        body = buffered_data = tmp;
        memcpy(body + buffer_size, new_data, flb_sds_len(new_data));
        body[body_size] = '\0';
    }

    *out_buf = body;
    *out_size = body_size;

    return 0;
}

static int s3_put_object(struct flb_s3 *ctx, const char *tag, time_t file_first_log_time,
                         char *body, size_t body_size, struct s3_file *chunk)
{
    flb_sds_t s3_key = NULL;
    flb_sds_t tag_seq_index_file = NULL;
    struct flb_http_client *c = NULL;
    struct flb_aws_header *headers = NULL;
    char *random_alphanumeric;
    char *selected_seq_index_file;
    int append_random = FLB_FALSE;
    int len;
    int ret;
    int num_headers = 0;
    uint64_t tag_seq_index;
    uint64_t *selected_seq_index;
    int deferred = FLB_FALSE;
    int keep_uri;
    int advance_index;
    int recovery;
    const char *suffix;
    const char *basename;
    size_t prefix_len;
    char *final_key;
    flb_sds_t uri;
    flb_sds_t tmp;
    char final_body_md5[25];

    selected_seq_index = &ctx->seq_index;
    selected_seq_index_file = ctx->seq_index_file;

    keep_uri = ctx->uploader_gate_initialized && chunk != NULL;
    recovery = keep_uri && chunk->retry.uri != NULL &&
               flb_sds_len(chunk->retry.uri) == sizeof(S3_RECOVERY_PREFIX) - 1 + 32 &&
               strncmp(chunk->retry.uri, S3_RECOVERY_PREFIX, sizeof(S3_RECOVERY_PREFIX) - 1) == 0;
    advance_index = ctx->key_fmt_has_seq_index &&
                    (!keep_uri || chunk->retry.uri == NULL || recovery);
    if (keep_uri && chunk->retry.uri != NULL && !recovery) {
        uri = flb_sds_create(chunk->retry.uri);
        if (uri == NULL) {
            return -1;
        }
        goto prepare_request;
    }

    if (ctx->index_per_tag == FLB_TRUE) {
        ret = prepare_tag_seq_index(ctx, tag, strlen(tag),
                                    &tag_seq_index, &tag_seq_index_file);
        if (ret < 0) {
            return -1;
        }

        selected_seq_index = &tag_seq_index;
        selected_seq_index_file = tag_seq_index_file;
    }

    s3_key = flb_get_s3_key(ctx->s3_key_format, file_first_log_time, tag,
                            ctx->tag_delimiters, *selected_seq_index);
    if (!s3_key) {
        flb_plg_error(ctx->ins, "Failed to construct S3 Object Key for %s", tag);
        flb_sds_destroy(tag_seq_index_file);
        return -1;
    }

    len = strlen(s3_key);
    if ((len + 16) <= 1024 && !ctx->key_fmt_has_uuid && !ctx->static_file_path &&
        !ctx->key_fmt_has_seq_index) {
        append_random = FLB_TRUE;
        len += 16;
    }
    len += strlen(ctx->bucket) + 1;

    uri = flb_sds_create_size(len);
    if (uri == NULL) {
        flb_sds_destroy(s3_key);
        flb_sds_destroy(tag_seq_index_file);
        return -1;
    }

    if (recovery && !ctx->key_fmt_has_uuid) {
        suffix = chunk->retry.uri + sizeof(S3_RECOVERY_PREFIX) - 1;
        /* The leading slash separates the bucket and does not count toward the key limit. */
        prefix_len = strlen(s3_key);
        basename = strrchr(s3_key, '/');
        if (basename != NULL && (size_t) (basename - s3_key + 1) > 1024 - strlen(suffix)) {
            /* Leave room for a separator and the complete recovery identifier. */
            prefix_len = basename - s3_key;
            if (prefix_len > 1024 - strlen(suffix)) {
                prefix_len = 1024 - strlen(suffix);
                while (prefix_len && ((unsigned char) s3_key[prefix_len] & 0xc0) == 0x80) {
                    prefix_len--;
                }
            }
            tmp = flb_sds_printf(&uri, "/%s%.*s/%s", ctx->bucket, (int) prefix_len, s3_key, suffix);
        }
        else {
            if (prefix_len + strlen(suffix) > 1024) {
                prefix_len = 1024 - strlen(suffix);
                while (prefix_len > 0 && ((unsigned char) s3_key[prefix_len] & 0xc0) == 0x80) {
                    prefix_len--;
                }
            }
            tmp = flb_sds_printf(&uri, "/%s%.*s-%s", ctx->bucket, (int) prefix_len, s3_key, suffix);
        }
    }
    else if (append_random == FLB_TRUE) {
        random_alphanumeric = flb_sts_session_name();
        if (!random_alphanumeric) {
            flb_sds_destroy(s3_key);
            flb_sds_destroy(uri);
            flb_sds_destroy(tag_seq_index_file);
            flb_plg_error(ctx->ins, "Failed to create randomness for S3 key %s", tag);
            return -1;
        }
        /* only use 8 chars of the random string */
        random_alphanumeric[8] = '\0';

        tmp = flb_sds_printf(&uri, "/%s%s-object%s", ctx->bucket, s3_key,
                             random_alphanumeric);
        flb_free(random_alphanumeric);
    }
    else {
        tmp = flb_sds_printf(&uri, "/%s%s", ctx->bucket, s3_key);
    }

    if (!tmp) {
        flb_sds_destroy(s3_key);
        flb_sds_destroy(uri);
        flb_sds_destroy(tag_seq_index_file);
        flb_plg_error(ctx->ins, "Failed to create PutObject URI");
        return -1;
    }
    flb_sds_destroy(s3_key);
    uri = tmp;

prepare_request:
    memset(final_body_md5, 0, sizeof(final_body_md5));
    if (ctx->send_content_md5 == FLB_TRUE) {
        ret = get_md5_base64(body, body_size,
                             final_body_md5, sizeof(final_body_md5));
        if (ret != 0) {
            flb_plg_error(ctx->ins, "Failed to create Content-MD5 header");
            flb_sds_destroy(uri);
            flb_sds_destroy(tag_seq_index_file);
            return -1;
        }
    }

    /* Update file and increment index value right before request */
    if (advance_index) {
        if (ctx->index_per_tag == FLB_TRUE &&
            *selected_seq_index == UINT64_MAX) {
            flb_plg_error(ctx->ins,
                          "Sequential index overflow for tag %s", tag);
            flb_sds_destroy(uri);
            flb_sds_destroy(tag_seq_index_file);
            return -1;
        }

        (*selected_seq_index)++;

        ret = write_selected_seq_index(ctx, selected_seq_index_file, *selected_seq_index);
        if (ctx->index_per_tag == FLB_TRUE && ret < 0) {
            (*selected_seq_index)--;
            flb_plg_error(ctx->ins,
                          "Failed to update sequential index metadata file %s",
                          selected_seq_index_file);
            flb_sds_destroy(uri);
            flb_sds_destroy(tag_seq_index_file);
            return -1;
        }
        else if (ctx->index_per_tag == FLB_FALSE &&
                 ret < 0 && access(ctx->seq_index_file, F_OK) == 0) {
            ctx->seq_index--;
            flb_plg_error(ctx->ins, "Failed to update sequential index metadata file");
            flb_sds_destroy(uri);
            return -1;
        }
    }

    if (keep_uri && (chunk->retry.uri == NULL || recovery)) {
        tmp = flb_sds_create(uri);
        if (tmp == NULL) {
            flb_sds_destroy(uri);
            flb_sds_destroy(tag_seq_index_file);
            return -1;
        }
        flb_sds_destroy(chunk->retry.uri);
        chunk->retry.uri = tmp;
        if (s3_uploader_state_write(ctx, "chunk", chunk->fsf->name, &chunk->retry) < 0) {
            flb_sds_destroy(uri);
            flb_sds_destroy(tag_seq_index_file);
            return -1;
        }
    }

    if (s3_plugin_under_test() == FLB_TRUE) {
        c = mock_s3_call_for_tag("TEST_PUT_OBJECT_ERROR",
                                 "TEST_PUT_OBJECT_ERROR_TAG",
                                 "PutObject", tag, (int) strlen(tag));
        mock_s3_call_record_uri("PutObject", uri);
    }
    else {
        ret = create_headers(ctx, final_body_md5, &headers, &num_headers, FLB_FALSE);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "Failed to create headers");
            flb_sds_destroy(uri);
            goto decrement_index;
        }
        c = s3_request(ctx, FLB_HTTP_PUT, uri, body, body_size,
                         headers, num_headers, &deferred);
        flb_free(headers);
    }
    if (deferred) {
        flb_sds_destroy(uri);
        flb_sds_destroy(tag_seq_index_file);
        return S3_UPLOAD_DEFERRED;
    }
    if (c) {
        flb_plg_debug(ctx->ins, "PutObject http status=%d", c->resp.status);
        if (c->resp.status == 200) {
            /*
             * URI contains bucket name, so we must advance over it
             * to print the object key
             */
            final_key = uri + strlen(ctx->bucket) + 1;
            flb_plg_info(ctx->ins, "Successfully uploaded object %s", final_key);
            flb_sds_destroy(uri);
            flb_sds_destroy(tag_seq_index_file);
            flb_http_client_destroy(c);

            return 0;
        }
        flb_aws_print_xml_error(c->resp.payload, c->resp.payload_size,
                                "PutObject", ctx->ins);
        if (c->resp.data != NULL) {
            flb_plg_error(ctx->ins, "Raw PutObject response: %s", c->resp.data);
        }
        flb_http_client_destroy(c);
    }

    flb_plg_error(ctx->ins, "PutObject request failed");
    flb_sds_destroy(uri);
    goto decrement_index;

decrement_index:
    if (advance_index && !keep_uri) {
        (*selected_seq_index)--;

        ret = write_selected_seq_index(ctx, selected_seq_index_file, *selected_seq_index);
        if (ret < 0) {
            flb_plg_error(ctx->ins,
                          "Failed to persist sequential index rollback after request error");
            flb_sds_destroy(tag_seq_index_file);
            return -1;
        }
    }
    flb_sds_destroy(tag_seq_index_file);
    return -1;
}

int get_md5_base64(char *buf, size_t buf_size, char *md5_str, size_t md5_str_size)
{
    unsigned char md5_bin[16];
    size_t olen;
    int ret;

    ret = flb_hash_simple(FLB_HASH_MD5,
                          (unsigned char *) buf, buf_size,
                          md5_bin, sizeof(md5_bin));

    if (ret != FLB_CRYPTO_SUCCESS) {
        return -1;
    }

    ret = flb_base64_encode((unsigned char*) md5_str, md5_str_size,
                            &olen, md5_bin, sizeof(md5_bin));
    if (ret != 0) {
        return ret;
    }

    return 0;
}

static struct multipart_upload *get_upload(struct flb_s3 *ctx,
                                           const char *tag, int tag_len)
{
    struct multipart_upload *m_upload = NULL;
    struct multipart_upload *tmp_upload = NULL;
    struct mk_list *tmp;
    struct mk_list *head;

    mk_list_foreach_safe(head, tmp, &ctx->uploads) {
        tmp_upload = mk_list_entry(head, struct multipart_upload, _head);

        if (tmp_upload->tag == NULL ||
            s3_tag_busy(ctx, tmp_upload->tag, flb_sds_len(tmp_upload->tag))) {
            continue;
        }
        if (tmp_upload->upload_state == MULTIPART_UPLOAD_STATE_COMPLETE_IN_PROGRESS ||
            tmp_upload->upload_state == MULTIPART_UPLOAD_STATE_REJECTED ||
            (ctx->uploader_gate_initialized && tmp_upload->upload_id != NULL &&
             s3_uploader_part_pending(ctx, tmp_upload->upload_id))) {
            continue;
        }
        if (tmp_upload->upload_errors > ctx->ins->retry_limit) {
            tmp_upload->upload_state = MULTIPART_UPLOAD_STATE_COMPLETE_IN_PROGRESS;
            flb_plg_error(ctx->ins, "Upload for %s has reached max upload errors",
                          tmp_upload->s3_key);
            continue;
        }
        if (strcmp(tmp_upload->tag, tag) == 0) {
            m_upload = tmp_upload;
            break;
        }
    }

    return m_upload;
}

static struct multipart_upload *create_upload(struct flb_s3 *ctx, const char *tag,
                                              int tag_len, time_t file_first_log_time)
{
    int ret;
    struct multipart_upload *m_upload = NULL;
    flb_sds_t s3_key = NULL;
    flb_sds_t tag_seq_index_file = NULL;
    flb_sds_t tmp_sds = NULL;
    char *selected_seq_index_file;
    uint64_t tag_seq_index;
    uint64_t *selected_seq_index;

    /* create new upload for this key */
    m_upload = flb_calloc(1, sizeof(struct multipart_upload));
    if (!m_upload) {
        flb_errno();
        return NULL;
    }

    selected_seq_index = &ctx->seq_index;
    selected_seq_index_file = ctx->seq_index_file;

    if (ctx->index_per_tag == FLB_TRUE) {
        ret = prepare_tag_seq_index(ctx, tag, tag_len,
                                    &tag_seq_index, &tag_seq_index_file);
        if (ret < 0) {
            flb_free(m_upload);
            return NULL;
        }

        selected_seq_index = &tag_seq_index;
        selected_seq_index_file = tag_seq_index_file;

        if (*selected_seq_index == UINT64_MAX) {
            flb_plg_error(ctx->ins,
                          "Sequential index overflow for tag %s", tag);
            flb_sds_destroy(tag_seq_index_file);
            flb_free(m_upload);
            return NULL;
        }
    }

    s3_key = flb_get_s3_key(ctx->s3_key_format, file_first_log_time, tag,
                            ctx->tag_delimiters, *selected_seq_index);
    if (!s3_key) {
        flb_plg_error(ctx->ins, "Failed to construct S3 Object Key for %s", tag);
        flb_sds_destroy(tag_seq_index_file);
        flb_free(m_upload);
        return NULL;
    }
    m_upload->request = s3_request;
    m_upload->s3_key = s3_key;
    tmp_sds = flb_sds_create_len(tag, tag_len);
    if (!tmp_sds) {
        flb_errno();
        flb_sds_destroy(s3_key);
        flb_sds_destroy(tag_seq_index_file);
        flb_free(m_upload);
        return NULL;
    }
    m_upload->tag = tmp_sds;
    m_upload->upload_state = MULTIPART_UPLOAD_STATE_NOT_CREATED;
    m_upload->part_number = 1;
    m_upload->init_time = time(NULL);
    mk_list_add(&m_upload->_head, &ctx->uploads);

    /* Update file and increment index value right before request */
    if (ctx->key_fmt_has_seq_index) {
        (*selected_seq_index)++;

        ret = write_selected_seq_index(ctx, selected_seq_index_file, *selected_seq_index);
        if (ret < 0) {
            (*selected_seq_index)--;

            mk_list_del(&m_upload->_head);

            flb_sds_destroy(tmp_sds);
            flb_sds_destroy(s3_key);
            flb_sds_destroy(tag_seq_index_file);

            flb_free(m_upload);

            flb_plg_error(ctx->ins, "Failed to write to sequential index metadata file");

            return NULL;
        }
    }

    flb_sds_destroy(tag_seq_index_file);
    return m_upload;
}

/* Adds an entry to upload queue */
static int add_to_queue(struct flb_s3 *ctx, struct s3_file *upload_file,
                 struct multipart_upload *m_upload_file, const char *tag, int tag_len)
{
    struct upload_queue *upload_contents;
    flb_sds_t tag_cpy;

    /* Create upload contents object and add to upload queue */
    upload_contents = flb_calloc(1, sizeof(struct upload_queue));
    if (upload_contents == NULL) {
        flb_plg_error(ctx->ins, "Error allocating memory for upload_queue entry");
        flb_errno();
        return -1;
    }
    upload_contents->upload_file = upload_file;
    upload_contents->m_upload_file = m_upload_file;
    upload_contents->tag_len = tag_len;
    upload_contents->retry_counter = 0;
    upload_contents->upload_time = -1;

    /* Necessary to create separate string for tag to prevent corruption */
    tag_cpy = flb_sds_create_len(tag, tag_len);
    if (!tag_cpy) {
        flb_errno();
        flb_free(upload_contents);
        return -1;
    }
    upload_contents->tag = tag_cpy;


    /* Add entry to upload queue */
    mk_list_add(&upload_contents->_head, &ctx->upload_queue);
    return 0;
}

/* Removes an entry from upload_queue */
void remove_from_queue(struct upload_queue *entry)
{
    mk_list_del(&entry->_head);
    flb_sds_destroy(entry->tag);
    flb_free(entry);
    return;
}

/* Validity check for upload queue object */
static int upload_queue_valid(struct upload_queue *upload_contents,
                              int *entry_removed, void *out_context)
{
    struct flb_s3 *ctx = out_context;

    *entry_removed = FLB_FALSE;

    if (upload_contents == NULL) {
        flb_plg_error(ctx->ins, "Error getting entry from upload_queue");
        return -1;
    }
    if (upload_contents->_head.next == NULL || upload_contents->_head.prev == NULL) {
        flb_plg_debug(ctx->ins, "Encountered previously deleted entry in "
                      "upload_queue. Deleting invalid entry");
        mk_list_del(&upload_contents->_head);
        return -1;
    }
    if (upload_contents->upload_file->locked == FLB_FALSE) {
        flb_plg_debug(ctx->ins, "Encountered unlocked file in upload_queue. "
                      "Exiting");
        return -1;
    }
    if (s3_store_file_size_get(upload_contents->upload_file) == 0) {
        flb_plg_debug(ctx->ins,
                      "Encountered empty chunk file '%s' for tag '%s' in "
                      "upload_queue. Deleting empty chunk file",
                      upload_contents->upload_file->fsf->name,
                      upload_contents->tag);
        s3_store_file_delete(ctx, upload_contents->upload_file);
        remove_from_queue(upload_contents);
        *entry_removed = FLB_TRUE;
        return -1;
    }
    return 0;
}

static int send_upload_request(void *out_context, flb_sds_t chunk,
                               struct s3_file *upload_file,
                               struct multipart_upload *m_upload_file,
                               const char *tag, int tag_len)
{
    int ret;
    char *buffer;
    size_t buffer_size;
    struct flb_s3 *ctx = out_context;

    /* Create buffer to upload to S3 */
    ret = construct_request_buffer(ctx, chunk, upload_file, &buffer, &buffer_size);
    flb_sds_destroy(chunk);
    if (ret < 0) {
        flb_plg_error(ctx->ins, "Could not construct request buffer for %s",
                      upload_file->file_path);
        return FLB_RETRY;
    }

    /* Upload to S3 */
    ret = upload_data(ctx, upload_file, m_upload_file, buffer, buffer_size, tag, tag_len);
    flb_free(buffer);

    return ret;
}

static int buffer_chunk(void *out_context, struct s3_file *upload_file,
                        flb_sds_t chunk, size_t chunk_size,
                        const char *tag, int tag_len,
                        time_t file_first_log_time)
{
    int ret;
    struct flb_s3 *ctx = out_context;

    ret = s3_store_buffer_put(ctx, upload_file, tag,
                              tag_len, chunk, (size_t) chunk_size, file_first_log_time);
    flb_sds_destroy(chunk);
    if (ret == S3_STORE_BUFFER_FULL) {
        return ret;
    }
    if (ret < 0) {
        flb_plg_warn(ctx->ins, "Could not buffer chunk. Data order preservation "
                     "will be compromised");
        return ret;
    }
    return 0;
}

/*
 * Terminal retry exhaustion must permanently remove local buffer files.
 * Unlike inactive state (recoverable/restart-resumable), terminal cleanup
 * must release store_dir_limit_size accounting and delete on-disk state.
 */
static void s3_chunk_retry_exhausted_cleanup(struct flb_s3 *ctx,
                                             struct s3_file *chunk_file)
{
    int ret;

    if (chunk_file == NULL) {
        return;
    }

    if (ctx->retry_exhausted_action == S3_RETRY_EXHAUSTED_QUARANTINE) {
        ret = s3_store_file_quarantine(ctx, chunk_file);
        if (ret == S3_STORE_QUARANTINE_FULL) {
            flb_plg_warn(ctx->ins,
                         "quarantine limit reached, deleting retry-exhausted chunk");
            s3_store_file_delete(ctx, chunk_file);
            return;
        }
        if (ret < 0) {
            flb_plg_error(ctx->ins,
                          "could not quarantine, deleting retry-exhausted chunk");
            s3_store_file_delete(ctx, chunk_file);
            return;
        }

        flb_plg_warn(ctx->ins,
                     "retry-exhausted chunk moved to quarantine");
        return;
    }

    s3_store_file_delete(ctx, chunk_file);
}

static int s3_get_retry_exhausted_action(const char *value)
{
    if (value == NULL) {
        return S3_RETRY_EXHAUSTED_QUARANTINE;
    }

    if (strcasecmp(value, "delete") == 0) {
        return S3_RETRY_EXHAUSTED_DELETE;
    }
    if (strcasecmp(value, "quarantine") == 0) {
        return S3_RETRY_EXHAUSTED_QUARANTINE;
    }

    return -1;
}

static void s3_upload_queue_retry_cancel(struct flb_s3 *ctx)
{
    if (ctx->upload_queue_retry_timer == NULL) {
        return;
    }

    /* Scheduler lists belong to their worker. Let a foreign timer fire. */
    if (ctx->upload_queue_retry_timer->sched != flb_sched_ctx_get()) {
        return;
    }

    flb_sched_timer_invalidate(ctx->upload_queue_retry_timer);
    ctx->upload_queue_retry_timer = NULL;
}

/*
 * The scheduler is destroyed before output exit callbacks run, so a retry
 * timer cannot be invalidated during shutdown. Release queued file locks so
 * the regular shutdown drain can make one final upload attempt instead.
 */
static void s3_upload_queue_release(struct flb_s3 *ctx)
{
    struct mk_list *head;
    struct mk_list *tmp;
    struct upload_queue *upload_contents;

    ctx->upload_queue_retry_timer = NULL;

    mk_list_foreach_safe(head, tmp, &ctx->upload_queue) {
        upload_contents = mk_list_entry(head, struct upload_queue, _head);
        s3_store_file_unlock(upload_contents->upload_file);
        remove_from_queue(upload_contents);
    }
}

static void s3_upload_queue_retry(struct flb_config *config, void *out_context)
{
    struct flb_s3 *ctx = out_context;

    pthread_mutex_lock(&ctx->files_mutex);
    ctx->upload_queue_retry_timer = NULL;
    s3_upload_queue(config, out_context);
    pthread_mutex_unlock(&ctx->files_mutex);
}

static void cb_s3_upload_queue(struct flb_config *config, void *out_context)
{
    struct flb_s3 *ctx = out_context;

    pthread_mutex_lock(&ctx->files_mutex);
    s3_upload_queue(config, out_context);
    pthread_mutex_unlock(&ctx->files_mutex);
}

static int s3_upload_queue_retry_schedule(struct flb_s3 *ctx, time_t retry_time)
{
    int ret;
    int delay_ms;
    int64_t delay_seconds;
    struct flb_sched *sched;

    if (ctx->upload_queue_retry_timer != NULL) {
        return 0;
    }

    delay_seconds = retry_time - time(NULL);
    if (delay_seconds <= 0) {
        delay_ms = 1;
    }
    else if (delay_seconds > INT_MAX / 1000) {
        delay_ms = INT_MAX;
    }
    else {
        delay_ms = (int) delay_seconds * 1000;
    }

    sched = flb_sched_ctx_get();
    ret = flb_sched_timer_cb_create(sched, FLB_SCHED_TIMER_CB_ONESHOT,
                                    delay_ms, s3_upload_queue_retry, ctx,
                                    &ctx->upload_queue_retry_timer);
    if (ret < 0) {
        ctx->upload_queue_retry_timer = NULL;
        flb_plg_warn(ctx->ins,
                     "Could not schedule upload queue retry; periodic timer will retry");
        return -1;
    }

    return 0;
}

static int upload_queue_tag_is_blocked(struct flb_s3 *ctx,
                                       struct upload_queue *entry)
{
    struct mk_list *head;
    struct upload_queue *queued_entry;

    mk_list_foreach(head, &ctx->upload_queue) {
        queued_entry = mk_list_entry(head, struct upload_queue, _head);
        if (queued_entry == entry) {
            return FLB_FALSE;
        }
        if (queued_entry->tag_len == entry->tag_len &&
            memcmp(queued_entry->tag, entry->tag, entry->tag_len) == 0) {
            return FLB_TRUE;
        }
    }

    return FLB_FALSE;
}

static int upload_queue_tag_is_held(struct flb_s3 *ctx, const char *tag,
                                    int tag_len, time_t now)
{
    struct mk_list *head;
    struct upload_queue *queued_entry;

    mk_list_foreach(head, &ctx->upload_queue) {
        queued_entry = mk_list_entry(head, struct upload_queue, _head);
        if (queued_entry->tag_len == tag_len &&
            memcmp(queued_entry->tag, tag, tag_len) == 0) {
            return now < queued_entry->upload_time;
        }
    }

    return FLB_FALSE;
}

/* Uploads all chunk files in queue synchronously */
static void s3_upload_queue(struct flb_config *config, void *out_context)
{
    int ret;
    uint64_t scan_id;
    int entry_removed;
    int completions_checked;
    time_t now;
    time_t earliest_retry_time;
    struct upload_queue *upload_contents;
    struct s3_file *upload_file;
    struct flb_s3 *ctx = out_context;
    struct mk_list *tmp;
    struct mk_list *head;

    (void) config;
    scan_id = ++ctx->upload_scan_id;
    completions_checked = FLB_FALSE;
    earliest_retry_time = 0;

    flb_plg_debug(ctx->ins, "Running upload timer callback (upload_queue)..");

    if (ctx->has_old_buffers) {
        complete_pending_uploads(ctx);
        return;
    }

scan:

    /* No chunks in upload queue. Scan for timed out chunks. */
    if (mk_list_size(&ctx->upload_queue) == 0) {
        flb_plg_debug(ctx->ins, "No files found in upload_queue. Scanning for timed "
                      "out chunks");
        ret = enqueue_oldest_timed_out_chunk(ctx, time(NULL), FLB_FALSE);
        if (ret < 0) {
            flb_plg_error(ctx->ins,
                          "Could not add timed out chunk to upload queue");
        }
        if (ret <= 0) {
            complete_pending_uploads_once(ctx, &completions_checked);
            goto exit;
        }
    }

restart:
    /* Never retain list iterators across an unlocked upload. */
    mk_list_foreach_safe(head, tmp, &ctx->upload_queue) {
        upload_contents = mk_list_entry(head, struct upload_queue, _head);

        if (upload_contents->in_flight || upload_contents->scan_id >= scan_id ||
            s3_tag_busy(ctx, upload_contents->tag, upload_contents->tag_len)) {
            continue;
        }

        if (upload_queue_tag_is_blocked(ctx, upload_contents) == FLB_TRUE) {
            continue;
        }

        now = time(NULL);

        if (now < upload_contents->upload_time) {
            flb_plg_debug(ctx->ins,
                          "Found tag queue head but it is not ready to upload");
            if (ctx->key_fmt_has_seq_index == FLB_TRUE) {
                s3_upload_queue_retry_schedule(ctx, upload_contents->upload_time);
                complete_pending_uploads_once(ctx, &completions_checked);
                goto exit;
            }
            if (earliest_retry_time == 0 ||
                upload_contents->upload_time < earliest_retry_time) {
                earliest_retry_time = upload_contents->upload_time;
            }
            continue;
        }

        /* Checks if upload_contents is valid */
        ret = upload_queue_valid(upload_contents, &entry_removed, ctx);
        if (ret < 0) {
            if (entry_removed == FLB_TRUE) {
                continue;
            }
            complete_pending_uploads_once(ctx, &completions_checked);
            goto exit;
        }

        upload_contents->m_upload_file = get_upload(
                ctx, upload_contents->tag, upload_contents->tag_len);

        /* Try to upload file. Return value can be -1, FLB_OK, FLB_ERROR, FLB_RETRY. */
        upload_contents->scan_id = scan_id;
        upload_contents->in_flight = FLB_TRUE;
        ret = send_upload_request(ctx, NULL, upload_contents->upload_file,
                                  upload_contents->m_upload_file,
                                  upload_contents->tag, upload_contents->tag_len);
        upload_contents->in_flight = FLB_FALSE;
        if (ret == FLB_OK) {
            s3_upload_queue_retry_cancel(ctx);
            remove_from_queue(upload_contents);
            ctx->retry_time = 0;
            ctx->upload_queue_success = FLB_TRUE;
            complete_pending_uploads_once(ctx, &completions_checked);
        }
        else {
            s3_store_file_lock(upload_contents->upload_file);
            ctx->upload_queue_success = FLB_FALSE;

            /* If retry limit was reached, discard file and remove file from queue */
            upload_contents->retry_counter++;
            if (upload_contents->retry_counter > ctx->ins->retry_limit) {
                flb_plg_warn(ctx->ins, "Chunk file failed to send %d times, will not "
                             "retry", upload_contents->retry_counter);
                upload_file = upload_contents->upload_file;
                /*
                 * Multipart uploads are shared by tag and may contain parts
                 * already accepted by S3. Leave their persisted state intact.
                 */
                remove_from_queue(upload_contents);
                s3_chunk_retry_exhausted_cleanup(ctx, upload_file);
                s3_upload_queue_retry_cancel(ctx);
                ctx->retry_time = 0;
                complete_pending_uploads_once(ctx, &completions_checked);
                goto restart;
            }

            /* Retry in N seconds */
            upload_contents->upload_time = now + 2 * upload_contents->retry_counter;
            ctx->retry_time += 2 * upload_contents->retry_counter;
            if (ctx->key_fmt_has_seq_index == FLB_TRUE) {
                s3_upload_queue_retry_schedule(ctx, upload_contents->upload_time);
                flb_plg_debug(ctx->ins,
                              "Failed to upload file in upload_queue. Will not "
                              "retry for %d seconds",
                              2 * upload_contents->retry_counter);
                complete_pending_uploads_once(ctx, &completions_checked);
                break;
            }
            if (earliest_retry_time == 0 ||
                upload_contents->upload_time < earliest_retry_time) {
                earliest_retry_time = upload_contents->upload_time;
            }
            flb_plg_debug(ctx->ins, "Failed to upload file in upload_queue. Will not "
                          "retry for %d seconds",
                          2 * upload_contents->retry_counter);
            complete_pending_uploads_once(ctx, &completions_checked);
        }
        goto restart;
    }

    if (ctx->key_fmt_has_seq_index == FLB_TRUE) {
        if (mk_list_size(&ctx->upload_queue) == 0) {
            goto scan;
        }
        goto exit;
    }

    ret = enqueue_oldest_timed_out_chunk(ctx, time(NULL), FLB_TRUE);
    if (ret > 0) {
        goto scan;
    }
    if (ret < 0) {
        flb_plg_error(ctx->ins, "Could not add timed out chunk to upload queue");
    }

    s3_upload_queue_retry_cancel(ctx);
    if (earliest_retry_time != 0) {
        s3_upload_queue_retry_schedule(ctx, earliest_retry_time);
    }

    complete_pending_uploads_once(ctx, &completions_checked);

exit:
    return;
}

static int blob_initialize_authorization_endpoint_upstream(struct flb_s3 *context)
{
    int ret;
    struct flb_upstream *upstream;
    struct flb_tls *tls_context;
    char *scheme = NULL;
    char *host = NULL;
    char *port = NULL;
    char *uri = NULL;
    int upstream_flags;
    int io_flags = FLB_IO_TCP;

    context->authorization_endpoint_upstream = NULL;
    context->authorization_endpoint_tls_context = NULL;

    /* Parse and split URL */
    ret = flb_utils_url_split(context->authorization_endpoint_url,
                              &scheme, &host, &port, &uri);

    if (ret == -1) {
        flb_plg_error(context->ins,
                      "Invalid URL: %s",
                      context->authorization_endpoint_url);

        return -1;
    }

    if (scheme != NULL) {
        if (strcasecmp(scheme, "https") == 0) {
            io_flags = FLB_IO_TLS;
        }
        flb_free(scheme);

        scheme = NULL;
    }

    if (port != NULL) {
        flb_free(port);

        port = NULL;
    }

    if (host == NULL || uri == NULL) {
        flb_plg_error(context->ins,
                      "Invalid URL: %s",
                      context->authorization_endpoint_url);

        if (host != NULL) {
            flb_free(host);
        }

        if (uri != NULL) {
            flb_free(uri);
        }

        return -2;
    }

    tls_context = flb_tls_create(FLB_TLS_CLIENT_MODE,
                                 context->ins->tls_verify,
                                 context->ins->tls_debug,
                                 host,
                                 context->ins->tls_ca_path,
                                 context->ins->tls_ca_file,
                                 context->ins->tls_crt_file,
                                 context->ins->tls_key_file,
                                 context->ins->tls_key_passwd);

    if (tls_context != NULL && context->ins->tls_verify == FLB_TRUE) {
        ret = flb_tls_set_verify_hostname(tls_context, FLB_TRUE);
        if (ret != 0) {
            flb_tls_destroy(tls_context);
            tls_context = NULL;
        }
    }

    flb_free(host);
    flb_free(uri);

    if (tls_context == NULL) {
        flb_plg_error(context->ins,
                      "TLS context creation errror");

        return -2;
    }

    upstream = flb_upstream_create_url(context->ins->config,
                                       context->authorization_endpoint_url,
                                       io_flags,
                                       tls_context);

    if (upstream == NULL) {
        flb_tls_destroy(tls_context);

        flb_plg_error(context->ins,
                      "Upstream creation errror");

        return -3;
    }

    upstream_flags =  flb_stream_get_flags(&upstream->base);

    flb_output_upstream_set(upstream, context->ins);
    if (context->uploader_gate_initialized && upstream->base.net.io_timeout <= 0) {
        upstream->base.net.io_timeout = S3_UPLOADER_IO_TIMEOUT;
    }

    flb_stream_set_flags(&upstream->base, upstream_flags);

    context->authorization_endpoint_upstream = upstream;
    context->authorization_endpoint_tls_context = tls_context;

    return 0;
}

static int blob_request_pre_signed_url(struct flb_s3 *context,
                                       flb_sds_t *result_url,
                                       char *url)
{
    int ret;
    size_t b_sent;
    struct flb_http_client *http_client;
    struct flb_connection *connection;
    char *scheme = NULL;
    char *host = NULL;
    char *port = NULL;
    char *uri = NULL;
    uint16_t port_as_short;
    flb_sds_t tmp;

    /* Parse and split URL */
    ret = flb_utils_url_split(url,
                              &scheme, &host, &port, &uri);
    if (ret == -1) {
        flb_plg_error(context->ins,
                      "Invalid URL: %s",
                      url);

        return -1;
    }

    if (port != NULL) {
        port_as_short = (uint16_t) strtoul(port, NULL, 10);
    }
    else {
        if (scheme != NULL) {
            if (strcasecmp(scheme, "https") == 0) {
                port_as_short = 443;
            }
            else {
                port_as_short = 80;
            }
        }
    }

    if (scheme != NULL) {
        flb_free(scheme);
        scheme = NULL;
    }

    if (port != NULL) {
        flb_free(port);
        port = NULL;
    }

    if (host == NULL || uri == NULL) {
        flb_plg_error(context->ins,
                      "Invalid URL: %s",
                      context->authorization_endpoint_url);

        if (host != NULL) {
            flb_free(host);
        }

        if (uri != NULL) {
            flb_free(uri);
        }

        return -2;
    }

    /* Get upstream connection */
    connection = flb_upstream_conn_get(context->authorization_endpoint_upstream);
    if (connection == NULL) {
        flb_free(host);
        flb_free(uri);

        flb_plg_error(context->ins,
                      "cannot create connection");

        return -3;
    }

    /* Create HTTP client context */
    http_client = flb_http_client(connection,
                                  FLB_HTTP_GET,
                                  uri,
                                  NULL, 0,
                                  host,
                                  (int) port_as_short,
                                  NULL, 0);
    if (http_client == NULL) {
        flb_upstream_conn_release(connection);
        flb_free(host);
        flb_free(uri);

        flb_plg_error(context->ins,
                      "cannot create HTTP client");

        return -4;
    }

    flb_http_add_header(http_client,
                        "Accept",
                        strlen("Accept"),
                        "text/plain",
                        10);

    /* User Agent */
    flb_http_add_header(http_client,
                        "User-Agent", 10,
                        "Fluent-Bit", 10);

    if (context->authorization_endpoint_username != NULL &&
        context->authorization_endpoint_password != NULL) {
        flb_http_basic_auth(http_client,
                            context->authorization_endpoint_username,
                            context->authorization_endpoint_password);
    }
    else if (context->authorization_endpoint_bearer_token != NULL) {
        flb_http_bearer_auth(http_client,
                             context->authorization_endpoint_bearer_token);
    }

    /* Send HTTP request */
    ret = flb_http_do(http_client, &b_sent);

    if (ret == -1) {
        flb_plg_error(context->ins,
                      "Error sending configuration request");

        ret = -5;
    }
    else {
        if (http_client->resp.status == 200) {
            flb_plg_info(context->ins,
                        "Pre signed url retrieved successfully");

            if (*result_url != NULL) {
                tmp = flb_sds_copy(*result_url,
                                   http_client->resp.payload,
                                   http_client->resp.payload_size);
            }
            else {
                tmp = flb_sds_create_len(http_client->resp.payload,
                                         http_client->resp.payload_size);
            }

            if (tmp == NULL) {
                flb_plg_error(context->ins,
                            "Pre signed url duplication error");

                ret = -7;
            }
            else {
                *result_url = tmp;
            }
        }
        else {
            if (http_client->resp.payload_size > 0) {
                flb_plg_error(context->ins,
                            "Pre signed url retrieval failed with status %i\n%s",
                            http_client->resp.status,
                            http_client->resp.payload);
            }
            else {
                flb_plg_error(context->ins,
                            "Pre signed url retrieval failed with status %i",
                            http_client->resp.status);
            }

            ret = -6;
        }
    }

    flb_http_client_destroy(http_client);
    flb_upstream_conn_release(connection);
    flb_free(host);
    flb_free(uri);

    return ret;
}

static int blob_fetch_pre_signed_url(struct flb_s3 *context,
                                     flb_sds_t *result_url,
                                     char *format,
                                     ...)
{
    va_list    arguments[2];
    int        url_length;
    int        ret;
    flb_sds_t  url;
    flb_sds_t  tmp;

    va_start(arguments[0], format);
    va_copy(arguments[1], arguments[0]);

    url_length = vsnprintf(NULL, 0, format, arguments[0]);

    va_end(arguments[0]);

    if (url_length <= 0) {
        va_end(arguments[1]);

        return -1;
    }

    url = flb_sds_create_size(
            flb_sds_len(context->authorization_endpoint_url) + url_length + 2);

    if (url == NULL) {
        va_end(arguments[1]);

        return -2;
    }

    tmp = flb_sds_cat(url,
                      context->authorization_endpoint_url,
                      flb_sds_len(context->authorization_endpoint_url));

    url_length = vsnprintf(
                    &tmp[flb_sds_len(tmp)],
                    flb_sds_avail(tmp),
                    format,
                    arguments[1]);

    va_end(arguments[1]);

    if (url_length <= 0) {
        flb_sds_destroy(tmp);

        return -3;
    }

    url = tmp;

    flb_sds_len_set(url, flb_sds_len(url) + url_length);

    ret = blob_request_pre_signed_url(context, result_url, (char *) url);

    flb_sds_destroy(url);

    return ret;
}

static int blob_fetch_put_object_pre_signed_url(struct flb_s3 *context,
                                                flb_sds_t *result_url,
                                                char *tag,
                                                char *bucket,
                                                char *path)
{
    char *valid_path;

    valid_path = (char *) path;

    while (*valid_path == '.' ||
           *valid_path == '/') {
            valid_path++;
    }

    return blob_fetch_pre_signed_url(context,
            result_url,
            "/put_object_presigned_url/%s/%s/%s",
            bucket,
            tag,
            valid_path);
}

static int blob_fetch_create_multipart_upload_pre_signed_url(struct flb_s3 *context,
                                                             flb_sds_t *result_url,
                                                             char *tag,
                                                             char *bucket,
                                                             char *path)
{
    char *valid_path;

    valid_path = (char *) path;

    while (*valid_path == '.' ||
           *valid_path == '/') {
            valid_path++;
    }

    return blob_fetch_pre_signed_url(context,
            result_url,
            "/multipart_creation_presigned_url/%s/%s/%s",
            bucket,
            tag,
            valid_path);
}

static int blob_fetch_multipart_upload_pre_signed_url(struct flb_s3 *context,
                                                      flb_sds_t *result_url,
                                                      char *tag,
                                                      char *bucket,
                                                      char *path,
                                                      char *upload_id,
                                                      int part_number)
{
    char *valid_path;

    valid_path = (char *) path;

    while (*valid_path == '.' ||
           *valid_path == '/') {
            valid_path++;
    }

    return blob_fetch_pre_signed_url(context,
            result_url,
            "/multipart_upload_presigned_url/%s/%s/%s/%s/%d",
            bucket,
            tag,
            valid_path,
            upload_id,
            part_number);
}

static int blob_fetch_multipart_complete_pre_signed_url(struct flb_s3 *context,
                                                             flb_sds_t *result_url,
                                                             char *tag,
                                                             char *bucket,
                                                             char *path,
                                                             char *upload_id)
{
    char *valid_path;

    valid_path = (char *) path;

    while (*valid_path == '.' ||
           *valid_path == '/') {
            valid_path++;
    }

    return blob_fetch_pre_signed_url(context,
            result_url,
            "/multipart_complete_presigned_url/%s/%s/%s/%s",
            bucket,
            tag,
            valid_path,
            upload_id);
}

static int blob_fetch_multipart_abort_pre_signed_url(struct flb_s3 *context,
                                                     flb_sds_t *result_url,
                                                     char *tag,
                                                     char *bucket,
                                                     char *path,
                                                     char *upload_id)
{
    char *valid_path;

    valid_path = (char *) path;

    while (*valid_path == '.' ||
           *valid_path == '/') {
            valid_path++;
    }

    return blob_fetch_pre_signed_url(context,
            result_url,
            "/multipart_abort_presigned_url/%s/%s/%s/%s",
            bucket,
            tag,
            valid_path,
            upload_id);
}

static struct multipart_upload *create_blob_upload(struct flb_s3 *ctx, const char *tag,
                                                   int tag_len,
                                                   const char *path)
{
    int ret;
    struct multipart_upload *m_upload = NULL;
    flb_sds_t s3_key = NULL;
    flb_sds_t tmp_sds = NULL;

    /* create new upload for this key */
    m_upload = flb_calloc(1, sizeof(struct multipart_upload));
    if (!m_upload) {
        flb_errno();
        return NULL;
    }

    s3_key = flb_get_s3_blob_key("/$TAG/",
                                 tag,
                                 ctx->tag_delimiters,
                                 path);

    if (!s3_key) {
        flb_plg_error(ctx->ins, "Failed to construct S3 Object Key for %s", tag);
        flb_free(m_upload);
        return NULL;
    }
    m_upload->request = s3_request;
    m_upload->s3_key = s3_key;
    tmp_sds = flb_sds_create_len(tag, tag_len);
    if (!tmp_sds) {
        flb_errno();
        flb_sds_destroy(s3_key);
        flb_free(m_upload);
        return NULL;
    }
    m_upload->tag = tmp_sds;
    m_upload->upload_state = MULTIPART_UPLOAD_STATE_NOT_CREATED;
    m_upload->part_number = 1;
    m_upload->init_time = time(NULL);

    /* Blob uploads are owned by their caller; ctx->uploads is for log uploads. */
    m_upload->blob = FLB_TRUE;

    /* Update file and increment index value right before request */
    if (ctx->key_fmt_has_seq_index) {
        pthread_mutex_lock(&ctx->files_mutex);
        ctx->seq_index++;

        ret = write_seq_index(ctx->seq_index_file, ctx->seq_index);
        if (ret < 0) {
            ctx->seq_index--;

            pthread_mutex_unlock(&ctx->files_mutex);

            flb_sds_destroy(tmp_sds);
            flb_sds_destroy(s3_key);

            flb_free(m_upload);

            flb_plg_error(ctx->ins, "Failed to write to sequential index metadata file");

            return NULL;
        }
        pthread_mutex_unlock(&ctx->files_mutex);
    }

    return m_upload;
}

static int put_blob_object(struct flb_s3 *ctx,
                           const char *tag,
                           const char *path,
                           char *body, size_t body_size)
{
    flb_sds_t s3_key = NULL;
    struct flb_http_client *c = NULL;
    struct flb_aws_header *headers = NULL;
    int len;
    int ret;
    int num_headers = 0;
    int deferred = FLB_FALSE;
    const char *final_key;
    flb_sds_t uri;
    flb_sds_t tmp;
    char final_body_md5[25];

    if (ctx->authorization_endpoint_url == NULL) {
        s3_key = flb_get_s3_blob_key("/$TAG/",
                                    tag,
                                    ctx->tag_delimiters,
                                    path);

        if (!s3_key) {
            flb_plg_error(ctx->ins, "Failed to construct S3 Object Key for %s", tag);
            return -1;
        }

        len = strlen(s3_key);
        len += strlen(ctx->bucket + 1);

        uri = flb_sds_create_size(len);

        tmp = flb_sds_printf(&uri, "/%s%s", ctx->bucket, s3_key);

        if (!tmp) {
            flb_sds_destroy(s3_key);
            flb_plg_error(ctx->ins, "Failed to create PutObject URI");
            return -1;
        }

        flb_sds_destroy(s3_key);
        uri = tmp;
    }
    else {
        uri = NULL;

        ret = blob_fetch_put_object_pre_signed_url(ctx, &uri, (char *) tag, ctx->bucket, (char *) path);

        if (ret != 0) {
            return -1;
        }
    }

    memset(final_body_md5, 0, sizeof(final_body_md5));
    if (ctx->send_content_md5 == FLB_TRUE) {
        ret = get_md5_base64(body, body_size,
                             final_body_md5, sizeof(final_body_md5));
        if (ret != 0) {
            flb_plg_error(ctx->ins, "Failed to create Content-MD5 header");
            flb_sds_destroy(uri);
            return -1;
        }
    }

    if (s3_plugin_under_test() == FLB_TRUE) {
        c = mock_s3_call("TEST_PUT_OBJECT_ERROR", "PutObject");
    }
    else {
        ret = create_headers(ctx, final_body_md5, &headers, &num_headers, FLB_FALSE);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "Failed to create headers");
            flb_sds_destroy(uri);
            return -1;
        }

        c = s3_blob_request(ctx, FLB_HTTP_PUT, uri, body, body_size,
                              headers, num_headers, &deferred);
        flb_free(headers);
    }
    if (deferred) {
        flb_sds_destroy(uri);
        return S3_UPLOAD_DEFERRED;
    }
    if (c) {
        flb_plg_debug(ctx->ins, "PutObject http status=%d", c->resp.status);
        if (c->resp.status == 200) {
            /*
             * URI contains bucket name, so we must advance over it
             * to print the object key
             */
            final_key = ctx->authorization_endpoint_url != NULL ?
                        path : uri + strlen(ctx->bucket) + 1;
            flb_plg_info(ctx->ins, "Successfully uploaded object %s", final_key);
            flb_sds_destroy(uri);
            flb_http_client_destroy(c);

            return 0;
        }
        flb_aws_print_xml_error(c->resp.payload, c->resp.payload_size,
                                "PutObject", ctx->ins);
        if (c->resp.data != NULL) {
            flb_plg_error(ctx->ins, "Raw PutObject response: %s", c->resp.data);
        }
        flb_http_client_destroy(c);
    }

    flb_plg_error(ctx->ins, "PutObject request failed");
    flb_sds_destroy(uri);

    return -1;
}

static int abort_blob_upload(struct flb_s3 *ctx,
                             cfl_sds_t file_tag,
                             cfl_sds_t file_path,
                             cfl_sds_t file_remote_id)
{
    struct multipart_upload *m_upload;
    flb_sds_t pre_signed_url;
    int ret;
    uint64_t generation;

    if (ctx->uploader_gate_initialized &&
        (file_remote_id == NULL || file_remote_id[0] == '\0')) {
        return 0;
    }
    pre_signed_url = NULL;

    m_upload = create_blob_upload(ctx, file_tag, cfl_sds_len(file_tag), file_path);

    if (m_upload == NULL) {
        return -1;
    }

    m_upload->upload_id = flb_sds_create(file_remote_id);

    if (m_upload->upload_id == NULL) {
        m_upload->part_number = 0;

        multipart_upload_destroy(m_upload);

        flb_plg_error(ctx->ins, "Could not allocate upload id copy");

        return -2;
    }

    ret = 0;
    if (ctx->authorization_endpoint_url != NULL) {
        ret = blob_fetch_multipart_abort_pre_signed_url(ctx, &pre_signed_url, file_tag,
                                                       ctx->bucket, file_path, m_upload->upload_id);
        if (ret != 0 && !ctx->uploader_gate_initialized) {
            m_upload->part_number = 0;
            multipart_upload_destroy(m_upload);
            return -3;
        }
    }

    pthread_mutex_lock(&ctx->files_mutex);
    if (ret == 0) {
        ret = abort_multipart_upload(ctx, m_upload, pre_signed_url);
    }
    else {
        ret = -1;
    }
    if (ret < 0 && !s3_uploader_admit(ctx, &generation)) {
        ret = S3_UPLOAD_DEFERRED;
    }
    pthread_mutex_unlock(&ctx->files_mutex);

    if (pre_signed_url != NULL) {
        flb_sds_destroy(pre_signed_url);

        pre_signed_url = NULL;
    }

    m_upload->part_number = 0;

    multipart_upload_destroy(m_upload);

    if (ctx->uploader_gate_initialized && ret < 0 && ret != S3_UPLOAD_DEFERRED) {
        flb_plg_warn(ctx->ins, "Remote abort failed for %s (upload %s), continuing blob delivery",
                     file_path, file_remote_id);
    }
    return ret == S3_UPLOAD_DEFERRED ? ret : 0;
}

/* Capture the original counters in the same SQLite statement that claims the
 * part. A crash or lock during refund leaves the claim available for replay. */
static int s3_blob_refund(struct flb_s3 *ctx)
{
#ifdef FLB_HAVE_SQLDB
    sqlite3 *db;
    int ret;
    const char *setup =
        "CREATE TABLE IF NOT EXISTS s3_blob_claims ("
        "id INTEGER PRIMARY KEY REFERENCES blob_parts(id) ON DELETE CASCADE,"
        "part_attempts INTEGER NOT NULL, file_attempts INTEGER NOT NULL);"
        "CREATE TEMP TRIGGER IF NOT EXISTS s3_claim AFTER UPDATE OF in_progress ON main.blob_parts "
        "WHEN OLD.in_progress=0 AND NEW.in_progress=1 BEGIN "
        "INSERT INTO s3_blob_claims SELECT NEW.id, OLD.delivery_attempts, delivery_attempts "
        "FROM blob_files WHERE id=NEW.file_id; END;"
        "CREATE TEMP TRIGGER IF NOT EXISTS s3_release AFTER UPDATE OF in_progress ON main.blob_parts "
        "WHEN NEW.in_progress=0 BEGIN DELETE FROM s3_blob_claims WHERE id=NEW.id; END;";
    /* System SQLite can predate UPDATE ... FROM. */
    const char *refund =
        "UPDATE blob_files SET delivery_attempts=("
        "SELECT c.file_attempts FROM s3_blob_claims c JOIN blob_parts p ON p.id=c.id "
        "WHERE p.file_id=blob_files.id AND p.part_id=0) "
        "WHERE id IN (SELECT p.file_id FROM s3_blob_claims c JOIN blob_parts p ON p.id=c.id "
        "WHERE p.part_id=0);"
        "UPDATE blob_parts SET delivery_attempts=("
        "SELECT part_attempts FROM s3_blob_claims WHERE id=blob_parts.id), in_progress=0 "
        "WHERE id IN (SELECT id FROM s3_blob_claims);";

    if (!ctx->uploader_gate_initialized || (ctx->blob_claims_initialized && !ctx->blob_refund_pending)) {
        return 0;
    }
    db = ctx->blob_db.db->handler;
    flb_sqldb_lock(ctx->blob_db.db);
    ret = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);
    if (ret == SQLITE_OK) {
        if (!ctx->blob_claims_initialized) {
            ret = sqlite3_exec(db, setup, NULL, NULL, NULL);
        }
        if (ret == SQLITE_OK) {
            ret = sqlite3_exec(db, refund, NULL, NULL, NULL);
        }
        if (ret == SQLITE_OK) {
            ret = sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
        }
        if (ret != SQLITE_OK) {
            sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        }
    }
    flb_sqldb_unlock(ctx->blob_db.db);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "Cannot recover blob claims (%s), will retry", sqlite3_errstr(ret));
        return -1;
    }
    ctx->blob_claims_initialized = FLB_TRUE;
    ctx->blob_refund_pending = FLB_FALSE;
#endif
    return 0;
}

static int cb_s3_upload_blob(struct flb_config *config, void *data)
{
    int ret;
    int complete_failed = FLB_FALSE;
    char *out_buf = NULL;
    size_t out_size;
    uint64_t id;
    uint64_t file_id;
    uint64_t part_id;
    uint64_t part_delivery_attempts;
    uint64_t file_delivery_attempts;
    off_t offset_start;
    off_t offset_end;
    cfl_sds_t file_remote_id = NULL;
    cfl_sds_t file_destination = NULL;
    cfl_sds_t file_path = NULL;
    cfl_sds_t file_tag = NULL;
    cfl_sds_t part_ids = NULL;
    cfl_sds_t source = NULL;
    struct flb_s3 *ctx = data;
    struct worker_info *info;
    struct flb_blob_delivery_notification *notification;
    struct multipart_upload *m_upload;
    int part_count;
    int put_object_required;
    flb_sds_t pre_signed_url;

    info = FLB_TLS_GET(s3_worker_info);

    if (info->active_upload) {
        flb_plg_trace(ctx->ins, "[worker: file upload] upload already in progress...");

        return 0;
    }

    if (ctx->blob_db.db == NULL) {
        return 0;
    }

    if (s3_blob_refund(ctx) < 0) {
        return -1;
    }
    info->active_upload = FLB_TRUE;
    pre_signed_url = NULL;

    /*
     * Check if is there any file which has been fully uploaded and we need to commit it with
     * the Put Block List operation
     */

    flb_blob_db_lock(&ctx->blob_db);

    while (1) {
        ret = flb_blob_db_file_get_next_stale(&ctx->blob_db,
                                              &file_id,
                                              &file_path,
                                              ctx->upload_parts_freshness_threshold,
                                              &file_remote_id,
                                              &file_tag,
                                              &part_count);

        if (ret == 1) {
            if (part_count > 1) {
                ret = abort_blob_upload(ctx, file_tag, file_path, file_remote_id);

                if (ret != 0) {
                    cfl_sds_destroy(file_tag);
                    cfl_sds_destroy(file_path);
                    cfl_sds_destroy(file_remote_id);
                    cfl_sds_destroy(file_destination);
                    cfl_sds_destroy(source);

                    flb_blob_db_unlock(&ctx->blob_db);

                    return -1;
                }
            }

            flb_blob_file_update_remote_id(&ctx->blob_db, file_id, "");
            flb_blob_db_file_reset_upload_states(&ctx->blob_db, file_id);
            flb_blob_db_file_set_aborted_state(&ctx->blob_db, file_id, 0);

            cfl_sds_destroy(file_tag);
            cfl_sds_destroy(file_remote_id);
            cfl_sds_destroy(file_path);
            cfl_sds_destroy(source);

            file_tag = NULL;
            file_remote_id = NULL;
            file_path = NULL;
            source = NULL;
        }
        else {
            break;
        }
    }

    while (1) {
        ret = flb_blob_db_file_get_next_aborted(&ctx->blob_db,
                                                &file_id,
                                                &file_delivery_attempts,
                                                &file_path,
                                                &source,
                                                &file_remote_id,
                                                &file_tag,
                                                &part_count);

        if (ret == 1) {
            if (part_count > 1) {
                ret = abort_blob_upload(ctx, file_tag, file_path, file_remote_id);

                if (ret != 0) {
                    cfl_sds_destroy(file_tag);
                    cfl_sds_destroy(file_path);
                    cfl_sds_destroy(file_remote_id);
                    cfl_sds_destroy(file_destination);
                    cfl_sds_destroy(source);

                    flb_blob_db_unlock(&ctx->blob_db);

                    return -1;
                }
            }

            if (ctx->file_delivery_attempt_limit != FLB_OUT_RETRY_UNLIMITED &&
                file_delivery_attempts < ctx->file_delivery_attempt_limit) {

                flb_blob_file_update_remote_id(&ctx->blob_db, file_id, "");
                flb_blob_db_file_reset_upload_states(&ctx->blob_db, file_id);
                flb_blob_db_file_set_aborted_state(&ctx->blob_db, file_id, 0);
            }
            else {
                ret = flb_blob_db_file_delete(&ctx->blob_db, file_id);

                notification = flb_calloc(1,
                                          sizeof(
                                            struct flb_blob_delivery_notification));

                if (notification != NULL) {
                    notification->base.dynamically_allocated = FLB_TRUE;
                    notification->base.notification_type = FLB_NOTIFICATION_TYPE_BLOB_DELIVERY;
                    notification->base.destructor = flb_input_blob_delivery_notification_destroy;
                    notification->success = FLB_FALSE;
                    notification->path = cfl_sds_create(file_path);

                    ret = flb_notification_enqueue(FLB_PLUGIN_INPUT,
                                                   source,
                                                   &notification->base,
                                                   config);

                    if (ret != 0) {
                        flb_plg_error(ctx->ins,
                                    "blob file '%s' (id=%" PRIu64 ") notification " \
                                    "delivery error %d", file_path, file_id, ret);

                        flb_notification_cleanup(&notification->base);
                    }
                }
            }

            cfl_sds_destroy(file_tag);
            cfl_sds_destroy(file_remote_id);
            cfl_sds_destroy(file_path);
            cfl_sds_destroy(source);

            file_tag = NULL;
            file_remote_id = NULL;
            file_path = NULL;
            source = NULL;
        }
        else {
            break;
        }
    }

    ret = flb_blob_db_file_fetch_oldest_ready(&ctx->blob_db,
                                              &file_id,
                                              &file_path,
                                              &part_ids,
                                              &source,
                                              &file_remote_id,
                                              &file_tag,
                                              &part_count);

    if (ret == 0) {
        flb_plg_trace(ctx->ins, "no blob files ready to commit");
    }
    else if (ret == -1) {
        flb_plg_error(ctx->ins, "cannot get oldest blob file ready to upload");
    }
    else if (ret == 1) {
        /* one file is ready to be committed */
        flb_plg_debug(ctx->ins, "blob file '%s' (id=%" PRIu64 ") ready to upload", file_path, file_id);

        if (part_count > 1) {
            m_upload = create_blob_upload(ctx, file_tag, cfl_sds_len(file_tag), file_path);

            if (m_upload == NULL) {
                flb_blob_db_unlock(&ctx->blob_db);

                return -1;
            }

            m_upload->upload_id = flb_sds_create(file_remote_id);

            if (m_upload->upload_id == NULL) {
                m_upload->part_number = 0;
                multipart_upload_destroy(m_upload);

                flb_plg_error(ctx->ins, "Could not allocate upload id copy");

                flb_blob_db_unlock(&ctx->blob_db);

                return -4;
            }

            ret =  flb_blob_db_file_fetch_part_ids(&ctx->blob_db,
                                                    file_id,
                                                    m_upload->etags,
                                                    1000,
                                                    &part_count);

            if (ret == -1) {
                m_upload->part_number = 0;
                multipart_upload_destroy(m_upload);

                flb_plg_error(ctx->ins, "Could not retrieve part ids");

                flb_blob_db_unlock(&ctx->blob_db);

                return -5;
            }

            m_upload->part_number = part_count;

            if (ctx->authorization_endpoint_url != NULL) {
                ret = blob_fetch_multipart_complete_pre_signed_url(ctx,
                                                                    &pre_signed_url,
                                                                    file_tag,
                                                                    ctx->bucket,
                                                                    file_path,
                                                                    m_upload->upload_id);

                if (ret != 0) {
                    multipart_upload_destroy(m_upload);

                    flb_blob_db_unlock(&ctx->blob_db);

                    return -5;
                }
            }
            else {
                pre_signed_url = NULL;
            }

            pthread_mutex_lock(&ctx->files_mutex);
            ret = complete_multipart_upload(ctx, m_upload, pre_signed_url);
            pthread_mutex_unlock(&ctx->files_mutex);

            if (pre_signed_url != NULL) {
                flb_sds_destroy(pre_signed_url);

                pre_signed_url = NULL;
            }

            if (ret < 0) {
                multipart_upload_destroy(m_upload);
                if (ret == S3_UPLOAD_GONE || ret == S3_UPLOAD_REJECTED) {
                    flb_blob_db_file_set_aborted_state(&ctx->blob_db, file_id, 1);
                }
                complete_failed = FLB_TRUE;
                goto release_blob_metadata;
            }

            multipart_upload_destroy(m_upload);
        }
        else {
            ret = 0;
        }

        if (ret == -1) {
            flb_plg_error(ctx->ins, "cannot commit blob file parts for file id=%" PRIu64 " path=%s",
                            file_id, file_path);
        }
        else {
            flb_plg_info(ctx->ins, "blob file '%s' (id=%" PRIu64 ") committed successfully", file_path, file_id);
            /* notify the engine the blob file has been processed */

            notification = flb_calloc(1,
                                        sizeof(
                                        struct flb_blob_delivery_notification));

            if (notification != NULL) {
                notification->base.dynamically_allocated = FLB_TRUE;
                notification->base.notification_type = FLB_NOTIFICATION_TYPE_BLOB_DELIVERY;
                notification->base.destructor = flb_input_blob_delivery_notification_destroy;
                notification->success = FLB_TRUE;
                notification->path = cfl_sds_create(file_path);

                ret = flb_notification_enqueue(FLB_PLUGIN_INPUT,
                                                source,
                                                &notification->base,
                                                config);

                if (ret != 0) {
                    flb_plg_error(ctx->ins,
                                "blob file '%s' (id=%" PRIu64 ") notification " \
                                "delivery error %d", file_path, file_id, ret);

                    flb_notification_cleanup(&notification->base);
                }
            }

            /* remove the file entry from the database */
            ret = flb_blob_db_file_delete(&ctx->blob_db, file_id);
            if (ret == -1) {
                flb_plg_error(ctx->ins, "cannot delete blob file '%s' (id=%" PRIu64 ") from the database",
                                file_path, file_id);
            }
        }
    }

release_blob_metadata:
    flb_blob_db_unlock(&ctx->blob_db);

    if (file_tag) {
        cfl_sds_destroy(file_tag);
        file_tag = NULL;
    }

    if (file_path) {
        cfl_sds_destroy(file_path);
        file_path = NULL;
    }

    if (part_ids) {
        cfl_sds_destroy(part_ids);
        part_ids = NULL;
    }

    if (source) {
        cfl_sds_destroy(source);
        source = NULL;
    }

    if (file_remote_id) {
        cfl_sds_destroy(file_remote_id);
        file_remote_id = NULL;
    }

    if (complete_failed) {
        return -6;
    }

    /* check for a next part file and lock it */
    ret = flb_blob_db_file_part_get_next(&ctx->blob_db, &id, &file_id, &part_id,
                                         &offset_start, &offset_end,
                                         &part_delivery_attempts,
                                         &file_delivery_attempts,
                                         &file_path,
                                         &file_destination,
                                         &file_remote_id,
                                         &file_tag,
                                         &part_count);

    if (ret == -1) {
        flb_plg_error(ctx->ins, "cannot get next blob file part");
        info->active_upload = FLB_FALSE;

        return -1;
    }
    else if (ret == 0) {
        flb_plg_trace(ctx->ins, "no more blob file parts to process");
        info->active_upload = FLB_FALSE;

        return -1;
    }
    else if (ret == 1) {
        /* just continue, the row info was retrieved */
    }

    if (strcmp(file_destination, ctx->endpoint) != 0) {
        flb_plg_info(ctx->ins,
                     "endpoint change detected, restarting file : %s\n%s\n%s",
                     file_path,
                     file_destination,
                     ctx->endpoint);

        info->active_upload = FLB_FALSE;

        /* we need to set the aborted state flag to wait for existing uploads
         * to finish and then wipe the slate and start again but we don't want
         * to increment the failure count in this case.
         */
        flb_blob_db_file_set_aborted_state(&ctx->blob_db, file_id, 1);

        cfl_sds_destroy(file_tag);
        cfl_sds_destroy(file_path);
        cfl_sds_destroy(file_remote_id);
        cfl_sds_destroy(file_destination);

        return 0;
    }

    /* since this is the first part we want to increment the files
     * delivery attempt counter.
     */
    if (part_id == 0) {
        flb_blob_db_file_delivery_attempts(&ctx->blob_db, file_id, ++file_delivery_attempts);
    }

    /* read the file content */
    if (ctx->follow_symlinks) {
        ret = flb_utils_read_file_offset(file_path, offset_start, offset_end, &out_buf, &out_size);
    }
    else {
        ret = flb_utils_read_file_offset_safe(file_path, offset_start, offset_end, &out_buf, &out_size);
    }
    if (ret == -1) {
        flb_plg_error(ctx->ins, "cannot read file part %s", file_path);

        info->active_upload = FLB_FALSE;

        cfl_sds_destroy(file_tag);
        cfl_sds_destroy(file_path);
        cfl_sds_destroy(file_remote_id);
        cfl_sds_destroy(file_destination);

        return 0;
    }

    flb_blob_db_file_part_update_delivery_attempt_counter(&ctx->blob_db, file_id, part_id, ++part_delivery_attempts);

    flb_plg_debug(ctx->ins, "sending part file %s (id=%" PRIu64 " part_id=%" PRIu64 ")", file_path, id, part_id);

    put_object_required = FLB_FALSE;


    if (part_id == 0) {
        if (part_count == 1) {
            if (out_size <=  MIN_CHUNKED_UPLOAD_SIZE) {
                put_object_required = FLB_TRUE;
            }
        }
    }

    if (put_object_required == FLB_TRUE) {
        ret = put_blob_object(ctx,
                        file_tag,
                        file_path,
                        out_buf,
                        out_size);

        if (ctx->uploader_gate_initialized) {
            goto blob_send_result;
        }
        if (ret != 0) {
            flb_free(out_buf);

            cfl_sds_destroy(file_tag);
            cfl_sds_destroy(file_path);
            cfl_sds_destroy(file_remote_id);
            cfl_sds_destroy(file_destination);

            return -1;
        }
    }
    else {
        m_upload = create_blob_upload(ctx, file_tag, cfl_sds_len(file_tag), file_path);

        if (m_upload == NULL) {
            flb_free(out_buf);

            cfl_sds_destroy(file_tag);
            cfl_sds_destroy(file_path);
            cfl_sds_destroy(file_remote_id);
            cfl_sds_destroy(file_destination);

            return -1;
        }

        if (part_id == 0 && (!ctx->uploader_gate_initialized || file_remote_id == NULL ||
                             file_remote_id[0] == '\0')) {
            if (ctx->authorization_endpoint_url != NULL) {
                ret = blob_fetch_create_multipart_upload_pre_signed_url(ctx,
                                                                        &pre_signed_url,
                                                                        file_tag,
                                                                        ctx->bucket,
                                                                        file_path);

                if (ret != 0) {
                    flb_free(out_buf);

                    cfl_sds_destroy(file_tag);
                    cfl_sds_destroy(file_path);
                    cfl_sds_destroy(file_remote_id);
                    cfl_sds_destroy(file_destination);

                    m_upload->part_number = 0;
                    multipart_upload_destroy(m_upload);

                    return -1;
                }
            }
            else {
                pre_signed_url = NULL;
            }

            pthread_mutex_lock(&ctx->files_mutex);
            ret = create_multipart_upload(ctx, m_upload, pre_signed_url);
            pthread_mutex_unlock(&ctx->files_mutex);

            if (pre_signed_url != NULL) {
                flb_sds_destroy(pre_signed_url);

                pre_signed_url = NULL;
            }

            if (ret < 0) {
                if (ctx->uploader_gate_initialized) {
                    m_upload->part_number = 0;
                    multipart_upload_destroy(m_upload);
                    goto blob_send_result;
                }
                flb_free(out_buf);

                cfl_sds_destroy(file_tag);
                cfl_sds_destroy(file_path);
                cfl_sds_destroy(file_remote_id);
                cfl_sds_destroy(file_destination);


                m_upload->part_number = 0;
                multipart_upload_destroy(m_upload);

                flb_plg_error(ctx->ins, "Could not initiate multipart upload");

                return -2;
            }

            ret = flb_blob_file_update_remote_id(&ctx->blob_db, file_id, m_upload->upload_id);

            if (ret != FLB_BLOB_DB_SUCCESS) {
                flb_free(out_buf);

                cfl_sds_destroy(file_tag);
                cfl_sds_destroy(file_path);
                cfl_sds_destroy(file_remote_id);
                cfl_sds_destroy(file_destination);

                m_upload->part_number = 0;
                multipart_upload_destroy(m_upload);

                flb_plg_error(ctx->ins, "Could not save upload id");

                return -3;
            }
        }
        else {
            m_upload->upload_id = flb_sds_create(file_remote_id);

            if (m_upload->upload_id == NULL) {
                flb_free(out_buf);

                cfl_sds_destroy(file_tag);
                cfl_sds_destroy(file_path);
                cfl_sds_destroy(file_remote_id);
                cfl_sds_destroy(file_destination);

                m_upload->part_number = 0;
                multipart_upload_destroy(m_upload);

                flb_plg_error(ctx->ins, "Could not allocate upload id copy");

                return -4;
            }
        }

        m_upload->part_number = part_id + 1;

        if (ctx->authorization_endpoint_url != NULL) {
            ret = blob_fetch_multipart_upload_pre_signed_url(ctx,
                                                             &pre_signed_url,
                                                             file_tag,
                                                             ctx->bucket,
                                                             file_path,
                                                             m_upload->upload_id,
                                                             m_upload->part_number);

            if (ret != 0) {
                flb_free(out_buf);

                cfl_sds_destroy(file_tag);
                cfl_sds_destroy(file_path);
                cfl_sds_destroy(file_remote_id);
                cfl_sds_destroy(file_destination);

                m_upload->part_number = 0;
                multipart_upload_destroy(m_upload);

                return -1;
            }
        }
        else {
            pre_signed_url = NULL;
        }

        pthread_mutex_lock(&ctx->files_mutex);
        ret = upload_part(ctx, m_upload, out_buf, out_size, pre_signed_url);
        pthread_mutex_unlock(&ctx->files_mutex);

        if (pre_signed_url != NULL) {
            flb_sds_destroy(pre_signed_url);

            pre_signed_url = NULL;
        }

        if (ret == 0) {
            ret = flb_blob_db_file_part_update_remote_id(&ctx->blob_db,
                                                        id,
                                                        m_upload->etags[m_upload->part_number - 1]);

            flb_sds_destroy(m_upload->etags[m_upload->part_number - 1]);
        }


        m_upload->part_number = 0;
        multipart_upload_destroy(m_upload);
    }

blob_send_result:
    if (ret == S3_UPLOAD_DEFERRED) {
        ctx->blob_refund_pending = FLB_TRUE;
        ret = s3_blob_refund(ctx);
    }
    else if (ret == 0) {
        ret = flb_blob_db_file_part_uploaded(&ctx->blob_db, id);
    }
    else {
        ret = flb_blob_db_file_part_in_progress(&ctx->blob_db, 0, id);

        if (ctx->part_delivery_attempt_limit != FLB_OUT_RETRY_UNLIMITED &&
            part_delivery_attempts >= ctx->part_delivery_attempt_limit) {
            flb_blob_db_file_set_aborted_state(&ctx->blob_db, file_id, 1);
        }
    }

    info->active_upload = FLB_FALSE;

    flb_free(out_buf);

    cfl_sds_destroy(file_tag);
    cfl_sds_destroy(file_path);
    cfl_sds_destroy(file_remote_id);
    cfl_sds_destroy(file_destination);

    return ret;
}





static int enqueue_oldest_timed_out_chunk(struct flb_s3 *ctx, time_t now,
                                          int skip_held_tags)
{
    int ret;
    struct s3_file *chunk;
    struct s3_file *oldest_chunk;
    struct multipart_upload *m_upload;
    struct flb_fstore_file *fsf;
    struct flb_fstore_file *oldest_fsf;
    struct mk_list *tmp;
    struct mk_list *head;

    oldest_chunk = NULL;
    oldest_fsf = NULL;

    mk_list_foreach_safe(head, tmp, &ctx->stream_active->files) {
        fsf = mk_list_entry(head, struct flb_fstore_file, _head);
        chunk = fsf->data;

        if (chunk->locked == FLB_TRUE ||
            s3_tag_busy(ctx, (const char *) fsf->meta_buf, fsf->meta_size)) {
            continue;
        }

        if (chunk->failures > ctx->ins->retry_limit) {
            flb_plg_warn(ctx->ins,
                         "Chunk for tag %s failed to send %d/%d times, will not retry",
                         (char *) fsf->meta_buf, chunk->failures,
                         ctx->ins->retry_limit);
            s3_chunk_retry_exhausted_cleanup(ctx, chunk);
            continue;
        }

        if (now < (chunk->create_time + ctx->upload_timeout + ctx->retry_time)) {
            continue;
        }

        if (skip_held_tags == FLB_TRUE &&
            upload_queue_tag_is_held(ctx, (const char *) fsf->meta_buf,
                                     fsf->meta_size, now) == FLB_TRUE) {
            continue;
        }

        if (oldest_chunk == NULL ||
            chunk->create_time < oldest_chunk->create_time) {
            oldest_chunk = chunk;
            oldest_fsf = fsf;
        }
    }

    if (oldest_chunk == NULL) {
        return 0;
    }

    m_upload = get_upload(ctx, (const char *) oldest_fsf->meta_buf,
                          oldest_fsf->meta_size);
    s3_store_file_lock(oldest_chunk);
    ret = add_to_queue(ctx, oldest_chunk, m_upload,
                       (const char *) oldest_fsf->meta_buf,
                       oldest_fsf->meta_size);
    if (ret < 0) {
        s3_store_file_unlock(oldest_chunk);
        return -1;
    }

    return 1;
}

static int s3_uploader_part_pending(struct flb_s3 *ctx, const char *upload_id)
{
    struct mk_list *head;
    struct mk_list *file_head;
    struct flb_fstore_stream *stream;
    struct flb_fstore_file *file;
    struct s3_file *chunk;

    mk_list_foreach(head, &ctx->fs->streams) {
        stream = mk_list_entry(head, struct flb_fstore_stream, _head);
        if (stream == ctx->stream_upload || stream == ctx->stream_quarantine ||
            strcmp(stream->name, "sequence") == 0) {
            continue;
        }
        mk_list_foreach(file_head, &stream->files) {
            file = mk_list_entry(file_head, struct flb_fstore_file, _head);
            chunk = file->data;
            if (chunk != NULL && chunk->part_upload_id != NULL &&
                strcmp(chunk->part_upload_id, upload_id) == 0) {
                return FLB_TRUE;
            }
        }
    }
    return FLB_FALSE;
}

static void complete_pending_uploads(struct flb_s3 *ctx)
{
    struct multipart_upload *m_upload = NULL;
    struct mk_list *tmp;
    struct mk_list *head;
    int complete;
    int rejected;
    int abort_empty;
    int ret;
    uint64_t scan_id;
    uint64_t generation;
    const char *tag;
    size_t tag_len;
    struct s3_retry_state retry;
    struct s3_upload_claim claim;

    scan_id = ++ctx->upload_scan_id;

restart:
    if (!s3_uploader_admit(ctx, &generation)) {
        return;
    }
    /* Check all uploads and see if any need completion */
    mk_list_foreach_safe(head, tmp, &ctx->uploads) {
        m_upload = mk_list_entry(head, struct multipart_upload, _head);
        tag = m_upload->tag != NULL ? m_upload->tag : m_upload->s3_key;
        tag_len = strlen(tag);
        if (m_upload->completion_scan_id >= scan_id ||
            (m_upload->complete_retry_at > 0 &&
             m_upload->complete_retry_at > flb_output_throttle_now_ms()) ||
            s3_tag_busy(ctx, tag, tag_len)) {
            continue;
        }
        rejected = m_upload->upload_state == MULTIPART_UPLOAD_STATE_REJECTED;
        complete = rejected;

        if (!ctx->uploader_gate_initialized && m_upload->complete_errors > ctx->ins->retry_limit) {
            flb_plg_error(ctx->ins,
                          "Upload for %s has reached max completion errors, "
                          "plugin will give up", m_upload->s3_key);
            /* Keep the persisted upload available for restart recovery. */
            mk_list_del(&m_upload->_head);
            multipart_upload_destroy(m_upload);
            continue;
        }

        if (m_upload->upload_state == MULTIPART_UPLOAD_STATE_NOT_CREATED ||
            (ctx->uploader_gate_initialized && s3_uploader_part_pending(ctx, m_upload->upload_id))) {
            continue;
        }

        abort_empty = ctx->uploader_gate_initialized && m_upload->part_number <= 1;
        if (abort_empty && m_upload->restored) {
            complete = FLB_TRUE;
        }
        if (m_upload->upload_state == MULTIPART_UPLOAD_STATE_COMPLETE_IN_PROGRESS) {
            complete = FLB_TRUE;
        }
        if (time(NULL) >
            (m_upload->init_time + ctx->upload_timeout + ctx->retry_time)) {
            flb_plg_info(ctx->ins, "%s upload for %s because upload_timeout has passed",
                         rejected || abort_empty ? "Aborting" : "Completing", m_upload->s3_key);
            complete = FLB_TRUE;
        }
        if (complete == FLB_TRUE) {
            if (!rejected) {
                m_upload->upload_state = MULTIPART_UPLOAD_STATE_COMPLETE_IN_PROGRESS;
            }
            m_upload->completion_scan_id = scan_id;
            s3_claim_start(ctx, &claim, tag, tag_len);
            mk_list_del(&m_upload->_head);
            if (rejected || abort_empty) {
                ret = abort_multipart_upload(ctx, m_upload, NULL);
            }
            else {
                ret = complete_multipart_upload(ctx, m_upload, NULL);
            }
            s3_claim_end(&claim);
            if (ret == S3_UPLOAD_REJECTED) {
                s3_uploader_count_rejected(ctx, 1);
                if (ctx->retry_exhausted_action == S3_RETRY_EXHAUSTED_DELETE) {
                    m_upload->upload_state = MULTIPART_UPLOAD_STATE_REJECTED;
                    mk_list_add(&m_upload->_head, &ctx->uploads);
                    goto restart;
                }
            }
            if (ret == 0 || ret == S3_UPLOAD_GONE || ret == S3_UPLOAD_REJECTED) {
                if (rejected) {
                    s3_uploader_count_rejected(ctx, -1);
                }
                if (ctx->uploader_gate_initialized && ret != S3_UPLOAD_REJECTED) {
                    s3_uploader_state_delete(ctx, "complete", m_upload->upload_id);
                }
                multipart_upload_destroy(m_upload);
            }
            else {
                mk_list_add(&m_upload->_head, &ctx->uploads);
                if (ret == S3_UPLOAD_DEFERRED) {
                    return;
                }
                /* data was persisted, this can be retried */
                if (ctx->uploader_gate_initialized) {
                    retry.failures = m_upload->complete_errors;
                    retry.uri = rejected ? "rejected" : NULL;
                    s3_uploader_save_failure(ctx, "complete", m_upload->upload_id, &retry);
                    m_upload->complete_errors = retry.failures;
                    m_upload->complete_retry_at = retry.retry_at;
                }
                else {
                    m_upload->complete_errors += 1;
                }
                flb_plg_error(ctx->ins, "Could not complete upload %s, will retry..",
                              m_upload->s3_key);
            }
            goto restart;
        }
    }
}

static void complete_pending_uploads_once(struct flb_s3 *ctx, int *checked)
{
    if (*checked == FLB_TRUE) {
        return;
    }

    complete_pending_uploads(ctx);
    *checked = FLB_TRUE;
}

static void s3_upload(struct flb_config *config, void *data)
{
    struct flb_s3 *ctx = data;
    struct s3_file *chunk = NULL;
    struct multipart_upload *m_upload = NULL;
    struct flb_fstore_file *fsf;
    char *buffer = NULL;
    size_t buffer_size = 0;
    struct mk_list *tmp;
    struct mk_list *head;
    int ret;
    time_t now;
    uint64_t scan_id;

    (void) config;

    flb_plg_info(ctx->ins, "Running upload timer callback (cb_s3_upload)..");

    now = time(NULL);
    scan_id = ++ctx->upload_scan_id;

    if (ctx->has_old_buffers) {
        complete_pending_uploads(ctx);
        return;
    }

    if (ctx->preserve_data_ordering == FLB_TRUE) {
        ret = enqueue_oldest_timed_out_chunk(ctx, now, FLB_FALSE);
        if (ret < 0) {
            flb_plg_error(ctx->ins,
                          "Could not add timed out chunk to upload queue");
        }
        complete_pending_uploads(ctx);
        return;
    }

restart:
    /* Check all chunks and see if any have timed out */
    mk_list_foreach_safe(head, tmp, &ctx->stream_active->files) {
        fsf = mk_list_entry(head, struct flb_fstore_file, _head);
        chunk = fsf->data;

        if (now < (chunk->create_time + ctx->upload_timeout + ctx->retry_time)) {
            continue; /* Only send chunks which have timed out */
        }

        /* Locked chunks are being processed, skip */
        if (chunk->locked == FLB_TRUE || chunk->upload_scan_id >= scan_id ||
            s3_tag_busy(ctx, (const char *) fsf->meta_buf, fsf->meta_size)) {
            continue;
        }

        m_upload = get_upload(ctx, (const char *) fsf->meta_buf, fsf->meta_size);

        chunk->upload_scan_id = scan_id;
        ret = construct_request_buffer(ctx, NULL, chunk, &buffer, &buffer_size);
        if (ret < 0) {
            flb_plg_error(ctx->ins, "Could not construct request buffer for %s",
                          chunk->file_path);
            chunk->failures += 1;
        }
        else {
            /* FYI: if construct_request_buffer() succeeded, the s3_file is locked */
            ret = upload_data(ctx, chunk, m_upload, buffer, buffer_size,
                              (const char *) fsf->meta_buf, fsf->meta_size);
            flb_free(buffer);
        }

        if (ret != FLB_OK) {
            flb_plg_error(ctx->ins, "Could not send chunk with tag %s",
                          (char *) fsf->meta_buf);
            if (chunk->failures > ctx->ins->retry_limit) {
                flb_plg_warn(ctx->ins,
                             "Chunk for tag %s failed to send %d/%d times, will not retry",
                             (char *) fsf->meta_buf, chunk->failures,
                             ctx->ins->retry_limit);
                s3_chunk_retry_exhausted_cleanup(ctx, chunk);
                goto restart;
            }
        }
        goto restart;
    }

    complete_pending_uploads(ctx);

}

static void cb_s3_upload(struct flb_config *config, void *data)
{
    struct flb_s3 *ctx = data;

    pthread_mutex_lock(&ctx->files_mutex);
    s3_upload(config, data);
    pthread_mutex_unlock(&ctx->files_mutex);
}

static int s3_file_ready(struct flb_s3 *ctx, struct s3_file *chunk, uint64_t now, uint64_t scan_id)
{
    return !chunk->restore_retry_at && chunk->upload_scan_id < scan_id &&
           chunk->retry.retry_at <= flb_output_throttle_now_ms() &&
           (chunk->sealed || s3_store_file_size_get(chunk) >= ctx->upload_chunk_size ||
            now / 1000 >= (uint64_t) (chunk->create_time + ctx->upload_timeout));
}

#define S3_UPLOAD_BATCH_SIZE 32

static int s3_batch_blocked(struct flb_hash_table *tags, struct s3_file *global,
                            struct s3_file *chunk)
{
    struct s3_file *barrier;

    if (global && chunk->order >= global->order) {
        return FLB_TRUE;
    }
    if (tags && chunk->fsf->meta_buf && chunk->fsf->meta_size) {
        barrier = flb_hash_table_get_ptr(tags, chunk->fsf->meta_buf, chunk->fsf->meta_size);
        return barrier && chunk->order >= barrier->order;
    }
    return FLB_FALSE;
}

static void s3_batch_insert(struct s3_file **batch, size_t *count, struct s3_file *chunk)
{
    size_t i = *count;

    while (i > 0 && batch[i - 1]->order > chunk->order) {
        if (i < S3_UPLOAD_BATCH_SIZE) {
            batch[i] = batch[i - 1];
        }
        i--;
    }
    if (i < S3_UPLOAD_BATCH_SIZE) {
        batch[i] = chunk;
        if (*count < S3_UPLOAD_BATCH_SIZE) {
            (*count)++;
        }
    }
}

static size_t s3_uploader_batch(struct flb_s3 *ctx, uint64_t now, uint64_t scan_id,
                                struct s3_file **batch)
{
    struct mk_list *head;
    struct mk_list *item;
    struct flb_fstore_stream *stream;
    struct flb_fstore_file *file;
    struct flb_hash_table *tags = NULL;
    struct s3_file *chunk;
    struct s3_file *global = NULL;
    size_t count;
    size_t keep;
    size_t i;
    int pass;

    if (ctx->preserve_data_ordering && !ctx->key_fmt_has_seq_index) {
        tags = flb_hash_table_create(FLB_HASH_TABLE_EVICT_NONE, 256, 0);
        if (tags == NULL) {
            return 0;
        }
        flb_hash_table_set_case_sensitivity(tags, FLB_TRUE);
    }

    for (pass = 0; pass < 2; pass++) {
        count = 0;
        mk_list_foreach(head, &ctx->fs->streams) {
            stream = mk_list_entry(head, struct flb_fstore_stream, _head);
            if (stream == ctx->stream_upload || stream == ctx->stream_quarantine ||
                strcmp(stream->name, "sequence") == 0) {
                continue;
            }
            mk_list_foreach(item, &stream->files) {
                file = mk_list_entry(item, struct flb_fstore_file, _head);
                chunk = file->data;
                if (!chunk) {
                    continue;
                }
                if (chunk->restore_retry_at && pass == 0) {
                    s3_store_retry_restore(ctx, chunk);
                }
                if (s3_batch_blocked(tags, global, chunk)) {
                    continue;
                }
                if (s3_file_ready(ctx, chunk, now, scan_id)) {
                    s3_batch_insert(batch, &count, chunk);
                }
                else if (tags && file->meta_buf && file->meta_size) {
                    if (flb_hash_table_add(tags, file->meta_buf, file->meta_size, chunk, 0) < 0) {
                        flb_hash_table_destroy(tags);
                        return 0;
                    }
                }
                else if (tags || ctx->key_fmt_has_seq_index) {
                    global = chunk;
                }
            }
        }
        /* A barrier encountered late may precede candidates already selected.
         * Rescan only if it invalidated a full batch and hid other ready tags. */
        keep = 0;
        for (i = 0; i < count; i++) {
            if (!s3_batch_blocked(tags, global, batch[i])) {
                batch[keep++] = batch[i];
            }
        }
        if (keep || count < S3_UPLOAD_BATCH_SIZE) {
            break;
        }
    }
    if (tags) {
        flb_hash_table_destroy(tags);
    }
    return keep;
}

static void s3_uploader_run(struct flb_config *config, void *data)
{
    int ret;
    struct s3_file *batch[S3_UPLOAD_BATCH_SIZE];
    size_t count;
    size_t i;
    uint64_t generation;
    uint64_t scan_id;
    char *buffer;
    size_t size;
    struct s3_file *chunk;
    struct flb_fstore_file *file;
    struct multipart_upload *upload;
    struct mk_list *head;
    struct flb_s3 *ctx = data;

    pthread_mutex_lock(&ctx->files_mutex);
    if (!config->is_running || !s3_uploader_admit(ctx, &generation)) {
        pthread_mutex_unlock(&ctx->files_mutex);
        return;
    }
    scan_id = ++ctx->upload_scan_id;
    count = s3_uploader_batch(ctx, s3_uploader_wall_ms(), scan_id, batch);
    /* Only this uploader timer retires gated spool files. Flushes may append
     * while I/O is unlocked, so recheck readiness and admission each time. */
    for (i = 0; i < count; i++) {
        chunk = batch[i];
        if (!config->is_running || !s3_uploader_admit(ctx, &generation) ||
            !s3_file_ready(ctx, chunk, s3_uploader_wall_ms(), scan_id)) {
            break;
        }
        if (chunk->retry.failures == S3_CHUNK_RETIRING) {
            if (s3_store_file_delete(ctx, chunk) < 0) {
                break;
            }
            continue;
        }
        if (chunk->retry.failures > ctx->ins->retry_limit) {
            s3_chunk_retry_exhausted_cleanup(ctx, chunk);
            break;
        }
        if (s3_store_file_size_get(chunk) == 0) {
            if (s3_store_file_delete(ctx, chunk) < 0) {
                break;
            }
            continue;
        }

        if (chunk->fsf->meta_buf == NULL) {
            flb_plg_error(ctx->ins, "Missing S3 tag for buffered file %s", chunk->fsf->name);
            s3_chunk_retry_exhausted_cleanup(ctx, chunk);
            break;
        }

        chunk->sealed = FLB_TRUE;
        chunk->upload_scan_id = scan_id;
        file = chunk->fsf;
        upload = NULL;
        if (chunk->part_upload_id != NULL) {
            mk_list_foreach(head, &ctx->uploads) {
                upload = mk_list_entry(head, struct multipart_upload, _head);
                if (upload->upload_id != NULL &&
                    strcmp(upload->upload_id, chunk->part_upload_id) == 0) {
                    break;
                }
                upload = NULL;
            }
            if (upload == NULL || chunk->part_number <= 0 || chunk->part_number > 10000) {
                flb_plg_error(ctx->ins, "Missing multipart state for buffered file %s",
                              file->name);
                s3_chunk_retry_exhausted_cleanup(ctx, chunk);
                break;
            }
            if (upload->etags[chunk->part_number - 1] != NULL) {
                /* The ETag checkpoint survived a crash before local file deletion. */
                if (s3_store_file_delete(ctx, chunk) < 0) {
                    break;
                }
                continue;
            }
            if (upload->part_number != chunk->part_number) {
                flb_plg_error(ctx->ins, "Unexpected multipart part number for %s", file->name);
                s3_chunk_retry_exhausted_cleanup(ctx, chunk);
                break;
            }
        }
        else {
            upload = get_upload(ctx, file->meta_buf, file->meta_size);
        }
        ret = construct_request_buffer(ctx, NULL, chunk, &buffer, &size);
        if (ret == 0) {
            ret = upload_data(ctx, chunk, upload, buffer, size, file->meta_buf, file->meta_size);
            flb_free(buffer);
            if (ret == FLB_OK) {
                continue;
            }
            if (ret == S3_UPLOAD_DEFERRED || ret == S3_UPLOAD_GONE) {
                break;
            }
        }
        if (ctx->uploader_storage_failed) {
            break;
        }
        if (s3_uploader_save_failure(ctx, "chunk", file->name, &chunk->retry) == 0 &&
            chunk->retry.failures > ctx->ins->retry_limit) {
            s3_chunk_retry_exhausted_cleanup(ctx, chunk);
        }
        /* A failed older file can now be a barrier for the rest of the batch. */
        if (ctx->preserve_data_ordering || ctx->key_fmt_has_seq_index) {
            break;
        }
    }
    complete_pending_uploads(ctx);
    pthread_mutex_unlock(&ctx->files_mutex);
}

static int s3_uploader_timer_create(struct flb_s3 *ctx)
{
    int ret;

    if (ctx->timer_created) {
        return 0;
    }
    /* Each instance owns one uploader timer. A tick rechecks the monotonic gate. */
    ret = flb_sched_timer_cb_create(flb_sched_ctx_get(), FLB_SCHED_TIMER_CB_PERM,
                                     250, s3_uploader_run, ctx, NULL);
    if (ret == 0) {
        ctx->timer_created = FLB_TRUE;
    }
    return ret;
}

/* Initial size to render a log_key value as JSON, it grows when needed */
#define S3_LOG_KEY_JSON_SIZE 256

/*
 * Append the log_key value and a line break to the buffer, growing it when
 * needed. Strings are copied as they are because converting them to JSON
 * would double escape nested JSON; any other type is rendered as JSON.
 *
 * Returns 0 on success, -1 on a memory allocation failure and -2 if the value
 * could not be rendered (the buffer is left untouched).
 */
static int s3_log_key_value_append(flb_sds_t *buf, const msgpack_object *val,
                                   int escape_unicode)
{
    int ret;
    char *json;

    if (val->type == MSGPACK_OBJECT_BIN) {
        ret = flb_sds_cat_safe(buf, val->via.bin.ptr, val->via.bin.size);
    }
    else if (val->type == MSGPACK_OBJECT_STR) {
        ret = flb_sds_cat_safe(buf, val->via.str.ptr, val->via.str.size);
    }
    else {
        errno = 0;
        json = flb_msgpack_to_json_str(S3_LOG_KEY_JSON_SIZE, val, escape_unicode);
        if (json == NULL) {
            /* Only an invalid value can be skipped, the rest is out of memory */
            if (errno == EINVAL) {
                return -2;
            }
            return -1;
        }
        ret = flb_sds_cat_safe(buf, json, strlen(json));
        flb_free(json);
    }

    if (ret != 0) {
        return -1;
    }

    return flb_sds_cat_safe(buf, "\n", 1);
}

static flb_sds_t flb_pack_msgpack_extract_log_key(void *out_context, const char *data,
                                                  uint64_t bytes, struct flb_config *config)
{
    int i;
    int records = 0;
    int map_size;
    int check = FLB_FALSE;
    int found = FLB_FALSE;
    int log_key_missing = 0;
    int log_key_failed = 0;
    int ret;
    int alloc_error = 0;
    struct flb_s3 *ctx = out_context;
    char *key_str = NULL;
    size_t key_str_size = 0;
    flb_sds_t out_buf;
    msgpack_object map;
    msgpack_object key;
    msgpack_object val;
    struct flb_log_event_decoder log_decoder;
    struct flb_log_event log_event;

    /* Iterate the original buffer and perform adjustments */
    records = flb_mp_count_log_records(data, bytes);
    if (records <= 0) {
        return NULL;
    }

    /*
     * Allocate buffer to store log_key contents. The size is only a starting
     * point: values rendered as JSON can be larger than their MessagePack
     * form, so the buffer grows as values are appended.
     */
    out_buf = flb_sds_create_size(bytes + bytes / 4);
    if (out_buf == NULL) {
        flb_plg_error(ctx->ins, "Could not allocate enough "
                      "memory to read record");
        flb_errno();
        return NULL;
    }

    ret = flb_log_event_decoder_init(&log_decoder, (char *) data, bytes);

    if (ret != FLB_EVENT_DECODER_SUCCESS) {
        flb_plg_error(ctx->ins,
                      "Log event decoder initialization error : %d", ret);

        flb_sds_destroy(out_buf);

        return NULL;
    }


    while (!alloc_error &&
           (ret = flb_log_event_decoder_next(
                    &log_decoder,
                    &log_event)) == FLB_EVENT_DECODER_SUCCESS) {

        /* Get the record/map */
        map = *log_event.body;

        if (map.type != MSGPACK_OBJECT_MAP) {
            continue;
        }

        map_size = map.via.map.size;

        /* Reset variables for found log_key and correct type */
        found = FLB_FALSE;
        check = FLB_FALSE;

        /* Extract log_key from record and append to output buffer */
        for (i = 0; i < map_size; i++) {
            key = map.via.map.ptr[i].key;
            val = map.via.map.ptr[i].val;

            if (key.type == MSGPACK_OBJECT_BIN) {
                key_str  = (char *) key.via.bin.ptr;
                key_str_size = key.via.bin.size;
                check = FLB_TRUE;
            }
            if (key.type == MSGPACK_OBJECT_STR) {
                key_str  = (char *) key.via.str.ptr;
                key_str_size = key.via.str.size;
                check = FLB_TRUE;
            }

            if (check == FLB_TRUE) {
                if (strlen(ctx->log_key) == key_str_size && 
                    strncmp(ctx->log_key, key_str, key_str_size) == 0) {
                    found = FLB_TRUE;

                    ret = s3_log_key_value_append(&out_buf, &val,
                                                  config->json_escape_unicode);
                    if (ret == -2) {
                        log_key_failed++;
                    }
                    else if (ret != 0) {
                        alloc_error = 1;
                    }
                    /* Exit early once log_key has been found for current record */
                    break;
                }
            }
        }

        /* If log_key was not found in the current record, mark log key as missing */
        if (found == FLB_FALSE) {
            log_key_missing++;
        }
    }

    /* Throw error once per chunk if at least one log key was not found */
    if (log_key_missing > 0) {
        flb_plg_error(ctx->ins, "Could not find log_key '%s' in %d records",
                      ctx->log_key, log_key_missing);
    }

    if (log_key_failed > 0) {
        flb_plg_error(ctx->ins, "Could not convert log_key '%s' to JSON in %d records",
                      ctx->log_key, log_key_failed);
    }

    flb_log_event_decoder_destroy(&log_decoder);

    /* Do not deliver a partial payload if the buffer could not grow */
    if (alloc_error) {
        flb_plg_error(ctx->ins, "Error growing buffer to store log_key contents.");
        flb_sds_destroy(out_buf);
        return NULL;
    }

    /* If nothing was read, destroy buffer */
    if (flb_sds_len(out_buf) == 0) {
        flb_sds_destroy(out_buf);
        return NULL;
    }

    return out_buf;
}

static int flush_init(void *out_context)
{
    int ret;
    struct flb_s3 *ctx = out_context;
    struct flb_sched *sched;

    /* clean up any old buffers found on startup */
    if (ctx->has_old_buffers == FLB_TRUE && ctx->draining_backlog == FLB_FALSE) {
        flb_plg_info(ctx->ins,
                     "Sending locally buffered data from previous "
                     "executions to S3; buffer=%s",
                     ctx->fs->root_path);
        ctx->draining_backlog = FLB_TRUE;
        ret = put_all_chunks(ctx, FLB_TRUE);
        ctx->draining_backlog = FLB_FALSE;
        ctx->has_old_buffers = ret < 0;
        if (ret < 0) {
            ctx->has_old_buffers = FLB_TRUE;
            flb_plg_error(ctx->ins,
                          "Failed to send locally buffered data left over "
                          "from previous executions; will retry. Buffer=%s",
                          ctx->fs->root_path);
            return -1;
        }
    }

    /*
     * create a timer that will run periodically and check if uploads
     * are ready for completion
     * this is created once on the first flush
     */
    if (ctx->timer_created == FLB_FALSE) {
        flb_plg_debug(ctx->ins,
                      "Creating upload timer with frequency %ds",
                      ctx->timer_ms / 1000);

        sched = flb_sched_ctx_get();

        if (ctx->preserve_data_ordering) {
            ret = flb_sched_timer_cb_create(sched, FLB_SCHED_TIMER_CB_PERM,
                                            ctx->timer_ms, cb_s3_upload_queue, ctx, NULL);
        }
        else {
            ret = flb_sched_timer_cb_create(sched, FLB_SCHED_TIMER_CB_PERM,
                                            ctx->timer_ms, cb_s3_upload, ctx, NULL);
        }
        if (ret == -1) {
            flb_plg_error(ctx->ins, "Failed to create upload timer");
            return -1;
        }
        ctx->timer_created = FLB_TRUE;
    }

    return 0;
}

static int blob_chunk_register_parts(struct flb_s3 *ctx, uint64_t file_id, size_t total_size)
{
    int ret;
    int64_t parts = 0;
    int64_t id;
    size_t offset_start = 0;
    size_t offset_end = 0;

    /* generate file parts */
    while (offset_start < total_size) {
        offset_end = offset_start + ctx->part_size;

        /* do not exceed maximum size */
        if (offset_end > total_size) {
            offset_end = total_size;
        }

        /* insert part */
        ret = flb_blob_db_file_part_insert(&ctx->blob_db, file_id, parts, offset_start, offset_end, &id);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "cannot insert blob file part into database");
            return -1;
        }

        offset_start = offset_end;
        parts++;
    }

    return parts;
}

static int process_blob_chunk(struct flb_s3 *ctx, struct flb_event_chunk *event_chunk)
{
    int64_t ret;
    int64_t file_id;
    cfl_sds_t file_path = NULL;
    cfl_sds_t source = NULL;
    size_t file_size;
    msgpack_object map;

    struct flb_log_event_decoder log_decoder;
    struct flb_log_event         log_event;

    if (ctx->blob_db.db == NULL) {
        flb_plg_error(ctx->ins, "Cannot process blob because this operation requires a database.");

        return -1;
    }

    ret = flb_log_event_decoder_init(&log_decoder,
                                    (char *) event_chunk->data,
                                     event_chunk->size);

    if (ret != FLB_EVENT_DECODER_SUCCESS) {
        flb_plg_error(ctx->ins,
                    "Log event decoder initialization error : %i", (int) ret);
        return -1;

    }

    while (flb_log_event_decoder_next(&log_decoder, &log_event) == FLB_EVENT_DECODER_SUCCESS) {
        map = *log_event.body;
        ret = flb_input_blob_file_get_info(map, &source, &file_path, &file_size);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "cannot get file info from blob record, skipping");
            continue;
        }

        ret = flb_blob_db_file_insert(&ctx->blob_db,
                                      event_chunk->tag,
                                      source,
                                      ctx->endpoint,
                                      file_path,
                                      file_size);

        if (ret == -1) {
            flb_plg_error(ctx->ins, "cannot insert blob file into database: %s (size=%lu)",
                          file_path, file_size);

            cfl_sds_destroy(file_path);
            cfl_sds_destroy(source);

            continue;
        }

        /* generate the parts by using the newest id created (ret) */
        file_id = ret;
        ret = blob_chunk_register_parts(ctx, file_id, file_size);
        if (ret == -1) {
            flb_plg_error(ctx->ins, "cannot register blob file '%s 'parts into database",
                            file_path);

            cfl_sds_destroy(file_path);
            cfl_sds_destroy(source);

            return -1;
        }

        flb_plg_debug(ctx->ins, "blob file '%s' (id=%zu) registered with %zu parts",
                      file_path, file_id, ret);


        cfl_sds_destroy(file_path);
        cfl_sds_destroy(source);
    }

    flb_log_event_decoder_destroy(&log_decoder);

    return 0;
}

static void cb_s3_blob_file_upload(struct flb_config *config, void *out_context)
{
    uint64_t generation;
    struct flb_s3 *ctx = out_context;
    struct worker_info *info = FLB_TLS_GET(s3_worker_info);

    /* Blob database selection and completion span several separate operations. */
    pthread_mutex_lock(&ctx->files_mutex);
    if (ctx->blob_upload_in_progress || !s3_uploader_admit(ctx, &generation)) {
        pthread_mutex_unlock(&ctx->files_mutex);
        flb_sched_timer_cb_coro_return();
        return;
    }
    ctx->blob_upload_in_progress = FLB_TRUE;
    pthread_mutex_unlock(&ctx->files_mutex);

    cb_s3_upload_blob(config, out_context);

    /* Release ownership on every return path, including failed blob requests. */
    info->active_upload = FLB_FALSE;
    pthread_mutex_lock(&ctx->files_mutex);
    ctx->blob_upload_in_progress = FLB_FALSE;
    pthread_mutex_unlock(&ctx->files_mutex);

    flb_sched_timer_cb_coro_return();
}

static int s3_timer_create(struct flb_s3 *ctx)
{
    int ret;
    int64_t ms;
    struct flb_sched *sched;

    sched = flb_sched_ctx_get();

    /* convert from seconds to milliseconds (scheduler needs ms) */
    ms = ctx->upload_parts_timeout * 1000;

    ret = flb_sched_timer_coro_cb_create(sched, FLB_SCHED_TIMER_CB_PERM, ms,
                                         cb_s3_blob_file_upload, ctx, NULL);
    if (ret == -1) {
        flb_plg_error(ctx->ins, "failed to create upload timer");
        return -1;
    }

    return 0;
}

static flb_sds_t s3_format_event_chunk(struct flb_s3 *ctx,
                                       struct flb_event_chunk *event_chunk,
                                       struct flb_config *config)
{
    int result;
    flb_sds_t payload;
    static const char *default_logs_body_keys[] = {"log", "message"};
    struct flb_opentelemetry_otlp_logs_options options;

    if (ctx->out_format == FLB_PACK_JSON_FORMAT_OTLP) {
        if (event_chunk->type == FLB_EVENT_TYPE_LOGS) {
            memset(&options, 0, sizeof(options));
            options.logs_require_otel_metadata = FLB_FALSE;
            options.logs_body_keys = default_logs_body_keys;
            options.logs_body_key_count = 2;
            options.logs_body_key_attributes = FLB_FALSE;

            payload = flb_opentelemetry_logs_to_otlp_json(event_chunk->data,
                                                          event_chunk->size,
                                                          &options,
                                                          &result);
        }
        else {
            return NULL;
        }

        if (payload == NULL) {
            flb_plg_error(ctx->ins,
                          "could not convert event chunk to OTLP JSON: %d",
                          result);
            return NULL;
        }

        return payload;
    }

    if (ctx->log_key) {
        return flb_pack_msgpack_extract_log_key(ctx,
                                                event_chunk->data,
                                                event_chunk->size,
                                                config);
    }

    return flb_pack_msgpack_to_json_format(event_chunk->data,
                                           event_chunk->size,
                                           FLB_PACK_JSON_FORMAT_LINES,
                                           ctx->json_date_format,
                                           ctx->date_key,
                                           config->json_escape_unicode);
}

int s3_uploader_should_seal(struct flb_s3 *ctx, uint64_t size, size_t append_size)
{
    uint64_t limit = ctx->upload_chunk_size;

    if (!ctx->use_put_object) {
        limit = ctx->compression == FLB_AWS_COMPRESS_NONE ?
                MAX_CHUNKED_UPLOAD_SIZE : MAX_CHUNKED_UPLOAD_COMPRESS_SIZE;
    }
    /* Chunk I/O encodes the uncompressed spool content length in four bytes. */
    if (limit > UINT32_MAX) {
        limit = UINT32_MAX;
    }
    return size >= ctx->upload_chunk_size || append_size > limit || size > limit - append_size;
}

static int s3_flush_logs(struct flb_event_chunk *event_chunk,
                         struct flb_s3 *ctx, flb_sds_t chunk)
{
    int ret;
    size_t chunk_size;
    int upload_timeout_check = FLB_FALSE;
    int total_file_size_check = FLB_FALSE;
    struct s3_file *upload_file = NULL;
    struct multipart_upload *m_upload_file = NULL;
    time_t file_first_log_time = 0;
    struct flb_log_event_decoder log_decoder;
    struct flb_log_event log_event;

    /* Cleanup old buffers and initialize upload timer. */
    if (!ctx->uploader_gate_initialized) {
        ret = flush_init(ctx);
        if (ret < 0) {
            flb_sds_destroy(chunk);
            return FLB_RETRY;
        }
    }

    chunk_size = flb_sds_len(chunk);

    /* Get a file candidate matching the given 'tag' */
    upload_file = s3_store_file_get(ctx,
                                    event_chunk->tag,
                                    flb_sds_len(event_chunk->tag));

    if (upload_file == NULL) {
        ret = flb_log_event_decoder_init(&log_decoder,
                                         (char *) event_chunk->data,
                                         event_chunk->size);

        if (ret != FLB_EVENT_DECODER_SUCCESS) {
            flb_plg_error(ctx->ins,
                          "Log event decoder initialization error : %d", ret);

            flb_sds_destroy(chunk);

            return FLB_ERROR;
        }

        while ((ret = flb_log_event_decoder_next(
                        &log_decoder,
                        &log_event)) == FLB_EVENT_DECODER_SUCCESS) {
            if (log_event.timestamp.tm.tv_sec != 0) {
                file_first_log_time = log_event.timestamp.tm.tv_sec;
                break;
            }
        }

        flb_log_event_decoder_destroy(&log_decoder);
    }
    else {
        /* Get file_first_log_time from upload_file */
        file_first_log_time = upload_file->first_log_time;
    }

    if (file_first_log_time == 0) {
        file_first_log_time = time(NULL);
    }

    if (ctx->uploader_gate_initialized) {
        if (ctx->uploader_storage_failed || ctx->unknown_spool_sizes > 0) {
            flb_sds_destroy(chunk);
            return FLB_THROTTLE;
        }
        /* A multipart file may cross its target on the flush that fills it. */
        if (upload_file != NULL &&
            s3_uploader_should_seal(ctx, s3_store_file_size_get(upload_file), chunk_size)) {
            upload_file->sealed = FLB_TRUE;
            upload_file = NULL;
        }
        ret = buffer_chunk(ctx, upload_file, chunk, chunk_size,
                           event_chunk->tag, flb_sds_len(event_chunk->tag), file_first_log_time);
        if (ret == S3_STORE_BUFFER_FULL || ctx->uploader_storage_failed) {
            return FLB_THROTTLE;
        }
        return ret < 0 ? FLB_RETRY : FLB_OK;
    }

    if (ctx->has_old_buffers ||
        s3_tag_busy(ctx, event_chunk->tag, flb_sds_len(event_chunk->tag))) {
        ret = buffer_chunk(ctx, upload_file, chunk, chunk_size,
                           event_chunk->tag, flb_sds_len(event_chunk->tag), file_first_log_time);
        return ret < 0 ? FLB_RETRY : FLB_OK;
    }

    /* Discard upload_file if it has failed to upload retry_limit times */
    if (upload_file != NULL && upload_file->failures > ctx->ins->retry_limit) {
        flb_plg_warn(ctx->ins, "File with tag %s failed to send %d/%d times, will not retry",
                     event_chunk->tag, upload_file->failures, ctx->ins->retry_limit);
        s3_chunk_retry_exhausted_cleanup(ctx, upload_file);
        upload_file = NULL;
    }

    /* If upload_timeout has elapsed, upload file */
    if (upload_file != NULL && time(NULL) >
        (upload_file->create_time + ctx->upload_timeout)) {
        upload_timeout_check = FLB_TRUE;
        flb_plg_info(ctx->ins, "upload_timeout reached for %s",
                     event_chunk->tag);
    }

    m_upload_file = get_upload(ctx,
                               event_chunk->tag, flb_sds_len(event_chunk->tag));

    if (m_upload_file != NULL && time(NULL) >
        (m_upload_file->init_time + ctx->upload_timeout)) {
        upload_timeout_check = FLB_TRUE;
        flb_plg_info(ctx->ins, "upload_timeout reached for %s", event_chunk->tag);
    }

    /* If total_file_size has been reached, upload file */
    if ((upload_file &&
         s3_store_file_size_get(upload_file) + chunk_size > ctx->upload_chunk_size) ||
        (m_upload_file && m_upload_file->bytes + chunk_size > ctx->file_size)) {
        total_file_size_check = FLB_TRUE;
    }

    /* File is ready for upload, upload_file != NULL prevents from segfaulting. */
    if ((upload_file != NULL) && (upload_timeout_check == FLB_TRUE || total_file_size_check == FLB_TRUE)) {
        if (ctx->preserve_data_ordering == FLB_TRUE) {
            /* Buffer last chunk in file and lock file to prevent further changes */
            ret = buffer_chunk(ctx, upload_file, chunk, chunk_size,
                               event_chunk->tag, flb_sds_len(event_chunk->tag),
                               file_first_log_time);

            if (ret < 0) {
                return FLB_RETRY;
            }
            s3_store_file_lock(upload_file);

            /* Add chunk file to upload queue */
            ret = add_to_queue(ctx, upload_file, m_upload_file,
                               event_chunk->tag, flb_sds_len(event_chunk->tag));
            if (ret < 0) {
                return FLB_ERROR;
            }

            /* Go through upload queue and return error if something went wrong */
            s3_upload_queue(ctx->ins->config, ctx);
            if (ctx->upload_queue_success == FLB_FALSE) {
                ctx->upload_queue_success = FLB_TRUE;
                return FLB_ERROR;
            }
            return FLB_OK;
        }
        else {
            /* Send upload directly without upload queue */
            ret = send_upload_request(ctx, chunk, upload_file, m_upload_file,
                                      event_chunk->tag,
                                      flb_sds_len(event_chunk->tag));
            if (ret < 0) {
                return FLB_ERROR;
            }
            return ret;
        }
    }

    /* Buffer current chunk in filesystem and wait for next chunk from engine */
    ret = buffer_chunk(ctx, upload_file, chunk, chunk_size,
                       event_chunk->tag, flb_sds_len(event_chunk->tag),
                       file_first_log_time);

    if (ret < 0) {
        return FLB_RETRY;
    }
    return FLB_OK;
}

static void cb_s3_flush(struct flb_event_chunk *event_chunk,
                        struct flb_output_flush *out_flush,
                        struct flb_input_instance *i_ins,
                        void *out_context,
                        struct flb_config *config)
{
    int ret;
    flb_sds_t chunk;
    struct flb_s3 *ctx = out_context;

    if (event_chunk->type == FLB_EVENT_TYPE_BLOBS) {
        ret = process_blob_chunk(ctx, event_chunk);
        if (ret == -1) {
            FLB_OUTPUT_RETURN(FLB_RETRY);
        }
        FLB_OUTPUT_RETURN(FLB_OK);
    }

    chunk = s3_format_event_chunk(ctx, event_chunk, config);
    if (chunk == NULL) {
        flb_plg_error(ctx->ins, "Could not marshal msgpack to output string");
        FLB_OUTPUT_RETURN(FLB_ERROR);
    }

    /*
     * Protect store and queue changes. Upload claims let the request paths
     * release this mutex without exposing their objects to another worker.
     */
    pthread_mutex_lock(&ctx->files_mutex);
    ret = s3_flush_logs(event_chunk, ctx, chunk);
    pthread_mutex_unlock(&ctx->files_mutex);

    FLB_OUTPUT_RETURN(ret);
}

static int cb_s3_exit(void *data, struct flb_config *config)
{
    int ret;
    struct flb_s3 *ctx = data;
    struct multipart_upload *m_upload = NULL;
    struct mk_list *tmp;
    struct mk_list *head;

    if (!ctx) {
        return 0;
    }

    pthread_mutex_lock(&ctx->files_mutex);
    s3_upload_queue_release(ctx);

    if (ctx->uploader_gate_initialized) {
        /* The uploader resumes acknowledged files from store_dir on startup. */
        if (s3_store_has_data(ctx) || s3_store_has_uploads(ctx)) {
            flb_plg_info(ctx->ins, "Leaving buffered uploads in %s for restart", ctx->buffer_dir);
        }
        flb_output_throttle_stop(&ctx->uploader_gate);
    }
    else if (s3_store_has_data(ctx) == FLB_TRUE) {
        flb_plg_info(ctx->ins, "Sending all locally buffered data to S3");
        ret = put_all_chunks(ctx, FLB_FALSE);
        if (ret < 0) {
            flb_plg_error(ctx->ins, "Could not send all chunks on exit");
        }
    }

    if (!ctx->uploader_gate_initialized && s3_store_has_uploads(ctx) == FLB_TRUE) {
        mk_list_foreach_safe(head, tmp, &ctx->uploads) {
            m_upload = mk_list_entry(head, struct multipart_upload, _head);

            if (m_upload->upload_state == MULTIPART_UPLOAD_STATE_NOT_CREATED) {
                continue;
            }

            if (m_upload->bytes > 0) {
                m_upload->upload_state = MULTIPART_UPLOAD_STATE_COMPLETE_IN_PROGRESS;
                mk_list_del(&m_upload->_head);
                ret = complete_multipart_upload(ctx, m_upload, NULL);
                if (ret == 0) {
                    multipart_upload_destroy(m_upload);
                }
                else {
                    mk_list_add(&m_upload->_head, &ctx->uploads);
                    flb_plg_error(ctx->ins, "Could not complete upload %s",
                                  m_upload->s3_key);
                }
            }
        }
    }

    if (ctx->blob_database_file != NULL &&
        ctx->blob_db.db != NULL) {

        if (ctx->blob_refund_pending && s3_blob_refund(ctx) < 0 && config->exit_status_code == 0) {
            config->exit_status_code = EXIT_FAILURE;
        }
        flb_blob_db_close(&ctx->blob_db);
    }

    if (ctx->uploader_storage_failed && ctx->uploader_db != NULL &&
        s3_uploader_storage_recover(ctx) < 0) {
        flb_plg_error(ctx->ins, "Shutdown failed to persist pending S3 uploader state");
        if (config->exit_status_code == 0) {
            config->exit_status_code = EXIT_FAILURE;
        }
    }
    s3_store_exit(ctx);
    pthread_mutex_unlock(&ctx->files_mutex);
    s3_context_destroy(ctx);

    return 0;
}

/* Configuration properties map */
static struct flb_config_map config_map[] = {
    {
     FLB_CONFIG_MAP_BOOL, "follow_symlinks", "true",
     0, FLB_TRUE, offsetof(struct flb_s3, follow_symlinks),
     "Follow symbolic links when accessing files. Set false to reject symbolic links "
     "and Windows reparse points in file paths."
    },
    {
     FLB_CONFIG_MAP_STR, "format", "json_lines",
     0, FLB_FALSE, 0,
     "Set output format. Supported values: json_lines, otlp_json, parquet. "
     "When format is parquet, the 'compression' option controls the page-level "
     "codec inside the Parquet file (snappy, zstd, gzip). Default: uncompressed."
    },
    {
     FLB_CONFIG_MAP_STR, "json_date_format", NULL,
     0, FLB_FALSE, 0,
    FBL_PACK_JSON_DATE_FORMAT_DESCRIPTION
    },
    {
     FLB_CONFIG_MAP_STR, "json_date_key", "date",
     0, FLB_TRUE, offsetof(struct flb_s3, json_date_key),
    "Specifies the name of the date field in output."
    },
    {
     FLB_CONFIG_MAP_SIZE, "total_file_size", "100000000",
     0, FLB_TRUE, offsetof(struct flb_s3, file_size),
     "Specifies the size of files in S3. Maximum size is 50GB, minimum is 1MB"
    },
    {
     FLB_CONFIG_MAP_SIZE, "upload_chunk_size", "5242880",
     0, FLB_TRUE, offsetof(struct flb_s3, upload_chunk_size),
     "This plugin uses the S3 Multipart Upload API to stream data to S3, "
     "ensuring your data gets-off-the-box as quickly as possible. "
     "This parameter configures the size of each “part” in the upload. "
     "The total_file_size option configures the size of the file you will see "
     "in S3; this option determines the size of chunks uploaded until that "
     "size is reached. These chunks are temporarily stored in chunk_buffer_path "
     "until their size reaches upload_chunk_size, which point the chunk is "
     "uploaded to S3. Default: 5M, Max: 50M, Min: 5M."
    },

    {
     FLB_CONFIG_MAP_TIME, "upload_timeout", "10m",
     0, FLB_TRUE, offsetof(struct flb_s3, upload_timeout),
     "Optionally specify a timeout for uploads. "
     "Whenever this amount of time has elapsed, Fluent Bit will complete an "
     "upload and create a new file in S3. For example, set this value to 60m "
     "and you will get a new file in S3 every hour. Default is 10m."
    },
    {
     FLB_CONFIG_MAP_STR, "bucket", NULL,
     0, FLB_TRUE, offsetof(struct flb_s3, bucket),
    "S3 bucket name."
    },
    {
     FLB_CONFIG_MAP_STR, "region", "us-east-1",
     0, FLB_TRUE, offsetof(struct flb_s3, region),
    "AWS region."
    },
    {
     FLB_CONFIG_MAP_STR, "role_arn", NULL,
     0, FLB_FALSE, 0,
     "ARN of an IAM role to assume (ex. for cross account access)."
    },
    {
     FLB_CONFIG_MAP_STR, "endpoint", NULL,
     FLB_CONFIG_MAP_SENSITIVE, FLB_TRUE, offsetof(struct flb_s3, endpoint),
    "Custom endpoint for the S3 API."
    },
    {
     FLB_CONFIG_MAP_STR, "sts_endpoint", NULL,
     0, FLB_TRUE, offsetof(struct flb_s3, sts_endpoint),
    "Custom endpoint for the STS API."
    },
    {
     FLB_CONFIG_MAP_STR, "canned_acl", NULL,
     0, FLB_FALSE, 0,
    "Predefined Canned ACL policy for S3 objects."
    },
    {
     FLB_CONFIG_MAP_STR, "compression", NULL,
     0, FLB_FALSE, 0,
    "Compression type for S3 objects. Supported values: 'gzip', 'zstd', 'snappy', "
    "'arrow'. When format is 'parquet', this sets the page-level codec inside the "
    "Parquet file. 'compression=parquet' is deprecated; use 'format parquet' instead. "
    "Defaults to no compression."
    },
    {
     FLB_CONFIG_MAP_STR, "content_type", NULL,
     0, FLB_FALSE, 0,
    "A standard MIME type for the S3 object; this will be set "
    "as the Content-Type HTTP header."
    },

    {
     FLB_CONFIG_MAP_STR, "store_dir", "/tmp/fluent-bit/s3",
     0, FLB_TRUE, offsetof(struct flb_s3, store_dir),
     "Directory to locally buffer data before sending. When throttle is enabled, "
     "shutdown leaves pending uploads here for restart. Use persistent storage "
     "and configure store_dir_limit_size to bound buffered data. After journal corruption, "
     "buffered logs replay with fresh keys under s3_key_format and may duplicate earlier uploads."
    },

    {
     FLB_CONFIG_MAP_SIZE, "store_dir_limit_size", (char *) NULL,
     0, FLB_TRUE, offsetof(struct flb_s3, store_dir_limit_size),
     "S3 plugin has its own buffering system with files in the `store_dir`. "
     "Use the `store_dir_limit_size` to limit the amount of data S3 buffers in "
     "the `store_dir` to limit disk usage. With throttling enabled, temporary "
     "capacity pressure defers incoming chunks. Default is 0 which means unlimited."
    },
    {
     FLB_CONFIG_MAP_SIZE, "quarantine_dir_limit_size", "0",
     0, FLB_TRUE, offsetof(struct flb_s3, quarantine_dir_limit_size),
     "Limit size for retry-exhausted quarantined chunks. Applies when "
     "retry_exhausted_action is set to 'quarantine'. If limit is reached, "
     "retry-exhausted chunks are deleted. Default is 0 (unlimited)."
    },

    {
     FLB_CONFIG_MAP_STR, "s3_key_format", "/fluent-bit-logs/$TAG/%Y/%m/%d/%H/%M/%S",
     0, FLB_TRUE, offsetof(struct flb_s3, s3_key_format),
    "Format string for keys in S3. This option supports strftime time formatters "
    "and a syntax for selecting parts of the Fluent log tag using a syntax inspired "
    "by the rewrite_tag filter. Add $TAG in the format string to insert the full "
    "log tag; add $TAG[0] to insert the first part of the tag in the s3 key. "
    "The tag is split into “parts” using the characters specified with the "
    "s3_key_format_tag_delimiters option. Add $INDEX to enable sequential indexing "
    "for file names. Adding $INDEX will prevent random string being added to end of key"
    "when $UUID is not provided. See the in depth examples and tutorial in the "
    "documentation."
    },

    {
     FLB_CONFIG_MAP_STR, "s3_key_format_tag_delimiters", ".",
     0, FLB_TRUE, offsetof(struct flb_s3, tag_delimiters),
    "A series of characters which will be used to split the tag into “parts” for "
    "use with the s3_key_format option. See the in depth examples and tutorial in "
    "the documentation."
    },

    {
     FLB_CONFIG_MAP_BOOL, "index_per_tag", "false",
     0, FLB_TRUE, offsetof(struct flb_s3, index_per_tag),
     "Maintain an independent $INDEX counter for each complete tag. "
     "Changing modes with retained counter metadata reconciles the next index. "
     "If the metadata is lost, use a new object key prefix to avoid reusing keys."
    },

    {
     FLB_CONFIG_MAP_BOOL, "auto_retry_requests", "true",
     0, FLB_TRUE, offsetof(struct flb_s3, retry_requests),
     "Immediately retry failed requests to AWS services once. This option "
     "does not affect the normal Fluent Bit retry mechanism with backoff. "
     "Instead, it enables an immediate retry with no delay for networking "
     "errors, which may help improve throughput when there are transient/random "
     "networking issues. Enabling throttle disables immediate client retries; the S3 "
     "uploader schedules retries through its admission gate."
    },

    {
     FLB_CONFIG_MAP_BOOL, "use_put_object", "false",
     0, FLB_TRUE, offsetof(struct flb_s3, use_put_object),
     "Use the S3 PutObject API, instead of the multipart upload API"
    },

    {
     FLB_CONFIG_MAP_BOOL, "send_content_md5", "false",
     0, FLB_TRUE, offsetof(struct flb_s3, send_content_md5),
     "Send the Content-MD5 header with object uploads, as is required when Object Lock is enabled"
    },

    {
     FLB_CONFIG_MAP_BOOL, "preserve_data_ordering", "true",
     0, FLB_TRUE, offsetof(struct flb_s3, preserve_data_ordering),
     "Normally, when an upload request fails, there is a high chance for the last "
     "received chunk to be swapped with a later chunk, resulting in data shuffling. "
     "This feature prevents this shuffling by using a queue logic for uploads."
    },
    {
     FLB_CONFIG_MAP_STR, "retry_exhausted_action", "quarantine",
     0, FLB_TRUE, offsetof(struct flb_s3, retry_exhausted_action_str),
     "Action for chunks that exceeded retry_limit. Supported values are "
     "'delete' (remove permanently) and 'quarantine' (move to quarantine and "
     "remove from active buffer accounting). With throttle enabled, delete aborts rejected "
     "multipart uploads. Quarantine retains their manifests and billable remote parts."
    },

    {
     FLB_CONFIG_MAP_STR, "log_key", NULL,
     0, FLB_TRUE, offsetof(struct flb_s3, log_key),
     "By default, the whole log record will be sent to S3. "
     "If you specify a key name with this option, then only the value of "
     "that key will be sent to S3."
    },

    {
     FLB_CONFIG_MAP_STR, "external_id", NULL,
     0, FLB_TRUE, offsetof(struct flb_s3, external_id),
     "Specify an external ID for the STS API, can be used with the role_arn parameter if your role "
     "requires an external ID."
    },

    {
     FLB_CONFIG_MAP_BOOL, "static_file_path", "false",
     0, FLB_TRUE, offsetof(struct flb_s3, static_file_path),
     "Disables behavior where UUID string is automatically appended to end of S3 key name when "
     "$UUID is not provided in s3_key_format. $UUID, time formatters, $TAG, and other dynamic "
     "key formatters all work as expected while this feature is set to true."
    },

    {
     FLB_CONFIG_MAP_STR, "storage_class", NULL,
     0, FLB_FALSE, 0,
     "Specify the storage class for S3 objects. If this option is not specified, objects "
     "will be stored with the default 'STANDARD' storage class."
    },

    {
     FLB_CONFIG_MAP_STR, "profile", NULL,
     0, FLB_TRUE, offsetof(struct flb_s3, profile),
     "AWS Profile name. AWS Profiles can be configured with AWS CLI and are usually stored in "
     "$HOME/.aws/ directory."
    },

    {
     FLB_CONFIG_MAP_STR, "blob_database_file", NULL,
     0, FLB_TRUE, offsetof(struct flb_s3, blob_database_file),
     "Absolute path to a database file to be used to store blob files contexts"
    },

    {
     FLB_CONFIG_MAP_SIZE, "part_size", "25M",
     0, FLB_TRUE, offsetof(struct flb_s3, part_size),
     "Size of each part when uploading blob files"
    },

    {
     FLB_CONFIG_MAP_INT, "file_delivery_attempt_limit", "1",
     0, FLB_TRUE, offsetof(struct flb_s3, file_delivery_attempt_limit),
     "File delivery attempt limit"
    },

    {
     FLB_CONFIG_MAP_INT, "part_delivery_attempt_limit", "1",
     0, FLB_TRUE, offsetof(struct flb_s3, part_delivery_attempt_limit),
     "File part delivery attempt limit"
    },

    {
     FLB_CONFIG_MAP_TIME, "upload_parts_timeout", "10M",
     0, FLB_TRUE, offsetof(struct flb_s3, upload_parts_timeout),
     "Timeout to upload parts of a blob file"
    },

    {
     FLB_CONFIG_MAP_TIME, "upload_part_freshness_limit", "6D",
     0, FLB_TRUE, offsetof(struct flb_s3, upload_parts_freshness_threshold),
     "Maximum lifespan of an uncommitted file part"
    },

    {
     FLB_CONFIG_MAP_STR, "authorization_endpoint_url", NULL,
     0, FLB_TRUE, offsetof(struct flb_s3, authorization_endpoint_url),
     "Authorization endpoint URL. With tls.verify enabled, tls.ca_file must "
     "trust both the S3 and authorization endpoints when tls.ca_path is unset. "
     "If tls.ca_path is set, it takes precedence over tls.ca_file."
    },

    {
     FLB_CONFIG_MAP_STR, "authorization_endpoint_username", NULL,
     FLB_CONFIG_MAP_SENSITIVE, FLB_TRUE, offsetof(struct flb_s3, authorization_endpoint_username),
     "Authorization endpoint basic authentication username"
    },

    {
     FLB_CONFIG_MAP_STR, "authorization_endpoint_password", NULL,
     FLB_CONFIG_MAP_SENSITIVE, FLB_TRUE, offsetof(struct flb_s3, authorization_endpoint_password),
     "Authorization endpoint basic authentication password"
    },

    {
     FLB_CONFIG_MAP_STR, "authorization_endpoint_bearer_token", NULL,
     FLB_CONFIG_MAP_SENSITIVE, FLB_TRUE, offsetof(struct flb_s3, authorization_endpoint_bearer_token),
     "Authorization endpoint bearer token"
    },

    /* EOF */
    {0}
};

/* Plugin registration */
struct flb_output_plugin out_s3_plugin = {
    .name           = "s3",
    .description    = "Send to S3",
    .cb_init        = cb_s3_init,
    .cb_flush       = cb_s3_flush,
    .cb_exit        = cb_s3_exit,
    .cb_worker_init = cb_s3_worker_init,
    .cb_worker_exit = cb_s3_worker_exit,
    .workers        = 1,
    .event_type     = FLB_OUTPUT_LOGS | FLB_OUTPUT_BLOBS,
    .flags          = FLB_OUTPUT_NET | FLB_IO_TLS,
    .config_map     = config_map
};
