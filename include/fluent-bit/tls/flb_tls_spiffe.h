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

#ifndef FLB_TLS_SPIFFE_H
#define FLB_TLS_SPIFFE_H

#include <fluent-bit/flb_info.h>

#ifdef FLB_HAVE_TLS

#include <stddef.h>
#include <monkey/mk_core.h>

/*
 * SPIFFE Filesystem Delivery: a credential folder holds one credential bundle
 * (private key followed by the certificate chain) and one trust bundle per
 * trust domain.
 */
#define FLB_TLS_SPIFFE_CREDENTIAL_FILE  "credential-bundle.private-key.x509.pem"
#define FLB_TLS_SPIFFE_BUNDLE_SUFFIX    ".spiffe-trust-bundle.x509.pem"
#define FLB_TLS_SPIFFE_SCHEME           "spiffe://"

/* Limits taken from the SPIFFE ID specification */
#define FLB_TLS_SPIFFE_ID_MAX_LENGTH            2048
#define FLB_TLS_SPIFFE_TRUST_DOMAIN_MAX_LENGTH  255

/* Upper bound for a single file in the folder */
#define FLB_TLS_SPIFFE_FILE_MAX_SIZE    (4 * 1024 * 1024)

/* Seconds between two checks of the folder content */
#define FLB_TLS_SPIFFE_REFRESH_INTERVAL 5

struct flb_tls_spiffe_bundle {
    char *trust_domain;
    char *data;                  /* raw file content, may be empty */
    size_t size;
    struct mk_list _head;
};

/* Raw content of a credential folder, as read in one pass */
struct flb_tls_spiffe_snapshot {
    char *credential;            /* raw credential bundle, may be empty */
    size_t credential_size;
    struct mk_list bundles;      /* flb_tls_spiffe_bundle, sorted by name */
};

struct flb_tls_spiffe_snapshot *flb_tls_spiffe_snapshot_load(const char *path);
void flb_tls_spiffe_snapshot_destroy(struct flb_tls_spiffe_snapshot *snapshot);
int flb_tls_spiffe_snapshot_equal(struct flb_tls_spiffe_snapshot *a,
                                  struct flb_tls_spiffe_snapshot *b);

/*
 * Validate a SPIFFE ID. On success returns 0 and, when requested, sets the
 * trust domain location inside 'id'.
 */
int flb_tls_spiffe_id_parse(const char *id, size_t len,
                            const char **trust_domain,
                            size_t *trust_domain_len);

/*
 * Split a comma separated list of SPIFFE IDs. Returns a list of
 * 'struct flb_split_entry' (release it with flb_utils_split_free()) or NULL
 * if the list is empty or any entry is not a valid SPIFFE ID.
 */
struct mk_list *flb_tls_spiffe_ids_parse(const char *ids);

/* Exact match of an ID against a list returned by flb_tls_spiffe_ids_parse() */
int flb_tls_spiffe_ids_match(struct mk_list *ids, const char *id, size_t len);

/*
 * Match an ID against a list of prefixes (also SPIFFE IDs, as returned by
 * flb_tls_spiffe_ids_parse()). An ID matches a prefix when it is the prefix
 * followed by one or more path segments: 'spiffe://td/a' matches
 * 'spiffe://td/a/b' but neither 'spiffe://td/a' nor 'spiffe://td/ab'.
 */
int flb_tls_spiffe_id_prefixes_match(struct mk_list *prefixes,
                                     const char *id, size_t len);

#endif
#endif
