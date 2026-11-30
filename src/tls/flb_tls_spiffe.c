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

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_log.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_str.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/tls/flb_tls_spiffe.h>

#include <stdio.h>
#include <string.h>
#include <ctype.h>

#ifdef FLB_SYSTEM_WINDOWS
#include <windows.h>
#else
#include <dirent.h>
#endif

#define SPIFFE_READ_CHUNK 4096

/*
 * Read a whole file in a single open/read/close cycle. The specification asks
 * for this so a rotation can never be observed half way: do not replace it by
 * anything that opens the file more than once.
 */
static int spiffe_file_read(const char *path, char **out_data, size_t *out_size)
{
    FILE *fp;
    char *data;
    char *tmp;
    size_t size;
    size_t alloc;
    size_t bytes;

    fp = fopen(path, "rb");
    if (fp == NULL) {
        return -1;
    }

    size = 0;
    alloc = SPIFFE_READ_CHUNK;
    data = flb_malloc(alloc + 1);
    if (data == NULL) {
        flb_errno();
        fclose(fp);
        return -1;
    }

    while ((bytes = fread(data + size, 1, alloc - size, fp)) > 0) {
        size += bytes;

        if (size > FLB_TLS_SPIFFE_FILE_MAX_SIZE) {
            flb_error("[tls] spiffe: file '%s' is too large", path);
            flb_free(data);
            fclose(fp);
            return -1;
        }

        if (size == alloc) {
            alloc *= 2;
            tmp = flb_realloc(data, alloc + 1);
            if (tmp == NULL) {
                flb_errno();
                flb_free(data);
                fclose(fp);
                return -1;
            }
            data = tmp;
        }
    }

    if (ferror(fp)) {
        flb_free(data);
        fclose(fp);
        return -1;
    }

    fclose(fp);

    data[size] = '\0';
    *out_data = data;
    *out_size = size;

    return 0;
}

static char *spiffe_path_join(const char *dir, const char *name)
{
    char *path;
    size_t dir_len;
    size_t name_len;

    dir_len = strlen(dir);
    name_len = strlen(name);

    path = flb_malloc(dir_len + name_len + 2);
    if (path == NULL) {
        flb_errno();
        return NULL;
    }

    memcpy(path, dir, dir_len);
    path[dir_len] = '/';
    memcpy(path + dir_len + 1, name, name_len);
    path[dir_len + 1 + name_len] = '\0';

    return path;
}

static int spiffe_trust_domain_valid(const char *td, size_t len)
{
    size_t i;

    if (len == 0 || len > FLB_TLS_SPIFFE_TRUST_DOMAIN_MAX_LENGTH) {
        return FLB_FALSE;
    }

    for (i = 0; i < len; i++) {
        if ((td[i] >= 'a' && td[i] <= 'z') ||
            (td[i] >= '0' && td[i] <= '9') ||
            td[i] == '.' || td[i] == '-' || td[i] == '_') {
            continue;
        }
        return FLB_FALSE;
    }

    return FLB_TRUE;
}

/*
 * If 'name' is a trust bundle file name, return the length of its trust
 * domain prefix, otherwise 0.
 */
static size_t spiffe_bundle_name_trust_domain(const char *name)
{
    size_t len;
    size_t suffix_len;

    len = strlen(name);
    suffix_len = sizeof(FLB_TLS_SPIFFE_BUNDLE_SUFFIX) - 1;

    if (len <= suffix_len) {
        return 0;
    }

    if (strcmp(name + len - suffix_len, FLB_TLS_SPIFFE_BUNDLE_SUFFIX) != 0) {
        return 0;
    }

    if (spiffe_trust_domain_valid(name, len - suffix_len) == FLB_FALSE) {
        return 0;
    }

    return len - suffix_len;
}

/* Insert keeping the list sorted by trust domain */
static void spiffe_bundle_insert(struct flb_tls_spiffe_snapshot *snapshot,
                                 struct flb_tls_spiffe_bundle *bundle)
{
    struct mk_list *head;
    struct flb_tls_spiffe_bundle *entry;

    mk_list_foreach(head, &snapshot->bundles) {
        entry = mk_list_entry(head, struct flb_tls_spiffe_bundle, _head);
        if (strcmp(bundle->trust_domain, entry->trust_domain) < 0) {
            mk_list_add_before(&bundle->_head, &entry->_head, &snapshot->bundles);
            return;
        }
    }

    mk_list_add(&bundle->_head, &snapshot->bundles);
}

static int spiffe_bundle_load(struct flb_tls_spiffe_snapshot *snapshot,
                              const char *dir, const char *name)
{
    int ret;
    char *path;
    size_t td_len;
    struct flb_tls_spiffe_bundle *bundle;

    td_len = spiffe_bundle_name_trust_domain(name);
    if (td_len == 0) {
        /* Not a trust bundle: additional content must be ignored */
        return 0;
    }

    bundle = flb_calloc(1, sizeof(struct flb_tls_spiffe_bundle));
    if (bundle == NULL) {
        flb_errno();
        return -1;
    }

    bundle->trust_domain = flb_strndup(name, td_len);
    if (bundle->trust_domain == NULL) {
        flb_errno();
        flb_free(bundle);
        return -1;
    }

    path = spiffe_path_join(dir, name);
    if (path == NULL) {
        flb_free(bundle->trust_domain);
        flb_free(bundle);
        return -1;
    }

    ret = spiffe_file_read(path, &bundle->data, &bundle->size);
    flb_free(path);

    if (ret != 0) {
        /*
         * The file went away between the directory scan and the read: same
         * as if it had not been listed.
         */
        flb_free(bundle->trust_domain);
        flb_free(bundle);
        return 0;
    }

    spiffe_bundle_insert(snapshot, bundle);

    return 0;
}

#ifdef FLB_SYSTEM_WINDOWS
static int spiffe_bundles_load(struct flb_tls_spiffe_snapshot *snapshot,
                               const char *dir)
{
    int ret;
    char *pattern;
    HANDLE handle;
    WIN32_FIND_DATAA data;

    pattern = spiffe_path_join(dir, "*" FLB_TLS_SPIFFE_BUNDLE_SUFFIX);
    if (pattern == NULL) {
        return -1;
    }

    handle = FindFirstFileA(pattern, &data);
    flb_free(pattern);

    if (handle == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_FILE_NOT_FOUND) {
            return 0;
        }
        return -1;
    }

    ret = 0;
    do {
        ret = spiffe_bundle_load(snapshot, dir, data.cFileName);
        if (ret != 0) {
            break;
        }
    } while (FindNextFileA(handle, &data) != 0);

    FindClose(handle);

    return ret;
}
#else
static int spiffe_bundles_load(struct flb_tls_spiffe_snapshot *snapshot,
                               const char *dir)
{
    int ret;
    DIR *dp;
    struct dirent *entry;

    dp = opendir(dir);
    if (dp == NULL) {
        return -1;
    }

    ret = 0;
    while ((entry = readdir(dp)) != NULL) {
        ret = spiffe_bundle_load(snapshot, dir, entry->d_name);
        if (ret != 0) {
            break;
        }
    }

    closedir(dp);

    return ret;
}
#endif

void flb_tls_spiffe_snapshot_destroy(struct flb_tls_spiffe_snapshot *snapshot)
{
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_tls_spiffe_bundle *bundle;

    if (snapshot == NULL) {
        return;
    }

    mk_list_foreach_safe(head, tmp, &snapshot->bundles) {
        bundle = mk_list_entry(head, struct flb_tls_spiffe_bundle, _head);
        mk_list_del(&bundle->_head);
        flb_free(bundle->trust_domain);
        flb_free(bundle->data);
        flb_free(bundle);
    }

    if (snapshot->credential != NULL) {
        /* It holds a private key: do not leave it behind in the heap */
        memset(snapshot->credential, 0, snapshot->credential_size);
        flb_free(snapshot->credential);
    }

    flb_free(snapshot);
}

/*
 * Read the content of a credential folder. Returns NULL if the folder or the
 * credential bundle cannot be read; an empty file is a valid result (it is a
 * redaction) and is left to the caller to interpret.
 */
struct flb_tls_spiffe_snapshot *flb_tls_spiffe_snapshot_load(const char *path)
{
    int ret;
    char *file;
    struct flb_tls_spiffe_snapshot *snapshot;

    if (path == NULL) {
        return NULL;
    }

    snapshot = flb_calloc(1, sizeof(struct flb_tls_spiffe_snapshot));
    if (snapshot == NULL) {
        flb_errno();
        return NULL;
    }
    mk_list_init(&snapshot->bundles);

    file = spiffe_path_join(path, FLB_TLS_SPIFFE_CREDENTIAL_FILE);
    if (file == NULL) {
        flb_tls_spiffe_snapshot_destroy(snapshot);
        return NULL;
    }

    ret = spiffe_file_read(file, &snapshot->credential,
                           &snapshot->credential_size);
    flb_free(file);

    if (ret != 0) {
        flb_tls_spiffe_snapshot_destroy(snapshot);
        return NULL;
    }

    ret = spiffe_bundles_load(snapshot, path);
    if (ret != 0) {
        flb_tls_spiffe_snapshot_destroy(snapshot);
        return NULL;
    }

    return snapshot;
}

int flb_tls_spiffe_snapshot_equal(struct flb_tls_spiffe_snapshot *a,
                                  struct flb_tls_spiffe_snapshot *b)
{
    struct mk_list *head_a;
    struct mk_list *head_b;
    struct flb_tls_spiffe_bundle *bundle_a;
    struct flb_tls_spiffe_bundle *bundle_b;

    if (a == NULL || b == NULL) {
        return a == b ? FLB_TRUE : FLB_FALSE;
    }

    if (a->credential_size != b->credential_size ||
        memcmp(a->credential, b->credential, a->credential_size) != 0) {
        return FLB_FALSE;
    }

    if (mk_list_size(&a->bundles) != mk_list_size(&b->bundles)) {
        return FLB_FALSE;
    }

    /* Both lists are sorted, walk them together */
    head_b = b->bundles.next;
    mk_list_foreach(head_a, &a->bundles) {
        bundle_a = mk_list_entry(head_a, struct flb_tls_spiffe_bundle, _head);
        bundle_b = mk_list_entry(head_b, struct flb_tls_spiffe_bundle, _head);

        if (strcmp(bundle_a->trust_domain, bundle_b->trust_domain) != 0 ||
            bundle_a->size != bundle_b->size ||
            memcmp(bundle_a->data, bundle_b->data, bundle_a->size) != 0) {
            return FLB_FALSE;
        }

        head_b = head_b->next;
    }

    return FLB_TRUE;
}

static int spiffe_path_char_valid(char c)
{
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}

int flb_tls_spiffe_id_parse(const char *id, size_t len,
                            const char **trust_domain,
                            size_t *trust_domain_len)
{
    size_t i;
    size_t td_len;
    size_t segment_start;
    size_t segment_len;
    size_t scheme_len;
    const char *td;

    scheme_len = sizeof(FLB_TLS_SPIFFE_SCHEME) - 1;

    if (id == NULL || len <= scheme_len || len > FLB_TLS_SPIFFE_ID_MAX_LENGTH) {
        return -1;
    }

    if (strncmp(id, FLB_TLS_SPIFFE_SCHEME, scheme_len) != 0) {
        return -1;
    }

    td = id + scheme_len;
    td_len = 0;
    while (scheme_len + td_len < len && td[td_len] != '/') {
        td_len++;
    }

    if (spiffe_trust_domain_valid(td, td_len) == FLB_FALSE) {
        return -1;
    }

    /* Path: zero or more '/segment', no empty or dot segments */
    i = scheme_len + td_len;
    while (i < len) {
        /* id[i] is '/' */
        segment_start = i + 1;
        i = segment_start;
        while (i < len && id[i] != '/') {
            if (spiffe_path_char_valid(id[i]) == FLB_FALSE) {
                return -1;
            }
            i++;
        }

        segment_len = i - segment_start;
        if (segment_len == 0) {
            return -1;
        }
        if (segment_len == 1 && id[segment_start] == '.') {
            return -1;
        }
        if (segment_len == 2 && id[segment_start] == '.' &&
            id[segment_start + 1] == '.') {
            return -1;
        }
    }

    if (trust_domain != NULL) {
        *trust_domain = td;
    }
    if (trust_domain_len != NULL) {
        *trust_domain_len = td_len;
    }

    return 0;
}

struct mk_list *flb_tls_spiffe_ids_parse(const char *ids)
{
    int start;
    int count;
    struct mk_list *list;
    struct mk_list *head;
    struct flb_split_entry *entry;

    if (ids == NULL) {
        return NULL;
    }

    list = flb_utils_split(ids, ',', -1);
    if (list == NULL) {
        return NULL;
    }

    count = 0;
    mk_list_foreach(head, list) {
        entry = mk_list_entry(head, struct flb_split_entry, _head);

        /* Trim surrounding white spaces */
        start = 0;
        while (start < entry->len && isspace((unsigned char) entry->value[start])) {
            start++;
        }
        while (entry->len > start &&
               isspace((unsigned char) entry->value[entry->len - 1])) {
            entry->len--;
        }
        if (start > 0) {
            memmove(entry->value, entry->value + start, entry->len - start);
            entry->len -= start;
        }
        entry->value[entry->len] = '\0';

        if (flb_tls_spiffe_id_parse(entry->value, entry->len, NULL, NULL) != 0) {
            flb_error("[tls] spiffe: '%s' is not a valid SPIFFE ID", entry->value);
            flb_utils_split_free(list);
            return NULL;
        }
        count++;
    }

    if (count == 0) {
        flb_utils_split_free(list);
        return NULL;
    }

    return list;
}

int flb_tls_spiffe_ids_match(struct mk_list *ids, const char *id, size_t len)
{
    struct mk_list *head;
    struct flb_split_entry *entry;

    if (ids == NULL || id == NULL) {
        return FLB_FALSE;
    }

    mk_list_foreach(head, ids) {
        entry = mk_list_entry(head, struct flb_split_entry, _head);
        if ((size_t) entry->len == len && memcmp(entry->value, id, len) == 0) {
            return FLB_TRUE;
        }
    }

    return FLB_FALSE;
}

int flb_tls_spiffe_id_prefixes_match(struct mk_list *prefixes,
                                     const char *id, size_t len)
{
    size_t prefix_len;
    struct mk_list *head;
    struct flb_split_entry *entry;

    if (prefixes == NULL || id == NULL) {
        return FLB_FALSE;
    }

    mk_list_foreach(head, prefixes) {
        entry = mk_list_entry(head, struct flb_split_entry, _head);
        prefix_len = (size_t) entry->len;

        /*
         * The prefix has to end on a segment boundary. A valid ID has no
         * empty segment, so a '/' right after the prefix means that at least
         * one more segment follows.
         */
        if (len > prefix_len + 1 &&
            memcmp(entry->value, id, prefix_len) == 0 &&
            id[prefix_len] == '/') {
            return FLB_TRUE;
        }
    }

    return FLB_FALSE;
}
