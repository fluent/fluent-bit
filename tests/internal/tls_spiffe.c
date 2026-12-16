/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/tls/flb_tls.h>
#include <fluent-bit/tls/flb_tls_spiffe.h>

#include "flb_tests_internal.h"

#include <openssl/opensslv.h>

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

/* The TLS backend only supports SPIFFE with OpenSSL 1.1.0 or later */
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
#define TEST_SPIFFE_BACKEND
#endif

#ifdef FLB_SYSTEM_WINDOWS
#include <direct.h>
#include <process.h>
#define test_mkdir(path) _mkdir(path)
#define test_rmdir(path) _rmdir(path)
#define test_getpid()    _getpid()
#else
#include <unistd.h>
#define test_mkdir(path) mkdir(path, 0700)
#define test_rmdir(path) rmdir(path)
#define test_getpid()    getpid()
#endif

#define SPIFFE_DATA     FLB_TESTS_DATA_PATH "data/tls/spiffe/"
#define SERVER_FOLDER   SPIFFE_DATA "server"
#define SERVER_CRED     SERVER_FOLDER "/" FLB_TLS_SPIFFE_CREDENTIAL_FILE
#define ROTATED_CRED    SPIFFE_DATA "rotated/" FLB_TLS_SPIFFE_CREDENTIAL_FILE
#define EXAMPLE_BUNDLE  "example.org" FLB_TLS_SPIFFE_BUNDLE_SUFFIX
#define OTHER_BUNDLE    "other.org" FLB_TLS_SPIFFE_BUNDLE_SUFFIX

#define SERVER_ID       "spiffe://example.org/server"

static int copy_file(const char *src, const char *dst)
{
    FILE *in;
    FILE *out;
    char buf[4096];
    size_t bytes;

    in = fopen(src, "rb");
    if (in == NULL) {
        return -1;
    }

    out = fopen(dst, "wb");
    if (out == NULL) {
        fclose(in);
        return -1;
    }

    while ((bytes = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, bytes, out) != bytes) {
            fclose(out);
            fclose(in);
            return -1;
        }
    }

    fclose(out);
    fclose(in);

    return 0;
}

static int write_file(const char *path, const char *data)
{
    FILE *out;

    out = fopen(path, "wb");
    if (out == NULL) {
        return -1;
    }

    if (fwrite(data, 1, strlen(data), out) != strlen(data)) {
        fclose(out);
        return -1;
    }
    fclose(out);

    return 0;
}

static void folder_file(char *out, size_t size, const char *dir, const char *name)
{
    snprintf(out, size, "%s/%s", dir, name);
}

static void folder_destroy(char *dir);

/*
 * Create a temporary credential folder as a copy of the 'server' fixture.
 * The process ID is part of its name, and a folder which is already there is
 * not taken over: two runs at the same time do not share one.
 */
static char *folder_create(const char *name)
{
    char *dir;
    char path[4096];
    char unique[256];

    snprintf(unique, sizeof(unique), "%s-%i", name, (int) test_getpid());

    dir = flb_test_tmpdir_cat(unique);
    if (dir == NULL) {
        return NULL;
    }

    if (test_mkdir(dir) != 0) {
        flb_free(dir);
        return NULL;
    }

    folder_file(path, sizeof(path), dir, FLB_TLS_SPIFFE_CREDENTIAL_FILE);
    if (copy_file(SERVER_CRED, path) != 0) {
        folder_destroy(dir);
        return NULL;
    }

    folder_file(path, sizeof(path), dir, EXAMPLE_BUNDLE);
    if (copy_file(SERVER_FOLDER "/" EXAMPLE_BUNDLE, path) != 0) {
        folder_destroy(dir);
        return NULL;
    }

    folder_file(path, sizeof(path), dir, OTHER_BUNDLE);
    if (copy_file(SERVER_FOLDER "/" OTHER_BUNDLE, path) != 0) {
        folder_destroy(dir);
        return NULL;
    }

    return dir;
}

static void folder_destroy(char *dir)
{
    char path[4096];

    folder_file(path, sizeof(path), dir, FLB_TLS_SPIFFE_CREDENTIAL_FILE);
    remove(path);
    folder_file(path, sizeof(path), dir, EXAMPLE_BUNDLE);
    remove(path);
    folder_file(path, sizeof(path), dir, OTHER_BUNDLE);
    remove(path);
    folder_file(path, sizeof(path), dir, "hints.json");
    remove(path);
    folder_file(path, sizeof(path), dir, "1." FLB_TLS_SPIFFE_CREDENTIAL_FILE);
    remove(path);
    test_rmdir(dir);
    flb_free(dir);
}

static int id_valid(const char *id)
{
    return flb_tls_spiffe_id_parse(id, strlen(id), NULL, NULL) == 0;
}

void test_spiffe_id_parse(void)
{
    int ret;
    size_t td_len;
    const char *td;
    const char *id = "spiffe://example.org/ns/prod/sa/web";

    ret = flb_tls_spiffe_id_parse(id, strlen(id), &td, &td_len);
    TEST_CHECK(ret == 0);
    TEST_CHECK(td_len == strlen("example.org"));
    TEST_CHECK(strncmp(td, "example.org", td_len) == 0);

    TEST_CHECK(id_valid("spiffe://example.org"));
    TEST_CHECK(id_valid("spiffe://td-1.example_org/a.b/c-d/e_f"));

    TEST_CHECK(!id_valid(""));
    TEST_CHECK(!id_valid("spiffe://"));
    TEST_CHECK(!id_valid("https://example.org/server"));
    TEST_CHECK(!id_valid("spiffe:///server"));
    TEST_CHECK(!id_valid("spiffe://Example.org/server"));
    TEST_CHECK(!id_valid("spiffe://example.org:8443/server"));
    TEST_CHECK(!id_valid("spiffe://user@example.org/server"));
    TEST_CHECK(!id_valid("spiffe://example.org/"));
    TEST_CHECK(!id_valid("spiffe://example.org//server"));
    TEST_CHECK(!id_valid("spiffe://example.org/server/"));
    TEST_CHECK(!id_valid("spiffe://example.org/./server"));
    TEST_CHECK(!id_valid("spiffe://example.org/../server"));
    TEST_CHECK(!id_valid("spiffe://example.org/server?x=1"));
    TEST_CHECK(!id_valid("spiffe://example.org/ser ver"));
    TEST_CHECK(!id_valid("spiffe://example.org/*"));
}

void test_spiffe_ids_list(void)
{
    struct mk_list *ids;

    ids = flb_tls_spiffe_ids_parse("spiffe://example.org/a, "
                                   "spiffe://other.org/b ,spiffe://example.org/c");
    TEST_CHECK(ids != NULL);
    if (ids == NULL) {
        return;
    }
    TEST_CHECK(mk_list_size(ids) == 3);

    TEST_CHECK(flb_tls_spiffe_ids_match(ids, "spiffe://example.org/a", 22) == FLB_TRUE);
    TEST_CHECK(flb_tls_spiffe_ids_match(ids, "spiffe://other.org/b", 20) == FLB_TRUE);
    TEST_CHECK(flb_tls_spiffe_ids_match(ids, "spiffe://example.org/c", 22) == FLB_TRUE);

    /* Exact match only: no prefix, no trust domain wildcard */
    TEST_CHECK(flb_tls_spiffe_ids_match(ids, "spiffe://example.org/ab", 23) == FLB_FALSE);
    TEST_CHECK(flb_tls_spiffe_ids_match(ids, "spiffe://example.org", 20) == FLB_FALSE);
    TEST_CHECK(flb_tls_spiffe_ids_match(ids, "spiffe://other.org/a", 20) == FLB_FALSE);

    flb_utils_split_free(ids);

    TEST_CHECK(flb_tls_spiffe_ids_parse(NULL) == NULL);
    TEST_CHECK(flb_tls_spiffe_ids_parse("") == NULL);
    TEST_CHECK(flb_tls_spiffe_ids_parse("spiffe://example.org/a,not-an-id") == NULL);
}

void test_spiffe_id_prefixes(void)
{
    struct mk_list *prefixes;
    const char *id;

    prefixes = flb_tls_spiffe_ids_parse("spiffe://example.org/fluent-bit/sender, "
                                        "spiffe://other.org");
    TEST_CHECK(prefixes != NULL);
    if (prefixes == NULL) {
        return;
    }

    id = "spiffe://example.org/fluent-bit/sender/a";
    TEST_CHECK(flb_tls_spiffe_id_prefixes_match(prefixes, id, strlen(id)) == FLB_TRUE);
    id = "spiffe://example.org/fluent-bit/sender/a/b";
    TEST_CHECK(flb_tls_spiffe_id_prefixes_match(prefixes, id, strlen(id)) == FLB_TRUE);

    /* A whole trust domain */
    id = "spiffe://other.org/anything";
    TEST_CHECK(flb_tls_spiffe_id_prefixes_match(prefixes, id, strlen(id)) == FLB_TRUE);

    /* The prefix itself is not below the prefix */
    id = "spiffe://example.org/fluent-bit/sender";
    TEST_CHECK(flb_tls_spiffe_id_prefixes_match(prefixes, id, strlen(id)) == FLB_FALSE);
    id = "spiffe://other.org";
    TEST_CHECK(flb_tls_spiffe_id_prefixes_match(prefixes, id, strlen(id)) == FLB_FALSE);

    /* Only on a path segment boundary */
    id = "spiffe://example.org/fluent-bit/sender-evil";
    TEST_CHECK(flb_tls_spiffe_id_prefixes_match(prefixes, id, strlen(id)) == FLB_FALSE);
    id = "spiffe://example.org/fluent-bit/sender-evil/a";
    TEST_CHECK(flb_tls_spiffe_id_prefixes_match(prefixes, id, strlen(id)) == FLB_FALSE);
    id = "spiffe://other.org.evil/a";
    TEST_CHECK(flb_tls_spiffe_id_prefixes_match(prefixes, id, strlen(id)) == FLB_FALSE);

    id = "spiffe://example.org/fluent-bit/receiver";
    TEST_CHECK(flb_tls_spiffe_id_prefixes_match(prefixes, id, strlen(id)) == FLB_FALSE);
    TEST_CHECK(flb_tls_spiffe_id_prefixes_match(NULL, id, strlen(id)) == FLB_FALSE);

    flb_utils_split_free(prefixes);
}

void test_spiffe_snapshot_load(void)
{
    char *dir;
    char path[4096];
    struct flb_tls_spiffe_bundle *bundle;
    struct flb_tls_spiffe_snapshot *a;
    struct flb_tls_spiffe_snapshot *b;

    dir = folder_create("/flb_spiffe_snapshot");
    TEST_CHECK(dir != NULL);
    if (dir == NULL) {
        return;
    }

    /* Additional content of the folder must be ignored */
    folder_file(path, sizeof(path), dir, "hints.json");
    TEST_CHECK(write_file(path, "{}") == 0);
    folder_file(path, sizeof(path), dir, "1." FLB_TLS_SPIFFE_CREDENTIAL_FILE);
    TEST_CHECK(write_file(path, "ignored") == 0);

    a = flb_tls_spiffe_snapshot_load(dir);
    TEST_CHECK(a != NULL);
    if (a == NULL) {
        folder_destroy(dir);
        return;
    }

    TEST_CHECK(a->credential_size > 0);
    TEST_CHECK(strncmp(a->credential, "-----BEGIN PRIVATE KEY-----", 27) == 0);
    TEST_CHECK(mk_list_size(&a->bundles) == 2);

    /* Sorted by trust domain */
    bundle = mk_list_entry_first(&a->bundles, struct flb_tls_spiffe_bundle, _head);
    TEST_CHECK(strcmp(bundle->trust_domain, "example.org") == 0);
    bundle = mk_list_entry_last(&a->bundles, struct flb_tls_spiffe_bundle, _head);
    TEST_CHECK(strcmp(bundle->trust_domain, "other.org") == 0);

    b = flb_tls_spiffe_snapshot_load(dir);
    TEST_CHECK(b != NULL);
    TEST_CHECK(flb_tls_spiffe_snapshot_equal(a, b) == FLB_TRUE);
    flb_tls_spiffe_snapshot_destroy(b);

    /* A trust bundle goes away */
    folder_file(path, sizeof(path), dir, OTHER_BUNDLE);
    remove(path);
    b = flb_tls_spiffe_snapshot_load(dir);
    TEST_CHECK(b != NULL);
    TEST_CHECK(mk_list_size(&b->bundles) == 1);
    TEST_CHECK(flb_tls_spiffe_snapshot_equal(a, b) == FLB_FALSE);
    flb_tls_spiffe_snapshot_destroy(b);

    /* No credential bundle: nothing to load */
    folder_file(path, sizeof(path), dir, FLB_TLS_SPIFFE_CREDENTIAL_FILE);
    remove(path);
    TEST_CHECK(flb_tls_spiffe_snapshot_load(dir) == NULL);

    flb_tls_spiffe_snapshot_destroy(a);
    folder_destroy(dir);

    TEST_CHECK(flb_tls_spiffe_snapshot_load("/nonexistent/spiffe") == NULL);
}

#ifdef TEST_SPIFFE_BACKEND
void test_spiffe_create(void)
{
    char *dir;
    char path[4096];
    struct flb_tls *tls;

    tls = flb_tls_create_spiffe(FLB_TLS_SERVER_MODE, FLB_TRUE, 0, NULL,
                                SERVER_FOLDER);
    TEST_CHECK(tls != NULL);
    if (tls != NULL) {
        flb_tls_destroy(tls);
    }

    /* An empty path is not the root of the filesystem */
    TEST_CHECK(flb_tls_create_spiffe(FLB_TLS_CLIENT_MODE, FLB_TRUE, 0, NULL,
                                     "") == NULL);

    tls = flb_tls_create_spiffe(FLB_TLS_CLIENT_MODE, FLB_TRUE, 0, NULL,
                                SERVER_FOLDER);
    TEST_CHECK(tls != NULL);
    if (tls != NULL) {
        flb_tls_destroy(tls);
    }

    TEST_CHECK(flb_tls_create_spiffe(FLB_TLS_CLIENT_MODE, FLB_TRUE, 0, NULL,
                                     "/nonexistent/spiffe") == NULL);

    dir = folder_create("/flb_spiffe_create");
    TEST_CHECK(dir != NULL);
    if (dir == NULL) {
        return;
    }
    folder_file(path, sizeof(path), dir, FLB_TLS_SPIFFE_CREDENTIAL_FILE);

    /* Redacted credential bundle */
    TEST_CHECK(write_file(path, "") == 0);
    TEST_CHECK(flb_tls_create_spiffe(FLB_TLS_CLIENT_MODE, FLB_TRUE, 0, NULL,
                                     dir) == NULL);

    /* The private key has to come first */
    TEST_CHECK(copy_file(SERVER_FOLDER "/" EXAMPLE_BUNDLE, path) == 0);
    TEST_CHECK(flb_tls_create_spiffe(FLB_TLS_CLIENT_MODE, FLB_TRUE, 0, NULL,
                                     dir) == NULL);

    /* A trust bundle which cannot be parsed: only its domain is lost */
    TEST_CHECK(copy_file(SERVER_CRED, path) == 0);
    folder_file(path, sizeof(path), dir, OTHER_BUNDLE);
    TEST_CHECK(write_file(path, "not a certificate") == 0);
    tls = flb_tls_create_spiffe(FLB_TLS_CLIENT_MODE, FLB_TRUE, 0, NULL, dir);
    TEST_CHECK(tls != NULL);
    if (tls != NULL) {
        flb_tls_destroy(tls);
    }

    /* A redacted (empty) trust bundle is fine: the domain is not trusted */
    TEST_CHECK(write_file(path, "") == 0);
    tls = flb_tls_create_spiffe(FLB_TLS_CLIENT_MODE, FLB_TRUE, 0, NULL, dir);
    TEST_CHECK(tls != NULL);
    if (tls != NULL) {
        flb_tls_destroy(tls);
    }

    folder_destroy(dir);
}

void test_spiffe_allowed_ids(void)
{
    struct flb_tls *tls;

    tls = flb_tls_create_spiffe(FLB_TLS_SERVER_MODE, FLB_TRUE, 0, NULL,
                                SERVER_FOLDER);
    TEST_CHECK(tls != NULL);
    if (tls == NULL) {
        return;
    }

    TEST_CHECK(tls->verify_client == FLB_FALSE);
    TEST_CHECK(flb_tls_set_spiffe_allowed_ids(tls, "nope") != 0);
    TEST_CHECK(tls->spiffe_allowed_ids == NULL);

    TEST_CHECK(flb_tls_set_spiffe_allowed_ids(tls, SERVER_ID) == 0);
    TEST_CHECK(tls->spiffe_allowed_ids != NULL);

    /* A server needs the client certificate to check its SPIFFE ID */
    TEST_CHECK(tls->verify_client == FLB_TRUE);

    /* A list which is refused leaves the one in place untouched */
    TEST_CHECK(flb_tls_set_spiffe_allowed_ids(tls, "nope") != 0);
    TEST_CHECK(tls->spiffe_allowed_ids != NULL &&
               strcmp(tls->spiffe_allowed_ids, SERVER_ID) == 0);
    flb_tls_destroy(tls);

    /* The same goes for the list of prefixes */
    tls = flb_tls_create_spiffe(FLB_TLS_SERVER_MODE, FLB_TRUE, 0, NULL,
                                SERVER_FOLDER);
    TEST_CHECK(tls != NULL);
    if (tls == NULL) {
        return;
    }
    TEST_CHECK(flb_tls_set_spiffe_allowed_id_prefixes(tls, "example.org") != 0);
    TEST_CHECK(tls->verify_client == FLB_FALSE);
    TEST_CHECK(flb_tls_set_spiffe_allowed_id_prefixes(tls,
                                                      "spiffe://example.org") == 0);
    TEST_CHECK(tls->spiffe_allowed_id_prefixes != NULL);
    TEST_CHECK(tls->verify_client == FLB_TRUE);
    flb_tls_destroy(tls);

    /* It makes no sense without peer verification */
    tls = flb_tls_create_spiffe(FLB_TLS_CLIENT_MODE, FLB_FALSE, 0, NULL,
                                SERVER_FOLDER);
    TEST_CHECK(tls != NULL);
    if (tls == NULL) {
        return;
    }
    TEST_CHECK(flb_tls_set_spiffe_allowed_ids(tls, SERVER_ID) != 0);
    flb_tls_destroy(tls);

    /* It also works on a context which uses regular certificate files */
    tls = flb_tls_create(FLB_TLS_CLIENT_MODE, FLB_TRUE, 0, NULL, NULL,
                         SERVER_FOLDER "/" EXAMPLE_BUNDLE, NULL, NULL, NULL);
    TEST_CHECK(tls != NULL);
    if (tls == NULL) {
        return;
    }
    TEST_CHECK(flb_tls_set_spiffe_allowed_ids(tls, SERVER_ID) == 0);
    flb_tls_destroy(tls);
}

void test_spiffe_reload(void)
{
    char *dir;
    char path[4096];
    char cred[4096];
    struct stat before;
    struct stat after;
    struct flb_tls *tls;

    dir = folder_create("/flb_spiffe_reload");
    TEST_CHECK(dir != NULL);
    if (dir == NULL) {
        return;
    }
    folder_file(cred, sizeof(cred), dir, FLB_TLS_SPIFFE_CREDENTIAL_FILE);

    tls = flb_tls_create_spiffe(FLB_TLS_SERVER_MODE, FLB_TRUE, 0, NULL, dir);
    TEST_CHECK(tls != NULL);
    if (tls == NULL) {
        folder_destroy(dir);
        return;
    }
    TEST_CHECK(flb_tls_set_spiffe_allowed_ids(tls, SERVER_ID) == 0);
    TEST_CHECK(flb_tls_set_spiffe_allowed_id_prefixes(tls,
                                                      "spiffe://other.org") == 0);

    /* Inside the refresh interval the folder is not even read */
    tls->spiffe_refresh_interval = 3600;
    TEST_CHECK(copy_file(ROTATED_CRED, cred) == 0);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == 0);
    TEST_CHECK(copy_file(SERVER_CRED, cred) == 0);

    /* From here on check the folder on every call */
    tls->spiffe_refresh_interval = 0;
    TEST_CHECK(flb_tls_reload_if_needed(tls) == 0);

    /* Rotation which keeps the file size: only the content tells */
    TEST_CHECK(stat(cred, &before) == 0);
    TEST_CHECK(copy_file(ROTATED_CRED, cred) == 0);
    TEST_CHECK(stat(cred, &after) == 0);
    TEST_CHECK(before.st_size == after.st_size);

    TEST_CHECK(flb_tls_reload_if_needed(tls) == 1);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == 0);

    /* A trust bundle is removed (de-federation as done by spiffefs) */
    folder_file(path, sizeof(path), dir, OTHER_BUNDLE);
    remove(path);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == 1);
    TEST_CHECK(mk_list_size(&tls->spiffe_snapshot->bundles) == 1);

    /* A trust bundle is redacted with an empty file */
    folder_file(path, sizeof(path), dir, EXAMPLE_BUNDLE);
    TEST_CHECK(write_file(path, "") == 0);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == 1);
    TEST_CHECK(copy_file(SERVER_FOLDER "/" EXAMPLE_BUNDLE, path) == 0);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == 1);

    /* A trust bundle which cannot be parsed only loses its trust domain */
    folder_file(path, sizeof(path), dir, OTHER_BUNDLE);
    TEST_CHECK(write_file(path, "not a certificate") == 0);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == 1);
    remove(path);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == 1);

    /*
     * A trust bundle which is listed but cannot be read (here it is a
     * directory) is not a removed one: nothing changes.
     */
    TEST_CHECK(test_mkdir(path) == 0);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == -1);
    TEST_CHECK(mk_list_size(&tls->spiffe_snapshot->bundles) == 1);

#ifndef FLB_SYSTEM_WINDOWS
    /*
     * The same for a FIFO: it is refused without waiting for a writer,
     * which would block every new TLS session.
     */
    TEST_CHECK(test_rmdir(path) == 0);
    TEST_CHECK(mkfifo(path, 0600) == 0);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == -1);
    TEST_CHECK(mk_list_size(&tls->spiffe_snapshot->bundles) == 1);
    TEST_CHECK(remove(path) == 0);
    TEST_CHECK(test_mkdir(path) == 0);
#endif

    /* It does not hide a redaction of the credential bundle either */
    TEST_CHECK(write_file(cred, "") == 0);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == -1);
    TEST_CHECK(tls->spiffe_redacted == FLB_TRUE);
    TEST_CHECK(copy_file(ROTATED_CRED, cred) == 0);
    TEST_CHECK(test_rmdir(path) == 0);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == 0);
    TEST_CHECK(tls->spiffe_redacted == FLB_FALSE);

    /* Broken content: the last good context is kept and it is retried */
    TEST_CHECK(write_file(cred, "-----BEGIN PRIVATE KEY-----\nbroken\n") == 0);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == -1);
    TEST_CHECK(tls->spiffe_redacted == FLB_FALSE);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == -1);

    /* Credential bundle gone (e.g. remount): keep the current one */
    remove(cred);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == -1);
    TEST_CHECK(tls->spiffe_redacted == FLB_FALSE);

    /*
     * Empty folder (unmount/remount cycle): the trust bundles which are
     * missing together with the credential bundle are not retracted.
     */
    folder_file(path, sizeof(path), dir, EXAMPLE_BUNDLE);
    remove(path);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == -1);
    TEST_CHECK(mk_list_size(&tls->spiffe_snapshot->bundles) == 1);
    TEST_CHECK(copy_file(SERVER_FOLDER "/" EXAMPLE_BUNDLE, path) == 0);

    /* Empty credential bundle: redaction, the context must not be used */
    TEST_CHECK(write_file(cred, "") == 0);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == -1);
    TEST_CHECK(tls->spiffe_redacted == FLB_TRUE);

    /* The credential comes back */
    TEST_CHECK(copy_file(SERVER_CRED, cred) == 0);
    TEST_CHECK(flb_tls_reload_if_needed(tls) == 1);
    TEST_CHECK(tls->spiffe_redacted == FLB_FALSE);

    /* The settings survive the reloads */
    TEST_CHECK(tls->verify_client == FLB_TRUE);
    TEST_CHECK(strcmp(tls->spiffe_allowed_ids, SERVER_ID) == 0);
    TEST_CHECK(strcmp(tls->spiffe_allowed_id_prefixes, "spiffe://other.org") == 0);

    flb_tls_destroy(tls);
    folder_destroy(dir);
}

#endif /* TEST_SPIFFE_BACKEND */

TEST_LIST = {
    {"spiffe_id_parse", test_spiffe_id_parse},
    {"spiffe_ids_list", test_spiffe_ids_list},
    {"spiffe_id_prefixes", test_spiffe_id_prefixes},
    {"spiffe_snapshot_load", test_spiffe_snapshot_load},
#ifdef TEST_SPIFFE_BACKEND
    {"spiffe_create", test_spiffe_create},
    {"spiffe_allowed_ids", test_spiffe_allowed_ids},
    {"spiffe_reload", test_spiffe_reload},
#endif
    {0}
};
