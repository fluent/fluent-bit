/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <ctype.h>
#include <string.h>

#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_record_accessor.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_input_blob.h>
#include <fluent-bit/flb_pack.h>

#include "../../plugins/out_azure_blob/azure_blob.h"
#ifdef FLB_HAVE_SQLDB
#include "../../plugins/out_azure_blob/azure_blob_db.h"
#endif
#include "../../plugins/out_azure_blob/azure_blob_uri.h"
#include "../../plugins/out_azure_blob/azure_blob_blockblob.h"
#include "flb_tests_internal.h"

static void ctx_cleanup(struct flb_azure_blob *ctx)
{
    if (ctx->path) {
        flb_sds_destroy(ctx->path);
        ctx->path = NULL;
    }

    if (ctx->base_uri) {
        flb_sds_destroy(ctx->base_uri);
        ctx->base_uri = NULL;
    }

    if (ctx->container_name) {
        flb_sds_destroy(ctx->container_name);
        ctx->container_name = NULL;
    }

    ctx->path_templating_enabled = FLB_FALSE;

    /* Make sure future tests start from a pristine state even if they reuse
     * the same context instance.
     */
    memset(ctx, 0, sizeof(*ctx));
}

static int ctx_init_with_path(struct flb_azure_blob *ctx,
                              const char *path,
                              int templated)
{
    memset(ctx, 0, sizeof(*ctx));

    ctx->base_uri = flb_sds_create("https://acct.blob.core.windows.net/");
    ctx->container_name = flb_sds_create("container");
    ctx->path = flb_sds_create(path);
    ctx->path_templating_enabled = templated;

    if (!ctx->base_uri || !ctx->container_name || !ctx->path) {
        ctx_cleanup(ctx);
        return -1;
    }

    return 0;
}

void test_resolve_path_basic_tag(void)
{
    struct flb_azure_blob ctx;
    flb_sds_t resolved = NULL;
    const char *tag = "service.app";
    int ret;

    memset(&ctx, 0, sizeof(ctx));

    ctx.path = flb_sds_create("logs/$TAG");
    TEST_CHECK(ctx.path != NULL);
    if (!ctx.path) {
        return;
    }

    ctx.path_templating_enabled = FLB_TRUE;

    ret = azb_resolve_path(&ctx, tag, (int) strlen(tag), NULL, &resolved);
    TEST_CHECK(ret == 0);
    TEST_CHECK(resolved != NULL);

    if (resolved) {
        TEST_CHECK(strcmp(resolved, "logs/service.app") == 0);
        flb_sds_destroy(resolved);
    }

    ctx_cleanup(&ctx);
}

void test_resolve_path_custom_delimiter(void)
{
    struct flb_azure_blob ctx;
    flb_sds_t resolved = NULL;
    const char *tag = "prod.backend";
    int ret;

    memset(&ctx, 0, sizeof(ctx));

    ctx.path = flb_sds_create("stream/$TAG[0]/$TAG[1]/$TAG");

    TEST_CHECK(ctx.path != NULL);
    if (!ctx.path) {
        ctx_cleanup(&ctx);
        return;
    }

    ctx.path_templating_enabled = FLB_TRUE;

    ret = azb_resolve_path(&ctx, tag, (int) strlen(tag), NULL, &resolved);
    TEST_CHECK(ret == 0);
    TEST_CHECK(resolved != NULL);

    if (resolved) {
        TEST_CHECK(strcmp(resolved, "stream/prod/backend/prod.backend") == 0);
        flb_sds_destroy(resolved);
    }

    ctx_cleanup(&ctx);
}

void test_resolve_path_time_tokens(void)
{
    struct flb_azure_blob ctx;
    struct flb_time ts;
    flb_sds_t resolved = NULL;
    const char *expect = "time/2025/11/17/987/987654321/987654321";
    int ret;

    memset(&ctx, 0, sizeof(ctx));

    ctx.path = flb_sds_create("time/%Y/%m/%d/%3N/%9N/%L");
    TEST_CHECK(ctx.path != NULL);
    if (!ctx.path) {
        return;
    }

    ctx.path_templating_enabled = FLB_TRUE;

    flb_time_set(&ts, 1763382896, 987654321);

    ret = azb_resolve_path(&ctx, NULL, 0, &ts, &resolved);
    TEST_CHECK(ret == 0);
    TEST_CHECK(resolved != NULL);

    if (resolved) {
        TEST_CHECK(strcmp(resolved, expect) == 0);
        flb_sds_destroy(resolved);
    }

    ctx_cleanup(&ctx);
}

void test_resolve_path_uuid_token(void)
{
    struct flb_azure_blob ctx;
    flb_sds_t resolved = NULL;
    int ret;
    size_t i;

    memset(&ctx, 0, sizeof(ctx));

    ctx.path = flb_sds_create("uuid/$UUID");
    TEST_CHECK(ctx.path != NULL);
    if (!ctx.path) {
        return;
    }

    ctx.path_templating_enabled = FLB_TRUE;

    ret = azb_resolve_path(&ctx, "demo", 4, NULL, &resolved);
    TEST_CHECK(ret == 0);
    TEST_CHECK(resolved != NULL);

    if (resolved) {
        const char *suffix;

        TEST_CHECK(strncmp(resolved, "uuid/", 5) == 0);

        suffix = resolved + 5;
        TEST_CHECK(strlen(suffix) == 8);
        TEST_CHECK(strstr(resolved, "$UUID") == NULL);

        for (i = 0; i < 8 && suffix[i] != '\0'; i++) {
            TEST_CHECK(isalnum((unsigned char) suffix[i]) != 0);
        }

        TEST_CHECK(i == 8 && suffix[8] == '\0');
        flb_sds_destroy(resolved);
    }

    ctx_cleanup(&ctx);
}

void test_resolve_path_multiple_uuid_tokens(void)
{
    struct flb_azure_blob ctx;
    flb_sds_t resolved = NULL;
    int ret;

    memset(&ctx, 0, sizeof(ctx));

    ctx.path = flb_sds_create("multi/$UUID/data/$UUID");
    TEST_CHECK(ctx.path != NULL);
    if (!ctx.path) {
        return;
    }

    ctx.path_templating_enabled = FLB_TRUE;

    ret = azb_resolve_path(&ctx, "demo", 4, NULL, &resolved);
    TEST_CHECK(ret == 0);
    TEST_CHECK(resolved != NULL);

    if (resolved) {
        const char *first_start;
        const char *second_marker;
        const char *second_start;

        first_start = resolved + strlen("multi/");
        second_marker = strstr(first_start, "/data/");
        TEST_CHECK(second_marker != NULL);

        if (second_marker != NULL) {
            size_t first_len;
            size_t second_len;

            first_len = (size_t)(second_marker - first_start);
            TEST_CHECK(first_len == 8);

            second_start = second_marker + strlen("/data/");
            second_len = strlen(second_start);
            TEST_CHECK(second_len == 8);

            if (first_len == 8 && second_len == 8) {
                TEST_CHECK(strncmp(first_start, second_start, 8) == 0);
            }
        }

        TEST_CHECK(strstr(resolved, "$UUID") == NULL);
        flb_sds_destroy(resolved);
    }

    ctx_cleanup(&ctx);
}

void test_resolve_path_empty_result(void)
{
    struct flb_azure_blob ctx;
    flb_sds_t resolved = NULL;
    int ret;

    memset(&ctx, 0, sizeof(ctx));

    ctx.path = flb_sds_create("$TAG[5]");
    TEST_CHECK(ctx.path != NULL);
    if (!ctx.path) {
        return;
    }

    ctx.path_templating_enabled = FLB_TRUE;

    ret = azb_resolve_path(&ctx, "a.b", 3, NULL, &resolved);
    TEST_CHECK(ret == 0);
    TEST_CHECK(resolved != NULL);
    if (resolved) {
        TEST_CHECK(flb_sds_len(resolved) == 0);
        flb_sds_destroy(resolved);
    }

    ctx_cleanup(&ctx);
}

void test_resolve_path_empty_prefix_uri(void)
{
    struct flb_azure_blob ctx;
    flb_sds_t resolved = NULL;
    flb_sds_t uri = NULL;
    int ret;

    memset(&ctx, 0, sizeof(ctx));

    ctx.base_uri = flb_sds_create("https://acct.blob.core.windows.net/");
    ctx.container_name = flb_sds_create("container");
    ctx.path = flb_sds_create("$TAG[5]");

    TEST_CHECK(ctx.base_uri != NULL);
    TEST_CHECK(ctx.container_name != NULL);
    TEST_CHECK(ctx.path != NULL);
    if (!ctx.base_uri || !ctx.container_name || !ctx.path) {
        ctx_cleanup(&ctx);
        return;
    }

    ctx.path_templating_enabled = FLB_TRUE;

    ret = azb_resolve_path(&ctx, "a.b", 3, NULL, &resolved);
    TEST_CHECK(ret == 0);
    TEST_CHECK(resolved != NULL);
    if (!resolved) {
        ctx_cleanup(&ctx);
        return;
    }

    uri = azb_uri_create_blob(&ctx, resolved, "file.log");
    TEST_CHECK(uri != NULL);

    if (uri) {
        TEST_CHECK(strcmp(uri,
                          "https://acct.blob.core.windows.net/container/file.log") == 0);
        flb_sds_destroy(uri);
    }

    flb_sds_destroy(resolved);

    ctx_cleanup(&ctx);
}

void test_blocklist_uri_requires_resolved_prefix(void)
{
    struct flb_azure_blob ctx;
    struct flb_time ts_first;
    struct flb_time ts_second;
    flb_sds_t prefix_first = NULL;
    flb_sds_t prefix_second = NULL;
    flb_sds_t uri_upload = NULL;
    flb_sds_t uri_wrong = NULL;
    flb_sds_t uri_correct = NULL;
    int ret;
    const char *tag = "service.app";
    const char *block_id = "Zmx1ZW50LWJsb2NrLWlk";

    ret = ctx_init_with_path(&ctx, "logs/%S/$UUID", FLB_TRUE);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        return;
    }

    flb_time_set(&ts_first, 100, 0);
    flb_time_set(&ts_second, 200, 0);

    ret = azb_resolve_path(&ctx, tag, (int) strlen(tag), &ts_first, &prefix_first);
    TEST_CHECK(ret == 0 && prefix_first != NULL);

    ret = azb_resolve_path(&ctx, tag, (int) strlen(tag), &ts_second, &prefix_second);
    TEST_CHECK(ret == 0 && prefix_second != NULL);

    if (!(prefix_first && prefix_second)) {
        goto cleanup;
    }

    TEST_CHECK(strcmp(prefix_first, prefix_second) != 0);

    uri_upload = azb_block_blob_uri(&ctx, prefix_first, "blob.log", block_id, 0, NULL);
    TEST_CHECK(uri_upload != NULL);
    if (uri_upload) {
        TEST_CHECK(strstr(uri_upload, prefix_first) != NULL);
    }

    uri_wrong = azb_block_blob_blocklist_uri(&ctx, ctx.path, "blob.log");
    TEST_CHECK(uri_wrong != NULL);
    if (uri_wrong) {
        TEST_CHECK(strstr(uri_wrong, "%S") != NULL);
    }

    uri_correct = azb_block_blob_blocklist_uri(&ctx, prefix_first, "blob.log");
    TEST_CHECK(uri_correct != NULL);
    if (uri_correct) {
        TEST_CHECK(strstr(uri_correct, prefix_first) != NULL);
        if (uri_upload) {
            TEST_CHECK(strcspn(uri_upload, "?") == strcspn(uri_correct, "?"));
            TEST_CHECK(strncmp(uri_upload, uri_correct, strcspn(uri_correct, "?")) == 0);
        }
    }

cleanup:
    if (prefix_first) {
        flb_sds_destroy(prefix_first);
    }
    if (prefix_second) {
        flb_sds_destroy(prefix_second);
    }
    if (uri_upload) {
        flb_sds_destroy(uri_upload);
    }
    if (uri_wrong) {
        flb_sds_destroy(uri_wrong);
    }
    if (uri_correct) {
        flb_sds_destroy(uri_correct);
    }

    ctx_cleanup(&ctx);
}

void test_blocklist_uri_legacy_prefix_fallback(void)
{
    struct flb_azure_blob ctx;
    flb_sds_t uri;
    int ret;

    ret = ctx_init_with_path(&ctx, "static/prefix", FLB_FALSE);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        return;
    }

    uri = azb_block_blob_blocklist_uri(&ctx, NULL, "file.log");
    TEST_CHECK(uri != NULL);
    if (uri) {
        TEST_CHECK(strstr(uri, "static/prefix/file.log") != NULL);
        flb_sds_destroy(uri);
    }

    ctx_cleanup(&ctx);
}

void test_commit_prefix_fallback_static_path(void)
{
    struct flb_azure_blob ctx;
    const char *prefix;

    memset(&ctx, 0, sizeof(ctx));

    ctx.path = flb_sds_create("static/prefix");
    TEST_CHECK(ctx.path != NULL);
    if (ctx.path == NULL) {
        return;
    }

    ctx.path_templating_enabled = FLB_TRUE;

    prefix = azb_commit_prefix_with_fallback(&ctx, NULL);
    TEST_CHECK(prefix == ctx.path);

    ctx_cleanup(&ctx);
}

void test_uri_create_static_prefix_fallback(void)
{
    struct flb_azure_blob ctx;
    flb_sds_t uri;
    int ret;

    ret = ctx_init_with_path(&ctx, "static/prefix", FLB_TRUE);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        return;
    }

    uri = azb_uri_create_blob(&ctx, NULL, "file.log");
    TEST_CHECK(uri != NULL);
    if (uri != NULL) {
        TEST_CHECK(strstr(uri, "static/prefix/file.log") != NULL);
        flb_sds_destroy(uri);
    }

    ctx_cleanup(&ctx);
}

void test_block_blob_commit_requires_suffix(void)
{
    struct flb_azure_blob ctx;
    flb_sds_t uri;
    int ret;

    ret = ctx_init_with_path(&ctx, "logs/%Y/%m/%d", FLB_TRUE);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        return;
    }

    uri = azb_block_blob_uri_commit(&ctx, NULL, "blob.log", 1234, "RANDOM");
    TEST_CHECK(uri != NULL);
    if (uri) {
        TEST_CHECK(strstr(uri, "RANDOM") != NULL);
        flb_sds_destroy(uri);
    }

    uri = azb_block_blob_uri_commit(&ctx, NULL, "blob.log", 1234, NULL);
    TEST_CHECK(uri == NULL);

    ctx_cleanup(&ctx);
}

void test_block_blob_id_uses_sha256_in_fips_mode(void)
{
    struct flb_config config;
    struct flb_azure_blob ctx;
    char *default_id;
    char *fips_id;
    const char *expected_id;

    memset(&config, 0, sizeof(config));
    memset(&ctx, 0, sizeof(ctx));

    ctx.config = &config;

    config.fips_mode_active = FLB_FALSE;
    default_id = azb_block_blob_id_blob(&ctx, "blob/path.log", 1);
    TEST_CHECK(default_id != NULL);
    if (default_id == NULL) {
        return;
    }

    config.fips_mode_active = FLB_TRUE;
    fips_id = azb_block_blob_id_blob(&ctx, "blob/path.log", 1);
    TEST_CHECK(fips_id != NULL);
    if (fips_id == NULL) {
        flb_free(default_id);
        return;
    }

    TEST_CHECK(strlen(default_id) == 64);
    TEST_CHECK(strlen(fips_id) == 64);
    TEST_CHECK(strcmp(default_id, fips_id) != 0);

    expected_id = "NjM1NTgzYjViZjZhMDU4Y2VmNjhkMWNjMjZlM2ZmNzcuZmxiLXBhcnQuMDAwMDAx";
    TEST_CHECK(strcmp(fips_id, expected_id) == 0);

    flb_free(default_id);
    flb_free(fips_id);
}

#ifdef FLB_HAVE_SQLDB
static void check_blob_identity(const struct flb_blob_identity *actual,
                                const struct flb_blob_identity *expected,
                                const char *prefix)
{
    if (prefix) {
        TEST_CHECK(strcmp(prefix, "prefix") == 0);
    }
    TEST_CHECK(actual->valid && actual->dev == expected->dev && actual->ino == expected->ino);
    TEST_CHECK(actual->follow_symlinks == expected->follow_symlinks);
    TEST_CHECK(actual->file_id_size == expected->file_id_size);
    TEST_CHECK(memcmp(actual->file_id, expected->file_id, expected->file_id_size) == 0);
}

static int queue_value(struct flb_sqldb *db, const char *sql)
{
    sqlite3_stmt *stmt;
    int value;

    TEST_ASSERT(sqlite3_prepare_v2(db->handler, sql, -1, &stmt, NULL) == SQLITE_OK);
    TEST_ASSERT(sqlite3_step(stmt) == SQLITE_ROW);
    value = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    return value;
}

static void test_azure_blob_queue_owner(void)
{
    struct flb_config config = {0};
    struct flb_output_instance ins = {0};
    struct flb_azure_blob owner = {0};
    struct flb_azure_blob other = {0};
    struct flb_blob_identity identity = {12, 34, FLB_FALSE, FLB_TRUE, 1, {1}};
    int64_t file_id;
    int64_t part;
#ifndef FLB_SYSTEM_WINDOWS
    char path[] = "/tmp/flb-azure-XXXXXX";
    char lock_path[sizeof(path) + sizeof(".flb-blob.lock")];
    char alias[sizeof(path) + sizeof(".alias")];
    int fd;

    fd = mkstemp(path);
    TEST_ASSERT(fd >= 0);
    close(fd);
#else
    char path[] = ":memory:";
#endif

    mk_list_init(&config.sqldb_list);
    mk_list_init(&config.outputs);
    strcpy(ins.name, "azure_blob.0");
    owner.config = &config;
    owner.ins = &ins;
    owner.real_endpoint = "original";
    other.config = &config;
    other.ins = &ins;
    other.real_endpoint = "changed";

    owner.db = azb_db_open(&owner, path);
    TEST_ASSERT(owner.db != NULL);
    TEST_ASSERT(flb_blob_db_begin(owner.db) == 0);
    file_id = azb_db_file_insert(&owner, "input", "original", "queued", NULL, 3, &identity);
    TEST_ASSERT(file_id > 0);
    TEST_ASSERT(azb_db_file_part_insert(&owner, file_id, 0, 0, 3, &part) == 0);
    TEST_ASSERT(flb_blob_db_finish(owner.db, 0) == 0);
    part = queue_value(owner.db, "SELECT id FROM out_azure_blob_parts");
    TEST_ASSERT(azb_db_file_part_in_progress(&owner, 1, part) == 0);

    /* Reject the competing open before resetting any live claim or destination. */
    TEST_ASSERT(azb_db_open(&other, path) == NULL);
#ifndef FLB_SYSTEM_WINDOWS
    /* The alias has a different lock filename but still refers to this queue. */
    snprintf(alias, sizeof(alias), "%s.alias", path);
    TEST_ASSERT(link(path, alias) == 0);
    TEST_ASSERT(azb_db_open(&other, alias) == NULL);
    TEST_ASSERT(unlink(alias) == 0);
#endif
    TEST_CHECK(queue_value(owner.db, "SELECT destination='original' FROM out_azure_blob_files") == 1);
    TEST_CHECK(queue_value(owner.db, "SELECT in_progress FROM out_azure_blob_parts") == 1);
    azb_db_close(&owner);

    other.db = azb_db_open(&other, path);
    TEST_ASSERT(other.db != NULL);
#ifndef FLB_SYSTEM_WINDOWS
    TEST_CHECK(queue_value(other.db, "SELECT destination='changed' FROM out_azure_blob_files") == 1);
    TEST_CHECK(queue_value(other.db, "SELECT in_progress FROM out_azure_blob_parts") == 0);
#endif
    azb_db_close(&other);
#ifndef FLB_SYSTEM_WINDOWS
    snprintf(lock_path, sizeof(lock_path), "%s.flb-blob.lock", path);
    TEST_CHECK(unlink(lock_path) == 0);
    TEST_CHECK(unlink(path) == 0);
#endif
}

static void test_azure_blob_file_identity(void)
{
    struct flb_config config = {0};
    struct flb_output_instance ins = {0};
    struct flb_azure_blob ctx = {0};
    struct flb_blob_identity expected = {12, UINT64_MAX - 2, FLB_FALSE, FLB_TRUE, 16, {1}};
    struct flb_blob_identity actual;
    const char *legacy = "{\"file_path\":\"backlog\",\"size\":3,\"source\":\"in\"}";
    msgpack_unpacked record;
    size_t offset = 0;
    size_t size;
    size_t bytes;
    char *data;
    int type;
    struct flb_blob_identity invalid;
    int ret;
    struct flb_sqldb *db;
    int64_t inserted;
    int64_t part;
    uint64_t id;
    uint64_t file_id;
    uint64_t part_id;
    uint64_t part_attempts;
    uint64_t file_attempts;
    off_t start;
    off_t end;
    cfl_sds_t path;
    cfl_sds_t destination;
    cfl_sds_t prefix;
    cfl_sds_t source;
    cfl_sds_t parts;
    int abort_state;

    mk_list_init(&config.sqldb_list);
    mk_list_init(&config.outputs);
    strcpy(ins.name, "azure_blob.0");
    ctx.config = &config;
    ctx.ins = &ins;

    expected.file_id[15] = 42;

    /* Migrate a queue from before identity and path prefix were recorded. */
    db = flb_sqldb_open(":memory:", "old", &config);
    TEST_ASSERT(db != NULL);
    ret = flb_sqldb_query(db,
                          "CREATE TABLE out_azure_blob_files (id INTEGER PRIMARY KEY, source TEXT, "
                          "destination TEXT, path TEXT, size INTEGER, created INTEGER, "
                          "delivery_attempts INTEGER DEFAULT 0, aborted INTEGER DEFAULT 0, "
                          "last_delivery_attempt INTEGER DEFAULT 0);"
                          "INSERT INTO out_azure_blob_files(source,destination,path,size,created) "
                          "VALUES('in','out','old',1,0);", NULL, NULL);
    TEST_ASSERT(ret == FLB_OK);
    TEST_ASSERT(flb_sqldb_query(db, SQL_CREATE_AZURE_BLOB_PARTS, NULL, NULL) == FLB_OK);
    ret = flb_sqldb_query(db,
                          "INSERT INTO out_azure_blob_parts(file_id,part_id,offset_start,"
                          "offset_end,in_progress) "
                          "VALUES(1,0,0,1,1); UPDATE out_azure_blob_parts SET uploaded=1;", NULL, NULL);
    TEST_ASSERT(ret == FLB_OK);

    /* A failed upgrade must leave the previous schema usable for another attempt. */
    ret = flb_sqldb_query(db,
                          "CREATE TRIGGER block_upgrade BEFORE UPDATE ON out_azure_blob_parts "
                          "BEGIN SELECT RAISE(ABORT, 'upgrade blocked'); END;", NULL, NULL);
    TEST_ASSERT(ret == FLB_OK);
    TEST_CHECK(flb_blob_db_ensure_identity(db, "out_azure_blob_files", "out_azure_blob_parts") == -1);
    TEST_CHECK(sqlite3_table_column_metadata(db->handler, NULL, "out_azure_blob_files", "dev",
                                             NULL, NULL, NULL, NULL, NULL) == SQLITE_ERROR);
    TEST_ASSERT(flb_sqldb_query(db, "DROP TRIGGER block_upgrade", NULL, NULL) == FLB_OK);

    ctx.db = azb_db_open(&ctx, ":memory:");
    TEST_ASSERT(ctx.db != NULL);
    TEST_ASSERT(azb_db_file_part_get_next(&ctx, &id, &file_id, &part_id, &start, &end,
                                          &part_attempts, &file_attempts, &path,
                                          &destination, &prefix, &actual) == 0);
    TEST_ASSERT(azb_db_file_get_next_aborted(&ctx, &file_id, &file_attempts, &path, &source,
                                            &actual, &abort_state) == 1);
    TEST_CHECK(abort_state == FLB_BLOB_FILE_REJECTED && !actual.valid);
    TEST_CHECK(queue_value(db, "SELECT uploaded FROM out_azure_blob_parts") == 0);
    TEST_CHECK(strcmp(path, "old") == 0);
    cfl_sds_destroy(path);
    cfl_sds_destroy(source);
    TEST_ASSERT(azb_db_file_delete(&ctx, file_id, "old") == 0);

    /* A pre-upgrade backlog event receives the same terminal handling as a legacy row. */
    TEST_ASSERT(flb_pack_json(legacy, strlen(legacy), &data, &bytes, &type, NULL) == 0);
    msgpack_unpacked_init(&record);
    TEST_ASSERT(msgpack_unpack_next(&record, data, bytes, &offset) == MSGPACK_UNPACK_SUCCESS);
    TEST_ASSERT(flb_input_blob_file_get_info(record.data, &source, &path, &size, &actual) == 0);
    TEST_CHECK(!actual.valid && size == 3 && strcmp(path, "backlog") == 0);
    TEST_ASSERT(azb_db_file_insert(&ctx, source, "out", path, NULL, size, &actual) > 0);
    cfl_sds_destroy(path);
    cfl_sds_destroy(source);
    record.data.via.map.size = 2;
    TEST_CHECK(flb_input_blob_file_get_info(record.data, &source, &path, &size, &actual) == -1);
    msgpack_unpacked_destroy(&record);
    flb_free(data);
    TEST_ASSERT(azb_db_file_get_next_aborted(&ctx, &file_id, &file_attempts, &path, &source,
                                            &actual, &abort_state) == 1);
    TEST_CHECK(abort_state == FLB_BLOB_FILE_REJECTED && !actual.valid && strcmp(path, "backlog") == 0);
    TEST_ASSERT(azb_db_file_delete(&ctx, file_id, path) == 0);
    cfl_sds_destroy(path);
    cfl_sds_destroy(source);

    /* A later bind failure must roll back earlier records and their parts. */
    TEST_ASSERT(flb_blob_db_begin(ctx.db) == 0);
    inserted = azb_db_file_insert(&ctx, "in", "out", "earlier", "prefix", 3, &expected);
    TEST_ASSERT(inserted > 0);
    TEST_ASSERT(azb_db_file_part_insert(&ctx, inserted, 0, 0, 3, &part) == 0);
    invalid = expected;
    invalid.file_id_size = 0;
    inserted = azb_db_file_insert(&ctx, "in", "out", "new", "prefix", 3, &invalid);
    TEST_CHECK(inserted == -1);
    TEST_CHECK(flb_blob_db_finish(ctx.db, inserted < 0 ? -1 : 0) == -1);
    TEST_CHECK(queue_value(db, "SELECT count(*) FROM out_azure_blob_files") == 0);
    TEST_CHECK(queue_value(db, "SELECT count(*) FROM out_azure_blob_parts") == 0);

    TEST_ASSERT(flb_blob_db_begin(ctx.db) == 0);
    inserted = azb_db_file_insert(&ctx, "in", "out", "new", "prefix", 3, &expected);
    TEST_ASSERT(inserted > 0);
    TEST_ASSERT(azb_db_file_part_insert(&ctx, inserted, 0, 0, 3, &part) == 0);
    TEST_ASSERT(flb_blob_db_finish(ctx.db, 0) == 0);
    TEST_ASSERT(azb_db_file_part_get_next(&ctx, &id, &file_id, &part_id, &start, &end,
                                          &part_attempts, &file_attempts, &path,
                                          &destination, &prefix, &actual) == 1);
    TEST_ASSERT(prefix != NULL);
    check_blob_identity(&actual, &expected, prefix);
    cfl_sds_destroy(path);
    cfl_sds_destroy(destination);
    cfl_sds_destroy(prefix);

    /* The part write must roll back the file count, and vice versa. */
    ret = flb_sqldb_query(db, "CREATE TRIGGER block_part BEFORE UPDATE OF delivery_attempts "
                          "ON out_azure_blob_parts BEGIN SELECT RAISE(ABORT, 'part blocked'); END;",
                          NULL, NULL);
    TEST_ASSERT(ret == FLB_OK);
    TEST_CHECK(azb_db_record_attempt(&ctx, file_id, part_id, 0) == -1);
    TEST_CHECK(queue_value(db, "SELECT delivery_attempts FROM out_azure_blob_files") == 0);
    TEST_CHECK(queue_value(db, "SELECT delivery_attempts FROM out_azure_blob_parts") == 0);
    ret = flb_sqldb_query(db, "DROP TRIGGER block_part;"
                          "CREATE TRIGGER block_file BEFORE UPDATE OF delivery_attempts "
                          "ON out_azure_blob_files BEGIN SELECT RAISE(IGNORE); END;", NULL, NULL);
    TEST_ASSERT(ret == FLB_OK);
    TEST_CHECK(azb_db_record_attempt(&ctx, file_id, part_id, 0) == -1);
    TEST_CHECK(queue_value(db, "SELECT delivery_attempts FROM out_azure_blob_parts") == 0);
    TEST_ASSERT(flb_sqldb_query(db, "DROP TRIGGER block_file", NULL, NULL) == FLB_OK);
    TEST_ASSERT(azb_db_record_attempt(&ctx, file_id, part_id, 0) == 0);
    TEST_ASSERT(azb_db_record_attempt(&ctx, file_id, part_id, 1) == 0);
    TEST_CHECK(queue_value(db, "SELECT delivery_attempts FROM out_azure_blob_files") == 1);
    TEST_CHECK(queue_value(db, "SELECT delivery_attempts FROM out_azure_blob_parts") == 2);
    TEST_ASSERT(azb_db_file_part_uploaded(&ctx, id) == 0);

    /* A late worker cannot convert local read exhaustion to remote failure. */
    TEST_ASSERT(azb_db_file_set_aborted_state(&ctx, file_id, FLB_BLOB_FILE_READ_FAILED) == 0);
    TEST_ASSERT(azb_db_file_set_aborted_state(&ctx, file_id, 1) == 0);
    ret = flb_sqldb_query(db, "CREATE TRIGGER block_reset BEFORE UPDATE OF aborted "
                          "ON out_azure_blob_files BEGIN SELECT RAISE(ABORT, 'reset blocked'); END;",
                          NULL, NULL);
    TEST_ASSERT(ret == FLB_OK);
    TEST_CHECK(azb_db_file_reset_upload_states(&ctx, file_id) == -1);
    TEST_CHECK(queue_value(db, "SELECT delivery_attempts FROM out_azure_blob_parts") == 2);
    TEST_CHECK(queue_value(db, "SELECT uploaded FROM out_azure_blob_parts") == 1);
    TEST_ASSERT(azb_db_file_get_next_aborted(&ctx, &file_id, &file_attempts, &path, &source,
                                            &actual, &abort_state) == 1);
    TEST_CHECK(abort_state == FLB_BLOB_FILE_READ_FAILED && file_attempts == 1);
    cfl_sds_destroy(path);
    cfl_sds_destroy(source);
    TEST_ASSERT(flb_sqldb_query(db, "DROP TRIGGER block_reset", NULL, NULL) == FLB_OK);
    TEST_ASSERT(azb_db_file_reset_upload_states(&ctx, file_id) == 0);
    TEST_CHECK(queue_value(db, "SELECT aborted FROM out_azure_blob_files") == 0);
    TEST_CHECK(queue_value(db, "SELECT delivery_attempts FROM out_azure_blob_parts") == 0);
    TEST_CHECK(queue_value(db, "SELECT uploaded FROM out_azure_blob_parts") == 0);
    TEST_ASSERT(azb_db_file_part_uploaded(&ctx, id) == 0);
    TEST_ASSERT(flb_sqldb_query(db, "UPDATE out_azure_blob_files SET last_delivery_attempt=1",
                                NULL, NULL) == FLB_OK);
    TEST_ASSERT(azb_db_file_part_in_progress(&ctx, 1, id) == 0);
    TEST_CHECK(azb_db_file_get_next_stale(&ctx, &file_id) == 0);
    TEST_ASSERT(azb_db_file_part_in_progress(&ctx, 0, id) == 0);
    TEST_ASSERT(azb_db_file_get_next_stale(&ctx, &file_id) == 1);

    /* Matching destinations keep completed parts. Changed destinations must
     * restart, even when every old block was ready to commit. */
    azb_db_close(&ctx);
    ctx.real_endpoint = "other";
    ret = flb_sqldb_query(db, "CREATE TRIGGER skip_part BEFORE UPDATE OF uploaded "
                          "ON out_azure_blob_parts BEGIN SELECT RAISE(IGNORE); END;",
                          NULL, NULL);
    TEST_ASSERT(ret == FLB_OK);
    TEST_ASSERT(azb_db_open(&ctx, ":memory:") == NULL);
    TEST_CHECK(queue_value(db, "SELECT destination='out' FROM out_azure_blob_files") == 1);
    TEST_CHECK(queue_value(db, "SELECT uploaded FROM out_azure_blob_parts") == 1);
    ret = flb_sqldb_query(db, "DROP TRIGGER skip_part; CREATE TRIGGER skip_file "
                          "BEFORE UPDATE OF destination ON out_azure_blob_files "
                          "BEGIN SELECT RAISE(IGNORE); END;", NULL, NULL);
    TEST_ASSERT(ret == FLB_OK);
    TEST_ASSERT(azb_db_open(&ctx, ":memory:") == NULL);
    TEST_CHECK(queue_value(db, "SELECT destination='out' FROM out_azure_blob_files") == 1);
    TEST_CHECK(queue_value(db, "SELECT uploaded FROM out_azure_blob_parts") == 1);
    TEST_ASSERT(flb_sqldb_query(db, "DROP TRIGGER skip_file", NULL, NULL) == FLB_OK);

    ctx.db = azb_db_open(&ctx, ":memory:");
    TEST_ASSERT(ctx.db != NULL);
    TEST_ASSERT(azb_db_file_oldest_ready(&ctx, &file_id, &path, &parts, &source,
                                         &prefix, &actual) == 0);
    TEST_ASSERT(azb_db_file_part_get_next(&ctx, &id, &file_id, &part_id, &start, &end,
                                          &part_attempts, &file_attempts, &path,
                                          &destination, &prefix, &actual) == 1);
    TEST_CHECK(strcmp(destination, "other") == 0 && part_attempts == 0 && file_attempts == 0);
    TEST_ASSERT(prefix != NULL);
    check_blob_identity(&actual, &expected, prefix);
    cfl_sds_destroy(path);
    cfl_sds_destroy(destination);
    cfl_sds_destroy(prefix);
    TEST_ASSERT(azb_db_file_part_uploaded(&ctx, id) == 0);
    azb_db_close(&ctx);
    ctx.db = azb_db_open(&ctx, ":memory:");
    TEST_ASSERT(ctx.db != NULL);
    TEST_ASSERT(azb_db_file_oldest_ready(&ctx, &file_id, &path, &parts, &source,
                                         &prefix, &actual) == 1);
    TEST_ASSERT(prefix != NULL);
    check_blob_identity(&actual, &expected, prefix);
    cfl_sds_destroy(path);
    cfl_sds_destroy(parts);
    cfl_sds_destroy(source);
    cfl_sds_destroy(prefix);

    TEST_ASSERT(azb_db_file_set_aborted_state(&ctx, file_id, 1) == 0);
    TEST_ASSERT(azb_db_file_get_next_aborted(&ctx, &file_id, &file_attempts, &path, &source,
                                            &actual, &abort_state) == 1);
    TEST_CHECK(abort_state == 1);
    check_blob_identity(&actual, &expected, NULL);
    cfl_sds_destroy(path);
    cfl_sds_destroy(source);

    /* A second worker finishing a failed request cannot downgrade a rejection. */
    TEST_ASSERT(azb_db_file_set_aborted_state(&ctx, file_id, FLB_BLOB_FILE_REJECTED) == 0);
    TEST_ASSERT(azb_db_file_set_aborted_state(&ctx, file_id, 1) == 0);
    TEST_ASSERT(azb_db_file_set_aborted_state(&ctx, file_id, 0) == 0);
    TEST_ASSERT(azb_db_file_get_next_aborted(&ctx, &file_id, &file_attempts, &path, &source,
                                            &actual, &abort_state) == 1);
    TEST_CHECK(abort_state == FLB_BLOB_FILE_REJECTED);
    TEST_CHECK(queue_value(db, "SELECT uploaded FROM out_azure_blob_parts") == 1);
    check_blob_identity(&actual, &expected, NULL);
    cfl_sds_destroy(path);
    cfl_sds_destroy(source);
    /* Restart after rejection but before the previous worker released its claim. */
    TEST_ASSERT(azb_db_file_part_in_progress(&ctx, 1, id) == 0);
    TEST_ASSERT(flb_blob_db_ensure_identity(db, "out_azure_blob_files", "out_azure_blob_parts") == 0);
    TEST_ASSERT(azb_db_file_get_next_aborted(&ctx, &file_id, &file_attempts, &path, &source,
                                            &actual, &abort_state) == 1);
    TEST_CHECK(abort_state == FLB_BLOB_FILE_REJECTED);
    TEST_CHECK(queue_value(db, "SELECT uploaded FROM out_azure_blob_parts") == 0);
    check_blob_identity(&actual, &expected, NULL);
    cfl_sds_destroy(path);
    cfl_sds_destroy(source);
    /* Reconciliation must agree with the decoder before committing parts. */
    TEST_ASSERT(flb_sqldb_query(db, "UPDATE out_azure_blob_files SET aborted=0, follow_symlinks=2;"
                                "UPDATE out_azure_blob_parts SET uploaded=1", NULL, NULL) == FLB_OK);
    TEST_ASSERT(flb_blob_db_ensure_identity(db, "out_azure_blob_files", "out_azure_blob_parts") == 0);
    TEST_ASSERT(azb_db_file_get_next_aborted(&ctx, &file_id, &file_attempts, &path, &source,
                                            &actual, &abort_state) == 1);
    TEST_CHECK(abort_state == FLB_BLOB_FILE_REJECTED && !actual.valid);
    TEST_CHECK(queue_value(db, "SELECT uploaded FROM out_azure_blob_parts") == 0);
    cfl_sds_destroy(path);
    cfl_sds_destroy(source);
    azb_db_close(&ctx);
    flb_sqldb_close(db);
}
#endif

TEST_LIST = {
#ifdef FLB_HAVE_SQLDB
    {"azure_blob_queue_owner", test_azure_blob_queue_owner},
    {"azure_blob_file_identity", test_azure_blob_file_identity},
#endif
    {"resolve_path_basic_tag", test_resolve_path_basic_tag},
    {"resolve_path_custom_delimiter", test_resolve_path_custom_delimiter},
    {"resolve_path_time_tokens", test_resolve_path_time_tokens},
    {"resolve_path_uuid_token", test_resolve_path_uuid_token},
    {"resolve_path_multiple_uuid_tokens", test_resolve_path_multiple_uuid_tokens},
    {"resolve_path_empty_result", test_resolve_path_empty_result},
    {"resolve_path_empty_prefix_uri", test_resolve_path_empty_prefix_uri},
    {"blocklist_uri_requires_resolved_prefix", test_blocklist_uri_requires_resolved_prefix},
    {"blocklist_uri_legacy_prefix_fallback", test_blocklist_uri_legacy_prefix_fallback},
    {"commit_prefix_fallback_static_path", test_commit_prefix_fallback_static_path},
    {"uri_create_static_prefix_fallback", test_uri_create_static_prefix_fallback},
    {"block_blob_commit_requires_suffix", test_block_blob_commit_requires_suffix},
    {"block_blob_id_uses_sha256_in_fips_mode", test_block_blob_id_uses_sha256_in_fips_mode},
    {0}
};
