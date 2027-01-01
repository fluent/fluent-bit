/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_sds.h>
#include "flb_tests_runtime.h"
#include <sys/stat.h>
#include <sys/types.h>
/*
 * The template key type test ingests its record through in_forward on a unix
 * socket. FLB_RT_OUT_FILE_IN_FORWARD is set by the build when that plugin
 * is enabled.
 */
#if defined(FLB_HAVE_UNIX_SOCKET) && defined(FLB_RT_OUT_FILE_IN_FORWARD)
#define FLB_RT_OUT_FILE_FORWARD_TESTS
#endif

#ifdef FLB_RT_OUT_FILE_FORWARD_TESTS
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_socket.h>
#include <msgpack.h>
#include <sys/socket.h>
#include <sys/un.h>
#endif

/* MSVC does not provide the POSIX S_ISDIR() macro */
#ifndef S_ISDIR
#define S_ISDIR(mode) (((mode) & S_IFMT) == S_IFDIR)
#endif

/* Test data */
#include "data/common/json_invalid.h" /* JSON_INVALID */
#include "data/common/json_long.h"    /* JSON_LONG    */
#include "data/common/json_small.h"   /* JSON_SMALL   */

/* Test functions */
void flb_test_file_json_invalid(void);
void flb_test_file_json_long(void);
void flb_test_file_json_small(void);
void flb_test_file_format_csv(void);
void flb_test_file_format_ltsv(void);
void flb_test_file_format_invalid(void);
void flb_test_file_format_out_file(void);
void flb_test_file_path_file(void);
void flb_test_file_path(void);
void flb_test_file_delim_csv(void);
void flb_test_file_delim_ltsv(void);
void flb_test_file_label_delim(void);
void flb_test_file_delim_custom(void);
void flb_test_file_label_delim_custom(void);
void flb_test_file_template(void);
#ifdef FLB_RT_OUT_FILE_FORWARD_TESTS
void flb_test_file_template_key_types(void);
#endif
void flb_test_file_mkdir(void);
void flb_test_file_mkdir_hardened(void);
void flb_test_file_mkdir_nested(void);
void flb_test_file_literal_percent(void);
void flb_test_file_dynamic_path_file(void);
void flb_test_file_dynamic_path_file_hardened(void);
void flb_test_file_dynamic_timestamp(void);
void flb_test_file_dynamic_percent_values(void);
void flb_test_file_dynamic_requires_fallback(void);
void flb_test_file_dynamic_missing_fallback(void);
void flb_test_file_dynamic_unsafe_fallback(void);
void flb_test_file_dynamic_windows_unsafe_fallback(void);
void flb_test_file_dynamic_path_traversal_fallback(void);
#ifdef FLB_SYSTEM_WINDOWS
void flb_test_file_dynamic_windows_path_root(void);
#endif
void flb_test_file_dynamic_limit_fallback(void);
void flb_test_file_tag_limit_fallback(void);

void flb_test_file_tag_escape(void);

/* Test list */
TEST_LIST = {
    {"tag_escape", flb_test_file_tag_escape},
    {"path",            flb_test_file_path},
    {"path_file",       flb_test_file_path_file},
    {"mkdir",           flb_test_file_mkdir},
    {"mkdir_hardened", flb_test_file_mkdir_hardened},
    {"mkdir_nested",    flb_test_file_mkdir_nested},
    {"literal_percent", flb_test_file_literal_percent},
    {"dynamic_path_file", flb_test_file_dynamic_path_file},
    {"dynamic_path_file_hardened", flb_test_file_dynamic_path_file_hardened},
    {"dynamic_timestamp", flb_test_file_dynamic_timestamp},
    {"dynamic_percent_values", flb_test_file_dynamic_percent_values},
    {"dynamic_requires_fallback", flb_test_file_dynamic_requires_fallback},
    {"dynamic_missing_fallback", flb_test_file_dynamic_missing_fallback},
    {"dynamic_unsafe_fallback", flb_test_file_dynamic_unsafe_fallback},
    {"dynamic_windows_unsafe_fallback", flb_test_file_dynamic_windows_unsafe_fallback},
    {"dynamic_path_traversal_fallback", flb_test_file_dynamic_path_traversal_fallback},
#ifdef FLB_SYSTEM_WINDOWS
    {"dynamic_windows_path_root", flb_test_file_dynamic_windows_path_root},
#endif
    {"dynamic_limit_fallback", flb_test_file_dynamic_limit_fallback},
    {"tag_limit_fallback", flb_test_file_tag_limit_fallback},
    {"template",        flb_test_file_template},
#ifdef FLB_RT_OUT_FILE_FORWARD_TESTS
    {"template_key_types", flb_test_file_template_key_types},
#endif
    {"delimiter_ltsv",  flb_test_file_delim_ltsv},
    {"delimiter_csv",   flb_test_file_delim_csv},
    {"label_delimiter", flb_test_file_label_delim},
    {"delimiter_custom", flb_test_file_delim_custom},
    {"label_delimiter_custom", flb_test_file_label_delim_custom},
    {"json_invalid",    flb_test_file_json_invalid   },
    {"json_long",       flb_test_file_json_long      },
    {"json_small",      flb_test_file_json_small     },
    {"format_csv",      flb_test_file_format_csv     },
    {"format_ltsv",     flb_test_file_format_ltsv    },
    {"format_invalid",  flb_test_file_format_invalid },
    {"format_out_file", flb_test_file_format_out_file},

    {NULL, NULL}
};


#define TEST_LOGFILE "flb_test_file_dummy.log"
#define TEST_LOGPATH "out_file"
#define TEST_TIMEOUT 5

static int set_dynamic_path(flb_ctx_t *ctx, int out_ffd, const char *pattern)
{
#ifdef FLB_SYSTEM_WINDOWS
    char path[PATH_MAX];

    if (_fullpath(path, pattern, sizeof(path)) == NULL) {
        return -1;
    }
    pattern = path;
    return flb_output_set(ctx, out_ffd, "path", pattern,
                          "windows.absolute_dynamic_path", "true", NULL);
#else
    return flb_output_set(ctx, out_ffd, "path", pattern, NULL);
#endif
}

void flb_test_file_json_invalid(void)
{
    int i;
    int ret;
    int bytes;
    char *p = (char *) JSON_INVALID;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < (int) sizeof(JSON_INVALID) - 1; i++) {
        bytes = flb_lib_push(ctx, in_ffd, p + i, 1);
        TEST_CHECK(bytes == 1);
    }

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp == NULL);
    if (fp != NULL) {
        fclose(fp);
        remove(TEST_LOGFILE);
    }
}

/* It writes a very long JSON map (> 100KB) byte by byte */
void flb_test_file_json_long(void)
{
    int i;
    int ret;
    int bytes;
    char *p = (char *) JSON_LONG;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < (int) sizeof(JSON_LONG) - 1; i++) {
        bytes = flb_lib_push(ctx, in_ffd, p + i, 1);
        TEST_CHECK(bytes == 1);
    }

    ret = wait_for_file(TEST_LOGFILE, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        fclose(fp);
        remove(TEST_LOGFILE);
    }
}

void flb_test_file_json_small(void)
{
    int i;
    int ret;
    int bytes;
    char *p = (char *) JSON_SMALL;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < (int) sizeof(JSON_SMALL) - 1; i++) {
        bytes = flb_lib_push(ctx, in_ffd, p + i, 1);
        TEST_CHECK(bytes == 1);
    }

    ret = wait_for_file(TEST_LOGFILE, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        fclose(fp);
        remove(TEST_LOGFILE);
    }
}

void flb_test_file_format_csv(void)
{
    int i;
    int ret;
    int bytes;
    char *p = (char *) JSON_SMALL;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);
    flb_output_set(ctx, out_ffd, "format", "csv", NULL);
    flb_output_set(ctx, out_ffd, "delimiter", "comma", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < (int) sizeof(JSON_SMALL) - 1; i++) {
        bytes = flb_lib_push(ctx, in_ffd, p + i, 1);
        TEST_CHECK(bytes == 1);
    }

    ret = wait_for_file(TEST_LOGFILE, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        fclose(fp);
        remove(TEST_LOGFILE);
    }
}

void flb_test_file_format_ltsv(void)
{
    int i;
    int ret;
    int bytes;
    char *p = (char *) JSON_SMALL;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);
    flb_output_set(ctx, out_ffd, "format", "ltsv", NULL);
    flb_output_set(ctx, out_ffd, "delimiter", "tab", NULL);
    flb_output_set(ctx, out_ffd, "label_delimiter", "comma", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < (int) sizeof(JSON_SMALL) - 1; i++) {
        bytes = flb_lib_push(ctx, in_ffd, p + i, 1);
        TEST_CHECK(bytes == 1);
    }

    ret = wait_for_file(TEST_LOGFILE, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        fclose(fp);
        remove(TEST_LOGFILE);
    }
}

/* https://github.com/fluent/fluent-bit/issues/4152 */
void flb_test_file_format_out_file(void)
{
    int i;
    int ret;
    int bytes;
    char *p = (char *) JSON_SMALL;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);
    flb_output_set(ctx, out_ffd, "format", "out_file", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < (int) sizeof(JSON_SMALL) - 1; i++) {
        bytes = flb_lib_push(ctx, in_ffd, p + i, 1);
        TEST_CHECK(bytes == 1);
    }

    ret = wait_for_file(TEST_LOGFILE, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        fclose(fp);
        remove(TEST_LOGFILE);
    }
}

void flb_test_file_format_invalid(void)
{
    int ret;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "off", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);
    flb_output_set(ctx, out_ffd, "format", "xxx", NULL);
    flb_output_set(ctx, out_ffd, "delimiter", "yyy", NULL);
    flb_output_set(ctx, out_ffd, "label_delimiter", "zzz", NULL);

    ret = flb_start(ctx);
    if (!TEST_CHECK(ret != 0)) {
        TEST_MSG("invalid format should be error");

        flb_stop(ctx);
        flb_destroy(ctx);
        fp = fopen(TEST_LOGFILE, "r");
        TEST_CHECK(fp != NULL);
        if (fp != NULL) {
            fclose(fp);
            remove(TEST_LOGFILE);
        }
    }
    else {
        flb_destroy(ctx);
    }
}

void flb_test_file_path(void)
{
    int i;
    int ret;
    int bytes;
    char *p = (char *) JSON_LONG;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;
    flb_sds_t path;
    flb_sds_t file;

    file = flb_sds_create("test");
    if (!TEST_CHECK(file != NULL)) {
        TEST_MSG("flb_sds_create failed");
        return;
    }

    path = flb_sds_create_size(256);
    if (!TEST_CHECK(path != NULL)) {
        TEST_MSG("flb_sds_create_size failed");
        flb_sds_destroy(file);
        return;
    }
    flb_sds_printf(&path, "%s/%s", TEST_LOGPATH, file);

    remove(path);
    flb_test_rmdir(TEST_LOGPATH);
    ret = flb_test_mkdir(TEST_LOGPATH);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("mkdir failed:path=%s errno=%d",TEST_LOGPATH, errno);
        flb_sds_destroy(path);
        flb_sds_destroy(file);
        return;
    }

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", file, NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "path", TEST_LOGPATH, NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < (int) sizeof(JSON_LONG) - 1; i++) {
        bytes = flb_lib_push(ctx, in_ffd, p + i, 1);
        TEST_CHECK(bytes == 1);
    }

    ret = wait_for_file(path, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(path, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        fclose(fp);
        remove(path);
    }
    flb_sds_destroy(path);
    flb_sds_destroy(file);
    flb_test_rmdir(TEST_LOGPATH);
}

void flb_test_file_path_file(void)
{
    int i;
    int ret;
    int bytes;
    char *p = (char *) JSON_LONG;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;
    flb_sds_t path;

    path = flb_sds_create_size(256);
    if (!TEST_CHECK(path != NULL)) {
        TEST_MSG("flb_sds_create_size failed");
        return;
    }
    flb_sds_printf(&path, "%s/%s", TEST_LOGPATH, TEST_LOGFILE);

    remove(path);
    flb_test_rmdir(TEST_LOGPATH);
    ret = flb_test_mkdir(TEST_LOGPATH);
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("mkdir failed:path=%s errno=%d",TEST_LOGPATH, errno);
        flb_sds_destroy(path);
        return;
    }

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);
    flb_output_set(ctx, out_ffd, "path", TEST_LOGPATH, NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < (int) sizeof(JSON_LONG) - 1; i++) {
        bytes = flb_lib_push(ctx, in_ffd, p + i, 1);
        TEST_CHECK(bytes == 1);
    }

    ret = wait_for_file(path, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(path, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        fclose(fp);
        remove(path);
    }
    flb_sds_destroy(path);
    flb_test_rmdir(TEST_LOGPATH);
}

#define JSON_BASIC "[1448403340,{\"key1\":\"val1\", \"key2\":\"val2\"}]"
#define JSON_DYNAMIC \
    "[1448403340,{\"proxy_name\":\"proxy1\", \"hostname\":\"host1\"}]" \
    "[1448403341,{\"proxy_name\":\"proxy2\", \"hostname\":\"host2\"}]"
#define JSON_DYNAMIC_MISSING "[1448403340,{\"proxy_name\":\"proxy1\"}]"
#define JSON_DYNAMIC_UNSAFE "[1448403340,{\"hostname\":\"../escape.log\"}]"
#define JSON_DYNAMIC_WINDOWS_UNSAFE "[1448403340,{\"hostname\":\"host:one.log\"}]"
#define JSON_DYNAMIC_PATH_TRAVERSAL "[1448403340,{\"proxy_name\":\"..\"}]"
#define JSON_DYNAMIC_LIMIT \
    "[1448403340,{\"hostname\":\"host1\"}]" \
    "[1448403341,{\"hostname\":\"host2\"}]"
#define JSON_DYNAMIC_PERCENT "[1448403340,{\"proxy_name\":\"proxy%m\"}]"

void flb_test_file_literal_percent(void)
{
    int ret;
    int bytes;
    char *p = JSON_BASIC;
    char file[256];
    char fallback[256];
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    snprintf(file, sizeof(file), "%s/metrics%%used.log", TEST_LOGPATH);
    snprintf(fallback, sizeof(fallback), "%s/fallback.log", TEST_LOGPATH);
    remove(file);
    remove(fallback);
    flb_test_rmdir(TEST_LOGPATH);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "file", "metrics%used.log", NULL);
    flb_output_set(ctx, out_ffd, "fallback_path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "fallback_file", "fallback.log", NULL);
    flb_output_set(ctx, out_ffd, "mkdir", "true", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));
    ret = wait_for_file(file, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(file, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        fclose(fp);
    }
    TEST_CHECK(access(fallback, F_OK) != 0);
    remove(file);
    remove(fallback);
    flb_test_rmdir(TEST_LOGPATH);
}

static void test_file_dynamic_path_file_policy(const char *follow_symlinks)
{
    int ret;
    int bytes;
    char *p = JSON_DYNAMIC;
    char path1[256];
    char path2[256];
    char tag_dir[256];
    char dir1[256];
    char dir2[256];
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    snprintf(tag_dir, sizeof(tag_dir), "%s/test", TEST_LOGPATH);
    snprintf(dir1, sizeof(dir1), "%s/proxy1", tag_dir);
    snprintf(dir2, sizeof(dir2), "%s/proxy2", tag_dir);
    snprintf(path1, sizeof(path1), "%s/file.20151124", dir1);
    snprintf(path2, sizeof(path2), "%s/file.20151124", dir2);
    remove(path1);
    remove(path2);
    flb_test_rmdir(dir1);
    flb_test_rmdir(dir2);
    flb_test_rmdir(tag_dir);
    flb_test_rmdir(TEST_LOGPATH);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1",
                    "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    TEST_CHECK(set_dynamic_path(ctx, out_ffd, TEST_LOGPATH "/$TAG/$proxy_name") == 0);
    flb_output_set(ctx, out_ffd, "file", "file.%Y%m%d", NULL);
    flb_output_set(ctx, out_ffd, "enable_strftime", "true", NULL);
    flb_output_set(ctx, out_ffd, "fallback_path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "fallback_file", "metrics.log", NULL);
    flb_output_set(ctx, out_ffd, "mkdir", "true", NULL);
    flb_output_set(ctx, out_ffd, "follow_symlinks", follow_symlinks, NULL);
    flb_output_set(ctx, out_ffd, "format", "plain", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));

    ret = wait_for_file(path1, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);
    ret = wait_for_file(path2, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    remove(path1);
    remove(path2);
    flb_test_rmdir(dir1);
    flb_test_rmdir(dir2);
    flb_test_rmdir(tag_dir);
    flb_test_rmdir(TEST_LOGPATH);
}

void flb_test_file_dynamic_path_file(void)
{
    test_file_dynamic_path_file_policy("true");
}

void flb_test_file_dynamic_path_file_hardened(void)
{
    test_file_dynamic_path_file_policy("false");
}

void flb_test_file_dynamic_timestamp(void)
{
    int ret;
    int bytes;
    char *p = JSON_BASIC;
    char path[256];
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    snprintf(path, sizeof(path), "%s/events.20151124.log", TEST_LOGPATH);
    remove(path);
    flb_test_rmdir(TEST_LOGPATH);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1",
                    "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "file", "events.%Y%m%d.log", NULL);
    flb_output_set(ctx, out_ffd, "enable_strftime", "true", NULL);
    flb_output_set(ctx, out_ffd, "fallback_path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "fallback_file", "fallback.log", NULL);
    flb_output_set(ctx, out_ffd, "mkdir", "true", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));

    ret = wait_for_file(path, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    remove(path);
    flb_test_rmdir(TEST_LOGPATH);
}

void flb_test_file_dynamic_percent_values(void)
{
    int ret;
    int bytes;
    char *p = JSON_DYNAMIC_PERCENT;
    char path[256];
    char proxy_dir[256];
    char tag_dir[256];
    char year_dir[256];
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    snprintf(year_dir, sizeof(year_dir), "%s/2015", TEST_LOGPATH);
    snprintf(tag_dir, sizeof(tag_dir), "%s/test%%d", year_dir);
    snprintf(proxy_dir, sizeof(proxy_dir), "%s/proxy%%m", tag_dir);
    snprintf(path, sizeof(path), "%s/file.20151124", proxy_dir);
    remove(path);
    flb_test_rmdir(proxy_dir);
    flb_test_rmdir(tag_dir);
    flb_test_rmdir(year_dir);
    flb_test_rmdir(TEST_LOGPATH);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1",
                    "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test%d", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", NULL);
    flb_output_set(ctx, out_ffd, "path",
                   TEST_LOGPATH "/%Y/$TAG/$proxy_name", NULL);
    flb_output_set(ctx, out_ffd, "file", "file.%Y%m%d", NULL);
    flb_output_set(ctx, out_ffd, "enable_strftime", "true", NULL);
    flb_output_set(ctx, out_ffd, "fallback_path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "fallback_file", "fallback.log", NULL);
    flb_output_set(ctx, out_ffd, "mkdir", "true", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));
    ret = wait_for_file(path, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    remove(path);
    flb_test_rmdir(proxy_dir);
    flb_test_rmdir(tag_dir);
    flb_test_rmdir(year_dir);
    flb_test_rmdir(TEST_LOGPATH);
}

void flb_test_file_dynamic_requires_fallback(void)
{
    int ret;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "off", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "file", "$hostname.log", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret != 0);

    if (ret == 0) {
        flb_stop(ctx);
    }
    flb_destroy(ctx);
}

void flb_test_file_dynamic_missing_fallback(void)
{
    int ret;
    int bytes;
    char *p = JSON_DYNAMIC_MISSING;
    char fallback[256];
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    snprintf(fallback, sizeof(fallback), "%s/fallback.log", TEST_LOGPATH);
    remove(fallback);
    flb_test_rmdir(TEST_LOGPATH);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "file", "$hostname.log", NULL);
    flb_output_set(ctx, out_ffd, "on_missing_field", "fallback", NULL);
    flb_output_set(ctx, out_ffd, "fallback_path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "fallback_file", "fallback.log", NULL);
    flb_output_set(ctx, out_ffd, "mkdir", "true", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));
    ret = wait_for_file(fallback, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    remove(fallback);
    flb_test_rmdir(TEST_LOGPATH);
}

void flb_test_file_dynamic_unsafe_fallback(void)
{
    int ret;
    int bytes;
    char *p = JSON_DYNAMIC_UNSAFE;
    char fallback[256];
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    snprintf(fallback, sizeof(fallback), "%s/fallback.log", TEST_LOGPATH);
    remove(fallback);
    remove("escape.log");
    flb_test_rmdir(TEST_LOGPATH);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "file", "$hostname", NULL);
    flb_output_set(ctx, out_ffd, "on_missing_field", "fallback", NULL);
    flb_output_set(ctx, out_ffd, "fallback_path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "fallback_file", "fallback.log", NULL);
    flb_output_set(ctx, out_ffd, "mkdir", "true", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));
    ret = wait_for_file(fallback, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    TEST_CHECK(access("escape.log", F_OK) != 0);
    remove(fallback);
    flb_test_rmdir(TEST_LOGPATH);
}

void flb_test_file_dynamic_windows_unsafe_fallback(void)
{
    int ret;
    int bytes;
    char *p = JSON_DYNAMIC_WINDOWS_UNSAFE;
    char fallback[256];
    char unsafe[256];
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    snprintf(fallback, sizeof(fallback), "%s/fallback.log", TEST_LOGPATH);
    snprintf(unsafe, sizeof(unsafe), "%s/host:one.log", TEST_LOGPATH);
    remove(fallback);
    remove(unsafe);
    flb_test_rmdir(TEST_LOGPATH);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "file", "$hostname", NULL);
    flb_output_set(ctx, out_ffd, "on_missing_field", "fallback", NULL);
    flb_output_set(ctx, out_ffd, "fallback_path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "fallback_file", "fallback.log", NULL);
    flb_output_set(ctx, out_ffd, "mkdir", "true", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));
    ret = wait_for_file(fallback, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    TEST_CHECK(access(unsafe, F_OK) != 0);
    remove(fallback);
    remove(unsafe);
    flb_test_rmdir(TEST_LOGPATH);
}

void flb_test_file_dynamic_limit_fallback(void)
{
    int ret;
    int bytes;
    char *p = JSON_DYNAMIC_LIMIT;
    char first[256];
    char overflow[256];
    char second[256];
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    snprintf(first, sizeof(first), "%s/host1.log", TEST_LOGPATH);
    snprintf(second, sizeof(second), "%s/host2.log", TEST_LOGPATH);
    snprintf(overflow, sizeof(overflow), "%s/overflow.log", TEST_LOGPATH);
    remove(first);
    remove(second);
    remove(overflow);
    flb_test_rmdir(TEST_LOGPATH);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "file", "$hostname.log", NULL);
    flb_output_set(ctx, out_ffd, "max_dynamic_files", "1", NULL);
    flb_output_set(ctx, out_ffd, "on_limit_reached", "fallback", NULL);
    flb_output_set(ctx, out_ffd, "fallback_path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "fallback_file", "overflow.log", NULL);
    flb_output_set(ctx, out_ffd, "mkdir", "true", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));
    ret = wait_for_file(first, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);
    ret = wait_for_file(overflow, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    TEST_CHECK(access(second, F_OK) != 0);
    remove(first);
    remove(second);
    remove(overflow);
    flb_test_rmdir(TEST_LOGPATH);
}

void flb_test_file_tag_limit_fallback(void)
{
    int ret;
    int bytes;
    int first_input;
    int second_input;
    int out_ffd;
    char first[256];
    char second[256];
    char overflow[256];
    flb_ctx_t *ctx;

    snprintf(first, sizeof(first), "%s/first", TEST_LOGPATH);
    snprintf(second, sizeof(second), "%s/second", TEST_LOGPATH);
    snprintf(overflow, sizeof(overflow), "%s/overflow.log", TEST_LOGPATH);
    remove(first);
    remove(second);
    remove(overflow);
    flb_test_rmdir(TEST_LOGPATH);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    first_input = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(first_input >= 0);
    flb_input_set(ctx, first_input, "tag", "first", NULL);
    second_input = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(second_input >= 0);
    flb_input_set(ctx, second_input, "tag", "second", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", NULL);
    flb_output_set(ctx, out_ffd, "path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "max_dynamic_files", "1", NULL);
    flb_output_set(ctx, out_ffd, "on_limit_reached", "fallback", NULL);
    flb_output_set(ctx, out_ffd, "fallback_path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "fallback_file", "overflow.log", NULL);
    flb_output_set(ctx, out_ffd, "mkdir", "true", NULL);
    flb_output_set(ctx, out_ffd, "rotate", "true", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, first_input, JSON_SMALL, strlen(JSON_SMALL));
    TEST_CHECK(bytes == strlen(JSON_SMALL));
    ret = wait_for_file(first, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, second_input, JSON_SMALL, strlen(JSON_SMALL));
    TEST_CHECK(bytes == strlen(JSON_SMALL));
    ret = wait_for_file(overflow, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    TEST_CHECK(access(second, F_OK) != 0);
    remove(first);
    remove(second);
    remove(overflow);
    flb_test_rmdir(TEST_LOGPATH);
}

void flb_test_file_dynamic_path_traversal_fallback(void)
{
    int ret;
    int bytes;
    char *p = JSON_DYNAMIC_PATH_TRAVERSAL;
    char fallback[256];
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
#ifdef FLB_SYSTEM_WINDOWS
    const char *nested = "[1448403340,{\"proxy_name\":\"region/site\"}]";
    char line[256];
    FILE *fp;
#endif

    snprintf(fallback, sizeof(fallback), "%s/fallback.log", TEST_LOGPATH);
    remove(fallback);
    remove("unsafe.log");
    flb_test_rmdir(TEST_LOGPATH);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    TEST_CHECK(set_dynamic_path(ctx, out_ffd, TEST_LOGPATH "/$proxy_name") == 0);
    flb_output_set(ctx, out_ffd, "file", "unsafe.log", NULL);
    flb_output_set(ctx, out_ffd, "on_missing_field", "fallback", NULL);
    flb_output_set(ctx, out_ffd, "fallback_path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "fallback_file", "fallback.log", NULL);
    flb_output_set(ctx, out_ffd, "mkdir", "true", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));
#ifdef FLB_SYSTEM_WINDOWS
    bytes = flb_lib_push(ctx, in_ffd, nested, strlen(nested));
    TEST_CHECK(bytes == strlen(nested));
#endif
    ret = wait_for_file(fallback, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    TEST_CHECK(access("unsafe.log", F_OK) != 0);
#ifdef FLB_SYSTEM_WINDOWS
    TEST_CHECK(access(TEST_LOGPATH "/region", F_OK) != 0);
    fp = fopen(fallback, "r");
    if (TEST_CHECK(fp != NULL)) {
        TEST_CHECK(fgets(line, sizeof(line), fp) != NULL);
        TEST_CHECK(fgets(line, sizeof(line), fp) != NULL);
        TEST_CHECK(fgets(line, sizeof(line), fp) == NULL);
        fclose(fp);
    }
#endif
    remove(fallback);
    flb_test_rmdir(TEST_LOGPATH);
}

#ifdef FLB_SYSTEM_WINDOWS
void flb_test_file_dynamic_windows_path_root(void)
{
    int i;
    int ret;
    int in_ffd;
    int out_ffd;
    flb_ctx_t *ctx;
    const char *patterns[] = {
        "C:$dir",
        "C:$dir\\logs",
        "\\$dir\\logs",
        "\\\\$dir\\logs",
        "//fixed-server/$dir",
        "\\\\?\\C:\\logs\\$dir",
        "\\\\.\\C:\\logs\\$dir",
        TEST_LOGPATH "/$dir",
        "C:%Y/logs"
    };

    for (i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
        ctx = flb_create();
        flb_service_set(ctx, "Grace", "1", "Log_Level", "off", NULL);
        in_ffd = flb_input(ctx, (char *) "lib", NULL);
        TEST_CHECK(in_ffd >= 0);

        out_ffd = flb_output(ctx, (char *) "file", NULL);
        TEST_CHECK(out_ffd >= 0);
        TEST_CHECK(flb_output_set(ctx, out_ffd, "match", "*",
                                  "path", patterns[i], "file", "test.log",
                                  "fallback_file", "fallback.log",
                                  "windows.absolute_dynamic_path", "true",
                                  "enable_strftime", "true", NULL) == 0);
        /* Exercise configuration only. No records or filesystem I/O. */
        ret = flb_start(ctx);
        TEST_CHECK(ret != 0);
        TEST_MSG("path template: %s", patterns[i]);
        if (ret == 0) {
            flb_stop(ctx);
        }
        flb_destroy(ctx);
    }
}
#endif

void flb_test_file_delim_csv(void)
{
    int ret;
    int bytes;
    char *p = JSON_BASIC;
    char output[256] = {0};
    char *expect = "1448403340.000000000 \"val1\" \"val2\"";
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);
    flb_output_set(ctx, out_ffd, "format", "csv", NULL);
    flb_output_set(ctx, out_ffd, "delimiter", "space", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));

    ret = wait_for_file(TEST_LOGFILE, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        bytes = fread(&output[0], sizeof(output), 1, fp);
        if(!TEST_CHECK(bytes > 0 || feof(fp))) {
            TEST_MSG("fread error bytes=%d", bytes);
        }
        if (!TEST_CHECK(strncmp(expect, &output[0], strlen(expect)) == 0)) {
            TEST_MSG("format error\n");
            TEST_MSG("expect: %s\n", expect);
            TEST_MSG("got   : %s",output);
        }

        fclose(fp);
        remove(TEST_LOGFILE);
    }
}

void flb_test_file_delim_ltsv(void)
{
    int ret;
    int bytes;
    char *p = JSON_BASIC;
    char output[256] = {0};
    char *expect = "\"time\":1448403340.000000 \"key1\":\"val1\" \"key2\":\"val2\"";
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);
    flb_output_set(ctx, out_ffd, "format", "ltsv", NULL);
    flb_output_set(ctx, out_ffd, "delimiter", "space", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));

    ret = wait_for_file(TEST_LOGFILE, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        bytes = fread(&output[0], sizeof(output), 1, fp);
        if(!TEST_CHECK(bytes > 0 || feof(fp))) {
            TEST_MSG("fread error bytes=%d", bytes);
        }
        if (!TEST_CHECK(strncmp(expect, &output[0], strlen(expect)) == 0)) {
            TEST_MSG("format error\n");
            TEST_MSG("expect: %s\n", expect);
            TEST_MSG("got   : %s",output);
        }

        fclose(fp);
        remove(TEST_LOGFILE);
    }
}

void flb_test_file_label_delim(void)
{
    int ret;
    int bytes;
    char *p = JSON_BASIC;
    char output[256] = {0};
    char *expect = "\"time\" 1448403340.000000 \"key1\" \"val1\" \"key2\" \"val2\"";
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);
    flb_output_set(ctx, out_ffd, "format", "ltsv", NULL);
    flb_output_set(ctx, out_ffd, "delimiter", "space", NULL);
    flb_output_set(ctx, out_ffd, "label_delimiter", "space", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));

    ret = wait_for_file(TEST_LOGFILE, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        bytes = fread(&output[0], sizeof(output), 1, fp);
        if(!TEST_CHECK(bytes > 0 || feof(fp))) {
            TEST_MSG("fread error bytes=%d", bytes);
        }
        if (!TEST_CHECK(strncmp(expect, &output[0], strlen(expect)) == 0)) {
            TEST_MSG("format error\n");
            TEST_MSG("expect: %s\n", expect);
            TEST_MSG("got   : %s",output);
        }

        fclose(fp);
        remove(TEST_LOGFILE);
    }
}

void flb_test_file_delim_custom(void)
{
    int ret;
    int bytes;
    char *p = JSON_BASIC;
    char output[256] = {0};
    char *expect = "1448403340.000000000;\"val1\";\"val2\"";
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);
    flb_output_set(ctx, out_ffd, "format", "csv", NULL);
    flb_output_set(ctx, out_ffd, "delimiter", ";", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));

    ret = wait_for_file(TEST_LOGFILE, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        bytes = fread(&output[0], sizeof(output), 1, fp);
        if(!TEST_CHECK(bytes > 0 || feof(fp))) {
            TEST_MSG("fread error bytes=%d", bytes);
        }
        if (!TEST_CHECK(strncmp(expect, &output[0], strlen(expect)) == 0)) {
            TEST_MSG("format error\n");
            TEST_MSG("expect: %s\n", expect);
            TEST_MSG("got   : %s",output);
        }

        fclose(fp);
        remove(TEST_LOGFILE);
    }
}

void flb_test_file_label_delim_custom(void)
{
    int ret;
    int bytes;
    char *p = JSON_BASIC;
    char output[256] = {0};
    char *expect = "\"time\"=1448403340.000000|\"key1\"=\"val1\"|\"key2\"=\"val2\"";
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);
    flb_output_set(ctx, out_ffd, "format", "ltsv", NULL);
    flb_output_set(ctx, out_ffd, "delimiter", "|", NULL);
    flb_output_set(ctx, out_ffd, "label_delimiter", "=", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));

    ret = wait_for_file(TEST_LOGFILE, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        bytes = fread(&output[0], sizeof(output), 1, fp);
        if(!TEST_CHECK(bytes > 0 || feof(fp))) {
            TEST_MSG("fread error bytes=%d", bytes);
        }
        if (!TEST_CHECK(strncmp(expect, &output[0], strlen(expect)) == 0)) {
            TEST_MSG("format error\n");
            TEST_MSG("expect: %s\n", expect);
            TEST_MSG("got   : %s",output);
        }

        fclose(fp);
        remove(TEST_LOGFILE);
    }
}

void flb_test_file_template(void)
{
    int ret;
    int bytes;
    char *p = JSON_BASIC;
    char output[256] = {0};
    char *expect = "1448403340.000000 KEY1=val1 KEY2=val2";
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);
    flb_output_set(ctx, out_ffd, "format", "template", NULL);
    flb_output_set(ctx, out_ffd, "template", "{time} KEY1={key1} KEY2={key2}", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
    TEST_CHECK(bytes == strlen(p));

    ret = wait_for_file(TEST_LOGFILE, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        bytes = fread(&output[0], sizeof(output), 1, fp);
        if(!TEST_CHECK(bytes > 0 || feof(fp))) {
            TEST_MSG("fread error bytes=%d", bytes);
        }
        if (!TEST_CHECK(strncmp(expect, &output[0], strlen(expect)) == 0)) {
            TEST_MSG("format error\n");
            TEST_MSG("expect: %s\n", expect);
            TEST_MSG("got   : %s",output);
        }

        fclose(fp);
        remove(TEST_LOGFILE);
    }
}

#ifdef FLB_RT_OUT_FILE_FORWARD_TESTS
#define TEST_TEMPLATE_SOCKET "flb_test_file_template.sock"

static void pack_str(msgpack_packer *pck, const char *str)
{
    size_t len = strlen(str);

    msgpack_pack_str(pck, len);
    msgpack_pack_str_body(pck, str, len);
}

/*
 * A record map is not restricted to string keys. Use the Forward protocol to
 * ingest a map that mixes integer, float, boolean, nil, array and map keys
 * with a binary and a string one, and check the template only resolves the
 * placeholders that match a string or binary key: '{key3}' has no such key
 * and must be left as is.
 */
void flb_test_file_template_key_types(void)
{
    int ret;
    int bytes;
    ssize_t sent;
    char output[256] = {0};
    char *expect = "1448403340.000000 KEY1=val1 KEY2=val2 KEY3={key3}";
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;
    flb_sockfd_t fd;
    struct sockaddr_un sun;
    msgpack_sbuffer sbuf;
    msgpack_packer pck;

    remove(TEST_LOGFILE);
    unlink(TEST_TEMPLATE_SOCKET);

    /* [tag, time, record] */
    msgpack_sbuffer_init(&sbuf);
    msgpack_packer_init(&pck, &sbuf, msgpack_sbuffer_write);

    msgpack_pack_array(&pck, 3);
    pack_str(&pck, "test");
    msgpack_pack_uint32(&pck, 1448403340);
    msgpack_pack_map(&pck, 9);

    pack_str(&pck, "other");
    pack_str(&pck, "key3");

    msgpack_pack_int(&pck, 4);
    pack_str(&pck, "int4");

    msgpack_pack_double(&pck, 0.0);
    pack_str(&pck, "float");

    msgpack_pack_false(&pck);
    pack_str(&pck, "bool");

    msgpack_pack_nil(&pck);
    pack_str(&pck, "nil");

    msgpack_pack_array(&pck, 0);
    pack_str(&pck, "array");

    msgpack_pack_map(&pck, 0);
    pack_str(&pck, "map");

    msgpack_pack_bin(&pck, 4);
    msgpack_pack_bin_body(&pck, "key1", 4);
    pack_str(&pck, "val1");

    pack_str(&pck, "key2");
    pack_str(&pck, "val2");

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "0.5", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "forward", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "unix_path", TEST_TEMPLATE_SOCKET, NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);
    flb_output_set(ctx, out_ffd, "format", "template", NULL);
    flb_output_set(ctx, out_ffd, "template",
                   "{time} KEY1={key1} KEY2={key2} KEY3={key3}", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    /* wait for the listener socket */
    flb_time_msleep(200);

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    TEST_CHECK(fd >= 0);

    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    strncpy(sun.sun_path, TEST_TEMPLATE_SOCKET, sizeof(sun.sun_path) - 1);

    ret = connect(fd, (const struct sockaddr *) &sun, sizeof(sun));
    TEST_CHECK(ret == 0);

    sent = send(fd, sbuf.data, sbuf.size, 0);
    TEST_CHECK(sent == sbuf.size);
    msgpack_sbuffer_destroy(&sbuf);

    ret = wait_for_file(TEST_LOGFILE, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_socket_close(fd);
    flb_stop(ctx);
    flb_destroy(ctx);
    unlink(TEST_TEMPLATE_SOCKET);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        bytes = fread(&output[0], sizeof(output) - 1, 1, fp);
        if (!TEST_CHECK(bytes > 0 || feof(fp))) {
            TEST_MSG("fread error bytes=%d", bytes);
        }
        if (!TEST_CHECK(strncmp(expect, &output[0], strlen(expect)) == 0)) {
            TEST_MSG("format error\n");
            TEST_MSG("expect: %s\n", expect);
            TEST_MSG("got   : %s", output);
        }

        fclose(fp);
        remove(TEST_LOGFILE);
    }
}
#endif /* FLB_RT_OUT_FILE_FORWARD_TESTS */

static void test_file_mkdir_policy(const char *follow_symlinks)
{
    int i;
    int ret;
    int bytes;
    char *p = (char *) JSON_LONG;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;
    flb_sds_t path;
    flb_sds_t file;

    file = flb_sds_create("test");
    if (!TEST_CHECK(file != NULL)) {
        TEST_MSG("flb_sds_create failed");
        return;
    }

    path = flb_sds_create_size(256);
    if (!TEST_CHECK(path != NULL)) {
        TEST_MSG("flb_sds_create_size failed");
        flb_sds_destroy(file);
        return;
    }
    flb_sds_printf(&path, "%s/%s", TEST_LOGPATH, file);

    remove(path);
    flb_test_rmdir(TEST_LOGPATH);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", file, NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "path", TEST_LOGPATH, NULL);
    flb_output_set(ctx, out_ffd, "mkdir", "true", NULL);
    flb_output_set(ctx, out_ffd, "follow_symlinks", follow_symlinks, NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < (int) sizeof(JSON_LONG) - 1; i++) {
        bytes = flb_lib_push(ctx, in_ffd, p + i, 1);
        TEST_CHECK(bytes == 1);
    }

    ret = wait_for_file(path, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(path, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        fclose(fp);
        remove(path);
    }
    flb_sds_destroy(path);
    flb_sds_destroy(file);
    flb_test_rmdir(TEST_LOGPATH);
}

void flb_test_file_mkdir(void)
{
    test_file_mkdir_policy("true");
}

void flb_test_file_mkdir_hardened(void)
{
    test_file_mkdir_policy("false");
}

/* Several missing levels, one existing parent and a trailing separator */
void flb_test_file_mkdir_nested(void)
{
    int ret;
    int in_ffd;
    int out_ffd;
    flb_ctx_t *ctx;
    FILE *fp;
    struct stat st;
    char *record = "[1700000000, {\"name\":\"nested\"}]";
    char *base = TEST_LOGPATH "/nested";
    char *level1 = TEST_LOGPATH "/nested/a";
    char *level2 = TEST_LOGPATH "/nested/a/b";
    char *level3 = TEST_LOGPATH "/nested/a/b/c";
    char *file = TEST_LOGPATH "/nested/a/b/c/test";

    remove(file);
    flb_test_rmdir(level3);
    flb_test_rmdir(level2);
    flb_test_rmdir(level1);
    flb_test_rmdir(base);
    flb_test_rmdir(TEST_LOGPATH);

    ctx = flb_create();
    flb_service_set(ctx, "Flush", "0.1", "Grace", "1", "Log_Level", "error", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "file", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", "mkdir", "true",
                   "path", TEST_LOGPATH "/nested/a/b/c/", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    ret = flb_lib_push(ctx, in_ffd, record, strlen(record));
    TEST_CHECK(ret == strlen(record));

    ret = wait_for_file(file, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    TEST_CHECK(stat(level3, &st) == 0 && S_ISDIR(st.st_mode));

    fp = fopen(file, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        fclose(fp);
    }

    remove(file);
    flb_test_rmdir(level3);
    flb_test_rmdir(level2);
    flb_test_rmdir(level1);
    flb_test_rmdir(base);
    flb_test_rmdir(TEST_LOGPATH);
}

void flb_test_file_tag_escape(void)
{
    flb_ctx_t *ctx;
    int input;
    int output;
    int mode;
    FILE *fp;
    char line[512];
    char *record = "[1700000000, {\"name\":\"escaped\"}]";
    char *path = "escaped.log";

    for (mode = 0; mode < 2; mode++) {
        remove(path);
        ctx = flb_create();
        flb_service_set(ctx, "Flush", "0.1", "Grace", "1", "Log_Level", "error", NULL);
        input = flb_input(ctx, "lib", NULL);
        flb_input_set(ctx, input, "tag", "app.\r\nforged\t %0A\x7f", NULL);
        output = flb_output(ctx, "file", NULL);
        flb_output_set(ctx, output, "match", "*", "format", "out_file",
                       "file", mode ? "$name.log" : path, "fallback_file", "fallback.log", NULL);
        TEST_CHECK(flb_start(ctx) == 0);
        TEST_CHECK(flb_lib_push(ctx, input, record, strlen(record)) == strlen(record));
        TEST_CHECK(wait_for_file(path, 1, TEST_TIMEOUT) == 0);
        flb_stop(ctx);
        flb_destroy(ctx);
        fp = fopen(path, "r");
        TEST_CHECK(fp != NULL);
        if (fp) {
            TEST_CHECK(fgets(line, sizeof(line), fp) != NULL);
            TEST_CHECK(strstr(line, "app.%0D%0Aforged%09%20%250A%7F: [1700000000.") == line);
            TEST_CHECK(fgets(line, sizeof(line), fp) == NULL);
            fclose(fp);
        }
        remove(path);
    }
}
