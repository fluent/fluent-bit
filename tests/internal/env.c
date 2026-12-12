/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2019-2022 The Fluent Bit Authors
 *  Copyright (C) 2015-2018 Treasure Data Inc.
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

#include <fluent-bit.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_env.h>
#include <fluent-bit/flb_sds.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <fcntl.h>
#include "flb_tests_internal.h"

/* Keep CRLF fixtures byte for byte on platforms that translate newlines. */
#ifndef O_BINARY
#ifdef _O_BINARY
#define O_BINARY _O_BINARY
#else
#define O_BINARY 0
#endif
#endif

/* https://github.com/fluent/fluent-bit/issues/6313 */
void test_translate_long_env()
{
    struct flb_env *env;
    flb_sds_t buf = NULL;
    char *long_env = "ABC_APPLICATION_TEST_TEST_ABC_FLUENT_BIT_SECRET_FLUENTD_HTTP_HOST";
    char long_env_ra[4096] = {0};
    char *env_val = "aaaaa";
    char putenv_arg[4096] = {0};
    size_t ret_size;
    int ret;

    ret_size = snprintf(&long_env_ra[0], sizeof(long_env_ra), "${%s}", long_env);
    if (!TEST_CHECK(ret_size < sizeof(long_env_ra))) {
        TEST_MSG("long_env_ra size error");
        exit(1);
    }
    ret_size = snprintf(&putenv_arg[0], sizeof(putenv_arg), "%s=%s", long_env, env_val);
    if (!TEST_CHECK(ret_size < sizeof(long_env_ra))) {
        TEST_MSG("putenv_arg size error");
        exit(1);
    }

    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        TEST_MSG("flb_env_create failed");
        exit(1);
    }
#ifndef FLB_SYSTEM_WINDOWS
    ret = putenv(&putenv_arg[0]);
#else
    ret = _putenv(&putenv_arg[0]);
#endif
    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("setenv failed");
        flb_env_destroy(env);
        exit(1);
    }

    buf = flb_env_var_translate(env, &long_env_ra[0]);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("flb_env_var_translate failed");
#ifndef FLB_SYSTEM_WINDOWS
        unsetenv(long_env);
#endif
        flb_env_destroy(env);
        exit(1);
    }

    if (!TEST_CHECK(strlen(buf) == strlen(env_val) && 0 == strcmp(buf, env_val))) {
        TEST_MSG("mismatch. Got=%s expect=%s", buf, env_val);
    }
    flb_sds_destroy(buf);
#ifndef FLB_SYSTEM_WINDOWS
    unsetenv(long_env);
#endif
    flb_env_destroy(env);
}

/* Test file-based environment variable with refresh interval */
void test_file_env_var_basic()
{
    struct flb_env *env;
    flb_sds_t buf = NULL;
    char *test_file = "flb_test_secret.txt";
    char *test_content = "secret_value_123";
    char *template = "${SECRET}";
    int fd;
    int ret;

    /* Create test file */
    fd = open(test_file, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (!TEST_CHECK(fd >= 0)) {
        TEST_MSG("Failed to create test file");
        return;
    }
    ret = write(fd, test_content, strlen(test_content));
    close(fd);
    if (!TEST_CHECK(ret == strlen(test_content))) {
        TEST_MSG("Failed to write test content");
        unlink(test_file);
        return;
    }

    /* Test environment variable loading */
    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        TEST_MSG("flb_env_create failed");
        unlink(test_file);
        return;
    }

    /* Set file-based environment variable */
    ret = flb_env_set_extended(env, "SECRET", NULL, "file://flb_test_secret.txt", 0);
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("flb_env_set_extended failed");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }

    /* Test variable translation */
    buf = flb_env_var_translate(env, template);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("flb_env_var_translate failed");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }

    if (!TEST_CHECK(strcmp(buf, test_content) == 0)) {
        TEST_MSG("Content mismatch. Got=%s expect=%s", buf, test_content);
    }

    flb_sds_destroy(buf);
    flb_env_destroy(env);
    unlink(test_file);
}

/* CRLF files must not leave a trailing carriage return in the value */
void test_file_env_var_crlf()
{
    struct flb_env *env;
    flb_sds_t buf = NULL;
    char *test_file = "flb_test_crlf.txt";
    char initial_content[] = "crlf_value_123\r\n";
    char updated_content[] = "crlf_value_456\r\n";
    char *template = "${CRLF_SECRET}";
    int fd;
    int ret;

    fd = open(test_file, O_CREAT | O_WRONLY | O_TRUNC | O_BINARY, 0644);
    if (!TEST_CHECK(fd >= 0)) {
        TEST_MSG("Failed to create CRLF test file");
        return;
    }
    ret = write(fd, initial_content, sizeof(initial_content) - 1);
    close(fd);
    if (!TEST_CHECK(ret == sizeof(initial_content) - 1)) {
        TEST_MSG("Failed to write CRLF test content");
        unlink(test_file);
        return;
    }

    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        TEST_MSG("flb_env_create failed");
        unlink(test_file);
        return;
    }

    ret = flb_env_set_extended(env, "CRLF_SECRET", NULL,
                               "file://flb_test_crlf.txt", 1);
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("flb_env_set_extended failed");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }

    buf = flb_env_var_translate(env, template);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("flb_env_var_translate failed");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }
    if (!TEST_CHECK(flb_sds_len(buf) == strlen("crlf_value_123"))) {
        TEST_MSG("CRLF length mismatch. got=%d expect=14",
                 (int) flb_sds_len(buf));
    }
    if (!TEST_CHECK(strcmp(buf, "crlf_value_123") == 0)) {
        TEST_MSG("CRLF content mismatch. Got=%s expect=crlf_value_123", buf);
    }
    flb_sds_destroy(buf);

    /* The refresh path must strip CRLF the same way as the initial load */
    fd = open(test_file, O_WRONLY | O_TRUNC | O_BINARY, 0644);
    if (!TEST_CHECK(fd >= 0)) {
        TEST_MSG("Failed to open CRLF test file for update");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }
    ret = write(fd, updated_content, sizeof(updated_content) - 1);
    close(fd);
    if (!TEST_CHECK(ret == sizeof(updated_content) - 1)) {
        TEST_MSG("Failed to write updated CRLF content");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }

    sleep(2);

    buf = flb_env_var_translate(env, template);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("flb_env_var_translate failed after refresh");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }
    if (!TEST_CHECK(flb_sds_len(buf) == strlen("crlf_value_456"))) {
        TEST_MSG("refreshed CRLF length mismatch. got=%d expect=14",
                 (int) flb_sds_len(buf));
    }
    if (!TEST_CHECK(strcmp(buf, "crlf_value_456") == 0)) {
        TEST_MSG("refreshed CRLF mismatch. Got=%s expect=crlf_value_456", buf);
    }

    flb_sds_destroy(buf);
    flb_env_destroy(env);
    unlink(test_file);
}

/* A lone LF must still be stripped by exactly one byte */
void test_file_env_var_lf(void)
{
    struct flb_env *env;
    flb_sds_t buf = NULL;
    char *test_file = "flb_test_lf.txt";
    char test_content[] = "lf_value_456\n";
    char *template = "${LF_SECRET}";
    int fd;
    int ret;

    fd = open(test_file, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (!TEST_CHECK(fd >= 0)) {
        TEST_MSG("Failed to create LF test file");
        return;
    }
    ret = write(fd, test_content, sizeof(test_content) - 1);
    close(fd);
    if (!TEST_CHECK(ret == sizeof(test_content) - 1)) {
        TEST_MSG("Failed to write LF test content");
        unlink(test_file);
        return;
    }

    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        TEST_MSG("flb_env_create failed");
        unlink(test_file);
        return;
    }

    ret = flb_env_set_extended(env, "LF_SECRET", NULL,
                               "file://flb_test_lf.txt", 0);
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("flb_env_set_extended failed");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }

    buf = flb_env_var_translate(env, template);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("flb_env_var_translate failed");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }
    if (!TEST_CHECK(strcmp(buf, "lf_value_456") == 0)) {
        TEST_MSG("LF content mismatch. Got=%s expect=lf_value_456", buf);
    }

    flb_sds_destroy(buf);
    flb_env_destroy(env);
    unlink(test_file);
}

/* Test file-based environment variable with refresh interval */
void test_file_env_var_refresh()
{
    struct flb_env *env;
    flb_sds_t buf = NULL;
    char *test_file = "flb_test_refresh.txt";
    char *initial_content = "initial_value";
    char *updated_content = "updated_value";
    char *template = "${REFRESH_VAR}";
    int fd;
    int ret;

    /* Create test file with initial content */
    fd = open(test_file, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (!TEST_CHECK(fd >= 0)) {
        TEST_MSG("Failed to create test file");
        return;
    }
    ret = write(fd, initial_content, strlen(initial_content));
    close(fd);
    if (!TEST_CHECK(ret == strlen(initial_content))) {
        TEST_MSG("Failed to write initial content");
        unlink(test_file);
        return;
    }

    /* Test environment variable loading with refresh interval */
    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        TEST_MSG("flb_env_create failed");
        unlink(test_file);
        return;
    }

    /* Set file-based environment variable with 1 second refresh interval */
    ret = flb_env_set_extended(env, "REFRESH_VAR", NULL, "file://flb_test_refresh.txt", 1);
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("flb_env_set_extended failed");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }

    /* Test initial value */
    buf = flb_env_var_translate(env, template);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("flb_env_var_translate failed");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }

    if (!TEST_CHECK(strcmp(buf, initial_content) == 0)) {
        TEST_MSG("Initial content mismatch. Got=%s expect=%s", buf, initial_content);
    }
    flb_sds_destroy(buf);

    /* Update file content */
    fd = open(test_file, O_WRONLY | O_TRUNC, 0644);
    if (!TEST_CHECK(fd >= 0)) {
        TEST_MSG("Failed to open test file for update");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }
    ret = write(fd, updated_content, strlen(updated_content));
    close(fd);
    if (!TEST_CHECK(ret == strlen(updated_content))) {
        TEST_MSG("Failed to write updated content");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }

    /* Wait for refresh interval to pass */
    sleep(2);

    /* Test updated value */
    buf = flb_env_var_translate(env, template);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("flb_env_var_translate failed after refresh");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }

    if (!TEST_CHECK(strcmp(buf, updated_content) == 0)) {
        TEST_MSG("Updated content mismatch. Got=%s expect=%s", buf, updated_content);
    }

    flb_sds_destroy(buf);
    flb_env_destroy(env);
    unlink(test_file);
}

/* Test file-based environment variable with file:// URI */
void test_file_env_var_uri()
{
    struct flb_env *env;
    flb_sds_t buf = NULL;
    char *test_file = "flb_test_uri.txt";
    char *test_content = "uri_value_456";
    char *file_uri = "file://flb_test_uri.txt";
    char *template = "${URI_VAR}";
    int fd;
    int ret;

    /* Create test file */
    fd = open(test_file, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (!TEST_CHECK(fd >= 0)) {
        TEST_MSG("Failed to create test file");
        return;
    }
    ret = write(fd, test_content, strlen(test_content));
    close(fd);
    if (!TEST_CHECK(ret == strlen(test_content))) {
        TEST_MSG("Failed to write test content");
        unlink(test_file);
        return;
    }

    /* Test environment variable loading with file:// URI */
    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        TEST_MSG("flb_env_create failed");
        unlink(test_file);
        return;
    }

    /* Set file-based environment variable with file:// URI */
    ret = flb_env_set_extended(env, "URI_VAR", NULL, file_uri, 0);
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("flb_env_set_extended failed");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }

    /* Test variable translation */
    buf = flb_env_var_translate(env, template);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("flb_env_var_translate failed");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }

    if (!TEST_CHECK(strcmp(buf, test_content) == 0)) {
        TEST_MSG("Content mismatch. Got=%s expect=%s", buf, test_content);
    }

    flb_sds_destroy(buf);
    flb_env_destroy(env);
    unlink(test_file);
}

/* Test mixed static and dynamic environment variables */
void test_mixed_env_vars()
{
    struct flb_env *env;
    flb_sds_t buf = NULL;
    char *test_file = "flb_test_mixed.txt";
    char *file_content = "dynamic_value";
    char *template = "Static: ${STATIC_VAR}, Dynamic: ${DYNAMIC_VAR}";
    char *expected = "Static: static_value, Dynamic: dynamic_value";
    int fd;
    int ret;

    /* Create test file */
    fd = open(test_file, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (!TEST_CHECK(fd >= 0)) {
        TEST_MSG("Failed to create test file");
        return;
    }
    ret = write(fd, file_content, strlen(file_content));
    close(fd);
    if (!TEST_CHECK(ret == strlen(file_content))) {
        TEST_MSG("Failed to write test content");
        unlink(test_file);
        return;
    }

    /* Test mixed environment variables */
    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        TEST_MSG("flb_env_create failed");
        unlink(test_file);
        return;
    }

    /* Set static environment variable */
    ret = flb_env_set(env, "STATIC_VAR", "static_value");
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("flb_env_set failed for static variable");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }

    /* Set dynamic environment variable */
    ret = flb_env_set_extended(env, "DYNAMIC_VAR", NULL, "file://flb_test_mixed.txt", 0);
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("flb_env_set_extended failed for dynamic variable");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }

    /* Test mixed variable translation */
    buf = flb_env_var_translate(env, template);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("flb_env_var_translate failed");
        flb_env_destroy(env);
        unlink(test_file);
        return;
    }

    if (!TEST_CHECK(strcmp(buf, expected) == 0)) {
        TEST_MSG("Mixed content mismatch. Got=%s expect=%s", buf, expected);
    }

    flb_sds_destroy(buf);
    flb_env_destroy(env);
    unlink(test_file);
}

/* Test error handling for missing file */
void test_file_env_var_missing()
{
    struct flb_env *env;
    flb_sds_t buf = NULL;
    char *template = "${MISSING_VAR}";
    int ret;

    /* Test environment variable loading with missing file */
    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        TEST_MSG("flb_env_create failed");
        return;
    }

    /* Set file-based environment variable with missing file */
    ret = flb_env_set_extended(env, "MISSING_VAR", NULL, "file://flb_nonexistent_file.txt", 0);
    if (!TEST_CHECK(ret == -1)) {
        TEST_MSG("flb_env_set_extended failed");
        flb_env_destroy(env);
        return;
    }

    /* Test variable translation should return empty string for missing file */
    buf = flb_env_var_translate(env, template);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("flb_env_var_translate failed");
        flb_env_destroy(env);
        return;
    }

    /* Should return empty string for missing file */
    if (!TEST_CHECK(strlen(buf) == 0)) {
        TEST_MSG("Expected empty string for missing file. Got=%s", buf);
    }

    flb_sds_destroy(buf);
    flb_env_destroy(env);
}

/* ${name:-word} when unset or empty */
void test_expand_default_hyphen()
{
    struct flb_env *env;
    flb_sds_t buf = NULL;
    const char *v;
    int ret;

    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        TEST_MSG("flb_env_create failed");
        return;
    }

    buf = flb_env_var_translate(env, "${FLB_IT_DEFHYPH_Z:-fallback}");
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("translate failed");
        flb_env_destroy(env);
        return;
    }
    if (!TEST_CHECK(strcmp(buf, "fallback") == 0)) {
        TEST_MSG("expected fallback, got=%s", buf);
    }
    flb_sds_destroy(buf);

    v = flb_env_get(env, "FLB_IT_DEFHYPH_Z");
    if (!TEST_CHECK(v == NULL)) {
        TEST_MSG(":- must not assign locally");
    }

    ret = flb_env_set(env, "FLB_IT_DEFHYPH_Z", "");
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("flb_env_set empty failed");
        flb_env_destroy(env);
        return;
    }
    buf = flb_env_var_translate(env, "${FLB_IT_DEFHYPH_Z:-empty_fallback}");
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("translate empty failed");
        flb_env_destroy(env);
        return;
    }
    if (!TEST_CHECK(strcmp(buf, "empty_fallback") == 0)) {
        TEST_MSG("empty local should use default, got=%s", buf);
    }
    flb_sds_destroy(buf);
    flb_env_destroy(env);
}


/* nested defaults: ${name:-${other}} must expand the inner variable */
void test_expand_nested_default()
{
    struct flb_env *env;
    flb_sds_t buf = NULL;
    int ret;

    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        TEST_MSG("flb_env_create failed");
        return;
    }

    ret = flb_env_set(env, "FLB_IT_NESTED_B", "nested-value");
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("flb_env_set failed");
        flb_env_destroy(env);
        return;
    }

    /* unset variable with a nested variable as default */
    buf = flb_env_var_translate(env,
                                "${FLB_IT_NESTED_A:-${FLB_IT_NESTED_B}}");
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("translate failed");
        flb_env_destroy(env);
        return;
    }
    if (!TEST_CHECK(strcmp(buf, "nested-value") == 0)) {
        TEST_MSG("expected nested-value, got=%s", buf);
    }
    flb_sds_destroy(buf);

    /* nested default carrying its own literal fallback */
    buf = flb_env_var_translate(env,
                                "${FLB_IT_NESTED_A:-"
                                "${FLB_IT_NESTED_Z:-literal}}");
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("translate failed");
        flb_env_destroy(env);
        return;
    }
    if (!TEST_CHECK(strcmp(buf, "literal") == 0)) {
        TEST_MSG("expected literal, got=%s", buf);
    }
    flb_sds_destroy(buf);

    /* surrounding content must be preserved around the nested expansion */
    buf = flb_env_var_translate(env,
                                "pre-${FLB_IT_NESTED_A:-"
                                "${FLB_IT_NESTED_B}}-post");
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("translate failed");
        flb_env_destroy(env);
        return;
    }
    if (!TEST_CHECK(strcmp(buf, "pre-nested-value-post") == 0)) {
        TEST_MSG("expected pre-nested-value-post, got=%s", buf);
    }
    flb_sds_destroy(buf);

    /* variable and nested default both unset: expands to empty string */
    buf = flb_env_var_translate(env,
                                "${FLB_IT_NESTED_A:-${FLB_IT_NESTED_Z}}");
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("translate failed");
        flb_env_destroy(env);
        return;
    }
    if (!TEST_CHECK(strlen(buf) == 0)) {
        TEST_MSG("expected empty string, got=%s", buf);
    }
    flb_sds_destroy(buf);

    /* a set variable takes precedence over the nested default */
    ret = flb_env_set(env, "FLB_IT_NESTED_A", "primary");
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("flb_env_set failed");
        flb_env_destroy(env);
        return;
    }
    buf = flb_env_var_translate(env,
                                "${FLB_IT_NESTED_A:-${FLB_IT_NESTED_B}}");
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("translate failed");
        flb_env_destroy(env);
        return;
    }
    if (!TEST_CHECK(strcmp(buf, "primary") == 0)) {
        TEST_MSG("expected primary, got=%s", buf);
    }
    flb_sds_destroy(buf);

    flb_env_destroy(env);
}


/* nesting depth of default expansion must be bounded */
void test_expand_nested_default_depth_limit()
{
    struct flb_env *env;
    flb_sds_t buf = NULL;
    char value[1024];
    int i;
    int shallow = 4;
    int excessive = 24;

    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        TEST_MSG("flb_env_create failed");
        return;
    }

    /* a few nested levels keep expanding to the literal fallback */
    value[0] = '\0';
    for (i = 0; i < shallow; i++) {
        strcat(value, "${FLB_IT_DEPTH_X:-");
    }
    strcat(value, "deep");
    for (i = 0; i < shallow; i++) {
        strcat(value, "}");
    }
    buf = flb_env_var_translate(env, value);
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("translate failed");
        flb_env_destroy(env);
        return;
    }
    if (!TEST_CHECK(strcmp(buf, "deep") == 0)) {
        TEST_MSG("expected deep, got=%s", buf);
    }
    flb_sds_destroy(buf);

    /* excessive nesting must fail instead of exhausting the stack */
    value[0] = '\0';
    for (i = 0; i < excessive; i++) {
        strcat(value, "${FLB_IT_DEPTH_X:-");
    }
    strcat(value, "deep");
    for (i = 0; i < excessive; i++) {
        strcat(value, "}");
    }
    buf = flb_env_var_translate(env, value);
    if (!TEST_CHECK(buf == NULL)) {
        TEST_MSG("expected NULL for excessive nesting, got=%s", buf);
        flb_sds_destroy(buf);
    }

    flb_env_destroy(env);
}


/* ${name:-} should return an empty string if name is unset or empty */
void test_expand_empty_default()
{
    struct flb_env *env;
    flb_sds_t buf = NULL;
    int ret;

    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        TEST_MSG("flb_env_create failed");
        return;
    }

    /* Case 1: Variable is unset */
    buf = flb_env_var_translate(env, "val=${VAR_NOT_SET:-}");
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("translate failed");
        flb_env_destroy(env);
        return;
    }
    if (!TEST_CHECK(strcmp(buf, "val=") == 0)) {
        TEST_MSG("expected 'val=', got='%s'", buf);
    }
    flb_sds_destroy(buf);

    /* Case 2: Variable is explicitly set to empty string */
    ret = flb_env_set(env, "VAR_EMPTY", "");
    if (!TEST_CHECK(ret >= 0)) {
        TEST_MSG("flb_env_set failed");
        flb_env_destroy(env);
        return;
    }

    buf = flb_env_var_translate(env, "${VAR_EMPTY:-}");
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("translate failed");
        flb_env_destroy(env);
        return;
    }
    
    /* Result should be length 0 */
    if (!TEST_CHECK(strlen(buf) == 0)) {
        TEST_MSG("expected empty string, got='%s'", buf);
    }

    flb_sds_destroy(buf);
    flb_env_destroy(env);
}


void test_expand_default_hyphen_from_os()
{
    struct flb_env *env;
    flb_sds_t buf = NULL;
    char *var_name = "FLB_IT_DEFHYPH_OS";
    char *var_val = "from_process";
    int ret;

    /* Set OS environment inline */
    #ifdef FLB_SYSTEM_WINDOWS
        ret = _putenv_s(var_name, var_val);
    #else
        ret = setenv(var_name, var_val, 1);
    #endif

    if (!TEST_CHECK(ret == 0)) {
        TEST_MSG("putenv failed");
        return;
    }

    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        TEST_MSG("flb_env_create failed");
        #ifdef FLB_SYSTEM_WINDOWS
            _putenv_s(var_name, "");
        #else
            unsetenv(var_name);
        #endif
        return;
    }

    buf = flb_env_var_translate(env, "${FLB_IT_DEFHYPH_OS:-fallback}");
    if (!TEST_CHECK(buf != NULL)) {
        TEST_MSG("translate failed");
    }
    else {
        if (!TEST_CHECK(strcmp(buf, var_val) == 0)) {
            TEST_MSG("expected from_process, got=%s", buf);
        }
        flb_sds_destroy(buf);
    }

    flb_env_destroy(env);

    /* Unset OS environment inline */
    #ifdef FLB_SYSTEM_WINDOWS
        _putenv_s(var_name, "");
    #else
        unsetenv(var_name);
    #endif
}


#ifdef FLB_SYSTEM_WINDOWS
void test_file_env_var_drive_uri(void)
{
    struct flb_env *env;
    const char *test_file = "flb_test_drive_uri.txt";
    const char *value;
    char path[4096];
    char uri[4104];
    size_t index;
    int fd;
    int ret;

    if (!TEST_CHECK(_fullpath(path, test_file, sizeof(path)) != NULL)) {
        return;
    }
    for (index = 0; path[index] != '\0'; index++) {
        if (path[index] == '\\') {
            path[index] = '/';
        }
    }
    snprintf(uri, sizeof(uri), "file:///%s", path);
    fd = open(test_file, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (!TEST_CHECK(fd >= 0)) {
        return;
    }
    TEST_CHECK(write(fd, "first", 5) == 5);
    close(fd);
    env = flb_env_create();
    if (!TEST_CHECK(env != NULL)) {
        unlink(test_file);
        return;
    }
    ret = flb_env_set_extended(env, "DRIVE_URI_SECRET", NULL, uri, 1);
    if (TEST_CHECK(ret >= 0)) {
        value = flb_env_get(env, "DRIVE_URI_SECRET");
        if (TEST_CHECK(value != NULL)) {
            TEST_CHECK(strcmp(value, "first") == 0);
        }
        fd = open(test_file, O_WRONLY | O_TRUNC, 0644);
        if (TEST_CHECK(fd >= 0)) {
            TEST_CHECK(write(fd, "second", 6) == 6);
            close(fd);
            sleep(2);
            value = flb_env_get(env, "DRIVE_URI_SECRET");
            if (TEST_CHECK(value != NULL)) {
                TEST_CHECK(strcmp(value, "second") == 0);
            }
        }
    }
    flb_env_destroy(env);
    unlink(test_file);
}
#endif

TEST_LIST = {
#ifdef FLB_SYSTEM_WINDOWS
    { "file_env_var_drive_uri"       , test_file_env_var_drive_uri},
#endif
    { "translate_long_env"           , test_translate_long_env},
    { "file_env_var_basic"           , test_file_env_var_basic},
    { "file_env_var_crlf"            , test_file_env_var_crlf},
    { "file_env_var_lf"              , test_file_env_var_lf},
    { "file_env_var_refresh"         , test_file_env_var_refresh},
    { "file_env_var_uri"             , test_file_env_var_uri},
    { "mixed_env_vars"               , test_mixed_env_vars},
    { "file_env_var_missing"         , test_file_env_var_missing},
    { "expand_default_hyphen"        , test_expand_default_hyphen},
    { "expand_nested_default"        , test_expand_nested_default},
    { "expand_nested_default_depth_limit", test_expand_nested_default_depth_limit},
    { "expand_empty_default", test_expand_empty_default},
    { "expand_default_hyphen_from_os", test_expand_default_hyphen_from_os},
    { NULL, NULL }
};
