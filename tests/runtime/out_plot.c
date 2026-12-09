/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit.h>
#include "flb_tests_runtime.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>

/* Test data */
#include "data/common/json_invalid.h" /* JSON_INVALID */

/* Test functions */
void flb_test_plot_json_invalid(void);
void flb_test_plot_json_multiple(void);
void flb_test_plot_key_mismatch(void);
void flb_test_plot_tag_parent_dir(void);
void flb_test_plot_tag_sub_dir(void);
void flb_test_plot_tag_plain(void);

/* Test list */
TEST_LIST = {
    {"json_invalid",    flb_test_plot_json_invalid  },
    {"json_multiple",   flb_test_plot_json_multiple },
    {"key_mismatch",    flb_test_plot_key_mismatch  },
    {"tag_parent_dir",  flb_test_plot_tag_parent_dir},
    {"tag_sub_dir",     flb_test_plot_tag_sub_dir   },
    {"tag_plain",       flb_test_plot_tag_plain     },
    {NULL, NULL}
};

#define TEST_LOGFILE "flb_test_plot_dummy.log"
#define TEST_TIMEOUT 5

void flb_test_plot_json_invalid(void)
{
    int i;
    int ret;
    int bytes;
    char *p = (char *) JSON_INVALID;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    ctx = flb_create();

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "plot", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < (int) sizeof(JSON_INVALID) - 1; i++) {
        bytes = flb_lib_push(ctx, in_ffd, p + i, 1);
        TEST_CHECK(bytes == 1);
    }

    flb_stop(ctx);
    flb_destroy(ctx);
}

void flb_test_plot_json_multiple(void)
{
    int i;
    int ret;
    int bytes;
    char p[100];
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "plot", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "key", "val", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < 256; i++) {
        memset(p, '\0', sizeof(p));
        snprintf(p, sizeof(p), "[%d, {\"val\": %d,\"END_KEY\": \"JSON_END\"}]", i, (i * i));
        bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
        TEST_CHECK(bytes == strlen(p));
    }

    ret = wait_for_file(TEST_LOGFILE, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        fseek(fp, 0L ,SEEK_END);
        TEST_CHECK(ftell(fp) > 0); /* file_size > 0 */
        fclose(fp);
        remove(TEST_LOGFILE);
    }
}

void flb_test_plot_key_mismatch(void)
{
    int i;
    int ret;
    int bytes;
    char p[100];
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;
    FILE *fp;

    remove(TEST_LOGFILE);

    ctx = flb_create();

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", "test", NULL);

    out_ffd = flb_output(ctx, (char *) "plot", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "test", NULL);
    flb_output_set(ctx, out_ffd, "key", "xxx", NULL);
    flb_output_set(ctx, out_ffd, "file", TEST_LOGFILE, NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < 256; i++) {
        memset(p, '\0', sizeof(p));
        snprintf(p, sizeof(p), "[%d, {\"val\": %d,\"END_KEY\": \"JSON_END\"}]", i, (i * i));
        bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
        TEST_CHECK(bytes == strlen(p));
    }

    ret = wait_for_file(TEST_LOGFILE, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);

    flb_stop(ctx);
    flb_destroy(ctx);

    fp = fopen(TEST_LOGFILE, "r");
    TEST_CHECK(fp != NULL);
    if (fp != NULL) {
        fseek(fp, 0L ,SEEK_END);
        TEST_CHECK(ftell(fp) == 0); /* file_size == 0 */
        fclose(fp);
        remove(TEST_LOGFILE);
    }
}

#define TEST_TAG_DIR "flb_test_plot_tag_dir"

/*
 * Run the plugin without a 'file' property from inside TEST_TAG_DIR, so the
 * output file name is derived from the tag. 'expected' is the file that has to
 * be created in that directory and 'unexpected' is a path, relative to it,
 * that must not exist once the data has been flushed.
 */
static void plot_tag_file_name(char *tag, char *expected, char *unexpected)
{
    int i;
    int ret;
    int bytes;
    char p[100];
    char cwd[4096];
    struct stat st;
    flb_ctx_t *ctx;
    int in_ffd;
    int out_ffd;

    if (!TEST_CHECK(getcwd(cwd, sizeof(cwd)) != NULL)) {
        return;
    }

    mkdir(TEST_TAG_DIR, 0755);
    mkdir(TEST_TAG_DIR "/sub", 0755);
    ret = chdir(TEST_TAG_DIR);
    if (!TEST_CHECK(ret == 0)) {
        return;
    }

    remove(expected);
    remove(unexpected);

    ctx = flb_create();
    flb_service_set(ctx, "flush", "0.2", "grace", "1", NULL);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd, "tag", tag, NULL);

    out_ffd = flb_output(ctx, (char *) "plot", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd, "match", "*", NULL);
    flb_output_set(ctx, out_ffd, "key", "val", NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    for (i = 0; i < 8; i++) {
        snprintf(p, sizeof(p), "[%d, {\"val\": %d}]", i, (i * i));
        bytes = flb_lib_push(ctx, in_ffd, p, strlen(p));
        TEST_CHECK(bytes == strlen(p));
    }

    ret = wait_for_file(expected, 1, TEST_TIMEOUT);
    TEST_CHECK(ret == 0);
    TEST_MSG("missing output file '%s' for tag '%s'", expected, tag);

    flb_stop(ctx);
    flb_destroy(ctx);

    /* the data points have to be in the expected file */
    ret = stat(expected, &st);
    TEST_CHECK(ret == 0 && st.st_size > 0);
    TEST_MSG("no data in '%s' for tag '%s'", expected, tag);

    ret = stat(unexpected, &st);
    TEST_CHECK(ret == -1);
    TEST_MSG("tag '%s' created '%s'", tag, unexpected);

    remove(expected);
    remove(unexpected);

    ret = chdir(cwd);
    TEST_CHECK(ret == 0);

    rmdir(TEST_TAG_DIR "/sub");
    rmdir(TEST_TAG_DIR);
}

void flb_test_plot_tag_parent_dir(void)
{
    plot_tag_file_name("../flb_test_plot_tag.dat",
                       "_._flb_test_plot_tag.dat",
                       "../flb_test_plot_tag.dat");
}

void flb_test_plot_tag_sub_dir(void)
{
    plot_tag_file_name("sub/flb_test_plot_tag.dat",
                       "sub_flb_test_plot_tag.dat",
                       "sub/flb_test_plot_tag.dat");
}

void flb_test_plot_tag_plain(void)
{
    plot_tag_file_name("flb_test_plot.tag-1",
                       "flb_test_plot.tag-1",
                       "sub/flb_test_plot.tag-1");
}
