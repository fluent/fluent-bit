/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit.h>
#include <dirent.h>
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include <fluent-bit/flb_input_chunk.h>
#include <fluent-bit/flb_engine.h>
#include <fluent-bit/flb_storage.h>
#include <fluent-bit/flb_router.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_log_event_encoder.h>
#include <cmetrics/cmt_counter.h>
#include "flb_tests_internal.h"
#include "chunkio/chunkio.h"
#include "data/input_chunk/log/test_buffer_drop_chunks.h"

#define DPATH FLB_TESTS_DATA_PATH "data/input_chunk/"
#define MAX_LINES        32
#define STOP_TIMEOUT_SEC 10

int64_t result_time;
struct tail_test_result {
    const char *target;
    int   nMatched;
};

struct tail_file_lines {
  char *lines[MAX_LINES];
  int lines_c;
};

static inline int64_t set_result(int64_t v)
{
    int64_t old = __sync_lock_test_and_set(&result_time, v);
    return old;
}

static int stop_engine(flb_ctx_t *ctx)
{
#if defined(FLB_SYSTEM_MACOS)
    int ret;
    double deadline;

    ret = flb_engine_exit(ctx->config);
    TEST_CHECK_(ret >= 0, "requesting graceful engine shutdown");

    deadline = flb_time_now() + STOP_TIMEOUT_SEC;
    while (ctx->status == FLB_LIB_OK && flb_time_now() < deadline) {
        flb_time_msleep(10);
    }
    TEST_CHECK_(ctx->status != FLB_LIB_OK,
                "engine did not stop within %d seconds", STOP_TIMEOUT_SEC);

    return flb_stop(ctx);
#else
    return flb_stop(ctx);
#endif
}

static int file_to_buf(const char *path, char **out_buf, size_t *out_size)
{
    int ret;
    long bytes;
    char *buf;
    FILE *fp;
    struct stat st;

    ret = stat(path, &st);
    if (ret == -1) {
        return -1;
    }

    fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }

    buf = flb_malloc(st.st_size);
    if (!buf) {
        flb_errno();
        fclose(fp);
        return -1;
    }

    bytes = fread(buf, st.st_size, 1, fp);
    if (bytes != 1) {
        flb_errno();
        flb_free(buf);
        fclose(fp);
        return -1;
    }

    fclose(fp);
    *out_buf = buf;
    *out_size = st.st_size;

    return 0;
}

static int count_chunk_files(const char *path)
{
    int total;
    size_t name_len;
    struct stat st;
    struct dirent *entry;
    DIR *dir;
    char full_path[PATH_MAX];

    total = 0;
    dir = opendir(path);
    if (dir == NULL) {
        return 0;
    }

    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        snprintf(full_path, sizeof(full_path) - 1, "%s/%s", path, entry->d_name);
        full_path[sizeof(full_path) - 1] = '\0';

        if (stat(full_path, &st) != 0) {
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            total += count_chunk_files(full_path);
            continue;
        }

        name_len = strlen(entry->d_name);
        if (name_len > 4 &&
            strcmp(entry->d_name + name_len - 4, ".flb") == 0) {
            total++;
        }
    }

    closedir(dir);

    return total;
}

/* Given a target, lookup the .out file and return it content in a tail_file_lines structure */
static struct tail_file_lines *get_out_file_content(const char *target)
{
    int i;
    int ret;
    char file[PATH_MAX];
    char *p;
    char *out_buf;
    size_t out_size;
    struct tail_file_lines *file_lines = flb_malloc(sizeof (struct tail_file_lines));
    file_lines->lines_c = 0;

    snprintf(file, sizeof(file) - 1, DPATH "out/%s.out", target);

    ret = file_to_buf(file, &out_buf, &out_size);
    TEST_CHECK_(ret == 0, "getting output file content: %s", file);
    if (ret != 0) {
        file_lines->lines_c = 0;
        return file_lines;
    }

    file_lines->lines[file_lines->lines_c++] = out_buf;

    for (i = 0; i < out_size; i++) {
      // Nullify \n and \r characters
      p = (char *)(out_buf + i);
      if (*p == '\n' || *p == '\r') {
        *p = '\0';

        if (i == out_size - 1) {
          break;
        }

        if (*++p != '\0' && *p != '\n' && *p != '\r' && file_lines->lines_c < MAX_LINES) {
          file_lines->lines[file_lines->lines_c++] = p;
        }
      }
    }

    // printf("Just before return: %s\n", file_lines.lines[0]);
    return file_lines;
}

static int cb_check_result(void *record, size_t size, void *data)
{
    int i;
    struct tail_test_result *result;
    struct tail_file_lines *out;

    result = (struct tail_test_result *) data;

    char *check;

    out = get_out_file_content(result->target);
    // printf("What we got from function: %s\n", out.lines[0]);
    if (!out->lines_c) {
        goto exit;
    }
   /*
    * Our validation is: check that the one of the output lines
    * in the output record.
    */
    for (i = 0; i<out->lines_c; i++) {
      check = strstr(record, out->lines[i]);
      if (check != NULL) {
          result->nMatched++;
          goto exit;
      }
    }

exit:
    if (size > 0) {
        flb_free(record);
    }
    if (out->lines_c) {
        flb_free(out->lines[0]);
        flb_free(out);
    }
    return 0;
}

void do_test(char *system, const char *target, ...)
{
    int64_t ret;
    flb_ctx_t    *ctx    = NULL;
    int in_ffd;
    int out_ffd;
    char path[PATH_MAX];
    struct tail_test_result result = {0};
    char *tmpdir;
    char storage_path[PATH_MAX];

    tmpdir = flb_test_env_tmpdir();
    TEST_CHECK(tmpdir != NULL);
    if (!tmpdir) {
        return;
    }
    snprintf(storage_path, sizeof(storage_path) - 1, "%s/input-chunk-test-%s",
             tmpdir, target);
    flb_free(tmpdir);

    result.nMatched = 0;
    result.target = target;

    struct flb_lib_out_cb cb;
    cb.cb   = cb_check_result;
    cb.data = &result;

    /* initialize */
    set_result(0);

    ctx = flb_create();

    /* create chunks in /tmp folder */
    ret = flb_service_set(ctx,
                          "Parsers_File", DPATH "parser.conf",
                          "storage.path", storage_path,
                          "Log_Level", "error",
                          NULL);
    TEST_CHECK_(ret == 0, "setting service options");

    in_ffd = flb_input(ctx, (char *) system, NULL);
    TEST_CHECK(in_ffd >= 0);
    TEST_CHECK(flb_input_set(ctx, in_ffd, "tag", "test", NULL) == 0);

    /* Compose path based on target */
    snprintf(path, sizeof(path) - 1, DPATH "log/%s.log", target);
    TEST_CHECK_(access(path, R_OK) == 0, "accessing log file: %s", path);

    TEST_CHECK(flb_input_set(ctx, in_ffd,
                             "Path", path,
                             "storage.type", "filesystem",
                             "Parser", "docker",
                             NULL) == 0);

    out_ffd = flb_output(ctx, (char *) "lib", &cb);
    TEST_CHECK(out_ffd >= 0);
    TEST_CHECK(flb_output_set(ctx, out_ffd,
                              "match", "test",
                              "format", "json",
                              "storage.total_limit_size", "1K",
                              NULL) == 0);

    TEST_CHECK(flb_service_set(ctx, "Flush", "0.5",
                                    "Grace", "1",
                                    NULL) == 0);

    /* Start the engine */
    ret = flb_start(ctx);
    TEST_CHECK_(ret == 0, "starting engine");

    sleep(1);

    ret = stop_engine(ctx);
    TEST_CHECK_(ret == 0, "stopping engine");

    if (ctx) {
        flb_destroy(ctx);
    }
}

void flb_test_input_chunk_exceed_limit()
{
    /*
     * For this test, the input is a log file with more than 1000 bytes.
     * However we set the limit of storage.total_limit_size to be 1K, no
     * data should be flushed to the destination as we don't have enough
     * space to buffer the data.
     */
    do_test("tail", "a_thousand_plus_one_bytes",
            NULL);
}

void flb_test_input_chunk_buffer_valid()
{
    do_test("tail", "test_buffer_valid",
            NULL);
}

void flb_test_input_chunk_dropping_chunks()
{
    int i;
    int ret;
    int in_ffd;
    int out_ffd;
    int size = sizeof(TEST_BUFFER_DROP_CHUNKS) - 1;
    flb_ctx_t *ctx;
    size_t total_bytes;
    struct flb_input_instance *i_ins;
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_input_chunk *ic;
    struct flb_task *task;
    char *storage_path;

    storage_path = flb_test_tmpdir_cat("/input-chunk-test/");
    TEST_CHECK(storage_path != NULL);
    if (!storage_path) {
        return;
    }

    /* Create context, flush every second (some checks omitted here) */
    ctx = flb_create();

    /* create chunks in /tmp folder */
    ret = flb_service_set(ctx,
                          "flush", "2", "grace", "1",
                          "storage.path", storage_path,
                          "Log_Level", "error",
                          NULL);

    TEST_CHECK_(ret == 0, "setting service options");

    /* Lib input mode */
    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(flb_input_set(ctx, in_ffd,
                             "tag", "test",
                             "storage.type", "filesystem",
                             NULL) == 0);

    /* an invalid output destination */
    out_ffd = flb_output(ctx, (char *) "http", NULL);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   "Host", "127.0.0.1",
                   "Port", "1",
                   "storage.total_limit_size", "1K",
                   NULL);

    /* Start */
    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);

    i_ins = mk_list_entry_first(&ctx->config->inputs,
                                struct flb_input_instance,
                                _head);

    /* Ingest data sample */
    for (i = 0; i < 10; ++i) {
        flb_lib_push(ctx, in_ffd, (char *) TEST_BUFFER_DROP_CHUNKS, size);
        sleep(1);
        total_bytes = flb_input_chunk_total_size(i_ins);
        ret = total_bytes > 1000 ? -1 : 0;
        TEST_CHECK(ret == 0);
    }

    flb_time_msleep(2100);
    stop_engine(ctx);
    flb_destroy(ctx);
    flb_free(storage_path);
}

static int gen_buf(msgpack_sbuffer *mp_sbuf, char *buf, size_t buf_size)
{
    msgpack_unpacked result;
    msgpack_packer mp_pck;

    msgpack_unpacked_init(&result);

    /* Initialize local msgpack buffer */
    msgpack_packer_init(&mp_pck, mp_sbuf, msgpack_sbuffer_write);

    msgpack_pack_str_body(&mp_pck, buf, buf_size);
    msgpack_unpacked_destroy(&result);

    return 0;
}

static int build_grouped_log_payload(char **out_buf, size_t *out_size)
{
    int ret;
    char *copied_buffer;
    struct flb_time ts;
    struct flb_log_event_encoder *encoder;

    *out_buf = NULL;
    *out_size = 0;

    encoder = flb_log_event_encoder_create(FLB_LOG_EVENT_FORMAT_DEFAULT);
    if (encoder == NULL) {
        return -1;
    }

    ret = flb_log_event_encoder_group_init(encoder);
    if (ret != 0) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_append_metadata_values(
            encoder,
            FLB_LOG_EVENT_STRING_VALUE("group", 5),
            FLB_LOG_EVENT_CSTRING_VALUE("g1"));
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_append_body_values(
            encoder,
            FLB_LOG_EVENT_STRING_VALUE("resource", 8),
            FLB_LOG_EVENT_CSTRING_VALUE("test"));
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_group_header_end(encoder);
    if (ret != 0) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_begin_record(encoder);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    flb_time_set(&ts, 1700000000, 0);
    ret = flb_log_event_encoder_set_timestamp(encoder, &ts);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_append_body_values(
            encoder,
            FLB_LOG_EVENT_STRING_VALUE("message", 7),
            FLB_LOG_EVENT_CSTRING_VALUE("hello"));
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_commit_record(encoder);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_group_end(encoder);
    if (ret != 0) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    copied_buffer = flb_malloc(encoder->output_length);
    if (copied_buffer == NULL) {
        flb_log_event_encoder_destroy(encoder);
        return -1;
    }

    memcpy(copied_buffer, encoder->output_buffer, encoder->output_length);

    *out_buf = copied_buffer;
    *out_size = encoder->output_length;

    flb_log_event_encoder_destroy(encoder);
    return 0;
}

static int log_cb(struct cio_ctx *data, int level, const char *file, int line,
                  char *str)
{
    if (level == CIO_LOG_ERROR) {
        flb_error("[fstore] %s", str);
    }
    else if (level == CIO_LOG_WARN) {
        flb_warn("[fstore] %s", str);
    }
    else if (level == CIO_LOG_INFO) {
        flb_info("[fstore] %s", str);
    }
    else if (level == CIO_LOG_DEBUG) {
        flb_debug("[fstore] %s", str);
    }

    return 0;
}

static int get_counter_value_1(struct cmt_counter *counter,
                               char *label_value_0,
                               double *value)
{
    char *labels[1];

    labels[0] = label_value_0;

    return cmt_counter_get_val(counter, 1, labels, value);
}

static int get_counter_value_2(struct cmt_counter *counter,
                               char *label_value_0,
                               char *label_value_1,
                               double *value)
{
    char *labels[2];

    labels[0] = label_value_0;
    labels[1] = label_value_1;

    return cmt_counter_get_val(counter, 2, labels, value);
}

/* This tests uses the subsystems of the engine directly
 * to avoid threading issues when submitting chunks.
 */
void flb_test_input_chunk_fs_chunks_size_real()
{
    int records;
    bool have_size_discrepancy = FLB_FALSE;
    bool has_checked_size = FLB_FALSE;
    struct flb_input_instance *i_ins;
    struct flb_output_instance *o_ins;
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_input_chunk *ic;
    struct flb_task *task;
    size_t chunk_size = 0;
    struct flb_config *cfg;
    struct cio_ctx *cio;
    msgpack_sbuffer mp_sbuf;
    char buf[262144];
    struct mk_event_loop *evl;
    struct cio_options opts = {0};
    char *root_path;

    root_path = flb_test_tmpdir_cat("/input-chunk-fs_chunks-size_real");
    TEST_CHECK(root_path != NULL);
    if (!root_path) {
        return;
    }

    flb_init_env();
    cfg = flb_config_init();
    evl = mk_event_loop_create(256);

    TEST_CHECK(evl != NULL);
    cfg->evl = evl;

    flb_log_create(cfg, FLB_LOG_STDERR, FLB_LOG_DEBUG, NULL);

    i_ins = flb_input_new(cfg, "dummy", NULL, FLB_TRUE);
    i_ins->storage_type = CIO_STORE_FS;

    cio_options_init(&opts);

    opts.root_path = root_path;
    opts.log_cb = log_cb;
    opts.log_level = CIO_LOG_DEBUG;
    opts.flags = CIO_OPEN;

    cio = cio_create(&opts);
    flb_storage_input_create(cio, i_ins);
    flb_input_init_all(cfg);

    o_ins = flb_output_new(cfg, "http", NULL, FLB_TRUE);
    // not the right way to do this
    o_ins->id = 1;
    TEST_CHECK_(o_ins != NULL, "unable to instance output");
    flb_output_set_property(o_ins, "match", "*");
    flb_output_set_property(o_ins, "storage.total_limit_size", "1M");

    TEST_CHECK_((flb_router_io_set(cfg) != -1), "unable to router");

    /* fill up the chunk ... */
    memset((void *)buf, 0x41, sizeof(buf));
    msgpack_sbuffer_init(&mp_sbuf);
    gen_buf(&mp_sbuf, buf, sizeof(buf));

    records = flb_mp_count(buf, sizeof(buf));
    flb_input_chunk_append_raw(i_ins, FLB_INPUT_LOGS, records, "dummy", 4, (void *)buf, sizeof(buf));
    msgpack_sbuffer_destroy(&mp_sbuf);

    /* then force a realloc? */
    memset((void *)buf, 0x42, 256);
    msgpack_sbuffer_init(&mp_sbuf);
    gen_buf(&mp_sbuf, buf, 256);
    flb_input_chunk_append_raw(i_ins, FLB_INPUT_LOGS, 256, "dummy", 4, (void *)buf, 256);
    msgpack_sbuffer_destroy(&mp_sbuf);

    /* Check each test chunk for size discrepancy */
    mk_list_foreach_safe(head, tmp, &i_ins->chunks) {
        ic = mk_list_entry(head, struct flb_input_chunk, _head);
        if (cio_chunk_get_real_size(ic->chunk) != cio_chunk_get_content_size(ic->chunk)) {
            have_size_discrepancy = FLB_TRUE;
        }
        chunk_size += flb_input_chunk_get_real_size(ic);
    }

    TEST_CHECK_(have_size_discrepancy == FLB_TRUE, "need a size discrepancy");

    /* check fs_chunks_size for output plugins against logical and
     *  physical size
     */
    mk_list_foreach_safe(head, tmp, &ic->in->config->outputs) {
        o_ins = mk_list_entry(head, struct flb_output_instance, _head);
        flb_info("[input chunk test] chunk_size=%zu fs_chunk_size=%zu", chunk_size,
                 o_ins->fs_chunks_size);
        has_checked_size = FLB_TRUE;
        TEST_CHECK_(chunk_size == o_ins->fs_chunks_size, "fs_chunks_size must match total real size");
    }
    TEST_CHECK_(has_checked_size == FLB_TRUE, "need to check size discrepancy");

    /* FORCE clean up test tasks*/
    mk_list_foreach_safe(head, tmp, &i_ins->tasks) {
        task = mk_list_entry(head, struct flb_task, _head);
        flb_info("[task] cleanup test task");
        flb_task_destroy(task, FLB_TRUE);
    }

    /* clean up test chunks */
    mk_list_foreach_safe(head, tmp, &i_ins->chunks) {
        ic = mk_list_entry(head, struct flb_input_chunk, _head);
        flb_input_chunk_destroy(ic, FLB_TRUE);
    }

    cio_destroy(cio);
    flb_router_exit(cfg);
    flb_input_exit_all(cfg);
    flb_output_exit(cfg);
    flb_config_exit(cfg);
    flb_free(root_path);
}

/* This tests uses the subsystems of the engine directly
 * to avoid threading issues when submitting chunks.
 */
void flb_test_input_chunk_correct_total_records(void)
{
    int records;
    struct flb_input_instance *i_ins;
    struct flb_output_instance *o_ins;
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_input_chunk *ic;
    struct flb_task *task;
    struct flb_config *cfg;
    struct cio_ctx *cio;
    msgpack_sbuffer mp_sbuf;
    char buf[262144];
    struct mk_event_loop *evl;
    struct cio_options opts = {0};
    char *root_path;

    root_path = flb_test_tmpdir_cat("/input-chunk-fs_chunks-size_real");
    TEST_CHECK(root_path != NULL);
    if (!root_path) {
        return;
    }

    flb_init_env();
    cfg = flb_config_init();
    evl = mk_event_loop_create(256);

    TEST_CHECK(evl != NULL);
    cfg->evl = evl;

    flb_log_create(cfg, FLB_LOG_STDERR, FLB_LOG_DEBUG, NULL);

    i_ins = flb_input_new(cfg, "dummy", NULL, FLB_TRUE);
    i_ins->storage_type = CIO_STORE_FS;

    cio_options_init(&opts);

    opts.root_path = root_path;
    opts.log_cb = log_cb;
    opts.log_level = CIO_LOG_DEBUG;
    opts.flags = CIO_OPEN;

    cio = cio_create(&opts);
    flb_storage_input_create(cio, i_ins);
    flb_input_init_all(cfg);

    o_ins = flb_output_new(cfg, "http", NULL, FLB_TRUE);
    // not the right way to do this
    o_ins->id = 1;
    TEST_CHECK_(o_ins != NULL, "unable to instance output");
    flb_output_set_property(o_ins, "match", "*");
    flb_output_set_property(o_ins, "storage.total_limit_size", "1M");

    TEST_CHECK_((flb_router_io_set(cfg) != -1), "unable to router");

    /* fill up the chunk ... */
    memset((void *)buf, 0x41, sizeof(buf));
    msgpack_sbuffer_init(&mp_sbuf);
    gen_buf(&mp_sbuf, buf, sizeof(buf));

    records = flb_mp_count(buf, sizeof(buf));
    flb_input_chunk_append_raw(i_ins, FLB_INPUT_LOGS, records, "dummy", 4, (void *)buf, sizeof(buf));
    msgpack_sbuffer_destroy(&mp_sbuf);

    /* Check each chunk's total records */
    mk_list_foreach_safe(head, tmp, &i_ins->chunks) {
        ic = mk_list_entry(head, struct flb_input_chunk, _head);
        TEST_CHECK_(ic->total_records > 0, "found input chunk with 0 total records");
    }

    /* FORCE clean up test tasks*/
    mk_list_foreach_safe(head, tmp, &i_ins->tasks) {
        task = mk_list_entry(head, struct flb_task, _head);
        flb_info("[task] cleanup test task");
        flb_task_destroy(task, FLB_TRUE);
    }

    /* clean up test chunks */
    mk_list_foreach_safe(head, tmp, &i_ins->chunks) {
        ic = mk_list_entry(head, struct flb_input_chunk, _head);
        flb_input_chunk_destroy(ic, FLB_TRUE);
    }

    cio_destroy(cio);
    flb_router_exit(cfg);
    flb_input_exit_all(cfg);
    flb_output_exit(cfg);
    flb_config_exit(cfg);
    flb_free(root_path);
}

void flb_test_input_chunk_grouped_auto_records(void)
{
    int ret;
    char *payload;
    size_t payload_size;
    struct flb_config *cfg;
    struct flb_input_instance *i_ins;
    struct flb_output_instance *o_ins;
    struct cio_ctx *cio;
    struct cio_options opts;
    struct mk_list *head;
    struct mk_list *tmp;
    struct flb_input_chunk *ic;

    payload = NULL;
    payload_size = 0;
    ret = build_grouped_log_payload(&payload, &payload_size);
    TEST_ASSERT(ret == 0);

    /* Inspect the chunk synchronously so the engine cannot flush it first. */
    flb_init_env();
    cfg = flb_config_init();
    TEST_ASSERT(cfg != NULL);
    cfg->evl = mk_event_loop_create(256);
    TEST_ASSERT(cfg->evl != NULL);
    flb_log_create(cfg, FLB_LOG_STDERR, FLB_LOG_DEBUG, NULL);

    i_ins = flb_input_new(cfg, "lib", NULL, FLB_TRUE);
    TEST_ASSERT(i_ins != NULL);
    flb_input_set_property(i_ins, "tag", "test");
    i_ins->storage_type = CIO_STORE_MEM;

    cio_options_init(&opts);
    cio = cio_create(&opts);
    TEST_ASSERT(cio != NULL);
    ret = flb_storage_input_create(cio, i_ins);
    TEST_ASSERT(ret == 0);
    ret = flb_input_init_all(cfg);
    TEST_ASSERT(ret == 0);

    o_ins = flb_output_new(cfg, "null", NULL, FLB_TRUE);
    TEST_ASSERT(o_ins != NULL);
    flb_output_set_property(o_ins, "match", "test");
    ret = flb_router_io_set(cfg);
    TEST_ASSERT(ret == 0);

    ret = flb_input_chunk_append_raw(i_ins, FLB_INPUT_LOGS, 0,
                                     "test", 4, payload, payload_size);
    TEST_CHECK(ret == 0);
    TEST_CHECK(mk_list_size(&i_ins->chunks) == 1);
    mk_list_foreach_safe(head, tmp, &i_ins->chunks) {
        ic = mk_list_entry(head, struct flb_input_chunk, _head);
        TEST_CHECK(ic->total_records == 1);
        flb_input_chunk_destroy(ic, FLB_TRUE);
    }

    cio_destroy(cio);
    flb_router_exit(cfg);
    flb_input_exit_all(cfg);
    flb_output_exit(cfg);
    flb_config_exit(cfg);
    flb_free(payload);
}

void flb_test_input_chunk_grouped_release_space_drop_counters(void)
{
    int i;
    int ret;
    int in_ffd;
    int out_ffd;
    int append_count;
    char *payload;
    size_t payload_size;
    double output_dropped_records;
    double router_dropped_records;
    flb_ctx_t *ctx;
    char *storage_path;
    struct flb_input_instance *i_ins;
    struct flb_output_instance *o_ins;

    payload = NULL;
    payload_size = 0;
    output_dropped_records = 0.0;
    router_dropped_records = 0.0;
    append_count = 8;

    storage_path = flb_test_tmpdir_cat("/input-chunk-grouped-release-space/");
    TEST_CHECK(storage_path != NULL);
    if (!storage_path) {
        return;
    }

    ret = build_grouped_log_payload(&payload, &payload_size);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        flb_free(storage_path);
        return;
    }

    ctx = flb_create();
    TEST_CHECK(ctx != NULL);
    if (!ctx) {
        flb_free(payload);
        flb_free(storage_path);
        return;
    }

    ret = flb_service_set(ctx,
                          "flush", "0.2",
                          "grace", "1",
                          "storage.path", storage_path,
                          "Log_Level", "error",
                          NULL);
    TEST_CHECK(ret == 0);

    in_ffd = flb_input(ctx, (char *) "lib", NULL);
    TEST_CHECK(in_ffd >= 0);
    flb_input_set(ctx, in_ffd,
                  "tag", "test",
                  "storage.type", "filesystem",
                  NULL);

    out_ffd = flb_output(ctx, (char *) "http", NULL);
    TEST_CHECK(out_ffd >= 0);
    flb_output_set(ctx, out_ffd,
                   "match", "test",
                   "Host", "127.0.0.1",
                   "Port", "1",
                   "retry_limit", "no_retries",
                   "storage.total_limit_size", "1M",
                   NULL);

    ret = flb_start(ctx);
    TEST_CHECK(ret == 0);
    if (ret != 0) {
        flb_destroy(ctx);
        flb_free(payload);
        flb_free(storage_path);
        return;
    }

    i_ins = mk_list_entry_first(&ctx->config->inputs,
                                struct flb_input_instance,
                                _head);
    TEST_CHECK(i_ins != NULL);
    if (!i_ins) {
        stop_engine(ctx);
        flb_destroy(ctx);
        flb_free(payload);
        flb_free(storage_path);
        return;
    }

    o_ins = mk_list_entry_first(&ctx->config->outputs,
                                struct flb_output_instance,
                                _head);
    TEST_CHECK(o_ins != NULL);
    if (!o_ins) {
        stop_engine(ctx);
        flb_destroy(ctx);
        flb_free(payload);
        flb_free(storage_path);
        return;
    }

    for (i = 0; i < append_count; i++) {
        ret = flb_input_chunk_append_raw(i_ins,
                                         FLB_INPUT_LOGS,
                                         0,
                                         "test",
                                         4,
                                         payload,
                                         payload_size);
        TEST_CHECK(ret == 0);
        flb_time_msleep(250);
    }

    flb_time_msleep(1500);

    ret = get_counter_value_1(o_ins->cmt_dropped_records,
                              (char *) flb_output_name(o_ins),
                              &output_dropped_records);
    TEST_CHECK(ret == 0);

    ret = get_counter_value_2(ctx->config->router->logs_drop_records_total,
                              (char *) flb_input_name(i_ins),
                              (char *) flb_output_name(o_ins),
                              &router_dropped_records);
    TEST_CHECK(ret == 0);

    /*
     * Each appended grouped payload contains one logical log record.
     * Dropped record counters must never exceed ingested logical records.
     */
    TEST_CHECK(output_dropped_records <= append_count);
    TEST_CHECK(router_dropped_records <= append_count);
    TEST_CHECK(output_dropped_records == router_dropped_records);

    stop_engine(ctx);
    flb_destroy(ctx);
    flb_free(payload);
    flb_free(storage_path);
}

void flb_test_input_chunk_prefers_deletable_files_on_limit(void)
{
    int records;
    int chunk_file_count;
    struct flb_input_instance *i_ins;
    struct flb_output_instance *o_shared;
    struct flb_output_instance *o_solo;
    struct mk_list *head;
    struct mk_list *tmp;
    struct flb_input_chunk *ic;
    struct flb_task *task;
    struct flb_config *cfg;
    struct cio_ctx *cio;
    struct mk_event_loop *evl;
    struct cio_options opts = {0};
    char *root_path;
    char stream_path[PATH_MAX];
    char temp_path[128];
    char buf[2048];
    size_t shared_chunk_size;
    size_t solo_chunk_size;
    size_t total_limit;
    struct flb_input_chunk incoming = {0};

    snprintf(temp_path, sizeof(temp_path) - 1,
             "/input-chunk-prefer-deletable-files-%i/",
             getpid());
    temp_path[sizeof(temp_path) - 1] = '\0';

    root_path = flb_test_tmpdir_cat(temp_path);
    TEST_CHECK(root_path != NULL);
    if (!root_path) {
        return;
    }

    memset(buf, 0x5A, sizeof(buf));

    flb_init_env();
    cfg = flb_config_init();
    evl = mk_event_loop_create(256);

    TEST_CHECK(evl != NULL);
    if (!evl) {
        flb_config_exit(cfg);
        flb_free(root_path);
        return;
    }

    cfg->evl = evl;
    flb_log_create(cfg, FLB_LOG_STDERR, FLB_LOG_DEBUG, NULL);

    i_ins = flb_input_new(cfg, "dummy", NULL, FLB_TRUE);
    TEST_CHECK(i_ins != NULL);
    if (!i_ins) {
        flb_config_exit(cfg);
        flb_free(root_path);
        return;
    }
    i_ins->storage_type = CIO_STORE_FS;

    cio_options_init(&opts);
    opts.root_path = root_path;
    opts.log_cb = log_cb;
    opts.log_level = CIO_LOG_DEBUG;
    opts.flags = CIO_OPEN;

    cio = cio_create(&opts);
    TEST_CHECK(cio != NULL);
    if (!cio) {
        flb_input_exit_all(cfg);
        flb_output_exit(cfg);
        flb_config_exit(cfg);
        flb_free(root_path);
        return;
    }

    flb_storage_input_create(cio, i_ins);
    flb_input_init_all(cfg);

    snprintf(stream_path, sizeof(stream_path) - 1,
             "%s/%s", root_path, i_ins->name);
    stream_path[sizeof(stream_path) - 1] = '\0';

    o_shared = flb_output_new(cfg, "http", NULL, FLB_TRUE);
    o_solo = flb_output_new(cfg, "http", NULL, FLB_TRUE);
    TEST_CHECK(o_shared != NULL);
    TEST_CHECK(o_solo != NULL);
    if (!o_shared || !o_solo) {
        cio_destroy(cio);
        flb_input_exit_all(cfg);
        flb_output_exit(cfg);
        flb_config_exit(cfg);
        flb_free(root_path);
        return;
    }

    o_shared->id = 0;
    o_solo->id = 1;

    flb_output_set_property(o_shared, "match", "shared.*");
    flb_output_set_property(o_shared, "storage.total_limit_size", "10M");
    flb_output_set_property(o_solo, "match", "*");
    flb_output_set_property(o_solo, "storage.total_limit_size", "10M");

    TEST_CHECK_(flb_router_io_set(cfg) != -1, "unable to router");

    records = flb_mp_count(buf, sizeof(buf));

    TEST_CHECK(flb_input_chunk_append_raw(i_ins, FLB_INPUT_LOGS,
                                          records, "shared.one", 10,
                                          buf, sizeof(buf)) == 0);
    ic = mk_list_entry_last(&i_ins->chunks, struct flb_input_chunk, _head);
    shared_chunk_size = flb_input_chunk_get_real_size(ic);

    TEST_CHECK(flb_input_chunk_append_raw(i_ins, FLB_INPUT_LOGS,
                                          records, "solo.one", 8,
                                          buf, sizeof(buf)) == 0);
    ic = mk_list_entry_last(&i_ins->chunks, struct flb_input_chunk, _head);
    solo_chunk_size = flb_input_chunk_get_real_size(ic);

    total_limit = shared_chunk_size + solo_chunk_size + (solo_chunk_size / 2);
    o_solo->total_limit_size = total_limit;

    chunk_file_count = count_chunk_files(stream_path);
    TEST_CHECK(chunk_file_count == 2);

    TEST_CHECK(flb_input_chunk_append_raw(i_ins, FLB_INPUT_LOGS,
                                          records, "solo.two", 8,
                                          buf, sizeof(buf)) == 0);

    chunk_file_count = count_chunk_files(stream_path);

    /*
     * The oldest chunk is shared with another output and cannot be unlinked
     * by only dropping a single route. When the solo output needs space, we
     * should prefer the next chunk that can actually be deleted.
     */
    TEST_CHECK(chunk_file_count == 2);
    TEST_CHECK(mk_list_size(&i_ins->chunks) == 2);

    /* Evicting a task-free chunk must clear a now-obsolete memory pause. */
    ic = mk_list_entry_last(&i_ins->chunks, struct flb_input_chunk, _head);
    incoming = *ic;
    i_ins->mem_buf_limit = flb_input_chunk_set_limits(i_ins);
    i_ins->mem_buf_status = FLB_INPUT_PAUSED;
    cfg->is_running = FLB_TRUE;
    cfg->is_ingestion_active = FLB_TRUE;
    TEST_CHECK(flb_input_chunk_find_space_new_data(&incoming, solo_chunk_size) == 0);
    TEST_CHECK(mk_list_size(&i_ins->chunks) == 1);
    TEST_CHECK(i_ins->mem_buf_status == FLB_INPUT_RUNNING);
    TEST_CHECK(i_ins->mem_chunks_size == flb_input_chunk_total_size(i_ins));
    TEST_CHECK(i_ins->mem_chunks_size < i_ins->mem_buf_limit);

    mk_list_foreach_safe(head, tmp, &i_ins->tasks) {
        task = mk_list_entry(head, struct flb_task, _head);
        flb_task_destroy(task, FLB_TRUE);
    }

    mk_list_foreach_safe(head, tmp, &i_ins->chunks) {
        ic = mk_list_entry(head, struct flb_input_chunk, _head);
        flb_input_chunk_destroy(ic, FLB_TRUE);
    }

    cio_destroy(cio);
    flb_router_exit(cfg);
    flb_input_exit_all(cfg);
    flb_output_exit(cfg);
    flb_config_exit(cfg);
    flb_free(root_path);
}

void flb_test_input_chunk_limit_with_many_outputs(void)
{
    int i;
    int records;
    struct flb_input_instance *i_ins;
    struct flb_output_instance *o_low;
    struct flb_output_instance *o_filler;
    struct flb_output_instance *o_high;
    struct mk_list *head;
    struct mk_list *tmp;
    struct flb_input_chunk *ic;
    struct flb_task *task;
    struct flb_config *cfg;
    struct cio_ctx *cio;
    struct mk_event_loop *evl;
    struct cio_options opts = {0};
    char *root_path;
    char temp_path[128];
    char buf[2048];
    ssize_t chunk_real_size;
    size_t first_chunk_size;

    snprintf(temp_path, sizeof(temp_path) - 1,
             "/input-chunk-many-outputs-%i/", getpid());
    temp_path[sizeof(temp_path) - 1] = '\0';

    root_path = flb_test_tmpdir_cat(temp_path);
    TEST_CHECK(root_path != NULL);
    if (!root_path) {
        return;
    }

    memset(buf, 0x5A, sizeof(buf));

    flb_init_env();
    cfg = flb_config_init();
    evl = mk_event_loop_create(256);

    TEST_CHECK(evl != NULL);
    if (!evl) {
        flb_config_exit(cfg);
        flb_free(root_path);
        return;
    }

    cfg->evl = evl;
    flb_log_create(cfg, FLB_LOG_STDERR, FLB_LOG_DEBUG, NULL);

    i_ins = flb_input_new(cfg, "dummy", NULL, FLB_TRUE);
    TEST_CHECK(i_ins != NULL);
    if (!i_ins) {
        flb_config_exit(cfg);
        flb_free(root_path);
        return;
    }
    i_ins->storage_type = CIO_STORE_FS;

    cio_options_init(&opts);
    opts.root_path = root_path;
    opts.log_cb = log_cb;
    opts.log_level = CIO_LOG_DEBUG;
    opts.flags = CIO_OPEN;

    cio = cio_create(&opts);
    TEST_CHECK(cio != NULL);
    if (!cio) {
        flb_input_exit_all(cfg);
        flb_output_exit(cfg);
        flb_config_exit(cfg);
        flb_free(root_path);
        return;
    }

    flb_storage_input_create(cio, i_ins);
    flb_input_init_all(cfg);

    o_low = flb_output_new(cfg, "http", NULL, FLB_TRUE);
    TEST_CHECK(o_low != NULL);
    if (!o_low) {
        cio_destroy(cio);
        flb_input_exit_all(cfg);
        flb_output_exit(cfg);
        flb_config_exit(cfg);
        flb_free(root_path);
        return;
    }
    flb_output_set_property(o_low, "match", "many.*");
    flb_output_set_property(o_low, "storage.total_limit_size", "10M");

    for (i = 0; i < 31; i++) {
        o_filler = flb_output_new(cfg, "http", NULL, FLB_TRUE);
        TEST_CHECK(o_filler != NULL);
        if (!o_filler) {
            cio_destroy(cio);
            flb_input_exit_all(cfg);
            flb_output_exit(cfg);
            flb_config_exit(cfg);
            flb_free(root_path);
            return;
        }
        flb_output_set_property(o_filler, "match", "filler.*");
    }

    o_high = flb_output_new(cfg, "http", NULL, FLB_TRUE);
    TEST_CHECK(o_high != NULL);
    if (!o_high) {
        cio_destroy(cio);
        flb_input_exit_all(cfg);
        flb_output_exit(cfg);
        flb_config_exit(cfg);
        flb_free(root_path);
        return;
    }
    TEST_CHECK(o_low->id == 0);
    TEST_CHECK(o_high->id == 32);
    flb_output_set_property(o_high, "match", "many.*");
    flb_output_set_property(o_high, "storage.total_limit_size", "10M");

    TEST_CHECK(flb_routes_mask_set_size(mk_list_size(&cfg->outputs),
                                        cfg->router) == 0);
    TEST_CHECK_(flb_router_io_set(cfg) != -1, "unable to router");

    records = flb_mp_count(buf, sizeof(buf));

    TEST_CHECK(flb_input_chunk_append_raw(i_ins, FLB_INPUT_LOGS,
                                          records, "many.one", 8,
                                          buf, sizeof(buf)) == 0);
    ic = mk_list_entry_last(&i_ins->chunks, struct flb_input_chunk, _head);
    chunk_real_size = flb_input_chunk_get_real_size(ic);
    TEST_CHECK(chunk_real_size > 0);
    if (chunk_real_size <= 0) {
        goto cleanup;
    }
    first_chunk_size = (size_t) chunk_real_size;
    o_high->total_limit_size = first_chunk_size + (first_chunk_size / 2);

    TEST_CHECK(flb_input_chunk_append_raw(i_ins, FLB_INPUT_LOGS,
                                          records, "many.two", 8,
                                          buf, sizeof(buf)) == 0);

    TEST_CHECK(mk_list_size(&i_ins->chunks) == 2);
    ic = mk_list_entry_first(&i_ins->chunks, struct flb_input_chunk, _head);
    TEST_CHECK(flb_routes_mask_get_bit(ic->routes_mask,
                                       o_low->id, cfg->router) == 1);
    TEST_CHECK(flb_routes_mask_get_bit(ic->routes_mask,
                                       o_high->id, cfg->router) == 0);
    TEST_CHECK(o_high->fs_chunks_size <= o_high->total_limit_size);

cleanup:
    mk_list_foreach_safe(head, tmp, &i_ins->tasks) {
        task = mk_list_entry(head, struct flb_task, _head);
        flb_task_destroy(task, FLB_TRUE);
    }

    mk_list_foreach_safe(head, tmp, &i_ins->chunks) {
        ic = mk_list_entry(head, struct flb_input_chunk, _head);
        flb_input_chunk_destroy(ic, FLB_TRUE);
    }

    cio_destroy(cio);
    flb_router_exit(cfg);
    flb_input_exit_all(cfg);
    flb_output_exit(cfg);
    flb_config_exit(cfg);
    flb_free(root_path);
}


/*
 * Inputs connected to one output through flb_router_connect_direct(), such
 * as the emitter of an output multiline processor, deliver only to it. The
 * chunk routes must not reserve or account bytes for other outputs matching
 * the tag, and a filesystem backlog must replay the direct route only.
 *
 * When owner_alias_is_other_name is set, the owner alias equals the name of
 * the other output, so resolving the stored label must honor its kind.
 */
#define DIRECT_ROUTE_NO_ALIAS            0
#define DIRECT_ROUTE_ALIAS_IS_OTHER_NAME 1
#define DIRECT_ROUTE_ALIAS_ADDED_AS_NAME 2
#define DIRECT_ROUTE_MAX_TAG             3

static void direct_route_owner_only(int alias_mode)
{
    int ret;
    int err;
    int route_count;
    int task_routes;
    int other_routes;
    int tag_len;
    char *tag;
    char *task_buf;
    char *root_path;
    char *chunk_name;
    char temp_path[128];
    struct flb_input_instance *i_ins;
    struct flb_input_instance *i_backlog;
    struct flb_output_instance *o_owner;
    struct flb_output_instance *o_other;
    struct flb_input_chunk *ic;
    struct flb_input_chunk *replayed;
    struct flb_chunk_direct_route *routes;
    struct flb_task *task;
    struct flb_task_route *task_route;
    struct flb_config *cfg;
    struct cio_ctx *cio;
    struct cio_stream *stream;
    struct cio_chunk *chunk;
    struct mk_event_loop *evl;
    struct mk_list *head;
    struct mk_list *tmp;
    struct cio_options opts = {0};
    struct flb_log_event_encoder *encoder;
    const char *tag_buf;

    snprintf(temp_path, sizeof(temp_path) - 1,
             "/input-chunk-direct-route-%i/", getpid());
    temp_path[sizeof(temp_path) - 1] = '\0';

    /* The largest tag the legacy chunk header accepts */
    tag_len = 10;
    if (alias_mode == DIRECT_ROUTE_MAX_TAG) {
        tag_len = FLB_INPUT_CHUNK_TAG_MAX;
    }
    tag = flb_malloc(tag_len + 1);
    TEST_CHECK(tag != NULL);
    if (!tag) {
        return;
    }
    memset(tag, 'x', tag_len);
    memcpy(tag, "direct.one", 10);
    tag[tag_len] = '\0';

    root_path = flb_test_tmpdir_cat(temp_path);
    TEST_CHECK(root_path != NULL);
    if (!root_path) {
        flb_free(tag);
        return;
    }

    encoder = flb_log_event_encoder_create(FLB_LOG_EVENT_FORMAT_DEFAULT);
    TEST_CHECK(encoder != NULL);
    if (!encoder) {
        flb_free(root_path);
        flb_free(tag);
        return;
    }
    ret = flb_log_event_encoder_begin_record(encoder);
    if (ret == FLB_EVENT_ENCODER_SUCCESS) {
        ret = flb_log_event_encoder_set_current_timestamp(encoder);
    }
    if (ret == FLB_EVENT_ENCODER_SUCCESS) {
        ret = flb_log_event_encoder_append_body_values(
                encoder,
                FLB_LOG_EVENT_CSTRING_VALUE("log"),
                FLB_LOG_EVENT_CSTRING_VALUE("direct route record"));
    }
    if (ret == FLB_EVENT_ENCODER_SUCCESS) {
        ret = flb_log_event_encoder_commit_record(encoder);
    }
    TEST_CHECK(ret == FLB_EVENT_ENCODER_SUCCESS);

    flb_init_env();
    cfg = flb_config_init();
    evl = mk_event_loop_create(256);
    TEST_CHECK(evl != NULL);
    if (!evl) {
        flb_config_exit(cfg);
        flb_log_event_encoder_destroy(encoder);
        flb_free(root_path);
        flb_free(tag);
        return;
    }
    cfg->evl = evl;
    flb_log_create(cfg, FLB_LOG_STDERR, FLB_LOG_DEBUG, NULL);

    i_ins = flb_input_new(cfg, "dummy", NULL, FLB_TRUE);
    i_backlog = flb_input_new(cfg, "dummy", NULL, FLB_TRUE);
    TEST_CHECK(i_ins != NULL && i_backlog != NULL);
    if (!i_ins || !i_backlog) {
        flb_input_exit_all(cfg);
        flb_config_exit(cfg);
        flb_log_event_encoder_destroy(encoder);
        flb_free(root_path);
        flb_free(tag);
        return;
    }
    i_ins->storage_type = CIO_STORE_FS;
    i_backlog->storage_type = CIO_STORE_FS;

    cio_options_init(&opts);
    opts.root_path = root_path;
    opts.log_cb = log_cb;
    opts.log_level = CIO_LOG_DEBUG;
    opts.flags = CIO_OPEN;

    cio = cio_create(&opts);
    TEST_CHECK(cio != NULL);
    if (!cio) {
        flb_input_exit_all(cfg);
        flb_config_exit(cfg);
        flb_log_event_encoder_destroy(encoder);
        flb_free(root_path);
        flb_free(tag);
        return;
    }
    flb_storage_input_create(cio, i_ins);
    flb_storage_input_create(cio, i_backlog);
    flb_input_init_all(cfg);

    o_owner = flb_output_new(cfg, "http", NULL, FLB_TRUE);
    o_other = flb_output_new(cfg, "http", NULL, FLB_TRUE);
    TEST_CHECK(o_owner != NULL && o_other != NULL);
    if (!o_owner || !o_other) {
        cio_destroy(cio);
        flb_input_exit_all(cfg);
        flb_output_exit(cfg);
        flb_config_exit(cfg);
        flb_log_event_encoder_destroy(encoder);
        flb_free(root_path);
        flb_free(tag);
        return;
    }
    flb_output_set_property(o_owner, "match", "direct.*");
    flb_output_set_property(o_owner, "storage.total_limit_size", "10M");
    flb_output_set_property(o_other, "match", "direct.*");
    flb_output_set_property(o_other, "storage.total_limit_size", "10M");
    if (alias_mode == DIRECT_ROUTE_ALIAS_IS_OTHER_NAME) {
        flb_output_set_property(o_owner, "alias", o_other->name);
    }

    TEST_CHECK(flb_routes_mask_set_size(mk_list_size(&cfg->outputs),
                                        cfg->router) == 0);
    TEST_CHECK_(flb_router_io_set(cfg) != -1, "unable to router");
    TEST_CHECK(flb_router_connect_direct(i_ins, o_owner) == 0);

    TEST_CHECK(flb_input_chunk_append_raw(i_ins, FLB_INPUT_LOGS,
                                          1, tag, tag_len,
                                          encoder->output_buffer,
                                          encoder->output_length) == 0);
    TEST_CHECK(mk_list_size(&i_ins->chunks) == 1);
    if (mk_list_size(&i_ins->chunks) != 1) {
        goto cleanup;
    }
    ic = mk_list_entry_first(&i_ins->chunks, struct flb_input_chunk, _head);

    /* Only the direct output reserves and accounts the chunk. */
    TEST_CHECK(flb_routes_mask_get_bit(ic->routes_mask,
                                       o_owner->id, cfg->router) == 1);
    TEST_CHECK(flb_routes_mask_get_bit(ic->routes_mask,
                                       o_other->id, cfg->router) == 0);
    TEST_CHECK(o_owner->fs_chunks_size > 0);
    TEST_CHECK(o_other->fs_chunks_size == 0);

    /* No room for routes next to this tag: the chunk keeps a legacy header. */
    if (alias_mode == DIRECT_ROUTE_MAX_TAG) {
        TEST_CHECK(flb_input_chunk_has_direct_routes(ic) == FLB_FALSE);
        TEST_CHECK(flb_input_chunk_get_tag(ic, &tag_buf, &ret) == 0);
        TEST_CHECK(ret == tag_len && memcmp(tag_buf, tag, tag_len) == 0);
    }
    else {
        /* The direct route is persisted in the chunk metadata. */
        routes = NULL;
        route_count = 0;
        TEST_CHECK(flb_input_chunk_has_direct_routes(ic) == FLB_TRUE);
        ret = flb_input_chunk_get_direct_routes(ic, &routes, &route_count);
        TEST_CHECK(ret == 0);
        TEST_CHECK(route_count == 1);
        if (ret == 0 && route_count == 1) {
            TEST_CHECK(routes[0].id == (uint32_t) o_owner->id);
        }
        if (routes) {
            flb_input_chunk_destroy_direct_routes(routes, route_count);
        }
    }

    /* Close the chunk as on shutdown, keeping its file. */
    chunk = (struct cio_chunk *) ic->chunk;
    stream = chunk->st;
    chunk_name = flb_strdup(chunk->name);
    TEST_CHECK(chunk_name != NULL);
    if (!chunk_name) {
        goto cleanup;
    }
    flb_hash_table_del_ptr(i_ins->ht_log_chunks, tag, tag_len, ic);
    flb_input_chunk_destroy(ic, FLB_FALSE);

    /*
     * The route was stored by name. An alias equal to that name, added
     * before the restart, must not hide the output from the name lookup.
     */
    if (alias_mode == DIRECT_ROUTE_ALIAS_ADDED_AS_NAME) {
        TEST_CHECK(flb_output_set_property(o_owner, "alias",
                                           o_owner->name) == 0);
    }

    /* Replay it through an input without direct routes, as the backlog does. */
    chunk = cio_chunk_open(cio, stream, chunk_name, CIO_OPEN, 0, &ret);
    flb_free(chunk_name);
    TEST_CHECK(chunk != NULL);
    if (!chunk) {
        goto cleanup;
    }
    if (cio_chunk_is_up(chunk) == CIO_FALSE) {
        TEST_CHECK(cio_chunk_up_force(chunk) == CIO_OK);
    }

    replayed = flb_input_chunk_map(i_backlog, FLB_INPUT_LOGS, chunk);
    TEST_CHECK(replayed != NULL);
    if (!replayed) {
        /* cio_destroy() closes the chunk if mapping did not already free it */
        goto cleanup;
    }
    TEST_CHECK(flb_routes_mask_get_bit(replayed->routes_mask,
                                       o_owner->id, cfg->router) == 1);
    if (alias_mode == DIRECT_ROUTE_MAX_TAG) {
        /* A legacy header replays by the original tag, matching both outputs. */
        TEST_CHECK(flb_input_chunk_get_tag(replayed, &tag_buf, &ret) == 0);
        TEST_CHECK(ret == tag_len && memcmp(tag_buf, tag, tag_len) == 0);
        TEST_CHECK(flb_routes_mask_get_bit(replayed->routes_mask,
                                           o_other->id, cfg->router) == 1);
        TEST_CHECK(o_owner->fs_chunks_size > 0);
        TEST_CHECK(o_other->fs_chunks_size == o_owner->fs_chunks_size);
    }
    else {
        TEST_CHECK(flb_routes_mask_get_bit(replayed->routes_mask,
                                           o_other->id, cfg->router) == 0);
        TEST_CHECK(o_other->fs_chunks_size == 0);
    }

    /* Check the actual task routes as well as the accounting mask. */
    task_buf = flb_malloc(encoder->output_length);
    TEST_CHECK(task_buf != NULL);
    if (!task_buf) {
        goto cleanup;
    }
    memcpy(task_buf, encoder->output_buffer, encoder->output_length);
    err = FLB_FALSE;
    task = flb_task_create(1, task_buf, encoder->output_length, i_backlog,
                           replayed, tag, tag_len, cfg, &err);
    TEST_CHECK(task != NULL);
    if (!task) {
        flb_free(task_buf);
        goto cleanup;
    }
    task_routes = 0;
    other_routes = 0;
    mk_list_foreach(head, &task->routes) {
        task_route = mk_list_entry(head, struct flb_task_route, _head);
        task_routes++;
        if (task_route->out != o_owner) {
            other_routes++;
        }
    }
    TEST_CHECK(task_routes == (alias_mode == DIRECT_ROUTE_MAX_TAG ? 2 : 1));
    TEST_CHECK(other_routes == (alias_mode == DIRECT_ROUTE_MAX_TAG ? 1 : 0));
    TEST_MSG("task routes: %d, routes to other outputs: %d", task_routes, other_routes);
    flb_task_destroy(task, FLB_TRUE);
    TEST_CHECK(o_owner->fs_chunks_size == 0);
    TEST_CHECK(o_other->fs_chunks_size == 0);

    /* The task event chunk only references the buffer */
    flb_free(task_buf);

cleanup:
    mk_list_foreach_safe(head, tmp, &i_backlog->chunks) {
        ic = mk_list_entry(head, struct flb_input_chunk, _head);
        flb_input_chunk_destroy(ic, FLB_TRUE);
    }
    mk_list_foreach_safe(head, tmp, &i_ins->chunks) {
        ic = mk_list_entry(head, struct flb_input_chunk, _head);
        flb_input_chunk_destroy(ic, FLB_TRUE);
    }

    cio_destroy(cio);
    flb_router_exit(cfg);
    flb_input_exit_all(cfg);
    flb_output_exit(cfg);
    flb_config_exit(cfg);
    flb_log_event_encoder_destroy(encoder);
    flb_free(root_path);
    flb_free(tag);
}

void flb_test_input_chunk_direct_route_owner_only(void)
{
    direct_route_owner_only(DIRECT_ROUTE_NO_ALIAS);
}

void flb_test_input_chunk_direct_route_alias_name_collision(void)
{
    direct_route_owner_only(DIRECT_ROUTE_ALIAS_IS_OTHER_NAME);
}

void flb_test_input_chunk_direct_route_name_gains_alias(void)
{
    direct_route_owner_only(DIRECT_ROUTE_ALIAS_ADDED_AS_NAME);
}

void flb_test_input_chunk_direct_route_max_tag(void)
{
    direct_route_owner_only(DIRECT_ROUTE_MAX_TAG);
}


/* Test list */
TEST_LIST = {
    {"input_chunk_exceed_limit",       flb_test_input_chunk_exceed_limit},
    {"input_chunk_buffer_valid",       flb_test_input_chunk_buffer_valid},
    {"input_chunk_dropping_chunks",    flb_test_input_chunk_dropping_chunks},
    {"input_chunk_fs_chunk_size_real", flb_test_input_chunk_fs_chunks_size_real},
    {"input_chunk_correct_total_records", flb_test_input_chunk_correct_total_records},
    {"input_chunk_grouped_auto_records", flb_test_input_chunk_grouped_auto_records},
    {"input_chunk_grouped_release_space_drop_counters",
     flb_test_input_chunk_grouped_release_space_drop_counters},
    {"input_chunk_prefers_deletable_files_on_limit",
     flb_test_input_chunk_prefers_deletable_files_on_limit},
    {"input_chunk_limit_with_many_outputs",
     flb_test_input_chunk_limit_with_many_outputs},
    {"input_chunk_direct_route_owner_only",
     flb_test_input_chunk_direct_route_owner_only},
    {"input_chunk_direct_route_alias_name_collision",
     flb_test_input_chunk_direct_route_alias_name_collision},
    {"input_chunk_direct_route_name_gains_alias",
     flb_test_input_chunk_direct_route_name_gains_alias},
    {"input_chunk_direct_route_max_tag",
     flb_test_input_chunk_direct_route_max_tag},
    {NULL, NULL}
};
