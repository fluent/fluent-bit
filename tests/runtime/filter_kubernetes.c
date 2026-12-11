/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#define _GNU_SOURCE /* for accept4 */
#include <fluent-bit.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_info.h>
#include "flb_tests_runtime.h"
#ifdef FLB_SYSTEM_LINUX
#include "../../plugins/filter_kubernetes/kube_conf.h"
#include "../../plugins/filter_kubernetes/kube_meta.h"
#endif

#include <sys/types.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <unistd.h>
#endif
#define KUBE_TEST_WAIT_STEP_MS  10
#define KUBE_TEST_TIMEOUT_MS  5000

struct kube_test {
    flb_ctx_t *flb;
};

struct kube_test_result {
    const char *target;
    const char *suffix;
    int   type;
    int   nMatched;
};

struct local_logs_result {
    int nMatched;
};

static void wait_with_timeout(uint32_t timeout_ms, int *matched, int expected)
{
    struct flb_time start_time;
    struct flb_time end_time;
    struct flb_time diff_time;
    uint64_t elapsed_time_flb = 0;

    flb_time_get(&start_time);

    while (true) {
        if (*matched >= expected) {
            break;
        }

        flb_time_msleep(KUBE_TEST_WAIT_STEP_MS);
        flb_time_get(&end_time);
        flb_time_diff(&end_time, &start_time, &diff_time);
        elapsed_time_flb = flb_time_to_nanosec(&diff_time) / 1000000;

        if (elapsed_time_flb >= timeout_ms) {
            flb_warn("[timeout] elapsed_time: %ld", elapsed_time_flb);
            break;
        }
    }
}

/* Test target mode */
#define KUBE_TAIL     0
#define KUBE_SYSTEMD  1

#ifdef FLB_HAVE_SYSTEMD
int flb_test_systemd_send(void);
char kube_test_id[64];
#endif

/* Constants */
#define KUBE_IP          "127.0.0.1"
#define KUBE_PORT        "8002"
#define KUBE_URL         "http://" KUBE_IP ":" KUBE_PORT
#define DPATH            FLB_TESTS_DATA_PATH "/data/kubernetes"
#ifdef _WIN32
#define KUBE_TAG_REGEX   "^.*[\\\\/]log[\\\\/](?:[^\\\\/]+[\\\\/])?" \
                         "(?<namespace>.+)_(?<pod>.+)_(?<container>.+)\\.log$"
#else
#define KUBE_TAG_REGEX   "^" DPATH "/log/(?:[^/]+/)?" \
                         "(?<namespace>.+)_(?<pod>.+)_(?<container>.+)\\.log$"
#endif

static int file_to_buf(const char *path, char **out_buf, size_t *out_size)
{
    int ret;
    long bytes;
    char *buf;
    FILE *fp;
    struct stat st;
    const char *file_mode = "r";

#ifdef FLB_SYSTEM_WINDOWS
    file_mode = "rb";
#endif

    ret = stat(path, &st);
    if (ret == -1) {
        return -1;
    }

    fp = fopen(path, file_mode);
    if (!fp) {
        return -1;
    }

    buf = flb_malloc(st.st_size + 1);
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
    buf[st.st_size] = '\0';

    fclose(fp);
    *out_buf = buf;
    *out_size = st.st_size;

    return 0;
}

/* Given a target, lookup the .out file and return it content in a new buffer */
static char *get_out_file_content(const char *target, const char *suffix)
{
    int ret;
    char file[PATH_MAX];
    char *p;
    char *out_buf;
    size_t out_size;

    if (suffix) {
        snprintf(file, sizeof(file) - 1, DPATH "/out/%s_%s.out", target, suffix);
    }
    else {
        snprintf(file, sizeof(file) - 1, DPATH "/out/%s.out", target);
    }

    ret = file_to_buf(file, &out_buf, &out_size);
    TEST_CHECK_(ret == 0, "getting output file content: %s", file);
    if (ret != 0) {
        return NULL;
    }

    /* Sanitize content, get rid of ending \n */
    p = out_buf + (out_size - 1);
    while (*p == '\n' || *p == '\r') p--;
    *++p = '\0';

    return out_buf;
}

static int cb_check_result(void *record, size_t size, void *data)
{
    struct kube_test_result *result;
    char *out = NULL;

    result = (struct kube_test_result *) data;

    if (result->type == KUBE_SYSTEMD) {
        char *skip_record, *skip_out;
        int check;

        out = get_out_file_content(result->target, result->suffix);
        if (!out) {
            goto exit;
        }
        /* Skip the other records since some are created by systemd,
           only check the kubernetes annotations
         */
        skip_out = strstr(out, "\"kubernetes\":");
        skip_record = strstr(record, "\"kubernetes\":");
        if (skip_out && skip_record) {
            check = strcmp(skip_record, skip_out);
            TEST_CHECK(check == 0);
            if (check != 0) {
                printf("skip_record: %s\nskip_out: %s\n",
                         skip_record, skip_out);
            }
            result->nMatched++;
        }
    } else {
        char *check;
        char streamfilter[64] = {'\0'};

        if (result->suffix && *result->suffix) {
            sprintf(streamfilter, "\"stream\":\"%s\"", result->suffix);
        }
        if (!*streamfilter ||
            strstr(record, streamfilter)) {
            out = get_out_file_content(result->target, result->suffix);
            if (!out) {
                goto exit;
            }
            /*
             * Our validation is: check that the content of out file is found
             * in the output record.
             */
            check = strstr(record, out);
            TEST_CHECK_(check != NULL,
                       "comparing expected record with actual record");
            if (check == NULL) {
                if (result->suffix) {
                    printf("Target: %s, suffix: %s\n",
                           result->target, result->suffix);
                }
                else
                {
                    printf("Target: %s\n",
                           result->target);
                }
                printf("Expected record:\n%s\n"
                       "Actual record:\n%s\n",
                       out, (char *)record);
            }
            result->nMatched++;
        }
    }

exit:
    if (size > 0) {
        flb_free(record);
    }
    if (out) {
        flb_free(out);
    }
    return 0;
}

static void kube_test(const char *target, int type, const char *suffix, int nExpected, ...)
{
    int ret;
    int in_ffd;
    int filter_ffd;
    int out_ffd;
    int wait_for_zero = FLB_FALSE;
    char *key;
    char *value;
    char path[PATH_MAX];
    va_list va;
    struct kube_test ctx;
    struct flb_lib_out_cb cb_data;
    struct kube_test_result result = {0};

    result.nMatched = 0;
    result.target = target;
    result.suffix = suffix;
    result.type = type;

    ctx.flb = flb_create();
    TEST_CHECK_(ctx.flb != NULL, "initialising service");
    if (!ctx.flb) {
        goto exit;
    }

    ret = flb_service_set(ctx.flb,
                          "Flush", "0.2",
                          "Grace", "1",
                          "Log_Level", "error",
                          "Parsers_File", DPATH "/parsers.conf",
                          NULL);
    TEST_CHECK_(ret == 0, "setting service options");

    if (type == KUBE_TAIL) {
        /* Compose path based on target */
        snprintf(path, sizeof(path) - 1, DPATH "/log/%s.log", target);
        TEST_CHECK_(access(path, R_OK) == 0, "accessing log file: %s", path);
        in_ffd = flb_input(ctx.flb, "tail", NULL);
        TEST_CHECK_(in_ffd >= 0, "initialising input");
        ret = flb_input_set(ctx.flb, in_ffd,
                            "Tag", "kube.<namespace>.<pod>.<container>",
                            "Tag_Regex", KUBE_TAG_REGEX,
                            "Path", path,
                            "Parser", "docker",
                            "Docker_Mode", "On",
                            "read_from_head", "on",
                            NULL);
        TEST_CHECK_(ret == 0, "setting input options");
    }
#ifdef FLB_HAVE_SYSTEMD
    else if (type == KUBE_SYSTEMD) {
        sprintf(kube_test_id, "KUBE_TEST=%u%lu", getpid(), random());
        in_ffd = flb_input(ctx.flb, "systemd", NULL);
        TEST_CHECK_(in_ffd >= 0, "initialising input");
        ret = flb_input_set(ctx.flb, in_ffd,
                            "Tag", "kube.*",
                            "Systemd_Filter", kube_test_id,
                            NULL);
        TEST_CHECK_(ret == 0, "setting input options");
    }
#endif

    filter_ffd = flb_filter(ctx.flb, "kubernetes", NULL);
    TEST_CHECK_(filter_ffd >= 0, "initialising filter");
    ret = flb_filter_set(ctx.flb, filter_ffd,
                         "Match", "kube.*",
                         "Kube_Url", KUBE_URL,
                         "Kube_Meta_Preload_Cache_Dir", DPATH "/meta",
                         NULL);
    TEST_CHECK_(ret == 0, "setting filter options");

    /* Iterate number of arguments for filter_kubernetes additional options */
    va_start(va, nExpected);
    while ((key = va_arg(va, char *))) {
        value = va_arg(va, char *);
        if (!value) {
            /* Wrong parameter */
            break;
        }
        if (strcasecmp(key, "Namespace_Exclude") == 0 &&
            strcasecmp(value, "On") == 0) {
            wait_for_zero = FLB_TRUE;
        }
        ret = flb_filter_set(ctx.flb, filter_ffd, key, value, NULL);
        TEST_CHECK_(ret == 0, "setting filter additional options");
    }
    va_end(va);

    if (type == KUBE_TAIL) {
        ret = flb_filter_set(ctx.flb, filter_ffd,
                             "Regex_Parser", "kubernetes-tag",
                             "Kube_Tag_Prefix", "kube.",
                             NULL);
        TEST_CHECK_(ret == 0, "setting filter specific options");
    }
#ifdef FLB_HAVE_SYSTEMD
    else if (type == KUBE_SYSTEMD) {
        ret = flb_filter_set(ctx.flb, filter_ffd,
                             "Use_Journal", "On",
                             NULL);
        TEST_CHECK_(ret == 0, "setting filter specific options");
    }
#endif

    /* Prepare output callback context*/
    cb_data.cb = cb_check_result;
    cb_data.data = &result;

    /* Output */
    out_ffd = flb_output(ctx.flb, "lib", (void *) &cb_data);
    TEST_CHECK_(out_ffd >= 0, "initialising output");
    flb_output_set(ctx.flb, out_ffd,
                   "Match", "kube.*",
                   "format", "json",
                   NULL);
    TEST_CHECK_(ret == 0, "setting output options");

#ifdef FLB_HAVE_SYSTEMD
    /*
     * If the source of data is Systemd, just let the output lib plugin
     * to process one record only, otherwise when the test case stop after
     * the first callback it destroy the contexts, but out_lib still have
     * pending data to flush. This option solves the problem.
     */
    if (type == KUBE_SYSTEMD) {
        flb_output_set(ctx.flb, out_ffd,
                       "Max_Records", "1",
                       NULL);
        TEST_CHECK_(ret == 0, "setting output specific options");
    }
#endif

    /* Start the engine */
    ret = flb_start(ctx.flb);
    TEST_CHECK_(ret == 0, "starting engine");
    if (ret == -1) {
        goto exit;
    }
#ifdef FLB_HAVE_SYSTEMD
    if (type == KUBE_SYSTEMD) {
        TEST_CHECK_(flb_test_systemd_send() >= 0,
                    "sending sample message to journal");
    }
#endif

    /* Zero-output namespace exclusion cases must observe the full timeout. */
    if (nExpected == 0 && wait_for_zero == FLB_TRUE) {
        flb_time_msleep(KUBE_TEST_TIMEOUT_MS);
    }
    else {
        wait_with_timeout(KUBE_TEST_TIMEOUT_MS, &result.nMatched, nExpected);
    }

    TEST_CHECK(result.nMatched == nExpected);
    TEST_MSG("result.nMatched: %i\nnExpected: %i", result.nMatched, nExpected);

    ret = flb_stop(ctx.flb);
    TEST_CHECK_(ret == 0, "stopping engine");

exit:
    if (ctx.flb) {
        flb_destroy(ctx.flb);
    }
}

static int cb_check_local_logs_result(void *record, size_t size, void *data)
{
    struct local_logs_result *result;
    char *out;

    result = (struct local_logs_result *) data;
    out = (char *) record;

    if (strstr(out, "[input:fluentbit_logs:fluentbit_logs.0] storage_strategy") != NULL &&
        strstr(out, "\"kubernetes\":") != NULL &&
        strstr(out, "\"pod_name\":\"kairosdb-914055854-b63vq\"") != NULL &&
        strstr(out, "\"namespace_name\":\"default\"") != NULL &&
        strstr(out, "\"pod_id\":\"d6c53deb-05a4-11e8-a8c4-080027435fb7\"") != NULL &&
        strstr(out, "\"labels\":{\"name\":\"kairosdb\"") != NULL) {
        result->nMatched++;
    }

    if (size > 0) {
        flb_free(record);
    }

    return 0;
}

static void flb_test_local_fluentbit_logs()
{
    int ret;
    int in_ffd;
    int filter_ffd;
    int out_ffd;
    char *old_hostname;
    struct kube_test ctx;
    struct flb_lib_out_cb cb_data;
    struct local_logs_result result = {0};

    ctx.flb = flb_create();
    TEST_CHECK_(ctx.flb != NULL, "initialising service");
    if (!ctx.flb) {
        return;
    }

    old_hostname = getenv("HOSTNAME");
    if (old_hostname != NULL) {
        old_hostname = flb_strdup(old_hostname);
    }

    ret = setenv("HOSTNAME", "kairosdb-914055854-b63vq", 1);
    TEST_CHECK_(ret == 0, "setting HOSTNAME");

    ret = flb_service_set(ctx.flb,
                          "Flush", "0.2",
                          "Grace", "1",
                          "Log_Level", "info",
                          NULL);
    TEST_CHECK_(ret == 0, "setting service options");

    in_ffd = flb_input(ctx.flb, "fluentbit_logs", NULL);
    TEST_CHECK_(in_ffd >= 0, "initialising input");
    ret = flb_input_set(ctx.flb, in_ffd,
                        "Tag", "fluentbit.internal",
                        NULL);
    TEST_CHECK_(ret == 0, "setting input options");

    filter_ffd = flb_filter(ctx.flb, "kubernetes", NULL);
    TEST_CHECK_(filter_ffd >= 0, "initialising filter");
    ret = flb_filter_set(ctx.flb, filter_ffd,
                         "Match", "fluentbit.internal",
                         "Kube_Url", KUBE_URL,
                         "Kube_Meta_Preload_Cache_Dir", DPATH "/meta",
                         "Kube_Namespace_File", DPATH "/local/namespace",
                         "Kube_Token_File", DPATH "/local/token",
                         NULL);
    TEST_CHECK_(ret == 0, "setting filter options");

    cb_data.cb = cb_check_local_logs_result;
    cb_data.data = &result;

    out_ffd = flb_output(ctx.flb, "lib", (void *) &cb_data);
    TEST_CHECK_(out_ffd >= 0, "initialising output");
    ret = flb_output_set(ctx.flb, out_ffd,
                         "Match", "fluentbit.internal",
                         "format", "json",
                         NULL);
    TEST_CHECK_(ret == 0, "setting output options");

    ret = flb_start(ctx.flb);
    TEST_CHECK_(ret == 0, "starting engine");
    if (ret == -1) {
        goto exit;
    }

    wait_with_timeout(KUBE_TEST_TIMEOUT_MS, &result.nMatched, 1);

    TEST_CHECK(result.nMatched == 1);
    TEST_MSG("result.nMatched: %i\nnExpected: 1", result.nMatched);

    flb_log_set_level(ctx.flb->config, FLB_LOG_ERROR);

    ret = flb_stop(ctx.flb);
    TEST_CHECK_(ret == 0, "stopping engine");

exit:
    if (old_hostname != NULL) {
        setenv("HOSTNAME", old_hostname, 1);
        flb_free(old_hostname);
    }
    else {
        unsetenv("HOSTNAME");
    }

    flb_destroy(ctx.flb);
}

static void flb_test_pod_association_multiple_instances()
{
    int ret;
    int in_ffd;
    int filter_ffd;
    int out_ffd;
    flb_ctx_t *ctx;

    ctx = flb_create();
    TEST_CHECK_(ctx != NULL, "initialising service");
    if (!ctx) {
        return;
    }

    ret = flb_service_set(ctx,
                          "Flush", "0.2",
                          "Grace", "1",
                          "Log_Level", "error",
                          NULL);
    TEST_CHECK_(ret == 0, "setting service options");

    in_ffd = flb_input(ctx, "dummy", NULL);
    TEST_CHECK_(in_ffd >= 0, "initialising input");
    ret = flb_input_set(ctx, in_ffd,
                        "Tag", "application.test",
                        "Samples", "1",
                        NULL);
    TEST_CHECK_(ret == 0, "setting input options");

    filter_ffd = flb_filter(ctx, "kubernetes", NULL);
    TEST_CHECK_(filter_ffd >= 0, "initialising first filter");
    ret = flb_filter_set(ctx, filter_ffd,
                         "Match", "application.*",
                         "Dummy_Meta", "On",
                         "Use_Pod_Association", "On",
                         "AWS_Pod_Service_Preload_Cache_Dir",
                         DPATH "/pod-service",
                         "AWS_Pod_Service_Map_Refresh_Interval", "1",
                         NULL);
    TEST_CHECK_(ret == 0, "setting first filter options");

    filter_ffd = flb_filter(ctx, "kubernetes", NULL);
    TEST_CHECK_(filter_ffd >= 0, "initialising second filter");
    ret = flb_filter_set(ctx, filter_ffd,
                         "Match", "dataplane.*",
                         "Dummy_Meta", "On",
                         "Use_Pod_Association", "On",
                         "AWS_Pod_Service_Preload_Cache_Dir",
                         DPATH "/pod-service",
                         "AWS_Pod_Service_Map_Refresh_Interval", "1",
                         NULL);
    TEST_CHECK_(ret == 0, "setting second filter options");

    out_ffd = flb_output(ctx, "null", NULL);
    TEST_CHECK_(out_ffd >= 0, "initialising output");
    ret = flb_output_set(ctx, out_ffd, "Match", "*", NULL);
    TEST_CHECK_(ret == 0, "setting output options");

    ret = flb_start(ctx);
    TEST_CHECK_(ret == 0, "starting engine");
    if (ret == 0) {
        flb_time_msleep(100);
        ret = flb_stop(ctx);
        TEST_CHECK_(ret == 0, "stopping engine");
    }

    flb_destroy(ctx);
}


static void flb_test_pod_association_refresh_unreachable()
{
    int ret;
    int in_ffd;
    int filter_ffd;
    int out_ffd;
    flb_ctx_t *ctx;

    ctx = flb_create();
    TEST_CHECK_(ctx != NULL, "initialising service");
    if (!ctx) {
        return;
    }

    ret = flb_service_set(ctx,
                          "Flush", "0.2",
                          "Grace", "1",
                          "Log_Level", "error",
                          NULL);
    TEST_CHECK_(ret == 0, "setting service options");

    in_ffd = flb_input(ctx, "dummy", NULL);
    TEST_CHECK_(in_ffd >= 0, "initialising input");
    ret = flb_input_set(ctx, in_ffd,
                        "Tag", "application.test",
                        "Samples", "1",
                        NULL);
    TEST_CHECK_(ret == 0, "setting input options");

    /*
     * No preload cache directory: every refresh interval attempts the
     * HTTP fetch against an unreachable endpoint, exercising the pod
     * association upstream rebuild cycle in the background thread. The
     * TLS fixtures let initialization succeed so each cycle reaches the
     * connection attempt instead of failing at TLS setup.
     */
    filter_ffd = flb_filter(ctx, "kubernetes", NULL);
    TEST_CHECK_(filter_ffd >= 0, "initialising filter");
    ret = flb_filter_set(ctx, filter_ffd,
                         "Match", "application.*",
                         "Dummy_Meta", "On",
                         "Use_Pod_Association", "On",
                         "AWS_Pod_Association_Host", "127.0.0.1",
                         "AWS_Pod_Association_Port", "1",
                         "AWS_Pod_Service_Map_Refresh_Interval", "1",
                         "AWS_Pod_Association_Host_Server_CA_File",
                         FLB_TESTS_DATA_PATH "/data/tls/certificate.pem",
                         "AWS_Pod_Association_Host_Client_Cert_File",
                         FLB_TESTS_DATA_PATH "/data/tls/certificate.pem",
                         "AWS_Pod_Association_Host_Client_Key_File",
                         FLB_TESTS_DATA_PATH "/data/tls/private_key.pem",
                         NULL);
    TEST_CHECK_(ret == 0, "setting filter options");

    out_ffd = flb_output(ctx, "null", NULL);
    TEST_CHECK_(out_ffd >= 0, "initialising output");
    ret = flb_output_set(ctx, out_ffd, "Match", "*", NULL);
    TEST_CHECK_(ret == 0, "setting output options");

    ret = flb_start(ctx);
    TEST_CHECK_(ret == 0, "starting engine");
    if (ret == 0) {
        /* let a few refresh cycles run */
        flb_time_msleep(2500);
        ret = flb_stop(ctx);
        TEST_CHECK_(ret == 0, "stopping engine");
    }

    flb_destroy(ctx);
}


#define flb_test_core(target, suffix, nExpected) \
    kube_test("core/" target, KUBE_TAIL, suffix, nExpected, NULL);

static void flb_test_core_base()
{
    flb_test_core("core_base_fluent-bit", NULL, 1);
}

static void flb_test_core_no_meta()
{
    flb_test_core("core_no-meta_text", NULL, 1);
}

static void flb_test_core_unescaping_text()
{
    flb_test_core("core_unescaping_text", NULL, 1);
}

static void flb_test_core_unescaping_json()
{
    flb_test_core("core_unescaping_json", NULL, 1);
}

#define flb_test_namespace_labels_and_annotations(target, suffix, nExpected) \
    kube_test("core/" target, KUBE_TAIL, suffix, nExpected, \
              "Namespace_labels", "On", \
              "Namespace_annotations", "On", \
              NULL); \

static void flb_test_core_base_with_namespace_labels_and_annotations()
{
    flb_test_namespace_labels_and_annotations("core_base-with-namespace-labels-and-annotations_fluent-bit", NULL, 1);
}

#define flb_test_namespace_exclude(target, suffix, nExpected, ...) \
    kube_test("namespace-exclude/" target, KUBE_TAIL, suffix, nExpected, \
              __VA_ARGS__, \
              NULL); \

static void flb_test_namespace_exclude_enabled()
{
    flb_test_namespace_exclude("namespace-exclude-true_base_text", NULL, 0,
                               "Namespace_Exclude", "On");
}

static void flb_test_namespace_exclude_false()
{
    flb_test_namespace_exclude("namespace-exclude-false_base_text", NULL, 1,
                               "Namespace_Exclude", "On");
}

static void flb_test_namespace_exclude_disabled()
{
    flb_test_namespace_exclude("namespace-exclude-true_base_text", NULL, 1,
                               "Namespace_Exclude", "Off");
}

static void flb_test_namespace_exclude_ignores_stdout_annotation_stdout()
{
    flb_test_namespace_exclude("namespace-exclude-stdout_base_text", "stdout", 1,
                               "Namespace_Exclude", "On");
}

static void flb_test_namespace_exclude_ignores_stdout_annotation_stderr()
{
    flb_test_namespace_exclude("namespace-exclude-stdout_base_text", "stderr", 1,
                               "Namespace_Exclude", "On");
}

static void flb_test_namespace_exclude_metadata_only()
{
    flb_test_namespace_exclude("namespace-exclude-true_base_text", NULL, 0,
                               "Namespace_Exclude", "On",
                               "Namespace_Metadata_Only", "On");
}

static void flb_test_namespace_exclude_with_pod_exclude()
{
    kube_test("annotations-exclude/annotations-exclude_default_text",
              KUBE_TAIL,
              NULL,
              0,
              "Namespace_Exclude", "On",
              "K8s-Logging.Exclude", "On",
              NULL);
}

static void flb_test_namespace_exclude_pod_override()
{
    flb_test_namespace_exclude("namespace-exclude-true_override_text", NULL, 1,
                               "Namespace_Exclude", "On");
}

static void flb_test_namespace_exclude_invalid_pod_override()
{
    flb_test_namespace_exclude("namespace-exclude-true_invalid-override_text", NULL, 0,
                               "Namespace_Exclude", "On");
}

static void flb_test_namespace_exclude_pod_stdout_override_stdout()
{
    flb_test_namespace_exclude("namespace-exclude-true_stream-override_text",
                               "stdout", 1,
                               "Namespace_Exclude", "On");
}

static void flb_test_namespace_exclude_pod_stdout_override_stderr()
{
    flb_test_namespace_exclude("namespace-exclude-true_stream-override_text",
                               "stderr", 0,
                               "Namespace_Exclude", "On");
}

static void flb_test_kube_short_prefix_uat_podname()
{
    kube_test("core/core_uat-myapp-12345_fluent-bit",
              KUBE_TAIL,
              NULL,
              1,
              "Use_Tag_For_Meta", "On",
              NULL);
}


#define flb_test_owner_references(target, suffix, nExpected) \
    kube_test("core/" target, KUBE_TAIL, suffix, nExpected, \
              "Labels", "Off", \
              "Annotations", "Off", \
              "Owner_References", "On", \
              NULL); \

static void flb_test_core_base_with_owner_references()
{
    flb_test_owner_references("core_base-with-owner-references_fluent-bit", NULL, 1);
}

#define flb_test_options_use_kubelet_enabled(target, suffix, nExpected) \
    kube_test("options/" target, KUBE_TAIL, suffix, nExpected, \
              "use_kubelet", "true", \
              "kubelet_port", "8002", \
              NULL); \

#define flb_test_options_use_kubelet_disabled(target, suffix, nExpected) \
    kube_test("options/" target, KUBE_TAIL, suffix, nExpected, \
              "use_kubelet", "false", \
              "kubelet_port", "8002", \
              NULL); \


static void flb_test_options_use_kubelet_enabled_json()
{
    flb_test_options_use_kubelet_enabled("options_use-kubelet-enabled_fluent-bit", NULL, 1);
}

static void flb_test_options_use_kubelet_disabled_json()
{
    flb_test_options_use_kubelet_disabled("options_use-kubelet-disabled_fluent-bit", NULL, 1);
}

#define flb_test_options_merge_log_enabled(target, suffix, nExpected) \
    kube_test("options/" target, KUBE_TAIL, suffix, nExpected, \
              "Merge_Log", "On", \
              NULL); \

#define flb_test_options_merge_log_disabled(target, suffix, nExpected) \
    kube_test("options/" target, KUBE_TAIL, suffix, nExpected, \
              NULL); \

static void flb_test_options_merge_log_enabled_text()
{
    flb_test_options_merge_log_enabled("options_merge-log-enabled_text", NULL, 1);
}

static void flb_test_options_merge_log_enabled_json()
{
    flb_test_options_merge_log_enabled("options_merge-log-enabled_json", NULL, 1);
}

static void flb_test_options_merge_log_enabled_invalid_json()
{
    flb_test_options_merge_log_enabled("options_merge-log-enabled_invalid-json", NULL, 1);
}

static void flb_test_options_merge_log_disabled_json()
{
    flb_test_options_merge_log_disabled("options_merge-log-disabled_json", NULL, 1);
}

#define flb_test_options_merge_log_trim_enabled(target, suffix, nExpected) \
    kube_test("options/" target, KUBE_TAIL, suffix, nExpected, \
              "Merge_Log", "On", \
              NULL); \

#define flb_test_options_merge_log_trim_disabled(target, suffix, nExpected) \
    kube_test("options/" target, KUBE_TAIL, suffix, nExpected, \
              "Merge_Log", "On", \
              "Merge_Log_Trim", "Off", \
              NULL); \

static void flb_test_options_merge_log_trim_enabled_json()
{
    flb_test_options_merge_log_trim_enabled("options_merge-log-trim-enabled_json", NULL, 1);
}

static void flb_test_options_merge_log_trim_disabled_json()
{
    flb_test_options_merge_log_trim_disabled("options_merge-log-trim-disabled_json", NULL, 1);
}

#define flb_test_options_merge_log_key(target, suffix, nExpected) \
    kube_test("options/" target, KUBE_TAIL, suffix, nExpected, \
              "Merge_Log", "On", \
              "Merge_Log_Key", "merge-log-key", \
              NULL); \

static void flb_test_options_merge_log_key_json()
{
    flb_test_options_merge_log_key("options_merge-log-key_json", NULL, 1);
}

#define flb_test_options_keep_log_enabled(target, suffix, nExpected) \
    kube_test("options/" target, KUBE_TAIL, suffix, nExpected, \
              "Merge_Log", "On", \
              NULL); \

#define flb_test_options_keep_log_disabled(target, suffix, nExpected) \
    kube_test("options/" target, KUBE_TAIL, suffix, nExpected, \
              "Merge_Log", "On", \
              "Keep_Log", "Off", \
              NULL); \

static void flb_test_options_keep_log_enabled_json()
{
    flb_test_options_keep_log_enabled("options_keep-log-enabled_json", NULL, 1);
}

static void flb_test_options_keep_log_disabled_json()
{
    flb_test_options_keep_log_disabled("options_keep-log-disabled_json", NULL, 1);
}

#define flb_test_options_k8s_logging_parser_disabled(target, suffix, nExpected) \
    kube_test("options/" target, KUBE_TAIL, suffix, nExpected, \
              "Merge_Log", "On", \
              NULL); \

static void flb_test_options_k8s_logging_parser_disabled_text_stdout()
{
    flb_test_options_k8s_logging_parser_disabled("options_k8s-logging-parser-disabled_text", "stdout", 1);
}

static void flb_test_options_k8s_logging_parser_disabled_text_stderr()
{
    flb_test_options_k8s_logging_parser_disabled("options_k8s-logging-parser-disabled_text", "stderr", 1);
}

#define flb_test_options_k8s_logging_exclude_disabled(target, suffix, nExpected) \
    kube_test("options/" target, KUBE_TAIL, suffix, nExpected, \
              "Merge_Log", "On", \
              NULL); \

static void flb_test_options_k8s_logging_exclude_disabled_text_stdout()
{
    flb_test_options_k8s_logging_exclude_disabled("options_k8s-logging-exclude-disabled_text", "stdout", 1);
}

static void flb_test_options_k8s_logging_exclude_disabled_text_stderr()
{
    flb_test_options_k8s_logging_exclude_disabled("options_k8s-logging-exclude-disabled_text", "stderr", 1);
}

#define flb_test_annotations(target, suffix, nExpected) \
    kube_test("annotations/" target, KUBE_TAIL, suffix, nExpected, \
              "K8s-Logging.Parser", "On", \
              "K8s-Logging.Exclude", "On", \
              NULL); \

static void flb_test_annotations_invalid_text()
{
    flb_test_annotations("annotations_invalid_text", NULL, 1);
}

#define flb_test_annotations_parser(target, suffix, nExpected) \
    kube_test("annotations-parser/" target, KUBE_TAIL, suffix, nExpected, \
              "K8s-Logging.Parser", "On", \
              "Merge_Log", "On", \
              "Keep_Log", "Off", \
              NULL); \

static void flb_test_annotations_parser_regex_with_time_text()
{
    flb_test_annotations_parser("annotations-parser_regex-with-time_text", NULL, 1);
}

static void flb_test_annotations_parser_regex_with_time_invalid_text_1()
{
    flb_test_annotations_parser("annotations-parser_regex-with-time_invalid-text-1", NULL, 1);
}

static void flb_test_annotations_parser_json_with_time_json()
{
    flb_test_annotations_parser("annotations-parser_json-with-time_json", NULL, 1);
}

static void flb_test_annotations_parser_json_with_time_invalid_json_1()
{
    flb_test_annotations_parser("annotations-parser_json-with-time_invalid-json-1", NULL, 1);
}

static void flb_test_annotations_parser_invalid_text_stdout()
{
    flb_test_annotations_parser("annotations-parser_invalid_text", "stdout", 1);
}

static void flb_test_annotations_parser_invalid_text_stderr()
{
    flb_test_annotations_parser("annotations-parser_invalid_text", "stderr", 1);
}

static void flb_test_annotations_parser_stdout_text_stdout()
{
    flb_test_annotations_parser("annotations-parser_stdout_text", "stdout", 1);
}

static void flb_test_annotations_parser_stdout_text_stderr()
{
    flb_test_annotations_parser("annotations-parser_stdout_text", "stderr", 1);
}

static void flb_test_annotations_parser_stderr_text_stdout()
{
    flb_test_annotations_parser("annotations-parser_stderr_text", "stdout", 1);
}

static void flb_test_annotations_parser_stderr_text_stderr()
{
    flb_test_annotations_parser("annotations-parser_stderr_text", "stderr", 1);
}

static void flb_test_annotations_parser_multiple_1_container_1_stdout()
{
    flb_test_annotations_parser("annotations-parser_multiple-1_container-1", "stdout", 1);
}

static void flb_test_annotations_parser_order_multiple_1_container_1_stdout()
{
    flb_test_annotations_parser("annotations-parser-order_multiple-1_container-1",
                                "stdout", 1);
}

static void flb_test_annotations_parser_multiple_1_container_1_stderr()
{
    flb_test_annotations_parser("annotations-parser_multiple-1_container-1", "stderr", 1);
}

static void flb_test_annotations_parser_multiple_1_container_2_stdout()
{
    flb_test_annotations_parser("annotations-parser_multiple-1_container-2", "stdout", 1);
}

static void flb_test_annotations_parser_multiple_1_container_2_stderr()
{
    flb_test_annotations_parser("annotations-parser_multiple-1_container-2", "stderr", 1);
}

static void flb_test_annotations_parser_multiple_1_container_3_stdout()
{
    flb_test_annotations_parser("annotations-parser_multiple-1_container-3", "stdout", 1);
}

static void flb_test_annotations_parser_multiple_1_container_3_stderr()
{
    flb_test_annotations_parser("annotations-parser_multiple-1_container-3", "stderr", 1);
}

static void flb_test_annotations_parser_multiple_1_container_4_stdout()
{
    flb_test_annotations_parser("annotations-parser_multiple-1_container-4", "stdout", 1);
}

static void flb_test_annotations_parser_multiple_1_container_4_stderr()
{
    flb_test_annotations_parser("annotations-parser_multiple-1_container-4", "stderr", 1);
}

static void flb_test_annotations_parser_multiple_1_container_5_stdout()
{
    flb_test_annotations_parser("annotations-parser_multiple-1_container-5", "stdout", 1);
}

static void flb_test_annotations_parser_multiple_1_container_5_stderr()
{
    flb_test_annotations_parser("annotations-parser_multiple-1_container-5", "stderr", 1);
}

static void flb_test_annotations_parser_multiple_2_container_1_stdout()
{
    flb_test_annotations_parser("annotations-parser_multiple-2_container-1", "stdout", 1);
}

static void flb_test_annotations_parser_multiple_2_container_1_stderr()
{
    flb_test_annotations_parser("annotations-parser_multiple-2_container-1", "stderr", 1);
}

static void flb_test_annotations_parser_multiple_2_container_2_stdout()
{
    flb_test_annotations_parser("annotations-parser_multiple-2_container-2", "stdout", 1);
}

static void flb_test_annotations_parser_multiple_2_container_2_stderr()
{
    flb_test_annotations_parser("annotations-parser_multiple-2_container-2", "stderr", 1);
}

static void flb_test_annotations_parser_multiple_2_container_3_stdout()
{
    flb_test_annotations_parser("annotations-parser_multiple-2_container-3", "stdout", 1);
}

static void flb_test_annotations_parser_multiple_2_container_3_stderr()
{
    flb_test_annotations_parser("annotations-parser_multiple-2_container-3", "stderr", 1);
}

static void flb_test_annotations_parser_multiple_2_container_4_stdout()
{
    flb_test_annotations_parser("annotations-parser_multiple-2_container-4", "stdout", 1);
}

static void flb_test_annotations_parser_multiple_2_container_4_stderr()
{
    flb_test_annotations_parser("annotations-parser_multiple-2_container-4", "stderr", 1);
}

static void flb_test_annotations_parser_multiple_2_container_5_stdout()
{
    flb_test_annotations_parser("annotations-parser_multiple-2_container-5", "stdout", 1);
}

static void flb_test_annotations_parser_multiple_2_container_5_stderr()
{
    flb_test_annotations_parser("annotations-parser_multiple-2_container-5", "stderr", 1);
}

#define flb_test_annotations_exclude(target, suffix, nExpected) \
    kube_test("annotations-exclude/" target, KUBE_TAIL, suffix, nExpected, \
              "K8s-Logging.Exclude", "On", \
              NULL); \

static void flb_test_annotations_exclude_default_text()
{
    flb_test_annotations_exclude("annotations-exclude_default_text", NULL, 0);
}

static void flb_test_annotations_exclude_invalid_text_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_invalid_text", "stdout", 1);
}

static void flb_test_annotations_exclude_invalid_text_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_invalid_text", "stderr", 1);
}

static void flb_test_annotations_exclude_stdout_text_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_stdout_text", "stdout", 0);
}

static void flb_test_annotations_exclude_stdout_text_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_stdout_text", "stderr", 1);
}

static void flb_test_annotations_exclude_stderr_text_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_stderr_text", "stdout", 1);
}

static void flb_test_annotations_exclude_stderr_text_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_stderr_text", "stderr", 0);
}

static void flb_test_annotations_exclude_multiple_1_container_1_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-1_container-1", "stdout", 0);
}

static void flb_test_annotations_exclude_multiple_1_container_1_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-1_container-1", "stderr", 0);
}

static void flb_test_annotations_exclude_multiple_1_container_2_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-1_container-2", "stdout", 0);
}

static void flb_test_annotations_exclude_multiple_1_container_2_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-1_container-2", "stderr", 1);
}

static void flb_test_annotations_exclude_multiple_1_container_3_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-1_container-3", "stdout", 1);
}

static void flb_test_annotations_exclude_multiple_1_container_3_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-1_container-3", "stderr", 0);
}

static void flb_test_annotations_exclude_multiple_1_container_4_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-1_container-4", "stdout", 1);
}

static void flb_test_annotations_exclude_multiple_1_container_4_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-1_container-4", "stderr", 1);
}

static void flb_test_annotations_exclude_multiple_2_container_1_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-2_container-1", "stdout", 0);
}

static void flb_test_annotations_exclude_multiple_2_container_1_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-2_container-1", "stderr", 0);
}

static void flb_test_annotations_exclude_multiple_2_container_2_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-2_container-2", "stdout", 0);
}

static void flb_test_annotations_exclude_multiple_2_container_2_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-2_container-2", "stderr", 1);
}

static void flb_test_annotations_exclude_multiple_2_container_3_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-2_container-3", "stdout", 1);
}

static void flb_test_annotations_exclude_multiple_2_container_3_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-2_container-3", "stderr", 0);
}

static void flb_test_annotations_exclude_multiple_2_container_4_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-2_container-4", "stdout", 1);
}

static void flb_test_annotations_exclude_multiple_2_container_4_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-2_container-4", "stderr", 1);
}

static void flb_test_annotations_exclude_multiple_3_container_1_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-3_container-1", "stdout", 0);
}

static void flb_test_annotations_exclude_multiple_3_container_1_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-3_container-1", "stderr", 0);
}

static void flb_test_annotations_exclude_multiple_3_container_2_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-3_container-2", "stdout", 0);
}

static void flb_test_annotations_exclude_multiple_3_container_2_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-3_container-2", "stderr", 1);
}

static void flb_test_annotations_exclude_multiple_3_container_3_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-3_container-3", "stdout", 1);
}

static void flb_test_annotations_exclude_multiple_3_container_3_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-3_container-3", "stderr", 0);
}

static void flb_test_annotations_exclude_multiple_3_container_4_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-3_container-4", "stdout", 1);
}

static void flb_test_annotations_exclude_multiple_3_container_4_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-3_container-4", "stderr", 1);
}

static void flb_test_annotations_exclude_multiple_4_container_1_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-4_container-1", "stdout", 0);
}

static void flb_test_annotations_exclude_multiple_4_container_1_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-4_container-1", "stderr", 0);
}

static void flb_test_annotations_exclude_multiple_4_container_2_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-4_container-2", "stdout", 0);
}

static void flb_test_annotations_exclude_multiple_4_container_2_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-4_container-2", "stderr", 1);
}

static void flb_test_annotations_exclude_multiple_4_container_3_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-4_container-3", "stdout", 1);
}

static void flb_test_annotations_exclude_multiple_4_container_3_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-4_container-3", "stderr", 0);
}

static void flb_test_annotations_exclude_multiple_4_container_4_stdout()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-4_container-4", "stdout", 1);
}

static void flb_test_annotations_exclude_multiple_4_container_4_stderr()
{
    flb_test_annotations_exclude("annotations-exclude_multiple-4_container-4", "stderr", 1);
}

#ifdef FLB_HAVE_SYSTEMD
#define CONTAINER_NAME "CONTAINER_NAME=k8s_kairosdb_kairosdb-914055854-b63vq_default_d6c53deb-05a4-11e8-a8c4-080027435fb7_23"
#include <systemd/sd-journal.h>

int flb_test_systemd_send()
{
    return sd_journal_send(
            "@timestamp=2018-02-23T08:58:45.0Z",
            "PRIORITY=6",
            CONTAINER_NAME,
            "CONTAINER_TAG=",
            "CONTAINER_ID=56e257661383",
            "CONTAINER_ID_FULL=56e257661383836fac4cd90a23ee8a7a02ee1538c8f35657d1a90f3de1065a22",
            "MESSAGE=08:58:45.839 [qtp151442075-47] DEBUG [HttpParser.java:281] - filled 157/157",
            kube_test_id,
            NULL);
}

static void flb_test_systemd_logs()
{
    struct stat statb;
    /* We want to avoid possibly getting a log from a previous run,
       so create a unique-id for each 'send' */
    sprintf(kube_test_id, "KUBE_TEST=%u%lu", getpid(), random());

    if (stat("/run/systemd/journal/socket", &statb) == 0 &&
        statb.st_mode & S_IFSOCK) {

        int r;
        sd_journal *journal;
        r = sd_journal_open(&journal, 0);
        if (r < 0) {
            flb_error("Skip test: journal error: %s", strerror(-r));
            return;
        }

        r = sd_journal_get_fd(journal);
        if (r < 0) {
            flb_error("Skip test: journal fd error: %s", strerror(-r));
            sd_journal_close(journal);
            return;
        }
        sd_journal_add_match(journal, CONTAINER_NAME, 0);
        sd_journal_seek_tail(journal);

        /*
         * Send test message to Journal. If this fails (e.g. journal is
         * not running then skip the test.
         */
        if (flb_test_systemd_send() < 0) {

            flb_error("Skip test: journal send error: %s", strerror(-r));
            sd_journal_close(journal);
            return;
        }

        r = sd_journal_previous(journal);
        if (r < 0) {
            flb_error("Skip test: journal previous error: %s", strerror(-r));
            sd_journal_close(journal);
            return;
        }

        r = sd_journal_next(journal);
        if (r < 0) {
            flb_error("Skip test: journal next error: %s", strerror(-r));
            sd_journal_close(journal);
            return;
        }

        r = sd_journal_wait(journal, 2000);
        if (r < 0) {
            flb_error("Skip test: journal wait error: %s", strerror(-r));
            sd_journal_close(journal);
            return;
        }
        sd_journal_close(journal);

        kube_test("kairosdb-914055854-b63vq", KUBE_SYSTEMD, NULL, 1,
                  "Merge_Log", "On",
                  NULL);
    }
}
#endif

#ifdef FLB_SYSTEM_LINUX
static void flb_test_kube_token_command_line_ending(void)
{
    int ret;
    size_t index;
    struct flb_kube ctx;
    struct flb_filter_instance ins = { .log_level = FLB_LOG_OFF };
    const char *commands[] = {
        "printf '%s' test-token",
        "printf 'test-token\\n'",
        "printf 'test-token\\r\\n'",
    };

    for (index = 0; index < sizeof(commands) / sizeof(commands[0]); index++) {
        TEST_CASE(commands[index]);
        memset(&ctx, 0, sizeof(ctx));
        ctx.ins = &ins;
        ctx.kube_token_command = commands[index];

        ret = flb_kube_get_http_auth_header(&ctx);
        if (TEST_CHECK(ret == 0) && TEST_CHECK(ctx.token != NULL) &&
            TEST_CHECK(ctx.auth != NULL)) {
            TEST_CHECK(strcmp(ctx.token, "test-token") == 0);
            TEST_CHECK(ctx.token_len == sizeof("test-token") - 1);
            TEST_CHECK(strcmp(ctx.auth, "Bearer test-token") == 0);
            TEST_CHECK(ctx.auth_len == sizeof("Bearer test-token") - 1);
        }
        flb_free(ctx.token);
        flb_free(ctx.auth);
    }

    TEST_CASE("line ending without a token");
    memset(&ctx, 0, sizeof(ctx));
    ctx.ins = &ins;
    ctx.kube_token_command = "printf '\\r\\n'";
    ret = flb_kube_get_http_auth_header(&ctx);
    TEST_CHECK(ret == -1);
    TEST_CHECK(ctx.token == NULL);
    TEST_CHECK(ctx.auth == NULL);
    TEST_CHECK(ctx.kube_token_create == 0);
    flb_free(ctx.token);
    flb_free(ctx.auth);
}
#endif

TEST_LIST = {
#ifdef FLB_SYSTEM_LINUX
    {"kube_token_command_line_ending", flb_test_kube_token_command_line_ending},
#endif
    {"kube_core_base", flb_test_core_base},
    {"kube_core_no_meta", flb_test_core_no_meta},
    {"kube_core_unescaping_text", flb_test_core_unescaping_text},
    {"kube_core_unescaping_json", flb_test_core_unescaping_json},
    {"kube_core_base_with_namespace_labels_and_annotations", flb_test_core_base_with_namespace_labels_and_annotations},
    {"kube_namespace_exclude_enabled", flb_test_namespace_exclude_enabled},
    {"kube_namespace_exclude_false", flb_test_namespace_exclude_false},
    {"kube_namespace_exclude_disabled", flb_test_namespace_exclude_disabled},
    {"kube_namespace_exclude_ignores_stdout_annotation_stdout",
     flb_test_namespace_exclude_ignores_stdout_annotation_stdout},
    {"kube_namespace_exclude_ignores_stdout_annotation_stderr",
     flb_test_namespace_exclude_ignores_stdout_annotation_stderr},
    {"kube_namespace_exclude_metadata_only", flb_test_namespace_exclude_metadata_only},
    {"kube_namespace_exclude_with_pod_exclude", flb_test_namespace_exclude_with_pod_exclude},
    {"kube_namespace_exclude_pod_override", flb_test_namespace_exclude_pod_override},
    {"kube_namespace_exclude_invalid_pod_override",
     flb_test_namespace_exclude_invalid_pod_override},
    {"kube_namespace_exclude_pod_stdout_override_stdout",
     flb_test_namespace_exclude_pod_stdout_override_stdout},
    {"kube_namespace_exclude_pod_stdout_override_stderr",
     flb_test_namespace_exclude_pod_stdout_override_stderr},
    {"kube_core_base_with_owner_references", flb_test_core_base_with_owner_references},
    {"kube_local_fluentbit_logs", flb_test_local_fluentbit_logs},
    {"kube_pod_association_multiple_instances", flb_test_pod_association_multiple_instances},
    {"kube_pod_association_refresh_unreachable", flb_test_pod_association_refresh_unreachable},
    {"kube_options_use-kubelet_enabled_json", flb_test_options_use_kubelet_enabled_json},
    {"kube_options_use-kubelet_disabled_json", flb_test_options_use_kubelet_disabled_json},
    {"kube_options_merge_log_enabled_text", flb_test_options_merge_log_enabled_text},
    {"kube_options_merge_log_enabled_json", flb_test_options_merge_log_enabled_json},
    {"kube_options_merge_log_enabled_invalid_json", flb_test_options_merge_log_enabled_invalid_json},
    {"kube_options_merge_log_disabled_json", flb_test_options_merge_log_disabled_json},
    {"kube_options_merge_log_trim_enabled_json", flb_test_options_merge_log_trim_enabled_json},
    {"kube_options_merge_log_trim_disabled_json", flb_test_options_merge_log_trim_disabled_json},
    {"kube_options_merge_log_key_json", flb_test_options_merge_log_key_json},
    {"kube_options_keep_log_enabled_json", flb_test_options_keep_log_enabled_json},
    {"kube_options_keep_log_disabled_json", flb_test_options_keep_log_disabled_json},
    {"kube_options_k8s_logging_parser_disabled_text_stdout", flb_test_options_k8s_logging_parser_disabled_text_stdout},
    {"kube_options_k8s_logging_parser_disabled_text_stderr", flb_test_options_k8s_logging_parser_disabled_text_stderr},
    {"kube_options_k8s_logging_exclude_disabled_text_stdout", flb_test_options_k8s_logging_exclude_disabled_text_stdout},
    {"kube_options_k8s_logging_exclude_disabled_text_stderr", flb_test_options_k8s_logging_exclude_disabled_text_stderr},
    {"kube_annotations_invalid_text", flb_test_annotations_invalid_text},
    {"kube_annotations_parser_regex_with_time_text", flb_test_annotations_parser_regex_with_time_text},
    {"kube_annotations_parser_regex_with_time_invalid_text_1", flb_test_annotations_parser_regex_with_time_invalid_text_1},
    {"kube_annotations_parser_json_with_time_json", flb_test_annotations_parser_json_with_time_json},
    {"kube_annotations_parser_json_with_time_invalid_json_1", flb_test_annotations_parser_json_with_time_invalid_json_1},
    {"kube_annotations_parser_invalid_text_stdout", flb_test_annotations_parser_invalid_text_stdout},
    {"kube_annotations_parser_invalid_text_stderr", flb_test_annotations_parser_invalid_text_stderr},
    {"kube_annotations_parser_stdout_text_stdout", flb_test_annotations_parser_stdout_text_stdout},
    {"kube_annotations_parser_stdout_text_stderr", flb_test_annotations_parser_stdout_text_stderr},
    {"kube_annotations_parser_stderr_text_stdout", flb_test_annotations_parser_stderr_text_stdout},
    {"kube_annotations_parser_stderr_text_stderr", flb_test_annotations_parser_stderr_text_stderr},
    {"kube_annotations_parser_multiple_1_container_1_stdout", flb_test_annotations_parser_multiple_1_container_1_stdout},
    {"kube_annotations_parser_order_multiple_1_container_1_stdout", flb_test_annotations_parser_order_multiple_1_container_1_stdout},
    {"kube_annotations_parser_multiple_1_container_1_stderr", flb_test_annotations_parser_multiple_1_container_1_stderr},
    {"kube_annotations_parser_multiple_1_container_2_stdout", flb_test_annotations_parser_multiple_1_container_2_stdout},
    {"kube_annotations_parser_multiple_1_container_2_stderr", flb_test_annotations_parser_multiple_1_container_2_stderr},
    {"kube_annotations_parser_multiple_1_container_3_stdout", flb_test_annotations_parser_multiple_1_container_3_stdout},
    {"kube_annotations_parser_multiple_1_container_3_stderr", flb_test_annotations_parser_multiple_1_container_3_stderr},
    {"kube_annotations_parser_multiple_1_container_4_stdout", flb_test_annotations_parser_multiple_1_container_4_stdout},
    {"kube_annotations_parser_multiple_1_container_4_stderr", flb_test_annotations_parser_multiple_1_container_4_stderr},
    {"kube_annotations_parser_multiple_1_container_5_stdout", flb_test_annotations_parser_multiple_1_container_5_stdout},
    {"kube_annotations_parser_multiple_1_container_5_stderr", flb_test_annotations_parser_multiple_1_container_5_stderr},
    {"kube_annotations_parser_multiple_2_container_1_stdout", flb_test_annotations_parser_multiple_2_container_1_stdout},
    {"kube_annotations_parser_multiple_2_container_1_stderr", flb_test_annotations_parser_multiple_2_container_1_stderr},
    {"kube_annotations_parser_multiple_2_container_2_stdout", flb_test_annotations_parser_multiple_2_container_2_stdout},
    {"kube_annotations_parser_multiple_2_container_2_stderr", flb_test_annotations_parser_multiple_2_container_2_stderr},
    {"kube_annotations_parser_multiple_2_container_3_stdout", flb_test_annotations_parser_multiple_2_container_3_stdout},
    {"kube_annotations_parser_multiple_2_container_3_stderr", flb_test_annotations_parser_multiple_2_container_3_stderr},
    {"kube_annotations_parser_multiple_2_container_4_stdout", flb_test_annotations_parser_multiple_2_container_4_stdout},
    {"kube_annotations_parser_multiple_2_container_4_stderr", flb_test_annotations_parser_multiple_2_container_4_stderr},
    {"kube_annotations_parser_multiple_2_container_5_stdout", flb_test_annotations_parser_multiple_2_container_5_stdout},
    {"kube_annotations_parser_multiple_2_container_5_stderr", flb_test_annotations_parser_multiple_2_container_5_stderr},
    {"kube_annotations_exclude_default_text", flb_test_annotations_exclude_default_text},
    {"kube_annotations_exclude_invalid_text_stdout", flb_test_annotations_exclude_invalid_text_stdout},
    {"kube_annotations_exclude_invalid_text_stderr", flb_test_annotations_exclude_invalid_text_stderr},
    {"kube_annotations_exclude_stdout_text_stdout", flb_test_annotations_exclude_stdout_text_stdout},
    {"kube_annotations_exclude_stdout_text_stderr", flb_test_annotations_exclude_stdout_text_stderr},
    {"kube_annotations_exclude_stderr_text_stdout", flb_test_annotations_exclude_stderr_text_stdout},
    {"kube_annotations_exclude_stderr_text_stderr", flb_test_annotations_exclude_stderr_text_stderr},
    {"kube_annotations_exclude_multiple_1_container_1_stdout", flb_test_annotations_exclude_multiple_1_container_1_stdout},
    {"kube_annotations_exclude_multiple_1_container_1_stderr", flb_test_annotations_exclude_multiple_1_container_1_stderr},
    {"kube_annotations_exclude_multiple_1_container_2_stdout", flb_test_annotations_exclude_multiple_1_container_2_stdout},
    {"kube_annotations_exclude_multiple_1_container_2_stderr", flb_test_annotations_exclude_multiple_1_container_2_stderr},
    {"kube_annotations_exclude_multiple_1_container_3_stdout", flb_test_annotations_exclude_multiple_1_container_3_stdout},
    {"kube_annotations_exclude_multiple_1_container_3_stderr", flb_test_annotations_exclude_multiple_1_container_3_stderr},
    {"kube_annotations_exclude_multiple_1_container_4_stdout", flb_test_annotations_exclude_multiple_1_container_4_stdout},
    {"kube_annotations_exclude_multiple_1_container_4_stderr", flb_test_annotations_exclude_multiple_1_container_4_stderr},
    {"kube_annotations_exclude_multiple_2_container_1_stdout", flb_test_annotations_exclude_multiple_2_container_1_stdout},
    {"kube_annotations_exclude_multiple_2_container_1_stderr", flb_test_annotations_exclude_multiple_2_container_1_stderr},
    {"kube_annotations_exclude_multiple_2_container_2_stdout", flb_test_annotations_exclude_multiple_2_container_2_stdout},
    {"kube_annotations_exclude_multiple_2_container_2_stderr", flb_test_annotations_exclude_multiple_2_container_2_stderr},
    {"kube_annotations_exclude_multiple_2_container_3_stdout", flb_test_annotations_exclude_multiple_2_container_3_stdout},
    {"kube_annotations_exclude_multiple_2_container_3_stderr", flb_test_annotations_exclude_multiple_2_container_3_stderr},
    {"kube_annotations_exclude_multiple_2_container_4_stdout", flb_test_annotations_exclude_multiple_2_container_4_stdout},
    {"kube_annotations_exclude_multiple_2_container_4_stderr", flb_test_annotations_exclude_multiple_2_container_4_stderr},
    {"kube_annotations_exclude_multiple_3_container_1_stdout", flb_test_annotations_exclude_multiple_3_container_1_stdout},
    {"kube_annotations_exclude_multiple_3_container_1_stderr", flb_test_annotations_exclude_multiple_3_container_1_stderr},
    {"kube_annotations_exclude_multiple_3_container_2_stdout", flb_test_annotations_exclude_multiple_3_container_2_stdout},
    {"kube_annotations_exclude_multiple_3_container_2_stderr", flb_test_annotations_exclude_multiple_3_container_2_stderr},
    {"kube_annotations_exclude_multiple_3_container_3_stdout", flb_test_annotations_exclude_multiple_3_container_3_stdout},
    {"kube_annotations_exclude_multiple_3_container_3_stderr", flb_test_annotations_exclude_multiple_3_container_3_stderr},
    {"kube_annotations_exclude_multiple_3_container_4_stdout", flb_test_annotations_exclude_multiple_3_container_4_stdout},
    {"kube_annotations_exclude_multiple_3_container_4_stderr", flb_test_annotations_exclude_multiple_3_container_4_stderr},
    {"kube_annotations_exclude_multiple_4_container_1_stdout", flb_test_annotations_exclude_multiple_4_container_1_stdout},
    {"kube_annotations_exclude_multiple_4_container_1_stderr", flb_test_annotations_exclude_multiple_4_container_1_stderr},
    {"kube_annotations_exclude_multiple_4_container_2_stdout", flb_test_annotations_exclude_multiple_4_container_2_stdout},
    {"kube_annotations_exclude_multiple_4_container_2_stderr", flb_test_annotations_exclude_multiple_4_container_2_stderr},
    {"kube_annotations_exclude_multiple_4_container_3_stdout", flb_test_annotations_exclude_multiple_4_container_3_stdout},
    {"kube_annotations_exclude_multiple_4_container_3_stderr", flb_test_annotations_exclude_multiple_4_container_3_stderr},
    {"kube_annotations_exclude_multiple_4_container_4_stdout", flb_test_annotations_exclude_multiple_4_container_4_stdout},
    {"kube_annotations_exclude_multiple_4_container_4_stderr", flb_test_annotations_exclude_multiple_4_container_4_stderr},
#ifdef FLB_HAVE_SYSTEMD
    {"kube_systemd_logs", flb_test_systemd_logs},
#endif
    {"kube_short_prefix_uat_podname", flb_test_kube_short_prefix_uat_podname},
    {NULL, NULL}
};
