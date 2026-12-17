/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_pack_json.h>
#include <fluent-bit/flb_error.h>
#include <fluent-bit/flb_str.h>
#include <fluent-bit/flb_coro.h>
#include <fluent-bit/flb_log_event.h>
#include <monkey/mk_core.h>
#include <msgpack/unpack_define.h>

#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <math.h> /* for NAN */
#include <stdlib.h> /* for strtod */


#include "flb_tests_internal.h"

/* JSON iteration tests */
#define JSON_SINGLE_MAP1 FLB_TESTS_DATA_PATH "/data/pack/json_single_map_001.json"
#define JSON_SINGLE_MAP2 FLB_TESTS_DATA_PATH "/data/pack/json_single_map_002.json"
#define JSON_DUP_KEYS_I  FLB_TESTS_DATA_PATH "/data/pack/dup_keys_in.json"
#define JSON_DUP_KEYS_O  FLB_TESTS_DATA_PATH "/data/pack/dup_keys_out.json"

#define JSON_BUG342      FLB_TESTS_DATA_PATH "/data/pack/bug342.json"

/* Pack Samples path */
#define PACK_SAMPLES     FLB_TESTS_DATA_PATH "/data/pack/"

struct pack_test {
    char *msgpack;
    char *json;
};

/* If we get more than 256 tests, just update the size */
struct pack_test pt[256];

static inline void consume_bytes(char *buf, int bytes, int length)
{
    memmove(buf, buf + bytes, length - bytes);
}

/* Pack a simple JSON map */
void test_json_pack()
{
    int ret;
    int root_type;
    size_t len;
    char *data;
    char *out_buf;
    size_t out_size;

    data = mk_file_to_buffer(JSON_SINGLE_MAP1);
    TEST_CHECK(data != NULL);

    len = strlen(data);

    ret = flb_pack_json(data, len, &out_buf, &out_size, &root_type, NULL);
    TEST_CHECK(ret == 0);

    flb_free(data);
    flb_free(out_buf);
}

void test_json_pack_ext_default_backend()
{
    int ret;
    int root_type;
    char *out_buf = NULL;
    size_t out_size = 0;
    const char *json = "{\"k\":\"v\"} {\"k2\":\"v2\"}";

    ret = flb_pack_json_ext(json, strlen(json), &out_buf, &out_size,
                             &root_type, NULL);

    TEST_CHECK(ret == 0);
    TEST_CHECK(out_buf != NULL);
    TEST_CHECK(out_size > 0);

    flb_free(out_buf);
}

void test_json_pack_ext_jsmn_backend()
{
    int ret;
    int root_type;
    char *out_buf = NULL;
    size_t out_size = 0;
    struct flb_pack_opts opts = {0};
    const char *json = "{\"k\":\"v\"} {\"k2\":\"v2\"}";

    opts.backend = FLB_PACK_JSON_BACKEND_JSMN;

    ret = flb_pack_json_ext(json, strlen(json), &out_buf, &out_size,
                             &root_type, &opts);

    TEST_CHECK(ret == 0);
    TEST_CHECK(out_buf != NULL);
    TEST_CHECK(out_size > 0);

    flb_free(out_buf);
}

void test_json_pack_recs_ext_default_backend()
{
    int ret;
    int records;
    int root_type;
    char *out_buf = NULL;
    size_t consumed = 0;
    size_t out_size = 0;
    const char *json = "{\"k\":\"v\"} {\"k2\":\"v2\"}";

    ret = flb_pack_json_recs_ext(json, strlen(json), &out_buf, &out_size,
                                  &root_type, &records, &consumed, NULL);

    TEST_CHECK(ret == 0);
    TEST_CHECK(records == 2);
    TEST_CHECK(consumed == strlen(json));

    flb_free(out_buf);
}

void test_json_pack_recs_ext_jsmn_backend()
{
    int ret;
    int records;
    int root_type;
    char *out_buf = NULL;
    size_t consumed = 0;
    size_t out_size = 0;
    struct flb_pack_opts opts = {0};
    const char *json = "{\"k\":\"v\"} {\"k2\":\"v2\"}";

    opts.backend = FLB_PACK_JSON_BACKEND_JSMN;

    ret = flb_pack_json_recs_ext(json, strlen(json), &out_buf, &out_size,
                                  &root_type, &records, &consumed, &opts);

    TEST_CHECK(ret == 0);
    TEST_CHECK(records == 2);
    TEST_CHECK(consumed == strlen(json));

    flb_free(out_buf);
}

void test_json_pack_recs_default_api()
{
    int ret;
    int records;
    int root_type;
    char *out_buf = NULL;
    size_t consumed = 0;
    size_t out_size = 0;
    const char *json = "{\"k\":\"v\"} {\"k2\":\"v2\"}";

    ret = flb_pack_json_recs(json, strlen(json), &out_buf, &out_size,
                             &root_type, &records, &consumed);

    TEST_CHECK(ret == 0);
    TEST_CHECK(records == 2);
    TEST_CHECK(consumed == strlen(json));
    TEST_CHECK(out_buf != NULL);
    TEST_CHECK(out_size > 0);

    flb_free(out_buf);
}

/* Pack a simple JSON map using a state */
void test_json_pack_iter()
{
    int i;
    int ret;
    size_t len;
    char *data;
    char *out_buf = NULL;
    int out_size;
    struct flb_pack_state state;

    data = mk_file_to_buffer(JSON_SINGLE_MAP1);
    TEST_CHECK(data != NULL);

    len = strlen(data);

    ret = flb_pack_state_init(&state);
    TEST_CHECK(ret == 0);

    /* Pass byte by byte */
    for (i = 1; i < len; i++) {
        ret = flb_pack_json_state(data, i, &out_buf, &out_size, &state);
        if (i + 1 != len) {
            TEST_CHECK(ret == FLB_ERR_JSON_PART);
        }
    }
    TEST_CHECK(ret != FLB_ERR_JSON_INVAL && ret != FLB_ERR_JSON_PART);

    flb_pack_state_reset(&state);
    flb_free(data);
    flb_free(out_buf);
}

/* Pack two concatenated JSON maps using a state */
void test_json_pack_mult()

{
    int ret;
    int maps = 0;
    size_t off = 0;
    size_t len1;
    size_t len2;
    size_t total;
    char *buf;
    char *data1;
    char *data2;
    char *out_buf;
    int out_size;
    msgpack_unpacked result;
    msgpack_object root;
    struct flb_pack_state state;

    data1 = mk_file_to_buffer(JSON_SINGLE_MAP1);
    TEST_CHECK(data1 != NULL);
    len1 = strlen(data1);

    data2 = mk_file_to_buffer(JSON_SINGLE_MAP2);
    TEST_CHECK(data2 != NULL);
    len2 = strlen(data2);

    buf = flb_malloc(len1 + len2 + 1);
    TEST_CHECK(buf != NULL);

    /* Merge buffers */
    memcpy(buf, data1, len1);
    memcpy(buf + len1, data2, len2);
    total = len1 + len2;
    buf[total] = '\0';

    /* Release buffers */
    flb_free(data1);
    flb_free(data2);

    ret = flb_pack_state_init(&state);
    TEST_CHECK(ret == 0);

    /* Enable the 'multiple' flag so the parser will accept concatenated msgs */
    state.multiple = FLB_TRUE;

    /* It should pack two msgpack-maps in out_buf */
    ret = flb_pack_json_state(buf, total, &out_buf, &out_size, &state);
    TEST_CHECK(ret == 0);

    /* Validate output buffer */
    msgpack_unpacked_init(&result);
    while (msgpack_unpack_next(&result, out_buf, out_size, &off) == MSGPACK_UNPACK_SUCCESS) {
        maps++;
        root = result.data;
        TEST_CHECK(root.type == MSGPACK_OBJECT_MAP);
    }
    msgpack_unpacked_destroy(&result);

    TEST_CHECK(maps == 2);

    flb_pack_state_reset(&state);
    flb_free(out_buf);
    flb_free(buf);
}

/* Pack two concatenated JSON maps byte by byte using a state */
void test_json_pack_mult_iter()

{
    int i;
    int ret;
    int maps = 0;
    int total_maps = 0;
    size_t off = 0;
    size_t len1;
    size_t len2;
    size_t total;
    char *buf;
    char *data1;
    char *data2;
    char *out_buf;
    int out_size;
    msgpack_unpacked result;
    msgpack_object root;
    struct flb_pack_state state;

    data1 = mk_file_to_buffer(JSON_SINGLE_MAP1);
    TEST_CHECK(data1 != NULL);
    len1 = strlen(data1);

    data2 = mk_file_to_buffer(JSON_SINGLE_MAP2);
    TEST_CHECK(data2 != NULL);
    len2 = strlen(data2);

    buf = flb_malloc(len1 + len2 + 1);
    TEST_CHECK(buf != NULL);

    /* Merge buffers */
    memcpy(buf, data1, len1);
    memcpy(buf + len1, data2, len2);
    total = len1 + len2;
    buf[total] = '\0';

    /* Release buffers */
    flb_free(data1);
    flb_free(data2);

    ret = flb_pack_state_init(&state);
    TEST_CHECK(ret == 0);

    /* Enable the 'multiple' flag so the parser will accept concatenated msgs */
    state.multiple = FLB_TRUE;

    /* Pass byte by byte */
    for (i = 1; i < total; i++) {
        ret = flb_pack_json_state(buf, i, &out_buf, &out_size, &state);
        if (ret == 0) {
            /* Consume processed bytes */
            consume_bytes(buf, state.last_byte, total);
            i = 1;
            total -= state.last_byte;
            flb_pack_state_reset(&state);
            flb_pack_state_init(&state);

            /* Validate output buffer */
            off = 0;
            maps = 0;
            msgpack_unpacked_init(&result);
            while (msgpack_unpack_next(&result, out_buf, out_size, &off) == MSGPACK_UNPACK_SUCCESS) {
                root = result.data;
                TEST_CHECK(root.type == MSGPACK_OBJECT_MAP);
                maps++;
                total_maps++;
            }
            TEST_CHECK(maps == 1);
            msgpack_unpacked_destroy(&result);
            flb_free(out_buf);
        }
    }

    TEST_CHECK(total_maps == 2);
    flb_pack_state_reset(&state);
    flb_free(buf);
}

/* Validate default values of macros used in flb_msgpack_raw_to_json_sds */
void test_msgpack_to_json_macros()
{
    /* Verify default values */
    TEST_CHECK(FLB_MSGPACK_TO_JSON_INIT_BUFFER_SIZE == 2.0);
    TEST_CHECK(FLB_MSGPACK_TO_JSON_REALLOC_BUFFER_SIZE == 0.10);
}

/* Validate that duplicated keys are removed */
void test_json_dup_keys()
{
    int ret;
    int type;
    size_t len_in;
    char *out_buf;
    size_t out_size;
    char *data_in;
    char *data_out;
    flb_sds_t out_json;
    flb_sds_t d;

    /* Read JSON input file */
    data_in = mk_file_to_buffer(JSON_DUP_KEYS_I);
    TEST_CHECK(data_in != NULL);
    len_in = strlen(data_in);

    /* Read JSON output file */
    data_out = mk_file_to_buffer(JSON_DUP_KEYS_O);
    TEST_CHECK(data_out != NULL);

    /* Pack raw JSON as msgpack */
    ret = flb_pack_json(data_in, len_in, &out_buf, &out_size, &type, NULL);
    TEST_CHECK(ret == 0);

    d = flb_sds_create("date");
    TEST_CHECK(d != NULL);

    /* Convert back to JSON */
    out_json = flb_pack_msgpack_to_json_format(out_buf, out_size,
                                               FLB_PACK_JSON_FORMAT_LINES,
                                               FLB_PACK_JSON_DATE_EPOCH,
                                               d, FLB_TRUE);
    TEST_CHECK(out_json != NULL);

    TEST_CHECK(strncmp(out_json, data_out, flb_sds_len(out_json)) == 0);
    flb_sds_destroy(d);
    flb_sds_destroy(out_json);
    flb_free(out_buf);
    flb_free(data_in);
    flb_free(data_out);
}

/* https://github.com/fluent/fluent-bit/issues/342 */
void test_json_pack_bug342()
{
    int i = 0;
    int records = 0;
    int fd;
    int ret;
    size_t off = 0;
    ssize_t r = 0;
    char *out;
    char buf[1024*4];
    int out_size;
    size_t total = 0;
    int bytes[] = {1, 3, 3, 5, 5, 35, 17, 23,
                   46, 37, 49, 51, 68, 70, 86, 268,
                   120, 178, 315, 754, 753, 125};
    struct stat st;
    struct flb_pack_state state;
    msgpack_unpacked result;
    ret = stat(JSON_BUG342, &st);
    if (ret == -1) {
        perror("stat");
        exit(EXIT_FAILURE);
    }

    for (i = 0; i < (sizeof(bytes)/sizeof(int)); i++) {
        total += bytes[i];
    }

    TEST_CHECK(total == st.st_size);
    if (total != st.st_size) {
        exit(EXIT_FAILURE);
    }

    fd = open(JSON_BUG342, O_RDONLY);
    if (fd == -1) {
        perror("open");
        exit(EXIT_FAILURE);
    }

    flb_pack_state_init(&state);
    state.multiple = FLB_TRUE;

    for (i = 0; i < (sizeof(bytes)/sizeof(int)); i++) {
        r = read(fd, buf + off, bytes[i]);
        TEST_CHECK(r == bytes[i]);
        if (r <= 0) {
            perror("read");
            exit(EXIT_FAILURE);
        }
        off += r;

        ret = flb_pack_json_state(buf, off, &out, &out_size, &state);
        TEST_CHECK(ret != FLB_ERR_JSON_INVAL);
        if (ret == FLB_ERR_JSON_INVAL) {
            exit(EXIT_FAILURE);
        }
        else if (ret == FLB_ERR_JSON_PART) {
            continue;
        }
        else if (ret == 0) {
            /* remove used bytes */
            consume_bytes(buf, state.last_byte, off);
            off -= state.last_byte;

            /* reset the packer state */
            flb_pack_state_reset(&state);
            flb_pack_state_init(&state);
            state.multiple = FLB_TRUE;
        }

        size_t coff = 0;
        msgpack_unpacked_init(&result);
        while (msgpack_unpack_next(&result, out, out_size, &coff) == MSGPACK_UNPACK_SUCCESS) {
            records++;
        }
        msgpack_unpacked_destroy(&result);

        TEST_CHECK(off >= state.last_byte);
        if (off < state.last_byte) {
            exit(1);
        }
        flb_free(out);
    }
    flb_pack_state_reset(&state);
    close(fd);
    TEST_CHECK(records == 240);
}


/* Iterate data/pack/ directory and compose an array with files to test */
static int utf8_tests_create()
{
    int i = 0;
    int len;
    int ret;
    char ext_mp[PATH_MAX];
    char ext_json[PATH_MAX];
    DIR *dir;
    struct pack_test *test;
    struct dirent *entry;
    struct stat st;

    memset(pt, '\0', sizeof(pt));

    dir = opendir(PACK_SAMPLES);
    TEST_CHECK(dir != NULL);
    if (dir == NULL) {
        exit(EXIT_FAILURE);
    }

    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_type != DT_REG) {
            continue;
        }

        len = strlen(entry->d_name);
        if (strcmp(entry->d_name + (len - 3), ".mp") != 0) {
            continue;
        }

        snprintf(ext_mp, sizeof(ext_mp) - 1,
                 "%s%s", PACK_SAMPLES, entry->d_name);
        len = snprintf(ext_json, sizeof(ext_json) - 1, "%s%s",
                       PACK_SAMPLES, entry->d_name);
        snprintf(ext_json + (len - 3), sizeof(ext_json) - len - 3,
                 "%s", ".json");


        /* Validate new paths */
        ret = stat(ext_mp, &st);
        if (ret == -1) {
            printf("Unit test msgpack not found: %s\n", ext_mp);
            exit(EXIT_FAILURE);
        }

        ret = stat(ext_json, &st);
        if (ret == -1) {
            printf("Unit test result JSON not found: %s\n", ext_json);
            exit(EXIT_FAILURE);
        }

        /* Insert into table */
        test = &pt[i];
        test->msgpack = flb_strdup(ext_mp);
        test->json    = flb_strdup(ext_json);
        i++;
    }

    closedir(dir);
    return i;
}

static void utf8_tests_destroy(int s)
{
    int i;
    struct pack_test *test;

    for (i = 0; i < s; i++) {
        test = &pt[i];
        flb_free(test->msgpack);
        flb_free(test->json);
    }
}

void test_utf8_to_json()
{
    int i;
    int ret;
    int n_tests;
    char *file_msgp;
    char *file_json;
    flb_sds_t out_buf;
    size_t out_size;
    size_t msgp_size;
    size_t json_size;
    struct stat st;
    struct pack_test *test;

    n_tests = utf8_tests_create();

    /* Iterate unit tests table */
    for (i = 0; i < n_tests; i++) {
        test = &pt[i];
        if (!test->msgpack) {
            break;
        }

        file_msgp = mk_file_to_buffer(test->msgpack);
        TEST_CHECK(file_msgp != NULL);
        stat(test->msgpack, &st);
        msgp_size = st.st_size;

        file_json = mk_file_to_buffer(test->json);
        TEST_CHECK(file_json != NULL);
        if (!file_json) {
            printf("Missing JSON file: %s\n", test->json);
            flb_free(file_msgp);
            continue;
        }

        json_size = strlen(file_json);

        out_buf = flb_msgpack_raw_to_json_sds(file_msgp, msgp_size, FLB_TRUE);
        TEST_CHECK(out_buf != NULL);
        out_size = flb_sds_len(out_buf);

        ret = strcmp(file_json, out_buf);
        if (ret != 0) {
            TEST_CHECK(ret == 0);
            printf("[test] %s\n", test->json);
            printf("       EXPECTED => '%s'\n", file_json);
            printf("       ENCODED  => '%s'\n", out_buf);
        }

        TEST_CHECK(out_size == json_size);

        if (out_buf) {
            flb_sds_destroy(out_buf);
        }
        flb_free(file_msgp);
        flb_free(file_json);
    }

    utf8_tests_destroy(n_tests);
}

void test_json_pack_surrogate_pairs()
{
    int i;
    int ret;
    int len;
    int type;
    int items;
    char *p_in;
    char *p_unescaped;
    size_t len_in;
    char *out_buf;
    size_t out_size;
    char *data_in[] = {
        "{\"text\":\"\\ud83e\\udd17\"}",
        "{\"text\":\"thinking...\\ud83e\\uddd0\"}",
        "{\"text\":\"\\ud83e\\udee1\"}",
    };
    char *data_unescaped[] = {
        "🤗",
        "thinking...🧐",
        "🫡",
    };
    msgpack_unpacked result;
    msgpack_object root;
    msgpack_object val;
    size_t off = 0;

    items = sizeof(data_in) / sizeof(char *);
    for (i = 0; i < items; i++) {
        p_in = data_in[i];
        len_in = strlen(p_in);
        p_unescaped = data_unescaped[i];

        /* Pack raw JSON as msgpack */
        ret = flb_pack_json(p_in, len_in, &out_buf, &out_size, &type, NULL);
        TEST_CHECK(ret == 0);

        /* Unpack 'text' value and compare it to the original raw */
        off = 0;
        msgpack_unpacked_init(&result);
        ret = msgpack_unpack_next(&result, out_buf, out_size, &off);
        TEST_CHECK(ret == MSGPACK_UNPACK_SUCCESS);

        /* Check parent type is a map */
        root = result.data;
        TEST_CHECK(root.type == MSGPACK_OBJECT_MAP);

        /* Get map value */
        val = root.via.map.ptr[0].val;
        TEST_CHECK(val.type == MSGPACK_OBJECT_STR);

        /* Compare bytes length */
        len = strlen(p_unescaped);
        TEST_CHECK(len == val.via.str.size);
        if (len != val.via.str.size) {
            printf("failed comparing string length\n");
        }

        /* Compare raw bytes */
        ret = memcmp(val.via.str.ptr, p_unescaped, len);
        TEST_CHECK(ret == 0);
        if (ret != 0) {
            printf("failed comparing to original value\n");
        }

        msgpack_unpacked_destroy(&result);
        flb_free(out_buf);
    }
}

void test_json_pack_surrogate_pairs_with_replacement()
{
    int i;
    int ret;
    int len;
    int type;
    int items;
    char *p_in;
    char *p_unescaped;
    size_t len_in;
    char *out_buf;
    size_t out_size;
    char *data_in[] = {
        "{\"text\":\"\\fddd,\"}",
        "{\"text\":\"\\udee1,\"}",
        "{\"text\":\"\\ud83e,|,\"}",
#ifdef FLB_HAVE_YYJSON
        "{\"text\":\"\\uD800\\u0041\"}",
        "{\"text\":\"\\uA_CD\"}",
        "{\"text\":\"\\uD800\\uXXXX\"}",
#endif
    };
    char *data_unescaped[] = {
        "\fddd,",
        "�,",
        "�,|,",
#ifdef FLB_HAVE_YYJSON
        "\xef\xbf\xbd",
        "\\uACD",
        "\xef\xbf\xbd" "XXXX",
#endif
    };
    msgpack_unpacked result;
    msgpack_object root;
    msgpack_object val;
    size_t off = 0;

    items = sizeof(data_in) / sizeof(char *);
    for (i = 0; i < items; i++) {
        p_in = data_in[i];
        len_in = strlen(p_in);
        p_unescaped = data_unescaped[i];

        /* Pack raw JSON as msgpack */
        ret = flb_pack_json(p_in, len_in, &out_buf, &out_size, &type, NULL);
        TEST_CHECK(ret == 0);

        /* Unpack 'text' value and compare it to the original raw */
        off = 0;
        msgpack_unpacked_init(&result);
        ret = msgpack_unpack_next(&result, out_buf, out_size, &off);
        TEST_CHECK(ret == MSGPACK_UNPACK_SUCCESS);

        /* Check parent type is a map */
        root = result.data;
        TEST_CHECK(root.type == MSGPACK_OBJECT_MAP);

        /* Get map value */
        val = root.via.map.ptr[0].val;
        TEST_CHECK(val.type == MSGPACK_OBJECT_STR);

        /* Compare bytes length */
        len = strlen(p_unescaped);
        TEST_CHECK(len == val.via.str.size);
        if (len != val.via.str.size) {
            printf("failed comparing string length\n");
        }

        /* Compare raw bytes */
        ret = memcmp(val.via.str.ptr, p_unescaped, len);
        TEST_CHECK(ret == 0);
        if (ret != 0) {
            printf("failed comparing to original value\n");
        }

        msgpack_unpacked_destroy(&result);
        flb_free(out_buf);
    }
}

void test_json_pack_bug1278()
{
    int i;
    int len;
    int ret;
    int items;
    int type;
    char *p_in;
    char *p_out;
    char *out_buf;
    size_t out_size;
    msgpack_sbuffer mp_sbuf;
    msgpack_packer mp_pck;
    msgpack_unpacked result;
    msgpack_object root;
    msgpack_object val;
    size_t off = 0;
    flb_sds_t json;
    char tmp[32];

    char *in[]  = {
                   "one\atwo",
                   "one\btwo",
                   "one\ttwo",
                   "one\ntwo",
                   "one\vtwo",
                   "one\ftwo",
                   "one\rtwo",
                   "\\n",
    };

    char *out[] = {
                   "\"one\\u0007two\"",
                   "\"one\\btwo\"",
                   "\"one\\ttwo\"",
                   "\"one\\ntwo\"",
                   "\"one\\u000btwo\"",
                   "\"one\\ftwo\"",
                   "\"one\\rtwo\"",
                   "\"\\\\n\"",
    };

    printf("\n");
    items = sizeof(in) / sizeof(char *);
    for (i = 0; i < items; i++) {
        p_in = in[i];
        p_out = out[i];

        len = strlen(p_in);

        msgpack_sbuffer_init(&mp_sbuf);
        msgpack_packer_init(&mp_pck, &mp_sbuf, msgpack_sbuffer_write);

        msgpack_pack_str(&mp_pck, len);
        msgpack_pack_str_body(&mp_pck, p_in, len);

        /* Pack raw string as JSON */
        json = flb_msgpack_raw_to_json_sds(mp_sbuf.data, mp_sbuf.size, FLB_TRUE);

        /* Compare expected JSON output */
        ret = strcmp(p_out, json);
        TEST_CHECK(ret == 0);
        if (ret != 0) {
            printf("== JSON comparisson failed ==\n");
            printf("expected: %s\n", p_out);
            printf("output  : %s\n", json);
        }
        else {
            printf("test %i out => %s\n", i, json);
        }
        /* Put JSON string in a map and convert it to msgpack */
        snprintf(tmp, sizeof(tmp) -1 , "{\"log\": %s}", json);
        ret = flb_pack_json(tmp, strlen(tmp), &out_buf, &out_size, &type, NULL);
        TEST_CHECK(ret == 0);
        if (ret != 0) {
            printf("failed packaging to JSON\n");
        }

        /* Unpack 'log' value and compare it to the original raw */
        off = 0;
        msgpack_unpacked_init(&result);
        ret = msgpack_unpack_next(&result, out_buf, out_size, &off);
        TEST_CHECK(ret == MSGPACK_UNPACK_SUCCESS);

        /* Check parent type is a map */
        root = result.data;
        TEST_CHECK(root.type == MSGPACK_OBJECT_MAP);

        /* Get map value */
        val = root.via.map.ptr[0].val;
        TEST_CHECK(val.type == MSGPACK_OBJECT_STR);

        /* Compare bytes length */
        len = strlen(p_in);
        TEST_CHECK(len == val.via.str.size);
        if (len != val.via.str.size) {
            printf("failed comparing string length\n");
        }

        /* Compare raw bytes */
        ret = memcmp(val.via.str.ptr, p_in, len);
        TEST_CHECK(ret == 0);
        if (ret != 0) {
            printf("failed comparing to original value\n");
        }

        /* Relese resources */
        flb_free(out_buf);
        flb_sds_destroy(json);
        msgpack_unpacked_destroy(&result);
        msgpack_sbuffer_destroy(&mp_sbuf);

    }
}

void test_json_pack_nan()
{
    int ret;
    char json_str[128] = {0};
    char *p = NULL;
    struct flb_config config;
    msgpack_sbuffer mp_sbuf;
    msgpack_packer mp_pck;
    msgpack_object obj;
    msgpack_zone mempool;

    config.convert_nan_to_null = FLB_TRUE;

    // initialize msgpack
    msgpack_sbuffer_init(&mp_sbuf);
    msgpack_packer_init(&mp_pck, &mp_sbuf, msgpack_sbuffer_write);
    msgpack_pack_double(&mp_pck, NAN);
    msgpack_zone_init(&mempool, 2048);
    msgpack_unpack(mp_sbuf.data, mp_sbuf.size, NULL, &mempool, &obj);
    msgpack_zone_destroy(&mempool);
    msgpack_sbuffer_destroy(&mp_sbuf);

    // convert msgpack to json
    ret = flb_msgpack_to_json(&json_str[0], sizeof(json_str), &obj, FLB_TRUE);
    TEST_CHECK(ret >= 0);

    /* "nan" is not JSON: null is written whatever the option says */
    if (!TEST_CHECK(strcmp(&json_str[0], "null") == 0)) {
        TEST_MSG("json should be null. json_str=%s", json_str);
    }

    // convert. nan -> null
    memset(&json_str[0], 0, sizeof(json_str));
    flb_pack_init(&config);
    ret = flb_msgpack_to_json(&json_str[0], sizeof(json_str), &obj, FLB_TRUE);
    TEST_CHECK(ret >= 0);

    p = strstr(&json_str[0], "null");
    if (!TEST_CHECK(p != NULL)) {
        TEST_MSG("json should be null. json_str=%s", json_str);
    }

    // clear setting
    config.convert_nan_to_null = FLB_FALSE;
    flb_pack_init(&config);
}

/*
 * flb_msgpack_to_json() must report a buffer overflow as a negative value
 * (not 0), so fixed-buffer callers can tell truncation apart from a
 * successful zero-length write.
 */
void test_json_pack_truncation()
{
    int ret;
    char small[4];
    msgpack_sbuffer mp_sbuf;
    msgpack_packer mp_pck;
    msgpack_object obj;
    msgpack_zone mempool;
    msgpack_unpack_return unpack_ret;

    /* a value whose JSON form does not fit in the destination buffer */
    msgpack_sbuffer_init(&mp_sbuf);
    msgpack_packer_init(&mp_pck, &mp_sbuf, msgpack_sbuffer_write);
    msgpack_pack_double(&mp_pck, 123456789.0);
    msgpack_zone_init(&mempool, 2048);
    unpack_ret = msgpack_unpack(mp_sbuf.data, mp_sbuf.size, NULL, &mempool, &obj);
    if (!TEST_CHECK(unpack_ret == MSGPACK_UNPACK_SUCCESS)) {
        TEST_MSG("msgpack_unpack failed: %d", unpack_ret);
        msgpack_zone_destroy(&mempool);
        msgpack_sbuffer_destroy(&mp_sbuf);
        return;
    }

    ret = flb_msgpack_to_json(small, sizeof(small), &obj, FLB_TRUE);
    if (!TEST_CHECK(ret < 0)) {
        TEST_MSG("truncation must return a negative value, got %d", ret);
    }

    /* a zero-capacity buffer must be rejected, not wrapped to SIZE_MAX */
    ret = flb_msgpack_to_json(small, 0, &obj, FLB_TRUE);
    TEST_CHECK(ret < 0);

    msgpack_zone_destroy(&mempool);
    msgpack_sbuffer_destroy(&mp_sbuf);
}

/*
 * https://github.com/fluent/fluent-bit/issues/6447
 * Floating point values must be serialized using their shortest
 * representation that round-trips back to the same double, so that e.g.
 * 0.072 is emitted as "0.072" and not "0.07199999999999999".
 */
void test_json_pack_float()
{
    int i;
    int ret;
    char json_str[256];
    msgpack_sbuffer mp_sbuf;
    msgpack_packer mp_pck;
    msgpack_object obj;
    msgpack_zone mempool;
    struct float_case {
        double val;
        const char *expected;
    };
    struct float_case cases[] = {
        { 0.072,  "0.072"   },
        { 0.1,    "0.1"     },
        { 3.14,   "3.14"    },
        { 1.005,  "1.005"   },
        { 5.0,    "5.0"     },
        { -0.0,   "-0.0"    },
        /* values that "%.16g" silently changed */
        { 0.30000000000000004, "0.30000000000000004" },
        { 123456789.12345679,  "123456789.12345679"  },
    };

    for (i = 0; i < (int) (sizeof(cases) / sizeof(cases[0])); i++) {
        memset(json_str, 0, sizeof(json_str));

        msgpack_sbuffer_init(&mp_sbuf);
        msgpack_packer_init(&mp_pck, &mp_sbuf, msgpack_sbuffer_write);
        msgpack_pack_double(&mp_pck, cases[i].val);
        msgpack_zone_init(&mempool, 2048);
        msgpack_unpack(mp_sbuf.data, mp_sbuf.size, NULL, &mempool, &obj);

        ret = flb_msgpack_to_json(&json_str[0], sizeof(json_str), &obj,
                                  FLB_TRUE);
        TEST_CHECK(ret >= 0);

        /* the serialized token must always parse back to the same value */
        if (!TEST_CHECK(strtod(json_str, NULL) == cases[i].val)) {
            TEST_MSG("value %.17g did not round-trip, got \"%s\"",
                     cases[i].val, json_str);
        }
        /* the shortest number token is emitted with any JSON backend */
        if (!TEST_CHECK(strcmp(json_str, cases[i].expected) == 0)) {
            TEST_MSG("expected \"%s\", got \"%s\"",
                     cases[i].expected, json_str);
        }

        msgpack_zone_destroy(&mempool);
        msgpack_sbuffer_destroy(&mp_sbuf);
    }
}

/*
 * Direct coverage of flb_pack_double_to_str(), including non-finite values,
 * negatives, exponent and subnormal formatting, and the undersized-buffer
 * boundary.
 */
void test_pack_double_to_str()
{
    int i;
    int len;
    char buf[64];
    char small[8];
    double vals[] = {
        0.072, -0.072, 0.1, 3.14, 1.005, 5.0, 100.0, 0.0, -0.0,
        0.30000000000000004, 123456789.12345679, 9007199254740993.0,
        1e15, 1234567890123456.0, 1e16, 99999999999999984.0, 1e17,
        1e-7, 1e20, 1e-300, 1e300,
        2.2250738585072014e-308, /* DBL_MIN */
        4.9e-324                 /* smallest subnormal */
    };

    /* every finite value must round-trip back to the same double */
    for (i = 0; i < (int) (sizeof(vals) / sizeof(vals[0])); i++) {
        len = flb_pack_double_to_str(vals[i], buf, sizeof(buf));
        TEST_CHECK(len > 0);
        TEST_CHECK((int) strlen(buf) == len);
        if (!TEST_CHECK(strtod(buf, NULL) == vals[i])) {
            TEST_MSG("value %.17g rendered as \"%s\" did not round-trip",
                     vals[i], buf);
        }

        /* digits alone would be read back as an integer, not as a float */
        if (!TEST_CHECK(strpbrk(buf, ".eE") != NULL)) {
            TEST_MSG("value %.17g rendered as \"%s\" lost its float marker",
                     vals[i], buf);
        }
    }

    /* known shortest representations, with any JSON backend */
    flb_pack_double_to_str(0.072, buf, sizeof(buf));
    TEST_CHECK(strcmp(buf, "0.072") == 0);
    flb_pack_double_to_str(0.1, buf, sizeof(buf));
    TEST_CHECK(strcmp(buf, "0.1") == 0);
    flb_pack_double_to_str(0.30000000000000004, buf, sizeof(buf));
    TEST_CHECK(strcmp(buf, "0.30000000000000004") == 0);
    flb_pack_double_to_str(5.0, buf, sizeof(buf));
    TEST_CHECK(strcmp(buf, "5.0") == 0);
    flb_pack_double_to_str(-0.0, buf, sizeof(buf));
    TEST_CHECK(strcmp(buf, "-0.0") == 0);
    flb_pack_double_to_str(1234567890123456.0, buf, sizeof(buf));
    TEST_CHECK(strcmp(buf, "1234567890123456.0") == 0);

    /* a subnormal holds few digits: its shortest form is still found */
    flb_pack_double_to_str(4.9e-324, buf, sizeof(buf));
    TEST_CHECK(strcmp(buf, "5e-324") == 0);
    flb_pack_double_to_str(1e-310, buf, sizeof(buf));
    TEST_CHECK(strcmp(buf, "1e-310") == 0);

    /* non-finite values have a fixed spelling, a NaN never carries a sign */
    flb_pack_double_to_str(NAN, buf, sizeof(buf));
    TEST_CHECK(strcmp(buf, "nan") == 0);
    flb_pack_double_to_str(-NAN, buf, sizeof(buf));
    TEST_CHECK(strcmp(buf, "nan") == 0);
    flb_pack_double_to_str(INFINITY, buf, sizeof(buf));
    TEST_CHECK(strcmp(buf, "inf") == 0);
    flb_pack_double_to_str(-INFINITY, buf, sizeof(buf));
    TEST_CHECK(strcmp(buf, "-inf") == 0);

    /* a number is never truncated: a short buffer is an error */
    memset(small, 'x', sizeof(small));
    TEST_CHECK(flb_pack_double_to_str(3.14159, small, 4) == -1);
    TEST_CHECK(small[4] == 'x');

    /* the exact size needs room for the terminator */
    TEST_CHECK(flb_pack_double_to_str(3.14159, small, 7) == -1);
    TEST_CHECK(flb_pack_double_to_str(3.14159, small, 8) == 7);
    TEST_CHECK(strcmp(small, "3.14159") == 0);

    /* invalid arguments must be rejected without touching memory */
    TEST_CHECK(flb_pack_double_to_str(3.14, NULL, sizeof(buf)) == -1);
    TEST_CHECK(flb_pack_double_to_str(3.14, buf, 0) == -1);
}

/* Plain text form: same digits, no ".0" marker on integer-valued doubles */
void test_pack_double_to_text()
{
    int i;
    int len;
    char buf[64];
    struct text_case {
        double val;
        const char *expected;
    };
    struct text_case cases[] = {
        { 5.0,    "5"      },
        { -5.0,   "-5"     },
        { 0.0,    "0"      },
        { 100.0,  "100"    },
        { 0.1,    "0.1"    },
        { 0.072,  "0.072"  },
        { 10.05,  "10.05"  },
        { 123.456, "123.456" },
        { NAN,    "nan"    },
        { INFINITY, "inf"  },
    };

    for (i = 0; i < (int) (sizeof(cases) / sizeof(cases[0])); i++) {
        len = flb_pack_double_to_text(cases[i].val, buf, sizeof(buf));
        TEST_CHECK(len == (int) strlen(cases[i].expected));
        if (!TEST_CHECK(strcmp(buf, cases[i].expected) == 0)) {
            TEST_MSG("expected \"%s\", got \"%s\"", cases[i].expected, buf);
        }
    }

    /* large magnitudes still parse back to the same value */
    len = flb_pack_double_to_text(1e300, buf, sizeof(buf));
    TEST_CHECK(len > 0);
    TEST_CHECK(strtod(buf, NULL) == 1e300);

    /* the size applies to the final text, not to the ".0" that is removed */
    memset(buf, 'x', sizeof(buf));
    TEST_CHECK(flb_pack_double_to_text(5.0, buf, 2) == 1);
    TEST_CHECK(strcmp(buf, "5") == 0);
    TEST_CHECK(flb_pack_double_to_text(1234567890123456.0, buf, 17) == 16);
    TEST_CHECK(strcmp(buf, "1234567890123456") == 0);

    /* a failed call leaves the destination untouched */
    memset(buf, 'x', sizeof(buf));
    TEST_CHECK(flb_pack_double_to_text(5.0, buf, 1) == -1);
    TEST_CHECK(flb_pack_double_to_text(0.072, buf, 3) == -1);
    TEST_CHECK(buf[0] == 'x');

    TEST_CHECK(flb_pack_double_to_text(5.0, NULL, sizeof(buf)) == -1);
    TEST_CHECK(flb_pack_double_to_text(5.0, buf, 0) == -1);
}

/* JSON has no token for NaN or Infinity: they are serialized as null */
void test_json_pack_float_non_finite()
{
    int ret;
    char json_str[256];
    msgpack_sbuffer mp_sbuf;
    msgpack_packer mp_pck;
    msgpack_object obj;
    msgpack_zone mempool;
    const char *expected = "{\"nan\":null,\"neg_nan\":null,\"inf\":null,"
                           "\"neg_inf\":null,\"f32_inf\":null,\"ok\":1.5}";

    memset(json_str, 0, sizeof(json_str));

    msgpack_sbuffer_init(&mp_sbuf);
    msgpack_packer_init(&mp_pck, &mp_sbuf, msgpack_sbuffer_write);

    msgpack_pack_map(&mp_pck, 6);
    msgpack_pack_str_with_body(&mp_pck, "nan", 3);
    msgpack_pack_double(&mp_pck, NAN);
    msgpack_pack_str_with_body(&mp_pck, "neg_nan", 7);
    msgpack_pack_double(&mp_pck, -NAN);
    msgpack_pack_str_with_body(&mp_pck, "inf", 3);
    msgpack_pack_double(&mp_pck, INFINITY);
    msgpack_pack_str_with_body(&mp_pck, "neg_inf", 7);
    msgpack_pack_double(&mp_pck, -INFINITY);
    msgpack_pack_str_with_body(&mp_pck, "f32_inf", 7);
    msgpack_pack_float(&mp_pck, INFINITY);
    msgpack_pack_str_with_body(&mp_pck, "ok", 2);
    msgpack_pack_double(&mp_pck, 1.5);

    msgpack_zone_init(&mempool, 2048);
    msgpack_unpack(mp_sbuf.data, mp_sbuf.size, NULL, &mempool, &obj);

    ret = flb_msgpack_to_json(&json_str[0], sizeof(json_str), &obj, FLB_TRUE);
    TEST_CHECK(ret == (int) strlen(expected));
    if (!TEST_CHECK(strcmp(json_str, expected) == 0)) {
        TEST_MSG("expected %s, got %s", expected, json_str);
    }

    msgpack_zone_destroy(&mempool);
    msgpack_sbuffer_destroy(&mp_sbuf);
}

static int check_msgpack_val(msgpack_object obj, int expected_type, char *expected_val)
{
    int len;

    if (!TEST_CHECK(obj.type == expected_type)) {
        TEST_MSG("type mismatch\nexpected=%d got=%d", expected_type, obj.type);
        return -1;
    }
    switch(obj.type) {
    case MSGPACK_OBJECT_MAP:
        if(!TEST_CHECK(obj.via.map.size == atoi(expected_val))) {
            TEST_MSG("map size mismatch\nexpected=%s got=%d", expected_val, obj.via.map.size);
            return -1;
        }
        break;

    case MSGPACK_OBJECT_ARRAY:
        if(!TEST_CHECK(obj.via.array.size == atoi(expected_val))) {
            TEST_MSG("array size mismatch\nexpected=%s got=%d", expected_val, obj.via.array.size);
            return -1;
        }
        break;

    case MSGPACK_OBJECT_STR:
        len = strlen(expected_val);
        if (!TEST_CHECK(obj.via.str.size == strlen(expected_val))) {
            TEST_MSG("str size mismatch\nexpected=%d got=%d", len, obj.via.str.size);
            return -1;
        }
        else if(!TEST_CHECK(strncmp(expected_val, obj.via.str.ptr ,len) == 0)) {
            TEST_MSG("str mismatch\nexpected=%.*s got=%.*s", len, expected_val, len, obj.via.str.ptr);
            return -1;
        }
        break;

    case MSGPACK_OBJECT_POSITIVE_INTEGER:
        if(!TEST_CHECK(obj.via.u64 == (uint64_t)atoi(expected_val))) {
            TEST_MSG("int mismatch\nexpected=%s got=%"PRIu64, expected_val, obj.via.u64);
            return -1;
        }
        break;

    case MSGPACK_OBJECT_BOOLEAN:
        if (obj.via.boolean) {
            if(!TEST_CHECK(strncasecmp(expected_val, "true",4) == 0)) {
                TEST_MSG("bool mismatch\nexpected=%s got=true", expected_val);
                return -1;
            }
        }
        else {
            if(!TEST_CHECK(strncasecmp(expected_val, "false",5) == 0)) {
                TEST_MSG("bool mismatch\nexpected=%s got=false", expected_val);
                return -1;
            }
        }
        break;

    default:
        TEST_MSG("unknown type %d", obj.type);
        return -1;
    }

    return 0;
}

/*
 * https://github.com/fluent/fluent-bit/issues/5336
 * Pack "valid JSON + partial JSON"
 */
#define JSON_BUG5336 "{\"int\":10, \"string\":\"hello\", \"bool\":true, \"array\":[0,1,2]}"
void test_json_pack_bug5336()
{
    int ret;
    char *json_valid = JSON_BUG5336;
    size_t len = strlen(json_valid);

    char *json_incomplete = JSON_BUG5336 JSON_BUG5336;
    char *out = NULL;
    int out_size;
    struct flb_pack_state state;
    int i;

    msgpack_unpacked result;
    msgpack_object obj;
    size_t off = 0;

    int loop_cnt = 0;

    for (i=len; i<len*2; i++) {
        loop_cnt++;

        flb_pack_state_init(&state);

        /* Pass small string size to create incomplete JSON */
        ret = flb_pack_json_state(json_incomplete, i, &out, &out_size, &state);
        if (!TEST_CHECK(ret != FLB_ERR_JSON_INVAL)) {
            TEST_MSG("%ld: FLB_ERR_JSON_INVAL\njson=%.*s", i-len, i, json_incomplete);
            exit(EXIT_FAILURE);
        }
        else if(!TEST_CHECK(ret != FLB_ERR_JSON_PART)) {
            TEST_MSG("%ld: FLB_ERR_JSON_PART\njson=%.*s", i-len, i, json_incomplete);
            exit(EXIT_FAILURE);
        }

        /* unpack parsed data */
        msgpack_unpacked_init(&result);
        off = 0;
        TEST_CHECK(msgpack_unpack_next(&result, out, out_size, &off) == MSGPACK_UNPACK_SUCCESS);

        TEST_CHECK(check_msgpack_val(result.data, MSGPACK_OBJECT_MAP, "4" /*map size*/) == 0);

        /* "int":10 */
        obj = result.data.via.map.ptr[0].key;
        TEST_CHECK(check_msgpack_val(obj, MSGPACK_OBJECT_STR, "int") == 0);
        obj = result.data.via.map.ptr[0].val;
        TEST_CHECK(check_msgpack_val(obj, MSGPACK_OBJECT_POSITIVE_INTEGER, "10") == 0);

        /* "string":"hello"*/
        obj = result.data.via.map.ptr[1].key;
        TEST_CHECK(check_msgpack_val(obj, MSGPACK_OBJECT_STR, "string") == 0);
        obj = result.data.via.map.ptr[1].val;
        TEST_CHECK(check_msgpack_val(obj, MSGPACK_OBJECT_STR, "hello") == 0);

        /* "bool":true */
        obj = result.data.via.map.ptr[2].key;
        TEST_CHECK(check_msgpack_val(obj, MSGPACK_OBJECT_STR, "bool") == 0);
        obj = result.data.via.map.ptr[2].val;
        TEST_CHECK(check_msgpack_val(obj, MSGPACK_OBJECT_BOOLEAN, "true") == 0);

        /* "array":[0,1,2] */
        obj = result.data.via.map.ptr[3].key;
        TEST_CHECK(check_msgpack_val(obj, MSGPACK_OBJECT_STR, "array") == 0);
        obj = result.data.via.map.ptr[3].val;
        TEST_CHECK(check_msgpack_val(obj, MSGPACK_OBJECT_ARRAY, "3" /*array size*/) == 0);
        TEST_CHECK(check_msgpack_val(obj.via.array.ptr[0], MSGPACK_OBJECT_POSITIVE_INTEGER, "0") == 0);
        TEST_CHECK(check_msgpack_val(obj.via.array.ptr[1], MSGPACK_OBJECT_POSITIVE_INTEGER, "1") == 0);
        TEST_CHECK(check_msgpack_val(obj.via.array.ptr[2], MSGPACK_OBJECT_POSITIVE_INTEGER, "2") == 0);

        msgpack_unpacked_destroy(&result);
        flb_free(out);
        flb_pack_state_reset(&state);
    }

    if(!TEST_CHECK(loop_cnt == len)) {
        TEST_MSG("loop_cnt expect=%ld got=%d", len, loop_cnt);
    }
}

/* Ensure empty arrays inside nested objects are handled */
/*
 * Must mirror FLB_PACK_JSON_MAX_DEPTH in src/flb_pack.c (not exposed via a
 * public header since it is an internal implementation detail of
 * msgpack2json()).
 */
#define TEST_PACK_MAX_DEPTH 512

/*
 * Regression test: a non-empty msgpack map whose key/value pairs would be
 * evaluated exactly one level past FLB_PACK_JSON_MAX_DEPTH must still be
 * rendered as valid JSON. The whole map is expected to collapse to a JSON
 * null literal instead of emitting a bare, unquoted null in place of a map
 * key (which would produce invalid JSON such as {null:"v"}).
 */
void test_json_pack_deep_map_boundary()
{
    int i;
    char *out;
    char *p;
    msgpack_object *chain;
    msgpack_object_kv kv;
    size_t out_len;
    size_t expected_len;

    /*
     * Build TEST_PACK_MAX_DEPTH nested single-element arrays with a
     * non-empty map ({"k":"v"}) as the innermost element, constructed
     * directly in memory. chain[0] is evaluated at depth 0, chain[i] at
     * depth i, so the map at chain[TEST_PACK_MAX_DEPTH] is evaluated at
     * depth == TEST_PACK_MAX_DEPTH: its own guard passes, but its key/value
     * pair would be one level past the limit.
     */
    chain = flb_malloc(sizeof(msgpack_object) * (TEST_PACK_MAX_DEPTH + 1));
    if (!TEST_CHECK(chain != NULL)) {
        TEST_MSG("could not allocate test msgpack_object chain");
        return;
    }

    for (i = 0; i < TEST_PACK_MAX_DEPTH; i++) {
        chain[i].type = MSGPACK_OBJECT_ARRAY;
        chain[i].via.array.size = 1;
        chain[i].via.array.ptr = &chain[i + 1];
    }

    kv.key.type = MSGPACK_OBJECT_STR;
    kv.key.via.str.size = 1;
    kv.key.via.str.ptr = "k";
    kv.val.type = MSGPACK_OBJECT_STR;
    kv.val.via.str.size = 1;
    kv.val.via.str.ptr = "v";

    chain[TEST_PACK_MAX_DEPTH].type = MSGPACK_OBJECT_MAP;
    chain[TEST_PACK_MAX_DEPTH].via.map.size = 1;
    chain[TEST_PACK_MAX_DEPTH].via.map.ptr = &kv;

    out = flb_msgpack_to_json_str(1024, &chain[0], FLB_FALSE);
    flb_free(chain);

    if (!TEST_CHECK(out != NULL)) {
        TEST_MSG("flb_msgpack_to_json_str returned NULL");
        return;
    }

    /* a map key must never be truncated to an unquoted null */
    p = strstr(out, "null:");
    if (!TEST_CHECK(p == NULL)) {
        TEST_MSG("map key was rendered as an unquoted null: %s", out);
    }

    /*
     * Exact shape check: TEST_PACK_MAX_DEPTH opening brackets, then the
     * truncated map as a bare "null", then TEST_PACK_MAX_DEPTH closing
     * brackets. Verify both the total length and that the null literal
     * begins exactly at offset TEST_PACK_MAX_DEPTH, rather than accepting
     * "null" anywhere in the output.
     */
    {
        out_len = strlen(out);
        expected_len = (size_t) TEST_PACK_MAX_DEPTH * 2 + 4;

        if (!TEST_CHECK(out_len == expected_len)) {
            TEST_MSG("unexpected output length: expected=%zu got=%zu out=%s",
                     expected_len, out_len, out);
        }

        if (!TEST_CHECK(out_len > (size_t) TEST_PACK_MAX_DEPTH + 4 &&
                         strncmp(out + TEST_PACK_MAX_DEPTH, "null", 4) == 0)) {
            TEST_MSG("expected a null literal at offset %d: %s",
                     TEST_PACK_MAX_DEPTH, out);
        }
    }

    /* the original key/value content must not appear: it was truncated */
    p = strstr(out, "\"k\":\"v\"");
    if (!TEST_CHECK(p == NULL)) {
        TEST_MSG("map content should have been truncated: %s", out);
    }

    flb_free(out);
}

/*
 * Companion check: the same map shape placed comfortably below the depth
 * limit must still serialize its real content (i.e. the pre-check added for
 * the boundary case above must not fire early for valid, shallower input).
 */
void test_json_pack_deep_map_below_boundary()
{
    int i;
    int shallow_depth = TEST_PACK_MAX_DEPTH - 5;
    char *out;
    char *p;
    msgpack_object *chain;
    msgpack_object_kv kv;

    chain = flb_malloc(sizeof(msgpack_object) * (shallow_depth + 1));
    if (!TEST_CHECK(chain != NULL)) {
        TEST_MSG("could not allocate test msgpack_object chain");
        return;
    }

    for (i = 0; i < shallow_depth; i++) {
        chain[i].type = MSGPACK_OBJECT_ARRAY;
        chain[i].via.array.size = 1;
        chain[i].via.array.ptr = &chain[i + 1];
    }

    kv.key.type = MSGPACK_OBJECT_STR;
    kv.key.via.str.size = 1;
    kv.key.via.str.ptr = "k";
    kv.val.type = MSGPACK_OBJECT_STR;
    kv.val.via.str.size = 1;
    kv.val.via.str.ptr = "v";

    chain[shallow_depth].type = MSGPACK_OBJECT_MAP;
    chain[shallow_depth].via.map.size = 1;
    chain[shallow_depth].via.map.ptr = &kv;

    out = flb_msgpack_to_json_str(1024, &chain[0], FLB_FALSE);
    flb_free(chain);

    if (!TEST_CHECK(out != NULL)) {
        TEST_MSG("flb_msgpack_to_json_str returned NULL");
        return;
    }

    p = strstr(out, "\"k\":\"v\"");
    if (!TEST_CHECK(p != NULL)) {
        TEST_MSG("map content below the depth limit should be preserved: %s", out);
    }

    flb_free(out);
}

void test_json_pack_empty_array()
{
    int ret;
    int root_type;
    size_t out_size;
    char *out_buf;
    char *json = "{\"resourceLogs\":[{\"resource\":{},\"scopeLogs\":[{\"scope\":{},\"logRecords\":[{\"observedTimeUnixNano\":\"1754059282910920618\",\"body\":{\"kvlistValue\":{\"values\":[{\"key\":\"a\",\"value\":{\"kvlistValue\":{\"values\":[{\"key\":\"b\",\"value\":{\"kvlistValue\":{\"values\":[{\"key\":\"c\",\"value\":{\"kvlistValue\":{\"values\":[{\"key\":\"d\",\"value\":{\"arrayValue\":{\"values\":[{\"kvlistValue\":{\"values\":[{\"key\":\"e\",\"value\":{\"kvlistValue\":{\"values\":[{\"key\":\"f\",\"value\":{\"stringValue\":\"g\"}}]}}}]}}]}}}]}}}]}}}]}}}]}}}]}]}]}";

    ret = flb_pack_json( (char*) json, strlen((char *) json), &out_buf, &out_size, &root_type, NULL);
    TEST_CHECK(ret == 0);

    if (ret != 0) {
        printf("flb_pack_json failed: %d\n", ret);
        exit(EXIT_FAILURE);
    }

    /* unpack just to validate the msgpack buffer */
    msgpack_unpacked result;

    size_t off = 0;
    msgpack_unpacked_init(&result);
    off = 0;
    TEST_CHECK(msgpack_unpack_next(&result, out_buf, out_size, &off) == MSGPACK_UNPACK_SUCCESS);

    printf("\nmsgpack---:\n");
    msgpack_object_print(stdout, result.data);
    printf("\n");

    msgpack_unpacked_destroy(&result);

    flb_free(out_buf);
}

const char input_msgpack[] = {0x92,/* array 2 */
                            0xd7, 0x00, /* event time*/
                            0x07, 0x5b, 0xcd, 0x15, /* second = 123456789 = 1973/11/29 21:33:09 */
                            0x07, 0x5b, 0xcd, 0x15, /* nanosecond = 123456789 */
                            0x81, 0xa2, 0x61, 0x61, 0xa2, 0x62, 0x62 /* {"aa":"bb"} */
};

void test_json_date(char* expect, int date_format)
{
    flb_sds_t json_key;
    flb_sds_t ret;

    json_key = flb_sds_create("date");
    if (!TEST_CHECK(json_key != NULL)) {
        TEST_MSG("flb_sds_create failed");
        exit(1);
    }

    ret = flb_pack_msgpack_to_json_format((const char*)&input_msgpack[0], sizeof(input_msgpack),
                                          FLB_PACK_JSON_FORMAT_JSON, date_format,
                                          json_key, FLB_TRUE);
    if (!TEST_CHECK(ret != NULL)) {
        TEST_MSG("flb_pack_msgpack_to_json_format failed");
        flb_sds_destroy(json_key);
        exit(1);
    }
    flb_sds_destroy(json_key);

    if (!TEST_CHECK(strstr(ret, expect) != NULL)) {
        TEST_MSG("mismatch. Got=%s expect=%s", ret, expect);
    }

    flb_sds_destroy(ret);
}

void test_json_date_iso8601()
{
    test_json_date("1973-11-29T21:33:09.123456Z", FLB_PACK_JSON_DATE_ISO8601);
}

void test_json_date_double()
{
    test_json_date("123456789.123456", FLB_PACK_JSON_DATE_DOUBLE);
}

void test_json_date_java_sql()
{
    test_json_date("1973-11-29 21:33:09.123456", FLB_PACK_JSON_DATE_JAVA_SQL_TIMESTAMP);
}

void test_json_date_epoch()
{
    test_json_date("123456789", FLB_PACK_JSON_DATE_EPOCH);
}

void test_json_date_epoch_ms()
{
    test_json_date("123456789123", FLB_PACK_JSON_DATE_EPOCH_MS);
}

void test_json_omit_empty_objects()
{
    flb_sds_t default_json;
    flb_sds_t pruned_json;
    msgpack_sbuffer mp_sbuf;
    msgpack_packer mp_pck;
    const char *expected;

    msgpack_sbuffer_init(&mp_sbuf);
    msgpack_packer_init(&mp_pck, &mp_sbuf, msgpack_sbuffer_write);

    /* [timestamp, body] */
    msgpack_pack_array(&mp_pck, 2);
    msgpack_pack_int64(&mp_pck, 0);
    msgpack_pack_map(&mp_pck, 3);

    msgpack_pack_str_with_body(&mp_pck, "keep", 4);
    msgpack_pack_str_with_body(&mp_pck, "value", 5);

    msgpack_pack_str_with_body(&mp_pck, "request", 7);
    msgpack_pack_map(&mp_pck, 5);
    msgpack_pack_str_with_body(&mp_pck, "id", 2);
    msgpack_pack_str_with_body(&mp_pck, "r1", 2);
    msgpack_pack_str_with_body(&mp_pck, "empty", 5);
    msgpack_pack_map(&mp_pck, 0);
    msgpack_pack_str_with_body(&mp_pck, "cascade", 7);
    msgpack_pack_map(&mp_pck, 1);
    msgpack_pack_str_with_body(&mp_pck, "child", 5);
    msgpack_pack_map(&mp_pck, 0);
    msgpack_pack_str_with_body(&mp_pck, "empty_array", 11);
    msgpack_pack_array(&mp_pck, 0);
    msgpack_pack_str_with_body(&mp_pck, "items", 5);
    msgpack_pack_array(&mp_pck, 2);
    msgpack_pack_map(&mp_pck, 0);
    msgpack_pack_map(&mp_pck, 1);
    msgpack_pack_str_with_body(&mp_pck, "name", 4);
    msgpack_pack_str_with_body(&mp_pck, "ok", 2);

    msgpack_pack_str_with_body(&mp_pck, "drop", 4);
    msgpack_pack_map(&mp_pck, 0);

    default_json = flb_pack_msgpack_to_json_format_ex(
            mp_sbuf.data, mp_sbuf.size,
            FLB_PACK_JSON_FORMAT_LINES,
            FLB_PACK_JSON_DATE_EPOCH,
            NULL, FLB_TRUE, FLB_FALSE);
    TEST_CHECK(default_json != NULL);
    if (default_json != NULL) {
        TEST_CHECK(strstr(default_json, "\"empty\":{}") != NULL);
        TEST_CHECK(strstr(default_json, "\"drop\":{}") != NULL);
    }

    pruned_json = flb_pack_msgpack_to_json_format_ex(
            mp_sbuf.data, mp_sbuf.size,
            FLB_PACK_JSON_FORMAT_LINES,
            FLB_PACK_JSON_DATE_EPOCH,
            NULL, FLB_TRUE, FLB_TRUE);
    TEST_CHECK(pruned_json != NULL);
    expected =
        "{\"keep\":\"value\",\"request\":{\"id\":\"r1\","
        "\"empty_array\":[],\"items\":[{\"name\":\"ok\"}]}}\n";
    if (pruned_json != NULL) {
        TEST_CHECK(strcmp(pruned_json, expected) == 0);
    }

    flb_sds_destroy(default_json);
    flb_sds_destroy(pruned_json);
    msgpack_sbuffer_destroy(&mp_sbuf);
}

static void pack_test_event_time(msgpack_packer *packer, int32_t seconds)
{
    uint32_t value;
    char ext_data[8] = {0};

    value = (uint32_t) seconds;
    ext_data[0] = (char) ((value >> 24) & 0xff);
    ext_data[1] = (char) ((value >> 16) & 0xff);
    ext_data[2] = (char) ((value >> 8) & 0xff);
    ext_data[3] = (char) (value & 0xff);

    msgpack_pack_ext(packer, sizeof(ext_data), 0);
    msgpack_pack_ext_body(packer, ext_data, sizeof(ext_data));
}

void test_json_omit_empty_internal_objects()
{
    flb_sds_t json;
    msgpack_sbuffer mp_sbuf;
    msgpack_packer mp_pck;
    const char *expected;

    msgpack_sbuffer_init(&mp_sbuf);
    msgpack_packer_init(&mp_pck, &mp_sbuf, msgpack_sbuffer_write);

    /* Group start record: [[timestamp, metadata], group attributes]. */
    msgpack_pack_array(&mp_pck, 2);
    msgpack_pack_array(&mp_pck, 2);
    pack_test_event_time(&mp_pck, FLB_LOG_EVENT_GROUP_START);
    msgpack_pack_map(&mp_pck, 1);
    msgpack_pack_str_with_body(&mp_pck, "group", 5);
    msgpack_pack_str_with_body(&mp_pck, "marker", 6);
    msgpack_pack_map(&mp_pck, 3);
    msgpack_pack_str_with_body(&mp_pck, "keep_group", 10);
    msgpack_pack_map(&mp_pck, 1);
    msgpack_pack_str_with_body(&mp_pck, "id", 2);
    msgpack_pack_str_with_body(&mp_pck, "g1", 2);
    msgpack_pack_str_with_body(&mp_pck, "empty_group", 11);
    msgpack_pack_map(&mp_pck, 0);
    msgpack_pack_str_with_body(&mp_pck, "cascade_group", 13);
    msgpack_pack_map(&mp_pck, 1);
    msgpack_pack_str_with_body(&mp_pck, "child", 5);
    msgpack_pack_map(&mp_pck, 0);

    /* Normal record with metadata; it inherits the active group attributes. */
    msgpack_pack_array(&mp_pck, 2);
    msgpack_pack_array(&mp_pck, 2);
    msgpack_pack_uint64(&mp_pck, 0);
    msgpack_pack_map(&mp_pck, 3);
    msgpack_pack_str_with_body(&mp_pck, "keep_meta", 9);
    msgpack_pack_map(&mp_pck, 1);
    msgpack_pack_str_with_body(&mp_pck, "id", 2);
    msgpack_pack_str_with_body(&mp_pck, "m1", 2);
    msgpack_pack_str_with_body(&mp_pck, "empty_meta", 10);
    msgpack_pack_map(&mp_pck, 0);
    msgpack_pack_str_with_body(&mp_pck, "cascade_meta", 12);
    msgpack_pack_map(&mp_pck, 1);
    msgpack_pack_str_with_body(&mp_pck, "child", 5);
    msgpack_pack_map(&mp_pck, 0);
    msgpack_pack_map(&mp_pck, 1);
    msgpack_pack_str_with_body(&mp_pck, "message", 7);
    msgpack_pack_str_with_body(&mp_pck, "ok", 2);

    json = flb_pack_msgpack_to_json_format_ex(
            mp_sbuf.data, mp_sbuf.size,
            FLB_PACK_JSON_FORMAT_LINES,
            FLB_PACK_JSON_DATE_EPOCH,
            NULL, FLB_TRUE, FLB_TRUE);
    TEST_CHECK(json != NULL);
    expected =
        "{\"__internal__\":{\"group_attributes\":{\"keep_group\":"
        "{\"id\":\"g1\"}},\"log_metadata\":{\"keep_meta\":"
        "{\"id\":\"m1\"}}},\"message\":\"ok\"}\n";
    if (json != NULL) {
        TEST_CHECK(strcmp(json, expected) == 0);
    }

    flb_sds_destroy(json);
    msgpack_sbuffer_destroy(&mp_sbuf);
}

void test_json_omit_empty_objects_deep_nesting()
{
    int i;
    flb_sds_t json;
    msgpack_sbuffer mp_sbuf;
    msgpack_packer mp_pck;

    msgpack_sbuffer_init(&mp_sbuf);
    msgpack_packer_init(&mp_pck, &mp_sbuf, msgpack_sbuffer_write);

    msgpack_pack_array(&mp_pck, 2);
    msgpack_pack_int64(&mp_pck, 0);
    msgpack_pack_map(&mp_pck, 1);
    msgpack_pack_str_with_body(&mp_pck, "deep", 4);
    /*
     * Exceed the pruning stack's initial capacity of 32 while remaining
     * below this test binary's msgpack-c embedded stack limit of 64.
     */
    for (i = 0; i < 40; i++) {
        msgpack_pack_array(&mp_pck, 1);
    }
    msgpack_pack_map(&mp_pck, 1);
    msgpack_pack_str_with_body(&mp_pck, "empty", 5);
    msgpack_pack_map(&mp_pck, 0);

    json = flb_pack_msgpack_to_json_format_ex(
            mp_sbuf.data, mp_sbuf.size,
            FLB_PACK_JSON_FORMAT_LINES,
            FLB_PACK_JSON_DATE_EPOCH,
            NULL, FLB_TRUE, FLB_TRUE);
    TEST_CHECK(json != NULL);
    if (json != NULL) {
        TEST_CHECK(strstr(json, "\"deep\":") != NULL);
        TEST_CHECK(strstr(json, "[]") != NULL);
        TEST_CHECK(strstr(json, "{}") == NULL);
    }

    flb_sds_destroy(json);
    msgpack_sbuffer_destroy(&mp_sbuf);
}

void test_json_invalid()
{
    const char *malformed_json = "{\"key1\": \"value1\", \"key2\": "; // incomplete JSON
    char *buffer = NULL;
    size_t size = 0;
    int root_type = 0;
    int ret;

    ret = flb_pack_json(malformed_json, strlen(malformed_json), &buffer, &size, &root_type, NULL);

    /* we expect this to fail and buffer == NULL */
    TEST_CHECK(ret != 0);
    TEST_CHECK(buffer == NULL);
}

void test_json_pack_large_uint64()
{
    int i;
    int ret;
    int type;
    size_t off;
    char *out_buf = NULL;
    size_t out_size;
    msgpack_unpacked result;
    msgpack_object root;
    msgpack_object val;
    char *p_in;
    size_t len_in = 0;
    uint64_t expected = 0;

    struct {
        const char *json_str;
        uint64_t expected_val;
    } test_cases[] = {
        {"{\"key\": 9223372036854775808}", 9223372036854775808ULL},
        {"{\"key\": 18446744073709551615}", 18446744073709551615ULL}
    };

    for (i = 0; i < sizeof(test_cases) / sizeof(test_cases[0]); i++) {
        p_in = (char *) test_cases[i].json_str;
        len_in = strlen(p_in);
        expected = test_cases[i].expected_val;

        ret = flb_pack_json(p_in, len_in, &out_buf, &out_size, &type, NULL);
        TEST_CHECK(ret == 0);
        if (!TEST_CHECK(out_buf != NULL)) {
            continue;
        }

        off = 0;
        msgpack_unpacked_init(&result);
        ret = msgpack_unpack_next(&result, out_buf, out_size, &off);
        TEST_CHECK(ret == MSGPACK_UNPACK_SUCCESS);

        root = result.data;
        TEST_CHECK(root.type == MSGPACK_OBJECT_MAP);

        val = root.via.map.ptr[0].val;
        if (!TEST_CHECK(val.type == MSGPACK_OBJECT_POSITIVE_INTEGER)) {
            TEST_MSG("Test %d: Type mismatch, expected POSITIVE_INTEGER, got %d", i, val.type);
        }

        if (!TEST_CHECK(val.via.u64 == expected)) {
            TEST_MSG("Test %d: Value mismatch.\nExpected: %"PRIu64"\nGot:      %"PRIu64,
                     i, expected, val.via.u64);
        }

        msgpack_unpacked_destroy(&result);
        flb_free(out_buf);
        out_buf = NULL;
    }
}

void test_json_pack_token_count_overflow()
{
    int i;
    flb_sds_t json = NULL;
    struct flb_pack_state state;
    int ret;

    flb_pack_state_init(&state);

    /* Create a JSON array big enough to trigger realloc in flb_json_tokenise */
    json = flb_sds_create("[");
    for (i = 0; i < 300; i++) {
        if (i > 0) {
            flb_sds_cat_safe(&json, ",", 1);
        }
        json = flb_sds_printf(&json, "%d", i);
    }
    flb_sds_cat_safe(&json, "]", 1);

    if (!TEST_CHECK(json != NULL)) {
        TEST_MSG("Failed to allocate JSON string");
        exit(1);
    }

    /* First parse: forces realloc at least once (because by default we have space for 256 tokens) */
    ret = flb_json_tokenise(json, flb_sds_len(json), &state);
    TEST_CHECK(ret == 0);
    printf("\nFirst parse: tokens_count=%d\n", state.tokens_count);

    /* Second parse with the same JSON and same state — should be ~301, but will be doubled if bug exists */
    ret = flb_json_tokenise(json, flb_sds_len(json), &state);
    TEST_CHECK(ret == 0);
    printf("Second parse: tokens_count=%d (BUG if > ~301)\n", state.tokens_count);

    TEST_CHECK(state.tokens_count == 301);
    if (state.tokens_count != 301) {
        TEST_MSG("tokens_count=%d (BUG if > ~301)\n", state.tokens_count);
        exit(1);
    }

    flb_sds_destroy(json);
    flb_pack_state_reset(&state);
}

/* Build a flat JSON array with 'entries' numeric elements: [1,1,...,1] */
static char *json_flat_array_create(int entries, size_t *out_len)
{
    int i;
    char *json;
    size_t len;

    len = ((size_t) entries * 2) + 1;
    json = flb_malloc(len + 1);
    if (!json) {
        flb_errno();
        return NULL;
    }

    json[0] = '[';
    for (i = 0; i < entries; i++) {
        json[(i * 2) + 1] = '1';
        json[(i * 2) + 2] = ',';
    }
    json[len - 1] = ']';
    json[len] = '\0';

    *out_len = len;
    return json;
}

/* The tokens array capacity doubles, it does not grow by a fixed step */
void test_json_tokenise_growth()
{
    int ret;
    int entries = 100000;
    char *json;
    size_t len;
    struct flb_pack_state state;

    json = json_flat_array_create(entries, &len);
    if (!TEST_CHECK(json != NULL)) {
        return;
    }

    ret = flb_pack_state_init(&state);
    if (!TEST_CHECK(ret == 0)) {
        flb_free(json);
        return;
    }
    TEST_CHECK(state.tokens_size == 256);
    TEST_CHECK(state.tokens_max == FLB_PACK_JSON_TOKENS_MAX);

    ret = flb_json_tokenise(json, len, &state);
    TEST_CHECK(ret == 0);
    TEST_CHECK(state.tokens_count == entries + 1);

    /* 256 doubled nine times is the first capacity that fits 100001 tokens */
    TEST_CHECK(state.tokens_size == 131072);
    TEST_MSG("tokens_size=%d", state.tokens_size);

    flb_pack_state_reset(&state);
    flb_free(json);
}

/* The tokens array never grows above the limit set in the state */
void test_json_tokenise_limit()
{
    int ret;
    int size;
    char *json;
    char *out;
    size_t len;
    struct flb_pack_state state;

    /* 1000 elements plus the array are 1001 tokens */
    json = json_flat_array_create(1000, &len);
    if (!TEST_CHECK(json != NULL)) {
        return;
    }

    /* limit below the required tokens: the last step is clamped to it */
    ret = flb_pack_state_init(&state);
    if (!TEST_CHECK(ret == 0)) {
        flb_free(json);
        return;
    }
    state.tokens_max = 1000;

    ret = flb_json_tokenise(json, len, &state);
    TEST_CHECK(ret == FLB_ERR_JSON_INVAL);
    TEST_CHECK(state.tokens_size == 1000);
    TEST_MSG("ret=%d tokens_size=%d", ret, state.tokens_size);
    flb_pack_state_reset(&state);

    /* the same limit is reported by the stateful packer */
    ret = flb_pack_state_init(&state);
    if (!TEST_CHECK(ret == 0)) {
        flb_free(json);
        return;
    }
    state.tokens_max = 1000;

    ret = flb_pack_json_state(json, len, &out, &size, &state);
    TEST_CHECK(ret == FLB_ERR_JSON_INVAL);
    if (ret == 0) {
        flb_free(out);
    }
    flb_pack_state_reset(&state);

    /* limit that matches the required tokens */
    ret = flb_pack_state_init(&state);
    if (!TEST_CHECK(ret == 0)) {
        flb_free(json);
        return;
    }
    state.tokens_max = 1001;

    ret = flb_json_tokenise(json, len, &state);
    TEST_CHECK(ret == 0);
    TEST_CHECK(state.tokens_count == 1001);
    TEST_CHECK(state.tokens_size == 1001);
    flb_pack_state_reset(&state);

    /* limit below the initial capacity: [1,1] needs three tokens */
    ret = flb_pack_state_init(&state);
    if (!TEST_CHECK(ret == 0)) {
        flb_free(json);
        return;
    }
    state.tokens_max = 2;

    ret = flb_json_tokenise("[1,1]", 5, &state);
    TEST_CHECK(ret == FLB_ERR_JSON_INVAL);
    flb_pack_state_reset(&state);

    ret = flb_pack_state_init(&state);
    if (!TEST_CHECK(ret == 0)) {
        flb_free(json);
        return;
    }
    state.tokens_max = 3;

    ret = flb_json_tokenise("[1,1]", 5, &state);
    TEST_CHECK(ret == 0);
    TEST_CHECK(state.tokens_count == 3);
    flb_pack_state_reset(&state);

    /* an unset limit falls back to the default */
    ret = flb_pack_state_init(&state);
    if (!TEST_CHECK(ret == 0)) {
        flb_free(json);
        return;
    }
    state.tokens_max = 0;

    ret = flb_json_tokenise(json, len, &state);
    TEST_CHECK(ret == 0);
    TEST_CHECK(state.tokens_count == 1001);
    TEST_CHECK(state.tokens_size == 1024);
    flb_pack_state_reset(&state);

    flb_free(json);
}

void test_json_pack_buffer_capacity(void)
{
    struct {
        const char *packed;
        size_t packed_size;
        const char *raw;
        const char *escaped;
    } cases[] = {
        {"\xc0", 1, "null", "null"},
        {"\xc3", 1, "true", "true"},
        {"\xc2", 1, "false", "false"},
        {"\x2a", 1, "42", "42"},
        {"\xd0\xd6", 2, "-42", "-42"},
        {"\xcb\x3f\xf8\x00\x00\x00\x00\x00\x00", 9, "1.5", "1.5"},
        {"\xa0", 1, "\"\"", "\"\""},
        {"\xa4" "abcd", 5, "\"abcd\"", "\"abcd\""},
        {"\xa6" "a\n\"\\\xc3\xa9", 7,
         "\"a\\n\\\"\\\\\xc3\xa9\"", "\"a\\n\\\"\\\\\\u00e9\""},
        {"\xa4\xf0\x9f\x98\x80", 5,
         "\"\xf0\x9f\x98\x80\"", "\"\\ud83d\\ude00\""},
        {"\xd9\x20" "0123456789abcdef0123456789abcdef", 34,
         "\"0123456789abcdef0123456789abcdef\"",
         "\"0123456789abcdef0123456789abcdef\""},
        {"\xc4\x04" "abcd", 6, "\"abcd\"", "\"abcd\""},
        {"\xd4\x01" "a", 3, "\"\\x61\"", "\"\\x61\""},
        {"\x90", 1, "[]", "[]"},
        {"\x80", 1, "{}", "{}"},
        {"\x81\xa1" "a" "\x93\xc0\x81\xa1" "b" "\xa4" "abcd" "\x90", 14,
         "{\"a\":[null,{\"b\":\"abcd\"},[]]}",
         "{\"a\":[null,{\"b\":\"abcd\"},[]]}"},
    };
    size_t i;
    size_t capacity;
    size_t expected_size;
    size_t offset;
    int escape_unicode;
    int ret;
    char *allocation;
    char *buffer;
    const char *expected;
    msgpack_unpacked unpacked;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        offset = 0;
        msgpack_unpacked_init(&unpacked);
        ret = msgpack_unpack_next(&unpacked, cases[i].packed,
                                  cases[i].packed_size, &offset);
        TEST_ASSERT(ret == MSGPACK_UNPACK_SUCCESS);
        TEST_CHECK(offset == cases[i].packed_size);

        for (escape_unicode = FLB_FALSE; escape_unicode <= FLB_TRUE; escape_unicode++) {
            expected = escape_unicode ? cases[i].escaped : cases[i].raw;
            expected_size = strlen(expected);

            for (capacity = 0; capacity <= expected_size + 2; capacity++) {
                allocation = flb_malloc(capacity + 2);
                TEST_ASSERT(allocation != NULL);
                memset(allocation, 'X', capacity + 2);
                buffer = allocation + 1;

                ret = flb_msgpack_to_json(buffer, capacity, &unpacked.data,
                                         escape_unicode);
                TEST_CHECK(allocation[0] == 'X');
                TEST_CHECK(buffer[capacity] == 'X');
                TEST_MSG("case=%zu capacity=%zu escape_unicode=%d",
                         i, capacity, escape_unicode);
                if (capacity == 0) {
                    TEST_CHECK(ret == -1);
                }
                else if (capacity <= expected_size) {
                    TEST_CHECK(ret < 0);
                    TEST_CHECK(memchr(buffer, '\0', capacity) != NULL);
                }
                else {
                    TEST_CHECK(ret == expected_size);
                    TEST_MSG("case=%zu capacity=%zu escape_unicode=%d ret=%d",
                             i, capacity, escape_unicode, ret);
                    TEST_CHECK(memcmp(buffer, expected, expected_size + 1) == 0);
                }
                flb_free(allocation);
            }
        }
        msgpack_unpacked_destroy(&unpacked);
    }
}

#ifdef FLB_HAVE_YYJSON
static void test_json_pack_depth_limit(void)
{
    int kind;
    int depth;
    int index;
    int ret;
    int root_type;
    int records;
    int prefix;
    size_t offset;
    size_t size;
    char *buffer;
    flb_sds_t json;
    msgpack_unpacked unpacked;

    /* Exercise maps, arrays, mixed nesting, and cleanup after a valid record. */
    for (kind = 0; kind < 3; kind++) {
        for (prefix = 0; prefix < 2; prefix++) {
            for (depth = MSGPACK_EMBED_STACK_SIZE - 1;
                 depth <= MSGPACK_EMBED_STACK_SIZE + 1; depth++) {
                json = flb_sds_create(prefix ? "{} " : "");
                TEST_ASSERT(json != NULL);
                for (index = 0; index < depth; index++) {
                    json = flb_sds_cat(json, kind == 0 || (kind == 2 && index % 2) ?
                                      "{\"k\":" : "[",
                                      kind == 0 || (kind == 2 && index % 2) ? 5 : 1);
                    TEST_ASSERT(json != NULL);
                }
                json = flb_sds_cat(json, "0", 1);
                TEST_ASSERT(json != NULL);
                for (index = depth - 1; index >= 0; index--) {
                    json = flb_sds_cat(json, kind == 0 || (kind == 2 && index % 2) ?
                                      "}" : "]", 1);
                    TEST_ASSERT(json != NULL);
                }
                buffer = NULL;
                size = 0;
                ret = flb_pack_json_recs(json, flb_sds_len(json), &buffer, &size,
                                         &root_type, &records, NULL);
                if (depth > MSGPACK_EMBED_STACK_SIZE) {
                    TEST_CHECK(ret != 0);
                    TEST_CHECK(buffer == NULL);
                    TEST_CHECK(size == 0);
                }
                else {
                    TEST_ASSERT(ret == 0);
                    TEST_CHECK(records == prefix + 1);
                    offset = 0;
                    msgpack_unpacked_init(&unpacked);
                    for (index = 0; index < records; index++) {
                        TEST_CHECK(msgpack_unpack_next(&unpacked, buffer, size, &offset) ==
                                   MSGPACK_UNPACK_SUCCESS);
                    }
                    TEST_CHECK(offset == size);
                    msgpack_unpacked_destroy(&unpacked);
                }
                flb_free(buffer);
                flb_sds_destroy(json);
            }
        }
    }
}
#endif

static cothread_t pack_coro_caller;
static msgpack_object *pack_coro_object;
static char *pack_coro_json;

static void pack_small_stack_entry(void)
{
    pack_coro_json = flb_msgpack_to_json_str(1, pack_coro_object, FLB_FALSE);
    co_switch(pack_coro_caller);
}

/* Match the small coroutine stacks used by older Linux output workers. */
static void check_json_pack_small_stack(int depth, int mixed)
{
    msgpack_object *chain;
    msgpack_object_kv *pairs;
    cothread_t callee;
    char *expected;
    int offset = 0;
    int retained;
    size_t stack_size;
#ifdef FLB_HAVE_VALGRIND
    unsigned int stack_id;
#endif
    int i;

    chain = flb_calloc(depth + 1, sizeof(*chain));
    TEST_ASSERT(chain != NULL);
    pairs = flb_calloc(depth, sizeof(*pairs));
    TEST_ASSERT(pairs != NULL);
    expected = flb_malloc(depth * 6 + 5);
    TEST_ASSERT(expected != NULL);
    retained = depth > 512 ? 512 : depth;
    for (i = 0; i < depth; i++) {
        if (mixed && i % 2 == 0) {
            chain[i].type = MSGPACK_OBJECT_MAP;
            chain[i].via.map.size = 1;
            chain[i].via.map.ptr = &pairs[i];
            pairs[i].key.type = MSGPACK_OBJECT_STR;
            pairs[i].key.via.str.ptr = "k";
            pairs[i].key.via.str.size = 1;
        }
        else {
            chain[i].type = MSGPACK_OBJECT_ARRAY;
            chain[i].via.array.size = 1;
            chain[i].via.array.ptr = &chain[i + 1];
        }
        if (i < retained) {
            offset += sprintf(expected + offset, mixed && i % 2 == 0 ? "{\"k\":" : "[");
        }
    }
    chain[depth].type = MSGPACK_OBJECT_NIL;
    for (i = 0; i < depth; i++) {
        if (mixed && i % 2 == 0) {
            pairs[i].val = chain[i + 1];
        }
    }
    offset += sprintf(expected + offset, "null");
    for (i = retained - 1; i >= 0; i--) {
        expected[offset++] = mixed && i % 2 == 0 ? '}' : ']';
    }
    expected[offset] = '\0';
    pack_coro_object = chain;
    pack_coro_json = NULL;
    pack_coro_caller = co_active();
    callee = co_create(24576, pack_small_stack_entry, &stack_size);
    TEST_ASSERT(callee != NULL);
#ifdef FLB_HAVE_VALGRIND
    stack_id = VALGRIND_STACK_REGISTER(callee, ((char *) callee) + stack_size);
#endif
    co_switch(callee);
#ifdef FLB_HAVE_VALGRIND
    VALGRIND_STACK_DEREGISTER(stack_id);
#endif
    co_delete(callee);
    TEST_CHECK(pack_coro_json != NULL);
    if (pack_coro_json != NULL) {
        TEST_CHECK(strcmp(pack_coro_json, expected) == 0);
        flb_free(pack_coro_json);
    }
    flb_free(chain);
    flb_free(pairs);
    flb_free(expected);
}

void test_json_pack_small_stack(void)
{
    check_json_pack_small_stack(200, FLB_FALSE);
    check_json_pack_small_stack(200, FLB_TRUE);
    check_json_pack_small_stack(2000, FLB_TRUE);
}

void test_json_pack_scalar_keys(void)
{
    const char packed[] = "\x86\x01\xc0\xd0\xd6\xc3\xc3\x92\x01\xc2\xc2\x80"
                          "\xc0\xa1n\xcb\x3f\xf8\x00\x00\x00\x00\x00\x00"
                          "\x81\xa1k\xc2";
    const char *expected = "{\"1\":null,\"-42\":true,\"true\":[1,false],\"false\":{},"
                           "\"null\":\"n\",\"1.5\":{\"k\":false}}";
    msgpack_unpacked unpacked;
    size_t offset = 0;
    size_t capacity;
    size_t expected_size;
    int escape_unicode;
    int ret;
    char buffer[256];
    char *json;
    flb_sds_t sds;

    msgpack_unpacked_init(&unpacked);
    ret = msgpack_unpack_next(&unpacked, packed, sizeof(packed) - 1, &offset);
    TEST_ASSERT(ret == MSGPACK_UNPACK_SUCCESS);
    expected_size = strlen(expected);

    for (escape_unicode = FLB_FALSE; escape_unicode <= FLB_TRUE; escape_unicode++) {
        for (capacity = 0; capacity <= expected_size + 1; capacity++) {
            memset(buffer, 'X', sizeof(buffer));
            ret = flb_msgpack_to_json(buffer + 1, capacity, &unpacked.data, escape_unicode);
            TEST_CHECK(buffer[0] == 'X');
            TEST_CHECK(buffer[capacity + 1] == 'X');
            if (capacity <= expected_size) {
                TEST_CHECK(ret < 0);
            }
            else {
                TEST_CHECK(ret == expected_size);
                TEST_CHECK(strcmp(buffer + 1, expected) == 0);
            }
        }

        json = flb_msgpack_to_json_str(1, &unpacked.data, escape_unicode);
        TEST_CHECK(json != NULL);
        if (json != NULL) {
            TEST_CHECK(strcmp(json, expected) == 0);
            flb_free(json);
        }
        sds = flb_msgpack_raw_to_json_sds(packed, sizeof(packed) - 1, escape_unicode);
        TEST_CHECK(sds != NULL);
        if (sds != NULL) {
            TEST_CHECK(strcmp(sds, expected) == 0);
            flb_sds_destroy(sds);
        }
    }
    msgpack_unpacked_destroy(&unpacked);
}

void test_json_pack_terminal_error(void)
{
    msgpack_object object;
    msgpack_object_kv pairs[2];
    char *json;
    char buffer[16];
    const char invalid_key[] = {0x81, 0x90, 0xc0};
    const char invalid_map_key[] = {0x81, 0x80, 0xc0};

    memset(&object, 0, sizeof(object));
    object.type = MSGPACK_OBJECT_STR;
    object.via.str.size = 1;
    object.via.str.ptr = NULL;
    TEST_CHECK(flb_msgpack_to_json(buffer, sizeof(buffer), &object, FLB_FALSE) == -1);
    json = flb_msgpack_to_json_str(1, &object, FLB_FALSE);
    TEST_CHECK(json == NULL);
    flb_free(json);

    /* A later invalid key must not be dereferenced during duplicate lookup. */
    memset(pairs, 0, sizeof(pairs));
    pairs[0].key.type = MSGPACK_OBJECT_STR;
    pairs[0].key.via.str.ptr = "k";
    pairs[0].key.via.str.size = 1;
    pairs[0].val.type = MSGPACK_OBJECT_NIL;
    pairs[1] = pairs[0];
    pairs[1].key.via.str.ptr = NULL;
    object.type = MSGPACK_OBJECT_MAP;
    object.via.map.ptr = pairs;
    object.via.map.size = 2;
    json = flb_msgpack_to_json_str(1, &object, FLB_FALSE);
    TEST_CHECK(json == NULL);
    flb_free(json);

    /* Both allocating wrappers must stop on terminal conversion errors. */
    json = flb_msgpack_raw_to_json_sds(invalid_key, sizeof(invalid_key), FLB_FALSE);
    TEST_CHECK(json == NULL);
    flb_sds_destroy(json);

    json = flb_msgpack_raw_to_json_sds(invalid_map_key, sizeof(invalid_map_key), FLB_FALSE);
    TEST_CHECK(json == NULL);
    flb_sds_destroy(json);
}

void test_json_pack_iterative_buffer_retry(void)
{
    const char *input = "{\"dup\":0,\"a\":[{},[],{\"b\":[true,null,\"x\\ny\"]}],"
                        "\"dup\":2,\"last\":{\"empty\":[]}}";
    const char *expected = "{\"a\":[{},[],{\"b\":[true,null,\"x\\ny\"]}],"
                           "\"dup\":2,\"last\":{\"empty\":[]}}";
    char *packed;
    char *json;
    char buffer[256];
    size_t packed_size;
    size_t offset = 0;
    size_t capacity;
    int root_type;
    int ret;
    msgpack_unpacked result;

    ret = flb_pack_json(input, strlen(input), &packed, &packed_size, &root_type, NULL);
    TEST_ASSERT(ret == 0);
    msgpack_unpacked_init(&result);
    ret = msgpack_unpack_next(&result, packed, packed_size, &offset);
    TEST_ASSERT(ret == MSGPACK_UNPACK_SUCCESS);

    /* Exercise early exits at every bracket, key, separator and scalar. */
    for (capacity = 0; capacity < strlen(expected) + 3; capacity++) {
        memset(buffer, 'X', sizeof(buffer));
        ret = flb_msgpack_to_json(buffer, capacity, &result.data, FLB_FALSE);
        TEST_CHECK(buffer[capacity] == 'X');
        if (capacity == 0) {
            TEST_CHECK(ret == -1);
        }
        else if (ret > 0) {
            TEST_CHECK(strcmp(buffer, expected) == 0);
        }
        else {
            /* insufficient space must be reported as a negative value */
            TEST_CHECK(ret < 0);
        }
    }
    json = flb_msgpack_to_json_str(1, &result.data, FLB_FALSE);
    TEST_ASSERT(json != NULL);
    TEST_CHECK(strcmp(json, expected) == 0);
    flb_free(json);
    msgpack_unpacked_destroy(&result);
    flb_free(packed);
}

static void test_json_token_allocation_limit(void)
{
    struct flb_pack_state state;
    char json[258];
    char *out = NULL;
    int size = 0;
    int ret;

    memset(json, '[', sizeof(json));
    TEST_ASSERT(flb_pack_state_init(&state) == 0);
    ret = flb_pack_json_state_limit(json, sizeof(json), &out, &size, &state, 257, 1);
    TEST_CHECK(ret == FLB_ERR_PARSE_LIMIT);
    TEST_CHECK(state.tokens_size == 257);
    TEST_CHECK(out == NULL);
    flb_pack_state_reset(&state);
}

/* Pack 'json' with the given limits and return the packer result */
static int pack_json_with_limits(char *json, int max_tokens, int max_records,
                                 int state_tokens_max)
{
    int ret;
    int size = 0;
    char *out = NULL;
    struct flb_pack_state state;

    ret = flb_pack_state_init(&state);
    if (!TEST_CHECK(ret == 0)) {
        return -1;
    }
    if (state_tokens_max > 0) {
        state.tokens_max = state_tokens_max;
    }

    ret = flb_pack_json_state_limit(json, strlen(json), &out, &size, &state,
                                    max_tokens, max_records);
    if (ret == 0) {
        TEST_CHECK(out != NULL && size > 0);
        flb_free(out);
    }
    else {
        TEST_CHECK(out == NULL);
    }
    flb_pack_state_reset(&state);

    return ret;
}

/* Top-level values and the elements of a top-level array count as records */
static void test_json_record_limit(void)
{
    char *objects = "{\"a\": 1}{\"a\": 2}{\"a\": 3}";
    char *array = "[{\"a\": 1},{\"a\": 2},{\"a\": 3}]";
    char *mixed = "{\"a\": 1}[{\"a\": 2},{\"a\": 3}]";

    TEST_CHECK(pack_json_with_limits(objects, 1024, 3, 0) == 0);
    TEST_CHECK(pack_json_with_limits(objects, 1024, 2, 0) == FLB_ERR_PARSE_LIMIT);
    TEST_CHECK(pack_json_with_limits(array, 1024, 3, 0) == 0);
    TEST_CHECK(pack_json_with_limits(array, 1024, 2, 0) == FLB_ERR_PARSE_LIMIT);
    TEST_CHECK(pack_json_with_limits(mixed, 1024, 3, 0) == 0);
    TEST_CHECK(pack_json_with_limits(mixed, 1024, 2, 0) == FLB_ERR_PARSE_LIMIT);

    /* zero disables the record limit, negative values are not accepted */
    TEST_CHECK(pack_json_with_limits(objects, 1024, 0, 0) == 0);
    TEST_CHECK(pack_json_with_limits(objects, 1024, -1, 0) == -1);
    TEST_CHECK(pack_json_with_limits(objects, 0, 3, 0) == -1);
}

/* The limit of the caller and the limit of the state are both enforced */
static void test_json_token_limit_precedence(void)
{
    /* three objects with one key each: nine tokens */
    char *json = "{\"a\": 1}{\"a\": 2}{\"a\": 3}";

    TEST_CHECK(pack_json_with_limits(json, 9, 0, 0) == 0);
    TEST_CHECK(pack_json_with_limits(json, 8, 0, 0) == FLB_ERR_PARSE_LIMIT);

    /* a caller limit above the limit of the state is still a caller limit */
    TEST_CHECK(pack_json_with_limits(json, 1024, 0, 9) == 0);
    TEST_CHECK(pack_json_with_limits(json, 1024, 0, 8) == FLB_ERR_PARSE_LIMIT);

    /* without a caller limit the state limit keeps its own error code */
    TEST_CHECK(pack_json_with_limits(json, INT_MAX, 0, 8) == FLB_ERR_JSON_INVAL);
}

TEST_LIST = {
    { "json_token_allocation_limit", test_json_token_allocation_limit },
    { "json_record_limit", test_json_record_limit },
    { "json_token_limit_precedence", test_json_token_limit_precedence },
    { "json_pack_buffer_capacity", test_json_pack_buffer_capacity },
#ifdef FLB_HAVE_YYJSON
    { "json_pack_depth_limit", test_json_pack_depth_limit },
#endif

    { "json_pack_small_stack", test_json_pack_small_stack },
    { "json_pack_scalar_keys", test_json_pack_scalar_keys },
    { "json_pack_terminal_error", test_json_pack_terminal_error },
    { "json_pack_iterative_buffer_retry", test_json_pack_iterative_buffer_retry },
    /* JSON maps iteration */
    { "json_pack"          , test_json_pack },
    { "json_pack_ext_default_backend", test_json_pack_ext_default_backend },
    { "json_pack_ext_jsmn_backend", test_json_pack_ext_jsmn_backend },
    { "json_pack_recs_ext_default_backend", test_json_pack_recs_ext_default_backend },
    { "json_pack_recs_ext_jsmn_backend", test_json_pack_recs_ext_jsmn_backend },
    { "json_pack_recs_default_api", test_json_pack_recs_default_api },
    { "json_pack_iter"     , test_json_pack_iter},
    { "json_pack_mult"     , test_json_pack_mult},
    { "json_pack_mult_iter", test_json_pack_mult_iter},
    { "json_macros"        , test_msgpack_to_json_macros},
    { "json_dup_keys"      , test_json_dup_keys},
    { "json_pack_bug342"   , test_json_pack_bug342},
    { "json_pack_bug1278"  , test_json_pack_bug1278},
    { "json_pack_nan"      , test_json_pack_nan},
    { "json_pack_truncation", test_json_pack_truncation},
    { "json_pack_float"    , test_json_pack_float},
    { "pack_double_to_str" , test_pack_double_to_str},
    { "pack_double_to_text", test_pack_double_to_text},
    { "json_pack_float_non_finite", test_json_pack_float_non_finite},
    { "json_pack_bug5336"  , test_json_pack_bug5336},
    { "json_pack_empty_array", test_json_pack_empty_array},
    { "json_pack_deep_map_boundary", test_json_pack_deep_map_boundary},
    { "json_pack_deep_map_below_boundary", test_json_pack_deep_map_below_boundary},
    { "json_date_iso8601" , test_json_date_iso8601},
    { "json_date_double" , test_json_date_double},
    { "json_date_java_sql" , test_json_date_java_sql},
    { "json_date_epoch" , test_json_date_epoch},
    { "json_date_epoch_ms" , test_json_date_epoch_ms},
    { "json_omit_empty_objects", test_json_omit_empty_objects},
    { "json_omit_empty_internal_objects",
      test_json_omit_empty_internal_objects},
    { "json_omit_empty_objects_deep_nesting",
      test_json_omit_empty_objects_deep_nesting},
    { "json_invalid",        test_json_invalid},
    { "json_pack_large_uint64", test_json_pack_large_uint64},

    /* Mixed bytes, check JSON encoding */
    { "utf8_to_json", test_utf8_to_json},
    { "json_pack_surrogate_pairs", test_json_pack_surrogate_pairs},
    { "json_pack_surrogate_pairs_with_replacement", test_json_pack_surrogate_pairs_with_replacement},
    { "json_pack_token_count_overflow", test_json_pack_token_count_overflow},
    { "json_tokenise_growth", test_json_tokenise_growth},
    { "json_tokenise_limit", test_json_tokenise_limit},
    { 0 }
};
