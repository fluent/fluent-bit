/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_simd.h>
#include <fluent-bit/flb_utils.h>
#include <stdarg.h>
#include "flb_tests_internal.h"
#include "fluent-bit/flb_macros.h"


struct url_check {
    int ret;
    char *url;     /* full URL          */
    char *prot;    /* expected protocol */
    char *host;    /* expected host     */
    char *port;    /* expected port     */
    char *uri;     /* expected uri      */
};

struct write_str_case {
    char *input;
    int input_len;
    char *output;
    int ret;
};

struct url_check url_checks[] = {
    {0, "https://fluentbit.io/something",
     "https", "fluentbit.io", "443", "/something"},
    {0, "http://fluentbit.io/something",
     "http", "fluentbit.io", "80", "/something"},
    {0, "https://fluentbit.io", "https", "fluentbit.io", "443", "/"},
    {0, "https://fluentbit.io:1234/something",
    "https", "fluentbit.io", "1234", "/something"},
    {0, "https://fluentbit.io:1234", "https", "fluentbit.io", "1234", "/"},
    {0, "https://fluentbit.io:1234/", "https", "fluentbit.io", "1234", "/"},
    {0, "https://fluentbit.io:1234/v", "https", "fluentbit.io", "1234", "/v"},
    {-1, "://", NULL, NULL, NULL, NULL},
    // IPv6 tests
    {0, "https://[::1]/something", "https", "::1", "443", "/something"},
    {0, "http://[::1]/something", "http", "::1", "80", "/something"},
    {0, "https://[::1]", "https", "::1", "443", "/"},
    {0, "https://[::1]:1234/something", "https", "::1", "1234", "/something"},
    {0, "http://[::1]:1234", "http", "::1", "1234", "/"},
    {0, "http://[::1]:1234/", "http", "::1", "1234", "/"},
    {0, "http://[::1]:1234/v", "http", "::1", "1234", "/v"},
    {0, "https://[2001:db8::1]", "https", "2001:db8::1", "443", "/"},
    {0, "https://[2001:db8::1]:1234/something", "https", "2001:db8::1", "1234", "/something"},
    {0, "http://[2001:0db8:0000:0000:0000:0000:0000:0001]:1234/something", "http", "2001:0db8:0000:0000:0000:0000:0000:0001", "1234", "/something"},
    {0, "https://[::192.9.5.5]:1234/v", "https", "::192.9.5.5", "1234", "/v"},
    {0, "https://[::1]/path?query=[value]", "https", "::1", "443", "/path?query=[value]"},
    /* Query string with brackets (no path) */
    {0, "https://example.com?query=[1]", "https", "example.com", "443", "/?query=[1]"},
    {0, "http://example.com?query=[value]&other=[2]", "http", "example.com", "80", "/?query=[value]&other=[2]"},
    {0, "https://[::1]?query=[value]", "https", "::1", "443", "/?query=[value]"},
    {0, "https://[2001:db8::1]:8080?query=[1]", "https", "2001:db8::1", "8080", "/?query=[1]"},
    /* Fragment with brackets */
    {0, "https://example.com#fragment=[1]", "https", "example.com", "443", "/#fragment=[1]"},
    {0, "https://[::1]#fragment=[value]", "https", "::1", "443", "/#fragment=[value]"},
    /* Query and fragment with brackets */
    {0, "https://example.com?query=[1]#fragment=[2]", "https", "example.com", "443", "/?query=[1]#fragment=[2]"},
    /* Port with query/fragment (non-IPv6) */
    {0, "https://example.com:8080?query=[1]", "https", "example.com", "8080", "/?query=[1]"},
    {0, "http://example.com:9000#fragment=[1]", "http", "example.com", "9000", "/#fragment=[1]"},
    /* Empty query/fragment */
    {0, "https://example.com?", "https", "example.com", "443", "/?"},
    {0, "https://example.com#", "https", "example.com", "443", "/#"},
    {0, "https://[::1]?", "https", "::1", "443", "/?"},
    /* IPv6 edge cases - malformed brackets */
    {-1, "http://[::1:8080/path", NULL, NULL, NULL, NULL},  /* missing closing bracket */
    {-1, "http://::1]:8080/path", NULL, NULL, NULL, NULL},  /* missing opening bracket in host */
    {-1, "http://[]:8080/path", NULL, NULL, NULL, NULL},    /* empty brackets */
    {-1, "http://host]name.com/path", NULL, NULL, NULL, NULL},  /* closing bracket in hostname without opening */
    {-1, "http://host]name.com?query=1", NULL, NULL, NULL, NULL},  /* closing bracket in hostname without opening (query) */
    /* Colons in query/fragment should not be treated as port separators */
    {0, "https://example.com?q=a:b", "https", "example.com", "443", "/?q=a:b"},
    {0, "https://example.com/path?time=12:30:45", "https", "example.com", "443", "/path?time=12:30:45"},
    {0, "http://example.com#section:subsection", "http", "example.com", "80", "/#section:subsection"},
    {0, "https://example.com?q=a:b#frag:ment", "https", "example.com", "443", "/?q=a:b#frag:ment"},
    {0, "https://[::1]?time=12:30", "https", "::1", "443", "/?time=12:30"},
    {0, "http://example.com:8080?q=a:b:c", "http", "example.com", "8080", "/?q=a:b:c"}
};

void test_url_split_sds()
{
    int i;
    int ret;
    int size;
    flb_sds_t protocol;
    flb_sds_t host;
    flb_sds_t port;
    flb_sds_t uri;
    struct url_check *u;

    size = sizeof(url_checks) / sizeof(struct url_check);
    for (i = 0; i < size; i ++) {
        u = &url_checks[i];

        protocol = NULL;
        host = NULL;
        port = NULL;
        uri = NULL;

        ret = flb_utils_url_split_sds(u->url, &protocol, &host, &port, &uri);
        TEST_CHECK(ret == u->ret);
        if (ret == -1) {
            continue;
        }

        /* protocol */
        if (u->prot) {
            TEST_CHECK(protocol != NULL);

            ret = strcmp(u->prot, protocol);
            TEST_CHECK(ret == 0);
        }
        else {
            TEST_CHECK(protocol == NULL);
        }

        /* host */
        if (u->host) {
            TEST_CHECK(host != NULL);
            ret = strcmp(u->host, host);
            TEST_CHECK(ret == 0);
        }
        else {
            TEST_CHECK(host == NULL);
        }

        /* port */
        if (u->port) {
            TEST_CHECK(port != NULL);
            ret = strcmp(u->port, port);
            TEST_CHECK(ret == 0);
        }
        else {
            TEST_CHECK(port == NULL);
        }

        /* uri */
        if (u->uri) {
            TEST_CHECK(uri != NULL);
            ret = strcmp(u->uri, uri);
            TEST_CHECK(ret == 0);
        }
        else {
            TEST_CHECK(uri == NULL);
        }

        if (protocol) {
            flb_sds_destroy(protocol);
        }
        if (host) {
            flb_sds_destroy(host);
        }
        if (port) {
            flb_sds_destroy(port);
        }
        if (uri) {
            flb_sds_destroy(uri);
        }
    }
}

void test_url_split()
{
    int i;
    int ret;
    int size;
    char *protocol;
    char *host;
    char *port;
    char *uri;
    struct url_check *u;

    size = sizeof(url_checks) / sizeof(struct url_check);
    for (i = 0; i < size; i ++) {
        u = &url_checks[i];

        protocol = NULL;
        host = NULL;
        port = NULL;
        uri = NULL;

        ret = flb_utils_url_split(u->url, &protocol, &host, &port, &uri);
        TEST_CHECK(ret == u->ret);
        if (ret == -1) {
            continue;
        }

        /* protocol */
        if (u->prot) {
            TEST_CHECK(protocol != NULL);

            ret = strcmp(u->prot, protocol);
            TEST_CHECK(ret == 0);
        }
        else {
            TEST_CHECK(protocol == NULL);
        }

        /* host */
        if (u->host) {
            TEST_CHECK(host != NULL);
            ret = strcmp(u->host, host);
            TEST_CHECK(ret == 0);
        }
        else {
            TEST_CHECK(host == NULL);
        }

        /* port */
        if (u->port) {
            TEST_CHECK(port != NULL);
            ret = strcmp(u->port, port);
            TEST_CHECK(ret == 0);
        }
        else {
            TEST_CHECK(port == NULL);
        }

        /* uri */
        if (u->uri) {
            TEST_CHECK(uri != NULL);
            ret = strcmp(u->uri, uri);
            TEST_CHECK(ret == 0);
        }
        else {
            TEST_CHECK(uri == NULL);
        }

        if (protocol) {
            flb_free(protocol);
        }
        if (host) {
            flb_free(host);
        }
        if (port) {
            flb_free(port);
        }
        if (uri) {
            flb_free(uri);
        }
    }
}

/* test case loop for flb_utils_write_str */
static void write_str_test_cases_w_buf_size(struct write_str_case *cases, int buf_size,
                                            int escape_unicode);
static void write_str_test_cases(struct write_str_case *cases) {
    write_str_test_cases_w_buf_size(cases, 100, FLB_TRUE);
}

static void write_raw_str_test_cases(struct write_str_case *cases) {
    write_str_test_cases_w_buf_size(cases, 100, FLB_FALSE);
}

/* test case loop for flb_utils_write_str */
static void write_str_test_cases_w_buf_size(struct write_str_case *cases, int buf_size,
                                            int escape_unicode)
{
    char *buf = flb_calloc(buf_size + 1, sizeof(char));
    int size = buf_size + 1;
    int off;
    int ret;

    struct write_str_case *tcase = cases;
    while (!(tcase->input == 0 && tcase->output == 0)) {
        memset(buf, 0, size);
        off = 0;
        ret = flb_utils_write_str(buf, &off, buf_size, tcase->input, tcase->input_len,
                                  escape_unicode);

        if(!TEST_CHECK(ret == tcase->ret)) {
            TEST_MSG("Input string: %s", tcase->input);
            TEST_MSG("| Expected return value: %s", (tcase->ret == FLB_TRUE) ? "FLB_TRUE"
            : "FLB_FALSE");
            TEST_MSG("| Produced return value: %s", (ret == FLB_TRUE) ? "FLB_TRUE"
            : "FLB_FALSE");
        }
        if(!TEST_CHECK(memcmp(buf, tcase->output, off) == 0)) {
            TEST_MSG("Input string: %s", tcase->input);
            TEST_MSG("| Expected output: %s", tcase->output);
            TEST_MSG("| Produced output: %s", buf);
        }
        if (!TEST_CHECK(strlen(buf) == strlen(tcase->output))) {
            TEST_MSG("Input string: %s", tcase->input);
            TEST_MSG("| Expected length: %zu", strlen(tcase->output));
            TEST_MSG("| Produced length: %zu", strlen(buf));
            TEST_MSG("| Expected output: %s", tcase->output);
            TEST_MSG("| Produced output: %s", buf);
        }
        if (!TEST_CHECK(buf[size-1] == 0)) {
            TEST_MSG("Out buffer overwrite detected '%c'", buf[size-1]);
        }

        ++tcase;
    }

    flb_free(buf);
}

void test_write_str()
{
    int off;
    int ret;
    char buf[10] = {0};
    int size = sizeof(buf);

    /* escaped Unicode representation of あ */
    char jp_expected_output[] = "\\u3042";

    off = 0;
    ret = flb_utils_write_str(buf, &off, size, "a", 1, FLB_TRUE);
    TEST_CHECK(ret == FLB_TRUE);
    TEST_CHECK(memcmp(buf, "a", off) == 0);

    off = 0;
    ret = flb_utils_write_str(buf, &off, size, "\n", 1, FLB_TRUE);
    TEST_CHECK(ret == FLB_TRUE);
    TEST_CHECK(memcmp(buf, "\\n", off) == 0);

    off = 0;
    ret = flb_utils_write_str(buf, &off, size, "\xe3\x81\x82", 3, FLB_TRUE);
    TEST_CHECK(ret == FLB_TRUE);
    TEST_CHECK(memcmp(buf, jp_expected_output, off) == 0);

    /*
     * Truncated sequence: only the leading byte is inside the requested
     * length, so it cannot be decoded. It must still survive as a private
     * block fragment (U+E0E3) instead of disappearing without a trace.
     */
    off = 0;
    memset(buf, 0, size);
    ret = flb_utils_write_str(buf, &off, size, "\xe3\x81\x82\xe3", 1, FLB_TRUE);
    TEST_CHECK(ret == FLB_TRUE);
    TEST_CHECK(off == 3);
    TEST_CHECK(memcmp(buf, "\xee\x83\xa3", off) == 0);

    /* Error: buffer too small */
    off = 0;
    ret = flb_utils_write_str(buf, &off, size, "aaaaaaaaaaa", 11, FLB_TRUE);
    TEST_CHECK(ret == FLB_FALSE);
}

static void check_write_str_simd_boundary(size_t input_len)
{
    int off;
    int ret;
    size_t output_size;
    char *input;
    char *output;

    output_size = input_len + FLB_SIMD_VEC8_INST_LEN + 8;

    input = flb_malloc(input_len + FLB_SIMD_VEC8_INST_LEN);
    output = flb_calloc(output_size, sizeof(char));
    if (!TEST_CHECK(input != NULL && output != NULL)) {
        flb_free(input);
        flb_free(output);
        return;
    }

    /*
     * A multibyte character moves the input cursor off its original SIMD
     * alignment. Poison the bytes beyond the declared string length to catch
     * a subsequent vector copy that crosses that boundary.
     */
    memset(input, 'x', input_len + FLB_SIMD_VEC8_INST_LEN);
    input[0] = '\xc2';
    input[1] = '\xae';

    off = 0;
    ret = flb_utils_write_str(output, &off, output_size, input, input_len, FLB_TRUE);
    TEST_CHECK(ret == FLB_TRUE);
    TEST_CHECK_(off == input_len + 4, "expected %zu escaped bytes, got %d",
                input_len + 4, off);
    TEST_CHECK(memcmp(output, "\\u00ae", 6) == 0);
    TEST_CHECK(memcmp(output + 6, input + 2, input_len - 2) == 0);

    memset(output, 0, output_size);
    off = 0;
    ret = flb_utils_write_str(output, &off, output_size, input, input_len, FLB_FALSE);
    TEST_CHECK(ret == FLB_TRUE);
    TEST_CHECK_(off == input_len, "expected %zu raw bytes, got %d", input_len, off);
    TEST_CHECK(memcmp(output, input, input_len) == 0);

    flb_free(input);
    flb_free(output);
}

void test_write_str_simd_boundary()
{
    size_t i;
    size_t input_lengths[] = {
        FLB_SIMD_VEC8_INST_LEN * 2,
        /* Historical x86_64 and arm64 macOS coroutine stack sizes. */
        24 * 1024,
        36 * 1024
    };

    for (i = 0; i < sizeof(input_lengths) / sizeof(input_lengths[0]); i++) {
        check_write_str_simd_boundary(input_lengths[i]);
    }
}

void test_write_str_invalid_trailing_bytes()
{
    struct write_str_case cases[] = {
        /* Invalid unicode (one bad trailing bytes) */
        {
            "\xe3\x81\x01""abc", 6,  /* note that 0x01 is an invalid byte */
            "\xee\x83\xa3" /* e3 fragment */ /* replace invalid unicode */
            "\xee\x82\x81" /* 81 fragment */
            "\\u0001abc",
            FLB_TRUE
        },
        /*
         * Invalid unicode (two bad trailing bytes)
         */
        {
            "\xe3\x01\x01""abc", 6,
            "\xee\x83\xa3" /* e3 fragment */
            "\\u0001\\u0001abc",
            FLB_TRUE
        },
        { 0 }
    };

    write_str_test_cases(cases);
}

void test_write_str_invalid_leading_byte()
{

    struct write_str_case cases[] = {
        /*
         * Escaped leading hex (two hex, one valid unicode)
         */
        {
            "\x00\x01\xe3\x81\x82""abc", 8,  /* note that 0x01 is an invalid byte */
            "\\u0000\\u0001\\u3042""abc",  /* escape hex */
            FLB_TRUE
        },
        /*
         * Invalid unicode fragment (two byte fragment)
         * note that 0xf3 is a leading byte with 3 trailing bytes. note that 0xe3 is also a
         * leading byte with 2 trailing bytes. This should not be consumed by 0xf3 invalid
         * unicode character
         */
        {
            "\xf3\x81\x81\xe3\x81\x82""abc", 9,  /* note that 0xf3 0x81 0x81 is an invalid fragment */
            "\xee\x83\xb3" /* f3 fragment */ /* replace invalid unicode */
            "\xee\x82\x81" /* 81 fragment */
            "\xee\x82\x81" /* 81 fragment */
            "\\u3042""abc", /* valid unicode */
            FLB_TRUE
        },
        /*
         * Invalid unicode (one bad leading byte + one bad trailing byte)
         * note that 0xf3 is a leading byte with 3 trailing bytes. 0x01 is an invalid byte
         */
        {
            "\xf3\x81\x01\xe3\x81\x82""abc", 9,  /* note that 0x01 is an invalid byte */
            "\xee\x83\xb3" /* f3 fragment */ /* replace invalid unicode */
            "\xee\x82\x81" /* 81 fragment */
            "\\u0001""\\u3042""abc",
            FLB_TRUE
        },
        { 0 }
    };

    write_str_test_cases(cases);
}

void test_write_str_special_bytes()
{
    struct write_str_case cases[] = {
        /*
         * Escaped leading hex (two hex, one valid unicode)
         */
        {
            "你好世界", 12,
            "\\u4f60\\u597d\\u4e16\\u754c",
            FLB_TRUE
        },
        /*
         * Escaped leading hex (two hex, one valid unicode)
         */
        {
            "你好我来自一个汉字文化影响的地方", 48,
            "\\u4f60\\u597d\\u6211\\u6765\\u81ea\\u4e00\\u4e2a\\u6c49\\u5b57\\u6587\\u5316\\u5f71\\u54cd\\u7684\\u5730\\u65b9",
            FLB_TRUE
        },
        {
            "\xC3\xA1\x0A", 3,  /* UTF-8 encoding of á and newline */
            "\\u00e1\\n",       /* Expected escaped output */
            FLB_TRUE
        },
        { 0 }
    };

    write_str_test_cases(cases);
}

void test_write_raw_str_special_bytes()
{
    struct write_str_case cases[] = {
        /*
         * Input: "你好世界" (12 bytes)
         * Output: "你好世界" (raw)
         */
        {
            "\xE4\xBD\xA0\xE5\xA5\xBD\xE4\xB8\x96\xE7\x95\x8C", 12,
            "\xE4\xBD\xA0\xE5\xA5\xBD\xE4\xB8\x96\xE7\x95\x8C",
            FLB_TRUE
        },
        /*
         * Input: "你好我来自一个汉字文化影响的地方" (48 bytes)
         * Output: "你好我来自一个汉字文化影响的地方" (raw)
         */
        {
            "\xE4\xBD\xA0\xE5\xA5\xBD\xE6\x88\x91\xE6\x9D\xA5\xE8\x87\xAA" \
            "\xE4\xB8\x80\xE4\xB8\xAA\xE6\xB1\x89\xE5\xAD\x97\xE6\x96\x87" \
            "\xE5\x8C\x96\xE5\xBD\xB1\xE5\x93\x8D\xE7\x9A\x84\xE5\x9C\xB0" \
            "\xE6\x96\xB9",
            48,
            "\xE4\xBD\xA0\xE5\xA5\xBD\xE6\x88\x91\xE6\x9D\xA5\xE8\x87\xAA" \
            "\xE4\xB8\x80\xE4\xB8\xAA\xE6\xB1\x89\xE5\xAD\x97\xE6\x96\x87" \
            "\xE5\x8C\x96\xE5\xBD\xB1\xE5\x93\x8D\xE7\x9A\x84\xE5\x9C\xB0" \
            "\xE6\x96\xB9",
            FLB_TRUE
        },
        /* Test string with a quote */
        {
            "\"hello\"", 7,
            "\\\"hello\\\"",
            FLB_TRUE
        },
        { 0 }
    };

    write_raw_str_test_cases(cases);
}

void test_write_raw_str_invalid_sequences()
{
    struct write_str_case cases[] = {
        /*
         * Case 1: Stray continuation byte (0x80)
         */
        {
            "hello \x80 world", 13,
            "hello \xEF\xBF\xBD world",
            FLB_TRUE
        },

        /*
         * Case 2: Incomplete multi-byte sequence
         */
        {
            "a\xE6\x97""b", 4,
            "a""\xEF\xBF\xBD""\xEF\xBF\xBD""b",
            FLB_TRUE
        },

        /*
         * Case 3: Overlong encoding
         */
        {
            "a\xC0\xAF""b", 4,
            "a""\xEF\xBF\xBD""\xEF\xBF\xBD""b",
            FLB_TRUE
        },

        /*
         * Case 4: With an invalid starting byte
         */
        {
            "start-\xFF-end", 11,
            "start-\xEF\xBF\xBD-end",
            FLB_TRUE
        },

        /*
         * Case 5: Mix of valid and invalid sequences
         */
        {
            /* Input: "你好<stray_byte>世界" */
            "\xE4\xBD\xA0\xE5\xA5\xBD" "\x80" "\xE4\xB8\x96\xE7\x95\x8C", 13,
            /* Output: "你好<replacement_char>世界" */
            "\xE4\xBD\xA0\xE5\xA5\xBD" "\xEF\xBF\xBD" "\xE4\xB8\x96\xE7\x95\x8C",
            FLB_TRUE
        },

        /*
         * Case 6: Sequence with invalid continuation byte
         */
        {
            /* Input: "a" + 日(E6 97 A5) + ASCII "b" */
            "a\xE6\x97""b", 4,
            "a""\xEF\xBF\xBD""\xEF\xBF\xBD""b",
            FLB_TRUE
        },

        /* End of cases */
        { 0 }
    };

    write_raw_str_test_cases(cases);
}

void test_write_str_invalid_leading_byte_case_2()
{

    struct write_str_case cases[] = {
        /* Invalid leading bytes */
        {
            "\x81\x82""abc", 5,  /* note that 0x81 & 0x82 are invalid leading bytes */
            "\xee\x82\x81" /* 81 fragment */ /* replace invalid unicode */
            "\xee\x82\x82" /* 82 fragment */
            "abc",
            FLB_TRUE
        },
        /*
         * Invalid unicode (one bad leading byte + one bad trailing byte + one bad leading byte)
         * note that 0xf3 is a leading byte with 3 trailing bytes. 0x01 is an invalid byte
         * 0x81 & 0x82 are invalid leading bytes
         */
        {
            "\xf3\x81\x01\x81\x82""abc", 8,  /* note that 0x81 & 0x82 are invalid leading bytes */
            "\xee\x83\xb3" /* f3 fragment */ /* replace invalid unicode */
            "\xee\x82\x81" /* 81 fragment */
            "\\u0001"      /* 0x01 hex escape */
            "\xee\x82\x81" /* 81 fragment */
            "\xee\x82\x82" /* 82 fragment */
            "abc",
            FLB_TRUE
        },
        { 0 }
    };

    write_str_test_cases(cases);
}

void test_write_str_edge_cases()
{
    struct write_str_case cases[] = {
        /*
         * A leading byte that reaches the end of the value cannot be decoded.
         * It is preserved as its private block fragment (U+E0F3) rather than
         * discarded, so the consumer can tell corruption from absence.
         */
        {
            "\xf3", 1,
            "\xee\x83\xb3",
            FLB_TRUE
        },
        { 0 }
    };

    write_str_test_cases(cases);
}

/*
 * Overlong encodings decode to a codepoint that has a shorter legal form.
 * Strict consumers reject them, so they must not be normalized into the value
 * they encode: doing so lets the pipeline and the consumer disagree about the
 * same payload (and smuggles escaped NUL or '/' into JSON strings).
 */
void test_write_str_overlong_sequences()
{
    struct write_str_case cases[] = {
        /* 0xC0 0x80: overlong U+0000, must not become "\\u0000" */
        { "\xc0\x80", 2, "\xee\x83\x80\xee\x82\x80", FLB_TRUE },
        /* 0xC0 0xAF: overlong '/', must not become "/" */
        { "\xc0\xaf", 2, "\xee\x83\x80\xee\x82\xaf", FLB_TRUE },
        /* 0xE0 0x80 0xAD: overlong '-', must not become "-" */
        { "\xe0\x80\xad", 3, "\xee\x83\xa0\xee\x82\x80\xee\x82\xad", FLB_TRUE },
        /* 0xF0 0x80 0x80 0x80: overlong U+0000 with four bytes */
        { "\xf0\x80\x80\x80", 4,
          "\xee\x83\xb0\xee\x82\x80\xee\x82\x80\xee\x82\x80", FLB_TRUE },
        /* Overlong encodings above the two-byte minimum. */
        { "\xe0\x9f\xbf", 3, "\xee\x83\xa0\xee\x82\x9f\xee\x82\xbf", FLB_TRUE },
        { "\xf0\x8f\xbf\xbf", 4,
          "\xee\x83\xb0\xee\x82\x8f\xee\x82\xbf\xee\x82\xbf", FLB_TRUE },
        /* Surrounding content must be untouched */
        { "A\xc0\x80" "B", 4, "A\xee\x83\x80\xee\x82\x80" "B", FLB_TRUE },
        { 0 }
    };

    write_str_test_cases(cases);
}

/*
 * Bytes that cannot form a complete sequence at the end of a value are still
 * data. They map to private block fragments, and an invalid lead byte must
 * only consume itself so following valid bytes keep their representation.
 */
void test_write_str_truncated_sequences()
{
    struct write_str_case cases[] = {
        /* Truncated 2-byte sequence at the very end */
        { "x\xc3", 2, "x\xee\x83\x83", FLB_TRUE },
        /* Two bytes of a 3-byte sequence, value ends there */
        { "\xe2\x82", 2, "\xee\x83\xa2\xee\x82\x82", FLB_TRUE },
        {
            /* 0xFE and 0xFF are not lead bytes: each maps alone, so the
             * trailing 'b' stays a literal 'b' */
            "a\xfe\xff" "b", 4,
            "a\xee\x83\xbe\xee\x83\xbf" "b", FLB_TRUE
        },
        /* A short invalid prefix must not consume following ASCII. */
        { "\xe2" "A", 2, "\xee\x83\xa2" "A", FLB_TRUE },
        { "\xf0\x90" "B", 3, "\xee\x83\xb0\xee\x82\x90" "B", FLB_TRUE },
        /* Smallest legal codepoints for each sequence length. */
        { "\xc2\x80", 2, "\\u0080", FLB_TRUE },
        { "\xe0\xa0\x80", 3, "\\u0800", FLB_TRUE },
        { "\xf0\x90\x80\x80", 4, "\\ud800\\udc00", FLB_TRUE },
        /* Valid sequences are unaffected */
        { "caf\xc3\xa9", 5, "caf\\u00e9", FLB_TRUE },
        { "\xf0\x9f\x98\x80", 4, "\\ud83d\\ude00", FLB_TRUE },
        /* Valid sequence followed by ASCII keeps every byte */
        { "\xc3\xa9" "MARKER", 8, "\\u00e9" "MARKER", FLB_TRUE },
        { 0 }
    };

    write_str_test_cases(cases);
}

void test_write_str_buffer_overrun()
{
    struct write_str_case cases[] = {
        {
            "aa""\x81", 3,
            "aa"
            "\xee\x82\x81", /* just enough space for 81 fragment */
            FLB_TRUE
        },
        {
            "aaa""\x81", 4, /* out buffer size: 5, needed bytes: 2 + 3 + 3 = 8 */
            "aaa",
            /* "\xee\x82\x81", */ /* 81 fragment -- would overrun */
            FLB_FALSE
        },
        {
            "aaa"
            "\xe3\x81\x82", 6, /* required is already grater than buffer */
            "",
            FLB_FALSE
        },
        {
            "a"
            "\xe3\x81\x82", 4, /* valid unicode */
            "a", /* just enough space for valid ascii */
            FLB_FALSE /* no space for \u3042 */
        },
        {
            "\x81"
            "\xe3\x81\x82", 4, /* valid unicode */
            "\xee\x82\x81", /* 81 fragment */
            /* not enough space for valid unicode fragment "\xe3\x81\x82" */
            FLB_FALSE
        },
        { 0 }
    };
    write_str_test_cases_w_buf_size(cases, 5, FLB_TRUE);
}

struct proxy_url_check {
    int ret;
    char *url;        /* full URL          */
    char *prot;       /* expected protocol */
    char *host;       /* expected host     */
    char *port;       /* expected port     */
    char *username;   /* expected username */
    char *password;   /* expected password */
};

struct proxy_url_check proxy_url_checks[] = {
    {0, "http://foo:bar@proxy.com:8080",
     "http", "proxy.com", "8080", "foo", "bar"},
    {0, "http://proxy.com",
     "http", "proxy.com", "80", NULL, NULL},
    {0, "http://proxy.com:8080",
     "http", "proxy.com", "8080", NULL, NULL},
    {0, "proxy.com:8080",
     "http", "proxy.com", "8080", NULL, NULL},
    {0, "foo:bar@proxy.com:8080",
     "http", "proxy.com", "8080", "foo", "bar"},
    {0, "proxy.com",
     "http", "proxy.com", "80", NULL, NULL},
    /* issue #5530. Password contains @ */
    {0, "http://example_user:example_pass_w_@_char@proxy.com:8080",
     "http", "proxy.com", "8080", "example_user", "example_pass_w_@_char"},
    /* HTTPS proxy cases: accepted only when TLS support is compiled in */
#ifdef FLB_HAVE_TLS
    /* HTTPS proxy with explicit port */
    {0, "https://proxy.com:8080",
     "https", "proxy.com", "8080", NULL, NULL},
    /* HTTPS proxy, default port 443 */
    {0, "https://proxy.com",
     "https", "proxy.com", "443", NULL, NULL},
    /* HTTPS proxy with credentials */
    {0, "https://user:pass@proxy.com:443",
     "https", "proxy.com", "443", "user", "pass"},
#else
    /* Without TLS support, HTTPS proxy URLs must be rejected */
    {-1, "https://proxy.com:8080",       NULL, NULL, NULL, NULL, NULL},
    {-1, "https://proxy.com",            NULL, NULL, NULL, NULL, NULL},
    {-1, "https://user:pass@proxy.com:443", NULL, NULL, NULL, NULL, NULL},
#endif
    /* Unsupported schemes must be rejected */
    {-1, "ftp://proxy.com:21",  NULL, NULL, NULL, NULL, NULL},
    {-1, "socks5://proxy.com", NULL, NULL, NULL, NULL, NULL},

};

void test_proxy_url_split() {
    int i;
    int ret;
    int size;
    char *protocol;
    char *host;
    char *port;
    char *username;
    char *password;
    struct proxy_url_check *u;

    size = sizeof(proxy_url_checks) / sizeof(struct proxy_url_check);
    for (i = 0; i < size; i++) {
        u = &proxy_url_checks[i];

        protocol = NULL;
        host = NULL;
        port = NULL;
        username = NULL;
        password = NULL;

        ret = flb_utils_proxy_url_split(u->url, &protocol, &username, &password, &host, &port);
        TEST_CHECK(ret == u->ret);
        if (ret == -1) {
            continue;
        }

        /* Protocol */
        TEST_CHECK(protocol != NULL);
        ret = strcmp(u->prot, protocol);
        TEST_CHECK(ret == 0);
        TEST_MSG("Expected protocol: %s", u->prot);
        TEST_MSG("Produced protocol: %s", protocol);

        /* Host */
        TEST_CHECK(host != NULL);
        ret = strcmp(u->host, host);
        TEST_CHECK(ret == 0);
        TEST_MSG("Expected host: %s", u->host);
        TEST_MSG("Produced host: %s", host);

        /* Port */
        TEST_CHECK(port != NULL);
        ret = strcmp(u->port, port);
        TEST_CHECK(ret == 0);
        TEST_MSG("Expected port: %s", u->port);
        TEST_MSG("Produced port: %s", port);

        /* Username */
        if (u->username) {
            TEST_CHECK(username != NULL);
            ret = strcmp(u->username, username);
            TEST_CHECK(ret == 0);
            TEST_MSG("Expected username: %s", u->username);
            TEST_MSG("Produced username: %s", username);

        }
        else {
            TEST_CHECK(username == NULL);
        }

        /* Password */
        if (u->password) {
            TEST_CHECK(password != NULL);
            ret = strcmp(u->password, password);
            TEST_CHECK(ret == 0);
            TEST_MSG("Expected password: %s", u->password);
            TEST_MSG("Produced password: %s", password);
        }
        else {
            TEST_CHECK(password == NULL);
        }

        if (protocol) {
            flb_free(protocol);
        }
        if (host) {
            flb_free(host);
        }
        if (port) {
            flb_free(port);
        }
        if (username) {
            flb_free(username);
        }
        if (password) {
            flb_free(password);
        }
    }
}

static int compare_split_entry(const char* input, int separator, int max_split, int quoted, ...)
{
    va_list ap;
    int count = 1;
    char *expect;
    struct mk_list *split = NULL;
    struct mk_list *tmp_list = NULL;
    struct mk_list *head = NULL;
    struct flb_split_entry *entry = NULL;

    if (quoted) {
        split = flb_utils_split_quoted(input, separator, max_split);
    }
    else {
        split = flb_utils_split(input, separator, max_split);
    }

    if (!TEST_CHECK(split != NULL)) {
        TEST_MSG("flb_utils_split failed. input=%s", input);
        return -1;
    }
    if (!TEST_CHECK(mk_list_is_empty(split) != 0)) {
        TEST_MSG("list is empty. input=%s", input);
        return -1;
    }

    va_start(ap, quoted);
    mk_list_foreach_safe(head, tmp_list, split) {
        if (max_split > 0 && !TEST_CHECK(count <= max_split) ) {
            TEST_MSG("count error. got=%d expect=%d input=%s", count, max_split, input);
        }

        expect = va_arg(ap, char*);
        entry = mk_list_entry(head, struct flb_split_entry, _head);
        if (!TEST_CHECK(entry != NULL)) {
            TEST_MSG("entry is NULL. input=%s", input);
            goto comp_end;
        }
        /*
        printf("%d:%s\n", count, entry->value);
        */
        if (!TEST_CHECK(strcmp(expect, entry->value) == 0)) {
            TEST_MSG("mismatch. got=%s expect=%s. input=%s", entry->value, expect, input);
            goto comp_end;
        }
        count++;
    }
 comp_end:
    if (split != NULL) {
        flb_utils_split_free(split);
    }
    va_end(ap);
    return 0;
}

void test_flb_utils_split()
{
    compare_split_entry("aa,bb", ',', 2, FLB_FALSE, "aa","bb" );
    compare_split_entry("localhost:12345", ':', 2, FLB_FALSE, "localhost","12345" );
    compare_split_entry("https://fluentbit.io/announcements/", '/', -1, FLB_FALSE, "https:", "fluentbit.io","announcements" );

    /* /proc/net/dev example */
    compare_split_entry("enp0s3: 1955136    1768    0    0    0     0          0         0    89362     931    0    0    0     0       0          0",
                        ' ', 256, FLB_FALSE,
                        "enp0s3:", "1955136", "1768", "0", "0", "0", "0", "0", "0", "89362", "931", "0", "0", "0", "0", "0", "0", "0");

    /* filter_grep configuration */
    compare_split_entry("Regex test  *a*", ' ', 3, FLB_FALSE, "Regex", "test", "*a*");

    /* filter_modify configuration */
    compare_split_entry("Condition Key_Value_Does_Not_Equal cpustats  KNOWN", ' ', 4,
                        FLB_FALSE, "Condition", "Key_Value_Does_Not_Equal", "cpustats", "KNOWN");

    /* nginx_exporter_metrics example */
    compare_split_entry("Active connections: 1\nserver accepts handled requests\n 10 10 10\nReading: 0 Writing: 1 Waiting: 0", '\n', 4,
                        FLB_FALSE, "Active connections: 1", "server accepts handled requests", " 10 10 10","Reading: 0 Writing: 1 Waiting: 0");

    /* out_cloudwatch_logs example */
    compare_split_entry("dimension_1,dimension_2;dimension_3", ';', 256,
                        FLB_FALSE, "dimension_1,dimension_2", "dimension_3");
    /* separator is not contained */
    compare_split_entry("aa,bb", '/', 2, FLB_FALSE, "aa,bb");

    /* do not parse quotes when tokenizing */
    compare_split_entry("aa \"bb cc\" dd", ' ', 256, FLB_FALSE, "aa", "\"bb", "cc\"", "dd");
}

void test_flb_utils_split_quoted()
{
   /* Tokens quoted with "..." */
    compare_split_entry("aa \"double quote\" bb", ' ', 256, FLB_TRUE, "aa", "double quote", "bb");
    compare_split_entry("\"begin with double quote\" aa", ' ', 256, FLB_TRUE, "begin with double quote", "aa");
    compare_split_entry("aa \"end with double quote\"", ' ', 256, FLB_TRUE, "aa", "end with double quote");

    /* Tokens quoted with '...' */
    compare_split_entry("aa bb 'single quote' cc", ' ', 256, FLB_TRUE, "aa", "bb",  "single quote", "cc");
    compare_split_entry("'begin with single quote' aa", ' ', 256, FLB_TRUE, "begin with single quote", "aa");
    compare_split_entry("aa 'end with single quote'", ' ', 256, FLB_TRUE, "aa", "end with single quote");

    /* Tokens surrounded by more than one separator character */
    compare_split_entry("  aa   \" spaces bb \"  cc  '  spaces dd '  ff", ' ', 256, FLB_TRUE,
                        "aa", " spaces bb ", "cc", "  spaces dd ", "ff");

    /* Escapes within quoted token */
    compare_split_entry("aa \"escaped \\\" quote\" bb", ' ', 256, FLB_TRUE, "aa", "escaped \" quote", "bb");
    compare_split_entry("aa 'escaped \\' quote\' bb", ' ', 256, FLB_TRUE, "aa", "escaped \' quote", "bb");
    compare_split_entry("aa \"\\\"escaped balanced quotes\\\"\" bb", ' ', 256, FLB_TRUE,
                        "aa", "\"escaped balanced quotes\"", "bb");
    compare_split_entry("aa '\\'escaped balanced quotes\\'\' bb", ' ', 256, FLB_TRUE,
                        "aa", "'escaped balanced quotes'", "bb");
    compare_split_entry("aa 'escaped \\\\ escape\' bb", ' ', 256, FLB_TRUE, "aa", "escaped \\ escape", "bb");

    /* Escapes that are not processed */
    compare_split_entry("\\\"aa bb", ' ', 256, FLB_TRUE, "\\\"aa", "bb");
    compare_split_entry("\\'aa bb", ' ', 256, FLB_TRUE, "\\'aa", "bb");
    compare_split_entry("\\\\aa bb", ' ', 256, FLB_TRUE, "\\\\aa", "bb");
    compare_split_entry("aa\\ bb", ' ', 256, FLB_TRUE, "aa\\", "bb");

}

void test_flb_utils_split_quoted_errors()
{
    struct mk_list *split = NULL;

    split = flb_utils_split_quoted("aa \"unbalanced quotes should fail", ' ', 256);
    TEST_CHECK(split == NULL);
    split = flb_utils_split_quoted("aa 'unbalanced quotes should fail", ' ', 256);
    TEST_CHECK(split == NULL);
}

void test_flb_utils_read_machine_id()
{
    int i;
    int ret;
    FILE *fp;
    char *id;
    size_t size;
    char *path = "flb_test_machine_id";
    struct {
        char *content;
        char *id;
    } checks[] = {
        { "",               "" },
        { "\n",             "" },
        { " \n \n",         "" },
        { "0123abcd",       "0123abcd" },
        { "0123abcd\n",     "0123abcd" },
        { "0123abcd \n\n",  "0123abcd" },
        { NULL, NULL }
    };

    /* An access out of bounds is only reported with a sanitizer or Valgrind */
    for (i = 0; checks[i].content != NULL; i++) {
        TEST_CASE_("content #%i", i);

        fp = fopen(path, "wb");
        if (!TEST_CHECK(fp != NULL)) {
            return;
        }
        fputs(checks[i].content, fp);
        fclose(fp);

        id = NULL;
        size = 1234;
        ret = flb_utils_read_machine_id(path, &id, &size);
        if (TEST_CHECK(ret == 0 && id != NULL)) {
            TEST_CHECK(size == strlen(checks[i].id));
            TEST_CHECK(strcmp(id, checks[i].id) == 0);
            TEST_MSG("got '%s', size %zu", id, size);
        }
        flb_free(id);
    }

    remove(path);

    id = NULL;
    TEST_CHECK(flb_utils_read_machine_id(path, &id, &size) == -1);
    TEST_CHECK(id == NULL);
}

void test_flb_utils_get_machine_id()
{
    int ret;
    int idx;
    char *id = NULL;
    size_t size;
    char *id2 = NULL;
    size_t size2;

    ret = flb_utils_get_machine_id(&id, &size);
    TEST_CHECK(ret == 0 || ret == 2);
    TEST_CHECK(size != 0);
    TEST_CHECK(id != NULL);

    for (idx = 0; idx < size; idx++) {
        if (!TEST_CHECK(id[idx] != 0)) {
            fprintf(stderr, "zero in ID: id[%d] = 0x%02x\n", idx, id[idx]);
        }
    }

    ret = flb_utils_get_machine_id(&id2, &size2);
    TEST_CHECK(ret == 0 || ret == 2);
    TEST_CHECK(size2 != 0);
    TEST_CHECK(id2 != NULL);
    if (ret == 2) {
        TEST_CHECK(size2 == size);
    }
    else {
        TEST_CHECK(size2 == size);
        for (idx = 0; idx < size; idx++) {
            if (!TEST_CHECK(id[idx] == id2[idx])) {
                fprintf(stderr, "bad byte in id v2 id2: id[%d] = 0x%02x, id2[%d] = 0x%02x\n",
                        idx, id[idx], idx, id2[idx]);
            }
        }
    }

    flb_free(id);
    flb_free(id2);
}

struct size_to_bytes_check {
    char *size;      /* size in string    */
    int64_t ret;     /* expected size     */
};

struct size_to_bytes_check size_to_bytes_checks[] = {
    {"922337.63", 922337},
    {"2K",2000},
    {"5.7263K", 5726},
    {"9223372036854775.23K", -1},
    {"1M", 1000000},
    {"1.1M", 1100000},
    {"3.592M", 3592000},
    {"52.752383M", 52752383},
    {"9223372036854.42M", -1},
    {"492.364G",492364000000},
    {"1.2973G", 1297300000},
    {"9223372036.78G", -1},
};

void test_size_to_bytes()
{
    int i;
    int size;
    int64_t ret;
    struct size_to_bytes_check *u;

    size = sizeof(size_to_bytes_checks) / sizeof(struct size_to_bytes_check);
    for (i = 0; i < size; i++) {
        u = &size_to_bytes_checks[i];

        ret = flb_utils_size_to_bytes(u->size);
        TEST_CHECK(ret == u->ret);
    }
}

struct size_to_bytes_check size_to_binary_bytes_checks[] = {
    {"9223372036854774784", INT64_MAX - 1023},
    {"9223372036854775808", -1},
    {"-9223372036854775808", INT64_MIN},
    {"-9223372036854777856", -1},
    {"1e100", -1},
    {"1e999", -1},
    {"nan(1)", -1},
    {"-1e100", -1},
    {"nan", -1},
    {"nanKiB", -1},
    {"inf", -1},
    {"-inf", -1},
    {"922337.63", 922337},
    {"2K",2048},
    {"5.7263K", 5863},
    {"5.7263KB", 5863},
    {"5.7263KiB", 5863},
    {"9223372036854775.23K", -1},
    {"1M", 1048576},
    {"1.1M", 1153433},
    {"1.1MB", 1153433},
    {"1.1MiB", 1153433},
    {"3.592M", 3766484},
    {"52.752383M", 55314882},
    {"52.752383MB", 55314882},
    {"52.752383MiB", 55314882},
    {"9223372036854.42M", -1},
    {"492.364G",528671819431},
    {"492.364GB",528671819431},
    {"492.364GiB",528671819431},
    {"1.2973G", 1392965268},
    {"9223372036.78G", -1},
};

void test_size_to_binary_bytes()
{
    int i;
    int size;
    int64_t ret;
    struct size_to_bytes_check *u;

    size = sizeof(size_to_binary_bytes_checks) / sizeof(struct size_to_bytes_check);
    for (i = 0; i < size; i++) {
        u = &size_to_binary_bytes_checks[i];

        ret = flb_utils_size_to_binary_bytes(u->size);
        TEST_CHECK_(ret == u->ret, "ret = %zu, u->ret = %zu", ret, u->ret);
    }
}

void test_time_to_seconds_strict()
{
    int seconds;

    TEST_CHECK(flb_utils_time_to_seconds_strict("1", &seconds) == 0);
    TEST_CHECK(seconds == 1);
    TEST_CHECK(flb_utils_time_to_seconds_strict("60", &seconds) == 0);
    TEST_CHECK(seconds == 60);
    TEST_CHECK(flb_utils_time_to_seconds_strict("", &seconds) == -1);
    TEST_CHECK(flb_utils_time_to_seconds_strict("0", &seconds) == -1);
    TEST_CHECK(flb_utils_time_to_seconds_strict("-1", &seconds) == -1);
    TEST_CHECK(flb_utils_time_to_seconds_strict("+1", &seconds) == -1);
    TEST_CHECK(flb_utils_time_to_seconds_strict("1s", &seconds) == -1);
    TEST_CHECK(flb_utils_time_to_seconds_strict("1.5", &seconds) == -1);
    TEST_CHECK(flb_utils_time_to_seconds_strict("1foo", &seconds) == -1);
    TEST_CHECK(flb_utils_time_to_seconds_strict("999999999999999999999", &seconds) == -1);
    TEST_CHECK(flb_utils_time_to_seconds_strict("1", NULL) == -1);
}

TEST_LIST = {
    /* JSON maps iteration */
    { "url_split", test_url_split },
    { "url_split_sds", test_url_split_sds },
    { "write_str", test_write_str },
    { "write_str_simd_boundary", test_write_str_simd_boundary },
    { "write_str_special_bytes", test_write_str_special_bytes },
    { "write_raw_str_special_bytes", test_write_raw_str_special_bytes },
    { "write_raw_str_invalid_bytes", test_write_raw_str_invalid_sequences},
    { "test_write_str_invalid_trailing_bytes", test_write_str_invalid_trailing_bytes },
    { "test_write_str_invalid_leading_byte", test_write_str_invalid_leading_byte },
    { "test_write_str_edge_cases", test_write_str_edge_cases },
    { "test_write_str_overlong_sequences", test_write_str_overlong_sequences },
    { "test_write_str_truncated_sequences", test_write_str_truncated_sequences },
    { "test_write_str_invalid_leading_byte_case_2", test_write_str_invalid_leading_byte_case_2 },
    { "test_write_str_buffer_overrun", test_write_str_buffer_overrun },
    { "proxy_url_split", test_proxy_url_split },
    { "test_flb_utils_split", test_flb_utils_split },
    { "test_flb_utils_split_quoted", test_flb_utils_split_quoted},
    { "test_flb_utils_split_quoted_errors", test_flb_utils_split_quoted_errors},
    { "test_flb_utils_read_machine_id", test_flb_utils_read_machine_id },
    { "test_flb_utils_get_machine_id", test_flb_utils_get_machine_id },
    { "test_size_to_bytes", test_size_to_bytes },
    { "test_size_to_bianry_bytes", test_size_to_binary_bytes },
    { "test_time_to_seconds_strict", test_time_to_seconds_strict },
    { 0 }
};
