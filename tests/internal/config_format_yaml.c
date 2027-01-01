/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_output.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_str.h>
#include <fluent-bit/flb_config_format.h>

#include <yaml.h>

#include <cfl/cfl.h>
#include <cfl/cfl_list.h>

#include "flb_tests_internal.h"

#ifdef FLB_SYSTEM_WINDOWS
#include <Windows.h>
#endif

#ifdef FLB_SYSTEM_WINDOWS
#define FLB_TESTS_CONF_PATH FLB_TESTS_DATA_PATH "\\data\\config_format\\yaml"
#else
#define FLB_TESTS_CONF_PATH FLB_TESTS_DATA_PATH "/data/config_format/yaml"
#endif

#define FLB_000 FLB_TESTS_CONF_PATH "/fluent-bit.yaml"
#define FLB_001 FLB_TESTS_CONF_PATH "/issue_7559.yaml"
#define FLB_002 FLB_TESTS_CONF_PATH "/processors.yaml"

#ifdef FLB_SYSTEM_WINDOWS
#define FLB_003 FLB_TESTS_CONF_PATH "\\parsers_and_multiline_parsers.yaml"
#else
#define FLB_003 FLB_TESTS_CONF_PATH "/parsers_and_multiline_parsers.yaml"
#endif

#define FLB_004 FLB_TESTS_CONF_PATH "/stream_processor.yaml"
#define FLB_005 FLB_TESTS_CONF_PATH "/plugins.yaml"
#define FLB_006 FLB_TESTS_CONF_PATH "/upstream.yaml"
#define FLB_007 FLB_TESTS_CONF_PATH "/missing_include.yaml"
#define FLB_008 FLB_TESTS_CONF_PATH "/other_with_nested_map.yaml"
#define FLB_009 FLB_TESTS_CONF_PATH "/extensions.yaml"

#define INCLUDE_PATTERN_YAML "fluentbit_yaml_include_pattern.yaml"

#define FLB_000_WIN FLB_TESTS_CONF_PATH "\\fluent-bit-windows.yaml"
#define FLB_BROKEN_PLUGIN_VARIANT FLB_TESTS_CONF_PATH "/broken_plugin_variant.yaml"
#define FLB_CLUSTERFUZZ_VARIANT_MISSING_KEY FLB_TESTS_CONF_PATH "/clusterfuzz_variant_missing_key.yaml"

#ifdef FLB_SYSTEM_WINDOWS
#define FLB_BASIC FLB_000_WIN
#else
#define FLB_BASIC FLB_000
#endif

/*
 * Configurations to test:
 *  * basic single input to single output
 *  * basic single input to single output with a filter
 *  * includes
 *  * slist
 *  * conf parsers
 *  * yaml parsers
 *  * customs
 *  * service
 *  * env
 */

/* data/config_format/fluent-bit.yaml */
static void test_basic()
{
    struct mk_list *head;
    struct flb_cf *cf;
    struct flb_cf_section *s;
    struct flb_cf_group *g;
    struct cfl_variant *v;
    int idx = 0;

    cf = flb_cf_yaml_create(NULL, FLB_BASIC, NULL, 0);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        exit(EXIT_FAILURE);
    }

    /* Total number of sections */
    TEST_CHECK(mk_list_size(&cf->sections) == 9);

    /* SERVICE check */
    TEST_CHECK(cf->service != NULL);
    if (cf->service) {
        TEST_CHECK(cfl_list_size(&cf->service->properties->list) == 3);
    }

    /* Check number sections per list */
    TEST_CHECK(mk_list_size(&cf->parsers) == 0);
    TEST_CHECK(mk_list_size(&cf->multiline_parsers) == 0);
    TEST_CHECK(mk_list_size(&cf->customs) == 1);
    TEST_CHECK(mk_list_size(&cf->inputs) == 3);
    TEST_CHECK(mk_list_size(&cf->filters) == 1);
    TEST_CHECK(mk_list_size(&cf->outputs) == 2);
    TEST_CHECK(mk_list_size(&cf->others) == 1);

    /* check inputs */
    idx = 0;
    mk_list_foreach(head, &cf->inputs) {
        s = mk_list_entry(head, struct flb_cf_section, _head_section);
        switch (idx) {
        case 0:
            v = flb_cf_section_property_get(cf, s, "name");
            TEST_CHECK(v->type == CFL_VARIANT_STRING);
            TEST_CHECK(strcmp(v->data.as_string, "dummy") == 0);
            break;
        case 1:
            v = flb_cf_section_property_get(cf, s, "name");
            TEST_CHECK(v->type == CFL_VARIANT_STRING);
            TEST_CHECK(strcmp(v->data.as_string, "tail") == 0);
            v = flb_cf_section_property_get(cf, s, "path");
            TEST_CHECK(v->type == CFL_VARIANT_STRING);
            TEST_CHECK(strcmp(v->data.as_string, "./test.log") == 0);
            break;
        case 2:
            v = flb_cf_section_property_get(cf, s, "name");
            TEST_CHECK(v->type == CFL_VARIANT_STRING);
            TEST_CHECK(strcmp(v->data.as_string, "tail") == 0);
            v = flb_cf_section_property_get(cf, s, "path");
            TEST_CHECK(v->type == CFL_VARIANT_STRING);
            TEST_CHECK(strcmp(v->data.as_string, "./test.log") == 0);
            break;
        }
        idx++;
    }

    /* check outputs */
    idx = 0;
    mk_list_foreach(head, &cf->outputs) {
        s = mk_list_entry(head, struct flb_cf_section, _head_section);
        switch (idx) {
        case 0:
            v = flb_cf_section_property_get(cf, s, "name");
            TEST_CHECK(v->type == CFL_VARIANT_STRING);
            TEST_CHECK(strcmp(v->data.as_string, "stdout") == 0);
            break;
        case 1:
            v = flb_cf_section_property_get(cf, s, "name");
            TEST_CHECK(v->type == CFL_VARIANT_STRING);
            TEST_CHECK(strcmp(v->data.as_string, "stdout") == 0);
            break;
        }
        idx++;
    }

    /* check filters */
    idx = 0;
    mk_list_foreach(head, &cf->filters) {
        s = mk_list_entry(head, struct flb_cf_section, _head_section);
        switch (idx) {
        case 0:
            v = flb_cf_section_property_get(cf, s, "name");
            TEST_CHECK(v->type == CFL_VARIANT_STRING);
            TEST_CHECK(strcmp(v->data.as_string, "record_modifier") == 0);
            break;
        }
        idx++;
    }

    /* groups */
    s = flb_cf_section_get_by_name(cf, "input");
    TEST_CHECK(s != NULL);
    TEST_CHECK(mk_list_size(&s->groups) == 1);

    mk_list_foreach(head, &s->groups) {
        g = mk_list_entry(head, struct flb_cf_group, _head);
        TEST_CHECK(cfl_list_size(&g->properties->list) == 2);
    }

    printf("\n");
    flb_cf_dump(cf);
    flb_cf_destroy(cf);
}

/* https://github.com/fluent/fluent-bit/issues/7559 */
static void test_customs_section()
{
    struct flb_cf *cf;
    struct flb_cf_section *s;

    cf = flb_cf_yaml_create(NULL, FLB_001, NULL, 0);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        exit(EXIT_FAILURE);
    }

    /* Total number of sections */
    if(!TEST_CHECK(mk_list_size(&cf->sections) == 3)) {
        TEST_MSG("Section number error. Got=%d expect=3", mk_list_size(&cf->sections));
    }

    s = flb_cf_section_get_by_name(cf, "customs");
    TEST_CHECK(s != NULL);
    if (!TEST_CHECK(s->type == FLB_CF_CUSTOM)) {
        TEST_MSG("Section type error. Got=%d expect=%d", s->type, FLB_CF_CUSTOM);
    }

    flb_cf_dump(cf);
    flb_cf_destroy(cf);
}

static void test_broken_plugin_variant_yaml()
{
    char *test_cases[] = {
        FLB_BROKEN_PLUGIN_VARIANT,
        FLB_CLUSTERFUZZ_VARIANT_MISSING_KEY,
        NULL,
    };
    struct flb_cf *cf;
    int i;

    for (i = 0; test_cases[i] != NULL; i++) {
        cf = flb_cf_yaml_create(NULL, test_cases[i], NULL, 0);
        TEST_CHECK_(cf == NULL,
                    "config_format created from broken YAML file %s",
                    test_cases[i]);

        if (cf != NULL) {
            flb_cf_dump(cf);
            flb_cf_destroy(cf);
        }
    }
}

static void test_slist_even()
{
    struct flb_cf *cf;
    struct flb_cf_section *s;
    struct cfl_variant *v;
    struct mk_list *head;

    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/pipelines/slist/even.yaml", NULL, 0);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        exit(EXIT_FAILURE);
    }

    /* Total number of inputs */
    if(!TEST_CHECK(mk_list_size(&cf->inputs) == 1)) {
        TEST_MSG("Section number error. Got=%d expect=1", mk_list_size(&cf->inputs));
    }

    mk_list_foreach(head, &cf->inputs) {
        s = mk_list_entry(head, struct flb_cf_section, _head_section);
        TEST_CHECK(s != NULL);

        v = flb_cf_section_property_get(cf, s, "success_header");
        TEST_CHECK(v->type == CFL_VARIANT_ARRAY);
        if (!TEST_CHECK(v->data.as_array->entry_count == 2)) {
            TEST_MSG("Section number error. Got=%lud expect=2", v->data.as_array->entry_count);
        }
    }

    flb_cf_dump(cf);
    flb_cf_destroy(cf);
}

static void test_slist_odd()
{
    struct flb_cf *cf;
    struct flb_cf_section *s;
    struct cfl_variant *v;
    struct mk_list *head;

    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/pipelines/slist/odd.yaml", NULL, 0);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        exit(EXIT_FAILURE);
    }

    /* Total number of inputs */
    if(!TEST_CHECK(mk_list_size(&cf->inputs) == 1)) {
        TEST_MSG("Section number error. Got=%d expect=1", mk_list_size(&cf->inputs));
    }

    mk_list_foreach(head, &cf->inputs) {
        s = mk_list_entry(head, struct flb_cf_section, _head_section);
        TEST_CHECK(s != NULL);

        v = flb_cf_section_property_get(cf, s, "success_header");
        TEST_CHECK(v->type == CFL_VARIANT_ARRAY);
        if (!TEST_CHECK(v->data.as_array->entry_count == 3)) {
            TEST_MSG("Section number error. Got=%lud expect=3", v->data.as_array->entry_count);
        }
    }

    flb_cf_dump(cf);
    flb_cf_destroy(cf);
}


static void test_parser_conf()
{
    struct flb_cf *cf;
    struct flb_config *config;
    int ret;
    int cnt;

    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/parsers/parsers-conf.yaml", NULL, 0);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        exit(EXIT_FAILURE);
    }

    config = flb_config_init();
    TEST_CHECK(config != NULL);
    config->conf_path = flb_strdup(FLB_TESTS_CONF_PATH "/parsers/");

    // count the parsers registered automatically by fluent-bit
    cnt = mk_list_size(&config->parsers);
    // load the parsers from the configuration
    ret = flb_config_load_config_format(config, cf);
    if (ret != 0) {
        exit(EXIT_FAILURE);;
    }

    /* Total number of inputs */
    if(!TEST_CHECK(mk_list_size(&config->parsers) == cnt+1)) {
        TEST_MSG("Section number error. Got=%d expect=%d",
            mk_list_size(&config->parsers),
            cnt+1);
    }

    flb_cf_dump(cf);
    flb_cf_destroy(cf);
    flb_config_exit(config);
}

static inline int check_camel_to_snake(char *input, char *output)
{
    int len;
    int ret = -1;
    flb_sds_t out;
    struct flb_cf *cf;

    cf = flb_cf_create();
    flb_cf_set_origin_format(cf, FLB_CF_YAML);

    len = strlen(input);
    out = flb_cf_key_translate(cf, input, len);

    ret = strcmp(out, output);
    flb_sds_destroy(out);

    flb_cf_destroy(cf);

    if (ret == 0) {
        return FLB_TRUE;
    }

    return FLB_FALSE;
}


static void test_camel_case_key()
{
    /* normal conversion */
    TEST_CHECK(check_camel_to_snake("a", "a") == FLB_TRUE);
    TEST_CHECK(check_camel_to_snake("aB", "a_b") == FLB_TRUE);
    TEST_CHECK(check_camel_to_snake("aBc", "a_bc") == FLB_TRUE);
    TEST_CHECK(check_camel_to_snake("aBcA", "a_bc_a") == FLB_TRUE);
    TEST_CHECK(check_camel_to_snake("aBCD", "a_b_c_d") == FLB_TRUE);
    TEST_CHECK(check_camel_to_snake("intervalSec", "interval_sec") == FLB_TRUE);

    /* unsupported conversion, we force lowercase in Yaml */
    TEST_CHECK(check_camel_to_snake("AA", "AA") == FLB_TRUE);
    TEST_CHECK(check_camel_to_snake("Interval_Sec", "Interval_Sec") == FLB_TRUE);

}

/* data/config_format/processors.yaml */
static void test_processors()
{
    struct mk_list *head;
    struct flb_cf *cf;
    struct flb_cf_section *s;
    struct flb_cf_group *g;
    struct cfl_variant *v;
    struct cfl_variant *logs;
    struct cfl_variant *record_modifier_filter;
    struct cfl_variant *second_processor;
    struct cfl_variant *records;
    struct cfl_variant *record;
    struct cfl_variant *sampling_type;
    struct cfl_variant *sampling_settings;
    struct cfl_variant *sampling_percentage;
    int idx = 0;

    cf = flb_cf_yaml_create(NULL, FLB_002, NULL, 0);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        exit(EXIT_FAILURE);
    }

    /* Total number of sections */
    TEST_CHECK(mk_list_size(&cf->sections) == 2);

    /* Check number sections per list */
    TEST_CHECK(mk_list_size(&cf->parsers) == 0);
    TEST_CHECK(mk_list_size(&cf->multiline_parsers) == 0);
    TEST_CHECK(mk_list_size(&cf->customs) == 0);
    TEST_CHECK(mk_list_size(&cf->inputs) == 1);
    TEST_CHECK(mk_list_size(&cf->filters) == 0);
    TEST_CHECK(mk_list_size(&cf->outputs) == 1);
    TEST_CHECK(mk_list_size(&cf->others) == 0);

    /* check inputs */
    idx = 0;
    mk_list_foreach(head, &cf->inputs) {
        s = mk_list_entry(head, struct flb_cf_section, _head_section);
        switch (idx) {
        case 0:
            v = flb_cf_section_property_get(cf, s, "name");
            TEST_CHECK(v->type == CFL_VARIANT_STRING);
            TEST_CHECK(strcmp(v->data.as_string, "dummy") == 0);
            break;
        }
        idx++;
    }

    /* check outputs */
    idx = 0;
    mk_list_foreach(head, &cf->outputs) {
        s = mk_list_entry(head, struct flb_cf_section, _head_section);
        switch (idx) {
        case 0:
            v = flb_cf_section_property_get(cf, s, "name");
            TEST_CHECK(v->type == CFL_VARIANT_STRING);
            TEST_CHECK(strcmp(v->data.as_string, "stdout") == 0);
            break;
        }
        idx++;
    }

    /* groups */
    s = flb_cf_section_get_by_name(cf, "input");
    TEST_CHECK(s != NULL);
    TEST_CHECK(mk_list_size(&s->groups) == 1);

    mk_list_foreach(head, &s->groups) {
        g = mk_list_entry(head, struct flb_cf_group, _head);
        TEST_CHECK(cfl_list_size(&g->properties->list) == 1);
        TEST_CHECK(strcmp(g->name, "processors") == 0);

        logs = cfl_kvlist_fetch(g->properties, "logs");
        TEST_CHECK(logs != NULL);
        if (logs == NULL) {
            continue;
        }

        TEST_CHECK(logs->type == CFL_VARIANT_ARRAY);
        if (logs->type == CFL_VARIANT_ARRAY) {
            TEST_CHECK(logs->data.as_array->entry_count == 2);

            record_modifier_filter = cfl_array_fetch_by_index(logs->data.as_array, 0);
            TEST_CHECK(record_modifier_filter != NULL);

            if (record_modifier_filter) {
                TEST_CHECK(record_modifier_filter->type == CFL_VARIANT_KVLIST);

                records = cfl_kvlist_fetch(record_modifier_filter->data.as_kvlist, "record");
                TEST_CHECK(records->type == CFL_VARIANT_ARRAY);
                TEST_CHECK(records->data.as_array->entry_count == 2);

                for (idx = 0; idx < 2; idx++) {
                    record = cfl_array_fetch_by_index(records->data.as_array, idx);
                    TEST_CHECK(record->type == CFL_VARIANT_STRING);

                    if (record->type != CFL_VARIANT_STRING) {
                        continue;
                    }

                    switch (idx) {
                    case 0:
                        TEST_CHECK(strcmp(record->data.as_string, "filtered_by record_modifier") == 0);
                        break;
                    case 1:
                        TEST_CHECK(strcmp(record->data.as_string, "powered_by calyptia") == 0);
                        break;
                    }
                }
            }

            second_processor = cfl_array_fetch_by_index(logs->data.as_array, 1);
            TEST_CHECK(second_processor != NULL);
            TEST_CHECK(second_processor->type == CFL_VARIANT_KVLIST);

            if (second_processor != NULL && second_processor->type == CFL_VARIANT_KVLIST) {
                sampling_type = cfl_kvlist_fetch(second_processor->data.as_kvlist, "type");
                TEST_CHECK(sampling_type != NULL);
                TEST_CHECK(sampling_type->type == CFL_VARIANT_STRING);
                TEST_CHECK(strcmp(sampling_type->data.as_string, "probabilistic") == 0);

                sampling_settings = cfl_kvlist_fetch(second_processor->data.as_kvlist,
                                                     "sampling_settings");
                TEST_CHECK(sampling_settings != NULL);
                TEST_CHECK(sampling_settings->type == CFL_VARIANT_KVLIST);

                if (sampling_settings != NULL &&
                    sampling_settings->type == CFL_VARIANT_KVLIST) {
                    sampling_percentage = cfl_kvlist_fetch(sampling_settings->data.as_kvlist,
                                                           "sampling_percentage");
                    TEST_CHECK(sampling_percentage != NULL);
                    TEST_CHECK(sampling_percentage->type == CFL_VARIANT_UINT);
                    if (sampling_percentage != NULL &&
                        sampling_percentage->type == CFL_VARIANT_UINT) {
                        TEST_CHECK(sampling_percentage->data.as_uint64 == 25);
                    }
                }
            }
        }
    }

    flb_cf_destroy(cf);
}

static void test_parsers_and_multiline_parsers()
{
    int idx = 0;
    flb_sds_t str;
    struct mk_list *head;
    struct mk_list *rule_head;
    struct flb_cf *cf;
    struct flb_cf_section *s;
    struct flb_cf_group *g;
    struct cfl_variant *v;
    struct cfl_variant *tmp;

    cf = flb_cf_yaml_create(NULL, FLB_003, NULL, 0);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        exit(EXIT_FAILURE);
    }

    /* Total number of sections */
    TEST_CHECK(mk_list_size(&cf->sections) == 8);

    /* Check number sections per list */
    TEST_CHECK(mk_list_size(&cf->parsers) == 3);
    TEST_CHECK(mk_list_size(&cf->multiline_parsers) == 2);
    TEST_CHECK(mk_list_size(&cf->customs) == 0);
    TEST_CHECK(mk_list_size(&cf->inputs) == 1);
    TEST_CHECK(mk_list_size(&cf->filters) == 0);
    TEST_CHECK(mk_list_size(&cf->outputs) == 1);
    TEST_CHECK(mk_list_size(&cf->others) == 0);

    /* check parsers */
    idx = 0;
    mk_list_foreach(head, &cf->parsers) {
        s = mk_list_entry(head, struct flb_cf_section, _head_section);
        switch (idx) {
        case 0:
            v = flb_cf_section_property_get(cf, s, "name");
            TEST_CHECK(v->type == CFL_VARIANT_STRING);
            TEST_CHECK(strcmp(v->data.as_string, "json-2") == 0);
            break;
        case 1:
            v = flb_cf_section_property_get(cf, s, "name");
            TEST_CHECK(v->type == CFL_VARIANT_STRING);
            TEST_CHECK(strcmp(v->data.as_string, "json") == 0);
            break;

        case 2:
            v = flb_cf_section_property_get(cf, s, "name");
            TEST_CHECK(v->type == CFL_VARIANT_STRING);
            TEST_CHECK(strcmp(v->data.as_string, "docker") == 0);
            break;
        }
        idx++;
    }

    /* check multiline parsers */
    idx = 0;
    head = NULL;
    mk_list_foreach(head, &cf->multiline_parsers) {
        s = mk_list_entry(head, struct flb_cf_section, _head_section);
        str = flb_cf_section_property_get_string(cf, s, "name");

        switch (idx) {
            case 0:
                TEST_CHECK(strcmp(str, "exception_test-2") == 0);
                break;
            case 1:
                TEST_CHECK(strcmp(str, "exception_test") == 0);
                break;
        };
        flb_sds_destroy(str);

        /* check rules (groups) */
        TEST_CHECK(mk_list_size(&s->groups) == 2);

        idx = 0;
        mk_list_foreach(rule_head, &s->groups) {
            g = mk_list_entry(rule_head, struct flb_cf_group, _head);
            TEST_CHECK(strcmp(g->name, "rule") == 0);

            if (idx == 0) {
                /* get initial state "start_state" */
                tmp = cfl_kvlist_fetch(g->properties, "state");
                TEST_CHECK(tmp != NULL);

                TEST_CHECK(tmp->type == CFL_VARIANT_STRING);
                TEST_CHECK(strcmp(tmp->data.as_string, "start_state") == 0);
            }
            else if (idx == 1) {
                /* get initial state "start_state" */
                tmp = cfl_kvlist_fetch(g->properties, "state");
                TEST_CHECK(tmp != NULL);

                TEST_CHECK(tmp->type == CFL_VARIANT_STRING);
                TEST_CHECK(strcmp(tmp->data.as_string, "cont") == 0);
            }
            idx++;
        }
    }

    flb_cf_destroy(cf);
}

static void test_env_list()
{
    int count = 0;
    struct mk_list *head;
    struct flb_cf *cf;
    struct flb_cf_env_var *ev;

    /* an entry that fails in the middle of its mapping */
    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/env_list_nested_value.yaml",
                            NULL, 0);
    TEST_CHECK(cf == NULL);
    if (cf != NULL) {
        flb_cf_destroy(cf);
    }

    /* a repeated key replaces the previous value */
    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/env_list_repeated_keys.yaml",
                            NULL, 0);
    if (!TEST_CHECK(cf != NULL)) {
        return;
    }

    mk_list_foreach(head, &cf->env) {
        ev = mk_list_entry(head, struct flb_cf_env_var, _head);
        if (!TEST_CHECK(ev->name != NULL && ev->value != NULL)) {
            continue;
        }

        if (count == 0) {
            TEST_CHECK(strcmp(ev->name, "second") == 0);
            TEST_CHECK(strcmp(ev->value, "b") == 0);
        }
        else {
            TEST_CHECK(strcmp(ev->name, "third") == 0);
            TEST_CHECK(strcmp(ev->value, "c") == 0);
        }
        count++;
    }
    TEST_CHECK(count == 2);

    flb_cf_destroy(cf);
}

static void test_stream_processor()
{
    int idx = 0;
    struct mk_list *head;
    struct flb_cf *cf;
    struct flb_cf_section *s;
    struct cfl_variant *v;

    cf = flb_cf_yaml_create(NULL, FLB_004, NULL, 0);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        exit(EXIT_FAILURE);
    }

    /* Total number of sections */
    TEST_CHECK(mk_list_size(&cf->sections) == 5);

    /* Check number sections per list */
    TEST_CHECK(mk_list_size(&cf->parsers) == 0);
    TEST_CHECK(mk_list_size(&cf->multiline_parsers) == 0);
    TEST_CHECK(mk_list_size(&cf->customs) == 0);
    TEST_CHECK(mk_list_size(&cf->inputs) == 1);
    TEST_CHECK(mk_list_size(&cf->filters) == 0);
    TEST_CHECK(mk_list_size(&cf->outputs) == 1);
    TEST_CHECK(mk_list_size(&cf->others) == 0);

    /* check others */
    idx = 0;
    mk_list_foreach(head, &cf->stream_processors) {
        s = mk_list_entry(head, struct flb_cf_section, _head_section);

        switch (idx) {
            case 0:
                v = flb_cf_section_property_get(cf, s, "name");
                TEST_CHECK(v->type == CFL_VARIANT_STRING);
                TEST_CHECK(strcmp(v->data.as_string, "create_results") == 0);

                v = flb_cf_section_property_get(cf, s, "exec");
                TEST_CHECK(v->type == CFL_VARIANT_STRING);
                TEST_CHECK(strncmp(v->data.as_string, "CREATE STREAM results", 21) == 0);
                break;
            case 1:
                v = flb_cf_section_property_get(cf, s, "name");
                TEST_CHECK(v->type == CFL_VARIANT_STRING);
                TEST_CHECK(strcmp(v->data.as_string, "select_results") == 0);

                v = flb_cf_section_property_get(cf, s, "exec");
                TEST_CHECK(v->type == CFL_VARIANT_STRING);
                TEST_CHECK(strncmp(v->data.as_string, "SELECT * FROM", 13) == 0);
                break;
        };
        idx++;

        /* check groups */
        TEST_CHECK(mk_list_size(&s->groups) == 0);
    }

    flb_cf_destroy(cf);
}

static void test_plugins()
{
    int idx = 0;
    struct mk_list *head;
    struct flb_cf *cf;
    struct flb_cf_section *s;

    struct cfl_kvpair *path;
    struct cfl_list *path_head;

    cf = flb_cf_yaml_create(NULL, FLB_005, NULL, 0);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        exit(EXIT_FAILURE);
    }

    /* Total number of sections */
    TEST_CHECK(mk_list_size(&cf->sections) == 4);

    /* Check number sections per list */
    TEST_CHECK(mk_list_size(&cf->plugins) == 1);
    TEST_CHECK(mk_list_size(&cf->parsers) == 0);
    TEST_CHECK(mk_list_size(&cf->multiline_parsers) == 0);
    TEST_CHECK(mk_list_size(&cf->customs) == 0);
    TEST_CHECK(mk_list_size(&cf->inputs) == 1);
    TEST_CHECK(mk_list_size(&cf->filters) == 0);
    TEST_CHECK(mk_list_size(&cf->outputs) == 1);
    TEST_CHECK(mk_list_size(&cf->others) == 0);


    mk_list_foreach(head, &cf->plugins) {
        s = mk_list_entry(head, struct flb_cf_section, _head_section);

        idx = 0;
        cfl_list_foreach(path_head, &s->properties->list) {
            path = cfl_list_entry(path_head, struct cfl_kvpair, _head);

            switch (idx) {
                case 0:
                    TEST_CHECK(strcmp(path->key, "/path/to/out_gstdout.so") == 0);
                    break;
                case 1:
                    TEST_CHECK(strcmp(path->key, "/path/to/out_fluent.so") == 0);
                    break;
            };
            idx++;
        }
    }

    flb_cf_destroy(cf);
}

/* The value of the plugins section must be a list of paths */
static void test_plugins_not_a_list()
{
    char *test_cases[] = {
        FLB_TESTS_CONF_PATH "/plugins_empty.yaml",
        FLB_TESTS_CONF_PATH "/plugins_scalar.yaml",
        NULL,
    };
    struct flb_cf *cf;
    int i;

    for (i = 0; test_cases[i] != NULL; i++) {
        cf = flb_cf_yaml_create(NULL, test_cases[i], NULL, 0);
        TEST_CHECK_(cf == NULL, "config_format created from %s", test_cases[i]);

        if (cf != NULL) {
            flb_cf_destroy(cf);
        }
    }
}

static void test_upstream_servers()
{
    int idx = 0;
    int g_idx = 0;
    struct mk_list *head;
    struct mk_list *g_head;
    struct flb_cf *cf;
    struct flb_cf_section *s;
    struct cfl_variant *v;
    struct flb_cf_group *group;

    cf = flb_cf_yaml_create(NULL, FLB_006, NULL, 0);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        exit(EXIT_FAILURE);
    }

    /* Total number of sections */
    TEST_CHECK(mk_list_size(&cf->sections) == 4);

    /* Check number sections per list */
    TEST_CHECK(mk_list_size(&cf->upstream_servers) == 2);
    TEST_CHECK(mk_list_size(&cf->parsers) == 0);
    TEST_CHECK(mk_list_size(&cf->multiline_parsers) == 0);
    TEST_CHECK(mk_list_size(&cf->customs) == 0);
    TEST_CHECK(mk_list_size(&cf->inputs) == 1);
    TEST_CHECK(mk_list_size(&cf->filters) == 0);
    TEST_CHECK(mk_list_size(&cf->outputs) == 1);
    TEST_CHECK(mk_list_size(&cf->others) == 0);

    /* check upstream servers */
    idx = 0;
    mk_list_foreach(head, &cf->upstream_servers) {
        s = mk_list_entry(head, struct flb_cf_section, _head_section);

        switch (idx) {
            case 0:
                v = flb_cf_section_property_get(cf, s, "name");
                TEST_CHECK(v->type == CFL_VARIANT_STRING);
                TEST_CHECK(strcmp(v->data.as_string, "forward-balancing") == 0);

                /* iterate node/groups */
                TEST_CHECK(mk_list_size(&s->groups) == 3);

                g_idx = 0;
                mk_list_foreach(g_head, &s->groups) {
                    group = mk_list_entry(g_head, struct flb_cf_group, _head);
                    TEST_CHECK(group != NULL);
                    TEST_CHECK(strcmp(group->name, "upstream_node") == 0);

                    switch (g_idx) {
                        case 0:
                            v = cfl_kvlist_fetch(group->properties, "name");
                            TEST_CHECK(v != NULL);
                            TEST_CHECK(v->type == CFL_VARIANT_STRING);
                            TEST_CHECK(strcmp(v->data.as_string, "node-1") == 0);

                            v = cfl_kvlist_fetch(group->properties, "host");
                            TEST_CHECK(v != NULL);
                            TEST_CHECK(v->type == CFL_VARIANT_STRING);
                            TEST_CHECK(strcmp(v->data.as_string, "127.0.0.1") == 0);

                            v = cfl_kvlist_fetch(group->properties, "port");
                            TEST_CHECK(v != NULL);
                            TEST_CHECK(v->type == CFL_VARIANT_STRING);
                            TEST_CHECK(strcmp(v->data.as_string, "43000") == 0);
                            break;

                        case 1:
                            v = cfl_kvlist_fetch(group->properties, "name");
                            TEST_CHECK(v != NULL);
                            TEST_CHECK(v->type == CFL_VARIANT_STRING);
                            TEST_CHECK(strcmp(v->data.as_string, "node-2") == 0);

                            v = cfl_kvlist_fetch(group->properties, "host");
                            TEST_CHECK(v != NULL);
                            TEST_CHECK(v->type == CFL_VARIANT_STRING);
                            TEST_CHECK(strcmp(v->data.as_string, "127.0.0.1") == 0);

                            v = cfl_kvlist_fetch(group->properties, "port");
                            TEST_CHECK(v != NULL);
                            TEST_CHECK(v->type == CFL_VARIANT_STRING);
                            TEST_CHECK(strcmp(v->data.as_string, "44000") == 0);
                            break;
                        case 2:
                            v = cfl_kvlist_fetch(group->properties, "name");
                            TEST_CHECK(v != NULL);

                            TEST_CHECK(v->type == CFL_VARIANT_STRING);
                            TEST_CHECK(strcmp(v->data.as_string, "node-3") == 0);
                            break;
                    };
                    g_idx++;
                }
                break;
            case 1:
                v = flb_cf_section_property_get(cf, s, "name");
                TEST_CHECK(v->type == CFL_VARIANT_STRING);
                TEST_CHECK(strcmp(v->data.as_string, "forward-balancing-2") == 0);

                g_idx = 0;
                mk_list_foreach(g_head, &s->groups) {
                    group = mk_list_entry(g_head, struct flb_cf_group, _head);
                    TEST_CHECK(group != NULL);
                    TEST_CHECK(strcmp(group->name, "upstream_node") == 0);

                    switch (g_idx) {
                        case 0:
                            v = cfl_kvlist_fetch(group->properties, "name");
                            TEST_CHECK(v != NULL);
                            TEST_CHECK(v->type == CFL_VARIANT_STRING);
                            TEST_CHECK(strcmp(v->data.as_string, "node-A") == 0);

                            v = cfl_kvlist_fetch(group->properties, "host");
                            TEST_CHECK(v != NULL);
                            TEST_CHECK(v->type == CFL_VARIANT_STRING);
                            TEST_CHECK(strcmp(v->data.as_string, "192.168.1.10") == 0);

                            v = cfl_kvlist_fetch(group->properties, "port");
                            TEST_CHECK(v != NULL);
                            TEST_CHECK(v->type == CFL_VARIANT_STRING);
                            TEST_CHECK(strcmp(v->data.as_string, "50000") == 0);

                            break;
                        case 1:
                            v = cfl_kvlist_fetch(group->properties, "name");
                            TEST_CHECK(v != NULL);
                            TEST_CHECK(v->type == CFL_VARIANT_STRING);
                            TEST_CHECK(strcmp(v->data.as_string, "node-B") == 0);

                            v = cfl_kvlist_fetch(group->properties, "host");
                            TEST_CHECK(v != NULL);
                            TEST_CHECK(v->type == CFL_VARIANT_STRING);
                            TEST_CHECK(strcmp(v->data.as_string, "192.168.1.11") == 0);

                            v = cfl_kvlist_fetch(group->properties, "port");
                            TEST_CHECK(v != NULL);
                            TEST_CHECK(v->type == CFL_VARIANT_STRING);
                            TEST_CHECK(strcmp(v->data.as_string, "51000") == 0);
                            break;
                    };
                    g_idx++;
                }

                break;
        };
        idx++;
    }

    flb_cf_destroy(cf);
}

static void test_extensions_section()
{
    struct flb_cf *cf;
    struct flb_cf_section *s;
    struct cfl_variant *v;
    struct cfl_variant *endpoint;
    struct cfl_variant *insecure;
    struct cfl_variant *config_version;

    cf = flb_cf_yaml_create(NULL, FLB_009, NULL, 0);
    TEST_CHECK(cf != NULL);
    if (!cf) {
        exit(EXIT_FAILURE);
    }

    s = flb_cf_section_get_by_name(cf, "extensions");
    if (!TEST_CHECK(s != NULL)) {
        flb_cf_destroy(cf);
        exit(EXIT_FAILURE);
    }

    v = flb_cf_section_property_get(cf, s, "opamp");
    TEST_CHECK(v != NULL);

    if (v != NULL) {
        TEST_CHECK(v->type == CFL_VARIANT_KVLIST);
    }

    if (v != NULL && v->type == CFL_VARIANT_KVLIST) {
        endpoint = cfl_kvlist_fetch(v->data.as_kvlist, "endpoint");
        TEST_CHECK(endpoint != NULL);
        if (endpoint != NULL) {
            TEST_CHECK(endpoint->type == CFL_VARIANT_STRING);
            if (endpoint->type == CFL_VARIANT_STRING) {
                TEST_CHECK(strcmp(endpoint->data.as_string, "127.0.0.1:4318") == 0);
            }
        }

        insecure = cfl_kvlist_fetch(v->data.as_kvlist, "insecure");
        TEST_CHECK(insecure != NULL);
        if (insecure != NULL) {
            TEST_CHECK(insecure->type == CFL_VARIANT_BOOL);
            if (insecure->type == CFL_VARIANT_BOOL) {
                TEST_CHECK(insecure->data.as_bool == CFL_TRUE);
            }
        }
    }

    v = flb_cf_section_property_get(cf, s, "deployment");
    TEST_CHECK(v != NULL);

    if (v != NULL) {
        TEST_CHECK(v->type == CFL_VARIANT_KVLIST);
    }

    if (v != NULL && v->type == CFL_VARIANT_KVLIST) {
        config_version = cfl_kvlist_fetch(v->data.as_kvlist, "config_version");
        TEST_CHECK(config_version != NULL);
        if (config_version != NULL) {
            TEST_CHECK(config_version->type == CFL_VARIANT_UINT);
            if (config_version->type == CFL_VARIANT_UINT) {
                TEST_CHECK(config_version->data.as_uint64 == 12345);
            }
        }
    }

    flb_cf_destroy(cf);
}

static void test_include_glob()
{
    int i;
    FILE *fp;
    struct flb_cf *cf;

    /* the pattern has repeated separators */
    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/include_glob.yaml", NULL, 0);
    if (TEST_CHECK(cf != NULL)) {
        TEST_CHECK(mk_list_size(&cf->inputs) == 1);
        TEST_CHECK(mk_list_size(&cf->outputs) == 1);
        flb_cf_destroy(cf);
    }

    /* a relative pattern within the limits that matches nothing is optional */
    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/include_glob_optional.yaml",
                            NULL, 0);
    TEST_CHECK(cf != NULL);
    if (cf != NULL) {
        flb_cf_destroy(cf);
    }

    /* too many path components with wildcards */
    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/include_glob_wildcards.yaml",
                            NULL, 0);
    TEST_CHECK(cf == NULL);
    if (cf != NULL) {
        flb_cf_destroy(cf);
    }

    /* a long run of separators must not reach the pattern expansion */
    fp = fopen(INCLUDE_PATTERN_YAML, "w");
    if (!TEST_CHECK(fp != NULL)) {
        return;
    }
    fprintf(fp, "includes:\n  - '%s/include_glob/*.yaml", FLB_TESTS_CONF_PATH);
    for (i = 0; i < 8192; i++) {
        fputc('/', fp);
    }
    fprintf(fp, "'\n");
    fclose(fp);

    cf = flb_cf_yaml_create(NULL, INCLUDE_PATTERN_YAML, NULL, 0);
#ifndef FLB_SYSTEM_WINDOWS
    /* the collapsed pattern has a trailing separator and matches no file */
    TEST_CHECK(cf == NULL);
#endif
    if (cf != NULL) {
        flb_cf_destroy(cf);
    }
    remove(INCLUDE_PATTERN_YAML);
}

/*
 * Relative includes that follow a nested include must still resolve against
 * the file that declares them.
 */
static void test_include_relative_after_nested()
{
    struct flb_cf *cf;

    cf = flb_cf_yaml_create(NULL,
                            FLB_TESTS_CONF_PATH "/include_paths/lit.yaml",
                            NULL, 0);
    if (TEST_CHECK(cf != NULL)) {
        TEST_CHECK(mk_list_size(&cf->inputs) == 3);
        flb_cf_destroy(cf);
    }

    cf = flb_cf_yaml_create(NULL,
                            FLB_TESTS_CONF_PATH "/include_paths/glob.yaml",
                            NULL, 0);
    if (TEST_CHECK(cf != NULL)) {
        TEST_CHECK(mk_list_size(&cf->inputs) == 3);
        flb_cf_destroy(cf);
    }
}

static void test_other_nested_map_rejected()
{
    struct flb_cf *cf;

    cf = flb_cf_yaml_create(NULL, FLB_008, NULL, 0);
    TEST_CHECK(cf == NULL);
    if (cf != NULL) {
        flb_cf_destroy(cf);
    }
}

/*
 * A plugin path that cannot be loaded must fail the configuration load and
 * leave the config format context to the caller, who releases it.
 */
static void test_plugins_load_error()
{
    int ret;
    struct flb_cf *cf;
    struct flb_config *config;

    cf = flb_cf_yaml_create(NULL, FLB_005, NULL, 0);
    TEST_ASSERT(cf != NULL);

    config = flb_config_init();
    TEST_ASSERT(config != NULL);

    ret = flb_config_load_config_format(config, cf);
    TEST_CHECK(ret == -1);

    /* the context must remain valid after the failure */
    TEST_CHECK(mk_list_size(&cf->plugins) == 1);

    flb_config_exit(config);
    flb_cf_destroy(cf);
}

static void test_invalid_property()
{
    char* test_cases[] = {
        FLB_TESTS_CONF_PATH "/invalid_input_property.yaml",
        FLB_TESTS_CONF_PATH "/invalid_output_property.yaml",
        NULL,
    };

    struct flb_cf *cf;
    struct flb_config *config;
    int ret;
    int i;

    for (i = 0; test_cases[i] != NULL; i++) {
        cf = flb_cf_yaml_create(NULL, test_cases[i], NULL, 0);
        TEST_ASSERT(cf != NULL);

        config = flb_config_init();
        TEST_ASSERT(config != NULL);

        ret = flb_config_load_config_format(config, cf);
        TEST_ASSERT_(ret == -1, "expected invalid property to return an error in file %s", test_cases[i]);

        flb_config_exit(config);
        flb_cf_destroy(cf);
    }
}

static void test_caller_owned_error()
{
    struct flb_cf *cf;
    struct flb_cf *ret;

    cf = flb_cf_create();
    if (!TEST_CHECK(cf != NULL)) {
        TEST_MSG("flb_cf_create failed");
        exit(EXIT_FAILURE);
    }

    ret = flb_cf_yaml_create(cf, FLB_007, NULL, 0);
    TEST_CHECK(ret == NULL);

    flb_cf_destroy(cf);
}

#ifdef FLB_SYSTEM_WINDOWS
/* Exercise native file identities in the Windows internal-test matrix. */
static void test_include_hardlink_cycle()
{
    char directory[MAX_PATH];
    char main_file[MAX_PATH];
    char alias_file[MAX_PATH];
    char pattern[MAX_PATH];
    DWORD length;
    DWORD handles_before;
    DWORD handles_after;
    int i;
    int ret;
    FILE *file;
    struct flb_cf *cf;

    length = GetTempPathA(sizeof(directory), directory);
    if (!TEST_CHECK(length > 0 && length < sizeof(directory))) {
        return;
    }
    if (!TEST_CHECK(GetTempFileNameA(directory, "fby", 0, main_file) != 0)) {
        return;
    }
    ret = snprintf(alias_file, sizeof(alias_file), "%s.link.yaml", main_file);
    if (!TEST_CHECK(ret > 0 && (size_t) ret < sizeof(alias_file))) {
        DeleteFileA(main_file);
        return;
    }
    file = fopen(main_file, "w");
    if (!TEST_CHECK(file != NULL)) {
        DeleteFileA(main_file);
        return;
    }
    fprintf(file, "includes:\n  - '%s'\n", alias_file);
    fclose(file);
    if (!TEST_CHECK(CreateHardLinkA(alias_file, main_file, NULL) != 0)) {
        DeleteFileA(main_file);
        return;
    }

    cf = flb_cf_yaml_create(NULL, main_file, NULL, 0);
    TEST_CHECK(cf == NULL);
    if (cf != NULL) {
        flb_cf_destroy(cf);
    }

    /* Failed wildcard includes must release their Windows search handles. */
    ret = snprintf(pattern, sizeof(pattern), "%s.link*.yaml", main_file);
    if (!TEST_CHECK(ret > 0 && (size_t) ret < sizeof(pattern))) {
        DeleteFileA(alias_file);
        DeleteFileA(main_file);
        return;
    }
    file = fopen(main_file, "w");
    if (!TEST_CHECK(file != NULL)) {
        DeleteFileA(alias_file);
        DeleteFileA(main_file);
        return;
    }
    fprintf(file, "includes:\n  - '%s'\n", pattern);
    fclose(file);
    if (!TEST_CHECK(GetProcessHandleCount(GetCurrentProcess(), &handles_before) != 0)) {
        DeleteFileA(alias_file);
        DeleteFileA(main_file);
        return;
    }
    for (i = 0; i < 8; i++) {
        cf = flb_cf_yaml_create(NULL, main_file, NULL, 0);
        TEST_CHECK(cf == NULL);
        if (cf != NULL) {
            flb_cf_destroy(cf);
        }
    }
    if (TEST_CHECK(GetProcessHandleCount(GetCurrentProcess(), &handles_after) != 0)) {
        TEST_CHECK(handles_after == handles_before);
    }
    TEST_CHECK(DeleteFileA(alias_file) != 0);
    TEST_CHECK(DeleteFileA(main_file) != 0);
}
#endif

static void test_entry_stream(void)
{
    struct flb_cf *cf;
    struct flb_cf *parsed;
    FILE *stream;

    stream = fopen(FLB_BASIC, "rb");
    TEST_ASSERT(stream != NULL);
    cf = flb_cf_create();
    TEST_ASSERT(cf != NULL);
    cf->entry_file = stream;
    /* The named fixture fails on its own; the opened entry supplies the data. */
    parsed = flb_cf_create_from_file(cf, FLB_007);
    TEST_CHECK(parsed == cf);
    TEST_CHECK(mk_list_size(&cf->inputs) > 0);
    cf->entry_file = NULL;
    TEST_CHECK(fclose(stream) == 0);
    flb_cf_destroy(cf);
}

static void test_composition_property(struct flb_cf *cf, char *key, char *expected)
{
    struct cfl_variant *value;

    if (!TEST_CHECK(cf->service != NULL)) {
        return;
    }
    value = flb_cf_section_property_get(cf, cf->service, key);
    if (TEST_CHECK(value != NULL && value->type == CFL_VARIANT_STRING)) {
        TEST_CHECK(strcmp(value->data.as_string, expected) == 0);
    }
}

static void test_composition_entry_stream(void)
{
    struct flb_cf *cf;
    struct flb_cf *parsed;
    FILE *stream;

    stream = fopen(FLB_TESTS_CONF_PATH "/composition/main.yaml", "rb");
    TEST_ASSERT(stream != NULL);
    cf = flb_cf_create();
    TEST_ASSERT(cf != NULL);
    cf->entry_file = stream;

    /* Resolve the stream's relative includes using the supplied path. */
    parsed = flb_cf_create_from_file(cf, FLB_TESTS_CONF_PATH "/composition/open_root.yaml");
    if (TEST_CHECK(parsed == cf)) {
        test_composition_property(cf, "flush", "1");
        test_composition_property(cf, "grace", "3");
        TEST_CHECK(mk_list_size(&cf->inputs) == 2);
    }
    cf->entry_file = NULL;
    TEST_CHECK(fclose(stream) == 0);
    flb_cf_destroy(cf);
}

static void test_composition()
{
    struct flb_cf *cf;
    struct flb_cf_section *section;
    struct cfl_variant *value;
    struct mk_list *head;
    int index = 0;

    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/composition/main.yaml", NULL, 0);
    if (!TEST_CHECK(cf != NULL)) {
        return;
    }
    test_composition_property(cf, "flush", "1");
    test_composition_property(cf, "grace", "3");
    test_composition_property(cf, "log_level", "debug");
    test_composition_property(cf, "daemon", "true");
    test_composition_property(cf, "log_file", "second");
    TEST_CHECK(mk_list_size(&cf->inputs) == 2);
    TEST_CHECK(mk_list_size(&cf->outputs) == 2);
    TEST_CHECK(mk_list_size(&cf->others) == 0);
    mk_list_foreach(head, &cf->inputs) {
        section = mk_list_entry(head, struct flb_cf_section, _head_section);
        value = flb_cf_section_property_get(cf, section, "tag");
        if (TEST_CHECK(value != NULL && value->type == CFL_VARIANT_STRING)) {
            TEST_CHECK(strcmp(value->data.as_string, index++ == 0 ? "first" : "second") == 0);
        }
    }
    flb_cf_destroy(cf);

    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/composition/rebinding.yaml", NULL, 0);
    if (TEST_CHECK(cf != NULL)) {
        test_composition_property(cf, "log_file", "first");
        test_composition_property(cf, "log_level", "second");
        flb_cf_destroy(cf);
    }
    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/composition/literal_keys.yaml", NULL, 0);
    if (TEST_CHECK(cf != NULL)) {
        test_composition_property(cf, "<<", "literal");
        test_composition_property(cf, "flush", "9");
        test_composition_property(cf, "grace", "1");
        test_composition_property(cf, "log_file", "1");
        flb_cf_destroy(cf);
    }
    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/composition/root_merge.yaml", NULL, 0);
    if (TEST_CHECK(cf != NULL)) {
        test_composition_property(cf, "flush", "1");
        TEST_CHECK(mk_list_size(&cf->inputs) == 1);
        flb_cf_destroy(cf);
    }
    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/composition/alias_includes.yaml", NULL, 0);
    if (TEST_CHECK(cf != NULL)) {
        test_composition_property(cf, "flush", "5");
        test_composition_property(cf, "grace", "3");
        flb_cf_destroy(cf);
    }
    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/composition/list_alias.yaml", NULL, 0);
    if (TEST_CHECK(cf != NULL)) {
        test_composition_property(cf, "log_file", "list_alias_second.yaml");
        test_composition_property(cf, "log_level", "changed");
        flb_cf_destroy(cf);
    }
    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/composition/precedence.yaml", NULL, 0);
    if (TEST_CHECK(cf != NULL)) {
        if (TEST_CHECK(cf->service != NULL)) {
            TEST_CHECK(cfl_list_size(&cf->service->properties->list) == 3);
        }
        test_composition_property(cf, "flush", "9");
        test_composition_property(cf, "grace", "1");
        test_composition_property(cf, "log_level", "info");
        flb_cf_destroy(cf);
    }
}

static void test_composition_include_order()
{
    struct flb_cf *cf;
    struct flb_cf_section *section;
    struct cfl_variant *value;
    struct mk_list *head;
    char *tags[] = {"before", "first", "second", "third", "after"};
    size_t index = 0;

    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/composition/list_order.yaml", NULL, 0);
    if (!TEST_CHECK(cf != NULL)) {
        return;
    }
    test_composition_property(cf, "log_file", "info");
    test_composition_property(cf, "storage.path", "debug");
    test_composition_property(cf, "log_level", "error");
    TEST_CHECK(mk_list_size(&cf->inputs) == 5);
    mk_list_foreach(head, &cf->inputs) {
        section = mk_list_entry(head, struct flb_cf_section, _head_section);
        value = flb_cf_section_property_get(cf, section, "tag");
        if (TEST_CHECK(value != NULL && value->type == CFL_VARIANT_STRING && index < 5)) {
            TEST_CHECK(strcmp(value->data.as_string, tags[index]) == 0);
        }
        index++;
    }
    flb_cf_destroy(cf);
}

static void test_composition_errors()
{
    char *files[] = {"duplicate", "unresolved", "recursive", "invalid_merge",
                     "invalid_defaults", "open_root"};
    char path[1024];
    FILE *fixture;
    struct flb_cf *cf;
    size_t i;

    for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        snprintf(path, sizeof(path), "%s/composition/%s.yaml", FLB_TESTS_CONF_PATH, files[i]);
        fixture = fopen(path, "rb");
        if (!TEST_CHECK(fixture != NULL)) {
            TEST_MSG("missing fixture: %s", path);
            continue;
        }
        fclose(fixture);
        cf = flb_cf_yaml_create(NULL, path, NULL, 0);
        TEST_CHECK(cf == NULL);
        TEST_MSG("configuration: %s", path);
        if (cf != NULL) {
            flb_cf_destroy(cf);
        }
    }
}

static void test_yaml_version_directive(void)
{
    const unsigned char document[] = "%YAML 1.2\n---\nservice: {}\n";
    yaml_parser_t parser;
    yaml_event_t event;
    struct flb_cf *cf;
    int supported;

    /* Probe the linked parser directly, including distribution backports. */
    TEST_ASSERT(yaml_parser_initialize(&parser));
    yaml_parser_set_input_string(&parser, document, sizeof(document) - 1);
    TEST_ASSERT(yaml_parser_parse(&parser, &event));
    TEST_CHECK(event.type == YAML_STREAM_START_EVENT);
    yaml_event_delete(&event);
    supported = yaml_parser_parse(&parser, &event);
    if (supported) {
        TEST_CHECK(event.type == YAML_DOCUMENT_START_EVENT);
        yaml_event_delete(&event);
    }
    else {
        TEST_CHECK(parser.problem && strcmp(parser.problem, "found incompatible YAML document") == 0);
    }
    yaml_parser_delete(&parser);

    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/composition/yaml_1_2.yaml", NULL, 0);
    TEST_CHECK((cf != NULL) == supported);
    if (cf) {
        test_composition_property(cf, "<<", "literal");
        flb_cf_destroy(cf);
    }
}

static void test_yaml_overlays(void)
{
    struct flb_cf *cf;
    struct flb_cf_section *input;
    struct cfl_variant *metrics;
    struct cfl_variant *value;

    struct cfl_list *head;
    struct cfl_kvpair *pair;
    int headers = 0;

    cf = flb_cf_yaml_create(NULL, FLB_TESTS_CONF_PATH "/overlay/base.yaml", NULL, 0);
    if (!TEST_CHECK(cf != NULL)) {
        return;
    }
    if (!TEST_CHECK(cf->service != NULL && mk_list_size(&cf->inputs) == 3)) {
        goto done;
    }
    test_composition_property(cf, "flush", "10");
    input = mk_list_entry_first(&cf->inputs, struct flb_cf_section, _head_section);
    value = cfl_kvlist_fetch(input->properties, "tag");
    TEST_CHECK(value && value->type == CFL_VARIANT_STRING && !strcmp(value->data.as_string, "after"));
    cfl_list_foreach(head, &input->properties->list) {
        pair = cfl_list_entry(head, struct cfl_kvpair, _head);
        if (strcasecmp(pair->key, "header") == 0) {
            TEST_CHECK(pair->val->type == CFL_VARIANT_STRING &&
                       !strcmp(pair->val->data.as_string, headers == 0 ? "first" : "second"));
            headers++;
        }
    }
    TEST_CHECK(headers == 2);
    value = cfl_kvlist_fetch(cf->service->properties, "telemetry");
    if (!TEST_CHECK(value && value->type == CFL_VARIANT_KVLIST)) {
        goto done;
    }
    metrics = cfl_kvlist_fetch(value->data.as_kvlist, "metrics");
    if (!TEST_CHECK(metrics && metrics->type == CFL_VARIANT_KVLIST)) {
        goto done;
    }
    value = cfl_kvlist_fetch(metrics->data.as_kvlist, "keep");
    TEST_CHECK(value && value->type == CFL_VARIANT_STRING && !strcmp(value->data.as_string, "old"));
    value = cfl_kvlist_fetch(metrics->data.as_kvlist, "update");
    TEST_CHECK(value && value->type == CFL_VARIANT_STRING && !strcmp(value->data.as_string, "last"));
    value = cfl_kvlist_fetch(metrics->data.as_kvlist, "<<");
    TEST_CHECK(value && value->type == CFL_VARIANT_STRING && !strcmp(value->data.as_string, "literal"));
    value = cfl_kvlist_fetch(metrics->data.as_kvlist, "promoted");
    if (TEST_CHECK(value && value->type == CFL_VARIANT_KVLIST)) {
        value = cfl_kvlist_fetch(value->data.as_kvlist, "child");
        TEST_CHECK(value && value->type == CFL_VARIANT_STRING && !strcmp(value->data.as_string, "new"));
    }
    value = cfl_kvlist_fetch(metrics->data.as_kvlist, "collapsed");
    TEST_CHECK(value && value->type == CFL_VARIANT_STRING && !strcmp(value->data.as_string, "scalar"));
    value = cfl_kvlist_fetch(metrics->data.as_kvlist, "items");
    if (TEST_CHECK(value && value->type == CFL_VARIANT_ARRAY && value->data.as_array->entry_count == 1)) {
        value = value->data.as_array->entries[0];
        TEST_CHECK(value->type == CFL_VARIANT_STRING && !strcmp(value->data.as_string, "replaced"));
    }
done:
    flb_cf_destroy(cf);
}

TEST_LIST = {
    { "yaml_overlays", test_yaml_overlays},
    { "yaml_version_directive", test_yaml_version_directive},
    {"entry_stream", test_entry_stream},
    { "composition", test_composition},
    { "composition_entry_stream", test_composition_entry_stream},
    { "composition_include_order", test_composition_include_order},
    { "composition_errors", test_composition_errors},
    { "include_glob", test_include_glob},
    { "include_relative_after_nested", test_include_relative_after_nested},
#ifdef FLB_SYSTEM_WINDOWS
    { "include_hardlink_cycle", test_include_hardlink_cycle},
#endif
    { "basic"    , test_basic},
    { "customs section", test_customs_section},
    { "env_list", test_env_list},
    { "broken_plugin_variant_yaml", test_broken_plugin_variant_yaml},
    { "slist odd", test_slist_odd},
    { "slist even", test_slist_even},
    { "parsers file conf", test_parser_conf},
    { "camel_case_key", test_camel_case_key},
    { "processors", test_processors},
    { "parsers_and_multiline_parsers", test_parsers_and_multiline_parsers},
    { "stream_processor", test_stream_processor},
    { "plugins", test_plugins},
    { "plugins_not_a_list", test_plugins_not_a_list},
    { "plugins_load_error", test_plugins_load_error},
    { "upstream_servers", test_upstream_servers},
    { "extensions_section", test_extensions_section},
    { "other_nested_map_rejected", test_other_nested_map_rejected},
    { "invalid_input_property", test_invalid_property},
    { "caller_owned_error", test_caller_owned_error},
    { 0 }
};
