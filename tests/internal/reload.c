/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_config_format.h>
#include <fluent-bit/flb_lib.h>
#include <fluent-bit/flb_parser.h>
#include <fluent-bit/flb_reload.h>

#include <cfl/cfl.h>
#include <cfl/cfl_variant.h>
#include <cfl/cfl_kvlist.h>

#ifndef FLB_SYSTEM_WINDOWS
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "flb_tests_internal.h"

#define FLB_YAML                 FLB_TESTS_DATA_PATH "/data/reload/yaml/processor.yaml"
#define FLB_YAML_MISSING_INCLUDE FLB_TESTS_DATA_PATH "/data/reload/yaml/missing_include.yaml"
#define FLB_YAML_OAUTH2_NO_VALIDATE FLB_TESTS_DATA_PATH "/data/reload/yaml/oauth2_no_validate.yaml"
#define FLB_CLASSIC              FLB_TESTS_DATA_PATH "/data/reload/fluent-bit.conf"
#define FLB_CLASSIC_PATH         FLB_TESTS_DATA_PATH "/data/reload/"

void test_reconstruct_cf()
{
    struct flb_cf *cf;
    struct flb_cf_section *s_tmp;
    struct flb_cf_section *service;
    struct flb_cf_group *g_tmp;
    struct cfl_variant *ret;
    struct flb_kv *meta;
    struct flb_cf *new_cf;
    int status;


    /* create context */
    cf = flb_cf_create();
    TEST_CHECK(cf != NULL);

    /* create service section */
    service = flb_cf_section_create(cf, "SERVICE", 7);
    TEST_CHECK(service != NULL);

    /* add a property */
    ret = flb_cf_section_property_add(cf, service->properties, "key", 3, "val", 3);
    TEST_CHECK(ret != NULL);

    /* add a property with empty spaces on left/right */
    ret = flb_cf_section_property_add(cf, service->properties, " key ", 5, " val   ", 7);
    TEST_CHECK(ret != NULL);

    /* add an invalid property */
    ret = flb_cf_section_property_add(cf, service->properties, "   ", 3, "", 0);
    TEST_CHECK(ret == NULL);

    /* try to add another 'SERVICE' section, it should return the same one */
    s_tmp = flb_cf_section_create(cf, "SERVICE", 7);
    TEST_CHECK(s_tmp == service);

    /* add a valid section */
    s_tmp = flb_cf_section_create(cf, "INPUT", 5);
    TEST_CHECK(s_tmp != NULL);

    TEST_CHECK(mk_list_size(&cf->inputs) == 1);

    /* add property to the section recently created */
    ret = flb_cf_section_property_add(cf, s_tmp->properties, "key", 3, "val", 3);
    TEST_CHECK(ret != NULL);

    /* groups: add groups to the last section created */
    g_tmp = flb_cf_group_create(cf, s_tmp, "FLUENT GROUP", 12);
    TEST_CHECK(g_tmp != NULL);

    /* add properties to the group */
    ret = flb_cf_section_property_add(cf, g_tmp->properties, "key", 3, "val", 3);
    TEST_CHECK(ret != NULL);

    /* groups: invalid group */
    g_tmp = flb_cf_group_create(cf, s_tmp, "", 0);
    TEST_CHECK(g_tmp == NULL);

    /* Meta commands */
    meta = flb_cf_meta_property_add(cf, "@SET        a=1     ", 20);

    TEST_CHECK(meta != NULL);
    TEST_CHECK(flb_sds_len(meta->key) == 3 && strcmp(meta->key, "SET") == 0);
    TEST_CHECK(flb_sds_len(meta->val) == 3 && strcmp(meta->val, "a=1") == 0);

    /* create new context */
    new_cf = flb_cf_create();
    TEST_CHECK(cf != NULL);

    status = flb_reload_reconstruct_cf(cf, new_cf);
    TEST_CHECK(status == 0);
    TEST_CHECK(new_cf != NULL);

    TEST_CHECK(mk_list_size(&new_cf->inputs) == 1);
    TEST_CHECK(mk_list_size(&new_cf->sections) == 2);
    TEST_CHECK(mk_list_size(&new_cf->metas) == 1);

    printf("\n");
    flb_cf_dump(new_cf);

    /* destroy context */
    flb_cf_destroy(cf);
    flb_cf_destroy(new_cf);
}

/* data/reload/fluent-bit.conf */
void test_reload()
{
    struct flb_cf *cf = NULL;
    struct flb_cf *cf_opts;
    struct flb_cf_section *section;
    struct cfl_variant *ret;
    flb_ctx_t *ctx;
    int status;

    /* create context */
    cf_opts = flb_cf_create();
    TEST_CHECK(cf_opts != NULL);

    /* add a valid section (input) */
    section = flb_cf_section_create(cf_opts, "INPUT", 5);
    TEST_CHECK(section != NULL);

    /* add property to the section recently created */
    ret = flb_cf_section_property_add(cf_opts, section->properties, "name", 0, "dummy", 0);
    TEST_CHECK(ret != NULL);

    TEST_CHECK(mk_list_size(&cf_opts->inputs) == 1);

    ctx = flb_create();
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("flb_create failed");
        exit(EXIT_FAILURE);
    }

    cf = ctx->config->cf_main;

    status = flb_reload_reconstruct_cf(cf_opts, cf);
    TEST_CHECK(status == 0);

    /* Mimic operation like as service_configure() */
    cf = flb_cf_create_from_file(cf, FLB_CLASSIC);
    TEST_CHECK(cf != NULL);

    ctx->config->conf_path = flb_strdup(FLB_CLASSIC_PATH);
    TEST_CHECK(ctx->config->conf_path != NULL);
    ctx->config->conf_path_file = flb_sds_create(FLB_CLASSIC);
    ctx->config->enable_hot_reload = FLB_TRUE;

    status = flb_config_load_config_format(ctx->config, cf);
    TEST_CHECK(status == 0);
    TEST_CHECK(flb_parser_get("reload_test", ctx->config) != NULL);

    /* Start the engine */
    status = flb_start(ctx);
    TEST_CHECK(status == 0);
    TEST_CHECK(mk_list_size(&ctx->config->inputs) == 2);

    sleep(2);

    status = flb_reload(ctx, cf_opts);
    TEST_CHECK(status == 0);
    TEST_MSG("Expected reload status 0, got %d", status);

    sleep(2);

    /* flb context should be replaced with flb_reload() */
    ctx = flb_context_get();

    TEST_CHECK(ctx->config->conf_path != NULL &&
               strcmp(ctx->config->conf_path, FLB_CLASSIC_PATH) == 0);
    TEST_CHECK(flb_parser_get("reload_test", ctx->config) != NULL);
    TEST_CHECK(mk_list_size(&ctx->config->cf_opts->inputs) == 1);
    TEST_CHECK(mk_list_size(&ctx->config->inputs) == 2);

    flb_cf_destroy(cf_opts);

    flb_stop(ctx);
    flb_destroy(ctx);
}

/* data/reload/yaml/processor.yaml */
void test_reload_yaml()
{
    struct flb_cf *cf = NULL;
    struct flb_cf *cf_opts;
    struct flb_cf_section *section;
    struct cfl_variant *ret;
    flb_ctx_t *ctx;
    int status;

    /* create context */
    cf_opts = flb_cf_create();
    TEST_CHECK(cf_opts != NULL);

    /* add a valid section (input) */
    section = flb_cf_section_create(cf_opts, "INPUT", 5);
    TEST_CHECK(section != NULL);

    /* add property to the section recently created */
    ret = flb_cf_section_property_add(cf_opts, section->properties, "name", 0, "dummy", 0);
    TEST_CHECK(ret != NULL);

    TEST_CHECK(mk_list_size(&cf_opts->inputs) == 1);

    ctx = flb_create();
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("flb_create failed");
        exit(EXIT_FAILURE);
    }

    cf = ctx->config->cf_main;

    status = flb_reload_reconstruct_cf(cf_opts, cf);
    TEST_CHECK(status == 0);

    /* Mimic operation like as service_configure() */
    cf = flb_cf_create_from_file(cf, FLB_YAML);
    TEST_CHECK(cf != NULL);

    ctx->config->conf_path_file = flb_sds_create(FLB_YAML);
    ctx->config->enable_hot_reload = FLB_TRUE;

    status = flb_config_load_config_format(ctx->config, cf);
    TEST_CHECK(status == 0);

    /* Start the engine */
    status = flb_start(ctx);
    TEST_CHECK(status == 0);
    TEST_CHECK(mk_list_size(&ctx->config->inputs) == 2);

    sleep(2);

    status = flb_reload(ctx, cf_opts);
    TEST_CHECK(status == 0);

    sleep(2);

    /* flb context should be replaced with flb_reload() */
    ctx = flb_context_get();

    TEST_CHECK(mk_list_size(&ctx->config->cf_opts->inputs) == 1);
    TEST_CHECK(mk_list_size(&ctx->config->inputs) == 2);
    TEST_CHECK(mk_list_size(&ctx->config->filters) == 0);
    TEST_CHECK(mk_list_size(&ctx->config->outputs) == 1);

    flb_cf_destroy(cf_opts);

    flb_stop(ctx);
    flb_destroy(ctx);
}

struct reload_request_test {
    struct flb_reload_request request;
    int completions;
    int result;
    flb_ctx_t *active;
};

static void finish_reload_request(struct flb_reload_request *request, int result)
{
    struct reload_request_test *test = (struct reload_request_test *) request;

    test->completions++;
    test->result = result;
    test->active = flb_context_get();
    fclose(request->file);
    request->file = NULL;
}

static void test_reload_request(void)
{
    struct reload_request_test test = {0};
    struct flb_reload_request *request = &test.request;
    struct flb_reload_request other;
    struct flb_config *config;
    flb_ctx_t *ctx;
    FILE *original;

    ctx = flb_create();
    TEST_ASSERT(ctx != NULL);
    config = ctx->config;
    original = fopen(FLB_CLASSIC, "rb");
    TEST_ASSERT(original != NULL);
    config->hot_reload_config_file = original;
    config->conf_path_file = flb_sds_create(FLB_CLASSIC);
    TEST_ASSERT(config->conf_path_file != NULL);
    config->enable_hot_reload = FLB_FALSE;
    config->hot_reload_succeeded = FLB_TRUE;
    TEST_ASSERT(flb_input(ctx, "dummy", NULL) >= 0);
    TEST_ASSERT(flb_output(ctx, "null", NULL) >= 0);
    TEST_ASSERT(flb_start(ctx) == 0);

    /* A valid pathname must not override the submitted file's missing include. */
    request->path = FLB_YAML;
    request->file = fopen(FLB_YAML_MISSING_INCLUDE, "rb");
    TEST_ASSERT(request->file != NULL);
    request->finish = finish_reload_request;
    other = *request;
    TEST_CHECK(!flb_reload_request_withdraw(NULL, request, FLB_TRUE));
    TEST_CHECK(!flb_reload_request_withdraw(config, NULL, FLB_TRUE));
    TEST_ASSERT(flb_reload_request_submit(config, request) == 0);
    TEST_CHECK(flb_reload_request_submit(config, &other) == -1);
    TEST_CHECK(flb_reload_request_withdraw(config, &other, FLB_TRUE) == FLB_FALSE);
    TEST_CHECK(flb_reload_request_withdraw(config, request, FLB_FALSE) == FLB_FALSE);
    TEST_CHECK(flb_reload_request_withdraw(config, request, FLB_TRUE) == FLB_TRUE);
    TEST_CHECK(test.completions == 0);

    TEST_ASSERT(flb_reload_request_submit(config, request) == 0);
    TEST_ASSERT(flb_reload(ctx, NULL) == FLB_RELOAD_HALTED);
    TEST_CHECK(flb_context_get() == ctx && ctx->status == FLB_LIB_OK);
    TEST_CHECK(config->conf_path_file && strcmp(config->conf_path_file, FLB_CLASSIC) == 0);
    TEST_CHECK(config->hot_reload_config_file == original && ftell(original) == 0);
    TEST_CHECK(config->enable_hot_reload == FLB_FALSE && config->hot_reload_succeeded == FLB_TRUE);
    TEST_CHECK(config->hot_reloading == FLB_FALSE && config->shutdown_by_hot_reloading == FLB_FALSE);
    TEST_CHECK(test.completions == 0);
    TEST_ASSERT(flb_reload_request_withdraw(config, request, FLB_FALSE) == FLB_TRUE);
    TEST_CHECK(flb_reload_request_withdraw(config, request, FLB_TRUE) == FLB_FALSE);
    TEST_CHECK(fclose(request->file) == 0);

    /* Leave the replacement stream at EOF. Reload must rewind it and use
     * these contents without enabling the HTTP server from FLB_YAML. */
    request->file = tmpfile();
    TEST_ASSERT(request->file != NULL);
    TEST_ASSERT(fputs("pipeline:\n"
                      "  inputs: [{name: dummy}]\n"
                      "  outputs: [{name: 'null', match: '*'}]\n", request->file) >= 0);
    TEST_ASSERT(flb_reload_request_submit(config, request) == 0);
    TEST_ASSERT(flb_reload(ctx, NULL) == 0);
    ctx = flb_context_get();
    TEST_ASSERT(ctx != NULL);
    TEST_CHECK(test.completions == 1 && test.result == 0 && test.active == ctx);
    TEST_CHECK(ctx->config->conf_path_file && strcmp(ctx->config->conf_path_file, FLB_YAML) == 0);
#ifdef FLB_HAVE_HTTP_SERVER
    TEST_CHECK(ctx->config->http_server == FLB_FALSE);
#endif
    TEST_CHECK(ctx->config->reload_request == NULL && ctx->config->hot_reloaded_count == 1);
    flb_stop(ctx);
    flb_destroy(ctx);
}

/* data/reload/yaml/missing_include.yaml */
void test_reload_yaml_missing_include()
{
    struct flb_cf *cf = NULL;
    struct flb_cf *cf_opts;
    struct flb_cf_section *section;
    struct cfl_variant *ret;
    flb_ctx_t *ctx;
    int status;

    cf_opts = flb_cf_create();
    TEST_CHECK(cf_opts != NULL);

    section = flb_cf_section_create(cf_opts, "INPUT", 5);
    TEST_CHECK(section != NULL);

    ret = flb_cf_section_property_add(cf_opts, section->properties, "name", 0, "dummy", 0);
    TEST_CHECK(ret != NULL);

    ctx = flb_create();
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("flb_create failed");
        exit(EXIT_FAILURE);
    }

    cf = ctx->config->cf_main;

    status = flb_reload_reconstruct_cf(cf_opts, cf);
    TEST_CHECK(status == 0);

    cf = flb_cf_create_from_file(cf, FLB_YAML);
    TEST_CHECK(cf != NULL);

    ctx->config->conf_path_file = flb_sds_create(FLB_YAML);
    ctx->config->enable_hot_reload = FLB_TRUE;

    status = flb_config_load_config_format(ctx->config, cf);
    TEST_CHECK(status == 0);

    status = flb_start(ctx);
    TEST_CHECK(status == 0);

    flb_sds_destroy(ctx->config->conf_path_file);
    ctx->config->conf_path_file = flb_sds_create(FLB_YAML_MISSING_INCLUDE);

    status = flb_reload(ctx, cf_opts);
    TEST_CHECK(status == FLB_RELOAD_HALTED);

    flb_cf_destroy(cf_opts);

    flb_stop(ctx);
    flb_destroy(ctx);
}

#ifdef FLB_HAVE_TLS
/*
 * A new configuration with oauth2 settings that do not enable oauth2.validate
 * is refused before the running context is stopped.
 */
void test_reload_oauth2_settings_need_validate()
{
    struct flb_cf *cf = NULL;
    struct flb_cf *cf_opts;
    struct flb_cf_section *section;
    struct cfl_variant *ret;
    flb_ctx_t *ctx;
    int status;
    int grace;

    cf_opts = flb_cf_create();
    TEST_CHECK(cf_opts != NULL);

    section = flb_cf_section_create(cf_opts, "INPUT", 5);
    TEST_CHECK(section != NULL);

    ret = flb_cf_section_property_add(cf_opts, section->properties, "name", 0, "dummy", 0);
    TEST_CHECK(ret != NULL);

    ctx = flb_create();
    if (!TEST_CHECK(ctx != NULL)) {
        TEST_MSG("flb_create failed");
        exit(EXIT_FAILURE);
    }

    cf = ctx->config->cf_main;

    status = flb_reload_reconstruct_cf(cf_opts, cf);
    TEST_CHECK(status == 0);

    cf = flb_cf_create_from_file(cf, FLB_YAML);
    TEST_CHECK(cf != NULL);

    ctx->config->conf_path_file = flb_sds_create(FLB_YAML);
    ctx->config->enable_hot_reload = FLB_TRUE;
    ctx->config->ensure_thread_safety_on_hot_reloading = FLB_TRUE;
    grace = ctx->config->grace;

    status = flb_config_load_config_format(ctx->config, cf);
    TEST_CHECK(status == 0);

    status = flb_start(ctx);
    TEST_CHECK(status == 0);

    flb_sds_destroy(ctx->config->conf_path_file);
    ctx->config->conf_path_file = flb_sds_create(FLB_YAML_OAUTH2_NO_VALIDATE);

    status = flb_reload(ctx, cf_opts);
    TEST_CHECK(status == FLB_RELOAD_HALTED);

    /* the running context is kept, with its own shutdown settings */
    TEST_CHECK(flb_context_get() == ctx);
    TEST_CHECK(ctx->config->grace == grace);
    TEST_CHECK(ctx->config->shutdown_by_hot_reloading == FLB_FALSE);
    TEST_CHECK(ctx->config->hot_reloading == FLB_FALSE);

    flb_cf_destroy(cf_opts);

    flb_stop(ctx);
    flb_destroy(ctx);
}
#endif

/* Test hot reload watchdog timeout functionality */
#ifndef FLB_SYSTEM_WINDOWS
void test_reload_watchdog_timeout()
{
    struct flb_cf *cf = NULL;
    struct flb_cf *cf_opts;
    struct flb_cf_section *section;
    struct cfl_variant *ret;
    flb_ctx_t *ctx;
    int status;
    pid_t pid;
    int wstatus;
    
    /* Fork a child process to test the watchdog timeout */
    pid = fork();
    
    if (pid == 0) {
        /* Child process - this will trigger the watchdog and abort */
        
        /* create context */
        cf_opts = flb_cf_create();
        if (!cf_opts) {
            exit(1);
        }
        
        /* add a valid section (input) with hang flag */
        section = flb_cf_section_create(cf_opts, "INPUT", 5);
        if (!section) {
            exit(1);
        }
        
        /* add property to create dummy input */
        ret = flb_cf_section_property_add(cf_opts, section->properties, "name", 0, "dummy", 0);
        if (!ret) {
            exit(1);
        }
        
        /* IMPORTANT: Enable the test hang flag */
        ret = flb_cf_section_property_add(cf_opts, section->properties, 
                                         "test_hang_on_exit", 0, "true", 0);
        if (!ret) {
            exit(1);
        }
        
        /* Set a very fast collection rate (10 times per second) */
        ret = flb_cf_section_property_add(cf_opts, section->properties, 
                                         "rate", 0, "10", 0);
        if (!ret) {
            exit(1);
        }
        
        /* Add an output to ensure the engine runs */
        section = flb_cf_section_create(cf_opts, "OUTPUT", 6);
        if (!section) {
            exit(1);
        }
        
        ret = flb_cf_section_property_add(cf_opts, section->properties, "name", 0, "null", 0);
        if (!ret) {
            exit(1);
        }
        
        ctx = flb_create();
        if (!ctx) {
            exit(1);
        }
        
        cf = ctx->config->cf_main;
        
        ctx->config->enable_hot_reload = FLB_TRUE;
        ctx->config->hot_reload_watchdog_timeout_seconds = 2; /* Short timeout for testing */
        
        status = flb_reload_reconstruct_cf(cf_opts, cf);
        if (status != 0) {
            exit(1);
        }
        
        status = flb_config_load_config_format(ctx->config, cf);
        if (status != 0) {
            exit(1);
        }
        
        /* Start the engine */
        status = flb_start(ctx);
        if (status != 0) {
            exit(1);
        }
        
        /* Give the engine time to start and begin collecting */
        sleep(2);
        
        /* Trigger hot reload - this should hang in dummy collect and trigger watchdog */
        flb_info("[TEST] Triggering hot reload with hanging dummy input...");
        status = flb_reload(ctx, cf_opts);
        
        /* We should never reach here - watchdog should abort */
        flb_error("[TEST] ERROR: Hot reload completed without triggering watchdog!");
        exit(2);
    }
    else if (pid > 0) {
        /* Parent process - wait for child and check it was aborted */
        alarm(10);  /* Set a 10 second timeout for the test itself */
        
        if (waitpid(pid, &wstatus, 0) == -1) {
            TEST_CHECK(0);
            TEST_MSG("waitpid failed");
            return;
        }
        
        alarm(0);  /* Cancel the alarm */
        
        /* Check that the child was terminated by SIGABRT */
        if (WIFSIGNALED(wstatus)) {
            int sig = WTERMSIG(wstatus);
            flb_info("[TEST] Child process terminated by signal %d", sig);
            
            /* We expect SIGABRT (usually signal 6) from abort() */
            TEST_CHECK(sig == SIGABRT);
            TEST_MSG("Expected SIGABRT (%d), got signal %d", SIGABRT, sig);
        }
        else if (WIFEXITED(wstatus)) {
            int exit_code = WEXITSTATUS(wstatus);
            flb_error("[TEST] Child process exited normally with code %d", exit_code);
            TEST_CHECK(0);
            TEST_MSG("Process should have been aborted by watchdog, not exit normally");
        }
        else {
            TEST_CHECK(0);
            TEST_MSG("Unexpected child termination status");
        }
    }
    else {
        TEST_CHECK(0);
        TEST_MSG("fork() failed");
    }
}
#else
void test_reload_watchdog_timeout()
{
    TEST_MSG("skipped on Windows");
}
#endif

TEST_LIST = {
    { "reconstruct_cf" , test_reconstruct_cf},
    { "reload"         , test_reload},
    { "reload_yaml"    , test_reload_yaml},
    { "reload_request", test_reload_request},
    { "reload_yaml_missing_include", test_reload_yaml_missing_include},
#ifdef FLB_HAVE_TLS
    { "reload_oauth2_settings_need_validate", test_reload_oauth2_settings_need_validate},
#endif
    { "reload_watchdog_timeout", test_reload_watchdog_timeout},
    { 0 }
};
