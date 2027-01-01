#include <stdio.h>
#include <string.h>
#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_env.h>
#include <fluent-bit/flb_custom_plugin.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_str.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/calyptia/calyptia_constants.h>
#ifndef FLB_SYSTEM_WINDOWS
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#include "flb_tests_runtime.h"
#include "../../plugins/custom_calyptia/calyptia.h"

const char *flb_input_get_property(const char *key,
                                   struct flb_input_instance *ins);
struct flb_input_instance *flb_input_new(struct flb_config *config,
                                         const char *input, void *data,
                                         int public_only);
void flb_input_instance_destroy(struct flb_input_instance *ins);

flb_sds_t agent_config_filename(struct calyptia *ctx, char *fname);
flb_sds_t get_machine_id(struct calyptia *ctx);

/* Test context structure */
struct test_context {
    struct calyptia *ctx;
    struct flb_input_instance *fleet;
    struct flb_config *config;
};

/* Initialize test context */
static struct test_context *init_test_context()
{
    struct test_context *t_ctx = flb_calloc(1, sizeof(struct test_context));
    if (!t_ctx) {
        return NULL;
    }

    t_ctx->config = flb_config_init();
    if (!t_ctx->config) {
        flb_free(t_ctx);
        return NULL;
    }

    t_ctx->ctx = flb_calloc(1, sizeof(struct calyptia));
    if (!t_ctx->ctx) {
        flb_config_exit(t_ctx->config);
        flb_free(t_ctx);
        return NULL;
    }

    /* Initialize plugin instance for logging */
    t_ctx->ctx->ins = flb_calloc(1, sizeof(struct flb_custom_instance));
    if (!t_ctx->ctx->ins) {
        flb_free(t_ctx->ctx);
        flb_config_exit(t_ctx->config);
        flb_free(t_ctx);
        return NULL;
    }

    mk_list_init(&t_ctx->ctx->ins->net_properties);

    /* Initialize test values in ctx */
    t_ctx->ctx->api_key = flb_strdup("test_api_key");
    t_ctx->ctx->fleet_config_dir = flb_strdup("/test/config/dir");
    t_ctx->ctx->fleet_id = flb_strdup("test_fleet_id");
    t_ctx->ctx->fleet_name = flb_strdup("test_fleet");
    t_ctx->ctx->machine_id = flb_strdup("test_machine_id");
    t_ctx->ctx->fleet_max_http_buffer_size = flb_strdup("1024");
    t_ctx->ctx->fleet_interval_sec = flb_strdup("60");
    t_ctx->ctx->fleet_interval_nsec = flb_strdup("500000000");
    t_ctx->ctx->fleet_config_legacy_format = FLB_TRUE;

    t_ctx->fleet = flb_input_new(t_ctx->config, "calyptia_fleet", NULL, FLB_FALSE);
    if (!t_ctx->fleet) {
        if (t_ctx->ctx->ins) flb_free(t_ctx->ctx->ins);
        flb_free(t_ctx->ctx);
        flb_config_exit(t_ctx->config);
        flb_free(t_ctx);
        return NULL;
    }

    return t_ctx;
}

static void cleanup_test_context(struct test_context *t_ctx)
{
    if (!t_ctx) {
        return;
    }

    if (t_ctx->fleet) {
        /* Input instance cleanup */
        flb_input_instance_destroy(t_ctx->fleet);
    }

    if (t_ctx->ctx) {
        if (t_ctx->ctx->api_key) flb_free(t_ctx->ctx->api_key);
        if (t_ctx->ctx->fleet_config_dir) flb_free(t_ctx->ctx->fleet_config_dir);
        if (t_ctx->ctx->fleet_id) flb_free(t_ctx->ctx->fleet_id);
        if (t_ctx->ctx->fleet_name) flb_free(t_ctx->ctx->fleet_name);
        if (t_ctx->ctx->machine_id) flb_free(t_ctx->ctx->machine_id);
        if (t_ctx->ctx->fleet_max_http_buffer_size) flb_free(t_ctx->ctx->fleet_max_http_buffer_size);
        if (t_ctx->ctx->fleet_interval_sec) flb_free(t_ctx->ctx->fleet_interval_sec);
        if (t_ctx->ctx->fleet_interval_nsec) flb_free(t_ctx->ctx->fleet_interval_nsec);
        if (t_ctx->ctx->ins) flb_free(t_ctx->ctx->ins);
        flb_free(t_ctx->ctx);
    }

    if (t_ctx->config) {
        /* Destroy the config which will cleanup any remaining instances */
        flb_config_exit(t_ctx->config);
    }

    flb_free(t_ctx);
}

void test_set_fleet_input_properties()
{
    struct test_context *t_ctx = init_test_context();
    TEST_CHECK(t_ctx != NULL);

    /* Test setting properties */
    int ret = set_fleet_input_properties(t_ctx->ctx, t_ctx->fleet);
    TEST_CHECK(ret == 0);

    /* Verify properties were set correctly */
    const char *value;

    /* Check api_key */
    value = flb_input_get_property("api_key", t_ctx->fleet);
    TEST_CHECK(value != NULL);
    TEST_MSG("api_key expected=%s got=%s", t_ctx->ctx->api_key, value);
    TEST_CHECK(value && strcmp(value, t_ctx->ctx->api_key) == 0);

    /* Check config_dir */
    value = flb_input_get_property("config_dir", t_ctx->fleet);
    TEST_CHECK(value != NULL);
    TEST_MSG("config_dir expected=%s got=%s", t_ctx->ctx->fleet_config_dir, value);
    TEST_CHECK(value && strcmp(value, t_ctx->ctx->fleet_config_dir) == 0);

    /* Check fleet_id */
    value = flb_input_get_property("fleet_id", t_ctx->fleet);
    TEST_CHECK(value != NULL);
    TEST_MSG("fleet_id expected=%s got=%s", t_ctx->ctx->fleet_id, value);
    TEST_CHECK(value && strcmp(value, t_ctx->ctx->fleet_id) == 0);

    /* Check fleet_name */
    value = flb_input_get_property("fleet_name", t_ctx->fleet);
    TEST_CHECK(value != NULL);
    TEST_MSG("fleet_name expected=%s got=%s", t_ctx->ctx->fleet_name, value);
    TEST_CHECK(value && strcmp(value, t_ctx->ctx->fleet_name) == 0);

    /* Check machine_id */
    value = flb_input_get_property("machine_id", t_ctx->fleet);
    TEST_CHECK(value != NULL);
    TEST_MSG("machine_id expected=%s got=%s", t_ctx->ctx->machine_id, value);
    TEST_CHECK(value && strcmp(value, t_ctx->ctx->machine_id) == 0);

    /* Check max_http_buffer_size */
    value = flb_input_get_property("max_http_buffer_size", t_ctx->fleet);
    TEST_CHECK(value != NULL);
    TEST_MSG("max_http_buffer_size expected=%s got=%s", t_ctx->ctx->fleet_max_http_buffer_size, value);
    TEST_CHECK(value && strcmp(value, t_ctx->ctx->fleet_max_http_buffer_size) == 0);

    /* Check interval_sec */
    value = flb_input_get_property("interval_sec", t_ctx->fleet);
    TEST_CHECK(value != NULL);
    TEST_MSG("interval_sec expected=%s got=%s", t_ctx->ctx->fleet_interval_sec, value);
    TEST_CHECK(value && strcmp(value, t_ctx->ctx->fleet_interval_sec) == 0);

    /* Check interval_nsec */
    value = flb_input_get_property("interval_nsec", t_ctx->fleet);
    TEST_CHECK(value != NULL);
    TEST_MSG("interval_nsec expected=%s got=%s", t_ctx->ctx->fleet_interval_nsec, value);
    TEST_CHECK(value && strcmp(value, t_ctx->ctx->fleet_interval_nsec) == 0);

    ret = set_fleet_input_properties(t_ctx->ctx, NULL);
    TEST_CHECK(ret == -1);

    cleanup_test_context(t_ctx);
}

static struct test_context * update_config_dir(struct test_context * t_ctx, const char* new_config_dir) {
    if (!t_ctx || !new_config_dir) {
        return NULL;
    }

    if (t_ctx->ctx) {
        if (t_ctx->ctx->fleet_config_dir) {
            flb_free(t_ctx->ctx->fleet_config_dir);
        }
        t_ctx->ctx->fleet_config_dir = flb_strdup(new_config_dir);
        return t_ctx;
    }

    cleanup_test_context(t_ctx);
    return NULL;
}

#ifndef FLB_SYSTEM_WINDOWS
static flb_sds_t generate_cached_machine_id(struct test_context *t_ctx)
{
    char cache_dir[] = FLEET_DEFAULT_CONFIG_DIR "-XXXXXX";
    char expected[CALYPTIA_MAX_DIR_SIZE];
    flb_sds_t filename;
    flb_sds_t machine_id;
    flb_sds_t reused_id;

    TEST_ASSERT(mkdtemp(cache_dir) != NULL);
    TEST_ASSERT(update_config_dir(t_ctx, cache_dir) != NULL);
    snprintf(expected, sizeof(expected), "%s/machine-id.conf", cache_dir);
    filename = machine_id_fleet_config_filename(t_ctx->ctx);
    TEST_ASSERT(filename != NULL);
    TEST_CHECK(strcmp(filename, expected) == 0);

    machine_id = get_machine_id(t_ctx->ctx);
    TEST_ASSERT(machine_id != NULL);
    reused_id = get_machine_id(t_ctx->ctx);
    TEST_CHECK(reused_id && strcmp(reused_id, machine_id) == 0);
    flb_sds_destroy(reused_id);

    TEST_CHECK(unlink(expected) == 0);
    TEST_CHECK(rmdir(cache_dir) == 0);
    flb_sds_destroy(filename);
    return machine_id;
}

static void test_calyptia_machine_id_generation(void)
{
    struct test_context *t_ctx = init_test_context();
    const char *value;
    flb_sds_t filename;
    flb_sds_t first_id;
    flb_sds_t second_id;

    /* Verify the default paths without accessing a real agent's cache. */
    TEST_ASSERT(t_ctx != NULL);
    TEST_ASSERT(update_config_dir(t_ctx, FLEET_DEFAULT_CONFIG_DIR) != NULL);
    TEST_ASSERT(set_fleet_input_properties(t_ctx->ctx, t_ctx->fleet) == 0);
    value = flb_input_get_property("config_dir", t_ctx->fleet);
    TEST_CHECK(value && strcmp(value, FLEET_DEFAULT_CONFIG_DIR) == 0);
    filename = machine_id_fleet_config_filename(t_ctx->ctx);
    TEST_CHECK(filename && strcmp(filename, FLEET_DEFAULT_CONFIG_DIR "/machine-id.conf") == 0);
    flb_sds_destroy(filename);

    /* Each private cache should generate and retain its own identity. */
    first_id = generate_cached_machine_id(t_ctx);
    second_id = generate_cached_machine_id(t_ctx);
    TEST_CHECK(strcmp(first_id, second_id) != 0);
    flb_sds_destroy(first_id);
    flb_sds_destroy(second_id);
    cleanup_test_context(t_ctx);
}

static const char machine_id_uuid[] = "00000000-0000-4000-8000-000000000001";
static const char machine_id_digest[] =
    "11e594f481958c10e3015d0bf0447a22f068a8a647f475df15ce2c7ab4b8f3f1";

static void write_machine_id_stage(const char *path, const char *uuid)
{
    int fd;

    TEST_ASSERT(strlen(uuid) == 36);
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    TEST_ASSERT(fd >= 0);
    TEST_ASSERT(write(fd, uuid, 36) == 36);
    TEST_ASSERT(close(fd) == 0);
}

static void check_rejected_machine_id(struct calyptia *ctx, int expected_error)
{
    flb_sds_t machine_id;
    int error;

    /* Stale lock contention must not turn validation failures into timeouts. */
    errno = EAGAIN;
    machine_id = get_machine_id(ctx);
    error = errno;
    TEST_CHECK(machine_id == NULL);
    TEST_CHECK(error == expected_error);
    flb_sds_destroy(machine_id);
}

static void test_calyptia_machine_id_umask(void)
{
    const mode_t masks[] = {0400, 0200};
    char cache_dir[] = FLEET_DEFAULT_CONFIG_DIR "-XXXXXX";
    struct test_context *t_ctx;
    flb_sds_t machine_id;
    flb_sds_t filename;
    struct stat st;
    mode_t previous;
    size_t i;

    TEST_ASSERT(mkdtemp(cache_dir) != NULL);
    t_ctx = init_test_context();
    TEST_ASSERT(t_ctx != NULL);
    TEST_ASSERT(update_config_dir(t_ctx, cache_dir) != NULL);
    filename = machine_id_fleet_config_filename(t_ctx->ctx);
    TEST_ASSERT(filename != NULL);

    for (i = 0; i < sizeof(masks) / sizeof(masks[0]); i++) {
        previous = umask(masks[i]);
        machine_id = get_machine_id(t_ctx->ctx);
        umask(previous);
        TEST_CHECK(machine_id != NULL);
        flb_sds_destroy(machine_id);
        TEST_ASSERT(lstat(filename, &st) == 0);
        TEST_CHECK((st.st_mode & 07777) == 0600);
        TEST_CHECK(unlink(filename) == 0);
    }
    TEST_CHECK(rmdir(cache_dir) == 0);
    flb_sds_destroy(filename);
    cleanup_test_context(t_ctx);
}

static void test_calyptia_machine_id_permissions(void)
{
    const mode_t unsafe[] = {0660, 0602, 0666};
    char cache_dir[] = FLEET_DEFAULT_CONFIG_DIR "-XXXXXX";
    struct test_context *t_ctx;
    flb_sds_t machine_id;
    flb_sds_t filename;
    struct stat st;
    size_t i;

    TEST_ASSERT(mkdtemp(cache_dir) != NULL);
    t_ctx = init_test_context();
    TEST_ASSERT(t_ctx != NULL);
    TEST_ASSERT(update_config_dir(t_ctx, cache_dir) != NULL);
    filename = machine_id_fleet_config_filename(t_ctx->ctx);
    TEST_ASSERT(filename != NULL);
    write_machine_id_stage(filename, machine_id_uuid);

    /* A readable legacy identity only needs directory search permission. */
    TEST_ASSERT(chmod(filename, 0644) == 0);
#if defined(O_PATH) || defined(O_SEARCH)
    TEST_ASSERT(chmod(cache_dir, 0300) == 0);
#endif
    machine_id = get_machine_id(t_ctx->ctx);
    TEST_CHECK(machine_id && strcmp(machine_id, machine_id_digest) == 0);
    flb_sds_destroy(machine_id);

    TEST_ASSERT(chmod(cache_dir, 0755) == 0);
    for (i = 0; i < sizeof(unsafe) / sizeof(unsafe[0]); i++) {
        TEST_ASSERT(chmod(filename, unsafe[i]) == 0);
        check_rejected_machine_id(t_ctx->ctx, EACCES);
        TEST_ASSERT(lstat(filename, &st) == 0);
        TEST_CHECK((st.st_mode & 0777) == unsafe[i]);
    }
    TEST_ASSERT(chmod(filename, 0600) == 0);
    TEST_ASSERT(truncate(filename, 8) == 0);
    check_rejected_machine_id(t_ctx->ctx, EINVAL);
    TEST_CHECK(unlink(filename) == 0);
    TEST_CHECK(rmdir(cache_dir) == 0);
    flb_sds_destroy(filename);
    cleanup_test_context(t_ctx);
}

static void signal_machine_id_reader(void *data)
{
    int *fd = data;

    TEST_CHECK(errno == EWOULDBLOCK || errno == EAGAIN || errno == EACCES);
    TEST_ASSERT(write(*fd, "1", 1) == 1);
}

static void check_busy_machine_id(struct calyptia *ctx, const char *filename, const char *staging)
{
    struct stat published;
    struct stat pending;
    flb_sds_t machine_id;
    int error;

    errno = 0;
    machine_id = get_machine_id(ctx);
    error = errno;
    TEST_CHECK(machine_id == NULL);
    TEST_CHECK(error == EAGAIN);
    flb_sds_destroy(machine_id);
    TEST_ASSERT(lstat(filename, &published) == 0);
    TEST_ASSERT(lstat(staging, &pending) == 0);
    TEST_CHECK(published.st_nlink == 2);
    TEST_CHECK(published.st_dev == pending.st_dev && published.st_ino == pending.st_ino);
}

static void test_calyptia_machine_id_publication(void)
{
    char cache_dir[] = FLEET_DEFAULT_CONFIG_DIR "-XXXXXX";
    char filename[CALYPTIA_MAX_DIR_SIZE];
    char staging[CALYPTIA_MAX_DIR_SIZE];
    struct test_context *t_ctx;
    flb_sds_t machine_id;
    int ready[2];
    int observed[2];
    char marker;
    pid_t pid;
    int status;
    int fd;

    TEST_ASSERT(mkdtemp(cache_dir) != NULL);
    snprintf(filename, sizeof(filename), "%s/machine-id.conf", cache_dir);
    snprintf(staging, sizeof(staging), "%s/.machine-id.%s", cache_dir, machine_id_uuid);
    write_machine_id_stage(staging, machine_id_uuid);

    /* Simulate the portable publisher even on systems with exclusive rename.
     * Keep both names until a reader confirms actual lock contention. */
    TEST_ASSERT(pipe(ready) == 0);
    TEST_ASSERT(pipe(observed) == 0);
    pid = fork();
    TEST_ASSERT(pid >= 0);
    if (pid == 0) {
        close(ready[0]);
        close(observed[1]);
        alarm(15);
        fd = open(staging, O_WRONLY);
        if (fd < 0 || calyptia_machine_id_try_lock(fd, FLB_TRUE) != 0 ||
            link(staging, filename) != 0 || write(ready[1], "1", 1) != 1 ||
            read(observed[0], &marker, 1) != 1) {
            _exit(1);
        }
        _exit(unlink(staging) != 0);
    }

    close(ready[1]);
    close(observed[0]);
    t_ctx = init_test_context();
    TEST_ASSERT(t_ctx != NULL);
    TEST_ASSERT(update_config_dir(t_ctx, cache_dir) != NULL);
    TEST_ASSERT(read(ready[0], &marker, 1) == 1);
    close(ready[0]);

    /* A live publisher must time out without triggering stale-link recovery. */
    check_busy_machine_id(t_ctx->ctx, filename, staging);

    /* On retry the publisher completes only after the first failed lock. */
    t_ctx->ctx->ins->data = &observed[1];
    t_ctx->ctx->on_machine_id_wait = signal_machine_id_reader;
    machine_id = get_machine_id(t_ctx->ctx);
    t_ctx->ctx->on_machine_id_wait = NULL;
    t_ctx->ctx->ins->data = NULL;
    close(observed[1]);
    TEST_CHECK(machine_id && strcmp(machine_id, machine_id_digest) == 0);
    flb_sds_destroy(machine_id);
    TEST_ASSERT(waitpid(pid, &status, 0) == pid);
    TEST_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    /* A persistent second link must still be rejected. */
    snprintf(staging, sizeof(staging), "%s/other", cache_dir);
    TEST_ASSERT(link(filename, staging) == 0);
    machine_id = get_machine_id(t_ctx->ctx);
    TEST_CHECK(machine_id == NULL);
    flb_sds_destroy(machine_id);
    TEST_CHECK(unlink(staging) == 0);
    TEST_CHECK(unlink(filename) == 0);
    TEST_CHECK(rmdir(cache_dir) == 0);
    cleanup_test_context(t_ctx);
}

#ifdef CALYPTIA_HAVE_FLOCK
static void test_calyptia_machine_id_local_publisher(void)
{
    char cache_dir[] = FLEET_DEFAULT_CONFIG_DIR "-XXXXXX";
    char filename[CALYPTIA_MAX_DIR_SIZE];
    char staging[CALYPTIA_MAX_DIR_SIZE];
    struct test_context *t_ctx;
    flb_sds_t machine_id;
    int publisher;
    int reader;

    TEST_ASSERT(mkdtemp(cache_dir) != NULL);
    t_ctx = init_test_context();
    TEST_ASSERT(t_ctx != NULL);
    TEST_ASSERT(update_config_dir(t_ctx, cache_dir) != NULL);
    snprintf(filename, sizeof(filename), "%s/machine-id.conf", cache_dir);
    snprintf(staging, sizeof(staging), "%s/.machine-id.%s", cache_dir, machine_id_uuid);
    write_machine_id_stage(staging, machine_id_uuid);
    publisher = open(staging, O_WRONLY);
    TEST_ASSERT(publisher >= 0);
    TEST_ASSERT(calyptia_machine_id_try_lock(publisher, FLB_TRUE) == 0);
    TEST_ASSERT(link(staging, filename) == 0);

    /* A second context cannot downgrade or release the publisher's lock. */
    alarm(15);
    check_busy_machine_id(t_ctx->ctx, filename, staging);
    alarm(0);
    reader = open(filename, O_RDONLY);
    TEST_ASSERT(reader >= 0);
    TEST_CHECK(calyptia_machine_id_try_lock(reader, FLB_FALSE) != 0);
    TEST_CHECK(close(reader) == 0);

    TEST_ASSERT(unlink(staging) == 0);
    TEST_ASSERT(close(publisher) == 0);
    machine_id = get_machine_id(t_ctx->ctx);
    TEST_CHECK(machine_id && strcmp(machine_id, machine_id_digest) == 0);
    flb_sds_destroy(machine_id);
    TEST_CHECK(unlink(filename) == 0);
    TEST_CHECK(rmdir(cache_dir) == 0);
    cleanup_test_context(t_ctx);
}
#endif

static void test_calyptia_machine_id_recovery(void)
{
    const char invalid_uuid[] = "00000000-0000-3000-8000-000000000001";
    char cache_dir[] = FLEET_DEFAULT_CONFIG_DIR "-XXXXXX";
    char filename[CALYPTIA_MAX_DIR_SIZE];
    char staging[CALYPTIA_MAX_DIR_SIZE];
    char other[CALYPTIA_MAX_DIR_SIZE];
    struct test_context *t_ctx;
    flb_sds_t machine_id;
    struct stat before;
    struct stat after;

    TEST_ASSERT(mkdtemp(cache_dir) != NULL);
    t_ctx = init_test_context();
    TEST_ASSERT(t_ctx != NULL);
    TEST_ASSERT(update_config_dir(t_ctx, cache_dir) != NULL);
    snprintf(filename, sizeof(filename), "%s/machine-id.conf", cache_dir);
    snprintf(staging, sizeof(staging), "%s/.machine-id.%s", cache_dir, machine_id_uuid);
    snprintf(other, sizeof(other), "%s/other", cache_dir);

    /* Simulate a publisher that exited after linkat and before unlinkat. */
    write_machine_id_stage(staging, machine_id_uuid);
    TEST_ASSERT(link(staging, filename) == 0);
    TEST_ASSERT(lstat(filename, &before) == 0 && before.st_nlink == 2);
    machine_id = get_machine_id(t_ctx->ctx);
    TEST_CHECK(machine_id && strcmp(machine_id, machine_id_digest) == 0);
    flb_sds_destroy(machine_id);
    TEST_CHECK(lstat(staging, &after) != 0 && errno == ENOENT);
    TEST_ASSERT(lstat(filename, &after) == 0);
    TEST_CHECK(after.st_nlink == 1);
    TEST_CHECK(before.st_ino == after.st_ino && before.st_dev == after.st_dev);

    /* A matching name alone is insufficient, even with identical contents. */
    TEST_ASSERT(link(filename, other) == 0);
    write_machine_id_stage(staging, machine_id_uuid);
    check_rejected_machine_id(t_ctx->ctx, EINVAL);
    TEST_CHECK(unlink(staging) == 0);
    TEST_CHECK(unlink(other) == 0);
    TEST_CHECK(unlink(filename) == 0);

    /* Only the UUIDv4 format generated by the publisher is recoverable. */
    snprintf(staging, sizeof(staging), "%s/.machine-id.%s", cache_dir, invalid_uuid);
    write_machine_id_stage(staging, invalid_uuid);
    TEST_ASSERT(link(staging, filename) == 0);
    check_rejected_machine_id(t_ctx->ctx, EINVAL);
    TEST_CHECK(unlink(staging) == 0);
    TEST_CHECK(unlink(filename) == 0);
    TEST_CHECK(rmdir(cache_dir) == 0);
    cleanup_test_context(t_ctx);
}

static void test_calyptia_machine_id_short_write(void)
{
    char cache_dir[] = FLEET_DEFAULT_CONFIG_DIR "-XXXXXX";
    struct test_context *t_ctx;
    struct rlimit original;
    struct rlimit limited;
    void (*handler)(int);
    flb_sds_t machine_id;
    flb_sds_t filename;
    struct stat st;

    TEST_ASSERT(mkdtemp(cache_dir) != NULL);
    t_ctx = init_test_context();
    TEST_ASSERT(t_ctx != NULL);
    TEST_ASSERT(update_config_dir(t_ctx, cache_dir) != NULL);

    /* Force a short write on first creation, then restore the process limits. */
    TEST_ASSERT(getrlimit(RLIMIT_FSIZE, &original) == 0);
    limited = original;
    limited.rlim_cur = 8;
    handler = signal(SIGXFSZ, SIG_IGN);
    TEST_ASSERT(handler != SIG_ERR);
    TEST_ASSERT(setrlimit(RLIMIT_FSIZE, &limited) == 0);
    machine_id = get_machine_id(t_ctx->ctx);
    TEST_ASSERT(setrlimit(RLIMIT_FSIZE, &original) == 0);
    TEST_ASSERT(signal(SIGXFSZ, handler) != SIG_ERR);
    TEST_CHECK(machine_id == NULL);
    flb_sds_destroy(machine_id);

    /* No partial identity or staging file should prevent a fresh start. */
    TEST_ASSERT(rmdir(cache_dir) == 0);
    machine_id = get_machine_id(t_ctx->ctx);
    TEST_CHECK(machine_id != NULL);
    flb_sds_destroy(machine_id);
    filename = machine_id_fleet_config_filename(t_ctx->ctx);
    TEST_ASSERT(filename != NULL);
    TEST_ASSERT(lstat(filename, &st) == 0);
    TEST_CHECK(st.st_size == 36);
    TEST_CHECK(st.st_nlink == 1);
    TEST_CHECK((st.st_mode & 0777) == 0600);
    TEST_CHECK(unlink(filename) == 0);
    TEST_CHECK(rmdir(cache_dir) == 0);
    flb_sds_destroy(filename);
    cleanup_test_context(t_ctx);
}
#endif

/* Define test list */
TEST_LIST = {
    {"set_fleet_input_properties", test_set_fleet_input_properties},
#ifndef FLB_SYSTEM_WINDOWS
    {"machine_id_generation", test_calyptia_machine_id_generation},
    {"machine_id_umask", test_calyptia_machine_id_umask},
    {"machine_id_permissions", test_calyptia_machine_id_permissions},
    {"machine_id_publication", test_calyptia_machine_id_publication},
#ifdef CALYPTIA_HAVE_FLOCK
    {"machine_id_local_publisher", test_calyptia_machine_id_local_publisher},
#endif
    {"machine_id_recovery", test_calyptia_machine_id_recovery},
    {"machine_id_short_write", test_calyptia_machine_id_short_write},
#endif
    {NULL, NULL}
};
