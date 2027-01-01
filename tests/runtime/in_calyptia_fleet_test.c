/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <fluent-bit.h>
#include <fluent-bit/calyptia/calyptia_cache.h>
#include <fluent-bit/calyptia/calyptia_constants.h>
#include "flb_tests_runtime.h"
#include "../../plugins/in_calyptia_fleet/in_calyptia_fleet.h"

#ifdef FLB_SYSTEM_WINDOWS
#include <sddl.h>

#define TEST_FLEET_CONFIG_DIR "C:\\calyptia-fleet"
#else
#define TEST_FLEET_CONFIG_DIR FLEET_DEFAULT_CONFIG_DIR
#endif

flb_sds_t fleet_config_filename(struct flb_in_calyptia_fleet_config *ctx, char *fname);
flb_sds_t time_fleet_config_filename(struct flb_in_calyptia_fleet_config *ctx, time_t t);
extern struct flb_input_plugin in_calyptia_fleet_plugin;

static void test_fleet_input_defaults(void)
{
    struct flb_in_calyptia_fleet_config ctx = {0};
    struct flb_config *config;
    struct mk_list properties;
    struct mk_list *map;

    config = flb_config_init();
    TEST_ASSERT(config != NULL);
    map = flb_config_map_create(config, in_calyptia_fleet_plugin.config_map);
    TEST_ASSERT(map != NULL);
    mk_list_init(&properties);
    TEST_ASSERT(flb_config_map_set(config, &properties, map, &ctx) == 0);
    TEST_CHECK(ctx.follow_symlinks == FLB_TRUE);
#if defined(FLB_SYSTEM_MACOS) || defined(__APPLE__)
    TEST_CHECK(ctx.config_dir && strcmp(ctx.config_dir, "/private/tmp/calyptia-fleet") == 0);
#endif
    flb_config_map_destroy(map);
    flb_config_exit(config);
}

/* Test context structure */
struct test_context {
    struct flb_in_calyptia_fleet_config *ctx;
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

    t_ctx->ctx = flb_calloc(1, sizeof(struct flb_in_calyptia_fleet_config));
    if (!t_ctx->ctx) {
        flb_config_exit(t_ctx->config);
        flb_free(t_ctx);
        return NULL;
    }

    /* Initialize plugin instance for logging */
    t_ctx->ctx->ins = flb_calloc(1, sizeof(struct flb_input_instance));
    if (!t_ctx->ctx->ins) {
        flb_free(t_ctx->ctx);
        flb_config_exit(t_ctx->config);
        flb_free(t_ctx);
        return NULL;
    }

    /* Initialize test values in ctx */
    t_ctx->ctx->api_key = flb_strdup("test_api_key");
    t_ctx->ctx->fleet_id = flb_strdup("test_fleet_id");

    t_ctx->ctx->fleet_name = flb_strdup("test_fleet");
    t_ctx->ctx->machine_id = flb_strdup("test_machine_id");
    t_ctx->ctx->config_dir = TEST_FLEET_CONFIG_DIR;

    t_ctx->ctx->fleet_config_legacy_format = FLB_TRUE;

    return t_ctx;
}

static void cleanup_test_context(struct test_context *t_ctx)
{
    if (!t_ctx) {
        return;
    }

    if (t_ctx->ctx) {
        if (t_ctx->ctx->api_key) flb_free(t_ctx->ctx->api_key);
        if (t_ctx->ctx->fleet_id) flb_free(t_ctx->ctx->fleet_id);

        if (t_ctx->ctx->fleet_name) flb_free(t_ctx->ctx->fleet_name);
        if (t_ctx->ctx->machine_id) flb_free(t_ctx->ctx->machine_id);
        if (t_ctx->ctx->fleet_files_url) flb_free(t_ctx->ctx->fleet_files_url);

        if (t_ctx->ctx->ins) flb_free(t_ctx->ctx->ins);
        flb_free(t_ctx->ctx);
    }

    if (t_ctx->config) {
        /* Destroy the config which will cleanup any remaining instances */
        flb_config_exit(t_ctx->config);
    }

    flb_free(t_ctx);
}

static void test_in_fleet_format() {
    struct test_context *t_ctx = init_test_context();
    TEST_CHECK(t_ctx != NULL);

    /* Ensure we create TOML files by default */
    char expectedValue[CALYPTIA_MAX_DIR_SIZE];
    int ret = sprintf(expectedValue, "%s" PATH_SEPARATOR "%s" PATH_SEPARATOR "%s"
                      PATH_SEPARATOR "test.conf", TEST_FLEET_CONFIG_DIR,
                      t_ctx->ctx->machine_id, t_ctx->ctx->fleet_name);
    TEST_CHECK(ret > 0);

    flb_sds_t value = fleet_config_filename( t_ctx->ctx, "test" );
    TEST_CHECK(value != NULL);
    TEST_MSG("fleet_config_filename expected=%s got=%s", expectedValue, value);
    TEST_CHECK(value && strcmp(value, expectedValue) == 0);
    flb_sds_destroy(value);
    value = NULL;

    /* Ensure we create YAML files if configured to do so */
    t_ctx->ctx->fleet_config_legacy_format = FLB_FALSE;

    ret = sprintf(expectedValue, "%s" PATH_SEPARATOR "%s" PATH_SEPARATOR "%s"
                  PATH_SEPARATOR "test.yaml", TEST_FLEET_CONFIG_DIR,
                  t_ctx->ctx->machine_id, t_ctx->ctx->fleet_name);
    TEST_CHECK(ret > 0);

    value = fleet_config_filename( t_ctx->ctx, "test" );
    TEST_CHECK(value != NULL);
    TEST_MSG("fleet_config_filename expected=%s got=%s", expectedValue, value);
    TEST_CHECK(value && strcmp(value, expectedValue) == 0);
    flb_sds_destroy(value);
    value = NULL;

    cleanup_test_context(t_ctx);
}

static void test_in_fleet_timestamped_config_format(void)
{
    struct test_context *t_ctx;
    char expectedValue[CALYPTIA_MAX_DIR_SIZE];
    flb_sds_t value;
    int ret;

    t_ctx = init_test_context();
    TEST_CHECK(t_ctx != NULL);

    ret = snprintf(expectedValue, sizeof(expectedValue), "%s" PATH_SEPARATOR "%s"
                   PATH_SEPARATOR "%s" PATH_SEPARATOR "123.conf", TEST_FLEET_CONFIG_DIR,
                   t_ctx->ctx->machine_id, t_ctx->ctx->fleet_name);
    TEST_CHECK(ret > 0 && ret < (int) sizeof(expectedValue));

    value = time_fleet_config_filename(t_ctx->ctx, 123);
    TEST_CHECK(value != NULL);
    TEST_MSG("time_fleet_config_filename expected=%s got=%s", expectedValue, value);
    TEST_CHECK(value && strcmp(value, expectedValue) == 0);
    flb_sds_destroy(value);
    value = NULL;

    t_ctx->ctx->fleet_config_legacy_format = FLB_FALSE;

    ret = snprintf(expectedValue, sizeof(expectedValue), "%s" PATH_SEPARATOR "%s"
                   PATH_SEPARATOR "%s" PATH_SEPARATOR "123" PATH_SEPARATOR "config.yaml",
                   TEST_FLEET_CONFIG_DIR, t_ctx->ctx->machine_id, t_ctx->ctx->fleet_name);
    TEST_CHECK(ret > 0 && ret < (int) sizeof(expectedValue));

    value = time_fleet_config_filename(t_ctx->ctx, 123);
    TEST_CHECK(value != NULL);
    TEST_MSG("time_fleet_config_filename expected=%s got=%s", expectedValue, value);
    TEST_CHECK(value && strcmp(value, expectedValue) == 0);
    flb_sds_destroy(value);

    cleanup_test_context(t_ctx);
}

#ifdef FLB_SYSTEM_WINDOWS
static void test_in_fleet_windows_paths(void)
{
    static const struct {
        char *input;
        const char *normalized;
    } absolute[] = {
        {"C:/fleet/./cache", "C:\\fleet\\cache"},
        {"C:\\fleet\\.\\cache\\", "C:\\fleet\\cache"},
        {"C:/", "C:\\"},
        {"\\\\server\\share\\", "\\\\server\\share"},
        {"\\\\server\\share\\.\\cache", "\\\\server\\share\\cache"},
        {"\\\\?\\UNC\\server\\share\\.\\cache", "\\\\server\\share\\cache"}
    };
    struct mk_list properties;
    char *paths[] = {"C:cache", "\\cache", "/cache", "cache"};
    char *traversal[] = {"C:foo\\..\\cache", "C:/fleet/../cache", "\\\\server\\share\\..\\cache"};
    char expected[CALYPTIA_MAX_DIR_SIZE];
    const char *actual;
    DWORD len;
    size_t i;

    flb_kv_init(&properties);
    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        len = GetFullPathNameA(paths[i], sizeof(expected), expected, NULL);
        TEST_ASSERT(len > 0 && len < sizeof(expected));
        TEST_ASSERT(flb_kv_item_set(&properties, "config_dir", paths[i]) != NULL);
        TEST_ASSERT(calyptia_cache_resolve_property(&properties, "config_dir") == 0);
        actual = flb_kv_get_key_value("config_dir", &properties);
        TEST_CHECK(actual && strcmp(actual, expected) == 0);
        TEST_MSG("input=%s expected=%s", paths[i], expected);
        TEST_CHECK(flb_file_resolve_path_safe(paths[i], expected, sizeof(expected), FLB_TRUE) == -1);
    }

    for (i = 0; i < sizeof(absolute) / sizeof(absolute[0]); i++) {
        TEST_ASSERT(flb_kv_item_set(&properties, "external_config_dir", absolute[i].input) != NULL);
        TEST_ASSERT(calyptia_cache_resolve_property(&properties, "external_config_dir") == 0);
        actual = flb_kv_get_key_value("external_config_dir", &properties);
        TEST_CHECK(actual && strcmp(actual, absolute[i].normalized) == 0);
        TEST_MSG("input=%s", absolute[i].input);
        snprintf(expected, sizeof(expected), "%s", absolute[i].input);
        TEST_ASSERT(flb_file_resolve_path_safe(expected, expected, sizeof(expected), FLB_TRUE) == 0);
        TEST_CHECK(strcmp(expected, absolute[i].normalized) == 0);
    }
    for (i = 0; i < sizeof(traversal) / sizeof(traversal[0]); i++) {
        TEST_ASSERT(flb_kv_item_set(&properties, "external_config_dir", traversal[i]) != NULL);
        TEST_CHECK(calyptia_cache_resolve_property(&properties, "external_config_dir") == -1);
        TEST_CHECK(errno == EACCES);
    }
    flb_kv_release(&properties);
}

static void test_in_fleet_windows_cp932_cwd(void)
{
    struct mk_list properties;
    wchar_t original[MAX_PATH];
    char temp[MAX_PATH];
    char root[MAX_PATH];
    char cwd[MAX_PATH];
    const char *actual;
    DWORD length;
    int ret;

    if (GetACP() != 932) {
        TEST_MSG("Requires Windows ANSI code page 932");
        return;
    }
    length = GetCurrentDirectoryW(MAX_PATH, original);
    TEST_ASSERT(length > 0 && length < MAX_PATH);
    length = GetTempPathA(sizeof(temp), temp);
    TEST_ASSERT(length > 0 && length < sizeof(temp));
    TEST_ASSERT(GetTempFileNameA(temp, "flb", 0, root) != 0);
    TEST_ASSERT(DeleteFileA(root) != 0);
    /* U+30BD is encoded as 0x83 0x5c. The second byte is not a separator. */
    ret = snprintf(cwd, sizeof(cwd), "%s\\\x83\x5c", root);
    TEST_ASSERT(ret > 0 && (size_t) ret < sizeof(cwd));
    TEST_ASSERT(CreateDirectoryA(root, NULL) != 0);
    TEST_ASSERT(CreateDirectoryA(cwd, NULL) != 0);
    flb_kv_init(&properties);
    TEST_ASSERT(flb_kv_item_set(&properties, "config_dir", "cache") != NULL);
    TEST_ASSERT(SetCurrentDirectoryA(cwd) != 0);
    ret = calyptia_cache_resolve_property(&properties, "config_dir");
    TEST_ASSERT(SetCurrentDirectoryW(original) != 0);
    TEST_CHECK(ret == 0);
    actual = flb_kv_get_key_value("config_dir", &properties);
    TEST_CHECK(actual && strstr(actual, "\x83\x5c\\cache") != NULL);
    TEST_CHECK(RemoveDirectoryA(cwd) != 0);
    TEST_CHECK(RemoveDirectoryA(root) != 0);
    flb_kv_release(&properties);
}

static int fleet_dacl_protected(HANDLE handle)
{
    PSECURITY_DESCRIPTOR sd;
    SECURITY_DESCRIPTOR_CONTROL control;
    ACE_HEADER *ace;
    BYTE inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    DWORD index;
    DWORD revision;
    DWORD status;
    PACL acl;
    int ret = -1;

    status = GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                             NULL, NULL, &acl, NULL, &sd);
    if (status == ERROR_SUCCESS) {
        if (acl && GetSecurityDescriptorControl(sd, &control, &revision)) {
            ret = (control & SE_DACL_PROTECTED) != 0;
            if (ret) {
                TEST_CHECK(acl->AceCount > 0);
                for (index = 0; index < acl->AceCount; index++) {
                    if (TEST_CHECK(GetAce(acl, index, (void **) &ace))) {
                        TEST_CHECK((ace->AceFlags & inherit) == inherit);
                    }
                }
            }
        }
        LocalFree(sd);
    }
    return ret;
}

static BY_HANDLE_FILE_INFORMATION rejected_cache_parent;

static int reject_cache_parent(HANDLE directory)
{
    BY_HANDLE_FILE_INFORMATION info;

    if (!TEST_CHECK(GetFileInformationByHandle(directory, &info))) {
        return -1;
    }
    if (info.dwVolumeSerialNumber == rejected_cache_parent.dwVolumeSerialNumber &&
        info.nFileIndexHigh == rejected_cache_parent.nFileIndexHigh &&
        info.nFileIndexLow == rejected_cache_parent.nFileIndexLow) {
        return -1;
    }
    return 0;
}

static void test_in_fleet_private_directories(void)
{
    char temp[MAX_PATH];
    char root[MAX_PATH];
    char parent[MAX_PATH];
    char leaf[MAX_PATH];
    char file[MAX_PATH];
    PSECURITY_DESCRIPTOR sd;
    HANDLE directory;
    DWORD len;
    int fd;

    len = GetTempPathA(sizeof(temp), temp);
    TEST_ASSERT(len > 0 && len < sizeof(temp));
    TEST_ASSERT(GetTempFileNameA(temp, "flb", 0, root) != 0);
    TEST_ASSERT(DeleteFileA(root) != 0);
    TEST_ASSERT(strlen(root) + sizeof("\\a\\b\\file") <= sizeof(file));
    snprintf(parent, sizeof(parent), "%s\\a", root);
    snprintf(leaf, sizeof(leaf), "%s\\a\\b", root);
    snprintf(file, sizeof(file), "%s\\a\\b\\file", root);

    /* Isolate creation from the host's policy for ancestors of %TEMP%. */
    sd = calyptia_cache_create_sd();
    TEST_ASSERT(sd != NULL);
    TEST_ASSERT(flb_file_mkdir_safe(root, 0700) == 0);
    directory = flb_file_open_directory_safe(root, 1, READ_CONTROL, NULL, sd);
    TEST_ASSERT(directory != INVALID_HANDLE_VALUE);
    TEST_CHECK(fleet_dacl_protected(directory) == 0);
    TEST_ASSERT(GetFileInformationByHandle(directory, &rejected_cache_parent));
    CloseHandle(directory);

    /* The walk must check the fixture root before creating even the first
     * missing component. The unrestricted retry below must still succeed. */
    directory = flb_file_open_directory_safe(leaf, 1, READ_CONTROL, reject_cache_parent, sd);
    TEST_CHECK(directory == INVALID_HANDLE_VALUE && errno == EACCES);
    if (directory != INVALID_HANDLE_VALUE) {
        CloseHandle(directory);
    }
    TEST_CHECK(GetFileAttributesA(parent) == INVALID_FILE_ATTRIBUTES &&
               GetLastError() == ERROR_FILE_NOT_FOUND);
    TEST_CHECK(GetFileAttributesA(leaf) == INVALID_FILE_ATTRIBUTES);

    directory = flb_file_open_directory_safe(leaf, 1, READ_CONTROL, NULL, sd);
    LocalFree(sd);
    TEST_ASSERT(directory != INVALID_HANDLE_VALUE);
    TEST_CHECK(fleet_dacl_protected(directory) == 1);
    TEST_CHECK(calyptia_cache_handle(directory, 0) == 0);
    CloseHandle(directory);
    directory = flb_file_open_directory_safe(parent, 0, READ_CONTROL, NULL, NULL);
    TEST_ASSERT(directory != INVALID_HANDLE_VALUE);
    TEST_CHECK(fleet_dacl_protected(directory) == 1);
    TEST_CHECK(calyptia_cache_handle(directory, 0) == 0);
    CloseHandle(directory);

    fd = flb_file_open_safe(leaf, "file", O_CREAT | O_EXCL | O_WRONLY, 0600, 0);
    TEST_ASSERT(fd >= 0);
    TEST_CHECK(calyptia_cache_file(fd) == 0);
    _close(fd);
    TEST_CHECK(DeleteFileA(file) != 0);
    TEST_CHECK(RemoveDirectoryA(leaf) != 0);
    TEST_CHECK(RemoveDirectoryA(parent) != 0);
    TEST_CHECK(RemoveDirectoryA(root) != 0);
}

/* Use a synthetic LocalService identity so this test needs no privileges
 * and never changes permissions on an actual file or directory. */
static void test_in_fleet_cache_acl(void)
{
    static const struct {
        const char *descriptor;
        int trusted_leaf;
        int trusted_parent;
    } cases[] = {
        {"O:LSD:(A;;FA;;;LS)(A;;FR;;;WD)", FLB_TRUE, FLB_TRUE},
        {"O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)", FLB_TRUE, FLB_TRUE},
        {"O:BAD:(D;;FW;;;WD)(A;;FA;;;BA)", FLB_TRUE, FLB_TRUE},
        {"O:NSD:(A;;FA;;;LS)", FLB_FALSE, FLB_FALSE},
        {"O:LSD:(A;;FW;;;WD)", FLB_FALSE, FLB_TRUE},
        {"O:LSD:(A;;0x6;;;BU)", FLB_FALSE, FLB_TRUE},   /* Add files and subdirectories */
        {"O:LSD:(A;;0x40;;;BU)", FLB_FALSE, FLB_FALSE}, /* FILE_DELETE_CHILD */
        {"O:LSD:(A;;SD;;;AU)", FLB_FALSE, FLB_FALSE},   /* DELETE */
        {"O:LSD:(A;;WD;;;AU)", FLB_FALSE, FLB_FALSE},   /* WRITE_DAC */
        {"O:LSD:(A;;WO;;;AU)", FLB_FALSE, FLB_FALSE},   /* WRITE_OWNER */
        {"O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
         "D:(A;;FA;;;SY)", FLB_FALSE, FLB_TRUE}         /* TrustedInstaller */
    };
    PSECURITY_DESCRIPTOR sd;
    PSID user;
    PSID owner;
    PACL acl;
    BOOL present;
    BOOL defaulted;
    size_t i;

    TEST_ASSERT(ConvertStringSidToSidA("S-1-5-19", &user));
    TEST_CHECK(!calyptia_trusted_acl(user, NULL, user, 0));
    TEST_CHECK(!calyptia_trusted_acl(user, NULL, user, 1));
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        TEST_ASSERT(ConvertStringSecurityDescriptorToSecurityDescriptorA(
                        cases[i].descriptor, SDDL_REVISION_1, &sd, NULL));
        TEST_ASSERT(GetSecurityDescriptorOwner(sd, &owner, &defaulted));
        TEST_ASSERT(GetSecurityDescriptorDacl(sd, &present, &acl, &defaulted) && present);
        TEST_CHECK(calyptia_trusted_acl(owner, acl, user, 0) == cases[i].trusted_leaf);
        TEST_MSG("leaf descriptor=%s", cases[i].descriptor);
        TEST_CHECK(calyptia_trusted_acl(owner, acl, user, 1) == cases[i].trusted_parent);
        TEST_MSG("descriptor=%s", cases[i].descriptor);
        LocalFree(sd);
    }
    LocalFree(user);
}
#endif

#ifndef FLB_SYSTEM_WINDOWS
static void test_fleet_filesystem_root(void)
{
    struct stat st;
    int readable;
    int private_dir;

    TEST_ASSERT(stat("/", &st) == 0);
    readable = (st.st_uid == 0 || st.st_uid == geteuid()) && !(st.st_mode & 0022);
    private_dir = st.st_uid == geteuid() && (st.st_mode & 0777) == 0700;
    TEST_CHECK(calyptia_cache_directory("/", FLB_FALSE) == (readable ? 0 : -1));
    TEST_CHECK(calyptia_cache_directory("//", FLB_FALSE) == (readable ? 0 : -1));
    TEST_CHECK(calyptia_cache_directory("/", FLB_TRUE) == (private_dir ? 0 : -1));
}
#endif

/* Define test list */
TEST_LIST = {
    {"fleet_input_defaults", test_fleet_input_defaults},
    {"in_calyptia_fleet_format", test_in_fleet_format},
    {"in_calyptia_fleet_timestamped_config_format", test_in_fleet_timestamped_config_format},
#ifdef FLB_SYSTEM_WINDOWS
    {"in_calyptia_fleet_windows_paths", test_in_fleet_windows_paths},
    {"in_calyptia_fleet_windows_cp932_cwd", test_in_fleet_windows_cp932_cwd},
    {"in_calyptia_fleet_private_directories", test_in_fleet_private_directories},
    {"in_calyptia_fleet_cache_acl", test_in_fleet_cache_acl},
#else
    {"in_calyptia_fleet_filesystem_root", test_fleet_filesystem_root},
#endif
    {NULL, NULL}
};
