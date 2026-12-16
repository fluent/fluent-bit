#include <fluent-bit/flb_file.h>
#include <fluent-bit/flb_blob_identity.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_sds.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <fluent-bit/flb_utils.h>
#ifdef FLB_SYSTEM_WINDOWS
#include <io.h>
#else
#include <sys/resource.h>
#include <unistd.h>
#endif

#include "flb_tests_internal.h"
#include "fluent-bit/stream_processor/flb_sp.h"

#define TEXT_FILE    FLB_TESTS_DATA_PATH "/data/file/text_file.txt"
#define EMPTY_FILE    FLB_TESTS_DATA_PATH "/data/file/empty_file.txt"

static void check_equals(flb_sds_t result, const char *expected)
{
    size_t expected_len = strlen(expected);
    size_t result_len = flb_sds_len(result);
    TEST_CHECK(expected_len == result_len);
    TEST_MSG("Expected length: %zu", expected_len);
    TEST_MSG("Actual length:   %zu", result_len);
    TEST_CHECK(memcmp(result, expected, expected_len) == 0);
    TEST_MSG("Expected: %s", expected);
    TEST_MSG("Actual:   %s", result);
}

static void test_file_read_text_file()
{
    flb_sds_t result = flb_file_read(TEXT_FILE);
    /* In Windows, \n is replaced with \r\n by git settings. */
    if (strstr(result, "\r\n") != NULL) {
      check_equals(result, "Some text file\r\n\r\nline 3\r\n\r\nline 5\r\n");
    }
    else {
      check_equals(result, "Some text file\n\nline 3\n\nline 5\n");
    }
    flb_sds_destroy(result);
}

static void test_file_read_empty_file()
{
    flb_sds_t result = flb_file_read(EMPTY_FILE);
    check_equals(result, "");
    flb_sds_destroy(result);
}

static void test_file_read_missing()
{
    flb_sds_t result = flb_file_read(TEXT_FILE ".missing");
    TEST_CHECK(result == NULL);
}

#ifdef FLB_SYSTEM_WINDOWS
static void test_blob_windows_file_id(void)
{
    char directory[MAX_PATH];
    char path[MAX_PATH];
    struct flb_blob_identity identity;
    struct stat st;
    char *buf;
    size_t size;
    int fd;

    TEST_ASSERT(GetTempPathA(sizeof(directory), directory) > 0);
    TEST_ASSERT(GetTempFileNameA(directory, "flb", 0, path) != 0);
    fd = open(path, O_WRONLY | O_BINARY);
    TEST_ASSERT(fd >= 0);
    TEST_ASSERT(write(fd, "a", 1) == 1);
    close(fd);
    fd = flb_blob_file_open(path, FLB_TRUE, &st, &identity);
    TEST_ASSERT(fd >= 0);
    close(fd);
    TEST_ASSERT(identity.file_id_size == 16);
    identity.file_id[15] ^= 1;
    TEST_CHECK(flb_blob_file_read(path, &identity, FLB_TRUE, 0, 1, &buf, &size) == FLB_BLOB_READ_REJECTED);
    TEST_CHECK(flb_blob_file_cleanup(path, NULL, &identity) == -1);
    identity.file_id[15] ^= 1;
    TEST_CHECK(flb_blob_file_cleanup(path, NULL, &identity) == 0);
}

static void test_file_windows_mkdir(void)
{
    char directory[MAX_PATH];
    char path[MAX_PATH];
    DWORD length;

    length = GetTempPathA(sizeof(directory), directory);
    TEST_ASSERT(length > 0 && length < sizeof(directory));
    TEST_ASSERT(GetTempFileNameA(directory, "flb", 0, path) != 0);
    TEST_CHECK(flb_file_mkdir_safe("", 0755) == -1);
    TEST_CHECK(errno == EINVAL);
    TEST_CHECK(flb_file_mkdir_safe(path, 0755) == -1);
    TEST_ASSERT(DeleteFileA(path) != 0);
    TEST_CHECK(flb_file_mkdir_safe(path, 0755) == 0);
    TEST_CHECK(flb_file_mkdir_safe(path, 0755) == 0);
    TEST_CHECK(RemoveDirectoryA(path) != 0);
}

static void test_file_windows_root_join(void)
{
    char directory[MAX_PATH];
    char filename[MAX_PATH];
    char extended_root[MAX_PATH + 8];
    char oversized_root[MAX_PATH + 1];
    char oversized_path[MAX_PATH + 1];
    char *name;
    DWORD length;
    int fd;

    length = GetTempPathA(sizeof(directory), directory);
    TEST_ASSERT(length > 0 && length < sizeof(directory));
    TEST_ASSERT(GetTempFileNameA(directory, "flb", 0, filename) != 0);
    name = strrchr(filename, '\\');
    TEST_ASSERT(name != NULL);
    name++;

    /* GetTempPathA supplies a trailing backslash. */
    fd = flb_file_open_safe(directory, name, O_RDONLY, 0, 0);
    TEST_CHECK(fd >= 0);
    if (fd >= 0) {
        close(fd);
    }
    directory[length - 1] = '/';
    fd = flb_file_open_safe(directory, name, O_RDONLY, 0, 0);
    TEST_CHECK(fd >= 0);
    if (fd >= 0) {
        close(fd);
    }
    directory[length - 1] = '\0';
    fd = flb_file_open_safe(directory, name, O_RDONLY, 0, 0);
    TEST_CHECK(fd >= 0);
    if (fd >= 0) {
        close(fd);
    }

    if (strncmp(directory, "\\\\", 2) == 0) {
        snprintf(extended_root, sizeof(extended_root), "\\\\?\\UNC\\%s", directory + 2);
    }
    else {
        snprintf(extended_root, sizeof(extended_root), "\\\\?\\%s", directory);
    }
    fd = flb_file_open_safe(extended_root, name, O_RDONLY, 0, 0);
    TEST_CHECK(fd >= 0);
    if (fd >= 0) {
        close(fd);
    }
    TEST_CHECK(DeleteFileA(filename) != 0);

    memset(oversized_root, 'a', sizeof(oversized_root) - 1);
    oversized_root[sizeof(oversized_root) - 1] = '\0';
    TEST_CHECK(flb_file_open_safe(oversized_root, "file", O_RDONLY, 0, 0) == -1);
    TEST_CHECK(errno == ENAMETOOLONG);

    memset(oversized_path, 'b', sizeof(oversized_path) - 1);
    oversized_path[sizeof(oversized_path) - 1] = '\0';
    TEST_CHECK(flb_file_open_safe(directory, oversized_path, O_RDONLY, 0, 0) == -1);
    TEST_CHECK(errno == ENAMETOOLONG);

    /* Each component fits alone, but the joined path needs space for its NUL. */
    oversized_root[MAX_PATH - 3] = '\0';
    TEST_CHECK(flb_file_open_safe(oversized_root, "ab", O_RDONLY, 0, 0) == -1);
    TEST_CHECK(errno == ENAMETOOLONG);
    oversized_root[MAX_PATH - 4] = FLB_DIRCHAR;
    TEST_CHECK(flb_file_open_safe(oversized_root, "abc", O_RDONLY, 0, 0) == -1);
    TEST_CHECK(errno == ENAMETOOLONG);
    TEST_CHECK(flb_file_open_safe("", "file", O_RDONLY, 0, 0) == -1);
    TEST_CHECK(errno == EINVAL);
    TEST_CHECK(flb_file_open_safe("C:", "file", O_RDONLY, 0, 0) == -1);
    TEST_CHECK(errno == EINVAL);
    TEST_CHECK(flb_file_open_safe(directory, NULL, O_RDONLY, 0, 0) == -1);
    TEST_CHECK(errno == EINVAL);
}

static void test_file_windows_multibyte_root(void)
{
    char directory[MAX_PATH];
    char root[MAX_PATH];
    char joined_root[MAX_PATH];
    char sibling[MAX_PATH];
    char buffer[8] = {0};
    const char *separators[] = {"", "/", "\\"};
    DWORD length;
    size_t index;
    FILE *stream;

    if (GetACP() != 932) {
        TEST_MSG("Requires Windows ANSI code page 932");
        return;
    }
    length = GetTempPathA(sizeof(directory), directory);
    TEST_ASSERT(length > 0 && length < sizeof(directory));
    TEST_ASSERT(GetTempFileNameA(directory, "flb", 0, root) != 0);
    TEST_ASSERT(DeleteFileA(root) != 0);
    TEST_ASSERT(CreateDirectoryA(root, NULL) != 0);
    snprintf(directory, sizeof(directory), "%s", root);
    /* U+8868 (表) ends in byte 0x5c under code page 932. */
    snprintf(root, sizeof(root), "%s/\x95\x5c", directory);
    TEST_ASSERT(CreateDirectoryA(root, NULL) != 0);
    snprintf(sibling, sizeof(sibling), "%sfile", root);
    stream = fopen(sibling, "wb");
    TEST_ASSERT(stream != NULL);
    TEST_CHECK(fwrite("secret", 1, 6, stream) == 6);
    fclose(stream);

    for (index = 0; index < sizeof(separators) / sizeof(separators[0]); index++) {
        snprintf(joined_root, sizeof(joined_root), "%s%s", root, separators[index]);
        stream = flb_file_fopen_safe(joined_root, "file", "wb", 0);
        TEST_ASSERT(stream != NULL);
        fclose(stream);
        snprintf(joined_root, sizeof(joined_root), "%s/file", root);
        TEST_CHECK(DeleteFileA(joined_root) != 0);
        stream = fopen(sibling, "rb");
        TEST_ASSERT(stream != NULL);
        TEST_CHECK(fread(buffer, 1, sizeof(buffer), stream) == 6);
        TEST_CHECK(strcmp(buffer, "secret") == 0);
        fclose(stream);
    }
    TEST_CHECK(DeleteFileA(sibling) != 0);
    TEST_CHECK(RemoveDirectoryA(root) != 0);
    TEST_CHECK(RemoveDirectoryA(directory) != 0);
}

static void test_file_windows_mutations(void)
{
    char directory[MAX_PATH];
    char root[MAX_PATH];
    char source[MAX_PATH];
    char destination[MAX_PATH];
    char buffer[8] = {0};
    DWORD length;
    FILE *stream;

    length = GetTempPathA(sizeof(directory), directory);
    TEST_ASSERT(length > 0 && length < sizeof(directory));
    TEST_ASSERT(GetTempFileNameA(directory, "flb", 0, root) != 0);
    TEST_ASSERT(DeleteFileA(root) != 0);
    snprintf(source, sizeof(source), "%s/nested/source", root);
    snprintf(destination, sizeof(destination), "%s/nested/destination", root);

    stream = flb_file_fopen_safe(NULL, source, "wb", 0755);
    TEST_ASSERT(stream != NULL);
    TEST_CHECK(fwrite("first", 1, 5, stream) == 5);
    fclose(stream);
    TEST_CHECK(flb_file_fopen_safe(NULL, source, "wx", 0) == NULL);
    TEST_CHECK(errno == EINVAL);
    stream = flb_file_fopen_safe(NULL, source, "ab", 0);
    TEST_ASSERT(stream != NULL);
    TEST_CHECK(fwrite("+", 1, 1, stream) == 1);
    fclose(stream);

    stream = flb_file_fopen_safe(NULL, destination, "wb", 0);
    TEST_ASSERT(stream != NULL);
    fclose(stream);
    TEST_CHECK(flb_file_rename_safe(source, destination) == 0);
    stream = flb_file_fopen_safe(root, "nested/destination", "rb", 0);
    TEST_ASSERT(stream != NULL);
    TEST_CHECK(fread(buffer, 1, sizeof(buffer), stream) == 6);
    TEST_CHECK(strcmp(buffer, "first+") == 0);
    fclose(stream);

    TEST_CHECK(flb_file_open_safe(root, "../escape", O_RDONLY, 0, 0) == -1);
    TEST_CHECK(flb_file_open_safe(root, "/escape", O_RDONLY, 0, 0) == -1);
    TEST_CHECK(flb_file_open_safe(root, "destination:stream", O_RDONLY, 0, 0) == -1);
    TEST_CHECK(flb_file_unlink_safe(destination) == 0);
    stream = flb_file_fopen_safe(NULL, source, "wb", 0);
    TEST_ASSERT(stream != NULL);
    fclose(stream);
    TEST_CHECK(flb_file_remove_tree_safe(root) == 0);
    TEST_CHECK(GetFileAttributesA(root) == INVALID_FILE_ATTRIBUTES);
}

static void test_file_windows_remove_depth(void)
{
    char directory[MAX_PATH];
    char root[MAX_PATH];
    char path[MAX_PATH];
    DWORD length;
    int depth;

    length = GetTempPathA(sizeof(directory), directory);
    TEST_ASSERT(length > 0 && length < sizeof(directory));
    TEST_ASSERT(GetTempFileNameA(directory, "flb", 0, root) != 0);
    TEST_ASSERT(DeleteFileA(root) != 0);
    length = (DWORD) strlen(root);
    TEST_ASSERT(length + 2 * 64 < sizeof(path));
    strcpy(path, root);
    for (depth = 0; depth < 64; depth++) {
        strcat(path, "/d");
    }
    TEST_ASSERT(flb_file_mkdir_safe(path, 0755) == 0);
    TEST_CHECK(flb_file_remove_tree_safe(root) == -1);
    TEST_CHECK(errno == ELOOP);
    TEST_CHECK(GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES);
    TEST_CHECK(RemoveDirectoryA(path) != 0);
    TEST_CHECK(flb_file_remove_tree_safe(root) == 0);
}
#else
/* Probe the actual fixture mount. A runtime profile may deny file handles
 * even on a filesystem that otherwise supports them. */
static int blob_test_open(const char *directory, const char *path, struct stat *st,
                          struct flb_blob_identity *identity)
{
    int fd;

    fd = flb_blob_file_open(path, FLB_FALSE, st, identity);
    if (fd < 0 && (errno == ENOTSUP || errno == EPERM)) {
        fprintf(stderr, "SKIP: stable blob file IDs unavailable in %s (%s)\n",
                directory, strerror(errno));
        TEST_CHECK(unlink(path) == 0);
        TEST_CHECK(rmdir(directory) == 0);
        return 0;
    }
    TEST_ASSERT(fd >= 0);
    close(fd);
    return 1;
}

static void test_blob_file_identity(void)
{
    char template[] = "/tmp/flb-blob-XXXXXX";
    char directory[PATH_MAX];
    char path[PATH_MAX + 32];
    char alias[PATH_MAX + 32];
    struct flb_blob_identity identity;
    struct stat st;
    struct rlimit saved;
    struct rlimit limit;
    enum flb_blob_read_result result;
    int fd;
    char *buf = NULL;
    size_t size = 0;

    TEST_ASSERT(mkdtemp(template) != NULL);
    TEST_ASSERT(realpath(template, directory) != NULL);
    snprintf(path, sizeof(path), "%s/file", directory);
    fd = open(path, O_CREAT | O_WRONLY, 0600);
    TEST_ASSERT(fd >= 0);
    TEST_ASSERT(write(fd, "abcdef", 6) == 6);
    close(fd);

    if (!blob_test_open(directory, path, &st, &identity)) {
        return;
    }
    /* Ordinary access denial is retryable even when links are disallowed. */
    TEST_ASSERT(chmod(path, 0) == 0);
    if (access(path, R_OK) != 0 && errno == EACCES) {
        result = flb_blob_file_read(path, &identity, FLB_TRUE, 0, 6, &buf, &size);
        TEST_CHECK(result == FLB_BLOB_READ_RETRY);
        TEST_CHECK(buf == NULL && size == 0);
    }
    TEST_ASSERT(chmod(path, 0600) == 0);
    snprintf(alias, sizeof(alias), "%s/../file", directory);
    TEST_CHECK(flb_blob_file_read(alias, &identity, FLB_TRUE, 0, 6, &buf, &size) == FLB_BLOB_READ_REJECTED);
    snprintf(alias, sizeof(alias), "%s/file.sent", directory);

    /* Exhaust descriptors for one read, then retry the same registration. */
    TEST_ASSERT(getrlimit(RLIMIT_NOFILE, &saved) == 0);
    limit = saved;
    limit.rlim_cur = 0;
    TEST_ASSERT(setrlimit(RLIMIT_NOFILE, &limit) == 0);
    result = flb_blob_file_read(path, &identity, FLB_TRUE, 2, 5, &buf, &size);
    TEST_ASSERT(setrlimit(RLIMIT_NOFILE, &saved) == 0);
    TEST_CHECK(result == FLB_BLOB_READ_RETRY);
    TEST_CHECK(buf == NULL && size == 0);
    result = flb_blob_file_read(path, &identity, FLB_TRUE, 2, 5, &buf, &size);
    TEST_ASSERT(result == FLB_BLOB_READ_OK);
    TEST_CHECK(size == 3 && memcmp(buf, "cde", 3) == 0);
    flb_free(buf);
    TEST_CHECK(flb_blob_file_read(path, &identity, FLB_TRUE, 0, 7, &buf, &size) == FLB_BLOB_READ_REJECTED);
    TEST_CHECK(flb_blob_file_read(path, &identity, FLB_TRUE, 0, 0, &buf, &size) == FLB_BLOB_READ_REJECTED);

    /* The input restriction survives even when the link targets the same file. */
    TEST_ASSERT(symlink("file", alias) == 0);
    TEST_CHECK(flb_blob_file_read(alias, &identity, FLB_TRUE, 0, 6, &buf, &size) == FLB_BLOB_READ_REJECTED);
    identity.follow_symlinks = FLB_TRUE;
    TEST_CHECK(flb_blob_file_read(alias, &identity, FLB_FALSE, 0, 6, &buf, &size) == FLB_BLOB_READ_REJECTED);
    TEST_CHECK(flb_blob_file_cleanup(alias, NULL, &identity) == -1);
    TEST_CHECK(flb_blob_file_cleanup(path, ".sent", &identity) == -1);
    TEST_CHECK(unlink(alias) == 0);

    /* Keep the original alive to guarantee a distinct inode on the same device. */
    TEST_ASSERT(rename(path, alias) == 0);
    fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    TEST_ASSERT(fd >= 0);
    TEST_ASSERT(write(fd, "ghijkl", 6) == 6);
    TEST_ASSERT(fstat(fd, &st) == 0);
    close(fd);
    TEST_CHECK(st.st_dev == identity.dev && st.st_ino != identity.ino);
    TEST_CHECK(flb_blob_file_read(path, &identity, FLB_TRUE, 0, 6, &buf, &size) == FLB_BLOB_READ_REJECTED);
    TEST_CHECK(flb_blob_file_cleanup(path, NULL, &identity) == -1);
    TEST_CHECK(unlink(path) == 0);
    TEST_ASSERT(rename(alias, path) == 0);

    /* A stale generation must fail even when the device and inode match. */
    TEST_ASSERT(identity.file_id_size > 0);
    identity.file_id[identity.file_id_size - 1] ^= 1;
    TEST_CHECK(flb_blob_file_read(path, &identity, FLB_TRUE, 0, 6, &buf, &size) == FLB_BLOB_READ_REJECTED);
    TEST_CHECK(flb_blob_file_cleanup(path, NULL, &identity) == -1);
    identity.file_id[identity.file_id_size - 1] ^= 1;

    identity.dev++;
    TEST_CHECK(flb_blob_file_read(path, &identity, FLB_TRUE, 0, 6, &buf, &size) == FLB_BLOB_READ_REJECTED);
    TEST_CHECK(flb_blob_file_cleanup(path, NULL, &identity) == -1);
    identity.dev--;
    identity.valid = FLB_FALSE;
    TEST_CHECK(flb_blob_file_read(path, &identity, FLB_TRUE, 0, 6, &buf, &size) == FLB_BLOB_READ_REJECTED);
    TEST_CHECK(flb_blob_file_cleanup(path, NULL, &identity) == -1);
    identity.valid = FLB_TRUE;
    TEST_CHECK(flb_blob_file_cleanup(path, ".sent", &identity) == 0);
    TEST_CHECK(flb_blob_file_cleanup(alias, NULL, &identity) == 0);
    TEST_CHECK(rmdir(directory) == 0);
}

static void test_blob_suffix_collision(void)
{
    char template[] = "/tmp/flb-suffix-XXXXXX";
    char directory[PATH_MAX];
    char path[PATH_MAX + 32];
    char destination[PATH_MAX + 32];
    char staged_path[PATH_MAX + 96];
    char stage[PATH_MAX + 48];
    struct flb_blob_identity identity;
    struct stat original;
    struct stat existing;
    struct stat st;
    int fd;

    TEST_ASSERT(mkdtemp(template) != NULL);
    TEST_ASSERT(realpath(template, directory) != NULL);
    snprintf(path, sizeof(path), "%s/file", directory);
    snprintf(destination, sizeof(destination), "%s/file.sent", directory);
    fd = open(path, O_CREAT | O_WRONLY, 0600);
    TEST_ASSERT(fd >= 0);
    close(fd);
    if (!blob_test_open(directory, path, &original, &identity)) {
        return;
    }
    fd = open(destination, O_CREAT | O_WRONLY, 0600);
    TEST_ASSERT(fd >= 0);
    TEST_ASSERT(fstat(fd, &existing) == 0);
    close(fd);

    /* An unusable staging directory must be removed while still empty. */
    snprintf(stage, sizeof(stage), "%s/.flb-blob-000000000000002a", directory);
    TEST_ASSERT(mkdir(stage, 0700) == 0);
    TEST_ASSERT(chmod(stage, 0755) == 0);
    TEST_CHECK(flb_blob_file_cleanup_stage(path, ".sent", &identity, 42, 1, NULL) == -1);
    TEST_CHECK(lstat(stage, &st) == -1 && errno == ENOENT);
    TEST_CHECK(flb_blob_file_cleanup(path, ".sent", &identity) == -1);
    TEST_CHECK(lstat(path, &st) == 0 && st.st_ino == original.st_ino);
    TEST_CHECK(lstat(destination, &st) == 0 && st.st_ino == existing.st_ino);

    /* A portable restore linked the staged entry back to its original
     * name, then stopped before removing the redundant staged alias. */
    TEST_ASSERT(mkdir(stage, 0700) == 0);
    snprintf(staged_path, sizeof(staged_path), "%s/file", stage);
    TEST_ASSERT(link(path, staged_path) == 0);
    TEST_CHECK(flb_blob_file_cleanup_stage(path, ".sent", &identity, 42, 1, NULL) == 0);
    TEST_CHECK(lstat(stage, &st) == -1 && errno == ENOENT);
    TEST_CHECK(lstat(path, &st) == 0 && st.st_ino == original.st_ino);
    TEST_CHECK(lstat(destination, &st) == 0 && st.st_ino == existing.st_ino);
    TEST_ASSERT(unlink(destination) == 0);

    /* A probe is never a staged source, even after a crash. */
    TEST_ASSERT(mkdir(stage, 0700) == 0);
    snprintf(staged_path, sizeof(staged_path), "%s/.probe", stage);
    TEST_ASSERT(link(path, staged_path) == 0);
    TEST_CHECK(flb_blob_file_cleanup_stage(path, ".sent", &identity, 42, 1, NULL) == 0);
    TEST_CHECK(lstat(path, &st) == 0 && st.st_ino == original.st_ino);
    TEST_CHECK(lstat(destination, &st) == -1 && errno == ENOENT);
    TEST_CHECK(lstat(stage, &st) == -1 && errno == ENOENT);

    /* A matching destination could predate this cleanup. Preserve both names. */
    TEST_ASSERT(link(path, destination) == 0);
    TEST_ASSERT(mkdir(stage, 0700) == 0);
    snprintf(staged_path, sizeof(staged_path), "%s/file", stage);
    TEST_ASSERT(rename(path, staged_path) == 0);
    TEST_CHECK(flb_blob_file_cleanup_stage(path, ".sent", &identity, 42, 1, NULL) == 0);
    TEST_CHECK(lstat(path, &st) == 0 && st.st_ino == original.st_ino);
    TEST_CHECK(unlink(path) == 0);
    TEST_CHECK(lstat(stage, &st) == -1 && errno == ENOENT);
    TEST_CHECK(lstat(destination, &st) == 0 && st.st_ino == original.st_ino);
    TEST_CHECK(unlink(destination) == 0);
    TEST_CHECK(rmdir(directory) == 0);
}

/* Simulate interruption between the move and the staged journal update. */
static int stop_after_move(void *data, uint64_t nonce, int phase,
                           const struct flb_blob_parent_id *stage_id)
{
    struct flb_blob_parent_id *saved = data;

    TEST_CHECK(nonce == 42);
    if (phase == FLB_BLOB_CLEANUP_PREPARED) {
        *saved = *stage_id;
        return 0;
    }
    TEST_CHECK(phase == FLB_BLOB_CLEANUP_STAGED);
    return -1;
}

struct terminal_cleanup {
    const char *directory;
    struct flb_blob_parent_id token;
    int attempts;
};

static int block_first_finish(void *data, uint64_t nonce, int phase,
                              const struct flb_blob_parent_id *stage_id)
{
    struct terminal_cleanup *state = data;

    TEST_CHECK(nonce == 42);
    TEST_CHECK(access(state->directory, F_OK) == 0);
    if (phase == FLB_BLOB_CLEANUP_PREPARED) {
        state->token = *stage_id;
        return 0;
    }
    TEST_CHECK(phase == FLB_BLOB_CLEANUP_FINISHED);
    TEST_CHECK(state->token.size == stage_id->size);
    TEST_CHECK(memcmp(state->token.data, stage_id->data, stage_id->size) == 0);
    state->attempts++;
    return state->attempts == 1 ? -1 : 0;
}

static void test_blob_cleanup_recovery(void)
{
    char template[] = "/tmp/flb-recovery-XXXXXX";
    char directory[PATH_MAX];
    char path[PATH_MAX + 32];
    char destination[PATH_MAX + 32];
    char staged[PATH_MAX + 96];
    char stage_path[PATH_MAX + 48];
    struct terminal_cleanup terminal = {0};
    struct flb_blob_identity identity;
    struct flb_blob_parent_id parent;
    struct flb_blob_parent_id stage = {0};
    struct stat original;
    struct stat successor;
    struct stat st;
    int fd;

    TEST_ASSERT(mkdtemp(template) != NULL);
    TEST_ASSERT(realpath(template, directory) != NULL);
    snprintf(path, sizeof(path), "%s/file", directory);
    snprintf(destination, sizeof(destination), "%s/file.sent", directory);
    snprintf(staged, sizeof(staged), "%s/.flb-blob-000000000000002a/file", directory);
    fd = open(path, O_CREAT | O_WRONLY, 0600);
    TEST_ASSERT(fd >= 0);
    close(fd);
    if (!blob_test_open(directory, path, &original, &identity)) {
        return;
    }
    TEST_ASSERT(flb_blob_parent_identity(path, FLB_FALSE, &parent) == 0);

    /* Reject a replacement. A blocked terminal write must preserve the
     * verified stage until the next pass can retire it. */
    snprintf(stage_path, sizeof(stage_path), "%s/.flb-blob-000000000000002a", directory);
    terminal.directory = stage_path;
    identity.ino++;
    TEST_ASSERT(flb_blob_file_cleanup_journal(path, NULL, &identity, 42, FLB_BLOB_CLEANUP_NEW,
                                              &parent, NULL, block_first_finish, &terminal) ==
                FLB_BLOB_CLEANUP_PENDING);
    TEST_ASSERT(terminal.attempts == 1);
    TEST_CHECK(lstat(stage_path, &st) == 0 && S_ISDIR(st.st_mode));
    TEST_CHECK(flb_blob_file_cleanup_journal(path, NULL, &identity, 42, FLB_BLOB_CLEANUP_PREPARED,
                                             &parent, &terminal.token, block_first_finish, &terminal) == -1);
    TEST_CHECK(terminal.attempts == 2);
    TEST_CHECK(lstat(stage_path, &st) == -1 && errno == ENOENT);
    identity.ino--;
    TEST_CHECK(flb_blob_file_cleanup_journal(path, NULL, &identity, 42, FLB_BLOB_CLEANUP_FINISHED,
                                             &parent, &terminal.token, NULL, NULL) == 0);
    TEST_CHECK(lstat(path, &st) == 0 && st.st_ino == original.st_ino);

    TEST_ASSERT(flb_blob_file_cleanup_journal(path, ".sent", &identity, 42, FLB_BLOB_CLEANUP_NEW,
                                              &parent, NULL, stop_after_move, &stage) ==
                FLB_BLOB_CLEANUP_PENDING);
    TEST_ASSERT(stage.size > 0);

    /* Model a rotation immediately before the move. Recovery must not publish
     * the successor, overwrite an occupied name or trust a different stage. */
    TEST_ASSERT(rename(staged, destination) == 0);
    fd = open(staged, O_CREAT | O_EXCL | O_WRONLY, 0600);
    TEST_ASSERT(fd >= 0);
    TEST_ASSERT(fstat(fd, &successor) == 0);
    close(fd);
    TEST_ASSERT(link(destination, path) == 0);
    TEST_CHECK(flb_blob_file_cleanup_journal(path, NULL, &identity, 42, FLB_BLOB_CLEANUP_STAGED,
                                             &parent, &stage, NULL, NULL) == FLB_BLOB_CLEANUP_PENDING);
    TEST_CHECK(lstat(path, &st) == 0 && st.st_ino == original.st_ino);
    TEST_ASSERT(unlink(path) == 0);
    stage.data[0] ^= 1;
    TEST_CHECK(flb_blob_file_cleanup_journal(path, NULL, &identity, 42, FLB_BLOB_CLEANUP_STAGED,
                                             &parent, &stage, NULL, NULL) == FLB_BLOB_CLEANUP_PENDING);
    TEST_CHECK(lstat(staged, &st) == 0 && st.st_ino == successor.st_ino);
    stage.data[0] ^= 1;
    TEST_CHECK(flb_blob_file_cleanup_journal(path, NULL, &identity, 42, FLB_BLOB_CLEANUP_STAGED,
                                             &parent, &stage, NULL, NULL) == 0);
    TEST_CHECK(lstat(path, &st) == 0 && st.st_ino == successor.st_ino);
    TEST_CHECK(unlink(path) == 0);

    /* A recorded single-link publication can finish without restoring the
     * original name, even if the writer has already reused that name. */
    TEST_ASSERT(rename(destination, path) == 0);
    TEST_ASSERT(flb_blob_file_cleanup_journal(path, ".sent", &identity, 42, FLB_BLOB_CLEANUP_PREPARED,
                                              &parent, NULL, stop_after_move, &stage) ==
                FLB_BLOB_CLEANUP_PENDING);
    TEST_ASSERT(link(staged, destination) == 0);
    fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    TEST_ASSERT(fd >= 0);
    TEST_ASSERT(fstat(fd, &successor) == 0);
    close(fd);
    TEST_CHECK(flb_blob_file_cleanup_journal(path, ".sent", &identity, 42, FLB_BLOB_CLEANUP_PUBLISHING,
                                             &parent, &stage, NULL, NULL) == 0);
    TEST_CHECK(lstat(path, &st) == 0 && st.st_ino == successor.st_ino);
    TEST_CHECK(lstat(destination, &st) == 0 && st.st_ino == original.st_ino);
    TEST_CHECK(unlink(path) == 0);
    TEST_CHECK(unlink(destination) == 0);
    TEST_CHECK(rmdir(directory) == 0);
}

static void test_file_containment(void)
{
    char template[] = "/tmp/flb-file-safe-XXXXXX";
    char directory[PATH_MAX];
    char path[PATH_MAX + 32];
    char other[PATH_MAX + 32];
    char victim[PATH_MAX + 32];
    char content[8] = {0};
    char *buffer;
    size_t size;
    int fd;
    FILE *stream;

    TEST_ASSERT(mkdtemp(template) != NULL);
    TEST_ASSERT(realpath(template, directory) != NULL);
    TEST_CHECK(flb_file_mkdir_safe("", 0700) == -1);
    TEST_CHECK(errno == EINVAL);
    stream = flb_file_fopen_safe(directory, "regular", "w+", 0);
    TEST_ASSERT(stream != NULL);
    TEST_CHECK(fwrite("secret", 1, 6, stream) == 6);
    fclose(stream);
    TEST_CHECK(flb_file_fopen_safe(directory, "regular", "wx", 0) == NULL);
    TEST_CHECK(errno == EINVAL);

    snprintf(path, sizeof(path), "%s/link", directory);
    TEST_CHECK(symlink("regular", path) == 0);
    TEST_CHECK(flb_file_fopen_safe(directory, "link", "w", 0) == NULL);
    TEST_CHECK(flb_utils_read_file_offset_safe(path, 0, 0, &buffer, &size) == -1);
    TEST_ASSERT(flb_utils_read_file_offset(path, 0, 0, &buffer, &size) == 0);
    TEST_CHECK(size == 6);
    TEST_CHECK(memcmp(buffer, "secret", 6) == 0);
    flb_free(buffer);
    TEST_CHECK(unlink(path) == 0);
    TEST_CHECK(symlink("missing", path) == 0);
    TEST_CHECK(flb_file_fopen_safe(directory, "link", "w", 0) == NULL);
    TEST_CHECK(unlink(path) == 0);

    snprintf(other, sizeof(other), "%s-other", directory);
    TEST_ASSERT(mkdir(other, 0700) == 0);
    snprintf(victim, sizeof(victim), "%s-other/victim", directory);
    stream = fopen(victim, "wb");
    TEST_ASSERT(stream != NULL);
    TEST_CHECK(fwrite("secret", 1, 6, stream) == 6);
    fclose(stream);
    TEST_CHECK(symlink(other, path) == 0);
    TEST_CHECK(flb_file_fopen_safe(directory, "link/new/file", "w", 0700) == NULL);
    TEST_CHECK(flb_file_fopen_safe(directory, "../escape", "w", 0700) == NULL);
    TEST_CHECK(flb_file_fopen_safe(directory, other, "w", 0700) == NULL);
    TEST_CHECK(flb_file_mkdir_safe(path, 0700) == -1);
    TEST_CHECK(flb_file_open_safe(directory, "link", O_RDONLY | O_DIRECTORY, 0, 0) == -1);
    snprintf(path, sizeof(path), "%s/link/victim", directory);
    TEST_CHECK(flb_file_unlink_safe(path) == -1);
    stream = fopen(victim, "rb");
    TEST_ASSERT(stream != NULL);
    TEST_CHECK(fread(content, 1, sizeof(content), stream) == 6);
    TEST_CHECK(strcmp(content, "secret") == 0);
    fclose(stream);
    snprintf(other, sizeof(other), "%s/regular", directory);
    TEST_CHECK(flb_file_rename_safe(other, path) == -1);
    snprintf(path, sizeof(path), "%s/link", directory);
    snprintf(other, sizeof(other), "%s-other", directory);
    TEST_CHECK(unlink(path) == 0);
    TEST_CHECK(unlink(victim) == 0);
    TEST_CHECK(rmdir(other) == 0);

    stream = flb_file_fopen_safe(directory, "nested/file", "a+", 0700);
    TEST_ASSERT(stream != NULL);
    fclose(stream);
    snprintf(path, sizeof(path), "%s/nested//file", directory);
    snprintf(other, sizeof(other), "%s///renamed", directory);
    TEST_CHECK(flb_file_rename_safe(path, other) == 0);
    TEST_CHECK(flb_file_unlink_safe(other) == 0);
    snprintf(path, sizeof(path), "%s/nested", directory);
    TEST_CHECK(rmdir(path) == 0);

    snprintf(path, sizeof(path), "%s/fifo", directory);
    TEST_ASSERT(mkfifo(path, 0600) == 0);
    TEST_CHECK(flb_file_open_safe(NULL, path, O_RDONLY, 0, 0) == -1);
    TEST_CHECK(unlink(path) == 0);

    fd = flb_file_open_safe(directory, "regular", O_RDONLY, 0, 0);
    TEST_ASSERT(fd >= 0);
    TEST_CHECK(read(fd, content, sizeof(content)) == 6);
    TEST_CHECK(strcmp(content, "secret") == 0);
    close(fd);
    snprintf(path, sizeof(path), "%s/regular", directory);
    TEST_CHECK(unlink(path) == 0);
    TEST_CHECK(rmdir(directory) == 0);
}
#endif

TEST_LIST = {
#ifdef FLB_SYSTEM_WINDOWS
    { "blob_windows_file_id", test_blob_windows_file_id },
    { "file_windows_mkdir", test_file_windows_mkdir },
    { "file_windows_root_join", test_file_windows_root_join },
    { "file_windows_multibyte_root", test_file_windows_multibyte_root },
    { "file_windows_mutations", test_file_windows_mutations },
    { "file_windows_remove_depth", test_file_windows_remove_depth },
#else
    { "blob_file_identity", test_blob_file_identity },
    { "blob_suffix_collision", test_blob_suffix_collision },
    { "blob_cleanup_recovery", test_blob_cleanup_recovery },
    { "file_containment", test_file_containment },
#endif
    { "file_read_text_file" , test_file_read_text_file},
    { "file_read_empty_file" , test_file_read_empty_file},
    { "file_read_missing" , test_file_read_missing},
    { 0 }
};
