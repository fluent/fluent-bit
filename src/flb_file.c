/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2019-2021 The Fluent Bit Authors
 *  Copyright (C) 2015-2018 Treasure Data Inc.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <fluent-bit/flb_file.h>
#include <fluent-bit/flb_blob_identity.h>
#include <fluent-bit/flb_random.h>
#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_log.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_str.h>

#include <inttypes.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifdef FLB_SYSTEM_WINDOWS
#include <io.h>
#else
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#include <linux/fs.h>
#endif

#if defined(O_PATH)
#define FLB_FILE_SEARCH O_PATH
#elif defined(O_SEARCH)
#define FLB_FILE_SEARCH O_SEARCH
#else
#define FLB_FILE_SEARCH O_RDONLY
#endif
#define FLB_FILE_DIRECTORY_FLAGS (FLB_FILE_SEARCH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)

/* Capture a generation from the open descriptor. Device and inode alone
 * may be reused once the last reference to a queued file is closed. */
static int blob_posix_identity(int fd, const struct stat *st, struct flb_blob_identity *id)
{
#if defined(__linux__) && defined(SYS_name_to_handle_at) && defined(AT_EMPTY_PATH)
    struct {
        unsigned int bytes;
        int type;
        unsigned char data[128];
    } handle = {0};
    int mount_id;
    int ret;

    handle.bytes = sizeof(handle.data);
    ret = syscall(SYS_name_to_handle_at, fd, "", &handle, &mount_id, AT_EMPTY_PATH);
#ifdef AT_HANDLE_FID
    /* Some filesystems supply comparison-only handles. We never reopen by ID. */
    if (ret != 0 && errno == EOPNOTSUPP) {
        handle.bytes = sizeof(handle.data);
        ret = syscall(SYS_name_to_handle_at, fd, "", &handle, &mount_id,
                      AT_EMPTY_PATH | AT_HANDLE_FID);
    }
#endif
    if (ret != 0) {
        /* Older kernels may reject the comparison-only flag with EINVAL. */
        if (errno == EINVAL || errno == EOPNOTSUPP || errno == ENOSYS) {
            errno = ENOTSUP;
        }
        return -1;
    }
    if (handle.bytes == 0 || handle.bytes > sizeof(handle.data)) {
        errno = ENOTSUP;
        return -1;
    }
    memcpy(id->file_id, &handle.type, sizeof(handle.type));
    memcpy(id->file_id + sizeof(handle.type), handle.data, handle.bytes);
    id->file_id_size = sizeof(handle.type) + handle.bytes;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__)
    uint64_t generation[3];

    generation[0] = st->st_gen;
#if defined(__APPLE__)
    generation[1] = st->st_birthtimespec.tv_sec;
    generation[2] = st->st_birthtimespec.tv_nsec;
#else
    generation[1] = st->st_birthtim.tv_sec;
    generation[2] = st->st_birthtim.tv_nsec;
#endif
    if (!generation[0] && !generation[1] && !generation[2]) {
        errno = ENOTSUP;
        return -1;
    }
    memcpy(id->file_id, generation, sizeof(generation));
    id->file_id_size = sizeof(generation);
#else
    errno = ENOTSUP;
    return -1;
#endif
    id->dev = st->st_dev;
    id->ino = st->st_ino;
    return 0;
}
#endif

static int blob_identity_matches(const struct flb_blob_identity *expected,
                                 const struct flb_blob_identity *actual)
{
    return expected->dev == actual->dev && expected->ino == actual->ino &&
           expected->file_id_size > 0 && expected->file_id_size == actual->file_id_size &&
           memcmp(expected->file_id, actual->file_id, actual->file_id_size) == 0;
}

int flb_blob_file_open(const char *path, int follow_symlinks, struct stat *st,
                       struct flb_blob_identity *identity)
{
    int fd;
    int saved_errno;
#ifdef FLB_SYSTEM_WINDOWS
    int flags = O_RDONLY | O_BINARY | O_NOINHERIT;
#else
    int flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC;
#endif

    memset(identity, 0, sizeof(*identity));
    if (follow_symlinks) {
        fd = open(path, flags);
    }
    else {
        fd = flb_file_open_safe(NULL, path, flags, 0, 0);
    }
    if (fd < 0) {
        return -1;
    }
    if (fstat(fd, st) != 0) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }
    if (!S_ISREG(st->st_mode) || st->st_size < 0 || (uintmax_t) st->st_size > SIZE_MAX) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
#ifdef FLB_SYSTEM_WINDOWS
    if (flb_blob_identity_from_handle((HANDLE) _get_osfhandle(fd), identity) != 0) {
#else
    if (blob_posix_identity(fd, st, identity) != 0) {
#endif
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }
    identity->follow_symlinks = follow_symlinks;
    identity->valid = 1;
    return fd;
}

/* Read exactly the registered part from the descriptor we just verified. */
enum flb_blob_read_result flb_blob_file_read(const char *path,
                                             const struct flb_blob_identity *identity,
                                             int follow_symlinks, off_t start, off_t end,
                                             char **out_buf, size_t *out_size)
{
    struct flb_blob_identity actual;
    struct stat st;
    int fd;
    size_t size;
    char *buf;
    FILE *fp;

    *out_buf = NULL;
    *out_size = 0;
    if (!identity->valid || start < 0 || end <= start || (uintmax_t) (end - start) >= SIZE_MAX) {
        return FLB_BLOB_READ_REJECTED;
    }
    follow_symlinks = follow_symlinks && identity->follow_symlinks;
    fd = flb_blob_file_open(path, follow_symlinks, &st, &actual);
    if (fd < 0) {
        /* The safe opener rejects links, invalid components and non-regular files. */
        if (errno == ELOOP || errno == ENOTDIR || errno == EISDIR || errno == EINVAL) {
            return FLB_BLOB_READ_REJECTED;
        }
        /* ENOENT and EACCES may be temporary. Retry only with the original identity. */
        return FLB_BLOB_READ_RETRY;
    }
    if (!blob_identity_matches(identity, &actual)) {
        flb_error("[blob] identity mismatch for %s (including generation), expected %" PRIu64 ":%" PRIu64
                  ", found %" PRIu64 ":%" PRIu64,
                  path, identity->dev, identity->ino, actual.dev, actual.ino);
        close(fd);
        return FLB_BLOB_READ_REJECTED;
    }
    /* A truncated registration no longer satisfies the recorded range. */
    if (end > st.st_size) {
        close(fd);
        return FLB_BLOB_READ_REJECTED;
    }
    if (lseek(fd, start, SEEK_SET) != start) {
        close(fd);
        return FLB_BLOB_READ_RETRY;
    }
    fp = fdopen(fd, "rb");
    if (fp == NULL) {
        close(fd);
        return FLB_BLOB_READ_RETRY;
    }
    size = (size_t) (end - start);
    buf = flb_calloc(1, size + 1);
    if (buf == NULL || fread(buf, 1, size, fp) != size) {
        flb_free(buf);
        fclose(fp);
        return FLB_BLOB_READ_RETRY;
    }
    fclose(fp);
    *out_buf = buf;
    *out_size = size;
    return FLB_BLOB_READ_OK;
}

flb_sds_t flb_file_read(const char *path)
{
    long flen;
    FILE *f = NULL;
    flb_sds_t result = NULL;

    f = fopen(path, "rb");
    if (!f) {
        return NULL;
    }

    if (fseek(f, 0, SEEK_END) == -1) {
        goto err;
    }

    flen = ftell(f);
    if (flen < 0) {
        goto err;
    }

    if (fseek(f, 0, SEEK_SET) == -1) {
        goto err;
    }

    result = flb_sds_create_size(flen);
    if (!result) {
        goto err;
    }

    if (flen > 0 && fread(result, flen, 1, f) != 1) {
        goto err;
    }

    result[flen] = 0;
    flb_sds_len_set(result, flen);
    fclose(f);
    return result;

err:
    flb_errno();
    fclose(f);
    if (result) {
        flb_sds_destroy(result);
    }
    return NULL;
}

#ifndef FLB_SYSTEM_WINDOWS
/*
 * Walk from a held directory descriptor. O_NOFOLLOW applies to each component,
 * since checking a pathname and opening it later would race.
 */
int flb_file_open_safe(const char *root, const char *path, int flags,
                       int mode, int mkdir_mode)
{
    char *full_path;
    char *component;
    char *next;
    char *cursor;
    char canonical_root[PATH_MAX];
    char canonical_path[PATH_MAX];
    size_t root_len;
    int dir_fd;
    int next_fd;
    int fd = -1;
    int saved_errno;
    int stat_result;
    struct stat st = {0};

    if (path == NULL || path[0] == '\0' ||
        (root != NULL && path[0] == '/')) {
        errno = EINVAL;
        return -1;
    }

    root_len = root == NULL ? 0 : strlen(root);
    full_path = flb_malloc(root_len + strlen(path) + 2);
    if (full_path == NULL) {
        return -1;
    }
    if (root != NULL) {
        sprintf(full_path, "%s" FLB_PATH_SEPARATOR "%s", root, path);

        /* Check component boundaries, so /root-other is not beneath /root. */
        if (realpath(root, canonical_root) == NULL) {
            goto error;
        }
        root_len = strlen(canonical_root);
        if (realpath(full_path, canonical_path) != NULL &&
            (strncmp(canonical_root, canonical_path, root_len) != 0 ||
             (root_len > 1 && canonical_path[root_len] != '/' &&
              canonical_path[root_len] != '\0'))) {
            errno = EACCES;
            goto error;
        }
    }
    else {
        strcpy(full_path, path);
    }

    /* Validate the whole path before creating directories or opening a file. */
    cursor = full_path;
    while (*cursor != '\0') {
        if ((cursor == full_path || cursor[-1] == '/') && cursor[0] == '.' &&
            cursor[1] == '.' && (cursor[2] == '/' || cursor[2] == '\0')) {
            errno = EINVAL;
            goto error;
        }
        cursor++;
    }
    if (cursor[-1] == '/') {
        errno = EISDIR;
        goto error;
    }

    dir_fd = open(full_path[0] == '/' ? "/" : ".", FLB_FILE_DIRECTORY_FLAGS);
    if (dir_fd < 0) {
        goto error;
    }
    component = full_path;
    while (*component == '/') {
        component++;
    }
    while ((next = strchr(component, '/')) != NULL) {
        *next = '\0';
        next++;
        if (*component != '\0' && strcmp(component, ".") != 0) {
            next_fd = openat(dir_fd, component, FLB_FILE_DIRECTORY_FLAGS);
            if (next_fd < 0 && errno == ENOENT && mkdir_mode != 0) {
                if (mkdirat(dir_fd, component, mkdir_mode) == 0 || errno == EEXIST) {
                    next_fd = openat(dir_fd, component, FLB_FILE_DIRECTORY_FLAGS);
                }
            }
            if (next_fd < 0) {
                goto close_directory;
            }
            close(dir_fd);
            dir_fd = next_fd;
        }
        component = next;
    }

    /* Delay truncation until the descriptor is known to refer to a regular file.
     * Nonblocking open prevents a substituted FIFO from hanging the engine. */
    fd = openat(dir_fd, component, (flags & ~O_TRUNC) | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, mode);
    if (fd >= 0) {
        stat_result = fstat(fd, &st);
        if (stat_result != 0 ||
            ((flags & O_DIRECTORY) ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode))) {
            saved_errno = stat_result != 0 ? errno : EINVAL;
            close(fd);
            fd = -1;
            errno = saved_errno;
        }
        else if ((flags & O_TRUNC) && ftruncate(fd, 0) != 0) {
            saved_errno = errno;
            close(fd);
            fd = -1;
            errno = saved_errno;
        }
    }

close_directory:
    saved_errno = errno;
    close(dir_fd);
    errno = saved_errno;
error:
    saved_errno = errno;
    flb_free(full_path);
    errno = saved_errno;
    return fd;
}
#endif

FILE *flb_file_fopen_safe(const char *root, const char *path, const char *mode,
                          int mkdir_mode)
{
    int flags;
    int fd;
    int saved_errno;
    FILE *stream;

    if (strchr(mode, 'x') != NULL) {
        errno = EINVAL;
        return NULL;
    }
    if (mode[0] == 'a') {
        flags = O_CREAT | O_APPEND;
    }
    else if (mode[0] == 'w') {
        flags = O_CREAT | O_TRUNC;
    }
    else if (mode[0] == 'r') {
        flags = 0;
    }
    else {
        errno = EINVAL;
        return NULL;
    }
    flags |= strchr(mode, '+') != NULL ? O_RDWR : (mode[0] == 'r' ? O_RDONLY : O_WRONLY);
#ifdef FLB_SYSTEM_WINDOWS
    if (strchr(mode, 'b') == NULL) {
        flags |= O_TEXT;
    }
#endif
    fd = flb_file_open_safe(root, path, flags, 0666, mkdir_mode);
    if (fd < 0) {
        return NULL;
    }
    stream = fdopen(fd, mode);
    if (stream == NULL) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
    }
    return stream;
}

#ifndef FLB_SYSTEM_WINDOWS
int flb_file_mkdir_safe(const char *path, int mode)
{
    char *directory;
    int fd;

    if (path == NULL || *path == '\0') {
        errno = EINVAL;
        return -1;
    }
    directory = flb_malloc(strlen(path) + 3);
    if (directory == NULL) {
        return -1;
    }
    sprintf(directory, "%s/.", path);
    fd = flb_file_open_safe(NULL, directory, FLB_FILE_SEARCH | O_DIRECTORY, 0, mode);
    flb_free(directory);
    if (fd < 0) {
        return -1;
    }
    close(fd);
    return 0;
}

static int file_parent_open(const char *path, char **copy, char **name, int follow_symlinks)
{
    char *separator;
    const char *parent;
    int fd;

    *copy = flb_strdup(path);
    if (*copy == NULL) {
        return -1;
    }
    separator = strrchr(*copy, '/');
    if (separator == NULL) {
        parent = ".";
        *name = *copy;
    }
    else {
        *separator = '\0';
        *name = separator + 1;
        while (separator > *copy && separator[-1] == '/') {
            *--separator = '\0';
        }
        parent = separator == *copy ? "/." : *copy;
    }
    if (**name == '\0' || strcmp(*name, ".") == 0 || strcmp(*name, "..") == 0) {
        flb_free(*copy);
        errno = EINVAL;
        return -1;
    }
    if (follow_symlinks) {
        fd = open(parent, FLB_FILE_SEARCH | O_DIRECTORY | O_CLOEXEC);
    }
    else {
        fd = flb_file_open_safe(NULL, parent, FLB_FILE_SEARCH | O_DIRECTORY, 0, 0);
    }
    if (fd < 0) {
        flb_free(*copy);
    }
    return fd;
}

static int blob_parent_id(int fd, struct flb_blob_parent_id *id)
{
    struct flb_blob_identity identity;
    struct stat st;
    uint64_t key[2];

    if (fstat(fd, &st) != 0 || blob_posix_identity(fd, &st, &identity) != 0) {
        return -1;
    }
    key[0] = identity.dev;
    key[1] = identity.ino;
    memcpy(id->data, key, sizeof(key));
    memcpy(id->data + sizeof(key), identity.file_id, identity.file_id_size);
    id->size = sizeof(key) + identity.file_id_size;
    return 0;
}

int flb_blob_parent_identity(const char *path, int follow_symlinks,
                             struct flb_blob_parent_id *id)
{
    char *copy;
    char *name;
    int fd;
    int ret;
    int saved_errno;

    fd = file_parent_open(path, &copy, &name, follow_symlinks);
    if (fd < 0) {
        return -1;
    }
    ret = blob_parent_id(fd, id);
    saved_errno = errno;
    close(fd);
    flb_free(copy);
    errno = saved_errno;
    return ret;
}

static int blob_directory_matches(int fd, const struct flb_blob_parent_id *expected)
{
    struct flb_blob_parent_id actual;

    return blob_parent_id(fd, &actual) == 0 && actual.size == expected->size &&
           memcmp(actual.data, expected->data, actual.size) == 0;
}

/* A temporary inability to check an entry is distinct from a known mismatch. */
static int blob_entry_matches(int parent, const char *name, const struct flb_blob_identity *id)
{
    struct flb_blob_identity actual;
    struct stat st;
    int fd;
    int match = -1;

    if (fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return errno == ENOENT ? 0 : -1;
    }
    if (!S_ISREG(st.st_mode) || st.st_dev != id->dev || st.st_ino != id->ino) {
        return 0;
    }

    fd = openat(parent, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return errno == ELOOP ? 0 : -1;
    }
    if (fstat(fd, &st) == 0 && blob_posix_identity(fd, &st, &actual) == 0) {
        match = S_ISREG(st.st_mode) && blob_identity_matches(id, &actual);
    }
    close(fd);
    return match;
}

static int blob_rename_exclusive(int from, const char *name, int to, const char *destination)
{
#if defined(__linux__) && defined(SYS_renameat2) && defined(RENAME_NOREPLACE)
    return syscall(SYS_renameat2, from, name, to, destination, RENAME_NOREPLACE);
#elif defined(__APPLE__) && defined(RENAME_EXCL)
    return renameatx_np(from, name, to, destination, RENAME_EXCL);
#else
    errno = ENOTSUP;
    return -1;
#endif
}

static int blob_rename_unsupported(void)
{
    return errno == ENOSYS || errno == EINVAL || errno == ENOTSUP || errno == EOPNOTSUPP;
}

/* Restore without replacing a file that appeared after staging. */
static int blob_restore(int stage, int parent, const char *name)
{
    struct stat staged;
    struct stat restored;

    if (blob_rename_exclusive(stage, name, parent, name) == 0) {
        return 0;
    }
    if (blob_rename_unsupported() && linkat(stage, name, parent, name, 0) == 0) {
        return unlinkat(stage, name, 0);
    }

    /* A previous restore may have linked the entry before stopping. Compare
     * the live entries, since a rotated successor has its own identity. */
    if (errno != EEXIST ||
        fstatat(stage, name, &staged, AT_SYMLINK_NOFOLLOW) != 0 ||
        fstatat(parent, name, &restored, AT_SYMLINK_NOFOLLOW) != 0 ||
        staged.st_dev != restored.st_dev || staged.st_ino != restored.st_ino) {
        return -1;
    }
    return unlinkat(stage, name, 0);
}

/* The portable fallback must be able to restore the original before moving it. */
static int blob_stage_source(int parent, int stage, const char *name, const char *probe,
                             const struct flb_blob_identity *identity)
{
    if (blob_rename_exclusive(parent, name, stage, name) == 0) {
        return 0;
    }
    if (!blob_rename_unsupported() || linkat(parent, name, stage, probe, 0) != 0 ||
        unlinkat(stage, probe, 0) != 0 || blob_entry_matches(parent, name, identity) != 1) {
        return -1;
    }
    return renameat(parent, name, stage, name);
}

/*
 * POSIX has no conditional unlink by inode. Move the entry into a private
 * directory on the same filesystem and verify it again before removing it.
 * Keep both directories pinned, even if an ancestor is renamed concurrently.
 */
int flb_blob_file_cleanup_journal(const char *path, const char *suffix,
                                  const struct flb_blob_identity *identity,
                                  uint64_t nonce, int phase,
                                  const struct flb_blob_parent_id *parent_id,
                                  const struct flb_blob_parent_id *stage_id,
                                  flb_blob_stage_callback mark_stage, void *data)
{
    struct flb_blob_parent_id token;
    char *copy;
    char *name;
    char *destination = NULL;
    char directory[48];
    const char *probe;
    struct stat st;
    int parent;
    int stage;
    int match;
    int preparing;
    int created = 0;
    int moved = 0;
    int ret = FLB_BLOB_CLEANUP_PENDING;

    preparing = phase == FLB_BLOB_CLEANUP_NEW || phase == FLB_BLOB_CLEANUP_PREPARED;
    if (!identity->valid || path == NULL || (suffix && strchr(suffix, '/')) ||
        (phase == FLB_BLOB_CLEANUP_PREPARED && (!parent_id || !mark_stage)) ||
        (phase == FLB_BLOB_CLEANUP_PUBLISHING && (!parent_id || !stage_id || !suffix)) ||
        (phase == FLB_BLOB_CLEANUP_FINISHED && (!parent_id || !stage_id))) {
        return -1;
    }
    parent = file_parent_open(path, &copy, &name, identity->follow_symlinks);
    if (parent < 0) {
        return errno == EINVAL || errno == ELOOP ? -1 : FLB_BLOB_CLEANUP_PENDING;
    }
    if (parent_id && !blob_directory_matches(parent, parent_id)) {
        goto done;
    }
    if (suffix && phase != FLB_BLOB_CLEANUP_FINISHED) {
        destination = flb_malloc(strlen(name) + strlen(suffix) + 1);
        if (destination == NULL) {
            goto done;
        }
        sprintf(destination, "%s%s", name, suffix);
    }

    snprintf(directory, sizeof(directory), ".flb-blob-%016" PRIx64, nonce);
    if (preparing && !stage_id) {
        if (mkdirat(parent, directory, 0700) != 0) {
            /* An interruption after mkdir but before recording the token can
             * leave only an empty directory. Never adopt existing contents. */
            if (errno != EEXIST || phase != FLB_BLOB_CLEANUP_PREPARED ||
                fstatat(parent, directory, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
                !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0077) ||
                unlinkat(parent, directory, AT_REMOVEDIR) != 0 ||
                mkdirat(parent, directory, 0700) != 0) {
                goto done;
            }
        }
        created = 1;
    }
    stage = openat(parent, directory, FLB_FILE_DIRECTORY_FLAGS);
    if (stage < 0) {
        /* Only a completed move can leave an absent stage in the recorded parent. */
        if (!preparing && parent_id && errno == ENOENT) {
            ret = 0;
        }
        if (!created) {
            goto done;
        }
        goto release_stage;
    }
    if (stage_id && !blob_directory_matches(stage, stage_id)) {
        close(stage);
        goto done;
    }
    if (fstat(stage, &st) != 0) {
        goto release_stage;
    }
    if (st.st_uid != geteuid() || (st.st_mode & 0077)) {
        ret = -1;
        goto release_stage;
    }

    if (phase == FLB_BLOB_CLEANUP_FINISHED) {
        /* A completed action may only retire its verified empty directory. */
        ret = 0;
        goto release_stage;
    }

    probe = strcmp(name, ".probe") == 0 ? ".probe2" : ".probe";
    if (!created && blob_entry_matches(stage, probe, identity) == 1 &&
        unlinkat(stage, probe, 0) != 0) {
        goto release_stage;
    }
    if (fstatat(stage, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno != ENOENT) {
            goto release_stage;
        }
        if (!preparing) {
            ret = 0;
            goto release_stage;
        }

        /* Record which private directory this operation created before a
         * rename can move a rotated successor into it. */
        if (created && mark_stage) {
            if (blob_parent_id(stage, &token) != 0 ||
                mark_stage(data, nonce, FLB_BLOB_CLEANUP_PREPARED, &token) != 0) {
                goto release_stage;
            }
            stage_id = &token;
        }
        /* Avoid moving anything on a known collision. The final publication
         * still uses a no-replace operation in case a name appears later. */
        if (destination) {
            if (fstatat(parent, destination, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                ret = -1;
                goto release_stage;
            }
            if (errno != ENOENT) {
                goto release_stage;
            }
        }
        match = blob_entry_matches(parent, name, identity);
        if (match != 1) {
            if (match == 0) {
                ret = -1;
            }
            goto release_stage;
        }
        if (blob_stage_source(parent, stage, name, probe, identity) != 0) {
            goto release_stage;
        }
        moved = 1;
    }
    else if (created) {
        /* Nothing should already occupy the source slot of a fresh stage. */
        goto release_stage;
    }
    /* Restore a rotated entry immediately, even when a journal writer
     * would block the next phase. PREPARED already identifies the stage. */
    match = blob_entry_matches(stage, name, identity);
    if (match == 1 && preparing && mark_stage) {
        if (mark_stage(data, nonce, FLB_BLOB_CLEANUP_STAGED, stage_id) != 0) {
            goto release_stage;
        }
        /* Recheck after the potentially blocking journal write. */
        match = blob_entry_matches(stage, name, identity);
    }
    if (match != 1) {
        /* Retry an inconclusive check. A legacy journal cannot prove who
         * moved a different entry into this directory. */
        if ((match < 0 && stage_id) || (!moved && !stage_id)) {
            goto release_stage;
        }
        goto restore;
    }

    if (!destination) {
        goto remove_entry;
    }
    if (phase == FLB_BLOB_CLEANUP_PUBLISHING) {
        match = blob_entry_matches(parent, destination, identity);
        if (match < 0) {
            goto release_stage;
        }
        if (match == 1) {
            goto remove_entry;
        }
    }
    if (blob_rename_exclusive(stage, name, parent, destination) == 0) {
        ret = 0;
        goto release_stage;
    }
    if (!blob_rename_unsupported()) {
        goto restore;
    }

    /* Only a single-link source proves a matching destination cannot be a
     * hard link that predates this publication. Preserve ambiguous aliases. */
    if (stage_id && mark_stage && phase != FLB_BLOB_CLEANUP_PUBLISHING) {
        if (fstatat(stage, name, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
            (st.st_nlink == 1 &&
             mark_stage(data, nonce, FLB_BLOB_CLEANUP_PUBLISHING, stage_id) != 0)) {
            goto release_stage;
        }
    }
    if (linkat(stage, name, parent, destination, 0) != 0) {
        goto restore;
    }

remove_entry:
    if (unlinkat(stage, name, 0) == 0) {
        ret = 0;
        goto release_stage;
    }
    if (stage_id) {
        goto release_stage;
    }

restore:
    if (blob_restore(stage, parent, name) != 0) {
        flb_error("[blob] could not restore %s, retained in %s/%s", path, directory, name);
    }
    else {
        ret = moved ? -1 : 0;
    }
release_stage:
    /* Save even a pre-move rejection before removing its empty stage. A
     * PREPARED record must never outlive the directory it identifies. */
    if (ret != FLB_BLOB_CLEANUP_PENDING && phase != FLB_BLOB_CLEANUP_FINISHED &&
        stage_id && mark_stage &&
        mark_stage(data, nonce, FLB_BLOB_CLEANUP_FINISHED, stage_id) != 0) {
        ret = FLB_BLOB_CLEANUP_PENDING;
    }
    if (stage >= 0) {
        close(stage);
    }
    if (ret == FLB_BLOB_CLEANUP_PENDING && stage_id) {
        goto done;
    }
    if (unlinkat(parent, directory, AT_REMOVEDIR) != 0 && errno != ENOENT) {
        ret = FLB_BLOB_CLEANUP_PENDING;
    }
done:
    flb_free(destination);
    flb_free(copy);
    close(parent);
    return ret;
}

int flb_blob_file_cleanup_stage(const char *path, const char *suffix,
                                const struct flb_blob_identity *identity,
                                uint64_t nonce, int recover,
                                const struct flb_blob_parent_id *parent_id)
{
    return flb_blob_file_cleanup_journal(path, suffix, identity, nonce, recover, parent_id,
                                         NULL, NULL, NULL);
}

int flb_blob_file_cleanup(const char *path, const char *suffix,
                          const struct flb_blob_identity *identity)
{
    uint64_t nonce;

    if (flb_random_bytes((unsigned char *) &nonce, sizeof(nonce)) < 0) {
        return -1;
    }
    return flb_blob_file_cleanup_stage(path, suffix, identity, nonce, 0, NULL);
}

int flb_file_rename_safe(const char *source, const char *destination)
{
    char *source_copy;
    char *destination_copy;
    char *source_name;
    char *destination_name;
    int source_fd;
    int destination_fd;
    int ret = -1;
    int saved_errno;

    source_fd = file_parent_open(source, &source_copy, &source_name, 0);
    if (source_fd < 0) {
        return -1;
    }
    destination_fd = file_parent_open(destination, &destination_copy, &destination_name, 0);
    if (destination_fd >= 0) {
        /* renameat replaces a destination symlink without following it. */
        ret = renameat(source_fd, source_name, destination_fd, destination_name);
        saved_errno = errno;
        close(destination_fd);
        flb_free(destination_copy);
        errno = saved_errno;
    }
    saved_errno = errno;
    close(source_fd);
    flb_free(source_copy);
    errno = saved_errno;
    return ret;
}

int flb_file_unlink_safe(const char *path)
{
    char *copy;
    char *name;
    int fd;
    int ret;
    int saved_errno;

    fd = file_parent_open(path, &copy, &name, 0);
    if (fd < 0) {
        return -1;
    }
    ret = unlinkat(fd, name, 0);
    saved_errno = errno;
    close(fd);
    flb_free(copy);
    errno = saved_errno;
    return ret;
}
#endif
