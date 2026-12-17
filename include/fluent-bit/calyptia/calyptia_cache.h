/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Fluent Bit
 *  ==========
 *  Copyright (C) 2015-2026 The Fluent Bit Authors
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

#ifndef FLB_CALYPTIA_CACHE_H
#define FLB_CALYPTIA_CACHE_H

#include <fluent-bit/flb_file.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_str.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/calyptia/calyptia_constants.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#ifndef FLB_SYSTEM_WINDOWS
#include <unistd.h>
#else
#include <fluent-bit/calyptia/calyptia_cache_win32.h>
#endif

#ifndef FLB_SYSTEM_WINDOWS
/* Remove redundant separators and dot components without resolving links.
 * Never fold a parent traversal into an otherwise acceptable cache path. */
static inline int calyptia_cache_normalize_path(char *path)
{
    char *cursor;
    char *name;
    char *out = path + 1;
    size_t len;

    if (*path != '/') {
        return -1;
    }
    name = strtok_r(path + 1, "/", &cursor);
    while (name) {
        if (strcmp(name, "..") == 0) {
            errno = EACCES;
            return -1;
        }
        if (strcmp(name, ".") != 0) {
            if (out != path + 1) {
                *out++ = '/';
            }
            len = strlen(name);
            memmove(out, name, len);
            out += len;
        }
        name = strtok_r(NULL, "/", &cursor);
    }
    *out = '\0';
    return 0;
}
#endif

/* Fleet changes the working directory on reload. Anchor a relative setting
 * before mapping it so identity, cache operations and the generated header
 * all use the same path. Leave the configured components for the no-follow walk.
 */
static inline int calyptia_cache_resolve_property(struct mk_list *properties, char *key)
{
    char absolute[CALYPTIA_MAX_DIR_SIZE];
    const char *path;
#ifndef FLB_SYSTEM_WINDOWS
    char cwd[CALYPTIA_MAX_DIR_SIZE];
    int len;
#endif

    path = flb_kv_get_key_value(key, properties);
    if (!path) {
        return 0;
    }
    if (!*path) {
        return -1;
    }
#ifdef FLB_SYSTEM_WINDOWS
    if (flb_file_resolve_path_safe(path, absolute, sizeof(absolute), FLB_FALSE) != 0) {
        return -1;
    }
#else
    if (path[0] == '/') {
        len = snprintf(absolute, sizeof(absolute), "%s", path);
    }
    else {
        if (!getcwd(cwd, sizeof(cwd))) {
            return -1;
        }
        len = snprintf(absolute, sizeof(absolute), "%s/%s", cwd, path);
    }
    if (len < 0 || (size_t) len >= sizeof(absolute)) {
        return -1;
    }
    if (calyptia_cache_normalize_path(absolute) != 0) {
        return -1;
    }
#endif
    return flb_kv_item_set(properties, key, absolute) ? 0 : -1;
}

/*
 * Check every parent before creating anything below it. A sticky shared
 * ancestor such as /tmp protects the next component only if both owners
 * are trusted. Never chmod or adopt a pre-existing shared cache.
 */
#ifdef FLB_SYSTEM_WINDOWS
static inline int calyptia_cache_directory(const char *path, int create)
{
    HANDLE directory;
    PSECURITY_DESCRIPTOR create_sd = NULL;
    int ret;

    if (create) {
        create_sd = calyptia_cache_create_sd();
        if (!create_sd) {
            errno = EACCES;
            return -1;
        }
    }
    directory = flb_file_open_directory_safe(path, create, READ_CONTROL,
                                             calyptia_cache_ancestor, create_sd);
    if (create_sd) {
        LocalFree(create_sd);
    }
    if (directory == INVALID_HANDLE_VALUE) {
        return -1;
    }
    ret = calyptia_cache_handle(directory, 0);
    CloseHandle(directory);
    return ret;
}
#else
/* The caller owns the validated descriptor. Where supported, searching a
 * directory by name requires no permission to list its contents. */
static inline int calyptia_cache_open_directory(const char *path, int create)
{
    char *copy;
    char *name;
    char *cursor;
    struct stat st;
    int fd;
    int child;
    int at_root = FLB_TRUE;
    int flags = O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int error = EINVAL;

    if (!path || path[0] != '/') {
        errno = EINVAL;
        return -1;
    }
#ifdef O_PATH
    flags |= O_PATH;
#elif defined(O_SEARCH)
    flags |= O_SEARCH;
#else
    flags |= O_RDONLY;
#endif
    copy = flb_strdup(path);
    if (!copy) {
        return -1;
    }
    fd = open("/", flags);
    if (fd < 0) {
        error = errno;
        flb_free(copy);
        errno = error;
        return -1;
    }

    name = strtok_r(copy, "/", &cursor);
    /* Check the opened directory before descending, including when the
     * filesystem root itself is the requested leaf. */
    for (;;) {
        if (fstat(fd, &st) != 0) {
            error = errno;
            break;
        }
        if (st.st_uid != geteuid() && st.st_uid != 0) {
            error = EACCES;
            break;
        }
        if ((st.st_mode & 0022) && (!name || !(st.st_mode & S_ISVTX))) {
            error = EACCES;
            break;
        }
        if (!name) {
            /* An existing service-owned cache may grant read and search
             * access. Only new directories are created with mode 0700. */
            if (!create || (st.st_uid == geteuid() && (!at_root || (st.st_mode & 0777) == 0700))) {
                flb_free(copy);
                return fd;
            }
            error = EACCES;
            break;
        }
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
            break;
        }
        child = openat(fd, name, flags);
        if (child < 0 && errno == ENOENT && create) {
            if (mkdirat(fd, name, 0700) == 0 || errno == EEXIST) {
                child = openat(fd, name, flags);
            }
        }
        if (child < 0) {
            error = errno;
            break;
        }
        close(fd);
        fd = child;
        at_root = FLB_FALSE;
        name = strtok_r(NULL, "/", &cursor);
    }
    close(fd);
    flb_free(copy);
    errno = error;
    return -1;
}

static inline int calyptia_cache_directory(const char *path, int create)
{
    int fd;

    fd = calyptia_cache_open_directory(path, create);
    if (fd < 0) {
        return -1;
    }
    close(fd);
    return 0;
}
#endif

#endif
