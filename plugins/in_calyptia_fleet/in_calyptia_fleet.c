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

#include <fluent-bit/flb_file.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <signal.h>
#include <sys/stat.h>
#include <errno.h>
#include <limits.h>

#include <msgpack.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_input_plugin.h>
#include <fluent-bit/flb_custom.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_config_map.h>
#include <fluent-bit/flb_error.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_pack.h>
#include <fluent-bit/flb_strptime.h>
#include <fluent-bit/flb_reload.h>
#include <fluent-bit/flb_lib.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/config_format/flb_cf_fluentbit.h>
#include <fluent-bit/flb_base64.h>
#include <fluent-bit/flb_utils.h>

#include <fluent-bit/calyptia/calyptia_constants.h>
#include <fluent-bit/calyptia/calyptia_cache.h>

#include "in_calyptia_fleet.h"

/* Glob support */
#ifndef _MSC_VER
#include <glob.h>
#include <dirent.h>
#include <fcntl.h>
#endif

#ifdef _WIN32
#include <Windows.h>
#include <direct.h>
#include <strsafe.h>
#define PATH_MAX MAX_PATH
#define S_ISDIR(m) (((m) & S_IFMT) == S_IFDIR)
#endif

#define DEFAULT_INTERVAL_SEC  "15"
#define DEFAULT_INTERVAL_NSEC "0"

#define DEFAULT_MAX_HTTP_BUFFER_SIZE "10485760"

enum fleet_reload_result {
    FLEET_RELOAD_RETRY = -1,
    FLEET_RELOAD_NONE,
    FLEET_RELOAD_STARTED,
    FLEET_RELOAD_DIRECTORY_UNAVAILABLE
};

static int fleet_cur_chdir(struct flb_in_calyptia_fleet_config *ctx);
static enum fleet_reload_result load_fleet_config(struct flb_in_calyptia_fleet_config *ctx);
static flb_sds_t fleet_gendir(struct flb_in_calyptia_fleet_config *ctx, time_t timestamp);
static int fleet_mkdir(struct flb_in_calyptia_fleet_config *ctx, time_t timestamp);
static time_t fleet_config_path_timestamp(struct flb_in_calyptia_fleet_config *ctx,
                                          const char *path);
static int publish_fleet_revision(struct flb_in_calyptia_fleet_config *ctx, time_t timestamp,
                                  const char *staging, flb_sds_t config_path);
static void in_calyptia_fleet_destroy(struct flb_in_calyptia_fleet_config *ctx);
static struct cfl_array *read_glob(const char *path);

static char *find_case_header(struct flb_http_client *cli, const char *header)
{
    char *ptr;
    char *headstart;


    headstart = strstr(cli->resp.data, "\r\n");
    if (headstart == NULL) {
        return NULL;
    }

    /* Lookup the beginning of the header */
    for (ptr = headstart; ptr != NULL && ptr+2 < cli->resp.payload; ptr = strstr(ptr, "\r\n")) {
        if (ptr + 4 < cli->resp.payload && strcmp(ptr, "\r\n\r\n") == 0) {
            return NULL;
        }
        ptr+=2;

        /* no space left for header */
        if (ptr + strlen(header)+2 >= cli->resp.payload) {
            return NULL;
        }

        /* matched header and the delimiter */
        if (strncasecmp(ptr, header, strlen(header)) == 0) {
            if (ptr[strlen(header)] == ':' && ptr[strlen(header)+1] == ' ') {
                return ptr;
            }
        }
    }

    return NULL;
}

/* Try to find a header value in the buffer. Copied from flb_http_client.c. */
static int case_header_lookup(struct flb_http_client *cli,
                         const char *header, int header_len,
                         const char **out_val, int *out_len)
{
    char *ptr;
    char *crlf;
    char *end;

    if (!cli->resp.data) {
        return -1;
    }

    ptr = find_case_header(cli, header);
    end = strstr(cli->resp.data, "\r\n\r\n");
    if (!ptr) {
        if (end) {
            /* The headers are complete but the header is not there */
            return -1;
        }

        /* We need more data */
        return -1;
    }

    /* Exclude matches in the body */
    if (end && ptr > end) {
        return -1;
    }

    /* Lookup CRLF (end of line \r\n) */
    crlf = strstr(ptr, "\r\n");
    if (!crlf) {
        return -1;
    }

    /* sanity check that the header_len does not exceed the headers. */
    if (ptr + header_len + 2 > end) {
        return -1;
    }

    ptr += header_len + 2;

    *out_val = ptr;
    *out_len = (crlf - ptr);

    return 0;
}

/**
 * Generates the base fleet directory for the given context.
 * Returns the fleet directory if successful, otherwise NULL.
 */
static flb_sds_t generate_base_fleet_directory(struct flb_in_calyptia_fleet_config *ctx)
{
    flb_sds_t tmp;
    flb_sds_t fleet_dir;
    const char *separator = PATH_SEPARATOR;

    if (ctx == NULL) {
        return NULL;
    }

    tmp = flb_sds_create_size(CALYPTIA_MAX_DIR_SIZE);
    if (tmp == NULL) {
        return NULL;
    }

    /* Ensure we have a valid value */
    if (ctx->config_dir == NULL) {
        ctx->config_dir = FLEET_DEFAULT_CONFIG_DIR;
    }

    if (!ctx->config_dir || !ctx->machine_id) {
        flb_sds_destroy(tmp);
        return NULL;
    }

#ifdef FLB_SYSTEM_WINDOWS
    /* The normalized drive root already has its separator. */
    if (strlen(ctx->config_dir) == 3 && ctx->config_dir[1] == ':' && ctx->config_dir[2] == '\\') {
        separator = "";
    }
#endif
    if (ctx->fleet_name || ctx->fleet_id) {
        fleet_dir = flb_sds_printf(&tmp, "%s%s%s" PATH_SEPARATOR "%s",
                                   ctx->config_dir, separator, ctx->machine_id,
                                   ctx->fleet_name ? ctx->fleet_name : ctx->fleet_id);
    }
    else {
        flb_sds_destroy(tmp);
        return NULL;
    }

    if (fleet_dir == NULL) {
        flb_sds_destroy(tmp);
        return NULL;
    }

    return fleet_dir;
}

flb_sds_t fleet_config_filename(struct flb_in_calyptia_fleet_config *ctx, char *fname)
{
    flb_sds_t cfgname;
    flb_sds_t ret;

    if (ctx == NULL || fname == NULL) {
        return NULL;
    }

    cfgname = generate_base_fleet_directory(ctx);
    if (cfgname == NULL) {
        return NULL;
    }

    if (ctx->fleet_config_legacy_format) {
        ret = flb_sds_printf(&cfgname, PATH_SEPARATOR "%s.conf", fname);
    }
    else {
        ret = flb_sds_printf(&cfgname, PATH_SEPARATOR "%s.yaml", fname);
    }

    if (ret == NULL) {
        flb_sds_destroy(cfgname);
        return NULL;
    }

    return cfgname;
}

/**
 * Returns the full path of the ref file for the given ref_name,
 * or NULL if there is an error.
 */
static flb_sds_t fleet_config_ref_filename(struct flb_in_calyptia_fleet_config *ctx,
                                           const char *ref_name)
{
    flb_sds_t out_filename;

    if (ctx == NULL) {
        return NULL;
    }
    if (ref_name == NULL) {
        flb_plg_error(ctx->ins, "fleet_config_ref_filename: ctx or ref_name is NULL");
        return NULL;
    }

    out_filename = generate_base_fleet_directory(ctx);
    if (out_filename == NULL) {
        return NULL;
    }

    if (flb_sds_printf(&out_filename, PATH_SEPARATOR "%s.ref", ref_name) == NULL) {
        flb_sds_destroy(out_filename);
        return NULL;
    }

    return out_filename;
}

static int fleet_path_component(const char *name)
{
    return name && *name && strcmp(name, ".") != 0 && strcmp(name, "..") != 0 &&
           strpbrk(name, "/\\:\r\n") == NULL;
}

static int fleet_path_separator(char c)
{
#ifdef FLB_SYSTEM_WINDOWS
    return c == '\\' || c == '/';
#else
    return c == '/';
#endif
}

static char *fleet_basename(char *path)
{
    char *name = path + strlen(path);

    while (name > path && !fleet_path_separator(name[-1])) {
        name--;
    }
    return name;
}

static const char *fleet_relative_path(const char *root, const char *path)
{
    size_t len;
    size_t i;

    if (root == NULL || *root == '\0' || path == NULL) {
        return NULL;
    }
    len = strlen(root);
    /* Only a normalized filesystem root ends with a separator. On Windows
     * a multibyte character in a directory name can end with byte 0x5c. */
#ifdef FLB_SYSTEM_WINDOWS
    if (len == 3 && root[1] == ':' && fleet_path_separator(root[2])) {
        len--;
    }
#else
    if (len == 1 && root[0] == '/') {
        len--;
    }
#endif
    for (i = 0; i < len; i++) {
        if (root[i] != path[i] &&
            !(fleet_path_separator(root[i]) && fleet_path_separator(path[i]))) {
            return NULL;
        }
    }
    if (!fleet_path_separator(path[len])) {
        return NULL;
    }
    return path + len + 1;
}

/* Only generated revision names give Fleet permission to remove a target. */
enum fleet_ref_kind {
    FLEET_REF_INVALID,
    FLEET_REF_REVISION,
    FLEET_REF_FLAT_YAML,
    FLEET_REF_MANUAL,
    FLEET_REF_EXTERNAL
};

static enum fleet_ref_kind fleet_ref_kind(struct flb_in_calyptia_fleet_config *ctx,
                                          const char *path)
{
    const char *name;
    const char *ext;
    int external;

    name = fleet_relative_path(ctx->base_dir, path);
    external = name == NULL;
    if (external) {
        name = fleet_relative_path(ctx->external_config_dir, path);
        if (!fleet_path_component(name)) {
            return FLEET_REF_INVALID;
        }
    }
    ext = strrchr(name, '.');
    if (!ext || strcmp(ext, ctx->fleet_config_legacy_format ? ".conf" : ".yaml") != 0) {
        return FLEET_REF_INVALID;
    }
    if (external) {
        return FLEET_REF_EXTERNAL;
    }

    if (fleet_config_path_timestamp(ctx, path) > 0) {
        if (ctx->fleet_config_legacy_format || !fleet_path_component(name)) {
            return FLEET_REF_REVISION;
        }
        return FLEET_REF_FLAT_YAML;
    }
    return fleet_path_component(name) ? FLEET_REF_MANUAL : FLEET_REF_INVALID;
}

/* Check the opened file before allowing a write to truncate it. */
static FILE *fleet_open_at(const char *root, const char *name, const char *mode,
                           int external, int linked)
{
    FILE *fp;
    int fd;
    int flags = strchr(mode, '+') ? O_RDWR : O_RDONLY;
#ifndef FLB_SYSTEM_WINDOWS
    struct stat st;
    int allow_root = flags == O_RDONLY && mode[0] == 'r' && (external || linked);
#endif

    if (mode[0] == 'w') {
        flags = strchr(mode, '+') ? O_RDWR : O_WRONLY;
        if (!linked) {
            flags |= O_CREAT;
        }
        if (strchr(mode, 'x')) {
            flags |= O_EXCL;
            if (strchr(mode, '+')) {
                mode = strchr(mode, 'b') ? "w+b" : "w+";
            }
            else {
                mode = strchr(mode, 'b') ? "wb" : "w";
            }
        }
    }
#ifdef FLB_SYSTEM_WINDOWS
    if (!strchr(mode, 'b')) {
        flags |= O_TEXT;
    }
#endif
    fd = flb_file_open_safe(root, name, flags, 0600, 0);
    if (fd < 0) {
        return NULL;
    }
#ifdef FLB_SYSTEM_WINDOWS
    if (calyptia_cache_file(fd) != 0 || (mode[0] == 'w' && _chsize_s(fd, 0) != 0)) {
#else
    if (fstat(fd, &st) != 0 || st.st_nlink != 1 ||
        (st.st_uid != geteuid() && !(allow_root && st.st_uid == 0)) ||
        (st.st_mode & 0022) ||
        (mode[0] == 'w' && ftruncate(fd, 0) != 0)) {
#endif
        close(fd);
        errno = EACCES;
        return NULL;
    }
    fp = fdopen(fd, mode);
    if (!fp) {
        close(fd);
    }
    return fp;
}

/* Metadata, staging files and generated paths always use no-follow opens. */
static FILE *fleet_file_open(struct flb_in_calyptia_fleet_config *ctx,
                             const char *path, const char *mode)
{
    const char *root = ctx->base_dir;
    const char *name;

    name = fleet_relative_path(root, path);
    if (!name && mode[0] == 'r' && !strchr(mode, '+') &&
        fleet_ref_kind(ctx, path) == FLEET_REF_EXTERNAL) {
        root = ctx->external_config_dir;
        name = fleet_relative_path(root, path);
    }
    if (!name) {
        errno = EACCES;
        return NULL;
    }
    return fleet_open_at(root, name, mode, root == ctx->external_config_dir, FLB_FALSE);
}

/* Only a file link in the private cache can opt into compatibility handling.
 * Reopen its existing target without following links, including in its parents.
 */
static FILE *fleet_payload_open(struct flb_in_calyptia_fleet_config *ctx,
                                const char *path, const char *mode)
{
    FILE *fp;
    char target[PATH_MAX];
    const char *parent = target;
    char *name;
    const char *separator;
    size_t parent_len;
    int saved_errno;
#ifdef FLB_SYSTEM_WINDOWS
    char drive_root[] = "X:\\";
    HANDLE handle;
    DWORD length;
    DWORD attributes;
#else
    struct stat st;
#endif

    fp = fleet_file_open(ctx, path, mode);
    if (fp || !ctx->follow_symlinks || !fleet_relative_path(ctx->base_dir, path)) {
        return fp;
    }

    saved_errno = errno;
    separator = path + strlen(path);
    while (separator > path && !fleet_path_separator(*separator)) {
        separator--;
    }
    parent_len = separator - path;
#ifdef FLB_SYSTEM_WINDOWS
    if (parent_len == 2 && path[1] == ':') {
        parent_len++;
    }
#endif
    if (parent_len >= sizeof(target)) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    memcpy(target, path, parent_len);
    target[parent_len] = '\0';
    if (calyptia_cache_directory(target, FLB_FALSE) != 0) {
        errno = saved_errno;
        return NULL;
    }
#ifdef FLB_SYSTEM_WINDOWS
    attributes = GetFileAttributesA(path);
    if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY)) {
        errno = saved_errno;
        return NULL;
    }
    handle = CreateFileA(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE |
                         FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (handle == INVALID_HANDLE_VALUE) {
        errno = EACCES;
        return NULL;
    }
    length = GetFinalPathNameByHandleA(handle, target, sizeof(target), FILE_NAME_NORMALIZED);
    CloseHandle(handle);
    if (length < 7 || length >= sizeof(target) || strncmp(target, "\\\\?\\", 4) != 0 ||
        target[5] != ':') {
        errno = EACCES;
        return NULL;
    }
    memmove(target, target + 4, length - 4 + 1);
#else
    if (lstat(path, &st) != 0 || !S_ISLNK(st.st_mode)) {
        errno = saved_errno;
        return NULL;
    }
    if ((st.st_uid != geteuid() && st.st_uid != 0) || !realpath(path, target)) {
        errno = EACCES;
        return NULL;
    }
#endif

    name = strrchr(target, PATH_SEPARATOR[0]);
    if (!name || !name[1]) {
        errno = EACCES;
        return NULL;
    }
#ifdef FLB_SYSTEM_WINDOWS
    /* Keep the separator on a drive root. A bare drive is relative to its
     * current directory and cannot be used for a rooted open. */
    if (name == target + 2 && target[1] == ':') {
        drive_root[0] = target[0];
        parent = drive_root;
    }
#else
    if (name == target) {
        parent = "/";
    }
#endif
    *name++ = '\0';
    if (calyptia_cache_directory(parent, FLB_FALSE) != 0) {
        errno = EACCES;
        return NULL;
    }

    return fleet_open_at(parent, name, mode, FLB_FALSE, FLB_TRUE);
}

static flb_sds_t fleet_config_deref(struct flb_in_calyptia_fleet_config *ctx,
                                    const char *ref_name)
{
    flb_sds_t ref_filename;
    flb_sds_t config_path = NULL;
    FILE *fp;
    char line[PATH_MAX];
    size_t len;

    ref_filename = fleet_config_ref_filename(ctx, ref_name);
    if (ref_filename == NULL) {
        return NULL;
    }

    fp = fleet_file_open(ctx, ref_filename, "r");
    if (fp == NULL) {
        if (errno != ENOENT) {
            flb_plg_warn(ctx->ins, "unable to open fleet reference safely: %s", ref_filename);
        }
        flb_sds_destroy(ref_filename);
        return NULL;
    }

    len = fread(line, 1, sizeof(line), fp);
    if (feof(fp) && !ferror(fp) && len > 1 && line[len - 1] == '\n' &&
        !memchr(line, '\0', len) && !memchr(line, '\n', len - 1)) {
        line[len - 1] = '\0';
        /* Older agents saved the configured spelling. Normalize it exactly
         * as for the configured root without accepting directory names. */
        if (line[len - 2] == '.' || fleet_path_separator(line[len - 2]) ||
#ifdef FLB_SYSTEM_WINDOWS
            flb_file_resolve_path_safe(line, line, sizeof(line), FLB_TRUE) != 0) {
#else
            calyptia_cache_normalize_path(line) != 0) {
#endif
            line[0] = '\0';
        }
#if defined(FLB_SYSTEM_MACOS) || defined(__APPLE__)
        len = strlen(line) + 1;
        /* Older default caches stored /tmp in absolute references. Translate
         * only this Fleet's old prefix, then apply the usual reference checks. */
        if (strcmp(ctx->config_dir, FLEET_DEFAULT_CONFIG_DIR) == 0 &&
            fleet_relative_path(ctx->base_dir + strlen("/private"), line) &&
            len <= sizeof(line) - strlen("/private")) {
            memmove(line + strlen("/private"), line, len);
            memcpy(line, "/private", strlen("/private"));
        }
#endif
        if (fleet_ref_kind(ctx, line) != FLEET_REF_INVALID) {
            config_path = flb_sds_create(line);
        }
    }
    if (config_path == NULL) {
        flb_plg_warn(ctx->ins, "rejecting invalid fleet reference: %s", ref_filename);
    }
    fclose(fp);
    flb_sds_destroy(ref_filename);
    return config_path;
}

static int fleet_copy_stream(FILE *source, FILE *target)
{
    char buf[4096];
    size_t size;

    while ((size = fread(buf, 1, sizeof(buf), source)) > 0) {
        if (fwrite(buf, 1, size, target) != size) {
            return -1;
        }
    }
    return ferror(source) ? -1 : 0;
}

static int copy_file_atomic(struct flb_in_calyptia_fleet_config *ctx,
                            const char *source_path,
                            const char *target_path)
{
    FILE *source_file;
    FILE *target_file;
    flb_sds_t temp_path;
    int failed;

    source_file = fleet_payload_open(ctx, source_path, "rb");
    if (!source_file) {
        flb_plg_warn(ctx->ins, "unable to read file for migration: %s", source_path);
        return FLB_FALSE;
    }

    temp_path = flb_sds_create_size(strlen(target_path) + 5);
    if (!temp_path || !flb_sds_printf(&temp_path, "%s.tmp", target_path)) {
        flb_sds_destroy(temp_path);
        fclose(source_file);
        return FLB_FALSE;
    }

    target_file = fleet_file_open(ctx, temp_path, "wb");
    if (!target_file) {
        flb_plg_warn(ctx->ins, "unable to open migration temp file: %s", temp_path);
        flb_sds_destroy(temp_path);
        fclose(source_file);
        return FLB_FALSE;
    }

    failed = fleet_copy_stream(source_file, target_file) != 0;
    fclose(source_file);
    if (fclose(target_file) != 0 || failed) {
        flb_plg_warn(ctx->ins, "unable to copy fleet config: %s", source_path);
        flb_file_unlink_safe(temp_path);
        flb_sds_destroy(temp_path);
        return FLB_FALSE;
    }

    if (flb_file_rename_safe(temp_path, target_path) != 0) {
        flb_plg_warn(ctx->ins, "unable to move migrated config into place: %s", target_path);
        flb_file_unlink_safe(temp_path);
        flb_sds_destroy(temp_path);
        return FLB_FALSE;
    }

    flb_sds_destroy(temp_path);
    return FLB_TRUE;
}

/**
 * Update ref_name's ref file to contain config_path.
 * If the ref file does not exist it is created, otherwise its contents are
 * overwritten. This returns FLB_TRUE if successful, FLB_FALSE otherwise.
 */
static int fleet_config_set_ref(struct flb_in_calyptia_fleet_config *ctx,
                                const char *ref_name,
                                const char *config_path)
{
    flb_sds_t ref_filename;
    flb_sds_t temp_filename;
    FILE *temp_file_ptr;
    int written;

    if (ctx == NULL) {
        return FLB_FALSE;
    }
    if (ref_name == NULL || config_path == NULL) {
        flb_plg_error(ctx->ins, "fleet_config_set_ref: ref_name or config_path is NULL");
        return FLB_FALSE;
    }

    ref_filename = fleet_config_ref_filename(ctx, ref_name);
    if (ref_filename == NULL) {
        flb_plg_error(ctx->ins, "fleet_config_set_ref: unable to get ref filename for %s", ref_name);
        return FLB_FALSE;
    }

    /* First write to a temporary file in case the write wholly or partially fails */
    temp_filename = flb_sds_create_size(flb_sds_len(ref_filename) + 5 /* add space for ".tmp"*/);
    if (temp_filename == NULL) {
        flb_plg_error(ctx->ins, "fleet_config_set_ref: unable to create temp filename");
        flb_sds_destroy(ref_filename);
        return FLB_FALSE;
    }
    if (flb_sds_printf(&temp_filename, "%s.tmp", ref_filename) == NULL) {
        flb_plg_error(ctx->ins, "fleet_config_set_ref: unable to create temp filename");
        flb_sds_destroy(ref_filename);
        flb_sds_destroy(temp_filename);
        return FLB_FALSE;
    }

    temp_file_ptr = fleet_file_open(ctx, temp_filename, "w");
    if (temp_file_ptr == NULL) {
        flb_plg_error(ctx->ins, "fleet_config_set_ref: unable to open temp file for writing: %s", temp_filename);
        flb_sds_destroy(ref_filename);
        flb_sds_destroy(temp_filename);
        return FLB_FALSE;
    }

    written = fprintf(temp_file_ptr, "%s\n", config_path);
    if (fclose(temp_file_ptr) != 0 || written < 0) {
        flb_plg_error(ctx->ins, "unable to write temporary reference: %s", temp_filename);
        flb_file_unlink_safe(temp_filename);
        flb_sds_destroy(ref_filename);
        flb_sds_destroy(temp_filename);
        return FLB_FALSE;
    }

    /* Rename the temporary file to the ref file */
    if (flb_file_rename_safe(temp_filename, ref_filename) != 0) {
        flb_plg_error(ctx->ins, "fleet_config_set_ref: unable to rename temp file to ref file: %s -> %s",
                      temp_filename, ref_filename);
        flb_file_unlink_safe(temp_filename);
        flb_sds_destroy(ref_filename);
        flb_sds_destroy(temp_filename);
        return FLB_FALSE;
    }

    flb_sds_destroy(ref_filename);
    flb_sds_destroy(temp_filename);

    return FLB_TRUE;
}

flb_sds_t time_fleet_config_filename(struct flb_in_calyptia_fleet_config *ctx, time_t t)
{
    char s_last_modified[32];
    flb_sds_t cfgname;

    snprintf(s_last_modified, sizeof(s_last_modified), "%lld", (long long)t);

    if (ctx->fleet_config_legacy_format) {
        return fleet_config_filename(ctx, s_last_modified);
    }

    cfgname = fleet_gendir(ctx, t);
    if (cfgname == NULL) {
        return NULL;
    }

    if (flb_sds_printf(&cfgname, PATH_SEPARATOR "config.yaml") == NULL) {
        flb_sds_destroy(cfgname);
        return NULL;
    }

    return cfgname;
}

static char *fleet_config_timestamp_name(struct flb_in_calyptia_fleet_config *ctx, char *path)
{
    char *fname;

    fname = fleet_basename(path);

    if (!ctx->fleet_config_legacy_format && strcmp(fname, "config.yaml") == 0) {
        if (fname == path) {
            return NULL;
        }

        fname[-1] = '\0';
        fname = fleet_basename(path);
    }

    return fname;
}

static int is_new_fleet_config(struct flb_in_calyptia_fleet_config *ctx, struct flb_config *cfg)
{
    flb_sds_t cfgnewname;
    int ret = FLB_FALSE;


    if (cfg == NULL) {
        return FLB_FALSE;
    }

    if (cfg->conf_path_file == NULL) {
        return FLB_FALSE;
    }

    cfgnewname = fleet_config_deref(ctx, "new");
    if (cfgnewname == NULL) {
        return FLB_FALSE;
    }

    if (strcmp(cfgnewname, cfg->conf_path_file) == 0) {
        ret = FLB_TRUE;
    }

    flb_sds_destroy(cfgnewname);

    return ret;
}

static int is_cur_fleet_config(struct flb_in_calyptia_fleet_config *ctx, struct flb_config *cfg)
{
    flb_sds_t cfgcurname;
    int ret = FLB_FALSE;

    if (cfg == NULL) {
        return FLB_FALSE;
    }

    if (cfg->conf_path_file == NULL) {
        return FLB_FALSE;
    }

    cfgcurname = fleet_config_deref(ctx, "cur");
    if (cfgcurname == NULL) {
        return FLB_FALSE;
    }

    if (strcmp(cfgcurname, cfg->conf_path_file) == 0) {
        ret = FLB_TRUE;
    }

    flb_sds_destroy(cfgcurname);

    return ret;
}

static int is_old_fleet_config(struct flb_in_calyptia_fleet_config *ctx, struct flb_config *cfg)
{
    flb_sds_t cfgcurname;
    int ret = FLB_FALSE;

    if (cfg == NULL) {
        return FLB_FALSE;
    }

    if (cfg->conf_path_file == NULL) {
        return FLB_FALSE;
    }

    cfgcurname = fleet_config_deref(ctx, "old");
    if (cfgcurname == NULL) {
        return FLB_FALSE;
    }

    if (strcmp(cfgcurname, cfg->conf_path_file) == 0) {
        ret = FLB_TRUE;
    }

    flb_sds_destroy(cfgcurname);

    return ret;
}

/**
 * Returns the timestamp of the fleet config file if it is a timestamped file,
 * or 0 if it is not a timestamped file.
 */
static time_t fleet_config_path_timestamp(struct flb_in_calyptia_fleet_config *ctx, const char *path)
{
    const char *name;
    char *end;
    long long value;

    name = fleet_relative_path(ctx->base_dir, path);
    if (!name || *name < '1' || *name > '9') {
        return 0;
    }

    errno = 0;
    value = strtoll(name, &end, 10);
    if (errno != 0 || value <= 0 || (time_t) value != value) {
        return 0;
    }

    if (ctx->fleet_config_legacy_format) {
        return strcmp(end, ".conf") == 0 ? (time_t) value : 0;
    }

    /* The timestamp scan also sees bare revision directories. */
    if (*end == '\0' || strcmp(end, ".yaml") == 0 ||
        (fleet_path_separator(*end) && strcmp(end + 1, "config.yaml") == 0)) {
        return (time_t) value;
    }
    return 0;
}

static int migrate_flat_yaml_fleet_config_ref(struct flb_in_calyptia_fleet_config *ctx,
                                              const char *ref_name,
                                              flb_sds_t *config_path,
                                              FILE **config_file)
{
    flb_sds_t migrated_path;
    flb_sds_t directory;
    FILE *blocker;
    time_t timestamp;
    int copied;
    int ref_updated;

    if (ctx == NULL || ref_name == NULL || config_path == NULL || *config_path == NULL) {
        return FLB_TRUE;
    }

    if (fleet_ref_kind(ctx, *config_path) != FLEET_REF_FLAT_YAML) {
        return FLB_TRUE;
    }

    timestamp = fleet_config_path_timestamp(ctx, *config_path);
    migrated_path = time_fleet_config_filename(ctx, timestamp);
    if (migrated_path == NULL) {
        return FLB_FALSE;
    }

    copied = FLB_FALSE;
    *config_file = fleet_payload_open(ctx, migrated_path, "rb");
    if (!*config_file) {
        if (errno != ENOENT) {
            flb_plg_warn(ctx->ins, "unable to open migrated config safely: %s", migrated_path);
            flb_sds_destroy(migrated_path);

            /* Keep the flat file only when a regular file blocks directory creation. */
            directory = fleet_gendir(ctx, timestamp);
            blocker = fleet_file_open(ctx, directory, "rb");
            flb_sds_destroy(directory);
            if (blocker) {
                fclose(blocker);
                return FLB_TRUE;
            }
            return FLB_FALSE;
        }
        if (fleet_mkdir(ctx, timestamp) != 0 ||
            copy_file_atomic(ctx, *config_path, migrated_path) == FLB_FALSE) {
            flb_sds_destroy(migrated_path);
            /* A missing destination does not invalidate a readable legacy
             * config. Reopen the flat source under the usual trust checks. */
            if (ctx->follow_symlinks) {
                *config_file = fleet_payload_open(ctx, *config_path, "rb");
                if (*config_file) {
                    flb_plg_warn(ctx->ins, "keeping verified flat config: %s", *config_path);
                    return FLB_TRUE;
                }
            }
            return FLB_FALSE;
        }
        copied = FLB_TRUE;
        *config_file = fleet_payload_open(ctx, migrated_path, "rb");
        if (*config_file == NULL) {
            flb_sds_destroy(migrated_path);
            return FLB_FALSE;
        }
    }

    ref_updated = fleet_config_set_ref(ctx, ref_name, migrated_path);
    if (ref_updated == FLB_FALSE) {
        flb_plg_warn(ctx->ins, "unable to update migrated config reference: %s", ref_name);
    }
    else if (copied == FLB_TRUE) {
        if (flb_file_unlink_safe(*config_path) != 0) {
            flb_plg_debug(ctx->ins, "unable to delete migrated flat config: %s", *config_path);
        }
    }

    flb_plg_info(ctx->ins, "using migrated fleet config path: %s", migrated_path);
    flb_sds_destroy(*config_path);
    *config_path = migrated_path;

    return FLB_TRUE;
}

static int is_timestamped_fleet_config(struct flb_in_calyptia_fleet_config *ctx, struct flb_config *cfg)
{
    if (cfg == NULL) {
        return FLB_FALSE;
    }

    if (cfg->conf_path_file == NULL) {
        return FLB_FALSE;
    }

    return fleet_config_path_timestamp(ctx, cfg->conf_path_file) > 0;
}

static int is_fleet_config(struct flb_in_calyptia_fleet_config *ctx, struct flb_config *cfg)
{
    if (cfg == NULL) {
        return FLB_FALSE;
    }

    if (cfg->conf_path_file == NULL) {
        return FLB_FALSE;
    }

    return is_new_fleet_config(ctx, cfg) ||
           is_cur_fleet_config(ctx, cfg) ||
           is_old_fleet_config(ctx, cfg) ||
           is_timestamped_fleet_config(ctx, cfg);
}

static int exists_fleet_config(struct flb_in_calyptia_fleet_config *ctx,
                               const char *ref_name)
{
    FILE *fp;
    flb_sds_t config_path;

    config_path = fleet_config_deref(ctx, ref_name);
    if (config_path == NULL) {
        return FLB_FALSE;
    }

    fp = fleet_payload_open(ctx, config_path, "rb");
    flb_sds_destroy(config_path);
    if (!fp) {
        return FLB_FALSE;
    }
    fclose(fp);
    return FLB_TRUE;
}

static int exists_header_fleet_config(struct flb_in_calyptia_fleet_config *ctx)
{
    int ret = FLB_FALSE;
    flb_sds_t cfgheadername;

    cfgheadername = hdr_fleet_config_filename(ctx);
    if (cfgheadername == NULL) {
        flb_plg_error(ctx->ins, "unable to allocate configuration name");
        return FLB_FALSE;
    }

    ret = access(cfgheadername, F_OK) == 0 ? FLB_TRUE : FLB_FALSE;
    flb_sds_destroy(cfgheadername);

    return ret;
}

/* The request outlives the input if the engine accepts the replacement.
 * Never use the retiring plugin instance from the completion callback. */
struct fleet_pending_reload {
    struct flb_reload_request request;
    struct fleet_revision *revision;
    flb_sds_t path;
    long previous_timestamp;
    int submitted;
    int checks;
#ifdef FLB_SYSTEM_WINDOWS
    wchar_t *previous_directory;
#else
    int previous_directory;
#endif
};

static void finish_fleet_revision(struct fleet_revision *revision, int accepted);

static void finish_fleet_reload(struct flb_reload_request *request, int result)
{
    struct fleet_pending_reload *pending = (struct fleet_pending_reload *) request;

    fclose(request->file);
#ifdef FLB_SYSTEM_WINDOWS
    if (pending->previous_directory) {
        if (result != 0 && _wchdir(pending->previous_directory) != 0) {
            flb_errno();
        }
        free(pending->previous_directory);
    }
#else
    if (pending->previous_directory >= 0) {
        if (result != 0 && fchdir(pending->previous_directory) != 0) {
            flb_errno();
        }
        close(pending->previous_directory);
    }
#endif
    if (pending->revision) {
        finish_fleet_revision(pending->revision, result == 0);
    }
    flb_sds_destroy(pending->path);
    flb_free(pending);
}

/* A surviving engine can reclaim a rejected request. A request already
 * claimed by a retiring engine belongs to its completion callback. */
static void cancel_fleet_reload(struct flb_in_calyptia_fleet_config *ctx, int cancel)
{
    struct fleet_pending_reload *pending = ctx->pending;

    if (!pending || (pending->submitted &&
        !flb_reload_request_withdraw(ctx->ins->config, &pending->request, cancel))) {
        return;
    }

    if (ctx->reload_fd >= 0) {
        flb_input_collector_delete(ctx->reload_fd, ctx->ins);
        ctx->reload_fd = -1;
    }
    ctx->pending = NULL;
    ctx->config_timestamp = pending->previous_timestamp;
    finish_fleet_reload(&pending->request, FLB_RELOAD_HALTED);
    if (!ctx->ins->config->is_shutting_down) {
        flb_plg_warn(ctx->ins, "fleet reload rejected, resuming polling");
    }
}

static int check_fleet_reload(struct flb_input_instance *ins,
                              struct flb_config *config, void *data)
{
    struct flb_in_calyptia_fleet_config *ctx = data;

    /* A signal may be ignored during another reload. Only cancel a request
     * still waiting for the main thread, never interrupt engine validation. */
    if (ctx->pending) {
        ctx->pending->checks++;
        cancel_fleet_reload(ctx, ctx->pending->checks >= 5);
    }
    FLB_INPUT_RETURN(0);
}

static int signal_fleet_reload(struct flb_input_instance *ins,
                               struct flb_config *config, void *data)
{
    struct flb_in_calyptia_fleet_config *ctx = data;
    struct fleet_pending_reload *pending = ctx->pending;
    int ret;

    /* Disarm the signal before handing off the request. The result collector
     * only waits for rejection and cannot signal the engine a second time. */
    flb_input_collector_delete(ctx->reload_fd, ins);
    ctx->reload_fd = -1;
    if (config->is_shutting_down || !pending) {
        FLB_INPUT_RETURN(0);
    }
    ctx->reload_fd = flb_input_set_collector_time(ins, check_fleet_reload, 1, 0, config);
    if (ctx->reload_fd < 0 || flb_input_collector_start(ctx->reload_fd, ins) != 0 ||
        flb_reload_request_submit(config, &pending->request) != 0) {
        cancel_fleet_reload(ctx, FLB_TRUE);
        FLB_INPUT_RETURN(-1);
    }

    pending->submitted = FLB_TRUE;
    flb_info("reloading configuration from path: %s", pending->path);
#ifndef FLB_SYSTEM_WINDOWS
    ret = kill(getpid(), SIGHUP);
#else
    ret = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0) ? 0 : -1;
#endif
    if (ret != 0) {
        cancel_fleet_reload(ctx, FLB_TRUE);
    }
    FLB_INPUT_RETURN(ret);
}

static int parse_config_name_timestamp(struct flb_in_calyptia_fleet_config *ctx,
                                      const char *cfgpath,
                                      long *config_timestamp)
{
    char *ext = NULL;
    long timestamp;
    char realname[CALYPTIA_MAX_DIR_SIZE] = {0};
    char *fname;
    int ret;

    if (ctx == NULL || config_timestamp == NULL || cfgpath == NULL) {
        return FLB_FALSE;
    }

    ret = snprintf(realname, sizeof(realname), "%s", cfgpath);
    if (ret < 0 || (size_t) ret >= sizeof(realname)) {
        return FLB_FALSE;
    }

    fname = fleet_config_timestamp_name(ctx, realname);
    if (fname == NULL) {
        return FLB_FALSE;
    }

    flb_plg_debug(ctx->ins, "parsing configuration timestamp from path: %s", fname);

    errno = 0;
    timestamp = strtol(fname, &ext, 10);

    if ((errno == ERANGE && (timestamp == LONG_MAX || timestamp == LONG_MIN)) ||
            (errno != 0 && timestamp == 0)) {
        flb_errno();
        return FLB_FALSE;
    }

    /* unable to parse the timstamp */
    if (errno == ERANGE) {
        return FLB_FALSE;
    }

    *config_timestamp = timestamp;

    return FLB_TRUE;
}

static int parse_config_timestamp(struct flb_in_calyptia_fleet_config *ctx,
                                  long *config_timestamp)
{
    flb_ctx_t *flb_ctx = flb_context_get();

    if (ctx == NULL || config_timestamp == NULL) {
        return FLB_FALSE;
    }

    return parse_config_name_timestamp(ctx, flb_ctx->config->conf_path_file, config_timestamp);
}

/* Takes ownership of config_file when the migration already opened it. */
static enum fleet_reload_result execute_reload(struct flb_in_calyptia_fleet_config *ctx,
                                               flb_sds_t cfg_path, FILE *config_file)
{
    struct flb_config *config = ctx->ins->config;
    struct fleet_pending_reload *pending;
    enum fleet_reload_result result = FLEET_RELOAD_RETRY;
    int ret;

    if (ctx->pending) {
        if (config_file) {
            fclose(config_file);
        }
        return FLEET_RELOAD_RETRY;
    }
    if (!config_file) {
        config_file = fleet_payload_open(ctx, cfg_path, "rb");
        if (!config_file) {
            flb_plg_error(ctx->ins, "unable to open fleet config safely: %s", cfg_path);
            return FLEET_RELOAD_NONE;
        }
    }

    pending = flb_calloc(1, sizeof(*pending));
    if (!pending) {
        fclose(config_file);
        return FLEET_RELOAD_RETRY;
    }
#ifndef FLB_SYSTEM_WINDOWS
    pending->previous_directory = -1;
#endif
    pending->previous_timestamp = ctx->config_timestamp;
    pending->path = flb_sds_create(cfg_path);
    pending->request.path = pending->path;
    pending->request.file = config_file;
    pending->request.finish = finish_fleet_reload;
    if (!pending->path) {
        goto schedule_error;
    }
    if (!parse_config_name_timestamp(ctx, cfg_path, &ctx->config_timestamp)) {
        result = FLEET_RELOAD_NONE;
        goto schedule_error;
    }

    ctx->reload_fd = flb_input_set_collector_time(ctx->ins, signal_fleet_reload, 5, 0, config);
    if (ctx->reload_fd < 0) {
        flb_plg_error(ctx->ins, "unable to create fleet reload timer");
        goto schedule_error;
    }
    ret = flb_input_collector_start(ctx->reload_fd, ctx->ins);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "unable to start fleet reload timer");
        goto schedule_error;
    }

    if (fleet_ref_kind(ctx, cfg_path) == FLEET_REF_REVISION) {
#ifdef FLB_SYSTEM_WINDOWS
        pending->previous_directory = _wgetcwd(NULL, 0);
        if (!pending->previous_directory) {
            goto schedule_error;
        }
#else
#ifdef O_PATH
        pending->previous_directory = open(".", O_DIRECTORY | O_CLOEXEC | O_PATH);
#else
        pending->previous_directory = open(".", O_DIRECTORY | O_CLOEXEC | O_RDONLY);
#endif
        if (pending->previous_directory < 0) {
            goto schedule_error;
        }
#endif
        if (fleet_cur_chdir(ctx) == -1) {
            flb_plg_error(ctx->ins, "unable to change to configuration directory");
            result = FLEET_RELOAD_DIRECTORY_UNAVAILABLE;
            goto schedule_error;
        }
    }

    ctx->pending = pending;
    flb_plg_info(ctx->ins, "loading configuration from %s.", cfg_path);
    return FLEET_RELOAD_STARTED;

schedule_error:
    if (ctx->reload_fd >= 0) {
        flb_input_collector_delete(ctx->reload_fd, ctx->ins);
        ctx->reload_fd = -1;
    }
    ctx->config_timestamp = pending->previous_timestamp;
    finish_fleet_reload(&pending->request, FLB_RELOAD_HALTED);
    return result;
}

static msgpack_object *msgpack_lookup_map_key(msgpack_object *obj, const char *keyname)
{
    int idx;
    msgpack_object_kv *cur;
    msgpack_object_str *key;

    if (obj == NULL || keyname == NULL) {
        return NULL;
    }

    if (obj->type != MSGPACK_OBJECT_MAP) {
        return NULL;
    }

    for (idx = 0; idx < obj->via.map.size; idx++) {
        cur = &obj->via.map.ptr[idx];
        if (cur->key.type != MSGPACK_OBJECT_STR) {
            continue;
        }

        key = &cur->key.via.str;

        if (key->size != strlen(keyname)) {
            continue;
        }

        if (strncmp(key->ptr, keyname, key->size) == 0) {
            return &cur->val;
        }
    }

    return NULL;
}

static msgpack_object *msgpack_lookup_array_offset(msgpack_object *obj, size_t offset)
{
    if (obj == NULL) {
        return NULL;
    }

    if (obj->type != MSGPACK_OBJECT_ARRAY) {
        return NULL;
    }

    if (obj->via.array.size <= offset) {
        return NULL;
    }

    return &obj->via.array.ptr[offset];
}

static flb_sds_t parse_api_key_json(struct flb_in_calyptia_fleet_config *ctx,
                                    char *payload, size_t size)
{
    int ret;
    int out_size;
    char *pack;
    struct flb_pack_state pack_state;
    size_t off = 0;
    msgpack_unpacked result;
    msgpack_object *tmp;
    flb_sds_t project_id = NULL;

    if (ctx == NULL || payload == NULL) {
        return NULL;
    }

    /* Initialize packer */
    ret = flb_pack_state_init(&pack_state);
    if (ret != 0) {
        return NULL;
    }

    /* Pack JSON as msgpack */
    ret = flb_pack_json_state(payload, size,
                              &pack, &out_size, &pack_state);
    flb_pack_state_reset(&pack_state);

    /* Handle exceptions */
    if (ret == FLB_ERR_JSON_PART || ret == FLB_ERR_JSON_INVAL || ret == -1) {
        flb_plg_warn(ctx->ins, "invalid JSON message, skipping");
        return NULL;
    }

    msgpack_unpacked_init(&result);
    while (msgpack_unpack_next(&result, pack, out_size, &off) == MSGPACK_UNPACK_SUCCESS) {
        tmp  = msgpack_lookup_map_key(&result.data, "ProjectID");
        if (tmp == NULL) {
            flb_plg_error(ctx->ins, "unable to find fleet by name");
            msgpack_unpacked_destroy(&result);
            return NULL;
        }

        if (tmp->type != MSGPACK_OBJECT_STR) {
            flb_plg_error(ctx->ins, "invalid fleet ID data type");
            msgpack_unpacked_destroy(&result);
            return NULL;
        }

        project_id = flb_sds_create_len(tmp->via.str.ptr, tmp->via.str.size);
        break;
    }

    msgpack_unpacked_destroy(&result);
    flb_free(pack);

    return project_id;
}

static ssize_t parse_fleet_search_json(struct flb_in_calyptia_fleet_config *ctx,
                                       char *payload, size_t size)
{
    int ret;
    int out_size;
    char *pack;
    struct flb_pack_state pack_state;
    size_t off = 0;
    msgpack_unpacked result;
    msgpack_object *map;
    msgpack_object *fleet;

    if (ctx == NULL || payload == NULL) {
        return -1;
    }

    /* Initialize packer */
    ret = flb_pack_state_init(&pack_state);
    if (ret != 0) {
        return -1;
    }

    /* Pack JSON as msgpack */
    ret = flb_pack_json_state(payload, size,
                              &pack, &out_size, &pack_state);
    flb_pack_state_reset(&pack_state);

    /* Handle exceptions */
    if (ret == FLB_ERR_JSON_PART || ret == FLB_ERR_JSON_INVAL || ret == -1) {
        flb_plg_warn(ctx->ins, "invalid JSON message, skipping");
        return -1;
    }

    msgpack_unpacked_init(&result);
    while (msgpack_unpack_next(&result, pack, out_size, &off) == MSGPACK_UNPACK_SUCCESS) {
        map = msgpack_lookup_array_offset(&result.data, 0);
        if (map == NULL) {
            break;
        }

        fleet = msgpack_lookup_map_key(map, "id");
        if (fleet == NULL) {
            flb_plg_error(ctx->ins, "unable to find fleet by name");
            break;
        }

        if (fleet->type != MSGPACK_OBJECT_STR) {
            flb_plg_error(ctx->ins, "unable to find fleet by name");
            break;
        }

        ctx->fleet_id = flb_sds_create_len(fleet->via.str.ptr, fleet->via.str.size);
        ctx->fleet_id_found = FLB_TRUE;
        break;
    }

    msgpack_unpacked_destroy(&result);
    flb_free(pack);

    if (ctx->fleet_id == NULL) {
        return -1;
    }

    return 0;
}

static flb_sds_t get_project_id_from_api_key(struct flb_in_calyptia_fleet_config *ctx)
{
    unsigned char encoded[256];
    unsigned char token[512] = {0};
    char *api_token_sep;
    size_t tlen;
    size_t elen;
    int ret;

    if (ctx == NULL) {
        return NULL;
    }

    api_token_sep = strchr(ctx->api_key, '.');
    if (api_token_sep == NULL) {
        return NULL;
    }

    elen = api_token_sep-ctx->api_key;
    elen = elen + (4 - (elen % 4));

    if (elen > sizeof(encoded)) {
        flb_plg_error(ctx->ins, "API Token is too large");
        return NULL;
    }

    memset(encoded, '=', sizeof(encoded));
    memcpy(encoded, ctx->api_key, api_token_sep-ctx->api_key);

    ret = flb_base64_decode(token, sizeof(token)-1, &tlen,
                            encoded, elen);

    if (ret != 0) {
        return NULL;
    }

    return parse_api_key_json(ctx, (char *)token, tlen);
}

static struct flb_http_client *fleet_http_do(struct flb_in_calyptia_fleet_config *ctx,
                                             flb_sds_t url)
{
    int ret = -1;
    size_t b_sent;
    struct flb_connection *u_conn;
    struct flb_http_client *client;
    flb_sds_t config_version;

    if (ctx == NULL || url == NULL) {
        return NULL;
    }

    u_conn = flb_upstream_conn_get(ctx->u);
    if (u_conn == NULL) {
        flb_plg_error(ctx->ins, "unable to get upstream connection");
        return NULL;
    }

    client = flb_http_client(u_conn, FLB_HTTP_GET, url, NULL, 0,
                             ctx->ins->host.name, ctx->ins->host.port, NULL, 0);

    if (!client) {
        flb_plg_error(ctx->ins, "unable to create http client");
        goto http_client_error;
    }

    flb_http_buffer_size(client, ctx->max_http_buffer_size);

    config_version = flb_sds_create_size(32);
    flb_sds_printf(&config_version, "%lld", (long long)ctx->config_timestamp);
    flb_http_add_header(client,
                         FLEET_HEADERS_CONFIG_VERSION, sizeof(FLEET_HEADERS_CONFIG_VERSION) -1,
                         config_version, flb_sds_len(config_version));
    flb_sds_destroy(config_version);

    flb_http_add_header(client,
                        CALYPTIA_HEADERS_PROJECT, sizeof(CALYPTIA_HEADERS_PROJECT) - 1,
                        ctx->api_key, flb_sds_len(ctx->api_key));

    ret = flb_http_do(client, &b_sent);
    if (ret != 0) {
        flb_plg_error(ctx->ins, "http do error");
        goto http_do_error;
    }

    if (client->resp.status != 200) {
        flb_plg_error(ctx->ins, "search http status code error: %d", client->resp.status);
        goto http_do_error;
    }

    if (client->resp.payload_size <= 0) {
        flb_plg_error(ctx->ins, "empty response");
        goto http_do_error;
    }

    flb_http_client_detach_connection(client);
    flb_upstream_conn_release(u_conn);
    return client;

http_do_error:
    flb_http_client_destroy(client);
http_client_error:
    flb_upstream_conn_release(u_conn);
    return NULL;
}

static int get_calyptia_fleet_id_by_name(struct flb_in_calyptia_fleet_config *ctx,
                                         struct flb_config *config)
{
    struct flb_http_client *client;
    flb_sds_t url;
    flb_sds_t project_id;

    if (ctx == NULL || config == NULL) {
        return -1;
    }

    project_id = get_project_id_from_api_key(ctx);
    if (project_id == NULL) {
        return -1;
    }

    url = flb_sds_create_size(CALYPTIA_MAX_DIR_SIZE);
    if (url == NULL) {
        flb_sds_destroy(project_id);
        return -1;
    }

    flb_sds_printf(&url, CALYPTIA_ENDPOINT_FLEET_BY_NAME,
                   project_id, ctx->fleet_name);

    client = fleet_http_do(ctx, url);
    flb_sds_destroy(url);

    if (!client) {
        flb_sds_destroy(project_id);
        return -1;
    }

    if (parse_fleet_search_json(ctx, client->resp.payload, client->resp.payload_size) == -1) {
        flb_plg_error(ctx->ins, "unable to find fleet: %s", ctx->fleet_name);
        flb_http_client_destroy(client);
        flb_sds_destroy(project_id);
        return -1;
    }

    flb_http_client_destroy(client);
    flb_sds_destroy(project_id);

    if (ctx->fleet_id == NULL) {
        return -1;
    }

    return 0;
}

/**
 * Checks for existing config files having timestamps at or after new_timestamp.
 * @param ctx Fleet configuration context
 * @param new_timestamp Timestamp to compare against existing files
 * @return FLB_TRUE if new_timestamp is newer than all existing files, FLB_FALSE otherwise.
 */
static int check_timestamp_is_newer(struct flb_in_calyptia_fleet_config *ctx, time_t new_timestamp)
{
    flb_sds_t base_dir;
    flb_sds_t nested;
    flb_sds_t glob_pattern = NULL;
    struct cfl_array *files = NULL;
    size_t idx;
    int ret;
    time_t file_timestamp;
    const char *file_extension;
    const char *path;
    const char *name;
    FILE *fp;

    base_dir = generate_base_fleet_directory(ctx);
    if (base_dir == NULL) {
        return FLB_FALSE;
    }

    /* Create glob pattern to match all timestamped files */
    glob_pattern = flb_sds_create_size(0);
    if (glob_pattern == NULL) {
        flb_sds_destroy(base_dir);
        return FLB_FALSE;
    }

    file_extension = ctx->fleet_config_legacy_format ? "*.conf" : "*";
    if (flb_sds_printf(&glob_pattern, "%s" PATH_SEPARATOR "%s", base_dir, file_extension) == NULL) {
        flb_sds_destroy(glob_pattern);
        flb_sds_destroy(base_dir);
        return FLB_FALSE;
    }

    files = read_glob(glob_pattern);
    if (files == NULL) {
        /* No existing files found - could be empty directory or glob failure */
        flb_plg_debug(ctx->ins, "no existing config files found in %s", base_dir);
        flb_sds_destroy(base_dir);
        flb_sds_destroy(glob_pattern);
        return FLB_TRUE;
    }

    /* Check each existing file's timestamp */
    ret = FLB_TRUE;
    for (idx = 0; idx < files->entry_count; idx++) {
        path = files->entries[idx]->data.as_string;
        file_timestamp = fleet_config_path_timestamp(ctx, path);
        if (file_timestamp == 0 || file_timestamp < new_timestamp) {
            continue;
        }

        /* Creating the revision directory precedes staging config.yaml.
         * An interrupted write can leave the directory without a config. */
        name = fleet_relative_path(ctx->base_dir, path);
        if (!ctx->fleet_config_legacy_format && name && !strchr(name, '.')) {
            nested = time_fleet_config_filename(ctx, file_timestamp);
            if (nested == NULL) {
                ret = FLB_FALSE;
                break;
            }
            fp = fleet_file_open(ctx, nested, "rb");
            if (!fp && errno == ENOENT) {
                flb_sds_destroy(nested);
                continue;
            }
            flb_sds_destroy(nested);
            if (fp) {
                fclose(fp);
            }
        }
        flb_plg_debug(ctx->ins, "existing file with timestamp %lld >= new timestamp %lld",
                      (long long) file_timestamp, (long long) new_timestamp);
        ret = FLB_FALSE;
        break;
    }

    cfl_array_destroy(files);
    flb_sds_destroy(base_dir);
    flb_sds_destroy(glob_pattern);

    return ret;
}

static flb_sds_t fleet_staging_path(const char *path)
{
    char uuid[38];
    flb_sds_t staging;

    if (flb_utils_uuid_v4_gen(uuid) != 0) {
        return NULL;
    }
    staging = flb_sds_create(path);
    if (!staging || !flb_sds_printf(&staging, ".%s.tmp", uuid)) {
        flb_sds_destroy(staging);
        return NULL;
    }
    return staging;
}

/* Keep the previous config in place until all attachments are ready. */
static flb_sds_t stage_fleet_config(struct flb_in_calyptia_fleet_config *ctx,
                                    const char *path, const char *header,
                                    const char *payload, size_t payload_size)
{
    flb_sds_t staging;
    FILE *fp;
    int failed;

    staging = fleet_staging_path(path);
    if (!staging) {
        return NULL;
    }
    fp = fleet_file_open(ctx, staging, "wx");
    if (fp == NULL) {
        flb_sds_destroy(staging);
        return NULL;
    }

    failed = fwrite(header, strlen(header), 1, fp) != 1 ||
             fwrite(payload, payload_size, 1, fp) != 1;
    if (fclose(fp) != 0 || failed) {
        flb_file_unlink_safe(staging);
        flb_sds_destroy(staging);
        return NULL;
    }
    return staging;
}

static int get_calyptia_file(struct flb_in_calyptia_fleet_config *ctx,
                             flb_sds_t url, const char *hdr, time_t *time_last_modified)
{
    struct flb_http_client *client;
    int ret = -1;
    const char *fbit_last_modified;
    struct flb_tm tm_last_modified = { 0 };
    int fbit_last_modified_len;
    char *end;
    time_t last_modified;
    flb_sds_t fname = NULL;
    flb_sds_t staging;
    flb_ctx_t *flb_ctx;
    int bootstrap;

    if (!ctx || !url || !hdr) {
        return -1;
    }

    client = fleet_http_do(ctx, url);
    if (client == NULL) {
        return -1;
    }

    if (case_header_lookup(client, "Last-modified", strlen("Last-modified"),
                           &fbit_last_modified, &fbit_last_modified_len) < 0) {
        goto done;
    }
    end = flb_strptime(fbit_last_modified, "%a, %d %B %Y %H:%M:%S GMT", &tm_last_modified);
    /* Preserve the timestamp encoding of existing cache entries. */
    last_modified = mktime(&tm_last_modified.tm);
    if (end != fbit_last_modified + fbit_last_modified_len ||
        last_modified <= 0 || last_modified > LONG_MAX) {
        flb_plg_warn(ctx->ins, "invalid fleet modification timestamp");
        goto done;
    }

    flb_ctx = flb_context_get();
    bootstrap = flb_ctx && flb_ctx->config && !is_fleet_config(ctx, flb_ctx->config);
    if (!bootstrap && !check_timestamp_is_newer(ctx, last_modified)) {
        ret = 0;
        goto done;
    }

    fname = time_fleet_config_filename(ctx, last_modified);
    if (fname == NULL) {
        goto done;
    }

    /* An obsolete marker may have left an unreferenced revision behind.
     * A bootstrap download must be able to replace that exact file. */
    if (access(fname, F_OK) == 0 &&
        (!bootstrap || exists_fleet_config(ctx, "cur") || exists_fleet_config(ctx, "old"))) {
        ret = 0;
        goto done;
    }
    if (!ctx->fleet_config_legacy_format && fleet_mkdir(ctx, last_modified) != 0) {
        flb_plg_error(ctx->ins, "unable to create fleet config directory");
        goto done;
    }
    flb_plg_info(ctx->ins, "creating config file with timestamp %lld", (long long) last_modified);
    staging = stage_fleet_config(ctx, fname, hdr, client->resp.payload, client->resp.payload_size);
    if (!staging) {
        flb_plg_error(ctx->ins, "unable to publish fleet config: %s", fname);
        goto done;
    }

    flb_http_client_destroy(client);
    client = NULL;
    if (publish_fleet_revision(ctx, last_modified, staging, fname) != 0) {
        flb_file_unlink_safe(staging);
        flb_sds_destroy(staging);
        flb_plg_error(ctx->ins, "unable to write fleet files safely");
        goto done;
    }
    flb_sds_destroy(staging);
    *time_last_modified = last_modified;
    ret = 1;

done:
    flb_sds_destroy(fname);
    if (client) {
        flb_http_client_destroy(client);
    }
    return ret;
}

#ifndef _WIN32
static struct cfl_array *read_glob(const char *path)
{
    int ret = -1;
    int ret_glb = -1;
    glob_t glb;
    size_t idx;
    struct cfl_array *list;


    ret_glb = glob(path, GLOB_NOSORT, NULL, &glb);

    if (ret_glb != 0) {
        switch(ret_glb){
        case GLOB_NOSPACE:
            flb_warn("[%s] glob: [%s] no space", __FUNCTION__, path);
            break;
        case GLOB_NOMATCH:
            flb_warn("[%s] glob: [%s] no match", __FUNCTION__, path);
            break;
        case GLOB_ABORTED:
            flb_warn("[%s] glob: [%s] aborted", __FUNCTION__, path);
            break;
        default:
            flb_warn("[%s] glob: [%s] other error", __FUNCTION__, path);
        }
        return NULL;
    }

    list = cfl_array_create(glb.gl_pathc);
    for (idx = 0; idx < glb.gl_pathc; idx++) {
        ret = cfl_array_append_string(list, glb.gl_pathv[idx]);
        if (ret < 0) {
            cfl_array_destroy(list);
            return NULL;
        }
    }

    globfree(&glb);
    return list;
}
#else
static char *dirname(char *path)
{
    char *ptr;

    ptr = strrchr(path, '\\');

    if (ptr == NULL) {
        return path;
    }
    *ptr++='\0';
    return path;
}

static struct cfl_array *read_glob_win(const char *path, struct cfl_array *list)
{
    char *star, *p0, *p1;
    char pattern[MAX_PATH];
    char buf[MAX_PATH];
    int ret;
    struct stat st;
    HANDLE hnd;
    WIN32_FIND_DATA data;

    if (strlen(path) > MAX_PATH - 1) {
        flb_error("path too long: %s", path);
        return NULL;
    }

    star = strchr(path, '*');
    if (star == NULL) {
        flb_error("path has no wild card: %s", path);
        return NULL;
    }

    /*
     * C:\data\tmp\input_*.conf
     *            0<-----|
     */
    p0 = star;
    while (path <= p0 && *p0 != '\\') {
        p0--;
    }

    /*
     * C:\data\tmp\input_*.conf
     *                   |---->1
     */
    p1 = star;
    while (*p1 && *p1 != '\\') {
        p1++;
    }

    memcpy(pattern, path, (p1 - path));
    pattern[p1 - path] = '\0';

    hnd = FindFirstFileA(pattern, &data);

    if (hnd == INVALID_HANDLE_VALUE) {
        flb_error("unable to open valid handle for: %s", path);
        return NULL;
    }

    if (list == NULL) {
        list = cfl_array_create(3);

        if (list == NULL) {
            flb_error("unable to allocate array");
            FindClose(hnd);
            return NULL;
        }

        /* cfl_array_resizable is hardcoded to return 0. */
        if (cfl_array_resizable(list, FLB_TRUE) != 0) {
            flb_error("unable to make array resizable");
            FindClose(hnd);
            cfl_array_destroy(list);
            return NULL;
        }
    }

    do {
        /* Ignore the current and parent dirs */
        if (!strcmp(".", data.cFileName) || !strcmp("..", data.cFileName)) {
            continue;
        }

        /* Avoid an infinite loop */
        if (strchr(data.cFileName, '*')) {
            continue;
        }

        /* Create a path (prefix + filename + suffix) */
        memcpy(buf, path, p0 - path + 1);
        buf[p0 - path + 1] = '\0';

        if (FAILED(StringCchCatA(buf, MAX_PATH, data.cFileName))) {
            continue;
        }

        if (FAILED(StringCchCatA(buf, MAX_PATH, p1))) {
            continue;
        }

        if (strchr(p1, '*')) {
            if (read_glob_win(buf, list) == NULL) {
                cfl_array_destroy(list);
                FindClose(hnd);
                return NULL;
            }
            continue;
        }

        ret = stat(buf, &st);

        if (ret == 0 && ((st.st_mode & S_IFMT) == S_IFREG ||
                         (st.st_mode & S_IFMT) == S_IFDIR)) {
            cfl_array_append_string(list, buf);
        }
    } while (FindNextFileA(hnd, &data) != 0);

    FindClose(hnd);
    return list;
}

static struct cfl_array *read_glob(const char *path)
{
    return read_glob_win(path, NULL);
}

#endif

#ifndef FLB_SYSTEM_WINDOWS
static int delete_dir_at(int parent_fd, const char *name)
{
    DIR *directory;
    struct dirent *entry;
    int fd;
    int ret = FLB_TRUE;

    fd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOTDIR || errno == ELOOP) {
            return unlinkat(parent_fd, name, 0) == 0 ? FLB_TRUE : FLB_FALSE;
        }
        return FLB_FALSE;
    }
    directory = fdopendir(fd);
    if (directory == NULL) {
        close(fd);
        return FLB_FALSE;
    }
    while (1) {
        errno = 0;
        entry = readdir(directory);
        if (entry == NULL) {
            if (errno != 0) {
                ret = FLB_FALSE;
            }
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        if (delete_dir_at(fd, entry->d_name) == FLB_FALSE) {
            ret = FLB_FALSE;
        }
    }
    closedir(directory);
    if (ret == FLB_TRUE && unlinkat(parent_fd, name, AT_REMOVEDIR) != 0) {
        ret = FLB_FALSE;
    }
    return ret;
}

static int delete_dir_safe(const char *path)
{
    char *copy;
    char *name;
    const char *parent;
    int parent_fd;
    int ret;

    copy = flb_strdup(path);
    if (copy == NULL) {
        return FLB_FALSE;
    }
    name = strrchr(copy, '/');
    if (name == NULL) {
        parent = ".";
        name = copy;
    }
    else {
        *name++ = '\0';
        parent = copy[0] == '\0' ? "/." : copy;
    }
    if (*name == '\0' || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        flb_free(copy);
        return FLB_FALSE;
    }
    parent_fd = flb_file_open_safe(NULL, parent, O_RDONLY | O_DIRECTORY, 0, 0);
    if (parent_fd < 0) {
        flb_free(copy);
        return FLB_FALSE;
    }
    ret = delete_dir_at(parent_fd, name);
    close(parent_fd);
    flb_free(copy);
    return ret;
}
#else
static int delete_dir_safe(const char *path)
{
    return flb_file_remove_tree_safe(path) == 0 ? FLB_TRUE : FLB_FALSE;
}
#endif

/* External and manual refs grant read access only. Never glob a ref target. */
static int calyptia_config_delete_by_ref(struct flb_in_calyptia_fleet_config *ctx,
                                         const char *ref_name)
{
    flb_sds_t config_path;
    flb_sds_t ref_filename;
    flb_sds_t revision_dir;
    enum fleet_ref_kind kind;

    config_path = fleet_config_deref(ctx, ref_name);
    if (config_path == NULL) {
        return FLB_FALSE;
    }

    kind = fleet_ref_kind(ctx, config_path);
    if (kind == FLEET_REF_REVISION || kind == FLEET_REF_FLAT_YAML) {
        if (ctx->fleet_config_legacy_format || kind == FLEET_REF_FLAT_YAML) {
            if (flb_file_unlink_safe(config_path) != 0 && errno != ENOENT) {
                flb_plg_warn(ctx->ins, "unable to delete config file: %s", config_path);
            }
        }
        revision_dir = fleet_gendir(ctx, fleet_config_path_timestamp(ctx, config_path));
        if (revision_dir && delete_dir_safe(revision_dir) == FLB_FALSE && errno != ENOENT) {
            flb_plg_warn(ctx->ins, "unable to delete config directory: %s", revision_dir);
        }
        flb_sds_destroy(revision_dir);
    }

    /* Delete the reference file itself */
    ref_filename = fleet_config_ref_filename(ctx, ref_name);
    if (ref_filename != NULL) {
        flb_plg_info(ctx->ins, "deleting config ref file: %s", ref_filename);
        if (flb_file_unlink_safe(ref_filename) != 0) {
            flb_plg_warn(ctx->ins, "unable to delete config ref file: %s", ref_filename);
        }
        flb_sds_destroy(ref_filename);
    }

    flb_sds_destroy(config_path);
    return FLB_TRUE;
}

static int calyptia_config_add(struct flb_in_calyptia_fleet_config *ctx,
                               flb_sds_t cfgname)
{
    struct flb_config *config = ctx->ins->config;
    flb_sds_t derefed_new_config_path;

    /* Only rotate the revision actually in use. When startup fell back to
     * old, cur may still name the file that failed to load. */
    if (is_cur_fleet_config(ctx, config) &&
        !fleet_config_set_ref(ctx, "old", config->conf_path_file)) {
        flb_plg_error(ctx->ins, "unable to move current configuration to old");
        return FLB_FALSE;
    }

    /* If there is uncommitted and different new config, delete it first */
    derefed_new_config_path = fleet_config_deref(ctx, "new");
    if (derefed_new_config_path != NULL
        && strcmp(derefed_new_config_path, cfgname) != 0) {
        if (calyptia_config_delete_by_ref(ctx, "new") == FLB_FALSE) {
            flb_plg_error(ctx->ins, "unable to delete new configuration by ref");
            flb_sds_destroy(derefed_new_config_path);
            return FLB_FALSE;
        }
    }
    if (derefed_new_config_path != NULL) {
        flb_sds_destroy(derefed_new_config_path);
    }

    /* Set the new ref file to the new config */
    if (fleet_config_set_ref(ctx, "new", cfgname) == FLB_FALSE) {
        flb_plg_error(ctx->ins, "unable to set new configuration by ref");
        return FLB_FALSE;
    }

    /* Keep cur until the new instance commits its replacement. */
    return FLB_TRUE;
}

/**
* Commits the latest received config as the valid, now-current config.
* This updates the ref file for the current config file to point to the
* new config file, and then deletes the old config file.
*/
static int calyptia_config_commit(struct flb_in_calyptia_fleet_config *ctx)
{
    flb_sds_t config_path = NULL;
    flb_sds_t new_ref_filename = NULL;

    if (exists_fleet_config(ctx, "new") == FLB_FALSE) {
        flb_plg_info(ctx->ins, "no new configuration to commit");
        return FLB_FALSE;
    }

    /* Set the current ref to the new config */
    config_path = fleet_config_deref(ctx, "new");
    if (config_path == NULL) {
        flb_plg_error(ctx->ins, "unable to get new configuration by ref");
        return FLB_FALSE;
    }

    if (fleet_config_set_ref(ctx, "cur", config_path) == FLB_FALSE) {
        flb_plg_error(ctx->ins, "unable to set current configuration by ref");
        flb_sds_destroy(config_path);
        return FLB_FALSE;
    }

    /* Delete the old config and its ref file */
    if (exists_fleet_config(ctx, "old") == FLB_TRUE) {
        if (calyptia_config_delete_by_ref(ctx, "old") == FLB_FALSE) {
            flb_plg_error(ctx->ins, "unable to delete old configuration by ref");
            flb_sds_destroy(config_path);
            return FLB_FALSE;
        }
    }

    /* Delete the new ref file (but not the config files it points to) */
    new_ref_filename = fleet_config_ref_filename(ctx, "new");
    if (new_ref_filename == NULL) {
        flb_plg_error(ctx->ins, "unable to get new reference filename");
        flb_sds_destroy(config_path);
        return FLB_FALSE;
    }

    flb_plg_info(ctx->ins, "deleting config ref file: %s", new_ref_filename);
    flb_file_unlink_safe(new_ref_filename);
    flb_sds_destroy(new_ref_filename);

    flb_plg_info(ctx->ins, "committed new config: %s", config_path);
    flb_sds_destroy(config_path);

    return FLB_TRUE;
}

/**
 * Checks if the last config was successfully reloaded and if so, commits it.
 * This considers a newly received config to be successfully reloaded if
 * the current context indicates it was loaded from the new config file.
 *
 * This returns FLB_TRUE (even if the config was not committed) and
 * FLB_FALSE if there was an error.
 */
static int commit_config_if_reloaded(struct flb_in_calyptia_fleet_config *ctx)
{
   struct flb_config *config;

   /* Get the current configuration */
   config = ctx->ins->config;
   if (config == NULL) {
       return FLB_TRUE;
   }

   if (config->hot_reloading == FLB_TRUE) {
       return FLB_TRUE;
   }

   if (config->hot_reload_succeeded != FLB_TRUE) {
       /* The config either hasn't been reloaded yet or the reload failed */
       return FLB_TRUE;
   }

   /* Check if the current config is from a new fleet config file */
   if (exists_fleet_config(ctx, "new") == FLB_FALSE) {
       return FLB_TRUE;
   }

   if (is_new_fleet_config(ctx, config)) {
       /* The config was successfully reloaded from the new file, commit it */
       if (calyptia_config_commit(ctx) == FLB_TRUE) {
           flb_plg_info(ctx->ins, "committed reloaded configuration");
       } else {
           flb_plg_error(ctx->ins, "failed to commit reloaded configuration");
           return FLB_FALSE;
       }
   }

   return FLB_TRUE;
}

static void fleet_config_get_properties(flb_sds_t *buf, struct mk_list *props, int fleet_config_legacy_format)
{
    struct mk_list *head;
    struct flb_kv *kv;

    mk_list_foreach(head, props) {
        kv = mk_list_entry(head, struct flb_kv, _head);

        if (kv->key != NULL && kv->val != NULL) {
            if (fleet_config_legacy_format) {
                flb_sds_printf(buf, "    %s ", kv->key);
            }
            else {
                flb_sds_printf(buf, "      %s: ", kv->key);
            }
            flb_sds_cat_safe(buf, kv->val, strlen(kv->val));
            flb_sds_cat_safe(buf, "\n", 1);
        }
    }
}

static flb_sds_t get_fleet_id_from_header(struct flb_in_calyptia_fleet_config *ctx)
{
    struct mk_list *head;
    struct flb_cf_section *section;
    flb_sds_t fleet_id;
    flb_sds_t name;
    struct flb_cf *cf_hdr;
    struct flb_cf *loaded;
    FILE *fp;
    flb_sds_t cfgheadername;


    if (exists_header_fleet_config(ctx)) {
        cfgheadername = hdr_fleet_config_filename(ctx);
        if (cfgheadername == NULL) {
            return NULL;
        }

        fp = fleet_file_open(ctx, cfgheadername, "rb");
        if (!fp) {
            flb_sds_destroy(cfgheadername);
            return NULL;
        }
        cf_hdr = flb_cf_create();
        if (!cf_hdr) {
            fclose(fp);
            flb_sds_destroy(cfgheadername);
            return NULL;
        }
        cf_hdr->entry_file = fp;
        loaded = flb_cf_create_from_file(cf_hdr, cfgheadername);
        cf_hdr->entry_file = NULL;
        fclose(fp);
        flb_sds_destroy(cfgheadername);
        if (!loaded) {
            flb_cf_destroy(cf_hdr);
            return NULL;
        }

        mk_list_foreach(head, &cf_hdr->sections) {
            section = mk_list_entry(head, struct flb_cf_section, _head);

            if (strcasecmp(section->name, "custom") != 0) {
                continue;
            }

            name = flb_cf_section_property_get_string(cf_hdr, section, "name");

            if (!name) {
                flb_plg_error(ctx->ins, "no name in fleet header");
                flb_cf_destroy(cf_hdr);
                return NULL;
            }

            if (strcasecmp(name, "calyptia") != 0) {
                flb_sds_destroy(name);
                continue;
            }
            flb_sds_destroy(name);

            fleet_id = flb_cf_section_property_get_string(cf_hdr, section, "fleet_id");

            if (!fleet_id) {
                flb_plg_debug(ctx->ins, "no fleet_id in fleet header");
                flb_cf_destroy(cf_hdr);
                return NULL;
            }

            flb_cf_destroy(cf_hdr);
            return fleet_id;
        }

        flb_cf_destroy(cf_hdr);
    }

    return NULL;
}

flb_sds_t fleet_config_get(struct flb_in_calyptia_fleet_config *ctx)
{
    flb_sds_t buf;
    struct mk_list *head;
    struct flb_custom_instance *c_ins;
    flb_ctx_t *flb = flb_context_get();
    flb_sds_t fleet_id = NULL;

    if (!ctx) {
        return NULL;
    }

    buf = flb_sds_create_size(CALYPTIA_MAX_DIR_SIZE);

    if (!buf) {
        return NULL;
    }

    mk_list_foreach(head, &flb->config->customs) {
        c_ins = mk_list_entry(head, struct flb_custom_instance, _head);
        if (strcasecmp(c_ins->p->name, "calyptia")) {
            continue;
        }
        if (ctx->fleet_config_legacy_format) {
            flb_sds_printf(&buf, "[CUSTOM]\n");
            flb_sds_printf(&buf, "    name %s\n", c_ins->p->name);
        }
        else {
            flb_sds_printf(&buf, "customs:\n");
            flb_sds_printf(&buf, "    - name: %s\n", c_ins->p->name);
        }

        fleet_config_get_properties(&buf, &c_ins->properties, ctx->fleet_config_legacy_format);
        fleet_config_get_properties(&buf, &c_ins->net_properties, ctx->fleet_config_legacy_format);

        if (flb_config_prop_get("fleet_id", &c_ins->properties) == NULL) {
            if (ctx->fleet_id != NULL) {
                if (ctx->fleet_config_legacy_format) {
                    flb_sds_printf(&buf, "    fleet_id %s\n", ctx->fleet_id);
                }
                else {
                    flb_sds_printf(&buf, "      fleet_id: %s\n", ctx->fleet_id);
                }
            }
            else {
                fleet_id = get_fleet_id_from_header(ctx);

                if (fleet_id == NULL) {
                    /* A name-only configuration can resume offline. Discovery
                     * is only necessary for the next remote download. */
                    if (ctx->fleet_name != NULL) {
                        continue;
                    }
                    flb_sds_destroy(buf);
                    return NULL;
                }

                if (ctx->fleet_config_legacy_format) {
                    flb_sds_printf(&buf, "    fleet_id %s\n", fleet_id);
                }
                else {
                    flb_sds_printf(&buf, "      fleet_id: %s\n", fleet_id);
                }
                flb_sds_destroy(fleet_id);
            }
        }
    }
    flb_sds_printf(&buf, "\n");

    return buf;
}

static int create_fleet_header(struct flb_in_calyptia_fleet_config *ctx)
{
    flb_sds_t hdrname;
    FILE *fp;
    flb_sds_t header;
    int rc = FLB_FALSE;


    hdrname = fleet_config_filename(ctx, "header");
    if (hdrname == NULL) {
        goto hdrname_error;
    }

    header = fleet_config_get(ctx);
    if (header == NULL) {
        goto header_error;
    }

    fp = fleet_file_open(ctx, hdrname, "w+");
    if (fp == NULL) {
        goto file_open_error;
    }

    if (fwrite(header, strlen(header), 1, fp) < 1) {
        goto file_error;
    }

    rc = FLB_TRUE;

file_error:
    if (fclose(fp) != 0) {
        rc = FLB_FALSE;
    }
file_open_error:
    flb_sds_destroy(header);
header_error:
    flb_sds_destroy(hdrname);
hdrname_error:
    return rc;
}

static enum fleet_reload_result get_calyptia_fleet_config(struct flb_in_calyptia_fleet_config *ctx)
{
    long previous_timestamp = ctx->config_timestamp;
    flb_sds_t header;
    flb_sds_t hdrname;
    time_t time_last_modified;
    int ret = -1;

    if (ctx->fleet_url == NULL) {
        ctx->fleet_url = flb_sds_create_size(CALYPTIA_MAX_DIR_SIZE);

        if (ctx->fleet_url == NULL) {
            return FLEET_RELOAD_RETRY;
        }

        if (ctx->fleet_config_legacy_format) {
            flb_sds_printf(&ctx->fleet_url, CALYPTIA_ENDPOINT_FLEET_CONFIG_INI, ctx->fleet_id);
        }
        else {
            flb_sds_printf(&ctx->fleet_url, CALYPTIA_ENDPOINT_FLEET_CONFIG_YAML, ctx->fleet_id);
        }
    }

    if (ctx->fleet_files_url == NULL) {
        ctx->fleet_files_url = flb_sds_create_size(CALYPTIA_MAX_DIR_SIZE);

        if (ctx->fleet_files_url == NULL) {
            return FLEET_RELOAD_RETRY;
        }

        flb_sds_printf(&ctx->fleet_files_url, CALYPTIA_ENDPOINT_FLEET_FILES, ctx->fleet_id);
    }

    if (create_fleet_header(ctx) == FLB_FALSE) {
        flb_plg_error(ctx->ins, "unable to create fleet header safely");
        return FLEET_RELOAD_RETRY;
    }

    hdrname = fleet_config_filename(ctx, "header");
    header = flb_sds_create_size(CALYPTIA_MAX_DIR_SIZE);
    if (hdrname == NULL || header == NULL) {
        flb_sds_destroy(hdrname);
        flb_sds_destroy(header);
        return FLEET_RELOAD_RETRY;
    }
    if (ctx->fleet_config_legacy_format) {
        flb_sds_printf(&header, "@include %s\n\n", hdrname);
    }
    else {
        flb_sds_printf(&header, "includes: \n    - %s\n", hdrname);
    }
    flb_sds_destroy(hdrname);

    /* Stage the download and schedule it only when all files are ready. */
    ret = get_calyptia_file(ctx, ctx->fleet_url, header, &time_last_modified);
    flb_sds_destroy(header);

    if (ret < 0) {
        return FLEET_RELOAD_RETRY;
    }

    /* The scheduled reload has already advanced the configuration timestamp. */
    if (ret == 1) {
        if (previous_timestamp > 0) {
            if (previous_timestamp < time_last_modified) {
                flb_plg_info(ctx->ins,
                             "fleet API returned config with newer timestamp than current config (%lld -> %lld)",
                             (long long)previous_timestamp, (long long)time_last_modified);
            }
            else if (previous_timestamp == time_last_modified) {
                flb_plg_debug(ctx->ins, "fleet API returned config with same timestamp as current config (%lld)",
                              (long long)time_last_modified);
            }
            else {
                flb_plg_warn(ctx->ins,
                             "fleet API returned config with earlier timestamp than current config (%lld -> %lld)",
                             (long long)previous_timestamp, (long long)time_last_modified);
            }
        }
        else {
            flb_plg_info(ctx->ins, "fleet API returned new config (none -> %lld)", (long long)time_last_modified);
        }
    }

    return ret == 1 ? FLEET_RELOAD_STARTED : FLEET_RELOAD_NONE;
}

static enum fleet_reload_result poll_fleet_config(struct flb_in_calyptia_fleet_config *ctx,
                                                   struct flb_config *config)
{
    enum fleet_reload_result result;

    /* Retry local work before discovery. A transient scheduling failure must
     * not let an unchanged remote timestamp suppress the next cache attempt. */
    if (ctx->cache_load_deferred) {
        if (create_fleet_header(ctx) == FLB_FALSE) {
            flb_plg_error(ctx->ins, "unable to create fleet header safely");
            return FLEET_RELOAD_RETRY;
        }
        result = load_fleet_config(ctx);
        ctx->cache_load_deferred = result == FLEET_RELOAD_RETRY ||
                                   result == FLEET_RELOAD_DIRECTORY_UNAVAILABLE;
        if (result == FLEET_RELOAD_STARTED || result == FLEET_RELOAD_RETRY) {
            return result;
        }
        /* A blocked local directory must not prevent a newer remote update. */
    }

    if (ctx->fleet_id == NULL && get_calyptia_fleet_id_by_name(ctx, config) == -1) {
        flb_plg_error(ctx->ins, "unable to find fleet: %s", ctx->fleet_name);
        return FLEET_RELOAD_RETRY;
    }

    if (commit_config_if_reloaded(ctx) == FLB_FALSE) {
        return FLEET_RELOAD_RETRY;
    }

    return get_calyptia_fleet_config(ctx);
}

/* HTTP requests yield to the input loop. Guard the entire poll, including
 * the files response and publication, against another collector tick. */
static enum fleet_reload_result in_calyptia_fleet_collect(struct flb_in_calyptia_fleet_config *ctx,
                                                          struct flb_config *config)
{
    enum fleet_reload_result result;

    if (ctx->collecting || ctx->pending) {
        return FLEET_RELOAD_NONE;
    }
    ctx->collecting = FLB_TRUE;
    result = poll_fleet_config(ctx, config);
    ctx->collecting = FLB_FALSE;
    return result;
}

static int in_calyptia_fleet_collect_cb(struct flb_input_instance *ins,
                                        struct flb_config *config,
                                        void *in_context)
{
    enum fleet_reload_result result;

    result = in_calyptia_fleet_collect(in_context, config);
    FLB_INPUT_RETURN(result == FLEET_RELOAD_RETRY ? -1 : 0);
}

static int in_calyptia_fleet_collect_once(struct flb_input_instance *ins,
                                          struct flb_config *config,
                                          void *in_context)
{
    enum fleet_reload_result result;
    struct flb_in_calyptia_fleet_config *ctx = in_context;

    flb_input_collector_delete(ctx->initial_fd, ins);
    flb_input_collector_pause(ctx->collect_fd, ins);
    result = in_calyptia_fleet_collect(ctx, config);
    /* Short polling intervals already retry sooner than the startup timer. */
    if (result == FLEET_RELOAD_RETRY && ctx->initial_retries < FLEET_INITIAL_MAX_TRIES &&
        ctx->interval_sec > FLEET_INITIAL_RETRY_INTERVAL_SECONDS) {
        ctx->initial_retries++;
        ctx->initial_fd = flb_input_set_collector_time(ins,
                                                       in_calyptia_fleet_collect_once,
                                                       FLEET_INITIAL_RETRY_INTERVAL_SECONDS,
                                                       FLEET_INITIAL_RETRY_INTERVAL_NANOSECONDS,
                                                       config);
        if (ctx->initial_fd >= 0 && flb_input_collector_start(ctx->initial_fd, ins) == 0) {
            flb_plg_info(ctx->ins, "updating initial configuration with oneshot interval retry");
            FLB_INPUT_RETURN(0);
        }
        flb_plg_error(ctx->ins, "could not initialize collector for fleet input plugin");
    }

    flb_input_collector_resume(ctx->collect_fd, ins);
    FLB_INPUT_RETURN(result == FLEET_RELOAD_RETRY ? -1 : 0);
}

static int create_fleet_directory(struct flb_in_calyptia_fleet_config *ctx)
{
#ifdef FLB_SYSTEM_WINDOWS
    char *separator;
    int ret;
#endif

    if (!fleet_path_component(ctx->machine_id) ||
        !fleet_path_component(ctx->fleet_name ? ctx->fleet_name : ctx->fleet_id)) {
        flb_plg_error(ctx->ins, "invalid machine or fleet name");
        return -1;
    }

    if (ctx->external_config_dir &&
        calyptia_cache_directory(ctx->external_config_dir, FLB_FALSE) != 0) {
        flb_plg_error(ctx->ins, "untrusted external config directory: %s", ctx->external_config_dir);
        return -1;
    }

    ctx->base_dir = generate_base_fleet_directory(ctx);
    if (!ctx->base_dir || calyptia_cache_directory(ctx->config_dir, FLB_TRUE) != 0) {
        flb_plg_error(ctx->ins, "cannot use private fleet cache: %s", ctx->config_dir);
        return -1;
    }
#ifdef FLB_SYSTEM_WINDOWS
    /* The Windows ACL check applies to the last path component. Check the
     * machine directory before creating or opening this Fleet below it. */
    separator = strrchr(ctx->base_dir, PATH_SEPARATOR[0]);
    *separator = '\0';
    ret = calyptia_cache_directory(ctx->base_dir, FLB_TRUE);
    *separator = PATH_SEPARATOR[0];
    if (ret != 0) {
        flb_plg_error(ctx->ins, "cannot use private fleet cache: %s", ctx->config_dir);
        return -1;
    }
#endif
    if (calyptia_cache_directory(ctx->base_dir, FLB_TRUE) != 0) {
        flb_plg_error(ctx->ins, "cannot use private fleet cache: %s", ctx->config_dir);
        return -1;
    }
    return 0;
}

static flb_sds_t fleet_gendir(struct flb_in_calyptia_fleet_config *ctx, time_t timestamp)
{
    flb_sds_t fleetdir;
    flb_sds_t fleetcurdir;

    fleetdir = generate_base_fleet_directory(ctx);
    if (fleetdir == NULL) {
        return NULL;
    }

    fleetcurdir = flb_sds_create_size(strlen(fleetdir) + 32);

    if (fleetcurdir == NULL) {
        flb_sds_destroy(fleetdir);
        return NULL;
    }

    if (flb_sds_printf(&fleetcurdir, "%s" PATH_SEPARATOR "%lld", fleetdir, (long long)timestamp) == NULL) {
        flb_sds_destroy(fleetdir);
        flb_sds_destroy(fleetcurdir);
        return NULL;
    }

    flb_sds_destroy(fleetdir);

    return fleetcurdir;
}

static int fleet_mkdir(struct flb_in_calyptia_fleet_config *ctx, time_t timestamp)
{
    int ret = -1;
    flb_sds_t fleetcurdir;

    fleetcurdir = fleet_gendir(ctx, timestamp);

    if (fleetcurdir != NULL) {
        if (calyptia_cache_directory(fleetcurdir, FLB_TRUE) == 0) {
            ret = 0;
        }
        flb_sds_destroy(fleetcurdir);
    }

    return ret;
}

static int fleet_cur_chdir(struct flb_in_calyptia_fleet_config *ctx)
{
    flb_sds_t fleetcurdir;
    int ret;

    fleetcurdir = fleet_gendir(ctx, ctx->config_timestamp);
    if (fleetcurdir == NULL) {
        return -1;
    }
    ret = calyptia_cache_directory(fleetcurdir, FLB_FALSE);
    if (ret == 0) {
        flb_plg_info(ctx->ins, "changing to config dir: %s", fleetcurdir);
        ret = chdir(fleetcurdir);
    }
    else if (ctx->fleet_config_legacy_format && errno == ENOENT) {
        /* Older standalone .conf files may have no attachment directory. */
        ret = 0;
    }
    flb_sds_destroy(fleetcurdir);

    return ret;
}

static enum fleet_reload_result load_fleet_config(struct flb_in_calyptia_fleet_config *ctx)
{
    static const char *refs[] = {"cur", "old"};
    enum fleet_reload_result pending = FLEET_RELOAD_NONE;
    flb_ctx_t *flb_ctx = flb_context_get();
    flb_sds_t config_path;
    FILE *config_file;
    size_t i;
    enum fleet_reload_result result;

    if (is_fleet_config(ctx, flb_ctx->config)) {
        flb_plg_debug(ctx->ins, "we are already using a configuration file: %s",
                      flb_ctx->config->conf_path_file);
        parse_config_timestamp(ctx, &ctx->config_timestamp);
        return FLEET_RELOAD_NONE;
    }

    /* A valid reference can still point to an unavailable revision. */
    for (i = 0; i < sizeof(refs) / sizeof(refs[0]); i++) {
        config_path = fleet_config_deref(ctx, refs[i]);
        if (config_path == NULL) {
            continue;
        }

        config_file = NULL;
        if (!migrate_flat_yaml_fleet_config_ref(ctx, refs[i], &config_path, &config_file)) {
            flb_sds_destroy(config_path);
            continue;
        }
        result = execute_reload(ctx, config_path, config_file);
        flb_sds_destroy(config_path);
        if (result == FLEET_RELOAD_DIRECTORY_UNAVAILABLE) {
            /* Try the fallback now, then retry the cache on the next poll
             * if no usable revision was found. */
            pending = result;
        }
        else if (result != FLEET_RELOAD_NONE) {
            return result;
        }
    }

    return pending;
}

struct fleet_attachment {
    flb_sds_t path;
    flb_sds_t contents;
    flb_sds_t backup;
    FILE *target;
    FILE *original;
    int changed;
};

struct fleet_revision {
    flb_sds_t path;
    flb_sds_t backup;
    flb_sds_t ref;
    FILE *installed;
    int published;
    int referenced;
    struct fleet_attachment *files;
    size_t count;
};

/* Decode the entire response before touching any existing attachment. */
static int stage_fleet_attachment(struct fleet_attachment *file, const char *directory,
                                  msgpack_object *map, const char *config_path)
{
    msgpack_object *name;
    msgpack_object *contents;
    flb_sds_t component;
    size_t size;

    name = msgpack_lookup_map_key(map, "name");
    contents = msgpack_lookup_map_key(map, "contents");
    if (!name || name->type != MSGPACK_OBJECT_STR || !contents ||
        contents->type != MSGPACK_OBJECT_STR ||
        memchr(name->via.str.ptr, '\0', name->via.str.size)) {
        return -1;
    }

    component = flb_sds_create_len(name->via.str.ptr, name->via.str.size);
    if (!fleet_path_component(component)) {
        flb_sds_destroy(component);
        return -1;
    }
    file->path = flb_sds_create(directory);
    if (!file->path || !flb_sds_printf(&file->path, PATH_SEPARATOR "%s", component)) {
        flb_sds_destroy(component);
        return -1;
    }
    flb_sds_destroy(component);
    if (strcasecmp(file->path, config_path) == 0) {
        return -1;
    }

    size = contents->via.str.size;
    file->contents = flb_sds_create_size(size);
    if (!file->contents ||
        flb_base64_decode((unsigned char *) file->contents, size, &size,
                          (const unsigned char *) contents->via.str.ptr,
                          contents->via.str.size) != 0) {
        return -1;
    }
    flb_sds_len_set(file->contents, size);
    return 0;
}

static int fleet_truncate_stream(FILE *stream)
{
    if (fseek(stream, 0, SEEK_SET) != 0) {
        return -1;
    }
#ifdef FLB_SYSTEM_WINDOWS
    return _chsize_s(_fileno(stream), 0);
#else
    return ftruncate(fileno(stream), 0);
#endif
}

/* Back up an existing file from the validated descriptor. Updating it through
 * that same descriptor preserves trusted symlinks and target permissions. */
static int install_fleet_attachment(struct flb_in_calyptia_fleet_config *ctx,
                                    struct fleet_attachment *file)
{
    FILE *target;
    FILE *backup;
    flb_sds_t path;
    size_t size;
    int failed;

    target = fleet_payload_open(ctx, file->path, "r+b");
    if (target) {
        path = fleet_staging_path(file->path);
        backup = path ? fleet_file_open(ctx, path, "w+bx") : NULL;
        if (!backup) {
            flb_sds_destroy(path);
            fclose(target);
            return -1;
        }
        file->backup = path;
        file->original = backup;
        if (fleet_copy_stream(target, backup) != 0 || fflush(backup) != 0 ||
            fleet_truncate_stream(target) != 0) {
            fclose(target);
            return -1;
        }
    }
    else {
        if (errno != ENOENT) {
            return -1;
        }
        target = fleet_file_open(ctx, file->path, "wbx");
        if (!target) {
            return -1;
        }
    }

    file->target = target;
    file->changed = FLB_TRUE;
    size = flb_sds_len(file->contents);
    failed = fwrite(file->contents, 1, size, target) != size;
    return fflush(target) == 0 && !failed ? 0 : -1;
}

/* Use the installed descriptor as the identity of a newly created entry.
 * If the owner has rotated the name, leave the successor alone. */
static int fleet_path_matches_stream(const char *path, FILE *stream)
{
#ifdef FLB_SYSTEM_WINDOWS
    BY_HANDLE_FILE_INFORMATION original;
    BY_HANDLE_FILE_INFORMATION current;
    HANDLE handle;
    int ret;

    handle = flb_file_open_safe_for_read(path, CP_ACP);
    if (handle == INVALID_HANDLE_VALUE) {
        return FLB_FALSE;
    }
    ret = GetFileInformationByHandle(handle, &current) &&
          GetFileInformationByHandle((HANDLE) _get_osfhandle(_fileno(stream)), &original) &&
          current.dwVolumeSerialNumber == original.dwVolumeSerialNumber &&
          current.nFileIndexHigh == original.nFileIndexHigh &&
          current.nFileIndexLow == original.nFileIndexLow;
    CloseHandle(handle);
    return ret;
#else
    struct stat original;
    struct stat current;

    return fstat(fileno(stream), &original) == 0 && lstat(path, &current) == 0 &&
           original.st_dev == current.st_dev && original.st_ino == current.st_ino;
#endif
}

/* A link or its target may have been rotated while the engine validated the
 * config. Restore only through the descriptor that received the update. */
static int restore_fleet_attachment(struct fleet_attachment *file)
{
    if (!file->backup) {
        if (!fleet_path_matches_stream(file->path, file->target)) {
            return 0;
        }
        return flb_file_unlink_safe(file->path);
    }

    clearerr(file->target);
    if (fseek(file->original, 0, SEEK_SET) != 0 ||
        fleet_truncate_stream(file->target) != 0 ||
        fleet_copy_stream(file->original, file->target) != 0 ||
        fflush(file->target) != 0) {
        return -1;
    }
    return 0;
}

static void finish_fleet_revision(struct fleet_revision *revision, int accepted)
{
    struct fleet_attachment *file;
    int failed;
    int replaced;

    if (!accepted && revision->referenced &&
        flb_file_unlink_safe(revision->ref) != 0 && errno != ENOENT) {
        flb_error("[calyptia_fleet] unable to remove pending reference: %s", revision->ref);
    }
    replaced = revision->published &&
               !fleet_path_matches_stream(revision->path, revision->installed);
    if (revision->installed) {
        fclose(revision->installed);
    }
    if (revision->backup) {
        if (!accepted && (replaced || flb_file_rename_safe(revision->backup, revision->path) != 0)) {
            flb_error("[calyptia_fleet] previous config retained at %s", revision->backup);
        }
        else if (accepted && flb_file_unlink_safe(revision->backup) != 0) {
            flb_warn("[calyptia_fleet] unable to remove config backup: %s", revision->backup);
        }
    }
    else if (!accepted && revision->published && !replaced &&
             flb_file_unlink_safe(revision->path) != 0) {
        flb_error("[calyptia_fleet] unable to remove incomplete config: %s", revision->path);
    }

    /* Roll back in reverse order, including a partially written last file. */
    while (revision->count > 0) {
        file = &revision->files[--revision->count];
        failed = !accepted && file->changed && restore_fleet_attachment(file) != 0;
        if (file->target && fclose(file->target) != 0) {
            failed = FLB_TRUE;
        }
        if (file->original) {
            fclose(file->original);
        }
        if (failed) {
            flb_error("[calyptia_fleet] unable to restore %s, backup: %s",
                      file->path, file->backup ? file->backup : "none");
        }
        else if (file->backup && flb_file_unlink_safe(file->backup) != 0) {
            flb_warn("[calyptia_fleet] unable to remove attachment backup: %s", file->backup);
        }
        flb_sds_destroy(file->backup);
        flb_sds_destroy(file->contents);
        flb_sds_destroy(file->path);
    }
    flb_free(revision->files);
    flb_sds_destroy(revision->backup);
    flb_sds_destroy(revision->path);
    flb_sds_destroy(revision->ref);
    flb_free(revision);
}

static int publish_fleet_revision(struct flb_in_calyptia_fleet_config *ctx, time_t timestamp,
                                  const char *staging, flb_sds_t config_path)
{
    struct flb_http_client *client;
    struct fleet_revision *revision;
    struct fleet_attachment *files = NULL;
    flb_sds_t backup;
    FILE *previous;
    int add_failed = FLB_FALSE;
    msgpack_unpacked result;
    size_t count = 0;
    size_t i;
    size_t off = 0;
    size_t size;
    int root_type;
    int ret = -1;
    char *pack = NULL;
    flb_sds_t directory = NULL;

    client = fleet_http_do(ctx, ctx->fleet_files_url);
    if (!client) {
        return -1;
    }

    revision = flb_calloc(1, sizeof(*revision));
    if (!revision) {
        flb_http_client_destroy(client);
        return -1;
    }
    msgpack_unpacked_init(&result);
    revision->path = flb_sds_create(config_path);
    revision->ref = fleet_config_ref_filename(ctx, "new");
    if (!revision->path || !revision->ref) {
        goto cleanup;
    }
    if (flb_pack_json(client->resp.payload, client->resp.payload_size, &pack, &size,
                      &root_type, NULL) != 0 ||
        msgpack_unpack_next(&result, pack, size, &off) != MSGPACK_UNPACK_SUCCESS ||
        result.data.type != MSGPACK_OBJECT_ARRAY || off != size) {
        flb_plg_warn(ctx->ins, "invalid fleet files response");
        goto cleanup;
    }

    directory = fleet_gendir(ctx, timestamp);
    if (!directory || calyptia_cache_directory(directory, FLB_TRUE) != 0) {
        goto cleanup;
    }
    if (result.data.via.array.size > 0) {
        files = flb_calloc(result.data.via.array.size, sizeof(struct fleet_attachment));
        if (!files) {
            goto cleanup;
        }
        count = result.data.via.array.size;
        revision->count = count;
        revision->files = files;
    }
    for (i = 0; i < count; i++) {
        if (stage_fleet_attachment(&files[i], directory, &result.data.via.array.ptr[i],
                                   config_path) != 0) {
            goto cleanup;
        }
    }
    for (i = 0; i < count; i++) {
        if (install_fleet_attachment(ctx, &files[i]) != 0) {
            goto cleanup;
        }
        flb_sds_destroy(files[i].contents);
        files[i].contents = NULL;
    }
    /* A bootstrap replacement may have the same timestamp as an unreferenced
     * revision. Keep the backups until the engine accepts the replacement. */
    previous = fleet_file_open(ctx, config_path, "rb");
    if (previous) {
        fclose(previous);
        backup = fleet_staging_path(config_path);
        if (!backup || flb_file_rename_safe(config_path, backup) != 0) {
            flb_sds_destroy(backup);
            goto cleanup;
        }
        revision->backup = backup;
    }
    else if (errno != ENOENT) {
        goto cleanup;
    }

    revision->installed = fleet_file_open(ctx, staging, "rb");
    if (!revision->installed || flb_file_rename_safe(staging, config_path) != 0) {
        goto cleanup;
    }
    revision->published = FLB_TRUE;
    if (!calyptia_config_add(ctx, config_path)) {
        add_failed = FLB_TRUE;
        goto cleanup;
    }
    revision->referenced = FLB_TRUE;
    if (execute_reload(ctx, config_path, NULL) != FLEET_RELOAD_STARTED) {
        goto cleanup;
    }
    ctx->pending->revision = revision;
    ret = 0;

cleanup:
    if (ret != 0) {
        finish_fleet_revision(revision, FLB_FALSE);
    }
    if (add_failed) {
        flb_plg_error(ctx->ins, "unable to add config: %s", config_path);
    }
    flb_sds_destroy(directory);
    msgpack_unpacked_destroy(&result);
    flb_free(pack);
    flb_http_client_destroy(client);
    return ret;
}

/* Retire only obsolete markers. An interrupted cleanup can coexist with
 * valid revision files and references needed for an offline startup.
 */
static void cleanup_legacy_config_state(struct flb_in_calyptia_fleet_config *ctx)
{
    static char *markers[] = {"new", "cur", "old"};
    flb_sds_t path;
    size_t i;

    /* A manual reference can still name one of the old marker files. */
    for (i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
        path = fleet_config_deref(ctx, markers[i]);
        if (path != NULL) {
            flb_sds_destroy(path);
            return;
        }
    }

    for (i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
        path = fleet_config_filename(ctx, markers[i]);
        if (path == NULL) {
            flb_errno();
            continue;
        }
        if (flb_file_unlink_safe(path) != 0 && errno != ENOENT) {
            flb_plg_warn(ctx->ins, "unable to remove legacy Fleet marker: %s", path);
        }
        flb_sds_destroy(path);
    }
}

static int in_calyptia_fleet_init(struct flb_input_instance *in,
                          struct flb_config *config, void *data)
{
    int ret;
    int upstream_flags;
    struct flb_in_calyptia_fleet_config *ctx;
    (void) data;
    flb_sds_t new_config_path;

#ifdef _WIN32
    char *tmpdir;
#endif

    flb_plg_info(in, "initializing calyptia fleet input.");

    if (in->host.name == NULL) {
        flb_plg_error(in, "no input 'Host' provided");
        return -1;
    }

    if (calyptia_cache_resolve_property(&in->properties, "config_dir") != 0 ||
        calyptia_cache_resolve_property(&in->properties, "external_config_dir") != 0) {
        flb_plg_error(in, "unable to resolve Fleet configuration directories");
        return -1;
    }

    /* Allocate space for the configuration */
    ctx = flb_calloc(1, sizeof(struct flb_in_calyptia_fleet_config));
    if (!ctx) {
        flb_errno();
        return -1;
    }
    ctx->ins = in;
    ctx->collect_fd = -1;
    ctx->reload_fd = -1;
    ctx->fleet_id_found = FLB_FALSE;
    ctx->config_timestamp = -1;

    /* Load the config map */
    ret = flb_input_config_map_set(in, (void *) ctx);
    if (ret == -1) {
        in_calyptia_fleet_destroy(ctx);
        flb_plg_error(in, "unable to load configuration");
        return -1;
    }

#ifdef _WIN32
    if (ctx->config_dir == NULL) {
        tmpdir = getenv("TEMP");

        if (tmpdir == NULL) {
            flb_plg_error(in, "unable to find temporary directory (%%TEMP%%).");
            in_calyptia_fleet_destroy(ctx);
            return -1;
        }

        ctx->config_dir = flb_sds_create_size(CALYPTIA_MAX_DIR_SIZE);

        if (ctx->config_dir == NULL) {
            flb_plg_error(in, "unable to allocate config-dir.");
            in_calyptia_fleet_destroy(ctx);
            return -1;
        }
        flb_sds_printf(&ctx->config_dir, "%s" PATH_SEPARATOR "%s", tmpdir, "calyptia-fleet");
    }
#endif

    upstream_flags = FLB_IO_TCP;

    if (in->use_tls) {
        upstream_flags |= FLB_IO_TLS;
    }

    ctx->u = flb_upstream_create(config, in->host.name, in->host.port,
                                 upstream_flags, in->tls);

    if (!ctx->u) {
        flb_plg_error(ctx->ins, "could not initialize upstream");
        in_calyptia_fleet_destroy(ctx);
        return -1;
    }

    /* set upstream settings from 'net.*' */
    flb_input_upstream_set(ctx->u, ctx->ins);

    /* Log initial interval values */
    flb_plg_debug(ctx->ins, "initial collector interval: sec=%d nsec=%d",
                  ctx->interval_sec, ctx->interval_nsec);

    if (ctx->interval_sec <= 0 && ctx->interval_nsec <= 0) {
        /* Illegal settings. Override them. */
        ctx->interval_sec = atoi(DEFAULT_INTERVAL_SEC);
        ctx->interval_nsec = atoi(DEFAULT_INTERVAL_NSEC);
        flb_plg_info(ctx->ins, "invalid interval settings, using defaults: sec=%d nsec=%d",
                    ctx->interval_sec, ctx->interval_nsec);
    }

    /* Claim the cache before inspecting refs, running cleanup or starting a reload. */
    if (create_fleet_directory(ctx) != 0) {
        in_calyptia_fleet_destroy(ctx);
        return -1;
    }
    cleanup_legacy_config_state(ctx);
    flb_input_set_context(in, ctx);

    /* refresh calyptia settings before attempting to load the fleet
     * configuration file.
     */
    if (exists_header_fleet_config(ctx) == FLB_TRUE) {
        ctx->cache_load_deferred = create_fleet_header(ctx) == FLB_FALSE;
    }

    /* If there is an uncommitted new config, delete it */
    new_config_path = fleet_config_deref(ctx, "new");
    if (new_config_path != NULL
        && is_new_fleet_config(ctx, config) == FLB_FALSE) {
        flb_plg_warn(ctx->ins, "deleting uncommitted new config: %s", new_config_path);
        if (calyptia_config_delete_by_ref(ctx, "new") == FLB_FALSE) {
            flb_plg_error(ctx->ins, "unable to delete uncommitted new config");
            flb_sds_destroy(new_config_path);
            in_calyptia_fleet_destroy(ctx);
            return -1;
        }
        flb_sds_destroy(new_config_path);
    } else if (new_config_path != NULL) {
        flb_sds_destroy(new_config_path);
    }

    if (!ctx->cache_load_deferred) {
        ret = load_fleet_config(ctx);
        ctx->cache_load_deferred = ret == FLEET_RELOAD_RETRY ||
                                   ret == FLEET_RELOAD_DIRECTORY_UNAVAILABLE;
    }

    /* Set our collector based on time */
    ret = flb_input_set_collector_time(in,
                                       in_calyptia_fleet_collect_cb,
                                       ctx->interval_sec,
                                       ctx->interval_nsec,
                                       config);

    if (ret == -1) {
        flb_plg_error(ctx->ins, "could not initialize collector for fleet input plugin");
        in_calyptia_fleet_destroy(ctx);
        return -1;
    }

    ctx->collect_fd = ret;
    flb_plg_info(ctx->ins, "fleet collector initialized with interval: %d sec %d nsec",
                 ctx->interval_sec, ctx->interval_nsec);

    if (ctx->pending) {
        /* Keep the regular collector available if the cached reload fails. */
        return 0;
    }
    if (is_fleet_config(ctx, config)) {
        calyptia_config_commit(ctx);
    }
    else {
        /* Attempt to fetch the configuration upon first startup.
         */
        ctx->initial_retries = 0;
        ctx->initial_fd = flb_input_set_collector_time(in,
                                                       in_calyptia_fleet_collect_once,
                                                       0,
                                                       0,
                                                       config);
        if (ctx->initial_fd == -1) {
            flb_plg_error(ctx->ins, "could not initialize collector for fleet input plugin");
            in_calyptia_fleet_destroy(ctx);
            return -1;
        }
        flb_plg_info(ctx->ins, "updating initial configuration with oneshot interval");
    }

    return 0;
}

static void cb_in_calyptia_fleet_pause(void *data, struct flb_config *config)
{
    struct flb_in_calyptia_fleet_config *ctx = data;
    flb_input_collector_pause(ctx->collect_fd, ctx->ins);
}

static void cb_in_calyptia_fleet_resume(void *data, struct flb_config *config)
{
    struct flb_in_calyptia_fleet_config *ctx = data;
    if (ctx->collect_fd >= 0) {
        flb_input_collector_resume(ctx->collect_fd, ctx->ins);
    }
}

static void in_calyptia_fleet_destroy(struct flb_in_calyptia_fleet_config *ctx)
{
    if (!ctx) {
        return;
    }

    flb_sds_destroy(ctx->base_dir);

    if (ctx->fleet_url) {
        flb_sds_destroy(ctx->fleet_url);
    }

    if (ctx->fleet_files_url) {
        flb_sds_destroy(ctx->fleet_files_url);
    }

    if (ctx->fleet_id && ctx->fleet_id_found) {
        flb_sds_destroy(ctx->fleet_id);
    }

    if (ctx->collect_fd >= 0) {
        flb_input_collector_delete(ctx->collect_fd, ctx->ins);
    }

    cancel_fleet_reload(ctx, FLB_TRUE);
    if (ctx->reload_fd >= 0) {
        flb_input_collector_delete(ctx->reload_fd, ctx->ins);
    }

    if (ctx->u) {
        flb_upstream_destroy(ctx->u);
    }

    flb_free(ctx);
}

static int in_calyptia_fleet_exit(void *data, struct flb_config *config)
{
    (void) *config;
    in_calyptia_fleet_destroy((struct flb_in_calyptia_fleet_config *)data);
    return 0;
}

static struct flb_config_map config_map[] = {
    {
     FLB_CONFIG_MAP_BOOL, "follow_symlinks", "true",
     0, FLB_TRUE, offsetof(struct flb_in_calyptia_fleet_config, follow_symlinks),
     "Follow file symlinks for Fleet configurations and attachments. Set false to "
     "reject them. Cache directories, metadata and cleanup never follow links."
    },
    {
     FLB_CONFIG_MAP_STR, "external_config_dir", NULL,
     0, FLB_TRUE, offsetof(struct flb_in_calyptia_fleet_config, external_config_dir),
     "Trusted directory for read-only external Fleet configuration references."
    },
    {
     FLB_CONFIG_MAP_STR, "api_key", NULL,
     FLB_CONFIG_MAP_SENSITIVE, FLB_TRUE, offsetof(struct flb_in_calyptia_fleet_config, api_key),
     "Calyptia Cloud API Key."
    },
    {
     FLB_CONFIG_MAP_STR, "config_dir", FLEET_DEFAULT_CONFIG_DIR,
     0, FLB_TRUE, offsetof(struct flb_in_calyptia_fleet_config, config_dir),
     "Base path for the configuration directory."
    },
    {
     FLB_CONFIG_MAP_STR, "fleet_id", NULL,
     0, FLB_TRUE, offsetof(struct flb_in_calyptia_fleet_config, fleet_id),
     "Calyptia Fleet ID."
    },
    {
     FLB_CONFIG_MAP_STR, "fleet_name", NULL,
     0, FLB_TRUE, offsetof(struct flb_in_calyptia_fleet_config, fleet_name),
     "Calyptia Fleet Name (used to lookup the fleet ID via the cloud API)."
    },
    {
     FLB_CONFIG_MAP_STR, "machine_id", NULL,
     0, FLB_TRUE, offsetof(struct flb_in_calyptia_fleet_config, machine_id),
     "Agent Machine ID."
    },
    {
      FLB_CONFIG_MAP_INT, "max_http_buffer_size", DEFAULT_MAX_HTTP_BUFFER_SIZE,
      0, FLB_TRUE, offsetof(struct flb_in_calyptia_fleet_config, max_http_buffer_size),
      "Set the maximum size for http buffers when communicating with the API"
    },
    {
      FLB_CONFIG_MAP_INT, "interval_sec", DEFAULT_INTERVAL_SEC,
      0, FLB_TRUE, offsetof(struct flb_in_calyptia_fleet_config, interval_sec),
      "Set the collector interval"
    },
    {
      FLB_CONFIG_MAP_INT, "interval_nsec", DEFAULT_INTERVAL_NSEC,
      0, FLB_TRUE, offsetof(struct flb_in_calyptia_fleet_config, interval_nsec),
      "Set the collector interval (nanoseconds)"
    },
    {
     FLB_CONFIG_MAP_BOOL, "fleet_config_legacy_format", "true",
     0, FLB_TRUE, offsetof(struct flb_in_calyptia_fleet_config, fleet_config_legacy_format),
     "If set, use legacy (TOML) format for configuration files."
    },
    /* EOF */
    {0}
};

/* Plugin reference */
struct flb_input_plugin in_calyptia_fleet_plugin = {
    .name         = "calyptia_fleet",
    .description  = "Calyptia Fleet Input",
    .cb_init      = in_calyptia_fleet_init,
    .cb_pre_run   = NULL,
    .cb_collect   = in_calyptia_fleet_collect_cb,
    .cb_resume    = cb_in_calyptia_fleet_resume,
    .cb_pause     = cb_in_calyptia_fleet_pause,
    .cb_flush_buf = NULL,
    .cb_exit      = in_calyptia_fleet_exit,
    .config_map   = config_map,
    .flags        = FLB_INPUT_NET|FLB_INPUT_CORO|FLB_IO_OPT_TLS|FLB_INPUT_PRIVATE
};
