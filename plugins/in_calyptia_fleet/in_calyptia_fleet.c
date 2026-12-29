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

static int load_fleet_config(struct flb_in_calyptia_fleet_config *ctx);
static int fleet_cur_chdir(struct flb_in_calyptia_fleet_config *ctx,
                           const char *cfg_path, time_t timestamp);
static flb_sds_t fleet_gendir(struct flb_in_calyptia_fleet_config *ctx, time_t timestamp);
static int fleet_mkdir(struct flb_in_calyptia_fleet_config *ctx, time_t timestamp);
static time_t fleet_config_path_timestamp(struct flb_in_calyptia_fleet_config *ctx,
                                          const char *path);
static int get_calyptia_files(struct flb_in_calyptia_fleet_config *ctx,
                              time_t timestamp);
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

    if (ctx == NULL) {
        return NULL;
    }

    tmp = flb_sds_create_size(CALYPTIA_MAX_DIR_SIZE);
    if (tmp == NULL) {
        return NULL;
    }

    if (ctx->config_dir == NULL || ctx->machine_id == NULL) {
        flb_sds_destroy(tmp);
        return NULL;
    }

    if (ctx->fleet_name != NULL) {
        fleet_dir = flb_sds_printf(&tmp, "%s" PATH_SEPARATOR "%s" PATH_SEPARATOR "%s",
                                   ctx->config_dir, ctx->machine_id, ctx->fleet_name);
    }
    else if (ctx->fleet_id != NULL) {
        fleet_dir = flb_sds_printf(&tmp, "%s" PATH_SEPARATOR "%s" PATH_SEPARATOR "%s",
                                   ctx->config_dir, ctx->machine_id, ctx->fleet_id);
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

static FILE *fleet_file_open(struct flb_in_calyptia_fleet_config *ctx,
                             const char *path, const char *mode);

/**
 * Returns the full path of the config pointed to by ref_name's reference file.
 * If the reference file is not found, this returns NULL.
 */
static flb_sds_t fleet_config_deref(struct flb_in_calyptia_fleet_config *ctx,
                                    const char *ref_name)
{
    flb_sds_t ref_filename;
    flb_sds_t config_path = NULL;
    FILE *ref_file_ptr;
    char line[PATH_MAX];

    ref_filename = fleet_config_ref_filename(ctx, ref_name);
    if (ref_filename == NULL) {
        return NULL;
    }

    ref_file_ptr = fleet_file_open(ctx, ref_filename, "r");
    if (ref_file_ptr == NULL) {
        if (errno == ENOENT) {
            flb_plg_debug(ctx->ins, "fleet_config_deref: ref file does not exist: %s", ref_filename);
        } else {
            flb_errno();
            flb_plg_warn(ctx->ins, "fleet_config_deref: unable to open ref file: %s", ref_filename);
        }
        flb_sds_destroy(ref_filename);
        return NULL;
    }

    if (fgets(line, sizeof(line), ref_file_ptr) != NULL) {
        size_t len = strlen(line);

        /* Check if line was truncated (no newline at end) */
        if (len > 0 && line[len - 1] != '\n') {
            flb_plg_error(ctx->ins, "fleet_config_deref: line from reference file was truncated: %s", ref_filename);
            fclose(ref_file_ptr);
            flb_sds_destroy(ref_filename);
            return NULL;
        }

        /* Remove trailing newline if present */
        if (len > 0 && line[len - 1] == '\n') {
            line[len - 1] = '\0';
        }
        config_path = flb_sds_create(line);
    }

    fclose(ref_file_ptr);
    flb_sds_destroy(ref_filename);

    return config_path;
}

static FILE *fleet_file_open(struct flb_in_calyptia_fleet_config *ctx,
                             const char *path, const char *mode)
{
    if (ctx->follow_symlinks) {
        return fopen(path, mode);
    }
    return flb_file_fopen_safe(NULL, path, mode, 0);
}

static int fleet_file_unlink(struct flb_in_calyptia_fleet_config *ctx, const char *path)
{
    if (ctx->follow_symlinks) {
        return unlink(path);
    }
    return flb_file_unlink_safe(path);
}

static int fleet_directory_create(struct flb_in_calyptia_fleet_config *ctx,
                                   const char *path)
{
    struct stat st;

    if (!ctx->follow_symlinks) {
        return flb_file_mkdir_safe(path, 0700);
    }
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        return 0;
    }
    return flb_utils_mkdir(path, 0700);
}

/**
 * Atomically renames old_path to new_path.
 * Returns FLB_TRUE if successful, FLB_FALSE otherwise.
 */
static int rename_file(struct flb_in_calyptia_fleet_config *ctx,
                        const char *old_path, const char *new_path)
{
    if (!ctx->follow_symlinks) {
        return flb_file_rename_safe(old_path, new_path) == 0 ? FLB_TRUE : FLB_FALSE;
    }
#ifdef _WIN32
    if (MoveFileExA(old_path, new_path,
                   MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0) {
        return FLB_TRUE;
    }
    return FLB_FALSE;
#else
    if (rename(old_path, new_path) == 0) {
        return FLB_TRUE;
    }
    return FLB_FALSE;
#endif
}

static int copy_file_atomic(struct flb_in_calyptia_fleet_config *ctx,
                            const char *source_path,
                            const char *target_path)
{
    FILE *target_file;
    flb_sds_t temp_path;
    char *buf;
    size_t size;
    size_t written;
    int ret;
    int close_ret;

    if (ctx->follow_symlinks) {
        ret = flb_utils_read_file((char *) source_path, &buf, &size);
    }
    else {
        ret = flb_utils_read_file_offset_safe((char *) source_path, 0, 0, &buf, &size);
    }
    if (ret != 0) {
        flb_plg_warn(ctx->ins, "unable to read file for migration: %s", source_path);
        return FLB_FALSE;
    }

    temp_path = flb_sds_create_size(strlen(target_path) + 5);
    if (temp_path == NULL) {
        flb_free(buf);
        return FLB_FALSE;
    }

    if (flb_sds_printf(&temp_path, "%s.tmp", target_path) == NULL) {
        flb_sds_destroy(temp_path);
        flb_free(buf);
        return FLB_FALSE;
    }

    target_file = fleet_file_open(ctx, temp_path, "wb");
    if (target_file == NULL) {
        flb_errno();
        flb_plg_warn(ctx->ins, "unable to open migration temp file: %s", temp_path);
        flb_sds_destroy(temp_path);
        flb_free(buf);
        return FLB_FALSE;
    }

    written = fwrite(buf, 1, size, target_file);
    flb_free(buf);

    if (written != size) {
        flb_plg_warn(ctx->ins, "truncated write during migration: %s", temp_path);
        fclose(target_file);
        fleet_file_unlink(ctx, temp_path);
        flb_sds_destroy(temp_path);
        return FLB_FALSE;
    }

    close_ret = fclose(target_file);
    if (close_ret != 0) {
        flb_errno();
        flb_plg_warn(ctx->ins, "unable to close migration temp file: %s", temp_path);
        fleet_file_unlink(ctx, temp_path);
        flb_sds_destroy(temp_path);
        return FLB_FALSE;
    }

    if (rename_file(ctx, temp_path, target_path) != FLB_TRUE) {
        flb_plg_warn(ctx->ins, "unable to move migrated config into place: %s", target_path);
        fleet_file_unlink(ctx, temp_path);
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
    size_t to_write;
    size_t written;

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

    to_write = strlen(config_path);
    written = fwrite(config_path, 1, to_write, temp_file_ptr);
    if (written != to_write) {
        flb_plg_error(ctx->ins, "fleet_config_set_ref: unable to write to temp file: %s", temp_filename);
        fclose(temp_file_ptr);
        fleet_file_unlink(ctx, temp_filename);
        flb_sds_destroy(ref_filename);
        flb_sds_destroy(temp_filename);
        return FLB_FALSE;
    }

    fputc('\n', temp_file_ptr);
    fclose(temp_file_ptr);

    /* Rename the temporary file to the ref file */
    if (rename_file(ctx, temp_filename, ref_filename) != FLB_TRUE) {
        flb_plg_error(ctx->ins, "fleet_config_set_ref: unable to rename temp file to ref file: %s -> %s",
                      temp_filename, ref_filename);
        fleet_file_unlink(ctx, temp_filename);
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
    char *sep;

    fname = basename(path);

    if (!ctx->fleet_config_legacy_format && strcmp(fname, "config.yaml") == 0) {
        sep = strrchr(path, PATH_SEPARATOR[0]);
        if (sep == NULL) {
            return NULL;
        }

        *sep = '\0';
        fname = basename(path);
    }

    return fname;
}

static time_t fleet_config_timestamp_value(struct flb_in_calyptia_fleet_config *ctx,
                                           char *fname,
                                           int allow_bare)
{
    char *end;
    long long val;

    if (ctx == NULL || fname == NULL) {
        return 0;
    }

    errno = 0;
    val = strtoll(fname, &end, 10);
    if ((errno == ERANGE && (val == LONG_MAX || val == LONG_MIN)) ||
        (errno != 0 && val == 0) ||
        val <= 0) {
        return 0;
    }

    if (ctx->fleet_config_legacy_format) {
        if (strcmp(end, ".conf") == 0) {
            return (time_t) val;
        }
    }
    else if (strcmp(end, ".yaml") == 0 || (allow_bare == FLB_TRUE && *end == '\0')) {
        return (time_t) val;
    }

    return 0;
}

static int is_owned_nested_fleet_config(struct flb_in_calyptia_fleet_config *ctx,
                                        const char *path)
{
    char realname[CALYPTIA_MAX_DIR_SIZE] = {0};
    char *fname;
    int ret;

    if (ctx == NULL || path == NULL || ctx->fleet_config_legacy_format) {
        return FLB_FALSE;
    }

    ret = snprintf(realname, sizeof(realname), "%s", path);
    if (ret < 0 || (size_t) ret >= sizeof(realname)) {
        return FLB_FALSE;
    }

    fname = basename(realname);
    if (strcmp(fname, "config.yaml") != 0) {
        return FLB_FALSE;
    }

    return fleet_config_path_timestamp(ctx, path) > 0 ? FLB_TRUE : FLB_FALSE;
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
    char realname[CALYPTIA_MAX_DIR_SIZE] = {0};
    flb_sds_t base_dir;
    char *fname;
    char *sep;
    int ret;
    time_t timestamp;

    if (path == NULL || ctx == NULL) {
        return 0;
    }

    ret = snprintf(realname, sizeof(realname), "%s", path);
    if (ret < 0 || (size_t) ret >= sizeof(realname)) {
        return 0;
    }

    base_dir = generate_base_fleet_directory(ctx);
    if (base_dir == NULL) {
        return 0;
    }

    timestamp = 0;
    fname = basename(realname);
    if (!ctx->fleet_config_legacy_format && strcmp(fname, "config.yaml") == 0) {
        sep = strrchr(realname, PATH_SEPARATOR[0]);
        if (sep == NULL) {
            goto out;
        }
        *sep = '\0';

        sep = strrchr(realname, PATH_SEPARATOR[0]);
        if (sep == NULL) {
            goto out;
        }
        fname = sep + 1;
        *sep = '\0';
    }
    else {
        sep = strrchr(realname, PATH_SEPARATOR[0]);
        if (sep == NULL) {
            goto out;
        }
        fname = sep + 1;
        *sep = '\0';
    }

    if (strcmp(realname, base_dir) == 0) {
        timestamp = fleet_config_timestamp_value(ctx, fname, FLB_TRUE);
    }

out:
    flb_sds_destroy(base_dir);
    return timestamp;
}

static time_t flat_yaml_fleet_config_timestamp(struct flb_in_calyptia_fleet_config *ctx,
                                               const char *path)
{
    char realname[CALYPTIA_MAX_DIR_SIZE] = {0};
    flb_sds_t base_dir;
    char *fname;
    char *sep;
    char *end;
    long long val;
    int ret;

    if (path == NULL || ctx == NULL || ctx->fleet_config_legacy_format) {
        return 0;
    }

    ret = snprintf(realname, sizeof(realname), "%s", path);
    if (ret < 0 || (size_t) ret >= sizeof(realname)) {
        return 0;
    }

    fname = basename(realname);
    errno = 0;
    val = strtoll(fname, &end, 10);
    if ((errno == ERANGE && (val == LONG_MAX || val == LONG_MIN)) ||
        (errno != 0 && val == 0) ||
        val <= 0 ||
        strcmp(end, ".yaml") != 0) {
        return 0;
    }

    sep = strrchr(realname, PATH_SEPARATOR[0]);
    if (sep == NULL) {
        return 0;
    }
    *sep = '\0';

    base_dir = generate_base_fleet_directory(ctx);
    if (base_dir == NULL) {
        return 0;
    }

    ret = strcmp(realname, base_dir) == 0 ? FLB_TRUE : FLB_FALSE;
    flb_sds_destroy(base_dir);

    return ret == FLB_TRUE ? (time_t) val : 0;
}

static int migrate_flat_yaml_fleet_config_ref(struct flb_in_calyptia_fleet_config *ctx,
                                              const char *ref_name,
                                              flb_sds_t *config_path,
                                              FILE **config_file)
{
    flb_sds_t migrated_path;
    time_t timestamp;
    struct stat st;
    int exists;
    int copied;
    int ref_updated;

    if (ctx == NULL || ref_name == NULL || config_path == NULL || *config_path == NULL) {
        return FLB_TRUE;
    }

    timestamp = flat_yaml_fleet_config_timestamp(ctx, *config_path);
    if (timestamp <= 0) {
        return FLB_TRUE;
    }

    migrated_path = time_fleet_config_filename(ctx, timestamp);
    if (migrated_path == NULL) {
        return FLB_FALSE;
    }

    copied = FLB_FALSE;
    if (ctx->follow_symlinks) {
        exists = stat(migrated_path, &st) == 0;
        if (exists && !S_ISREG(st.st_mode)) {
            flb_plg_warn(ctx->ins, "migrated config path is not a regular file: %s",
                         migrated_path);
            flb_sds_destroy(migrated_path);
            return FLB_TRUE;
        }
    }
    else {
        *config_file = flb_file_fopen_safe(NULL, migrated_path, "rb", 0);
        exists = *config_file != NULL;
        if (!exists && errno != ENOENT) {
            flb_plg_warn(ctx->ins, "unable to open migrated config safely: %s",
                         migrated_path);
            flb_sds_destroy(migrated_path);
            return FLB_FALSE;
        }
    }

    if (!exists) {
        if (fleet_mkdir(ctx, timestamp) != 0) {
            flb_plg_warn(ctx->ins, "unable to create migrated config directory");
            flb_sds_destroy(migrated_path);
            return ctx->follow_symlinks ? FLB_TRUE : FLB_FALSE;
        }

        if (copy_file_atomic(ctx, *config_path, migrated_path) == FLB_FALSE) {
            flb_sds_destroy(migrated_path);
            /* Hardened reads must not fall back to reloading the rejected source. */
            return ctx->follow_symlinks ? FLB_TRUE : FLB_FALSE;
        }
        copied = FLB_TRUE;
        if (!ctx->follow_symlinks) {
            *config_file = flb_file_fopen_safe(NULL, migrated_path, "rb", 0);
            if (*config_file == NULL) {
                flb_sds_destroy(migrated_path);
                return FLB_FALSE;
            }
        }
    }

    ref_updated = fleet_config_set_ref(ctx, ref_name, migrated_path);
    if (ref_updated == FLB_FALSE) {
        flb_plg_warn(ctx->ins, "unable to update migrated config reference: %s", ref_name);
    }
    else if (copied == FLB_TRUE) {
        if (fleet_file_unlink(ctx, *config_path) != 0) {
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
    int ret = FLB_FALSE;
    flb_sds_t config_path;

    config_path = fleet_config_deref(ctx, ref_name);
    if (config_path == NULL) {
        return FLB_FALSE;
    }

    ret = access(config_path, F_OK) == 0 ? FLB_TRUE : FLB_FALSE;
    flb_sds_destroy(config_path);

    return ret;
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

/* Resolve paths before chdir without following symlinks. The cache directory
 * may not exist yet when we generate the first configuration. */
static flb_sds_t fleet_absolute_path(const char *path)
{
    char buffer[PATH_MAX];

#ifdef _WIN32
    if (!_fullpath(buffer, path, sizeof(buffer))) {
        return NULL;
    }
    return flb_sds_create(buffer);
#else
    flb_sds_t result;

    if (path[0] == '/') {
        return flb_sds_create(path);
    }
    if (!getcwd(buffer, sizeof(buffer))) {
        return NULL;
    }
    result = flb_sds_create(buffer);
    if (!result || !flb_sds_printf(&result, "%s%s", strcmp(buffer, "/") == 0 ? "" : "/", path)) {
        flb_sds_destroy(result);
        return NULL;
    }
    return result;
#endif
}

/* Takes ownership of config_file when the migration already opened it. */
static int execute_reload(struct flb_in_calyptia_fleet_config *ctx,
                          flb_sds_t cfg_path, FILE *config_file, const char *ref_name)
{
    long timestamp;
    char *previous_dir;
    flb_sds_t reload_path = NULL;

    if (!ctx->follow_symlinks && config_file == NULL) {
        config_file = flb_file_fopen_safe(NULL, cfg_path, "rb", 0);
        if (config_file == NULL) {
            flb_plg_error(ctx->ins, "unable to open fleet config safely: %s", cfg_path);
            return FLB_FALSE;
        }
    }
    if (parse_config_name_timestamp(ctx, cfg_path, &timestamp) != FLB_TRUE) {
        goto file_error;
    }

    previous_dir = flb_malloc(PATH_MAX);
    if (!previous_dir || !getcwd(previous_dir, PATH_MAX)) {
        flb_errno();
        flb_free(previous_dir);
        goto file_error;
    }

    reload_path = fleet_absolute_path(cfg_path);
    if (!reload_path) {
        flb_free(previous_dir);
        goto file_error;
    }

    /* The replacement matches its absolute configuration path against the
     * cached reference. Preserve that identity across the directory change. */
    if (ref_name && strcmp(cfg_path, reload_path) != 0 &&
        !fleet_config_set_ref(ctx, ref_name, reload_path)) {
        flb_plg_error(ctx->ins, "unable to update %s configuration reference", ref_name);
        flb_free(previous_dir);
        goto file_error;
    }

    if (fleet_cur_chdir(ctx, reload_path, timestamp) == -1) {
        flb_errno();
        flb_plg_error(ctx->ins, "unable to change to configuration directory");
        flb_free(previous_dir);
        goto file_error;
    }

    /* The main loop owns reload and can discard a pending request on shutdown. */
    if (flb_reload_schedule(ctx->ins->config, reload_path, config_file, 5) != 0) {
        flb_plg_error(ctx->ins, "unable to schedule reload of %s", cfg_path);
        if (chdir(previous_dir) != 0) {
            flb_errno();
        }
        flb_free(previous_dir);
        goto file_error;
    }

    /* Keep polling with the active revision. Only the replacement instance
     * adopts the candidate timestamp after a successful reload. */
    ctx->previous_dir = previous_dir;
    flb_plg_info(ctx->ins, "loading configuration from %s.", reload_path);
    flb_sds_destroy(reload_path);
    return FLB_TRUE;

file_error:
    flb_sds_destroy(reload_path);
    if (config_file != NULL) {
        fclose(config_file);
    }
    return FLB_FALSE;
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
    flb_sds_t glob_pattern = NULL;
    struct cfl_array *files = NULL;
    size_t idx;
    int ret;
    time_t file_timestamp;
    const char *file_extension;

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
        file_timestamp = fleet_config_path_timestamp(ctx, files->entries[idx]->data.as_string);
        if (file_timestamp == 0) {
            continue;
        }

        /* Check if existing file timestamp is greater than or equal to new timestamp */
        if (file_timestamp >= new_timestamp) {
            flb_plg_debug(ctx->ins,
                          "existing file with timestamp %lld >= new timestamp %lld",
                          (long long)file_timestamp, (long long)new_timestamp);
            ret = FLB_FALSE;
            break;
        }
    }

    cfl_array_destroy(files);
    flb_sds_destroy(base_dir);
    flb_sds_destroy(glob_pattern);

    return ret;
}

static int get_calyptia_file(struct flb_in_calyptia_fleet_config *ctx,
                             flb_sds_t url,
                             const char *hdr,
                             const char *dst,
                             time_t *time_last_modified)
{
    struct flb_http_client *client;
    size_t len;
    FILE *fp;
    int ret = -1;
    const char *fbit_last_modified;
    struct flb_tm tm_last_modified = { 0 };
    int fbit_last_modified_len;
    time_t last_modified;
    flb_sds_t fname;
    flb_ctx_t *flb_ctx;
    int is_newer;
    int not_using_fleet;

    if (ctx == NULL || url == NULL) {
        return -1;
    }

    client = fleet_http_do(ctx, url);
    if (client == NULL) {
        return -1;
    }

    ret = case_header_lookup(client, "Last-modified", strlen("Last-modified"),
                             &fbit_last_modified, &fbit_last_modified_len);

    if (ret < 0) {
        goto client_error;
    }

    if (dst == NULL) {
        // Assuming this is the base Fleet config file
        flb_strptime(fbit_last_modified, "%a, %d %B %Y %H:%M:%S GMT", &tm_last_modified);
        last_modified = mktime(&tm_last_modified.tm);
    
        /* Check if there are existing files with timestamps >= new timestamp
        * OR if we're not currently using a fleet config (first run scenario)
        */
        flb_ctx = flb_context_get();
        is_newer = check_timestamp_is_newer(ctx, last_modified);
        not_using_fleet = (flb_ctx && flb_ctx->config && is_fleet_config(ctx, flb_ctx->config) == FLB_FALSE);
        
        if (is_newer == FLB_FALSE && not_using_fleet == FLB_FALSE) {
            flb_plg_debug(ctx->ins, "not creating file with timestamp %lld since it is not newer than existing files",
                         (long long)last_modified);
            ret = -1;
            goto client_error;
        }
        else {
            if (not_using_fleet) {
                flb_plg_info(ctx->ins, "creating config file with timestamp %lld (not currently using fleet config)",
                                (long long)last_modified);
            }
            else {
                flb_plg_info(ctx->ins, "creating config file with timestamp %lld",
                             (long long)last_modified);
            }
        }

        if (!ctx->fleet_config_legacy_format && fleet_mkdir(ctx, last_modified) != 0) {
            flb_plg_error(ctx->ins, "unable to create fleet config directory");
            ret = -1;
            goto client_error;
        }

        fname = time_fleet_config_filename(ctx, last_modified);
    }
    else {
        // Fleet File file
        fname = flb_sds_create_len(dst, strlen(dst));
    }

    if (fname == NULL) {
        goto file_name_error;
    }

    if (access(fname, F_OK) == 0) {
        ret = 0;
        goto file_error;
    }


    fp = fleet_file_open(ctx, fname, "w+");

    if (fp == NULL) {
        goto file_error;
    }

    if (hdr != NULL) {
        len = fwrite(hdr, strlen(hdr), 1, fp);
        if (len < 1) {
            flb_plg_error(ctx->ins, "truncated write: %s", dst);
            goto file_write_error;
        }
    }

    len = fwrite(client->resp.payload, client->resp.payload_size, 1, fp);
    if (len < 1) {
        flb_plg_error(ctx->ins, "truncated write: %s", dst);
        goto file_write_error;
    }

    if (time_last_modified) {
        *time_last_modified = last_modified;
    }

    ret = 1;

file_write_error:
    fclose(fp);
file_name_error:
file_error:
    flb_sds_destroy(fname);
client_error:
    flb_http_client_destroy(client);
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

/**
 * Deletes the directory at path and all the files in it.
 * FLB_TRUE is returned if successful, otherwise FLB_FALSE.
 */
static int delete_dir(struct flb_in_calyptia_fleet_config *ctx, const char *path)
{
    flb_sds_t glob_pattern;
    struct cfl_array *files;
    struct stat st;
    size_t idx;
    int ret = FLB_TRUE;

    if (path == NULL) {
        return FLB_FALSE;
    }
    if (!ctx->follow_symlinks) {
        return delete_dir_safe(path);
    }
    glob_pattern = flb_sds_create(path);
    if (glob_pattern == NULL) {
        return FLB_FALSE;
    }
    if (flb_sds_cat_safe(&glob_pattern, PATH_SEPARATOR "*", strlen(PATH_SEPARATOR "*")) != 0) {
        flb_sds_destroy(glob_pattern);
        return FLB_FALSE;
    }
    files = read_glob(glob_pattern);
    flb_sds_destroy(glob_pattern);
    if (files != NULL) {
        for (idx = 0; idx < files->entry_count; idx++) {
            if (stat(files->entries[idx]->data.as_string, &st) == 0) {
                if (S_ISDIR(st.st_mode)) {
                    if (delete_dir(ctx, files->entries[idx]->data.as_string) != FLB_TRUE) {
                        ret = FLB_FALSE;
                    }
                }
                else {
                    if (unlink(files->entries[idx]->data.as_string) != 0) {
                        ret = FLB_FALSE;
                    }
                }
            }
            else {
                ret = FLB_FALSE;
            }
        }
        cfl_array_destroy(files);
    }
    if (rmdir(path) != 0) {
        ret = FLB_FALSE;
    }
    return ret;
}

/**
 * Dereferences the config file from the ref_name and deletes all files and
 * directories for that config.
 * Returns FLB_TRUE if successful, otherwise FLB_FALSE.
*/
static int calyptia_config_delete_by_ref(struct flb_in_calyptia_fleet_config *ctx,
                                         const char *ref_name)
{
    struct cfl_array *confs;
    flb_sds_t config_path;
    flb_sds_t ref_filename;
    char *ext;
    char *fname;
    int idx;
    struct stat entry_stat;
    const char *entry_path;

    if (ctx == NULL) {
        return FLB_FALSE;
    }

    config_path = fleet_config_deref(ctx, ref_name);
    if (config_path == NULL) {
        return FLB_FALSE;
    }

    fname = strrchr(config_path, PATH_SEPARATOR[0]);
    if (fname != NULL && is_owned_nested_fleet_config(ctx, config_path) == FLB_TRUE) {
        *fname = '\0';
        flb_plg_info(ctx->ins, "deleting config directory: %s", config_path);

        if (delete_dir(ctx, config_path) == FLB_FALSE) {
            flb_plg_warn(ctx->ins, "unable to delete config directory: %s", config_path);
        }

        goto delete_ref;
    }

    /* Replace the extension with a glob (e.g. "/a/b.yaml" -> "/a/b*") */
    ext = strrchr(config_path, '.');
    if (ext == NULL) {
        flb_plg_error(ctx->ins, "referenced config path has no extension: %s", config_path);
        flb_sds_destroy(config_path);
        return FLB_FALSE;
    }

    /* Safely truncate at the extension and append "*" */
    flb_sds_len_set(config_path, ext - config_path);
    if (flb_sds_cat_safe(&config_path, "*", 1) != 0) {
        flb_plg_error(ctx->ins, "failed to modify config path for glob pattern");
        flb_sds_destroy(config_path);
        return FLB_FALSE;
    }

    /* Delete all files and directories that match the prefix pattern */
    confs = read_glob(config_path);
    if (confs == NULL) {
        flb_plg_warn(ctx->ins, "config glob did not return any files: %s", config_path);
        flb_sds_destroy(config_path);
        return FLB_TRUE;
    }
    for (idx = 0; idx < confs->entry_count; idx++) {
        entry_path = confs->entries[idx]->data.as_string;
        if (!ctx->follow_symlinks) {
            if (delete_dir_safe(entry_path) == FLB_FALSE) {
                flb_plg_warn(ctx->ins, "unable to delete config entry: %s", entry_path);
            }
            continue;
        }
        if (stat(entry_path, &entry_stat) == 0) {
            if (S_ISDIR(entry_stat.st_mode)) {
                flb_plg_info(ctx->ins, "deleting config directory: %s", entry_path);
                if (delete_dir(ctx, entry_path) == FLB_FALSE) {
                    flb_plg_warn(ctx->ins, "unable to delete config directory: %s", entry_path);
                }
            }
            else {
                flb_plg_info(ctx->ins, "deleting config file: %s", entry_path);
                if (unlink(entry_path) != 0) {
                    flb_plg_warn(ctx->ins, "unable to delete config file: %s", entry_path);
                }
            }
        }
    }

    cfl_array_destroy(confs);

delete_ref:
    /* Delete the reference file itself */
    ref_filename = fleet_config_ref_filename(ctx, ref_name);
    if (ref_filename != NULL) {
        flb_plg_info(ctx->ins, "deleting config ref file: %s", ref_filename);
        if (fleet_file_unlink(ctx, ref_filename) != 0) {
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
    flb_sds_t derefed_cur_config_path;
    flb_sds_t derefed_new_config_path;
    flb_sds_t cur_ref_filename;

    /* Repoint the old ref to the current ref (if it exists) */
    derefed_cur_config_path = fleet_config_deref(ctx, "cur");
    if (derefed_cur_config_path != NULL) {
        if (fleet_config_set_ref(ctx, "old", derefed_cur_config_path) == FLB_FALSE) {
            flb_plg_error(ctx->ins, "unable to move current configuration to old");
            flb_sds_destroy(derefed_cur_config_path);
            return FLB_FALSE;
        }

        flb_sds_destroy(derefed_cur_config_path);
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

    /* Delete the current ref file if it exists */
    cur_ref_filename = fleet_config_ref_filename(ctx, "cur");
    if (cur_ref_filename != NULL) {
        flb_plg_info(ctx->ins, "deleting current ref file: %s", cur_ref_filename);
        fleet_file_unlink(ctx, cur_ref_filename);
        flb_sds_destroy(cur_ref_filename);
    }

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
    fleet_file_unlink(ctx, new_ref_filename);
    flb_sds_destroy(new_ref_filename);

    flb_plg_info(ctx->ins, "committed new config: %s", config_path);
    flb_sds_destroy(config_path);

    return FLB_TRUE;
}

static int calyptia_config_rollback(struct flb_in_calyptia_fleet_config *ctx)
{
    flb_sds_t old_config_path = NULL;
    flb_sds_t old_ref_filename = NULL;

    /* Delete the new config and its ref file */
    if (exists_fleet_config(ctx, "new") == FLB_TRUE) {
        if (calyptia_config_delete_by_ref(ctx, "new") == FLB_FALSE) {
            flb_plg_error(ctx->ins, "unable to delete new configuration by ref");
            return FLB_FALSE;
        }
    }

    /* The first download has no previous revision to restore. */
    if (!exists_fleet_config(ctx, "old")) {
        return FLB_TRUE;
    }

    /* Get the old config path */
    old_config_path = fleet_config_deref(ctx, "old");
    if (old_config_path == NULL) {
        flb_plg_error(ctx->ins, "no old configuration to rollback");
        return FLB_FALSE;
    }

    /* Set the current config to the old config */
    if (fleet_config_set_ref(ctx, "cur", old_config_path) == FLB_FALSE) {
        flb_plg_error(ctx->ins, "unable to set current configuration by ref");
        flb_sds_destroy(old_config_path);
        return FLB_FALSE;
    }
    flb_plg_info(ctx->ins, "rolled back to previous config: %s", old_config_path);
    flb_sds_destroy(old_config_path);

    /* Delete the old config ref */
    old_ref_filename = fleet_config_ref_filename(ctx, "old");
    if (old_ref_filename == NULL) {
        flb_plg_error(ctx->ins, "unable to get old reference filename");
        return FLB_FALSE;
    }

    fleet_file_unlink(ctx, old_ref_filename);
    flb_sds_destroy(old_ref_filename);

    return FLB_TRUE;
}

/* Keep the collector registered while the main loop owns the request.
 * A successful reload destroys this instance. If it survives until the
 * request is idle, validation halted and the candidate must be discarded. */
static int prepare_fleet_poll(struct flb_in_calyptia_fleet_config *ctx)
{
    struct flb_config *config = ctx->ins->config;
    int succeeded;

    pthread_mutex_lock(&config->reload_mutex);
    if (config->hot_reloading || config->pending_reload_path ||
        (config->reload_cleanup_pending && !ctx->previous_dir)) {
        pthread_mutex_unlock(&config->reload_mutex);
        return FLB_FALSE;
    }
    succeeded = config->hot_reload_succeeded;
    pthread_mutex_unlock(&config->reload_mutex);

    if (ctx->previous_dir) {
        if (chdir(ctx->previous_dir) != 0) {
            flb_errno();
            return FLB_FALSE;
        }
        if (!calyptia_config_rollback(ctx)) {
            flb_plg_error(ctx->ins, "failed to roll back rejected configuration");
            return FLB_FALSE;
        }
        flb_free(ctx->previous_dir);
        ctx->previous_dir = NULL;
        flb_reload_cleanup_complete(config);
    }
    else if (succeeded && is_new_fleet_config(ctx, config)) {
        if (!calyptia_config_commit(ctx)) {
            flb_plg_error(ctx->ins, "failed to commit reloaded configuration");
            return FLB_FALSE;
        }
        flb_plg_info(ctx->ins, "committed reloaded configuration");
    }

    return FLB_TRUE;
}

/* JSON double-quoted strings are valid YAML scalars, including paths with
 * backslashes, quotes, comment markers and mapping separators. */
static int append_yaml_path(flb_sds_t *buf, const char *path)
{
    char *escaped;
    size_t len;
    flb_sds_t result;

    if (flb_utils_write_str_buf(path, strlen(path), &escaped, &len, FLB_FALSE) != 0) {
        return -1;
    }
    result = flb_sds_printf(buf, "\"%.*s\"\n", (int) len, escaped);
    flb_free(escaped);

    return result ? 0 : -1;
}

static int fleet_config_get_properties(struct flb_in_calyptia_fleet_config *ctx,
                                        flb_sds_t *buf, struct mk_list *props)
{
    struct mk_list *head;
    struct flb_kv *kv;
    const char *value;

    mk_list_foreach(head, props) {
        kv = mk_list_entry(head, struct flb_kv, _head);

        if (kv->key != NULL && kv->val != NULL) {
            if (ctx->fleet_config_legacy_format) {
                flb_sds_printf(buf, "    %s ", kv->key);
            }
            else {
                flb_sds_printf(buf, "      %s: ", kv->key);
            }
            value = kv->val;
            if (strcasecmp(kv->key, "fleet.config_dir") == 0) {
                value = ctx->config_dir;
                if (!ctx->fleet_config_legacy_format) {
                    if (append_yaml_path(buf, value) != 0) {
                        return -1;
                    }
                    continue;
                }
            }
            flb_sds_cat_safe(buf, value, strlen(value));
            flb_sds_cat_safe(buf, "\n", 1);
        }
    }

    return 0;
}

static flb_sds_t get_fleet_id_from_header(struct flb_in_calyptia_fleet_config *ctx)
{
    struct mk_list *head;
    struct flb_cf_section *section;
    flb_sds_t fleet_id;
    flb_sds_t name;
    struct flb_cf *cf_hdr;
    flb_sds_t cfgheadername;


    if (exists_header_fleet_config(ctx)) {
        cfgheadername = hdr_fleet_config_filename(ctx);
        if (cfgheadername == NULL) {
            return NULL;
        }

        cf_hdr = flb_cf_create_from_file(NULL, cfgheadername);
        flb_sds_destroy(cfgheadername);

        if (cf_hdr == NULL) {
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
                flb_plg_error(ctx->ins, "no fleet_id in fleet header");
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

        if (fleet_config_get_properties(ctx, &buf, &c_ins->properties) != 0 ||
            fleet_config_get_properties(ctx, &buf, &c_ins->net_properties) != 0) {
            flb_sds_destroy(buf);
            return NULL;
        }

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
                    flb_plg_error(ctx->ins, "unable to get fleet_id from header");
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

int get_calyptia_fleet_config(struct flb_in_calyptia_fleet_config *ctx)
{
    flb_sds_t cfgname;
    flb_sds_t header;
    flb_sds_t hdrname;
    time_t time_last_modified;
    int ret = -1;

    if (ctx->fleet_url == NULL) {
        ctx->fleet_url = flb_sds_create_size(CALYPTIA_MAX_DIR_SIZE);

        if (ctx->fleet_url == NULL) {
            return FLB_FALSE;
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
            return FLB_FALSE;
        }

        flb_sds_printf(&ctx->fleet_files_url, CALYPTIA_ENDPOINT_FLEET_FILES, ctx->fleet_id);
    }

    if (create_fleet_header(ctx) == FLB_FALSE) {
        flb_plg_error(ctx->ins, "unable to create fleet header safely");
        return FLB_FALSE;
    }

    hdrname = fleet_config_filename(ctx, "header");
    if (!hdrname) {
        return FLB_FALSE;
    }
    if (ctx->fleet_config_legacy_format) {
        header = flb_sds_create("@include ");
        if (header && !flb_sds_printf(&header, "%s\n\n", hdrname)) {
            flb_sds_destroy(header);
            header = NULL;
        }
    }
    else {
        header = flb_sds_create("includes:\n    - ");
        if (header && append_yaml_path(&header, hdrname) != 0) {
            flb_sds_destroy(header);
            header = NULL;
        }
    }
    flb_sds_destroy(hdrname);
    if (!header) {
        return FLB_FALSE;
    }

    /* create the base file. */
    ret = get_calyptia_file(ctx, ctx->fleet_url, header, NULL, &time_last_modified);
    flb_sds_destroy(header);

    /* new file created! */
    if (ret == 1) {
        if (ctx->config_timestamp > 0) {
            if (ctx->config_timestamp < time_last_modified) {
                flb_plg_info(ctx->ins,
                             "fleet API returned config with newer timestamp than current config (%lld -> %lld)",
                             (long long)ctx->config_timestamp, (long long)time_last_modified);
            }
            else if (ctx->config_timestamp == time_last_modified) {
                flb_plg_debug(ctx->ins, "fleet API returned config with same timestamp as current config (%lld)",
                              (long long)time_last_modified);
            }
            else {
                flb_plg_warn(ctx->ins,
                             "fleet API returned config with earlier timestamp than current config (%lld -> %lld)",
                             (long long)ctx->config_timestamp, (long long)time_last_modified);
            }
        }
        else {
            flb_plg_info(ctx->ins, "fleet API returned new config (none -> %lld)", (long long)time_last_modified);
        }
        if (get_calyptia_files(ctx, time_last_modified) < 0) {
            flb_plg_error(ctx->ins, "unable to write fleet files safely");
            /* Do not let a partial revision suppress the next download attempt. */
            if (ctx->fleet_config_legacy_format) {
                cfgname = time_fleet_config_filename(ctx, time_last_modified);
                if (cfgname != NULL && flb_file_unlink_safe(cfgname) != 0) {
                    flb_plg_warn(ctx->ins, "unable to remove incomplete config: %s", cfgname);
                }
            }
            else {
                cfgname = fleet_gendir(ctx, time_last_modified);
                if (cfgname != NULL && delete_dir_safe(cfgname) == FLB_FALSE) {
                    flb_plg_warn(ctx->ins, "unable to remove incomplete config directory: %s", cfgname);
                }
            }
            flb_sds_destroy(cfgname);
            return FLB_FALSE;
        }

        cfgname = time_fleet_config_filename(ctx, time_last_modified);

        if (calyptia_config_add(ctx, cfgname) == FLB_FALSE) {
            flb_plg_error(ctx->ins, "unable to add config: %s", cfgname);
            flb_sds_destroy(cfgname);
            return FLB_FALSE;
        }

        if (execute_reload(ctx, cfgname, NULL, NULL) == FLB_FALSE) {
            calyptia_config_rollback(ctx);
            flb_sds_destroy(cfgname);
            return FLB_FALSE;
        }

        flb_sds_destroy(cfgname);
    }

    return FLB_TRUE;
}

/* cb_collect callback */
static int in_calyptia_fleet_collect(struct flb_input_instance *ins,
                                     struct flb_config *config,
                                     void *in_context)
{
    struct flb_in_calyptia_fleet_config *ctx = in_context;

    if (!prepare_fleet_poll(ctx)) {
        /* Keep the initial retry timer alive during replacement startup. */
        return ctx->cache_load_pending ? -1 : 0;
    }

    if (ctx->cache_load_pending) {
        ctx->cache_load_pending = FLB_FALSE;
        if (load_fleet_config(ctx)) {
            return 0;
        }
    }

    if (ctx->fleet_id == NULL && get_calyptia_fleet_id_by_name(ctx, config) == -1) {
        flb_plg_error(ctx->ins, "unable to find fleet: %s", ctx->fleet_name);
        return -1;
    }

    return get_calyptia_fleet_config(ctx) == FLB_TRUE ? 0 : -1;
}

static int in_calyptia_fleet_collect_cb(struct flb_input_instance *ins,
                                        struct flb_config *config,
                                        void *in_context)
{
    int ret;

    ret = in_calyptia_fleet_collect(ins, config, in_context);
    FLB_INPUT_RETURN(ret);
}

static int in_calyptia_fleet_collect_once(struct flb_input_instance *ins,
                                          struct flb_config *config,
                                          void *in_context)
{
    int ret;
    struct flb_in_calyptia_fleet_config *ctx = in_context;

    /* pause the oneshot interval forever. */
    flb_input_collector_delete(ctx->initial_fd, ins);

    ret = in_calyptia_fleet_collect(ins, config, in_context);

    if (ret != 0 && ctx->initial_retries < FLEET_INITIAL_MAX_TRIES) {
        ctx->initial_retries++;
        ctx->initial_fd = flb_input_set_collector_time(ins,
                                                       in_calyptia_fleet_collect_once,
                                                       FLEET_INITIAL_RETRY_INTERVAL_SECONDS,
                                                       FLEET_INITIAL_RETRY_INTERVAL_NANOSECONDS,
                                                       config);

        if (ctx->initial_fd == -1) {
            flb_plg_error(ctx->ins, "could not initialize collector for fleet input plugin");
            /* Resume main collector on retry scheduling failure */
            flb_input_collector_resume(ctx->collect_fd, ins);
            FLB_INPUT_RETURN(-1);
        }

        flb_plg_info(ctx->ins, "updating initial configuration with oneshot interval retry");
        flb_input_collector_start(ctx->initial_fd, ins);
        FLB_INPUT_RETURN(0);
    }

    /* resume the main interval now that the oneshot has been ran */
    flb_input_collector_resume(ctx->collect_fd, ins);

    FLB_INPUT_RETURN(ret);
}

static int create_fleet_directory(struct flb_in_calyptia_fleet_config *ctx)
{
    flb_sds_t myfleetdir;

    if (access(ctx->config_dir, F_OK) != 0) {
        if (fleet_directory_create(ctx, ctx->config_dir) != 0) {
            return -1;
        }
    }

    myfleetdir = generate_base_fleet_directory(ctx);
    if (myfleetdir == NULL) {
        return -1;
    }

    if (access(myfleetdir, F_OK) != 0) {
        if (fleet_directory_create(ctx, myfleetdir) !=0) {
            return -1;
        }
    }

    flb_sds_destroy(myfleetdir);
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
        if (fleet_directory_create(ctx, fleetcurdir) == 0) {
            ret = 0;
        }
        flb_sds_destroy(fleetcurdir);
    }

    return ret;
}

static int fleet_cur_chdir(struct flb_in_calyptia_fleet_config *ctx,
                           const char *cfg_path, time_t timestamp)
{
    flb_sds_t fleetcurdir;
    const char *sep;
    int ret;

    if (ctx->fleet_config_legacy_format) {
        /* Legacy .conf files have a separate timestamped attachment directory. */
        fleetcurdir = fleet_gendir(ctx, timestamp);
    }
    else {
        /* YAML attachments live beside the candidate, including flat and
         * external cache references that have no timestamp directory. */
        sep = strrchr(cfg_path, PATH_SEPARATOR[0]);
        if (sep) {
            fleetcurdir = flb_sds_create_len(cfg_path, sep - cfg_path + 1);
        }
        else {
            fleetcurdir = flb_sds_create(".");
        }
    }
    if (fleetcurdir == NULL) {
        return -1;
    }
    flb_plg_info(ctx->ins, "changing to config dir: %s", fleetcurdir);

    ret = chdir(fleetcurdir);
    flb_sds_destroy(fleetcurdir);

    return ret;
}

static int load_fleet_config(struct flb_in_calyptia_fleet_config *ctx)
{
    flb_ctx_t *flb_ctx = flb_context_get();
    flb_sds_t config_path;
    FILE *config_file = NULL;
    const char *ref_name = "cur";
    int ret;

    /* check if we are already using the fleet configuration file. */
    if (is_fleet_config(ctx, flb_ctx->config) == FLB_FALSE) {
        flb_plg_debug(ctx->ins, "loading configuration file");

        /* Find the current config file, or as backup, the old one */
        config_path = fleet_config_deref(ctx, ref_name);
        if (!config_path) {
            ref_name = "old";
            config_path = fleet_config_deref(ctx, ref_name);
        }

        if (config_path) {
            if (!migrate_flat_yaml_fleet_config_ref(ctx, ref_name, &config_path, &config_file)) {
                flb_sds_destroy(config_path);
                return FLB_FALSE;
            }
            ret = execute_reload(ctx, config_path, config_file, ref_name);
            flb_sds_destroy(config_path);
            return ret;
        }
    }
    else {
        flb_plg_debug(ctx->ins, "we are already using a configuration file: %s",
                     flb_ctx->config->conf_path_file);
        parse_config_timestamp(ctx, &ctx->config_timestamp);
    }

    return FLB_FALSE;
}

static int create_fleet_file(struct flb_in_calyptia_fleet_config *ctx,
                             flb_sds_t fleetdir,
                             const char *name,
                             int nlen,
                             const char *b64_content,
                             int blen)
{
    flb_sds_t fname;
    flb_sds_t dst;
    size_t dlen = 2 * blen;
    FILE *fp;
    int ret;

    /* Fleet attachments are names, not paths. Reject embedded NULs as well. */
    if (fleetdir == NULL || nlen <= 0 || memchr(name, '\0', nlen) != NULL ||
        memchr(name, '/', nlen) != NULL || memchr(name, '\\', nlen) != NULL ||
        memchr(name, ':', nlen) != NULL ||
        (nlen == 1 && name[0] == '.') ||
        (nlen == 2 && name[0] == '.' && name[1] == '.')) {
        return -1;
    }

    fname = flb_sds_create_size(strlen(fleetdir) + nlen + 2);
    if (fname == NULL) {
        return -1;
    }

    if (flb_sds_cat_safe(&fname, fleetdir, strlen(fleetdir)) < 0) {
        flb_sds_destroy(fname);
        return -1;
    }

    if (flb_sds_cat_safe(&fname, PATH_SEPARATOR, 1) < 0) {
        flb_sds_destroy(fname);
        return -1;
    }

    if (flb_sds_cat_safe(&fname, name, nlen) < 0) {
        flb_sds_destroy(fname);
        return -1;
    }

    if (ctx->follow_symlinks) {
        fp = fopen(fname, "w+");
    }
    else {
        fp = flb_file_fopen_safe(fleetdir, fname + strlen(fleetdir) + 1, "w+", 0);
    }
    if (fp == NULL) {
        flb_sds_destroy(fname);
        return -1;
    }

    dst = flb_sds_create_size(dlen);
    ret = flb_base64_decode((unsigned char *)dst, dlen, &dlen,
                            (unsigned char *)b64_content, blen);

    if (ret != 0) {
        fclose(fp);
        flb_sds_destroy(dst);
        flb_sds_destroy(fname);

        return -1;
    }

    if (fwrite(dst, 1, dlen, fp) != dlen) {
        fclose(fp);
        flb_sds_destroy(dst);
        flb_sds_destroy(fname);
        return -1;
    }

    ret = fclose(fp);
    flb_sds_destroy(dst);
    flb_sds_destroy(fname);

    return ret == 0 ? 0 : -1;
}

static int create_fleet_files(struct flb_in_calyptia_fleet_config *ctx,
                              char *payload, size_t size, time_t timestamp)
{
    int ret;
    int out_size;
    char *pack;
    struct flb_pack_state pack_state;
    size_t off = 0;
    int idx;
    flb_sds_t fleetdir;
    msgpack_unpacked result;
    msgpack_object *map;
    msgpack_object *name;
    msgpack_object *contents;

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

    fleetdir = fleet_gendir(ctx, timestamp);

    msgpack_unpacked_init(&result);
    ret = -1;
    if (fleetdir == NULL) {
        goto cleanup;
    }
    while (msgpack_unpack_next(&result, pack, out_size, &off) == MSGPACK_UNPACK_SUCCESS) {
        if (result.data.type != MSGPACK_OBJECT_ARRAY) {
            continue;
        }
        for (idx = 0; idx < result.data.via.array.size; idx++) {
            ret = -1;
            map = msgpack_lookup_array_offset(&result.data, idx);

            if (map == NULL) {
                goto cleanup;
            }

            name = msgpack_lookup_map_key(map, "name");
            if (name == NULL) {
                goto cleanup;
            }
            if (name->type != MSGPACK_OBJECT_STR) {
                goto cleanup;
            }

            contents = msgpack_lookup_map_key(map, "contents");
            if (contents == NULL) {
                goto cleanup;
            }
            if (contents->type != MSGPACK_OBJECT_STR) {
                goto cleanup;
            }

            ret = create_fleet_file(ctx, fleetdir,
                              name->via.str.ptr,
                              name->via.str.size,
                              contents->via.str.ptr,
                              contents->via.str.size);
            if (ret != 0) {
                goto cleanup;
            }
        }
    }

    ret = 0;

cleanup:
    msgpack_unpacked_destroy(&result);
    flb_sds_destroy(fleetdir);
    flb_free(pack);

    return ret;
}

static int get_calyptia_files(struct flb_in_calyptia_fleet_config *ctx,
                              time_t timestamp)
{
    struct flb_http_client *client;
    int ret = -1;

    if (ctx == NULL || ctx->fleet_files_url == NULL) {
        return -1;
    }

    client = fleet_http_do(ctx, ctx->fleet_files_url);
    if (client == NULL) {
        return -1;
    }

    if (fleet_mkdir(ctx, timestamp) != 0) {
        goto file_error;
    }
    ret = create_fleet_files(ctx, client->resp.payload, client->resp.payload_size, timestamp);
    if (ret != 0) {
        goto file_error;
    }

    ret = 1;

file_error:
    flb_http_client_destroy(client);
    return ret;
}

/**
 * Checks for the presence of older symlink-style config management, and if
 * found deletes the full contents of the config cache directory.
 * This returns FLB_TRUE if there were no errors.
 */
static int cleanup_legacy_config_state(struct flb_in_calyptia_fleet_config *ctx)
{
    flb_sds_t legacy_filename;
    flb_sds_t base_dir;
    int has_legacy_files = FLB_FALSE;

    if (ctx == NULL) {
        return FLB_FALSE;
    }

    /* Check for legacy config files */
    legacy_filename = legacy_new_fleet_config_filename(ctx);
    if (legacy_filename != NULL) {
        if (access(legacy_filename, F_OK) == 0) {
            has_legacy_files = FLB_TRUE;
        }
        flb_sds_destroy(legacy_filename);
    }

    legacy_filename = legacy_cur_fleet_config_filename(ctx);
    if (legacy_filename != NULL) {
        if (access(legacy_filename, F_OK) == 0) {
            has_legacy_files = FLB_TRUE;
        }
        flb_sds_destroy(legacy_filename);
    }

    legacy_filename = legacy_old_fleet_config_filename(ctx);
    if (legacy_filename != NULL) {
        if (access(legacy_filename, F_OK) == 0) {
            has_legacy_files = FLB_TRUE;
        }
        flb_sds_destroy(legacy_filename);
    }

    if (!has_legacy_files) {
        return FLB_TRUE;
    }

    flb_plg_info(ctx->ins, "detected older symlink-style config management, deleting config cache directory");

    base_dir = generate_base_fleet_directory(ctx);
    if (base_dir == NULL) {
        return FLB_FALSE;
    }

    if (delete_dir(ctx, base_dir) != FLB_TRUE) {
        flb_plg_error(ctx->ins, "unable to delete legacy config state in directory %s", base_dir);
        flb_sds_destroy(base_dir);
        return FLB_FALSE;
    }
    flb_sds_destroy(base_dir);

    return FLB_TRUE;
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

    /* Allocate space for the configuration */
    ctx = flb_calloc(1, sizeof(struct flb_in_calyptia_fleet_config));
    if (!ctx) {
        flb_errno();
        return -1;
    }
    ctx->ins = in;
    ctx->collect_fd = -1;
    ctx->fleet_id_found = FLB_FALSE;
    ctx->config_timestamp = -1;

    /* Load the config map */
    ret = flb_input_config_map_set(in, (void *) ctx);
    if (ret == -1) {
        in_calyptia_fleet_destroy(ctx);
        flb_plg_error(in, "unable to load configuration");
        return -1;
    }

    /* The generated header and refs must still point to this cache after
     * the replacement starts in the revision directory. */
#ifdef _WIN32
    if (!ctx->configured_dir) {
        tmpdir = getenv("TEMP");
        if (!tmpdir) {
            flb_plg_error(in, "unable to find temporary directory (%%TEMP%%).");
            in_calyptia_fleet_destroy(ctx);
            return -1;
        }
        ctx->config_dir = fleet_absolute_path(tmpdir);
        if (ctx->config_dir &&
            !flb_sds_printf(&ctx->config_dir, PATH_SEPARATOR "calyptia-fleet")) {
            in_calyptia_fleet_destroy(ctx);
            return -1;
        }
    }
    else
#endif
    {
        ctx->config_dir = fleet_absolute_path(ctx->configured_dir);
    }
    if (!ctx->config_dir) {
        flb_plg_error(in, "unable to resolve fleet configuration directory");
        in_calyptia_fleet_destroy(ctx);
        return -1;
    }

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

    /* Set the context */
    flb_input_set_context(in, ctx);

    /* Clear cached fleet config if legacy format is detected */
    if (cleanup_legacy_config_state(ctx) == FLB_FALSE) {
        /* Logs errors but move on */
        flb_plg_warn(ctx->ins, "unable to cleanup legacy config state");
    }

    /* create fleet directory before creating the fleet header. */
    if (create_fleet_directory(ctx) != 0) {
        flb_plg_error(ctx->ins, "unable to create fleet directories");
        in_calyptia_fleet_destroy(ctx);
        return -1;
    }

    /* refresh calyptia settings before attempting to load the fleet
     * configuration file.
     */
    if (exists_header_fleet_config(ctx) == FLB_TRUE) {
        create_fleet_header(ctx);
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

    /* A replacement cannot schedule another reload until flb_start returns.
     * Try the cache before contacting the server on the first ready poll. */
    if (flb_reload_in_progress(config) && !is_fleet_config(ctx, config)) {
        ctx->cache_load_pending = FLB_TRUE;
    }
    else if (load_fleet_config(ctx) == FLB_TRUE) {
        return 0;
    }

    if (is_fleet_config(ctx, config)) {
        calyptia_config_commit(ctx);
    }
    else {
        /* Attempt to fetch the configuration upon first startup.
         */
        flb_input_collector_pause(ctx->collect_fd, in);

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
    flb_input_collector_resume(ctx->collect_fd, ctx->ins);
}

static void in_calyptia_fleet_destroy(struct flb_in_calyptia_fleet_config *ctx)
{
    if (!ctx) {
        return;
    }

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

    if (ctx->u) {
        flb_upstream_destroy(ctx->u);
    }

    flb_sds_destroy(ctx->config_dir);
    flb_free(ctx->previous_dir);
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
     "Follow symbolic links when accessing files. Set false to reject symbolic links "
     "and Windows reparse points in file paths."
    },
    {
     FLB_CONFIG_MAP_STR, "api_key", NULL,
     FLB_CONFIG_MAP_SENSITIVE, FLB_TRUE, offsetof(struct flb_in_calyptia_fleet_config, api_key),
     "Calyptia Cloud API Key."
    },
    {
     FLB_CONFIG_MAP_STR, "config_dir", FLEET_DEFAULT_CONFIG_DIR,
     0, FLB_TRUE, offsetof(struct flb_in_calyptia_fleet_config, configured_dir),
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
