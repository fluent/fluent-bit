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

#include <fluent-bit/flb_custom_plugin.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_env.h>
#include <fluent-bit/flb_time.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_router.h>

/* pipeline plugins */
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_filter.h>
#include <fluent-bit/flb_output.h>
#include <fluent-bit/flb_custom_plugin.h>
#include <fluent-bit/flb_config.h>
#include <fluent-bit/flb_config_map.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_hash.h>

#include <fluent-bit/calyptia/calyptia_constants.h>
#include <fluent-bit/calyptia/calyptia_cache.h>

#ifdef FLB_SYSTEM_LINUX
#include <sys/syscall.h>
#include <linux/fs.h>
#endif

#include "calyptia.h"

#define UUID_BUFFER_SIZE 38 /* Maximum length of UUID string + null terminator */
#define FLEET_UUID_LEN 36

/* Registration may run before all instance config maps have been created. */
static int pipeline_property_is_sensitive(const struct flb_config_map *map, const char *key)
{
    for (; map && map->name; map++) {
        if (strcasecmp(map->name, key) == 0 ||
            (map->type == FLB_CONFIG_MAP_STR_PREFIX &&
             strncasecmp(map->name, key, strlen(map->name)) == 0)) {
            return (map->flags & FLB_CONFIG_MAP_SENSITIVE) != 0;
        }
    }

    /* A plugin without a declaration cannot classify this property. */
    return FLB_TRUE;
}

static void pipeline_config_add_properties(flb_sds_t *buf, struct mk_list *props,
                                           const struct flb_config_map *map)
{
    struct mk_list *head;
    struct flb_kv *kv;

    mk_list_foreach(head, props) {
        kv = mk_list_entry(head, struct flb_kv, _head);

        if (kv->key != NULL && kv->val != NULL) {
            flb_sds_printf(buf, "    %s %s\n", kv->key,
                           pipeline_property_is_sensitive(map, kv->key) ? "--redacted--" : kv->val);
        }
    }
}

flb_sds_t custom_calyptia_pipeline_config_get(struct flb_config *ctx)
{
    char tmp[32];
    flb_sds_t buf;
    struct mk_list *head;
    struct flb_input_instance *i_ins;
    struct flb_filter_instance *f_ins;
    struct flb_output_instance *o_ins;

    buf = flb_sds_create_size(2048);

    if (!buf) {
        return NULL;
    }

    /* [INPUT] */
    mk_list_foreach(head, &ctx->inputs) {
        i_ins = mk_list_entry(head, struct flb_input_instance, _head);
        flb_sds_printf(&buf, "[INPUT]\n");
        flb_sds_printf(&buf, "    name %s\n", i_ins->name);

        if (i_ins->alias) {
            flb_sds_printf(&buf, "    alias %s\n", i_ins->alias);
        }

        if (i_ins->tag) {
            flb_sds_printf(&buf, "    tag %s\n", i_ins->tag);
        }

        if (i_ins->mem_buf_limit > 0) {
            flb_utils_bytes_to_human_readable_size(i_ins->mem_buf_limit,
                                                   tmp, sizeof(tmp) - 1);
            flb_sds_printf(&buf, "    mem_buf_limit %s\n", tmp);
        }

        pipeline_config_add_properties(&buf, &i_ins->properties, i_ins->p->config_map);
    }
    flb_sds_printf(&buf, "\n");

    /* Config: [FILTER] */
    mk_list_foreach(head, &ctx->filters) {
        f_ins = mk_list_entry(head, struct flb_filter_instance, _head);

        flb_sds_printf(&buf, "[FILTER]\n");
        flb_sds_printf(&buf, "    name  %s\n", f_ins->name);
        flb_sds_printf(&buf, "    match %s\n", f_ins->match);

        pipeline_config_add_properties(&buf, &f_ins->properties, f_ins->p->config_map);
    }
    flb_sds_printf(&buf, "\n");

    /* Config: [OUTPUT] */
    mk_list_foreach(head, &ctx->outputs) {
        o_ins = mk_list_entry(head, struct flb_output_instance, _head);

        flb_sds_printf(&buf, "[OUTPUT]\n");
        flb_sds_printf(&buf, "    name  %s\n", o_ins->name);

        if (o_ins->match) {
            flb_sds_printf(&buf, "    match %s\n", o_ins->match);
        }
        else {
            flb_sds_printf(&buf, "    match *\n");
        }

#ifdef FLB_HAVE_TLS
        if (o_ins->use_tls == FLB_TRUE) {
            flb_sds_printf(&buf, "    tls   %s\n", o_ins->use_tls ? "on" : "off");
            flb_sds_printf(&buf, "    tls.verify     %s\n",
                             o_ins->tls_verify ? "on": "off");

            if (o_ins->tls_ca_file) {
                flb_sds_printf(&buf, "    tls.ca_file    %s\n",
                               o_ins->tls_ca_file);
            }

            if (o_ins->tls_crt_file) {
                flb_sds_printf(&buf, "    tls.crt_file   %s\n",
                               o_ins->tls_crt_file);
            }

            if (o_ins->tls_key_file) {
                flb_sds_printf(&buf, "    tls.key_file   %s\n",
                               o_ins->tls_key_file);
            }

            if (o_ins->tls_key_passwd) {
                flb_sds_printf(&buf, "    tls.key_passwd --redacted--\n");
            }
        }
#endif

        if (o_ins->retry_limit == FLB_OUT_RETRY_UNLIMITED) {
            flb_sds_printf(&buf, "    retry_limit no_limits\n");
        }
        else if (o_ins->retry_limit == FLB_OUT_RETRY_NONE) {
            flb_sds_printf(&buf, "    retry_limit no_retries\n");
        }
        else {
            flb_sds_printf(&buf, "    retry_limit %i\n", o_ins->retry_limit);
        }

        if (o_ins->host.name) {
            flb_sds_printf(&buf, "    host  --redacted--\n");
        }

        pipeline_config_add_properties(&buf, &o_ins->properties, o_ins->p->config_map);
        flb_sds_printf(&buf, "\n");
    }

    return buf;
}

int set_fleet_input_properties(struct calyptia *ctx, struct flb_input_instance *fleet)
{
    struct mk_list *head;
    struct flb_kv *keyval;

    if (!fleet) {
        flb_plg_error(ctx->ins, "invalid fleet input instance");
        return -1;
    }

    if (ctx->fleet_name) {
        flb_input_set_property(fleet, "fleet_name", ctx->fleet_name);
    }

    if (ctx->fleet_id) {
        flb_input_set_property(fleet, "fleet_id", ctx->fleet_id);
    }

    flb_input_set_property(fleet, "api_key", ctx->api_key);
    flb_input_set_property(fleet, "host", ctx->cloud_host);
    flb_input_set_property(fleet, "port", ctx->cloud_port);
    flb_input_set_property(fleet, "config_dir", ctx->fleet_config_dir);
    if (ctx->fleet_external_config_dir) {
        flb_input_set_property(fleet, "external_config_dir", ctx->fleet_external_config_dir);
    }
    flb_input_set_property(fleet, "follow_symlinks", ctx->fleet_follow_symlinks ? "true" : "false");
    flb_input_set_property(fleet, "fleet_config_legacy_format", ctx->fleet_config_legacy_format == 1 ? "on" : "off");

    /* Set TLS properties */
    flb_input_set_property(fleet, "tls", ctx->cloud_tls == 1 ? "on" : "off");
    flb_input_set_property(fleet, "tls.verify", ctx->cloud_tls_verify == 1 ? "on" : "off");

    /* Optional configurations */
    if (ctx->fleet_max_http_buffer_size) {
        flb_input_set_property(fleet, "max_http_buffer_size", ctx->fleet_max_http_buffer_size);
    }

    if (ctx->machine_id) {
        flb_input_set_property(fleet, "machine_id", ctx->machine_id);
    }

    if (ctx->fleet_interval_sec) {
        flb_input_set_property(fleet, "interval_sec", ctx->fleet_interval_sec);
    }

    if (ctx->fleet_interval_nsec) {
        flb_input_set_property(fleet, "interval_nsec", ctx->fleet_interval_nsec);
    }

    mk_list_foreach(head, &ctx->ins->net_properties) {
        keyval = mk_list_entry(head, struct flb_kv, _head);
        flb_debug("set fleet net property: %s=%s", keyval->key, keyval->val);
        flb_input_set_property(fleet, keyval->key, keyval->val);
    }

    return 0;
}

static struct flb_output_instance *setup_cloud_output(struct flb_config *config, struct calyptia *ctx)
{
    int ret;
    struct flb_output_instance *cloud;
    struct mk_list *head;
    struct flb_slist_entry *key = NULL;
    struct flb_slist_entry *val = NULL;
    flb_sds_t label;
    struct flb_config_map_val *mv;
    struct flb_kv *keyval;

    cloud = flb_output_new(config, "calyptia", ctx, FLB_FALSE);

    if (!cloud) {
        flb_plg_error(ctx->ins, "could not load Calyptia Cloud connector");
        return NULL;
    }

    /* direct connect / routing */
    ret = flb_router_connect_direct(ctx->i, cloud);

    if (ret != 0) {
        flb_plg_error(ctx->ins, "could not load Calyptia Cloud connector");
        return NULL;
    }

    if (ctx->add_labels && mk_list_size(ctx->add_labels) > 0) {

        /* iterate all 'add_label' definitions */
        flb_config_map_foreach(head, mv, ctx->add_labels) {
            key = mk_list_entry_first(mv->val.list, struct flb_slist_entry, _head);
            val = mk_list_entry_last(mv->val.list, struct flb_slist_entry, _head);

            label = flb_sds_create_size(strlen(key->str) + strlen(val->str) + 1);

            if (!label) {
                return NULL;
            }

            flb_sds_printf(&label, "%s %s", key->str, val->str);
            flb_output_set_property(cloud, "add_label", label);
            flb_sds_destroy(label);
        }
    }

    flb_output_set_property(cloud, "match", "_calyptia_cloud");
    flb_output_set_property(cloud, "api_key", ctx->api_key);

    if (ctx->register_retry_on_flush) {
        flb_output_set_property(cloud, "register_retry_on_flush", "true");
    } else {
        flb_output_set_property(cloud, "register_retry_on_flush", "false");
    }

    if (ctx->store_path) {
        flb_output_set_property(cloud, "store_path", ctx->store_path);
    }

    if (ctx->machine_id) {
        flb_output_set_property(cloud, "machine_id", ctx->machine_id);
    }

    /* Override network details: development purposes only */
    if (ctx->cloud_host) {
        flb_output_set_property(cloud, "cloud_host", ctx->cloud_host);
    }

    if (ctx->cloud_port) {
        flb_output_set_property(cloud, "cloud_port", ctx->cloud_port);
    }

    if (ctx->cloud_tls) {
        flb_output_set_property(cloud, "tls", "true");
    }
    else {
        flb_output_set_property(cloud, "tls", "false");
    }

    if (ctx->cloud_tls_verify) {
        flb_output_set_property(cloud, "tls.verify", "true");
    }
    else {
        flb_output_set_property(cloud, "tls.verify", "false");
    }

    if (ctx->fleet_id) {
        label = flb_sds_create_size(strlen("fleet_id") + strlen(ctx->fleet_id) + 1);

        if (!label) {
            return NULL;
        }

        flb_sds_printf(&label, "fleet_id %s", ctx->fleet_id);
        flb_output_set_property(cloud, "add_label", label);
        flb_sds_destroy(label);
    }

    mk_list_foreach(head, &ctx->ins->net_properties) {
        keyval = mk_list_entry(head, struct flb_kv, _head);
        flb_debug("set cloud net property: %s=%s", keyval->key, keyval->val);
        flb_output_set_property(cloud, keyval->key, keyval->val);
    }

#ifdef FLB_HAVE_CHUNK_TRACE
    flb_output_set_property(cloud, "pipeline_id", ctx->pipeline_id);
#endif /* FLB_HAVE_CHUNK_TRACE */

    return cloud;
}

static flb_sds_t sha256_to_hex(unsigned char *sha256)
{
    int idx;
    flb_sds_t hex;
    flb_sds_t tmp;

    hex = flb_sds_create_size(64);

    if (!hex) {
        return NULL;
    }

    for (idx = 0; idx < 32; idx++) {
        tmp = flb_sds_printf(&hex, "%02x", sha256[idx]);

        if (!tmp) {
            flb_sds_destroy(hex);
            return NULL;
        }

        hex = tmp;
    }

    flb_sds_len_set(hex, 64);
    return hex;
}

static flb_sds_t generate_base_agent_directory(struct calyptia *ctx, flb_sds_t *fleet_dir)
{
    flb_sds_t ret = NULL;

    if (ctx == NULL || fleet_dir == NULL) {
        return NULL;
    }

    if (*fleet_dir == NULL) {
        *fleet_dir = flb_sds_create_size(CALYPTIA_MAX_DIR_SIZE);
        if (*fleet_dir == NULL) {
            return NULL;
        }
    }

    ret = flb_sds_printf(fleet_dir, "%s", ctx->fleet_config_dir);
    if (ret == NULL) {
        flb_sds_destroy(*fleet_dir);
        return NULL;
    }

    return ret;
}

flb_sds_t agent_config_filename(struct calyptia *ctx, char *fname)
{
    flb_sds_t cfgname = NULL;
    flb_sds_t ret;

    if (ctx == NULL || fname == NULL) {
        return NULL;
    }

    if (generate_base_agent_directory(ctx, &cfgname) == NULL) {
        return NULL;
    }

    ret = flb_sds_printf(&cfgname, PATH_SEPARATOR "%s.conf", fname);
    if (ret == NULL) {
        flb_sds_destroy(cfgname);
        return NULL;
    }

    return cfgname;
}

#ifndef FLB_SYSTEM_WINDOWS
#define FLEET_MACHINE_ID_NAME "machine-id.conf"
#define FLEET_MACHINE_ID_STAGE ".machine-id."
#define FLEET_MACHINE_ID_LOCK_RETRIES 100
#define FLEET_MACHINE_ID_LOCK_DELAY_MS 10

static int machine_id_lock_timeout(struct calyptia *ctx)
{
    flb_plg_error(ctx->ins, "timed out waiting for machine_id publication, retry startup");
    errno = EAGAIN;
    return -1;
}

/* A stopped publisher must not block startup indefinitely. Only recover a
 * staging link after the publisher has released its lock. */
static int wait_for_machine_id_publisher(struct calyptia *ctx, int fd, int retries)
{
    int attempt;
    int notified = FLB_FALSE;

    for (attempt = 0; attempt <= retries; attempt++) {
        if (calyptia_machine_id_try_lock(fd, FLB_FALSE) == 0) {
            return 0;
        }
        if (errno == EINTR) {
            if (attempt == retries) {
                return -1;
            }
            continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EACCES) {
            return -1;
        }
        if (!notified && ctx->on_machine_id_wait) {
            ctx->on_machine_id_wait(ctx->ins->data);
            notified = FLB_TRUE;
        }
        if (attempt < retries) {
            flb_time_msleep(FLEET_MACHINE_ID_LOCK_DELAY_MS);
        }
    }

    return machine_id_lock_timeout(ctx);
}

static int unlink_machine_id_stage(int dir_fd, const char *temp_name)
{
    int ret;

    do {
        ret = unlinkat(dir_fd, temp_name, 0);
    } while (ret != 0 && errno == EINTR);
    return ret;
}

static int check_machine_id_file(struct calyptia *ctx, int fd, struct stat *st)
{
    if (fstat(fd, st) != 0) {
        return -1;
    }
    if (!S_ISREG(st->st_mode)) {
        errno = EINVAL;
        return -1;
    }
    if (st->st_uid != geteuid()) {
        errno = EACCES;
        return -1;
    }
    if (st->st_mode & (S_IWGRP | S_IWOTH)) {
        flb_plg_error(ctx->ins, "%s/" FLEET_MACHINE_ID_NAME " is writable by group or others. "
                      "Restore a known-good copy owned by the service account with mode 0600 "
                      "before restarting", ctx->fleet_config_dir);
        errno = EACCES;
        return -1;
    }
    if (st->st_size != FLEET_UUID_LEN || st->st_nlink < 1 || st->st_nlink > 2) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

static int read_machine_id_file(int fd, char *uuid)
{
    ssize_t bytes;

    bytes = pread(fd, uuid, FLEET_UUID_LEN, 0);
    if (bytes < 0) {
        return -1;
    }
    if (bytes != FLEET_UUID_LEN) {
        errno = EIO;
        return -1;
    }
    uuid[FLEET_UUID_LEN] = '\0';
    return 0;
}

/* A publisher may have exited between linkat and unlinkat. Only its exact
 * UUIDv4 staging name can be removed, and both names must still identify
 * the regular file we locked. Another reader may already have recovered it. */
static int recover_machine_id_stage(int dir_fd, int fd, const struct stat *st)
{
    char uuid[FLEET_UUID_LEN + 1];
    char temp_name[sizeof(FLEET_MACHINE_ID_STAGE) + FLEET_UUID_LEN];
    struct stat entry;
    size_t i;

    if ((st->st_mode & 07777) != 0600) {
        errno = EACCES;
        return -1;
    }
    if (read_machine_id_file(fd, uuid) != 0) {
        return -1;
    }
    for (i = 0; i < FLEET_UUID_LEN; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (uuid[i] != '-') {
                goto invalid;
            }
        }
        else if (uuid[i] == '\0' || strchr("0123456789abcdef", uuid[i]) == NULL) {
            goto invalid;
        }
    }
    if (uuid[14] != '4' || strchr("89ab", uuid[19]) == NULL) {
        goto invalid;
    }

    snprintf(temp_name, sizeof(temp_name), FLEET_MACHINE_ID_STAGE "%s", uuid);
    if (fstatat(dir_fd, FLEET_MACHINE_ID_NAME, &entry, AT_SYMLINK_NOFOLLOW) != 0) {
        return -1;
    }
    if (entry.st_dev != st->st_dev || entry.st_ino != st->st_ino) {
        goto invalid;
    }
    if (fstatat(dir_fd, temp_name, &entry, AT_SYMLINK_NOFOLLOW) != 0) {
        return errno == ENOENT ? 0 : -1;
    }
    if (entry.st_dev != st->st_dev || entry.st_ino != st->st_ino || entry.st_nlink != 2) {
        goto invalid;
    }
    if (unlink_machine_id_stage(dir_fd, temp_name) != 0 && errno != ENOENT) {
        return -1;
    }
    return 0;

invalid:
    errno = EINVAL;
    return -1;
}

/* An exclusive rename keeps the link count at one for concurrent readers. */
static int publish_fleet_machine_id(int dir_fd, const char *temp_name, const char *name)
{
    int fd;
    int error = 0;

#if defined(FLB_SYSTEM_LINUX) && defined(SYS_renameat2) && defined(RENAME_NOREPLACE)
    if (syscall(SYS_renameat2, dir_fd, temp_name, dir_fd, name, RENAME_NOREPLACE) == 0) {
        return 0;
    }
#elif defined(FLB_SYSTEM_MACOS) && defined(RENAME_EXCL)
    if (renameatx_np(dir_fd, temp_name, dir_fd, name, RENAME_EXCL) == 0) {
        return 0;
    }
#endif

    /* On systems without exclusive rename, hold the inode lock across both
     * operations so readers can wait for the temporary link to disappear. */
    fd = openat(dir_fd, temp_name, O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0 || calyptia_machine_id_try_lock(fd, FLB_TRUE) != 0 ||
        (linkat(dir_fd, temp_name, dir_fd, name, 0) != 0 && errno != EEXIST)) {
        error = errno;
    }
    if (unlink_machine_id_stage(dir_fd, temp_name) != 0 && error == 0) {
        error = errno;
    }
    if (fd >= 0 && close(fd) != 0 && error == 0) {
        error = errno;
    }
    if (error != 0) {
        errno = error;
        return -1;
    }
    return 0;
}

/* Publish only a complete, closed UUID file. A concurrent creator may win. */
static int create_fleet_machine_id(int dir_fd, const char *name)
{
    char uuid[UUID_BUFFER_SIZE];
    char temp_name[sizeof(FLEET_MACHINE_ID_STAGE) + UUID_BUFFER_SIZE];
    struct stat st;
    int fd;
    int error = 0;
    ssize_t written;

    if (flb_utils_uuid_v4_gen(uuid) != 0 || strlen(uuid) != FLEET_UUID_LEN) {
        errno = EIO;
        return -1;
    }
    snprintf(temp_name, sizeof(temp_name), FLEET_MACHINE_ID_STAGE "%s", uuid);

    fd = openat(dir_fd, temp_name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return -1;
    }

    /* A restrictive umask can remove owner access even after open succeeds. */
    if (fchmod(fd, 0600) != 0 || fstat(fd, &st) != 0) {
        error = errno;
    }
    else if ((st.st_mode & 07777) != 0600) {
        error = EACCES;
    }
    else {
        written = write(fd, uuid, FLEET_UUID_LEN);
        if (written != FLEET_UUID_LEN) {
            error = written < 0 ? errno : EIO;
        }
    }
    if (close(fd) != 0 && error == 0) {
        error = errno;
    }
    if (error != 0) {
        unlink_machine_id_stage(dir_fd, temp_name);
        errno = error;
        return -1;
    }
    return publish_fleet_machine_id(dir_fd, temp_name, name);
}

static int fleet_machine_id(struct calyptia *ctx, char **buf, size_t *len)
{
#ifndef CALYPTIA_HAVE_FLOCK
    static pthread_mutex_t local_lock = PTHREAD_MUTEX_INITIALIZER;
    int lock_status;
#endif
    const char *name = FLEET_MACHINE_ID_NAME;
    struct stat st;
    char *uuid;
    int flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    int dir_fd;
    int fd;
    int saved_errno;
    int retries = FLEET_MACHINE_ID_LOCK_RETRIES;
    int ret = -1;

    dir_fd = calyptia_cache_open_directory(ctx->fleet_config_dir, FLB_TRUE);
    if (dir_fd < 0) {
        saved_errno = errno;
        flb_plg_error(ctx->ins, "cannot use private fleet cache: %s", ctx->fleet_config_dir);
        errno = saved_errno;
        return -1;
    }

    uuid = flb_malloc(UUID_BUFFER_SIZE);
    if (uuid == NULL) {
        close(dir_fd);
        errno = ENOMEM;
        return -1;
    }
#ifndef CALYPTIA_HAVE_FLOCK
    /* POSIX record locks are process-owned. Even closing another descriptor
     * for this inode releases them, so serialize local opens through close. */
    lock_status = pthread_mutex_trylock(&local_lock);
    while (lock_status == EBUSY && retries > 0) {
        /* Share the wait budget with the cross-process lock below. */
        retries--;
        flb_time_msleep(FLEET_MACHINE_ID_LOCK_DELAY_MS);
        lock_status = pthread_mutex_trylock(&local_lock);
    }
    if (lock_status != 0) {
        close(dir_fd);
        flb_free(uuid);
        if (lock_status == EBUSY) {
            return machine_id_lock_timeout(ctx);
        }
        errno = lock_status;
        return -1;
    }
#endif
    fd = openat(dir_fd, name, flags);
    if (fd < 0 && errno == ENOENT && create_fleet_machine_id(dir_fd, name) == 0) {
        fd = openat(dir_fd, name, flags);
    }
    if (fd < 0 || check_machine_id_file(ctx, fd, &st) != 0) {
        goto done;
    }
    if (st.st_nlink == 2) {
        if (wait_for_machine_id_publisher(ctx, fd, retries) != 0 ||
            check_machine_id_file(ctx, fd, &st) != 0) {
            goto done;
        }
        if (st.st_nlink == 2 &&
            (recover_machine_id_stage(dir_fd, fd, &st) != 0 ||
             check_machine_id_file(ctx, fd, &st) != 0)) {
            goto done;
        }
    }
    if (st.st_nlink != 1) {
        errno = EINVAL;
        goto done;
    }
    ret = read_machine_id_file(fd, uuid);

done:
    saved_errno = errno;
    close(dir_fd);
    if (fd >= 0 && close(fd) != 0 && ret == 0) {
        saved_errno = errno;
        ret = -1;
    }
#ifndef CALYPTIA_HAVE_FLOCK
    pthread_mutex_unlock(&local_lock);
#endif
    if (ret != 0) {
        flb_free(uuid);
        errno = saved_errno;
        return -1;
    }
    *buf = uuid;
    *len = FLEET_UUID_LEN;
    return 0;
}
#endif

flb_sds_t get_machine_id(struct calyptia *ctx)
{
    int ret = -1;
    int saved_errno;
    char *buf = NULL;
    size_t blen = 0;
    unsigned char sha256_buf[64] = {0};

#if defined(FLB_SYSTEM_WINDOWS)
    /* retrieve raw machine id */
    ret = flb_utils_get_machine_id(&buf, &blen);
#else
    ret = fleet_machine_id(ctx, &buf, &blen);
#endif

    if (ret == -1) {
        saved_errno = errno;
        flb_plg_error(ctx->ins, "could not obtain machine id");
        errno = saved_errno;
        return NULL;
    }

    ret = flb_hash_simple(FLB_HASH_SHA256,
                          (unsigned char *) buf,
                          blen,
                          sha256_buf,
                          sizeof(sha256_buf));
    flb_free(buf);

    if (ret != FLB_CRYPTO_SUCCESS) {
        return NULL;
    }

    /* convert to hex */
    return sha256_to_hex(sha256_buf);
}

static int cb_calyptia_init(struct flb_custom_instance *ins,
                         struct flb_config *config,
                         void *data)
{
    int ret;
    int saved_errno;
    struct calyptia *ctx;
    (void) data;

    if (calyptia_cache_resolve_property(&ins->properties, "fleet.config_dir") != 0 ||
        calyptia_cache_resolve_property(&ins->properties, "fleet.external_config_dir") != 0) {
        flb_plg_error(ins, "unable to resolve Fleet configuration directories");
        return -1;
    }

    ctx = flb_calloc(1, sizeof(struct calyptia));
    if (!ctx) {
        flb_errno();
        return -1;
    }
    ctx->ins = ins;

    /* Load the config map */
    ret = flb_custom_config_map_set(ins, (void *) ctx);
    if (ret == -1) {
        flb_free(ctx);
        return -1;
    }

    /* map instance and local context */
    flb_custom_set_context(ins, ctx);

    /* If no machine_id has been provided via a configuration option get it from the local machine-id. */
    if (!ctx->machine_id) {
        ctx->machine_id = get_machine_id(ctx);
        if (ctx->machine_id == NULL) {
            saved_errno = errno;
            flb_plg_error(ins, "unable to retrieve machine_id");
            flb_custom_set_context(ins, NULL);
            flb_free(ctx);
            errno = saved_errno;
            return -1;
        }
        ctx->machine_id_auto_configured = FLB_TRUE;
    }

    /* input collector */
    ctx->i = flb_input_new(config, "fluentbit_metrics", NULL, FLB_TRUE);
    if (!ctx->i) {
        flb_plg_error(ctx->ins, "could not load metrics collector");
        flb_free(ctx);
        return -1;
    }

    flb_input_set_property(ctx->i, "tag", "_calyptia_cloud");
    flb_input_set_property(ctx->i, "scrape_on_start", "true");
    // This scrape interval should be configurable.
    flb_input_set_property(ctx->i, "scrape_interval", "30");

    /* Setup cloud output if needed */
    if (ctx->fleet_id != NULL || !ctx->fleet_name) {
        ctx->o = setup_cloud_output(config, ctx);
        if (ctx->o == NULL) {
            flb_free(ctx);
            return -1;
        }
        /* Set fleet_id for output if present */
        if (ctx->fleet_id) {
            flb_output_set_property(ctx->o, "fleet_id", ctx->fleet_id);
        }
    }

    /* Setup fleet input if needed */
    if (ctx->fleet_id || ctx->fleet_name) {
        ctx->fleet = flb_input_new(config, "calyptia_fleet", NULL, FLB_FALSE);
        if (!ctx->fleet) {
            flb_plg_error(ctx->ins, "could not load Calyptia Fleet plugin");
            return -1;
        }

        ret = set_fleet_input_properties(ctx, ctx->fleet);
        if (ret == -1) {
            return -1;
        }
    }

    if (ctx->o) {
        flb_router_connect(ctx->i, ctx->o);
    }

    flb_plg_info(ins, "custom initialized!");
    return 0;
}

static int cb_calyptia_exit(void *data, struct flb_config *config)
{
    struct calyptia *ctx = data;

    if (!ctx) {
        return 0;
    }

    if (ctx->machine_id && ctx->machine_id_auto_configured) {
        flb_sds_destroy(ctx->machine_id);
    }

    flb_free(ctx);
    return 0;
}

/* Configuration properties map */
static struct flb_config_map config_map[] = {
    {
     FLB_CONFIG_MAP_BOOL, "fleet.follow_symlinks", "true",
     0, FLB_TRUE, offsetof(struct calyptia, fleet_follow_symlinks),
     "Follow file symlinks for Fleet configurations and attachments. Set false to "
     "reject them. Cache directories, metadata and cleanup never follow links."
    },
    {
     FLB_CONFIG_MAP_STR, "fleet.external_config_dir", NULL,
     0, FLB_TRUE, offsetof(struct calyptia, fleet_external_config_dir),
     "Trusted directory for read-only external Fleet configuration references."
    },
    {
     FLB_CONFIG_MAP_STR, "api_key", NULL,
     FLB_CONFIG_MAP_SENSITIVE, FLB_TRUE, offsetof(struct calyptia, api_key),
     "Calyptia Cloud API Key."
    },

    {
     FLB_CONFIG_MAP_STR, "store_path", NULL,
     0, FLB_TRUE, offsetof(struct calyptia, store_path)
    },

    {
     FLB_CONFIG_MAP_STR, "calyptia_host", DEFAULT_CALYPTIA_HOST,
     0, FLB_TRUE, offsetof(struct calyptia, cloud_host),
     ""
    },

    {
     FLB_CONFIG_MAP_STR, "calyptia_port", DEFAULT_CALYPTIA_PORT,
     0, FLB_TRUE, offsetof(struct calyptia, cloud_port),
     ""
    },

    {
     FLB_CONFIG_MAP_BOOL, "calyptia_tls", "true",
     0, FLB_TRUE, offsetof(struct calyptia, cloud_tls),
     ""
    },

    {
     FLB_CONFIG_MAP_BOOL, "calyptia_tls.verify", "true",
     0, FLB_TRUE, offsetof(struct calyptia, cloud_tls_verify),
     ""
    },

    {
     FLB_CONFIG_MAP_SLIST_1, "add_label", NULL,
     FLB_CONFIG_MAP_MULT, FLB_TRUE, offsetof(struct calyptia, add_labels),
     "Label to append to the generated metric."
    },

    {
     FLB_CONFIG_MAP_STR, "machine_id", NULL,
     0, FLB_TRUE, offsetof(struct calyptia, machine_id),
     "Custom machine_id to be used when registering agent"
    },
    {
     FLB_CONFIG_MAP_STR, "fleet_id", NULL,
     0, FLB_TRUE, offsetof(struct calyptia, fleet_id),
     "Fleet id to be used when registering agent in a fleet"
    },
    {
     FLB_CONFIG_MAP_STR, "fleet.config_dir", FLEET_DEFAULT_CONFIG_DIR,
     0, FLB_TRUE, offsetof(struct calyptia, fleet_config_dir),
     "Fleet cache directory. On POSIX, if machine-id.conf is writable by group or others, "
     "stop the agent and restore a trusted backup owned by the service account with mode "
     "0600 before restarting."
    },
    {
      FLB_CONFIG_MAP_STR, "fleet.interval_sec", "-1",
      0, FLB_TRUE, offsetof(struct calyptia, fleet_interval_sec),
      "Set the collector interval"
    },
    {
      FLB_CONFIG_MAP_STR, "fleet.interval_nsec", "-1",
      0, FLB_TRUE, offsetof(struct calyptia, fleet_interval_nsec),
      "Set the collector interval (nanoseconds)"
    },
    {
      FLB_CONFIG_MAP_STR, "fleet.max_http_buffer_size", NULL,
      0, FLB_TRUE, offsetof(struct calyptia, fleet_max_http_buffer_size),
      "Max HTTP buffer size for fleet"
    },
    {
     FLB_CONFIG_MAP_STR, "fleet_name", NULL,
     0, FLB_TRUE, offsetof(struct calyptia, fleet_name),
     "Fleet name to be used when registering agent in a fleet"
    },

#ifdef FLB_HAVE_CHUNK_TRACE
    {
     FLB_CONFIG_MAP_STR, "pipeline_id", NULL,
     0, FLB_TRUE, offsetof(struct calyptia, pipeline_id),
     "Pipeline ID for reporting to calyptia cloud."
    },
#endif /* FLB_HAVE_CHUNK_TRACE */
    {
     FLB_CONFIG_MAP_BOOL, "register_retry_on_flush", "true",
     0, FLB_TRUE, offsetof(struct calyptia, register_retry_on_flush),
     "Retry agent registration on flush if failed on init."
    },
    {
     FLB_CONFIG_MAP_BOOL, "fleet_config_legacy_format", "true",
     0, FLB_TRUE, offsetof(struct calyptia, fleet_config_legacy_format),
     "If set, use legacy (TOML) format for configuration files."
    },
    /* EOF */
    {0}
};

struct flb_custom_plugin custom_calyptia_plugin = {
    .name         = "calyptia",
    .description  = "Calyptia Cloud",
    .config_map   = config_map,
    .cb_init      = cb_calyptia_init,
    .cb_exit      = cb_calyptia_exit,
    .flags        = FLB_CUSTOM_NET_CLIENT,
};
