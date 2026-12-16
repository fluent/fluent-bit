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

#include <fluent-bit/flb_input_plugin.h>
#include <fluent-bit/flb_input_blob.h>
#include <fluent-bit/flb_file.h>

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>

#include "blob.h"
#include "blob_db.h"
#include "blob_file.h"

#ifdef FLB_HAVE_SQLDB
/* An accepted chunk must not be appended again. Retry only its history
 * write, even if the source has since been renamed or removed. */
void blob_file_retry_history(struct blob_ctx *ctx)
{
    struct cfl_list *head;
    struct blob_file *file;
    uint64_t id;
    int ret;

    if (!ctx->retry_history) {
        return;
    }
    cfl_list_foreach(head, &ctx->files) {
        file = cfl_list_entry(head, struct blob_file, _head);
        if (!file->pending_history) {
            continue;
        }
        ret = flb_blob_db_begin(ctx->db);
        if (ret == 0) {
            ret = blob_db_file_exists(ctx, file->path, &id);
            if (ret == FLB_FALSE) {
                ret = blob_db_file_insert(ctx, file->path, file->size, file->pending_history) < 0 ?
                      -1 : FLB_TRUE;
            }
            ret = flb_blob_db_finish(ctx->db, ret == FLB_TRUE ? 0 : -1);
        }
        if (ret != 0 && blob_db_spool_history(ctx, file->path, file->size,
                                              file->pending_history) != 0) {
            return;
        }
        flb_free(file->pending_history);
        file->pending_history = NULL;
    }
    ctx->retry_history = FLB_FALSE;
}
#endif

int blob_file_append(struct blob_ctx *ctx, char *path, struct stat *st)
{
    int fd;
    int ret;
#ifdef FLB_HAVE_SQLDB
    uint64_t id_found;
#endif
    struct flb_blob_identity identity;
    struct cfl_list *head;
    struct blob_file *bfile;
    struct flb_input_instance *ins = ctx->ins;

    /* check if the file already exists in the linked list in memory */
    cfl_list_foreach(head, &ctx->files) {
        bfile = cfl_list_entry(head, struct blob_file, _head);
        if (strcmp(bfile->path, path) == 0) {
            /* file already exists */
            return 1;
        }
    }

#ifdef FLB_HAVE_SQLDB
    if (ctx->database_file) {
        ret = blob_db_file_exists(ctx, path, &id_found);
        if (ret != FLB_FALSE) {
            return ret;
        }
    }
#endif

    /* Apply cleanup restrictions only when the corresponding action runs. */
    fd = flb_blob_file_open(path, ctx->follow_symlinks, st, &identity);
    if (fd == -1) {
        flb_plg_error(ctx->ins, "cannot open or identify regular file '%s' (%s)", path,
                      strerror(errno));
        return -1;
    }
    close(fd);

    /* create the reference entry */
    bfile = flb_calloc(1, sizeof(struct blob_file));
    if (!bfile) {
        flb_errno();
        return -1;
    }

    bfile->path = cfl_sds_create(path);
    if (!bfile->path) {
        flb_free(bfile);
        return -1;
    }
    bfile->size = st->st_size;

#ifdef FLB_HAVE_SQLDB
    /* Keep history provisional until the append succeeds. A failed append
     * then rolls back without a compensating DELETE, even across restart. */
    if (ctx->db) {
        bfile->pending_history = flb_malloc(sizeof(identity));
        if (!bfile->pending_history) {
            goto error;
        }
        if (flb_blob_db_begin(ctx->db) != 0) {
            goto error;
        }
        if (blob_db_file_insert(ctx, path, st->st_size, &identity) < 0) {
            flb_blob_db_finish(ctx->db, -1);
            goto error;
        }
    }
#endif

    ret = flb_input_blob_file_register(ctx->ins, ctx->log_encoder,
                                       ins->tag, ins->tag_len,
                                       bfile->path, bfile->size, &identity);
#ifdef FLB_HAVE_SQLDB
    if (ctx->db && flb_blob_db_finish(ctx->db, ret) != 0 && ret == 0) {
        flb_plg_warn(ins, "will retry scan history for registered blob '%s'", path);
        if (blob_db_spool_history(ctx, path, bfile->size, &identity) != 0) {
            *bfile->pending_history = identity;
            ctx->retry_history = FLB_TRUE;
            cfl_list_add(&bfile->_head, &ctx->files);
            return 0;
        }
    }
    flb_free(bfile->pending_history);
    bfile->pending_history = NULL;
#endif
    if (ret != 0) {
        goto error;
    }

    cfl_list_add(&bfile->_head, &ctx->files);
    return 0;

error:
    blob_file_list_remove(bfile);
    return -1;
}

/* release resources of a blob_file */
void blob_file_list_remove(struct blob_file *bfile)
{
#ifdef FLB_HAVE_SQLDB
    flb_free(bfile->pending_history);
#endif
    if (bfile->path) {
        cfl_sds_destroy(bfile->path);
    }
    flb_free(bfile);
}

/* release all blob_files from the context list */
void blob_file_list_remove_all(struct blob_ctx *ctx)
{
    struct cfl_list *head;
    struct cfl_list *tmp;
    struct blob_file *bfile;

    cfl_list_foreach_safe(head, tmp, &ctx->files) {
        bfile = cfl_list_entry(head, struct blob_file, _head);
        cfl_list_del(&bfile->_head);
        blob_file_list_remove(bfile);
    }
}
