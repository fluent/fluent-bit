/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  Chunk I/O
 *  =========
 *  Copyright 2018-2019 Eduardo Silva <eduardo@monkey.io>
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

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <limits.h>
#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

#include <chunkio/chunkio.h>
#include <chunkio/chunkio_compat.h>
#include <chunkio/cio_crc32.h>
#include <chunkio/cio_chunk.h>
#include <chunkio/cio_file.h>
#include <chunkio/cio_file_native.h>
#include <chunkio/cio_file_st.h>
#include <chunkio/cio_log.h>
#include <chunkio/cio_stream.h>
#include <chunkio/cio_error.h>
#include <chunkio/cio_utils.h>
#include "cio_size.h"

size_t scio_file_page_size = 0;

char cio_file_init_bytes[] =   {
    /* file type (2 bytes)    */
    CIO_FILE_ID_00, CIO_FILE_ID_01,

    /* crc32 (4 bytes) in network byte order */
    0xff, 0x12, 0xd9, 0x41,

    /* padding bytes (we have 16 extra bytes) */
    0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00,
    0x00,

    /* metadata length (2 bytes) */
    0x00, 0x00
};

#define ROUND_UP(N, S) ((((N) + (S) - 1) / (S)) * (S))
#define CIO_FILE_CRC_FIELD_SIZE 4

static uint32_t get_header_u32(char *map, int offset)
{
    uint8_t *buffer;

    buffer = (uint8_t *) &map[offset];

    return (((uint32_t) buffer[0]) << 24) |
           (((uint32_t) buffer[1]) << 16) |
           (((uint32_t) buffer[2]) <<  8) |
           (((uint32_t) buffer[3]) <<  0);
}

static void set_header_u32(char *map, int offset, uint32_t value)
{
    uint8_t *buffer;

    buffer = (uint8_t *) &map[offset];

    buffer[0] = (uint8_t) ((value & 0xFF000000) >> 24);
    buffer[1] = (uint8_t) ((value & 0x00FF0000) >> 16);
    buffer[2] = (uint8_t) ((value & 0x0000FF00) >>  8);
    buffer[3] = (uint8_t) ((value & 0x000000FF) >>  0);
}

static void calculate_checksum_len(struct cio_file *cf,
                                   size_t content_length,
                                   crc_t *out)
{
    crc_t val;
    size_t len;
    unsigned char *in_data;

    /* Metadata length header + metadata length + content length */
    len  = 2;
    len += cio_file_st_get_meta_len(cf->map);
    len += content_length;

    in_data = (unsigned char *) cf->map + CIO_FILE_CONTENT_OFFSET;

    val = cio_crc32_update(cf->crc_cur, in_data, len);
    *out = val;
}

/* Calculate content checksum in a variable */
void cio_file_calculate_checksum(struct cio_file *cf, crc_t *out)
{
    if (cf->fs_size == 0) {
        cio_file_update_size(cf);
    }

    calculate_checksum_len(cf, cf->data_size, out);
}

/* Update crc32 checksum into the memory map */
static void update_checksum(struct cio_file *cf,
                            unsigned char *data, size_t len)
{
    crc_t crc;
    crc_t tmp;

    if (cf->crc_reset) {
        cf->crc_cur = cio_crc32_init();
        cio_file_calculate_checksum(cf, &tmp);
        cf->crc_cur = tmp;
        cf->crc_reset = CIO_FALSE;
    }

    crc = cio_crc32_update(cf->crc_cur, data, len);
    cf->crc_cur = crc;
}

static uint32_t finalize_checksum_value(crc_t crc)
{
    return (uint32_t) cio_crc32_finalize(crc);
}

static void write_checksum(struct cio_file *cf, uint32_t crc)
{
    set_header_u32(cf->map, 2, crc);
    memset(cf->map + CIO_FILE_LEGACY_CRC_PADDING_OFFSET, 0,
           CIO_FILE_LEGACY_CRC_PADDING_SIZE);
}

/* Finalize CRC32 context and update the memory map */
static void finalize_checksum(struct cio_file *cf)
{
    uint32_t crc;

    crc = finalize_checksum_value(cf->crc_cur);

    write_checksum(cf, crc);
}

static int shadow_header_exists(struct cio_file *cf)
{
    uint32_t content_length;
    uint32_t crc;

    content_length = get_header_u32(cf->map,
                                    CIO_FILE_SHADOW_CONTENT_LENGTH_OFFSET);
    crc = get_header_u32(cf->map, CIO_FILE_SHADOW_HASH_OFFSET);

    if (content_length == 0 && crc == 0) {
        return CIO_FALSE;
    }

    return CIO_TRUE;
}

static void write_shadow_header(struct cio_file *cf, uint32_t crc)
{
    set_header_u32(cf->map,
                   CIO_FILE_SHADOW_CONTENT_LENGTH_OFFSET,
                   (uint32_t) cf->data_size);

    set_header_u32(cf->map, CIO_FILE_SHADOW_HASH_OFFSET, crc);
}

static int recover_unfinalized_checksum(struct cio_chunk *ch,
                                        struct cio_file *cf,
                                        unsigned char *hash,
                                        crc_t crc)
{
    int ret;

    /*
     * Legacy chunks stored the in-progress (non finalized) crc by copying the
     * raw crc_t with memcpy(map + 2, &crc, sizeof(crc)). crc_t is uint_fast32_t,
     * which is 8 bytes on most LP64 targets, so the comparison must use the same
     * native width: on big-endian 64-bit the significant bytes live at offset
     * 6..9 with zeros at 2..5, and a fixed 4-byte compare would spuriously match
     * the zero bytes. Comparing sizeof(crc) reproduces exactly what the legacy
     * writer emitted on this architecture, on both little- and big-endian.
     */
    if (memcmp(hash, &crc, sizeof(crc)) != 0) {
        return CIO_FALSE;
    }

    cf->crc_cur = crc;

    if (!(cf->flags & CIO_OPEN_RW)) {
        cio_log_info(ch->ctx,
                     "[cio file] accepted unfinalized crc32 at %s/%s (read-only)",
                     ch->name, cf->path);

        return CIO_TRUE;
    }

    finalize_checksum(cf);
    cf->synced = CIO_FALSE;

    ret = cio_file_native_sync(cf, CIO_FULL_SYNC);
    if (ret == CIO_OK) {
        cf->synced = CIO_TRUE;
        cio_log_info(ch->ctx, "[cio file] recovered unfinalized crc32 at %s/%s",
                     ch->name, cf->path);
    }
    else {
        cio_log_warn(ch->ctx,
                     "[cio file] could not persist recovered crc32 at %s/%s",
                     ch->name, cf->path);
    }

    return CIO_TRUE;
}

static int recover_shadow_header(struct cio_chunk *ch, struct cio_file *cf)
{
    int ret;
    size_t metadata_length;
    size_t content_length;
    crc_t crc;
    uint32_t crc_check;
    uint32_t stored_crc;

    if (shadow_header_exists(cf) == CIO_FALSE) {
        return CIO_FALSE;
    }

    metadata_length = cio_file_st_get_meta_len(cf->map);
    content_length = get_header_u32(cf->map,
                                    CIO_FILE_SHADOW_CONTENT_LENGTH_OFFSET);

    /* Validate by subtraction so a corrupt length cannot wrap on 32-bit. */
    if (cf->fs_size < CIO_FILE_HEADER_MIN ||
        metadata_length > cf->fs_size - CIO_FILE_HEADER_MIN ||
        content_length > cf->fs_size - CIO_FILE_HEADER_MIN - metadata_length) {
        return CIO_FALSE;
    }

    cf->crc_cur = cio_crc32_init();
    calculate_checksum_len(cf, content_length, &crc);

    crc_check = finalize_checksum_value(crc);
    stored_crc = get_header_u32(cf->map, CIO_FILE_SHADOW_HASH_OFFSET);

    if (stored_crc != crc_check) {
        return CIO_FALSE;
    }

    cf->data_size = content_length;
    cf->crc_cur = crc;

    if (!(cf->flags & CIO_OPEN_RW)) {
        cio_log_info(ch->ctx,
                     "[cio file] accepted shadow crc32 at %s/%s (read-only)",
                     ch->name, cf->path);

        return CIO_TRUE;
    }

    cio_file_st_set_content_len(cf->map, (uint32_t) cf->data_size);
    write_checksum(cf, crc_check);
    cf->synced = CIO_FALSE;

    ret = cio_file_native_sync(cf, CIO_FULL_SYNC);
    if (ret == CIO_OK) {
        cf->synced = CIO_TRUE;
        cio_log_info(ch->ctx, "[cio file] recovered shadow crc32 at %s/%s",
                     ch->name, cf->path);
    }
    else {
        cio_log_warn(ch->ctx,
                     "[cio file] could not persist shadow crc32 at %s/%s",
                     ch->name, cf->path);
    }

    return CIO_TRUE;
}

/*
 * Older 64-bit big-endian builds finalized the crc and stored it with
 * memcpy(map + 2, &crc, sizeof(crc_t)). With an 8-byte crc_t the big-endian
 * representation placed the four significant bytes at offset 6..9 and left the
 * canonical primary slot (offset 2..5) zero -- the mirror image of the
 * little-endian layout the current code reads. (Old 32-bit big-endian builds
 * used a 4-byte crc_t and already wrote the canonical offset, so only LP64
 * big-endian chunks need this fallback.)
 *
 * Detect that layout in an endianness-independent way: the canonical slot must
 * be empty and the big-endian value at offset 6 must equal the finalized crc of
 * the content. When matched, accept it and, if the chunk is writable, rewrite
 * it into the canonical portable layout so future reads are O(1) and the file
 * becomes architecture independent.
 */
static int recover_legacy_wide_checksum(struct cio_chunk *ch,
                                        struct cio_file *cf,
                                        crc_t crc, uint32_t crc_check)
{
    int ret;
    uint32_t legacy_crc;

    /* The canonical primary crc slot must be empty for this legacy layout */
    if (get_header_u32(cf->map, 2) != 0) {
        return CIO_FALSE;
    }

    legacy_crc = get_header_u32(cf->map, CIO_FILE_LEGACY_CRC_PADDING_OFFSET);
    if (legacy_crc == 0 || legacy_crc != crc_check) {
        return CIO_FALSE;
    }

    cf->crc_cur = crc;

    if (!(cf->flags & CIO_OPEN_RW)) {
        cio_log_info(ch->ctx,
                     "[cio file] accepted legacy big-endian crc32 at %s/%s "
                     "(read-only)", ch->name, cf->path);

        return CIO_TRUE;
    }

    /* Migrate to the canonical layout: crc at offset 2, padding zeroed */
    write_checksum(cf, crc_check);
    cf->synced = CIO_FALSE;

    ret = cio_file_native_sync(cf, CIO_FULL_SYNC);
    if (ret == CIO_OK) {
        cf->synced = CIO_TRUE;
        cio_log_info(ch->ctx,
                     "[cio file] migrated legacy big-endian crc32 at %s/%s",
                     ch->name, cf->path);
    }
    else {
        cio_log_warn(ch->ctx,
                     "[cio file] could not persist migrated crc32 at %s/%s",
                     ch->name, cf->path);
    }

    return CIO_TRUE;
}

/*
 * adjust_layout: if metadata has changed, we need to adjust the content
 * data and reference pointers.
 */
static int adjust_layout(struct cio_chunk *ch,
                         struct cio_file *cf, size_t meta_size)
{
    cio_file_st_set_meta_len(cf->map, (uint16_t) meta_size);

    /* Update checksum */
    if (ch->ctx->options.flags & CIO_CHECKSUM) {
        /* reset current crc since we are calculating from zero */
        cf->crc_cur = cio_crc32_init();
        cio_file_calculate_checksum(cf, &cf->crc_cur);
    }

    /* Sync changes to disk */
    cf->synced = CIO_FALSE;

    return 0;
}

/* Initialize Chunk header & structure */
static void write_init_header(struct cio_chunk *ch, struct cio_file *cf)
{
    memcpy(cf->map, cio_file_init_bytes, sizeof(cio_file_init_bytes));

    /* If no checksum is enabled, reset the initial crc32 bytes */
    if (!(ch->ctx->options.flags & CIO_CHECKSUM)) {
        cf->map[2] = 0;
        cf->map[3] = 0;
        cf->map[4] = 0;
        cf->map[5] = 0;
    }

    cio_file_st_set_content_len(cf->map, 0);
}

/* Return the available size in the file map to write data */
static size_t get_available_size(struct cio_file *cf, int *meta_len)
{
    size_t av;
    int metadata_len;

    /* Get metadata length */
    metadata_len = cio_file_st_get_meta_len(cf->map);

    av  = cf->alloc_size;
    av -= CIO_FILE_HEADER_MIN;
    av -= metadata_len;
    av -= cf->data_size;

    *meta_len = metadata_len;

    return av;
}

/*
 * For the recently opened or created file, check the structure format
 * and validate relevant fields.
 */
static int cio_file_format_check(struct cio_chunk *ch,
                                 struct cio_file *cf, int flags)
{
    int ret;
    size_t metadata_length;
    ssize_t content_length;
    ssize_t logical_length;
    unsigned char *p;
    uint32_t crc_check;
    uint32_t stored_crc;
    crc_t crc;

    (void) flags;

    p = (unsigned char *) cf->map;

    /* If the file is empty, put the structure on it */
    if (cf->fs_size == 0) {
        /* check we have write permissions */
        if ((cf->flags & CIO_OPEN) == 0) {
            cio_log_warn(ch->ctx,
                         "[cio file] cannot initialize chunk (read-only)");
            cio_error_set(ch, CIO_ERR_PERMISSION);

            return -1;
        }

        /* at least we need 24 bytes as allocated space */
        if (cf->alloc_size < CIO_FILE_HEADER_MIN) {
            cio_log_warn(ch->ctx, "[cio file] cannot initialize chunk");
            cio_error_set(ch, CIO_ERR_BAD_LAYOUT);

            return -1;
        }

        /* Initialize init bytes */
        write_init_header(ch, cf);

        /* Write checksum in context (note: crc32 not finalized) */
        if (ch->ctx->options.flags & CIO_CHECKSUM) {
            cio_file_calculate_checksum(cf, &cf->crc_cur);
        }
    }
    else {
        /* Check first two bytes */
        if (p[0] != CIO_FILE_ID_00 || p[1] != CIO_FILE_ID_01) {
            cio_log_debug(ch->ctx, "[cio file] invalid header at %s",
                          ch->name);
            cio_error_set(ch, CIO_ERR_BAD_LAYOUT);

            return -1;
        }

        /* Expected / logical file size verification */
        content_length = cio_file_st_get_content_len(cf->map,
                                                     cf->fs_size,
                                                     cf->page_size,
                                                     cf->taint_flag);

        if (content_length == -1) {
            cio_log_debug(ch->ctx, "[cio file] truncated header (%zu / %zu) %s",
                          cf->fs_size, CIO_FILE_HEADER_MIN, ch->name);
            cio_error_set(ch, CIO_ERR_BAD_FILE_SIZE);

            return -1;
        }

        metadata_length = cio_file_st_get_meta_len(cf->map);

        logical_length = CIO_FILE_HEADER_MIN +
                         metadata_length +
                         content_length;

        if (logical_length > cf->fs_size) {
            if ((ch->ctx->options.flags & CIO_CHECKSUM) &&
                recover_shadow_header(ch, cf) == CIO_TRUE) {
                return 0;
            }

            cio_log_debug(ch->ctx, "[cio file] truncated file (%zd / %zd) %s",
                          cf->fs_size, logical_length, ch->name);
            cio_error_set(ch, CIO_ERR_BAD_FILE_SIZE);

            return -1;
        }

        /* Checksum */
        if (ch->ctx->options.flags & CIO_CHECKSUM) {
            /* Initialize CRC variable */
            cf->crc_cur = cio_crc32_init();

            /* Get checksum stored in the mmap */
            p = (unsigned char *) cio_file_st_get_hash(cf->map);
            stored_crc = get_header_u32(cf->map, 2);

            /* Calculate content checksum */
            cio_file_calculate_checksum(cf, &crc);

            /* Compare */
            crc_check = finalize_checksum_value(crc);

            if (stored_crc != crc_check) {
                ret = recover_unfinalized_checksum(ch, cf, p, crc);
                if (ret == CIO_FALSE) {
                    ret = recover_shadow_header(ch, cf);
                    if (ret == CIO_FALSE) {
                        ret = recover_legacy_wide_checksum(ch, cf, crc,
                                                           crc_check);
                    }

                    if (ret == CIO_FALSE) {
                        cio_log_info(ch->ctx, "[cio file] invalid crc32 at %s/%s",
                                      ch->name, cf->path);
                        cio_error_set(ch, CIO_ERR_BAD_CHECKSUM);

                        return -1;
                    }

                    return 0;
                }
            }
            /*
             * A valid primary tuple is authoritative. Older writers leave the
             * shadow padding untouched, and without a generation marker a
             * different shadow length cannot establish which tuple is newer.
             * Recovering it here could discard an append or undo a truncation.
             */

            cf->crc_cur = crc;
        }
    }

    return 0;
}

/*
 * Unmap the memory for the opened file in question. It make sure
 * to sync changes to disk first.
 */
static int munmap_file(struct cio_ctx *ctx, struct cio_chunk *ch)
{
    int ret;
    struct cio_file *cf;

    cf = (struct cio_file *) ch->backend;

    if (!cf) {
        return -1;
    }

    /* File not mapped */
    if (cf->map == NULL) {
        return -1;
    }

    /* Sync pending changes to disk */
    if (cf->synced == CIO_FALSE) {
        ret = cio_file_sync(ch);
        if (ret == -1) {
            cio_log_error(ch->ctx,
                          "[cio file] error syncing file at "
                          "%s:%s", ch->st->name, ch->name);
        }
    }

    /* Unmap file */
    ret = cio_file_native_unmap(cf);
    if (ret != CIO_OK) {
        return -1;
    }

    cf->data_size = 0;
    cf->alloc_size = 0;

    /* Adjust counters */
    cio_chunk_counter_total_up_sub(ctx);
    cio_chunk_counter_total_up_committed_sub(ctx);

    return 0;
}

/*
 * This function creates the memory map for the open file descriptor plus
 * setup the chunk structure reference.
 */
static int mmap_file(struct cio_ctx *ctx, struct cio_chunk *ch, size_t size)
{
    ssize_t          content_size;
    size_t           fs_size;
    size_t           requested_map_size;
    int              ret;
    struct cio_file *cf;

    cf = (struct cio_file *) ch->backend;

    if (cf->map != NULL) {
        return CIO_OK;
    }

    cf->taint_flag = CIO_FALSE;

    /*
     * 'size' value represents the value of a previous fstat(2) set by a previous
     * caller. If the value is greater than zero, just use it, otherwise do a new
     * fstat(2) of the file descriptor.
     */

    fs_size = 0;

    if (size > 0) {
        fs_size = size;
    }
    else {
        /* Get file size from the file system */
        ret = cio_file_native_get_size(cf, &fs_size);

        if (ret != CIO_OK) {
            cio_file_report_os_error();

            return CIO_ERROR;
        }
    }

    /* If the file is not empty, use file size for the memory map */
    if (fs_size > 0) {
        size = fs_size;
        cf->synced = CIO_TRUE;
    }
    else if (fs_size == 0) {
        /* We can only prepare a file if it has been opened in RW mode */
        if ((cf->flags & CIO_OPEN_RW) == 0) {
            cio_error_set(ch, CIO_ERR_PERMISSION);

            return CIO_CORRUPTED;
        }

        cf->synced = CIO_FALSE;

        /* The opening hint is capacity, independent of the observed file size. */
        size = cf->initial_size;
        if (size < CIO_FILE_HEADER_MIN) {
            size = CIO_FILE_HEADER_MIN;
        }

        /* For empty files, make room in the file system */
        if (cio_size_round(size, ctx->page_size, &size) != CIO_OK) {
            return CIO_ERROR;
        }

        ret = cio_file_resize(cf, size);

        /* The hint is optional capacity; retain the minimum-size fallback. */
        if (ret != CIO_OK && size > ctx->page_size) {
            size = ctx->page_size;
            ret = cio_file_resize(cf, size);
        }

        if (ret != CIO_OK) {
            cio_log_error(ctx, "cannot adjust chunk size '%s' to %lu bytes",
                          cf->path, size);

            return CIO_ERROR;
        }

        cio_log_debug(ctx, "%s:%s adjusting size OK", ch->st->name, ch->name);
    }

    cf->alloc_size = size;

    /* Map the file */
    requested_map_size = cf->alloc_size;
    ret = cio_file_native_map(cf, cf->alloc_size);

    if (ret != CIO_OK && fs_size == 0 && size > ctx->page_size) {
        size = ctx->page_size;
        ret = cio_file_resize(cf, size);
        if (ret == CIO_OK) {
            ret = cio_file_native_map(cf, size);
        }
    }

    if (ret != CIO_OK) {
        cio_log_error(ctx, "cannot mmap/read chunk '%s'", cf->path);

        /* A failed first mapping must leave an empty file retryable. */
        if (fs_size == 0) {
            cio_file_native_resize(cf, 0);
        }

        cf->alloc_size = 0;

        return CIO_ERROR;
    }

    if ((cf->flags & CIO_OPEN_RD) && requested_map_size != cf->alloc_size) {
        if (cf->map_truncated_warned == CIO_FALSE) {
            cio_log_warn(ctx,
                         "[cio file] truncated read-only map from %zu to %zu bytes: %s/%s",
                         requested_map_size,
                         cf->alloc_size,
                         ch->st->name,
                         ch->name);
            cf->map_truncated_warned = CIO_TRUE;
        }
    }
    else {
        cf->map_truncated_warned = CIO_FALSE;
    }

    /* check content data size */
    if (fs_size > 0) {
        content_size = cio_file_st_get_content_len(cf->map,
                                                   fs_size,
                                                   cf->page_size,
                                                   cf->taint_flag);

        if (content_size == -1) {
            cio_error_set(ch, CIO_ERR_BAD_FILE_SIZE);

            cio_log_error(ctx, "invalid content size %s", cf->path);

            cio_file_native_unmap(cf);

            cf->data_size = 0;
            cf->alloc_size = 0;

            return CIO_CORRUPTED;
        }


        cf->data_size = content_size;
        cf->fs_size = fs_size;
    }
    else {
        cf->data_size = 0;
        cf->fs_size = 0;
    }

    ret = cio_file_format_check(ch, cf, cf->flags);

    if (ret != 0) {
        cio_log_error(ctx, "format check failed: %s/%s",
                      ch->st->name, ch->name);

        cio_file_native_unmap(cf);

        cf->data_size = 0;

        return CIO_CORRUPTED;
    }

    cf->st_content = cio_file_st_get_content(cf->map);
    cf->fs_size = fs_size == 0 ? size : fs_size;
    cf->initial_size = 0;
    cio_log_debug(ctx, "%s:%s mapped OK", ch->st->name, ch->name);

    /* Counter accounting is done by the caller, which reserves the slot
     * atomically before mapping (see cio_chunk_counter_total_up_try_inc) */

    return CIO_OK;
}

int cio_file_lookup_user(char *user, void **result)
{
    return cio_file_native_lookup_user(user, result);
}

int cio_file_lookup_group(char *group, void **result)
{
    return cio_file_native_lookup_group(group, result);
}

int cio_file_read_prepare(struct cio_ctx *ctx, struct cio_chunk *ch)
{
    struct cio_file *cf = (struct cio_file *) ch->backend;

    if (cf == NULL || cf->file_deleted == CIO_TRUE) {
        return CIO_ERROR;
    }
    /*
     * Map a file for a metadata/content read without enforcing max_chunks_up.
     * This does not create a new up chunk: an already-up chunk is already in
     * the counter, and a down chunk has no file descriptor so it cannot be
     * mapped here. The caller owns any counter reservation.
     */
    return mmap_file(ctx, ch, 0);
}

int cio_file_content_copy(struct cio_chunk *ch,
                          void **out_buf, size_t *out_size)
{
    int ret;
    int set_down = CIO_FALSE;
    char *buf;
    char *data = NULL;
    size_t size;
    struct cio_file *cf = ch->backend;

    /* If the file content is already up, just do a copy of the memory map */
    if (cio_chunk_is_up(ch) == CIO_FALSE) {
        ret = cio_chunk_up_force(ch);
        if (ret != CIO_OK ){
            return CIO_ERROR;
        }
        set_down = CIO_TRUE;
    }

    size = cf->data_size;
    data = cio_file_st_get_content(cf->map);

    if (!data) {
        if (set_down == CIO_TRUE) {
            cio_chunk_down(ch);
        }
        return CIO_ERROR;
    }

    buf = malloc(size + 1);
    if (!buf) {
        cio_errno();
        if (set_down == CIO_TRUE) {
            cio_chunk_down(ch);
        }
        return CIO_ERROR;
    }
    memcpy(buf, data, size);
    buf[size] = '\0';

    *out_buf = buf;
    *out_size = size;

    if (set_down == CIO_TRUE) {
        cio_chunk_down(ch);
    }

    return CIO_OK;
}

/*
 * If the maximum number of 'up' chunks is reached, put this chunk
 * down (only at open time).
 */
static inline int open_and_up(struct cio_ctx *ctx)
{
    /* atomically reserves an 'up' slot (counter incremented on success) */
    return cio_chunk_counter_total_up_try_inc(ctx);
}

/*
 * Fetch the file size regardless of if we opened this file or not.
 */
size_t cio_file_real_size(struct cio_file *cf)
{
    size_t file_size;
    int    ret;

    ret = cio_file_native_get_size(cf, &file_size);

    if (ret != CIO_OK) {
        return 0;
    }

    return file_size;
}

static int format_acl_error_message(struct cio_ctx *ctx,
                                    struct cio_file *cf,
                                    char *output_buffer,
                                    size_t output_buffer_size)
{
    char *connector;
    int   result;
    char *group;
    char *user;

    user = ctx->options.user;
    group = ctx->options.group;
    connector = "with group";

    if (user == NULL) {
        user = "";
        connector = "";
    }

    if (group == NULL) {
        group = "";
        connector = "";
    }

    result = snprintf(output_buffer, output_buffer_size - 1,
                      "cannot change ownership of %s to %s %s %s",
                      cf->path, user, connector, group);

    if (result < 0) {
        return CIO_ERROR;
    }

    return CIO_OK;
}

/*
 * Open or create a data file: the following behavior is expected depending
 * of the passed flags:
 *
 * CIO_OPEN | CIO_OPEN_RW:
 *    - Open for read/write, if the file don't exist, it's created and the
 *      memory map size is assigned to the given value on 'size'.
 *
 * CIO_OPEN_RD:
 *    - If file exists, open it in read-only mode.
 */
#ifdef CIO_TESTS
/*
 * Test hook: force the next mmap to fail with CIO_ERROR (see
 * tests/fs_pool.c).
 */
int cio_file_test_map_fail_once = 0;
#endif

/*
 * A slot that was acquired for a brand new chunk can always go back to the
 * pool when the open fails: the file is created below and nothing meaningful
 * is lost. A slot recovered from an existing file is different: if the file
 * is still on disk but cannot be opened/mapped, releasing the slot would make
 * the next chunk reacquire the same broken file forever. Keep it busy until an
 * explicit delete (DELETE_IRRECOVERABLE) or an operator removes it.
 */
static int slot_file_is_reusable(const char *path)
{
    struct stat sb;

    if (path == NULL) {
        return 0;
    }
    if (stat(path, &sb) != 0) {
        return (errno == ENOENT);
    }
    if (sb.st_size != 0) {
        return 0;
    }

#ifdef _WIN32
    if ((sb.st_mode & _S_IFMT) != _S_IFREG) {
        return 0;
    }
#else
    if (!S_ISREG(sb.st_mode)) {
        return 0;
    }
#endif

    return (cio_file_native_path_writable(path) == 1);
}

static int slot_owned_by_loaded(struct cio_stream *st, int slot,
                                struct cio_chunk *self)
{
    struct mk_list *head;
    struct cio_chunk *other;
    struct cio_file *cf;

    mk_list_foreach(head, &st->chunks) {
        other = mk_list_entry(head, struct cio_chunk, _head);
        if (other == self || other->backend == NULL) {
            continue;
        }
        cf = (struct cio_file *) other->backend;
        if (cf != NULL && cf->pool_slot == slot) {
            return 1;
        }
    }

    return 0;
}

int cio_file_note_quarantine(struct cio_file *cf, struct cio_stream *st)
{
    if (cf == NULL || cf->quarantine_counted == 1) {
        return 0;
    }
    cf->quarantine_counted = 1;
    cio_stream_pool_note_quarantine(st);

    return 1;
}

int cio_file_pool_slot_reusable(struct cio_file *cf)
{
    if (cf == NULL || cf->path == NULL) {
        return 0;
    }

    return slot_file_is_reusable(cf->path);
}

static void pool_release_on_open_failure(struct cio_ctx *ctx,
                                         struct cio_stream *st,
                                         struct cio_file *cf,
                                         int existing_slot)
{
    struct stat sb;

    if (cf == NULL || cf->pool_slot < 0) {
        return;
    }

    /*
     * A recovered slot still holds a chunk: whatever the failure was
     * (corrupt format, EACCES, transient mmap/retry), releasing the slot
     * would let a new chunk reuse a file that was never truncated and
     * inherit its content. Keep it busy until an explicit delete or an
     * operator removes it. Only new slots (empty/never created) or slots
     * whose file is gone are safe to release.
     */
    if (existing_slot == CIO_TRUE) {
        if (cf->path == NULL) {
            cio_log_error(ctx, "[cio file] cannot inspect recovered pooled "
                          "chunk (slot %d), slot kept busy", cf->pool_slot);
            return;
        }

        if (stat(cf->path, &sb) == 0) {
            if (sb.st_size > 0) {
                cio_log_error(ctx, "[cio file] cannot recover pooled chunk "
                              "%s, slot %d kept busy", cf->path,
                              cf->pool_slot);
                return;
            }
        }
        else if (errno != ENOENT) {
            cio_log_error(ctx, "[cio file] cannot stat recovered pooled "
                          "chunk %s, slot %d kept busy", cf->path,
                          cf->pool_slot);
            return;
        }

        cio_stream_pool_release(st, cf->pool_slot);
        return;
    }

    /*
     * A new slot that cannot be opened is quarantined. Releasing it would make
     * the next chunk pick the same lowest slot and fail again (root-owned or
     * SELinux-blocked file, lost directory write permission). Quarantining
     * lets new chunks use the next slot or the unique-name fallback.
     */
    if (slot_file_is_reusable(cf->path) == 1) {
        cio_stream_pool_release(st, cf->pool_slot);

        return;
    }

    cio_file_note_quarantine(cf, st);
    cio_log_error(ctx, "[cio file] cannot open new pooled chunk %s, slot %d "
                  "quarantined", cf->path, cf->pool_slot);
}

struct cio_file *cio_file_open(struct cio_ctx *ctx,
                               struct cio_stream *st,
                               struct cio_chunk *ch,
                               int flags,
                               size_t size,
                               int *err)
{
    char             error_message[256];
    char             slot_name[64];
    char            *path;
    int              ret;
    int              slot;
    int              pool_slot;
    int              existing_slot;
    int              scanning;
    int              reserved;
    struct cio_file *cf;

    reserved = CIO_FALSE;
    existing_slot = CIO_FALSE;

    ret = cio_file_native_filename_check(ch->name);
    if (ret != CIO_OK) {
        cio_log_error(ctx, "[cio file] invalid file name");

        return NULL;
    }

    path = cio_file_native_compose_path(ctx->options.root_path, st->name, ch->name);
    if (path == NULL) {
        return NULL;
    }

    /*
     * File-slot pool: a chunk name that is not a slot name is a new chunk, so
     * take a free slot and use its file name. Never look up the caller's
     * (unique) logical path: a failed lookup would leave a negative dentry in
     * the cache on every flush, which is exactly the growth we are avoiding.
     * Recovery opens existing files by their slot names; during a scan, a
     * non-slot name is a legacy or fallback chunk file that must be recovered
     * in place (no slot is allocated and no path is redirected).
     */
    scanning = (flags & CIO_OPEN_SCAN) ? CIO_TRUE : CIO_FALSE;
    slot = -1;
    if (st->pool_size > 0 || st->pool_artifacts == 1) {
        slot = cio_stream_pool_slot_from_name(ch->name);
    }
    pool_slot = -1;

    if ((flags & CIO_OPEN_NO_POOL) == 0) {
        if (slot >= 0) {
            /*
             * Canonical slot names are physical names owned by the pool: a
             * live caller must never open one directly, otherwise two chunk
             * objects could map the same file and corrupt each other. Only the
             * recovery scan may open them. Record the physical slot id even
             * when the pool is disabled now, so a loaded recovered chunk still
             * owns it.
             */
            if (scanning == CIO_TRUE) {
                cio_stream_pool_mark_busy(st, slot);
                pool_slot = slot;
                existing_slot = CIO_TRUE;
            }
            else if (st->pool_size > 0) {
                cio_log_error(ctx, "[cio file] chunk name '%s' is reserved for "
                              "the file-slot pool", ch->name);
                free(path);

                *err = CIO_ERROR;

                return NULL;
            }
            else if (slot_owned_by_loaded(st, slot, ch) == 1) {
                cio_log_error(ctx, "[cio file] chunk name '%s' is owned by a "
                              "recovered slot chunk", ch->name);
                free(path);

                *err = CIO_ERROR;

                return NULL;
            }
            /* pool disabled and unowned: keep stock behaviour for this name */
        }
        else if (st->pool_size > 0) {
            if (scanning == CIO_TRUE) {
                /* legacy file: keep its own path, it is unlinked on delete */
            }
            else if (flags & CIO_OPEN_RW) {
                /*
                 * Only new writable chunks are redirected. A read-only open of
                 * an existing ordinary name must keep reading that file.
                 */
                slot = cio_stream_pool_acquire(st);
                if (slot >= 0) {
                    cio_stream_pool_slot_name(slot, slot_name, sizeof(slot_name));
                    free(path);
                    path = cio_file_native_compose_path(ctx->options.root_path,
                                                        st->name, slot_name);
                    if (path == NULL) {
                        cio_stream_pool_release(st, slot);

                        return NULL;
                    }
                    pool_slot = slot;
                }
                else {
                    if (!cio_stream_pool_exhausted_warned(st)) {
                        cio_log_warn(ctx, "[cio file] file pool exhausted (%d slots), "
                                     "falling back to unique chunk names",
                                     st->pool_size);
                    }
                }
            }
        }
    }

    /*
     * A bitmap bit only says the slot is free; make sure its file is not a
     * missed backlog file before mapping it as a new empty chunk.
     */
    if (existing_slot == CIO_FALSE && pool_slot >= 0) {
        struct stat sb;

        if (stat(path, &sb) == 0) {
            if (sb.st_size != 0) {
                cio_stream_pool_note_quarantine(st);
                cio_log_error(ctx, "[cio file] free slot %s has non-empty "
                              "content, slot quarantined", path);
                free(path);
                *err = CIO_ERROR;

                return NULL;
            }
        }
        else if (errno != ENOENT) {
            cio_stream_pool_note_quarantine(st);
            cio_log_error(ctx, "[cio file] cannot verify free slot %s, slot "
                          "quarantined", path);
            free(path);
            *err = CIO_ERROR;

            return NULL;
        }
    }

    /* Create file context */
    cf = calloc(1, sizeof(struct cio_file));
    if (!cf) {
        cio_errno();
        if (pool_slot >= 0) {
            if (existing_slot == CIO_TRUE) {
                cio_log_error(ctx, "[cio file] cannot allocate file context "
                              "for %s, slot %d kept busy", path, pool_slot);
            }
            else {
                cio_stream_pool_release(st, pool_slot);
            }
        }
        free(path);

        return NULL;
    }

    cf->fd = -1;
    cf->flags = flags;
    cf->page_size = cio_getpagesize();
    cf->initial_size = size;

    if (ctx->realloc_size_hint > 0) {
        cf->realloc_size = ctx->realloc_size_hint;
    }
    else {
        cf->realloc_size = CIO_REALLOC_HINT_MIN;
    }

    cf->taint_flag = CIO_FALSE;
    cf->st_content = NULL;
    cf->crc_cur = cio_crc32_init();
    cf->path = path;
    cf->map = NULL;
    cf->ctx = ctx;
    cf->auto_remap_warned = CIO_FALSE;
    cf->map_truncated_warned = CIO_FALSE;
    cf->pool_slot = pool_slot;
    cf->file_deleted = CIO_FALSE;
    cf->pool_new = (existing_slot == CIO_FALSE && pool_slot >= 0) ? CIO_TRUE : CIO_FALSE;
    cf->quarantine_counted = 0;
    ch->backend = cf;

#ifdef _WIN32
    cf->backing_file = INVALID_HANDLE_VALUE;
    cf->backing_mapping = INVALID_HANDLE_VALUE;
#endif

#if defined (CIO_HAVE_FALLOCATE)
    cf->allocate_strategy = CIO_FILE_LINUX_FALLOCATE;
#endif

    /* Should we open and put this file up ? */
    ret = open_and_up(ctx);

    if (ret == CIO_FALSE) {
        /* we reached our limit, leave the file 'down' */
        cio_file_update_size(cf);

        /*
         * Due to he current resource limiting logic we could
         * get to this point without a file existing so we just
         * ignore the error.
         */

        *err = CIO_OK;
        return cf;
    }

    /* up-slot reserved: counter already incremented */
    reserved = CIO_TRUE;

    /* Open the file */
    ret = cio_file_native_open(cf);

    if (ret != CIO_OK) {
        if (reserved == CIO_TRUE) {
            cio_chunk_counter_total_up_sub(ctx);
        }
        pool_release_on_open_failure(ctx, st, cf, existing_slot);
        free(path);
        free(cf);

        *err = ret;

        return NULL;
    }

    /* Update the file size field */
    ret = cio_file_update_size(cf);

    if (ret != CIO_OK) {
        cio_file_native_close(cf);

        if (reserved == CIO_TRUE) {
            cio_chunk_counter_total_up_sub(ctx);
        }
        pool_release_on_open_failure(ctx, st, cf, existing_slot);
        free(path);
        free(cf);

        *err = ret;

        return NULL;
    }

    /* Set the file ownership and permissions */
    ret = cio_file_native_apply_acl_and_settings(ctx, cf);

    if (ret != CIO_OK) {
        *err = ret;

        ret = format_acl_error_message(ctx, cf, error_message, sizeof(error_message));

        if (ret != CIO_OK) {
            cio_log_error(ctx, "error generating error message for acl failure");
        }
        else {
            cio_log_error(ctx, error_message);
        }

        cio_file_native_close(cf);

        if (reserved == CIO_TRUE) {
            cio_chunk_counter_total_up_sub(ctx);
        }
        pool_release_on_open_failure(ctx, st, cf, existing_slot);
        free(path);
        free(cf);

        return NULL;
    }

    /* Map the file */
#ifdef CIO_TESTS
    if (cio_file_test_map_fail_once) {
        cio_file_test_map_fail_once = 0;
        ret = CIO_ERROR;
    }
    else {
        ret = mmap_file(ctx, ch, cf->fs_size);
    }
#else
    ret = mmap_file(ctx, ch, cf->fs_size);
#endif
    if (ret == CIO_ERROR || ret == CIO_CORRUPTED || ret == CIO_RETRY) {
        cio_file_native_close(cf);

        if (reserved == CIO_TRUE) {
            cio_chunk_counter_total_up_sub(ctx);
        }
        pool_release_on_open_failure(ctx, st, cf, existing_slot);
        free(path);
        free(cf);

        *err = ret;

        return NULL;
    }

    cio_chunk_counter_total_up_committed_add(ctx);
    cf->pool_new = CIO_FALSE;

    *err = CIO_OK;

    return cf;
}

/* This function is used to delete a chunk by name, its only purpose is to delete
 * chunks that cannnot be loaded (otherwise we would set them down with the delete
 * flag set to TRUE).
 */
int cio_file_delete(struct cio_ctx *ctx, struct cio_stream *st, const char *name)
{
    char *path;
    int   ret;
    int   slot;

    ret = cio_file_native_filename_check((char *) name);
    if (ret != CIO_OK) {
        cio_log_error(ctx, "[cio file] invalid file name");

        return CIO_ERROR;
    }

    path = cio_file_native_compose_path(ctx->options.root_path, st->name, (char *) name);
    if (path == NULL) {
        return CIO_ERROR;
    }

    /*
     * Pooled slot files are truncated (not unlinked) and returned to the pool
     * so their kernel dentry/inode objects stay cached and reusable. Only
     * truncate when the slot belongs to the current pool; otherwise unlink
     * (pool disabled, or slot left over from a larger pool).
     */
    slot = cio_stream_pool_slot_from_name(name);
    if (cio_stream_pool_slot_valid(st, slot) == CIO_TRUE) {
        ret = cio_file_native_truncate_by_path(path);
        if (ret == CIO_OK) {
            cio_stream_pool_release(st, slot);
        }
        else {
            cio_stream_pool_note_quarantine(st);
            cio_log_error(ctx,
                          "[cio file] cannot recycle pooled chunk file %s/%s; "
                          "slot kept busy",
                          st->name, name);
        }
    }
    else {
        ret = cio_file_native_delete_by_path(path);
    }

    free(path);

    return ret;
}

/*
 * Put a file content back into memory, only IF it has been set 'down'
 * before.
 */
static int _cio_file_up(struct cio_chunk *ch, int enforced)
{
    int ret;
    int reserved = CIO_FALSE;
    struct cio_file *cf = (struct cio_file *) ch->backend;

    if (cf == NULL || cf->file_deleted == CIO_TRUE) {
        return CIO_ERROR;
    }

    if (cf->pool_new == CIO_TRUE && cf->pool_slot >= 0 && cf->path != NULL) {
        struct stat sb;

        if (stat(cf->path, &sb) == 0 && sb.st_size != 0) {
            cio_file_note_quarantine(cf, ch->st);
            cf->file_deleted = CIO_TRUE;
            cio_log_error(ch->ctx, "[cio file] deferred slot %s is no longer "
                          "empty, slot quarantined", cf->path);
            return CIO_ERROR;
        }
    }

    if (cf->map) {
        cio_log_error(ch->ctx, "[cio file] file is already mapped: %s/%s",
                      ch->st->name, ch->name);
        return CIO_ERROR;
    }

    if (cio_file_native_is_open(cf)) {
        cio_log_error(ch->ctx, "[cio file] file descriptor already exists: "
                      "%s:%s", ch->st->name, ch->name);
        return CIO_ERROR;
    }

    /*
     * Enforced mechanism provides safety based on Chunk I/O storage
     * pre-set limits.
     */
    if (enforced == CIO_TRUE) {
        ret = open_and_up(ch->ctx);
        if (ret == CIO_FALSE) {
            return CIO_ERROR;
        }
        /* up-slot reserved: counter already incremented */
        reserved = CIO_TRUE;
    }

    /* Open file */
    ret = cio_file_native_open(cf);

    if (ret != CIO_OK) {
        if (reserved == CIO_TRUE) {
            cio_chunk_counter_total_up_sub(ch->ctx);
        }
        cio_log_error(ch->ctx, "[cio file] cannot open chunk: %s/%s",
                      ch->st->name, ch->name);
        return CIO_ERROR;
    }

    ret = cio_file_update_size(cf);
    if (ret != CIO_OK) {
        cio_file_native_close(cf);

        if (reserved == CIO_TRUE) {
            cio_chunk_counter_total_up_sub(ch->ctx);
        }

        return CIO_ERROR;
    }

    /*
     * Map content:
     *
     * return values = CIO_OK, CIO_ERROR, CIO_CORRUPTED or CIO_RETRY
     */
    ret = mmap_file(ch->ctx, ch, cf->fs_size);
    if (ret == CIO_ERROR) {
        cio_log_error(ch->ctx, "[cio file] cannot map chunk: %s/%s",
                      ch->st->name, ch->name);
    }

    /*
     * 'ret' can still be CIO_CORRUPTED or CIO_RETRY on those cases we
     * close the file descriptor
     */
    if (ret != CIO_OK) {
        /*
         * we just remove resources: close the recently opened file
         * descriptor, we never delete the Chunk at this stage since
         * the caller must take that action.
         */
        cio_file_native_close(cf);
    }

    if (ret != CIO_OK) {
        if (reserved == CIO_TRUE) {
            cio_chunk_counter_total_up_sub(ch->ctx);
        }
        return ret;
    }

    /* non-enforced bring-up: account the new up chunk here, the enforced
     * path already reserved the slot atomically */
    if (reserved == CIO_FALSE) {
        cio_chunk_counter_total_up_add(ch->ctx);
    }
    cio_chunk_counter_total_up_committed_add(ch->ctx);
    cf->pool_new = CIO_FALSE;

    return ret;
}

/*
 * Load a file using 'enforced' mode: do not load the file in memory
 * if we already passed memory or max_chunks_up restrictions.
 */
int cio_file_up(struct cio_chunk *ch)
{
    return _cio_file_up(ch, CIO_TRUE);
}

/* Load a file in non-enforced mode. This means it will load the file
 * in memory skipping restrictions set by configuration.
 *
 * The use case of this call is when the caller needs to write data
 * to a file which is down due to restrictions. But then the caller
 * must put the chunk 'down' again if that was it original status.
 */
int cio_file_up_force(struct cio_chunk *ch)
{
    return _cio_file_up(ch, CIO_FALSE);
}

int cio_file_update_size(struct cio_file *cf)
{
    int result;

    result = cio_file_native_get_size(cf, &cf->fs_size);

    if (result != CIO_OK) {
        cf->fs_size = 0;
    }

    return result;
}

/* Release memory and file descriptor resources but keep context */
int cio_file_down(struct cio_chunk *ch)
{
    int              ret;
    struct cio_file *cf;

    cf = (struct cio_file *) ch->backend;

    if (cf->map == NULL) {
        cio_log_error(ch->ctx, "[cio file] file is not mapped: %s/%s",
                      ch->st->name, ch->name);
        return -1;
    }

    /* unmap memory */
    ret = munmap_file(ch->ctx, ch);

    if (ret != 0) {
        return -1;
    }

    /* Allocated map size is zero */
    cf->alloc_size = 0;

    /* Update the file size */
    ret = cio_file_update_size(cf);

    if (ret != CIO_OK) {
        cio_errno();
    }

    /* Close file descriptor */
    ret = cio_file_native_close(cf);

    if (ret != CIO_OK) {
        cio_errno();
        return -1;
    }

    return 0;
}

int cio_file_detach(struct cio_chunk *ch)
{
    struct cio_file *cf;

    if (!ch) {
        return CIO_ERROR;
    }
    cf = (struct cio_file *) ch->backend;
    if (!cf) {
        return CIO_ERROR;
    }

    /* unmap/close; the chunk object and path stay for the delete operation */
    munmap_file(ch->ctx, ch);
    cio_file_native_close(cf);

    return CIO_OK;
}

void cio_file_close(struct cio_chunk *ch, int delete)
{
    int              ret;
    struct cio_file *cf;

    cf = (struct cio_file *) ch->backend;

    if (cf == NULL) {
        return;
    }

    /* Safe unmap of the file content */
    munmap_file(ch->ctx, ch);

    /* Close file descriptor */
    cio_file_native_close(cf);

    /* Should we delete the content from the file system ? */
    if (delete == CIO_TRUE && cf->file_deleted == CIO_FALSE) {
        if (cio_stream_pool_slot_valid(ch->st, cf->pool_slot) == CIO_TRUE) {
            if (cf->pool_new == CIO_TRUE &&
                cio_file_pool_slot_reusable(cf) != 1) {
                cio_file_note_quarantine(cf, ch->st);
                cio_log_error(ch->ctx, "[cio file] deferred slot %s is not "
                              "empty, slot quarantined", cf->path);
                free(cf->path);
                free(cf);

                return;
            }

            /* pooled files are recycled: truncate and free the slot only if
             * the truncate succeeded, otherwise the slot stays busy so stale
             * content is never handed to a new chunk */
            ret = cio_file_native_truncate_by_path(cf->path);
            if (ret == CIO_OK) {
                cio_stream_pool_release(ch->st, cf->pool_slot);
            }
            else {
                cio_file_note_quarantine(cf, ch->st);
                cio_log_error(ch->ctx,
                              "[cio file] cannot recycle pooled chunk %s:%s; "
                              "slot kept busy",
                              ch->st->name, ch->name);
            }
        }
        else {
            /* not a slot of the current pool (disabled or shrunk): unlink */
            ret = cio_file_native_delete(cf);

            if (ret != CIO_OK) {
                cio_log_error(ch->ctx,
                              "[cio file] error deleting file at close %s:%s",
                              ch->st->name, ch->name);
            }
        }
    }

    free(cf->path);
    free(cf);
}


int cio_file_write(struct cio_chunk *ch, const void *buf, size_t count)
{
    int ret;
    int meta_len;
    size_t av_size;
    size_t old_size;
    size_t new_size;
    size_t required_size;
    struct cio_file *cf;

    if (!ch) {
        return -1;
    }

    cf = (struct cio_file *) ch->backend;

    if (cf == NULL || cf->file_deleted == CIO_TRUE) {
        return -1;
    }

    if (cio_chunk_is_up(ch) == CIO_FALSE) {
        cio_log_error(ch->ctx, "[cio file] file is not mmap()ed: %s:%s",
                      ch->st->name, ch->name);
        return -1;
    }

    if (count == 0) {
        if (cf->crc_reset) {
            if (ch->ctx->options.flags & CIO_CHECKSUM) {
                cf->crc_cur = cio_crc32_init();
                cio_file_calculate_checksum(cf, &cf->crc_cur);
            }

            cf->crc_reset = CIO_FALSE;
            cf->synced = CIO_FALSE;
            cf->taint_flag = CIO_TRUE;

            if (!(ch->ctx->options.flags & CIO_CHECKSUM)) {
                cio_file_st_set_content_len(cf->map, cf->data_size);
            }
        }

        return 0;
    }

    if (buf == NULL || !(cf->flags & CIO_OPEN_RW) ||
        cf->data_size > UINT32_MAX ||
        count > UINT32_MAX - cf->data_size) {
        return CIO_ERROR;
    }

    /* get available size */
    av_size = get_available_size(cf, &meta_len);

    /* validate there is enough space, otherwise resize */
    if (av_size < count) {
        if (cio_chunk_get_projected_size(ch, count, &new_size) != CIO_OK) {
            return CIO_ERROR;
        }

        old_size = cf->alloc_size;
        ret = cio_file_resize(cf, new_size);

        /* Optional headroom must not prevent an otherwise affordable append. */
        if (ret != CIO_OK &&
            (ch->ctx->options.flags & CIO_FIXED_GROWTH) == 0 &&
            cio_file_is_up(ch, cf) == CIO_TRUE && cf->fs_size == old_size) {

            required_size = CIO_FILE_HEADER_MIN + meta_len;
            required_size += cf->data_size + count;

            if (cio_size_round(required_size, ch->ctx->page_size,
                               &required_size) == CIO_OK &&
                required_size < new_size) {
                ret = cio_file_resize(cf, required_size);
                new_size = required_size;
            }
        }

        if (ret != CIO_OK) {
            cio_log_error(ch->ctx,
                          "[cio_file] error setting new file size on write");
            return -1;
        }

        cio_log_debug(ch->ctx,
                      "[cio file] alloc_size from %lu to %lu",
                      old_size, new_size);
    }

    if (ch->ctx->options.flags & CIO_CHECKSUM) {
        update_checksum(cf, (unsigned char *) buf, count);
    }

    cf->st_content = cio_file_st_get_content(cf->map);
    memcpy(cf->st_content + cf->data_size, buf, count);

    cf->data_size += count;
    cf->synced = CIO_FALSE;

    cf->taint_flag = CIO_TRUE;

    if (!(ch->ctx->options.flags & CIO_CHECKSUM)) {
        cio_file_st_set_content_len(cf->map, cf->data_size);
    }

    return 0;
}

int cio_file_write_metadata(struct cio_chunk *ch, char *buf, size_t size)
{
    int ret;
    char *meta;
    char *cur_content_data;
    char *new_content_data;
    size_t new_size;
    size_t meta_av;
    struct cio_file *cf;

    cf = ch->backend;

    if (cf == NULL || cf->file_deleted == CIO_TRUE) {
        return -1;
    }

    if (cio_file_is_up(ch, cf) == CIO_FALSE) {
        return -1;
    }

    /* Get metadata pointer */
    meta = cio_file_st_get_meta(cf->map);

    /* Check if meta already have some space available to overwrite */
    meta_av = cio_file_st_get_meta_len(cf->map);

    /*
     * Equal lengths do not require moving content. Still update the checksum
     * and dirty state: callers can modify the buffer returned by cio_meta_read()
     * before writing it back, so equal bytes do not imply unchanged metadata.
     */
    if (meta_av == size) {
        if (size > 0 && meta != buf) {
            memcpy(meta, buf, size);
        }
        return adjust_layout(ch, cf, size);
    }

    /* If there is some space available, just overwrite */
    if (meta_av > size) {
        /* copy new metadata */
        memcpy(meta, buf, size);

        /* there are some remaining bytes, adjust.. */
        cur_content_data = cio_file_st_get_content(cf->map);
        new_content_data = meta + size;
        memmove(new_content_data, cur_content_data, cf->data_size);
        adjust_layout(ch, cf, size);

        return 0;
    }

    /*
     * The optimal case is if there is no content data, the non-optimal case
     * where we need to increase the memory map size, move the content area
     * bytes to a different position and write the metadata.
     *
     * Check if resize is needed before calculating content_av to avoid
     * unsigned underflow. We need: header + new_metadata + content_data <= alloc_size
     */
    if (cf->alloc_size < CIO_FILE_HEADER_MIN + size + cf->data_size) {
        new_size = CIO_FILE_HEADER_MIN + size + cf->data_size;

        ret = cio_file_resize(cf, new_size);

        if (ret != CIO_OK) {
            cio_log_error(ch->ctx,
                          "[cio meta] error resizing mapped file");

            return -1;
        }
    }

    /* get meta reference again in case the map address has changed */
    meta = cio_file_st_get_meta(cf->map);

    /* set new position for the content data */
    cur_content_data = cio_file_st_get_content(cf->map);
    new_content_data = meta + size;
    memmove(new_content_data, cur_content_data, cf->data_size);

    /* copy new metadata */
    memcpy(meta, buf, size);
    adjust_layout(ch, cf, size);

    return 0;
}

int cio_file_sync(struct cio_chunk *ch)
{
    int ret;
    int meta_len;
    size_t desired_size;
    size_t file_size;
    size_t av_size;
    uint32_t crc;
    struct cio_file *cf;

    if (ch == NULL) {
        return -1;
    }

    cf = (struct cio_file *) ch->backend;

    if (cf == NULL) {
        return -1;
    }

    if (cf->flags & CIO_OPEN_RD) {
        return 0;
    }

    /* If chunk is down (unmapped), there's nothing to sync */
    /* You can only write to a chunk when it's up, so if it's down, no pending changes exist */
    if (!cio_file_native_is_mapped(cf)) {
        return 0;
    }

    if (cf->synced == CIO_TRUE) {
        return 0;
    }

    ret = cio_file_native_get_size(cf, &file_size);

    if (ret != CIO_OK) {
        cio_file_report_os_error();

        return -1;
    }

    /* File trimming has been made opt-in because it causes
     * performance degradation and excessive fragmentation
     * in XFS.
     */
    if ((ch->ctx->options.flags & CIO_TRIM_FILES) != 0) {
        /* If there are extra space, truncate the file size */
        av_size = get_available_size(cf, &meta_len);

        if (av_size > 0) {
            desired_size = cf->alloc_size - av_size;
        }
        else if (cf->alloc_size > file_size) {
            desired_size = cf->alloc_size;
        }
        else {
            desired_size = file_size;
        }

        if (desired_size != file_size) {
            /* When file trimming is enabled we still round the file size up
             * to the memory page size because even though not explicitly
             * stated there seems to be a performance degradation issue that
             * correlates with sub-page mapping.
             */
            desired_size = ROUND_UP(desired_size, ch->ctx->page_size);
        }

        /* Rounding can leave the file at its existing size. */
        if (desired_size != file_size) {
            ret = cio_file_resize(cf, desired_size);

            if (ret != CIO_OK) {
                cio_log_error(ch->ctx,
                              "[cio file sync] error adjusting size at: "
                              " %s/%s", ch->st->name, ch->name);

                return ret;
            }
        }
    }

    /* Finalize CRC32 checksum */
    if (ch->ctx->options.flags & CIO_CHECKSUM) {
        crc = finalize_checksum_value(cf->crc_cur);
        write_shadow_header(cf, crc);
        cio_file_st_set_content_len(cf->map, (uint32_t) cf->data_size);
        write_checksum(cf, crc);
    }
    else {
        /* Persist the logical length after appends, truncation or rollback. */
        cio_file_st_set_content_len(cf->map, cf->data_size);
    }

    /* Commit changes to disk */
    ret = cio_file_native_sync(cf, ch->ctx->options.flags);

    if (ret != CIO_OK) {
        return -1;
    }

    cf->synced = CIO_TRUE;

    ret = cio_file_update_size(cf);

    if (ret != CIO_OK) {
        return -1;
    }

    cio_log_debug(ch->ctx, "[cio file] synced at: %s/%s",
                  ch->st->name, ch->name);

    return 0;
}

int cio_file_resize(struct cio_file *cf, size_t new_size)
{
    int    inner_result;
    size_t mapped_size;
    size_t previous_size;
    int    mapped_flag;
    int    result;

    mapped_flag = cio_file_native_is_mapped(cf);
    mapped_size = cf->alloc_size;
    previous_size = cf->fs_size;

    if (new_size > PTRDIFF_MAX) {
        return CIO_ERROR;
    }

    /* Emscripten unmap writes back the old mapping, so flush before resizing. */
#if defined(_WIN32) || defined(__EMSCRIPTEN__)
    if (mapped_flag) {
        result = cio_file_native_unmap(cf);

        if (result != CIO_OK) {
            return result;
        }
    }
#endif

    result = cio_file_native_resize(cf, new_size);

    if (result != CIO_OK) {
        cio_file_native_report_os_error();

#if defined(_WIN32) || defined(__EMSCRIPTEN__)
        if (mapped_flag) {
            inner_result = cio_file_native_map(cf, mapped_size);
        }
#endif

        return result;
    }

    if (mapped_flag) {
#if defined(_WIN32) || defined(__EMSCRIPTEN__)
        result = cio_file_native_map(cf, new_size);
#else
        result = cio_file_native_remap(cf, new_size);
#endif

        if (result != CIO_OK) {
            /* No content was appended yet; undo the speculative reservation. */
            inner_result = cio_file_native_resize(cf, previous_size);
#if defined(_WIN32) || defined(__EMSCRIPTEN__)
            if (inner_result == CIO_OK) {
                inner_result = cio_file_native_map(cf, mapped_size);
            }
#endif
            return result;
        }
    }

    (void) mapped_size;
    (void) inner_result;

    return CIO_OK;
}

char *cio_file_hash(struct cio_file *cf)
{
    return (cf->map + 2);
}

void cio_file_hash_print(struct cio_file *cf)
{
    printf("crc cur=%lu\n", (long unsigned int)cf->crc_cur);
    printf("%08lx\n", (long unsigned int ) cf->crc_cur);
}

/* Dump files from given stream */
void cio_file_scan_dump(struct cio_ctx *ctx, struct cio_stream *st)
{
    int ret;
    int meta_len;
    int set_down = CIO_FALSE;
    crc_t crc;
    uint32_t crc_fs;
    char tmp[PATH_MAX];
    struct mk_list *head;
    struct cio_chunk *ch;
    struct cio_file *cf;

    mk_list_foreach(head, &st->chunks) {
        ch = mk_list_entry(head, struct cio_chunk, _head);
        cf = ch->backend;

        if (cio_file_is_up(ch, cf) == CIO_FALSE) {
            ret = cio_file_up(ch);
            if (ret == -1) {
                continue;
            }
            set_down = CIO_TRUE;
        }

        snprintf(tmp, sizeof(tmp) -1, "%s/%s", st->name, ch->name);
        meta_len = cio_file_st_get_meta_len(cf->map);

        crc_fs = get_header_u32(cf->map, 2);

        printf("        %-60s", tmp);

        /*
         * the crc32 specified in the file is stored in 'val' now, if
         * checksum mode is enabled we have to verify it.
         */
        if (ctx->options.flags & CIO_CHECKSUM) {
            cio_file_calculate_checksum(cf, &crc);

            /*
             * finalize the checksum and compare it value using the
             * host byte order.
             */
            crc = cio_crc32_finalize(crc);
            if (crc != crc_fs) {
                printf("checksum error=%08x expected=%08x, ",
                       (uint32_t) crc_fs, (uint32_t) crc);
            }
        }
        printf("meta_len=%d, data_size=%zu, crc=%08x\n",
               meta_len, cf->data_size, (uint32_t) crc_fs);

        if (set_down == CIO_TRUE) {
            cio_file_down(ch);
        }
    }
}

/* Check if a file content is up in memory and a file descriptor is set */
int cio_file_is_up(struct cio_chunk *ch, struct cio_file *cf)
{
    (void) ch;

    if (cio_file_native_is_open(cf) &&
        cio_file_native_is_mapped(cf)) {
        return CIO_TRUE;
    }

    return CIO_FALSE;
}
