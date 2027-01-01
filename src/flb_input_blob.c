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


#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_input.h>
#include <fluent-bit/flb_input_chunk.h>
#include <fluent-bit/flb_input_blob.h>
#include <fluent-bit/flb_input_plugin.h>
#include <fluent-bit/flb_log_event_encoder.h>
#include <fluent-bit/flb_pack.h>

#include <sys/stat.h>

static int blob_uint64(msgpack_object_kv *field, const char *name, uint64_t *value)
{
    if (field->key.type != MSGPACK_OBJECT_STR || field->key.via.str.size != strlen(name) ||
        memcmp(field->key.via.str.ptr, name, strlen(name)) != 0 ||
        field->val.type != MSGPACK_OBJECT_POSITIVE_INTEGER) {
        return -1;
    }
    *value = field->val.via.u64;
    return 0;
}

static int blob_decode_identity(msgpack_object map, struct flb_blob_identity *identity)
{
    uint64_t follow;
    msgpack_object_kv *generation;

    if (map.via.map.size < 7 ||
        blob_uint64(&map.via.map.ptr[3], "dev", &identity->dev) != 0 ||
        blob_uint64(&map.via.map.ptr[4], "ino", &identity->ino) != 0 ||
        blob_uint64(&map.via.map.ptr[5], "follow_symlinks", &follow) != 0 || follow > 1) {
        return -1;
    }

    generation = &map.via.map.ptr[6];
    if (generation->key.type != MSGPACK_OBJECT_STR || generation->key.via.str.size != 10 ||
        memcmp(generation->key.via.str.ptr, "generation", 10) != 0 ||
        generation->val.type != MSGPACK_OBJECT_BIN || generation->val.via.bin.size == 0 ||
        generation->val.via.bin.size > sizeof(identity->file_id)) {
        return -1;
    }
    identity->file_id_size = generation->val.via.bin.size;
    memcpy(identity->file_id, generation->val.via.bin.ptr, identity->file_id_size);

    identity->follow_symlinks = (int) follow;
    identity->valid = FLB_TRUE;
    return 0;
}

int flb_input_blob_file_get_info(msgpack_object map, cfl_sds_t *source,
                                 cfl_sds_t *file_path, size_t *size,
                                 struct flb_blob_identity *identity)
{
    cfl_sds_t tmp_source;
    cfl_sds_t tmp_file_path;
    msgpack_object o;
    size_t tmp_size;

    memset(identity, 0, sizeof(*identity));
    if (map.type != MSGPACK_OBJECT_MAP) {
        return -1;
    }
    /* Three-field backlog records can only be queued for failure notification. */
    if (map.via.map.size != 3 && blob_decode_identity(map, identity) != 0) {
        return -1;
    }

    /* get file_path */
    o = map.via.map.ptr[0].key;
    if (o.type != MSGPACK_OBJECT_STR) {
        return -1;
    }
    if (o.via.str.size != 9 || strncmp(o.via.str.ptr, "file_path", 9) != 0) {
        return -1;
    }

    o = map.via.map.ptr[0].val;
    if (o.type != MSGPACK_OBJECT_STR) {
        return -1;
    }

    tmp_file_path = cfl_sds_create_len(o.via.str.ptr, o.via.str.size);
    if (tmp_file_path == NULL) {
        return -1;
    }

    /* get size */
    o = map.via.map.ptr[1].key;
    if (o.type != MSGPACK_OBJECT_STR) {
        cfl_sds_destroy(tmp_file_path);
        return -1;
    }
    if (o.via.str.size != 4 || strncmp(o.via.str.ptr, "size", 4) != 0) {
        cfl_sds_destroy(tmp_file_path);
        return -1;
    }

    o = map.via.map.ptr[1].val;
    if (o.type != MSGPACK_OBJECT_POSITIVE_INTEGER) {
        cfl_sds_destroy(tmp_file_path);
        return -1;
    }

    tmp_size = o.via.u64;

    /* get source plugin */
    o = map.via.map.ptr[2].key;
    if (o.type != MSGPACK_OBJECT_STR) {
        cfl_sds_destroy(tmp_file_path);
        return -1;
    }
    if (o.via.str.size != 6 || strncmp(o.via.str.ptr, "source", 6) != 0) {
        cfl_sds_destroy(tmp_file_path);
        return -1;
    }

    o = map.via.map.ptr[2].val;
    if (o.type != MSGPACK_OBJECT_STR) {
        cfl_sds_destroy(tmp_file_path);
        return -1;
    }

    tmp_source = cfl_sds_create_len(o.via.str.ptr, o.via.str.size);
    if (tmp_source == NULL) {
        cfl_sds_destroy(tmp_file_path);
        return -1;
    }

    *size = tmp_size;
    *file_path = tmp_file_path;
    *source = tmp_source;

    return 0;
}

int flb_input_blob_file_register(struct flb_input_instance *ins,
                                 struct flb_log_event_encoder *encoder,
                                 const char *tag, size_t tag_len,
                                 char *file_path, size_t size,
                                 const struct flb_blob_identity *identity)
{
    int ret;

    if (!identity->valid || identity->file_id_size == 0 ||
        identity->file_id_size > sizeof(identity->file_id)) {
        return -1;
    }

    /* Encode the blob file info in msgpack by using the log encoder wrapper */
    ret = flb_log_event_encoder_begin_record(encoder);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_error("[blob file registration] could not begin blob record");
        return -1;
    }

    /* add timestamp */
    ret = flb_log_event_encoder_set_current_timestamp(encoder);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_error("[blob file registration] could not set timestamp");
        flb_log_event_encoder_reset(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_append_body_cstring(encoder, "file_path");
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_error("[blob file registration] could not append path");
        flb_log_event_encoder_reset(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_append_body_cstring(encoder, file_path);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_error("[blob file registration] could not append path");
        flb_log_event_encoder_reset(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_append_body_cstring(encoder, "size");
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_error("[blob file registration] could not append path");
        flb_log_event_encoder_reset(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_append_body_uint64(encoder, size);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_error("[blob file registration] could not append size");
        flb_log_event_encoder_reset(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_append_body_cstring(encoder, "source");
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_error("[blob file registration] could not append path");
        flb_log_event_encoder_reset(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_append_body_cstring(encoder, (char *) flb_input_name(ins));
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_error("[blob file registration] could not append source plugin name");
        flb_log_event_encoder_reset(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_append_body_values(
            encoder,
            FLB_LOG_EVENT_CSTRING_VALUE("dev"),
            FLB_LOG_EVENT_UINT64_VALUE(identity->dev),
            FLB_LOG_EVENT_CSTRING_VALUE("ino"),
            FLB_LOG_EVENT_UINT64_VALUE(identity->ino),
            FLB_LOG_EVENT_CSTRING_VALUE("follow_symlinks"),
            FLB_LOG_EVENT_UINT64_VALUE((uint64_t) identity->follow_symlinks),
            FLB_LOG_EVENT_CSTRING_VALUE("generation"),
            FLB_LOG_EVENT_BINARY_VALUE(identity->file_id, identity->file_id_size));
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_error("[blob file registration] could not append file identity");
        flb_log_event_encoder_reset(encoder);
        return -1;
    }

    ret = flb_log_event_encoder_commit_record(encoder);
    if (ret != FLB_EVENT_ENCODER_SUCCESS) {
        flb_error("[blob file registration] could not commit record");
        flb_log_event_encoder_reset(encoder);
        return -1;
    }

    /* register entry as a chunk */
    ret = flb_input_chunk_append_raw(ins, FLB_INPUT_BLOBS, 0,
                                     tag, tag_len,
                                     encoder->output_buffer,
                                     encoder->output_length);
    if (ret != 0) {
        flb_error("[blob file registration] could not append blob record");
        flb_log_event_encoder_reset(encoder);
        return -1;
    }

    flb_log_event_encoder_reset(encoder);
    return ret;
}

void flb_input_blob_delivery_notification_destroy(void *instance)
{
    struct flb_blob_delivery_notification *local_instance;

    local_instance = (struct flb_blob_delivery_notification *) instance;

    if (local_instance->path != NULL) {
        cfl_sds_destroy(local_instance->path);
    }
}
