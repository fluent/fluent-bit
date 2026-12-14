/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  CTraces
 *  =======
 *  Copyright 2022 Eduardo Silva <eduardo@calyptia.com>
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

#include <ctraces/ctr_mpack_utils.h>
#include <cfl/cfl_sds.h>
#include <mpack/mpack.h>
#include <limits.h>

/*
 * A string or binary payload can't be longer than the input that is left in
 * the reader, so the announced length is checked before a buffer of that size
 * is created. A reader with a fill function can still receive more data, the
 * check only applies to readers that hold the complete input.
 *
 * The check runs after the tag is read, while the string or binary value is
 * still open, so the buffered bytes are counted here: mpack_reader_remaining()
 * is only valid between complete values and flags an error in builds that
 * track open values.
 */
static int check_payload_length(mpack_reader_t *reader, size_t length)
{
    if (reader->fill == NULL && length > (size_t) (reader->end - reader->data)) {
        mpack_reader_flag_error(reader, mpack_error_invalid);

        return CTR_MPACK_ENGINE_ERROR;
    }

    return CTR_MPACK_SUCCESS;
}

int ctr_mpack_consume_string_or_nil_tag(mpack_reader_t *reader, cfl_sds_t *output_buffer)
{
    int result;

    if (ctr_mpack_peek_type(reader) == mpack_type_str) {
        result = ctr_mpack_consume_string_tag(reader, output_buffer);
    }
    else if (ctr_mpack_peek_type(reader) == mpack_type_nil) {
        result = ctr_mpack_consume_nil_tag(reader);

        *output_buffer = NULL;
    }
    else {
        result = CTR_MPACK_UNEXPECTED_DATA_TYPE_ERROR;
    }

    return result;
}

int ctr_mpack_consume_binary_or_nil_tag(mpack_reader_t *reader, cfl_sds_t *output_buffer)
{
    int result;

    if (ctr_mpack_peek_type(reader) == mpack_type_bin) {
        result = ctr_mpack_consume_binary_tag(reader, output_buffer);
    }
    else if (ctr_mpack_peek_type(reader) == mpack_type_nil) {
        result = ctr_mpack_consume_nil_tag(reader);

        *output_buffer = NULL;
    }
    else {
        result = CTR_MPACK_UNEXPECTED_DATA_TYPE_ERROR;
    }

    return result;
}

int ctr_mpack_consume_nil_tag(mpack_reader_t *reader)
{
    mpack_tag_t tag;

    if (NULL == reader) {
        return CTR_MPACK_INVALID_ARGUMENT_ERROR;
    }

    tag = mpack_read_tag(reader);

    if (mpack_ok != mpack_reader_error(reader)) {
        return CTR_MPACK_ENGINE_ERROR;
    }

    if (mpack_type_nil != mpack_tag_type(&tag)) {
        return CTR_MPACK_UNEXPECTED_DATA_TYPE_ERROR;
    }

    return CTR_MPACK_SUCCESS;
}

int ctr_mpack_consume_double_tag(mpack_reader_t *reader, double *output_buffer)
{
    mpack_tag_t tag;

    if (NULL == output_buffer) {
        return CTR_MPACK_INVALID_ARGUMENT_ERROR;
    }

    if (NULL == reader) {
        return CTR_MPACK_INVALID_ARGUMENT_ERROR;
    }

    tag = mpack_read_tag(reader);

    if (mpack_ok != mpack_reader_error(reader)) {
        return CTR_MPACK_ENGINE_ERROR;
    }

    if (mpack_type_double != mpack_tag_type(&tag)) {
        return CTR_MPACK_UNEXPECTED_DATA_TYPE_ERROR;
    }

    *output_buffer = mpack_tag_double_value(&tag);

    return CTR_MPACK_SUCCESS;
}

int ctr_mpack_consume_uint_tag(mpack_reader_t *reader, uint64_t *output_buffer)
{
    mpack_tag_t tag;

    if (NULL == output_buffer) {
        return CTR_MPACK_INVALID_ARGUMENT_ERROR;
    }

    if (NULL == reader) {
        return CTR_MPACK_INVALID_ARGUMENT_ERROR;
    }

    tag = mpack_read_tag(reader);

    if (mpack_ok != mpack_reader_error(reader)) {
        return CTR_MPACK_ENGINE_ERROR;
    }

    if (mpack_type_int == mpack_tag_type(&tag)) {
        if (mpack_tag_int_value(&tag) < 0) {
            return CTR_MPACK_CORRUPT_INPUT_DATA_ERROR;
        }
        *output_buffer = (uint64_t) mpack_tag_int_value(&tag);
    }
    else if (mpack_type_uint == mpack_tag_type(&tag)) {
        *output_buffer = (uint64_t) mpack_tag_uint_value(&tag);
    }
    else {
        return CTR_MPACK_UNEXPECTED_DATA_TYPE_ERROR;
    }

    return CTR_MPACK_SUCCESS;
}

int ctr_mpack_consume_uint32_tag(mpack_reader_t *reader, uint32_t *output_buffer)
{
    int      result;
    uint64_t value;

    result = ctr_mpack_consume_uint_tag(reader, &value);

    if (result == CTR_MPACK_SUCCESS) {
        if (value > UINT32_MAX) {
            return CTR_MPACK_CORRUPT_INPUT_DATA_ERROR;
        }
        *output_buffer = (uint32_t) value;
    }

    return result;
}

int ctr_mpack_consume_uint64_tag(mpack_reader_t *reader, uint64_t *output_buffer)
{
    return ctr_mpack_consume_uint_tag(reader, output_buffer);
}

int ctr_mpack_consume_int_tag(mpack_reader_t *reader, int64_t *output_buffer)
{
    mpack_tag_t tag;

    if (NULL == output_buffer) {
        return CTR_MPACK_INVALID_ARGUMENT_ERROR;
    }

    if (NULL == reader) {
        return CTR_MPACK_INVALID_ARGUMENT_ERROR;
    }

    tag = mpack_read_tag(reader);

    if (mpack_ok != mpack_reader_error(reader)) {
        return CTR_MPACK_ENGINE_ERROR;
    }

    if (mpack_type_int == mpack_tag_type(&tag)) {
        *output_buffer = (int64_t) mpack_tag_int_value(&tag);
    }
    else if (mpack_type_uint == mpack_tag_type(&tag)) {
        if (mpack_tag_uint_value(&tag) > INT64_MAX) {
            return CTR_MPACK_CORRUPT_INPUT_DATA_ERROR;
        }
        *output_buffer = (int64_t) mpack_tag_uint_value(&tag);
    }
    else {
        return CTR_MPACK_UNEXPECTED_DATA_TYPE_ERROR;
    }

    return CTR_MPACK_SUCCESS;
}

int ctr_mpack_consume_int32_tag(mpack_reader_t *reader, int32_t *output_buffer)
{
    int     result;
    int64_t value;

    result = ctr_mpack_consume_int_tag(reader, &value);

    if (result == CTR_MPACK_SUCCESS) {
        if (value < INT32_MIN || value > INT32_MAX) {
            return CTR_MPACK_CORRUPT_INPUT_DATA_ERROR;
        }
        *output_buffer = (int32_t) value;
    }

    return result;
}

int ctr_mpack_consume_int64_tag(mpack_reader_t *reader, int64_t *output_buffer)
{
    return ctr_mpack_consume_int_tag(reader, output_buffer);
}

int ctr_mpack_consume_string_tag(mpack_reader_t *reader, cfl_sds_t *output_buffer)
{
    uint32_t    string_length;
    mpack_tag_t tag;

    if (NULL == output_buffer) {
        return CTR_MPACK_INVALID_ARGUMENT_ERROR;
    }

    if (NULL == reader) {
        return CTR_MPACK_INVALID_ARGUMENT_ERROR;
    }

    tag = mpack_read_tag(reader);

    if (mpack_ok != mpack_reader_error(reader)) {
        return CTR_MPACK_ENGINE_ERROR;
    }

    if (mpack_type_str != mpack_tag_type(&tag)) {
        return CTR_MPACK_UNEXPECTED_DATA_TYPE_ERROR;
    }

    string_length = mpack_tag_str_length(&tag);

    /* This validation only applies to cmetrics and its use cases, we know
     * for a fact that our label names and values are not supposed to be really
     * long so a huge value here probably means that the data stream got corrupted.
     */

    if (CTR_MPACK_MAX_STRING_LENGTH < string_length) {
        return CTR_MPACK_CORRUPT_INPUT_DATA_ERROR;
    }

    if (check_payload_length(reader, string_length) != CTR_MPACK_SUCCESS) {
        return CTR_MPACK_ENGINE_ERROR;
    }

    *output_buffer = cfl_sds_create_size(string_length + 1);

    if (NULL == *output_buffer) {
        return CTR_MPACK_ALLOCATION_ERROR;
    }

    cfl_sds_set_len(*output_buffer, string_length);

    mpack_read_cstr(reader, *output_buffer, string_length + 1, string_length);

    if (mpack_ok != mpack_reader_error(reader)) {
        cfl_sds_destroy(*output_buffer);

        *output_buffer = NULL;

        return CTR_MPACK_ENGINE_ERROR;
    }

    mpack_done_str(reader);

    if (mpack_ok != mpack_reader_error(reader)) {
        cfl_sds_destroy(*output_buffer);

        *output_buffer = NULL;

        return CTR_MPACK_ENGINE_ERROR;
    }

    return CTR_MPACK_SUCCESS;
}

int ctr_mpack_consume_binary_tag(mpack_reader_t *reader, cfl_sds_t *output_buffer)
{
    uint32_t    string_length;
    mpack_tag_t tag;

    if (NULL == output_buffer) {
        return CTR_MPACK_INVALID_ARGUMENT_ERROR;
    }

    if (NULL == reader) {
        return CTR_MPACK_INVALID_ARGUMENT_ERROR;
    }

    tag = mpack_read_tag(reader);

    if (mpack_ok != mpack_reader_error(reader)) {
        return CTR_MPACK_ENGINE_ERROR;
    }

    if (mpack_type_bin != mpack_tag_type(&tag)) {
        return CTR_MPACK_UNEXPECTED_DATA_TYPE_ERROR;
    }

    string_length = mpack_tag_bin_length(&tag);

    if (check_payload_length(reader, string_length) != CTR_MPACK_SUCCESS) {
        return CTR_MPACK_ENGINE_ERROR;
    }

    *output_buffer = cfl_sds_create_size(string_length);

    if (NULL == *output_buffer) {
        return CTR_MPACK_ALLOCATION_ERROR;
    }

    cfl_sds_set_len(*output_buffer, string_length);

    mpack_read_bytes(reader, *output_buffer, string_length);

    if (mpack_ok != mpack_reader_error(reader)) {
        cfl_sds_destroy(*output_buffer);

        *output_buffer = NULL;

        return CTR_MPACK_ENGINE_ERROR;
    }

    mpack_done_bin(reader);

    if (mpack_ok != mpack_reader_error(reader)) {
        cfl_sds_destroy(*output_buffer);

        *output_buffer = NULL;

        return CTR_MPACK_ENGINE_ERROR;
    }

    return CTR_MPACK_SUCCESS;
}

int ctr_mpack_unpack_map(mpack_reader_t *reader,
                         struct ctr_mpack_map_entry_callback_t *callback_list,
                         void *context)
{
    struct ctr_mpack_map_entry_callback_t *callback_entry;
    uint32_t                               entry_index;
    uint32_t                               entry_count;
    uint32_t                               callback_index;
    uint8_t                                handled_entries[CTR_MPACK_MAX_MAP_ENTRY_COUNT];
    cfl_sds_t                              key_name;
    int                                    result;
    mpack_tag_t                            tag;

    tag = mpack_read_tag(reader);

    if (mpack_ok != mpack_reader_error(reader)) {
        return CTR_MPACK_ENGINE_ERROR;
    }

    if (mpack_type_map != mpack_tag_type(&tag)) {
        return CTR_MPACK_UNEXPECTED_DATA_TYPE_ERROR;
    }

    entry_count = mpack_tag_map_count(&tag);

    /* This validation only applies to cmetrics and its use cases, we know
     * how our schema looks and how many entries the different fields have and none
     * of those exceed the number we set CTR_MPACK_MAX_MAP_ENTRY_COUNT to which is 10.
     * Making these sanity checks optional or configurable in runtime might be worth
     * the itme and complexity cost but that's something I don't know at the moment.
     */

    if (CTR_MPACK_MAX_MAP_ENTRY_COUNT < entry_count) {
        return CTR_MPACK_CORRUPT_INPUT_DATA_ERROR;
    }

    result = 0;
    memset(handled_entries, 0, sizeof(handled_entries));

    for (entry_index = 0 ; 0 == result && entry_index < entry_count ; entry_index++) {
        result = ctr_mpack_consume_string_tag(reader, &key_name);

        if (CTR_MPACK_SUCCESS == result) {
            callback_entry = callback_list;
            callback_index = 0;
            result = CTR_MPACK_UNEXPECTED_KEY_ERROR;

            while (CTR_MPACK_UNEXPECTED_KEY_ERROR == result &&
                   NULL != callback_entry->identifier) {

                if (0 == strcmp(callback_entry->identifier, key_name)) {
                    if (handled_entries[callback_index]) {
                        result = CTR_MPACK_CORRUPT_INPUT_DATA_ERROR;
                    }
                    else {
                        handled_entries[callback_index] = 1;
                        result = callback_entry->handler(reader, entry_index, context);
                    }
                }

                callback_entry++;
                callback_index++;
            }

            cfl_sds_destroy(key_name);
        }
    }

    if (CTR_MPACK_SUCCESS == result) {
        mpack_done_map(reader);

        if (mpack_ok != mpack_reader_error(reader))
        {
            return CTR_MPACK_PENDING_MAP_ENTRIES;
        }
    }

    return result;
}

int ctr_mpack_unpack_array(mpack_reader_t *reader,
                           ctr_mpack_unpacker_entry_callback_fn_t entry_processor_callback,
                           void *context)
{
    uint32_t              entry_index;
    uint32_t              entry_count;
    mpack_tag_t           tag;
    int                   result;

    tag = mpack_read_tag(reader);

    if (mpack_ok != mpack_reader_error(reader))
    {
        return CTR_MPACK_ENGINE_ERROR;
    }

    if (mpack_type_array != mpack_tag_type(&tag)) {
        return CTR_MPACK_UNEXPECTED_DATA_TYPE_ERROR;
    }

    entry_count = mpack_tag_array_count(&tag);

    /* This validation only applies to cmetrics and its use cases, we know
     * that in our schema we have the following arrays :
     *     label text dictionary (strings)
     *     dimension labels (indexes)
     *     metric values
     *         dimension values
     *
     * IMO none of these arrays should be huge so I think using 65535 as a limit
     * gives us more than enough wiggle space (in reality I don't expect any of these
     * arrays to hold more than 128 values but I could be wrong as that probably depends
     * on the flush interval)
     */

    if (CTR_MPACK_MAX_ARRAY_ENTRY_COUNT < entry_count) {
        return CTR_MPACK_CORRUPT_INPUT_DATA_ERROR;
    }

    result = CTR_MPACK_SUCCESS;

    for (entry_index = 0 ;
         CTR_MPACK_SUCCESS == result && entry_index < entry_count ;
         entry_index++) {
        result = entry_processor_callback(reader, entry_index, context);
    }

    if (CTR_MPACK_SUCCESS == result) {
        mpack_done_array(reader);

        if (mpack_ok != mpack_reader_error(reader))
        {
            return CTR_MPACK_PENDING_ARRAY_ENTRIES;
        }
    }

    return result;
}

int ctr_mpack_peek_array_length(mpack_reader_t *reader)
{
    mpack_tag_t tag;

    tag = mpack_peek_tag(reader);

    if (mpack_ok != mpack_reader_error(reader))
    {
        return 0;
    }

    if (mpack_type_array != mpack_tag_type(&tag)) {
        return 0;
    }

    return mpack_tag_array_count(&tag);
}

mpack_type_t ctr_mpack_peek_type(mpack_reader_t *reader)
{
    mpack_tag_t tag;

    tag = mpack_peek_tag(reader);

    if (mpack_reader_error(reader) != mpack_ok) {
        return mpack_type_missing;
    }

    return mpack_tag_type(&tag);
}
