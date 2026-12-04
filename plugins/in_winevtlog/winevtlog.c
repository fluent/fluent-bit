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

#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_sqldb.h>
#include <fluent-bit/flb_input.h>
#include <wchar.h>
#include "winevtlog.h"

#define EVENT_PROVIDER_NAME_LENGTH 256

static char* convert_wstr(wchar_t *wstr, UINT codePage);
static wchar_t* convert_str(char *str);

static const char *skip_spaces(const char *cursor)
{
    while (*cursor == ' ' || *cursor == '\t' || *cursor == '\r' || *cursor == '\n') {
        cursor++;
    }

    return cursor;
}

static char *trim_spaces(char *value)
{
    char *end;

    value = (char *) skip_spaces(value);
    end = value + strlen(value);

    while (end > value &&
           (*(end - 1) == ' ' || *(end - 1) == '\t' ||
            *(end - 1) == '\r' || *(end - 1) == '\n')) {
        end--;
    }
    *end = '\0';

    return value;
}

static int query_is_structured_xml(const char *query)
{
    const unsigned char *cursor;

    if (query == NULL) {
        return FLB_FALSE;
    }

    cursor = (const unsigned char *) query;

    if (strlen((const char *) cursor) >= 3 &&
        cursor[0] == 0xef && cursor[1] == 0xbb && cursor[2] == 0xbf) {
        cursor += 3;
    }

    cursor = (const unsigned char *) skip_spaces((const char *) cursor);

    return *cursor == '<';
}

static const char *xml_tag_end(const char *tag)
{
    char quote = '\0';

    while (*tag != '\0') {
        if (quote != '\0') {
            if (*tag == quote) {
                quote = '\0';
            }
        }
        else if (*tag == '\'' || *tag == '"') {
            quote = *tag;
        }
        else if (*tag == '>') {
            return tag + 1;
        }
        tag++;
    }

    return NULL;
}

static int xml_tag_is(const char *tag, const char *name, int closing)
{
    size_t name_length;

    if (*tag != '<') {
        return FLB_FALSE;
    }
    tag++;

    if (closing) {
        if (*tag != '/') {
            return FLB_FALSE;
        }
        tag++;
    }
    else if (*tag == '/') {
        return FLB_FALSE;
    }

    tag = skip_spaces(tag);
    name_length = strlen(name);

    if (strncasecmp(tag, name, name_length) != 0) {
        return FLB_FALSE;
    }

    tag += name_length;
    return *tag == '>' || *tag == '/' || *tag == ' ' || *tag == '\t' ||
           *tag == '\r' || *tag == '\n';
}

static int xml_attribute(const char *tag, const char *tag_end, const char *name,
                         const char **value, size_t *value_length)
{
    char quote;
    size_t attribute_length;
    size_t name_length;
    const char *cursor;
    const char *attribute;
    const char *value_end;

    name_length = strlen(name);
    cursor = tag + 1;

    if (*cursor == '/') {
        cursor++;
    }
    cursor = skip_spaces(cursor);
    while (cursor < tag_end &&
           *cursor != ' ' && *cursor != '\t' && *cursor != '\r' &&
           *cursor != '\n' && *cursor != '>' && *cursor != '/') {
        cursor++;
    }

    while (cursor < tag_end && *cursor != '>' && *cursor != '/') {
        cursor = skip_spaces(cursor);

        if (cursor >= tag_end || *cursor == '>' || *cursor == '/') {
            break;
        }

        attribute = cursor;
        while (cursor < tag_end &&
               *cursor != '=' && *cursor != ' ' && *cursor != '\t' &&
               *cursor != '\r' && *cursor != '\n' &&
               *cursor != '>' && *cursor != '/') {
            cursor++;
        }
        attribute_length = cursor - attribute;
        cursor = skip_spaces(cursor);

        if (cursor >= tag_end || *cursor != '=') {
            return FLB_FALSE;
        }
        cursor = skip_spaces(cursor + 1);
        if (cursor >= tag_end || (*cursor != '\'' && *cursor != '"')) {
            return FLB_FALSE;
        }

        quote = *cursor;
        cursor++;
        value_end = cursor;
        while (value_end < tag_end && *value_end != quote) {
            value_end++;
        }
        if (value_end >= tag_end) {
            return FLB_FALSE;
        }

        if (attribute_length == name_length &&
            strncasecmp(attribute, name, name_length) == 0) {
            *value = cursor;
            *value_length = value_end - *value;
            return FLB_TRUE;
        }
        cursor = value_end + 1;
    }

    return FLB_FALSE;
}

static const wchar_t *wxml_tag_end(const wchar_t *tag)
{
    wchar_t quote = L'\0';

    while (*tag != L'\0') {
        if (quote != L'\0') {
            if (*tag == quote) {
                quote = L'\0';
            }
        }
        else if (*tag == L'\'' || *tag == L'"') {
            quote = *tag;
        }
        else if (*tag == L'>') {
            return tag + 1;
        }
        tag++;
    }

    return NULL;
}

static int wxml_tag_is(const wchar_t *tag, const wchar_t *name, int closing)
{
    size_t name_length;

    if (*tag != L'<') {
        return FLB_FALSE;
    }
    tag++;

    if (closing) {
        if (*tag != L'/') {
            return FLB_FALSE;
        }
        tag++;
    }
    else if (*tag == L'/') {
        return FLB_FALSE;
    }

    while (*tag == L' ' || *tag == L'\t' || *tag == L'\r' || *tag == L'\n') {
        tag++;
    }

    name_length = wcslen(name);
    if (wcsncmp(tag, name, name_length) != 0) {
        return FLB_FALSE;
    }

    tag += name_length;
    return *tag == L'>' || *tag == L'/' || *tag == L' ' || *tag == L'\t' ||
           *tag == L'\r' || *tag == L'\n';
}

static int wxml_attribute(const wchar_t *tag, const wchar_t *tag_end,
                          const wchar_t *name, const wchar_t **value,
                          size_t *value_length)
{
    wchar_t quote;
    size_t attribute_length;
    size_t name_length;
    const wchar_t *cursor;
    const wchar_t *attribute;
    const wchar_t *value_end;

    name_length = wcslen(name);
    cursor = tag + 1;

    if (*cursor == L'/') {
        cursor++;
    }
    while (*cursor == L' ' || *cursor == L'\t' || *cursor == L'\r' || *cursor == L'\n') {
        cursor++;
    }
    while (cursor < tag_end && *cursor != L' ' && *cursor != L'\t' &&
           *cursor != L'\r' && *cursor != L'\n' && *cursor != L'>' &&
           *cursor != L'/') {
        cursor++;
    }

    while (cursor < tag_end && *cursor != L'>' && *cursor != L'/') {
        while (*cursor == L' ' || *cursor == L'\t' ||
               *cursor == L'\r' || *cursor == L'\n') {
            cursor++;
        }

        if (cursor >= tag_end || *cursor == L'>' || *cursor == L'/') {
            break;
        }

        attribute = cursor;
        while (cursor < tag_end && *cursor != L'=' && *cursor != L' ' &&
               *cursor != L'\t' && *cursor != L'\r' && *cursor != L'\n' &&
               *cursor != L'>' && *cursor != L'/') {
            cursor++;
        }
        attribute_length = cursor - attribute;

        while (*cursor == L' ' || *cursor == L'\t' ||
               *cursor == L'\r' || *cursor == L'\n') {
            cursor++;
        }
        if (cursor >= tag_end || *cursor != L'=') {
            return FLB_FALSE;
        }

        cursor++;
        while (*cursor == L' ' || *cursor == L'\t' ||
               *cursor == L'\r' || *cursor == L'\n') {
            cursor++;
        }
        if (cursor >= tag_end || (*cursor != L'\'' && *cursor != L'"')) {
            return FLB_FALSE;
        }

        quote = *cursor++;
        value_end = cursor;
        while (value_end < tag_end && *value_end != quote) {
            value_end++;
        }
        if (value_end >= tag_end) {
            return FLB_FALSE;
        }

        if (attribute_length == name_length &&
            wcsncmp(attribute, name, name_length) == 0) {
            *value = cursor;
            *value_length = value_end - cursor;
            return FLB_TRUE;
        }
        cursor = value_end + 1;
    }

    return FLB_FALSE;
}

static PWSTR wxml_decode_attribute(const wchar_t *value, size_t value_length)
{
    size_t input_index;
    size_t output_index = 0;
    PWSTR output;

    output = flb_malloc(sizeof(wchar_t) * (value_length + 1));
    if (output == NULL) {
        flb_errno();
        return NULL;
    }

    for (input_index = 0; input_index < value_length; input_index++) {
        if (value[input_index] != L'&') {
            output[output_index++] = value[input_index];
            continue;
        }

        if (input_index + 5 <= value_length &&
            wcsncmp(&value[input_index], L"&amp;", 5) == 0) {
            output[output_index++] = L'&';
            input_index += 4;
        }
        else if (input_index + 4 <= value_length &&
                 wcsncmp(&value[input_index], L"&lt;", 4) == 0) {
            output[output_index++] = L'<';
            input_index += 3;
        }
        else if (input_index + 4 <= value_length &&
                 wcsncmp(&value[input_index], L"&gt;", 4) == 0) {
            output[output_index++] = L'>';
            input_index += 3;
        }
        else if (input_index + 6 <= value_length &&
                 wcsncmp(&value[input_index], L"&quot;", 6) == 0) {
            output[output_index++] = L'"';
            input_index += 5;
        }
        else if (input_index + 6 <= value_length &&
                 wcsncmp(&value[input_index], L"&apos;", 6) == 0) {
            output[output_index++] = L'\'';
            input_index += 5;
        }
        else {
            flb_free(output);
            return NULL;
        }
    }

    output[output_index] = L'\0';
    return output;
}

static void winevtlog_event_template_destroy(struct winevtlog_event_template *event_template)
{
    UINT index;

    if (event_template == NULL) {
        return;
    }

    for (index = 0; index < event_template->data_count; index++) {
        flb_free(event_template->data_names[index]);
    }
    flb_free(event_template->data_names);
    flb_free(event_template->cache_key);
    flb_free(event_template->provider_name);
    flb_free(event_template);
}

void winevtlog_event_template_cache_destroy(struct winevtlog_config *ctx)
{
    struct winevtlog_event_template *event_template;
    struct mk_list *head;
    struct mk_list *tmp;

    if (ctx == NULL) {
        return;
    }

    if (ctx->event_template_cache != NULL) {
        flb_hash_table_destroy(ctx->event_template_cache);
        ctx->event_template_cache = NULL;
    }

    mk_list_foreach_safe(head, tmp, &ctx->event_templates) {
        event_template = mk_list_entry(head,
                                       struct winevtlog_event_template,
                                       _head);
        mk_list_del(&event_template->_head);
        winevtlog_event_template_destroy(event_template);
    }
}

static char *event_template_cache_key(PCWSTR provider_name, DWORD event_id,
                                      DWORD version, size_t *key_length)
{
    int provider_length;
    int suffix_length;
    size_t provider_utf8_length;
    char suffix[32];
    char *key;

    provider_length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                          provider_name, -1, NULL, 0, NULL,
                                          NULL);
    if (provider_length == 0) {
        return NULL;
    }

    suffix_length = _snprintf_s(suffix, sizeof(suffix), _TRUNCATE,
                                "|%lu|%lu", event_id, version);
    if (suffix_length <= 0) {
        return NULL;
    }

    provider_utf8_length = (size_t) provider_length - 1;
    key = flb_malloc(provider_utf8_length + (size_t) suffix_length + 1);
    if (key == NULL) {
        flb_errno();
        return NULL;
    }

    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, provider_name, -1,
                            key, provider_length, NULL, NULL) == 0) {
        flb_free(key);
        return NULL;
    }

    memcpy(&key[provider_utf8_length], suffix, (size_t) suffix_length + 1);
    *key_length = provider_utf8_length + (size_t) suffix_length;
    return key;
}

static struct winevtlog_event_template *event_template_cache_find(
        struct winevtlog_config *ctx, PCWSTR provider_name,
        DWORD event_id, DWORD version)
{
    char *cache_key;
    size_t cache_key_length;
    size_t cache_value_size;
    void *cache_value;
    struct winevtlog_event_template *event_template;

    if (ctx->event_template_cache == NULL) {
        return NULL;
    }

    cache_key = event_template_cache_key(provider_name, event_id, version,
                                         &cache_key_length);
    if (cache_key == NULL) {
        return NULL;
    }

    if (flb_hash_table_get(ctx->event_template_cache, cache_key,
                           (int) cache_key_length, &cache_value,
                           &cache_value_size) < 0) {
        flb_free(cache_key);
        return NULL;
    }

    flb_free(cache_key);
    event_template = cache_value;
    mk_list_del(&event_template->_head);
    mk_list_add(&event_template->_head, &ctx->event_templates);
    return event_template;
}

static int event_template_cache_evict(struct winevtlog_config *ctx)
{
    struct winevtlog_event_template *event_template;

    while (mk_list_size(&ctx->event_templates) >=
           ctx->event_template_cache_size) {
        event_template = mk_list_entry_first(&ctx->event_templates,
                                              struct winevtlog_event_template,
                                              _head);
        if (flb_hash_table_del_ptr(ctx->event_template_cache,
                                   event_template->cache_key,
                                   (int) event_template->cache_key_length,
                                   event_template) != 0) {
            return -1;
        }
        mk_list_del(&event_template->_head);
        winevtlog_event_template_destroy(event_template);
    }

    return 0;
}

static struct winevtlog_event_template *event_template_cache_create(
        struct winevtlog_config *ctx, PCWSTR provider_name,
        DWORD event_id, DWORD version)
{
    size_t provider_name_length;
    struct winevtlog_event_template *event_template;

    event_template = flb_calloc(1, sizeof(struct winevtlog_event_template));
    if (event_template == NULL) {
        flb_errno();
        return NULL;
    }

    provider_name_length = wcslen(provider_name);
    event_template->provider_name = flb_malloc(sizeof(wchar_t) *
                                                (provider_name_length + 1));
    if (event_template->provider_name == NULL) {
        flb_errno();
        winevtlog_event_template_destroy(event_template);
        return NULL;
    }

    memcpy(event_template->provider_name, provider_name,
           sizeof(wchar_t) * (provider_name_length + 1));
    event_template->event_id = event_id;
    event_template->version = version;

    event_template->cache_key = event_template_cache_key(provider_name,
                                                          event_id, version,
                                                          &event_template->cache_key_length);
    if (event_template->cache_key == NULL ||
        event_template_cache_evict(ctx) != 0 ||
        flb_hash_table_add(ctx->event_template_cache,
                           event_template->cache_key,
                           (int) event_template->cache_key_length,
                           event_template, 0) < 0) {
        winevtlog_event_template_destroy(event_template);
        return NULL;
    }

    mk_list_add(&event_template->_head, &ctx->event_templates);

    return event_template;
}

static int event_template_append_name(struct winevtlog_event_template *event_template,
                                      PWSTR name)
{
    PWSTR *new_names;
    UINT index;

    if (name == NULL || name[0] == L'\0') {
        return -1;
    }

    for (index = 0; index < event_template->data_count; index++) {
        if (wcscmp(event_template->data_names[index], name) == 0) {
            return -1;
        }
    }

    new_names = flb_realloc(event_template->data_names,
                            sizeof(PWSTR) * (event_template->data_count + 1));
    if (new_names == NULL) {
        flb_errno();
        return -1;
    }

    event_template->data_names = new_names;
    event_template->data_names[event_template->data_count++] = name;
    return 0;
}

static int event_template_parse_data_names(
        struct winevtlog_event_template *event_template,
        PCWSTR template_xml)
{
    const wchar_t *cursor;
    const wchar_t *tag_end;
    const wchar_t *name;
    size_t name_length;
    PWSTR decoded_name;

    if (template_xml == NULL) {
        return -1;
    }

    cursor = template_xml;
    while ((cursor = wcschr(cursor, L'<')) != NULL) {
        tag_end = wxml_tag_end(cursor);
        if (tag_end == NULL) {
            return -1;
        }

        if (wxml_tag_is(cursor, L"data", FLB_FALSE)) {
            if (!wxml_attribute(cursor, tag_end, L"name", &name, &name_length)) {
                return -1;
            }

            decoded_name = wxml_decode_attribute(name, name_length);
            if (decoded_name == NULL ||
                event_template_append_name(event_template, decoded_name) != 0) {
                flb_free(decoded_name);
                return -1;
            }
        }
        cursor = tag_end;
    }

    return 0;
}

static int event_metadata_get_uint32(EVT_HANDLE event_metadata,
                                     EVT_EVENT_METADATA_PROPERTY_ID property_id,
                                     DWORD *value)
{
    DWORD buffer_size = 0;
    DWORD buffer_used = 0;
    PEVT_VARIANT property = NULL;
    DWORD status;
    int result = -1;

    if (EvtGetEventMetadataProperty(event_metadata, property_id, 0, 0, NULL,
                                    &buffer_size)) {
        return -1;
    }

    status = GetLastError();
    if (status != ERROR_INSUFFICIENT_BUFFER) {
        return -1;
    }

    property = flb_malloc(buffer_size);
    if (property == NULL) {
        flb_errno();
        return -1;
    }

    if (!EvtGetEventMetadataProperty(event_metadata, property_id, 0,
                                     buffer_size, property, &buffer_used) ||
        (property->Type & EVT_VARIANT_TYPE_MASK) != EvtVarTypeUInt32) {
        goto cleanup;
    }

    *value = property->UInt32Val;
    result = 0;

cleanup:
    flb_free(property);
    return result;
}

static PWSTR event_metadata_get_template(EVT_HANDLE event_metadata)
{
    DWORD buffer_size = 0;
    DWORD buffer_used = 0;
    PEVT_VARIANT property = NULL;
    PWSTR template_xml = NULL;
    size_t template_length;
    DWORD status;

    if (EvtGetEventMetadataProperty(event_metadata,
                                    EventMetadataEventTemplate,
                                    0, 0, NULL, &buffer_size)) {
        return NULL;
    }

    status = GetLastError();
    if (status != ERROR_INSUFFICIENT_BUFFER) {
        return NULL;
    }

    property = flb_malloc(buffer_size);
    if (property == NULL) {
        flb_errno();
        return NULL;
    }

    if (!EvtGetEventMetadataProperty(event_metadata,
                                     EventMetadataEventTemplate,
                                     0, buffer_size, property, &buffer_used) ||
        (property->Type & EVT_VARIANT_TYPE_MASK) != EvtVarTypeString ||
        property->StringVal == NULL) {
        goto cleanup;
    }

    template_length = wcslen(property->StringVal);
    template_xml = flb_malloc(sizeof(wchar_t) * (template_length + 1));
    if (template_xml == NULL) {
        flb_errno();
        goto cleanup;
    }

    memcpy(template_xml, property->StringVal,
           sizeof(wchar_t) * (template_length + 1));

cleanup:
    flb_free(property);
    return template_xml;
}

static void event_template_load(struct winevtlog_event_template *event_template,
                                EVT_HANDLE remote,
                                struct winevtlog_config *ctx)
{
    DWORD event_id;
    DWORD version;
    DWORD status;
    EVT_HANDLE event_metadata = NULL;
    EVT_HANDLE event_metadata_enum = NULL;
    EVT_HANDLE publisher_metadata = NULL;
    PWSTR template_xml = NULL;

    publisher_metadata = EvtOpenPublisherMetadata(
            remote, event_template->provider_name, NULL,
            MAKELCID(LANG_NEUTRAL, SORT_DEFAULT), 0);
    if (publisher_metadata == NULL) {
        flb_plg_debug(ctx->ins,
                      "could not open publisher metadata for event data map: %lu",
                      GetLastError());
        goto cleanup;
    }

    event_metadata_enum = EvtOpenEventMetadataEnum(publisher_metadata, 0);
    if (event_metadata_enum == NULL) {
        flb_plg_debug(ctx->ins,
                      "could not enumerate publisher event metadata: %lu",
                      GetLastError());
        goto cleanup;
    }

    while (FLB_TRUE) {
        event_metadata = EvtNextEventMetadata(event_metadata_enum, 0);
        if (event_metadata == NULL) {
            status = GetLastError();
            if (status != ERROR_NO_MORE_ITEMS) {
                flb_plg_debug(ctx->ins,
                              "could not read publisher event metadata: %lu",
                              status);
            }
            break;
        }

        if (event_metadata_get_uint32(event_metadata, EventMetadataEventID,
                                      &event_id) == 0 &&
            event_metadata_get_uint32(event_metadata, EventMetadataEventVersion,
                                      &version) == 0 &&
            event_id == event_template->event_id &&
            version == event_template->version) {
            template_xml = event_metadata_get_template(event_metadata);
            if (template_xml == NULL) {
                flb_plg_debug(ctx->ins,
                              "could not read event metadata template for event %lu",
                              event_template->event_id);
                break;
            }

            if (event_template_parse_data_names(event_template,
                                                template_xml) == 0 &&
                event_template->data_count > 0) {
                event_template->valid = FLB_TRUE;
                flb_plg_debug(ctx->ins,
                              "loaded EventData template for %ls, event %lu version %lu: %u fields",
                              event_template->provider_name,
                              event_template->event_id,
                              event_template->version,
                              event_template->data_count);
            }
            else {
                flb_plg_debug(ctx->ins,
                              "EventData template has no usable names for %ls, event %lu version %lu",
                              event_template->provider_name,
                              event_template->event_id,
                              event_template->version);
            }
            break;
        }

        EvtClose(event_metadata);
        event_metadata = NULL;
    }

cleanup:
    if (template_xml != NULL) {
        flb_free(template_xml);
    }
    if (event_metadata != NULL) {
        EvtClose(event_metadata);
    }
    if (event_metadata_enum != NULL) {
        EvtClose(event_metadata_enum);
    }
    if (publisher_metadata != NULL) {
        EvtClose(publisher_metadata);
    }
}

struct winevtlog_event_template *winevtlog_event_template_get(
        PEVT_VARIANT system, EVT_HANDLE remote,
        struct winevtlog_config *ctx)
{
    DWORD event_id;
    DWORD version;
    PCWSTR provider_name;
    struct winevtlog_event_template *event_template;

    if (ctx == NULL || system == NULL ||
        (system[EvtSystemProviderName].Type & EVT_VARIANT_TYPE_MASK) !=
                EvtVarTypeString ||
        system[EvtSystemProviderName].StringVal == NULL ||
        (system[EvtSystemEventID].Type & EVT_VARIANT_TYPE_MASK) !=
                EvtVarTypeUInt16) {
        return NULL;
    }

    provider_name = system[EvtSystemProviderName].StringVal;
    event_id = system[EvtSystemEventID].UInt16Val;
    version = 0;

    if ((system[EvtSystemVersion].Type & EVT_VARIANT_TYPE_MASK) ==
            EvtVarTypeByte) {
        version = system[EvtSystemVersion].ByteVal;
    }

    event_template = event_template_cache_find(ctx, provider_name,
                                               event_id, version);
    if (event_template != NULL) {
        return event_template;
    }

    event_template = event_template_cache_create(ctx, provider_name,
                                                 event_id, version);
    if (event_template == NULL) {
        return NULL;
    }

    event_template_load(event_template, remote, ctx);
    return event_template;
}

static int path_matches_channel(const char *path, size_t path_length,
                                const char *channel)
{
    size_t channel_length;

    if (path == NULL) {
        return FLB_FALSE;
    }

    channel_length = strlen(channel);
    if (channel_length != path_length) {
        return FLB_FALSE;
    }

    return strncasecmp(path, channel, path_length) == 0;
}

static const char *xml_element_end(const char *element, const char *limit,
                                   const char *name)
{
    const char *cursor;
    const char *tag_end;

    tag_end = xml_tag_end(element);
    if (tag_end == NULL || tag_end > limit) {
        return NULL;
    }

    if (tag_end >= element + 2 && *(tag_end - 2) == '/') {
        return tag_end;
    }

    cursor = tag_end;
    while (cursor < limit) {
        cursor = strchr(cursor, '<');
        if (cursor == NULL || cursor >= limit) {
            return NULL;
        }
        if (xml_tag_is(cursor, name, FLB_TRUE)) {
            tag_end = xml_tag_end(cursor);
            if (tag_end == NULL || tag_end > limit) {
                return NULL;
            }
            return tag_end;
        }
        cursor++;
    }

    return NULL;
}

static int query_for_channel(const char *query, const char *channel,
                             flb_sds_t *channel_query)
{
    int matches = 0;
    int query_selects;
    flb_sds_t output;
    flb_sds_t query_body;
    const char *cursor;
    const char *query_start;
    const char *query_open_end;
    const char *query_close;
    const char *query_end;
    const char *element_start;
    const char *element_open_end;
    const char *element_end;
    const char *query_path;
    const char *element_path;
    const char *effective_path;
    const char *element_name;
    size_t query_path_length;
    size_t element_path_length;
    size_t effective_path_length;

    *channel_query = NULL;

    if (!query_is_structured_xml(query)) {
        if (query != NULL) {
            *channel_query = flb_sds_create(query);
            if (*channel_query == NULL) {
                return -1;
            }
        }
        return 0;
    }

    output = flb_sds_create("<QueryList>");
    if (output == NULL) {
        return -1;
    }

    cursor = query;
    while ((query_start = strchr(cursor, '<')) != NULL) {
        if (!xml_tag_is(query_start, "Query", FLB_FALSE)) {
            cursor = query_start + 1;
            continue;
        }

        query_open_end = xml_tag_end(query_start);
        if (query_open_end == NULL) {
            flb_sds_destroy(output);
            return -1;
        }

        query_close = query_open_end;
        while ((query_close = strchr(query_close, '<')) != NULL) {
            if (xml_tag_is(query_close, "Query", FLB_TRUE)) {
                break;
            }
            query_close++;
        }
        if (query_close == NULL) {
            flb_sds_destroy(output);
            return -1;
        }

        query_end = xml_tag_end(query_close);
        if (query_end == NULL) {
            flb_sds_destroy(output);
            return -1;
        }

        query_path = NULL;
        query_path_length = 0;
        xml_attribute(query_start, query_open_end, "Path",
                      &query_path, &query_path_length);

        query_body = flb_sds_create_size(query_end - query_start);
        if (query_body == NULL) {
            flb_sds_destroy(output);
            return -1;
        }

        query_selects = 0;
        element_start = query_open_end;
        while ((element_start = strchr(element_start, '<')) != NULL &&
               element_start < query_close) {
            if (xml_tag_is(element_start, "Select", FLB_FALSE)) {
                element_name = "Select";
            }
            else if (xml_tag_is(element_start, "Suppress", FLB_FALSE)) {
                element_name = "Suppress";
            }
            else {
                element_start++;
                continue;
            }

            element_open_end = xml_tag_end(element_start);
            if (element_open_end == NULL || element_open_end > query_close) {
                flb_sds_destroy(query_body);
                flb_sds_destroy(output);
                return -1;
            }

            element_end = xml_element_end(element_start, query_close, element_name);
            if (element_end == NULL) {
                flb_sds_destroy(query_body);
                flb_sds_destroy(output);
                return -1;
            }

            element_path = NULL;
            element_path_length = 0;
            if (xml_attribute(element_start, element_open_end, "Path",
                              &element_path, &element_path_length)) {
                effective_path = element_path;
                effective_path_length = element_path_length;
            }
            else {
                effective_path = query_path;
                effective_path_length = query_path_length;
            }

            if (path_matches_channel(effective_path, effective_path_length, channel)) {
                if (flb_sds_cat_safe(&query_body, element_start,
                                     element_end - element_start) != 0) {
                    flb_sds_destroy(query_body);
                    flb_sds_destroy(output);
                    return -1;
                }
                if (strcasecmp(element_name, "Select") == 0) {
                    query_selects++;
                }
            }
            element_start = element_end;
        }

        if (query_selects > 0) {
            if (flb_sds_cat_safe(&output, query_start,
                                 query_open_end - query_start) != 0 ||
                flb_sds_cat_safe(&output, query_body,
                                 flb_sds_len(query_body)) != 0 ||
                flb_sds_cat_safe(&output, query_close,
                                 query_end - query_close) != 0) {
                flb_sds_destroy(query_body);
                flb_sds_destroy(output);
                return -1;
            }
            matches++;
        }

        flb_sds_destroy(query_body);
        cursor = query_end;
    }

    if (matches == 0) {
        flb_sds_destroy(output);
        return 1;
    }

    if (flb_sds_cat_safe(&output, "</QueryList>", 12) != 0) {
        flb_sds_destroy(output);
        return -1;
    }

    *channel_query = output;
    return 0;
}

static EVT_HANDLE
create_remote_handle(struct winevtlog_session *session, DWORD *error_code)
{
    EVT_HANDLE remote = NULL;
    EVT_RPC_LOGIN credentials;

    RtlZeroMemory(&credentials, sizeof(EVT_RPC_LOGIN));

    credentials.Server = session->server;
    credentials.Domain = session->domain;
    credentials.User = session->username;
    credentials.Password = session->password;
    credentials.Flags = session->flags;

    remote = EvtOpenSession(EvtRpcLogin, &credentials, 0, 0);
    if (!remote) {
        *error_code = GetLastError();
        return remote;
    }

    SecureZeroMemory(&credentials, sizeof(EVT_RPC_LOGIN));

    return remote;
}

static int is_stale_bookmark_error(DWORD err)
{
    return (err == ERROR_NOT_FOUND ||
            err == ERROR_EVT_QUERY_RESULT_STALE ||
            err == ERROR_EVT_QUERY_RESULT_INVALID_POSITION ||
            err == ERROR_EVT_INVALID_QUERY ||
            err == ERROR_INVALID_PARAMETER);
}

struct winevtlog_channel *winevtlog_subscribe(const char *channel, struct winevtlog_config *ctx,
                                              EVT_HANDLE stored_bookmark, const char *query,
                                              struct winevtlog_session *session)
{
    struct winevtlog_channel *ch;
    EVT_HANDLE bookmark = NULL;
    HANDLE signal_event = NULL;
    DWORD len;
    DWORD flags = 0L;
    PWSTR wide_channel = NULL;
    PWSTR wide_query = NULL;
    EVT_HANDLE remote_handle = NULL;
    DWORD err = ERROR_SUCCESS;
    int structured_query;
    int used_stored_bookmark = FLB_FALSE;

    ch = flb_calloc(1, sizeof(struct winevtlog_channel));
    if (ch == NULL) {
        flb_errno();
        return NULL;
    }

    ch->name = flb_strdup(channel);
    if (!ch->name) {
        flb_errno();
        flb_free(ch);
        return NULL;
    }
    ch->query = NULL;
    ch->remote = NULL;
    structured_query = query_is_structured_xml(query);

    signal_event = CreateEvent(NULL, TRUE, TRUE, NULL);

    if (!structured_query) {
        /* channel : To wide char */
        len = MultiByteToWideChar(CP_UTF8, 0, channel, -1, NULL, 0);
        wide_channel = flb_malloc(sizeof(WCHAR) * len);
        if (wide_channel == NULL) {
            if (signal_event) {
                CloseHandle(signal_event);
            }
            flb_free(ch->name);
            if (ch->query) {
                flb_free(ch->query);
            }
            flb_free(ch);
            return NULL;
        }
        if (0 == MultiByteToWideChar(CP_UTF8, 0, channel, -1, wide_channel, len)) {
            if (signal_event) {
                CloseHandle(signal_event);
            }
            flb_free(wide_channel);
            flb_free(ch->name);
            if (ch->query) {
                flb_free(ch->query);
            }
            flb_free(ch);
            return NULL;
        }
    }
    if (query != NULL) {
        /* query : To wide char */
        len = MultiByteToWideChar(CP_UTF8, 0, query, -1, NULL, 0);
        wide_query = flb_malloc(sizeof(WCHAR) * len);
       if (wide_query == NULL) {
            if (signal_event) {
                CloseHandle(signal_event);
            }
            flb_free(wide_channel);
            flb_free(ch->name);
            if (ch->query) {
                flb_free(ch->query);
            }
            flb_free(ch);
            return NULL;
        }
        if (0 == MultiByteToWideChar(CP_UTF8, 0, query, -1, wide_query, len)) {
            if (signal_event) {
                CloseHandle(signal_event);
            }
            flb_free(wide_query);
            flb_free(wide_channel);
            flb_free(ch->name);
            if (ch->query) {
                flb_free(ch->query);
            }
            flb_free(ch);
            return NULL;
        }
        ch->query = flb_strdup(query);
    }

    if (stored_bookmark) {
        flags |= EvtSubscribeStartAfterBookmark | EvtSubscribeStrict;
        used_stored_bookmark = FLB_TRUE;
    }
    else if (ctx && ctx->read_existing_events) {
        flags |= EvtSubscribeStartAtOldestRecord;
    }
    else {
        flags |= EvtSubscribeToFutureEvents;
    }

    if (session != NULL) {
        remote_handle = create_remote_handle(session, &err);
        if (err != ERROR_SUCCESS) {
            flb_plg_error(ctx->ins, "cannot create remote handle '%s' in %ls (%i)",
                          channel, session->server, err);
            if (signal_event) {
                CloseHandle(signal_event);
            }
            if (wide_channel) {
                flb_free(wide_channel);
            }
            if (wide_query) {
                flb_free(wide_query);
            }
            flb_free(ch->name);
            if (ch->query != NULL) {
                flb_free(ch->query);
            }
            flb_free(ch);
            return NULL;
        }

        flb_plg_debug(ctx->ins, "created a remote handle for '%s' in %ls",
                      channel, session->server);
        ch->session = session;
        ch->remote = remote_handle;
    }

    /* The wide_query parameter can handle NULL as `*` for retrieving all events.
     * ChannelPath must be NULL for structured XML queries because Windows ignores
     * it and the query itself defines all subscribed channels.
     * ref. https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtsubscribe
     */
    ch->subscription = EvtSubscribe(remote_handle, signal_event, wide_channel, wide_query,
                                    stored_bookmark, NULL, NULL, flags);
    err = GetLastError();
    if (!ch->subscription && stored_bookmark != NULL && is_stale_bookmark_error(err)) {
        flb_plg_warn(ctx->ins,
                     "bookmark stale or invalid on '%s' (err=%lu), "
                     "falling back without bookmark",
                     channel, (unsigned long) err);
        flags = (ctx && ctx->read_existing_events) ?
                EvtSubscribeStartAtOldestRecord :
                EvtSubscribeToFutureEvents;
        used_stored_bookmark = FLB_FALSE;
        ch->subscription = EvtSubscribe(remote_handle, signal_event,
                                        wide_channel, wide_query,
                                        NULL, NULL, NULL, flags);
        err = GetLastError();
    }
    if (!ch->subscription) {
        flb_plg_error(ctx->ins, "cannot subscribe '%s' (%lu)",
                      channel, (unsigned long) err);
        if (signal_event) {
            CloseHandle(signal_event);
        }
        if (ch->remote) {
            EvtClose(ch->remote);
        }
        if (wide_channel) {
            flb_free(wide_channel);
        }
        if (wide_query) {
            flb_free(wide_query);
        }
        flb_free(ch->name);
        if (ch->query != NULL) {
            flb_free(ch->query);
        }
        flb_free(ch);
        return NULL;
    }
    ch->signal_event = signal_event;
    ch->cancelled_by_us = FALSE;
    ch->reconnect_needed = FALSE;
    ch->last_error = 0;
    ch->retry_attempts = 0;
    ch->next_retry_deadline = 0;
    ch->last_pull_tick = 0;
    ch->prng_state = GetTickCount64() ^ (ULONGLONG)(uintptr_t)ch;

    if (used_stored_bookmark == FLB_TRUE) {
        ch->bookmark = stored_bookmark;
        ch->has_bookmark = FLB_TRUE;
    }
    else {
        bookmark = EvtCreateBookmark(NULL);
        if (bookmark) {
            if (stored_bookmark != NULL) {
                EvtClose(stored_bookmark);
            }
            ch->bookmark = bookmark;
            ch->has_bookmark = FLB_FALSE;
        }
        else {
            if (ch->subscription) {
                EvtClose(ch->subscription);
            }
            if (ch->remote) {
                EvtClose(ch->remote);
            }
            if (signal_event) {
                CloseHandle(signal_event);
            }
            flb_plg_error(ctx->ins, "cannot subscribe '%s' (%i)", channel, GetLastError());
            if (wide_channel) {
                flb_free(wide_channel);
            }
            if (wide_query) {
                flb_free(wide_query);
            }
            flb_free(ch->name);
            if (ch->query != NULL) {
                flb_free(ch->query);
            }
            flb_free(ch);
            return NULL;
        }
    }

    flb_free(wide_channel);
    if (wide_query != NULL) {
        flb_free(wide_query);
    }

    return ch;
}

BOOL cancel_subscription(struct winevtlog_channel *ch)
{
    ch->cancelled_by_us = TRUE;
    return EvtCancel(ch->subscription);
}

void winevtlog_request_cancel(struct winevtlog_channel *ch)
{
    ch->cancelled_by_us = TRUE;
    EvtCancel(ch->subscription);
}

static void close_handles(struct winevtlog_channel *ch)
{
    int i;

    if (ch->subscription) {
        EvtClose(ch->subscription);
        ch->subscription = NULL;
    }
    if (ch->remote) {
        EvtClose(ch->remote);
        ch->remote = NULL;
    }
    if (ch->signal_event) {
        CloseHandle(ch->signal_event);
        ch->signal_event = NULL;
    }
    if (ch->bookmark) {
        EvtClose(ch->bookmark);
        ch->bookmark = NULL;
    }
    for (i = 0; i < SUBSCRIBE_ARRAY_SIZE; i++) {
        if (ch->events[i]) {
            EvtClose(ch->events[i]);
            ch->events[i] = NULL;
        }
    }
    ch->count = 0;
    ch->next_event = 0;
    ch->event_retry_count = 0;
    ch->bookmark_retry_count = 0;
    ch->bookmark_recovery_count = 0;
}


void winevtlog_close(struct winevtlog_channel *ch)
{
    flb_free(ch->name);
    if (ch->query != NULL) {
        flb_free(ch->query);
    }
    if (ch->saved_bookmark_xml != NULL) {
        flb_free(ch->saved_bookmark_xml);
        ch->saved_bookmark_xml = NULL;
    }
    if (ch->pending_buf != NULL) {
        flb_free(ch->pending_buf);
        ch->pending_buf = NULL;
        ch->pending_len = 0;
    }
    close_handles(ch);

    flb_free(ch);
}

// Render the event as an XML string and print it.
PWSTR render_event(EVT_HANDLE hEvent, DWORD flags, unsigned int *event_size)
{
    DWORD status = ERROR_SUCCESS;
    DWORD buffer_size = 0;
    DWORD buffer_used = 0;
    DWORD count = 0;
    LPWSTR event_xml = NULL;

    if (flags != EvtRenderEventXml && flags != EvtRenderBookmark) {
        flb_error("Invalid flags is specified: %d", flags);
        return NULL;
    }

    if (!EvtRender(NULL, hEvent, flags, buffer_size, event_xml, &buffer_used, &count)) {
        status = GetLastError();
        if (status == ERROR_INSUFFICIENT_BUFFER) {
            buffer_size = buffer_used;
            /* return buffer size */
            *event_size = buffer_size;
            event_xml = (LPWSTR)flb_malloc(buffer_size);
            if (event_xml) {
                EvtRender(NULL, hEvent, flags, buffer_size, event_xml, &buffer_used, &count);
            }
            else {
                flb_error("malloc failed");
                goto cleanup;
            }
        }

        status = GetLastError();
        if (status != ERROR_SUCCESS) {
            flb_error("EvtRender failed with %d", GetLastError());
            goto cleanup;
        }
    }

    return event_xml;

cleanup:

    if (event_xml) {
        flb_free(event_xml);
    }

    return NULL;
}

DWORD render_system_event(EVT_HANDLE event, PEVT_VARIANT *system, unsigned int *system_size)
{
    DWORD status = ERROR_SUCCESS;
    EVT_HANDLE context = NULL;
    DWORD buffer_size = 0;
    DWORD buffer_used = 0;
    DWORD count = 0;
    PEVT_VARIANT rendered_system = NULL;

    context = EvtCreateRenderContext(0, NULL, EvtRenderContextSystem);
    if (NULL == context) {
        status = GetLastError();
        flb_error("failed to create RenderContext with %d", status);

        goto cleanup;
    }
    if (!EvtRender(context,
                   event,
                   EvtRenderEventValues,
                   buffer_size,
                   rendered_system,
                   &buffer_used,
                   &count)) {
        status = GetLastError();

        if (status == ERROR_INSUFFICIENT_BUFFER) {
            buffer_size = buffer_used;
            rendered_system = (PEVT_VARIANT)flb_malloc(buffer_size);
            if (rendered_system) {
                EvtRender(context,
                          event,
                          EvtRenderEventValues,
                          buffer_size,
                          rendered_system,
                          &buffer_used,
                          &count);
                status = GetLastError();
                *system_size = buffer_used;
            } else {
                if (rendered_system)
                    flb_free(rendered_system);

                flb_error("failed to malloc memory with %d", status);

                goto cleanup;
            }
        }

        if (ERROR_SUCCESS != status) {
            EvtClose(context);
            flb_free(rendered_system);

            return status;
        }
    }

    *system = rendered_system;

cleanup:

    if (context) {
        EvtClose(context);
    }

    return status;
}


PWSTR get_message(EVT_HANDLE metadata, EVT_HANDLE handle, unsigned int *message_size)
{
    WCHAR* buffer = NULL;
    WCHAR* previous_buffer = NULL;
    DWORD status = ERROR_SUCCESS;
    DWORD buffer_size = 512;
    DWORD buffer_used = 0;
    LPVOID format_message_buffer;
    WCHAR* message = NULL;
    char *error_message = NULL;

    buffer = flb_malloc(sizeof(WCHAR) * buffer_size);
    if (!buffer) {
        flb_error("failed to premalloc message buffer");

        goto buffer_error;
    }

    // Get the size of the buffer
    if (!EvtFormatMessage(metadata, handle, 0, 0, NULL,
                          EvtFormatMessageEvent, buffer_size, buffer, &buffer_used)) {
        status = GetLastError();
        if (ERROR_INSUFFICIENT_BUFFER == status) {
            buffer_size = buffer_used;
            previous_buffer = buffer;
            buffer = flb_realloc(previous_buffer, sizeof(WCHAR) * buffer_size);
            if (!buffer) {
                flb_error("failed to malloc message buffer");
                flb_free(previous_buffer);

                goto buffer_error;
            }

            if (!EvtFormatMessage(metadata,
                                  handle,
                                  0xffffffff,
                                  0,
                                  NULL,
                                  EvtFormatMessageEvent,
                                  buffer_size,
                                  buffer,
                                  &buffer_used)) {
                status = GetLastError();
                *message_size = buffer_used;

                if (status != ERROR_EVT_UNRESOLVED_VALUE_INSERT) {
                    switch (status) {
                        case ERROR_EVT_MESSAGE_NOT_FOUND:
                        case ERROR_EVT_MESSAGE_ID_NOT_FOUND:
                        case ERROR_EVT_MESSAGE_LOCALE_NOT_FOUND:
                        case ERROR_RESOURCE_DATA_NOT_FOUND:
                        case ERROR_RESOURCE_TYPE_NOT_FOUND:
                        case ERROR_RESOURCE_NAME_NOT_FOUND:
                        case ERROR_RESOURCE_LANG_NOT_FOUND:
                        case ERROR_MUI_FILE_NOT_FOUND:
                        case ERROR_EVT_UNRESOLVED_PARAMETER_INSERT:
                        {
                            if (FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                               FORMAT_MESSAGE_IGNORE_INSERTS,
                                               NULL,
                                               status,
                                               MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                                               (WCHAR*)(&format_message_buffer),
                                               0,
                                               NULL) == 0)
                                FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                               FORMAT_MESSAGE_IGNORE_INSERTS,
                                               NULL,
                                               status,
                                               MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US),
                                               (WCHAR*)(&format_message_buffer),
                                               0,
                                               NULL);
                            error_message = convert_wstr((WCHAR*)format_message_buffer, CP_ACP);
                            flb_error("Failed to get message with %d, err = %s", status, error_message);
                            flb_free(error_message);

                            message = _wcsdup((WCHAR*)format_message_buffer);
                            LocalFree(format_message_buffer);

                            goto cleanup;
                        }
                    }

                    if (status != ERROR_INSUFFICIENT_BUFFER) {
                        flb_error("failed with %d", status);
                        goto cleanup;
                    }
                }
            }
        }
    }

    message = _wcsdup(buffer);

cleanup:
    if (buffer) {
        flb_free(buffer);
    }

buffer_error:

    return message;
}

PWSTR get_description(EVT_HANDLE handle, LANGID langID, unsigned int *message_size, HANDLE remote)
{
    PEVT_VARIANT values = NULL;
    DWORD buffer_size = 0;
    DWORD buffer_size_used = 0;
    DWORD status = ERROR_SUCCESS;
    DWORD count = 0;
    WCHAR *message = NULL;
    EVT_HANDLE metadata = NULL;

    PCWSTR properties[] = { L"Event/System/Provider/@Name", L"Event/RenderingInfo/Message" };
    EVT_HANDLE context =
            EvtCreateRenderContext(_countof(properties), properties,
                                   EvtRenderContextValues);
    if (context == NULL) {
        flb_error("Failed to create renderContext");
        goto cleanup;
    }

    // Get the size of the buffer
    EvtRender(context, handle, EvtRenderEventValues, 0, NULL, &buffer_size, &count);
    values = (PEVT_VARIANT)flb_malloc(buffer_size);

    if (EvtRender(context,
                  handle,
                  EvtRenderEventValues,
                  buffer_size,
                  values,
                  &buffer_size_used,
                  &count) != FALSE){
        status = ERROR_SUCCESS;
    }
    else {
        status = GetLastError();
    }

    if (status != ERROR_SUCCESS) {
        flb_error("failed to query RenderContextValues");
        goto cleanup;
    }

    /* For non forwarded events, we need to determine the
     * corresponding metadata. */
    if ((values[1].Type & EVT_VARIANT_TYPE_MASK) == EvtVarTypeNull) {
        /* Metadata can be NULL because some of the events do not have an
         * associated publisher metadata. */
        metadata = EvtOpenPublisherMetadata(
                remote,
                values[0].StringVal,
                NULL,
                MAKELCID(langID, SORT_DEFAULT),
                0);

        message = get_message(metadata, handle, message_size);
    }
    else if ((values[1].Type & EVT_VARIANT_TYPE_MASK) == EvtVarTypeString) {
        /* Forwarded events contain RenderingInfo element */
        message = _wcsdup(values[1].StringVal);
    }

cleanup:
    if (context) {
        EvtClose(context);
    }

    if (metadata) {
        EvtClose(metadata);
    }

    if (values) {
        flb_free(values);
    }

    return message;
}

int get_string_inserts(EVT_HANDLE handle, PEVT_VARIANT *string_inserts_values,
                       UINT *prop_count, unsigned int *string_inserts_size)
{
    PEVT_VARIANT values = NULL;
    DWORD buffer_size = 0;
    DWORD buffer_size_used = 0;
    DWORD count = 0;
    BOOL succeeded = FLB_TRUE;

    if (string_inserts_values == NULL || prop_count == NULL ||
        string_inserts_size == NULL) {
        return FLB_FALSE;
    }

    *string_inserts_values = NULL;
    *prop_count = 0;
    *string_inserts_size = 0;

    EVT_HANDLE context = EvtCreateRenderContext(0, NULL, EvtRenderContextUser);
    if (context == NULL) {
        flb_error("Failed to create renderContext");
        succeeded = FLB_FALSE;
        goto cleanup;
    }

    // Get the size of the buffer
    if (EvtRender(context, handle, EvtRenderEventValues, 0, NULL,
                  &buffer_size, &count)) {
        if (count == 0) {
            goto cleanup;
        }
        flb_error("Unexpected successful string inserts size query");
        succeeded = FLB_FALSE;
        goto cleanup;
    }
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        flb_error("Failed to get string inserts size with %d", GetLastError());
        succeeded = FLB_FALSE;
        goto cleanup;
    }

    values = (PEVT_VARIANT)flb_malloc(buffer_size);
    if (values == NULL) {
        flb_errno();
        succeeded = FLB_FALSE;
        goto cleanup;
    }

    succeeded = EvtRender(context,
                          handle,
                          EvtRenderEventValues,
                          buffer_size,
                          values,
                          &buffer_size_used,
                          &count);

    if (!succeeded) {
        flb_error("Failed to get string inserts with %d", GetLastError());
        goto cleanup;
    }

    *prop_count = count;
    *string_inserts_values = values;
    *string_inserts_size = buffer_size;

cleanup:

    if (!succeeded && values != NULL) {
        flb_free(values);
    }

    if (context != NULL) {
        EvtClose(context);
    }

    return succeeded;
}

static int winevtlog_pull_batch(struct winevtlog_channel *ch,
                                DWORD timeout_ms,
                                int *drained)
{
    EVT_HANDLE events[SUBSCRIBE_ARRAY_SIZE];
    DWORD count = 0;
    DWORD status = ERROR_SUCCESS;
    BOOL has_next = FALSE;
    DWORD i;

    *drained = FLB_FALSE;

    if (!ch->subscription) {
        return 0;
    }

    has_next = EvtNext(ch->subscription, SUBSCRIBE_ARRAY_SIZE,
                       events, timeout_ms, 0, &count);
    if (!has_next) {
        status = GetLastError();
        if (status == ERROR_NO_MORE_ITEMS ||
            status == ERROR_INVALID_OPERATION ||
            status == ERROR_TIMEOUT) {
            *drained = FLB_TRUE;
            return 0;
        }
        if (status == ERROR_CANCELLED) {
            if (ch->cancelled_by_us) {
                /* Consume this flag and return early */
                ch->cancelled_by_us = FALSE;
                return 0;
            }
            ch->reconnect_needed = TRUE;
            ch->last_error = status;
            flb_warn("[in_winevtlog] subscription cancelled unexpectedly "
                     "on '%s' (err=%lu), will reconnect",
                     ch->name, (unsigned long) status);
            return -1;
        }

        ch->reconnect_needed = TRUE;
        ch->last_error = status;
        flb_warn("[in_winevtlog] EvtNext failed on '%s' (err=%lu), "
                 "will reconnect",
                 ch->name, (unsigned long) status);
        return -1;
    }

    ch->count = (int) count;
    ch->next_event = 0;
    for (i = 0; i < count; i++) {
        ch->events[i] = events[i];
    }

    return 1;
}

static const struct winevtlog_backoff WINEVTLOG_BACKOFF_DEFAULTS = {
    500,     /* base_ms */
    30000,   /* max_ms  */
    2000,    /* multiplier_x1000 == x2.0 */
    20,      /* jitter_pct */
    0        /* max_retries (0 = unlimited) */
};

static inline void backoff_effective(struct winevtlog_backoff *dst,
                                     const struct winevtlog_backoff *src)
{
    if (src) {
        *dst = *src;
    }
    else {
        *dst = WINEVTLOG_BACKOFF_DEFAULTS;
    }
}

static inline DWORD prng32(ULONGLONG *state)
{
    *state = (*state * 6364136223846793005ULL + 1ULL);
    return (DWORD)((*state >> 32) & 0xFFFFFFFFULL);
}

static DWORD calc_backoff_ms(struct winevtlog_channel *ch, const struct winevtlog_backoff *cfg, DWORD attempt)
{
    DWORD i = 0;
    DWORD ms = 0;
    ULONGLONG span = 0;
    LONGLONG delta = 0;
    LONGLONG with_jitter = 0;
    DWORD jitter = 0;
    double mult = (double)cfg->multiplier_x1000 / 1000.0;
    double t = (double)cfg->base_ms;

    if (cfg->multiplier_x1000 == 0 || cfg->multiplier_x1000 == 1000) {
        if (t > (double) cfg->max_ms) {
            t = (double) cfg->max_ms;
        }
    }
    else if (cfg->multiplier_x1000 < 1000) {
        for (i = 0; i < attempt; i++) {
            t *= mult;
            if (t < 1.0) {
                t = 0.0;
                break;
            }
        }
    }
    else {
        for (i = 0; i < attempt; i++) {
            if (t <= 0.0) {
                t = 0.0;
                break;
            }
            t *= mult;
            if (t >= (double) cfg->max_ms) {
                t = (double) cfg->max_ms;
                break;
            }
        }
    }
    ms = (DWORD)((t > (double)cfg->max_ms) ? cfg->max_ms : t);
    /* ±jitter% (clamped 0..100) */
    jitter = cfg->jitter_pct > 100 ? 100 : cfg->jitter_pct;
    span = ((ULONGLONG) ms * (ULONGLONG) jitter) / 100ULL;
    delta = (LONGLONG)((ULONGLONG) prng32(&ch->prng_state) %
                       (2ULL * span + 1ULL)) - (LONGLONG) span;
    with_jitter = (LONGLONG) ms + delta;
    if (with_jitter < 0) {
        with_jitter = 0;
    }
    if (with_jitter > (LONGLONG) MAXDWORD) {
        with_jitter = (LONGLONG) MAXDWORD;
    }
    return (DWORD)with_jitter;
}

void winevtlog_schedule_retry(struct winevtlog_channel *ch, struct winevtlog_config *ctx)
{
    struct winevtlog_backoff cfg;
    DWORD delay = 0;
    backoff_effective(&cfg, ctx ? &ctx->backoff : NULL);
    delay = calc_backoff_ms(ch, &cfg, ch->retry_attempts);
    ch->next_retry_deadline = GetTickCount64() + (ULONGLONG)delay;
}

int winevtlog_try_reconnect(struct winevtlog_channel *ch, struct winevtlog_config *ctx)
{
    HANDLE   new_signal = NULL;
    EVT_HANDLE new_remote = NULL;
    EVT_HANDLE new_sub = NULL;
    EVT_HANDLE fresh_bookmark = NULL;
    DWORD flags = 0;
    DWORD err = 0;
    DWORD sub_err = 0;
    PWSTR wide_channel = NULL;
    PWSTR wide_query   = NULL;
    DWORD len;
    int reset_bookmark = FLB_FALSE;
    int i;

    if (!query_is_structured_xml(ch->query)) {
        len = MultiByteToWideChar(CP_UTF8, 0, ch->name, -1, NULL, 0);
        if (len == 0) {
            return -1;
        }
        wide_channel = flb_malloc(sizeof(WCHAR) * len);
        if (!wide_channel) {
            return -1;
        }
        if (MultiByteToWideChar(CP_UTF8, 0, ch->name, -1,
                                wide_channel, len) == 0) {
            flb_free(wide_channel);
            return -1;
        }
    }

    if (ch->query) {
        len = MultiByteToWideChar(CP_UTF8, 0, ch->query, -1, NULL, 0);
        if (len == 0) {
            flb_free(wide_channel);
            return -1;
        }
        wide_query = flb_malloc(sizeof(WCHAR) * len);
        if (!wide_query) {
            flb_free(wide_channel);
            return -1;
        }
        MultiByteToWideChar(CP_UTF8, 0, ch->query, -1, wide_query, len);
    }

    new_signal = CreateEvent(NULL, TRUE, TRUE, NULL);
    if (!new_signal) {
        flb_free(wide_channel);
        if (wide_query) {
            flb_free(wide_query);
        }
        return -1;
    }

    if (ch->session) {
        new_remote = create_remote_handle(ch->session, &err);
        if (err != ERROR_SUCCESS || !new_remote) {
            ch->last_error = err;
            flb_plg_error(ctx->ins, "reconnect: cannot create remote handle '%s' in %ls (err=%lu)",
                          ch->name, ch->session->server, err);
            CloseHandle(new_signal);
            flb_free(wide_channel);
            if (wide_query) {
                flb_free(wide_query);
            }
            return -1;
        }
    }

    if (ch->bookmark != NULL && ch->has_bookmark == FLB_TRUE) {
        flags = EvtSubscribeStartAfterBookmark | EvtSubscribeStrict;
        new_sub = EvtSubscribe(new_remote, new_signal, wide_channel, wide_query,
                               ch->bookmark, NULL, NULL, flags);
    }
    else {
        flags = (ctx && ctx->read_existing_events) ?
                EvtSubscribeStartAtOldestRecord :
                EvtSubscribeToFutureEvents;
        if (ch->bookmark == NULL) {
            reset_bookmark = FLB_TRUE;
        }
        new_sub = EvtSubscribe(new_remote, new_signal, wide_channel, wide_query,
                               NULL, NULL, NULL, flags);
    }

    if (!new_sub && ch->bookmark != NULL && ch->has_bookmark == FLB_TRUE) {
        sub_err = GetLastError();
        if (is_stale_bookmark_error(sub_err)) {
            flb_plg_warn(ctx->ins,
                         "reconnect: bookmark stale or invalid on '%s' "
                         "(err=%lu), falling back without bookmark",
                         ch->name, (unsigned long) sub_err);
            flags = (ctx && ctx->read_existing_events) ?
                    EvtSubscribeStartAtOldestRecord :
                    EvtSubscribeToFutureEvents;
            reset_bookmark = FLB_TRUE;
            new_sub = EvtSubscribe(new_remote, new_signal, wide_channel, wide_query,
                                   NULL, NULL, NULL, flags);
        }
    }

    if (!new_sub) {
        sub_err = GetLastError();
        ch->last_error = sub_err;
        flb_plg_error(ctx->ins, "reconnect: EvtSubscribe failed on '%s' (err=%lu)",
                      ch->name, (unsigned long) sub_err);
        if (new_remote) {
            EvtClose(new_remote);
        }
        CloseHandle(new_signal);
        flb_free(wide_channel);
        if (wide_query) {
            flb_free(wide_query);
        }
        return -1;
    }

    if (reset_bookmark == FLB_TRUE) {
        fresh_bookmark = EvtCreateBookmark(NULL);
        if (fresh_bookmark == NULL) {
            sub_err = GetLastError();
            ch->last_error = sub_err;
            flb_plg_error(ctx->ins,
                          "reconnect: EvtCreateBookmark failed on '%s' (err=%lu)",
                          ch->name, (unsigned long) sub_err);
            EvtClose(new_sub);
            if (new_remote) {
                EvtClose(new_remote);
            }
            CloseHandle(new_signal);
            flb_free(wide_channel);
            if (wide_query) {
                flb_free(wide_query);
            }
            return -1;
        }

        if (ch->bookmark != NULL) {
            EvtClose(ch->bookmark);
        }
        ch->bookmark = fresh_bookmark;
        ch->has_bookmark = FLB_FALSE;
        if (ch->save_pending == FLB_FALSE && ch->saved_bookmark_xml != NULL) {
            flb_free(ch->saved_bookmark_xml);
            ch->saved_bookmark_xml = NULL;
        }
    }

    for (i = 0; i < SUBSCRIBE_ARRAY_SIZE; i++) {
        if (ch->events[i] != NULL) {
            EvtClose(ch->events[i]);
            ch->events[i] = NULL;
        }
    }

    if (ch->subscription) {
        EvtClose(ch->subscription);
    }
    if (ch->remote) {
        EvtClose(ch->remote);
    }
    if (ch->signal_event) {
        CloseHandle(ch->signal_event);
    }

    ch->subscription        = new_sub;
    ch->remote              = new_remote;
    ch->signal_event        = new_signal;
    ch->cancelled_by_us     = FALSE;
    ch->reconnect_needed    = FALSE;
    ch->retry_attempts      = 0;
    ch->next_retry_deadline = 0;
    ch->last_pull_tick      = 0;
    ch->last_error          = 0;
    ch->count               = 0;
    ch->next_event          = 0;
    ch->event_retry_count   = 0;
    ch->bookmark_retry_count = 0;

    flb_plg_debug(ctx->ins, "reconnected subscription for '%s'", ch->name);
    flb_free(wide_channel);
    if (wide_query) {
        flb_free(wide_query);
    }
    return 0;
}

static int is_terminal_bookmark_update_error(DWORD err)
{
    switch (err) {
    case ERROR_INVALID_PARAMETER:
    case ERROR_INVALID_HANDLE:
    case ERROR_NOT_SUPPORTED:
        return FLB_TRUE;
    default:
        return FLB_FALSE;
    }
}

static int winevtlog_advance_bookmark(struct winevtlog_channel *ch,
                                      EVT_HANDLE event_handle,
                                      DWORD *out_err)
{
    DWORD err = ERROR_SUCCESS;
    int had_existing = (ch->bookmark != NULL) ? FLB_TRUE : FLB_FALSE;
    EVT_HANDLE fresh_bookmark = NULL;

    if (ch->bookmark == NULL) {
        ch->bookmark = EvtCreateBookmark(NULL);
        if (ch->bookmark == NULL) {
            if (out_err != NULL) {
                *out_err = GetLastError();
            }
            return FLB_FALSE;
        }
    }

    if (EvtUpdateBookmark(ch->bookmark, event_handle)) {
        ch->has_bookmark = FLB_TRUE;
        ch->bookmark_dirty = FLB_TRUE;
        if (out_err != NULL) {
            *out_err = ERROR_SUCCESS;
        }
        return FLB_TRUE;
    }

    err = GetLastError();
    if (had_existing == FLB_TRUE) {
        fresh_bookmark = EvtCreateBookmark(NULL);
        if (fresh_bookmark != NULL) {
            if (EvtUpdateBookmark(fresh_bookmark, event_handle)) {
                EvtClose(ch->bookmark);
                ch->bookmark = fresh_bookmark;
                ch->has_bookmark = FLB_TRUE;
                ch->bookmark_dirty = FLB_TRUE;
                if (out_err != NULL) {
                    *out_err = ERROR_SUCCESS;
                }
                return FLB_TRUE;
            }
            err = GetLastError();
            EvtClose(fresh_bookmark);
        }
        else if (err == ERROR_SUCCESS) {
            err = GetLastError();
        }
    }

    if (out_err != NULL) {
        *out_err = err;
    }
    return FLB_FALSE;
}

static void winevtlog_restore_saved_bookmark(struct winevtlog_channel *ch)
{
    PWSTR wide_xml;
    EVT_HANDLE restored;

    if (ch->has_bookmark == FLB_TRUE && ch->saved_bookmark_xml != NULL) {
        wide_xml = convert_str(ch->saved_bookmark_xml);
        if (wide_xml != NULL) {
            restored = EvtCreateBookmark(wide_xml);
            flb_free(wide_xml);
            if (restored != NULL) {
                if (ch->bookmark != NULL) {
                    EvtClose(ch->bookmark);
                }
                ch->bookmark = restored;
                ch->has_bookmark = FLB_TRUE;
                return;
            }
        }
    }
    else if (ch->has_bookmark == FLB_FALSE) {
        if (ch->bookmark != NULL) {
            EvtClose(ch->bookmark);
        }
        ch->bookmark = EvtCreateBookmark(NULL);
    }
}

/*
 * Read from an open Windows Event Log channel.
 */
int winevtlog_read(struct winevtlog_channel *ch, struct winevtlog_config *ctx,
                   unsigned int *read)
{
    PWSTR system_xml = NULL;
    unsigned int system_size = 0;
    unsigned int system_xml_size = 0;
    unsigned int message_size = 0;
    unsigned int string_inserts_size = 0;
    int hit_threshold = FLB_FALSE;
    int drained = FLB_FALSE;
    int should_pull = FLB_FALSE;
    int pull_rc = 0;
    unsigned int read_size = 0;
    PWSTR message = NULL;
    PEVT_VARIANT rendered_system = NULL;
    PEVT_VARIANT string_inserts = NULL;
    struct winevtlog_event_template *event_template = NULL;
    struct winevtlog_backoff eff;
    UINT count_inserts = 0;
    DWORD i = 0;
    DWORD j = 0;
    DWORD wait = 0;
    DWORD bmk_err = 0;
    DWORD pull_timeout = INFINITE;
    ULONGLONG now = 0;
    size_t prev_encoder_len = 0;
    unsigned int prev_read_size = 0;
    int packed_ok = FLB_FALSE;
    int batch_paused = FLB_FALSE;
    int can_recover = FLB_FALSE;
    int rc = 0;
    int render_user_data;

    *read = 0;
    render_user_data = ctx->string_inserts || ctx->event_data_as_map;

    if (ch->pending_buf == NULL && ch->bookmark_dirty == FLB_FALSE) {
        if (ch->next_event < ch->count) {
            should_pull = FLB_TRUE;
        }
        else if (ch->subscription != NULL && !ch->reconnect_needed) {
            now = GetTickCount64();
            wait = WaitForSingleObject(ch->signal_event, 0);
            if (wait == WAIT_FAILED) {
                ch->last_error = GetLastError();
                ch->reconnect_needed = TRUE;
                flb_plg_warn(ctx->ins,
                             "subscription signal handle invalid on '%s' "
                             "(err=%lu), will reconnect",
                             ch->name, (unsigned long) ch->last_error);
            }
            else if (wait == WAIT_OBJECT_0) {
                /*
                 * Reset the manual-reset signal event BEFORE draining EvtNext so
                 * any SetEvent raised by the Windows Event Log service during the
                 * drain window remains signaled for the next collection cycle.
                 */
                ResetEvent(ch->signal_event);
                should_pull = FLB_TRUE;
                pull_timeout = INFINITE;
            }
            else if (wait == WAIT_TIMEOUT &&
                     (ch->last_pull_tick == 0 ||
                      (now - ch->last_pull_tick) >= WINEVTLOG_SPECULATIVE_POLL_MS)) {
                should_pull = FLB_TRUE;
                pull_timeout = 0;
            }
        }
    }

    if (should_pull == FLB_TRUE) {
        while (!hit_threshold) {
            if (ch->next_event >= ch->count) {
                ch->count = 0;
                ch->next_event = 0;
                if (ch->subscription == NULL || ch->reconnect_needed) {
                    break;
                }
                pull_rc = winevtlog_pull_batch(ch, pull_timeout, &drained);
                pull_timeout = INFINITE;
                if (pull_rc <= 0) {
                    break;
                }
            }

            for (i = (DWORD) ch->next_event; i < (DWORD) ch->count; i++) {
                system_xml = NULL;
                rendered_system = NULL;
                message = NULL;
                string_inserts = NULL;
                system_size = 0;
                system_xml_size = 0;
                message_size = 0;
                string_inserts_size = 0;
                count_inserts = 0;
                event_template = NULL;
                prev_encoder_len = ctx->log_encoder->output_length;
                prev_read_size = read_size;
                packed_ok = FLB_FALSE;

                if (ctx->render_event_as_xml) {
                    system_xml = render_event(ch->events[i], EvtRenderEventXml,
                                              &system_xml_size);
                    message = get_description(ch->events[i], LANG_NEUTRAL, &message_size, ch->remote);
                    if (ctx->event_data_as_map) {
                        render_system_event(ch->events[i], &rendered_system,
                                            &system_size);
                        if (rendered_system != NULL) {
                            event_template = winevtlog_event_template_get(rendered_system,
                                                                           ch->remote, ctx);
                        }
                    }
                    if (render_user_data) {
                        get_string_inserts(ch->events[i], &string_inserts,
                                           &count_inserts, &string_inserts_size);
                    }
                    if (system_xml) {
                        /* Calculate allocated size: XML + system + message + inserts. */
                        winevtlog_pack_xml_event(system_xml, message, string_inserts,
                                                 count_inserts, event_template, ch, ctx);
                        if (ctx->log_encoder->output_length > prev_encoder_len) {
                            read_size += (system_xml_size + system_size + message_size +
                                          string_inserts_size);
                            packed_ok = FLB_TRUE;
                        }
                    }

                    flb_free(string_inserts);
                    flb_free(system_xml);
                    flb_free(rendered_system);
                    if (message) {
                        flb_free(message);
                    }
                }
                else if (ctx->render_event_as_text) {
                    render_system_event(ch->events[i], &rendered_system, &system_size);
                    message = get_description(ch->events[i], LANG_NEUTRAL, &message_size, ch->remote);
                    if (ctx->event_data_as_map && rendered_system != NULL) {
                        event_template = winevtlog_event_template_get(rendered_system,
                                                                       ch->remote, ctx);
                    }
                    if (render_user_data) {
                        get_string_inserts(ch->events[i], &string_inserts,
                                           &count_inserts, &string_inserts_size);
                    }
                    if (rendered_system) {
                        /* Calculate allocated size: system + message + inserts. */
                        winevtlog_pack_text_event(rendered_system, message, string_inserts,
                                                  count_inserts, event_template, ch, ctx);
                        if (ctx->log_encoder->output_length > prev_encoder_len) {
                            read_size += (system_size + message_size + string_inserts_size);
                            packed_ok = FLB_TRUE;
                        }
                    }

                    flb_free(string_inserts);
                    flb_free(rendered_system);
                    if (message) {
                        flb_free(message);
                    }
                }
                else {
                    render_system_event(ch->events[i], &rendered_system, &system_size);
                    message = get_description(ch->events[i], LANG_NEUTRAL, &message_size, ch->remote);
                    if (ctx->event_data_as_map && rendered_system != NULL) {
                        event_template = winevtlog_event_template_get(rendered_system,
                                                                       ch->remote, ctx);
                    }
                    if (render_user_data) {
                        get_string_inserts(ch->events[i], &string_inserts,
                                           &count_inserts, &string_inserts_size);
                    }
                    if (rendered_system) {
                        /* Calculate allocated size: system + message + inserts. */
                        winevtlog_pack_event(rendered_system, message, string_inserts,
                                             count_inserts, event_template, ch, ctx);
                        if (ctx->log_encoder->output_length > prev_encoder_len) {
                            read_size += (system_size + message_size + string_inserts_size);
                            packed_ok = FLB_TRUE;
                        }
                    }

                    flb_free(string_inserts);
                    flb_free(rendered_system);
                    if (message) {
                        flb_free(message);
                    }
                }

                if (packed_ok == FLB_TRUE) {
                    if (winevtlog_advance_bookmark(ch, ch->events[i],
                                                   &bmk_err) == FLB_TRUE) {
                        EvtClose(ch->events[i]);
                        ch->events[i] = NULL;
                        ch->next_event = (int) i + 1;
                        ch->event_retry_count = 0;
                        ch->bookmark_retry_count = 0;
                        ch->bookmark_recovery_count = 0;
                    }
                    else {
                        ctx->log_encoder->buffer.size = prev_encoder_len;
                        ctx->log_encoder->output_buffer =
                            ctx->log_encoder->buffer.data;
                        ctx->log_encoder->output_length = prev_encoder_len;
                        read_size = prev_read_size;
                        ch->next_event = (int) i;
                        ch->bookmark_retry_count++;

                        /*
                         * A reconnect replays the batch only when an accepted
                         * checkpoint exists, and the recovery budget is kept
                         * across reconnects until a bookmark update succeeds
                         * so one blocking record cannot loop forever.
                         */
                        can_recover = (ch->has_bookmark == FLB_TRUE &&
                                       ch->bookmark_recovery_count <
                                       WINEVTLOG_MAX_EVENT_RETRIES) ?
                                      FLB_TRUE : FLB_FALSE;

                        if ((is_terminal_bookmark_update_error(bmk_err) == FLB_TRUE &&
                             can_recover == FLB_TRUE) ||
                            ch->bookmark_retry_count >= WINEVTLOG_MAX_EVENT_RETRIES) {
                            if (can_recover == FLB_TRUE) {
                                ch->bookmark_recovery_count++;
                                flb_plg_error(ctx->ins,
                                              "failed to update bookmark on '%s' "
                                              "after %d attempt(s) (err=%lu), "
                                              "reconnecting from last checkpoint "
                                              "(recovery %d/%d)",
                                              ch->name,
                                              ch->bookmark_retry_count,
                                              (unsigned long) bmk_err,
                                              ch->bookmark_recovery_count,
                                              WINEVTLOG_MAX_EVENT_RETRIES);
                                for (j = i; j < (DWORD) ch->count; j++) {
                                    if (ch->events[j] != NULL) {
                                        EvtClose(ch->events[j]);
                                        ch->events[j] = NULL;
                                    }
                                }
                                ch->count = 0;
                                ch->next_event = 0;
                                ch->event_retry_count = 0;
                                ch->bookmark_retry_count = 0;
                                if (prev_encoder_len == 0 &&
                                    ch->pending_buf == NULL &&
                                    ch->bookmark_dirty == FLB_FALSE) {
                                    winevtlog_restore_saved_bookmark(ch);
                                }
                                ch->last_error = bmk_err;
                                ch->reconnect_needed = TRUE;
                                winevtlog_schedule_retry(ch, ctx);
                                batch_paused = FLB_TRUE;
                                break;
                            }

                            /*
                             * No checkpoint to replay from (or recovery budget
                             * exhausted): drop only the blocking record and
                             * keep the rest of the fetched batch.
                             */
                            flb_plg_error(ctx->ins,
                                          "failed to update bookmark on '%s' "
                                          "after %d attempt(s) (err=%lu), "
                                          "skipping record",
                                          ch->name,
                                          ch->bookmark_retry_count,
                                          (unsigned long) bmk_err);
                            EvtClose(ch->events[i]);
                            ch->events[i] = NULL;
                            ch->next_event = (int) i + 1;
                            ch->event_retry_count = 0;
                            ch->bookmark_retry_count = 0;
                            ch->bookmark_recovery_count = 0;
                            continue;
                        }

                        batch_paused = FLB_TRUE;
                        break;
                    }
                }
                else {
                    flb_log_event_encoder_rollback_record(ctx->log_encoder);
                    ctx->log_encoder->buffer.size = prev_encoder_len;
                    ctx->log_encoder->output_buffer =
                        ctx->log_encoder->buffer.data;
                    ctx->log_encoder->output_length = prev_encoder_len;
                    read_size = prev_read_size;
                    ch->next_event = (int) i;
                    ch->event_retry_count++;
                    if (ch->event_retry_count >= WINEVTLOG_MAX_EVENT_RETRIES) {
                        flb_plg_error(ctx->ins,
                                      "failed to render or pack event on '%s' "
                                      "after %d attempts, skipping record",
                                      ch->name, ch->event_retry_count);
                        if (winevtlog_advance_bookmark(ch, ch->events[i],
                                                       &bmk_err) != FLB_TRUE) {
                            flb_plg_warn(ctx->ins,
                                         "failed to advance bookmark past "
                                         "skipped event on '%s' (err=%lu)",
                                         ch->name, (unsigned long) bmk_err);
                        }
                        EvtClose(ch->events[i]);
                        ch->events[i] = NULL;
                        ch->next_event = (int) i + 1;
                        ch->event_retry_count = 0;
                        ch->bookmark_retry_count = 0;
                        continue;
                    }
                    batch_paused = FLB_TRUE;
                    break;
                }
            }

            if (ch->next_event >= ch->count) {
                ch->count = 0;
                ch->next_event = 0;
            }

            if (batch_paused == FLB_TRUE) {
                break;
            }

            if (read_size > ctx->total_size_threshold) {
                hit_threshold = FLB_TRUE;
                /* hit reading threshold on read, then break. */
                break;
            }
        }

        ch->last_pull_tick = GetTickCount64();

        /*
         * Re-arm signal_event when breaking out early due to read_limit_per_cycle
         * or retaining unconsumed events in ch->events[].
         */
        if ((hit_threshold == FLB_TRUE || ch->next_event < ch->count) &&
            !ch->reconnect_needed &&
            ch->subscription != NULL &&
            ch->signal_event != NULL) {
            SetEvent(ch->signal_event);
        }
    }

    *read = read_size;

    if (ch->reconnect_needed &&
        read_size == 0 &&
        ch->next_event >= ch->count &&
        ch->pending_buf == NULL &&
        ch->bookmark_dirty == FLB_FALSE &&
        ctx->log_encoder->output_length == 0) {
        now = GetTickCount64();
        if (ch->next_retry_deadline == 0 || now >= ch->next_retry_deadline) {
            rc = winevtlog_try_reconnect(ch, ctx);
            if (rc != 0) {
                backoff_effective(&eff, ctx ? &ctx->backoff : NULL);
                if (eff.max_retries == 0 || ch->retry_attempts < eff.max_retries) {
                    if (ch->retry_attempts < MAXDWORD) {
                        ch->retry_attempts++;
                    }
                    winevtlog_schedule_retry(ch, ctx);
                    flb_plg_warn(ctx->ins,
                                 "reconnect attempt %lu failed for '%s' "
                                 "(err=%lu), next at +%lums",
                                 (unsigned long) ch->retry_attempts,
                                 ch->name,
                                 (unsigned long) ch->last_error,
                                 (unsigned long) (ch->next_retry_deadline - now));
                }
                else {
                    flb_plg_error(ctx->ins,
                                  "reconnect exhausted for '%s' "
                                  "(last err=%lu)",
                                  ch->name,
                                  (unsigned long) ch->last_error);
                    if (ch->subscription) {
                        EvtClose(ch->subscription);
                        ch->subscription = NULL;
                    }
                    if (ch->remote) {
                        EvtClose(ch->remote);
                        ch->remote = NULL;
                    }
                    if (ch->signal_event) {
                        CloseHandle(ch->signal_event);
                        ch->signal_event = NULL;
                    }
                    ch->reconnect_needed = FALSE;
                }
            }
        }
    }
    return 0;
}

/*
 * Open multiple channels at once. The return value is a linked
 * list of winevtlog_channel objects.
 *
 * "channels" are comma-separated names like "Setup,Security".
 */
struct mk_list *winevtlog_open_all(const char *channels, struct winevtlog_config *ctx)
{
    char *tmp;
    char *channel;
    char *state;
    int ret;
    flb_sds_t channel_query;
    struct winevtlog_channel *ch;
    struct mk_list *list;

    tmp = flb_strdup(channels);
    if (!tmp) {
        flb_errno();
        return NULL;
    }

    list = flb_malloc(sizeof(struct mk_list));
    if (!list) {
        flb_errno();
        flb_free(tmp);
        return NULL;
    }
    mk_list_init(list);

    channel = strtok_s(tmp , ",", &state);
    while (channel) {
        channel = trim_spaces(channel);
        ret = query_for_channel(ctx->event_query, channel, &channel_query);
        if (ret == 1) {
            flb_plg_debug(ctx->ins,
                          "channel '%s' is not selected by the structured query",
                          channel);
            channel = strtok_s(NULL, ",", &state);
            continue;
        }
        else if (ret != 0) {
            flb_plg_error(ctx->ins,
                          "could not create the event query for channel '%s'",
                          channel);
            flb_free(tmp);
            winevtlog_close_all(list);
            return NULL;
        }

        ch = winevtlog_subscribe(channel, ctx, NULL, channel_query,
                                 ctx->session);
        flb_sds_destroy(channel_query);
        if (ch) {
            mk_list_add(&ch->_head, list);
        }
        else {
            if (ctx->ignore_missing_channels) {
                flb_debug("[in_winevtlog] channel '%s' does not exist", channel);
            }
            else {
                flb_free(tmp);
                winevtlog_close_all(list);
                return NULL;
            }
        }
        channel = strtok_s(NULL, ",", &state);
    }

    if (mk_list_size(list) == 0) {
        flb_free(tmp);
        if (ctx->ignore_missing_channels) {
            /*
             * All channels are missing but tolerated: return the empty
             * list so the caller can iterate it safely on collect/exit.
             */
            return list;
        }
        winevtlog_close_all(list);
        return NULL;
    }

    flb_free(tmp);
    return list;
}

void winevtlog_close_all(struct mk_list *list)
{
    struct winevtlog_channel *ch;
    struct mk_list *head;
    struct mk_list *tmp;

    if (!list) {
        return;
    }

    mk_list_foreach_safe(head, tmp, list) {
        ch = mk_list_entry(head, struct winevtlog_channel, _head);
        mk_list_del(&ch->_head);
        winevtlog_close(ch);
    }
    flb_free(list);
}

static wchar_t* convert_str(char *str)
{
    int size = 0;
    wchar_t *buf = NULL;

    if (str == NULL) {
        return NULL;
    }

    size = MultiByteToWideChar(CP_UTF8, 0, str, -1, NULL, 0);
    if (size == 0) {
        return NULL;
    }

    buf = flb_malloc(sizeof(WCHAR) * size);
    if (buf == NULL) {
        flb_errno();
        return NULL;
    }
    size = MultiByteToWideChar(CP_UTF8, 0, str, -1, buf, size);
    if (size == 0) {
        flb_free(buf);
        return NULL;
    }

    return buf;
}

static char* convert_wstr(wchar_t *wstr, UINT codePage)
{
    int size = 0;
    char *buf = NULL;

    size = WideCharToMultiByte(codePage, 0, wstr, -1, NULL, 0, NULL, NULL);
    if (size == 0) {
        return NULL;
    }

    buf = flb_malloc(size);
    if (buf == NULL) {
        flb_errno();
        return NULL;
    }
    size = WideCharToMultiByte(codePage, 0, wstr, -1, buf, size, NULL, NULL);
    if (size == 0) {
        flb_free(buf);
        return NULL;
    }

    return buf;
}

static void winevtlog_remove_extended_prefix(PWSTR path)
{
    size_t len;

    if (path == NULL) {
        return;
    }

    len = wcslen(path);
    if (len >= 8 && _wcsnicmp(path, L"\\\\?\\UNC\\", 8) == 0) {
        memmove(path + 2, path + 8, (len - 7) * sizeof(WCHAR));
        path[0] = L'\\';
        path[1] = L'\\';
    }
    else if (len >= 4 && wcsncmp(path, L"\\\\?\\", 4) == 0) {
        memmove(path, path + 4, (len - 3) * sizeof(WCHAR));
    }
}

static PWSTR winevtlog_resolve_handle_path(LPCWSTR target)
{
    HANDLE h;
    DWORD needed;
    DWORD written;
    PWSTR buf;

    h = CreateFileW(target,
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return NULL;
    }

    needed = GetFinalPathNameByHandleW(h, NULL, 0, FILE_NAME_NORMALIZED);
    if (needed == 0) {
        CloseHandle(h);
        return NULL;
    }

    buf = flb_calloc(needed + 1, sizeof(WCHAR));
    if (buf == NULL) {
        flb_errno();
        CloseHandle(h);
        return NULL;
    }

    written = GetFinalPathNameByHandleW(h, buf, needed + 1,
                                        FILE_NAME_NORMALIZED);
    CloseHandle(h);
    if (written == 0 || written > needed) {
        flb_free(buf);
        return NULL;
    }

    winevtlog_remove_extended_prefix(buf);
    return buf;
}

struct winevtlog_file_id {
    int kind;
    ULONGLONG volume_serial;
    BYTE id_bytes[16];
};

static int winevtlog_get_file_id(const char *path,
                                 struct winevtlog_file_id *out_id)
{
    PWSTR wide_path;
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION bhfi;
#if defined(_WIN32_WINNT) && (_WIN32_WINNT >= 0x0602)
    FILE_ID_INFO id_info;
#endif

    if (path == NULL || path[0] == '\0' || out_id == NULL) {
        return FLB_FALSE;
    }
    if (strcmp(path, ":memory:") == 0 || strncmp(path, "file:", 5) == 0) {
        return FLB_FALSE;
    }

    wide_path = convert_str((char *) path);
    if (wide_path == NULL) {
        return FLB_FALSE;
    }

    h = CreateFileW(wide_path,
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    NULL);
    flb_free(wide_path);
    if (h == INVALID_HANDLE_VALUE) {
        return FLB_FALSE;
    }

    memset(out_id, 0, sizeof(*out_id));

#if defined(_WIN32_WINNT) && (_WIN32_WINNT >= 0x0602)
    if (GetFileInformationByHandleEx(h, FileIdInfo,
                                     &id_info, sizeof(id_info))) {
        CloseHandle(h);
        out_id->kind = 1;
        out_id->volume_serial = id_info.VolumeSerialNumber;
        memcpy(out_id->id_bytes, &id_info.FileId, sizeof(out_id->id_bytes));
        return FLB_TRUE;
    }
#endif

    if (GetFileInformationByHandle(h, &bhfi) &&
        (bhfi.nFileIndexHigh != 0 || bhfi.nFileIndexLow != 0)) {
        CloseHandle(h);
        out_id->kind = 2;
        out_id->volume_serial = (ULONGLONG) bhfi.dwVolumeSerialNumber;
        memcpy(out_id->id_bytes, &bhfi.nFileIndexLow, sizeof(DWORD));
        memcpy(out_id->id_bytes + sizeof(DWORD),
               &bhfi.nFileIndexHigh, sizeof(DWORD));
        return FLB_TRUE;
    }

    CloseHandle(h);
    return FLB_FALSE;
}

static int winevtlog_same_file_id(const struct winevtlog_file_id *a,
                                  const struct winevtlog_file_id *b)
{
    if (a == NULL || b == NULL || a->kind == 0 || a->kind != b->kind) {
        return FLB_FALSE;
    }
    if (a->volume_serial != b->volume_serial) {
        return FLB_FALSE;
    }
    return (memcmp(a->id_bytes, b->id_bytes, sizeof(a->id_bytes)) == 0) ?
           FLB_TRUE : FLB_FALSE;
}

char *winevtlog_normalize_db_path(const char *path)
{
    PWSTR wide_in = NULL;
    PWSTR wide_full = NULL;
    PWSTR resolved = NULL;
    PWSTR resolved_parent = NULL;
    PWSTR sep = NULL;
    PWSTR combined = NULL;
    DWORD full_len;
    DWORD full_ret;
    size_t parent_len;
    size_t leaf_len;
    char *utf8_out = NULL;

    if (path == NULL || path[0] == '\0') {
        return NULL;
    }

    if (strcmp(path, ":memory:") == 0 || strncmp(path, "file:", 5) == 0) {
        return flb_strdup(path);
    }

    wide_in = convert_str((char *) path);
    if (wide_in == NULL) {
        return flb_strdup(path);
    }

    full_len = GetFullPathNameW(wide_in, 0, NULL, NULL);
    if (full_len == 0) {
        flb_free(wide_in);
        return flb_strdup(path);
    }

    wide_full = flb_calloc(full_len + 1, sizeof(WCHAR));
    if (wide_full == NULL) {
        flb_errno();
        flb_free(wide_in);
        return NULL;
    }

    full_ret = GetFullPathNameW(wide_in, full_len + 1, wide_full, NULL);
    flb_free(wide_in);
    if (full_ret == 0 || full_ret > full_len) {
        flb_free(wide_full);
        return flb_strdup(path);
    }

    winevtlog_remove_extended_prefix(wide_full);
    resolved = winevtlog_resolve_handle_path(wide_full);
    if (resolved == NULL) {
        sep = wcsrchr(wide_full, L'\\');
        if (sep != NULL && sep > wide_full) {
            PWSTR parent_copy;
            size_t dir_chars = (size_t) (sep - wide_full);

            if (dir_chars == 2 && wide_full[1] == L':') {
                dir_chars = 3;
            }

            parent_copy = flb_calloc(dir_chars + 1, sizeof(WCHAR));
            if (parent_copy != NULL) {
                memcpy(parent_copy, wide_full, dir_chars * sizeof(WCHAR));
                parent_copy[dir_chars] = L'\0';
                resolved_parent = winevtlog_resolve_handle_path(parent_copy);
                flb_free(parent_copy);
            }

            if (resolved_parent != NULL) {
                parent_len = wcslen(resolved_parent);
                while (parent_len > 0 &&
                       resolved_parent[parent_len - 1] == L'\\') {
                    resolved_parent[parent_len - 1] = L'\0';
                    parent_len--;
                }
                leaf_len = wcslen(sep + 1);
                combined = flb_calloc(parent_len + 1 + leaf_len + 1,
                                      sizeof(WCHAR));
                if (combined != NULL) {
                    memcpy(combined, resolved_parent,
                           parent_len * sizeof(WCHAR));
                    combined[parent_len] = L'\\';
                    memcpy(combined + parent_len + 1, sep + 1,
                           (leaf_len + 1) * sizeof(WCHAR));
                    resolved = combined;
                }
                flb_free(resolved_parent);
            }
        }
    }

    if (resolved != NULL) {
        flb_free(wide_full);
        wide_full = resolved;
    }

    if (wide_full[0] >= L'a' && wide_full[0] <= L'z' &&
        wide_full[1] == L':') {
        wide_full[0] = (WCHAR) (wide_full[0] - L'a' + L'A');
    }

    utf8_out = convert_wstr(wide_full, CP_UTF8);
    flb_free(wide_full);

    return utf8_out;
}

struct flb_sqldb *winevtlog_open_sqldb(const char *path,
                                       const char *desc,
                                       struct flb_config *config)
{
    char *resolved_path;
    const char *open_path;
    struct mk_list *head;
    struct flb_sqldb *db_temp;
    struct flb_sqldb *db;
    struct winevtlog_file_id target_id;
    struct winevtlog_file_id existing_id;

    resolved_path = winevtlog_normalize_db_path(path);
    open_path = resolved_path ? resolved_path : path;

    if (config != NULL &&
        winevtlog_get_file_id(open_path, &target_id) == FLB_TRUE) {
        mk_list_foreach(head, &config->sqldb_list) {
            db_temp = mk_list_entry(head, struct flb_sqldb, _head);
            if (db_temp->shared == FLB_TRUE || db_temp->closed == FLB_TRUE ||
                db_temp->path == NULL) {
                continue;
            }
            if (winevtlog_get_file_id(db_temp->path, &existing_id) == FLB_TRUE &&
                winevtlog_same_file_id(&target_id, &existing_id) == FLB_TRUE) {
                open_path = db_temp->path;
                break;
            }
        }
    }

    db = flb_sqldb_open(open_path, desc, config);
    if (resolved_path != NULL) {
        flb_free(resolved_path);
    }

    return db;
}

static char *winevtlog_normalize_channel_key(const char *channel_name)
{
    PWSTR wide_name;
    char *norm_utf8;

    if (channel_name == NULL) {
        return NULL;
    }

    wide_name = convert_str((char *) channel_name);
    if (wide_name == NULL) {
        return flb_strdup(channel_name);
    }

    _wcslwr(wide_name);
    norm_utf8 = convert_wstr(wide_name, CP_UTF8);
    flb_free(wide_name);

    if (norm_utf8 == NULL) {
        return flb_strdup(channel_name);
    }

    return norm_utf8;
}

static int winevtlog_channel_names_equal(const char *a, const char *b)
{
    int eq;
    PWSTR wa;
    PWSTR wb;

    if (a == NULL || b == NULL) {
        return FLB_FALSE;
    }
    if (strcmp(a, b) == 0) {
        return FLB_TRUE;
    }

    wa = convert_str((char *) a);
    wb = convert_str((char *) b);
    if (wa != NULL && wb != NULL) {
        eq = (_wcsicmp(wa, wb) == 0) ? FLB_TRUE : FLB_FALSE;
    }
    else {
        eq = (_stricmp(a, b) == 0) ? FLB_TRUE : FLB_FALSE;
    }

    if (wa != NULL) {
        flb_free(wa);
    }
    if (wb != NULL) {
        flb_free(wb);
    }
    return eq;
}

int winevtlog_sqlite_claim_channel(struct winevtlog_channel *ch,
                                   struct winevtlog_config *ctx,
                                   struct flb_sqldb *db)
{
    int ret;
    int ext_ret;
    const char *errmsg;
    char *claim_key;
    sqlite3_stmt *stmt = NULL;

    claim_key = winevtlog_normalize_channel_key(ch->name);
    if (claim_key == NULL) {
        return -1;
    }

    if (flb_sqldb_lock(db) != 0) {
        flb_plg_error(ctx->ins, "failed to lock database for '%s'", ch->name);
        flb_free(claim_key);
        return -1;
    }

    ret = sqlite3_prepare_v2(db->handler, SQL_CLAIM_ACTIVE_CHANNEL,
                             -1, &stmt, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins,
                      "failed preparing active-channel claim for '%s': %s",
                      ch->name, sqlite3_errmsg(db->handler));
        flb_sqldb_unlock(db);
        flb_free(claim_key);
        return -1;
    }

    sqlite3_bind_text(stmt, 1, claim_key, -1, SQLITE_STATIC);
    ret = sqlite3_step(stmt);
    ext_ret = sqlite3_extended_errcode(db->handler);
    if (ret != SQLITE_DONE && ret != SQLITE_CONSTRAINT &&
        (ext_ret & 0xFF) != SQLITE_CONSTRAINT) {
        errmsg = sqlite3_errmsg(db->handler);
        flb_plg_error(ctx->ins,
                      "failed inserting active-channel claim for '%s' "
                      "(rc=%d): %s",
                      ch->name, ret, errmsg ? errmsg : "unknown error");
        sqlite3_finalize(stmt);
        flb_sqldb_unlock(db);
        flb_free(claim_key);
        return -1;
    }

    sqlite3_finalize(stmt);
    flb_sqldb_unlock(db);
    flb_free(claim_key);

    if (ret != SQLITE_DONE) {
        flb_plg_error(ctx->ins,
                      "channel '%s' is already subscribed using the same "
                      "SQLite database",
                      ch->name);
        return -1;
    }

    ch->db_claimed = FLB_TRUE;
    return 0;
}

int winevtlog_sqlite_release_channel(struct winevtlog_channel *ch,
                                     struct winevtlog_config *ctx,
                                     struct flb_sqldb *db)
{
    int ret;
    int step_ret;
    char *claim_key;
    sqlite3_stmt *stmt = NULL;

    if (ch == NULL || db == NULL || ch->db_claimed != FLB_TRUE) {
        return 0;
    }

    claim_key = winevtlog_normalize_channel_key(ch->name);
    if (claim_key == NULL) {
        return -1;
    }

    if (flb_sqldb_lock(db) != 0) {
        if (ctx != NULL && ctx->ins != NULL) {
            flb_plg_error(ctx->ins,
                          "failed to lock database while releasing '%s'",
                          ch->name);
        }
        flb_free(claim_key);
        return -1;
    }

    ret = sqlite3_prepare_v2(db->handler, SQL_RELEASE_ACTIVE_CHANNEL,
                             -1, &stmt, NULL);
    if (ret != SQLITE_OK) {
        if (ctx != NULL && ctx->ins != NULL) {
            flb_plg_error(ctx->ins,
                          "failed preparing active-channel release for '%s': %s",
                          ch->name, sqlite3_errmsg(db->handler));
        }
        flb_sqldb_unlock(db);
        flb_free(claim_key);
        return -1;
    }

    sqlite3_bind_text(stmt, 1, claim_key, -1, SQLITE_STATIC);
    step_ret = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    flb_sqldb_unlock(db);
    flb_free(claim_key);

    if (step_ret != SQLITE_DONE) {
        if (ctx != NULL && ctx->ins != NULL) {
            flb_plg_error(ctx->ins,
                          "failed releasing active-channel claim for '%s' (rc=%d)",
                          ch->name, step_ret);
        }
        return -1;
    }

    ch->db_claimed = FLB_FALSE;
    return 0;
}

/*
 * Load the bookmark from SQLite DB.
 */
int winevtlog_sqlite_load(struct winevtlog_channel *ch,
                          struct winevtlog_config *ctx,
                          struct flb_sqldb *db)
{
    int ret;
    int found = FLB_FALSE;
    int best_exact = FLB_FALSE;
    int is_exact;
    unsigned int row_updated;
    unsigned int row_created;
    unsigned int time_updated = 0;
    unsigned int time_created = 0;
    const unsigned char *col_name = NULL;
    const unsigned char *col_xml = NULL;
    char *bookmark_xml_utf8 = NULL;
    char *dup_xml = NULL;
    sqlite3_stmt *stmt = NULL;
    EVT_HANDLE bookmark = NULL;
    PWSTR bookmark_xml = NULL;
    struct winevtlog_channel *re_ch = NULL;

    if (flb_sqldb_lock(db) != 0) {
        flb_plg_error(ctx->ins, "failed to lock database for '%s'", ch->name);
        return -1;
    }

    /*
     * Inspect all rows matching the Windows channel name case-insensitively
     * and choose the most recently updated checkpoint (preferring an exact
     * spelling match on timestamp ties) while preserving the earliest created
     * timestamp across legacy spellings.
     */
    ret = sqlite3_prepare_v2(db->handler, SQL_LIST_CHANNELS, -1, &stmt, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "failed preparing SQL_LIST_CHANNELS for '%s': %s",
                      ch->name, sqlite3_errmsg(db->handler));
        flb_sqldb_unlock(db);
        return -1;
    }

    while ((ret = sqlite3_step(stmt)) == SQLITE_ROW) {
        col_name = sqlite3_column_text(stmt, 0);
        if (col_name == NULL ||
            winevtlog_channel_names_equal((const char *) col_name,
                                          ch->name) != FLB_TRUE) {
            continue;
        }

        row_updated = (unsigned int) sqlite3_column_int64(stmt, 2);
        row_created = (unsigned int) sqlite3_column_int64(stmt, 3);
        is_exact = (strcmp((const char *) col_name, ch->name) == 0) ?
                   FLB_TRUE : FLB_FALSE;

        if (row_created > 0 &&
            (time_created == 0 || row_created < time_created)) {
            time_created = row_created;
        }

        if (found == FLB_FALSE ||
            row_updated > time_updated ||
            (row_updated == time_updated &&
             is_exact == FLB_TRUE && best_exact == FLB_FALSE)) {
            dup_xml = NULL;
            col_xml = sqlite3_column_text(stmt, 1);
            if (col_xml != NULL) {
                dup_xml = flb_strdup((const char *) col_xml);
                if (dup_xml == NULL) {
                    flb_errno();
                    sqlite3_finalize(stmt);
                    flb_sqldb_unlock(db);
                    if (bookmark_xml_utf8 != NULL) {
                        flb_free(bookmark_xml_utf8);
                    }
                    return -1;
                }
            }
            if (bookmark_xml_utf8 != NULL) {
                flb_free(bookmark_xml_utf8);
            }
            bookmark_xml_utf8 = dup_xml;
            time_updated = row_updated;
            best_exact = is_exact;
            found = FLB_TRUE;
        }
    }

    if (ret != SQLITE_DONE) {
        flb_plg_error(ctx->ins, "failed querying channel '%s': %s",
                      ch->name, sqlite3_errmsg(db->handler));
        sqlite3_finalize(stmt);
        flb_sqldb_unlock(db);
        if (bookmark_xml_utf8 != NULL) {
            flb_free(bookmark_xml_utf8);
        }
        return -1;
    }

    sqlite3_finalize(stmt);
    stmt = NULL;
    flb_sqldb_unlock(db);

    if (time_created) {
        ch->time_created = time_created;
    }
    if (time_updated) {
        ch->time_updated = time_updated;
    }

    if (found == FLB_TRUE && bookmark_xml_utf8 != NULL) {
        bookmark_xml = convert_str(bookmark_xml_utf8);
        if (bookmark_xml) {
            bookmark = EvtCreateBookmark(bookmark_xml);
            if (bookmark) {
                re_ch = winevtlog_subscribe(ch->name, ctx, bookmark,
                                            ch->query, ch->session);
                if (re_ch != NULL) {
                    close_handles(ch);

                    ch->bookmark = re_ch->bookmark;
                    ch->has_bookmark = re_ch->has_bookmark;
                    ch->subscription = re_ch->subscription;
                    ch->signal_event = re_ch->signal_event;
                    ch->remote = re_ch->remote;
                    ch->session = re_ch->session;
                    ch->last_pull_tick = 0;

                    if (ch->has_bookmark == FLB_TRUE) {
                        if (ch->saved_bookmark_xml != NULL) {
                            flb_free(ch->saved_bookmark_xml);
                        }
                        ch->saved_bookmark_xml = bookmark_xml_utf8;
                        bookmark_xml_utf8 = NULL;
                        ch->saved_time_updated = time_updated;
                    }

                    flb_free(re_ch->name);
                    if (re_ch->query != NULL) {
                        flb_free(re_ch->query);
                    }
                    flb_free(re_ch);
                }
                else {
                    EvtClose(bookmark);
                    flb_plg_error(ctx->ins,
                                  "Failed to subscribe with bookmark XML: %s",
                                  bookmark_xml_utf8);
                    if (ch->bookmark == NULL) {
                        ch->bookmark = EvtCreateBookmark(NULL);
                        ch->has_bookmark = FLB_FALSE;
                    }
                }
            }
            else {
                flb_plg_error(ctx->ins,
                              "Failed to load bookmark XML with %lu",
                              (unsigned long) GetLastError());
                if (ch->bookmark == NULL) {
                    ch->bookmark = EvtCreateBookmark(NULL);
                    ch->has_bookmark = FLB_FALSE;
                }
            }
            flb_free(bookmark_xml);
        }
    }

    if (bookmark_xml_utf8 != NULL) {
        flb_free(bookmark_xml_utf8);
    }

    return 0;
}

int winevtlog_snapshot_checkpoint(struct winevtlog_channel *ch,
                                  struct winevtlog_config *ctx)
{
    PWSTR wide_bookmark_xml;
    char *bookmark_xml;
    unsigned int used_size = 0;

    if (ch == NULL || ch->bookmark == NULL || ch->has_bookmark != FLB_TRUE) {
        return -1;
    }

    wide_bookmark_xml = render_event(ch->bookmark, EvtRenderBookmark,
                                     &used_size);
    if (wide_bookmark_xml == NULL) {
        if (ctx != NULL && ctx->ins != NULL) {
            flb_plg_error(ctx->ins, "failed to render bookmark with %lu",
                          (unsigned long) GetLastError());
        }
        return -1;
    }

    bookmark_xml = convert_wstr(wide_bookmark_xml, CP_UTF8);
    flb_free(wide_bookmark_xml);
    if (bookmark_xml == NULL) {
        if (ctx != NULL && ctx->ins != NULL) {
            flb_plg_error(ctx->ins, "failed to convert Wider string with %lu",
                          (unsigned long) GetLastError());
        }
        return -1;
    }

    if (ch->saved_bookmark_xml != NULL) {
        flb_free(ch->saved_bookmark_xml);
    }
    ch->saved_bookmark_xml = bookmark_xml;
    ch->time_updated = (unsigned int) time(NULL);
    ch->saved_time_updated = ch->time_updated;
    ch->bookmark_dirty = FLB_FALSE;

    return 0;
}

static void winevtlog_free_legacy_names(char **names, size_t count)
{
    size_t i;

    if (names == NULL) {
        return;
    }
    for (i = 0; i < count; i++) {
        if (names[i] != NULL) {
            flb_free(names[i]);
        }
    }
    flb_free(names);
}

static void winevtlog_rollback_savepoint(sqlite3 *sdb)
{
    sqlite3_exec(sdb,
                 "ROLLBACK TO SAVEPOINT winevtlog_save;"
                 "RELEASE SAVEPOINT winevtlog_save;",
                 NULL, NULL, NULL);
}

/*
 * Save the bookmark into SQLite DB.
 */
int winevtlog_sqlite_save(struct winevtlog_channel *ch,
                          struct winevtlog_config *ctx,
                          struct flb_sqldb *db)
{
    int ret;
    size_t i;
    size_t legacy_count = 0;
    size_t legacy_cap = 0;
    char **legacy_names = NULL;
    char **grown_names = NULL;
    char *dup_name = NULL;
    sqlite3_stmt *stmt = NULL;
    sqlite3_stmt *list_stmt = NULL;
    sqlite3_stmt *del_stmt = NULL;
    const unsigned char *col_name = NULL;
    PWSTR wide_bookmark_xml = NULL;
    char *owned_bookmark_xml = NULL;
    const char *bookmark_xml = NULL;
    unsigned int used_size = 0;
    unsigned int row_created = 0;
    unsigned int created_ts = 0;
    unsigned int updated_ts = 0;

    if (ch->saved_bookmark_xml != NULL) {
        bookmark_xml = ch->saved_bookmark_xml;
        updated_ts = ch->saved_time_updated ? ch->saved_time_updated :
                     ch->time_updated;
    }
    else {
        wide_bookmark_xml = render_event(ch->bookmark, EvtRenderBookmark,
                                         &used_size);
        if (wide_bookmark_xml == NULL) {
            flb_plg_error(ctx->ins, "failed to render bookmark with %lu",
                          (unsigned long) GetLastError());
            return -1;
        }

        owned_bookmark_xml = convert_wstr(wide_bookmark_xml, CP_UTF8);
        flb_free(wide_bookmark_xml);
        if (owned_bookmark_xml == NULL) {
            flb_plg_error(ctx->ins, "failed to convert Wider string with %lu",
                          (unsigned long) GetLastError());
            return -1;
        }
        bookmark_xml = owned_bookmark_xml;
        updated_ts = ch->time_updated;
    }

    if (flb_sqldb_lock(db) != 0) {
        flb_plg_error(ctx->ins, "failed to lock database for '%s'", ch->name);
        if (owned_bookmark_xml != NULL) {
            flb_free(owned_bookmark_xml);
        }
        return -1;
    }

    if (sqlite3_exec(db->handler, "SAVEPOINT winevtlog_save;",
                     NULL, NULL, NULL) != SQLITE_OK) {
        flb_plg_error(ctx->ins, "failed starting savepoint for '%s': %s",
                      ch->name, sqlite3_errmsg(db->handler));
        flb_sqldb_unlock(db);
        if (owned_bookmark_xml != NULL) {
            flb_free(owned_bookmark_xml);
        }
        return -1;
    }

    /*
     * Consolidate every differently-cased legacy row for the same Windows
     * channel inside the savepoint so saved positions stay unified across
     * casing changes.
     */
    ret = sqlite3_prepare_v2(db->handler, SQL_LIST_CHANNELS, -1,
                             &list_stmt, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "failed preparing SQL_LIST_CHANNELS for '%s': %s",
                      ch->name, sqlite3_errmsg(db->handler));
        winevtlog_rollback_savepoint(db->handler);
        flb_sqldb_unlock(db);
        if (owned_bookmark_xml != NULL) {
            flb_free(owned_bookmark_xml);
        }
        return -1;
    }

    while ((ret = sqlite3_step(list_stmt)) == SQLITE_ROW) {
        col_name = sqlite3_column_text(list_stmt, 0);
        if (col_name == NULL ||
            winevtlog_channel_names_equal((const char *) col_name,
                                          ch->name) != FLB_TRUE) {
            continue;
        }

        row_created = (unsigned int) sqlite3_column_int64(list_stmt, 3);
        if (row_created > 0 &&
            (created_ts == 0 || row_created < created_ts)) {
            created_ts = row_created;
        }

        if (strcmp((const char *) col_name, ch->name) != 0) {
            if (legacy_count == legacy_cap) {
                size_t next_cap = (legacy_cap == 0) ? 4 : (legacy_cap * 2);

                grown_names = flb_realloc(legacy_names,
                                          next_cap * sizeof(char *));
                if (grown_names == NULL) {
                    flb_errno();
                    sqlite3_finalize(list_stmt);
                    winevtlog_free_legacy_names(legacy_names, legacy_count);
                    winevtlog_rollback_savepoint(db->handler);
                    flb_sqldb_unlock(db);
                    if (owned_bookmark_xml != NULL) {
                        flb_free(owned_bookmark_xml);
                    }
                    return -1;
                }
                legacy_names = grown_names;
                legacy_cap = next_cap;
            }

            dup_name = flb_strdup((const char *) col_name);
            if (dup_name == NULL) {
                flb_errno();
                sqlite3_finalize(list_stmt);
                winevtlog_free_legacy_names(legacy_names, legacy_count);
                winevtlog_rollback_savepoint(db->handler);
                flb_sqldb_unlock(db);
                if (owned_bookmark_xml != NULL) {
                    flb_free(owned_bookmark_xml);
                }
                return -1;
            }
            legacy_names[legacy_count++] = dup_name;
        }
    }

    if (ret != SQLITE_DONE) {
        flb_plg_error(ctx->ins, "failed listing legacy rows for '%s': %s",
                      ch->name, sqlite3_errmsg(db->handler));
        sqlite3_finalize(list_stmt);
        winevtlog_free_legacy_names(legacy_names, legacy_count);
        winevtlog_rollback_savepoint(db->handler);
        flb_sqldb_unlock(db);
        if (owned_bookmark_xml != NULL) {
            flb_free(owned_bookmark_xml);
        }
        return -1;
    }
    sqlite3_finalize(list_stmt);

    for (i = 0; i < legacy_count; i++) {
        ret = sqlite3_prepare_v2(db->handler, SQL_DELETE_CHANNEL, -1,
                                 &del_stmt, NULL);
        if (ret != SQLITE_OK) {
            flb_plg_error(ctx->ins,
                          "failed preparing legacy row delete for '%s': %s",
                          legacy_names[i], sqlite3_errmsg(db->handler));
            winevtlog_free_legacy_names(legacy_names, legacy_count);
            winevtlog_rollback_savepoint(db->handler);
            flb_sqldb_unlock(db);
            if (owned_bookmark_xml != NULL) {
                flb_free(owned_bookmark_xml);
            }
            return -1;
        }

        sqlite3_bind_text(del_stmt, 1, legacy_names[i], -1, SQLITE_STATIC);
        ret = sqlite3_step(del_stmt);
        sqlite3_finalize(del_stmt);
        if (ret != SQLITE_DONE) {
            flb_plg_error(ctx->ins,
                          "failed deleting legacy row '%s' (rc=%d)",
                          legacy_names[i], ret);
            winevtlog_free_legacy_names(legacy_names, legacy_count);
            winevtlog_rollback_savepoint(db->handler);
            flb_sqldb_unlock(db);
            if (owned_bookmark_xml != NULL) {
                flb_free(owned_bookmark_xml);
            }
            return -1;
        }
    }
    winevtlog_free_legacy_names(legacy_names, legacy_count);

    ret = sqlite3_prepare_v2(db->handler, SQL_UPDATE_CHANNEL, -1, &stmt, NULL);
    if (ret != SQLITE_OK) {
        flb_plg_error(ctx->ins, "failed preparing SQL_UPDATE_CHANNEL for '%s': %s",
                      ch->name, sqlite3_errmsg(db->handler));
        winevtlog_rollback_savepoint(db->handler);
        flb_sqldb_unlock(db);
        if (owned_bookmark_xml != NULL) {
            flb_free(owned_bookmark_xml);
        }
        return -1;
    }

    if (created_ts == 0) {
        created_ts = ch->time_created ? ch->time_created :
                     (unsigned int) time(NULL);
    }

    sqlite3_bind_text(stmt, 1, ch->name, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, bookmark_xml, -1, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64) updated_ts);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64) created_ts);

    ret = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (ret != SQLITE_DONE) {
        flb_plg_error(ctx->ins, "failed to save db for '%s' (rc=%d)",
                      ch->name, ret);
        winevtlog_rollback_savepoint(db->handler);
        flb_sqldb_unlock(db);
        if (owned_bookmark_xml != NULL) {
            flb_free(owned_bookmark_xml);
        }
        return -1;
    }

    if (sqlite3_exec(db->handler, "RELEASE SAVEPOINT winevtlog_save;",
                     NULL, NULL, NULL) != SQLITE_OK) {
        flb_plg_error(ctx->ins, "failed releasing savepoint for '%s': %s",
                      ch->name, sqlite3_errmsg(db->handler));
        winevtlog_rollback_savepoint(db->handler);
        flb_sqldb_unlock(db);
        if (owned_bookmark_xml != NULL) {
            flb_free(owned_bookmark_xml);
        }
        return -1;
    }

    ch->time_created = created_ts;
    flb_sqldb_unlock(db);
    if (owned_bookmark_xml != NULL) {
        flb_free(owned_bookmark_xml);
    }

    return 0;
}
