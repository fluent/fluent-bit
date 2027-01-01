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

#if defined(FLB_SYSTEM_LINUX) && !defined(_LARGEFILE64_SOURCE)
#define _LARGEFILE64_SOURCE
#endif

#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_config_format.h>
#include <fluent-bit/flb_sds.h>
#include <fluent-bit/flb_str.h>
#include <fluent-bit/flb_log.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_slist.h>
#include <fluent-bit/flb_env.h>
#include <fluent-bit/flb_utils.h>

#include <cfl/cfl.h>
#include <cfl/cfl_sds.h>
#include <cfl/cfl_variant.h>
#include <cfl/cfl_kvlist.h>

#include <yaml.h>

#include <ctype.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/stat.h>
#ifndef _MSC_VER
#include <glob.h>
#endif

#ifdef FLB_SYSTEM_WINDOWS
#include <Windows.h>
#include <io.h>
#include <strsafe.h>
#define PATH_MAX MAX_PATH
#endif

#include <stdio.h>
#include <stdlib.h>

#define FLB_CF_YAML_MAX_INCLUDE_DEPTH 256

enum section {
    SECTION_ENV,
    SECTION_INCLUDE,
    SECTION_SERVICE,
    SECTION_PIPELINE,
    SECTION_CUSTOM,
    SECTION_INPUT,
    SECTION_FILTER,
    SECTION_OUTPUT,
    SECTION_PROCESSOR,
    SECTION_PARSER,
    SECTION_MULTILINE_PARSER,
    SECTION_MULTILINE_PARSER_RULE,
    SECTION_STREAM_PROCESSOR,
    SECTION_PLUGINS,
    SECTION_UPSTREAM_SERVERS,
    SECTION_EXTENSIONS,
    SECTION_OTHER,
};

static char *section_names[] = {
    "env",
    "include",
    "service",
    "pipeline",
    "custom",
    "input",
    "filter",
    "output",
    "processor",
    "parser",
    "multiline_parser",
    "multiline_parser_rule",
    "stream_processor",
    "plugins",
    "upstream_servers",
    "extensions",
    "other"
};

struct file_identity {
    uint64_t device;
    uint64_t inode;
#ifdef FLB_SYSTEM_WINDOWS
    FILE_ID_INFO windows_identity;
    int has_windows_identity;
#endif
};

struct file_state {
    int yaml_1_2;
    int overlay_root;
    struct mk_list overlays;
    flb_sds_t name;                /* borrowed file name */
    flb_sds_t path;                /* borrowed include directory */

    /* Relative includes make the containing directory part of the parse identity. */
    struct file_identity identity;
    struct file_identity directory_identity;
    char *directory_context;       /* path preserves mount and junction context */
    struct file_state *include_parent;

    /* parent file state */
    struct file_state *parent;
};

struct local_ctx {
    int level;                     /* inclusion level */

    struct cfl_list states;

    struct mk_list includes;
    size_t overlay_count;

    int service_set;
    struct yaml_composition *composition;
    const char *event_file;
};

/* yaml_* functions return 1 on success and 0 on failure. */
enum status {
    YAML_SUCCESS = 1,
    YAML_FAILURE = 0
};

enum state {
    STATE_START,           /* start state */
    STATE_STREAM,          /* start/end stream */
    STATE_DOCUMENT,        /* start/end document */

    STATE_SECTION,         /* top level */
    STATE_SECTION_KEY,
    STATE_SECTION_VAL,

    STATE_SERVICE,         /* 'service' section */
    STATE_INCLUDE,         /* 'includes' section */
    STATE_EXTENSIONS,      /* 'extensions' section */
    STATE_OTHER,           /* any other unknown section */

    STATE_CUSTOM,          /* custom plugins */
    STATE_PIPELINE,        /* pipeline groups customs inputs, filters and outputs */

    STATE_PLUGIN_INPUT,    /* input plugins section */
    STATE_PLUGIN_FILTER,   /* filter plugins section */
    STATE_PLUGIN_OUTPUT,   /* output plugins section */

    STATE_PLUGIN_START,
    STATE_PLUGIN_KEY,
    STATE_PLUGIN_VAL,
    STATE_PLUGIN_VAL_LIST,
    STATE_PLUGIN_VARIANT,

    STATE_GROUP_KEY,
    STATE_GROUP_VAL,

    STATE_INPUT_PROCESSORS,
    STATE_INPUT_PROCESSOR,

    /* Parser */
    STATE_PARSER,           /* parser section */
    STATE_PARSER_ENTRY,     /* a parser definition */
    STATE_PARSER_KEY,       /* reading a key inside a parser */
    STATE_PARSER_VALUE,     /* reading a value inside a parser */

    /* Multiline Parser */
    STATE_MULTILINE_PARSER, /* multiline parser section */
    STATE_MULTILINE_PARSER_ENTRY, /* a multiline parser definition */
    STATE_MULTILINE_PARSER_VALUE, /* reading a value inside a multiline parser */
    STATE_MULTILINE_PARSER_RULE, /* reading a multiline parser rule */

    /* Stream Processor */
    STATE_STREAM_PROCESSOR,
    STATE_STREAM_PROCESSOR_ENTRY,
    STATE_STREAM_PROCESSOR_KEY,

    /* Plugins */
    STATE_PLUGINS,

    /* Upstream Servers */
    STATE_UPSTREAM_SERVERS,
    STATE_UPSTREAM_SERVER,
    STATE_UPSTREAM_SERVER_VALUE,
    STATE_UPSTREAM_NODE_GROUP,
    STATE_UPSTREAM_NODE,
    STATE_UPSTREAM_NODE_VALUE,

    /* environment variables */
    STATE_ENV,
    STATE_ENV_LIST,
    STATE_ENV_LIST_KEY,
    STATE_ENV_LIST_VAL,


    STATE_STOP            /* end state */
};

/* parser state allocation flags */
#define HAS_KEY     (1 << 0)
#define HAS_KEYVALS (1 << 1)
#define HAS_VALUES  (1 << 2)

struct parser_state {
    /* tokens state */
    enum state state;
    /* nesting level */
    int level;

    /* active section (if any) */
    enum section section;

    /* active section */
    struct flb_cf_section *cf_section;

    /* active group */
    struct flb_cf_group *cf_group;

    /* key value */
    flb_sds_t key;

    /* section key/value list */
    struct cfl_kvlist *keyvals;

    /* pointer to current values in a list. */
    struct cfl_array *values;

    /* pointer to current variant */
    struct cfl_variant *variant;

    /* if the current variant is reading the key of a kvlist */
    cfl_sds_t variant_kvlist_key;
    /* are we the owner of the values? */
    int allocation_flags;

    struct file_state *file;

    struct flb_cf_env_var *env_var;

    struct cfl_list _head;
};

static struct parser_state *state_push(struct local_ctx *, enum state);
static struct parser_state *state_push_variant(struct local_ctx *,
                                               struct parser_state *,
                                               int);
static struct parser_state *state_push_withvals(struct local_ctx *,
                                                struct parser_state *,
                                                enum state);
static struct parser_state *state_push_list(struct local_ctx *);
static struct parser_state *state_push_section(struct local_ctx *, enum state,
                                               enum section);
static struct parser_state *state_push_key(struct local_ctx *, enum state,
                                           const char *key);
static int state_create_section(struct flb_cf *, struct parser_state *, char *);
static int state_create_group(struct flb_cf *, struct parser_state *, char *);
static struct cfl_variant * state_variant_parse_scalar(yaml_event_t *event);
static int state_variant_set_child(struct local_ctx *,
                                   struct parser_state *,
                                   struct cfl_variant *);
static struct parser_state *state_pop(struct local_ctx *ctx);
static struct parser_state *state_create(struct file_state *parent, struct file_state *file);
static void state_destroy(struct parser_state *s);


typedef int (*config_file_reader)(struct flb_cf *, struct local_ctx *,
                                  struct file_state *, char *, int);

static int read_config(struct flb_cf *cf, struct local_ctx *ctx,
                       struct file_state *parent, char *cfg_file, int resolved_path);

static char *state_str(enum state val)
{
    switch (val) {
    case STATE_START:
        return "start";
    case STATE_STREAM:
        return "stream";
    case STATE_DOCUMENT:
        return "document";
    case STATE_SECTION:
        return "section";
    case STATE_SECTION_KEY:
        return "section-key";
    case STATE_SECTION_VAL:
        return "section-value";
    case STATE_SERVICE:
        return "service";
    case STATE_INCLUDE:
        return "include";
    case STATE_EXTENSIONS:
        return "extensions";
    case STATE_OTHER:
        return "other";
    case STATE_CUSTOM:
        return "custom";
    case STATE_PIPELINE:
        return "pipeline";
    case STATE_PLUGIN_INPUT:
        return "input";
    case STATE_PLUGIN_FILTER:
        return "filter";
    case STATE_PLUGIN_OUTPUT:
        return "output";
    case STATE_PLUGIN_START:
        return "plugin-start";
    case STATE_PLUGIN_KEY:
        return "plugin-key";
    case STATE_PLUGIN_VAL:
        return "plugin-value";
    case STATE_PLUGIN_VAL_LIST:
        return "plugin-values";
    case STATE_PLUGIN_VARIANT:
        return "plugin-variant";
    case STATE_GROUP_KEY:
        return "group-key";
    case STATE_GROUP_VAL:
        return "group-val";
    case STATE_INPUT_PROCESSORS:
        return "processors";
    case STATE_INPUT_PROCESSOR:
        return "processor";
    case STATE_ENV:
        return "env";
    case STATE_ENV_LIST:
        return "env-list";
    case STATE_ENV_LIST_KEY:
        return "env-list-key";
    case STATE_ENV_LIST_VAL:
        return "env-list-val";
    case STATE_PARSER:
        return "parser";
    case STATE_MULTILINE_PARSER:
        return "multiline-parser";
    case STATE_STREAM_PROCESSOR:
        return "stream-processor";
    case STATE_PLUGINS:
        return "plugins";
    case STATE_UPSTREAM_SERVERS:
        return "upstream-servers";
    case STATE_STOP:
        return "stop";
    default:
        return "unknown";
    }
}

static int add_section_type(struct flb_cf *conf, struct parser_state *state)
{
    if (conf == NULL || state == NULL) {
        return -1;
    }

    if (state->section == SECTION_INPUT) {
        state->cf_section = flb_cf_section_create(conf, "input", 0);
    }
    else if (state->section == SECTION_FILTER) {
        state->cf_section = flb_cf_section_create(conf, "filter", 0);
    }
    else if (state->section == SECTION_OUTPUT) {
        state->cf_section = flb_cf_section_create(conf, "output", 0);
    }
    else if (state->section == SECTION_CUSTOM) {
        state->cf_section = flb_cf_section_create(conf, "customs", 0);
    }
    else if (state->section == SECTION_PARSER) {
        state->cf_section = flb_cf_section_create(conf, "parser", 0);
    }
    else if (state->section == SECTION_MULTILINE_PARSER) {
        state->cf_section = flb_cf_section_create(conf, "multiline_parser", 0);
    }
    else if (state->section == SECTION_STREAM_PROCESSOR) {
        state->cf_section = flb_cf_section_create(conf, "stream_processor", 0);
    }
    else if (state->section == SECTION_PLUGINS) {
        state->cf_section = flb_cf_section_create(conf, "plugins", 0);
    }
    else if (state->section == SECTION_UPSTREAM_SERVERS) {
        state->cf_section = flb_cf_section_create(conf, "upstream_servers", 0);
    }
    else {
        state->cf_section = flb_cf_section_create(conf, "other", 0);
    }

    if (!state->cf_section) {
        return -1;
    }

    return 0;
}

static char *event_type_str(yaml_event_t *event)
{
    switch (event->type) {
    case YAML_NO_EVENT:
        return "no-event";
    case YAML_STREAM_START_EVENT:
        return "stream-start-event";
    case YAML_STREAM_END_EVENT:
        return "stream-end-event";
    case YAML_DOCUMENT_START_EVENT:
        return "document-start-event";
    case YAML_DOCUMENT_END_EVENT:
        return "document-end-event";
    case YAML_ALIAS_EVENT:
        return "alias-event";
    case YAML_SCALAR_EVENT:
        return "scalar-event";
    case YAML_SEQUENCE_START_EVENT:
        return "sequence-start-event";
        break;
    case YAML_SEQUENCE_END_EVENT:
        return "sequence-end-event";
    case YAML_MAPPING_START_EVENT:
        return "mapping-start-event";
    case YAML_MAPPING_END_EVENT:
        return "mapping-end-event";
    default:
        return "unknown";
    }
}

static char *state_get_last(struct local_ctx *ctx)
{
    struct flb_slist_entry *entry;

    entry = mk_list_entry_last(&ctx->includes, struct flb_slist_entry, _head);

    if (entry == NULL) {
        return NULL;
    }
    return entry->str;
}

static void yaml_error_event_line(struct local_ctx *ctx, struct parser_state *state,
                             yaml_event_t *event, int line)
{
    struct flb_slist_entry *entry;

    if (event == NULL) {
        flb_error("[config] YAML error found but with no state or event");
        return;
    }

    if (state == NULL) {
        flb_error("[config] YAML error found but with no state, line %zu, column %zu: "
                  "unexpected event '%s' (%d).",
                  event->start_mark.line + 1, event->start_mark.column,
                  event_type_str(event), event->type);
        return;
    }

    entry = mk_list_entry_last(&ctx->includes, struct flb_slist_entry, _head);

    if (entry == NULL) {
        flb_error("[config] YAML error found (no file info), line %zu, column %zu: "
                  "unexpected event '%s' (%d) in state '%s' (%d).",
                  event->start_mark.line + 1, event->start_mark.column,
                  event_type_str(event), event->type, state_str(state->state), state->state);
        return;
    }

    flb_error("[config] YAML error found in file \"%s\", line %zu, column %zu: "
              "unexpected event '%s' (%d) in state '%s' (%d).",
              ctx->event_file ? ctx->event_file : entry->str,
              event->start_mark.line + 1, event->start_mark.column,
              event_type_str(event), event->type, state_str(state->state), state->state);
}

#define yaml_error_event(ctx, state, event) \
    yaml_error_event_line(ctx, state, event, __LINE__)


static void yaml_error_definition(struct local_ctx *ctx, struct parser_state *state,
                                  yaml_event_t *event, char *value)
{
    flb_error("[config] YAML error found in file \"%s\", line %zu, column %zu: "
              "duplicated definition of '%s'",
              ctx->event_file ? ctx->event_file : state->file->name,
              event->start_mark.line + 1, event->start_mark.column,
              value);
}

static void yaml_error_plugin_category(struct local_ctx *ctx, struct parser_state *state,
                                       yaml_event_t *event, char *value)
{
    flb_error("[config] YAML error found in file \"%s\", line %zu, column %zu: "
              "the pipeline component '%s' is not valid. Try one of these values: "
              "customs, inputs, filters or outputs.",
              ctx->event_file ? ctx->event_file : state->file->name,
              event->start_mark.line + 1, event->start_mark.column,
              value);
}

static int is_file_included(struct local_ctx *ctx, const char *path)
{
    struct mk_list *head;
    struct flb_slist_entry *entry;

    mk_list_foreach(head, &ctx->includes) {
        entry = mk_list_entry(head, struct flb_slist_entry, _head);

#ifdef FLB_SYSTEM_WINDOWS
        if (strcasecmp(entry->str, path) == 0) {
#else
        if (strcmp(entry->str, path) == 0) {
#endif
            return FLB_TRUE;
        }
    }

    return FLB_FALSE;
}

#ifndef FLB_SYSTEM_WINDOWS
static int glob_directory_error(const char *path, int error)
{
    if (error == ENOENT || error == ENOTDIR) {
        return 0;
    }
    flb_error("[config] cannot read glob directory '%s': %s", path, strerror(error));
    return 1;
}

static int read_glob(struct flb_cf *conf, struct local_ctx *ctx,
                     struct parser_state *state, const char *path,
                     config_file_reader reader)
{
    int ret = -1;
    int relative = FLB_FALSE;
    glob_t glb;
    char tmp[PATH_MAX+1];
    char pattern[PATH_MAX];

    const char *glb_path;
    size_t idx;
    int ret_glb = -1;

    if (state->file->path && path[0] != '/') {
        ret = snprintf(tmp, sizeof(tmp), "%s/%s", state->file->path, path);

        if (ret < 0 || (size_t) ret >= sizeof(tmp)) {
            return -1;
        }
        glb_path = tmp;
        relative = FLB_TRUE;
    }
    else {
        glb_path = path;
    }

    /* Bound the work that the pattern can request from glob(3) */
    ret = flb_cf_include_pattern_normalize(glb_path, pattern, sizeof(pattern));
    if (ret != 0) {
        return -1;
    }
    glb_path = pattern;
    ret = -1;

    memset(&glb, 0, sizeof(glb));
    ret_glb = glob(glb_path, GLOB_NOSORT, glob_directory_error, &glb);

    if (ret_glb != 0) {
        switch(ret_glb){
        case GLOB_NOSPACE:
            flb_warn("[%s] glob: [%s] no space", __FUNCTION__, glb_path);
            break;
        case GLOB_NOMATCH:
            flb_warn("[%s] glob: [%s] no match", __FUNCTION__, glb_path);
            break;
        case GLOB_ABORTED:
            flb_warn("[%s] glob: [%s] aborted", __FUNCTION__, glb_path);
            break;
        default:
            flb_warn("[%s] glob: [%s] other error", __FUNCTION__, glb_path);
        }
        globfree(&glb);
        /* Preserve optional relative globs, but never hide allocation/I/O errors. */
        if (ret_glb == GLOB_NOMATCH && relative == FLB_TRUE) {
            return 0;
        }
        return -1;
    }

    for (idx = 0; idx < glb.gl_pathc; idx++) {
        ret = reader(conf, ctx, state->file, glb.gl_pathv[idx], FLB_TRUE);

        if (ret < 0) {
            break;
        }
    }

    globfree(&glb);
    return ret;
}
#else
static char *dirname(char *path)
{
    char *ptr;
    char *slash;

    ptr = strrchr(path, '\\');
    slash = strrchr(path, '/');
    if (slash != NULL && (ptr == NULL || slash > ptr)) {
        ptr = slash;
    }

    if (ptr == NULL) {
        /* No directory component */
        return ".";
    }

    *ptr++='\0';
    return path;
}

static int read_glob(struct flb_cf *conf, struct local_ctx *ctx,
                     struct parser_state *state, const char *path,
                     config_file_reader reader)
{
    char *star, *p0, *p1;
    char pattern[MAX_PATH];
    char buf[MAX_PATH];
    char full_path[MAX_PATH];
    int ret;
    struct stat st;
    HANDLE hnd;
    WIN32_FIND_DATA data;

    /* Bound the number of directory levels that the pattern can expand */
    if (flb_cf_include_pattern_normalize(path, NULL, 0) != 0) {
        return -1;
    }

    if (state->file->path && path[0] != '/' && path[0] != '\\' &&
        !(path[0] != '\0' && path[1] == ':')) {
        ret = snprintf(buf, sizeof(buf), "%s\\%s", state->file->path, path);
        if (ret < 0 || ret >= sizeof(buf)) {
            return -1;
        }
        path = buf;
    }

    /* Resolve relative includes against the config directory and normalize
     * forward slashes before splitting the Windows wildcard components. */
    if (_fullpath(full_path, path, sizeof(full_path)) == NULL) {
        return -1;
    }
    path = full_path;

    if (strlen(path) > MAX_PATH - 1) {
        return -1;
    }

    star = strchr(path, '*');

    if (star == NULL) {
        return -1;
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
        return 0;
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
            ret = read_glob(conf, ctx, state, buf, reader);
            if (ret < 0) {
                FindClose(hnd);
                return -1;
            }
            continue;
        }

        ret = stat(buf, &st);

        if (ret == 0 && (st.st_mode & S_IFMT) == S_IFREG) {

            if (reader(conf, ctx, state->file, buf, FLB_TRUE) < 0) {
                FindClose(hnd);
                return -1;
            }
        }
    } while (FindNextFileA(hnd, &data) != 0);

    FindClose(hnd);
    return 0;
}
#endif

static void print_current_state(struct local_ctx *ctx, struct parser_state *state,
                                yaml_event_t *event)
{
    /* note: change this to flb_info() for debugging purposes */
    flb_debug("%*s%s->%s", state->level*2, "", state_str(state->state),
             event_type_str(event));
}

static void print_current_properties(struct parser_state *state)
{
    struct cfl_list *head;
    struct cfl_kvpair *prop;
    struct cfl_variant *var;
    int idx;

    /* note: change flb_debug with flb_info() for debugging purposes */

    flb_debug("%*s[%s] PROPERTIES:", state->level*2, "", section_names[state->section]);

    cfl_list_foreach(head, &state->keyvals->list) {
        prop = cfl_list_entry(head, struct cfl_kvpair, _head);
        switch (prop->val->type) {
        case CFL_VARIANT_STRING:
            flb_debug("%*s%s: %s", (state->level+2)*2, "", prop->key, prop->val->data.as_string);
            break;
        case CFL_VARIANT_ARRAY:
            flb_debug("%*s%s: [", (state->level+2)*2, "", prop->key);
            for (idx = 0; idx < prop->val->data.as_array->entry_count; idx++) {
                var = cfl_array_fetch_by_index(prop->val->data.as_array, idx);
                flb_debug("%*s%s", (state->level+3)*2, "", var->data.as_string);
            }
            flb_debug("%*s]", (state->level+2)*2, "");
            break;
        }
    }
}

static struct parser_state *get_current_state(struct local_ctx *ctx)
{
    struct parser_state *state;

    if (cfl_list_is_empty(&ctx->states)) {
        return NULL;
    }
    state = cfl_list_entry_last(&ctx->states, struct parser_state, _head);
    return state;
}

static enum status state_move_into_config_group(struct parser_state *state, struct flb_cf_group *cf_group)
{
    struct cfl_list *head;
    struct cfl_list *tmp;
    struct cfl_kvpair *kvp;
    struct cfl_variant *varr;
    struct cfl_variant *value;
    struct cfl_array *arr;
    struct cfl_kvlist *copy;

    if (cf_group == NULL) {
        flb_error("no group for processor properties");
        return YAML_FAILURE;
    }

    varr = cfl_kvlist_fetch(cf_group->properties, state->key);

    if (varr == NULL) {
        arr = cfl_array_create(1);

        if (arr == NULL) {
            flb_error("unable to allocate array");
            return YAML_FAILURE;
        }

        cfl_array_resizable(arr, CFL_TRUE);

        if (cfl_kvlist_insert_array(cf_group->properties, state->key, arr) < 0) {
            cfl_array_destroy(arr);
            flb_error("unable to insert into array");
            return YAML_FAILURE;
        }
    }
    else {
        arr = varr->data.as_array;
    }

    copy = cfl_kvlist_create();

    if (copy == NULL) {
        flb_error("unable to allocate kvlist");
        return YAML_FAILURE;
    }

    cfl_list_foreach_safe(head, tmp, &state->keyvals->list) {
        kvp = cfl_list_entry(head, struct cfl_kvpair, _head);
        value = cfl_kvpair_take_value(kvp);

        if (value == NULL) {
            flb_error("unable to take kvpair value");
            cfl_kvlist_destroy(copy);
            return YAML_FAILURE;
        }

        if (cfl_kvlist_insert(copy, kvp->key, value) < 0) {
            flb_error("unable to insert to kvlist");
            cfl_variant_destroy(value);
            cfl_kvlist_destroy(copy);
            return YAML_FAILURE;
        }

        /* ownership moved to the config group */
        cfl_kvpair_destroy(kvp);
    }

    if (cfl_array_append_kvlist(arr, copy) < 0) {
        flb_error("unable to insert array into kvlist");
        cfl_kvlist_destroy(copy);
        return YAML_FAILURE;
    }
    return YAML_SUCCESS;
}

static enum status state_copy_into_properties(struct parser_state *state, struct flb_cf *conf, struct cfl_kvlist *properties)
{
    struct cfl_list *head;
    struct cfl_list *tmp;
    struct cfl_kvpair *kvp;
    struct cfl_variant *var;
    struct cfl_variant *value;
    struct cfl_array *arr;
    size_t idx;
    size_t entry_count;
    int array_all_strings;

    cfl_list_foreach_safe(head, tmp, &state->keyvals->list) {
        kvp = cfl_list_entry(head, struct cfl_kvpair, _head);
        switch (kvp->val->type) {
        case CFL_VARIANT_STRING:
            var = flb_cf_section_property_add(conf,
                                            properties,
                                            kvp->key,
                                            cfl_sds_len(kvp->key),
                                            kvp->val->data.as_string,
                                            cfl_sds_len(kvp->val->data.as_string));

            if (var == NULL) {
                flb_error("unable to add variant value property");
                return YAML_FAILURE;
            }
            break;
        case CFL_VARIANT_ARRAY:
            entry_count = kvp->val->data.as_array->entry_count;
            array_all_strings = 1;

            for (idx = 0; idx < entry_count; idx++) {
                var = cfl_array_fetch_by_index(kvp->val->data.as_array, idx);
                if (var == NULL || var->type != CFL_VARIANT_STRING) {
                    array_all_strings = 0;
                    break;
                }
            }

            if (array_all_strings == 1) {
                arr = flb_cf_section_property_add_list(conf, properties,
                                                        kvp->key, cfl_sds_len(kvp->key));

                if (arr == NULL) {
                    flb_error("unable to add property list");
                    return YAML_FAILURE;
                }

                for (idx = 0; idx < entry_count; idx++) {
                    var = cfl_array_fetch_by_index(kvp->val->data.as_array, idx);

                    if (cfl_array_append_string(arr, var->data.as_string) < 0) {
                        flb_error("unable to append string to array");
                        return YAML_FAILURE;
                    }
                }
            }
            else {
                value = cfl_kvpair_take_value(kvp);

                if (value == NULL) {
                    flb_error("unable to take variant property");
                    return YAML_FAILURE;
                }

                if (flb_cf_section_property_add_variant(conf,
                                                         properties,
                                                         kvp->key,
                                                         cfl_sds_len(kvp->key),
                                                         value) == NULL) {
                    flb_error("unable to add variant property");
                    cfl_variant_destroy(value);
                    return YAML_FAILURE;
                }
                cfl_kvpair_destroy(kvp);
            }
            break;
        case CFL_VARIANT_KVLIST:
            value = cfl_kvpair_take_value(kvp);

            if (value == NULL) {
                flb_error("unable to take variant property");
                return YAML_FAILURE;
            }

            if (flb_cf_section_property_add_variant(conf,
                                                     properties,
                                                     kvp->key,
                                                     cfl_sds_len(kvp->key),
                                                     value) == NULL) {
                flb_error("unable to add variant property");
                cfl_variant_destroy(value);
                return YAML_FAILURE;
            }
            cfl_kvpair_destroy(kvp);
            break;
        default:
            flb_error("unknown value type for properties: %d", kvp->val->type);
            return YAML_FAILURE;
        }
    }
    return YAML_SUCCESS;
}

static void env_var_destroy(struct flb_cf_env_var *env_var)
{
    if (env_var->name) {
        flb_sds_destroy(env_var->name);
    }
    if (env_var->value) {
        flb_sds_destroy(env_var->value);
    }
    if (env_var->uri) {
        flb_sds_destroy(env_var->uri);
    }
    flb_free(env_var);
}

/* Set a property of an env list entry, a repeated key replaces the value */
static int env_var_set(flb_sds_t *property, const char *value)
{
    flb_sds_t tmp;

    tmp = flb_sds_create(value);
    if (tmp == NULL) {
        return -1;
    }

    if (*property != NULL) {
        flb_sds_destroy(*property);
    }
    *property = tmp;

    return 0;
}

static int consume_event(struct flb_cf *conf, struct local_ctx *ctx,
                         yaml_event_t *event)
{
    struct cfl_variant *variant;
    struct parser_state *state;
    enum status status;
    int ret;
    char *value;
    struct flb_cf_env_var *keyval;
    char *last_included;

    last_included = state_get_last(ctx);

    if (last_included == NULL) {
        last_included = "**unknown**";
    }

    state = get_current_state(ctx);

    if (state == NULL) {
        flb_error("unable to parse yaml: no state");
        return YAML_FAILURE;
    }
    print_current_state(ctx, state, event);

    switch (state->state) {
    case STATE_START:
        switch (event->type) {
        case YAML_STREAM_START_EVENT:
            state = state_push(ctx, STATE_STREAM);

            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;
        case YAML_NO_EVENT:
            state->state = STATE_STOP;
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_ENV_LIST:
        switch (event->type) {
        case YAML_MAPPING_START_EVENT:
            state = state_push(ctx, STATE_ENV_LIST_KEY);
            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            state->env_var = flb_calloc(1, sizeof(struct flb_cf_env_var));
            if (!state->env_var) {
                flb_error("unable to allocate env var");
                return YAML_FAILURE;
            }
            state->env_var->refresh_interval = 0;
            break;
        case YAML_SEQUENCE_END_EVENT:
            state = state_pop(ctx);
            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            state = state_pop(ctx);
            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_ENV_LIST_KEY:
        switch(event->type) {
        case YAML_SCALAR_EVENT:
        {
            char *tmp_value;
            struct parser_state *parent = state;

            tmp_value = (char *) event->data.scalar.value;
            state = state_push_key(ctx, STATE_ENV_LIST_VAL, tmp_value);
            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            state->env_var = parent->env_var;
            break;
        }
        case YAML_MAPPING_END_EVENT:
            if (state->env_var && state->env_var->name) {
                mk_list_add(&state->env_var->_head, &conf->env);
            }
            else if (state->env_var) {
                env_var_destroy(state->env_var);
            }
            /* The entry is owned by the configuration or released by now */
            state->env_var = NULL;

            state = state_pop(ctx);
            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_ENV_LIST_VAL:
        if (event->type == YAML_SCALAR_EVENT) {
            value = (char *) event->data.scalar.value;
            ret = 0;

            if (strcasecmp(state->key, "name") == 0) {
                ret = env_var_set(&state->env_var->name, value);
            }
            else if (strcasecmp(state->key, "value") == 0) {
                ret = env_var_set(&state->env_var->value, value);
            }
            else if (strcasecmp(state->key, "uri") == 0) {
                ret = env_var_set(&state->env_var->uri, value);
            }
            else if (strcasecmp(state->key, "refresh_interval") == 0) {
                state->env_var->refresh_interval = flb_utils_time_to_seconds(value);
            }
            else {
                if (!state->env_var->name) {
                    ret = env_var_set(&state->env_var->name, state->key);
                    if (ret == 0) {
                        ret = env_var_set(&state->env_var->value, value);
                    }
                }
            }

            if (ret != 0) {
                flb_error("unable to allocate env var property");
                return YAML_FAILURE;
            }

            state = state_pop(ctx);
        }
        else {
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

     case STATE_STREAM:
        switch (event->type) {
        case YAML_DOCUMENT_START_EVENT:
            state = state_push(ctx, STATE_DOCUMENT);

            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;
        case YAML_STREAM_END_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

     case STATE_DOCUMENT:
        switch (event->type) {
        case YAML_MAPPING_START_EVENT:
            state = state_push(ctx, STATE_SECTION);

            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;
        case YAML_DOCUMENT_END_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    /*
     * 'includes'
     *  --------
     */
    case STATE_INCLUDE:
        switch (event->type) {
        case YAML_SEQUENCE_START_EVENT:
            break;
        case YAML_SEQUENCE_END_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }

            if (state->state != STATE_SECTION) {
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }
            break;
        case YAML_SCALAR_EVENT:
            value = (char *) event->data.scalar.value;
            flb_debug("[config yaml] including: %s", value);

            if (strchr(value, '*') != NULL) {
                ret = read_glob(conf, ctx, state, value, read_config);
            }
            else {
                ret = read_config(conf, ctx, state->file, value, FLB_FALSE);
            }

            if (ret == -1) {
                flb_error("[config] including file '%s' at %s:%zu",
                          value,
                          last_included, event->start_mark.line + 1);
                return YAML_FAILURE;
            }
            ctx->level++;
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;
    /* end of 'includes' */

     /* Handle the 'parsers' section */
    case STATE_PARSER:
        switch (event->type) {
        case YAML_SEQUENCE_START_EVENT:
            /* Start of the parsers list */
            break;

        case YAML_MAPPING_START_EVENT:
            /* we handle each parser definition as a new section */
            if (add_section_type(conf, state) == -1) {
                flb_error("Unable to add parsers section");
                return YAML_FAILURE;
            }

            /* Start of an individual parser entry */
            state = state_push_withvals(ctx, state, STATE_PARSER_ENTRY);
            if (!state) {
                flb_error("Unable to allocate state for parser entry");
                return YAML_FAILURE;
            }
            break;

        case YAML_SEQUENCE_END_EVENT:
            /* End of the parsers list */
            state = state_pop(ctx);
            if (!state) {
                flb_error("No state left");
                return YAML_FAILURE;
            }
            break;

        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_PARSER_ENTRY:
        switch (event->type) {
        case YAML_SCALAR_EVENT:
            /* Found a key within the parser entry */
            value = (char *) event->data.scalar.value;
            state = state_push_key(ctx, STATE_PARSER_KEY, value);
            if (!state) {
                flb_error("Unable to allocate state for parser key");
                return YAML_FAILURE;
            }
            break;

        case YAML_MAPPING_END_EVENT:
            /* End of an individual parser entry */
            print_current_properties(state);
            state = state_pop(ctx);
            if (!state) {
                flb_error("No state left");
                return YAML_FAILURE;
            }
            break;

        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_PARSER_KEY:
        switch (event->type) {
        case YAML_SCALAR_EVENT:
            /* Store the value for the previous key */
            value = (char *) event->data.scalar.value;
            if (flb_cf_section_property_add(conf, state->cf_section->properties,
                                            state->key, flb_sds_len(state->key),
                                            value, strlen(value)) < 0) {
                flb_error("unable to add property");
                return YAML_FAILURE;
            }

            /* Return to the parser entry state */
            state = state_pop(ctx);
            if (!state) {
                flb_error("No state left");
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;
    case STATE_PARSER_VALUE:
        /* unused */
        break;


    /*
     * Handle the 'multiline_parsers' section
     * --------------------------------------
     */
    case STATE_MULTILINE_PARSER:
        switch (event->type) {
        case YAML_SEQUENCE_START_EVENT:
            /* Start of the multiline parsers list */
            break;

        case YAML_MAPPING_START_EVENT:
            /* we handle each multiline parser definition as a new section */
            if (add_section_type(conf, state) == -1) {
                flb_error("Unable to add multiline parsers section");
                return YAML_FAILURE;
            }

            /* Start of an individual multiline parser entry */
            state = state_push_withvals(ctx, state, STATE_MULTILINE_PARSER_ENTRY);
            if (!state) {
                flb_error("Unable to allocate state for multiline parser entry");
                return YAML_FAILURE;
            }
           break;

        case YAML_SEQUENCE_END_EVENT:
            /* End of the multiline parsers list */
            state = state_pop(ctx);
            if (!state) {
                flb_error("No state left");
                return YAML_FAILURE;
            }
            break;

        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;
    case STATE_MULTILINE_PARSER_ENTRY:
        switch (event->type) {
        case YAML_SCALAR_EVENT:
            /* Found a key within the multiline parser entry */
            value = (char *) event->data.scalar.value;

            /* start of 'rules:' sequence */
            if (strcmp(value, "rules") == 0) {
                state = state_push_withvals(ctx, state, STATE_MULTILINE_PARSER_RULE);
                if (state == NULL) {
                    flb_error("Unable to allocate state for multiline parser rules");
                    return YAML_FAILURE;
                }
                break;
            }

            /* normal key value pair for the multiline parser */
            state = state_push_key(ctx, STATE_MULTILINE_PARSER_VALUE, value);
            if (!state) {
                flb_error("Unable to allocate state for multiline parser key");
                return YAML_FAILURE;
            }
            break;

        case YAML_MAPPING_END_EVENT:
            /* End of an individual multiline parser entry */
            print_current_properties(state);
            state = state_pop(ctx);
            if (!state) {
                flb_error("No state left");
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;
    case STATE_MULTILINE_PARSER_VALUE:
        switch (event->type) {
        case YAML_SCALAR_EVENT:
            /* Store the value for the previous key */
            value = (char *) event->data.scalar.value;
            if (flb_cf_section_property_add(conf, state->cf_section->properties,
                                            state->key, flb_sds_len(state->key),
                                            value, strlen(value)) < 0) {
                flb_error("unable to add property");
                return YAML_FAILURE;
            }

            /* Return to the multiline parser entry state */
            state = state_pop(ctx);
            if (!state) {
                flb_error("No state left");
                return YAML_FAILURE;
              }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    /*
     * Multiline Parser "Rules"
     * ------------------------
     */
    case STATE_MULTILINE_PARSER_RULE:
        switch(event->type) {
            case YAML_SEQUENCE_START_EVENT:
                break;
            case YAML_SEQUENCE_END_EVENT:
                state = state_pop(ctx);
                if (state == NULL) {
                    flb_error("no state left");
                    return YAML_FAILURE;
                }
                break;
            case YAML_MAPPING_START_EVENT:
                if (state_create_group(conf, state, "rule") == YAML_FAILURE) {
                    flb_error("unable to create group");
                    return YAML_FAILURE;
                }

                state = state_push(ctx, STATE_GROUP_KEY);
                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
                /* create group */
                state->values = flb_cf_section_property_add_list(conf,
                                                                state->cf_section->properties,
                                                                "rules", 5);

                if (state->values == NULL) {
                    flb_error("no values");
                    return YAML_FAILURE;
                }

                break;
            case YAML_MAPPING_END_EVENT:
                return YAML_FAILURE;
                break;
            default:
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
        };
        break;


    /*
     * Stream Processor
     * ----------------
     */
    case STATE_STREAM_PROCESSOR:
        switch (event->type) {
        case YAML_SEQUENCE_START_EVENT:
            break;

        case YAML_MAPPING_START_EVENT:
            if (add_section_type(conf, state) == -1) {
                flb_error("Unable to add parsers section");
                return YAML_FAILURE;
            }

            state = state_push_withvals(ctx, state, STATE_STREAM_PROCESSOR_ENTRY);
            if (!state) {
                flb_error("Unable to allocate state for stream processor entry");
                return YAML_FAILURE;
            }
            break;

        case YAML_SEQUENCE_END_EVENT:
            state = state_pop(ctx);
            if (!state) {
                flb_error("No state left");
                return YAML_FAILURE;
            }
            break;

        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_STREAM_PROCESSOR_ENTRY:
        switch (event->type) {
        case YAML_SCALAR_EVENT:
            value = (char *) event->data.scalar.value;

            state = state_push_key(ctx, STATE_STREAM_PROCESSOR_KEY, value);
            if (!state) {
                flb_error("Unable to allocate state for stream processor key");
                return YAML_FAILURE;
            }
            break;

        case YAML_MAPPING_END_EVENT:
            state = state_pop(ctx);
            if (!state) {
                flb_error("No state left");
                return YAML_FAILURE;
            }
            break;

        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_STREAM_PROCESSOR_KEY:
        switch (event->type) {
        case YAML_SCALAR_EVENT:
            value = (char *) event->data.scalar.value;

            if (flb_cf_section_property_add(conf, state->cf_section->properties,
                                            state->key, flb_sds_len(state->key),
                                            value, strlen(value)) < 0) {
                flb_error("Unable to add property");
                return YAML_FAILURE;
            }

            state = state_pop(ctx);
            if (!state) {
                flb_error("No state left");
                return YAML_FAILURE;
            }
            break;

        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    /*
     * Plugins: define a list of absolute paths for external plugins to load
     * ---------------------------------------------------------------------
     */
    case STATE_PLUGINS:
        switch (event->type) {
        case YAML_SEQUENCE_START_EVENT:
            /* create the section */
            if (add_section_type(conf, state) == -1) {
                flb_error("Unable to add parsers section");
                return YAML_FAILURE;
            }
            break;

        case YAML_SCALAR_EVENT:
            /* The section exists only once the list of paths has started */
            if (state->cf_section == NULL) {
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }

            /* Store the path as an entry in the plugins section */
            value = (char *) event->data.scalar.value;

            /*
             * note that we pass an empty string as the real value since this is
             * a list of items.
             */
            if (flb_cf_section_property_add(conf, state->cf_section->properties,
                                            value, strlen(value), "", 0) == NULL) {
                flb_error("Unable to add plugin path");
                return YAML_FAILURE;
            }
            break;

        case YAML_SEQUENCE_END_EVENT:
            /* Pop back to the previous state */
            state = state_pop(ctx);
            if (!state) {
                flb_error("No state left");
                return YAML_FAILURE;
            }
            break;

        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    /*
     * Upstream Servers
     * ----------------
     */
    case STATE_UPSTREAM_SERVERS:
        switch (event->type) {
        case YAML_SEQUENCE_START_EVENT:
            break;

        case YAML_MAPPING_START_EVENT:
            if (add_section_type(conf, state) == -1) {
                flb_error("Unable to add parsers section");
                return YAML_FAILURE;
            }

            state = state_push_withvals(ctx, state, STATE_UPSTREAM_SERVER);
            if (!state) {
                flb_error("Unable to allocate state for upstream server");
                return YAML_FAILURE;
            }
            break;

        case YAML_SEQUENCE_END_EVENT:
            state = state_pop(ctx);
            break;

        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    /* Handling individual upstream server */
    case STATE_UPSTREAM_SERVER:
        switch (event->type) {
        case YAML_SCALAR_EVENT:
            value = (char *) event->data.scalar.value;

            if (strcmp(value, "nodes") == 0) {
                state = state_push_withvals(ctx, state, STATE_UPSTREAM_NODE_GROUP);
                if (!state) {
                    flb_error("Unable to allocate state for node group");
                    return YAML_FAILURE;
                }
                break;
            }

            /* normal key value pair for the upstream server */
            state = state_push_key(ctx, STATE_UPSTREAM_SERVER_VALUE, value);
            if (!state) {
                flb_error("Unable to allocate state for upstream server key");
                return YAML_FAILURE;
            }
            break;

        case YAML_MAPPING_END_EVENT:
            state = state_pop(ctx);
            break;

        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    /* Handling upstream server key-value pairs */
    case STATE_UPSTREAM_SERVER_VALUE:
        if (event->type == YAML_SCALAR_EVENT) {
            value = (char *) event->data.scalar.value;
            if (flb_cf_section_property_add(conf, state->cf_section->properties,
                                            state->key, flb_sds_len(state->key),
                                            value, strlen(value)) == NULL) {
                flb_error("Unable to add upstream server property");
                return YAML_FAILURE;
            }
            state = state_pop(ctx);
        }
        break;

    /* Handling node group */
    case STATE_UPSTREAM_NODE_GROUP:
        switch(event->type) {
            case YAML_SEQUENCE_START_EVENT:
                break;
            case YAML_SEQUENCE_END_EVENT:
                state = state_pop(ctx);
                if (state == NULL) {
                    flb_error("no state left");
                    return YAML_FAILURE;
                }
                break;
            case YAML_MAPPING_START_EVENT:
                if (state_create_group(conf, state, "upstream_node") == YAML_FAILURE) {
                    flb_error("unable to create group");
                    return YAML_FAILURE;
                }
                state = state_push(ctx, STATE_GROUP_KEY);
                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
                break;
            case YAML_MAPPING_END_EVENT:
                return YAML_FAILURE;
                break;
            default:
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
        };
        break;

    /* Handling individual node */
    case STATE_UPSTREAM_NODE:
        switch (event->type) {
        case YAML_SCALAR_EVENT:
            value = (char *) event->data.scalar.value;
            state = state_push_key(ctx, STATE_UPSTREAM_NODE_VALUE, value);
            break;

        case YAML_MAPPING_END_EVENT:
            state = state_pop(ctx);
            break;

        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    /* Handling node key-value pairs */
    case STATE_UPSTREAM_NODE_VALUE:
        if (event->type == YAML_SCALAR_EVENT) {
            value = (char *) event->data.scalar.value;
            if (flb_cf_section_property_add(conf, state->cf_group->properties,
                                            state->key, flb_sds_len(state->key),
                                            value, strlen(value)) == NULL) {
                flb_error("Unable to add node property");
                return YAML_FAILURE;
            }
            state = state_pop(ctx);
        }
        break;

    /*
     * 'customs'
     *  --------
     */
    case STATE_CUSTOM:
        switch (event->type) {
        case YAML_SEQUENCE_START_EVENT:
            break;
        case YAML_MAPPING_START_EVENT:
            state = state_push_withvals(ctx, state, STATE_PLUGIN_START);
            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            if (add_section_type(conf, state) == -1) {
                flb_error("unable to add section type");
                return YAML_FAILURE;
            }
            break;
        case YAML_SEQUENCE_END_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;
    /* end of 'customs' */

    case STATE_PIPELINE:
        switch (event->type) {
        case YAML_SCALAR_EVENT:
            value = (char *) event->data.scalar.value;

            if (strcasecmp(value, "inputs") == 0) {
                state = state_push_section(ctx, STATE_PLUGIN_INPUT, SECTION_INPUT);
            }
            else if (strcasecmp(value, "filters") == 0) {
                state = state_push_section(ctx, STATE_PLUGIN_FILTER, SECTION_FILTER);
            }
            else if (strcasecmp(value, "outputs") == 0) {
                state = state_push_section(ctx, STATE_PLUGIN_OUTPUT, SECTION_OUTPUT);
            }
            else {
                yaml_error_plugin_category(ctx, state, event, value);
                return YAML_FAILURE;
            }

            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;
        case YAML_MAPPING_START_EVENT:
            break;
        case YAML_MAPPING_END_EVENT:
            state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_SECTION:
        switch (event->type) {
        case YAML_SCALAR_EVENT:
            value = (char *) event->data.scalar.value;

            if (strcasecmp(value, "env") == 0) {
                state = state_push_section(ctx, STATE_ENV, SECTION_ENV);
                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
            }
            else if (strcasecmp(value, "parsers") == 0) {
                state = state_push_section(ctx, STATE_PARSER, SECTION_PARSER);
                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
            }
            else if (strcasecmp(value, "multiline_parsers") == 0) {
                state = state_push_section(ctx, STATE_MULTILINE_PARSER, SECTION_MULTILINE_PARSER);
                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
            }
            else if (strcasecmp(value, "stream_processor") == 0) {
                state = state_push_section(ctx, STATE_STREAM_PROCESSOR, SECTION_STREAM_PROCESSOR);
                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
            }
            else if (strcasecmp(value, "plugins") == 0) {
                state = state_push_section(ctx, STATE_PLUGINS, SECTION_PLUGINS);
                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
            }
            else if (strcasecmp(value, "upstream_servers") == 0) {
                state = state_push_section(ctx, STATE_UPSTREAM_SERVERS, SECTION_UPSTREAM_SERVERS);
                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
            }
            else if (strcasecmp(value, "pipeline") == 0) {
                state = state_push_section(ctx, STATE_PIPELINE, SECTION_PIPELINE);
                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
            }
            else if (strcasecmp(value, "service") == 0) {

                if (ctx->service_set) {
                    yaml_error_definition(ctx, state, event, value);
                    return YAML_FAILURE;
                }

                state = state_push_section(ctx, STATE_SERVICE, SECTION_SERVICE);

                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }

                if (state_create_section(conf, state, value) == -1) {
                    flb_error("unable to allocate section: %s", value);
                    return YAML_FAILURE;
                }
                ctx->service_set = 1;
            }
            else if (strcasecmp(value, "customs") == 0) {
                state = state_push_section(ctx, STATE_CUSTOM, SECTION_CUSTOM);

                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
            }
            else if (strcasecmp(value, "includes") == 0) {
                state = state_push_section(ctx, STATE_INCLUDE, SECTION_INCLUDE);

                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
            }
            else if (strcasecmp(value, "extensions") == 0) {
                state = state_push_section(ctx, STATE_EXTENSIONS, SECTION_EXTENSIONS);

                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }

                if (state_create_section(conf, state, value) == -1) {
                    flb_error("unable to allocate section: %s", value);
                    return YAML_FAILURE;
                }
            }
            else {
                /* any other main section definition (e.g: similar to STATE_SERVICE) */
                state = state_push_section(ctx, STATE_OTHER, SECTION_OTHER);

                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }

                if (state_create_section(conf, state, value) == -1) {
                    flb_error("unable to allocate section: %s", value);
                    return YAML_FAILURE;
                }
            }
            break;
        case YAML_MAPPING_END_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        case YAML_DOCUMENT_END_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    /* service or others */
    case STATE_ENV:
    case STATE_SERVICE:
    case STATE_EXTENSIONS:
    case STATE_OTHER:
        switch(event->type) {
        case YAML_MAPPING_START_EVENT:
            state = state_push(ctx, STATE_SECTION_KEY);

            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;
        case YAML_SEQUENCE_START_EVENT:
            if (state->section != SECTION_ENV) {
                flb_error("env list is only allowed in env section");
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }

            state = state_push(ctx, STATE_ENV_LIST);
            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;
        case YAML_MAPPING_END_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }

            if (state->state != STATE_SECTION) {
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_SECTION_KEY:
        switch(event->type) {
        case YAML_SCALAR_EVENT:
            value = (char *) event->data.scalar.value;
            state = state_push_key(ctx, STATE_SECTION_VAL, value);

            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;
        case YAML_MAPPING_END_EVENT:
            state = state_pop(ctx);
            switch (state->state) {
            case STATE_SERVICE:
            case STATE_ENV:
            case STATE_EXTENSIONS:
            case STATE_OTHER:
                break;
            default:
                printf("BAD STATE FOR SECTION KEY POP=%s\n", state_str(state->state));
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_SECTION_VAL:
        switch(event->type) {
        case YAML_MAPPING_START_EVENT:
            if (state->section == SECTION_ENV) {
                flb_error("nested maps are not allowed in env section");
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }
            if (state->section != SECTION_SERVICE &&
                state->section != SECTION_EXTENSIONS) {
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }

            state = state_push_variant(ctx, state, 1);
            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;
        case YAML_SEQUENCE_START_EVENT:
            if (state->section == SECTION_ENV) {
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }
            if (state->section != SECTION_EXTENSIONS) {
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }

            state = state_push_variant(ctx, state, event->type == YAML_MAPPING_START_EVENT);
            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;
        case YAML_SCALAR_EVENT:
            value = (char *) event->data.scalar.value;

            /* Check if the incoming k/v pair set a config environment variable */
            if (state->section == SECTION_ENV) {
                keyval = flb_cf_env_var_add(conf,
                                            state->key, flb_sds_len(state->key),
                                            value, strlen(value),
                                            NULL, 0, 0);

                if (keyval == NULL) {
                    flb_error("unable to add key value");
                    return YAML_FAILURE;
                }
            }
            else if (state->section == SECTION_EXTENSIONS) {
                variant = state_variant_parse_scalar(event);
                if (variant == NULL) {
                    flb_error("unable to allocate memory for variant");
                    return YAML_FAILURE;
                }

                if (flb_cf_section_property_add_variant(conf,
                                                        state->cf_section->properties,
                                                        state->key,
                                                        flb_sds_len(state->key),
                                                        variant) == NULL) {
                    cfl_variant_destroy(variant);
                    flb_error("unable to insert variant");
                    return YAML_FAILURE;
                }
            }
            else {

                /* register key/value pair as a property */
                if (state->cf_section == NULL) {
                    flb_error("no section to register key value to");
                    return YAML_FAILURE;
                }

                if (flb_cf_section_property_add(conf, state->cf_section->properties,
                                                state->key, flb_sds_len(state->key),
                                                value, strlen(value)) < 0) {
                    flb_error("unable to add property");
                    return YAML_FAILURE;
                }
            }

            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }

            if (state->state != STATE_SECTION_KEY) {
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    /* Plugin types */
    case STATE_PLUGIN_INPUT:
    case STATE_PLUGIN_FILTER:
    case STATE_PLUGIN_OUTPUT:
        switch(event->type) {
        case YAML_SEQUENCE_START_EVENT:
            break;
        case YAML_SEQUENCE_END_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        case YAML_MAPPING_START_EVENT:
            state = state_push_withvals(ctx, state, STATE_PLUGIN_START);

            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }

            if (add_section_type(conf, state) == -1) {
                flb_error("unable to add section type");
                return YAML_FAILURE;
            }
            break;
        case YAML_SCALAR_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }

            if (state->state != STATE_SECTION) {
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }
            break;
        case YAML_MAPPING_END_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }

            if (state->state != STATE_SECTION_KEY) {
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_PLUGIN_START:
        switch(event->type) {
        case YAML_SCALAR_EVENT:
            /* Here is where we process all the plugin properties for customs, pipelines
             * and processors.
             */
            state = state_push_key(ctx, STATE_PLUGIN_VAL, (char *) event->data.scalar.value);

            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;
        case YAML_MAPPING_END_EVENT:
            print_current_properties(state);

            if (state->section == SECTION_PROCESSOR) {
                status = state_move_into_config_group(state, state->cf_group);

                if (status != YAML_SUCCESS) {
                    return status;
                }
            }
            else {
                status = state_copy_into_properties(state, conf, state->cf_section->properties);

                if (status != YAML_SUCCESS) {
                    return status;
                }
            }

            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        case YAML_SEQUENCE_START_EVENT: /* start a new group */

            if (state->key == NULL) {
                flb_error("no key");
                return YAML_FAILURE;
            }

            if (strcmp(state->key, "processors") == 0) {
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }

            state = state_push_list(ctx);

            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;
        case YAML_SEQUENCE_END_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_PLUGIN_KEY:
        switch(event->type) {
        case YAML_SCALAR_EVENT:
            /* Here is where we process all the plugin properties for customs, pipelines
             * and processors.
             */
            state = state_push_key(ctx, STATE_PLUGIN_VAL, (char *) event->data.scalar.value);

            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;
        case YAML_MAPPING_START_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }

            if (state->state != STATE_PLUGIN_START) {
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }
            break;
        case YAML_MAPPING_END_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }

            if (state->state != STATE_PLUGIN_START) {
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }
            break;
        case YAML_SEQUENCE_END_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_PLUGIN_VAL:
        switch(event->type) {
        case YAML_SCALAR_EVENT:

            /* register key/value pair as a property */
            if (cfl_kvlist_insert_string(state->keyvals, state->key, (char *)event->data.scalar.value) < 0) {
                flb_error("unable to insert string");
                return YAML_FAILURE;
            }

            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        case YAML_SEQUENCE_START_EVENT: /* start a new group */
            if (state->section == SECTION_PROCESSOR) {
                state = state_push_variant(ctx, state, 0);
            }
            else if (strcmp(state->key, "routes") == 0 ||
                     strcmp(state->key, "processors") == 0) {
                state = state_push_variant(ctx, state, 0);
            }
            else {
                state = state_push_list(ctx);
            }

            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;
        case YAML_MAPPING_START_EVENT:

            if (strcmp(state->key, "processors") == 0) {
                struct flb_cf_group *group;

                group = flb_cf_group_create(conf, state->cf_section,
                                             state->key,
                                             strlen(state->key));

                if (group == NULL) {
                    flb_error("unable to create processors group");
                    return YAML_FAILURE;
                }

                state->cf_group = group;
                state = state_push(ctx, STATE_INPUT_PROCESSORS);

                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }

                break;
            }

            if (state->section == SECTION_PROCESSOR) {
                /* when in a processor section, we allow plugins to have nested
                 * properties which are returned as a cfl_variant */
                state = state_push_variant(ctx, state, 1);

                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
                break;
            }

            if (strcmp(state->key, "routes") == 0 ||
                strcmp(state->key, "processors") == 0) {
                state = state_push_variant(ctx, state, 1);

                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
                break;
            }

            if (state->section == SECTION_INPUT &&
                strcmp(state->key, "telemetry") == 0) {
                /*
                 * Input telemetry is consumed structurally at load time. Other
                 * nested input maps keep the legacy group behavior.
                 */
                state = state_push_variant(ctx, state, 1);

                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
                break;
            }

            state = state_push(ctx, STATE_GROUP_KEY);

            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            /* create group */
            state->values = flb_cf_section_property_add_list(conf,
                                                             state->cf_section->properties,
                                                             state->key, flb_sds_len(state->key));

            if (state->values == NULL) {
                flb_error("no values");
                return YAML_FAILURE;
            }

            state->cf_group = flb_cf_group_create(conf, state->cf_section, state->key, strlen(state->key));

            if (state->cf_group == NULL) {
                flb_error("unable to create group");
                return YAML_FAILURE;
            }
            break;
        case YAML_SEQUENCE_END_EVENT:   /* end of group */
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }

            if (state->state != STATE_PLUGIN_KEY) {
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }

            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }

            if (state->state != STATE_PLUGIN_KEY) {
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
            }
            break;
        case YAML_MAPPING_END_EVENT:
            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_PLUGIN_VAL_LIST:
        switch(event->type) {
        case YAML_SCALAR_EVENT:

            if (state->values == NULL) {
                flb_error("unable to add values to list");
                return YAML_FAILURE;
            }

            if (cfl_array_append_string(state->values, (char *) event->data.scalar.value) < 0) {
                flb_error("unable to add values to list");
                return YAML_FAILURE;
            }
            break;
        case YAML_SEQUENCE_END_EVENT:

            /* register key/value pair as a property */
            if (cfl_kvlist_insert_array(state->keyvals, state->key, state->values) < 0) {
                flb_error("unable to insert key values");
                return YAML_FAILURE;
            }

            /* The key/value list now owns the array. */
            state->allocation_flags &= ~HAS_VALUES;
            state->values = NULL;

            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }

            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;

        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;


    case STATE_PLUGIN_VARIANT:
        switch(event->type) {
        case YAML_MAPPING_START_EVENT:
        case YAML_SEQUENCE_START_EVENT:  /* nested map or array */
            state = state_push_variant(ctx, state, event->type == YAML_MAPPING_START_EVENT);

            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;

        case YAML_SCALAR_EVENT:
            if (state->variant->type == CFL_VARIANT_KVLIST && state->variant_kvlist_key == NULL) {
                /* save the key for later */
                state->variant_kvlist_key = cfl_sds_create((const char *)event->data.scalar.value);
                if (state->variant_kvlist_key == NULL) {
                    flb_error("unable to allocate variant key");
                    return YAML_FAILURE;
                }
                break;
            }

            /* set the value */
            variant = state_variant_parse_scalar(event);

            if (variant == NULL) {
                flb_error("unable to allocate memory for variant");
                return YAML_FAILURE;
            }

            if (state_variant_set_child(ctx, state, variant)) {
                flb_error("unable to add key to list map");
                cfl_variant_destroy(variant);
                return YAML_FAILURE;
            }

            break;

        case YAML_MAPPING_END_EVENT:
        case YAML_SEQUENCE_END_EVENT:
            variant = state->variant;

            state = state_pop(ctx);

            if (state == NULL) {
                cfl_variant_destroy(variant);
                flb_error("no state left");
                return YAML_FAILURE;
            }

            if (state->state == STATE_PLUGIN_VAL) {
                /* set variant to the parent state keyvals */
                if (cfl_kvlist_insert(state->keyvals, state->key, variant) < 0) {
                    flb_error("unable to insert variant");
                    cfl_variant_destroy(variant);
                    return YAML_FAILURE;
                }

                state = state_pop(ctx);

                break;
            }
            else if (state->state == STATE_SECTION_VAL) {
                if (state->section == SECTION_ENV) {
                    flb_error("invalid type for env entry");
                    return YAML_FAILURE;
                }
                if (state->section != SECTION_SERVICE &&
                    state->section != SECTION_EXTENSIONS) {
                    flb_error("variant values are only valid in service and extensions sections");
                    return YAML_FAILURE;
                }

                if (flb_cf_section_property_add_variant(conf,
                                                        state->cf_section->properties,
                                                        state->key,
                                                        flb_sds_len(state->key),
                                                        variant) == NULL) {
                    cfl_variant_destroy(variant);
                    flb_error("unable to insert variant");
                    return YAML_FAILURE;
                }

                state = state_pop(ctx);
                if (state == NULL) {
                    flb_error("no state left");
                    return YAML_FAILURE;
                }

                break;
            }

            if (state->variant->type == CFL_VARIANT_KVLIST && state->variant_kvlist_key == NULL) {
                flb_error("invalid state, should have a variant key");
                cfl_variant_destroy(variant);
                return YAML_FAILURE;
            }

            if (state_variant_set_child(ctx, state, variant)) {
                flb_error("unable to add key to list map");
                cfl_variant_destroy(variant);
                return YAML_FAILURE;
            }

            break;

        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_INPUT_PROCESSORS:
        switch(event->type) {
            case YAML_MAPPING_START_EVENT:
                break;
            case YAML_MAPPING_END_EVENT:

                state = state_pop(ctx);

                if (state == NULL) {
                    flb_error("no state left");
                    return YAML_FAILURE;
                }

                state = state_pop(ctx);

                if (state == NULL) {
                    flb_error("no state left");
                    return YAML_FAILURE;
                }
                break;
            case YAML_SCALAR_EVENT:

                /* Check if we are entering a 'logs', 'metrics' or 'traces' section */
                value = (char *) event->data.scalar.value;

                if (strcasecmp(value, "logs") == 0) {
                    /* logs state */
                    state = state_push_key(ctx, STATE_INPUT_PROCESSOR, "logs");
                }
                else if (strcasecmp(value, "metrics") == 0) {
                    /* metrics state */
                    state = state_push_key(ctx, STATE_INPUT_PROCESSOR, "metrics");
                }
                else if (strcasecmp(value, "traces") == 0) {
                    /* metrics state */
                    state = state_push_key(ctx, STATE_INPUT_PROCESSOR, "traces");
                }
                else {
                    flb_error("[config] unknown processor '%s'", value);
                    yaml_error_event(ctx, state, event);
                    return YAML_FAILURE;
                }

                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
                break;
            default:
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
        };
        break;

    case STATE_INPUT_PROCESSOR:
        switch(event->type) {
            case YAML_SEQUENCE_START_EVENT:
                break;
            case YAML_SEQUENCE_END_EVENT:

                state = state_pop(ctx);

                if (state == NULL) {
                    flb_error("no state left");
                    return YAML_FAILURE;
                }
                break;
            case YAML_MAPPING_START_EVENT:

                state = state_push_withvals(ctx, state, STATE_PLUGIN_START);

                if (state == NULL) {
                    flb_error("unable to allocate state");
                    return YAML_FAILURE;
                }
                state->section = SECTION_PROCESSOR;
                break;
            case YAML_MAPPING_END_EVENT:
                return YAML_FAILURE;
                break;
            default:
                yaml_error_event(ctx, state, event);
                return YAML_FAILURE;
        };
        break;

    /* groups: a group is a sub-section and here we handle the key/value pairs. */
    case STATE_GROUP_KEY:
        switch(event->type) {
        case YAML_SCALAR_EVENT:
            /* grab current value (key) */
            value = (char *) event->data.scalar.value;

            state = state_push_key(ctx, STATE_GROUP_VAL, value);

            if (state == NULL) {
                flb_error("unable to allocate state");
                return YAML_FAILURE;
            }
            break;
        case YAML_MAPPING_START_EVENT:
            break;
        case YAML_MAPPING_END_EVENT:

            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }

            /* This is also the end of the plugin values mapping.
             * So we pop an additional state off the stack.
             */
            if (state->state == STATE_PLUGIN_VAL) {
                state = state_pop(ctx);

                if (state == NULL) {
                    flb_error("no state left");
                    return YAML_FAILURE;
                }
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_GROUP_VAL:
        switch(event->type) {
        case YAML_SCALAR_EVENT:
            value = (char *) event->data.scalar.value;

            /* add the kv pair to the active group properties */
            if (flb_cf_section_property_add(conf, state->cf_group->properties,
                                            state->key, flb_sds_len(state->key),
                                            value, strlen(value)) == NULL) {
                flb_error("unable to add property");
                return YAML_FAILURE;
            }

            state = state_pop(ctx);

            if (state == NULL) {
                flb_error("no state left");
                return YAML_FAILURE;
            }
            break;
        default:
            yaml_error_event(ctx, state, event);
            return YAML_FAILURE;
        }
        break;

    case STATE_STOP:
        break;
    }

    return YAML_SUCCESS;
}

static struct parser_state *state_start(struct local_ctx *ctx, struct file_state *file)
{
    struct parser_state *state;

    state = state_create(NULL, file);

    if (state != NULL) {
        cfl_list_add(&state->_head, &ctx->states);
    }

    return state;
}

static struct parser_state *state_push(struct local_ctx *ctx, enum state state_num)
{
    struct parser_state *last = NULL;
    struct parser_state *state;

    if (cfl_list_is_empty(&ctx->states)) {
        return NULL;
    }

    last = cfl_list_entry_last(&ctx->states, struct parser_state, _head);

    if (last == NULL) {
        return NULL;
    }

    state = state_create(last->file, last->file);

    if (state == NULL) {
        return NULL;
    }
    state->section = last->section;
    state->keyvals = last->keyvals;
    state->cf_section = last->cf_section;
    state->cf_group = last->cf_group;
    state->values = last->values;
    state->file = last->file;
    state->state = state_num;
    state->level = last->level + 1;
    state->key = last->key;

    cfl_list_add(&state->_head, &ctx->states);
    return state;
}

static struct parser_state *state_push_section(struct local_ctx *ctx,
                                               enum state state_num,
                                               enum section section)
{
    struct parser_state *state;

    state = state_push(ctx, state_num);

    if (state == NULL) {
        return NULL;
    }
    state->section = section;

    return state;
}

static struct parser_state *state_push_key(struct local_ctx *ctx,
                                           enum state state_num,
                                           const char *key)
{
    struct parser_state *state;
    flb_sds_t skey;

    if (key == NULL) {
        return NULL;
    }

    skey = flb_sds_create(key);

    if (skey == NULL) {
        return NULL;
    }

    state = state_push(ctx, state_num);

    if (state == NULL) {
        flb_sds_destroy(skey);
        return NULL;
    }

    state->key = skey;
    state->allocation_flags |= HAS_KEY;
    return state;
}

static int parse_uint64(const char *in, uint64_t *out)
{
    char *end;
    uint64_t val;

    errno = 0;
    val = strtoull(in, &end, 10);
    if (end == in || *end != 0 || errno)  {
        return -1;
    }

    *out = val;
    return 0;
}

static int parse_int64(const char *in, int64_t *out)
{
    char *end;
    int64_t val;

    errno = 0;
    val = strtoll(in, &end, 10);
    if (end == in || *end != 0 || errno)  {
        return -1;
    }

    *out = val;
    return 0;
}

static int parse_double(const char *in, double *out)
{
    char *end;
    double val;
    errno = 0;
    val = strtod(in, &end);
    if (end == in || *end != 0 || errno) {
        return -1;
    }
    *out = val;
    return 0;
}

static struct cfl_variant * state_variant_parse_scalar(yaml_event_t *event)
{
    int64_t i64;
    uint64_t u64;
    double d;
    char *value = (char *)event->data.scalar.value;

    if (event->data.scalar.style != YAML_PLAIN_SCALAR_STYLE) {
        /* return a string */
        return cfl_variant_create_from_string(value);
    }

    if (!strcmp(value, "null")) {
        return cfl_variant_create_from_null();
    }
    else if (!strcmp(value, "false")) {
        return cfl_variant_create_from_bool(0);
    }
    else if (!strcmp(value, "true")) {
        return cfl_variant_create_from_bool(1);
    }

    if (value[0] != '-' && parse_uint64(value, &u64) == 0) {
        return cfl_variant_create_from_uint64(u64);
    }
    else if (parse_int64(value, &i64) == 0) {
        return cfl_variant_create_from_int64(i64);
    }
    else if (parse_double(value, &d) == 0) {
        return cfl_variant_create_from_double(d);
    }

    /* treat as a string */
    return cfl_variant_create_from_string(value);
}

static int state_variant_set_child(struct local_ctx *ctx,
                                   struct parser_state *state,
                                   struct cfl_variant *variant)
{
    if (state->variant->type == CFL_VARIANT_ARRAY) {
        return cfl_array_append(state->variant->data.as_array, variant);
    }

    if (state->variant_kvlist_key == NULL) {
        return -1;
    }
    else {

        if (cfl_kvlist_insert(state->variant->data.as_kvlist,
                              state->variant_kvlist_key,
                              variant) < 0) {
            return -1;
        }
        cfl_sds_destroy(state->variant_kvlist_key);
        state->variant_kvlist_key = NULL;

    }

    return 0;
}

static struct parser_state *state_push_variant(struct local_ctx *ctx,
                                               struct parser_state *parent,
                                               int is_kvlist)
{
    struct parser_state *state;
    struct cfl_variant *variant;
    struct cfl_kvlist *kvlist;
    struct cfl_array *array;

    if (is_kvlist) {

      kvlist = cfl_kvlist_create();

      if (kvlist == NULL) {
          return NULL;
      }

      variant = cfl_variant_create_from_kvlist(kvlist);

      if (variant == NULL) {
        cfl_kvlist_destroy(kvlist);
        return NULL;
      }

    }
    else {

      array = cfl_array_create(10);

      if (array == NULL) {
          return NULL;
      }

      variant = cfl_variant_create_from_array(array);

      if (variant == NULL) {
        cfl_array_destroy(array);
        return NULL;
      }
    }

    state = state_push(ctx, STATE_PLUGIN_VARIANT);

    if (state == NULL) {
        cfl_variant_destroy(variant);
        return NULL;
    }

    state->variant = variant;
    state->variant_kvlist_key = NULL;

    return state;
}

static struct parser_state *state_push_withvals(struct local_ctx *ctx,
                                                struct parser_state *parent,
                                                enum state state_num)
{
    struct parser_state *state;
    struct cfl_kvlist *kvlist;

    kvlist = cfl_kvlist_create();

    if (kvlist == NULL) {
        return NULL;
    }

    state = state_push(ctx, state_num);

    if (state == NULL) {
        cfl_kvlist_destroy(kvlist);
        return NULL;
    }

    state->keyvals = kvlist;
    state->allocation_flags |= HAS_KEYVALS;

    return state;
}

static struct parser_state *state_push_list(struct local_ctx *ctx)
{
    struct cfl_array *values;
    struct parser_state *state;

    values = cfl_array_create(4);
    if (values == NULL) {
        return NULL;
    }

    state = state_push(ctx, STATE_PLUGIN_VAL_LIST);
    if (state == NULL) {
        cfl_array_destroy(values);
        return NULL;
    }

    cfl_array_resizable(values, CFL_TRUE);
    state->values = values;
    state->allocation_flags |= HAS_VALUES;

    return state;
}

static int state_create_section(struct flb_cf *conf, struct parser_state *state, char *name)
{

    if (state == NULL || conf == NULL || name == NULL) {
        return -1;
    }

    state->cf_section = flb_cf_section_create(conf, name, 0);
    if (state->cf_section == NULL) {
        return -1;
    }

    return 0;
}

static int state_create_group(struct flb_cf *conf, struct parser_state *state, char *name)
{
    if (state == NULL || conf == NULL || name == NULL) {
        return -1;
    }

    state->cf_group = flb_cf_group_create(conf, state->cf_section,
                                          name, strlen(name));

    if (state->cf_group == NULL) {
        return -1;
    }

    return YAML_SUCCESS;
}

static struct parser_state *state_pop_with_cleanup(struct local_ctx *ctx, int destroy_variants)
{
    struct parser_state *last;

    if (ctx == NULL) {
        return NULL;
    }

    if (cfl_list_is_empty(&ctx->states)) {
        return NULL;
    }

    last = cfl_list_entry_last(&ctx->states, struct parser_state, _head);
    cfl_list_del(&last->_head);

    if (last->allocation_flags & HAS_KEY) {
        flb_sds_destroy(last->key);
    }

    if (last->allocation_flags & HAS_KEYVALS) {
        cfl_kvlist_destroy(last->keyvals);
    }

    if (last->allocation_flags & HAS_VALUES) {
        cfl_array_destroy(last->values);
    }

    if (destroy_variants == FLB_TRUE) {
        /* Teardown associated variant stuffs */
        if (last->variant_kvlist_key != NULL) {
            cfl_sds_destroy(last->variant_kvlist_key);
        }

        if (last->variant != NULL) {
            cfl_variant_destroy(last->variant);
        }
    }

    /*
     * An env list entry belongs to the state of its mapping until the mapping
     * ends. If that state still has it, parsing stopped inside the entry.
     */
    if (last->state == STATE_ENV_LIST_KEY && last->env_var != NULL) {
        env_var_destroy(last->env_var);
    }

    state_destroy(last);

    if (cfl_list_is_empty(&ctx->states)) {
        return NULL;
    }

    return cfl_list_entry_last(&ctx->states, struct parser_state, _head);
}

static struct parser_state *state_pop(struct local_ctx *ctx)
{
    return state_pop_with_cleanup(ctx, FLB_FALSE);
}

static void state_destroy(struct parser_state *s)
{
    flb_free(s);
}

static struct parser_state *state_create(struct file_state *parent, struct file_state *file)
{
    struct parser_state *state;

    /* allocate context */
    state = flb_calloc(1, sizeof(struct parser_state));

    if (!state) {
        flb_errno();
        return NULL;
    }

    state->file = file;
#ifndef FLB_HAVE_STATIC_CONF

    if (parent) {
       state->file->parent = parent;
    }

#else

    state->file->name = "***static***";
    state->file->path = "***static***";

#endif

    return state;
}

#ifdef FLB_SYSTEM_WINDOWS
static int get_handle_identity(HANDLE handle, struct file_identity *state)
{
    BY_HANDLE_FILE_INFORMATION identity;

    if (handle == INVALID_HANDLE_VALUE) {
        return -1;
    }
    state->has_windows_identity = GetFileInformationByHandleEx(handle, FileIdInfo,
                                                               &state->windows_identity,
                                                               sizeof(FILE_ID_INFO));
    if (state->has_windows_identity) {
        return 0;
    }
    if (!GetFileInformationByHandle(handle, &identity)) {
        return -1;
    }
    state->device = identity.dwVolumeSerialNumber;
    state->inode = ((uint64_t) identity.nFileIndexHigh << 32) | identity.nFileIndexLow;
    return 0;
}
#endif

/* Capture identities once, independently of path aliases or replacements. */
static int get_file_identity(FILE *file, struct file_identity *state)
{
#ifdef FLB_SYSTEM_WINDOWS
    return get_handle_identity((HANDLE) _get_osfhandle(_fileno(file)), state);
#else
#ifdef FLB_SYSTEM_LINUX
    struct stat64 identity;

    if (fstat64(fileno(file), &identity) != 0) {
#else
    struct stat identity;

    if (fstat(fileno(file), &identity) != 0) {
#endif
        return -1;
    }
    state->device = identity.st_dev;
    state->inode = identity.st_ino;
    return 0;
#endif
}

static int get_directory_identity(const char *path, struct file_identity *state)
{
#ifdef FLB_SYSTEM_WINDOWS
    HANDLE handle;
    int ret;
    char drive_root[4];

    if (path[0] != '\0' && path[1] == ':' && path[2] == '\0') {
        drive_root[0] = path[0];
        drive_root[1] = ':';
        drive_root[2] = '\\';
        drive_root[3] = '\0';
        path = drive_root;
    }

    handle = CreateFileA(path, 0,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (handle == INVALID_HANDLE_VALUE) {
        return -1;
    }
    ret = get_handle_identity(handle, state);
    CloseHandle(handle);
    return ret;
#else
#ifdef FLB_SYSTEM_LINUX
    struct stat64 identity;

    if (stat64(path, &identity) != 0) {
#else
    struct stat identity;

    if (stat(path, &identity) != 0) {
#endif
        return -1;
    }
    state->device = identity.st_dev;
    state->inode = identity.st_ino;
    return 0;
#endif
}

static int file_identity_equal(struct file_identity *left, struct file_identity *right)
{
#ifdef FLB_SYSTEM_WINDOWS
    const FILE_ID_INFO *left_identity;
    const FILE_ID_INFO *right_identity;

    if (left->has_windows_identity || right->has_windows_identity) {
        if (!left->has_windows_identity || !right->has_windows_identity) {
            return FLB_FALSE;
        }

        left_identity = &left->windows_identity;
        right_identity = &right->windows_identity;
        if (left_identity->VolumeSerialNumber != right_identity->VolumeSerialNumber) {
            return FLB_FALSE;
        }

        return memcmp(left_identity->FileId.Identifier, right_identity->FileId.Identifier,
                      sizeof(left_identity->FileId.Identifier)) == 0;
    }
#endif
    return left->device == right->device && left->inode == right->inode;
}

static int file_context_equal(struct file_state *left, struct file_state *right)
{
    if (!file_identity_equal(&left->identity, &right->identity) ||
        !file_identity_equal(&left->directory_identity, &right->directory_identity)) {
        return FLB_FALSE;
    }
    if (left->directory_context == NULL && right->directory_context == NULL) {
        return FLB_TRUE;
    }
    if (left->directory_context == NULL || right->directory_context == NULL) {
        return FLB_FALSE;
    }
    return strcmp(left->directory_context, right->directory_context) == 0;
}

/* The event graph owns libyaml events; edges and aliases only borrow nodes.
 * Includes splice root pairs at the include site, before section interpretation.
 * Keeping alias edges (rather than copying trees) preserves anchor rebinding and
 * lets the resolver reject cycles and bound expansion independently of input size.
 */
#define YAML_COMPOSE_DEPTH 128
#define YAML_COMPOSE_NODES 65536
#define YAML_COMPOSE_FILES 4096
#define YAML_COMPOSE_WORK 1048576
#define YAML_COMPOSE_BYTES (64 * 1024 * 1024)

struct yaml_node {
    yaml_event_t event;
    yaml_event_t end;
    char *file;
    struct yaml_node **children;
    size_t count;
    size_t capacity;
    size_t explicit_count;
    flb_sds_t service_key;
    struct yaml_node *alias;
    struct yaml_node *next;
    struct yaml_node *anchor_next;
    int resolved;
    int yaml_1_2;
    int complete;
    size_t expanded_nodes;
    size_t expanded_bytes;
    size_t height;
};

struct yaml_composition {
    struct yaml_node root;
    struct yaml_node *nodes;
    struct yaml_node *anchors;
    size_t node_count;
    size_t file_count;
    size_t bytes;
    size_t work;
    size_t emitted_bytes;
    size_t input_bytes;
};

struct yaml_composition_input {
    FILE *file;
    char *name;
    struct yaml_composition *composition;
};

/* Bound parser input too: comments and tag directives need not create nodes. */
static int compose_input(void *data, unsigned char *buffer, size_t size, size_t *size_read)
{
    struct yaml_composition_input *input = data;

    *size_read = fread(buffer, 1, size, input->file);
    if (*size_read > YAML_COMPOSE_BYTES - input->composition->input_bytes) {
        flb_error("[config] YAML input byte limit exceeded in %s", input->name);
        return 0;
    }
    input->composition->input_bytes += *size_read;
    return !ferror(input->file);
}

static int compose_error(struct yaml_node *node, const char *message)
{
    flb_error("[config] YAML composition error in %s:%zu:%zu: %s",
              node->file ? node->file : "<configuration>",
              node->event.start_mark.line + 1,
              node->event.start_mark.column + 1, message);
    return -1;
}

static int compose_work(struct yaml_composition *composition, struct yaml_node *node)
{
    if (++composition->work > YAML_COMPOSE_WORK) {
        return compose_error(node, "composition work limit exceeded");
    }
    return 0;
}

static int compose_append(struct yaml_composition *composition, struct yaml_node *parent,
                          struct yaml_node *child)
{
    struct yaml_node **children;
    size_t capacity;

    if (compose_work(composition, child) != 0) {
        return -1;
    }
    if (parent->count == parent->capacity) {
        capacity = parent->capacity ? parent->capacity * 2 : 8;
        children = flb_realloc(parent->children, capacity * sizeof(*children));
        if (children == NULL) {
            return -1;
        }
        parent->children = children;
        parent->capacity = capacity;
    }
    parent->children[parent->count++] = child;
    return 0;
}

static yaml_char_t *compose_anchor(struct yaml_node *node)
{
    switch (node->event.type) {
    case YAML_SCALAR_EVENT:
        return node->event.data.scalar.anchor;
    case YAML_MAPPING_START_EVENT:
        return node->event.data.mapping_start.anchor;
    case YAML_SEQUENCE_START_EVENT:
        return node->event.data.sequence_start.anchor;
    default:
        return NULL;
    }
}

static int compose_parse_event(yaml_parser_t *parser, yaml_event_t *event, char *file)
{
    if (!yaml_parser_parse(parser, event)) {
        if (parser->problem) {
            flb_error("[config] invalid YAML in file %s at line %zu, column %zu: %s",
                      file, parser->problem_mark.line + 1, parser->problem_mark.column + 1,
                      parser->problem);
            if (parser->problem_mark.line > 0) {
                flb_error("[config] hint: check line %zu (above) for missing ':' "
                          "or incorrect indentation", parser->problem_mark.line);
            }
        }
        else {
            flb_error("[config] invalid YAML format in file %s at line %zu, column %zu",
                      file, parser->problem_mark.line + 1, parser->problem_mark.column + 1);
            if (parser->problem_mark.line > 0) {
                flb_error("[config] hint: check line %zu for syntax issues",
                          parser->problem_mark.line);
            }
        }
        return -1;
    }
    return 0;
}

static int compose_scalar_is(struct yaml_node *node, const char *value)
{
    return node->event.type == YAML_SCALAR_EVENT &&
           strcmp((char *) node->event.data.scalar.value, value) == 0;
}

static int compose_resolve(struct yaml_composition *, struct yaml_node *, int);
static struct yaml_node *compose_target(struct yaml_node *);

/* Literal include lists are expanded one item at a time. Resolving the entire
 * list first would bind aliases before preceding includes can define/rebind them.
 * Aliased lists have already bound their members at their definition site.
 */
static int compose_include(struct flb_cf *conf, struct local_ctx *ctx,
                           struct file_state *file, struct yaml_node *path)
{
    struct parser_state state = {0};
    struct yaml_node *reference = path;
    char *value;
    size_t length;
    int ret;

    if (compose_resolve(ctx->composition, path, 0) != 0) {
        return -1;
    }
    path = compose_target(path);
    if (path->event.type != YAML_SCALAR_EVENT) {
        return compose_error(path, "include path must be a scalar");
    }
    value = (char *) path->event.data.scalar.value;
    length = path->event.data.scalar.length;
    if (memchr(value, '\0', length)) {
        return compose_error(reference, "include path contains a null character");
    }
    if (strncmp(value, "$overlay", 8) == 0 &&
        (value[8] == ' ' || value[8] == '\t' || value[8] == '\0')) {
        if (file->include_parent && !file->overlay_root) {
            return compose_error(reference, "$overlay requires an entry or overlay file");
        }
        value += 8;
        value += strspn(value, " \t");
        if (*value == '\0') {
            return compose_error(reference, "$overlay requires a file path");
        }
        length = strlen(value);
        if (++ctx->overlay_count >= YAML_COMPOSE_FILES ||
            length > YAML_COMPOSE_BYTES - ctx->composition->bytes) {
            return compose_error(reference, "overlay include limit exceeded");
        }
        ctx->composition->bytes += length;
        if (flb_slist_add(&file->overlays, value) < 0) {
            return -1;
        }
        return 0;
    }
    state.file = file;
    if (strchr(value, '*')) {
        ret = read_glob(conf, ctx, &state, value, read_config);
    }
    else {
        ret = read_config(conf, ctx, file, value, FLB_FALSE);
    }
    if (ret < 0) {
        flb_error("[config] including file '%s' at %s:%zu",
                  value, reference->file, reference->event.start_mark.line + 1);
        return compose_error(reference, "could not compose included file");
    }
    return 0;
}

/* mode: ordinary node (0), document root (1), literal include list (2). */
static struct yaml_node *compose_node(struct flb_cf *conf, struct local_ctx *ctx,
                                     struct file_state *file, yaml_parser_t *parser,
                                     yaml_event_t *event, int depth, int mode)
{
    struct yaml_composition *composition;
    struct yaml_node *node;
    struct yaml_node *child;
    struct yaml_node *key;
    struct yaml_node *anchor;
    yaml_event_t next;
    yaml_event_type_t end_type;
    size_t i;
    size_t bytes;
    yaml_char_t *tag = NULL;
    int child_mode;

    composition = ctx->composition;
    node = flb_calloc(1, sizeof(*node));
    if (node == NULL) {
        yaml_event_delete(event);
        return NULL;
    }
    node->yaml_1_2 = file->yaml_1_2;
    node->event = *event;
    memset(event, 0, sizeof(*event));
    node->next = composition->nodes;
    composition->nodes = node;
    node->file = flb_strdup(file->name);
    if (node->file == NULL) {
        return NULL;
    }
    bytes = strlen(node->file);
    if (node->event.type == YAML_SCALAR_EVENT) {
        bytes += node->event.data.scalar.length;
        tag = node->event.data.scalar.tag;
    }
    else if (node->event.type == YAML_MAPPING_START_EVENT) {
        tag = node->event.data.mapping_start.tag;
    }
    else if (node->event.type == YAML_SEQUENCE_START_EVENT) {
        tag = node->event.data.sequence_start.tag;
    }
    if (tag) {
        bytes += strlen((char *) tag);
    }
    if (compose_anchor(node)) {
        bytes += strlen((char *) compose_anchor(node));
    }
    if (node->event.type == YAML_ALIAS_EVENT) {
        bytes += strlen((char *) node->event.data.alias.anchor);
    }
    composition->bytes += bytes;
    if (++composition->node_count > YAML_COMPOSE_NODES ||
        composition->bytes > YAML_COMPOSE_BYTES || depth > YAML_COMPOSE_DEPTH) {
        compose_error(node, "YAML input size or nesting limit exceeded");
        return NULL;
    }
    if (compose_anchor(node)) {
        node->anchor_next = composition->anchors;
        composition->anchors = node;
    }
    if (node->event.type == YAML_ALIAS_EVENT) {
        for (anchor = composition->anchors; anchor; anchor = anchor->anchor_next) {
            if (compose_work(composition, node) != 0) {
                return NULL;
            }
            if (strcmp((char *) compose_anchor(anchor),
                       (char *) node->event.data.alias.anchor) == 0) {
                node->alias = anchor;
                node->complete = 1;
                return node;
            }
        }
        compose_error(node, "unresolved alias (anchors must precede aliases)");
        return NULL;
    }
    if (node->event.type == YAML_SCALAR_EVENT) {
        node->complete = 1;
        return node;
    }
    if (node->event.type != YAML_MAPPING_START_EVENT &&
        node->event.type != YAML_SEQUENCE_START_EVENT) {
        compose_error(node, "expected a scalar, mapping, sequence or alias");
        return NULL;
    }
    end_type = node->event.type == YAML_MAPPING_START_EVENT ?
               YAML_MAPPING_END_EVENT : YAML_SEQUENCE_END_EVENT;
    while (1) {
        if (compose_parse_event(parser, &next, file->name) != 0) {
            return NULL;
        }
        if (next.type == end_type) {
            node->end = next;
            node->complete = 1;
            break;
        }
        child_mode = 0;
        if (mode == 1 && node->count % 2 == 1) {
            key = node->children[node->count - 1];
            if (key->event.type == YAML_SCALAR_EVENT &&
                strcasecmp((char *) key->event.data.scalar.value, "includes") == 0) {
                child_mode = 2;
            }
        }
        child = compose_node(conf, ctx, file, parser, &next, depth + 1, child_mode);
        if (child == NULL || compose_append(composition, node, child) != 0) {
            return NULL;
        }
        if (mode == 2 && node->event.type == YAML_SEQUENCE_START_EVENT) {
            if (compose_include(conf, ctx, file, child) != 0) {
                return NULL;
            }
        }
        if (mode != 1 || node->count % 2 != 0) {
            continue;
        }
        key = node->children[node->count - 2];
        if (compose_scalar_is(key, "defaults")) {
            if (compose_target(child)->event.type != YAML_MAPPING_START_EVENT) {
                compose_error(child, "defaults must be a mapping");
                return NULL;
            }
        }
        else if (key->event.type == YAML_SCALAR_EVENT &&
                 strcasecmp((char *) key->event.data.scalar.value, "includes") == 0) {
            if (child->event.type == YAML_SEQUENCE_START_EVENT) {
                /* Literal list items were composed while parsing the sequence. */
                continue;
            }
            if (compose_resolve(composition, child, 0) != 0) {
                return NULL;
            }
            child = compose_target(child);
            if (child->event.type != YAML_SEQUENCE_START_EVENT) {
                compose_error(child, "includes must be a sequence");
                return NULL;
            }
            for (i = 0; i < child->count; i++) {
                if (compose_include(conf, ctx, file, child->children[i]) != 0) {
                    return NULL;
                }
            }
        }
        else if (compose_append(composition, &composition->root, key) != 0 ||
                 compose_append(composition, &composition->root, child) != 0) {
            return NULL;
        }
    }
    return node;
}

static int compose_merge_key(struct yaml_node *node)
{
    yaml_char_t *tag;

    if (node->event.type != YAML_SCALAR_EVENT) {
        return 0;
    }
    tag = node->event.data.scalar.tag;
    return (tag && strcmp((char *) tag, "tag:yaml.org,2002:merge") == 0) ||
           (!tag && !node->yaml_1_2 && node->event.data.scalar.style == YAML_PLAIN_SCALAR_STYLE &&
            compose_scalar_is(node, "<<"));
}

static struct yaml_node *compose_target(struct yaml_node *node)
{
    return node->alias ? node->alias : node;
}

static int compose_has_key(struct yaml_composition *composition, struct yaml_node *map,
                           struct yaml_node *key)
{
    size_t i;

    for (i = 0; i < map->count; i += 2) {
        if (compose_work(composition, key) != 0) {
            return -1;
        }
        if (compose_scalar_is(map->children[i], (char *) key->event.data.scalar.value)) {
            return 1;
        }
    }
    return 0;
}

static int compose_merge(struct yaml_composition *composition, struct yaml_node *result,
                         struct yaml_node *source)
{
    size_t i;
    int found;

    source = compose_target(source);
    if (source->event.type != YAML_MAPPING_START_EVENT) {
        return compose_error(source, "merge operand must be a mapping or a sequence of mappings");
    }
    for (i = 0; i < source->count; i += 2) {
        found = compose_has_key(composition, result, source->children[i]);
        if (found < 0) {
            return -1;
        }
        if (!found &&
            (compose_append(composition, result, source->children[i]) != 0 ||
             compose_append(composition, result, source->children[i + 1]) != 0)) {
            return -1;
        }
    }
    return 0;
}

static int compose_resolve(struct yaml_composition *composition, struct yaml_node *node, int depth)
{
    struct yaml_node result = {0};
    struct yaml_node *source;
    size_t i;
    size_t j;
    int ret = -1;

    if (node->resolved == 2) {
        return 0;
    }
    if (!node->complete || node->resolved == 1 || depth > YAML_COMPOSE_DEPTH) {
        return compose_error(node, "recursive alias or excessive expansion depth");
    }
    node->resolved = 1;
    if (node->alias) {
        if (compose_resolve(composition, node->alias, depth + 1) != 0) {
            return -1;
        }
        node->alias = compose_target(node->alias);
    }
    for (i = 0; i < node->count; i++) {
        if (compose_resolve(composition, node->children[i], depth + 1) != 0) {
            return -1;
        }
        node->children[i] = compose_target(node->children[i]);
    }
    if (node->event.type == YAML_MAPPING_START_EVENT) {
        /* Explicit entries win regardless of the position of the merge key.
         * Preserve duplicate explicit entries for the existing section parser.
         */
        for (i = 0; i < node->count; i += 2) {
            if (node->children[i]->event.type != YAML_SCALAR_EVENT) {
                compose_error(node->children[i], "configuration mapping keys must be scalars");
                goto done;
            }
            if (!compose_merge_key(node->children[i]) &&
                (compose_append(composition, &result, node->children[i]) != 0 ||
                 compose_append(composition, &result, node->children[i + 1]) != 0)) {
                goto done;
            }
        }
        node->explicit_count = result.count;
        for (i = 0; i < node->count; i += 2) {
            if (!compose_merge_key(node->children[i])) {
                continue;
            }
            source = node->children[i + 1];
            if (source->event.type == YAML_SEQUENCE_START_EVENT) {
                for (j = 0; j < source->count; j++) {
                    if (compose_merge(composition, &result, source->children[j]) != 0) {
                        goto done;
                    }
                }
            }
            else if (compose_merge(composition, &result, source) != 0) {
                goto done;
            }
        }
        flb_free(node->children);
        node->children = result.children;
        node->count = result.count;
        node->capacity = result.capacity;
        result.children = NULL;
    }
    /* Compute expansion cost once per graph node, before allocating runtime
     * variants. Saturating checks reject exponential DAGs without expanding them.
     */
    if (node->alias) {
        node->expanded_nodes = node->alias->expanded_nodes;
        node->expanded_bytes = node->alias->expanded_bytes;
        node->height = node->alias->height;
    }
    else {
        node->expanded_nodes = node->end.type ? 2 : 1;
        node->expanded_bytes = node->event.type == YAML_SCALAR_EVENT ?
                               node->event.data.scalar.length : 0;
        node->height = 1;
        for (i = 0; i < node->count; i++) {
            source = node->children[i];
            if (source->expanded_nodes > YAML_COMPOSE_WORK - node->expanded_nodes ||
                source->expanded_bytes > YAML_COMPOSE_BYTES - node->expanded_bytes ||
                source->height >= YAML_COMPOSE_DEPTH) {
                compose_error(node, "YAML expansion limit exceeded");
                goto done;
            }
            node->expanded_nodes += source->expanded_nodes;
            node->expanded_bytes += source->expanded_bytes;
            if (node->height <= source->height) {
                node->height = source->height + 1;
            }
        }
    }
    node->resolved = 2;
    ret = 0;
done:
    flb_free(result.children);
    return ret;
}

/* Generic mapping resolution puts explicit pairs first, followed by inherited
 * pairs in merge precedence order. Apply the consumer's key comparison only
 * when emitting a section: an alias can share this map with other consumers.
 */
static int compose_shadowed(struct flb_cf *conf, struct yaml_composition *composition,
                            struct yaml_node *map, size_t index, int service)
{
    struct yaml_node *key;
    const char *candidate = NULL;
    const char *name;
    size_t i;

    for (i = index; ; i -= 2) {
        key = map->children[i];
        name = (char *) key->event.data.scalar.value;
        if (compose_work(composition, key) != 0) {
            return -1;
        }
        if (service && key->event.data.scalar.length > 0) {
            if (!key->service_key) {
                key->service_key = flb_cf_key_translate(conf, (char *) name, key->event.data.scalar.length);
                if (!key->service_key || flb_sds_trim(key->service_key) < 0) {
                    return -1;
                }
            }
            name = key->service_key;
        }
        if (candidate && strcasecmp(name, candidate) == 0) {
            return 1;
        }
        if (i == 0) {
            break;
        }
        if (i == index) {
            candidate = name;
        }
    }
    return 0;
}

static int compose_emit(struct flb_cf *conf, struct local_ctx *ctx,
                        struct yaml_node *node, int depth, int service)
{
    size_t i;
    int skip;
    int child_service;
    int root = node == &ctx->composition->root;

    node = compose_target(node);
    if (depth > YAML_COMPOSE_DEPTH || compose_work(ctx->composition, node) != 0) {
        return compose_error(node, "YAML expansion limit exceeded");
    }
    if (node->event.type == YAML_SCALAR_EVENT) {
        ctx->composition->emitted_bytes += node->event.data.scalar.length;
        if (ctx->composition->emitted_bytes > YAML_COMPOSE_BYTES) {
            return compose_error(node, "expanded scalar size limit exceeded");
        }
    }
    ctx->event_file = node->file;
    if (!consume_event(conf, ctx, &node->event)) {
        return -1;
    }
    for (i = 0; i < node->count; i++) {
        if ((root || service) && node->event.type == YAML_MAPPING_START_EVENT &&
            i % 2 == 0 && i >= node->explicit_count) {
            skip = compose_shadowed(conf, ctx->composition, node, i, service);
            if (skip < 0) {
                return -1;
            }
            if (skip) {
                i++;
                continue;
            }
        }
        child_service = root && i % 2 == 1 &&
                        strcasecmp((char *) node->children[i - 1]->event.data.scalar.value, "service") == 0;
        if (compose_emit(conf, ctx, node->children[i], depth + 1, child_service) != 0) {
            return -1;
        }
    }
    ctx->event_file = node->file;
    if (node->end.type && !consume_event(conf, ctx, &node->end)) {
        return -1;
    }
    return 0;
}

static void compose_destroy(struct yaml_composition *composition)
{
    struct yaml_node *node;
    struct yaml_node *next;

    for (node = composition->nodes; node; node = next) {
        next = node->next;
        yaml_event_delete(&node->event);
        yaml_event_delete(&node->end);
        flb_sds_destroy(node->service_key);
        flb_free(node->file);
        flb_free(node->children);
        flb_free(node);
    }
    flb_free(composition->root.children);
}

/* Parse one stream. The root must be a mapping; multiple documents retain the
 * existing parser's shared service uniqueness constraint.
 */
static int compose_read(struct flb_cf *conf, struct local_ctx *ctx,
                        struct file_state *file, yaml_parser_t *parser)
{
    yaml_event_t event;
    struct yaml_node *root;
    struct yaml_node *inherited_anchors = ctx->composition->anchors;
    int in_document = 0;
    size_t documents = 0;

    while (1) {
        if (compose_parse_event(parser, &event, file->name) != 0) {
            return -1;
        }
        if (event.type == YAML_STREAM_END_EVENT) {
            yaml_event_delete(&event);
            return 0;
        }
        if (event.type == YAML_DOCUMENT_START_EVENT) {
            file->yaml_1_2 = event.data.document_start.version_directive &&
                             event.data.document_start.version_directive->minor >= 2;
            if (documents > 0) {
                ctx->composition->anchors = inherited_anchors;
            }
            documents++;
            if (documents > 1 && file->overlay_root) {
                flb_error("[config] expected one YAML document per overlay file in %s", file->name);
                yaml_event_delete(&event);
                return -1;
            }
            in_document = 1;
        }
        else if (in_document) {
            if (event.type != YAML_MAPPING_START_EVENT) {
                flb_error("[config] YAML root must be a mapping in %s:%zu",
                          file->name, event.start_mark.line + 1);
                yaml_event_delete(&event);
                return -1;
            }
            root = compose_node(conf, ctx, file, parser, &event, 0, 1);
            if (root == NULL) {
                return -1;
            }
            if (documents > 1 && !file->include_parent && ctx->overlay_count) {
                return compose_error(root, "overlays require a single entry document");
            }
            in_document = 0;
        }
        yaml_event_delete(&event);
    }
}

static int compose_interpret(struct flb_cf *conf, struct local_ctx *ctx, char *file_path)
{
    struct yaml_composition *composition = ctx->composition;
    struct yaml_node *node;
    struct file_state file = {0};
    yaml_event_t event = {0};
    int ret = -1;
    size_t i;

    composition->root.complete = 1;
    composition->root.event.type = YAML_MAPPING_START_EVENT;
    composition->root.end.type = YAML_MAPPING_END_EVENT;
    composition->root.file = file_path;
    /* Validate unused defaults too, including recursive graphs. */
    for (node = composition->nodes; node; node = node->next) {
        if (compose_resolve(composition, node, 0) != 0) {
            return -1;
        }
    }
    if (compose_resolve(composition, &composition->root, 0) != 0) {
        return -1;
    }
    for (i = 0; i < composition->root.count; i += 2) {
        node = composition->root.children[i];
        if (strcasecmp((char *) node->event.data.scalar.value, "includes") == 0 ||
            compose_scalar_is(node, "defaults")) {
            return compose_error(node, "includes and defaults must be literal root entries");
        }
    }
    file.name = file_path;
    if (state_start(ctx, &file) == NULL) {
        return -1;
    }
    event.type = YAML_STREAM_START_EVENT;
    if (!consume_event(conf, ctx, &event)) {
        goto done;
    }
    event.type = YAML_DOCUMENT_START_EVENT;
    if (!consume_event(conf, ctx, &event) ||
        compose_emit(conf, ctx, &composition->root, 0, FLB_FALSE) != 0) {
        goto done;
    }
    event.type = YAML_DOCUMENT_END_EVENT;
    if (!consume_event(conf, ctx, &event)) {
        goto done;
    }
    event.type = YAML_STREAM_END_EVENT;
    if (!consume_event(conf, ctx, &event)) {
        goto done;
    }
    ret = 0;
done:
    while (state_pop_with_cleanup(ctx, FLB_TRUE)) {
    }
    return ret;
}

/* Overlay ordinary configuration values after each YAML document has been
 * interpreted. Only service maps recurse. Lists and input properties replace
 * their corresponding value as a unit.
 */
static int overlay_properties(struct local_ctx *ctx, struct cfl_kvlist *target,
                              struct cfl_kvlist *patch, int depth, int service)
{
    struct cfl_list *head;
    struct cfl_list *next;
    struct cfl_list *other;
    struct cfl_list *tmp;
    struct cfl_kvpair *pair;
    struct cfl_kvpair *old;
    struct cfl_variant *value;
    int merged;

    cfl_list_foreach_safe(head, next, &patch->list) {
        pair = cfl_list_entry(head, struct cfl_kvpair, _head);
        merged = FLB_FALSE;
        cfl_list_foreach_safe(other, tmp, &target->list) {
            old = cfl_list_entry(other, struct cfl_kvpair, _head);
            if (++ctx->composition->work > YAML_COMPOSE_WORK || depth > YAML_COMPOSE_DEPTH) {
                flb_error("[config] overlay composition limit exceeded");
                return -1;
            }
            if ((depth == 0 ? strcasecmp(old->key, pair->key) : strcmp(old->key, pair->key)) != 0) {
                continue;
            }
            if (!merged && service && old->val->type == CFL_VARIANT_KVLIST &&
                pair->val->type == CFL_VARIANT_KVLIST) {
                if (overlay_properties(ctx, old->val->data.as_kvlist, pair->val->data.as_kvlist,
                                       depth + 1, service) < 0) {
                    return -1;
                }
                merged = FLB_TRUE;
            }
            else {
                cfl_kvpair_destroy(old);
            }
        }
        if (merged) {
            cfl_kvpair_destroy(pair);
        }
    }
    /* Keep repeatable plugin properties from the same layer in their original order. */
    cfl_list_foreach(head, &patch->list) {
        pair = cfl_list_entry(head, struct cfl_kvpair, _head);
        value = cfl_kvpair_take_value(pair);
        if (cfl_kvlist_insert(target, pair->key, value) < 0) {
            cfl_variant_destroy(value);
            return -1;
        }
    }
    return 0;
}

static const char *overlay_string(struct flb_cf_section *section, char *key)
{
    struct cfl_variant *v;

    v = cfl_kvlist_fetch(section->properties, key);
    if (v && v->type == CFL_VARIANT_STRING && v->data.as_string[0]) {
        return v->data.as_string;
    }
    return NULL;
}

static int compare_input_aliases(const void *left, const void *right)
{
    return strcmp(*(const char * const *) left, *(const char * const *) right);
}

/* Validate before moving properties out of a layer: aliases are borrowed strings. */
static int overlay_validate_aliases(struct flb_cf *layer)
{
    struct mk_list *head;
    struct flb_cf_section *input;
    struct cfl_list *entry;
    struct cfl_kvpair *property;
    const char **aliases;
    const char *alias;
    int names;
    int alias_keys;
    size_t count = 0;
    size_t i;

    if (mk_list_is_empty(&layer->inputs) == 0) {
        return 0;
    }
    aliases = flb_calloc(mk_list_size(&layer->inputs), sizeof(*aliases));
    if (!aliases) {
        return -1;
    }
    mk_list_foreach(head, &layer->inputs) {
        input = mk_list_entry(head, struct flb_cf_section, _head_section);
        names = 0;
        alias_keys = 0;
        cfl_list_foreach(entry, &input->properties->list) {
            property = cfl_list_entry(entry, struct cfl_kvpair, _head);
            if (strcasecmp(property->key, "alias") == 0) {
                alias_keys++;
            }
            else if (strcasecmp(property->key, "name") == 0) {
                names++;
            }
        }
        alias = overlay_string(input, "alias");
        if (names != 1 || !overlay_string(input, "name") ||
            alias_keys > 1 || (alias_keys && !alias)) {
            flb_error("[config] overlay inputs require one plugin name and at most one nonempty alias");
            flb_free(aliases);
            return -1;
        }
        if (alias) {
            aliases[count++] = alias;
        }
    }
    qsort(aliases, count, sizeof(*aliases), compare_input_aliases);
    for (i = 1; i < count; i++) {
        if (strcmp(aliases[i - 1], aliases[i]) == 0) {
            flb_error("[config] duplicate input alias '%s' within configuration layer", aliases[i]);
            flb_free(aliases);
            return -1;
        }
    }
    flb_free(aliases);
    return 0;
}

/* Routed inputs also support a sequence consumed by flb_router_config_parse(). */
static int validate_processor_sequences(struct flb_cf *cf)
{
    struct mk_list *head;
    struct flb_cf_section *section;
    struct cfl_list *entry;
    struct cfl_kvpair *property;
    struct cfl_variant *routes;

    mk_list_foreach(head, &cf->sections) {
        section = mk_list_entry(head, struct flb_cf_section, _head);
        if (section->type != FLB_CF_INPUT && section->type != FLB_CF_OUTPUT) {
            continue;
        }
        if (section->type == FLB_CF_INPUT) {
            routes = cfl_kvlist_fetch(section->properties, "routes");
            if (routes && routes->type == CFL_VARIANT_KVLIST &&
                !cfl_list_is_empty(&routes->data.as_kvlist->list)) {
                continue;
            }
        }
        cfl_list_foreach(entry, &section->properties->list) {
            property = cfl_list_entry(entry, struct cfl_kvpair, _head);
            if (property->val->type == CFL_VARIANT_ARRAY && strcasecmp(property->key, "processors") == 0) {
                flb_error("[config] %s processors must be a mapping keyed by signal type", section->name);
                return -1;
            }
        }
    }
    return 0;
}

static int apply_overlay(struct flb_cf *conf, struct local_ctx *ctx, struct flb_cf *layer)
{
    struct mk_list *head;
    struct mk_list *tmp;
    struct mk_list *entry;
    struct flb_cf_section *patch;
    struct flb_cf_section *input;
    struct flb_cf_section *target;
    struct flb_cf_group *group;
    struct flb_cf_group *old_group;
    const char *alias;
    const char *other_alias;
    const char *name;
    const char *base_name;

    if (overlay_validate_aliases(layer) < 0) {
        return -1;
    }
    if (mk_list_is_empty(&layer->env) != 0) {
        flb_error("[config] overlays support only service and pipeline.inputs");
        return -1;
    }
    mk_list_foreach(head, &layer->sections) {
        patch = mk_list_entry(head, struct flb_cf_section, _head);
        target = NULL;
        if (patch->type == FLB_CF_SERVICE) {
            target = flb_cf_section_create(conf, "service", 7);
        }
        else if (patch->type == FLB_CF_INPUT) {
            alias = overlay_string(patch, "alias");
            name = overlay_string(patch, "name");
            mk_list_foreach(entry, &conf->inputs) {
                if (!alias) {
                    break;
                }
                if (++ctx->composition->work > YAML_COMPOSE_WORK) {
                    flb_error("[config] overlay composition limit exceeded");
                    return -1;
                }
                input = mk_list_entry(entry, struct flb_cf_section, _head_section);
                other_alias = overlay_string(input, "alias");
                if (other_alias && strcmp(alias, other_alias) == 0) {
                    base_name = overlay_string(input, "name");
                    if (strcasecmp(name, base_name) != 0) {
                        flb_error("[config] plugin mismatch for overlay input '%s'", alias);
                        return -1;
                    }
                    target = input;
                    break;
                }
            }
            if (!target) {
                target = flb_cf_section_create(conf, "input", 5);
            }
            else if (cfl_kvlist_fetch(patch->properties, "processors")) {
                old_group = flb_cf_group_get(conf, target, "processors");
                if (old_group) {
                    flb_cf_group_destroy(old_group);
                }
            }
        }
        else {
            flb_error("[config] unsupported overlay section '%s'", patch->name);
            return -1;
        }
        if (!target || overlay_properties(ctx, target->properties, patch->properties, 0,
                                          patch->type == FLB_CF_SERVICE) < 0) {
            return -1;
        }
        mk_list_foreach_safe(entry, tmp, &patch->groups) {
            group = mk_list_entry(entry, struct flb_cf_group, _head);
            if (patch->type == FLB_CF_INPUT && strcasecmp(group->name, "processors") == 0) {
                cfl_kvlist_remove(target->properties, "processors");
            }
            old_group = flb_cf_group_get(conf, target, group->name);
            if (old_group) {
                flb_cf_group_destroy(old_group);
            }
            mk_list_del(&group->_head);
            mk_list_add(&group->_head, &target->groups);
        }
    }
    return 0;
}

static int read_config_file(struct flb_cf *conf, struct local_ctx *ctx,
                            struct file_state *parent, char *cfg_file, int resolved_path,
                            struct flb_cf *overlay_target);

static int read_overlay(struct flb_cf *conf, struct local_ctx *ctx,
                        struct file_state *file, char *path, int resolved_path)
{
    struct flb_cf *layer;
    struct yaml_composition *composition = ctx->composition;
    int ret;

    /* Fresh document and anchor namespace; retain aggregate resource counts. */
    compose_destroy(composition);
    memset(&composition->root, 0, sizeof(composition->root));
    composition->anchors = NULL;
    composition->nodes = NULL;
    ctx->service_set = 0;
    ctx->event_file = NULL;
    layer = flb_cf_create();
    if (!layer) {
        return -1;
    }
    flb_cf_set_origin_format(layer, FLB_CF_YAML);
    ret = read_config_file(layer, ctx, file, path, resolved_path, conf);
    flb_cf_destroy(layer);
    if (ret < 0) {
        flb_error("[config] could not apply overlay '%s'", path);
        return -1;
    }
    return 0;
}

static int apply_overlay_files(struct flb_cf *conf, struct local_ctx *ctx, struct file_state *file)
{
    struct mk_list *head;
    struct flb_slist_entry *entry;
    struct parser_state state = {0};
    int ret;

    state.file = file;
    mk_list_foreach(head, &file->overlays) {
        entry = mk_list_entry(head, struct flb_slist_entry, _head);
        if (strchr(entry->str, '*')) {
            ret = read_glob(conf, ctx, &state, entry->str, read_overlay);
        }
        else {
            ret = read_overlay(conf, ctx, file, entry->str, FLB_FALSE);
        }
        if (ret < 0) {
            return -1;
        }
    }
    return 0;
}

static int read_config(struct flb_cf *conf, struct local_ctx *ctx,
                       struct file_state *parent, char *cfg_file, int resolved_path)
{
    return read_config_file(conf, ctx, parent, cfg_file, resolved_path, NULL);
}

static int read_config_file(struct flb_cf *conf, struct local_ctx *ctx,
                            struct file_state *parent, char *cfg_file, int resolved_path,
                            struct flb_cf *overlay_target)
{
    int ret;
    int code = 0;
    int path_is_absolute;
    int include_depth;
    struct stat st;
    flb_sds_t include_dir = NULL;
    flb_sds_t include_file = NULL;
    flb_sds_t include_path = NULL;
    yaml_parser_t parser;
    struct yaml_composition_input input;
    FILE *fh;
    FILE *entry_file = parent == NULL ? conf->entry_file : NULL;
    struct file_state fstate;
    struct file_state *ancestor;
#ifdef FLB_SYSTEM_WINDOWS
    char *full_path;
#endif

    if (++ctx->composition->file_count > YAML_COMPOSE_FILES) {
        flb_error("[config] YAML included file limit (%d) exceeded at '%s'",
                  YAML_COMPOSE_FILES, cfg_file);
        return -1;
    }
    memset(&fstate, 0, sizeof(fstate));
    include_depth = 0;
    for (ancestor = parent; ancestor != NULL; ancestor = ancestor->include_parent) {
        if (++include_depth >= FLB_CF_YAML_MAX_INCLUDE_DEPTH) {
            flb_error("[config] maximum YAML include depth (%d) exceeded at '%s'",
                      FLB_CF_YAML_MAX_INCLUDE_DEPTH, cfg_file);
            return -1;
        }
    }
    path_is_absolute = cfg_file[0] == '/';
#ifdef FLB_SYSTEM_WINDOWS
    path_is_absolute = path_is_absolute || cfg_file[0] == '\\' ||
                       (isalpha((unsigned char) cfg_file[0]) && cfg_file[1] == ':' &&
                        (cfg_file[2] == '/' || cfg_file[2] == '\\'));
#endif

    if (parent && !resolved_path && !path_is_absolute) {

        include_dir = flb_sds_create_size(strlen(cfg_file) + strlen(parent->path));

        if (include_dir == NULL) {
            flb_error("unable to create filename");
            return -1;
        }

#ifdef FLB_SYSTEM_WINDOWS
#define PATH_CONCAT_TEMPLATE "%s\\%s"
#else
#define PATH_CONCAT_TEMPLATE "%s/%s"
#endif
        if (flb_sds_printf(&include_dir, PATH_CONCAT_TEMPLATE, parent->path, cfg_file) == NULL) {
            flb_error("unable to create full filename");
            flb_sds_destroy(include_dir);
            return -1;
        }
#undef PATH_CONCAT_TEMPLATE

        /* Keep parent-relative precedence, then try the working directory. */
        if (stat(include_dir, &st) == -1 && (errno == ENOENT || errno == ENOTDIR)) {
            flb_sds_destroy(include_dir);
            include_dir = flb_sds_create(cfg_file);
            if (include_dir == NULL) {
                flb_error("unable to create include filename");
                return -1;
            }
        }
    }
    else {

        include_dir = flb_sds_create(cfg_file);

        if (include_dir == NULL) {
            flb_error("unable to create filename");
            return -1;
        }
    }

#ifdef FLB_SYSTEM_WINDOWS
    /* Use the same absolute identity for direct and wildcard includes. */
    full_path = realpath(include_dir, NULL);
    if (full_path == NULL) {
        flb_sds_destroy(include_dir);
        return -1;
    }
    flb_sds_destroy(include_dir);
    include_dir = flb_sds_create(full_path);
    flb_free(full_path);
    if (include_dir == NULL) {
        return -1;
    }
#endif

    include_file = flb_sds_create(include_dir);

    if (include_file == NULL) {
        flb_error("unable to create include filename");
        flb_sds_destroy(include_dir);
        return -1;
    }

    fstate.name = include_file;
    include_path = flb_sds_create(dirname(include_dir));
    if (include_path == NULL) {
        flb_error("unable to create include directory name");
        flb_sds_destroy(include_dir);
        flb_sds_destroy(include_file);
        return -1;
    }
    fstate.path = include_path;

    fstate.parent = parent;
    fstate.include_parent = parent;

    /* check if this file has been included before */
    ret = is_file_included(ctx, include_file);

    if (ret) {
        flb_error("[config] file '%s' is already included", cfg_file);
        flb_sds_destroy(include_path);
        flb_sds_destroy(include_dir);
        flb_sds_destroy(include_file);
        return -1;
    }

    flb_debug("============ %s ============", cfg_file);
    fh = entry_file ? entry_file : fopen(include_file, "r");

    if (!fh) {
        flb_errno();
        flb_sds_destroy(include_path);
        flb_sds_destroy(include_dir);
        flb_sds_destroy(include_file);
        return -1;
    }

    ret = get_file_identity(fh, &fstate.identity);
    if (ret == 0) {
        ret = get_directory_identity(fstate.path, &fstate.directory_identity);
    }
    if (ret == 0) {
        fstate.directory_context = realpath(fstate.path, NULL);
        if (fstate.directory_context == NULL) {
            ret = -1;
        }
    }
    if (ret != 0) {
        flb_error("[config] could not identify file '%s'", cfg_file);
        if (fh != entry_file) {
            fclose(fh);
        }
        flb_free(fstate.directory_context);
        flb_sds_destroy(include_path);
        flb_sds_destroy(include_dir);
        flb_sds_destroy(include_file);
        return -1;
    }

    /* A linked template in another directory can have different relative children. */
    for (ancestor = parent; ancestor != NULL; ancestor = ancestor->include_parent) {
        if (file_context_equal(&fstate, ancestor)) {
            flb_error("[config] file '%s' is already included", cfg_file);
            if (fh != entry_file) {
                fclose(fh);
            }
            flb_free(fstate.directory_context);
            flb_sds_destroy(include_path);
            flb_sds_destroy(include_dir);
            flb_sds_destroy(include_file);
            return -1;
        }
    }

    /* add file to the list of included files */
    ret = flb_slist_add(&ctx->includes, include_file);

    if (ret == -1) {
        flb_error("[config] could not register file %s", cfg_file);
        if (fh != entry_file) {
            fclose(fh);
        }
        flb_free(fstate.directory_context);
        flb_sds_destroy(include_path);
        flb_sds_destroy(include_dir);
        flb_sds_destroy(include_file);
        return -1;
    }
    ctx->level++;
    fstate.overlay_root = overlay_target != NULL;
    flb_slist_create(&fstate.overlays);

    if (!yaml_parser_initialize(&parser)) {
        code = -1;
    }
    else {
        input.file = fh;
        input.name = include_file;
        input.composition = ctx->composition;
        yaml_parser_set_input(&parser, compose_input, &input);
        code = compose_read(conf, ctx, &fstate, &parser);
        yaml_parser_delete(&parser);
    }

    if (fh != entry_file) {
        fclose(fh);
    }
    if (code == 0 && (overlay_target || mk_list_is_empty(&fstate.overlays) != 0)) {
        code = compose_interpret(conf, ctx, include_file);
        if (code == 0) {
            if (overlay_target) {
                code = apply_overlay(overlay_target, ctx, conf);
            }
            else {
                overlay_target = conf;
                code = overlay_validate_aliases(conf);
            }
        }
        if (code == 0) {
            code = apply_overlay_files(overlay_target, ctx, &fstate);
        }
    }
    flb_slist_destroy(&fstate.overlays);
    ctx->level--;

    flb_sds_destroy(include_file);
    flb_free(fstate.directory_context);
    flb_sds_destroy(include_path);
    flb_sds_destroy(include_dir);

    return code;
}

static int local_init(struct local_ctx *ctx)
{
    /* reset the state */
    memset(ctx, '\0', sizeof(struct local_ctx));
    cfl_list_init(&ctx->states);
    ctx->level = 0;
    flb_slist_create(&ctx->includes);

    return 0;
}

static void local_exit(struct local_ctx *ctx)
{
    flb_slist_destroy(&ctx->includes);
}

struct flb_cf *flb_cf_yaml_create(struct flb_cf *conf, char *file_path,
                                  char *buf, size_t size)
{
    int ret;
    int conf_created = FLB_FALSE;
    struct local_ctx ctx;
    struct yaml_composition composition = {0};

    if (!conf) {
        conf = flb_cf_create();
        if (!conf) {
            return NULL;
        }
        conf_created = FLB_TRUE;
        flb_cf_set_origin_format(conf, FLB_CF_YAML);
    }
    else {
        flb_cf_set_origin_format(conf, FLB_CF_YAML);
    }

    /* initialize the parser state */
    ret = local_init(&ctx);

    if (ret == -1) {
        if (conf_created == FLB_TRUE) {
            flb_cf_destroy(conf);
        }
        return NULL;
    }

    ctx.composition = &composition;

    /* Compose and resolve before interpreting runtime sections. */
    ret = read_config(conf, &ctx, NULL, file_path, FLB_FALSE);
    if (ret == 0 && !ctx.overlay_count) {
        ret = compose_interpret(conf, &ctx, file_path);
    }

    if (ret == 0) {
        ret = validate_processor_sequences(conf);
    }

    compose_destroy(&composition);

    if (ret == -1) {
        if (conf_created == FLB_TRUE) {
            flb_cf_destroy(conf);
        }
        local_exit(&ctx);
        return NULL;
    }

    local_exit(&ctx);
    return conf;
}
