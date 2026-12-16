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

#include <fluent-bit/flb_compat.h>
#include <fluent-bit/flb_info.h>
#include <fluent-bit/flb_log.h>
#include <fluent-bit/flb_mem.h>
#include <fluent-bit/flb_hash_table.h>
#include <fluent-bit/flb_utils.h>
#include <fluent-bit/flb_upstream_ha.h>
#include <fluent-bit/flb_upstream_node.h>
#include <fluent-bit/flb_config_format.h>
#include <fluent-bit/flb_kv.h>
#include <fluent-bit/flb_env.h>

#include <sys/types.h>
#include <sys/stat.h>

/* Creates an Upstream HA Context */
struct flb_upstream_ha *flb_upstream_ha_create(const char *name)
{
    struct flb_upstream_ha *ctx;

    if (!name) {
        return NULL;
    }

    ctx = flb_calloc(1, sizeof(struct flb_upstream_ha));
    if (!ctx) {
        flb_errno();
        return NULL;
    }

    ctx->name = flb_sds_create(name);
    if (!ctx->name) {
        flb_free(ctx);
        return NULL;
    }

    mk_list_init(&ctx->nodes);
    ctx->last_used_node = NULL;

    return ctx;
}

void flb_upstream_ha_destroy(struct flb_upstream_ha *ctx)
{
    struct mk_list *tmp;
    struct mk_list *head;
    struct flb_upstream_node *node;

    /* destroy nodes */
    mk_list_foreach_safe(head, tmp, &ctx->nodes) {
        node = mk_list_entry(head, struct flb_upstream_node, _head);
        mk_list_del(&node->_head);
        flb_upstream_node_destroy(node);
    }

    flb_sds_destroy(ctx->name);
    flb_free(ctx);
}

/* Link a new node to the list handled by HA context */
void flb_upstream_ha_node_add(struct flb_upstream_ha *ctx,
                              struct flb_upstream_node *node)
{
    mk_list_add(&node->_head, &ctx->nodes);
}

/* Return a target node to be used for I/O */
struct flb_upstream_node *flb_upstream_ha_node_get(struct flb_upstream_ha *ctx)
{
    struct flb_upstream_node *cur_node;
    struct flb_upstream_node *node;

    if (mk_list_is_empty(&ctx->nodes) == 0) {
        return NULL;
    }

    if (!ctx->last_used_node) {
        node = mk_list_entry_first(&ctx->nodes, struct flb_upstream_node,
                                   _head);
        ctx->last_used_node = node;
        return node;
    }

    cur_node = (struct flb_upstream_node *) ctx->last_used_node;

    node = mk_list_entry_next(&cur_node->_head, struct flb_upstream_node,
                              _head, &ctx->nodes);
    ctx->last_used_node = node;
    return node;
}

/*
 * Read a 'tls.spiffe.*' key of a node into 'out', which stays NULL if the
 * node does not have the key. Returns -1 if the key is there but has no
 * usable value, or if a list ('is_list') is given more than once: going on
 * without it would create the node with less restrictions than configured.
 */
static int node_spiffe_property_get(struct flb_cf *cf, struct flb_cf_section *s,
                                    char *key, int is_list, int id, char **out)
{
    int count;
    struct cfl_list *head;
    struct cfl_kvpair *entry;

    *out = NULL;

    count = 0;
    cfl_list_foreach(head, &s->properties->list) {
        entry = cfl_list_entry(head, struct cfl_kvpair, _head);
        if (strcasecmp(entry->key, key) == 0) {
            count++;
        }
    }

    if (count == 0) {
        return 0;
    }

    if (is_list == FLB_TRUE && count > 1) {
        flb_error("[upstream_ha] '%s' is set more than once on node #%i, "
                  "write it as one comma separated list", key, id + 1);
        return -1;
    }

    /* NULL here is not "not set": the value is not a string, or no memory */
    *out = flb_cf_section_property_get_string(cf, s, key);
    if (*out == NULL) {
        flb_error("[upstream_ha] could not read the value of '%s' on node #%i",
                  key, id + 1);
        return -1;
    }

    return 0;
}

static struct flb_upstream_node *create_node(int id,
                                             struct flb_cf *cf,
                                             struct flb_cf_section *s,
                                             struct flb_config *config)
{
    int i;
    int ret;
    int skip;
    size_t vlen;
    int tls = FLB_FALSE;
    int tls_verify = FLB_TRUE;
    int tls_verify_hostname = FLB_FALSE;
    int tls_debug = 1;
    char *tmp;
    char *name = NULL;
    char *host = NULL;
    char *port = NULL;
    char *tls_vhost = NULL;
    char *tls_ca_path = NULL;
    char *tls_ca_file = NULL;
    char *tls_crt_file = NULL;
    char *tls_key_file = NULL;
    char *tls_key_passwd = NULL;
    char *tls_spiffe_fd_path = NULL;
    char *tls_spiffe_allowed_ids = NULL;
    char *tls_spiffe_allowed_id_prefixes = NULL;
    flb_sds_t translated_value;
    struct cfl_list *head;
    struct cfl_kvpair *entry;
    struct flb_hash_table *ht = NULL;
    flb_sds_t *properties[] = {&name, &host, &port, &tls_vhost, &tls_ca_path, &tls_ca_file,
                               &tls_crt_file, &tls_key_file, &tls_key_passwd,
                               &tls_spiffe_fd_path, &tls_spiffe_allowed_ids,
                               &tls_spiffe_allowed_id_prefixes, NULL};
    const char *known_keys[] = {"name", "host", "port",
                                "tls", "tls.vhost", "tls.verify", "tls.debug",
                                "tls.ca_path", "tls.ca_file", "tls.crt_file",
                                "tls.key_file", "tls.key_passwd",
                                "tls.verify_hostname", "tls.spiffe.fd_path",
                                "tls.spiffe.allowed_ids",
                                "tls.spiffe.allowed_id_prefixes", NULL};

    struct flb_upstream_node *node = NULL;

    /* name */
    name = flb_cf_section_property_get_string(cf, s, "name");
    if (!name) {
        flb_error("[upstream_ha] no 'name' has been set on node #%i",
                  id + 1);
        goto error;
    }

    /* host */
    host = flb_cf_section_property_get_string(cf, s, "host");
    if (!host) {
        flb_error("[upstream_ha] no 'host' has been set on node #%i",
                  id + 1);
        goto error;
    }

    /* port */
    port = flb_cf_section_property_get_string(cf, s, "port");
    if (!port) {
        flb_error("[upstream_ha] no 'port' has been set on node #%i",
                  id + 1);
        goto error;
    }

    /* tls */
    tmp = flb_cf_section_property_get_string(cf, s, "tls");
    if (tmp) {
        tls = flb_utils_bool(tmp);
        flb_sds_destroy(tmp);
    }

    /* tls.verify */
    tmp = flb_cf_section_property_get_string(cf, s, "tls.verify");
    if (tmp) {
        tls_verify = flb_utils_bool(tmp);
        flb_sds_destroy(tmp);
    }

    /* tls.verify_hostname */
    tmp = flb_cf_section_property_get_string(cf, s, "tls.verify_hostname");
    if (tmp) {
        tls_verify_hostname = flb_utils_bool(tmp);
        flb_sds_destroy(tmp);
    }

    /* tls.debug */
    tmp = flb_cf_section_property_get_string(cf, s, "tls.debug");
    if (tmp) {
        tls_debug = atoi(tmp);
        flb_sds_destroy(tmp);
    }

    /* tls.vhost */
    tls_vhost = flb_cf_section_property_get_string(cf, s, "tls.vhost");

    /* tls.ca_path */
    tls_ca_path = flb_cf_section_property_get_string(cf, s, "tls.ca_path");

    /* tls.ca_file */
    tls_ca_file = flb_cf_section_property_get_string(cf, s, "tls.ca_file");

    /* tls.crt_file */
    tls_crt_file = flb_cf_section_property_get_string(cf, s, "tls.crt_file");

    /* tls.key_file */
    tls_key_file = flb_cf_section_property_get_string(cf, s, "tls.key_file");

    /* tls.key_file */
    tls_key_passwd = flb_cf_section_property_get_string(cf, s, "tls.key_passwd");

    /* tls.spiffe.fd_path */
    if (node_spiffe_property_get(cf, s, "tls.spiffe.fd_path", FLB_FALSE, id,
                                 &tls_spiffe_fd_path) != 0) {
        goto error;
    }

    /* tls.spiffe.allowed_ids */
    if (node_spiffe_property_get(cf, s, "tls.spiffe.allowed_ids", FLB_TRUE, id,
                                 &tls_spiffe_allowed_ids) != 0) {
        goto error;
    }

    /* tls.spiffe.allowed_id_prefixes */
    if (node_spiffe_property_get(cf, s, "tls.spiffe.allowed_id_prefixes",
                                 FLB_TRUE, id,
                                 &tls_spiffe_allowed_id_prefixes) != 0) {
        goto error;
    }

    for (i = 0; properties[i] != NULL; i++) {
        if (*properties[i] != NULL) {
            translated_value = flb_env_var_translate(config->env, *properties[i]);
            if (!translated_value) {
                goto error;
            }
            flb_sds_destroy(*properties[i]);
            *properties[i] = translated_value;
        }
    }

    /*
     * Create hash table to store unknown key/values that might be used
     * by the caller plugin.
     */
    ht = flb_hash_table_create(FLB_HASH_TABLE_EVICT_NONE, 32, 256);
    if (!ht) {
        flb_error("[upstream_ha] error creating hash table");
        goto error;
    }

    flb_hash_table_set_case_sensitivity(ht, FLB_FALSE);

    /*
     * Iterate mk_rconf section internals, find all unknown keys and add
     * them to the hash table associated to the node.
     */
    cfl_list_foreach(head, &s->properties->list) {
        entry = cfl_list_entry(head, struct cfl_kvpair, _head);

        /* If this is a known entry, just skip it */
        skip = FLB_FALSE;
        for (i = 0; known_keys[i] != NULL; i++) {
            if (strcasecmp(entry->key, known_keys[i]) == 0) {
                skip = FLB_TRUE;
                break;
            }
        }
        if (skip == FLB_TRUE) {
            continue;
        }

        if (entry->val->type != CFL_VARIANT_STRING) {
            flb_error("[upstream_ha] expected a string value for key %s", entry->key);
            goto error;
        }
        translated_value = flb_env_var_translate(config->env, entry->val->data.as_string);
        if (translated_value == NULL) {
            flb_error("[upstream_ha] cannot perform environment variable "
                      "lookup for key %s",
                      entry->key);
            goto error;
        }
        vlen = flb_sds_len(translated_value);

        /* We need to ensure that vlen is larger than zero in order for
         * to store a copy of the value instead of a reference but this
         * is not a problem because flb_sds_t instances always have at
         * least the NULL terminator byte.
         */

        if (vlen == 0) {
            vlen = 1;
        }

        /* Add the key and value to the hash table */
        ret = flb_hash_table_add(ht, entry->key, cfl_sds_len(entry->key), translated_value, vlen);
        flb_sds_destroy(translated_value);
        if (ret == -1) {
            flb_error("[upstream_ha] cannot add key %s to hash table",
                      entry->key);
            goto error;
        }
    }

    node = flb_upstream_node_create_ext(name, host, port, tls, tls_verify,
                                        tls_verify_hostname,
                                        tls_debug, tls_vhost, tls_ca_path, tls_ca_file,
                                        tls_crt_file, tls_key_file,
                                        tls_key_passwd, tls_spiffe_fd_path,
                                        tls_spiffe_allowed_ids,
                                        tls_spiffe_allowed_id_prefixes, ht, config);

    /* The constructor consumes name, host, port and ht even on failure. */
    goto cleanup_tls;

error:
    flb_sds_destroy(name);
    flb_sds_destroy(host);
    flb_sds_destroy(port);
    if (ht) {
        flb_hash_table_destroy(ht);
    }

cleanup_tls:
    flb_sds_destroy(tls_vhost);
    flb_sds_destroy(tls_ca_path);
    flb_sds_destroy(tls_ca_file);
    flb_sds_destroy(tls_crt_file);
    flb_sds_destroy(tls_key_file);
    flb_sds_destroy(tls_key_passwd);
    flb_sds_destroy(tls_spiffe_fd_path);
    flb_sds_destroy(tls_spiffe_allowed_ids);
    flb_sds_destroy(tls_spiffe_allowed_id_prefixes);

    return node;
}

/* Read an upstream file and generate the context */
struct flb_upstream_ha *flb_upstream_ha_from_file(const char *file,
                                                  struct flb_config *config)
{
    int c = 0;
    int ret;
    const char *cfg = NULL;
    char *tmp;
    char path[PATH_MAX + 1];
    struct mk_list *head;
    struct mk_list *g_head;
    struct flb_upstream_ha *ups = NULL;
    struct flb_upstream_node *node;
    struct flb_cf *cf = NULL;
    struct flb_cf_section *section;
    struct flb_cf_group *group;
    struct flb_cf_section *node_section;

#ifndef FLB_HAVE_STATIC_CONF
    cfg = flb_utils_resolve_config_path(file, config->conf_path, path, sizeof(path));
    if (!cfg) {
        return NULL;
    }
    flb_debug("[upstream_ha] opening file %s", cfg);
    cf = flb_cf_create_from_file(NULL, (char *) cfg);
#else
    //DISABLED/FIXME fconf = flb_config_static_open(file);
#endif

    if (!cf) {
        return NULL;
    }

    if (cf->format == FLB_CF_FLUENTBIT) {
        /* 'upstream' sections are under enum section_type FLB_CF_OTHER */
        section = flb_cf_section_get_by_name(cf, "upstream");
        if (!section) {
            flb_error("[upstream_ha] section name 'upstream' could not be found");
            flb_cf_destroy(cf);
            return NULL;
        }

        /* upstream name */
        tmp = flb_cf_section_property_get_string(cf, section, "name");
        if (!tmp) {
            flb_error("[upstream_ha] missing name for upstream at %s", cfg);
            flb_cf_destroy(cf);
            return NULL;
        }

        ups = flb_upstream_ha_create(tmp);
        flb_sds_destroy(tmp);
        if (!ups) {
            flb_error("[upstream_ha] cannot create context");
            flb_cf_destroy(cf);
            return NULL;
        }

        /* 'node' sections */
        mk_list_foreach(head, &cf->sections) {
            section = mk_list_entry(head, struct flb_cf_section, _head);
            if (strcasecmp(section->name, "node") != 0) {
                continue;
            }

            /* Read section info and create a Node context */
            node = create_node(c, cf, section, config);
            if (!node) {
                flb_error("[upstream_ha] cannot register node on upstream '%s'",
                        ups->name);
                flb_upstream_ha_destroy(ups);
                flb_cf_destroy(cf);
                return NULL;
            }

            flb_upstream_ha_node_add(ups, node);
            c++;
        }
    }
#ifdef FLB_HAVE_LIBYAML
    else if (cf->format == FLB_CF_YAML) {
        mk_list_foreach(head, &cf->upstream_servers) {
            section = mk_list_entry(head, struct flb_cf_section, _head_section);

            /* upstream name */
            tmp = flb_cf_section_property_get_string(cf, section, "name");
            if (!tmp) {
                flb_error("[upstream_ha] missing name for upstream at %s", cfg);
                if (ups) {
                    flb_upstream_ha_destroy(ups);
                }
                flb_cf_destroy(cf);
                return NULL;
            }

            /* only one upstream group per file is supported, keep the last one */
            if (ups) {
                flb_warn("[upstream_ha] %s defines more than one upstream, "
                         "ignoring '%s' and using '%s'", cfg, ups->name, tmp);
                flb_upstream_ha_destroy(ups);
                c = 0;
            }

            ups = flb_upstream_ha_create(tmp);
            flb_sds_destroy(tmp);
            if (!ups) {
                flb_error("[upstream_ha] cannot create context");
                flb_cf_destroy(cf);
                return NULL;
            }

            /* iterate nodes (groups) */
            mk_list_foreach(g_head, &section->groups) {
                group = mk_list_entry(g_head, struct flb_cf_group, _head);

                /*
                 * create temporary node section: the node creation function needs a section,
                 * which is not the same as the group but similar: we just map the name and
                 * properties.
                 */
                node_section = flb_calloc(1, sizeof(struct flb_cf_section));
                if (!node_section) {
                    flb_errno();
                    flb_upstream_ha_destroy(ups);
                    flb_cf_destroy(cf);
                    return NULL;
                }
                node_section->name = group->name;
                node_section->properties = group->properties;

                /* Read section info and create a Node context */
                node = create_node(c, cf, node_section, config);
                if (!node) {
                    flb_error("[upstream_ha] cannot register node on upstream '%s'",
                            ups->name);
                    flb_upstream_ha_destroy(ups);
                    flb_cf_destroy(cf);
                    flb_free(node_section);
                    return NULL;
                }
                flb_free(node_section);

                flb_upstream_ha_node_add(ups, node);
                c++;
            }
        }
    }
#endif

    if (c == 0) {
        flb_error("[upstream_ha] no nodes defined");
        if (ups) {
            flb_upstream_ha_destroy(ups);
        }
        flb_cf_destroy(cf);
        return NULL;
    }

    flb_cf_destroy(cf);
    return ups;
}
