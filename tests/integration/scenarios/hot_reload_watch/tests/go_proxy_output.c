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

#include <stddef.h>

#define FLB_PROXY_OUTPUT_PLUGIN 2
#define FLB_PROXY_GOLANG 11
#define FLB_OK 1

/* Prefix of flb_plugin_proxy_def written by the Go SDK registration callback. */
struct proxy_definition {
    int type;
    int proxy;
    int flags;
    const char *name;
    const char *description;
};

int FLBPluginRegister(struct proxy_definition *definition)
{
    definition->type = FLB_PROXY_OUTPUT_PLUGIN;
    definition->proxy = FLB_PROXY_GOLANG;
    definition->flags = 0;
    definition->name = "test_proxy_output";
    definition->description = "Test output using the Go proxy ABI";
    return 0;
}

int FLBPluginInit(void *context)
{
    (void) context;
    return FLB_OK;
}

int FLBPluginFlush(const void *data, size_t size, const char *tag)
{
    (void) data;
    (void) size;
    (void) tag;
    return FLB_OK;
}
