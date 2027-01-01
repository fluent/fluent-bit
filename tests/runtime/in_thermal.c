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

#include <sys/stat.h>
#include <unistd.h>
#include "../../plugins/in_thermal/in_thermal.h"
#include "flb_tests_runtime.h"

static void test_hwmon_capacity(void)
{
    struct flb_in_thermal_config ctx = {0};
    struct temp_info info[1];
    char root[] = "/tmp/flb-thermal-XXXXXX";
    char device[sizeof(root) + 8];
    char path[sizeof(device) + 16];
    const char *files[] = {"name", "temp1_input", "temp2_input"};
    FILE *file;
    int i;
    int count;

    TEST_ASSERT(mkdtemp(root) != NULL);
    snprintf(device, sizeof(device), "%s/hwmon0", root);
    TEST_ASSERT(mkdir(device, 0700) == 0);
    for (i = 0; i < 3; i++) {
        snprintf(path, sizeof(path), "%s/%s", device, files[i]);
        file = fopen(path, "w");
        TEST_ASSERT(file != NULL);
        fputs(i == 0 ? "sensor\n" : "42000\n", file);
        fclose(file);
    }

    /* A single device can have more sensors than the remaining slots. */
    TEST_CHECK(in_thermal_read_hwmon(&ctx, info, 0, root) == 0);
    count = in_thermal_read_hwmon(&ctx, info, 1, root);
    TEST_CHECK(count == 1);
    if (count == 1) {
        TEST_CHECK(strcmp(info[0].name, "hwmon0_temp1_input") == 0);
        TEST_CHECK(info[0].temp == 42.0);
    }

    for (i = 0; i < 3; i++) {
        snprintf(path, sizeof(path), "%s/%s", device, files[i]);
        unlink(path);
    }
    rmdir(device);
    rmdir(root);
}

TEST_LIST = {
    {"hwmon_capacity", test_hwmon_capacity},
    {0}
};
