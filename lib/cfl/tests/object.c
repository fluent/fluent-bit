/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

/*  CFL
 *  ===
 *  Copyright (C) 2022-2024 The CFL Authors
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


#include <cfl/cfl.h>
#include "cfl_tests_internal.h"

static int compare(FILE *fp, char *expect)
{
    size_t len;
    size_t ret_fp;
    char buf[128] = {0};

    len = strlen(expect);

    if (fseek(fp, 0, SEEK_SET) != 0) {
        return -1;
    }

    ret_fp = fread(&buf[0], 1, sizeof(buf) - 1, fp);
    if (ret_fp == 0 && ferror(fp)) {
        return -1;
    }

    if (strlen(buf) != len) {
        return -1;
    }

    return strncmp(expect, &buf[0], len);
}

static void test_basics()
{
    int ret;
    struct cfl_object *object;
    struct cfl_kvlist *list;
    struct cfl_array *array;

    object = cfl_object_create();
    TEST_CHECK(object != NULL);

    /*
     * Inserts
     */
    list = cfl_kvlist_create();
    TEST_CHECK(list != NULL);

    ret = cfl_object_set(object, CFL_OBJECT_KVLIST, list);
    TEST_CHECK(ret == 0);

    array = cfl_array_create(2);
    TEST_CHECK(array != NULL);

    ret = cfl_kvlist_insert_array(list, "key1", array);
    TEST_CHECK(ret == 0);

    /*
     * Destroy
     */
    cfl_object_destroy(object);
}

static void test_replace_and_print()
{
    int ret;
    FILE *fp;
    struct cfl_object *object;
    struct cfl_variant *variant;

    object = cfl_object_create();
    TEST_CHECK(object != NULL);

    variant = cfl_variant_create_from_string("first");
    TEST_CHECK(variant != NULL);

    ret = cfl_object_set(object, CFL_OBJECT_VARIANT, variant);
    TEST_CHECK(ret == 0);

    variant = cfl_variant_create_from_string("second");
    TEST_CHECK(variant != NULL);

    ret = cfl_object_set(object, CFL_OBJECT_VARIANT, variant);
    TEST_CHECK(ret == 0);

    ret = cfl_object_set(object, CFL_OBJECT_VARIANT, NULL);
    TEST_CHECK(ret == -1);

    fp = tmpfile();
    TEST_CHECK(fp != NULL);

    ret = cfl_object_print(fp, object);
    TEST_CHECK(ret == 0);

    ret = compare(fp, "\"second\"\n");
    TEST_CHECK(ret == 0);

    fclose(fp);
    cfl_object_destroy(object);
}

static void test_reuse_owned_kvlist()
{
    int ret;
    FILE *fp;
    struct cfl_object *object;
    struct cfl_kvlist *list;

    object = cfl_object_create();
    TEST_CHECK(object != NULL);

    list = cfl_kvlist_create();
    TEST_CHECK(list != NULL);

    ret = cfl_kvlist_insert_string(list, "key", "value");
    TEST_CHECK(ret == 0);

    ret = cfl_object_set(object, CFL_OBJECT_KVLIST, list);
    TEST_CHECK(ret == 0);

    list = object->variant->data.as_kvlist;

    ret = cfl_object_set(object, CFL_OBJECT_KVLIST, list);
    TEST_CHECK(ret == 0);

    fp = tmpfile();
    TEST_CHECK(fp != NULL);

    ret = cfl_object_print(fp, object);
    TEST_CHECK(ret == 0);

    ret = compare(fp, "{\"key\":\"value\"}\n");
    TEST_CHECK(ret == 0);

    fclose(fp);
    cfl_object_destroy(object);
}

static void test_reuse_owned_array()
{
    int ret;
    FILE *fp;
    struct cfl_object *object;
    struct cfl_array *array;

    object = cfl_object_create();
    TEST_CHECK(object != NULL);

    array = cfl_array_create(1);
    TEST_CHECK(array != NULL);

    ret = cfl_array_append_string(array, "value");
    TEST_CHECK(ret == 0);

    ret = cfl_object_set(object, CFL_OBJECT_ARRAY, array);
    TEST_CHECK(ret == 0);

    array = object->variant->data.as_array;

    ret = cfl_object_set(object, CFL_OBJECT_ARRAY, array);
    TEST_CHECK(ret == 0);

    fp = tmpfile();
    TEST_CHECK(fp != NULL);

    ret = cfl_object_print(fp, object);
    TEST_CHECK(ret == 0);

    ret = compare(fp, "[\"value\"]\n");
    TEST_CHECK(ret == 0);

    fclose(fp);
    cfl_object_destroy(object);
}

static void test_reject_nested_kvlist_reuse()
{
    int ret;
    FILE *fp;
    struct cfl_object *object;
    struct cfl_kvlist *outer;
    struct cfl_kvlist *inner;

    object = cfl_object_create();
    TEST_CHECK(object != NULL);

    outer = cfl_kvlist_create();
    TEST_CHECK(outer != NULL);

    inner = cfl_kvlist_create();
    TEST_CHECK(inner != NULL);

    ret = cfl_kvlist_insert_kvlist(outer, "child", inner);
    TEST_CHECK(ret == 0);

    ret = cfl_object_set(object, CFL_OBJECT_KVLIST, outer);
    TEST_CHECK(ret == 0);

    ret = cfl_object_set(object, CFL_OBJECT_KVLIST, inner);
    TEST_CHECK(ret == -1);

    fp = tmpfile();
    TEST_CHECK(fp != NULL);

    ret = cfl_object_print(fp, object);
    TEST_CHECK(ret == 0);

    ret = compare(fp, "{\"child\":{}}\n");
    TEST_CHECK(ret == 0);

    fclose(fp);
    cfl_object_destroy(object);
}

static void test_reject_nested_array_reuse()
{
    int ret;
    FILE *fp;
    struct cfl_object *object;
    struct cfl_array *outer;
    struct cfl_array *inner;

    object = cfl_object_create();
    TEST_CHECK(object != NULL);

    outer = cfl_array_create(1);
    TEST_CHECK(outer != NULL);

    inner = cfl_array_create(0);
    TEST_CHECK(inner != NULL);

    ret = cfl_array_append_array(outer, inner);
    TEST_CHECK(ret == 0);

    ret = cfl_object_set(object, CFL_OBJECT_ARRAY, outer);
    TEST_CHECK(ret == 0);

    ret = cfl_object_set(object, CFL_OBJECT_ARRAY, inner);
    TEST_CHECK(ret == -1);

    fp = tmpfile();
    TEST_CHECK(fp != NULL);

    ret = cfl_object_print(fp, object);
    TEST_CHECK(ret == 0);

    ret = compare(fp, "[[]]\n");
    TEST_CHECK(ret == 0);

    fclose(fp);
    cfl_object_destroy(object);
}

static void test_reject_nested_variant_reuse()
{
    int ret;
    FILE *fp;
    struct cfl_object *object;
    struct cfl_kvlist *list;
    struct cfl_variant *variant;

    object = cfl_object_create();
    TEST_CHECK(object != NULL);

    list = cfl_kvlist_create();
    TEST_CHECK(list != NULL);

    ret = cfl_kvlist_insert_string(list, "key", "value");
    TEST_CHECK(ret == 0);

    variant = cfl_kvlist_fetch(list, "key");
    TEST_CHECK(variant != NULL);

    ret = cfl_object_set(object, CFL_OBJECT_KVLIST, list);
    TEST_CHECK(ret == 0);

    ret = cfl_object_set(object, CFL_OBJECT_VARIANT, variant);
    TEST_CHECK(ret == -1);

    fp = tmpfile();
    TEST_CHECK(fp != NULL);

    ret = cfl_object_print(fp, object);
    TEST_CHECK(ret == 0);

    ret = compare(fp, "{\"key\":\"value\"}\n");
    TEST_CHECK(ret == 0);

    fclose(fp);
    cfl_object_destroy(object);
}

static void test_reject_shared_kvlist_between_objects()
{
    int ret;
    struct cfl_object *object_a;
    struct cfl_object *object_b;
    struct cfl_kvlist *list;

    object_a = cfl_object_create();
    TEST_CHECK(object_a != NULL);

    object_b = cfl_object_create();
    TEST_CHECK(object_b != NULL);

    list = cfl_kvlist_create();
    TEST_CHECK(list != NULL);

    ret = cfl_object_set(object_a, CFL_OBJECT_KVLIST, list);
    TEST_CHECK(ret == 0);

    ret = cfl_object_set(object_b, CFL_OBJECT_KVLIST, list);
    TEST_CHECK(ret == -1);

    cfl_object_destroy(object_b);
    cfl_object_destroy(object_a);
}

/* An object wraps a container with a variant of the container's allocator. */
static void test_arena_root(void)
{
    struct cfl_arena *arena;
    struct cfl_kvlist *kvlist;
    struct cfl_array *array;
    struct cfl_object *object;

    arena = cfl_arena_create(1024);
    TEST_CHECK(arena != NULL);

    kvlist = cfl_kvlist_create_in(arena);
    TEST_CHECK(kvlist != NULL);
    TEST_CHECK(cfl_kvlist_insert_string(kvlist, "key", "value") == 0);
    object = cfl_object_create();
    TEST_CHECK(object != NULL);
    TEST_CHECK(cfl_object_set(object, CFL_OBJECT_KVLIST, kvlist) == 0);
    TEST_CHECK(object->variant != NULL && object->variant->arena == arena);
    cfl_object_destroy(object);

    array = cfl_array_create_in(arena, 1);
    TEST_CHECK(array != NULL);
    object = cfl_object_create();
    TEST_CHECK(object != NULL);
    TEST_CHECK(cfl_object_set(object, CFL_OBJECT_ARRAY, array) == 0);
    TEST_CHECK(object->variant != NULL && object->variant->arena == arena);
    cfl_object_destroy(object);

    cfl_arena_destroy(arena);
}

TEST_LIST = {
    {"test_arena_root", test_arena_root},
    { "test_basics", test_basics },
    { "test_replace_and_print", test_replace_and_print },
    { "test_reuse_owned_kvlist", test_reuse_owned_kvlist },
    { "test_reuse_owned_array", test_reuse_owned_array },
    { "test_reject_nested_kvlist_reuse", test_reject_nested_kvlist_reuse },
    { "test_reject_nested_array_reuse", test_reject_nested_array_reuse },
    { "test_reject_nested_variant_reuse", test_reject_nested_variant_reuse },
    { "test_reject_shared_kvlist_between_objects", test_reject_shared_kvlist_between_objects },
    { 0 }
};
