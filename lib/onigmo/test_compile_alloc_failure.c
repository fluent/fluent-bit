/*
 * Compile patterns while one memory allocation at a time is made to fail.
 *
 * The test is linked with -Wl,--wrap for malloc(), calloc() and realloc(),
 * so the allocations done by the library go through the wrappers below.
 * For every pattern the Nth allocation of onig_new() fails, for N = 1, 2,
 * ... until the pattern is compiled without reaching the Nth allocation.
 * Every onig_new() that had an allocation fail has to return ONIGERR_MEMORY
 * and no regex.  Run the test with a memory checker to also verify that
 * nothing is written outside of the program buffer and that everything is
 * released on those paths.
 *
 * The test is about what follows the parser: the tree setup, the optimizer
 * and the code generation.  onig_parse_make_tree() is wrapped as well, and
 * the allocations it makes are neither counted nor failed.
 *
 * The hash table used for the group names grows inside of the parser, so
 * it is checked on its own: every allocation made while entries are added
 * fails once, the insertion has to report it and the table has to keep
 * the entries it had.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "regint.h"
#include "regparse.h"

#define MAX_ALLOCATIONS 100000

extern void* __real_malloc(size_t size);
extern void* __real_calloc(size_t nmemb, size_t size);
extern void* __real_realloc(void* ptr, size_t size);
extern int __real_onig_parse_make_tree(Node** root, const UChar* pattern,
                                       const UChar* end, regex_t* reg,
                                       ScanEnv* env);
void* __wrap_malloc(size_t size);
void* __wrap_calloc(size_t nmemb, size_t size);
void* __wrap_realloc(void* ptr, size_t size);
int __wrap_onig_parse_make_tree(Node** root, const UChar* pattern,
                                const UChar* end, regex_t* reg, ScanEnv* env);

static long alloc_count;
static long alloc_fail_at;	/* 0: never fail */
static int in_parser;

static int
alloc_should_fail(void)
{
  if (alloc_fail_at == 0 || in_parser) return 0;
  alloc_count++;
  return alloc_count == alloc_fail_at;
}

void*
__wrap_malloc(size_t size)
{
  if (alloc_should_fail()) return NULL;
  return __real_malloc(size);
}

void*
__wrap_calloc(size_t nmemb, size_t size)
{
  if (alloc_should_fail()) return NULL;
  return __real_calloc(nmemb, size);
}

void*
__wrap_realloc(void* ptr, size_t size)
{
  if (alloc_should_fail()) return NULL;
  return __real_realloc(ptr, size);
}

int
__wrap_onig_parse_make_tree(Node** root, const UChar* pattern,
                            const UChar* end, regex_t* reg, ScanEnv* env)
{
  int result;

  in_parser = 1;
  result = __real_onig_parse_make_tree(root, pattern, end, reg, env);
  in_parser = 0;
  return result;
}

typedef struct {
  const char* pattern;
  OnigOptionType option;
} TestPattern;

static int
compile(const TestPattern* tp, OnigEncoding enc, long fail_at,
        int* failed_alloc)
{
  static const char subject[] = "xxabcABC aaa bbb 123 foo-bar zz\n";
  const UChar* pattern = (const UChar* )tp->pattern;
  const UChar* str = (const UChar* )subject;
  const UChar* end = str + sizeof(subject) - 1;
  regex_t* reg = NULL;
  OnigRegion* region;
  OnigErrorInfo einfo;
  int result;

  alloc_count = 0;
  alloc_fail_at = fail_at;
  result = onig_new(&reg, pattern, pattern + strlen(tp->pattern), tp->option,
                    enc, ONIG_SYNTAX_RUBY, &einfo);
  *failed_alloc = (fail_at != 0 && alloc_count >= fail_at);
  alloc_fail_at = 0;

  if (result != ONIG_NORMAL) {
    if (reg != NULL) {
      fprintf(stderr, "%s: a regex is returned with the error %d\n",
              tp->pattern, result);
      exit(1);
    }
    return result;
  }

  /* run the program that was generated */
  region = onig_region_new();
  if (region != NULL) {
    onig_search(reg, str, end, str, end, region, ONIG_OPTION_NONE);
    onig_search(reg, str, end, end, str, region, ONIG_OPTION_NONE);
    onig_region_free(region, 1);
  }
  onig_free(reg);
  return result;
}

static int
check_pattern(const TestPattern* tp, OnigEncoding enc)
{
  int result, failed_alloc;
  long n;

  /* the pattern is valid, and what the library sets up once is in place */
  result = compile(tp, enc, 0, &failed_alloc);
  if (result != ONIG_NORMAL) {
    fprintf(stderr, "%s (%s): expected %d, got %d\n",
            tp->pattern, enc->name, ONIG_NORMAL, result);
    return 1;
  }

  for (n = 1; n <= MAX_ALLOCATIONS; n++) {
    result = compile(tp, enc, n, &failed_alloc);
    if (! failed_alloc) {
      if (result == ONIG_NORMAL) return 0;
      fprintf(stderr, "%s (%s): got %d without a failed allocation\n",
              tp->pattern, enc->name, result);
      return 1;
    }
    if (result != ONIGERR_MEMORY) {
      fprintf(stderr, "%s (%s): allocation %ld failed: expected %d, got %d\n",
              tp->pattern, enc->name, n, ONIGERR_MEMORY, result);
      return 1;
    }
  }

  fprintf(stderr, "%s (%s): too many allocations\n", tp->pattern, enc->name);
  return 1;
}

static int
num_cmp(st_data_t x, st_data_t y)
{
  return x != y;
}

static st_index_t
num_hash(st_data_t x)
{
  return (st_index_t )(x * 31);
}

#define TABLE_ENTRIES 200

static int
check_table(void)
{
  static const struct st_hash_type hash_type = { num_cmp, num_hash };
  st_table* table;
  st_data_t key, k, value;
  long n;
  int result, failed_alloc, failures = 0;

  table = onig_st_init_table_with_size(&hash_type, 5);
  if (table == NULL) {
    fprintf(stderr, "table: not created\n");
    return 1;
  }

  for (key = 1; key <= TABLE_ENTRIES; key++) {
    /* fail each allocation of this insertion, one at a time */
    for (n = 1; ; n++) {
      alloc_count = 0;
      alloc_fail_at = n;
      result = onig_st_insert(table, key, key * 2);
      failed_alloc = (alloc_count >= n);
      alloc_fail_at = 0;
      if (! failed_alloc) break;

      failures++;
      if (result >= 0) {
        fprintf(stderr, "table: key %lu: a failed allocation returned %d\n",
                (unsigned long )key, result);
        onig_st_free_table(table);
        return 1;
      }
      for (k = 1; k < key; k++) {
        if (! onig_st_lookup(table, k, &value) || value != k * 2) {
          fprintf(stderr, "table: key %lu: key %lu is lost\n",
                  (unsigned long )key, (unsigned long )k);
          onig_st_free_table(table);
          return 1;
        }
      }
      if (onig_st_lookup(table, key, &value)) {
        fprintf(stderr, "table: key %lu: added by a failed insertion\n",
                (unsigned long )key);
        onig_st_free_table(table);
        return 1;
      }
    }
    if (result != 0) {
      fprintf(stderr, "table: key %lu: expected 0, got %d\n",
              (unsigned long )key, result);
      onig_st_free_table(table);
      return 1;
    }
  }

  for (k = 1; k <= TABLE_ENTRIES; k++) {
    if (! onig_st_lookup(table, k, &value) || value != k * 2) {
      fprintf(stderr, "table: key %lu is missing\n", (unsigned long )k);
      onig_st_free_table(table);
      return 1;
    }
  }
  onig_st_free_table(table);

  if (failures == 0) {
    fprintf(stderr, "table: no allocation was made to grow it\n");
    return 1;
  }
  return 0;
}

int
main(void)
{
  static const TestPattern patterns[] = {
    /* strings and quantifiers */
    {"a", 0}, {"abc", 0}, {"a*", 0}, {"a+", 0}, {"a?", 0}, {"a*?", 0},
    {"a+?", 0}, {"a??", 0}, {"a++", 0}, {"a{2,5}", 0}, {"a{2,5}?", 0},
    {"a{3}", 0}, {"a{2,}", 0}, {"(?:ab){3}", 0}, {"(?:ab){2,100}", 0},
    {"(?:a*){2,3}", 0}, {"(?:abc|d){60,70}x", 0}, {".*", 0}, {".*abc", 0},
    {".+?x", 0}, {"(?m).*a", 0},
    {"(?:a{2,3}){2,3}(?:b{4,5}){1,2}(?:c{2,}d{3,4}){2,}", 0},
    {"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz0123456789", 0},
    /* alternation */
    {"a|b", 0}, {"abc|abd|x+|y*", 0}, {"(a|bc+|d{2})*e?", 0},
    {"(?:a|b|c|d|e|f)+g", 0},
    /* character classes */
    {"[ab]+", 0}, {"[a-c]{2,3}", 0}, {"[^a-z]", 0}, {"[a-z&&[^c]]*", 0},
    {"\\w+\\s\\d", 0}, {"\\h+", 0}, {"[[:alpha:]]+", 0},
    {"\\p{Alpha}+", 0}, {"\\p{^Digit}", 0},
    /* groups, names, back references and calls */
    {"(a)(b)\\1\\2", 0}, {"(?<n>a)\\k<n>+", 0}, {"(?<x>a|b\\g<x>c)", 0},
    {"(?<x>a)(?:\\g<x>b){2,4}", 0}, {"(a)\\g<1>+", 0},
    {"(?<a>x)(?<b>y)(?<c>z)\\g<a>\\g<b>\\g<c>", 0},
    {"(?<n>a)(?<n>b)\\k<n>", 0}, {"(?<n>a)(b)(?<m>c)", 0},
    {"(a)(?<n>b)", ONIG_OPTION_CAPTURE_GROUP},
    {"(?<x>a\\g<y>?)(?<y>b\\g<x>?)\\g<x>\\g<y>", 0},
    /* look-around, atomic groups, anchors, conditions, absent operator */
    {"(?=a)b+", 0}, {"(?!a)b", 0}, {"(?<=ab)c", 0}, {"(?<!a|bc)d", 0},
    {"(?<=a|bc|def)x+", 0}, {"(?>a+)*b", 0}, {"\\Ka+", 0}, {"\\Aa+\\z", 0},
    {"^a$|\\bb\\B", 0}, {"(a)?(?(1)b|c)", 0},
    {"(?~abc)", 0}, {"(?~a+)b", 0}, {"x(?~|ab)y", 0},
    /* case folding */
    {"a*", ONIG_OPTION_IGNORECASE}, {"abc", ONIG_OPTION_IGNORECASE},
    {"(?i:ab)+", 0}, {"(?i)ab+", 0}, {"(?i)[a]+", 0}, {"(?i:[a-c])+", 0},
    {"ss|st", ONIG_OPTION_IGNORECASE}, {"k+s", ONIG_OPTION_IGNORECASE},
    {"kkkk", ONIG_OPTION_IGNORECASE}, {"ssssssssss", ONIG_OPTION_IGNORECASE},
    {"(?<=ss)a", ONIG_OPTION_IGNORECASE}, {"(?i)(?<n>fo+)\\k<n>", 0},
    {"(?i)(?:ffi|st)+x{3}", 0},
    {"abcdefghijklmnopqrstuvwxyz0123456789kkkkssss", ONIG_OPTION_IGNORECASE},
    {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa{3,5}", ONIG_OPTION_IGNORECASE},
    /* other */
    {"\\R+", 0}, {"\\X*", 0}, {"(a|b)*", ONIG_OPTION_FIND_LONGEST},
    {"(a)(b)?", ONIG_OPTION_DONT_CAPTURE_GROUP}, {"\\A(?:\\d+|\\w+)*\\z", 0}
  };
  /* code points that need a Unicode encoding */
  static const TestPattern unicode_patterns[] = {
    {"[\\x{3042}-\\x{3093}a-z]{2,}", 0}, {"[^\\x{3042}]x", 0},
    {"[a\\x{3042}]", 0}, {"\\x{3042}+\\x{3044}*", 0},
    {"[a-z\\x{3042}]+k", ONIG_OPTION_IGNORECASE},
    {"\\x{df}\\x{df}\\x{df}\\x{df}", ONIG_OPTION_IGNORECASE},
    {"stra\\x{df}e", ONIG_OPTION_IGNORECASE},
    {"a\\x{df}kstffi", ONIG_OPTION_IGNORECASE},
    {"(?i)\\p{Lower}x", 0}, {"[a-f0-9\\p{Greek}]{8}(?=x|y|z)(?<!q)\\b", 0}
  };
  OnigEncoding encodings[3];
  size_t i, j;
  int failed = 0;

  encodings[0] = ONIG_ENCODING_UTF8;
  encodings[1] = ONIG_ENCODING_EUC_JP;
  encodings[2] = ONIG_ENCODING_ISO_8859_1;

  for (j = 0; j < sizeof(encodings) / sizeof(encodings[0]); j++) {
    for (i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
      failed += check_pattern(&patterns[i], encodings[j]);
    }
  }
  for (i = 0; i < sizeof(unicode_patterns) / sizeof(unicode_patterns[0]); i++) {
    failed += check_pattern(&unicode_patterns[i], ONIG_ENCODING_UTF8);
  }

  failed += check_table();

  onig_end();

  if (failed != 0) {
    fprintf(stderr, "%d patterns failed\n", failed);
    return 1;
  }
  return 0;
}
