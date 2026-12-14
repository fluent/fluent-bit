/*
 * Parse patterns while one memory allocation at a time is made to fail.
 *
 * The test is linked with -Wl,--wrap for malloc(), calloc() and realloc(),
 * so the allocations done by the library go through the wrappers below.
 * For every pattern the Nth allocation of the parser fails, for N = 1, 2,
 * ... until the pattern is parsed without reaching the Nth allocation.
 * Every parse that had an allocation fail has to return ONIGERR_MEMORY.
 * Run the test with a memory checker to also verify that each node is
 * released exactly once on those paths.
 *
 * The parser is called directly: the test is about the parse tree, and the
 * later compilation stages would add their own allocations to the count.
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
void* __wrap_malloc(size_t size);
void* __wrap_calloc(size_t nmemb, size_t size);
void* __wrap_realloc(void* ptr, size_t size);

static long alloc_count;
static long alloc_fail_at;	/* 0: never fail */

static int
alloc_should_fail(void)
{
  if (alloc_fail_at == 0) return 0;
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

static int
parse(const char* pattern, OnigOptionType option, const OnigSyntaxType* syntax,
      long fail_at, int* failed_alloc)
{
  regex_t* reg;
  Node* root = NULL;
  ScanEnv env;
  int result;

  reg = (regex_t* )malloc(sizeof(regex_t));
  if (reg == NULL) return ONIGERR_MEMORY;
  result = onig_reg_init(reg, option, ONIGENC_CASE_FOLD_DEFAULT,
                         ONIG_ENCODING_UTF8, syntax);
  if (result != ONIG_NORMAL) {
    free(reg);
    return result;
  }
  memset(&env, 0, sizeof(env));

  alloc_count = 0;
  alloc_fail_at = fail_at;
  result = onig_parse_make_tree(&root, (const UChar* )pattern,
                                (const UChar* )pattern + strlen(pattern),
                                reg, &env);
  *failed_alloc = (fail_at != 0 && alloc_count >= fail_at);
  alloc_fail_at = 0;

  onig_node_free(root);
  if (env.mem_nodes_dynamic != NULL) free(env.mem_nodes_dynamic);
  onig_free(reg);
  return result;
}

static int
check_pattern(const char* pattern, OnigOptionType option,
              const OnigSyntaxType* syntax)
{
  int result, failed_alloc;
  long n;

  /* the pattern is valid, and what the library sets up once is in place */
  result = parse(pattern, option, syntax, 0, &failed_alloc);
  if (result != ONIG_NORMAL) {
    fprintf(stderr, "%s: expected %d, got %d\n", pattern, ONIG_NORMAL, result);
    return 1;
  }

  for (n = 1; n <= MAX_ALLOCATIONS; n++) {
    result = parse(pattern, option, syntax, n, &failed_alloc);
    if (! failed_alloc) {
      if (result == ONIG_NORMAL) return 0;
      fprintf(stderr, "%s: got %d without a failed allocation\n",
              pattern, result);
      return 1;
    }
    if (result != ONIGERR_MEMORY) {
      fprintf(stderr, "%s: allocation %ld failed: expected %d, got %d\n",
              pattern, n, ONIGERR_MEMORY, result);
      return 1;
    }
  }

  fprintf(stderr, "%s: too many allocations\n", pattern);
  return 1;
}

int
main(void)
{
  static const char* const patterns[] = {
    /* each form of quantifier */
    "a*", "a+", "a?", "a*?", "a+?", "a??", "a++", "a*+", "a?+",
    "a{2,5}", "a{2,5}?", "a{2,5}+", "a{3}", "a{2,}", "a{,5}", "a{1}", "a{1}+",
    /* the quantifier applies to the last character of a string */
    "abc*", "abc+?", "abc++", "abc{2,5}", "abc{1}", "ab\\x63+", "\\x61\\x62+",
    "abc+*", "abc{2}{3}", "abc?d+e*",
    /* nested quantifiers that are reduced or kept */
    "a**", "a*+*", "a+?*", "a?+?", "a??+", "a+??", "a{2}{3}", "a{2,3}*",
    "(?:a*){2,3}", "(?:a+)?", "(?:a?)+?", "(?:a+?)?",
    /* quantified groups */
    "(?:ab){3}", "(?:ab)*", "(a)+", "(a|b)+*", "(a|b)++",
    "(?i:ab)+", "(?i)ab+", "(?>a+)*", "(?=a)b+", "(?:a|bc+|d{2})*e?",
    "((a+)*b?)+", "(?:(?:a{2,3})+b*)?c+", "(a+|b*)*(?:c{2}d++)?",
    /* other quantifier targets */
    ".*", ".+?", "[ab]+", "[a-c]{2,3}", "[a]+", "(?i)[a]+", "(?i:[a-c])+",
    "[a-z&&[^c]]*", "\\w+", "\\h+", "\\p{Alpha}+", "\\R+", "\\X*",
    "(a)\\1+", "(a)\\g<1>+", "\\Ka+", "\\Aa+\\z", "a+|b*|c?",
    "a*b+c?d{2}e{3,}", "a\\Qb+\\E+"
  };
  /* forms that only the Ruby syntax accepts */
  static const char* const ruby_patterns[] = {
    "(?<n>ab)?c+", "(?<n>a)\\k<n>*", "(?<n>a)(?<n>b)(?<n>c)(?<m>d)\\g<m>+",
    "(a)(?(1)b|c)+", "(?~ab)+"
  };
  static const OnigSyntaxType* const syntaxes[] = {
    ONIG_SYNTAX_RUBY, ONIG_SYNTAX_PERL58_NG, ONIG_SYNTAX_JAVA
  };
  static const OnigOptionType options[] = {
    ONIG_OPTION_DEFAULT, ONIG_OPTION_IGNORECASE
  };
  size_t i, j, k;
  int failed = 0;

  if (onig_init() != ONIG_NORMAL) return 1;

  for (i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
    for (j = 0; j < sizeof(syntaxes) / sizeof(syntaxes[0]); j++) {
      for (k = 0; k < sizeof(options) / sizeof(options[0]); k++) {
        failed |= check_pattern(patterns[i], options[k], syntaxes[j]);
      }
    }
  }

  for (i = 0; i < sizeof(ruby_patterns) / sizeof(ruby_patterns[0]); i++) {
    for (k = 0; k < sizeof(options) / sizeof(options[0]); k++) {
      failed |= check_pattern(ruby_patterns[i], options[k], ONIG_SYNTAX_RUBY);
    }
  }

  onig_end();
  return failed;
}
