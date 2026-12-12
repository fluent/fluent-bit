#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "onigmo.h"

/* far more than any of the patterns below needs when it is not unrolled */
#define SMALL_PROGRAM_SIZE  (1024 * 1024)

static int
compile(const char* pattern, size_t len, regex_t** reg)
{
  OnigErrorInfo einfo;

  *reg = NULL;
  return onig_new(reg, (const UChar* )pattern, (const UChar* )pattern + len,
                  ONIG_OPTION_DEFAULT, ONIG_ENCODING_UTF8, ONIG_SYNTAX_RUBY,
                  &einfo);
}

/*
 * The product of the target size and the repeat count of these patterns does
 * not fit in an int. They have to compile into a counted loop.
 */
static int
check_not_unrolled(const char* pattern, const char* str, OnigPosition expected)
{
  regex_t* reg;
  const UChar* s = (const UChar* )str;
  const UChar* end = s + strlen(str);
  OnigPosition r;
  int failed = 0;

  r = compile(pattern, strlen(pattern), &reg);
  if (r != ONIG_NORMAL) {
    fprintf(stderr, "/%s/: compile failed: %d\n", pattern, (int )r);
    return 1;
  }

  if (reg->used > SMALL_PROGRAM_SIZE) {
    fprintf(stderr, "/%s/: program size is %u\n", pattern, reg->used);
    failed = 1;
  }

  r = onig_search(reg, s, end, s, end, NULL, ONIG_OPTION_NONE);
  if (r != expected) {
    fprintf(stderr, "/%s/: expected %ld, got %ld\n", pattern,
            (long )expected, (long )r);
    failed = 1;
  }

  onig_free(reg);
  return failed;
}

/* "<prefix><piece repeated count times><suffix>" */
static int
check_repeated(const char* prefix, const char* piece, size_t count,
               const char* suffix, int expected)
{
  size_t prefix_len = strlen(prefix);
  size_t piece_len = strlen(piece);
  size_t suffix_len = strlen(suffix);
  size_t len = prefix_len + piece_len * count + suffix_len;
  char* pattern = (char* )malloc(len + 1);
  char* p = pattern;
  regex_t* reg;
  UChar msg[ONIG_MAX_ERROR_MESSAGE_LEN];
  size_t i;
  int r;

  if (pattern == NULL) return 1;
  memcpy(p, prefix, prefix_len);
  p += prefix_len;
  for (i = 0; i < count; i++) {
    memcpy(p, piece, piece_len);
    p += piece_len;
  }
  memcpy(p, suffix, suffix_len + 1);

  r = compile(pattern, len, &reg);
  if (r != expected) {
    fprintf(stderr, "%s%s{%zu times}%s: expected %d, got %d\n",
            prefix, piece, count, suffix, expected, r);
  }
  else if (r != ONIG_NORMAL) {
    /* the error has no parameter, the message must not need one */
    if (onig_error_code_to_str(msg, r) <= 0) {
      fprintf(stderr, "no message for %d\n", r);
      r = expected - 1;
    }
  }

  if (reg != NULL) onig_free(reg);
  free(pattern);
  return r != expected;
}

int
main(void)
{
  int failed = 0;

  if (onig_init() != ONIG_NORMAL) return 1;

  /* (target size + push) * upper */
  failed |= check_not_unrolled("(?:.{90000,}){90000}", "xxxxxxxxxx",
                               ONIG_MISMATCH);
  failed |= check_not_unrolled("(?:.{46341,}){46341}", "xxxxxxxxxx",
                               ONIG_MISMATCH);
  /* the same inside another repeat, where only the size is computed */
  failed |= check_not_unrolled("(?:(?:.{90000,}){90000})*", "xxxxxxxxxx", 0);
  /* target size * lower */
  failed |= check_not_unrolled("(?:.{50000,}){50000,}", "xxxxxxxxxx",
                               ONIG_MISMATCH);
  failed |= check_not_unrolled("(?:(?:.{50000,}){50000,})*", "xxxxxxxxxx", 0);
  /* a repeated target with a subexpression call in it */
  failed |= check_not_unrolled("(?<x>a)(?:\\g<x>.{42960,}){,50242}", "aa", 0);
  failed |= check_not_unrolled("(?<x>a)(?:\\g<x>.{42960,}){1,50242}", "aa",
                               ONIG_MISMATCH);

  /* small repeats are still unrolled and match as before */
  failed |= check_not_unrolled("^(?:a{2,}){3}$", "aaaaaa", 0);
  failed |= check_not_unrolled("^(?:a{2,}){3}$", "aaaaa", ONIG_MISMATCH);
  failed |= check_not_unrolled("^(?:ab){2,}$", "ababab", 0);
  failed |= check_not_unrolled("^(?:ab){2,}$", "ab", ONIG_MISMATCH);
  failed |= check_not_unrolled("(?<x>a)(?:\\g<x>b){,3}c", "aababc", 0);

  /*
   * ".{100000,}" needs 100000 instructions. A group of 5400 of them is
   * past the limit of the program size, which is found while its size is
   * computed for the enclosing repeat, before anything is emitted.
   */
  failed |= check_repeated("(?:", ".{100000,}", 10, ")?", ONIG_NORMAL);
  failed |= check_repeated("(?:", ".{100000,}", 5400, ")?",
                           ONIGERR_TOO_BIG_COMPILED_PROGRAM);
  failed |= check_repeated("(?<x>a)(?:\\g<x>", ".{100000,}", 5400, ")?",
                           ONIGERR_TOO_BIG_COMPILED_PROGRAM);
  failed |= check_repeated("(?:b|", ".{100000,}", 5400, ")?",
                           ONIGERR_TOO_BIG_COMPILED_PROGRAM);

  onig_end();
  return failed;
}
