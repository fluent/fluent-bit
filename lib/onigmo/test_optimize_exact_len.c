#include <stdio.h>
#include <string.h>
#include "onigmo.h"

/*
 * A look-ahead literal followed by a node whose maximum length does not fit
 * in an int: the optimizer has to compare the two lengths without narrowing
 * the larger one.
 */
static int
check(const char* pattern, const char* str, OnigPosition expected)
{
  regex_t* reg = NULL;
  OnigErrorInfo einfo;
  const UChar* s = (const UChar* )str;
  const UChar* end = s + strlen(str);
  OnigPosition r;
  int failed = 0;

  r = onig_new(&reg, (const UChar* )pattern,
               (const UChar* )pattern + strlen(pattern),
               ONIG_OPTION_DEFAULT, ONIG_ENCODING_UTF8, ONIG_SYNTAX_RUBY,
               &einfo);
  if (r != ONIG_NORMAL) {
    fprintf(stderr, "/%s/: compile failed: %d\n", pattern, (int )r);
    return 1;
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

int
main(void)
{
  int failed = 0;

  if (onig_init() != ONIG_NORMAL) return 1;

  /* the repeated node can be longer than INT_MAX bytes */
  failed |= check("(?=abc)(?:x{50000}){60000}", "abcx", ONIG_MISMATCH);
  failed |= check("(?=abc)(?:x{50000}){60000}|abd", "abcx abd", 5);
  failed |= check("(?=abcdef)(?:\\w{50000}){50000}", "abcdef", ONIG_MISMATCH);

  /* the same shapes with lengths that fit */
  failed |= check("(?=abc)(?:\\w{2}){2}", "..abcd", 2);
  failed |= check("(?=abc)(?:\\w{2}){2}", "..abc", ONIG_MISMATCH);
  failed |= check("(?=abcdef)\\w{2}", "..abcdef", 2);

  onig_end();
  return failed;
}
