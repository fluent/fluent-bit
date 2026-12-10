#include <stdio.h>
#include <string.h>
#include "onigmo.h"

static int
check_pattern(const char* pattern, int expected)
{
  regex_t* reg = NULL;
  OnigErrorInfo error_info;
  int result;

  result = onig_new(&reg, (const UChar* )pattern,
                    (const UChar* )pattern + strlen(pattern),
                    ONIG_OPTION_DEFAULT, ONIG_ENCODING_UTF8,
                    ONIG_SYNTAX_RUBY, &error_info);
  if (result != expected)
    fprintf(stderr, "%s: expected %d, got %d\n", pattern, expected, result);

  if (reg != NULL) onig_free(reg);
  return result != expected;
}

int
main(void)
{
  int failed;

  if (onig_init() != ONIG_NORMAL) return 1;

  /* a condition by name survives the removal of the unnamed groups */
  failed = check_pattern("(?<n>a)(b)(?(<n>)c|d)", ONIG_NORMAL);
  failed |= check_pattern("(a)(?<n>b)(c)(?(<n>)d|e)", ONIG_NORMAL);

  /* a numbered condition is not allowed together with named groups */
  failed |= check_pattern("(?<n>a)(b)(?(1)c|d)",
                          ONIGERR_NUMBERED_BACKREF_OR_CALL_NOT_ALLOWED);
  failed |= check_pattern("(?<n>a)(b)(?(2)c|d)",
                          ONIGERR_NUMBERED_BACKREF_OR_CALL_NOT_ALLOWED);

  /* a numbered condition beyond the last group is rejected */
  failed |= check_pattern("(?<n>a)(b)(?(3)c|d)", ONIGERR_INVALID_BACKREF);
  failed |= check_pattern("(?<n>a)(b)(?(90000)c|d)", ONIGERR_INVALID_BACKREF);
  failed |= check_pattern("(())(?<n>)((?(90000)))", ONIGERR_INVALID_BACKREF);

  /* without named groups the number is checked by the tree setup */
  failed |= check_pattern("(a)(?(1)b|c)", ONIG_NORMAL);
  failed |= check_pattern("(a)(?(5)b|c)", ONIGERR_INVALID_BACKREF);

  onig_end();
  return failed;
}
