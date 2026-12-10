/*
 * Alternations where a branch other than the first one fails to parse.
 * The error code is checked here; run the test with a memory checker to
 * verify that the branches parsed before the error are released.
 */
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
  const int unmatched = ONIGERR_END_PATTERN_WITH_UNMATCHED_PARENTHESIS;
  int failed;

  if (onig_init() != ONIG_NORMAL) return 1;

  /* alternations in option groups that compile */
  failed = check_pattern("(?i:a|b)", ONIG_NORMAL);
  failed |= check_pattern("(?i:a|(?m-i:b|(?x:c|d)))e", ONIG_NORMAL);

  /* an option group that ends or fails in a later branch */
  failed |= check_pattern("(?i:a|b", unmatched);
  failed |= check_pattern("(?i:a|b|", unmatched);
  failed |= check_pattern("(?i:a|(?<", unmatched);
  failed |= check_pattern("(?i:a|(?<)", ONIGERR_INVALID_CHAR_IN_GROUP_NAME);
  failed |= check_pattern("(?i:a|(?#", ONIGERR_END_PATTERN_IN_GROUP);
  failed |= check_pattern("a|(?i:b|(?", ONIGERR_END_PATTERN_IN_GROUP);
  failed |= check_pattern("(?i:a|[b)", ONIGERR_PREMATURE_END_OF_CHAR_CLASS);
  failed |= check_pattern("(?m-i:a|\\p{Foo})",
                          ONIGERR_INVALID_CHAR_PROPERTY_NAME);
  failed |= check_pattern("(?i:a|b\\k<n>)", ONIGERR_UNDEFINED_NAME_REFERENCE);
  failed |= check_pattern("(?i:a|b|+)",
                          ONIGERR_TARGET_OF_REPEAT_OPERATOR_NOT_SPECIFIED);
  failed |= check_pattern("(?i:(?i:a|b)|(?i:c|d)|(?i:e|\\g<x>))",
                          ONIGERR_UNDEFINED_NAME_REFERENCE);

  /* the same in the other kinds of groups and at the top level */
  failed |= check_pattern("a|b|(?<", unmatched);
  failed |= check_pattern("(a|b|(?<", unmatched);
  failed |= check_pattern("(?:a|b|(?<", unmatched);
  failed |= check_pattern("(?<n>a|b|[)", ONIGERR_PREMATURE_END_OF_CHAR_CLASS);
  failed |= check_pattern("(?=a|b|\\p{Foo})",
                          ONIGERR_INVALID_CHAR_PROPERTY_NAME);
  failed |= check_pattern("(?>a|b|[z-a])", ONIGERR_EMPTY_RANGE_IN_CHAR_CLASS);
  failed |= check_pattern("(?i)a|b|(?<", unmatched);
  failed |= check_pattern("(?i:a|b))", ONIGERR_UNMATCHED_CLOSE_PARENTHESIS);

  onig_end();
  return failed;
}
