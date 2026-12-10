#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "onigmo.h"

static int
check_pattern(const char* open, const char* body, const char* close,
              size_t count, int expected)
{
  size_t open_len = strlen(open);
  size_t body_len = strlen(body);
  size_t close_len = strlen(close);
  size_t len = (open_len + close_len) * count + body_len;
  UChar* pattern = (UChar* )malloc(len + 1);
  UChar* p = pattern;
  regex_t* reg = NULL;
  OnigErrorInfo error_info;
  int result;
  size_t i;

  if (pattern == NULL) return 1;
  for (i = 0; i < count; i++, p += open_len)
    memcpy(p, open, open_len);
  memcpy(p, body, body_len);
  p += body_len;
  for (i = 0; i < count; i++, p += close_len)
    memcpy(p, close, close_len);
  *p = '\0';

  result = onig_new(&reg, pattern, pattern + len, ONIG_OPTION_DEFAULT,
                    ONIG_ENCODING_UTF8, ONIG_SYNTAX_RUBY, &error_info);
  if (result != expected)
    fprintf(stderr, "%s%s%s x %d: expected %d, got %d\n",
            open, body, close, (int )count, expected, result);

  if (reg != NULL) onig_free(reg);
  free(pattern);
  return result != expected;
}

int
main(void)
{
  const int over = ONIGERR_PARSE_DEPTH_LIMIT_OVER;
  int failed;

  if (onig_init() != ONIG_NORMAL) return 1;

  /* The checks below use an explicit limit. The top level expression is
   * the first level, each group and each quantifier adds one. */
  failed = (onig_set_parse_depth_limit(100) != ONIG_NORMAL);

  /* nested groups */
  failed |= check_pattern("(", "a", ")", 99, ONIG_NORMAL);
  failed |= check_pattern("(", "a", ")", 100, over);
  failed |= check_pattern("(?:a|b", "c", ")", 99, ONIG_NORMAL);
  failed |= check_pattern("(?:a|b", "c", ")", 100, over);
  failed |= check_pattern("(?<=a|b", "c", ")", 99, ONIG_NORMAL);
  failed |= check_pattern("(?<=a|b", "c", ")", 100, over);

  /* a chain of quantifiers on one target */
  failed |= check_pattern("", "a", "{2}", 99, ONIG_NORMAL);
  failed |= check_pattern("", "a", "{2}", 100, over);

  /* a possessive quantifier is a quantifier inside an enclosure */
  failed |= check_pattern("", "a", "++", 49, ONIG_NORMAL);
  failed |= check_pattern("", "a", "++", 50, over);
  failed |= check_pattern("", "a", "{2}+", 49, ONIG_NORMAL);
  failed |= check_pattern("", "a", "{2}+", 50, over);

  /* quantifiers are counted above the group they repeat */
  failed |= check_pattern("(", "a", "){2}", 49, ONIG_NORMAL);
  failed |= check_pattern("(", "a", "){2}", 50, over);
  failed |= check_pattern("(?:a|", "b", "){2}", 49, ONIG_NORMAL);
  failed |= check_pattern("(?:a|", "b", "){2}", 50, over);
  failed |= check_pattern("(", "a", ")++", 33, ONIG_NORMAL);
  failed |= check_pattern("(", "a", ")++", 34, over);
  failed |= check_pattern("(?i:", "a", "){2}{3}{4}", 24, ONIG_NORMAL);
  failed |= check_pattern("(?i:", "a", "){2}{3}{4}", 25, over);

  /* the depth is that of the deepest branch, not the sum of them */
  failed |= check_pattern("(?:(a){2}){3}", "", "", 1000, ONIG_NORMAL);
  failed |= check_pattern("(?:(a){2}){3}|", "b", "", 1000, ONIG_NORMAL);
  failed |= check_pattern("a{2}{3}b++", "", "", 1000, ONIG_NORMAL);
  failed |= check_pattern("[a[b[c]]]{2}", "", "", 1000, ONIG_NORMAL);

  /* the default limit accepts ordinary nesting and rejects extreme one */
  failed |= (onig_set_parse_depth_limit(0) != ONIG_NORMAL);
  failed |= check_pattern("(?:a|b", "c", ")*", 100, ONIG_NORMAL);
  failed |= check_pattern("(", "a", ")", 5000, over);
  failed |= check_pattern("(?:a|b", "c", ")*", 5000, over);
  failed |= check_pattern("", "a", "{2}", 5000, over);
  failed |= check_pattern("", "a", "++", 5000, over);
  failed |= check_pattern("(", "a", "){2}", 5000, over);

  onig_end();
  return failed;
}
