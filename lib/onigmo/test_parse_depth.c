#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "onigmo.h"

static UChar*
new_pattern(const char* open, const char* body, const char* close,
            size_t count, size_t* len)
{
  size_t open_len = strlen(open);
  size_t body_len = strlen(body);
  size_t close_len = strlen(close);
  UChar* pattern;
  UChar* p;
  size_t i;

  *len = (open_len + close_len) * count + body_len;
  pattern = (UChar* )malloc(*len + 1);
  if (pattern == NULL) return NULL;

  p = pattern;
  for (i = 0; i < count; i++, p += open_len)
    memcpy(p, open, open_len);
  memcpy(p, body, body_len);
  p += body_len;
  for (i = 0; i < count; i++, p += close_len)
    memcpy(p, close, close_len);
  *p = '\0';

  return pattern;
}

static int
check_pattern(const char* open, const char* body, const char* close,
              size_t count, int expected)
{
  size_t len;
  UChar* pattern = new_pattern(open, body, close, count, &len);
  regex_t* reg = NULL;
  OnigErrorInfo error_info;
  int result;

  if (pattern == NULL) return 1;

  result = onig_new(&reg, pattern, pattern + len, ONIG_OPTION_DEFAULT,
                    ONIG_ENCODING_UTF8, ONIG_SYNTAX_RUBY, &error_info);
  if (result != expected)
    fprintf(stderr, "%s%s%s x %d: expected %d, got %d\n",
            open, body, close, (int )count, expected, result);

  if (reg != NULL) onig_free(reg);
  free(pattern);
  return result != expected;
}

/* The pattern has to compile and to match the subject from its start up to
 * the offset given in expected_end. */
static int
check_match(const char* open, const char* body, const char* close,
            size_t count, const char* subject, int expected_end)
{
  size_t len;
  UChar* pattern = new_pattern(open, body, close, count, &len);
  const UChar* str = (const UChar* )subject;
  const UChar* end = str + strlen(subject);
  regex_t* reg = NULL;
  OnigRegion* region;
  OnigErrorInfo error_info;
  int result;
  int failed = 1;

  if (pattern == NULL) return 1;

  result = onig_new(&reg, pattern, pattern + len, ONIG_OPTION_DEFAULT,
                    ONIG_ENCODING_UTF8, ONIG_SYNTAX_RUBY, &error_info);
  if (result != ONIG_NORMAL) {
    fprintf(stderr, "%s%s%s x %d: expected %d, got %d\n",
            open, body, close, (int )count, ONIG_NORMAL, result);
  }
  else {
    region = onig_region_new();
    if (region != NULL) {
      result = (int )onig_search(reg, str, end, str, end, region,
                                 ONIG_OPTION_NONE);
      if (result == 0 && region->end[0] == expected_end)
        failed = 0;
      else
        fprintf(stderr, "%s%s%s x %d on '%s': expected a match up to %d, "
                "got %d up to %d\n", open, body, close, (int )count, subject,
                expected_end, result, result >= 0 ? (int )region->end[0] : -1);
      onig_region_free(region, 1);
    }
  }

  if (reg != NULL) onig_free(reg);
  free(pattern);
  return failed;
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

  /* an empty alternative does not hide the levels of the other ones */
  failed |= check_pattern("(?:", "a", "||){2}", 49, ONIG_NORMAL);
  failed |= check_pattern("(?:", "a", "||){2}", 50, over);
  failed |= check_pattern("(?:", "a", "||b){2}", 49, ONIG_NORMAL);
  failed |= check_pattern("(?:", "a", "||b){2}", 50, over);
  failed |= check_pattern("(", "a", "||)++", 33, ONIG_NORMAL);
  failed |= check_pattern("(", "a", "||)++", 34, over);
  failed |= check_pattern("(?:", "a", "||){2}{3}{4}", 24, ONIG_NORMAL);
  failed |= check_pattern("(?:", "a", "||){2}{3}{4}", 25, over);
  failed |= check_pattern("(?:|", "a", "){2}", 49, ONIG_NORMAL);
  failed |= check_pattern("(?:|", "a", "){2}", 50, over);
  failed |= check_pattern("(?:", "a", "|){2}", 49, ONIG_NORMAL);
  failed |= check_pattern("(?:", "a", "|){2}", 50, over);
  failed |= check_pattern("(?:(?:(a){2}){3}||)", "", "", 1000, ONIG_NORMAL);

  /* a pattern just under the limit compiles and matches */
  failed |= check_match("(?:", "a", "||)?", 49, "ab", 1);
  failed |= check_match("(?:", "a", "||b)?", 49, "ab", 1);
  failed |= check_match("(?:|", "a", ")?", 49, "ab", 0);

  /* empty alternatives in ordinary patterns */
  failed |= check_match("a||b", "", "", 1, "ab", 1);
  failed |= check_match("a||b", "", "", 1, "b", 0);
  failed |= check_match("(|a)", "", "", 1, "ab", 0);
  failed |= check_match("(a|)", "", "", 1, "ab", 1);
  failed |= check_match("(a|)", "", "", 1, "b", 0);
  failed |= check_match("(a||b)c", "", "", 1, "bc", 2);
  failed |= check_match("|a", "", "", 1, "ab", 0);
  failed |= check_match("a|", "", "", 1, "ab", 1);
  failed |= check_match("a|", "", "", 1, "b", 0);
  failed |= check_match("(?:a||){2}b", "", "", 1, "aab", 3);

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
  failed |= check_pattern("(?:", "a", "||)*", 100, ONIG_NORMAL);
  failed |= check_pattern("(?:", "a", "||){2}{3}{4}", 100, over);
  failed |= check_pattern("(?:", "a", "||){2}", 5000, over);

  onig_end();
  return failed;
}
