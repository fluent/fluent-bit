#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "onigmo.h"

#define GROUPS 34

/*
 * Build a pattern with GROUPS capture groups, "(a)(b)(c)...", so that group
 * numbers reach and pass the width of the internal group status bit sets,
 * followed by the given suffix.
 */
static char*
build(const char* suffix, int subject)
{
  size_t slen = strlen(suffix);
  char* buf = (char* )malloc(GROUPS * 3 + slen + 1);
  char* p = buf;
  int i;

  if (buf == NULL) return NULL;
  for (i = 0; i < GROUPS; i++) {
    if (!subject) *p++ = '(';
    *p++ = (char )('a' + (i % 26));
    if (!subject) *p++ = ')';
  }
  memcpy(p, suffix, slen + 1);
  return buf;
}

static int
check(const char* pat_suffix, const char* str_suffix, int expect_match,
      int check_groups)
{
  char* pattern = build(pat_suffix, 0);
  char* str = build(str_suffix, 1);
  regex_t* reg = NULL;
  OnigRegion* region;
  OnigErrorInfo einfo;
  const UChar* s;
  const UChar* end;
  int failed = 0;
  int i;
  OnigPosition r;

  if (pattern == NULL || str == NULL) return 1;

  r = onig_new(&reg, (UChar* )pattern, (UChar* )pattern + strlen(pattern),
               ONIG_OPTION_DEFAULT, ONIG_ENCODING_UTF8, ONIG_SYNTAX_RUBY,
               &einfo);
  if (r != ONIG_NORMAL) {
    fprintf(stderr, "%s: compile failed: %d\n", pat_suffix, (int )r);
    free(pattern);
    free(str);
    return 1;
  }

  s = (const UChar* )str;
  end = s + strlen(str);
  region = onig_region_new();
  r = onig_match(reg, s, end, s, region, ONIG_OPTION_NONE);

  if (expect_match) {
    if (r != (OnigPosition )(end - s)) {
      fprintf(stderr, "%s: expected a full match, got %ld\n",
              pat_suffix, (long )r);
      failed = 1;
    }
    else if (check_groups) {
      /* a subexpression call captures again, so only check without calls */
      for (i = 1; i <= GROUPS; i++) {
        if (region->beg[i] != i - 1 || region->end[i] != i) {
          fprintf(stderr, "%s: group %d is %ld-%ld\n", pat_suffix, i,
                  (long )region->beg[i], (long )region->end[i]);
          failed = 1;
        }
      }
    }
  }
  else if (r != ONIG_MISMATCH) {
    fprintf(stderr, "%s: expected a mismatch, got %ld\n",
            pat_suffix, (long )r);
    failed = 1;
  }

  onig_region_free(region, 1);
  onig_free(reg);
  free(pattern);
  free(str);
  return failed;
}

int
main(void)
{
  int failed = 0;

  if (onig_init() != ONIG_NORMAL) return 1;

  /* back references to groups 30..34, which hold d e f g h */
  failed |= check("\\30\\31\\32\\33\\34", "defgh", 1, 1);
  failed |= check("\\30\\31\\32\\33\\34", "defgx", 0, 0);
  failed |= check("\\31\\32", "ex", 0, 0);
  failed |= check("\\32\\33", "fx", 0, 0);

  /* subexpression calls to the same groups */
  failed |= check("\\g<30>\\g<31>\\g<32>\\g<33>\\g<34>", "defgh", 1, 0);
  failed |= check("\\g<31>\\g<32>", "ef", 1, 0);
  failed |= check("\\g<31>\\g<32>", "ex", 0, 0);
  failed |= check("\\g<32>\\g<33>", "fx", 0, 0);

  /* a call and a back reference to a group in the same pattern */
  failed |= check("\\g<32>\\32\\g<33>\\33", "ffgg", 1, 0);
  failed |= check("\\g<32>\\32\\g<33>\\33", "ffgx", 0, 0);

  onig_end();
  return failed;
}
