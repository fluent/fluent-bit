/*
 * Character classes whose code ranges are replaced or dropped while the
 * pattern is compiled, mostly because the class fails to compile after
 * the parser has already collected ranges. The result code is checked
 * here; run the test with a memory checker to verify that the ranges are
 * released.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "onigmo.h"

static int
check_pattern_n(const UChar* pattern, size_t len, OnigOptionType option,
                int expected, const char* name)
{
  regex_t* reg = NULL;
  OnigErrorInfo error_info;
  int result;

  result = onig_new(&reg, pattern, pattern + len, option,
                    ONIG_ENCODING_UTF8, ONIG_SYNTAX_RUBY, &error_info);
  if (result != expected)
    fprintf(stderr, "%s: expected %d, got %d\n", name, expected, result);

  if (reg != NULL) onig_free(reg);
  return result != expected;
}

static int
check_pattern(const char* pattern, OnigOptionType option, int expected)
{
  return check_pattern_n((const UChar* )pattern, strlen(pattern), option,
                         expected, pattern);
}

/* prefix, then `count` separate three byte characters, then suffix */
static int
check_many_ranges(const char* prefix, int count, const char* suffix,
                  OnigOptionType option, int expected)
{
  size_t prefix_len = strlen(prefix);
  size_t suffix_len = strlen(suffix);
  size_t len = prefix_len + (size_t )count * 3 + suffix_len;
  UChar* pattern = (UChar* )malloc(len + 1);
  UChar* p = pattern;
  int i, failed;

  if (pattern == NULL) return 1;
  memcpy(p, prefix, prefix_len);
  p += prefix_len;
  for (i = 0; i < count; i++) {
    unsigned int code = 0x4e00 + 2 * (unsigned int )i;

    *p++ = (UChar )(0xe0 | (code >> 12));
    *p++ = (UChar )(0x80 | ((code >> 6) & 0x3f));
    *p++ = (UChar )(0x80 | (code & 0x3f));
  }
  memcpy(p, suffix, suffix_len);
  p += suffix_len;
  *p = '\0';

  failed = check_pattern_n(pattern, len, option, expected, prefix);
  free(pattern);
  return failed;
}

/* the class built for \X in an encoding without single byte characters */
static int
check_grapheme_cluster_wide(void)
{
  static const UChar utf16le[] = { '\\', 0, 'X', 0 };
  static const UChar utf32be[] = { 0, 0, 0, '\\', 0, 0, 0, 'X' };
  regex_t* reg = NULL;
  OnigErrorInfo error_info;
  int r16, r32;

  r16 = onig_new(&reg, utf16le, utf16le + sizeof(utf16le),
                 ONIG_OPTION_DEFAULT, ONIG_ENCODING_UTF16_LE,
                 ONIG_SYNTAX_RUBY, &error_info);
  if (reg != NULL) onig_free(reg);
  reg = NULL;
  r32 = onig_new(&reg, utf32be, utf32be + sizeof(utf32be),
                 ONIG_OPTION_DEFAULT, ONIG_ENCODING_UTF32_BE,
                 ONIG_SYNTAX_RUBY, &error_info);
  if (reg != NULL) onig_free(reg);
  if (r16 != ONIG_NORMAL || r32 != ONIG_NORMAL)
    fprintf(stderr, "\\X: got %d (UTF-16LE), %d (UTF-32BE)\n", r16, r32);

  return r16 != ONIG_NORMAL || r32 != ONIG_NORMAL;
}

int
main(void)
{
  const OnigOptionType none = ONIG_OPTION_DEFAULT;
  const OnigOptionType icase = ONIG_OPTION_IGNORECASE;
  const int bad_name = ONIGERR_INVALID_CHAR_PROPERTY_NAME;
  int failed;

  if (onig_init() != ONIG_NORMAL) return 1;

  /* intersections that compile */
  failed = check_pattern("[a-z&&\\S]", none, ONIG_NORMAL);
  failed |= check_pattern("[\\p{Alpha}&&[^a]&&\\w]", icase, ONIG_NORMAL);
  failed |= check_pattern("[a&&[b&&[\\S&&\\p{Greek}]]]", none, ONIG_NORMAL);

  /* a property error after '&&', when ranges are already collected */
  failed |= check_pattern("[&&\\S\\p{(", none, bad_name);
  failed |= check_pattern("[a&&\\S\\p{Foo}]", none, bad_name);
  failed |= check_pattern("[a&&\\p{Alpha}\\p{Foo}]", none, bad_name);
  failed |= check_pattern("[a&&\\p{Alpha}\\P{Foo}]", icase, bad_name);
  failed |= check_pattern("[a&&\\x{3042}\\p{Foo}]", none, bad_name);
  failed |= check_pattern("[a&&\\x{3042}\\p{Foo}]", icase, bad_name);

  /* the same in nested classes */
  failed |= check_pattern("[&&a[&&b[&&\\S\\p{(", none, bad_name);
  failed |= check_pattern("[&&a[&&b[&&\\S\\p{(", icase, bad_name);
  failed |= check_pattern("[a&&[^\\x{3042}][&&\\S\\p{Foo}]]", icase, bad_name);
  failed |= check_pattern("(a|[b&&\\D\\p{Foo}])", none, bad_name);

  /* other errors after '&&' */
  failed |= check_pattern("[a&&\\x{3042}[:foo:]]", none,
                          ONIGERR_INVALID_POSIX_BRACKET_TYPE);
  failed |= check_pattern("[a&&\\x{3042}-\\x{3040}]", none,
                          ONIGERR_EMPTY_RANGE_IN_CHAR_CLASS);
  failed |= check_pattern("[a&&\\S\\x{3042}", none,
                          ONIGERR_PREMATURE_END_OF_CHAR_CLASS);

  /* a long class is released when a later property is not valid */
  failed |= check_many_ranges("[x&&[^", 3000, "]\\p{Foo}]", none, bad_name);

  /* too many ranges, found while intersecting the case insensitive class */
  failed |= check_many_ranges("[[:^ascii:][^", 9999, "]&&[^\xe9\xbf\xbf]&&x]",
                              icase, ONIGERR_TOO_MANY_MULTI_BYTE_RANGES);
  failed |= check_many_ranges("[x&&[[:^ascii:][^", 9999,
                              "]&&[^\xe9\xbf\xbf]&&x]]",
                              icase, ONIGERR_TOO_MANY_MULTI_BYTE_RANGES);

  failed |= check_grapheme_cluster_wide();

  onig_end();
  return failed;
}
