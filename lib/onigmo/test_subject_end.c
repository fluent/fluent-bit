/*
 * Matching must only read the bytes of the subject, [str, end). A subject is
 * not required to be followed by a terminator, so every case here places the
 * subject right before a page that cannot be read: its end is the first byte
 * of that page.
 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
# define _DEFAULT_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "onigmo.h"

#ifdef _WIN32
# include <windows.h>
#else
# include <unistd.h>
# include <sys/mman.h>
# ifndef MAP_ANONYMOUS
#  define MAP_ANONYMOUS MAP_ANON
# endif
#endif

static UChar* guard;     /* first byte of the page that cannot be read */
static size_t page_size;

static int
guard_init(void)
{
#ifdef _WIN32
  SYSTEM_INFO si;
  DWORD old;
  char* base;

  GetSystemInfo(&si);
  page_size = (size_t )si.dwPageSize;
  base = (char* )VirtualAlloc(NULL, page_size * 2, MEM_COMMIT | MEM_RESERVE,
                              PAGE_READWRITE);
  if (base == NULL) return -1;
  if (!VirtualProtect(base + page_size, page_size, PAGE_NOACCESS, &old))
    return -1;
#else
  char* base;

  page_size = (size_t )sysconf(_SC_PAGESIZE);
  base = (char* )mmap(NULL, page_size * 2, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (base == (char* )MAP_FAILED) return -1;
  if (mprotect(base + page_size, page_size, PROT_NONE) != 0) return -1;
#endif
  guard = (UChar* )base + page_size;
  return 0;
}

struct subject_case {
  const char* pattern;
  OnigOptionType option;
  const char* subject;
  OnigPosition expected;   /* match position or ONIG_MISMATCH */
};

static const struct subject_case cases[] = {
  /* a literal peeked after a greedy or a lazy repeat */
  { "time=\"(?<time>[^ ]*)\" level=(?<level>[^ ]*) msg=\"(?<msg>[^ ].*)\"",
    ONIG_OPTION_NONE, "time=\"", ONIG_MISMATCH },
  { "time=\"(?<time>[^ ]*)\" level=(?<level>[^ ]*) msg=\"(?<msg>[^ ].*)\"",
    ONIG_OPTION_NONE, "time=\"12:00\" level=info msg=\"ok\"", 0 },
  { "a[^ ]*\"", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a[^ ]*\"", ONIG_OPTION_NONE, "ab\"", 0 },
  { "a(?:bc)*d", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a(?:bc)*d", ONIG_OPTION_NONE, "abc", ONIG_MISMATCH },
  { "a(?:bc)*d", ONIG_OPTION_NONE, "abcd", 0 },
  { "a(?:bc)*?d", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a(?:bc)*?d", ONIG_OPTION_NONE, "abc", ONIG_MISMATCH },
  { "a(?:bc)*?d", ONIG_OPTION_NONE, "abcd", 0 },
  { "a(?:bc)?d", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a(?:bc)??d", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a(?:bc)??d", ONIG_OPTION_NONE, "ad", 0 },

  /* a multibyte character class at the end */
  { "a[\xe3\x81\x82-\xe3\x82\x93]", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a[\xe3\x81\x82-\xe3\x82\x93]", ONIG_OPTION_NONE, "a\xe3\x81\x84", 0 },
  { "a[\xe3\x81\x82-\xe3\x82\x93]", ONIG_OPTION_NONE, "a\xe3\x81",
    ONIG_MISMATCH },
  { "a[^\xe3\x81\x82-\xe3\x82\x93]", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a[b\xe3\x81\x82-\xe3\x82\x93]", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a\\p{Hiragana}", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },

  /* a back reference to an empty group at the end */
  { "(b*)\\1", ONIG_OPTION_NONE, "", 0 },
  { "a(b*)\\1", ONIG_OPTION_NONE, "a", 0 },
  { "a(b*)\\1", ONIG_OPTION_NONE, "abb", 0 },
  { "a(b*)\\1", ONIG_OPTION_IGNORECASE, "a", 0 },
  { "a(b*)\\1", ONIG_OPTION_IGNORECASE, "abB", 0 },
  { "a(?<n>b*)(?<n>c*)\\k<n>", ONIG_OPTION_NONE, "a", 0 },
  { "a(?<n>b*)(?<n>c*)\\k<n>", ONIG_OPTION_IGNORECASE, "a", 0 },
  { "a(?<n>b*)\\k<n+0>", ONIG_OPTION_NONE, "a", 0 },
  { "a(b*)\\1\\b", ONIG_OPTION_NONE, "a", 0 },

  /* the absent operator at the end */
  { "(?~b)", ONIG_OPTION_NONE, "", 0 },
  { "a(?~b)", ONIG_OPTION_NONE, "a", 0 },
  { "a(?~b)c", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },

  /* other operations that look at the current character */
  { "a.", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a.*", ONIG_OPTION_NONE, "a", 0 },
  { "a.*b", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a.*b", ONIG_OPTION_MULTILINE, "a", ONIG_MISMATCH },
  { "a\\w", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a\\W", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a\\b", ONIG_OPTION_NONE, "a", 0 },
  { "a\\B", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a$", ONIG_OPTION_NONE, "a", 0 },
  { "a\\Z", ONIG_OPTION_NONE, "a", 0 },
  { "a\\z", ONIG_OPTION_NONE, "a", 0 },
  { "a\\s", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a\\S", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a[^b]", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a(?=b)", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a(?!b)", ONIG_OPTION_NONE, "a", 0 },
  { "ab", ONIG_OPTION_IGNORECASE, "a", ONIG_MISMATCH },
  { "a\xc3\xa9", ONIG_OPTION_IGNORECASE, "a\xc3", ONIG_MISMATCH },
  { "a\\X", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a\\R", ONIG_OPTION_NONE, "a", ONIG_MISMATCH },
  { "a\\R", ONIG_OPTION_NONE, "a\r", 0 },

  /* an incomplete character at the end */
  { "a.", ONIG_OPTION_NONE, "a\xe3\x81", 0 },
  { "a[^b]", ONIG_OPTION_NONE, "a\xe3", 0 },
  { "a\\w*", ONIG_OPTION_NONE, "a\xe3\x81", 0 }
};

static int
run(const struct subject_case* c)
{
  regex_t* reg = NULL;
  OnigRegion* region;
  OnigErrorInfo einfo;
  size_t len = strlen(c->subject);
  UChar* str;
  OnigPosition r;
  int failed = 0;

  r = onig_new(&reg, (UChar* )c->pattern,
               (UChar* )c->pattern + strlen(c->pattern),
               c->option, ONIG_ENCODING_UTF8, ONIG_SYNTAX_RUBY, &einfo);
  if (r != ONIG_NORMAL) {
    fprintf(stderr, "/%s/: compile failed: %d\n", c->pattern, (int )r);
    return 1;
  }

  /* the subject ends where the unreadable page starts */
  str = guard - len;
  memcpy(str, c->subject, len);

  region = onig_region_new();
  r = onig_search(reg, str, guard, str, guard, region, ONIG_OPTION_NONE);
  if (r != c->expected) {
    fprintf(stderr, "/%s/ on '%s': expected %ld, got %ld\n",
            c->pattern, c->subject, (long )c->expected, (long )r);
    failed = 1;
  }
  onig_region_free(region, 1);
  onig_free(reg);

  return failed;
}

/* The character length helpers report one byte when there is nothing left. */
static int
check_length_at_end(void)
{
  UChar* str = guard - 1;
  int failed = 0;
  int r;

  *str = 'a';

  r = onigenc_mbclen(guard, guard, ONIG_ENCODING_UTF8);
  if (r != 1) {
    fprintf(stderr, "onigenc_mbclen at the end: %d\n", r);
    failed = 1;
  }
  r = onigenc_mbclen_approximate(guard, guard, ONIG_ENCODING_UTF8);
  if (r != 1) {
    fprintf(stderr, "onigenc_mbclen_approximate at the end: %d\n", r);
    failed = 1;
  }
  r = ONIGENC_PRECISE_MBC_ENC_LEN(ONIG_ENCODING_UTF8, guard, guard);
  if (!ONIGENC_MBCLEN_NEEDMORE_P(r)) {
    fprintf(stderr, "UTF-8 character length at the end: %d\n", r);
    failed = 1;
  }
  r = onigenc_mbclen(str, guard, ONIG_ENCODING_UTF8);
  if (r != 1) {
    fprintf(stderr, "onigenc_mbclen before the end: %d\n", r);
    failed = 1;
  }

  return failed;
}

int
main(void)
{
  int failed = 0;
  size_t i;

  if (guard_init() != 0) {
    fprintf(stderr, "cannot set up the test buffer\n");
    return 1;
  }

  for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    failed |= run(&cases[i]);
  }
  failed |= check_length_at_end();

  onig_end();

  if (failed) {
    fprintf(stderr, "test_subject_end: FAILED\n");
    return 1;
  }
  printf("test_subject_end: OK\n");
  return 0;
}
