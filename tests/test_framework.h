#ifndef PASSIBLE_TEST_FRAMEWORK_H
#define PASSIBLE_TEST_FRAMEWORK_H

#include <stddef.h>
#include <stdio.h>

/* Счётчики и имя текущего теста — определены в test_main.c. */
extern int tf_checks;
extern int tf_failures;
extern const char *tf_current;

void tf_failf(const char *file, int line, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
void tf_begin(const char *name);

#define CHECK(cond)                                                           \
  do {                                                                        \
    tf_checks++;                                                              \
    if (!(cond))                                                              \
      tf_failf(__FILE__, __LINE__, "CHECK провалилось: %s", #cond);           \
  } while (0)

#define CHECK_INT(expected, actual)                                           \
  do {                                                                        \
    tf_checks++;                                                              \
    long long tf_e = (long long)(expected);                                   \
    long long tf_a = (long long)(actual);                                     \
    if (tf_e != tf_a)                                                         \
      tf_failf(__FILE__, __LINE__, "%s: ожидалось %lld, получено %lld", #actual, \
               tf_e, tf_a);                                                   \
  } while (0)

#define CHECK_STR(expected, actual)                                           \
  do {                                                                        \
    tf_checks++;                                                              \
    const char *tf_e = (expected);                                            \
    const char *tf_a = (actual);                                              \
    int tf_same = (tf_e == tf_a) || (tf_e && tf_a && strcmp(tf_e, tf_a) == 0); \
    if (!tf_same)                                                             \
      tf_failf(__FILE__, __LINE__, "%s: ожидалось \"%s\", получено \"%s\"",    \
               #actual, tf_e ? tf_e : "(null)", tf_a ? tf_a : "(null)");      \
  } while (0)

#define CHECK_CONTAINS(haystack, needle)                                      \
  do {                                                                        \
    tf_checks++;                                                              \
    const char *tf_h = (haystack);                                            \
    const char *tf_n = (needle);                                              \
    if (!tf_h || !tf_n || strstr(tf_h, tf_n) == NULL)                          \
      tf_failf(__FILE__, __LINE__,                                            \
               "в \"%s\" не найдено \"%s\"", tf_h ? tf_h : "(null)",           \
               tf_n ? tf_n : "(null)");                                        \
  } while (0)

/* Тест-сьют: возвращает число провалов, добавленных внутри. */
#define TF_SUITE(fn)                                                          \
  do {                                                                        \
    int tf_before = tf_failures;                                              \
    fn();                                                                     \
    if (tf_failures > tf_before)                                              \
      printf("  FAIL %s\n", #fn);                                             \
    else                                                                      \
      printf("  ok   %s\n", #fn);                                             \
  } while (0)

/* Вспомогательные функции (test_main.c). */
void tf_write_file(const char *path, const char *content);
char *tf_read_file(const char *path);
void tf_tmp_path(char *out, size_t out_sz, const char *suffix);
void tf_remove_file(const char *path);

#endif /* PASSIBLE_TEST_FRAMEWORK_H */