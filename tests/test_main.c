#include "test_framework.h"
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int tf_checks = 0;
int tf_failures = 0;
const char *tf_current = "(none)";

void tf_begin(const char *name) { tf_current = name; }

void tf_failf(const char *file, int line, const char *fmt, ...) {
  tf_failures++;
  fprintf(stderr, "    %s:%d: ", file, line);
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  fprintf(stderr, "    (в тесте %s)\n", tf_current);
}

void tf_write_file(const char *path, const char *content) {
  FILE *fh = fopen(path, "w");
  if (!fh) {
    fprintf(stderr, "тест: не удалось записать %s: %s\n", path,
            strerror(errno));
    exit(1);
  }
  fputs(content, fh);
  fclose(fh);
}

char *tf_read_file(const char *path) {
  FILE *fh = fopen(path, "r");
  if (!fh)
    return NULL;
  fseek(fh, 0, SEEK_END);
  long sz = ftell(fh);
  fseek(fh, 0, SEEK_SET);
  if (sz < 0) {
    fclose(fh);
    return NULL;
  }
  char *buf = malloc((size_t)sz + 1);
  if (!buf) {
    fclose(fh);
    return NULL;
  }
  size_t rd = fread(buf, 1, (size_t)sz, fh);
  buf[rd] = '\0';
  fclose(fh);
  return buf;
}

void tf_tmp_path(char *out, size_t out_sz, const char *suffix) {
  /* mkstemp требует, чтобы XXXXXX стояли в конце шаблона, поэтому
   * создаём файл без суффикса и переименовываем его. */
  char tmpl[] = "/tmp/passible_test_XXXXXX";
  int fd = mkstemp(tmpl);
  if (fd == -1) {
    fprintf(stderr, "тест: mkstemp не удался: %s\n", strerror(errno));
    exit(1);
  }
  close(fd);
  if (suffix && suffix[0]) {
    snprintf(out, out_sz, "%s%s", tmpl, suffix);
    if (rename(tmpl, out) != 0) {
      fprintf(stderr, "тест: rename %s не удался: %s\n", out,
              strerror(errno));
      unlink(tmpl);
      exit(1);
    }
  } else {
    snprintf(out, out_sz, "%s", tmpl);
  }
}

void tf_remove_file(const char *path) { unlink(path); }

int run_config_tests(void);
int run_netfilter_tests(void);
int run_procfilter_tests(void);
int run_detector_tests(void);
int run_logging_tests(void);
int run_pipeline_tests(void);

int main(void) {
  printf("== passible: юнит- и интеграционные тесты ==\n");

  struct {
    const char *name;
    int (*fn)(void);
  } suites[] = {{"config", run_config_tests},
                {"netfilter", run_netfilter_tests},
                {"procfilter", run_procfilter_tests},
                {"detector", run_detector_tests},
                {"logging", run_logging_tests},
                {"pipeline (integration)", run_pipeline_tests}};

  int failed_suites = 0;
  for (size_t i = 0; i < sizeof(suites) / sizeof(suites[0]); i++) {
    int before = tf_failures;
    printf("[%s]\n", suites[i].name);
    suites[i].fn();
    if (tf_failures > before)
      failed_suites++;
  }

  printf("\n%d проверок, %d провалов\n", tf_checks, tf_failures);
  if (tf_failures)
    printf("РЕЗУЛЬТАТ: FAIL\n");
  else
    printf("РЕЗУЛЬТАТ: OK\n");
  return failed_suites ? 1 : 0;
}