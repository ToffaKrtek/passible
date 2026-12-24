#include "test_framework.h"
#include "logging.h"
#include "types.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static long file_size(const char *path) {
  struct stat st;
  if (stat(path, &st) != 0)
    return -1;
  return (long)st.st_size;
}

static void test_file_target_writes_lines(void) {
  tf_begin(__func__);
  char path[] = "/tmp/passible_test_XXXXXX.log";
  tf_tmp_path(path, sizeof(path), ".log");

  passible_config cfg = {0};
  cfg.log_target = PASSIBLE_LOG_FILE;
  cfg.log_level = PASSIBLE_LOG_LEVEL_INFO;
  cfg.log_file = strdup(path);
  CHECK_INT(EXIT_OK, logging_init(&cfg, path));

  logging_alert(PASSIBLE_LOG_LEVEL_INFO, "{\"type\":\"first\"}");
  logging_alert(PASSIBLE_LOG_LEVEL_INFO, "{\"type\":\"second\"}");
  logging_flush();

  char *content = tf_read_file(path);
  CHECK(content != NULL);
  if (content) {
    CHECK_CONTAINS(content, "{\"type\":\"first\"}\n{\"type\":\"second\"}");
    free(content);
  }

  logging_shutdown();
  free(cfg.log_file);
  tf_remove_file(path);
}

static void test_level_filtering(void) {
  tf_begin(__func__);
  char path[] = "/tmp/passible_test_XXXXXX.log";
  tf_tmp_path(path, sizeof(path), ".log");

  passible_config cfg = {0};
  cfg.log_target = PASSIBLE_LOG_FILE;
  cfg.log_level = PASSIBLE_LOG_LEVEL_WARNING;
  cfg.log_file = strdup(path);
  CHECK_INT(EXIT_OK, logging_init(&cfg, path));

  logging_alert(PASSIBLE_LOG_LEVEL_INFO, "{\"lvl\":\"info\"}");
  logging_alert(PASSIBLE_LOG_LEVEL_WARNING, "{\"lvl\":\"warning\"}");
  logging_flush();

  char *content = tf_read_file(path);
  CHECK(content != NULL);
  if (content) {
    CHECK(strstr(content, "info") == NULL);
    CHECK_CONTAINS(content, "warning");
    free(content);
  }

  logging_shutdown();
  free(cfg.log_file);
  tf_remove_file(path);
}

/* Одиночные строки не должны получать пустые строки между записями. */
static void test_no_double_newline(void) {
  tf_begin(__func__);
  char path[] = "/tmp/passible_test_XXXXXX.log";
  tf_tmp_path(path, sizeof(path), ".log");

  passible_config cfg = {0};
  cfg.log_target = PASSIBLE_LOG_FILE;
  cfg.log_level = PASSIBLE_LOG_LEVEL_DEBUG;
  cfg.log_file = strdup(path);
  CHECK_INT(EXIT_OK, logging_init(&cfg, path));

  logging_alert(PASSIBLE_LOG_LEVEL_DEBUG, "{\"a\":1}");
  logging_flush();

  char *content = tf_read_file(path);
  CHECK_STR("{\"a\":1}\n", content);
  free(content);

  logging_shutdown();
  free(cfg.log_file);
  tf_remove_file(path);
}

static void test_alert_aggregation(void) {
  tf_begin(__func__);
  char path[] = "/tmp/passible_test_XXXXXX.log";
  tf_tmp_path(path, sizeof(path), ".log");

  passible_config cfg = {0};
  cfg.log_target = PASSIBLE_LOG_FILE;
  cfg.log_level = PASSIBLE_LOG_LEVEL_INFO;
  cfg.log_file = strdup(path);
  CHECK_INT(EXIT_OK, logging_init(&cfg, path));

  uint64_t key = logging_dedup_key("suspicious_ports", "curl", "203.0.113.7",
                                   4444);
  CHECK(key != 0);
  /* Ключ детерминирован. */
  CHECK_INT(key, logging_dedup_key("suspicious_ports", "curl", "203.0.113.7",
                                   4444));

  const char *alert = "{\"type\":\"suspicious_port\",\"comm\":\"curl\"}";
  logging_alert_agg(PASSIBLE_LOG_LEVEL_WARNING, key, alert);
  logging_alert_agg(PASSIBLE_LOG_LEVEL_WARNING, key, alert);
  logging_alert_agg(PASSIBLE_LOG_LEVEL_WARNING, key, alert);
  logging_flush();

  char *content = tf_read_file(path);
  CHECK(content != NULL);
  if (content) {
    /* Первый алерт пишется сразу, итог агрегации — при flush. */
    CHECK_CONTAINS(content, "\"repeat_count\":2");
    int occurrences = 0;
    for (const char *p = content;
         (p = strstr(p, "\"type\":\"suspicious_port\"")) != NULL; p++)
      occurrences++;
    CHECK(occurrences >= 1 && occurrences <= 2);
    free(content);
  }

  logging_shutdown();
  free(cfg.log_file);
  tf_remove_file(path);
}

static void test_null_target(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  cfg.log_target = PASSIBLE_LOG_NULL;
  cfg.log_level = PASSIBLE_LOG_LEVEL_DEBUG;
  CHECK_INT(EXIT_OK, logging_init(&cfg, NULL));
  /* Не должно падать и ничего не писать. */
  logging_alert(PASSIBLE_LOG_LEVEL_DEBUG, "{\"x\":1}");
  logging_flush();
  logging_shutdown();
  CHECK(1);
}

static void test_stderr_target(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  cfg.log_target = PASSIBLE_LOG_STDERR;
  cfg.log_level = PASSIBLE_LOG_LEVEL_DEBUG;
  CHECK_INT(EXIT_OK, logging_init(&cfg, NULL));
  logging_alert(PASSIBLE_LOG_LEVEL_ERROR, "{\"err\":1}");
  logging_shutdown();
  CHECK(1);
}

/* Ротация: при log_max_size_mb=1 файл не растёт бесконечно, архив .1 появляется. */
static void test_rotation_by_size(void) {
  tf_begin(__func__);
  char path[] = "/tmp/passible_test_XXXXXX.log";
  tf_tmp_path(path, sizeof(path), ".log");
  char archive[64];
  snprintf(archive, sizeof(archive), "%s.1", path);

  passible_config cfg = {0};
  cfg.log_target = PASSIBLE_LOG_FILE;
  cfg.log_level = PASSIBLE_LOG_LEVEL_INFO;
  cfg.log_file = strdup(path);
  cfg.log_max_size_mb = 1;
  cfg.log_max_files = 3;
  CHECK_INT(EXIT_OK, logging_init(&cfg, path));

  /* ~62 байта на строку → 25000 строк ≈ 1.5 МБ, лимит 1 МБ достигнут. */
  char line[160];
  for (int i = 0; i < 25000; i++)
    snprintf(line, sizeof(line),
             "{\"seq\":%d,\"pad\":\"000000000000000000000000000000000000\"}", i);
  for (int i = 0; i < 25000; i++)
    logging_alert(PASSIBLE_LOG_LEVEL_INFO, line);
  logging_flush();

  CHECK(file_size(archive) > 0);
  CHECK(file_size(path) >= 0);
  CHECK(file_size(path) < 2 * 1024 * 1024);

  logging_shutdown();
  free(cfg.log_file);
  tf_remove_file(path);
  tf_remove_file(archive);
  char arch2[64];
  snprintf(arch2, sizeof(arch2), "%s.2", path);
  tf_remove_file(arch2);
}

/* logging_reopen переоткрывает удалённый файл (сценарий logrotate). */
static void test_reopen_after_unlink(void) {
  tf_begin(__func__);
  char path[] = "/tmp/passible_test_XXXXXX.log";
  tf_tmp_path(path, sizeof(path), ".log");

  passible_config cfg = {0};
  cfg.log_target = PASSIBLE_LOG_FILE;
  cfg.log_level = PASSIBLE_LOG_LEVEL_INFO;
  cfg.log_file = strdup(path);
  CHECK_INT(EXIT_OK, logging_init(&cfg, path));

  logging_alert(PASSIBLE_LOG_LEVEL_INFO, "{\"before\":1}");
  logging_flush();
  CHECK(file_size(path) > 0);

  tf_remove_file(path);
  logging_reopen();
  logging_alert(PASSIBLE_LOG_LEVEL_INFO, "{\"after\":1}");
  logging_flush();

  CHECK(file_size(path) > 0);
  char *content = tf_read_file(path);
  CHECK(content != NULL);
  if (content) {
    CHECK(strstr(content, "before") == NULL);
    CHECK_CONTAINS(content, "after");
    free(content);
  }

  logging_shutdown();
  free(cfg.log_file);
  tf_remove_file(path);
}

int run_logging_tests(void) {
  int before = tf_failures;
  TF_SUITE(test_file_target_writes_lines);
  TF_SUITE(test_level_filtering);
  TF_SUITE(test_no_double_newline);
  TF_SUITE(test_alert_aggregation);
  TF_SUITE(test_null_target);
  TF_SUITE(test_stderr_target);
  TF_SUITE(test_rotation_by_size);
  TF_SUITE(test_reopen_after_unlink);
  return tf_failures - before;
}