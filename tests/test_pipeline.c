#include "bpf/event.h"
#include "config.h"
#include "detector.h"
#include "event_handler.h"
#include "logging.h"
#include "metrics.h"
#include "netfilter.h"
#include "procfilter.h"
#include "test_framework.h"
#include "types.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Интеграционный конвейер: событие → handle_event → фильтры → детектор →
 * JSONL-лог. Проверяет формат алертов из CONTEXT.md (USC-1..USC-3). */

static char log_path[64];

static char **dup_list(const char **src, size_t count) {
  char **arr = calloc(count, sizeof(char *));
  for (size_t i = 0; i < count; i++)
    arr[i] = strdup(src[i]);
  return arr;
}

static int *dup_ports(const int *src, size_t count) {
  int *arr = calloc(count, sizeof(int));
  for (size_t i = 0; i < count; i++)
    arr[i] = src[i];
  return arr;
}

/* Поднимает конвейер с конфигом по умолчанию; возвращает 0 при успехе. */
static int pipeline_up(const char **trusted, const int *ports) {
  passible_config cfg = {0};
  cfg.log_target = PASSIBLE_LOG_FILE;
  cfg.log_level = PASSIBLE_LOG_LEVEL_INFO;
  cfg.log_file = strdup(log_path);
  cfg.network.ignore_localhost = 1;
  cfg.network.ignore_private_networks = 1;
  cfg.detection.enable_mining_pool_check = 0;
  cfg.detection.min_heartbeat_interval_sec = 20;
  cfg.detection.heartbeat_jitter_pct = 20;
  cfg.detection.heartbeat_min_repeats = 3;

  if (trusted) {
    cfg.detection.trusted_processes = dup_list(trusted, 1);
    cfg.detection.trusted_processes_len = 1;
  }
  if (ports) {
    cfg.detection.suspicious_ports = dup_ports(ports, 1);
    cfg.detection.suspicious_ports_len = 1;
  }

  if (logging_init(&cfg, log_path) != EXIT_OK)
    return -1;
  if (netfilter_init(&cfg) != EXIT_OK)
    return -1;
  if (procfilter_init(&cfg) != EXIT_OK)
    return -1;
  if (detector_init(&cfg) != EXIT_OK)
    return -1;
  metrics_init();
  /* Модули скопировали нужные данные — конфиг больше не нужен. */
  config_free(&cfg);
  return 0;
}

static void pipeline_down(void) {
  logging_flush();
  logging_shutdown();
  detector_shutdown();
  procfilter_shutdown();
  netfilter_shutdown();
  unlink(log_path);
}

static struct passible_event base_event(const char *comm, const char *ip,
                                        uint16_t port) {
  struct passible_event e;
  memset(&e, 0, sizeof(e));
  e.schema_version = PASSIBLE_EVENT_SCHEMA_VERSION;
  e.family = AF_INET;
  e.proto = 6;
  e.pid = 4212;
  e.uid = 1000;
  e.dst_ip4 = inet_addr(ip);
  e.dst_port = htons(port);
  e.timestamp_ns = 1733644800123000000ULL;
  e.bytes = 4096;
  snprintf(e.comm, sizeof(e.comm), "%s", comm);
  return e;
}

/* USC-1: подключение к подозрительному порту → алерт suspicious_port. */
static void test_suspicious_port_alert_format(void) {
  tf_begin(__func__);
  tf_tmp_path(log_path, sizeof(log_path), ".log");
  const int ports[] = {4444};
  CHECK_INT(0, pipeline_up(NULL, ports));

  struct passible_event e = base_event("curl", "203.0.113.7", 4444);
  CHECK_INT(EXIT_OK, handle_event(NULL, &e, sizeof(e)));
  logging_flush();

  char *content = tf_read_file(log_path);
  CHECK(content != NULL);
  if (content) {
    CHECK_CONTAINS(content, "\"type\":\"suspicious_port\"");
    CHECK_CONTAINS(content, "\"comm\":\"curl\"");
    CHECK_CONTAINS(content, "\"dst_ip\":\"203.0.113.7\"");
    CHECK_CONTAINS(content, "\"dst_port\":4444");
    CHECK_CONTAINS(content, "\"severity\":\"warning\"");
    CHECK_CONTAINS(content, "\"rule\":\"suspicious_ports\"");
    /* ts — Unix-время в секундах с миллисекундами. */
    CHECK_CONTAINS(content, "\"ts\":");
    const char *ts = strstr(content, "\"ts\":");
    if (ts) {
      const char *p = ts + 5;
      int digits = 0;
      while (*p >= '0' && *p <= '9') {
        p++;
        digits++;
      }
      CHECK(digits >= 10);
      CHECK(*p == '.');
      p++;
      digits = 0;
      while (*p >= '0' && *p <= '9') {
        p++;
        digits++;
      }
      CHECK_INT(3, digits);
    }
    free(content);
  }
  pipeline_down();
}

/* Обычное соединение пишется как INFO-событие без алерта. */
static void test_plain_connection_is_info_event(void) {
  tf_begin(__func__);
  tf_tmp_path(log_path, sizeof(log_path), ".log");
  const int ports[] = {4444};
  CHECK_INT(0, pipeline_up(NULL, ports));

  struct passible_event e = base_event("curl", "93.184.216.34", 80);
  CHECK_INT(EXIT_OK, handle_event(NULL, &e, sizeof(e)));
  logging_flush();

  char *content = tf_read_file(log_path);
  CHECK(content != NULL);
  if (content) {
    CHECK_CONTAINS(content, "\"proto\":\"tcp\"");
    CHECK_CONTAINS(content, "\"family\":\"ipv4\"");
    CHECK_CONTAINS(content, "\"bytes\":4096");
    CHECK(strstr(content, "\"type\"") == NULL);
    free(content);
  }
  pipeline_down();
}

/* USC-3: приватная сеть и доверенный процесс подавляют событие. */
static void test_whitelist_suppresses_noise(void) {
  tf_begin(__func__);
  tf_tmp_path(log_path, sizeof(log_path), ".log");
  const char *trusted[] = {"nginx"};
  const int ports[] = {8080};
  CHECK_INT(0, pipeline_up(trusted, ports));

  /* Приватная сеть — отсеивает net_filter. */
  struct passible_event priv = base_event("nginx", "10.0.5.9", 8080);
  CHECK_INT(EXIT_OK, handle_event(NULL, &priv, sizeof(priv)));
  /* Loopback — тоже net_filter. */
  struct passible_event local = base_event("nginx", "127.0.0.1", 8080);
  CHECK_INT(EXIT_OK, handle_event(NULL, &local, sizeof(local)));
  /* Внешний адрес, но доверенный процесс — proc_filter. */
  struct passible_event trusted_ext =
      base_event("nginx", "93.184.216.34", 8080);
  CHECK_INT(EXIT_OK, handle_event(NULL, &trusted_ext, sizeof(trusted_ext)));

  logging_flush();
  char *content = tf_read_file(log_path);
  CHECK(content == NULL || *content == '\0');
  free(content);

  CHECK(metrics_get_filtered_by_index(FILTER_REASON_NET) >= 2);
  CHECK(metrics_get_filtered_by_index(FILTER_REASON_PROC) >= 1);
  pipeline_down();
}

/* Доверенный процесс (trusted_processes) подавляется всегда, даже во
 * внешнюю сеть: whitelist — это proc_filter, а не сетевое правило. */
static void test_trusted_process_filtered_outside(void) {
  tf_begin(__func__);
  tf_tmp_path(log_path, sizeof(log_path), ".log");
  const char *trusted[] = {"nginx"};
  CHECK_INT(0, pipeline_up(trusted, NULL));

  struct passible_event e = base_event("nginx", "93.184.216.34", 443);
  CHECK_INT(EXIT_OK, handle_event(NULL, &e, sizeof(e)));
  logging_flush();

  char *content = tf_read_file(log_path);
  CHECK(content != NULL);
  if (content) {
    CHECK_STR("", content);
    free(content);
  }
  CHECK(metrics_get_filtered_by_index(FILTER_REASON_PROC) >= 1);
  pipeline_down();
}

/* Битая схема события не роняет конвейер. */
static void test_malformed_event_is_skipped(void) {
  tf_begin(__func__);
  tf_tmp_path(log_path, sizeof(log_path), ".log");
  CHECK_INT(0, pipeline_up(NULL, NULL));

  struct passible_event e = base_event("curl", "93.184.216.34", 80);
  e.schema_version = 99;
  CHECK_INT(EXIT_OK, handle_event(NULL, &e, sizeof(e)));

  char small[4];
  CHECK_INT(EXIT_OK, handle_event(NULL, small, sizeof(small)));

  logging_flush();
  char *content = tf_read_file(log_path);
  CHECK(content != NULL);
  if (content) {
    CHECK_CONTAINS(content, "unsupported event schema");
    CHECK_CONTAINS(content, "invalid data_sz");
    free(content);
  }
  pipeline_down();
}

/* Экранирование comm с управляющими символами (регрессия json_escape). */
static void test_comm_is_escaped(void) {
  tf_begin(__func__);
  tf_tmp_path(log_path, sizeof(log_path), ".log");
  CHECK_INT(0, pipeline_up(NULL, NULL));

  struct passible_event e = base_event("cu\"rl", "93.184.216.34", 80);
  e.comm[4] = '\t';
  e.comm[5] = '\0';
  CHECK_INT(EXIT_OK, handle_event(NULL, &e, sizeof(e)));
  logging_flush();

  char *content = tf_read_file(log_path);
  CHECK(content != NULL);
  if (content) {
    CHECK_CONTAINS(content, "\\\"");
    CHECK_CONTAINS(content, "\\t");
    free(content);
  }
  pipeline_down();
}

int run_pipeline_tests(void) {
  int before = tf_failures;
  TF_SUITE(test_suspicious_port_alert_format);
  TF_SUITE(test_plain_connection_is_info_event);
  TF_SUITE(test_whitelist_suppresses_noise);
  TF_SUITE(test_trusted_process_filtered_outside);
  TF_SUITE(test_malformed_event_is_skipped);
  TF_SUITE(test_comm_is_escaped);
  return tf_failures - before;
}