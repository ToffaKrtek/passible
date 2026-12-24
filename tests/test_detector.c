#include "bpf/event.h"
#include "config.h"
#include "detector.h"
#include "test_framework.h"
#include "types.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

static int *dup_ports(const int *src, size_t count) {
  int *arr = calloc(count, sizeof(int));
  for (size_t i = 0; i < count; i++)
    arr[i] = src[i];
  return arr;
}

/* Базовое событие: IPv4-соединение к 203.0.113.7:port от процесса comm. */
static struct passible_event make_event(const char *comm, uint16_t port_be,
                                        uint64_t ts_ns, uint32_t pid) {
  struct passible_event e;
  memset(&e, 0, sizeof(e));
  e.schema_version = PASSIBLE_EVENT_SCHEMA_VERSION;
  e.family = AF_INET;
  e.proto = 6;
  e.pid = pid;
  e.uid = 1000;
  e.dst_ip4 = inet_addr("203.0.113.7");
  e.dst_port = port_be;
  e.timestamp_ns = ts_ns;
  snprintf(e.comm, sizeof(e.comm), "%s", comm);
  return e;
}

static void test_suspicious_port(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  const int ports[] = {4444, 5555};
  cfg.detection.suspicious_ports = dup_ports(ports, 2);
  cfg.detection.suspicious_ports_len = 2;
  cfg.detection.enable_mining_pool_check = 0;
  CHECK_INT(EXIT_OK, detector_init(&cfg));

  struct passible_event e = make_event("curl", htons(4444), 1000000000ULL, 100);
  detect_result_t res;
  CHECK_INT(1, detector_scan(&e, &res));
  CHECK_INT(PASSIBLE_DETECT_SUSPICIOUS_PORT, (int)res.kind);

  struct passible_event ok =
      make_event("curl", htons(8443), 2000000000ULL, 100);
  CHECK_INT(0, detector_scan(&ok, &res));
  CHECK_INT(PASSIBLE_DETECT_NONE, (int)res.kind);

  detector_shutdown();
  config_free(&cfg);
}

static void test_mining_pool_port(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  cfg.detection.enable_mining_pool_check = 1;
  const int ports[] = {3333};
  cfg.detection.mining_pool_ports = dup_ports(ports, 1);
  cfg.detection.mining_pool_ports_len = 1;
  CHECK_INT(EXIT_OK, detector_init(&cfg));

  struct passible_event e =
      make_event("xmrig", htons(3333), 1000000000ULL, 200);
  detect_result_t res;
  CHECK_INT(1, detector_scan(&e, &res));
  CHECK_INT(PASSIBLE_DETECT_MINING_POOL_PORT, (int)res.kind);

  detector_shutdown();
  config_free(&cfg);
}

static void test_mining_check_disabled(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  cfg.detection.enable_mining_pool_check = 0;
  CHECK_INT(EXIT_OK, detector_init(&cfg));

  struct passible_event e =
      make_event("xmrig", htons(3333), 1000000000ULL, 200);
  detect_result_t res;
  CHECK_INT(0, detector_scan(&e, &res));

  detector_shutdown();
  config_free(&cfg);
}

/* Heartbeat: 5 подключений с интервалом 20 с при min_repeats=3. */
static void test_heartbeat_detects_regular_interval(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  cfg.detection.enable_mining_pool_check = 0;
  cfg.detection.min_heartbeat_interval_sec = 20;
  cfg.detection.heartbeat_jitter_pct = 20;
  cfg.detection.heartbeat_min_repeats = 3;
  CHECK_INT(EXIT_OK, detector_init(&cfg));

  detect_result_t res;
  uint64_t ts = 10000000000ULL;
  int hit = 0;
  for (int i = 0; i < 5 && !hit; i++) {
    struct passible_event e = make_event("beacon", htons(8443), ts, 300);
    hit = detector_scan(&e, &res);
    ts += 20000000000ULL; /* +20 с */
  }
  CHECK_INT(1, hit);
  CHECK_INT(PASSIBLE_DETECT_HEARTBEAT, (int)res.kind);
  CHECK_INT(20, (int)res.observed_interval_sec);
  CHECK(res.count >= 3);

  detector_shutdown();
  config_free(&cfg);
}

/* После срабатывания heartbeat не повторяется для того же соединения. */
static void test_heartbeat_alerts_once(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  cfg.detection.enable_mining_pool_check = 0;
  cfg.detection.min_heartbeat_interval_sec = 20;
  cfg.detection.heartbeat_jitter_pct = 20;
  cfg.detection.heartbeat_min_repeats = 3;
  CHECK_INT(EXIT_OK, detector_init(&cfg));

  detect_result_t res;
  uint64_t ts = 10000000000ULL;
  int hits = 0;
  for (int i = 0; i < 10; i++) {
    struct passible_event e = make_event("beacon", htons(8443), ts, 301);
    if (detector_scan(&e, &res) > 0)
      hits++;
    ts += 20000000000ULL;
  }
  CHECK_INT(1, hits);

  detector_shutdown();
  config_free(&cfg);
}

/* Нерегулярные интервалы heartbeat не дают. */
static void test_heartbeat_needs_regular_interval(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  cfg.detection.enable_mining_pool_check = 0;
  cfg.detection.min_heartbeat_interval_sec = 20;
  cfg.detection.heartbeat_jitter_pct = 10;
  cfg.detection.heartbeat_min_repeats = 3;
  CHECK_INT(EXIT_OK, detector_init(&cfg));

  detect_result_t res;
  uint64_t deltas[] = {1000000000ULL, 45000000000ULL, 2000000000ULL,
                       33000000000ULL, 70000000000ULL};
  uint64_t ts = 10000000000ULL;
  for (size_t i = 0; i < sizeof(deltas) / sizeof(deltas[0]); i++) {
    struct passible_event e = make_event("browser", htons(8443), ts, 302);
    CHECK_INT(0, detector_scan(&e, &res));
    ts += deltas[i];
  }

  detector_shutdown();
  config_free(&cfg);
}

static void test_long_lived(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  cfg.detection.enable_mining_pool_check = 0;
  cfg.detection.enable_long_lived_check = 1;
  cfg.detection.long_lived_min_duration_sec = 10;
  cfg.detection.long_lived_min_events = 3;
  CHECK_INT(EXIT_OK, detector_init(&cfg));

  detect_result_t res;
  int hit = 0;
  for (int i = 0; i < 5 && !hit; i++) {
    struct passible_event e = make_event(
        "tunnel", htons(8443), (uint64_t)(i + 1) * 5000000000ULL, 400);
    hit = detector_scan(&e, &res);
  }
  CHECK_INT(1, hit);
  CHECK_INT(PASSIBLE_DETECT_LONG_LIVED, (int)res.kind);

  detector_shutdown();
  config_free(&cfg);
}

static void test_dns_tunneling(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  cfg.detection.enable_mining_pool_check = 0;
  cfg.detection.enable_dns_tunneling_check = 1;
  cfg.detection.dns_tunnel_min_queries = 5;
  cfg.detection.dns_tunnel_window_sec = 60;
  CHECK_INT(EXIT_OK, detector_init(&cfg));

  detect_result_t res;
  int hit = 0;
  for (int i = 0; i < 8 && !hit; i++) {
    struct passible_event e =
        make_event("dig", htons(53), (uint64_t)(i + 1) * 1000000000ULL, 500);
    hit = detector_scan(&e, &res);
  }
  CHECK_INT(1, hit);
  CHECK_INT(PASSIBLE_DETECT_DNS_TUNNELING, (int)res.kind);

  detector_shutdown();
  config_free(&cfg);
}

static void test_entropy_check(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  cfg.detection.enable_mining_pool_check = 0;
  cfg.detection.enable_entropy_check = 1;
  cfg.detection.max_entropy = 4;
  cfg.detection.capture_payload = 1;
  CHECK_INT(EXIT_OK, detector_init(&cfg));

  /* Псевдослучайные байты → энтропия близка к 8 бит. */
  struct passible_event e =
      make_event("dropper", htons(8443), 1000000000ULL, 600);
  unsigned seed = 12345u;
  for (int i = 0; i < MAX_PAYLOAD; i++) {
    seed = seed * 1103515245u + 12345u;
    e.payload[i] = (unsigned char)((seed >> 16) & 0xFF);
  }
  e.payload_len = MAX_PAYLOAD;

  detect_result_t res;
  CHECK_INT(1, detector_scan(&e, &res));
  CHECK_INT(PASSIBLE_DETECT_ENTROPY, (int)res.kind);

  /* Однородный payload энтропию не даёт. */
  struct passible_event flat =
      make_event("dropper", htons(8444), 2000000000ULL, 600);
  memset(flat.payload, 'A', MAX_PAYLOAD);
  flat.payload_len = MAX_PAYLOAD;
  CHECK_INT(0, detector_scan(&flat, &res));

  detector_shutdown();
  config_free(&cfg);
}

static void test_active_count_and_shutdown(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  cfg.detection.enable_mining_pool_check = 0;
  CHECK_INT(EXIT_OK, detector_init(&cfg));

  struct passible_event a = make_event("p1", htons(80), 1000000000ULL, 700);
  struct passible_event b = make_event("p2", htons(81), 1000000000ULL, 701);
  detect_result_t res;
  detector_scan(&a, &res);
  detector_scan(&b, &res);
  CHECK(detector_active_count() >= 2);

  detector_shutdown();
  CHECK_INT(0, (int)detector_active_count());
  config_free(&cfg);
}

int run_detector_tests(void) {
  int before = tf_failures;
  TF_SUITE(test_suspicious_port);
  TF_SUITE(test_mining_pool_port);
  TF_SUITE(test_mining_check_disabled);
  TF_SUITE(test_heartbeat_detects_regular_interval);
  TF_SUITE(test_heartbeat_alerts_once);
  TF_SUITE(test_heartbeat_needs_regular_interval);
  TF_SUITE(test_long_lived);
  TF_SUITE(test_dns_tunneling);
  TF_SUITE(test_entropy_check);
  TF_SUITE(test_active_count_and_shutdown);
  return tf_failures - before;
}