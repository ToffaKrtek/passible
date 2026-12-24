#include "bpf/event.h"
#include "config.h"
#include "netfilter.h"
#include "test_framework.h"
#include "types.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

/* Собирает IPv4-событие с указанным адресом назначения. */
static struct passible_event ipv4_event(const char *ip) {
  struct passible_event e;
  memset(&e, 0, sizeof(e));
  e.schema_version = PASSIBLE_EVENT_SCHEMA_VERSION;
  e.family = AF_INET;
  e.proto = 6;
  e.pid = 4242;
  e.dst_ip4 = inet_addr(ip);
  e.dst_port = htons(80);
  snprintf(e.comm, sizeof(e.comm), "curl");
  return e;
}

static struct passible_event ipv6_event(const char *ip) {
  struct passible_event e;
  memset(&e, 0, sizeof(e));
  e.schema_version = PASSIBLE_EVENT_SCHEMA_VERSION;
  e.family = AF_INET6;
  e.proto = 6;
  e.pid = 4242;
  inet_pton(AF_INET6, ip, e.dst_ip6);
  e.dst_port = htons(80);
  snprintf(e.comm, sizeof(e.comm), "curl");
  return e;
}

static void test_localhost_filtered(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  cfg.network.ignore_localhost = 1;
  CHECK_INT(EXIT_OK, netfilter_init(&cfg));

  struct passible_event v4 = ipv4_event("127.0.0.1");
  CHECK_INT(0, netfilter_filter(&v4));
  struct passible_event v6 = ipv6_event("::1");
  CHECK_INT(0, netfilter_filter(&v6));

  struct passible_event pub = ipv4_event("93.184.216.34");
  CHECK_INT(1, netfilter_filter(&pub));

  netfilter_shutdown();
}

static void test_private_networks_filtered(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  cfg.network.ignore_private_networks = 1;
  CHECK_INT(EXIT_OK, netfilter_init(&cfg));

  const char *privates[] = {"10.1.2.3", "172.16.5.5", "192.168.1.1",
                            "169.254.1.1"};
  for (size_t i = 0; i < sizeof(privates) / sizeof(privates[0]); i++) {
    struct passible_event e = ipv4_event(privates[i]);
    CHECK_INT(0, netfilter_filter(&e));
  }
  struct passible_event v6 = ipv6_event("fc00::1");
  CHECK_INT(0, netfilter_filter(&v6));
  struct passible_event v6ll = ipv6_event("fe80::1");
  CHECK_INT(0, netfilter_filter(&v6ll));

  struct passible_event pub = ipv4_event("8.8.8.8");
  CHECK_INT(1, netfilter_filter(&pub));

  netfilter_shutdown();
}

static void test_public_dns_filtered(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  cfg.network.ignore_public_dns = 1;
  CHECK_INT(EXIT_OK, netfilter_init(&cfg));

  const char *dns[] = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"};
  for (size_t i = 0; i < sizeof(dns) / sizeof(dns[0]); i++) {
    struct passible_event e = ipv4_event(dns[i]);
    CHECK_INT(0, netfilter_filter(&e));
  }
  struct passible_event v6 = ipv6_event("2001:4860:4860::8888");
  CHECK_INT(0, netfilter_filter(&v6));

  netfilter_shutdown();
}

/* Копирует список строк в формат конфига (NULL-terminated массив char*). */
static char **dup_list(const char **src, size_t count) {
  char **arr = calloc(count, sizeof(char *));
  for (size_t i = 0; i < count; i++)
    arr[i] = strdup(src[i]);
  return arr;
}

static void test_ignore_destinations_cidr(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  const char *dests[] = {"203.0.113.0/24", "198.51.100.7"};
  cfg.network.ignore_destinations = dup_list(dests, 2);
  cfg.network.ignore_destinations_len = 2;
  CHECK_INT(EXIT_OK, netfilter_init(&cfg));

  struct passible_event in_net = ipv4_event("203.0.113.55");
  CHECK_INT(0, netfilter_filter(&in_net));
  struct passible_event out_net = ipv4_event("203.0.114.55");
  CHECK_INT(1, netfilter_filter(&out_net));
  struct passible_event single = ipv4_event("198.51.100.7");
  CHECK_INT(0, netfilter_filter(&single));

  netfilter_shutdown();
  config_free(&cfg);
}

static void test_invalid_cidr_is_skipped(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  const char *dests[] = {"not-a-cidr", "203.0.113.0/33", "203.0.113.0/24"};
  cfg.network.ignore_destinations = dup_list(dests, 3);
  cfg.network.ignore_destinations_len = 3;
  /* Невалидные CIDR пропускаются, запуск не падает. */
  CHECK_INT(EXIT_OK, netfilter_init(&cfg));

  struct passible_event good = ipv4_event("203.0.113.9");
  CHECK_INT(0, netfilter_filter(&good));
  struct passible_event other = ipv4_event("192.0.2.9");
  CHECK_INT(1, netfilter_filter(&other));

  netfilter_shutdown();
  config_free(&cfg);
}

static void test_no_rules_passes_everything(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  CHECK_INT(EXIT_OK, netfilter_init(&cfg));
  struct passible_event e = ipv4_event("8.8.8.8");
  CHECK_INT(1, netfilter_filter(&e));
  netfilter_shutdown();
}

int run_netfilter_tests(void) {
  int before = tf_failures;
  TF_SUITE(test_localhost_filtered);
  TF_SUITE(test_private_networks_filtered);
  TF_SUITE(test_public_dns_filtered);
  TF_SUITE(test_ignore_destinations_cidr);
  TF_SUITE(test_invalid_cidr_is_skipped);
  TF_SUITE(test_no_rules_passes_everything);
  return tf_failures - before;
}