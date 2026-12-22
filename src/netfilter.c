#include "bpf/event.h"
#include "types.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

typedef struct {
  uint8_t family;
  uint8_t prefix;
  union {
    struct in_addr v4;
    struct in6_addr v6;
  } net;
} cidr_t;

static cidr_t *rules;
static size_t rules_len;

static int parse_cidr(const char *s, cidr_t *out) {
  if (!s || !out)
    return EXIT_WITH_ERROR;
  const char *slash = strchr(s, '/');
  if (!slash || slash == s || slash[1] == '\0')
    return EXIT_WITH_ERROR;
  char addr[INET6_ADDRSTRLEN];
  size_t alen = (size_t)(slash - s);
  if (alen >= sizeof(addr))
    return EXIT_WITH_ERROR;
  memcpy(addr, s, alen);
  addr[alen] = '\0';
  char *end = NULL;
  errno = 0;
  long prefix = strtol(slash + 1, &end, 10);
  if (errno || !end || *end != '\0' || end == slash + 1 || prefix < 0)
    return EXIT_WITH_ERROR;
  if (inet_pton(AF_INET, addr, &out->net.v4) == 1) {
    if (prefix > 32) return EXIT_WITH_ERROR;
    out->family = AF_INET;
    out->prefix = (uint8_t)prefix;
    return EXIT_OK;
  }
  if (inet_pton(AF_INET6, addr, &out->net.v6) == 1) {
    if (prefix > 128) return EXIT_WITH_ERROR;
    out->family = AF_INET6;
    out->prefix = (uint8_t)prefix;
    return EXIT_OK;
  }
  return EXIT_WITH_ERROR;
}

static inline int match_v4(uint32_t ip_be, const cidr_t *r) {
  uint32_t ip = ntohl(ip_be);
  uint32_t net = ntohl(r->net.v4.s_addr);
  uint32_t mask = (r->prefix == 0) ? 0u : (~0u << (32 - r->prefix));
  return (ip & mask) == (net & mask);
}

static inline int match_v6(const unsigned char ip[16], const cidr_t *r) {
  size_t full = r->prefix / 8;
  size_t rem = r->prefix % 8;
  if (full && memcmp(ip, r->net.v6.s6_addr, full) != 0) return 0;
  if (rem) {
    uint8_t mask = (uint8_t)(0xFFu << (8 - rem));
    if ((ip[full] & mask) != (r->net.v6.s6_addr[full] & mask))
      return 0;
  }
  return 1;
}

int netfilter_init(passible_config *conf) {
  if (!conf) return EXIT_WITH_ERROR;;
  if (rules) return EXIT_WITH_ERROR;


  size_t n = conf->network.ignore_destinations_len;
  size_t localhost_n = conf->network.ignore_localhost ? 2 : 0;
  size_t private_netw_n = conf->network.ignore_private_networks ? 6 : 0;
  size_t pub_dns_n = conf->network.ignore_public_dns ? 3 : 0;

  size_t capacity = n + localhost_n + private_netw_n + pub_dns_n;
  if (capacity == 0) return EXIT_OK;
  rules = calloc(capacity, sizeof(*rules));
  if (!rules) return EXIT_WITH_ERROR;
  rules_len = 0;
  for (size_t i = 0; i < n; i++) {
    const char *s = conf->network.ignore_destinations[i];
    if (!s || !s[0]) continue;
    if (parse_cidr(s, &rules[rules_len]) != 0) {
      free(rules);
      rules = NULL;
      rules_len = 0;
      return EXIT_WITH_ERROR;
    }
    rules_len++;
  }
  int err = 0;
  if (conf->network.ignore_localhost) {
    err += parse_cidr("127.0.0.0/8", &rules[rules_len++]);
    err += parse_cidr("::1", &rules[rules_len++]);
  }
  if (conf->network.ignore_private_networks) {
    err += parse_cidr("10.0.0.0/8", &rules[rules_len++]);
    err += parse_cidr("172.16.0.0/12", &rules[rules_len++]);
    err += parse_cidr("192.168.0.0/16", &rules[rules_len++]);
    err += parse_cidr("169.254.0.0/16", &rules[rules_len++]);
    err += parse_cidr("fe80::/10", &rules[rules_len++]);
    err += parse_cidr(" fc00::/7", &rules[rules_len++]);
  }
  if (conf->network.ignore_public_dns) {
    err += parse_cidr("8.8.8.8/32", &rules[rules_len++]);
    err += parse_cidr("1.1.1.1/32", &rules[rules_len++]);
    err += parse_cidr("9.9.9.9/32", &rules[rules_len++]);
  }
  if (err != 0) {
    free(rules);
    rules = NULL;
    rules_len = 0;
    return EXIT_WITH_ERROR;
  }
  return EXIT_OK;
}

int netfilter_filter(const struct passible_event *e) {
  if (!e || !rules)
    return 1;
  for (size_t i = 0; i < rules_len; i++) {
    if (rules[i].family == AF_INET && e->family == AF_INET && match_v4(e->dst_ip4, &rules[i]))
      return 0;
    if (rules[i].family == AF_INET6 && e->family == AF_INET6 && match_v6(e->dst_ip6, &rules[i]))
      return 0;
  }
  return 1;
}

void netfilter_shutdown(void) {
  free(rules);
  rules = NULL;
  rules_len = 0;
}
