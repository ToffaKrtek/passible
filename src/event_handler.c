#include "bpf/event.h"
#include "comm.h"
#include "detector.h"
#include "logging.h"
#include "netfilter.h"
#include "procfilter.h"
#include "types.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static int net_filter(const struct passible_event *e) {
  return netfilter_filter(e);
}
static int proc_filter(const struct passible_event *e) {
  return procfilter_filter(e);
}
static int detector(const struct passible_event *e, detect_result_t *out) {
  return detector_scan(e, out);
}

static void json_escape(char *dst, size_t dst_sz, const char *src,
                        size_t src_len) {
  size_t o = 0;
  for (size_t i = 0; i < src_len && src[i] && o + 1 < dst_sz; i++) {
    unsigned char c = (unsigned char)src[i];
    switch (c) {
    case '"':
      if (o + 2 < dst_sz) {
        dst[o++] = '\\';
        dst[o++] = '"';
      }
      break;
    case '\\':
      if (o + 2 < dst_sz) {
        dst[o++] = '\\';
        dst[o++] = '\\';
      }
      break;
    case '\n':
      if (o + 2 < dst_sz) {
        dst[o++] = '\\';
        dst[o++] = 'n';
      }
      break;
    case '\r':
      if (o + 2 < dst_sz) {
        dst[o++] = '\\';
        dst[o++] = 'r';
      }
      break;
    case '\t':
      if (o + 2 < dst_sz) {
        dst[o++] = '\\';
        dst[o++] = 't';
      }
      break;
    default:
      if (c < 0x20) {
        if (o + 5 < dst_sz)
          o += snprintf(dst + 0, dst_sz - o, "\\u%04x", c);
      } else {
        dst[o++] = (char)c;
      }
    }
  }
  if (o < dst_sz)
    dst[o] = '\0';
}

static const char *proto_name(unsigned short p) {
  switch (p) {
  case 6:
    return "tcp";
  case 17:
    return "udp";
    ;
  case 1:
    return "icmp";
  default:
    return "other";
  }
}

int handle_event(void *ctx, void *data, size_t data_sz) {
  if (!data || data_sz < sizeof(struct passible_event)) {
    logging_alert(PASSIBLE_LOG_LEVEL_ERROR, "{\"error\":\"invalid data_sz\"}");
    return EXIT_WITH_ERROR;
  }
  const struct passible_event *e = (const struct passible_event *)data;
  if (e->payload_len > MAX_PAYLOAD) {
    logging_alert(PASSIBLE_LOG_LEVEL_ERROR,
                  "{\"error\":\"invalid payload_len\"}");
    return EXIT_WITH_ERROR;
  }
  (void)ctx;
  /** сборка JSONL **/
  if (e->schema_version != PASSIBLE_EVENT_SCHEMA_VERSION) {
    logging_alert(PASSIBLE_LOG_LEVEL_ERROR,
                  "{\"error\":\"unsupported event schema\"}");
    return EXIT_WITH_ERROR;
  }
  char ip[INET6_ADDRSTRLEN] = "unknown";
  const char *family_str = "unknown";

  if (e->family == AF_INET) {
    struct in_addr in = {.s_addr = e->dst_ip4};
    if (inet_ntop(AF_INET, &in, ip, sizeof(ip)))
      family_str = "ipv4";
    else
      snprintf(ip, sizeof(ip), "0.0.0.0");
  } else if (e->family == AF_INET6) {
    if (inet_ntop(AF_INET6, e->dst_ip6, ip, sizeof(ip)))
      family_str = "ipv6";
    else
      snprintf(ip, sizeof(ip), "::");
  }

  char raw_comm[TASK_COMM_LEN];
  char comm[64];
  if (resolve_proc_name(e->pid, raw_comm, sizeof(raw_comm)) == 0) {
    size_t comm_len = strnlen(raw_comm, TASK_COMM_LEN);
    json_escape(comm, sizeof(comm), raw_comm, comm_len);
  } else {
    size_t comm_len = strnlen(e->comm, TASK_COMM_LEN);
    json_escape(comm, sizeof(comm), e->comm, comm_len);
  }

  char jsonl[512];
  int n = snprintf(jsonl, sizeof(jsonl),
                   "{\"ts\":%llu,\"pid\":%u,\"comm\":\"%s\",\"uid\":%u, "
                   "\"proto\":%u,\"proto_name\":\"%s\",\"family\":\"%s\",\"dst_"
                   "ip\":\"%s\",\"dst_"
                   "port\":%u,\"bytes\":%u}\n",
                   (unsigned long long)e->timestamp_ns, e->pid, comm, e->uid,
                   (unsigned)e->proto, proto_name(e->proto), family_str, ip,
                   (unsigned)ntohs(e->dst_port), e->bytes);
  if (n < 0 || (size_t)n >= sizeof(jsonl)) {
    logging_alert(PASSIBLE_LOG_LEVEL_ERROR,
                  "{\"error\":\"json buffer overflow\"}");
    return EXIT_WITH_ERROR;
  }
  /** сборка JSONL **/
  if (!net_filter(e)) {
    logging_alert(PASSIBLE_LOG_LEVEL_DEBUG,
                  "{\"msg\":\"event ignore by net_filter\"}");
    return EXIT_OK;
  }
  if (!proc_filter(e)) {
    logging_alert(PASSIBLE_LOG_LEVEL_DEBUG,
                  "{\"msg\":\"event ignore by proc_filter\"}");
    return EXIT_OK;
  }

  detect_result_t det;
  int hit = detector(e, &det);
  if (hit < 0) {
    logging_alert(PASSIBLE_LOG_LEVEL_ERROR,
                  "{\"error\":\"detector scan failed\"}");
  } else if (hit > 0) {
    uint64_t key = 0;
    char rule[32] = "";

    char aler_jsonl[512];
    int an = 0;
    if (det.kind == DETECT_HEARTBEAT) {
      snprintf(rule, sizeof(rule), "heartbeat");
      an = snprintf(
          aler_jsonl, sizeof(aler_jsonl),
          "{\"type\":\"heartbeat\",\"rule\":\"heartbeat\","
          "\"severity\":\"critical\",\"dst_ip\":\"%s\",\"dst_port\":%u,"
          "\"comm\":\"%s\",\"pid\":%u,"
          "\"observed_interval_sec\":%ld,\"count\":%d}\n",
          ip, (unsigned)ntohs(e->dst_port), comm, e->pid,
          det.observed_interval_sec, det.count);
    } else if (det.kind == DETECT_SUSPICIOUS_PORT) {
      snprintf(rule, sizeof(rule), "suspicious_port");
      an =
          snprintf(aler_jsonl, sizeof(aler_jsonl),
                   "{\"type\":\"suspicious_port\",\"rule\":\"suspicious_port\","
                   "\"severity\":\"high\",\"dst_ip\":\"%s\",\"dst_port\":%u,"
                   "\"comm\":\"%s\",\"pid\":%u}\n",
                   ip, (unsigned)ntohs(e->dst_port), comm, e->pid);
    } else if (det.kind == DETECT_ENTROPY) {
      snprintf(rule, sizeof(rule), "entropy");
      an = snprintf(aler_jsonl, sizeof(aler_jsonl),
                    "{\"type\":\"entropy\",\"rule\":\"high_entropy\","
                    "\"severity\":\"high\",\"dst_ip\":\"%s\",\"dst_port\":%u,"
                    "\"comm\":\"%s\",\"pid\":%u,\"payload_len\":%u}\n",
                    ip, (unsigned)ntohs(e->dst_port), comm, e->pid,
                    e->payload_len);
    } else if (det.kind == DETECT_MINING_POOL_PORT) {
      snprintf(rule, sizeof(rule), "MINING_POOL_PORT");
      an = snprintf(
          aler_jsonl, sizeof(aler_jsonl),
          "{\"type\":\"mining_pool_port\",\"rule\":\"mining_pool_port\","
          "\"severity\":\"critical\",\"dst_ip\":\"%s\",\"dst_port\":%u,"
          "\"comm\":\"%s\",\"pid\":%u}\n",
          ip, (unsigned)ntohs(e->dst_port), comm, e->pid);
    } else if (det.kind == DETECT_LONG_LIVED) {
      snprintf(rule, sizeof(rule), "long_lived");
      an = snprintf(aler_jsonl, sizeof(aler_jsonl),
                    "{\"type\":\"long_living_connection\",\"rule\":\"long_"
                    "living_connection\","
                    "\"severity\":\"high\",\"dst_ip\":\"%s\",\"dst_port\":%u,"
                    "\"comm\":\"%s\",\"pid\":%u,\"observed_duration_sec\":%ld,"
                    "\"events\":%d}\n",
                    ip, (unsigned)ntohs(e->dst_port), comm, e->pid,
                    det.observed_duration_sec, det.count);
    } else if (det.kind == DETECT_DNS_TUNNELING) {
      snprintf(rule, sizeof(rule), "dns_tunneling");
      an = snprintf(aler_jsonl, sizeof(aler_jsonl),
                    "{\"type\":\"dns_tunneling\",\"rule\":\"dns_tunneling\","
                    "\"severity\":\"high\",\"dst_ip\":\"%s\",\"dst_port\":%u,"
                    "\"comm\":\"%s\",\"pid\":%u,\"query_count\":%d}\n",
                    ip, (unsigned)ntohs(e->dst_port), comm, e->pid, det.count);
    }
    if (an > 0 && (size_t)an < sizeof(aler_jsonl)) {
      key = logging_dedup_key(rule, comm, ip, ntohs(e->dst_port));
      logging_alert_agg(PASSIBLE_LOG_LEVEL_WARNING, key, aler_jsonl);
    }
  }
  logging_alert(PASSIBLE_LOG_LEVEL_INFO, jsonl);

  return EXIT_OK;
}
