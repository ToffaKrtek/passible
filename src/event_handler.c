#include "bpf/event.h"
#include "comm.h"
#include "detector.h"
#include "logging.h"
#include "metrics.h"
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
#include <time.h>

static int net_filter(const struct passible_event *e) {
  return netfilter_filter(e);
}
static int proc_filter(const struct passible_event *e) {
  return procfilter_filter(e);
}
static int detector(const struct passible_event *e, detect_result_t *out) {
  return detector_scan(e, out);
}

/* bpf_ktime_get_ns() — CLOCK_MONOTONIC; переводим в Unix-время. */
static uint64_t unix_ts_ns(uint64_t ktime_ns) {
  static uint64_t offset_ns = 0;
  static int initialized = 0;
  if (!initialized) {
    struct timespec rt, mono;
    if (clock_gettime(CLOCK_REALTIME, &rt) == 0 &&
        clock_gettime(CLOCK_MONOTONIC, &mono) == 0) {
      uint64_t rt_ns = (uint64_t)rt.tv_sec * 1000000000ULL + rt.tv_nsec;
      uint64_t mono_ns = (uint64_t)mono.tv_sec * 1000000000ULL + mono.tv_nsec;
      offset_ns = rt_ns - mono_ns;
    }
    initialized = 1;
  }
  return ktime_ns + offset_ns;
}

/* Форматирует Unix-время в секунды с миллисекундами: 1733644800.123 */
static void format_ts(char *buf, size_t sz, uint64_t unix_ns) {
  uint64_t sec = unix_ns / 1000000000ULL;
  uint64_t ms = (unix_ns % 1000000000ULL) / 1000000ULL;
  snprintf(buf, sz, "%llu.%03llu", (unsigned long long)sec,
           (unsigned long long)ms);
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
        if (o + 6 < dst_sz)
          o += (size_t)snprintf(dst + o, dst_sz - o, "\\u%04x", c);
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
  case 1:
    return "icmp";
  default:
    return "other";
  }
}

int handle_event(void *ctx, void *data, size_t data_sz) {
  /* ring_buffer__poll stops when the callback returns < 0, so malformed
   * events are logged and skipped instead of killing the event loop. */
  if (!data || data_sz < sizeof(struct passible_event)) {
    logging_alert(PASSIBLE_LOG_LEVEL_ERROR, "{\"error\":\"invalid data_sz\"}");
    return EXIT_OK;
  }
  const struct passible_event *e = (const struct passible_event *)data;
  if (e->payload_len > MAX_PAYLOAD) {
    logging_alert(PASSIBLE_LOG_LEVEL_ERROR,
                  "{\"error\":\"invalid payload_len\"}");
    return EXIT_OK;
  }
  (void)ctx;
  if (e->schema_version != PASSIBLE_EVENT_SCHEMA_VERSION) {
    logging_alert(PASSIBLE_LOG_LEVEL_ERROR,
                  "{\"error\":\"unsupported event schema\"}");
    return EXIT_OK;
  }
  metrics_inc_events();
  /* Фильтры применяются до резолва comm и сборки JSON. */
  if (!net_filter(e)) {
    metrics_inc_filtered(FILTER_REASON_NET);
    logging_alert(PASSIBLE_LOG_LEVEL_DEBUG,
                  "{\"msg\":\"event ignore by net_filter\"}");
    return EXIT_OK;
  }
  if (!proc_filter(e)) {
    metrics_inc_filtered(FILTER_REASON_PROC);
    logging_alert(PASSIBLE_LOG_LEVEL_DEBUG,
                  "{\"msg\":\"event ignore by proc_filter\"}");
    return EXIT_OK;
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

  /* comm из события — основной источник; /proc — только фолбэк. */
  char comm[64];
  size_t comm_len = strnlen(e->comm, TASK_COMM_LEN);
  if (comm_len > 0) {
    json_escape(comm, sizeof(comm), e->comm, comm_len);
  } else if (e->pid > 2) {
    char raw_comm[TASK_COMM_LEN];
    if (resolve_proc_name((int)e->pid, raw_comm, sizeof(raw_comm)) == 0) {
      json_escape(comm, sizeof(comm), raw_comm,
                  strnlen(raw_comm, TASK_COMM_LEN));
    } else {
      comm[0] = '\0';
    }
  } else {
    comm[0] = '\0';
  }

  char ts[32];
  format_ts(ts, sizeof(ts), unix_ts_ns(e->timestamp_ns));
  unsigned short port = ntohs(e->dst_port);
  const char *proto = proto_name(e->proto);

  char jsonl[768];
  int n = snprintf(jsonl, sizeof(jsonl),
                   "{\"ts\":%s,\"pid\":%u,\"comm\":\"%s\",\"uid\":%u,"
                   "\"proto\":\"%s\",\"family\":\"%s\",\"dst_ip\":\"%s\","
                   "\"dst_port\":%u,\"bytes\":%llu}",
                   ts, e->pid, comm, e->uid, proto, family_str, ip, port,
                   (unsigned long long)e->bytes);
  if (n < 0 || (size_t)n >= sizeof(jsonl)) {
    logging_alert(PASSIBLE_LOG_LEVEL_ERROR,
                  "{\"error\":\"json buffer overflow\"}");
    return EXIT_OK;
  }

  detect_result_t det;
  int hit = detector(e, &det);
  if (hit < 0) {
    logging_alert(PASSIBLE_LOG_LEVEL_ERROR,
                  "{\"error\":\"detector scan failed\"}");
  } else if (hit > 0) {
    metrics_inc_alert(det.kind);
    char rule[32] = "";
    char aler_jsonl[768];
    int an = 0;

    if (det.kind == PASSIBLE_DETECT_HEARTBEAT) {
      snprintf(rule, sizeof(rule), "heartbeat");
      an = snprintf(
          aler_jsonl, sizeof(aler_jsonl),
          "{\"ts\":%s,\"type\":\"heartbeat\",\"pid\":%u,\"comm\":\"%s\","
          "\"uid\":%u,\"proto\":\"%s\",\"dst_ip\":\"%s\",\"dst_port\":%u,"
          "\"severity\":\"critical\",\"rule\":\"min_heartbeat_interval_sec\","
          "\"observed_interval_sec\":%ld,\"count\":%d}",
          ts, e->pid, comm, e->uid, proto, ip, port, det.observed_interval_sec,
          det.count);
    } else if (det.kind == PASSIBLE_DETECT_SUSPICIOUS_PORT) {
      snprintf(rule, sizeof(rule), "suspicious_port");
      an = snprintf(aler_jsonl, sizeof(aler_jsonl),
                    "{\"ts\":%s,\"type\":\"suspicious_port\",\"pid\":%u,"
                    "\"comm\":\"%s\",\"uid\":%u,\"proto\":\"%s\","
                    "\"dst_ip\":\"%s\",\"dst_port\":%u,"
                    "\"severity\":\"warning\",\"rule\":\"suspicious_ports\"}",
                    ts, e->pid, comm, e->uid, proto, ip, port);
    } else if (det.kind == PASSIBLE_DETECT_ENTROPY) {
      snprintf(rule, sizeof(rule), "entropy");
      an = snprintf(aler_jsonl, sizeof(aler_jsonl),
                    "{\"ts\":%s,\"type\":\"entropy\",\"pid\":%u,"
                    "\"comm\":\"%s\",\"uid\":%u,\"proto\":\"%s\","
                    "\"dst_ip\":\"%s\",\"dst_port\":%u,"
                    "\"severity\":\"high\",\"rule\":\"high_entropy\","
                    "\"payload_len\":%u}",
                    ts, e->pid, comm, e->uid, proto, ip, port, e->payload_len);
    } else if (det.kind == PASSIBLE_DETECT_MINING_POOL_PORT) {
      snprintf(rule, sizeof(rule), "MINING_POOL_PORT");
      an = snprintf(aler_jsonl, sizeof(aler_jsonl),
                    "{\"ts\":%s,\"type\":\"mining_pool_port\",\"pid\":%u,"
                    "\"comm\":\"%s\",\"uid\":%u,\"proto\":\"%s\","
                    "\"dst_ip\":\"%s\",\"dst_port\":%u,"
                    "\"severity\":\"critical\",\"rule\":\"mining_pool_port\"}",
                    ts, e->pid, comm, e->uid, proto, ip, port);
    } else if (det.kind == PASSIBLE_DETECT_LONG_LIVED) {
      snprintf(rule, sizeof(rule), "long_lived");
      an = snprintf(aler_jsonl, sizeof(aler_jsonl),
                    "{\"ts\":%s,\"type\":\"long_living_connection\","
                    "\"pid\":%u,\"comm\":\"%s\",\"uid\":%u,\"proto\":\"%s\","
                    "\"dst_ip\":\"%s\",\"dst_port\":%u,"
                    "\"severity\":\"high\",\"rule\":\"long_living_connection\","
                    "\"observed_duration_sec\":%ld,\"events\":%d}",
                    ts, e->pid, comm, e->uid, proto, ip, port,
                    det.observed_duration_sec, det.count);
    } else if (det.kind == PASSIBLE_DETECT_DNS_TUNNELING) {
      snprintf(rule, sizeof(rule), "dns_tunneling");
      an = snprintf(aler_jsonl, sizeof(aler_jsonl),
                    "{\"ts\":%s,\"type\":\"dns_tunneling\",\"pid\":%u,"
                    "\"comm\":\"%s\",\"uid\":%u,\"proto\":\"%s\","
                    "\"dst_ip\":\"%s\",\"dst_port\":%u,"
                    "\"severity\":\"high\",\"rule\":\"dns_tunneling\","
                    "\"query_count\":%d}",
                    ts, e->pid, comm, e->uid, proto, ip, port, det.count);
    }
    if (an > 0 && (size_t)an < sizeof(aler_jsonl)) {
      uint64_t key = logging_dedup_key(rule, comm, ip, port);
      logging_alert_agg(PASSIBLE_LOG_LEVEL_WARNING, key, aler_jsonl);
    }
  }
  logging_alert(PASSIBLE_LOG_LEVEL_INFO, jsonl);

  return EXIT_OK;
}
