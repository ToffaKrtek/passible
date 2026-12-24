#include "detector.h"
#include "bpf/event.h"
#include "types.h"
#include <arpa/inet.h>
#include <math.h>
#include <netinet/in.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#define HEARTBEAT_COUNT_FOR_DETECT 3
#define MAX_CONNECTIONS 64
#define TABLE_CAPACITY (MAX_CONNECTIONS * 2)
#define COMM_MAX_LEN 64
#define WINDOW_SIZE 16
#define ENTRY_TTL_SEC 60

static const uint16_t MINING_POOL_PORTS_DEFAULT[] = {
    3333, 4444, 5555, 7777, 8008, 9999, 14444, 14433, 45700};
#define MINING_POOL_PORTS_DEFAULT_LEN                                          \
  (sizeof(MINING_POOL_PORTS_DEFAULT)) / sizeof(MINING_POOL_PORTS_DEFAULT[0])

typedef struct {
  char comm[COMM_MAX_LEN];
  uint32_t pid;
  uint16_t family;
  uint16_t proto;
  uint32_t dst_ip4;
  uint8_t dst_ip6[16];
  uint16_t dst_port;
} conn_key_t;

typedef struct {
  int in_use;
  int deleted;
  conn_key_t key;
  time_t last_seen;
  uint64_t first_seen_ns;
  uint64_t total_count;
  uint64_t total_bytes;
  uint64_t window_ts_ns[WINDOW_SIZE];
  size_t window_head;
  size_t window_count;

  int heartbeat_alerted;
  int long_lived_alerted;
  int dns_tunnel_alerted;
  uint64_t dns_window_start_ns;
  uint32_t dns_window_count;
} conn_entry_t;

static conn_entry_t *table = NULL;
static _Atomic size_t active_entries_atomic = 0;

static uint16_t *suspicious_ports = NULL;
static size_t suspicious_ports_len = 0;

static long heartbeat_min_interval_sec = 15;
static long hearbeat_jitter_pct = 20;
static long hearbeat_min_repeats = 3;

static int enable_entropy_check = 0;
static int max_entropy = 0;

static int enable_mining_pool_check = 1;
static uint16_t *mining_pool_ports = NULL;
static size_t mining_pool_ports_len = 0;

static int enable_long_lived_check = 0;
static long long_lived_min_duration_sec = 300;
static long long_lived_min_events = 10;

static int enable_dns_tunneling_check = 0;
static long dns_tunnel_min_queries = 50;
static long dns_tunnel_window_sec = 60;

static uint64_t hash_key(const conn_key_t *k) {
  uint64_t h = 14695981039346656037ULL;
  for (size_t i = 0; k->comm[i] != '\0' && i < COMM_MAX_LEN; i++) {
    h ^= (uint8_t)k->comm[i];
    h *= 1099511628211ULL;
  }
  h ^= (uint64_t)k->pid;
  h *= 1099511628211ULL;
  h ^= (uint64_t)k->dst_port;
  h *= 1099511628211ULL;
  h ^= (uint16_t)k->proto;
  h *= 1099511628211ULL;
  if (k->family == AF_INET6) {
    for (size_t i = 0; i < 16; i++) {
      h ^= (uint8_t)k->dst_ip6[i];
      h *= 1099511628211ULL;
    }
  } else {
    h ^= (uint64_t)k->dst_ip4;
    h *= 1099511628211ULL;
  }
  return h;
}

static int keys_equeal(const conn_key_t *a, const conn_key_t *b) {
  if (a->pid != b->pid)
    return 0;
  if (a->family != b->family)
    return 0;
  if (a->dst_port != b->dst_port)
    return 0;
  if (a->proto != b->proto)
    return 0;

  if (strncmp(a->comm, b->comm, COMM_MAX_LEN) != 0)
    return 0;
  if (a->family == AF_INET6)
    return memcmp(a->dst_ip6, b->dst_ip6, 16) == 0;
  return a->dst_ip4 == b->dst_ip4;
}

static void evict_stale_or_oldest(time_t now) {
  size_t oldest_idx = TABLE_CAPACITY;
  time_t oldest_time = now;
  for (size_t i = 0; i < TABLE_CAPACITY; i++) {
    if (!table[i].in_use)
      continue;
    if (now - table[i].last_seen >= ENTRY_TTL_SEC) {
      table[i].in_use = 0;
      table[i].deleted = 1;
      atomic_fetch_sub(&active_entries_atomic, 1);
    } else if (table[i].last_seen <= oldest_time) {
      oldest_time = table[i].last_seen;
      oldest_idx = i;
    }
  }
  if (atomic_load(&active_entries_atomic) >= MAX_CONNECTIONS &&
      oldest_idx < TABLE_CAPACITY) {
    table[oldest_idx].in_use = 0;
    table[oldest_idx].deleted = 1;
    atomic_fetch_sub(&active_entries_atomic, 1);
  }
}

static conn_entry_t *upsert_connection(const conn_key_t *key, time_t now,
                                       uint64_t now_ns) {
  uint64_t h = hash_key(key);
  size_t first_deleted = TABLE_CAPACITY;

  for (size_t i = 0; i < TABLE_CAPACITY; i++) {
    size_t idx = (h + i) % TABLE_CAPACITY;
    if (table[idx].in_use) {
      if (keys_equeal(&table[idx].key, key)) {
        return &table[idx];
      }
    } else {
      if (table[idx].deleted && first_deleted == TABLE_CAPACITY) {
        first_deleted = idx;
      }
      if (!table[idx].deleted) {
        break;
      }
    }
  }
  if (atomic_load(&active_entries_atomic) >= MAX_CONNECTIONS) {
    evict_stale_or_oldest(now);
  }
  for (size_t i = 0; i < TABLE_CAPACITY; i++) {
    size_t idx = (h + i) % TABLE_CAPACITY;
    if (!table[idx].in_use) {
      size_t target = (first_deleted != TABLE_CAPACITY) ? first_deleted : idx;
      memset(&table[target], 0, sizeof(conn_entry_t));
      table[target].in_use = 1;
      table[target].key = *key;
      table[target].last_seen = now;
      table[target].first_seen_ns = now_ns;
      atomic_fetch_add(&active_entries_atomic, 1);
      return &table[target];
    }
  }
  return NULL;
}

int detector_init(passible_config *conf) {
  if (!conf || table)
    return EXIT_WITH_ERROR;
  table = calloc(TABLE_CAPACITY, sizeof(conn_entry_t));
  if (!table)
    return EXIT_WITH_ERROR;
  atomic_store(&active_entries_atomic, 0);

  if (conf->detection.suspicious_ports_len > 0 &&
      conf->detection.suspicious_ports) {
    suspicious_ports_len = conf->detection.suspicious_ports_len;
    suspicious_ports = calloc(suspicious_ports_len, sizeof(*suspicious_ports));
    if (!suspicious_ports) {
      free(table);
      table = NULL;
      suspicious_ports_len = 0;
      return EXIT_WITH_ERROR;
    }
    for (size_t i = 0; i < suspicious_ports_len; i++) {
      suspicious_ports[i] = conf->detection.suspicious_ports[i];
    }
  }

  if (conf->detection.min_heartbeat_interval_sec > 0)
    heartbeat_min_interval_sec = conf->detection.min_heartbeat_interval_sec;
  if (conf->detection.heartbeat_jitter_pct > 0)
    hearbeat_jitter_pct = conf->detection.heartbeat_jitter_pct;
  if (conf->detection.heartbeat_min_repeats > 0)
    hearbeat_min_repeats = conf->detection.heartbeat_min_repeats;

  if (conf->detection.enable_entropy_check) {
    enable_entropy_check = 1;
    max_entropy =
        (conf->detection.max_entropy > 0) ? conf->detection.max_entropy : 6;
  }

  enable_mining_pool_check = conf->detection.enable_mining_pool_check;
  if (enable_mining_pool_check) {
    if (conf->detection.mining_pool_ports_len > 0 &&
        conf->detection.mining_pool_ports) {
      mining_pool_ports_len = conf->detection.mining_pool_ports_len;
      mining_pool_ports =
          calloc(mining_pool_ports_len, sizeof(*mining_pool_ports));
      if (!mining_pool_ports)
        return EXIT_WITH_ERROR;
      for (size_t i = 0; i < mining_pool_ports_len; i++) {
        mining_pool_ports[i] = (uint16_t)conf->detection.mining_pool_ports[i];
      }
    } else {
      mining_pool_ports_len = MINING_POOL_PORTS_DEFAULT_LEN;
      mining_pool_ports =
          calloc(mining_pool_ports_len, sizeof(*mining_pool_ports));
      if (!mining_pool_ports)
        return EXIT_WITH_ERROR;
      memcpy(mining_pool_ports, MINING_POOL_PORTS_DEFAULT,
             sizeof(MINING_POOL_PORTS_DEFAULT));
    }
  }

  enable_long_lived_check = conf->detection.enable_long_lived_check;
  if (conf->detection.long_lived_min_duration_sec > 0)
    long_lived_min_duration_sec = conf->detection.long_lived_min_duration_sec;
  if (conf->detection.long_lived_min_events > 0)
    long_lived_min_events = conf->detection.long_lived_min_events;

  enable_dns_tunneling_check = conf->detection.enable_dns_tunneling_check;
  if (conf->detection.dns_tunnel_min_queries > 0)
    dns_tunnel_min_queries = conf->detection.dns_tunnel_min_queries;
  if (conf->detection.dns_tunnel_window_sec > 0)
    dns_tunnel_window_sec = conf->detection.dns_tunnel_window_sec;

  return EXIT_OK;
}

static int is_mining_pool_port(uint16_t port) {
  for (size_t i = 0; i < mining_pool_ports_len; i++) {
    if (mining_pool_ports[i] == port)
      return 1;
  }
  return 0;
}

static int entropy_check(const uint8_t *data, size_t len) {
  if (!data || len == 0)
    return 0;

  size_t freq[256] = {0};
  for (size_t i = 0; i < len; i++) {
    freq[data[i]]++;
  }
  double entropy = 0.0;
  double inv_len = 1.0 / (double)len;

  for (size_t i = 0; i < 256; i++) {
    if (freq[i] > 0) {
      double p = (double)freq[i] * inv_len;
      entropy -= p * log2(p);
    }
  }
  return entropy >= (double)max_entropy;
}

static int is_port_suspicious(uint16_t port) {
  for (size_t i = 0; i < suspicious_ports_len; i++) {
    if (suspicious_ports[i] == port)
      return 1;
  }
  return 0;
}

static int detect_heartbeat(const conn_entry_t *entry, long *out_interval_sec,
                            int *out_count) {
  size_t n = entry->window_count;
  if (n < 2)
    return 0;
  uint64_t ts[WINDOW_SIZE];
  size_t start = (n < WINDOW_SIZE) ? 0 : entry->window_head;
  for (size_t i = 0; i < n; i++) {
    ts[i] = entry->window_ts_ns[(start + i) % WINDOW_SIZE];
  }
  uint64_t target_ns = (uint64_t)heartbeat_min_interval_sec * 1000000000ULL;
  uint64_t jitter_ns = (target_ns * (uint64_t)hearbeat_jitter_pct) / 100;
  uint64_t lo = (target_ns > jitter_ns) ? (target_ns - jitter_ns) : 0;
  uint64_t hi = target_ns + jitter_ns;

  int matches = 0;
  uint64_t last_dt_ns = 0;

  for (size_t i = 1; i < n; i++) {
    if (ts[i] < ts[i - 1]) {
      matches = 0;
      continue;
    }
    uint64_t dt = ts[i] - ts[i - 1];
    if (dt >= lo && dt <= hi) {
      matches++;
      last_dt_ns = dt;
    } else {
      matches = 0;
    }
  }
  if ((long)matches >= hearbeat_min_repeats) {
    if (out_interval_sec)
      *out_interval_sec = (long)(last_dt_ns / 1000000000ULL);
    if (out_count)
      *out_count = matches;
    return 1;
  }
  return 0;
}

int detector_scan(const struct passible_event *e, detect_result_t *out) {
  if (!e || !out)
    return -1;
  out->kind = PASSIBLE_DETECT_NONE;
  out->observed_interval_sec = 0;
  out->observed_duration_sec = 0;
  out->count = 0;
  out->total_bytes = 0;

  conn_key_t key = {.pid = e->pid,
                    .family = e->family,
                    .dst_port = e->dst_port,
                    .proto = e->proto};
  if (e->family == AF_INET6) {
    memcpy(key.dst_ip6, e->dst_ip6, sizeof(key.dst_ip6));
  } else if (e->family == AF_INET) {
    key.dst_ip4 = e->dst_ip4;
  } else {
    return 0;
  }
  size_t src_len = strnlen(e->comm, TASK_COMM_LEN);
  size_t dst_len = COMM_MAX_LEN - 1;
  size_t n = (src_len < dst_len) ? src_len : dst_len;
  memcpy(key.comm, e->comm, n);
  key.comm[n] = '\0';

  time_t now = time(NULL);
  uint64_t now_ns = (uint64_t)e->timestamp_ns;
  conn_entry_t *entry = upsert_connection(&key, now, now_ns);
  if (!entry)
    return -1;

  entry->last_seen = now;
  entry->total_count++;
  entry->total_bytes += e->bytes;
  out->total_bytes = entry->total_bytes;
  entry->window_ts_ns[entry->window_head] = (uint64_t)e->timestamp_ns;
  entry->window_head = (entry->window_head + 1) % WINDOW_SIZE;
  if (entry->window_count < WINDOW_SIZE)
    entry->window_count++;

  uint16_t port = ntohs(e->dst_port);
  if (is_port_suspicious(port)) {
    out->kind = PASSIBLE_DETECT_SUSPICIOUS_PORT;
    return 1;
  }
  if (enable_mining_pool_check && is_mining_pool_port(port)) {
    out->kind = PASSIBLE_DETECT_MINING_POOL_PORT;
    return 1;
  }
  if (!entry->heartbeat_alerted &&
      detect_heartbeat(entry, &out->observed_interval_sec, &out->count)) {
    entry->heartbeat_alerted = 1;
    out->kind = PASSIBLE_DETECT_HEARTBEAT;
    return 1;
  }

  if (enable_long_lived_check && !entry->long_lived_alerted) {
    uint64_t duration_ns =
        (now_ns >= entry->first_seen_ns) ? now_ns - entry->first_seen_ns : 0;
    uint64_t min_duration_ns =
        (uint64_t)long_lived_min_duration_sec * 1000000000ULL;
    if (duration_ns >= min_duration_ns &&
        entry->total_count >= (uint64_t)long_lived_min_events) {
      entry->long_lived_alerted = 1;
      out->kind = PASSIBLE_DETECT_LONG_LIVED;
      out->observed_duration_sec = (long)(duration_ns / 1000000000ULL);
      out->count = (int)entry->total_count;
      return 1;
    }
  }

  if (enable_dns_tunneling_check && port == 53 && !entry->dns_tunnel_alerted) {
    uint64_t window_ns = (uint64_t)dns_tunnel_window_sec * 1000000000ULL;
    if (entry->dns_window_start_ns == 0 ||
        now_ns - entry->dns_window_start_ns > window_ns) {
      entry->dns_window_start_ns = now_ns;
      entry->dns_window_count = 1;
    } else {
      entry->dns_window_count++;
    }
    if (entry->dns_window_count >= (uint32_t)dns_tunnel_min_queries) {
      entry->dns_tunnel_alerted = 1;
      out->kind = PASSIBLE_DETECT_DNS_TUNNELING;
      out->count = (int)entry->dns_window_count;
      return 1;
    }
  }

  // TODO:: add payload_capture_enabled
  if (enable_entropy_check && e->payload_len > 0 &&
      e->payload_len <= MAX_PAYLOAD &&
      entropy_check(e->payload, e->payload_len)) {
    out->kind = PASSIBLE_DETECT_ENTROPY;
    return 1;
  }
  return 0;
}

uint64_t detector_active_count(void) {
  return atomic_load(&active_entries_atomic);
}

void detector_shutdown(void) {
  free(table);
  table = NULL;
  free(suspicious_ports);
  suspicious_ports = NULL;
  suspicious_ports_len = 0;
  free(mining_pool_ports);
  mining_pool_ports = NULL;
  mining_pool_ports_len = 0;
  atomic_store(&active_entries_atomic, 0);

  heartbeat_min_interval_sec = 15;
  hearbeat_jitter_pct = 20;
  hearbeat_min_repeats = 3;
  enable_entropy_check = 0;
  max_entropy = 0;
  enable_mining_pool_check = 1;
  enable_long_lived_check = 0;
  long_lived_min_duration_sec = 300;
  long_lived_min_events = 10;
  enable_dns_tunneling_check = 0;
  dns_tunnel_min_queries = 50;
  dns_tunnel_window_sec = 60;
}
