#define _POSIX_C_SOURCE 200809L
#include "detector.h"
#include "bpf/event.h"
#include "types.h"
#include <arpa/inet.h>
#include <math.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define HEARTBEAT_COUNT_FOR_DETECT 3
#define MAX_CONNECTIONS 64
#define TABLE_CAPACITY (MAX_CONNECTIONS * 2)
#define COMM_MAX_LEN 64
#define WINDOW_SIZE 16
#define ENTRY_TTL_SEC 60

typedef struct {
  char comm[COMM_MAX_LEN];
  uint32_t pid;
  uint32_t dst_ip;
  uint16_t dst_port;
} conn_key_t;

typedef struct {
  int in_use;
  int deleted;
  conn_key_t key;
  time_t last_seen;
  uint64_t total_count;
  uint64_t total_bytes;
  uint64_t window_ts_ns[WINDOW_SIZE];
  uint32_t window_bytes[WINDOW_SIZE];
  size_t window_head;
  size_t window_count;
} conn_entry_t;

static conn_entry_t *table = NULL;
static size_t active_entries = 0;

static uint16_t *suspicious_ports = NULL;
static size_t suspicious_ports_len = 0;

static long heartbeat_min_interval_sec = 15;
static long hearbeat_jitter_pct = 20;
static long hearbeat_min_repeats = 3;

static int enable_entropy_check = 0;
static int max_entropy = 0;

static uint64_t hash_key(const conn_key_t *k) {
  uint64_t h = 14695981039346656037ULL;
  for (size_t i = 0; k->comm[i] != '\0' && i < COMM_MAX_LEN; i++) {
    h ^= (uint8_t)k->comm[i];
    h *= 1099511628211ULL;
  }
  h ^= (uint64_t)k->pid;
  h *= 1099511628211ULL;
  h ^= (uint64_t)k->dst_ip;
  h *= 1099511628211ULL;
  h ^= (uint64_t)k->dst_port;
  h *= 1099511628211ULL;
  return h;
}

static int keys_equeal(const conn_key_t *a, const conn_key_t *b) {
  return a->pid == b->pid && a->dst_ip == b->dst_ip &&
         a->dst_port == b->dst_port &&
         strncmp(a->comm, b->comm, COMM_MAX_LEN) == 0;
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
      active_entries--;
    } else if (table[i].last_seen <= oldest_time) {
      oldest_time = table[i].last_seen;
      oldest_idx = i;
    }
  }
  if (active_entries >= MAX_CONNECTIONS && oldest_idx < TABLE_CAPACITY) {
    table[oldest_idx].in_use = 0;
    table[oldest_idx].deleted = 1;
    active_entries--;
  }
}

static conn_entry_t *upsert_connection(const conn_key_t *key, time_t now) {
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
  if (active_entries >= MAX_CONNECTIONS) {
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
      active_entries++;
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
  active_entries = 0;

  if (conf->detection.suspicious_ports_len > 0 &&
      conf->detection.suspicious_ports) {
    suspicious_ports_len = conf->detection.suspicious_ports_len;
    suspicious_ports = calloc(suspicious_ports_len, sizeof(*suspicious_ports));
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
        (conf->detection.max_entropy > 0) ? conf->detection.max_entropy : 8;
  }

  return EXIT_OK;
}

static int entopy_check(const uint8_t *data, size_t len) {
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
  out->kind = DETECT_NONE;
  out->observed_interval_sec = 0;
  out->count = 0;

  conn_key_t key = {
      .pid = e->pid, .dst_ip = e->dst_ip4, .dst_port = e->dst_port};
  size_t src_len = strnlen(e->comm, TASK_COMM_LEN);
  size_t dst_len = COMM_MAX_LEN - 1;
  size_t n = (src_len < dst_len) ? src_len : dst_len;
  memcpy(key.comm, e->comm, n);
  key.comm[n] = '\0';

  time_t now = time(NULL);
  conn_entry_t *entry = upsert_connection(&key, now);
  if (!entry)
    return -1;

  entry->last_seen = now;
  entry->total_count++;
  entry->total_bytes += e->bytes;
  entry->window_ts_ns[entry->window_head] = (uint64_t)e->timestamp_ns;
  entry->window_bytes[entry->window_head] = e->bytes;
  entry->window_head = (entry->window_head + 1) % WINDOW_SIZE;
  if (entry->window_count < WINDOW_SIZE)
    entry->window_count++;

  uint16_t port = ntohs(e->dst_port);
  if (is_port_suspicious(port)) {
    out->kind = DETECT_SUSPICIOUS_PORT;
    return 1;
  }
  if (detect_heartbeat(entry, &out->observed_interval_sec, &out->count)) {
    out->kind = DETECT_HEARTBEAT;
    return 1;
  }

  // TODO:: add payload_capture_enabled
  if (enable_entropy_check && e->payload_len > 0 &&
      e->payload_len <= MAX_PAYLOAD &&
      entopy_check(e->payload, e->payload_len)) {
    out->kind = DETECT_ENTROPY;
    return 1;
  }
  return 0;
}

void detector_shutdown(void) {
  if (table) {
    free(table);
    table = NULL;
  }
  if (suspicious_ports) {
    free(suspicious_ports);
    suspicious_ports = NULL;
    suspicious_ports_len = 0;
  }
  active_entries = 0;
}
