#include <netinet/in.h>
#define _POSIX_C_SOURCE 200809L
#include "detector.h"
#include "bpf/event.h"
#include "types.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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
  time_t window_ts[WINDOW_SIZE];
  uint32_t window_bytes[WINDOW_SIZE];
  size_t window_head;
  size_t window_count;
} conn_entry_t;

static conn_entry_t *table = NULL;
static size_t active_entries = 0;

static int *suspicious_ports;
static size_t suspicious_ports_len;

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
  if (table)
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
  return EXIT_OK;
}

static int is_port_suspicious(unsigned short port) {
  for (size_t i = 0; i < suspicious_ports_len; i++) {
    if (suspicious_ports[i] == port)
      return 1;
  }
  return 0;
}

static int run_detectors(const struct passible_event *e) {
  uint16_t port = ntohs(e->dst_port);
  return is_port_suspicious(port);
}

int detector_scan(const struct passible_event *e) {
  if (!e)
    return 0;
  conn_key_t key = {
      .pid = e->pid, .dst_ip = e->dst_ip4, .dst_port = e->dst_port};
  size_t src_len = strnlen(e->comm, TASK_COMM_LEN);
  size_t dst_len = COMM_MAX_LEN - 1;
  size_t n = (src_len < dst_len) ? src_len : dst_len;
  memcpy(key.comm, e->comm, n);
  key.comm[n] = '\0';

  uint32_t bytes = e->bytes;
  time_t now = time(NULL);
  conn_entry_t *entry = upsert_connection(&key, now);
  if (!entry)
    return 0;

  entry->last_seen = now;
  entry->total_count++;
  entry->total_bytes += bytes;
  entry->window_ts[entry->window_head] = now;
  entry->window_bytes[entry->window_head] = bytes;
  entry->window_head = (entry->window_head + 1) % WINDOW_SIZE;
  if (entry->window_count < WINDOW_SIZE) {
    entry->window_count++;
  }
  return run_detectors(e);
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
