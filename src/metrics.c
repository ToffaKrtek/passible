#define _POSIX_C_SOURCE 200809L
#include "metrics.h"
#include "detector.h"
#include "types.h"
#include <bits/time.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

static _Atomic uint64_t events_total;
static _Atomic uint64_t alert_total[PASSIBLE_DETECT_TYPE__MAX];
static _Atomic uint64_t filtered_total[FILTER_REASON__MAX];
static uint64_t start_mono_ns;

static const char *const ALERT_NAMES[PASSIBLE_DETECT_TYPE__MAX] = {
    [PASSIBLE_DETECT_NONE] = "none",
    [PASSIBLE_DETECT_SUSPICIOUS_PORT] = "suspicious_port",
    [PASSIBLE_DETECT_HEARTBEAT] = "heartbeat",
    [PASSIBLE_DETECT_ENTROPY] = "entropy",
    [PASSIBLE_DETECT_MINING_POOL_PORT] = "mining_pool_port",
    [PASSIBLE_DETECT_LONG_LIVED] = "long_lived_connection",
    [PASSIBLE_DETECT_DNS_TUNNELING] = "dns_tunneling",
};

static const char *const FILTER_NAMES[FILTER_REASON__MAX] = {
    [FILTER_REASON_NET] = "net_filter",
    [FILTER_REASON_PROC] = "proc_filter",
};

static uint64_t now_mono_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

void metrics_init(void) {
  atomic_store(&events_total, 0);
  for (size_t i = 0; i < PASSIBLE_DETECT_TYPE__MAX; i++)
    atomic_store(&alert_total[i], 0);
  for (size_t i = 0; i < FILTER_REASON__MAX; i++)
    atomic_store(&filtered_total[i], 0);
  start_mono_ns = now_mono_ns();
}
void metrics_inc_events(void) { atomic_fetch_add(&events_total, 1); }
void metrics_inc_filtered(metrics_filter_reason_t reason) {
  if ((size_t)reason >= FILTER_REASON__MAX)
    return;
  atomic_fetch_add(&filtered_total[reason], 1);
}
void metrics_inc_alert(passible_detect_kind_t type) {
  if ((size_t)type >= PASSIBLE_DETECT_TYPE__MAX)
    return;
  atomic_fetch_add(&alert_total[type], 1);
}
void metrics_set_active_connections(uint64_t n) { (void)n; }

size_t metrics_get_alert_types_count(void) { return PASSIBLE_DETECT_TYPE__MAX; }
const char *metrics_get_alert_type_name(size_t idx) {
  if (idx >= PASSIBLE_DETECT_TYPE__MAX)
    return "unknown";
  return ALERT_NAMES[idx];
}
uint64_t metrics_get_alerts_by_index(size_t idx) {
  if (idx >= PASSIBLE_DETECT_TYPE__MAX)
    return 0;

  return atomic_load(&alert_total[idx]);
}
uint64_t metrics_get_active_connections(void) {
  return detector_active_count();
}
uint64_t metrics_get_events_total(void) { return atomic_load(&events_total); }
size_t metrics_get_filter_reasons_count(void) { return FILTER_REASON__MAX; }
const char *metrics_get_filter_reason_name(size_t idx) {
  if (idx >= FILTER_REASON__MAX)
    return "unknown";
  return FILTER_NAMES[idx];
}
uint64_t metrics_get_filtered_by_index(size_t idx) {
  if (idx >= FILTER_REASON__MAX)
    return 0;
  return atomic_load(&filtered_total[idx]);
}
uint64_t metrics_get_uptime_seconds(void) {
  if (start_mono_ns == 0)
    return 0;
  uint64_t now = now_mono_ns();
  return (now >= start_mono_ns) ? (now - start_mono_ns) / 1000000000ULL : 0;
}
const char *metrics_get_build_version(void) { return PASSIBLE_VERSION; }
const char *metrics_get_build_commit(void) { return PASSIBLE_BUILD_COMMIT; }
