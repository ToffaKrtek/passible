#ifndef METRICS_H
#define METRICS_H
#include "types.h"
#include <stddef.h>
#include <stdint.h>

typedef enum {
  FILTER_REASON_NET = 0,
  FILTER_REASON_PROC,
  FILTER_REASON__MAX
} metrics_filter_reason_t;

void metrics_init(void);
void metrics_inc_events(void);
void metrics_inc_filtered(metrics_filter_reason_t reason);
void metrics_inc_alert(passible_detect_kind_t type);
void metrics_set_active_connections(uint64_t n);

size_t metrics_get_alert_types_count(void);
const char *metrics_get_alert_type_name(size_t idx);
uint64_t metrics_get_alerts_by_index(size_t idx);
uint64_t metrics_get_active_connections(void);
uint64_t metrics_get_events_total(void);
size_t metrics_get_filter_reasons_count(void);
const char *metrics_get_filter_reason_name(size_t idx);
uint64_t metrics_get_filtered_by_index(size_t idx);
uint64_t metrics_get_uptime_seconds(void);
const char *metrics_get_build_version(void);
const char *metrics_get_build_commit(void);

#endif // !METRICS_H
