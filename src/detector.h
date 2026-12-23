#ifndef PASSIBLE_DETECTOR_H
#define PASSIBLE_DETECTOR_H

#include "bpf/event.h"
#include "types.h"
#include <stdint.h>

typedef enum {
  DETECT_NONE = 0,
  DETECT_SUSPICIOUS_PORT,
  DETECT_HEARTBEAT,
  DETECT_ENTROPY,
  DETECT_MINING_POOL_PORT,
  DETECT_LONG_LIVED,
  DETECT_DNS_TUNNELING,
} detect_kind_t;

typedef struct {
  detect_kind_t kind;
  long observed_interval_sec;
  long observed_duration_sec;
  int count;
  uint64_t total_bytes;
} detect_result_t;

int detector_init(passible_config *conf);
int detector_scan(const struct passible_event *e, detect_result_t *out);
void detector_shutdown(void);
#endif // !PASSIBLE_DETECTOR_H
