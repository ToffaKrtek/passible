#ifndef PASSIBLE_DETECTOR_H
#define PASSIBLE_DETECTOR_H

#include "bpf/event.h"
#include "types.h"
#include <stdint.h>

typedef struct {
  passible_detect_kind_t kind;
  long observed_interval_sec;
  long observed_duration_sec;
  int count;
  uint64_t total_bytes;
} detect_result_t;

int detector_init(passible_config *conf);
int detector_scan(const struct passible_event *e, detect_result_t *out);
uint64_t detector_active_count(void);
void detector_shutdown(void);
#endif // !PASSIBLE_DETECTOR_H
