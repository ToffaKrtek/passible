#include "bpf/event.h"

int detector_init(void);
int detector_scan(const struct passible_event *e);
void detector_shutdown(void);
