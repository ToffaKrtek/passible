#include "bpf/event.h"
#include "types.h"

int detector_init(passible_config *conf);
int detector_scan(const struct passible_event *e);
void detector_shutdown(void);
