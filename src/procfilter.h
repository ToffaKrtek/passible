#include "bpf/event.h"
#include "types.h"

int procfilter_init(passible_config *conf);
int procfilter_filter(const struct passible_event *e);
void procfilter_shutdown(void);
