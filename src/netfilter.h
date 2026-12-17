#include "bpf/event.h"
#include "types.h"

int netfilter_init(passible_config *conf);
int netfilter_filter(const struct passible_event *e);
void netfilter_shutdown(void);
