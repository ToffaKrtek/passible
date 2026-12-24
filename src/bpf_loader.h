#ifndef PASSIBLE_BPF_LOADER_H
#define PASSIBLE_BPF_LOADER_H

#include "types.h"

int bpf_loader_init(passible_config *conf);
int bpf_loader_start_event_loop(void);
void bpf_loader_destroy(void);

/* Направляет сообщения libbpf в единый формат passible (error/warn). */
void bpf_loader_libbpf_setup(void);

#endif /* PASSIBLE_BPF_LOADER_H */