#ifndef PASSIBLE_LOGGING_H
#define PASSIBLE_LOGGING_H

#include "types.h"
#include <stdint.h>

int logging_init(const passible_config *conf, const char *log_path);

void logging_alert(passible_log_level lvl, const char *event);

uint64_t logging_dedup_key(const char *rule, const char *comm,
                           const char *dst_ip, unsigned short dst_port);

int logging_alert_agg(passible_log_level lvl, uint64_t key, const char *event);

void logging_flush(void);
void logging_shutdown(void);

/* Переоткрывает файл лога (SIGHUP / logrotate). Безопасен для всех таргетов. */
void logging_reopen(void);
#endif // !PASSIBLE_LOGGING_H
