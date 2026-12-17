#ifndef PASSIBLE_JOURNAL_H
#define PASSIBLE_JOURNAL_H
#include "types.h"
int journal_init(void);
int journal_print(passible_log_level lvl, const char *jsonl);
void journal_shutdown(void);
#endif
