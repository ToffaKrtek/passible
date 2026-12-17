#include "types.h"

int logging_init(const char *conf_path, const char *log_path);

void logging_alert(passible_log_level lvl, const char *event);

void logging_shutdown(void);
