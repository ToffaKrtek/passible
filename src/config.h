#include <stddef.h>
#include <yaml.h>
#include "types.h"

extern const char *DEFAULT_LOG_FILE;
extern const char *DEFAULT_CONFIG_FILE;

int config_load(const char *path, passible_config *out);

void config_free(passible_config *cfg);

void print_config(passible_config *conf);
