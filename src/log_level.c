#include "log_level.h"
#include "types.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

passible_log_level get_log_level(char *level) {
  if (!level)
    return PASSIBLE_LOG_LEVEL_ERROR;
  if (strcmp(level, "error") == 0)
    return PASSIBLE_LOG_LEVEL_ERROR;
  if (strcmp(level, "warning") == 0)
    return PASSIBLE_LOG_LEVEL_WARNING;
  if (strcmp(level, "info") == 0)
    return PASSIBLE_LOG_LEVEL_INFO;
  if (strcmp(level, "debug") == 0)
    return PASSIBLE_LOG_LEVEL_DEBUG;

  char *end = NULL;
  errno = 0;
  long num = strtol(level, &end, 10);
  if (errno == 0 && end != level && *end == '\0') {
    switch (num) {
    case 3:
      return PASSIBLE_LOG_LEVEL_DEBUG;
    case 2:
      return PASSIBLE_LOG_LEVEL_INFO;
    case 1:
      return PASSIBLE_LOG_LEVEL_WARNING;
    case 0:
      return PASSIBLE_LOG_LEVEL_ERROR;
    default:
      break;
    }
  }
  return PASSIBLE_LOG_LEVEL_ERROR;
}

int check_level(passible_log_level conf_lvl, char *level) {
  return conf_lvl >= get_log_level(level);
}
