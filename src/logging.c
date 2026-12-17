#include "types.h"
#include <stdio.h>
#include <stdlib.h>

static FILE *fptr;
static passible_log_level conf_lvl = PASSIBLE_LOG_LEVEL_ERROR;

int logging_init(const char *conf_path, const char *log_path) {
  if (!log_path || log_path[0] == '\0') {
    fptr = stderr;
  } else {
    fptr = fopen(log_path, "a");
  }

  if (fptr == NULL) {
    return EXIT_WITH_ERROR;
  }
  return EXIT_OK;
}

void logging_alert(passible_log_level lvl, const char *event) {
  if (!event || lvl < conf_lvl) return;
  fprintf(fptr, "%s\n", event);
  fflush(fptr);
}

void logging_shutdown() {
  if (fptr && fptr != stdout && fptr != stderr) {
    fclose(fptr);
  }
  fptr = NULL;
}
