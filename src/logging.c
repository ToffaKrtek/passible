#include "logging.h"
#include "types.h"
#include "journal.h"
#include <stdio.h>
#include <stdlib.h>

static FILE *fptr;
static passible_log_level conf_lvl = PASSIBLE_LOG_LEVEL_ERROR;
static passible_log_target target = PASSIBLE_LOG_FILE;

int logging_init(const passible_config *conf, const char *log_path) {
  target = conf->log_target;
  if (conf->log_target == PASSIBLE_LOG_STDERR) {
    fptr = stderr;
    return EXIT_OK;
  }
  if (conf->log_target == PASSIBLE_LOG_FILE) {
    if (log_path && log_path[0] != '\0') {
      fptr = fopen(log_path, "a");
    }else {
      return EXIT_WITH_ERROR;
    }
  }
  if (conf->log_target == PASSIBLE_LOG_JOURNALD) {
    return EXIT_OK;
  }
  return EXIT_WITH_ERROR;
}

void logging_alert(passible_log_level lvl, const char *event) {
  if (!event || lvl < conf_lvl) return;
  if (target == PASSIBLE_LOG_JOURNALD) {
    journal_print(lvl, event);
    return;
  }
  fprintf(fptr, "%s\n", event);
  fflush(fptr);
}

void logging_shutdown() {
  if (fptr && fptr != stdout && fptr != stderr) {
    fclose(fptr);
  }
  fptr = NULL;
}
