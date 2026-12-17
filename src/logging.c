#include "logging.h"
#include "types.h"
#include "journal.h"
#include <stdio.h>
#include <threads.h>

static mtx_t lock;
static FILE *fptr;
static passible_log_level conf_lvl = PASSIBLE_LOG_LEVEL_ERROR;
static passible_log_target target = PASSIBLE_LOG_FILE;

#define LOG_BUF_SZ (64 * 1024)
#define LOG_FLUSH_EVERY 32

static char log_buf[LOG_BUF_SZ];
static unsigned pending;

int logging_init(const passible_config *conf, const char *log_path) {
  target = conf->log_target;
  if (mtx_init(&lock, mtx_plain) != thrd_success) {
    return EXIT_WITH_ERROR;
  }
  if (conf->log_target == PASSIBLE_LOG_STDERR) {
    fptr = stderr;
    return EXIT_OK;
  }
  if (conf->log_target == PASSIBLE_LOG_FILE) {
    if (!log_path || log_path[0] == '\0') {
      mtx_destroy(&lock);
      return EXIT_WITH_ERROR;
    }
    fptr = fopen(log_path, "a");
    if (!fptr) {
      mtx_destroy(&lock);
      return EXIT_WITH_ERROR;
    }
    if (setvbuf(fptr, log_buf, _IOFBF, sizeof(log_buf)) != 0) {
      fclose(fptr);
      fptr = NULL;
      mtx_destroy(&lock);
      return EXIT_WITH_ERROR;
    }
    pending = 0;
    return EXIT_OK;
  }
  if (conf->log_target == PASSIBLE_LOG_JOURNALD) {
    return EXIT_OK;
  }
  mtx_destroy(&lock);
  return EXIT_WITH_ERROR;
}

void logging_alert(passible_log_level lvl, const char *event) {
  if (!event || lvl < conf_lvl) return;
  if (mtx_lock(&lock) != thrd_success) return;

  if (target == PASSIBLE_LOG_JOURNALD) {
    journal_print(lvl, event);
  }else if (fptr) {
    fprintf(fptr, "%s\n", event);
    if (lvl == PASSIBLE_LOG_LEVEL_ERROR) {
      fflush(fptr);
      pending = 0;
    }else if (++pending >= LOG_FLUSH_EVERY) {
      fflush(fptr);
      pending = 0;
    }
  }
  mtx_unlock(&lock);
}

void logging_shutdown(void) {
  mtx_lock(&lock);
  if (fptr && fptr != stdout && fptr != stderr) fclose(fptr);
  fptr = NULL;
  mtx_unlock(&lock);
  mtx_destroy(&lock);
}
