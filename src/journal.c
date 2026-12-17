#include "journal.h"
#include "types.h"
#include <stdio.h>
#include <syslog.h>

#ifdef HAVE_SYSTEMD
#include <systemd/sd-journal.h>

static int resolve_priority(passible_log_level lvl) {
  switch (lvl) {
    case PASSIBLE_LOG_LEVEL_ERROR:   return LOG_ERR;
    case PASSIBLE_LOG_LEVEL_WARNING: return LOG_WARNING;
    case PASSIBLE_LOG_LEVEL_INFO:    return LOG_INFO;
    case PASSIBLE_LOG_LEVEL_DEBUG:   return LOG_DEBUG;
    default:                         return LOG_INFO;
  }
}

int journal_init(void)   { return EXIT_OK; }
void journal_shutdown(void) {}
int journal_print(passible_log_level lvl, const char *jsonl) {
  if (!jsonl) return EXIT_WITH_ERROR;
  int priority = resolve_priority(lvl);
  return sd_journal_print(priority, "%s", jsonl);
}

#else /* !HAVE_SYSTEMD */
int journal_init(void)   { return EXIT_WITH_ERROR; }
void journal_shutdown(void) {}

int journal_print(passible_log_level lvl, const char *jsonl) {
  (void)lvl;
  fprintf(stderr, "[journald-unavailable] %s", jsonl);
  return EXIT_OK;
}
#endif
