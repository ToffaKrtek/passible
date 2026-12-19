#include "bpf/event.h"
#include "types.h"
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#define MAX_TRUSTED_PROCESSES 32
#define COMM_MAX_LEN 64

static char trusted_processes[MAX_TRUSTED_PROCESSES][COMM_MAX_LEN];
static size_t trusted_processes_len = 0;
static int is_initialized = 0;

int procfilter_init(passible_config *conf) {
  if (!conf || is_initialized)
    return EXIT_WITH_ERROR;

  if (conf->detection.trusted_processes_len > 0 &&
      conf->detection.trusted_processes) {
    size_t count = conf->detection.trusted_processes_len;
    if (count > MAX_TRUSTED_PROCESSES) {
      count = MAX_TRUSTED_PROCESSES;
    }
    for (size_t i = 0; i < count; i++) {
      if (!conf->detection.trusted_processes[i])
        continue;
      strncpy(trusted_processes[trusted_processes_len],
              conf->detection.trusted_processes[i], COMM_MAX_LEN - 1);
      trusted_processes[trusted_processes_len][COMM_MAX_LEN - 1] = '\0';
      trusted_processes_len++;
    }
  }
  is_initialized = 1;
  return EXIT_OK;
}

static int starts_with(const char *a, const char *b) {
  size_t min_len = strlen(a);
  size_t b_len = strlen(b);
  if (b_len < min_len)
    min_len = b_len;
  if (strncmp(a, b, min_len) == 0)
    return 1;
  return 0;
}

int procfilter_filter(const struct passible_event *e) {
  for (size_t i = 0; i < trusted_processes_len; i++) {
    if (starts_with(trusted_processes[i], e->comm))
      return 0;
  }
  return 1;
}

void procfilter_shutdown(void) {
  trusted_processes_len = 0;
  is_initialized = 0;
}
