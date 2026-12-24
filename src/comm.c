#include "comm.h"
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static const int MAX_PATH_LEN = 64;

int resolve_proc_name(int pid, char *buf, size_t buf_size) {
  if (!buf || buf_size == 0)
    return -1;
  char path[MAX_PATH_LEN];
  snprintf(path, sizeof(path), "/proc/%d/comm", pid);

  FILE *fp = fopen(path, "r");
  if (!fp)
    return -1;

  if (!fgets(buf, buf_size, fp)) {
    fclose(fp);
    return -1;
  }
  fclose(fp);
  size_t len = strnlen(buf, buf_size);
  if (len > 0 && buf[len - 1] == '\n')
    buf[len - 1] = '\0';
  return 0;
}
