#include "test_framework.h"
#include "bpf/event.h"
#include "config.h"
#include "procfilter.h"
#include <sys/socket.h>
#include "types.h"
#include <stdlib.h>
#include <string.h>

static char **dup_list(const char **src, size_t count) {
  char **arr = calloc(count, sizeof(char *));
  for (size_t i = 0; i < count; i++)
    arr[i] = strdup(src[i]);
  return arr;
}

static struct passible_event event_with_comm(const char *comm) {
  struct passible_event e;
  memset(&e, 0, sizeof(e));
  e.schema_version = PASSIBLE_EVENT_SCHEMA_VERSION;
  e.family = AF_INET;
  e.proto = 6;
  e.pid = 1;
  snprintf(e.comm, sizeof(e.comm), "%s", comm);
  return e;
}

static void test_exact_match_only(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  const char *trusted[] = {"nginx", "sshd"};
  cfg.detection.trusted_processes = dup_list(trusted, 2);
  cfg.detection.trusted_processes_len = 2;
  CHECK_INT(EXIT_OK, procfilter_init(&cfg));

  struct passible_event exact = event_with_comm("nginx");
  CHECK_INT(0, procfilter_filter(&exact));

  /* Регрессия из #44: префиксное сравнение пропускало "nginx-helper". */
  struct passible_event prefix = event_with_comm("nginx-helper");
  CHECK_INT(1, procfilter_filter(&prefix));
  struct passible_event shortname = event_with_comm("ngi");
  CHECK_INT(1, procfilter_filter(&shortname));
  struct passible_event other = event_with_comm("sshd");
  CHECK_INT(0, procfilter_filter(&other));

  procfilter_shutdown();
  config_free(&cfg);
}

static void test_empty_list_passes_all(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  CHECK_INT(EXIT_OK, procfilter_init(&cfg));
  struct passible_event e = event_with_comm("xmrig");
  CHECK_INT(1, procfilter_filter(&e));
  procfilter_shutdown();
}

int run_procfilter_tests(void) {
  int before = tf_failures;
  TF_SUITE(test_exact_match_only);
  TF_SUITE(test_empty_list_passes_all);
  return tf_failures - before;
}