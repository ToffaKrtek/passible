#include "bpf_loader.h"
#include "config.h"
#include "detector.h"
#include "error.h"
#include "logging.h"
#include "metrics.h"
#include "netfilter.h"
#include "procfilter.h"
#include "server.h"
#include "types.h"
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <string.h>

#define APP_VERSION PASSIBLE_VERSION

static void print_usage(const char *prog_name) {
  printf("Usage: %s [OPTIONS]\n"
         "Options:\n"
         "  -c, --config <path> Path to configuration file (default: %s)\n"
         "  -l, --logpath <path> Path to log file (default: %s)\n"
         "  -d, --debug  Show debug output (log_level=debug, dump config)\n"
         "  -h, --help  Show this help message and exit\n"
         "  -v, --version Show version information\n"
         "\n"
         "Exit codes:\n"
         "  0 success, 2 bad usage, 3 bad config, 4 I/O error (log/port),\n"
         "  5 not enough privileges, 6 kernel/BTF/eBPF problem, 7 internal\n",
         prog_name, DEFAULT_CONFIG_FILE, DEFAULT_LOG_FILE);
}

int main(int argc, char *argv[]) {
  const char *config_path = DEFAULT_CONFIG_FILE;
  const char *log_path = NULL;
  int log_path_set = 0;
  int opt;
  int is_debug = 0;
  static struct option long_options[] = {{"config", required_argument, 0, 'c'},
                                         {"logpath", required_argument, 0, 'l'},
                                         {"debug", no_argument, 0, 'd'},
                                         {"help", no_argument, 0, 'h'},
                                         {"version", no_argument, 0, 'v'},
                                         {0, 0, 0, 0}};
  while ((opt = getopt_long(argc, argv, "c:l:dhv", long_options, NULL)) != -1) {
    switch (opt) {
    case 'c':
      config_path = optarg;
      break;
    case 'l':
      log_path = optarg;
      log_path_set = 1;
      break;
    case 'd':
      is_debug = 1;
      break;
    case 'h':
      print_usage(argv[0]);
      return PASSIBLE_EXIT_OK;
    case 'v':
      printf("passible %s\n", APP_VERSION);
      return PASSIBLE_EXIT_OK;
    case '?':
    default:
      print_usage(argv[0]);
      return PASSIBLE_EXIT_USAGE;
    }
  }

  passible_config conf;
  if (config_load(config_path, &conf) != EXIT_OK) {
    passible_hint("проверьте синтаксис: yamllint %s (или passible -d %s).",
                  config_path, config_path);
    return PASSIBLE_EXIT_CONFIG;
  }
  if (is_debug) {
    print_config(&conf);
    conf.log_level = PASSIBLE_LOG_LEVEL_DEBUG;
  }

  int logging_inited = 0;
  int netfilter_inited = 0;
  int procfilter_inited = 0;
  int detector_inited = 0;
  int bpf_inited = 0;
  int server_inited = 0;
  int status = PASSIBLE_EXIT_INTERNAL;

  const char *effective_log_path = log_path_set ? log_path : conf.log_file;

  errno = 0;
  if (logging_init(&conf, effective_log_path) != EXIT_OK) {
    status = PASSIBLE_EXIT_IO;
    goto cleanup;
  }
  logging_inited = 1;

  if (netfilter_init(&conf) != EXIT_OK) {
    passible_err("не удалось инициализировать сетевые фильтры.");
    passible_hint("проверьте секцию network: невалидный CIDR в "
                  "ignore_destinations роняет запуск.");
    status = PASSIBLE_EXIT_CONFIG;
    goto cleanup;
  }
  netfilter_inited = 1;

  if (procfilter_init(&conf) != EXIT_OK) {
    passible_err("не удалось инициализировать фильтр процессов.");
    status = PASSIBLE_EXIT_CONFIG;
    goto cleanup;
  }
  procfilter_inited = 1;

  if (detector_init(&conf) != EXIT_OK) {
    passible_err("не удалось инициализировать детектор аномалий.");
    passible_hint("проверьте секцию detection: ports, интервалы, пороги.");
    status = PASSIBLE_EXIT_CONFIG;
    goto cleanup;
  }
  detector_inited = 1;
  metrics_init();

  /* Ядро/BTF/capabilities проверяем до загрузки программы — иначе
   * libbpf печатает непрозрачный EINVAL. */
  bpf_loader_libbpf_setup();
  status = passible_check_bpf_env();
  if (status != PASSIBLE_EXIT_OK)
    goto cleanup;

  if (bpf_loader_init(&conf) != EXIT_OK) {
    status = PASSIBLE_EXIT_BPF;
    goto cleanup;
  }
  bpf_inited = 1;

  if (server_init(&conf, 0) != EXIT_OK) {
    status = PASSIBLE_EXIT_IO;
    goto cleanup;
  }
  server_inited = 1;

  status = bpf_loader_start_event_loop();

cleanup:
  if (server_inited)
    server_shutdown();
  if (bpf_inited)
    bpf_loader_destroy();
  if (logging_inited) {
    logging_flush();
    logging_shutdown();
  }
  if (detector_inited)
    detector_shutdown();
  if (netfilter_inited)
    netfilter_shutdown();
  if (procfilter_inited)
    procfilter_shutdown();
  config_free(&conf);
  return status;
}
