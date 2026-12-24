#include "bpf_loader.h"
#include "config.h"
#include "detector.h"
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

#define APP_VERSION "0.1.0"

static void print_usage(const char *prog_name) {
  printf("Usage: %s [OPTIONS]\n"
         "Options:\n"
         "  -c, --config <path> Path to configuration file (default: %s)\n"
         "  -l, --logpath <path> Path to log file (default: %s)\n"
         "  -d, --debug  Show debug output\n"
         "  -h, --help  Show this help message and exit\n"
         "  -v, --version Show version information\n",
         prog_name, DEFAULT_CONFIG_FILE, DEFAULT_LOG_FILE);
}

int main(int argc, char *argv[]) {
  const char *config_path = DEFAULT_CONFIG_FILE;
  const char *log_path = DEFAULT_LOG_FILE;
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
      return EXIT_OK;
    case 'v':
      printf("passible version %s\n", APP_VERSION);
      return EXIT_OK;
    case '?':
    default:
      print_usage(argv[0]);
      return EXIT_FAIL;
    }
  }

  passible_config conf;
  if (config_load(config_path, &conf) != EXIT_OK) {
    fprintf(stderr, "passible: failed to load config '%s'\n", config_path);
    return EXIT_FAIL;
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
  int status = EXIT_FAIL;

  const char *effective_log_path = log_path_set ? log_path : conf.log_file;
  errno = 0;
  if (logging_init(&conf, effective_log_path) != EXIT_OK) {
    int log_err = errno;
    fprintf(stderr, "passible: failed to initialize logging (%s): %s\n",
            effective_log_path ? effective_log_path : "(null)",
            log_err ? strerror(log_err) : "unknown error");
    if (log_err == EACCES || log_err == EPERM) {
      fprintf(stderr,
              "passible: hint: check permissions on the log file; a file "
              "created by another user in /tmp cannot be opened by root "
              "(fs.protected_regular). Remove it or use /var/log.\n");
    }
    goto cleanup;
  }
  logging_inited = 1;

  if (netfilter_init(&conf) != EXIT_OK) {
    fprintf(stderr, "passible: failed to initialize netfilter\n");
    goto cleanup;
  }
  netfilter_inited = 1;

  if (procfilter_init(&conf) != EXIT_OK) {
    fprintf(stderr, "passible: failed to initialize procfilter\n");
    goto cleanup;
  }
  procfilter_inited = 1;

  if (detector_init(&conf) != EXIT_OK) {
    fprintf(stderr, "passible: failed to initialize detector\n");
    goto cleanup;
  }
  detector_inited = 1;
  metrics_init();

  if (bpf_loader_init(&conf) != EXIT_OK) {
    goto cleanup;
  }
  bpf_inited = 1;

  if (server_init(&conf, 0) != EXIT_OK) {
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
