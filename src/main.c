#include "bpf_loader.h"
#include "config.h"
#include "logging.h"
#include "types.h"
#include <getopt.h>
#include <stdio.h>

#define APP_VERSION "0.1.0"

static void print_usage(const char *prog_name) {
  printf("Usage: %s [OPTIONS]\n"
         "Options:\n"
         "  -c, --config <path> Path to configuration file (default: %s)\n"
         "  -l, --logpath <path> Path to log file (default: %s)\n"
         "  -h, --help  Show this help message and exit\n"
         "  -v, --version Show version information\n",
         prog_name, DEFAULT_CONFIG_FILE, DEFAULT_LOG_FILE);
}

int main(int argc, char *argv[]) {
  const char *config_path = DEFAULT_CONFIG_FILE;
  const char *log_path = DEFAULT_LOG_FILE;
  int opt;
  static struct option long_options[] = {{"config", required_argument, 0, 'c'},
                                         {"logpath", required_argument, 0, 'l'},
                                         {"help", no_argument, 0, 'h'},
                                         {"version", no_argument, 0, 'v'},
                                         {0, 0, 0, 0}};
  while ((opt = getopt_long(argc, argv, "c:l:hv", long_options, NULL)) != -1) {
    switch (opt) {
    case 'c':
      config_path = optarg;
      break;
    case 'l':
      log_path = optarg;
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
  // TODO:: init loger (open file/join to journald)
  logging_init(config_path, log_path); // TEST
  // logging_alert("{\"test\" : true}");     // TEST

  // TODO:: load conf.yml + optional flag '-c'
  // passible_config conf;
  // config_load("conf.yml", &conf);
  // print_config(&conf);
  // config_free(&conf);

  // TODO:: load eBPF-app by skeleton
  if (bpf_loader_init() != 0) {
    return EXIT_FAIL;
  }
  printf("passible starting...");
  bpf_loader_start_event_loop();
  // TODO:: SIGINT/SIGTERM -> correctly upload BPF and exit
  // TODO:: loop for ring buffer:
  //               a. PID -> proc name
  //               b. Check whitelist (IP, port, proc)
  //               c. if not exclude -> check in detector
  //               d. if detector triggered -> write to log
  // TODO:: check activate prometheus (run http-server on other thread)

  // BREAK
  bpf_loader_destroy();
  logging_shutdown(); // TEST
  return EXIT_OK;
}
