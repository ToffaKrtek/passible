#ifndef TYPES
#define TYPES

#include <stddef.h>
#define EXIT_WITH_ERROR -1
#define EXIT_OK 0
#define EXIT_FAIL 1

#define PASSIBLE_VERSION "0.1.0"
#define PASSIBLE_BUILD_COMMIT "TODO"

typedef enum {
  PASSIBLE_LOG_LEVEL_ERROR = 0,
  PASSIBLE_LOG_LEVEL_WARNING = 1,
  PASSIBLE_LOG_LEVEL_INFO = 2,
  PASSIBLE_LOG_LEVEL_DEBUG = 3,
} passible_log_level;

typedef enum {
  PASSIBLE_DETECT_NONE = 0,
  PASSIBLE_DETECT_SUSPICIOUS_PORT,
  PASSIBLE_DETECT_HEARTBEAT,
  PASSIBLE_DETECT_ENTROPY,
  PASSIBLE_DETECT_MINING_POOL_PORT,
  PASSIBLE_DETECT_LONG_LIVED,
  PASSIBLE_DETECT_DNS_TUNNELING,
  PASSIBLE_DETECT_TYPE__MAX
} passible_detect_kind_t;

typedef enum {
  PASSIBLE_LOG_FILE = 0,
  PASSIBLE_LOG_JOURNALD = 1,
  PASSIBLE_LOG_STDERR = 2,
  PASSIBLE_LOG_NULL = 3,
} passible_log_target;

typedef struct {
  int ignore_localhost;
  int ignore_private_networks;
  int ignore_public_dns;
  char **ignore_destinations; // NULL-terminated array
  size_t ignore_destinations_len;
} passible_network_config;

typedef struct {
  char **trusted_processes;
  size_t trusted_processes_len;
  int *suspicious_ports;
  size_t suspicious_ports_len;
  int min_heartbeat_interval_sec;
  int heartbeat_jitter_pct;
  int heartbeat_min_repeats;
  int enable_entropy_check;
  int max_entropy;
  //TODO::add to parse config (config.c)
  int enable_mining_pool_check;
  int *mining_pool_ports;
  size_t mining_pool_ports_len;
  int enable_long_lived_check;
  int long_lived_min_duration_sec;
  int long_lived_min_events;
  int enable_dns_tunneling_check;
  int dns_tunnel_min_queries;
  int dns_tunnel_window_sec;
  int capture_payload;
} passible_detection_config;

typedef struct {
  int enabled;
  int port;
} passible_prometheus_config;


typedef struct {
  passible_log_target log_target;
  char *log_file;
  passible_log_level log_level; // 0=error, 1=warning, 2=info, 3=debug
  int log_max_size_mb;          // 0 = без ограничения размера
  int log_max_files;            // число архивов при ротации
  passible_network_config network;
  passible_detection_config detection;
  passible_prometheus_config prometheus;
} passible_config;

#endif // !TYPES
