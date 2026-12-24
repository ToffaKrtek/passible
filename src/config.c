#include "config.h"
#include "bpf/event.h"
#include "error.h"
#include "log_level.h"
#include "types.h"
#include <ctype.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <yaml.h>

const char *DEFAULT_LOG_FILE = "/var/log/passible.log";
const char *DEFAULT_CONFIG_FILE = "/etc/passible/conf.yml";

static int get_log_target(const char *target) {
  if (!target)
    return PASSIBLE_LOG_STDERR;
  if (strcmp(target, "stderr") == 0)
    return PASSIBLE_LOG_STDERR;
  if (strcmp(target, "file") == 0)
    return PASSIBLE_LOG_FILE;
  if (strcmp(target, "journald") == 0)
    return PASSIBLE_LOG_JOURNALD;
  if (strcmp(target, "null") == 0)
    return PASSIBLE_LOG_NULL;

  char *end = NULL;
  errno = 0;
  long num = strtol(target, &end, 10);
  if (errno == 0 && end != target && *end == '\0') {
    switch (num) {
    case 3:
      return PASSIBLE_LOG_NULL;
    case 2:
      return PASSIBLE_LOG_STDERR;
    case 1:
      return PASSIBLE_LOG_JOURNALD;
    case 0:
      return PASSIBLE_LOG_FILE;
    }
  }
  return PASSIBLE_LOG_STDERR;
}

/* Возвращает указатель на строковое значение скаляра или NULL. */
static const char *scalar_str(yaml_node_t *node) {
  if (!node || node->type != YAML_SCALAR_NODE)
    return NULL;
  return (const char *)node->data.scalar.value;
}

/* true/1/yes/on -> 1; false/0/no/off -> 0. Возвращает 1 при успехе. */
static int parse_bool(const char *s, int *out) {
  if (!s || !out)
    return 0;
  if (strcmp(s, "1") == 0 || strcasecmp(s, "true") == 0 ||
      strcasecmp(s, "yes") == 0 || strcasecmp(s, "on") == 0) {
    *out = 1;
    return 1;
  }
  if (strcmp(s, "0") == 0 || strcasecmp(s, "false") == 0 ||
      strcasecmp(s, "no") == 0 || strcasecmp(s, "off") == 0) {
    *out = 0;
    return 1;
  }
  return 0;
}

static int parse_bool_node(yaml_node_t *node, int *out) {
  return parse_bool(scalar_str(node), out);
}

static int parse_int_node(yaml_node_t *node, int *out) {
  const char *s = scalar_str(node);
  if (!s)
    return 0;
  *out = atoi(s);
  return 1;
}

/* Парсит YAML-последовательность строк в NULL-terminated массив. */
static int parse_string_list(yaml_document_t *doc, yaml_node_t *seq,
                             char ***out_arr, size_t *out_len) {
  if (!seq || seq->type != YAML_SEQUENCE_NODE)
    return EXIT_OK;
  size_t count =
      seq->data.sequence.items.top - seq->data.sequence.items.start;
  if (count == 0) {
    *out_len = 0;
    return EXIT_OK;
  }
  char **arr = calloc(count, sizeof(char *));
  if (!arr)
    return EXIT_WITH_ERROR;
  size_t index = 0;
  for (yaml_node_item_t *item = seq->data.sequence.items.start;
       item < seq->data.sequence.items.top; item++, index++) {
    yaml_node_t *node = yaml_document_get_node(doc, *item);
    const char *s = scalar_str(node);
    if (!s)
      continue;
    char *copy = strdup(s);
    if (!copy) {
      for (size_t j = 0; j < index; j++)
        free(arr[j]);
      free(arr);
      return EXIT_WITH_ERROR;
    }
    arr[index] = copy;
  }
  *out_arr = arr;
  *out_len = count;
  return EXIT_OK;
}

/* Парсит YAML-последовательность целых в массив int. */
static int parse_int_list(yaml_document_t *doc, yaml_node_t *seq, int **out_arr,
                          size_t *out_len) {
  if (!seq || seq->type != YAML_SEQUENCE_NODE)
    return EXIT_OK;
  size_t count =
      seq->data.sequence.items.top - seq->data.sequence.items.start;
  if (count == 0) {
    *out_len = 0;
    return EXIT_OK;
  }
  int *arr = calloc(count, sizeof(int));
  if (!arr)
    return EXIT_WITH_ERROR;
  size_t index = 0;
  for (yaml_node_item_t *item = seq->data.sequence.items.start;
       item < seq->data.sequence.items.top; item++, index++) {
    yaml_node_t *node = yaml_document_get_node(doc, *item);
    const char *s = scalar_str(node);
    if (!s)
      continue;
    arr[index] = atoi(s);
  }
  *out_arr = arr;
  *out_len = count;
  return EXIT_OK;
}

static void parse_network_block(yaml_document_t *doc, yaml_node_t *block,
                                passible_config *out) {
  for (yaml_node_pair_t *pair = block->data.mapping.pairs.start;
       pair < block->data.mapping.pairs.top; pair++) {
    yaml_node_t *key = yaml_document_get_node(doc, pair->key);
    yaml_node_t *val = yaml_document_get_node(doc, pair->value);
    const char *k = scalar_str(key);
    if (!k)
      continue;
    if (strcmp(k, "ignore_localhost") == 0) {
      parse_bool_node(val, &out->network.ignore_localhost);
    } else if (strcmp(k, "ignore_private_networks") == 0) {
      parse_bool_node(val, &out->network.ignore_private_networks);
    } else if (strcmp(k, "ignore_public_dns") == 0) {
      parse_bool_node(val, &out->network.ignore_public_dns);
    } else if (strcmp(k, "ignore_destinations") == 0) {
      if (parse_string_list(doc, val, &out->network.ignore_destinations,
                            &out->network.ignore_destinations_len) != EXIT_OK)
        out->network.ignore_destinations = NULL;
    }
  }
}

static void parse_detection_block(yaml_document_t *doc, yaml_node_t *block,
                                  passible_config *out) {
  for (yaml_node_pair_t *pair = block->data.mapping.pairs.start;
       pair < block->data.mapping.pairs.top; pair++) {
    yaml_node_t *key = yaml_document_get_node(doc, pair->key);
    yaml_node_t *val = yaml_document_get_node(doc, pair->value);
    const char *k = scalar_str(key);
    if (!k)
      continue;
    if (strcmp(k, "trusted_processes") == 0) {
      if (parse_string_list(doc, val, &out->detection.trusted_processes,
                            &out->detection.trusted_processes_len) != EXIT_OK)
        out->detection.trusted_processes = NULL;
    } else if (strcmp(k, "suspicious_ports") == 0) {
      if (parse_int_list(doc, val, &out->detection.suspicious_ports,
                         &out->detection.suspicious_ports_len) != EXIT_OK)
        out->detection.suspicious_ports = NULL;
    } else if (strcmp(k, "min_heartbeat_interval_sec") == 0) {
      parse_int_node(val, &out->detection.min_heartbeat_interval_sec);
    } else if (strcmp(k, "heartbeat_jitter_pct") == 0) {
      parse_int_node(val, &out->detection.heartbeat_jitter_pct);
    } else if (strcmp(k, "heartbeat_min_repeats") == 0) {
      parse_int_node(val, &out->detection.heartbeat_min_repeats);
    } else if (strcmp(k, "enable_entropy_check") == 0) {
      parse_bool_node(val, &out->detection.enable_entropy_check);
    } else if (strcmp(k, "max_entropy") == 0) {
      parse_int_node(val, &out->detection.max_entropy);
    } else if (strcmp(k, "enable_mining_pool_check") == 0) {
      parse_bool_node(val, &out->detection.enable_mining_pool_check);
    } else if (strcmp(k, "mining_pool_ports") == 0) {
      if (parse_int_list(doc, val, &out->detection.mining_pool_ports,
                         &out->detection.mining_pool_ports_len) != EXIT_OK)
        out->detection.mining_pool_ports = NULL;
    } else if (strcmp(k, "enable_long_lived_check") == 0) {
      parse_bool_node(val, &out->detection.enable_long_lived_check);
    } else if (strcmp(k, "long_lived_min_duration_sec") == 0) {
      parse_int_node(val, &out->detection.long_lived_min_duration_sec);
    } else if (strcmp(k, "long_lived_min_events") == 0) {
      parse_int_node(val, &out->detection.long_lived_min_events);
    } else if (strcmp(k, "enable_dns_tunneling_check") == 0) {
      parse_bool_node(val, &out->detection.enable_dns_tunneling_check);
    } else if (strcmp(k, "dns_tunnel_min_queries") == 0) {
      parse_int_node(val, &out->detection.dns_tunnel_min_queries);
    } else if (strcmp(k, "dns_tunnel_window_sec") == 0) {
      parse_int_node(val, &out->detection.dns_tunnel_window_sec);
    } else if (strcmp(k, "capture_payload") == 0) {
      parse_bool_node(val, &out->detection.capture_payload);
    }
  }
}

static void parse_prometheus_block(yaml_document_t *doc, yaml_node_t *block,
                                   passible_config *out) {
  for (yaml_node_pair_t *pair = block->data.mapping.pairs.start;
       pair < block->data.mapping.pairs.top; pair++) {
    yaml_node_t *key = yaml_document_get_node(doc, pair->key);
    yaml_node_t *val = yaml_document_get_node(doc, pair->value);
    const char *k = scalar_str(key);
    if (!k)
      continue;
    if (strcmp(k, "enabled") == 0) {
      parse_bool_node(val, &out->prometheus.enabled);
    } else if (strcmp(k, "port") == 0) {
      parse_int_node(val, &out->prometheus.port);
    }
  }
}

/* Проверяет согласованность значений; печатает диагностику и возвращает 0,
 * если конфиг непригоден к работе. */
static int validate_config(const passible_config *cfg) {
  int ok = 1;

  if (cfg->log_target == PASSIBLE_LOG_FILE &&
      (!cfg->log_file || cfg->log_file[0] == '\0')) {
    passible_err("log_target: file требует непустой log_file.");
    ok = 0;
  }
  if (cfg->log_max_size_mb < 0 || cfg->log_max_files < 0) {
    passible_err("log_max_size_mb/log_max_files должны быть >= 0.");
    ok = 0;
  }

  if (cfg->prometheus.enabled) {
    if (cfg->prometheus.port <= 0 || cfg->prometheus.port > 65535) {
      passible_err("prometheus.enabled: true, но port = %d вне диапазона "
                   "1..65535.",
                   cfg->prometheus.port);
      passible_hint("укажите prometheus.port, например 9090.");
      ok = 0;
    }
  }

  for (size_t i = 0; i < cfg->detection.suspicious_ports_len; i++) {
    int p = cfg->detection.suspicious_ports[i];
    if (p <= 0 || p > 65535) {
      passible_err("detection.suspicious_ports[%zu] = %d вне диапазона 1..65535.",
                   i, p);
      ok = 0;
    }
  }
  for (size_t i = 0; i < cfg->detection.mining_pool_ports_len; i++) {
    int p = cfg->detection.mining_pool_ports[i];
    if (p <= 0 || p > 65535) {
      passible_err("detection.mining_pool_ports[%zu] = %d вне диапазона "
                   "1..65535.",
                   i, p);
      ok = 0;
    }
  }

  if (cfg->detection.min_heartbeat_interval_sec < 0) {
    passible_err("min_heartbeat_interval_sec должен быть >= 0.");
    ok = 0;
  }
  if (cfg->detection.heartbeat_jitter_pct < 0 ||
      cfg->detection.heartbeat_jitter_pct > 100) {
    passible_err("heartbeat_jitter_pct = %d вне диапазона 0..100.",
                 cfg->detection.heartbeat_jitter_pct);
    ok = 0;
  }
  if (cfg->detection.heartbeat_min_repeats < 1) {
    passible_err("heartbeat_min_repeats должен быть >= 1.");
    ok = 0;
  }
  /* log2(MAX_PAYLOAD) = 7 бит — больше не бывает при capture_payload. */
  if (cfg->detection.max_entropy > 8) {
    passible_warn("max_entropy = %d недостижим: payload ограничен %d байт "
                  "(максимум 7 бит), порог будет фактически 7.",
                  cfg->detection.max_entropy, MAX_PAYLOAD);
  }
  if (cfg->detection.enable_entropy_check && !cfg->detection.capture_payload) {
    passible_warn("enable_entropy_check: true при capture_payload: false — "
                  "энтропия payload не вычисляется.");
  }

  return ok;
}

int config_load(const char *path, passible_config *out) {
  if (!path || !out)
    return EXIT_WITH_ERROR;
  FILE *fh = fopen(path, "r");
  if (fh == NULL) {
    int err = errno;
    passible_err("не удалось открыть конфиг '%s': %s.", path,
                 passible_strerror(err));
    if (err == ENOENT)
      passible_hint("укажите путь через -c <path> или скопируйте пример: "
                    "sudo install -Dm644 etc/passible/conf.yml.example "
                    "/etc/passible/conf.yml");
    return EXIT_WITH_ERROR;
  }

  yaml_parser_t parser;
  yaml_document_t document;
  int parser_initialized = 0;
  int document_loaded = 0;
  int rc = EXIT_WITH_ERROR;

  if (!yaml_parser_initialize(&parser)) {
    fclose(fh);
    passible_err("не удалось инициализировать YAML-парсер.");
    return EXIT_WITH_ERROR;
  }
  parser_initialized = 1;
  yaml_parser_set_input_file(&parser, fh);
  if (yaml_parser_load(&parser, &document) != 1) {
    passible_err("синтаксическая ошибка в конфиге '%s': %s (строка %d).", path,
                 parser.problem ? parser.problem : "неизвестная ошибка",
                 parser.problem_mark.line + 1);
    goto cleanup;
  }
  document_loaded = 1;

  yaml_node_t *root = yaml_document_get_root_node(&document);
  if (!root || root->type != YAML_MAPPING_NODE) {
    passible_err("в конфиге '%s' ожидался YAML-словарь верхнего уровня.",
                 path);
    passible_hint("пустой файл допустим: используйте встроенные значения по "
                  "умолчанию или скопируйте etc/passible/conf.yml.example.");
    goto cleanup;
  }

  memset(out, 0, sizeof(*out));
  out->log_file = strdup(DEFAULT_LOG_FILE);
  if (!out->log_file)
    goto cleanup;
  out->log_level = PASSIBLE_LOG_LEVEL_ERROR;
  out->log_target = PASSIBLE_LOG_STDERR;
  out->log_max_size_mb = 100;
  out->log_max_files = 5;
  out->network.ignore_localhost = 1;
  out->network.ignore_private_networks = 1;
  out->detection.min_heartbeat_interval_sec = 20;
  out->detection.heartbeat_jitter_pct = 20;
  out->detection.heartbeat_min_repeats = 3;
  out->detection.enable_entropy_check = 1;
  out->detection.enable_mining_pool_check = 1;
  out->detection.long_lived_min_duration_sec = 300;
  out->detection.long_lived_min_events = 10;
  out->detection.dns_tunnel_min_queries = 50;
  out->detection.dns_tunnel_window_sec = 60;
  out->detection.capture_payload = 0;
  out->prometheus.enabled = 0;
  out->prometheus.port = 0;

  for (yaml_node_pair_t *pair = root->data.mapping.pairs.start;
       pair < root->data.mapping.pairs.top; pair++) {
    yaml_node_t *key_node = yaml_document_get_node(&document, pair->key);
    yaml_node_t *value_node = yaml_document_get_node(&document, pair->value);
    const char *key = scalar_str(key_node);
    if (!key)
      continue;

    if (value_node->type == YAML_MAPPING_NODE) {
      if (strcmp(key, "network") == 0) {
        parse_network_block(&document, value_node, out);
      } else if (strcmp(key, "detection") == 0) {
        parse_detection_block(&document, value_node, out);
      } else if (strcmp(key, "prometheus") == 0) {
        parse_prometheus_block(&document, value_node, out);
      }
    } else if (value_node->type == YAML_SCALAR_NODE) {
      const char *s = scalar_str(value_node);
      if (!s)
        continue;
      if (strcmp(key, "log_file") == 0) {
        char *copy = strdup(s);
        if (!copy) {
          config_free(out);
          goto cleanup;
        }
        free(out->log_file);
        out->log_file = copy;
      } else if (strcmp(key, "log_level") == 0) {
        out->log_level = get_log_level((char *)s);
      } else if (strcmp(key, "log_target") == 0) {
        out->log_target = get_log_target(s);
      } else if (strcmp(key, "log_max_size_mb") == 0) {
        int v = 0;
        if (parse_int_node(value_node, &v) && v >= 0)
          out->log_max_size_mb = v;
      } else if (strcmp(key, "log_max_files") == 0) {
        int v = 0;
        if (parse_int_node(value_node, &v) && v >= 0 && v <= 1024)
          out->log_max_files = v;
      }
    }
  }

  if (!validate_config(out))
    goto cleanup;

  rc = EXIT_OK;

cleanup:
  if (document_loaded)
    yaml_document_delete(&document);
  if (parser_initialized)
    yaml_parser_delete(&parser);
  fclose(fh);
  return rc;
}

void config_free(passible_config *cfg) {
  if (!cfg)
    return;
  free(cfg->log_file);
  if (cfg->network.ignore_destinations) {
    for (size_t i = 0; i < cfg->network.ignore_destinations_len; i++)
      free(cfg->network.ignore_destinations[i]);
    free(cfg->network.ignore_destinations);
  }
  if (cfg->detection.trusted_processes) {
    for (size_t i = 0; i < cfg->detection.trusted_processes_len; i++)
      free(cfg->detection.trusted_processes[i]);
    free(cfg->detection.trusted_processes);
  }
  free(cfg->detection.suspicious_ports);
  free(cfg->detection.mining_pool_ports);
  memset(cfg, 0, sizeof(*cfg));
}

void print_config(passible_config *conf) {
  fprintf(stderr, "Log file: %s\n", conf->log_file ? conf->log_file : "(null)");
  fprintf(stderr, "Log level: %d\n", (int)conf->log_level);
  fprintf(stderr, "Log target: %d\n", (int)conf->log_target);
  fprintf(stderr, "Log max size: %d(MB), max files: %d\n",
          conf->log_max_size_mb, conf->log_max_files);

  // NETWORK
  fprintf(stderr, "Network:\n");
  fprintf(stderr, "  Ignore localhost: %d\n", conf->network.ignore_localhost);
  fprintf(stderr, "  Ignore private networks: %d\n",
          conf->network.ignore_private_networks);
  fprintf(stderr, "  Ignore public dns: %d\n", conf->network.ignore_public_dns);
  fprintf(stderr, "  Ignore destinations:\n");
  for (size_t i = 0; i < conf->network.ignore_destinations_len; i++) {
    char *dest = conf->network.ignore_destinations[i];
    fprintf(stderr, "    - %s\n", dest ? dest : "(null)");
  }
  // DETECTION
  fprintf(stderr, "Detection:\n");
  fprintf(stderr, "  Min heartbeat interval: %d(sec)\n",
          conf->detection.min_heartbeat_interval_sec);
  fprintf(stderr, "  Jitter heartbeat pct: %d(sec)\n",
          conf->detection.heartbeat_jitter_pct);
  fprintf(stderr, "  Min heartbeat repeats: %d(sec)\n",
          conf->detection.heartbeat_min_repeats);
  fprintf(stderr, "  Enable entropy check: %d\n",
          (int)conf->detection.enable_entropy_check);
  fprintf(stderr, "  Max entropy: %d\n",
          (int)conf->detection.max_entropy);
  fprintf(stderr, "  Trusted processes:\n");
  for (size_t i = 0; i < conf->detection.trusted_processes_len; i++) {
    char *dest = conf->detection.trusted_processes[i];
    fprintf(stderr, "    - %s\n", dest ? dest : "(null)");
  }
  fprintf(stderr, "  Suspicious ports:\n");
  for (size_t i = 0; i < conf->detection.suspicious_ports_len; i++) {
    fprintf(stderr, "    - %d\n", (int)conf->detection.suspicious_ports[i]);
  }
  // PROMETHEUS
  fprintf(stderr, "Prometheus:\n");
  fprintf(stderr, "  Enabled: %d\n", (int)conf->prometheus.enabled);
  fprintf(stderr, "  Port: %d\n", (int)conf->prometheus.port);
}
