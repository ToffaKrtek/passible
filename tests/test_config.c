#include "config.h"
#include "test_framework.h"
#include "types.h"
#include <string.h>

/* Загружает конфиг из временного файла с данным содержимым.
 * cfg обязан быть инициализирован нулями: config_free безопасен только
 * для структуры, инициализированности config_load или нулями. */
static int load_str(const char *content, passible_config *out) {
  char path[sizeof("/tmp/passible_test_XXXXXX.yml")];
  tf_tmp_path(path, sizeof(path), ".yml");
  tf_write_file(path, content);
  int rc = config_load(path, out);
  tf_remove_file(path);
  return rc;
}

static void test_missing_file(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  CHECK(config_load("/nonexistent/passible_conf.yml", &cfg) != EXIT_OK);
  config_free(&cfg);
}

static void test_defaults_without_sections(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  CHECK_INT(EXIT_OK, load_str("log_level: info\n", &cfg));
  CHECK_INT(PASSIBLE_LOG_LEVEL_INFO, (int)cfg.log_level);
  CHECK_INT(PASSIBLE_LOG_STDERR, (int)cfg.log_target);
  CHECK_INT(1, cfg.network.ignore_localhost);
  CHECK_INT(1, cfg.network.ignore_private_networks);
  CHECK_INT(20, cfg.detection.min_heartbeat_interval_sec);
  CHECK_INT(3, cfg.detection.heartbeat_min_repeats);
  CHECK_INT(1, cfg.detection.enable_mining_pool_check);
  CHECK_INT(0, cfg.detection.capture_payload);
  CHECK_INT(0, cfg.prometheus.enabled);
  CHECK_INT(100, cfg.log_max_size_mb);
  CHECK_INT(5, cfg.log_max_files);
  config_free(&cfg);
}

static void test_parse_bool_variants(void) {
  tf_begin(__func__);
  static const char *truthy[] = {"true", "yes", "on", "1"};
  static const char *falsy[] = {"false", "no", "off", "0"};

  for (size_t i = 0; i < 4; i++) {
    char yaml[128];
    passible_config cfg = {0};

    snprintf(yaml, sizeof(yaml), "network:\n  ignore_localhost: %s\n",
             truthy[i]);
    CHECK_INT(EXIT_OK, load_str(yaml, &cfg));
    CHECK_INT(1, cfg.network.ignore_localhost);
    config_free(&cfg);

    snprintf(yaml, sizeof(yaml), "network:\n  ignore_localhost: %s\n",
             falsy[i]);
    CHECK_INT(EXIT_OK, load_str(yaml, &cfg));
    CHECK_INT(0, cfg.network.ignore_localhost);
    config_free(&cfg);
  }
}

static void test_lists_and_blocks(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  const char *yaml = "log_file: /tmp/passible_test.log\n"
                     "log_target: file\n"
                     "log_max_size_mb: 32\n"
                     "log_max_files: 2\n"
                     "network:\n"
                     "  ignore_destinations:\n"
                     "    - \"203.0.113.0/24\"\n"
                     "detection:\n"
                     "  trusted_processes: [sshd, nginx]\n"
                     "  suspicious_ports: [4444, 5555]\n"
                     "  capture_payload: true\n"
                     "prometheus:\n"
                     "  enabled: true\n"
                     "  port: 9123\n";
  CHECK_INT(EXIT_OK, load_str(yaml, &cfg));
  CHECK_STR("/tmp/passible_test.log", cfg.log_file);
  CHECK_INT(PASSIBLE_LOG_FILE, (int)cfg.log_target);
  CHECK_INT(32, cfg.log_max_size_mb);
  CHECK_INT(2, cfg.log_max_files);
  CHECK_INT(1, cfg.network.ignore_destinations_len);
  CHECK_STR("203.0.113.0/24", cfg.network.ignore_destinations[0]);
  CHECK_INT(2, cfg.detection.trusted_processes_len);
  CHECK_STR("nginx", cfg.detection.trusted_processes[1]);
  CHECK_INT(2, cfg.detection.suspicious_ports_len);
  CHECK_INT(5555, cfg.detection.suspicious_ports[1]);
  CHECK_INT(1, cfg.detection.capture_payload);
  CHECK_INT(1, cfg.prometheus.enabled);
  CHECK_INT(9123, cfg.prometheus.port);
  config_free(&cfg);
}

static void test_syntax_error(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  CHECK(load_str("log_level: [unclosed\n", &cfg) != EXIT_OK);
  config_free(&cfg);
}

static void test_root_not_mapping(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  CHECK(load_str("- just\n- a\n- list\n", &cfg) != EXIT_OK);
  config_free(&cfg);
}

static void test_invalid_prometheus_port(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  CHECK(load_str("prometheus:\n  enabled: true\n  port: 0\n", &cfg) != EXIT_OK);
  config_free(&cfg);
}

static void test_out_of_range_port(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  CHECK(load_str("detection:\n  suspicious_ports: [70000]\n", &cfg) != EXIT_OK);
  config_free(&cfg);
}

static void test_config_free_is_safe(void) {
  tf_begin(__func__);
  passible_config cfg = {0};
  CHECK_INT(EXIT_OK,
            load_str("network:\n  ignore_destinations: [\"10.0.0.0/8\"]\n"
                     "detection:\n  trusted_processes: [sshd]\n",
                     &cfg));
  config_free(&cfg);
  /* Повторный free не должен падать (double free поймает ASan). */
  config_free(&cfg);
  CHECK(cfg.log_file == NULL);
}

int run_config_tests(void) {
  int before = tf_failures;
  TF_SUITE(test_missing_file);
  TF_SUITE(test_defaults_without_sections);
  TF_SUITE(test_parse_bool_variants);
  TF_SUITE(test_lists_and_blocks);
  TF_SUITE(test_syntax_error);
  TF_SUITE(test_root_not_mapping);
  TF_SUITE(test_invalid_prometheus_port);
  TF_SUITE(test_out_of_range_port);
  TF_SUITE(test_config_free_is_safe);
  return tf_failures - before;
}