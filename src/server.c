#include "server.h"
#include "error.h"
#include "metrics.h"
#include "types.h"
#include <arpa/inet.h>
#include <inttypes.h>
#include <microhttpd.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static struct MHD_Daemon *http_daemon = NULL;
static struct sockaddr_in listen_addr;

static int buf_appendf(char **buf, size_t *len, size_t *cap, const char *fmt,
                       ...) {
  va_list ap;
  va_start(ap, fmt);
  int needed = vsnprintf(NULL, 0, fmt, ap);
  va_end(ap);

  if (needed < 0)
    return EXIT_WITH_ERROR;
  if (*len + (size_t)needed + 1 > *cap) {
    size_t new_cap = (*cap == 0) ? 2048 : *cap * 2;
    while (new_cap < *len + (size_t)needed + 1) {
      new_cap *= 2;
    }
    char *tmp = realloc(*buf, new_cap);
    if (!tmp)
      return EXIT_WITH_ERROR;
    *buf = tmp;
    *cap = new_cap;
  }
  va_start(ap, fmt);
  vsnprintf(*buf + *len, *cap - *len, fmt, ap);
  va_end(ap);
  *len += (size_t)needed;
  return EXIT_OK;
}

static char *render_metrics_body(void) {
  char *buf = NULL;
  size_t len = 0;
  size_t cap = 0;

  if (buf_appendf(
          &buf, &len, &cap,
          "# HELP passible_alerts_total Total number of alerts generated.\n"
          "# TYPE passible_alerts_total counter\n") != EXIT_OK)
    goto err;
  size_t alert_types_count = metrics_get_alert_types_count();
  for (size_t i = 0; i < alert_types_count; i++) {
    const char *type = metrics_get_alert_type_name(i);
    uint64_t count = metrics_get_alerts_by_index(i);
    if (buf_appendf(&buf, &len, &cap,
                    "passible_alerts_total{type=\"%s\"} %" PRIu64 "\n", type,
                    count) != EXIT_OK)
      goto err;
  }
  uint64_t active_conns = metrics_get_active_connections();
  if (buf_appendf(&buf, &len, &cap,
                  "\n# HELP passible_active_connections Number of currently "
                  "active connections.\n"
                  "# TYPE passible_active_connections gauge\n"
                  "passible_active_connections %" PRIu64 "\n",
                  active_conns) != EXIT_OK)
    goto err;
  uint64_t events_total = metrics_get_events_total();
  if (buf_appendf(
          &buf, &len, &cap,
          "\n# HELP passible_events_total Total number of processed events.\n"
          "# TYPE passible_events_total counter\n"
          "passible_events_total %" PRIu64 "\n",
          events_total) != EXIT_OK)
    goto err;
  if (buf_appendf(&buf, &len, &cap,
                  "\n# HELP passible_filtered_total Total number of filtered "
                  "events by reason.\n"
                  "# TYPE passible_filtered_total counter\n") != EXIT_OK)
    goto err;
  size_t filter_reasons_count = metrics_get_filter_reasons_count();
  for (size_t i = 0; i < filter_reasons_count; i++) {
    const char *reason = metrics_get_filter_reason_name(i);
    uint64_t count = metrics_get_filtered_by_index(i);
    if (buf_appendf(&buf, &len, &cap,
                    "passible_filtered_total{reason=\"%s\"} %" PRIu64 "\n",
                    reason, count) != EXIT_OK)
      goto err;
  }
  uint64_t uptime = metrics_get_uptime_seconds();
  if (buf_appendf(
          &buf, &len, &cap,
          "\n# HELP passible_uptime_seconds Application uptime in seconds.\n"
          "# TYPE passible_uptime_seconds gauge\n"
          "passible_uptime_seconds %" PRIu64 "\n",
          uptime) != EXIT_OK)
    goto err;
  const char *version = metrics_get_build_version();
  const char *commit = metrics_get_build_commit();
  if (buf_appendf(
          &buf, &len, &cap,
          "\n# HELP passible_build_info Build information for passible.\n"
          "# TYPE passible_build_info gauge\n"
          "passible_build_info{version=\"%s\",commit=\"%s\"} 1\n",
          version, commit) != EXIT_OK)
    goto err;
  return buf;
err:
  free(buf);
  return NULL;
}

static enum MHD_Result send_body(struct MHD_Connection *connection,
                                 unsigned int status, const char *body,
                                 const char *content_type,
                                 enum MHD_ResponseMemoryMode mode) {
  struct MHD_Response *response =
      MHD_create_response_from_buffer(strlen(body), (void *)body, mode);
  if (!response) {
    if (mode == MHD_RESPMEM_MUST_FREE)
      free((void *)body);
    return MHD_NO;
  }
  if (content_type)
    MHD_add_response_header(response, "Content-Type", content_type);
  enum MHD_Result ret = MHD_queue_response(connection, status, response);
  MHD_destroy_response(response);
  return ret;
}

static enum MHD_Result
request_handler(void *cls, struct MHD_Connection *connection, const char *url,
                const char *method, const char *version,
                const char *upload_data, size_t *upload_data_size, void **ptr) {
  (void)cls;
  (void)version;
  (void)upload_data;
  (void)upload_data_size;
  (void)ptr;

  if (strcmp(method, "GET") != 0)
    return send_body(connection, MHD_HTTP_METHOD_NOT_ALLOWED,
                     "Method Not Allowed\n", "text/plain",
                     MHD_RESPMEM_PERSISTENT);
  if (strcmp(url, "/healthz") == 0)
    return send_body(connection, MHD_HTTP_OK, "OK\n", "text/plain",
                     MHD_RESPMEM_PERSISTENT);
  if (strcmp(url, "/metrics") == 0) {
    char *body = render_metrics_body();
    if (!body)
      return send_body(connection, MHD_HTTP_INTERNAL_SERVER_ERROR,
                       "Internal Server Error\n", "text/plain",
                       MHD_RESPMEM_PERSISTENT);
    return send_body(connection, MHD_HTTP_OK, body,
                     "text/plain; version=0.0.4; charset=utf-8",
                     MHD_RESPMEM_MUST_FREE);
  }
  return send_body(connection, MHD_HTTP_NOT_FOUND, "Not Found\n", "text/plain",
                   MHD_RESPMEM_PERSISTENT);
}

int server_init(const passible_config *conf, uint16_t port) {
  if (!conf) {
    passible_err("server_init: конфигурация не передана.");
    return EXIT_WITH_ERROR;
  }
  if (!conf->prometheus.enabled)
    return EXIT_OK;
  if (http_daemon != NULL) {
    passible_err("HTTP-сервер уже запущен.");
    return EXIT_FAIL;
  }

  uint16_t listen_port = port;
  if (conf->prometheus.port > 0) {
    if (conf->prometheus.port > 65535) {
      passible_err("prometheus.port = %d вне диапазона 1..65535.",
                   conf->prometheus.port);
      return EXIT_WITH_ERROR;
    }
    listen_port = (uint16_t)conf->prometheus.port;
  }
  if (listen_port == 0) {
    passible_err("prometheus.enabled: true, но prometheus.port не задан.");
    passible_hint("укажите порт, например: prometheus.port: 9090.");
    return EXIT_WITH_ERROR;
  }

  memset(&listen_addr, 0, sizeof(listen_addr));
  listen_addr.sin_family = AF_INET;
  listen_addr.sin_port = htons(listen_port);
  listen_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

  http_daemon =
      MHD_start_daemon(MHD_USE_AUTO | MHD_USE_INTERNAL_POLLING_THREAD,
                       listen_port, NULL, NULL, &request_handler, NULL,
                       MHD_OPTION_SOCK_ADDR, &listen_addr, MHD_OPTION_END);
  if (http_daemon == NULL) {
    passible_err("не удалось запустить HTTP-сервер на 127.0.0.1:%u.",
                 (unsigned)listen_port);
    passible_hint("порт занят или недоступен; проверьте: ss -ltnp | grep %u, "
                  "либо измените prometheus.port.",
                  (unsigned)listen_port);
    return EXIT_WITH_ERROR;
  }
  return EXIT_OK;
}

void server_shutdown(void) {
  if (http_daemon != NULL) {
    MHD_stop_daemon(http_daemon);
    http_daemon = NULL;
  }
}
