#include "server.h"
#include "types.h"
#include <arpa/inet.h>
#include <microhttpd.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static struct MHD_Daemon *http_daemon = NULL;
static struct sockaddr_in listen_addr;

static enum MHD_Result send_body(struct MHD_Connection *connection,
                                 unsigned int status, const char *body,
                                 const char *content_type) {
  struct MHD_Response *response = MHD_create_response_from_buffer(
      strlen(body), (void *)body, MHD_RESPMEM_PERSISTENT);
  if (!response)
    return MHD_NO;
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
                     "Method Not Allowed\n", "text/plain");
  if (strcmp(url, "/healthz") == 0)
    return send_body(connection, MHD_HTTP_OK, "OK\n", "text/plain");
  if (strcmp(url, "/metrics") == 0)
    return send_body(connection, MHD_HTTP_OK, "", "text/plain; version=0.0.4");
  return send_body(connection, MHD_HTTP_NOT_FOUND, "Not Found\n", "text/plain");
}

int server_init(const passible_config *conf, uint16_t port) {
  if (!conf)
    return EXIT_WITH_ERROR;
  if (!conf->prometheus.enabled)
    return EXIT_OK;
  if (http_daemon != NULL)
    return EXIT_FAIL;

  uint16_t listen_port = port;
  if (conf->prometheus.port > 0) {
    if (conf->prometheus.port > 65535) {
      fprintf(stderr, "passible: invalid prometheus.port %d\n",
              conf->prometheus.port);
      return EXIT_WITH_ERROR;
    }
    listen_port = (uint16_t)conf->prometheus.port;
  }
  if (listen_port == 0) {
    fprintf(stderr, "passible: prometheus.port is not set\n");
    return EXIT_WITH_ERROR;
  }

  memset(&listen_addr, 0, sizeof(listen_addr));
  listen_addr.sin_family = AF_INET;
  listen_addr.sin_port = htons(listen_port);
  listen_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

  http_daemon = MHD_start_daemon(
      MHD_USE_AUTO | MHD_USE_INTERNAL_POLLING_THREAD, listen_port, NULL, NULL,
      &request_handler, NULL, MHD_OPTION_SOCK_ADDR, &listen_addr, MHD_OPTION_END);
  if (http_daemon == NULL) {
    fprintf(stderr, "passible: failed to start HTTP server on 127.0.0.1:%u\n",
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
