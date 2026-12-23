#include "server.h"
#include "types.h"
#include <microhttpd.h>
#include <string.h>

static struct MHD_Daemon *http_daemon = NULL;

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
    return MHD_NO;
  struct MHD_Response *response = NULL;
  enum MHD_Result ret;
  if (strcmp(url, "/healthz") == 0) {
    const char *body = "OK\n";
    response = MHD_create_response_from_buffer(strlen(body), (void *)body,
                                               MHD_RESPMEM_PERSISTENT);
    ret = MHD_queue_response(connection, MHD_HTTP_OK, response);
    MHD_destroy_response(response);
    return ret;
  } else if (strcmp(url, "/metrics") == 0) {
    const char *body = "";
    response = MHD_create_response_from_buffer(strlen(body), (void *)body,
                                               MHD_RESPMEM_PERSISTENT);
    MHD_add_response_header(response, "Content-Type",
                            "text/plain; version=0.0.4");
    ret = MHD_queue_response(connection, MHD_HTTP_OK, response);
    MHD_destroy_response(response);
    return ret;
  }
  const char *not_found = "Not Found\n";
  response = MHD_create_response_from_buffer(
      strlen(not_found), (void *)not_found, MHD_RESPMEM_PERSISTENT);
  ret = MHD_queue_response(connection, MHD_HTTP_NOT_FOUND, response);
  MHD_destroy_response(response);
  return ret;
}

int server_init(const passible_config *conf, uint16_t port) {
  (void)conf;
  if (http_daemon != NULL)
    return EXIT_FAIL;
  http_daemon =
      MHD_start_daemon(MHD_USE_AUTO | MHD_USE_INTERNAL_POLLING_THREAD, port,
                       NULL, NULL, &request_handler, NULL, MHD_OPTION_END);
  if (http_daemon == NULL)
    return EXIT_WITH_ERROR;
  return EXIT_OK;
}
void server_shutdown(void) {
  if (http_daemon != NULL) {
    MHD_stop_daemon(http_daemon);
    http_daemon = NULL;
  }
}
