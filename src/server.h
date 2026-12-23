#ifndef SERVER_H
#define SERVER_H

#include "types.h"
#include <stdint.h>

int server_init(const passible_config *conf, uint16_t port);
void server_shutdown(void);

#endif // !SERVER_H
