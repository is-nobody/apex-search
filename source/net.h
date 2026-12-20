#ifndef APEX_NET_H
#define APEX_NET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util.h"

typedef struct net_socket {
#ifdef _WIN32
    uintptr_t sock;
#else
    int sock;
#endif
    apx_str err;
} net_socket;

void net_socket_init(net_socket* s);
void net_socket_free(net_socket* s);

bool net_socket_connect(net_socket* s, const char* host, uint16_t port, int timeout_ms);
int net_socket_read_some(net_socket* s, uint8_t* buf, size_t cap, int timeout_ms);
bool net_socket_write_all(net_socket* s, const uint8_t* buf, size_t len, int timeout_ms);
void net_socket_close(net_socket* s);
bool net_socket_valid(const net_socket* s);
const char* net_socket_error(const net_socket* s);

#endif