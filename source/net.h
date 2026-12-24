// source/net.h
// Implementation of Net for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef SINTER_NET_H
#define SINTER_NET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util.h"

// minimal tcp socket handle with a sticky error message
typedef struct net_socket {
#ifdef _WIN32
    uintptr_t sock;   // winsock handle, ~0ull means invalid
#else
    int sock;         // posix descriptor, -1 means invalid
#endif
    apx_str err;      // last error message, owned
} net_socket;

// initializes an invalid, error-free socket
void net_socket_init(net_socket* s);
// closes the socket and frees the error message
void net_socket_free(net_socket* s);

// connects to host:port with a total timeout, trying each resolved ip
bool net_socket_connect(net_socket* s, const char* host, uint16_t port, int timeout_ms);
// reads whatever is available once, -1 on error or timeout
int net_socket_read_some(net_socket* s, uint8_t* buf, size_t cap, int timeout_ms);
// writes the whole buffer, retrying partial sends
bool net_socket_write_all(net_socket* s, const uint8_t* buf, size_t len, int timeout_ms);
// closes the descriptor and marks the socket invalid
void net_socket_close(net_socket* s);
// true when the socket holds a live descriptor
bool net_socket_valid(const net_socket* s);
// last error message, "" when none
const char* net_socket_error(const net_socket* s);

#endif