#include "net.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/select.h>

#ifdef _WIN32
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #pragma comment(lib, "ws2_32.lib")
  typedef int socklen_t;
  typedef int ssize_t;
#else
  #include <sys/socket.h>
  #include <sys/types.h>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <arpa/inet.h>
  #include <fcntl.h>
  #include <errno.h>
  #include <unistd.h>
#endif

#ifdef _WIN32
static void winsock_init(void) {
    static bool done = false;
    if (done) return;
    WSADATA d;
    WSAStartup(MAKEWORD(2, 2), &d);
    done = true;
}
static void set_sock_err(const char* what, apx_str* out) {
    int e = WSAGetLastError();
    char buf[128];
    snprintf(buf, sizeof buf, "%s failed (WSA %d)", what, e);
    apx_str_assign_c(out, buf);
}
#else
static void set_sock_err(const char* what, apx_str* out) {
    char buf[256];
    snprintf(buf, sizeof buf, "%s failed: %s", what, strerror(errno));
    apx_str_assign_c(out, buf);
}
#endif

void net_socket_init(net_socket* s) {
#ifdef _WIN32
    s->sock = ~0ull;
#else
    s->sock = -1;
#endif
    s->err = (apx_str){0};
}

void net_socket_free(net_socket* s) {
    net_socket_close(s);
    apx_str_free(&s->err);
}

bool net_socket_valid(const net_socket* s) {
#ifdef _WIN32
    return s->sock != ~0ull;
#else
    return s->sock >= 0;
#endif
}

const char* net_socket_error(const net_socket* s) {
    return apx_cstr(&s->err);
}

void net_socket_close(net_socket* s) {
    if (net_socket_valid(s)) {
#ifdef _WIN32
        closesocket((SOCKET)s->sock);
#else
        close(s->sock);
#endif
    }
#ifdef _WIN32
    s->sock = ~0ull;
#else
    s->sock = -1;
#endif
}

typedef struct dns_entry {
    apx_str host;
    apx_str* ips;
    size_t ips_n;
    int64_t expires_at;
} dns_entry;

static apx_mutex g_dns_mu;
static dns_entry* g_dns;
static size_t g_dns_n, g_dns_cap;
static bool g_dns_mu_ready = false;

static void dns_mu_init(void) {
    if (!g_dns_mu_ready) {
        apx_mutex_init(&g_dns_mu);
        g_dns_mu_ready = true;
    }
}

static bool is_ipv4_literal(const char* h) {
    int dots = 0;
    for (const char* p = h; *p; p++) {
        if (*p == '.') dots++;
        else if (!(*p >= '0' && *p <= '9')) return false;
    }
    return dots == 3;
}

static void push_cstr(apx_str_vec* v, const char* z) {
    apx_str s = {0};
    apx_str_assign_c(&s, z);
    apx_str_vec_push(v, s);
}

static void resolve_locked(apx_str_vec* out, const char* host) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0) return;
    apx_str_vec v4 = {0}, v6 = {0};
    char buf[64];
    for (struct addrinfo* p = res; p; p = p->ai_next) {
        if (p->ai_family == AF_INET) {
            struct sockaddr_in* a = (struct sockaddr_in*)p->ai_addr;
            if (inet_ntop(AF_INET, &a->sin_addr, buf, sizeof buf)) push_cstr(&v4, buf);
        } else if (p->ai_family == AF_INET6) {
            struct sockaddr_in6* a = (struct sockaddr_in6*)p->ai_addr;
            if (inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof buf)) {
                apx_str s = {0};
                apx_str_assign_c(&s, "[");
                apx_str_append_c(&s, buf);
                apx_str_append_ch(&s, ']');
                apx_str_vec_push(&v6, s);
            }
        }
        if (v4.n + v6.n >= 8) break;
    }
    freeaddrinfo(res);
    for (size_t i = 0; i < v4.n; i++) apx_str_vec_push(out, v4.items[i]);
    apx_str_vec_free(&v4);
    for (size_t i = 0; i < v6.n; i++) apx_str_vec_push(out, v6.items[i]);
    apx_str_vec_free(&v6);
}

static void copy_str_vec(apx_str_vec* dst, const apx_str* src, size_t n) {
    for (size_t i = 0; i < n; i++) {
        apx_str s = {0};
        apx_str_assign(&s, apx_cstr(&src[i]), src[i].len);
        apx_str_vec_push(dst, s);
    }
}

static void resolve_cached(apx_str_vec* out, const char* host) {
    if (is_ipv4_literal(host) || (strlen(host) > 2 && host[0] == '[')) {
        push_cstr(out, host);
        return;
    }

    dns_mu_init();
    apx_mutex_lock(&g_dns_mu);
    for (size_t i = 0; i < g_dns_n; i++) {
        if (strcmp(apx_cstr(&g_dns[i].host), host) == 0 && g_dns[i].expires_at > util_steady_ms()) {
            copy_str_vec(out, g_dns[i].ips, g_dns[i].ips_n);
            apx_mutex_unlock(&g_dns_mu);
            return;
        }
    }
    apx_mutex_unlock(&g_dns_mu);

    apx_str_vec ips = {0};
    resolve_locked(&ips, host);
    if (ips.n) {
        dns_mu_init();
        apx_mutex_lock(&g_dns_mu);
        dns_entry* entry = NULL;
        for (size_t i = 0; i < g_dns_n; i++)
            if (strcmp(apx_cstr(&g_dns[i].host), host) == 0) {
                entry = &g_dns[i];
                break;
            }
        if (!entry) {
            if (g_dns_n == g_dns_cap) {
                g_dns_cap = g_dns_cap ? g_dns_cap * 2 : 16;
                g_dns = (dns_entry*)realloc(g_dns, g_dns_cap * sizeof(dns_entry));
                if (!g_dns) apx_oom();
            }
            entry = &g_dns[g_dns_n++];
            memset(entry, 0, sizeof *entry);
            apx_str_assign_c(&entry->host, host);
        } else {
            for (size_t k = 0; k < entry->ips_n; k++) apx_str_free(&entry->ips[k]);
            free(entry->ips);
        }
        entry->ips = ips.items;
        entry->ips_n = ips.n;
        entry->expires_at = util_steady_ms() + 60000;
        apx_mutex_unlock(&g_dns_mu);
        copy_str_vec(out, ips.items, ips.n);
        ips.items = NULL;
        ips.n = ips.cap = 0;
    }
    apx_str_vec_free(&ips);
}

static int wait_fd(intptr_t fd, bool write, int timeout_ms) {
#ifdef _WIN32
    fd_set set;
    FD_ZERO(&set);
    FD_SET((SOCKET)fd, &set);
    fd_set* rset = write ? NULL : &set;
    fd_set* wset = write ? &set : NULL;
    TIMEVAL tv;
    tv.tv_sec = timeout_ms < 0 ? 30 : timeout_ms / 1000;
    tv.tv_usec = timeout_ms < 0 ? 0 : (timeout_ms % 1000) * 1000;
    int r = select(0, rset, wset, NULL, timeout_ms < 0 ? NULL : &tv);
    if (r == 0) return 0;
    return r > 0 ? 1 : -1;
#else
    struct timeval tv;
    if (timeout_ms >= 0) {
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
    }
    fd_set set;
    FD_ZERO(&set);
    FD_SET((int)fd, &set);
    fd_set* rset = write ? NULL : &set;
    fd_set* wset = write ? &set : NULL;
    int r = select((int)fd + 1, rset, wset, NULL, timeout_ms < 0 ? NULL : &tv);
    if (r == 0) return 0;
    return r > 0 ? 1 : -1;
#endif
}

bool net_socket_connect(net_socket* s, const char* host, uint16_t port, int timeout_ms) {
#ifdef _WIN32
    winsock_init();
#endif
    net_socket_close(s);
    apx_str_clear(&s->err);

    apx_str_vec ips = {0};
    resolve_cached(&ips, host);
    if (ips.n == 0) {
        apx_str_assign_c(&s->err, "DNS resolution failed for ");
        apx_str_append_c(&s->err, host);
        apx_str_vec_free(&ips);
        return false;
    }
    int64_t start = util_steady_ms();

    for (size_t ip_i = 0; ip_i < ips.n; ip_i++) {
        const char* ip = apx_cstr(&ips.items[ip_i]);
        if (timeout_ms >= 0) {
            int left = timeout_ms - (int)(util_steady_ms() - start);
            if (left <= 0) {
                apx_str_assign_c(&s->err, "connect timeout");
                break;
            }
            timeout_ms = left;
        }
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_NUMERICHOST;
        char portStr[16];
        snprintf(portStr, sizeof portStr, "%u", (unsigned)port);
        if (getaddrinfo(ip, portStr, &hints, &res) != 0 || !res) continue;

        intptr_t fd = (intptr_t)socket(res->ai_family, res->ai_socktype, res->ai_protocol);
#ifdef _WIN32
        if (fd == (intptr_t)INVALID_SOCKET) {
            freeaddrinfo(res);
            continue;
        }
#else
        if (fd < 0) {
            freeaddrinfo(res);
            continue;
        }
#endif
#ifdef _WIN32
        u_long nb = 1;
        ioctlsocket((SOCKET)fd, FIONBIO, &nb);
#else
        int flags = fcntl((int)fd, F_GETFL, 0);
        fcntl((int)fd, F_SETFL, flags | O_NONBLOCK);
#endif
        int rc = connect((int)fd, res->ai_addr, (socklen_t)res->ai_addrlen);
        freeaddrinfo(res);
        if (rc != 0) {
#ifdef _WIN32
            int e = WSAGetLastError();
            bool inProgress = (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS);
#else
            bool inProgress = (errno == EINPROGRESS || errno == EWOULDBLOCK);
#endif
            if (!inProgress) {
#ifdef _WIN32
                closesocket((SOCKET)fd);
#else
                close((int)fd);
#endif
                continue;
            }
            int w = wait_fd(fd, true, timeout_ms);
            if (w <= 0) {
#ifdef _WIN32
                closesocket((SOCKET)fd);
#else
                close((int)fd);
#endif
                if (w == 0) {
                    apx_str_clear(&s->err);
                    apx_str_assign_c(&s->err, "connect timeout (");
                    apx_str_append_c(&s->err, host);
                    apx_str_append_ch(&s->err, ')');
                }
                continue;
            }
            int soerr = 0;
            socklen_t slen = sizeof soerr;
            if (getsockopt((int)fd, SOL_SOCKET, SO_ERROR, (char*)&soerr, &slen) != 0 || soerr != 0) {
#ifdef _WIN32
                closesocket((SOCKET)fd);
#else
                close((int)fd);
#endif
                continue;
            }
        }
#ifdef _WIN32
        u_long nb0 = 0;
        ioctlsocket((SOCKET)fd, FIONBIO, &nb0);
#else
        int flags2 = fcntl((int)fd, F_GETFL, 0);
        fcntl((int)fd, F_SETFL, flags2 & ~O_NONBLOCK);
#endif
        int one = 1;
        setsockopt((int)fd, IPPROTO_TCP, TCP_NODELAY, (char*)&one, sizeof one);
        s->sock =
#ifdef _WIN32
            (uintptr_t)fd;
#else
            fd;
#endif
        apx_str_vec_free(&ips);
        return true;
    }
    if (s->err.len == 0) {
        apx_str_assign_c(&s->err, "could not connect to ");
        apx_str_append_c(&s->err, host);
    }
    apx_str_vec_free(&ips);
    return false;
}

int net_socket_read_some(net_socket* s, uint8_t* buf, size_t cap, int timeout_ms) {
    if (!net_socket_valid(s)) {
        apx_str_assign_c(&s->err, "socket closed");
        return -1;
    }
    if (timeout_ms >= 0) {
        int w = wait_fd((intptr_t)s->sock, false, timeout_ms);
        if (w == 0) {
            apx_str_assign_c(&s->err, "read timeout");
            return -1;
        }
        if (w < 0) {
            apx_str_assign_c(&s->err, "select failed");
            return -1;
        }
    }
#ifdef _WIN32
    int r = recv((SOCKET)s->sock, (char*)buf, (int)cap, 0);
    if (r < 0) {
        set_sock_err("recv", &s->err);
        return -1;
    }
    return r;
#else
    ssize_t r = recv((int)s->sock, buf, cap, 0);
    if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            apx_str_assign_c(&s->err, "read timeout");
            return -1;
        }
        set_sock_err("recv", &s->err);
        return -1;
    }
    return (int)r;
#endif
}

bool net_socket_write_all(net_socket* s, const uint8_t* buf, size_t len, int timeout_ms) {
    if (!net_socket_valid(s)) {
        apx_str_assign_c(&s->err, "socket closed");
        return false;
    }
    size_t off = 0;
    while (off < len) {
        if (timeout_ms >= 0) {
            int w = wait_fd((intptr_t)s->sock, true, timeout_ms);
            if (w <= 0) {
                apx_str_assign_c(&s->err, w == 0 ? "write timeout" : "select failed");
                return false;
            }
        }
#ifdef _WIN32
        int r = send((SOCKET)s->sock, (const char*)buf + off, (int)(len - off), 0);
        if (r <= 0) {
            set_sock_err("send", &s->err);
            return false;
        }
        off += (size_t)r;
#else
        ssize_t r = send((int)s->sock, buf + off, len - off, MSG_NOSIGNAL);
        if (r <= 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            set_sock_err("send", &s->err);
            return false;
        }
        off += (size_t)r;
#endif
    }
    return true;
}