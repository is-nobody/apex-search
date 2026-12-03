#include "net.h"
#include "util.h"

#include <cstring>
#include <mutex>
#include <map>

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

namespace net {

#ifdef _WIN32
static void winsockInit() {
    static bool done = false;
    if (done) return;
    WSADATA d;
    WSAStartup(MAKEWORD(2, 2), &d);
    done = true;
}
static void setSockErr(const char* what, std::string& out) {
    int e = WSAGetLastError();
    out = std::string(what) + " failed (WSA " + std::to_string(e) + ")";
}
#else
static void setSockErr(const char* what, std::string& out) {
    out = std::string(what) + " failed: " + strerror(errno);
}
#endif

Socket::~Socket() { close(); }

bool Socket::valid() const {
#ifdef _WIN32
    return sock_ != ~0ull;
#else
    return sock_ >= 0;
#endif
}

void Socket::close() {
    if (valid()) {
#ifdef _WIN32
        ::closesocket((SOCKET)sock_);
#else
        ::close(sock_);
#endif
    }
#ifdef _WIN32
    sock_ = ~0ull;
#else
    sock_ = -1;
#endif
}

struct DnsEntry {
    std::vector<std::string> ips;
    int64_t expiresAt = 0;
};
static std::mutex g_dnsMu;
static std::map<std::string, DnsEntry> g_dns;

static bool isIpv4Literal(const std::string& h) {
    int dots = 0;
    for (char c : h) {
        if (c == '.') dots++;
        else if (!isdigit((unsigned char)c)) return false;
    }
    return dots == 3;
}

static std::vector<std::string> resolveLocked(const std::string& host) {
    struct addrinfo hints, *res = nullptr;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0) return {};
    std::vector<std::string> v4, v6;
    char buf[64];
    for (struct addrinfo* p = res; p; p = p->ai_next) {
        if (p->ai_family == AF_INET) {
            struct sockaddr_in* a = (struct sockaddr_in*)p->ai_addr;
            inet_ntop(AF_INET, &a->sin_addr, buf, sizeof buf);
            v4.push_back(buf);
        } else if (p->ai_family == AF_INET6) {
            struct sockaddr_in6* a = (struct sockaddr_in6*)p->ai_addr;
            inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof buf);
            v6.push_back(std::string("[") + buf + "]");
        }
        if (v4.size() + v6.size() >= 8) break;
    }
    freeaddrinfo(res);
    v4.insert(v4.end(), v6.begin(), v6.end());
    return v4;
}

static std::vector<std::string> resolveCached(const std::string& host) {
    if (isIpv4Literal(host) || (host.size() > 2 && host[0] == '[')) return {host};
    {
        std::lock_guard<std::mutex> lk(g_dnsMu);
        auto it = g_dns.find(host);
        if (it != g_dns.end() && it->second.expiresAt > util::steadyMs()) return it->second.ips;
    }
    auto ips = resolveLocked(host);
    if (!ips.empty()) {
        std::lock_guard<std::mutex> lk(g_dnsMu);
        g_dns[host] = {ips, util::steadyMs() + 60000};
    }
    return ips;
}

static int waitFd(intptr_t fd, bool write, int timeoutMs) {
#ifdef _WIN32
    fd_set set;
    FD_ZERO(&set);
    FD_SET((SOCKET)fd, &set);
    fd_set* rset = write ? nullptr : &set;
    fd_set* wset = write ? &set : nullptr;
    TIMEVAL tv;
    tv.tv_sec = timeoutMs < 0 ? 30 : timeoutMs / 1000;
    tv.tv_usec = timeoutMs < 0 ? 0 : (timeoutMs % 1000) * 1000;
    int r = select(0, rset, wset, nullptr, timeoutMs < 0 ? nullptr : &tv);
    if (r == 0) return 0;
    return r > 0 ? 1 : -1;
#else
    struct timeval tv;
    if (timeoutMs >= 0) {
        tv.tv_sec = timeoutMs / 1000;
        tv.tv_usec = (timeoutMs % 1000) * 1000;
    }
    fd_set set;
    FD_ZERO(&set);
    FD_SET((int)fd, &set);
    fd_set* rset = write ? nullptr : &set;
    fd_set* wset = write ? &set : nullptr;
    int r = select((int)fd + 1, rset, wset, nullptr, timeoutMs < 0 ? nullptr : &tv);
    if (r == 0) return 0;
    return r > 0 ? 1 : -1;
#endif
}

bool Socket::connect(const std::string& host, uint16_t port, int timeoutMs) {
#ifdef _WIN32
    winsockInit();
#endif
    close();
    err_.clear();

    auto ips = resolveCached(host);
    if (ips.empty()) {
        err_ = "DNS resolution failed for " + host;
        return false;
    }
    int64_t start = util::steadyMs();

    for (const std::string& ip : ips) {
        if (timeoutMs >= 0) {
            int left = timeoutMs - (int)(util::steadyMs() - start);
            if (left <= 0) { err_ = "connect timeout"; return false; }
            timeoutMs = left;
        }
        struct addrinfo hints, *res = nullptr;
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_NUMERICHOST;
        std::string portStr = std::to_string(port);
        if (getaddrinfo(ip.c_str(), portStr.c_str(), &hints, &res) != 0 || !res) continue;

        intptr_t fd = (intptr_t)socket(res->ai_family, res->ai_socktype, res->ai_protocol);
#ifdef _WIN32
        if (fd == (intptr_t)INVALID_SOCKET) { freeaddrinfo(res); continue; }
#else
        if (fd < 0) { freeaddrinfo(res); continue; }
#endif
#ifdef _WIN32
        u_long nb = 1;
        ioctlsocket((SOCKET)fd, FIONBIO, &nb);
#else
        int flags = fcntl((int)fd, F_GETFL, 0);
        fcntl((int)fd, F_SETFL, flags | O_NONBLOCK);
#endif
        int rc = ::connect((int)fd, res->ai_addr, (socklen_t)res->ai_addrlen);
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
                ::closesocket((SOCKET)fd);
#else
                ::close((int)fd);
#endif
                continue;
            }
            int w = waitFd(fd, true, timeoutMs);
            if (w <= 0) {
#ifdef _WIN32
                ::closesocket((SOCKET)fd);
#else
                ::close((int)fd);
#endif
                if (w == 0) err_ = "connect timeout (" + host + ")";
                continue;
            }
            int soerr = 0;
            socklen_t slen = sizeof soerr;
            if (getsockopt((int)fd, SOL_SOCKET, SO_ERROR, (char*)&soerr, &slen) != 0 || soerr != 0) {
#ifdef _WIN32
                ::closesocket((SOCKET)fd);
#else
                ::close((int)fd);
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
        sock_ = fd;
        return true;
    }
    if (err_.empty()) err_ = "could not connect to " + host;
    return false;
}


bool Socket::listenLocal(uint16_t port, std::string& error) {
#ifdef _WIN32
    winsockInit();
#endif
    close();
    err_.clear();
    intptr_t fd = (intptr_t)socket(AF_INET, SOCK_STREAM, 0);
#ifdef _WIN32
    if (fd == (intptr_t)INVALID_SOCKET) { setSockErr("socket", error); return false; }
#else
    if (fd < 0) { setSockErr("socket", error); return false; }
#endif
    int one = 1;
    setsockopt((int)fd, SOL_SOCKET, SO_REUSEADDR, (char*)&one, sizeof one);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (::bind((int)fd, (struct sockaddr*)&addr, sizeof addr) != 0) {
        setSockErr("bind", error);
#ifdef _WIN32
        ::closesocket((SOCKET)fd);
#else
        ::close((int)fd);
#endif
        return false;
    }
    if (::listen((int)fd, 8) != 0) {
        setSockErr("listen", error);
#ifdef _WIN32
        ::closesocket((SOCKET)fd);
#else
        ::close((int)fd);
#endif
        return false;
    }
    sock_ = fd;
    return true;
}

bool Socket::acceptClient(Socket& out, int timeoutMs) {
    out.close();
    out.err_.clear();
    err_.clear();
    if (!valid()) { err_ = "listener closed"; return false; }
    if (timeoutMs >= 0) {
        int w = waitFd((int)sock_, false, timeoutMs);
        if (w == 0) { err_ = "accept timeout"; return false; }
        if (w < 0) { err_ = "select failed"; return false; }
    }
    struct sockaddr_in peer;
    socklen_t plen = sizeof peer;
#ifdef _WIN32
    SOCKET c = accept((SOCKET)sock_, (struct sockaddr*)&peer, &plen);
    if (c == INVALID_SOCKET) { setSockErr("accept", err_); return false; }
    u_long nb = 0;
    ioctlsocket(c, FIONBIO, &nb);
    out.sock_ = (uintptr_t)c;
#else
    int c = ::accept((int)sock_, (struct sockaddr*)&peer, &plen);
    if (c < 0) { setSockErr("accept", err_); return false; }
    int flags = fcntl(c, F_GETFL, 0);
    fcntl(c, F_SETFL, flags & ~O_NONBLOCK);
    int one = 1;
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (char*)&one, sizeof one);
    out.sock_ = c;
#endif
    return true;
}

int Socket::readSome(uint8_t* buf, size_t cap, int timeoutMs) {
    if (!valid()) { err_ = "socket closed"; return -1; }
    if (timeoutMs >= 0) {
        int w = waitFd((int)sock_, false, timeoutMs);
        if (w == 0) { err_ = "read timeout"; return -1; }
        if (w < 0) { err_ = "select failed"; return -1; }
    }
#ifdef _WIN32
    int r = recv((SOCKET)sock_, (char*)buf, (int)cap, 0);
    if (r < 0) { setSockErr("recv", err_); return -1; }
    return r;
#else
    ssize_t r = ::recv((int)sock_, buf, cap, 0);
    if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) { err_ = "read timeout"; return -1; }
        setSockErr("recv", err_);
        return -1;
    }
    return (int)r;
#endif
}

bool Socket::writeAll(const uint8_t* buf, size_t len, int timeoutMs) {
    if (!valid()) { err_ = "socket closed"; return false; }
    size_t off = 0;
    while (off < len) {
        if (timeoutMs >= 0) {
            int w = waitFd((int)sock_, true, timeoutMs);
            if (w <= 0) { err_ = w == 0 ? "write timeout" : "select failed"; return false; }
        }
#ifdef _WIN32
        int r = send((SOCKET)sock_, (const char*)buf + off, (int)(len - off), 0);
        if (r <= 0) { setSockErr("send", err_); return false; }
        off += (size_t)r;
#else
        ssize_t r = ::send((int)sock_, buf + off, len - off, MSG_NOSIGNAL);
        if (r <= 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            setSockErr("send", err_);
            return false;
        }
        off += (size_t)r;
#endif
    }
    return true;
}

}