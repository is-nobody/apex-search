#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace net {

class Socket {
public:
    Socket() = default;
    ~Socket();
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;

    bool connect(const std::string& host, uint16_t port, int timeoutMs);
    bool listenLocal(uint16_t port, std::string& error);
    bool acceptClient(Socket& out, int timeoutMs);
    int readSome(uint8_t* buf, size_t cap, int timeoutMs);
    bool writeAll(const uint8_t* buf, size_t len, int timeoutMs);
    void close();
    bool valid() const;
    const std::string& error() const { return err_; }

private:
#ifdef _WIN32
    uintptr_t sock_ = ~0ull;
#else
    int sock_ = -1;
#endif
    std::string err_;
};

}