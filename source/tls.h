#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include "net.h"

namespace tls {

class Client {
public:
    Client();
    ~Client();
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    bool connect(const std::string& host, uint16_t port, int timeoutMs);
    void setAlpn(const std::vector<std::string>& protos);
    const std::string& negotiatedProto() const { return proto_; }
    bool writeAll(const uint8_t* data, size_t len, int timeoutMs);
    int readSome(uint8_t* buf, size_t cap, int timeoutMs);
    const std::string& error() const { return err_; }
    void close();
    bool connected() const { return state_ == State::Established; }
    const std::string& negotiatedVersion() const { return version_; }

    std::string debugClientHelloHex(const std::string& host);

private:
    bool handshake13(std::vector<uint8_t>& serverKeyShare, int timeoutMs, int64_t start);
    bool handshake12(int timeoutMs, int64_t start);

    struct Impl;
    enum class State { Idle, Handshake, Established, Closed };
    State state_ = State::Idle;
    std::string err_;
    std::string version_;
    std::string proto_;
    std::unique_ptr<Impl> impl_;
};

}