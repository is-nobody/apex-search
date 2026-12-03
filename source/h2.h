#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "http.h"
#include "tls.h"

namespace h2 {

struct HpackDynTable;

class Conn {
public:
    tls::Client tls;
    std::string host;
    uint16_t port = 0;
    bool open = false;
    uint32_t nextStream = 1;
    void* hpackDyn = nullptr;
    ~Conn();
    void close();
};

bool exchange(Conn& conn, const std::string& host, uint16_t port,
              const std::string& scheme, const std::string& method,
              const std::string& target,
              const std::vector<std::pair<std::string, std::string>>& headers,
              const std::string& body, int64_t deadline, http::Response& out);

bool hpackDecodeForTest(const std::string& block, std::vector<std::pair<std::string, std::string>>& out);

}