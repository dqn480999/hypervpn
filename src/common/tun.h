#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace hvpn {

struct TunConfig {
    std::string name = "hvpn0";
    uint32_t ip = 0;
    uint32_t mask = 0xffff0000u;
    uint32_t mtu = 1400;
    bool install_routes = true;
};

class ITun {
public:
    virtual ~ITun() = default;
    virtual bool open(const TunConfig& cfg, std::string& err) = 0;
    virtual int read(uint8_t* buf, size_t n, int timeout_ms) = 0;
    virtual bool write(const uint8_t* buf, size_t n) = 0;
    virtual void close() = 0;
    virtual bool is_open() const = 0;
};

std::unique_ptr<ITun> make_tun();

}
