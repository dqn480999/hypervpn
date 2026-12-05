#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>

namespace hvpn {

class TokenBucket {
public:
    void set_rate(double bytes_per_sec, double burst_bytes = 0);
    bool allow(size_t bytes, uint64_t now);
    double rate() const;
    void reset();

private:
    mutable std::mutex mu_;
    double rate_ = 0;
    double burst_ = 0;
    double tokens_ = 0;
    uint64_t last_ = 0;
    bool init_ = false;
};

class ReplayWindow {
public:
    bool accept(uint64_t counter);

private:
    uint64_t highest_ = 0;
    uint64_t bits_ = 0;
    bool init_ = false;
};

}
