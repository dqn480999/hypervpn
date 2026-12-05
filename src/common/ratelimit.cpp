#include "common/ratelimit.h"
#include "common/util.h"

#include <algorithm>

namespace hvpn {

void TokenBucket::set_rate(double bytes_per_sec, double burst_bytes) {
    std::lock_guard<std::mutex> g(mu_);
    rate_ = bytes_per_sec;
    burst_ = burst_bytes > 0 ? burst_bytes : std::max(32768.0, bytes_per_sec * 0.5);
    if (burst_ < 1500) burst_ = 1500;
    tokens_ = burst_;
    last_ = mono_ms();
    init_ = true;
}

bool TokenBucket::allow(size_t bytes, uint64_t now) {
    std::lock_guard<std::mutex> g(mu_);
    if (rate_ <= 0) return true;
    if (!init_) {
        tokens_ = burst_;
        last_ = now;
        init_ = true;
    }
    double elapsed = static_cast<double>(now - last_) / 1000.0;
    last_ = now;
    tokens_ = std::min(burst_, tokens_ + elapsed * rate_);
    if (static_cast<double>(bytes) > tokens_) return false;
    tokens_ -= static_cast<double>(bytes);
    return true;
}

double TokenBucket::rate() const {
    std::lock_guard<std::mutex> g(mu_);
    return rate_;
}

void TokenBucket::reset() {
    std::lock_guard<std::mutex> g(mu_);
    init_ = false;
    tokens_ = 0;
    last_ = 0;
}

bool ReplayWindow::accept(uint64_t counter) {
    if (!init_) {
        init_ = true;
        highest_ = counter;
        bits_ = 1;
        return true;
    }
    if (counter > highest_) {
        uint64_t shift = counter - highest_;
        if (shift >= 64) bits_ = 1;
        else {
            bits_ <<= shift;
            bits_ |= 1;
        }
        highest_ = counter;
        return true;
    }
    uint64_t diff = highest_ - counter;
    if (diff >= 64) return false;
    uint64_t bit = 1ull << diff;
    if (bits_ & bit) return false;
    bits_ |= bit;
    return true;
}

}
