#pragma once

#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace hvpn {

class BytesError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class Writer {
public:
    Writer() = default;
    explicit Writer(std::vector<uint8_t> v) : data_(std::move(v)) {}

    void u8(uint8_t v) { data_.push_back(v); }
    void u16(uint16_t v) {
        data_.push_back(static_cast<uint8_t>(v >> 8));
        data_.push_back(static_cast<uint8_t>(v));
    }
    void u32(uint32_t v) {
        data_.push_back(static_cast<uint8_t>(v >> 24));
        data_.push_back(static_cast<uint8_t>(v >> 16));
        data_.push_back(static_cast<uint8_t>(v >> 8));
        data_.push_back(static_cast<uint8_t>(v));
    }
    void u64(uint64_t v) {
        for (int i = 7; i >= 0; --i) data_.push_back(static_cast<uint8_t>(v >> (i * 8)));
    }
    void raw(const void* p, size_t n) {
        const auto* b = static_cast<const uint8_t*>(p);
        data_.insert(data_.end(), b, b + n);
    }
    void bytes(const std::vector<uint8_t>& v) {
        u32(static_cast<uint32_t>(v.size()));
        raw(v.data(), v.size());
    }
    void str(std::string_view s) {
        u32(static_cast<uint32_t>(s.size()));
        raw(s.data(), s.size());
    }
    std::vector<uint8_t> take() { return std::move(data_); }
    const std::vector<uint8_t>& data() const { return data_; }
    size_t size() const { return data_.size(); }

private:
    std::vector<uint8_t> data_;
};

class Reader {
public:
    Reader(const void* p, size_t n) : p_(static_cast<const uint8_t*>(p)), n_(n) {}
    explicit Reader(const std::vector<uint8_t>& v) : p_(v.data()), n_(v.size()) {}

    uint8_t u8() {
        need(1);
        return p_[off_++];
    }
    uint16_t u16() {
        need(2);
        uint16_t v = static_cast<uint16_t>(p_[off_]) << 8 | p_[off_ + 1];
        off_ += 2;
        return v;
    }
    uint32_t u32() {
        need(4);
        uint32_t v = static_cast<uint32_t>(p_[off_]) << 24 |
                     static_cast<uint32_t>(p_[off_ + 1]) << 16 |
                     static_cast<uint32_t>(p_[off_ + 2]) << 8 |
                     static_cast<uint32_t>(p_[off_ + 3]);
        off_ += 4;
        return v;
    }
    uint64_t u64() {
        need(8);
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | p_[off_ + i];
        off_ += 8;
        return v;
    }
    const uint8_t* raw(size_t n) {
        need(n);
        const uint8_t* r = p_ + off_;
        off_ += n;
        return r;
    }
    std::vector<uint8_t> bytes(size_t max = 1u << 20) {
        uint32_t n = u32();
        if (n > max) throw BytesError("bytes too large");
        const uint8_t* r = raw(n);
        return std::vector<uint8_t>(r, r + n);
    }
    std::string str(size_t max = 1u << 16) {
        uint32_t n = u32();
        if (n > max) throw BytesError("string too large");
        const uint8_t* r = raw(n);
        return std::string(reinterpret_cast<const char*>(r), n);
    }
    void skip(size_t n) { need(n); off_ += n; }
    size_t remaining() const { return n_ - off_; }
    const uint8_t* ptr() const { return p_ + off_; }

private:
    void need(size_t n) const {
        if (n > n_ - off_) throw BytesError("short buffer");
    }
    const uint8_t* p_;
    size_t n_;
    size_t off_ = 0;
};

}
