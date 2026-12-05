#pragma once

#include <map>
#include <string>
#include <string_view>

namespace hvpn {

class Config {
public:
    bool load(const std::string& path);
    bool save(const std::string& path) const;
    void set(const std::string& key, const std::string& value);
    bool has(const std::string& key) const;
    std::string get(const std::string& key, const std::string& def = {}) const;
    int get_int(const std::string& key, int def) const;
    long long get_ll(const std::string& key, long long def) const;
    bool get_bool(const std::string& key, bool def) const;
    const std::map<std::string, std::string>& all() const { return values_; }

private:
    std::map<std::string, std::string> values_;
};

}
