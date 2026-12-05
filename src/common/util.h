#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace hvpn {

uint64_t now_ms();
uint64_t mono_ms();
std::string hex_encode(const void* data, size_t n);
std::vector<uint8_t> hex_decode(std::string_view s);
std::string trim(std::string_view s);
std::string lower(std::string_view s);
std::vector<std::string> split(std::string_view s, char sep);
bool starts_with(std::string_view s, std::string_view p);
std::string read_file(const std::filesystem::path& p);
bool write_file(const std::filesystem::path& p, std::string_view data, unsigned mode = 0600);
bool ensure_dir(const std::filesystem::path& p, unsigned mode = 0700);
std::filesystem::path home_dir();
std::filesystem::path config_dir();
std::string format_bytes(uint64_t n);
std::string format_rate(double bytes_per_sec);
std::string sanitize(std::string_view s);
int run_program(const std::vector<std::string>& argv);
std::string json_escape(std::string_view s);
uint32_t ip_to_u32(const std::string& s);
std::string u32_to_ip(uint32_t v);
bool ip_in_cidr(uint32_t ip, uint32_t net, uint32_t mask);
bool parse_cidr(const std::string& s, uint32_t& net, uint32_t& mask);

}
