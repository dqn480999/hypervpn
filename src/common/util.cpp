#include "common/util.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <thread>

#ifdef HVPN_WINDOWS
#include <windows.h>
#include <direct.h>
#include <io.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <spawn.h>
extern char** environ;
#endif

namespace hvpn {

uint64_t now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

uint64_t mono_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

std::string hex_encode(const void* data, size_t n) {
    static const char* d = "0123456789abcdef";
    const auto* p = static_cast<const uint8_t*>(data);
    std::string r;
    r.resize(n * 2);
    for (size_t i = 0; i < n; ++i) {
        r[i * 2] = d[p[i] >> 4];
        r[i * 2 + 1] = d[p[i] & 15];
    }
    return r;
}

std::vector<uint8_t> hex_decode(std::string_view s) {
    auto v = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::vector<uint8_t> r;
    if (s.size() % 2) return r;
    r.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        int a = v(s[i]);
        int b = v(s[i + 1]);
        if (a < 0 || b < 0) return {};
        r.push_back(static_cast<uint8_t>((a << 4) | b));
    }
    return r;
}

std::string trim(std::string_view s) {
    size_t a = 0;
    size_t b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return std::string(s.substr(a, b - a));
}

std::string lower(std::string_view s) {
    std::string r(s);
    std::transform(r.begin(), r.end(), r.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return r;
}

std::vector<std::string> split(std::string_view s, char sep) {
    std::vector<std::string> r;
    size_t start = 0;
    for (size_t i = 0; i <= s.size(); ++i) {
        if (i == s.size() || s[i] == sep) {
            r.emplace_back(s.substr(start, i - start));
            start = i + 1;
        }
    }
    return r;
}

bool starts_with(std::string_view s, std::string_view p) {
    return s.size() >= p.size() && s.substr(0, p.size()) == p;
}

std::string read_file(const std::filesystem::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return {};
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

bool write_file(const std::filesystem::path& p, std::string_view data, unsigned mode) {
    ensure_dir(p.parent_path());
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(data.data(), static_cast<std::streamsize>(data.size()));
    if (!f) return false;
    f.close();
#ifndef HVPN_WINDOWS
    chmod(p.c_str(), mode);
#endif
    return true;
}

bool ensure_dir(const std::filesystem::path& p, unsigned mode) {
    if (p.empty()) return true;
    std::error_code ec;
    std::filesystem::create_directories(p, ec);
#ifndef HVPN_WINDOWS
    if (!ec) chmod(p.c_str(), mode);
#endif
    return !ec || std::filesystem::is_directory(p);
}

std::filesystem::path home_dir() {
#ifdef HVPN_WINDOWS
    const char* h = std::getenv("USERPROFILE");
    if (h && *h) return h;
    const char* d = std::getenv("HOMEDRIVE");
    const char* p = std::getenv("HOMEPATH");
    if (d && p) return std::string(d) + p;
    return "C:\\";
#else
    const char* h = std::getenv("HOME");
    if (h && *h) return h;
    return "/tmp";
#endif
}

std::filesystem::path config_dir() {
#ifdef HVPN_WINDOWS
    const char* a = std::getenv("APPDATA");
    if (a && *a) return std::filesystem::path(a) / "hvpn";
    return home_dir() / "hvpn";
#else
    const char* x = std::getenv("XDG_CONFIG_HOME");
    if (x && *x) return std::filesystem::path(x) / "hvpn";
    return home_dir() / ".config" / "hvpn";
#endif
}

std::string format_bytes(uint64_t n) {
    const char* u[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double v = static_cast<double>(n);
    int i = 0;
    while (v >= 1024.0 && i < 4) {
        v /= 1024.0;
        ++i;
    }
    char b[64];
    std::snprintf(b, sizeof(b), i == 0 ? "%.0f %s" : "%.2f %s", v, u[i]);
    return b;
}

std::string format_rate(double v) {
    return format_bytes(static_cast<uint64_t>(v)) + "/s";
}

std::string sanitize(std::string_view s) {
    std::string r;
    r.reserve(s.size());
    for (char c : s) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '.') r.push_back(c);
        else r.push_back('_');
    }
    return r;
}

int run_program(const std::vector<std::string>& argv) {
    if (argv.empty()) return -1;
#ifdef HVPN_WINDOWS
    std::string cmd;
    for (const auto& a : argv) {
        if (!cmd.empty()) cmd += ' ';
        cmd += '"';
        for (char c : a) {
            if (c == '"') cmd += "\\\"";
            else cmd += c;
        }
        cmd += '"';
    }
    std::vector<char> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessA(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return -1;
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return static_cast<int>(code);
#else
    std::vector<char*> args;
    args.reserve(argv.size() + 1);
    for (const auto& a : argv) args.push_back(const_cast<char*>(a.c_str()));
    args.push_back(nullptr);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        execv(args[0], args.data());
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
#endif
}

std::string json_escape(std::string_view s) {
    std::string r;
    r.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"': r += "\\\""; break;
            case '\\': r += "\\\\"; break;
            case '\n': r += "\\n"; break;
            case '\r': r += "\\r"; break;
            case '\t': r += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char b[8];
                    std::snprintf(b, sizeof(b), "\\u%04x", static_cast<unsigned char>(c));
                    r += b;
                } else {
                    r.push_back(c);
                }
        }
    }
    return r;
}

uint32_t ip_to_u32(const std::string& s) {
    unsigned a = 0, b = 0, c = 0, d = 0;
    char extra = 0;
    if (std::sscanf(s.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) return 0;
    if (a > 255 || b > 255 || c > 255 || d > 255) return 0;
    return (a << 24) | (b << 16) | (c << 8) | d;
}

std::string u32_to_ip(uint32_t v) {
    char b[32];
    std::snprintf(b, sizeof(b), "%u.%u.%u.%u", (v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255);
    return b;
}

bool ip_in_cidr(uint32_t ip, uint32_t net, uint32_t mask) {
    return (ip & mask) == (net & mask);
}

bool parse_cidr(const std::string& s, uint32_t& net, uint32_t& mask) {
    auto p = s.find('/');
    if (p == std::string::npos) return false;
    uint32_t ip = ip_to_u32(s.substr(0, p));
    int bits = std::atoi(s.substr(p + 1).c_str());
    if (bits < 0 || bits > 32) return false;
    net = ip;
    mask = bits == 0 ? 0 : (0xffffffffu << (32 - bits));
    return true;
}

}
