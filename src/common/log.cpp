#include "common/log.h"
#include "common/util.h"

#include <cstdio>
#include <fstream>

namespace hvpn {

Logger& Logger::instance() {
    static Logger l;
    return l;
}

void Logger::set_level(LogLevel l) {
    std::lock_guard<std::mutex> g(mu_);
    level_ = l;
}

void Logger::set_file(const std::string& path) {
    std::lock_guard<std::mutex> g(mu_);
    file_ = path;
}

void Logger::set_sink(std::function<void(LogLevel, const std::string&)> sink) {
    std::lock_guard<std::mutex> g(mu_);
    sink_ = std::move(sink);
}

void Logger::write(LogLevel l, const std::string& msg) {
    if (l < level_) return;
    static const char* names[] = {"debug", "info", "warn", "error"};
    std::string line = "[" + std::to_string(now_ms()) + "] [" + names[static_cast<int>(l)] + "] " + msg;
    std::lock_guard<std::mutex> g(mu_);
    std::fprintf(stderr, "%s\n", line.c_str());
    if (!file_.empty()) {
        std::ofstream f(file_, std::ios::app);
        if (f) f << line << "\n";
    }
    if (sink_) sink_(l, msg);
}

void log_debug(const std::string& m) { Logger::instance().write(LogLevel::Debug, m); }
void log_info(const std::string& m) { Logger::instance().write(LogLevel::Info, m); }
void log_warn(const std::string& m) { Logger::instance().write(LogLevel::Warn, m); }
void log_error(const std::string& m) { Logger::instance().write(LogLevel::Error, m); }

}
