#pragma once

#include <functional>
#include <mutex>
#include <string>

namespace hvpn {

enum class LogLevel { Debug = 0, Info = 1, Warn = 2, Error = 3 };

class Logger {
public:
    static Logger& instance();
    void set_level(LogLevel l);
    void set_file(const std::string& path);
    void set_sink(std::function<void(LogLevel, const std::string&)> sink);
    void write(LogLevel l, const std::string& msg);

private:
    Logger() = default;
    std::mutex mu_;
    LogLevel level_ = LogLevel::Info;
    std::string file_;
    std::function<void(LogLevel, const std::string&)> sink_;
};

void log_debug(const std::string& m);
void log_info(const std::string& m);
void log_warn(const std::string& m);
void log_error(const std::string& m);

}
