#pragma once
#include <string>
#include <mutex>
#include <functional>

enum LogLevel {
    LOG_INFO,
    LOG_OK,
    LOG_WARN,
    LOG_ERROR,
    LOG_RAW
};

// Callback signature: (level, message) — called on every log line.
// Used by the Dashboard to capture log output without coupling.
using LogCallback = std::function<void(LogLevel, const std::string&)>;

class ConsoleLogger {
public:
    static ConsoleLogger& Instance();
    void Init();
    void Log(const char* fmt, ...);
    void Log(LogLevel level, const char* fmt, ...);
    void HexDump(const char* label, const void* data, size_t len);
    void SetTitle(const char* title);

    // Register a callback that receives every formatted log line.
    // The callback is invoked under the logger mutex, so it must not call
    // back into ConsoleLogger (deadlock). Keep it fast.
    void SetCallback(LogCallback cb) { callback_ = std::move(cb); }
private:
    ConsoleLogger() = default;
    std::mutex m_;
    void PrintTime();
    void PrintPrefix();
    void InvokeCallback(LogLevel level, const char* msg);
    bool color_ = false;
    LogCallback callback_;
};
