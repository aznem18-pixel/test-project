#include "ConsoleLogger.h"
#include <cstdio>
#include <cstdarg>
#include <windows.h>
#include <ctime>
#include <iomanip>
#include <sstream>

// ANSI color codes
#define ANSI_RESET   "\033[0m"
#define ANSI_BOLD    "\033[1m"
#define ANSI_DIM     "\033[2m"
#define ANSI_RED     "\033[31m"
#define ANSI_GREEN   "\033[32m"
#define ANSI_YELLOW  "\033[33m"
#define ANSI_CYAN    "\033[36m"
#define ANSI_WHITE   "\033[37m"
#define ANSI_BRED    "\033[1;31m"
#define ANSI_BWHITE  "\033[1;37m"
#define ANSI_BG_DARK "\033[48;2;30;12;2m"

static const char* LevelColor(LogLevel level) {
    switch (level) {
        case LOG_OK:    return ANSI_GREEN;
        case LOG_WARN:  return ANSI_YELLOW;
        case LOG_ERROR: return ANSI_BRED;
        default:        return ANSI_WHITE;
    }
}

ConsoleLogger& ConsoleLogger::Instance() {
    static ConsoleLogger inst;
    return inst;
}

static void PrintBanner() {
    const char* banner =
        ANSI_BRED ANSI_BOLD
        "   +-----------------------------------------------+\n"
        "   |                                               |\n"
        "   |    " ANSI_BWHITE "N   N EEEEE V   V EEEEE RRRR   W   W III N   N" ANSI_BRED "    |\n"
        "   |    " ANSI_BWHITE "NN  N E     V   V E     R   R  W   W  I  NN  N" ANSI_BRED "    |\n"
        "   |    " ANSI_BWHITE "N N N EEE   V   V EEE   RRRR   W   W  I  N N N" ANSI_BRED "    |\n"
        "   |    " ANSI_BWHITE "N  NN E      V V  E     R  R   W W W  I  N  NN" ANSI_BRED "    |\n"
        "   |    " ANSI_BWHITE "N   N EEEEE   V   EEEEE R   R   W W   I  N   N" ANSI_BRED "    |\n"
        "   |                                               |\n"
        "   +-----------------------------------------------+\n" ANSI_RESET;
    printf("%s", banner);
    fflush(stdout);
}

void ConsoleLogger::Init() {
    // Try to attach to a parent console (if launched from cmd). If there's no
    // console (WIN32_EXECUTABLE), this silently fails — the dashboard UI
    // receives all log lines via the callback instead.
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (GetConsoleMode(hOut, &mode)) {
        mode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
        color_ = SetConsoleMode(hOut, mode) != 0;
    }
    if (color_) {
        printf(ANSI_BG_DARK);
        fflush(stdout);
        PrintBanner();
    }
}

void ConsoleLogger::PrintTime() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    if (color_) {
        printf(ANSI_DIM "[%02d:%02d:%02d.%03d]" ANSI_RESET " ",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    } else {
        printf("[%02d:%02d:%02d.%03d] ",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    }
}

void ConsoleLogger::PrintPrefix() {
    if (color_) {
        printf(ANSI_BRED ANSI_BOLD "[NeverWIN]" ANSI_RESET " ");
    } else {
        printf("[NeverWIN] ");
    }
}

void ConsoleLogger::Log(const char* fmt, ...) {
    std::lock_guard<std::mutex> lock(m_);
    PrintTime();
    PrintPrefix();
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    vprintf(fmt, ap);
    va_end(ap);
    if (color_) printf(ANSI_RESET);
    printf("\n");
    fflush(stdout);
    // Invoke callback with the formatted message (no timestamp/prefix).
    char buf[2048];
    vsnprintf(buf, sizeof(buf), fmt, ap2);
    va_end(ap2);
    InvokeCallback(LOG_INFO, buf);
}

void ConsoleLogger::Log(LogLevel level, const char* fmt, ...) {
    std::lock_guard<std::mutex> lock(m_);
    PrintTime();
    PrintPrefix();
    if (color_) printf("%s", LevelColor(level));
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    vprintf(fmt, ap);
    va_end(ap);
    if (color_) printf(ANSI_RESET);
    printf("\n");
    fflush(stdout);
    char buf[2048];
    vsnprintf(buf, sizeof(buf), fmt, ap2);
    va_end(ap2);
    InvokeCallback(level, buf);
}

void ConsoleLogger::InvokeCallback(LogLevel level, const char* msg) {
    if (callback_) {
        try { callback_(level, msg); } catch (...) { /* swallow */ }
    }
}

void ConsoleLogger::HexDump(const char* label, const void* data, size_t len) {
    std::lock_guard<std::mutex> lock(m_);
    PrintTime();
    PrintPrefix();
    if (color_) printf(ANSI_CYAN);
    printf("%s (%zu bytes):" ANSI_RESET "\n", label, len);
    auto* bytes = static_cast<const uint8_t*>(data);
    for (size_t i = 0; i < len; i += 16) {
        if (color_) printf(ANSI_DIM "  %04zx: " ANSI_RESET, i);
        else       printf("  %04zx: ", i);
        for (size_t j = 0; j < 16 && i + j < len; ++j)
            printf("%02x ", bytes[i + j]);
        for (size_t j = 16; j < 16 * 3 - 1 && i + j < len; ++j);
        printf(" ");
        for (size_t j = 0; j < 16 && i + j < len; ++j) {
            char c = static_cast<char>(bytes[i + j]);
            printf("%c", (c >= 32 && c < 127) ? c : '.');
        }
        printf("\n");
    }
    fflush(stdout);
}

void ConsoleLogger::SetTitle(const char* title) {
    SetConsoleTitleA(title);
}
