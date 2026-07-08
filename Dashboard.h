#pragma once
#include <windows.h>
#include <atomic>
#include <mutex>
#include <string>
#include <vector>
#include <deque>
#include <chrono>

struct ID3D11Device;
struct ID3D11DeviceContext;
struct IDXGISwapChain;
struct ID3D11RenderTargetView;
struct ImFont; // forward declare — full include is in Dashboard.cpp

// ============================================================================
// Dashboard — minimal frameless overlay.
//
// Clean professional design:
//   - Top: thin header bar (draggable) with logo + live status
//   - Middle: scrolling log panel (the main content)
//   - Bottom: 3 buttons (Pin / Minimize / Quit)
//
// Only the header is draggable — the log panel and buttons work normally.
// ============================================================================

class Dashboard {
public:
    Dashboard();
    ~Dashboard();

    bool Init();
    void Run();
    void Shutdown();
    void RequestExit() { shouldExit_ = true; }

private:
    HWND hwnd_ = nullptr;
    static LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);

    // DX11
    ID3D11Device*           d3dDevice_ = nullptr;
    ID3D11DeviceContext*    d3dContext_ = nullptr;
    IDXGISwapChain*         swapChain_ = nullptr;
    ID3D11RenderTargetView* rtv_ = nullptr;
    bool CreateDeviceAndSwapChain();
    void CreateRenderTarget();
    void CleanupRenderTarget();

    // ImGui
    bool InitImGui();
    void ApplyStyle();
    void RenderUI();
    ImFont* uiFont_ = nullptr;   // Segoe UI — for brand/buttons/status
    ImFont* monoFont_ = nullptr; // Consolas — for log panel

    // Log capture
    void OnLog(int level, const std::string& msg);
    void ParseLogForState(int level, const std::string& msg);

    struct LogEntry {
        std::chrono::system_clock::time_point ts;
        int level;
        std::string msg;
    };
    std::mutex logMutex_;
    std::deque<LogEntry> logEntries_;
    int logCount_ = 0;
    int selectedLogLine_ = -1;          // which line is selected for Ctrl+C
    std::atomic<bool> scrollToBottom_{true}; // auto-scroll on new entries

    // Per-session state (what users care about at a glance)
    std::atomic<bool>   sessionActive_{false};
    std::chrono::steady_clock::time_point sessionStart_;
    std::atomic<int>    authState_{0};          // 0=waiting, 1=ok, 2=fail
    std::atomic<bool>   jwtCaptured_{false};    // JWT extracted from 0x65 packet
    std::atomic<int>    pipeHeartbeatCount_{0}; // 0x03 → 0x04 exchanges
    std::atomic<int>    gwHeartbeatCount_{0};   // successful gateway keepalives
    std::atomic<bool>   sent3e9_{false};        // one-time 0x3E9 handshake done
    std::atomic<int>    roundCount_{0};         // 0x64 session validation count
    std::atomic<int>    matchCount_{0};         // 0x67 match start count

    // UI state
    std::atomic<bool>   pinned_{false};
    std::atomic<bool>   shouldExit_{false};

    void TogglePin();
};
