#include "Dashboard.h"
#include "ConsoleLogger.h"
#include <d3d11.h>
#include <dwmapi.h>
#include <windowsx.h>  // GET_X_LPARAM, GET_Y_LPARAM
#include <cstring>
#include <cstdio>
#include <regex>

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "dwmapi.lib")

#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

// ============================================================================
// Constants
// ============================================================================
static const wchar_t* kClassName = L"NeverWIN_Dashboard";
static const int kWindowWidth  = 600;
static const int kWindowHeight = 440;

// ============================================================================
// Helpers
// ============================================================================

static std::string FormatDuration(std::chrono::steady_clock::time_point start) {
    if (start.time_since_epoch().count() == 0) return "00:00:00";
    auto now = std::chrono::steady_clock::now();
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - start).count();
    int total = (int)(ms / 1000);
    int h = total / 3600;
    int m = (total % 3600) / 60;
    int s = total % 60;
    char buf[16];
    snprintf(buf, sizeof(buf), "%02d:%02d:%02d", h, m, s);
    return buf;
}

static ImVec4 LevelColor(int level) {
    switch (level) {
        case 1: return ImVec4(0.30f, 0.85f, 0.40f, 1.0f); // OK - green
        case 2: return ImVec4(0.95f, 0.80f, 0.20f, 1.0f); // WARN - yellow
        case 3: return ImVec4(0.95f, 0.30f, 0.30f, 1.0f); // ERROR - red
        default: return ImVec4(0.70f, 0.72f, 0.76f, 1.0f); // INFO - soft gray
    }
}

// ============================================================================
// Constructor / Destructor
// ============================================================================

Dashboard::Dashboard() {}
Dashboard::~Dashboard() { Shutdown(); }

// ============================================================================
// Init
// ============================================================================

bool Dashboard::Init() {
    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = Dashboard::WndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.lpszClassName = kClassName;
    RegisterClassExW(&wc);

    // WS_POPUP | WS_SIZEBOX = frameless + resizable border. WS_EX_LAYERED = transparency.
    DWORD style = WS_POPUP | WS_SIZEBOX;
    DWORD exStyle = WS_EX_LAYERED | WS_EX_APPWINDOW;

    int screenW = GetSystemMetrics(SM_CXSCREEN);
    int screenH = GetSystemMetrics(SM_CYSCREEN);
    int x = (screenW - kWindowWidth) / 2;
    int y = (screenH - kWindowHeight) / 2;

    hwnd_ = CreateWindowExW(exStyle, kClassName, L"NeverWIN",
        style, x, y, kWindowWidth, kWindowHeight,
        nullptr, nullptr, wc.hInstance, this);

    if (!hwnd_) return false;

    // DWM transparency
    MARGINS margins = { -1 };
    DwmExtendFrameIntoClientArea(hwnd_, &margins);
    SetLayeredWindowAttributes(hwnd_, 0, 250, LWA_ALPHA);

    SetWindowLongPtrW(hwnd_, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));

    if (!CreateDeviceAndSwapChain()) return false;
    CreateRenderTarget();
    if (!InitImGui()) return false;
    ApplyStyle();

    ConsoleLogger::Instance().SetCallback(
        [this](int level, const std::string& msg) { OnLog(level, msg); });

    ShowWindow(hwnd_, SW_SHOW);
    UpdateWindow(hwnd_);
    return true;
}

// ============================================================================
// DX11
// ============================================================================

bool Dashboard::CreateDeviceAndSwapChain() {
    DXGI_SWAP_CHAIN_DESC scd = {};
    scd.BufferCount = 2;
    scd.BufferDesc.Width = kWindowWidth;
    scd.BufferDesc.Height = kWindowHeight;
    scd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    scd.BufferDesc.RefreshRate.Numerator = 60;
    scd.BufferDesc.RefreshRate.Denominator = 1;
    scd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    scd.OutputWindow = hwnd_;
    scd.SampleDesc.Count = 1;
    scd.Windowed = TRUE;
    scd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    UINT flags = 0;
    D3D_FEATURE_LEVEL featureLevel;
    const D3D_FEATURE_LEVEL featureLevels[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };

    HRESULT hr = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, flags,
        featureLevels, 2, D3D11_SDK_VERSION,
        &scd, &swapChain_, &d3dDevice_, &featureLevel, &d3dContext_);

    if (FAILED(hr)) {
        hr = D3D11CreateDeviceAndSwapChain(
            nullptr, D3D_DRIVER_TYPE_WARP, nullptr, flags,
            featureLevels, 2, D3D11_SDK_VERSION,
            &scd, &swapChain_, &d3dDevice_, &featureLevel, &d3dContext_);
        if (FAILED(hr)) return false;
    }
    return true;
}

void Dashboard::CreateRenderTarget() {
    ID3D11Texture2D* backBuffer = nullptr;
    swapChain_->GetBuffer(0, IID_PPV_ARGS(&backBuffer));
    if (backBuffer) {
        d3dDevice_->CreateRenderTargetView(backBuffer, nullptr, &rtv_);
        backBuffer->Release();
    }
}

void Dashboard::CleanupRenderTarget() {
    if (rtv_) { rtv_->Release(); rtv_ = nullptr; }
}

// ============================================================================
// ImGui
// ============================================================================

bool Dashboard::InitImGui() {
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    // Disable keyboard/gamepad navigation entirely — we don't use it and it
    // causes ImGui to draw red/coloured navigation highlight boxes when
    // hovering the log panel, and show Ctrl+? navigation hint popups.
    io.ConfigFlags &= ~ImGuiConfigFlags_NavEnableKeyboard;
    io.ConfigFlags &= ~ImGuiConfigFlags_NavEnableGamepad;

    // Load Segoe UI (the standard Windows font) for the UI chrome — brand
    // name, buttons, status. Falls back to default if not found.
    // Font size 16 = comfortable for headers and buttons.
    ImFontConfig cfg;
    cfg.OversampleH = 2;
    cfg.OversampleV = 1;
    ImFont* uiFont = io.Fonts->AddFontFromFileTTF(
        "C:\\Windows\\Fonts\\segoeui.ttf", 16.0f, &cfg,
        io.Fonts->GetGlyphRangesDefault());
    if (!uiFont) {
        // Fallback: Segoe UI variant
        uiFont = io.Fonts->AddFontFromFileTTF(
            "C:\\Windows\\Fonts\\SegoeUI.ttf", 16.0f, &cfg,
            io.Fonts->GetGlyphRangesDefault());
    }
    if (!uiFont) {
        // Final fallback: default font
        io.Fonts->AddFontDefault();
    }

    // Load Cascadia Mono (or Consolas) for the log panel — monospace makes
    // timestamps align and feels "developer tool" professional.
    ImFont* monoFont = io.Fonts->AddFontFromFileTTF(
        "C:\\Windows\\Fonts\\consola.ttf", 14.0f, &cfg,
        io.Fonts->GetGlyphRangesDefault());
    if (!monoFont) {
        monoFont = io.Fonts->AddFontFromFileTTF(
            "C:\\Windows\\Fonts\\Consolas.ttf", 14.0f, &cfg,
            io.Fonts->GetGlyphRangesDefault());
    }
    // Stash both fonts for later use. ImGui::PushFont takes ImFont*.
    // We store them via a static so RenderUI can access them.
    // (Set to nullptr if loading failed — ImGui will use the default.)
    uiFont_  = uiFont;
    monoFont_ = monoFont;

    io.FontGlobalScale = 1.0f;

    if (!ImGui_ImplWin32_Init(hwnd_)) return false;
    if (!ImGui_ImplDX11_Init(d3dDevice_, d3dContext_)) return false;
    return true;
}

void Dashboard::ApplyStyle() {
    ImGuiStyle& s = ImGui::GetStyle();
    s.WindowRounding = 10.0f;
    s.FrameRounding = 5.0f;
    s.GrabRounding = 3.0f;
    s.ScrollbarRounding = 4.0f;
    s.WindowBorderSize = 0.0f;
    s.FrameBorderSize = 0.0f;
    s.WindowPadding = ImVec2(0, 0);
    s.FramePadding = ImVec2(12, 6);
    s.ItemSpacing = ImVec2(8, 6);

    ImVec4* c = s.Colors;
    // Deep black + crimson theme
    c[ImGuiCol_WindowBg]        = ImVec4(0.06f, 0.06f, 0.07f, 0.98f);
    c[ImGuiCol_ChildBg]         = ImVec4(0.06f, 0.06f, 0.07f, 0.98f);
    c[ImGuiCol_Border]          = ImVec4(0.20f, 0.10f, 0.10f, 0.40f);
    c[ImGuiCol_Text]            = ImVec4(0.92f, 0.92f, 0.94f, 1.0f);
    c[ImGuiCol_TextDisabled]    = ImVec4(0.50f, 0.50f, 0.53f, 1.0f);
    c[ImGuiCol_FrameBg]         = ImVec4(0.12f, 0.12f, 0.14f, 1.0f);
    c[ImGuiCol_Button]          = ImVec4(0.14f, 0.14f, 0.16f, 1.0f);
    c[ImGuiCol_ButtonHovered]   = ImVec4(0.50f, 0.14f, 0.14f, 1.0f);
    c[ImGuiCol_ButtonActive]    = ImVec4(0.70f, 0.18f, 0.18f, 1.0f);
    c[ImGuiCol_Header]          = ImVec4(0.50f, 0.14f, 0.14f, 1.0f);
    c[ImGuiCol_CheckMark]       = ImVec4(0.86f, 0.20f, 0.20f, 1.0f);
    c[ImGuiCol_ScrollbarBg]     = ImVec4(0.04f, 0.04f, 0.05f, 0.5f);
    c[ImGuiCol_ScrollbarGrab]   = ImVec4(0.30f, 0.12f, 0.12f, 0.7f);
    c[ImGuiCol_ScrollbarGrabHovered] = ImVec4(0.50f, 0.15f, 0.15f, 0.9f);
    c[ImGuiCol_Separator]       = ImVec4(0.20f, 0.10f, 0.10f, 0.30f);
    c[ImGuiCol_NavHighlight]    = ImVec4(0.0f,  0.0f,  0.0f,  0.0f);  // invisible — nav disabled
}

// ============================================================================
// Log capture
// ============================================================================

void Dashboard::OnLog(int level, const std::string& msg) {
    std::lock_guard<std::mutex> lk(logMutex_);
    // DEBUG MODE IS ALWAYS ON — log everything raw so we can diagnose issues.
    // No sanitization. Every byte change, every error, every state transition
    // is visible. This is a developer tool, not a buyer-facing product.
    logEntries_.push_back({ std::chrono::system_clock::now(), level, msg });
    if (logEntries_.size() > 500) logEntries_.pop_front();
    logCount_++;
    scrollToBottom_.store(true);
    ParseLogForState(level, msg);
}

void Dashboard::ParseLogForState(int level, const std::string& msg) {
    if (msg.find("Session established") != std::string::npos) {
        sessionActive_ = true;
        jwtCaptured_   = false; // reset per-session flags
        sent3e9_       = false;
        pipeHeartbeatCount_ = 0;
        gwHeartbeatCount_   = 0;
        authState_     = 0;
        sessionStart_  = std::chrono::steady_clock::now();
    }
    if (msg.find("Gateway authenticated") != std::string::npos) authState_ = 1;
    if (msg.find("Gateway auth failed") != std::string::npos)   authState_ = 2;
    if (msg.find("JWT captured") != std::string::npos)          jwtCaptured_ = true;
    if (msg.find("Heartbeat pong sent") != std::string::npos)   pipeHeartbeatCount_++;
    if (msg.find("sent 0x3E9") != std::string::npos)            sent3e9_ = true;
    if (msg.find("Heartbeat OK") != std::string::npos)          gwHeartbeatCount_++;
    // Round/match tracking — parse from log messages
    // Match start: "=== MATCH N STARTED (round 1) ==="
    if (msg.find("MATCH ") != std::string::npos && msg.find("STARTED") != std::string::npos) {
        matchCount_++;
        roundCount_ = 1; // match start sets round to 1
    }
    // Round transition: "=== MATCH N ROUND M ==="
    // Don't match "0x64: round N" lines (those are session refresh logs)
    else if (msg.find("ROUND ") != std::string::npos && msg.find("0x64") == std::string::npos) {
        roundCount_++;
    }
    // Lobby return: reset rounds
    if (msg.find("LOBBY RETURN DETECTED") != std::string::npos) {
        roundCount_ = 0;
    }
}

// ============================================================================
// Render — minimal clean UI
// ============================================================================

void Dashboard::RenderUI() {
    ImGui::SetNextWindowPos(ImVec2(0, 0));
    ImGui::SetNextWindowSize(ImGui::GetIO().DisplaySize);
    ImGui::Begin("##Dashboard", nullptr,
        ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
        ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoBringToFrontOnFocus |
        ImGuiWindowFlags_NoNavFocus | ImGuiWindowFlags_NoCollapse |
        ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoNav);

    float winW = ImGui::GetWindowWidth();
    float winH = ImGui::GetWindowHeight();
    ImDrawList* dl = ImGui::GetWindowDrawList();

    // ========== HEADER (48px, clean dark with subtle accent) ==========
    const float headerH = 48.0f;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.09f, 0.09f, 0.11f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0, 0, 0, 0));
    ImGui::BeginChild("##header", ImVec2(winW, headerH), false);
    {
        // ---- Logo: clean rounded square with checkmark ----
        // Simple geometry that always renders crisply — no arcs that can
        // glitch at small sizes.
        ImVec2 logoPos = ImGui::GetCursorScreenPos();
        float lx = logoPos.x + 16;
        float ly = logoPos.y + 10;
        float ls = 28;  // logo size (square)
        float r  = 6.0f; // corner radius

        // Background: dark red, rounded square
        dl->AddRectFilled(
            ImVec2(lx, ly),
            ImVec2(lx + ls, ly + ls),
            IM_COL32(80, 16, 16, 255), r);
        // Inner fill: brighter red, inset 2px — gives depth
        dl->AddRectFilled(
            ImVec2(lx + 2, ly + 2),
            ImVec2(lx + ls - 2, ly + ls - 2),
            IM_COL32(180, 36, 36, 255), r - 1);
        // Thin bright border
        dl->AddRect(
            ImVec2(lx, ly),
            ImVec2(lx + ls, ly + ls),
            IM_COL32(220, 60, 60, 255), r, 0, 1.0f);

        // White checkmark — 3 points, thick polyline
        // Center the checkmark in the square
        float cx = lx + ls / 2;
        float cy = ly + ls / 2 + 1;
        ImVec2 checkPts[3] = {
            ImVec2(cx - 6, cy),              // left point
            ImVec2(cx - 2, cy + 5),          // bottom point
            ImVec2(cx + 7, cy - 5),          // right point
        };
        dl->AddPolyline(checkPts, 3, IM_COL32(255, 255, 255, 255), false, 2.8f);

        // ---- Brand name, vertically centered with logo ----
        // logo center Y = ly + ls/2
        // We want text baseline to match logo center
        const char* brandFull = "NeverWIN";
        ImVec2 brandSize = ImGui::CalcTextSize(brandFull);
        float brandX = lx + ls + 10;
        float brandY = ly + (ls - brandSize.y) / 2; // center on logo
        // Draw "Never" in white + "WIN" in red
        const char* neverPart = "Never";
        const char* winPart = "WIN";
        ImVec2 neverSize = ImGui::CalcTextSize(neverPart);
        ImVec2 winSize   = ImGui::CalcTextSize(winPart);
        dl->AddText(uiFont_, 16.0f, ImVec2(brandX, brandY), IM_COL32(236, 236, 240, 255), neverPart);
        dl->AddText(uiFont_, 16.0f, ImVec2(brandX + neverSize.x, brandY), IM_COL32(220, 50, 50, 255), winPart);

        // ---- Right side: status pill ----
        const char* statusText = !sessionActive_ ? "Offline" :
                                 (authState_ == 1) ? "Connected" :
                                 (authState_ == 2) ? "Failed" : "Waiting";
        ImU32 statusCol = !sessionActive_ ? IM_COL32(120, 120, 125, 255) :
                          (authState_ == 1) ? IM_COL32(52, 211, 153, 255) :
                          (authState_ == 2) ? IM_COL32(239, 68, 68, 255) :
                                              IM_COL32(234, 179, 8, 255);

        // Measure status text + dot
        ImVec2 statusSize = ImGui::CalcTextSize(statusText);
        float pillPadX = 10;
        float pillH = 24;
        float pillW = statusSize.x + 16 + pillPadX * 2; // dot(8) + gap(8) + text + padding
        float pillX = winW - pillW - 16;
        float pillY = 12 + (24 - pillH) / 2;

        // Pill background
        dl->AddRectFilled(
            ImVec2(pillX, pillY),
            ImVec2(pillX + pillW, pillY + pillH),
            IM_COL32(20, 20, 24, 255), pillH / 2);
        // Status dot
        dl->AddCircleFilled(
            ImVec2(pillX + pillPadX + 4, pillY + pillH / 2),
            4, statusCol, 12);
        // Status text
        dl->AddText(uiFont_, 16.0f,
            ImVec2(pillX + pillPadX + 16, pillY + (pillH - statusSize.y) / 2),
            IM_COL32(220, 220, 225, 255), statusText);

        // Session timer (left of pill, muted)
        if (sessionActive_) {
            std::string timer = FormatDuration(sessionStart_);
            ImVec2 timerSize = ImGui::CalcTextSize(timer.c_str());
            float timerX = pillX - timerSize.x - 12;
            float timerY = 12 + (24 - timerSize.y) / 2;
            dl->AddText(uiFont_, 16.0f, ImVec2(timerX, timerY), IM_COL32(140, 140, 145, 255), timer.c_str());
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleColor(2);

    // Thin accent line under header (subtle red)
    ImVec2 linePos = ImGui::GetCursorScreenPos();
    dl->AddRectFilled(
        ImVec2(linePos.x, linePos.y),
        ImVec2(linePos.x + winW, linePos.y + 1),
        IM_COL32(60, 20, 20, 255));

    // ========== STATS BAR (30px, key indicators at a glance) ==========
    const float statsH = 30.0f;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.08f, 0.08f, 0.10f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0, 0, 0, 0));
    ImGui::BeginChild("##stats", ImVec2(winW, statsH), false);
    {
        if (uiFont_) ImGui::PushFont(uiFont_);
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(18, 0));

        // Vertically center items inside the 30px bar
        float itemH = ImGui::GetTextLineHeight();
        ImGui::SetCursorPos(ImVec2(12, (statsH - itemH) / 2.0f));

        auto Stat = [&](const char* label, const char* value, ImVec4 valCol) {
            ImGui::TextColored(ImVec4(0.43f, 0.44f, 0.46f, 1.0f), "%s", label);
            ImGui::SameLine(0, 4);
            ImGui::TextColored(valCol, "%s", value);
            ImGui::SameLine();
        };

        ImVec4 green  = ImVec4(0.20f, 0.83f, 0.60f, 1.0f);
        ImVec4 dim    = ImVec4(0.55f, 0.55f, 0.58f, 1.0f);
        ImVec4 red    = ImVec4(0.94f, 0.27f, 0.27f, 1.0f);
        ImVec4 blue   = ImVec4(0.58f, 0.64f, 0.72f, 1.0f);

        Stat("JWT",     jwtCaptured_  ? "OK"     : "...",    jwtCaptured_    ? green : dim);
        Stat("3E9",     sent3e9_      ? "sent"   : "wait",   sent3e9_        ? green : dim);

        char phb[16], ghb[16], rnd[16], mch[16];
        snprintf(phb, sizeof(phb), "%d", pipeHeartbeatCount_.load());
        snprintf(ghb, sizeof(ghb), "%d", gwHeartbeatCount_.load());
        snprintf(rnd, sizeof(rnd), "%d", roundCount_.load());
        snprintf(mch, sizeof(mch), "%d", matchCount_.load());
        Stat("Pipe HB", phb, blue);
        Stat("GW HB",   ghb, blue);
        Stat("Rounds",  rnd, green);
        Stat("Matches", mch, green);

        ImGui::PopStyleVar();
        if (uiFont_) ImGui::PopFont();
    }
    ImGui::EndChild();
    ImGui::PopStyleColor(2);

    // Thin separator under stats bar
    ImVec2 statsSep = ImGui::GetCursorScreenPos();
    ImGui::GetWindowDrawList()->AddRectFilled(
        ImVec2(statsSep.x, statsSep.y),
        ImVec2(statsSep.x + winW, statsSep.y + 1),
        IM_COL32(30, 30, 35, 255));

    // ========== LOG PANEL (fills middle) ==========
    float footerH = 44;
    float logH = winH - headerH - statsH - footerH - 3;

    ImGui::BeginChild("##log", ImVec2(winW, logH), false,
        ImGuiWindowFlags_AlwaysVerticalScrollbar |
        ImGuiWindowFlags_NoNav | ImGuiWindowFlags_NoNavInputs);
    {
        if (monoFont_) ImGui::PushFont(monoFont_);
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 1));

        // Selectable row colors (transparent by default, subtle red tint on hover/select)
        ImGui::PushStyleColor(ImGuiCol_Header,        ImVec4(0.28f, 0.10f, 0.10f, 0.50f));
        ImGui::PushStyleColor(ImGuiCol_HeaderHovered, ImVec4(0.18f, 0.07f, 0.07f, 0.35f));
        ImGui::PushStyleColor(ImGuiCol_HeaderActive,  ImVec4(0.35f, 0.12f, 0.12f, 0.65f));

        {
            std::lock_guard<std::mutex> lk(logMutex_);
            int n = (int)logEntries_.size();
            for (int i = 0; i < n; ++i) {
                auto& e = logEntries_[i];
                if (e.msg.empty()) continue;

                bool isSelected = (selectedLogLine_ == i);

                // Invisible selectable spanning the full row — handles click & highlight.
                // The actual text is rendered below it via SameLine.
                char sid[24];
                snprintf(sid, sizeof(sid), "##r%d", i);
                if (ImGui::Selectable(sid, isSelected,
                        ImGuiSelectableFlags_SpanAllColumns,
                        ImVec2(winW - 20.0f, 0.0f))) {
                    selectedLogLine_ = i;
                }

                // Overlay timestamp + message on the same row
                ImGui::SameLine(8.0f);
                auto t = std::chrono::system_clock::to_time_t(e.ts);
                struct tm lt; localtime_s(&lt, &t);
                ImGui::TextColored(ImVec4(0.38f, 0.38f, 0.42f, 1.0f),
                    "%02d:%02d:%02d ", lt.tm_hour, lt.tm_min, lt.tm_sec);
                ImGui::SameLine(0, 6);
                ImGui::TextColored(LevelColor(e.level), "%s", e.msg.c_str());
            }
        }

        // Ctrl+C — copy the selected log line to the system clipboard
        ImGuiIO& io2 = ImGui::GetIO();
        if ((ImGui::IsWindowHovered() || ImGui::IsWindowFocused()) &&
            io2.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_C, false)) {
            std::lock_guard<std::mutex> lk(logMutex_);
            if (selectedLogLine_ >= 0 && selectedLogLine_ < (int)logEntries_.size()) {
                auto& e = logEntries_[selectedLogLine_];
                auto t = std::chrono::system_clock::to_time_t(e.ts);
                struct tm lt; localtime_s(&lt, &t);
                char buf[2048];
                snprintf(buf, sizeof(buf), "%02d:%02d:%02d  %s",
                    lt.tm_hour, lt.tm_min, lt.tm_sec, e.msg.c_str());
                ImGui::SetClipboardText(buf);
            }
        }

        // Auto-scroll: jump to bottom when new entries arrive.
        // Stop auto-scrolling if the user has scrolled up (more than 10px from bottom).
        if (scrollToBottom_.exchange(false)) {
            float scrollY    = ImGui::GetScrollY();
            float scrollMaxY = ImGui::GetScrollMaxY();
            if (scrollMaxY <= 0.0f || scrollY >= scrollMaxY - 10.0f) {
                ImGui::SetScrollHereY(1.0f);
            }
        }

        ImGui::PopStyleColor(3);
        ImGui::PopStyleVar();
        if (monoFont_) ImGui::PopFont();
    }
    ImGui::EndChild();

    // ========== FOOTER (3 buttons, clean) ==========
    ImGui::SetCursorPosY(winH - footerH);
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.09f, 0.09f, 0.11f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0, 0, 0, 0));
    ImGui::BeginChild("##footer", ImVec2(winW, footerH), false);
    {
        // Top border line
        ImDrawList* fdl = ImGui::GetWindowDrawList();
        ImVec2 fp = ImGui::GetCursorScreenPos();
        fdl->AddRectFilled(
            ImVec2(fp.x, fp.y - 1),
            ImVec2(fp.x + winW, fp.y),
            IM_COL32(40, 40, 45, 255));

        // 3 buttons, centered
        float btnW = 92;
        float btnH = 26;
        float gap = 8;
        float totalW = btnW * 3 + gap * 2;
        ImGui::SetCursorPosX((winW - totalW) / 2);
        ImGui::SetCursorPosY((footerH - btnH) / 2);

        if (uiFont_) ImGui::PushFont(uiFont_);

        // Pin button — changes color when active
        if (pinned_) {
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.45f, 0.12f, 0.12f, 1.0f));
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.55f, 0.15f, 0.15f, 1.0f));
            ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.65f, 0.18f, 0.18f, 1.0f));
            ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 1.0f, 1.0f, 1.0f));
            if (ImGui::Button("Pinned", ImVec2(btnW, btnH))) TogglePin();
            ImGui::PopStyleColor(4);
        } else {
            if (ImGui::Button("Pin", ImVec2(btnW, btnH))) TogglePin();
        }
        ImGui::SameLine(0, gap);
        if (ImGui::Button("Minimize", ImVec2(btnW, btnH))) ShowWindow(hwnd_, SW_MINIMIZE);
        ImGui::SameLine(0, gap);

        // Cleanup & Quit — red. Performs deep cleanup (restores vgk/vgc
        // services) before exiting. This prevents VAN 68 on the next
        // VALORANT launch without the emulator.
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.20f, 0.06f, 0.06f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.50f, 0.12f, 0.12f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.65f, 0.16f, 0.16f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.95f, 0.40f, 0.40f, 1.0f));
        if (ImGui::Button("Cleanup & Quit", ImVec2(btnW, btnH))) shouldExit_ = true;
        ImGui::PopStyleColor(4);

        if (uiFont_) ImGui::PopFont();
    }
    ImGui::EndChild();
    ImGui::PopStyleColor(2);

    ImGui::End();
}

// ============================================================================
// Pin
// ============================================================================

void Dashboard::TogglePin() {
    pinned_ = !pinned_;
    HWND insertAfter = pinned_ ? HWND_TOPMOST : HWND_NOTOPMOST;
    SetWindowPos(hwnd_, insertAfter, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
}

// ============================================================================
// Run
// ============================================================================

void Dashboard::Run() {
    while (!shouldExit_) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) { shouldExit_ = true; break; }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (shouldExit_) break;

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();
        RenderUI();
        ImGui::Render();

        const float clearColor[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
        d3dContext_->OMSetRenderTargets(1, &rtv_, nullptr);
        d3dContext_->ClearRenderTargetView(rtv_, clearColor);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        swapChain_->Present(1, 0);
    }
}

// ============================================================================
// Shutdown
// ============================================================================

void Dashboard::Shutdown() {
    ConsoleLogger::Instance().SetCallback(nullptr);
    if (hwnd_) {
        ImGui_ImplDX11_Shutdown();
        ImGui_ImplWin32_Shutdown();
        ImGui::DestroyContext();
        CleanupRenderTarget();
        if (swapChain_) { swapChain_->Release(); swapChain_ = nullptr; }
        if (d3dContext_) { d3dContext_->Release(); d3dContext_ = nullptr; }
        if (d3dDevice_) { d3dDevice_->Release(); d3dDevice_ = nullptr; }
        DestroyWindow(hwnd_);
        hwnd_ = nullptr;
        UnregisterClassW(kClassName, GetModuleHandleW(nullptr));
    }
}

// ============================================================================
// WndProc — only header is draggable, rest works normally
// ============================================================================

LRESULT CALLBACK Dashboard::WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (ImGui_ImplWin32_WndProcHandler(hwnd, msg, wp, lp)) return true;

    Dashboard* self = reinterpret_cast<Dashboard*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
        case WM_NCHITTEST: {
            POINT p = { GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
            ScreenToClient(hwnd, &p);
            RECT rc;
            GetClientRect(hwnd, &rc);
            // Resize edge detection (7px border)
            int edge = 7;
            bool top    = p.y < edge;
            bool bottom = p.y >= rc.bottom - edge;
            bool left   = p.x < edge;
            bool right  = p.x >= rc.right - edge;
            if (top && left)       return HTTOPLEFT;
            if (top && right)      return HTTOPRIGHT;
            if (bottom && left)    return HTBOTTOMLEFT;
            if (bottom && right)   return HTBOTTOMRIGHT;
            if (top)               return HTTOP;
            if (bottom)            return HTBOTTOM;
            if (left)              return HTLEFT;
            if (right)             return HTRIGHT;

            // Footer zone (last 44px): contains buttons — keep as client.
            const int kFooterY = rc.bottom - 44;
            if (p.y >= kFooterY) return HTCLIENT;

            // Log scrollbar strip (right 16px, below stats bar).
            // The scrollbar must remain interactive (HTCLIENT) so the user
            // can grab and drag it. Everything else in the log body is a
            // caption (draggable) — log entries are selected via click, not
            // via native text selection, so HTCAPTION doesn't break them.
            const int kStatsBottom = 78; // header(48) + stats(30)
            if (p.y >= kStatsBottom && p.x >= rc.right - 16) return HTCLIENT;

            // Header, stats bar, and log body: draggable.
            return HTCAPTION;
        }
        case WM_CLOSE:
            if (self) self->shouldExit_ = true;
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        case WM_SIZE:
            if (self && self->d3dDevice_ && wp != SIZE_MINIMIZED) {
                self->CleanupRenderTarget();
                self->swapChain_->ResizeBuffers(0, LOWORD(lp), HIWORD(lp),
                    DXGI_FORMAT_R8G8B8A8_UNORM, 0);
                self->CreateRenderTarget();
            }
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}
