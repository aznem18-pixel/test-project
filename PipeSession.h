#pragma once
#include <windows.h>
#include <vector>
#include <cstdint>
#include <string>
#include <atomic>
#include <mutex>
#include <chrono>

class GatewayClient;

// Session state shared between the pipe handler and the keepalive thread.
struct SessionState {
    std::mutex mtx;
    std::string jwt;
    std::string sid;
    std::chrono::steady_clock::time_point captured_at;
    std::atomic<bool> gateway_posted{false};
    // Per-connection protocol flags — reset at the start of each new pipe session.
    std::atomic<bool> gateway_returned_200{false};
    std::atomic<bool> sent_3e9{false};

    // Match/round tracking.
    std::atomic<int> match_count{0};
    std::atomic<int> round_count{0};
    std::atomic<bool> in_match{false};
    static constexpr int kRefreshEveryRounds = 3;

    // === NO-RESTART PROACTIVE REFRESH ===
    // The gateway session TTL is ~290s. Type 4 heartbeats don't reset it.
    // Every 240s (4 minutes), we proactively re-auth with the cached JWT
    // and inject the new token into the pipe. This prevents VAN 5 during
    // long matches.
    // IMPORTANT: JWT is one-time-use for re-auth. After a refresh, we can't
    // refresh again with the same JWT. We track whether the current JWT
    // has been used for a refresh.
    std::atomic<uint64_t> last_auth_success_ms{0};
    std::atomic<bool> refresh_in_progress{false};
    std::atomic<bool> jwt_already_refreshed{false}; // true after first refresh with current JWT
    static constexpr int kProactiveRefreshMs = 240000; // 4 minutes
    // Pipe handle for InjectTicket from the heartbeat thread.
    // Set by PipeSession::Run(), read by the keepalive loop.
    HANDLE pipe_handle = INVALID_HANDLE_VALUE;
};

class PipeSession {
public:
    PipeSession(HANDLE pipe, GatewayClient* gateway, SessionState* session);
    void Run();
    // Inject a new ticket (token) into the pipe as a 0x3E9 packet.
    // Used for "no restart" — after re-auth, push the new token to VALORANT
    // so it can queue again without restarting.
    void InjectTicket(const std::vector<uint8_t>& ticketBytes);
private:
    void HandleMessage(const std::vector<uint8_t>& packet);
    void HandleHeartbeat(const std::vector<uint8_t>& packet);
    void HandleAuth(const std::vector<uint8_t>& packet);
    void HandleCounterTick(const std::vector<uint8_t>& packet);
    void HandleEcho(const std::vector<uint8_t>& packet, const char* label);
    bool WriteResponse(const std::vector<uint8_t>& data);
    bool WriteHeartbeatPong(const std::vector<uint8_t>& data);

    HANDLE pipe_;
    GatewayClient* gateway_;
    SessionState* session_;
};
