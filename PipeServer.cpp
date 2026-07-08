#include "PipeServer.h"
#include "GatewayClient.h"
#include "ConsoleLogger.h"
#include "ProtoUtils.h"
#include <sddl.h>
#include <chrono>
#include <thread>
#include <cstring>
#include <vector>

static const wchar_t* PIPE_NAME = L"\\\\.\\pipe\\933823D3-C77B-4BAE-89D7-A92B567236BC";

PipeServer::PipeServer(GatewayClient* gateway) : gateway_(gateway) {}
PipeServer::~PipeServer() { Stop(); }

bool PipeServer::Start() {
    stopEvent_ = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!stopEvent_) { ConsoleLogger::Instance().Log(LOG_ERROR, "CreateEvent failed: %lu", GetLastError()); return false; }
    ConsoleLogger::Instance().Log(LOG_INFO, "Creating named pipe...");
    running_ = true;
    thread_ = CreateThread(NULL, 0, AcceptLoop, this, 0, NULL);
    if (!thread_) { ConsoleLogger::Instance().Log(LOG_ERROR, "CreateThread failed: %lu", GetLastError()); running_ = false; return false; }
    // Start the keepalive loop. It waits for the first gateway post to
    // succeed, then re-posts the cached payload every ~475 seconds.
    keepaliveThread_ = CreateThread(NULL, 0, KeepaliveLoop, this, 0, NULL);
    if (!keepaliveThread_) { ConsoleLogger::Instance().Log(LOG_WARN, "Keepalive thread failed to start"); }
    ConsoleLogger::Instance().Log(LOG_OK, "Pipe server online: %S", PIPE_NAME);
    return true;
}

void PipeServer::Stop() {
    running_ = false;
    if (stopEvent_) SetEvent(stopEvent_);
    // Unblock the accept thread: it's blocked inside ConnectNamedPipe waiting
    // for a client. We create a dummy client so ConnectNamedPipe returns, then
    // the loop checks running_ == false and exits cleanly.
    HANDLE dummy = CreateFileW(PIPE_NAME, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (dummy != INVALID_HANDLE_VALUE) CloseHandle(dummy);
    if (thread_) {
        WaitForSingleObject(thread_, 3000);
        CloseHandle(thread_);
        thread_ = NULL;
    }
    if (keepaliveThread_) {
        WaitForSingleObject(keepaliveThread_, 3000);
        CloseHandle(keepaliveThread_);
        keepaliveThread_ = NULL;
    }
}

DWORD WINAPI PipeServer::AcceptLoop(LPVOID param) {
    auto* self = static_cast<PipeServer*>(param);
    ConsoleLogger::Instance().Log(LOG_INFO, "Listening for connections...");
    while (self->running_) {
        PSECURITY_DESCRIPTOR pSD = NULL;
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;OICI;GRGW;;;WD)", SDDL_REVISION_1, &pSD, NULL);
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = pSD;
        sa.bInheritHandle = FALSE;
        HANDLE pipe = CreateNamedPipeW(
            PIPE_NAME, PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, &sa);
        if (pSD) LocalFree(pSD);
        if (pipe == INVALID_HANDLE_VALUE) {
            ConsoleLogger::Instance().Log(LOG_ERROR, "CreateNamedPipe error: %lu", GetLastError());
            Sleep(1000);
            continue;
        }
        BOOL connected = ConnectNamedPipe(pipe, NULL);
        if (!connected && GetLastError() == ERROR_PIPE_CONNECTED) connected = TRUE;
        if (!connected) {
            DWORD err = GetLastError();
            ConsoleLogger::Instance().Log(LOG_WARN, "ConnectNamedPipe error: %lu", err);
            CloseHandle(pipe);
            continue;
        }
        ConsoleLogger::Instance().Log(LOG_OK, "Client connected");
        auto* session = new PipeSession(pipe, self->gateway_, &self->session_);
        HANDLE hThread = CreateThread(NULL, 0, [](LPVOID param) -> DWORD {
            static_cast<PipeSession*>(param)->Run();
            delete static_cast<PipeSession*>(param);
            return 0;
        }, session, 0, NULL);
        if (hThread) CloseHandle(hThread);
        else { ConsoleLogger::Instance().Log(LOG_ERROR, "CreateThread error: %lu", GetLastError()); delete session; CloseHandle(pipe); }
    }
    return 0;
}

DWORD WINAPI PipeServer::KeepaliveLoop(LPVOID param) {
    auto* self = static_cast<PipeServer*>(param);

    // Wait for the first gateway post to succeed before entering the loop.
    while (self->running_ && !self->session_.gateway_posted.load()) {
        if (WaitForSingleObject(self->stopEvent_, 1000) == WAIT_OBJECT_0) return 0;
    }
    if (!self->running_) return 0;

    // GATEWAY HEARTBEAT LOOP — 11 seconds, envelope type 7 (HeartbeatRequest).
    // Type 7 resets the session TTL (~290s). Falls back to type 4 if type 7
    // is rejected by the gateway (see GatewayClient::type7Failed_).
    //
    // VAN 0 FIX: During match loading screens, VALORANT sends rapid pipe
    // heartbeats. If our gateway HTTP call is in flight, it blocks the
    // httpMutex_ which blocks the pipe thread → pipe heartbeat is delayed
    // → VAN 0 ("too late").
    //
    // Solution: the pipe thread has its own httpMutex_ lock. The heartbeat
    // loop also locks httpMutex_. This means if the pipe thread is mid-request,
    // the heartbeat loop waits. And vice versa. This is correct — they
    // serialize. But we must make sure the pipe thread NEVER blocks on
    // httpMutex_ during a pipe heartbeat.
    //
    // The pipe heartbeat (0x03 → 0x04) doesn't call the gateway at all,
    // so it never locks httpMutex_. Only the auth flow and type-7 handler
    // lock it. So the heartbeat loop can safely run concurrently with pipe
    // heartbeats.
    constexpr int kHeartbeatIntervalSec = 11;
    ConsoleLogger::Instance().Log(LOG_OK, "Heartbeat loop started (every %d sec, type 7)",
        kHeartbeatIntervalSec);

    while (self->running_) {
        // Sleep kHeartbeatIntervalSec seconds, checking stop every second.
        for (int i = 0; i < kHeartbeatIntervalSec && self->running_; ++i) {
            if (WaitForSingleObject(self->stopEvent_, 1000) == WAIT_OBJECT_0) return 0;
        }
        if (!self->running_) return 0;

        // Send a heartbeat. GatewayClient::SendHeartbeat internally tries
        // type 7 first (resets TTL), falling back to type 4 if type 7 is
        // permanently rejected.
        ConsoleLogger::Instance().Log(LOG_INFO, "Heartbeat: sending");
        auto t0 = std::chrono::steady_clock::now();
        bool ok = false;
        try {
            ok = self->gateway_->SendHeartbeat();
        } catch (const std::exception& e) {
            ConsoleLogger::Instance().Log(LOG_ERROR, "Heartbeat exception: %s", e.what());
        }
        auto t1 = std::chrono::steady_clock::now();
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();

        if (ok) {
            ConsoleLogger::Instance().Log(LOG_OK, "Heartbeat OK (%lld ms)", ms);
            // NOTE: Do NOT inject tickets into the pipe. The 0x3E9 ticket
            // injection was injecting the raw token, which is NOT a valid
            // pipe ticket. The proper ticket comes from the external API's
            // refresh+poll flow. Injecting wrong data is a detection vector.
            // The proactive refresh (TryReauth) already extends the session
            // server-side — VALORANT doesn't need a pipe injection for that.
        } else {
            // Log as INFO, not WARN — auto-retries next cycle.
            // If the session is dead (401 + reauth failed), SendHeartbeat
            // already logged the "waiting for VALORANT" message, so this
            // just confirms the retry was skipped.
            ConsoleLogger::Instance().Log(LOG_INFO, "Heartbeat retry next cycle (%lld ms)", ms);
        }
    }
    return 0;
}
