#include "PipeSession.h"
#include "GatewayClient.h"
#include "PacketBuilder.h"
#include "UuidExtractor.h"
#include "ConsoleLogger.h"
#include "ServiceControl.h"
#include "ProtoUtils.h"
#include <cstring>
#include <thread>
#include <mutex>

PipeSession::PipeSession(HANDLE pipe, GatewayClient* gateway, SessionState* session)
        : pipe_(pipe), gateway_(gateway), session_(session) {}

void PipeSession::InjectTicket(const std::vector<uint8_t>& ticketBytes) {
    // Build a 0x3E9 ticket injection packet for "no restart" mode.
    // After re-auth, push the new token to VALORANT so it can queue again
    // without restarting.
    //
    // Packet format:
    //   Offset 0:  magic = 0x000003E9 (uint32 LE)
    //   Offset 4:  length = 36 + ticketLen (uint32 LE)
    //   Offset 8:  type = 1 (uint32 LE)
    //   Offset 12: padding = 0 (uint32 LE × 3)
    //   Offset 24: payloadSize = ticketLen (uint32 LE)
    //   Offset 28: padding = 0 (uint32 LE × 2)
    //   Offset 36: [raw ticket bytes]
    //   Total = 36 + ticketLen
    if (ticketBytes.empty()) {
        ConsoleLogger::Instance().Log(LOG_WARN, "InjectTicket: empty ticket — skipping");
        return;
    }

    uint32_t ticketLen = (uint32_t)ticketBytes.size();
    uint32_t totalLen = 36 + ticketLen;

    std::vector<uint8_t> packet(totalLen, 0);
    // magic = 0x3E9
    *(uint32_t*)(packet.data() + 0) = 0x000003E9;
    // length = totalLen
    *(uint32_t*)(packet.data() + 4) = totalLen;
    // type = 1
    *(uint32_t*)(packet.data() + 8) = 1;
    // padding at 12, 16, 20 = 0 (already zeroed)
    // payloadSize at 24
    *(uint32_t*)(packet.data() + 24) = ticketLen;
    // padding at 28, 32 = 0 (already zeroed)
    // ticket bytes at 36
    memcpy(packet.data() + 36, ticketBytes.data(), ticketLen);

    DWORD written = 0;
    if (WriteFile(pipe_, packet.data(), (DWORD)packet.size(), &written, NULL)) {
        FlushFileBuffers(pipe_);
        ConsoleLogger::Instance().Log(LOG_OK,
            "Ticket injected: 0x3E9 packet, %zu bytes (ticket=%u bytes) — no restart",
            packet.size(), ticketLen);
    } else {
        ConsoleLogger::Instance().Log(LOG_ERROR,
            "InjectTicket: WriteFile failed: %lu", GetLastError());
    }
}

void PipeSession::Run() {
    ConsoleLogger::Instance().Log(LOG_OK, "Session established");

    // Reset per-connection protocol state for this fresh pipe connection.
    session_->gateway_returned_200.store(false);
    session_->sent_3e9.store(false);
    session_->gateway_posted.store(false);
    session_->pipe_handle = pipe_;

    // DO NOT stop VGC/VGK here! Previous versions stopped them to prevent
    // VGC from competing for the pipe. But:
    //   1. We already have the pipe (created first with PIPE_UNLIMITED_INSTANCES)
    //      so VGC's own pipe instance sits idle — no conflict.
    //   2. The firewall block on vgc.exe prevents VGC from reaching the gateway.
    //   3. Stopping VGK (kernel driver) causes the gateway to reject our auth
    //      with HTTP 401 — the gateway requires VGK to be active.
    //
    // VGC/VGK are stopped later during DeepCleanup (when VALORANT closes).

    std::vector<uint8_t> buf(1024 * 1024);

    while (true) {
        DWORD bytesRead = 0;
        if (!ReadFile(pipe_, buf.data(), (DWORD)buf.size(), &bytesRead, NULL)) {
            DWORD err = GetLastError();
            if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED || err == ERROR_NO_DATA) {
                ConsoleLogger::Instance().Log(LOG_INFO, "Client disconnected gracefully (Code: %lu)", err);
            } else {
                ConsoleLogger::Instance().Log(LOG_ERROR, "ReadFile error: %lu", err);
            }
            break;
        }
        if (bytesRead == 0) break;

        std::vector<uint8_t> packet(buf.begin(), buf.begin() + bytesRead);
        HandleMessage(packet);
    }

    ConsoleLogger::Instance().Log(LOG_INFO, "Session terminated");
    FlushFileBuffers(pipe_);
    DisconnectNamedPipe(pipe_);
    CloseHandle(pipe_);
}

void PipeSession::HandleMessage(const std::vector<uint8_t>& packet) {
    uint8_t msgType = packet[0];

    ConsoleLogger::Instance().Log(LOG_INFO, "Received msg 0x%02X (%zu bytes)", msgType, packet.size());

    // ============================================================
    // EXACT PIPE PROTOCOL (from dynamic analysis):
    //
    // 1. Access Request (0x64, ~23 bytes)
    //    → ECHO verbatim. Tells vgc what region (eu/ap/etc).
    //
    // 2. Token Request (0x65)
    //    → ECHO verbatim. Save game_token (JWT) + session_id.
    //    → Kick off gateway auth in background.
    //
    // 3. Heartbeat Ping (magic 0x03, any size)
    //    → If gateway returned 200 AND haven't sent 0x3E9 yet:
    //      send 0x3E9 (opcode 1001) EXACTLY ONCE.
    //    → All other heartbeats: echo magic+1 (pong, 0x04).
    //
    // 4. Match Start (0x67)
    //    → Do NOT echo with magic+1 — that's wrong.
    //    → Send the LAST heartbeat pong we sent (already magic 0x04).
    //
    // All other types: echo verbatim.
    // ============================================================

    // Heartbeat (magic 0x03) — check ONLY the magic byte, not the size.
    // VALORANT may send heartbeats that are not exactly 40 bytes; we must
    // still respond with magic+1 (0x04). Failing to respond causes VAN 0.
    if (msgType == 0x03) {
        HandleHeartbeat(packet);
        return;
    }

    switch (msgType) {
    case 0x64: {
        // MSG_AUTH_REQUEST (0x64) — session validation request.
        //
        // 0x64 fires in THREE contexts:
        //   1. FIRST message from VALORANT (server list / region detection)
        //      → NOT a match start, just initial setup. gateway_posted=false.
        //   2. Entering a match (after initial auth is done)
        //      → MATCH START. gateway_posted=true, in_match=false.
        //   3. Round transition during a match
        //      → ROUND TRANSITION. in_match=true.
        HandleEcho(packet, "MSG_AUTH_REQUEST 0x64");
        std::string region = ExtractRegion(packet.data(), packet.size());
        if (!region.empty()) {
            ConsoleLogger::Instance().Log(LOG_INFO, "Region detected from 0x64: %s", region.c_str());
            gateway_->SetRegion(region);
        }

        bool wasInMatch = session_->in_match.load();
        bool isAuthenticated = session_->gateway_posted.load();

        if (!isAuthenticated) {
            // Context 1: Initial setup (server list / region).
            ConsoleLogger::Instance().Log(LOG_INFO,
                "0x64: initial setup (region=%s) — not a match start", region.c_str());
        } else if (!wasInMatch) {
            // Context 2: Match start.
            int matches = session_->match_count.fetch_add(1) + 1;
            session_->in_match.store(true);
            session_->round_count.store(1);
            ConsoleLogger::Instance().Log(LOG_OK, "=== MATCH %d STARTED (round 1) ===", matches);
        } else {
            // Context 3: Round transition.
            int rounds = session_->round_count.fetch_add(1) + 1;
            ConsoleLogger::Instance().Log(LOG_OK,
                "=== MATCH %d ROUND %d ===",
                session_->match_count.load(), rounds);
        }
        break;
    }

    case 0x65:
        // Token Request — ECHO VERBATIM, then authenticate via gateway
        HandleAuth(packet);
        break;

    case 0x66:
        // Counter tick — echo + increment dword at offset 4
        HandleCounterTick(packet);
        break;

    case 0x67:
        // Session keepalive (68 bytes) — echo verbatim.
        // This is NOT "Match Start" — match start is signaled by 0x64.
        // We used to treat this as match start, which was wrong.
        HandleEcho(packet, "Session keepalive 0x67");
        break;

    case 0x68:
        HandleEcho(packet, "type 0x68");
        break;

    default:
        HandleEcho(packet, "unknown type");
        break;
    }

    // Capture JWT from any non-auth packet > 100 bytes
    if (packet.size() > 100 && msgType != 0x65) {
        std::string jwt = ExtractJwt(packet.data(), packet.size());
        if (!jwt.empty()) {
            std::lock_guard<std::mutex> lk(session_->mtx);
            if (session_->jwt.empty()) {
                session_->jwt = jwt;
                session_->captured_at = std::chrono::steady_clock::now();
                ConsoleLogger::Instance().Log(LOG_OK, "JWT captured from non-auth frame (%zu bytes)", jwt.size());
            }
        }
    }
}

void PipeSession::HandleHeartbeat(const std::vector<uint8_t>& packet) {
    // ============================================================
    // HEARTBEAT PROTOCOL (EXACT from dynamic analysis):
    //
    // Path A — gateway returned 200 OK, haven't sent 0x3E9 yet:
    //   Send the 0x3E9 (opcode 1001) packet ONCE. After this, all
    //   subsequent heartbeats take Path B.
    //
    // Path B — all other heartbeats:
    //   Echo back with magic+1 (0x04). No delay — any delay = VAN 0.
    //
    // The 0x3E9 bytes (36 bytes):
    //   E9 03 00 00  24 00 00 00  01 00 00 00 00 00 00 00
    //   00 00 00 00 00 00 00 00  00 00 00 00  04 00 00 00
    //   00 00 00 00
    // ============================================================

    if (session_->gateway_returned_200.load() && !session_->sent_3e9.load()) {
        auto resp = BuildHandshake1001();
        if (WriteHeartbeatPong(resp)) {
            session_->sent_3e9.store(true);
            ConsoleLogger::Instance().Log(LOG_OK, "Heartbeat: sent 0x3E9 (1001) — ONE TIME after gateway 200");
            // DO NOT stop VGC/VGK! Stopping VGK while VALORANT is running
            // triggers an instant perma-ban. VALORANT continuously checks
            // that vgk.sys is loaded. Keep both services running.
        }
    } else {
        auto resp = BuildHeartbeatResponse(packet);
        if (WriteHeartbeatPong(resp)) {
            ConsoleLogger::Instance().Log(LOG_INFO, "Heartbeat pong sent (0x03 -> 0x04)");
        }
    }
}

void PipeSession::HandleAuth(const std::vector<uint8_t>& packet) {
    ConsoleLogger::Instance().Log(LOG_INFO, "Token Request received (%zu bytes)", packet.size());

    // === LOBBY RETURN DETECTION ===
    // 0x65 (Token Request) arrives in two contexts:
    //   1. Initial auth (first time, not in a match) → normal auth flow
    //   2. After a match (in_match == true) → LOBBY RETURN
    //      VALORANT returned to lobby and is starting a fresh session.
    //      Reset round counter and clear in_match flag.
    bool wasInMatch = session_->in_match.exchange(false);
    if (wasInMatch) {
        ConsoleLogger::Instance().Log(LOG_OK,
            "=== LOBBY RETURN DETECTED — match %d ended (played %d rounds) ===",
            session_->match_count.load(), session_->round_count.load());
        session_->round_count.store(0);
        ConsoleLogger::Instance().Log(LOG_OK,
            "Round counter reset — ready for next match");
    }

    // New JWT from VALORANT — reset the proactive refresh flag so we can
    // refresh once with this new JWT.
    session_->jwt_already_refreshed.store(false);

    // Extract game_token (JWT) from proto field 4, session_id from field 13.
    // Player PUUID comes from the JWT payload "sub" claim (JSON decode).
    std::string jwt = ExtractJwt(packet.data(), packet.size());
    std::string sid = ExtractSid(packet.data(), packet.size());
    std::string puuid = ExtractPuuidFromAuthFrame(packet.data(), packet.size());

    // OLD BEHAVIOUR (removed): when PUUID extraction failed, fall back to SID
    // or "00000000-0000-0000-0000-000000000000". Both of these are GUARANTEED
    // to mismatch the JWT subject on the gateway side, producing a steady
    // stream of HTTP 401s that look "random" because they only fire on the
    // sessions where JWT parse happened to fail.
    //
    // NEW BEHAVIOUR: only install a PUUID if we actually got one from the JWT.
    // SetPlayerPuuid itself is monotonic + rejects empty/null, so a later
    // retry with a real PUUID will still install correctly. PostEnvelope now
    // hard-fails when puuid_ is empty rather than emitting a random UUID —
    // better to skip one request than to poison the session with a bogus ID.

    // Cache JWT + SID for gateway auth
    {
        std::lock_guard<std::mutex> lk(session_->mtx);
        if (!jwt.empty()) {
            session_->jwt = jwt;
            session_->captured_at = std::chrono::steady_clock::now();
        }
        if (!sid.empty()) {
            session_->sid = sid;
        }
    }

    if (!jwt.empty()) {
        if (!puuid.empty()) {
            ConsoleLogger::Instance().Log(LOG_OK, "JWT captured (%zu bytes), SID=%s, PUUID=%s",
                jwt.size(), sid.c_str(), puuid.c_str());
            gateway_->SetPlayerPuuid(puuid);
        } else {
            // JWT present but no PUUID could be extracted — do NOT install a
            // bogus PUUID. SetPlayerPuuid would reject it anyway, but skipping
            // the call keeps the log message accurate.
            ConsoleLogger::Instance().Log(LOG_ERROR,
                "JWT captured (%zu bytes) but PUUID extraction failed — "
                "X-VG-2 NOT installed. Subsequent gateway POSTs will hard-fail "
                "until a real PUUID arrives. SID=%s",
                jwt.size(), sid.c_str());
        }
    } else {
        ConsoleLogger::Instance().Log(LOG_WARN, "No usable JWT found in token request (%zu bytes)", packet.size());
    }

    // Echo the Token Request verbatim — "echo it back to valorant" (dynamic analysis)
    auto resp = BuildEchoResponse(packet);
    if (WriteResponse(resp)) {
        ConsoleLogger::Instance().Log(LOG_OK, "Token Request echoed verbatim (%zu bytes)", resp.size());
    }

    // Kick off gateway auth in a background thread.
    // IMPORTANT: capture ONLY pointers/values — do NOT capture 'this'.
    // The PipeSession may be destroyed before the thread finishes (pipe close
    // races with a slow gateway response). session_ and gateway_ are owned by
    // PipeServer and outlive any individual session.
    if (!jwt.empty()) {
        auto* gw       = gateway_;
        auto* sess     = session_;
        auto* pipeSelf = this;  // for InjectTicket — safe because the thread
                                // finishes before the pipe disconnects
        std::string jwtCopy   = jwt;
        std::string sidCopy   = sid;
        bool wasInMatchCopy   = wasInMatch;  // capture for no-restart injection

        std::thread([gw, sess, pipeSelf, jwtCopy, sidCopy, wasInMatchCopy]() {
            std::vector<uint8_t> token;
            std::string serverPem;

            try {
                std::vector<uint8_t> gameToken(jwtCopy.begin(), jwtCopy.end());
                auto authRequestProto = BuildAuthRequestProto(gameToken, sidCopy,
                    "com.riotgames.valorant");
                ConsoleLogger::Instance().Log(LOG_INFO, "Gateway auth request: %zu bytes", authRequestProto.size());

                if (gw->SendAuthRequest(authRequestProto, token, serverPem)) {
                    ConsoleLogger::Instance().Log(LOG_OK, "Gateway authenticated (%zu bytes)", token.size());
                    // Signal the pipe thread: next heartbeat → send 0x3E9
                    sess->gateway_returned_200.store(true);
                    ConsoleLogger::Instance().Log(LOG_OK, "Gateway 200 OK — next heartbeat will send 0x3E9");

                    if (!token.empty()) {
                        std::vector<uint8_t> accessResponse;
                        if (gw->SendAccessRequest(token, 4, accessResponse)) {
                            ConsoleLogger::Instance().Log(LOG_OK, "Session credentials cached (%zu bytes)",
                                accessResponse.size());
                            sess->gateway_posted.store(true);

                            // === NO RESTART MODE ===
                            // The proactive refresh (TryReauth) already extends
                            // the session server-side. Do NOT inject a ticket
                            // into the pipe — that was causing issues.
                            // VALORANT will pick up the new session naturally
                            // on the next 0x64/0x65 exchange.
                        }
                    }
                } else {
                    ConsoleLogger::Instance().Log(LOG_WARN, "Gateway auth failed");
                }
            } catch (const std::exception& e) {
                ConsoleLogger::Instance().Log(LOG_ERROR, "Gateway exception: %s", e.what());
            }
        }).detach();
    }
}

void PipeSession::HandleCounterTick(const std::vector<uint8_t>& packet) {
    auto resp = BuildCounterTickResponse(packet);
    if (WriteResponse(resp)) {
        ConsoleLogger::Instance().Log(LOG_INFO, "Counter tick reply sent (%zu bytes)", resp.size());
    }
}

void PipeSession::HandleEcho(const std::vector<uint8_t>& packet, const char* label) {
    auto resp = BuildEchoResponse(packet);
    if (WriteResponse(resp)) {
        ConsoleLogger::Instance().Log(LOG_INFO, "Echo reply sent for %s (%zu bytes)", label, resp.size());
    }
}

bool PipeSession::WriteResponse(const std::vector<uint8_t>& data) {
    DWORD written = 0;
    if (!WriteFile(pipe_, data.data(), (DWORD)data.size(), &written, NULL)) {
        DWORD err = GetLastError();
        if (err == ERROR_NO_DATA || err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED)
            return false;
        ConsoleLogger::Instance().Log(LOG_ERROR, "WriteFile error: %lu", err);
        return false;
    }
    // No FlushFileBuffers — message-mode WriteFile is atomic. Flushing blocks
    // until VALORANT reads, which would prevent servicing incoming heartbeats
    // and cause VAN 0 on any loading screen that sends rapid pings.
    return written == (DWORD)data.size();
}

bool PipeSession::WriteHeartbeatPong(const std::vector<uint8_t>& data) {
    // No FlushFileBuffers. On a named pipe, FlushFileBuffers blocks until the
    // peer reads — if VALORANT is briefly busy we'd block here and miss the
    // next incoming heartbeat → VAN 0. Message-mode WriteFile is atomic.
    DWORD written = 0;
    if (!WriteFile(pipe_, data.data(), (DWORD)data.size(), &written, NULL)) {
        DWORD err = GetLastError();
        if (err == ERROR_NO_DATA || err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED)
            return false;
        ConsoleLogger::Instance().Log(LOG_ERROR, "WriteFile error (heartbeat): %lu", err);
        return false;
    }
    return written == (DWORD)data.size();
}
