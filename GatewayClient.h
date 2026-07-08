#pragma once
#include <vector>
#include <cstdint>
#include <string>
#include <atomic>
#include <chrono>
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <mutex>

class GatewayClient {
public:
    GatewayClient();
    ~GatewayClient();
    bool Init(BCRYPT_KEY_HANDLE clientPubKey, BCRYPT_KEY_HANDLE clientPrivKey);
    bool SendAuthRequest(const std::vector<uint8_t>& authRequest, std::vector<uint8_t>& outToken, std::string& outServerPem);
    bool SendAccessRequest(const std::vector<uint8_t>& tokenBytes, int envelopeType = 4);
    // 3-arg overload: decrypts the gateway response and returns it so the
    // caller can cache it for keepalive re-posts.
    bool SendAccessRequest(const std::vector<uint8_t>& tokenBytes, int envelopeType,
                           std::vector<uint8_t>& outDecryptedResponse);
    const std::string& GetPublicKeyBase64();
    // Get the current cached token (for ticket injection by PipeServer).
    std::vector<uint8_t> GetCachedToken() const { return cachedToken_; }
    // Try ONE re-auth with the cached auth proto. Public so PipeSession
    // can call it for the round-based full re-auth (every 3 rounds).
    // If it fails (gateway returns 400 = JWT already consumed), sets
    // reauthFailed_ so SendHeartbeat stops spamming and waits for
    // VALORANT to send a new auth frame.
    bool TryReauth();
    // Set the player PUUID for the X-VG-2 header. Must be called before the
    // first gateway request. Extracted from the auth frame's JWT subject.
    //
    // Monotonic: once a real (non-empty, non-null) PUUID is installed, later
    // calls with empty / null-UUID / different values are ignored — X-VG-2
    // MUST stay constant per session or the gateway's bot detection trips.
    // Thread-safe: acquires puuidMutex_ internally.
    void SetPlayerPuuid(const std::string& puuid);
    // Switch the gateway endpoint to the regional shard identified by the
    // 0x64 Access Request. Call this before the first gateway POST.
    // Safe to call from the pipe thread — acquires httpMutex_ internally.
    void SetRegion(const std::string& region);
    // Send a type-7 HeartbeatRequest to the gateway. Type 7 is the REAL
    // heartbeat that resets the session TTL (~290s). Type 4 (AccessRequest)
    // was used previously but does NOT reset the TTL, causing the session
    // to die every ~290 seconds.
    //
    // Type 7 schema (reverse-engineered from vgc.exe via IDA Pro):
    //   field 1 (LD)     = access_token (same as type 4)
    //   field 2 (varint) = uint32 timestamp — MUST be non-zero
    //   field 3 (packed) = repeated uint32 task IDs being ack'd
    //   fields 4-6 omitted (defaults)
    //
    // Response (HeartbeatResponse) contains:
    //   field 1 (varint) = status code
    //   field 3 (varint) = success flag
    //   field 4 (repeated LD) = active_tasks (Task sub-messages)
    // We cache the task IDs from field 4 and ack them in the next heartbeat.
    //
    // If type 7 returns HTTP 400 (payload rejected), we fall back to type 4
    // for subsequent heartbeats. Type 4 doesn't reset the TTL, but it keeps
    // the session alive for the current window.
    //
    // If type 7 returns HTTP 401 (session dead), we set needsReauth_ and
    // wait for VALORANT to send a new auth frame.
    bool SendHeartbeat();
private:
    bool LoadServerKey(const std::string& pem);
    bool LoadServerKeyFromDer(const std::vector<uint8_t>& derSpki);
    bool LoadServerKeyFromBlob(const std::vector<uint8_t>& bcryptBlob);
    bool BuildInnerPayload(const std::vector<uint8_t>& proto, int msgType, std::vector<uint8_t>& out);
    bool PostEnvelope(const std::vector<uint8_t>& envelope, int msgType, std::vector<uint8_t>& response);
    std::wstring GenerateUuidW();
    bool DecryptResponse(const std::vector<uint8_t>& response, std::vector<uint8_t>& plaintext);
    // Send a type-7 HeartbeatRequest. Called by SendHeartbeat when the
    // session is healthy and type 7 hasn't been permanently rejected.
    // Returns true on HTTP 200 + successful decrypt.
    bool SendRealHeartbeat();
    // Send a type-5 TaskResultRequest. Called after receiving active_tasks
    // in a HeartbeatResponse to report "executed" task results back to the
    // gateway. The result data is a stub — we don't actually execute tasks,
    // but acknowledging them keeps the session protocol-complete.
    bool SendTaskResultRequest();
    // Send a type-1 ClientDisconnectRequest. Called on shutdown for a clean
    // disconnect. Optional but good protocol hygiene.
    bool SendDisconnectRequest();
    // Cache the last auth request proto so TryReauth() can replay it. Updated
    // every time SendAuthRequest is called (including from PipeSession when
    // VALORANT sends a new auth frame with a fresh JWT).
    std::vector<uint8_t> cachedAuthRequestProto_;
    // Set to true by PostEnvelope on HTTP 401. Read by SendHeartbeat to
    // trigger a re-auth attempt. Atomic because it's written under httpMutex_
    // in PostEnvelope but read without the lock at the top of SendHeartbeat.
    std::atomic<bool> needsReauth_{false};
    // Set to true when TryReauth() fails. While true, SendHeartbeat skips
    // heartbeats and waits for VALORANT to send a new auth frame (which
    // calls SendAuthRequest → clears this flag on success). Atomic for the
    // same reason as needsReauth_.
    std::atomic<bool> reauthFailed_{false};
    // Cooldown for TryReauth() attempts — prevents spamming the gateway when
    // the JWT itself is expired and every re-auth 400s. 30s minimum between
    // attempts.
    std::chrono::steady_clock::time_point lastReauthAttempt_;
    // Set when type 7 returns HTTP 400 (payload rejected). While true,
    // SendHeartbeat falls back to type 4 (which works but doesn't reset TTL).
    // Cleared on new auth (SendAuthRequest success) in case the schema changed.
    std::atomic<bool> type7Failed_{false};
    // Task IDs received in the last HeartbeatResponse.active_tasks (field 4).
    // Sent as acks in the next heartbeat's field 3. Each Task sub-message's
    // field 2 (uint32) is the numeric task ID used for acks.
    // Task field 1 (LD/bytes) is the task identifier used for TaskResultRequest.
    // Guarded by taskMutex_ — written by SendRealHeartbeat (heartbeat thread),
    // cleared by SendAuthRequest (auth thread).
    std::vector<uint32_t> cachedActiveTaskIds_;
    std::vector<std::vector<uint8_t>> cachedActiveTaskIdBytes_; // raw field 1 for type 5
    // Ephemeral identifiers received in TokenResponse field 5. VMP-blocked
    // generation on the client side, but the gateway sends them. We cache
    // them in case a future protocol message needs to echo them back.
    std::vector<std::vector<uint8_t>> cachedEphemeralIds_;
    std::mutex taskMutex_;
    // Heartbeat field 2 strategy counter. Each time type 7 fails with 400,
    // we increment this and try a different field 2 value on the next attempt.
    // Strategies: 0=Unix timestamp, 1=GetTickCount64/1000, 2=monotonic counter,
    // 3=1 (constant), 4=FILETIME seconds. When a strategy succeeds, we stick
    // with it (cached in heartbeatStrategy_).
    std::atomic<uint32_t> heartbeatStrategy_{0};
    std::atomic<uint32_t> heartbeatCounter_{0};
    // When the last successful auth (SendAuthRequest returning true) happened.
    // Used to log session lifetime when the first 401 hits — helps diagnose
    // whether the 401 is TTL-related (session lasted ~5min) or random
    // (session lasted < 1min).
    std::chrono::steady_clock::time_point lastAuthSuccessTime_;
    // Cache the last auth token for heartbeat requests.
    std::vector<uint8_t> cachedToken_;
    bool hasCachedToken_ = false;

    // Player PUUID for the X-VG-2 header. Must be constant per session —
    // using a random UUID per request triggers Cloudflare bot detection.
    // Guarded by puuidMutex_ because it's written from the pipe/auth thread
    // (HandleAuth) and read from the heartbeat thread (PostEnvelope).
    std::string puuid_;
    std::mutex puuidMutex_;
    // Current regional shard — set by SetRegion() when 0x64 arrives.
    std::string region_ = "eu";

    // AES key rotation: the gateway includes a new AES key in every response.
    // We must use that key for the next request. If we generate a random key
    // instead, the gateway sees a protocol violation and kicks with VAN-102.
    //
    // IMPORTANT: the key is NOT consumed in BuildInnerPayload — it stays in
    // nextAesKey_ until DecryptResponse overwrites it on success. This way,
    // if a request fails (401/network error), the key is preserved for the
    // next attempt instead of being lost forever (which would force a random
    // key and guarantee a death spiral of 401s).
    uint8_t nextAesKey_[32] = {0};
    bool hasNextAesKey_ = false;
    std::mutex aesKeyMutex_;

    BCRYPT_KEY_HANDLE clientPubKey_ = NULL;
    BCRYPT_KEY_HANDLE clientPrivKey_ = NULL;
    BCRYPT_KEY_HANDLE serverKey_ = NULL;
    BCRYPT_ALG_HANDLE hRsaAlgo_ = NULL;
    HINTERNET hSession_ = NULL;
    HINTERNET hConnect_ = NULL;
    std::vector<uint8_t> clientPubBlob_;
    std::string pubKeyB64_;
    bool hasServerKey_ = false;
    // Gateway HTTP is shared across sessions — guard it so concurrent
    // requests from the keepalive thread don't race on WinHTTP handles.
    std::mutex httpMutex_;
    // Serializes the ENTIRE request cycle: BuildInnerPayload (reads AES key)
    // → PostEnvelope (sends/receives) → DecryptResponse (writes new AES key).
    // WITHOUT this lock, the auth thread and heartbeat thread can interleave:
    //   Thread A: PostEnvelope returns (releases httpMutex_) but hasn't called
    //             DecryptResponse yet — key is still K_old.
    //   Thread B: BuildInnerPayload reads K_old (STALE!) → sends with K_old
    //             → gateway sees key reuse → HTTP 401.
    //   Thread A: DecryptResponse writes K_new1.
    //   Thread B: DecryptResponse writes K_new2 (overwrites K_new1!).
    //   K_new1 is lost → next request uses K_new2, gateway expects K_new1 → 401.
    // This is the root cause of the "random" 401s that happen ~12s after a
    // successful heartbeat when the auth thread's initial SendAccessRequest
    // overlaps with the heartbeat thread.
    std::mutex requestMutex_;
};
