#include "GatewayClient.h"
#include "Crypto.h"
#include "ProtoUtils.h"
#include "ConsoleLogger.h"
#include <winhttp.h>
#include <rpc.h>
#include <cstring>
#include <ctime>
#include <thread>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "rpcrt4.lib")

// All Riot regional shards follow the pattern {region}.vg.ac.pvp.net:8443.
static std::wstring RegionToHost(const std::string& region) {
    std::wstring host(region.begin(), region.end());
    return host + L".vg.ac.pvp.net";
}

// Fallback server RSA public key — used for the initial auth handshake when
// the key can't be extracted from vgc.exe, and as a retry key when auth fails
// (the gateway may have rotated its key since the last successful session).
static const char* const kFallbackServerPem =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAz7Vh5LOgV9FxsyeXlvP6\n"
    "OIfD0BFDv65A4wG6pgKO5EbJ6zSxsnU/fkFJeSjE8hJxX2CeEV9XODahl2ofF/jf\n"
    "Tv2GhQIJt7ePFT6s4M6ZmDiU/FC5nlJREA3FmQy7VYzPhCy0tLJOaFtZSgi3Scx2\n"
    "az5AJEPP/XKyphY0hF1UFw8dUgVa/NQvXZtgTtnt+8WRcBwDcryKsQIepK4u6xBL\n"
    "YdhR+U6zuQ3KcudI3/Ov4glRYem/XjtGBpGlPLdxbT60tPthcBcWDPWbza9Fdrrh\n"
    "hRzNR3bFxreqQW2j1o+SW55+WoDJ5ZhLsdcoUkJL7Ecex+vrzJD3eI8fiEz2TaWO\n"
    "JwIDAQAB\n"
    "-----END PUBLIC KEY-----\n";

GatewayClient::GatewayClient() {}
GatewayClient::~GatewayClient() {
    // Send a clean disconnect (type 1) on shutdown. Best-effort — if the
    // network is already down or the session is dead, just ignore failures.
    try {
        if (hasCachedToken_ && hConnect_) {
            SendDisconnectRequest();
        }
    } catch (...) {}
    if (hConnect_) WinHttpCloseHandle(hConnect_);
    if (hSession_) WinHttpCloseHandle(hSession_);
    if (serverKey_) BCryptDestroyKey(serverKey_);
    if (hRsaAlgo_) BCryptCloseAlgorithmProvider(hRsaAlgo_, 0);
}

// Monotonic PUUID installer. Once a real (non-empty, non-null-UUID) value is
// set, later calls with empty / null-UUID / different values are refused so
// X-VG-2 stays constant per session (the gateway's bot detection trips on
// PUUID drift mid-session).
void GatewayClient::SetPlayerPuuid(const std::string& puuid) {
    static const std::string kNullUuid = "00000000-0000-0000-0000-000000000000";
    if (puuid.empty() || puuid == kNullUuid) {
        ConsoleLogger::Instance().Log(LOG_WARN,
            "SetPlayerPuuid: rejected empty/null PUUID (caller bug)");
        return;
    }
    std::lock_guard<std::mutex> lk(puuidMutex_);
    if (puuid_.empty() || puuid_ == kNullUuid) {
        puuid_ = puuid;
        ConsoleLogger::Instance().Log(LOG_OK,
            "X-VG-2 PUUID installed: %s", puuid_.c_str());
    } else if (puuid_ != puuid) {
        ConsoleLogger::Instance().Log(LOG_WARN,
            "SetPlayerPuuid: refusing to overwrite %s with %s (PUUID must be constant per session)",
            puuid_.c_str(), puuid.c_str());
    }
}

bool GatewayClient::Init(BCRYPT_KEY_HANDLE clientPubKey, BCRYPT_KEY_HANDLE clientPrivKey) {
    clientPubKey_ = clientPubKey;
    clientPrivKey_ = clientPrivKey;
    // Export public key blob for later DER SPKI conversion
    DWORD blobSize = 0;
    BCryptExportKey(clientPubKey_, NULL, BCRYPT_PUBLIC_KEY_BLOB, NULL, 0, &blobSize, 0);
    clientPubBlob_.resize(blobSize);
    BCryptExportKey(clientPubKey_, NULL, BCRYPT_PUBLIC_KEY_BLOB, clientPubBlob_.data(), blobSize, &blobSize, 0);
    // Open RSA provider for server key import
    NTSTATUS st = BCryptOpenAlgorithmProvider(&hRsaAlgo_, BCRYPT_RSA_ALGORITHM, NULL, 0);
    if (st < 0) { ConsoleLogger::Instance().Log(LOG_ERROR, "BCrypt RSA open: %08x", st); return false; }
    // WinHTTP — use the vanguard User-Agent at the session level too.
    // Cloudflare bot-management 429s any browser UA hitting this protobuf API.
    hSession_ = WinHttpOpen(L"vanguard/1.18.3.77",
                            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, NULL, NULL, 0);
    if (!hSession_) { ConsoleLogger::Instance().Log(LOG_ERROR, "WinHttpOpen: %lu", GetLastError()); return false; }
    // Cookie engine: leave at DEFAULT (disabled). Previous versions tried
    // to enable or disable it explicitly, but both caused issues:
    // - Enabling: stale banned cookies cause 401
    // - Disabling via WINHTTP_DISABLE_COOKIE_ENGINE: wrong API usage, corrupts session
    // Default (no call) = cookies disabled = clean session every time.
    // Connect to EU by default; SetRegion() will reconnect if 0x64 identifies a different shard.
    hConnect_ = WinHttpConnect(hSession_, RegionToHost(region_).c_str(), 8443, 0);
    if (!hConnect_) { ConsoleLogger::Instance().Log(LOG_ERROR, "WinHttpConnect: %lu", GetLastError()); return false; }
    ConsoleLogger::Instance().Log(LOG_INFO, "Gateway default shard: %s.vg.ac.pvp.net:8443", region_.c_str());

    // Pre-compute the base64-encoded public key once here so GetPublicKeyBase64()
    // is a read-only accessor with no lazy-init race when called from other threads.
    {
        auto pubBlob = BcryptPubKeyToSpiDer(clientPubBlob_);
        pubKeyB64_ = Base64Encode(pubBlob);
    }

    // Load the hardcoded fallback server RSA key. This key is stable and
    // matches what vgc.exe uses (confirmed by extraction from vgc.exe's
    // .grfn1-encrypted segment). The auth response (field 4) may also
    // update this key if Riot rotates it.
    ConsoleLogger::Instance().Log(LOG_INFO, "Loading fallback server RSA key...");
    LoadServerKey(kFallbackServerPem);
    return hasServerKey_;
}

bool GatewayClient::LoadServerKey(const std::string& pem) {
    auto der = PemToDer(pem);
    if (der.empty()) return false;
    BCRYPT_KEY_HANDLE hKey = SpiDerToBcrypt(der, hRsaAlgo_);
    if (!hKey) return false;
    // Swap the key under the lock, destroy the old one AFTER releasing
    BCRYPT_KEY_HANDLE oldKey;
    {
        std::lock_guard<std::mutex> lk(httpMutex_);
        oldKey = serverKey_;
        serverKey_ = hKey;
        hasServerKey_ = true;
    }
    if (oldKey) BCryptDestroyKey(oldKey);
    ConsoleLogger::Instance().Log(LOG_OK, "Server RSA key loaded");
    return true;
}

// ============================================================================
// DER SPKI key loader — imports a raw DER-encoded SubjectPublicKeyInfo blob.
// ============================================================================
bool GatewayClient::LoadServerKeyFromDer(const std::vector<uint8_t>& derSpki) {
    BCRYPT_KEY_HANDLE hKey = SpiDerToBcrypt(derSpki, hRsaAlgo_);
    if (!hKey) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "DER SPKI import failed");
        return false;
    }
    BCRYPT_KEY_HANDLE oldKey;
    {
        std::lock_guard<std::mutex> lk(httpMutex_);
        oldKey = serverKey_;
        serverKey_ = hKey;
        hasServerKey_ = true;
    }
    if (oldKey) BCryptDestroyKey(oldKey);
    ConsoleLogger::Instance().Log(LOG_OK, "Server RSA key loaded from DER SPKI (%zu bytes)", derSpki.size());
    return true;
}

// ============================================================================
// BCRYPT_RSAKEY_BLOB loader — imports a raw BCrypt public key blob.
// ============================================================================
bool GatewayClient::LoadServerKeyFromBlob(const std::vector<uint8_t>& blob) {
    BCRYPT_KEY_HANDLE hKey = NULL;
    NTSTATUS st = BCryptImportKeyPair(hRsaAlgo_, NULL, BCRYPT_PUBLIC_KEY_BLOB,
                                       &hKey, const_cast<PUCHAR>(blob.data()),
                                       (DWORD)blob.size(), 0);
    if (st < 0) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "BCRYPT_RSAKEY_BLOB import failed: %08x", st);
        return false;
    }
    BCRYPT_KEY_HANDLE oldKey;
    {
        std::lock_guard<std::mutex> lk(httpMutex_);
        oldKey = serverKey_;
        serverKey_ = hKey;
        hasServerKey_ = true;
    }
    if (oldKey) BCryptDestroyKey(oldKey);
    ConsoleLogger::Instance().Log(LOG_OK, "Server RSA key loaded from BCRYPT_RSAKEY_BLOB (%zu bytes)", blob.size());
    return true;
}

void GatewayClient::SetRegion(const std::string& region) {
    if (region.empty() || region == region_) return;
    std::wstring host = RegionToHost(region);
    HINTERNET hNew = WinHttpConnect(hSession_, host.c_str(), 8443, 0);
    if (!hNew) {
        ConsoleLogger::Instance().Log(LOG_ERROR,
            "SetRegion(%s): WinHttpConnect failed (%lu) — keeping %s shard",
            region.c_str(), GetLastError(), region_.c_str());
        return;
    }
    if (hConnect_) WinHttpCloseHandle(hConnect_);
    hConnect_ = hNew;
    region_ = region;
    ConsoleLogger::Instance().Log(LOG_OK, "Gateway shard switched to %s (%s.vg.ac.pvp.net:8443)",
        region.c_str(), region.c_str());
}


bool GatewayClient::BuildInnerPayload(const std::vector<uint8_t>& proto, int msgType, std::vector<uint8_t>& out) {
    // AES KEY ROTATION FIX for VAN -102:
    // The gateway includes a new AES key in every response. We must use that
    // key for the next request. If we generate a random key instead, the
    // gateway sees a protocol violation and kicks with VAN -102.
    //
    // Flow:
    //   1. First request (no cached key): generate random AES key.
    //   2. Gateway response: contains a new AES key (RSA-encrypted to us).
    //      DecryptResponse() extracts and caches it in nextAesKey_.
    //   3. Next request: READ the cached key (do NOT consume — see below).
    //   4. Gateway response: new key overwrites nextAesKey_. Repeat.
    //
    // WHY WE DON'T CONSUME THE KEY ON READ:
    //   If we consumed the key here and the request then failed (401, network
    //   error, etc.), the key would be lost forever — the gateway sent it to
    //   us in the previous response and won't resend it. The next request
    //   would fall back to a random key, which the gateway rejects, creating
    //   a death spiral of 401s. By leaving the key in nextAesKey_ until
    //   DecryptResponse overwrites it on success, a failed request leaves
    //   the key available for the next attempt.
    uint8_t key[32];
    bool usedCached = false;
    {
        std::lock_guard<std::mutex> lock(aesKeyMutex_);
        if (hasNextAesKey_) {
            memcpy(key, nextAesKey_, 32);
            // DO NOT consume here. The key stays in nextAesKey_ until
            // DecryptResponse overwrites it on success. If we consume now
            // and the request fails (401/network error), the key is lost
            // forever — the next request falls back to a random key, which
            // the gateway rejects, creating a death spiral of 401s.
            usedCached = true;
        }
    }
    if (!usedCached) {
        auto randKey = GenerateRandomBytes(32);
        if (randKey.empty()) { ConsoleLogger::Instance().Log(LOG_ERROR, "Key generation failed"); return false; }
        memcpy(key, randKey.data(), 32);
    }

    // IV is always random — never reuse an IV with the same key.
    auto iv = GenerateRandomBytes(12);
    if (iv.empty()) { ConsoleLogger::Instance().Log(LOG_ERROR, "IV generation failed"); return false; }

    if (usedCached) {
        ConsoleLogger::Instance().Log(LOG_INFO, "Using rotated AES key from previous response (type %d)", msgType);
    } else {
        ConsoleLogger::Instance().Log(LOG_INFO, "Using fresh random AES key (type %d, no cached key)", msgType);
    }

    // AES-GCM encrypt proto
    AesGcmKey aesKey;
    if (!aesKey.SetKey(key, 32)) return false;
    std::vector<uint8_t> ct, tag;
    if (!aesKey.Encrypt(proto.data(), (DWORD)proto.size(), iv.data(), 12, ct, tag)) return false;
    // RSA-OAEP-512 encrypt AES key with server's public key
    if (!hasServerKey_) { ConsoleLogger::Instance().Log(LOG_ERROR, "No server key loaded"); return false; }
    BCRYPT_OAEP_PADDING_INFO oaep = { BCRYPT_SHA512_ALGORITHM, NULL, 0 };
    uint8_t encryptedKey[256];
    DWORD encKeyLen = 0;
    NTSTATUS st;
    {
        std::lock_guard<std::mutex> lk(httpMutex_);
        st = BCryptEncrypt(serverKey_, key, 32, &oaep, NULL, 0,
                           encryptedKey, 256, &encKeyLen, BCRYPT_PAD_OAEP);
    }
    if (st < 0) { ConsoleLogger::Instance().Log(LOG_ERROR, "RSA encrypt: %08x", st); return false; }
    // Build inner payload: magic(4) + RSA key(256) + IV(12) + ciphertext + tag(16)
    out.clear();
    uint8_t magic[] = { 0x52, 0x47, 0x01, 0x00 };
    out.insert(out.end(), magic, magic + 4);
    out.insert(out.end(), encryptedKey, encryptedKey + 256);
    out.insert(out.end(), iv.begin(), iv.end());
    out.insert(out.end(), ct.begin(), ct.end());
    out.insert(out.end(), tag.begin(), tag.end());
    return true;
}

bool GatewayClient::PostEnvelope(const std::vector<uint8_t>& envelope, int msgType, std::vector<uint8_t>& response) {
    // Serialize all HTTP requests — WinHTTP handles and serverKey_ are shared
    // across the auth thread and the heartbeat thread.
    std::lock_guard<std::mutex> httpLock(httpMutex_);
    // Retry loop for HTTP 429 (Too Many Requests) and 412 (Precondition Failed).
    constexpr int kMaxRetries = 4;
    for (int attempt = 0; attempt <= kMaxRetries; ++attempt) {
        HINTERNET hRequest = WinHttpOpenRequest(hConnect_, L"POST", L"/vanguard/v1/gateway", NULL, NULL, NULL,
                                                WINHTTP_FLAG_SECURE);
        if (!hRequest) { ConsoleLogger::Instance().Log(LOG_ERROR, "WinHttpOpenRequest: %lu", GetLastError()); return false; }
        DWORD secFlags = 0x3300;
        WinHttpSetOption(hRequest, WINHTTP_OPTION_SECURITY_FLAGS, &secFlags, sizeof(secFlags));
        if (!WinHttpSetTimeouts(hRequest, 15000, 15000, 15000, 15000)) {
            ConsoleLogger::Instance().Log(LOG_WARN, "WinHttpSetTimeouts failed");
        }

        // Disable Expect: 100-continue — WinHTTP adds it internally for POST
        // bodies > 1KB. The old empty-Expect: header hack doesn't reliably
        // suppress it because WINHTTP_ADDREQ_FLAG_ADD appends alongside it.
        // Without this the gateway returns HTTP 417 randomly.
        DWORD disableExpect = 0x00000004; // WINHTTP_DISABLE_EXPECT_100_CONTINUE
        WinHttpSetOption(hRequest, 0x0000003F /* WINHTTP_OPTION_DISABLE_FEATURE */,
            &disableExpect, sizeof(disableExpect));

        // ---- Headers (order matters — matches sniffed real vgc.exe traffic) ----
        // 1. User-Agent MUST be the vanguard UA, NOT a browser UA.
        WinHttpAddRequestHeaders(hRequest,
            L"User-Agent: vanguard/1.18.3.77",
            (DWORD)-1, WINHTTP_ADDREQ_FLAG_REPLACE);

        // 2. Content-Type
        WinHttpAddRequestHeaders(hRequest,
            L"Content-Type: application/x-protobuf",
            (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);

        // 2b. Accept-Encoding: identity (no compression). The gateway may
        // return 412 if it expects an Accept-Encoding header and we don't
        // send one. "identity" means "no transformation".
        WinHttpAddRequestHeaders(hRequest,
            L"Accept-Encoding: identity",
            (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);

        // 2c. Connection: keep-alive (standard for HTTP/1.1 persistent connections)
        WinHttpAddRequestHeaders(hRequest,
            L"Connection: keep-alive",
            (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);

        // 4. X-VG-1 = envelope type (3=auth, 4=access, 7=heartbeat)
        wchar_t vg1[32];
        swprintf_s(vg1, L"X-VG-1: %d", msgType);
        WinHttpAddRequestHeaders(hRequest, vg1, (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);

        // 5. X-VG-2 = player PUUID (constant per session)
        // Capture under puuidMutex_ — the heartbeat thread reads this while
        // the pipe thread may be writing it via SetPlayerPuuid. If puuid_
        // is empty (auth frame hasn't arrived yet, or JWT parse failed),
        // FAIL HARD. The old fallback to GenerateUuidW() sent a fresh random
        // UUID per request — that's literally what the comment below warned
        // against, and it's the #1 cause of random 401s.
        std::string puuidLocal;
        {
            std::lock_guard<std::mutex> lk(puuidMutex_);
            puuidLocal = puuid_;
        }
        std::wstring vg2;
        if (!puuidLocal.empty()) {
            vg2 = L"X-VG-2: " + std::wstring(puuidLocal.begin(), puuidLocal.end());
            ConsoleLogger::Instance().Log(LOG_INFO,
                "X-VG-2 = real PUUID (%s) on type %d", puuidLocal.c_str(), msgType);
        } else {
            ConsoleLogger::Instance().Log(LOG_ERROR,
                "X-VG-2 missing — PUUID not yet installed (auth frame not received "
                "or JWT parse failed). Aborting POST type %d to avoid random-UUID 401.",
                msgType);
            WinHttpCloseHandle(hRequest);
            return false;
        }
        WinHttpAddRequestHeaders(hRequest, vg2.c_str(), (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);

        // 6. X-VG-3 = always 1
        WinHttpAddRequestHeaders(hRequest, L"X-VG-3: 1", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);

        // X-VG-0 and X-VG-4: OMITTED. These headers exist in vgc.exe's header
        // table but their values are VMP-blocked. We tried:
        //   - Omitting → auth worked (early tests)
        //   - With values → 412
        //   - With empty values → 401
        // Going back to omitting them entirely.

        if (attempt == 0) {
            ConsoleLogger::Instance().HexDump("Envelope", envelope.data(), (std::min)(envelope.size(), (size_t)128));
        }
        if (!WinHttpSendRequest(hRequest, NULL, 0, (LPVOID)envelope.data(), (DWORD)envelope.size(), (DWORD)envelope.size(), 0)) {
            DWORD err = GetLastError();
            ConsoleLogger::Instance().Log(LOG_ERROR, "HTTP send error %lu (attempt %d)", err, attempt + 1);
            WinHttpCloseHandle(hRequest);
            if (attempt < kMaxRetries) { Sleep(500); continue; }
            return false;
        }
        if (!WinHttpReceiveResponse(hRequest, NULL)) {
            DWORD err = GetLastError();
            ConsoleLogger::Instance().Log(LOG_ERROR, "HTTP recv error %lu (attempt %d)", err, attempt + 1);
            WinHttpCloseHandle(hRequest);
            if (attempt < kMaxRetries) { Sleep(500); continue; }
            return false;
        }
        response.clear();
        DWORD bytesAvail = 0;
        while (WinHttpQueryDataAvailable(hRequest, &bytesAvail) && bytesAvail > 0) {
            std::vector<uint8_t> buf(bytesAvail);
            DWORD bytesRead = 0;
            if (!WinHttpReadData(hRequest, buf.data(), bytesAvail, &bytesRead)) break;
            response.insert(response.end(), buf.data(), buf.data() + bytesRead);
        }
        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &statusCode, &statusSize, NULL);
        WinHttpCloseHandle(hRequest);

        if (statusCode == 200) return true;

        // Log the actual HTTP status code so we can diagnose failures.
        ConsoleLogger::Instance().Log(LOG_WARN, "HTTP %lu on type %d (attempt %d, %zu bytes)",
            statusCode, msgType, attempt + 1, response.size());
        // For 400/412 errors, dump the response body — it may contain a
        // protobuf error message or human-readable text that tells us
        // exactly what's wrong with our request.
        if ((statusCode == 400 || statusCode == 401 || statusCode == 412) && !response.empty()) {
            ConsoleLogger::Instance().HexDump("HTTP error body", response.data(),
                (std::min)(response.size(), (size_t)256));
            // Also try to decode as ASCII for human-readable error messages
            std::string ascii(response.size(), '\0');
            bool printable = false;
            for (size_t i = 0; i < response.size(); ++i) {
                if (response[i] >= 0x20 && response[i] < 0x7F) {
                    ascii[i] = (char)response[i];
                    printable = true;
                } else {
                    ascii[i] = '.';
                }
            }
            if (printable) {
                ConsoleLogger::Instance().Log(LOG_WARN, "HTTP error body (ASCII): %s", ascii.c_str());
            }
        }

        // HTTP 429 = rate limited. Retry with backoff.
        if (statusCode == 429 && attempt < kMaxRetries) {
            DWORD backoffMs = 2000u * (1u << attempt);
            Sleep(backoffMs);
            continue;
        }

        // HTTP 412 = Precondition Failed. The gateway expects a specific
        // header or condition. Retry with backoff — sometimes 412 is
        // transient (gateway state mismatch).
        if (statusCode == 412 && attempt < kMaxRetries) {
            ConsoleLogger::Instance().Log(LOG_WARN,
                "HTTP 412 — Precondition Failed. Retrying in %dms (attempt %d/%d)",
                1000 * (attempt + 1), attempt + 2, kMaxRetries + 1);
            Sleep(1000 * (attempt + 1));
            continue;
        }

        // HTTP 417 = Expectation Failed. The gateway expects the Expect:
        // header or the AES key rotation chain broke. Retry with fresh key.
        if (statusCode == 417 && attempt < 3) {
            ConsoleLogger::Instance().Log(LOG_WARN, "HTTP 417 — clearing AES key cache, retrying");
            {
                std::lock_guard<std::mutex> lock(aesKeyMutex_);
                hasNextAesKey_ = false; // force fresh random key on retry
            }
            Sleep(2000);
            continue;
        }

        // HTTP 400/401/403 = don't retry, just fail.
        // 401 specifically means the session is dead (stale token, broken AES
        // key chain, or server-side invalidation). Set the re-auth flag so the
        // next SendHeartbeat triggers a full re-auth before attempting another
        // doomed request. Without this, the heartbeat loop would keep spamming
        // the same dead session every 11 seconds, creating the death spiral.
        if (statusCode == 401) {
            needsReauth_.store(true);
            // Log session lifetime — helps diagnose whether this is a TTL
            // expiry (session lasted ~5min = token expired) or something
            // random (session lasted < 1min = server-side invalidation).
            auto now = std::chrono::steady_clock::now();
            auto sessionAge = std::chrono::duration_cast<std::chrono::seconds>(
                now - lastAuthSuccessTime_).count();
            ConsoleLogger::Instance().Log(LOG_ERROR,
                "HTTP 401 on type %d — session dead (session lasted %llds since last auth). "
                "Flagging for re-auth. Next heartbeat will check JWT expiry and re-auth if valid.",
                msgType, (long long)sessionAge);
            // Also clear the cached AES key — the chain is broken, holding on
            // to a stale key would just produce another 401 on retry.
            {
                std::lock_guard<std::mutex> lock(aesKeyMutex_);
                hasNextAesKey_ = false;
            }
        }
        if (response.empty())
            return false;
        ConsoleLogger::Instance().HexDump("HTTP error body", response.data(),
            (std::min)(response.size(), (size_t)256));
        return false;
    }
    return false;
}

bool GatewayClient::DecryptResponse(const std::vector<uint8_t>& response, std::vector<uint8_t>& plaintext) {
    // Parse outer protobuf envelope: field 1 = message_type, field 2 = inner payload
    auto innerPayload = DecodeEnvelopeInner(response);
    if (innerPayload.empty()) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "Empty inner payload");
        return false;
    }
    // Inner payload: magic(4) + RSA encrypted key(256) + IV(12) + ciphertext + tag(16)
    if (innerPayload.size() < 4 + 256 + 12 + 16) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "Payload too short: %zu", innerPayload.size());
        return false;
    }
    const uint8_t* p = innerPayload.data() + 4; // skip magic
    // RSA decrypt the AES key (exactly 256 bytes)
    if (!clientPrivKey_) { ConsoleLogger::Instance().Log(LOG_ERROR, "No private key"); return false; }
    BcryptAlgo sha512algo;
    if (!sha512algo.Open(BCRYPT_SHA512_ALGORITHM)) return false;
    BCRYPT_OAEP_PADDING_INFO oaep = { BCRYPT_SHA512_ALGORITHM, NULL, 0 };
    DWORD result = 0;
    uint8_t decKey[32];
    NTSTATUS st = BCryptDecrypt(clientPrivKey_, (PUCHAR)p, 256, &oaep, NULL, 0, decKey, 32, &result, BCRYPT_PAD_OAEP);
    if (st < 0) { ConsoleLogger::Instance().Log(LOG_ERROR, "RSA decrypt: %08x", st); return false; }
    p += 256;
    const uint8_t* iv = p; p += 12;
    size_t ctLen = innerPayload.size() - 4 - 256 - 12 - 16;
    const uint8_t* ct = p;
    const uint8_t* tag = ct + ctLen;

    // AES-GCM decrypt FIRST — only cache the key if the response is authentic.
    // Caching before verification would poison the next request on any corrupt
    // or tampered response → VAN-102.
    AesGcmKey aes;
    if (!aes.SetKey(decKey, 32)) return false;
    if (!aes.Decrypt(ct, (DWORD)ctLen, iv, 12, tag, 16, plaintext)) {
        ConsoleLogger::Instance().Log(LOG_ERROR, "AES-GCM tag mismatch — NOT caching key");
        return false;
    }

    // Only cache the key once we know the response is authentic
    {
        std::lock_guard<std::mutex> lock(aesKeyMutex_);
        memcpy(nextAesKey_, decKey, 32);
        hasNextAesKey_ = true;
    }
    ConsoleLogger::Instance().Log(LOG_OK, "AES key rotated and cached (%zu bytes plaintext)", plaintext.size());
    return true;
}

bool GatewayClient::SendAuthRequest(const std::vector<uint8_t>& authRequest, std::vector<uint8_t>& outToken, std::string& outServerPem) {
    // Serialize the ENTIRE request cycle (BuildInnerPayload → PostEnvelope →
    // DecryptResponse) to prevent the AES key race between this thread and
    // the heartbeat thread. See requestMutex_ docs for the full explanation.
    std::lock_guard<std::mutex> reqLock(requestMutex_);

    // When called with a fresh 0x65 JWT from VALORANT, clear any prior
    // "reauth failed" gate. If this auth also fails, needsReauth_ stays set
    // so the heartbeat loop will retry TryReauth on the next cycle.
    reauthFailed_.store(false);

    // The authRequest is the AuthenticationRequest protobuf bytes from VALORANT
    // We need to patch field 5 with our ephemeral RSA public key (base64 DER SPKI)
    auto pubBlob = BcryptPubKeyToSpiDer(clientPubBlob_);
    if (pubBlob.empty()) { ConsoleLogger::Instance().Log(LOG_ERROR, "Public key export failed"); return false; }
    auto b64key = Base64Encode(pubBlob);
    if (b64key.empty()) { ConsoleLogger::Instance().Log(LOG_ERROR, "Base64 encode failed"); return false; }
    std::vector<uint8_t> b64vec(b64key.begin(), b64key.end());
    auto patchedProto = ReplaceField(authRequest, 5, b64vec);
    cachedAuthRequestProto_ = patchedProto;

    // Attempt auth. If it fails on the first try, reload the fallback server
    // key (the gateway may have rotated its RSA key since the last session)
    // and retry once with a fresh AES key.
    std::vector<uint8_t> response;
    bool posted = false;
    for (int keyAttempt = 0; keyAttempt < 2; ++keyAttempt) {
        if (keyAttempt == 1) {
            ConsoleLogger::Instance().Log(LOG_WARN,
                "Auth failed — reloading fallback server key for retry");
            LoadServerKey(kFallbackServerPem); // safe: PostEnvelope released httpMutex_
            {
                std::lock_guard<std::mutex> lk(aesKeyMutex_);
                hasNextAesKey_ = false;
            }
        }
        std::vector<uint8_t> innerPayload;
        if (!BuildInnerPayload(patchedProto, 3, innerPayload)) return false;
        auto envelope = BuildEnvelope(3, innerPayload);
        response.clear();
        if (PostEnvelope(envelope, 3, response)) { posted = true; break; }
    }
    if (!posted) return false;

    ConsoleLogger::Instance().Log(LOG_INFO, "Auth response: %zu bytes", response.size());
    // Decrypt response
    std::vector<uint8_t> plaintext;
    if (!DecryptResponse(response, plaintext)) return false;
    // Parse TokenResponse (schema CONFIRMED from IDA Pro RE — serialize at
    // 0x5647DF600):
    //   field 1 (tag 0x0A, LD)     = token
    //   field 2 (tag 0x12, LD)     = exp (uint64 — stored as LD, content is varint)
    //   field 3 (tag 0x18, varint) = unknown (NOT server PEM! — previous bug)
    //   field 4 (tag 0x22, LD)     = server_rsa_public_key (PEM string)
    //   field 5 (tag 0x2A, repeated LD) = ephemeral_identifiers (raw bytes)
    //   field 6 (map)              = feature_flags
    //   field 7 (map)              = config
    //   field 8 (tag 0x42, LD)     = session_id
    //   field 9 (tag 0x48, varint) = unknown
    //
    // BUG HISTORY:
    //   v1-v5: read field 4 for PEM — CORRECT but we also read field 4 for
    //          ephemeral identifiers (wrong, but PEM worked)
    //   v6-v8: "fixed" to read field 3 for PEM — WRONG! Field 3 is a varint,
    //          not PEM. This broke server key updates. Auth still worked
    //          because the initial server key from memory was used.
    //   v9 (this): read field 4 for PEM (correct), field 8 for session_id
    //          (correct), field 2 for exp.
    auto tokenBytes = DecodeFieldBytes(plaintext, 1);
    auto serverPemBytes = DecodeFieldBytes(plaintext, 4);  // CORRECT: field 4 = server PEM
    uint64_t tokenExp = DecodeVarintFromLDField(plaintext, 2);
    auto sessionIdBytes = DecodeFieldBytes(plaintext, 8);  // CORRECT: field 8 = session_id
    // field 3 (varint) and field 9 (varint) — unknown, ignore for now
    // field 5 (ephemeral_identifiers) — raw bytes, cache for potential future use
    auto ephemeralIds = DecodeRepeatedFieldBytes(plaintext, 5);
    if (tokenBytes.empty()) { ConsoleLogger::Instance().Log(LOG_ERROR, "No token in auth response"); return false; }
    outToken = tokenBytes;
    ConsoleLogger::Instance().Log(LOG_OK, "Token received (%zu bytes)", tokenBytes.size());
    if (tokenExp > 0) {
        time_t now = time(nullptr);
        ConsoleLogger::Instance().Log(LOG_INFO,
            "Token exp: %llu (expires in %llds)",
            (unsigned long long)tokenExp, (long long)(tokenExp - now));
    }
    if (!sessionIdBytes.empty()) {
        std::string sid(sessionIdBytes.begin(), sessionIdBytes.end());
        ConsoleLogger::Instance().Log(LOG_INFO, "Session ID: %s", sid.c_str());
    }
    if (!ephemeralIds.empty()) {
        ConsoleLogger::Instance().Log(LOG_INFO,
            "Ephemeral identifiers received: %zu (cached for future use)",
            ephemeralIds.size());
        std::lock_guard<std::mutex> lk(taskMutex_);
        cachedEphemeralIds_ = std::move(ephemeralIds);
    }
    // Cache the token for heartbeat requests.
    cachedToken_ = tokenBytes;
    hasCachedToken_ = true;
    // Successful auth — clear ALL re-auth flags. The session is healthy again.
    // This runs whether the auth came from VALORANT's HandleAuth (fresh JWT)
    // or from TryReauth (replayed JWT). Either way, a 200 from the gateway
    // means the session is fully restored.
    if (needsReauth_.exchange(false)) {
        ConsoleLogger::Instance().Log(LOG_OK, "Auth succeeded — needsReauth_ flag cleared");
    }
    reauthFailed_.store(false);
    type7Failed_.store(false); // reset type-7 in case it was broken before
    heartbeatStrategy_.store(0); // reset field 2 strategy for new session
    heartbeatCounter_.store(0);
    // Clear cached task IDs — new session means old tasks are stale.
    {
        std::lock_guard<std::mutex> lk(taskMutex_);
        cachedActiveTaskIds_.clear();
        cachedActiveTaskIdBytes_.clear();
        // Note: cachedEphemeralIds_ is NOT cleared here — it's set from this
        // auth response below. Old ephemeral IDs are replaced by new ones.
    }
    // Record auth success time for session lifetime logging on 401.
    lastAuthSuccessTime_ = std::chrono::steady_clock::now();
    // Log the JWT expiry so we know the window during which heartbeats can
    // work before the gateway will inevitably 401.
    {
        std::string jwt = ExtractJwtFromAuthProto(cachedAuthRequestProto_);
        if (!jwt.empty()) {
            int64_t exp = ParseJwtExp(jwt);
            if (exp > 0) {
                time_t now = time(nullptr);
                ConsoleLogger::Instance().Log(LOG_INFO,
                    "Auth success — JWT expires in %llds (exp=%lld)",
                    (long long)(exp - now), (long long)exp);
            }
        }
    }
    if (!serverPemBytes.empty()) {
        outServerPem.assign(serverPemBytes.begin(), serverPemBytes.end());
        ConsoleLogger::Instance().Log(LOG_INFO, "Server PEM in auth response (%zu bytes) — updating key", serverPemBytes.size());
        if (!LoadServerKey(outServerPem)) {
            ConsoleLogger::Instance().Log(LOG_ERROR, "Server key update from auth response FAILED");
        } else {
            ConsoleLogger::Instance().Log(LOG_OK, "Server RSA key updated from auth response");
        }
    } else {
        ConsoleLogger::Instance().Log(LOG_INFO, "No server PEM in auth response — keeping existing key");
    }
    return true;
}

bool GatewayClient::SendAccessRequest(const std::vector<uint8_t>& tokenBytes, int envelopeType) {
    std::vector<uint8_t> dummy;
    return SendAccessRequest(tokenBytes, envelopeType, dummy);
}

bool GatewayClient::SendAccessRequest(const std::vector<uint8_t>& tokenBytes, int envelopeType,
                                      std::vector<uint8_t>& outDecryptedResponse) {
    std::lock_guard<std::mutex> reqLock(requestMutex_);
    outDecryptedResponse.clear();
    ConsoleLogger::Instance().Log(LOG_INFO, "SendAccessRequest: type=%d token=%zu bytes", envelopeType, tokenBytes.size());
    auto accessProto = EncodeLengthDelimited(1, tokenBytes);
    std::vector<uint8_t> innerPayload;
    if (!BuildInnerPayload(accessProto, envelopeType, innerPayload)) return false;
    auto envelope = BuildEnvelope(envelopeType, innerPayload);
    std::vector<uint8_t> response;
    if (!PostEnvelope(envelope, envelopeType, response)) return false;
    ConsoleLogger::Instance().Log(LOG_INFO, "Access response: %zu bytes", response.size());
    if (response.empty()) return false;
    std::vector<uint8_t> plaintext;
    if (DecryptResponse(response, plaintext)) {
        outDecryptedResponse = std::move(plaintext);
        ConsoleLogger::Instance().Log(LOG_OK, "Access response decrypted (%zu bytes)", outDecryptedResponse.size());
        // Do NOT parse tasks here — the AccessResponse (type 4) has a different
        // schema than HeartbeatResponse (type 7). Parsing field 4 as tasks
        // causes "unknown wire type" crashes. Tasks are only in HeartbeatResponse.
    } else {
        ConsoleLogger::Instance().Log(LOG_WARN, "Access response decrypt failed -- using empty payload");
    }
    ConsoleLogger::Instance().Log(LOG_OK, "Access request accepted");
    return true;
}

bool GatewayClient::TryReauth() {
    // Try ONE re-auth with the cached auth proto. If the JWT is still valid
    // and hasn't been consumed, this succeeds and the session is restored.
    // If the gateway returns 400 (JWT already consumed / one-time-use), we
    // set reauthFailed_ so SendHeartbeat stops spamming and waits for
    // VALORANT to send a new auth frame with a fresh JWT.
    if (cachedAuthRequestProto_.empty()) {
        ConsoleLogger::Instance().Log(LOG_ERROR,
            "TryReauth: no cached auth proto — waiting for VALORANT auth frame");
        reauthFailed_.store(true);
        return false;
    }

    // Check JWT expiry — if expired, we can't re-auth at all.
    std::string jwt = ExtractJwtFromAuthProto(cachedAuthRequestProto_);
    if (!jwt.empty()) {
        int64_t exp = ParseJwtExp(jwt);
        if (exp > 0) {
            time_t now = time(nullptr);
            if (now >= exp) {
                ConsoleLogger::Instance().Log(LOG_WARN,
                    "TryReauth: JWT expired — waiting for VALORANT to send new auth frame");
                reauthFailed_.store(true);
                return false;
            }
            ConsoleLogger::Instance().Log(LOG_INFO,
                "TryReauth: JWT valid (%llds remaining) — attempting re-auth",
                (long long)(exp - now));
        } else {
            // ParseJwtExp returned 0 — can't read the exp claim.
            // Guard against sending a definitely-expired JWT: if the session
            // has been dead for more than kJwtMaxAgeSec (conservative upper
            // bound for Riot's JWT TTL), assume it's expired.
            constexpr int64_t kJwtMaxAgeSec = 3600;
            auto now2 = std::chrono::steady_clock::now();
            auto age = std::chrono::duration_cast<std::chrono::seconds>(
                now2 - lastAuthSuccessTime_).count();
            if (age > kJwtMaxAgeSec) {
                ConsoleLogger::Instance().Log(LOG_WARN,
                    "TryReauth: JWT expiry unreadable and session is %llds old (>%llds) "
                    "— assuming expired, waiting for new 0x65",
                    (long long)age, (long long)kJwtMaxAgeSec);
                reauthFailed_.store(true);
                return false;
            }
        }
    }

    ConsoleLogger::Instance().Log(LOG_WARN,
        "TryReauth: sending cached auth proto (%zu bytes)",
        cachedAuthRequestProto_.size());
    std::vector<uint8_t> token;
    std::string serverPem;
    bool ok = SendAuthRequest(cachedAuthRequestProto_, token, serverPem);
    if (!ok) {
        ConsoleLogger::Instance().Log(LOG_ERROR,
            "TryReauth: FAILED — gateway rejected re-auth (JWT likely one-time-use). "
            "Setting reauthFailed_ — SendHeartbeat will now wait for VALORANT to send "
            "a new auth frame (0x65) with a fresh JWT.");
        reauthFailed_.store(true);
        return false;
    }
    // Success — SendAuthRequest already cleared needsReauth_ and cached the
    // new token. Clear reauthFailed_ too so heartbeats resume.
    reauthFailed_.store(false);
    ConsoleLogger::Instance().Log(LOG_OK,
        "TryReauth: succeeded — session restored, resuming heartbeats");
    return true;
}

bool GatewayClient::SendRealHeartbeat() {
    // Type 7 heartbeat uses the SAME AccessRequest payload as type 4!
    // Confirmed from the working reference API (gateway.php):
    //   $type = $action === "access" ? "\x04" : "\x07";
    //   $finalPayload = build_payload($access->serializeToString(), ...);
    //
    // The gateway accepts AccessRequest{token} with X-VG-1=7 as a heartbeat
    // that resets the session TTL. We do NOT need HeartbeatRequest with
    // field 2/3/4/6.
    if (!hasCachedToken_) {
        ConsoleLogger::Instance().Log(LOG_WARN, "Heartbeat: no cached token, skipping");
        return false;
    }
    ConsoleLogger::Instance().Log(LOG_INFO, "Heartbeat: type 7 (AccessRequest payload)");
    std::vector<uint8_t> dummy;
    return SendAccessRequest(cachedToken_, 7, dummy);
}

bool GatewayClient::SendTaskResultRequest() {
    // Send a type-5 TaskResultRequest to acknowledge tasks received in the
    // last HeartbeatResponse. Schema (from IDA Pro RE — serialize at 0x5648106A0):
    //   field 1 (LD)     = access_token
    //   field 2 (repeated LD) = TaskResult sub-messages
    //     TaskResult.field1 (LD)     = id (task id bytes)
    //     TaskResult.field2 (LD)     = data (result — empty for no-op)
    //     TaskResult.field4 (varint) = status (0=success) — REQUIRED
    //     TaskResult.field5 (varint) = error_code — REQUIRED
    //
    // CRITICAL: fields 4 and 5 are written UNCONDITIONALLY by vgc.exe.
    // Our previous implementation omitted them, which likely caused the
    // gateway to silently reject our type 5 → tasks never acked → account lock.
    if (!hasCachedToken_) return false;

    std::vector<TaskResultData> taskResults;
    {
        std::lock_guard<std::mutex> lk(taskMutex_);
        for (const auto& idBytes : cachedActiveTaskIdBytes_) {
            TaskResultData tr;
            tr.id = idBytes;
            tr.resultData = {};        // empty — we don't execute tasks
            tr.status = 0;             // 0 = success
            tr.errorCode = 0;          // 0 = no error
            taskResults.push_back(std::move(tr));
        }
    }
    if (taskResults.empty()) return false;

    auto proto = BuildTaskResultRequestProto(cachedToken_, taskResults);
    ConsoleLogger::Instance().Log(LOG_INFO,
        "TaskResult: type 5, %zu results (status=0, error=0 for each)",
        taskResults.size());

    std::lock_guard<std::mutex> reqLock(requestMutex_);
    std::vector<uint8_t> innerPayload;
    if (!BuildInnerPayload(proto, 5, innerPayload)) return false;
    auto envelope = BuildEnvelope(5, innerPayload);
    std::vector<uint8_t> response;
    if (!PostEnvelope(envelope, 5, response)) {
        ConsoleLogger::Instance().Log(LOG_WARN, "TaskResult: POST failed (non-critical)");
        return false;
    }
    // Decrypt response (caches new AES key)
    std::vector<uint8_t> plaintext;
    if (DecryptResponse(response, plaintext)) {
        ConsoleLogger::Instance().Log(LOG_OK, "TaskResult: type 5 accepted (%zu bytes)", plaintext.size());
    }
    return true;
}

bool GatewayClient::SendDisconnectRequest() {
    // Send a type-1 ClientDisconnectRequest for a clean session teardown.
    // Schema: field 1 (LD) = token, field 2 (varint) = reason (0 = normal)
    if (!hasCachedToken_) return false;
    auto proto = BuildDisconnectRequestProto(cachedToken_, 0);
    ConsoleLogger::Instance().Log(LOG_INFO, "Disconnect: type 1, sending clean disconnect");
    std::lock_guard<std::mutex> reqLock(requestMutex_);
    std::vector<uint8_t> innerPayload;
    if (!BuildInnerPayload(proto, 1, innerPayload)) return false;
    auto envelope = BuildEnvelope(1, innerPayload);
    std::vector<uint8_t> response;
    PostEnvelope(envelope, 1, response); // best-effort, ignore result
    return true;
}

bool GatewayClient::SendHeartbeat() {
    // Gateway heartbeat — uses type 4 (AccessRequest) which works.
    // Type 7 (HeartbeatRequest) gets HTTP 400 from the gateway.
    //
    // PROACTIVE REFRESH: The gateway session TTL is ~290s. Type 4 doesn't
    // reset it. To prevent VAN 5 during long matches, we re-auth every 240s
    // (before the TTL expires). The new token is automatically cached and
    // used for subsequent heartbeats. The caller (PipeSession) injects the
    // new token into the pipe via InjectTicket so VALORANT picks it up.

    if (reauthFailed_.load()) {
        static auto lastWaitLog = std::chrono::steady_clock::time_point();
        auto now = std::chrono::steady_clock::now();
        auto since = std::chrono::duration_cast<std::chrono::seconds>(now - lastWaitLog).count();
        if (since >= 55) {
            lastWaitLog = now;
            ConsoleLogger::Instance().Log(LOG_WARN,
                "Heartbeat: session dead, reauth failed — waiting for VALORANT to send new auth frame (0x65)");
        }
        return false;
    }
    if (needsReauth_.load()) {
        auto now = std::chrono::steady_clock::now();
        auto sinceLast = std::chrono::duration_cast<std::chrono::seconds>(
            now - lastReauthAttempt_).count();
        if (sinceLast < 30) {
            return false;
        }
        lastReauthAttempt_ = now;
        ConsoleLogger::Instance().Log(LOG_WARN,
            "Heartbeat: session dead (401) — attempting TryReauth()");
        if (!TryReauth()) {
            return false;
        }
        ConsoleLogger::Instance().Log(LOG_OK,
            "Heartbeat: TryReauth succeeded — sending heartbeat with fresh token");
    }

    // === PROACTIVE REFRESH ===
    // Check if we need to refresh the session before the TTL expires.
    // The TTL is ~290s. We refresh at 240s to have a safety margin.
    // IMPORTANT: JWT is one-time-use for re-auth. We only refresh ONCE per
    // JWT. After that, we wait for VALORANT to send a new 0x65 (lobby return)
    // which provides a fresh JWT.
    if (hasCachedToken_ && !cachedAuthRequestProto_.empty()) {
        auto now = std::chrono::steady_clock::now();
        auto sinceAuth = std::chrono::duration_cast<std::chrono::milliseconds>(
            now - lastAuthSuccessTime_).count();
        if (sinceAuth > 240000 && sinceAuth < 290000) {
            // Use a static flag to track if we already refreshed for this
            // auth cycle. Reset when HandleAuth gets a new JWT.
            static std::atomic<bool> alreadyRefreshed{false};
            static std::chrono::steady_clock::time_point refreshedAuthTime;

            // If already refreshed for this auth cycle, skip.
            if (alreadyRefreshed.load() &&
                refreshedAuthTime == lastAuthSuccessTime_) {
                // Already refreshed with this JWT. Don't try again — it will 400.
            } else {
                ConsoleLogger::Instance().Log(LOG_WARN,
                    "Heartbeat: proactive refresh (session age=%lldms, TTL=290s)",
                    (long long)sinceAuth);
                reauthFailed_.store(false);
                if (TryReauth()) {
                    ConsoleLogger::Instance().Log(LOG_OK,
                        "Heartbeat: proactive refresh succeeded — session extended");
                    lastReauthAttempt_ = std::chrono::steady_clock::now();
                    alreadyRefreshed.store(true);
                    refreshedAuthTime = lastAuthSuccessTime_;
                } else {
                    ConsoleLogger::Instance().Log(LOG_WARN,
                        "Heartbeat: proactive refresh failed — continuing with current token");
                    reauthFailed_.store(false);
                    needsReauth_.store(false);
                    alreadyRefreshed.store(true);
                    refreshedAuthTime = lastAuthSuccessTime_;
                }
            }
        }
    }

    // Always use type 4 — it works. Type 7 gets 400.
    if (!hasCachedToken_) {
        ConsoleLogger::Instance().Log(LOG_WARN, "Heartbeat: no cached token, skipping");
        return false;
    }
    std::vector<uint8_t> dummy;
    return SendAccessRequest(cachedToken_, 4, dummy);
}
