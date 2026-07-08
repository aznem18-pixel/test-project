#include "ProtoUtils.h"
#include "Crypto.h"
#include "ConsoleLogger.h"
#include <stdexcept>
#include <regex>
#include <cstring>
#include <windows.h>
#include <cstdio>
#include <rpc.h>
#pragma comment(lib, "rpcrt4.lib")

std::vector<uint8_t> VarintEncode(uint64_t value) {
    std::vector<uint8_t> out;
    while (true) {
        uint8_t b = value & 0x7F;
        value >>= 7;
        if (value) {
            out.push_back(b | 0x80);
        } else {
            out.push_back(b);
            break;
        }
    }
    return out;
}

uint64_t VarintDecode(const uint8_t*& data, const uint8_t* end) {
    uint64_t value = 0;
    int shift = 0;
    while (data < end) {
        uint8_t b = *data++;
        value |= static_cast<uint64_t>(b & 0x7F) << shift;
        if (!(b & 0x80)) return value;
        shift += 7;
        if (shift >= 64) throw std::runtime_error("varint too long");
    }
    throw std::runtime_error("unexpected end of varint");
}

static std::vector<uint8_t> EncodeTag(int fieldNumber, int wireType) {
    return VarintEncode((fieldNumber << 3) | wireType);
}

std::vector<uint8_t> EncodeLengthDelimited(int fieldNumber, const std::vector<uint8_t>& value) {
    auto tag = EncodeTag(fieldNumber, 2);
    auto len = VarintEncode(value.size());
    std::vector<uint8_t> out;
    out.reserve(tag.size() + len.size() + value.size());
    out.insert(out.end(), tag.begin(), tag.end());
    out.insert(out.end(), len.begin(), len.end());
    out.insert(out.end(), value.begin(), value.end());
    return out;
}

std::vector<uint8_t> EncodeVarintField(int fieldNumber, uint64_t value) {
    auto tag = EncodeTag(fieldNumber, 0);
    auto val = VarintEncode(value);
    std::vector<uint8_t> out;
    out.reserve(tag.size() + val.size());
    out.insert(out.end(), tag.begin(), tag.end());
    out.insert(out.end(), val.begin(), val.end());
    return out;
}

std::vector<uint8_t> DecodeFieldBytes(const std::vector<uint8_t>& data, int fieldNumber) {
    const uint8_t* ptr = data.data();
    const uint8_t* end = ptr + data.size();
    while (ptr < end) {
        const uint8_t* fieldStart = ptr;
        uint64_t tag = VarintDecode(ptr, end);
        int fn = static_cast<int>(tag >> 3);
        int wt = static_cast<int>(tag & 7);
        if (fn == fieldNumber && wt == 2) {
            uint64_t len = VarintDecode(ptr, end);
            if (ptr + len > end) throw std::runtime_error("field data truncated");
            return std::vector<uint8_t>(ptr, ptr + static_cast<size_t>(len));
        }
        switch (wt) {
            case 0: VarintDecode(ptr, end); break;
            case 1: ptr += 8; break;
            case 2: {
                uint64_t len = VarintDecode(ptr, end);
                ptr += len;
                break;
            }
            case 5: ptr += 4; break;
            default: throw std::runtime_error("unknown wire type");
        }
        if (ptr > end) throw std::runtime_error("field overflow");
    }
    return {};
}

std::vector<uint8_t> ReplaceField(const std::vector<uint8_t>& data, int fieldNumber, const std::vector<uint8_t>& newValue) {
    std::vector<uint8_t> out;
    const uint8_t* ptr = data.data();
    const uint8_t* end = ptr + data.size();
    while (ptr < end) {
        const uint8_t* fieldStart = ptr;
        uint64_t tag = VarintDecode(ptr, end);
        int fn = static_cast<int>(tag >> 3);
        int wt = static_cast<int>(tag & 7);
        if (fn == fieldNumber) {
            switch (wt) {
                case 0: VarintDecode(ptr, end); break;
                case 1: ptr += 8; break;
                case 2: { uint64_t len = VarintDecode(ptr, end); ptr += len; break; }
                case 5: ptr += 4; break;
                default: throw std::runtime_error("unknown wire type");
            }
        } else {
            switch (wt) {
                case 0: { uint64_t v = VarintDecode(ptr, end);
                    auto ft = EncodeTag(fn, wt);
                    auto fv = VarintEncode(v);
                    out.insert(out.end(), ft.begin(), ft.end());
                    out.insert(out.end(), fv.begin(), fv.end());
                    break;
                }
                case 1: {
                    auto ft = EncodeTag(fn, wt);
                    out.insert(out.end(), ft.begin(), ft.end());
                    out.insert(out.end(), ptr, ptr + 8);
                    ptr += 8;
                    break;
                }
                case 2: {
                    uint64_t len = VarintDecode(ptr, end);
                    auto ft = EncodeTag(fn, wt);
                    auto fl = VarintEncode(len);
                    out.insert(out.end(), ft.begin(), ft.end());
                    out.insert(out.end(), fl.begin(), fl.end());
                    out.insert(out.end(), ptr, ptr + len);
                    ptr += len;
                    break;
                }
                case 5: {
                    auto ft = EncodeTag(fn, wt);
                    out.insert(out.end(), ft.begin(), ft.end());
                    out.insert(out.end(), ptr, ptr + 4);
                    ptr += 4;
                    break;
                }
                default: throw std::runtime_error("unknown wire type");
            }
        }
        if (ptr > end) throw std::runtime_error("field overflow");
    }
    auto newField = EncodeLengthDelimited(fieldNumber, newValue);
    out.insert(out.end(), newField.begin(), newField.end());
    return out;
}

std::vector<uint8_t> BuildEnvelope(int messageType, const std::vector<uint8_t>& innerPayload) {
    auto f1 = EncodeVarintField(1, static_cast<uint64_t>(messageType));
    auto f2 = EncodeLengthDelimited(2, innerPayload);
    std::vector<uint8_t> out;
    out.reserve(f1.size() + f2.size());
    out.insert(out.end(), f1.begin(), f1.end());
    out.insert(out.end(), f2.begin(), f2.end());
    return out;
}

int DecodeEnvelopeType(const std::vector<uint8_t>& data) {
    const uint8_t* ptr = data.data();
    const uint8_t* end = ptr + data.size();
    while (ptr < end) {
        uint64_t tag = VarintDecode(ptr, end);
        int fn = static_cast<int>(tag >> 3);
        int wt = static_cast<int>(tag & 7);
        if (fn == 1 && wt == 0) {
            return static_cast<int>(VarintDecode(ptr, end));
        }
        switch (wt) {
            case 0: VarintDecode(ptr, end); break;
            case 1: ptr += 8; break;
            case 2: { uint64_t len = VarintDecode(ptr, end); ptr += len; break; }
            case 5: ptr += 4; break;
            default: throw std::runtime_error("unknown wire type");
        }
    }
    return -1;
}

std::vector<uint8_t> DecodeEnvelopeInner(const std::vector<uint8_t>& data) {
    return DecodeFieldBytes(data, 2);
}

static std::string GetWindowsBuildString() {
    // Use RtlGetVersion via ntdll — bypasses the compatibility shim in
    // GetVersionEx() which returns 6.2 for processes without a manifest.
    typedef NTSTATUS(NTAPI* RtlGetVersion_t)(OSVERSIONINFOW*);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        auto fn = reinterpret_cast<RtlGetVersion_t>(GetProcAddress(ntdll, "RtlGetVersion"));
        if (fn) {
            OSVERSIONINFOW ovi = {};
            ovi.dwOSVersionInfoSize = sizeof(ovi);
            if (fn(&ovi) == 0) {
                char buf[32];
                snprintf(buf, sizeof(buf), "%lu.%lu.%lu",
                    ovi.dwMajorVersion, ovi.dwMinorVersion, ovi.dwBuildNumber);
                return buf;
            }
        }
    }
    return "10.0.19045"; // fallback
}

static std::vector<uint8_t> BuildSub2() {
    // Sub2 schema (from working reference API — Sub2.php):
    //   field 1 (varint) = a (int32) = 1
    //   field 2 (varint) = b (int32) = 2
    //   field 4 (LD)     = version (string) = "10.0.19045"
    //
    // This is NOT OSInfo — it's a simple 3-field sub-message.
    // Previous versions sent OSInfo with wrong fields → HTTP 401.
    std::vector<uint8_t> out;
    auto f1 = EncodeVarintField(1, 1);     // a = 1
    auto f2 = EncodeVarintField(2, 2);     // b = 2
    std::string ver = "10.0.19045";
    std::vector<uint8_t> verBytes(ver.begin(), ver.end());
    auto f4 = EncodeLengthDelimited(4, verBytes);  // version = "10.0.19045"
    out.insert(out.end(), f1.begin(), f1.end());
    out.insert(out.end(), f2.begin(), f2.end());
    out.insert(out.end(), f4.begin(), f4.end());
    return out;
}

static std::vector<uint8_t> BuildAppInfo() {
    // AppInfo schema (confirmed from IDA Pro RE):
    //   field 1 (LD) = id (string)            — "vanguard"
    //   field 2 (LD) = version_name (string)  — e.g. "1.18.3.77"
    std::vector<uint8_t> out;
    std::string id = "vanguard";
    std::vector<uint8_t> idBytes(id.begin(), id.end());
    auto f1 = EncodeLengthDelimited(1, idBytes);
    std::string ver = "1.18.3.77";
    std::vector<uint8_t> verBytes(ver.begin(), ver.end());
    auto f2 = EncodeLengthDelimited(2, verBytes);
    out.insert(out.end(), f1.begin(), f1.end());
    out.insert(out.end(), f2.begin(), f2.end());
    return out;
}

static std::vector<uint8_t> BuildDeviceInfo() {
    // DeviceInfo schema (confirmed from IDA Pro RE — factory text_E9420,
    // size 112 bytes):
    //   field 1 (LD)   = optional CpuInfo    — omit (absent by default)
    //   field 2 (LD)   = optional GpuInfo    — omit (absent by default)
    //   field 3 (repeated LD) = CoreInfo     — omit (empty by default)
    //   field 5 (LD)   = optional bytes      — omit
    //   field 10 (map) = info_entries        — omit (empty by default)
    //
    // Factory sets DeviceInfo.+48 = 1, +64 = 1, +72 = &unk_564AEB700, but
    // those are internal container state, not protobuf fields. An empty
    // DeviceInfo is valid — vgc.exe's default state has no CpuInfo/GpuInfo.
    // We send an empty sub-message (zero-length LD field).
    return {}; // empty sub-message
}

static std::vector<uint8_t> BuildVgVersion() {
    // VgVersion schema (confirmed from IDA Pro RE):
    //   field 1 (varint) = major
    //   field 2 (varint) = minor
    //   field 3 (varint) = patch
    //   field 4 (varint) = build
    std::vector<uint8_t> out;
    auto f1 = EncodeVarintField(1, 1);
    auto f2 = EncodeVarintField(2, 18);
    auto f3 = EncodeVarintField(3, 3);
    auto f4 = EncodeVarintField(4, 77);
    out.insert(out.end(), f1.begin(), f1.end());
    out.insert(out.end(), f2.begin(), f2.end());
    out.insert(out.end(), f3.begin(), f3.end());
    out.insert(out.end(), f4.begin(), f4.end());
    return out;
}

static std::vector<uint8_t> BuildProtocolVersion() {
    // Field 7 of AuthenticationRequest is also VgVersion but may represent
    // a PROTOCOL version, not the client version. DeepSeek flagged that
    // fields 6 and 7 use the same factory but could have different values.
    // Since auth currently SUCCEEDS with both = {1,18,2,25}, this is likely
    // correct. But if type 7 heartbeats fail, this is a candidate to change
    // to {1,0,0,0} (protocol v1.0) or similar.
    //
    // For now: keep same as client version (empirically working).
    return BuildVgVersion();
}

static std::string GenerateUuidString() {
    UUID uuid;
    UuidCreate(&uuid);
    char buf[37];
    snprintf(buf, sizeof(buf),
        "%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        uuid.Data1, uuid.Data2, uuid.Data3,
        uuid.Data4[0], uuid.Data4[1],
        uuid.Data4[2], uuid.Data4[3], uuid.Data4[4],
        uuid.Data4[5], uuid.Data4[6], uuid.Data4[7]);
    return buf;
}

static std::string GetMachineId() {
    // Use a stable per-installation UUID that persists across runs.
    // - NOT the real Windows MachineGuid (privacy)
    // - NOT random per-run (that looks like a new machine every launch,
    //   killing any reputation the gateway has built up for this ID)
    // - STABLE: same value every run so the gateway trusts it over time
    //
    // Stored in hwid.dat next to the executable. Delete it to get a new ID.
    static std::string cached;
    static bool loaded = false;
    if (loaded) return cached;
    loaded = true;

    const char* kHwidFile = "hwid.dat";

    // Try to read existing ID from disk
    FILE* f = nullptr;
    if (fopen_s(&f, kHwidFile, "r") == 0 && f) {
        char buf[64] = {};
        if (fgets(buf, sizeof(buf), f)) {
            std::string candidate(buf);
            // Strip newline
            while (!candidate.empty() && (candidate.back() == '\n' || candidate.back() == '\r'))
                candidate.pop_back();
            // Validate UUID format: 36 chars, hyphens at 8/13/18/23
            if (candidate.size() == 36 &&
                candidate[8] == '-' && candidate[13] == '-' &&
                candidate[18] == '-' && candidate[23] == '-') {
                cached = candidate;
                fclose(f);
                ConsoleLogger::Instance().Log(LOG_OK,
                    "machine_id: loaded stable fake HWID from %s (%s)", kHwidFile, cached.c_str());
                return cached;
            }
        }
        fclose(f);
    }

    // First run: generate a random UUID and save it
    cached = GenerateUuidString();
    if (fopen_s(&f, kHwidFile, "w") == 0 && f) {
        fputs(cached.c_str(), f);
        fclose(f);
        ConsoleLogger::Instance().Log(LOG_OK,
            "machine_id: generated new stable fake HWID → %s (saved to %s)",
            cached.c_str(), kHwidFile);
    } else {
        ConsoleLogger::Instance().Log(LOG_WARN,
            "machine_id: generated fake HWID %s but could not save to %s — will regenerate next run",
            cached.c_str(), kHwidFile);
    }
    return cached;
}

std::vector<uint8_t> BuildAuthRequestProto(const std::vector<uint8_t>& gameToken, const std::string& sidUuid, const std::string& gameId) {
    std::vector<uint8_t> out;
    // EXACT match to the working reference API (gateway.php).
    // Only send the fields the working version sends, with the same values.
    //
    // Field 1: machine_id
    std::string hwid = GetMachineId();
    std::vector<uint8_t> hwidVec(hwid.begin(), hwid.end());
    auto f1 = EncodeLengthDelimited(1, hwidVec);
    out.insert(out.end(), f1.begin(), f1.end());
    // Field 2: Sub2 (NOT OSInfo — simple 3-field sub-message)
    auto sub2 = BuildSub2();
    auto f2 = EncodeLengthDelimited(2, sub2);
    out.insert(out.end(), f2.begin(), f2.end());
    // Field 4: game_token (JWT)
    auto f4 = EncodeLengthDelimited(4, gameToken);
    out.insert(out.end(), f4.begin(), f4.end());
    // Field 5: client_rsa_public_key — injected by GatewayClient::SendAuthRequest
    // via ReplaceField. Not encoded here.
    // Field 6: vg_version (1.18.3.77)
    auto vg = BuildVgVersion();
    auto f6 = EncodeLengthDelimited(6, vg);
    out.insert(out.end(), f6.begin(), f6.end());
    // Field 7: vg_version (same as field 6)
    auto f7 = EncodeLengthDelimited(7, vg);
    out.insert(out.end(), f7.begin(), f7.end());
    // Field 8: game_id
    std::vector<uint8_t> gameIdVec(gameId.begin(), gameId.end());
    auto f8 = EncodeLengthDelimited(8, gameIdVec);
    out.insert(out.end(), f8.begin(), f8.end());
    // Field 9: boot_state = 3
    auto f9 = EncodeVarintField(9, 3);
    out.insert(out.end(), f9.begin(), f9.end());
    // Field 13: external_sid
    std::vector<uint8_t> sidVec(sidUuid.begin(), sidUuid.end());
    auto f13 = EncodeLengthDelimited(13, sidVec);
    out.insert(out.end(), f13.begin(), f13.end());
    // Fields 3, 10, 11, 12, 14, 15: NOT sent by the working version.
    return out;
}

// ============================================================================
// Type-5 TaskResultRequest + Type-1 DisconnectRequest builders.
// Schemas reverse-engineered from vgc.exe via IDA Pro:
//   TaskResultRequest: field 1 (LD) = token, field 2 (repeated LD) = TaskResult
//   TaskResult: field 1 (LD) = id, field 2 (LD) = data
//   DisconnectRequest: field 1 (LD) = token, field 2 (varint) = reason
// ============================================================================

std::vector<uint8_t> BuildTaskResultRequestProto(
    const std::vector<uint8_t>& token,
    const std::vector<TaskResultData>& taskResults) {
    std::vector<uint8_t> out;
    // Field 1: access_token
    auto f1 = EncodeLengthDelimited(1, token);
    out.insert(out.end(), f1.begin(), f1.end());
    // Field 2: repeated TaskResult sub-messages
    for (const auto& tr : taskResults) {
        std::vector<uint8_t> taskResultProto;
        // field 1 = task id (bytes)
        auto trF1 = EncodeLengthDelimited(1, tr.id);
        taskResultProto.insert(taskResultProto.end(), trF1.begin(), trF1.end());
        // field 2 = result data (bytes — may be empty for no-op tasks)
        auto trF2 = EncodeLengthDelimited(2, tr.resultData);
        taskResultProto.insert(taskResultProto.end(), trF2.begin(), trF2.end());
        // field 4 = status (varint) — ALWAYS WRITTEN (confirmed from IDA Pro:
        // serialize at 0x5648106A0 writes this unconditionally, no has_field check).
        // 0 = success. Omitting this likely causes silent rejection by the gateway.
        auto trF4 = EncodeVarintField(4, tr.status);
        taskResultProto.insert(taskResultProto.end(), trF4.begin(), trF4.end());
        // field 5 = error code / exec time (varint) — ALWAYS WRITTEN.
        // 0 = no error. Paired with field 4.
        auto trF5 = EncodeVarintField(5, tr.errorCode);
        taskResultProto.insert(taskResultProto.end(), trF5.begin(), trF5.end());
        // Fields 3 and 6 are optional sub-messages (VGBUF format / TaskPerformance).
        // We omit them — they're gated by has_field checks in vgc.exe's serialize.
        // Wrap as field 2 of TaskResultRequest
        auto f2 = EncodeLengthDelimited(2, taskResultProto);
        out.insert(out.end(), f2.begin(), f2.end());
    }
    return out;
}

std::vector<uint8_t> BuildDisconnectRequestProto(
    const std::vector<uint8_t>& token,
    uint32_t reason) {
    std::vector<uint8_t> out;
    auto f1 = EncodeLengthDelimited(1, token);
    out.insert(out.end(), f1.begin(), f1.end());
    if (reason != 0) {
        auto f2 = EncodeVarintField(2, reason);
        out.insert(out.end(), f2.begin(), f2.end());
    }
    return out;
}

uint64_t DecodeVarintFromLDField(const std::vector<uint8_t>& data, int fieldNumber) {
    // Some fields are stored as varint INSIDE a length-delimited wrapper.
    // TokenResponse.exp (field 2) is uint64 — it may be a raw varint (wire type 0)
    // or wrapped. Try direct varint first, then LD-wrapped.
    // First try: direct varint field (wire type 0)
    uint64_t v = DecodeVarintField(data, fieldNumber);
    if (v != 0) return v;
    // Second try: length-delimited field containing a varint
    auto bytes = DecodeFieldBytes(data, fieldNumber);
    if (bytes.empty()) return 0;
    const uint8_t* ptr = bytes.data();
    const uint8_t* end = ptr + bytes.size();
    return VarintDecode(ptr, end);
}

// ============================================================================
// Type-7 HeartbeatRequest builder + protobuf field decoders.
// Schema reverse-engineered from vgc.exe via IDA Pro:
//   field 1 (LD)    = access_token (same as AccessRequest.field1)
//   field 2 (varint) = uint32 — MUST be non-zero (server returns 400 for 0)
//   field 3 (packed) = repeated uint32 task IDs being ack'd
//   field 4 (varint) = uint32 (unknown purpose, 0 = skip)
//   field 5 (LD)    = repeated AdditionalRequestedTasks sub-messages
//   field 6 (varint) = bool (false = skip)
// Serialize skips fields 2-6 when they're 0/default/empty.
// ============================================================================

std::vector<uint8_t> BuildHeartbeatRequestProto(
    const std::vector<uint8_t>& token,
    uint32_t field2,
    const std::vector<uint32_t>& ackTaskIds,
    uint32_t field4,
    bool field6) {
    std::vector<uint8_t> out;

    // Field 1: access_token (tag 0x0A = 1<<3 | 2)
    auto f1 = EncodeLengthDelimited(1, token);
    out.insert(out.end(), f1.begin(), f1.end());

    // Field 2: varint (tag 0x10 = 2<<3 | 0)
    // MUST be non-zero — server returns 400 if missing or 0.
    if (field2 != 0) {
        auto f2 = EncodeVarintField(2, field2);
        out.insert(out.end(), f2.begin(), f2.end());
    }

    // Field 3: packed repeated uint32 task IDs (tag 0x1A = 3<<3 | 2)
    if (!ackTaskIds.empty()) {
        std::vector<uint8_t> packed;
        for (uint32_t id : ackTaskIds) {
            auto v = VarintEncode(id);
            packed.insert(packed.end(), v.begin(), v.end());
        }
        auto f3 = EncodeLengthDelimited(3, packed);
        out.insert(out.end(), f3.begin(), f3.end());
    }

    // Field 4: varint (tag 0x20 = 4<<3 | 0) — unknown purpose, try non-zero
    if (field4 != 0) {
        auto f4 = EncodeVarintField(4, field4);
        out.insert(out.end(), f4.begin(), f4.end());
    }

    // Field 6: bool (tag 0x30 = 6<<3 | 0) — try true in case gateway requires it
    if (field6) {
        auto f6 = EncodeVarintField(6, 1);
        out.insert(out.end(), f6.begin(), f6.end());
    }

    return out;
}

uint64_t DecodeVarintField(const std::vector<uint8_t>& data, int fieldNumber) {
    const uint8_t* ptr = data.data();
    const uint8_t* end = ptr + data.size();
    while (ptr < end) {
        uint64_t tag = VarintDecode(ptr, end);
        int fn = static_cast<int>(tag >> 3);
        int wt = static_cast<int>(tag & 7);
        if (fn == fieldNumber && wt == 0) {
            return VarintDecode(ptr, end);
        }
        // Skip this field
        switch (wt) {
            case 0: VarintDecode(ptr, end); break;
            case 1: ptr += 8; break;
            case 2: { uint64_t len = VarintDecode(ptr, end); ptr += len; break; }
            case 5: ptr += 4; break;
            default: return 0;
        }
        if (ptr > end) return 0;
    }
    return 0;
}

std::vector<std::vector<uint8_t>> DecodeRepeatedFieldBytes(
    const std::vector<uint8_t>& data, int fieldNumber) {
    std::vector<std::vector<uint8_t>> result;
    const uint8_t* ptr = data.data();
    const uint8_t* end = ptr + data.size();
    while (ptr < end) {
        uint64_t tag = VarintDecode(ptr, end);
        int fn = static_cast<int>(tag >> 3);
        int wt = static_cast<int>(tag & 7);
        if (fn == fieldNumber && wt == 2) {
            uint64_t len = VarintDecode(ptr, end);
            if (ptr + len > end) break;
            result.emplace_back(ptr, ptr + static_cast<size_t>(len));
            ptr += len;
        } else {
            switch (wt) {
                case 0: VarintDecode(ptr, end); break;
                case 1: ptr += 8; break;
                case 2: { uint64_t len = VarintDecode(ptr, end); ptr += len; break; }
                case 5: ptr += 4; break;
                default: return result;
            }
        }
        if (ptr > end) break;
    }
    return result;
}

// ============================================================================
// Extractors — proto field parsing for auth frames, byte-scan fallback.
// ============================================================================

static std::string BytesToAscii(const uint8_t* data, size_t len) {
    std::string s(len, ' ');
    for (size_t i = 0; i < len; ++i) {
        if (data[i] >= 0x20 && data[i] < 0x7F)
            s[i] = static_cast<char>(data[i]);
    }
    return s;
}

// Minimal JSON string-field extractor — no regex, no external library.
// Finds the value of the first occurrence of "key":"<value>" in json.
static std::string FindJsonStringField(const std::string& json, const std::string& key) {
    std::string searchKey = "\"" + key + "\"";
    size_t pos = json.find(searchKey);
    if (pos == std::string::npos) return {};
    pos += searchKey.size();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == ':' || json[pos] == '\t')) pos++;
    if (pos >= json.size() || json[pos] != '"') return {};
    pos++;
    std::string result;
    result.reserve(64);
    while (pos < json.size() && json[pos] != '"') {
        if (json[pos] == '\\') { pos++; if (pos < json.size()) result += json[pos++]; }
        else result += json[pos++];
    }
    return result;
}

// Decode the JWT payload segment and extract the player PUUID from the
// "sub" claim (standard JWT subject = PUUID in Riot's token format).
// Accepts both canonical hyphenated UUIDs (36 chars) and the 32-char
// non-hyphenated hex form some Riot tokens use — reformatting the latter
// to canonical so X-VG-2 always has the same shape.
static std::string ParsePuuidFromJwtPayload(const std::string& jwt) {
    auto dot1 = jwt.find('.');
    if (dot1 == std::string::npos) return {};
    auto dot2 = jwt.find('.', dot1 + 1);
    if (dot2 == std::string::npos) return {};
    std::string payloadB64 = jwt.substr(dot1 + 1, dot2 - dot1 - 1);
    std::string json = Base64UrlDecodeToString(payloadB64);
    if (json.empty()) return {};
    // "sub" is the standard JWT claim for subject (player PUUID in Riot tokens).
    // Fall back to "puuid" and "pid" for any non-standard variants.
    for (const char* field : { "sub", "puuid", "pid" }) {
        std::string v = FindJsonStringField(json, field);
        if (v.empty()) continue;
        // Canonical hyphenated UUID: 36 chars, hyphens at 8/13/18/23.
        if (v.size() == 36 && v[8] == '-' && v[13] == '-' && v[18] == '-' && v[23] == '-')
            return v;
        // Non-hyphenated form: 32 hex chars. Reformat to canonical UUID
        // so X-VG-2 has a consistent shape across requests.
        if (v.size() == 32) {
            bool hex = true;
            for (char c : v) {
                if (!((c >= '0' && c <= '9') ||
                      (c >= 'a' && c <= 'f') ||
                      (c >= 'A' && c <= 'F'))) { hex = false; break; }
            }
            if (hex) {
                return v.substr(0, 8) + "-" + v.substr(8, 4) + "-" +
                       v.substr(12, 4) + "-" + v.substr(16, 4) + "-" +
                       v.substr(20, 12);
            }
        }
    }
    return {};
}

std::string ExtractJwt(const uint8_t* data, size_t len) {
    if (!data || len < 16) return {};

    // Primary: protobuf field 4 (game_token) in auth frames.
    // Auth frame layout: byte 0 = msgType (0x65), bytes 1+ = protobuf body.
    if (len > 1) {
        try {
            std::vector<uint8_t> proto(data + 1, data + len);
            auto tokenField = DecodeFieldBytes(proto, 4);
            if (!tokenField.empty()) {
                std::string jwt(tokenField.begin(), tokenField.end());
                if (jwt.size() > 20 && jwt[0] == 'e' && jwt[1] == 'y' && jwt[2] == 'J'
                        && jwt.find('.') != std::string::npos)
                    return jwt;
            }
        } catch (...) {}
    }

    // Fallback: regex scan of raw bytes (used for non-auth frames and malformed protos).
    std::string ascii = BytesToAscii(data, len);
    static const std::regex jwt_re(
        R"((eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}))");
    std::smatch m;
    if (std::regex_search(ascii, m, jwt_re))
        return m[1].str();
    return {};
}

std::string ExtractSid(const uint8_t* data, size_t len) {
    if (!data || len < 16) return {};

    // Primary: protobuf field 13 (external_sid) in auth frames.
    if (len > 1) {
        try {
            std::vector<uint8_t> proto(data + 1, data + len);
            auto sidField = DecodeFieldBytes(proto, 13);
            if (!sidField.empty()) {
                std::string sid(sidField.begin(), sidField.end());
                if (sid.size() == 36 && sid[8] == '-' && sid[13] == '-')
                    return sid;
            }
        } catch (...) {}
    }

    // Fallback: regex scan — UUID after "com.riotgames.valorant".
    std::string ascii = BytesToAscii(data, len);
    static const std::regex sid_re(
        R"(com\.riotgames\.valorant.{0,64}?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}))");
    std::smatch m;
    if (std::regex_search(ascii, m, sid_re))
        return m[1].str();
    // Last UUID in the buffer.
    static const std::regex uuid_re(
        R"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})");
    std::string last;
    std::sregex_iterator it(ascii.begin(), ascii.end(), uuid_re), end;
    for (; it != end; ++it) last = it->str();
    return last;
}

std::string ExtractPuuidFromAuthFrame(const uint8_t* data, size_t len) {
    if (!data || len < 16) return {};

    // Primary: decode the JWT payload and extract the "sub" claim.
    // The regex-before-JWT approach picks up machine_id (proto field 1)
    // instead of the real player PUUID — that causes HTTP 401 from the gateway
    // because X-VG-2 won't match the token subject.
    std::string jwt = ExtractJwt(data, len);
    if (!jwt.empty()) {
        std::string puuid = ParsePuuidFromJwtPayload(jwt);
        if (!puuid.empty()) {
            return puuid;
        }
        // JWT was present but no PUUID-shaped claim was found in the payload.
        // This is the most common silent 401 cause — log loudly so it can be
        // correlated with gateway 401 timestamps.
        ConsoleLogger::Instance().Log(LOG_WARN,
            "PUUID extract: JWT found (%zu bytes) but no sub/puuid/pid claim — "
            "X-VG-2 will be missing. Check ParsePuuidFromJwtPayload.", jwt.size());
    } else {
        ConsoleLogger::Instance().Log(LOG_WARN,
            "PUUID extract: no JWT in auth frame (%zu bytes) — "
            "cannot derive X-VG-2 from token subject", len);
    }

    // Fallback: regex scan for UUID immediately before "eyJ" (legacy approach).
    // NOTE: this can pick up machine_id (proto field 1) instead of the player
    // PUUID. Treat any result here as suspect — the gateway will 401 if it
    // doesn't match the JWT subject.
    std::string ascii = BytesToAscii(data, len);
    static const std::regex puuid_re(
        R"(([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}).{0,128}eyJ)");
    std::smatch m;
    if (std::regex_search(ascii, m, puuid_re)) {
        ConsoleLogger::Instance().Log(LOG_WARN,
            "PUUID extract: using regex fallback (may be machine_id!) = %s",
            m[1].str().c_str());
        return m[1].str();
    }
    ConsoleLogger::Instance().Log(LOG_ERROR,
        "PUUID extract: all paths failed — X-VG-2 will be empty, gateway will 401");
    return {};
}

std::string ExtractRegion(const uint8_t* data, size_t len) {
    if (!data || len < 4) return {};

    // Longer codes must be checked before their prefixes to avoid false matches
    // (e.g. "latam" before "na", "br" before "r" substring checks).
    static const char* kRegions[] = { "latam", "br", "eu", "na", "ap", "kr", "tr" };

    // Inline ASCII-safe tolower — no locale, no extra include.
    auto toLow = [](char c) -> char {
        return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    };

    // Primary: parse proto string fields (2-6 bytes) and compare against known codes.
    // The 0x64 packet is: byte 0 = msgType, bytes 1+ = proto body.
    if (len > 1) {
        try {
            std::vector<uint8_t> proto(data + 1, data + len);
            for (int field = 1; field <= 8; ++field) {
                auto bytes = DecodeFieldBytes(proto, field);
                if (bytes.size() < 2 || bytes.size() > 6) continue;
                std::string val(bytes.size(), '\0');
                for (size_t i = 0; i < bytes.size(); ++i) val[i] = toLow((char)bytes[i]);
                for (const char* r : kRegions)
                    if (val == r) return val;
            }
        } catch (...) {}
    }

    // Fallback: scan raw bytes as ASCII for the first known region code.
    std::string ascii = BytesToAscii(data, len);
    for (char& c : ascii) c = toLow(c);
    for (const char* r : kRegions)
        if (ascii.find(r) != std::string::npos) return r;

    return {};
}

// Find a numeric JSON field value (integer). Returns 0 if not found.
// Used for parsing JWT "exp" and "iat" claims which are Unix timestamps.
static int64_t FindJsonNumberField(const std::string& json, const std::string& key) {
    std::string searchKey = "\"" + key + "\"";
    size_t pos = json.find(searchKey);
    if (pos == std::string::npos) return 0;
    pos += searchKey.size();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == ':' || json[pos] == '\t')) pos++;
    if (pos >= json.size()) return 0;
    int64_t result = 0;
    bool negative = false;
    if (json[pos] == '-') { negative = true; pos++; }
    bool found = false;
    while (pos < json.size() && json[pos] >= '0' && json[pos] <= '9') {
        result = result * 10 + (json[pos] - '0');
        pos++;
        found = true;
    }
    if (!found) return 0;
    return negative ? -result : result;
}

int64_t ParseJwtExp(const std::string& jwt) {
    auto dot1 = jwt.find('.');
    if (dot1 == std::string::npos) return 0;
    auto dot2 = jwt.find('.', dot1 + 1);
    if (dot2 == std::string::npos) return 0;
    std::string payloadB64 = jwt.substr(dot1 + 1, dot2 - dot1 - 1);
    std::string json = Base64UrlDecodeToString(payloadB64);
    if (json.empty()) return 0;
    return FindJsonNumberField(json, "exp");
}

std::string ExtractJwtFromAuthProto(const std::vector<uint8_t>& authProto) {
    if (authProto.empty()) return {};
    // The cached auth proto is the patched AuthenticationRequest protobuf.
    // Field 4 = game_token (the JWT string). DecodeFieldBytes returns the
    // raw bytes of that field, which is the JWT.
    auto tokenField = DecodeFieldBytes(authProto, 4);
    if (tokenField.empty()) return {};
    std::string jwt(tokenField.begin(), tokenField.end());
    if (jwt.size() > 20 && jwt[0] == 'e' && jwt[1] == 'y' && jwt[2] == 'J'
            && jwt.find('.') != std::string::npos)
        return jwt;
    return {};
}
