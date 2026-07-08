#pragma once
#include <vector>
#include <cstdint>
#include <string>

std::vector<uint8_t> VarintEncode(uint64_t value);
uint64_t VarintDecode(const uint8_t*& data, const uint8_t* end);

std::vector<uint8_t> EncodeLengthDelimited(int fieldNumber, const std::vector<uint8_t>& value);
std::vector<uint8_t> EncodeVarintField(int fieldNumber, uint64_t value);
std::vector<uint8_t> DecodeFieldBytes(const std::vector<uint8_t>& data, int fieldNumber);
std::vector<uint8_t> ReplaceField(const std::vector<uint8_t>& data, int fieldNumber, const std::vector<uint8_t>& newValue);

std::vector<uint8_t> BuildEnvelope(int messageType, const std::vector<uint8_t>& innerPayload);
int DecodeEnvelopeType(const std::vector<uint8_t>& data);
std::vector<uint8_t> DecodeEnvelopeInner(const std::vector<uint8_t>& data);

std::vector<uint8_t> BuildAuthRequestProto(const std::vector<uint8_t>& gameToken, const std::string& sidUuid, const std::string& gameId = "com.riotgames.valorant");

// Build a type-5 TaskResultRequest protobuf.
//   field 1 (LD) = access_token
//   field 2 (repeated LD) = TaskResult sub-messages
//
// TaskResult schema (confirmed from IDA Pro RE — serialize at 0x5648106A0):
//   field 1 (tag 0x0A, LD)     = id (task id bytes)
//   field 2 (tag 0x12, LD)     = data (result bytes — may be empty)
//   field 3 (tag 0x1A, LD)     = optional sub-message (VGBUF format only)
//   field 4 (tag 0x20, varint) = status (0=success) — ALWAYS WRITTEN
//   field 5 (tag 0x28, varint) = error_code / exec_time — ALWAYS WRITTEN
//   field 6 (tag 0x32, LD)     = optional TaskPerformance sub-message
//
// IMPORTANT: fields 4 and 5 are written UNCONDITIONALLY by vgc.exe.
// Omitting them likely causes the gateway to reject our type 5 silently.
struct TaskResultData {
    std::vector<uint8_t> id;           // field 1 — task id (from Task.field1)
    std::vector<uint8_t> resultData;   // field 2 — result bytes (empty = no-op)
    uint32_t status = 0;               // field 4 — 0 = success (ALWAYS sent)
    uint32_t errorCode = 0;            // field 5 — 0 = no error (ALWAYS sent)
};
std::vector<uint8_t> BuildTaskResultRequestProto(
    const std::vector<uint8_t>& token,
    const std::vector<TaskResultData>& taskResults);

// Build a type-1 ClientDisconnectRequest protobuf.
//   field 1 (LD) = access_token
//   field 2 (varint) = reason code (0 = normal disconnect)
std::vector<uint8_t> BuildDisconnectRequestProto(
    const std::vector<uint8_t>& token,
    uint32_t reason = 0);

// Build a type-7 HeartbeatRequest protobuf.
//   field 1 (LD, bytes)  = access_token (same as AccessRequest.field1)
//   field 2 (varint)     = uint32 — MUST be non-zero. Value is VMP-blocked
//                          in vgc.exe; we try multiple candidates.
//   field 3 (packed LD)  = repeated uint32 task IDs being ack'd
//   field 4 (varint)     = uint32 — unknown purpose, try non-zero
//   field 6 (varint/bool) = try true (1) in case gateway requires it
std::vector<uint8_t> BuildHeartbeatRequestProto(
    const std::vector<uint8_t>& token,
    uint32_t field2,
    const std::vector<uint32_t>& ackTaskIds,
    uint32_t field4 = 0,
    bool field6 = false);

// Decode a single varint field from a protobuf buffer. Returns 0 if the
// field is not found or has a different wire type.
uint64_t DecodeVarintField(const std::vector<uint8_t>& data, int fieldNumber);

// Decode ALL occurrences of a repeated length-delimited field. Used for
// HeartbeatResponse.active_tasks (field 4, repeated Task sub-messages).
std::vector<std::vector<uint8_t>> DecodeRepeatedFieldBytes(
    const std::vector<uint8_t>& data, int fieldNumber);

// Decode a single length-delimited field as a uint64 varint value.
// Used for TokenResponse.exp (field 2, uint64).
uint64_t DecodeVarintFromLDField(const std::vector<uint8_t>& data, int fieldNumber);

// ============================================================================
// Field extractors — parse proto fields directly for auth frames (0x65);
// fall back to scanning raw bytes for other frame types.
//
// For auth frames the layout is: byte 0 = msgType, bytes 1+ = protobuf.
//   field  4 = game_token  (JWT string)
//   field 13 = external_sid (UUID string)
// The player PUUID is extracted from the JWT payload "sub" claim (JSON).
// ============================================================================

// Extract the first JWT (eyJxxx.yyy.zzz) from a raw byte buffer.
// Primary path: protobuf field 4. Fallback: byte-scan regex.
std::string ExtractJwt(const uint8_t* data, size_t len);

// Extract the session-id UUID from a raw byte buffer.
// Primary path: protobuf field 13. Fallback: byte-scan regex.
std::string ExtractSid(const uint8_t* data, size_t len);

// Extract the Riot region code from an Access Request (0x64) packet.
// Primary: proto field scan for a 2-6 byte string matching a known code.
// Fallback: raw ASCII scan. Returns "" if nothing recognisable is found.
// Known codes: eu, na, ap, br, latam, kr, tr.
std::string ExtractRegion(const uint8_t* data, size_t len);

// Extract the player PUUID from the auth frame.
// Primary path: decode the JWT payload JSON and read the "sub" claim.
// Fallback: UUID-before-JWT regex scan (may pick up machine_id instead).
std::string ExtractPuuidFromAuthFrame(const uint8_t* data, size_t len);

// Extract the "exp" (expiry) claim from a JWT as a Unix timestamp.
// Returns 0 if the JWT has no exp claim or can't be parsed.
// Used to decide whether TryReauth() can succeed (JWT still valid) or
// whether we must wait for VALORANT to send a fresh auth frame.
int64_t ParseJwtExp(const std::string& jwt);

// Extract the JWT from a cached auth request proto (protobuf field 4).
// The proto is the patched AuthenticationRequest cached in
// GatewayClient::cachedAuthRequestProto_. Returns empty if not found.
std::string ExtractJwtFromAuthProto(const std::vector<uint8_t>& authProto);
