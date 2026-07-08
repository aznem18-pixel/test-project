#pragma once
#include <vector>
#include <cstdint>
#include <string>

// ============================================================================
// VGC pipe wire protocol — reverse-engineered from a working reference emu.
//
// Message type is a SINGLE BYTE at offset 0 (NOT a 4-byte int at offset 8).
// Header layout depends on the message type — see the per-type docs below.
//
// Message types observed on the live pipe:
//   0x03  Heartbeat request        (40 bytes)  -> reply: same 40 bytes, byte 0 -> 0x04
//   0x04  Heartbeat response       (our reply to 0x03)
//   0x64  Unknown                  (variable)  -> reply: echo verbatim
//   0x65  Auth token               (variable)  -> reply: 60-byte structured auth_ack
//   0x66  Counter / size tick      (variable)  -> reply: echo + increment dword at offset 4
//   0x67  Session keepalive        (68 bytes)  -> reply: echo verbatim
//   0x68  Unknown                  (variable)  -> reply: echo verbatim
//   default                        -> reply: echo verbatim
//
// The handshake: after the FIRST message from VALORANT is received, the
// server sends a Packet_1001 (36 bytes) back as the second exchange. See
// BuildHandshake1001().
// ============================================================================

// Handshake packet (Opcode 1001) — sent as the 2nd pipe message.
// Layout matches the reference emu's Packet_1001 struct exactly.
#pragma pack(push, 1)
struct Packet_1001 {
    uint32_t opcode;   // 1001
    uint32_t size;     // 36
    uint64_t field1;   // 1
    uint64_t field2;   // 0
    uint32_t field3;   // 0
    uint32_t field4;   // 4
    uint32_t field5;   // 0
};
#pragma pack(pop)
static_assert(sizeof(Packet_1001) == 36, "Packet_1001 must be 36 bytes");

// Build the Opcode 1001 handshake packet.
std::vector<uint8_t> BuildHandshake1001();

// Type 0x03 (Heartbeat) — 40-byte request, reply with byte 0 changed 0x03 -> 0x04.
// Matches the reference emu's heartbeat handler exactly.
std::vector<uint8_t> BuildHeartbeatResponse(const std::vector<uint8_t>& request);

// Type 0x66 (Counter tick) — echo the request, increment dword at offset 4 by 1.
std::vector<uint8_t> BuildCounterTickResponse(const std::vector<uint8_t>& request);

// Echo helper for types 0x64 / 0x67 / 0x68 / unknown — return the request verbatim.
std::vector<uint8_t> BuildEchoResponse(const std::vector<uint8_t>& request);

// Generate a realistic timestamp: milliseconds since Unix epoch with +-50ms jitter.
// Matches the reference emu's get_realistic_timestamp().
uint64_t GetRealisticTimestampMs();
