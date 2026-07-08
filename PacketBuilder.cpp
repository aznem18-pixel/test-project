#include "PacketBuilder.h"
#include <cstring>
#include <chrono>
#include <random>

std::vector<uint8_t> BuildHandshake1001() {
    std::vector<uint8_t> pkt(sizeof(Packet_1001), 0);
    Packet_1001* p = reinterpret_cast<Packet_1001*>(pkt.data());
    p->opcode = 1001;
    p->size   = 36;
    p->field1 = 1;
    p->field2 = 0;
    p->field3 = 0;
    p->field4 = 4;
    p->field5 = 0;
    return pkt;
}

std::vector<uint8_t> BuildHeartbeatResponse(const std::vector<uint8_t>& request) {
    // Heartbeat pong: copy the packet verbatim, change byte 0 from 0x03 to 0x04.
    // Do not constrain on size — VALORANT may send heartbeats that are not
    // exactly 40 bytes; the only invariant is magic byte 0x03 → 0x04.
    if (request.empty()) return request;
    std::vector<uint8_t> resp = request;
    resp[0] = 0x04;
    return resp;
}

std::vector<uint8_t> BuildCounterTickResponse(const std::vector<uint8_t>& request) {
    // Type 0x66 — echo the request, then increment the dword at offset 4 by 1.
    // Matches the reference emu exactly.
    std::vector<uint8_t> resp = request;
    if (resp.size() >= 8) {
        uint32_t v = 0;
        std::memcpy(&v, resp.data() + 4, 4);
        v += 1;
        std::memcpy(resp.data() + 4, &v, 4);
    }
    return resp;
}

std::vector<uint8_t> BuildEchoResponse(const std::vector<uint8_t>& request) {
    // Types 0x64 / 0x67 / 0x68 / unknown — echo verbatim.
    return request;
}

uint64_t GetRealisticTimestampMs() {
    static std::random_device rd;
    static std::mt19937_64 gen(rd());
    static std::uniform_int_distribution<int64_t> jitter(-50, 50);
    uint64_t base = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return base + jitter(gen);
}
