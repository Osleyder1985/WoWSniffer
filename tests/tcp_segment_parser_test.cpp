#include "wowsniffer/tcp_segment_parser.hpp"

#include <cstdint>
#include <iostream>
#include <vector>

namespace {
bool check(bool value, const char* expr, int line) {
    if (value) return true;
    std::cerr << "Check failed at line " << line << ": " << expr << '\n';
    return false;
}
}
#define CHECK(x) do { if (!check((x), #x, __LINE__)) return 1; } while (false)

int main() {
    using namespace wowsniffer;
    // Ethernet + IPv4 + TCP + three payload bytes.
    std::vector<std::uint8_t> packet(14 + 20 + 24 + 3, 0);
    packet[12] = 0x08; packet[13] = 0x00;
    const std::size_t ip = 14, tcp = 34;
    packet[ip] = 0x45;
    packet[ip + 2] = 0; packet[ip + 3] = 47;
    packet[ip + 6] = 0x40; // Don't fragment; offset zero.
    packet[ip + 9] = 6;
    packet[ip + 12] = 192; packet[ip + 13] = 168; packet[ip + 14] = 1; packet[ip + 15] = 10;
    packet[ip + 16] = 203; packet[ip + 17] = 0; packet[ip + 18] = 113; packet[ip + 19] = 7;
    packet[tcp] = 0x1F; packet[tcp + 1] = 0x90; // 8080
    packet[tcp + 2] = 0x01; packet[tcp + 3] = 0xBB; // 443
    packet[tcp + 4] = 0x12; packet[tcp + 5] = 0x34; packet[tcp + 6] = 0x56; packet[tcp + 7] = 0x78;
    packet[tcp + 12] = 0x60;
    packet[tcp + 13] = 0x18; // PSH + ACK
    packet[tcp + 20] = 3; packet[tcp + 21] = 3; packet[tcp + 22] = 7; // Window scale 7
    packet[tcp + 23] = 0; // End options
    packet[tcp + 24] = 'w'; packet[tcp + 25] = 'o'; packet[tcp + 26] = 'w';

    TcpSegment segment;
    CHECK(parse_tcp_segment(1, packet, segment));
    CHECK(segment.source_port == 8080);
    CHECK(segment.destination_port == 443);
    CHECK(segment.sequence == 0x12345678U);
    CHECK(segment.acknowledgment == 0U);
    CHECK(segment.advertised_window == 0U);
    CHECK(segment.has_window_scale);
    CHECK(segment.window_scale == 7);
    CHECK(segment.flags == 0x18);
    CHECK(segment.payload.size() == 3);
    CHECK(segment.payload[0] == 'w' && segment.payload[2] == 'w');

    auto malformed = packet;
    malformed[14] = 0x64; // Invalid IPv4 version.
    CHECK(!parse_tcp_segment(1, malformed, segment));

    auto fragmented = packet;
    fragmented[20] = 0x20; // More fragments flag.
    CHECK(!parse_tcp_segment(1, fragmented, segment));

    CHECK(!parse_tcp_segment(999, packet, segment));
    CHECK(!parse_tcp_segment(1, std::vector<std::uint8_t>{0,1,2}, segment));
    return 0;
}
#undef CHECK
