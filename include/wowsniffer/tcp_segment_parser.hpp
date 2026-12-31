#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace wowsniffer {

struct TcpSegment {
    std::uint32_t source_ipv4{};      // Network byte order, as captured.
    std::uint32_t destination_ipv4{}; // Network byte order, as captured.
    std::uint16_t source_port{};
    std::uint16_t destination_port{};
    std::uint32_t sequence{};
    std::uint32_t acknowledgment{};
    std::uint16_t advertised_window{};
    std::uint8_t window_scale{};
    bool has_window_scale{};
    std::uint8_t flags{};
    std::vector<std::uint8_t> payload;
};

// Parses Ethernet (including 802.1Q VLAN), raw IPv4, and BSD loopback
// captures. Returns false for unsupported, malformed, fragmented, non-IPv4,
// or non-TCP frames. DLT values follow libpcap conventions.
bool parse_tcp_segment(int datalink_type,
                       std::span<const std::uint8_t> frame,
                       TcpSegment& output);

} // namespace wowsniffer
