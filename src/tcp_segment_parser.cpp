#include "wowsniffer/tcp_segment_parser.hpp"

#include <algorithm>
#include <cstddef>
#include <utility>

namespace wowsniffer {
namespace {
constexpr int dlt_null = 0;
constexpr int dlt_en10mb = 1;
constexpr int dlt_raw = 12;
constexpr int dlt_raw_alt = 101;
constexpr std::uint16_t eth_ipv4 = 0x0800;
constexpr std::uint16_t eth_vlan = 0x8100;
constexpr std::uint16_t eth_qinq = 0x88A8;
constexpr std::uint16_t eth_vlan_9100 = 0x9100;
constexpr std::uint8_t ip_tcp = 6;

std::uint16_t be16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) | p[1]);
}
std::uint32_t be32(const std::uint8_t* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) |
           static_cast<std::uint32_t>(p[3]);
}
bool is_vlan(std::uint16_t type) {
    return type == eth_vlan || type == eth_qinq || type == eth_vlan_9100;
}
} // namespace

bool parse_tcp_segment(int datalink_type,
                       std::span<const std::uint8_t> frame,
                       TcpSegment& output) {
    std::size_t offset = 0;
    std::uint16_t protocol = 0;

    if (datalink_type == dlt_en10mb) {
        if (frame.size() < 14) return false;
        protocol = be16(frame.data() + 12);
        offset = 14;
        unsigned vlan_depth = 0;
        while (is_vlan(protocol)) {
            if (++vlan_depth > 2 || frame.size() < offset + 4) return false;
            protocol = be16(frame.data() + offset + 2);
            offset += 4;
        }
        if (protocol != eth_ipv4) return false;
    } else if (datalink_type == dlt_raw || datalink_type == dlt_raw_alt) {
        if (frame.empty() || (frame[0] >> 4) != 4) return false;
    } else if (datalink_type == dlt_null) {
        if (frame.size() < 4) return false;
        // BSD loopback family is host-endian; accept common IPv4 AF_INET (2)
        // in either byte order to support captures from different hosts.
        const std::uint32_t family_le = static_cast<std::uint32_t>(frame[0]) |
            (static_cast<std::uint32_t>(frame[1]) << 8) |
            (static_cast<std::uint32_t>(frame[2]) << 16) |
            (static_cast<std::uint32_t>(frame[3]) << 24);
        const std::uint32_t family_be = be32(frame.data());
        if (family_le != 2 && family_be != 2) return false;
        offset = 4;
    } else {
        return false;
    }

    if (frame.size() < offset + 20) return false;
    const std::uint8_t version_ihl = frame[offset];
    if ((version_ihl >> 4) != 4) return false;
    const std::size_t ip_header_length = static_cast<std::size_t>(version_ihl & 0x0F) * 4;
    if (ip_header_length < 20 || frame.size() < offset + ip_header_length) return false;

    const std::size_t total_length = be16(frame.data() + offset + 2);
    if (total_length < ip_header_length + 20 ||
        total_length > frame.size() - offset) return false;

    const std::uint16_t fragment = be16(frame.data() + offset + 6);
    if ((fragment & 0x3FFFU) != 0) return false; // No IP fragmentation/reassembly yet.
    if (frame[offset + 9] != ip_tcp) return false;

    const std::size_t tcp_offset = offset + ip_header_length;
    const std::size_t tcp_length = total_length - ip_header_length;
    const std::size_t tcp_header_length =
        static_cast<std::size_t>(frame[tcp_offset + 12] >> 4) * 4;
    if (tcp_header_length < 20 || tcp_header_length > tcp_length) return false;

    TcpSegment parsed;
    parsed.source_ipv4 = be32(frame.data() + offset + 12);
    parsed.destination_ipv4 = be32(frame.data() + offset + 16);
    parsed.source_port = be16(frame.data() + tcp_offset);
    parsed.destination_port = be16(frame.data() + tcp_offset + 2);
    parsed.sequence = be32(frame.data() + tcp_offset + 4);
    parsed.acknowledgment = be32(frame.data() + tcp_offset + 8);
    parsed.advertised_window = be16(frame.data() + tcp_offset + 14);
    parsed.flags = frame[tcp_offset + 13];

    // Parse the optional Window Scale option (kind 3, length 3). Ignore
    // malformed options safely; the raw 16-bit window remains available.
    std::size_t option = tcp_offset + 20;
    const std::size_t options_end = tcp_offset + tcp_header_length;
    while (option < options_end) {
        const std::uint8_t kind = frame[option];
        if (kind == 0) break; // End of option list.
        if (kind == 1) { ++option; continue; } // NOP.
        if (option + 1 >= options_end) break;
        const std::uint8_t option_length = frame[option + 1];
        if (option_length < 2 || option + option_length > options_end) break;
        if (kind == 3 && option_length == 3) {
            parsed.has_window_scale = true;
            parsed.window_scale = std::min<std::uint8_t>(frame[option + 2], 14);
        }
        option += option_length;
    }

    const std::size_t payload_offset = tcp_offset + tcp_header_length;
    const std::size_t payload_length = tcp_length - tcp_header_length;
    parsed.payload.assign(frame.begin() + static_cast<std::ptrdiff_t>(payload_offset),
                          frame.begin() + static_cast<std::ptrdiff_t>(payload_offset + payload_length));
    output = std::move(parsed);
    return true;
}

} // namespace wowsniffer
