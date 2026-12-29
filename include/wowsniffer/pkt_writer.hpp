#pragma once

#include <array>
#include <cstdint>
#include <iosfwd>
#include <span>

namespace wowsniffer {

enum class PacketDirection : std::uint32_t {
    server_to_client = 0x47534D53, // "SMSG" on disk
    client_to_server = 0x47534D43  // "CMSG" on disk
};

struct Pkt31Header {
    std::uint8_t sniffer_id{0x15};
    std::uint32_t client_build{};
    std::array<char, 4> locale{'e', 'n', 'U', 'S'};
    std::array<std::uint8_t, 40> session_key{};
    std::uint32_t start_time_unix{};
    std::uint32_t start_tick_count{};
    std::int32_t utc_offset_seconds{};
};

struct Pkt31Record {
    PacketDirection direction{PacketDirection::server_to_client};
    std::uint32_t connection_index{};
    std::uint32_t tick_count{};
    double unix_time_milliseconds{};
    std::uint32_t opcode{};
    std::span<const std::uint8_t> payload{};
};

void write_pkt31_header(std::ostream& output, const Pkt31Header& header);
void write_pkt31_record(std::ostream& output, const Pkt31Record& record);

} // namespace wowsniffer
