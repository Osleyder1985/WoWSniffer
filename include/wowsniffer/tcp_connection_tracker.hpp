#pragma once

#include "wowsniffer/tcp_segment_parser.hpp"
#include "wowsniffer/tcp_stream_reassembler.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <vector>

namespace wowsniffer {

struct ReassembledTcpData {
    std::uint32_t source_ipv4{};
    std::uint32_t destination_ipv4{};
    std::uint16_t source_port{};
    std::uint16_t destination_port{};
    std::vector<std::uint8_t> payload;
};

struct TcpConnectionTrackerStats {
    std::size_t connections{};
    std::size_t directions_initialized{};
};

// Tracks IPv4 TCP connections and maintains an independent byte stream for
// each direction. Feed parsed segments in capture order. SYN establishes the
// initial sequence; mid-stream captures start at the first observed payload.
class TcpConnectionTracker {
public:
    explicit TcpConnectionTracker(std::size_t max_pending_bytes_per_direction =
                                      1024U * 1024U);

    // Returns zero or one newly contiguous payload chunks for this segment.
    std::vector<ReassembledTcpData> push(const TcpSegment& segment);
    TcpConnectionTrackerStats stats() const noexcept;

private:
    struct Endpoint {
        std::uint32_t address{};
        std::uint16_t port{};
        friend bool operator<(const Endpoint& a, const Endpoint& b) noexcept {
            return a.address < b.address ||
                   (a.address == b.address && a.port < b.port);
        }
        friend bool operator==(const Endpoint&, const Endpoint&) = default;
    };
    struct FlowKey {
        Endpoint first;
        Endpoint second;
        friend bool operator<(const FlowKey& a, const FlowKey& b) noexcept {
            return a.first < b.first || (!(b.first < a.first) && a.second < b.second);
        }
    };
    struct Direction {
        std::optional<TcpStreamReassembler> stream;
    };
    struct Connection {
        Direction first_to_second;
        Direction second_to_first;
    };

    std::size_t max_pending_bytes_;
    std::map<FlowKey, Connection> connections_;
};

} // namespace wowsniffer
