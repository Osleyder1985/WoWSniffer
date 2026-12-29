#include "wowsniffer/tcp_connection_tracker.hpp"

#include <utility>

namespace wowsniffer {
namespace {
constexpr std::uint8_t tcp_fin = 0x01;
constexpr std::uint8_t tcp_syn = 0x02;
constexpr std::uint8_t tcp_rst = 0x04;
} // namespace

TcpConnectionTracker::TcpConnectionTracker(std::size_t max_pending_bytes_per_direction)
    : max_pending_bytes_(max_pending_bytes_per_direction) {}

std::vector<ReassembledTcpData> TcpConnectionTracker::push(const TcpSegment& segment) {
    const Endpoint source{segment.source_ipv4, segment.source_port};
    const Endpoint destination{segment.destination_ipv4, segment.destination_port};
    const bool forward = source < destination;
    const FlowKey key{forward ? source : destination, forward ? destination : source};

    auto [it, inserted] = connections_.try_emplace(key);
    (void)inserted;
    Connection& connection = it->second;
    Direction& direction = forward ? connection.first_to_second
                                   : connection.second_to_first;

    const bool syn = (segment.flags & tcp_syn) != 0;
    const bool fin = (segment.flags & tcp_fin) != 0;
    const bool rst = (segment.flags & tcp_rst) != 0;

    // SYN consumes one sequence number. Do not reset an already established
    // direction on retransmitted SYN packets.
    if (syn && !direction.stream.has_value()) {
        direction.stream.emplace(segment.sequence + 1U, max_pending_bytes_);
    }

    if (segment.payload.empty()) {
        return {};
    }

    if (!direction.stream.has_value()) {
        // Mid-stream capture: the first observed payload becomes our baseline.
        direction.stream.emplace(segment.sequence, max_pending_bytes_);
    }

    const std::uint32_t payload_sequence = segment.sequence + (syn ? 1U : 0U);
    auto bytes = direction.stream->push(payload_sequence, segment.payload);
    if (bytes.empty()) {
        return {};
    }

    ReassembledTcpData result;
    result.source_ipv4 = segment.source_ipv4;
    result.destination_ipv4 = segment.destination_ipv4;
    result.source_port = segment.source_port;
    result.destination_port = segment.destination_port;
    result.payload = std::move(bytes);
    return {std::move(result)};
}

TcpConnectionTrackerStats TcpConnectionTracker::stats() const noexcept {
    TcpConnectionTrackerStats result;
    result.connections = connections_.size();
    for (const auto& [key, connection] : connections_) {
        (void)key;
        result.directions_initialized += connection.first_to_second.stream.has_value();
        result.directions_initialized += connection.second_to_first.stream.has_value();
    }
    return result;
}

} // namespace wowsniffer
