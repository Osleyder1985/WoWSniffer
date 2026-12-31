#include "wowsniffer/tcp_connection_tracker.hpp"

#include <algorithm>
#include <iterator>
#include <utility>

namespace wowsniffer {
namespace {
constexpr std::uint8_t tcp_fin = 0x01;
constexpr std::uint8_t tcp_syn = 0x02;
constexpr std::uint8_t tcp_rst = 0x04;
constexpr std::uint8_t tcp_ack = 0x10;
} // namespace

TcpConnectionTracker::TcpConnectionTracker(std::size_t max_pending_bytes_per_direction,
                                           std::size_t max_connections,
                                           std::uint64_t idle_timeout_ms)
    : max_pending_bytes_(max_pending_bytes_per_direction),
      max_connections_(max_connections),
      idle_timeout_ms_(idle_timeout_ms) {}

void TcpConnectionTracker::expire(std::uint64_t timestamp_ms) {
    if (idle_timeout_ms_ == 0)
        return;
    for (auto it = connections_.begin(); it != connections_.end();) {
        const auto last = it->second.last_seen_ms;
        if (timestamp_ms >= last && timestamp_ms - last > idle_timeout_ms_) {
            it = connections_.erase(it);
            ++expired_connections_;
        } else {
            ++it;
        }
    }
}

void TcpConnectionTracker::evict_oldest() {
    if (connections_.empty())
        return;
    auto oldest = connections_.begin();
    for (auto it = std::next(connections_.begin()); it != connections_.end(); ++it) {
        if (it->second.last_seen_ms < oldest->second.last_seen_ms)
            oldest = it;
    }
    connections_.erase(oldest);
    ++evicted_connections_;
}

std::vector<ReassembledTcpData> TcpConnectionTracker::push(
    const TcpSegment& segment, std::uint64_t timestamp_ms) {
    expire(timestamp_ms);

    const Endpoint source{segment.source_ipv4, segment.source_port};
    const Endpoint destination{segment.destination_ipv4, segment.destination_port};
    const bool forward = source < destination;
    const FlowKey key{forward ? source : destination, forward ? destination : source};

    const bool syn = (segment.flags & tcp_syn) != 0;
    const bool ack = (segment.flags & tcp_ack) != 0;
    auto it = connections_.find(key);
    if ((segment.flags & tcp_rst) != 0 && it == connections_.end())
        return {};

    // A new client SYN with a different initial sequence marks reuse of the
    // same four-tuple, not a retransmission of the old SYN.
    if (it != connections_.end() && syn && !ack) {
        const Direction& existing = forward ? it->second.first_to_second
                                             : it->second.second_to_first;
        if (existing.syn_sequence && *existing.syn_sequence != segment.sequence) {
            connections_.erase(it);
            it = connections_.end();
        }
    }

    if (it == connections_.end()) {
        if (max_connections_ == 0)
            return {};
        if (connections_.size() >= max_connections_)
            evict_oldest();
        it = connections_.try_emplace(key).first;
        it->second.id = next_connection_id_++;
        if (next_connection_id_ == 0)
            next_connection_id_ = 1;
    }

    Connection& connection = it->second;
    connection.last_seen_ms = timestamp_ms;
    if (syn && !ack) {
        connection.initiator = source;
        // A retransmitted SYN with the same initial sequence must not restart
        // the handshake timer or discard a SYN-ACK already observed.
        if (!connection.initial_syn_timestamp_ms.has_value()) {
            connection.initial_syn_timestamp_ms = timestamp_ms;
            connection.syn_ack_sequence.reset();
            connection.syn_ack_timestamp_ms.reset();
            connection.handshake_completed = false;
        }
    } else if (syn && ack && connection.initiator.has_value() &&
               !(source == *connection.initiator) &&
               connection.initial_syn_timestamp_ms.has_value()) {
        const bool initiator_is_first = *connection.initiator == key.first;
        const Direction& initiator_direction =
            initiator_is_first ? connection.first_to_second : connection.second_to_first;
        if (initiator_direction.syn_sequence.has_value() &&
            segment.acknowledgment == *initiator_direction.syn_sequence + 1U) {
            connection.syn_ack_sequence = segment.sequence;
            connection.syn_ack_timestamp_ms = timestamp_ms;
        }
    } else if (ack && !syn && connection.initiator.has_value() &&
               source == *connection.initiator &&
               connection.syn_ack_sequence.has_value() &&
               connection.syn_ack_timestamp_ms.has_value() &&
               connection.initial_syn_timestamp_ms.has_value() &&
               !connection.handshake_completed &&
               segment.acknowledgment == *connection.syn_ack_sequence + 1U &&
               timestamp_ms >= *connection.initial_syn_timestamp_ms) {
        const bool initiator_is_first = *connection.initiator == key.first;
        const Direction& initiator_direction =
            initiator_is_first ? connection.first_to_second : connection.second_to_first;
        if (!initiator_direction.syn_sequence.has_value() ||
            segment.sequence != *initiator_direction.syn_sequence + 1U) {
            // Ignore unrelated ACKs; they do not complete the three-way handshake.
        } else {
        const auto duration = timestamp_ms - *connection.initial_syn_timestamp_ms;
        connection.handshake_completed = true;
        ++completed_handshakes_;
        handshake_duration_total_ms_ += duration;
        if (completed_handshakes_ == 1 || duration < handshake_duration_min_ms_)
            handshake_duration_min_ms_ = duration;
        handshake_duration_max_ms_ = (std::max)(handshake_duration_max_ms_, duration);
        }
    }
    Direction& direction = forward ? connection.first_to_second
                                   : connection.second_to_first;

    if (syn) {
        if (!direction.stream.has_value())
            direction.stream.emplace(segment.sequence + 1U, max_pending_bytes_);
        if (!ack)
            direction.syn_sequence = segment.sequence;
    }

    std::vector<ReassembledTcpData> output;
    if (!segment.payload.empty()) {
        if (!direction.stream.has_value())
            direction.stream.emplace(segment.sequence, max_pending_bytes_);

        const std::uint32_t payload_sequence = segment.sequence + (syn ? 1U : 0U);
        auto bytes = direction.stream->push(payload_sequence, segment.payload);
        if (!bytes.empty()) {
            ReassembledTcpData result;
            result.source_ipv4 = segment.source_ipv4;
            result.destination_ipv4 = segment.destination_ipv4;
            result.source_port = segment.source_port;
            result.destination_port = segment.destination_port;
            result.connection_id = connection.id;
            if (connection.initiator.has_value())
                result.direction_is_initiator = (source == *connection.initiator);
            result.payload = std::move(bytes);
            output.push_back(std::move(result));
        }
    }

    if ((segment.flags & tcp_rst) != 0) {
        connections_.erase(key);
        ++reset_connections_;
        return output;
    }

    if ((segment.flags & tcp_fin) != 0)
        direction.fin_seen = true;

    const Connection& current = connections_.at(key);
    if (current.first_to_second.fin_seen && current.second_to_first.fin_seen) {
        connections_.erase(key);
        ++closed_connections_;
    }
    return output;
}

TcpConnectionTrackerStats TcpConnectionTracker::stats() const noexcept {
    TcpConnectionTrackerStats result;
    result.connections = connections_.size();
    result.expired_connections = expired_connections_;
    result.evicted_connections = evicted_connections_;
    result.closed_connections = closed_connections_;
    for (const auto& [key, connection] : connections_) {
        (void)key;
        if (connection.first_to_second.fin_seen != connection.second_to_first.fin_seen)
            ++result.half_closed_connections;
    }
    result.reset_connections = reset_connections_;
    result.completed_handshakes = completed_handshakes_;
    result.handshake_duration_total_ms = handshake_duration_total_ms_;
    result.handshake_duration_min_ms = handshake_duration_min_ms_;
    result.handshake_duration_max_ms = handshake_duration_max_ms_;
    for (const auto& [key, connection] : connections_) {
        (void)key;
        result.directions_initialized += connection.first_to_second.stream.has_value();
        result.directions_initialized += connection.second_to_first.stream.has_value();
    }
    return result;
}

} // namespace wowsniffer
