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
    std::uint64_t connection_id{};
    // True when this data travels in the direction of the initial SYN sender;
    // false for the reverse direction; unset if capture began mid-stream.
    std::optional<bool> direction_is_initiator;
    std::vector<std::uint8_t> payload;
};

struct TcpConnectionTrackerStats {
    std::size_t connections{};
    std::size_t directions_initialized{};
    std::uint64_t expired_connections{};
    std::uint64_t evicted_connections{};
    std::uint64_t closed_connections{};
    std::uint64_t half_closed_connections{};
    std::uint64_t reset_connections{};
    std::uint64_t completed_handshakes{};
    std::uint64_t handshake_duration_total_ms{};
    std::uint64_t handshake_duration_min_ms{};
    std::uint64_t handshake_duration_max_ms{};
};

class TcpConnectionTracker {
public:
    explicit TcpConnectionTracker(std::size_t max_pending_bytes_per_direction = 1024U * 1024U,
                                  std::size_t max_connections = 4096,
                                  std::uint64_t idle_timeout_ms = 120000);

    // timestamp_ms must be a capture timestamp in milliseconds. A default of
    // zero keeps deterministic unit-test callers source-compatible.
    std::vector<ReassembledTcpData> push(const TcpSegment& segment,
                                         std::uint64_t timestamp_ms = 0);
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
        std::optional<std::uint32_t> syn_sequence;
        bool fin_seen{};
    };
    struct Connection {
        std::uint64_t id{};
        std::optional<Endpoint> initiator;
        Direction first_to_second;
        Direction second_to_first;
        std::uint64_t last_seen_ms{};
        std::optional<std::uint64_t> initial_syn_timestamp_ms;
        std::optional<std::uint32_t> syn_ack_sequence;
        std::optional<std::uint64_t> syn_ack_timestamp_ms;
        bool handshake_completed{};
    };

    void expire(std::uint64_t timestamp_ms);
    void evict_oldest();

    std::size_t max_pending_bytes_;
    std::size_t max_connections_;
    std::uint64_t idle_timeout_ms_;
    std::uint64_t expired_connections_{};
    std::uint64_t evicted_connections_{};
    std::uint64_t closed_connections_{};
    std::uint64_t reset_connections_{};
    std::uint64_t completed_handshakes_{};
    std::uint64_t handshake_duration_total_ms_{};
    std::uint64_t handshake_duration_min_ms_{};
    std::uint64_t handshake_duration_max_ms_{};
    std::uint64_t next_connection_id_{1};
    std::map<FlowKey, Connection> connections_;
};

} // namespace wowsniffer
