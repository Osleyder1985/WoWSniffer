#pragma once

#include "wowsniffer/retail_connection_preface.hpp"
#include "wowsniffer/tcp_connection_tracker.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <vector>

namespace wowsniffer {

enum class RetailStreamStatus {
    direction_unknown,
    preface_pending,
    preface_matched,
    not_retail
};

struct RetailStreamChunk {
    std::uint32_t source_ipv4{};
    std::uint32_t destination_ipv4{};
    std::uint16_t source_port{};
    std::uint16_t destination_port{};
    RetailStreamStatus status{RetailStreamStatus::direction_unknown};
    // Bytes after the clear-text initializer. Empty until the initializer
    // has been fully recognized.
    std::vector<std::uint8_t> payload;
};

struct RetailPrefaceTrackerStats {
    std::size_t tracked_connections{};
    std::uint64_t matched_directions{};
    std::uint64_t rejected_directions{};
    std::uint64_t unknown_directions{};
};

// Tracks the two directional Retail V2 clear-text initializers per TCP flow.
// It does not decrypt, authenticate, or parse subsequent world packets.
class RetailConnectionPrefaceTracker {
public:
    explicit RetailConnectionPrefaceTracker(std::size_t max_connections = 4096);

    std::optional<RetailStreamChunk> push(const ReassembledTcpData& chunk);
    RetailPrefaceTrackerStats stats() const noexcept;
    void clear() noexcept;

private:
    struct Endpoint {
        std::uint32_t address{};
        std::uint16_t port{};
        friend bool operator<(const Endpoint& a, const Endpoint& b) noexcept {
            return a.address < b.address ||
                   (a.address == b.address && a.port < b.port);
        }
    };
    struct FlowKey {
        std::uint64_t connection_id{};
        Endpoint first;
        Endpoint second;
        friend bool operator<(const FlowKey& a, const FlowKey& b) noexcept {
            if (a.connection_id != b.connection_id)
                return a.connection_id < b.connection_id;
            return a.first < b.first || (!(b.first < a.first) && a.second < b.second);
        }
    };
    struct DirectionState {
        explicit DirectionState(RetailDirection direction) : parser(direction) {}
        RetailConnectionPreface parser;
        bool counted_match{};
        bool counted_rejection{};
    };
    struct Session {
        DirectionState client_to_server{RetailDirection::client_to_server};
        DirectionState server_to_client{RetailDirection::server_to_client};
    };

    std::size_t max_connections_;
    std::uint64_t matched_directions_{};
    std::uint64_t rejected_directions_{};
    std::set<std::uint64_t> unknown_connection_ids_;
    std::map<FlowKey, Session> sessions_;
};

} // namespace wowsniffer
