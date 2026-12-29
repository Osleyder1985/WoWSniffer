#include "wowsniffer/retail_connection_preface_tracker.hpp"

#include <algorithm>
#include <span>

namespace wowsniffer {

RetailConnectionPrefaceTracker::RetailConnectionPrefaceTracker(
    std::size_t max_connections)
    : max_connections_(max_connections) {}

std::optional<RetailStreamChunk> RetailConnectionPrefaceTracker::push(
    const ReassembledTcpData& chunk) {
    if (!chunk.direction_is_initiator.has_value()) {
        if (max_connections_ != 0 &&
            (unknown_connection_ids_.contains(chunk.connection_id) ||
             unknown_connection_ids_.size() < max_connections_))
            unknown_connection_ids_.insert(chunk.connection_id);
        return RetailStreamChunk{
            chunk.source_ipv4, chunk.destination_ipv4,
            chunk.source_port, chunk.destination_port,
            RetailStreamStatus::direction_unknown, {}};
    }

    const Endpoint source{chunk.source_ipv4, chunk.source_port};
    const Endpoint destination{chunk.destination_ipv4, chunk.destination_port};
    const FlowKey key{chunk.connection_id,
                      source < destination ? source : destination,
                      source < destination ? destination : source};

    auto it = sessions_.find(key);
    if (it == sessions_.end()) {
        if (max_connections_ == 0)
            return std::nullopt;
        if (sessions_.size() >= max_connections_)
            sessions_.erase(sessions_.begin());
        it = sessions_.try_emplace(key).first;
    }

    Session& session = it->second;
    DirectionState& direction = *chunk.direction_is_initiator
        ? session.client_to_server : session.server_to_client;

    RetailStreamChunk result{
        chunk.source_ipv4, chunk.destination_ipv4,
        chunk.source_port, chunk.destination_port,
        RetailStreamStatus::preface_pending, {}};

    if (direction.parser.failed()) {
        result.status = RetailStreamStatus::not_retail;
        return result;
    }

    if (direction.parser.matched()) {
        result.status = RetailStreamStatus::preface_matched;
        result.payload = chunk.payload;
        return result;
    }

    const auto parsed = direction.parser.append(
        std::span<const std::uint8_t>(chunk.payload.data(), chunk.payload.size()));
    if (parsed.status == PrefaceStatus::need_more_data)
        return result;

    if (parsed.status == PrefaceStatus::invalid) {
        result.status = RetailStreamStatus::not_retail;
        if (!direction.counted_rejection) {
            direction.counted_rejection = true;
            ++rejected_directions_;
        }
        return result;
    }

    result.status = RetailStreamStatus::preface_matched;
    if (!direction.counted_match) {
        direction.counted_match = true;
        ++matched_directions_;
    }
    if (parsed.consumed < chunk.payload.size()) {
        result.payload.assign(chunk.payload.begin() +
                                  static_cast<std::ptrdiff_t>(parsed.consumed),
                              chunk.payload.end());
    }
    return result;
}

RetailPrefaceTrackerStats RetailConnectionPrefaceTracker::stats() const noexcept {
    return {sessions_.size(), matched_directions_, rejected_directions_,
            static_cast<std::uint64_t>(unknown_connection_ids_.size())};
}

void RetailConnectionPrefaceTracker::clear() noexcept {
    sessions_.clear();
    matched_directions_ = 0;
    rejected_directions_ = 0;
    unknown_connection_ids_.clear();
}

} // namespace wowsniffer
