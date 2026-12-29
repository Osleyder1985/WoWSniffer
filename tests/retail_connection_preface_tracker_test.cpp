#include "wowsniffer/retail_connection_preface_tracker.hpp"

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

int main() {
    using namespace wowsniffer;

    RetailConnectionPrefaceTracker tracker(4);
    ReassembledTcpData client{};
    client.source_ipv4 = 0x0A000001U;
    client.destination_ipv4 = 0x0A000002U;
    client.source_port = 50000;
    client.destination_port = 3724;
    client.direction_is_initiator = true;
    client.connection_id = 77;

    const auto marker = RetailConnectionPreface::client_to_server_marker;
    client.payload.assign(marker.begin(), marker.begin() + 10);
    auto first = tracker.push(client);
    if (!first || first->status != RetailStreamStatus::preface_pending ||
        !first->payload.empty()) {
        std::cerr << "Partial client preface was not held\n";
        return 1;
    }

    client.payload.assign(marker.begin() + 10, marker.end());
    client.payload.insert(client.payload.end(), {'D', 'A', 'T', 'A'});
    auto second = tracker.push(client);
    if (!second || second->status != RetailStreamStatus::preface_matched ||
        std::string(second->payload.begin(), second->payload.end()) != "DATA") {
        std::cerr << "Client preface completion or trailing payload failed\n";
        return 1;
    }

    client.payload = {'N', 'E', 'X', 'T'};
    auto subsequent = tracker.push(client);
    if (!subsequent || subsequent->status != RetailStreamStatus::preface_matched ||
        std::string(subsequent->payload.begin(), subsequent->payload.end()) != "NEXT") {
        std::cerr << "Post-preface bytes were not forwarded\n";
        return 1;
    }

    ReassembledTcpData server{};
    server.source_ipv4 = client.destination_ipv4;
    server.destination_ipv4 = client.source_ipv4;
    server.source_port = client.destination_port;
    server.destination_port = client.source_port;
    server.direction_is_initiator = false;
    server.connection_id = client.connection_id;
    const auto server_marker = RetailConnectionPreface::server_to_client_marker;
    server.payload.assign(server_marker.begin(), server_marker.end());
    auto response = tracker.push(server);
    if (!response || response->status != RetailStreamStatus::preface_matched) {
        std::cerr << "Reverse-direction server preface failed\n";
        return 1;
    }

    // Reusing the same four-tuple must not inherit the previous session's
    // already-matched preface state.
    ReassembledTcpData reused = client;
    reused.connection_id = 78;
    reused.payload = {'X'};
    const auto reused_result = tracker.push(reused);
    if (!reused_result || reused_result->status != RetailStreamStatus::not_retail) {
        std::cerr << "A reused TCP tuple inherited stale preface state\\n";
        return 1;
    }

    const auto stats = tracker.stats();
    if (stats.matched_directions != 2 || stats.tracked_connections != 2) {
        std::cerr << "Preface tracker statistics failed\n";
        return 1;
    }

    ReassembledTcpData unknown{};
    unknown.payload = {'x'};
    auto unknown_result = tracker.push(unknown);
    if (!unknown_result ||
        unknown_result->status != RetailStreamStatus::direction_unknown ||
        tracker.stats().unknown_directions != 1) {
        std::cerr << "Unknown initiator direction was not handled safely\n";
        return 1;
    }

    return 0;
}
