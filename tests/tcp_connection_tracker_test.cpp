#include "wowsniffer/tcp_connection_tracker.hpp"

#include <cstdint>
#include <iostream>
#include <string>
#include <utility>

namespace {
bool check(bool value, const char* expr, int line) {
    if (value) return true;
    std::cerr << "Check failed at line " << line << ": " << expr << '\n';
    return false;
}
}
#define CHECK(x) do { if (!check((x), #x, __LINE__)) return 1; } while (false)

int main() {
    using namespace wowsniffer;
    TcpConnectionTracker tracker(1024, 8, 1000);
    TcpSegment s{};
    s.source_ipv4 = 0x0A000001U;
    s.destination_ipv4 = 0x0A000002U;
    s.source_port = 50000;
    s.destination_port = 3724;
    s.sequence = 1000;
    s.flags = 0x02; // SYN
    CHECK(tracker.push(s, 100).empty());

    s.sequence = 1001;
    s.flags = 0x18; // PSH + ACK
    s.payload = {'h', 'e'};
    auto out = tracker.push(s, 110);
    CHECK(out.size() == 1);
    CHECK(std::string(out[0].payload.begin(), out[0].payload.end()) == "he");
    CHECK(out[0].direction_is_initiator.has_value());
    CHECK(*out[0].direction_is_initiator);
    CHECK(out[0].connection_id != 0);
    const auto first_connection_id = out[0].connection_id;

    std::swap(s.source_ipv4, s.destination_ipv4);
    std::swap(s.source_port, s.destination_port);
    s.sequence = 7000;
    s.flags = 0x12; // SYN + ACK
    s.payload.clear();
    CHECK(tracker.push(s, 120).empty());
    s.sequence = 7001;
    s.flags = 0x18;
    s.payload = {'o', 'k'};
    out = tracker.push(s, 130);
    CHECK(out.size() == 1);
    CHECK(std::string(out[0].payload.begin(), out[0].payload.end()) == "ok");
    CHECK(out[0].source_port == 3724);
    CHECK(out[0].direction_is_initiator.has_value());
    CHECK(!*out[0].direction_is_initiator);
    CHECK(out[0].connection_id == first_connection_id);
    CHECK(tracker.stats().connections == 1);

    // RST immediately discards the connection.
    s.flags = 0x14; // RST + ACK
    s.payload.clear();
    CHECK(tracker.push(s, 140).empty());
    CHECK(tracker.stats().connections == 0);
    CHECK(tracker.stats().reset_connections == 1);

    // Two FINs close a connection; retransmitted SYN does not reset it.
    s.source_ipv4 = 0x0A000001U; s.destination_ipv4 = 0x0A000002U;
    s.source_port = 50000; s.destination_port = 3724;
    s.sequence = 2000; s.flags = 0x02;
    CHECK(tracker.push(s, 200).empty());
    CHECK(tracker.push(s, 201).empty()); // same SYN sequence
    s.sequence = 2001; s.flags = 0x11; // FIN + ACK
    CHECK(tracker.push(s, 210).empty());
    std::swap(s.source_ipv4, s.destination_ipv4);
    std::swap(s.source_port, s.destination_port);
    s.sequence = 8000; s.flags = 0x11;
    CHECK(tracker.push(s, 220).empty());
    CHECK(tracker.stats().connections == 0);
    CHECK(tracker.stats().closed_connections == 1);

    // A one-sided FIN is a half-closed connection until the peer FIN arrives.
    TcpConnectionTracker half_closed(1024, 8, 1000);
    s.source_ipv4 = 0x0A000001U; s.destination_ipv4 = 0x0A000002U;
    s.source_port = 50500; s.destination_port = 3724;
    s.sequence = 4000; s.flags = 0x02; s.payload.clear();
    CHECK(half_closed.push(s, 230).empty());
    s.sequence = 4001; s.flags = 0x11; // FIN + ACK
    CHECK(half_closed.push(s, 240).empty());
    CHECK(half_closed.stats().connections == 1);
    CHECK(half_closed.stats().half_closed_connections == 1);
    std::swap(s.source_ipv4, s.destination_ipv4);
    std::swap(s.source_port, s.destination_port);
    s.sequence = 9000; s.flags = 0x11;
    CHECK(half_closed.push(s, 250).empty());
    CHECK(half_closed.stats().connections == 0);
    CHECK(half_closed.stats().half_closed_connections == 0);
    CHECK(half_closed.stats().closed_connections == 1);

    // Idle timeout removes abandoned flows.
    s.source_ipv4 = 0x0A000001U; s.destination_ipv4 = 0x0A000002U;
    s.source_port = 50001; s.destination_port = 3724;
    s.sequence = 3000; s.flags = 0x02;
    CHECK(tracker.push(s, 300).empty());
    s.source_port = 50002;
    CHECK(tracker.push(s, 400).empty());
    CHECK(tracker.stats().connections == 2);
    s.source_port = 50003;
    CHECK(tracker.push(s, 1501).empty());
    CHECK(tracker.stats().expired_connections == 2);
    CHECK(tracker.stats().connections == 1);

    // Capacity limit evicts the least recently active connection.
    TcpConnectionTracker small(128, 1, 0);
    s.source_port = 51000; s.sequence = 1; s.flags = 0x02;
    CHECK(small.push(s, 1).empty());
    s.source_port = 51001;
    CHECK(small.push(s, 2).empty());
    CHECK(small.stats().connections == 1);
    CHECK(small.stats().evicted_connections == 1);
    // A new initial SYN sequence on the same four-tuple starts a fresh flow.
    TcpConnectionTracker reused(1024, 8, 1000);
    s.source_ipv4 = 0x0A000001U; s.destination_ipv4 = 0x0A000002U;
    s.source_port = 52000; s.destination_port = 3724;
    s.sequence = 9000; s.flags = 0x02; s.payload.clear();
    CHECK(reused.push(s, 10).empty());
    s.sequence = 9001; s.flags = 0x18; s.payload = {'o', 'l', 'd'};
    out = reused.push(s, 11);
    CHECK(out.size() == 1);
    s.sequence = 12000; s.flags = 0x02; s.payload.clear();
    CHECK(reused.push(s, 12).empty());
    s.sequence = 12001; s.flags = 0x18; s.payload = {'n', 'e', 'w'};
    out = reused.push(s, 13);
    CHECK(out.size() == 1);
    CHECK(std::string(out[0].payload.begin(), out[0].payload.end()) == "new");
    CHECK(out[0].connection_id != 0);
    CHECK(reused.stats().connections == 1);

    // A complete three-way handshake records SYN-to-final-ACK latency.
    TcpConnectionTracker handshake_tracker(1024, 8, 1000);
    TcpSegment hs{};
    hs.source_ipv4 = 0x0A000011U; hs.destination_ipv4 = 0x0A000012U;
    hs.source_port = 54000; hs.destination_port = 3724;
    hs.sequence = 100; hs.flags = 0x02; // Client SYN
    CHECK(handshake_tracker.push(hs, 1000).empty());
    CHECK(handshake_tracker.push(hs, 1005).empty()); // Retransmitted SYN keeps original start time.
    std::swap(hs.source_ipv4, hs.destination_ipv4);
    std::swap(hs.source_port, hs.destination_port);
    hs.sequence = 900; hs.acknowledgment = 999; hs.flags = 0x12; // Invalid SYN-ACK must not advance handshake.
    CHECK(handshake_tracker.push(hs, 1008).empty());
    hs.acknowledgment = 101;
    CHECK(handshake_tracker.push(hs, 1012).empty());
    std::swap(hs.source_ipv4, hs.destination_ipv4);
    std::swap(hs.source_port, hs.destination_port);
    hs.sequence = 102; hs.acknowledgment = 901; hs.flags = 0x10; // Wrong client sequence.
    CHECK(handshake_tracker.push(hs, 1030).empty());
    CHECK(handshake_tracker.stats().completed_handshakes == 0);
    hs.sequence = 101; // Correct final ACK.
    CHECK(handshake_tracker.push(hs, 1037).empty());
    CHECK(handshake_tracker.stats().completed_handshakes == 1);
    CHECK(handshake_tracker.stats().handshake_duration_total_ms == 37);
    CHECK(handshake_tracker.stats().handshake_duration_min_ms == 37);
    CHECK(handshake_tracker.stats().handshake_duration_max_ms == 37);
    CHECK(handshake_tracker.push(hs, 1040).empty());
    CHECK(handshake_tracker.stats().completed_handshakes == 1); // Count once.

    // An RST for an unknown tuple must not allocate a tracked connection.
    TcpConnectionTracker unknown_reset;
    s.source_port = 53000; s.flags = 0x04; s.payload.clear();
    CHECK(unknown_reset.push(s, 1).empty());
    CHECK(unknown_reset.stats().connections == 0);
    return 0;
}
#undef CHECK
