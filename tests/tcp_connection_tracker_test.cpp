#include "wowsniffer/tcp_connection_tracker.hpp"

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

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
    TcpConnectionTracker tracker;
    TcpSegment s{};
    s.source_ipv4 = 0x0A000001U;
    s.destination_ipv4 = 0x0A000002U;
    s.source_port = 50000;
    s.destination_port = 3724;
    s.sequence = 1000;
    s.flags = 0x02; // SYN
    CHECK(tracker.push(s).empty());

    s.sequence = 1001;
    s.flags = 0x18; // PSH + ACK
    s.payload = {'h', 'e'};
    auto out = tracker.push(s);
    CHECK(out.size() == 1);
    CHECK(std::string(out[0].payload.begin(), out[0].payload.end()) == "he");

    // Reverse direction is a separate stream, even for the same connection.
    std::swap(s.source_ipv4, s.destination_ipv4);
    std::swap(s.source_port, s.destination_port);
    s.sequence = 7000;
    s.flags = 0x12; // SYN + ACK
    s.payload.clear();
    CHECK(tracker.push(s).empty());
    s.sequence = 7001;
    s.flags = 0x18;
    s.payload = {'o', 'k'};
    out = tracker.push(s);
    CHECK(out.size() == 1);
    CHECK(std::string(out[0].payload.begin(), out[0].payload.end()) == "ok");
    CHECK(out[0].source_port == 3724);

    // A second 4-tuple is tracked independently.
    s.destination_port = 50001;
    s.sequence = 900;
    s.payload = {'x'};
    out = tracker.push(s);
    CHECK(out.size() == 1);
    const auto stats = tracker.stats();
    CHECK(stats.connections == 2);
    CHECK(stats.directions_initialized == 3);
    return 0;
}
#undef CHECK
