#include "wowsniffer/pkt_writer.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>

namespace {
bool check(bool condition, const char* expression, int line) {
    if (condition)
        return true;
    std::cerr << "Check failed at line " << line << ": " << expression << '\n';
    return false;
}
} // namespace

#define CHECK(expression) do { if (!check((expression), #expression, __LINE__)) return 1; } while (false)

int main() {
    using namespace wowsniffer;

    Pkt31Header header{};
    header.sniffer_id = 0x15;
    header.client_build = 67823;
    header.start_time_unix = 1780901772;
    header.utc_offset_seconds = -14400;

    std::ostringstream output(std::ios::binary | std::ios::out);
    write_pkt31_header(output, header);

    const std::array<std::uint8_t, 3> payload{0xAA, 0xBB, 0xCC};
    Pkt31Record record{};
    record.direction = PacketDirection::server_to_client;
    record.connection_index = 1;
    record.tick_count = 1234;
    record.unix_time_milliseconds = 1780901772491.0;
    record.opcode = 0x00123456;
    record.payload = payload;
    write_pkt31_record(output, record);

    const std::string bytes = output.str();
    CHECK(bytes.size() == 72U + 20U + 9U + 4U + payload.size());
    CHECK(bytes.substr(0, 3) == "PKT");
    CHECK(static_cast<unsigned char>(bytes[3]) == 0x01);
    CHECK(static_cast<unsigned char>(bytes[4]) == 0x03);
    CHECK(static_cast<unsigned char>(bytes[5]) == 0x15);
    CHECK(bytes.substr(72, 4) == "SMSG");
    CHECK(static_cast<unsigned char>(bytes[84]) == 9);
    CHECK(static_cast<unsigned char>(bytes[88]) == 7);
    CHECK(bytes.substr(bytes.size() - payload.size(), payload.size()) ==
          std::string("\xAA\xBB\xCC", 3));
    return 0;
}

#undef CHECK
