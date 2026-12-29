#include "wowsniffer/wow_frame_assembler.hpp"

#include <cstdint>
#include <iostream>
#include <span>
#include <vector>

namespace {
bool check(bool value, const char* expr, int line) {
    if (value) return true;
    std::cerr << "Check failed at line " << line << ": " << expr << '\n';
    return false;
}

wowsniffer::HeaderDecodeResult test_decoder(std::span<const std::uint8_t> bytes) {
    using namespace wowsniffer;
    if (bytes.size() < 3)
        return {HeaderDecodeStatus::need_more_data, {}};
    // Test-only wire format: [payload length:1][opcode:1][reserved:1].
    return {HeaderDecodeStatus::decoded,
            {bytes[1], 3, bytes[0]}};
}
}
#define CHECK(x) do { if (!check((x), #x, __LINE__)) return 1; } while (false)

int main() {
    using namespace wowsniffer;
    WoWFrameAssembler assembler(64, 128);

    const std::vector<std::uint8_t> first{2, 0x2A, 0, 'h'};
    auto frames = assembler.append(first, test_decoder);
    CHECK(frames.empty());
    CHECK(assembler.buffered_bytes() == 4);

    const std::vector<std::uint8_t> second{'i', 1, 0x33, 0, '!'};
    frames = assembler.append(second, test_decoder);
    CHECK(frames.size() == 2);
    CHECK(frames[0].opcode == 0x2A);
    CHECK(frames[0].payload == std::vector<std::uint8_t>({'h', 'i'}));
    CHECK(frames[1].opcode == 0x33);
    CHECK(frames[1].payload == std::vector<std::uint8_t>({'!'}));
    CHECK(assembler.buffered_bytes() == 0);

    // Invalid header fails closed until explicitly reset.
    const WoWHeaderDecoder invalid = [](std::span<const std::uint8_t>) {
        return HeaderDecodeResult{HeaderDecodeStatus::invalid, {}};
    };
    const std::vector<std::uint8_t> bad{0};
    (void)assembler.append(bad, invalid);
    CHECK(assembler.failed());
    assembler.reset();
    CHECK(!assembler.failed());

    // Buffer limit is enforced.
    WoWFrameAssembler bounded(8, 8);
    const std::vector<std::uint8_t> too_large(9, 0);
    (void)bounded.append(too_large, test_decoder);
    CHECK(bounded.failed());
    return 0;
}
#undef CHECK
