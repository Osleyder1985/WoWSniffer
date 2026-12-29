#include "wowsniffer/trinitycore_v2_frame_assembler.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <initializer_list>
#include <stdexcept>
#include <vector>

namespace {

std::vector<std::uint8_t> make_frame(std::uint32_t size,
                                     std::uint8_t tag_seed,
                                     std::initializer_list<std::uint8_t> body) {
    std::vector<std::uint8_t> bytes;
    bytes.push_back(static_cast<std::uint8_t>(size));
    bytes.push_back(static_cast<std::uint8_t>(size >> 8U));
    bytes.push_back(static_cast<std::uint8_t>(size >> 16U));
    bytes.push_back(static_cast<std::uint8_t>(size >> 24U));
    for (std::uint8_t i = 0; i < 12; ++i)
        bytes.push_back(static_cast<std::uint8_t>(tag_seed + i));
    bytes.insert(bytes.end(), body);
    return bytes;
}

} // namespace

int main() {
    using namespace wowsniffer;

    const auto first_bytes = make_frame(4, 0x10, {0xAA, 0xBB, 0xCC, 0xDD});
    TrinityCoreV2FrameAssembler client(
        TrinityCoreV2Direction::client_to_server, 1024, 2048);

    auto first = client.append(std::span(first_bytes).first(11));
    if (!first.empty() || client.buffered_bytes() != 11) {
        std::cerr << "Partial header buffering failed\n";
        return 1;
    }

    first = client.append(std::span(first_bytes).subspan(11, 7));
    if (!first.empty()) {
        std::cerr << "Incomplete frame was emitted\n";
        return 1;
    }

    first = client.append(std::span(first_bytes).subspan(18));
    if (first.size() != 1 || first[0].body_size != 4 ||
        first[0].body != std::vector<std::uint8_t>{0xAA, 0xBB, 0xCC, 0xDD} ||
        first[0].tag[0] != 0x10 || first[0].tag[11] != 0x1B ||
        client.buffered_bytes() != 0) {
        std::cerr << "Split frame reconstruction failed\n";
        return 1;
    }

    const auto second_bytes = make_frame(4, 0x20, {1, 2, 3, 4});
    const auto third_bytes = make_frame(4, 0x30, {5, 6, 7, 8});
    std::vector<std::uint8_t> combined = second_bytes;
    combined.insert(combined.end(), third_bytes.begin(), third_bytes.end());
    TrinityCoreV2FrameAssembler server(
        TrinityCoreV2Direction::server_to_client, 1024, 2048);
    const auto multiple = server.append(combined);
    if (multiple.size() != 2 || multiple[0].body[0] != 1 ||
        multiple[1].body[0] != 5) {
        std::cerr << "Multiple-frame extraction failed\n";
        return 1;
    }

    auto invalid_bytes = make_frame(0x10000, 0x40, {});
    TrinityCoreV2FrameAssembler server_limit(
        TrinityCoreV2Direction::server_to_client, 1024U * 1024U, 2U * 1024U * 1024U);
    const auto invalid = server_limit.append(invalid_bytes);
    if (!invalid.empty() || !server_limit.failed()) {
        std::cerr << "Oversized server frame was not rejected\n";
        return 1;
    }

    TrinityCoreV2FrameAssembler resettable(
        TrinityCoreV2Direction::client_to_server, 1024, 2048);
    const auto bad = make_frame(0x1001, 0x50, {});
    if (!resettable.append(bad).empty() || !resettable.failed()) {
        std::cerr << "Configured body-size cap was not enforced\n";
        return 1;
    }
    resettable.reset();
    if (resettable.failed() || resettable.buffered_bytes() != 0) {
        std::cerr << "Assembler reset failed\n";
        return 1;
    }

    bool rejected_limits = false;
    try {
        TrinityCoreV2FrameAssembler invalid_limits(
            TrinityCoreV2Direction::client_to_server, 1024, 100);
    } catch (const std::invalid_argument&) {
        rejected_limits = true;
    }
    if (!rejected_limits) {
        std::cerr << "Invalid limits were accepted\n";
        return 1;
    }

    return 0;
}
