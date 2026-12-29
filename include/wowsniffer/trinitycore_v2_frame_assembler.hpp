#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace wowsniffer {

// Structural reference only: mirrors the public TrinityCore WorldSocket V2
// envelope. It is not asserted to be Blizzard Retail's production framing.
enum class TrinityCoreV2Direction {
    client_to_server,
    server_to_client
};

struct TrinityCoreV2Frame {
    std::uint32_t body_size{};
    std::array<std::uint8_t, 12> tag{};
    // Opaque bytes: may contain an encrypted opcode and/or encrypted payload.
    std::vector<std::uint8_t> body;
};

class TrinityCoreV2FrameAssembler {
public:
    static constexpr std::size_t header_size = 16;

    explicit TrinityCoreV2FrameAssembler(
        TrinityCoreV2Direction direction,
        std::size_t max_body_size = 1024U * 1024U,
        std::size_t max_buffer_size = 2U * 1024U * 1024U);

    std::vector<TrinityCoreV2Frame> append(
        std::span<const std::uint8_t> bytes);

    bool failed() const noexcept { return failed_; }
    std::size_t buffered_bytes() const noexcept {
        return buffer_.size() - read_offset_;
    }
    void reset() noexcept;

private:
    void compact();

    TrinityCoreV2Direction direction_;
    std::size_t max_body_size_;
    std::size_t max_buffer_size_;
    std::vector<std::uint8_t> buffer_;
    std::size_t read_offset_{};
    bool failed_{};
};

} // namespace wowsniffer
