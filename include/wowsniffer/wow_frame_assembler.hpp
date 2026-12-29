#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <vector>

namespace wowsniffer {

enum class HeaderDecodeStatus {
    need_more_data,
    invalid,
    decoded
};

struct DecodedWoWHeader {
    std::uint32_t opcode{};
    std::size_t header_size{};
    std::size_t payload_size{};
};

struct HeaderDecodeResult {
    HeaderDecodeStatus status{HeaderDecodeStatus::need_more_data};
    DecodedWoWHeader header{};
};

// A protocol-profile adapter owns version-specific header parsing and any
// required decryption state. It must not consume bytes from the supplied span.
using WoWHeaderDecoder =
    std::function<HeaderDecodeResult(std::span<const std::uint8_t>)>;

struct WoWFrame {
    std::uint32_t opcode{};
    std::vector<std::uint8_t> payload;
};

// Incremental bounded frame assembler. It deliberately does not assume a
// retail/classic header layout or perform cryptography itself.
class WoWFrameAssembler {
public:
    explicit WoWFrameAssembler(std::size_t max_frame_size = 1024U * 1024U,
                               std::size_t max_buffer_size = 2U * 1024U * 1024U);

    // Appends contiguous TCP stream bytes and emits all complete frames.
    // Invalid headers or exceeded bounds permanently fail this assembler.
    std::vector<WoWFrame> append(std::span<const std::uint8_t> bytes,
                                 const WoWHeaderDecoder& decoder);

    bool failed() const noexcept { return failed_; }
    std::size_t buffered_bytes() const noexcept { return buffer_.size() - read_offset_; }
    void reset() noexcept;

private:
    void compact();

    std::size_t max_frame_size_;
    std::size_t max_buffer_size_;
    std::vector<std::uint8_t> buffer_;
    std::size_t read_offset_{};
    bool failed_{};
};

} // namespace wowsniffer
