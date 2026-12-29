#include "wowsniffer/trinitycore_v2_frame_assembler.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace wowsniffer {
namespace {

std::uint32_t read_u32_le(const std::uint8_t* bytes) noexcept {
    return static_cast<std::uint32_t>(bytes[0]) |
           (static_cast<std::uint32_t>(bytes[1]) << 8U) |
           (static_cast<std::uint32_t>(bytes[2]) << 16U) |
           (static_cast<std::uint32_t>(bytes[3]) << 24U);
}

} // namespace

TrinityCoreV2FrameAssembler::TrinityCoreV2FrameAssembler(
    TrinityCoreV2Direction direction, std::size_t max_body_size,
    std::size_t max_buffer_size)
    : direction_(direction),
      max_body_size_(max_body_size),
      max_buffer_size_(max_buffer_size) {
    if (max_body_size_ < sizeof(std::uint32_t) ||
        max_buffer_size_ < header_size + max_body_size_)
        throw std::invalid_argument("Invalid TrinityCore V2 frame limits");
}

std::vector<TrinityCoreV2Frame> TrinityCoreV2FrameAssembler::append(
    std::span<const std::uint8_t> bytes) {
    if (failed_)
        return {};

    if (bytes.size() > max_buffer_size_ - buffered_bytes()) {
        failed_ = true;
        return {};
    }

    if (read_offset_ != 0) {
        buffer_.erase(buffer_.begin(),
                      buffer_.begin() + static_cast<std::ptrdiff_t>(read_offset_));
        read_offset_ = 0;
    }
    buffer_.insert(buffer_.end(), bytes.begin(), bytes.end());

    std::vector<TrinityCoreV2Frame> frames;
    while (buffer_.size() - read_offset_ >= header_size) {
        const auto* header = buffer_.data() + read_offset_;
        const std::uint32_t body_size = read_u32_le(header);

        // TrinityCore's public reference uses Size < 0x10000 for ordinary
        // packets; its client receive path has a special large-packet case.
        // The caller-supplied cap remains the hard bound for both directions.
        if (body_size < sizeof(std::uint32_t) ||
            body_size > max_body_size_ ||
            (direction_ == TrinityCoreV2Direction::server_to_client &&
             body_size >= 0x10000U)) {
            failed_ = true;
            return frames;
        }

        const std::size_t total_size = header_size + body_size;
        const std::size_t available = buffer_.size() - read_offset_;
        if (total_size > available)
            break;

        TrinityCoreV2Frame frame;
        frame.body_size = body_size;
        std::copy_n(header + 4, frame.tag.size(), frame.tag.begin());
        const auto body_begin = buffer_.begin() +
            static_cast<std::ptrdiff_t>(read_offset_ + header_size);
        const auto body_end = body_begin + static_cast<std::ptrdiff_t>(body_size);
        frame.body.assign(body_begin, body_end);
        frames.push_back(std::move(frame));
        read_offset_ += total_size;
    }

    compact();
    return frames;
}

void TrinityCoreV2FrameAssembler::compact() {
    if (read_offset_ == 0)
        return;
    if (read_offset_ == buffer_.size()) {
        buffer_.clear();
        read_offset_ = 0;
        return;
    }
    if (read_offset_ >= buffer_.size() / 2) {
        buffer_.erase(buffer_.begin(),
                      buffer_.begin() + static_cast<std::ptrdiff_t>(read_offset_));
        read_offset_ = 0;
    }
}

void TrinityCoreV2FrameAssembler::reset() noexcept {
    buffer_.clear();
    read_offset_ = 0;
    failed_ = false;
}

} // namespace wowsniffer
