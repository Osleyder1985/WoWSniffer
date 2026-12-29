#include "wowsniffer/wow_frame_assembler.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace wowsniffer {

WoWFrameAssembler::WoWFrameAssembler(std::size_t max_frame_size,
                                     std::size_t max_buffer_size)
    : max_frame_size_(max_frame_size), max_buffer_size_(max_buffer_size) {
    if (max_frame_size_ == 0 || max_buffer_size_ < max_frame_size_)
        throw std::invalid_argument("Invalid WoW frame assembler limits");
}

std::vector<WoWFrame> WoWFrameAssembler::append(
    std::span<const std::uint8_t> bytes, const WoWHeaderDecoder& decoder) {
    if (failed_ || !decoder)
        return {};

    const std::size_t buffered = buffered_bytes();
    if (bytes.size() > max_buffer_size_ - buffered) {
        failed_ = true;
        return {};
    }

    if (read_offset_ != 0) {
        buffer_.erase(buffer_.begin(),\n                      buffer_.begin() + static_cast<std::ptrdiff_t>(read_offset_));
        read_offset_ = 0;
    }
    buffer_.insert(buffer_.end(), bytes.begin(), bytes.end());

    std::vector<WoWFrame> frames;
    while (read_offset_ < buffer_.size()) {
        const auto available = std::span<const std::uint8_t>(buffer_).subspan(read_offset_);
        const HeaderDecodeResult decoded = decoder(available);

        if (decoded.status == HeaderDecodeStatus::need_more_data)
            break;
        if (decoded.status == HeaderDecodeStatus::invalid ||
            decoded.header.header_size == 0 ||
            decoded.header.header_size > available.size() ||
            decoded.header.payload_size > max_frame_size_ ||
            decoded.header.header_size > max_frame_size_ - decoded.header.payload_size) {
            failed_ = true;
            return frames;
        }

        const std::size_t total_size =
            decoded.header.header_size + decoded.header.payload_size;
        if (total_size > available.size())
            break;

        WoWFrame frame;
        frame.opcode = decoded.header.opcode;
        const auto payload_begin = available.begin() +
            static_cast<std::ptrdiff_t>(decoded.header.header_size);
        const auto payload_end = payload_begin +
            static_cast<std::ptrdiff_t>(decoded.header.payload_size);
        frame.payload.assign(payload_begin, payload_end);
        frames.push_back(std::move(frame));
        read_offset_ += total_size;
    }

    compact();
    return frames;
}

void WoWFrameAssembler::compact() {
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

void WoWFrameAssembler::reset() noexcept {
    buffer_.clear();
    read_offset_ = 0;
    failed_ = false;
}

} // namespace wowsniffer
