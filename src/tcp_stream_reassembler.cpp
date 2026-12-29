#include "wowsniffer/tcp_stream_reassembler.hpp"

#include <limits>

namespace wowsniffer {

TcpStreamReassembler::TcpStreamReassembler(std::uint32_t first_sequence,
                                           std::size_t max_pending_bytes)
    : next_sequence_(first_sequence),
      max_pending_bytes_(max_pending_bytes) {}

std::vector<std::uint8_t> TcpStreamReassembler::push(
    std::uint32_t sequence, std::span<const std::uint8_t> payload) {
    // TCP sequence arithmetic is modulo 2^32. Values at least 2^31 ahead
    // are interpreted as old data, following the usual serial-number rule.
    for (const std::uint8_t byte : payload) {
        const std::uint32_t distance = sequence - next_sequence_;
        if (distance < 0x80000000U && distance < max_pending_bytes_ &&
            pending_.size() < max_pending_bytes_) {
            pending_.try_emplace(sequence, byte);
        }
        ++sequence;
    }

    std::vector<std::uint8_t> contiguous;
    for (;;) {
        const auto found = pending_.find(next_sequence_);
        if (found == pending_.end())
            break;
        contiguous.push_back(found->second);
        pending_.erase(found);
        ++next_sequence_; // unsigned overflow is intentional (TCP wraparound)
    }
    return contiguous;
}

} // namespace wowsniffer
