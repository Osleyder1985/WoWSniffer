#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <vector>

namespace wowsniffer {

// Reassembles one TCP direction. Initialize with the first expected payload
// sequence number (normally SYN sequence + 1). Gaps remain buffered; they are
// never silently concatenated across missing bytes.
class TcpStreamReassembler {
public:
    explicit TcpStreamReassembler(std::uint32_t first_sequence,
                                  std::size_t max_pending_bytes = 1024U * 1024U);

    // Returns only newly contiguous bytes. Out-of-order data is retained until
    // the gap is filled. Old/retransmitted bytes are ignored.
    std::vector<std::uint8_t> push(std::uint32_t sequence,
                                   std::span<const std::uint8_t> payload);

    std::uint32_t next_sequence() const noexcept { return next_sequence_; }
    std::size_t pending_bytes() const noexcept { return pending_.size(); }

private:
    std::uint32_t next_sequence_;
    std::size_t max_pending_bytes_;
    std::map<std::uint32_t, std::uint8_t> pending_;
};

} // namespace wowsniffer
