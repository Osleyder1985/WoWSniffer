#include "wowsniffer/trinitycore_v2_nonce_sequence.hpp"

#include <limits>

namespace wowsniffer {

TrinityCoreV2NonceSequence::Nonce
TrinityCoreV2NonceSequence::make_nonce(
    std::uint64_t counter, std::uint32_t direction_magic) noexcept {
    Nonce nonce{};
    for (unsigned i = 0; i < 8; ++i)
        nonce[i] = static_cast<std::uint8_t>(counter >> (i * 8U));
    for (unsigned i = 0; i < 4; ++i)
        nonce[8 + i] = static_cast<std::uint8_t>(
            direction_magic >> (i * 8U));
    return nonce;
}

TrinityCoreV2NonceSequence::Nonce
TrinityCoreV2NonceSequence::client_receive_nonce() const noexcept {
    return make_nonce(client_receive_counter_, 0x544E4C43U);
}

TrinityCoreV2NonceSequence::Nonce
TrinityCoreV2NonceSequence::server_send_nonce() const noexcept {
    return make_nonce(server_send_counter_, 0x52565253U);
}

bool TrinityCoreV2NonceSequence::commit_client_receive() noexcept {
    if (client_receive_counter_ == std::numeric_limits<std::uint64_t>::max())
        return false;
    ++client_receive_counter_;
    return true;
}

bool TrinityCoreV2NonceSequence::commit_server_send() noexcept {
    if (server_send_counter_ == std::numeric_limits<std::uint64_t>::max())
        return false;
    ++server_send_counter_;
    return true;
}

void TrinityCoreV2NonceSequence::reset() noexcept {
    client_receive_counter_ = 0;
    server_send_counter_ = 0;
}

} // namespace wowsniffer
