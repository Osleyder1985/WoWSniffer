#pragma once

#include "wowsniffer/aes256_gcm.hpp"

#include <cstdint>

namespace wowsniffer {

// Per-connection nonce counters for the public TrinityCore V2 reference.
// This is not enabled for Blizzard Retail traffic without build-specific proof.
class TrinityCoreV2NonceSequence {
public:
    using Nonce = Aes256Gcm::Nonce;

    Nonce client_receive_nonce() const noexcept;
    Nonce server_send_nonce() const noexcept;

    // Call only after the corresponding authenticated operation succeeds.
    // Returns false instead of wrapping and reusing a nonce.
    bool commit_client_receive() noexcept;
    bool commit_server_send() noexcept;

    std::uint64_t client_receive_counter() const noexcept {
        return client_receive_counter_;
    }
    std::uint64_t server_send_counter() const noexcept {
        return server_send_counter_;
    }
    void reset() noexcept;

private:
    static Nonce make_nonce(std::uint64_t counter,
                            std::uint32_t direction_magic) noexcept;

    std::uint64_t client_receive_counter_{};
    std::uint64_t server_send_counter_{};
};

} // namespace wowsniffer
