#pragma once

#include "wowsniffer/trinitycore_v2_frame_assembler.hpp"
#include "wowsniffer/trinitycore_v2_nonce_sequence.hpp"

#include <vector>

namespace wowsniffer {

// Authenticated packet decryption for the TrinityCore V2 reference envelope.
// Not connected to the Retail capture path and not validated for Blizzard's
// 12.1.7.71586 wire protocol.
class TrinityCoreV2PacketDecryptor {
public:
    explicit TrinityCoreV2PacketDecryptor(const Aes256Gcm::Key& key) noexcept;

    bool decrypt_client_to_server(
        const TrinityCoreV2Frame& frame,
        std::vector<std::uint8_t>& plaintext);

    bool decrypt_server_to_client(
        const TrinityCoreV2Frame& frame,
        std::vector<std::uint8_t>& plaintext);

    std::uint64_t client_receive_counter() const noexcept {
        return sequence_.client_receive_counter();
    }
    std::uint64_t server_send_counter() const noexcept {
        return sequence_.server_send_counter();
    }
    void reset() noexcept { sequence_.reset(); }

private:
    Aes256Gcm::Key key_{};
    TrinityCoreV2NonceSequence sequence_;
};

} // namespace wowsniffer
