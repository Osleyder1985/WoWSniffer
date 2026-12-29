#include "wowsniffer/trinitycore_v2_packet_decryptor.hpp"

#include <utility>

namespace wowsniffer {

TrinityCoreV2PacketDecryptor::TrinityCoreV2PacketDecryptor(
    const Aes256Gcm::Key& key) noexcept : key_(key) {}

bool TrinityCoreV2PacketDecryptor::decrypt_client_to_server(
    const TrinityCoreV2Frame& frame,
    std::vector<std::uint8_t>& plaintext) {
    plaintext.clear();
    if (frame.body_size != frame.body.size())
        return false;

    const auto nonce = sequence_.client_receive_nonce();
    if (!Aes256Gcm::decrypt(key_, nonce, frame.body, frame.tag, {}, plaintext))
        return false;

    if (!sequence_.commit_client_receive()) {
        plaintext.clear();
        return false;
    }
    return true;
}

bool TrinityCoreV2PacketDecryptor::decrypt_server_to_client(
    const TrinityCoreV2Frame& frame,
    std::vector<std::uint8_t>& plaintext) {
    plaintext.clear();
    if (frame.body_size != frame.body.size())
        return false;

    const auto nonce = sequence_.server_send_nonce();
    if (!Aes256Gcm::decrypt(key_, nonce, frame.body, frame.tag, {}, plaintext))
        return false;

    if (!sequence_.commit_server_send()) {
        plaintext.clear();
        return false;
    }
    return true;
}

} // namespace wowsniffer
