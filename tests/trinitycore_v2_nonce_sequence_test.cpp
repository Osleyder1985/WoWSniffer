#include "wowsniffer/trinitycore_v2_nonce_sequence.hpp"

#include <array>
#include <cstdint>
#include <iostream>

int main() {
    using namespace wowsniffer;
    TrinityCoreV2NonceSequence sequence;

    const Aes256Gcm::Nonce expected_client{
        0,0,0,0,0,0,0,0, 0x43,0x4C,0x4E,0x54};
    const Aes256Gcm::Nonce expected_server{
        0,0,0,0,0,0,0,0, 0x53,0x52,0x56,0x52};
    if (sequence.client_receive_nonce() != expected_client ||
        sequence.server_send_nonce() != expected_server) {
        std::cerr << "Initial directional nonce construction failed\n";
        return 1;
    }

    const auto peeked = sequence.client_receive_nonce();
    if (sequence.client_receive_counter() != 0 ||
        sequence.client_receive_nonce() != peeked) {
        std::cerr << "Reading a nonce unexpectedly advanced its counter\n";
        return 1;
    }

    if (!sequence.commit_client_receive() ||
        sequence.client_receive_counter() != 1 ||
        sequence.server_send_counter() != 0) {
        std::cerr << "Client receive counter isolation failed\n";
        return 1;
    }

    const auto next_client = sequence.client_receive_nonce();
    if (next_client[0] != 1 || next_client[8] != 0x43 ||
        next_client[11] != 0x54) {
        std::cerr << "Client nonce counter encoding failed\n";
        return 1;
    }

    if (!sequence.commit_server_send() ||
        sequence.server_send_counter() != 1 ||
        sequence.client_receive_counter() != 1) {
        std::cerr << "Server send counter isolation failed\n";
        return 1;
    }

    sequence.reset();
    if (sequence.client_receive_counter() != 0 ||
        sequence.server_send_counter() != 0 ||
        sequence.client_receive_nonce() != expected_client) {
        std::cerr << "Nonce sequence reset failed\n";
        return 1;
    }
    return 0;
}
