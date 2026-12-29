#include "wowsniffer/trinitycore_v2_packet_decryptor.hpp"

#include <cstdint>
#include <iostream>
#include <vector>

int main() {
    using namespace wowsniffer;
    const Aes256Gcm::Key key{};
    TrinityCoreV2PacketDecryptor decryptor(key);
    TrinityCoreV2Frame frame;
    frame.body_size = 1;
    frame.body = {0x00};
    std::vector<std::uint8_t> plaintext{0xAA};

    // Structural rejection must happen before crypto and must not consume a nonce.
    if (decryptor.decrypt_client_to_server(frame, plaintext) ||
        !plaintext.empty() || decryptor.client_receive_counter() != 0) {
        std::cerr << "Malformed frame changed decryptor state\n";
        return 1;
    }

    frame.body_size = 0;
    frame.body.clear();
#ifdef _WIN32
    // An empty body with an all-zero tag is not a valid authenticated packet.
    if (decryptor.decrypt_client_to_server(frame, plaintext) ||
        !plaintext.empty() || decryptor.client_receive_counter() != 0) {
        std::cerr << "Unauthenticated packet advanced client counter\n";
        return 1;
    }
#else
    if (decryptor.decrypt_client_to_server(frame, plaintext) ||
        !plaintext.empty() || decryptor.client_receive_counter() != 0) {
        std::cerr << "Unsupported crypto platform changed state\n";
        return 1;
    }
#endif

    decryptor.reset();
    if (decryptor.client_receive_counter() != 0 ||
        decryptor.server_send_counter() != 0) {
        std::cerr << "Decryptor reset failed\n";
        return 1;
    }
    return 0;
}
