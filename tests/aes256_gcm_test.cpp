#include "wowsniffer/aes256_gcm.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <vector>

int main() {
    using namespace wowsniffer;
    const Aes256Gcm::Key key{};
    const Aes256Gcm::Nonce nonce{};
    const std::array<std::uint8_t, 16> ciphertext{
        0xCE,0xA7,0x40,0x3D,0x4D,0x60,0x6B,0x6E,
        0x07,0x4E,0xC5,0xD3,0xBA,0xF3,0x9D,0x18};
    const Aes256Gcm::Tag tag{
        0xD0,0xD1,0xC8,0xA7,0x99,0x99,0x6B,0xF0,
        0x26,0x5B,0x98,0xB5,0xD4,0x8A,0xB9,0x19};
    const std::array<std::uint8_t, 16> expected{};
    std::vector<std::uint8_t> plaintext;

#ifdef _WIN32
    if (!Aes256Gcm::decrypt(key, nonce, ciphertext, tag, {}, plaintext) ||
        plaintext != std::vector<std::uint8_t>(expected.begin(), expected.end())) {
        std::cerr << "AES-256-GCM known-answer vector failed\n";
        return 1;
    }

    const std::array<std::uint8_t, 12> truncated_tag{
        0xD0,0xD1,0xC8,0xA7,0x99,0x99,0x6B,0xF0,
        0x26,0x5B,0x98,0xB5};
    if (!Aes256Gcm::decrypt(key, nonce, ciphertext, truncated_tag, {}, plaintext) ||
        plaintext != std::vector<std::uint8_t>(expected.begin(), expected.end())) {
        std::cerr << "AES-256-GCM 96-bit tag known-answer vector failed\\n";
        return 1;
    }

    auto bad_tag = tag;
    bad_tag[0] ^= 1U;
    if (Aes256Gcm::decrypt(key, nonce, ciphertext, bad_tag, {}, plaintext) ||
        !plaintext.empty()) {
        std::cerr << "AES-256-GCM accepted an invalid authentication tag\n";
        return 1;
    }
#else
    if (Aes256Gcm::decrypt(key, nonce, ciphertext, tag, {}, plaintext)) {
        std::cerr << "Unsupported platform unexpectedly reported success\n";
        return 1;
    }
#endif
    return 0;
}
