#include "wowsniffer/trinitycore_v2_key_derivation.hpp"

#include <array>
#include <cstdint>
#include <iostream>

int main() {
    using namespace wowsniffer;
    TrinityCoreV2KeyDerivation::SessionKey session{};
    TrinityCoreV2KeyDerivation::Challenge local{};
    TrinityCoreV2KeyDerivation::Challenge server{};
    for (std::size_t i = 0; i < session.size(); ++i)
        session[i] = static_cast<std::uint8_t>(i);
    for (std::size_t i = 0; i < local.size(); ++i) {
        local[i] = static_cast<std::uint8_t>(i);
        server[i] = static_cast<std::uint8_t>(i + 32);
    }

    Aes256Gcm::Key derived{};
#ifdef _WIN32
    const Aes256Gcm::Key expected{
        0x76,0x0A,0x98,0x7B,0xEE,0xB8,0x26,0xF6,
        0x1B,0x33,0xF7,0xA1,0xDC,0xBB,0xFC,0x29,
        0xBF,0xE4,0x36,0xAA,0x47,0x75,0x90,0xA3,
        0x95,0x4B,0x61,0xA5,0x9D,0x5F,0x06,0x03};
    if (!TrinityCoreV2KeyDerivation::derive(session, local, server, derived) ||
        derived != expected) {
        std::cerr << "TrinityCore V2 HMAC-SHA512 key derivation vector failed\n";
        return 1;
    }
#else
    if (TrinityCoreV2KeyDerivation::derive(session, local, server, derived)) {
        std::cerr << "Unsupported platform unexpectedly derived a key\n";
        return 1;
    }
    for (auto byte : derived)
        if (byte != 0) {
            std::cerr << "Failed derivation did not clear output key\n";
            return 1;
        }
#endif
    return 0;
}
