#pragma once

#include "wowsniffer/aes256_gcm.hpp"

#include <array>
#include <cstdint>

namespace wowsniffer {

// Derives the 256-bit packet key using the public TrinityCore V2 reference.
// Requires the 40-byte session key from an authorized source; a passive
// network capture alone does not provide this secret.
class TrinityCoreV2KeyDerivation {
public:
    using SessionKey = std::array<std::uint8_t, 40>;
    using Challenge = std::array<std::uint8_t, 32>;

    static bool derive(const SessionKey& session_key,
                       const Challenge& local_challenge,
                       const Challenge& server_challenge,
                       Aes256Gcm::Key& packet_key) noexcept;
};

} // namespace wowsniffer
