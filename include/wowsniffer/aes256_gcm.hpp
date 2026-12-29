#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace wowsniffer {

// Authenticated-decryption primitive only. This class does not derive session
// keys, construct protocol nonces, or claim Retail wire-protocol compatibility.
class Aes256Gcm {
public:
    static constexpr std::size_t key_size = 32;
    static constexpr std::size_t nonce_size = 12;
    static constexpr std::size_t tag_size = 16;
    static constexpr std::size_t min_tag_size = 12;

    using Key = std::array<std::uint8_t, key_size>;
    using Nonce = std::array<std::uint8_t, nonce_size>;
    using Tag = std::array<std::uint8_t, tag_size>;

    // Returns false on unsupported platforms, invalid input, or authentication
    // failure. On failure, plaintext is cleared.
    static bool decrypt(const Key& key, const Nonce& nonce,
                        std::span<const std::uint8_t> ciphertext,
                        std::span<const std::uint8_t> tag,
                        std::span<const std::uint8_t> associated_data,
                        std::vector<std::uint8_t>& plaintext);
};

} // namespace wowsniffer
