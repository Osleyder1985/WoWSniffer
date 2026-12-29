#pragma once

#include <array>
#include <cstdint>
#include <string_view>

namespace wowsniffer {

struct ClientBuildProfile {
    std::uint32_t build;
    std::string_view version;
    std::uint32_t opcode_dictionary_build;
};

// These entries identify known WPP opcode-dictionary baselines. They do not
// imply that live stream framing, encryption, or opcode extraction is implemented.
inline constexpr std::array<ClientBuildProfile, 2> client_build_profiles{{
    {67823U, "12.0.5", 66741U},
    {71586U, "12.1.7", 71138U},
}};

constexpr const ClientBuildProfile* find_client_build_profile(
    std::uint32_t build) noexcept {
    for (const auto& profile : client_build_profiles) {
        if (profile.build == build)
            return &profile;
    }
    return nullptr;
}

} // namespace wowsniffer
