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

// WoWSniffer intentionally supports one client build only.
inline constexpr std::array<ClientBuildProfile, 1> client_build_profiles{{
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
