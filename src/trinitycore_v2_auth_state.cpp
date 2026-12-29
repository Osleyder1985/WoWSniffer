#include "wowsniffer/trinitycore_v2_auth_state.hpp"

namespace wowsniffer {

bool TrinityCoreV2AuthState::packet_key_available() noexcept {
    if (phase_ != TrinityCoreV2AuthPhase::awaiting_authentication)
        return false;
    phase_ = TrinityCoreV2AuthPhase::awaiting_encryption_ack;
    return true;
}

bool TrinityCoreV2AuthState::encryption_acknowledged() noexcept {
    if (phase_ != TrinityCoreV2AuthPhase::awaiting_encryption_ack)
        return false;
    phase_ = TrinityCoreV2AuthPhase::encrypted;
    return true;
}

} // namespace wowsniffer
