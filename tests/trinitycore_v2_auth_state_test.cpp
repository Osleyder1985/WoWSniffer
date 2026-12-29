#include "wowsniffer/trinitycore_v2_auth_state.hpp"

#include <iostream>

int main() {
    using namespace wowsniffer;
    TrinityCoreV2AuthState state;

    if (state.phase() != TrinityCoreV2AuthPhase::awaiting_authentication ||
        state.can_decrypt_application_packets() ||
        state.encryption_acknowledged()) {
        std::cerr << "Initial auth state is invalid\n";
        return 1;
    }

    if (!state.packet_key_available() ||
        state.phase() != TrinityCoreV2AuthPhase::awaiting_encryption_ack ||
        state.can_decrypt_application_packets() ||
        state.packet_key_available()) {
        std::cerr << "Key-available transition is invalid\n";
        return 1;
    }

    if (!state.encryption_acknowledged() ||
        state.phase() != TrinityCoreV2AuthPhase::encrypted ||
        !state.can_decrypt_application_packets() ||
        state.encryption_acknowledged()) {
        std::cerr << "Encryption ACK transition is invalid\n";
        return 1;
    }

    state.reset();
    if (state.phase() != TrinityCoreV2AuthPhase::awaiting_authentication ||
        state.can_decrypt_application_packets()) {
        std::cerr << "Auth-state reset failed\n";
        return 1;
    }

    state.fail();
    if (state.phase() != TrinityCoreV2AuthPhase::failed ||
        state.packet_key_available() || state.encryption_acknowledged()) {
        std::cerr << "Failed state accepted an invalid transition\n";
        return 1;
    }
    return 0;
}
