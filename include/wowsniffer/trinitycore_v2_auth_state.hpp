#pragma once

namespace wowsniffer {

enum class TrinityCoreV2AuthPhase {
    awaiting_authentication,
    awaiting_encryption_ack,
    encrypted,
    failed
};

// Tracks only the reference protocol's observed key/ACK transition.
// The caller must recognize the ACK opcode in the correct direction.
class TrinityCoreV2AuthState {
public:
    TrinityCoreV2AuthPhase phase() const noexcept { return phase_; }

    bool packet_key_available() noexcept;
    bool encryption_acknowledged() noexcept;
    void fail() noexcept { phase_ = TrinityCoreV2AuthPhase::failed; }
    void reset() noexcept { phase_ = TrinityCoreV2AuthPhase::awaiting_authentication; }

    bool can_decrypt_application_packets() const noexcept {
        return phase_ == TrinityCoreV2AuthPhase::encrypted;
    }

private:
    TrinityCoreV2AuthPhase phase_{TrinityCoreV2AuthPhase::awaiting_authentication};
};

} // namespace wowsniffer
