#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace wowsniffer {

enum class RetailDirection {
    client_to_server,
    server_to_client
};

enum class PrefaceStatus {
    need_more_data,
    matched,
    invalid
};

struct PrefaceResult {
    PrefaceStatus status{PrefaceStatus::need_more_data};
    std::size_t consumed{};
};

// Incremental recognizer for the V2 world-connection initializer strings
// used by the public TrinityCore reference implementation. This validates
// only the clear-text preface; it does not authenticate or decode packets.
class RetailConnectionPreface {
public:
    explicit RetailConnectionPreface(RetailDirection direction) noexcept
        : expected_(direction == RetailDirection::client_to_server
                        ? client_to_server_marker
                        : server_to_client_marker) {}

    PrefaceResult append(std::span<const std::uint8_t> bytes) noexcept;
    void reset() noexcept;

    bool matched() const noexcept { return status_ == PrefaceStatus::matched; }
    bool failed() const noexcept { return status_ == PrefaceStatus::invalid; }
    std::size_t buffered_bytes() const noexcept { return used_; }

    static constexpr std::string_view client_to_server_marker =
        "WORLD OF WARCRAFT CONNECTION - CLIENT TO SERVER - V2\n";
    static constexpr std::string_view server_to_client_marker =
        "WORLD OF WARCRAFT CONNECTION - SERVER TO CLIENT - V2\n";

private:
    std::string_view expected_;
    std::size_t used_{};
    PrefaceStatus status_{PrefaceStatus::need_more_data};
};

} // namespace wowsniffer
