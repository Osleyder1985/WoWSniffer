#include "wowsniffer/retail_connection_preface.hpp"

#include <cstdint>
#include <iostream>
#include <string>
#include <span>
#include <string_view>

namespace {
std::span<const std::uint8_t> bytes(std::string_view value) {
    return {reinterpret_cast<const std::uint8_t*>(value.data()), value.size()};
}
}

int main() {
    using namespace wowsniffer;

    RetailConnectionPreface client(RetailDirection::client_to_server);
    const auto marker = RetailConnectionPreface::client_to_server_marker;
    const auto first = client.append(bytes(marker.substr(0, 13)));
    if (first.status != PrefaceStatus::need_more_data || first.consumed != 13) {
        std::cerr << "Split preface first segment failed\n";
        return 1;
    }

    const auto second = client.append(bytes(marker.substr(13)));
    if (second.status != PrefaceStatus::matched ||
        second.consumed != marker.size() - 13) {
        std::cerr << "Split preface completion failed\n";
        return 1;
    }

    const std::string combined_storage =\n        std::string(RetailConnectionPreface::server_to_client_marker) + "NEXT";\n    const std::string_view combined(combined_storage);
    RetailConnectionPreface server(RetailDirection::server_to_client);
    const auto server_result = server.append(bytes(combined));
    if (server_result.status != PrefaceStatus::matched ||
        server_result.consumed != RetailConnectionPreface::server_to_client_marker.size()) {
        std::cerr << "Server preface or trailing-byte accounting failed\n";
        return 1;
    }

    RetailConnectionPreface wrong_direction(RetailDirection::server_to_client);
    if (wrong_direction.append(bytes(marker)).status != PrefaceStatus::invalid) {
        std::cerr << "Wrong-direction preface was accepted\n";
        return 1;
    }

    client.reset();
    if (client.matched() || client.failed() || client.buffered_bytes() != 0) {
        std::cerr << "Preface reset failed\n";
        return 1;
    }

    return 0;
}
