#include "wowsniffer/client_build.hpp"

#include <iostream>

int main() {
    using namespace wowsniffer;

    const auto* retail_1217 = find_client_build_profile(71586U);
    if (!retail_1217 || retail_1217->version != "12.1.7" ||
        retail_1217->opcode_dictionary_build != 71138U) {
        std::cerr << "Retail 12.1.7.71586 profile mapping failed\n";
        return 1;
    }

    // This application is deliberately single-build; older and unknown
    // clients must not be silently accepted.
    if (find_client_build_profile(67823U) != nullptr ||
        find_client_build_profile(1U) != nullptr) {
        std::cerr << "Unsupported client build unexpectedly resolved\n";
        return 1;
    }

    if (client_build_profiles.size() != 1U) {
        std::cerr << "Unexpected number of supported client profiles\n";
        return 1;
    }

    return 0;
}
