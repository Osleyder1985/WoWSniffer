#include <iostream>
#include <string_view>

namespace {
void print_help(std::string_view executable) {
    std::cout
        << "WoWSniffer 0.1.0 (development scaffold)\\n"
        << "Usage: " << executable << " [--help] [--version]\\n\\n"
        << "Capture and .pkt writing are not implemented in this build.\\n";
}
}

int main(int argc, char** argv) {
    if (argc == 1 || std::string_view(argv[1]) == "--help" ||
        std::string_view(argv[1]) == "-h") {
        print_help(argv[0]);
        return 0;
    }

    if (std::string_view(argv[1]) == "--version") {
        std::cout << "WoWSniffer 0.1.0\\n";
        return 0;
    }

    std::cerr << "Unknown argument. Use --help.\\n";
    return 2;
}
