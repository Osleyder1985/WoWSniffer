#include "wowsniffer/client_build.hpp"

#include <iostream>
#include <string_view>

#ifdef WOWSNIFFER_WITH_NPCAP
#include "wowsniffer/capture.hpp"
#endif

namespace {
void print_help(std::string_view executable) {
    std::cout
        << "WoWSniffer 0.2.0 (development)\n"
        << "Supported client: World of Warcraft Retail 12.1.7.71586 (build 71586)\n"
        << "Usage:\n"
        << "  " << executable << " --help\n"
        << "  " << executable << " --version\n"
#ifdef WOWSNIFFER_WITH_NPCAP
        << "  " << executable << " --list-interfaces\n"
        << "  " << executable << " --analyze-pcap <file.pcap>\n"
        << "  " << executable << " --capture <interface> --output <file.pcap> [--filter <BPF>]\n"
#else
        << "\nNpcap capture is not enabled in this build. Configure with -DWOWSNIFFER_WITH_NPCAP=ON.\n"
#endif
        << "\nCapture only traffic on systems and networks you own or are authorized to analyze.\n";
}

#ifndef WOWSNIFFER_WITH_NPCAP
int capture_unavailable() {
    std::cerr << "This build has no Npcap backend. Install the Npcap SDK and rebuild with "
                 "-DWOWSNIFFER_WITH_NPCAP=ON.\n";
    return 3;
}
#endif
} // namespace

int main(int argc, char** argv) {
    if (argc == 1 || std::string_view(argv[1]) == "--help" ||
        std::string_view(argv[1]) == "-h") {
        print_help(argv[0]);
        return 0;
    }

    if (std::string_view(argv[1]) == "--version") {
        const auto* profile = wowsniffer::find_client_build_profile(71586U);
        std::cout << "WoWSniffer 0.2.0\n";
        if (profile != nullptr) {
            std::cout << "Supported client: Retail " << profile->version
                      << " (build " << profile->build << ")\n";
#ifdef WOWSNIFFER_WITH_NPCAP
        std::cout << "Npcap backend: enabled (live capture and offline PCAP analysis)\n";
#else
        std::cout << "Npcap backend: disabled\n";
#endif
        }
        return 0;
    }

#ifdef WOWSNIFFER_WITH_NPCAP
    if (std::string_view(argv[1]) == "--analyze-pcap") {
        if (argc != 3) {
            std::cerr << "Usage: " << argv[0] << " --analyze-pcap <file.pcap>\n";
            return 2;
        }
        return wowsniffer::analyze_pcap_file(argv[2]);
    }

    if (std::string_view(argv[1]) == "--list-interfaces") {
        return wowsniffer::list_capture_interfaces();
    }

    if (std::string_view(argv[1]) == "--capture") {
        if (argc < 5 || std::string_view(argv[3]) != "--output") {
            std::cerr << "Usage: " << argv[0]
                      << " --capture <interface> --output <file.pcap> [--filter <BPF>]\n";
            return 2;
        }

        std::string_view filter = "tcp";
        if (argc == 7 && std::string_view(argv[5]) == "--filter") {
            filter = argv[6];
        } else if (argc != 5) {
            std::cerr << "Invalid capture arguments. Use --help.\n";
            return 2;
        }

        return wowsniffer::capture_to_pcap(argv[2], argv[4], filter);
    }
#else
    if (std::string_view(argv[1]) == "--list-interfaces" ||
        std::string_view(argv[1]) == "--capture" ||
        std::string_view(argv[1]) == "--analyze-pcap") {
        return capture_unavailable();
    }
#endif

    std::cerr << "Unknown argument. Use --help.\n";
    return 2;
}
