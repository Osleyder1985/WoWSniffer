#include "wowsniffer/capture.hpp"

#include <pcap.h>

#include <csignal>
#include <iostream>
#include <string>

namespace {
volatile std::sig_atomic_t stop_requested = 0;

void handle_interrupt(int) {
    stop_requested = 1;
}
} // namespace

namespace wowsniffer {

int list_capture_interfaces() {
    char error_buffer[PCAP_ERRBUF_SIZE]{};
    pcap_if_t* devices = nullptr;
    if (pcap_findalldevs(&devices, error_buffer) == -1) {
        std::cerr << "Npcap: " << error_buffer << '\n';
        return 1;
    }

    if (devices == nullptr) {
        std::cout << "No capture interfaces found. Check Npcap installation and permissions.\n";
        return 0;
    }

    for (auto* device = devices; device != nullptr; device = device->next) {
        std::cout << device->name;
        if (device->description != nullptr)
            std::cout << " — " << device->description;
        std::cout << '\n';
    }

    pcap_freealldevs(devices);
    return 0;
}

int capture_to_pcap(std::string_view interface_name,
                    std::string_view output_path,
                    std::string_view bpf_filter) {
    const std::string device_name(interface_name);
    const std::string file_name(output_path);
    const std::string filter_text(bpf_filter);

    char error_buffer[PCAP_ERRBUF_SIZE]{};
    pcap_t* handle = pcap_open_live(device_name.c_str(), 65536, 1, 1000, error_buffer);
    if (handle == nullptr) {
        std::cerr << "Cannot open capture interface: " << error_buffer << '\n';
        return 1;
    }

    bpf_program compiled_filter{};
    if (pcap_compile(handle, &compiled_filter, filter_text.c_str(), 1,
                     PCAP_NETMASK_UNKNOWN) == -1) {
        std::cerr << "Invalid BPF filter: " << pcap_geterr(handle) << '\n';
        pcap_close(handle);
        return 1;
    }

    if (pcap_setfilter(handle, &compiled_filter) == -1) {
        std::cerr << "Cannot apply BPF filter: " << pcap_geterr(handle) << '\n';
        pcap_freecode(&compiled_filter);
        pcap_close(handle);
        return 1;
    }
    pcap_freecode(&compiled_filter);

    pcap_dumper_t* dumper = pcap_dump_open(handle, file_name.c_str());
    if (dumper == nullptr) {
        std::cerr << "Cannot create PCAP file: " << pcap_geterr(handle) << '\n';
        pcap_close(handle);
        return 1;
    }

    const int link_type = pcap_datalink(handle);
    std::cout << "Capturing on " << device_name << " (link type " << link_type << ")\n"
              << "BPF filter: " << filter_text << "\n"
              << "Output: " << file_name << "\n"
              << "Press Ctrl+C to stop.\n";

    stop_requested = 0;
    const auto previous_handler = std::signal(SIGINT, handle_interrupt);
    int result = 0;
    while (!stop_requested) {
        pcap_pkthdr* packet_header = nullptr;
        const u_char* packet_data = nullptr;
        const int status = pcap_next_ex(handle, &packet_header, &packet_data);
        if (status == 1) {
            pcap_dump(reinterpret_cast<u_char*>(dumper), packet_header, packet_data);
        } else if (status == 0) {
            continue; // Read timeout; check the stop flag again.
        } else if (status == -1) {
            std::cerr << "Capture failed: " << pcap_geterr(handle) << '\n';
            result = 1;
            break;
        } else if (status == -2) {
            break; // Offline source reached EOF (not expected for a live device).
        }
    }

    if (pcap_dump_flush(dumper) != 0) {
        std::cerr << "Warning: could not flush all captured data to disk.\n";
        result = 1;
    }
    std::signal(SIGINT, previous_handler);
    pcap_dump_close(dumper);
    pcap_close(handle);
    std::cout << "Capture stopped. PCAP file closed.\n";
    return result;
}

} // namespace wowsniffer
