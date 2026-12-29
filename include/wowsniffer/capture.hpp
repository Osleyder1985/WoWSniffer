#pragma once
#include <atomic>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
namespace wowsniffer {
struct DetectedWowConnection {
    unsigned long process_id{};
    std::string interface_name;
    std::string interface_description;
    std::string local_address;
    std::string remote_address;
};
std::optional<DetectedWowConnection> detect_wow_retail_connection();
std::vector<std::pair<std::string, std::string>> capture_interfaces();
int list_capture_interfaces();
int analyze_pcap_file(std::string_view input_path);
int capture_to_pcap(std::string_view interface_name, std::string_view output_path,
                    std::string_view bpf_filter,
                    const std::atomic_bool* stop_requested = nullptr);
} // namespace wowsniffer
