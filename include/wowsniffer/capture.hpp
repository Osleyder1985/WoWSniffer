#pragma once

#include <atomic>
#include <string>
#include <utility>
#include <vector>
#include <string_view>

namespace wowsniffer {

std::vector<std::pair<std::string, std::string>> capture_interfaces();
int list_capture_interfaces();
int analyze_pcap_file(std::string_view input_path);
int capture_to_pcap(std::string_view interface_name,
                    std::string_view output_path,
                    std::string_view bpf_filter,
                    const std::atomic_bool* stop_requested = nullptr);

} // namespace wowsniffer
