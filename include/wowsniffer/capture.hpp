#pragma once

#include <string>
#include <string_view>

namespace wowsniffer {

int list_capture_interfaces();
int analyze_pcap_file(std::string_view input_path);
int capture_to_pcap(std::string_view interface_name,
                    std::string_view output_path,
                    std::string_view bpf_filter);

} // namespace wowsniffer
