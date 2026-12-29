#include "wowsniffer/capture.hpp"
#include "wowsniffer/tcp_segment_parser.hpp"
#include "wowsniffer/tcp_connection_tracker.hpp"
#include "wowsniffer/retail_connection_preface_tracker.hpp"

#include <pcap.h>

#include <atomic>
#include <csignal>
#include <iostream>
#include <span>
#include <cstdint>
#include <string>
#include <optional>
#include <algorithm>
#ifdef _WIN32
#include <windows.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#include <cwctype>
#endif

namespace {
volatile std::sig_atomic_t stop_requested = 0;

void handle_interrupt(int) {
    stop_requested = 1;
}
} // namespace

namespace wowsniffer {

#ifdef _WIN32
namespace {
std::optional<DWORD> find_retail_pid() {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return std::nullopt;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    std::optional<DWORD> found;
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, L"Wow.exe") != 0) continue;
            HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
            if (!process) continue;
            std::vector<wchar_t> path(32768);
            DWORD length = static_cast<DWORD>(path.size());
            const BOOL ok = QueryFullProcessImageNameW(process, 0, path.data(), &length);
            CloseHandle(process);
            if (!ok) continue;
            std::wstring full(path.data(), length);
            std::transform(full.begin(), full.end(), full.begin(),
                [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
            if (full.find(L"\\_retail_\\wow.exe") != std::wstring::npos) {
                found = entry.th32ProcessID;
                break;
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return found;
}
std::string ipv4_string(DWORD address) {
    IN_ADDR value{};
    value.S_un.S_addr = address;
    char text[INET_ADDRSTRLEN]{};
    return InetNtopA(AF_INET, &value, text, sizeof(text)) ? text : "";
}
}
#endif

std::optional<DetectedWowConnection> detect_wow_retail_connection() {
#ifdef _WIN32
    const auto pid = find_retail_pid();
    if (!pid) return std::nullopt;
    ULONG bytes = 0;
    DWORD status = GetExtendedTcpTable(nullptr, &bytes, FALSE, AF_INET,
                                       TCP_TABLE_OWNER_PID_ALL, 0);
    if (status != ERROR_INSUFFICIENT_BUFFER || bytes == 0) return std::nullopt;
    std::vector<std::uint8_t> storage(bytes);
    auto* table = reinterpret_cast<PMIB_TCPTABLE_OWNER_PID>(storage.data());
    status = GetExtendedTcpTable(table, &bytes, FALSE, AF_INET,
                                 TCP_TABLE_OWNER_PID_ALL, 0);
    if (status != NO_ERROR) return std::nullopt;
    char error[PCAP_ERRBUF_SIZE]{};
    pcap_if_t* devices = nullptr;
    if (pcap_findalldevs(&devices, error) == -1) return std::nullopt;
    std::optional<DetectedWowConnection> result;
    for (DWORD i = 0; i < table->dwNumEntries && !result; ++i) {
        const auto& row = table->table[i];
        if (row.dwOwningPid != *pid || row.dwState != MIB_TCP_STATE_ESTAB) continue;
        const auto local = ipv4_string(row.dwLocalAddr);
        const auto remote = ipv4_string(row.dwRemoteAddr);
        if (local.empty() || remote.empty()) continue;
        for (auto* dev = devices; dev && !result; dev = dev->next) {
            for (auto* addr = dev->addresses; addr; addr = addr->next) {
                if (!addr->addr || addr->addr->sa_family != AF_INET) continue;
                const auto* v4 = reinterpret_cast<const sockaddr_in*>(addr->addr);
                if (ipv4_string(v4->sin_addr.s_addr) == local) {
                    result = DetectedWowConnection{*pid, dev->name ? dev->name : "",
                        dev->description ? dev->description : "", local, remote};
                    break;
                }
            }
        }
    }
    if (devices) pcap_freealldevs(devices);
    return result;
#else
    return std::nullopt;
#endif
}



std::vector<std::pair<std::string, std::string>> capture_interfaces() {
    std::vector<std::pair<std::string, std::string>> result;
    char error_buffer[PCAP_ERRBUF_SIZE]{};
    pcap_if_t* devices = nullptr;
    if (pcap_findalldevs(&devices, error_buffer) == -1)
        return result;
    for (auto* device = devices; device != nullptr; device = device->next) {
        result.emplace_back(device->name,
            device->description != nullptr ? device->description : "");
    }
    if (devices != nullptr)
        pcap_freealldevs(devices);
    return result;
}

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

int analyze_pcap_file(std::string_view input_path) {
    const std::string file_name(input_path);
    char error_buffer[PCAP_ERRBUF_SIZE]{};
    pcap_t* handle = pcap_open_offline(file_name.c_str(), error_buffer);
    if (handle == nullptr) {
        std::cerr << "Cannot open PCAP file: " << error_buffer << '\n';
        return 1;
    }

    const int link_type = pcap_datalink(handle);
    TcpConnectionTracker tracker;
    RetailConnectionPrefaceTracker preface_tracker;
    std::uint64_t captured_frames = 0;
    std::uint64_t parsed_tcp_segments = 0;
    std::uint64_t emitted_stream_chunks = 0;
    std::uint64_t reconstructed_bytes = 0;
    std::uint64_t post_preface_bytes = 0;
    int result = 0;

    while (true) {
        pcap_pkthdr* packet_header = nullptr;
        const u_char* packet_data = nullptr;
        const int status = pcap_next_ex(handle, &packet_header, &packet_data);
        if (status == -2)
            break;
        if (status == -1) {
            std::cerr << "PCAP read failed: " << pcap_geterr(handle) << '\n';
            result = 1;
            break;
        }
        if (status == 0)
            continue;

        ++captured_frames;
        TcpSegment segment;
        const auto frame = std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(packet_data),
            static_cast<std::size_t>(packet_header->caplen));
        if (!parse_tcp_segment(link_type, frame, segment))
            continue;

        ++parsed_tcp_segments;
        const auto timestamp_ms =
            static_cast<std::uint64_t>(packet_header->ts.tv_sec) * 1000U +
            static_cast<std::uint64_t>(packet_header->ts.tv_usec) / 1000U;
        const auto chunks = tracker.push(segment, timestamp_ms);
        for (const auto& chunk : chunks) {
            ++emitted_stream_chunks;
            reconstructed_bytes += chunk.payload.size();
            const auto protocol_chunk = preface_tracker.push(chunk);
            if (protocol_chunk &&
                protocol_chunk->status == RetailStreamStatus::preface_matched)
                post_preface_bytes += protocol_chunk->payload.size();
        }
    }

    pcap_close(handle);
    const auto tracker_stats = tracker.stats();
    const auto preface_stats = preface_tracker.stats();
    std::cout << "PCAP analysis complete: " << file_name << "\n"
              << "Link type: " << link_type << '\n'
              << "Frames read: " << captured_frames << '\n'
              << "TCP segments parsed: " << parsed_tcp_segments << '\n'
              << "Tracked connections: " << tracker_stats.connections << '\n'
              << "Reassembled chunks: " << emitted_stream_chunks << '\n'
              << "Reassembled bytes: " << reconstructed_bytes << '\n'
              << "Retail V2 prefaces matched (directions): "
              << preface_stats.matched_directions << '\n'
              << "Non-matching prefaces (directions): "
              << preface_stats.rejected_directions << '\n'
              << "Streams with unknown initiator direction: "
              << preface_stats.unknown_directions << '\n'
              << "Bytes after matched prefaces: " << post_preface_bytes << '\n';
    return result;
}

int capture_to_pcap(std::string_view interface_name,
                    std::string_view output_path,
                    std::string_view bpf_filter,
                    const std::atomic_bool* external_stop) {
    const std::string device_name(interface_name);
    const std::string file_name(output_path);
    const std::string filter_text(bpf_filter);

    char error_buffer[PCAP_ERRBUF_SIZE]{};
    pcap_t* handle = pcap_open_live(device_name.c_str(), 65536, 0, 1000, error_buffer);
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
    std::uint64_t captured_frames = 0;
    std::uint64_t parsed_tcp_segments = 0;
    std::uint64_t emitted_stream_chunks = 0;
    std::uint64_t reconstructed_bytes = 0;
    std::uint64_t post_preface_bytes = 0;
    TcpConnectionTracker tracker;
    RetailConnectionPrefaceTracker preface_tracker;
    while (!stop_requested && (external_stop == nullptr || !external_stop->load())) {
        pcap_pkthdr* packet_header = nullptr;
        const u_char* packet_data = nullptr;
        const int status = pcap_next_ex(handle, &packet_header, &packet_data);
        if (status == 1) {
            pcap_dump(reinterpret_cast<u_char*>(dumper), packet_header, packet_data);
            ++captured_frames;

            TcpSegment segment;
            const auto frame = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(packet_data),
                static_cast<std::size_t>(packet_header->caplen));
            if (parse_tcp_segment(link_type, frame, segment)) {
                ++parsed_tcp_segments;
                const auto timestamp_ms =
                    static_cast<std::uint64_t>(packet_header->ts.tv_sec) * 1000U +
                    static_cast<std::uint64_t>(packet_header->ts.tv_usec) / 1000U;
                const auto chunks = tracker.push(segment, timestamp_ms);
                for (const auto& chunk : chunks) {
                    ++emitted_stream_chunks;
                    reconstructed_bytes += chunk.payload.size();
                    const auto protocol_chunk = preface_tracker.push(chunk);
                    if (protocol_chunk &&
                        protocol_chunk->status == RetailStreamStatus::preface_matched)
                        post_preface_bytes += protocol_chunk->payload.size();
                }
            }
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
    const auto tracker_stats = tracker.stats();
    const auto preface_stats = preface_tracker.stats();
    std::cout << "Capture stopped. PCAP file closed.\n"
              << "Frames captured: " << captured_frames << '\n'
              << "TCP segments parsed: " << parsed_tcp_segments << '\n'
              << "Tracked connections: " << tracker_stats.connections << '\n'
              << "Reassembled chunks: " << emitted_stream_chunks << '\n'
              << "Reassembled bytes: " << reconstructed_bytes << '\n'
              << "Expired connections: " << tracker_stats.expired_connections << '\n'
              << "Evicted connections: " << tracker_stats.evicted_connections << '\n'
              << "Closed connections: " << tracker_stats.closed_connections << '\n'
              << "Reset connections: " << tracker_stats.reset_connections << '\n'
              << "Retail V2 prefaces matched (directions): " << preface_stats.matched_directions << '\n'
              << "Non-matching prefaces (directions): " << preface_stats.rejected_directions << '\n'
              << "Streams with unknown initiator direction: " << preface_stats.unknown_directions << '\n'
              << "Bytes after matched prefaces: " << post_preface_bytes << '\n';
    return result;
}

} // namespace wowsniffer
