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
#include <chrono>
#include <mutex>
#include <deque>
#include <fstream>
#include <filesystem>
#include <map>
#include <sstream>
#include <iomanip>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#include <winver.h>
#include <cwctype>
#include <cwchar>
#endif

namespace {
volatile std::sig_atomic_t stop_requested = 0;
std::once_flag signal_handler_once;

void handle_interrupt(int) {
    stop_requested = 1;
}
} // namespace

namespace wowsniffer {

#ifdef _WIN32
namespace {
bool is_supported_file_version(const std::wstring& path) {
    DWORD ignored = 0;
    const DWORD size = GetFileVersionInfoSizeW(path.c_str(), &ignored);
    if (size == 0) return false;
    std::vector<std::uint8_t> data(size);
    if (!GetFileVersionInfoW(path.c_str(), 0, size, data.data())) return false;
    struct Translation { WORD language; WORD code_page; };
    Translation* translations = nullptr;
    UINT translation_size = 0;
    if (!VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation",
                        reinterpret_cast<void**>(&translations), &translation_size) ||
        translation_size < sizeof(Translation)) return false;
    const auto count = translation_size / sizeof(Translation);
    for (UINT i = 0; i < count; ++i) {
        wchar_t key[96]{};
        const auto matches_version = [&](const wchar_t* field) {
            std::swprintf(key, sizeof(key) / sizeof(key[0]),
                          L"\\StringFileInfo\\%04x%04x\\%ls",
                          translations[i].language, translations[i].code_page, field);
            wchar_t* value = nullptr;
            UINT value_length = 0;
            if (!VerQueryValueW(data.data(), key, reinterpret_cast<void**>(&value), &value_length) ||
                value == nullptr || value_length == 0) return false;
            unsigned major = 0, minor = 0, patch = 0, build = 0;
            return swscanf_s(value, L"%u.%u.%u.%u", &major, &minor, &patch, &build) == 4 &&
                   major == 12 && minor == 1 && patch == 7 && build == 71586;
        };
        if (matches_version(L"FileVersion") || matches_version(L"ProductVersion"))
            return true;
    }
    return false;
}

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
            if (full.find(L"\\_retail_\\wow.exe") != std::wstring::npos &&
                is_supported_file_version(full)) {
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
std::optional<unsigned long> detect_wow_retail_process() {
    const auto pid = find_retail_pid();
    if (!pid) return std::nullopt;
    return static_cast<unsigned long>(*pid);
}
std::vector<DetectedWowConnection> detect_wow_retail_connections(unsigned long process_id) {
    std::vector<DetectedWowConnection> result;
    ULONG bytes = 0;
    DWORD status = GetExtendedTcpTable(nullptr, &bytes, FALSE, AF_INET,
                                       TCP_TABLE_OWNER_PID_ALL, 0);
    if (status != ERROR_INSUFFICIENT_BUFFER || bytes == 0) return result;
    std::vector<std::uint8_t> storage(bytes);
    auto* table = reinterpret_cast<PMIB_TCPTABLE_OWNER_PID>(storage.data());
    status = GetExtendedTcpTable(table, &bytes, FALSE, AF_INET,
                                 TCP_TABLE_OWNER_PID_ALL, 0);
    if (status != NO_ERROR) return result;
    char error[PCAP_ERRBUF_SIZE]{};
    pcap_if_t* devices = nullptr;
    if (pcap_findalldevs(&devices, error) == -1) return result;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto& row = table->table[i];
        if (row.dwOwningPid != process_id ||
            row.dwState == MIB_TCP_STATE_CLOSED ||
            row.dwState == MIB_TCP_STATE_LISTEN ||
            row.dwState == MIB_TCP_STATE_TIME_WAIT) continue;
        const auto local = ipv4_string(row.dwLocalAddr);
        const auto remote = ipv4_string(row.dwRemoteAddr);
        const auto local_port = ntohs(static_cast<u_short>(row.dwLocalPort));
        const auto remote_port = ntohs(static_cast<u_short>(row.dwRemotePort));
        if (local.empty() || remote.empty() || remote_port == 0) continue;
        for (auto* dev = devices; dev; dev = dev->next) {
            bool matched = false;
            for (auto* addr = dev->addresses; addr; addr = addr->next) {
                if (!addr->addr || addr->addr->sa_family != AF_INET) continue;
                const auto* v4 = reinterpret_cast<const sockaddr_in*>(addr->addr);
                if (ipv4_string(v4->sin_addr.s_addr) == local) { matched = true; break; }
            }
            if (matched) {
                result.push_back(DetectedWowConnection{process_id,
                    dev->name ? dev->name : "", dev->description ? dev->description : "",
                    local, remote, local_port, remote_port});
                break;
            }
        }
    }
    if (devices) pcap_freealldevs(devices);
    return result;
}
#endif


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

namespace {
struct DirectionCaptureStats {
    std::uint64_t segments{};
    std::uint64_t payload_bytes{};
    std::uint64_t syn{};
    std::uint64_t ack{};
    std::uint64_t fin{};
    std::uint64_t rst{};
    std::uint64_t overlap_bytes{};
    std::uint64_t ack_advancement_bytes{};
    std::uint64_t duplicate_ack_count{};
    bool has_ack{};
    std::uint32_t last_ack{};
    std::uint16_t latest_advertised_window{};
    std::uint8_t window_scale{};
    bool has_window_scale{};
    std::uint64_t first_timestamp_ms{};
    std::uint64_t last_timestamp_ms{};
    bool has_timestamp{};
    bool has_sequence_anchor{};
    std::uint32_t sequence_anchor{};
    // Signed offsets from the first observed payload sequence number. TCP
    // serial arithmetic keeps these ranges ordered across 32-bit wraparound,
    // provided a capture direction spans less than 2^31 sequence bytes.
    std::vector<std::pair<std::int64_t, std::int64_t>> sequence_ranges;
};

std::uint64_t add_sequence_range(DirectionCaptureStats& stats,
                                 std::uint32_t sequence, std::size_t length) {
    if (length == 0) return 0;
    if (!stats.has_sequence_anchor) {
        stats.has_sequence_anchor = true;
        stats.sequence_anchor = sequence;
    }
    const auto begin = static_cast<std::int64_t>(
        static_cast<std::int32_t>(sequence - stats.sequence_anchor));
    const auto end = begin + static_cast<std::int64_t>(length);
    std::uint64_t overlap = 0;
    for (const auto& range : stats.sequence_ranges) {
        const auto left = (std::max)(begin, range.first);
        const auto right = (std::min)(end, range.second);
        if (right > left) overlap += static_cast<std::uint64_t>(right - left);
    }
    stats.overlap_bytes += overlap;
    std::pair<std::int64_t, std::int64_t> merged{begin, end};
    std::vector<std::pair<std::int64_t, std::int64_t>> next;
    next.reserve(stats.sequence_ranges.size() + 1);
    bool inserted = false;
    for (const auto& range : stats.sequence_ranges) {
        if (range.second < merged.first) {
            next.push_back(range);
        } else if (merged.second < range.first) {
            if (!inserted) { next.push_back(merged); inserted = true; }
            next.push_back(range);
        } else {
            merged.first = (std::min)(merged.first, range.first);
            merged.second = (std::max)(merged.second, range.second);
        }
    }
    if (!inserted) next.push_back(merged);
    stats.sequence_ranges = std::move(next);
    return overlap;
}
std::string endpoint_text(std::uint32_t address, std::uint16_t port) {
    IN_ADDR value{};
    value.S_un.S_addr = htonl(address);
    char text[INET_ADDRSTRLEN]{};
    const char* converted = InetNtopA(AF_INET, &value, text, sizeof(text));
    return std::string(converted ? converted : "?") + ":" + std::to_string(port);
}
} // namespace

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
    std::map<std::string, DirectionCaptureStats> direction_stats;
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
        if (captured_frames > max_records) {
            std::cerr << "PCAP reader exceeded the finite-file record bound; aborting extraction.\\n";
            result = 1;
            break;
        }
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
        auto& direction = direction_stats[
            endpoint_text(segment.source_ipv4, segment.source_port) + " -> " +
            endpoint_text(segment.destination_ipv4, segment.destination_port)];
        ++direction.segments;
        direction.payload_bytes += segment.payload.size();
        direction.syn += (segment.flags & 0x02U) != 0;
        direction.ack += (segment.flags & 0x10U) != 0;
        direction.fin += (segment.flags & 0x01U) != 0;
        direction.rst += (segment.flags & 0x04U) != 0;
        if ((segment.flags & 0x10U) != 0) {
            if (direction.has_ack) {
                const auto ack_delta = static_cast<std::int32_t>(
                    segment.acknowledgment - direction.last_ack);
                if (ack_delta > 0)
                    direction.ack_advancement_bytes += static_cast<std::uint32_t>(ack_delta);
                else if (ack_delta == 0 && segment.payload.empty() &&
                         (segment.flags & 0x07U) == 0)
                    ++direction.duplicate_ack_count;
            }
            direction.last_ack = segment.acknowledgment;
            direction.has_ack = true;
            direction.latest_advertised_window = segment.advertised_window;
        }
        if ((segment.flags & 0x02U) != 0 && segment.has_window_scale) {
            direction.window_scale = segment.window_scale;
            direction.has_window_scale = true;
        }
        if (!direction.has_timestamp) {
            direction.first_timestamp_ms = timestamp_ms;
            direction.has_timestamp = true;
        }
        direction.last_timestamp_ms = timestamp_ms;
        if (!segment.payload.empty()) {
            const std::uint32_t sequence_begin =
                segment.sequence + (((segment.flags & 0x02U) != 0) ? 1U : 0U);
            add_sequence_range(direction, sequence_begin, segment.payload.size());
        }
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

    const std::string report_path = file_name + ".analysis.txt";
    std::ofstream report(report_path, std::ios::out | std::ios::trunc);
    if (report) {
        report << "WoWSniffer PCAP diagnostic report\n"
               << "Input: " << file_name << "\n"
               << "Scope: IPv4/TCP only; this report does not decode WoW opcodes.\n"
               << "Sequence overlap and gaps are estimates from observed payload ranges; "
                  "serial arithmetic handles 32-bit wrap when each direction spans less than 2^31 bytes.\n"
                  "ACK advancement and repeated ACK-only segments are directional observations, not proof of loss.\n\n"
               << "Frames: " << captured_frames << "\n"
               << "Parsed TCP segments: " << parsed_tcp_segments << "\n"
               << "Reassembled chunks: " << emitted_stream_chunks << "\n"
               << "Reassembled bytes: " << reconstructed_bytes << "\n"
               << "TCP tracker active connections at EOF: " << tracker_stats.connections << "\n"
               << "TCP connections expired by idle timeout: " << tracker_stats.expired_connections << "\n"
               << "TCP connections evicted by capacity limit: " << tracker_stats.evicted_connections << "\n"
               << "TCP connections closed with FIN in both directions: " << tracker_stats.closed_connections << "\n"
               << "TCP connections reset (RST): " << tracker_stats.reset_connections << "\n"
               << "TCP connections half-closed at EOF: " << tracker_stats.half_closed_connections << "\n"
               << "Completed TCP handshakes: " << tracker_stats.completed_handshakes << "\n"
               << "TCP handshake duration total/min/max (ms): " << tracker_stats.handshake_duration_total_ms
               << "/" << tracker_stats.handshake_duration_min_ms << "/" << tracker_stats.handshake_duration_max_ms << "\n"
               << "TrinityCore reference V2 marker matches (directions): "
               << preface_stats.matched_directions << "\n"
               << "Bytes after matched reference markers: " << post_preface_bytes << "\n\n"
               << "DIRECTIONAL FLOWS\n";
        for (const auto& [flow, stats] : direction_stats) {
            report << flow << "\n"
                   << "  segments=" << stats.segments
                   << " payload_bytes=" << stats.payload_bytes
                   << " syn=" << stats.syn << " ack=" << stats.ack
                   << " fin=" << stats.fin << " rst=" << stats.rst
                   << " retransmitted_or_overlapping_payload_bytes=" << stats.overlap_bytes
                   << " ack_advance_bytes=" << stats.ack_advancement_bytes
                   << " repeated_ack_only_segments=" << stats.duplicate_ack_count << "\n";
            if (stats.has_ack)
                report << "  latest_advertised_window_raw=" << stats.latest_advertised_window
                       << " window_scale=" << (stats.has_window_scale
                            ? std::to_string(stats.window_scale) : std::string("unknown"))
                       << " estimated_window_bytes="
                       << (stats.has_window_scale
                            ? (static_cast<std::uint32_t>(stats.latest_advertised_window)
                               << stats.window_scale)
                            : static_cast<std::uint32_t>(stats.latest_advertised_window))
                       << "\n";
            if (stats.has_timestamp)
                report << "  first_timestamp_ms=" << stats.first_timestamp_ms
                       << " last_timestamp_ms=" << stats.last_timestamp_ms << "\n";
            report << "  observed_payload_sequence_ranges=" << stats.sequence_ranges.size() << "\n";
            std::uint64_t observed_gap_bytes = 0;
            std::size_t observed_gap_count = 0;
            for (std::size_t i = 1; i < stats.sequence_ranges.size(); ++i) {
                const auto gap_begin = stats.sequence_ranges[i - 1].second;
                const auto gap_end = stats.sequence_ranges[i].first;
                if (gap_end > gap_begin) {
                    observed_gap_bytes += static_cast<std::uint64_t>(gap_end - gap_begin);
                    ++observed_gap_count;
                }
            }
            report << "  unresolved_observed_gaps_at_eof=" << observed_gap_count
                   << " missing_sequence_bytes=" << observed_gap_bytes << "\n";
            for (std::size_t i = 1; i < stats.sequence_ranges.size(); ++i) {
                const auto gap_begin = stats.sequence_ranges[i - 1].second;
                const auto gap_end = stats.sequence_ranges[i].first;
                if (gap_end > gap_begin)
                    report << "    gap_offset=[" << gap_begin << "," << gap_end
                           << ") missing_bytes=" << (gap_end - gap_begin) << "\n";
            }
        }
    } else {
        std::cerr << "Could not create diagnostic report: " << report_path << "\n";
        result = 1;
    }

    std::cout << "PCAP analysis complete: " << file_name << "\n"
              << "Diagnostic report: " << report_path << "\n"
              << "Link type: " << link_type << '\n'
              << "Frames read: " << captured_frames << '\n'
              << "TCP segments parsed: " << parsed_tcp_segments << '\n'
              << "Tracked connections: " << tracker_stats.connections << '\n'
              << "Reassembled chunks: " << emitted_stream_chunks << '\n'
              << "Reassembled bytes: " << reconstructed_bytes << '\n'
              << "TrinityCore reference V2 markers matched (directions): "
              << preface_stats.matched_directions << '\n'
              << "Non-matching reference markers (directions): "
              << preface_stats.rejected_directions << '\n'
              << "Streams with unknown TCP initiator direction: "
              << preface_stats.unknown_directions << '\n'
              << "Bytes after matched prefaces: " << post_preface_bytes << '\n';
    return result;
}


int extract_tcp_streams_from_pcap(std::string_view input_path) {
    const std::string file_name(input_path);
    char error_buffer[PCAP_ERRBUF_SIZE]{};
    pcap_t* handle = pcap_open_offline(file_name.c_str(), error_buffer);
    if (handle == nullptr) {
        std::cerr << "Cannot open PCAP file: " << error_buffer << '\n';
        return 1;
    }

    std::filesystem::path output_directory(file_name + ".streams");
    std::error_code filesystem_error;
    for (unsigned suffix = 2; std::filesystem::exists(output_directory, filesystem_error); ++suffix) {
        if (filesystem_error) {
            std::cerr << "Cannot inspect output directory: " << filesystem_error.message() << '\n';
            pcap_close(handle);
            return 1;
        }
        output_directory = std::filesystem::path(file_name + ".streams-" + std::to_string(suffix));
    }
    std::filesystem::create_directories(output_directory, filesystem_error);
    if (filesystem_error) {
        std::cerr << "Cannot create stream output directory: " << filesystem_error.message() << '\n';
        pcap_close(handle);
        return 1;
    }

    std::ofstream manifest(output_directory / "manifest.tsv", std::ios::out | std::ios::trunc);
    if (!manifest) {
        std::cerr << "Cannot create stream manifest.\n";
        pcap_close(handle);
        return 1;
    }
    manifest << "connection_id\tdirection\tinitiator_role\tsource\tdestination\tfile\n";

    struct StreamFile {
        std::ofstream output;
        std::string relative_path;
    };
    std::map<std::string, StreamFile> stream_files;
    const int link_type = pcap_datalink(handle);
    const auto input_size = std::filesystem::file_size(file_name, filesystem_error);
    if (filesystem_error) {
        std::cerr << "Cannot determine PCAP input size: " << filesystem_error.message() << '\\n';
        pcap_close(handle);
        return 1;
    }
    // Every classic PCAP record occupies at least a 16-byte record header.
    // Bound the offline read loop to the maximum possible number of records
    // in this finite file, protecting against a backend that repeats packets.
    const std::uint64_t max_records = input_size / 16U + 1U;
    TcpConnectionTracker tracker;
    std::uint64_t captured_frames = 0;
    std::uint64_t parsed_segments = 0;
    std::uint64_t exported_bytes = 0;
    int result = 0;

    while (true) {
        pcap_pkthdr* packet_header = nullptr;
        const u_char* packet_data = nullptr;
        const int status = pcap_next_ex(handle, &packet_header, &packet_data);
        if (status == -2) break;
        if (status == -1) {
            std::cerr << "PCAP read failed: " << pcap_geterr(handle) << '\n';
            result = 1;
            break;
        }
        // pcap_open_offline() is a finite-file reader; it should not report
        // live-capture timeouts. Treat a zero status as end-of-input rather
        // than spinning forever if a backend/compatibility layer returns it.
        if (status == 0) {
            std::cerr << "Offline PCAP reader returned a timeout status; stopping at end of available input.\\n";
            break;
        }

        ++captured_frames;
        TcpSegment segment;
        const auto frame = std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(packet_data),
            static_cast<std::size_t>(packet_header->caplen));
        if (!parse_tcp_segment(link_type, frame, segment)) continue;
        ++parsed_segments;

        const auto timestamp_ms =
            static_cast<std::uint64_t>(packet_header->ts.tv_sec) * 1000U +
            static_cast<std::uint64_t>(packet_header->ts.tv_usec) / 1000U;
        const auto chunks = tracker.push(segment, timestamp_ms);
        for (const auto& chunk : chunks) {
            const std::string source = endpoint_text(chunk.source_ipv4, chunk.source_port);
            const std::string destination = endpoint_text(chunk.destination_ipv4, chunk.destination_port);
            const std::string role = !chunk.direction_is_initiator.has_value()
                ? "unknown" : (*chunk.direction_is_initiator ? "initiator" : "responder");
            const std::string key = std::to_string(chunk.connection_id) + "|" + source + "|" + destination;
            auto found = stream_files.find(key);
            if (found == stream_files.end()) {
                std::string safe_source = source;
                std::string safe_destination = destination;
                std::replace(safe_source.begin(), safe_source.end(), ':', '-');
                std::replace(safe_destination.begin(), safe_destination.end(), ':', '-');
                const std::string relative =
                    "connection-" + std::to_string(chunk.connection_id) + "-" +
                    safe_source + "-to-" + safe_destination + ".bin";
                StreamFile stream_file;
                stream_file.relative_path = relative;
                stream_file.output.open(output_directory / relative,
                                         std::ios::out | std::ios::binary | std::ios::trunc);
                if (!stream_file.output) {
                    std::cerr << "Cannot create reconstructed stream file: "
                              << (output_directory / relative).string() << '\n';
                    result = 1;
                    break;
                }
                manifest << chunk.connection_id << '\t'
                         << (chunk.direction_is_initiator.has_value()
                                ? (*chunk.direction_is_initiator ? "initiator-to-peer" : "peer-to-initiator")
                                : "unknown")
                         << '\t' << role << '\t' << source << '\t' << destination
                         << '\t' << relative << '\n';
                found = stream_files.emplace(key, std::move(stream_file)).first;
            }
            found->second.output.write(
                reinterpret_cast<const char*>(chunk.payload.data()),
                static_cast<std::streamsize>(chunk.payload.size()));
            if (!found->second.output) {
                std::cerr << "Failed writing reconstructed stream: "
                          << found->second.relative_path << '\n';
                result = 1;
                break;
            }
            exported_bytes += chunk.payload.size();
        }
        if (result != 0) break;
    }

    for (auto& [key, stream_file] : stream_files) {
        (void)key;
        stream_file.output.flush();
        if (!stream_file.output) result = 1;
        stream_file.output.close();
    }
    manifest.flush();
    if (!manifest) result = 1;
    manifest.close();
    pcap_close(handle);

    std::cout << "TCP stream extraction " << (result == 0 ? "complete" : "finished with errors") << ".\n"
              << "Input PCAP: " << file_name << '\n'
              << "Output directory: " << output_directory.string() << '\n'
              << "Frames read: " << captured_frames << '\n'
              << "TCP segments parsed: " << parsed_segments << '\n'
              << "Directional stream files: " << stream_files.size() << '\n'
              << "Contiguous TCP bytes exported: " << exported_bytes << '\n'
              << "Note: missing sequence ranges are not filled; bytes still buffered behind a gap are not exported.\n"
              << "These .bin files are reconstructed TCP byte streams, not decoded WoW packets or PKT files.\n";
    return result;
}

int capture_to_pcap(std::string_view interface_name,
                    std::string_view output_path,
                    std::string_view bpf_filter,
                    const std::atomic_bool* external_stop,
                    unsigned long owner_process_id) {
    const std::string device_name(interface_name);
    const std::string file_name(output_path);
    const std::string filter_text = owner_process_id != 0 ? "tcp" : std::string(bpf_filter);

    char error_buffer[PCAP_ERRBUF_SIZE]{};
    pcap_t* handle = pcap_open_live(device_name.c_str(), 65536, 0, 100, error_buffer);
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

    std::call_once(signal_handler_once, [] { std::signal(SIGINT, handle_interrupt); });
    int result = 0;
    std::uint64_t captured_frames = 0;
    std::uint64_t parsed_tcp_segments = 0;
    std::uint64_t emitted_stream_chunks = 0;
    std::uint64_t reconstructed_bytes = 0;
    std::uint64_t post_preface_bytes = 0;
    TcpConnectionTracker tracker;
    RetailConnectionPrefaceTracker preface_tracker;
    std::vector<DetectedWowConnection> watched_connections;
    struct CachedTcpPacket {
        pcap_pkthdr header{};
        std::vector<std::uint8_t> bytes;
        std::string source_ip;
        std::string destination_ip;
        std::uint16_t source_port{};
        std::uint16_t destination_port{};
    };
    std::deque<CachedTcpPacket> pre_roll;
    std::size_t pre_roll_bytes = 0;
    constexpr std::size_t max_pre_roll_bytes = 8U * 1024U * 1024U;
    constexpr std::size_t max_pre_roll_packets = 4096;
    const auto matches_watched_connection = [&](const CachedTcpPacket& packet) {
        return std::any_of(watched_connections.begin(), watched_connections.end(),
            [&](const auto& item) {
                return (packet.source_ip == item.local_address &&
                        packet.destination_ip == item.remote_address &&
                        packet.source_port == item.local_port &&
                        packet.destination_port == item.remote_port) ||
                       (packet.source_ip == item.remote_address &&
                        packet.destination_ip == item.local_address &&
                        packet.source_port == item.remote_port &&
                        packet.destination_port == item.local_port);
            });
    };
    auto next_connection_refresh = std::chrono::steady_clock::now();
    while (!stop_requested && (external_stop == nullptr || !external_stop->load())) {
        if (owner_process_id != 0 && std::chrono::steady_clock::now() >= next_connection_refresh) {
            const auto current = detect_wow_retail_connections(owner_process_id);
            std::vector<DetectedWowConnection> refreshed_connections;
            for (const auto& candidate : current) {
                if (candidate.interface_name != device_name) continue;
                const bool known = std::any_of(watched_connections.begin(), watched_connections.end(),
                    [&](const auto& item) { return item.local_address == candidate.local_address &&
                        item.remote_address == candidate.remote_address &&
                        item.local_port == candidate.local_port && item.remote_port == candidate.remote_port; });
                if (!known) {
                    std::cout << "Nueva conexion WoW: " << candidate.local_address << ":"
                              << candidate.local_port << " <-> " << candidate.remote_address
                              << ":" << candidate.remote_port << "\n";
                }
                refreshed_connections.push_back(candidate);
            }
            // The process-owned TCP table is authoritative for currently active
            // sockets. Drop stale tuples so a later local-port reuse cannot make
            // unrelated traffic match an old watched connection.
            watched_connections = std::move(refreshed_connections);
            // A TCP connection may become visible in the Windows process table
            // only after its SYN has already crossed the interface. Replay the
            // bounded pre-roll so the PCAP retains the beginning of that flow.
            for (auto it = pre_roll.begin(); it != pre_roll.end();) {
                if (matches_watched_connection(*it)) {
                    pcap_dump(reinterpret_cast<u_char*>(dumper), &it->header, it->bytes.data());
                    ++captured_frames;

                    // Replay the cached segment into the TCP stream tracker too;
                    // otherwise the PCAP would contain the SYN while the live
                    // reassembler would still begin in the middle of the flow.
                    TcpSegment cached_segment;
                    if (parse_tcp_segment(link_type, it->bytes, cached_segment)) {
                        const auto cached_timestamp_ms =
                            static_cast<std::uint64_t>(it->header.ts.tv_sec) * 1000U +
                            static_cast<std::uint64_t>(it->header.ts.tv_usec) / 1000U;
                        const auto cached_chunks = tracker.push(cached_segment, cached_timestamp_ms);
                        for (const auto& chunk : cached_chunks) {
                            ++emitted_stream_chunks;
                            reconstructed_bytes += chunk.payload.size();
                            const auto protocol_chunk = preface_tracker.push(chunk);
                            if (protocol_chunk &&
                                protocol_chunk->status == RetailStreamStatus::preface_matched)
                                post_preface_bytes += protocol_chunk->payload.size();
                        }
                    }
                    pre_roll_bytes -= it->bytes.size();
                    it = pre_roll.erase(it);
                } else {
                    ++it;
                }
            }
            next_connection_refresh = std::chrono::steady_clock::now() + std::chrono::milliseconds(100);
        }
        pcap_pkthdr* packet_header = nullptr;
        const u_char* packet_data = nullptr;
        const int status = pcap_next_ex(handle, &packet_header, &packet_data);
        if (status == 1) {
            bool belongs_to_wow = owner_process_id == 0;
            TcpSegment segment;
            const auto frame = std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(packet_data),
                static_cast<std::size_t>(packet_header->caplen));
            if (parse_tcp_segment(link_type, frame, segment)) {
                ++parsed_tcp_segments;
                std::string source_ip;
                std::string destination_ip;
                if (owner_process_id != 0) {
                    source_ip = ipv4_string(htonl(segment.source_ipv4));
                    destination_ip = ipv4_string(htonl(segment.destination_ipv4));
                    CachedTcpPacket candidate;
                    candidate.source_ip = source_ip;
                    candidate.destination_ip = destination_ip;
                    candidate.source_port = segment.source_port;
                    candidate.destination_port = segment.destination_port;
                    belongs_to_wow = matches_watched_connection(candidate);
                    if (!belongs_to_wow) {
                        candidate.header = *packet_header;
                        candidate.bytes.assign(frame.begin(), frame.end());
                        pre_roll_bytes += candidate.bytes.size();
                        pre_roll.push_back(std::move(candidate));
                        while (!pre_roll.empty() &&
                               (pre_roll.size() > max_pre_roll_packets ||
                                pre_roll_bytes > max_pre_roll_bytes)) {
                            pre_roll_bytes -= pre_roll.front().bytes.size();
                            pre_roll.pop_front();
                        }
                    }
                }
                if (belongs_to_wow) {
                    pcap_dump(reinterpret_cast<u_char*>(dumper), packet_header, packet_data);
                    ++captured_frames;
                }
                const auto timestamp_ms =
                    static_cast<std::uint64_t>(packet_header->ts.tv_sec) * 1000U +
                    static_cast<std::uint64_t>(packet_header->ts.tv_usec) / 1000U;
                if (!belongs_to_wow) continue;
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
              << "Half-closed connections at stop: " << tracker_stats.half_closed_connections << '\n'
              << "Reset connections: " << tracker_stats.reset_connections << '\n'
              << "Completed TCP handshakes: " << tracker_stats.completed_handshakes << '\n'
              << "TCP handshake duration total/min/max (ms): " << tracker_stats.handshake_duration_total_ms
              << "/" << tracker_stats.handshake_duration_min_ms << "/" << tracker_stats.handshake_duration_max_ms << '\n'
              << "TrinityCore reference V2 markers matched (directions): " << preface_stats.matched_directions << '\n'
              << "Non-matching reference markers (directions): " << preface_stats.rejected_directions << '\n'
              << "Streams with unknown TCP initiator direction: " << preface_stats.unknown_directions << '\n'
              << "Bytes after matched prefaces: " << post_preface_bytes << '\n';
    return result;
}

} // namespace wowsniffer
