#include "wowsniffer/capture.hpp"

#include <pcap.h>

#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {
void put16(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint16_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value >> 8);
    bytes[offset + 1] = static_cast<std::uint8_t>(value);
}

void put32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value >> 24);
    bytes[offset + 1] = static_cast<std::uint8_t>(value >> 16);
    bytes[offset + 2] = static_cast<std::uint8_t>(value >> 8);
    bytes[offset + 3] = static_cast<std::uint8_t>(value);
}

std::vector<std::uint8_t> make_tcp_frame(
    std::uint32_t source_ip, std::uint32_t destination_ip,
    std::uint16_t source_port, std::uint16_t destination_port,
    std::uint32_t sequence, std::uint32_t acknowledgment,
    std::uint8_t flags, const std::string& payload = {}) {
    std::vector<std::uint8_t> frame(14 + 20 + 20 + payload.size(), 0);
    put16(frame, 12, 0x0800); // Ethernet IPv4.
    const std::size_t ip = 14;
    frame[ip] = 0x45;
    put16(frame, ip + 2, static_cast<std::uint16_t>(40 + payload.size()));
    frame[ip + 8] = 64;
    frame[ip + 9] = 6; // TCP.
    put32(frame, ip + 12, source_ip);
    put32(frame, ip + 16, destination_ip);

    const std::size_t tcp = ip + 20;
    put16(frame, tcp, source_port);
    put16(frame, tcp + 2, destination_port);
    put32(frame, tcp + 4, sequence);
    put32(frame, tcp + 8, acknowledgment);
    frame[tcp + 12] = 0x50;
    frame[tcp + 13] = flags;
    put16(frame, tcp + 14, 65535);
    for (std::size_t i = 0; i < payload.size(); ++i)
        frame[tcp + 20 + i] = static_cast<std::uint8_t>(payload[i]);
    return frame;
}

bool write_packet(pcap_dumper_t* dumper, const std::vector<std::uint8_t>& frame,
                  long seconds) {
    pcap_pkthdr header{};
    header.ts.tv_sec = seconds;
    header.ts.tv_usec = 0;
    header.caplen = static_cast<bpf_u_int32>(frame.size());
    header.len = header.caplen;
    pcap_dump(reinterpret_cast<u_char*>(dumper), &header, frame.data());
    return pcap_dump_flush(dumper) == 0;
}

bool check(bool value, const char* expression, int line) {
    if (value) return true;
    std::cerr << "Check failed at line " << line << ": " << expression << '\n';
    return false;
}
#define CHECK(expression) do { if (!check((expression), #expression, __LINE__)) return 1; } while (false)
} // namespace

int main() {
    const auto root = std::filesystem::temp_directory_path() / "wowsniffer_extract_tcp_test";
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    CHECK(!ec);
    std::filesystem::create_directories(root, ec);
    CHECK(!ec);

    const auto input = root / "synthetic.pcap";
    pcap_t* dead = pcap_open_dead(DLT_EN10MB, 65536);
    CHECK(dead != nullptr);
    pcap_dumper_t* dumper = pcap_dump_open(dead, input.string().c_str());
    CHECK(dumper != nullptr);

    constexpr std::uint32_t client_ip = 0x0A000001U;
    constexpr std::uint32_t server_ip = 0x0A000002U;
    constexpr std::uint16_t client_port = 50000;
    constexpr std::uint16_t server_port = 3724;

    CHECK(write_packet(dumper, make_tcp_frame(client_ip, server_ip, client_port, server_port,
                                               1000, 0, 0x02), 1)); // SYN
    CHECK(write_packet(dumper, make_tcp_frame(server_ip, client_ip, server_port, client_port,
                                               7000, 1001, 0x12), 2)); // SYN-ACK
    CHECK(write_packet(dumper, make_tcp_frame(client_ip, server_ip, client_port, server_port,
                                               1001, 7001, 0x18, "client-data"), 3));
    CHECK(write_packet(dumper, make_tcp_frame(server_ip, client_ip, server_port, client_port,
                                               7001, 1012, 0x18, "server-data"), 4));

    pcap_dump_close(dumper);
    pcap_close(dead);

    CHECK(wowsniffer::extract_tcp_streams_from_pcap(input.string()) == 0);
    const auto output = std::filesystem::path(input.string() + ".streams");
    CHECK(std::filesystem::exists(output / "manifest.tsv"));

    std::vector<std::string> stream_contents;
    for (const auto& entry : std::filesystem::directory_iterator(output)) {
        if (entry.path().extension() != ".bin") continue;
        std::ifstream stream(entry.path(), std::ios::binary);
        CHECK(static_cast<bool>(stream));
        stream_contents.emplace_back(std::istreambuf_iterator<char>(stream),
                                     std::istreambuf_iterator<char>());
    }
    CHECK(stream_contents.size() == 2);
    bool found_client = false;
    bool found_server = false;
    for (const auto& bytes : stream_contents) {
        if (bytes == "client-data") found_client = true;
        if (bytes == "server-data") found_server = true;
    }
    CHECK(found_client);
    CHECK(found_server);

    std::ifstream manifest(output / "manifest.tsv");
    const std::string manifest_text((std::istreambuf_iterator<char>(manifest)),
                                    std::istreambuf_iterator<char>());
    CHECK(manifest_text.find("initiator-to-peer") != std::string::npos);
    CHECK(manifest_text.find("peer-to-initiator") != std::string::npos);

    std::filesystem::remove_all(root, ec);
    CHECK(!ec);
    return 0;
}
