# WoWSniffer

A Windows-focused, passive World of Warcraft network capture and packet-file toolkit.

> **Scope:** capture only traffic from systems and networks you own or are authorized to analyze. This project does not implement credential theft, traffic injection, anti-cheat bypasses, or exploitation.

## Project status

The project builds a Windows x64 command-line executable. It includes an initial PKT 3.1 record writer and an optional Npcap backend that lists capture interfaces and saves raw captured frames to standard PCAP files.

**Not implemented yet:** TCP stream reassembly, WoW session framing/opcode extraction, conversion from captured traffic to PKT records, and end-to-end validation of generated PKT files with WowPacketParser. PCAP capture is not PKT capture.

## Implemented

- C++20 project and Windows x64 CI build.
- Initial PKT 3.1 header and record serialization with a synthetic regression test.
- Optional Npcap live capture: enumerate interfaces, apply a user-supplied BPF filter, and write raw frames to PCAP.
- GitHub Actions runs CTest before publishing the default Windows executable.

## Requirements

- Windows 10/11 x64
- Visual Studio 2022 with C++ workload
- CMake 3.24+
- Npcap runtime and Npcap SDK for live capture

## Build without Npcap

This produces the base executable and PKT writer test:

```powershell
cmake -S . -B build -A x64 -DBUILD_TESTING=ON
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

## Build with Npcap

Install the Npcap runtime and SDK. Set `NPCAP_SDK` to the SDK directory containing `Include` and `Lib\x64`, then:

```powershell
cmake -S . -B build-npcap -A x64 -DBUILD_TESTING=ON -DWOWSNIFFER_WITH_NPCAP=ON
cmake --build build-npcap --config Release --parallel
```

List interfaces:

```powershell
.\build-npcap\Release\WoWSniffer.exe --list-interfaces
```

Capture to a PCAP file (replace the interface name with one shown above):

```powershell
.\build-npcap\Release\WoWSniffer.exe --capture "\Device\NPF_{INTERFACE-GUID}" --output session.pcap --filter "tcp"
```

Press Ctrl+C to stop and flush the capture. Use a narrower BPF filter when you know the relevant ports or hosts. Capturing all TCP traffic can collect unrelated and sensitive data.

## Next protocol stage

The capture backend deliberately writes PCAP, not PKT. The next implementation stage is a tested TCP stream reassembler that handles sequence numbers, retransmissions, out-of-order segments, and multiple concurrent connections. Only after that should WoW framing/opcodes be decoded and emitted through the PKT writer.

## Privacy

Packet captures can contain account identifiers, character names, chat, and other sensitive data. Review and sanitize captures before sharing them. Do not commit private captures, credentials, or live session data.

## License

License selection is pending. No third-party Ymir source code is included in this project.
