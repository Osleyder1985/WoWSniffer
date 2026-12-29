# WoWSniffer

A Windows-focused, passive World of Warcraft Retail network capture and packet-file toolkit.

> **Supported client:** World of Warcraft Retail **12.1.7.71586** (build 71586) only. Other client builds are intentionally unsupported.
>
> **Authorization:** capture only traffic from systems and networks you own or are authorized to analyze. This project does not implement credential theft, traffic injection, anti-cheat bypasses, or exploitation.

## Project status

The project builds a Windows x64 command-line executable. It includes an initial PKT 3.1 record writer and an optional Npcap backend that lists capture interfaces, saves raw frames to PCAP, and feeds live IPv4/TCP frames through the parser and bidirectional connection tracker.

**Not implemented yet:** Retail 12.1.7.71586-specific header decryption/framing, opcode extraction from live traffic, conversion from captured traffic to PKT records, and end-to-end validation of generated PKT files with WowPacketParser. PCAP capture is not PKT capture.

## Implemented

- A single supported-client profile: Retail 12.1.7.71586 (build 71586), mapped to WowPacketParser opcode-dictionary baseline 71138. This is version-selection metadata, not yet a live Retail decoder. See [Retail 12.1.7.71586 research](docs/retail-12.1.7.71586.md).
- Incremental recognizer and bounded per-flow tracker for the two direction-specific V2 connection-preface markers in the public TrinityCore reference. A separate bounded TrinityCore-reference frame-envelope assembler also reconstructs length/tag/body records without claiming Retail production compatibility. The TCP tracker exposes a stable connection-generation ID and the initial-SYN direction when known, allowing independent client/server preface state without leaking state across reused TCP tuples; bytes after a matched marker are surfaced for the next stage. The optional live capture reports preface diagnostics and post-preface byte counts. This validates only the clear-text reference marker, not production-service compatibility or packet decryption. Research notes on the reference encrypted header, per-connection state, compression, and why WPP input parsing is not live capture decoding: [world-socket protocol research](docs/retail-world-socket-protocol-research.md).
- Isolated Windows CNG AES-256-GCM authenticated-decryption primitive with a known-answer test and invalid-tag rejection test. It is not wired into the Retail capture pipeline and does not derive or log session keys.\n- C++20 project and Windows x64 CI build.
- Initial PKT 3.1 header and record serialization with a synthetic regression test.
- Optional Npcap live capture: enumerate interfaces, apply a user-supplied BPF filter, and write raw frames to PCAP.
- Initial unit-tested TCP byte-stream reassembler for a single direction of a connection.
- IPv4/TCP segment parser for Ethernet (including VLAN), raw IPv4, and BSD loopback PCAP link types.
- Bidirectional IPv4 TCP connection tracking integrated into the optional live Npcap capture loop, with idle expiry, RST/FIN cleanup, a 4096-flow default cap, and lifecycle counters.
- Incremental bounded frame assembler with a pluggable build-specific header decoder; synthetic tests cover split and coalesced frames.
- GitHub Actions downloads the official Npcap SDK, compiles the Npcap-enabled Windows x64 executable, runs CTest, and publishes the resulting executable as `WoWSniffer-windows-x64-npcap`.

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

Install the Npcap runtime and SDK. Set `NPCAP_SDK` to the SDK directory containing `Include` and `Lib\\x64`, then:

```powershell
cmake -S . -B build-npcap -A x64 -DBUILD_TESTING=ON -DWOWSNIFFER_WITH_NPCAP=ON
cmake --build build-npcap --config Release --parallel
```

List interfaces:

```powershell
.\\build-npcap\\Release\\WoWSniffer.exe --list-interfaces
```

Analyze an existing PCAP file (this reports TCP reassembly and V2 preface diagnostics; it does not decrypt or export PKT):

```powershell
.\\build-npcap\\Release\\WoWSniffer.exe --analyze-pcap session.pcap
```

Capture to a PCAP file (replace the interface name with one shown above):

```powershell
.\\build-npcap\\Release\\WoWSniffer.exe --capture "\\Device\\NPF_{INTERFACE-GUID}" --output session.pcap --filter "tcp"
```

Press Ctrl+C to stop and flush the capture. Use a narrower BPF filter when you know the relevant ports or hosts. The backend opens interfaces in non-promiscuous mode by default. Capturing broad TCP traffic can still collect unrelated and sensitive data. The CI artifact is compiled against the Npcap SDK; the Npcap runtime/driver must still be installed on the machine where live capture is used.

## Next protocol stage

The capture backend writes PCAP while simultaneously parsing supported IPv4/TCP frames and tracking each connection in both directions. The same TCP reassembly and V2 preface diagnostics are available for offline PCAP analysis through `--analyze-pcap`. Post-preface bytes are counted but are not yet passed into a build-specific header/crypto decoder or written to PKT. The generic frame assembler is a tested boundary only; it does not decode real WoW Retail traffic. An isolated AES-256-GCM primitive and a separately tested TrinityCore-reference directional nonce sequence and an isolated authenticated packet decryptor are available for protocol research. The decryptor supports the reference's 12-byte GCM tag but remains disconnected from Retail capture. Neither is wired into Retail capture, and neither establishes that the target Retail build uses the reference envelope or cipher parameters. IPv6, IP fragment reassembly, permanent-gap reporting, build-specific WoW header decryption/opcodes, and PCAP-to-PKT conversion remain future stages. See [TCP reassembly design](docs/tcp-reassembly.md), [TCP packet parser](docs/tcp-packet-parser.md), and [TCP connection tracking](docs/tcp-connection-tracking.md).

## Privacy

Packet captures can contain account identifiers, character names, chat, and other sensitive data. Review and sanitize captures before sharing them. Do not commit private captures, credentials, or live session data.

## License

License selection is pending. No third-party Ymir source code is included in this project.


The isolated TrinityCore V2 key-derivation helper requires an externally supplied 40-byte session key and the two challenges; it cannot recover the secret from a passive PCAP. It is not enabled for Retail 12.1.7.71586.


An isolated TrinityCore V2 authentication-state tracker models the transition from authentication to awaiting the encryption ACK and then encrypted traffic. It requires the caller to identify the ACK; it does not parse or infer Retail handshake packets.
