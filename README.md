# WoWSniffer

A Windows-focused, passive World of Warcraft Retail network capture and packet-file toolkit.

> **Supported client:** World of Warcraft Retail **12.1.7.71586** (build 71586) only. Other client builds are intentionally unsupported.
>
> **Authorization:** capture only traffic from systems and networks you own or are authorized to analyze. This project does not implement credential theft, traffic injection, anti-cheat bypasses, or exploitation.

## Project status

The Windows x64 Npcap executable detects `_retail_\\Wow.exe` and accepts only file-version metadata matching `12.1.7.71586`. Once the exact client process is detected, it opens capture workers on the available Npcap interfaces before waiting for TCP connections. Each worker refreshes the process-owned IPv4/TCP connection table every 100 ms, removes tuples no longer owned by the process, and writes only frames matching currently active endpoint pairs assigned to that interface. The early start is intended to reduce missed connection-start packets, but the first SYN is not guaranteed until validated in a live session. IPv6 and UDP are not supported.

**Not implemented yet:** Retail 12.1.7.71586-specific header decryption/framing, opcode extraction from live traffic, conversion from captured traffic to PKT records, and end-to-end validation of generated PKT files with WowPacketParser. PCAP capture is not PKT capture.

## Implemented

- A single supported-client profile: Retail 12.1.7.71586 (build 71586), mapped to WowPacketParser opcode-dictionary baseline 71138. This is version-selection metadata, not yet a live Retail decoder. See [Retail 12.1.7.71586 research](docs/retail-12.1.7.71586.md).
- Incremental recognizer and bounded per-flow tracker for the two direction-specific V2 connection-preface markers in the public TrinityCore reference. A separate bounded TrinityCore-reference frame-envelope assembler also reconstructs length/tag/body records without claiming Retail production compatibility. The TCP tracker exposes a stable connection-generation ID and the initial-SYN direction when known, allowing independent client/server preface state without leaking state across reused TCP tuples; bytes after a matched marker are surfaced for the next stage. The optional live capture reports reference-marker diagnostics and post-marker byte counts. This validates only the clear-text reference marker, not production-service compatibility or packet decryption. Research notes on the reference encrypted header, per-connection state, compression, and why WPP input parsing is not live capture decoding: [world-socket protocol research](docs/retail-world-socket-protocol-research.md).
- Isolated Windows CNG AES-256-GCM authenticated-decryption primitive with a known-answer test and invalid-tag rejection test. It is not wired into the Retail capture pipeline and does not derive or log session keys.
- C++20 project and Windows x64 CI build.
- Initial PKT 3.1 header and record serialization with a synthetic regression test.
- Optional Npcap live capture: enumerate interfaces, apply a user-supplied BPF filter, and write raw frames to PCAP.
- Initial unit-tested TCP byte-stream reassembler for a single direction of a connection.
- IPv4/TCP segment parser for Ethernet (including VLAN), raw IPv4, and BSD loopback PCAP link types.
- Bidirectional IPv4 TCP connection tracking integrated into the optional live Npcap capture loop, with idle expiry, RST/FIN cleanup, a 4096-flow default cap, and lifecycle counters.
- Incremental bounded frame assembler with a pluggable build-specific header decoder; synthetic tests cover split and coalesced frames.
- GitHub Actions downloads the official Npcap SDK, compiles the Npcap-enabled Windows x64 interactive console executable, and runs CTest. Release builds are published in GitHub Releases.

## Requirements

- Windows 10/11 x64
- Visual Studio 2022 with C++ workload
- CMake 3.24+
- Npcap runtime and Npcap SDK for live capture

## Run the application

1. Install the Npcap runtime (the packet-capture driver).
2. Download `WoWSniffer.exe` from the repository's [Releases](https://github.com/Osleyder1985/WoWSniffer/releases) page.
3. Double-click `WoWSniffer.exe`.
4. The program waits for the exact Retail build, then starts capturing automatically. Press ENTER to stop and close the PCAP files. If the game is closed and reopened, or WoWSniffer is run again, each capture uses a new `-session-N` PCAP filename when the base filename already exists, so earlier captures are not overwritten.

The Windows build is compiled against the Npcap SDK; the Npcap runtime/driver must also be installed on the computer. If Windows reports a permissions error, run the application with the permissions required by the local Npcap installation.

No interface selection or menu navigation is required for automatic capture. The program starts one capture worker per enumerated Npcap interface; unrelated frames are filtered before they are written to the output PCAP. PCAP capture is not PKT capture, and the current version does not claim to decrypt or decode live Retail packets.

## Next protocol stage

The capture backend monitors the process-owned IPv4/TCP endpoint table while capturing and retains newly discovered connection tuples, then parses matching frames and tracks each connection in both directions. The same TCP reassembly and V2 reference-marker diagnostics are available for offline PCAP analysis. Run `WoWSniffer.exe --extract capture.pcap` to create a `capture.pcap.streams` directory containing one `.bin` file per reconstructed TCP direction plus a `manifest.tsv`. The exporter writes only contiguous bytes emitted by the TCP reassembler; it does not bridge missing sequence ranges, and bytes still buffered behind an unresolved gap are omitted. These files are raw reconstructed TCP streams, not decoded WoW packets or PKT records. Run `WoWSniffer.exe --analyze capture.pcap` to create `capture.pcap.analysis.txt`, which lists directional endpoint pairs, segment and payload counts, TCP control flags, cumulative ACK advancement, repeated ACK-only segments, advertised receive-window values (including a captured Window Scale option), overlapping/retransmitted payload bytes, observed payload sequence ranges, unresolved sequence gaps at end-of-file, and completed TCP three-way-handshake timing when all handshake legs are present. Gaps are diagnostic observations, not proof of packet loss, because capture may start late or omit packets. Post-preface bytes are counted but are not yet passed into a build-specific header/crypto decoder or written to PKT. The generic frame assembler is a tested boundary only; it does not decode real WoW Retail traffic. An isolated AES-256-GCM primitive and a separately tested TrinityCore-reference directional nonce sequence and an isolated authenticated packet decryptor are available for protocol research. The decryptor supports the reference's 12-byte GCM tag but remains disconnected from Retail capture. Neither is wired into Retail capture, and neither establishes that the target Retail build uses the reference envelope or cipher parameters. IPv6, IP fragment reassembly, permanent-gap reporting, build-specific WoW header decryption/opcodes, and PCAP-to-PKT conversion remain future stages. See [TCP reassembly design](docs/tcp-reassembly.md), [TCP packet parser](docs/tcp-packet-parser.md), and [TCP connection tracking](docs/tcp-connection-tracking.md).

## Privacy

Packet captures can contain account identifiers, character names, chat, and other sensitive data. Review and sanitize captures before sharing them. Do not commit private captures, credentials, or live session data.

## License

License selection is pending. No third-party Ymir source code is included in this project.


The isolated TrinityCore V2 key-derivation helper requires an externally supplied 40-byte session key and the two challenges; it cannot recover the secret from a passive PCAP. It is not enabled for Retail 12.1.7.71586.


An isolated TrinityCore V2 authentication-state tracker models the transition from authentication to awaiting the encryption ACK and then encrypted traffic. It requires the caller to identify the ACK; it does not parse or infer Retail handshake packets.
