# WoWSniffer

A Windows-focused, passive World of Warcraft network capture and packet-file toolkit.

> **Scope:** capture only traffic from systems and networks you own or are authorized to analyze. This project does not implement credential theft, traffic injection, anti-cheat bypasses, or exploitation.

## Project status

The project currently builds a Windows x64 command-line executable and includes an initial PKT 3.1 writer with a synthetic regression test.

**Not implemented yet:** Npcap capture, TCP stream reassembly, WoW session framing/opcode extraction, and end-to-end validation of generated files with WowPacketParser. The PKT writer is an initial implementation; compatibility is not yet claimed.

## Implemented

- C++20 project and Windows x64 CI build.
- PKT 3.1 header and record serialization.
- Synthetic test for serialized header and record layout.
- GitHub Actions runs CTest before publishing the executable artifact.

## Planned capabilities

- Identify candidate WoW client/server connections.
- Capture packets passively through Npcap.
- Reassemble TCP streams in sequence order.
- Decode transport/session framing for the selected WoW build.
- Write validated .pkt files and test them with WowPacketParser.
- Add regression fixtures that contain no private session data.

## Requirements

- Windows 10/11 x64
- Visual Studio 2022 with C++ workload
- CMake 3.24+

Npcap SDK will be required when the capture backend is implemented.

## Build

```powershell
cmake -S . -B build -A x64 -DBUILD_TESTING=ON
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

The Windows GitHub Actions workflow publishes the executable as the WoWSniffer-windows-x64 artifact after the build and tests pass.

## Repository layout

```text
WoWSniffer/
├── .github/workflows/
├── docs/
├── include/wowsniffer/
├── src/
└── tests/
```

## Privacy

Packet captures can contain account identifiers, character names, chat, and other sensitive data. Review and sanitize captures before sharing them. Do not commit private captures, credentials, or live session data.

## License

License selection is pending. No third-party Ymir source code is included in this project.
