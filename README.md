# WoWSniffer

A Windows-focused, passive World of Warcraft network capture and packet-file toolkit.

> **Scope:** capture only traffic from systems and networks you own or are authorized to analyze. This project does not implement credential theft, traffic injection, anti-cheat bypasses, or exploitation.

## Project status

Early scaffold. Packet capture, protocol framing, and `.pkt` compatibility are **not implemented yet**. Compatibility will only be claimed after validating generated files against the relevant WowPacketParser version and known-good captures.

## Planned capabilities

- Identify candidate WoW client/server connections.
- Capture packets passively through Npcap.
- Preserve timestamps, direction, and packet ordering.
- Decode the transport/session framing needed for the selected WoW build.
- Write a validated `.pkt` file.
- Add regression fixtures and parser compatibility tests.

## Requirements (planned)

- Windows 10/11 x64
- Visual Studio 2022 with C++ workload
- CMake 3.24+
- Npcap SDK (for the capture backend)

## Build

The build system and executable are not available in this initial scaffold. Build instructions will be added with the first compilable capture milestone.

## Repository layout

```text
WoWSniffer/
├── docs/
├── include/wowsniffer/
├── src/
└── tests/
```

## Privacy

Packet captures can contain account identifiers, character names, chat, and other sensitive data. Review and sanitize captures before sharing them. Do not commit private captures, credentials, or live session data.

## License

License selection is pending. No third-party Ymir source code is included in this scaffold.
