# PKT format notes (WowPacketParser compatibility)

This document records the on-disk layout expected by the current TrinityCore
WowPacketParser `BinaryPacketReader`. It is a format implementation target,
not a claim that WoWSniffer writes compatible files yet.

Reference implementation:
- https://github.com/TrinityCore/WowPacketParser
- `WowPacketParser/Loading/BinaryPacketReader.cs`
- License of WowPacketParser: GPL-3.0. WoWSniffer does not copy its source code.

## Header: PKT 3.1

All integer fields are little-endian.

| Field | Size | Meaning |
|---|---:|---|
| Magic | 3 | ASCII `PKT` |
| Version | 2 | `0x0301` |
| Sniffer ID | 1 | Ymir IDs observed by WPP: `0x15` or `0x16` |
| Client build | 4 | Unsigned build number |
| Locale | 4 | Four ASCII bytes |
| Session key | 40 | Header field consumed by WPP |
| Start time | 4 | Unix timestamp in seconds |
| Start tick count | 4 | Tick-count baseline |
| Additional length | 4 | Number of following optional-header bytes |
| Additional data | variable | Ymir metadata; WPP reads a 16-bit sniffer version and, from version 1.3, a UTC offset |

The exact Ymir metadata must be checked against captures from the target Ymir
version before writing production files.

## Packet record: PKT 3.1

| Field | Size | Meaning |
|---|---:|---|
| Direction marker | 4 | ASCII marker interpreted as a little-endian uint32 |
| Connection index | 4 | Session/connection index |
| Tick count | 4 | Relative to the header start tick count |
| Additional length | 4 | Number of optional bytes before opcode |
| Payload length | 4 | Opcode plus packet payload |
| Additional data | variable | For Ymir, begins with an IEEE-754 double: Unix time in milliseconds |
| Opcode | 4 | Signed 32-bit opcode |
| Payload | variable | `Payload length - 4` bytes |

Direction markers recognized by WPP:
- `SMSG`: server to client
- `CMSG`: client to server
- `SBN_`: Battle.net server to client
- Other marker: Battle.net client to server

Ymir optional packet data is versioned. WPP reads a UTF-8 comment prefixed by
one byte of length when sniffer version is at least 1.1. Version 1.2 adds
typed optional records; type `0x50` carries phasing metadata.

## Implementation rules

1. Do not treat TCP segments as WoW packet records. TCP must be reassembled in
   sequence order before protocol framing.
2. Preserve direction, connection index, timestamp, opcode, and payload.
3. Keep timestamps in UTC internally. Apply local-time presentation only when
   displaying them.
4. Reject truncated or implausible lengths; never silently emit partial records.
5. Do not write a `.pkt` file until a fixture produced by WoWSniffer is parsed
   successfully by the matching WowPacketParser version.
6. Validate the complete header and at least two records against a known-good
   Ymir capture. The sample capture is not committed because sniff files may
   contain private session data.

## Current status

Research only. The current WoWSniffer executable is a console scaffold and
does not yet capture packets or write PKT files.
