# Retail build 67823: WowPacketParser findings

Research date: 2026-12-29

## 1. Exact build identification in WowPacketParser

The current TrinityCore/WowPacketParser source explicitly defines:

- `V12_0_5_67823 = 67823`
- `V12_0_5_66741 = 66741`
- `V12_0_7_67808 = 67808`

The comment on build 67808 is important: it is a background-download-only build and must not be used in `AddedInVersion` checks because its numeric value is lower than the actual 12.0.5 build 67823.

The opcode selector `Opcodes.GetOpcodeDefiningBuild` maps build **67823** to **V12_0_5_66741**. It maps build 67808 separately to V12_0_7_67808. Therefore, for our supplied client build 67823, the correct opcode dictionary in this repository is `WowPacketParser/Enums/Version/V12_0_5_66741/Opcodes.cs`, not the V12_0_7 dictionary.

This corrects the earlier preliminary assumption that 67808 was the closest usable opcode baseline for build 67823.

Sources:
- https://github.com/TrinityCore/WowPacketParser/blob/master/WowPacketParser/Enums/ClientVersionBuild.cs
- https://github.com/TrinityCore/WowPacketParser/blob/master/WowPacketParser/Enums/Version/Opcodes.cs
- https://github.com/TrinityCore/WowPacketParser/blob/master/WowPacketParser/Enums/Version/V12_0_5_66741/Opcodes.cs
- https://github.com/TrinityCore/WowPacketParser/blob/master/WowPacketParser/Enums/Version/V12_0_7_67808/Opcodes.cs

## 2. What the 12.0.5 opcode dictionary gives us

The V12_0_5_66741 file contains separate opcode maps for client-to-server and server-to-client traffic. Examples from the source:

| Direction | Symbol | Opcode value |
|---|---|---:|
| Client to server | CMSG_AUTH_SESSION | 0x410001 |
| Client to server | CMSG_AUTH_CONTINUED_SESSION | 0x410003 |
| Client to server | CMSG_PING | 0x410006 |
| Client to server | CMSG_MOVE_START_FORWARD | 0x3E0000 |
| Server to client | SMSG_AUTH_CHALLENGE | 0x490000 |
| Server to client | SMSG_AUTH_RESPONSE | 0x420001 |
| Server to client | SMSG_PONG | 0x490009 |

These are WPP's build-specific opcode identifiers. They are not by themselves a specification of the on-wire frame header, byte order, compression, or encryption. WoWSniffer must not write these identifiers into PKT until it has correctly extracted the opcode from a decoded packet frame.

## 3. Important limitation: opcode data is not a live protocol decoder

The current repository tree contains only one version-specific parser project under the V12 family:

- `WowPacketParserModule.V12_0_0_65390`

It does **not** contain separate parser projects for V12_0_5_66741 or V12_0_7_67808. The repository does contain their version definitions and opcode dictionaries. Shared parser handlers may still process packets where their layouts are compatible, but the existence of an opcode map must not be mistaken for complete packet-structure coverage for build 67823.

The main `BinaryPacketReader` consumes already-framed `.pkt` records (and the parser also supports `.bin`). It reads the direction, connection index, timestamps/metadata, opcode and payload from those records. It is not a raw TCP capture engine and does not establish how to decrypt or frame live Retail TCP streams.

Source:
- https://github.com/TrinityCore/WowPacketParser/blob/master/WowPacketParser/Loading/BinaryPacketReader.cs
- https://github.com/TrinityCore/WowPacketParser/tree/master/WowPacketParserModule.V12_0_0_65390

## 4. Confirmed PKT 3.1 / Ymir record details

The `BinaryPacketReader` source confirms that PKT 3.1 includes:

- magic `PKT`, version `0x0301`;
- sniffer ID, client build, locale, 40-byte session-key field;
- start time, start tick count and additional header data;
- per-record direction marker (`SMSG` / `CMSG`), connection index, tick count, additional-data length and packet length;
- a 32-bit opcode followed by packet payload.

For Ymir sniffer IDs `0x15` and `0x16`, the reader interprets the additional record data as an 8-byte IEEE-754 Unix-millisecond timestamp and, for the applicable Ymir versions, a comment-length byte and optional comment. For Ymir 1.3 it reads the UTC offset from the header's optional data.

This matches the supplied sample's Ymir metadata and the PKT writer currently implemented in WoWSniffer. However, matching the container format does not prove that a generated capture contains correctly decoded Retail frames.

## 5. Engineering consequences for WoWSniffer

Implement and validate these layers independently:

1. passive packet capture and TCP stream reconstruction;
2. Retail 12.0.5 stream framing and direction-specific state;
3. extraction of the build-67823 opcode and payload;
4. PKT 3.1/Ymir serialization;
5. end-to-end opening and parsing of the generated file with WowPacketParser.

Use `V12_0_5_66741/Opcodes.cs` as the correct opcode-name/value reference for build 67823. Do not copy WPP's GPLv3 code into WoWSniffer without a deliberate licensing decision; the opcode data and implementation should be independently integrated with appropriate attribution and legal review.

The supplied `.pkt` sample is already packet-level data. It does not preserve original TCP segmentation and cannot, by itself, establish the exact live Retail stream header or encryption transition. A controlled, authorized PCAP from the same build remains valuable for validating stream boundaries and direction handling.

## 6. Project and licensing notes

WowPacketParser is GPLv3 according to its README. It targets .NET 10.0 and accepts `.pkt` / `.bin` files through its command-line interface or drag-and-drop workflow.

Sources:
- https://github.com/TrinityCore/WowPacketParser
- https://github.com/TrinityCore/WowPacketParser/blob/master/COPYING
