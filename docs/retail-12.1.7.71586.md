# Retail 12.1.7.71586 support research

Research date: 2026-12-29

## Product scope

WoWSniffer targets **World of Warcraft Retail 12.1.7.71586 (build 71586) only**. Older Retail builds, Classic clients, and future builds are outside the supported scope. The application must reject an unrecognized build rather than silently selecting a nearby protocol profile.

## Confirmed build support in TrinityCore/WowPacketParser

The current TrinityCore server repository identifies its master branch as build **12.1.7.71586**. WowPacketParser added this exact build in commit `0061950` on 2026-12-18, titled "Add build 12.1.7.71586".

Sources:
- https://github.com/TrinityCore/TrinityCore
- https://github.com/TrinityCore/WowPacketParser/actions/workflows/gh-build.yml
- https://github.com/TrinityCore/WowPacketParser/blob/master/WowPacketParser/Enums/ClientVersionBuild.cs

## Opcode dictionary selection

WowPacketParser's `ClientVersionBuild.cs` defines `V12_1_7_71586 = 71586`.

Its `Opcodes.GetOpcodeDefiningBuild()` explicitly groups build 71586 with the 12.1.7 builds and returns **V12_1_7_71138**. Therefore, the opcode dictionary baseline for the requested build is:

`WowPacketParser/Enums/Version/V12_1_7_71138/Opcodes.cs`

It is not necessary to invent a 71586-specific opcode table: WPP intentionally reuses the 71138 dictionary for this build.

Source:
- https://github.com/TrinityCore/WowPacketParser/blob/master/WowPacketParser/Enums/Version/Opcodes.cs
- https://github.com/TrinityCore/WowPacketParser/blob/master/WowPacketParser/Enums/Version/V12_1_7_71138/Opcodes.cs

Examples from that dictionary:

| Direction | Symbol | Opcode |
|---|---|---:|
| Client to server | CMSG_AUTH_SESSION | 0x460001 |
| Client to server | CMSG_AUTH_CONTINUED_SESSION | 0x460003 |
| Client to server | CMSG_PING | 0x460006 |
| Server to client | SMSG_AUTH_CHALLENGE | 0x4E0000 |
| Server to client | SMSG_AUTH_RESPONSE | 0x470001 |

These are opcode identifiers in WPP's dictionary. They do not specify the wire-header encoding, frame length, compression, or encryption. WoWSniffer must only emit them after a correct build-specific frame decoder has extracted the opcode from the live stream.

## What is and is not implemented in WoWSniffer

The repository contains one client profile:

- build 71586 -> version 12.1.7 -> WPP opcode baseline 71138.

The build-selection test also verifies that build 67823 and unknown build numbers are rejected. This is an intentional single-version product decision, not an accidental omission.

The profile is metadata and a tested version-selection foundation. It is **not** a live Retail protocol decoder.

Still required before claiming full 12.1.7.71586 sniffing support:

1. identify and implement the correct per-direction Retail stream header/framing;
2. establish any encryption/compression transition and state requirements from reliable, build-matched evidence;
3. decode opcode values and payload boundaries from each direction;
4. feed decoded frames into the PKT 3.1 writer;
5. validate generated files with the matching WowPacketParser build.

The generic TCP capture, reassembly and frame-assembler components do not yet perform these Retail-specific steps. Do not treat a PCAP file as a PKT file or label raw TCP bytes as decoded WoW packets.

## Licensing

WowPacketParser is GPLv3. WoWSniffer's license choice is still pending. This project records version mappings and references but does not copy WowPacketParser implementation code or its opcode table wholesale. Review licensing before incorporating third-party implementation or data beyond factual build mappings.

Source: https://github.com/TrinityCore/WowPacketParser/blob/master/COPYING
