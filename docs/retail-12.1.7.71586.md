# Retail 12.1.7.71586 support research

Research date: 2026-12-31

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


## Cross-check against the exact-build TrinityCore branch (2026-12-31)

A fresh source inspection was performed against the current public TrinityCore master snapshot (commit `535d5bac12dbed762b6d600932492b3072443713`). The TrinityCore repository identifies master as Retail build `12.1.7.71586`; its WorldSocket implementation and opcode enum were inspected directly.

### Opcode dictionary cross-check

The current WowPacketParser source defines build `71586` and `Opcodes.GetOpcodeDefiningBuild()` explicitly maps it to `V12_1_7_71138`. The current TrinityCore `src/server/game/Server/Protocol/Opcodes.h` enum was compared programmatically with WPP's `V12_1_7_71138/Opcodes.cs` dictionary:

- WPP entries: **2,467**
- TrinityCore enum entries: **2,467**
- Matching names: **2,467**
- Numeric-value mismatches: **0**
- Entries present on only one side: **0**

This is strong evidence that the 71138 WPP opcode baseline matches the current 71586 TrinityCore opcode enum. It validates opcode names and numeric identifiers only; it does not validate every packet payload structure or the official Blizzard production service.

### Transport details visible in TrinityCore's current WorldSocket

The current reference implementation provides these concrete details:

- Before normal world-packet processing, the socket exchanges direction-specific clear-text V2 connection initializers. The client-to-server marker is `WORLD OF WARCRAFT CONNECTION - CLIENT TO SERVER - V2\\n`; the server-to-client marker is `WORLD OF WARCRAFT CONNECTION - SERVER TO CLIENT - V2\\n`.
- The packed base packet header is 16 bytes: a 32-bit size followed by a 12-byte authentication tag. The incoming header extends it by a 32-bit encrypted opcode, so the initial incoming header read is 20 bytes.
- After header validation, the implementation decrypts/authenticates the packet body and only then interprets the 32-bit opcode. Therefore the encrypted opcode is part of the protected body, not a readable opcode field in a passive encrypted capture.
- The reference switches to packet cryptography only after the client sends `CMSG_ENTER_ENCRYPTED_MODE_ACK`. The cryptographic class keeps separate client and server counters and direction-specific nonce magic values.
- The server compresses sufficiently large outgoing packets (threshold `0x400`) before encryption, using a compressed-packet wrapper containing uncompressed size and Adler checksums.
- The normal authentication path derives a session key from account-side secret material and challenges, then derives the 32-byte packet-encryption key. The continued-session path retrieves an existing server-side session key. The two visible challenges in a PCAP are not enough to recreate the secret session key.

These observations are taken from TrinityCore's current `WorldSocket.cpp`, `WorldSocket.h`, `WorldPacketCrypt.cpp`, and `Opcodes.h`. They are reference-server implementation facts, not independent proof that Blizzard's production endpoints use every detail unchanged. The project must retain this distinction until validated with authorized, build-matched Retail traffic or another authoritative specification.

### Immediate engineering consequence

We can now treat the WPP 71138 opcode map as a verified name/value baseline for the 71586 target and focus protocol work on the remaining unknowns: prove the production initializer/framing against a real capture, identify how the session key can be supplied through a legitimate authorized source, validate directional authenticated decryption and compression on known test vectors, and then pass decoded opcode/payload records into the PKT writer. Do not attempt to infer or brute-force account/session secrets from a passive capture.

References:
- https://github.com/TrinityCore/TrinityCore/tree/master/src/server/game/Server
- https://github.com/TrinityCore/TrinityCore/blob/master/src/server/game/Server/WorldSocket.cpp
- https://github.com/TrinityCore/TrinityCore/blob/master/src/server/game/Server/WorldSocket.h
- https://github.com/TrinityCore/TrinityCore/blob/master/src/common/Cryptography/Authentication/WorldPacketCrypt.cpp
- https://github.com/TrinityCore/TrinityCore/blob/master/src/server/game/Server/Protocol/Opcodes.h
- https://github.com/TrinityCore/WowPacketParser/blob/master/WowPacketParser/Enums/Version/Opcodes.cs
- https://github.com/TrinityCore/WowPacketParser/blob/master/WowPacketParser/Enums/Version/V12_1_7_71138/Opcodes.cs
