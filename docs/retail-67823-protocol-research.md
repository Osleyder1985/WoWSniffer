# Retail build 67823 protocol research

## Confirmed facts

- The supplied Ymir PKT sample identifies client build **67823**.
- Public build references identify 67823 as a **Retail 12.0.5** build (the June 2026 hotfix build).
- The current TrinityCore WowPacketParser source tree contains version modules for 12.0.0 build 65390 and 12.1.0 build 69214, but no module named for 12.0.5 build 67823. This does not prove that every packet is unsupported; it means an exact build module has not been located in the checked tree.
- WowPacketParser's PKT reader documents the PKT 3.1 file framing. For Ymir sniffer IDs 0x15/0x16, it reads a per-record 8-byte IEEE-754 Unix-milliseconds timestamp followed by a comment-length byte (and optional comment data). It reads the packet direction marker, connection index, tick count, additional-data length, packet length, opcode, and payload.
- The supplied sample's header and record metadata match that Ymir 1.3 layout. The existing WoWSniffer writer emits this framing.

## What is not established

- The supplied `.pkt` is already a packet-level capture. It does not preserve the original TCP segmentation or prove the exact on-wire Retail framing and encryption state.
- The sample's zero-filled 40-byte session-key field is not evidence that the live protocol is unencrypted, nor does it identify how Ymir obtained or processed packet data.
- A legacy WoW header algorithm (including RC4-based descriptions for older protocol generations) must not be assumed to apply to Retail 12.0.5.
- No build-67823-specific world-header decoder, opcode extraction, or decryption implementation is currently present in WoWSniffer.
- PKT serialization tests are synthetic. They do not yet constitute an end-to-end WowPacketParser validation of a file produced by WoWSniffer.

## Engineering decision

Keep the network layer separated into:
1. passive TCP capture and per-direction stream reconstruction;
2. a build- and direction-specific transport/header decoder;
3. frame extraction into opcode and payload;
4. PKT 3.1 serialization.

Do not connect the generic frame assembler to a guessed Retail decoder. The decoder must be supported by a build-matched protocol reference or a controlled, authorized PCAP/PKT comparison that establishes packet boundaries and direction-specific state.

## References checked

- WowPacketParser source: https://github.com/TrinityCore/WowPacketParser
- WowPacketParser PKT reader: https://github.com/TrinityCore/WowPacketParser/blob/master/WowPacketParser/Loading/BinaryPacketReader.cs
- Public client build list: https://warcraft.wiki.gg/wiki/Public_client_builds
- SimulationCraft build report identifying Retail 12.0.5.67823: https://eww.simulationcraft.org/reports/archive_html/2026-06-16T07%3A39%3A58%2B00%3A00_PR_Raid.html.gz
