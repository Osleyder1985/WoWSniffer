# Analysis of the supplied Ymir executable and PKT sample

This note records static observations from the two files supplied for this
project. The binary capture and executable are not committed to this repository.

## Supplied executable: ymir_retail(1).exe

- File size: 4,021,760 bytes.
- SHA-256: `cccfbb5a0a5b7fc6af2eb4aed919252fce3fbc99af1e7412e7970a1db7dc1657`
- PE format: Windows PE32+ (64-bit), AMD64.
- Static strings/import metadata include references to `ymir.dll`,
  `SharpPcap.dll`, `PacketDotNet.dll`, and the native `wpcap` API.
- Native capture API names present include `pcap_findalldevs`,
  `pcap_create`, `pcap_activate`, `pcap_dispatch`, `pcap_compile`,
  `pcap_setfilter`, and `pcap_breakloop`.

These are static binary observations. They support the architectural conclusion
that this build uses a managed .NET application with SharpPcap/PacketDotNet and
Npcap/WinPcap-compatible capture APIs. They do not establish the exact runtime
control flow or all filters used by Ymir.

## Supplied capture: Drain Life.pkt

- File size: 676,265 bytes.
- SHA-256: `13853688ff976ab0ca9d0d82e65a30384c6ab672d85a2409d78f29b2c4bef24f`
- Magic: `PKT`
- PKT version: `0x0301` (3.1)
- Sniffer ID: `0x15`
- Client build: `67823`
- Locale: `enUS`
- Header start time: Unix `1780901772` (2026-06-08 06:56:12 UTC)
- Header start tick count: `0`
- Header optional-data length: `6`
- Header optional data: `03 01 C0 C7 FF FF`
  - Ymir sniffer version bytes: `03 01` (version 1.3)
  - UTC offset field: signed little-endian `-14400` seconds

The file contains 1,835 complete packet records and no trailing or truncated
record according to the PKT 3.1 record framing used in this inspection.

| Observation | Value |
|---|---:|
| Server-to-client records (`SMSG`) | 1,552 |
| Client-to-server records (`CMSG`) | 283 |
| Connection index 0 | 464 |
| Connection index 1 | 1,371 |
| Distinct opcode values | 277 |
| Optional-data length per record | 9 bytes |

Every packet record has 9 optional bytes. The first 8 bytes decode as a
little-endian IEEE-754 double representing Unix time in milliseconds; the
ninth byte is the comment-length field. It is zero in the inspected records.

All records use the `SMSG` or `CMSG` direction markers, and all payload lengths
are internally consistent with the file boundaries. No packet payload bytes,
session secrets, or character-identifying content are reproduced here.

## Consequences for WoWSniffer

1. Implement the PKT 3.1 header with Ymir sniffer ID `0x15` and versioned
   optional header data. For this sample, the metadata is version 1.3 plus a
   signed UTC offset.
2. Emit one record per reconstructed WoW message, not per TCP segment.
3. For each record preserve direction marker, connection index, tick count,
   9-byte Ymir optional data, 32-bit opcode, and payload.
4. Use the double timestamp in milliseconds in the per-record optional data.
   The tick count is a separate field and must not be substituted for the
   timestamp.
5. Support multiple connection indices in one output file.
6. Build a non-sensitive fixture by retaining the header/record framing while
   replacing payloads and session-related material with synthetic data. Do not
   commit the original capture.

## Limits

This is a structural inspection, not a full protocol decode. It does not
identify the meaning of the opcodes or prove that the capture contains only
one gameplay session. It also does not prove that every Ymir build uses
identical optional metadata. The original sample should be used locally for
regression testing and not published.
