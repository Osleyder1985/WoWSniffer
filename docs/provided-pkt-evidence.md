# Analysis of the supplied PKT samples

Analysis date: 2026-12-30

## Files examined

Two PKT files previously supplied for this project were inspected as binary PKT 3.1 files:

| File | Client build in PKT header | Records | Server-to-client | Client-to-server | Unique opcodes |
|---|---:|---:|---:|---:|---:|
| `Drain Life.pkt` | 67823 | 1,835 | 1,552 | 283 | 277 |
| `25173.pkt` | 66838 | 16,218 | 13,718 | 2,500 | 337 |

Both files have a 72-byte PKT header, the optional Ymir header extension (sniffer version 1.3 and UTC offset -14400 seconds), and record streams that terminate exactly at end-of-file when parsed using the current PKT 3.1 record layout. No malformed or trailing bytes were observed in this structural check.

## Relevance to Retail 12.1.7.71586

Neither file was recorded from build 71586. They are useful as:

- regression material for validating PKT 3.1 header and record parsing/writing;
- examples of the direction, connection index, timestamp, opcode, and payload fields after a sniffer has already decoded packets;
- historical comparison material for opcode and packet-shape research.

They are **not** evidence for the Retail 12.1.7.71586 live wire header, encryption, compression, or opcode extraction. Their opcodes must not be treated as a target-build opcode table.

## Protocol research boundary

WowPacketParser maps build 71586 to the opcode dictionary baseline build 71138. That mapping identifies the dictionary to use after a packet opcode has been decoded; it does not specify how to extract the opcode from encrypted live TCP traffic.

The public TrinityCore V2 frame and cryptography implementation remains a reference only. No claim is made that its framing, nonce construction, authentication exchange, or key derivation matches Blizzard's production Retail service.

## Next evidence required

To validate a build-specific live decoder, obtain an authorized capture from the exact 12.1.7.71586 client and establish, independently for each TCP direction:

1. the actual stream initializer and direction;
2. the header length and packet-size representation;
3. the encrypted-mode transition and exact authenticated header/body boundaries;
4. the source and lifetime of any session key material;
5. compression flags and decompression rules;
6. opcode and payload boundaries against known in-game actions.

Until those details are established, WoWSniffer must retain the current safe boundary: capture PCAP and reassemble TCP, but do not label opaque stream bytes as decoded Retail packets or write them as PKT records.
