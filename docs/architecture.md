# Architecture and implementation plan

## Data path

1. **Connection discovery** — identify candidate client/server flows without modifying traffic.
2. **Capture backend** — receive raw frames through Npcap and apply a narrow capture filter.
3. **Flow reconstruction** — separate directions and reconstruct TCP byte streams while handling retransmissions and out-of-order segments.
4. **WoW framing** — identify build-specific message boundaries and encryption/session framing using verified protocol references.
5. **Capture model** — retain timestamp, direction, opcode where known, and payload bytes.
6. **PKT writer** — serialize only after the target format has been confirmed against WowPacketParser source and fixtures.
7. **Validation** — run parser-based tests against known-good captures and compare packet counts and metadata.

## Engineering rules

- Keep capture, TCP reconstruction, protocol decoding, and file serialization as separate modules.
- Never assume one packet equals one TCP segment.
- Do not claim .pkt compatibility until verified for a specific format/version.
- Keep sample captures out of Git unless they are redistributable and sanitized.
- Record the exact WoW build and parser revision used for each compatibility test.

## Milestones

- [x] Repository and CMake C++20 scaffold.
- [ ] First Windows build artifact via GitHub Actions.
- [ ] Npcap adapter enumeration and passive capture.
- [ ] TCP stream reconstruction tests.
- [ ] WoW build-aware framing.
- [ ] Validated .pkt writer and WowPacketParser integration.
