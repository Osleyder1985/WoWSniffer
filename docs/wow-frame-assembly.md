# WoW stream frame assembly boundary

The TCP tracker currently emits contiguous byte chunks. This layer accumulates
those bytes and emits complete application frames only when a version-specific
header decoder can provide an opcode, header length, and payload length.

This is intentionally **not** a WoW Retail header implementation. Header
encryption, direction-specific header layouts, authentication transitions,
and build-specific opcode widths must be implemented by a protocol profile.
The test uses a tiny synthetic header solely to validate buffering, split
frames, multiple frames per append, invalid input, and memory bounds.

Do not use the synthetic test decoder against live WoW traffic. The target
sample previously inspected identifies client build 67823; a matching
protocol/crypto profile and an authorized session-key source are still needed
before opcodes can be decoded or PKT records emitted.
