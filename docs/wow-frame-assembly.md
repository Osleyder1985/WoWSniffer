# WoW stream frame assembly boundary

The TCP tracker emits contiguous byte chunks. The frame assembler accumulates
those bytes and emits complete application frames only when a version-specific
header decoder can provide an opcode, header length, and payload length.

This is intentionally **not** a WoW Retail 12.1.7.71586 header implementation.
Header encryption, direction-specific header layouts, authentication
transitions, and build-specific opcode widths must be implemented by a
protocol profile proven against an authorized capture of that exact client
build.

## TrinityCore reference initializer

The current `RetailConnectionPreface` helper recognizes the clear-text V2
initializer strings used by the public TrinityCore reference implementation.
That check is a reference diagnostic only. A match does **not** establish that
production Retail uses the same initializer, encryption handshake, frame
layout, or key derivation. The capture diagnostics now label these matches as
TrinityCore reference markers to avoid conflating them with verified Retail
traffic.

## Tests

The frame assembler test uses a tiny synthetic header solely to validate
buffering, split frames, multiple frames per append, invalid input, and memory
bounds. Do not use that synthetic test decoder against live WoW traffic.

The supplied historical PKT samples identify builds 67823 and 66838, not
71586. They can help regression-test the PKT reader/writer but cannot validate
the target build's wire protocol. Before opcodes can be decoded or PKT records
emitted from a live target session, obtain an authorized capture of build
71586 and validate the protocol profile and an authorized session-key source.
