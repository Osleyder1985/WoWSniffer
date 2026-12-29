# Retail world-socket protocol research

## Scope and evidence

This note records protocol architecture observations from the public TrinityCore server implementation and WowPacketParser input reader. These projects are useful technical references, but TrinityCore is an open-source server implementation, not proof that every detail matches Blizzard's production infrastructure. No third-party implementation code is copied here.

References:
- [TrinityCore WorldSocket.cpp](https://github.com/TrinityCore/TrinityCore/blob/master/src/server/game/Server/WorldSocket.cpp)
- [TrinityCore WorldSocket.h](https://github.com/TrinityCore/TrinityCore/blob/master/src/server/game/Server/WorldSocket.h)
- [WowPacketParser BinaryPacketReader.cs](https://github.com/TrinityCore/WowPacketParser/blob/master/WowPacketParser/Loading/BinaryPacketReader.cs)
- [Retail 12.1.7.71586 opcode baseline](retail-12.1.7.71586.md)

## Findings

1. **Connection preface exists before normal world packets.** TrinityCore's world-socket initializer expects a direction-specific ASCII connection marker ending in a newline before it starts normal packet processing. This is a separate stage from TCP segmentation and packet framing.

2. **The reference server uses a fixed-size packet header.** Its packed outgoing header contains a 32-bit size and a 12-byte tag. Its incoming header extends that structure with a 32-bit encrypted opcode. The reference implementation validates packet sizes before allocating payload buffers.

3. **The header is not always directly readable from a passive capture.** The reference implementation attempts a header decrypt when the size field is invalid, and decrypts the packet data before reading the opcode. After the encrypted-mode acknowledgement, it initializes per-connection packet cryptography. A sniffer therefore needs the correct per-session cryptographic state to decode protected traffic; TCP reassembly alone is insufficient.

4. **Authentication and encryption are connection-state dependent.** The reference implementation has explicit pre-authentication, waiting-for-encryption-acknowledgement, and authenticated states. A future decoder must model the state transition and maintain independent directional state for each TCP connection. It must not assume that one global cipher state applies to all connections.

5. **Compression is another layer.** The reference server may compress sufficiently large outgoing packets before encryption. Once the payload is decrypted, a decoder may still need to recognize and decompress the relevant packet form before exposing the original opcode and payload.

6. **WowPacketParser consumes packet records, not raw TCP streams.** Its PKT reader parses the PKT header and per-record metadata, then reads the already extracted opcode and payload. It does not provide the missing live TCP framing, connection-state tracking, or Retail session decryption stage.

## Consequences for WoWSniffer

The implementation should be staged as follows:

- Keep TCP capture and bidirectional reassembly independent from the game protocol.
- Maintain connection-scoped protocol state for each direction, beginning with the connection preface and later modeling the authentication/encryption transition.
- Define a versioned packet-header decoder interface; do not hard-code a guessed Retail header format into the generic assembler.
- Keep cryptographic state directional and per connection. Do not log or persist session secrets.
- Decode/decompress only after the relevant framing and cryptographic steps have been positively identified.
- Emit PKT records only after direction, timestamp, opcode, and payload boundaries are known.
- Validate generated files with WowPacketParser; a successful C++ build is not protocol validation.

## Current status

The repository currently has TCP reassembly, TCP connection tracking, a generic bounded frame assembler, PKT serialization, and build metadata for Retail 12.1.7.71586. It implements the reference connection-preface recognizer and per-flow/per-direction preface state. It does **not** yet implement a Retail 12.1.7.71586 wire-header decoder, session cryptography, compression decoding, or PCAP-to-PKT conversion.

Without a representative capture or a separately documented, independently verifiable protocol specification for the target client, those missing details must remain unimplemented rather than be filled with assumptions.

## Implemented preface recognizer

WoWSniffer now contains a bounded, incremental recognizer for the two clear-text V2 initializer markers shown in TrinityCore's public `WorldSocket.cpp`. It keeps the client-to-server and server-to-client markers distinct, accepts split TCP stream delivery, rejects a marker for the wrong direction, and reports how many bytes of the supplied span belong to the preface so a caller can preserve trailing bytes for the next protocol stage. Synthetic unit tests cover these cases.

This component only recognizes the initializer text. It does not prove that the live Blizzard service uses an identical initializer, identify a client build from the marker, decrypt packet headers, derive session keys, or decode opcodes. Those remain separate tasks and must not be inferred from a successful preface match.


## Per-flow preface state

The TCP reassembler now annotates each emitted stream chunk with a stable connection-generation ID and whether it travels in the direction of the initial SYN sender. Direction is explicitly unknown when capture begins mid-stream and the handshake was not observed. The Retail preface tracker uses the ID and direction metadata to maintain separate client-to-server and server-to-client recognizers for each TCP connection, even when a four-tuple is later reused, with a configurable connection cap. It preserves bytes following a successfully matched initializer for a later decoder stage and does not treat unknown direction as a protocol match.

This tracker is wired into the optional Npcap capture loop for diagnostic counters and post-preface byte accounting. The live loop still does not pass those bytes into a build-specific packet-header decoder or PKT writer. It also does not decide whether a flow is a Blizzard game session based on port numbers or endpoint assumptions.


## Reference V2 frame-envelope assembler (not a Retail decoder)

A separate `TrinityCoreV2FrameAssembler` now reconstructs the public TrinityCore V2 reference envelope from an already reassembled TCP stream. It treats the first 16 bytes as a 32-bit little-endian body length followed by a 12-byte opaque tag, then collects exactly the declared body bytes. The client-to-server body is kept opaque (the reference server's incoming packet path places the encrypted opcode in this body); server-to-client and client-to-server streams are kept as separate assembler instances by the caller.

The component is incremental, bounded, rejects invalid/oversized lengths, and has synthetic tests for split headers/bodies, multiple frames, and invalid limits. It deliberately does not decrypt the tag/body, identify opcodes, authenticate a session, or decompress payloads. The ordinary server-to-client size limit follows the reference `Size < 0x10000` check; client-to-server uses the explicit configured cap because the reference has a special large-packet exception.

**Scope warning:** this is a parser for the documented TrinityCore reference envelope only. It is not enabled as the Retail 12.1.7.71586 production decoder and must not be used to claim that Blizzard's live client/server framing has been validated. It is groundwork for testing once a build-matched capture or independent protocol specification is available.

## Reference cryptography findings (TrinityCore only)

The public TrinityCore `WorldPacketCrypt` implementation provides more detail about the reference encrypted envelope:

- Its key type is 32 bytes. The class maintains separate client-to-server decryption and server-to-client encryption contexts, with independent 64-bit packet counters.
- For client-to-server packets, the 12-byte AES IV is formed from the current client counter followed by the 32-bit magic value `0x544E4C43` (serialized in the implementation's native little-endian layout).
- For server-to-client packets, the corresponding magic value is `0x52565253`, using the server counter.
- Normal processing authenticates/decrypts the packet body and returns a separate authentication tag. The receive-header peek path performs a partial decrypt without integrity verification and does not advance the receive counter; the normal receive/send operations advance their respective counters.
- In the reference server's authentication flow, the 32-byte encryption key is derived as the first 32 bytes of an HMAC-SHA512 digest keyed by the session key, over the local challenge, server challenge, and encryption-key seed. The key is initialized only after the encrypted-mode acknowledgement.

These details are useful for designing an isolated, testable crypto interface, but they are **not a validated Retail 12.1.7.71586 specification**. The reference server already possesses the authenticated session key as part of its own login state. A passive capture does not automatically provide that key, and WoWSniffer must not pretend it can derive it from the visible challenges alone. Any future implementation must be validated against build-matched authorized test traffic and known test vectors, keep independent state per direction and connection, and never write session secrets to logs or repository files.

The reference class and its implementation are GPL-licensed. This repository records the observable interface and behavior as research notes; it does not copy TrinityCore cryptographic source. See [WorldPacketCrypt.h](https://master.trinitycore.net/d5/ddc/worldpacketcrypt_8h_source), [WorldPacketCrypt.cpp](https://main.trinitycore.net/d8/d0e/worldpacketcrypt_8cpp_source), and [WorldSocket.cpp](https://main.trinitycore.net/d1/dd6/worldsocket_8cpp_source).


## Isolated AES-256-GCM primitive

WoWSniffer now contains an isolated authenticated-decryption primitive backed by Windows CNG (BCrypt). It accepts an explicit 32-byte key, 12-byte nonce, ciphertext, 16-byte authentication tag, and optional associated data. A known-answer test uses the published all-zero AES-256-GCM vector and also verifies that a modified tag is rejected.

This is deliberately a cryptographic building block, not a TrinityCore/Blizzard session decoder. It does not derive keys from login traffic, construct the protocol nonce from packet counters, decide what bytes are authenticated, or alter the live capture pipeline. The exact protocol use of AES-GCM, nonce construction, tag placement, and key derivation still requires validation against authoritative, build-matched evidence before integration. On non-Windows platforms this backend reports unsupported rather than silently substituting another implementation.


## Directional nonce sequence (TrinityCore reference only)

A separate `TrinityCoreV2NonceSequence` now models the two independent 64-bit counters and the 12-byte IV layout observed in TrinityCore's public `WorldPacketCrypt.cpp`:

- Client-to-server receive: little-endian 64-bit client counter followed by little-endian `0x544E4C43` (`CLNT` bytes).
- Server-to-client send: little-endian 64-bit server counter followed by little-endian `0x52565253` (`SRVR` bytes).
- Reading/peeking a nonce does not advance its counter. The caller commits advancement only after the authenticated operation succeeds.
- Counter overflow is rejected rather than wrapping and risking nonce reuse. State is intended to be owned by one connection and reset only for a new session.

This helper is deliberately not connected to the live capture path. Its constants and behavior are documented from TrinityCore's public reference implementation, not asserted as Blizzard Retail 12.1.7.71586 protocol facts. See [WorldPacketCrypt.cpp](https://master.trinitycore.net/d8/d0e/worldpacketcrypt_8cpp_source), especially the IV constructor and directional receive/send functions.


## Isolated TrinityCore V2 authenticated packet decryptor

The AES-GCM primitive accepts authentication tags from 12 through 16 bytes. The 12-byte form is included because the current TrinityCore reference defines a 12-byte AES tag and carries it in the 12-byte packet-header tag field. A NIST AES-256-GCM known-answer test now exercises both the full 16-byte tag and its 12-byte truncated form.

`TrinityCoreV2PacketDecryptor` combines the reference nonce sequence with AES-GCM authentication for an already assembled V2 frame:

- Client-to-server uses the client receive counter and `0x544E4C43`.
- Server-to-client uses the server send counter and `0x52565253`.
- The frame's 12-byte tag is passed to GCM; no associated data is supplied, matching the reference API usage.
- A direction's counter advances only after successful authentication. Malformed frames and failed authentication do not consume a counter.
- The decrypted body remains opaque; opcode parsing, key derivation, and live capture integration are not implemented here.

This is a self-contained TrinityCore-reference component only. It is not wired into the Retail capture pipeline and does not establish compatibility with Blizzard Retail 12.1.7.71586. The public reference source shows the IV construction, 12-byte tag type and counter advancement: [WorldPacketCrypt.cpp](https://main.trinitycore.net/d8/d0e/worldpacketcrypt_8cpp_source), [AES API](https://main.trinitycore.net/d5/da3/classtrinity_1_1crypto_1_1aes).


## TrinityCore V2 packet-key derivation

A separate `TrinityCoreV2KeyDerivation` helper now derives the 32-byte packet key when the caller already has the 40-byte session key and both 32-byte challenges. It computes HMAC-SHA512 with the session key over the concatenation:

1. local challenge;
2. server challenge;
3. the TrinityCore reference `EncryptionKeySeed`.

Only the first 32 digest bytes become the AES-256 key. The helper uses Windows CNG and deliberately returns unsupported on other platforms for now. Its test uses a deterministic known-answer vector.

**Important capture limitation:** the normal TrinityCore authentication path derives and stores a 40-byte session key using account authentication material. That secret is not recoverable from the two visible challenges alone. The continued-session path retrieves the existing session key from server-side storage. Consequently, a passive sniffer cannot derive this packet key from a normal PCAP alone; the helper requires the session key supplied through an authorized source. See [WorldSocket.cpp](https://github.com/TrinityCore/TrinityCore/blob/master/src/server/game/Server/WorldSocket.cpp) for the session-key and packet-key flow.

This is a TrinityCore-reference implementation, not evidence that Blizzard Retail 12.1.7.71586 uses the same seed, authentication exchange, or derivation.


## Encryption handshake state tracking

`TrinityCoreV2AuthState` models the reference transition without parsing packets itself:

`awaiting_authentication → awaiting_encryption_ack → encrypted`

A key becoming available advances the first transition; the caller advances to encrypted only after it has independently recognized the encryption-ack packet. Invalid/repeated transitions are rejected, and a failed state cannot be reactivated without an explicit reset.

The reference `WorldSocket::HandleEnterEncryptedModeAck` initializes its packet cryptography only after receiving the ACK. The tracker intentionally does not guess the ACK's location or opcode in a capture, and it is not connected to the Retail capture path. See [WorldSocket.cpp](https://github.com/TrinityCore/TrinityCore/blob/master/src/server/game/Server/WorldSocket.cpp).
