# TCP stream reassembly module

The initial reassembler operates on **one direction of one TCP connection**. The caller
must demultiplex connections and instantiate one reassembler per direction. Initialize
it with the first expected TCP payload sequence number (for a new connection, normally
the SYN sequence number plus one).

It buffers out-of-order bytes, emits only a contiguous sequence, ignores duplicate and
already-consumed bytes, and supports 32-bit TCP sequence wraparound. A configurable
pending-byte limit bounds memory use. Missing data is not fabricated: if a gap never
arrives, bytes after the gap remain pending.

Current limitations: no Ethernet/IP/TCP frame parser, connection tuple tracking,
SYN/FIN/RST lifecycle, timeout/eviction policy, IPv6, or gap reporting API. Those are
separate integration tasks; this class must not be treated as a complete TCP capture
engine.
