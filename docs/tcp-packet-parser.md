# IPv4/TCP packet parsing

The parser extracts a TCP segment from supported libpcap link types:
- Ethernet (DLT_EN10MB), including up to two 802.1Q/QinQ VLAN tags.
- Raw IPv4 (DLT_RAW and the common legacy value 101).
- BSD loopback (DLT_NULL) for IPv4.

It validates IPv4 and TCP header lengths and total IPv4 length, rejects non-IPv4,
non-TCP and fragmented IPv4 packets, and returns the 4-tuple, sequence number,
TCP flags, acknowledgment number, advertised receive window, the optional Window Scale option, and payload. It does not yet parse IPv6, Linux cooked capture, radiotap,
or reassemble IP fragments. It does not perform TCP connection tracking; callers
must pass each payload to the correct directional TcpStreamReassembler.


The advertised window is the raw 16-bit field. When a Window Scale option is
present in a SYN, the parser exposes its shift count (clamped to the protocol
maximum of 14); diagnostic consumers may estimate the effective window by
shifting subsequent advertised values. The option is directional and is
negotiated independently by each endpoint. The parser does not infer a scale
factor when the SYN was not captured.
