# TCP connection tracking

`TcpConnectionTracker` consumes parsed IPv4/TCP segments and groups them by
the canonical four-tuple (two endpoint addresses and ports). Each connection
has independent sequence-aware reassembly state for both directions, so client
and server bytes are never combined into one stream.

A SYN initializes that direction at sequence + 1, accounting for TCP's SYN
sequence-space consumption. Retransmitted SYN packets do not reset an existing
stream. If capture begins mid-connection, the first observed payload establishes
a best-effort baseline; earlier missing bytes cannot be recovered.

The tracker currently handles IPv4 segments accepted by
`parse_tcp_segment`. IPv6, IP fragment reassembly, connection expiry, and
application-level WoW message framing are not implemented. FIN/RST flags are
parsed but connection lifecycle cleanup is a later task. Feed only traffic from
systems and networks you own or are authorized to analyze.
