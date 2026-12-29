# TCP connection tracking

`TcpConnectionTracker` consumes parsed IPv4/TCP segments and groups them by
the canonical four-tuple (two endpoint addresses and ports). Each connection
has independent sequence-aware reassembly state for both directions.

A SYN initializes a direction at sequence + 1. Retransmitted SYN packets with
the same initial sequence do not reset the stream; a new non-ACK SYN with a
different initial sequence is treated as four-tuple reuse. If capture begins
mid-connection, the first observed payload establishes a best-effort baseline.

The tracker accepts capture timestamps in milliseconds and expires idle flows
(default: 120 seconds). It also enforces an active-connection cap (default:
4096), evicting the least recently active flow when the cap is reached. RST
removes a known flow immediately; FIN marks a half-closed direction, and the
flow is removed after FIN is observed in both directions. Statistics expose
expired, evicted, normally closed, and reset connections.

This lifecycle is intentionally conservative: a one-sided FIN remains tracked
until the peer closes or the idle timeout expires. The tracker currently
handles IPv4 segments accepted by `parse_tcp_segment`; IPv6 and IP fragment
reassembly are not implemented. Feed only traffic from systems and networks
you own or are authorized to analyze.
