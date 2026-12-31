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
expired, evicted, normally closed, reset, and currently half-closed
connections. The half-closed count is a snapshot of active flows for which
exactly one direction has sent FIN; it returns to zero when the peer FIN
arrives or the flow is otherwise removed.

This lifecycle is intentionally conservative: a one-sided FIN remains tracked
until the peer closes or the idle timeout expires. The tracker currently
handles IPv4 segments accepted by `parse_tcp_segment`; IPv6 and IP fragment
reassembly are not implemented. Feed only traffic from systems and networks
you own or are authorized to analyze.


## Three-way handshake timing

When the capture includes the initial SYN, the reverse SYN-ACK, and the
initiator's final ACK acknowledging the SYN-ACK sequence, the tracker counts a
completed TCP handshake. It records the elapsed capture time from the initial
SYN to that final ACK and exposes cumulative, minimum, and maximum durations
in milliseconds. This is an observed connection-setup interval, not an
application-level login or WoW session latency measurement. Handshakes that
began before capture, omit any leg, or have inconsistent timestamps are not
counted. The statistic is counted once per tracked connection generation.
