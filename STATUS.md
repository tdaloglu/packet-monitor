# Status (2026-12-20)

## Backend decision
Chunked ETL capture measured on Windows 11 (build 26300): each `pktmon stop`/`start` cycle lost ~0.9 s of traffic.
28.1 % loss with 2 s chunks, 13.9 % with 5 s (tools/measure_gap.py, 2000 packets at 100/s, 0 duplicates).
**Switched to one continuous `--log-mode real-time` session with text parsing.** The chunk version is kept in git history (39d8469).

## Tested on Windows 11 (build 26300, Python 3.14.3, admin)
- [x] pktmon help / list; 4 real adapters parsed
- [x] filter remove, `--comp nics --pkt-size 0` capture; `--comp nics` produces no duplicates
- [x] Real-time mode output format: metadata line + tab-indented description line, UTF-8
- [x] Chunk backend loss measured (see above) -> rejected
- [x] validate_pktmon.py (real-time backend): PASS; 58 packets via CaptureWorker, test pings seen, 0 unparsed descriptions (TCP, UDP, ARP, ICMP, ICMPv6)
- [x] measure_gap.py 100/s x 20 s: 2000/2000 captured, **0 % loss**, 0 duplicates; latency median 1765 ms, p95 2651, max 3043
- [x] measure_gap.py 1000/s x 20 s: 20000/20000 captured, **0 % loss**, 0 duplicates; latency median 1584 ms, p95 2004, max 2211

## Tested in the Linux sandbox (no pktmon)
- [x] Parser against the **real** real-time sample (tests/data): 29/29 packets, ARP, ICMP, ICMPv6, IGMP, TCP, UDP, IPv6 multicast, ports, direction, adapter id
- [x] Parser edge cases: unknown EtherType, LLDP, address/port splitting, missing description line, raw fallback
- [x] CaptureWorker with a fake process: stale session cleared and filters removed before start, adapter id passed, stop, unexpected-exit error
- [x] GUI end to end with a real subprocess replaying the sample through a pipe: single packet on a quiet stream shown about 90 ms later; 40,021/40,021 packets in a 20k/s burst; Stop works; worst UI pause 435 ms during the burst

## Pending: run on the Windows PC (admin)
- [ ] Cause of the ~1.6 s display latency: pktmon/ETW itself, or stdout buffering when piped (it doesn't drop at 10x rate, so it is likely time-based, not a full pipe buffer)
- [ ] GUI end to end: Start/Stop/Clean, adapter selection, window close leaves no session
- [ ] Behaviour when not elevated
- [ ] VLAN / 802.3 LLC lines in real pktmon output (parser follows the tcpdump format; not yet confirmed)