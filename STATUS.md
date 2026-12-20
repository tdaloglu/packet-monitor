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

## Tested in the Linux sandbox (no pktmon)
- [x] Parser against the **real** real-time sample (tests/data): 29/29 packets, ARP, ICMP, ICMPv6, IGMP, TCP, UDP, IPv6 multicast, ports, direction, adapter id
- [x] Parser edge cases: unknown EtherType, LLDP, address/port splitting, missing description line, raw fallback
- [x] CaptureWorker with a fake process: stale session cleared and filters removed before start, adapter id passed, stop, unexpected-exit error
- [x] GUI end to end with a real subprocess replaying the sample through a pipe: single packet on a quiet stream shown about 90 ms later; 40,021/40,021 packets in a 20k/s burst; Stop works; worst UI pause 435 ms during the burst

## Pending: run on the Windows PC (admin)
- [ ] `tools\validate_pktmon.py` with the new backend
- [ ] `tools\measure_gap.py` at 100/s and `--rate 1000`: real loss and latency
- [ ] Whether pktmon buffers its stdout when piped (would show as high latency on a quiet network)
- [ ] GUI end to end: Start/Stop/Clean, adapter selection, window close leaves no session
- [ ] Behaviour when not elevated
- [ ] VLAN / 802.3 LLC lines in real pktmon output (parser follows the tcpdump format; not yet confirmed)
