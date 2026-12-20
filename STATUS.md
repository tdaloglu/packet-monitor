# Status (2026-12-20)

## Tested (Linux dev sandbox, Python 3.12, no pktmon)

- [x] Frame parser: Ethernet II, VLAN, 802.3/LLC (STP), ARP, IPv4 (TCP/UDP/ICMP/IGMP/fragments), IPv6 (UDP/ICMPv6), unknown EtherType, truncated/short frames (unit tests)
- [x] pcapng reader (µs and 100 ns timestamp resolution, truncated file) and classic pcap reader. Cross-checked against files written by scapy
- [x] Capture worker loop with pktmon **faked**: rolling chunks, every start matched by a stop, filters removed first, adapter id passed through, chunk files deleted, error → GUI + session stopped
- [x] GUI under a virtual display with fake capture: adapter list, Start/Stop/Clean, live insertion, 10k-row cap, correct totals. Worst UI pause 313 ms at a synthetic 40,000 packets/s
- [x] `pktmon list` parser against the **documented** layout (not real output)

## Pending: must be tested on the Windows 11 PC (admin)

- [ ] `tools\validate_pktmon.py` passes (real pktmon start/stop/filter/convert)
- [ ] Which convert verb works on this build (`pcapng` vs `etl2pcap`)
- [ ] Real `pktmon list` output parses into adapters
- [ ] pcapng produced by pktmon reads correctly (link type, timestamps)
- [ ] Measured restart gap per chunk and packet loss during it
- [ ] GUI end-to-end with real traffic; Stop and window close leave no pktmon session (`pktmon status`)
- [ ] Behaviour when not elevated (expected: clear error)

## Pending: features / decisions

- [ ] Decide if the restart gap is acceptable. If not, evaluate the real-time text mode (`validation_output\realtime_sample.txt`)
