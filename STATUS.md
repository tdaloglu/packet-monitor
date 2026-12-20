# Status (2026-12-20)

## Tested (Linux dev sandbox, Python 3.12, no pktmon)

- [x] Frame parser: Ethernet II, VLAN, 802.3/LLC (STP), ARP, IPv4 (TCP/UDP/ICMP/IGMP/fragments), IPv6 (UDP/ICMPv6), unknown EtherType, truncated/short frames (unit tests)
- [x] pcapng reader (µs and 100 ns timestamp resolution, truncated file) and classic pcap reader. Cross-checked against files written by scapy
- [x] Capture worker loop with pktmon **faked**: rolling chunks, every start matched by a stop, filters removed first, adapter id passed through, chunk files deleted, error → GUI + session stopped
- [x] GUI under a virtual display with fake capture: adapter list, Start/Stop/Clean, live insertion, 10k-row cap, correct totals. Worst UI pause 313 ms at a synthetic 40,000 packets/s
- [x] `pktmon list` parser against the **documented** layout (not real output)

## Tested on Windows 11 (build 26300, Python 3.14.3, admin) via validate_pktmon.py

- [x] pktmon help / list; 4 real adapters parsed (Realtek GbE, Wi-Fi 6E, Aruba L2 virtual, Bluetooth PAN)
- [x] filter remove, start `--capture --comp nics --pkt-size 0`, stop
- [x] ETL -> pcapng with verb `pcapng` (154 ms for a 5 s capture)
- [x] pktmon pcapng: link type 1 (Ethernet), Unix-epoch timestamps, full-length frames
- [x] Real traffic decoded: ARP, ICMP, IGMP, TCP, UDP; no duplicate packets with `--comp nics`
- [x] Real-time text mode runs (sample saved, not yet analysed)
- [!] Restart timing: `pktmon stop` 978 ms + `start` 166 ms => up to ~1.1 s blind per chunk

## Pending: must be tested on the Windows 11 PC (admin)

- [ ] `tools\measure_gap.py`: actual packet loss per chunk restart
- [ ] GUI end-to-end with real traffic; Stop and window close leave no pktmon session (`pktmon status`)
- [ ] Behaviour when not elevated (expected: clear error)

## Pending: features / decisions

- [ ] Decide if the restart gap is acceptable. If not, evaluate the real-time text mode (`validation_output\realtime_sample.txt`)
