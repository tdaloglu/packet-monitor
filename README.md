# Ethernet Packet Monitor (MVP)

Minimal Windows 11 desktop app that captures **all** traffic on a network
adapter using the built-in `pktmon.exe` and shows it in a live table.

- No IP/port filters, not restricted to TCP/UDP. ARP, LLDP, STP/LLC, IPv6, VLAN-tagged and unknown EtherTypes are all listed.
- GUI: interface picker, **Start**, **Stop**, **Clean**.
- Python standard library only. No Npcap, Wireshark or pip packages.

## Requirements

- Windows 10 2004+ or Windows 11 (includes `pktmon.exe`)
- Python 3.10+ with tkinter (the standard python.org installer includes it)
- **Administrator rights** for capturing

## Setup

```powershell
git clone https://github.com/<you>/packet-monitor.git
cd packet-monitor
# No dependencies to install. requirements.txt is intentionally empty.
```

## Run

Open **PowerShell as Administrator** (Start menu → right-click PowerShell / Terminal → *Run as administrator*):

```powershell
cd path\to\packet-monitor
python -m packet_monitor
```

Options:

| Option | Default | Meaning |
|---|---|---|
| `--chunk 2.0` | 2.0 | seconds per capture chunk (latency vs. overhead) |
| `--keep-files` | off | keep chunk `.etl`/`.pcapng` files in `%TEMP%\packet_monitor` for debugging |

Pick an adapter, or *All network adapters*, then press **Start**. Rows appear about every chunk interval.
**Stop** processes the last chunk and stops pktmon. **Clean** clears the table.

If the app crashes, make sure no capture is left running:

```powershell
pktmon stop
```

## Validate pktmon on a new machine (step 1)

Run from an **Administrator** terminal in the project root:

```powershell
python tools\validate_pktmon.py
```

The script checks help/list, adapter parsing, a 5 s capture, ETL→pcapng conversion, frame parsing, the stop/start gap, and saves a real-time text-mode sample.
Output goes to `validation_output\` (`report.txt` is the summary). The script runs `ping 8.8.8.8` to generate traffic.

## Tests (no admin, no pktmon needed)

```powershell
python -m unittest discover -s tests -t . -v
```

## How it works

```
pktmon.exe ──ETL chunk──► pktmon pcapng ──► pcapfile.py ──► parser.py ──► queue ──► gui.py
            (capture.py worker thread, rolling 2 s chunks)                        (Tk thread, polls 100 ms)
```

| File | Responsibility |
|---|---|
| `packet_monitor/pktmon.py` | Runs pktmon commands (start/stop/filter remove/list/convert) and checks for admin rights |
| `packet_monitor/capture.py` | Worker thread: stop chunk N → start chunk N+1 → convert + parse chunk N → queue |
| `packet_monitor/pcapfile.py` | Minimal pcapng / pcap reader → raw frames |
| `packet_monitor/parser.py` | Decodes Ethernet II, 802.1Q/QinQ, 802.3 LLC, ARP, IPv4, IPv6, TCP, UDP, ICMP/ICMPv6 |
| `packet_monitor/gui.py` | tkinter window, table, buttons |

pktmon is started with `--capture --comp <nics|adapter id> --pkt-size 0`, which captures full packets at NIC level only, so each packet isn't duplicated once per stack layer.
`pktmon filter remove` runs before every capture so no leftover filter can restrict traffic.

## Known limitations

- **Not real-time streaming.** pktmon writes raw packets only to ETL files, so the display lags by about one chunk (2 s by default).
- **Restart gap.** Packets that arrive during each pktmon stop→start (status bar: "restart gap ≤ N ms") may be missed. Not yet measured on real hardware.
- pktmon is a single global session. Don't run another pktmon capture at the same time.
- The capture sees what the host NIC delivers. There is no promiscuous-mode guarantee, Wi-Fi appears as Ethernet frames, and NIC offload (LSO/RSC) can show oversized TCP segments.
- The table shows the newest 10,000 rows. All packets are counted, but older rows are removed from view.
- Adapter-list parsing assumes the documented `pktmon list` layout. If no adapters show up, *All network adapters* still works.

## Working from vscode.dev (company computer)

vscode.dev can edit and commit to this GitHub repo, but it **cannot run** Python or pktmon.
Do the running and testing on the personal Windows PC only.

## Status

See `STATUS.md` for what has and has not been tested.
