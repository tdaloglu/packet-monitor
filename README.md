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

Pick an adapter, or *All network adapters*, then press **Start**. Rows appear as packets arrive.
**Stop** stops pktmon (takes about 1 s). **Clean** clears the table.

If the app crashes, make sure no capture is left running:

```powershell
pktmon stop
```

## Validate pktmon on a new machine

Run from an **Administrator** terminal in the project root:

```powershell
python tools\validate_pktmon.py
```

The script checks help/list and adapter parsing, runs a real-time capture through the app's capture code while pinging 8.8.8.8, and saves raw pktmon output.
Output goes to `validation_output\` (`report.txt` is the summary).

To measure loss and latency, run `python tools\measure_gap.py`, optionally with `--rate 1000`. It sends numbered UDP packets to 192.0.2.1, a reserved documentation address, and reports which ones were never captured.

## Tests (no admin, no pktmon needed)

```powershell
python -m unittest discover -s tests -t . -v
```

## How it works

```
pktmon start --capture --comp <nics|id> --pkt-size 0 --log-mode real-time
      │ stdout: 2 text lines per packet (UTF-8)
      ▼
capture.py (worker thread) ──► parser.py (line pair → Packet) ──► queue ──► gui.py (Tk thread, polls every 100 ms)
```

| File | Responsibility |
|---|---|
| `packet_monitor/pktmon.py` | pktmon commands (stop, filter remove, list, real-time command line) and the admin check |
| `packet_monitor/capture.py` | Worker thread: runs one continuous real-time session and queues each parsed packet |
| `packet_monitor/parser.py` | Parses pktmon's metadata and description lines: MACs, EtherType, IPs/ports, TCP/UDP/ICMP/ARP/… |
| `packet_monitor/gui.py` | tkinter window, table, buttons |

`--comp` limits capture to NIC level, so each packet appears once instead of once per stack layer.
`pktmon filter remove` runs before every capture so no leftover filter can restrict traffic.

### Why real-time mode?

The first version captured 2 s ETL chunks and converted them to pcapng. On Windows 11 build 26300, every `pktmon stop`/`start` cycle lost about 0.9 s of traffic (28 % loss with 2 s chunks, 14 % with 5 s). Real-time mode is one continuous session, so it has no restart gaps. That version is still in git history (commit `39d8469`).

## Known limitations

- pktmon real-time mode prints **text summaries**, not raw bytes. Fields come from pktmon's tcpdump-like description; anything the parser doesn't recognise is shown raw in *Info*.
- **Display latency is about 1.5–2 s** (measured; max 3 s). No packets were lost at 100 or 1,000 packets/s.
- Timestamps are time of day only (no date).
- VLAN and 802.3/LLC lines are parsed in the tcpdump format, but that hasn't been confirmed against real pktmon output.
- pktmon is a single global session. Don't run another pktmon capture at the same time.
- The capture sees what the host NIC delivers. There is no promiscuous-mode guarantee, Wi-Fi appears as Ethernet frames, and NIC offload (LSO/RSC) can show oversized TCP segments.
- The table shows the newest 10,000 rows. All packets are counted.
- Under very heavy load (tested at a synthetic 20k packets/s) the UI can pause for up to about 0.4 s.

## Working from vscode.dev (company computer)

vscode.dev can edit and commit to this GitHub repo, but it **cannot run** Python or pktmon.
Do the running and testing on the personal Windows PC only.

## Status

See `STATUS.md` for what has and has not been tested.