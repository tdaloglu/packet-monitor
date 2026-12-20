"""Step 1: validate pktmon as a capture backend on this machine.

Run from an ELEVATED terminal in the project root:
    python tools\\validate_pktmon.py

Writes everything to validation_output\\ and prints a PASS/FAIL summary.
Paste validation_output\\report.txt back to the team / chat.
"""
from __future__ import annotations

import collections
import os
import platform
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from packet_monitor import pcapfile, pktmon  # noqa: E402
from packet_monitor.parser import parse_frame  # noqa: E402

OUT = os.path.abspath("validation_output")
CAPTURE_SECONDS = 5
lines: list[str] = []


def log(msg: str = "") -> None:
    print(msg)
    lines.append(msg)


def save(name: str, text: str) -> None:
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
        f.write(text)


def generate_traffic() -> None:
    # A few pings so the capture is not empty on a quiet machine.
    subprocess.run(["ping", "-n", "4", "8.8.8.8"], capture_output=True,
                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def step(name, fn):
    try:
        result = fn()
        log(f"[PASS] {name}" + (f": {result}" if result else ""))
        return True
    except Exception as exc:
        log(f"[FAIL] {name}: {exc}")
        return False


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    log(f"Python {sys.version.split()[0]} | {platform.platform()}")
    log(f"Administrator: {pktmon.is_admin()}")
    if not pktmon.is_windows():
        log("[FAIL] not Windows")
        return 1

    def help_cmd():
        out = pktmon.run(["help"])
        save("pktmon_help.txt", out.stdout + out.stderr)
        start_help = pktmon.run(["start", "help"])
        save("pktmon_start_help.txt", start_help.stdout + start_help.stderr)
        return "saved pktmon_help.txt, pktmon_start_help.txt"

    def list_cmd():
        out = pktmon.run(["list"])
        save("pktmon_list.txt", out.stdout + out.stderr)
        adapters = pktmon.parse_adapter_list(out.stdout)
        for a in adapters:
            log(f"       adapter id={a.id} mac={a.mac} name={a.name}")
        if not adapters:
            raise RuntimeError("no adapters parsed - check pktmon_list.txt")
        return f"{len(adapters)} adapters parsed"

    etl = os.path.join(OUT, "test.etl")
    pcap = os.path.join(OUT, "test.pcapng")

    def capture():
        for p in (etl, pcap):
            if os.path.exists(p):
                os.remove(p)
        pktmon.stop(check=False)
        pktmon.remove_filters()
        pktmon.start(etl, "nics")
        generate_traffic()
        time.sleep(max(0, CAPTURE_SECONDS - 4))
        t0 = time.monotonic()
        pktmon.stop()
        t_stop = (time.monotonic() - t0) * 1000
        t0 = time.monotonic()
        pktmon.start(os.path.join(OUT, "restart.etl"), "nics")
        t_start = (time.monotonic() - t0) * 1000
        pktmon.stop()
        return f"ETL {os.path.getsize(etl)} bytes; stop {t_stop:.0f} ms, start {t_start:.0f} ms (= chunk gap)"

    def convert():
        t0 = time.monotonic()
        pktmon.convert_to_pcapng(etl, pcap)
        return f"verb '{pktmon._convert_verb}', {os.path.getsize(pcap)} bytes, {(time.monotonic()-t0)*1000:.0f} ms"

    def parse():
        protos = collections.Counter()
        linktypes = collections.Counter()
        sample = []
        n = 0
        for ts, orig, data, lt in pcapfile.read_file(pcap):
            p = parse_frame(ts, orig, data, lt)
            n += 1
            protos[p.protocol] += 1
            linktypes[lt] += 1
            if len(sample) < 15:
                sample.append(f"       {ts:.6f} {p.src_mac}>{p.dst_mac} {p.ethertype} {p.src}>{p.dst} "
                              f"{p.protocol} len={p.length} caplen={len(data)} {p.info}")
        for s in sample:
            log(s)
        log(f"       linktypes: {dict(linktypes)}")
        log(f"       protocols: {dict(protos)}")
        if n == 0:
            raise RuntimeError("0 packets in pcapng")
        return f"{n} packets parsed"

    def realtime_sample():
        # Records pktmon's real-time TEXT output, to judge the alternative backend.
        pktmon.stop(check=False)
        proc = subprocess.Popen([pktmon.PKTMON, "start", "--capture", "--comp", "nics",
                                 "--pkt-size", "0", "--log-mode", "real-time"],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, errors="replace",
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        buf: list[str] = []
        reader = threading.Thread(target=lambda: buf.extend(proc.stdout), daemon=True)
        reader.start()
        generate_traffic()
        time.sleep(1)
        pktmon.stop(check=False)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        reader.join(timeout=5)
        save("realtime_sample.txt", "".join(buf))
        return f"{len(buf)} lines saved to realtime_sample.txt"

    ok = all([
        step("pktmon help", help_cmd),
        step("pktmon list / adapter parsing", list_cmd),
        step(f"{CAPTURE_SECONDS}s capture (--comp nics --pkt-size 0)", capture),
        step("ETL -> pcapng conversion", convert),
        step("pcapng read + frame parsing", parse),
    ])
    step("real-time text mode sample", realtime_sample)
    pktmon.stop(check=False)
    log("")
    log("OVERALL: " + ("PASS - pktmon backend is usable" if ok else "FAIL - see above"))
    save("report.txt", "\n".join(lines) + "\n")
    print(f"\nReport: {os.path.join(OUT, 'report.txt')}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
