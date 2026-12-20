"""Validate pktmon real-time capture on this machine.

Run from an ELEVATED terminal in the project root:
    python tools\\validate_pktmon.py

Writes validation_output\\ (report.txt, raw real-time output, pktmon help/list).
"""
from __future__ import annotations

import collections
import os
import platform
import queue
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from packet_monitor import pktmon  # noqa: E402
from packet_monitor.capture import CaptureWorker  # noqa: E402

OUT = os.path.abspath("validation_output")
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
lines: list[str] = []


def log(msg: str = "") -> None:
    print(msg)
    lines.append(msg)


def save(name: str, text: str) -> None:
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
        f.write(text)


def generate_traffic() -> None:
    subprocess.run(["ping", "-n", "4", "8.8.8.8"], capture_output=True, creationflags=NO_WINDOW)


def step(name, fn) -> bool:
    try:
        result = fn()
        log(f"[PASS] {name}" + (f": {result}" if result else ""))
        return True
    except Exception as exc:
        log(f"[FAIL] {name}: {exc}")
        return False


def help_cmd():
    for args, name in ((["help"], "pktmon_help.txt"), (["start", "help"], "pktmon_start_help.txt")):
        out = pktmon.run(args)
        save(name, out.stdout + out.stderr)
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


def worker_capture():
    q: queue.Queue = queue.Queue()
    w = CaptureWorker(q, "nics")
    w.start()
    time.sleep(1.5)
    generate_traffic()
    time.sleep(1)
    w.request_stop()
    w.join(30)
    if w.is_alive():
        raise RuntimeError("worker did not stop within 30 s")
    pkts, errors = [], []
    while not q.empty():
        kind, payload = q.get()
        if kind == "packets":
            pkts.extend(payload)
        elif kind == "error":
            errors.append(payload)
    if errors:
        raise RuntimeError("; ".join(errors))
    protos = collections.Counter(p.protocol for p in pkts)
    unparsed = [p for p in pkts if p.protocol == "?" or p.info == "(no description line)"]
    for p in pkts[:10]:
        log(f"       {p.time} {p.direction} c{p.component} {p.src_mac}>{p.dst_mac} {p.ethertype} "
            f"{p.src}>{p.dst} {p.protocol} len={p.length} {p.info[:60]}")
    log(f"       protocols: {dict(protos)}")
    log(f"       unparsed descriptions: {len(unparsed)}")
    for p in unparsed[:5]:
        log(f"         {p.info}")
    if not any(p.protocol == "ICMP" and p.dst == "8.8.8.8" for p in pkts):
        raise RuntimeError(f"{len(pkts)} packets, but the test pings to 8.8.8.8 were not seen")
    return f"{len(pkts)} packets via CaptureWorker, test pings seen"


def raw_sample():
    pktmon.stop(check=False)
    proc = subprocess.Popen(pktmon.realtime_args("nics"), stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, encoding="utf-8", errors="replace",
                            creationflags=NO_WINDOW)
    buf: list[str] = []
    reader = threading.Thread(target=lambda: buf.extend(proc.stdout), daemon=True)
    reader.start()
    generate_traffic()
    pktmon.stop(check=False)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    reader.join(timeout=5)
    save("realtime_sample.txt", "".join(buf))
    return f"{len(buf)} lines saved to realtime_sample.txt"


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    log(f"Python {sys.version.split()[0]} | {platform.platform()}")
    log(f"Administrator: {pktmon.is_admin()}")
    if not pktmon.is_windows():
        log("[FAIL] not Windows")
        return 1
    ok = all([
        step("pktmon help", help_cmd),
        step("pktmon list / adapter parsing", list_cmd),
        step("real-time capture via CaptureWorker (ping 8.8.8.8)", worker_capture),
    ])
    step("raw real-time sample", raw_sample)
    pktmon.stop(check=False)
    st = pktmon.run(["status"])
    save("pktmon_status_after.txt", st.stdout + st.stderr)
    log("")
    log("OVERALL: " + ("PASS" if ok else "FAIL - see above"))
    save("report.txt", "\n".join(lines) + "\n")
    print(f"\nReport: {os.path.join(OUT, 'report.txt')}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
