"""Measure packet loss and latency of the real-time capture backend.

Run from an ELEVATED terminal in the project root:
    python tools\\measure_gap.py                 # 100 packets/s for 20 s
    python tools\\measure_gap.py --rate 1000     # stress test

Sends numbered UDP packets at a fixed rate to 192.0.2.1 (TEST-NET-1, a
documentation address: the packets leave via the default gateway and are
dropped harmlessly) while the real CaptureWorker runs, then reports which
sequence numbers were never captured and how long each took to arrive.
The sequence number is encoded in the destination port (20000 + seq).
"""
from __future__ import annotations

import argparse
import os
import queue
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from packet_monitor import pktmon  # noqa: E402
from packet_monitor.capture import CaptureWorker  # noqa: E402

TARGET = "192.0.2.1"
BASE_PORT = 20000


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=20.0)
    ap.add_argument("--rate", type=int, default=100, help="packets per second")
    ap.add_argument("--comp", default="nics", help="'nics' or an adapter id from pktmon list")
    args = ap.parse_args()
    if not pktmon.is_admin():
        print("Run this from an Administrator terminal.")
        return 1

    total = int(args.seconds * args.rate)
    interval = 1.0 / args.rate
    q: queue.Queue = queue.Queue()
    arrived: dict[int, float] = {}
    dupes = 0
    other = 0
    statuses: list[str] = []
    done = threading.Event()

    def drain() -> None:  # records arrival time of every marker packet
        nonlocal dupes, other
        while True:
            kind, payload = q.get()
            now = time.perf_counter()
            if kind == "packets":
                for p in payload:
                    if p.dst.startswith(TARGET + ":"):
                        seq = int(p.dst.rsplit(":", 1)[1]) - BASE_PORT
                        if seq in arrived:
                            dupes += 1
                        else:
                            arrived[seq] = now
                    else:
                        other += 1
            elif kind == "stopped":
                done.set()
                return
            else:
                statuses.append(f"{kind}: {payload}")

    threading.Thread(target=drain, daemon=True).start()
    worker = CaptureWorker(q, args.comp)
    worker.start()
    time.sleep(3)  # let pktmon start

    print(f"Sending {total} UDP packets at {args.rate}/s ...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sent_at: list[float] = []
    t0 = time.perf_counter()
    for seq in range(total):
        delay = t0 + seq * interval - time.perf_counter()
        if delay > 0:
            time.sleep(delay)
        sent_at.append(time.perf_counter())
        sock.sendto(b"pm-gap", (TARGET, BASE_PORT + seq))
    send_secs = time.perf_counter() - t0
    sock.close()
    time.sleep(2)
    worker.request_stop()
    done.wait(30)

    missing = [s for s in range(total) if s not in arrived]
    runs, start, prev = [], None, None
    for s in missing:
        if start is None:
            start = prev = s
        elif s == prev + 1:
            prev = s
        else:
            runs.append((start, prev))
            start = prev = s
    if start is not None:
        runs.append((start, prev))
    lat = sorted((arrived[s] - sent_at[s]) * 1000 for s in arrived)

    for s in statuses:
        print("  " + s)
    print()
    print(f"sent      : {total} in {send_secs:.1f} s (actual {total / send_secs:.0f}/s)")
    print(f"captured  : {len(arrived)} unique ({dupes} duplicates), {other} other packets")
    print(f"lost      : {len(missing)} ({100 * len(missing) / total:.1f} %)")
    if lat:
        print(f"latency ms: median {lat[len(lat) // 2]:.0f}, p95 {lat[int(len(lat) * 0.95)]:.0f}, max {lat[-1]:.0f}")
    print(f"gap runs  : {len(runs)}")
    for a, b in runs[:20]:
        print(f"   seq {a}-{b}: {b - a + 1} packets ~ {(b - a + 1) * interval * 1000:.0f} ms "
              f"(at t={a * interval:.2f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
