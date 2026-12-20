"""Measure packet loss caused by the chunk restart gap.

Run from an ELEVATED terminal in the project root:
    python tools\\measure_gap.py              # 2 s chunks (app default)
    python tools\\measure_gap.py --chunk 5    # compare a longer chunk

Sends numbered UDP packets at a fixed rate to 192.0.2.1 (TEST-NET-1, a
documentation address: the packets leave via the default gateway and are
dropped harmlessly) while the real CaptureWorker runs, then reports which
sequence numbers were never captured. The sequence number is encoded in
the destination port (20000 + seq), so no parser change is needed.
"""
from __future__ import annotations

import argparse
import os
import queue
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from packet_monitor import pktmon  # noqa: E402
from packet_monitor.capture import CaptureWorker  # noqa: E402

TARGET = "192.0.2.1"
BASE_PORT = 20000


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chunk", type=float, default=2.0)
    ap.add_argument("--seconds", type=float, default=20.0)
    ap.add_argument("--rate", type=int, default=100, help="packets per second")
    args = ap.parse_args()
    if not pktmon.is_admin():
        print("Run this from an Administrator terminal.")
        return 1

    total = int(args.seconds * args.rate)
    interval = 1.0 / args.rate
    q: queue.Queue = queue.Queue()
    worker = CaptureWorker(q, "nics", chunk_seconds=args.chunk)
    worker.start()
    time.sleep(3)  # let the first chunk start

    print(f"Sending {total} UDP packets at {args.rate}/s, chunk={args.chunk}s ...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    t0 = time.perf_counter()
    for seq in range(total):
        while time.perf_counter() < t0 + seq * interval:
            pass  # busy-wait: time.sleep is too coarse on Windows
        sock.sendto(b"pm-gap", (TARGET, BASE_PORT + seq))
    sock.close()
    time.sleep(1)
    worker.request_stop()
    worker.join(120)

    seen: dict[int, int] = {}
    statuses = []
    while not q.empty():
        kind, payload = q.get()
        if kind == "packets":
            for p in payload:
                if p.dst.startswith(TARGET + ":"):
                    seq = int(p.dst.rsplit(":", 1)[1]) - BASE_PORT
                    seen[seq] = seen.get(seq, 0) + 1
        elif kind in ("status", "error"):
            statuses.append(f"{kind}: {payload}")

    missing = [s for s in range(total) if s not in seen]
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

    for s in statuses:
        print("  " + s)
    print()
    print(f"sent      : {total}")
    print(f"captured  : {len(seen)} unique ({sum(seen.values()) - len(seen)} duplicates)")
    print(f"lost      : {len(missing)} ({100 * len(missing) / total:.1f} %)")
    print(f"gap runs  : {len(runs)}")
    for a, b in runs:
        print(f"   seq {a}-{b}: {b - a + 1} packets ~ {(b - a + 1) * interval * 1000:.0f} ms "
              f"(at t={a * interval:.2f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
