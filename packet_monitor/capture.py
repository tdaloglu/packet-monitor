"""Background capture: rolling pktmon chunks -> parsed packets -> queue.

pktmon cannot stream raw frames live, so the worker records short ETL
chunks. After each chunk it stops pktmon, immediately starts the next chunk,
then converts and parses the finished one while the next is recording.

Messages put on out_queue (kind, payload):
    ("packets", list[Packet])   ("status", str)   ("error", str)   ("stopped", None)
"""
from __future__ import annotations

import os
import queue
import tempfile
import threading
import time

from . import pcapfile, pktmon
from .parser import parse_frame

BATCH = 500


class CaptureWorker(threading.Thread):
    def __init__(self, out_queue: queue.Queue, component: str = "nics",
                 chunk_seconds: float = 2.0, workdir: str | None = None,
                 keep_files: bool = False):
        super().__init__(daemon=True, name="pktmon-capture")
        self.q = out_queue
        self.component = component
        self.chunk_seconds = chunk_seconds
        self.workdir = workdir or os.path.join(tempfile.gettempdir(), "packet_monitor")
        self.keep_files = keep_files
        self._stop_event = threading.Event()
        self._session_active = False

    def request_stop(self) -> None:
        self._stop_event.set()

    def _etl(self, idx: int) -> str:
        return os.path.join(self.workdir, f"chunk_{idx:06d}.etl")

    def _start(self, path: str) -> None:
        pktmon.start(path, self.component)
        self._session_active = True

    def _stop_session(self) -> None:
        pktmon.stop()
        self._session_active = False

    def run(self) -> None:
        try:
            os.makedirs(self.workdir, exist_ok=True)
            pktmon.stop(check=False)   # clear a session left over from a crash
            pktmon.remove_filters()    # requirement: never filter
            idx = 0
            current = self._etl(idx)
            self._start(current)
            self.q.put(("status", f"Capturing on '{self.component}' ..."))
            while True:
                stopping = self._stop_event.wait(self.chunk_seconds)
                t0 = time.monotonic()
                self._stop_session()
                gap_ms = None
                nxt = None
                if not stopping:
                    idx += 1
                    nxt = self._etl(idx)
                    self._start(nxt)
                    gap_ms = (time.monotonic() - t0) * 1000
                count = self._process(current)
                gap_txt = f", restart gap <= {gap_ms:.0f} ms" if gap_ms is not None else ""
                self.q.put(("status", f"Chunk {idx}: {count} packets{gap_txt}"))
                if stopping:
                    break
                current = nxt
        except Exception as exc:  # report everything to the GUI
            self.q.put(("error", str(exc)))
        finally:
            if self._session_active:
                pktmon.stop(check=False)
                self._session_active = False
            self.q.put(("stopped", None))

    def _process(self, etl_path: str) -> int:
        if not os.path.exists(etl_path):
            return 0
        pcap_path = etl_path[:-4] + ".pcapng"
        count = 0
        try:
            pktmon.convert_to_pcapng(etl_path, pcap_path)
            batch = []
            for ts, orig_len, data, linktype in pcapfile.read_file(pcap_path):
                batch.append(parse_frame(ts, orig_len, data, linktype))
                if len(batch) >= BATCH:
                    self.q.put(("packets", batch))
                    count += len(batch)
                    batch = []
            if batch:
                self.q.put(("packets", batch))
                count += len(batch)
        finally:
            if not self.keep_files:
                for p in (etl_path, pcap_path):
                    try:
                        os.remove(p)
                    except OSError:
                        pass
        return count
