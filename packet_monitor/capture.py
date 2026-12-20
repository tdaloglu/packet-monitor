"""Background capture: one continuous pktmon real-time session -> queue.

The worker thread starts `pktmon start ... --log-mode real-time`, reads its
stdout line by line, turns line pairs into Packets and puts them on the
queue. Stopping runs `pktmon stop`, which makes the pktmon process exit.

Messages put on out_queue (kind, payload):
    ("packets", list[Packet])   ("status", str)   ("error", str)   ("stopped", None)
"""
from __future__ import annotations

import queue
import subprocess
import threading

from . import pktmon
from .parser import LineParser


class CaptureWorker(threading.Thread):
    def __init__(self, out_queue: queue.Queue, component: str = "nics"):
        super().__init__(daemon=True, name="pktmon-capture")
        self.q = out_queue
        self.component = component
        self._stop_requested = threading.Event()
        self.proc: subprocess.Popen | None = None

    def request_stop(self) -> None:
        """Non-blocking: `pktmon stop` takes ~1 s, so run it off the caller's thread."""
        if not self._stop_requested.is_set():
            self._stop_requested.set()
            threading.Thread(target=lambda: pktmon.stop(check=False), daemon=True).start()

    def run(self) -> None:
        parser = LineParser()
        count = 0
        try:
            pktmon.stop(check=False)   # clear a session left over from a crash
            pktmon.remove_filters()    # requirement: never filter
            self.proc = subprocess.Popen(
                pktmon.realtime_args(self.component),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                encoding="utf-8", errors="replace", bufsize=1,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            self.q.put(("status", f"Capturing on '{self.component}' (real-time) ..."))
            # Each packet is queued as soon as its line pair is complete, so a
            # quiet network never leaves a packet waiting; the GUI batches inserts.
            for line in self.proc.stdout:
                pkt = parser.feed(line)
                if pkt is not None:
                    self.q.put(("packets", [pkt]))
                    count += 1
            last = parser.flush()
            if last is not None:
                self.q.put(("packets", [last]))
                count += 1
            self.proc.wait(timeout=10)
            if not self._stop_requested.is_set():
                # pktmon exited on its own: report what it printed.
                detail = " | ".join(parser.other_lines[-5:]) or f"exit code {self.proc.returncode}"
                self.q.put(("error", f"pktmon stopped unexpectedly: {detail}"))
            else:
                self.q.put(("status", f"Stopped. {count} packets captured."))
        except Exception as exc:  # report everything to the GUI
            self.q.put(("error", str(exc)))
        finally:
            if self.proc is not None and self.proc.poll() is None:
                pktmon.stop(check=False)
                try:
                    self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            self.q.put(("stopped", None))
