"""Minimal tkinter GUI: adapter picker, Start / Stop / Clean, live table."""
from __future__ import annotations

import datetime as dt
import queue
import threading
import tkinter as tk
from tkinter import messagebox, ttk

from . import pktmon
from .capture import CaptureWorker

POLL_MS = 100
MAX_ROWS = 10000          # display cap only; oldest rows are removed
MAX_ROWS_PER_POLL = 500   # keeps each GUI update short (< ~50 ms)
ALL_NICS = "All network adapters"

COLUMNS = [("no", "No.", 60), ("time", "Time", 125), ("src_mac", "Src MAC", 130),
           ("dst_mac", "Dst MAC", 130), ("ethertype", "EtherType", 80),
           ("src", "Source", 200), ("dst", "Destination", 200),
           ("protocol", "Protocol", 80), ("length", "Len", 60), ("info", "Info", 320)]


def fmt_time(ts: float) -> str:
    if ts > 1e9:  # looks like Unix epoch
        return dt.datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")
    return f"{ts:.6f}"


class App:
    def __init__(self, root: tk.Tk, chunk_seconds: float = 2.0, keep_files: bool = False):
        self.root = root
        self.chunk_seconds = chunk_seconds
        self.keep_files = keep_files
        self.q: queue.Queue = queue.Queue()
        self.worker: CaptureWorker | None = None
        self.counter = 0
        self.pending: list = []  # parsed packets not yet inserted
        self.adapters: dict[str, str] = {ALL_NICS: "nics"}
        self.closing = False

        root.title("Ethernet Packet Monitor (pktmon)")
        root.geometry("1300x650")
        root.protocol("WM_DELETE_WINDOW", self.on_close)

        bar = ttk.Frame(root, padding=6)
        bar.pack(fill="x")
        ttk.Label(bar, text="Interface:").pack(side="left")
        self.adapter_var = tk.StringVar(value=ALL_NICS)
        self.adapter_box = ttk.Combobox(bar, textvariable=self.adapter_var, state="readonly",
                                        width=45, values=[ALL_NICS])
        self.adapter_box.pack(side="left", padx=4)
        self.btn_start = ttk.Button(bar, text="Start", command=self.start)
        self.btn_stop = ttk.Button(bar, text="Stop", command=self.stop, state="disabled")
        self.btn_clean = ttk.Button(bar, text="Clean", command=self.clean)
        for b in (self.btn_start, self.btn_stop, self.btn_clean):
            b.pack(side="left", padx=2)
        self.count_var = tk.StringVar(value="Packets: 0")
        ttk.Label(bar, textvariable=self.count_var).pack(side="right")

        frame = ttk.Frame(root)
        frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(frame, columns=[c[0] for c in COLUMNS], show="headings")
        for key, title, width in COLUMNS:
            self.tree.heading(key, text=title)
            self.tree.column(key, width=width, anchor="w", stretch=(key == "info"))
        vsb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        self.status_var = tk.StringVar(value="Ready")
        ttk.Label(root, textvariable=self.status_var, relief="sunken", anchor="w",
                  padding=3).pack(fill="x", side="bottom")

        if not pktmon.is_admin():
            self.status_var.set("WARNING: not running as Administrator - pktmon capture will fail.")
        threading.Thread(target=self._load_adapters, daemon=True).start()
        root.after(POLL_MS, self.poll)

    # ---- adapter list (background, so a slow pktmon never blocks the UI)
    def _load_adapters(self) -> None:
        try:
            found = pktmon.list_adapters()
            self.q.put(("adapters", found))
        except Exception as exc:
            self.q.put(("status", f"Could not list adapters: {exc}"))

    # ---- buttons
    def start(self) -> None:
        if self.worker and self.worker.is_alive():
            return
        if not pktmon.is_admin() and not messagebox.askyesno(
                "Administrator required",
                "pktmon needs Administrator rights and will probably fail.\nTry anyway?"):
            return
        component = self.adapters.get(self.adapter_var.get(), "nics")
        self.worker = CaptureWorker(self.q, component, self.chunk_seconds,
                                    keep_files=self.keep_files)
        self.worker.start()
        self.btn_start.config(state="disabled")
        self.btn_stop.config(state="normal")
        self.adapter_box.config(state="disabled")
        self.status_var.set("Starting pktmon ...")

    def stop(self) -> None:
        if self.worker:
            self.worker.request_stop()
            self.btn_stop.config(state="disabled")
            self.status_var.set("Stopping (processing last chunk) ...")

    def clean(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self.pending.clear()
        self.counter = 0
        self.count_var.set("Packets: 0")

    def on_close(self) -> None:
        if self.worker and self.worker.is_alive():
            self.closing = True
            self.stop()  # window closes when the worker reports 'stopped'
        else:
            self.root.destroy()

    # ---- queue polling (runs on the Tk thread)
    def poll(self) -> None:
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "packets":
                    self.pending.extend(payload)
                elif kind == "status":
                    self.status_var.set(payload)
                elif kind == "error":
                    self.status_var.set(f"ERROR: {payload}")
                    messagebox.showerror("Capture error", payload)
                elif kind == "adapters":
                    self._set_adapters(payload)
                elif kind == "stopped":
                    self._on_stopped()
        except queue.Empty:
            pass
        self._flush_rows()
        if self.closing and not (self.worker and self.worker.is_alive()):
            self.root.destroy()
            return
        self.root.after(POLL_MS, self.poll)

    def _set_adapters(self, adapters) -> None:
        for a in adapters:
            self.adapters[f"{a.id}: {a.name} ({a.mac})"] = a.id
        self.adapter_box.config(values=list(self.adapters))

    def _on_stopped(self) -> None:
        self.btn_start.config(state="normal")
        self.btn_stop.config(state="disabled")
        self.adapter_box.config(state="readonly")
        if not self.status_var.get().startswith("ERROR"):
            total = self.counter + len(self.pending)
            self.status_var.set(f"Stopped. {total} packets captured.")

    def _flush_rows(self) -> None:
        if not self.pending:
            return
        if len(self.pending) > MAX_ROWS:
            # Backlog larger than the table: oldest would be evicted anyway,
            # so number them but skip inserting (keeps the UI responsive).
            skip = len(self.pending) - MAX_ROWS
            self.counter += skip
            del self.pending[:skip]
        rows, self.pending = self.pending[:MAX_ROWS_PER_POLL], self.pending[MAX_ROWS_PER_POLL:]
        at_bottom = self.tree.yview()[1] >= 0.999
        for p in rows:
            self.counter += 1
            self.tree.insert("", "end", values=(
                self.counter, fmt_time(p.timestamp), p.src_mac, p.dst_mac, p.ethertype,
                p.src, p.dst, p.protocol, p.length, p.info))
        children = self.tree.get_children()
        if len(children) > MAX_ROWS:
            self.tree.delete(*children[:len(children) - MAX_ROWS])
        if at_bottom:
            self.tree.yview_moveto(1.0)
        self.count_var.set(f"Packets: {self.counter}")
