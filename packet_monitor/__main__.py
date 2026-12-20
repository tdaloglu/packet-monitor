"""Entry point: python -m packet_monitor [--chunk SECONDS] [--keep-files]"""
import argparse
import tkinter as tk

from . import pktmon
from .gui import App


def main() -> None:
    ap = argparse.ArgumentParser(description="Ethernet Packet Monitor (pktmon backend)")
    ap.add_argument("--chunk", type=float, default=2.0, help="capture chunk length in seconds")
    ap.add_argument("--keep-files", action="store_true", help="keep ETL/pcapng chunks for debugging")
    args = ap.parse_args()

    root = tk.Tk()
    App(root, chunk_seconds=args.chunk, keep_files=args.keep_files)
    try:
        root.mainloop()
    finally:
        if pktmon.is_windows():
            try:
                pktmon.stop(check=False)  # never leave a capture running
            except Exception:
                pass


if __name__ == "__main__":
    main()
