"""Entry point: python -m packet_monitor"""
import tkinter as tk

from . import pktmon
from .gui import App


def main() -> None:
    root = tk.Tk()
    App(root)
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
