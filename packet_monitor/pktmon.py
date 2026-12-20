"""Thin wrapper around Windows pktmon.exe.

Every function runs one pktmon command and returns its result. No state is
kept here; the capture loop lives in capture.py.
"""
from __future__ import annotations

import ctypes
import os
import re
import subprocess
from dataclasses import dataclass

PKTMON = "pktmon"
# Prevent a console window from flashing when the GUI is started with pythonw.
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class PktmonError(RuntimeError):
    pass


@dataclass
class Adapter:
    id: str
    mac: str
    name: str


def is_windows() -> bool:
    return os.name == "nt"


def is_admin() -> bool:
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run(args: list[str], timeout: float = 60) -> subprocess.CompletedProcess:
    """Run `pktmon <args>`; never raises on non-zero exit (callers decide)."""
    try:
        return subprocess.run(
            [PKTMON, *args],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            creationflags=_NO_WINDOW,
        )
    except FileNotFoundError as exc:
        raise PktmonError("pktmon.exe not found (requires Windows 10 1809+ / Windows 11)") from exc


def _check(proc: subprocess.CompletedProcess, what: str) -> str:
    out = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0:
        raise PktmonError(f"{what} failed (exit {proc.returncode}): {out.strip()}")
    return out


_ADAPTER_RE = re.compile(r"^\s*(\d+)\s+((?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2})\s+(.+?)\s*$")


def parse_adapter_list(text: str) -> list[Adapter]:
    """Parse the 'Network Adapters' section of `pktmon list` output."""
    adapters: list[Adapter] = []
    in_section = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("network adapters"):
            in_section = True
            continue
        if in_section:
            m = _ADAPTER_RE.match(line)
            if m:
                adapters.append(Adapter(m.group(1), m.group(2), m.group(3)))
            elif stripped and not stripped.startswith(("Id", "--")) and stripped.endswith(":"):
                in_section = False  # next section header
    return adapters


def list_adapters() -> list[Adapter]:
    return parse_adapter_list(_check(run(["list"]), "pktmon list"))


def remove_filters() -> None:
    """Remove any leftover packet filters so nothing is filtered."""
    _check(run(["filter", "remove"]), "pktmon filter remove")


def start(etl_path: str, component: str = "nics") -> None:
    """Start capture of full packets at NIC level into etl_path.

    component: 'nics' (all adapters) or a component id from list_adapters().
    """
    _check(
        run(["start", "--capture", "--comp", component, "--pkt-size", "0", "--file-name", etl_path]),
        "pktmon start",
    )


def stop(check: bool = True) -> str:
    proc = run(["stop"])
    return _check(proc, "pktmon stop") if check else (proc.stdout or "") + (proc.stderr or "")


_convert_verb: str | None = None  # remembers which command worked


def convert_to_pcapng(etl_path: str, out_path: str) -> None:
    """Convert ETL to pcapng. Newer builds use 'pcapng', older 'etl2pcap'."""
    global _convert_verb
    verbs = [_convert_verb] if _convert_verb else ["pcapng", "etl2pcap"]
    errors = []
    for verb in verbs:
        proc = run([verb, etl_path, "--out", out_path], timeout=120)
        if proc.returncode == 0 and os.path.exists(out_path):
            _convert_verb = verb
            return
        errors.append(f"{verb}: exit {proc.returncode}: {(proc.stdout + proc.stderr).strip()}")
    raise PktmonError("ETL conversion failed. " + " | ".join(errors))
