"""Minimal reader for pcapng (and classic pcap) files.

Yields (timestamp_seconds: float, original_length: int, frame: bytes) for
every packet whose interface link type is Ethernet. Other link types are
yielded with the same tuple; the parser reports what it can.
"""
from __future__ import annotations

import struct
from typing import Iterator

LINKTYPE_ETHERNET = 1

Frame = tuple[float, int, bytes, int]  # (ts, orig_len, data, linktype)


def read_file(path: str) -> Iterator[Frame]:
    with open(path, "rb") as f:
        data = f.read()
    yield from read_bytes(data)


def read_bytes(data: bytes) -> Iterator[Frame]:
    if len(data) < 4:
        return
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _read_pcapng(data)
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        yield from _read_pcap(data)
    else:
        raise ValueError(f"Unknown capture file format (magic {magic.hex()})")


def _read_pcap(data: bytes) -> Iterator[Frame]:
    magic = data[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack_from(endian + "I", data, 20)[0] & 0x0FFFFFFF
    off = 24
    div = 1e9 if nano else 1e6
    while off + 16 <= len(data):
        sec, frac, incl, orig = struct.unpack_from(endian + "IIII", data, off)
        off += 16
        yield sec + frac / div, orig, data[off:off + incl], linktype
        off += incl


def _tsresol_divisor(value: int) -> float:
    if value & 0x80:
        return float(2 ** (value & 0x7F))
    return float(10 ** value)


def _read_pcapng(data: bytes) -> Iterator[Frame]:
    off = 0
    endian = "<"
    interfaces: list[tuple[int, float]] = []  # (linktype, ts divisor)
    n = len(data)
    while off + 12 <= n:
        if data[off:off + 4] == b"\x0a\x0d\x0d\x0a":  # Section Header Block
            bom = data[off + 8:off + 12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []  # interface ids restart per section
        btype, blen = struct.unpack_from(endian + "II", data, off)
        if blen < 12 or off + blen > n:
            break  # truncated/corrupt file: stop quietly
        body = data[off + 8:off + blen - 4]

        if btype == 1:  # Interface Description Block
            linktype = struct.unpack_from(endian + "H", body, 0)[0]
            divisor = 1e6
            opt = 8
            while opt + 4 <= len(body):
                code, olen = struct.unpack_from(endian + "HH", body, opt)
                if code == 0:
                    break
                if code == 9 and olen >= 1:  # if_tsresol
                    divisor = _tsresol_divisor(body[opt + 4])
                opt += 4 + ((olen + 3) & ~3)
            interfaces.append((linktype, divisor))

        elif btype == 6:  # Enhanced Packet Block
            if_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack_from(endian + "IIIII", body, 0)
            linktype, divisor = interfaces[if_id] if if_id < len(interfaces) else (LINKTYPE_ETHERNET, 1e6)
            ts = ((ts_hi << 32) | ts_lo) / divisor
            yield ts, orig_len, body[20:20 + cap_len], linktype

        elif btype == 3:  # Simple Packet Block (no timestamp)
            orig_len = struct.unpack_from(endian + "I", body, 0)[0]
            linktype = interfaces[0][0] if interfaces else LINKTYPE_ETHERNET
            yield 0.0, orig_len, body[4:4 + orig_len], linktype

        off += blen
