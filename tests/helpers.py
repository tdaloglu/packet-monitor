"""Builders for synthetic frames and capture files used by the tests."""
import struct

SRC_MAC = bytes.fromhex("001122334455")
DST_MAC = bytes.fromhex("66778899aabb")


def eth(ethertype: int, payload: bytes, vlan: int | None = None) -> bytes:
    hdr = DST_MAC + SRC_MAC
    if vlan is not None:
        hdr += struct.pack("!HH", 0x8100, vlan)
    return hdr + struct.pack("!H", ethertype) + payload


def ipv4(proto: int, l4: bytes, src=b"\xc0\xa8\x01\x0a", dst=b"\x08\x08\x08\x08", frag=0) -> bytes:
    total = 20 + len(l4)
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, frag, 64, proto, 0, src, dst) + l4


def ipv6(nxt: int, l4: bytes) -> bytes:
    src = bytes.fromhex("fe800000000000000000000000000001")
    dst = bytes.fromhex("ff020000000000000000000000000001")
    return struct.pack("!IHBB", 0x60000000, len(l4), nxt, 1) + src + dst + l4


def tcp(sport=50000, dport=443, flags=0x02, data=b"") -> bytes:
    return struct.pack("!HHIIHHHH", sport, dport, 1000, 0, (5 << 12) | flags, 64240, 0, 0) + data


def udp(sport=5353, dport=53, data=b"abcd") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data


def arp_request() -> bytes:
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, SRC_MAC,
                       b"\xc0\xa8\x01\x0a", b"\x00" * 6, b"\xc0\xa8\x01\x01")


def _block(btype: int, body: bytes) -> bytes:
    body += b"\x00" * ((4 - len(body) % 4) % 4)
    blen = 12 + len(body)
    return struct.pack("<II", btype, blen) + body + struct.pack("<I", blen)


def pcapng(frames: list[bytes], tsresol: int | None = None, ts_units: int = 1_700_000_000_000_000) -> bytes:
    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    opts = b""
    if tsresol is not None:
        opts = struct.pack("<HHB3x", 9, 1, tsresol) + struct.pack("<HH", 0, 0)
    idb = _block(1, struct.pack("<HHI", 1, 0, 65535) + opts)
    out = shb + idb
    for i, f in enumerate(frames):
        ts = ts_units + i
        out += _block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(f), len(f)) + f)
    return out


def pcap(frames: list[bytes]) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, f in enumerate(frames):
        out += struct.pack("<IIII", 1_700_000_000 + i, 500000, len(f), len(f)) + f
    return out
