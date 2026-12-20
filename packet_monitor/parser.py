"""Decode raw Ethernet frames into flat Packet records for display.

Pure functions, no I/O. Decodes every frame; anything not understood is
still returned with its EtherType / protocol number so nothing is hidden.
"""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

ETHERTYPES = {
    0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "VLAN", 0x88A8: "QinQ",
    0x88CC: "LLDP", 0x888E: "EAPOL", 0x8863: "PPPoE-D", 0x8864: "PPPoE-S",
    0x8847: "MPLS", 0x88F7: "PTP", 0x8035: "RARP", 0x893A: "IEEE1905",
}
IP_PROTOS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP",
             51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP"}
_IPV6_EXT = {0, 43, 44, 60}  # hop-by-hop, routing, fragment, destination opts
TCP_FLAGS = "FSRPAUEC"


@dataclass
class Packet:
    timestamp: float
    length: int          # original length on the wire
    src_mac: str = ""
    dst_mac: str = ""
    ethertype: str = ""  # e.g. IPv4, ARP, 0x88B5
    src: str = ""        # IP (or ARP sender) and optional port
    dst: str = ""
    protocol: str = ""   # highest decoded layer, e.g. TCP, UDP, ARP, ICMP
    info: str = ""


def mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def _with_port(addr: str, port: int | None, v6: bool) -> str:
    if port is None:
        return addr
    return f"[{addr}]:{port}" if v6 else f"{addr}:{port}"


def parse_frame(ts: float, orig_len: int, frame: bytes, linktype: int = 1) -> Packet:
    pkt = Packet(timestamp=ts, length=orig_len or len(frame))
    if linktype != 1:
        pkt.protocol = f"LINKTYPE {linktype}"
        pkt.info = f"{len(frame)} bytes (non-Ethernet link type)"
        return pkt
    if len(frame) < 14:
        pkt.protocol = "Malformed"
        pkt.info = f"frame too short ({len(frame)} bytes)"
        return pkt

    pkt.dst_mac, pkt.src_mac = mac(frame[0:6]), mac(frame[6:12])
    etype = struct.unpack_from("!H", frame, 12)[0]
    off = 14
    vlans = []
    while etype in (0x8100, 0x88A8) and len(frame) >= off + 4:
        tci, etype = struct.unpack_from("!HH", frame, off)
        vlans.append(str(tci & 0x0FFF))
        off += 4
    vlan_txt = f"VLAN {'/'.join(vlans)} " if vlans else ""

    if etype <= 1500:  # IEEE 802.3 length field -> LLC
        pkt.ethertype = "802.3"
        pkt.protocol = "LLC"
        if len(frame) >= off + 3:
            dsap, ssap = frame[off], frame[off + 1]
            name = "STP" if dsap == 0x42 else ("SNAP" if dsap == 0xAA else "LLC")
            pkt.protocol = name
            pkt.info = f"{vlan_txt}DSAP 0x{dsap:02x} SSAP 0x{ssap:02x} len {etype}"
        return pkt

    pkt.ethertype = ETHERTYPES.get(etype, f"0x{etype:04x}")
    pkt.protocol = pkt.ethertype
    payload = frame[off:]
    try:
        if etype == 0x0800:
            _ipv4(pkt, payload)
        elif etype == 0x86DD:
            _ipv6(pkt, payload)
        elif etype == 0x0806:
            _arp(pkt, payload)
        else:
            pkt.info = f"{len(payload)} bytes payload"
    except (struct.error, IndexError, ValueError):
        pkt.info = (pkt.info + " [truncated/malformed]").strip()
    if vlan_txt:
        pkt.info = vlan_txt + pkt.info
    return pkt


def _ipv4(pkt: Packet, p: bytes) -> None:
    ihl = (p[0] & 0x0F) * 4
    total_len = struct.unpack_from("!H", p, 2)[0]
    frag = struct.unpack_from("!H", p, 6)[0]
    ttl, proto = p[8], p[9]
    src, dst = str(ipaddress.IPv4Address(p[12:16])), str(ipaddress.IPv4Address(p[16:20]))
    pkt.src, pkt.dst = src, dst
    pkt.protocol = IP_PROTOS.get(proto, f"IP proto {proto}")
    frag_off = (frag & 0x1FFF) * 8
    if frag_off:  # non-first fragment: no L4 header
        pkt.info = f"fragment offset {frag_off}, TTL {ttl}"
        return
    _l4(pkt, proto, p[ihl:total_len] if total_len >= ihl else p[ihl:], v6=False)
    pkt.info = (pkt.info + f" TTL {ttl}").strip()


def _ipv6(pkt: Packet, p: bytes) -> None:
    nxt, hlim = p[6], p[7]
    pkt.src = str(ipaddress.IPv6Address(p[8:24]))
    pkt.dst = str(ipaddress.IPv6Address(p[24:40]))
    off = 40
    while nxt in _IPV6_EXT and len(p) >= off + 8:
        if nxt == 44:  # fragment header, fixed 8 bytes
            nxt = p[off]
            off += 8
            continue
        nxt, ext_len = p[off], (p[off + 1] + 1) * 8
        off += ext_len
    pkt.protocol = IP_PROTOS.get(nxt, f"IPv6 next {nxt}")
    _l4(pkt, nxt, p[off:], v6=True)
    pkt.info = (pkt.info + f" HL {hlim}").strip()


def _l4(pkt: Packet, proto: int, p: bytes, v6: bool) -> None:
    if proto == 6 and len(p) >= 20:
        sport, dport, seq, ack, off_flags = struct.unpack_from("!HHIIH", p, 0)
        flags = "".join(c for i, c in enumerate(TCP_FLAGS) if off_flags & (1 << i))
        pkt.src, pkt.dst = _with_port(pkt.src, sport, v6), _with_port(pkt.dst, dport, v6)
        data_len = max(len(p) - ((off_flags >> 12) * 4), 0)
        pkt.info = f"[{flags}] seq {seq} ack {ack} len {data_len}"
    elif proto == 17 and len(p) >= 8:
        sport, dport, ulen = struct.unpack_from("!HHH", p, 0)
        pkt.src, pkt.dst = _with_port(pkt.src, sport, v6), _with_port(pkt.dst, dport, v6)
        pkt.info = f"len {max(ulen - 8, 0)}"
    elif proto in (1, 58) and len(p) >= 2:
        pkt.info = f"type {p[0]} code {p[1]}"
    else:
        pkt.info = f"{len(p)} bytes"


def _arp(pkt: Packet, p: bytes) -> None:
    htype, ptype, hlen, plen, op = struct.unpack_from("!HHBBH", p, 0)
    pkt.protocol = "ARP"
    if ptype == 0x0800 and hlen == 6 and plen == 4:
        sha, spa = p[8:14], ipaddress.IPv4Address(p[14:18])
        tpa = ipaddress.IPv4Address(p[24:28])
        pkt.src, pkt.dst = str(spa), str(tpa)
        if op == 1:
            pkt.info = f"Who has {tpa}? Tell {spa}"
        elif op == 2:
            pkt.info = f"{spa} is at {mac(sha)}"
        else:
            pkt.info = f"op {op}"
    else:
        pkt.info = f"op {op} htype {htype} ptype 0x{ptype:04x}"
