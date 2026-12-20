"""Parse pktmon real-time text output into flat Packet records.

pktmon --log-mode real-time prints two lines per packet:

  12:15:09.806795000 PktGroupId 1688..., PktNumber 1, Appearance 0, Direction Rx , Type Ethernet , Component 12, ..., OriginalSize 90, LoggedSize 90
  <TAB>34-19-4D-49-17-95 > 64-4E-D7-EE-ED-71, ethertype IPv4 (0x0800), length 90: 160.79.104.10.443 > 192.168.1.105.62321: UDP, length 48

Pure functions plus one small stateful line parser; no I/O. Every packet
is returned. Anything not understood keeps its raw text in `info`.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

ETHERTYPES = {
    0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "VLAN", 0x88A8: "QinQ",
    0x88CC: "LLDP", 0x888E: "EAPOL", 0x8863: "PPPoE-D", 0x8864: "PPPoE-S",
    0x8847: "MPLS", 0x88F7: "PTP", 0x8035: "RARP", 0x893A: "IEEE1905",
}
IP_PROTOS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP",
             51: "AH", 58: "ICMPv6", 89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP"}


@dataclass
class Packet:
    time: str            # time of day as printed by pktmon (100 ns resolution)
    length: int          # OriginalSize (bytes on the wire)
    direction: str = ""  # Rx / Tx
    component: str = ""  # pktmon component id (= adapter id from `pktmon list`)
    src_mac: str = ""
    dst_mac: str = ""
    ethertype: str = ""  # IPv4, IPv6, ARP, 802.3, 0x88b5, ...
    src: str = ""        # IP[:port] (IPv6 as [addr]:port) or ARP sender
    dst: str = ""
    protocol: str = ""   # highest identified layer: TCP, UDP, ICMP, ARP, LLDP, ...
    info: str = ""


_META_RE = re.compile(r"^(\d{1,2}:\d{2}:\d{2}\.\d+)\s+PktGroupId\b(.*)$")
_KV_RE = re.compile(r"\s*([A-Za-z]+)\s+(.*?)\s*$")
_MAC = r"(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}"
_ETH_RE = re.compile(rf"^\s*({_MAC}) > ({_MAC}), (.*)$")
_ETHERTYPE_RE = re.compile(r"ethertype (\S+) \((0x[0-9a-fA-F]+)\)")
_LEN_PREFIX_RE = re.compile(r"length \d+: ?(.*)$")
_VLAN_RE = re.compile(r"vlan (\d+), p \d+, ")
_L3_RE = re.compile(r"^(\S+) > (\S+?):(?:\s+|$)(.*)$")
_ARP_REQ_RE = re.compile(r"(?:Request )?who-has (\S+?) tell (\S+?)(?:,|$)")
_ARP_REP_RE = re.compile(r"Reply (\S+) is-at (\S+?)(?:,|$)")
_IPPROTO_RE = re.compile(r"ip-proto-(\d+)")


def _mac(text: str) -> str:
    return text.lower().replace("-", ":")


def split_addr_port(token: str) -> str:
    """tcpdump style 'a.b.c.d.port' / 'v6addr.port' -> 'a.b.c.d:port' / '[v6]:port'."""
    try:
        ipaddress.ip_address(token)
        return token  # plain address, no port
    except ValueError:
        pass
    head, sep, port = token.rpartition(".")
    if sep:
        try:
            ip = ipaddress.ip_address(head)
            return f"[{head}]:{port}" if ip.version == 6 else f"{head}:{port}"
        except ValueError:
            pass
    return token


def _l4_protocol(rest: str, ethertype: str) -> str:
    if rest.startswith("UDP") or " UDP," in rest:
        return "UDP"
    if rest.startswith("Flags [") or "Flags [" in rest:
        return "TCP"
    if "ICMP6" in rest:
        return "ICMPv6"
    if rest.startswith("ICMP"):
        return "ICMP"
    m = _IPPROTO_RE.search(rest)
    if m:
        n = int(m.group(1))
        return IP_PROTOS.get(n, f"IP proto {n}")
    word = rest.split(" ", 1)[0].strip(",:").upper()
    return word if word.isalpha() and len(word) <= 8 else ethertype


def parse_meta(line: str) -> dict[str, str] | None:
    m = _META_RE.match(line)
    if not m:
        return None
    meta = {"time": m.group(1)}
    for part in ("PktGroupId" + m.group(2)).split(","):
        kv = _KV_RE.match(part)
        if kv:
            meta[kv.group(1)] = kv.group(2)
    return meta


def parse_description(pkt: Packet, desc: str) -> None:
    desc = desc.strip()
    m = _ETH_RE.match(desc)
    if not m:
        pkt.protocol = pkt.protocol or "?"
        pkt.info = desc
        return
    pkt.src_mac, pkt.dst_mac, rest = _mac(m.group(1)), _mac(m.group(2)), m.group(3)

    types = _ETHERTYPE_RE.findall(rest)
    vlans = _VLAN_RE.findall(rest)
    if types:
        name, hexval = types[-1]  # innermost EtherType (after any VLAN tags)
        pkt.ethertype = ETHERTYPES.get(int(hexval, 16), name)
    elif rest.startswith("802.3"):
        pkt.ethertype = "802.3"
    else:
        pkt.ethertype = rest.split(",", 1)[0]

    lm = _LEN_PREFIX_RE.search(rest)
    body = lm.group(1) if lm else rest
    if vlans:  # drop the "vlan N, p N, ethertype X (0x..), " prefix(es)
        body = re.sub(r"^(?:vlan \d+, p \d+, ethertype \S+ \(0x[0-9a-fA-F]+\),? ?)+", "", body)
    vlan_txt = f"VLAN {'/'.join(vlans)} " if vlans else ""
    pkt.protocol = pkt.ethertype

    if pkt.ethertype == "ARP":
        req, rep = _ARP_REQ_RE.search(body), _ARP_REP_RE.search(body)
        if req:
            pkt.src, pkt.dst = req.group(2), req.group(1)
        elif rep:
            pkt.src = rep.group(1)
        pkt.info = vlan_txt + body
        return

    if pkt.ethertype in ("IPv4", "IPv6"):
        l3 = _L3_RE.match(body)
        if l3:
            pkt.src, pkt.dst = split_addr_port(l3.group(1)), split_addr_port(l3.group(2))
            body = l3.group(3)
            pkt.protocol = _l4_protocol(body, pkt.ethertype)
    elif pkt.ethertype == "802.3":
        pkt.protocol = "STP" if "STP" in body else ("LLC" if "LLC" in body else "802.3")

    pkt.info = vlan_txt + body.strip()


class LineParser:
    """Feed pktmon real-time lines one by one; get Packets back."""

    def __init__(self) -> None:
        self._pending: Packet | None = None
        self.other_lines: list[str] = []  # non-packet lines (headers, errors)

    def feed(self, line: str) -> Packet | None:
        line = line.rstrip("\r\n")
        meta = parse_meta(line)
        if meta is not None:
            previous = self.flush()
            try:
                length = int(meta.get("OriginalSize", "0"))
            except ValueError:
                length = 0
            self._pending = Packet(time=meta["time"], length=length,
                                   direction=meta.get("Direction", ""),
                                   component=meta.get("Component", ""),
                                   protocol=meta.get("Type", ""))
            return previous
        if self._pending is not None and line[:1] in ("\t", " ") and line.strip():
            pkt, self._pending = self._pending, None
            parse_description(pkt, line)
            return pkt
        if line.strip():
            self.other_lines.append(line.strip())
            del self.other_lines[:-50]
        return None

    def flush(self) -> Packet | None:
        """Return a packet whose description line never arrived, if any."""
        pkt, self._pending = self._pending, None
        if pkt is not None and not pkt.info:
            pkt.info = "(no description line)"
        return pkt
