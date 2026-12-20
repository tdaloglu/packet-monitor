import os
import unittest

from packet_monitor.parser import LineParser, parse_description, split_addr_port, Packet

SAMPLE = os.path.join(os.path.dirname(__file__), "data", "realtime_sample.txt")


def parse_lines(lines):
    lp = LineParser()
    out = [p for p in (lp.feed(line) for line in lines) if p]
    last = lp.flush()
    return out + ([last] if last else []), lp


def desc(text):
    p = Packet(time="", length=0)
    parse_description(p, "\t" + text)
    return p


class RealSampleTests(unittest.TestCase):
    """Uses real pktmon real-time output captured on Windows 11 build 26300."""

    @classmethod
    def setUpClass(cls):
        with open(SAMPLE, encoding="utf-8") as f:
            cls.packets, cls.lp = parse_lines(f)

    def test_every_packet_parsed(self):
        self.assertEqual(len(self.packets), 29)
        self.assertTrue(all(p.src_mac and p.dst_mac and p.ethertype for p in self.packets))
        self.assertNotIn("(no description line)", [p.info for p in self.packets])

    def test_protocol_mix(self):
        protos = {p.protocol for p in self.packets}
        self.assertEqual(protos, {"ICMPv6", "UDP", "ICMP", "IGMP", "TCP", "ARP"})

    def test_metadata(self):
        p = self.packets[0]
        self.assertEqual((p.time, p.direction, p.component, p.length),
                         ("12:15:09.255789900", "Rx", "12", 86))

    def test_udp_ports(self):
        p = self.packets[2]
        self.assertEqual((p.src, p.dst, p.protocol), ("160.79.104.10:443", "192.168.1.105:62321", "UDP"))
        self.assertEqual(p.src_mac, "34:19:4d:49:17:95")

    def test_tcp(self):
        p = next(x for x in self.packets if x.protocol == "TCP")
        self.assertEqual(p.src, "204.79.197.222:443")
        self.assertTrue(p.info.startswith("Flags [R.]"))

    def test_ipv6_multicast(self):
        p = self.packets[0]
        self.assertEqual((p.ethertype, p.src, p.dst), ("IPv6", "fe80::cdce:dc41:5864:87e6", "ff02::c"))

    def test_icmp_and_igmp(self):
        icmp = next(x for x in self.packets if x.protocol == "ICMP")
        self.assertEqual((icmp.src, icmp.dst), ("192.168.1.105", "8.8.8.8"))
        self.assertEqual(next(x for x in self.packets if x.protocol == "IGMP").dst, "224.0.0.251")

    def test_arp(self):
        arps = [p for p in self.packets if p.protocol == "ARP"]
        self.assertEqual((arps[0].src, arps[0].dst), ("192.168.1.1", "192.168.1.107"))
        reply = next(p for p in arps if p.info.startswith("Reply"))
        self.assertEqual(reply.src, "192.168.1.105")

    def test_header_and_trailer_not_packets(self):
        self.assertIn("Processing...", self.lp.other_lines)
        self.assertTrue(self.lp.other_lines[-1].startswith("Failed to communicate"))


class FormatEdgeTests(unittest.TestCase):
    def test_split_addr_port(self):
        self.assertEqual(split_addr_port("10.0.0.1.443"), "10.0.0.1:443")
        self.assertEqual(split_addr_port("10.0.0.1"), "10.0.0.1")
        self.assertEqual(split_addr_port("fe80::1.546"), "[fe80::1]:546")
        self.assertEqual(split_addr_port("ff02::1:2"), "ff02::1:2")
        self.assertEqual(split_addr_port("::ffff:1.2.3.4"), "::ffff:1.2.3.4")

    def test_unknown_ethertype_kept(self):
        p = desc("00-11-22-33-44-55 > 66-77-88-99-AA-BB, ethertype Unknown (0x88b5), length 60: 46 bytes")
        self.assertEqual((p.ethertype, p.protocol), ("Unknown", "Unknown"))
        self.assertIn("46 bytes", p.info)

    def test_lldp_by_hex(self):
        p = desc("00-11-22-33-44-55 > 01-80-C2-00-00-0E, ethertype LLDP (0x88cc), length 60: LLDP, length 46")
        self.assertEqual(p.protocol, "LLDP")

    # The two formats below follow tcpdump conventions; not yet seen in real pktmon output.
    def test_vlan_tcpdump_style(self):
        p = desc("00-11-22-33-44-55 > 66-77-88-99-AA-BB, ethertype 802.1Q (0x8100), length 64: "
                 "vlan 100, p 0, ethertype IPv4 (0x0800), 10.0.0.1.53 > 10.0.0.2.5353: UDP, length 10")
        self.assertEqual((p.ethertype, p.protocol, p.src), ("IPv4", "UDP", "10.0.0.1:53"))
        self.assertTrue(p.info.startswith("VLAN 100"))

    def test_8023_llc(self):
        p = desc("00-11-22-33-44-55 > 01-80-C2-00-00-00, 802.3, length 60: LLC, dsap STP (0x42) Individual")
        self.assertEqual((p.ethertype, p.protocol), ("802.3", "STP"))

    def test_unrecognised_description_kept_raw(self):
        p = desc("something pktmon prints that we do not know")
        self.assertEqual(p.info, "something pktmon prints that we do not know")

    def test_meta_without_description(self):
        lines = ["12:00:00.000000100 PktGroupId 1, PktNumber 1, Appearance 0, Direction Tx , "
                 "Type Ethernet , Component 1, Edge 1, Filter 0, OriginalSize 42, LoggedSize 42 "] * 2
        pkts, _ = parse_lines(lines)
        self.assertEqual(len(pkts), 2)
        self.assertEqual(pkts[0].info, "(no description line)")


if __name__ == "__main__":
    unittest.main()
