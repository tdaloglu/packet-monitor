import unittest

from packet_monitor.parser import parse_frame
from tests import helpers as h


class ParserTests(unittest.TestCase):
    def p(self, frame, length=None):
        return parse_frame(1.0, length or len(frame), frame)

    def test_ipv4_tcp(self):
        pkt = self.p(h.eth(0x0800, h.ipv4(6, h.tcp(flags=0x12, data=b"xyz"))))
        self.assertEqual((pkt.ethertype, pkt.protocol), ("IPv4", "TCP"))
        self.assertEqual(pkt.src, "192.168.1.10:50000")
        self.assertEqual(pkt.dst, "8.8.8.8:443")
        self.assertIn("[SA]", pkt.info)
        self.assertIn("len 3", pkt.info)
        self.assertEqual(pkt.src_mac, "00:11:22:33:44:55")
        self.assertEqual(pkt.dst_mac, "66:77:88:99:aa:bb")

    def test_ipv4_udp(self):
        pkt = self.p(h.eth(0x0800, h.ipv4(17, h.udp())))
        self.assertEqual(pkt.protocol, "UDP")
        self.assertEqual(pkt.dst, "8.8.8.8:53")
        self.assertIn("len 4", pkt.info)

    def test_ipv4_icmp(self):
        pkt = self.p(h.eth(0x0800, h.ipv4(1, b"\x08\x00\x00\x00\x00\x01\x00\x01")))
        self.assertEqual(pkt.protocol, "ICMP")
        self.assertIn("type 8 code 0", pkt.info)

    def test_ipv4_other_protocol_not_dropped(self):
        pkt = self.p(h.eth(0x0800, h.ipv4(2, b"\x11" * 8)))
        self.assertEqual(pkt.protocol, "IGMP")
        self.assertEqual(pkt.src, "192.168.1.10")

    def test_ipv4_fragment(self):
        pkt = self.p(h.eth(0x0800, h.ipv4(17, b"\x00" * 16, frag=185)))
        self.assertIn("fragment offset 1480", pkt.info)

    def test_ipv6_udp(self):
        pkt = self.p(h.eth(0x86DD, h.ipv6(17, h.udp(546, 547))))
        self.assertEqual((pkt.ethertype, pkt.protocol), ("IPv6", "UDP"))
        self.assertEqual(pkt.src, "[fe80::1]:546")
        self.assertEqual(pkt.dst, "[ff02::1]:547")

    def test_ipv6_icmpv6(self):
        pkt = self.p(h.eth(0x86DD, h.ipv6(58, b"\x87\x00\x00\x00")))
        self.assertEqual(pkt.protocol, "ICMPv6")

    def test_arp(self):
        pkt = self.p(h.eth(0x0806, h.arp_request()))
        self.assertEqual(pkt.protocol, "ARP")
        self.assertEqual(pkt.info, "Who has 192.168.1.1? Tell 192.168.1.10")

    def test_vlan(self):
        pkt = self.p(h.eth(0x0800, h.ipv4(17, h.udp()), vlan=100))
        self.assertEqual(pkt.protocol, "UDP")
        self.assertTrue(pkt.info.startswith("VLAN 100"))

    def test_llc_stp(self):
        frame = h.DST_MAC + h.SRC_MAC + (38).to_bytes(2, "big") + b"\x42\x42\x03" + b"\x00" * 35
        pkt = self.p(frame)
        self.assertEqual((pkt.ethertype, pkt.protocol), ("802.3", "STP"))

    def test_unknown_ethertype_kept(self):
        pkt = self.p(h.eth(0x88B5, b"\x01\x02\x03"))
        self.assertEqual(pkt.ethertype, "0x88b5")
        self.assertIn("3 bytes", pkt.info)

    def test_lldp(self):
        self.assertEqual(self.p(h.eth(0x88CC, b"\x02\x07")).protocol, "LLDP")

    def test_truncated_does_not_raise(self):
        pkt = self.p(h.eth(0x0800, b"\x45\x00"))
        self.assertIn("truncated", pkt.info)

    def test_too_short(self):
        self.assertEqual(self.p(b"\x00" * 5).protocol, "Malformed")

    def test_original_length_reported(self):
        self.assertEqual(self.p(h.eth(0x0806, h.arp_request()), length=1514).length, 1514)


if __name__ == "__main__":
    unittest.main()
