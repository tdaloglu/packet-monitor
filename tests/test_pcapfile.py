import unittest

from packet_monitor import pcapfile
from packet_monitor.pktmon import parse_adapter_list
from tests import helpers as h

FRAMES = [h.eth(0x0806, h.arp_request()), h.eth(0x0800, h.ipv4(6, h.tcp()))]


class PcapTests(unittest.TestCase):
    def test_pcapng_default_microseconds(self):
        out = list(pcapfile.read_bytes(h.pcapng(FRAMES)))
        self.assertEqual([f[2] for f in out], FRAMES)
        self.assertAlmostEqual(out[0][0], 1_700_000_000.0, places=3)
        self.assertEqual(out[0][3], 1)

    def test_pcapng_tsresol_100ns(self):
        out = list(pcapfile.read_bytes(h.pcapng(FRAMES, tsresol=7, ts_units=17_000_000_000_000_000)))
        self.assertAlmostEqual(out[0][0], 1_700_000_000.0, places=3)

    def test_classic_pcap(self):
        out = list(pcapfile.read_bytes(h.pcap(FRAMES)))
        self.assertEqual(len(out), 2)
        self.assertAlmostEqual(out[1][0], 1_700_000_001.5)

    def test_truncated_file_stops_quietly(self):
        data = h.pcapng(FRAMES)
        self.assertEqual(len(list(pcapfile.read_bytes(data[:-10]))), 1)

    def test_unknown_format(self):
        with self.assertRaises(ValueError):
            list(pcapfile.read_bytes(b"garbage!"))


class AdapterListTests(unittest.TestCase):
    # Layout as documented for `pktmon list`; verify against your machine's output.
    SAMPLE = """
Network Adapters:
 Id  MAC Address        Name
 --  -----------        ----
  9  00-15-5D-01-02-03  Intel(R) Ethernet Connection I219-V
 12  A4-B1-C2-D3-E4-F5  Intel(R) Wi-Fi 6 AX201 160MHz

Filters:
 Id  Name
"""

    def test_parse(self):
        ads = parse_adapter_list(self.SAMPLE)
        self.assertEqual([a.id for a in ads], ["9", "12"])
        self.assertEqual(ads[1].name, "Intel(R) Wi-Fi 6 AX201 160MHz")


if __name__ == "__main__":
    unittest.main()
