import unittest

from packet_monitor.pktmon import parse_adapter_list, realtime_args


class PktmonTests(unittest.TestCase):
    # Matches what validate_pktmon.py parsed from real `pktmon list` output.
    SAMPLE = """
Network Adapters:
 Id  MAC Address        Name
 --  -----------        ----
 12  64-4E-D7-EE-ED-71  Realtek Gaming GbE Family Controller
 13  30-F6-EF-92-87-B8  Intel(R) Wi-Fi 6E AX211 160MHz
"""

    def test_parse_adapters(self):
        ads = parse_adapter_list(self.SAMPLE)
        self.assertEqual([a.id for a in ads], ["12", "13"])
        self.assertEqual(ads[1].name, "Intel(R) Wi-Fi 6E AX211 160MHz")

    def test_realtime_args_no_filter_full_packets(self):
        args = realtime_args("12")
        self.assertEqual(args[args.index("--comp") + 1], "12")
        self.assertEqual(args[args.index("--pkt-size") + 1], "0")
        self.assertIn("real-time", args)
        self.assertNotIn("filter", args)


if __name__ == "__main__":
    unittest.main()
