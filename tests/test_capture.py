"""CaptureWorker with pktmon replaced by fakes (no Windows/admin needed)."""
import os
import queue
import tempfile
import time
import unittest
from unittest import mock

from packet_monitor import capture
from tests import helpers as h


class FakePktmon:
    def __init__(self):
        self.calls = []

    def start(self, path, comp):
        self.calls.append(("start", comp))
        with open(path, "wb") as f:
            f.write(b"etl")

    def stop(self, check=True):
        self.calls.append(("stop", check))
        return ""

    def remove_filters(self):
        self.calls.append(("filter remove",))

    def convert_to_pcapng(self, etl, out):
        with open(out, "wb") as f:
            f.write(h.pcapng([h.eth(0x0806, h.arp_request())] * 3))


class CaptureTests(unittest.TestCase):
    def test_rolling_chunks(self):
        fake = FakePktmon()
        q = queue.Queue()
        with tempfile.TemporaryDirectory() as d, mock.patch.multiple(
                capture.pktmon, start=fake.start, stop=fake.stop,
                remove_filters=fake.remove_filters, convert_to_pcapng=fake.convert_to_pcapng):
            w = capture.CaptureWorker(q, "9", chunk_seconds=0.05, workdir=d)
            w.start()
            time.sleep(0.3)
            w.request_stop()
            w.join(5)
            self.assertFalse(w.is_alive())
            self.assertEqual(os.listdir(d), [])  # chunk files cleaned up
        msgs = []
        while not q.empty():
            msgs.append(q.get())
        packets = [p for k, v in msgs if k == "packets" for p in v]
        self.assertGreaterEqual(len(packets), 6)
        self.assertTrue(all(p.protocol == "ARP" for p in packets))
        self.assertEqual(msgs[-1][0], "stopped")
        self.assertIn(("filter remove",), fake.calls)
        self.assertIn(("start", "9"), fake.calls)
        starts = sum(1 for c in fake.calls if c[0] == "start")
        stops = sum(1 for c in fake.calls if c == ("stop", True))
        self.assertEqual(starts, stops)  # every session stopped

    def test_error_reported_and_session_stopped(self):
        q = queue.Queue()
        fake = FakePktmon()

        def bad_convert(etl, out):
            raise RuntimeError("boom")

        with tempfile.TemporaryDirectory() as d, mock.patch.multiple(
                capture.pktmon, start=fake.start, stop=fake.stop,
                remove_filters=fake.remove_filters, convert_to_pcapng=bad_convert):
            w = capture.CaptureWorker(q, chunk_seconds=0.05, workdir=d)
            w.start()
            w.join(5)
        msgs = [q.get() for _ in range(q.qsize())]
        self.assertIn(("error", "boom"), msgs)
        self.assertEqual(msgs[-1], ("stopped", None))
        self.assertEqual(fake.calls[-1], ("stop", False))  # running session closed


if __name__ == "__main__":
    unittest.main()
