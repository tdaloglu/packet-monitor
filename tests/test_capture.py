"""CaptureWorker with pktmon replaced by a fake process replaying real output."""
import os
import queue
import threading
import unittest
from unittest import mock

from packet_monitor import capture

SAMPLE = os.path.join(os.path.dirname(__file__), "data", "realtime_sample.txt")


class FakeProc:
    """Replays sample lines, then blocks until 'pktmon stop' is called (like pktmon)."""

    def __init__(self, lines, stop_event, exit_on_its_own=False):
        self._lines, self._stop, self._own = lines, stop_event, exit_on_its_own
        self.returncode = None
        self.stdout = self._gen()

    def _gen(self):
        yield from self._lines
        if not self._own:
            self._stop.wait(5)
        self.returncode = 0 if not self._own else 1

    def wait(self, timeout=None):
        return self.returncode

    def poll(self):
        return self.returncode

    def kill(self):
        self.returncode = -9


class CaptureTests(unittest.TestCase):
    def run_worker(self, lines, own_exit=False, stop_after_first=True):
        stop_event = threading.Event()
        calls = []

        def fake_stop(check=True):
            calls.append("stop")
            if any(isinstance(c, tuple) for c in calls):  # only once the session runs
                stop_event.set()
            return ""

        def fake_popen(args, **kw):
            calls.append(("popen", args))
            return FakeProc(lines, stop_event, own_exit)

        q = queue.Queue()
        with mock.patch.object(capture.pktmon, "stop", fake_stop), \
             mock.patch.object(capture.pktmon, "remove_filters", lambda: calls.append("filter remove")), \
             mock.patch.object(capture.subprocess, "Popen", fake_popen):
            w = capture.CaptureWorker(q, "12")
            w.start()
            first = q.get(timeout=5)
            if stop_after_first and not own_exit:
                # wait until all sample packets arrived, then stop
                msgs = [first]
                while sum(len(v) for k, v in msgs if k == "packets") < 29:
                    msgs.append(q.get(timeout=5))
                w.request_stop()
            else:
                msgs = [first]
            w.join(10)
            self.assertFalse(w.is_alive())
        while not q.empty():
            msgs.append(q.get())
        return msgs, calls

    def test_stream_and_stop(self):
        with open(SAMPLE, encoding="utf-8") as f:
            lines = f.readlines()
        msgs, calls = self.run_worker(lines)
        packets = [p for k, v in msgs if k == "packets" for p in v]
        self.assertEqual(len(packets), 29)
        self.assertEqual(calls[:2], ["stop", "filter remove"])  # stale session cleared, filters removed
        self.assertIn("12", calls[2][1])                          # adapter id passed to pktmon
        self.assertEqual(msgs[-1], ("stopped", None))
        self.assertNotIn("error", [k for k, _ in msgs])

    def test_unexpected_exit_reported(self):
        msgs, _ = self.run_worker(["Access is denied.\n"], own_exit=True, stop_after_first=False)
        errors = [v for k, v in msgs if k == "error"]
        self.assertEqual(len(errors), 1)
        self.assertIn("Access is denied.", errors[0])
        self.assertEqual(msgs[-1], ("stopped", None))


if __name__ == "__main__":
    unittest.main()
