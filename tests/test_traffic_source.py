from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from traffic import TrafficMeter, get_traffic
from traffic_source import SourceComparison


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.start = int(time.time()) - 300
        meter = TrafficMeter(self.root)
        meter.started = self.start
        meter.flush()
        self.comparison = SourceComparison(self.root)

    def read(self):
        return self.comparison.report("2020-01-01", str(date.today()))

    @patch("traffic_source.iter_flows")
    def test_rebuild_restart_end_boundary_and_no_double_count(self, flows):
        t = self.start
        flows.return_value = [(t, t+1, "Codex", "chatgpt.com", 20),
                              (t, t+60, "Chrome", "IP 地址", 10)]
        self.assertEqual(self.read()["total"], 0)
        self.comparison.update(t+60)
        self.assertEqual(self.read()["total"], 20)
        self.comparison = SourceComparison(self.root)
        self.comparison.update(t+120)
        self.comparison.update(t+120)
        self.assertEqual(flows.call_count, 2)
        self.assertEqual(self.read()["total"], 30)
        self.assertEqual(self.read()["named"], 20)
        self.assertEqual(self.read()["rows"][0]["category"], "OpenAI")
        self.assertEqual(self.comparison.report("2001-01-01", "2001-01-02")["rows"], [])
        self.assertEqual(get_traffic(self.root)["up"], 0)
        self.assertEqual(get_traffic(self.root)["down"], 0)

    @patch("traffic_source.iter_flows")
    def test_failed_batch_does_not_commit_or_lose_opens(self, flows):
        t = self.start
        def bad(start, end, pending):
            pending["xyz"] = "sensitive"
            yield (t, t+1, "Codex", "chatgpt.com", 30)
            raise RuntimeError("log interrupted")
        flows.side_effect = bad
        with self.assertRaises(RuntimeError):
            self.comparison.update(t+30)
        self.assertEqual(self.read()["updated_at"], 0)
        self.assertEqual(self.comparison.pending, {})
        flows.side_effect = None
        flows.return_value = [(t, t+1, "Codex", "chatgpt.com", 30)]
        self.comparison.update(t+60)
        self.assertEqual(self.read()["total"], 30)
        self.assertNotIn(b"sensitive", self.comparison.path.read_bytes())
