import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from proxygate_app import WindowsCallbacks
from proxygate_core import atomic_json
from scripts.smoke_test import read_gui_report


class WindowsTests(unittest.TestCase):
    def test_only_pending_async_callbacks_are_kept(self):
        callbacks = WindowsCallbacks()
        pending = Mock()
        callbacks["async"] = pending
        for i in range(10000):
            callbacks[str(i)] = None
        self.assertEqual(callbacks, {"async": pending})

    def test_report_is_utf8_even_on_legacy_windows_code_pages(self):
        read = Path.read_text
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "gui-smoke.json"
            data = {"ok": True, "title": "OpenAI 网络可达 · 飞鸟"}
            atomic_json(report, data)
            for encoding in ("cp1252", "gbk"):
                with self.subTest(encoding=encoding), patch.object(
                    Path, "read_text", lambda path, encoding=encoding: read(path, encoding=encoding)
                ):
                    self.assertEqual(read_gui_report(report, Mock()), data)

    def test_invalid_report_or_early_exit_fails_immediately(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "gui-smoke.json"
            gui = Mock()
            gui.poll.return_value = 1
            with self.assertRaisesRegex(RuntimeError, "code 1"):
                read_gui_report(report, gui)
            report.write_text("{", encoding="utf-8")
            with self.assertRaises(json.JSONDecodeError):
                read_gui_report(report, gui)
