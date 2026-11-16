from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tray_status import tray_presentation


class TrayTests(unittest.TestCase):
    def setUp(self):
        self.status = {"running": True, "picked": 6064, "picked_name": "宝可梦", "error": "",
                       "probe_age_seconds": 1, "probe_interval": 10,
                       "results": {"宝可梦:6064": {"reachable": True, "http_status": 401}}}

    def test_colors_follow_openai_response(self):
        for code, expected in [(200, "green"), (204, "green"), (401, "green"),
                               (429, "amber"), (500, "amber"), (503, "amber"), (403, "red")]:
            with self.subTest(code=code):
                self.status["results"]["宝可梦:6064"].update(http_status=code, reachable=code != 403)
                color, title = tray_presentation(self.status)
                self.assertEqual(color, expected)
                self.assertIn("宝可梦:6064", title)
                if expected == "amber":
                    self.assertIn(str(code), title)

    def test_unchecked_or_stale_probe_never_stays_green(self):
        for age in (None, 31, 80):
            with self.subTest(age=age):
                self.status["probe_age_seconds"] = age
                self.assertEqual(tray_presentation(self.status)[0], "amber")

    def test_stopped_or_missing_gateway_is_gray(self):
        self.assertEqual(tray_presentation(None)[0], "gray")
        self.status["running"] = False
        self.assertEqual(tray_presentation(self.status)[0], "gray")

    def test_failed_start_is_red_and_probe_error_is_amber(self):
        self.status["error"] = "检查失败"
        self.assertEqual(tray_presentation(self.status)[0], "amber")
        self.status["running"] = False
        self.assertEqual(tray_presentation(self.status)[0], "red")

    def test_another_exit_success_does_not_make_selected_exit_green(self):
        self.status["results"]["Clash:7890"] = {"reachable": True, "http_status": 401}
        self.status["results"]["宝可梦:6064"] = {"reachable": False, "http_status": None}
        self.assertEqual(tray_presentation(self.status)[0], "red")
        self.status["picked"] = None
        self.assertEqual(tray_presentation(self.status)[0], "red")

    def test_missing_or_old_probe_format_requires_confirmation(self):
        self.status["results"] = {}
        self.assertEqual(tray_presentation(self.status)[0], "amber")
        self.status["results"]["宝可梦:6064"] = {"reachable": True, "note": "可达"}
        self.assertEqual(tray_presentation(self.status)[0], "amber")

    def test_tooltip_handles_long_emoji_names(self):
        name = "🟢" * 60
        self.status["picked_name"] = name
        self.status["results"][name + ":6064"] = {"reachable": True, "http_status": 401}
        color, title = tray_presentation(self.status)
        self.assertEqual(color, "green")
        self.assertLessEqual(len(title.encode("utf-16-le")), 240)
        self.assertIn("OpenAI 网络可达", title)

    def test_status_watcher_recovers_after_read_timeout(self):
        import proxygate_app as app
        updates = []
        def pause(_):
            if len(updates) == 2:
                app._quitting = True
        with patch.object(app, "_quitting", False), patch.object(app, "read_status", side_effect=[
                subprocess.TimeoutExpired("tasklist", 4), self.status]), patch.object(app.time, "sleep", side_effect=pause):
            app.watch_tray(lambda *state: updates.append(state))
        self.assertEqual([state[0] for state in updates], ["gray", "green"])
