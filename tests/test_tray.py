from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tray_status import tray_presentation, selected_latency, compact_latency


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

    def test_latency_uses_only_fresh_selected_exit(self):
        self.status["results"]["宝可梦:6064"]["latency_ms"] = 235
        self.status["results"]["Other:7890"] = {"reachable": True, "http_status": 401, "latency_ms": 12}
        self.assertEqual(selected_latency(self.status), 235)
        self.assertIn("HTTPS 235 ms", tray_presentation(self.status)[1])
        for changes in ({"running": False}, {"probe_age_seconds": None}, {"probe_age_seconds": 31},
                        {"picked": 8888}, {"error": "检查失败"}, {"confirmation": {"port": 6064, "attempt": 1, "limit": 3}}):
            with self.subTest(changes=changes), patch.dict(self.status, changes):
                self.assertIsNone(selected_latency(self.status))
                self.assertNotIn("235 ms", tray_presentation(self.status)[1])

    def test_restricted_response_retains_real_latency_but_failed_probe_does_not(self):
        result = self.status["results"]["宝可梦:6064"]
        for code in (429, 503):
            result.update(http_status=code, latency_ms=1300)
            self.assertEqual(selected_latency(self.status), 1300)
            self.assertEqual(tray_presentation(self.status)[0], "amber")
        result.update(http_status=403, reachable=False)
        self.assertIsNone(selected_latency(self.status))

    def test_latency_missing_invalid_or_unmeasured_is_not_displayed(self):
        self.assertIsNone(selected_latency(self.status))
        for value in (None, -1, "250", True, float("nan"), float("inf")):
            self.status["results"]["宝可梦:6064"]["latency_ms"] = value
            self.assertIsNone(selected_latency(self.status))

    def test_latency_change_refreshes_native_state_even_when_health_color_is_same(self):
        import copy
        import proxygate_app as app
        first = copy.deepcopy(self.status)
        first["results"]["宝可梦:6064"]["latency_ms"] = 127
        second = copy.deepcopy(first)
        second["results"]["宝可梦:6064"]["latency_ms"] = 832
        updates = []
        def pause(_):
            if len(updates) == 2:
                app._quitting = True
        with patch.object(app, "_quitting", False), patch.object(app, "read_status", side_effect=[first, second]), \
             patch.object(app.time, "sleep", side_effect=pause):
            app.watch_tray(lambda *state: updates.append(state))
        self.assertEqual([state[0] for state in updates], ["green", "green"])
        self.assertEqual([state[2] for state in updates], [127, 832])

    def test_windows_reuses_identical_badge_and_releases_replaced_images(self):
        from tray_windows import TrayImages
        icon, gray = MagicMock(), MagicMock()
        images = TrayImages({"gray": gray})
        first, second = MagicMock(), MagicMock()
        with patch("tray_windows.latency_icon", side_effect=[first, second]) as draw:
            images.apply(icon, "green", 1201)
            images.apply(icon, "green", 1204)
            draw.assert_called_once_with(1201, "green")
            first.close.assert_not_called()
            images.apply(icon, "amber", 1204)
            first.close.assert_called_once()
            self.assertIs(icon.icon, second)
            images.apply(icon, "gray", None)
            second.close.assert_called_once()
            self.assertIs(icon.icon, gray)
            gray.close.assert_not_called()
            images.close()
            gray.close.assert_called_once()

    def test_windows_compact_readout_keeps_seconds_explicit(self):
        for value, expected in ((None, ""), (0, "0"), (48, "48"), (999, "999"), (1234, "1.2s")):
            self.assertEqual(compact_latency(value), expected)

    @unittest.skipUnless(sys.platform == "darwin", "Native macOS menu bar")
    def test_appearance_feedback_does_not_replace_an_identical_image(self):
        import AppKit
        from tray_mac import CompactStatusIcon

        renderer = CompactStatusIcon(Path(__file__).resolve().parents[1])
        button = MagicMock()
        button.image.side_effect = lambda: button.setImage_.call_args.args[0] if button.setImage_.called else None
        appearance = button.effectiveAppearance().bestMatchFromAppearancesWithNames_
        appearance.return_value = AppKit.NSAppearanceNameAqua
        with patch.object(renderer, "render", wraps=renderer.render) as render:
            renderer.apply(button, "green", 1201)
            for _ in range(20):
                renderer.apply(button, "green", 1204)  # Both display 1.2s.
            self.assertEqual(render.call_count, 1)
            self.assertEqual(button.setImage_.call_count, 1)
            appearance.return_value = AppKit.NSAppearanceNameDarkAqua
            renderer.apply(button, "green", 1204)
            renderer.apply(button, "red", None)
            self.assertEqual(button.setImage_.call_count, 3)
            self.assertEqual(button.setTitle_.call_count, 1)

    @unittest.skipUnless(sys.platform == "win32", "Native Windows font rendering")
    def test_windows_numeric_icon_changes_pixels_when_latency_changes(self):
        from tray_windows import latency_icon
        first, second = latency_icon(127, "green"), latency_icon(832, "green")
        self.assertEqual(first.size, (64, 64))
        self.assertIsNotNone(first.getbbox())
        self.assertNotEqual(first.tobytes(), second.tobytes())
        self.assertNotEqual(first.tobytes(), latency_icon(127, "amber").tobytes())

    @unittest.skipUnless(sys.platform == "win32", "Native Windows font rendering")
    def test_windows_three_digit_readout_fills_height_without_outline(self):
        from tray_windows import latency_icon
        image = latency_icon(405, "green")
        ink = image.convert("L").point(lambda value: 255 if value > 230 else 0)
        left, top, right, bottom = ink.getbbox()
        self.assertGreaterEqual(bottom-top, 44)
        self.assertLessEqual(right-left, 56)
        self.assertEqual(image.getpixel((0, 0))[3], 0)  # transparent rounded corner
        self.assertEqual(image.getpixel((3, 32))[3], 255)  # solid contrast behind the digits
