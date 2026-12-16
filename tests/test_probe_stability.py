import copy
import errno
import sys
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from proxygate_core import Gateway, ProbeResult, atomic_json, flyingbird_running
from tray_status import tray_presentation


HEALTHY = ProbeResult(99990, True, 10, "可达", 401)
FAILED = ProbeResult(-1000, False, None, "OpenAI 响应超时", None, "timeout", "OpenAI 响应", "总探测时限 5 秒")


class ProbeStabilityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.cfg = {"listen_port": 7890, "auto_discover": False, "shadow_port": None,
                    "backends": [{"name": "A", "port": 6064, "enabled": True}]}
        atomic_json(root / "config.json", self.cfg)
        self.gate = Gateway(root / "config.json", root / "state.json", root / "log")
        self.gate.running = True
        self.gate.check_backend = Mock(return_value=HEALTHY)
        self.gate.refresh(True)

    def tearDown(self):
        self.gate.stop()
        self.temp.cleanup()

    def refresh(self):
        self.gate.checked_at = 0
        with patch("proxygate_core.CONFIRM_DELAY", 0):
            self.gate.refresh(True)

    def test_transient_failure_keeps_route_and_recovers_without_empty_exit(self):
        states = []
        write = self.gate.write_state
        def capture():
            states.append(self.gate.status())
            write()
        self.gate.write_state = capture
        self.gate.check_backend.side_effect = [FAILED, HEALTHY]
        self.refresh()
        self.assertEqual(self.gate.check_backend.call_count, 3)  # includes setup success
        pending = states[0]
        self.assertEqual(pending["picked"], 6064)
        self.assertFalse(pending["results"]["A:6064"]["reachable"])
        self.assertEqual(tray_presentation(pending)[0], "amber")
        self.assertEqual(tray_presentation(states[-1])[0], "green")
        self.assertFalse(any("暂无可用代理" in line for line in self.gate.logs))
        self.assertTrue(any("探测恢复" in line for line in self.gate.logs))

    def test_post_connect_failure_has_bounded_grace_and_fast_recovery(self):
        self.gate.check_backend.return_value = FAILED
        self.refresh()
        state = self.gate.status()
        self.assertTrue(state["degraded"])
        self.assertEqual(state["picked"], 6064)
        self.assertEqual(tray_presentation(state)[0], "amber")
        deadline = self.gate.grace_until
        with patch.object(self.gate, "_pump"), patch("proxygate_core.socket.create_connection") as connect:
            self.gate._handle(Mock())
        connect.assert_called_once()
        self.refresh()
        self.assertEqual(self.gate.grace_until, deadline)
        self.gate.check_backend.return_value = HEALTHY
        self.gate.checked_at -= 3
        self.gate.refresh()
        self.assertFalse(self.gate.status()["degraded"])
        self.assertEqual(tray_presentation(self.gate.status())[0], "green")

    def test_tls_eof_grace_expires_without_extension(self):
        self.gate.check_backend.return_value = FAILED._replace(stage="TLS 握手", failure_kind="tls")
        self.refresh()
        self.assertTrue(self.gate.grace_until)
        self.gate.grace_until = 1
        self.refresh()
        self.assertIsNone(self.gate.picked)
        self.assertFalse(self.gate.grace_until)

    def test_certificate_failure_ends_grace(self):
        self.gate.check_backend.return_value = FAILED
        self.refresh()
        self.gate.check_backend.return_value = FAILED._replace(failure_kind="certificate")
        self.refresh()
        self.assertIsNone(self.gate.picked)

    def test_gateway_path_failure_is_not_backend_failure(self):
        self.gate.cfg["shadow_port"] = 10809
        self.gate._shadow = Mock()
        self.gate.check_backend.side_effect = lambda port: FAILED if port == 10809 else HEALTHY
        self.gate.check_paths()
        status = self.gate.status()
        self.assertEqual(status["picked"], 6064)
        self.assertTrue(status["results"]["A:6064"]["reachable"])
        self.assertTrue(status["paths"]["7890"]["reachable"])
        self.assertFalse(status["paths"]["10809"]["reachable"])
        self.assertEqual(tray_presentation(status)[0], "amber")
        self.gate.check_backend.side_effect = None
        self.gate.check_paths()
        self.assertEqual(tray_presentation(self.gate.status())[0], "green")

    def test_three_failed_checks_clear_route_with_reasons(self):
        self.gate.check_backend.return_value = FAILED._replace(stage="连接本地代理", note="连接本地代理超时")
        self.refresh()
        self.assertEqual(self.gate.check_backend.call_count, 4)
        self.assertIsNone(self.gate.picked)
        self.assertIsNone(self.gate.confirmation)
        self.assertEqual(tray_presentation(self.gate.status())[0], "red")
        logs = "\n".join(self.gate.logs)
        self.assertIn("连接本地代理超时", logs)
        self.assertIn("连续 3 次失败", logs)
        result = self.gate.status()["results"]["A:6064"]
        self.assertEqual(result["stage"], "连接本地代理")
        self.assertEqual(result["consecutive_failures"], 3)

    def test_healthy_alternative_switches_immediately_without_confirmation(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["backends"].append({"name": "B", "port": 9435, "enabled": True})
        self.gate.save_config(cfg)
        self.gate.check_backend.side_effect = lambda p: FAILED if p == 6064 else HEALTHY
        self.refresh()
        self.assertEqual(self.gate.picked, (9435, "B"))
        self.assertIsNone(self.gate.confirmation)
        self.assertEqual(self.gate.check_backend.call_count, 3)

    def test_backup_recovers_during_confirmation(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["backends"].append({"name": "B", "port": 9435, "enabled": True})
        self.gate.save_config(cfg)
        backup = iter([FAILED, HEALTHY])
        self.gate.check_backend.side_effect = lambda p: FAILED if p == 6064 else next(backup)
        self.refresh()
        self.assertEqual(self.gate.picked, (9435, "B"))
        self.assertIsNone(self.gate.confirmation)
        self.assertFalse(any("暂无可用代理" in line for line in self.gate.logs))

    def test_certificate_failure_excludes_backup_from_confirmation(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["backends"].append({"name": "B", "port": 9435, "enabled": True})
        self.gate.save_config(cfg)
        cert = FAILED._replace(failure_kind="certificate")
        self.gate.check_backend.side_effect = lambda p: FAILED if p == 6064 else cert
        self.refresh()
        self.assertEqual(self.gate.picked, (6064, "A"))
        self.assertTrue(self.gate.status()["degraded"])
        self.assertEqual(sum(c.args == (9435,) for c in self.gate.check_backend.call_args_list), 1)

    def test_never_healthy_route_is_not_retained(self):
        self.gate.picked, self.gate.results = None, {}
        self.gate.check_backend.return_value = FAILED
        self.refresh()
        self.assertIsNone(self.gate.picked)
        self.assertEqual(self.gate.check_backend.call_count, 2)

    def test_certificate_error_does_not_retain_route(self):
        self.gate.check_backend.return_value = FAILED._replace(failure_kind="certificate", note="TLS 证书校验失败")
        self.refresh()
        self.assertIsNone(self.gate.picked)
        self.assertEqual(self.gate.check_backend.call_count, 2)

    def test_disable_during_confirmation_wins_over_probe_result(self):
        self.gate.check_backend.return_value = FAILED
        def disable(_):
            cfg = copy.deepcopy(self.cfg)
            cfg["backends"][0]["enabled"] = False
            self.gate.save_config(cfg)
            return False
        with patch.object(self.gate._stop, "wait", side_effect=disable):
            self.refresh()
        self.assertIsNone(self.gate.picked)
        self.assertIsNone(self.gate.confirmation)
        self.assertEqual(self.gate.check_backend.call_count, 2)

    def test_stop_cancels_confirmation_without_reprobe(self):
        self.gate.check_backend.return_value = FAILED
        with patch.object(self.gate._stop, "wait", side_effect=lambda _: (self.gate.stop(), False)[1]):
            self.refresh()
        self.assertFalse(self.gate.running)
        self.assertIsNone(self.gate.confirmation)
        self.assertEqual(self.gate.check_backend.call_count, 2)

    def test_forwarding_keeps_pending_route_without_waiting_for_probes(self):
        self.gate.results["A:6064"] = FAILED
        self.gate.confirmation = {"port": 6064, "attempt": 1, "limit": 3}
        with patch.object(self.gate, "refresh") as refresh, patch.object(self.gate, "_pump"), \
             patch("proxygate_core.socket.create_connection") as connect:
            self.gate._handle(Mock())
        refresh.assert_not_called()
        connect.assert_called_once_with(("127.0.0.1", 6064), 4)

    def test_failure_diagnostics_distinguish_local_connection_and_proxy_rejection(self):
        with patch("proxygate_core.socket.create_connection", side_effect=ConnectionRefusedError(errno.ECONNREFUSED, "refused")):
            result = Gateway.check_backend(self.gate, 6064)
        self.assertEqual(result.stage, "连接本地代理")
        self.assertIn("连接被拒绝", result.detail)
        sock = Mock()
        with patch("proxygate_core.socket.create_connection", return_value=sock), \
             patch.object(self.gate, "read_line", return_value=b"HTTP/1.1 407 Proxy Authentication Required\r\n"):
            result = Gateway.check_backend(self.gate, 6064)
        self.assertEqual(result.failure_kind, "proxy_connect")
        self.assertIn("407", result.detail)
        self.assertIsNone(result.http_status)  # proxy response is not an OpenAI response

    def test_unknown_port_owner_is_not_reported_as_flyingbird(self):
        self.gate.cfg["shadow_port"] = 7892
        with patch("proxygate_core.flyingbird_running", return_value=False), \
             patch.object(self.gate, "_listen", side_effect=OSError(errno.EADDRINUSE, "busy")):
            self.gate._shadow_update()
            self.gate._shadow_update()
        messages = [line for line in self.gate.logs if "兼容端口" in line]
        self.assertEqual(len(messages), 1)
        self.assertIn("其他程序", messages[0])
        self.assertNotIn("飞鸟", messages[0])

    def test_failed_identity_query_preserves_compatibility_listener(self):
        self.gate.cfg["shadow_port"] = 7892
        listener = self.gate._shadow = Mock()
        with patch("proxygate_core.flyingbird_running", side_effect=RuntimeError("query failed")):
            self.gate._shadow_update()
        listener.close.assert_not_called()
        self.assertIs(self.gate._shadow, listener)

    def test_real_flyingbird_identity_releases_only_compatibility_listener(self):
        self.gate.cfg["shadow_port"] = 7892
        listener = self.gate._shadow = Mock()
        main = self.gate._server = Mock()
        with patch("proxygate_core.flyingbird_running", return_value=True):
            self.gate._shadow_update()
        listener.close.assert_called_once()
        main.close.assert_not_called()
        self.assertIsNone(self.gate._shadow)
        self.assertIn("检测到飞鸟应用运行，已释放兼容端口 7892", self.gate.logs[-1])

    def test_flyingbird_matches_bundle_identity_only(self):
        app = Mock()
        app.localizedName.return_value = "FlyingBird ApexCore 飞鸟"
        app.bundleIdentifier.return_value = "com.example.audit"
        app.isTerminated.return_value = False
        appkit = Mock()
        appkit.NSWorkspace.sharedWorkspace.return_value.runningApplications.return_value = [app]
        objc = Mock()
        objc.autorelease_pool.side_effect = nullcontext
        with patch("proxygate_core.sys.platform", "darwin"), patch.dict(sys.modules, {"AppKit": appkit, "objc": objc}):
            self.assertFalse(flyingbird_running())
            for bundle in ("com.fbapp.clients.apex", "com.fbclient.app"):
                app.bundleIdentifier.return_value = bundle
                self.assertTrue(flyingbird_running())
            app.isTerminated.return_value = True
            self.assertFalse(flyingbird_running())

    @unittest.skipUnless(sys.platform == "darwin", "macOS launchd installer")
    def test_installer_waits_for_old_launchd_job_to_exit(self):
        from scripts import install_mac
        with patch.object(install_mac, "run", side_effect=[Mock(returncode=0), Mock(returncode=1), Mock()]) as run, \
             patch.object(install_mac.time, "sleep"):
            install_mac.bootstrap("com.zihan.chatgpt-proxybridge")
        self.assertEqual([c.args[0][1] for c in run.call_args_list], ["print", "print", "bootstrap"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
