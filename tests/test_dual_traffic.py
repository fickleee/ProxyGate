"""Exercise the real relay and traffic ledger with isolated dual-probe decisions."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import Mock, patch

from test_dual_probe import make_dual_result
from proxygate_core import Gateway, atomic_json
from traffic import TrafficMeter, get_traffic


class DualTrafficTests(unittest.TestCase):
    request = b"CONNECT relay.test:443 HTTP/1.1\r\n\r\n"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        config = self.root / "config.json"
        atomic_json(config, {
            "listen_port": 7890, "auto_discover": False, "shadow_port": None,
            "backends": [{"name": "Primary", "port": 6064, "enabled": True},
                         {"name": "Backup", "port": 7892, "enabled": True}],
        })
        self.gate = Gateway(config, self.root / "state.json", self.root / "log")
        self.gate._sync_terminal_env = Mock()
        self.meter = self.gate.traffic = TrafficMeter(self.root)
        self.meter.begin = Mock(wraps=self.meter.begin)
        self.meter.finish = Mock(wraps=self.meter.finish)
        self.refresh(make_dual_result(oa_lat=30, gg_lat=30), make_dual_result())
        self.assertEqual(self.gate.picked, (6064, "Primary"))
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.addCleanup(self.pool.shutdown)
        self.client, self.inlet = self.pair()
        self.outlet, self.server = self.pair()

    def pair(self):
        sockets = socket.socketpair()
        def _close(a, b):
            for sock in (a, b):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
        for sock in sockets:
            sock.settimeout(3)
        self.addCleanup(_close, sockets[0], sockets[1])
        return sockets

    def refresh(self, primary, backup):
        self.gate.check_backend = {6064: primary, 7892: backup}.__getitem__
        self.gate.checked_at = 0
        self.gate.refresh(True)

    def exchange(self, request, reply):
        self.client.sendall(request)
        with self.server.makefile("rb") as reader:
            self.assertEqual(reader.read(len(request)), request)
        self.server.sendall(reply)
        with self.client.makefile("rb") as reader:
            self.assertEqual(reader.read(len(reply)), reply)

    def assert_settled(self, backend, up, down):
        self.meter.begin.assert_called_once()
        self.meter.finish.assert_called_once()
        self.assertFalse(self.meter._active)
        self.assertFalse(self.gate._tunnels)
        self.assertEqual(self.gate.forwarding["active"], 0)
        self.assertEqual(self.gate.forwarding["io_errors"], 0)
        self.assertNotIn("_tunnel", self.gate.recent_flows[-1])
        self.assertNotIn("_transfer", self.gate.recent_flows[-1])
        self.meter.flush()
        self.meter.flush()
        report = get_traffic(self.root)
        self.assertEqual(report["backends"], [{"name": backend, "up": up, "down": down}])
        self.assertEqual(report["destinations"][0]["name"], "relay.test")

    def test_windows_wait_rechecks_eviction_but_keeps_idle_tunnels(self):
        ready = Mock()
        tunnel = {"evicted": False}
        ready.select.side_effect = [[], [], ["ready"]]
        self.assertEqual(Gateway._wait_for_io(ready, tunnel), ["ready"])
        self.assertEqual(ready.select.call_count, 3)

        def switched(timeout):
            self.assertLessEqual(timeout, 0.5)
            tunnel["evicted"] = True
            return []

        ready.select.side_effect = switched
        self.assertEqual(Gateway._wait_for_io(ready, tunnel), [])
        self.assertEqual(ready.select.call_count, 4)

    def test_live_delta_and_region_eviction_settle_once_on_original_backend(self):
        with patch("proxygate_core.socket.create_connection", return_value=self.outlet):
            worker = self.pool.submit(self.gate._handle, self.inlet)
            self.exchange(self.request, b"ok")
            self.meter.flush()
            self.assertEqual(get_traffic(self.root)["up"], len(self.request))
            # A faster healthy route in the same region must leave this tunnel alive.
            fast = make_dual_result(oa_lat=30, gg_lat=30)
            slow = make_dual_result(oa_lat=900, gg_lat=900)
            self.gate._last_switch_at = 0.0
            for _ in range(4):
                self.refresh(slow, fast)
            self.assertEqual(self.gate.picked, (7892, "Backup"))
            self.meter.finish.assert_not_called()
            self.exchange(b"tail", b"reply")
            # The old, still active port now loses Gemini eligibility.
            self.refresh(make_dual_result(gg_ok=False, gg_region="HK", gg_region_blocked=True), fast)
            worker.result(timeout=3)
        self.assertEqual(self.gate.recent_flows[-1]["stage"], "切换出口断开")
        self.assert_settled("Primary · 6064", len(self.request) + 4, 7)

    def test_invalidation_during_connect_only_meters_the_successful_fallback(self):
        stale, old_server = self.pair()
        attempts = []

        def connect(address, timeout):
            port = address[1]
            attempts.append(port)
            if port == 6064:
                # Invalidate the selected port after selection but before registration.
                self.gate._drop_backend_tunnels(port)
                return stale
            return self.outlet

        with patch("proxygate_core.socket.create_connection", side_effect=connect):
            worker = self.pool.submit(self.gate._handle, self.inlet)
            self.exchange(self.request, b"ok")
            self.client.shutdown(socket.SHUT_WR)
            worker.result(timeout=3)
        self.assertEqual(attempts, [6064, 7892])
        self.assertEqual(old_server.recv(1), b"")
        self.assert_settled("Backup · 7892", len(self.request), 2)
