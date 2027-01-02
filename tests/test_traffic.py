from contextlib import closing
import json
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import Mock, patch

from proxygate_core import Gateway, ProbeResult
from traffic import TrafficMeter, Transfer, UNKNOWN, get_traffic


class TrafficTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.meter = TrafficMeter(self.root)
        self.flow = {}
        self.client, self.upstream = Mock(), Mock()
        self.client.getpeername.return_value = ("127.0.0.1", 45120)
        self.client.getsockname.return_value = ("127.0.0.1", 7890)
        self.upstream.getsockname.return_value = ("127.0.0.1", 45121)

    def begin(self):
        return self.meter.begin(self.flow, self.client, self.upstream, 2500, "Local")

    def test_split_handshake_never_keeps_path_or_credentials(self):
        for chunks, expected in [
            ([b"CON", b"NECT Api.Example.COM:443 HTTP/1.1\r\nHeader: password"], "api.example.com"),
            ([b"GET http://user:password@abc.example:8100/private?key=test HTTP/1.0\n"], "abc.example"),
            ([b"\x05\x01\x00", b"\x05\x01", b"\x00\x03\x08test.org\x01\xbb"], "test.org"),
            ([b"\x05\x01\x02"], UNKNOWN),
            ([b"CONNECT [::1]:443 HTTP/1.1\r\n"], "IP 地址"),
            ([b"CONNECT 192.168.1.2:443 HTTP/1.1\n"], "IP 地址"),
            ([b"GET http://evil<#fragment HTTP/1.0\n"], UNKNOWN),
            ([b"G"*1100], UNKNOWN),
        ]:
            t = Transfer({}, None, None, "test")
            for chunk in chunks:
                t.inspect(chunk)
            self.assertEqual(t.destination, expected)
            self.assertFalse(t.prefix)

    def test_active_deltas_final_close_and_restart_count_once(self):
        t = self.begin()
        t.inspect(b"CONNECT EXAMPLE.org:443 HTTP/1.1\r\nSecret: sensitive-value")
        self.flow.update(up_bytes=100, down_bytes=1024)
        with (patch("traffic.resolve_apps", return_value={(45120, 7890): "Chrome"}),
              patch("traffic.resolve_routes", return_value={(45121, 2500): "test 3x"})):
            self.meter._identify()
        self.meter.flush()
        self.assertEqual(get_traffic(self.root)["down"], 1024)
        self.flow.update(up_bytes=130, down_bytes=2048)
        self.meter.flush()
        self.flow.update(up_bytes=150)
        self.meter.finish(t)
        self.meter.flush()
        self.meter.flush()
        restarted = TrafficMeter(self.root)
        restarted.flush()
        result = get_traffic(self.root, 7)
        self.assertEqual((result["up"], result["down"]), (150, 2048))
        for group, value in (("apps", "Chrome"), ("destinations", "example.org"),
                             ("backends", "Local · 2500"), ("routes", "test 3x")):
            extra = {"category": "其他网站"} if group == "destinations" else {}
            self.assertEqual(result[group], [{"name": value, "up": 150, "down": 2048, **extra}])
        self.assertNotIn(b"sensitive-value", self.meter.db.read_bytes())
        self.assertEqual(get_traffic(self.root, 1, "", "Chrome")["down"], 2048)
        self.assertEqual(get_traffic(self.root, 1, "", "' OR 1=1 --")["up"], 0)
        self.assertEqual(len(get_traffic(self.root, 1)["hours"]), 24)

    def test_failure_retry_preserves_new_bytes(self):
        t = self.begin()
        self.flow.update(up_bytes=30, down_bytes=17)
        with patch.object(self.meter, "_write", side_effect=sqlite3.OperationalError):
            with self.assertRaises(sqlite3.OperationalError):
                self.meter.flush()
        self.flow.update(up_bytes=45)
        self.meter.finish(t)
        self.meter.flush()
        self.assertEqual(get_traffic(self.root)["apps"], [{"name": UNKNOWN, "up": 45, "down": 17}])

    def test_history_preserved_hints_separate_filters_reconcile(self):
        hour = time.strftime("%Y-%m-%d %H")
        rows = {(hour, owner, target, exit_name, UNKNOWN): (n, n) for owner, target, exit_name, n in [
            (UNKNOWN, "IP 地址", "Bird", 20), ("ProxyBridge 中转", "chatgpt.com", "Clash", 10),
            (UNKNOWN, "jetski-webchannel.googleapis.com", "Bird", 5),
            ("Chrome", "chatgpt.com", "Bird", 3), ("Codex", "chatgpt.com", "Bird", 1),
            ("Codex 远控（采样）", "远控通道（未采集域名）", "Clash 2", 1)]}
        self.meter._write(rows, int(time.time()))
        before = self.meter.db.read_bytes()
        all_rows = get_traffic(self.root)
        self.assertEqual(all_rows["coverage"], dict(named=38, identified=8, relay=20, inferred=10))
        for dim in ("apps", "backends", "routes", "destinations", "categories", "days"):
            self.assertEqual(sum(row["down"] for row in all_rows[dim]), 40)
        self.assertEqual(get_traffic(self.root, 7, "", "未识别（仅 IP）")["up"], 20)
        self.assertEqual(get_traffic(self.root, 7, "", "Antigravity（推测）")["down"], 5)
        self.assertEqual(get_traffic(self.root, 7, "", "Chrome", "OpenAI", "Bird")["up"], 3)
        self.assertEqual(get_traffic(self.root, 7, "", "", "OpenAI", "Clash")["up"], 10)
        self.assertEqual(get_traffic(self.root, backend="' OR 1=1 --")["up"], 0)
        self.assertEqual(before, self.meter.db.read_bytes())

    def test_retention_calendar_and_date_filter(self):
        today = date.today()
        rows = {(str(today - timedelta(days=i))+" 09", "A", "test.org", "B", UNKNOWN): (1, 2)
                for i in range(32)}
        self.meter._write(rows, int(time.time()))
        TrafficMeter(self.root).flush()
        self.assertEqual(get_traffic(self.root, 30)["down"], 60)
        seven = get_traffic(self.root)
        self.assertEqual((len(seven["days"]),seven["up"]), (7, 7))
        yesterday = get_traffic(self.root, day=str(today-timedelta(days=1)))
        self.assertEqual(yesterday["hours"][9]["up"], 1)
        self.assertEqual(get_traffic(self.root, day=str(today-timedelta(days=30)))["up"], 0)
        self.assertRaises(ValueError, get_traffic, self.root, 90)

    def test_real_forward_counts_only_the_successful_backend(self):
        gate = Gateway(self.root/"config", self.root/"status", self.root/"log")
        gate.traffic = self.meter
        with socket.socket() as backend, socket.socket() as blocked:
            backend.bind(("127.0.0.1",0))
            backend.listen()
            backend.settimeout(10)
            blocked.bind(("127.0.0.1",0))
            port = backend.getsockname()[1]
            gate.picked = (blocked.getsockname()[1], "first")
            blocked.close()
            gate._candidates = [gate.picked, (port,"second")]
            gate.results = {f"{name}:{p}": ProbeResult(10,True,5,"OK",401)
                            for p,name in gate._candidates}
            client, gateway_side = socket.socketpair()
            with client, gateway_side:
                thread = threading.Thread(target=gate._handle, args=(gateway_side,), daemon=True)
                thread.start()
                client.settimeout(10)
                payload = b"GET http://static.test/private?secret=x HTTP/1.1\r\n\r\n"
                client.sendall(payload)
                server, _ = backend.accept()
                with server:
                    server.settimeout(3)
                    with server.makefile("rb") as reader:
                        self.assertEqual(reader.read(len(payload)), payload)
                    server.sendall(b"ok")
                    self.assertEqual(client.recv(2), b"ok")
                thread.join(3)
                self.assertFalse(thread.is_alive())
        self.meter.flush()
        result = get_traffic(self.root)
        self.assertEqual(result["backends"], [{"name":f"second · {port}", "up":len(payload), "down":2}])
        self.assertEqual(result["destinations"][0]["name"], "static.test")
        self.assertNotIn("static.test", json.dumps(gate.recent_flows))
        self.assertNotIn(b"private", self.meter.db.read_bytes())

    def test_empty_collection_table_returns_not_ready_instead_of_crashing(self):
        # 1. Fresh empty SQLite file before CREATE TABLE commits.
        with closing(sqlite3.connect(self.meter.db)):
            pass
        res = get_traffic(self.root)
        self.assertFalse(res["ok"])
        self.assertIn("尚未收到网关统计", res["error"])
        # 2. Tables exist but collection has 0 rows.
        with closing(sqlite3.connect(self.meter.db)) as db, db:
            db.execute("CREATE TABLE collection (id INTEGER PRIMARY KEY, started INTEGER, updated INTEGER)")
            db.execute("CREATE TABLE usage (hour TEXT, app TEXT, destination TEXT, backend TEXT, route TEXT, up INTEGER, down INTEGER)")
        res = get_traffic(self.root)
        self.assertFalse(res["ok"])
        self.assertIn("尚未收到网关统计", res["error"])

    def test_run_loop_identifies_before_first_flush(self):
        order = []
        def fake_identify():
            order.append("identify")
        def fake_flush():
            order.append("flush")
            self.meter._stop.set()
        with patch.object(self.meter, "_identify", side_effect=fake_identify), \
             patch.object(self.meter, "flush", side_effect=fake_flush):
            self.meter._run()
        self.assertEqual(order[:2], ["identify", "flush"])

    def test_close_flushes_pending_bytes_even_if_worker_thread_does_not_exit_in_time(self):
        t = self.begin()
        self.flow.update(up_bytes=512, down_bytes=1024)
        self.meter.finish(t)
        with patch.object(self.meter._thread, "join", return_value=None):
            self.meter.close()
        res = get_traffic(self.root)
        self.assertTrue(res["ok"])
        self.assertEqual((res["up"], res["down"]), (512, 1024))

    def test_pre_identified_app_and_attempt0_live_retry_fallback(self):
        # Known app (e.g. gateway self-probe) skips wake and keeps its direct label.
        t_self = self.meter.begin(self.flow, self.client, self.upstream, 2500, "Local", app="ProxyGate")
        self.assertEqual(t_self.app, "ProxyGate")
        self.assertFalse(self.meter._wake.is_set())
        self.meter.finish(t_self)

        # Unknown live peer missed by lsof on attempt 0 immediately triggers retry=True (nettop fallback).
        t_live = self.begin()
        self.assertTrue(self.meter._wake.is_set())
        calls = []
        def fake_resolve(peers, retry=False):
            calls.append((set(peers), retry))
            return {(45120, 7890): "ProxyBridge 中转"} if retry else {}
        with patch("traffic.resolve_apps", side_effect=fake_resolve), \
             patch("traffic.resolve_routes", return_value={}):
            self.meter._identify()
        self.assertEqual(t_live.app, "ProxyBridge 中转")
        self.assertEqual(calls, [({(45120, 7890)}, False), ({(45120, 7890)}, True)])
        self.meter.finish(t_live)

        # Fast lsof hit for transfer A commits BEFORE slow retry=True runs for transfer B,
        # so A finishing mid-retry still books under Chrome instead of UNKNOWN.
        self.meter._last_retry_at = 0.0
        flow_a, flow_b = {"up_bytes": 17, "down_bytes": 0}, {}
        c_a, u_a = Mock(), Mock()
        c_a.getpeername.return_value = ("127.0.0.1", 45201)
        c_a.getsockname.return_value = ("127.0.0.1", 7890)
        u_a.getsockname.return_value = ("127.0.0.1", 45202)
        c_b, u_b = Mock(), Mock()
        c_b.getpeername.return_value = ("127.0.0.1", 45203)
        c_b.getsockname.return_value = ("127.0.0.1", 7890)
        u_b.getsockname.return_value = ("127.0.0.1", 45204)
        t_a = self.meter.begin(flow_a, c_a, u_a, 2500, "Local")
        t_b = self.meter.begin(flow_b, c_b, u_b, 2500, "Local")
        def resolve_with_mid_finish(peers, retry=False):
            if not retry:
                return {(45201, 7890): "Chrome"}
            # Transfer A closes while B is in slow retry=True
            self.meter.finish(t_a)
            return {}
        with patch("traffic.resolve_apps", side_effect=resolve_with_mid_finish), \
             patch("traffic.resolve_routes", return_value={}):
            self.meter._identify()
            # Immediate second call does NOT re-run B (per-transfer backoff protects attempts)
            self.meter._identify()
        self.assertEqual(t_b.attempts, 1)
        self.meter.finish(t_b)
        self.meter.flush()
        self.assertEqual(get_traffic(self.root)["apps"], [{"name": "Chrome", "up": 17, "down": 0}])
