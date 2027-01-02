import copy
import gzip
import json
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from proxygate_core import (
    Gateway,
    atomic_json,
    is_blocked_gemini_region,
    parse_gemini_app_region,
    parse_google_domain_region,
    parse_k4wwud_location,
    resolve_gemini_region,
)
from tray_status import selected_latency, tray_presentation


def make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100,
                     oa_code=401, gg_code=200, oa_rest=False, gg_rest=False,
                     oa_cert=False, gg_cert=False, oa_tls=False, gg_tls=False,
                     gg_region="JP", gg_region_blocked=False):
    def item(key, label, allow_401, ok, rest, cert, tls_err, lat, code, region="", region_blocked=False):
        if cert:
            return {
                "key": key, "label": label, "allow_401": allow_401,
                "reachable": False, "healthy": False, "restricted": False,
                "latency_ms": None, "http_status": None,
                "note": "TLS 证书校验失败", "failure_kind": "certificate",
                "stage": "TLS 握手", "detail": "证书错误 18", "region": "",
            }
        if tls_err:
            return {
                "key": key, "label": label, "allow_401": allow_401,
                "reachable": False, "healthy": False, "restricted": False,
                "latency_ms": None, "http_status": None,
                "note": "TLS 握手失败", "failure_kind": "tls",
                "stage": "TLS 握手", "detail": "EOF", "region": "",
            }
        if region_blocked:
            return {
                "key": key, "label": label, "allow_401": allow_401,
                "reachable": False, "healthy": False, "restricted": False,
                "latency_ms": float(lat), "http_status": code,
                "note": "地区不支持 · %s" % region, "failure_kind": "region",
                "stage": "%s 地区校验" % label, "detail": "检测地区 %s" % region, "region": region,
            }
        if ok:
            return {
                "key": key, "label": label, "allow_401": allow_401,
                "reachable": True, "healthy": True, "restricted": False,
                "latency_ms": float(lat), "http_status": code,
                "note": ("可达 · %s" % region if region else "可达"),
                "failure_kind": "", "stage": "", "detail": "", "region": region,
            }
        if rest:
            return {
                "key": key, "label": label, "allow_401": allow_401,
                "reachable": True, "healthy": False, "restricted": True,
                "latency_ms": float(lat), "http_status": code,
                "note": "目标服务暂时受限 · %s" % code, "failure_kind": "", "stage": "", "detail": "", "region": "",
            }
        return {
            "key": key, "label": label, "allow_401": allow_401,
            "reachable": False, "healthy": False, "restricted": False,
            "latency_ms": float(lat) if lat is not None else None, "http_status": code,
            "note": "%s 探测被拒 · HTTP %s" % (label, code), "failure_kind": "http",
            "stage": "%s 响应" % label, "detail": "HTTP %s" % code, "region": "",
        }

    return Gateway._combine_service_probes({
        "openai": item("openai", "OpenAI", True, oa_ok, oa_rest, oa_cert, oa_tls, oa_lat, oa_code),
        "google": item("google", "Gemini", False, gg_ok, gg_rest, gg_cert, gg_tls, gg_lat, gg_code,
                       region=gg_region if (gg_ok or gg_region_blocked) else "", region_blocked=gg_region_blocked),
    })


class DualProbeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.cfg = {
            "listen_port": 7890,
            "auto_discover": False,
            "shadow_port": None,
            "backends": [
                {"name": "FastOpenAIOnly", "port": 6064, "enabled": True},
                {"name": "DualSlow", "port": 7892, "enabled": True},
            ],
        }
        atomic_json(self.root / "config.json", self.cfg)
        self.gate = Gateway(self.root / "config.json", self.root / "state.json", self.root / "log")
        self.gate.running = True

    def tearDown(self):
        self.gate.stop()
        self.temp.cleanup()

    def test_dual_healthy_beats_faster_single_service_immediately(self):
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=False, oa_lat=40, gg_code=403)
            if p == 6064 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))

        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=False, oa_lat=40, gg_code=403)
            if p == 6064 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=800, gg_lat=700)
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))
        st = self.gate.status()
        res_fast = st["results"]["FastOpenAIOnly:6064"]
        res_dual = st["results"]["DualSlow:7892"]
        self.assertTrue(res_fast["services"]["openai"]["healthy"])
        self.assertFalse(res_fast["services"]["google"]["reachable"])
        self.assertTrue(res_dual["services"]["openai"]["healthy"])
        self.assertTrue(res_dual["services"]["google"]["healthy"])

    def test_single_service_directions_share_tier_and_respect_hysteresis(self):
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=False, gg_ok=True, oa_code=403, gg_lat=150)
            if p == 6064 else make_dual_result(oa_ok=True, gg_ok=False, oa_lat=400, gg_code=403)
        )
        self.gate.picked = (6064, "FastOpenAIOnly")
        self.gate.refresh(True)
        # Slower OpenAI-only must NOT override faster Google-only in the same single-service tier.
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))

    def test_same_tier_dual_healthy_keeps_hysteresis_and_switches_on_large_gap(self):
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=400, gg_lat=400)
            if p == 6064 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=350, gg_lat=350)
        )
        self.gate.picked = (6064, "FastOpenAIOnly")
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))

        # Large sustained gap during 5-minute dwell cooldown must still hold the active healthy route.
        self.gate._last_switch_at = time.monotonic()
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=900, gg_lat=900)
            if p == 6064 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=80, gg_lat=80)
        )
        for _ in range(4):
            self.gate.checked_at = 0
            self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))

        # Once dwell cooldown has elapsed, require 3 consecutive sustained rounds before switching.
        self.gate._last_switch_at = 0.0
        self.gate._latency_win_streak = (None, 0)
        for _ in range(2):
            self.gate.checked_at = 0
            self.gate.refresh(True)
            self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))

    def test_forwarding_fallback_prefers_dual_healthy_over_single_service(self):
        self.gate.picked = (6064, "A")
        self.gate._candidates = [(6064, "A"), (7892, "B_OpenAIOnly"), (37481, "C_Dual")]
        self.gate.results = {
            "A:6064": make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100),
            "B_OpenAIOnly:7892": make_dual_result(oa_ok=True, gg_ok=False, oa_lat=50, gg_code=403),
            "C_Dual:37481": make_dual_result(oa_ok=True, gg_ok=True, oa_lat=200, gg_lat=200),
        }
        tried = []
        def fake_connect(addr, timeout):
            tried.append(addr[1])
            if addr[1] == 6064:
                raise ConnectionRefusedError()
            return Mock()

        with patch("proxygate_core.socket.create_connection", side_effect=fake_connect), \
             patch.object(self.gate, "_pump"):
            self.gate._handle(Mock())
        # Must fail over to dual-healthy C (37481) BEFORE single-service B (7892).
        self.assertEqual(tried, [6064, 37481])

    def test_partial_gateway_path_degradation_triggers_warning(self):
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100)
            if p == 6064 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        # Entry 7890 loses Google while picked backend 6064 is dual-healthy -> must warn!
        self.gate.check_backend = lambda p: make_dual_result(oa_ok=True, gg_ok=False, oa_lat=100, gg_code=403)
        self.gate.check_paths()
        st = self.gate.status()
        self.assertFalse(st["paths"]["7890"]["healthy"])
        color, title = tray_presentation(st)
        self.assertEqual(color, "amber")
        self.assertIn("入口探测异常", title)

    def test_single_service_tls_failure_keeps_grace_despite_other_service_403(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["backends"] = [{"name": "Only", "port": 6064, "enabled": True}]
        self.gate.save_config(cfg)
        self.gate.check_backend = lambda p: make_dual_result(oa_ok=True, gg_ok=False, oa_lat=100, gg_code=403)
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "Only"))

        # Now OpenAI hits post-CONNECT TLS EOF while Google remains 403 -> must enter 30s grace.
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: make_dual_result(oa_ok=False, gg_ok=False, oa_tls=True, gg_code=403)
        with patch("proxygate_core.CONFIRM_DELAY", 0):
            self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "Only"))
        self.assertTrue(self.gate.status()["degraded"])

    def test_no_grace_when_only_previously_reachable_service_turns_403(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["backends"] = [{"name": "Only", "port": 6064, "enabled": True}]
        self.gate.save_config(cfg)
        self.gate.check_backend = lambda p: make_dual_result(oa_ok=True, gg_ok=False, oa_lat=100, gg_code=403)
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "Only"))

        # Previously working OpenAI is now explicitly rejected (403); a TLS error on already-403 Google must NOT grant grace.
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_tls=True)
        with patch("proxygate_core.CONFIRM_DELAY", 0):
            self.gate.refresh(True)
        self.assertIsNone(self.gate.picked)
        self.assertFalse(self.gate.status()["degraded"])

    def test_backup_certificate_failure_cannot_be_used_for_fallback_mid_batch(self):
        a, b, c = (6064, "A"), (7892, "B"), (37481, "C")
        dual = make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100)
        single = make_dual_result(oa_ok=True, gg_ok=False, oa_lat=100, gg_code=403)
        cert = make_dual_result(oa_ok=True, gg_ok=False, gg_cert=True)
        self.gate.picked = a
        self.gate._candidates = [a, b, c]
        self.gate.results = {"A:6064": dual, "B:7892": dual, "C:37481": single}

        b_done = threading.Event()
        release = threading.Event()
        def probe(port):
            if port == b[0]:
                return cert
            release.wait(3)
            return dual if port == a[0] else single

        self.gate.check_backend = probe
        orig_eject = self.gate._eject_certificate_port
        def traced_eject(port, res=None):
            orig_eject(port, res)
            if port == b[0]:
                b_done.set()

        with patch.object(self.gate, "_eject_certificate_port", side_effect=traced_eject):
            worker = threading.Thread(target=self.gate._probe_batch, args=(self.gate._candidates,))
            worker.start()
            try:
                self.assertTrue(b_done.wait(2))
                tried = []
                def connect(addr, timeout):
                    tried.append(addr[1])
                    if addr[1] == a[0]:
                        raise ConnectionRefusedError()
                    return Mock()
                with patch("proxygate_core.socket.create_connection", side_effect=connect), \
                     patch.object(self.gate, "_pump"):
                    self.gate._handle(Mock())
                # B failed certificate checks mid-batch -> must skip B (7892) and fall back to C (37481).
                self.assertEqual(tried, [6064, 37481])
            finally:
                release.set()
                worker.join(3)

    def test_manual_fallback_preserves_same_tier_hysteresis(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["backends"].append({"name": "PreferredDown", "port": 37481, "enabled": True})
        cfg["preferred_port"] = 37481
        self.gate.save_config(cfg)
        self.gate.picked = (6064, "FastOpenAIOnly")
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=False, oa_lat=150, gg_code=403) if p == 6064 else
            make_dual_result(oa_ok=False, gg_ok=True, oa_code=403, gg_lat=130) if p == 7892 else
            make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        # Preferred is down; 20ms gap between two single-service backups must NOT flap.
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))

    def test_certificate_failure_immediately_ejects_picked_and_aborts_sibling(self):
        self.gate.picked = (6064, "FastOpenAIOnly")
        self.gate._candidates = [(6064, "FastOpenAIOnly")]
        self.gate.results = {"FastOpenAIOnly:6064": make_dual_result(oa_ok=True, gg_ok=True)}

        # Simulate certificate failure on Google while OpenAI takes a long time unless aborted.
        def fake_target(port, key, host, path, label, allow_401=False, abort=None, active_socks=None, sock_lock=None):
            if key == "google":
                return {
                    "key": "google", "label": "Google", "allow_401": False,
                    "reachable": False, "healthy": False, "restricted": False,
                    "latency_ms": None, "http_status": None,
                    "note": "TLS 证书校验失败", "failure_kind": "certificate",
                    "stage": "TLS 握手", "detail": "证书错误 18",
                }
            # Wait for abort event to confirm sibling short-circuits promptly.
            if abort is not None:
                abort.wait(2.0)
            return {
                "key": "openai", "label": "OpenAI", "allow_401": True,
                "reachable": False, "healthy": False, "restricted": False,
                "latency_ms": None, "http_status": None,
                "note": "已取消", "failure_kind": "protocol",
                "stage": "连接本地代理", "detail": "已取消",
            }

        t0 = time.monotonic()
        with patch.object(self.gate, "_check_target", side_effect=fake_target):
            res = self.gate._probe_batch([(6064, "FastOpenAIOnly")])
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 1.0)
        self.assertEqual(res["FastOpenAIOnly:6064"].failure_kind, "certificate")
        self.assertIsNone(self.gate.picked)

    def test_google_only_fallback_works_when_openai_blocked(self):
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=False, gg_ok=True, oa_code=403, gg_lat=180)
            if p == 6064 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        st = self.gate.status()
        color, title = tray_presentation(st)
        self.assertEqual(color, "amber")
        self.assertIn("仅 Gemini 可达", title)
        self.assertEqual(selected_latency(st), 180)

    def test_manual_preference_respects_single_service_route_when_reachable(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["preferred_port"] = 6064
        self.gate.save_config(cfg)
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=False, oa_lat=90, gg_code=403)
            if p == 6064 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100)
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        color, title = tray_presentation(self.gate.status())
        self.assertEqual(color, "amber")
        self.assertIn("仅 OpenAI 可达", title)

    def test_tray_colors_for_dual_probe_states(self):
        base = {
            "running": True, "picked": 7892, "picked_name": "DualSlow", "error": "",
            "probe_age_seconds": 1, "probe_interval": 10,
        }
        cases = [
            (make_dual_result(oa_ok=True, gg_ok=True, oa_lat=200, gg_lat=100, gg_region="JP"), "green", "Gemini (JP) 均可达", 150),
            (make_dual_result(oa_ok=True, gg_ok=False, oa_lat=200, gg_code=200, gg_region="HK", gg_region_blocked=True), "amber", "Gemini 不支持 HK", 200),
            (make_dual_result(oa_ok=True, gg_ok=False, oa_lat=200, gg_code=403), "amber", "仅 OpenAI 可达", 200),
            (make_dual_result(oa_ok=False, gg_ok=True, oa_code=403, gg_lat=160), "amber", "仅 Gemini 可达", 160),
            (make_dual_result(oa_ok=True, gg_ok=False, gg_rest=True, oa_lat=200, gg_lat=100, gg_code=429), "amber", "429", 150),
            (make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403), "red", "不可达", None),
        ]
        for probe, expected_color, expected_text, expected_lat in cases:
            with self.subTest(expected_text=expected_text):
                st = dict(base, results={"DualSlow:7892": {
                    "reachable": probe.reachable,
                    "latency_ms": round(probe.latency_ms) if probe.latency_ms is not None else None,
                    "note": probe.note,
                    "http_status": probe.http_status,
                    "services": probe.services,
                }})
                color, title = tray_presentation(st)
                self.assertEqual(color, expected_color)
                self.assertIn(expected_text, title)
                self.assertEqual(selected_latency(st), expected_lat)

    def test_gemini_region_parsers_and_blocklist(self):
        for text, exp_code, exp_blocked in [
            ("Chiyoda City, Tokyo, Japan", "JP", False),
            ("Saiwai Ward, Yokohama, Kanagawa, Japan", "JP", False),
            ("San Jose, California, USA", "US", False),
            ("Sevastopol, Wisconsin, United States", "US", False),
            ("Taipei, Taiwan", "TW", False),
            ("Singapore", "SG", False),
            ("Reykjavik, Iceland", "", False),
            ("Hong Kong", "HK", True),
            ("Central, Hong Kong", "HK", True),
            ("Beijing, China", "CN", True),
            ("Macao", "MO", True),
            ("Moscow, Russia", "RU", True),
            ("Moscow, RUS", "RU", True),
            ("Moscow, Russia, 101000", "RU", True),
            ("Minsk, Belarus", "BY", True),
            ("Simferopol, Crimea", "RU", True),
        ]:
            with self.subTest(text=text):
                code, _ = resolve_gemini_region(text)
                self.assertEqual(code, exp_code)
                self.assertEqual(is_blocked_gemini_region(code, text), exp_blocked)

        body = ')]}\'\n\n[["wrb.fr","K4WWud","[[\\"Hong Kong\\",\\"SWML_DESCRIPTION_FROM_YOUR_INTERNET_ADDRESS\\",false]]",null]]\n'
        self.assertEqual(parse_k4wwud_location(body), ("Hong Kong", True))
        self.assertEqual(parse_k4wwud_location(')]}\'\n[["wrb.fr","K4WWud",null,null]]'), (None, True))
        # Deeply nested malformed JSON must not raise RecursionError.
        self.assertEqual(parse_k4wwud_location("[" * 5000 + "]" * 5000), (None, False))
        self.assertEqual(resolve_gemini_region("ZZ"), ("", ""))
        self.assertEqual(resolve_gemini_region("QQ"), ("", ""))
        self.assertEqual(parse_gemini_app_region('window.WIZ_global_data={"vXmutd" : "%.@.\\"JP\\",\\"ZZ\\",\\"AA==\\"]"};'), "JP")
        self.assertEqual(parse_gemini_app_region('window.WIZ_global_data={"vXmutd":"%.@.\\"HK\\",\\"ZZ\\",\\"AA==\\"]"};'), "HK")
        self.assertEqual(parse_gemini_app_region('window.WIZ_global_data={"vXmutd":"%.@.\\"ZZ\\",\\"US\\",\\"AA==\\"]"};'), "")
        self.assertEqual(parse_gemini_app_region('window.WIZ_global_data={"vXmutd":"%.@.\\"QQ\\",\\"ZZ\\",\\"AA==\\"]"};'), "")
        self.assertEqual(parse_gemini_app_region('[[1,2,1,200,"CHN"]]'), "CN")
        self.assertEqual(parse_gemini_app_region('[[1,2,1,200,"ENG"]]'), "")

        domain_cases = [
            (".google.com.hk\n", ("HK", True)),
            ("www.google.com.hk", ("HK", True)),
            ("accounts.google.com.hk", ("HK", True)),
            ("www.google.ru.", ("RU", True)),
            (".google.cn", ("CN", True)),
            (".google.com.cn", ("CN", True)),
            (".google.ru", ("RU", True)),
            (".google.by", ("BY", True)),
            (".google.com.cu", ("CU", True)),
            (".google.com.mo", ("MO", True)),
            (".google.co.jp\n", ("JP", False)),
            ("clients1.google.co.jp.", ("JP", False)),
            (".google.com.sg", ("SG", False)),
            (".google.co.uk", ("GB", False)),
            (".google.com", ("US", False)),
            ("google.co", ("", False)),
            ("evil-google.com.hk", ("", False)),
            ("notgoogle.com.hk", ("", False)),
            ("<html>error</html>", ("", False)),
        ]
        for raw, expected in domain_cases:
            self.assertEqual(parse_google_domain_region(raw), expected, raw)

    def test_real_tls_dual_probe_checks_gemini_region_and_fallback(self):
        openssl = shutil.which("openssl") or next(
            (p for p in ("C:/Program Files/Git/usr/bin/openssl.exe", "C:/Program Files/OpenSSL/bin/openssl.exe")
             if Path(p).exists()),
            None,
        )
        if not openssl:
            self.skipTest("openssl unavailable")
        cert, key = self.root / "cert.pem", self.root / "key.pem"
        subprocess.run([
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", "/CN=api.openai.com",
            "-addext", "subjectAltName=DNS:api.openai.com,DNS:gemini.google.com,DNS:www.google.com",
        ], capture_output=True, check=True)

        bad_cert, bad_key = self.root / "bad_cert.pem", self.root / "bad_key.pem"
        subprocess.run([
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(bad_key), "-out", str(bad_cert), "-days", "1",
            "-subj", "/CN=wrong.example.com",
            "-addext", "subjectAltName=DNS:wrong.example.com",
        ], capture_output=True, check=True)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        bad_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        bad_ctx.load_cert_chain(bad_cert, bad_key)
        seen_requests = []
        mode = {"openai": 401, "gemini": "hk", "domain_check": "jp"}

        def make_chunked(raw_bytes):
            return ("%x\r\n" % len(raw_bytes)).encode("ascii") + raw_bytes + b"\r\n0\r\n\r\n"

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                sock = self.request
                sock.settimeout(5)
                payload = b""
                while b"\r\n\r\n" not in payload:
                    part = sock.recv(1024)
                    if not part:
                        return
                    payload += part
                first = payload.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
                host = first.split()[1].split(":")[0]
                sock.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                server_ctx = bad_ctx if (host == "www.google.com" and mode["domain_check"] == "bad_cert") else ctx
                with server_ctx.wrap_socket(sock, server_side=True) as tls_sock:
                    req_text = tls_sock.recv(8192).decode("ascii", errors="ignore")
                    req_line = req_text.split("\r\n", 1)[0]
                    seen_requests.append((host, req_line))
                    if host == "api.openai.com":
                        tls_sock.sendall(
                            ("HTTP/1.1 %d Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" % mode["openai"]).encode()
                        )
                        return
                    if host == "www.google.com":
                        dmode = mode["domain_check"]
                        if dmode == "jp":
                            body = b".google.co.jp\n"
                            tls_sock.sendall(("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)).encode() + body)
                        elif dmode == "sg":
                            body = b".google.com.sg\n"
                            tls_sock.sendall(("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)).encode() + body)
                        elif dmode == "cn_redirect":
                            tls_sock.sendall(
                                b"HTTP/1.1 302 Found\r\n"
                                b"Location: https://www.google.com.hk/url?sa=p&hl=zh-CN&pref=hkredirect&pval=yes&q=https://www.google.com.hk/\r\n"
                                b"Content-Length: 0\r\n\r\n"
                            )
                        elif dmode == "hk_body":
                            body = b".google.com.hk\n"
                            tls_sock.sendall(("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)).encode() + body)
                        elif dmode == "sorry":
                            tls_sock.sendall(
                                b"HTTP/1.1 302 Found\r\nLocation: https://www.google.com/sorry/index\r\nContent-Length: 0\r\n\r\n"
                            )
                        elif dmode == "sorry_429_body":
                            body = b'<html><form id="captcha-form" action="/sorry/index">unusual traffic</form></html>'
                            tls_sock.sendall(("HTTP/1.1 429 Too Many Requests\r\nContent-Length: %d\r\n\r\n" % len(body)).encode() + body)
                        elif dmode == "sorry_200_relative":
                            body = b'<html><form action="/sorry/index">verify</form></html>'
                            tls_sock.sendall(("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)).encode() + body)
                        elif dmode == "acct_hk_redirect":
                            tls_sock.sendall(
                                b"HTTP/1.1 302 Found\r\nLocation: https://accounts.google.com.hk/ServiceLogin\r\nContent-Length: 0\r\n\r\n"
                            )
                        elif dmode == "bad_location":
                            tls_sock.sendall(
                                b"HTTP/1.1 302 Found\r\nLocation: https://[oops\r\nContent-Length: 0\r\n\r\n"
                            )
                        elif dmode == "otherpref_redirect":
                            tls_sock.sendall(
                                b"HTTP/1.1 302 Found\r\nLocation: https://www.google.co.jp/?otherpref=hkredirect\r\nContent-Length: 0\r\n\r\n"
                            )
                        elif dmode == "faq_redirect":
                            tls_sock.sendall(
                                b"HTTP/1.1 302 Found\r\nLocation: https://www.google.com/faq\r\nContent-Length: 0\r\n\r\n"
                            )
                        elif dmode == "http_404":
                            tls_sock.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                        elif dmode == "drop":
                            return
                        return
                    gmode = mode["gemini"]
                    if gmode == "hk":
                        inner = json.dumps([["Hong Kong", "SWML_DESCRIPTION_FROM_YOUR_INTERNET_ADDRESS", False]])
                        outer = json.dumps([["wrb.fr", "K4WWud", inner, None]])
                        body = (")]}\'\n\n" + outer + "\n").encode("utf-8")
                        tls_sock.sendall(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + make_chunked(body)
                        )
                    elif gmode == "jp":
                        inner = json.dumps([["Chiyoda City, Tokyo, Japan", "SWML_DESCRIPTION_FROM_YOUR_INTERNET_ADDRESS", False]])
                        outer = json.dumps([["wrb.fr", "K4WWud", inner, None]])
                        body = (")]}\'\n\n" + outer + "\n").encode("utf-8")
                        # Keep socket open briefly if reader didn't stop on chunk 0, verifying zero stall.
                        tls_sock.sendall(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + make_chunked(body)
                        )
                    elif gmode == "null_fallback_jp":
                        if req_line.startswith("POST "):
                            outer = json.dumps([["wrb.fr", "K4WWud", None, None]])
                            body = (")]}\'\n\n" + outer + "\n").encode("utf-8")
                            tls_sock.sendall(
                                ("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)).encode() + body
                            )
                        else:
                            html = ('<html><script>window.WIZ_global_data={"vXmutd":"%.@.\\"JP\\",\\"ZZ\\",\\"AA==\\"]"};</script></html>').encode("utf-8")
                            gz = gzip.compress(html)
                            tls_sock.sendall(
                                ("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(gz)).encode() + gz
                            )
                    elif gmode == "redirect_sorry":
                        tls_sock.sendall(
                            b"HTTP/1.1 302 Found\r\nLocation: https://www.google.com/sorry/index\r\nContent-Length: 0\r\n\r\n"
                        )
                    elif gmode == "redirect_faq":
                        tls_sock.sendall(
                            b"HTTP/1.1 302 Found\r\nLocation: https://gemini.google.com/faq\r\nContent-Length: 0\r\n\r\n"
                        )

        class Srv(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        srv = Srv(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        self.gate.tls = ssl.create_default_context(cafile=str(cert))
        res_hk = self.gate.check_backend(srv.server_address[1])
        self.assertIn(("api.openai.com", "GET /v1/models HTTP/1.1"), seen_requests)
        self.assertIn(("gemini.google.com", "POST /_/BardChatUi/data/batchexecute?rpcids=K4WWud&hl=en HTTP/1.1"), seen_requests)
        self.assertTrue(res_hk.reachable)
        self.assertTrue(res_hk.services["openai"]["healthy"])
        self.assertFalse(res_hk.services["google"]["reachable"])
        self.assertEqual(res_hk.services["google"]["failure_kind"], "region")
        self.assertEqual(res_hk.services["google"]["region"], "HK")
        self.assertIn("HK", res_hk.note)

        mode["gemini"] = "jp"
        res_jp = self.gate.check_backend(srv.server_address[1])
        self.assertTrue(res_jp.reachable)
        self.assertTrue(res_jp.services["openai"]["healthy"])
        self.assertTrue(res_jp.services["google"]["healthy"])
        self.assertEqual(res_jp.services["google"]["region"], "JP")
        self.assertGreater(res_jp.score, res_hk.score)

        seen_requests.clear()
        mode["gemini"] = "null_fallback_jp"
        res_fb = self.gate.check_backend(srv.server_address[1])
        self.assertTrue(res_fb.services["google"]["healthy"])
        self.assertEqual(res_fb.services["google"]["region"], "JP")
        self.assertIn(("gemini.google.com", "GET /app?hl=en HTTP/1.1"), seen_requests)

        mode["gemini"] = "redirect_sorry"
        res_sorry = self.gate.check_backend(srv.server_address[1])
        self.assertFalse(res_sorry.services["google"]["reachable"])
        self.assertFalse(res_sorry.services["google"]["restricted"])
        self.assertEqual(res_sorry.services["google"]["failure_kind"], "captcha")
        self.assertEqual(res_sorry.services["google"]["http_status"], 302)

        mode["gemini"] = "redirect_faq"
        res_faq = self.gate.check_backend(srv.server_address[1])
        self.assertFalse(res_faq.services["google"]["reachable"])
        self.assertEqual(res_faq.services["google"]["failure_kind"], "region")

        # Split-route: Gemini says JP, but www.google.com redirects with pref=hkredirect (CN) -> must demote!
        mode["gemini"] = "jp"
        mode["domain_check"] = "cn_redirect"
        seen_requests.clear()
        res_split_cn = self.gate.check_backend(srv.server_address[1])
        self.assertIn(("www.google.com", "GET /searchdomaincheck?format=domain&type=chrome HTTP/1.1"), seen_requests)
        self.assertTrue(res_split_cn.reachable)
        self.assertTrue(res_split_cn.services["openai"]["healthy"])
        self.assertFalse(res_split_cn.services["google"]["reachable"])
        self.assertEqual(res_split_cn.services["google"]["failure_kind"], "region")
        self.assertEqual(res_split_cn.services["google"]["region"], "CN")
        self.assertEqual(res_split_cn.services["google"]["stage"], "Google 分流校验")
        self.assertIn("Google 分流", res_split_cn.note)
        self.assertLess(res_split_cn.score, res_jp.score)
        color, title = tray_presentation({
            "running": True, "picked": srv.server_address[1], "picked_name": "Clash",
            "probe_age_seconds": 1.0,
            "results": {"Clash:%d" % srv.server_address[1]: res_split_cn._asdict()},
        })
        self.assertEqual(color, "amber")
        self.assertIn("Google 分流不支持 CN", title)

        # Split-route: Gemini says JP, www.google.com returns .google.com.hk -> followed by transient drop MUST stay blocked (no flapping)!
        mode["domain_check"] = "hk_body"
        res_split_hk = self.gate.check_backend(srv.server_address[1])
        self.assertFalse(res_split_hk.services["google"]["reachable"])
        self.assertEqual(res_split_hk.services["google"]["failure_kind"], "region")
        self.assertEqual(res_split_hk.services["google"]["region"], "HK")

        mode["domain_check"] = "drop"
        res_split_sticky = self.gate.check_backend(srv.server_address[1])
        self.assertFalse(res_split_sticky.services["google"]["reachable"])
        self.assertEqual(res_split_sticky.services["google"]["failure_kind"], "region")
        self.assertEqual(res_split_sticky.services["google"]["region"], "HK")

        # Subdomain redirect accounts.google.com.hk -> HK blocked!
        mode["domain_check"] = "acct_hk_redirect"
        res_acct_hk = self.gate.check_backend(srv.server_address[1])
        self.assertFalse(res_acct_hk.services["google"]["reachable"])
        self.assertEqual(res_acct_hk.services["google"]["region"], "HK")

        # Split-route: 302 /sorry, 429 captcha body, and 200 relative action="/sorry/index" -> all caught as captcha!
        for captcha_mode in ("sorry", "sorry_429_body", "sorry_200_relative"):
            mode["domain_check"] = captcha_mode
            res_split_sorry = self.gate.check_backend(srv.server_address[1])
            self.assertFalse(res_split_sorry.services["google"]["reachable"], captcha_mode)
            self.assertEqual(res_split_sorry.services["google"]["failure_kind"], "captcha", captcha_mode)
            self.assertIn("Google 分流触发风控", res_split_sorry.note, captcha_mode)

        # Split-route: Gemini says JP, www.google.com returns clean .google.com.sg -> clears latch and passes cleanly!
        mode["domain_check"] = "sg"
        res_split_sg = self.gate.check_backend(srv.server_address[1])
        self.assertTrue(res_split_sg.services["google"]["healthy"])
        self.assertEqual(res_split_sg.services["google"]["region"], "JP")

        # Clean non-blocked query param (?otherpref=hkredirect) must NOT false-positive as CN.
        mode["domain_check"] = "otherpref_redirect"
        res_otherpref = self.gate.check_backend(srv.server_address[1])
        self.assertTrue(res_otherpref.services["google"]["healthy"])

        # Fail-open when previously healthy on 404, generic /faq, malformed Location, or transient connection drop.
        for transient_mode in ("http_404", "faq_redirect", "bad_location", "drop"):
            mode["domain_check"] = transient_mode
            res_open = self.gate.check_backend(srv.server_address[1])
            self.assertTrue(res_open.services["google"]["healthy"], transient_mode)
            self.assertEqual(res_open.services["google"]["region"], "JP")

        # End-to-end tunnel stability: alternating HK -> drop -> HK -> drop must NOT evict tunnels after initial downgrade.
        cfg_single = copy.deepcopy(self.cfg)
        cfg_single["backends"] = [{"name": "SplitClash", "port": srv.server_address[1], "enabled": True}]
        self.gate.save_config(cfg_single)
        mode["domain_check"] = "hk_body"
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (srv.server_address[1], "SplitClash"))
        self.assertFalse(self.gate.results["SplitClash:%d" % srv.server_address[1]].services["google"]["reachable"])
        # Attach a live tunnel on this OpenAI-healthy backend, then alternate drop and hk_body across 3 rounds.
        client_peer, client_side = socket.socketpair()
        upstream_side, upstream_peer = socket.socketpair()
        self.addCleanup(client_peer.close)
        self.addCleanup(upstream_peer.close)
        entered = threading.Event()
        orig_pump = self.gate._pump
        def traced_pump(c, u, flow, start):
            entered.set()
            return orig_pump(c, u, flow, start)
        with patch("proxygate_core.socket.create_connection", return_value=upstream_side), \
             patch.object(self.gate, "_pump", side_effect=traced_pump):
            w = threading.Thread(target=self.gate._handle, args=(client_side,), daemon=True)
            w.start()
            self.assertTrue(entered.wait(2))
        for alt_mode in ("drop", "hk_body", "drop"):
            mode["domain_check"] = alt_mode
            self.gate.checked_at = 0
            self.gate.refresh(True)
            self.assertTrue(w.is_alive(), "tunnel evicted during inconclusive/hk alternation (%s)" % alt_mode)
            self.assertFalse(self.gate.results["SplitClash:%d" % srv.server_address[1]].services["google"]["reachable"])
        # Once www.google.com recovers to SG, backend returns to dual-healthy and logs recovery.
        mode["domain_check"] = "sg"
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertTrue(self.gate.results["SplitClash:%d" % srv.server_address[1]].services["google"]["healthy"])
        self.assertTrue(any("Google 分流校验已恢复" in line for line in self.gate.logs))
        w.join(2)
        self.assertFalse(w.is_alive())  # Evicted cleanly once on genuine recovery

        # TLS certificate mismatch on www.google.com MUST still disqualify the entire proxy!
        mode["domain_check"] = "bad_cert"
        res_bad_cert = self.gate.check_backend(srv.server_address[1])
        self.assertFalse(res_bad_cert.reachable)
        self.assertEqual(res_bad_cert.failure_kind, "certificate")

    def test_in_flight_split_route_probe_cannot_repopulate_cache_after_stop(self):
        entered = threading.Event()
        resume = threading.Event()
        orig_open = self.gate._open_tls_tunnel

        def blocked_tunnel(port, host, *args, **kwargs):
            entered.set()
            self.assertTrue(resume.wait(4))
            fake_sock = Mock()
            fake_sock.recv.side_effect = [b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n.google.com.hk", b""]
            return fake_sock, 200

        real_target = self.gate._check_target
        def fake_target(port, key, *args, **kwargs):
            if key == "google":
                return real_target(port, key, *args, **kwargs)
            return self.gate._make_service_result(
                key, "OpenAI", True, reachable=True, healthy=True, latency_ms=10.0, http_status=401, note="可达"
            )

        with patch.object(self.gate, "_open_tls_tunnel", side_effect=blocked_tunnel), \
             patch.object(self.gate, "_check_gemini_primary", return_value=self.gate._make_service_result(
                 "google", "Gemini", False, reachable=True, healthy=True, latency_ms=10.0, http_status=200,
                 note="可达 · JP", region="JP",
             )), \
             patch.object(self.gate, "_check_target", side_effect=fake_target):
            worker = threading.Thread(target=self.gate.refresh, args=(True,), daemon=True)
            worker.start()
            self.assertTrue(entered.wait(3))
            self.gate.stop()
            self.assertEqual(self.gate._split_route_fail, {})
            resume.set()
            worker.join(3)
            self.assertFalse(worker.is_alive())
            # Stale probe that finished after stop() must NOT repopulate _split_route_fail.
            self.assertEqual(self.gate._split_route_fail, {})

        # Next run after restart with a timeout on www.google.com must NOT inherit stale HK from stopped run.
        self.gate._stop = threading.Event()
        self.gate.running = True
        with patch.object(self.gate, "_open_tls_tunnel", side_effect=TimeoutError()), \
             patch.object(self.gate, "_check_gemini_primary", return_value=self.gate._make_service_result(
                 "google", "Gemini", False, reachable=True, healthy=True, latency_ms=10.0, http_status=200,
                 note="可达 · JP", region="JP",
             )), \
             patch.object(self.gate, "_check_target", side_effect=fake_target):
            res_next = self.gate.check_backend(6064)
            self.assertTrue(res_next.services["google"]["healthy"])
            self.assertEqual(res_next.services["google"]["region"], "JP")

    def test_stale_tunnels_evicted_on_manual_switch_and_degradation_but_kept_on_latency_opt(self):
        def open_active_tunnel(backend_port):
            client_peer, client_side = socket.socketpair()
            upstream_side, upstream_peer = socket.socketpair()
            client_peer.settimeout(2)
            upstream_peer.settimeout(2)
            self.addCleanup(client_peer.close)
            self.addCleanup(upstream_peer.close)
            entered = threading.Event()
            orig_pump = self.gate._pump
            def traced_pump(c, u, flow, start):
                entered.set()
                return orig_pump(c, u, flow, start)
            with patch("proxygate_core.socket.create_connection", return_value=upstream_side), \
                 patch.object(self.gate, "_pump", side_effect=traced_pump):
                worker = threading.Thread(target=self.gate._handle, args=(client_side,), daemon=True)
                worker.start()
                self.assertTrue(entered.wait(2))
            return worker, client_peer, upstream_peer

        # 1. Start on DualSlow (7892) with an active persistent HTTP/2-like tunnel.
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=200, gg_lat=200, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=220, gg_lat=220, gg_region="JP")
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))
        worker1, c1, u1 = open_active_tunnel(7892)

        # Routine same-tier latency optimization (after cooldown + EWMA ramp + 3 sustained rounds) must NOT drop healthy tunnel.
        self.gate._last_switch_at = 0.0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=900, gg_lat=900, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=50, gg_lat=50, gg_region="JP")
        )
        for _ in range(4):
            self.gate.checked_at = 0
            self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        self.assertTrue(worker1.is_alive())
        c1.shutdown(socket.SHUT_RDWR)
        worker1.join(2)
        self.assertFalse(worker1.is_alive())

        # 2. Manual switch to 7892 MUST immediately drop stale tunnels on 6064 without bumping io_errors.
        worker2, c2, u2 = open_active_tunnel(6064)
        io_before = self.gate.forwarding["io_errors"]
        cfg = copy.deepcopy(self.cfg)
        cfg["preferred_port"] = 7892
        self.gate.save_config(cfg)
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))
        worker2.join(2)
        self.assertFalse(worker2.is_alive())
        self.assertEqual(self.gate.forwarding["io_errors"], io_before)
        self.assertEqual(self.gate.recent_flows[-1]["stage"], "切换出口断开")

        # 3. Auto failover when active 7892 loses Gemini (becomes HK) MUST evict stale tunnels on 7892.
        cfg["preferred_port"] = None
        self.gate.save_config(cfg)
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=120, gg_lat=120, gg_region="JP")
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))
        worker3, c3, u3 = open_active_tunnel(7892)
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=False, oa_lat=80, gg_code=200, gg_region="HK", gg_region_blocked=True)
            if p == 7892 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=150, gg_lat=150, gg_region="JP")
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        worker3.join(2)
        self.assertFalse(worker3.is_alive())

        # 4. In-place node region change (JP -> US) on the SAME active port MUST evict stale tunnels.
        worker4, c4, u4 = open_active_tunnel(6064)
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=False, oa_lat=80, gg_code=200, gg_region="HK", gg_region_blocked=True)
            if p == 7892 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=150, gg_lat=150, gg_region="US")
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        worker4.join(2)
        self.assertFalse(worker4.is_alive())

        # 5. Kept tunnel on non-current port after latency-opt MUST be evicted when that old port later degrades.
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=900, gg_lat=900, gg_region="JP")
            if p == 6064 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=900, gg_lat=900, gg_region="JP")
        )
        self.gate.refresh(True)
        worker5, c5, u5 = open_active_tunnel(6064)
        self.gate._last_switch_at = 0.0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=900, gg_lat=900, gg_region="JP")
            if p == 6064 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=50, gg_lat=50, gg_region="JP")
        )
        for _ in range(4):
            self.gate.checked_at = 0
            self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))
        self.assertTrue(worker5.is_alive())  # Kept across pure latency opt
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
            if p == 6064 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=50, gg_lat=50, gg_region="JP")
        )
        self.gate.refresh(True)
        worker5.join(2)
        self.assertFalse(worker5.is_alive())  # Evicted once non-current port became unhealthy

        # 6. Active port dropping tier (Gemini 403 while staying picked) MUST evict tunnels on it.
        worker6, c6, u6 = open_active_tunnel(7892)
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
            if p == 6064 else make_dual_result(oa_ok=True, gg_ok=False, oa_lat=50, gg_code=403)
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))
        worker6.join(2)
        self.assertFalse(worker6.is_alive())

    def test_disabling_backend_immediately_prunes_routing_and_evicts_tunnels(self):
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
            if p == 6064 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        # Disable active backend 6064 without running refresh() yet.
        cfg = copy.deepcopy(self.cfg)
        cfg["backends"][0]["enabled"] = False
        self.gate.save_config(cfg)
        tried = []
        with patch("proxygate_core.socket.create_connection", side_effect=lambda addr, t: (tried.append(addr[1]), Mock())[1]), \
             patch.object(self.gate, "_pump"):
            self.gate._handle(Mock())
        self.assertEqual(tried, [])

    def test_manual_switch_intent_preserved_until_preferred_recovers(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["backends"].append({"name": "Third", "port": 37481, "enabled": True})
        self.gate.save_config(cfg)
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=300, gg_lat=300, gg_region="JP") if p == 6064 else
            make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403) if p == 7892 else
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=280, gg_lat=280, gg_region="JP")
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (37481, "Third"))
        # User selects offline 7892 -> while 7892 is still offline, a latency switch 37481 -> 6064 must NOT evict 37481.
        cfg["preferred_port"] = 7892
        self.gate.save_config(cfg)
        client_peer, client_side = socket.socketpair()
        upstream_side, upstream_peer = socket.socketpair()
        self.addCleanup(client_peer.close)
        self.addCleanup(upstream_peer.close)
        entered = threading.Event()
        orig_pump = self.gate._pump
        def traced(c, u, flow, start):
            entered.set()
            return orig_pump(c, u, flow, start)
        with patch("proxygate_core.socket.create_connection", return_value=upstream_side), \
             patch.object(self.gate, "_pump", side_effect=traced):
            w = threading.Thread(target=self.gate._handle, args=(client_side,), daemon=True)
            w.start()
            self.assertTrue(entered.wait(2))
        self.gate._last_switch_at = 0.0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=50, gg_lat=50, gg_region="JP") if p == 6064 else
            make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403) if p == 7892 else
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=900, gg_lat=900, gg_region="JP")
        )
        for _ in range(4):
            self.gate.checked_at = 0
            self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        self.assertTrue(w.is_alive())
        client_peer.shutdown(socket.SHUT_RDWR)
        w.join(2)
        # Now 7892 recovers from unreachable: requires 2 consecutive healthy probes to confirm recovery,
        # then pending manual switch to 7892 MUST evict tunnels on 6064 even though both are Tier 5.
        cp2, cs2 = socket.socketpair()
        us2, up2 = socket.socketpair()
        self.addCleanup(cp2.close)
        self.addCleanup(up2.close)
        entered2 = threading.Event()
        def traced2(c, u, flow, start):
            entered2.set()
            return orig_pump(c, u, flow, start)
        with patch("proxygate_core.socket.create_connection", return_value=us2), \
             patch.object(self.gate, "_pump", side_effect=traced2):
            w2 = threading.Thread(target=self.gate._handle, args=(cs2,), daemon=True)
            w2.start()
            self.assertTrue(entered2.wait(2))
        self.gate.check_backend = lambda p: make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        self.assertTrue(w2.is_alive())
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))
        w2.join(2)
        self.assertFalse(w2.is_alive())

    def test_gateway_path_cert_failure_ejects_active_backend_and_restricted_path_warns(self):
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
            if p == 6064 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        # Path returns restricted 429 on Gemini while backend was healthy -> must warn (healthy=False).
        self.gate.check_backend = lambda p: make_dual_result(oa_ok=True, gg_ok=False, gg_rest=True, oa_lat=100, gg_lat=100, gg_code=429)
        self.gate.check_paths()
        self.assertFalse(self.gate.status()["paths"]["7890"]["healthy"])
        # Path detects TLS certificate failure on listen_port (7890) -> halts forwarding, clears
        # unverified backend results so _handle() cannot dial old backends, and forces re-probe.
        self.gate._eject_certificate_port(7890)
        self.assertIsNone(self.gate.picked)
        self.assertEqual(self.gate.checked_at, 0)
        self.assertEqual(self.gate.results, {})
        dialed = []
        with patch("proxygate_core.socket.create_connection", side_effect=lambda addr, t: (dialed.append(addr[1]), Mock())[1]), \
             patch.object(self.gate, "_pump"):
            self.gate._handle(Mock())
        self.assertEqual(dialed, [])

        # Removing an explicitly configured backend when auto_discover=True must still prune & clear it.
        cfg = copy.deepcopy(self.cfg)
        cfg["auto_discover"] = True
        self.gate.save_config(cfg)
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
            if p == 6064 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        cfg2 = copy.deepcopy(cfg)
        cfg2["backends"] = [b for b in cfg2["backends"] if b["port"] != 6064]
        self.gate.save_config(cfg2)
        self.assertIsNone(self.gate.picked)
        self.assertNotIn((6064, "FastOpenAIOnly"), self.gate._candidates)

    def test_http_response_reader_edge_cases_and_stage2_timeout_grace(self):
        def read_raw(payload_bytes, **kwargs):
            s1, s2 = socket.socketpair()
            try:
                s2.sendall(payload_bytes)
                s2.shutdown(socket.SHUT_WR)
                return Gateway._read_http_response(s1, time.monotonic() + 2, **kwargs)
            finally:
                s1.close()
                s2.close()

        # 1. 103 Early Hints skipped cleanly before 200 OK.
        code, _, body = read_raw(
            b"HTTP/1.1 103 Early Hints\r\nLink: </a.js>\r\n\r\n"
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
        )
        self.assertEqual((code, body), (200, b"OK"))

        # 2. 302 redirect returns immediately from headers even if body never arrives.
        s1, s2 = socket.socketpair()
        try:
            s2.sendall(b"HTTP/1.1 302 Found\r\nLocation: https://gemini.google.com/faq\r\nContent-Length: 500\r\n\r\n")
            code, hdrs, body = Gateway._read_http_response(s1, time.monotonic() + 1, read_body_only_on_2xx=True)
            self.assertEqual(code, 302)
            self.assertIn("/faq", hdrs["location"])
        finally:
            s1.close()
            s2.close()

        # 3. Truncated Content-Length, chunked (including missing final CRLF after 0\r\n), and gzip MUST raise ConnectionError.
        with self.assertRaises(ConnectionError):
            read_raw(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort")
        with self.assertRaises(ConnectionError):
            read_raw(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
        with self.assertRaises(ConnectionError):
            read_raw(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n")
        gz_trunc = gzip.compress(b"hello world" * 20)[:-8]
        with self.assertRaises(ConnectionError):
            read_raw(
                ("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(gz_trunc)).encode() + gz_trunc
            )

        # 4. Multi-member gzip finds vXmutd in member 2 cleanly.
        m1 = gzip.compress(b"<html><head>")
        m2 = gzip.compress(b'<script>window.WIZ_global_data={"vXmutd" : "%.@.\\"SG\\",\\"ZZ\\",\\"AA==\\"]"};</script></html>')
        multi = m1 + m2
        code, _, plain = read_raw(
            ("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(multi)).encode() + multi,
            stop_check=parse_gemini_app_region,
        )
        self.assertEqual(code, 200)
        self.assertEqual(parse_gemini_app_region(plain.decode("utf-8")), "SG")

        # 5. Stage 2 timeout on 'Gemini 地区校验' preserves 30s grace for last Gemini-only route.
        prev = make_dual_result(oa_ok=False, gg_ok=True, oa_code=403, gg_lat=100, gg_region="JP")
        curr = Gateway._combine_service_probes({
            "openai": Gateway._make_service_result("openai", "OpenAI", True, http_status=403, failure_kind="http", stage="OpenAI 响应", note="OpenAI 探测被拒 · HTTP 403"),
            "google": Gateway._make_service_result("google", "Gemini", False, failure_kind="timeout", stage="Gemini 地区校验", note="Gemini 地区校验超时"),
        })
        self.assertTrue(Gateway._grace_eligible(curr, prev))

    def test_single_side_transient_jitter_absorbed_without_false_eviction_while_definitive_fails_fast(self):
        # Active exit 7892 is dual-healthy; 6064 is offline.
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=120, gg_lat=140, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))

        client_peer, client_side = socket.socketpair()
        upstream_side, upstream_peer = socket.socketpair()
        self.addCleanup(client_peer.close)
        self.addCleanup(upstream_peer.close)
        entered = threading.Event()
        orig_pump = self.gate._pump
        def traced(c, u, flow, start):
            entered.set()
            return orig_pump(c, u, flow, start)
        with patch("proxygate_core.socket.create_connection", return_value=upstream_side), \
             patch.object(self.gate, "_pump", side_effect=traced):
            worker = threading.Thread(target=self.gate._handle, args=(client_side,), daemon=True)
            worker.start()
            self.assertTrue(entered.wait(2))

        # Miss #1: OpenAI hits transient TLS EOF while Gemini stays healthy -> absorbed at Tier 5, 0 eviction.
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=False, gg_ok=True, oa_tls=True, gg_lat=150, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))
        self.assertEqual(Gateway._result_tier(self.gate.results["DualSlow:7892"]), 5)
        self.assertTrue(self.gate._recheck_needed)
        self.assertTrue(worker.is_alive())

        # Miss #2: confirmed single-side transient failure -> drops to Tier 3, stays on 7892, still 0 eviction!
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))
        self.assertEqual(Gateway._result_tier(self.gate.results["DualSlow:7892"]), 3)
        self.assertTrue(worker.is_alive())

        # Recovery back to dual-healthy keeps tunnel alive.
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=120, gg_lat=140, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        self.assertEqual(Gateway._result_tier(self.gate.results["DualSlow:7892"]), 5)
        self.assertTrue(worker.is_alive())

        # Definitive Gemini HK region block is NOT absorbed and immediately evicts stale tunnels on probe #1.
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=False, oa_lat=120, gg_code=200, gg_region="HK", gg_region_blocked=True)
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        self.assertEqual(Gateway._result_tier(self.gate.results["DualSlow:7892"]), 3)
        worker.join(2)
        self.assertFalse(worker.is_alive())

    def test_recovery_anti_bounce_requires_two_probes_when_active_healthy_but_failover_is_immediate(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["preferred_port"] = 7892
        self.gate.save_config(cfg)
        # Preferred 7892 is offline; 6064 serves as dual-healthy fallback.
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
            if p == 6064 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))

        # Preferred 7892 recovers for 1 probe while 6064 is healthy -> holds 6064 and schedules fast recheck.
        self.gate.check_backend = lambda p: make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        self.assertTrue(self.gate._recheck_needed)

        # Probe #2 confirms recovery -> switches to 7892.
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))

        # Immediate failover: 6064 goes offline, then 7892 goes down while 6064 comes back on probe #1 -> 0 delay!
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
            if p == 6064 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))

        # Explicit user selection (changing preference to 7892) clears unreachable memory and switches on probe #1.
        cfg["preferred_port"] = None
        self.gate.save_config(cfg)
        cfg["preferred_port"] = 7892
        self.gate.save_config(cfg)
        self.gate.check_backend = lambda p: make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))

    def test_adaptive_probe_schedule_skips_standby_triggers_on_demand_and_throttles_logs(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["probe_interval"] = 8
        cfg["backends"].append({"name": "Offline", "port": 37481, "enabled": True})
        self.gate.save_config(cfg)

        probed = []
        state = {
            6064: make_dual_result(oa_ok=True, gg_ok=True, oa_lat=180, gg_lat=180, gg_region="JP"),
            7892: make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP"),
            37481: make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403),
        }
        def fake_probe(p):
            probed.append(p)
            return state[p]

        self.gate.check_backend = fake_probe
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))
        self.assertEqual(set(probed), {6064, 7892, 37481})
        st = self.gate.status()
        self.assertEqual(st["probe_cadence"], 25)
        # Tray stays green at 30s probe age because cadence is 25s (stale threshold = 75s), not raw probe_interval=8.
        st["probe_age_seconds"] = 30
        self.assertEqual(tray_presentation(st)[0], "green")

        # Simulate 26s passing: background refresh probes ONLY active 7892, skipping healthy standby 6064 & offline 37481.
        probed.clear()
        self.gate.checked_at -= 26
        self.gate._next_probe_at[7892] -= 26
        self.gate.refresh(False)
        self.assertEqual(probed, [7892])

        # Active 7892 suddenly fails on a background tick -> skipped standby 6064 MUST be probed on-demand immediately!
        probed.clear()
        state[7892] = make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        self.gate.checked_at -= 26
        self.gate._next_probe_at[7892] -= 26
        self.gate.refresh(False)
        self.assertIn(7892, probed)
        self.assertIn(6064, probed)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))

        # Repeated identical offline failures on 37481 within 5 minutes do not spam logs.
        offline_logs_before = [line for line in self.gate.logs if "Offline · 37481" in line]
        self.gate.checked_at = 0
        self.gate.refresh(True)
        offline_logs_after = [line for line in self.gate.logs if "Offline · 37481" in line]
        self.assertEqual(len(offline_logs_after), len(offline_logs_before))

    def test_standby_jitter_is_never_masked_and_does_not_steal_active(self):
        # Both A (6064) and B (7892) start dual-healthy; 7892 is active with a live tunnel.
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=120, gg_lat=120, gg_region="JP")
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))

        cp, cs = socket.socketpair()
        us, up = socket.socketpair()
        self.addCleanup(cp.close)
        self.addCleanup(up.close)
        entered = threading.Event()
        orig_pump = self.gate._pump
        with patch("proxygate_core.socket.create_connection", return_value=us), \
             patch.object(self.gate, "_pump", side_effect=lambda c, u, f, s: (entered.set(), orig_pump(c, u, f, s))[1]):
            worker = threading.Thread(target=self.gate._handle, args=(cs,), daemon=True)
            worker.start()
            self.assertTrue(entered.wait(2))

        # Active 7892 hits OpenAI TLS miss #1 (absorbed) while 6064 is skipped.
        self.gate.check_backend = lambda p: make_dual_result(oa_ok=False, gg_ok=True, oa_tls=True, gg_lat=120, gg_region="JP")
        self.gate._next_probe_at[7892] = 0.0
        self.gate.refresh(False)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))

        # Active 7892 hits OpenAI TLS miss #2 -> drops to Tier 3 -> on-demand probes standby 6064,
        # which ALSO fails OpenAI TLS. Standby MUST NOT be masked as Tier 5 or steal traffic from 7892!
        self.gate._next_probe_at[7892] = 0.0
        self.gate.refresh(False)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))
        self.assertEqual(Gateway._result_tier(self.gate.results["FastOpenAIOnly:6064"]), 3)
        self.assertTrue(worker.is_alive())
        cp.shutdown(socket.SHUT_RDWR)
        worker.join(2)

    def test_cooldown_expiration_never_switches_to_unprobed_stale_candidate(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["backends"].append({"name": "Third", "port": 37481, "enabled": True})
        self.gate.save_config(cfg)
        state = {
            6064: make_dual_result(oa_ok=True, gg_ok=True, oa_lat=900, gg_lat=900, gg_region="JP"),
            7892: make_dual_result(oa_ok=True, gg_ok=True, oa_lat=80, gg_lat=80, gg_region="JP"),
            37481: make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403),
        }
        self.gate.picked = (6064, "FastOpenAIOnly")
        self.gate._last_switch_at = time.monotonic()
        self.gate.check_backend = lambda p: state[p]
        for _ in range(4):
            self.gate.checked_at = 0
            self.gate.refresh(True)
        # B (7892) built streak >= 3 during cooldown, held on A (6064).
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        self.assertEqual(self.gate._latency_win_streak[0], 7892)

        # Cooldown expires; B silently goes offline, while ONLY C (37481) is due and probed!
        state[7892] = make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        state[37481] = make_dual_result(oa_ok=True, gg_ok=True, oa_lat=500, gg_lat=500, gg_region="JP")
        now = time.monotonic()
        self.gate._last_switch_at = now - 400.0
        self.gate._next_probe_at[6064] = now + 20.0
        self.gate._next_probe_at[7892] = now + 20.0
        self.gate._next_probe_at[37481] = now - 1.0
        self.gate.refresh(False)
        # MUST NOT switch to unprobed offline B (7892)!
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))

    def test_transient_to_definitive_transition_and_429_evict_active_tunnels(self):
        def open_tunnel():
            cp, cs = socket.socketpair()
            us, up = socket.socketpair()
            self.addCleanup(cp.close)
            self.addCleanup(up.close)
            entered = threading.Event()
            orig_pump = self.gate._pump
            with patch("proxygate_core.socket.create_connection", return_value=us), \
                 patch.object(self.gate, "_pump", side_effect=lambda c, u, f, s: (entered.set(), orig_pump(c, u, f, s))[1]):
                w = threading.Thread(target=self.gate._handle, args=(cs,), daemon=True)
                w.start()
                self.assertTrue(entered.wait(2))
            return w, cp

        # 1. OpenAI transient TLS (2 misses -> Tier 3, kept) then OpenAI 403 (Tier 3 -> Tier 3) MUST evict!
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        w1, _ = open_tunnel()
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=False, gg_ok=True, oa_tls=True, gg_lat=100, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        for _ in range(2):
            self.gate.checked_at = 0
            self.gate.refresh(True)
        self.assertTrue(w1.is_alive())
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=False, gg_ok=True, oa_code=403, gg_lat=100, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.checked_at = 0
        self.gate.refresh(True)
        w1.join(2)
        self.assertFalse(w1.is_alive())

        # 2. Gemini transient TLS (2 misses -> Tier 3, kept) then Gemini HK (Tier 3 -> Tier 3) MUST evict!
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.checked_at = 0
        self.gate.refresh(True)
        w2, _ = open_tunnel()
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=False, oa_lat=100, gg_tls=True)
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        for _ in range(2):
            self.gate.checked_at = 0
            self.gate.refresh(True)
        self.assertTrue(w2.is_alive())
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=False, oa_lat=100, gg_code=200, gg_region="HK", gg_region_blocked=True)
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.checked_at = 0
        self.gate.refresh(True)
        w2.join(2)
        self.assertFalse(w2.is_alive())

        # 3. Direct 429 rate-limit on active exit (Tier 5 -> Tier 4) is NOT transient TLS jitter -> MUST evict!
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.checked_at = 0
        self.gate.refresh(True)
        w3, _ = open_tunnel()
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=False, gg_rest=True, oa_lat=100, gg_lat=100, gg_code=429)
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.checked_at = 0
        self.gate.refresh(True)
        w3.join(2)
        self.assertFalse(w3.is_alive())

    def test_alternating_single_side_transient_failures_track_per_service(self):
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.refresh(True)
        # Round 1: OpenAI TLS fail, Gemini OK -> absorbed (openai=1).
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=False, gg_ok=True, oa_tls=True, gg_lat=100, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertEqual(Gateway._result_tier(self.gate.results["DualSlow:7892"]), 5)
        # Round 2: OpenAI recovers, Gemini TLS fail -> openai count cleared, google=1 -> STILL absorbed!
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=False, oa_lat=100, gg_tls=True)
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertEqual(Gateway._result_tier(self.gate.results["DualSlow:7892"]), 5)

    def test_cancelled_probe_after_stop_cannot_pollute_routing_state(self):
        self.gate.check_backend = lambda p: make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
        self.gate.refresh(True)
        # During the next probe, stop() runs; returning probe MUST NOT write tracking state back.
        def probe_and_stop(p):
            if p == 7892:
                self.gate.stop()
                return make_dual_result(oa_ok=False, gg_ok=True, oa_tls=True, gg_lat=100, gg_region="JP")
            return make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)

        self.gate.check_backend = probe_and_stop
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertEqual(self.gate._partial_miss_counts, {})
        self.assertEqual(self.gate._was_unreachable, set())
        self.assertEqual(self.gate._ema_latency, {})
        self.assertEqual(self.gate._latency_win_streak, (None, 0))

    def test_all_offline_exponential_backoff_and_exact_standby_schedule(self):
        probed = []
        mode = {"all_off": True}
        def fake_probe(p):
            probed.append(p)
            if mode["all_off"]:
                return make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
            return make_dual_result(oa_ok=True, gg_ok=True, oa_lat=(100 if p == 7892 else 120), gg_lat=(100 if p == 7892 else 120), gg_region="JP")

        self.gate.check_backend = fake_probe
        self.gate.refresh(True)
        self.assertIsNone(self.gate.picked)
        self.assertEqual(set(probed), {6064, 7892})
        # 2s later: MUST respect 5s all-offline backoff instead of hammering every 2s.
        probed.clear()
        self.gate.checked_at -= 2.5
        self.gate.refresh(False)
        self.assertEqual(probed, [])

        # Bring both online; active 7892 scheduled at +25s, standby 6064 at +60s.
        mode["all_off"] = False
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))
        # Simulate standby 6064 becoming due at +60s while active 7892 is still 15s away (+75s):
        # refresh(False) MUST wake immediately for standby without waiting until active's next tick.
        probed.clear()
        now = time.monotonic()
        self.gate._next_probe_at[7892] = now + 15.0
        self.gate._next_probe_at[6064] = now - 0.5
        self.gate.refresh(False)
        self.assertEqual(probed, [6064])

    def test_round2_edge_cases_entry_cert_backup_tls_to_429_grace_403_and_stop_backoff_reset(self):
        # 1. Entry cert ejection mid-connect must prevent in-flight _handle() from slipping onto backup.
        self.gate.check_backend = lambda p: make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
        self.gate.refresh(True)
        first_port = self.gate.picked[0]
        dialed, pumped = [], []
        def connect(addr, timeout):
            dialed.append(addr[1])
            if addr[1] == first_port:
                self.gate._eject_certificate_port(7890)
                raise ConnectionRefusedError()
            return Mock()
        with patch("proxygate_core.socket.create_connection", side_effect=connect), \
             patch.object(self.gate, "_pump", side_effect=lambda *a, **k: pumped.append(1)):
            self.gate._handle(Mock())
        self.assertEqual(dialed, [first_port])
        self.assertEqual(pumped, [])

        # 2. Gemini TLS (2 misses, kept) -> Gemini 429 (Tier 3 -> Tier 4) MUST evict active tunnels.
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.checked_at = 0
        self.gate.refresh(True)
        cp, cs = socket.socketpair()
        us, up = socket.socketpair()
        self.addCleanup(cp.close)
        self.addCleanup(up.close)
        entered = threading.Event()
        orig_pump = self.gate._pump
        with patch("proxygate_core.socket.create_connection", return_value=us), \
             patch.object(self.gate, "_pump", side_effect=lambda c, u, f, s: (entered.set(), orig_pump(c, u, f, s))[1]):
            w1 = threading.Thread(target=self.gate._handle, args=(cs,), daemon=True)
            w1.start()
            self.assertTrue(entered.wait(2))
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=False, oa_lat=100, gg_tls=True)
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        for _ in range(2):
            self.gate.checked_at = 0
            self.gate.refresh(True)
        self.assertTrue(w1.is_alive())
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=False, gg_rest=True, oa_lat=100, gg_lat=100, gg_code=429)
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.checked_at = 0
        self.gate.refresh(True)
        w1.join(2)
        self.assertFalse(w1.is_alive())

        # 3. Dual failure (OpenAI TLS + Gemini 403) entering 30s grace MUST still evict stale tunnels for Gemini 403.
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.checked_at = 0
        self.gate.refresh(True)
        cp2, cs2 = socket.socketpair()
        us2, up2 = socket.socketpair()
        self.addCleanup(cp2.close)
        self.addCleanup(up2.close)
        entered2 = threading.Event()
        with patch("proxygate_core.socket.create_connection", return_value=us2), \
             patch.object(self.gate, "_pump", side_effect=lambda c, u, f, s: (entered2.set(), orig_pump(c, u, f, s))[1]):
            w2 = threading.Thread(target=self.gate._handle, args=(cs2,), daemon=True)
            w2.start()
            self.assertTrue(entered2.wait(2))
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=False, gg_ok=False, oa_tls=True, gg_code=403)
            if p == 7892 else make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        )
        self.gate.checked_at = 0
        with patch("proxygate_core.CONFIRM_DELAY", 0):
            self.gate.refresh(True)
        self.assertTrue(self.gate.grace_until)
        w2.join(2)
        self.assertFalse(w2.is_alive())

        # 4. stop() clears failure counters so restart starts fresh from first-step 5s backoff.
        self.gate.stop()
        self.assertEqual(self.gate._failure_counts, {})
        self.gate._stop = threading.Event()
        self.gate.running = True
        self.gate.check_backend = lambda p: make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        t0 = time.monotonic()
        self.gate.refresh(True)
        self.assertLessEqual(self.gate._next_probe_at[7892] - t0, 6.5)

    def test_real_entry_self_probe_registers_and_cleans_up_without_socket_attr_error(self):
        # Listen on a real ephemeral entry port and run _open_tls_tunnel against it.
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        entry_port = srv.getsockname()[1]
        self.addCleanup(srv.close)

        seen_in_self_ports = []
        def accept_once():
            conn, peer = srv.accept()
            with conn:
                conn.settimeout(2)
                with self.gate._lock:
                    seen_in_self_ports.append((peer[1], entry_port) in self.gate._self_probe_ports)
                conn.recv(1024)
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")

        t = threading.Thread(target=accept_once, daemon=True)
        t.start()
        self.gate.cfg["listen_port"] = entry_port
        stage = [""]
        sock, code = self.gate._open_tls_tunnel(entry_port, "api.openai.com", time.monotonic() + 2, None, None, None, stage)
        t.join(2)
        self.assertIsNone(sock)
        self.assertEqual(code, 502)
        self.assertEqual(seen_in_self_ports, [True])
        self.assertEqual(self.gate._self_probe_ports, set())
        self.assertEqual(self.gate._self_probe_socks, {})

    def test_standby_recovery_reprobes_skipped_active_before_preempting_and_confirm_backoff_starts_at_5s(self):
        # 1. Active 6064 starts single-service (Tier 3), standby 7892 is offline.
        state = {
            6064: make_dual_result(oa_ok=True, gg_ok=False, oa_lat=100, gg_code=403),
            7892: make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403),
        }
        probed = []
        def probe(p):
            probed.append(p)
            return state[p]

        self.gate.check_backend = probe
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))

        cp, cs = socket.socketpair()
        us, up = socket.socketpair()
        self.addCleanup(cp.close)
        self.addCleanup(up.close)
        entered = threading.Event()
        orig_pump = self.gate._pump
        with patch("proxygate_core.socket.create_connection", return_value=us), \
             patch.object(self.gate, "_pump", side_effect=lambda c, u, f, s: (entered.set(), orig_pump(c, u, f, s))[1]):
            worker = threading.Thread(target=self.gate._handle, args=(cs,), daemon=True)
            worker.start()
            self.assertTrue(entered.wait(2))

        # Both 6064 and 7892 recover to Tier 5, but ONLY 7892 is scheduled due; 6064 would be skipped.
        # Refresh MUST re-probe 6064 before switching, see 6064 is also Tier 5, keep 6064, and NOT evict its tunnel!
        state[6064] = make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
        state[7892] = make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
        probed.clear()
        now = time.monotonic()
        self.gate._next_probe_at[6064] = now + 20.0
        self.gate._next_probe_at[7892] = now - 0.5
        self.gate.refresh(False)
        self.assertIn(7892, probed)
        self.assertIn(6064, probed)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        self.assertTrue(worker.is_alive())
        cp.shutdown(socket.SHUT_RDWR)
        worker.join(2)

        # 2. If re-probing skipped `old` discovers `old` actually failed, any remaining skipped
        # preferred exit is ALSO probed so a stale offline preferred exit cannot beat a freshly healthy standby.
        cfg3 = copy.deepcopy(self.cfg)
        cfg3["backends"].append({"name": "Preferred", "port": 37481, "enabled": True})
        cfg3["preferred_port"] = 37481
        self.gate.save_config(cfg3)
        state = {
            6064: make_dual_result(oa_ok=True, gg_ok=False, oa_lat=100, gg_code=403),
            7892: make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403),
            37481: make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403),
        }
        self.gate.check_backend = probe
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        # Preferred 37481 gets 1 recovery probe (still gated behind healthy 6064 if same tier, or wait - make 6064 Tier 5 first).
        state[6064] = make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
        self.gate.checked_at = 0
        self.gate.refresh(True)
        # Preferred 37481 passes probe #1 (recovery streak=1 < 2 -> stays on 6064).
        state[37481] = make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
        self.gate.checked_at = 0
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        # Now 6064 drops to Tier 3 on its tick while 37481 is skipped, then both 6064 and 37481 go offline,
        # while ONLY 7892 becomes due and recovers to Tier 5!
        state[6064] = make_dual_result(oa_ok=True, gg_ok=False, oa_lat=100, gg_code=403)
        now = time.monotonic()
        self.gate._next_probe_at[6064] = now - 0.5
        self.gate._next_probe_at[7892] = now + 20.0
        self.gate._next_probe_at[37481] = now + 20.0
        state[37481] = make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        self.gate.refresh(False)
        # 6064 and 37481 are now offline; ONLY 7892 is scheduled due and recovers to Tier 5.
        state[6064] = make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        state[7892] = make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
        probed.clear()
        now = time.monotonic()
        self.gate._next_probe_at[6064] = now + 20.0
        self.gate._next_probe_at[37481] = now + 20.0
        self.gate._next_probe_at[7892] = now - 0.5
        self.gate.refresh(False)
        self.assertEqual(set(probed), {6064, 7892, 37481})
        self.assertEqual(self.gate.picked, (7892, "DualSlow"))

        # 3. Losing the last healthy exit via 3-attempt confirmation preserves consecutive_failures==3
        # while starting all-offline backoff at 5s (not 20s).
        state[6064] = make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        state[7892] = make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        state[37481] = make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403)
        self.gate.checked_at = 0
        t0 = time.monotonic()
        with patch("proxygate_core.CONFIRM_DELAY", 0):
            self.gate.refresh(True)
        self.assertIsNone(self.gate.picked)
        self.assertEqual(self.gate._failure_counts[7892], 3)
        self.assertEqual(self.gate._offline_rounds[7892], 1)
        self.assertLessEqual(self.gate._next_probe_at[7892] - t0, 6.5)


if __name__ == "__main__":
    unittest.main()
