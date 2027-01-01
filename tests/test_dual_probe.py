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
    ProbeResult,
    atomic_json,
    is_blocked_gemini_region,
    parse_gemini_app_region,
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

        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=500, gg_lat=500)
            if p == 6064 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=150, gg_lat=150)
        )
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
            "-addext", "subjectAltName=DNS:api.openai.com,DNS:gemini.google.com",
        ], capture_output=True, check=True)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        seen_requests = []
        mode = {"openai": 401, "gemini": "hk"}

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
                with ctx.wrap_socket(sock, server_side=True) as tls_sock:
                    req_text = tls_sock.recv(8192).decode("ascii", errors="ignore")
                    req_line = req_text.split("\r\n", 1)[0]
                    seen_requests.append((host, req_line))
                    if host == "api.openai.com":
                        tls_sock.sendall(
                            ("HTTP/1.1 %d Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" % mode["openai"]).encode()
                        )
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

        # Routine same-tier latency optimization (both Tier 5, 6064 becomes much faster) must NOT drop healthy tunnel.
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=500, gg_lat=500, gg_region="JP")
            if p == 7892 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=50, gg_lat=50, gg_region="JP")
        )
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
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=500, gg_lat=500, gg_region="JP")
            if p == 6064 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=500, gg_lat=500, gg_region="JP")
        )
        self.gate.refresh(True)
        worker5, c5, u5 = open_active_tunnel(6064)
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=500, gg_lat=500, gg_region="JP")
            if p == 6064 else make_dual_result(oa_ok=True, gg_ok=True, oa_lat=50, gg_lat=50, gg_region="JP")
        )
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
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: (
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=50, gg_lat=50, gg_region="JP") if p == 6064 else
            make_dual_result(oa_ok=False, gg_ok=False, oa_code=403, gg_code=403) if p == 7892 else
            make_dual_result(oa_ok=True, gg_ok=True, oa_lat=300, gg_lat=300, gg_region="JP")
        )
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked, (6064, "FastOpenAIOnly"))
        self.assertTrue(w.is_alive())
        client_peer.shutdown(socket.SHUT_RDWR)
        w.join(2)
        # Now 7892 recovers: pending manual switch to 7892 MUST evict tunnels on 6064 even though both are Tier 5.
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
        self.gate.checked_at = 0
        self.gate.check_backend = lambda p: make_dual_result(oa_ok=True, gg_ok=True, oa_lat=100, gg_lat=100, gg_region="JP")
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
        # Path detects TLS certificate failure on listen_port (7890) -> halts forwarding and forces re-probe.
        self.gate._eject_certificate_port(7890)
        self.assertIsNone(self.gate.picked)
        self.assertEqual(self.gate.checked_at, 0)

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


if __name__ == "__main__":
    unittest.main()
