"""Shared loopback HTTP proxy gateway. No system proxy or GUI side effects."""
import copy
import errno
import json
import os
import re
import selectors
import socket
import ssl
import subprocess
import sys
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import NamedTuple

VERSION = "2.2.3"
STATE_HEARTBEAT = 5.0
CONNECT_TIMEOUT = 5
FORWARD_TIMEOUT = 4
IDLE_TIMEOUT = 600
TARGET_HOST = "api.openai.com"
TARGET_PATH = "/v1/models"
GOOGLE_HOST = "gemini.google.com"
GOOGLE_PATH = "/_/BardChatUi/data/batchexecute?rpcids=K4WWud&hl=en"
GEMINI_FALLBACK_PATH = "/app?hl=en"
GEMINI_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
)
GEMINI_CONSENT_COOKIE = "CONSENT=YES+cb.20220301-11-p0.en+FX+700"
GEMINI_K4WWUD_BODY = (
    b"f.req=%5B%5B%5B%22K4WWud%22%2C%22%5B%5B0%5D%2C%5B%5C%22en-US%5C%22%5D%5D%22"
    b"%2Cnull%2C%22generic%22%5D%5D%5D"
)
GEMINI_BLOCKED_REGIONS = frozenset({"CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"})
GEMINI_BLOCKED_SUBREGIONS = ("crimea", "sevastopol", "donetsk", "luhansk")
GEMINI_BLOCKED_COUNTRY_ALIASES = {
    "china": "CN", "mainland china": "CN", "prc": "CN", "people's republic of china": "CN",
    "hong kong": "HK", "hong kong sar": "HK", "hong kong sar china": "HK",
    "macau": "MO", "macao": "MO", "macau sar": "MO", "macao sar": "MO", "macao sar china": "MO",
    "russia": "RU", "russian federation": "RU",
    "belarus": "BY", "iran": "IR", "north korea": "KP", "dprk": "KP", "syria": "SY", "cuba": "CU",
}
GEMINI_COUNTRY_ALIASES = {
    **GEMINI_BLOCKED_COUNTRY_ALIASES,
    "usa": "US", "united states": "US", "united states of america": "US", "u.s.": "US", "u.s.a.": "US",
    "uk": "GB", "united kingdom": "GB", "great britain": "GB", "england": "GB",
    "scotland": "GB", "wales": "GB", "northern ireland": "GB",
    "japan": "JP", "singapore": "SG", "taiwan": "TW", "chinese taipei": "TW",
    "south korea": "KR", "korea": "KR", "republic of korea": "KR",
    "germany": "DE", "france": "FR", "netherlands": "NL", "the netherlands": "NL", "holland": "NL",
    "canada": "CA", "australia": "AU", "new zealand": "NZ", "india": "IN", "ukraine": "UA",
    "italy": "IT", "spain": "ES", "switzerland": "CH", "austria": "AT", "sweden": "SE",
    "norway": "NO", "finland": "FI", "denmark": "DK", "ireland": "IE", "belgium": "BE",
    "poland": "PL", "portugal": "PT", "czechia": "CZ", "czech republic": "CZ",
    "brazil": "BR", "mexico": "MX", "argentina": "AR", "chile": "CL",
    "thailand": "TH", "malaysia": "MY", "indonesia": "ID", "vietnam": "VN", "viet nam": "VN",
    "philippines": "PH", "the philippines": "PH",
    "turkey": "TR", "turkiye": "TR", "türkiye": "TR",
    "uae": "AE", "united arab emirates": "AE", "israel": "IL", "south africa": "ZA",
}
GEMINI_ISO3_TO_ISO2 = {
    "CHN": "CN", "HKG": "HK", "MAC": "MO", "RUS": "RU", "BLR": "BY",
    "IRN": "IR", "PRK": "KP", "SYR": "SY", "CUB": "CU",
    "USA": "US", "JPN": "JP", "SGP": "SG", "TWN": "TW", "KOR": "KR",
    "GBR": "GB", "DEU": "DE", "FRA": "FR", "NLD": "NL", "CAN": "CA",
    "AUS": "AU", "NZL": "NZ", "IND": "IN", "CHE": "CH", "SWE": "SE",
    "UKR": "UA", "ITA": "IT", "ESP": "ES", "AUT": "AT", "NOR": "NO",
    "FIN": "FI", "DNK": "DK", "IRL": "IE", "BEL": "BE", "POL": "PL",
    "PRT": "PT", "CZE": "CZ", "BRA": "BR", "MEX": "MX", "ARG": "AR",
    "CHL": "CL", "THA": "TH", "MYS": "MY", "IDN": "ID", "VNM": "VN",
    "PHL": "PH", "TUR": "TR", "ARE": "AE", "ISR": "IL", "ZAF": "ZA",
}
PROBE_TARGETS = (
    ("openai", TARGET_HOST, TARGET_PATH, "OpenAI", True),
    ("google", GOOGLE_HOST, GOOGLE_PATH, "Gemini", False),
)
CONFIRM_ATTEMPTS = 3
CONFIRM_DELAY = 2
ROUTE_GRACE = 30
FLYINGBIRD_BUNDLE_IDS = {"com.fbapp.clients.apex", "com.fbclient.app"}
_VXMUTD_RE = re.compile(r'"vXmutd"\s*:\s*"((?:[^"\\]|\\.)*)"')


def _normalize_country_token(token):
    tok = str(token or "").replace("\u2019", "'").strip()
    cands = [tok]
    if " - " in tok:
        cands.append(tok.rsplit(" - ", 1)[-1].strip())
    stripped = re.sub(r"^(?:[0-9-]+\s+)|(?:\s+[0-9-]+)$", "", tok).strip()
    if stripped and stripped != tok:
        cands.append(stripped)
        if " - " in stripped:
            cands.append(stripped.rsplit(" - ", 1)[-1].strip())
    return [c for c in cands if c]


_INVALID_ISO2 = frozenset({"ZZ", "XX", "XZ", "AA", "EU", "UN", "AP"})


def _is_valid_iso2_country(code):
    if not code or len(code) != 2 or not code.isascii() or not code.isalpha():
        return False
    up = code.upper()
    if up in _INVALID_ISO2:
        return False
    if up[0] == "X" or (up[0] == "Q" and "M" <= up[1] <= "Z"):
        return False
    return True


def resolve_gemini_region(geo_text):
    """Map Google SWML location text (e.g. 'Tokyo, Japan') to (iso2_or_empty, display_tag)."""
    text = str(geo_text or "").strip()
    if not text:
        return "", ""
    parts = [p.strip() for p in text.split(",") if p.strip()]
    # Inspect segments from right to left so trailing postal codes (e.g. 'Moscow, Russia, 101000')
    # or ISO-3 tokens (e.g. 'Moscow, RUS') still resolve cleanly to the country first.
    non_numeric = [p for p in parts if not re.fullmatch(r"[0-9\s-]+", p)]
    fallback_token = non_numeric[-1] if non_numeric else (parts[-1] if parts else text)

    resolved_code = ""
    for seg in reversed(non_numeric or parts):
        for cand in _normalize_country_token(seg):
            low = cand.lower()
            if low in GEMINI_COUNTRY_ALIASES:
                resolved_code = GEMINI_COUNTRY_ALIASES[low]
                break
            up = cand.upper()
            if len(up) == 3 and up in GEMINI_ISO3_TO_ISO2:
                resolved_code = GEMINI_ISO3_TO_ISO2[up]
                break
            if len(up) == 2 and seg is fallback_token and _is_valid_iso2_country(up):
                resolved_code = up
                break
        if resolved_code:
            break

    lower_full = text.lower().replace("\u2019", "'")
    # Only apply Ukraine/Russia sanctioned-subregion overrides when country is UA, RU, or unresolved
    # (never misclassify e.g. 'Sevastopol, Wisconsin, United States').
    if resolved_code in ("", "UA", "RU"):
        for sub in GEMINI_BLOCKED_SUBREGIONS:
            if sub in lower_full:
                return "RU", sub.title()

    if resolved_code:
        return resolved_code, resolved_code

    for blocked_name, code in (
        ("hong kong", "HK"), ("macau", "MO"), ("macao", "MO"),
        ("mainland china", "CN"), ("north korea", "KP"),
    ):
        if blocked_name in lower_full:
            return code, code
    if fallback_token.upper() in _INVALID_ISO2 or (
        len(fallback_token) == 2 and fallback_token.isascii() and fallback_token.isalpha()
        and not _is_valid_iso2_country(fallback_token)
    ):
        return "", ""
    return "", fallback_token[:16]


def is_blocked_gemini_region(region_code, geo_text=""):
    code = str(region_code or "").upper()
    if code in GEMINI_BLOCKED_REGIONS:
        return True
    if code in ("", "UA", "RU"):
        lower = str(geo_text or "").lower()
        return any(sub in lower for sub in GEMINI_BLOCKED_SUBREGIONS)
    return False


def parse_k4wwud_location(body_text):
    """Parse Gemini batchexecute K4WWud response -> (geo_text_or_None, rpc_present)."""
    if not body_text:
        return None, False
    cleaned = body_text.lstrip()
    if cleaned.startswith(")]}'"):
        cleaned = cleaned[4:].lstrip()
    rpc_present = False
    for line in cleaned.splitlines():
        line = line.strip()
        if not line.startswith("["):
            continue
        try:
            parsed = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(parsed, list):
            continue
        for item in parsed:
            if isinstance(item, list) and len(item) >= 3 and item[0] == "wrb.fr" and item[1] == "K4WWud":
                rpc_present = True
                payload = item[2]
                if isinstance(payload, str):
                    try:
                        inner = json.loads(payload)
                    except (ValueError, RecursionError):
                        inner = None
                    if isinstance(inner, list) and inner and isinstance(inner[0], list) and inner[0]:
                        loc = inner[0][0]
                        if isinstance(loc, str) and loc.strip():
                            return loc.strip(), True
    match = re.search(r'\["wrb\.fr"\s*,\s*"K4WWud"\s*,\s*"((?:[^"\\]|\\.)*)"', body_text)
    if match:
        rpc_present = True
        try:
            inner = json.loads(json.loads('"' + match.group(1) + '"'))
            if isinstance(inner, list) and inner and isinstance(inner[0], list) and inner[0]:
                loc = inner[0][0]
                if isinstance(loc, str) and loc.strip():
                    return loc.strip(), True
        except (ValueError, RecursionError):
            pass
    return None, rpc_present


def parse_gemini_app_region(html_text):
    """Extract ISO-2 region code from gemini.google.com/app WIZ_global_data vXmutd or known ISO-3."""
    if not html_text:
        return ""
    match = _VXMUTD_RE.search(html_text)
    if match:
        try:
            decoded = json.loads('"' + match.group(1) + '"')
        except (ValueError, RecursionError):
            decoded = match.group(1)
        cm = re.search(r'%\.@\.\s*"([A-Z]{2})"', decoded)
        if cm and _is_valid_iso2_country(cm.group(1)):
            return cm.group(1)
    m3 = re.search(r',2,1,200,"([A-Z]{3})"', html_text)
    if m3 and m3.group(1) in GEMINI_ISO3_TO_ISO2:
        return GEMINI_ISO3_TO_ISO2[m3.group(1)]
    return ""


class ProbeResult(NamedTuple):
    score: float
    reachable: bool
    latency_ms: float | None
    note: str
    http_status: int | None
    failure_kind: str = ""
    stage: str = ""
    detail: str = ""
    services: dict | None = None


def flyingbird_running():
    """Match macOS application identity, never names in arbitrary command arguments."""
    if sys.platform != "darwin":
        return False
    import AppKit
    import objc
    with objc.autorelease_pool():
        return any(app.bundleIdentifier() in FLYINGBIRD_BUNDLE_IDS and not app.isTerminated()
                   for app in AppKit.NSWorkspace.sharedWorkspace().runningApplications())


def atomic_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".%s.%s.tmp" % (os.getpid(), threading.get_ident()))
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.chmod(tmp, 0o600)
        for attempt in range(8):
            try:
                os.replace(tmp, path)
                break
            except PermissionError as exc:
                # Windows readers can briefly deny replacement without FILE_SHARE_DELETE.
                if os.name != "nt" or getattr(exc, "winerror", None) not in (5, 32, 33) or attempt == 7:
                    raise
                time.sleep(.02 * (attempt + 1))
    finally:
        tmp.unlink(missing_ok=True)


def valid_port(value):
    if isinstance(value, bool):
        raise ValueError("端口必须是 1–65535 的整数")
    text = str(value)
    if not text.isdigit() or not 1 <= int(text) <= 65535:
        raise ValueError("端口必须是 1–65535 的整数")
    return int(text)


def validate_config(value):
    if not isinstance(value, dict):
        raise ValueError("配置必须是 JSON 对象")
    cfg = copy.deepcopy(value)
    cfg["version"] = 2
    cfg["listen_port"] = valid_port(cfg.get("listen_port", 7890))
    cfg["probe_interval"] = max(5, min(60, int(cfg.get("probe_interval", 10))))
    cfg["auto_discover"] = bool(cfg.get("auto_discover", True))
    cfg["terminal_proxy"] = bool(cfg.get("terminal_proxy", False))
    cfg["preferred_port"] = valid_port(cfg["preferred_port"]) if cfg.get("preferred_port") else None
    cfg["shadow_port"] = cfg.get("shadow_port")
    if cfg["shadow_port"] is not None:
        cfg["shadow_port"] = valid_port(cfg["shadow_port"])
        if cfg["shadow_port"] == cfg["listen_port"]:
            raise ValueError("兼容端口不能与网关端口相同")
    clean, seen = [], set()
    if not isinstance(cfg.get("backends", []), list) or len(cfg.get("backends", [])) > 64:
        raise ValueError("最多管理64个代理入口")
    for item in cfg.get("backends", []):
        port = valid_port(item["port"])
        name = str(item.get("name", "代理 %d" % port)).strip()
        if not name or len(name) > 60:
            raise ValueError("名称需要1–60个字符")
        if port == cfg["listen_port"] or port in seen:
            raise ValueError("代理端口不能重复或等于网关端口")
        seen.add(port)
        clean.append({"name": name, "port": port, "enabled": bool(item.get("enabled", True))})
    cfg["backends"] = clean
    return cfg


class Gateway:
    def __init__(self, config_path, state_path, log_path, legacy_dir=None):
        self.config_path, self.state_path, self.log_path = map(Path, (config_path, state_path, log_path))
        self.legacy_dir = Path(legacy_dir) if legacy_dir else None
        self._lock = threading.RLock()
        self._probe_lock = threading.Lock()
        self._life_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self.cfg = {}
        self._cfg_stat = None
        self._last_ui_sig = None
        self._last_state_write_at = 0.0
        self._last_legacy_doc = None
        self._last_legacy_picked = None
        self.results = {}
        self.picked = None
        self.confirmation = None
        self.grace_until = 0.0
        self.paths = {}
        self._path_lock = threading.Lock()
        self.forwarding = dict(accepted=0, pending=0, active=0, peak_active=0,
                               setup_failed=0, client_resets=0, io_errors=0)
        self.recent_flows = []
        self.traffic = None
        self._tunnels = {}
        self._port_epoch = {}
        self._cert_gen = 0
        self._pending_manual_port = None
        self._pending_auto_switch = False
        self._failure_counts = {}
        self._last_probe_state = {}
        self._last_probe_failure = {}
        self._shadow_issue = ""
        self.checked_at = 0.0
        self.running = False
        self.error = ""
        self.terminal_sync_error = ""
        self.terminal_synced_active = False
        self._server = None
        self._shadow = None
        self._stop = threading.Event()
        self._candidates = []
        self._discovered = []
        self._discovered_at = 0.0
        self.logs = []
        self.tls = ssl.create_default_context()
        bundle = Path(__file__).parent / "assets/trust.pem"
        if bundle.exists():
            self.tls.load_verify_locations(cafile=str(bundle))

    def log(self, msg):
        line = time.strftime("%H:%M:%S ") + str(msg)
        with self._lock:
            self.logs.append(line)
            self.logs = self.logs[-100:]
        try:
            if self.log_path.exists() and self.log_path.stat().st_size > 1024 * 1024:
                os.replace(self.log_path, self.log_path.with_suffix(".previous.log"))
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass

    def load_config(self):
        with self._lock:
            st = self.config_path.stat()
            stat_key = (st.st_ino, st.st_mtime_ns, st.st_size)
            if self.cfg and self._cfg_stat == stat_key:
                return copy.deepcopy(self.cfg)
            cfg = validate_config(json.loads(self.config_path.read_text(encoding="utf-8")))
            self.cfg = cfg
            self._cfg_stat = stat_key
            return copy.deepcopy(cfg)

    def save_config(self, cfg):
        cfg = validate_config(cfg)
        evict_batches = []
        with self._lock:
            if self.running and self.cfg and (cfg["listen_port"] != self.cfg["listen_port"] or
                                               cfg["shadow_port"] != self.cfg["shadow_port"]):
                raise ValueError("请先停止网关，再修改监听端口")
            prev_pref = self.cfg.get("preferred_port") if self.cfg else None
            prev_known = {b["port"] for b in self.cfg.get("backends", [])} if self.cfg else set()
            atomic_json(self.config_path, cfg)
            self._cfg_stat = None
            self.cfg = cfg
            new_pref = cfg.get("preferred_port")
            if new_pref != prev_pref:
                if new_pref is not None:
                    self._pending_manual_port = new_pref
                    self._pending_auto_switch = False
                else:
                    self._pending_manual_port = None
                    self._pending_auto_switch = True

            enabled_known = {b["port"] for b in cfg["backends"] if b["enabled"]}
            disabled_known = {b["port"] for b in cfg["backends"] if not b["enabled"]}
            removed_known = prev_known - {b["port"] for b in cfg["backends"]}
            def port_allowed(p):
                if p in disabled_known or p in removed_known:
                    return False
                if p in enabled_known:
                    return True
                return bool(cfg["auto_discover"])

            # Prune disabled/removed backends immediately so _handle cannot pick them before refresh().
            disallowed_ports = {
                p for p, _ in self._candidates if not port_allowed(p)
            } | {
                entry["port"] for entry in self._tunnels.values() if not port_allowed(entry["port"])
            } | disabled_known | removed_known
            if self.picked and not port_allowed(self.picked[0]):
                disallowed_ports.add(self.picked[0])
                self.picked, self.confirmation = None, None
                self.paths = {}
                self.grace_until = 0
            if disallowed_ports:
                self._candidates = [(p, n) for p, n in self._candidates if p not in disallowed_ports]
                for key in list(self.results.keys()):
                    try:
                        kport = int(key.rsplit(":", 1)[1])
                    except ValueError:
                        continue
                    if kport in disallowed_ports:
                        self.results.pop(key, None)
                for p in sorted(disallowed_ports):
                    victims = self._collect_tunnels_locked(p)
                    if victims:
                        evict_batches.append((p, victims, "出口已停用"))
            self.checked_at = 0
        for port, victims, reason in evict_batches:
            self._shutdown_tunnels(port, victims, reason)
        return cfg

    def _collect_tunnels_locked(self, port):
        """Increment port epoch and detach all tunnels on port while holding self._lock."""
        self._port_epoch[port] = self._port_epoch.get(port, 0) + 1
        victims = []
        for token, entry in list(self._tunnels.items()):
            if entry["port"] == port:
                entry["evicted"] = True
                victims.append(self._tunnels.pop(token))
        return victims

    def _shutdown_tunnels(self, port, victims, reason=""):
        """Safely shut down detached tunnels using per-tunnel lock to avoid close()/fd-reuse races."""
        for entry in victims:
            with entry["lock"]:
                if entry["closed"]:
                    continue
                for sock in (entry["upstream"], entry["client"]):
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
        if victims:
            suffix = (" · " + reason) if reason else ""
            self.log("已断开旧出口 %d 上的 %d 条长连接%s" % (port, len(victims), suffix))
        return len(victims)

    def _drop_backend_tunnels(self, port, reason=""):
        with self._lock:
            victims = self._collect_tunnels_locked(port)
        return self._shutdown_tunnels(port, victims, reason)

    @staticmethod
    def read_line(sock, deadline):
        buf = bytearray()
        while len(buf) < 8192:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("探测超时")
            sock.settimeout(remaining)
            char = sock.recv(1)
            if not char:
                raise ConnectionError("连接提前关闭")
            buf.extend(char)
            if buf.endswith(b"\n"):
                return bytes(buf)
        raise ValueError("响应行过长")

    @staticmethod
    def _is_service_healthy(service):
        if not service or not service.get("reachable"):
            return False
        if "healthy" in service:
            return bool(service.get("healthy"))
        code = service.get("http_status")
        if service.get("allow_401"):
            return isinstance(code, int) and (200 <= code < 300 or code == 401)
        return isinstance(code, int) and 200 <= code < 300

    @staticmethod
    def _is_service_restricted(service):
        if not service or not service.get("reachable"):
            return False
        if "restricted" in service:
            return bool(service.get("restricted"))
        code = service.get("http_status")
        return isinstance(code, int) and (code == 429 or 500 <= code < 600)

    @staticmethod
    def _close_probe_sock(sock, active_socks=None, sock_lock=None):
        if sock is None:
            return
        if active_socks is not None and sock_lock is not None:
            with sock_lock:
                try:
                    active_socks.remove(sock)
                except ValueError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
        else:
            try:
                sock.close()
            except OSError:
                pass

    def _open_tls_tunnel(self, port, host, deadline, abort, active_socks, sock_lock, stage_box):
        sock = None
        try:
            if abort is not None and abort.is_set():
                raise ConnectionError("已取消")
            stage_box[0] = "连接本地代理"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("探测超时")
            sock = socket.create_connection(("127.0.0.1", port), remaining)
            if active_socks is not None and sock_lock is not None:
                with sock_lock:
                    if abort is not None and abort.is_set():
                        try:
                            sock.close()
                        except OSError:
                            pass
                        sock = None
                        raise ConnectionError("已取消")
                    active_socks.append(sock)
            stage_box[0] = "代理 CONNECT 握手"
            sock.settimeout(max(.01, deadline - time.monotonic()))
            sock.sendall(("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n" % (host, host)).encode())
            status = self.read_line(sock, deadline).split()
            if len(status) < 2 or not status[0].startswith(b"HTTP/") or status[1] != b"200":
                code = int(status[1]) if len(status) > 1 and status[1].isdigit() else None
                self._close_probe_sock(sock, active_socks, sock_lock)
                return None, code
            total = 0
            while True:
                line = self.read_line(sock, deadline)
                total += len(line)
                if total > 16384:
                    raise ValueError("响应头过长")
                if line in (b"\r\n", b"\n"):
                    break
            sock.settimeout(max(.01, deadline - time.monotonic()))
            stage_box[0] = "TLS 握手"
            if active_socks is not None and sock_lock is not None:
                with sock_lock:
                    if abort is not None and abort.is_set():
                        raise ConnectionError("已取消")
                    try:
                        active_socks.remove(sock)
                    except ValueError:
                        pass
                    sock = self.tls.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
                    active_socks.append(sock)
            else:
                sock = self.tls.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
            sock.settimeout(max(.01, deadline - time.monotonic()))
            sock.do_handshake()
            return sock, 200
        except Exception:
            self._close_probe_sock(sock, active_socks, sock_lock)
            raise

    @staticmethod
    def _read_http_response(sock, deadline, max_body=65536, max_plain=262144,
                            stop_check=None, read_body_only_on_2xx=True):
        """Read HTTP/1.1 status, headers, and bounded body (handling 1xx, chunked & multi-member gzip)."""
        buf = bytearray()
        code = None
        headers = {}
        rest = b""
        for _ in range(6):  # Skip up to 5 interim 1xx responses (e.g. 103 Early Hints).
            sep_len = 4
            sep_idx = -1
            while True:
                sep_idx = buf.find(b"\r\n\r\n")
                if sep_idx != -1:
                    sep_len = 4
                    break
                sep_idx = buf.find(b"\n\n")
                if sep_idx != -1:
                    sep_len = 2
                    break
                if len(buf) > 16384:
                    raise ValueError("响应头过长")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("探测超时")
                sock.settimeout(remaining)
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError("连接提前关闭")
                buf.extend(chunk)
            if sep_idx > 16384:
                raise ValueError("响应头过长")

            head_bytes = bytes(buf[:sep_idx])
            del buf[:sep_idx + sep_len]
            lines = head_bytes.splitlines()
            if not lines:
                raise ValueError("无有效 HTTP 响应")
            status_parts = lines[0].split()
            if len(status_parts) < 2 or not status_parts[0].startswith(b"HTTP/") or not status_parts[1].isdigit():
                raise ValueError("无有效 HTTP 响应")
            code = int(status_parts[1])
            headers = {}
            for raw_line in lines[1:]:
                if b":" in raw_line:
                    k, v = raw_line.split(b":", 1)
                    headers[k.decode("iso-8859-1", errors="ignore").strip().lower()] = (
                        v.decode("iso-8859-1", errors="ignore").strip()
                    )
            if not (100 <= code < 200):
                rest = bytes(buf)
                break
        else:
            raise ValueError("中间响应过多")

        if code in (204, 304) or max_body <= 0 or (read_body_only_on_2xx and not (200 <= code < 300)):
            return code, headers, b""

        is_gzip = "gzip" in headers.get("content-encoding", "").lower()
        is_chunked = "chunked" in headers.get("transfer-encoding", "").lower()
        content_length = None
        if not is_chunked and "content-length" in headers:
            cl_str = headers["content-length"].strip()
            if not cl_str.isdigit():
                raise ValueError("Content-Length 无效")
            content_length = int(cl_str)

        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS) if is_gzip else None
        plain = bytearray()
        stopped_early = False

        def feed_plain(data):
            nonlocal decomp, stopped_early
            if not data:
                return False
            if decomp is None:
                rem = max_plain - len(plain)
                if rem > 0:
                    plain.extend(data[:rem])
            else:
                cur = data
                while cur and len(plain) < max_plain:
                    rem = max_plain - len(plain)
                    plain.extend(decomp.decompress(cur, rem))
                    if decomp.unconsumed_tail:
                        cur = decomp.unconsumed_tail
                    elif decomp.eof and decomp.unused_data:
                        # Support valid multi-member gzip streams cleanly.
                        cur = decomp.unused_data
                        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    else:
                        cur = b""
            if len(plain) >= max_plain:
                stopped_early = True
                return True
            if stop_check is not None:
                if stop_check(plain.decode("utf-8", errors="ignore")):
                    stopped_early = True
                    return True
            return False

        wire_read = 0
        if is_chunked:
            pending = bytearray(rest)
            chunk_rem = 0
            need_crlf = False
            reading_trailers = False
            done = False
            saw_zero_chunk = False
            while not done and wire_read < max_body:
                while pending:
                    if reading_trailers:
                        idx = pending.find(b"\r\n")
                        eol = 2
                        if idx == -1:
                            idx = pending.find(b"\n")
                            eol = 1
                        if idx == -1:
                            if len(pending) > 4096:
                                raise ValueError("分块尾头过长")
                            break
                        line_empty = (idx == 0)
                        del pending[:idx + eol]
                        if line_empty:
                            saw_zero_chunk = True
                            done = True
                            break
                        continue
                    if need_crlf:
                        if len(pending) < 2:
                            break
                        if pending[:2] == b"\r\n":
                            del pending[:2]
                        elif pending[:1] == b"\n":
                            del pending[:1]
                        else:
                            raise ValueError("分块边界无效")
                        need_crlf = False
                    if chunk_rem == 0:
                        idx = pending.find(b"\r\n")
                        eol = 2
                        if idx == -1:
                            idx = pending.find(b"\n")
                            eol = 1
                        if idx == -1:
                            if len(pending) > 128:
                                raise ValueError("分块长度行过长")
                            break
                        size_tok = bytes(pending[:idx]).split(b";", 1)[0].strip()
                        del pending[:idx + eol]
                        if not size_tok:
                            continue
                        try:
                            chunk_rem = int(size_tok, 16)
                        except ValueError:
                            raise ValueError("分块长度无效")
                        if chunk_rem < 0:
                            raise ValueError("分块长度无效")
                        if chunk_rem == 0:
                            reading_trailers = True
                            continue
                    take = min(chunk_rem, len(pending), max_body - wire_read)
                    if take <= 0:
                        stopped_early = True
                        done = True
                        break
                    part = bytes(pending[:take])
                    del pending[:take]
                    chunk_rem -= take
                    wire_read += take
                    if feed_plain(part):
                        done = True
                        break
                    if chunk_rem == 0:
                        need_crlf = True
                if done or (wire_read >= max_body and not reading_trailers):
                    if wire_read >= max_body and not saw_zero_chunk:
                        stopped_early = True
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("探测超时")
                sock.settimeout(remaining)
                more = sock.recv(8192)
                if not more:
                    break
                pending.extend(more)
            if not saw_zero_chunk and not stopped_early:
                raise ConnectionError("分块响应提前截断")
        elif content_length is not None:
            want = min(content_length, max_body)
            if content_length > max_body:
                stopped_early = True
            stopped = False
            if rest:
                take = min(len(rest), want)
                wire_read += take
                stopped = feed_plain(rest[:take])
            while not stopped and wire_read < want:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("探测超时")
                sock.settimeout(remaining)
                more = sock.recv(min(8192, want - wire_read))
                if not more:
                    break
                wire_read += len(more)
                if feed_plain(more):
                    stopped = True
                    break
            if wire_read < want and not stopped:
                raise ConnectionError("响应体提前截断")
        else:
            stopped = False
            if rest:
                take = min(len(rest), max_body)
                wire_read += take
                stopped = feed_plain(rest[:take])
            while not stopped and wire_read < max_body:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("探测超时")
                sock.settimeout(remaining)
                more = sock.recv(min(8192, max_body - wire_read))
                if not more:
                    break
                wire_read += len(more)
                if feed_plain(more):
                    stopped = True
                    break
            if wire_read >= max_body:
                stopped_early = True

        if decomp is not None:
            if not stopped_early and len(plain) < max_plain:
                plain.extend(decomp.flush(max_plain - len(plain)))
            if not stopped_early and not decomp.eof:
                raise ConnectionError("gzip 响应提前截断")
        return code, headers, bytes(plain)

    @staticmethod
    def _make_service_result(key, label, allow_401, reachable=False, healthy=False, restricted=False,
                             latency_ms=None, http_status=None, note="", failure_kind="",
                             stage="", detail="", region=""):
        return {
            "key": key, "label": label, "allow_401": allow_401,
            "reachable": reachable, "healthy": healthy, "restricted": restricted,
            "latency_ms": latency_ms, "http_status": http_status,
            "note": note, "failure_kind": failure_kind,
            "stage": stage, "detail": detail, "region": region,
        }

    def _check_gemini(self, port, key, host, path, label, allow_401, start, deadline, abort, active_socks, sock_lock, stage_box):
        sock = None
        try:
            sock, connect_code = self._open_tls_tunnel(port, host, deadline, abort, active_socks, sock_lock, stage_box)
            if sock is None:
                return self._make_service_result(
                    key, label, allow_401,
                    note="代理 CONNECT 握手失败", failure_kind="proxy_connect",
                    stage=stage_box[0], detail="HTTP %d" % connect_code if connect_code else "无有效 HTTP 响应",
                )
            sock.settimeout(max(.01, deadline - time.monotonic()))
            req = (
                "POST %s HTTP/1.1\r\n"
                "Host: %s\r\n"
                "User-Agent: %s\r\n"
                "Accept-Language: en-US,en;q=0.9\r\n"
                "Cookie: %s\r\n"
                "Content-Type: application/x-www-form-urlencoded;charset=UTF-8\r\n"
                "Content-Length: %d\r\n"
                "Connection: close\r\n\r\n"
            ) % (path, host, GEMINI_UA, GEMINI_CONSENT_COOKIE, len(GEMINI_K4WWUD_BODY))
            sock.sendall(req.encode("ascii") + GEMINI_K4WWUD_BODY)
            stage_box[0] = "%s 响应" % label
            code, headers, body_bytes = self._read_http_response(
                sock, deadline, max_body=65536, max_plain=65536, read_body_only_on_2xx=True,
            )
        finally:
            self._close_probe_sock(sock, active_socks, sock_lock)
            sock = None

        latency = (time.monotonic() - start) * 1000
        if code == 429 or 500 <= code < 600:
            return self._make_service_result(
                key, label, allow_401, reachable=True, restricted=True,
                latency_ms=latency, http_status=code,
                note="%s 暂时受限 · %d" % (label, code),
            )
        if 300 <= code < 400:
            loc = headers.get("location", "").lower()
            if "/sorry" in loc:
                return self._make_service_result(
                    key, label, allow_401, latency_ms=latency, http_status=code,
                    note="%s 触发风控验证" % label, failure_kind="captcha",
                    stage="%s 地区校验" % label, detail="风控拦截 · HTTP %d" % code,
                )
            if any(tok in loc for tok in ("/faq", "unavailable", "google.cn", "support.google.com", "not-available")):
                return self._make_service_result(
                    key, label, allow_401, latency_ms=latency, http_status=code,
                    note="地区不支持", failure_kind="region",
                    stage="%s 地区校验" % label, detail="重定向受限 · HTTP %d" % code,
                )
            return self._make_service_result(
                key, label, allow_401, latency_ms=latency, http_status=code,
                note="%s 探测被拒 · HTTP %d" % (label, code), failure_kind="http",
                stage=stage_box[0], detail="HTTP %d" % code,
            )
        if code in (403, 451):
            return self._make_service_result(
                key, label, allow_401, latency_ms=latency, http_status=code,
                note="%s 地区受限 · HTTP %d" % (label, code), failure_kind="http",
                stage=stage_box[0], detail="HTTP %d" % code,
            )
        if not (200 <= code < 300):
            return self._make_service_result(
                key, label, allow_401, latency_ms=latency, http_status=code,
                note="%s 探测被拒 · HTTP %d" % (label, code), failure_kind="http",
                stage=stage_box[0], detail="HTTP %d" % code,
            )

        body_text = body_bytes.decode("utf-8", errors="ignore")
        body_lower = body_text.lower()
        if "google.com/sorry" in body_lower or "unusual traffic" in body_lower:
            return self._make_service_result(
                key, label, allow_401, latency_ms=latency, http_status=code,
                note="%s 触发风控验证" % label, failure_kind="captcha",
                stage="%s 地区校验" % label, detail="风控页面 · HTTP %d" % code,
            )

        geo_text, rpc_present = parse_k4wwud_location(body_text)
        stage1_unresolved_tag = ""
        if geo_text:
            region_code, display_tag = resolve_gemini_region(geo_text)
            if is_blocked_gemini_region(region_code, geo_text):
                tag = region_code or display_tag or "受限地区"
                return self._make_service_result(
                    key, label, allow_401, latency_ms=latency, http_status=code,
                    note="地区不支持 · %s" % tag, failure_kind="region",
                    stage="%s 地区校验" % label, detail="检测地区 %s" % geo_text[:80], region=tag,
                )
            if region_code:
                return self._make_service_result(
                    key, label, allow_401, reachable=True, healthy=True,
                    latency_ms=latency, http_status=code,
                    note="可达 · %s" % region_code,
                    detail=geo_text[:80], region=region_code,
                )
            # Known non-blocked geo_text without recognized ISO-2: confirm ISO-2 via Stage 2 if possible.
            stage1_unresolved_tag = display_tag

        # Stage 2 fallback: K4WWud returned empty/null/unrecognized region; check /app?hl=en vXmutd.
        if deadline - time.monotonic() > 0.4:
            sock2 = None
            try:
                sock2, _ = self._open_tls_tunnel(
                    port, host, deadline, abort, active_socks, sock_lock, stage_box,
                )
                if sock2 is not None:
                    sock2.settimeout(max(.01, deadline - time.monotonic()))
                    req2 = (
                        "GET %s HTTP/1.1\r\n"
                        "Host: %s\r\n"
                        "User-Agent: %s\r\n"
                        "Accept-Language: en-US,en;q=0.9\r\n"
                        "Accept-Encoding: gzip\r\n"
                        "Cookie: %s\r\n"
                        "Connection: close\r\n\r\n"
                    ) % (GEMINI_FALLBACK_PATH, host, GEMINI_UA, GEMINI_CONSENT_COOKIE)
                    sock2.sendall(req2.encode("ascii"))
                    stage_box[0] = "%s 地区校验" % label
                    code2, headers2, html_bytes = self._read_http_response(
                        sock2, deadline, max_body=196608, max_plain=262144,
                        stop_check=parse_gemini_app_region, read_body_only_on_2xx=True,
                    )
                    latency2 = (time.monotonic() - start) * 1000
                    if code2 == 429 or 500 <= code2 < 600:
                        return self._make_service_result(
                            key, label, allow_401, reachable=True, restricted=True,
                            latency_ms=latency2, http_status=code2,
                            note="%s 暂时受限 · %d" % (label, code2),
                        )
                    if 300 <= code2 < 400:
                        loc2 = headers2.get("location", "").lower()
                        if "/sorry" in loc2:
                            return self._make_service_result(
                                key, label, allow_401, latency_ms=latency2, http_status=code2,
                                note="%s 触发风控验证" % label, failure_kind="captcha",
                                stage="%s 地区校验" % label, detail="风控拦截 · HTTP %d" % code2,
                            )
                        if any(tok in loc2 for tok in ("/faq", "unavailable", "google.cn", "support.google.com", "not-available")):
                            return self._make_service_result(
                                key, label, allow_401, latency_ms=latency2, http_status=code2,
                                note="地区不支持", failure_kind="region",
                                stage="%s 地区校验" % label, detail="重定向受限 · HTTP %d" % code2,
                            )
                    if code2 in (403, 451):
                        return self._make_service_result(
                            key, label, allow_401, latency_ms=latency2, http_status=code2,
                            note="%s 地区受限 · HTTP %d" % (label, code2), failure_kind="http",
                            stage="%s 地区校验" % label, detail="HTTP %d" % code2,
                        )
                    if 200 <= code2 < 300:
                        html_text = html_bytes.decode("utf-8", errors="ignore")
                        html_lower = html_text.lower()
                        if "google.com/sorry" in html_lower or "unusual traffic" in html_lower:
                            return self._make_service_result(
                                key, label, allow_401, latency_ms=latency2, http_status=code2,
                                note="%s 触发风控验证" % label, failure_kind="captcha",
                                stage="%s 地区校验" % label, detail="风控页面 · HTTP %d" % code2,
                            )
                        cc = parse_gemini_app_region(html_text)
                        if cc:
                            if is_blocked_gemini_region(cc):
                                return self._make_service_result(
                                    key, label, allow_401, latency_ms=latency2, http_status=code2,
                                    note="地区不支持 · %s" % cc, failure_kind="region",
                                    stage="%s 地区校验" % label, detail="检测地区 %s" % cc, region=cc,
                                )
                            return self._make_service_result(
                                key, label, allow_401, reachable=True, healthy=True,
                                latency_ms=latency2, http_status=code2,
                                note="可达 · %s" % cc, detail=(geo_text[:80] if geo_text else "检测地区 %s" % cc), region=cc,
                            )
            finally:
                self._close_probe_sock(sock2, active_socks, sock_lock)

        if stage1_unresolved_tag:
            return self._make_service_result(
                key, label, allow_401, reachable=True, healthy=True,
                latency_ms=latency, http_status=code,
                note="可达 · %s" % stage1_unresolved_tag,
                detail=geo_text[:80], region=stage1_unresolved_tag,
            )

        detail = "未返回出口地区" if rpc_present else "未返回有效 Gemini 地区数据"
        return self._make_service_result(
            key, label, allow_401, latency_ms=latency, http_status=code,
            note="%s 地区校验失败" % label, failure_kind="protocol",
            stage="%s 地区校验" % label, detail=detail,
        )

    def _check_target(self, port, key, host, path, label, allow_401=False, abort=None, active_socks=None, sock_lock=None):
        sock = None
        start = time.monotonic()
        deadline = start + CONNECT_TIMEOUT
        stage_box = ["连接本地代理"]
        try:
            if key == "google":
                return self._check_gemini(
                    port, key, host, path, label, allow_401, start, deadline, abort, active_socks, sock_lock, stage_box,
                )
            sock, connect_code = self._open_tls_tunnel(port, host, deadline, abort, active_socks, sock_lock, stage_box)
            if sock is None:
                return self._make_service_result(
                    key, label, allow_401,
                    note="代理 CONNECT 握手失败", failure_kind="proxy_connect",
                    stage=stage_box[0], detail="HTTP %d" % connect_code if connect_code else "无有效 HTTP 响应",
                )
            sock.settimeout(max(.01, deadline - time.monotonic()))
            sock.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, host)).encode())
            stage_box[0] = "%s 响应" % label
            status = self.read_line(sock, deadline).split()
            if len(status) < 2 or not status[0].startswith(b"HTTP/") or not status[1].isdigit():
                raise ValueError("无有效 HTTP 响应")
            code = int(status[1])
            latency = (time.monotonic() - start) * 1000
            if 200 <= code < 300 or (allow_401 and code == 401):
                return self._make_service_result(
                    key, label, allow_401, reachable=True, healthy=True,
                    latency_ms=latency, http_status=code, note="可达",
                )
            if code == 429 or 500 <= code < 600:
                return self._make_service_result(
                    key, label, allow_401, reachable=True, restricted=True,
                    latency_ms=latency, http_status=code, note="目标服务暂时受限 · %d" % code,
                )
            return self._make_service_result(
                key, label, allow_401, latency_ms=latency, http_status=code,
                note="%s 探测被拒 · HTTP %d" % (label, code), failure_kind="http",
                stage=stage_box[0], detail="HTTP %d" % code,
            )
        except ssl.SSLCertVerificationError as exc:
            return self._make_service_result(
                key, label, allow_401,
                note="TLS 证书校验失败", failure_kind="certificate",
                stage=stage_box[0], detail="证书错误 %s" % exc.verify_code,
            )
        except ssl.SSLError as exc:
            return self._make_service_result(
                key, label, allow_401,
                note="TLS 握手失败", failure_kind="tls",
                stage=stage_box[0], detail=str(getattr(exc, "reason", None) or "TLS_ERROR")[:100],
            )
        except (TimeoutError, socket.timeout):
            return self._make_service_result(
                key, label, allow_401,
                note=stage_box[0] + "超时", failure_kind="timeout",
                stage=stage_box[0], detail="总探测时限 %d 秒" % CONNECT_TIMEOUT,
            )
        except OSError as exc:
            reasons = {errno.ECONNREFUSED: "连接被拒绝", errno.ECONNRESET: "连接被重置",
                       errno.EHOSTUNREACH: "目标主机不可达", errno.ENETUNREACH: "网络不可达"}
            detail = (reasons.get(exc.errno, "连接异常") + " · errno=%s" % exc.errno
                      if exc.errno is not None else str(exc)[:100])
            return self._make_service_result(
                key, label, allow_401,
                note=stage_box[0] + "失败", failure_kind="connection",
                stage=stage_box[0], detail=detail,
            )
        except (ValueError, ConnectionError, zlib.error, RecursionError) as exc:
            return self._make_service_result(
                key, label, allow_401,
                note=stage_box[0] + "失败", failure_kind="protocol",
                stage=stage_box[0], detail=str(exc)[:100],
            )
        finally:
            self._close_probe_sock(sock, active_socks, sock_lock)

    @staticmethod
    def _combine_service_probes(raw_services):
        oa = raw_services["openai"]
        gg = raw_services["google"]
        services = {}
        for key in ("openai", "google"):
            item = raw_services[key]
            services[key] = {
                "reachable": bool(item["reachable"]),
                "healthy": bool(item["healthy"]),
                "restricted": bool(item["restricted"]),
                "latency_ms": round(item["latency_ms"]) if item["latency_ms"] is not None else None,
                "http_status": item["http_status"],
                "note": item["note"],
                "failure_kind": item["failure_kind"],
                "stage": item["stage"],
                "detail": item["detail"],
                "region": item.get("region", ""),
            }

        # Any TLS certificate verification error disqualifies the entire proxy immediately.
        for item in (oa, gg):
            if item["failure_kind"] == "certificate":
                return ProbeResult(-1000, False, None, "TLS 证书校验失败", None,
                                   "certificate", item["stage"], item["detail"], services)

        oa_ok, gg_ok = oa["healthy"], gg["healthy"]
        oa_reach, gg_reach = oa["reachable"], gg["reachable"]
        oa_rest, gg_rest = oa["restricted"], gg["restricted"]

        latencies = [item["latency_ms"] for item in (oa, gg) if item["reachable"] and item["latency_ms"] is not None]
        avg_latency = (sum(latencies) / len(latencies)) if latencies else None

        if oa_ok and gg_ok:
            return ProbeResult(400000 - (avg_latency or 0.0), True, avg_latency,
                               "OpenAI · Gemini 均可达", oa["http_status"], "", "", "", services)

        if oa_reach and gg_reach:
            # Both reachable, at least one is rate-limited / 5xx.
            rest = oa if oa_rest else gg
            base = 300000 if (oa_ok or gg_ok) else 120000
            return ProbeResult(base - (avg_latency or 0.0), True, avg_latency,
                               "%s 暂时受限 · %s" % (rest["label"], rest["http_status"]),
                               rest["http_status"], "", "", "", services)

        if oa_ok:
            if gg.get("failure_kind") == "region":
                reg = gg.get("region")
                note = "仅 OpenAI 可达 · Gemini 地区不支持 (%s)" % reg if reg else "仅 OpenAI 可达 · Gemini 地区不支持"
            else:
                note = "仅 OpenAI 可达"
            return ProbeResult(200000 - (oa["latency_ms"] or 0.0), True, oa["latency_ms"],
                               note, oa["http_status"], "", "", "", services)

        if gg_ok:
            return ProbeResult(200000 - (gg["latency_ms"] or 0.0), True, gg["latency_ms"],
                               "仅 Gemini 可达", gg["http_status"], "", "", "", services)

        if oa_rest or gg_rest:
            rest = oa if oa_rest else gg
            return ProbeResult(100000 - (rest["latency_ms"] or 0.0), True, rest["latency_ms"],
                               "仅 %s 暂时受限 · %s" % (rest["label"], rest["http_status"]),
                               rest["http_status"], "", "", "", services)

        # Neither service is reachable; pick the most diagnostic failure.
        primary = oa
        if oa["failure_kind"] in ("http", "region") and gg["failure_kind"] not in ("http", "region"):
            primary = oa
        elif gg["failure_kind"] in ("http", "region") and oa["failure_kind"] not in ("http", "region"):
            primary = gg
        elif oa["stage"] == "连接本地代理" and gg["stage"] == "连接本地代理":
            primary = oa
        elif oa["stage"] in ("TLS 握手", "OpenAI 响应") and gg["stage"] not in ("TLS 握手", "Google 响应", "Gemini 响应", "Gemini 地区校验"):
            primary = oa
        elif gg["stage"] in ("TLS 握手", "Google 响应", "Gemini 响应", "Gemini 地区校验") and oa["stage"] not in ("TLS 握手", "OpenAI 响应"):
            primary = gg
        score = -1 if primary["failure_kind"] in ("http", "region") else -1000
        return ProbeResult(score, False, primary["latency_ms"], primary["note"], primary["http_status"],
                           primary["failure_kind"], primary["stage"], primary["detail"], services)

    def _eject_certificate_port(self, port, res=None):
        evict_batches = []
        with self._lock:
            entry_ports = {p for p in (self.cfg.get("listen_port"), self.cfg.get("shadow_port")) if p is not None}
            if port in entry_ports:
                # A gateway listener saw a certificate error; halt forwarding immediately and
                # evict active tunnels without blaming an unverified specific backend, then force re-probe.
                self._cert_gen += 1
                target_ports = {entry["port"] for entry in self._tunnels.values()}
                if self.picked:
                    target_ports.add(self.picked[0])
                self.picked = None
                self.confirmation = None
                self.grace_until = 0
                self.checked_at = 0
                for p in sorted(target_ports):
                    victims = self._collect_tunnels_locked(p)
                    if victims:
                        evict_batches.append((p, victims))
            else:
                if self.picked and self.picked[0] == port:
                    self.picked = None
                    self.confirmation = None
                    self.grace_until = 0
                cert_res = res if res is not None else ProbeResult(
                    -1000, False, None, "TLS 证书校验失败", None, "certificate", "TLS 握手", ""
                )
                for cand_port, cand_name in list(self._candidates):
                    if cand_port == port:
                        key = "%s:%d" % (cand_name, cand_port)
                        self.results[key] = cert_res
                victims = self._collect_tunnels_locked(port)
                if victims:
                    evict_batches.append((port, victims))
        for p, victims in evict_batches:
            self._shutdown_tunnels(p, victims, "证书校验失败")

    def check_backend(self, port):
        raw_services = {}
        abort = threading.Event()
        active_socks = []
        sock_lock = threading.Lock()
        with ThreadPoolExecutor(max_workers=len(PROBE_TARGETS)) as pool:
            work = {
                pool.submit(
                    self._check_target, port, key, host, path, label, allow_401,
                    abort, active_socks, sock_lock,
                ): key
                for key, host, path, label, allow_401 in PROBE_TARGETS
            }
            for future in as_completed(work):
                key = work[future]
                res = future.result()
                raw_services[key] = res
                # If either service fails certificate verification, immediately eject the port
                # and shut down sibling sockets while holding sock_lock (never close() cross-thread).
                if res["failure_kind"] == "certificate":
                    self._eject_certificate_port(port)
                    abort.set()
                    with sock_lock:
                        for s in list(active_socks):
                            try:
                                s.shutdown(socket.SHUT_RDWR)
                            except OSError:
                                pass
        return self._combine_service_probes(raw_services)

    def discover_ports(self):
        healthy_picked = bool(
            self.picked and not self.grace_until and not self.confirmation
            and self.results.get("%s:%d" % (self.picked[1], self.picked[0]), (0, False))[1]
        )
        ttl = 60 if healthy_picked else 30
        if time.monotonic() - self._discovered_at < ttl:
            return self._discovered
        ports = set()
        try:
            args = ["netstat", "-ano", "-p", "TCP"] if os.name == "nt" else ["/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN"]
            options = {"creationflags": 0x08000000} if os.name == "nt" else {}
            output = subprocess.run(args, capture_output=True, text=True, timeout=5, **options).stdout
            for line in output.splitlines():
                match = re.search(r"(?:127\.0\.0\.1|0\.0\.0\.0|\[::\]|\*|localhost):(\d+)\s", line)
                if match and 1024 <= int(match[1]) <= 65535:
                    ports.add(int(match[1]))
        except (OSError, subprocess.SubprocessError):
            pass
        # Limit discovery work. Explicitly configured entries are always checked separately.
        common = [6064, 7892, 37481, 7890, 9435, 10809, 1087, 8080]
        ordered = [p for p in common if p in ports] + sorted(ports - set(common))
        self._discovered = ordered[:32]
        self._discovered_at = time.monotonic()
        return self._discovered

    def _record_probe(self, candidate, result, attempt=None):
        port, name = candidate
        previous = self._last_probe_state.get(port)
        failure = (result.failure_kind, result.stage, result.note, result.detail)
        changed = self._last_probe_failure.get(port) != failure
        self._last_probe_failure[port] = failure
        self._last_probe_state[port] = result.reachable
        count = 0 if result.reachable else self._failure_counts.get(port, 0) + 1
        self._failure_counts[port] = count
        tracked = any(b["port"] == port for b in self.cfg["backends"]) or previous is True or candidate == self.picked
        if result.reachable and previous is False and tracked:
            self.log("%s · %d 探测恢复 · HTTP %s" % (name, port, result.http_status))
        elif not result.reachable and tracked and (previous is not False or changed or attempt):
            reason = result.note + (" · " + result.detail if result.detail else "")
            suffix = " · 失败 %d/%d，保留原出口复核" % (attempt, CONFIRM_ATTEMPTS) if attempt and attempt < CONFIRM_ATTEMPTS else ""
            if attempt == CONFIRM_ATTEMPTS:
                suffix = " · 连续 %d 次失败" % CONFIRM_ATTEMPTS
            if result.failure_kind == "certificate":
                suffix = " · 证书校验失败，立即停止使用此出口"
            self.log("%s · %d：%s%s" % (name, port, reason, suffix))

    @staticmethod
    def _result_tier(result):
        services = result.services
        if not services:
            return None
        oa = services.get("openai") or {}
        gg = services.get("google") or {}
        if oa.get("healthy") and gg.get("healthy"):
            return 5
        if oa.get("reachable") and gg.get("reachable"):
            return 4 if (oa.get("healthy") or gg.get("healthy")) else 2
        if oa.get("healthy") or gg.get("healthy"):
            return 3
        if oa.get("restricted") or gg.get("restricted"):
            return 1
        return 0

    @staticmethod
    def _grace_eligible(result, previous_result=None):
        if result.failure_kind == "certificate":
            return False
        post_connect_stages = ("TLS 握手", "OpenAI 响应", "Google 响应", "Gemini 响应", "Gemini 地区校验")
        transient_kinds = ("tls", "timeout", "connection")
        if result.services:
            if any((s or {}).get("failure_kind") == "certificate" for s in result.services.values()):
                return False
            prev_svcs = previous_result.services if (previous_result and getattr(previous_result, "services", None)) else None
            keys = [k for k, s in prev_svcs.items() if (s or {}).get("reachable")] if prev_svcs else list(result.services.keys())
            if not keys:
                keys = list(result.services.keys())
            return any(
                (result.services.get(k) or {}).get("stage") in post_connect_stages
                and (result.services.get(k) or {}).get("failure_kind") in transient_kinds
                for k in keys
            )
        return result.stage in post_connect_stages and result.failure_kind in transient_kinds

    @staticmethod
    def _path_matches_backend(path_result, backend_result):
        if not path_result.reachable:
            return False
        if path_result.services and backend_result and backend_result.services:
            for key in ("openai", "google"):
                b_svc = backend_result.services.get(key) or {}
                p_svc = path_result.services.get(key) or {}
                if b_svc.get("healthy") and not p_svc.get("healthy"):
                    return False
                if b_svc.get("reachable") and not p_svc.get("reachable"):
                    return False
        elif backend_result and Gateway._result_tier(backend_result) is None:
            # Legacy single-target check: if backend was 2xx/401, restricted 429/5xx on path must warn.
            b_code = backend_result.http_status
            p_code = path_result.http_status
            if isinstance(b_code, int) and (200 <= b_code < 300 or b_code == 401):
                if isinstance(p_code, int) and (p_code == 429 or 500 <= p_code < 600):
                    return False
        return True

    @classmethod
    def _choose(cls, candidates, results, preferred_port, old):
        good = [b for b in candidates if results["%s:%d" % (b[1], b[0])].reachable]
        if not good:
            return None
        for candidate in good:
            if candidate[0] == preferred_port:
                return candidate

        def res(b):
            return results["%s:%d" % (b[1], b[0])]

        def score(b):
            return res(b).score

        best = max(good, key=score)
        if old in good:
            best_res, old_res = res(best), res(old)
            best_tier, old_tier = cls._result_tier(best_res), cls._result_tier(old_res)
            if best_tier is not None or old_tier is not None:
                # Never hold onto a lower-capability route (e.g. single-service) when a dual-service route is available.
                if best_tier == old_tier:
                    old_lat = old_res.latency_ms if old_res.latency_ms is not None else 0.0
                    if score(best) - score(old) < max(100, old_lat * .25):
                        return old
            elif score(best) - score(old) < max(100, (100000 - score(old)) * .25):
                return old
        return best

    def _probe_batch(self, candidates):
        if not candidates:
            return {}
        results = {}
        workers = min(16, max(1, len(candidates)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            work = {pool.submit(self.check_backend, p): (p, n) for p, n in candidates}
            for future in as_completed(work):
                p, n = work[future]
                res = ProbeResult(*future.result())
                results["%s:%d" % (n, p)] = res
                # Immediately eject any backend (active or backup) that fails TLS certificate checks.
                if res.failure_kind == "certificate":
                    self._eject_certificate_port(p, res)
                    with self._lock:
                        self.results["%s:%d" % (n, p)] = res
        return results

    def refresh(self, force=False):
        now = time.monotonic()
        cfg = self.load_config()
        interval = CONFIRM_DELAY if self.grace_until or not self.picked else cfg["probe_interval"]
        if now - self.checked_at < (1 if force else interval):
            return self.picked
        if not self._probe_lock.acquire(False):
            return self.picked
        stop = self._stop
        try:
            with self._lock:
                old = self.picked
                old_result = self.results.get("%s:%d" % (old[1], old[0])) if old else None
                pre_refresh_results = dict(self.results)
                start_cert_gen = self._cert_gen
            known = {b["port"] for b in cfg["backends"]}
            candidates = [(b["port"], b["name"]) for b in cfg["backends"] if b["enabled"]]
            if cfg["auto_discover"]:
                candidates += [(p, "发现的代理") for p in self.discover_ports() if p not in known]
            excluded = {cfg["listen_port"]}
            if self._shadow:
                excluded.add(cfg["shadow_port"])
            candidates = [(p, n) for p, n in candidates if p not in excluded]
            results = self._probe_batch(candidates)
            best = self._choose(candidates, results, cfg["preferred_port"], old)
            failed_old = results.get("%s:%d" % (old[1], old[0])) if old else None
            confirm = bool(best is None and old in candidates and old_result and old_result[1] and
                           failed_old and failed_old.failure_kind != "certificate")
            for candidate in candidates:
                self._record_probe(candidate, results["%s:%d" % (candidate[1], candidate[0])],
                                   1 if confirm and candidate == old else None)
            grace = self.grace_until
            if confirm:
                for attempt in range(1, CONFIRM_ATTEMPTS):
                    with self._lock:
                        if self.cfg != cfg or stop is not self._stop or stop.is_set():
                            return self.picked
                        self.results, self._candidates = results.copy(), candidates
                        self.confirmation = {"port": old[0], "attempt": attempt, "limit": CONFIRM_ATTEMPTS}
                        self.checked_at = time.monotonic()
                    self.write_state()
                    if stop.wait(CONFIRM_DELAY):
                        return self.picked
                    if self.cfg != cfg or stop is not self._stop or stop.is_set():
                        return self.picked
                    # A backup may recover while the old route is being confirmed.
                    # Do not repeat broad port discovery or retry certificate failures.
                    retry = [(p, n) for p, n in candidates if (p, n) == old or
                             (p in known and results["%s:%d" % (n, p)].failure_kind != "certificate")]
                    results.update(self._probe_batch(retry))
                    for candidate in retry:
                        result = results["%s:%d" % (candidate[1], candidate[0])]
                        self._record_probe(candidate, result, attempt + 1 if candidate == old else None)
                    best = self._choose(retry, results, cfg["preferred_port"], old)
                    if best:
                        break
                    if results["%s:%d" % (old[1], old[0])].failure_kind == "certificate":
                        break
            evict_batches = []
            with self._lock:
                if self.cfg != cfg or stop is not self._stop or stop.is_set():
                    return self.picked
                # If a concurrent certificate ejection occurred while probing (e.g. from check_paths),
                # never resurrect a potentially compromised route using pre-ejection probe results.
                if self._cert_gen != start_cert_gen:
                    best = None
                    grace = 0
                # CONNECT succeeded but one target may be temporarily unavailable.
                # Never extend the deadline on another failure.
                if best is None and self._cert_gen == start_cert_gen and old in candidates and old[0] in known and (confirm or grace):
                    last = results["%s:%d" % (old[1], old[0])]
                    if self._grace_eligible(last, old_result):
                        if not grace:
                            grace = time.monotonic() + ROUTE_GRACE
                        if time.monotonic() < grace:
                            best = old
                if best != old or best is None or results["%s:%d" % (best[1], best[0])].reachable:
                    grace = 0
                if grace and not self.grace_until:
                    self.log("目标探测异常，暂留原出口 %d 秒并加快复查" % ROUTE_GRACE)
                self.grace_until = grace
                if self.picked != best or grace:
                    self.paths = {}

                # Use pre-confirmation baseline results so a temporary confirmation failure does not mask tier drops.
                prev_by_port = {}
                for k, v in pre_refresh_results.items():
                    try:
                        prev_by_port[int(k.rsplit(":", 1)[1])] = v
                    except ValueError:
                        continue
                new_by_port = {}
                for k, v in results.items():
                    try:
                        new_by_port[int(k.rsplit(":", 1)[1])] = v
                    except ValueError:
                        continue
                cand_ports = {p for p, _ in candidates}
                best_new_res = new_by_port.get(best[0]) if best else None
                best_tier = self._result_tier(best_new_res) if best_new_res else None
                best_reg = ((best_new_res.services or {}).get("google") or {}).get("region") or "" if best_new_res else ""

                # Determine whether this switch fulfills a user-initiated manual preference or auto-mode change.
                # Never consume _pending_manual_port when retaining an offline target solely via 30s grace.
                manual_switch = False
                if self._pending_manual_port is not None:
                    if (best is not None and best[0] == self._pending_manual_port
                            and not grace and best_new_res is not None and best_new_res.reachable):
                        manual_switch = bool(old is not None and best != old)
                        self._pending_manual_port = None
                elif self._pending_auto_switch:
                    manual_switch = bool(old is not None and best != old)
                    self._pending_auto_switch = False

                if self.picked != best:
                    self.log("当前出口 → " + ("%s · %d" % (best[1], best[0]) if best else "暂无可用代理"))

                # Evaluate ALL ports holding active tunnels atomically before publishing new state,
                # so epoch invalidation and state update share one lock acquisition (no race window).
                ports_to_evict = {}
                active_tunnel_ports = {entry["port"] for entry in self._tunnels.values()} | set(prev_by_port.keys())
                if old is not None:
                    active_tunnel_ports.add(old[0])
                for p in sorted(active_tunnel_ports):
                    prev_res = prev_by_port.get(p)
                    new_res = new_by_port.get(p)
                    prev_tier = self._result_tier(prev_res) if prev_res else None
                    new_tier = self._result_tier(new_res) if new_res else None
                    prev_gg = (prev_res.services or {}).get("google") or {} if prev_res else {}
                    curr_gg = (new_res.services or {}).get("google") or {} if new_res else {}
                    prev_reg = prev_gg.get("region") or ""
                    curr_reg = curr_gg.get("region") or ""
                    reason = ""
                    if old is not None and p == old[0] and best != old and manual_switch:
                        reason = "手动切换出口"
                    elif p not in cand_ports:
                        reason = "出口已停用"
                    elif new_res is None or not new_res.reachable:
                        if not (best is not None and p == best[0] and grace):
                            reason = "旧出口不可用"
                    elif prev_tier is not None and new_tier is not None and new_tier < prev_tier:
                        reason = "出口服务降级"
                    elif old is not None and p == old[0] and best != old and new_tier is not None and best_tier is not None and new_tier < best_tier:
                        reason = "新出口支持更多服务"
                    elif old is not None and p == old[0] and best != old and curr_reg and best_reg and curr_reg != best_reg:
                        reason = "出口地区变更"
                    elif (prev_reg and curr_reg and prev_reg != curr_reg) or (
                        prev_res is not None and new_res is not None
                        and bool(prev_gg.get("healthy")) != bool(curr_gg.get("healthy"))
                        and (prev_gg.get("failure_kind") == "region" or curr_gg.get("failure_kind") == "region")
                    ):
                        reason = "节点地区变更"
                    if reason:
                        ports_to_evict[p] = reason

                for p, reason in ports_to_evict.items():
                    victims = self._collect_tunnels_locked(p)
                    if victims:
                        evict_batches.append((p, victims, reason))

                if self._cert_gen == start_cert_gen:
                    self.picked, self.results, self._candidates = best, results, candidates
                else:
                    self.picked = None
                    self._candidates = candidates
                self.confirmation = None
                self.checked_at = time.monotonic() if self._cert_gen == start_cert_gen else 0
                if self.running:
                    self.error = ""
            for p, victims, reason in evict_batches:
                self._shutdown_tunnels(p, victims, reason)
            self.write_state()
        finally:
            self._probe_lock.release()
        return self.picked

    def check_paths(self):
        """Exercise the real listeners without feeding their results into route selection."""
        if not self._path_lock.acquire(False):
            return
        try:
            with self._lock:
                if not self.running or not self.picked or self.confirmation or self.grace_until:
                    return
                snapshot = (self._stop, self.picked, self._server, self._shadow)
                ports = [self.cfg["listen_port"]]
                if self._shadow:
                    ports.append(self.cfg["shadow_port"])
            results = self._probe_batch([(port, "入口") for port in ports])
            with self._lock:
                if (snapshot != (self._stop, self.picked, self._server, self._shadow)
                        or self.confirmation or self.grace_until or not self.running):
                    return
                picked_res = self.results.get("%s:%d" % (self.picked[1], self.picked[0])) if self.picked else None
                paths = {}
                for port in ports:
                    result = results["入口:%d" % port]
                    key = str(port)
                    path_ok = self._path_matches_backend(result, picked_res)
                    paths[key] = dict(result._asdict(), healthy=path_ok, checked_at=time.time())
                    prev_ok = self.paths.get(key, {}).get("healthy", self.paths.get(key, {}).get("reachable", True))
                    if prev_ok != path_ok:
                        self.log("网关入口 %s · %s" % (key, "探测恢复" if path_ok else result.note))
                self.paths = paths
        finally:
            self._path_lock.release()

    def _handle(self, client, accepted_at=None):
        start = time.monotonic()
        flow = {"stage": "选择出口", "accepted_at": time.time() - (start - accepted_at if accepted_at is not None else 0)}
        connected = False
        tunnel_key = None
        tunnel_entry = None
        if accepted_at is not None:
            flow["dispatch_ms"] = round((start - accepted_at) * 1000, 1)


        # Only switch before sending any application bytes. Never replay a request.
        try:
            if accepted_at is not None:
                flow["entry"] = client.getsockname()[1]
            with self._lock:
                good = [(p, n) for p, n in self._candidates if self.results.get("%s:%d" % (n, p), (0, False))[1]]
                picked = self.picked
                pending = (self.confirmation and picked and self.confirmation["port"] == picked[0])
                pending = pending or (picked and time.monotonic() < self.grace_until)
                fallbacks = sorted(
                    [b for b in good if b != picked],
                    key=lambda b: self.results.get("%s:%d" % (b[1], b[0]), (-1000,))[0],
                    reverse=True,
                )
                choices = ([picked] if picked in good or pending else []) + fallbacks
                epochs = {p: self._port_epoch.get(p, 0) for p, _ in choices}
            upstream = None
            for p, backend_name in choices:
                flow.update(stage="连接后端", backend=p)
                try:
                    cand_upstream = socket.create_connection(("127.0.0.1", p), FORWARD_TIMEOUT)
                except OSError as exc:
                    flow["connect_error"] = exc.errno
                    continue
                with self._lock:
                    if self._port_epoch.get(p, 0) != epochs.get(p, 0):
                        evicted_mid_connect = True
                    else:
                        evicted_mid_connect = False
                        tunnel_key = object()
                        tunnel_entry = {
                            "port": p, "client": client, "upstream": cand_upstream,
                            "evicted": False, "closed": False, "lock": threading.Lock(),
                        }
                        self._tunnels[tunnel_key] = tunnel_entry
                        connected = True
                        if accepted_at is not None:
                            self.forwarding["pending"] -= 1
                        self.forwarding["active"] += 1
                        self.forwarding["peak_active"] = max(self.forwarding["peak_active"], self.forwarding["active"])
                if evicted_mid_connect:
                    try:
                        cand_upstream.close()
                    except OSError:
                        pass
                    continue
                upstream = cand_upstream
                break
            if upstream is not None:
                try:
                    flow["connect_ms"] = round((time.monotonic() - start) * 1000, 1)
                    if self.traffic is not None:
                        flow["_transfer"] = self.traffic.begin(flow, client, upstream, p, backend_name)
                    if os.name == "nt":
                        flow["_tunnel"] = tunnel_entry
                    self._pump(client, upstream, flow, start)
                finally:
                    flow.pop("_tunnel", None)
                    with self._lock:
                        if tunnel_key is not None:
                            self._tunnels.pop(tunnel_key, None)
                    with tunnel_entry["lock"]:
                        tunnel_entry["closed"] = True
                        try:
                            upstream.close()
                        except OSError:
                            pass
                        try:
                            client.close()
                        except OSError:
                            pass
                    transfer = flow.pop("_transfer", None)
                    if transfer is not None:
                        self.traffic.finish(transfer)
        except OSError as exc:
            if tunnel_entry and tunnel_entry["evicted"]:
                flow["stage"] = "切换出口断开"
            else:
                flow.update(error=type(exc).__name__, errno=exc.errno)
        finally:
            if tunnel_entry and tunnel_entry["evicted"]:
                flow["stage"] = "切换出口断开"
                flow.pop("error", None)
                flow.pop("errno", None)
            if tunnel_entry is None:
                try:
                    client.close()
                except OSError:
                    pass
            else:
                with tunnel_entry["lock"]:
                    if not tunnel_entry["closed"]:
                        tunnel_entry["closed"] = True
                        try:
                            tunnel_entry["upstream"].close()
                        except OSError:
                            pass
                        try:
                            client.close()
                        except OSError:
                            pass
            flow["duration_ms"] = round((time.monotonic() - start) * 1000, 1)
            with self._lock:
                if connected:
                    self.forwarding["active"] -= 1
                elif accepted_at is not None:
                    self.forwarding["pending"] -= 1
                # A client can reset after consuming the HTTP status line. We
                # cannot infer application success or failure from a socket close.
                if not connected:
                    self.forwarding["setup_failed"] += 1
                elif flow.get("error") == "ConnectionResetError" and flow["stage"] in ("读取客户端", "写入客户端"):
                    self.forwarding["client_resets"] += 1
                elif "error" in flow:
                    self.forwarding["io_errors"] += 1
                self.recent_flows.append(flow)
                del self.recent_flows[:-32]

    @staticmethod
    def _wait_for_io(ready, tunnel):
        if tunnel is None:
            return ready.select(IDLE_TIMEOUT)
        # Windows shutdown from another thread may leave select blocked.
        # Recheck eviction without shortening a healthy tunnel's idle timeout.
        deadline = time.monotonic() + IDLE_TIMEOUT
        while not tunnel["evicted"]:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            events = ready.select(min(0.5, left))
            if events:
                return events
        return []

    @staticmethod
    def _pump(client, upstream, flow=None, start=None):
        if flow is None:
            flow, start = {}, time.monotonic()
        # One thread per tunnel. Backpressure in one direction must not block
        # the other. Buffer at most one chunk per destination.
        peer = {client: upstream, upstream: client}
        transfer = flow.get("_transfer")
        pending = {}
        # poll has no FD_SETSIZE ceiling on Unix. Windows select only
        # sees the two sockets in this tunnel.
        selector = getattr(selectors, "PollSelector", selectors.SelectSelector)
        with selector() as ready:
            for sock in peer:
                sock.setblocking(False)
            while True:
                for sock, other in peer.items():
                    events = 0 if other in pending else selectors.EVENT_READ
                    if sock in pending:
                        events |= selectors.EVENT_WRITE
                    if sock in ready.get_map():
                        if events:
                            ready.modify(sock, events)
                        else:
                            ready.unregister(sock)
                    elif events:
                        ready.register(sock, events)
                flow["stage"] = "等待收发"
                events = Gateway._wait_for_io(ready, flow.get("_tunnel"))
                if not events:
                    flow["stage"] = "空闲超时"
                    return
                for key, mask in events:
                    sock = key.fileobj
                    try:
                        if mask & selectors.EVENT_WRITE:
                            flow["stage"] = "写入后端" if sock is upstream else "写入客户端"
                            sent = sock.send(pending[sock])
                            if not sent:
                                return
                            field = "first_up_ms" if sock is upstream else "first_down_ms"
                            size = "up_bytes" if sock is upstream else "down_bytes"
                            flow[size] = flow.get(size, 0) + sent
                            if field not in flow:
                                flow[field] = round((time.monotonic() - start) * 1000, 1)
                            pending[sock] = pending[sock][sent:]
                            if not pending[sock]:
                                del pending[sock]
                        if mask & selectors.EVENT_READ:
                            flow["stage"] = "读取后端" if sock is upstream else "读取客户端"
                            chunk = sock.recv(65536)
                            if not chunk:
                                flow["stage"] = "后端关闭" if sock is upstream else "客户端关闭"
                                return
                            if sock is client and transfer and transfer.inspecting:
                                transfer.inspect(chunk)
                            pending[peer[sock]] = memoryview(chunk)
                    except BlockingIOError:
                        continue

    def _accept(self, server, stop):
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                if stop.is_set() or server.fileno() < 0:
                    break
                self.log("接收连接暂时失败：" + str(exc))
                stop.wait(.5)
                continue
            accepted = time.monotonic()
            with self._lock:
                self.forwarding["accepted"] += 1
                self.forwarding["pending"] += 1
            try:
                threading.Thread(target=self._handle, args=(conn, accepted), daemon=True).start()
            except RuntimeError as exc:
                conn.close()
                with self._lock:
                    self.forwarding["pending"] -= 1
                    self.forwarding["setup_failed"] += 1
                self.log("无法创建转发线程：" + str(exc))
                stop.wait(.1)

    @staticmethod
    def _listen(port):
        srv = socket.socket()
        option = socket.SO_EXCLUSIVEADDRUSE if os.name == "nt" else socket.SO_REUSEADDR
        srv.setsockopt(socket.SOL_SOCKET, option, 1)
        try:
            srv.bind(("127.0.0.1", port))
            srv.listen(socket.SOMAXCONN)
            srv.settimeout(.5)
            return srv
        except Exception:
            srv.close()
            raise

    def _shadow_update(self):
        port = self.cfg.get("shadow_port")
        if not self.running or not port:
            return
        try:
            real_client = flyingbird_running()
        except Exception:
            if self._shadow_issue != "identity":
                self.log("无法核对飞鸟应用身份，保留兼容入口当前状态")
            self._shadow_issue = "identity"
            return
        if self._shadow_issue == "identity":
            self._shadow_issue = ""
        if real_client and self._shadow:
            self._shadow.close()
            self._shadow = None
            self.paths.pop(str(port), None)
            self.checked_at = 0
            self.log("检测到飞鸟应用运行，已释放兼容端口 %d" % port)
        elif not real_client and self._shadow is None:
            try:
                self._shadow = self._listen(port)
                self._shadow_issue = ""
                self.checked_at = 0
                threading.Thread(target=self._accept, args=(self._shadow, self._stop), daemon=True).start()
            except OSError as exc:
                issue = "listen:%s" % exc.errno
                if self._shadow_issue != issue:
                    reason = "已被其他程序占用" if exc.errno in (errno.EADDRINUSE, 10048) else "监听失败 · errno=%s" % exc.errno
                    self.log("兼容端口 %d %s，未启用兼容入口" % (port, reason))
                self._shadow_issue = issue

    def _health(self, stop):
        next_check = time.monotonic() + 60
        while not stop.wait(2):
            try:
                self._shadow_update()
                self.refresh()
                if time.monotonic() >= next_check and not stop.is_set():
                    self.check_paths()
                    next_check = time.monotonic() + (10 if any(not r.get("healthy", r["reachable"]) for r in self.paths.values()) else 60)
                self.write_state(min_interval=STATE_HEARTBEAT)
            except Exception as exc:
                self.error = str(exc)
                self.log("检查失败：" + str(exc))
                try:
                    self.write_state()
                except OSError:
                    pass

    def start(self):
        with self._life_lock:
            if self.running:
                return True, "网关已在运行"
            try:
                cfg = self.load_config()
                self._server = self._listen(cfg["listen_port"])
            except Exception as exc:
                self.error = "网关启动失败：" + str(exc)
                self.log(self.error)
                return False, self.error
            self._stop = threading.Event()
            self.running, self.error = True, ""
            self._shadow_update()
            self.refresh(force=True)
            threading.Thread(target=self._accept, args=(self._server, self._stop), daemon=True).start()
            threading.Thread(target=self._health, args=(self._stop,), daemon=True).start()
            self.log("网关已启动 · 127.0.0.1:%d" % cfg["listen_port"])
            self.write_state()
            return True, "已启动"

    def stop(self):
        with self._life_lock:
            with self._lock:
                self.running = False
                self._stop.set()
                self.paths = {}
                self.grace_until = 0
                self.picked = None
                self.checked_at = 0
                self.confirmation = None
            for srv in (self._server, self._shadow):
                if srv:
                    srv.close()
            self._server, self._shadow = None, None
            self.log("网关已停止接收新连接")
            self.write_state()
            return True, "已停止"

    def status(self):
        with self._lock:
            cfg = copy.deepcopy(self.cfg)
            rows = copy.deepcopy(cfg.get("backends", []))
            known = {b["port"] for b in rows}
            for p, n in self._candidates:
                if p not in known and (self.results.get("%s:%d" % (n, p), (0, False))[1] or self.picked == (p, n)):
                    rows.append({"name": n, "port": p, "enabled": True, "discovered": True})
            return {"version": VERSION, "instance": getattr(self, "instance", None), "pid": os.getpid(), "updated_at": time.time(),
                    "probe_age_seconds": round(time.monotonic() - self.checked_at, 1) if self.checked_at else None,
                    "probe_interval": cfg.get("probe_interval", 10),
                    "running": self.running, "listen_port": cfg.get("listen_port", 7890),
                    "shadow_port": cfg.get("shadow_port"), "shadow_active": self._shadow is not None,
                    "picked": self.picked[0] if self.picked else None,
                    "picked_name": self.picked[1] if self.picked else None,
                    "preferred_port": cfg.get("preferred_port"), "auto_discover": cfg.get("auto_discover", True),
                    "terminal_proxy": bool(cfg.get("terminal_proxy", False)),
                    "terminal_synced_active": bool(self.terminal_synced_active),
                    "terminal_sync_error": self.terminal_sync_error,
                    "traffic_error": self.traffic.error if self.traffic else "",
                    "traffic_hostname_lookup": self.traffic is not None,
                    "confirmation": copy.deepcopy(self.confirmation),
                    "degraded": bool(self.grace_until),
                    "paths": copy.deepcopy(self.paths),
                    "forwarding": dict(self.forwarding, threads=threading.active_count(),
                                       recent=list(self.recent_flows)),
                    "backends": rows, "error": self.error, "logs": self.logs[-40:],
                    "results": {k: {"reachable": v[1], "latency_ms": round(v[2]) if v[2] is not None else None,
                                     "note": v[3], "http_status": v[4],
                                     "failure_kind": v[5], "stage": v[6], "detail": v[7],
                                     "services": copy.deepcopy(v[8]) if v[8] is not None else None,
                                     "consecutive_failures": self._failure_counts.get(int(k.rsplit(":", 1)[1]), 0)}
                                for k, v in self.results.items()}}

    @staticmethod
    def _ui_signature(st):
        return (
            st["running"], st["picked"], st["picked_name"], st["preferred_port"],
            st["auto_discover"], st["terminal_proxy"], st["terminal_synced_active"],
            st["terminal_sync_error"], st["shadow_active"], st["confirmation"],
            st["degraded"], st["error"], st["paths"], st["results"],
            st["backends"], st["logs"],
        )

    def _sync_terminal_env(self, st):
        from terminal_proxy import sync_terminal_proxy
        desired_active = bool(st["terminal_proxy"] and st["running"] and st["picked"])
        try:
            sync_terminal_proxy(
                self.state_path.parent,
                enabled=st["terminal_proxy"],
                active=bool(st["running"] and st["picked"]),
                listen_port=st["listen_port"],
                engine_pid=os.getpid(),
            )
            self.terminal_sync_error = ""
            self.terminal_synced_active = desired_active
            return True, ""
        except Exception as exc:
            err = str(exc)
            self.terminal_sync_error = err
            self.terminal_synced_active = False
            self.log("同步终端代理状态失败：" + err)
            return False, err

    def write_state(self, min_interval=0.0):
        with self._write_lock:
            now = time.monotonic()
            st = self.status()
            sig = self._ui_signature(st)
            if (min_interval > 0 and self._last_ui_sig == sig
                    and (now - self._last_state_write_at) < min_interval
                    and self.state_path.exists()):
                return
            self._sync_terminal_env(st)
            st["terminal_synced_active"] = bool(self.terminal_synced_active)
            st["terminal_sync_error"] = self.terminal_sync_error
            atomic_json(self.state_path, st)
            self._last_ui_sig = self._ui_signature(st)
            self._last_state_write_at = time.monotonic()
            if self.legacy_dir:
                picked = "%s:%d" % (st["picked_name"], st["picked"]) if st["picked"] else "none"
                legacy_doc = {"picked": picked, "auto": not st["preferred_port"], "backends": st["results"]}
                legacy_json = self.legacy_dir / "state.json"
                if legacy_doc != self._last_legacy_doc or not legacy_json.exists():
                    atomic_json(legacy_json, legacy_doc)
                    self._last_legacy_doc = copy.deepcopy(legacy_doc)
                legacy_txt = self.legacy_dir / "state"
                if picked != self._last_legacy_picked or not legacy_txt.exists():
                    legacy_txt.write_text(picked, encoding="utf-8")
                    self._last_legacy_picked = picked
