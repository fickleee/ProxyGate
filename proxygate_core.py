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
from urllib.parse import parse_qs, urlsplit

VERSION = "2.2.8"
STATE_HEARTBEAT = 5.0
CONNECT_TIMEOUT = 5
FORWARD_TIMEOUT = 4
IDLE_TIMEOUT = 600
TARGET_HOST = "api.openai.com"
TARGET_PATH = "/v1/models"
GOOGLE_HOST = "gemini.google.com"
GOOGLE_PATH = "/_/BardChatUi/data/batchexecute?rpcids=K4WWud&hl=en"
GEMINI_FALLBACK_PATH = "/app?hl=en"
GOOGLE_DOMAIN_CHECK_HOST = "www.google.com"
GOOGLE_DOMAIN_CHECK_PATH = "/searchdomaincheck?format=domain&type=chrome"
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
ACTIVE_PROBE_MIN_INTERVAL = 25
STANDBY_PROBE_INTERVAL = 60
OFFLINE_BACKOFF_BASE = 30
OFFLINE_BACKOFF_MAX = 120
ALL_OFFLINE_BACKOFF_BASE = 5
ALL_OFFLINE_BACKOFF_MAX = 30
FAST_RECHECK_INTERVAL = 3
DEGRADE_CONFIRM_ATTEMPTS = 2
RECOVERY_CONFIRM_STREAK = 2
LATENCY_EMA_ALPHA = 0.35
LATENCY_SWITCH_COOLDOWN = 300.0
LATENCY_SWITCH_STREAK = 3
LATENCY_SWITCH_MIN_OLD_MS = 350.0
LATENCY_SWITCH_MIN_GAP_MS = 300.0
LATENCY_SWITCH_MIN_RATIO = 0.40
FAILURE_LOG_REPEAT_INTERVAL = 300.0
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


def _is_google_sorry_body(body_lower):
    return (
        "google.com/sorry" in body_lower
        or "/sorry/index" in body_lower
        or "unusual traffic" in body_lower
        or 'id="captcha-form"' in body_lower
        or "id='captcha-form'" in body_lower
    )


def parse_google_domain_region(domain_text):
    """Parse www.google.com/searchdomaincheck body or Google hostname -> (iso2_or_empty, blocked)."""
    raw = str(domain_text or "").strip().lower().strip(".")
    if not raw or "\n" in raw or "\r" in raw or " " in raw or len(raw) > 128:
        return "", False
    if raw == "google.co" or raw.endswith(".google.co"):
        return "", False
    m = re.fullmatch(r"(?:[a-z0-9-]+\.)*google\.(?:(com)|(?:com?\.|co\.)?([a-z]{2}))", raw)
    if not m:
        return "", False
    if m.group(1) == "com":
        return "US", False
    cc = m.group(2).upper()
    if cc == "UK":
        cc = "GB"
    if not _is_valid_iso2_country(cc):
        return "", False
    return cc, is_blocked_gemini_region(cc)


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
        if os.name != "nt":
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
        self._self_probe_ports = set()
        self._self_probe_socks = {}
        self._tunnels = {}
        self._port_epoch = {}
        self._run_gen = 0
        self._cert_gen = 0
        self._pending_manual_port = None
        self._pending_auto_switch = False
        self._failure_counts = {}
        self._offline_rounds = {}
        self._last_probe_state = {}
        self._last_probe_failure = {}
        self._last_failure_log_at = {}
        self._split_route_fail = {}
        self._last_google_route_issue = {}
        self._next_probe_at = {}
        self._ema_latency = {}
        self._partial_miss_counts = {}
        self._was_unreachable = set()
        self._recovery_streak = {}
        self._latency_win_streak = (None, 0)
        self._last_switch_at = 0.0
        self._recheck_needed = False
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
                    # An explicit user choice should take effect immediately if the port probes healthy now.
                    self._was_unreachable.discard(new_pref)
                    self._recovery_streak.pop(new_pref, None)
                else:
                    self._pending_manual_port = None
                    self._pending_auto_switch = True
                self._next_probe_at.clear()
                self._recheck_needed = False
                self._latency_win_streak = (None, 0)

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
                    self._next_probe_at.pop(p, None)
                    self._ema_latency.pop(p, None)
                    for pkey in [k for k in self._partial_miss_counts if (k[0] if isinstance(k, tuple) else k) == p]:
                        self._partial_miss_counts.pop(pkey, None)
                    self._was_unreachable.discard(p)
                    self._recovery_streak.pop(p, None)
                    self._last_failure_log_at.pop(p, None)
                    self._split_route_fail.pop(p, None)
                    self._last_google_route_issue.pop(p, None)
                    victims = self._collect_tunnels_locked(p)
                    if victims:
                        evict_batches.append((p, victims, "出口已停用"))
                self._recheck_needed = False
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

    def _close_probe_sock(self, sock, active_socks=None, sock_lock=None):
        if sock is None:
            return
        with self._lock:
            self_port = self._self_probe_socks.pop(sock, None)
            if self_port is not None:
                self._self_probe_ports.discard(self_port)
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
        self_port = None
        try:
            if abort is not None and abort.is_set():
                raise ConnectionError("已取消")
            stage_box[0] = "连接本地代理"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("探测超时")
            with self._lock:
                is_entry = port in {p for p in (self.cfg.get("listen_port"), self.cfg.get("shadow_port")) if p is not None}
            if is_entry:
                # Bind & register the ephemeral local port BEFORE connect() so the
                # acceptor's _handle() sees it immediately with zero registration race.
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(remaining)
                sock.bind(("127.0.0.1", 0))
                self_port = (sock.getsockname()[1], port)
                with self._lock:
                    self._self_probe_ports.add(self_port)
                    self._self_probe_socks[sock] = self_port
                sock.connect(("127.0.0.1", port))
            else:
                sock = socket.create_connection(("127.0.0.1", port), remaining)
            if active_socks is not None and sock_lock is not None:
                with sock_lock:
                    if abort is not None and abort.is_set():
                        self._close_probe_sock(sock)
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
                if self_port is not None:
                    with self._lock:
                        self._self_probe_ports.discard(self_port)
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
            raw_sock = sock
            if active_socks is not None and sock_lock is not None:
                with sock_lock:
                    if abort is not None and abort.is_set():
                        raise ConnectionError("已取消")
                    try:
                        active_socks.remove(raw_sock)
                    except ValueError:
                        pass
                    sock = self.tls.wrap_socket(raw_sock, server_hostname=host, do_handshake_on_connect=False)
                    active_socks.append(sock)
            else:
                sock = self.tls.wrap_socket(raw_sock, server_hostname=host, do_handshake_on_connect=False)
            if self_port is not None:
                with self._lock:
                    self._self_probe_socks.pop(raw_sock, None)
                    self._self_probe_socks[sock] = self_port
            sock.settimeout(max(.01, deadline - time.monotonic()))
            sock.do_handshake()
            return sock, 200
        except Exception:
            if self_port is not None:
                with self._lock:
                    self._self_probe_ports.discard(self_port)
                    if sock is not None:
                        self._self_probe_socks.pop(sock, None)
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

    def _verify_google_route_region(self, port, key, label, allow_401, primary_res, deadline, abort, active_socks, sock_lock, stage_box):
        """Secondary split-route check via www.google.com/searchdomaincheck (~40B).

        Returns (outcome, override_or_None) where outcome is:
        - "ok": positively verified a non-blocked Google domain / redirect.
        - "blocked": explicitly detected a blocked region (CN/HK/etc.) or /sorry captcha.
        - "inconclusive": timeout, transient error, or unrecognized non-captcha response
          (TLS certificate errors still propagate to disqualify MITM proxies).
        """
        if (abort and abort.is_set()) or (deadline - time.monotonic() <= 0.35):
            return "inconclusive", None
        sock = None
        sub_stage = ["连接本地代理"]
        primary_region = primary_res.get("region") or "可用地区"
        try:
            sock, connect_code = self._open_tls_tunnel(
                port, GOOGLE_DOMAIN_CHECK_HOST, deadline, abort, active_socks, sock_lock, sub_stage,
            )
            if sock is None:
                return "inconclusive", None
            sock.settimeout(max(.01, deadline - time.monotonic()))
            req = (
                "GET %s HTTP/1.1\r\n"
                "Host: %s\r\n"
                "User-Agent: %s\r\n"
                "Accept-Language: en-US,en;q=0.9\r\n"
                "Cookie: %s\r\n"
                "Connection: close\r\n\r\n"
            ) % (GOOGLE_DOMAIN_CHECK_PATH, GOOGLE_DOMAIN_CHECK_HOST, GEMINI_UA, GEMINI_CONSENT_COOKIE)
            sock.sendall(req.encode("ascii"))
            sub_stage[0] = "Google 分流校验"
            code, headers, body_bytes = self._read_http_response(
                sock, deadline, max_body=4096, max_plain=4096, read_body_only_on_2xx=False,
            )
        except ssl.SSLCertVerificationError:
            stage_box[0] = sub_stage[0]
            raise
        except (TimeoutError, socket.timeout, OSError, ssl.SSLError, ValueError, ConnectionError, zlib.error, RecursionError):
            return "inconclusive", None
        finally:
            self._close_probe_sock(sock, active_socks, sock_lock)

        latency = primary_res.get("latency_ms")
        if 300 <= code < 400:
            loc = headers.get("location", "").strip()
            if not loc:
                return "inconclusive", None
            try:
                parsed = urlsplit(loc)
                redir_host = (parsed.hostname or "").lower().rstrip(".")
                redir_path = (parsed.path or "").lower()
                qs = parse_qs(parsed.query or "", keep_blank_values=True)
            except ValueError:
                return "inconclusive", None
            is_google_host = (not redir_host) or bool(parse_google_domain_region(redir_host)[0])
            if is_google_host and (redir_path == "/sorry" or redir_path.startswith("/sorry/")):
                return "blocked", self._make_service_result(
                    key, label, allow_401, latency_ms=latency, http_status=code,
                    note="Google 分流触发风控验证", failure_kind="captcha",
                    stage="Google 分流校验",
                    detail="Gemini 为 %s，但 google.com 触发风控 · HTTP %d" % (primary_region, code),
                )
            has_hkredirect = any(
                k.lower() == "pref" and any(v.lower() == "hkredirect" for v in vals)
                for k, vals in qs.items()
            )
            if has_hkredirect or redir_host == "google.cn" or redir_host.endswith(".google.cn"):
                return "blocked", self._make_service_result(
                    key, label, allow_401, latency_ms=latency, http_status=code,
                    note="Google 分流地区不支持 · CN", failure_kind="region",
                    stage="Google 分流校验",
                    detail="Gemini 为 %s，但 google.com 出口被识别为 CN（可能影响 Antigravity）" % primary_region,
                    region="CN",
                )
            redir_reg, redir_blocked = parse_google_domain_region(redir_host)
            if redir_blocked:
                return "blocked", self._make_service_result(
                    key, label, allow_401, latency_ms=latency, http_status=code,
                    note="Google 分流地区不支持 · %s" % redir_reg, failure_kind="region",
                    stage="Google 分流校验",
                    detail="Gemini 为 %s，但 google.com 出口地区为 %s（可能影响 Antigravity）" % (primary_region, redir_reg),
                    region=redir_reg,
                )
            if redir_reg:
                return "ok", None
            return "inconclusive", None

        if code == 451:
            return "blocked", self._make_service_result(
                key, label, allow_401, latency_ms=latency, http_status=code,
                note="Google 分流地区不支持", failure_kind="region",
                stage="Google 分流校验",
                detail="Gemini 为 %s，但 google.com 返回 HTTP 451" % primary_region,
            )

        body_text = body_bytes.decode("utf-8", errors="ignore")
        body_lower = body_text.lower()
        if code in (403, 429):
            if _is_google_sorry_body(body_lower):
                return "blocked", self._make_service_result(
                    key, label, allow_401, latency_ms=latency, http_status=code,
                    note="Google 分流触发风控验证", failure_kind="captcha",
                    stage="Google 分流校验",
                    detail="Gemini 为 %s，但 google.com 返回风控页面 · HTTP %d" % (primary_region, code),
                )
            return "inconclusive", None

        if 200 <= code < 300:
            if _is_google_sorry_body(body_lower):
                return "blocked", self._make_service_result(
                    key, label, allow_401, latency_ms=latency, http_status=code,
                    note="Google 分流触发风控验证", failure_kind="captcha",
                    stage="Google 分流校验",
                    detail="Gemini 为 %s，但 google.com 返回风控页面" % primary_region,
                )
            dom_region, dom_blocked = parse_google_domain_region(body_text)
            if dom_blocked:
                return "blocked", self._make_service_result(
                    key, label, allow_401, latency_ms=latency, http_status=code,
                    note="Google 分流地区不支持 · %s" % dom_region, failure_kind="region",
                    stage="Google 分流校验",
                    detail="Gemini 为 %s，但 google.com 出口地区为 %s（可能影响 Antigravity）" % (primary_region, dom_region),
                    region=dom_region,
                )
            if dom_region:
                return "ok", None
        return "inconclusive", None

    def _check_gemini(self, port, key, host, path, label, allow_401, start, deadline, abort, active_socks, sock_lock, stage_box):
        with self._lock:
            run_gen = self._run_gen
            port_epoch = self._port_epoch.get(port, 0)
            entry_ports = {p for p in (self.cfg.get("listen_port"), self.cfg.get("shadow_port")) if p is not None}
            entry_picked = self.picked if port in entry_ports else None
        res = self._check_gemini_primary(
            port, key, host, path, label, allow_401, start, deadline, abort, active_socks, sock_lock, stage_box,
        )
        if not res["healthy"]:
            with self._lock:
                stale = (
                    self._stop.is_set()
                    or self._run_gen != run_gen
                    or self._port_epoch.get(port, 0) != port_epoch
                    or (port in entry_ports and self.picked != entry_picked)
                )
                if not stale:
                    self._split_route_fail.pop(port, None)
            return res
        outcome, override = self._verify_google_route_region(
            port, key, label, allow_401, res, deadline, abort, active_socks, sock_lock, stage_box,
        )
        prev_fail = None
        with self._lock:
            stale = (
                self._stop.is_set()
                or self._run_gen != run_gen
                or self._port_epoch.get(port, 0) != port_epoch
                or (port in entry_ports and self.picked != entry_picked)
            )
            if not stale:
                if outcome == "blocked":
                    self._split_route_fail[port] = copy.deepcopy(override)
                elif outcome == "ok":
                    self._split_route_fail.pop(port, None)
                else:
                    prev_fail = self._split_route_fail.get(port)
        if outcome == "blocked":
            return override
        if outcome == "ok":
            return res
        if prev_fail is not None:
            kept = copy.deepcopy(prev_fail)
            kept["latency_ms"] = res.get("latency_ms")
            return kept
        return res

    def _check_gemini_primary(self, port, key, host, path, label, allow_401, start, deadline, abort, active_socks, sock_lock, stage_box):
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
                if gg.get("stage") == "Google 分流校验":
                    note = "仅 OpenAI 可达 · Google 分流地区不支持 (%s)" % reg if reg else "仅 OpenAI 可达 · Google 分流地区不支持"
                else:
                    note = "仅 OpenAI 可达 · Gemini 地区不支持 (%s)" % reg if reg else "仅 OpenAI 可达 · Gemini 地区不支持"
            elif gg.get("failure_kind") == "captcha":
                note = "仅 OpenAI 可达 · Google 分流触发风控" if gg.get("stage") == "Google 分流校验" else "仅 OpenAI 可达 · Gemini 触发风控"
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
        elif oa["stage"] in ("TLS 握手", "OpenAI 响应") and gg["stage"] not in ("TLS 握手", "Google 响应", "Gemini 响应", "Gemini 地区校验", "Google 分流校验"):
            primary = oa
        elif gg["stage"] in ("TLS 握手", "Google 响应", "Gemini 响应", "Gemini 地区校验", "Google 分流校验") and oa["stage"] not in ("TLS 握手", "OpenAI 响应"):
            primary = gg
        score = -1 if primary["failure_kind"] in ("http", "region") else -1000
        return ProbeResult(score, False, primary["latency_ms"], primary["note"], primary["http_status"],
                           primary["failure_kind"], primary["stage"], primary["detail"], services)

    def _eject_certificate_port(self, port, res=None):
        evict_batches = []
        with self._lock:
            entry_ports = {p for p in (self.cfg.get("listen_port"), self.cfg.get("shadow_port")) if p is not None}
            if port in entry_ports:
                # A gateway listener saw a certificate error; halt forwarding immediately, clear
                # unverified backend reachability, bump epochs for all candidates + tunnel ports
                # so in-flight _handle() calls cannot slip onto backups, evict active tunnels,
                # and force an immediate re-probe.
                self._cert_gen += 1
                target_ports = {entry["port"] for entry in self._tunnels.values()} | {p for p, _ in self._candidates}
                if self.picked:
                    target_ports.add(self.picked[0])
                self.picked = None
                self.results.clear()
                self.confirmation = None
                self.grace_until = 0
                self.checked_at = 0
                self._next_probe_at.clear()
                self._recheck_needed = False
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

    @staticmethod
    def _parse_listening_ports(output, is_win=False):
        ports = set()
        for line in (output or "").splitlines():
            if is_win:
                cols = line.split()
                if len(cols) < 4 or cols[0].upper() != "TCP":
                    continue
                foreign = cols[2]
                state = cols[3].upper()
                if state != "LISTENING" and foreign not in ("0.0.0.0:0", "[::]:0"):
                    continue
                match = re.fullmatch(r"(?:127\.0\.0\.1|0\.0\.0\.0):(\d{1,5})", cols[1])
            else:
                match = re.search(r"(?:127\.0\.0\.1|0\.0\.0\.0|\[::\]|\*|localhost):(\d+)\s", line)
            if match and 1024 <= int(match[1]) <= 65535:
                ports.add(int(match[1]))
        return ports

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
            is_win = os.name == "nt"
            args = ["netstat", "-ano", "-p", "TCP"] if is_win else ["/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN"]
            options = {"creationflags": 0x08000000, "errors": "replace"} if is_win else {"errors": "replace"}
            output = subprocess.run(args, capture_output=True, text=True, timeout=5, **options).stdout
            ports = self._parse_listening_ports(output, is_win=is_win)
        except (OSError, subprocess.SubprocessError):
            pass
        # Limit discovery work. Explicitly configured entries are always checked separately.
        common = [6064, 7892, 37481, 7890, 9435, 10809, 1087, 8080]
        ordered = [p for p in common if p in ports] + sorted(ports - set(common))
        self._discovered = ordered[:32]
        self._discovered_at = time.monotonic()
        return self._discovered

    @staticmethod
    def _is_transient_service_failure(svc):
        if not svc or svc.get("reachable"):
            return False
        post_connect_stages = ("TLS 握手", "OpenAI 响应", "Google 响应", "Gemini 响应", "Gemini 地区校验")
        return svc.get("failure_kind") in ("tls", "timeout", "connection") and svc.get("stage") in post_connect_stages

    @staticmethod
    def _is_only_transient_service_drop(prev_res, new_res):
        """Return True only when every degraded service failed via transient post-CONNECT tls/timeout/connection."""
        if not prev_res or not new_res or not prev_res.services or not new_res.services:
            return False
        dropped = 0
        for key in ("openai", "google"):
            prev_s = prev_res.services.get(key) or {}
            new_s = new_res.services.get(key) or {}
            was_ok = bool(prev_s.get("healthy") or prev_s.get("reachable"))
            now_ok = bool(new_s.get("healthy"))
            if was_ok and not now_ok:
                dropped += 1
                if not Gateway._is_transient_service_failure(new_s):
                    return False
        return dropped > 0

    @staticmethod
    def _newly_definitive_service_failure(prev_res, new_res):
        """Detect when any service transitions into a non-transient failure (region/captcha/http/cert/proxy_connect/protocol/429/5xx)."""
        if not new_res or not new_res.services:
            return ""
        definitive_kinds = ("region", "captcha", "http", "certificate", "proxy_connect", "protocol")
        prev_svcs = (prev_res.services or {}) if prev_res else {}
        for key in ("openai", "google"):
            new_s = new_res.services.get(key) or {}
            prev_s = prev_svcs.get(key) or {}
            kind = new_s.get("failure_kind") or ""
            if kind in definitive_kinds:
                prev_kind = prev_s.get("failure_kind") or ""
                prev_reg = prev_s.get("region") or ""
                new_reg = new_s.get("region") or ""
                if prev_kind != kind or (kind == "region" and prev_reg != new_reg):
                    return "节点地区变更" if kind in ("region", "captcha") else "出口服务受限"
            elif new_s.get("restricted") and not prev_s.get("restricted"):
                return "出口服务受限"
        return ""

    @classmethod
    def _stabilize_service_jitter(cls, port, raw_res, prev_res, partial_counts, is_active=False):
        """Absorb a single transient one-sided TLS/timeout glitch ONLY on the currently active dual-healthy exit."""
        if not is_active:
            partial_counts.pop((port, "openai"), None)
            partial_counts.pop((port, "google"), None)
            return raw_res, False
        if (raw_res.failure_kind == "certificate" or not raw_res.services
                or not prev_res or not prev_res.services):
            if raw_res.reachable:
                partial_counts.pop((port, "openai"), None)
                partial_counts.pop((port, "google"), None)
            return raw_res, False
        oa_raw = raw_res.services.get("openai") or {}
        gg_raw = raw_res.services.get("google") or {}
        if oa_raw.get("healthy"):
            partial_counts.pop((port, "openai"), None)
        if gg_raw.get("healthy"):
            partial_counts.pop((port, "google"), None)
        prev_tier = cls._result_tier(prev_res)
        raw_tier = cls._result_tier(raw_res)
        if prev_tier == 5 and raw_tier == 3:
            oa_trans = cls._is_transient_service_failure(oa_raw)
            gg_trans = cls._is_transient_service_failure(gg_raw)
            failing_key = "google" if (oa_raw.get("healthy") and gg_trans) else ("openai" if (gg_raw.get("healthy") and oa_trans) else "")
            if failing_key:
                misses = partial_counts.get((port, failing_key), 0) + 1
                partial_counts[(port, failing_key)] = misses
                if misses < DEGRADE_CONFIRM_ATTEMPTS:
                    merged = {}
                    for key, label, allow_401 in (("openai", "OpenAI", True), ("google", "Gemini", False)):
                        cur = raw_res.services[key]
                        src = cur if cur.get("healthy") else prev_res.services[key]
                        merged[key] = cls._make_service_result(
                            key, label, allow_401,
                            reachable=bool(src.get("reachable")),
                            healthy=bool(src.get("healthy")),
                            restricted=bool(src.get("restricted")),
                            latency_ms=float(src["latency_ms"]) if src.get("latency_ms") is not None else None,
                            http_status=src.get("http_status"),
                            note=src.get("note", ""),
                            failure_kind=src.get("failure_kind", ""),
                            stage=src.get("stage", ""),
                            detail=src.get("detail", ""),
                            region=src.get("region", ""),
                        )
                    return cls._combine_service_probes(merged), True
                return raw_res, False
        partial_counts.pop((port, "openai"), None)
        partial_counts.pop((port, "google"), None)
        return raw_res, False

    def _active_probe_interval(self, cfg):
        return max(ACTIVE_PROBE_MIN_INTERVAL, int(cfg.get("probe_interval", 10)))

    def _record_probe(self, candidate, result, attempt=None):
        port, name = candidate
        now = time.monotonic()
        with self._lock:
            if self._stop.is_set():
                return
            previous = self._last_probe_state.get(port)
            # Group repeated offline failures by (kind, stage, note) so alternating low-level
            # errno=54 / UNEXPECTED_EOF on a dead backend does not spam the log every probe.
            failure = (result.failure_kind, result.stage, result.note)
            changed = self._last_probe_failure.get(port) != failure
            self._last_probe_failure[port] = failure
            self._last_probe_state[port] = result.reachable
            count = 0 if result.reachable else self._failure_counts.get(port, 0) + 1
            self._failure_counts[port] = count
            tracked = any(b["port"] == port for b in self.cfg["backends"]) or previous is True or candidate == self.picked
            log_msg = ""
            if result.reachable and previous is False and tracked:
                self._last_failure_log_at.pop(port, None)
                log_msg = "%s · %d 探测恢复 · HTTP %s" % (name, port, result.http_status)
                gg = (result.services or {}).get("google") or {}
                self._last_google_route_issue[port] = (
                    (gg.get("failure_kind"), gg.get("stage"), gg.get("region"))
                    if (not gg.get("healthy") and gg.get("stage") == "Google 分流校验" and gg.get("failure_kind") in ("region", "captcha"))
                    else None
                )
            elif result.reachable and tracked:
                gg = (result.services or {}).get("google") or {}
                issue = (
                    (gg.get("failure_kind"), gg.get("stage"), gg.get("region"))
                    if (not gg.get("healthy") and gg.get("stage") == "Google 分流校验" and gg.get("failure_kind") in ("region", "captcha"))
                    else None
                )
                prev_issue = self._last_google_route_issue.get(port)
                if issue != prev_issue:
                    self._last_google_route_issue[port] = issue
                    if issue is not None:
                        log_msg = "%s · %d：%s%s" % (
                            name, port, gg.get("note") or "Google 分流异常",
                            (" · " + gg["detail"]) if gg.get("detail") else "",
                        )
                    elif prev_issue is not None and gg.get("healthy"):
                        log_msg = "%s · %d：Google 分流校验已恢复%s" % (
                            name, port, (" · " + gg["region"]) if gg.get("region") else "",
                        )
            elif not result.reachable and tracked:
                self._last_google_route_issue.pop(port, None)
                last_logged = self._last_failure_log_at.get(port, 0.0)
                repeat_due = (now - last_logged) >= (60.0 if candidate == self.picked else FAILURE_LOG_REPEAT_INTERVAL)
                if previous is not False or changed or attempt or result.failure_kind == "certificate" or repeat_due:
                    self._last_failure_log_at[port] = now
                    reason = result.note + (" · " + result.detail if result.detail else "")
                    suffix = " · 失败 %d/%d，保留原出口复核" % (attempt, CONFIRM_ATTEMPTS) if attempt and attempt < CONFIRM_ATTEMPTS else ""
                    if attempt == CONFIRM_ATTEMPTS:
                        suffix = " · 连续 %d 次失败" % CONFIRM_ATTEMPTS
                    if result.failure_kind == "certificate":
                        suffix = " · 证书校验失败，立即停止使用此出口"
                    log_msg = "%s · %d：%s%s" % (name, port, reason, suffix)
        if log_msg:
            self.log(log_msg)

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

    @staticmethod
    def _effective_latency(port, result, ema_map):
        ema = ema_map.get(port)
        if ema is not None:
            return ema
        return float(result.latency_ms) if result.latency_ms is not None else 0.0

    def _choose_route(self, candidates, results, preferred_port, old, state, now=None, probed_ports=None, update_streak=False):
        """Select exit with capability-first priority, recovery anti-bounce, EWMA latency, and sticky same-tier dwell."""
        good = [b for b in candidates if results["%s:%d" % (b[1], b[0])].reachable]
        if not good:
            if update_streak:
                state["streak"] = (None, 0)
            return None, ""

        # While a healthy current exit is serving traffic, require previously unreachable candidates
        # to pass RECOVERY_CONFIRM_STREAK consecutive healthy probes before preempting it, unless
        # the recovering candidate offers a strictly higher capability tier (e.g. dual-healthy > single).
        if old in good:
            old_tier_gate = self._result_tier(results["%s:%d" % (old[1], old[0])])
            recovering_pending = {
                p for p in state["unreach"]
                if state["recovery"].get(p, 0) < RECOVERY_CONFIRM_STREAK
            }
            eligible = [
                b for b in good
                if b == old
                or b[0] not in recovering_pending
                or (old_tier_gate is not None
                    and (self._result_tier(results["%s:%d" % (b[1], b[0])]) or 0) > old_tier_gate)
            ] or good
        else:
            eligible = good

        for candidate in eligible:
            if candidate[0] == preferred_port:
                if update_streak:
                    state["streak"] = (None, 0)
                reason = "手动切换" if state["pending_manual"] == preferred_port else "恢复首选"
                return candidate, (reason if candidate != old else "")

        def res(b):
            return results["%s:%d" % (b[1], b[0])]

        def rank_key(b):
            r = res(b)
            tier = self._result_tier(r)
            if tier is not None:
                return (1, tier, -self._effective_latency(b[0], r, state["ema"]))
            return (0, 0, r.score)

        best = max(eligible, key=rank_key)
        if old in eligible and best != old:
            best_res, old_res = res(best), res(old)
            best_tier, old_tier = self._result_tier(best_res), self._result_tier(old_res)
            if best_tier is not None or old_tier is not None:
                if best_tier is not None and old_tier is not None and best_tier > old_tier:
                    if update_streak:
                        state["streak"] = (None, 0)
                    return best, "能力升级"
                if best_tier == old_tier:
                    old_lat = self._effective_latency(old[0], old_res, state["ema"])
                    best_lat = self._effective_latency(best[0], best_res, state["ema"])
                    material_gap = (
                        old_lat >= LATENCY_SWITCH_MIN_OLD_MS
                        and (old_lat - best_lat) >= max(LATENCY_SWITCH_MIN_GAP_MS, old_lat * LATENCY_SWITCH_MIN_RATIO)
                    )
                    if not material_gap:
                        if update_streak:
                            state["streak"] = (None, 0)
                        return old, ""
                    if update_streak:
                        # Require the contender to have been freshly probed in this round before
                        # counting a win or switching to it (never switch to an unprobed stale cache).
                        best_fresh = probed_ports is None or best[0] in probed_ports
                        if best_fresh:
                            prev_port, prev_streak = state["streak"]
                            streak = (prev_streak + 1) if prev_port == best[0] else 1
                            state["streak"] = (best[0], streak)
                            ts = time.monotonic() if now is None else now
                            cooldown_ok = (state["last_switch"] == 0.0) or ((ts - state["last_switch"]) >= LATENCY_SWITCH_COOLDOWN)
                            if streak >= LATENCY_SWITCH_STREAK and cooldown_ok:
                                state["streak"] = (None, 0)
                                return best, "延迟优化"
                    return old, ""
            else:
                if best_res.score - old_res.score < max(100, (100000 - old_res.score) * .25):
                    if update_streak:
                        state["streak"] = (None, 0)
                    return old, ""

        if update_streak:
            state["streak"] = (None, 0)
        if old is None:
            return best, "自动选路"
        if old not in good:
            return best, "故障切换"
        return best, ("自动选路" if best != old else "")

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

    @classmethod
    def _update_probe_tracking(cls, probed_candidates, results, prev_by_port, state, active_port=None):
        """Apply active-only single-side jitter stabilization, EWMA latency, and recovery confirmation on snapshot state."""
        recheck_ports = set()
        for p, n in probed_candidates:
            key = "%s:%d" % (n, p)
            raw_res = results[key]
            prev_res = prev_by_port.get(p)
            stable_res, jitter_absorbed = cls._stabilize_service_jitter(
                p, raw_res, prev_res, state["partial"], is_active=(p == active_port),
            )
            results[key] = stable_res
            if jitter_absorbed:
                recheck_ports.add(p)
            if not stable_res.reachable:
                state["unreach"].add(p)
                state["recovery"][p] = 0
                state["ema"].pop(p, None)
            else:
                if stable_res.latency_ms is not None:
                    lat = float(stable_res.latency_ms)
                    prev_ema = state["ema"].get(p)
                    state["ema"][p] = lat if prev_ema is None else (
                        LATENCY_EMA_ALPHA * lat + (1.0 - LATENCY_EMA_ALPHA) * prev_ema
                    )
                if p in state["unreach"]:
                    streak = state["recovery"].get(p, 0) + 1
                    state["recovery"][p] = streak
                    if streak >= RECOVERY_CONFIRM_STREAK:
                        state["unreach"].discard(p)
                        state["recovery"].pop(p, None)
                    else:
                        recheck_ports.add(p)
        return recheck_ports

    def refresh(self, force=False):
        now = time.monotonic()
        cfg = self.load_config()
        active_interval = self._active_probe_interval(cfg)
        with self._lock:
            checked_at = self.checked_at
            grace_until = self.grace_until
            if force:
                if now - checked_at < 1:
                    return self.picked
            elif grace_until:
                if now - checked_at < CONFIRM_DELAY:
                    return self.picked
            elif checked_at > 0:
                tracked = [b["port"] for b in cfg["backends"] if b["enabled"]]
                if cfg["auto_discover"]:
                    tracked = list(dict.fromkeys(tracked + [p for p, _ in self._candidates]))
                if tracked and self._next_probe_at:
                    next_due = min(self._next_probe_at.get(p, 0.0) for p in tracked)
                    if (now + 0.1) < next_due:
                        return self.picked
                elif now - checked_at < active_interval:
                    return self.picked
        if not self._probe_lock.acquire(False):
            return self.picked
        stop = self._stop
        try:
            with self._lock:
                if self.cfg != cfg or stop is not self._stop or stop.is_set():
                    return self.picked
                old = self.picked
                old_result = self.results.get("%s:%d" % (old[1], old[0])) if old else None
                pre_refresh_results = dict(self.results)
                start_cert_gen = self._cert_gen
                snap_next_probe = dict(self._next_probe_at)
                snap_checked_at = self.checked_at
                state = {
                    "partial": dict(self._partial_miss_counts),
                    "ema": dict(self._ema_latency),
                    "unreach": set(self._was_unreachable),
                    "recovery": dict(self._recovery_streak),
                    "streak": self._latency_win_streak,
                    "last_switch": self._last_switch_at,
                    "pending_manual": self._pending_manual_port,
                }
            prev_by_port = {}
            for k, v in pre_refresh_results.items():
                try:
                    prev_by_port[int(k.rsplit(":", 1)[1])] = v
                except ValueError:
                    continue
            known = {b["port"] for b in cfg["backends"]}
            candidates = [(b["port"], b["name"]) for b in cfg["backends"] if b["enabled"]]
            if cfg["auto_discover"]:
                candidates += [(p, "发现的代理") for p in self.discover_ports() if p not in known]
            excluded = {cfg["listen_port"]}
            if self._shadow:
                excluded.add(cfg["shadow_port"])
            candidates = [(p, n) for p, n in candidates if p not in excluded]

            # Adaptive probing: on force, grace, first probe, or missing active candidate, probe all;
            # on normal background ticks, probe every candidate whose per-backend schedule is due.
            if force or self.grace_until or snap_checked_at == 0 or (old is not None and old not in candidates):
                due, skipped = list(candidates), []
            else:
                due, skipped = [], []
                for cand in candidates:
                    p, n = cand
                    key = "%s:%d" % (n, p)
                    if key not in pre_refresh_results or (now + 0.1) >= snap_next_probe.get(p, 0.0):
                        due.append(cand)
                    else:
                        skipped.append(cand)
                if not due and candidates:
                    return self.picked

            results = self._probe_batch(due)
            probed_ports = {p for p, _ in due}
            active_port = old[0] if old else None
            recheck_ports = self._update_probe_tracking(due, results, prev_by_port, state, active_port=active_port)
            for p, n in skipped:
                results["%s:%d" % (n, p)] = pre_refresh_results["%s:%d" % (n, p)]

            # If active exit failed or dropped capability tier, probe all skipped standbys on demand right away.
            if skipped and old is not None and old in candidates:
                old_key = "%s:%d" % (old[1], old[0])
                old_new = results.get(old_key)
                old_prev_tier = self._result_tier(old_result) if old_result else None
                old_new_tier = self._result_tier(old_new) if old_new else None
                if (old_new is None or not old_new.reachable
                        or (old_prev_tier is not None and old_new_tier is not None and old_new_tier < old_prev_tier)):
                    extra = self._probe_batch(skipped)
                    results.update(extra)
                    probed_ports.update(p for p, _ in skipped)
                    recheck_ports.update(
                        self._update_probe_tracking(skipped, results, prev_by_port, state, active_port=active_port)
                    )
                    skipped = []

            with self._lock:
                if self.cfg != cfg or stop is not self._stop or stop.is_set() or self._cert_gen != start_cert_gen:
                    return self.picked

            best, switch_reason = self._choose_route(
                candidates, results, cfg["preferred_port"], old, state,
                now=now, probed_ports=probed_ports, update_streak=True,
            )
            # Never preempt or evict an active exit based on its stale cached probe result:
            # if a standby recovered or improved while `old` was skipped, probe `old` now and re-evaluate.
            if (best is not None and old is not None and best != old
                    and old in candidates and old[0] not in probed_ports):
                extra_old = self._probe_batch([old])
                results.update(extra_old)
                probed_ports.add(old[0])
                recheck_ports.update(
                    self._update_probe_tracking([old], results, prev_by_port, state, active_port=active_port)
                )
                skipped = [cand for cand in skipped if cand != old]
                # If `old` actually failed or dropped capability tier, also probe any remaining
                # skipped standbys (e.g. a cached preferred exit) before re-running selection.
                old_new = results.get("%s:%d" % (old[1], old[0]))
                old_prev_tier = self._result_tier(old_result) if old_result else None
                old_new_tier = self._result_tier(old_new) if old_new else None
                if skipped and (old_new is None or not old_new.reachable
                                or (old_prev_tier is not None and old_new_tier is not None and old_new_tier < old_prev_tier)):
                    extra_rest = self._probe_batch(skipped)
                    results.update(extra_rest)
                    probed_ports.update(p for p, _ in skipped)
                    recheck_ports.update(
                        self._update_probe_tracking(skipped, results, prev_by_port, state, active_port=active_port)
                    )
                    skipped = []
                with self._lock:
                    if self.cfg != cfg or stop is not self._stop or stop.is_set() or self._cert_gen != start_cert_gen:
                        return self.picked
                best, switch_reason = self._choose_route(
                    candidates, results, cfg["preferred_port"], old, state,
                    now=time.monotonic(), probed_ports=probed_ports, update_streak=True,
                )
            failed_old = results.get("%s:%d" % (old[1], old[0])) if old else None
            confirm = bool(best is None and old in candidates and old_result and old_result[1] and
                           failed_old and failed_old.failure_kind != "certificate")
            for candidate in candidates:
                if candidate[0] in probed_ports:
                    self._record_probe(candidate, results["%s:%d" % (candidate[1], candidate[0])],
                                       1 if confirm and candidate == old else None)
            grace = self.grace_until
            if confirm:
                for attempt in range(1, CONFIRM_ATTEMPTS):
                    with self._lock:
                        if self.cfg != cfg or stop is not self._stop or stop.is_set() or self._cert_gen != start_cert_gen:
                            return self.picked
                        self.results, self._candidates = results.copy(), candidates
                        self.confirmation = {"port": old[0], "attempt": attempt, "limit": CONFIRM_ATTEMPTS}
                        self.checked_at = time.monotonic()
                    self.write_state()
                    if stop.wait(CONFIRM_DELAY):
                        return self.picked
                    with self._lock:
                        if self.cfg != cfg or stop is not self._stop or stop.is_set() or self._cert_gen != start_cert_gen:
                            return self.picked
                    # A backup may recover while the old route is being confirmed.
                    # Do not repeat broad port discovery or retry certificate failures.
                    retry = [(p, n) for p, n in candidates if (p, n) == old or
                             (p in known and results["%s:%d" % (n, p)].failure_kind != "certificate")]
                    results.update(self._probe_batch(retry))
                    probed_ports.update(p for p, _ in retry)
                    with self._lock:
                        if self.cfg != cfg or stop is not self._stop or stop.is_set() or self._cert_gen != start_cert_gen:
                            return self.picked
                    recheck_ports.update(
                        self._update_probe_tracking(retry, results, prev_by_port, state, active_port=active_port)
                    )
                    for candidate in retry:
                        result = results["%s:%d" % (candidate[1], candidate[0])]
                        self._record_probe(candidate, result, attempt + 1 if candidate == old else None)
                    best, switch_reason = self._choose_route(
                        retry, results, cfg["preferred_port"], old, state,
                        now=time.monotonic(), probed_ports=probed_ports, update_streak=False,
                    )
                    if best:
                        break
                    if results["%s:%d" % (old[1], old[0])].failure_kind == "certificate":
                        break
            evict_batches = []
            finish_now = time.monotonic()
            with self._lock:
                if self.cfg != cfg or stop is not self._stop or stop.is_set():
                    return self.picked
                # If a concurrent certificate ejection occurred while probing (e.g. from check_paths),
                # never resurrect a potentially compromised route or commit stale tracking state.
                if self._cert_gen != start_cert_gen:
                    self.picked = None
                    self.confirmation = None
                    self.grace_until = 0
                    self.checked_at = 0
                    return self.picked
                # CONNECT succeeded but one target may be temporarily unavailable.
                # Never extend the deadline on another failure.
                if best is None and old in candidates and old[0] in known and (confirm or grace):
                    last = results["%s:%d" % (old[1], old[0])]
                    if self._grace_eligible(last, old_result):
                        if not grace:
                            grace = finish_now + ROUTE_GRACE
                        if finish_now < grace:
                            best = old
                if best != old or best is None or results["%s:%d" % (best[1], best[0])].reachable:
                    grace = 0
                if grace and not self.grace_until:
                    self.log("目标探测异常，暂留原出口 %d 秒并加快复查" % ROUTE_GRACE)
                self.grace_until = grace
                if self.picked != best or grace:
                    self.paths = {}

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
                    if best is not None:
                        self._last_switch_at = finish_now
                        tag = ("（%s）" % switch_reason) if switch_reason else ""
                        self.log("当前出口 → %s · %d%s" % (best[1], best[0], tag))
                    else:
                        self.log("当前出口 → 暂无可用代理")

                # Commit tracking state atomically only after verifying config/stop/cert_gen are still valid.
                new_active_port = best[0] if best else None
                self._partial_miss_counts = {
                    k: v for k, v in state["partial"].items()
                    if isinstance(k, tuple) and k[0] == new_active_port
                }
                self._ema_latency = state["ema"]
                self._was_unreachable = state["unreach"]
                self._recovery_streak = state["recovery"]
                self._latency_win_streak = state["streak"]

                # Schedule per-backend next probe times to save bandwidth on healthy standbys & offline exits.
                standby_interval = max(STANDBY_PROBE_INTERVAL, active_interval * 2)
                need_fast_recheck = False
                # Schedule active exit first so latency contenders can align directly to its next tick.
                if best is not None and best[0] in probed_ports:
                    if grace:
                        self._next_probe_at[best[0]] = finish_now + CONFIRM_DELAY
                    elif best[0] in recheck_ports:
                        self._next_probe_at[best[0]] = finish_now + FAST_RECHECK_INTERVAL
                        need_fast_recheck = True
                    else:
                        self._next_probe_at[best[0]] = finish_now + active_interval
                active_next = self._next_probe_at.get(best[0], finish_now + active_interval) if best is not None else None
                for p, n in candidates:
                    if p not in probed_ports:
                        continue
                    r = new_by_port.get(p)
                    if r and r.reachable:
                        self._offline_rounds.pop(p, None)
                    else:
                        self._offline_rounds[p] = self._offline_rounds.get(p, 0) + 1
                    if best is not None and p == best[0]:
                        continue
                    if p in recheck_ports:
                        self._next_probe_at[p] = finish_now + FAST_RECHECK_INTERVAL
                        need_fast_recheck = True
                    elif r and r.reachable:
                        if self._latency_win_streak[0] == p and self._latency_win_streak[1] > 0 and active_next is not None:
                            self._next_probe_at[p] = max(finish_now + FAST_RECHECK_INTERVAL, active_next)
                        else:
                            self._next_probe_at[p] = finish_now + standby_interval
                    else:
                        rounds = max(1, self._offline_rounds.get(p, 1))
                        if best is None:
                            backoff = min(ALL_OFFLINE_BACKOFF_MAX, ALL_OFFLINE_BACKOFF_BASE * (2 ** min(3, rounds - 1)))
                        else:
                            backoff = min(OFFLINE_BACKOFF_MAX, OFFLINE_BACKOFF_BASE * (2 ** min(3, rounds - 1)))
                            if cfg["preferred_port"] == p:
                                backoff = min(backoff, max(30, active_interval))
                        self._next_probe_at[p] = finish_now + backoff
                for p in list(self._offline_rounds.keys()):
                    if p not in cand_ports:
                        self._offline_rounds.pop(p, None)
                for p in list(self._next_probe_at.keys()):
                    if p not in cand_ports:
                        self._next_probe_at.pop(p, None)
                if not need_fast_recheck:
                    need_fast_recheck = any(
                        self._next_probe_at.get(p, float("inf")) <= finish_now + FAST_RECHECK_INTERVAL + 0.5
                        for p in cand_ports
                    )
                self._recheck_needed = need_fast_recheck

                # Evaluate ALL ports holding active tunnels atomically before publishing new state.
                # Staying on the active port only exempts strictly transient post-CONNECT tls/timeout/connection drops;
                # any transition into a definitive failure (403/HK/captcha/cert/proxy_connect) or 429/5xx/protocol evicts.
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
                    staying_on_p = bool(best is not None and p == best[0])
                    newly_definitive = self._newly_definitive_service_failure(prev_res, new_res)
                    reason = ""
                    if old is not None and p == old[0] and best != old and manual_switch:
                        reason = "手动切换出口"
                    elif p not in cand_ports:
                        reason = "出口已停用"
                    elif new_res is None or not new_res.reachable:
                        if not (staying_on_p and grace):
                            reason = "旧出口不可用"
                        elif newly_definitive:
                            reason = newly_definitive
                    elif (prev_reg and curr_reg and prev_reg != curr_reg) or (
                        prev_res is not None and new_res is not None
                        and bool(prev_gg.get("healthy")) != bool(curr_gg.get("healthy"))
                        and (prev_gg.get("failure_kind") in ("region", "captcha")
                             or curr_gg.get("failure_kind") in ("region", "captcha"))
                    ):
                        is_captcha = (
                            (curr_gg.get("failure_kind") == "captcha" or prev_gg.get("failure_kind") == "captcha")
                            and not (prev_reg and curr_reg and prev_reg != curr_reg)
                        )
                        reason = "节点风控变更" if is_captcha else "节点地区变更"
                    elif newly_definitive:
                        reason = newly_definitive
                    elif old is not None and p == old[0] and best != old and new_tier is not None and best_tier is not None and new_tier < best_tier:
                        reason = "新出口支持更多服务"
                    elif old is not None and p == old[0] and best != old and curr_reg and best_reg and curr_reg != best_reg:
                        reason = "出口地区变更"
                    elif prev_tier is not None and new_tier is not None and new_tier < prev_tier:
                        if not (staying_on_p and self._is_only_transient_service_drop(prev_res, new_res)):
                            reason = "出口服务降级"
                    if reason:
                        ports_to_evict[p] = reason

                for p, reason in ports_to_evict.items():
                    victims = self._collect_tunnels_locked(p)
                    if victims:
                        evict_batches.append((p, victims, reason))

                if best != old:
                    for ep in (self.cfg.get("listen_port"), self.cfg.get("shadow_port")):
                        if ep is not None:
                            self._split_route_fail.pop(ep, None)
                self.picked, self.results, self._candidates = best, results, candidates
                self.confirmation = None
                if best is None or best[0] in probed_ports or self.checked_at == 0:
                    self.checked_at = finish_now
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
                start_cert_gen = self._cert_gen
            upstream = None
            for p, backend_name in choices:
                with self._lock:
                    if self._cert_gen != start_cert_gen:
                        break
                flow.update(stage="连接后端", backend=p)
                try:
                    cand_upstream = socket.create_connection(("127.0.0.1", p), FORWARD_TIMEOUT)
                except OSError as exc:
                    flow["connect_error"] = exc.errno
                    continue
                with self._lock:
                    if self._cert_gen != start_cert_gen or self._port_epoch.get(p, 0) != epochs.get(p, 0):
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
                        known_app = None
                        try:
                            c_pair = (client.getpeername()[1], client.getsockname()[1])
                        except (IndexError, OSError, TypeError):
                            c_pair = None
                        if c_pair is not None:
                            with self._lock:
                                if c_pair in self._self_probe_ports:
                                    known_app = "ProxyGate"
                        flow["_transfer"] = self.traffic.begin(flow, client, upstream, p, backend_name, app=known_app)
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
            with self._lock:
                self._stop = threading.Event()
                self._run_gen += 1
                self._split_route_fail.clear()
                self._last_google_route_issue.clear()
                self.running, self.error = True, ""
            # Publish running=True as soon as the listening socket is bound so
            # updaters and GUI clients never time out waiting on slow initial probes.
            self.write_state()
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
                self._run_gen += 1
                self.paths = {}
                self.grace_until = 0
                self.picked = None
                self.checked_at = 0
                self.confirmation = None
                self._recheck_needed = False
                self._next_probe_at.clear()
                self._ema_latency.clear()
                self._partial_miss_counts.clear()
                self._was_unreachable.clear()
                self._recovery_streak.clear()
                self._latency_win_streak = (None, 0)
                self._last_switch_at = 0.0
                self._failure_counts.clear()
                self._offline_rounds.clear()
                self._last_probe_state.clear()
                self._last_probe_failure.clear()
                self._last_failure_log_at.clear()
                self._split_route_fail.clear()
                self._last_google_route_issue.clear()
                self._self_probe_ports.clear()
                self._self_probe_socks.clear()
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
                    "probe_cadence": self._active_probe_interval(cfg),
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
