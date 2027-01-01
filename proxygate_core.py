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
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import NamedTuple

VERSION = "2.2.1"
STATE_HEARTBEAT = 5.0
CONNECT_TIMEOUT = 5
FORWARD_TIMEOUT = 4
IDLE_TIMEOUT = 600
TARGET_HOST = "api.openai.com"
TARGET_PATH = "/v1/models"
CONFIRM_ATTEMPTS = 3
CONFIRM_DELAY = 2
ROUTE_GRACE = 30
FLYINGBIRD_BUNDLE_IDS = {"com.fbapp.clients.apex", "com.fbclient.app"}


class ProbeResult(NamedTuple):
    score: float
    reachable: bool
    latency_ms: float | None
    note: str
    http_status: int | None
    failure_kind: str = ""
    stage: str = ""
    detail: str = ""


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
        with self._lock:
            if self.running and self.cfg and (cfg["listen_port"] != self.cfg["listen_port"] or
                                               cfg["shadow_port"] != self.cfg["shadow_port"]):
                raise ValueError("请先停止网关，再修改监听端口")
            atomic_json(self.config_path, cfg)
            self._cfg_stat = None
            self.cfg = cfg
            if self.picked:
                entry = next((b for b in cfg["backends"] if b["port"] == self.picked[0]), None)
                if (entry and not entry["enabled"]) or (entry is None and not cfg["auto_discover"]):
                    self.picked, self.confirmation = None, None
                    self.paths = {}
                    self.grace_until = 0
            self.checked_at = 0
        return cfg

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

    def check_backend(self, port):
        sock = None
        start = time.monotonic()
        deadline = start + CONNECT_TIMEOUT
        stage = "连接本地代理"
        try:
            sock = socket.create_connection(("127.0.0.1", port), CONNECT_TIMEOUT)
            stage = "代理 CONNECT 握手"
            sock.sendall(("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n" % (TARGET_HOST, TARGET_HOST)).encode())
            status = self.read_line(sock, deadline).split()
            if len(status) < 2 or not status[0].startswith(b"HTTP/") or status[1] != b"200":
                code = int(status[1]) if len(status) > 1 and status[1].isdigit() else None
                return ProbeResult(-1000, False, None, "代理 CONNECT 握手失败", None,
                                   "proxy_connect", stage, "HTTP %d" % code if code else "无有效 HTTP 响应")
            total = 0
            while True:
                line = self.read_line(sock, deadline)
                total += len(line)
                if total > 16384:
                    raise ValueError("响应头过长")
                if line in (b"\r\n", b"\n"):
                    break
            sock.settimeout(max(.01, deadline - time.monotonic()))
            stage = "TLS 握手"
            sock = self.tls.wrap_socket(sock, server_hostname=TARGET_HOST)
            sock.settimeout(max(.01, deadline - time.monotonic()))
            sock.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (TARGET_PATH, TARGET_HOST)).encode())
            stage = "OpenAI 响应"
            status = self.read_line(sock, deadline).split()
            if len(status) < 2 or not status[0].startswith(b"HTTP/") or not status[1].isdigit():
                raise ValueError("无有效 HTTP 响应")
            code = int(status[1])
            latency = (time.monotonic() - start) * 1000
            if 200 <= code < 300 or code == 401:
                return ProbeResult(100000 - latency, True, latency, "可达", code)
            if code == 429 or 500 <= code < 600:
                return ProbeResult(10000 - latency, True, latency, "目标服务暂时受限 · %d" % code, code)
            return ProbeResult(-1, False, latency, "OpenAI 探测被拒 · HTTP %d" % code, code, "http", stage)
        except ssl.SSLCertVerificationError as exc:
            return ProbeResult(-1000, False, None, "TLS 证书校验失败", None, "certificate", stage,
                               "证书错误 %s" % exc.verify_code)
        except ssl.SSLError as exc:
            return ProbeResult(-1000, False, None, "TLS 握手失败", None, "tls", stage,
                               str(getattr(exc, "reason", None) or "TLS_ERROR")[:100])
        except (TimeoutError, socket.timeout):
            return ProbeResult(-1000, False, None, stage + "超时", None, "timeout", stage,
                               "总探测时限 %d 秒" % CONNECT_TIMEOUT)
        except OSError as exc:
            reasons = {errno.ECONNREFUSED: "连接被拒绝", errno.ECONNRESET: "连接被重置",
                       errno.EHOSTUNREACH: "目标主机不可达", errno.ENETUNREACH: "网络不可达"}
            detail = (reasons.get(exc.errno, "连接异常") + " · errno=%s" % exc.errno
                      if exc.errno is not None else str(exc)[:100])
            return ProbeResult(-1000, False, None, stage + "失败", None, "connection", stage, detail)
        except (ValueError, ConnectionError) as exc:
            return ProbeResult(-1000, False, None, stage + "失败", None, "protocol", stage, str(exc)[:100])
        finally:
            if sock:
                sock.close()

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
    def _choose(candidates, results, preferred_port, old):
        good = [b for b in candidates if results["%s:%d" % (b[1], b[0])].reachable]
        if not good:
            return None
        for candidate in good:
            if candidate[0] == preferred_port:
                return candidate

        def score(b):
            return results["%s:%d" % (b[1], b[0])].score

        best = max(good, key=score)
        if not preferred_port and old in good and score(best) - score(old) < max(100, (100000 - score(old)) * .25):
            return old
        return best

    def _probe_batch(self, candidates):
        results = {}
        with ThreadPoolExecutor(max_workers=8) as pool:
            work = {pool.submit(self.check_backend, p): (p, n) for p, n in candidates}
            for future in as_completed(work):
                p, n = work[future]
                results["%s:%d" % (n, p)] = ProbeResult(*future.result())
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
            old = self.picked
            old_result = self.results.get("%s:%d" % (old[1], old[0])) if old else None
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
            with self._lock:
                if self.cfg != cfg or stop is not self._stop or stop.is_set():
                    return self.picked
                # CONNECT succeeded but one target may be temporarily unavailable.
                # Never extend the deadline on another failure.
                if best is None and old in candidates and old[0] in known and (confirm or grace):
                    last = results["%s:%d" % (old[1], old[0])]
                    if (last.stage in ("TLS 握手", "OpenAI 响应") and
                            last.failure_kind in ("tls", "timeout", "connection")):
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
                if self.picked != best:
                    self.log("当前出口 → " + ("%s · %d" % (best[1], best[0]) if best else "暂无可用代理"))
                self.picked, self.results, self._candidates = best, results, candidates
                self.confirmation = None
                self.checked_at = time.monotonic()
                if self.running:
                    self.error = ""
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
                paths = {}
                for port in ports:
                    result = results["入口:%d" % port]
                    key = str(port)
                    paths[key] = dict(result._asdict(), checked_at=time.time())
                    if self.paths.get(key, {}).get("reachable", True) != result.reachable:
                        self.log("网关入口 %s · %s" % (key, "探测恢复" if result.reachable else result.note))
                self.paths = paths
        finally:
            self._path_lock.release()

    def _handle(self, client, accepted_at=None):
        start = time.monotonic()
        flow = {"stage": "选择出口", "accepted_at": time.time() - (start - accepted_at if accepted_at is not None else 0)}
        connected = False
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
            choices = ([picked] if picked in good or pending else []) + [b for b in good if b != picked]
            upstream = None
            for p, backend_name in choices:
                flow.update(stage="连接后端", backend=p)
                try:
                    upstream = socket.create_connection(("127.0.0.1", p), FORWARD_TIMEOUT)
                    break
                except OSError as exc:
                    flow["connect_error"] = exc.errno
                    continue
            if upstream is not None:
                try:
                    connected = True
                    with self._lock:
                        if accepted_at is not None:
                            self.forwarding["pending"] -= 1
                        self.forwarding["active"] += 1
                        self.forwarding["peak_active"] = max(self.forwarding["peak_active"], self.forwarding["active"])
                    flow["connect_ms"] = round((time.monotonic() - start) * 1000, 1)
                    if self.traffic is not None:
                        flow["_transfer"] = self.traffic.begin(flow, client, upstream, p, backend_name)
                    self._pump(client, upstream, flow, start)
                finally:
                    upstream.close()
                    transfer = flow.pop("_transfer", None)
                    if transfer is not None:
                        self.traffic.finish(transfer)
        except OSError as exc:
            flow.update(error=type(exc).__name__, errno=exc.errno)
        finally:
            client.close()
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
                events = ready.select(IDLE_TIMEOUT)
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
                    next_check = time.monotonic() + (10 if any(not r["reachable"] for r in self.paths.values()) else 60)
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
