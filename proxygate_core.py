"""Shared loopback HTTP proxy gateway. No system proxy or GUI side effects."""
import copy
import json
import os
import re
import socket
import ssl
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

VERSION = "2.1.3"
CONNECT_TIMEOUT = 5
FORWARD_TIMEOUT = 4
IDLE_TIMEOUT = 600
TARGET_HOST = "api.openai.com"
TARGET_PATH = "/v1/models"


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
        self.cfg = {}
        self.results = {}
        self.picked = None
        self.checked_at = 0.0
        self.running = False
        self.error = ""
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
            cfg = validate_config(json.loads(self.config_path.read_text(encoding="utf-8")))
            self.cfg = cfg
            return copy.deepcopy(cfg)

    def save_config(self, cfg):
        cfg = validate_config(cfg)
        with self._lock:
            if self.running and self.cfg and (cfg["listen_port"] != self.cfg["listen_port"] or
                                               cfg["shadow_port"] != self.cfg["shadow_port"]):
                raise ValueError("请先停止网关，再修改监听端口")
            atomic_json(self.config_path, cfg)
            self.cfg = cfg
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
        try:
            sock = socket.create_connection(("127.0.0.1", port), CONNECT_TIMEOUT)
            sock.sendall(("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n" % (TARGET_HOST, TARGET_HOST)).encode())
            status = self.read_line(sock, deadline).split()
            if len(status) < 2 or not status[0].startswith(b"HTTP/") or status[1] != b"200":
                return (-1000, False, None, "不支持 HTTP 代理", None)
            total = 0
            while True:
                line = self.read_line(sock, deadline)
                total += len(line)
                if total > 16384:
                    raise ValueError("响应头过长")
                if line in (b"\r\n", b"\n"):
                    break
            sock.settimeout(max(.01, deadline - time.monotonic()))
            sock = self.tls.wrap_socket(sock, server_hostname=TARGET_HOST)
            sock.settimeout(max(.01, deadline - time.monotonic()))
            sock.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (TARGET_PATH, TARGET_HOST)).encode())
            status = self.read_line(sock, deadline).split()
            if len(status) < 2 or not status[0].startswith(b"HTTP/") or not status[1].isdigit():
                raise ValueError("无有效 HTTP 响应")
            code = int(status[1])
            latency = (time.monotonic() - start) * 1000
            if 200 <= code < 300 or code == 401:
                return (100000 - latency, True, latency, "可达", code)
            if code == 429 or 500 <= code < 600:
                return (10000 - latency, True, latency, "目标服务暂时受限 · %d" % code, code)
            return (-1, False, latency, "探测被拒 · HTTP %d" % code, code)
        except ssl.SSLError:
            return (-1000, False, None, "TLS 校验失败", None)
        except (TimeoutError, socket.timeout):
            return (-1000, False, None, "探测超时", None)
        except Exception:
            return (-1000, False, None, "离线或无法转发", None)
        finally:
            if sock:
                sock.close()

    def discover_ports(self):
        if time.monotonic() - self._discovered_at < 30:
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

    def refresh(self, force=False):
        now = time.monotonic()
        cfg = self.load_config()
        if now - self.checked_at < (1 if force else cfg["probe_interval"]):
            return self.picked
        if not self._probe_lock.acquire(False):
            return self.picked
        try:
            known = {b["port"] for b in cfg["backends"]}
            candidates = [(b["port"], b["name"]) for b in cfg["backends"] if b["enabled"]]
            if cfg["auto_discover"]:
                candidates += [(p, "发现的代理") for p in self.discover_ports() if p not in known]
            excluded = {cfg["listen_port"]}
            if self._shadow:
                excluded.add(cfg["shadow_port"])
            candidates = [(p, n) for p, n in candidates if p not in excluded]
            results = {}
            with ThreadPoolExecutor(max_workers=8) as pool:
                work = {pool.submit(self.check_backend, p): (p, n) for p, n in candidates}
                for future in as_completed(work):
                    p, n = work[future]
                    results["%s:%d" % (n, p)] = future.result()
            good = [(p, n) for p, n in candidates if results["%s:%d" % (n, p)][1]]
            score = lambda b: results["%s:%d" % (b[1], b[0])][0]
            best = max(good, key=score) if good else None
            preferred = next((b for b in good if b[0] == cfg["preferred_port"]), None)
            if preferred:
                best = preferred
            elif not cfg["preferred_port"] and self.picked in good and best:
                old = self.picked
                # Retain healthy connections' preferred route unless there is a meaningful improvement.
                if score(best) - score(old) < max(100, (100000 - score(old)) * .25):
                    best = old
            with self._lock:
                if self.picked != best:
                    self.log("当前出口 → " + ("%s · %d" % (best[1], best[0]) if best else "暂无可用代理"))
                self.picked, self.results, self._candidates = best, results, candidates
                self.checked_at = time.monotonic()
                if self.running:
                    self.error = ""
            self.write_state()
        finally:
            self._probe_lock.release()
        return self.picked

    def _handle(self, client):
        # Only switch before sending any application bytes. Never replay a request.
        try:
            self.refresh()
            with self._lock:
                good = [(p, n) for p, n in self._candidates if self.results.get("%s:%d" % (n, p), (0, False))[1]]
                picked = self.picked
            choices = ([picked] if picked in good else []) + [b for b in good if b != picked]
            upstream = None
            for p, _ in choices:
                try:
                    upstream = socket.create_connection(("127.0.0.1", p), FORWARD_TIMEOUT)
                    break
                except OSError:
                    continue
            if upstream is None:
                client.close()
                return
            threading.Thread(target=self._pump, args=(client, upstream), daemon=True).start()
            self._pump(upstream, client)
        except Exception:
            client.close()

    @staticmethod
    def _pump(src, dst):
        try:
            src.settimeout(IDLE_TIMEOUT)
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                dst.sendall(chunk)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()

    def _accept(self, server, stop):
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    @staticmethod
    def _listen(port):
        srv = socket.socket()
        option = socket.SO_EXCLUSIVEADDRUSE if os.name == "nt" else socket.SO_REUSEADDR
        srv.setsockopt(socket.SOL_SOCKET, option, 1)
        try:
            srv.bind(("127.0.0.1", port))
            srv.listen(128)
            srv.settimeout(.5)
            return srv
        except Exception:
            srv.close()
            raise

    def _shadow_update(self):
        port = self.cfg.get("shadow_port")
        if not self.running or not port:
            return
        # Release the compatibility port as soon as the real FlyingBird client starts.
        try:
            proc = subprocess.run(["/usr/bin/pgrep", "-f", "ApexCore|FlyingBird|飞鸟"], capture_output=True, timeout=3)
            real_client = proc.returncode == 0
        except (OSError, subprocess.SubprocessError):
            real_client = False
        if real_client and self._shadow:
            self._shadow.close()
            self._shadow = None
            self.checked_at = 0
            self.log("已把兼容端口让给飞鸟")
        elif not real_client and self._shadow is None:
            try:
                self._shadow = self._listen(port)
                self.checked_at = 0
                threading.Thread(target=self._accept, args=(self._shadow, self._stop), daemon=True).start()
            except OSError:
                pass

    def _health(self, stop):
        while not stop.wait(2):
            try:
                self._shadow_update()
                self.refresh()
                self.write_state()
            except Exception as exc:
                self.error = str(exc)
                self.log("检查失败：" + str(exc))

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
            self.running = False
            self._stop.set()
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
                if p not in known and self.results.get("%s:%d" % (n, p), (0, False))[1]:
                    rows.append({"name": n, "port": p, "enabled": True, "discovered": True})
            return {"version": VERSION, "instance": getattr(self, "instance", None), "pid": os.getpid(), "updated_at": time.time(),
                    "probe_age_seconds": round(time.monotonic() - self.checked_at, 1) if self.checked_at else None,
                    "probe_interval": cfg.get("probe_interval", 10),
                    "running": self.running, "listen_port": cfg.get("listen_port", 7890),
                    "shadow_port": cfg.get("shadow_port"), "shadow_active": self._shadow is not None,
                    "picked": self.picked[0] if self.picked else None,
                    "picked_name": self.picked[1] if self.picked else None,
                    "preferred_port": cfg.get("preferred_port"), "auto_discover": cfg.get("auto_discover", True),
                    "backends": rows, "error": self.error, "logs": self.logs[-40:],
                    "results": {k: {"reachable": v[1], "latency_ms": round(v[2]) if v[2] is not None else None,
                                     "note": v[3], "http_status": v[4]} for k, v in self.results.items()}}

    def write_state(self):
        st = self.status()
        atomic_json(self.state_path, st)
        if self.legacy_dir:
            picked = "%s:%d" % (st["picked_name"], st["picked"]) if st["picked"] else "none"
            atomic_json(self.legacy_dir / "state.json", {"picked": picked, "auto": not st["preferred_port"], "backends": st["results"]})
            (self.legacy_dir / "state").write_text(picked, encoding="utf-8")
