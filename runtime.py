"""Private-file control protocol for one per-user gateway process."""
import ast
import copy
import json
import os
import platform
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from proxygate_core import Gateway, STATE_HEARTBEAT, VERSION, atomic_json, validate_config
from traffic import TrafficMeter

IS_MAC = platform.system() == "Darwin"
IS_WIN = platform.system() == "Windows"
FROZEN = bool(getattr(sys, "frozen", False))
RESOURCE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
DATA_DIR = Path(os.environ.get("PROXYGATE_DATA_DIR", str(Path.home() / ("Library/Application Support/ProxyGate" if IS_MAC else "AppData/Roaming/ProxyGate"))))
if IS_WIN and not os.environ.get("PROXYGATE_DATA_DIR"):
    DATA_DIR = Path(os.environ.get("APPDATA", str(Path.home()))) / "ProxyGate"
LEGACY_DIR = Path.home() / ".proxy-gate" if IS_MAC and not os.environ.get("PROXYGATE_DATA_DIR") else None
CONFIG = DATA_DIR / "config.json"
STATE = DATA_DIR / "status.json"
CONTROL = DATA_DIR / "control.json"
COMMANDS = DATA_DIR / "commands"
LOG = DATA_DIR / "gateway.log"


def launch_disabled(output, label):
    # launchctl prints either true/false or disabled/enabled, depending on macOS.
    for line in output.splitlines():
        name, _, state = line.partition("=>")
        if name.strip() == f'"{label}"':
            return state.strip() in {"true", "disabled"}
    return False


def bridge_app():
    """The vendor-signed controller remains intact inside the single app bundle."""
    if IS_MAC and FROZEN:
        embedded = Path(sys.executable).parents[1] / "Helpers/ProxyBridge.app"
        if embedded.exists():
            return embedded
    installed = Path("/Applications/ProxyGate.app/Contents/Helpers/ProxyBridge.app")
    if installed.exists():
        return installed
    return Path("/Applications/ProxyBridge.app")


def restart_bridge_service():
    if not IS_MAC:
        raise ValueError("此操作仅支持macOS")
    label = "gui/%d/com.zihan.chatgpt-proxybridge" % os.getuid()
    # Restart the registered service without removing and re-adding its background item.
    subprocess.run(["launchctl", "kickstart", "-k", label],
                   capture_output=True, text=True, timeout=15, check=True)


def run_bridge():
    if not IS_MAC:
        raise ValueError("应用接入组件仅在macOS运行")
    app = bridge_app()
    executable = app / "Contents/MacOS/ProxyBridge"
    if not executable.exists():
        raise FileNotFoundError("应用接入组件缺失")
    probe = subprocess.run(["systemextensionsctl", "list"], capture_output=True, text=True, timeout=5)
    entries = [line for line in probe.stdout.splitlines() if "com.interceptsuite.ProxyBridge.extension" in line]
    if entries and not any("[activated enabled]" in line for line in entries):
        # Respect a user-disabled extension; never silently override the system choice.
        return 0
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        status = read_status()
        if status and status["running"] and status["picked"]:
            os.execv(str(executable), [str(executable), "--profile", "-", "--verbose", "1"])
        time.sleep(.5)
    raise TimeoutError("网关未就绪，后台服务将退避重试")


def launch_command():
    return [sys.executable] if FROZEN else [sys.executable, str(Path(__file__).with_name("proxygate_app.py"))]


def default_config():
    return {"version": 2, "listen_port": 7890 if IS_MAC else 7899,
            "auto_discover": True, "terminal_proxy": False, "preferred_port": None, "probe_interval": 10,
            "shadow_port": 7892 if IS_MAC else None,
            "backends": ([{"name": "宝可梦", "port": 6064, "enabled": True},
                           {"name": "飞鸟", "port": 7892, "enabled": True},
                           {"name": "Clash", "port": 37481, "enabled": True}] if IS_MAC else
                          [{"name": "Clash", "port": 7890, "enabled": True},
                           {"name": "飞鸟", "port": 9435, "enabled": True}])}


def ensure_data():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    COMMANDS.mkdir(exist_ok=True)
    if os.name != "nt":
        os.chmod(DATA_DIR, 0o700)
        os.chmod(COMMANDS, 0o700)
    if CONFIG.exists():
        return validate_config(json.loads(CONFIG.read_text(encoding="utf-8")))
    cfg = default_config()
    if not os.environ.get("PROXYGATE_DATA_DIR"):
        # Import only on first run. Never replace an existing unified configuration.
        previous = Path.home() / ".proxygateapp/config.json" if IS_MAC else DATA_DIR.parent / "ProxyGateApp/config.json"
        if previous.exists():
            cfg.update(json.loads(previous.read_text(encoding="utf-8")))
        if LEGACY_DIR and (LEGACY_DIR / "proxy_gate.py").exists():
            tree = ast.parse((LEGACY_DIR / "proxy_gate.py").read_text(encoding="utf-8"))
            for node in tree.body:
                if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "BACKENDS" for t in node.targets):
                    pairs = ast.literal_eval(node.value)
                    known = {b["port"] for b in cfg["backends"]}
                    cfg["backends"] += [{"name": n, "port": p, "enabled": True} for p, n in pairs if p not in known]
            preferred = LEGACY_DIR / "preferred"
            if preferred.exists():
                name = preferred.read_text().strip()
                cfg["preferred_port"] = next((b["port"] for b in cfg["backends"] if b["name"] == name), None)
    cfg = validate_config(cfg)
    atomic_json(CONFIG, cfg)
    return cfg


class FileLock:
    def __init__(self, path):
        self.file = open(path, "a+b")
        self.file.seek(0)
        if os.name == "nt":
            import msvcrt
            if Path(path).stat().st_size == 0:
                self.file.write(b"0")
                self.file.flush()
            self.file.seek(0)
            msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def close(self):
        self.file.close()


def process_exists(pid):
    if IS_WIN:
        # Windows os.kill(pid, 0) can terminate the target process; query only.
        import csv
        result = subprocess.run(["tasklist", "/FI", "PID eq %d" % int(pid), "/FO", "CSV", "/NH"],
                                capture_output=True, timeout=4, creationflags=0x08000000)
        # tasklist uses the Windows code page; only the ASCII PID column is needed.
        rows = csv.reader(result.stdout.decode("ascii", errors="replace").splitlines())
        return any(len(row) > 1 and row[1] == str(pid) for row in rows)
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False


_status_cache_lock = threading.Lock()
_status_cache = {"state_key": None, "ctrl_key": None, "state": None, "control": None, "pid_key": None, "pid_ok_until": 0.0}


def read_status():
    try:
        st_stat = STATE.stat()
        ct_stat = CONTROL.stat()
        state_key = (str(STATE), st_stat.st_ino, st_stat.st_mtime_ns, st_stat.st_size)
        ctrl_key = (str(CONTROL), ct_stat.st_ino, ct_stat.st_mtime_ns, ct_stat.st_size)
        with _status_cache_lock:
            st = _status_cache["state"] if _status_cache["state_key"] == state_key else None
            control = _status_cache["control"] if _status_cache["ctrl_key"] == ctrl_key else None
        if st is None:
            st = json.loads(STATE.read_text(encoding="utf-8"))
        if control is None:
            control = json.loads(CONTROL.read_text(encoding="utf-8"))
        with _status_cache_lock:
            _status_cache["state_key"] = state_key
            _status_cache["state"] = st
            _status_cache["ctrl_key"] = ctrl_key
            _status_cache["control"] = control
            pid_identity = (ctrl_key, control["instance"], int(control["pid"]))
            cached_alive = (_status_cache["pid_key"] == pid_identity
                            and time.monotonic() < _status_cache["pid_ok_until"])
        if st.get("instance") == control["instance"] and time.time() - st["updated_at"] < 30:
            if cached_alive:
                return copy.deepcopy(st)
            if process_exists(pid_identity[2]):
                checked_at = time.monotonic()
                with _status_cache_lock:
                    if _status_cache["ctrl_key"] == ctrl_key:
                        _status_cache["pid_key"] = pid_identity
                        _status_cache["pid_ok_until"] = checked_at + 4.0
                return copy.deepcopy(st)
            with _status_cache_lock:
                if _status_cache["pid_key"] == pid_identity:
                    _status_cache["pid_ok_until"] = 0.0
    except (OSError, ValueError, KeyError):
        pass
    return None


def request(action, data=None, timeout=35):
    control = json.loads(CONTROL.read_text(encoding="utf-8"))
    ident = uuid.uuid4().hex
    path = COMMANDS / (ident + ".request")
    reply = COMMANDS / (ident + ".response")
    atomic_json(path, {"instance": control["instance"], "action": action, "data": data})
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            if reply.exists():
                return json.loads(reply.read_text(encoding="utf-8"))
            time.sleep(.05)
        raise TimeoutError("操作超时，请查看网关日志")
    finally:
        path.unlink(missing_ok=True)
        reply.unlink(missing_ok=True)


def run_engine():
    ensure_data()
    try:
        lock = FileLock(DATA_DIR / "engine.lock")
    except OSError:
        return 0
    instance = uuid.uuid4().hex
    atomic_json(CONTROL, {"instance": instance, "pid": os.getpid(), "version": VERSION})
    gate = Gateway(CONFIG, STATE, LOG, LEGACY_DIR)
    gate.load_config()
    gate.traffic = TrafficMeter(DATA_DIR)
    gate.traffic.start()
    gate.instance = instance
    gate.write_state()
    gate.start()
    gate.write_state()
    try:
        while True:
            requests, responses = [], []
            try:
                with os.scandir(COMMANDS) as entries:
                    for entry in entries:
                        if entry.name.endswith(".request"):
                            requests.append(Path(entry.path))
                        elif entry.name.endswith(".response"):
                            responses.append(entry)
            except OSError:
                pass
            for path in requests[:32]:
                try:
                    req = json.loads(path.read_text(encoding="utf-8"))
                    if req.get("instance") != instance:
                        continue
                    action, data = req["action"], req.get("data")
                    if action == "configure":
                        gate.save_config(data)
                        gate.refresh(force=True)
                        gate.write_state()
                        result = {"ok": True, "msg": "已保存"}
                    elif action == "set_terminal_proxy":
                        cfg = gate.load_config()
                        cfg["terminal_proxy"] = bool((data or {}).get("enabled", False))
                        gate.save_config(cfg)
                        gate.write_state()
                        if gate.terminal_sync_error:
                            result = {"ok": False, "msg": "同步终端代理失败：" + gate.terminal_sync_error}
                        else:
                            result = {
                                "ok": True,
                                "enabled": bool(cfg["terminal_proxy"]),
                                "active": bool(gate.terminal_synced_active),
                                "listen_port": cfg["listen_port"],
                            }
                    elif action == "start":
                        ok, msg = gate.start(); result = {"ok": ok, "msg": msg}
                        gate.write_state()
                    elif action == "stop":
                        ok, msg = gate.stop(); result = {"ok": ok, "msg": msg}
                        gate.write_state()
                    elif action == "refresh":
                        gate.checked_at = 0
                        gate.refresh(force=True)
                        gate.check_paths()
                        gate.write_state()
                        result = {"ok": True, "msg": "探测完成"}
                    else:
                        raise ValueError("不支持的操作")
                except Exception as exc:
                    result = {"ok": False, "msg": str(exc)}
                finally:
                    path.unlink(missing_ok=True)
                atomic_json(path.with_suffix(".response"), result)
            # Remove responses abandoned by a closed GUI.
            now_wall = time.time()
            for entry in responses:
                try:
                    if now_wall - entry.stat().st_mtime > 120:
                        Path(entry.path).unlink(missing_ok=True)
                except OSError:
                    pass
            try:
                gate.write_state(min_interval=STATE_HEARTBEAT)
            except OSError:
                pass
            time.sleep(.3)
    except KeyboardInterrupt:
        return 0
    finally:
        gate.stop()
        gate.traffic.close()
        CONTROL.unlink(missing_ok=True)
        lock.close()


def spawn_engine():
    if read_status():
        return {"ok": True}
    cfg = ensure_data()
    import socket
    probe = socket.socket()
    probe.settimeout(.3)
    busy = probe.connect_ex(("127.0.0.1", cfg["listen_port"])) == 0
    probe.close()
    if busy:
        return {"ok": False, "msg": "端口已有网关。请先安装统一版，保留当前连接。"}
    # Reuse the installed service only if it belongs to this engine.
    if IS_MAC and not os.environ.get("PROXYGATE_DATA_DIR"):
        import plistlib
        plist = Path.home() / "Library/LaunchAgents/com.zihan.proxy-gate.plist"
        managed_service = False
        if plist.exists():
            try:
                doc = plistlib.loads(plist.read_bytes())
                if not isinstance(doc, dict) or not isinstance(doc.get("ProgramArguments"), list):
                    return {"ok": False, "msg": "读取后台网关服务配置失败"}
                managed_service = "--engine" in doc["ProgramArguments"]
            except Exception:
                return {"ok": False, "msg": "读取后台网关服务配置失败"}
        if managed_service:
            try:
                proc = subprocess.run(["launchctl", "kickstart", "gui/%d/com.zihan.proxy-gate" % os.getuid()], capture_output=True, text=True, timeout=8)
            except subprocess.SubprocessError:
                return {"ok": False, "msg": "后台网关正在退避重启，请稍后刷新"}
            if proc.returncode != 0:
                return {"ok": False, "msg": "后台网关服务未能拉起，请检查系统登录项"}
        else:
            with LOG.open("ab") as log:
                subprocess.Popen(launch_command() + ["--engine"], stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
    else:
        options = {"creationflags": 0x08000008} if IS_WIN else {"start_new_session": True}
        if IS_WIN and FROZEN:
            options["env"] = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
        with LOG.open("ab") as log:
            subprocess.Popen(launch_command() + ["--engine"], stdin=subprocess.DEVNULL, stdout=log, stderr=log, **options)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if read_status():
            return {"ok": True}
        time.sleep(.1)
    return {"ok": False, "msg": "网关正在启动，请稍后刷新"}
