"""Read completed ProxyBridge TCP flows for comparison, never for gateway totals."""
from datetime import datetime
import json
import re
import subprocess
import sys
import threading
import time


_EXTENSION = "com.interceptsuite.ProxyBridge.extension"
_SUBSYSTEM = "com.apple.networkextension"
_PREDICATE = (f'process == "{_EXTENSION}" AND subsystem == "{_SUBSYSTEM}" AND '
              '(eventMessage CONTAINS "New flow:" OR eventMessage CONTAINS "client tx")')
_UNKNOWN = "未识别"
_LIMIT = 8192
_TTL = 86400
_OPEN = re.compile(r"New flow: .*?\btype = stream, app = ([^,]*), name = ([^,]*), (.*)")
_CLOSE = re.compile(r"Destroying, client tx (\d{1,20}), client rx (\d{1,20}), "
                    r"kernel rx \d{1,20}, kernel tx \d{1,20}")


def _app(raw):
    # A signing identifier may include a generated suffix. Never expose that
    # identifier, a path, or the value of an unrecognised application field.
    name = raw.strip().lower()
    for prefix, label in (
        ("com.openai.codex", "Codex"), ("com.openai.chat", "ChatGPT"),
        ("com.google.chrome", "Chrome"), ("com.google.antigravity", "Antigravity"),
        ("com.apple.safari", "Safari"), ("org.mozilla.firefox", "Firefox"),
        ("com.microsoft.edgemac", "Edge"), ("com.microsoft.vscode", "VS Code"),
        ("com.anthropic.claudefordesktop", "Claude"),
    ):
        if name == prefix or name.startswith(prefix + "."):
            return label
    if re.fullmatch(r"node(?:[-_][a-z0-9]+)?", name):
        return "Node.js"
    if re.fullmatch(r"python(?:\d+(?:\.\d+)?)?", name):
        return "Python"
    return {"chrome": "Chrome", "codex": "Codex", "codex-cli": "Codex",
            "chatgpt": "ChatGPT", "antigravity": "Antigravity", "agy": "Antigravity",
            "language_server": "语言服务器", "ssh": "SSH", "curl": "curl",
            "git": "Git", "claude": "Claude"}.get(name, _UNKNOWN)


def _destination(name, endpoints):
    host = name.strip().lower().rstrip(".")
    if not host:
        return "IP 地址" if re.search(r"<-> [a-f0-9:.%\[\]]+(?:,| |$)", endpoints, re.I) else _UNKNOWN
    if re.fullmatch(r"[0-9.]+", host) or (":" in host and re.fullmatch(r"[a-f0-9:.%\[\]]+", host)):
        return "IP 地址"
    if len(host) <= 253 and re.fullmatch(r"(?:[a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{0,62}", host):
        return host
    return _UNKNOWN


def _parse(lines, start, end, pending):
    finished = False
    closed = set()
    for line in lines:
        row = json.loads(line)
        if "finished" in row:
            finished = True
            continue
        if (row.get("subsystem") != _SUBSYSTEM or
                not row.get("processImagePath", "").endswith("/" + _EXTENSION)):
            continue
        pid = row.get("processID")
        boot = row.get("bootUUID")
        msg = re.fullmatch(r"\((\d{1,10})\): (.*)", row.get("eventMessage", ""))
        if not msg or not isinstance(pid, int) or pid <= 0 or not boot:
            continue
        stamp = datetime.strptime(row["timestamp"], "%Y-%m-%d %H:%M:%S.%f%z").timestamp()
        if not start <= stamp < end:
            continue
        key = boot, pid, msg[1]
        if key in closed:
            continue
        opened = _OPEN.fullmatch(msg[2])
        if opened:
            identifier = opened[1].strip().casefold()
            helper = identifier == "com.openai.codex.helper" or identifier.startswith("com.openai.codex.helper.")
            app = "Codex Helper" if helper else _app(opened[1])
            pending[key] = stamp, app, _destination(opened[2], opened[3])
            if len(pending) > _LIMIT:
                pending.pop(next(iter(pending)))
            continue
        counters = _CLOSE.fullmatch(msg[2])
        if not counters:
            continue
        entry = pending.pop(key, None)
        # The kernel counters are the other view of the same bytes.
        total = int(counters[1]) + int(counters[2])
        if entry and total and 0 <= stamp - entry[0] <= _TTL:
            closed.add(key)
            yield entry[0], stamp, entry[1], entry[2], total
    if not finished:
        raise RuntimeError("系统日志读取不完整")


def _date(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S%z", time.localtime(ts))


def iter_flows(start: int, end: int, pending=None):
    """Yield matched, nonempty TCP flows in [start, end). Reuse pending between polls."""
    if sys.platform != "darwin":
        raise RuntimeError("仅 macOS 支持系统连接对照")
    if start >= end:
        raise ValueError("无效的时间范围")
    active = {k: v for k, v in (pending or {}).items() if start - _TTL <= v[0] < end}
    cmd = ["/usr/bin/log", "show", "--start", _date(start), "--end", _date(end),
           "--style", "ndjson", "--predicate", _PREDICATE]
    try:
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
            # Stream the system log. Even one hour of metadata can be quite large.
            timeout = threading.Timer(90, proc.kill)
            timeout.daemon = True
            timeout.start()
            try:
                yield from _parse(proc.stdout, start, end, active)
                if proc.wait() != 0:
                    raise RuntimeError("系统日志读取失败")
            finally:
                timeout.cancel()
                if proc.poll() is None:
                    proc.kill()
    except (OSError, KeyError, ValueError, TypeError, AttributeError):
        raise RuntimeError("无法读取系统连接记录") from None
    if pending is not None:
        pending.clear()
        pending.update(active)
