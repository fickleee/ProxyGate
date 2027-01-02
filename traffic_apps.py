"""Best-effort TCP owner lookup. Only the gateway's immediate peer is known."""
import ctypes
import os
import re
import socket
import struct
import subprocess
import sys


def _app_name(path):
    parts = path.replace("\\", "/").split("/")
    leaf = re.sub(r"(?i)\.exe$", "", parts[-1])
    name = leaf.casefold()
    if name in ("proxybridge", "com.interceptsuite.proxybridge.extension"):
        return "ProxyBridge 中转"
    if name.startswith("codex helper"):
        return "Codex Helper"
    if name.startswith("codex ("):
        return "Codex 桌面"
    if name in ("codex", "codex-cli", "codex-code-mode-host"):
        return "Codex"
    if name == "agy" or name.startswith("agy-desktop-"):
        return "Antigravity"
    # A helper normally belongs to the outer app, not a nested Helper.app.
    outer = next((s[:-4] for s in parts if s.endswith(".app")), None)
    label = outer if outer is not None else leaf
    low_label = label.casefold()
    if low_label in ("chrome", "google chrome", "google chrome helper", "google chrome h"):
        return "Chrome"
    if low_label in ("msedge", "microsoft edge", "microsoft edge helper"):
        return "Edge"
    if low_label == "antigravity" or (
            name.startswith("language_server") and any(s.casefold() == "antigravity" for s in parts)):
        return "Antigravity"
    if low_label == "wetype" or low_label.startswith("wetype "):
        return "微信输入法"
    if outer is None:
        if name in ("git", "git-remote-http", "git-remote-https", "git-remote-ftp"):
            return "Git"
        if re.fullmatch(r"pythonw?(?:\d+(?:\.\d+)?)?", name):
            return "Python"
        if re.fullmatch(r"node(?:\d+(?:\.\d+)?)?", name):
            return "Node.js"
    return "".join(c for c in label if c.isprintable()).strip()[:64]


def _mac_owners(text, pairs):
    # lsof -Fpn groups socket names under their PID. Match only the
    # client side, as both endpoints are on loopback.
    owners = {}
    pid = 0
    for line in text.splitlines():
        if line.startswith("p"):
            pid = int(line[1:]) if line[1:].isdigit() else 0
            continue
        match = re.fullmatch(r"n127\.0\.0\.1:(\d+)->127\.0\.0\.1:(\d+)", line)
        if pid and match:
            pair = int(match[1]), int(match[2])
            if pair in pairs:
                owners[pair] = pid
    return owners


def _netstat_owners(text, pairs):
    # macOS may omit a system extension's sockets from a user's lsof output.
    # Match both loopback ports and resolve the full executable separately.
    owners = {}
    for line in text.splitlines():
        fields = line.split(None, 10)
        if len(fields) < 11 or fields[0] != "tcp4" or fields[5] != "ESTABLISHED":
            continue
        ports = [re.fullmatch(r"127\.0\.0\.1\.(\d{1,5})", f) for f in fields[3:5]]
        if not all(ports):
            continue
        pair = int(ports[0][1]), int(ports[1][1])
        pid = re.match(r".+?:(\d{1,9})(?:\s|$)", fields[10])
        if pair in pairs and pid and int(pid[1]) > 0:
            owners[pair] = int(pid[1])
    return owners


def _nettop_owners(text, pairs):
    # On newer macOS releases netstat -anv -p tcp may return empty output for
    # system extensions; parse a single nettop loopback CSV snapshot instead.
    owners = {}
    pid = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(","):
            continue
        if not line.startswith(("tcp4 ", "tcp6 ")):
            header = re.fullmatch(r".+\.([1-9]\d*),,", line)
            pid = int(header[1]) if header else 0
            continue
        if not pid:
            continue
        match = re.fullmatch(r"tcp4 127\.0\.0\.1:(\d{1,5})<->127\.0\.0\.1:(\d{1,5}),Established,", line)
        if match:
            pair = int(match[1]), int(match[2])
            if pair in pairs:
                owners[pair] = pid
    return owners


def _run_nettop_snapshot():
    # nettop polls stdin in CSV mode; keep a quiet pipe open until exit so it
    # never spins on EOF under launchd.
    idle, hold = os.pipe()
    try:
        result = subprocess.run(
            ["/usr/bin/nettop", "-L", "1", "-t", "loopback", "-m", "tcp", "-n", "-x", "-J", "state"],
            stdin=idle, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=1.0, check=True,
        )
        return result.stdout.decode(errors="replace")
    except (OSError, subprocess.SubprocessError):
        return ""
    finally:
        os.close(idle)
        os.close(hold)


def _mac_apps(pairs, retry=False):
    owners = {}
    if retry:
        try:
            result = subprocess.run(
                ["/usr/sbin/netstat", "-anv", "-p", "tcp"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=1, check=True,
            )
            owners = _netstat_owners(result.stdout.decode(errors="replace"), pairs)
        except (OSError, subprocess.SubprocessError):
            owners = {}
        missing = pairs - set(owners)
        if missing:
            text = _run_nettop_snapshot()
            if text:
                owners.update(_nettop_owners(text, missing))
    else:
        ports = ",".join(str(port) for port in sorted({dst for _, dst in pairs}))
        command = ["/usr/sbin/lsof", "-nP", "-a", "-iTCP@127.0.0.1:" + ports,
                   "-sTCP:ESTABLISHED", "-Fpn"]
        result = subprocess.run(command,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=1, check=True)
        owners = _mac_owners(result.stdout.decode(errors="replace"), pairs)
    if not owners:
        return {}
    proc_pidpath = ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidpath
    buf = ctypes.create_string_buffer(4096)
    names = {}
    for pid in set(owners.values()):
        if pid and proc_pidpath(pid, buf, len(buf)) > 0:
            names[pid] = _app_name(buf.value.decode(errors="replace"))
    return {pair: names[pid] for pair, pid in owners.items() if names.get(pid)}


def _windows_owners(table, pairs):
    # MIB_TCPTABLE_OWNER_PID: one DWORD count, then six DWORDs per row.
    if len(table) < 4:
        return {}
    count, = struct.unpack_from("<I", table)
    if len(table) < 4 + 24 * count:
        return {}
    owners = {}
    for row in struct.iter_unpack("<6I", memoryview(table)[4:4 + 24 * count]):
        state, src, sport, dst, dport, pid = row
        if state != 5 or src != 0x0100007F or dst != src or not pid:
            continue
        pair = socket.ntohs(sport & 0xFFFF), socket.ntohs(dport & 0xFFFF)
        if pair in pairs:
            owners[pair] = pid
    return owners


def _windows_apps(pairs):
    get_table = ctypes.WinDLL("iphlpapi").GetExtendedTcpTable
    size = ctypes.c_uint32(65536)
    for _ in range(3):
        table = ctypes.create_string_buffer(size.value)
        # AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS. A busy host can add
        # connections between sizing and reading the table.
        status = get_table(table, ctypes.byref(size), False, socket.AF_INET, 4, 0)
        if status == 0:
            break
        if status != 122 or size.value > 16 * 1024 * 1024:  # ERROR_INSUFFICIENT_BUFFER
            return {}
        size.value += 4096
    else:
        return {}
    owners = _windows_owners(table, pairs)
    kernel = ctypes.WinDLL("kernel32")
    kernel.OpenProcess.restype = ctypes.c_void_p
    names = {}
    for pid in set(owners.values()):
        handle = ctypes.c_void_p(kernel.OpenProcess(0x1000, False, pid))  # QUERY_LIMITED_INFORMATION
        if not handle:
            continue
        try:
            path = ctypes.create_unicode_buffer(32768)
            length = ctypes.c_uint32(len(path))
            if kernel.QueryFullProcessImageNameW(handle, 0, path, ctypes.byref(length)):
                names[pid] = _app_name(path.value)
        finally:
            kernel.CloseHandle(handle)
    return {pair: names[pid] for pair, pid in owners.items() if names.get(pid)}


def resolve_apps(pairs: set[tuple[int, int]], retry=False) -> dict[tuple[int, int], str]:
    """Resolve (client source port, gateway listen port) in one local snapshot."""
    if not pairs:
        return {}
    try:
        if sys.platform == "darwin":
            return _mac_apps(pairs, retry)
        if sys.platform == "win32":
            return _windows_apps(pairs)
    except (OSError, subprocess.SubprocessError, AttributeError, ValueError, OverflowError):
        pass
    return {}
