"""Managed terminal proxy environment synchronization for macOS and Windows."""
import hashlib
import json
import os
import platform
import re
import subprocess
import threading
import time
from pathlib import Path

IS_MAC = platform.system() == "Darwin"
IS_WIN = platform.system() == "Windows"

DEFAULT_NO_PROXY = (
    "localhost",
    "127.0.0.1",
    "::1",
    ".local",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
)

HOOK_START = "# >>> ProxyGate terminal proxy >>>"
HOOK_END = "# <<< ProxyGate terminal proxy <<<"
ENV_FILENAME = "terminal-proxy.sh"
WIN_META_NAME = "ProxyGateTerminalProxy"
_WIN_ENV_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")
_SAFE_NO_PROXY_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")
_BYPASS_CACHE_TTL = 60.0
_UNCHECKED = object()
_bypass_lock = threading.Lock()
_bypass_cache = (0.0, ())
_sync_lock = threading.Lock()
_win_broadcast_pending = False


def is_isolated():
    return bool(os.environ.get("PROXYGATE_DATA_DIR"))


def default_data_dir():
    if IS_WIN:
        return Path(os.environ.get("APPDATA", str(Path.home()))) / "ProxyGate"
    return Path.home() / "Library/Application Support/ProxyGate"


def is_production_data_dir(data_dir):
    if is_isolated():
        return False
    try:
        return Path(data_dir).resolve() == default_data_dir().resolve()
    except OSError:
        return False


def env_script_path(data_dir):
    return Path(data_dir) / ENV_FILENAME


def default_rc_path():
    zdotdir = os.environ.get("ZDOTDIR")
    if zdotdir:
        return Path(zdotdir).expanduser() / ".zshrc"
    if IS_MAC:
        zshenv = Path.home() / ".zshenv"
        try:
            if zshenv.exists() and "ZDOTDIR" in zshenv.read_text(encoding="utf-8", errors="replace"):
                proc = subprocess.run(
                    ["/bin/zsh", "-c", 'print -r -- "${ZDOTDIR:-$HOME}"'],
                    capture_output=True, text=True, timeout=2,
                )
                resolved = (proc.stdout or "").strip()
                if proc.returncode == 0 and resolved:
                    return Path(resolved).expanduser() / ".zshrc"
        except (OSError, subprocess.SubprocessError):
            pass
    return Path.home() / ".zshrc"


def _resolve_write_target(path):
    """Preserve symlinks (e.g. dotfiles-managed ~/.zshrc) by writing to the resolved target."""
    path = Path(path)
    if path.is_symlink():
        return path.resolve(strict=False)
    return path


def _stat_sig(path):
    try:
        st = Path(path).stat()
        return (st.st_ino, st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _atomic_text(path, content, mode=0o600, expected_sig=_UNCHECKED):
    target = _resolve_write_target(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if expected_sig is not _UNCHECKED and _stat_sig(target) != expected_sig:
        raise RuntimeError("配置文件在保存期间被其他程序修改，请重试")
    if expected_sig is None:
        # File did not exist at read time: create atomically with O_EXCL to prevent overwriting concurrent creation.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        try:
            fd = os.open(str(target), flags, mode)
        except FileExistsError:
            raise RuntimeError("配置文件在保存期间被其他程序创建，请重试")
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        return
    existing_mode = None
    if target.exists():
        try:
            existing_mode = target.stat().st_mode & 0o777
        except OSError:
            existing_mode = None
    tmp = target.with_name(target.name + ".%s.%s.tmp" % (os.getpid(), threading.get_ident()))
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        if os.name != "nt":
            os.chmod(tmp, existing_mode if existing_mode is not None else mode)
        if expected_sig is not _UNCHECKED and _stat_sig(target) != expected_sig:
            raise RuntimeError("配置文件在保存期间被其他程序修改，请重试")
        os.replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)


def parse_macos_exceptions(scutil_output):
    """Extract and sanitize ExceptionsList entries from `scutil --proxy` output."""
    entries = []
    in_list = False
    for raw_line in (scutil_output or "").splitlines():
        line = raw_line.strip()
        if not in_list:
            if line.startswith("ExceptionsList") and "{" in line:
                in_list = True
            continue
        if line == "}":
            break
        match = re.match(r"^\d+\s*:\s*(.+)$", line)
        if not match:
            continue
        item = match.group(1).strip()
        if not item or item in ("<local>", "*"):
            continue
        if item.startswith("*."):
            item = item[1:]
        elif "*" in item:
            continue
        if _SAFE_NO_PROXY_RE.match(item):
            entries.append(item)
    return tuple(entries)


def read_macos_exceptions(force=False):
    global _bypass_cache
    if not IS_MAC:
        return ()
    now = time.monotonic()
    with _bypass_lock:
        if not force and now - _bypass_cache[0] < _BYPASS_CACHE_TTL:
            return _bypass_cache[1]
    try:
        proc = subprocess.run(["scutil", "--proxy"], capture_output=True, text=True, timeout=3)
        parsed = parse_macos_exceptions(proc.stdout) if proc.returncode == 0 else ()
    except (OSError, subprocess.SubprocessError):
        parsed = ()
    with _bypass_lock:
        _bypass_cache = (time.monotonic(), parsed)
    return parsed


def build_no_proxy(extra_entries=None):
    merged = []
    seen = set()
    items = list(DEFAULT_NO_PROXY) + list(extra_entries or ())
    for raw in items:
        item = str(raw).strip()
        if not item or item in ("<local>", "*"):
            continue
        if item.startswith("*."):
            item = item[1:]
        elif "*" in item:
            continue
        if not _SAFE_NO_PROXY_RE.match(item):
            continue
        key = item.lower()
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return ",".join(merged)


def _clear_block_lines():
    return [
        'if [[ -n "${_PROXYGATE_TERM_PROXY:-}" ]]; then',
        "  for _pg_k in HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy; do",
        '    [[ "${(tP)_pg_k:-}" == *readonly* ]] && continue',
        '    if [[ "${(P)_pg_k:-}" == "${_PROXYGATE_TERM_URL:-}" ]]; then',
        '      unset "$_pg_k" 2>/dev/null || true',
        "    fi",
        "  done",
        "  for _pg_k in NO_PROXY no_proxy; do",
        '    [[ "${(tP)_pg_k:-}" == *readonly* ]] && continue',
        '    if [[ "${(P)_pg_k:-}" == "${_PROXYGATE_TERM_NO_PROXY:-}" ]]; then',
        '      unset "$_pg_k" 2>/dev/null || true',
        "    fi",
        "  done",
        "  unset _pg_k _PROXYGATE_TERM_PROXY _PROXYGATE_TERM_URL _PROXYGATE_TERM_NO_PROXY _PROXYGATE_TERM_PID 2>/dev/null || true",
        "fi",
    ]


def render_posix_env_script(active, listen_port, no_proxy=None, engine_pid=None):
    if active:
        port = int(listen_port)
        if not 1 <= port <= 65535:
            raise ValueError("端口必须是 1–65535 的整数")
        proxy_url = "http://127.0.0.1:%d" % port
        no_proxy_value = build_no_proxy() if no_proxy is None else str(no_proxy)
        if any(ch in no_proxy_value for ch in ('"', "'", "`", "$", "\n", "\r", ";", "\\")):
            no_proxy_value = build_no_proxy()
        pid_str = str(int(engine_pid)) if engine_pid is not None and int(engine_pid) > 0 else ""
        body_lines = ["# Managed by ProxyGate (do not edit manually)"]
        if pid_str:
            body_lines += [
                'if ! kill -0 "%s" 2>/dev/null; then' % pid_str,
                *("  " + line for line in _clear_block_lines()),
                "  return 0 2>/dev/null || true",
                "fi",
            ]
        # When already managed, only update variables still holding the previous ProxyGate value
        # so manual overrides or unsets in an open shell are preserved across bypass refreshes.
        body_lines += [
            'for _pg_k in HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy; do',
            '  [[ "${(tP)_pg_k:-}" == *readonly* ]] && continue',
            '  if [[ -n "${_PROXYGATE_TERM_PROXY:-}" && "${(P)_pg_k:-}" != "${_PROXYGATE_TERM_URL:-}" ]]; then',
            "    continue",
            "  fi",
            '  typeset -gx "$_pg_k=%s" 2>/dev/null || true' % proxy_url,
            "done",
            "for _pg_k in NO_PROXY no_proxy; do",
            '  [[ "${(tP)_pg_k:-}" == *readonly* ]] && continue',
            '  if [[ -n "${_PROXYGATE_TERM_PROXY:-}" && "${(P)_pg_k:-}" != "${_PROXYGATE_TERM_NO_PROXY:-}" ]]; then',
            "    continue",
            "  fi",
            '  typeset -gx "$_pg_k=%s" 2>/dev/null || true' % no_proxy_value,
            "done",
            "unset _pg_k 2>/dev/null || true",
            '_PROXYGATE_TERM_PROXY="1"',
            '_PROXYGATE_TERM_URL="%s"' % proxy_url,
            '_PROXYGATE_TERM_NO_PROXY="%s"' % no_proxy_value,
            '_PROXYGATE_TERM_PID="%s"' % pid_str,
            "",
        ]
        body = "\n".join(body_lines)
    else:
        body = "\n".join([
            "# Managed by ProxyGate (do not edit manually)",
            *_clear_block_lines(),
            "",
        ])
    rev = hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]
    return "# pg-rev: %s\n%s" % (rev, body)


def render_zsh_hook(script_path):
    escaped = str(Path(script_path)).replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")
    return "\n".join([
        HOOK_START,
        "_proxygate_clear_terminal_proxy() {",
        "  emulate -L zsh",
        *("  " + line for line in _clear_block_lines()),
        "}",
        "_proxygate_sync_terminal_proxy() {",
        "  emulate -L zsh",
        '  local _pg_env="%s"' % escaped,
        '  if [[ -n "${_PROXYGATE_TERM_PID:-}" ]] && ! kill -0 "$_PROXYGATE_TERM_PID" 2>/dev/null; then',
        "    _proxygate_clear_terminal_proxy",
        "  fi",
        '  [[ -r "$_pg_env" ]] || return 0',
        '  local _pg_rev=""',
        '  IFS= read -r _pg_rev < "$_pg_env" 2>/dev/null || return 0',
        '  [[ "$_pg_rev" == "${_PROXYGATE_TERM_REV:-}" ]] && return 0',
        '  source "$_pg_env" 2>/dev/null || true',
        '  _PROXYGATE_TERM_REV="$_pg_rev"',
        "}",
        'if [[ -n "${ZSH_VERSION:-}" ]]; then',
        "  autoload -Uz add-zsh-hook",
        "  add-zsh-hook precmd _proxygate_sync_terminal_proxy",
        "  add-zsh-hook preexec _proxygate_sync_terminal_proxy",
        "fi",
        "_proxygate_sync_terminal_proxy",
        HOOK_END,
    ])


def _hook_pattern():
    return re.compile(re.escape(HOOK_START) + r".*?" + re.escape(HOOK_END), re.DOTALL)


def is_shell_hook_installed(rc_path=None):
    if not IS_MAC and rc_path is None:
        return False
    path = Path(rc_path) if rc_path is not None else default_rc_path()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return bool(_hook_pattern().search(text))


def install_shell_hook(data_dir, rc_path=None):
    if rc_path is None:
        if not IS_MAC:
            return {"ok": True, "installed": False, "changed": False, "msg": "Windows 无需配置 Shell 钩子"}
        if is_isolated():
            return {"ok": True, "installed": False, "changed": False, "msg": "验收模式不修改本机 zsh 配置"}
        path = default_rc_path()
    else:
        path = Path(rc_path)
    target = _resolve_write_target(path)
    sig = _stat_sig(target)
    existing = ""
    if target.exists():
        try:
            existing = target.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return {"ok": False, "installed": False, "changed": False,
                    "msg": "%s 包含非 UTF-8 字符，为避免损坏配置未自动修改" % path.name}
    block = render_zsh_hook(env_script_path(data_dir))
    pattern = _hook_pattern()
    if pattern.search(existing):
        updated = pattern.sub(lambda _: block, existing, count=1)
    else:
        if not existing:
            sep = ""
        elif existing.endswith("\n\n"):
            sep = ""
        elif existing.endswith("\n"):
            sep = "\n"
        else:
            sep = "\n\n"
        updated = existing + sep + block + "\n"
    if not updated.endswith("\n"):
        updated += "\n"
    if updated == existing:
        return {"ok": True, "installed": True, "changed": False, "msg": "zsh 实时同步已接入"}
    _atomic_text(path, updated, mode=0o644, expected_sig=sig)
    return {"ok": True, "installed": True, "changed": True, "msg": "已接入 zsh 实时同步"}


def uninstall_shell_hook(rc_path=None):
    if rc_path is None:
        if not IS_MAC:
            return {"ok": True, "installed": False, "changed": False, "msg": "Windows 无需移除 Shell 钩子"}
        if is_isolated():
            return {"ok": True, "installed": False, "changed": False, "msg": "验收模式不修改本机 zsh 配置"}
        path = default_rc_path()
    else:
        path = Path(rc_path)
    target = _resolve_write_target(path)
    if not target.exists():
        return {"ok": True, "installed": False, "changed": False, "msg": "未检测到 zsh 接入项"}
    sig = _stat_sig(target)
    try:
        existing = target.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return {"ok": False, "installed": False, "changed": False,
                "msg": "%s 包含非 UTF-8 字符，请手动移除 ProxyGate 区块" % path.name}
    match = _hook_pattern().search(existing)
    if not match:
        return {"ok": True, "installed": False, "changed": False, "msg": "未检测到 zsh 接入项"}
    before = existing[:match.start()].rstrip("\r\n")
    after = existing[match.end():].lstrip("\r\n")
    if before and after:
        updated = before + "\n\n" + after
    elif before:
        updated = before + "\n"
    elif after:
        updated = after
    else:
        updated = ""
    if updated and not updated.endswith("\n"):
        updated += "\n"
    _atomic_text(path, updated, mode=0o644, expected_sig=sig)
    return {"ok": True, "installed": False, "changed": True, "msg": "已移除 zsh 接入项"}


def _read_reg_entry(winreg, key, name):
    try:
        val, reg_type = winreg.QueryValueEx(key, name)
        return {"value": str(val), "type": int(reg_type)}
    except FileNotFoundError:
        return None


def _read_reg_str(winreg, key, name):
    entry = _read_reg_entry(winreg, key, name)
    return entry["value"] if entry is not None else None


def _parse_win_meta(raw):
    if not raw:
        return None
    if raw == "1":
        return {"managed": {}, "prev": {}}
    try:
        doc = json.loads(raw)
        if isinstance(doc, dict) and isinstance(doc.get("managed"), dict) and isinstance(doc.get("prev"), dict):
            return doc
    except ValueError:
        pass
    return None


def _sync_windows_env(data_dir, active, listen_port, no_proxy):
    global _win_broadcast_pending
    if not IS_WIN or not is_production_data_dir(data_dir):
        return False
    import ctypes
    import winreg

    changed = False
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
        meta = _parse_win_meta(_read_reg_str(winreg, key, WIN_META_NAME))
        if active:
            proxy_url = "http://127.0.0.1:%d" % int(listen_port)
            desired = {
                "HTTP_PROXY": proxy_url,
                "HTTPS_PROXY": proxy_url,
                "NO_PROXY": no_proxy,
            }
            already_managed = meta is not None and bool(meta["managed"])
            if meta is None:
                prev = {k: _read_reg_entry(winreg, key, k) for k in _WIN_ENV_KEYS}
            else:
                prev = dict(meta["prev"])
                for k in _WIN_ENV_KEYS:
                    if k not in prev:
                        prev[k] = _read_reg_entry(winreg, key, k)
            # Determine which keys are still ProxyGate-owned so heartbeat refreshes do not clobber manual edits.
            next_managed = {}
            updates = {}
            for name, value in desired.items():
                current_entry = _read_reg_entry(winreg, key, name)
                current_val = current_entry["value"] if current_entry is not None else None
                if already_managed:
                    prev_managed_val = meta["managed"].get(name)
                    if prev_managed_val is None or current_val != prev_managed_val:
                        # User manually changed or removed this key while active; stop managing it.
                        continue
                next_managed[name] = value
                if current_val != value or (current_entry is not None and current_entry["type"] != winreg.REG_SZ):
                    updates[name] = value
            new_meta = {"managed": next_managed, "prev": prev}
            meta_json = json.dumps(new_meta, ensure_ascii=False, separators=(",", ":"))
            # Persist metadata FIRST so a mid-write crash still leaves recoverable cleanup info.
            if _read_reg_str(winreg, key, WIN_META_NAME) != meta_json:
                winreg.SetValueEx(key, WIN_META_NAME, 0, winreg.REG_SZ, meta_json)
                changed = True
            for name, value in updates.items():
                winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
                changed = True
        elif meta is not None:
            managed = meta["managed"]
            prev = meta["prev"]
            for name in _WIN_ENV_KEYS:
                current_entry = _read_reg_entry(winreg, key, name)
                current_val = current_entry["value"] if current_entry is not None else None
                expected = managed.get(name)
                if expected is not None and current_val != expected:
                    # User manually modified this variable while enabled; preserve it.
                    continue
                if expected is None and meta["managed"]:
                    continue
                original = prev.get(name)
                if isinstance(original, str):
                    original = {"value": original, "type": winreg.REG_SZ}
                if original is None:
                    if current_entry is not None:
                        try:
                            winreg.DeleteValue(key, name)
                            changed = True
                        except FileNotFoundError:
                            pass
                elif (current_entry is None
                      or current_entry["value"] != original["value"]
                      or current_entry["type"] != original.get("type", winreg.REG_SZ)):
                    winreg.SetValueEx(key, name, 0, int(original.get("type", winreg.REG_SZ)), original["value"])
                    changed = True
            try:
                winreg.DeleteValue(key, WIN_META_NAME)
                changed = True
            except FileNotFoundError:
                pass
    if changed or _win_broadcast_pending:
        _win_broadcast_pending = True
        res = ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 2000, None)
        if not res:
            raise OSError("通知 Windows 刷新环境变量超时")
        _win_broadcast_pending = False
    return changed


def sync_terminal_proxy(data_dir, enabled, active, listen_port, extra_no_proxy=None, engine_pid=None):
    """Synchronize managed terminal proxy state.

    Content is only rewritten when it actually changes so shell hooks can rely
    on the header revision and never overwrite manual terminal overrides.
    """
    effective = bool(enabled and active)
    with _sync_lock:
        no_proxy = None
        if effective:
            extras = read_macos_exceptions() if (extra_no_proxy is None and IS_MAC and not is_isolated()) else extra_no_proxy
            no_proxy = build_no_proxy(extras)
        if IS_WIN:
            return _sync_windows_env(data_dir, effective, listen_port, no_proxy)
        script_path = env_script_path(data_dir)
        # Never delete an existing file when disabling: write the unset script so
        # already-open terminals clear ProxyGate-managed variables on next command.
        if not effective and not script_path.exists():
            return False
        desired = render_posix_env_script(
            effective,
            listen_port,
            no_proxy=no_proxy,
            engine_pid=engine_pid if engine_pid is not None else (os.getpid() if effective else None),
        )
        try:
            if script_path.exists() and script_path.read_text(encoding="utf-8") == desired:
                return False
        except OSError:
            pass
        _atomic_text(script_path, desired, mode=0o600)
        return True


def terminal_proxy_summary(data_dir, enabled, running, picked, listen_port,
                           rc_path=None, sync_error="", synced_active=None):
    effective = bool(enabled and running and picked and not sync_error)
    if synced_active is not None:
        effective = bool(effective and synced_active)
    hook_installed = is_shell_hook_installed(rc_path) if (IS_MAC or rc_path is not None) else False
    if sync_error and enabled:
        detail = "同步失败 · %s" % sync_error
        short = "同步异常"
    elif effective:
        detail = "已开启并生效 · 指向 http://127.0.0.1:%d（curl / pip 等自动走代理，本地与白名单直连）" % int(listen_port)
        short = "已开启"
    elif enabled:
        detail = "已开启 · 等待网关就绪（当前暂回退直连，避免终端卡住）"
        short = "待就绪"
    else:
        detail = ("已关闭 · 终端命令行默认直连（不影响 Codex / Antigravity 定向接入）"
                  if IS_MAC else "已关闭 · 终端命令行默认直连")
        short = "已关闭"
    if IS_MAC or rc_path is not None:
        if is_isolated() and rc_path is None:
            shell_detail = "验收隔离模式（不改动本机 zsh 配置）"
        elif hook_installed:
            shell_detail = "zsh 实时同步已接入（已接入终端无需重启，下条命令自动生效）"
        else:
            shell_detail = "尚未接入 zsh（开启开关时会自动写入 %s 同步钩子）" % default_rc_path().name
    else:
        shell_detail = "通过当前用户环境变量同步（开关切换后，新打开的终端生效）"
    return {
        "enabled": bool(enabled),
        "active": effective,
        "short": short,
        "detail": detail,
        "sync_error": sync_error or "",
        "shell_supported": bool(IS_MAC or rc_path is not None),
        "shell_installed": bool(hook_installed),
        "shell_detail": shell_detail,
        "script_path": str(env_script_path(data_dir)),
    }
