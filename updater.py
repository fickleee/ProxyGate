"""Cross-platform self-updater backed by verified GitHub Release assets."""
import hashlib
import json
import os
import plistlib
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from proxygate_core import VERSION, atomic_json
from runtime import DATA_DIR, FROZEN, IS_MAC, IS_WIN, RESOURCE_DIR, read_status, request

RELEASE_BASE_URL = "https://github.com/fickleee/ProxyGate/releases/download/desktop"
ALLOWED_HOSTS = ("github.com", ".githubusercontent.com")
VERSION_RE = re.compile(r"^\d+(?:\.\d+){1,3}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_METADATA_BYTES = 512 * 1024
MAX_PACKAGE_BYTES = 200 * 1024 * 1024
PROXYBRIDGE_BUNDLE_ID = "com.interceptsuite.ProxyBridge"
PROXYBRIDGE_TEAM_ID = "L4HJT32Z59"

_update_lock = threading.Lock()


def parse_version(text):
    value = str(text or "").strip()
    if not VERSION_RE.match(value):
        raise ValueError("无效的版本号格式：%s" % value[:40])
    return tuple(int(part) for part in value.split("."))


def is_allowed_https_url(url):
    parsed = urllib.parse.urlparse(str(url))
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    return any(host == item or (item.startswith(".") and host.endswith(item)) for item in ALLOWED_HOSTS)


class _SafeGitHubRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not is_allowed_https_url(resolved):
            raise urllib.error.URLError("拒绝跳转到非 GitHub 官方安全地址")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _tls_context():
    ctx = ssl.create_default_context()
    bundle = RESOURCE_DIR / "assets/trust.pem"
    if bundle.exists():
        ctx.load_verify_locations(cafile=str(bundle))
    return ctx


def _build_single_opener(proxy_url=None, tls_context=None):
    # Each opener MUST own distinct handler instances because build_opener() binds handler.parent.
    ctx = tls_context or _tls_context()
    proxy_map = {"https": proxy_url, "http": proxy_url} if proxy_url else {}
    return urllib.request.build_opener(
        urllib.request.ProxyHandler(proxy_map),
        _SafeGitHubRedirect(),
        urllib.request.HTTPSHandler(context=ctx),
    )


def _candidate_openers():
    ctx = _tls_context()
    openers = []
    st = read_status()
    if st and st.get("running") and st.get("picked") and st.get("listen_port"):
        proxy_url = "http://127.0.0.1:%d" % int(st["listen_port"])
        openers.append(_build_single_opener(proxy_url=proxy_url, tls_context=ctx))
    # Direct fallback when the local gateway is stopped or unreachable.
    openers.append(_build_single_opener(proxy_url=None, tls_context=ctx))
    return openers


def _make_request(url):
    return urllib.request.Request(url, headers={
        "User-Agent": "ProxyGate-Updater/" + VERSION,
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    })


def _open_url(url, timeout=15):
    if not is_allowed_https_url(url):
        raise ValueError("更新地址必须使用 GitHub 官方 HTTPS 链接")
    last_error = None
    for opener in _candidate_openers():
        try:
            # Construct a fresh Request per attempt so ProxyHandler never leaks tunnel host state.
            resp = opener.open(_make_request(url), timeout=timeout)
            if not is_allowed_https_url(resp.geturl()):
                resp.close()
                raise ValueError("下载最终跳转地址不在允许范围内")
            return resp
        except Exception as exc:
            last_error = exc
    raise RuntimeError("连接 GitHub 更新源失败，请确认代理网络可用后重试") from last_error


def _fetch_bytes(url, max_bytes=MAX_METADATA_BYTES, timeout=15):
    resp = _open_url(url, timeout=timeout)
    try:
        data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("更新元数据体积超出预期上限")
        return data
    finally:
        resp.close()


def _download_verified(url, destination, expected_sha256, max_bytes=MAX_PACKAGE_BYTES, timeout=90):
    expected = expected_sha256.lower()
    if not SHA256_RE.match(expected):
        raise ValueError("无效的 SHA256 校验值")
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    total = 0
    resp = _open_url(url, timeout=timeout)
    try:
        with destination.open("wb") as out:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError("安装包大小超过安全上限")
                digest.update(chunk)
                out.write(chunk)
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    finally:
        resp.close()
    if total < 1024 * 1024:
        destination.unlink(missing_ok=True)
        raise ValueError("下载的安装包不完整")
    actual = digest.hexdigest().lower()
    if actual != expected:
        destination.unlink(missing_ok=True)
        raise ValueError("安装包 SHA256 校验不一致，已放弃替换")
    return destination


def parse_sha256sums(text):
    sums = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2:
            continue
        digest, name = parts[0].lower(), parts[1].lstrip("*")
        if SHA256_RE.match(digest) and "/" not in name and "\\" not in name:
            sums[name] = digest
    return sums


def platform_assets(is_mac=IS_MAC, is_win=IS_WIN):
    if is_mac:
        return "ProxyGate-macOS.zip", "macOS-validation.json"
    if is_win:
        return "ProxyGate-Windows.exe", "Windows-validation.json"
    raise ValueError("当前系统暂不支持应用内自动更新")


def fetch_release_manifest(base_url=RELEASE_BASE_URL, current_version=VERSION, is_mac=IS_MAC, is_win=IS_WIN):
    asset_name, validation_name = platform_assets(is_mac=is_mac, is_win=is_win)
    nonce = "?t=%d" % int(time.time() * 1000)
    sums_bytes = _fetch_bytes("%s/SHA256SUMS.txt%s" % (base_url.rstrip("/"), nonce))
    sums = parse_sha256sums(sums_bytes.decode("utf-8", errors="strict"))
    if asset_name not in sums or validation_name not in sums:
        raise RuntimeError("远端发布缺少当前平台的校验记录")

    val_bytes = _fetch_bytes("%s/%s%s" % (base_url.rstrip("/"), validation_name, nonce))
    if hashlib.sha256(val_bytes).hexdigest().lower() != sums[validation_name]:
        raise RuntimeError("远端发布文件正在同步中，请稍后再试")

    doc = json.loads(val_bytes.decode("utf-8", errors="strict"))
    remote_version = str(doc.get("internal_version", "")).strip()
    remote_tuple = parse_version(remote_version)
    current_tuple = parse_version(current_version)
    recorded_sha = str(doc.get("sha256", "")).strip().lower()
    if recorded_sha != sums[asset_name]:
        raise RuntimeError("远端校验清单与安装包哈希不一致，请稍后再试")

    return {
        "current_version": current_version,
        "remote_version": remote_version,
        "has_update": remote_tuple > current_tuple,
        "asset_name": asset_name,
        "asset_sha256": recorded_sha,
        "download_url": "%s/%s" % (base_url.rstrip("/"), asset_name),
    }


def check_for_updates():
    try:
        manifest = fetch_release_manifest()
        if manifest["has_update"]:
            msg = "发现新版本 %s（当前 %s），可一键下载并自动重启" % (
                manifest["remote_version"], manifest["current_version"]
            )
        else:
            msg = "当前已是最新版本（%s）" % manifest["current_version"]
        return {"ok": True, "msg": msg, **manifest}
    except Exception as exc:
        return {"ok": False, "msg": str(exc)}


def _macos_agents_bound_elsewhere(app_path, home_dir=None):
    agents_dir = (Path(home_dir) if home_dir else Path.home()) / "Library/LaunchAgents"
    expected_exe = (app_path / "Contents/MacOS/ProxyGate").resolve()
    for label in ("com.zihan.proxy-gate", "com.zihan.proxygate", "com.zihan.chatgpt-proxybridge"):
        plist_path = agents_dir / (label + ".plist")
        if not plist_path.exists():
            continue
        try:
            doc = plistlib.loads(plist_path.read_bytes())
            args = doc.get("ProgramArguments") if isinstance(doc, dict) else None
            if isinstance(args, list) and args:
                candidate = Path(str(args[0]))
                if candidate.as_posix().endswith("/Contents/MacOS/ProxyGate") and candidate.exists():
                    if candidate.resolve() != expected_exe:
                        return candidate.resolve().parents[2]
        except Exception:
            continue
    return None


def resolve_install_target(is_mac=IS_MAC, is_win=IS_WIN, frozen=FROZEN, executable=None, home_dir=None):
    if os.environ.get("PROXYGATE_DATA_DIR"):
        raise ValueError("验收隔离模式下不执行应用内更新")
    if not frozen:
        raise ValueError("当前为源码运行模式，请通过 Git 更新代码")
    exe_path = Path(executable or sys.executable).resolve()
    if is_mac:
        if len(exe_path.parents) < 3 or exe_path.parents[2].suffix != ".app":
            raise ValueError("未找到标准 macOS 应用程序包路径")
        app_path = exe_path.parents[2]
        app_str = str(app_path)
        if app_str.startswith("/Volumes/") or "/AppTranslocation/" in app_str:
            raise ValueError("请先将 ProxyGate.app 移入“应用程序”文件夹后再更新")
        bound_app = _macos_agents_bound_elsewhere(app_path, home_dir=home_dir)
        if bound_app is not None:
            raise ValueError("检测到后台服务绑定在 %s，请打开该位置的主程序执行更新" % bound_app)
        if not os.access(app_path.parent, os.W_OK):
            raise ValueError("当前账户没有 %s 的写入权限，请手动下载替换" % app_path.parent)
        return app_path
    if is_win:
        if exe_path.suffix.lower() != ".exe" or not exe_path.exists():
            raise ValueError("未找到当前 Windows 可执行文件路径")
        if not os.access(exe_path.parent, os.W_OK):
            raise ValueError("当前程序目录需要更高写入权限，请移至个人目录或手动更新")
        return exe_path
    raise ValueError("当前系统暂不支持应用内自动更新")


def resolve_windows_powershell(system_root=None):
    root = Path(system_root or os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows")
    ps_path = root / "System32/WindowsPowerShell/v1.0/powershell.exe"
    if not ps_path.is_file():
        raise FileNotFoundError("未找到系统目录下的 Windows PowerShell：%s" % ps_path)
    return ps_path


def build_macos_update_script():
    return r"""#!/bin/sh
set -e
GUI_PID="$1"
STAGE_APP="$2"
TARGET_APP="$3"
BACKUP_APP="$4"
WORK_DIR="$5"
EXPECTED_VER="$6"
STATUS_FILE="$7"
UID_NUM="$(id -u)"
TARGET_EXE="$TARGET_APP/Contents/MacOS/ProxyGate"
LS="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"

i=0
while [ "$i" -lt 25 ]; do
  if ! kill -0 "$GUI_PID" 2>/dev/null; then break; fi
  sleep 0.2
  i=$((i + 1))
done
if kill -0 "$GUI_PID" 2>/dev/null; then
  kill "$GUI_PID" 2>/dev/null || true
  sleep 0.5
fi

rm -rf "$BACKUP_APP"
mv "$TARGET_APP" "$BACKUP_APP"
if ! mv "$STAGE_APP" "$TARGET_APP"; then
  mv "$BACKUP_APP" "$TARGET_APP" 2>/dev/null || true
  exit 1
fi

if [ -x "$LS" ]; then
  "$LS" -u "$BACKUP_APP" >/dev/null 2>&1 || true
  "$LS" -f "$TARGET_APP" >/dev/null 2>&1 || true
fi

agent_matches_target() {
  PLIST="$1"
  [ -f "$PLIST" ] && grep -F "$TARGET_EXE" "$PLIST" >/dev/null 2>&1
}

bootout_and_bootstrap() {
  LABEL="$1"
  PLIST="$HOME/Library/LaunchAgents/${LABEL}.plist"
  if agent_matches_target "$PLIST" && launchctl print "gui/$UID_NUM/$LABEL" >/dev/null 2>&1; then
    launchctl bootout "gui/$UID_NUM/$LABEL" >/dev/null 2>&1 || true
    # ExitTimeOut for gateway/bridge is 10s; wait up to 13s for launchd teardown.
    j=0
    while [ "$j" -lt 65 ]; do
      if ! launchctl print "gui/$UID_NUM/$LABEL" >/dev/null 2>&1; then break; fi
      sleep 0.2
      j=$((j + 1))
    done
    if launchctl print "gui/$UID_NUM/$LABEL" >/dev/null 2>&1; then
      return 2
    fi
    if ! launchctl bootstrap "gui/$UID_NUM" "$PLIST" >/dev/null 2>&1; then
      return 2
    fi
    return 0
  fi
  return 1
}

rollback() {
  pkill -f "$TARGET_EXE" >/dev/null 2>&1 || true
  sleep 0.5
  if [ -d "$BACKUP_APP" ]; then
    rm -rf "$TARGET_APP"
    mv "$BACKUP_APP" "$TARGET_APP"
    if [ -x "$LS" ]; then
      "$LS" -f "$TARGET_APP" >/dev/null 2>&1 || true
    fi
  fi
  bootout_and_bootstrap "com.zihan.proxy-gate" >/dev/null 2>&1 || true
  sleep 1
  bootout_and_bootstrap "com.zihan.chatgpt-proxybridge" >/dev/null 2>&1 || true
  bootout_and_bootstrap "com.zihan.proxygate" >/dev/null 2>&1 || true
  open -a "$TARGET_APP" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR" >/dev/null 2>&1 || true
  exit 1
}

MANAGED_ENGINE=0
RC=0
bootout_and_bootstrap "com.zihan.proxy-gate" || RC=$?
if [ "$RC" -eq 0 ]; then
  MANAGED_ENGINE=1
elif [ "$RC" -eq 2 ]; then
  rollback
else
  pkill -f "$TARGET_EXE --engine" >/dev/null 2>&1 || true
fi

sleep 1
for SVC in "com.zihan.chatgpt-proxybridge" "com.zihan.proxygate"; do
  SRC=0
  bootout_and_bootstrap "$SVC" || SRC=$?
  if [ "$SRC" -eq 2 ]; then
    rollback
  fi
done

if ! open -a "$TARGET_APP" >/dev/null 2>&1; then
  rollback
fi

gui_alive() {
  ps -ax -o command= | grep -F "$TARGET_EXE" | grep -vE ' --(engine|bridge)([[:space:]]|$)' >/dev/null 2>&1
}

HEALTHY=0
k=0
while [ "$k" -lt 30 ]; do
  if gui_alive && [ -f "$STATUS_FILE" ] && grep -E '"version"[[:space:]]*:[[:space:]]*"'"$EXPECTED_VER"'"' "$STATUS_FILE" >/dev/null 2>&1 && grep -E '"running"[[:space:]]*:[[:space:]]*true([[:space:],}]|$)' "$STATUS_FILE" >/dev/null 2>&1; then
    HEALTHY=1
    break
  fi
  sleep 0.5
  k=$((k + 1))
done

if [ "$HEALTHY" -ne 1 ]; then
  rollback
fi

rm -rf "$BACKUP_APP" "$WORK_DIR" >/dev/null 2>&1 || true
"""


def build_windows_update_script():
    return r"""param(
    [Parameter(Mandatory = $true)][string]$PlanPath
)
$ErrorActionPreference = "Stop"
$plan = [System.IO.File]::ReadAllText($PlanPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
$target = [string]$plan.target_exe
$stage = [string]$plan.stage_exe
$backup = [string]$plan.backup_exe
$workDir = [string]$plan.work_dir
$statusFile = [string]$plan.status_file
$expectedVer = [string]$plan.expected_version

function Get-TargetProcesses {
    $matched = @()
    try {
        $cim = Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -ieq $target) }
        foreach ($p in $cim) { $matched += [int]$p.ProcessId }
    } catch {
        foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
            try {
                if ($p.Path -and ($p.Path -ieq $target)) { $matched += [int]$p.Id }
            } catch {}
        }
    }
    return ($matched | Select-Object -Unique)
}

for ($i = 0; $i -lt 20; $i++) {
    $running = @(Get-TargetProcesses)
    if ($running.Count -eq 0) { break }
    Start-Sleep -Milliseconds 250
}
foreach ($procId in @(Get-TargetProcesses)) {
    Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
}

$replaced = $false
for ($attempt = 0; $attempt -lt 45; $attempt++) {
    try {
        if (Test-Path -LiteralPath $target) {
            if (Test-Path -LiteralPath $backup) {
                Remove-Item -LiteralPath $backup -Force -ErrorAction Stop
            }
            Move-Item -LiteralPath $target -Destination $backup -Force -ErrorAction Stop
        } elseif (-not (Test-Path -LiteralPath $backup)) {
            throw "Target and backup are both missing"
        }
        Move-Item -LiteralPath $stage -Destination $target -Force -ErrorAction Stop
        $replaced = $true
        break
    } catch {
        Start-Sleep -Milliseconds 300
    }
}

function Restore-Previous {
    foreach ($procId in @(Get-TargetProcesses)) {
        Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 400
    if (Test-Path -LiteralPath $backup) {
        for ($r = 0; $r -lt 20; $r++) {
            try {
                if (Test-Path -LiteralPath $target) {
                    Remove-Item -LiteralPath $target -Force -ErrorAction Stop
                }
                Move-Item -LiteralPath $backup -Destination $target -Force -ErrorAction Stop
                break
            } catch {
                Start-Sleep -Milliseconds 300
            }
        }
    }
    if (Test-Path -LiteralPath $target) {
        $env:PYINSTALLER_RESET_ENVIRONMENT = "1"
        Start-Process -FilePath $target | Out-Null
    }
    Remove-Item -LiteralPath $stage -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
}

if (-not $replaced -or -not (Test-Path -LiteralPath $target)) {
    Restore-Previous
    exit 1
}

$env:PYINSTALLER_RESET_ENVIRONMENT = "1"
$healthy = $false
try {
    $launched = Start-Process -FilePath $target -PassThru -ErrorAction Stop
    for ($check = 0; $check -lt 36; $check++) {
        Start-Sleep -Milliseconds 500
        if ($launched.HasExited -and (@(Get-TargetProcesses).Count -eq 0)) {
            break
        }
        if (Test-Path -LiteralPath $statusFile) {
            try {
                $st = [System.IO.File]::ReadAllText($statusFile, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                if (([string]$st.version -eq $expectedVer) -and ($st.running -eq $true)) {
                    $healthy = $true
                    break
                }
            } catch {}
        }
    }
} catch {
    $healthy = $false
}

if (-not $healthy) {
    Restore-Previous
    exit 1
}

Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
"""


def _verify_extracted_macos_app(app_path, expected_version):
    info_path = app_path / "Contents/Info.plist"
    if not info_path.exists():
        raise ValueError("更新包缺少 Info.plist")
    info = plistlib.loads(info_path.read_bytes())
    if info.get("CFBundleIdentifier") != "com.zihan.proxygate":
        raise ValueError("更新包应用标识不匹配")
    bundle_ver = str(info.get("CFBundleShortVersionString", "")).strip()
    if bundle_ver != expected_version:
        raise ValueError("更新包内部版本（%s）与校验清单（%s）不一致" % (bundle_ver, expected_version))
    helper_app = app_path / "Contents/Helpers/ProxyBridge.app"
    if not helper_app.exists():
        raise ValueError("更新包缺少内嵌的 ProxyBridge 组件")
    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app_path)],
                   capture_output=True, text=True, timeout=30, check=True)
    helper_meta = subprocess.run(
        ["codesign", "-dv", "--verbose=2", str(helper_app)],
        capture_output=True, text=True, timeout=15, check=True,
    )
    meta_lines = {line.strip() for line in ((helper_meta.stderr or "") + "\n" + (helper_meta.stdout or "")).splitlines() if line.strip()}
    has_dev_id = any(line.startswith("Authority=Developer ID Application:") and line.endswith("(%s)" % PROXYBRIDGE_TEAM_ID) for line in meta_lines)
    if (("Identifier=" + PROXYBRIDGE_BUNDLE_ID) not in meta_lines
            or ("TeamIdentifier=" + PROXYBRIDGE_TEAM_ID) not in meta_lines
            or not has_dev_id):
        raise ValueError("更新包内嵌的 ProxyBridge 官方签名身份不匹配")


def _stage_and_launch_macos(manifest, target_app, quit_callback):
    updates_root = DATA_DIR / "updates"
    updates_root.mkdir(parents=True, exist_ok=True)
    os.chmod(updates_root, 0o700)
    work_dir = Path(tempfile.mkdtemp(prefix="mac-update-", dir=str(updates_root)))
    stage_app = target_app.with_name(".ProxyGate-stage-%d.app" % os.getpid())
    backup_app = target_app.with_name(".ProxyGate-prev-%d.app" % os.getpid())
    try:
        archive_path = _download_verified(
            manifest["download_url"],
            work_dir / manifest["asset_name"],
            manifest["asset_sha256"],
        )
        extract_dir = work_dir / "extracted"
        extract_dir.mkdir()
        subprocess.run(["ditto", "-x", "-k", str(archive_path), str(extract_dir)],
                       capture_output=True, text=True, timeout=60, check=True)
        extracted_app = extract_dir / "ProxyGate.app"
        _verify_extracted_macos_app(extracted_app, manifest["remote_version"])
        shutil.rmtree(stage_app, ignore_errors=True)
        subprocess.run(["ditto", str(extracted_app), str(stage_app)],
                       capture_output=True, text=True, timeout=60, check=True)
        subprocess.run(["codesign", "--verify", "--deep", "--strict", str(stage_app)],
                       capture_output=True, text=True, timeout=30, check=True)

        script_path = work_dir / "apply_mac.sh"
        script_path.write_text(build_macos_update_script(), encoding="utf-8")
        os.chmod(script_path, 0o700)
        log_path = updates_root / "last-update.log"
        status_path = DATA_DIR / "status.json"
        with log_path.open("ab") as log_file:
            subprocess.Popen(
                ["/bin/sh", str(script_path), str(os.getpid()), str(stage_app),
                 str(target_app), str(backup_app), str(work_dir),
                 manifest["remote_version"], str(status_path)],
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=log_file,
                start_new_session=True,
            )
    except Exception:
        shutil.rmtree(stage_app, ignore_errors=True)
        shutil.rmtree(work_dir, ignore_errors=True)
        raise
    quit_callback()
    return {"ok": True, "restarting": True, "msg": "新版本 %s 校验通过，正在自动替换并重启…" % manifest["remote_version"]}


def _stage_and_launch_windows(manifest, target_exe, quit_callback, system_root=None):
    powershell = resolve_windows_powershell(system_root=system_root)
    updates_root = DATA_DIR / "updates"
    updates_root.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix="win-update-", dir=str(updates_root)))
    stage_exe = target_exe.with_name(".ProxyGate-stage-%d.exe" % os.getpid())
    backup_exe = target_exe.with_name(".ProxyGate-prev-%d.exe" % os.getpid())
    try:
        # Touch stage path in target directory upfront to confirm real write access before downloading.
        with stage_exe.open("wb") as probe:
            probe.write(b"")
        stage_exe.unlink(missing_ok=True)

        _download_verified(
            manifest["download_url"],
            stage_exe,
            manifest["asset_sha256"],
        )
        with stage_exe.open("rb") as f:
            if f.read(2) != b"MZ":
                raise ValueError("下载的 Windows 可执行文件头无效")

        plan_path = work_dir / "plan.json"
        atomic_json(plan_path, {
            "target_exe": str(target_exe),
            "stage_exe": str(stage_exe),
            "backup_exe": str(backup_exe),
            "work_dir": str(work_dir),
            "status_file": str(DATA_DIR / "status.json"),
            "expected_version": manifest["remote_version"],
        })
        script_path = work_dir / "apply_win.ps1"
        script_path.write_text(build_windows_update_script(), encoding="utf-8")

        # Ask running engine to release its listening socket cleanly before replacing the binary.
        if read_status():
            try:
                request("stop", timeout=3)
            except Exception:
                pass

        env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
        subprocess.Popen(
            [str(powershell), "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
             "-ExecutionPolicy", "Bypass", "-File", str(script_path), "-PlanPath", str(plan_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=0x08000208,
            env=env,
        )
    except Exception:
        stage_exe.unlink(missing_ok=True)
        shutil.rmtree(work_dir, ignore_errors=True)
        raise
    quit_callback()
    return {"ok": True, "restarting": True, "msg": "新版本 %s 校验通过，正在自动替换并重启…" % manifest["remote_version"]}


def install_update(quit_callback):
    if not _update_lock.acquire(blocking=False):
        return {"ok": False, "msg": "更新正在进行中，请稍候"}
    try:
        target = resolve_install_target()
        manifest = fetch_release_manifest()
        if not manifest["has_update"]:
            return {"ok": True, "restarting": False, "msg": "当前已是最新版本（%s）" % manifest["current_version"]}
        if IS_MAC:
            return _stage_and_launch_macos(manifest, target, quit_callback)
        if IS_WIN:
            return _stage_and_launch_windows(manifest, target, quit_callback)
        return {"ok": False, "msg": "当前系统暂不支持应用内自动更新"}
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or str(exc)).strip()[:120]
        return {"ok": False, "msg": "更新包校验失败：" + detail}
    except Exception as exc:
        return {"ok": False, "msg": str(exc)}
    finally:
        _update_lock.release()
