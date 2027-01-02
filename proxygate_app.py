"""One native GUI for the shared gateway and existing platform adapters."""
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from tray_status import path_warning, tray_presentation, selected_latency, compact_latency
from proxygate_core import VERSION, atomic_json, validate_config, valid_port
from runtime import (IS_MAC, IS_WIN, DATA_DIR, CONFIG, LOG, RESOURCE_DIR,
                     LEGACY_DIR, FileLock, ensure_data, read_status, request, run_engine,
                     spawn_engine, launch_command, bridge_app, run_bridge, restart_bridge_service, launch_disabled)
from terminal_proxy import (install_shell_hook, sync_terminal_proxy,
                            terminal_proxy_summary, uninstall_shell_hook)
from updater import check_for_updates, install_update
from traffic import get_traffic

_window = None
_tray = None
_tray_state = None
_quitting = False
_bridge_cache = (0, {})
_config_lock = threading.Lock()


def bridge_status():
    global _bridge_cache
    if not IS_MAC:
        return {"supported": False, "label": "使用本地代理地址接入"}
    if time.monotonic() - _bridge_cache[0] < 8:
        return _bridge_cache[1]
    installed = bridge_app().exists()
    result = {"supported": True, "installed": installed, "active": False, "running": False,
              "port": None, "label": "未安装应用接入组件"}
    try:
        ext = subprocess.run(["systemextensionsctl", "list"], capture_output=True, text=True, timeout=4).stdout
        result["active"] = any("com.interceptsuite.ProxyBridge.extension" in line and "[activated enabled]" in line for line in ext.splitlines())
        service = subprocess.run(["launchctl", "print", "gui/%d/com.zihan.chatgpt-proxybridge" % os.getuid()], capture_output=True, text=True, timeout=4).stdout
        result["running"] = "state = running" in service
        profile = Path.home() / ".proxy-gate/chatgpt-proxybridge.pbprofile"
        if profile.exists():
            cfg = json.loads(profile.read_text())
            result["port"] = next((p["port"] for p in cfg.get("proxyConfigs", []) if p.get("id") == "proxygate-local"), None)
        result["label"] = ("定向接入已连接" if result["active"] and result["running"] else
                           "组件已安装 · 需要启用或重连" if installed else result["label"])
    except (OSError, ValueError, subprocess.SubprocessError):
        result["label"] = "应用接入状态暂时无法读取"
    _bridge_cache = (time.monotonic(), result)
    return result


def read_config():
    return validate_config(json.loads(CONFIG.read_text(encoding="utf-8")))


def system_summary():
    if not IS_MAC:
        return "通过下方本地地址接入应用"
    try:
        out = subprocess.run(["scutil", "--proxy"], capture_output=True, text=True, timeout=3).stdout
        import re
        enabled = re.search(r"HTTPSEnable\s*:\s*1", out)
        port = re.search(r"HTTPSPort\s*:\s*(\d+)", out)
        return "系统 HTTPS 代理 · %s" % port[1] if enabled and port else "系统 HTTPS 代理未开启"
    except (OSError, subprocess.SubprocessError):
        return "系统代理状态暂时无法读取"


_CLASH_TUN_HOSTS = frozenset({"198.18.0.1", "198.18.0.1/32"})


def _is_198_18_prefix(dest):
    return dest == "198.18" or dest.startswith("198.18.") or dest.startswith("198.18/")


def classify_tun_routes(netstat_output):
    """Separate Clash Fake-IP TUN routes (198.18.0.1) from other VPN utun routes (e.g. aTrust)."""
    clash_routes = 0
    other_routes = 0
    for line in (netstat_output or "").splitlines():
        cols = line.split()
        if len(cols) < 3 or cols[0] in ("Routing", "Internet:", "Destination"):
            continue
        dest, gateway = cols[0], cols[1]
        if gateway == "198.18.0.1" or dest in _CLASH_TUN_HOSTS:
            clash_routes += 1
        elif _is_198_18_prefix(dest):
            other_routes += 1
    return clash_routes, other_routes


def format_purge_tun_message(netstat_output, sysproxy_restored=True):
    clash_left, other_left = classify_tun_routes(netstat_output)
    recovery = "DNS 与系统代理已恢复" if sysproxy_restored else "DNS 已刷新"
    extra = "（另有 %d 条其他 VPN 路由，不影响代理）" % other_left if other_left > 0 else ""
    if clash_left == 0:
        return "TUN 残余已清理干净，%s%s" % (recovery, extra)
    suffix = "；另有 %d 条其他 VPN 路由" % other_left if other_left > 0 else ""
    return "已执行清理，仍剩 %d 条 Clash TUN 路由（请先关掉 Clash TUN 开关或重启电脑%s）" % (clash_left, suffix)


def build_purge_tun_fallback_cmd():
    return (
        'pgrep -f "Mihomo Party" >/dev/null 2>&1; '
        'if [ $? -eq 1 ]; then pkill -9 -f "party.mihomo.helper" 2>/dev/null || true; fi; '
        'pgrep -x "clash-verge" >/dev/null 2>&1; '
        'if [ $? -eq 1 ]; then pkill -9 -f "clash-verge-service" 2>/dev/null || true; fi; '
        'rt_out="$(netstat -rn -f inet)" || exit 1; '
        'printf "%s\\n" "$rt_out" | awk \'NF >= 4 && $1 != "Routing" && $1 != "Internet:" && $1 != "Destination" { '
        'dest = $1; gw = $2; flags = $3; netif = $4; '
        'if (gw == "198.18.0.1" || dest == "198.18.0.1" || dest == "198.18.0.1/32") { '
        'kind = (index(flags, "H") > 0) ? "-host" : "-net"; '
        'scoped = (index(flags, "I") > 0) ? netif : "-"; print kind, dest, scoped } }\' | '
        'while read -r kind dest scoped; do '
        '[ -n "$dest" ] || continue; '
        'if [ "$scoped" != "-" ]; then '
        'route -n delete "$kind" "$dest" -ifscope "$scoped" 198.18.0.1 >/dev/null 2>&1 || '
        'route -n delete "$kind" "$dest" -ifscope "$scoped" >/dev/null 2>&1 || true; '
        'else '
        'route -n delete "$kind" "$dest" 198.18.0.1 >/dev/null 2>&1 || '
        'route -n delete "$kind" "$dest" >/dev/null 2>&1 || true; fi; done; '
        'dscacheutil -flushcache && (killall -HUP mDNSResponder 2>/dev/null || true)'
    )


class WindowsCallbacks(dict):
    """pywebview 6.2.1 registers every evaluate_js call, including bridge
    replies. Only async callbacks receive a completion that removes the ID.
    """
    def __setitem__(self, key, callback):
        if callback is not None:
            super().__setitem__(key, callback)


class Api:
    _source = None

    def getTraffic(self, period=7, day="", app="", category="", backend=""):
        try:
            report = get_traffic(DATA_DIR, period, day, app, category, backend)
            status = read_status()
            if report.get("ok"):
                report["native_metering"] = bool(not status or not status.get("running") or status.get("traffic_hostname_lookup"))
            if status and not status.get("traffic_hostname_lookup"):
                report["notice"] = "已按现有域名分类。新连接的域名补全将在网关下次启动后生效。"
                if IS_MAC and status.get("version") == "2.1.17" and "traffic_error" not in status:
                    report["notice"] = "当前按出口采样，可能漏计短连接和断开前的流量。下次网关启动后自动逐连接记录并补全可见域名。"
            if status and status.get("traffic_error"):
                report["error"] = status["traffic_error"]
            elif report["ok"] and (not status or not status.get("running")):
                report["error"] = "网关未运行，当前显示历史记录"
            elif report["ok"] and time.time() - report["updated_at"] > 120:
                report["error"] = "统计记录暂未更新"
            if report["ok"] and self._source is not None:
                try:
                    dates = report["days"]
                    report["source"] = self._source.report(dates[0]["date"], dates[-1]["date"])
                    report["codex"].update(report["source"].pop("codex", {}))
                    if not report["codex"]["error"]:
                        report["codex"]["error"] = report["source"].get("error", "")
                except Exception:
                    report["source"] = {"error": "暂时无法读取扩展汇总。"}
                    report["codex"]["error"] = report["source"]["error"]
            elif report["ok"]:
                report["codex"]["error"] = "主动远控明细需要 Mac 上的 ProxyBridge 扩展和 Codex 桌面日志。"
            return report
        except Exception:
            return {"ok": False, "error": "无法读取流量记录，请稍后重试"}

    def getStatus(self):
        cfg = read_config()
        st = read_status()
        if st is None:
            legacy = {}
            if LEGACY_DIR:
                try:
                    legacy = json.loads((LEGACY_DIR / "state.json").read_text())
                except (OSError, ValueError):
                    pass
            st = {"running": False, "picked": None, "picked_name": None, "backends": cfg["backends"],
                  "listen_port": cfg["listen_port"], "preferred_port": cfg["preferred_port"],
                  "auto_discover": cfg["auto_discover"], "terminal_proxy": cfg["terminal_proxy"],
                  "results": {}, "logs": [], "managed": False,
                  "legacy": legacy.get("picked"), "error": "当前网关尚未由统一版接管"}
        else:
            st["managed"] = True
            st["terminal_proxy"] = bool(st.get("terminal_proxy", cfg["terminal_proxy"]))
        bridge = dict(bridge_status())
        if bridge.get("running") and bridge.get("port") != cfg["listen_port"]:
            bridge["label"] = "现有应用接入指向端口 %s" % bridge.get("port")
        terminal = terminal_proxy_summary(
            DATA_DIR,
            enabled=st["terminal_proxy"],
            running=bool(st.get("running")),
            picked=st.get("picked"),
            listen_port=st.get("listen_port", cfg["listen_port"]),
            sync_error=st.get("terminal_sync_error", ""),
            synced_active=st.get("terminal_synced_active") if st.get("managed") else False,
        )
        st.update(version=VERSION, platform="macOS" if IS_MAC else "Windows", bridge=bridge,
                  terminal=terminal,
                  autostart=self.isAutostart(), system_summary=system_summary(),
                  data_dir=str(DATA_DIR), can_change_port=not (IS_MAC and bridge_status().get("running")))
        st["path_warning"] = path_warning(st)
        st.pop("forwarding", None)
        return st

    def _configure(self, fn):
        with _config_lock:
            try:
                cfg = read_config()
                fn(cfg)
                return request("configure", validate_config(cfg))
            except Exception as exc:
                return {"ok": False, "msg": str(exc)}

    def saveBackend(self, old_port, name, port):
        def edit(cfg):
            p = valid_port(port)
            name_value = str(name).strip()
            if not name_value:
                raise ValueError("请输入软件名称")
            old = int(old_port) if old_port else None
            if any(b["port"] == p and b["port"] != old for b in cfg["backends"]):
                raise ValueError("这个端口已经在列表中")
            row = next((b for b in cfg["backends"] if b["port"] == old), None)
            if row:
                row.update(name=name_value, port=p)
                if cfg["preferred_port"] == old:
                    cfg["preferred_port"] = p
            else:
                cfg["backends"].append({"name": name_value, "port": p, "enabled": True})
        return self._configure(edit)

    def toggleBackend(self, port):
        def edit(cfg):
            row = next(b for b in cfg["backends"] if b["port"] == int(port))
            row["enabled"] = not row["enabled"]
            if not row["enabled"] and cfg["preferred_port"] == row["port"]:
                cfg["preferred_port"] = None
        return self._configure(edit)

    def removeBackend(self, port):
        def edit(cfg):
            cfg["backends"] = [b for b in cfg["backends"] if b["port"] != int(port)]
            if cfg["preferred_port"] == int(port):
                cfg["preferred_port"] = None
        return self._configure(edit)

    def selectBackend(self, port):
        def edit(cfg):
            p = valid_port(port) if port else None
            if p and not any(b["port"] == p and b["enabled"] for b in cfg["backends"]):
                raise ValueError("请先将代理添加到列表并启用")
            cfg["preferred_port"] = p
        return self._configure(edit)

    def setAutoDiscover(self, value):
        return self._configure(lambda cfg: cfg.update(auto_discover=bool(value)))

    def _engine_lock_busy(self):
        try:
            lock = FileLock(DATA_DIR / "engine.lock")
            lock.close()
            return False
        except OSError:
            return True

    def setTerminalProxy(self, enabled):
        target = bool(enabled)
        with _config_lock:
            try:
                st = read_status()
                if st:
                    res = request("set_terminal_proxy", {"enabled": target})
                    if not res.get("ok"):
                        if "不支持的操作" in str(res.get("msg", "")):
                            return {"ok": False, "msg": "后台网关版本较旧，请重启网关或完成升级后再开启终端代理"}
                        return res
                    active = bool(res.get("active"))
                else:
                    if self._engine_lock_busy():
                        return {"ok": False, "msg": "后台网关正在启动，请稍后重试"}
                    cfg = read_config()
                    cfg["terminal_proxy"] = target
                    cfg = validate_config(cfg)
                    atomic_json(CONFIG, cfg)
                    active = False
                    sync_terminal_proxy(DATA_DIR, enabled=target, active=False, listen_port=cfg["listen_port"])
                hook_newly_added = False
                if target and IS_MAC and not os.environ.get("PROXYGATE_DATA_DIR"):
                    hook_err = None
                    try:
                        hook = install_shell_hook(DATA_DIR)
                        if not hook.get("ok"):
                            hook_err = hook
                        else:
                            hook_newly_added = bool(hook.get("changed"))
                    except Exception as exc:
                        hook_err = {"ok": False, "msg": str(exc)}
                    if hook_err is not None:
                        try:
                            if st:
                                request("set_terminal_proxy", {"enabled": False})
                            else:
                                cfg = read_config()
                                cfg["terminal_proxy"] = False
                                atomic_json(CONFIG, validate_config(cfg))
                                sync_terminal_proxy(DATA_DIR, enabled=False, active=False, listen_port=cfg["listen_port"])
                        except Exception:
                            pass
                        return hook_err
                if target:
                    if hook_newly_added:
                        msg = "已开启终端代理并接入 zsh（新开终端自动生效，已开终端执行 source ~/.zshrc 后生效）"
                    elif active:
                        msg = ("已开启终端代理（当前已接入终端下条命令生效）"
                               if IS_MAC else "已开启终端代理（新开终端生效）")
                    else:
                        msg = "已开启终端代理，待网关就绪后生效"
                else:
                    msg = "已关闭终端代理"
                return {"ok": True, "msg": msg, "enabled": target, "active": active}
            except Exception as exc:
                return {"ok": False, "msg": str(exc)}

    def installTerminalHook(self):
        with _config_lock:
            try:
                res = install_shell_hook(DATA_DIR)
                if not res.get("ok"):
                    return res
                if res.get("changed"):
                    res["msg"] = "已接入 zsh（新开终端自动生效，已开终端执行 source ~/.zshrc 后生效）"
                return res
            except Exception as exc:
                return {"ok": False, "msg": str(exc)}

    def uninstallTerminalHook(self):
        with _config_lock:
            try:
                st = read_status()
                cfg = read_config()
                if cfg.get("terminal_proxy"):
                    if st:
                        res = request("set_terminal_proxy", {"enabled": False})
                        if not res.get("ok"):
                            if "不支持的操作" in str(res.get("msg", "")):
                                return {"ok": False, "msg": "后台网关版本较旧，请重启网关后再移除接入"}
                            return res
                    else:
                        if self._engine_lock_busy():
                            return {"ok": False, "msg": "后台网关正在启动，请稍后重试"}
                        cfg["terminal_proxy"] = False
                        atomic_json(CONFIG, validate_config(cfg))
                        sync_terminal_proxy(DATA_DIR, enabled=False, active=False, listen_port=cfg["listen_port"])
                elif not st and not self._engine_lock_busy():
                    sync_terminal_proxy(DATA_DIR, enabled=False, active=False, listen_port=cfg["listen_port"])
                return uninstall_shell_hook()
            except Exception as exc:
                return {"ok": False, "msg": str(exc)}

    def setListenPort(self, value):
        if IS_MAC and bridge_status().get("running"):
            return {"ok": False, "msg": "当前入口与应用接入组件共用，保留现有端口"}
        return self._configure(lambda cfg: cfg.update(listen_port=valid_port(value)))

    def command(self, action):
        if action not in ("start", "stop", "refresh"):
            return {"ok": False, "msg": "不支持的操作"}
        try:
            if not read_status():
                started = spawn_engine()
                if not started["ok"]:
                    return started
            return request(action)
        except Exception as exc:
            return {"ok": False, "msg": str(exc)}

    def reconnectBridge(self):
        global _bridge_cache
        try:
            st = read_status()
            bridge = bridge_status()
            if not st or not st["running"] or not st["picked"]:
                raise ValueError("请先启动网关并确认有可用出口")
            if not bridge.get("active"):
                raise ValueError("请先在系统设置中启用既有的网络扩展")
            if bridge.get("port") != st["listen_port"]:
                raise ValueError("组件端口与网关不一致，未修改现有规则")
            restart_bridge_service()
            _bridge_cache = (0, {})
            return {"ok": True, "msg": "正在重连应用接入"}
        except Exception as exc:
            return {"ok": False, "msg": str(exc)}

    def purgeTun(self):
        try:
            if not IS_MAC:
                return {"ok": False, "msg": "仅支持 macOS 清理 TUN 路由"}
            import shlex
            purge_script = Path.home() / ".proxy-gate" / "purge_tun.sh"
            if purge_script.exists():
                shell_cmd = "/bin/bash " + shlex.quote(str(purge_script))
            else:
                shell_cmd = build_purge_tun_fallback_cmd()
            applescript = 'do shell script "%s" with administrator privileges' % (
                shell_cmd.replace("\\", "\\\\").replace('"', '\\"')
            )
            proc = subprocess.run(
                ["osascript", "-e", applescript],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout or "").strip()
                if "User canceled" in err or "-128" in err:
                    return {"ok": True, "msg": "已取消清理"}
                return {"ok": False, "msg": "清理失败：" + (err[:120] or "未获得管理员权限")}
            guard_script = Path.home() / ".proxy-gate" / "sysproxy_guard.sh"
            sysproxy_restored = False
            if guard_script.exists():
                guard_proc = subprocess.run(["/bin/bash", str(guard_script)], capture_output=True, text=True, timeout=15)
                if guard_proc.returncode != 0:
                    detail = (guard_proc.stderr or guard_proc.stdout or "").strip()[:80]
                    return {"ok": False, "msg": "TUN 已清理，但系统代理恢复脚本失败" + ("：" + detail if detail else "")}
                st = read_status()
                if st and st.get("running") and st.get("picked"):
                    proxy_proc = subprocess.run(["scutil", "--proxy"], capture_output=True, text=True, timeout=3)
                    import re
                    enabled = re.search(r"HTTPSEnable\s*:\s*1", proxy_proc.stdout or "")
                    port = re.search(r"HTTPSPort\s*:\s*(\d+)", proxy_proc.stdout or "")
                    sysproxy_restored = bool(proxy_proc.returncode == 0 and enabled and port and int(port[1]) == st["listen_port"])
                else:
                    sysproxy_restored = True
            routes_proc = subprocess.run(
                ["netstat", "-rn", "-f", "inet"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if routes_proc.returncode != 0 or not routes_proc.stdout.strip():
                return {"ok": False, "msg": "清理已执行，但无法读取路由表核验残留状态"}
            return {"ok": True, "msg": format_purge_tun_message(routes_proc.stdout, sysproxy_restored=sysproxy_restored)}
        except Exception as exc:
            return {"ok": False, "msg": str(exc)}

    def isAutostart(self):
        try:
            if IS_WIN:
                import winreg
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
                    return bool(winreg.QueryValueEx(key, "ProxyGate")[0])
            path = Path.home() / "Library/LaunchAgents/com.zihan.proxygate.plist"
            if not path.exists():
                return False
            out = subprocess.run(["launchctl", "print-disabled", "gui/%d" % os.getuid()], capture_output=True, text=True, timeout=3).stdout
            return not launch_disabled(out, "com.zihan.proxygate")
        except (OSError, subprocess.SubprocessError):
            return False

    def setAutostart(self, enabled):
        try:
            if IS_WIN:
                import winreg
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
                    if enabled:
                        winreg.SetValueEx(key, "ProxyGate", 0, winreg.REG_SZ, subprocess.list2cmdline(launch_command() + ["--background"]))
                    else:
                        try:
                            winreg.DeleteValue(key, "ProxyGate")
                        except FileNotFoundError:
                            pass
            else:
                if os.environ.get("PROXYGATE_DATA_DIR"):
                    raise ValueError("验收模式不修改登录设置")
                path = Path.home() / "Library/LaunchAgents/com.zihan.proxygate.plist"
                if not path.exists():
                    raise ValueError("请先将统一版安装到应用程序")
                for label in ["com.zihan.proxygate", "com.zihan.proxy-gate"]:
                    proc = subprocess.run(["launchctl", "enable" if enabled else "disable", "gui/%d/%s" % (os.getuid(), label)], capture_output=True, timeout=5)
                    if proc.returncode:
                        raise ValueError("登录设置更新失败")
            return {"ok": True, "msg": "已开启开机运行" if enabled else "已关闭开机运行"}
        except Exception as exc:
            return {"ok": False, "msg": str(exc)}

    def exportConfig(self):
        try:
            import webview
            result = _window.create_file_dialog(webview.FileDialog.SAVE, save_filename="ProxyGate.json", file_types=("JSON (*.json)",))
            if not result:
                return {"ok": True, "msg": "已取消"}
            atomic_json(result[0], read_config())
            return {"ok": True, "msg": "配置已导出"}
        except Exception as exc:
            return {"ok": False, "msg": str(exc)}

    def importConfig(self):
        try:
            import webview
            result = _window.create_file_dialog(webview.FileDialog.OPEN, allow_multiple=False, file_types=("JSON (*.json)",))
            if not result:
                return {"ok": True, "msg": "已取消"}
            cfg = validate_config(json.loads(Path(result[0]).read_text(encoding="utf-8")))
            # Port, compatibility, terminal hook and login settings belong to this machine.
            with _config_lock:
                current = read_config()
                cfg["listen_port"], cfg["shadow_port"] = current["listen_port"], current["shadow_port"]
                cfg["terminal_proxy"] = current["terminal_proxy"]
                return request("configure", validate_config(cfg))
        except Exception as exc:
            return {"ok": False, "msg": str(exc)}

    def openData(self):
        if IS_MAC:
            subprocess.Popen(["open", str(DATA_DIR)])
        else:
            os.startfile(DATA_DIR)
        return {"ok": True}

    def checkUpdate(self):
        return check_for_updates()

    def applyUpdate(self):
        return install_update(self.quitApp)

    def quitApp(self):
        global _quitting
        _quitting = True
        # Only the GUI process exits; the separately managed gateway keeps forwarding.
        # Let WinForms dispose WebView2 and unwind the tray message loop.
        threading.Timer(.3, _window.destroy if IS_WIN else lambda: os._exit(0)).start()
        return {"ok": True}


def bind_windows_visibility():
    # WinForms Hide() does not reliably trigger WebView2 visibilitychange.
    # This runs on the UI thread, so never block on evaluate_js here.
    form = _window.native
    view = form.browser.webview

    def sync_visibility(sender, event):
        if not _quitting and view.CoreWebView2 is not None:
            view.ExecuteScriptAsync("window.setManagerVisible?.(%s)" % json.dumps(bool(form.Visible)))

    form.VisibleChanged += sync_visibility
    view.NavigationCompleted += sync_visibility


def show_window(*args):
    if _window:
        _window.show()
        _window.restore()
        if IS_MAC:
            import AppKit
            from PyObjCTools import AppHelper
            def activate_mac():
                app = AppKit.NSApplication.sharedApplication()
                app.unhide_(None)
                if hasattr(app, "activate"):
                    app.activate()
            AppHelper.callAfter(activate_mac)


def safe_spawn_engine(spawn_fn=spawn_engine, log_path=None):
    try:
        return spawn_fn()
    except Exception as exc:
        target = LOG if log_path is None else Path(log_path)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("a", encoding="utf-8") as log:
                log.write("后台拉起网关失败：%s\n" % exc)
        except Exception:
            pass
        return {"ok": False, "msg": str(exc)}


def watch_tray(update, on_status=None):
    previous = None
    previous_terminal = None
    while not _quitting:
        try:
            status = read_status()
            state = (*tray_presentation(status), selected_latency(status))
        except (OSError, ValueError, subprocess.SubprocessError):
            status = None
            state = (*tray_presentation(None), None)
        if state != previous:
            update(*state)
            previous = state
        if on_status is not None:
            try:
                enabled = bool(status.get("terminal_proxy")) if status is not None else bool(read_config().get("terminal_proxy"))
            except (OSError, ValueError):
                enabled = False
            active = bool(enabled and status and status.get("running") and status.get("picked")
                          and not status.get("terminal_sync_error"))
            terminal_state = (enabled, active)
            if terminal_state != previous_terminal:
                on_status(*terminal_state)
                previous_terminal = terminal_state
        time.sleep(1)


def collect_native_smoke(api, report):
    """Exercise real WebView controls only in an explicitly isolated CI run."""
    try:
        if not _window.events.loaded.wait(30):
            raise TimeoutError("Native WebView did not load")
        def wait_js(expression, timeout=40):
            deadline=time.monotonic()+timeout
            while time.monotonic()<deadline:
                value=_window.evaluate_js(expression)
                if value:return value
                time.sleep(.2)
            raise TimeoutError("Native GUI state did not settle: " + expression)
        wait_js("document.getElementById('exit').textContent === 'Smoke proxy'")
        wait_js("document.querySelector('#rows [data-service=openai][data-state=ok]') && "
                "document.querySelector('#rows [data-service=google][data-state=ok]') && "
                "document.querySelector('#exit-services [data-service=openai][data-state=ok]') && "
                "document.querySelector('#exit-services [data-service=google][data-state=ok]')")
        wait_js("typeof trafficView !== 'undefined' && !!window.pywebview.api.getTraffic")
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            traffic = api.getTraffic()
            if any(d["name"] == "proxygate.smoke" and d["up"] and d["down"]
                   for d in traffic.get("destinations", [])):
                break
            time.sleep(.2)
        else:
            raise AssertionError("Isolated forward was not counted")
        _window.run_js("document.getElementById('nav-traffic').click(); trafficView.load(true)")
        wait_js("document.getElementById('traffic-content').dataset.loaded === 'true'")
        _window.run_js("document.querySelector('[data-dimension=destinations]').click()")
        wait_js("document.getElementById('traffic-rows').textContent.includes('proxygate.smoke')")
        wait_js("document.getElementById('traffic-coverage').textContent.includes('有域名')")
        _window.run_js("document.querySelector('[data-dimension=categories]').click()")
        wait_js("!!document.querySelector('#traffic-rows button[data-category=\"其他网站\"]')")
        _window.run_js("document.querySelector('#traffic-rows button[data-category=\"其他网站\"]').click(); trafficView.load(true)")
        wait_js("document.getElementById('traffic-content').dataset.loaded === 'true' && "
                "document.getElementById('traffic-clear').textContent.includes('其他网站') && "
                "document.getElementById('traffic-rows').textContent.includes('proxygate.smoke')")
        _window.run_js("document.querySelector('[data-period=\"1\"]').click(); trafficView.load(true)")
        wait_js("document.querySelectorAll('#traffic-chart [data-slot]').length === 24")
        _window.run_js("document.getElementById('traffic-codex-button').click()")
        wait_js("document.getElementById('traffic-codex').offsetWidth > 0 && "
                "document.getElementById('traffic-codex-breakdown').textContent.includes('被控后台') && "
                "document.getElementById('traffic-codex-remote').textContent === '—'")
        _window.run_js("document.getElementById('traffic-overview-button').click()")
        wait_js("document.getElementById('traffic-content').offsetWidth > 0")
        _window.run_js("document.getElementById('nav-proxies').click()")
        assert _window.evaluate_js("document.title") == "ProxyGate"
        assert _window.evaluate_js("document.getElementById('version') === null")
        assert _window.evaluate_js("Boolean(document.getElementById('check-update')) && "
                                   "Boolean(document.getElementById('apply-update')) && "
                                   "Boolean(document.getElementById('toggle-terminal')) && "
                                   "Boolean(document.getElementById('terminal-proxy')) && "
                                   "typeof window.pywebview.api.setTerminalProxy === 'function' && "
                                   "typeof window.pywebview.api.checkUpdate === 'function' && "
                                   "typeof window.pywebview.api.applyUpdate === 'function'")
        wait_js("Boolean(document.querySelector('[data-action=select]:not(:disabled)'))")
        _window.evaluate_js("document.getElementById('toggle-terminal').click()")
        wait_js("document.getElementById('toggle-terminal').classList.contains('active') && !document.getElementById('toggle-terminal').disabled")
        assert (DATA_DIR / "terminal-proxy.sh").exists() if IS_MAC else True
        _window.evaluate_js("document.getElementById('toggle-terminal').click()")
        wait_js("!document.getElementById('toggle-terminal').classList.contains('active') && !document.getElementById('toggle-terminal').disabled")
        if IS_MAC:
            disabled_script = (DATA_DIR / "terminal-proxy.sh").read_text(encoding="utf-8")
            assert 'unset "$_pg_k"' in disabled_script and "typeset -gx" not in disabled_script
        _window.evaluate_js("document.querySelector('[data-action=select]:not(:disabled)').click()")
        wait_js("document.getElementById('mode').textContent.startsWith('手动优先')")
        _window.evaluate_js("document.getElementById('auto').click()")
        wait_js("document.getElementById('mode').textContent === '自动选择'")
        transitions = []
        def wait_tray(color, http_status=None):
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                state = _tray_state
                if state and state["color"] == color and (http_status is None or str(http_status) in state["title"]):
                    assert state.get("icon_matches_expected", state["icon_matches_asset"]), state
                    assert not state.get("template", False), state
                    if IS_MAC:
                        assert state["native_image"] == "ProxyGate-" + color, state
                    transitions.append(dict(state))
                    return
                time.sleep(.1)
            raise TimeoutError("Native tray did not become " + color)
        wait_tray("green")
        _window.hide()
        if IS_WIN:
            wait_js("managerVisible === false && !polling")
            _window.run_js("window.statusReads=0; const originalRead=readStatus; "
                           "readStatus=()=>{window.statusReads++;return originalRead()}")
            time.sleep(3.5)
            assert _window.evaluate_js("window.statusReads") == 0, "Hidden status polling"
            show_window()
            wait_js("managerVisible && !document.hidden && window.statusReads > 0 && !polling")
            _window.destroy()  # Closing the manager should hide it to the tray.
            wait_js("managerVisible === false && !polling")
            reads = _window.evaluate_js("window.statusReads")
            time.sleep(3.5)
            assert _window.evaluate_js("window.statusReads") == reads, "Polling after close"
            _window.run_js("readStatus=originalRead; window.batchDone=false; "
                           "(async()=>{for(let i=0;i<20;i++) {"
                           "if(!(await readStatus()).managed)throw Error('Missing gateway')"
                           "}window.batchDone=true})().catch(e=>window.batchDone=String(e))")
            assert wait_js("window.batchDone") is True
            assert not _window._callbacks, "WebView2 retained completed bridge calls"
        if IS_MAC:
            wait_js("document.hidden && Boolean(macStatusReader())")
            assert _window.evaluate_js("!document.getElementById('tun-row').classList.contains('hidden') && "
                                       "typeof document.getElementById('purge-tun').onclick === 'function' && "
                                       "typeof window.pywebview.api.purgeTun === 'function'")
            _window.run_js("window.hiddenStatusReads=0; const readNormally=readStatus; "
                           "readStatus=()=>{window.hiddenStatusReads++;return readNormally()}")
            time.sleep(3.5)
            assert _window.evaluate_js("window.hiddenStatusReads") == 0
            _window.run_js("readStatus=readNormally; const previousApiRead=window.pywebview.api.getStatus; "
                           "window.pywebview.api.getStatus=()=>{throw Error('unexpected legacy status call')}; "
                           "readStatus().then(s=>window.nativeStatusVerified=s.managed && s.running)")
            wait_js("window.nativeStatusVerified === true")
            _window.run_js("window.pywebview.api.getStatus=previousApiRead")

        latency_samples = []
        def wait_latency(minimum=0):
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                current = selected_latency(read_status())
                state = _tray_state
                if current is not None and current >= minimum and state and state.get("latency_ms") == current:
                    expected = compact_latency(current)
                    assert state["latency_text"] == expected, state
                    assert "HTTPS %d ms" % current in state["title"], state
                    if IS_WIN:
                        assert state["native_icon_handle_present"] and not state["icon_matches_asset"], state
                    else:
                        assert state["vertical_layout"] and state["image_position"] == 1, state
                        assert state["layout_width"] <= 32 and state["main_thread"], state
                        assert state["image_height"] == 22 and state["pixel_height"] >= 44, state
                        assert state["font_size"] >= 9.5 and not state["button_title"], state
                    sample = {"latency_ms": current, "native_text": state["latency_text"]}
                    if IS_MAC:
                        sample.update({key: state[key] for key in ("vertical_layout", "layout_width", "font_size", "image_height", "pixel_height")})
                    latency_samples.append(sample)
                    return
                time.sleep(.1)
            raise TimeoutError("Native tray latency did not update")
        wait_latency()
        response_delay = DATA_DIR / "smoke-delay-ms"
        response_delay.write_text("1200", encoding="ascii")
        assert api.command("refresh")["ok"]
        wait_latency(1100)
        assert latency_samples[0]["latency_ms"] != latency_samples[1]["latency_ms"], latency_samples
        response_delay.write_text("0", encoding="ascii")
        assert api.command("refresh")["ok"]
        assert api.command("stop")["ok"]
        wait_tray("gray")
        assert _tray_state["latency_ms"] is None and not _tray_state["latency_text"], _tray_state
        assert api.command("start")["ok"]
        wait_tray("green")
        response_code = DATA_DIR / "smoke-http-status"
        google_code = DATA_DIR / "smoke-google-http-status"
        google_region = DATA_DIR / "smoke-google-region"
        # Observe region-blocked Gemini (HK): OpenAI passes while Gemini fails -> amber tray + checkmark/cross pills with HK tag.
        google_region.write_text("Hong Kong", encoding="utf-8")
        assert api.command("refresh")["ok"]
        wait_tray("amber")
        assert "Gemini 不支持 HK" in _tray_state["title"], _tray_state
        _window.evaluate_js("render(%s)" % json.dumps(api.getStatus(), ensure_ascii=False))
        assert _window.evaluate_js("Boolean(document.querySelector('#rows [data-service=openai][data-state=ok]')) && "
                                   "Boolean(document.querySelector('#rows [data-service=google][data-state=fail]')) && "
                                   "document.querySelector('#rows [data-service=google]').textContent.includes('HK')")
        google_region.write_text("Chiyoda City, Tokyo, Japan", encoding="utf-8")
        assert api.command("refresh")["ok"]
        wait_tray("green")
        # Observe a real failed probe on both targets while keeping the previously verified route.
        response_code.write_text("403", encoding="ascii")
        google_code.write_text("403", encoding="ascii")
        refresh_result = []
        worker = threading.Thread(target=lambda: refresh_result.append(api.command("refresh")))
        worker.start()
        wait_tray("amber")
        assert "待复核" in _tray_state["title"], _tray_state
        assert _tray_state["latency_ms"] is None and not _tray_state["latency_text"], _tray_state
        pending = read_status()
        assert pending["picked"] and pending["confirmation"], pending
        assert not pending["results"]["Smoke proxy:%d" % pending["picked"]]["reachable"]
        _window.evaluate_js("render(%s)" % json.dumps(api.getStatus(), ensure_ascii=False))
        assert _window.evaluate_js("document.getElementById('live').textContent.includes('探测复核中')")
        import http.client
        connection = http.client.HTTPConnection("127.0.0.1", pending["listen_port"], timeout=3)
        try:
            connection.request("GET", "http://proxygate.smoke/pending")
            assert connection.getresponse().read() == b"proxygate-smoke-ok"
        finally:
            connection.close()
        response_code.write_text("401", encoding="ascii")
        google_code.write_text("200", encoding="ascii")
        worker.join(20)
        assert not worker.is_alive() and refresh_result[0]["ok"], refresh_result
        wait_tray("green")
        assert not any("暂无可用代理" in line for line in read_status()["logs"]), read_status()["logs"]
        for oa_c, gg_c, color, expect_code in [
            (403, 403, "red", None),
            (429, 200, "amber", 429),
            (503, 200, "amber", 503),
            (401, 200, "green", None),
        ]:
            response_code.write_text(str(oa_c), encoding="ascii")
            google_code.write_text(str(gg_c), encoding="ascii")
            assert api.command("refresh")["ok"]
            wait_tray(color, expect_code)
            if expect_code is not None:
                assert str(expect_code) in _tray_state["title"], _tray_state
        result={"ok":True,"title":"ProxyGate","no_visible_version":True,
                "manual_selection":True,"automatic_selection":True,"native_webview_loaded":True,
                "traffic_breakdown":True, "traffic_hourly":True,
                "tray_transitions":transitions,"tray_updates_while_window_hidden":True,
                "transient_failure_retains_route":True,"pending_status_is_amber":True,
                "pending_route_forwards_requests":True,
                "latency_updates_while_hidden":True,"latency_samples":latency_samples,
                "stopped_or_pending_latency_cleared":True,
                "confirmed_failure_is_red":True,"failure_and_recovery_logged":True}
        if IS_WIN:
            result.update(hidden_polling_paused=True, polling_resumed=True, retained_callbacks=len(_window._callbacks))
        logs = read_status()["logs"]
        assert any("连续 3 次失败" in line and "403" in line for line in logs), logs
        assert any("探测恢复" in line for line in logs), logs
        try:
            # Full-desktop screenshots are restricted to ephemeral GitHub runners.
            if os.environ.get("GITHUB_ACTIONS") == "true":
                show_window()
                from PIL import ImageGrab
                ImageGrab.grab().save(report.with_suffix('.png'))
        except Exception as exc:
            result["screenshot_note"]=str(exc)
        atomic_json(report,result)
    except Exception as exc:
        import traceback
        atomic_json(report,{"ok":False,"error":str(exc),"traceback":traceback.format_exc()})
    finally:
        api.quitApp()


def main():
    ensure_data()
    if "--engine" in sys.argv:
        return run_engine()
    if "--bridge" in sys.argv:
        return run_bridge()
    smoke_report=None
    if "--smoke-report" in sys.argv:
        if not os.environ.get("PROXYGATE_DATA_DIR"):
            raise ValueError("Smoke tests require isolated user data")
        smoke_report=Path(sys.argv[sys.argv.index("--smoke-report")+1]).resolve()
        if not smoke_report.is_relative_to(DATA_DIR.resolve()):
            raise ValueError("Smoke report must remain inside isolated data")
    global _window, _quitting
    try:
        gui_lock = FileLock(DATA_DIR / "gui.lock")
    except OSError:
        atomic_json(DATA_DIR / "show.request", {"at": time.time()})
        return 0
    import webview
    api = Api()
    _window = webview.create_window("ProxyGate", str(RESOURCE_DIR / "web/index.html"), js_api=api,
                                    width=1080, height=780, min_size=(780, 600), background_color="#f1f2f5",
                                    hidden="--background" in sys.argv)
    if IS_WIN:
        _window._callbacks = WindowsCallbacks()
        _window.events.before_show += bind_windows_visibility
    if IS_MAC:
        from mac_status import install_status_reader
        _window.events.before_show += lambda: install_status_reader(_window, api.getStatus, api.getTraffic)
    tray_ready = threading.Event()

    def closing():
        if not _quitting and tray_ready.is_set():
            _window.hide()
            return False
        return True
    _window.events.closing += closing

    def background():
        if IS_MAC and LEGACY_DIR and (LEGACY_DIR / "chatgpt-proxybridge.pbprofile").exists():
            from traffic_source import SourceComparison
            api._source = SourceComparison(DATA_DIR, Path.home() / "Library/Logs/com.openai.codex")
            threading.Thread(target=api._source.run, name="source-comparison", daemon=True).start()
        if IS_MAC and LEGACY_DIR:
            from traffic_transition import run as sample_until_restart
            threading.Thread(target=sample_until_restart, args=(DATA_DIR, read_status),
                             name="meter-until-restart", daemon=True).start()

        def watch_reopen():
            while not _quitting:
                marker = DATA_DIR / "show.request"
                if marker.exists():
                    marker.unlink(missing_ok=True)
                    show_window()
                time.sleep(.4)
        threading.Thread(target=watch_reopen, daemon=True).start()
        if IS_MAC:
            import AppKit
            import objc
            from Foundation import NSObject, NSThread
            from PyObjCTools import AppHelper
            class TrayHandler(NSObject):
                def show_(self, sender):
                    show_window()
                def toggleTerminalProxy_(self, sender):
                    def run():
                        try:
                            cur = bool(read_config().get("terminal_proxy", False))
                            api.setTerminalProxy(not cur)
                        except Exception:
                            pass
                    threading.Thread(target=run, daemon=True).start()
                def quit_(self, sender):
                    api.quitApp()

                def observeValueForKeyPath_ofObject_change_context_(self, key, obj, change, context):
                    if str(key) == "effectiveAppearance":
                        AppHelper.callAfter(self.redraw_status)
            def create_tray():
                global _tray
                from webview.platforms.cocoa import BrowserView
                class UnifiedAppDelegate(BrowserView.AppDelegate):
                    def applicationShouldHandleReopen_hasVisibleWindows_(self, application, visible):
                        show_window()
                        return True

                    def applicationShouldTerminate_(self, application):
                        threading.Timer(.15, lambda: os._exit(0)).start()
                        return True

                delegate = UnifiedAppDelegate.alloc().init()
                AppKit.NSApplication.sharedApplication().setDelegate_(delegate)
                handler = TrayHandler.alloc().init()
                from tray_mac import CompactStatusIcon, STATUS_SIZE
                item = AppKit.NSStatusBar.systemStatusBar().statusItemWithLength_(STATUS_SIZE[0])
                renderer = CompactStatusIcon(RESOURCE_DIR)
                latest = [None]
                def apply_status(color, title, latency):
                    global _tray_state
                    button = item.button()
                    latest[0] = (color, title, latency)
                    with objc.autorelease_pool():
                        metadata = renderer.apply(button, color, latency)
                        if button.toolTip() != title:
                            button.setToolTip_(title)
                    _tray_state = {"color": color, "title": str(button.toolTip()),
                                   "latency_ms": latency, "item_width": float(item.length()),
                                   "main_thread": bool(NSThread.isMainThread()),
                                   **metadata}
                status = read_status()
                apply_status(*tray_presentation(status), selected_latency(status))
                handler.redraw_status = lambda: apply_status(*latest[0])
                item.button().addObserver_forKeyPath_options_context_(handler, "effectiveAppearance", 0, None)
                menu = AppKit.NSMenu.alloc().initWithTitle_("ProxyGate")
                open_entry = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_("打开代理管理", "show:", "")
                open_entry.setTarget_(handler); menu.addItem_(open_entry)
                term_entry = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_("终端代理", "toggleTerminalProxy:", "")
                term_entry.setTarget_(handler); menu.addItem_(term_entry)
                menu.addItem_(AppKit.NSMenuItem.separatorItem())
                quit_entry = AppKit.NSMenuItem.alloc().initWithTitle_action_keyEquivalent_("退出界面（代理继续运行）", "quit:", "")
                quit_entry.setTarget_(handler); menu.addItem_(quit_entry)
                def apply_terminal_menu(enabled, active):
                    with objc.autorelease_pool():
                        term_entry.setState_(AppKit.NSControlStateValueOn if enabled else AppKit.NSControlStateValueOff)
                        term_entry.setTitle_("终端代理（已生效）" if active else ("终端代理（待就绪）" if enabled else "终端代理"))
                init_enabled = bool(status.get("terminal_proxy")) if status else bool(read_config().get("terminal_proxy"))
                init_active = bool(init_enabled and status and status.get("running") and status.get("picked")
                                   and not status.get("terminal_sync_error"))
                apply_terminal_menu(init_enabled, init_active)
                item.setMenu_(menu)
                _tray = (item, handler, delegate)
                tray_ready.set()
                threading.Thread(
                    target=watch_tray,
                    args=(
                        lambda color, title, latency: AppHelper.callAfter(apply_status, color, title, latency),
                        lambda enabled, active: AppHelper.callAfter(apply_terminal_menu, enabled, active),
                    ),
                    daemon=True,
                ).start()
            _window.events.shown.wait(10)
            AppHelper.callAfter(create_tray)
            # A manager-only upgrade must never kickstart a live relay, even
            # when its status heartbeat temporarily falls behind.
            if "--attach-only" not in sys.argv:
                safe_spawn_engine()
            if smoke_report:
                threading.Thread(target=collect_native_smoke,args=(api,smoke_report),daemon=True).start()
        else:
            safe_spawn_engine()
            if smoke_report:
                threading.Thread(target=collect_native_smoke,args=(api,smoke_report),daemon=True).start()
            import pystray
            from PIL import Image
            from tray_windows import TrayImages
            images = {}
            for color in ("green", "red", "amber", "gray"):
                with Image.open(RESOURCE_DIR / ("assets/tray-%s.png" % color)) as asset:
                    images[color] = asset.convert("RGBA")
            term_state = [bool(read_config().get("terminal_proxy", False)), False]
            def toggle_win_terminal(*args):
                def run():
                    try:
                        cur = bool(read_config().get("terminal_proxy", False))
                        res = api.setTerminalProxy(not cur)
                        if res.get("ok"):
                            term_state[0] = bool(res.get("enabled"))
                            term_state[1] = bool(res.get("active"))
                    except Exception:
                        pass
                threading.Thread(target=run, daemon=True).start()
            tray = pystray.Icon("ProxyGate", images["gray"], "ProxyGate · 正在读取状态",
                                 menu=pystray.Menu(pystray.MenuItem("打开代理管理", show_window, default=True),
                                                   pystray.MenuItem("终端代理", toggle_win_terminal, checked=lambda item: term_state[0]),
                                                   pystray.MenuItem("退出界面（代理继续运行）", lambda *args: api.quitApp())))
            def ready(icon):
                icon.visible = True
                tray_ready.set()
                renderer = TrayImages(images)
                def apply_status(color, title, latency):
                    global _tray_state
                    image = renderer.apply(icon, color, latency)
                    icon.title = title
                    _tray_state = {"color": color, "title": icon.title,
                                   "latency_ms": latency, "latency_text": compact_latency(latency),
                                   "native_icon_handle_present": bool(getattr(icon, "_icon_handle", None)),
                                   "icon_matches_expected": icon.icon is image,
                                   "icon_matches_asset": icon.icon is images[color]}
                def apply_terminal_menu(enabled, active):
                    # Avoid cross-thread icon.update_menu() on pystray Win32 while a menu may be opening.
                    term_state[0], term_state[1] = enabled, active
                try:
                    watch_tray(apply_status, on_status=apply_terminal_menu)
                finally:
                    # Stop the same icon that owns this Win32 message loop,
                    # including when the window closed before tray startup.
                    icon.stop()
                    renderer.close()
            tray.run(ready)
    webview.start(background, debug=False)
    _quitting = True
    gui_lock.close()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        ensure_data()
        with LOG.open("a", encoding="utf-8") as log:
            log.write("启动失败：%s\n" % exc)
        raise
