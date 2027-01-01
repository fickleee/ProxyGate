import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import proxygate_app as app
import terminal_proxy as tp
from proxygate_core import Gateway, atomic_json, validate_config


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class TerminalProxyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_validate_config_defaults_terminal_proxy_false(self):
        cfg = validate_config({"listen_port": 7890, "backends": []})
        self.assertIs(cfg["terminal_proxy"], False)
        cfg2 = validate_config({"listen_port": 7890, "terminal_proxy": True, "backends": []})
        self.assertIs(cfg2["terminal_proxy"], True)

    def test_parse_macos_exceptions_sanitizes_wildcards_and_injections(self):
        sample = """<dictionary> {
  ExceptionsList : <array> {
    0 : localhost
    1 : <local>
    2 : *.example.edu.cn
    3 : *.cn
    4 : bad;rm -rf /
    5 : $(whoami).test
    6 : foo*bar.com
    7 : 192.168.0.0/16
    8 : internal.corp
  }
  HTTPEnable : 1
}"""
        parsed = tp.parse_macos_exceptions(sample)
        self.assertEqual(parsed, ("localhost", ".example.edu.cn", ".cn", "192.168.0.0/16", "internal.corp"))
        no_proxy = tp.build_no_proxy(parsed)
        self.assertIn(".example.edu.cn", no_proxy)
        self.assertIn(".cn", no_proxy)
        self.assertNotIn("rm", no_proxy)
        self.assertNotIn("whoami", no_proxy)
        self.assertNotIn("*", no_proxy)
        self.assertEqual(no_proxy.split(",").count("localhost"), 1)

    def test_sync_posix_writes_only_on_change_and_unsets_instead_of_deleting(self):
        with patch.object(tp, "IS_WIN", False), patch.object(tp, "IS_MAC", True):
            script = tp.env_script_path(self.root)
            self.assertFalse(tp.sync_terminal_proxy(self.root, enabled=False, active=False, listen_port=7890, extra_no_proxy=()))
            self.assertFalse(script.exists())

            self.assertTrue(tp.sync_terminal_proxy(self.root, enabled=True, active=True, listen_port=7890, extra_no_proxy=(".cn",), engine_pid=os.getpid()))
            self.assertTrue(script.exists())
            text = script.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("# pg-rev: "))
            self.assertIn('typeset -gx "$_pg_k=http://127.0.0.1:7890"', text)
            self.assertIn(".cn", text)
            ino_before = script.stat().st_ino

            self.assertFalse(tp.sync_terminal_proxy(self.root, enabled=True, active=True, listen_port=7890, extra_no_proxy=(".cn",), engine_pid=os.getpid()))
            self.assertEqual(script.stat().st_ino, ino_before)

            self.assertTrue(tp.sync_terminal_proxy(self.root, enabled=True, active=False, listen_port=7890, extra_no_proxy=()))
            self.assertTrue(script.exists())
            unset_text = script.read_text(encoding="utf-8")
            self.assertIn('unset "$_pg_k"', unset_text)
            self.assertNotIn("typeset -gx", unset_text)

    def test_shell_hook_preserves_symlink_respects_zdotdir_and_handles_non_utf8(self):
        dotfiles = self.root / "dotfiles"
        dotfiles.mkdir()
        real_rc = dotfiles / "zshrc"
        real_rc.write_text("export FOO=bar\n", encoding="utf-8")
        link_rc = self.root / ".zshrc"
        link_rc.symlink_to(real_rc)

        res1 = tp.install_shell_hook(self.root, rc_path=link_rc)
        self.assertTrue(res1["ok"] and res1["installed"] and res1["changed"])
        self.assertTrue(link_rc.is_symlink())
        self.assertEqual(link_rc.resolve(), real_rc.resolve())
        self.assertIn(tp.HOOK_START, real_rc.read_text(encoding="utf-8"))

        # Idempotent second install does not rewrite target.
        ino = real_rc.stat().st_ino
        res2 = tp.install_shell_hook(self.root, rc_path=link_rc)
        self.assertTrue(res2["ok"] and res2["installed"] and not res2["changed"])
        self.assertEqual(real_rc.stat().st_ino, ino)

        # Clean uninstall preserves symlink and original text.
        res3 = tp.uninstall_shell_hook(rc_path=link_rc)
        self.assertTrue(res3["ok"] and not res3["installed"] and res3["changed"])
        self.assertTrue(link_rc.is_symlink())
        self.assertEqual(real_rc.read_text(encoding="utf-8"), "export FOO=bar\n")

        # ZDOTDIR is respected when present.
        with patch.dict(os.environ, {"ZDOTDIR": str(dotfiles)}):
            self.assertEqual(tp.default_rc_path(), dotfiles / ".zshrc")

        # Non-UTF-8 rc file never crashes status check and refuses destructive edit.
        bad_rc = self.root / "bad.zshrc"
        bad_rc.write_bytes(b"export A=1\n\xff\xfe\n")
        self.assertFalse(tp.is_shell_hook_installed(rc_path=bad_rc))
        bad_res = tp.install_shell_hook(self.root, rc_path=bad_rc)
        self.assertFalse(bad_res["ok"])

    def test_isolated_mode_refuses_to_touch_real_zshrc(self):
        with patch.dict(os.environ, {"PROXYGATE_DATA_DIR": str(self.root)}), \
             patch.object(tp, "IS_MAC", True), \
             patch.object(tp, "default_rc_path", side_effect=AssertionError("must not access real zshrc")):
            res = tp.install_shell_hook(self.root)
            self.assertTrue(res["ok"] and not res["changed"])
            res2 = tp.uninstall_shell_hook()
            self.assertTrue(res2["ok"] and not res2["changed"])

    def test_gateway_syncs_terminal_proxy_on_start_stop_and_reports_sync_errors(self):
        cfg = {
            "listen_port": free_port(),
            "auto_discover": False,
            "shadow_port": None,
            "terminal_proxy": True,
            "backends": [{"name": "A", "port": free_port(), "enabled": True}],
        }
        atomic_json(self.root / "config.json", cfg)
        gate = Gateway(self.root / "config.json", self.root / "state.json", self.root / "log")
        gate.check_backend = lambda p: (99900, True, 100.0, "可达", 401)

        with patch.object(tp, "IS_WIN", False), patch.object(tp, "IS_MAC", True), \
             patch.object(tp, "read_macos_exceptions", return_value=()):
            try:
                ok, _ = gate.start()
                self.assertTrue(ok)
                script = tp.env_script_path(self.root)
                self.assertTrue(script.exists())
                self.assertIn("http://127.0.0.1:%d" % cfg["listen_port"], script.read_text(encoding="utf-8"))
                st = gate.status()
                self.assertTrue(st["terminal_synced_active"])
                self.assertEqual(st["terminal_sync_error"], "")
            finally:
                gate.stop()
            self.assertIn('unset "$_pg_k"', script.read_text(encoding="utf-8"))
            self.assertFalse(gate.status()["terminal_synced_active"])

    def test_watch_tray_never_reports_active_when_terminal_proxy_is_disabled(self):
        status = {
            "running": True,
            "picked": 37481,
            "picked_name": "Clash",
            "error": "",
            "probe_age_seconds": 1,
            "probe_interval": 10,
            "terminal_proxy": False,
            "terminal_sync_error": "",
            "results": {"Clash:37481": {"reachable": True, "http_status": 401, "latency_ms": 120}},
        }
        seen = []
        def stop_sleep(_):
            app._quitting = True
        with patch.object(app, "_quitting", False), \
             patch.object(app, "read_status", return_value=status), \
             patch.object(app.time, "sleep", side_effect=stop_sleep):
            app.watch_tray(lambda *_: None, on_status=lambda en, act: seen.append((en, act)))
        self.assertEqual(seen, [(False, False)])

    @unittest.skipUnless(sys.platform == "darwin" and Path("/bin/zsh").exists(), "Interactive zsh hook test")
    def test_interactive_zsh_handles_strict_options_overrides_and_dead_engine_pid(self):
        import pty
        import select

        rc = self.root / ".zshrc"
        tp.sync_terminal_proxy(self.root, enabled=False, active=False, listen_port=7890, extra_no_proxy=())
        tp.install_shell_hook(self.root, rc_path=rc)
        with rc.open("a", encoding="utf-8") as f:
            f.write('zstat() { return 0; }\n')
            f.write('setopt nounset errexit ksharrays\n')
            f.write('PROMPT="PGOK> "\n')

        master, slave = pty.openpty()
        proc = subprocess.Popen(
            ["/bin/zsh", "-i"],
            stdin=slave, stdout=slave, stderr=slave,
            env={"HOME": str(self.root), "ZDOTDIR": str(self.root), "PATH": os.environ["PATH"], "TERM": "dumb"},
            start_new_session=True,
        )
        os.close(slave)

        def read_until(needle, timeout=3.0):
            buf = b""
            end = time.time() + timeout
            while time.time() < end:
                ready, _, _ = select.select([master], [], [], 0.05)
                if ready:
                    try:
                        buf += os.read(master, 4096)
                    except OSError:
                        break
                    if needle in buf:
                        break
            return buf.decode(errors="replace")

        try:
            read_until(b"PGOK> ")
            # 1. Enable terminal proxy AFTER prompt appeared, under nounset/errexit/ksharrays/shadowed zstat.
            tp.sync_terminal_proxy(self.root, enabled=True, active=True, listen_port=7899, extra_no_proxy=(".cn",), engine_pid=os.getpid())
            os.write(master, b'sh -c "echo M1=\\$https_proxy::\\$NO_PROXY"\n')
            out1 = read_until(b"PGOK> ")
            self.assertIn("M1=http://127.0.0.1:7899::", out1)
            self.assertIn(".cn", out1)

            # 2. User manually overrides https_proxy while enabled -> refresh of NO_PROXY bypass list
            #    preserves manual https_proxy, and disabling preserves manual https_proxy while clearing HTTP_PROXY.
            os.write(master, b"export https_proxy=http://127.0.0.1:8888\n")
            read_until(b"PGOK> ")
            tp.sync_terminal_proxy(self.root, enabled=True, active=True, listen_port=7899, extra_no_proxy=(".cn", ".edu.cn"), engine_pid=os.getpid())
            os.write(master, b'sh -c "echo M2A=\\$https_proxy::\\$NO_PROXY"\n')
            out2a = read_until(b"PGOK> ")
            self.assertIn("M2A=http://127.0.0.1:8888::", out2a)
            self.assertIn(".edu.cn", out2a)
            tp.sync_terminal_proxy(self.root, enabled=False, active=False, listen_port=7899, extra_no_proxy=())
            os.write(master, b'sh -c "echo M2=\\${https_proxy:-EMPTY}::\\${HTTP_PROXY:-EMPTY}"\n')
            out2 = read_until(b"PGOK> ")
            self.assertIn("M2=http://127.0.0.1:8888::EMPTY", out2)
            os.write(master, b"unset https_proxy\n")
            read_until(b"PGOK> ")

            # 3. Dead engine PID (e.g. SIGKILL) automatically clears proxy on next command without hanging.
            dead = subprocess.Popen(["/usr/bin/true"])
            dead.wait(timeout=3)
            tp.sync_terminal_proxy(self.root, enabled=True, active=True, listen_port=7899, extra_no_proxy=(), engine_pid=dead.pid)
            os.write(master, b'sh -c "echo M3=\\${https_proxy:-EMPTY}"\n')
            out3 = read_until(b"PGOK> ")
            self.assertIn("M3=EMPTY", out3)

            # 4. Readonly HTTP_PROXY under errexit does not crash shell.
            os.write(master, b"typeset -rx HTTP_PROXY=http://127.0.0.1:9999\n")
            read_until(b"PGOK> ")
            tp.sync_terminal_proxy(self.root, enabled=True, active=True, listen_port=7899, extra_no_proxy=(), engine_pid=os.getpid())
            os.write(master, b'sh -c "echo M4=\\$HTTP_PROXY::\\$https_proxy"\n')
            out4 = read_until(b"PGOK> ")
            self.assertIn("M4=http://127.0.0.1:9999::http://127.0.0.1:7899", out4)
        finally:
            proc.kill()
            proc.wait(timeout=3)
            os.close(master)

    def test_windows_registry_preserves_original_manual_and_isolated_directories(self):
        # Original HTTPS_PROXY uses REG_EXPAND_SZ (2).
        store = {"HTTPS_PROXY": ("http://%PROXY_HOST%:8888", 2)}
        fake_key = MagicMock()
        fake_key.__enter__.return_value = fake_key
        fake_winreg = MagicMock()
        fake_winreg.HKEY_CURRENT_USER = "HKCU"
        fake_winreg.REG_SZ = 1
        fake_winreg.REG_EXPAND_SZ = 2
        fake_winreg.CreateKey.return_value = fake_key

        def query_value(key, name):
            if name not in store:
                raise FileNotFoundError(name)
            return store[name]

        def set_value(key, name, reserved, typ, val):
            store[name] = (val, typ)

        def delete_value(key, name):
            if name not in store:
                raise FileNotFoundError(name)
            del store[name]

        fake_winreg.QueryValueEx.side_effect = query_value
        fake_winreg.SetValueEx.side_effect = set_value
        fake_winreg.DeleteValue.side_effect = delete_value
        fake_ctypes = MagicMock()
        fake_ctypes.windll.user32.SendMessageTimeoutW.return_value = 1

        prod_dir = self.root / "ProdProxyGate"
        prod_dir.mkdir()
        other_dir = self.root / "TempTestDir"
        other_dir.mkdir()

        with patch.object(tp, "IS_WIN", True), patch.object(tp, "IS_MAC", False), \
             patch.object(tp, "_win_broadcast_pending", False), \
             patch.object(tp, "default_data_dir", return_value=prod_dir), \
             patch.dict(os.environ, {}, clear=False), \
             patch.dict(sys.modules, {"winreg": fake_winreg, "ctypes": fake_ctypes}):
            os.environ.pop("PROXYGATE_DATA_DIR", None)

            # Non-production temp data_dir MUST NOT touch Windows registry even without PROXYGATE_DATA_DIR.
            self.assertFalse(tp._sync_windows_env(other_dir, True, 7899, "localhost"))
            self.assertEqual(store, {"HTTPS_PROXY": ("http://%PROXY_HOST%:8888", 2)})

            # Enable on production dir -> persists metadata FIRST, updates vars, saves previous HTTPS_PROXY + type.
            self.assertTrue(tp._sync_windows_env(prod_dir, True, 7899, "localhost,127.0.0.1"))
            self.assertEqual(store["HTTP_PROXY"], ("http://127.0.0.1:7899", 1))
            self.assertEqual(store["HTTPS_PROXY"], ("http://127.0.0.1:7899", 1))
            self.assertEqual(store["NO_PROXY"], ("localhost,127.0.0.1", 1))
            self.assertIn(tp.WIN_META_NAME, store)

            # User manually edits HTTP_PROXY while enabled -> subsequent heartbeat MUST NOT overwrite it.
            store["HTTP_PROXY"] = ("http://manual:9000", 1)
            tp._sync_windows_env(prod_dir, True, 7899, "localhost,127.0.0.1")
            self.assertEqual(store["HTTP_PROXY"], ("http://manual:9000", 1))

            # Broadcast timeout on disable raises and retries broadcast on next call.
            fake_ctypes.windll.user32.SendMessageTimeoutW.side_effect = [0, 1]
            with self.assertRaises(OSError):
                tp._sync_windows_env(prod_dir, False, 7899, None)
            self.assertEqual(store["HTTP_PROXY"], ("http://manual:9000", 1))
            # Original REG_EXPAND_SZ value & type restored!
            self.assertEqual(store["HTTPS_PROXY"], ("http://%PROXY_HOST%:8888", 2))
            self.assertNotIn("NO_PROXY", store)
            self.assertNotIn(tp.WIN_META_NAME, store)
            # Retry succeeds and completes pending broadcast.
            tp._sync_windows_env(prod_dir, False, 7899, None)
            self.assertEqual(fake_ctypes.windll.user32.SendMessageTimeoutW.call_count, 4)

    def test_atomic_create_refuses_to_clobber_concurrent_new_file(self):
        rc = self.root / "new.zshrc"
        rc.write_text("export USER_CREATED=1\n", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            tp._atomic_text(rc, "overwrite\n", mode=0o644, expected_sig=None)
        self.assertEqual(rc.read_text(encoding="utf-8"), "export USER_CREATED=1\n")


if __name__ == "__main__":
    unittest.main()
