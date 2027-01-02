import hashlib
import io
import json
import os
import plistlib
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import Mock, patch

import updater


class FakeResponse:
    def __init__(self, payload: bytes, url="https://objects.githubusercontent.com/release-asset", code=200):
        self._buf = io.BytesIO(payload)
        self._url = url
        self.code = code
        self.msg = "OK"

    def info(self):
        return {}

    def read(self, size=-1):
        return self._buf.read(size)

    def geturl(self):
        return self._url

    def close(self):
        self._buf.close()


class UpdaterTests(unittest.TestCase):
    def test_parse_version_and_anti_downgrade(self):
        self.assertGreater(updater.parse_version("2.1.14"), updater.parse_version("2.1.13"))
        self.assertGreater(updater.parse_version("2.2.0"), updater.parse_version("2.1.99"))
        self.assertEqual(updater.parse_version("2.1.14"), updater.parse_version("2.1.14"))
        for invalid in ("", "v2.1.14", "2.1.14-beta", "2", "1.2.3.4.5", "../2.1"):
            with self.assertRaises(ValueError):
                updater.parse_version(invalid)

    def test_https_domain_allowlist_and_redirect_guard(self):
        self.assertTrue(updater.is_allowed_https_url("https://github.com/fickleee/ProxyGate/releases/download/desktop/SHA256SUMS.txt"))
        self.assertTrue(updater.is_allowed_https_url("https://objects.githubusercontent.com/github-production-release-asset/123"))
        self.assertFalse(updater.is_allowed_https_url("https://foo.github.com/payload.exe"))
        self.assertFalse(updater.is_allowed_https_url("http://github.com/fickleee/ProxyGate"))
        self.assertFalse(updater.is_allowed_https_url("https://evilgithub.com/payload.exe"))
        self.assertFalse(updater.is_allowed_https_url("https://github.com.attacker.example/payload.exe"))

        guard = updater._SafeGitHubRedirect()
        req = urllib.request.Request("https://github.com/fickleee/ProxyGate/releases/download/desktop/ProxyGate-Windows.exe")
        with self.assertRaises(urllib.error.URLError):
            guard.redirect_request(req, None, 302, "Found", {}, "http://objects.githubusercontent.com/asset")
        with self.assertRaises(urllib.error.URLError):
            guard.redirect_request(req, None, 302, "Found", {}, "https://foo.github.com/asset")
        with self.assertRaises(urllib.error.URLError):
            guard.redirect_request(req, None, 302, "Found", {}, "https://attacker.example/asset")

    def test_manifest_verification_and_mid_upload_protection(self):
        asset_sha = "a" * 64
        win_doc = json.dumps({
            "internal_version": "2.1.15",
            "asset": "ProxyGate-Windows.exe",
            "sha256": asset_sha,
        }).encode("utf-8")
        val_sha = hashlib.sha256(win_doc).hexdigest()
        sums_txt = (
            f"{asset_sha}  ProxyGate-Windows.exe\n"
            f"{val_sha}  Windows-validation.json\n"
        ).encode("utf-8")

        def fake_fetch(url, max_bytes=updater.MAX_METADATA_BYTES, timeout=15):
            if "SHA256SUMS.txt" in url:
                return sums_txt
            if "Windows-validation.json" in url:
                return win_doc
            raise AssertionError("Unexpected URL: " + url)

        with patch.object(updater, "_fetch_bytes", side_effect=fake_fetch):
            manifest = updater.fetch_release_manifest(current_version="2.1.14", is_mac=False, is_win=True)
            self.assertTrue(manifest["has_update"])
            self.assertEqual(manifest["remote_version"], "2.1.15")
            self.assertEqual(manifest["asset_sha256"], asset_sha)

            same = updater.fetch_release_manifest(current_version="2.1.15", is_mac=False, is_win=True)
            self.assertFalse(same["has_update"])

            newer_local = updater.fetch_release_manifest(current_version="2.1.16", is_mac=False, is_win=True)
            self.assertFalse(newer_local["has_update"])

        tampered_doc = json.dumps({
            "internal_version": "2.1.16",
            "asset": "ProxyGate-Windows.exe",
            "sha256": asset_sha,
        }).encode("utf-8")
        with patch.object(updater, "_fetch_bytes", side_effect=lambda url, **kw: sums_txt if "SHA256SUMS" in url else tampered_doc):
            with self.assertRaisesRegex(RuntimeError, "同步中"):
                updater.fetch_release_manifest(current_version="2.1.14", is_mac=False, is_win=True)

    def test_real_openers_do_not_share_handlers_or_leak_proxy_tunnel_state(self):
        # Allocate an unused local TCP port so the proxy opener genuinely fails at socket connect
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            dead_port = s.getsockname()[1]

        with patch.object(updater, "read_status", return_value={"running": True, "picked": 7892, "listen_port": dead_port}):
            openers = updater._candidate_openers()
        self.assertEqual(len(openers), 2)

        # Verify distinct handler instances and parent bindings across proxy vs direct openers
        proxy_redirects = [h for h in openers[0].handlers if isinstance(h, updater._SafeGitHubRedirect)]
        direct_redirects = [h for h in openers[1].handlers if isinstance(h, updater._SafeGitHubRedirect)]
        self.assertIsNot(proxy_redirects[0], direct_redirects[0])
        self.assertIs(proxy_redirects[0].parent, openers[0])
        self.assertIs(direct_redirects[0].parent, openers[1])

        # Verify _open_url rebuilds Request so direct fallback does not retain proxy host/tunnel state
        seen_requests = []

        class RecordingHTTPSHandler(urllib.request.HTTPSHandler):
            def https_open(self, req):
                seen_requests.append((req.host, getattr(req, "_tunnel_host", None), req.full_url))
                return FakeResponse(b"direct-ok", req.full_url)

        direct_test_opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            updater._SafeGitHubRedirect(),
            RecordingHTTPSHandler(),
        )
        with patch.object(updater, "_candidate_openers", return_value=[openers[0], direct_test_opener]):
            data = updater._fetch_bytes("https://github.com/fickleee/ProxyGate/releases/download/desktop/SHA256SUMS.txt", timeout=2)
        self.assertEqual(data, b"direct-ok")
        self.assertEqual(seen_requests, [("github.com", None, "https://github.com/fickleee/ProxyGate/releases/download/desktop/SHA256SUMS.txt")])

    def test_download_verified_checks_hash_and_size(self):
        payload = b"MZ" + (b"x" * (1024 * 1024 + 64))
        good_sha = hashlib.sha256(payload).hexdigest()
        bad_sha = "b" * 64

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "pkg.exe"
            with patch.object(updater, "_open_url", return_value=FakeResponse(payload)):
                with self.assertRaisesRegex(ValueError, "SHA256"):
                    updater._download_verified("https://github.com/fickleee/ProxyGate/pkg.exe", dest, bad_sha)
            self.assertFalse(dest.exists())

            with patch.object(updater, "_open_url", return_value=FakeResponse(b"too-small")):
                with self.assertRaisesRegex(ValueError, "不完整"):
                    updater._download_verified("https://github.com/fickleee/ProxyGate/pkg.exe", dest, hashlib.sha256(b"too-small").hexdigest())
            self.assertFalse(dest.exists())

            with patch.object(updater, "_open_url", return_value=FakeResponse(payload)):
                out = updater._download_verified("https://github.com/fickleee/ProxyGate/pkg.exe", dest, good_sha)
            self.assertEqual(out.read_bytes(), payload)

    def test_resolve_install_target_guards_and_agent_binding(self):
        with patch.dict(os.environ, {"PROXYGATE_DATA_DIR": "/tmp/isolated"}):
            with self.assertRaisesRegex(ValueError, "验收隔离模式"):
                updater.resolve_install_target(is_mac=True, is_win=False, frozen=True, executable="/Applications/ProxyGate.app/Contents/MacOS/ProxyGate")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            agents = fake_home / "Library/LaunchAgents"
            agents.mkdir(parents=True)
            primary_exe = root / "Applications/ProxyGate.app/Contents/MacOS/ProxyGate"
            primary_exe.parent.mkdir(parents=True)
            primary_exe.write_bytes(b"bin")
            other_exe = root / "Downloads/ProxyGate.app/Contents/MacOS/ProxyGate"
            other_exe.parent.mkdir(parents=True)
            other_exe.write_bytes(b"bin")

            (agents / "com.zihan.proxy-gate.plist").write_bytes(plistlib.dumps({
                "Label": "com.zihan.proxy-gate",
                "ProgramArguments": [str(primary_exe), "--engine"],
            }))

            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("PROXYGATE_DATA_DIR", None)
                with self.assertRaisesRegex(ValueError, "源码运行模式"):
                    updater.resolve_install_target(is_mac=True, is_win=False, frozen=False, executable="/usr/bin/python3")

                # Refuse updating a stray copy in Downloads when LaunchAgent points to Applications
                with self.assertRaisesRegex(ValueError, "后台服务绑定在"):
                    updater.resolve_install_target(
                        is_mac=True, is_win=False, frozen=True,
                        executable=other_exe, home_dir=fake_home,
                    )

                # Allow updating the actual bound application
                resolved = updater.resolve_install_target(
                    is_mac=True, is_win=False, frozen=True,
                    executable=primary_exe, home_dir=fake_home,
                )
                self.assertEqual(resolved, primary_exe.resolve().parents[2])

    def test_windows_staging_uses_systemroot_powershell_and_rollback_safe_plan(self):
        payload = b"MZ" + (b"0" * (1024 * 1024 + 128))
        sha = hashlib.sha256(payload).hexdigest()
        manifest = {
            "remote_version": "2.1.15",
            "asset_name": "ProxyGate-Windows.exe",
            "asset_sha256": sha,
            "download_url": "https://github.com/fickleee/ProxyGate/releases/download/desktop/ProxyGate-Windows.exe",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "中文 空格目录"
            root.mkdir()
            # Plant a decoy powershell.exe in the app folder to prove it is NEVER selected
            decoy_ps = root / "powershell.exe"
            decoy_ps.write_bytes(b"MZ-decoy")

            fake_sysroot = Path(tmp) / "FakeWindows"
            real_ps = fake_sysroot / "System32/WindowsPowerShell/v1.0/powershell.exe"
            real_ps.parent.mkdir(parents=True)
            real_ps.write_bytes(b"MZ-system-ps")

            target_exe = root / "ProxyGate-Windows.exe"
            target_exe.write_bytes(b"MZ-old")
            data_dir = root / "appdata"
            data_dir.mkdir()
            quit_cb = Mock()

            with self.assertRaises(FileNotFoundError):
                updater.resolve_windows_powershell(system_root=Path(tmp) / "MissingWin")

            with patch.object(updater, "DATA_DIR", data_dir), \
                 patch.object(updater, "read_status", return_value={"running": True}), \
                 patch.object(updater, "request") as req_mock, \
                 patch.object(updater, "_open_url", return_value=FakeResponse(payload)), \
                 patch("subprocess.Popen") as popen:
                res = updater._stage_and_launch_windows(manifest, target_exe, quit_cb, system_root=fake_sysroot)

            self.assertTrue(res["ok"])
            self.assertTrue(res["restarting"])
            req_mock.assert_called_once_with("stop", timeout=3)
            quit_cb.assert_called_once()
            popen.assert_called_once()
            cmd = popen.call_args.args[0]
            self.assertEqual(Path(cmd[0]), real_ps)
            self.assertNotEqual(Path(cmd[0]), decoy_ps)
            self.assertEqual(popen.call_args.kwargs["env"].get("PYINSTALLER_RESET_ENVIRONMENT"), "1")

            plan_path = Path(cmd[cmd.index("-PlanPath") + 1])
            plan = json.loads(plan_path.read_text(encoding="utf-8"))
            self.assertEqual(plan["target_exe"], str(target_exe))
            self.assertEqual(plan["expected_version"], "2.1.15")
            self.assertNotIn("engine_pid", plan)
            self.assertTrue(Path(plan["stage_exe"]).exists())

            ps_script = (plan_path.parent / "apply_win.ps1").read_text(encoding="utf-8")
            self.assertIn("if (Test-Path -LiteralPath $target)", ps_script)
            self.assertIn("$st.running -eq $true", ps_script)
            self.assertIn("Restore-Previous", ps_script)

    @unittest.skipUnless(sys.platform == "darwin", "POSIX shell execution for macOS updater script")
    def test_macos_update_script_swaps_and_rolls_back_on_unhealthy_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            agents = fake_home / "Library/LaunchAgents"
            agents.mkdir(parents=True)
            target_app = root / "ProxyGate.app"
            target_exe = target_app / "Contents/MacOS/ProxyGate"
            (agents / "com.zihan.proxy-gate.plist").write_text(f"<string>{target_exe}</string>", encoding="utf-8")
            (agents / "com.zihan.chatgpt-proxybridge.plist").write_text(f"<string>{target_exe}</string>", encoding="utf-8")

            stage_app = root / ".ProxyGate-stage.app"
            backup_app = root / ".ProxyGate-prev.app"
            work_dir = root / "work"
            status_file = root / "status.json"
            target_app.mkdir(); (target_app / "marker").write_text("old", encoding="utf-8")
            stage_app.mkdir(); (stage_app / "marker").write_text("new", encoding="utf-8")
            work_dir.mkdir()
            status_file.write_text('{"version": "2.1.15", "running": true}', encoding="utf-8")

            script = work_dir / "apply_mac.sh"
            script.write_text(updater.build_macos_update_script(), encoding="utf-8")
            os.chmod(script, 0o700)
            subprocess.run(["/bin/sh", "-n", str(script)], check=True)

            bin_dir = root / "bin"
            bin_dir.mkdir()
            events = root / "events.log"
            unloaded = root / "unloaded"
            unloaded.mkdir()

            def stub(name, body):
                p = bin_dir / name
                p.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
                os.chmod(p, 0o755)

            stub("launchctl", (
                f'echo "launchctl $@" >> "{events}"\n'
                'cmd="$1"; shift\n'
                'if [ "$cmd" = "bootout" ]; then\n'
                f'  touch "{unloaded}/$(basename "$1")"\n'
                '  exit 0\n'
                'fi\n'
                'if [ "$cmd" = "print" ]; then\n'
                '  svc="$(basename "$1")"\n'
                f'  if [ -f "{unloaded}/$svc" ]; then exit 113; fi\n'
                '  exit 0\n'
                'fi\n'
                'exit 0'
            ))
            stub("open", f'echo "open $@" >> "{events}"')
            stub("ps", f'echo "{target_exe} --background"')

            env = {**os.environ, "HOME": str(fake_home), "PATH": f"{bin_dir}:/usr/bin:/bin"}
            subprocess.run(
                ["/bin/sh", str(script), "999999", str(stage_app), str(target_app),
                 str(backup_app), str(work_dir), "2.1.15", str(status_file)],
                env=env,
                check=True,
            )
            self.assertEqual((target_app / "marker").read_text(encoding="utf-8"), "new")
            self.assertFalse(backup_app.exists())
            log_text = events.read_text(encoding="utf-8")
            self.assertIn("launchctl bootout", log_text)
            self.assertIn("launchctl bootstrap", log_text)
            self.assertIn(f"open -a {target_app}", log_text)

            # Now simulate a broken new build where `open -a` fails -> verify automatic rollback to `old`!
            work_dir.mkdir()
            script.write_text(updater.build_macos_update_script(), encoding="utf-8")
            os.chmod(script, 0o700)
            (target_app / "marker").write_text("good-old", encoding="utf-8")
            stage_app.mkdir(); (stage_app / "marker").write_text("broken-new", encoding="utf-8")
            for f in unloaded.iterdir():
                f.unlink()
            stub("open", (
                f'if [ "$(cat "{target_app}/marker")" = "broken-new" ]; then exit 1; fi\n'
                f'echo "open-restored $@" >> "{events}"\n'
                'exit 0'
            ))
            failed_proc = subprocess.run(
                ["/bin/sh", str(script), "999999", str(stage_app), str(target_app),
                 str(backup_app), str(work_dir), "2.1.16", str(status_file)],
                env=env,
            )
            self.assertEqual(failed_proc.returncode, 1)
            self.assertEqual((target_app / "marker").read_text(encoding="utf-8"), "good-old")
            self.assertIn("open-restored", events.read_text(encoding="utf-8"))
