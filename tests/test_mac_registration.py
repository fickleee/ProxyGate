import contextlib
import io
import json
import plistlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


@unittest.skipUnless(sys.platform == "darwin", "macOS launchd registration")
class MacRegistrationTests(unittest.TestCase):
    def setUp(self):
        from scripts import install_mac
        self.install = install_mac
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_unchanged_binary_plist_keeps_bytes_inode_and_mtime(self):
        path = self.root / "agent.plist"
        entry = {"Label": "example", "ProgramArguments": ["/example", "--background"]}
        path.write_bytes(plistlib.dumps(entry, fmt=plistlib.FMT_BINARY, sort_keys=False))
        before = (path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns)
        self.assertFalse(self.install.write_agent_if_changed(path, entry))
        self.assertEqual(before, (path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns))

    def test_changed_plist_is_written_only_once(self):
        path = self.root / "agent.plist"
        path.write_bytes(plistlib.dumps({"Label": "old"}))
        self.assertTrue(self.install.write_agent_if_changed(path, {"Label": "new"}))
        before = path.stat().st_mtime_ns
        self.assertFalse(self.install.write_agent_if_changed(path, {"Label": "new"}))
        self.assertEqual(before, path.stat().st_mtime_ns)

    def test_registered_service_restart_does_not_register_or_enable(self):
        with patch.object(self.install, "run") as run, patch.object(self.install, "bootstrap") as bootstrap:
            self.install.activate("example", True)
        self.assertEqual(run.call_args.args[0], ["launchctl", "kickstart", "-k", self.install.DOMAIN + "/example"])
        self.assertEqual(run.call_count, 1)
        bootstrap.assert_not_called()

    def test_migrate_only_background_engine_scheduling(self):
        engine, gui, bridge = self.install.LABELS
        original = {key: {"ProcessType": "Background"} for key in (engine, gui, bridge)}
        entries = self.install.desired_entries(original)
        self.assertNotIn("ProcessType", entries[engine])
        self.assertEqual(original[engine]["ProcessType"], "Background")
        for key in (gui, bridge):
            self.assertEqual(entries[key]["ProcessType"], "Background")
        original[engine]["ProcessType"] = "Adaptive"
        self.assertEqual(self.install.desired_entries(original)[engine]["ProcessType"], "Adaptive")

    def test_entries_preserve_custom_agent_fields(self):
        label = self.install.LABELS[0]
        entries = self.install.desired_entries({label: {"EnvironmentVariables": {"CUSTOM": "retained"}}})
        self.assertEqual(entries[label]["EnvironmentVariables"], {"CUSTOM": "retained"})

    def make_app(self, path, code):
        (path / "Contents/MacOS").mkdir(parents=True)
        (path / "Contents/_CodeSignature").mkdir()
        (path / "Contents/Helpers/ProxyBridge.app").mkdir(parents=True)
        (path / "Contents/Info.plist").write_bytes(plistlib.dumps({
            "CFBundleIdentifier": "com.zihan.proxygate", "CFBundleShortVersionString": self.install.VERSION,
            "ProxyGateSourceDigest": self.install.source_digest(),
            "CFBundleExecutable": "ProxyGate"}))
        (path / "Contents/MacOS/ProxyGate").write_bytes(code)
        (path / "Contents/_CodeSignature/CodeResources").write_bytes(b"resources")

    def test_reject_downgrade_before_touching_data_or_services(self):
        app, source = self.root / "ProxyGate.app", self.root / "old.app"
        with patch.object(self.install, "VERSION", "2.1.10"):
            self.make_app(app, b"new")
        with patch.object(self.install, "VERSION", "2.1.9"), patch.object(self.install, "APP", app), \
             patch.object(self.install, "ensure_data") as ensure, patch.object(self.install, "run") as run:
            self.make_app(source, b"old")
            with self.assertRaisesRegex(RuntimeError, "downgrade"):
                self.install.main(source)
            ensure.assert_not_called()
            run.assert_not_called()

    def test_stale_same_version_build_leaves_data_and_services_alone(self):
        app, source = self.root / "ProxyGate.app", self.root / "old.app"
        self.make_app(app, b"active")
        self.make_app(source, b"stale")
        with patch.object(self.install, "APP", app), patch.object(self.install, "source_digest", return_value="changed"), \
             patch.object(self.install, "ensure_data") as ensure, patch.object(self.install, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "Stale ProxyGate build"):
                self.install.main(source)
            ensure.assert_not_called()
            run.assert_not_called()

    def test_same_bundle_compares_code_not_just_version(self):
        first, second = self.root / "first.app", self.root / "second.app"
        self.make_app(first, b"one"); self.make_app(second, b"one")
        self.assertTrue(self.install.same_bundle(first, second))
        (second / "Contents/MacOS/ProxyGate").write_bytes(b"two")
        self.assertFalse(self.install.same_bundle(first, second))

    def installation_case(self, source_same=False, health_failure=False, disabled=False, manual_gui=False):
        install = self.install
        app, source = self.root / "ProxyGate.app", self.root / "new.app"
        self.make_app(app, b"old"); self.make_app(source, b"old" if source_same else b"new")
        agents = self.root / "agents"; agents.mkdir()
        data = self.root / "data"; data.mkdir()
        profile = self.root / "profile"; profile.write_bytes(b"unchanged profile")
        bridge_log = self.root / "bridge.log"; bridge_log.write_text("")
        fields = {"APP": app, "EXTERNAL": self.root / "absent.app", "AGENTS": agents,
                  "DATA_DIR": data, "CONFIG": data / "config.json", "PROFILE": profile, "BRIDGELOG": bridge_log}
        commands = []
        with contextlib.ExitStack() as stack:
            for key, value in fields.items():
                stack.enter_context(patch.object(install, key, value))
            entries = install.desired_entries({})
            for label, entry in entries.items():
                (agents / (label + ".plist")).write_bytes(plistlib.dumps(entry, fmt=plistlib.FMT_BINARY))
            before = {p.name: (p.read_bytes(), p.stat().st_ino, p.stat().st_mtime_ns) for p in agents.iterdir()}
            def run(args, *unused, **kwargs):
                commands.append(args)
                if args[0] == "ditto":
                    shutil.copytree(args[1], args[2])
                out = ""
                if manual_gui and args[:2] == ["launchctl", "print"] and args[-1].endswith("/com.zihan.proxygate"):
                    return Mock(returncode=113, stdout="")
                if args[:2] == ["launchctl", "print-disabled"] and manual_gui:
                    out = '"com.zihan.proxygate" => disabled\n"com.zihan.proxy-gate" => enabled'
                if args[:2] == ["launchctl", "print-disabled"] and disabled:
                    out = '\"com.zihan.proxygate\" => true'
                if args[0] == "curl":
                    out = "401" if "openai" in args[-1] else "204"
                return Mock(returncode=0, stdout=out)
            stack.enter_context(patch.object(install, "run", side_effect=run))
            stack.enter_context(patch.object(install, "FileLock"))
            stack.enter_context(patch.object(install, "ensure_data", return_value={"listen_port": 7890}))
            stack.enter_context(patch.object(install, "read_status", return_value={"instance": "before", "running": True}))
            stack.enter_context(patch.object(install, "archive", side_effect=lambda src, dest: dest.write_bytes(b"backup")))
            stack.enter_context(patch.object(install, "wait_gateway"))
            stack.enter_context(patch.object(install, "bridge_ready", return_value=not health_failure))
            stack.enter_context(patch.object(install, "port_busy", side_effect=AssertionError("registered port must not be interrupted before swap")))
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                if health_failure or disabled:
                    with self.assertRaises(RuntimeError): install.main(source)
                else:
                    install.main(source)
            after = {p.name: (p.read_bytes(), p.stat().st_ino, p.stat().st_mtime_ns) for p in agents.iterdir()}
            self.assertEqual(before, after)
            mutating = [c for c in commands if c[0] == "launchctl" and c[1] not in ("print", "print-disabled")]
            self.assertFalse(any(c[1] in ("bootstrap", "bootout", "enable", "disable") for c in mutating), mutating)
            return app, data, output.getvalue(), mutating

    def test_reinstall_same_bundle_has_no_backup_restart_or_registration(self):
        app, data, output, commands = self.installation_case(source_same=True)
        self.assertEqual(commands, [])
        self.assertTrue(json.loads(output)["already_current"])
        self.assertFalse((data / "backups").exists())

    def test_upgrade_reuses_registration_and_restarts_each_role_once(self):
        app, data, output, commands = self.installation_case()
        self.assertEqual((app / "Contents/MacOS/ProxyGate").read_bytes(), b"new")
        self.assertEqual([c[-1].split("/")[-1] for c in commands], [self.install.LABELS[i] for i in (0, 2, 1)])
        result = json.loads(output)
        self.assertEqual(result["agent_files_changed"], [])
        self.assertEqual(result["registrations_preserved"], self.install.LABELS)

    def test_failed_upgrade_restores_code_without_reregistering(self):
        app, data, output, commands = self.installation_case(health_failure=True)
        self.assertEqual((app / "Contents/MacOS/ProxyGate").read_bytes(), b"old")
        self.assertEqual(len(commands), 6)

    def test_manual_gui_is_left_unregistered_on_upgrade(self):
        app, _, _, commands = self.installation_case(manual_gui=True)
        self.assertEqual((app / "Contents/MacOS/ProxyGate").read_bytes(), b"new")
        self.assertEqual([c[-1].split("/")[-1] for c in commands], [self.install.LABELS[i] for i in (0, 2)])

    def test_manual_gui_is_not_registered_on_rollback(self):
        app, _, _, commands = self.installation_case(manual_gui=True, health_failure=True)
        self.assertEqual((app / "Contents/MacOS/ProxyGate").read_bytes(), b"old")
        self.assertEqual([c[-1].split("/")[-1] for c in commands], [self.install.LABELS[i] for i in (0, 2, 0, 2)])

    def test_disabled_startup_is_not_enabled_or_modified(self):
        app, data, output, commands = self.installation_case(disabled=True)
        self.assertEqual((app / "Contents/MacOS/ProxyGate").read_bytes(), b"old")
        self.assertEqual(commands, [])
        self.assertFalse((data / "backups").exists())


class PurgeTunRouteTests(unittest.TestCase):
    def test_separates_clash_tun_from_other_vpn_routes(self):
        from proxygate_app import classify_tun_routes, format_purge_tun_message
        atrust_only = (
            "Routing tables\n\nInternet:\n"
            "Destination        Gateway            Flags               Netif Expire\n"
            "default            192.168.0.1        UGScg                 en0\n"
            "119.198.18/24      192.168.0.1        UGSc                  en0\n"
            "198.18.0.2/31      link#0             UGc                 utun7\n"
            "198.18/16          link#0             UGc                 utun7\n"
        )
        self.assertEqual(classify_tun_routes(atrust_only), (0, 2))
        msg = format_purge_tun_message(atrust_only, sysproxy_restored=True)
        self.assertIn("DNS 与系统代理已恢复", msg)
        self.assertIn("2 条其他 VPN 路由", msg)
        self.assertNotIn("仍剩", msg)

        no_guard_msg = format_purge_tun_message("default 192.168.0.1 UGScg en0\n", sysproxy_restored=False)
        self.assertEqual(no_guard_msg, "TUN 残余已清理干净，DNS 已刷新")

        mixed = atrust_only + (
            "1                  198.18.0.1         UGSc                utun4\n"
            "198.18.0.1         198.18.0.1         UH                  utun4\n"
        )
        self.assertEqual(classify_tun_routes(mixed), (2, 2))
        mixed_msg = format_purge_tun_message(mixed)
        self.assertIn("仍剩 2 条 Clash TUN 路由", mixed_msg)
        self.assertIn("另有 2 条其他 VPN 路由", mixed_msg)

    def test_purge_tun_reports_netstat_or_guard_failure(self):
        import proxygate_app as app
        api = app.Api()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            guard = home / ".proxy-gate" / "sysproxy_guard.sh"
            guard.parent.mkdir(parents=True)
            guard.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            with patch.object(app, "IS_MAC", True), patch("proxygate_app.Path.home", return_value=home):
                # 1) sysproxy_guard failure is not reported as restored
                with patch("proxygate_app.subprocess.run", side_effect=[
                    Mock(returncode=0, stdout="", stderr=""),
                    Mock(returncode=1, stdout="", stderr="guard error"),
                ]):
                    res = api.purgeTun()
                self.assertFalse(res["ok"])
                self.assertIn("系统代理恢复脚本失败", res["msg"])

                # 2) empty/failed netstat is not reported as 0 routes remaining
                guard.unlink()
                with patch("proxygate_app.subprocess.run", side_effect=[
                    Mock(returncode=0, stdout="", stderr=""),
                    Mock(returncode=1, stdout="", stderr="netstat failed"),
                ]):
                    res2 = api.purgeTun()
                self.assertFalse(res2["ok"])
                self.assertIn("无法读取路由表", res2["msg"])

    @unittest.skipUnless(sys.platform == "darwin", "POSIX shell fallback execution")
    def test_fallback_command_preserves_live_clash_and_only_deletes_198_18_0_1_routes(self):
        import os
        import subprocess
        from proxygate_app import build_purge_tun_fallback_cmd

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            killed = root / "killed.log"
            deleted = root / "deleted.log"
            clash_running_flag = root / "clash_gui_running"
            clash_running_flag.write_text("1", encoding="utf-8")

            def stub(name, body):
                p = bin_dir / name
                p.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
                p.chmod(0o755)

            stub("pkill", f'echo "$@" >> "{killed}"')
            pgrep_error_flag = root / "pgrep_err"
            stub("pgrep", (
                f'if [ -f "{pgrep_error_flag}" ]; then exit 3; fi\n'
                f'if [ "$1" = "-x" ] && [ "$2" = "clash-verge" ] && [ -f "{clash_running_flag}" ]; then exit 0; fi\n'
                'exit 1'
            ))
            stub("netstat", (
                'cat <<\'NET\'\n'
                'Routing tables\n\nInternet:\n'
                'Destination        Gateway            Flags               Netif Expire\n'
                'default            192.168.0.1        UGScg                 en0\n'
                '128.0/1            10.8.0.1           UGSc                utun9\n'
                '128.0/1            198.18.0.1         UGScI               utun4\n'
                '198.18.0.2/31      link#0             UGc                 utun7\n'
                '1                  198.18.0.1         UGSc                utun4\n'
                '198.18.0.1         198.18.0.1         UH                  utun4\n'
                'NET'
            ))
            stub("route", f'echo "$@" >> "{deleted}"')
            stub("dscacheutil", "exit 0")
            stub("killall", "exit 0")

            cmd = build_purge_tun_fallback_cmd()
            env = {**os.environ, "PATH": f"{bin_dir}:/usr/bin:/bin"}
            subprocess.run(["/bin/sh", "-c", cmd], env=env, check=True)

            # Even when stale 198.18.0.1 routes exist after turning off TUN, live Clash GUI service is NOT killed
            kill_log = killed.read_text(encoding="utf-8") if killed.exists() else ""
            self.assertIn("party.mihomo.helper", kill_log)
            self.assertNotIn("clash-verge-service", kill_log)

            # Scoped (I flag) route uses -ifscope utun4; unscoped net uses -net; UH uses -host
            del_log = deleted.read_text(encoding="utf-8")
            self.assertIn("-n delete -net 128.0/1 -ifscope utun4 198.18.0.1", del_log)
            self.assertIn("-n delete -net 1 198.18.0.1", del_log)
            self.assertIn("-n delete -host 198.18.0.1 198.18.0.1", del_log)
            self.assertNotIn("utun9", del_log)
            self.assertNotIn("198.18.0.2/31", del_log)

            # pgrep error code (e.g. 3) must NOT kill helpers
            clash_running_flag.unlink()
            pgrep_error_flag.write_text("1", encoding="utf-8")
            killed.write_text("", encoding="utf-8")
            subprocess.run(["/bin/sh", "-c", cmd], env=env, check=True)
            self.assertEqual(killed.read_text(encoding="utf-8"), "")

            # Once Clash GUI exits (pgrep returns 1), orphan clash-verge-service IS killed
            pgrep_error_flag.unlink()
            killed.write_text("", encoding="utf-8")
            subprocess.run(["/bin/sh", "-c", cmd], env=env, check=True)
            self.assertIn("clash-verge-service", killed.read_text(encoding="utf-8"))


class EngineSpawnResilienceTests(unittest.TestCase):
    def test_spawn_engine_handles_launchctl_kickstart_timeout_gracefully(self):
        import os
        import subprocess
        import runtime
        from proxygate_app import safe_spawn_engine

        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            agents = fake_home / "Library/LaunchAgents"
            agents.mkdir(parents=True)
            (agents / "com.zihan.proxy-gate.plist").write_bytes(plistlib.dumps({
                "Label": "com.zihan.proxy-gate",
                "ProgramArguments": ["/Applications/ProxyGate.app/Contents/MacOS/ProxyGate", "--engine"],
            }))
            fake_sock = Mock()
            fake_sock.connect_ex.return_value = 1

            with patch.object(runtime, "IS_MAC", True), \
                 patch("os.getuid", create=True, return_value=501), \
                 patch.dict(os.environ, {}, clear=False), \
                 patch.object(runtime, "read_status", return_value=None), \
                 patch.object(runtime, "ensure_data", return_value={"listen_port": 7890}), \
                 patch("socket.socket", return_value=fake_sock), \
                 patch.object(Path, "home", return_value=fake_home), \
                 patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["launchctl"], timeout=8)):
                os.environ.pop("PROXYGATE_DATA_DIR", None)
                res = runtime.spawn_engine()

            self.assertFalse(res["ok"])
            self.assertIn("退避重启", res["msg"])

            with patch.object(runtime, "IS_MAC", True), \
                 patch("os.getuid", create=True, return_value=501), \
                 patch.dict(os.environ, {}, clear=False), \
                 patch.object(runtime, "read_status", return_value=None), \
                 patch.object(runtime, "ensure_data", return_value={"listen_port": 7890}), \
                 patch("socket.socket", return_value=fake_sock), \
                 patch.object(Path, "home", return_value=fake_home), \
                 patch("subprocess.run", return_value=subprocess.CompletedProcess(["launchctl"], 113, "", "Could not find service")):
                os.environ.pop("PROXYGATE_DATA_DIR", None)
                bad_res = runtime.spawn_engine()

            self.assertFalse(bad_res["ok"])
            self.assertIn("未能拉起", bad_res["msg"])

            for bad_payload in (b"not-a-plist", b"<?xml version='1.0'?><plist>", plistlib.dumps({"ProgramArguments": "invalid"})):
                (agents / "com.zihan.proxy-gate.plist").write_bytes(bad_payload)
                with patch.object(runtime, "IS_MAC", True), \
                     patch.dict(os.environ, {}, clear=False), \
                     patch.object(runtime, "read_status", return_value=None), \
                     patch.object(runtime, "ensure_data", return_value={"listen_port": 7890}), \
                     patch("socket.socket", return_value=fake_sock), \
                     patch.object(Path, "home", return_value=fake_home), \
                     patch("subprocess.Popen") as popen:
                    os.environ.pop("PROXYGATE_DATA_DIR", None)
                    corrupt_res = runtime.spawn_engine()
                    popen.assert_not_called()
                self.assertFalse(corrupt_res["ok"])

            log_file = fake_home / "nested/gateway.log"
            err_res = safe_spawn_engine(spawn_fn=Mock(side_effect=ValueError("bad config")), log_path=log_file)
            self.assertFalse(err_res["ok"])
            self.assertIn("bad config", log_file.read_text(encoding="utf-8"))
