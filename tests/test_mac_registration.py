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

    def test_same_bundle_compares_code_not_just_version(self):
        first, second = self.root / "first.app", self.root / "second.app"
        self.make_app(first, b"one"); self.make_app(second, b"one")
        self.assertTrue(self.install.same_bundle(first, second))
        (second / "Contents/MacOS/ProxyGate").write_bytes(b"two")
        self.assertFalse(self.install.same_bundle(first, second))

    def installation_case(self, source_same=False, health_failure=False, disabled=False):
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

    def test_disabled_startup_is_not_enabled_or_modified(self):
        app, data, output, commands = self.installation_case(disabled=True)
        self.assertEqual((app / "Contents/MacOS/ProxyGate").read_bytes(), b"old")
        self.assertEqual(commands, [])
        self.assertFalse((data / "backups").exists())
