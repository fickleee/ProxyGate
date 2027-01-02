import ctypes
import socket
import struct
import subprocess
import unittest
from unittest.mock import Mock, patch

import traffic_apps as apps


PAIR = (57455, 7890)
MAC_ROW = "p15905\nn127.0.0.1:57455->127.0.0.1:7890"


def win_row(src=57455, dst=7890, state=5, address=0x0100007F, pid=15905):
    return struct.pack("<6I", state, address, socket.htons(src), 0x0100007F,
                       socket.htons(dst), pid)


class TrafficAppsTests(unittest.TestCase):
    def test_macos_system_extension_loopback_owner(self):
        row = "tcp4 0 0 127.0.0.1.57455 127.0.0.1.7890 ESTABLISHED 42 51 123 456 Some App:333 00102"
        other = [row.replace("ESTABLISHED", "FIN_WAIT_1"), row.replace("57455", "7890"),
                 row.replace("127.0.0.1", "10.1.1.1"), row.replace(":333", ":0")]
        self.assertEqual(apps._netstat_owners("\n".join(other), {PAIR}), {})
        self.assertEqual(apps._netstat_owners(row, {PAIR}), {PAIR: 333})

    def test_only_client_loopback_endpoint_and_live_connection(self):
        invalid = [MAC_ROW.replace("p15905", "p0"), MAC_ROW.replace("p15905", "pbad"),
                   MAC_ROW.replace("127.0.0.1", "10.1.2.3", 1),
                   "p9000\nn127.0.0.1:7890->127.0.0.1:57455",
                   MAC_ROW.replace("7890", "7891")]
        self.assertEqual(apps._mac_owners("\n".join(invalid), {PAIR}), {})
        self.assertEqual(apps._mac_owners(MAC_ROW, {PAIR}), {PAIR: 15905})

    @patch.object(apps.sys, "platform", "darwin")
    @patch("traffic_apps.ctypes.CDLL")
    @patch("traffic_apps.subprocess.run")
    def test_one_snapshot_per_batch_and_one_name_per_pid(self, run, lib):
        run.return_value.stdout = (MAC_ROW + "\n" + MAC_ROW.replace("57455", "57456")).encode()

        def pidpath(pid, buffer, length):
            buffer.value = b"/Users/private/Applications/Google Chrome.app/Contents/Google Chrome Helper"
            return len(buffer.value)

        lib.return_value.proc_pidpath.side_effect = pidpath
        self.assertEqual(apps.resolve_apps(set()), {})
        self.assertEqual(apps.resolve_apps({PAIR, (57456, 7890), (1234, 7890)}),
                         {PAIR: "Chrome", (57456, 7890): "Chrome"})
        run.assert_called_once()
        self.assertIn("-iTCP@127.0.0.1:7890", run.call_args.args[0])
        self.assertLessEqual(run.call_args.kwargs["timeout"], 1)
        lib.return_value.proc_pidpath.assert_called_once()

    @patch.object(apps.sys, "platform", "darwin")
    def test_unavailable_network_table(self):
        for error in (PermissionError(), subprocess.TimeoutExpired("lsof", 1),
                      subprocess.CalledProcessError(1, "lsof")):
            with patch("traffic_apps.subprocess.run", side_effect=error):
                self.assertEqual(apps.resolve_apps({PAIR}), {})

    def test_windows_binary_layout_and_truncation(self):
        rows = [win_row(src=7890, dst=57455), win_row(address=0), win_row(state=11),
                win_row(pid=0), win_row(dst=7891)]
        def table():
            return struct.pack("<I", len(rows)) + b"".join(rows)

        self.assertEqual(apps._windows_owners(table(), {PAIR}), {})
        rows.append(win_row())
        self.assertEqual(apps._windows_owners(table(), {PAIR}), {PAIR: 15905})
        self.assertEqual(apps._windows_owners(table()[:-1], {PAIR}), {})

    @patch.object(apps.sys, "platform", "win32")
    @patch("traffic_apps.ctypes.WinDLL", create=True)
    def test_windows_limited_query_and_cleanup(self, dll):
        api, kernel = Mock(), Mock()
        dll.side_effect = [api, kernel]

        def get_table(buffer, *_):
            buffer.value = struct.pack("<I", 2) + win_row() + win_row(src=57456, pid=100)
            return 0

        def image(handle, flags, buffer, size):
            buffer.value = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
            return 1

        api.GetExtendedTcpTable.side_effect = get_table
        kernel.OpenProcess.side_effect = lambda access, inherit, pid: 2**32 + 1 if pid == 15905 else 0
        kernel.QueryFullProcessImageNameW.side_effect = image
        self.assertEqual(apps.resolve_apps({PAIR, (57456, 7890)}), {PAIR: "Chrome"})
        kernel.OpenProcess.assert_any_call(0x1000, False, 15905)
        kernel.CloseHandle.assert_called_once()
        self.assertEqual(kernel.CloseHandle.call_args.args[0].value, ctypes.c_void_p(2**32 + 1).value)

    def test_names_preserve_real_intermediary_without_paths(self):
        cases = {
            "/Applications/ChatGPT.app/Contents/bin/codex": "Codex",
            "/Applications/Codex.app/Contents/MacOS/Codex (Aperitif)": "Codex 桌面",
            "/Applications/Codex.app/Contents/Frameworks/Codex Helper.app/Contents/MacOS/Codex Helper": "Codex Helper",
            "/Applications/Antigravity.app/Contents/Resources/bin/language_server": "Antigravity",
            "/Users/private/.local/bin/agy": "Antigravity",
            "/Applications/Google Chrome.app/Frameworks/Google Chrome Helper.app/bin/helper": "Chrome",
            "/Library/SystemExtensions/abc/com.interceptsuite.ProxyBridge.extension": "ProxyBridge 中转",
            r"C:\Program Files\ProxyBridge\ProxyBridge.exe": "ProxyBridge 中转",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe": "Edge",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge": "Edge",
            r"C:\Program Files\Antigravity\resources\bin\language_server_windows_x64.exe": "Antigravity",
            r"C:\Users\private\Tools\curl.exe": "curl",
            r"C:\Users\private\AppData\Local\Programs\Python\Python313\pythonw.exe": "Python",
            "/usr/bin/language_server": "language_server",
            "/Library/Developer/CommandLineTools/usr/libexec/git-core/git-remote-http": "Git",
            "/Library/Input Methods/WeType.app/Contents/MacOS/WeType": "微信输入法",
            "/usr/local/bin/python3.13": "Python",
            "/opt/homebrew/bin/node": "Node.js",
            "/Applications/Scope.app/Contents/Resources/python3.12": "Scope",
            "/Applications/Scope.app/Contents/MacOS/node-agent": "Scope",
            r"C:\Tools\node-red.exe": "node-red",
        }
        for path, expected in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(apps._app_name(path), expected)

    def test_nettop_owners_parses_loopback_established_and_ignores_other_rows(self):
        sample = "\n".join([
            ",state,",
            "ProxyGate.999,,",
            "tcp4 127.0.0.1:7890<->127.0.0.1:57455,Established,",
            "tcp4 127.0.0.1:7890<->*:*,Listen,",
            "com.interceptsu.3463,,",
            "tcp4 127.0.0.1:57455<->127.0.0.1:7890,Established,",
            "tcp4 127.0.0.1:57456<->127.0.0.1:7890,Closed,",
            "tcp6 ::1.57457<->::1.7890,Established,",
            "unknown.0,,",
            "tcp4 127.0.0.1:57458<->127.0.0.1:7890,Established,",
        ])
        self.assertEqual(
            apps._nettop_owners(sample, {PAIR, (57456, 7890), (57457, 7890), (57458, 7890)}),
            {PAIR: 3463},
        )

    @patch.object(apps.sys, "platform", "darwin")
    @patch("traffic_apps.ctypes.CDLL")
    @patch("traffic_apps.subprocess.run")
    def test_retry_falls_back_to_nettop_when_netstat_returns_empty_or_fails(self, run, lib):
        nettop_out = b",state,\ncom.interceptsu.3463,,\ntcp4 127.0.0.1:57455<->127.0.0.1:7890,Established,\n"

        def pidpath(pid, buffer, length):
            buffer.value = b"/Library/SystemExtensions/abc/com.interceptsuite.ProxyBridge.extension"
            return len(buffer.value)

        lib.return_value.proc_pidpath.side_effect = pidpath

        # Case 1: netstat succeeds with empty stdout (macOS 27+) -> falls back to nettop.
        empty_res = Mock(stdout=b"")
        nettop_res = Mock(stdout=nettop_out)
        run.side_effect = [empty_res, nettop_res]
        self.assertEqual(apps.resolve_apps({PAIR}, retry=True), {PAIR: "ProxyBridge 中转"})
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args_list[0].args[0][0], "/usr/sbin/netstat")
        self.assertEqual(run.call_args_list[1].args[0][0], "/usr/bin/nettop")
        self.assertIsInstance(run.call_args_list[1].kwargs["stdin"], int)

        # Case 2: netstat fails with CalledProcessError -> still falls back to nettop.
        run.reset_mock()
        run.side_effect = [subprocess.CalledProcessError(1, "netstat"), nettop_res]
        self.assertEqual(apps.resolve_apps({PAIR}, retry=True), {PAIR: "ProxyBridge 中转"})
        self.assertEqual(run.call_count, 2)

        # Case 3: netstat already resolves all pairs -> nettop is NOT invoked.
        run.reset_mock()
        netstat_hit = b"tcp4 0 0 127.0.0.1.57455 127.0.0.1.7890 ESTABLISHED 42 51 123 456 ext:3463 00102\n"
        run.side_effect = [Mock(stdout=netstat_hit)]
        self.assertEqual(apps.resolve_apps({PAIR}, retry=True), {PAIR: "ProxyBridge 中转"})
        run.assert_called_once()
