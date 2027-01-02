import io
import json
import unittest
from unittest.mock import MagicMock, patch

import traffic_macos_flows as flows


OPEN = ("New flow: TCP type = stream, app = com.google.Chrome.helper, name = API.Example.Test., "
        "127.0.0.1:5555 <-> 192.0.2.77:443, metadata = , interface = en0")
CLOSE = "Destroying, client tx 123, client rx 456, kernel rx 456, kernel tx 123"
FINISHED = b'{"finished":true}\n'


def row(second, message, flow=1, **overrides):
    event = dict(processID=7, bootUUID="boot1", subsystem=flows._SUBSYSTEM,
                 processImagePath="/System/Example/" + flows._EXTENSION,
                 timestamp=f"1970-01-01 08:00:{second:02d}.250000+0800",
                 eventMessage=f"({flow}): {message}")
    event.update(overrides)
    return (json.dumps(event) + "\n").encode()


def parse(*lines):
    return list(flows._parse([*lines, FINISHED], 1, 10, {}))


class MacFlowTests(unittest.TestCase):
    def test_only_one_pair_of_counters_and_deduplicated(self):
        events = [row(1, OPEN), row(2, CLOSE), row(2, CLOSE)]
        self.assertEqual(parse(*events, *events), [(1.25, 2.25, "Chrome", "api.example.test", 579)])

    def test_no_cross_process_boot_or_provider_pairing(self):
        for mismatch in (dict(processID=8), dict(bootUUID="boot2"), dict(subsystem="other"),
                         dict(processImagePath="/System/Example/Unrelated"), dict(flow=9)):
            with self.subTest(mismatch=mismatch):
                self.assertEqual(parse(row(1, OPEN), row(2, CLOSE, **mismatch)), [])
                self.assertEqual(parse(row(1, OPEN, **mismatch), row(2, CLOSE)), [])

    def test_only_helper_is_a_remote_candidate(self):
        for name, expected in [("com.openai.codex.helper", "Codex Helper"),
                               ("com.openai.codex.helper.plugin", "Codex Helper"),
                               ("com.openai.codex.cli", "Codex"),
                               ("com.openai.codex.helperx", "Codex")]:
            opened = OPEN.replace("com.google.Chrome.helper", name)
            self.assertEqual(parse(row(1,opened),row(2,CLOSE))[0][2],expected)

    def test_only_complete_streams_in_interval(self):
        for events in ([row(0, OPEN), row(2, CLOSE)], [row(1, OPEN), row(10, CLOSE)],
                       [row(1, OPEN.replace("stream", "datagram")), row(2, CLOSE)],
                       [row(1, OPEN), row(2, CLOSE.replace("123", "0").replace("456", "0"))],
                       [row(3, OPEN), row(2, CLOSE)], [row(2, CLOSE)], [row(2, OPEN)]):
            self.assertEqual(parse(*events), [])

    def test_no_private_values_in_labels(self):
        for name, label in (("", "IP 地址"), ("192.0.2.9", "IP 地址"), ("::1", "IP 地址"),
                            ("https://a.test/path?key=123", "未识别"), ("<private>", "未识别"),
                            ("user@a.test", "未识别"), ("not_a_domain", "未识别")):
            msg = OPEN.replace("API.Example.Test.", name).replace("com.google.Chrome.helper", "/tmp/name")
            self.assertEqual(parse(row(1, msg), row(2, CLOSE))[0][2:4], ("未识别", label))
        self.assertEqual(flows._app("node-abcd"), "Node.js")
        self.assertEqual(flows._app("node_AB12"), "Node.js")
        self.assertEqual(flows._app("com.openai.codex.helper"), "Codex")
        self.assertEqual(flows._app("language_server"), "语言服务器")

    def test_pending_size_and_age(self):
        pending = {}
        with patch.object(flows, "_LIMIT", 1), patch.object(flows, "_TTL", 2):
            events = [row(1, OPEN), row(2, OPEN, 2), row(3, CLOSE), row(5, CLOSE, 2), FINISHED]
            self.assertEqual(list(flows._parse(events, 1, 10, pending)), [])
        self.assertEqual(pending, {})

    @patch.object(flows.sys, "platform", "darwin")
    @patch.object(flows.subprocess, "Popen")
    def test_half_open_windows_and_failed_poll(self, popen):
        proc = MagicMock()
        popen.return_value.__enter__.return_value = proc
        proc.wait.return_value = 0
        data = row(1, OPEN) + row(3, CLOSE)
        pending = {}
        proc.stdout = io.BytesIO(data + FINISHED)
        self.assertEqual(list(flows.iter_flows(1, 3, pending)), [])
        self.assertEqual(list(pending.values()), [(1.25, "Chrome", "api.example.test")])
        args = popen.call_args.args[0]
        self.assertEqual(args[:2], ["/usr/bin/log", "show"])
        self.assertIn(flows._EXTENSION, args[args.index("--predicate") + 1])
        for body, code in ((data, 0), (data + FINISHED, 1), (b"malformed", 0)):
            proc.stdout = io.BytesIO(body)
            proc.wait.return_value = code
            with self.assertRaises(RuntimeError):
                list(flows.iter_flows(3, 5, pending))
            self.assertEqual(len(pending), 1)
        proc.stdout = io.BytesIO(data + FINISHED)
        proc.wait.return_value = 0
        self.assertEqual(list(flows.iter_flows(3, 5, pending)), [(1.25, 3.25, "Chrome", "api.example.test", 579)])
        self.assertEqual(pending, {})

    @patch.object(flows.sys, "platform", "win32")
    @patch.object(flows.subprocess, "Popen")
    def test_unsupported_os(self, popen):
        with self.assertRaises(RuntimeError):
            list(flows.iter_flows(1, 5))
        popen.assert_not_called()
