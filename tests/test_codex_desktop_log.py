from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from codex_desktop_log import read_events


START = datetime(2024, 12, 31, 23, 59, 57, tzinfo=timezone.utc).timestamp()
CLIENT = "[remote-control-websocket] "
REFRESH = CLIENT + "remote_control_client_refresh_finish_response"
SIGNED = (CLIENT + "remote_control_websocket_device_key_challenge_signed "
          "targetPath=/backend-api/codex/remote/control/client targetOrigin=https://chatgpt.com")
HISTORY = ("[AppServerConnection] response_routed hostKind=remote "
           "method=thread/items/list responseBytes=1234 errorCode=null")
STATE = ("[AppServerConnection] app_server_connection.state_changed "
         "hostId=remote-control:sample transport=websocket ")
ATTEMPT = STATE + "previous=error next=connecting cause=start_process reconnectAttempt=2"
CONNECTED = STATE + "previous=connecting next=connected"
DISCONNECT = STATE + "previous=connected next=error"


def line(offset, message):
    stamp = datetime.fromtimestamp(START + offset, timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%S.%fZ info ") + message + "\n"


class DesktopLogTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, text, folder="2024/12/31", name="desktop-sample-3574-t0-i1-032602-0.log"):
        path = self.root / folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())
        return path

    def read(self, start=START, end=START + 6):
        return read_events(start, end, self.root)

    def test_utc_boundaries_rotation_and_pid(self):
        self.write(line(-1, REFRESH) + line(.125, SIGNED) + line(0, REFRESH))
        self.write(line(.125, SIGNED).replace("\n", "\r\n"), "2024/12")
        self.write(line(5, REFRESH), "2025/01", "desktop-test-81-t1-i1-000000-4.log")
        self.write(line(4, HISTORY) + line(6, HISTORY), "2025/01/01")
        self.assertEqual(self.read(), [
            (START, "refresh", 3574), (START + .125, "signed", 3574),
            (START + 4, "history", 1234), (START + 5, "refresh", 81),
        ])

    def test_check_utc_and_local_directories_for_same_instant(self):
        class LocalClock(datetime):
            @classmethod
            def fromtimestamp(cls, ts, tz=None):
                return datetime.fromtimestamp(ts, tz or timezone(timedelta(hours=8)))

        self.write(line(0, HISTORY), "2024/12/31")
        self.write(line(1, HISTORY), "2025/01/01")
        with patch("codex_desktop_log.datetime", LocalClock):
            self.assertEqual(self.read(end=START+2),
                             [(START, "history", 1234), (START+1, "history", 1234)])

    def test_client_requires_correct_source_pid_and_exact_endpoint(self):
        invalid = [
            REFRESH.replace(CLIENT, "[another] "), REFRESH + "_other",
            SIGNED.replace("chatgpt.com", "chatgpt.com.example"),
            SIGNED.replace("/client", "/client/extra"), SIGNED.replace("https:", "http:"),
        ]
        self.write("".join(line(1, event) for event in invalid))
        self.write(line(1, SIGNED) + line(2, REFRESH), name="missing-pid.log")
        self.assertEqual(self.read(), [])

    def test_history_success_only_and_same_timestamp_distinct_requests(self):
        invalid = [
            HISTORY.replace("=remote", "=local"), HISTORY.replace("/list", "/list_more"),
            HISTORY.replace("null", "-1"), HISTORY + " error=true", HISTORY + " success=false",
            HISTORY.replace("1234", "2.3"), HISTORY.replace("1234", "-2"),
            HISTORY.replace("1234", "9"*100), HISTORY.replace("responseBytes=", "bytes="),
        ]
        self.write("".join(line(1, event) for event in invalid)
                   + line(1, HISTORY + " requestId=first") * 2
                   + line(1, HISTORY + " requestId=second"))
        self.assertEqual(self.read(), [(START + 1, "history", 1234)] * 2)

    def test_connection_transitions_use_only_anonymous_host_groups(self):
        events = [ATTEMPT, CONNECTED, DISCONNECT + " closeCode=1006",
                  ATTEMPT.replace("sample", "other"), DISCONNECT + " closeCode=null"]
        self.write("".join(line(i, event) for i, event in enumerate(events)))
        rows = self.read()
        self.assertEqual([(k.split(":")[0], v) for _, k, v in rows], [
            ("attempt", 2), ("connected", 0), ("disconnect", 1006), ("attempt", 2), ("disconnect", 0),
        ])
        labels = [k.split(":")[1] for _, k, v in rows]
        self.assertTrue(all(label.isdigit() for label in labels))
        self.assertEqual(len(set(labels[:3] + labels[4:])), 1)
        self.assertNotEqual(labels[0], labels[3])
        self.assertEqual(rows[1:], self.read(start=START+1))

    def test_skip_non_matching_state_transitions(self):
        invalid = [
            ATTEMPT.replace("error", "idle"), ATTEMPT.replace("start_process", "other"),
            ATTEMPT.replace("=2", "=null"), CONNECTED.replace("websocket", "ssh"),
            CONNECTED.replace("remote-control:", "ssh:"), DISCONNECT.replace("connected", "connecting"),
        ]
        self.write("".join(line(1, event) for event in invalid))
        self.assertEqual(self.read(), [])

    def test_unavailable_bad_and_oversize_lines_do_not_hide_valid_records(self):
        self.assertEqual(self.read(), [])
        self.assertEqual(self.read(end=START), [])
        old = self.write(line(0, HISTORY), name="old.log")
        os.utime(old, (START-10, START-10))
        self.write("invalidZ info " + HISTORY + "\n"
                   + "a"*65537 + line(1, HISTORY)
                   + line(2, REFRESH + " extra=" + "b"*70000) + line(3, SIGNED))
        self.assertEqual(self.read(), [(START + 3, "signed", 3574)])
        with patch.object(Path, "open", side_effect=PermissionError):
            self.assertEqual(self.read(), [])
