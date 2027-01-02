import sqlite3
import sys
import tempfile
import unittest
from contextlib import nullcontext
from datetime import datetime
from io import BytesIO
from pathlib import Path
from unittest.mock import Mock, patch

from scripts.codex_route_meter import APP, Journal, Sampler, backend_name, record, samples
from traffic import TrafficMeter, get_traffic


PORT = 37482
HEADER = ",bytes_in,bytes_out,"
LISTEN = f"tcp4 127.0.0.1:{PORT}<->*:*,,,"


def connection(client, received, sent):
    return f"tcp4 127.0.0.1:{PORT}<->127.0.0.1:{client},{received},{sent},"


class RouteSamplerTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "darwin", "macOS nettop")
    def test_nettop_stdin_stays_open_instead_of_spinning_on_eof(self):
        import os
        import select
        def check_tty(command, *, stdin, stdout, stderr, pass_fds):
            self.assertGreater(int(command[command.index("-L") + 1]), 0)
            self.assertTrue(os.isatty(stdout))
            self.assertEqual(len(pass_fds), 1)
            self.assertFalse(select.select([stdin], [], [], 0)[0])
            os.write(pass_fds[0], b"x")
            self.assertEqual(os.read(stdin, 1), b"x")
            raise InterruptedError

        with patch("scripts.codex_route_meter.subprocess.Popen", side_effect=check_tty):
            with self.assertRaises(InterruptedError):
                next(samples(100, PORT))

    @staticmethod
    def batch(*values, status=0, tail=b""):
        rows = []
        for received, sent in values:
            rows.extend([HEADER, "verge-mihomo.100,0,0,", LISTEN,
                         connection(52123, received, sent)])
        stream = BytesIO(("\r\n".join(rows) + "\r\n").encode() + tail)
        return nullcontext((stream, Mock(wait=Mock(return_value=status))))

    def test_finite_batches_keep_delta_baseline_and_flush_last_frame_once(self):
        batches = [self.batch((100, 200), (110, 230)),
                   self.batch((115, 250), (2, 4)),
                   self.batch((2, 4), (3, 5)),
                   self.batch((90, 190), status=1)]
        with patch("scripts.codex_route_meter._nettop", side_effect=batches), \
             patch("scripts.codex_route_meter.select.select", return_value=([1], [], [])):
            self.assertEqual(list(samples(100, PORT)),
                             [(0, 0), (10, 30), (5, 20), (2, 4), (0, 0), (1, 1)])

    def test_incomplete_batch_does_not_commit_partial_frame(self):
        batch = self.batch((4, 5), (44, 55), tail=b"tcp4 127.")
        with patch("scripts.codex_route_meter._nettop", return_value=batch), \
             patch("scripts.codex_route_meter.select.select", return_value=([1], [], [])):
            self.assertEqual(list(samples(100, PORT, from_idle=True)), [(4, 5)])

    def setUp(self):
        self.sampler = Sampler(25809, PORT)
        self.assertIsNone(self.sampler.feed(HEADER))

    def frame(self, *rows, pid=25809, listen=True):
        self.assertIsNone(self.sampler.feed(f"verge-mihomo.{pid},18100,18100,"))
        if listen:
            self.assertIsNone(self.sampler.feed(LISTEN))
        for row in rows:
            self.assertIsNone(self.sampler.feed(row))
        return self.sampler.feed(HEADER)

    def test_baseline_delta_duplicates_close_and_new_peer(self):
        self.assertEqual(self.frame(connection(51113, 13000, 5100)), (0, 0))
        changed = connection(51113, 13120, 5200)
        other = connection(51114, 200, 50)
        self.assertEqual(self.frame(changed, changed, other), (320, 150))
        self.assertEqual(self.frame(changed, other), (0, 0))
        self.assertEqual(self.frame(connection(51114, 212, 51)), (12, 1))
        self.assertEqual(self.frame(), (0, 0))
        self.assertEqual(self.frame(connection(51113, 7, 8)), (7, 8))
        self.assertEqual(self.frame(connection(51113, 2, 9)), (2, 9))

    def test_resume_from_verified_idle_preserves_first_payload(self):
        self.sampler = Sampler(25809, PORT, from_idle=True)
        self.assertIsNone(self.sampler.feed(HEADER))
        self.assertEqual(self.frame(connection(51113, 100, 200)), (100, 200))
        self.assertEqual(self.frame(connection(51113, 100, 250)), (0, 50))
        self.assertIsNone(self.frame(listen=False))
        self.assertEqual(self.frame(connection(51113, 300, 300)), (0, 0))

    def test_only_target_process_and_inbound_loopback_tcp(self):
        self.assertEqual(self.frame(), (0, 0))
        self.assertEqual(self.frame(
            "tcp4 127.0.0.1:51113<->127.0.0.1:37482,10,11,",
            "tcp4 127.0.0.1:51114<->127.0.0.1:37481,12,13,",
            "tcp4 127.0.0.1:37481<->127.0.0.1:51113,12,13,",
            "tcp4 127.0.0.1:37482<->192.0.2.1:51115,14,15,",
            "udp4 127.0.0.1:37482<->127.0.0.1:51116,16,17,",
            connection(51117, 20, 30),
            LISTEN,
            "verge-mihomo.99999,800,900,",
            connection(51118, 800, 900),
            listen=False,
        ), (20, 30))

    def test_lost_listener_or_wrong_pid_restarts_baseline(self):
        self.assertEqual(self.frame(), (0, 0))
        for missing in ({"listen": False}, {"pid": 99999}):
            with self.subTest(missing=missing):
                self.assertIsNone(self.frame(connection(51113, 500, 700), **missing))
                self.assertEqual(self.frame(connection(51113, 900, 950)), (0, 0))
                self.assertEqual(self.frame(connection(51113, 904, 958)), (4, 8))


class RouteRecordTests(unittest.TestCase):
    def test_locked_database_retries_delta_without_touching_other_lanes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meter = TrafficMeter(root)
            stamp = datetime.now().replace(minute=5, second=0)
            now = int(stamp.timestamp())
            key = (stamp.strftime("%Y-%m-%d %H"), "Codex", "example.org", "Clash · 37481", "direct")
            meter._write({key: (110, 220)}, now)
            journal = Journal(meter.db, PORT)
            with patch("scripts.codex_route_meter.record", side_effect=sqlite3.OperationalError("locked")):
                journal.add(now, 130, 50)
            journal.add(now + 1, 10, 4)
            journal.flush()
            journal.flush()
            totals = get_traffic(root, 1)
            self.assertEqual((totals["up"], totals["down"]), (250, 274))
            self.assertEqual({x["name"] for x in totals["backends"]}, {"Clash · 37481", backend_name(PORT)})
            self.assertEqual(get_traffic(root, 1, "", APP)["up"], 140)
            self.assertEqual(get_traffic(root, 1, "", "Codex")["up"], 110)

    def test_zero_visible_deltas_add_and_gateway_heartbeat_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meter = TrafficMeter(root)
            meter.flush()
            stamp = datetime(2026, 1, 2, 9, 10)
            now, day = int(stamp.timestamp()), stamp.date().isoformat()
            before = get_traffic(root, 1, day)
            record(meter.db, now, PORT, 0, 0)
            zero = get_traffic(root, 1, day, APP)
            self.assertEqual(zero["apps"], [{"name": APP, "up": 0, "down": 0}])
            record(meter.db, now + 1, PORT, 20, 5)
            record(meter.db, now + 2, PORT, 1, 2)
            record(meter.db, now + 3600, PORT, 8, 10)
            report = get_traffic(root, 1, day, APP)
            self.assertEqual(report["backends"], [{"name": backend_name(PORT), "up": 29, "down": 17}])
            self.assertEqual(report["hours"][9], {"hour": 9, "up": 21, "down": 7})
            self.assertEqual(report["hours"][10], {"hour": 10, "up": 8, "down": 10})
            for key in ("started_at", "updated_at"):
                self.assertEqual(report[key], before[key])
