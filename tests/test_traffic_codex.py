from contextlib import closing
from datetime import date, datetime, timedelta
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from traffic import TrafficMeter, get_traffic, UNKNOWN
from traffic_codex import correlate, init_sessions, save_sessions, session_report
from traffic_source import SourceComparison


def events(t=1000):
    return [(t-5, "attempt:1", 4), (t, "refresh", 12), (t+1, "signed", 12),
            (t+3, "connected:1", 0), (t+5, "history", 28), (t+62, "history", 12)]


class CodexTests(unittest.TestCase):
    def test_handshake_not_all_helper_traffic_and_only_one_retry(self):
        [r] = correlate(events(), [(999.997, 1200, 15000), (1001, 1003, 200)], 1300)
        self.assertEqual(r, (1001, 999.997, 1200, 15000, True, 4, 1, 28, 0))
        for candidates in [[], [(1000, 1000.5, 10)], [(1002, 1200, 500)],
                           [(1000, 1200, 200), (1000.12, 1200, 300)]]:
            [row] = correlate(events(), candidates, 1300)
            self.assertEqual(row[1:4], (None, 0, None))

    def test_ambiguity_wrong_process_and_failed_retry(self):
        seq = [(1000, "refresh", 13), (1001, "signed", 12)]
        self.assertIsNone(correlate(seq, [(1000, 1300, 100)], 1400)[0][3])
        for seq in [[(999, "attempt:2", 1), (1001, "signed", 12), (1002, "connected:1", 0)],
                    sorted(events()+[(1002,"connected:2",0)]),
                    sorted(events()+[(1002,"disconnect:1",4000)])]:
            self.assertIsNone(correlate(seq, [], 1300)[0][4])

    def test_no_duplicate_history_overlapping_windows(self):
        rows = correlate(sorted(events()+[(1002, "refresh", 12), (1003, "signed", 12)]),
                         [(1000, 1002, 50), (1002, 1200, 100)], 1100)
        self.assertEqual(rows[0][-3:], (0, 0, 1))
        self.assertEqual(rows[1][-3:], (2, 40, 0))
        self.assertEqual(sum(r[3] for r in rows), 150)

    def test_settle_once_after_restart_without_ids_on_disk_and_retention(self):
        now = int(time.time())
        with closing(sqlite3.connect(":memory:")) as db:
            init_sessions(db)
            a = now-500
            rows = correlate(events(a), [(a, None, None)], a+30)
            save_sessions(db, rows, [], [a], now-86400, a+30)
            day = str(date.today())
            prev = str(date.today()-timedelta(days=1))
            report = session_report(db, prev, day, 15)
            self.assertIsNone(report["sessions"][0]["end"])
            self.assertIsNone(report["remote"])
            finished = [(a, now-1, 14)]
            for _ in range(2):
                save_sessions(db, [], finished, [], now-86400, now)
            report = session_report(db, prev, day, 15)
            self.assertEqual((report["remote"], report["other"], report["session_count"]), (14, 1, 1))
            self.assertEqual(report["reconnects"], 1)
            self.assertEqual(report["sessions"][0]["end"], now-1)
            save_sessions(db, [], [], [], now, now)
            self.assertEqual(session_report(db, prev, day, 0)["session_count"], 0)

    def test_midnight_close_day_preserves_ledger(self):
        at = datetime.combine(date.today(),datetime.min.time()).timestamp()
        with closing(sqlite3.connect(":memory:")) as db:
            init_sessions(db)
            flows = [(at-20, at+200, 54)]
            save_sessions(db, correlate(events(at-20),flows,at+300),flows,[],at-900,at+300)
            prev, today = str(date.today()-timedelta(days=1)), str(date.today())
            self.assertEqual(session_report(db,prev,prev,0)["session_count"], 0)
            self.assertEqual(session_report(db,today,today,54)["remote"],54)

    def test_gateway_excludes_other_clients_and_cross_filter(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            meter = TrafficMeter(folder)
            h = time.strftime("%Y-%m-%d %H")
            rows={(h,app,target,"backend",UNKNOWN):(n,0) for app,target,n in [
                ("Codex","chatgpt.com",100),("Codex","github.com",14),("Codex 桌面","chatgpt.com",8),
                ("Chrome","chatgpt.com",4),("Codex 远控（采样）","远控通道（未采集域名）",11)]}
            meter._write(rows,int(time.time()))
            data = get_traffic(folder,app="Chrome")
            self.assertEqual(data["up"], 4)
            c = data["codex"]
            self.assertEqual((c["local"],c["other_gateway"],c["hosted"]),(100,22,11))
            self.assertIsNone(c["remote"])
            with closing(sqlite3.connect(meter.db)) as db, db:
                db.execute("CREATE TABLE codex_clients(hour,tasks,other)")
                db.execute("INSERT INTO codex_clients VALUES(?,12,3)",(h,))
            data = get_traffic(folder)
            self.assertEqual(data["up"],137)
            self.assertEqual(data["codex"]["local"],112)
            self.assertEqual(data["codex"]["other_gateway"],25)

    @patch("traffic_source.read_events")
    @patch("traffic_source.iter_flows")
    def test_existing_source_replay_never_rebooks_bytes(self, flows, logs):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            meter = TrafficMeter(folder)
            t = meter.started = int(time.time())-3600
            meter.flush()
            flows.return_value = [(t+20,t+90,"Codex Helper","chatgpt.com",100),
                                  (t+5,t+60,"Codex","chatgpt.com",20)]
            logs.return_value = events(t+20)
            # Simulate the previous version, then upgrade and replay.
            old = SourceComparison(folder)
            old.update(t+500)
            new = SourceComparison(folder,folder)
            new.update(t+1000)
            q=new.report("2000-01-01","2100-01-01")
            self.assertEqual(q["total"],120)
            self.assertEqual(q["codex"]["remote"],100)
            self.assertEqual(q["codex"]["other"],20)
            self.assertEqual(get_traffic(folder)["up"],0)
            self.assertNotIn(b"attempt:1",new.path.read_bytes())
