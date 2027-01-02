"""Optional macOS source comparison. Never add these observations to gateway totals."""
from collections import Counter
from contextlib import closing
from datetime import date, timedelta
import sqlite3
import time

from traffic import RETENTION_DAYS, UNKNOWN
from traffic_categories import classify
from traffic_macos_flows import iter_flows
from codex_desktop_log import read_events
from traffic_codex import correlate, init_sessions, save_sessions, session_report


class SourceComparison:
    """One background reader in the manager, independent of forwarding and the engine DB."""
    def __init__(self, folder, desktop_logs=None):
        self.main = folder / "traffic.sqlite3"
        self.path = folder / "traffic-source.sqlite3"
        self.pending = {}
        self.resume = None
        self.error = ""
        self.desktop_logs = desktop_logs
        self.session_error = ""

    def run(self):
        while True:
            try:
                # Allow a few seconds for the unified log to finish writing.
                catching_up = self.update(int(time.time()) - 15)
                self.error = ""
            except Exception:
                catching_up = False
                self.error = "暂时无法读取扩展记录，稍后自动重试。网关统计不受影响。"
            time.sleep(2 if catching_up else 120)

    def update(self, now):
        with closing(sqlite3.connect(self.main.as_uri() + "?mode=ro", uri=True)) as db:
            since, = db.execute("SELECT started FROM collection WHERE id=1").fetchone()
        if since >= now:
            return False
        with closing(sqlite3.connect(self.path)) as db:
            if self.resume is None:
                self.path.chmod(0o600)
                db.execute("CREATE TABLE IF NOT EXISTS progress (id INTEGER PRIMARY KEY, started INTEGER, updated INTEGER)")
                db.execute("""CREATE TABLE IF NOT EXISTS sources (
                    hour TEXT, app TEXT, destination TEXT, amount INTEGER,
                    PRIMARY KEY(hour,app,destination)) WITHOUT ROWID""")
                if self.desktop_logs is not None:
                    init_sessions(db)
            state = db.execute("SELECT started,updated FROM progress WHERE id=1").fetchone()
            first, cursor = state or (max(since, now - 86400),) * 2
            cursor = max(cursor, now - 86400)
            # On upgrade replay up to a day for the new ledger, without rebooking
            # existing source totals. Rebuild still-open tunnels after a restart.
            position = cursor
            earliest = cursor - 3600
            if self.desktop_logs is not None:
                checkpoint = db.execute("SELECT updated FROM codex_progress WHERE id=1").fetchone()
                position = min(cursor, max(now-86400, checkpoint[0] if checkpoint else first))
                if self.resume is None:
                    opened = db.execute("SELECT min(opened) FROM codex_sessions WHERE closed IS NULL").fetchone()[0]
                    if opened:
                        earliest = min(earliest, int(opened)-1)
                        position = min(position, max(first, now-86400, int(opened)-1))
            if position >= now:
                return False
            begin = position if self.resume == position else max(first, now-86400, min(earliest, position))
            end = min(now, position + 1800)
            pending = self.pending.copy()
            rows = Counter()
            finished = []
            for opened, closed, app, target, size in iter_flows(begin, end, pending):
                if app == "Codex Helper" and target == "chatgpt.com" and opened >= first:
                    finished.append((opened, closed, size))
                if app == "Codex Helper":
                    app = "Codex"
                if opened >= first and cursor <= closed < end:
                    rows[time.strftime("%Y-%m-%d %H", time.localtime(closed)), app, target] += size
            active = [ts for ts, app, host in pending.values()
                      if app == "Codex Helper" and host == "chatgpt.com" and ts >= first]
            sessions = []
            if self.desktop_logs is not None:
                try:
                    events = read_events(max(first, position-120), end, self.desktop_logs)
                    sessions = correlate(events, finished + [(ts, None, None) for ts in active], end)
                    sessions = [r for r in sessions if r[0] >= position-75]
                    self.session_error = ("" if self.desktop_logs.is_dir() else
                                          "未找到 Codex 桌面日志，无法核对主动远控。")
                except Exception:
                    self.session_error = "无法读取远控日志，未能匹配的流量将保留为未确认。"
            # Advance the checkpoint and data in a single transaction. Never store flow IDs.
            with db:
                db.execute("INSERT OR REPLACE INTO progress VALUES(1,?,?)", (first, max(cursor,end)))
                db.executemany("""INSERT INTO sources VALUES(?,?,?,?)
                                  ON CONFLICT DO UPDATE SET amount=amount+excluded.amount""",
                               (key + (value,) for key, value in rows.items()))
                cutoff = date.today() - timedelta(days=RETENTION_DAYS-1)
                db.execute("DELETE FROM sources WHERE hour < ?", (str(cutoff),))
                if self.desktop_logs is not None:
                    save_sessions(db, sessions, finished, active,
                                  time.mktime(cutoff.timetuple()), end)
            self.pending, self.resume = pending, end
            return end < now

    def report(self, first, last):
        result = dict(started_at=0, updated_at=0, total=0, named=0, rows=[], error=self.error)
        if not self.path.exists():
            return result
        try:
            with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=.5)) as db:
                db.execute("BEGIN")
                state = db.execute("SELECT started,updated FROM progress WHERE id=1").fetchone()
                if not state:
                    return result
                result["started_at"], result["updated_at"] = state
                sql = """SELECT app,destination,sum(amount) FROM sources
                         WHERE hour>=? AND hour<? GROUP BY app,destination ORDER BY sum(amount) DESC"""
                for app, target, amount in db.execute(sql, (first, last + " 24")):
                    category = classify(target, app)
                    result["total"] += amount
                    if category not in (UNKNOWN, "IP 地址"):
                        result["named"] += amount
                    result["rows"].append(dict(app=app, destination=target, category=category, bytes=amount))
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='codex_progress'").fetchone():
                    observed = sum(r["bytes"] for r in result["rows"] if r["app"] == "Codex")
                    result["codex"] = session_report(db, first, last, observed, self.session_error)
        except sqlite3.Error:
            result["error"] = "读取扩展汇总失败，稍后自动重试。"
        return result
