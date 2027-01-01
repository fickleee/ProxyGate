"""Optional macOS source comparison. Never add these observations to gateway totals."""
from collections import Counter
from contextlib import closing
from datetime import date, timedelta
import sqlite3
import time

from traffic import RETENTION_DAYS, UNKNOWN
from traffic_categories import classify
from traffic_macos_flows import iter_flows


class SourceComparison:
    """One background reader in the manager, independent of forwarding and the engine DB."""
    def __init__(self, folder):
        self.main = folder / "traffic.sqlite3"
        self.path = folder / "traffic-source.sqlite3"
        self.pending = {}
        self.resume = None
        self.error = ""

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
            state = db.execute("SELECT started,updated FROM progress WHERE id=1").fetchone()
            first, cursor = state or (max(since, now - 86400),) * 2
            if cursor >= now:
                return False
            # Rebuild in-memory opens after restart, but book only newly closed flows.
            cursor = max(cursor, now - 86400)
            begin = cursor if self.resume == cursor else max(first, cursor - 3600)
            end = min(now, cursor + 1800)
            pending = self.pending.copy()
            rows = Counter()
            for opened, closed, app, target, size in iter_flows(begin, end, pending):
                if opened >= first and cursor <= closed < end:
                    rows[time.strftime("%Y-%m-%d %H", time.localtime(closed)), app, target] += size
            # Advance the checkpoint and data in a single transaction. Never store flow IDs.
            with db:
                db.execute("INSERT OR REPLACE INTO progress VALUES(1,?,?)", (first, end))
                db.executemany("""INSERT INTO sources VALUES(?,?,?,?)
                                  ON CONFLICT DO UPDATE SET amount=amount+excluded.amount""",
                               (key + (value,) for key, value in rows.items()))
                db.execute("DELETE FROM sources WHERE hour < ?",
                           (str(date.today() - timedelta(days=RETENTION_DAYS-1)),))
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
        except sqlite3.Error:
            result["error"] = "读取扩展汇总失败，稍后自动重试。"
        return result
