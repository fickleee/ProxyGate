"""Codex gateway counters and independently observed controller sessions.

Only aggregate bytes already in the gateway ledger. Never add the extension
view to it. A signed desktop handshake alone is not proof of a reconnect.
"""
from collections import Counter
from datetime import date, datetime, timedelta
import time


def gateway_breakdown(db, first, last):
    args = (first, last + " 24")
    local = other = hosted = 0
    has_lane = False
    for app, host, amount in db.execute("""
            SELECT app, destination, sum(up+down) FROM usage
            WHERE hour>=? AND hour<? AND app IN ('Codex','Codex 远控（采样）','Codex 桌面','Codex Helper')
            GROUP BY app,destination""", args):
        if app == "Codex 远控（采样）":
            has_lane = True
            hosted += amount
        elif app == "Codex" and host in ("api.openai.com", "chatgpt.com", "codex-cloud-backend.chatgpt.com",
                                         "codex-cloud-environments.chatgpt.com"):
            # An estimate of work on this machine, not proof of who initiated the task.
            local += amount
        else:
            other += amount
    # A pre-meter Mac gateway can optionally sample the direct client side
    # separately. It already contributes to the outbound estimate in usage.
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='codex_clients'").fetchone():
        extra = db.execute("""SELECT sum(tasks),sum(other) FROM codex_clients
                              WHERE hour>=? AND hour<?""", args).fetchone()
        local += extra[0] or 0
        other += extra[1] or 0
    return dict(local=local, other_gateway=other, hosted=hosted if has_lane else None,
                remote=None, other=None, session_count=0, reconnects=0, updated_at=0, error="", sessions=[])


def _reconnect(events, signed):
    # Only a successful transition with a preceding retry for the same host
    # counts. Several failed retries can precede a single restored transport.
    attempts = {}
    successes = []
    for ts, kind, value in events:
        if not signed - 30 <= ts < signed + 15:
            continue
        key, _, device = kind.partition(":")
        if not device:
            continue
        if key == "attempt" and ts <= signed:
            attempts[device] = value
        elif key in ("attempt", "disconnect"):
            attempts.pop(device, None)
        elif key == "connected":
            if ts >= signed:
                successes.append(attempts.get(device))
            attempts.pop(device, None)
    if len(successes) == 1 and successes[0]:
        return True, successes[0]
    return None, None


def correlate(events, candidates, until):
    """Match exactly one Helper TCP connection to one signed handshake.

    candidates: (opened, closed or None, bytes or None). Times are Unix
    seconds. The desktop and OS clocks may differ slightly at log emission.
    """
    refresh = {}
    signs = []
    for ts, kind, pid in events:
        if kind == "refresh":
            refresh[pid] = ts
        elif kind == "signed":
            auth = refresh.pop(pid, None)
            possible = []
            if auth and 0 <= ts - auth <= 5:
                possible = [(a, b, n) for a, b, n in candidates
                            if abs(a - auth) <= .2 and a <= ts and (b is None or b >= ts)]
            signs.append((ts, possible))
    claims = Counter(a for _, matches in signs for a, _, _ in matches)
    rows = []
    for i, (stamp, matches) in enumerate(signs):
        opened, closed, amount = None, 0, None
        if len(matches) == 1 and claims[matches[0][0]] == 1:
            opened, closed, amount = matches[0]
        reconnect, attempts = _reconnect(events, stamp)
        # Response sizes are diagnostic, not network bytes. Never credit a
        # response to two adjacent starts. A short observation is marked.
        following = signs[i+1][0] if i+1 < len(signs) else until
        stop = min(until, following, stamp + 60, closed or until)
        history = [size for ts, kind, size in events if kind == "history" and stamp <= ts < stop]
        rows.append((stamp, opened, closed, amount, reconnect, attempts,
                     len(history), sum(history), int(stop < stamp+60)))
    return rows


def init_sessions(db):
    db.execute("""CREATE TABLE IF NOT EXISTS codex_sessions (
        signed REAL PRIMARY KEY, opened REAL UNIQUE, closed REAL, amount INTEGER,
        reconnect INTEGER, attempts INTEGER, history_count INTEGER, history_bytes INTEGER,
        partial INTEGER) WITHOUT ROWID""")
    db.execute("""CREATE TABLE IF NOT EXISTS codex_progress (
        id INTEGER PRIMARY KEY, updated INTEGER)""")


def save_sessions(db, rows, finished, active, cutoff, now):
    # Sessions can span multiple polls or a manager restart. Settle against
    # the original opening timestamp even when the desktop log has rotated.
    for opened, closed, size in finished:
        db.execute("""UPDATE codex_sessions SET closed=?,amount=?
                      WHERE opened=? AND amount IS NULL""", (closed, size, opened))
    for (opened,) in db.execute("SELECT opened FROM codex_sessions WHERE closed IS NULL AND opened<?",
                                (now,)).fetchall():
        if opened not in active:
            db.execute("UPDATE codex_sessions SET closed=0 WHERE opened=?", (opened,))
    for row in rows:
        # On an overlapped read the handshake can outlive the TCP close in
        # the current batch. Never erase settled evidence on such a read.
        db.execute("""INSERT INTO codex_sessions VALUES(?,?,?,?,?,?,?,?,?)
                      ON CONFLICT(signed) DO UPDATE SET
                        opened=coalesce(codex_sessions.opened,excluded.opened),
                        closed=CASE WHEN codex_sessions.opened IS NULL THEN excluded.closed
                                    ELSE codex_sessions.closed END,
                        amount=coalesce(codex_sessions.amount,excluded.amount),
                        reconnect=coalesce(codex_sessions.reconnect,excluded.reconnect),
                        attempts=coalesce(codex_sessions.attempts,excluded.attempts),
                        history_count=max(codex_sessions.history_count,excluded.history_count),
                        history_bytes=max(codex_sessions.history_bytes,excluded.history_bytes),
                        partial=min(codex_sessions.partial,excluded.partial)
                      WHERE codex_sessions.partial=1 OR codex_sessions.opened IS NULL
                            OR codex_sessions.reconnect IS NULL""", row)
    db.execute("DELETE FROM codex_sessions WHERE coalesce(nullif(closed,0),signed)<?", (cutoff,))
    db.execute("INSERT OR REPLACE INTO codex_progress VALUES(1,?)", (now,))


def session_report(db, first, last, observed, error=""):
    progress = db.execute("SELECT updated FROM codex_progress WHERE id=1").fetchone()
    if not progress:
        return dict(error=error or "正在补录远控连接")
    until = progress[0]
    lo = datetime.fromisoformat(first).timestamp()
    hi = datetime.combine(date.fromisoformat(last) + timedelta(days=1), datetime.min.time()).timestamp()
    sessions = []
    # Use the close date to reconcile against the extension, including a
    # connection spanning midnight. Unsettled rows use their start date.
    for stamp, opened, closed, size, reconnected, attempts, count, amount, partial in db.execute("""
            SELECT * FROM codex_sessions
            WHERE coalesce(nullif(closed,0),signed)>=? AND coalesce(nullif(closed,0),signed)<?
            ORDER BY signed DESC""", (lo, hi)):
        sessions.append(dict(start=opened or stamp, end=closed, bytes=size,
                             reconnect=bool(reconnected) if reconnected is not None else None,
                             attempts=attempts, history_count=count, history_bytes=amount,
                             partial=bool(partial)))
    matched = sum(row["bytes"] or 0 for row in sessions)
    if matched > observed:
        error = error or "扩展汇总与连接记录暂时不一致，已暂停计算未确认量。"
    if until < time.time()-360 and not error:
        error = "正在补录或等待更新，部分连接可能尚未显示。"
    return dict(remote=matched if any(r["bytes"] is not None for r in sessions) else None,
                other=observed-matched if observed >= matched else None, session_count=len(sessions),
                reconnects=sum(r["reconnect"] is True for r in sessions), sessions=sessions,
                updated_at=until, error=error)
