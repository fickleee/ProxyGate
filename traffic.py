"""Device-local, hourly TCP totals. No payload, port pair or per-request log on disk."""
from contextlib import closing
from datetime import date, datetime, timedelta
import os
import re
import sqlite3
import threading
import time

from traffic_apps import resolve_apps
from traffic_categories import classify, inferred_app
from traffic_codex import gateway_breakdown
from traffic_routes import resolve_routes
from traffic_tls import MAX_PREFIX, client_hello_name

UNKNOWN = "未识别"
RETENTION_DAYS = 30


def _domain(raw):
    try:
        host = raw.decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return UNKNOWN
    if re.fullmatch(r"[0-9.]+", host) or ":" in host:
        return "IP 地址"
    if len(host) > 253 or not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", host):
        return UNKNOWN
    return host


def _target(data):
    """Return None for an incomplete prefix. Inspect only the initial client handshake."""
    if data.startswith(b"\x05"):
        if len(data) < 2:
            return None
        # Only parse the no-auth SOCKS5 greeting. Never inspect password exchanges.
        pos = 2 + data[1]
        if len(data) < pos:
            return None
        if b"\0" not in data[2:pos]:
            return UNKNOWN
        req = data[pos:]
        if len(req) < 4:
            return None
        if not req.startswith(b"\x05\x01\0"):
            return UNKNOWN
        if req[3] in (1, 4):
            return "IP 地址" if len(req) >= (10 if req[3] == 1 else 22) else None
        if req[3] != 3:
            return UNKNOWN
        if len(req) < 5 or len(req) < 7 + req[4]:
            return None
        return _domain(req[5:5 + req[4]])
    if not (65 <= data[0] <= 90):
        return UNKNOWN
    if b"\n" not in data:
        return None
    parts = data.split(b"\n", 1)[0].split()
    if len(parts) != 3 or not parts[2].startswith(b"HTTP/"):
        return UNKNOWN
    target = parts[1]
    if parts[0] != b"CONNECT":
        if not target.startswith((b"http://", b"https://")):
            return UNKNOWN
        target = target.split(b"//", 1)[1]
    # No URL parser cache: query strings and credentials must not outlive the request.
    authority = re.split(rb"[/#?]", target, maxsplit=1)[0].rsplit(b"@", 1)[-1]
    if authority.startswith(b"["):
        return "IP 地址"
    return _domain(authority.split(b":", 1)[0])


class Transfer:
    def __init__(self, flow, peer, upstream, backend):
        self.flow = flow
        self.peer, self.upstream, self.backend = peer, upstream, backend
        self.app = self.route = UNKNOWN
        self.prefix = b""
        self.inspecting = True
        self._hello = None
        self._headers = None
        self._header_size = 0
        self.destination = None
        self.up = self.down = self.attempts = 0
        self.next_id_at = 0.0

    def inspect(self, chunk):
        # This is observational. A bad or unsupported handshake must never tear down a relay.
        if not self.inspecting or not chunk:
            return
        try:
            self._inspect(chunk)
        except Exception:
            self.stop_inspecting()

    def stop_inspecting(self):
        self.inspecting = False
        self.prefix = b""
        self._hello = self._headers = None

    def _inspect(self, chunk):
        if self._hello is not None:
            return self._inspect_tunnel(chunk)
        data = self.prefix + chunk[:1024 - len(self.prefix)]
        name = _target(data)
        if name is None and len(data) < 1024:
            self.prefix = data
            return
        original = self.prefix + chunk
        self.prefix = b""
        self.destination = name or UNKNOWN
        if name != "IP 地址" or not data.startswith((b"CONNECT ", b"\x05")):
            self.stop_inspecting()
            return
        self._hello = bytearray()
        if data.startswith(b"\x05"):
            start = 2 + data[1]
            length = 7 + data[start+4] if data[start+3] == 3 else {1: 10, 4: 22}[data[start+3]]
            self._inspect_tunnel(original[start+length:])
        else:
            self._headers = b""
            self._inspect_tunnel(original)

    def _inspect_tunnel(self, chunk):
        if self._headers is not None:
            data = self._headers + chunk
            end = re.search(rb"\r?\n\r?\n", data)
            if not end:
                self._header_size += len(chunk)
                if self._header_size >= MAX_PREFIX:
                    self.stop_inspecting()
                    return
                # Retain only line endings split across chunks, never header values.
                self._headers = re.search(rb"[\r\n]{0,3}\Z", data[-3:])[0]
                return
            self._headers = None
            chunk = data[end.end():]
        if not chunk:
            return
        self._hello.extend(chunk[:MAX_PREFIX-len(self._hello)])
        raw = client_hello_name(self._hello)
        if raw is None and len(self._hello) < MAX_PREFIX:
            return
        if raw:
            name = _domain(raw)
            if name not in ("IP 地址", UNKNOWN):
                self.destination = name
        self.stop_inspecting()


class TrafficMeter:
    """One sampler for all connections. Neither disk nor owner lookups run on the relay."""
    def __init__(self, folder):
        self.db = folder / "traffic.sqlite3"
        self.started = int(time.time())
        self.updated = 0
        self.error = ""
        self._lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._active = set()
        self._pending = {}
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._last_id_at = 0.0
        self._last_retry_at = 0.0
        self._thread = threading.Thread(target=self._run, name="traffic-meter", daemon=True)

    def start(self):
        self._thread.start()

    def close(self):
        self._stop.set()
        self._wake.set()
        self._thread.join(timeout=3)
        try:
            self.flush()
        except Exception:
            self.error = "本机流量写入失败"

    def begin(self, flow, client, upstream, port, name, app=None):
        try:
            peer = (client.getpeername()[1], client.getsockname()[1])
            pair = (upstream.getsockname()[1], port)
        except (IndexError, OSError, TypeError):
            peer = pair = None
        transfer = Transfer(flow, peer, pair, f"{name} · {port}")
        if app:
            transfer.app = app
        with self._lock:
            self._active.add(transfer)
        if peer and transfer.app == UNKNOWN:
            self._wake.set()
        return transfer

    def finish(self, transfer):
        transfer.stop_inspecting()
        with self._lock:
            self._active.remove(transfer)
            self._collect(transfer, time.strftime("%Y-%m-%d %H"))

    def _collect(self, t, hour):
        up = t.flow.get("up_bytes", 0)
        down = t.flow.get("down_bytes", 0)
        if (up, down) == (t.up, t.down):
            return
        key = (hour, t.app, t.destination or UNKNOWN, t.backend, t.route)
        old_up, old_down = self._pending.get(key, (0, 0))
        self._pending[key] = old_up + up - t.up, old_down + down - t.down
        t.up, t.down = up, down

    def _identify(self):
        now = time.monotonic()
        with self._lock:
            batch = [t for t in self._active if t.peer and t.attempts < 3 and now >= t.next_id_at and
                     (t.app == UNKNOWN or t.route == UNKNOWN or t.destination == "IP 地址")]
        if not batch:
            return
        missing = [t for t in batch if t.app == UNKNOWN]
        first_peers = {t.peer for t in missing if t.attempts != 1}
        apps = resolve_apps(first_peers) if first_peers else {}
        if apps:
            # Commit fast lsof matches immediately so short-lived transfers cannot finish
            # as UNKNOWN while slower nettop/route lookups run for other connections.
            with self._lock:
                for t in missing:
                    if t in self._active and t.peer in apps:
                        t.app = apps[t.peer]
        if self._stop.is_set():
            return
        now_retry = time.monotonic()
        with self._lock:
            live_missing = {t.peer for t in missing if t in self._active and t.app == UNKNOWN}
        retry = ({t.peer for t in missing if t.attempts == 1} | ({t.peer for t in missing if t.attempts == 0} - set(apps))) & live_missing
        if retry and (now_retry - self._last_retry_at) >= 0.5:
            self._last_retry_at = now_retry
            retry_apps = resolve_apps(retry, retry=True)
            if retry_apps:
                with self._lock:
                    for t in missing:
                        if t in self._active and t.peer in retry_apps:
                            t.app = retry_apps[t.peer]
        if self._stop.is_set():
            return
        targets = {}
        routes = resolve_routes({t.upstream for t in batch if t.route == UNKNOWN or
                                 t.destination in (None, UNKNOWN, "IP 地址")}, targets)
        done_at = time.monotonic()
        with self._lock:
            for t in batch:
                if t in self._active:
                    t.route = routes.get(t.upstream, t.route)
                    if t.destination in (UNKNOWN, "IP 地址") and t.upstream in targets:
                        name = _domain(targets[t.upstream])
                        if name not in (UNKNOWN, "IP 地址"):
                            t.destination = name
                    t.attempts += 1
                    t.next_id_at = done_at + (0.5 if t.attempts == 1 else 1.5)

    def _run(self):
        due = 0
        while not self._stop.is_set():
            self._wake.clear()
            try:
                now_mono = time.monotonic()
                if now_mono - self._last_id_at >= 0.12:
                    self._last_id_at = now_mono
                    self._identify()
            except Exception:
                # A missing controller or restricted process table must not stop accounting.
                pass
            try:
                if time.monotonic() >= due:
                    due = time.monotonic() + 5
                    self.flush()
            except Exception:
                self.error = "本机流量写入失败，正在重试"
            if self._stop.is_set():
                break
            if self._wake.wait(0.5):
                # Coalesce bursts of simultaneous new connections before spawning a snapshot.
                self._stop.wait(0.05)
        try:
            self.flush()
        except Exception:
            self.error = "本机流量写入失败"

    def flush(self):
        with self._flush_lock:
            now = int(time.time())
            hour = time.strftime("%Y-%m-%d %H", time.localtime(now))
            with self._lock:
                for t in self._active:
                    self._collect(t, hour)
                if not self._pending and 0 <= now - self.updated < 60:
                    return
                rows, self._pending = self._pending, {}
            try:
                self._write(rows, now)
            except Exception:
                with self._lock:
                    for key, (up, down) in rows.items():
                        more_up, more_down = self._pending.get(key, (0, 0))
                        self._pending[key] = up + more_up, down + more_down
                raise
            self.updated, self.error = now, ""

    def _write(self, rows, now, sampled_clients=None):
        first = not self.updated or not self.db.exists()
        with closing(sqlite3.connect(self.db, timeout=.5)) as db, db:
            if first:
                if os.name != "nt":
                    self.db.chmod(0o600)
                db.execute("""CREATE TABLE IF NOT EXISTS usage (
                    hour TEXT, app TEXT, destination TEXT, backend TEXT, route TEXT,
                    up INTEGER, down INTEGER,
                    PRIMARY KEY(hour,app,destination,backend,route)) WITHOUT ROWID""")
                db.execute("CREATE TABLE IF NOT EXISTS collection (id INTEGER PRIMARY KEY, started INTEGER, updated INTEGER)")
            today = datetime.fromtimestamp(now).date()
            if sampled_clients:
                db.execute("""CREATE TABLE IF NOT EXISTS codex_clients (
                              hour TEXT PRIMARY KEY,tasks INTEGER,other INTEGER) WITHOUT ROWID""")
                db.executemany("""INSERT INTO codex_clients VALUES(?,?,?)
                                  ON CONFLICT(hour) DO UPDATE SET tasks=tasks+excluded.tasks,
                                  other=other+excluded.other""",
                               ((h,u,d) for h,(u,d) in sampled_clients.items()))
            if first or today != datetime.fromtimestamp(self.updated).date():
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='codex_clients'").fetchone():
                    db.execute("DELETE FROM codex_clients WHERE hour < ?",
                               ((today - timedelta(days=RETENTION_DAYS-1)).isoformat(),))
                db.execute("DELETE FROM usage WHERE hour < ?",
                           ((today - timedelta(days=RETENTION_DAYS-1)).isoformat(),))
            db.executemany("""INSERT INTO usage VALUES (?,?,?,?,?,?,?)
                              ON CONFLICT DO UPDATE SET up=up+excluded.up, down=down+excluded.down""",
                           (key + value for key, value in rows.items()))
            db.execute("""INSERT INTO collection VALUES(1,?,?)
                          ON CONFLICT(id) DO UPDATE SET updated=excluded.updated""", (self.started, now))


def _rank(counts):
    return [dict(name=k, up=u, down=d) for k, (u, d) in
            sorted(counts.items(), key=lambda item: (-sum(item[1]), item[0]))]


def get_traffic(folder, period=7, day="", app="", category="", backend=""):
    if period not in (1, 7, 30) or not all(isinstance(v, str) for v in (app, category, backend)):
        raise ValueError("无效的查询范围")
    last = date.fromisoformat(day) if day else date.today()
    first = last - timedelta(days=0 if day else period-1)
    days = {str(first+timedelta(days=i)): (0, 0) for i in range((last-first).days+1)}
    hours = {i: (0, 0) for i in range(24)} if first == last else {}
    groups = {name: {} for name in ("apps", "destinations", "backends", "routes", "categories")}
    coverage = dict(named=0, identified=0, relay=0, inferred=0)
    target_categories = {}
    path = folder / "traffic.sqlite3"
    if not path.exists():
        return {"ok": False, "error": "尚未收到网关统计，请检查网关是否运行"}
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        db.execute("BEGIN")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "collection" not in tables or "usage" not in tables:
            return {"ok": False, "error": "尚未收到网关统计，请检查网关是否运行"}
        row = db.execute("SELECT started,updated FROM collection WHERE id=1").fetchone()
        if not row:
            return {"ok": False, "error": "尚未收到网关统计，请检查网关是否运行"}
        started, updated = row
        codex = gateway_breakdown(db, str(first), str(last))
        sql = "SELECT hour,app,destination,backend,route,up,down FROM usage WHERE hour>=? AND hour<?"
        args = [str(first), str(last + timedelta(days=1))]
        if backend:
            sql += " AND backend=?"
            args.append(backend)
        for hour, owner, target, exit_name, route, up, down in db.execute(sql, args):
            service = classify(target, owner)
            if category and service != category:
                continue
            relay = owner == "ProxyBridge 中转"
            identified = not relay and owner not in (UNKNOWN, "Codex 远控（采样）", "未识别（网关采样）")
            hint = inferred_app(target) if relay or owner == UNKNOWN else ""
            application = owner
            if hint:
                application = hint + ("（中转推测）" if relay else "（推测）")
            elif owner == UNKNOWN and target == "IP 地址":
                application = "未识别（仅 IP）"
            if app and app != application:
                continue
            total = up + down
            if service not in ("IP 地址", "远控通道", UNKNOWN):
                coverage["named"] += total
            if identified:
                coverage["identified"] += total
            if relay:
                coverage["relay"] += total
            if hint:
                coverage["inferred"] += total
            if target_categories.setdefault(target, service) != service:
                target_categories[target] = "按应用区分"
            u, d = days[hour[:10]]
            days[hour[:10]] = u+up, d+down
            if hours:
                idx = int(hour[-2:])
                u, d = hours[idx]
                hours[idx] = u+up, d+down
            for table, key in zip(groups.values(), (application, target, exit_name, route, service)):
                u, d = table.get(key, (0, 0))
                table[key] = u+up, d+down
    ranked = {key: _rank(table) for key, table in groups.items()}
    for item in ranked["destinations"]:
        item["category"] = target_categories[item["name"]]
    return dict(ok=True, started_at=started, updated_at=updated, error="", coverage=coverage, codex=codex,
                up=sum(v[0] for v in days.values()), down=sum(v[1] for v in days.values()),
                days=[dict(date=k, up=u, down=d) for k,(u,d) in days.items()],
                hours=[dict(hour=k, up=u, down=d) for k,(u,d) in hours.items()],
                **ranked)
