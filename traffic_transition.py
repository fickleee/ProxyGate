"""Sample a running 2.1.17 relay until it exits. Do not change the forwarding path."""
from collections import Counter
from contextlib import closing
import re
import time

from scripts.codex_route_meter import samples
from traffic import TrafficMeter, UNKNOWN, _domain
from traffic_apps import resolve_apps
from traffic_routes import resolve_routes

LABEL = "未识别（网关采样）"


class Outbound:
    """One side only. Exclude both gateway listeners and all other process rows."""
    def __init__(self, status):
        self.pid = status["pid"]
        self.ports = {b["port"]: b["name"] for b in status["backends"] if b["port"] != 37482}
        self.listeners = {status["listen_port"], status.get("shadow_port")}
        self.prev = None
        self.now = {}
        self.clients = {}
        self.last_clients = None
        self.client_deltas = {}
        self.owners = {}
        self.owner = self.listener = False

    def feed(self, line):
        parts = line.strip().split(",")
        if parts[:3] == ["", "bytes_in", "bytes_out"]:
            result = {}
            # These are the same bytes from the client's side. Use them
            # exclusively for attribution, never in the outbound total.
            self.client_deltas = {}
            if self.listener and self.last_clients is not None:
                for pair, amount in self.clients.items():
                    previous = self.last_clients.get(pair, 0)
                    if amount < previous:
                        self.owners.pop(pair, None)
                        previous = 0
                    if amount > previous:
                        self.client_deltas[pair] = amount-previous
            self.last_clients = self.clients if self.listener else None
            self.clients = {}
            if self.listener and self.prev is not None:
                for pair, (up, down) in self.now.items():
                    u, d = self.prev.get(pair, (0, 0))
                    if u > up or d > down:
                        u = d = 0
                    if (up, down) != (u, d):
                        result[pair] = (up-u, down-d)
            self.prev = self.now if self.listener else None
            self.owner = self.listener = False
            self.now = {}
            return result if self.prev is not None else None
        if re.fullmatch(r".+\.\d+", parts[0]):
            self.owner = parts[0].endswith("." + str(self.pid))
        if not self.owner:
            return
        m = re.fullmatch(r"tcp4 127\.0\.0\.1:(\d+)<->(\*:\*|127\.0\.0\.1:(\d+))", parts[0])
        if not m:
            return
        port = int(m[1])
        if port in self.listeners:
            self.listener |= m[2] == "*:*"
            if m[3] and len(parts) >= 3 and all(re.fullmatch(r"[0-9]{1,19}", n) for n in parts[1:3]):
                self.clients[int(m[3]),port] = int(parts[1])+int(parts[2])
        elif m[3] and int(m[3]) in self.ports and len(parts) >= 3 and all(
                re.fullmatch(r"[0-9]{1,19}", n) for n in parts[1:3]):
            self.now[port, int(m[3])] = int(parts[2]), int(parts[1])

    def client_amounts(self):
        self.owners = {k:v for k,v in self.owners.items() if k in (self.last_clients or {})}
        missing = self.client_deltas.keys() - self.owners.keys()
        if missing:
            owners = resolve_apps(missing)
            self.owners.update({pair:owners.get(pair,UNKNOWN) for pair in missing})
        tasks = other = 0
        for pair, amount in self.client_deltas.items():
            app = self.owners.get(pair)
            if app == "Codex":
                tasks += amount
            elif app in ("Codex 桌面", "Codex Helper"):
                other += amount
        return tasks, other


def eligible(status):
    return (status and status.get("running") and status.get("version") == "2.1.17"
            and "traffic_error" not in status and status.get("instance") and status.get("pid"))


def run(folder, get_status):
    status = get_status()
    if not eligible(status) or not (folder / "traffic.sqlite3").exists():
        return
    meter = TrafficMeter(folder)
    pending = Counter()
    direct = Counter()
    next_write = 0
    while True:
        state = get_status()
        if not eligible(state) or state["instance"] != status["instance"]:
            return
        reader = Outbound(state)
        try:
            with closing(samples(reader.pid, 0, sampler=reader)) as stream:
                for deltas in stream:
                    current = get_status()
                    if not eligible(current) or current["instance"] != status["instance"]:
                        return
                    now = int(time.time())
                    hour = time.strftime("%Y-%m-%d %H", time.localtime(now))
                    tasks, other = reader.client_amounts()
                    if tasks or other:
                        direct[hour,0] += tasks
                        direct[hour,1] += other
                    names = {}
                    routes = resolve_routes(set(deltas), names)
                    for pair, (up, down) in deltas.items():
                        port = pair[1]
                        target = _domain(names[pair]) if pair in names else UNKNOWN
                        key = (hour, LABEL, target, f"{reader.ports[port]} · {port}", routes.get(pair, UNKNOWN))
                        for direction, value in enumerate([up, down]):
                            pending[key, direction] += value
                    if now >= next_write and (pending or direct or now - meter.updated >= 60):
                        rows = {k: (pending[k,0], pending[k,1]) for k, _ in pending}
                        meter._write(rows, now, {h:(direct[h,0],direct[h,1]) for h,_ in direct})
                        meter.updated = now
                        pending.clear()
                        direct.clear()
                        next_write = now + 5
                    if current["backends"] != state["backends"]:
                        break
        except Exception:
            pass
        time.sleep(5)
