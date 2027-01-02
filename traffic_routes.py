"""Match gateway TCP peers to a local Clash Verge connection snapshot."""
import http.client
import json
import os
import re
import socket
import stat
import sys
from pathlib import Path


_MAX_BYTES = 2 * 1024 * 1024


def _settings():
    config = (Path.home() / "Library/Application Support" /
              "io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml")
    # Read only simple top-level scalars from Verge's generated configuration.
    with config.open(encoding="utf-8") as f:
        text = f.read(_MAX_BYTES)
    ports = {int(v) for v in re.findall(r"^(?:mixed-port|port|socks-port):[ \t]*(\d{1,5})[ \t]*$",
                                        text, re.M) if 0 < int(v) <= 65535}
    match = re.search(r"^secret:[ \t]*([^\r\n]*)", text, re.M)
    secret = match[1].strip().strip("'\"") if match else ""
    return ports, secret


def _connections(secret):
    # Never follow a configured controller URL, redirect or system proxy.
    uid = os.getuid()
    path = Path("/var/run/clash-verge-service/users") / str(uid) / "verge-mihomo.sock"
    info = path.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
        return []
    conn = http.client.HTTPConnection("localhost", timeout=0.4)
    conn.auto_open = False
    try:
        conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.sock.settimeout(0.4)
        conn.sock.connect(str(path))
        headers = {"Authorization": "Bearer " + secret} if secret else {}
        conn.request("GET", "/connections", headers=headers)
        with conn.getresponse() as response:
            if response.status != 200:
                return []
            raw = response.read(_MAX_BYTES + 1)
            if len(raw) > _MAX_BYTES:
                return []
            data = json.loads(raw)
            return data.get("connections") if isinstance(data, dict) else []
    finally:
        conn.close()


def _match(connections, pairs, targets=None):
    routes = {}
    if not isinstance(connections, list):
        return routes
    for c in connections:
        if not isinstance(c, dict):
            continue
        meta, chains = c.get("metadata"), c.get("chains")
        if (not isinstance(meta, dict) or meta.get("network") != "tcp"
                or meta.get("sourceIP") != "127.0.0.1" or not isinstance(chains, list)
                or not chains or not isinstance(chains[0], str)):
            continue
        ports = str(meta.get("sourcePort")), str(meta.get("inboundPort"))
        if not all(p.isdecimal() and len(p) <= 5 for p in ports):
            continue
        pair = int(ports[0]), int(ports[1])
        label = chains[0].strip()
        if (pair in pairs and 0 < len(label) <= 128 and "://" not in label
                and "@" not in label and not any(ord(c) < 32 for c in label)):
            routes[pair] = "直连" if label == "DIRECT" else label
            if targets is not None:
                for key in ("host", "sniffHost"):
                    host = meta.get(key)
                    if (isinstance(host, str) and len(host) <= 253 and
                            re.fullmatch(r"[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*\.?", host)
                            and not re.fullmatch(r"[0-9.]+", host)):
                        targets[pair] = host.encode("ascii")
                        break
    return routes


def resolve_routes(pairs: set[tuple[int, int]], targets=None) -> dict[tuple[int, int], str]:
    """Only report confirmed (upstream source port, Clash listener) matches."""
    if not pairs or sys.platform != "darwin":
        return {}
    try:
        ports, secret = _settings()
        candidates = {p for p in pairs if p[1] in ports}
        return _match(_connections(secret), candidates, targets) if candidates else {}
    except (OSError, ValueError, http.client.HTTPException, RecursionError):
        return {}
