"""Opt in to the macOS Codex meter independently of the signed gateway bundle."""
import os
import plistlib
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

from codex_route_meter import DATA, DB, PORT, route_pid, samples

JOB = "com.zihan.proxygate.codex-meter"
PLIST = Path.home() / "Library/LaunchAgents" / (JOB + ".plist")
SOURCE = Path(__file__).with_name("codex_route_meter.py")
TARGET = DATA / SOURCE.name


def install():
    if sys.platform != "darwin" or os.getuid() == 0:
        raise RuntimeError("Use the signed-in Mac account")
    os.umask(0o077)
    domain = f"gui/{os.getuid()}"
    label = domain + "/" + JOB
    python = "/usr/bin/python3"
    script = SOURCE.read_bytes()
    settings = plistlib.dumps({
        "Label": JOB, "ProgramArguments": [python, "-ISB", str(TARGET)],
        "RunAtLoad": True, "KeepAlive": True, "ThrottleInterval": 30,
        "ProcessType": "Background",
    })
    registered = subprocess.run(["/bin/launchctl", "print", label],
                                capture_output=True, timeout=5).returncode == 0
    if registered or PLIST.exists() or TARGET.exists():
        if registered and PLIST.is_file() and TARGET.is_file() and (
                PLIST.read_bytes() == settings and TARGET.read_bytes() == script):
            print("Already installed. No services restarted.")
            return
        raise RuntimeError("An existing meter or registration was left unchanged")
    if not DB.is_file():
        raise RuntimeError("Start ProxyGate with traffic recording before installation")
    with closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("SELECT hour,app,destination,backend,route,up,down FROM usage LIMIT 0")
    pid = route_pid()
    if not pid:
        raise RuntimeError("Dedicated Codex service is not running")
    with closing(samples(pid, PORT)) as stream:
        if next(stream, None) is None:
            raise RuntimeError("Dedicated listener not verified")
    subprocess.run([python, "-ISB", "-c", "import sqlite3,select,fcntl"], check=True, timeout=10)
    created = []
    loaded = False
    try:
        for path, content in ((TARGET, script), (PLIST, settings)):
            with path.open("xb") as f:
                created.append(path)
                f.write(content)
        start = int(time.time())
        subprocess.run(["/bin/launchctl", "bootstrap", domain, str(PLIST)], check=True, timeout=15)
        loaded = True
        with closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True)) as db:
            for _ in range(20):
                time.sleep(1)
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='codex_route_collection'").fetchone():
                    row = db.execute("SELECT updated FROM codex_route_collection WHERE id=1").fetchone()
                    if row and row[0] >= start:
                        print("Meter started and first sample recorded")
                        return
        raise RuntimeError("No verified sample from the meter")
    except BaseException:
        if loaded:
            subprocess.run(["/bin/launchctl", "bootout", label], check=True, timeout=15)
        for path in reversed(created):
            path.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    install()
