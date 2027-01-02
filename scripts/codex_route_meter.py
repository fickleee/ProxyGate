"""Optional passive macOS meter for the dedicated Codex Clash listener.

Does not import the gateway, open network sockets or read route credentials.
Reads only local TCP endpoint counters supplied by nettop for the launchd PID.
"""
import os
import re
import select
import signal
import sqlite3
import struct
import subprocess
import time
from contextlib import closing, contextmanager
from pathlib import Path

DATA = Path.home() / "Library/Application Support/ProxyGate"
DB = DATA / "traffic.sqlite3"
LABEL = "com.zihan.codex-route"
PORT = 37482
APP = "Codex 远控（采样）"


def backend_name(port):
    return f"Clash · Codex 远控 · {port}"


def route_pid():
    out = subprocess.run(
        ["/bin/launchctl", "print", f"gui/{os.getuid()}/{LABEL}"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=4,
    )
    if out.returncode or not re.search(r"^\s*program = .*/verge-mihomo\s*$", out.stdout, re.M):
        return None
    match = re.search(r"^\s*pid = ([1-9]\d*)\s*$", out.stdout, re.M)
    return int(match[1]) if match else None


class Sampler:
    """Count a connection once on the listener side, never the outbound hop."""
    def __init__(self, pid, port, from_idle=False):
        self.pid = pid
        self.prefix = f"tcp4 127.0.0.1:{port}<->"
        self.previous = {} if from_idle else None
        self.first_header = True
        self.owner = self.listening = False
        self.current = {}

    def feed(self, line):
        row = line.strip().split(",")
        label = row[0]
        if row[:3] == ["", "bytes_in", "bytes_out"]:
            if self.first_header:
                self.first_header = False
                return None
            result = None
            if self.listening:
                up = down = 0
                if self.previous is not None:
                    for key, (rx, tx) in self.current.items():
                        old_rx, old_tx = self.previous.get(key, (0, 0))
                        # An endpoint pair can be reused for a new connection.
                        if rx < old_rx or tx < old_tx:
                            old_rx = old_tx = 0
                        up += rx - old_rx
                        down += tx - old_tx
                self.previous = self.current
                result = up, down
            else:
                self.previous = None
            self.owner = self.listening = False
            self.current = {}
            return result
        if re.fullmatch(r".+\.\d+", label):
            self.owner = label.endswith(f".{self.pid}")
        elif self.owner and label.startswith(self.prefix):
            peer = label[len(self.prefix):]
            if peer == "*:*":
                self.listening = True
            elif (len(row) >= 3 and re.fullmatch(r"127\.0\.0\.1:\d{1,5}", peer)
                  and all(re.fullmatch(r"[0-9]{1,19}", n) for n in row[1:3])):
                self.current[peer] = (int(row[1]), int(row[2]))
        return None


def record(db_path, now, port, up, down):
    # Use the existing schema so the currently running manager can display
    # this lane without any bundle, service or network configuration changes.
    hour = time.strftime("%Y-%m-%d %H", time.localtime(now))
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=rw", uri=True, timeout=.4)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""INSERT INTO usage(hour,app,destination,backend,route,up,down)
                      VALUES(?,?,?,?,?,?,?) ON CONFLICT(hour,app,destination,backend,route)
                      DO UPDATE SET up=up+excluded.up, down=down+excluded.down""",
                   (hour, APP, "远控通道（未采集域名）", backend_name(port), "未识别", up, down))
        db.execute("""CREATE TABLE IF NOT EXISTS codex_route_collection (
                      id INTEGER PRIMARY KEY, started INTEGER, updated INTEGER)""")
        db.execute("""INSERT INTO codex_route_collection VALUES(1,?,?)
                      ON CONFLICT(id) DO UPDATE SET updated=max(updated,excluded.updated)""",
                   (now, now))


@contextmanager
def _nettop(command):
    # A PTY keeps stdout line-buffered. nettop also polls stdin in CSV
    # mode. Give it both ends of a quiet pipe so even a sudden parent exit
    # cannot turn EOF into a busy loop before this finite batch finishes.
    reader, writer = os.openpty()
    with os.fdopen(reader, "rb", buffering=0) as stream:
        try:
            idle, hold = os.pipe()
            try:
                proc = subprocess.Popen(command, stdin=idle, stdout=writer,
                                        stderr=subprocess.DEVNULL, pass_fds=(hold,))
            finally:
                os.close(idle)
                os.close(hold)
        finally:
            os.close(writer)
        try:
            yield stream, proc
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def samples(pid, port, from_idle=False, sampler=None):
    command = ["/usr/bin/nettop", "-c", "-x", "-L", "15", "-n", "-t", "loopback",
               "-m", "tcp", "-p", str(pid), "-s", "1", "-J", "bytes_in,bytes_out"]
    sampler = sampler or Sampler(pid, port, from_idle)
    last_frame = time.monotonic()
    header = b",bytes_in,bytes_out,"
    # One continuous sequence of frames across process boundaries. Flush
    # the last complete frame on clean EOF and skip the next leading header.
    sampler.feed(header.decode())
    while time.monotonic() - last_frame < 8:
        with _nettop(command) as (stream, proc):
            buffer = b""
            started = False
            while time.monotonic() - last_frame < 8:
                if not select.select([stream], [], [], 5)[0]:
                    return
                chunk = stream.read(65536)
                if chunk:
                    *lines, buffer = (buffer + chunk).split(b"\n")
                elif not started or buffer or proc.wait(timeout=2):
                    return
                else:
                    lines = [header]
                for line in lines:
                    if not started:
                        started = line.rstrip() == header
                        continue
                    result = sampler.feed(line.decode("ascii", "replace"))
                    if result is not None:
                        last_frame = time.monotonic()
                        yield result
                if not chunk:
                    break


class Journal:
    def __init__(self, path, port):
        self.path, self.port = path, port
        self.pending = {}
        self.due = self.last_write = 0

    def add(self, now, up, down):
        hour = time.strftime("%Y-%m-%d %H", time.localtime(now))
        if up or down or now - self.last_write >= 60 or now < self.last_write:
            _, u, d = self.pending.get(hour, (now, 0, 0))
            self.pending[hour] = (now, u + up, d + down)
        if self.pending and time.monotonic() >= self.due:
            self.flush()

    def flush(self):
        self.due = time.monotonic() + 5
        for hour, (when, up, down) in list(self.pending.items()):
            try:
                record(self.path, when, self.port, up, down)
            except sqlite3.Error:
                # Retry the same delta after a transient lock, never a total.
                return
            self.last_write = when
            del self.pending[hour]


def socket_probe(pid):
    # Darwin sys/proc_info.h: PROC_PIDLISTFDS=1, proc_fdinfo={int32,uint32},
    # PROX_FDTYPE_SOCKET=2. Never infer usage from a process-wide byte total.
    import ctypes
    info = ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidinfo
    info.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    buf = ctypes.create_string_buffer(4096)

    def alone():
        n = info(pid, 1, 0, buf, len(buf))
        if not 0 < n < len(buf) or n % 8:
            return False
        return sum(kind == 2 for _, kind in struct.iter_unpack("=iI", buf.raw[:n])) == 1

    return alone


def watch(pid, journal):
    # Only sleep the expensive sampler after seeing the real listener. Once
    # it is the sole socket, a new connection's first reading belongs to us.
    alone = socket_probe(pid)
    check = time.monotonic() + 60
    idle = False
    while True:
        if time.monotonic() >= check:
            if route_pid() != pid:
                return
            check = time.monotonic() + 60
        if idle and alone():
            journal.add(int(time.time()), 0, 0)
            time.sleep(.5)
            continue
        with closing(samples(pid, journal.port, from_idle=idle)) as stream:
            for up, down in stream:
                if time.monotonic() >= check:
                    if route_pid() != pid:
                        return
                    check = time.monotonic() + 60
                journal.add(int(time.time()), up, down)
                if not up and not down and alone():
                    idle = True
                    break
            else:
                return


def run():
    import fcntl
    os.umask(0o077)
    with (DATA / "codex-route-meter.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        journal = Journal(DB, PORT)
        try:
            while True:
                try:
                    pid = route_pid()
                    if pid and DB.is_file():
                        watch(pid, journal)
                except (OSError, subprocess.SubprocessError):
                    pass
                journal.flush()
                time.sleep(5)
        finally:
            journal.flush()


if __name__ == "__main__":
    def stop(*_):
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, stop)
    run()
