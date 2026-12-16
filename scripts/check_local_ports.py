"""Read-only check for external system proxy guards. No external traffic."""
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from runtime import read_status


def listening(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def ready():
    for delay in (0, 1, 2):
        if delay:
            time.sleep(delay)
        status = read_status()
        if not status or not status["running"] or not listening(status["listen_port"]):
            continue
        excluded = {status["listen_port"]}
        if status["shadow_active"]:
            excluded.add(status["shadow_port"])
        if any(b["enabled"] and b["port"] not in excluded and listening(b["port"])
               for b in status["backends"]):
            return True
    return False


if __name__ == "__main__":
    sys.exit(0 if ready() else 1)
