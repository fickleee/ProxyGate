"""Read selected Codex desktop event metadata. Never write or cache log text."""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re


_PID = re.compile(r"-(\d{1,10})-t\d+-i\d+-\d+-\d+\.log$")
_CLIENT = b"[remote-control-websocket]"
_SERVER = b"[AppServerConnection]"
_REFRESH = b"remote_control_client_refresh_finish_response"
_SIGNED = b"remote_control_websocket_device_key_challenge_signed"
_HISTORY = b"response_routed"
_STATE = b"app_server_connection.state_changed"
_SALT = os.urandom(16)
_LINE_LIMIT = 65536


def _number(raw):
    if raw and len(raw) <= 19 and raw.isdigit():
        value = int(raw)
        if value < 2**63:
            return value
    return None


def _event(source, event, fields, pid):
    if source == _CLIENT and pid:
        if event == _REFRESH:
            return "refresh", pid
        if (event == _SIGNED and fields.get(b"targetOrigin") == b"https://chatgpt.com"
                and fields.get(b"targetPath") == b"/backend-api/codex/remote/control/client"):
            return "signed", pid
    if source != _SERVER:
        return None
    if event == _HISTORY:
        if (fields.get(b"hostKind") == b"remote" and fields.get(b"method") == b"thread/items/list"
                and fields.get(b"errorCode", b"null") == b"null"
                and fields.get(b"error", b"null") in (b"null", b"false")
                and fields.get(b"hasError", b"false") == b"false"
                and fields.get(b"isError", b"false") == b"false"
                and fields.get(b"success", b"true") == b"true"):
            size = _number(fields.get(b"responseBytes"))
            if size is not None:
                return "history", size
        return None
    host = fields.get(b"hostId", b"")
    if (event != _STATE or fields.get(b"transport") != b"websocket"
            or not host.startswith(b"remote-control:") or host == b"remote-control:"):
        return None

    # Only a process-local label escapes this call, never the underlying host ID.
    suffix = ":" + str(hash((_SALT, host)) & 0x7fffffffffffffff)
    change = fields.get(b"previous"), fields.get(b"next")
    if change == (b"error", b"connecting") and fields.get(b"cause") == b"start_process":
        attempt = _number(fields.get(b"reconnectAttempt"))
        if attempt is not None:
            return "attempt" + suffix, attempt
    elif change == (b"connecting", b"connected"):
        return "connected" + suffix, 0
    elif change == (b"connected", b"error"):
        return "disconnect" + suffix, _number(fields.get(b"closeCode")) or 0
    return None


def _files(root, start, end):
    # Both local and UTC folder dates occur, including across a month boundary.
    folders = set()
    for zone in (None, timezone.utc):
        first = datetime.fromtimestamp(start, zone).date()
        last = datetime.fromtimestamp(end, zone).date()
        for i in range((last - first).days + 1):
            day = root / (first + timedelta(days=i)).strftime("%Y/%m/%d")
            folders.update((day, day.parent))
    for folder in sorted(folders):
        try:
            for path in sorted(folder.glob("*.log")):
                try:
                    if path.is_file() and path.stat().st_mtime >= start:
                        yield path
                except OSError:
                    continue
        except OSError:
            continue


def _read_file(stream, start, end, pid):
    while line := stream.readline(_LINE_LIMIT + 1):
        if len(line) > _LINE_LIMIT:
            # Do not parse the tail of a long line as a separate record.
            while line and not line.endswith(b"\n"):
                line = stream.readline(_LINE_LIMIT + 1)
            continue
        if _CLIENT not in line and _SERVER not in line:
            continue
        parts = line.split(None, 4)
        if len(parts) < 4 or not parts[0].endswith(b"Z"):
            continue
        stamp, level, source, event = parts[:4]
        if event not in (_REFRESH, _SIGNED, _HISTORY, _STATE):
            continue
        if event == _HISTORY and level == b"error":
            continue
        try:
            ts = datetime.fromisoformat(stamp.decode("ascii")).timestamp()
        except (ValueError, OSError, OverflowError):
            continue
        if not start <= ts < end:
            continue
        fields = {}
        if len(parts) == 5:
            fields = dict(token.split(b"=", 1) for token in parts[4].split() if b"=" in token)
        result = _event(source, event, fields, pid)
        if result is not None:
            yield hash(line.rstrip(b"\r\n")), (ts, *result)


def read_events(start: float, end: float, root=None) -> list[tuple[float, str, int]]:
    """Return events in [start, end) in timestamp order, deduplicating rolled lines."""
    if not start < end:
        return []
    root = Path(root) if root is not None else Path.home() / "Library/Logs/com.openai.codex"
    events = {}
    for path in _files(root, start, end):
        match = _PID.search(path.name)
        pid = int(match[1]) if match else None
        try:
            with path.open("rb") as stream:
                for fingerprint, record in _read_file(stream, start, end, pid):
                    events[fingerprint, record] = record
        except OSError:
            continue
    return sorted(events.values(), key=lambda row: row[0])
