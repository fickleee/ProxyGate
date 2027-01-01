"""Read only the public server_name in the first TLS ClientHello of an IP tunnel."""

MAX_PREFIX = 24576


def _server_name(hello):
    """Return the raw DNS name, or empty bytes for a malformed/absent name."""
    def field(data, pos, width):
        if pos + width > len(data):
            raise ValueError
        start = pos + width
        end = start + int.from_bytes(data[pos:start], "big")
        if end > len(data):
            raise ValueError
        return data[start:end], end

    try:
        # Legacy version + random, session id, cipher suites and compression methods.
        _, pos = field(hello, 34, 1)
        _, pos = field(hello, pos, 2)
        _, pos = field(hello, pos, 1)
        extensions, end = field(hello, pos, 2)
        if end != len(hello):
            return b""
        pos = 0
        while pos < len(extensions):
            kind = extensions[pos:pos+2]
            value, pos = field(extensions, pos+2, 2)
            if kind == b"\x00\x00":
                names, end = field(value, 0, 2)
                if end != len(value) or names[:1] != b"\x00":
                    return b""
                name, end = field(names, 1, 2)
                return bytes(name) if end == len(names) else b""
    except ValueError:
        pass
    return b""


def client_hello_name(data):
    """None means incomplete. Never buffer more than MAX_PREFIX or scan for TLS in a body."""
    pos = 0
    hello = bytearray()
    for _ in range(8):
        if pos < len(data) and data[pos] != 22:
            return b""
        if len(data) < pos + 5:
            return None
        size = int.from_bytes(data[pos+3:pos+5], "big")
        if data[pos+1] != 3 or not 0 < size <= 16384:
            return b""
        end = pos + 5 + size
        if end > len(data):
            return None
        hello.extend(data[pos+5:end])
        if hello[0] != 1:
            return b""
        if len(hello) >= 4:
            size = int.from_bytes(hello[1:4], "big")
            if size > MAX_PREFIX:
                return b""
            if len(hello) >= size + 4:
                return _server_name(memoryview(hello)[4:4+size])
        pos = end
    return b""
