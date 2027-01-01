import socket
import ssl
import threading
import time
import unittest
from unittest.mock import patch

from proxygate_core import Gateway
from traffic import Transfer
from traffic_tls import MAX_PREFIX, client_hello_name


def hello(name="Example.org"):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    output = ssl.MemoryBIO()
    client = ctx.wrap_bio(ssl.MemoryBIO(), output, server_hostname=name)
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return output.read()


CONNECT = b"CONNECT 192.0.2.1:443 HTTP/1.1\r\nProxy-Authorization: private\r\n\r\n"
SOCKS = b"\x05\x01\x00\x05\x01\x00"


class HelloTests(unittest.TestCase):
    def test_complete_and_fragmented_connect_and_socks(self):
        data = hello()
        self.assertEqual(client_hello_name(data).lower(), b"example.org")
        record = lambda body: data[:3] + len(body).to_bytes(2, "big") + body
        fragmented = record(data[5:61]) + record(data[61:])
        for prefix in (CONNECT, SOCKS+b"\x01"+bytes(6), SOCKS+b"\x04"+bytes(18),
                       SOCKS+b"\x03\x09192.0.2.1"+bytes(2)):
            for pieces in ([prefix+data], [prefix, fragmented[:2], fragmented[2:]],
                           [bytes([c]) for c in prefix+data]):
                t = Transfer({}, None, None, "test")
                for part in pieces:
                    t.inspect(part)
                self.assertEqual(t.destination, "example.org")
                self.assertFalse(t.inspecting)
                self.assertFalse(t.prefix)
                self.assertIsNone(t._hello)
                t.inspect(hello("other.test"))
                self.assertEqual(t.destination, "example.org")

    def test_no_sni_malformed_plaintext_and_limits(self):
        # SSL clients omit the DNS server_name extension for a literal IP.
        for data in (hello("192.0.2.1"), b"GET /" + hello(), b"\x16\x03\x01\xff\xff",
                     b"\x16\x03\x03\x00\x05\x01\x00\x00\x01\x00",
                     (b"\x16\x03\x03\x40\x00\x01\x00\x60\x00" + bytes(16380)) * 2):
            t = Transfer({}, None, None, "test")
            t.inspect(CONNECT[:-2])
            self.assertNotIn(b"private", t._headers)
            t.inspect(b"\r\n"+data)
            self.assertFalse(t.inspecting)
            self.assertEqual(t.destination, "IP 地址")
            self.assertIsNone(t._hello)
        t = Transfer({}, None, None, "test")
        t.inspect(CONNECT[:-2])
        t.inspect(b"x" * MAX_PREFIX)
        self.assertFalse(t.inspecting)

    def test_exact_public_name_cannot_be_overwritten(self):
        t = Transfer({}, None, None, "test")
        t.inspect(b"CONNECT good.test:443 HTTP/1.1\r\n\r\n" + hello())
        self.assertEqual(t.destination, "good.test")
        self.assertFalse(t.inspecting)

    def test_socket_bytes_unchanged_even_if_metadata_parser_fails(self):
        data = hello()
        for fail in (False, True):
            flow = {}
            t = flow["_transfer"] = Transfer(flow, None, None, "test")
            client, left = socket.socketpair()
            right, server = socket.socketpair()
            parse = dict(side_effect=RuntimeError) if fail else dict(wraps=client_hello_name)
            with client, left, right, server, patch("traffic.client_hello_name", **parse):
                for s in (client, server):
                    s.settimeout(3)
                thread = threading.Thread(target=Gateway._pump,
                                          args=(left, right, flow, time.monotonic()), daemon=True)
                thread.start()
                with server.makefile("rb") as reader:
                    for payload in (CONNECT, data[:33], data[33:], b"unchanged"):
                        client.sendall(payload)
                        self.assertEqual(reader.read(len(payload)), payload)
                        server.sendall(b"1")
                        self.assertEqual(client.recv(1), b"1")
                server.close()
                thread.join(3)
                self.assertFalse(thread.is_alive())
                self.assertEqual(flow["up_bytes"], len(CONNECT+data+b"unchanged"))
                self.assertEqual(t.destination, "IP 地址" if fail else "example.org")
