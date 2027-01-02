import io
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import traffic_routes as routes


PAIR = (51784, 37481)


def connection(node="美国 AI【3x】", **fields):
    meta = dict(network="tcp", sourceIP="127.0.0.1", sourcePort="51784", inboundPort="37481")
    meta.update(fields)
    return {"metadata": meta, "chains": [node, "AI 服务"]}


class TrafficRouteTests(unittest.TestCase):
    def test_only_take_hostname_from_the_matched_connection(self):
        targets = {}
        for host in ("not a host", "127.0.0.1", "::1", "test.org/p", "x@y", None):
            routes._match([connection(host=host)], {PAIR}, targets)
        self.assertEqual(targets, {})
        routes._match([connection(host="1.1.1.1", sniffHost="api.example.org"),
                       connection(host="other.org", sourcePort="1234")], {PAIR}, targets)
        self.assertEqual(targets, {PAIR: b"api.example.org"})

    def test_match_both_ports_and_only_loopback_tcp(self):
        other = (51785, 37481)
        rows = [connection(), connection("DIRECT", sourcePort=51785, inboundPort=37481),
                connection("wrong source", sourcePort="51786"),
                connection("wrong backend", inboundPort="7892"),
                connection("wrong client", sourceIP="192.168.0.1"),
                connection("wrong network", network="udp")]
        self.assertEqual(routes._match(rows, {PAIR, other}), {PAIR: "美国 AI【3x】", other: "直连"})

    def test_unavailable_or_incomplete_details(self):
        rows = [None, {}, {"metadata": None}, connection(inboundPort=""),
                connection(sourcePort="1.5"), connection(""), connection("https://example.test"),
                connection("broken\nlabel"), dict(connection(), chains=[]),
                dict(connection(), chains=[None]), dict(connection(), chains="DIRECT")]
        self.assertEqual(routes._match(rows, {PAIR}), {})
        self.assertEqual(routes._match(None, {PAIR}), {})

    @patch("traffic_routes.Path.open")
    def test_only_top_level_proxy_ports(self, opened):
        opened.return_value = io.StringIO(
            "mixed-port: 37481\nport: 0\nsocks-port: 8080\nsecret: 'test-only'\n"
            "external-controller: invalid.test:9999\nproxies:\n  - port: 1234\n    port: 7892\n")
        self.assertEqual(routes._settings(), ({37481, 8080}, "test-only"))

    @patch("traffic_routes._settings", return_value=({37481}, "test-only"))
    @patch("traffic_routes._connections")
    def test_no_requests_for_other_platforms_or_backends(self, read, settings):
        with patch.object(routes.sys, "platform", "win32"):
            self.assertEqual(routes.resolve_routes({PAIR}), {})
        with patch.object(routes.sys, "platform", "darwin"):
            self.assertEqual(routes.resolve_routes(set()), {})
            settings.assert_not_called()
            other = (51784, 7892)
            self.assertEqual(routes.resolve_routes({other}), {})
            read.assert_not_called()
            read.return_value = [connection(), connection("not Clash", inboundPort="7892")]
            self.assertEqual(routes.resolve_routes({PAIR, other}), {PAIR: "美国 AI【3x】"})
            read.assert_called_once_with("test-only")
            read.side_effect = TimeoutError()
            self.assertEqual(routes.resolve_routes({PAIR}), {})
            settings.side_effect = PermissionError()
            self.assertEqual(routes.resolve_routes({PAIR}), {})

    @patch("traffic_routes.socket.AF_UNIX", 1, create=True)
    @patch("traffic_routes.os.getuid", return_value=501, create=True)
    @patch("traffic_routes.Path.lstat")
    @patch("traffic_routes.socket.socket")
    @patch("traffic_routes.http.client.HTTPConnection")
    def test_socket_scope_and_response_bounds(self, client, sock, lstat, uid):
        for owner, mode in ((502, stat.S_IFSOCK | 0o600), (501, stat.S_IFREG | 0o600),
                            (501, stat.S_IFSOCK | 0o666)):
            lstat.return_value = SimpleNamespace(st_uid=owner, st_mode=mode)
            self.assertEqual(routes._connections("test-only"), [])
        client.assert_not_called()
        lstat.return_value = SimpleNamespace(st_uid=501, st_mode=stat.S_IFSOCK | 0o600)
        response = client.return_value.getresponse.return_value.__enter__.return_value
        response.status = 302
        self.assertEqual(routes._connections("test-only"), [])
        response.read.assert_not_called()
        sock.return_value.connect.assert_called_once_with(
            str(routes.Path("/var/run/clash-verge-service/users/501/verge-mihomo.sock")))
        client.return_value.request.assert_called_once_with(
            "GET", "/connections", headers={"Authorization": "Bearer test-only"})
        client.return_value.close.assert_called_once()
        response.status = 200
        with patch.object(routes, "_MAX_BYTES", 32):
            response.read.return_value = b"x" * 33
            self.assertEqual(routes._connections("test-only"), [])
            response.read.assert_called_once_with(33)
            response.read.return_value = b'{"connections": [{}]}'
            self.assertEqual(routes._connections("test-only"), [{}])
