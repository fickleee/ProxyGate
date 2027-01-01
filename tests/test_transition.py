import unittest
from unittest.mock import patch
from tempfile import TemporaryDirectory
from pathlib import Path
import time
from traffic import TrafficMeter, get_traffic
from traffic_transition import Outbound, eligible

class TransitionTests(unittest.TestCase):
    @patch("traffic_transition.resolve_apps")
    def test_direct_client_only_attributed_not_added(self, lookup):
        lookup.return_value={(1111,7890):"Codex",(1112,7890):"Codex Helper",(1113,7890):"Chrome"}
        reader = Outbound(self.status)
        for n in (100,110):
            reader.feed("ProxyGate.23,200,100")
            reader.feed("tcp4 127.0.0.1:7890<->*:*,0,0")
            for port in (1111,1112,1113):
                reader.feed(f"tcp4 127.0.0.1:7890<->127.0.0.1:{port},{n},{n}")
            self.assertEqual(reader.feed(",bytes_in,bytes_out,"),{})
        self.assertEqual(reader.client_amounts(),(20,20))
        with TemporaryDirectory() as temp:
            folder=Path(temp)
            meter=TrafficMeter(folder)
            h=time.strftime("%Y-%m-%d %H")
            meter._write({(h,"未识别","未识别","Clash","未识别"):(24,36)},int(time.time()),{h:(20,20)})
            data=get_traffic(folder)
            self.assertEqual(data["up"]+data["down"],60)
            self.assertEqual(data["codex"]["local"],20)
            self.assertEqual(data["codex"]["other_gateway"],20)

    def setUp(self):
        self.status = dict(pid=23, running=True, instance='a', version="2.1.17",
                           listen_port=7890, shadow_port=7891,
                           backends=[dict(port=10001,name="Bird"),dict(port=37482,name="reserved")])
    def test_only_unmetered_engine(self):
        self.assertTrue(eligible(self.status))
        for kw in [dict(version="2.2.1"),dict(traffic_error=""),dict(running=False)]:
            self.assertFalse(eligible({**self.status,**kw}))

    def test_direction_and_no_duplicate_listener_or_remote_counts(self):
        reader = Outbound(self.status)
        def frame(n, valid=True):
            reader.feed(f"ProxyGate.23,{n},{n}")
            if valid:
                reader.feed("tcp4 127.0.0.1:7890<->*:*,0,0")
            for local, remote in [(7890,11111),(7890,10001),(7891,10001),(11111,10001),
                                  (11112,37482),(11113,10002)]:
                reader.feed(f"tcp4 127.0.0.1:{local}<->127.0.0.1:{remote},{n},{n*3}")
            reader.feed("other.456,100,200")
            reader.feed(f"tcp4 127.0.0.1:13456<->127.0.0.1:10001,{n},{n*3}")
            return reader.feed(",bytes_in,bytes_out,")
        self.assertEqual(frame(3),{})
        self.assertEqual(frame(8),{(11111,10001):(15,5)})
        self.assertEqual(frame(8),{})
        self.assertIsNone(frame(10,False))
        self.assertEqual(frame(12),{})
        self.assertEqual(frame(13),{(11111,10001):(3,1)})
