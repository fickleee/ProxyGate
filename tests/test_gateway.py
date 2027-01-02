import copy
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from proxygate_core import Gateway, ProbeResult, atomic_json


def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.cfg = {'listen_port': free_port(), 'auto_discover': False, 'shadow_port': None,
                    'backends': [{'name': 'A', 'port': free_port(), 'enabled': True}]}
        atomic_json(self.root/'config.json', self.cfg)
        self.gate = Gateway(self.root/'config.json', self.root/'state.json', self.root/'log')

    def tearDown(self):
        self.gate.stop()
        self.temp.cleanup()

    def test_bridge_restart_reloads_only_its_service(self):
        import runtime
        from unittest.mock import patch
        with patch.object(runtime,'IS_MAC',True), patch.object(runtime.os,'getuid',return_value=501,create=True), patch.object(runtime.subprocess,'run') as run:
            runtime.restart_bridge_service()
            calls=[call.args[0] for call in run.call_args_list]
            self.assertEqual(len(calls),1)
            self.assertEqual(calls[0][1:3],['kickstart','-k'])
            self.assertTrue(calls[0][-1].endswith('/com.zihan.chatgpt-proxybridge'))

    def test_embedded_bridge_location_uses_own_bundle(self):
        import runtime
        from unittest.mock import patch
        app=self.root/'Example.app'
        helper=app/'Contents/Helpers/ProxyBridge.app'
        helper.mkdir(parents=True)
        executable=app/'Contents/MacOS/ProxyGate'
        with patch.object(runtime,'IS_MAC',True), patch.object(runtime,'FROZEN',True), patch.object(runtime.sys,'executable',str(executable)):
            self.assertEqual(runtime.bridge_app(),helper)

    def test_windows_process_check_is_read_only(self):
        import runtime
        from unittest.mock import patch
        with patch.object(runtime, 'IS_WIN', True), patch.object(runtime.subprocess, 'run') as run, patch.object(runtime.os, 'kill') as kill:
            run.return_value.stdout = b'\"ProxyGate.exe\",\"1234\",\"Console\",\"1\",\"10 K\"\n'
            self.assertTrue(runtime.process_exists(1234))
            kill.assert_not_called()

    def test_windows_process_check_handles_localized_bytes(self):
        import runtime
        from unittest.mock import patch
        samples = [
            ('信息: 没有运行的任务匹配指定标准。\r\n'.encode('gbk'), False),
            ('"中文程序.exe","1234","Console","1","10 K"\r\n'.encode('gbk'), True),
            ('"中文程序.exe","1235","Console","1","10 K"\r\n'.encode('gbk'), False),
        ]
        with patch.object(runtime, 'IS_WIN', True), patch.object(runtime.subprocess, 'run') as run:
            for output, expected in samples:
                with self.subTest(output=output):
                    run.return_value.stdout = output
                    self.assertEqual(runtime.process_exists(1234), expected)
                    self.assertNotIn('text', run.call_args.kwargs)

    def test_stale_windows_control_pid_returns_no_status_with_localized_tasklist(self):
        import runtime
        from unittest.mock import patch
        state, control = self.root / 'stale-state.json', self.root / 'stale-control.json'
        state.write_text(json.dumps({'instance': 'stale', 'updated_at': time.time()}), encoding='utf-8')
        control.write_text(json.dumps({'instance': 'stale', 'pid': 1234}), encoding='utf-8')
        with patch.object(runtime, 'IS_WIN', True), patch.object(runtime, 'STATE', state), \
             patch.object(runtime, 'CONTROL', control), patch.object(runtime.subprocess, 'run') as run:
            run.return_value.stdout = '信息: 没有运行的任务匹配指定标准。'.encode('gbk')
            self.assertIsNone(runtime.read_status())

    def test_frozen_windows_engine_has_independent_bundle(self):
        import runtime
        from unittest.mock import patch
        with patch.object(runtime,'IS_WIN',True), patch.object(runtime,'IS_MAC',False), \
             patch.object(runtime,'FROZEN',True), patch.object(runtime,'LOG',self.root/'engine.log'), \
             patch.object(runtime,'ensure_data',return_value=self.cfg), \
             patch.object(runtime,'read_status',side_effect=[None,{'running':True}]), \
             patch.object(socket,'socket') as sock, patch.object(runtime.subprocess,'Popen') as spawn, \
             patch.dict(os.environ,{'PROXYGATE_DATA_DIR':str(self.root)}):
            sock.return_value.connect_ex.return_value = 1
            self.assertTrue(runtime.spawn_engine()['ok'])
            env=spawn.call_args.kwargs['env']
            self.assertEqual(env['PYINSTALLER_RESET_ENVIRONMENT'],'1')
            self.assertEqual(env['PROXYGATE_DATA_DIR'],str(self.root))

    def test_unreachable_never_selected(self):
        self.gate.check_backend = lambda p: (-1, False, 40, 'HTTP 403', 403)
        self.gate.refresh(True)
        self.assertIsNone(self.gate.picked)

    def test_successful_probe_clears_error_and_exposes_fresh_http_status(self):
        self.assertIsNone(self.gate.status()["probe_age_seconds"])
        self.gate.error = "previous probe failed"
        self.gate.running = True
        self.gate.check_backend = lambda p: (100000, True, 20, '可达', 401)
        self.gate.refresh(True)
        state = self.gate.status()
        self.assertEqual(state["error"], "")
        self.assertLess(state["probe_age_seconds"], 1)
        self.assertEqual(state["results"]["A:%d" % self.cfg['backends'][0]['port']]["http_status"], 401)

    def test_disabled_survives_reload_and_discovery(self):
        cfg=copy.deepcopy(self.cfg); cfg['auto_discover']=True; cfg['backends'][0]['enabled']=False
        self.gate.save_config(cfg)
        self.gate.discover_ports=lambda:[cfg['backends'][0]['port']]
        self.gate.check_backend=lambda p:(500,True,20,'可达',401)
        self.gate.refresh(True)
        self.assertFalse(self.gate.load_config()['backends'][0]['enabled'])
        self.assertIsNone(self.gate.picked)

    def test_manual_unreachable_falls_back(self):
        cfg=copy.deepcopy(self.cfg); cfg['preferred_port']=cfg['backends'][0]['port']
        cfg['backends'].append({'name':'B','port':free_port(),'enabled':True})
        self.gate.save_config(cfg)
        self.gate.check_backend=lambda p:(-1,False,20,'拒绝',403) if p==cfg['preferred_port'] else (500,True,20,'可达',401)
        self.gate.refresh(True)
        self.assertEqual(self.gate.picked[1],'B')
        self.assertEqual(self.gate.cfg['preferred_port'],cfg['preferred_port'])

    def test_port_and_preferences_persist(self):
        cfg=self.gate.load_config();cfg['listen_port']=free_port();cfg['preferred_port']=cfg['backends'][0]['port']
        self.gate.save_config(cfg)
        other=Gateway(self.root/'config.json',self.root/'other.json',self.root/'other.log')
        self.assertEqual(other.load_config()['listen_port'],cfg['listen_port'])
        self.assertEqual(other.cfg['preferred_port'],cfg['preferred_port'])

    def test_invalid_config_rejected_without_overwrite(self):
        old=(self.root/'config.json').read_bytes()
        cfg=copy.deepcopy(self.cfg); cfg['backends'][0]['port']=70000
        with self.assertRaises(ValueError):self.gate.save_config(cfg)
        self.assertEqual((self.root/'config.json').read_bytes(),old)

    @unittest.skipUnless(os.name == 'nt', 'Windows file sharing semantics')
    def test_atomic_json_survives_temporary_windows_reader(self):
        import win32con
        import win32file
        path = self.root/'shared.json'
        atomic_json(path, {'value': 'before'})
        reader = win32file.CreateFile(str(path), win32con.GENERIC_READ,
                                     win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE,
                                     None, win32con.OPEN_EXISTING, win32con.FILE_ATTRIBUTE_NORMAL, None)
        release = threading.Timer(.08, reader.Close)
        release.start()
        try:
            atomic_json(path, {'value': 'after'})
        finally:
            release.join()
        self.assertEqual(json.loads(path.read_text()), {'value': 'after'})
        self.assertFalse(list(self.root.glob('shared.json.*.tmp')))

    def test_atomic_json_preserves_data_on_unrelated_permission_denial(self):
        from unittest.mock import patch
        path = self.root/'denied.json'
        atomic_json(path, {'value': 'before'})
        with patch('proxygate_core.os.replace', side_effect=PermissionError('permanent denial')), \
             patch('proxygate_core.time.sleep') as pause:
            with self.assertRaises(PermissionError):
                atomic_json(path, {'value': 'after'})
            pause.assert_not_called()
        self.assertEqual(json.loads(path.read_text()), {'value': 'before'})
        self.assertFalse(list(self.root.glob('denied.json.*.tmp')))

    def test_discovery_never_probes_gateway_itself(self):
        self.gate.save_config({**self.cfg,'auto_discover':True})
        self.gate.discover_ports=lambda:[self.cfg['listen_port']]
        checked=[]
        def probe(p): checked.append(p);return (500,True,30,'可达',401)
        self.gate.check_backend=probe;self.gate.refresh(True)
        self.assertNotIn(self.cfg['listen_port'],checked)

    def test_windows_netstat_discovery_only_collects_listening_local_ports(self):
        sample = "\r\n".join([
            "活动连接",
            "  协议  本地地址          外部地址        状态           PID",
            "  TCP    127.0.0.1:7890         0.0.0.0:0              LISTENING       4100",
            "  TCP    0.0.0.0:9435           0.0.0.0:0              LISTENING       4200",
            "  TCP    [::1]:10809            [::]:0                 LISTENING       4300",
            "  TCP    127.0.0.1:52311        127.0.0.1:7890         ESTABLISHED     5100",
            "  TCP    127.0.0.1:52312        127.0.0.1:7899         TIME_WAIT       0",
            "  TCP    192.168.1.8:8080       0.0.0.0:0              LISTENING       4400",
            "  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4",
        ])
        self.assertEqual(Gateway._parse_listening_ports(sample, is_win=True), {7890, 9435})

    def test_stop_restart_and_busy_port(self):
        self.gate.check_backend=lambda p:(-1000,False,None,'离线',None)
        self.assertTrue(self.gate.start()[0]);self.gate.stop()
        self.assertTrue(self.gate.start()[0])
        other=Gateway(self.root/'config.json',self.root/'other.json',self.root/'other.log')
        self.assertFalse(other.start()[0])
        other.stop()

    def test_fallback_before_payload_only(self):
        first=free_port();srv=socket.socket();srv.bind(('127.0.0.1',0));srv.listen();second=srv.getsockname()[1]
        payload=[]
        def accept():
            conn,_=srv.accept();payload.append(conn.recv(128));conn.sendall(b'ACK');conn.close();srv.close()
        thread=threading.Thread(target=accept,daemon=True);thread.start()
        cfg=copy.deepcopy(self.cfg);cfg['backends']=[{'name':'A','port':first,'enabled':True},{'name':'B','port':second,'enabled':True}]
        self.gate.save_config(cfg);self.gate.check_backend=lambda p:(500,True,10,'可达',401)
        self.gate.start()
        with socket.create_connection(('127.0.0.1',self.cfg['listen_port']),2) as c:
            c.settimeout(3);c.sendall(b'unique-request');self.assertEqual(c.recv(128),b'ACK')
        thread.join(2);self.assertEqual(payload,[b'unique-request'])

    def test_forwarding_metrics_are_bounded_and_exclude_payload(self):
        from unittest.mock import patch
        client, left = socket.socketpair()
        right, server = socket.socketpair()
        with client, left, right, server:
            self.gate.picked = (1234, "A")
            self.gate._candidates = [self.gate.picked]
            self.gate.results = {"A:1234": ProbeResult(500, True, 20, "可达", 401)}
            client.sendall(b"private")
            client.shutdown(socket.SHUT_WR)
            with patch("proxygate_core.socket.create_connection", return_value=right):
                self.gate._handle(left)
            self.assertEqual(server.recv(16), b"private")
        stats = self.gate.forwarding
        self.assertEqual(stats["active"], 0)
        self.assertEqual(stats["peak_active"], 1)
        flow = self.gate.recent_flows[-1]
        self.assertIn("first_up_ms", flow)
        self.assertEqual(flow["up_bytes"], 7)
        self.assertNotIn("private", json.dumps(flow))
        with patch("proxygate_core.socket.create_connection", side_effect=ConnectionRefusedError()):
            for _ in range(35):
                with socket.socket() as sock:
                    self.gate._handle(sock)
        self.assertEqual(stats["setup_failed"], 35)
        self.assertEqual(len(self.gate.recent_flows), 32)

    def test_distinguish_client_reset_from_backend_and_setup_errors(self):
        from unittest.mock import Mock, patch
        self.gate.picked = (1234, "A")
        self.gate._candidates = [self.gate.picked]
        self.gate.results = {"A:1234": ProbeResult(500, True, 20, "可达", 401)}

        def reset(client, upstream, flow, start):
            flow.update(stage=stage, down_bytes=128)
            raise ConnectionResetError()

        with patch("proxygate_core.socket.create_connection"), patch.object(self.gate, "_pump", reset):
            for stage in ("读取客户端", "读取后端"):
                self.gate._handle(Mock())
        self.assertEqual(self.gate.forwarding["client_resets"], 1)
        self.assertEqual(self.gate.forwarding["io_errors"], 1)
        self.assertEqual(self.gate.forwarding["setup_failed"], 0)
        self.assertEqual(self.gate.forwarding["active"], 0)

    def test_full_duplex_with_backpressure(self):
        from concurrent.futures import ThreadPoolExecutor
        from contextlib import ExitStack

        with ExitStack() as stack:
            client, left = socket.socketpair()
            right, server = socket.socketpair()
            for sock in (client, left, right, server):
                stack.enter_context(sock)
                sock.settimeout(10)
            right.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            payload = bytes(range(256)) * 4096
            with ThreadPoolExecutor(max_workers=2) as pool:
                pump = pool.submit(self.gate._pump, left, right)
                upload = pool.submit(client.sendall, payload)
                try:
                    # A slow receiver must not stall downstream traffic.
                    self.assertEqual(server.recv(1), payload[:1])
                    server.sendall(b"!")
                    self.assertEqual(client.recv(1), b"!")
                    data = bytearray(payload[:1])
                    while len(data) < len(payload):
                        chunk = server.recv(16384)
                        self.assertTrue(chunk)
                        data.extend(chunk)
                    self.assertEqual(data, payload)
                    upload.result(timeout=5)
                finally:
                    client.shutdown(socket.SHUT_WR)
                pump.result(timeout=5)

    def test_accept_recovers_when_thread_start_fails(self):
        from unittest.mock import Mock, patch
        server, dropped, next_client = Mock(), Mock(), Mock()
        server.accept.side_effect = [(dropped, None), (next_client, None)]
        stop = threading.Event()
        with patch("proxygate_core.threading.Thread") as worker:
            worker.return_value.start.side_effect = [RuntimeError("thread limit"), None]
            with patch.object(stop, "is_set", side_effect=[False, False, True]):
                self.gate._accept(server, stop)
            dropped.close.assert_called_once()
            self.assertIs(worker.call_args.kwargs["args"][0], next_client)

    def test_fake_connect_200_is_not_health(self):
        srv=socket.socket();srv.bind(('127.0.0.1',0));srv.listen();port=srv.getsockname()[1]
        def server():
            conn,_=srv.accept();conn.recv(4096);conn.sendall(b'HTTP/1.1 200 Connection established\r\n\r\nnot-tls');conn.close();srv.close()
        threading.Thread(target=server,daemon=True).start()
        self.assertFalse(self.gate.check_backend(port)[1])

    def test_request_not_replayed_after_upstream_accepts(self):
        servers=[];ports=[];seen=[0,0]
        for _ in range(2):
            s=socket.socket();s.bind(('127.0.0.1',0));s.listen();s.settimeout(1);servers.append(s);ports.append(s.getsockname()[1])
        def accept(i):
            try:
                while True:
                    c,_=servers[i].accept()
                    with c:
                        c.settimeout(1)
                        payload=c.recv(128)
                    # Local proxy managers may probe these listeners; only our application payload is a replay.
                    if payload==b'no-replay':
                        seen[i]+=1
                        return
            except OSError:pass
            finally:servers[i].close()
        threads=[threading.Thread(target=accept,args=(i,),daemon=True) for i in range(2)]
        for thread in threads:thread.start()
        with socket.create_connection(('127.0.0.1',ports[1]),2) as probe:
            probe.sendall(b'CONNECT api.openai.com:443 HTTP/1.1\r\n\r\n')
        self.gate.save_config({**self.cfg,'backends':[{'name':n,'port':p,'enabled':True} for n,p in zip(['A','B'],ports)]})
        self.gate.check_backend=lambda p:(500,True,10,'可达',401);self.gate.start()
        with socket.create_connection(('127.0.0.1',self.cfg['listen_port']),2) as c:
            c.settimeout(2);c.sendall(b'no-replay');c.recv(1)
        for thread in threads:
            thread.join(2)
            self.assertFalse(thread.is_alive())
        self.assertEqual(seen,[1,0])

    def test_write_state_coalesces_idle_heartbeats_but_flushes_changes_immediately(self):
        legacy = self.root / "legacy"
        legacy.mkdir()
        gate = Gateway(self.root / "config.json", self.root / "coalesced.json", self.root / "log", legacy_dir=legacy)
        gate.write_state()
        st_path = self.root / "coalesced.json"
        leg_json = legacy / "state.json"
        leg_txt = legacy / "state"
        first_mtime = st_path.stat().st_mtime_ns
        leg_json_mtime = leg_json.stat().st_mtime_ns
        leg_txt_mtime = leg_txt.stat().st_mtime_ns

        time.sleep(0.02)
        # Idle heartbeat within min_interval must skip rewriting status.json and legacy files
        gate.write_state(min_interval=5.0)
        self.assertEqual(st_path.stat().st_mtime_ns, first_mtime)
        self.assertEqual(leg_json.stat().st_mtime_ns, leg_json_mtime)
        self.assertEqual(leg_txt.stat().st_mtime_ns, leg_txt_mtime)

        # Any observable UI/log/route change must flush immediately even with min_interval=5.0
        time.sleep(0.02)
        gate.log("状态变更立即落盘")
        gate.write_state(min_interval=5.0)
        second_mtime = st_path.stat().st_mtime_ns
        self.assertGreater(second_mtime, first_mtime)
        # Legacy files did not change picked/results, so they remain untouched
        self.assertEqual(leg_json.stat().st_mtime_ns, leg_json_mtime)
        self.assertEqual(leg_txt.stat().st_mtime_ns, leg_txt_mtime)

        # Once min_interval elapses, heartbeat refreshes status.json even when UI state is unchanged
        gate._last_state_write_at -= 6.0
        time.sleep(0.02)
        gate.write_state(min_interval=5.0)
        self.assertGreater(st_path.stat().st_mtime_ns, second_mtime)
        self.assertEqual(leg_json.stat().st_mtime_ns, leg_json_mtime)

        # _health thread must survive repeated transient OSError on write_state
        stop = threading.Event()
        from unittest.mock import patch
        calls = []
        def stop_on_second(_):
            calls.append(1)
            return len(calls) > 1
        with patch.object(stop, "wait", side_effect=stop_on_second), \
             patch.object(gate, "_shadow_update", side_effect=PermissionError("locked")), \
             patch.object(gate, "write_state", side_effect=PermissionError("still locked")):
            gate._health(stop)
        self.assertEqual(len(calls), 2)

    def test_read_status_caches_unchanged_files_and_throttles_pid_checks(self):
        import runtime
        from unittest.mock import patch
        state, control = self.root / "cached-state.json", self.root / "cached-control.json"
        atomic_json(state, {"instance": "live", "updated_at": time.time(), "running": True})
        atomic_json(control, {"instance": "live", "pid": 4242})
        with patch.object(runtime, "STATE", state), \
             patch.object(runtime, "CONTROL", control), \
             patch.object(runtime, "process_exists", return_value=True) as check_pid:
            first = runtime.read_status()
            second = runtime.read_status()
            self.assertTrue(first["running"])
            self.assertEqual(first, second)
            self.assertEqual(check_pid.call_count, 1)

            # Heartbeat updating STATE for the SAME control instance reuses remaining PID TTL
            time.sleep(0.02)
            atomic_json(state, {"instance": "live", "updated_at": time.time(), "running": True, "picked": 7892})
            third = runtime.read_status()
            self.assertEqual(third["picked"], 7892)
            self.assertEqual(check_pid.call_count, 1)

            # Expiring PID TTL forces a fresh process_exists check
            with runtime._status_cache_lock:
                runtime._status_cache["pid_ok_until"] = 0.0
            runtime.read_status()
            self.assertEqual(check_pid.call_count, 2)


if __name__=='__main__':unittest.main(verbosity=2)
