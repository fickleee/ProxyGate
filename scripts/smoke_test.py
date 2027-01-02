"""Run the packaged engine and native GUI against a temporary TLS HTTP proxy."""
import argparse
import json
import os
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def wait_for(check, timeout=50):
    deadline = time.monotonic()+timeout
    while time.monotonic() < deadline:
        try:
            value=check()
            if value:return value
        except (OSError, ValueError, KeyError):pass
        time.sleep(.2)
    raise TimeoutError('Packaged application did not reach the expected state')


def read_gui_report(report, gui):
    # atomic_json publishes the complete UTF-8 file in one rename. Only wait
    # for publication, never retry a decoding or JSON error as "not ready".
    def published():
        code = gui.poll()
        if report.exists():
            return True
        if code is not None:
            raise RuntimeError(f"GUI exited with code {code} before writing {report.name}")
        return False

    wait_for(published, 100)
    return json.loads(report.read_text(encoding="utf-8"))


def terminate(process):
    if process is None or process.poll() is not None:return
    if os.name=='nt':
        subprocess.run(['taskkill','/PID',str(process.pid),'/T','/F'],capture_output=True)
    else:process.terminate()
    process.wait(timeout=15)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('executable',type=Path);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();exe=args.executable.resolve();args.output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='proxygate-smoke-') as tmp:
        data=Path(tmp);cert=data/'cert.pem';key=data/'key.pem'
        openssl=shutil.which('openssl')
        if not openssl:
            openssl=next((p for p in ['C:/Program Files/Git/usr/bin/openssl.exe','C:/Program Files/OpenSSL/bin/openssl.exe'] if Path(p).exists()),None)
        if not openssl:raise RuntimeError('OpenSSL is required by the isolated smoke test')
        subprocess.run([openssl,'req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=api.openai.com','-addext','subjectAltName=DNS:api.openai.com,DNS:gemini.google.com,DNS:www.google.com'],capture_output=True,check=True)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cert,key)
        response_code=data/'smoke-http-status';response_code.write_text('401',encoding='ascii')
        google_response_code=data/'smoke-google-http-status';google_response_code.write_text('200',encoding='ascii')
        google_region=data/'smoke-google-region';google_region.write_text('Chiyoda City, Tokyo, Japan',encoding='utf-8')
        response_delay=data/'smoke-delay-ms';response_delay.write_text('0',encoding='ascii')
        counts={'tls_probes':0,'domain_check_probes':0,'forwarded_requests':0}
        close_after_connect = threading.Event()
        class ProxyHandler(socketserver.BaseRequestHandler):
            def handle(self):
                sock=self.request;sock.settimeout(10);payload=b''
                while b'\r\n\r\n' not in payload and len(payload)<16384:
                    part=sock.recv(1024)
                    if not part:return
                    payload+=part
                if payload.startswith(b'CONNECT '):
                    first_line=payload.split(b'\r\n',1)[0].decode('ascii',errors='ignore')
                    is_google='gemini.google.com' in first_line
                    is_domain_check='www.google.com' in first_line
                    sock.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
                    if close_after_connect.is_set():
                        sock.recv(4096)
                        return
                    with context.wrap_socket(sock,server_side=True) as secured:
                        req_text=secured.recv(4096).decode('ascii',errors='ignore');counts['tls_probes']+=1
                        if is_domain_check:
                            if 'GET /searchdomaincheck?format=domain&type=chrome ' not in req_text:
                                secured.sendall(b'HTTP/1.1 404 Wrong Path\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                                return
                            counts['domain_check_probes']+=1
                            body=b'.google.co.jp\n'
                            secured.sendall(('HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n'%len(body)).encode()+body)
                            return
                        expected_req='POST /_/BardChatUi/data/batchexecute?rpcids=K4WWud&hl=en ' if is_google else 'GET /v1/models '
                        if expected_req not in req_text:
                            secured.sendall(b'HTTP/1.1 404 Wrong Path\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                            return
                        code_file=google_response_code if is_google else response_code
                        code=int(code_file.read_text(encoding='ascii'))
                        time.sleep(int(response_delay.read_text(encoding='ascii')) / 1000)
                        if is_google and 200 <= code < 300:
                            loc=google_region.read_text(encoding='utf-8').strip()
                            inner=json.dumps([[loc,'SWML_DESCRIPTION_FROM_YOUR_INTERNET_ADDRESS',False,None,'']])
                            outer=json.dumps([['wrb.fr','K4WWud',inner,None,None,None,'generic']])
                            body=(")]}'\n\n"+outer+"\n").encode('utf-8')
                            secured.sendall(('HTTP/1.1 %d Smoke response\r\nContent-Length: %d\r\nConnection: close\r\n\r\n'%(code,len(body))).encode()+body)
                        else:
                            secured.sendall(('HTTP/1.1 %d Smoke response\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'%code).encode())
                else:
                    counts['forwarded_requests']+=1;body=b'proxygate-smoke-ok'
                    sock.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: close\r\n\r\n'+body)
        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address=True;daemon_threads=True
        server=Server(('127.0.0.1',0),ProxyHandler);threading.Thread(target=server.serve_forever,daemon=True).start()
        probe=socket.socket();probe.bind(('127.0.0.1',0));port=probe.getsockname()[1];probe.close()
        config={'listen_port':port,'auto_discover':False,'probe_interval':10,'shadow_port':None,'preferred_port':None,
                'backends':[{'name':'Smoke proxy','port':server.server_address[1],'enabled':True}]}
        (data/'config.json').write_text(json.dumps(config), encoding='utf-8')
        os.environ['PROXYGATE_DATA_DIR']=str(data)
        env=os.environ.copy();env['SSL_CERT_FILE']=str(cert)
        sys.path.insert(0,str(ROOT));import runtime
        engine=gui=None
        try:
            with (args.output/'engine.log').open('wb') as log:
                engine=subprocess.Popen([str(exe),'--engine'],env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=log)
            status=wait_for(lambda:(s if s and s.get('picked')==server.server_address[1] else None) if (s:=runtime.read_status()) else None)
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({'http':'http://127.0.0.1:%d'%port}))
            with opener.open('http://proxygate.smoke/ready',timeout=10) as response:
                assert response.read()==b'proxygate-smoke-ok'
            assert runtime.request('refresh')['ok']
            path_st = runtime.read_status()["paths"][str(port)]
            assert path_st["http_status"] == 401 and path_st["healthy"] is True
            assert path_st["services"]["openai"]["http_status"] == 401
            assert path_st["services"]["google"]["http_status"] == 200
            assert path_st["services"]["google"]["region"] == "JP"
            # A TLS EOF after CONNECT must not strand unrelated HTTP traffic.
            close_after_connect.set()
            assert runtime.request("refresh")["ok"]
            status = runtime.read_status()
            assert status["picked"] and status["degraded"], status
            with opener.open("http://proxygate.smoke/grace", timeout=10) as response:
                assert response.read() == b"proxygate-smoke-ok"
            close_after_connect.clear()
            assert runtime.request("refresh")["ok"]
            assert not runtime.read_status()["degraded"]
            report=data/'gui-smoke.json'
            with (args.output/'gui.log').open('wb') as log:
                gui=subprocess.Popen([str(exe),'--background','--smoke-report',str(report)],env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=log)
            ui=read_gui_report(report, gui)
            if not ui.get('ok'):raise AssertionError(ui)
            if gui.wait(timeout=20) != 0:raise RuntimeError(f"GUI exited with code {gui.returncode}")
            screenshot=data/'gui-smoke.png'
            if screenshot.exists():shutil.copy2(screenshot,args.output/'native-window.png')
            final={'packaged_engine':True,'tls_eof_grace':True,'gateway_path_checked':True,'native_gui':ui,'tls_probes':counts['tls_probes'],'domain_check_probes':counts['domain_check_probes'],
                   'forwarded_requests':counts['forwarded_requests'],'status_read_after_gui_exit':bool(runtime.read_status())}
            assert final['tls_probes']>0 and final['domain_check_probes']>0 and final['forwarded_requests']>0 and final['status_read_after_gui_exit']
            (args.output/'smoke.json').write_text(json.dumps(final,ensure_ascii=False,indent=2),encoding='utf-8')
            print(json.dumps(final))
        finally:
            terminate(gui);terminate(engine);server.shutdown();server.server_close()


if __name__=='__main__':main()
