"""Install one self-contained macOS application, preserving signed nested code."""
import hashlib
import json
import os
import plistlib
import shutil
import socket
import subprocess
import sys
import time
import zipfile
from datetime import datetime
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from runtime import DATA_DIR, CONFIG, FileLock, ensure_data, read_status, VERSION

APP = Path('/Applications/ProxyGate.app')
EXTERNAL = Path('/Applications/ProxyBridge.app')
HELPER = APP/'Contents/Helpers/ProxyBridge.app'
LS = '/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister'
AGENTS = Path.home()/'Library/LaunchAgents'
LABELS = ['com.zihan.proxy-gate', 'com.zihan.proxygate', 'com.zihan.chatgpt-proxybridge']
DOMAIN = 'gui/%d' % os.getuid()
PROFILE = Path.home()/'.proxy-gate/chatgpt-proxybridge.pbprofile'
BRIDGELOG = Path.home()/'Library/Logs/chatgpt-proxybridge.log'


def run(args, timeout=30, check=False):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=check)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def archive(app, destination):
    if destination.exists():
        raise RuntimeError('Refusing to overwrite backup')
    run(['ditto', '-c', '-k', '--sequesterRsrc', '--keepParent', str(app), str(destination)], 120, True)
    with zipfile.ZipFile(destination) as z:
        if z.testzip() is not None:
            raise RuntimeError('Backup archive failed integrity check')
        binary = app/'Contents/MacOS'/plistlib.loads((app/'Contents/Info.plist').read_bytes())['CFBundleExecutable']
        member = app.name+'/'+binary.relative_to(app).as_posix()
        if hashlib.sha256(z.read(member)).hexdigest() != sha(binary):
            raise RuntimeError('Backup executable verification failed')


def port_busy():
    with socket.socket() as s:
        s.settimeout(.2)
        return s.connect_ex(('127.0.0.1', 7890)) == 0


def bootstrap(label):
    # bootout can return before launchd has removed a terminating KeepAlive job.
    deadline = time.monotonic() + 10
    while run(['launchctl', 'print', DOMAIN+'/'+label], 5).returncode == 0:
        if time.monotonic() >= deadline:
            raise RuntimeError('Previous service has not finished exiting: '+label)
        time.sleep(.2)
    run(['launchctl', 'enable', DOMAIN+'/'+label], check=True)
    run(['launchctl', 'bootstrap', DOMAIN, str(AGENTS/(label+'.plist'))], check=True)


def bridge_ready(offset, timeout=40):
    deadline = time.monotonic()+timeout
    while time.monotonic() < deadline:
        state = run(['launchctl', 'print', DOMAIN+'/'+LABELS[2]], 5).stdout
        text = BRIDGELOG.read_text(errors='replace')[offset:] if BRIDGELOG.exists() else ''
        if 'state = running' in state and 'Redirecting traffic' in text:
            extensions = run(['systemextensionsctl', 'list'], 5).stdout
            if any('com.interceptsuite.ProxyBridge.extension' in line and '[activated enabled]' in line for line in extensions.splitlines()):
                return True
        time.sleep(.3)
    return False


def main(source):
    info = plistlib.loads((source/'Contents/Info.plist').read_bytes())
    if info.get('CFBundleIdentifier') != 'com.zihan.proxygate' or info.get('CFBundleShortVersionString') != VERSION:
        raise RuntimeError('Unexpected application')
    nested = source/'Contents/Helpers/ProxyBridge.app'
    if not nested.exists():
        raise RuntimeError('Embedded controller missing')
    run(['codesign', '--verify', '--deep', '--strict', str(source)], check=True)
    ensure_data()
    lock = FileLock(DATA_DIR/'install.lock')
    backup = DATA_DIR/'backups'/datetime.now().strftime('%Y%m%d-%H%M%S')
    retired = backup/'retired.noindex'
    retired.mkdir(parents=True, exist_ok=False)
    os.chmod(backup, 0o700)
    original = {}
    for label in LABELS:
        p = AGENTS/(label+'.plist')
        if p.exists():
            original[label] = plistlib.loads(p.read_bytes())
            shutil.copy2(p, backup/p.name)
    if CONFIG.exists():
        shutil.copy2(CONFIG, backup/'config.json')
    shutil.copy2(PROFILE, backup/'chatgpt-proxybridge.pbprofile')
    before_profile = sha(PROFILE)
    if APP.exists():
        archive(APP, backup/'ProxyGate-before.zip')
    if EXTERNAL.exists():
        archive(EXTERNAL, backup/'ProxyBridge-before.zip')
    stage = Path('/Applications/.ProxyGate-%s.installing.app' % backup.name)
    run(['ditto', str(source), str(stage)], 60, True)
    run(['codesign', '--verify', '--deep', '--strict', str(stage)], check=True)
    changed = False
    external_moved = False
    result = {}
    try:
        cfg = ensure_data()
        if cfg['listen_port'] != 7890:
            raise RuntimeError('Existing integration requires port 7890')
        changed = True
        for label in reversed(LABELS):
            run(['launchctl', 'bootout', DOMAIN+'/'+label])
        deadline = time.monotonic()+12
        while port_busy() and time.monotonic() < deadline:
            time.sleep(.2)
        if port_busy():
            raise RuntimeError('Known gateway did not release its port')
        if APP.exists():
            APP.rename(retired/'ProxyGate.app')
        stage.rename(APP)
        exe = str(APP/'Contents/MacOS/ProxyGate')
        entries = {}
        entries[LABELS[0]] = {**original.get(LABELS[0], {}), 'Label': LABELS[0],
            'ProgramArguments': [exe, '--engine'], 'RunAtLoad': True,
            'KeepAlive': {'SuccessfulExit': False}, 'ThrottleInterval': 30, 'ExitTimeOut': 10,
            'StandardOutPath': str(DATA_DIR/'engine.out.log'), 'StandardErrorPath': str(DATA_DIR/'engine.err.log')}
        entries[LABELS[1]] = {**original.get(LABELS[1], {}), 'Label': LABELS[1],
            'ProgramArguments': [exe, '--background'], 'RunAtLoad': True}
        entries[LABELS[2]] = {**original.get(LABELS[2], {}), 'Label': LABELS[2],
            'ProgramArguments': [exe, '--bridge'], 'RunAtLoad': True,
            'KeepAlive': {'SuccessfulExit': False}, 'ThrottleInterval': 60, 'ExitTimeOut': 10,
            'StandardInPath': str(PROFILE), 'StandardOutPath': str(BRIDGELOG), 'StandardErrorPath': str(BRIDGELOG)}
        for label, entry in entries.items():
            p=AGENTS/(label+'.plist');p.write_bytes(plistlib.dumps(entry));os.chmod(p,0o600)
        offset=len(BRIDGELOG.read_text(errors='replace')) if BRIDGELOG.exists() else 0
        for label in [LABELS[0], LABELS[2], LABELS[1]]:
            bootstrap(label)
        if not bridge_ready(offset):
            raise RuntimeError('Embedded controller did not complete activation')
        # Retire the external app only after the nested signed controller is active.
        if EXTERNAL.exists():
            run([LS, '-u', str(EXTERNAL)])
            EXTERNAL.rename(retired/'ProxyBridge.app')
            external_moved = True
        offset=len(BRIDGELOG.read_text(errors='replace'))
        run(['launchctl', 'bootout', DOMAIN+'/'+LABELS[2]], check=True)
        bootstrap(LABELS[2])
        if not bridge_ready(offset):
            raise RuntimeError('Embedded controller depends on the retired external app')
        checks=[]
        for name,url,expected in [('google','https://www.google.com/generate_204','204'),('openai','https://api.openai.com/v1/models','401')]:
            r=run(['curl','-sS','--proxy','http://127.0.0.1:7890','--noproxy','','--connect-timeout','5','--max-time','15','-o','/dev/null','-w','%{http_code}',url],20)
            if r.returncode or r.stdout.strip()!=expected:
                raise RuntimeError('HTTPS check failed: '+name)
            checks.append({'name':name,'http':r.stdout.strip()})
        if sha(PROFILE)!=before_profile:
            raise RuntimeError('Existing routing profile changed unexpectedly')
        run(['codesign','--verify','--deep','--strict',str(APP)],check=True)
        result={'installed':True,'version':VERSION,'single_application':str(APP),
                'embedded_controller':str(HELPER),'external_app_removed':not EXTERNAL.exists(),
                'profile_unchanged':True,'fresh_embedded_restart_passed':True,'backup':str(backup),'checks':checks}
        (DATA_DIR/'installation.json').write_text(json.dumps(result,ensure_ascii=False,indent=2))
    except Exception:
        if changed:
            for label in reversed(LABELS):run(['launchctl','bootout',DOMAIN+'/'+label])
            if external_moved and (retired/'ProxyBridge.app').exists():
                (retired/'ProxyBridge.app').rename(EXTERNAL)
            if (retired/'ProxyGate.app').exists():
                if APP.exists():APP.rename(backup/'failed-combined.noindex.app')
                (retired/'ProxyGate.app').rename(APP)
            for label in LABELS:
                saved=backup/(label+'.plist');dest=AGENTS/(label+'.plist')
                if saved.exists():shutil.copy2(saved,dest);bootstrap(label)
            run([LS,'-f',str(APP)])
            if EXTERNAL.exists():run([LS,'-f',str(EXTERNAL)])
        print('Activation failed; previous applications and services restored.',file=sys.stderr)
        raise
    finally:
        if stage.exists():shutil.rmtree(stage)
        lock.close()
    # Successful activation is not repeated if optional archival cleanup fails.
    cleanup=[]
    for p in retired.glob('*.app'):
        run([LS,'-u',str(p)])
        try:shutil.rmtree(p)
        except OSError as exc:cleanup.append(str(exc))
    run([LS,'-f',str(APP)])
    result['archive_cleanup_errors']=cleanup
    print(json.dumps(result,ensure_ascii=False))


if __name__=='__main__':main(Path(sys.argv[1]).resolve())
