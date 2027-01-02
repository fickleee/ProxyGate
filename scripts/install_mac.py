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
from runtime import DATA_DIR, CONFIG, FileLock, ensure_data, read_status, VERSION, launch_disabled
from scripts.build_inputs import source_digest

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
    run(['launchctl', 'bootstrap', DOMAIN, str(AGENTS/(label+'.plist'))], check=True)


def service_registered(label):
    return run(['launchctl', 'print', DOMAIN+'/'+label], 5).returncode == 0


def restart_registered(label):
    # During rollback launchd can still be throttling a recently restarted service.
    run(['launchctl', 'kickstart', '-k', DOMAIN+'/'+label], timeout=85, check=True)


def activate(label, reuse):
    if reuse:
        restart_registered(label)
    else:
        bootstrap(label)


def write_agent_if_changed(path, entry):
    if path.exists() and plistlib.loads(path.read_bytes()) == entry:
        return False
    path.write_bytes(plistlib.dumps(entry))
    os.chmod(path, 0o600)
    return True


def same_bundle(first, second):
    # CodeResources seals the resources and nested signed code; also compare the main executable.
    paths = ['Contents/Info.plist', 'Contents/MacOS/ProxyGate', 'Contents/_CodeSignature/CodeResources']
    try:
        return all(sha(first/p) == sha(second/p) for p in paths)
    except FileNotFoundError:
        return False


def wait_gateway(previous_instance, timeout=40):
    deadline = time.monotonic()+timeout
    while time.monotonic() < deadline:
        state = read_status()
        if (state and state.get('version') == VERSION and state.get('running') and state.get('picked')
                and state.get('instance') != previous_instance):
            return True
        time.sleep(.2)
    raise RuntimeError('Updated gateway did not become ready')


def desired_entries(original):
    exe = str(APP/'Contents/MacOS/ProxyGate')
    entries = {}
    entries[LABELS[0]] = {**original.get(LABELS[0], {}), 'Label': LABELS[0],
        'ProgramArguments': [exe, '--engine'], 'RunAtLoad': True,
        'KeepAlive': {'SuccessfulExit': False}, 'ThrottleInterval': 30, 'ExitTimeOut': 10,
        'StandardOutPath': str(DATA_DIR/'engine.out.log'), 'StandardErrorPath': str(DATA_DIR/'engine.err.log')}
    # Older installs gave the network listener background scheduling priority.
    if entries[LABELS[0]].get('ProcessType') == 'Background':
        del entries[LABELS[0]]['ProcessType']
    entries[LABELS[1]] = {**original.get(LABELS[1], {}), 'Label': LABELS[1],
        'ProgramArguments': [exe, '--background'], 'RunAtLoad': True}
    entries[LABELS[2]] = {**original.get(LABELS[2], {}), 'Label': LABELS[2],
        'ProgramArguments': [exe, '--bridge'], 'RunAtLoad': True,
        'KeepAlive': {'SuccessfulExit': False}, 'ThrottleInterval': 60, 'ExitTimeOut': 10,
        'StandardInPath': str(PROFILE), 'StandardOutPath': str(BRIDGELOG), 'StandardErrorPath': str(BRIDGELOG)}
    return entries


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
    previous_info = (APP/'Contents/Info.plist').read_bytes() if APP.exists() else None
    if previous_info is not None:
        current = plistlib.loads(previous_info)['CFBundleShortVersionString']
        if tuple(map(int, current.split('.'))) > tuple(map(int, VERSION.split('.'))):
            raise RuntimeError(f'Refusing ProxyGate downgrade from {current} to {VERSION}')
    if info.get('ProxyGateSourceDigest') != source_digest():
        raise RuntimeError('Stale ProxyGate build. Merge source changes and rebuild before installing.')
    nested = source/'Contents/Helpers/ProxyBridge.app'
    if not nested.exists():
        raise RuntimeError('Embedded controller missing')
    run(['codesign', '--verify', '--deep', '--strict', str(source)], check=True)
    ensure_data()
    lock = FileLock(DATA_DIR/'install.lock')
    if previous_info != ((APP/'Contents/Info.plist').read_bytes() if APP.exists() else None):
        lock.close()
        raise RuntimeError('Installed ProxyGate changed during preflight. Check the active build first.')
    original = {}
    for label in LABELS:
        path = AGENTS/(label+'.plist')
        if path.exists():
            original[label] = plistlib.loads(path.read_bytes())
    entries = desired_entries(original)
    registered = {label: service_registered(label) for label in LABELS}
    reuse = {label: registered[label] and original.get(label) == entries[label] for label in LABELS}
    disabled = run(['launchctl', 'print-disabled', DOMAIN], check=True).stdout
    gui = LABELS[1]
    # A manually opened window does not need a login item. Leave its plist and
    # disabled registration alone, including on rollback and repeat installs.
    manual_gui = not registered[gui] and launch_disabled(disabled, gui)
    if manual_gui:
        del entries[gui]
    if all(reuse[label] for label in entries) and same_bundle(APP, source):
        try:
            run(['codesign', '--verify', '--deep', '--strict', str(APP)], check=True)
            state = read_status()
            print(json.dumps({'installed': True, 'version': VERSION, 'already_current': True,
                              'services_restarted': False, 'agent_files_changed': [],
                              'gateway_running': state.get('running') if state else None}))
            return
        finally:
            lock.close()
    if any(launch_disabled(disabled, label) for label in entries):
        lock.close()
        raise RuntimeError('Background startup is disabled; existing settings were left unchanged')
    previous = read_status()
    previous_instance = previous.get('instance') if previous else None
    backup = DATA_DIR/'backups'/datetime.now().strftime('%Y%m%d-%H%M%S')
    retired = backup/'retired.noindex'
    retired.mkdir(parents=True, exist_ok=False)
    os.chmod(backup, 0o700)
    for label in original:
        shutil.copy2(AGENTS/(label+'.plist'), backup/(label+'.plist'))
    if CONFIG.exists():
        shutil.copy2(CONFIG, backup/'config.json')
    shutil.copy2(PROFILE, backup/'chatgpt-proxybridge.pbprofile')
    before_profile = sha(PROFILE)
    if APP.exists():
        archive(APP, backup/'ProxyGate-before.zip')
    if EXTERNAL.exists():
        archive(EXTERNAL, backup/'ProxyBridge-before.zip')
    stage = APP.with_name('.ProxyGate-%s.installing.app' % backup.name)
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
            if registered[label] and not reuse[label]:
                run(['launchctl', 'bootout', DOMAIN+'/'+label], check=True)
        if not reuse[LABELS[0]]:
            deadline = time.monotonic()+12
            while port_busy() and time.monotonic() < deadline:
                time.sleep(.2)
            if port_busy():
                raise RuntimeError('Known gateway did not release its port')
        if APP.exists():
            APP.rename(retired/'ProxyGate.app')
        stage.rename(APP)
        changed_agents = [label for label, entry in entries.items()
                          if write_agent_if_changed(AGENTS/(label+'.plist'), entry)]
        offset=len(BRIDGELOG.read_text(errors='replace')) if BRIDGELOG.exists() else 0
        activate(LABELS[0], reuse[LABELS[0]])
        wait_gateway(previous_instance)
        activate(LABELS[2], reuse[LABELS[2]])
        if not manual_gui:
            activate(gui, reuse[gui])
        if not bridge_ready(offset):
            raise RuntimeError('Embedded controller did not complete activation')
        # Retire the external app only after the nested signed controller is active.
        if EXTERNAL.exists():
            run([LS, '-u', str(EXTERNAL)])
            EXTERNAL.rename(retired/'ProxyBridge.app')
            external_moved = True
        if external_moved:
            offset=len(BRIDGELOG.read_text(errors='replace'))
            restart_registered(LABELS[2])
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
                'profile_unchanged':True,'fresh_embedded_restart_passed':True,'backup':str(backup),'checks':checks,
                'already_current':False,'agent_files_changed':changed_agents,
                'registrations_preserved':[label for label in LABELS if reuse[label]]}
        (DATA_DIR/'installation.json').write_text(json.dumps(result,ensure_ascii=False,indent=2))
    except Exception:
        if changed:
            for label in reversed(entries):
                if not reuse[label] and service_registered(label):
                    run(['launchctl','bootout',DOMAIN+'/'+label])
            if external_moved and (retired/'ProxyBridge.app').exists():
                (retired/'ProxyBridge.app').rename(EXTERNAL)
            if (retired/'ProxyGate.app').exists():
                if APP.exists():APP.rename(backup/'failed-combined.noindex.app')
                (retired/'ProxyGate.app').rename(APP)
            for label in entries:
                saved=backup/(label+'.plist');dest=AGENTS/(label+'.plist')
                if saved.exists():
                    if not dest.exists() or dest.read_bytes() != saved.read_bytes():
                        shutil.copy2(saved,dest)
                elif label not in original:
                    dest.unlink(missing_ok=True)
            for label in [LABELS[0], LABELS[2], LABELS[1]]:
                if registered[label]:
                    activate(label, service_registered(label))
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
