"""Native build. macOS retains the original signatures of the embedded helper."""
import os
import platform
import plistlib
import subprocess
import sys
from pathlib import Path
root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
from proxygate_core import VERSION
from scripts.build_inputs import source_digest
mac = platform.system() == 'Darwin'
if mac:
    inputs = source_digest()
dist = root / ('build-output.noindex' if mac else 'dist')
args = [sys.executable, '-m', 'PyInstaller', '--noconfirm', '--clean', '--name', 'ProxyGate', '--windowed',
        '--distpath', str(dist), '--workpath', str(root/'build'), '--specpath', str(root/'build'),
        '--icon', str(root/'assets'/('AppIcon.icns' if mac else 'AppIcon.ico')),
        '--add-data', str(root/'web')+':web', '--add-data', str(root/'assets')+':assets',
        '--add-data', str(root/'third_party')+':third_party', '--hidden-import',
        'webview.platforms.cocoa' if mac else 'webview.platforms.edgechromium']
if mac:
    args += ['--osx-bundle-identifier', 'com.zihan.proxygate', '--hidden-import', 'PyObjCTools.AppHelper']
else:
    args += ['--onefile', '--hidden-import', 'pystray._win32']
subprocess.run(args+[str(root/'proxygate_app.py')], cwd=root, check=True)
if mac:
    choices = [Path(os.environ['PROXYBRIDGE_APP'])] if os.environ.get('PROXYBRIDGE_APP') else [
        Path('/Applications/ProxyGate.app/Contents/Helpers/ProxyBridge.app'), Path('/Applications/ProxyBridge.app')]
    vendor = next((p for p in choices if p.exists()), None)
    if vendor is None:
        raise RuntimeError('A verified official ProxyBridge application is required to build the macOS bundle')
    subprocess.run(['codesign', '--verify', '--deep', '--strict', str(vendor)], check=True)
    app = dist/'ProxyGate.app'
    helper = app/'Contents/Helpers/ProxyBridge.app'
    helper.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(['ditto', str(vendor), str(helper)], check=True)
    p = app/'Contents/Info.plist'
    info = plistlib.loads(p.read_bytes())
    info.update(CFBundleShortVersionString=VERSION, CFBundleVersion=VERSION, ProxyGateSourceDigest=inputs,
                NSLocalNetworkUsageDescription='检测正在使用的本机代理软件。')
    p.write_bytes(plistlib.dumps(info))
    notices = app/'Contents/Resources/ThirdPartyNotices'
    notices.mkdir(parents=True, exist_ok=True)
    import shutil
    shutil.copytree(root/'third_party', notices, dirs_exist_ok=True)
    if inputs != source_digest():
        raise RuntimeError('ProxyGate source changed during build. Merge changes and rebuild.')
    # No --deep when signing: preserve the vendor-signed, provisioned network extension and host.
    subprocess.run(['codesign', '--force', '--sign', '-', str(app)], check=True)
    subprocess.run(['codesign', '--verify', '--deep', '--strict', str(app)], check=True)
print('Build complete:', dist, file=sys.stderr)
