"""Fetch the pinned, signed upstream macOS controller without installing it."""
import hashlib
import subprocess
import urllib.request
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
URL = 'https://github.com/InterceptSuite/ProxyBridge/releases/download/v4.1.1_MacOS/ProxyBridge-v4.1.1-Universal-Installer.pkg'
SHA256 = '7ffebe7ada4226567dcd4f7c8e7009d2ad0ef2afa4bc7a8525e2a9ddc0dd8c68'
folder = ROOT/'vendor.noindex'
folder.mkdir(exist_ok=True)
package = folder/'ProxyBridge.pkg'
if not package.exists() or hashlib.sha256(package.read_bytes()).hexdigest() != SHA256:
    with urllib.request.urlopen(URL, timeout=60) as response:
        payload = response.read()
    if hashlib.sha256(payload).hexdigest() != SHA256:
        raise RuntimeError('Upstream package checksum mismatch')
    package.write_bytes(payload)
expanded = folder/'expanded'
if not expanded.exists():
    subprocess.run(['pkgutil', '--expand-full', str(package), str(expanded)], check=True)
app = next(expanded.rglob('ProxyBridge.app'))
subprocess.run(['codesign', '--verify', '--deep', '--strict', str(app)], check=True)
print(app)
