"""Identify the source and bundled data used to produce a local app."""
import hashlib
from pathlib import Path


def source_digest(root=Path(__file__).resolve().parents[1]):
    files = list(root.glob("*.py"))
    files.extend(root / name for name in (
        "scripts/build.py", "scripts/build_inputs.py", "scripts/codex_route_meter.py",
        "requirements-macos.txt",
    ))
    for directory in ("web", "assets", "third_party"):
        files.extend(p for p in (root / directory).rglob("*") if p.is_file() and p.name != ".DS_Store")
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()
