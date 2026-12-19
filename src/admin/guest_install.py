"""Run as the VM user over the enrolled shell. Keep existing custom files."""

import hashlib
import json
import os
import sys
import tempfile
import time
from pathlib import Path

os.umask(0o077)
data = json.load(sys.stdin)
root = Path.home()
for name in (".dsh", "skills"):
    root = root / name
    root.mkdir(exist_ok=True)
    if root.is_symlink() or root.stat().st_uid != os.getuid():
        sys.exit("Unsafe skills directory")
target = root / "vmadm"
files = data["files"]
if target.is_symlink():
    sys.exit("Refusing to replace a symlink")
if target.exists():
    actual = {}
    for path in target.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            sys.exit("Unsupported local skill file")
        if path.is_file() and path.name != ".vmnook.json":
            actual[str(path.relative_to(target))] = hashlib.sha256(path.read_bytes()).hexdigest()
    marker = target / ".vmnook.json"
    try:
        recorded = json.loads(marker.read_text(encoding="utf-8")) if marker.is_file() else None
    except (OSError, ValueError, RecursionError):
        recorded = None
    if recorded != actual:
        if not data["adopt"]:
            print("custom")
            sys.exit(0)
    elif actual == {k: hashlib.sha256(v.encode()).hexdigest() for k, v in files.items()}:
        print("current")
        sys.exit(0)

stage = Path(tempfile.mkdtemp(dir=root.parent, prefix=".vmadm-install-"))
digests = {}
for path, text in files.items():
    out = stage / path
    out.parent.mkdir(exist_ok=True)
    out.write_bytes(text.encode())
    digests[path] = hashlib.sha256(out.read_bytes()).hexdigest()
(stage / ".vmnook.json").write_text(json.dumps(digests))
backup = root.parent / ("vmadm-backup-" + str(time.time_ns()))
if target.exists():
    target.rename(backup)
try:
    stage.rename(target)
except Exception:
    if backup.exists():
        backup.rename(target)
    raise
print("installed")
