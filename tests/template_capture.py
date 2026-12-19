"""Exercise capture with real rsync, mkfs and e2fsck in a disposable ARM64 root."""
import gzip
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile


DISK_SIZE = 4 << 30
release = Path(sys.argv[1]).resolve()

with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)

    def put(relative, data, mode=0o644):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def tool(path, relative=None):
        source = Path(shutil.which(path))
        put(relative or source.relative_to("/"), source.read_bytes(), 0o755)
        for line in subprocess.check_output(["ldd", source], text=True).splitlines():
            for field in line.split():
                if field.startswith("/"):
                    library = Path(field)
                    put(library.relative_to("/"), library.read_bytes(), 0o755)

    for program in ("rsync", "strings"):
        tool(program)
    for program in ("mkfs.ext4", "e2fsck"):
        tool(program, f"usr/sbin/{program}")
    payload = release.read_bytes()
    elf = put("usr/local/bin/vmnook", payload, 0o755)
    (root / "proc/self").mkdir(parents=True)
    os.link(elf, root / "proc/self/exe")
    (root / "tmp").mkdir()
    (root / "dev").mkdir()
    os.mknod(root / "dev/null", stat.S_IFCHR | 0o666, os.makedev(1, 3))
    put("bin/busybox", Path("/bin/busybox.static").read_bytes(), 0o755)
    put("etc/vm-lifecycle.json", b'{"vms":{"capture-source":{}}}\n')
    put("srv/ssd/vms/capture-source/firecracker.json",
        b'{"boot-source":{"kernel_image_path":"/kernel"}}\n', 0o600)
    put("kernel", b"fixture Linux version 6.12.15-fixture (builder)\n")
    disk = put("srv/ssd/vms/capture-source/rootfs.ext4", b"source-disk-marker", 0o600)
    with disk.open("r+b") as output:
        output.truncate(DISK_SIZE)
    original = disk.stat()
    guest = "mounted-guest"
    put(f"{guest}/etc/passwd", b"root:x:0:0:root:/root:/bin/sh\ncapture-source:x:1000:1000::/home/capture-source:/bin/sh\n")
    put(f"{guest}/etc/shadow", b"root:!:1:0:99999:7:::\ncapture-source:fixture-unused-verifier:1:0:99999:7:::\n", 0o600)
    put(f"{guest}/etc/group", b"root:x:0:capture-source\ncapture-source:x:1000:\n")
    put(f"{guest}/etc/gshadow", b"root:!::capture-source\ncapture-source:!::\n", 0o600)
    put(f"{guest}/etc/subuid", b"capture-source:100000:65536\n")
    put(f"{guest}/etc/hostname", b"fixture-origin-host\n")
    put(f"{guest}/etc/hosts", b"127.0.0.1 fixture-origin-host\n")
    put(f"{guest}/etc/machine-id", b"fixture-machine\n")
    put(f"{guest}/etc/fstab", b"host:/share /mnt/storage nfs defaults 0 0\n")
    put(f"{guest}/etc/ssh/ssh_host_ed25519_key", b"fixture-ssh-key")
    put(f"{guest}/etc/ssh/harness-lifecycle.keys", b"fixture-controller-key")
    put(f"{guest}/home/capture-source/.ssh/authorized_keys", b"fixture-authorized-key")
    profile = put(f"{guest}/home/capture-source/.dsh/profiles/web/cordis.patch.yml",
                  b"- id: agent-default-model\n  config:\n    provider: fixture\n    model: fixture-model\n    token: fixture-profile-secret\n"
                  b"    max_tokens: 500\n    custom:\n      - headers:\n          Authorization: fixture-header-secret\n"
                  b"        access_token: fixture-access-secret\n        clientSecret: fixture-client-secret\n")
    put(f"{guest}/var/lib/dpkg/info/base.list", b"/usr/bin/example\n")
    put(f"{guest}/usr/bin/example", b"fixture-package\n", 0o755)
    put(f"{guest}/opt/node/bin/node", b"fixture-node\n", 0o755)
    put(f"{guest}/opt/harness/lib/node_modules/@deepseek-ai/dsh/package.json", b'{"version":"0.2.2-rc.5"}')
    for name in ("vmnook", "dsh-run", "fcnet-setup.sh", "guest-default-route", "harness-lifecycle-access"):
        put(f"{guest}/usr/local/bin/{name}", payload, 0o755)
    for service in ("fcnet", "guest-default-route"):
        verb = "fcnet-setup" if service == "fcnet" else service
        put(f"{guest}/etc/systemd/system/{service}.service",
            f"[Service]\nExecStart=/usr/local/bin/vmnook guest {verb}\n".encode())
    put(f"{guest}/etc/systemd/system/harness-web@capture-source.service", b"[Unit]\nDescription=per-guest fixture\n")
    tools = {
        "usr/bin/systemctl": """if test -f /tmp/active; then
    printf 'MainPID=4\nActiveState=active\n'
else
    printf 'MainPID=0\nActiveState=inactive\n'
fi""",
        "usr/sbin/blkid": "printf 'ext4\n'",
        "usr/bin/mount": """set -e
test "$2" = loop,ro,noload,nosuid,nodev,noexec
printf '%s\n' "$2" > /tmp/last-mount
exec /bin/busybox cp -a /mounted-guest/. "$4" """,
        "usr/bin/umount": """set -e
for entry in "$1"/*; do /bin/busybox rm -rf "$entry"; done""",
        "usr/sbin/chroot": """case "$4 $5" in
'dsh --version') printf '0.2.2-rc.5\n' ;;
'node --version') printf 'v22.1.0\n' ;;
'gcc --version') printf 'gcc fixture\n' ;;
'make --version') printf 'GNU Make fixture\n' ;;
'cat /etc/os-release') printf 'ID=debian\n' ;;
'node -e'|'test -x') exit 0 ;;
*) exit 7 ;;
esac""",
    }
    for path, body in tools.items():
        put(path, f"#!/bin/busybox sh\n{body}\n".encode(), 0o755)
    public = ["chroot", str(root), "/usr/local/bin/vmnook", "template", "capture", "capture-source", "--name", "fixture"]
    standalone = ["chroot", str(root), "/usr/local/bin/vmnook", "host", "vmnook-template",
                  "capture", "capture-source", "--name", "fixture", "--template-root", "/custom"]
    active = put("tmp/active", b"")
    denied = subprocess.run(public, capture_output=True, text=True)
    assert denied.returncode == 3 and "stop the VM" in denied.stderr, denied
    assert not (root / "tmp/last-mount").exists()
    active.unlink()
    secret = put(f"{guest}/etc/unsafe.conf", b"password = " + b"fixture-only-" * 2, 0o600)
    denied = subprocess.run(standalone, capture_output=True, text=True)
    assert denied.returncode == 3 and "Possible secret: /etc/unsafe.conf" in denied.stderr, denied
    assert not list((root / "custom").iterdir())
    secret.unlink()
    result = subprocess.run(public, capture_output=True, text=True, timeout=180)
    assert (result.returncode, result.stdout) == (0, "fixture: template captured at /srv/ssd/template/fixture\n"), result
    assert (root / "tmp/last-mount").read_text().strip() == "loop,ro,noload,nosuid,nodev,noexec"
    assert (disk.stat().st_ino, disk.stat().st_mtime_ns, disk.stat().st_ctime_ns) == (
        original.st_ino, original.st_mtime_ns, original.st_ctime_ns)
    assert "fixture-profile-secret" in profile.read_text()
    bundle = root / "srv/ssd/template/fixture"
    assert sorted(p.name for p in bundle.iterdir()) == [
        "SHA256SUMS", "template.ext4.gz", "template.json", "versions.txt", "vmlinux"]
    for entry in (bundle / "SHA256SUMS").read_text().splitlines():
        digest, name = entry.split("  ")
        with (bundle / name).open("rb") as file:
            assert hashlib.file_digest(file, "sha256").hexdigest() == digest
    assert "kernel 6.12.15-fixture" in (bundle / "versions.txt").read_text()
    ident = bundle.stat().st_ino
    same = subprocess.run(public, capture_output=True, text=True)
    assert same.returncode == 3 and bundle.stat().st_ino == ident, same

    expanded = root / "expanded"
    zeros = bytes(1 << 20)
    with gzip.open(bundle / "template.ext4.gz", "rb") as data, expanded.open("wb") as target:
        while chunk := data.read(len(zeros)):
            if chunk == zeros:
                target.seek(len(chunk), os.SEEK_CUR)
            else:
                target.write(chunk)
        target.truncate()
    assert expanded.stat().st_size == DISK_SIZE

    def debugfs(command):
        return subprocess.check_output(["debugfs", "-R", command, expanded], text=True, stderr=subprocess.STDOUT)

    assert "capture-source" not in debugfs("cat /etc/passwd")
    assert "capture-source" not in debugfs("cat /etc/group")
    assert "File not found" in debugfs("cat /etc/ssh/ssh_host_ed25519_key")
    assert "File not found" in debugfs("cat /home/capture-source/.ssh/authorized_keys")
    output = debugfs("cat /etc/vmnook/harness-profile/web/cordis.patch.yml")
    assert "fixture-model" in output and "max_tokens: 500" in output, output
    assert "secret" not in output and "Authorization" not in output, output
    dump = root / "extracted"
    debugfs(f"dump /usr/local/bin/vmnook {dump}")
    assert dump.read_bytes() == payload
print("Template capture creates and verifies a fresh ext4, strips source data, and preserves the source and publication")
