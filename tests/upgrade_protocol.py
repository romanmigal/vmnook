"""Rehearse the stopped legacy cutover without attaching real host disks or units."""
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile

release = Path(sys.argv[1]).resolve()
legacy = Path(__file__).resolve().parent / "fixtures" / "legacy"
old_binary = (legacy / "vmnook").read_bytes()
native = release.read_bytes()
factory = (legacy / "create-personal-vm.py").read_text()


def put(root, path, data, mode=0o644):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    target.chmod(mode)
    return target


def source_vm_unit(name):
    env = {"LIBEXEC": Path("/usr/local/libexec"), "BINARY": Path("/usr/local/bin/firecracker-gicv2-test")}
    # Load the reference's pure unit renderer. No imports or project operations are executed.
    section = "def vm_service_unit(" + factory.split("def vm_service_unit(", 1)[1].split("\n\ndef provision", 1)[0]
    exec(section, env)
    return env["vm_service_unit"](name, Path(f"/srv/ssd/vms/{name}"), managed=False).encode()


def legacy_disk(user=None):
    original = io.BytesIO()
    with tarfile.open(fileobj=original, mode="w") as archive:
        for directory in ("usr/local/bin", "etc/systemd/system"):
            entry = tarfile.TarInfo(directory)
            entry.type = tarfile.DIRTYPE
            entry.mode = 0o755
            archive.addfile(entry)
        builder = (legacy / "build-guest-template.sh").read_bytes()
        for path in [
            "usr/local/bin/dsh-run",
            "usr/local/bin/fcnet-setup.sh",
            "usr/local/bin/guest-default-route",
            "etc/systemd/system/fcnet.service",
            "etc/systemd/system/guest-default-route.service",
        ]:
            here = f'cat > "$rootfs/{path}" <<\'EOF\'\n'.encode()
            body = builder.split(here, 1)[1].split(b"\nEOF\n", 1)[0] + b"\n"
            entry = tarfile.TarInfo(path)
            entry.mode = 0o755 if path.startswith("usr/") else 0o644
            entry.size = len(body)
            archive.addfile(entry, io.BytesIO(body))
        if user:
            files = {
                "usr/local/bin/start-harness-web": (legacy / "start-harness-web.sh").read_bytes(),
                "usr/local/bin/check-harness-activity": (legacy / "check-harness-activity.py").read_bytes(),
                "usr/local/bin/harness-lifecycle-access": (legacy / "harness-lifecycle-access.py").read_bytes(),
                "etc/systemd/system/harness-web@.service": (legacy / "harness-web@.service").read_bytes(),
                "etc/passwd": f"{user}:x:1000:1000::/home/{user}:/bin/sh\n".encode(),
                "opt/harness/bin/dsh": b"fixture",
                "home/fixture/.ssh/authorized_keys": b"synthetic pinned guest keys\n",
            }
            for path, body in files.items():
                entry = tarfile.TarInfo(path)
                entry.mode = 0o755 if path.startswith(("usr/", "opt/")) else 0o644
                entry.size = len(body)
                archive.addfile(entry, io.BytesIO(body))
    return original.getvalue()


def setup(root, names):
    busybox = put(root, "bin/busybox", Path("/bin/busybox.static").read_bytes(), 0o755)
    os.link(busybox, root / "bin/sh")
    (root / "dev").mkdir()
    os.mknod(root / "dev/null", stat.S_IFCHR | 0o666, os.makedev(1, 3))
    (root / "tmp").mkdir()
    (root / "srv/ssd/vms").mkdir(parents=True)
    staged = put(root, "vmnook-staged", native, 0o755)
    (root / "proc/self").mkdir(parents=True)
    os.link(staged, root / "proc/self/exe")
    put(root, "proc/self/mountinfo", b"")
    put(root, "usr/local/bin/vmnook", old_binary, 0o755)
    put(root, "usr/local/bin/firecracker-gicv2-test", b"dummy", 0o755)
    put(root, "etc/vm-lifecycle.json", b'{"vms":{}}\n', 0o600)
    put(root, "etc/systemd/system/vm-lifecycle.service", (legacy / "vm-lifecycle.service").read_bytes())
    put(root, "etc/systemd/system/harness-gateway@.service", (legacy / "harness-gateway@.service").read_bytes())
    (root / "tmp/watcher-active").touch()
    (root / "tmp/watcher-enabled").touch()
    tools = {
        "usr/bin/findmnt": 'test "$1 $2" = "--mountpoint /srv/ssd"',
        "usr/sbin/losetup": 'test "$1" = -j',
        "usr/bin/mountpoint": 'test "$1 $2" = "-q --" && test -d "$3"',
        "usr/bin/rsync": """set -eu
test "$1 $2" = "--sparse --"
if test -f /tmp/no-space; then
    printf 'partial' > "$4"
    exit 1
fi
case "$3" in
*/.vmnook-upgrade/*.new)
    count=0
    if test -f /tmp/disks-published; then count=$(/bin/busybox cat /tmp/disks-published); fi
    if test "$count" = 1 && test -f /tmp/kill-after-disk; then
        /bin/busybox rm /tmp/kill-after-disk
        kill -KILL "$PPID"
        exit 1
    fi
    printf '%s\\n' "$((count + 1))" > /tmp/disks-published ;;
esac
exec /bin/busybox cp "$3" "$4"
""",
        "usr/bin/mount": """set -eu
disk=$3
printf '%s\\n' "$disk" > "${4%/enroll-root}/disk"
/bin/busybox tar -xf "$disk" -C "$4"
if test -f /tmp/bad-guest; then printf changed > "$4/usr/local/bin/dsh-run"; fi
""",
        "usr/bin/umount": """set -eu
disk=$(/bin/busybox cat "${1%/enroll-root}/disk")
/bin/busybox tar -cf "$disk" -C "$1" .
exec /bin/busybox rm -rf "$1/usr" "$1/etc" "$1/opt" "$1/home"
""",
        "usr/bin/systemctl": """set -eu
case "$1" in
show)
    if [ "$2" = --property=MainPID,ActiveState ]; then
        printf 'MainPID=0\\nActiveState=inactive\\n'
    elif [ "$2" = --property=ActiveState ]; then
        if [ "$3" = --value ]; then
            if test -f /tmp/watcher-active; then printf 'active\\n'; else printf 'inactive\\n'; fi
        else
            printf 'ActiveState=inactive\\n'
        fi
    else
        /bin/busybox grep "^${2#--property=}=" "/etc/systemd/system/$3" | /bin/busybox sed 's/=-/=/'
    fi ;;
is-enabled)
    if test -f /tmp/watcher-enabled; then printf 'enabled\\n'; else printf 'disabled\\n'; exit 1; fi ;;
stop) /bin/busybox rm -f /tmp/watcher-active ;;
start) /bin/busybox touch /tmp/watcher-active ;;
disable) /bin/busybox rm -f /tmp/watcher-enabled ;;
enable) /bin/busybox touch /tmp/watcher-enabled ;;
--root=*) test "$2" = enable ;;
daemon-reload)
    if test -f /tmp/kill-after-units; then
        /bin/busybox rm /tmp/kill-after-units
        kill -KILL "$PPID"
    fi ;;
*) exit 7 ;;
esac
""",
    }
    for path, body in tools.items():
        put(root, path, f"#!/bin/sh\n{body}\n".encode(), 0o755)

    disk = legacy_disk()
    for name in names:
        vm = root / "srv/ssd/vms" / name
        vm.mkdir(mode=0o700)
        (vm / ".lifecycle").mkdir(mode=0o700)
        put(vm, "vm.json", json.dumps({"name": name, "slot": None}).encode(), 0o600)
        put(vm, "network.sh", b"#!/bin/sh\nexit 1\n", 0o700)
        put(vm, "rootfs.ext4", disk, 0o600)
        put(root, f"etc/systemd/system/firecracker-{name}.service", source_vm_unit(name))
        unit = (f"[Unit]\nDescription=Network for {name} Firecracker VM\nWants=network-online.target\n"
                f"After=network-online.target\n\n[Service]\nType=oneshot\n"
                f"ExecStart=/srv/ssd/vms/{name}/network.sh\nRemainAfterExit=yes\n")
        put(root, f"etc/systemd/system/firecracker-network-{name}.service", unit.encode())
    return disk


def invoke(root, *args):
    return subprocess.run(
        ["chroot", str(root), "/vmnook-staged", "host", "install-vmnook-entry", "--upgrade", *args],
        capture_output=True, text=True, timeout=90,
    )


def inode_bytes(path):
    meta = path.stat()
    return meta.st_ino, meta.st_mtime_ns, meta.st_ctime_ns, path.read_bytes()


with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    disk = setup(root, ["first", "second"])
    first = root / "srv/ssd/vms/first"
    network = first / "network.sh"
    registry = put(first, ".lifecycle/registry.json", b'{"phase":"suspended","snapshot":"fixture-memory"}\n', 0o600)
    snapshot = put(first, ".lifecycle/snapshots/fixture-memory/memory", b"fixture", 0o600)
    untouched = [first / "rootfs.ext4", network, registry, snapshot]
    baseline = [inode_bytes(item) for item in untouched]
    for flags in [("--dry-run",), ()]:
        result = invoke(root, *flags)
        assert result.returncode == 3 and "active snapshot" in result.stdout, result
        assert baseline == [inode_bytes(item) for item in untouched], result
    assert not (root / "srv/ssd/.vmnook-upgrade").exists()
    registry.write_text('{"phase":"stopped"}\n')
    foreign = root / "etc/systemd/system/firecracker-first.service"
    vm_unit = foreign.read_bytes()
    foreign.write_text("[Service]\nExecStart=/bin/false\n")
    result = invoke(root)
    assert result.returncode == 3 and "unrecognized Firecracker service" in result.stderr, result
    assert (root / "tmp/watcher-active").exists()
    foreign.write_bytes(vm_unit)
    watcher = root / "etc/systemd/system/vm-lifecycle.service"
    binary = root / "usr/local/bin/vmnook"
    result = invoke(root, "--dry-run")
    assert result.returncode == 0 and not (root / "srv/ssd/.vmnook-upgrade").exists(), result
    no_space = root / "tmp/no-space"
    no_space.touch()
    result = invoke(root)
    assert result.returncode != 0 and "Could not copy upgrade file" in result.stderr, result
    assert not list((root / "srv/ssd").glob(".vmnook-prepare-*"))
    assert not (root / "srv/ssd/.vmnook-upgrade").exists()
    assert (first / "rootfs.ext4").read_bytes() == disk
    assert (root / "tmp/watcher-active").exists()
    no_space.unlink()
    bad_guest = root / "tmp/bad-guest"
    bad_guest.touch()
    result = invoke(root)
    assert result.returncode != 0 and "unrecognized guest entry point" in result.stderr, result
    assert not list((root / "srv/ssd").glob(".vmnook-prepare-*"))
    assert not (root / "srv/ssd/.vmnook-upgrade").exists()
    assert (first / "rootfs.ext4").read_bytes() == disk
    assert (root / "tmp/watcher-active").exists()
    bad_guest.unlink()
    (root / "tmp/kill-after-disk").touch()
    result = invoke(root)
    assert result.returncode == -9, result
    assert binary.read_bytes() == old_binary and watcher.read_bytes() == (legacy / "vm-lifecycle.service").read_bytes()
    assert not (root / "tmp/watcher-active").exists() and not (root / "tmp/watcher-enabled").exists()
    assert (first / "rootfs.ext4").read_bytes() != disk
    (root / "tmp/kill-after-units").touch()
    result = invoke(root)
    assert result.returncode == -9, result
    assert binary.read_bytes() == native and b"ExecStart=/usr/local/bin/vmnook" in watcher.read_bytes()
    assert not (root / "tmp/watcher-active").exists()
    result = invoke(root)
    assert result.returncode == 0 and "Upgrade applied" in result.stdout, result
    assert (root / "tmp/watcher-active").exists() and (root / "tmp/watcher-enabled").exists()
    assert json.loads(network.read_bytes()) == {"schema": 1, "name": "first", "slot": None}
    assert foreign.read_text().count("ExecStopPost=") == 1
    assert "SuccessExitStatus=143\n" in foreign.read_text()
    with tarfile.open(first / "rootfs.ext4") as archive:
        for alias in ("dsh-run", "fcnet-setup.sh", "guest-default-route"):
            assert archive.extractfile(f"./usr/local/bin/{alias}").read() == native
    stable = [inode_bytes(item) for item in [network, watcher, binary, first / "rootfs.ext4"]]
    result = invoke(root)
    assert result.returncode == 0 and "Already upgraded" in result.stdout, result
    assert stable == [inode_bytes(item) for item in [network, watcher, binary, first / "rootfs.ext4"]]
    result = invoke(root, "--rollback")
    assert result.returncode == 0 and "Upgrade rolled back" in result.stdout, result
    assert binary.read_bytes() == old_binary and watcher.read_bytes() == (legacy / "vm-lifecycle.service").read_bytes()
    assert network.read_bytes() == b"#!/bin/sh\nexit 1\n"
    assert foreign.read_bytes() == vm_unit
    assert (first / "rootfs.ext4").read_bytes() == disk
    assert (root / "tmp/watcher-active").exists() and (root / "tmp/watcher-enabled").exists()
    result = invoke(root, "--rollback")
    assert result.returncode == 0 and "Already rolled back" in result.stdout, result

# A failed unmount leaves a potentially live filesystem under the staging
# directory. Neither a reported mount nor a failed inspection permits cleanup.
for inspection in ("echo /dev/loop1", "exit 2"):
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        disk = setup(root, ["first"])
        (root / "usr/bin/umount").write_text("#!/bin/sh\n: >/tmp/busy\nexit 1\n")
        (root / "usr/bin/findmnt").write_text(
            '#!/bin/sh\nif test -f /tmp/busy; then ' + inspection +
            '; else test "$1 $2" = "--mountpoint /srv/ssd"; fi\n'
        )
        result = invoke(root)
        assert result.returncode != 0 and "preparation retained at" in result.stderr, result
        staged, = (root / "srv/ssd").glob(".vmnook-prepare-*")
        assert (staged / "guest-first/.lifecycle/enroll-root/usr/local/bin/dsh-run").exists()
        assert (root / "srv/ssd/vms/first/rootfs.ext4").read_bytes() == disk
        assert not (root / "srv/ssd/.vmnook-upgrade").exists()


with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    setup(root, ["fixture", "legacy"])
    (root / "srv/ssd/vms/legacy/.lifecycle").rmdir()
    managed = root / "srv/ssd/vms/fixture"
    original = legacy_disk("fixture")
    (managed / "rootfs.ext4").write_bytes(original)
    settings = {
        "vms": {
            "fixture": {"ssh": {
                "user": "fixture",
                "identity": "/etc/vm-lifecycle/ssh/fixture",
                "known_hosts": "/etc/vm-lifecycle/ssh/known_hosts",
            }},
        },
    }
    protected = {
        "etc/vm-lifecycle.json": json.dumps(settings).encode(),
        "etc/vm-lifecycle/ssh/fixture": b"synthetic private key\n",
        "etc/vm-lifecycle/ssh/fixture.pub": b"synthetic public key\n",
        "etc/vm-lifecycle/ssh/known_hosts": b"synthetic host key\n",
        "etc/vm-lifecycle/policy/fixture.json": b'{"digest":"fixture","key_epoch":7}\n',
        "srv/ssd/vms/fixture/.lifecycle/enrollment.json": b'{"state":"complete","version":2}\n',
        "srv/ssd/vms/fixture/.lifecycle/ssh-admin.keys": b"synthetic admin key\n",
        "srv/ssd/vms/fixture/.lifecycle/ssh-shell": b"synthetic shell private key\n",
        "srv/ssd/vms/fixture/.lifecycle/ssh-shell.pub": b"synthetic shell public key\n",
    }
    before = {path: inode_bytes(put(root, path, body, 0o600)) for path, body in protected.items()}
    proxy_path = "/etc/vmnook-model-proxy.json"
    put(root, proxy_path.lstrip("/"), json.dumps({
        "listen": "127.0.0.1:18443",
        "log": "/var/log/vmnook-model-proxy/metadata.jsonl",
        "vms": {"fixture": {"token_sha256": "a" * 64, "source_ip": "127.0.0.1"}},
        "routes": {"fixture": {
            "path": "/v1/models", "method": "GET",
            "upstream": "http://127.0.0.1:9999/v1/models",
            "headers": {"Authorization": "Bearer synthetic-test-token"}, "auth": "bearer",
        }},
    }).encode(), 0o600)
    proxy_name = "vmnook-model-proxy.service"
    proxy_body = (legacy / proxy_name).read_bytes().replace(
        b"@LIBEXEC@", b"/usr/local/libexec"
    ).replace(b"@CONFIG@", proxy_path.encode())
    proxy_unit = put(root, f"etc/systemd/system/{proxy_name}", proxy_body)
    firewall_name = "vmnook-model-proxy-firewall.service"
    firewall_body = (legacy / firewall_name).read_bytes()
    firewall_unit = put(root, f"etc/systemd/system/{firewall_name}", firewall_body)
    put(root, f"etc/systemd/system/{proxy_name}.d/10-firewall.conf", (
        f"# Managed by install-model-proxy.py\n[Unit]\n"
        f"After={firewall_name}\nRequires={firewall_name}\n"
    ).encode())
    firewall_unit.write_bytes(firewall_body + b"# local changes\n")
    result = invoke(root, "--dry-run")
    assert result.returncode == 3 and "Unrecognized model proxy firewall unit" in result.stderr, result
    firewall_unit.write_bytes(firewall_body)
    result = invoke(root, "--dry-run")
    assert result.returncode == 0 and "fixture: enrolled" in result.stdout, result
    assert not (root / "srv/ssd/vms/legacy/.lifecycle").exists()
    result = invoke(root)
    assert result.returncode == 0 and "Upgrade applied" in result.stdout, result
    assert b"ExecStart=/usr/local/bin/vmnook host model-proxy --config " in proxy_unit.read_bytes()
    assert b"ExecStart=/usr/local/bin/vmnook host model-proxy-firewall add" in firewall_unit.read_bytes()
    with tarfile.open(managed / "rootfs.ext4") as archive:
        for alias in ("harness-lifecycle-access", "start-harness-web", "check-harness-activity"):
            assert archive.extractfile(f"./usr/local/bin/{alias}").read() == native
        assert archive.extractfile("./home/fixture/.ssh/authorized_keys").read() == b"synthetic pinned guest keys\n"
    assert before == {path: inode_bytes(root / path) for path in protected}
    inventory = root / "srv/ssd/.vmnook-upgrade/inventory"
    for index, (path, mode) in enumerate(json.loads((inventory / "files.json").read_bytes())):
        assert mode == 0o600
        assert (inventory / str(index)).read_bytes() == protected.pop(path.lstrip("/"))
    assert not protected
    result = invoke(root, "--rollback")
    assert result.returncode == 0 and "Upgrade rolled back" in result.stdout, result
    assert proxy_unit.read_bytes() == proxy_body and firewall_unit.read_bytes() == firewall_body
    assert original == (managed / "rootfs.ext4").read_bytes()
    assert before == {path: inode_bytes(root / path) for path in before}

print("Legacy upgrade refusal, interruptions, idempotent retry, guest ELF, managed key preservation and rollback pass")

with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    name = "historical"
    disk = setup(root, [name])
    vm = root / "srv/ssd/vms" / name
    metadata = put(vm, "vm.json", json.dumps({
        "name": name, "slot": 3, "tap": "tap3", "guest": "172.16.0.14",
        "gateway": "172.16.0.13", "mac": "06:00:ac:10:00:0e",
        "extra": "keep",
    }).encode(), 0o600)
    fixture = legacy.parent / "reference/network-legacy-test.txt"
    network = put(vm, "network.sh", fixture.read_bytes(), 0o700)
    registry = put(vm, ".lifecycle/registry.json", json.dumps({
        "phase": "running", "process": ["previous-boot", 421, "51"],
        "snapshot": None, "request": None,
    }).encode(), 0o600)
    put(root, "proc/sys/kernel/random/boot_id", b"current-boot\n")
    unit = put(root, f"etc/systemd/system/firecracker-{name}.service", (
        f"[Unit]\nDescription={name} Firecracker VM\n"
        f"Requires=firecracker-network-{name}.service\nAfter=firecracker-network-{name}.service\n\n"
        f"[Service]\nType=simple\nWorkingDirectory=/srv/ssd/vms/{name}\n"
        f"RuntimeDirectory=firecracker-{name}\nRuntimeDirectoryMode=0700\n"
        f"ExecStart=/usr/local/bin/firecracker-gicv2-test --api-sock "
        f"/run/firecracker-{name}/api.sock --config-file /srv/ssd/vms/{name}/firecracker.json\n"
        "Restart=no\nStandardInput=null\nStandardOutput=journal\nStandardError=journal\n"
    ).encode())
    dropin = put(root, f"etc/systemd/system/firecracker-{name}.service.d/90-{name}.conf", (
        f"[Service]\nExecStart=\nExecStart=/usr/bin/python3 /usr/local/libexec/"
        f"harness-{name}/vm-lifecycle.py --config /etc/harness-{name}/controller.json launch {name}\n"
    ).encode())
    nas_manual = put(root, "etc/systemd/system/backup-to-synology.service",
                     (legacy / "backup-to-synology.service").read_bytes())
    nas_timer = put(root, "etc/systemd/system/backup-to-synology.timer",
                    (legacy / "backup-to-synology.timer").read_bytes()
                    .replace(b"Unit=backup-to-synology-timer.service\n", b""))
    nas_job = root / "etc/systemd/system/backup-to-synology-timer.service"
    files = [metadata, network, registry, unit, dropin, vm / "rootfs.ext4", nas_manual, nas_timer]
    baseline = [inode_bytes(item) for item in files]
    result = invoke(root, "--dry-run")
    assert result.returncode == 3 and "unrecognized network.sh" in result.stdout, result
    result = invoke(root, "--dry-run", "--adopt-test", name)
    assert result.returncode == 0, result
    assert baseline == [inode_bytes(item) for item in files]
    result = invoke(root, "--adopt-test", name)
    assert result.returncode == 0, result
    assert json.loads(metadata.read_bytes()) == {
        **json.loads(baseline[0][3]), "class": "test", "egress": [],
    }
    assert json.loads(network.read_bytes())["uplink"] == "eth0"
    assert json.loads(registry.read_bytes())["phase"] == "stopped"
    assert dropin.read_text() == "[Service]\n"
    assert "Unit=backup-to-synology-timer.service" in nas_timer.read_text()
    assert "--origin timer" in nas_job.read_text()
    assert invoke(root, "--rollback").returncode == 0
    assert not nas_job.exists()
    assert [item[3] for item in baseline] == [item.read_bytes() for item in files]
    assert (vm / "rootfs.ext4").read_bytes() == disk
    print("Explicit test adoption, preserved slot, and exact rollback verified")
