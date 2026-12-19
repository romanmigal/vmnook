"""Compare the release ELF with synthetic reference fixtures in chroot.

Run as root inside a disposable Linux container. The empty root contains only
the binary during the startup smoke. A fake external systemctl is added for
the inventory fixture so the test cannot contact a host service manager.
"""
import fcntl
import hashlib
import json
import os
import stat
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

release = Path(sys.argv[1])
fixtures = Path(__file__).parent / "fixtures" / "reference"
with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    installed = root / "usr/local/bin/vmnook"
    installed.parent.mkdir(parents=True)
    shutil.copyfile(release, installed)
    installed.chmod(0o755)
    assert installed.read_bytes() == release.read_bytes()

    def compare(case):
        result = subprocess.run(
            ["chroot", str(root), "/usr/local/bin/vmnook", *case["argv"]],
            capture_output=True, text=True,
        )
        assert (result.returncode, result.stdout, result.stderr) == (
            case["code"], case["stdout"], case["stderr"],
        ), (case["argv"], result)

    for case in json.loads((fixtures / "cli.json").read_text()):
        if case["argv"] == ["help"] or case["root"]:
            compare(case)

    for absolute, value in json.loads((fixtures / "disk.json").read_text()).items():
        target = root / absolute.removeprefix("/")
        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        target.write_text(json.dumps(value))
        target.chmod(0o600)
    (root / "tmp").mkdir()
    (root / "dev").mkdir()
    os.mknod(root / "dev/null", stat.S_IFCHR | 0o666, os.makedev(1, 3))
    # Synthetic implementations of external tools. No VMNook logic lives here.
    shell = root / "bin/busybox"
    shell.parent.mkdir()
    shutil.copy("/bin/busybox.static", shell)
    tools = {
        "/usr/bin/systemctl": """if [ "$1" = is-active ]; then
    printf 'active\\n'
elif [ "$1" = show ] && [ "$2" = --property=LoadState ]; then
    printf 'LoadState=loaded\\nActiveState=inactive\\nSubState=dead\\nMainPID=0\\n'
elif [ "$1" = show ] && [ "$2" = --property=MainPID,ActiveState ]; then
    printf 'MainPID=0\\nActiveState=inactive\\n'
elif [ "$1" = show ] && [ "$2" = --property=MainPID ]; then
    printf '42\\n'
elif [ "${1#--root=}" != "$1" ]; then
    test "$2" = enable
    printf '%s\\n' "$3" > /guest-enabled
else
    printf 'ActiveState=inactive\\n'
fi""",
        "/usr/bin/mountpoint": "exit 0",
        "/usr/bin/findmnt": 'test "$1" = --mountpoint && test "$2" = /srv/ssd',
        "/usr/bin/getent": "test \"$1 $2\" = 'passwd storage' && printf 'storage:x:1234:2345::/nonexistent:/bin/false\\n'",
        "/usr/bin/ss": "printf 'LISTEN 0 128 0.0.0.0:2049 0.0.0.0:*\\n'",
        "/usr/sbin/exportfs": "exit 0",
        "/usr/sbin/ip": """printf 'ip %s\\n' "$*" >> /tmp/network-commands
if [ "$1 $2" = 'link show' ]; then exit 1; fi""",
        "/usr/sbin/sysctl": """printf 'sysctl %s\\n' "$*" >> /tmp/network-commands""",
        "/usr/sbin/iptables": """printf 'iptables %s\\n' "$*" >> /tmp/network-commands
case "$3" in
    -C|-nL) exit 1 ;;
    -t) if [ "$5" = -C ] || [ -f /tmp/fail-nat ]; then exit 1; fi ;;
esac""",
        "/usr/sbin/ip6tables": """printf 'ip6tables %s\\n' "$*" >> /tmp/network-commands
if [ "$3" = -C ]; then exit 1; fi""",
        "/usr/bin/journalctl": """if [ "$6" = vmnook ]; then
    printf '%s\\n' '{"__REALTIME_TIMESTAMP":"4102444800000000","MESSAGE":"{\"event\":\"lifecycle.enroll\",\"environment\":\"pending\",\"actor\":\"operator\",\"outcome\":\"ok\"}"}'
fi""",
    }
    for absolute, operation in tools.items():
        external = root / absolute.removeprefix("/")
        external.parent.mkdir(parents=True, exist_ok=True)
        external.write_text(f"#!/bin/busybox sh\n{operation}\n")
        external.chmod(0o755)
    (root / "srv/ssd/storage").mkdir()
    for case in json.loads((fixtures / "disk-cli.json").read_text()):
        compare(case)

    member = root / "srv/ssd/vms/nfs-fixture"
    member.mkdir()
    (member / "vm.json").write_text(json.dumps({
        "name": "nfs-fixture", "class": "member", "slot": 1, "guest": "172.16.0.6",
    }))
    for folder in ("nfs-fixture", "exchange", "pending"):
        (root / "srv/ssd/storage" / folder).mkdir()
    export_output = root / "tmp/exportfs-output"
    export_tool = root / "usr/sbin/exportfs"
    previous_tool = export_tool.read_text()
    export_tool.write_text(
        '#!/bin/busybox sh\ntest "$1" = -v && exec /bin/busybox cat /tmp/exportfs-output\n'
    )
    options = "sync,wdelay,hide,anonuid=1234,anongid=2345,sec=sys,rw,root_squash,all_squash"
    exports = (f"/srv/ssd/storage/nfs-fixture\n\t\t172.16.0.6/32({options})\n"
               f"/srv/ssd/storage/exchange\t172.16.0.6/32({options})\n"
               "/srv/ssd/unrelated safe\t172.16.0.6/32(sync,ro,root_squash)\n")
    for listing, expected in (
        (exports, None),
        (exports + "/srv/ssd/storage/pending\t<world>(rw,no_root_squash)\n", "expected a single IPv4 client"),
        (exports + "/srv/ssd\t<world>(rw)\n", "parent export of private VM storage"),
        (exports.replace("root_squash", "no_root_squash", 1), "unexpected option no_root_squash"),
        (exports.replace("anonuid=1234", "anonuid=1", 1), "expected exactly one anonuid=1234"),
        (exports.replace("hide", "no_subtree_check", 1), "export requires subtree_check"),
    ):
        export_output.write_text(listing)
        result = subprocess.run(
            ["chroot", str(root), "/usr/local/bin/vmnook", "health", "--nfs", "--json"],
            capture_output=True, text=True,
        )
        report = json.loads(result.stdout)
        check = next(check for check in report["checks"] if check["check"] == "nfs-exports")
        assert result.returncode == (0 if expected is None else 3), result
        assert report["ok"] is check["ok"] is (expected is None), report
        if expected is not None:
            assert expected in check["detail"], report

    print("NFS health rejects unsafe exports and reports expected exports via CLI")
    export_tool.write_text(previous_tool)
    shutil.rmtree(member)
    for folder in ("nfs-fixture", "exchange", "pending"):
        (root / "srv/ssd/storage" / folder).rmdir()
    export_output.unlink()

    backup = root / "srv/ssd/backups/sample/20260101T120000Z-000001"
    backup.mkdir(parents=True)
    shutil.copyfile(fixtures / "backup-manifest.json", backup / "manifest.json")
    compare({
        "argv": ["backup", "list", "sample"], "code": 0, "stderr": "",
        "stdout": "ID                       TIME                 NAME           PIN\n"
                  "20260101T120000Z-000001  2026-01-01 12:00:00  sample-backup  yes\n",
    })
    compare({
        "argv": ["backup", "status", "missing", "--from", "/no-backup"], "code": 3,
        "stderr": "", "stdout": "missing: backup store unavailable: missing\n"
                                "store: /no-backup (external, unavailable)\n",
    })

    manifest = backup / "manifest.json"
    baseline = json.loads(manifest.read_text())
    for alias in ("vm//vm.json", "vm/./vm.json", "vm/vm.json/"):
        malformed = dict(baseline, metadata={**baseline["metadata"], alias: baseline["metadata"]["vm/vm.json"]})
        manifest.write_text(json.dumps(malformed))
        compare({
            "argv": ["backup", "pin", "sample", backup.name], "code": 3, "stdout": "",
            "stderr": f"Invalid metadata path in backup manifest: {alias}; run vmnook backup list sample\n",
        })
    manifest.write_text(json.dumps(baseline))
    inode = manifest.stat().st_ino
    generation = backup.name
    compare({
        "argv": ["backup", "pin", "sample", generation], "code": 0, "stderr": "",
        "stdout": f"sample: generation {generation} already pinned\n",
    })
    assert inode == manifest.stat().st_ino
    with (backup.parent / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with subprocess.Popen(
            ["chroot", str(root), "/usr/local/bin/vmnook", "backup", "unpin", "sample", generation],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as process:
            try:
                process.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                assert inode == manifest.stat().st_ino
            else:
                raise AssertionError("backup unpin bypassed the Python store lock")
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
            output, error = process.communicate(timeout=3)
            assert (process.returncode, output, error) == (0, f"sample: generation {generation} unpinned\n", "")
    expected = dict(baseline, pin=False)
    assert manifest.read_text() == json.dumps(expected, sort_keys=True)
    assert stat.S_IMODE(manifest.stat().st_mode) == 0o600
    assert inode != manifest.stat().st_ino


    archived = root / "srv/ssd/backups/clone/20260101T120000Z-000001"
    chunk = b"fixture-data" + bytes(12288 - 12)
    chunk_hash = hashlib.sha256(chunk).hexdigest()
    chunk_path = archived / "chunks" / chunk_hash
    chunk_path.parent.mkdir(parents=True)
    chunk_path.write_bytes(chunk)
    metadata_files = {
        "vm/vm.json": ('{"name":"clone","assignment_generation":"old","slot":7,"gateway":"172.16.0.29",'
                       '"egress":[{"type":"nfs","destination":"172.16.0.29","port":2049,"reason":"Shared folder"}]}'),
        "vm/firecracker.json": '{"drives":[{"drive_id":"rootfs","path_on_host":"/srv/ssd/vms/clone/rootfs.ext4"}]}',
        "vm/network.sh": "#!/usr/bin/python3\nraise RuntimeError('archive must stay inert')\n",
        "vm/.lifecycle/registry.json": '{"phase":"stopped"}\n',
        "systemd/firecracker-clone.service": "[Service]\nWorkingDirectory=/srv/ssd/vms/clone\n",
        "systemd/firecracker-network-clone.service": "[Service]\nWorkingDirectory=/srv/ssd/vms/clone\n",
    }
    backup_metadata = {}
    for relative, content in metadata_files.items():
        path = archived / "metadata" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        backup_metadata[relative] = {
            "sha256": hashlib.sha256(content.encode()).hexdigest(),
            "mode": 0o700 if relative == "vm/network.sh" else 0o600,
        }
    archive = {"schema": 2, "chunk_size": len(chunk), "size": len(chunk) * 2,
               "chunks": [chunk_hash, None], "name": "restore-test", "metadata": backup_metadata}
    (archived / "manifest.json").write_text(json.dumps(archive))
    scratch = ["backup", "restore", "clone", "--name", "restore-test", "--from", "/srv/ssd/backups"]
    compare({
        "argv": [*scratch, "--to", "/scratch/clone", "--scratch"], "code": 0, "stderr": "",
        "stdout": f"clone: restored {archived.name} to /scratch/clone\nmode: scratch (units not installed)\n",
    })
    restored = root / "scratch/clone"
    disk = restored / "rootfs.ext4"
    assert disk.read_bytes() == chunk + bytes(len(chunk))
    assert disk.stat().st_blocks * 512 < disk.stat().st_size
    metadata = json.loads((restored / "vm.json").read_text())
    assert metadata == {"name": "clone", "assignment_generation": None, "slot": None, "egress": []}
    assert (restored / "network.sh").read_text() == "#!/bin/sh\nexit 1\n"
    assert "/scratch/clone" in (restored / "units/firecracker-clone.service").read_text()
    assert not (root / "etc/systemd/system/firecracker-clone.service").exists()
    assert (archived / "metadata/vm/network.sh").read_text() == metadata_files["vm/network.sh"]

    # A matching checksum cannot make an inconsistent disk-only restore safe.
    for relative, damaged in (
        ("vm/.lifecycle/registry.json", '{"phase":"suspended","snapshot":"missing"}'),
        ("vm/.lifecycle/registry.json", '{"phase":"stopped","snapshot":"missing"}'),
        ("vm/firecracker.json", '[]'),
    ):
        source = archived / "metadata" / relative
        original = source.read_bytes()
        original_digest = backup_metadata[relative]["sha256"]
        source.write_text(damaged)
        backup_metadata[relative]["sha256"] = hashlib.sha256(damaged.encode()).hexdigest()
        (archived / "manifest.json").write_text(json.dumps(archive))
        compare({
            "argv": [*scratch, "--to", "/broken/clone", "--scratch"], "code": 1, "stdout": "",
            "stderr": f"Missing or corrupt backup metadata: {relative}\n",
        })
        assert not list((root / "broken").iterdir())
        source.write_bytes(original)
        backup_metadata[relative]["sha256"] = original_digest
    (archived / "manifest.json").write_text(json.dumps(archive))

    chunk_path.write_bytes(b"X" + chunk[1:])
    compare({
        "argv": [*scratch, "--to", "/corrupt/clone", "--scratch"], "code": 1, "stdout": "",
        "stderr": f"Backup chunk checksum mismatch: /srv/ssd/backups/clone/{archived.name}/chunks/{chunk_hash}\n",
    })
    assert not list((root / "corrupt").iterdir())

    expected_error = "Gateway user store is missing or invalid; recover users.yaml\n"
    users = root / "etc/harness-gateway/users.yaml"
    users.parent.mkdir(parents=True, exist_ok=True)
    users.unlink(missing_ok=True)
    compare({"argv": ["access", "list"], "code": 3, "stdout": "", "stderr": expected_error})
    record = {"password_hash": f"pbkdf2-sha256$600000${'1' * 32}${'2' * 64}", "vms": ["sample"]}
    users.write_text(json.dumps({"zoe": record, "anna": record}))
    users.chmod(0o600)
    compare({
        "argv": ["access", "list", "--vm", "sample"], "code": 0, "stderr": "",
        "stdout": "USER  VM      GATEWAY\nzoe   sample  missing\nanna  sample  missing\n",
    })
    users.write_text('{"zoe":' + json.dumps(record) + ',"zoe":' + json.dumps(record) + '}')
    compare({"argv": ["access", "list"], "code": 3, "stdout": "", "stderr": expected_error})

    private = root / "srv/ssd/vms/fixture"
    private.mkdir(mode=0o700)
    for name in ("rootfs.ext4", "vm.json", "firecracker.json", "network.sh"):
        path = private / name
        path.touch()
        path.chmod(0o700 if name == "network.sh" else 0o600)
    checker = ["host", "check-vm-permissions", "fixture"]
    compare({"argv": checker, "code": 0, "stdout": "", "stderr": ""})
    (private / "vm.json").chmod(0o644)
    compare({
        "argv": checker, "code": 1, "stdout": "",
        "stderr": "/srv/ssd/vms/fixture/vm.json: expected regular file, uid 0, mode 0600; "
                  "actual regular file, uid 0, mode 0644\n",
    })

    (private / "vm.json").write_text('{"name":"fixture"}')
    (private / "vm.json").chmod(0o600)
    (private / "network.sh").write_text("#!/bin/sh\nexit 1\n")

    mounted = root / "guest"
    for folder in ("usr/local/bin", "opt/harness/bin", "etc/systemd/system"):
        (mounted / folder).mkdir(parents=True)
    (mounted / "etc/passwd").write_text("person:x:1000:1000::/home/person:/bin/bash\n")
    harness = mounted / "opt/harness/bin/dsh"
    harness.touch(mode=0o755)
    (root / "proc/self").mkdir(parents=True)
    os.link(installed, root / "proc/self/exe")
    installer = ["host", "install-harness-web", "/guest", "person"]
    compare({"argv": installer, "code": 0, "stdout": "", "stderr": ""})
    guest_binary = mounted / "usr/local/bin/vmnook"
    assert guest_binary.read_bytes() == release.read_bytes()
    for alias in ("start-harness-web", "check-harness-activity"):
        assert (guest_binary.parent / alias).samefile(guest_binary)
    unit = mounted / "etc/systemd/system/harness-web@.service"
    assert "ExecStart=/usr/local/bin/vmnook guest start-harness-web" in unit.read_text()
    assert "ExecStartPost=+/usr/local/bin/vmnook guest record-harness-pid %n" in unit.read_text()
    assert (root / "guest-enabled").read_text() == "harness-web@person.service\n"
    (root / "run").mkdir()
    compare({
        "argv": ["guest", "record-harness-pid", "harness-web@person.service"],
        "code": 0, "stdout": "", "stderr": "",
    })
    pidfile = root / "run/harness-web@person.service.pid"
    assert pidfile.read_text() == "42\n"
    assert stat.S_IMODE(pidfile.stat().st_mode) == 0o644
    compare({
        "argv": ["host", "install-harness-web", "/", "person"],
        "code": 1, "stdout": "", "stderr": "The guest root must be a separate mount\n",
    })

    proxy = root / "etc/vmnook-model-proxy.json"
    config = {
        "listen": "127.0.0.1:8080",
        "log": "/var/log/proxy.jsonl",
        "vms": {"sample": {"token_sha256": "a" * 64, "source_ip": "172.16.0.2"}},
        "routes": {"go": {
            "path": "/v1/chat/completions",
            "upstream": "http://127.0.0.1:8000",
            "auth": "bearer",
            "headers": {"Authorization": "Bearer synthetic"},
        }},
        "budget": {"monthly_usd": 20, "prices": {"test-model": {"input": 1, "output": 2}}},
        "models": {"default": "test-model", "allow": {"test-model": ["sample"]}},
    }
    proxy.write_text(json.dumps(config))
    proxy.chmod(0o600)
    checker = ["host", "model-proxy", "--config", "/etc/vmnook-model-proxy.json", "--check"]
    compare({
        "argv": checker, "code": 0, "stderr": "",
        "stdout": "config ok: listen=127.0.0.1:8080 vms=1 routes=1 tls=off\n",
    })
    compare({
        "argv": ["model", "policy", "--vm", "sample", "--json"], "code": 0, "stderr": "",
        "stdout": json.dumps({"allowed": ["test-model"], "default": "test-model", "vm": "sample"},
                             indent=2, sort_keys=True) + "\n",
    })
    budget = root / "var/log/budget.json"
    budget.parent.mkdir(parents=True)
    budget.write_text('{"period":"2026-01","limit_usd":20,"spent_usd":-1,"reserved_usd":0,'
                      '"held_usd":0,"requests":0,"warnings":0,"warning_sent":false}')
    budget.chmod(0o644)
    compare({
        "argv": checker, "code": 2, "stdout": "",
        "stderr": "model-proxy: budget state cannot be read safely\n",
    })
    budget.chmod(0o600)
    compare({
        "argv": checker, "code": 2, "stdout": "",
        "stderr": "model-proxy: budget state spent_usd is invalid\n",
    })
    proxy.chmod(0o644)
    compare({
        "argv": checker, "code": 2, "stdout": "",
        "stderr": "model-proxy: /etc/vmnook-model-proxy.json must not be readable by group or other\n",
    })

    source = root / "srv/ssd/vms/capture"
    source.mkdir(mode=0o700)
    disk = source / "rootfs.ext4"
    with disk.open("wb") as file:
        file.write(b"vmnook-backup")
        file.truncate(32 * 1024 * 1024)
    disk.chmod(0o600)
    for name, content, mode in (
        ("vm.json", '{"name":"capture"}', 0o600),
        ("firecracker.json", '{"drives":[{"drive_id":"rootfs"}]}', 0o600),
        ("network.sh", "#!/bin/sh\nexit 1\n", 0o700),
    ):
        (source / name).write_text(content)
        (source / name).chmod(mode)
    for unit in ("firecracker-capture.service", "firecracker-network-capture.service"):
        installed_units = root / "etc/systemd/system"
        installed_units.mkdir(parents=True, exist_ok=True)
        (installed_units / unit).write_text("[Service]\nWorkingDirectory=/srv/ssd/vms/capture\n")
    lifecycle = root / "etc/vm-lifecycle.json"
    previous_config = json.loads(lifecycle.read_text())
    previous_config["vms"]["capture"] = {}
    lifecycle.write_text(json.dumps(previous_config))
    cli = ["chroot", str(root), "/usr/local/bin/vmnook"]
    snapshot = [*cli, "backup", "create", "capture"]
    before = subprocess.run([*snapshot, "--name", "first", "--pin"], capture_output=True, text=True, check=True)
    wake = source / ".lifecycle/wake.lock"
    # A manual backup still commits even if a controller wants to start.
    with wake.open("a") as waiter:
        fcntl.flock(waiter, fcntl.LOCK_SH)
        after = subprocess.run(snapshot, capture_output=True, text=True, check=True)
    assert "pinned: yes" in before.stdout
    assert "created" in after.stdout
    store = root / "srv/ssd/backups/capture"
    first, second = sorted(path for path in store.iterdir() if path.is_dir())
    first_manifest = json.loads((first / "manifest.json").read_text())
    assert first_manifest["size"] == disk.stat().st_size
    assert first_manifest["pin"] is True
    assert first_manifest["chunks"][1] is None
    digest = first_manifest["chunks"][0]
    assert (first / "chunks" / digest).samefile(second / "chunks" / digest)
    assert (first / "metadata/vm/vm.json").samefile(second / "metadata/vm/vm.json")
    compare({
        "argv": ["host", "vm-disk-backup", "snapshot", "--stop-post", "capture", "/srv/ssd/backups"],
        "code": 0, "stdout": "skip: capture newest generation is younger than 24h\n", "stderr": "",
    })
    if len(sys.argv) > 2:
        import runpy
        reference = runpy.run_path(sys.argv[2])
        assert reference["validate_manifest"](first) == first_manifest
        assert reference["validate_manifest"](second)["chunks"] == first_manifest["chunks"]
        for rel, entry in first_manifest["metadata"].items():
            assert reference["file_hash"](first / "metadata" / rel) == entry["sha256"]
        assert reference["file_hash"](first / "chunks" / digest) == digest

    check_capture = [*cli, "backup", "status", "capture"]
    automatic = [*cli, "host", "vm-disk-backup", "snapshot", "--stop-post",
                 "capture", "/srv/ssd/backups"]

    def open_files(job):
        try:
            return {fd.resolve() for fd in Path(f"/proc/{job.pid}/fd").iterdir()}
        except FileNotFoundError:
            # A descriptor closed during enumeration. Retry the whole sample
            # so the lock assertions never rely on a partial set.
            return set()

    # A slow copy holds the store lock. Waiting for it must leave the VM free to wake.
    with (store / ".lock").open() as copying, (source / ".lifecycle/admission.lock").open() as gate:
        fcntl.flock(copying, fcntl.LOCK_EX)
        with subprocess.Popen(automatic, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as job:
            try:
                deadline = time.monotonic() + 5
                while store / ".lock" not in open_files(job):
                    assert job.poll() is None and time.monotonic() < deadline
                    time.sleep(0.01)
                fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                fcntl.flock(gate, fcntl.LOCK_UN)
                fcntl.flock(copying, fcntl.LOCK_UN)
            out, err = job.communicate(timeout=10)
            assert job.returncode == 0 and out.startswith("skip:"), (out, err)

    # A recent manifest is insufficient if the disk is incomplete.
    assert subprocess.run(check_capture, capture_output=True).returncode == 0
    (second / "chunks" / digest).rename(second / "missing-chunk")
    broken = subprocess.run(check_capture, capture_output=True, text=True)
    assert broken.returncode == 3 and "chunk" in broken.stdout, broken
    # Cancel a waiting start. The same hook must retry the missing backup.
    with wake.open() as waiter:
        fcntl.flock(waiter, fcntl.LOCK_SH)
        with subprocess.Popen(automatic, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as job:
            try:
                deadline = time.monotonic() + 5
                while True:
                    opened = open_files(job)
                    if wake in opened and opened.isdisjoint({store / ".lock", wake.with_name("admission.lock")}):
                        break
                    assert job.poll() is None and time.monotonic() < deadline
                    time.sleep(0.01)
                assert sorted(p for p in store.iterdir() if p.is_dir()) == [first, second]
            finally:
                fcntl.flock(waiter, fcntl.LOCK_UN)
            out, err = job.communicate(timeout=10)
            assert job.returncode == 0, (out, err)
    latest = root / out.strip().lstrip("/")
    assert (latest / "chunks" / digest).is_file(), (out, err)
    assert subprocess.run(check_capture, capture_output=True).returncode == 0

    # On a host with a corrected clock, never prune the backup just created.
    for day in range(1, 8):
        shutil.copytree(latest, store / f"209901{day:02d}T010101Z-000001", copy_function=os.link)
    assert subprocess.run(check_capture, capture_output=True).returncode == 3
    corrected = subprocess.run(automatic, check=True, capture_output=True, text=True)
    assert (root / corrected.stdout.strip().lstrip("/") / "manifest.json").is_file(), corrected
    manual = subprocess.run(snapshot, check=True, capture_output=True, text=True)
    assert (store / manual.stdout.split()[2] / "manifest.json").is_file(), manual
    assert first.is_dir() and latest.is_dir()

    suspended = root / "srv/ssd/vms/suspended"
    state_dir = suspended / ".lifecycle"
    state_dir.mkdir(parents=True, mode=0o700)
    suspended.chmod(0o700)
    (suspended / "vm.json").write_text('{"name":"suspended","class":"member","slot":null}')
    (suspended / "network.sh").write_text("#!/bin/sh\nexit 1\n")
    (suspended / "rootfs.ext4").write_bytes(b"synthetic-disk")
    (state_dir / "registry.json").write_text('{"phase":"suspended","snapshot":"snapshot-1"}')
    (state_dir / "registry.json").chmod(0o600)
    (state_dir / "snapshot-1").mkdir(mode=0o700)
    (state_dir / "snapshot-1/memory").write_bytes(b"synthetic-memory")
    records = {path: (path.read_bytes(), path.stat()) for path in suspended.rglob("*") if path.is_file()}
    result = subprocess.run(
        ["chroot", str(root), "/usr/local/bin/vmnook", "host", "install-vmnook-entry", "--upgrade", "--dry-run"],
        capture_output=True, text=True,
    )
    assert result.returncode == 3, result
    assert result.stderr == "Additional upgrade plan blocker: blocked: missing network.sh\n", result.stderr
    assert "suspended: unmanaged; blocked" in result.stdout, result.stdout
    assert "active snapshot; resume and stop with the existing controller before upgrading" in result.stdout, result.stdout
    assert "blocked: configured; blocked" in result.stdout, result.stdout
    assert "pending slot transaction; run vmnook slot reconcile 63" in result.stdout, result.stdout
    for path, (previous, info) in records.items():
        current = path.stat()
        assert path.read_bytes() == previous
        assert (current.st_ino, current.st_mtime_ns, current.st_ctime_ns) == (info.st_ino, info.st_mtime_ns, info.st_ctime_ns)

    network_fixture = root / "srv/ssd/vms/netfixture"
    network_fixture.mkdir(mode=0o700)
    network_data = {
        "name": "netfixture", "slot": 13, "class": "member", "tap": "tap13",
        "guest": "172.16.0.54", "gateway": "172.16.0.53", "mac": "06:00:ac:10:00:36",
    }
    entry = {"destination": network_data["gateway"], "port": 2049,
             "reason": "Shared folder", "type": "nfs"}
    (network_fixture / "vm.json").write_text(json.dumps(dict(network_data, egress=[entry])))
    (network_fixture / "firecracker.json").write_text(json.dumps({
        "network-interfaces": [{"iface_id": "net1", "host_dev_name": network_data["tap"],
                                "guest_mac": network_data["mac"]}],
    }))
    network_path = network_fixture / "network.sh"
    network_path.write_text(json.dumps(dict(network_data, schema=1, uplink="eth0")))
    network_path.chmod(0o700)
    net = ["chroot", str(root), "/usr/local/bin/vmnook", "host", "vm-lifecycle", "network", "netfixture"]
    trace = root / "tmp/network-commands"
    fault = root / "tmp/fail-nat"
    fault.touch()
    result = subprocess.run(net, capture_output=True, text=True)
    assert result.returncode == 1 and "could not set up guest NAT" in result.stderr, result
    commands = trace.read_text().splitlines()
    assert "iptables -w 5 -I FORWARD 3 -o tap13 -j FC_netfixture_FWD" in commands, commands
    assert not any("-D" in command and "guard" in command for command in commands), commands
    fault.unlink()
    trace.write_text("")
    result = subprocess.run(net, capture_output=True, text=True)
    assert result.returncode == 0 and result.stdout.startswith("Applied egress policy for netfixture (member):"), result
    commands = trace.read_text().splitlines()
    dns_refusal = ("iptables -w 5 -A FC_netfixture_FWD -i tap13 -s 172.16.0.54/32 "
                   "-p udp --dport 53 -j REJECT --reject-with icmp-port-unreachable")
    assert commands.index(dns_refusal) < commands.index("iptables -w 5 -A FC_netfixture_FWD -j DROP"), commands
    assert commands.index("iptables -w 5 -t nat -A POSTROUTING -s 172.16.0.54/32 -o eth0 -j MASQUERADE") < next(
        index for index, command in enumerate(commands)
        if command.startswith("iptables -w 5 -C INPUT") and "guard" in command
    ), commands
    trace.write_text("")
    network_path.write_text(json.dumps(dict(network_data, schema=1, uplink="eth0", tap="tap12")))
    result = subprocess.run(net, capture_output=True, text=True)
    assert result.returncode == 1 and "does not match network record" in result.stderr, result
    assert trace.read_text() == ""

    users.write_text("{}")
    (source / "vm.json").write_text('{"name":"capture","class":"service","egress":[]}')
    policy = root / "etc/vm-lifecycle/policy/capture.json"
    compare({"argv": ["policy", "init", "capture"], "code": 0, "stdout": "capture: policy initialized\n",
             "stderr": ""})
    first_policy = json.loads(policy.read_text())
    first_inode = policy.stat().st_ino
    payload = {"class": "service", "egress": [], "grants": [], "key_epoch": first_policy["key_epoch"]}
    assert first_policy["digest"] == hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    compare({
        "argv": ["policy", "init", "capture"], "code": 0,
        "stdout": "capture: policy already initialized (unchanged)\n", "stderr": "",
    })
    assert first_inode == policy.stat().st_ino
    compare({
        "argv": ["policy", "bump", "capture"], "code": 0,
        "stdout": "capture: policy bumped\nobsolete snapshots: none\n", "stderr": "",
    })
    assert json.loads(policy.read_text())["key_epoch"] != first_policy["key_epoch"]
    compare({"argv": ["policy", "check", "capture"], "code": 0, "stdout": "capture: policy matches\n", "stderr": ""})
    registry = source / ".lifecycle/registry.json"
    snapshot_id = "snapshot-" + "0" * 32
    snapshot = registry.parent / snapshot_id
    snapshot.mkdir(mode=0o700)
    memory = snapshot / "memory.bin"
    memory.write_bytes(b"fixture-memory")
    registry.write_text(json.dumps({"phase":"saving","snapshot":snapshot_id,"future_field":91}))
    compare({
        "argv": ["policy", "recover", "capture"], "code": 0,
        "stdout": f"capture: recovered to stopped\npreserved snapshots: {snapshot_id}\n", "stderr": "",
    })
    assert (registry.parent / "obsolete" / snapshot_id / memory.name).read_bytes() == b"fixture-memory"
    recovered = json.loads(registry.read_text())
    assert recovered["future_field"] == 91 and recovered["snapshot"] is None and recovered["phase"] == "stopped"

    old = root / "session-test/sessions/project with space/old"
    old.mkdir(parents=True)
    (old / "log").write_bytes(b"synthetic-session")
    os.utime(old / "log", (1, 1))
    os.utime(old, (1, 1))
    pruner = ["host", "prune-harness-sessions", "--root", "/session-test"]
    tally = "project with space/old: 17 bytes (age)\n1 sessions, 17 bytes\n"
    compare({"argv": [*pruner, "--dry-run"], "code": 0, "stdout": tally, "stderr": ""})
    archived = subprocess.run(
        ["chroot", str(root), "/usr/local/bin/vmnook", *pruner],
        capture_output=True, text=True, check=True,
    )
    manifest = archived.stdout.removeprefix(tally).removeprefix("Manifest: ").strip()
    assert manifest.startswith("/session-test/archive/") and not old.exists(), archived
    compare({
        "argv": [*pruner, "--restore", manifest], "code": 0,
        "stdout": f"Restored sessions from {manifest}\n", "stderr": "",
    })
    assert (old / "log").read_bytes() == b"synthetic-session"

    registry.write_text(json.dumps({"phase": "running"}))
    (registry.parent / "versions.json").write_text(json.dumps({"kernel": {"value": "6.12"}}))
    online = subprocess.run(
        ["chroot", str(root), "/usr/local/bin/vmnook", "versions", "capture"],
        capture_output=True, text=True, check=True,
    )
    assert "recorded: unknown (versions were not read)" in online.stdout, online
    assert "no .lifecycle/versions.json" not in online.stdout, online


print("Clean root startup, host reports, backup compatibility, guest installation, proxy validation and upgrade refusal fixtures pass")
