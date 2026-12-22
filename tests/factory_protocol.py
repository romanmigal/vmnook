"""Exercise the Linux release with real staged disk files and a password PTY."""
import base64
import errno
import fcntl
import gzip
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import pty
import select
import shutil
import socket
import socketserver
import ssl
import stat
import subprocess
import sys
import tempfile
import termios
import threading
import time

from gateway_protocol import check_gateway, contend_with_exclusive_lock, during_automatic_backup, expect_open

release = Path(sys.argv[1]).resolve()


def put(root, path, data, mode=0o644):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    target.chmod(mode)
    return target


def password_pty(args, first_prompt, password, code=0, repeat=True, secret=True):
    child, master = pty.fork()
    if child == 0:
        os.execvp(args[0], args)
    transcript = b""
    messages = [first_prompt, b"Repeat password: "] if repeat else [first_prompt]
    deadline = time.monotonic() + 90
    try:
        while select.select([master], [], [], max(0, deadline - time.monotonic()))[0]:
            try:
                block = os.read(master, 8192)
            except OSError as error:
                if error.errno == errno.EIO:
                    break
                raise
            if not block:
                break
            transcript += block
            if messages and messages[0] in transcript:
                messages.pop(0)
                os.write(master, password + b"\n")
        else:
            raise TimeoutError(transcript)
        _, status = os.waitpid(child, 0)
        child = 0
        assert os.waitstatus_to_exitcode(status) == code and not messages, transcript
        if secret:
            assert password not in transcript, transcript
        return transcript
    finally:
        os.close(master)
        if child:
            os.kill(child, 9)
            os.waitpid(child, 0)

def new_vm(root, name, slot, kind):
    args = ["chroot", str(root), "/usr/local/bin/vmnook", "host", "create-personal-vm",
            name, str(slot), "/template/template.ext4.gz", "--class", kind]
    transcript = password_pty(args, f"Password for {name} inside the new VM: ".encode(), b"fixture-password")
    assert b"The VM is stopped and not enabled" in transcript, transcript


with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    installed = put(root, "usr/local/bin/vmnook", release.read_bytes(), 0o755)
    (root / "proc/self").mkdir(parents=True)
    put(root, "proc/self/mountinfo", b"")
    put(root, "proc/sys/kernel/random/boot_id", b"fixture-boot\n")
    os.link(installed, root / "proc/self/exe")
    shell = put(root, "bin/busybox", Path("/bin/busybox.static").read_bytes(), 0o755)
    os.link(shell, root / "bin/cp")
    os.link(shell, root / "bin/mv")
    os.link(shell, root / "bin/test")
    (root / "tmp").mkdir()
    (root / "run").mkdir()
    (root / "dev").mkdir()
    os.mknod(root / "dev/null", stat.S_IFCHR | 0o666, os.makedev(1, 3))
    os.mknod(root / "dev/tty", stat.S_IFCHR | 0o666, os.makedev(5, 0))
    (root / "etc/systemd/system").mkdir(parents=True)
    (root / "guest/etc/systemd/system").mkdir(parents=True)
    (root / "guest/etc/ssh/sshd_config.d").mkdir(parents=True)
    (root / "guest/usr/local/bin").mkdir(parents=True)
    (root / "guest/dev").mkdir(parents=True)
    os.mknod(root / "guest/dev/null", stat.S_IFCHR | 0o666, os.makedev(1, 3))
    put(root, "guest/etc/hosts", b"127.0.0.1 localhost\n")
    put(root, "guest/etc/resolv.conf", b"nameserver 1.1.1.1\n")
    put(root, "guest/etc/fstab", b"")
    put(root, "guest/etc/passwd",
        b"root:x:0:0:root:/root:/bin/sh\nfixture:x:1001:1001:Fixture account:/home/fixture:/bin/sh\n")
    put(root, "guest/etc/group", b"root:x:0:\nadm:x:4:fixture\nfixture:x:1001:\n")
    put(root, "guest/opt/harness/bin/dsh", b"", 0o755)
    packages = "guest/opt/harness/lib/node_modules/@deepseek-ai"
    put(root, f"{packages}/dsh/package.json", b'{"version":"0.2.2-rc.5"}')
    for plugin in ("llm-deepseek", "llm-pi-ai"):
        put(root, f"{packages}/dsh-{plugin}/package.json", b"{}")
    key_prefix = b"\0\0\0\x0bssh-ed25519\0\0\0\x20"
    host_key = b"ssh-ed25519 " + base64.b64encode(key_prefix + bytes(32)) + b"\n"
    controller_key = b"ssh-ed25519 " + base64.b64encode(key_prefix + bytes([1]) * 32) + b"\n"
    put(root, "guest/etc/ssh/ssh_host_ed25519_key", host_key, 0o600)
    put(root, "guest/etc/ssh/ssh_host_ed25519_key.pub", host_key)
    put(root, "controller-payload", controller_key)
    shell_key = b"ssh-ed25519 " + base64.b64encode(key_prefix + bytes([2]) * 32) + b"\n"
    put(root, "shell-payload", shell_key)
    tools = {
        "usr/bin/mount": """set -e
case "$4" in
*/enroll-root)
    if [ -f /tmp/fail-enroll ]; then exit 1; fi
    vm=${3%/rootfs.ext4}
    vm=${vm##*/}
    for saved in /tmp/.creating-"$vm"-*; do
        /bin/cp -a "$saved/." "$4"
        exec /bin/busybox chmod 700 "$4"
    done ;;
*/mnt)
    test "$2" = loop,ro,noload,nosuid,nodev,noexec
    exec /bin/cp -a /template-guest/. "$4" ;;
*) exec /bin/cp -a /guest/. "$4" ;;
esac""",
        "usr/bin/umount": """set -e
case "$1" in /tmp/check-guest-template-*/mnt) exit 0 ;; esac
base=${1%/mount}
base=${base##*/}
if [ "$base" = enroll-root ]; then
    base=$(/bin/busybox mktemp -d /tmp/enrolled-XXXXXX)
    /bin/mv "$1"/* "$base/"
    test ! -f /tmp/fail-enroll-unmount
    exit
fi
/bin/busybox mkdir "/tmp/$base"
/bin/mv "$1"/* "/tmp/$base/"
""",
        "usr/bin/mountpoint": "exit 0",
        "usr/sbin/nft": """test "$*" = "-j list tables" && test ! -f /tmp/fail-nft || exit 1
echo '{"nftables":[]}'""",
        "usr/bin/findmnt": 'test "$1 $2" = "--mountpoint /srv/ssd" && test -f /tmp/ssd-mounted',
        "usr/bin/getent": """printf 'storage:x:2000:2000::/srv/ssd/storage:/usr/sbin/nologin\\n'""",
        "usr/bin/systemctl": """start_fixture_watcher() {
    if [ -f /tmp/fail-watcher-start ]; then
        /bin/busybox rm -f /tmp/active-vm-lifecycle.service
        /bin/busybox touch /tmp/failed-watcher
        exit 1
    fi
    /bin/busybox mkdir -p /proc/10
    /bin/busybox ln -sf /usr/local/bin/vmnook /proc/10/exe
    /bin/busybox touch /tmp/active-vm-lifecycle.service
}
if [ "$1" = daemon-reload ]; then
    printf '%s\\n' "$1" >> /tmp/factory-actions
elif [ "$1 $2 $3 $4" = "show -p LoadState --value" ]; then
    case "$5" in vmnook-internet-*.service) echo not-found ;; *) exit 1 ;; esac
elif [ "$1" = show ] && [ "$2" = --property=LoadState ]; then
    for unit do :; done
    block="/tmp/block-backup-$unit"
    if test -f "$block"; then
        : > "$block"
        while test -f "$block"; do /bin/busybox sleep 0.01; done
    fi
    fragment="/etc/systemd/system/$unit"
    if [ -f "$fragment" ]; then
        printf 'LoadState=loaded\nFragmentPath=%s\n' "$fragment"
    else
        printf 'LoadState=not-found\nFragmentPath=\n'
    fi
    printf 'ActiveState=inactive\nSubState=dead\nMainPID=0\nDropInPaths=\n'
elif [ "$1" = show ] && [ "$2" = --property=ActiveState ]; then
    if [ -f "/tmp/active-$3" ]; then
        printf 'ActiveState=active\\n'
    else
        printf 'ActiveState=inactive\\n'
    fi
elif [ "$1" = show ] && [ "$2" = --property=MainPID,ActiveState ]; then
    if test -f /tmp/count-shows; then echo "$3" >> /tmp/count-shows; fi
    /bin/busybox mkdir -p "/proc/$PPID"
    printf '1 (controller) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 42\\n' > "/proc/$PPID/stat"
    if [ -f "/tmp/active-$3" ]; then
        printf 'MainPID=9\\nActiveState=active\\n'
    else
        printf 'MainPID=0\\nActiveState=inactive\\n'
    fi
elif [ "$1" = show ] && [ "$2" = --property=ActiveState,MainPID,FragmentPath,ExecStart,Type ]; then
    test "$3" = vm-lifecycle.service || exit 1
    fragment=/etc/systemd/system/vm-lifecycle.service
    printf 'FragmentPath=%s\\n' "$fragment"
    /bin/busybox grep -E '^(Type|ExecStart)=' "$fragment"
    if [ -f /tmp/active-vm-lifecycle.service ]; then
        printf 'ActiveState=active\\nMainPID=10\\n'
    elif [ -f /tmp/failed-watcher ]; then
        printf 'ActiveState=failed\\nMainPID=0\\n'
    else
        printf 'ActiveState=inactive\\nMainPID=0\\n'
    fi
elif [ "$1" = show ] && [ "$2" = --property=FragmentPath,ExecStart ]; then
    test "$3" = harness-gateway@detached.service || exit 1
    printf 'FragmentPath=/etc/systemd/system/harness-gateway@.service\\n'
    /bin/busybox cat /tmp/pinned-gateway-command
elif [ "$1" = show ] && { [ "$2" = --property=ExecStart ] || [ "$2" = --property=ExecStop ]; }; then
    if [ "$3" = vm-lifecycle.service ] || [ "${3#vmnook-model-proxy}" != "$3" ] || [ "${3#backup-to-synology}" != "$3" ]; then
        /bin/busybox grep "^${2#--property=}=" "/etc/systemd/system/$3"
    else
        case "$3" in
        harness-gateway@*)
            vm=$(/bin/busybox echo "$3" | /bin/busybox sed 's/^harness-gateway@//;s/[.]service$//')
            /bin/busybox grep '^ExecStart=' /etc/systemd/system/harness-gateway@.service |
                /bin/busybox sed "s/%i/$vm/g" ;;
        *) /bin/busybox tail -n 1 "/etc/systemd/system/$3.d/90-vmnook.conf" ;;
        esac
    fi
elif [ "$1" = stop ]; then
    printf '%s\\n' "$*" >> /tmp/factory-actions
    case "$2" in firecracker-*) printf 'stop\\n' >> /tmp/stop-order ;; esac
    case "$2" in
    harness-gateway@*)
        pid="/tmp/pid-$2"
        if [ -f "$pid" ]; then
            kill "$(/bin/busybox cat "$pid")" || true
            /bin/busybox rm -f "$pid"
        fi
        exit 0 ;;
    esac
    if test -f /tmp/fail-stop-after-save; then exit 1; fi
    /bin/busybox rm -f "/tmp/active-$2"
    /bin/busybox rm -f /proc/9/stat
elif [ "$1" = start ]; then
    if [ "$2" = vm-lifecycle.service ]; then
        printf '%s\\n' "$*" >> /tmp/factory-actions
        start_fixture_watcher
        exit
    fi
    if [ "$2" = firecracker-proxy-guest.service ] && [ -f /tmp/fail-proxy-guest-start ]; then exit 1; fi
    /bin/busybox touch "/tmp/active-$2"
    /bin/busybox mkdir -p /proc/9
    printf '9 (firecracker) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 99\\n' > /proc/9/stat
elif [ "$1" = restart ]; then
    printf '%s\\n' "$*" >> /tmp/factory-actions
    block="/tmp/fail-restart-$2"
    if test -f "$block"; then
        echo restarting > "$block"
        while test -f "$block"; do /bin/busybox sleep 0.02; done
        echo "simulated restart failure" >&2
        exit 1
    fi
    if [ "$2" = vm-lifecycle.service ]; then start_fixture_watcher; fi
elif [ "$1" = reset-failed ] && [ "$2" = vm-lifecycle.service ]; then
    printf '%s\\n' "$*" >> /tmp/factory-actions
    /bin/busybox rm -f /tmp/failed-watcher
elif [ "$1" = is-active ]; then
    if [ "$2" = vm-lifecycle.service ]; then
        if [ -f /tmp/active-vm-lifecycle.service ]; then printf 'active\\n'; exit 0; fi
        printf 'inactive\\n'
        exit 3
    fi
    if [ "$2" = --quiet ] && [ "$3" = rsyslog ]; then exit 0; fi
    if [ "$2" = --quiet ]; then test -f "/tmp/pid-$3"; exit $?; fi
    if [ "${2#vmnook-model-proxy}" != "$2" ]; then printf 'active\n'; exit 0; fi
    printf 'inactive\\n'
    exit 3
elif [ "$1" = is-enabled ]; then
    if [ "$2" = --quiet ]; then shift; fi
    if test -f "/tmp/enabled-$2"; then
        printf 'enabled\\n'
    else
        printf 'disabled\\n'
        exit 1
    fi
elif [ "$1" = enable ]; then
    printf '%s\\n' "$*" >> /tmp/factory-actions
    case "$2 $3" in
    '--now vm-lifecycle.service')
        test ! -f /tmp/watcher-died-after-enable || exit 0
        test -f /tmp/active-vm-lifecycle.service || start_fixture_watcher ;;
    '--now harness-gateway@'*)
        vm=$(/bin/busybox echo "$3" | /bin/busybox sed 's/^harness-gateway@//;s/[.]service$//')
        if [ -f /tmp/fail-gateway-enable ]; then
            /bin/cp "/etc/harness-gateway/$vm.setup" /tmp/interrupted-gateway.setup
            exit 1
        fi
        [ -f "/tmp/pid-$3" ] && exit 0
        /bin/busybox setsid /usr/local/bin/vmnook host harness-gateway "$vm" --config "/etc/harness-gateway/$vm.json" </dev/null >/tmp/gateway-logs 2>&1 &
        printf '%s\\n' "$!" > "/tmp/pid-$3"
        /bin/busybox touch "/tmp/enabled-$3" ;;
    esac
elif [ "$1" = disable ]; then
    if [ -f /tmp/missing-units ] && [ ! -f "/etc/systemd/system/$2" ]; then
        printf 'Failed to disable unit: Unit file %s does not exist.\\n' "$2" >&2
        exit 1
    fi
    /bin/busybox rm -f "/tmp/enabled-$2"
    case "$2" in
    firecracker-network-*) test ! -f /tmp/fail-destroy ;;
    *) exit 0 ;;
    esac
else
    /bin/test "$2" = enable
fi""",
        "usr/sbin/rsyslogd": """test "$1" = -N1 || exit 1
if [ "$2" = -f ]; then test -f "$3"; exit $?; fi
test ! -f /tmp/fail-rsyslog-full-config""",
        "usr/bin/ssh-keygen": """case "$1" in
-q) case "$9" in */.lifecycle/*) key=/shell-payload ;; *) key=/controller-payload ;; esac
    /bin/cp "$key" "$9" && /bin/cp "$key" "$9.pub" ;;
-y) /bin/busybox cat "$5" ;;
-F) /bin/busybox awk -v alias="$2" '$1 == alias { print; found=1 } END { exit !found }' "$4" ;;
-l) test "$2" = -f && test -f "$3" ;;
*) exit 7 ;;
esac""",
        "usr/bin/ssh": """for operation do :; done
case "$*" in
    *'/.lifecycle/ssh-shell '*)
        printf '%s\\0' "$@" > /tmp/shell-args
        if test -f /tmp/block-shell; then
            /bin/busybox touch /tmp/pre-auth
            while test -f /tmp/block-shell; do /bin/busybox sleep 0.02; done
        fi
        if test -f /tmp/fail-shell; then
            echo 'SSH connection failed' >&2
            exit "$(/bin/busybox cat /tmp/fail-shell)"
        fi
        HOME=/guest-home exec /bin/busybox sh -c "$operation" ;;
esac
case "$operation" in
probe) printf 'probe\\n' >> /tmp/stop-order
       while test -f /tmp/block-probe; do /bin/busybox sleep 0.02; done
       if test -f /tmp/busy-probe; then printf '{"result":"busy","sessions":1}\\n'; exit 1; fi
       if test -f /tmp/unknown-probe; then exit 2; fi
       printf '{"result":"idle","sessions":0}\\n' ;;
ready) if test -f /tmp/delay-ready; then
           /bin/busybox rm /tmp/delay-ready
           exit 1
       fi
       exit 0 ;;
idle-guard) if test -f /tmp/guard-busy; then exit 1; fi
            printf 'guard\\n' >> /tmp/stop-order
            printf 'ready\\n'
            /bin/busybox cat >/dev/null ;;
flush) printf 'flush\\n' >> /tmp/stop-order
       if test -f /tmp/slow-flush; then exec /bin/busybox sleep 90; fi
       while test -f /tmp/block-flush; do /bin/busybox sleep 0.02; done
       if test -f /tmp/fail-flush; then exit 64; fi
       if test -f /tmp/flush-destination; then
           printf 'flushed-guest-write' | /bin/busybox dd conv=notrunc bs=1 seek=512 \\
               of="$(/bin/busybox cat /tmp/flush-destination)" 2>/dev/null || exit 1
       fi ;;
web-cookie) if test -f /tmp/gateway-cookie-unready; then exit 2; fi
            if test -f /tmp/block-cookie; then
                : > /tmp/cookie-entered
                while test -f /tmp/block-cookie; do /bin/busybox sleep 0.02; done
            fi
            if test -f /tmp/gateway-next-guest; then printf 'guest-fixture=renewed\n'
            else printf 'guest-fixture=trusted\n'; fi ;;
web-tunnel) if test -f /tmp/gateway-tunnel-unready; then exit 64; fi
            exec /bin/busybox nc 127.0.0.1 "$(/bin/busybox cat /tmp/gateway-upstream-port)" ;;
rpc|web-rpc|web-terminal-rpc) if [ "$operation" = web-terminal-rpc ] && test -f /tmp/legacy-web-helper; then exit 64; fi
     if test -f /tmp/rpc-not-sent; then
       printf 'Harness access failed: TimeoutError\\n' >&2
       exit 69
     fi
     /bin/busybox cat >> /tmp/rpc-deliveries
     printf '\\n' >> /tmp/rpc-deliveries
     if test -f /tmp/rpc-drop-create-reply; then
       printf 'fixture-created-session\\n' >> /tmp/rpc-created-sessions
       printf 'Harness access failed: CalledProcessError\\n' >&2
       exit 2
     fi
     if test -f /tmp/uncertain-rpc; then printf '{}\\n503\\n'; else printf '{"fixture":true}\\n200\\n'; fi ;;
*) exit 7 ;;
esac""",
        "usr/sbin/ip": """case "$1 $2" in
'route show') printf 'default via 192.0.2.1 dev eth0\\n' ;;
'-j -4')
    if [ "$3" = address ]; then
        printf '[{"ifname":"eth0","addr_info":[{"scope":"global","local":"127.0.0.1"}]}]\\n'
    else
        printf '[{"dev":"eth0"}]\\n'
    fi ;;
'-j link') printf '[]\\n' ;;
'-4 route') test "$3" = get && printf '%s via 192.0.2.1 dev eth0\\n' "$4" ;;
'link show') test -f "/tmp/live-$3" ;;
*) exit 7 ;;
esac""",
        "usr/sbin/tune2fs": """printf '%s\\n' "$*" >> /tmp/factory-actions""",
        "usr/sbin/exportfs": """case "$1" in
-ra) test ! -f /tmp/fail-exports ;;
-v) /bin/busybox awk '!/^#/ && NF { print $1; print "\\t\\t" $2 }' /etc/exports ;;
*) exit 7 ;;
esac""",
        "usr/sbin/iptables": """printf 'iptables %s\\n' "$*" >> /tmp/factory-actions
case "$*" in
*'18443 ! -i tap+ -j DROP')
    case "$3" in
    -C) test -f /tmp/proxy-firewall-drop ;;
    -I) /bin/busybox touch /tmp/proxy-firewall-drop ;;
    -D) /bin/busybox rm -f /tmp/proxy-firewall-drop ;;
    esac ;;
*'18443 -i tap+ -j ACCEPT'|*'18443 ! -s 172.16.0.0/16 -j DROP') exit 1 ;;
esac""",
        "usr/sbin/ip6tables": """printf 'ip6tables %s\\n' "$*" >> /tmp/factory-actions""",
        "usr/sbin/conntrack": """printf 'conntrack %s\\n' "$*" >> /tmp/factory-actions""",
        "usr/sbin/losetup": """test "$1" = -j || exit 1
if [ -f /tmp/enroll-disk-busy ]; then printf '/dev/loop9\\n'; fi""",
        "usr/sbin/chpasswd": """set -e
if [ "$1" = --help ]; then
    printf '%s\\n' '-P, --prefix PREFIX_DIR'
    exit 0
fi
/bin/test "$1 $3 $4" = "-P -c YESCRYPT"
IFS= read -r line
/bin/test "$line" = 'detached:fixture-console-password'
printf 'detached:$y$fixture:1:0:99999:7:::\\n' > "$2/etc/shadow"
""",
        "usr/sbin/chroot": """case "$2" in
/usr/sbin/groupadd)
    guest=$1
    shift 2
    group=
    while test "$#" -gt 0; do
        case "$1" in
        -*) exit 2 ;;
        *) group=$1; shift ;;
        esac
    done
    test -n "$group" || exit 2
    if /bin/busybox grep -q "^$group:" "$guest/etc/group"; then
        printf 'groupadd: group %s already exists\\n' "$group" >&2
        exit 9
    fi
    gid=$(/bin/busybox awk -F: 'BEGIN { m = 1000 } $3 >= m { m = $3 + 1 } END { print m }' "$guest/etc/group")
    printf '%s:x:%s:\\n' "$group" "$gid" >> "$guest/etc/group" ;;
/usr/sbin/useradd)
    guest=$1
    shift 2
    group=
    while test "$#" -gt 0; do
        case "$1" in
        -g) group=$2; shift 2 ;;
        -m) shift ;;
        -s) shift 2 ;;
        *) user=$1; shift ;;
        esac
    done
    if test -z "$group"; then
        if /bin/busybox grep -q "^$user:" "$guest/etc/group"; then
            printf 'useradd: group %s exists - if you want to add this user to that group, use -g.\\n' "$user" >&2
            exit 1
        fi
        group=$user
        printf '%s:x:1000:\\n' "$group" >> "$guest/etc/group"
    fi
    gid=$(/bin/busybox awk -F: -v group="$group" '$1 == group { print $3; found = 1 } END { exit !found }' "$guest/etc/group") || exit 9
    printf '%s:x:1000:%s::/home/%s:/bin/bash\\n' "$user" "$gid" "$user" >> "$guest/etc/passwd"
    /bin/busybox mkdir -p "$guest/home/$user"
    /bin/busybox chown "1000:$gid" "$guest/home/$user" ;;
/usr/sbin/chpasswd) IFS= read -r line && /bin/test "${line#*:}" = fixture-password ;;
/usr/bin/passwd) /bin/test "$3" = -l ;;
/usr/bin/ssh-keygen) printf 'ssh-keygen for %s\\n' "$1" >> /tmp/factory-actions ;;
*) exit 7 ;;
esac""",
    }
    for name, script in tools.items():
        put(root, name, f"#!/bin/busybox sh\n{script}\n".encode(), 0o755)
    put(root, "usr/local/bin/firecracker-gicv2-test", b"", 0o755)
    template = root / "template"
    template.mkdir()
    with gzip.open(template / "template.ext4.gz", "wb", compresslevel=1) as image:
        image.write(b"fixture" + bytes((1 << 20) - 7))
        zeros = bytes(16 << 20)
        for _ in range(255):
            image.write(zeros)
        image.write(zeros[:15 << 20])
    put(root, "template/vmlinux", b"kernel")
    put(root, "template/versions.txt", b"fixture")
    put(root, "template/template.json",
        json.dumps({"disk_size_bytes": 4 << 30, "sparse_copy_bytes": 4096}).encode())
    sums = []
    for path in sorted(template.iterdir()):
        with path.open("rb") as file:
            sums.append(f"{hashlib.file_digest(file, 'sha256').hexdigest()}  {path.name}\n")
    put(root, "template/SHA256SUMS", "".join(sums).encode())

    common = ["chroot", str(root), "/usr/local/bin/vmnook", "host", "create-personal-vm"]
    image_path = "/template/template.ext4.gz"
    (template / "vmlinux").write_bytes(b"tampered")
    denied = subprocess.run([*common, "broken", "31", image_path], capture_output=True, text=True)
    assert denied.returncode == 3 and denied.stderr == "SHA256 mismatch: vmlinux\n", denied
    assert not (root / "srv").exists()
    (template / "vmlinux").write_bytes(b"kernel")

    new_vm(root, "memberone", 31, "member")
    new_vm(root, "testtwo", 32, "test")
    actions = (root / "tmp/factory-actions").read_text().splitlines()
    assert sum(line.startswith("-U random ") for line in actions) == 2, actions
    assert sum(line.startswith("ssh-keygen for ") for line in actions) == 2, actions
    assert actions.count("daemon-reload") == 2, actions
    guests = next((root / "tmp").glob(".creating-memberone-*")), next((root / "tmp").glob(".creating-testtwo-*"))
    for name, slot, kind, guest in zip(("memberone", "testtwo"), (31, 32), ("member", "test"), guests):
        vm = root / "srv/ssd/vms" / name
        disk = (vm / "rootfs.ext4").stat()
        assert disk.st_size == 4 << 30 and disk.st_blocks * 512 < 1 << 20, disk
        with (vm / "rootfs.ext4").open("rb") as file:
            assert file.read(7) == b"fixture"
        metadata = json.loads((vm / "vm.json").read_text())
        record = json.loads((vm / "network.sh").read_text())
        assert (metadata["slot"], metadata["class"], record["uplink"]) == (slot, kind, "eth0")
        assert bool(metadata["egress"]) == (kind == "member")
        assert (guest / "etc/hostname").read_text() == f"fc-{name}\n"
        assert (guest / "usr/local/bin/vmnook").read_bytes() == release.read_bytes()
        binary = guest / "usr/local/bin/vmnook"
        for alias in ("dsh-run", "fcnet-setup.sh", "guest-default-route"):
            assert (binary.parent / alias).samefile(binary), alias
        guest_units = guest / "etc/systemd/system"
        for unit, command in (("fcnet", "fcnet-setup"), ("guest-default-route", "guest-default-route")):
            assert f"ExecStart=/usr/local/bin/vmnook guest {command}\n" in (
                guest_units / f"{unit}.service"
            ).read_text()
        assert bool((guest / "etc/fstab").read_text()) == (kind == "member")
        units = root / "etc/systemd/system"
        assert "/usr/local/bin/vmnook host vmnook-console serve" in (units / f"firecracker-{name}.service").read_text()
        assert f"ExecStart=/usr/local/bin/vmnook host vm-lifecycle network {name}" in (
            units / f"firecracker-network-{name}.service"
        ).read_text()
        subprocess.run(["chroot", str(root), "/usr/local/bin/vmnook", "host",
                        "check-vm-permissions", name], check=True)

    denied = subprocess.run([*common, "testthree", "32", image_path], capture_output=True, text=True)
    assert denied.returncode == 3 and denied.stderr == "Slot 32 already belongs to testtwo\n", denied

    public = common[:3]
    template_guest = root / "template-guest"
    for folder in ("etc/systemd/system", "usr/local/bin", "mnt/storage", "mnt/exchange"):
        (template_guest / folder).mkdir(parents=True, exist_ok=True)
    for name in ("vmnook", "dsh-run", "fcnet-setup.sh", "guest-default-route"):
        shutil.copy2(guests[0] / "usr/local/bin" / name, template_guest / "usr/local/bin" / name)
    for name in ("fcnet.service", "guest-default-route.service"):
        shutil.copy2(guests[0] / "etc/systemd/system" / name, template_guest / "etc/systemd/system" / name)
    put(template_guest, "etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n")
    put(template_guest, "etc/machine-id", b"")
    put(template_guest, "etc/hostname", b"localhost\n")
    check = [*public, "host", "check-guest-template", "/template", "--no-profile"]
    result = subprocess.run(check, capture_output=True, text=True, timeout=90)
    assert (result.returncode, result.stdout, result.stderr) == (0, "Template OK\n", ""), result
    put(template_guest, "etc/ssh/known_hosts", b"fixture")
    put(template_guest, "etc/hosts", b"127.0.0.2 source-vm\n")
    put(template_guest, "var/log/fixture", b"fixture-private-marker")
    result = subprocess.run(
        [*check, "--source", "source-vm", "--marker", "fixture-private-marker"],
        capture_output=True, text=True, timeout=90,
    )
    assert result.returncode == 1 and not result.stderr, result
    for finding in ("Forbidden file: /etc/ssh/known_hosts", "Source name remains in /etc/hosts: source-vm",
                    "Marker found in /var/log/fixture"):
        assert finding in result.stdout, result
    extra = put(root, "template/unsigned", b"extra")
    result = subprocess.run(check, capture_output=True, text=True, timeout=20)
    assert result.returncode == 3 and "does not list exactly all template files" in result.stderr, result
    extra.unlink()

    request = [*public, "create", "detached", "--class", "service", "--template", image_path, "--label", "Recruiting team"]
    (root / "tmp/fail-enroll").touch()
    result = subprocess.run(request, capture_output=True, text=True, timeout=90)
    assert result.returncode == 1 and "Disk preserved. Retry with sudo vmnook enroll detached" in result.stderr, result
    vm = root / "srv/ssd/vms/detached"
    assert json.loads((vm / "vm.json").read_text())["slot"] is None
    disk = vm / "rootfs.ext4"
    before = disk.stat()
    record = vm / ".lifecycle/enrollment.json"
    assert json.loads(record.read_text()) == {
        "schema": 1, "state": "pending", "steps": ["validate"], "step": "guest", "reason": "guest_failed",
    }, record.read_text()
    (root / "tmp/fail-enroll").unlink()
    result = subprocess.run([*public, "enroll", "detached"], capture_output=True, text=True, timeout=40)
    assert (result.returncode, result.stdout, result.stderr) == (0, "detached: enrollment complete\n", ""), result
    assert (before.st_ino, before.st_size) == (disk.stat().st_ino, disk.stat().st_size)
    assert json.loads(record.read_text())["steps"] == ["validate", "guest", "known_hosts", "host_config", "policy", "verify"]
    assert json.loads(record.read_text())["inputs"]["helper_version"] == 2
    assert (root / "etc/vm-lifecycle/known_hosts").read_bytes() == b"vmnook-detached " + host_key
    guest = next((root / "tmp").glob("enrolled-*"))
    assert (guest / "etc/resolv.conf").read_bytes() == b"nameserver 127.0.0.1\n"
    assert b":/usr/local/bin/harness-lifecycle-access\n" in (guest / "etc/passwd").read_bytes()
    assert (guest / "usr/local/bin/harness-lifecycle-access").read_bytes() == release.read_bytes()
    binary = guest / "usr/local/bin/vmnook"
    for alias in ("harness-lifecycle-access", "start-harness-web", "check-harness-activity"):
        assert (binary.parent / alias).samefile(binary), alias
    assert (guest / "etc/ssh/harness-lifecycle.keys").read_bytes() == b'restrict,command="vmnook-controller" ' + controller_key

    shell_path = vm / ".lifecycle/ssh-shell"
    assert stat.S_IMODE(shell_path.stat().st_mode) == 0o600
    assert (guest / "etc/ssh/harness-admin.keys").read_bytes() == b'restrict,command="vmnook-admin-shell" ' + shell_key

    def run(*args, **kwargs):
        return subprocess.run([*public, *args], capture_output=True, text=True, timeout=40, **kwargs)

    def listed(name):
        return next(v for v in json.loads(run("list", "--json").stdout) if v["name"] == name)

    assert listed("detached")["label"] == "Recruiting team"
    assert run("label", "set", "detached", "Rémunération").returncode == 0
    assert "Rémunération" in run("list").stdout
    assert run("label", "clear", "detached").returncode == 0
    assert listed("detached")["label"] is None
    assert "label" not in json.loads((vm / "vm.json").read_text())

    def wait_for(predicate):
        deadline = time.monotonic() + 5
        while not predicate():
            assert time.monotonic() < deadline
            time.sleep(0.02)

    [guest_disk] = (root / "tmp").glob(".creating-detached-*")
    put(guest_disk, "etc/shadow", b"detached:!:1:0:99999:7:::\n", 0o600)
    state = put(vm, ".lifecycle/registry.json", b'{"phase":"suspended","snapshot":"active"}', 0o600)
    blocked = run("sh", "detached", "true")
    assert blocked.returncode == 3 and "start the VM first" in blocked.stderr, blocked
    blocked = run("guest-password", "set", "detached")
    assert blocked.returncode == 3 and "retire its active snapshot" in blocked.stderr, blocked
    state.write_text('{"phase":"stopped"}')
    mounts = set((root / "tmp").glob("enrolled-*"))
    enrolled = record.read_bytes()
    result = password_pty([*public, "guest-password", "set", "detached"],
                          b"Console password for detached: ", b"fixture-console-password")
    assert b"detached: guest console password set" in result, result
    [changed] = set((root / "tmp").glob("enrolled-*")) - mounts
    assert (changed / "etc/shadow").read_bytes().startswith(b"detached:$y$")
    assert record.read_bytes() == enrolled

    owner_key = put(root, "owner.pub", b"ssh-ed25519 " + base64.b64encode(
        b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))) + b" fixture owner\n")
    result = run("ssh", "authorize", "detached", "--key", "/controller-payload")
    assert result.returncode == 3 and "controller key must stay restricted" in result.stderr, result
    # Authorizing a key re-enrolls the VM. Preserve pre-upgrade idle settings.
    config = root / "etc/vm-lifecycle.json"
    initial = config.read_bytes()
    legacy = json.loads(initial)
    legacy["vms"]["detached"].update(idle_seconds=900, probe_interval_seconds=120)
    config.write_text(json.dumps(legacy))
    result = run("ssh", "authorize", "detached", "--key", "/owner.pub")
    assert result.returncode == 0 and "SSH key authorize complete" in result.stdout, result
    assert json.loads(config.read_text()) == legacy
    config.write_bytes(initial)
    owner_keys = vm / ".lifecycle/ssh-admin.keys"
    assert owner_keys.read_bytes() == owner_key.read_bytes().removesuffix(b" fixture owner\n") + b"\n"
    result = run("ssh", "revoke", "detached", "--key", "/owner.pub")
    assert result.returncode == 0 and owner_keys.read_bytes() == b"", result

    account_path = root / "etc/harness-gateway/users.yaml"
    policy_path = root / "etc/vm-lifecycle/policy/detached.json"
    result = run("access", "grant", "fixture", "--vm", "detached")
    assert result.returncode == 3 and "Use an interactive terminal" in result.stderr, result
    gateway = put(root, "etc/harness-gateway/detached.json", b'{"origin":"https://vm.example:8443"}', 0o600)
    password = b"fixture-Gateway-password"
    start_epoch = json.loads(policy_path.read_text())["key_epoch"]
    transcript = password_pty([*public, "access", "grant", "fixture", "--vm", "detached"], b"Gateway password: ", password)
    assert b"fixture: access granted to detached" in transcript, transcript
    assert stat.S_IMODE(account_path.stat().st_mode) == 0o600

    # Even without a policy file, a new disk must never inherit an old login.
    saved_store = account_path.read_bytes()
    accounts = json.loads(saved_store)
    accounts["former"] = dict(accounts["fixture"], vms=["reused"])
    account_path.write_text(json.dumps(accounts))
    for args in (["create", "reused", "--template", image_path],
                 ["host", "create-personal-vm", "reused", "33", image_path]):
        result = run(*args)
        assert result.returncode == 3 and "remaining Gateway access" in result.stderr, result
        assert not (root / "srv/ssd/vms/reused").exists()
        assert not policy_path.with_name("reused.json").exists()
        assert json.loads(account_path.read_bytes()) == accounts
    account_path.write_bytes(saved_store)

    def account_hash(password):
        account = json.loads(account_path.read_text())["fixture"]
        method, iterations, salt, digest = account["password_hash"].split("$")
        assert (method, iterations, account["vms"]) == ("pbkdf2-sha256", "600000", ["detached"])
        assert hashlib.pbkdf2_hmac("sha256", password, bytes.fromhex(salt), 600_000).hex() == digest
        return account["password_hash"]

    first_hash = account_hash(password)
    granted_policy = policy_path.read_bytes()
    assert json.loads(granted_policy)["key_epoch"] != start_epoch
    assert run("policy", "check", "detached").returncode == 0
    transcript = password_pty([*public, "access", "reset-password", "fixture"], b"Gateway password: ", b"new-fixture-Password")
    assert b"fixture: password reset" in transcript, transcript
    assert account_hash(b"new-fixture-Password") != first_hash
    assert policy_path.read_bytes() == granted_policy
    result = run("access", "revoke", "fixture")
    assert result.returncode == 0 and result.stdout.endswith("detached: policy updated\n"), result
    assert json.loads(account_path.read_text()) == {}
    assert run("policy", "check", "detached").returncode == 0
    gateway.unlink()
    result = run("host", "install-vmnook-entry", "--dry-run")
    assert result.returncode == 1 and "SSD is not mounted" in result.stderr, result
    (root / "tmp/ssd-mounted").touch()
    boot_enabled = root / "tmp/enabled-firecracker-detached.service"
    boot_enabled.touch()
    watcher = root / "etc/systemd/system/vm-lifecycle.service"
    result = run("host", "install-vmnook-entry", "--dry-run")
    assert result.returncode == 0 and "disable firecracker-detached.service" in result.stdout, result
    assert "enable vmnook-gateway-portal.service" in result.stdout, result
    assert not watcher.exists() and boot_enabled.exists()
    dead_watcher = root / "tmp/watcher-died-after-enable"
    dead_watcher.touch()
    result = run("host", "install-vmnook-entry")
    assert result.returncode == 1 and "is-active vm-lifecycle.service failed: inactive" in result.stderr, result
    dead_watcher.unlink()
    result = run("host", "install-vmnook-entry")
    assert result.returncode == 0 and watcher.is_file() and not boot_enabled.exists(), result
    portal = root / "etc/systemd/system/vmnook-gateway-portal.service"
    assert "ExecStart=/usr/local/bin/vmnook host harness-portal --config-dir /etc/harness-gateway" in portal.read_text()
    inode = watcher.stat().st_ino
    assert "ExecStart=/usr/local/bin/vmnook host vm-lifecycle --config /etc/vm-lifecycle.json watch" in watcher.read_text()
    result = run("host", "install-vmnook-entry")
    assert result.returncode == 0 and watcher.stat().st_ino == inode and "Install " not in result.stdout, result

    update = ("host", "install-vmnook-entry", "--preserve-gateway-state")
    pinned_gateway = put(root, "etc/harness-gateway/detached.json", b"{}", 0o600)
    pinned_command = put(root, "tmp/pinned-gateway-command", b"ExecStart=/staged/vmnook host harness-gateway detached\n")
    actions_before = (root / "tmp/factory-actions").read_bytes()
    result = run(*update)
    assert result.returncode == 1 and "harness-gateway@detached.service overrides" in result.stderr, result
    assert (root / "tmp/factory-actions").read_bytes() == actions_before
    pinned_gateway.unlink()
    pinned_command.unlink()

    watcher_exe = root / "proc/10/exe"
    retry = root / "etc/vmnook/package/units/vm-lifecycle.service.refresh"
    boot_enabled.touch()
    watcher_exe.unlink()
    watcher_exe.write_bytes(b"previous executable")
    result = run(*update)
    assert result.returncode == 0 and "restart vm-lifecycle.service" in result.stdout, result
    assert "disable firecracker-detached.service" in result.stdout and not boot_enabled.exists(), result
    assert watcher_exe.readlink() == Path("/usr/local/bin/vmnook") and not retry.exists()
    result = run(*update)
    assert result.returncode == 0 and "restart vm-lifecycle.service" not in result.stdout, result

    watcher_exe.unlink()
    watcher_exe.write_bytes(b"previous executable")
    failed_watcher = root / "tmp/fail-watcher-start"
    failed_watcher.touch()
    result = run(*update)
    assert result.returncode == 1 and "restart vm-lifecycle.service failed" in result.stderr, result
    assert retry.is_file()
    failed_watcher.unlink()
    result = run(*update)
    assert result.returncode == 0 and "reset-failed vm-lifecycle.service" in result.stdout, result
    assert "systemctl start vm-lifecycle.service" in result.stdout and not retry.exists(), result
    assert watcher_exe.readlink() == Path("/usr/local/bin/vmnook")
    retry.parent.rmdir()
    retry.parent.parent.rmdir()
    if "VMNOOK_TEST_UNITS" in os.environ:
        target = Path(os.environ["VMNOOK_TEST_UNITS"])
        shutil.copytree(root / "etc/systemd/system", target, dirs_exist_ok=True)

    metadata_file = vm / "vm.json"
    failure = root / "tmp/fail-exports"
    failure.touch()
    result = run("slot", "assign", "30", "detached")
    assert result.returncode == 1 and "exportfs -ra failed" in result.stderr, result
    transaction = json.loads(metadata_file.read_text())["slot_transaction"]
    assert transaction["uplink"] == "eth0" and transaction["action"] == "assign", transaction
    result = run("slot", "status", "30", "--json")
    assert json.loads(result.stdout)[0]["state"] == "blocked", result
    failure.unlink()
    result = run("slot", "reconcile", "30", env={**os.environ, "UPLINK": "eth9"})
    assert (result.returncode, result.stdout, result.stderr) == (0, "detached: network reconcile complete\n", ""), result
    assert json.loads((vm / "network.sh").read_text())["uplink"] == "eth0"
    assert json.loads(metadata_file.read_text())["assignment_generation"]
    exports = (root / "etc/exports").read_text()
    assert "/srv/ssd/storage/memberone 172.16.0.126/32" in exports and "detached" not in exports
    assert "testtwo" not in exports
    result = run("slot", "release", "detached")
    assert result.returncode == 0, result
    assert json.loads(metadata_file.read_text())["slot"] is None
    assert not json.loads((vm / "firecracker.json").read_text())["network-interfaces"]
    assert "conntrack --delete -f ipv4 --reply-dst 172.16.0.122" in (root / "tmp/factory-actions").read_text()
    result = run("host", "export-storage-nfs", "--refresh", "memberone")
    assert result.returncode == 0, result
    before_exports = (root / "etc/exports").read_bytes()
    lock = root / "srv/ssd/vms/.provision.lock"
    with lock.open() as gate:
        fcntl.flock(gate, fcntl.LOCK_EX)
        with expect_open(lock):
            waiting = subprocess.Popen([*public, "host", "refresh-installed-storage"],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert waiting.poll() is None
    stdout, stderr = waiting.communicate(timeout=10)
    assert waiting.returncode == 0, (stdout, stderr)
    refresh = ("host", "export-storage-nfs", "--refresh")
    result = run(*refresh, env={**os.environ, "MEMBERS": "memberone"})
    assert result.returncode == 0 and (root / "etc/exports").read_bytes() == before_exports, result
    for members in (None, "", "   "):
        env = dict(os.environ)
        env.pop("MEMBERS", None)
        if members is not None:
            env["MEMBERS"] = members
        result = run(*refresh, env=env)
        assert result.returncode == 1 and "MEMBERS" in result.stderr, result
        assert (root / "etc/exports").read_bytes() == before_exports
    result = run("host", "export-storage-nfs", "--refresh", "memberone", "memberone")
    assert result.returncode == 1 and "share a guest address" in result.stderr, result
    assert (root / "etc/exports").read_bytes() == before_exports
    result = run("host", "setup-ssd", env={**os.environ, "DEV": "/dev/null"})
    assert result.returncode == 1 and "no block device /dev/null" in result.stderr, result
    result = run("host", "build-guest-template", "/srv/ssd/vms")
    assert result.returncode == 1 and "Output already exists" in result.stderr, result
    assert run("enroll", "testtwo").returncode == 0
    assert run("slot", "release", "testtwo").returncode == 0
    with subprocess.Popen([*public, "slot", "assign", "30", "detached"], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as one, subprocess.Popen(
        [*public, "slot", "assign", "30", "testtwo"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as two:
        outputs = [one.communicate(timeout=40), two.communicate(timeout=40)]
        assert sorted((one.returncode, two.returncode)) == [0, 3], outputs
        assert any("Release the current assignment and choose a free network slot" in err for _, err in outputs), outputs

    assigned = json.loads(run("slot", "status", "30", "--json").stdout)[0]["vm"]
    assigned_vm = root / "srv/ssd/vms" / assigned
    gateway_policy = root / "etc/vm-lifecycle/policy" / f"{assigned}.json"
    # Revocation reports the policy change, even when the VM is offline.
    result = run("internet", "grant", assigned, "--all")
    assert result.returncode == 0 and f"{assigned}: all (inactive)" in result.stdout, result
    failure = root / "tmp/fail-nft"
    failure.touch()
    result = run("internet", "revoke", assigned)
    assert result.returncode != 0 and "Could not inspect internet firewall" in result.stderr, result
    assert not result.stdout and "internet" in json.loads((assigned_vm / "vm.json").read_text())
    failure.unlink()
    result = run("internet", "revoke", assigned)
    assert (result.returncode, result.stdout, result.stderr) == (
        0, f"{assigned}: Internet access disabled.\n", ""
    ), result
    assert "internet" not in json.loads((assigned_vm / "vm.json").read_text())
    baseline = gateway_policy.read_bytes()
    result = run("internet", "revoke", assigned)
    assert (result.returncode, result.stdout, result.stderr) == (
        0, f"{assigned}: Internet access already disabled.\n", ""
    ), result
    assert gateway_policy.read_bytes() == baseline
    result = run("internet", "status", assigned)
    assert result.stdout == f"{assigned}: baseline (inactive)\n  The VM is not running\n", result
    assert json.loads(run("internet", "status", assigned, "--json").stdout) == {
        "name": assigned, "mode": "baseline", "names": [], "state": "inactive", "reason": "The VM is not running"
    }
    pending = put(assigned_vm, ".lifecycle/internet-change.json",
                  json.dumps({"after": json.loads((assigned_vm / "vm.json").read_text())}).encode(), 0o600)
    blocked = json.loads(run("internet", "status", assigned, "--json").stdout)
    assert blocked["state"] == "blocked" and "incomplete" in blocked["reason"], blocked
    pending.unlink()

    epoch_before_model = json.loads(gateway_policy.read_text())["key_epoch"]
    model = ["model", "set", assigned, "--provider", "deepseek"]
    invalid = run(*model, "--allow-ip", "127.0.0.1")
    assert invalid.returncode == 3 and "expects a public unicast IPv4 address" in invalid.stderr, invalid
    unsupported = run(*model, "--model", "unsafe", "--allow-ip", "8.8.8.8")
    assert unsupported.returncode == 3 and "Unsupported model for deepseek" in unsupported.stderr, unsupported
    mounts = set((root / "tmp").glob("enrolled-*"))
    key_text = b"fixture-unprinted-model-key"
    transcript = password_pty([*public, *model, "--allow-ip", "8.8.8.8", "--allow-ip", "8.8.8.8"],
                              b"API key for deepseek: ", key_text, repeat=False)
    assert b"Harness web will use deepseek/deepseek-flash" in transcript, transcript
    [changed_guest] = set((root / "tmp").glob("enrolled-*")) - mounts
    vm_home = changed_guest / "home" / assigned
    provider_key = vm_home / ".config/dsh/api-key"
    assert provider_key.read_bytes() == key_text
    assert (provider_key.stat().st_uid, stat.S_IMODE(provider_key.stat().st_mode)) == (1000, 0o600)
    profile = (vm_home / ".dsh/profiles/web/cordis.patch.yml").read_text()
    assert "provider: deepseek-official" in profile and "model: deepseek-flash" in profile
    assert (changed_guest / "etc/hosts").read_text().count("8.8.8.8\tapi.deepseek.com") == 1
    egress = json.loads((assigned_vm / "vm.json").read_text())["egress"]
    assert sum(entry["destination"] == "8.8.8.8" and entry["port"] == 443 for entry in egress) == 1
    assert json.loads(gateway_policy.read_text())["key_epoch"] != epoch_before_model
    assert run("policy", "check", assigned).returncode == 0

    gateway_dir = root / "etc/harness-gateway"
    assigned_config = gateway_dir / f"{assigned}.json"
    before_policy = gateway_policy.read_bytes()
    before_accounts = account_path.read_bytes()
    lifecycle_path = root / "etc/vm-lifecycle.json"
    before_lifecycle = lifecycle_path.read_bytes()
    pending_path = assigned_config.with_suffix(".setup")
    cert, key = gateway_dir / "host.crt", gateway_dir / "host.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-out", cert, "-keyout", key], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cert.chmod(0o644)
    key.chmod(0o600)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        origin = f"https://localhost:{reservation.getsockname()[1]}"
    setup = ["gateway", "setup", assigned, "--user", "fixture", "--listen", "127.0.0.1", "--port", "443"]
    for port_option in (("--port", "8440"), ("--origin", "https://localhost:8440")):
        reserved = run(*setup[:-2], *port_option)
        assert reserved.returncode == 3 and "Port 8440 is reserved" in reserved.stderr, reserved
        assert not assigned_config.exists() and not pending_path.exists()
    invalid_tls = run(*setup, "--certificate", "/etc/harness-gateway/host.crt")
    assert invalid_tls.returncode == 3 and "Specify both --certificate and --key" in invalid_tls.stderr, invalid_tls
    failure = root / "tmp/fail-gateway-enable"
    lifecycle_path.write_text(json.dumps({**json.loads(before_lifecycle),
                                          "gateway_defaults": {"terminal": False, "tool_approvals": False}}))
    try:
        failure.touch()
        transcript = password_pty([*public, *setup], b"Gateway password: ", password, code=1)
        assert b"systemctl enable --now" in transcript and not assigned_config.exists(), transcript
        assert gateway_policy.read_bytes() == before_policy
        assert json.loads(account_path.read_bytes()) == json.loads(before_accounts)
        assert not pending_path.exists()
    finally:
        failure.unlink()
        lifecycle_path.write_bytes(before_lifecycle)

    unit = f"harness-gateway@{assigned}.service"
    # Replay the saved setup plan from before rollback, with the original host defaults restored.
    interrupted = (root / "tmp/interrupted-gateway.setup").read_bytes()
    put(root, pending_path.relative_to(root), interrupted, 0o600)
    planned = json.loads(interrupted)["config"]
    assert planned["origin"] == "https://127.0.0.1", planned
    assert "terminal_user" not in planned and planned["approval_user"] is None, planned
    try:
        result = run(*setup[:-2], "--origin", "https://127.0.0.1:443")
        assert result.returncode == 0 and not pending_path.exists(), result
        assert json.loads(assigned_config.read_bytes()) == planned
        # A browser omits the default port in both Host and Origin.
        conn = http.client.HTTPSConnection("127.0.0.1", context=ssl.create_default_context(cafile=str(cert)), timeout=10)
        try:
            conn.request("POST", "/login", b"username=fixture&password=" + password,
                         {"Origin": "https://127.0.0.1", "Content-Type": "application/x-www-form-urlencoded"})
            reply = conn.getresponse()
            assert reply.status == 303 and reply.getheader("Set-Cookie"), reply.status
        finally:
            conn.close()
        ident = assigned_config.stat().st_ino
        result = run(*setup)
        assert result.returncode == 0 and assigned_config.stat().st_ino == ident, result
    finally:
        subprocess.run([*public[:-1], "/usr/bin/systemctl", "stop", unit], check=True)
        subprocess.run([*public[:-1], "/usr/bin/systemctl", "disable", unit], check=True)
    assigned_config.unlink()
    account_path.write_bytes(before_accounts)
    gateway_policy.write_bytes(before_policy)

    # Explicitly link an existing login. A failed enable and a resumed
    # transaction must preserve the password and the first VM's policy.
    other = "testtwo" if assigned == "detached" else "detached"
    other_policy = gateway_policy.with_name(f"{other}.json")
    other_config = gateway_dir / f"{other}.json"
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        other_origin = f"https://localhost:{reservation.getsockname()[1]}"
    put(root, other_config.relative_to(root),
        json.dumps(dict(planned, origin=other_origin)).encode(), 0o600)
    reuse = [*setup[:3], "--existing-user", *setup[4:]]
    assert run(*reuse).returncode == 3
    transcript = password_pty([*public, "access", "grant", "fixture", "--vm", other],
                              b"Gateway password: ", password)
    first = json.loads(account_path.read_bytes())["fixture"]
    first_policy = other_policy.read_bytes()
    assert first["vms"] == [other]
    assert run(*setup).returncode == 3
    try:
        failure.touch()
        result = run(*reuse)
        assert result.returncode == 1 and "systemctl enable --now" in result.stderr, result
        assert json.loads(account_path.read_bytes())["fixture"] == first
        assert gateway_policy.read_bytes() == before_policy and not assigned_config.exists()
    finally:
        failure.unlink()
    put(root, pending_path.relative_to(root), (root / "tmp/interrupted-gateway.setup").read_bytes(), 0o600)
    try:
        assert run(*setup).returncode == 3
        for _ in range(2):
            result = run(*reuse)
            assert result.returncode == 0, result
        both = json.loads(account_path.read_bytes())["fixture"]
        assert both["password_hash"] == first["password_hash"] and both["vms"] == [other, assigned]
        assert run("access", "list").stdout.count("fixture") == 2
        assert run("access", "list", "--vm", assigned).stdout.count("fixture") == 1
        assert run("access", "revoke", "fixture", "--vm", assigned).returncode == 0
        assert json.loads(account_path.read_bytes())["fixture"] == first
        assert other_policy.read_bytes() == first_policy
        assert "terminal_user" not in json.loads(assigned_config.read_bytes())
        assert run("access", "grant", "fixture", "--vm", assigned).returncode == 0
        again = json.loads(account_path.read_bytes())["fixture"]
        assert again["grant_ids"][assigned] != both["grant_ids"][assigned]
        assert again["password_hash"] == first["password_hash"]
        assert run("access", "revoke", "fixture").returncode == 0
        assert json.loads(account_path.read_bytes()) == json.loads(before_accounts)
        for name in (assigned, other):
            assert run("policy", "check", name).returncode == 0
    finally:
        subprocess.run([*public[:-1], "/usr/bin/systemctl", "stop", unit], check=True)
        subprocess.run([*public[:-1], "/usr/bin/systemctl", "disable", unit], check=True)
    other_config.unlink()
    assigned_config.unlink()
    gateway_policy.write_bytes(before_policy)

    setup[-2:] = ["--origin", origin.replace("localhost:", "LOCALHOST:0")]
    try:
        try:
            transcript = password_pty([*public, *setup], b"Gateway password: ", password)
        except AssertionError as error:
            logs = root / "tmp/gateway-logs"
            raise AssertionError(f"{error}\nGateway service log: {logs.read_text() if logs.exists() else '(empty)'}") from error
        configured = json.loads(assigned_config.read_text())
        assert b"Gateway URL:" in transcript and configured["origin"] == origin, transcript
        assert configured["terminal_user"] == configured["approval_user"] == "fixture", configured
        ident = assigned_config.stat().st_ino
        result = run(*setup)
        assert result.returncode == 0 and assigned_config.stat().st_ino == ident, result
        result = run("access", "check")
        assert result.returncode == 0 and "access check: ok" in result.stdout, result
        try:
            lifecycle_path.write_text(json.dumps({**json.loads(before_lifecycle),
                                                  "gateway_defaults": {"tool_aprovals": False}}))
            result = run("access", "check")
            assert result.returncode == 3 and "Invalid gateway_defaults" in result.stderr, result
        finally:
            lifecycle_path.write_bytes(before_lifecycle)
        original_config = assigned_config.read_bytes()
        try:
            assigned_config.write_text(json.dumps({**configured, "origin": "https://other.example:8443"}))
            result = run("access", "check")
            assert result.returncode == 3 and "SAN does not cover" in result.stderr, result
            config = json.loads(original_config)
            config["origin"] = setup[-1]
            config["terminal_user"] = "fixture"
            assigned_config.write_text(json.dumps(config))
            result = run(*setup)
            assert result.returncode == 0 and json.loads(assigned_config.read_bytes()) == config, result
            assert run("access", "check").returncode == 0
            config["terminal_user"] = "missing-fixture"
            assigned_config.write_text(json.dumps(config))
            result = run("access", "check")
            assert result.returncode == 3 and 'terminal_user "missing-fixture" is not assigned' in result.stderr, result
            rejected = password_pty([*public, "access", "grant", "missing-fixture", "--vm", assigned],
                                    b"Gateway password: ", password, code=3)
            assert b"remove the stale terminal_user grant" in rejected, rejected
            config["terminal_user"] = "fixture"
            config["approval_user"] = "missing-fixture"
            assigned_config.write_text(json.dumps(config))
            result = run("access", "check")
            assert result.returncode == 3 and 'approval_user "missing-fixture" is not assigned' in result.stderr, result
            rejected = password_pty([*public, "access", "grant", "missing-fixture", "--vm", assigned],
                                    b"Gateway password: ", password, code=3)
            assert b"remove the stale approval_user grant" in rejected, rejected
        finally:
            assigned_config.write_bytes(original_config)
    finally:
        subprocess.run([*public[:-1], "/usr/bin/systemctl", "stop", unit], check=True)
    runtime = root / "run" / f"firecracker-{assigned}"
    runtime.mkdir(parents=True)
    refused = run("console", assigned)
    assert (refused.returncode, refused.stdout, refused.stderr) == (
        3, "", "console is not available; start the VM first\n"
    ), refused
    with socket.socket(socket.AF_UNIX) as console:
        console.bind(str(runtime / "console.sock"))
        (runtime / "console.sock").chmod(0o600)
        console.listen()
        console.settimeout(4)
        master, slave = pty.openpty()
        try:
            with subprocess.Popen([*public, "console", assigned], stdin=slave, stdout=slave,
                                  stderr=subprocess.PIPE) as attached:
                try:
                    client, _ = console.accept()
                    with client:
                        client.sendall(b"fixture serial console\r\n")
                        ready, _, _ = select.select([master], [], [], 4)
                        assert ready and b"fixture serial console" in os.read(master, 1024)
                        deadline = time.monotonic() + 4
                        while termios.tcgetattr(slave)[3] & termios.ICANON:
                            assert time.monotonic() < deadline, "console did not enter raw mode"
                            time.sleep(0.01)
                        os.write(master, b"\x1d")
                        _, stderr = attached.communicate(timeout=4)
                        assert attached.returncode == 0, stderr
                finally:
                    if attached.poll() is None:
                        attached.kill()
        finally:
            os.close(slave)
            os.close(master)
    (runtime / "console.sock").unlink()
    unit_active = root / "tmp" / f"active-firecracker-{assigned}.service"
    put(root, "proc/9/stat", b"9 (firecracker) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 99\n")
    ops = []
    power = ["Running"]
    block_snapshot = threading.Event()
    snapshot_entered = threading.Event()
    snapshot_continue = threading.Event()
    load_entered = threading.Event()
    load_continue = threading.Event()

    class Firecracker(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if block_snapshot.is_set() and json.loads(registry.read_text())["phase"] == "restoring":
                power[0] = "Not started"
            body = json.dumps({"state": power[0]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_PUT(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            ops.append(("PUT", self.path, data))
            if self.path == "/snapshot/load":
                load_entered.set()
                assert load_continue.wait(10)
            if self.path == "/snapshot/create":
                with (root / "tmp/stop-order").open("a") as log:
                    log.write("snapshot\n")
                assert data["snapshot_type"] == "Full" and data["sync_snapshot_files"] is True
                if block_snapshot.is_set():
                    snapshot_entered.set()
                    assert snapshot_continue.wait(10)
                with (root / data["mem_file_path"].lstrip("/")).open("wb") as file:
                    file.truncate(1024 << 20)
                put(root, data["snapshot_path"].lstrip("/"), b"fixture-state", 0o600)
            power[0] = "Paused"
            self.send_response(204)
            self.end_headers()

        def do_PATCH(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            ops.append(("PATCH", self.path, data))
            power[0] = "Paused" if data["state"] == "Paused" else "Running"
            self.send_response(204)
            self.end_headers()

    with socketserver.UnixStreamServer(str(runtime / "api.sock"), Firecracker) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            assert run("idle", "get", assigned).stdout == f"{assigned}: suspend after 1m idle\n"
            config = root / "etc/vm-lifecycle.json"
            original_config = config.read_bytes()
            assert json.loads(original_config)["vms"][assigned]["probe_interval_seconds"] == 15
            assert run("idle", "get", "missing").returncode == 3
            assert config.read_bytes() == original_config
            result = run("capacity")
            assert result.returncode == 0 and result.stdout == "Maximum running VMs: 2\n", result
            for invalid in ("0", "65"):
                result = run("capacity", invalid)
                assert result.returncode == 2, result
            assert config.read_bytes() == original_config
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as journal:
                    log_socket = root / "dev/log"
                    journal.bind(str(log_socket))
                    try:
                        journal.settimeout(2)
                        result = run("capacity", "5")
                        assert result.returncode == 0 and result.stdout == "Maximum running VMs: 5\n", result
                        event = json.loads(journal.recv(4096).split(b"vmnook: ", 1)[1])
                        assert event["event"] == "lifecycle.capacity_changed" and event["environment"] == "host", event
                        assert event["detail"] == {"previous": 2, "limit": 5}, event
                    finally:
                        log_socket.unlink()
                assert json.loads(config.read_text()) == {**json.loads(original_config), "max_running_vms": 5}
                direct = run("host", "vm-lifecycle", "launch", assigned)
                assert direct.returncode == 1 and "through vmnook start" in direct.stderr, direct
                result = run("start", assigned)
                assert (result.returncode, result.stdout, result.stderr) == (0, f"{assigned}: running\n", ""), result
                registry = assigned_vm / ".lifecycle/registry.json"
                assert json.loads(registry.read_text())["process"] == ["fixture-boot", 9, "99"]
                tap = root / "tmp/live-tap30"
                tap.touch()
                result = run("internet", "revoke", assigned)
                assert (result.returncode, result.stdout) == (0, f"{assigned}: Internet access already disabled.\n"), result
                tap.unlink()
                script = 'read -r line; echo "$HOME: $line" | /bin/busybox cat; echo diagnostic >&2; exit 42'
                result = run("sh", assigned, script, input="hello guest\n")
                assert (result.returncode, result.stdout, result.stderr) == (42, "/guest-home: hello guest\n", "diagnostic\n"), result
                args = (root / "tmp/shell-args").read_text().split("\0")[:-1]
                ip = json.loads((assigned_vm / "vm.json").read_text())["guest"]
                assert args[-5:-1] == ["-i", f"/srv/ssd/vms/{assigned}/.lifecycle/ssh-shell", "--", f"{assigned}@{ip}"], args
                assert args[-1].endswith("\n" + script), args
                for flag in ("-T", "ControlPath=none", "IdentityAgent=none", "IdentitiesOnly=yes",
                             "StrictHostKeyChecking=yes", f"HostKeyAlias=vmnook-{assigned}"):
                    assert flag in args, args

                # Older enrollments still work. Never fall back to the controller key.
                enrolled_path = registry.with_name("enrollment.json")
                saved = enrolled_path.read_bytes()
                legacy_record = json.loads(saved)
                del legacy_record["inputs"]["shell_key"]
                try:
                    for fingerprint in (None, legacy_record["inputs"]["controller_key"]):
                        if fingerprint:
                            legacy_record["inputs"]["shell_key"] = fingerprint
                        enrolled_path.write_text(json.dumps(legacy_record))
                        refused = run("sh", assigned, "true")
                        assert refused.returncode == 3 and f"sudo vmnook enroll {assigned}" in refused.stderr, refused
                finally:
                    enrolled_path.write_bytes(saved)
                limited = "testtwo" if assigned == "detached" else "detached"
                result = run("slot", "assign", "29", limited)
                assert result.returncode == 0, result
                reservations = root / "run/vm-lifecycle/slots.json"
                original_reservations = reservations.read_bytes()
                occupied = json.loads(original_reservations)
                occupied.update({f"fixture-{slot}": occupied[assigned] for slot in range(4)})
                reservations.write_text(json.dumps(occupied))
                try:
                    result = run("start", limited)
                    assert result.returncode == 3 and "VM limit reached (5)" in result.stderr, result
                finally:
                    reservations.write_bytes(original_reservations)
                result = run("capacity", "1")
                assert result.returncode == 0 and result.stdout == "Maximum running VMs: 1\n", result
                # A failed start must let the interrupted hook finish without another stop.
                with during_automatic_backup(root, public, limited, starts=False) as resume_backup:
                    with subprocess.Popen([*public, "start", limited], stderr=subprocess.PIPE, text=True) as start:
                        resume_backup()
                        _, error = start.communicate(timeout=10)
                        assert start.returncode == 3 and f"VM limit reached (1); slots held by: {assigned}" in error, error
                # If the runtime table was lost, a still-live Firecracker keeps its slot until exit.
                active_registry = registry.read_bytes()
                try:
                    reservations.write_text("{}")
                    registry.write_text(json.dumps(dict(json.loads(active_registry), phase="powering-off")))
                    result = run("start", limited)
                    assert result.returncode == 3 and "VM limit reached (1)" in result.stderr, result
                finally:
                    registry.write_bytes(active_registry)
                    reservations.write_bytes(original_reservations)
            finally:
                config.write_bytes(original_config)
            # A busy result must not postpone the first idle check for two minutes.
            tick = ("host", "vm-lifecycle", "tick", assigned)
            busy_probe = root / "tmp/busy-probe"
            busy_probe.touch()
            assert run(*tick).returncode == 0
            busy_probe.unlink()
            state = json.loads(registry.read_text())
            assert state["idle_since"] is None and state["probe_process"] == state["process"]
            registry.write_text(json.dumps(dict(state, probe_at=time.monotonic() - 16)))
            result = run(*tick)
            assert result.returncode == 0 and json.loads(registry.read_text())["idle_since"] is not None, result
            state = json.loads(registry.read_text())
            status = json.loads(run("status", assigned, "--json").stdout)
            assert status["idle_mode"] == "suspend" and status["idle_seconds"] == 60
            assert 0 < status["idle_remaining_seconds"] <= 60, status

            # Keep the policy visible when the watcher cannot act on the timer.
            enrollment = registry.with_name("enrollment.json")
            valid = enrollment.read_bytes()
            enrollment.write_text(json.dumps(dict(json.loads(valid), verified_at=None)))
            status = json.loads(run("status", assigned, "--json").stdout)
            assert status["enrollment"]["state"] == "stale" and status["idle_seconds"] == 60
            assert status["idle_remaining_seconds"] is None
            assert "Time left      —" in run("status", assigned).stdout
            enrollment.write_bytes(valid)
            active_watcher = root / "tmp/active-vm-lifecycle.service"
            active_watcher.unlink()
            status = json.loads(run("status", assigned, "--json").stdout)
            assert status["host_enrolled"] and status["idle_remaining_seconds"] is None
            active_watcher.touch()
            assert json.loads(registry.read_text()) == state
            # The deadline forces a final check even though probe_at is recent.
            registry.write_text(json.dumps(dict(state, idle_since=time.monotonic() - 61)))
            unknown_probe = root / "tmp/unknown-probe"
            unknown_probe.touch()
            result = run(*tick)
            assert result.returncode == 0, result
            state = json.loads(registry.read_text())
            assert state["idle_since"] is None and state["phase"] == "running", state
            assert json.loads(run("status", assigned, "--json").stdout)["idle_remaining_seconds"] is None
            result = run("host", "vm-lifecycle", "status", assigned)
            assert result.returncode == 1 and json.loads(result.stdout)["health"]["reason"] == "unknown-probe", result
            result = run("host", "vm-lifecycle", "health")
            assert result.returncode == 1 and f"health {assigned}: unhealthy phase=running" in result.stdout, result
            result = run("host", "vm-lifecycle", "policy", "check", assigned)
            assert (result.returncode, result.stdout, result.stderr) == (0, "policy matches\n", ""), result
            unknown_probe.unlink()
            assert run("idle", "set", "--after", "3m", assigned).stdout == f"{assigned}: suspend after 180s idle\n"
            assert run("idle", "get", assigned).stdout == f"{assigned}: suspend after 3m idle\n"
            assert "suspend after 3m idle" in run("status", assigned).stdout

            rpc_shell = """
/bin/busybox mkdir -p "/proc/$$"
printf '1 (controller) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 88\\n' > "/proc/$$/stat"
exec /usr/local/bin/vmnook host vm-lifecycle rpc "$1"
"""
            rpc_command = [*public[:-1], "/bin/busybox", "sh", "-ec", rpc_shell, "rpc", assigned]

            def rpc(method):
                return subprocess.run(
                    rpc_command,
                    input=json.dumps({"method": method, "rpcId": 15}),
                    capture_output=True, text=True, timeout=40,
                )

            activity = registry.parent / "activity.json"
            activity.write_text(str(10 ** 70 - 1))
            activity.chmod(0o600)
            result = rpc("turn/start")
            assert (result.returncode, result.stdout, result.stderr) == (0, '{"fixture":true}', ''), result
            assert json.loads(activity.read_text()) == 10 ** 70
            transport_failure = root / "tmp/uncertain-rpc"
            transport_failure.touch()
            result = rpc("turn/start")
            assert result.returncode == 1 and "Harness replied HTTP 503" in result.stderr, result
            assert json.loads(registry.read_text())["request"]["status"] == "uncertain"
            refused = run("stop", assigned)
            assert refused.returncode == 3 and f"sudo vmnook acknowledge {assigned}" in refused.stderr, refused
            assert "--abandon-snapshot" not in refused.stderr
            transport_failure.unlink()
            result = rpc("turn/start")
            assert result.returncode == 1 and "earlier request has an uncertain outcome" in result.stderr, result
            assert rpc("session/list").returncode == 0
            assert [json.loads(line)["method"] for line in (root / "tmp/rpc-deliveries").read_text().splitlines()] == [
                "turn/start", "turn/start", "session/list"
            ]
            assert json.loads((registry.parent / "waiting.json").read_text()) == {}
            assert json.loads(registry.read_text())["request"]["status"] == "uncertain"
            # A guest crash cannot tell us whether the last turn ran.
            unresolved = json.loads(registry.read_text())["request"]
            state = json.loads(registry.read_text())
            in_flight = dict(unresolved, status="in-flight", pid=state["process"])
            registry.write_text(json.dumps(dict(state, request=in_flight)))
            refused = run("stop", assigned)
            assert refused.returncode == 3 and f"sudo vmnook status {assigned}" in refused.stderr, refused
            assert "in flight" in refused.stderr and "acknowledge" not in refused.stderr
            registry.write_text(json.dumps(dict(state, idle_since=-1000)))
            assert run("host", "vm-lifecycle", "tick", assigned).returncode == 0
            state = json.loads(registry.read_text())
            assert state["phase"] == "running" and state["idle_since"] is None and state["request"] == unresolved
            unit_active.unlink()
            (root / "proc/9/stat").unlink()
            result = run("host", "vm-lifecycle", "tick", assigned)
            assert result.returncode == 0, result
            stopped = json.loads(registry.read_text())
            assert stopped["phase"] == "stopped" and stopped["request"] == unresolved, stopped
            assert run("start", assigned).returncode == 0
            assert json.loads(registry.read_text())["request"] == unresolved
            assert rpc("session/list").returncode == 0
            result = rpc("turn/start")
            assert result.returncode == 1 and "earlier request has an uncertain outcome" in result.stderr, result
            assert len((root / "tmp/rpc-deliveries").read_text().splitlines()) == 4
            master, slave = pty.openpty()
            try:
                os.write(master, b"y\n")
                result = run("acknowledge", assigned, stdin=slave)
            finally:
                os.close(master)
                os.close(slave)
            assert result.returncode == 0 and "acknowledged" in result.stdout, result
            transport_failure.touch()
            result = rpc("session/list")
            assert result.returncode == 1 and "Harness replied HTTP 503" in result.stderr, result
            assert json.loads(registry.read_text())["request"]["status"] == "acknowledged"
            transport_failure.unlink()

            unit_active.unlink()
            state = json.loads(registry.read_text())
            generation = assigned_vm / ".lifecycle" / ("snapshot-" + "0" * 32)
            generation.mkdir(mode=0o700)
            memory = put(generation, "memory", b"", 0o600)
            with memory.open("wb") as file:
                file.truncate(1024 << 20)
            state_file = put(generation, "state", b"fixture", 0o600)
            machine = put(root, "etc/machine-id", b"fixture-machine\n").read_text().strip()

            def stamp(path):
                info = path.stat()
                return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]

            paths = [root / "usr/local/bin/firecracker-gicv2-test", assigned_vm / "firecracker.json",
                     assigned_vm / "network.sh", root / "template/vmlinux", assigned_vm / "rootfs.ext4"]
            policy = json.loads((root / "etc/vm-lifecycle/policy" / f"{assigned}.json").read_text())
            manifest = {
                "machine": machine, "policy_digest": policy["digest"],
                "inputs": {f"/{path.relative_to(root)}": stamp(path) for path in paths},
                "state": stamp(state_file), "memory": stamp(memory),
            }
            prune = ("policy", "prune-snapshots", assigned)
            older = registry.parent / ("snapshot-" + "2" * 32)
            older.mkdir(mode=0o700)
            with put(older, "memory", b"", 0o600).open("wb") as file:
                file.truncate(1024 << 20)
            put(older, "state", b"earlier", 0o600)
            previous = dict(manifest, memory=stamp(older / "memory"), state=stamp(older / "state"))
            put(older, "manifest.json", json.dumps(previous).encode(), 0o600)
            sleeping = dict(state, phase="suspended", process=None, snapshot=generation.name,
                            generations=[older.name, generation.name])
            # A syntactically valid active manifest can still be obsolete.
            # Neither a manual prune nor the first tick after a crash may
            # dispose of the one generation that still passes restore checks.
            stale = dict(manifest, policy_digest="f" * 64)
            put(generation, "manifest.json", json.dumps(stale).encode(), 0o600)
            registry.write_text(json.dumps(sleeping))
            status = run("policy", "status", assigned)
            assert status.returncode == 0 and older.name + " inactive ok" in status.stdout, status
            assert generation.name + " active obsolete" in status.stdout, status
            for args in [(*prune, "--dry-run"), prune]:
                result = run(*args)
                assert result.returncode == 0 and "0 eligible for pruning" in result.stdout, result
                assert older.is_dir() and json.loads(registry.read_text()) == sleeping
            registry.write_text(json.dumps(dict(sleeping, phase="restoring")))
            for _ in range(2):
                result = run(*tick)
                assert result.returncode != 0 and "backing files changed" in result.stderr, result
                assert older.is_dir() and json.loads(registry.read_text()) == sleeping
            put(generation, "manifest.json", json.dumps(manifest).encode(), 0o600)
            power[0] = "Not started"
            # Network setup must hold the network lock, but leave admission
            # available to other VMs. Failure must free only our reservation.
            setup_lock = reservations.with_name("restore-network.lock")
            block = root / "tmp" / f"fail-restart-firecracker-network-{assigned}.service"
            block.touch()
            with subprocess.Popen([*public, "start", assigned], stderr=subprocess.PIPE, text=True) as failing:
                try:
                    wait_for(lambda: block.stat().st_size)
                    with setup_lock.open() as setup:
                        try:
                            fcntl.flock(setup, fcntl.LOCK_SH | fcntl.LOCK_NB)
                        except BlockingIOError:
                            pass
                        else:
                            raise AssertionError("network restart must be serialized")
                    with reservations.with_name("slots.lock").open("a") as lock:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        held = json.loads(reservations.read_text())
                        assert held[assigned] == ["fixture-boot", failing.pid, "42"], held
                        put(root, "proc/18/stat", b"18 (other) S" + b" 0" * 18 + b" 55\n")
                        held["other-vm"] = ["fixture-boot", 18, "55"]
                        reservations.write_text(json.dumps(held))
                finally:
                    block.unlink()
                _, error = failing.communicate(timeout=10)
                assert failing.returncode == 1 and "simulated restart failure" in error, error
            del held[assigned]
            assert json.loads(reservations.read_text()) == held
            assert json.loads(registry.read_text()) == sleeping

            # Pause the first restore in Firecracker. A second controller must
            # be able to update its own slot before this load returns.
            with (
                subprocess.Popen([*public, "start", assigned], stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True) as waking,
                setup_lock.open() as setup,
            ):
                try:
                    assert load_entered.wait(5)
                    with reservations.with_name("slots.lock").open("a") as lock:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        held = json.loads(reservations.read_text())
                        assert held[assigned] == ["fixture-boot", waking.pid, "42"], held
                        put(root, "proc/19/stat", b"19 (other) S" + b" 0" * 18 + b" 56\n")
                        held["other-vm"] = ["fixture-boot", 19, "56"]
                        reservations.write_text(json.dumps(held))
                    # The first VM must be able to finish while its peer is
                    # configuring networking. Neither slot is free yet.
                    fcntl.flock(setup, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    refused = run("start", limited)
                    assert refused.returncode == 3 and "VM limit reached (2)" in refused.stderr, refused
                    # The controller disappears before the registry records
                    # Firecracker's PID. The active unit still consumes a slot.
                    restoring = json.loads(registry.read_text())
                    assert restoring["phase"] == "restoring" and restoring["process"] is None
                    stat_file = root / f"proc/{waking.pid}/stat"
                    stat_file.write_bytes(stat_file.read_bytes().replace(b") S ", b") Z "))
                    refused = run("start", limited)
                    assert refused.returncode == 3 and "VM limit reached (2)" in refused.stderr, refused
                    assert assigned in refused.stderr and "other-vm" in refused.stderr
                finally:
                    load_continue.set()
                out, err = waking.communicate(timeout=10)
                assert (waking.returncode, out, err) == (0, f"{assigned}: running\n", "")
            held[assigned] = ["fixture-boot", 9, "99"]
            assert json.loads(reservations.read_text()) == held
            del held["other-vm"]
            reservations.write_text(json.dumps(held))
            assert [(verb, path) for verb, path, _ in ops] == [("PUT", "/snapshot/load"), ("PATCH", "/vm")], ops
            assert ops[0][2]["resume_vm"] is False and ops[1][2]["state"] == "Resumed", ops
            assert json.loads(registry.read_text())["snapshot"] is None
            # Start must leave cleanup to a future stop. A pre-retention
            # memory file can still back the live VM.
            assert older.is_dir() and generation.is_dir()
            assert run(*tick).returncode == 0
            assert older.is_dir() and generation.is_dir()

            fc_config = assigned_vm / "firecracker.json"
            original = fc_config.read_bytes()
            oversized = json.loads(original)
            oversized["machine-config"]["mem_size_mib"] = 1 << 43
            try:
                fc_config.write_text(json.dumps(oversized))
                result = run("suspend", assigned)
                assert result.returncode == 1 and "insufficient space for memory snapshot" in result.stderr, result
                assert json.loads(registry.read_text())["phase"] == "running"
                assert len(ops) == 2, ops
            finally:
                fc_config.write_bytes(original)

            result = run("suspend", assigned)
            assert result.returncode == 0 and result.stdout.endswith(f"{assigned}: suspended\n"), result
            assert [(verb, path) for verb, path, _ in ops[-2:]] == [("PATCH", "/vm"), ("PUT", "/snapshot/create")], ops
            suspended = json.loads(registry.read_text())
            assert suspended["phase"] == "suspended" and suspended["process"] is None, suspended
            retained = registry.parent / suspended["snapshot"]
            assert (retained / "manifest.json").is_file()
            assert suspended["retention"] == [retained.name], suspended
            assert not older.exists() and not generation.exists()
            assert suspended["generations"] == [retained.name], suspended

            # The normal vmadm removal chain must stop before releasing the slot.
            chain = 'vmnook stop "$1" && vmnook slot release "$1" && vmnook destroy "$1"'
            refused = subprocess.run([*public[:-1], "/bin/busybox", "sh", "-c", chain, "sh", assigned],
                                     capture_output=True, text=True, timeout=40)
            assert refused.returncode == 3 and "suspended" in refused.stderr, refused
            assert f"sudo vmnook stop {assigned} --abandon-snapshot" in refused.stderr, refused
            assert "acknowledge" not in refused.stderr and "uncertain" not in refused.stderr
            direct = run("destroy", assigned)
            assert (direct.returncode, direct.stderr) == (3, refused.stderr), direct
            assert json.loads(registry.read_text()) == suspended and retained.is_dir()
            assert json.loads((assigned_vm / "vm.json").read_text())["slot"] == 30
            assert (assigned_vm / "rootfs.ext4").is_file()

            # Upgrade a sleeping VM. Only the active snapshot is in retention.
            # The older disk and policy have changed since that snapshot was saved.
            generation.mkdir(mode=0o700)
            with put(generation, "memory", b"", 0o600).open("wb") as file:
                file.truncate(1024 << 20)
            put(generation, "state", b"legacy", 0o600)
            manifest.update(memory=stamp(memory), state=stamp(state_file), policy_digest="f" * 64)
            manifest["inputs"][f"/{paths[-1].relative_to(root)}"][1] += 1
            put(generation, "manifest.json", json.dumps(manifest).encode(), 0o600)
            upgraded = dict(suspended, generations=[generation.name, retained.name])
            registry.write_text(json.dumps(upgraded))
            before_preview = registry.read_bytes()
            original_config = config.read_bytes()
            manual = json.loads(original_config)
            manual["vms"][assigned].pop("idle_mode")
            try:
                config.write_text(json.dumps(manual))
                assert run("idle", "get", assigned).stdout == f"{assigned}: disabled\n"
                status = json.loads(run("status", assigned, "--json").stdout)
                assert status["idle_seconds"] is None and status["idle_remaining_seconds"] is None
                assert run(*tick).returncode == 0
                assert generation.is_dir() and registry.read_bytes() == before_preview
            finally:
                config.write_bytes(original_config)
            # A bad historical manifest should not trigger a second systemd
            # query on every lifecycle check.
            shows = root / "tmp/count-shows"
            (generation / "manifest.json").write_text("{")
            for _ in range(2):
                shows.write_text("")
                assert run(*tick).returncode == 0
                assert shows.read_text().splitlines() == [f"firecracker-{assigned}.service"]
                assert generation.is_dir() and registry.read_bytes() == before_preview
            shows.unlink()
            (generation / "manifest.json").write_text(json.dumps(manifest))
            preview = run("policy", "prune-snapshots", assigned, "--dry-run")
            assert preview.returncode == 0 and "verified legacy" in preview.stdout, preview
            assert generation.is_dir() and registry.read_bytes() == before_preview
            previous_ops = len(ops)
            assert run("host", "vm-lifecycle", "tick", assigned).returncode == 0
            assert not generation.exists() and retained.is_dir() and len(ops) == previous_ops
            assert json.loads(registry.read_text()) == suspended
            # Refusing a cold boot at the limit must leave the resume path intact.
            before_refusal = reservations.read_bytes()
            other = put(root, "proc/9/stat", b"9 (other) S " + b"0 " * 18 + b"100\n")
            reservations.write_text(json.dumps({f"other-{i}": ["fixture-boot", 9, "100"] for i in range(2)}))
            try:
                result = run("cold-boot", assigned)
                assert result.returncode == 3 and "VM limit reached (2)" in result.stderr, result
                assert json.loads(registry.read_text()) == suspended and retained.is_dir()
            finally:
                reservations.write_bytes(before_refusal)
                other.unlink()
            power[0] = "Not started"
            assert run("start", assigned).returncode == 0
            before_preview = registry.read_bytes()
            preview = run("policy", "prune-snapshots", assigned, "--dry-run")
            assert preview.returncode == 0 and "0 eligible for pruning" in preview.stdout, preview
            assert retained.is_dir() and registry.read_bytes() == before_preview
            refused = run("force-suspend", "--below-priority", "0")
            assert refused.returncode == 3 and "no running VM below priority 0" in refused.stderr, refused
            result = run("force-suspend", "--below-priority", "100")
            assert result.returncode == 0 and result.stdout.endswith(f"{assigned}: suspended (forced below priority 100)\n"), result
            state = json.loads(registry.read_text())
            assert state["phase"] == "suspended"
            assert not retained.exists() and not generation.exists()
            assert state["retention"] == [state["snapshot"]] and state["pruning"] == [], state
            refused = run("stop", assigned, "--abandon-snapshot", input="y\n")
            assert refused.returncode == 3 and "Snapshot retirement cancelled" in refused.stderr, refused
            master, slave = pty.openpty()
            try:
                os.write(master, b"y\n")
                result = run("stop", assigned, "--abandon-snapshot", stdin=slave)
            finally:
                os.close(master)
                os.close(slave)
            assert result.returncode == 0 and result.stdout.endswith(f"{assigned}: stopped\n"), result
            assert (registry.parent / "obsolete" / state["snapshot"]).is_dir()
            power[0] = "Running"
            result = run("cold-boot", assigned)
            assert result.returncode == 0 and result.stdout.endswith(f"{assigned}: cold boot running\n"), result
            # Simulate systemd failing after a successful snapshot. The watcher
            # must not reconcile this paused process ahead of a queued wake.
            failure = root / "tmp/fail-stop-after-save"
            failure.touch()
            with (registry.parent / "wake.lock").open("a") as waiter:
                fcntl.flock(waiter, fcntl.LOCK_SH)
                result = run("suspend", assigned)
                assert result.returncode != 0, result
                failure.unlink()
                saved = registry.read_bytes()
                assert json.loads(saved)["phase"] == "saved" and power[0] == "Paused"
                assert run(*tick).returncode == 0
                assert registry.read_bytes() == saved and unit_active.exists() and power[0] == "Paused"
            assert run(*tick).returncode == 0
            assert json.loads(registry.read_text())["phase"] == "suspended" and not unit_active.exists()
            snapshot = json.loads(registry.read_text())["snapshot"]
            power[0] = "Running"
            result = run("cold-boot", assigned)
            assert result.returncode == 0 and "snapshot moved to obsolete" in result.stdout, result
            assert (registry.parent / "obsolete" / snapshot).is_dir()
            assert json.loads(registry.read_text())["phase"] == "running"
            result = run("stop", assigned)
            assert result.returncode == 0 and result.stdout.endswith(f"{assigned}: stopped\n"), result
            assert json.loads(registry.read_text())["phase"] == "stopped"

            trace = root / "tmp/stop-order"
            # A cold start must wait for readiness without replaying the command.
            delay_ready = root / "tmp/delay-ready"
            delay_ready.touch()
            trace.write_text("")
            script = 'test ! -f /tmp/delay-ready || exit 5; echo ran >> /tmp/stop-order; read -r line; echo "$line"'
            result = run("sh", "--start", "--suspend", assigned, script, input="hello guest\n")
            assert (result.returncode, result.stdout, result.stderr) == (0, "hello guest\n", ""), result
            assert trace.read_text().splitlines() == ["ran", "probe", "guard", "flush", "snapshot", "stop"]
            assert json.loads(registry.read_text())["phase"] == "suspended"

            power[0] = "Not started"
            result = run("sh", assigned, "--start", "--stop", 'echo failed >&2; exit 42')
            assert (result.returncode, result.stdout, result.stderr) == (42, "", "failed\n"), result
            assert json.loads(registry.read_text())["phase"] == "stopped"

            result = run("sh", "--start", assigned, "echo awake")
            assert (result.returncode, result.stdout, result.stderr) == (0, "awake\n", ""), result
            assert json.loads(registry.read_text())["phase"] == "running"

            # A crash can leave "running" in the registry after the unit and PID are gone.
            unit_active.unlink()
            (root / "proc/9/stat").unlink()
            result = run("sh", "--start", assigned, "echo restarted")
            assert (result.returncode, result.stdout, result.stderr) == (0, "restarted\n", ""), result
            assert unit_active.exists()

            # Admission must cover the SSH handshake but not the command's lifetime.
            for flags in ([], ["--start", "--stop"]):
                block = root / "tmp/block-shell"
                marker = root / "tmp/pre-auth"
                block.touch()
                with subprocess.Popen([*public, "sh", *flags, assigned, "echo running; read -r line"],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as incoming:
                    try:
                        wait_for(marker.exists)
                        with registry.with_name("admission.lock").open() as gate:
                            try:
                                fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
                                raise AssertionError("unprotected SSH handshake")
                            except BlockingIOError:
                                pass
                            block.unlink()
                            assert select.select([incoming.stdout], [], [], 5)[0]
                            assert incoming.stdout.readline() == b"running\n"
                            fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        out, err = incoming.communicate(b"finished\n", timeout=10)
                        assert (incoming.returncode, out, err) == (0, b"", b""), (out, err)
                    finally:
                        block.unlink(missing_ok=True)
                        marker.unlink(missing_ok=True)
                        if incoming.poll() is None:
                            incoming.kill()
            assert json.loads(registry.read_text())["phase"] == "stopped"
            assert run("start", assigned).returncode == 0

            # No power action on failed SSH, a rejected login or a lost transport.
            failure = root / "tmp/fail-shell"
            for code in (255, 2):
                failure.write_text(str(code))
                for flag in ("--stop", "--suspend"):
                    result = run("sh", flag, assigned, "echo unreachable")
                    assert (result.returncode, result.stdout, result.stderr) == (code, "", "SSH connection failed\n"), result
                    assert json.loads(registry.read_text())["phase"] == "running"
            failure.unlink()
            result = run("sh", "--stop", assigned, "exit 255")
            assert result.returncode == 255 and json.loads(registry.read_text())["phase"] == "running", result
            busy_probe.touch()
            try:
                for flag, code in (("--stop", 0), ("--suspend", 7)):
                    result = run("sh", flag, assigned, f"echo ran; exit {code}")
                    assert result.returncode == (code or 3) and result.stdout == "ran\n", result
                    assert "guest is busy" in result.stderr, result
                    assert json.loads(registry.read_text())["phase"] == "running"
            finally:
                busy_probe.unlink()

            # run always requests suspend, even if the VM was running already.
            for initial in ("running", "suspended"):
                assert json.loads(registry.read_text())["phase"] == initial
                if initial == "suspended":
                    power[0] = "Not started"
                result = run("run", assigned, 'echo "$HOME"; exit 42')
                assert (result.returncode, result.stdout, result.stderr) == (42, "/guest-home\n", ""), result
                assert json.loads(registry.read_text())["phase"] == "suspended"
            power[0] = "Not started"

            # ask uses the same shell and power controls, but only stdin carries the prompt.
            prompt = "Explain '$HOME' and π.\n$(echo bad) `id` ; exit 9"
            refused = run("ask", assigned, prompt)
            assert refused.returncode == 3 and "start the VM first" in refused.stderr, refused
            for applet in ("cat", "mktemp", "rm"):
                os.link(shell, root / "bin" / applet)
            put(root, "guest-home/.config/dsh/opencode-go-api-key", b"fixture-token\n")
            put(root, "guest-home/.config/dsh/model-proxy-ca.pem", b"test-ca")
            put(root, "opt/node/bin/node", b"""#!/bin/busybox sh
test "$3" = /guest-home/.dsh/profiles/web/cordis.patch.yml || exit 12
echo settings
""", 0o755)
            # Run the actual guest filter, including its JSON parsing and exit status.
            jq = Path(shutil.which("jq"))
            put(root, "usr/bin/jq", jq.read_bytes(), 0o755)
            for lib in subprocess.check_output(["ldd", jq], text=True).split():
                if lib.startswith("/"):
                    put(root, lib.lstrip("/"), Path(lib).read_bytes(), 0o755)
            put(root, "opt/harness/bin/dsh", b"""#!/bin/busybox sh
set -eu
test "$1 $2 $4 $5" = "headless --patch --json -"
test "$(cat "$3")" = settings
if test -f /guest-home/.config/dsh/api-key; then
    test "$DEEPSEEK_API_KEY" = direct-fixture
else
    test "$OPENCODE_GO_API_KEY" = fixture-token
    test "$NODE_EXTRA_CA_CERTS" = /guest-home/.config/dsh/model-proxy-ca.pem
fi
echo asked >>/tmp/questions
cat >/tmp/ask-input
echo '{"type":"thinking","text":"hidden"}'
echo '{"type":"text","text":"intermediate"}'
if test -f /tmp/model-error; then echo failed >&2; exit 42; fi
cat /tmp/model-response
""", 0o755)
            response = root / "tmp/model-response"
            answer = "first line\nsecond line"
            response.write_text(json.dumps({"type": "final", "text": answer}))
            cases = [
                (["--start"], "running", 0),
                ([], "running", 0),
                (["--suspend"], "suspended", 0),
                (["--start", "--stop"], "stopped", 42),
                (["--start", "--suspend"], "suspended", 42),
            ]
            for flags, phase, code in cases:
                if code:
                    (root / "tmp/model-error").touch()
                result = run("ask", *flags, assigned, prompt, input="ignored")
                assert (result.returncode, result.stdout, result.stderr) == (
                    code, "" if code else answer + "\n", "failed\n" if code else ""
                ), result
                assert (root / "tmp/ask-input").read_text() == prompt
                assert prompt not in (root / "tmp/shell-args").read_text()
                assert not list((root / "tmp").glob("vmnook-ask.*"))
                assert json.loads(registry.read_text())["phase"] == phase
                if not flags:
                    put(root, "guest-home/.config/dsh/api-key", b"direct-fixture\n")
                    for event in ("", '{"type":"final"}', '{"type":"final","text":null}',
                                  '{"type":"final","text":42}', '{"type":"final","text":""}', "{"):
                        response.write_text(event)
                        failed = run("ask", assigned, prompt)
                        assert failed.returncode != 0 and failed.stdout == "" and failed.stderr, failed
                        if event != "{":
                            assert "no final answer" in failed.stderr, failed
                    response.write_text(json.dumps({"type": "final", "text": answer}))
                # Only a restore starts with an empty Firecracker instance.
                if phase == "suspended":
                    power[0] = "Not started"
            assert (root / "tmp/questions").read_text().splitlines() == ["asked"] * (len(cases) + 6)

            block_flush = root / "tmp/block-flush"
            fail_flush = root / "tmp/fail-flush"
            assigned_config_data = json.loads(config.read_text())

            def expired_idle():
                trace.write_text("")
                current = json.loads(registry.read_text())
                registry.write_text(json.dumps(dict(current, idle_since=-1000)))

            assert run("start", assigned).returncode == 0
            assigned_config_data["vms"][assigned]["idle_mode"] = "poweroff"
            config.write_text(json.dumps(assigned_config_data))
            assert "poweroff after" in run("idle", "get", assigned).stdout
            # Even without an owner key the host shell needs the stop guard.
            assigned_owner_keys = put(assigned_vm, ".lifecycle/ssh-admin.keys", b"", 0o600)
            busy_guard = root / "tmp/guard-busy"
            expired_idle()
            busy_guard.touch()
            previous_ops = list(ops)
            result = run(*tick)
            busy_guard.unlink()
            assert result.returncode == 1 and "owner SSH is active" in result.stderr, result
            assert trace.read_text().splitlines() == ["probe"] and ops == previous_ops
            assert json.loads(registry.read_text())["phase"] == "running"

            for outcome in ("busy", "unknown"):
                expired_idle()
                flag = root / f"tmp/{outcome}-probe"
                flag.touch()
                try:
                    assert run(*tick).returncode == 0
                finally:
                    flag.unlink()
                state = json.loads(registry.read_text())
                assert state["phase"] == "running" and state["idle_since"] is None
                assert json.loads((registry.parent / "last-probe.json").read_text())["result"] == outcome
                assert trace.read_text().splitlines() == ["probe"]

            # The final probe releases admission. Even a turn that finishes
            # before the probe returns makes this idle observation stale.
            expired_idle()
            block_probe = root / "tmp/block-probe"
            block_probe.touch()
            with subprocess.Popen([*public, *tick], stderr=subprocess.PIPE, text=True) as auto:
                try:
                    wait_for(lambda: "probe\n" in trace.read_text())
                    assert rpc("turn/start").returncode == 0
                finally:
                    block_probe.unlink()
                _, error = auto.communicate(timeout=10)
            assert auto.returncode == 0 and trace.read_text().splitlines() == ["probe"], error
            state = json.loads(registry.read_text())
            assert state["phase"] == "running" and state["idle_since"] is None

            expired_idle()
            fail_flush.touch()
            result = run(*tick)
            fail_flush.unlink()
            assert result.returncode == 1 and "upgrade the managed guest helper" in result.stderr, result
            assert trace.read_text().splitlines() == ["probe", "guard", "flush"]
            assert json.loads(registry.read_text())["phase"] == "running"

            if os.environ.get("VMNOOK_TEST_FLUSH_TIMEOUT"):
                expired_idle()
                slow_flush = root / "tmp/slow-flush"
                slow_flush.touch()
                result = subprocess.run([*public, *tick], capture_output=True, text=True, timeout=65)
                slow_flush.unlink()
                assert result.returncode == 1 and "timed out after 55 seconds" in result.stderr, result
                assert trace.read_text().splitlines() == ["probe", "guard", "flush"]
                assert json.loads(registry.read_text())["phase"] == "running"

            expired_idle()
            block_flush.touch()
            with subprocess.Popen([*public, *tick], stderr=subprocess.PIPE, text=True) as auto:
                try:
                    wait_for(lambda: "flush\n" in trace.read_text())
                    request = []
                    work = threading.Thread(target=lambda: request.append(rpc("session/list")))
                    work.start()
                    wait_for(lambda: bool(json.loads((registry.parent / "waiting.json").read_text())))
                finally:
                    block_flush.unlink()
                _, error = auto.communicate(timeout=10)
                work.join(timeout=10)
            assert request[0].returncode == 0, request
            assert auto.returncode == 1 and "work queued during the flush" in error, error
            assert trace.read_text().splitlines() == ["probe", "guard", "flush"]

            process_stat = root / "proc/9/stat"
            original_stat = process_stat.read_text()
            for path, replacement, message in [
                (activity, str(json.loads(activity.read_text()) + 1), "work queued during the flush"),
                (process_stat, original_stat.replace("99\n", "100\n"), "Firecracker changed during the flush"),
            ]:
                expired_idle()
                block_flush.touch()
                with subprocess.Popen([*public, *tick], stderr=subprocess.PIPE, text=True) as auto:
                    try:
                        wait_for(lambda: "flush\n" in trace.read_text())
                        path.write_text(replacement)
                    finally:
                        block_flush.unlink()
                    _, error = auto.communicate(timeout=10)
                assert auto.returncode != 0 and message in error, error
                assert trace.read_text().splitlines() == ["probe", "guard", "flush"]
                assert json.loads(registry.read_text())["phase"] == "running"
            process_stat.write_text(original_stat)

            expired_idle()
            assert run(*tick).returncode == 0
            assert trace.read_text().splitlines() == ["probe", "guard", "flush", "stop"]
            assert json.loads(registry.read_text())["phase"] == "stopped"

            assert run("start", assigned).returncode == 0
            assigned_config_data["vms"][assigned]["idle_mode"] = "suspend"
            config.write_text(json.dumps(assigned_config_data))

            # Check the snapshot's lock before any competing controller can
            # take it. Admission alone could also delay delivery of the RPC.
            expired_idle()
            block_snapshot.set()
            delivery_log = root / "tmp/rpc-deliveries"
            previous = delivery_log.read_bytes()
            before = len(ops)
            with subprocess.Popen([*public, *tick], stderr=subprocess.PIPE, text=True) as auto:
                try:
                    assert snapshot_entered.wait(5)
                    with subprocess.Popen(rpc_command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE, text=True) as work:
                        try:
                            with contend_with_exclusive_lock(registry.parent / "queue.lock"):
                                work.stdin.write(json.dumps({"method": "turn/start", "rpcId": 16}))
                                work.stdin.close()
                            assert not json.loads((registry.parent / "waiting.json").read_text())
                            assert delivery_log.read_bytes() == previous
                        finally:
                            snapshot_continue.set()
                        assert work.wait(timeout=15) == 0, work.stderr.read()
                finally:
                    snapshot_continue.set()
                    block_snapshot.clear()
                _, error = auto.communicate(timeout=10)
            assert auto.returncode == 0, error
            assert [path for _, path, _ in ops[before:]] == ["/vm", "/snapshot/create", "/snapshot/load", "/vm"]
            assert json.loads(registry.read_text())["phase"] == "running"
            assert [json.loads(row) for row in delivery_log.read_bytes()[len(previous):].splitlines()] == [
                {"method": "turn/start", "rpcId": 16}
            ]

            expired_idle()
            assigned_owner_keys.write_bytes(owner_key.read_bytes())
            flush_disk = put(root, "tmp/flush-destination",
                             ("/" + str((assigned_vm / "rootfs.ext4").relative_to(root))).encode())
            result = run(*tick)
            flush_disk.unlink()
            assigned_owner_keys.write_bytes(b"")
            assert result.returncode == 0 and trace.read_text().splitlines() == ["probe", "guard", "flush", "snapshot", "stop"], result
            assert json.loads(registry.read_text())["phase"] == "suspended"
            result = run("host", "vm-disk-backup", "snapshot", assigned, "/tmp/auto-backup")
            assert result.returncode == 0, result
            saved = root / result.stdout.strip().lstrip("/")
            manifest = json.loads((saved / "manifest.json").read_text())
            data = (saved / "chunks" / manifest["chunks"][0]).read_bytes()
            assert data[512:].startswith(b"flushed-guest-write")
            assert not any(path.name in ("memory", "state") for path in saved.rglob("*"))
            power[0] = "Not started"
            assert run("start", assigned).returncode == 0
            assert run("stop", assigned).returncode == 0

            check_gateway(root, public, assigned, password)
            delivery_log = root / "tmp/rpc-deliveries"
            methods = [json.loads(line)["method"] for line in delivery_log.read_bytes().splitlines()]
            assert methods.count("session/prompt") == 1 and methods.count("session/create") == 1, methods
            assert methods.count("workspace/delete") == 1 and methods.count("terminal/create") == 1, methods
            power[0] = "Not started"
            assert run("start", assigned).returncode == 0
            assert run("stop", assigned).returncode == 0
        finally:
            server.shutdown()
            thread.join()

    units = root / "etc/systemd/system"
    backup_unit = units / f"firecracker-{assigned}.service"
    install_hook = ("host", "install-vm-disk-backup", assigned,
                    "--interval-hours", "12", "--store", "/srv/ssd/backups")
    result = run(*install_hook)
    assert result.returncode == 0, result
    before_hook_inode = backup_unit.stat().st_ino
    assert backup_unit.read_text().count("ExecStopPost=") == 1
    assert f"--interval-hours 12 {assigned} /srv/ssd/backups" in backup_unit.read_text()
    result = run(*install_hook)
    assert result.returncode == 0 and backup_unit.stat().st_ino == before_hook_inode, result
    isolation = backup_unit.parent / (backup_unit.name + ".d") / "90-isolation.conf"
    install_isolation = ("host", "install-vmnook-isolation", "--vm", assigned)
    result = run(*install_isolation, "--dry-run")
    assert result.returncode == 0 and "Would install" in result.stdout and not isolation.exists(), result
    result = run(*install_isolation)
    assert result.returncode == 0 and "DevicePolicy=closed" in isolation.read_text(), result
    assert "ExecStartPre=" not in isolation.read_text()
    before_isolation_inode = isolation.stat().st_ino
    result = run(*install_isolation)
    assert result.returncode == 0 and isolation.stat().st_ino == before_isolation_inode, result

    saved_generation = run("backup", "create", assigned, "--name", "fixture-live")
    assert saved_generation.returncode == 0, saved_generation
    kept_backup = put(root, f"srv/ssd/backups/{assigned}/sentinel", b"backup")
    [archived] = [path for path in kept_backup.parent.iterdir() if (path / "manifest.json").is_file()]
    assert run("access", "revoke", "fixture").returncode == 0
    assigned_config.unlink()
    kept_share = put(root, f"srv/ssd/storage/{assigned}/sentinel", b"share")
    result = run("destroy", assigned)
    assert result.returncode == 3 and "release the network slot first" in result.stderr, result
    result = run("slot", "release", assigned)
    assert result.returncode == 0, result
    result = run("destroy", assigned, input=f"{assigned}\n")
    assert result.returncode == 3 and result.stderr == "Destroy cancelled\n", result

    def destruction(answer, name=assigned):
        master, slave = pty.openpty()
        try:
            os.write(master, f"{answer}\n".encode())
            return run("destroy", name, stdin=slave)
        finally:
            os.close(master)
            os.close(slave)

    result = destruction("another-vm")
    assert result.returncode == 3 and assigned_vm.is_dir(), result
    assigned_policy = root / "etc/vm-lifecycle/policy" / f"{assigned}.json"
    before_destroy = assigned_policy.read_bytes()
    interruption = root / "tmp/fail-destroy"
    interruption.touch()
    result = destruction(assigned)
    assert result.returncode == 1 and "systemctl disable" in result.stderr and assigned_vm.is_dir(), result
    assert assigned_policy.read_bytes() == before_destroy
    interruption.unlink()
    registered = config.read_bytes()
    result = destruction(assigned)
    assert result.returncode == 0 and result.stdout.endswith(f"{assigned}: destroyed\n"), result
    assert not assigned_vm.exists() and assigned not in json.loads(config.read_text())["vms"]
    assert not assigned_policy.exists()
    # Interruption after deleting the disk and policy but before publishing
    # the updated registry. Refuse a new disk and let destroy finish cleanup.
    config.write_bytes(registered)
    for args in (["create", assigned, "--template", image_path],
                 ["host", "create-personal-vm", assigned, "33", image_path]):
        result = run(*args)
        assert result.returncode == 3 and "remaining lifecycle registration" in result.stderr, result
        assert not assigned_vm.exists()
    missing = root / "tmp/missing-units"
    missing.touch()
    result = destruction(assigned)
    missing.unlink()
    assert result.returncode == 0 and assigned not in json.loads(config.read_text())["vms"], result
    assert kept_backup.read_bytes() == b"backup" and kept_share.read_bytes() == b"share"
    before_manifest = (archived / "manifest.json").read_bytes()
    before_network = (archived / "metadata/vm/network.sh").read_bytes()
    restored_unit = root / "etc/systemd/system" / f"firecracker-{assigned}.service"
    restored_unit.write_text("[Service]\nExecStart=/bin/false\n")
    restore = ["backup", "restore", assigned, "--from", "/srv/ssd/backups", "--name", "fixture-live",
               "--to", f"/srv/ssd/vms/{assigned}"]
    result = run(*restore)
    assert result.returncode == 1 and "Systemd unit conflicts" in result.stderr, result
    assert not assigned_vm.exists() and "ExecStart=/bin/false" in restored_unit.read_text()
    restored_unit.unlink()
    alt_units = root / "tmp/restore-units"
    alt_units.mkdir()
    # Exercise a restore into a host requiring DLP, before the original unit is back in use.
    requirement = put(root, "etc/vmnook-dlp.required", b"1\n", 0o600)
    result = run("host", "vm-disk-backup", "restore", assigned, archived.name, f"/tmp/restore/{assigned}",
                 "--store", "/srv/ssd/backups", "--units-dir", "/tmp/restore-units")
    assert (result.returncode, result.stdout) == (0, f"/tmp/restore/{assigned}\n"), result
    restored = json.loads((root / "tmp/restore" / assigned / "vm.json").read_text())
    assert restored["slot"] is None and restored["assignment_generation"] is None
    assert restored["managed_model_proxy"] and restored["egress"] == []
    assert not {"internet", "direct_model_egress", "model_proxy_token_sha256"} & restored.keys()
    requirement.rename(root / "tmp/test-restore-requirement")
    assert f"WorkingDirectory=/tmp/restore/{assigned}" in (alt_units / restored_unit.name).read_text()
    assert f"ReadWritePaths=/tmp/restore/{assigned} " in (alt_units / isolation.parent.name / isolation.name).read_text()
    result = run(*restore)
    assert result.returncode == 0 and f"{assigned}: restored {archived.name}" in result.stdout, result
    assert run("host", "check-vm-permissions", assigned).returncode == 0
    assert json.loads((assigned_vm / "vm.json").read_text())["slot"] is None
    assert json.loads((assigned_vm / "network.sh").read_text()) == {"schema": 1, "name": assigned, "slot": None}
    assert f"ExecStart=/usr/local/bin/vmnook host vm-lifecycle launch {assigned}" in restored_unit.read_text()
    assert f"--interval-hours 12 {assigned} /srv/ssd/backups" in restored_unit.read_text()
    assert isolation.is_file()
    assert not (assigned_vm / "units").exists()
    assert (archived / "manifest.json").read_bytes() == before_manifest
    assert (archived / "metadata/vm/network.sh").read_bytes() == before_network

    nas_units = [units / name for name in (
        "backup-to-synology.service", "backup-to-synology-timer.service", "backup-to-synology.timer"
    )]
    nas = ("host", "install-backup-to-synology")
    result = run(*nas, "--dry-run")
    assert result.returncode == 0 and "Would install" in result.stdout, result
    assert all(not path.exists() for path in nas_units)
    result = run(*nas)
    assert result.returncode == 0, result
    assert "--origin timer $BACKUP_VMS" in nas_units[1].read_text()
    before_install = [path.stat().st_ino for path in nas_units]
    result = run(*nas)
    assert result.returncode == 0 and before_install == [path.stat().st_ino for path in nas_units], result

    alert_units = [units / name for name in (
        "vmnook-alerts.service", "vmnook-alert-sink.service", "vmnook-alerts.timer"
    )]
    alerts = ("host", "install-vmnook-alerts")
    result = run(*alerts, "--dry-run")
    assert result.returncode == 0 and all(not path.exists() for path in alert_units), result
    result = run(*alerts)
    assert result.returncode == 0, result
    assert "/usr/local/bin/vmnook host vmnook-alerts check" in alert_units[0].read_text()
    assert "/usr/local/bin/vmnook host vmnook-alert-sink" in alert_units[1].read_text()
    before_install = [path.stat().st_ino for path in alert_units]
    result = run(*alerts)
    assert result.returncode == 0 and before_install == [path.stat().st_ino for path in alert_units], result

    proxy = ("host", "install-model-proxy")
    proxy_config = put(root, "etc/vmnook-model-proxy.json", json.dumps({
        "listen": "127.0.0.1:18443",
        "log": "/var/log/vmnook-model-proxy/metadata.jsonl",
        "vms": {"demo": {"token_sha256": "a" * 64, "source_ip": "127.0.0.1"}},
        "routes": {"fixture": {
            "path": "/v1/models", "method": "GET", "upstream": "http://127.0.0.1:9999/v1/models",
            "headers": {"Authorization": "Bearer synthetic-private-test-token"}, "auth": "bearer",
        }},
    }).encode(), 0o600)
    proxy_unit = units / "vmnook-model-proxy.service"
    firewall_unit = units / "vmnook-model-proxy-firewall.service"
    original_config = proxy_config.read_bytes()
    budgeted = json.loads(original_config)
    budgeted["routes"]["fixture"].update(method="POST", path="/v1/chat/completions")
    budgeted["budget"] = {
        "monthly_usd": 1,
        "prices": {"fixture": {"input": 1, "output": 1}},
        "state": "/var/log/vmnook-model-proxy/budget.json",
        "event_log": "/var/log/vmnook-model-proxy/events.jsonl",
    }
    for field in ("state", "event_log"):
        invalid = dict(budgeted, budget={**budgeted["budget"], field: "/var/lib/other.json"})
        proxy_config.write_text(json.dumps(invalid))
        result = run(*proxy)
        assert result.returncode == 1 and f"budget.{field}" in result.stderr, result
        assert not proxy_unit.exists() and not firewall_unit.exists()
    proxy_config.write_text(json.dumps(budgeted))
    result = run(*proxy, "--dry-run")
    assert result.returncode == 0 and not proxy_unit.exists(), result
    proxy_config.write_bytes(original_config)
    result = run(*proxy, "--dry-run")
    assert result.returncode == 0 and not proxy_unit.exists(), result
    assert "synthetic-private-test-token" not in result.stdout + result.stderr
    proxy_unit.write_text("[Service]\nExecStart=/bin/false\n")
    result = run(*proxy)
    assert result.returncode == 1 and "unmanaged" in result.stderr, result
    assert not firewall_unit.exists()
    proxy_unit.unlink()
    result = run(*proxy)
    assert result.returncode == 0 and "Service: active" in result.stdout, result
    before_install = [path.stat().st_ino for path in (proxy_unit, firewall_unit)]
    result = run(*proxy)
    assert result.returncode == 0 and before_install == [path.stat().st_ino for path in (proxy_unit, firewall_unit)], result
    assert not (root / "usr/local/libexec/model-proxy.py").exists()
    firewall = ("host", "model-proxy-firewall")
    firewall_drop = root / "tmp/proxy-firewall-drop"
    for action in ("add", "add", "remove", "remove"):
        result = run(*firewall, action, "--port", "18443", "--family", "4")
        assert result.returncode == 0 and firewall_drop.exists() == (action == "add"), result
    assert (root / "tmp/factory-actions").read_text().count("-I INPUT 1 -p tcp --dport 18443 ! -i tap+ -j DROP") == 1
    if "VMNOOK_TEST_UNITS" in os.environ:
        target = Path(os.environ["VMNOOK_TEST_UNITS"])
        for path in [*nas_units, *alert_units, proxy_unit, firewall_unit]:
            shutil.copy2(path, target)
        shutil.copytree(units / (proxy_unit.name + ".d"), target / (proxy_unit.name + ".d"), dirs_exist_ok=True)
    result = run(*proxy, "--remove", "--dry-run")
    assert result.returncode == 0 and proxy_unit.is_file(), result
    result = run(*proxy, "--remove")
    assert result.returncode == 0 and not proxy_unit.exists() and proxy_config.is_file(), result

    managed = root / "etc/vmnook-model-proxy-managed"
    managed.mkdir(mode=0o700)
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-noenc", "-days", "1", "-subj", "/CN=Fixture Model Proxy",
        "-keyout", str(managed / "server.key"), "-out", str(managed / "ca.pem"),
    ], check=True, capture_output=True)
    (managed / "ca.pem").chmod(0o600)
    config = json.loads(proxy_config.read_text())
    config.update({
        "listen": "0.0.0.0:18443", "vms": {}, "managed_vms": "/srv/ssd/vms",
        "tls": {"cert": "/etc/vmnook-model-proxy-managed/ca.pem",
                "key": "/etc/vmnook-model-proxy-managed/server.key"},
        "models": {"default": "deepseek-v4.1-flash",
                   "allow": {"deepseek-v4.1-flash": ["proxy-guest"], "deepseek-flash": ["another-guest"]}},
    })
    managed_config = put(root, "etc/vmnook-model-proxy-managed/config.json", json.dumps(config).encode(), 0o600)
    model_proxy = ("model", "proxy")
    result = run(*model_proxy, "enable")
    assert result.returncode == 0 and "Service: active" in result.stdout, result
    result = run(*model_proxy, "provider", "deepseek")
    assert result.returncode == 3 and "models.allow.deepseek-flash" in result.stderr, result
    assert json.loads(managed_config.read_text()) == config
    config["models"]["allow"]["deepseek-flash"] = ["proxy-guest"]
    managed_config.write_text(json.dumps(config))
    transcript = password_pty([*public, *model_proxy, "provider", "deepseek"],
                              b"deepseek API key: ", b"fixture-deepseek-key", repeat=False)
    assert b"Model proxy provider: deepseek (deepseek-flash)" in transcript, transcript
    route = json.loads((managed / "config.json").read_text())["routes"]["go"]
    assert route["upstream"] == "https://api.deepseek.com/chat/completions"
    assert route["managed_default_model"] == "deepseek-flash"
    result = subprocess.run([*public, "create", "proxy-guest", "--class", "test", "--template", image_path],
                            capture_output=True, text=True, timeout=90)
    assert result.returncode == 0 and "assigning a slot will configure the model proxy" in result.stdout, result
    metadata_file = root / "srv/ssd/vms/proxy-guest/vm.json"
    [mock_disk] = (root / "tmp").glob(".creating-proxy-guest-*")
    manifest = mock_disk / "opt/harness/lib/node_modules/@deepseek-ai/dsh/package.json"
    supported = manifest.read_bytes()
    before_assign = metadata_file.read_bytes()
    manifest.write_text('{"version":"unsupported"}')
    result = run("slot", "assign", "1", "proxy-guest")
    assert result.returncode == 3 and "supported Harness release" in result.stderr, result
    assert metadata_file.read_bytes() == before_assign
    manifest.write_bytes(supported)
    mounts = set((root / "tmp").glob("enrolled-*"))
    actions = root / "tmp/factory-actions"
    restarts = actions.read_text().count("restart vmnook-model-proxy.service")
    result = run("slot", "assign", "1", "proxy-guest")
    assert result.returncode == 0, result
    [guest] = [disk for disk in set((root / "tmp").glob("enrolled-*")) - mounts
               if (disk / "home/proxy-guest/.config/dsh/opencode-go-api-key").exists()]
    home = guest / "home/proxy-guest"
    profile = (home / ".dsh/profiles/web/cordis.patch.yml").read_text()
    assert "https://172.16.0.5:18443/go/v1" in profile, profile
    assert (home / ".config/dsh/model-proxy-ca.pem").read_bytes() == (managed / "ca.pem").read_bytes()
    token_file = home / ".config/dsh/opencode-go-api-key"
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    token = token_file.read_bytes()
    metadata = json.loads(metadata_file.read_text())
    assert metadata["model_proxy_token_sha256"] == hashlib.sha256(token).hexdigest()
    assert metadata["egress"] == [{"type": "model-proxy", "destination": "172.16.0.5", "port": 18443,
                                   "reason": "Managed Harness model proxy"}]
    assert run("policy", "check", "proxy-guest").returncode == 0
    # Refusals before any guest write must not schedule an immediate change.
    journal = metadata_file.parent / ".lifecycle/model-proxy-change.json"
    internet_change = put(metadata_file.parent, ".lifecycle/internet-change.json", b"{}", 0o600)
    result = run(*model_proxy, "detach", "proxy-guest")
    assert result.returncode == 3 and not journal.exists(), result
    internet_change.unlink()
    subprocess.run(["cp", "-a", f"{home}/.", str(mock_disk / "home/proxy-guest")], check=True)
    guest_profile = mock_disk / "home/proxy-guest/.dsh/profiles/web/cordis.patch.yml"
    guest_profile.write_text("[")
    result = run(*model_proxy, "detach", "proxy-guest")
    assert result.returncode != 0 and not journal.exists(), result
    assert json.loads(metadata_file.read_text()) == metadata
    guest_profile.write_text(profile)
    registry = put(metadata_file.parent, ".lifecycle/registry.json",
                   b'{"phase":"suspended","snapshot":"fixture-memory"}', 0o600)
    result = run(*model_proxy, "detach", "proxy-guest")
    assert result.returncode == 0 and "scheduled" in result.stdout, result
    assert json.loads(run("status", "proxy-guest", "--json").stdout)["pending_model_proxy"] == "detach"
    assert json.loads(metadata_file.read_text()) == metadata
    assert json.loads(registry.read_text())["snapshot"] == "fixture-memory"
    registry.write_text('{"phase":"stopped"}')
    subprocess.run(["cp", "-a", f"{home}/.", str(mock_disk / "home/proxy-guest")], check=True)
    mounts = set((root / "tmp").glob("enrolled-*"))
    failed_start = root / "tmp/fail-proxy-guest-start"
    failed_start.touch()
    result = run("start", "proxy-guest")
    assert result.returncode != 0 and "systemctl start" in result.stderr, result
    failed_start.unlink()
    assert not (metadata_file.parent / ".lifecycle/model-proxy-change.json").exists()
    [detached_guest] = set((root / "tmp").glob("enrolled-*")) - mounts
    assert not (detached_guest / "home/proxy-guest/.config/dsh/opencode-go-api-key").exists()
    assert "model_proxy_token_sha256" not in json.loads(metadata_file.read_text())
    assert json.loads(metadata_file.read_text())["egress"] == []

    registry.write_text('{"phase":"suspended","snapshot":"fixture-memory"}')
    result = run(*model_proxy, "attach", "proxy-guest")
    assert result.returncode == 0 and "scheduled" in result.stdout, result
    registry.write_text('{"phase":"stopped"}')
    result = run("model", "set", "proxy-guest", "--provider", "opencode-go")
    assert result.returncode == 3 and "cancel the scheduled attachment" in result.stderr, result
    fail_unmount = root / "tmp/fail-enroll-unmount"
    fail_unmount.touch()
    result = run(*model_proxy, "attach", "proxy-guest")
    assert result.returncode == 1 and "umount" in result.stderr, result
    fail_unmount.unlink()
    journal = metadata_file.parent / ".lifecycle/model-proxy-change.json"
    unfinished = journal.read_bytes()
    assert "before" in json.loads(unfinished)
    disk_busy = root / "tmp/enroll-disk-busy"
    disk_busy.touch()
    result = run(*model_proxy, "attach", "proxy-guest")
    assert result.returncode == 3 and "disk is already attached" in result.stderr, result
    disk_busy.unlink()
    assert journal.read_bytes() == unfinished
    result = run(*model_proxy, "detach", "proxy-guest")
    assert result.returncode == 3 and "Finish the current model proxy change" in result.stderr, result
    assert journal.read_bytes() == unfinished
    result = run(*model_proxy, "attach", "proxy-guest")
    assert result.returncode == 0 and "applied" in result.stdout, result
    assert json.loads(metadata_file.read_text())["model_proxy_token_sha256"] != hashlib.sha256(token).hexdigest()
    assert run("slot", "release", "proxy-guest").returncode == 0
    metadata = json.loads(metadata_file.read_text())
    assert "model_proxy_token_sha256" not in metadata and metadata["egress"] == []
    assert actions.read_text().count("restart vmnook-model-proxy.service") == restarts
    assert run(*model_proxy, "disable").returncode == 0
    assert (managed / "config.json").is_file()
    assert run(*proxy, "--remove").returncode == 0

    audit = ("host", "install-harness-audit-rsyslog")
    audit_conf = root / "etc/rsyslog.d/40-harness-audit.conf"
    result = run(*audit, "invalid.example;name")
    assert result.returncode == 1 and not audit_conf.exists(), result
    result = run(*audit, "logs.example.net")
    assert result.returncode == 0 and 'Target="logs.example.net"' in audit_conf.read_text(), result
    inode = audit_conf.stat().st_ino
    result = run(*audit, "logs.example.net")
    assert result.returncode == 0 and audit_conf.stat().st_ino == inode, result
    (root / "tmp/fail-rsyslog-full-config").touch()
    result = run(*audit, "new.example.net")
    assert result.returncode == 1 and 'Target="logs.example.net"' in audit_conf.read_text(), result

    installed_template = root / "srv/ssd/template/release-v0.1.0-fixture"
    shutil.copytree(root / "template", installed_template, copy_function=os.link)
    put(root, "etc/vmnook/package/template", b"release-v0.1.0-fixture\n", 0o600)
    put(root, "etc/vmnook/package/storage", b"ext4 1234-5678\n", 0o600)
    result = run("create", "wrong-volume")
    assert result.returncode == 3 and "VM storage is unavailable" in result.stderr, result
    assert not (root / "srv/ssd/vms/wrong-volume").exists()
    put(root, "usr/bin/findmnt", b"""#!/bin/busybox sh
set -e
test "$1 $2 $3 $4" = "-nro FSTYPE,UUID --mountpoint /srv/ssd"
printf 'ext4 1234-5678\n'
""", 0o755)
    result = subprocess.run([*public, "create", "from-release"], capture_output=True, text=True, timeout=90)
    assert result.returncode == 0 and "from-release: enrollment complete" in result.stdout, result
    vm = root / "srv/ssd/vms/from-release"
    assert json.loads((vm / "vm.json").read_text())["slot"] is None
    assert json.loads((vm / "firecracker.json").read_text())["boot-source"]["kernel_image_path"] == (
        "/srv/ssd/template/release-v0.1.0-fixture/vmlinux"
    )
    interactive = password_pty([*public, "create"], b"VM name: ", b"from-prompt", repeat=False, secret=False)
    assert b"from-prompt: enrollment complete" in interactive, interactive
    for name in ("from-release", "from-prompt"):
        result = run("status", name, "--json")
        assert result.returncode == 0, result
        status = json.loads(result.stdout)
        assert (status["host_enrolled"], status["phase"], status["power_state"], status["network_slot"]) == (
            True, "stopped", "inactive", None
        ), status

    base_group = (root / "guest/etc/group").read_bytes()
    base_passwd = (root / "guest/etc/passwd").read_bytes()
    other_group = (guests[0] / "etc/group").read_bytes()
    # admin setup provisions a test VM even when the previous adm was a member.
    result = run("create", "adm", "--class", "member")
    assert result.returncode == 0, result
    adm_policy = root / "etc/vm-lifecycle/policy/adm.json"
    original = adm_policy.read_bytes()
    neighbour = adm_policy.with_name("from-release.json")
    untouched = neighbour.read_bytes()
    result = destruction("cancel", "adm")
    assert result.returncode == 3 and adm_policy.read_bytes() == original, result
    result = destruction("adm", "adm")
    assert result.returncode == 0 and not adm_policy.exists(), result
    [old_guest] = (root / "tmp").glob(".creating-adm-*")
    old_guest.rename(root / "tmp/retired-adm")
    result = run("create", "adm", "--class", "test")
    assert result.returncode == 0 and "adm: enrollment complete" in result.stdout, result
    assert json.loads(adm_policy.read_bytes())["key_epoch"] != json.loads(original)["key_epoch"]
    assert run("policy", "check", "adm").returncode == 0
    assert neighbour.read_bytes() == untouched

    # A previous release could leave just the old policy. Do not silently
    # accept a leftover Gateway, or reset policy when re-enrolling a live disk.
    orphan = adm_policy.with_name("retired.json")
    orphan.write_bytes(original)
    orphan.chmod(0o600)
    pending = put(root, "etc/harness-gateway/retired.setup", b"{}", 0o600)
    result = run("create", "retired", "--class", "test")
    assert result.returncode == 3 and "remaining Gateway access" in result.stderr, result
    assert orphan.read_bytes() == original and not (root / "srv/ssd/vms/retired").exists()
    pending.unlink()
    result = run("create", "retired", "--class", "test")
    assert result.returncode == 0 and "retired: enrollment complete" in result.stdout, result
    assert json.loads(orphan.read_bytes())["key_epoch"] != json.loads(original)["key_epoch"]
    assert run("policy", "check", "retired").returncode == 0
    orphan.write_bytes(original)
    result = run("enroll", "retired")
    assert result.returncode == 3 and "policy mismatch" in result.stderr, result
    assert orphan.read_bytes() == original and neighbour.read_bytes() == untouched

    # The low-level factory keeps the assignment lock for an explicit slot.
    legacy = adm_policy.with_name("explicit.json")
    legacy.write_bytes(original)
    legacy.chmod(0o600)
    new_vm(root, "explicit", 33, "test")
    assert not legacy.exists() and neighbour.read_bytes() == untouched

    [adm_guest] = (root / "tmp").glob(".creating-adm-*")
    adm_groups = {}
    for line in (adm_guest / "etc/group").read_text().splitlines():
        name, _, gid, members = line.split(":", 3)
        adm_groups[name] = (gid, members.split(",") if members else [])
    assert adm_groups["adm"] == ("4", ["fixture"]), adm_groups
    assert adm_groups["fixture"] == ("1001", []), adm_groups
    assert "vm-adm" in adm_groups, adm_groups
    vm_adm_gid, vm_adm_members = adm_groups["vm-adm"]
    assert int(vm_adm_gid) > 0 and vm_adm_gid != "4" and vm_adm_members == [], adm_groups
    adm_accounts = {}
    for line in (adm_guest / "etc/passwd").read_text().splitlines():
        fields = line.split(":")
        adm_accounts[fields[0]] = fields
    assert adm_accounts["adm"][3] == vm_adm_gid, adm_accounts
    assert [group for group, (_, members) in adm_groups.items() if "adm" in members] == []
    assert adm_accounts["fixture"] == ["fixture", "x", "1001", "1001", "Fixture account",
                                       "/home/fixture", "/bin/sh"], adm_accounts
    assert (root / "guest/etc/group").read_bytes() == base_group
    assert (root / "guest/etc/passwd").read_bytes() == base_passwd
    assert (guests[0] / "etc/group").read_bytes() == other_group
    # Reuse the synthetic managed proxy and its detached VM in a clean
    # inventory. Everything below runs in the disposable test root.
    inventory = root / "srv/ssd/vms"
    inventory.rename(root / "tmp/previous-vms")
    inventory.mkdir(mode=0o700)
    (root / "tmp/previous-vms/proxy-guest").rename(inventory / "proxy-guest")
    managed_config = root / "etc/vmnook-model-proxy-managed/config.json"
    cfg = json.loads(managed_config.read_text())
    cfg["routes"] = {"go": cfg["routes"]["go"]}
    cfg.pop("models", None)
    managed_config.write_text(json.dumps(cfg))
    result = run("model", "proxy", "enable")
    assert result.returncode == 0, result
    rule = dict(schema=1, revision=1, provider="deepseek", unassigned="deny",
                profiles={"ops": {"mask": [], "mask_in": []}}, bindings={})
    policy_file = put(root, "etc/demo-dlp.json", json.dumps(rule).encode(), 0o600)
    protect = ("model", "proxy", "protect", "--policy", "/etc/demo-dlp.json")
    required = root / "etc/vmnook-dlp.required"
    vm_root = inventory / "proxy-guest"
    reg = vm_root / ".lifecycle/registry.json"
    reg.write_text('{"phase":"suspended","snapshot":"fixture-memory"}')
    result = run(*protect)
    assert result.returncode == 3 and "stop the VM" in result.stderr and not required.exists(), result
    reg.write_text('{"phase":"stopped"}')
    pending = put(vm_root, ".lifecycle/model-proxy-change.json", b'{"attach":false}', 0o600)
    result = run(*protect)
    assert result.returncode == 3 and "pending" in result.stderr and not required.exists(), result
    pending.unlink()
    old = (vm_root / "vm.json").read_bytes()
    bad = json.loads(old)
    bad["egress"] = [{"type": "model-provider", "port": 443, "destination": "203.0.113.1"}]
    (vm_root / "vm.json").write_text(json.dumps(bad))
    result = run(*protect)
    assert result.returncode == 3 and "egress" in result.stderr and not required.exists(), result
    (vm_root / "vm.json").write_bytes(old)
    result = run(*protect, "--check")
    assert result.returncode == 0 and not required.exists(), result
    assert not managed_config.with_name("dlp.json").exists()
    result = run(*protect)
    assert result.returncode == 0 and "policy revision 1" in result.stdout, result
    unit = root / "etc/systemd/system/vmnook-model-proxy.service"
    assert required.is_file() and "--require-dlp" in unit.read_text()
    installed = managed_config.with_name("dlp.json")
    assert json.loads(installed.read_text()) == rule and stat.S_IMODE(installed.stat().st_mode) == 0o600
    check = ("host", "model-proxy", "--config", "/etc/vmnook-model-proxy-managed/config.json", "--check")
    assert run(*check).returncode == 3
    assert run(*check, "--require-dlp").returncode == 0
    policy_file.write_text(json.dumps(dict(rule, deny_terms=["new-rule"])))
    result = run(*protect)
    assert result.returncode == 3 and "revision" in result.stderr, result
    assert json.loads(installed.read_text()) == rule
    for args in [("model", "proxy", "provider", "opencode-go"),
                 ("internet", "grant", "proxy-guest", "--all"),
                 ("model", "proxy", "detach", "proxy-guest"),
                 ("model", "set", "proxy-guest", "--provider", "deepseek")]:
        result = run(*args)
        assert result.returncode == 3 and "DLP" in result.stderr, result
    result = run("create", "monitor", "--class", "service", "--template", image_path)
    assert result.returncode == 0, result
    result = run("slot", "assign", "1", "monitor")
    assert result.returncode == 0, result
    monitor = inventory / "monitor/vm.json"
    data = json.loads(monitor.read_bytes())
    assert data["managed_model_proxy"] and [e["type"] for e in data["egress"]] == ["model-proxy"]
    assert json.loads(run("status", "monitor", "--json").stdout)["dlp"]["state"] == "unassigned"
    rule.update(revision=2, bindings={"monitor": {"profile": "ops",
                                                "assignment_generation": data["assignment_generation"]}})
    policy_file.write_text(json.dumps(rule))
    result = run(*protect)
    assert result.returncode == 0 and "policy revision 2" in result.stdout, result
    assert json.loads(run("status", "monitor", "--json").stdout)["dlp"]["profile"] == "ops"
    policy_file.write_text(json.dumps(dict(rule, provider="opencode-go")))
    result = run(*protect)
    assert result.returncode == 3 and json.loads(installed.read_text()) == rule, result
    assert run("slot", "release", "monitor").returncode == 0
    result = run("slot", "assign", "2", "monitor")
    assert result.returncode == 0, result
    reassigned = json.loads(monitor.read_bytes())
    assert data["model_proxy_token_sha256"] != reassigned["model_proxy_token_sha256"]
    assert data["assignment_generation"] != reassigned["assignment_generation"]
    assert json.loads(run("status", "monitor", "--json").stdout)["dlp"]["state"] == "unassigned"
    policy_file.write_text(json.dumps(dict(rule, revision=3)))
    for flags in [("--check",), ()]:
        result = run(*protect, *flags)
        assert result.returncode == 3 and "stale DLP binding" in result.stderr, result
        assert json.loads(installed.read_text()) == rule
    assert run("model", "proxy", "disable").returncode == 0
    installed.rename(root / "tmp/retired-dlp.json")
    assert run(*check, "--require-dlp").returncode == 3
    assert run("internet", "grant", "monitor", "--all").returncode == 3
print("Factory, enrollment, SSH, account changes, slot contention, Firecracker transitions, group collision, destroy retry, same-name recreation and host DLP pass")
