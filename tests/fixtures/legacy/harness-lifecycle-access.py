#!/usr/bin/env python3
"""Forced SSH command for a guest whose Harness ingress is managed by the Pi."""

from contextlib import suppress
import fcntl
from http.cookiejar import MozillaCookieJar
import json
import os
from pathlib import Path
import pwd
import re
import socket
import subprocess
import sys
from threading import Thread


PROTOCOL_VERSION = 2
ADMIN_KEYS = Path("/etc/ssh/harness-admin.keys")
ORIGIN = "http://127.0.0.1:8765"
MAX_REQUEST = 1024 * 1024
MAX_PROBE_REQUEST = 1024
MAX_PROBE_BUDGET = 60  # Keep in sync with the controller and activity probe.
RPC_METHODS = {
    "session/create", "session/list", "session/page", "session/prompt",
    "session/state", "session/cancel", "workspace/archiveSession",
    "terminal/create", "terminal/list", "terminal/close",
}
WEB_RPC_METHODS = {
    "session/create", "session/prompt", "session/cancel", "session/selectModel",
    "session/initializeDefaultModel", "workspace/archiveSession", "workspace/initializeDefault",
    "settings/mutate", "directoryPicker/createDirectory", "directoryPicker/createFile",
    "workspace/create", "workspace/update",
}


def web_rpc_allowed(request):
    if request["method"] not in WEB_RPC_METHODS:
        return False
    if request["method"] != "settings/mutate":
        return True
    payload = request.get("payload")
    args = payload.get("args") if isinstance(payload, dict) and set(payload) == {"args"} else None
    if not isinstance(args, dict):
        return False
    revision = args.get("expectedRevision", 0)
    return (
        set(args) <= {"ns", "ops", "expectedRevision"}
        and args.get("ns") == "ui-settings-general"
        and args.get("ops") == [{"op": "set", "path": ["welcomeNoticeVersion"], "value": "2026-09-28.1"}]
        and type(revision) is int and revision >= 0
    )


def curl(*args, **options):
    if not options.get("capture_output"):
        options.setdefault("stderr", subprocess.PIPE)
    try:
        return subprocess.run(
            ["curl", "--disable", "--noproxy", "*", "--silent", "--show-error",
             "--max-time", "10", "--header", f"Origin: {ORIGIN}", *args],
            check=True, **options,
        )
    except subprocess.CalledProcessError as error:
        if error.stderr:
            message = error.stderr.decode(errors="replace") if isinstance(error.stderr, bytes) else error.stderr
            print(re.sub(r"(?i)(token=)[^\s&]+", r"\1[redacted]", message).rstrip(), file=sys.stderr)
        raise


def owner_cookie(runtime):
    jar = runtime / "owner.cookies"
    status = curl("--head", "--output", os.devnull, "--write-out", "%{http_code}",
                  "--cookie", str(jar), ORIGIN + "/", capture_output=True).stdout
    if status != b"200":
        log = (runtime / "launch.log").read_text()
        urls = re.findall(r"^dsh web: http://127\.0\.0\.1:8765/\?token=([A-Za-z0-9_-]+)$", log, re.M)
        if not urls:
            raise ValueError("Harness has not announced readiness")
        token = urls[-1]
        curl("--fail", "--output", os.devnull, "--cookie-jar", str(jar), "--config", "-",
             input=f'url = "{ORIGIN}/?token={token}"\n'.encode())
        curl("--fail", "--head", "--output", os.devnull, "--cookie", str(jar), ORIGIN + "/")
    return jar


def stat_is_root_owned(path):
    info = path.stat()
    return info.st_uid == 0 and info.st_mode & 0o022 == 0


def web_tunnel():
    with socket.create_connection(("127.0.0.1", 8765)) as upstream:
        def upload():
            try:
                while chunk := os.read(sys.stdin.fileno(), 65536):
                    upstream.sendall(chunk)
                upstream.shutdown(socket.SHUT_WR)
            except OSError:
                with suppress(OSError):
                    upstream.shutdown(socket.SHUT_RDWR)

        Thread(target=upload, daemon=True).start()
        with suppress(BrokenPipeError):
            while chunk := upstream.recv(65536):
                output = memoryview(chunk)
                while output:
                    output = output[os.write(sys.stdout.fileno(), output):]


def flush_filesystems():
    mounted = set()
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        mount, filesystem = line.split(" - ", 1)
        if filesystem.split()[0] in ("nfs", "nfs4"):
            mounted.add(mount.split()[4])
    for path in ("/", "/mnt/storage", "/mnt/exchange"):
        if path == "/" or path in mounted:
            subprocess.run(["/usr/bin/sync", "-f", path], check=True, timeout=15)


def ssh_lock(exclusive=False):
    """The root-owned key file doubles as admission for owner SSH sessions."""
    if ADMIN_KEYS.is_symlink() or not stat_is_root_owned(ADMIN_KEYS):
        raise ValueError("Unsafe owner SSH keys")
    lock = ADMIN_KEYS.open("r")
    try:
        fcntl.flock(lock, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
    except BaseException:
        lock.close()
        raise
    return lock


def admin_shell():
    with ssh_lock() as lock:
        # Keep admission through shell children, including background jobs after logout.
        os.set_inheritable(lock.fileno(), True)
        command = os.environ.get("SSH_ORIGINAL_COMMAND")
        args = ["bash", "-c", command] if command else ["-bash"]
        os.execv("/bin/bash", args)


def main():
    os.umask(0o077)
    # SSH cannot supply this local serial TTY without one of sshd's environment markers.
    if (not any(key in os.environ for key in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_ORIGINAL_COMMAND"))
            and sys.stdin.isatty() and sys.stdout.isatty() and os.ttyname(0) == "/dev/ttyS0"):
        os.execv("/bin/bash", ["-bash"])
    op = os.environ.get("SSH_ORIGINAL_COMMAND")
    name = pwd.getpwuid(os.getuid()).pw_name
    runtime = Path(f"/run/harness-web-{name}")
    if not stat_is_root_owned(Path("/etc/ssh/sshd_config.d/10-harness-lifecycle.conf")):
        raise ValueError("Managed SSH enrollment is missing")
    # A user manager or system bus can provide a process entry point outside Harness.
    if any(path.exists() for path in (
        Path(f"/run/user/{os.getuid()}/systemd/private"), Path("/run/dbus/system_bus_socket"),
    )):
        raise ValueError("Unexpected guest process manager")
    # Only sshd's root-owned authorized_keys command selects owner access.
    # SSH_ORIGINAL_COMMAND is client-controlled and must never select this mode.
    if sys.argv[1:] == ["-c", "vmnook-admin-shell"]:
        admin_shell()
        return 0
    if op == "idle-guard":
        with ssh_lock(exclusive=True):
            print("ready", flush=True)
            sys.stdin.buffer.read(1)
        return 0
    if op == "ready":
        owner_cookie(runtime)
        return 0
    if op == "flush":
        flush_filesystems()
        return 0
    if op == "web-cookie":
        jar = MozillaCookieJar(str(owner_cookie(runtime)))
        jar.load()
        print("; ".join(f"{cookie.name}={cookie.value}" for cookie in jar))
        return 0
    if op == "web-tunnel":
        web_tunnel()
        return 0
    if op == "probe":
        if ADMIN_KEYS.exists():
            try:
                with ssh_lock(exclusive=True):
                    pass
            except BlockingIOError:
                print(json.dumps({"result": "busy", "sessions": None}))
                return 1
        raw = sys.stdin.buffer.read(MAX_PROBE_REQUEST + 1)
        if len(raw) > MAX_PROBE_REQUEST:
            raise ValueError("Probe request is too large")
        request = json.loads(raw)
        budget = request["budget"]
        if type(budget) is not int or not 1 <= budget <= MAX_PROBE_BUDGET:
            raise ValueError("Invalid probe budget")
        jar = owner_cookie(runtime)
        pid = Path(f"/run/harness-web@{name}.service.pid").read_text().strip()
        result = subprocess.run(
            ["/usr/local/bin/check-harness-activity", "--port", "8765",
             "--cookie-jar", str(jar), "--pid", pid, "--budget", str(budget), "--json"], check=False,
        )
        return result.returncode
    if op in ("rpc", "web-rpc"):
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        if len(raw) > MAX_REQUEST:
            return 64
        request = json.loads(raw)
        method = request["method"]
        allowed = method in RPC_METHODS if op == "rpc" else web_rpc_allowed(request)
        if not allowed:
            print("RPC method is outside the managed ingress allowlist", file=sys.stderr)
            return 64
        jar = owner_cookie(runtime)
        # A received HTTP response settles the admission. A transport failure
        # remains ambiguous to the controller even if the client disconnected.
        curl("--cookie", str(jar), "--header", "Content-Type: application/json",
             "--data-binary", "@-", "--write-out", "\n%{http_code}\n",
             ORIGIN + "/api/" + method, input=raw)
        return 0
    return 64


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print(f"Harness access failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(2)
