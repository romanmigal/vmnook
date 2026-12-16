"""Run the release ELF as a guest UID in a disposable Linux container."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time

UID = 65534
BODY = b'{"ok":true}'
REQUESTS = []


class Harness(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_HEAD(self):
        self.send_response(200 if self.headers.get("Cookie") == "owner=synthetic" else 401)
        self.end_headers()

    def do_GET(self):
        if self.path == "/web-tunnel":
            self.wfile.write(b"\x89\x00")
            self.rfile.read(1)
            return
        assert self.path == "/?token=synthetic"
        self.send_response(200)
        self.send_header("Set-Cookie", "owner=synthetic; Path=/; HttpOnly")
        self.end_headers()

    def do_POST(self):
        allow_disconnect = self.server.testing_deadline
        assert self.headers["Cookie"] == "owner=synthetic"
        assert self.headers["Origin"] == "http://127.0.0.1:8765"
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        REQUESTS.append((self.path, payload))
        if self.path == "/api/session/create":
            self.close_connection = True
            return
        body = BODY
        if payload.get("type") == "client-request":
            method = payload["method"]
            assert self.path == "/api/" + method
            value = self.server.probe_reply(method, payload["payload"]["args"])
            body = json.dumps({"type": "server-response", "rpcId": payload["rpcId"],
                               "result": {"ok": True, "value": value}}).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # The deadline test deliberately closes slow requests.
            if not allow_disconnect:
                raise


def check_terminal_activity(root, upstream, run):
    # Model DSH's interactive Bash, including a ')' in the main process name.
    main = root / "proc/10"
    shell = root / "proc/21"
    group = root / "sys/fs/cgroup/harness"
    private = root / "tmp/dsh-shell-abc123"
    for path in (main, shell, group, private):
        path.mkdir(parents=True)
    (root / "run/harness-web@sample.service.pid").write_text("10\n")
    (main / "stat").write_text("10 (web) main) S" + " 0" * 18 + " 100\n")
    (main / "cgroup").write_text("0::/harness\n")
    members = group / "cgroup.procs"
    members.write_text("10\n21\n")
    stat = "21 (bash) S 10 21 21 34816 21" + " 0" * 13 + " 110\n"
    (shell / "stat").write_text(stat)
    (shell / "exe").symlink_to("/usr/bin/bash")
    (shell / "cmdline").write_bytes(b"/bin/bash\0--rcfile\0/tmp/dsh-shell-abc123/bashrc\0-i\0")
    marker = private / "state"
    marker.write_text("21:1:idle\n")
    for path, mode in [(private, 0o700), (marker, 0o600)]:
        path.chmod(mode)
        os.chown(path, UID, UID)

    state = dict(running=False, active=True, pendingInput=[], queue=[])
    terminal = dict(origin="user", control="user", state="running", shell=dict(path="/bin/bash", args=["-i"]))
    terminals = [terminal]
    during_probe = None

    def reply(method, args):
        if method == "session/list":
            return {"items": [{"sessionId": "s", "running": False}]}
        if method == "session/state":
            assert args == {"request": {"sessionId": "s"}}
            return state
        assert method == "terminal/list" and args == {"sessionId": "s"}
        if during_probe:
            during_probe()
        return terminals

    upstream.probe_reply = reply

    def expect(result, sessions=None, budget=5):
        probe = run("probe", json.dumps({"budget": budget}).encode())
        assert (probe.returncode, json.loads(probe.stdout)) == (
            {"idle": 0, "busy": 1, "unknown": 2}[result], {"result": result, "sessions": sessions}
        ), probe

    expect("idle", 1)
    marker.write_text("21:1:busy")
    expect("busy")
    for record in ("21:1:unknown\n", "99:1:idle\n", "21:idle\n", "", "21:1:idle\nextra"):
        marker.write_text(record)
        expect("unknown")
    marker.write_text("21:1:idle\n")
    real = marker.rename(private / "original")
    expect("unknown")
    marker.symlink_to("original")
    expect("unknown")
    real.replace(marker)
    argv = (shell / "cmdline").read_bytes()
    (shell / "cmdline").write_bytes(argv.replace(b"dsh-shell-", b"changed-"))
    expect("unknown")
    (shell / "cmdline").write_bytes(argv)
    for changed in ("R 10 21 21 34816 21", "S 11 21 21 34816 21", "S 10 21 21 34816 22"):
        (shell / "stat").write_text(stat.replace("S 10 21 21 34816 21", changed))
        expect("busy")
    (shell / "stat").write_text(stat)
    # A background job keeps the VM awake even when the prompt has returned.
    members.write_text("10\n21\n22\n")
    expect("busy")
    members.write_text("10\n21\n")
    for field, value in (("running", True), ("queue", [1]), ("pendingInput", [1])):
        original = state[field]
        state[field] = value
        expect("busy", 1)
        state[field] = original
    for field in ("origin", "control"):
        terminal[field] = "agent"
        expect("busy", 1)
        terminal[field] = "user"
    terminals.clear()
    expect("busy", 1)
    terminals.append(terminal)
    during_probe = lambda: members.write_text("10\n21\n22\n")
    expect("busy", 1)
    members.write_text("10\n21\n")
    during_probe = lambda: marker.write_text("21:2:idle\n")
    expect("busy", 1)
    during_probe = None
    expect("idle", 1)

    # Each session must issue both RPCs concurrently. The barrier catches
    # sequential calls without relying on precise timings on a loaded runner.
    pairs = {str(i): threading.Barrier(2, timeout=2) for i in range(12)}

    def delayed_reply(method, args):
        if method == "session/list":
            return {"items": [{"sessionId": key, "running": False} for key in pairs]}
        key = args.get("request", args)["sessionId"]
        try:
            pairs[key].wait()
        except threading.BrokenBarrierError:
            return None
        time.sleep(delay)
        if method == "session/state":
            return state
        return terminals if key == "0" else []

    upstream.probe_reply = delayed_reply
    delay = 0.05
    expect("idle", len(pairs))
    # Three batches at 400 ms each exceed one shared second, even though
    # every individual request would finish inside a fresh one-second budget.
    delay = 0.4
    upstream.testing_deadline = True
    expect("unknown", len(pairs), budget=1)
    upstream.testing_deadline = False
    upstream.probe_reply = lambda method, args: None if method == "terminal/list" else reply(method, args)
    expect("unknown", 1)
    upstream.probe_reply = reply
    members.write_text("10\n")
    REQUESTS.clear()
    expect("idle", 1)
    assert [path for path, _ in REQUESTS] == ["/api/session/list", "/api/session/state"]


class HarnessServer(ThreadingHTTPServer):
    testing_deadline = False
    request_queue_size = 16  # Up to two simultaneous requests per session in a batch of four.


with tempfile.TemporaryDirectory() as temporary, HarnessServer(("127.0.0.1", 8765), Harness) as upstream:
    root = Path(temporary)
    root.chmod(0o755)
    installed = root / "usr/local/bin/vmnook"
    installed.parent.mkdir(parents=True)
    shutil.copyfile(sys.argv[1], installed)
    installed.chmod(0o755)
    alias = installed.with_name("harness-lifecycle-access")
    os.link(installed, alias)
    os.link(installed, installed.with_name("-harness-lifecycle-access"))
    assert alias.stat().st_ino == installed.stat().st_ino
    (root / "etc/ssh/sshd_config.d").mkdir(parents=True)
    (root / "etc/passwd").write_text("sample:x:65534:65534::/home/sample:/usr/local/bin/harness-lifecycle-access\n")
    (root / "etc/ssh/sshd_config.d/10-harness-lifecycle.conf").touch()
    (root / "etc/ssh/harness-admin.keys").touch()
    runtime = root / "run/harness-web-sample"
    runtime.mkdir(parents=True)
    runtime.chmod(0o700)
    os.chown(runtime, UID, UID)
    (runtime / "launch.log").write_text("dsh web: http://127.0.0.1:8765/?token=synthetic\n")
    (root / "run/harness-web@sample.service.pid").write_text("999999\n")

    command = ["chroot", f"--userspec={UID}:{UID}", str(root)]
    thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    thread.start()

    def run(op, data=b"", entry="harness-lifecycle-access"):
        return subprocess.run(
            [*command, f"/usr/local/bin/{entry}"], input=data, capture_output=True,
            env={**os.environ, "SSH_ORIGINAL_COMMAND": op}, timeout=15,
        )

    denied = run("vmnook-admin-shell")
    assert denied.returncode == 64, denied
    ready = run("ready", entry="-harness-lifecycle-access")
    assert (ready.returncode, ready.stdout) == (0, b""), ready
    cookie = run("web-cookie")
    assert (cookie.returncode, cookie.stdout) == (0, b"owner=synthetic\n"), cookie
    denied = run("web-rpc", b'{"method":"terminal/create"}')
    assert denied.returncode == 64 and not REQUESTS, denied
    request = run("rpc", b'{"method":"session/list"}')
    assert (request.returncode, request.stdout) == (0, BODY + b"\n200\n"), request
    assert REQUESTS == [("/api/session/list", {"method": "session/list"})]
    lost_reply = run("web-rpc", b'{"method":"session/create"}')
    assert (lost_reply.returncode, lost_reply.stdout, lost_reply.stderr) == (
        2, b"", b"Harness access failed: CalledProcessError\n"
    ), lost_reply
    assert REQUESTS[1:] == [("/api/session/create", {"method": "session/create"})]
    denied = run("web-terminal-rpc", b'{"method":"session/create"}')
    assert denied.returncode == 64 and len(REQUESTS) == 2, denied
    terminal = run("web-terminal-rpc", b'{"method":"terminal/create"}')
    assert (terminal.returncode, terminal.stdout) == (0, BODY + b"\n200\n"), terminal
    assert REQUESTS[-1] == ("/api/terminal/create", {"method": "terminal/create"})
    answer = run("web-rpc", b'{"method":"userQuestions/answer"}')
    assert (answer.returncode, answer.stdout) == (0, BODY + b"\n200\n"), answer
    assert REQUESTS[-1] == ("/api/userQuestions/answer", {"method": "userQuestions/answer"})
    # An absent main PID ends the probe before it calls the session API.
    previous_requests = len(REQUESTS)
    probe = run("probe", b'{"budget":1}')
    assert (probe.returncode, json.loads(probe.stdout)) == (2, {"result": "unknown", "sessions": None}), probe
    assert len(REQUESTS) == previous_requests

    with subprocess.Popen(
        [*command, "/usr/local/bin/harness-lifecycle-access"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        env={**os.environ, "SSH_ORIGINAL_COMMAND": "web-tunnel"},
    ) as tunnel:
        try:
            tunnel.stdin.write(b"GET /web-tunnel HTTP/1.0\r\n\r\n")
            tunnel.stdin.flush()
            received = []
            reader = threading.Thread(target=lambda: received.append(tunnel.stdout.read(2)))
            reader.start()
            reader.join(3)
            assert received == [b"\x89\x00"], "WebSocket ping did not arrive while the tunnel was open"
            tunnel.stdin.close()
            assert tunnel.wait(timeout=5) == 0
        finally:
            if tunnel.poll() is None:
                tunnel.kill()

    # Simulate the exclusive guard restored from a snapshot. The shell must
    # wait before executing even the first command and preserve its exit code.
    (root / "bin").mkdir()
    shutil.copy("/bin/busybox.static", root / "bin/busybox")
    (root / "bin/bash").write_text('#!/bin/busybox sh\nexec /bin/busybox sh "$@"\n')
    (root / "bin/bash").chmod(0o755)
    with subprocess.Popen(
        [*command, "/usr/local/bin/harness-lifecycle-access"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        env={**os.environ, "SSH_ORIGINAL_COMMAND": "idle-guard"},
    ) as guard:
        assert guard.stdout.readline() == b"ready\n"
        probe = run("probe", b'{"budget":1}')
        assert (probe.returncode, json.loads(probe.stdout)) == (1, {"result": "busy", "sessions": None}), probe
        with subprocess.Popen(
            [*command, "/usr/local/bin/harness-lifecycle-access", "-c", "vmnook-admin-shell"],
            env={**os.environ, "SSH_ORIGINAL_COMMAND": "echo once; exit 42"},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as shell:
            time.sleep(0.3)
            waiting = shell.poll() is None
            guard.stdin.close()
            assert guard.wait(timeout=5) == 0
            out, err = shell.communicate(timeout=5)
            assert waiting and (shell.returncode, out, err) == (42, b"once\n", b""), (shell.returncode, out, err)
    check_terminal_activity(root, upstream, run)
    upstream.shutdown()

print("Guest UID, login-shell aliases, readiness, RPC framing, idle guard and terminal activity pass")
