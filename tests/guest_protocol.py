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
        assert self.headers["Cookie"] == "owner=synthetic"
        assert self.headers["Origin"] == "http://127.0.0.1:8765"
        payload = self.rfile.read(int(self.headers["Content-Length"]))
        REQUESTS.append((self.path, json.loads(payload)))
        if self.path == "/api/session/create":
            self.close_connection = True
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)


with tempfile.TemporaryDirectory() as temporary, ThreadingHTTPServer(("127.0.0.1", 8765), Harness) as upstream:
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
    probe = run("probe", b'{"budget":1}')
    assert (probe.returncode, json.loads(probe.stdout)) == (2, {"result": "unknown", "sessions": None}), probe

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

    with subprocess.Popen(
        [*command, "/usr/local/bin/harness-lifecycle-access"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        env={**os.environ, "SSH_ORIGINAL_COMMAND": "idle-guard"},
    ) as guard:
        assert guard.stdout.readline() == b"ready\n"
        probe = run("probe", b'{"budget":1}')
        assert (probe.returncode, json.loads(probe.stdout)) == (1, {"result": "busy", "sessions": None}), probe
        guard.stdin.close()
        assert guard.wait(timeout=5) == 0
    upstream.shutdown()

print("Guest UID, login-shell aliases, readiness, RPC framing and idle guard pass")
