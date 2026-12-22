"""HTTPS Gateway fixture shared by the ARM64 factory protocol exercise."""
import base64
import ctypes
import fcntl
import hashlib
import hmac
import http.client
import http.server
import itertools
import json
import os
import select
import socket
import ssl
import subprocess
import threading
import time
import urllib.parse
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager


@contextmanager
def expect_open(path):
    # These fixtures run on Linux. An open event survives even a failed
    # nonblocking flock whose descriptor has already been closed.
    libc = ctypes.CDLL(None, use_errno=True)
    in_open = 0x20
    with os.fdopen(libc.inotify_init1(os.O_CLOEXEC), "rb") as events:
        if libc.inotify_add_watch(events.fileno(), os.fsencode(path), in_open) < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code), path)
        yield
        assert select.select([events], [], [], 5)[0], f"no open of {path.name}"


@contextmanager
def contend_with_exclusive_lock(path):
    with path.open() as contender:
        try:
            fcntl.flock(contender, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise AssertionError(f"expected exclusive lock on {path.name}")
    with expect_open(path):
        yield


@contextmanager
def during_automatic_backup(root, public, vm, *, starts=True):
    # The fixture's systemctl pauses after the initial wake check, with
    # admission held. Resume the backup only once a starter is waiting.
    store = root / "tmp/wake-backup" / vm
    wake = root / "srv/ssd/vms" / vm / ".lifecycle/wake.lock"
    block = root / "tmp" / f"block-backup-firecracker-{vm}.service"
    block.touch()

    def resume_backup():
        with wake.open() as probe:
            deadline = time.monotonic() + 3
            while True:
                try:
                    fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    break
                fcntl.flock(probe, fcntl.LOCK_UN)
                assert time.monotonic() < deadline, "no waiting startup"
                time.sleep(0.005)
        # Keep a second waiter until the caller has checked the start result.
        # The hook must still be waiting, not finished with a full generation.
        fcntl.flock(waiter, fcntl.LOCK_SH)
        block.unlink()

    backup = [*public, "host", "vm-disk-backup", "snapshot", "--stop-post", vm, "/tmp/wake-backup"]
    with expect_open(block):
        job = subprocess.Popen(backup, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    with job, wake.open() as waiter:
        try:
            yield resume_backup
            assert job.poll() is None
            assert not any(store.glob("*/manifest.json"))
        finally:
            fcntl.flock(waiter, fcntl.LOCK_UN)
            block.unlink(missing_ok=True)
        out, err = job.communicate(timeout=40)
        assert job.returncode == 0, (out, err)
    generations = [p for p in store.iterdir() if p.is_dir()]
    if starts:
        assert "wake requested, backup deferred" in out and not generations, (out, err)
    else:
        assert generations == [root / out.strip().lstrip("/")], (out, err)
        assert (generations[0] / "manifest.json").is_file()


def frame(opcode, payload, masked=False):
    assert len(payload) < 65536
    mask = b"mask" if masked else b""
    if masked:
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    size = len(payload)
    extended = size.to_bytes(2, "big") if size >= 126 else b""
    return bytes([0x80 | opcode, min(size, 126) | (0x80 if masked else 0)]) + extended + mask + payload


def read_frame(stream):
    head = stream.read(2)
    if not head:
        return None, b""
    opcode, size = head
    masked = size & 0x80
    size &= 0x7f
    if size >= 126:
        size = int.from_bytes(stream.read(2 if size == 126 else 8), "big")
    mask = stream.read(4) if masked else b""
    body = stream.read(size)
    if masked:
        body = bytes(byte ^ mask[index % 4] for index, byte in enumerate(body))
    return opcode & 0xf, body


def accept(key):
    return base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())


def check_gateway(root, public, vm, password):
    deliveries = []
    home_requests = []
    reject_home = threading.Event()
    serve_html = threading.Event()
    asset_connections = []
    stale_requests = []
    connections = itertools.count()
    new_guest = root / "tmp/gateway-next-guest"
    lose_upload_reply = threading.Event()
    answer_seen = threading.Event()
    acknowledge = threading.Event()
    late_frame = threading.Event()
    reject_events_once = {"submit", "allow"}
    simultaneous_assets = threading.Barrier(2, timeout=3)
    created_sessions = root / "tmp/rpc-created-sessions"
    registry = root / f"srv/ssd/vms/{vm}/.lifecycle/registry.json"
    preview = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGOQCJgGAAGCAP/lJgguAAAAAElFTkSuQmCC")
    # Add a metadata chunk to exercise a PNG larger than the normal RPC size limit.
    metadata = b"tEXtComment\0" + b"x" * (1 << 20)
    chunk = (len(metadata) - 4).to_bytes(4, "big") + metadata + zlib.crc32(metadata).to_bytes(4, "big")
    image = preview[:-12] + chunk + preview[-12:]
    attachment = {"attachmentId": "sha256:" + hashlib.sha256(preview).hexdigest(),
                  "mediaType": "image/png", "width": 1, "height": 1, "bytes": len(preview)}
    receipt = {"ok": True, "value": {"receiptId": "fixture-image", "image": attachment}}
    upload = "/api/session/uploadFileBinary?sessionId=fixture&mediaType=image%2Fpng&name=Screen+Shot.png"
    note = b"fixture attachment\n"
    file_upload = "/api/session/uploadFileBinary?sessionId=fixture&name=notes.txt"
    file_receipt = {"ok": True, "value": {"receiptId": "fixture-file", "file": {
        "attachmentId": "sha256:" + hashlib.sha256(note).hexdigest(),
        "name": "notes.txt", "bytes": len(note)}}}
    office_type = "multipart/form-data; boundary=office-preview"
    # Exercise an Office reply beyond the ordinary RPC time and size limits.
    office_preview = b"".join((
        b"--office-preview\r\nContent-Disposition: form-data; name=pdf\r\n",
        b"Content-Type: application/pdf\r\n\r\n%PDF-1.7\r\n",
        b"\0" * (64 << 20),
        b"\r\n--office-preview--\r\n",
    ))

    class Upstream(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def setup(self):
            super().setup()
            self.connection_id = next(connections)
            self.new = new_guest.exists()

        def stale(self):
            if self.new == new_guest.exists():
                return False
            stale_requests.append((self.connection_id, self.path))
            # BusyBox nc keeps the local half open after TCP EOF. A broken
            # status line makes the disconnect visible without a timeout.
            self.wfile.write(b"HTTP/1.1 \r\n")
            self.close_connection = True
            return True

        def reply(self, body, content_type="application/json"):
            expected = "guest-fixture=renewed" if self.new else "guest-fixture=trusted"
            assert self.headers["Cookie"] == expected
            assert self.headers["Origin"] == "http://127.0.0.1:8765", self.headers
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            data = self.rfile.read(int(self.headers["Content-Length"]))
            if self.stale():
                return
            if self.path in (upload, file_upload):
                assert self.headers["Content-Type"] == "application/octet-stream"
                deliveries.append((self.path, None))
                if self.path == upload:
                    assert data == image
                    if lose_upload_reply.is_set():
                        self.wfile.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n?\r\n")
                        self.close_connection = True
                        return
                    self.reply(json.dumps(receipt).encode())
                else:
                    assert data == note
                    self.reply(json.dumps(file_receipt).encode())
                return
            envelope = json.loads(data)
            deliveries.append((self.path, envelope))
            if self.path == "/api/officeKit/render":
                time.sleep(11)
                self.reply(office_preview, office_type)
                return
            if self.path == "/api/$events/result":
                event_id = envelope["payload"]["args"]["eventId"]
                if event_id == "deny" and not answer_seen.is_set():
                    answer_seen.set()
                    assert acknowledge.wait(8)
                result = {"ok": True}
                if event_id in reject_events_once:
                    reject_events_once.remove(event_id)
                    result = {"ok": False, "error": {"code": "fixture/answer-refused",
                                                     "message": "Fixture refused the answer", "details": {}}}
                self.reply(json.dumps({"type": "server-response", "rpcId": envelope["rpcId"],
                                       "result": result}).encode())
                return
            if self.path == "/api/commands/list":
                self.reply(json.dumps({"type": "server-response", "rpcId": envelope["rpcId"],
                                       "result": {"ok": True, "value": [{"name": "help", "description": "Help"}]}}).encode())
                return
            if self.path == "/api/session/attachment":
                assert envelope["payload"]["args"]["request"]["attachment"] == attachment
                self.reply(json.dumps({"type": "server-response", "rpcId": envelope["rpcId"],
                                       "result": {"ok": True, "value": {"attachment": attachment,
                                                                      "data": base64.b64encode(preview).decode()}}}).encode())
                return
            if self.path == "/api/session/list" and created_sessions.exists():
                self.reply(json.dumps({"sessions": created_sessions.read_text().splitlines()}).encode())
                return
            self.reply(b'{"passive":true}')

        def do_GET(self):
            if self.stale():
                return
            if self.path == "/":
                home_requests.append(self.connection_id)
                if reject_home.is_set():
                    self.send_response(401)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if serve_html.is_set():
                    self.reply(b'<html><head></head><body><div id="root"></div></body></html>',
                               "text/html; charset=utf-8")
                    return
            elif self.path.startswith("/assets/concurrent-"):
                asset_connections.append(self.connection_id)
                simultaneous_assets.wait()
                self.reply(b"asset")
                return
            if self.path != "/api/remote.mux":
                self.reply(b'{"home":true}')
                return
            expected = "guest-fixture=renewed" if self.new else "guest-fixture=trusted"
            assert self.headers["Cookie"] == expected
            self.send_response(101)
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "websocket")
            self.send_header("Sec-WebSocket-Accept", accept(self.headers["Sec-WebSocket-Key"]).decode())
            self.end_headers()
            self.close_connection = True
            try:
                while True:
                    opcode, body = read_frame(self.rfile)
                    if opcode == 9:
                        self.wfile.write(frame(10, body))
                    elif opcode != 1:
                        return
                    else:
                        value = json.loads(body)
                        deliveries.append(("ws", value))
                        if value.get("endpoint") == "$events":
                            items = [{"type": "ready", "clientId": "question-client", "host": {"home": "/home/fixture"}}]
                            for event_id, event, request in (
                                ("submit", "user-questions/request", {"questions": [{"id": "q", "question": "Choose", "options": [{"label": "A"}]}]}),
                                ("skip", "user-questions/request", {"questions": [{"id": "q", "question": "Choose"}]}),
                                ("permission", "user-questions/request", {"questions": [{"id": "q", "intent": {"kind": "approval"}}]}),
                                ("allow", "approval/request", {"toolName": "fixture", "reason": "Test allow"}),
                                ("deny", "approval/request", {"toolName": "fixture", "reason": "Test deny"}),
                            ):
                                items.append({"type": "waterfall", "eventId": event_id, "event": event,
                                              "agentId": "session", "request": request})
                            for item in items:
                                self.wfile.write(frame(1, json.dumps({"type": "item", "streamId": value["streamId"],
                                                                    "value": item}).encode()))
                            if value["streamId"] == "old":
                                assert late_frame.wait(8)
                                self.wfile.write(frame(1, b'{"type":"late"}'))
                        else:
                            self.wfile.write(frame(1, b'{"type":"ack"}'))
            except (BrokenPipeError, ConnectionResetError):
                return

    gateway_dir = root / "etc/harness-gateway"
    cert, key = gateway_dir / "host.crt", gateway_dir / "host.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-out", cert, "-keyout", key], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    secret = bytes(range(32))
    key_path = gateway_dir / "session.key"
    key_path.write_bytes(secret)
    key_path.chmod(0o600)
    config = gateway_dir / f"{vm}.json"
    original_config = config.read_bytes()
    store = gateway_dir / "users.yaml"
    original_store = store.read_bytes()
    accounts = json.loads(original_store)
    accounts["terminal-fixture"] = accounts["fixture"]
    policy = root / "etc/vm-lifecycle/policy" / f"{vm}.json"
    original_policy = policy.read_bytes()

    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    origin = f"https://localhost:{port}"
    config.write_text(json.dumps({"origin":origin, "listen":"127.0.0.1",
                                  "certificate":"/etc/harness-gateway/host.crt",
                                  "key":"/etc/harness-gateway/host.key",
                                  "terminal_user":"terminal-fixture", "approval_user":"fixture"}))
    tls = ssl.create_default_context(cafile=str(cert))

    def request(method="GET", path="/", body=None, headers=None, *, timeout=5):
        link = http.client.HTTPSConnection("localhost", port, context=tls, timeout=timeout)
        try:
            link.request(method, path, body=body, headers=headers or {})
            response = link.getresponse()
            return response.status, {key.lower():value for key, value in response.getheaders()}, response.read()
        finally:
            link.close()

    @contextmanager
    def server():
        shell = """
/bin/busybox mkdir -p "/proc/$$"
printf '1 (gateway) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 88\n' > "/proc/$$/stat"
exec /usr/local/bin/vmnook host harness-gateway "$1" --config "/etc/harness-gateway/$1.json"
"""
        with subprocess.Popen([*public[:-1], "/bin/busybox", "sh", "-ec", shell, "gateway", vm],
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    try:
                        assert request(path="/login")[0] == 200
                        break
                    except ConnectionError:
                        assert process.poll() is None, process.stderr.read()
                        time.sleep(0.05)
                else:
                    raise TimeoutError("Gateway TLS listener did not start")
                yield process
            finally:
                process.terminate()
                _, logs = process.communicate(timeout=10)
                assert password not in logs and b"fixture-unlogged-body" not in logs, logs

    def check_shutdown():
        def connect():
            return tls.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=15),
                                   server_hostname="localhost")

        with server() as process, connect() as partial, connect() as accepted:
            partial.sendall(b"GET /login HTTP/1.1\r\n")
            accepted.sendall((
                f"POST /login HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: {origin}\r\n"
                "Content-Type: application/x-www-form-urlencoded\r\n"
                "Expect: 100-continue\r\nContent-Length: 1\r\n\r\n"
            ).encode())
            # The handler is reading the body before we signal shutdown.
            with accepted.makefile("rb") as stream:
                assert stream.readline().startswith(b"HTTP/1.1 100 ")
                assert stream.readline() == b"\r\n"
                process.terminate()
                assert partial.recv(1) == b""
                assert process.poll() is None
                accepted.sendall(b"x")
                assert stream.readline().startswith(b"HTTP/1.1 400 ")
            assert process.wait(timeout=5) == 0

    def sign_in(username="fixture"):
        form = urllib.parse.urlencode({"username":username, "password":password.decode()})
        return request("POST", "/login", form, {
            "Content-Type":"application/x-www-form-urlencoded","Origin":origin,
        })

    def check_portal():
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            portal_port = reservation.getsockname()[1]
        portal_origin = f"https://localhost:{portal_port}"

        def portal_request(method="GET", body=None, *, source=portal_origin):
            headers = {"Content-Type":"application/x-www-form-urlencoded", "Origin":source} if body else {}
            link = http.client.HTTPSConnection("localhost", portal_port, context=tls, timeout=5)
            try:
                link.request(method, "/login", body, headers)
                response = link.getresponse()
                return response.status, {key.lower():value for key, value in response.getheaders()}, response.read()
            finally:
                link.close()

        def credentials(name, secret=password, username="fixture"):
            return urllib.parse.urlencode({"vm":name, "username":username, "password":secret.decode()})

        broken = gateway_dir / "aaa-broken.json"
        broken.write_text(json.dumps({**json.loads(config.read_bytes()), "certificate":"/missing.crt"}))
        with subprocess.Popen([*public[:-1], "/usr/local/bin/vmnook", "host", "harness-portal", "--port", str(portal_port)],
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
            try:
                deadline = time.monotonic() + 10
                while True:
                    try:
                        status, headers, page = portal_request()
                        assert status == 200 and b'name="vm"' not in page and b'name="username"' in page, page
                        assert headers["referrer-policy"] == "same-origin"
                        break
                    except ConnectionError:
                        if process.poll() is not None or time.monotonic() >= deadline:
                            raise
                        time.sleep(0.05)
                assert portal_request("POST", credentials(vm), source="https://other.invalid")[0] == 403
                assert portal_request("POST", credentials(vm), source="null")[0] == 403
                assert portal_request("POST", credentials("../outside"))[0] == 401
                assert portal_request("POST", credentials("missing"))[0] == 401
                assert portal_request("POST", credentials(vm, b"wrong-password"))[0] == 401
                foreign = {**accounts["fixture"], "vms":["another-vm"]}
                store.write_text(json.dumps({**accounts, "foreign-fixture":foreign}))
                try:
                    assert portal_request("POST", credentials(vm, username="foreign-fixture"))[0] == 401
                finally:
                    store.write_text(json.dumps(accounts))
                status, headers, _ = portal_request("POST", credentials(vm))
                assert status == 303 and headers["location"] == f"{origin}/", (status, headers)
                assert headers["cache-control"] == "no-store"
                cookie = headers["set-cookie"].split(";", 1)[0]
                envelope = json.dumps({"type":"client-request", "method":"session/list", "rpcId":"portal-test"})
                status, _, text = request("POST", "/api/session/list", envelope,
                                          {"Cookie":cookie, "Origin":origin, "Content-Type":"application/json"})
                assert status == 503 and b"Harness is sleeping" in text, (status, text)
            finally:
                process.terminate()
                _, logs = process.communicate(timeout=10)
                broken.unlink()
                assert b"Skipping Gateway aaa-broken for portal TLS" in logs, logs
                assert password not in logs and b"wrong-password" not in logs, logs

    @contextmanager
    def websocket(token):
        with tls.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5),
                             server_hostname="localhost") as ws, ws.makefile("rb") as stream:
            challenge = base64.b64encode(os.urandom(16)).decode()
            ws.sendall((f"GET /api/remote.mux HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: {origin}\r\n"
                        f"Cookie: {token}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                        f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {challenge}\r\n\r\n").encode())
            assert stream.readline().startswith(b"HTTP/1.1 101")
            result_headers = {}
            while line := stream.readline().strip():
                name, value = line.split(b":", 1)
                result_headers[name.lower()] = value.strip()
            assert result_headers[b"sec-websocket-accept"] == accept(challenge)
            yield ws, stream

    try:
        store.write_text(json.dumps(accounts))
        subprocess.run([*public, "policy", "bump", vm], check=True, capture_output=True)
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as upstream:
            (root / "tmp/gateway-upstream-port").write_text(str(upstream.server_port))
            thread = threading.Thread(target=upstream.serve_forever)
            thread.start()
            try:
                check_shutdown()
                with server():
                    assert request()[0] == 303
                    power = "/_vmnook/power"
                    assert request(path=power)[0] == 401
                    assert request(path="/login")[1]["referrer-policy"] == "same-origin"
                    assert request(path="/login", headers={"Host":"wrong.test"})[0] == 421
                    assert request("POST", "/login", headers={"Origin":origin,"origin":origin})[0] == 403
                    assert request("POST", "/login", headers={"Origin":"https://wrong.test"})[0] == 403
                    check_portal()
                    status, headers, _ = sign_in()
                    assert status == 303 and headers["location"] == "/", (status, headers)
                    cookie = headers["set-cookie"]
                    scope = json.dumps([origin, vm]).encode()
                    cookie_name = "__Host-Harness-" + hashlib.sha256(scope).hexdigest()
                    assert cookie.startswith(cookie_name + "=") and "Secure" in cookie and "SameSite=Strict" in cookie
                    token = cookie.split(";", 1)[0]
                    nonce, signature = token.split("=", 1)[1].split(".")
                    assert hmac.new(hmac.new(secret, scope, hashlib.sha256).digest(),
                                    nonce.encode(), hashlib.sha256).hexdigest() == signature
                    common = {"Cookie":token, "Origin":origin, "Content-Type":"application/json"}
                    assert request(path=power, headers={**common, "Origin":"https://wrong.test"})[0] == 403
                    assert request(path=power + "?vm=other", headers=common)[0] == 403
                    assert request("POST", power, b"", common)[0] == 403

                    def check_power(headers, expected):
                        status, fields, phase = request(path=power, headers=headers)
                        assert (status, phase) == (200, expected), (status, phase)
                        assert fields["cache-control"] == "no-store"

                    binary = {**common, "Content-Type": "application/octet-stream"}
                    rpc = lambda method: json.dumps({"method":method, "type":"client-request",
                                                    "rpcId":"fixture", "payload":"fixture-unlogged-body"})

                    def execute_command(line, headers, **extra):
                        payload = json.loads(rpc("commands/execute"))
                        payload["payload"] = {"args": {"line": line, "agentId": "fixture", "submittedAttachments": [], **extra}}
                        return request("POST", "/api/commands/execute", json.dumps(payload), headers)

                    assert request("POST", "/api/session/list", rpc("session/list"), common)[0] == 503
                    # Send only headers to verify the sleeping VM is detected before waiting for the body.
                    status, _, text = request("POST", upload, b"", {**binary, "Content-Length": str(len(image))})
                    assert status == 503 and b"Harness is sleeping" in text, (status, text)
                    assert not deliveries

                    def wake(path="/"):
                        assert request(path=path, headers=common)[0] == 202
                        return finish_wake()

                    def finish_wake():
                        deadline = time.monotonic() + 10
                        while time.monotonic() < deadline:
                            status, _, page = request(headers=common)
                            if status != 202:
                                return status, page
                            time.sleep(0.05)
                        raise TimeoutError("Gateway did not finish its guest wake")

                    # Restrict capacity for this wake and give the holder a separate process identity.
                    lifecycle_config = root / "etc/vm-lifecycle.json"
                    original_lifecycle_config = lifecycle_config.read_bytes()
                    slots = root / "run/vm-lifecycle/slots.json"
                    original_slots = slots.read_bytes()
                    holder = root / "proc/11/stat"
                    holder.parent.mkdir()
                    holder.write_text("11 (holder) S" + " 0" * 18 + " 99\n")
                    slots.write_text(json.dumps({"other-vm": ["fixture-boot", 11, "99"]}))
                    try:
                        options = json.loads(original_lifecycle_config)
                        options["max_running_vms"] = 1
                        lifecycle_config.write_text(json.dumps(options))
                        status, page = wake()
                        assert status == 503 and "Достигнут лимит работающих VM. Останови или усыпи одну и повтори.".encode() in page, (status, page)
                        # A prompt from an already open tab can also trigger a wake.
                        log = root / "tmp/rpc-deliveries"
                        before = log.read_bytes()
                        status, _, text = request("POST", "/api/session/prompt", rpc("session/prompt"), common)
                        assert status == 503 and b"VM limit" in text and b"not sent" in text, (status, text)
                        assert b"other-vm" not in text and log.read_bytes() == before
                    finally:
                        lifecycle_config.write_bytes(original_lifecycle_config)
                        slots.write_bytes(original_slots)
                        holder.unlink()
                        holder.parent.rmdir()
                    assert wake("/?retry=1") == (200, b'{"home":true}')
                    check_power(common, b"running")
                    serve_html.set()
                    try:
                        status, _, page = request(headers=common)
                        assert status == 200 and page.count(b'id="root"') == 1
                        assert page.count(b"/_vmnook/power") == 1 and b"</script></head>" in page
                        assert b"/_vmnook/power" not in request(path="/login")[2]
                    finally:
                        serve_html.clear()
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        first = pool.submit(request, path="/assets/concurrent-first.js", headers=common)
                        second = pool.submit(request, path="/assets/concurrent-second.js", headers=common)
                        assert first.result()[2] == second.result()[2] == b"asset"
                    # A second VMM can reuse the PID and network assignment.
                    @contextmanager
                    def next_process():
                        stat = root / "proc/9/stat"
                        original_stat = stat.read_text()
                        original_registry = registry.read_bytes()
                        state = json.loads(original_registry)
                        head, start = original_stat.rstrip().rsplit(None, 1)
                        assert state["process"][1:] == [9, start]
                        state["process"][2] = str(int(start) + 1)
                        try:
                            stat.write_text(f"{head} {state['process'][2]}\n")
                            registry.write_text(json.dumps(state))
                            new_guest.touch()
                            yield
                        finally:
                            new_guest.unlink(missing_ok=True)
                            stat.write_text(original_stat)
                            registry.write_bytes(original_registry)

                    assert len(set(asset_connections)) == 2
                    assert request(headers=common)[0] == 200
                    assert home_requests[-1] in asset_connections
                    before = len(home_requests)
                    cookie_unready = root / "tmp/gateway-cookie-unready"
                    with next_process(), ThreadPoolExecutor(max_workers=1) as pool:
                        # Send an asset request while wake owns admission. Only
                        # wake can get a cookie, so the asset must use its result.
                        block = root / "tmp/block-cookie"
                        entered = root / "tmp/cookie-entered"
                        try:
                            block.touch()
                            entered.touch()
                            with expect_open(entered):
                                assert request(headers=common)[0] == 202
                            cookie_unready.touch()
                            with contend_with_exclusive_lock(registry.parent / "admission.lock"):
                                asset = pool.submit(request, path="/assets/during-wake.js", headers=common)
                            block.unlink()
                            status, _, body = asset.result()
                            assert (status, body) == (200, b'{"home":true}'), (status, body)
                            reply = finish_wake()
                        finally:
                            block.unlink(missing_ok=True)
                            cookie_unready.unlink(missing_ok=True)
                            entered.unlink(missing_ok=True)
                        assert reply == (200, b'{"home":true}'), (reply, stale_requests)
                        assert not stale_requests
                        assert request(headers=common)[0] == 200
                        fresh = home_requests[before:]
                        assert len(fresh) == 2 and fresh[0] == fresh[1] and fresh[0] not in asset_connections, fresh

                    # Independent auth and guest readiness checks.
                    home_count = len(home_requests)
                    assert request(path="/assets/guest-unready.js",
                                   headers={**common, "Cookie": cookie_name + "=invalid"})[0] == 401
                    assert len(home_requests) == home_count
                    cookie_unready.touch()
                    try:
                        status, _, body = request(path="/assets/guest-unready.js", headers=common)
                        assert status == 503 and b"Harness is starting" in body, (status, body)
                        assert not stale_requests
                    finally:
                        cookie_unready.unlink()
                    unready = root / "tmp/gateway-tunnel-unready"
                    unready.touch()
                    try:
                        status, _, body = request(path="/assets/guest-unready.js", headers=common)
                        assert status == 503 and b"temporarily unavailable" in body, (status, body)
                    finally:
                        unready.unlink()
                    assert request(path="/", headers=common)[2] == b'{"home":true}'

                    # A different assignment also invalidates a live pool,
                    # even if all three process identity fields are unchanged.
                    metadata = registry.parent.parent / "vm.json"
                    original = metadata.read_bytes()
                    try:
                        assignment = json.loads(original)
                        assignment["assignment_generation"] += "-next"
                        metadata.write_text(json.dumps(assignment))
                        new_guest.touch()
                        assert wake() == (200, b'{"home":true}')
                    finally:
                        new_guest.unlink(missing_ok=True)
                        metadata.write_bytes(original)
                    assert wake() == (200, b'{"home":true}')
                    assert not stale_requests
                    assert request("POST", "/api/session/list", rpc("session/list"), common)[2] == b'{"passive":true}'
                    status, _, listed = request("POST", "/api/commands/list", rpc("commands/list"), common)
                    entries = json.loads(listed)["result"]["value"]
                    assert status == 200 and [entry["name"] for entry in entries] == ["force-suspend", "help"]
                    assert "confirm" in entries[0]["input"]["hint"]
                    status, _, refused = execute_command("/force-suspend", common)
                    assert status == 200 and json.loads(refused)["result"]["error"]["code"] == "vmnook/confirmation-required"
                    assert execute_command("/help", common)[0] == 403
                    assert execute_command("/force-suspend confirm", common, vm="another-vm")[0] == 403
                    assert execute_command("/force-suspend confirm", {**common, "Cookie": ""})[0] == 401
                    assert execute_command("/force-suspend confirm", {**common, "Origin": "https://wrong.test"})[0] == 403
                    assert request("POST", upload, b"", {**binary, "Origin": "https://wrong.test"})[0] == 403
                    assert request("POST", upload, b"", {**binary, "Cookie": ""})[0] == 401
                    assert request("POST", upload, b"", common)[0] == 415
                    assert request("POST", "/api/session/uploadFileBinary", b"", binary)[0] == 403
                    assert request("POST", "/api/session/uploadFileBinary?sessionId=", b"", binary)[0] == 403
                    assert request("POST", "/api/session/uploadFileBinary?sessionId=fixture&mediaType=text%2Fplain&name=notes.txt", b"", binary)[0] == 403
                    assert request("POST", upload + "&mediaType=image%2Fpng", b"", binary)[0] == 403
                    assert request("POST", file_upload + "&name=extra.txt", b"", binary)[0] == 403
                    assert request("POST", "/api/session/uploadFileBinary?sessionId=fixture&sessionId=fixture", b"", binary)[0] == 403
                    assert request("POST", "/api/session/uploadFileBinary?sessionId=fixture&extra=1", b"", binary)[0] == 403
                    status, _, staged = request("POST", upload, image, binary)
                    assert status == 200 and json.loads(staged) == receipt
                    # Accepted upload, then a lost response. Never replay a POST.
                    lose_upload_reply.set()
                    try:
                        assert request("POST", upload, image, binary)[0] == 503
                        assert deliveries.count((upload, None)) == 2
                    finally:
                        lose_upload_reply.clear()
                    status, _, staged_file = request("POST", file_upload, note, binary)
                    assert status == 200 and json.loads(staged_file) == file_receipt
                    read_image = json.loads(rpc("session/attachment"))
                    read_image["payload"] = {"args": {"request": {"sessionId": "fixture", "attachment": attachment}}}
                    status, _, stored = request("POST", "/api/session/attachment", json.dumps(read_image), common)
                    assert status == 200 and base64.b64decode(json.loads(stored)["result"]["value"]["data"]) == preview
                    assert request("POST", "/api/terminal/create", rpc("terminal/create"), common)[0] == 403
                    assert request("POST", "/api/terminal/environment", rpc("terminal/environment"), common)[0] == 403
                    status, headers, _ = sign_in("terminal-fixture")
                    assert status == 303
                    terminal_token = headers["set-cookie"].split(";", 1)[0]
                    terminal_headers = {**common, "Cookie":terminal_token}
                    for method in ("workspaceFiles/list", "workspaceFiles/read", "workspaceFiles/readBytes",
                                   "workspaceFiles/stat", "officeKit/generation"):
                        assert request("POST", f"/api/{method}", rpc(method), common)[0] == 403
                        assert request("POST", f"/api/{method}", rpc(method), terminal_headers)[2] == b'{"passive":true}'
                    render = "/api/officeKit/render"
                    assert request("POST", render, rpc("officeKit/render"), common)[0] == 403
                    status, headers, pdf = request("POST", render, rpc("officeKit/render"), terminal_headers, timeout=20)
                    assert status == 200, (status, pdf[:200])
                    assert headers["content-type"] == office_type and pdf == office_preview
                    assert request("POST", "/api/terminal/environment", rpc("terminal/environment"), terminal_headers)[2] == b'{"passive":true}'
                    legacy_helper = root / "tmp/legacy-web-helper"
                    legacy_helper.touch()
                    try:
                        status, _, text = request("POST", "/api/terminal/create", rpc("terminal/create"), terminal_headers)
                        assert status == 502 and b"managed guest rejected" in text, (status, text)
                        assert json.loads(registry.read_bytes())["request"]["status"] == "rejected"
                    finally:
                        legacy_helper.unlink()
                    assert request("POST", "/api/terminal/create", rpc("terminal/create"), terminal_headers)[2] == b'{"fixture":true}'
                    assert request("POST", "/api/workspace/delete", rpc("workspace/delete"), common)[2] == b'{"fixture":true}'

                    def open_events(ws, stream, stream_id="q"):
                        ws.sendall(frame(1, json.dumps({"type": "open", "streamId": stream_id,
                                                       "endpoint": "$events", "payload": {"args": {}}}).encode(), True))
                        for item_type in ("ready", "waterfall", "waterfall", "waterfall", "waterfall", "waterfall"):
                            opcode, data = read_frame(stream)
                            while opcode == 9:
                                ws.sendall(frame(10, data, True))
                                opcode, data = read_frame(stream)
                            assert opcode == 1 and json.loads(data)["value"]["type"] == item_type

                    def answer(event_id, value, headers=common, *, ok=True):
                        payload = json.loads(rpc("$events/result"))
                        payload["payload"] = {"args": {"clientId": "question-client", "eventId": event_id,
                                                      "outcome": {"kind": "result", "value": value}}}
                        status, _, response = request("POST", "/api/$events/result", json.dumps(payload), headers)
                        if status == 200:
                            result = json.loads(response)["result"]
                            assert result["ok"] is ok, result
                            if not ok:
                                assert result["error"]["code"] == "fixture/answer-refused", result
                        return status

                    # A failed document invalidates the HTTP pool. An established
                    # socket still belongs to the same live, authorized process.
                    with websocket(token) as (ws, stream):
                        reject_home.set()
                        try:
                            assert request(headers=common)[0] == 503
                            assert request(path="/assets/no-pool.js", headers=common)[0] == 503
                            open_events(ws, stream, "live")
                        finally:
                            reject_home.clear()
                    assert finish_wake() == (200, b'{"home":true}')

                    with websocket(token) as (ws, stream):
                        open_events(ws, stream, "old")
                        # The old WebSocket is still live. Its pending approval
                        # cannot be delivered to a replacement process.
                        before = len(deliveries)
                        with next_process():
                            try:
                                assert answer("allow", "allowed-once") == 403
                            finally:
                                late_frame.set()
                            opcode, data = read_frame(stream)
                            while opcode == 9:
                                opcode, data = read_frame(stream)
                            assert opcode == 8 and int.from_bytes(data[:2], "big") == 1013, (opcode, data)
                        assert len(deliveries) == before
                    with websocket(token) as (ws, stream):
                        open_events(ws, stream)
                        selected = {"answers": [{"id": "q", "selected": ["A"]}]}
                        assert answer("submit", selected, terminal_headers) == 403
                        grants = config.read_bytes()
                        try:
                            config.write_text(json.dumps({**json.loads(grants), "approval_user": None}))
                            assert answer("allow", "allowed-once") == 403
                            assert answer("deny", "rejected") == 403
                        finally:
                            config.write_bytes(grants)
                        assert answer("permission", selected) == 403
                        assert answer("submit", selected, ok=False) == 200
                        assert answer("submit", selected) == 200
                        assert answer("skip", {"answers": [{"id": "q", "selected": []}]}) == 200
                        assert answer("submit", selected) == 403
                        replies = [body["payload"]["args"]["outcome"]["value"]["answers"][0]["selected"]
                                   for path, body in deliveries if path == "/api/$events/result"]
                        assert replies == [["A"], ["A"], []]
                        assert answer("allow", "allow-always") == 403
                        assert answer("unknown", "allowed-once") == 403
                        assert answer("allow", "allowed-once", ok=False) == 200
                        assert answer("allow", "allowed-once") == 200
                        with ThreadPoolExecutor(max_workers=1) as pool:
                            pending = pool.submit(answer, "deny", "rejected")
                            try:
                                assert answer_seen.wait(4)
                                assert answer("deny", "allowed-once") == 403
                            finally:
                                acknowledge.set()
                            assert pending.result() == 200
                        assert answer("allow", "allowed-once") == 403
                        replies = [body["payload"]["args"]["outcome"]["value"]
                                   for path, body in deliveries if path == "/api/$events/result"]
                        assert replies[-3:] == ["allowed-once", "allowed-once", "rejected"]
                        ws.sendall(frame(1, b'{"type":"open","streamId":"w","endpoint":"userQuestions/attachWait","payload":{"args":{}}}', True))
                        assert read_frame(stream) == (1, b'{"type":"ack"}')
                        assert deliveries[-1][1]["endpoint"] == "userQuestions/attachWait"
                    assert request("POST", "/api/userQuestions/answer", rpc("userQuestions/answer"), common)[2] == b'{"fixture":true}'
                    with websocket(terminal_token) as (ws, stream):
                        open_events(ws, stream)
                        assert answer("allow", "allowed-once") == 403
                        assert answer("deny", "rejected", terminal_headers) == 403
                        assert answer("permission", selected, terminal_headers) == 403
                        idle = {**json.loads(registry.read_bytes()), "idle_since": 123.0}
                        registry.write_text(json.dumps(idle))

                        def expect_ack():
                            opcode, data = read_frame(stream)
                            while opcode == 9:
                                ws.sendall(frame(10, data, True))
                                opcode, data = read_frame(stream)
                            assert (opcode, data) == (1, b'{"type":"ack"}')

                        ws.sendall(frame(1, b'{"type":"open","streamId":"3","endpoint":"terminal/attach","payload":{}}', True))
                        ws.sendall(frame(1, b'{"type":"item","streamId":"3","value":{"type":"write","sequence":1,"data":"reply"}}', True))
                        expect_ack()
                        expect_ack()
                        assert deliveries[-1][1]["value"]["data"] == "reply"
                        assert json.loads(registry.read_bytes()) == idle

                        # Exercise the real watcher on both sides of its admission
                        # lock. A keystroke during flush must register before the
                        # lock is released, but cannot reach the guest until then.
                        trace = root / "tmp/stop-order"
                        activity = registry.parent / "activity.json"
                        for seq, stage in enumerate(("probe", "flush"), 2):
                            current = json.loads(registry.read_bytes())
                            registry.write_text(json.dumps({**current, "idle_since": -1000}))
                            generation = json.loads(activity.read_bytes())
                            block = root / f"tmp/block-{stage}"
                            trace.write_text("")
                            block.touch()
                            tick = [*public, "host", "vm-lifecycle", "tick", vm]
                            with subprocess.Popen(tick, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as auto:
                                try:
                                    deadline = time.monotonic() + 5
                                    while stage not in trace.read_text().splitlines():
                                        assert auto.poll() is None and time.monotonic() < deadline, trace.read_text()
                                        time.sleep(0.01)
                                    before = len(deliveries)
                                    value = dict(type="write", sequence=seq, typed=True, data="test")
                                    item = dict(type="item", streamId="3", value=value)
                                    ws.sendall(frame(1, json.dumps(item).encode(), True))
                                    if stage == "probe":
                                        expect_ack()
                                        assert json.loads(activity.read_bytes()) == generation
                                    else:
                                        while json.loads(activity.read_bytes()) == generation:
                                            assert time.monotonic() < deadline, "input waited behind flush"
                                            time.sleep(0.01)
                                        assert len(deliveries) == before
                                finally:
                                    block.unlink()
                                _, error = auto.communicate(timeout=10)
                            if stage == "flush":
                                assert auto.returncode == 1 and b"work queued during the flush" in error, error
                                expect_ack()
                            else:
                                assert auto.returncode == 0 and trace.read_text().splitlines() == ["probe"], error
                            assert deliveries[before:] == [("ws", item)]
                            current = json.loads(registry.read_bytes())
                            assert current["phase"] == "running", stage
                            if stage == "probe":
                                # The idle probe starts a fresh interval after the keystroke.
                                assert current["idle_since"] == current["probe_at"] > 0
                            else:
                                assert current["idle_since"] is None
                        end = frame(1, b'{"type":"end","streamId":"3"}', True)
                        ws.sendall(end + end)
                        ws.sendall(frame(1, b'{"type":"open","streamId":"4","endpoint":"workspaceFiles/changes","payload":{}}', True))
                        expect_ack()
                        expect_ack()
                        assert deliveries[-3][1]["value"]["data"] == "test"
                        assert deliveries[-2] == ("ws", {"type": "end", "streamId": "3"})
                        assert deliveries[-1][1]["endpoint"] == "workspaceFiles/changes"
                    subprocess.run([*public, "access", "revoke", "terminal-fixture"], check=True, capture_output=True)
                    grants = json.loads(config.read_bytes())
                    assert "terminal_user" not in grants and grants["approval_user"] == "fixture"
                    status, _, text = request("POST", "/api/terminal/environment", rpc("terminal/environment"), terminal_headers)
                    assert (status, text) == (403, b""), (status, text)
                    assert request("POST", "/api/terminal/environment", rpc("terminal/environment"), terminal_headers)[0] == 401
                    # Recreate the same username with a fresh verifier while this Gateway is still running.
                    salt = b"recreated-record"
                    verifier = hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)
                    accounts["terminal-fixture"] = {
                        **accounts["fixture"],
                        "password_hash": f"pbkdf2-sha256$600000${salt.hex()}${verifier.hex()}",
                    }
                    store.write_text(json.dumps(accounts))
                    status, headers, _ = sign_in("terminal-fixture")
                    assert status == 303
                    recreated = {**common, "Cookie":headers["set-cookie"].split(";", 1)[0]}
                    assert request("POST", "/api/workspaceFiles/read", rpc("workspaceFiles/read"), recreated)[0] == 403
                    assert request("POST", "/api/terminal/create", rpc("terminal/create"), recreated)[0] == 403
                    not_sent = root / "tmp/rpc-not-sent"
                    not_sent.touch()
                    status, _, text = request("POST", "/api/session/prompt", rpc("session/prompt"), common)
                    assert status == 503 and b"The request was not sent" in text, (status, text)
                    not_sent.unlink()
                    assert request("POST", "/api/session/prompt", rpc("session/prompt"), common)[2] == b'{"fixture":true}'
                    assert request("POST", "/api/session/prompt?extra=1", rpc("session/prompt"), common)[0] == 403
                    drop_reply = root / "tmp/rpc-drop-create-reply"
                    create_session = rpc("session/create")
                    drop_reply.touch()
                    try:
                        status, _, text = request("POST", "/api/session/create", create_session, common)
                        assert status == 502 and b"could not confirm" in text, (status, text)
                    finally:
                        drop_reply.unlink()
                    host_status = subprocess.check_output([*public, "status", vm, "--json"])
                    assert json.loads(host_status)["request"] == "uncertain", host_status
                    status, _, listing = request("POST", "/api/session/list", rpc("session/list"), common)
                    assert status == 200 and json.loads(listing) == {"sessions": ["fixture-created-session"]}
                    status, _, text = request("POST", "/api/session/create", create_session, common)
                    assert status == 409 and b"earlier request" in text, (status, text)
                    assert created_sessions.read_text().splitlines() == ["fixture-created-session"]
                    status, _, refused = execute_command("/force-suspend confirm", common)
                    assert status == 200 and json.loads(refused)["result"]["error"]["code"] == "vmnook/suspend-refused"

                    with websocket(token) as (ws, stream):
                        ws.sendall(frame(1, b'{"type":"open","streamId":"1","endpoint":"terminal/attach","payload":{}}', True))
                        opcode, data = read_frame(stream)
                        while opcode == 9:
                            ws.sendall(frame(10, data, True))
                            opcode, data = read_frame(stream)
                        assert opcode == 1 and json.loads(data)["error"]["code"] == "RESTRICTED_PROFILE"
                        ws.sendall(frame(1, b'{"type":"open","streamId":"2","endpoint":"session/follow","payload":{"args":{"request":{}}}}', True))
                        opcode, data = read_frame(stream)
                        while opcode == 9:
                            ws.sendall(frame(10, data, True))
                            opcode, data = read_frame(stream)
                        assert (opcode, data) == (1, b'{"type":"ack"}'), (opcode, data, deliveries)
                        assert deliveries[-1][1]["payload"]["args"]["request"]["activate"] is False
                        rotated = json.loads(original_store)
                        rotated["fixture"]["password_hash"] = "pbkdf2-sha256$600000$" + "0" * 32 + "$" + "f" * 64
                        store.write_text(json.dumps(rotated))
                        opcode, data = read_frame(stream)
                        while opcode == 9:
                            ws.sendall(frame(10, data, True))
                            opcode, data = read_frame(stream)
                        assert opcode == 8 and int.from_bytes(data[:2], "big") == 1008, (opcode, data)
                    assert request(path="/assets/example.js", headers=common)[0] == 401
                    store.write_bytes(original_store)
                    assert request(path="/assets/example.js", headers=common)[0] == 401
                    status, headers, _ = sign_in()
                    assert status == 303
                    last_token = headers["set-cookie"].split(";", 1)[0]
                # The original policy matches the restored account set and the snapshot below.
                policy.write_bytes(original_policy)
                with server():
                    assert request(path="/assets/example.js", headers={"Cookie":last_token})[0] == 401
                    status, headers, _ = sign_in()
                    assert status == 303
                    recent = {**common, "Cookie":headers["set-cookie"].split(";", 1)[0]}
                    delivery_log = root / "tmp/rpc-deliveries"
                    before_ack = delivery_log.read_bytes()
                    subprocess.run([*public, "host", "vm-lifecycle", "acknowledge", vm], check=True, capture_output=True)
                    assert delivery_log.read_bytes() == before_ack
                    waiting = registry.parent / "waiting.json"
                    waiting.write_text(json.dumps({"fixture": {"process": json.loads(registry.read_bytes())["process"]}}))
                    try:
                        status, _, refused = execute_command("/force-suspend confirm", recent)
                        assert status == 200 and json.loads(refused)["result"]["error"]["code"] == "vmnook/suspend-refused"
                    finally:
                        waiting.write_text("{}")
                    unknown_probe = root / "tmp/unknown-probe"
                    unknown_probe.touch()
                    try:
                        status, _, suspended = execute_command("/force-suspend confirm", recent)
                    finally:
                        unknown_probe.unlink()
                    assert status == 200 and json.loads(suspended)["result"]["value"]["result"]["kind"] == "success", suspended
                    state = json.loads(registry.read_bytes())
                    assert state["phase"] == "suspended" and (registry.parent / state["snapshot"] / "manifest.json").is_file()
                    before = len(home_requests)
                    for _ in range(2):
                        check_power(recent, b"suspended")
                    assert json.loads(registry.read_bytes()) == state and len(home_requests) == before
                    status, _, refused = execute_command("/force-suspend confirm", recent)
                    assert status == 200 and json.loads(refused)["result"]["error"]["code"] == "vmnook/suspend-refused"
                    assert delivery_log.read_bytes() == before_ack

                    # The initial navigation still sees progress. Subsequent
                    # navigations join this resume until its cookie is published.
                    status, headers, _ = sign_in()
                    assert status == 303
                    other = {**recent, "Cookie": headers["set-cookie"].split(";", 1)[0]}
                    before = len(home_requests)
                    block = root / "tmp/block-cookie"
                    entered = root / "tmp/cookie-entered"
                    with during_automatic_backup(root, public, vm) as resume_backup, ThreadPoolExecutor(max_workers=3) as pool:
                        block.touch()
                        entered.touch()
                        try:
                            with expect_open(entered):
                                status, _, progress = request(path="/?retry=1", headers=recent)
                                assert status == 202 and b'http-equiv="refresh"' in progress
                                assert b"/_vmnook/power" not in progress
                                resume_backup()
                            check_power(recent, b"waking")
                            # A slow resume still returns a progress page.
                            assert request(headers=recent, timeout=8)[0] == 202
                            pending = []
                            for client in (recent, recent, other):
                                with expect_open(metadata):
                                    pending.append(pool.submit(request, headers=client, timeout=8))
                            assert request("POST", "/logout", b"", other)[0] == 303
                            assert len(home_requests) == before
                        finally:
                            block.unlink(missing_ok=True)
                            entered.unlink(missing_ok=True)
                        for doc in pending[:2]:
                            status, _, page = doc.result(timeout=6)
                            assert (status, page) == (200, b'{"home":true}')
                        status, headers, _ = pending[2].result(timeout=6)
                        assert status == 303 and headers["location"] == "/login"
                    assert len(home_requests) == before + 2
                    check_power(recent, b"running")
                    assert delivery_log.read_bytes() == before_ack
                    assert not stale_requests
                    status, _, suspended = execute_command("/force-suspend confirm", recent)
                    assert status == 200 and json.loads(suspended)["result"]["ok"], suspended
                    grants = json.loads(config.read_bytes())
                    grants["terminal_user"] = "terminal-fixture"
                    config.write_text(json.dumps(grants))
                    store.write_text(json.dumps(accounts))
                    subprocess.run([*public, "access", "revoke", "fixture"], check=True, capture_output=True)
                    grants = json.loads(config.read_bytes())
                    assert grants["terminal_user"] == "terminal-fixture" and grants["approval_user"] is None
                    assert request(path="/assets/example.js", headers=recent)[0] == 403
                assert [path for path, _ in deliveries] == [
                    "/api/session/list", "/api/commands/list", upload, upload, file_upload, "/api/session/attachment",
                    "/api/workspaceFiles/list", "/api/workspaceFiles/read", "/api/workspaceFiles/readBytes",
                    "/api/workspaceFiles/stat", "/api/officeKit/generation", "/api/officeKit/render",
                    "/api/terminal/environment", "ws", "ws", "ws",  # live, old, q
                    "/api/$events/result", "/api/$events/result", "/api/$events/result",
                    "/api/$events/result", "/api/$events/result", "/api/$events/result",
                    "ws", "ws", "ws", "ws", "ws", "ws", "ws", "ws", "/api/session/list", "ws",
                ], deliveries
            finally:
                upstream.shutdown()
                thread.join()
    finally:
        store.write_bytes(original_store)
        policy.write_bytes(original_policy)
        config.write_bytes(original_config)
        (root / "tmp/gateway-upstream-port").unlink(missing_ok=True)
