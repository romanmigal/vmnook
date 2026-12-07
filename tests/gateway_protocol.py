"""HTTPS Gateway fixture shared by the ARM64 factory protocol exercise."""
import base64
import hashlib
import hmac
import http.client
import http.server
import json
import os
import socket
import ssl
import subprocess
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager


def frame(opcode, payload, masked=False):
    assert len(payload) < 126
    mask = b"mask" if masked else b""
    if masked:
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    return bytes([0x80 | opcode, len(payload) | (0x80 if masked else 0)]) + mask + payload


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
    simultaneous_assets = threading.Barrier(2, timeout=3)
    created_sessions = root / "tmp/rpc-created-sessions"

    class Upstream(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def reply(self, body):
            assert self.headers["Cookie"] == "guest-fixture=trusted", self.headers
            assert self.headers["Origin"] == "http://127.0.0.1:8765", self.headers
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            deliveries.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            if self.path == "/api/session/list" and created_sessions.exists():
                self.reply(json.dumps({"sessions": created_sessions.read_text().splitlines()}).encode())
                return
            self.reply(b'{"passive":true}')

        def do_GET(self):
            if self.path.startswith("/assets/concurrent-"):
                simultaneous_assets.wait()
                self.reply(b"asset")
                return
            if self.path != "/api/remote.mux":
                self.reply(b'{"home":true}')
                return
            assert self.headers["Cookie"] == "guest-fixture=trusted", self.headers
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

    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    origin = f"https://localhost:{port}"
    config.write_text(json.dumps({"origin":origin, "listen":"127.0.0.1",
                                  "certificate":"/etc/harness-gateway/host.crt",
                                  "key":"/etc/harness-gateway/host.key"}))
    tls = ssl.create_default_context(cafile=str(cert))

    def request(method="GET", path="/", body=None, headers=None):
        link = http.client.HTTPSConnection("localhost", port, context=tls, timeout=5)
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
                yield
            finally:
                process.terminate()
                _, logs = process.communicate(timeout=10)
                assert password not in logs and b"fixture-unlogged-body" not in logs, logs

    def sign_in():
        form = urllib.parse.urlencode({"username":"fixture", "password":password.decode()})
        return request("POST", "/login", form, {
            "Content-Type":"application/x-www-form-urlencoded","Origin":origin,
        })

    try:
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as upstream:
            (root / "tmp/gateway-upstream-port").write_text(str(upstream.server_port))
            thread = threading.Thread(target=upstream.serve_forever)
            thread.start()
            try:
                with server():
                    assert request()[0] == 303
                    assert request(path="/login", headers={"Host":"wrong.test"})[0] == 421
                    assert request("POST", "/login", headers={"Origin":"https://wrong.test"})[0] == 403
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
                    rpc = lambda method: json.dumps({"method":method, "type":"client-request",
                                                    "rpcId":"fixture", "payload":"fixture-unlogged-body"})
                    assert request("POST", "/api/session/list", rpc("session/list"), common)[0] == 503
                    assert not deliveries
                    assert request(headers=common)[0] == 202
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        status, _, page = request(headers=common)
                        if status != 202:
                            assert status == 200 and page == b'{"home":true}', (status, page)
                            break
                        time.sleep(0.05)
                    else:
                        raise TimeoutError("Gateway did not finish its guest wake")
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        first = pool.submit(request, path="/assets/concurrent-first.js", headers=common)
                        second = pool.submit(request, path="/assets/concurrent-second.js", headers=common)
                        assert first.result()[2] == second.result()[2] == b"asset"
                    assert request("POST", "/api/session/list", rpc("session/list"), common)[2] == b'{"passive":true}'
                    assert request("POST", "/api/terminal/create", rpc("terminal/create"), common)[0] == 403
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
                        ws.sendall(frame(1, b'{"type":"open","streamId":"1","endpoint":"terminal/follow","payload":{}}', True))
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
                        assert opcode == 8 and int.from_bytes(data[:2], "big") == 1008, (opcode, data)
                    assert request(path="/assets/example.js", headers=common)[0] == 401
                    store.write_bytes(original_store)
                    assert request(path="/assets/example.js", headers=common)[0] == 401
                    status, headers, _ = sign_in()
                    assert status == 303
                    last_token = headers["set-cookie"].split(";", 1)[0]
                with server():
                    assert request(path="/assets/example.js", headers={"Cookie":last_token})[0] == 401
                assert [path for path, _ in deliveries] == ["/api/session/list", "/api/session/list", "ws"], deliveries
            finally:
                upstream.shutdown()
                thread.join()
    finally:
        store.write_bytes(original_store)
        config.write_bytes(original_config)
        (root / "tmp/gateway-upstream-port").unlink(missing_ok=True)
