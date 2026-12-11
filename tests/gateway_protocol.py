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
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager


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

        def reply(self, body, content_type="application/json"):
            assert self.headers["Cookie"] == "guest-fixture=trusted", self.headers
            assert self.headers["Origin"] == "http://127.0.0.1:8765", self.headers
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            data = self.rfile.read(int(self.headers["Content-Length"]))
            if self.path == upload:
                assert self.headers["Content-Type"] == "application/octet-stream"
                assert data == image
                deliveries.append((self.path, None))
                self.reply(json.dumps(receipt).encode())
                return
            envelope = json.loads(data)
            deliveries.append((self.path, envelope))
            if self.path == "/api/officeKit/render":
                time.sleep(11)
                self.reply(office_preview, office_type)
                return
            if self.path == "/api/$events/result":
                event_id = envelope["payload"]["args"]["eventId"]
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
                yield
            finally:
                process.terminate()
                _, logs = process.communicate(timeout=10)
                assert password not in logs and b"fixture-unlogged-body" not in logs, logs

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
                        assert status == 200 and b'name="vm"' in page, page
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
                with server():
                    assert request()[0] == 303
                    assert request(path="/login", headers={"Host":"wrong.test"})[0] == 421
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
                        deadline = time.monotonic() + 10
                        while time.monotonic() < deadline:
                            status, _, page = request(headers=common)
                            if status != 202:
                                return status, page
                            time.sleep(0.05)
                        raise TimeoutError("Gateway did not finish its guest wake")

                    # The factory fixture configures one slot. Give its holder a separate process identity.
                    slots = root / "run/vm-lifecycle/slots.json"
                    original_slots = slots.read_bytes()
                    holder = root / "proc/11/stat"
                    holder.parent.mkdir()
                    holder.write_text("11 (holder) S" + " 0" * 18 + " 99\n")
                    slots.write_text(json.dumps({"other-vm": ["fixture-boot", 11, "99"]}))
                    try:
                        status, page = wake()
                        assert status == 503 and "Достигнут лимит работающих VM. Останови или усыпи одну и повтори.".encode() in page, (status, page)
                    finally:
                        slots.write_bytes(original_slots)
                        holder.unlink()
                        holder.parent.rmdir()
                    assert wake("/?retry=1") == (200, b'{"home":true}')
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        first = pool.submit(request, path="/assets/concurrent-first.js", headers=common)
                        second = pool.submit(request, path="/assets/concurrent-second.js", headers=common)
                        assert first.result()[2] == second.result()[2] == b"asset"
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
                    assert request("POST", "/api/session/uploadFileBinary?sessionId=fixture", b"", binary)[0] == 403
                    assert request("POST", upload + "&mediaType=text%2Fplain", b"", binary)[0] == 403
                    status, _, staged = request("POST", upload, image, binary)
                    assert status == 200 and json.loads(staged) == receipt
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

                    def open_events(ws, stream):
                        ws.sendall(frame(1, b'{"type":"open","streamId":"q","endpoint":"$events","payload":{"args":{}}}', True))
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
                        assert answer("deny", "rejected") == 200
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
                        ws.sendall(frame(1, b'{"type":"open","streamId":"3","endpoint":"terminal/attach","payload":{}}', True))
                        ws.sendall(frame(1, b'{"type":"item","streamId":"3","value":{"type":"write","sequence":1,"data":"test"}}', True))
                        end = frame(1, b'{"type":"end","streamId":"3"}', True)
                        ws.sendall(end + end)
                        ws.sendall(frame(1, b'{"type":"open","streamId":"4","endpoint":"workspaceFiles/changes","payload":{}}', True))
                        for _ in range(4):
                            opcode, data = read_frame(stream)
                            while opcode == 9:
                                ws.sendall(frame(10, data, True))
                                opcode, data = read_frame(stream)
                            assert (opcode, data) == (1, b'{"type":"ack"}')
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
                    status, _, refused = execute_command("/force-suspend confirm", recent)
                    assert status == 200 and json.loads(refused)["result"]["error"]["code"] == "vmnook/suspend-refused"
                    assert delivery_log.read_bytes() == before_ack
                    grants = json.loads(config.read_bytes())
                    grants["terminal_user"] = "terminal-fixture"
                    config.write_text(json.dumps(grants))
                    store.write_text(json.dumps(accounts))
                    subprocess.run([*public, "access", "revoke", "fixture"], check=True, capture_output=True)
                    grants = json.loads(config.read_bytes())
                    assert grants["terminal_user"] == "terminal-fixture" and grants["approval_user"] is None
                    assert request(path="/assets/example.js", headers=recent)[0] == 403
                assert [path for path, _ in deliveries] == [
                    "/api/session/list", "/api/commands/list", upload, "/api/session/attachment",
                    "/api/workspaceFiles/list", "/api/workspaceFiles/read", "/api/workspaceFiles/readBytes",
                    "/api/workspaceFiles/stat", "/api/officeKit/generation", "/api/officeKit/render",
                    "/api/terminal/environment", "ws", "/api/$events/result", "/api/$events/result", "/api/$events/result",
                    "/api/$events/result", "/api/$events/result", "/api/$events/result",
                    "ws", "ws", "ws", "ws", "ws", "ws", "/api/session/list", "ws",
                ], deliveries
            finally:
                upstream.shutdown()
                thread.join()
    finally:
        store.write_bytes(original_store)
        policy.write_bytes(original_policy)
        config.write_bytes(original_config)
        (root / "tmp/gateway-upstream-port").unlink(missing_ok=True)
