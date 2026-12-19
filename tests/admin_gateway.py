"""Sign in through the real TLS portal and adm Gateway in a disposable Linux root."""

import base64
import hashlib
import http.client
import json
import os
import secrets
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
from contextlib import ExitStack
from pathlib import Path

with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
    root = Path(temp)
    os.umask(0o077)

    def put(name, value, mode=0o600):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value if isinstance(value, str) else json.dumps(value))
        path.chmod(mode)
        return path

    def serve(*command):
        proc = subprocess.Popen(
            ["chroot", temp, "/usr/local/bin/vmnook", "host", *command],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
        )
        stack.enter_context(proc)
        stack.callback(proc.terminate)
        return proc

    (root / "run").mkdir()
    put("dev/null", "")
    (root / "usr/local/bin").mkdir(parents=True)
    shutil.copy(sys.argv[1], root / "usr/local/bin/vmnook")
    # Echo the envelope at the systemd boundary to verify the authenticated session.
    (root / "bin").mkdir()
    shutil.copy("/bin/busybox.static", root / "bin/busybox")
    put(
        "usr/bin/systemd-run",
        """#!/bin/busybox sh
for last; do :; done
case "$last" in shell)
    read -r start || exit 1
    echo '{"ready":true}'
;; esac
exec /bin/busybox cat
""",
        0o755,
    )
    disk = put("srv/ssd/vms/adm/rootfs.ext4", "")
    put(
        "etc/vm-lifecycle.json",
        {"vms": {"adm": {"ssh": {"identity": "fixture", "known_hosts": "hosts"}}}},
    )
    password = secrets.token_hex(18)
    salt = secrets.token_bytes(16)
    verifier = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)
    digest = "$".join(("pbkdf2-sha256", "600000", salt.hex(), verifier.hex()))
    users = {"operator": {"vms": ["adm"], "password_hash": digest}}
    put("etc/harness-gateway/users.yaml", users)
    put("etc/harness-gateway/session.key", secrets.token_hex(16))
    admin_config = put(
        "etc/vmnook/admin/config.json",
        dict(
            role="controller",
            operator="operator",
            disk=disk.stat().st_ino,
            account=hashlib.sha256(digest.encode()).hexdigest(),
        ),
    )
    base = root / "etc/harness-gateway"
    cert = base / "host.crt"
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-x509",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-out",
            cert,
            "-keyout",
            base / "host.key",
        ],
        check=True,
        stderr=subprocess.PIPE,
    )
    tls = ssl.create_default_context(cafile=str(cert))

    with socket.socket() as a, socket.socket() as b:
        for sock in (a, b):
            sock.bind(("127.0.0.1", 0))
        port, portal = a.getsockname()[1], b.getsockname()[1]
    origin = f"https://localhost:{portal}"
    endpoint = f"https://localhost:{port}"
    put(
        "etc/harness-gateway/adm.json",
        dict(
            # Older configuration files can spell the browser's origin differently.
            origin=f"https://LOCALHOST:0{port}",
            listen="127.0.0.1",
            certificate="/etc/harness-gateway/host.crt",
            key="/etc/harness-gateway/host.key",
        ),
    )
    gateway = serve("harness-gateway", "adm", "--config", "/etc/harness-gateway/adm.json")
    shared = serve("harness-portal", "--port", str(portal))

    def request(path, headers=None, body=None, dest=portal):
        conn = http.client.HTTPSConnection("localhost", dest, context=tls, timeout=10)
        try:
            conn.request("GET" if body is None else "POST", path, headers=headers or {}, body=body)
            response = conn.getresponse()
            return response.status, response.headers, response.read()
        finally:
            conn.close()

    for dest, service in ((port, gateway), (portal, shared)):
        for _ in range(120):
            try:
                assert request("/login", dest=dest)[0] == 200
                break
            except ConnectionError:
                assert service.poll() is None, service.returncode
                time.sleep(0.05)
        else:
            raise AssertionError("Gateway startup timed out")
    # A launcher can fetch the portal icons without signing in or running a VM.
    status, headers, page = request("/")
    assert status == 200 and headers["Cache-Control"] == "no-store"
    policy = headers["Content-Security-Policy"]
    assert "img-src data: 'self';" in policy and "manifest-src 'self';" in policy
    assert b'rel="icon" type="image/png"' in page and b'rel="apple-touch-icon"' in page
    assert b'rel="manifest" href="/vmnook.webmanifest"' in page
    status, headers, data = request("/vmnook.webmanifest")
    assert status == 200 and headers["Content-Type"] == "application/manifest+json"
    assert request("/manifest.webmanifest")[2] == data
    manifest = json.loads(data)
    assert manifest["start_url"] == "/" and manifest["name"] == "VMNook"
    assert {icon["sizes"] for icon in manifest["icons"]} == {"192x192", "512x512"}
    for icon in manifest["icons"]:
        small = icon["sizes"] == "192x192"
        status, headers, png = request("/apple-touch-icon.png" if small else "/icon-512.png")
        assert status == 200 and headers["Content-Type"] == icon["type"] == "image/png"
        assert png.startswith(b"\x89PNG\r\n\x1a\n") and "max-age=" in headers["Cache-Control"]
        width, height = struct.unpack_from(">II", png, 16)
        assert icon["sizes"] == f"{width}x{height}"
        url = b"data:image/png;base64," + base64.b64encode(png)
        assert icon["src"].encode() == url
        if small:
            assert page.count(b'href="' + url + b'"') == 2
    assert request("/favicon.ico")[2].startswith(b"\x00\x00\x01\x00")
    assert request("/apple-touch-icon.png", body=b"")[0] == 405
    assert request("/apple-touch-icon.png?x=1")[0] == 400
    assert request("/apple-touch-icon.png", {"Host": "other.invalid"})[0] == 421
    assert request("/admin")[0] == 401
    form = urllib.parse.urlencode(dict(vm="adm", username="operator", password=password))
    status, headers, _ = request(
        "/login", {"Origin": origin, "Content-Type": "application/x-www-form-urlencoded"}, form
    )
    assert status == 303 and headers["location"] == origin + "/admin", status
    cookie = headers["Set-Cookie"].split(";", 1)[0]
    auth = {"Cookie": cookie}
    identity = "/_vmnook/admin-identity"
    assert request(identity, auth, dest=port)[0] == 200
    original = admin_config.read_text()
    for field in ("role", "operator", "account", "disk"):
        admin_config.write_text('{"' + field + '":null,' + original[1:])
        assert request(identity, auth, dest=port)[0] == 403
        assert request("/admin", auth)[0] in (401, 403, 404)
    admin_config.write_text(original)
    assert request(identity, auth, dest=port)[0] == 200
    invalid = cookie.split("=", 1)[0] + "=invalid"
    for pair in ((invalid, cookie), (cookie, invalid), (cookie, cookie)):
        duplicate = {"Cookie": "; ".join(pair)}
        assert request(identity, duplicate, dest=port)[0] == 401
        assert request("/admin", duplicate)[0] == 401
    for path in ("/admin", "/admin.js", "/admin.css"):
        status, headers, body = request(path, auth)
        assert status == 200 and headers["Cache-Control"] == "no-store" and body, (
            status,
            path,
            body[:100],
        )
        assert headers["X-Frame-Options"] == "DENY"
        if path == "/admin":
            assert endpoint.encode() in body and b"__WORKSPACE_ORIGIN__" not in body
    auth.update({"Content-Type": "application/json", "Origin": endpoint})
    assert request("/admin", auth, '{"action":"init"}')[0] == 403
    auth["Origin"] = origin
    status, _, body = request("/admin", auth, '{"action":"init"}')
    assert status == 200, (status, body)
    packet = json.loads(body)
    assert packet["user"] == "operator" and packet["request"] == {"action": "init"}
    assert packet["session"] == hashlib.sha256(cookie.split("=", 1)[1].encode()).hexdigest()
    assert cookie.encode() not in body
    upgrade = {
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": base64.b64encode(secrets.token_bytes(16)).decode(),
        "Origin": origin,
        "Sec-Fetch-Mode": "websocket",
        "Sec-Fetch-Site": "same-origin",
    }
    path = "/admin/terminal"
    assert request(path, upgrade)[0] == 401
    upgrade["Cookie"] = cookie
    assert request(path, dict(upgrade, Origin=endpoint))[0] == 403
    assert request(path, dict(upgrade, **{"Sec-Fetch-Site": "same-site"}))[0] == 403
    assert request(path + "?host=alpha", upgrade)[0] == 400
    assert request(path, dict(upgrade, Cookie=cookie + "; " + cookie))[0] == 401

    ws = tls.wrap_socket(socket.create_connection(("127.0.0.1", portal), 10), server_hostname="localhost")
    stack.callback(ws.close)
    handshake = f"GET {path} HTTP/1.1\r\nHost: localhost:{portal}\r\n"
    ws.sendall((handshake + "".join(f"{k}: {v}\r\n" for k, v in upgrade.items()) + "\r\n").encode())
    stream = stack.enter_context(ws.makefile("rb"))
    assert b" 101 " in stream.readline()
    while stream.readline().strip():
        pass

    def send(data):
        mask = secrets.token_bytes(4)
        ws.sendall(bytes([0x81, 128 + len(data)]) + mask + bytes(x ^ mask[i % 4] for i, x in enumerate(data)))

    def frame():
        op, size = stream.read(2)
        assert size < 126
        return op & 15, stream.read(size)

    send(b'{"target":"alpha","size":[80,24]}')
    first = frame()
    assert first == (1, b'{"ready":true}\n'), first
    send(b'{"input":"echo test"}')
    assert frame() == (2, b'{"input":"echo test"}\n')
    # Stall a periodic identity request without stopping the separate portal.
    gateway.send_signal(signal.SIGSTOP)
    try:
        time.sleep(4.5)
        ws.settimeout(2)
        send(b'{"input":"still responsive"}')
        assert frame() == (2, b'{"input":"still responsive"}\n')
    finally:
        gateway.send_signal(signal.SIGCONT)
        ws.settimeout(10)
    users["second"] = users["operator"]
    put("etc/harness-gateway/users.yaml", users)
    assert request("/admin", auth, '{"action":"init"}')[0] in (401, 403, 404)
    assert frame()[0] == 8  # An already-open socket also loses access.
    print("Portal login, isolated assets, terminal origin, stream and live revocation passed")
