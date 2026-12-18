"""Sign in through the real TLS portal and adm Gateway in a disposable Linux root."""

import hashlib
import http.client
import json
import os
import secrets
import shutil
import socket
import ssl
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
    (root / "usr/local/bin").mkdir(parents=True)
    shutil.copy(sys.argv[1], root / "usr/local/bin/vmnook")
    # Echo the envelope at the systemd boundary to verify the authenticated session.
    (root / "bin").mkdir()
    shutil.copy("/bin/busybox.static", root / "bin/busybox")
    put("usr/bin/systemd-run", "#!/bin/busybox sh\nexec /bin/busybox cat\n", 0o755)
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
    put(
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
            origin=endpoint,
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
    assert request("/admin")[0] == 401
    form = urllib.parse.urlencode(dict(vm="adm", username="operator", password=password))
    status, headers, _ = request(
        "/login", {"Origin": origin, "Content-Type": "application/x-www-form-urlencoded"}, form
    )
    assert status == 303 and headers["location"] == origin + "/admin", status
    cookie = headers["Set-Cookie"].split(";", 1)[0]
    auth = {"Cookie": cookie}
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
    users["second"] = users["operator"]
    put("etc/harness-gateway/users.yaml", users)
    assert request("/admin", auth, '{"action":"init"}')[0] in (401, 403, 404)
    print("Portal login, pinned Gateway identity, isolated assets, CSRF and live revocation passed")
