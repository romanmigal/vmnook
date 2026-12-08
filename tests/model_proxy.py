"""Run the release proxy against local HTTPS with synthetic usage and budget data."""
import concurrent.futures
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

release = Path(sys.argv[1]).resolve()
token = "fixture-vm-token"
provider_key = "fixture-provider-token"
other_token = "fixture-other-token"
all_requests = []
started = threading.Event()
proceed = threading.Event()


class Upstream(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.respond(b'{"data":[]}', "application/json")

    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        body = json.loads(data)
        all_requests.append((dict(self.headers), body))
        if body.get("fixture") == "hold":
            started.set()
            proceed.wait(10)
        if body.get("stream"):
            self.respond(
                b'data: {"message":{"usage":{"input_tokens":3}}}\n\n'
                b'data: {"usage":{"output_tokens":5}}\n\ndata: [DONE]\n\n', "text/event-stream"
            )
        elif body.get("fixture") == "client_error":
            self.respond(b'{"error":"fixture"}', "application/json", 400)
        else:
            self.respond(b'{"usage":{"prompt_tokens":4,"completion_tokens":9,"total_tokens":13}}',
                         "application/json")

    def respond(self, body, content_type, status=200):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Private-Upstream", "private-value")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, OSError):
            pass


def wait_for(predicate):
    for _ in range(150):
        if predicate():
            return
        time.sleep(0.03)
    raise AssertionError("timed out")


def lines(path):
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)

    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)

    openssl("req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", "ca.key", "-out", "ca.crt",
            "-days", "1", "-subj", "/CN=Fixture Proxy CA", "-addext", "basicConstraints=critical,CA:TRUE")
    openssl("req", "-nodes", "-newkey", "rsa:2048", "-keyout", "local.key", "-out", "local.csr",
            "-subj", "/CN=127.0.0.1")
    (root / "extensions").write_text("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", "local.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
            "-out", "local.crt", "-days", "1", "-extfile", "extensions")
    (root / "local.key").chmod(0o600)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_context.load_cert_chain(root / "local.crt", root / "local.key")
    server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    addr = f"https://127.0.0.1:{server.server_port}"
    metadata = root / "requests.jsonl"
    ledger = root / "ledger.json"
    events = root / "budget-events.jsonl"
    config_path = root / "config.json"
    config = {
        "listen": f"127.0.0.1:{port}",
        "tls": {"cert": str(root / "local.crt"), "key": str(root / "local.key")},
        "log": str(metadata),
        "vms": {
            "fixture": {"token_sha256": hashlib.sha256(token.encode()).hexdigest(), "source_ip": "127.0.0.1",
                        "headers": {"X-Provider-Session": "fixture-local-session"}},
            "wrong-source": {"token_sha256": hashlib.sha256(other_token.encode()).hexdigest(),
                             "source_ip": "127.0.0.2"},
        },
        "managed_vms": str(root / "vms"),
        "routes": {
            "generation": {"path": "/v1/chat/completions", "method": "POST", "upstream": f"{addr}/synthetic",
                           "auth": "bearer", "forward": ["Content-Type", "Cookie", "X-Api-Key", "Authorization"],
                           "headers": {"Authorization": f"Bearer {provider_key}"}},
            "deepseek": {"path": "/go/v1/chat/completions", "upstream": f"{addr}/synthetic", "auth": "bearer",
                         "headers": {"Authorization": f"Bearer {provider_key}"},
                         "managed_default_model": "deepseek-flash"},
        },
        "models": {"default": "fixture-model", "allow": {"fixture-model": ["fixture"], "deepseek-flash": ["fixture"]}},
        "budget": {"monthly_usd": 1.0, "max_input_tokens": 5000, "max_output_tokens": 900,
                   "prices": {"fixture-model": {"input": 1.0, "output": 2000.0},
                              "deepseek-flash": {"input": 1.0, "output": 2000.0}}, "state": str(ledger)},
    }
    config_path.write_text(json.dumps(config))
    config_path.chmod(0o600)
    ssl_client = ssl.create_default_context(cafile=str(root / "ca.crt"))
    args = [str(release), "host", "model-proxy", "--config", str(config_path)]

    def request(method="POST", payload=None, secret=token, path="/v1/chat/completions"):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=ssl_client, timeout=7)
        try:
            connection.request(method, path, body=json.dumps(payload) if payload is not None else None,
                               headers={"Authorization": f"Bearer {secret}", "Content-Type": "application/json",
                                        "X-Api-Key": "guest-header-secret", "Cookie": "guest-cookie-secret"})
            response = connection.getresponse()
            body = response.read()
            return response.status, {key.lower(): value for key, value in response.getheaders()}, body
        finally:
            connection.close()

    def available():
        try:
            return request(path="/ready")[0] == 404
        except (ConnectionRefusedError, ConnectionResetError):
            return False

    def run_proxy():
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env={**os.environ, "SSL_CERT_FILE": str(root / "ca.crt")})
        try:
            wait_for(available)
        except BaseException:
            proc.kill()
            raise AssertionError(proc.communicate())
        return proc

    process = None
    try:
        check = subprocess.run([*args, "--check"], capture_output=True, text=True)
        assert check.returncode == 0 and not ledger.exists(), check
        process = run_proxy()
        assert request(secret="invalid-token")[0] == 401
        assert request(secret=other_token)[0] == 403
        managed_token = "workspace." + "a" * 64
        assert request(secret=managed_token)[0] == 401
        workspace = root / "vms/workspace"
        workspace.mkdir(parents=True)
        registration = workspace / "vm.json"
        registration.write_text(json.dumps({
            "name": "workspace", "class": "member", "slot": 0, "guest": "172.16.0.2",
            "gateway": "172.16.0.1", "assignment_generation": "fixture",
            "managed_model_proxy": True,
            "model_proxy_token_sha256": hashlib.sha256(managed_token.encode()).hexdigest(),
        }))
        assert request(secret=managed_token)[0] == 403  # Live registration, wrong source.
        registration.unlink()
        assert request(secret=managed_token)[0] == 401
        assert request(method="GET")[1]["allow"] == "POST"
        assert request(payload={})[0] == 400
        assert request(payload={"model": "unlisted-model"})[0] == 403
        assert not all_requests
        body = {"model": "fixture-model", "max_tokens": 10, "prompt": "fixture-request-content"}
        status, headers, content = request(payload=body)
        assert status == 200 and "x-private-upstream" not in headers and headers["cache-control"] == "no-store"
        assert json.loads(content)["usage"]["total_tokens"] == 13
        upstream_headers, sent = all_requests[0]
        forwarded = {name.lower(): value for name, value in upstream_headers.items()}
        assert sent == body and forwarded["authorization"] == "Bearer " + provider_key
        assert forwarded["x-provider-session"] == "fixture-local-session" and "cookie" not in forwarded
        assert "x-api-key" not in forwarded
        assert request(path="/go/v1/chat/completions",
                       payload={**body, "model": "deepseek-v4.1-flash"})[0] == 200
        assert all_requests[-1][1]["model"] == "deepseek-flash"
        wait_for(lambda: json.loads(ledger.read_text())["spent_usd"] > 0)

        assert request(payload={**body, "fixture": "client_error"})[0] == 400
        status, headers, content = request(payload={**body, "stream": True})
        assert status == 200 and headers["content-type"] == "text/event-stream" and b"[DONE]" in content
        wait_for(lambda: any(entry["usage"] == {"input_tokens": 3, "output_tokens": 5}
                             for entry in lines(metadata)))

        with concurrent.futures.ThreadPoolExecutor() as pool:
            hold = pool.submit(request, payload={**body, "max_tokens": 350, "fixture": "hold"})
            assert started.wait(5)
            response = request(payload={**body, "max_tokens": 350})
            assert response[0] == 402 and json.loads(response[2])["message"] == "monthly model budget is exhausted"
            assert json.loads(ledger.read_text())["reserved_usd"] >= 0.7
            process.send_signal(signal.SIGKILL)
            _, stderr = process.communicate(timeout=10)
            try:
                hold.result()
            except (OSError, http.client.HTTPException):
                pass
            else:
                raise AssertionError("held request survived proxy termination")
        proceed.set()
        process = run_proxy()
        state = json.loads(ledger.read_text())
        assert state["reserved_usd"] == 0 and state["held_usd"] >= 0.7
        assert any(row["type"] == "restart_hold" for row in lines(events))
        assert request(payload={**body, "max_tokens": 300})[0] == 402
        process.terminate()
        _, later = process.communicate(timeout=10)
        assert process.returncode == 0
        data = "\n".join([metadata.read_text(), events.read_text(), stderr.decode(), later.decode()])
        for secret in [token, managed_token, provider_key, "fixture-request-content", "fixture-local-session",
                       "guest-header-secret", "guest-cookie-secret"]:
            assert secret not in data, secret
        ledger.write_text("invalid ledger")
        check = subprocess.run(args, capture_output=True, text=True, timeout=5)
        assert check.returncode == 2 and "budget state cannot be read" in check.stderr
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.communicate()
        proceed.set()
        server.shutdown()
        thread.join()
print("Model proxy TLS, source binding, header filtering, streaming usage and restart budget holds pass")
