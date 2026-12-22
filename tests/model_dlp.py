"""Managed DLP acceptance in a private Linux namespace with 172.16.0.2 on lo.

Run with a synthetic guest only. No external provider or VM disk is needed.
"""
import contextlib
import hashlib
import http.client
import http.server
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

GUEST = "172.16.0.2"
TOKEN = "demo." + "a" * 64
BODY = {"model": "deepseek-v4.1-flash", "max_tokens": 400, "messages": [{"role": "user", "content": "hello"}]}
MAIL = "demo@example.org"
SECRET = "fixture-reserved"
GEN = "f" * 32


class Collector(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["content-length"]))
        self.server.captured.append((self.path, dict(self.headers), raw))
        sessions = self.headers.get_all("x-opencode-session", [])
        if self.server.provider == "opencode-go" and (len(sessions) != 1 or not sessions[0]):
            self.send_error(400, "MissingSessionID")
            return
        data = json.loads(raw)
        usage = {"usage": {"prompt_tokens": 6, "completion_tokens": 4, "total_tokens": 10}}
        stream = data.get("stream")
        result = json.dumps(usage)
        if stream:
            result = "data: " + result + "\n\ndata: [DONE]\n\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if stream else "application/json")
        self.end_headers()
        self.wfile.write(result.encode())


def save(path, data):
    path.write_text(json.dumps(data))
    path.chmod(0o600)


def fixture(root, provider, target, money):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    model = "deepseek-flash" if provider == "deepseek" else BODY["model"]
    vm = root / "vms" / "demo"
    vm.mkdir(parents=True)
    metadata = dict(name="demo", slot=0, guest=GUEST, gateway="172.16.0.1",
                    assignment_generation=GEN, managed_model_proxy=True,
                    model_proxy_token_sha256=hashlib.sha256(TOKEN.encode()).hexdigest(),
                    egress=[dict(type="model-proxy", port=18443, destination="172.16.0.1")])
    metadata["class"] = "test"
    save(vm / "vm.json", metadata)
    config = dict(listen=f"127.0.0.1:{port}", managed_vms=str(vm.parent), vms={},
                  log=str(root / "requests.jsonl"),
                  routes={"go": dict(path="/go/v1/chat/completions", upstream=target, auth="bearer",
                                     managed_default_model=model, headers={"Authorization": "Bearer synthetic"},
                                     forward=["Content-Type", "x-opencode-session"])})
    if money:
        config["budget"] = dict(monthly_usd=1.0, max_input_tokens=200000, max_output_tokens=400000,
                                prices={model: {"input": 1.0, "output": 1.0}}, state=str(root / "budget.json"))
    policy = dict(schema=1, revision=7, provider=provider, unassigned="deny", deny_terms=[SECRET],
                  profiles={"demo": dict(mask=["email", "phone_ru"], mask_in=["user_text", "tool_text"])},
                  bindings={"demo": dict(profile="demo", assignment_generation=GEN)})
    save(root / "config.json", config)
    save(root / "dlp.json", policy)
    return port, model, metadata, policy


@contextlib.contextmanager
def running(binary, root, port, *, revision=7):
    args = [str(binary), "host", "model-proxy", "--config", str(root / "config.json"), "--require-dlp"]
    check = subprocess.run(args + ["--check"], capture_output=True, text=True)
    assert check.returncode == 0 and f"revision {revision}" in check.stdout, check.stderr
    process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        until = time.monotonic() + 10
        while time.monotonic() < until:
            if process.poll() is not None:
                raise RuntimeError(process.stderr.read().decode())
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.03)
        else:
            raise TimeoutError("proxy startup")
        yield
    finally:
        process.terminate()
        out, err = process.communicate(timeout=10)
        for word in (TOKEN, MAIL, SECRET):
            assert word.encode() not in out + err


def request(port, body, *, sessions=(SECRET,), **headers):
    conn = http.client.HTTPConnection("127.0.0.1", port, source_address=(GUEST, 0), timeout=8)
    try:
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        conn.putrequest("POST", "/go/v1/chat/completions")
        conn.putheader("Content-Length", str(len(raw)))
        fields = {"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN, **headers}
        for name, value in fields.items():
            conn.putheader(name, value)
        for session in sessions:
            conn.putheader("x-opencode-session", session)
        conn.endheaders(raw)
        response = conn.getresponse()
        return response.status, response.read(), {k.lower(): v for k, v in response.getheaders()}
    finally:
        conn.close()


def revoked_upload(port, path, vm):
    """Prove we re-check an already authenticated request before sending it."""
    raw = json.dumps(BODY).encode()
    client = socket.create_connection(("127.0.0.1", port), timeout=5, source_address=(GUEST, 0))
    with client:
        client.sendall((f"POST /go/v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"Authorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(raw)}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").encode())
        with client.makefile("rb") as stream:
            assert stream.readline().startswith(b"HTTP/1.1 100 ")
            assert stream.readline() == b"\r\n"
            save(path, dict(vm, assignment_generation="b" * 32))
            client.sendall(raw)
            assert stream.readline().startswith(b"HTTP/1.1 403 ")


def run(binary, upstream, provider, money):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        target = f"http://127.0.0.1:{upstream.server_port}/chat/completions"
        port, model, vm, policy = fixture(root, provider, target, money)
        audit = root / "dlp-decisions.jsonl"
        usage = root / "requests.jsonl"
        budget = root / "budget.json"
        received = upstream.captured
        received.clear()
        upstream.provider = provider

        def denied(status, data, **headers):
            before = len(received)
            state = budget.read_bytes() if money else None
            code, raw, head = request(port, data, **headers)
            assert code == status and "x-request-id" in head, (code, status, raw[:200])
            assert len(received) == before
            if money:
                assert budget.read_bytes() == state
            for word in (TOKEN, MAIL, SECRET):
                assert word.encode() not in raw
            if status == 422:
                details = json.loads(raw)
                error = details["error"]
                assert error["code"] == "dlp_blocked" and head["x-request-id"] in error["message"]
                return details

        def msg(text, role="user"):
            return dict(BODY, messages=[dict(role=role, content=text)])

        check = [str(binary), "host", "model-proxy", "--config", str(root / "config.json"),
                 "--require-dlp", "--check"]
        for invalid in [dict(policy, unassigned="allow"), dict(policy, unknown=1),
                        dict(policy, profiles={"demo": {"mask": ["credential"], "mask_in": ["user_text"]}}),
                        dict(policy, bindings={"demo": {"profile": "missing", "assignment_generation": GEN}})]:
            save(root / "dlp.json", invalid)
            result = subprocess.run(check, capture_output=True)
            assert result.returncode != 0 and SECRET.encode() not in result.stderr
        save(root / "dlp.json", policy)
        with running(binary, root, port):
            status, _, head = request(port, BODY)
            assert status == 200 and head["x-vmnook-dlp"] == "allow", status
            assert len(received) == 1 and json.loads(received[0][2]) == dict(BODY, model=model)
            status, resp, head = request(port, dict(msg(MAIL + " / " + MAIL + " +7 (000) 000-00-00"), stream=True))
            assert status == 200 and b"[DONE]" in resp and head["x-vmnook-dlp"] == "mask", (status, resp[:180])
            assert head["x-vmnook-masked"] == "email=2,phone_ru=1"
            assert len(received) == 2 and json.loads(received[-1][2])["messages"][0]["content"] == "[EMAIL] / [EMAIL] [PHONE]"
            assert SECRET not in str(received) and MAIL not in str(received) and TOKEN not in str(received)
            assert received[0][0] == "/chat/completions"
            sent = [{k.lower(): v for k, v in h.items()} for _, h, _ in received]
            assert all(h["authorization"] == "Bearer synthetic" for h in sent)
            if provider == "opencode-go":
                session = sent[0]["x-opencode-session"]
                assert session and session == sent[1]["x-opencode-session"] and GEN not in session
                assert all(h["user-agent"].startswith("VMNook/") for h in sent)
            else:
                assert all("x-opencode-session" not in h for h in sent)
            for role in ["user", "system", "assistant", "tool"]:
                denied(422, msg(MAIL + " " + SECRET, role))
            denied(422, dict(BODY, messages=msg(SECRET)["messages"] + BODY["messages"]))
            denied(422, dict(msg("ok", "assistant"), messages=[
                dict(role="assistant", content=None, tool_calls=[dict(id="x", type="function",
                  function=dict(name="read", arguments=json.dumps(dict(arg=MAIL))))])]))
            denied(422, msg([dict(type="text", text=t) for t in ["fixture-", "reserved"]]))
            denied(403, dict(BODY, model=SECRET))
            denied(422, msg(MAIL, "assistant"))
            denied(422, msg(json.dumps({"accessToken": {"value": "x"}})))
            schema = denied(422, dict(BODY, tools=[dict(type="function", function=dict(name="f", description=SECRET))]))
            assert schema["source"] == "tool_schema" and "message_number" not in schema
            denied(422, dict(BODY, messages=[dict(role="assistant", content="OK", reasoning_content=SECRET)]))
            user = denied(422, dict(BODY, messages=[dict(role="user", content="OK", reasoning_content=SECRET)]))
            assert user["source"] == "reasoning_content" and user["message_number"] == 1
            assert "Remove sensitive data from this field" in user["error"]["message"]
            assert "Start a new chat" not in user["error"]["message"]
            history = denied(422, dict(BODY, messages=[
                dict(role="system", content="Use integers"),
                dict(role="user", content="2 + 2"),
                dict(role="assistant", content="4", reasoning_content="1234567894"),
                dict(role="user", content="7 * 10")]))
            assert history["rule"] == "inn_ru" and history["source"] == "reasoning_content"
            assert history["message_number"] == 3
            hint = history["error"]["message"]
            assert "reasoning_content" in hint and "message 3" in hint and "Start a new chat" in hint
            assert "1234567894" not in str(history)
            denied(400, msg('[ {"id":1,"id":2} ]'))
            denied(400, msg("[" * 34 + "0" + "]" * 34))
            denied(422, msg([dict(type="text", text=t) for t in ["demo@", "example.org"]]))
            denied(422, msg((MAIL + " ") * 257))
            denied(422, msg("4111 1111 1111 1111"))
            denied(422, msg("password=synthetic"))
            denied(422, msg("api_key=synthetic"))
            denied(422, msg("Bearer synthetic-string"))
            denied(422, msg("01 23 456789"))
            denied(415, BODY, **{"Content-Type": "text/plain"})
            denied(400, b'{"model":"deepseek-flash","messages":[{"role":"user","content":"a","content":"b"}]}')
            denied(415, msg([dict(type="image_url", image_url={})]))
            denied(415, dict(BODY, unknown=SECRET))
            denied(415, BODY, **{"Content-Encoding": "gzip"})
            denied(413, b"x" * (1024 * 1024 + 1))
            revoked_upload(port, root / "vms/demo/vm.json", vm)
            denied(403, BODY)
            save(root / "vms/demo/vm.json", {**vm, "class": "service"})
            denied(422, msg(SECRET))
            save(root / "dlp.json", dict(policy, revision=8))
            denied(503, BODY)
            assert len(received) == 2
            events = [json.loads(line) for line in audit.read_text().splitlines()]
            event = next(e for e in events if e["request_id"] == history["request_id"])
            assert all(event[k] == history[k] for k in ("rule", "source", "message_number"))
            assert all("message_number" not in e for e in events if e.get("source") == "tool_schema")
            assert events[0]["decision"] == "allow" and events[1]["decision"] == "mask"
            assert all(e["decision"] == "block" for e in events[2:]) and len(events) >= 28
            usage_rows = [json.loads(line) for line in usage.read_text().splitlines()]
            assert {e["request_id"] for e in events} == {e["request_id"] for e in usage_rows}
            for row in usage_rows[2:]:
                assert not row.get("model") and not row.get("uncertain") and row["upstream_status"] is None
            report = root / "report.json"
            subprocess.run([str(binary), "host", "model-usage-report", "--month", events[0]["ts"][:7],
                            "--tz", "UTC", "--proxy-log", str(usage), "--json-out", str(report)], check=True)
            totals = json.loads(report.read_bytes())["proxy"]
            assert totals["requests"] == 2 and totals["invalid_lines"] == 0
            assert totals["dlp"] == {"blocked": len(events) - 2, "masked": 1}
            for word in [SECRET, TOKEN, MAIL, "1234567894"]:
                assert word not in audit.read_text() + usage.read_text()
            if provider == "opencode-go":
                assert session not in audit.read_text() + usage.read_text()
        policy["profiles"]["demo"] = dict(mask=[], mask_in=[])
        save(root / "dlp.json", policy)
        with running(binary, root, port):
            denied(422, msg(MAIL))
            if money:
                # The proxy permits the content but the budget must deny it.
                limit = json.loads(budget.read_text())
                assert limit["requests"] == 2
            audit.rename(root / "retired.jsonl")
            denied(503, BODY)
        if money:
            cfg = json.loads((root / "config.json").read_bytes())
            cfg["budget"]["prices"][model]["output"] = 10000
            save(root / "config.json", cfg)
            with running(binary, root, port):
                code, _, _ = request(port, BODY)
                assert code == 402 and json.loads(budget.read_text())["requests"] == 2
        assert len(received) == 2
        print(provider, "budget" if money else "no budget", len(events) + 1 + int(money),
              "decisions, 2 upstream POSTs")


def run_go_sessions(binary, upstream):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        upstream.provider = "opencode-go"
        upstream.captured.clear()
        target = f"http://127.0.0.1:{upstream.server_port}/chat/completions"
        port, _, vm, policy = fixture(root, upstream.provider, target, False)
        other = "fixture-other-session"

        def routed_id(*sessions, token=TOKEN):
            before = len(upstream.captured)
            code, _, _ = request(port, BODY, sessions=sessions, Authorization="Bearer " + token)
            assert code == 200 and len(upstream.captured) == before + 1, code
            headers = {k.lower(): v for k, v in upstream.captured[-1][1].items()}
            session = headers["x-opencode-session"]
            assert session and SECRET not in session and other not in session
            return session

        with running(binary, root, port):
            first = routed_id(SECRET)
            second = routed_id(other)
            fallback = routed_id()
            assert len({first, second, fallback}) == 3
            assert routed_id("") == routed_id(SECRET, other) == fallback
        with running(binary, root, port):
            assert routed_id(SECRET) == first
            assert routed_id() == fallback

        token = "demo." + "c" * 64
        vm["model_proxy_token_sha256"] = hashlib.sha256(token.encode()).hexdigest()
        vm["assignment_generation"] = policy["bindings"]["demo"]["assignment_generation"] = "b" * 32
        policy["revision"] += 1
        save(root / "vms/demo/vm.json", vm)
        save(root / "dlp.json", policy)
        with running(binary, root, port, revision=policy["revision"]):
            before = len(upstream.captured)
            assert request(port, BODY)[0] == 401 and len(upstream.captured) == before
            reassigned = routed_id(SECRET, token=token)
            new_fallback = routed_id(token=token)
            assert len({first, second, fallback, reassigned, new_fallback}) == 5

        logs = (root / "requests.jsonl").read_text() + (root / "dlp-decisions.jsonl").read_text()
        for value in (SECRET, other, TOKEN, token, first, second, fallback, reassigned, new_fallback):
            assert value not in logs
        print("opencode-go session separation, fallback, restart and reassignment passed")


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve()
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Collector) as server:
        server.captured = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        for backend in ("deepseek", "opencode-go"):
            for budget_enabled in (False, True):
                run(binary, server, backend, budget_enabled)
        run_go_sessions(binary, server)
        server.shutdown()
