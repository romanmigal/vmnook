"""Mutually pinned, explicitly paired VMNook hosts. Local installs do not listen."""

import base64
import hashlib
import json
import os
import socket
import socketserver
import ssl
import subprocess
import threading

import control as c

MAX_FRAME = 512 * 1024
PORT = 18444
INCOMPATIBLE = (
    "VMNook version or commands differ. Align both hosts before using shared administration."
)


def identity(cert):
    return hashlib.sha256(cert).hexdigest()


def encode_identity(name, address, der):
    return (
        "host1."
        + base64.urlsafe_b64encode(json.dumps([name, address, der.hex()]).encode()).decode()
    )


def decode_identity(value):
    c.require(value.startswith("host1.") and len(value) < 8192, "Expected a host public identity")
    name, address, encoded = json.loads(base64.b64decode(value[6:], altchars=b"-_", validate=True))
    socket.inet_pton(socket.AF_INET, address)
    der = bytes.fromhex(encoded)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=der)
    return c.checked(name, c.NAME), {"address": address, "certificate": encoded}


def context(server, peers):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if not server:
        # Trust only the single, manually verified peer certificate.
        ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    # Load the checked inodes, even if a pathname is replaced.
    with c.checked_file(c.ROOT / "host.crt", 0o022) as cert, c.checked_file(c.ROOT / "host.key") as key:
        for source in (cert, key):
            c.require(os.fstat(source.fileno()).st_size <= 1024 * 1024, "Peer PEM file too large")
        ctx.load_cert_chain(f"/proc/self/fd/{cert.fileno()}", f"/proc/self/fd/{key.fileno()}")
    for item in peers.values():
        ctx.load_verify_locations(cadata=bytes.fromhex(item["certificate"]))
    return ctx


def send(stream, packet):
    frame = json.dumps(packet, ensure_ascii=False).encode()
    c.require(len(frame) <= MAX_FRAME, "Peer response too large")
    stream.sendall(frame + b"\n")


def receive(stream):
    with stream.makefile("rb") as source:
        data = source.readline(MAX_FRAME + 2)
    c.require(data.endswith(b"\n") and len(data) <= MAX_FRAME + 1, "Incomplete peer response")
    return json.loads(data, object_pairs_hook=c.unique_fields)


def capabilities():
    return {
        "version": c.call(["--version"], timeout=5).decode().strip(),
        "commands": hashlib.sha256(c.call(["--help"], timeout=5)).hexdigest(),
        "hidden_prompts": True,
    }


def remote(cfg, host, operation, **fields):
    item = cfg["peers"].get(host)
    c.require(item, "Unknown or revoked target. No fallback host selected.")
    if operation in ("suggest", "plan", "approve", "shell"):
        fields["cli"] = capabilities()
        # A legacy peer might silently ignore a new request field. Require
        # its explicit response before sending the operation itself.
        c.require(remote(cfg, host, "capabilities") == fields["cli"], INCOMPATIBLE)
    tls = context(False, {host: item})
    with socket.create_connection((item["address"], PORT), timeout=8) as sock:
        with tls.wrap_socket(sock, server_hostname=None) as conn:
            c.require(
                conn.getpeercert(binary_form=True).hex() == item["certificate"],
                "Wrong host certificate",
            )
            conn.settimeout({"suggest": 330, "revoke": 10, "capabilities": 12}.get(operation, 85))
            send(conn, dict(op=operation, target=host, **fields))
            if operation == "shell":
                import host_shell

                return host_shell.forward(cfg, fields["actor"], conn)
            answer = receive(conn)
            if "error" in answer:
                raise ValueError(answer["error"])
            return answer["result"]


def handle(cfg, peer, packet, stream=None):
    c.require(packet["target"] == cfg["name"], "Peer target mismatch")
    action = packet["op"]
    if action == "capabilities":
        return capabilities()
    if action in ("suggest", "plan", "approve", "shell"):
        c.require(packet.get("cli") == capabilities(), INCOMPATIBLE)
    body = packet["data"]
    if cfg["role"] == "controller":
        import request

        c.require(action == "suggest", "Peers cannot administer the controller")
        return request.ask(cfg, peer, body["prompt"])
    c.require(
        action in ("plan", "edit", "approve", "cancel", "status", "reply", "shell"),
        "Invalid peer operation",
    )
    c.require(packet["actor"] in cfg["allow"], "Operator not granted on this host")
    if action == "shell":
        import host_shell

        c.require(stream is not None, "Terminal transport required")
        return host_shell.local(cfg, packet["actor"], body, stream)
    return c.local(cfg, packet["actor"], c.checked(packet["session"], c.ID), action, body)


def failure(exc):
    if isinstance(exc, subprocess.CalledProcessError):
        return (
            c.printable((exc.stderr or b"").decode(errors="replace")[:500])
            or "Controller command failed"
        )
    if isinstance(exc, ValueError):
        return c.printable(str(exc))[:500]
    if isinstance(exc, OSError) and exc.strerror:
        return (
            c.printable(exc.strerror)[:200]
            + ". Check the operation ID before repeating any command."
        )
    return "Host unavailable. Check the operation ID before repeating any command."


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(12)
            with self.server.tls.wrap_socket(self.request, server_side=True) as conn:
                cert = conn.getpeercert(binary_form=True).hex()
                packet = receive(conn)
                cfg = c.config()
                peer = next(
                    (name for name, item in cfg["peers"].items() if item["certificate"] == cert),
                    None,
                )
                if not peer:
                    return
                try:
                    if packet.get("op") == "revoke" and packet.get("target") == cfg["name"]:
                        import setup

                        setup.revoke_from_peer(peer, cert, conn)
                    elif packet.get("op") == "shell":
                        handle(cfg, peer, packet, conn)
                    else:
                        send(conn, {"result": handle(cfg, peer, packet)})
                except (
                    KeyError,
                    TypeError,
                    ValueError,
                    OSError,
                    subprocess.SubprocessError,
                ) as exc:
                    send(conn, {"error": failure(exc)})
        except (ValueError, OSError):
            pass


class Listener(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    slots = threading.BoundedSemaphore(12)

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        super().process_request(request, address)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


def serve():
    cfg = c.config()
    c.require(cfg["peers"], "No paired hosts")
    with Listener((cfg["address"], PORT), Handler) as listener:
        listener.tls = context(True, cfg["peers"])
        listener.serve_forever()


def suggest(cfg, target, task):
    import request

    if cfg["role"] == "controller":
        text = request.ask(cfg, target, task)
    else:
        c.require(target == cfg["name"], "A paired node can administer only itself.")
        c.require(len(cfg["peers"]) == 1, "Controller disconnected. Use local vmnook.")
        text = remote(cfg, next(iter(cfg["peers"])), "suggest", data={"prompt": task})
    return request.parse(target, text)


def perform(cfg, target, actor, session, action, data):
    if target == cfg["name"]:
        return c.local(cfg, actor, session, action, data)
    c.require(cfg["role"] == "controller", "This host can manage only itself")
    return remote(cfg, target, action, data=data, actor=actor, session=session)
