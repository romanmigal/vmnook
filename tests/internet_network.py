"""Controlled endpoints for the isolated Linux internet policy test."""

import http.server
import pathlib
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time

FIRST = "11.77.1.10"
SECOND = "11.77.2.10"
THIRD = "11.77.3.10"


def wire_name(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def dns_response(data, state):
    labels = []
    end = 12
    while data[end]:
        size = data[end]
        labels.append(data[end + 1:end + 1 + size].decode())
        end += size + 1
    name = ".".join(labels)
    question = data[12:end + 5]
    kind = struct.unpack_from("!H", data, end + 1)[0]
    changed = state.read_text().strip()
    if changed == "fail":
        return data[:2] + struct.pack("!5H", 0x8182, 1, 0, 0, 0) + question
    records = []
    if kind == 1:
        if name == "blocked.test":
            records.append(("blocked.test", 5, wire_name("alias.test")))
        elif name == "alias.test":
            for address in ([SECOND] if changed == "second" else [FIRST, THIRD]):
                records.append(("alias.test", 1, socket.inet_aton(address)))
        elif name in ("allowed.test", "other.test"):
            address = FIRST if name == "allowed.test" else SECOND
            records.append((name, 1, socket.inet_aton(address)))
    answer = b"".join(
        wire_name(owner) + struct.pack("!HHIH", typ, 1, 3, len(value)) + value
        for owner, typ, value in records
    )
    return data[:2] + struct.pack("!5H", 0x8180, 1, len(records), 0, 0) + question + answer


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        data, transport = self.request
        transport.sendto(dns_response(data, self.server.state), self.client_address)


class Http(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://blocked.test/")
            self.end_headers()
        else:
            body = self.headers["Host"].encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def log_message(self, *_):
        pass


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        data, transport = self.request
        transport.sendto(data, self.client_address)


class Stream(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while data := self.request.recv(1024):
                self.request.sendall(data)
        except (ConnectionResetError, BrokenPipeError):
            pass


class Push(socketserver.BaseRequestHandler):
    def handle(self):
        state = self.server.state
        before = state.read_text()
        self.request.sendall(b"before")
        for _ in range(500):
            time.sleep(0.02)
            if state.read_text() != before:
                self.request.sendall(b"after")
                return


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()


def setup(work, mode):
    if mode == "host":
        server = socketserver.ThreadingUDPServer(("127.0.0.2", 53), Dns)
        server.state = work / "dns-state"
        serve(server)
        serve(socketserver.ThreadingTCPServer(("172.16.0.1", 2049), Stream))
        serve(socketserver.ThreadingTCPServer(("172.16.0.1", 18443), Stream))
    elif mode == "peer":
        serve(http.server.ThreadingHTTPServer(("172.16.0.6", 80), Http))
    else:
        plain = http.server.ThreadingHTTPServer(("0.0.0.0", 80), Http)
        secure = http.server.ThreadingHTTPServer(("0.0.0.0", 443), Http)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(work / "origin.pem", work / "origin.key")
        secure.socket = context.wrap_socket(secure.socket, server_side=True)
        for address in (FIRST, SECOND, THIRD):
            serve(socketserver.ThreadingUDPServer((address, 9000), Echo))
        push = socketserver.ThreadingTCPServer(("0.0.0.0", 9002), Push)
        push.state = work / "push-state"
        serve(push)
        for server in (plain, secure, socketserver.ThreadingTCPServer(("0.0.0.0", 9001), Stream)):
            serve(server)
    (work / f"{mode}-ready").touch()
    while True:
        time.sleep(30)


def client(ip, mode):
    kind = socket.SOCK_DGRAM if mode == "udp" else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as connection:
        connection.settimeout(1.5)
        connection.connect((ip, {"udp": 9000, "stream": 9001, "push": 9002, "local": 2049, "model": 18443}[mode]))
        payload = b"before"
        if mode != "push":
            connection.sendall(payload)
        assert connection.recv(1024) == payload
        if mode != "udp":
            print("ready", flush=True)
            assert sys.stdin.readline().strip() == "check"
            payload = b"after"
            try:
                if mode != "push":
                    connection.sendall(payload)
                reply = connection.recv(1024)
            except TimeoutError:
                reply = b""
            print("continues" if reply == payload else "closed", flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "client":
        client(sys.argv[2], sys.argv[3])
    else:
        setup(pathlib.Path(sys.argv[2]), sys.argv[1])
