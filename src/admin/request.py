#!/usr/bin/env python3
"""Guest-side approval relay: propose binds a Linux abstract Unix socket for one
channel and waits for same-user peek/answer clients. Nothing is executed here."""

import argparse
import errno
import json
import math
import os
import re
import socket
import struct
import sys
import time

MAX_COMMAND, MAX_OUTPUT, MAX_MESSAGE, MAX_TIMEOUT = 16 * 1024, 32 * 1024, 512 * 1024, 300.0
PEER_TIMEOUT, CLIENT_TIMEOUT = 1.0, 5.0
CHANNEL_RE = re.compile(r"^(?:web|cli-[0-9a-f]{32})$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ID_RE = re.compile(r"^[0-9a-f]{32}$")


class RequestError(Exception):
    def __init__(self, message, code=1):
        super().__init__(message)
        self.code = code


def address(channel):
    return b"\0vmnook-" + str(os.geteuid()).encode() + b"-" + channel.encode()


def validate_channel(channel):
    if type(channel) is not str or not CHANNEL_RE.fullmatch(channel):
        raise RequestError("bad channel: expected web or cli-<32 lowercase hex>", 2)
    return channel


def validate_id(value):
    if type(value) is not str or not ID_RE.fullmatch(value):
        raise RequestError("bad request ID: expected 32 lowercase hex", 2)
    return value


def utf8_size(text, what):
    try:
        return len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise RequestError(f"{what} is not valid UTF-8") from None


def read_stdin(limit, what):
    data = sys.stdin.buffer.read(limit + 1)
    if len(data) > limit:
        raise RequestError(f"{what} exceeds {limit} bytes", 2)
    return data


def read_command():
    try:
        command = read_stdin(MAX_COMMAND, "command").decode("utf-8")
    except UnicodeDecodeError:
        raise RequestError("command is not UTF-8", 2) from None
    if not command.strip() or any(ch != "\n" and not ch.isprintable() for ch in command):
        raise RequestError("use printable Bash text, spaces and newlines only", 2)
    return command


def check_answer(value):
    if type(value) is not dict or set(value) != {"code", "output"}:
        raise RequestError("answer JSON must contain exactly 'code' and 'output'", 2)
    code, output = value["code"], value["output"]
    if type(code) is not int or abs(code) > 2147483647:
        raise RequestError("'code' must be an integer", 2)
    if type(output) is not str or utf8_size(output, "'output'") > MAX_OUTPUT:
        raise RequestError(f"'output' must be UTF-8 up to {MAX_OUTPUT} bytes", 2)
    return {"code": code, "output": output}


def encode_json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"


def send_json(sock, value):
    sock.sendall(encode_json(value))


def read_json(sock):
    data = bytearray()
    while b"\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data.extend(chunk)
        if len(data) > MAX_MESSAGE:
            raise RequestError("message exceeds size limit")
    try:
        value = json.loads(bytes(data).split(b"\n", 1)[0].decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise RequestError("message is not valid JSON") from None
    if type(value) is not dict:
        raise RequestError("message must be a JSON object")
    return value


def write_json(value):
    sys.stdout.buffer.write(encode_json(value))
    sys.stdout.buffer.flush()


def same_user(conn):
    if not hasattr(socket, "SO_PEERCRED"):
        return False
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)[1] == os.geteuid()


def connect_client(channel, missing_ok):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(CLIENT_TIMEOUT)
    try:
        sock.connect(address(channel))
    except OSError as error:
        sock.close()
        if error.errno in (errno.ECONNREFUSED, errno.ENOENT):
            if missing_ok:
                return None
            raise RequestError("no pending request on this channel") from None
        raise RequestError(f"cannot connect to request socket: {error.strerror or error}") from None
    if not same_user(sock):
        sock.close()
        raise RequestError("wrong guest socket owner")
    return sock


def cmd_propose(args):
    channel = validate_channel(
        args.channel if args.channel is not None else os.environ.get("VMADM_CHANNEL") or "web"
    )
    if args.host and not HOST_RE.fullmatch(args.host):
        raise RequestError("invalid host alias", 2)
    proposal = {"id": os.urandom(16).hex(), "host": args.host, "command": read_command()}
    server, result = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM), None
    try:
        try:
            server.bind(address(channel))
        except OSError as error:
            if error.errno == errno.EADDRINUSE:
                raise RequestError("another request is already pending on this channel") from None
            raise RequestError(f"cannot bind request socket: {error.strerror}") from None
        server.listen(16)
        started = time.monotonic()
        deadline = started + args.timeout
        claimed = False
        while result is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            server.settimeout(remaining)
            try:
                conn, _ = server.accept()
            except socket.timeout:
                break
            with conn:
                try:
                    conn.settimeout(min(remaining, PEER_TIMEOUT))
                    if not same_user(conn):
                        send_json(conn, {"error": "permission denied"})
                        continue
                    try:
                        request = read_json(conn)
                    except RequestError as error:
                        send_json(conn, {"error": str(error)})
                        continue
                    if request.get("op") == "peek":
                        send_json(conn, proposal)
                    elif request.get("op") == "hold":
                        if request.get("id") != proposal["id"] or claimed:
                            send_json(conn, {"error": "proposal expired or already claimed"})
                            continue
                        claimed = True
                        deadline = time.monotonic() + 3900
                        send_json(conn, {"ok": True})
                    elif request.get("op") == "answer":
                        try:
                            if set(request) != {"op", "id", "code", "output"}:
                                raise RequestError("answer request has unexpected fields")
                            validate_id(request["id"])
                            if request["id"] != proposal["id"]:
                                raise RequestError("response ID does not match the pending request")
                            payload = check_answer(
                                {"code": request["code"], "output": request["output"]}
                            )
                            send_json(conn, {"ok": True})
                            result = payload
                        except RequestError as error:
                            send_json(conn, {"error": str(error)})
                    else:
                        send_json(conn, {"error": "unknown operation"})
                except OSError:
                    pass
    finally:
        server.close()
    if result is not None:
        write_json(result)
        return 0
    print(
        f"Request timed out after {time.monotonic() - started:g}s. The host did not return a result. "
        "The command may not have been approved or run. Do not repeat it blindly: "
        "check the current host state with a fresh read-only proposal first, "
        "then decide whether to ask again.",
        flush=True,
    )
    return 124


def cmd_peek(args):
    sock = connect_client(validate_channel(args.channel), missing_ok=True)
    if sock is None:
        write_json({})
        return 0
    try:
        send_json(sock, {"op": "peek"})
        reply = read_json(sock)
        if "error" in reply:
            raise RequestError(str(reply["error"]))
        if reply and set(reply) != {"id", "host", "command"}:
            raise RequestError("invalid proposal")
        write_json(reply)
        return 0
    finally:
        sock.close()


def cmd_answer(args):
    channel, answer_id = validate_channel(args.channel), validate_id(args.id)
    try:
        payload = (
            {}
            if args.op == "hold"
            else check_answer(json.loads(read_stdin(MAX_MESSAGE, "answer JSON").decode("utf-8")))
        )
    except (UnicodeDecodeError, ValueError):
        raise RequestError("answer stdin is not valid UTF-8 JSON", 2) from None
    sock = connect_client(channel, missing_ok=False)
    try:
        send_json(sock, {"op": args.op, "id": answer_id, **payload})
        reply = read_json(sock)
        if reply.get("ok") is True:
            return 0
        raise RequestError(str(reply.get("error", "answer rejected")))
    finally:
        sock.close()


def timeout_value(text):
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("timeout must be a number") from None
    if not math.isfinite(value) or value <= 0 or value > MAX_TIMEOUT:
        raise argparse.ArgumentTypeError("timeout must be > 0 and <= 300 seconds")
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(prog="request.py")
    commands = parser.add_subparsers(dest="op", required=True)
    propose = commands.add_parser("propose")
    for flag, default in (("--host", ""), ("--channel", None)):
        propose.add_argument(flag, default=default)
    propose.add_argument("--timeout", type=timeout_value, default=MAX_TIMEOUT)
    peek = commands.add_parser("peek")
    peek.add_argument("channel")
    for action in ("answer", "hold"):
        answer = commands.add_parser(action)
        answer.add_argument("channel")
        answer.add_argument("id")
    args = parser.parse_args(argv)
    try:
        if args.op == "propose":
            return cmd_propose(args)
        if args.op == "peek":
            return cmd_peek(args)
        return cmd_answer(args)
    except RequestError as error:
        print(f"vmadm: {error}", file=sys.stderr, flush=True)
        return error.code
    except (OSError, ValueError):
        print("vmadm: request socket error", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
