"""Interactive operator PTY. The guest never owns or sees this transport."""

import errno
import fcntl
import json
import os
import pty
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import termios
import time
from contextlib import suppress

import control as c

IDLE = 15 * 60
FRAME = 128 * 1024


def resize(fd, size):
    cols, rows = size
    c.require(
        type(cols) is int and 2 <= cols <= 1000 and type(rows) is int and 1 <= rows <= 500,
        "Invalid terminal dimensions",
    )
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def validate(cfg, actor):
    current = c.config()
    c.require(
        actor == "web:" + current["operator"]
        and current["name"] == cfg["name"]
        and current["role"] == cfg["role"]
        and (current["role"] == "controller" or actor in current["allow"])
        and c.grant(current, actor) == cfg["grant"],
        "Terminal access revoked",
    )


def output(stream, chunk):
    if stream is None:
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
    else:
        stream.sendall(chunk)


def pump(cfg, actor, conn, master=None):
    # Once streaming starts stdout is exclusively PTY data. Signal EOF on
    # revocation, disconnect or invalid input, never interleave JSON errors.
    with suppress(ValueError, OSError, TypeError, KeyError):
        stream_io(cfg, actor, conn, master)


def stream_io(cfg, actor, conn, master):
    # At the controller, relay the encrypted node stream without parsing PTY
    # bytes. A local shell and the node both parse input only at the PTY.
    relay = master is None
    source = 0 if relay or conn is None else conn
    sink = conn if relay else master
    if conn is not None:
        conn.settimeout(8)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 15)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 5)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    lines = bytearray()
    pending = bytearray()
    deadline = time.monotonic() + IDLE
    check = 0
    while time.monotonic() < deadline:
        buffered = conn is not None and conn.pending()
        reads, writes, _ = select.select(
            [source, sink], [master] if pending else [], [], 0 if buffered else 1
        )
        if buffered:
            reads.append(conn)
        if time.monotonic() >= check or source in reads:
            validate(cfg, actor)
            check = time.monotonic() + 1
        if source in reads:
            chunk = os.read(0, 16384) if source == 0 else conn.recv(16384)
            if not chunk:
                return
            deadline = time.monotonic() + IDLE
            if relay:
                conn.sendall(chunk)
            else:
                lines.extend(chunk)
                while b"\n" in lines:
                    line, _, lines = lines.partition(b"\n")
                    c.require(len(line) <= FRAME, "Input too large")
                    event = json.loads(line)
                    if "size" in event:
                        resize(master, event["size"])
                    else:
                        pending.extend(event["input"].encode("utf-8"))
                        c.require(len(pending) <= FRAME, "Slow terminal")
                c.require(len(lines) <= FRAME, "Input too large")
        if writes:
            with suppress(BlockingIOError):
                del pending[:os.write(master, pending)]
        if sink in reads:
            try:
                chunk = conn.recv(16384) if relay else os.read(master, 16384)
            except OSError as exc:
                if not relay and exc.errno == errno.EIO:
                    return  # Linux closes a PTY master with EIO on shell exit.
                raise
            if not chunk:
                return
            deadline = time.monotonic() + IDLE
            output(None if relay else conn, chunk)


def forward(cfg, actor, conn):
    validate(cfg, actor)
    pump(cfg, actor, conn)


def local(cfg, actor, size, conn=None):
    validate(cfg, actor)
    host = c.checked(cfg["name"], c.NAME)
    uid = secrets.token_hex(16)
    master, slave = pty.openpty()
    try:
        resize(slave, size)
        # A peer listener is multithreaded. Set the controlling tty in a
        # separate interpreter after exec, never in a Python preexec_fn.
        child = subprocess.Popen(
            [
                sys.executable, "-I", "-c",
                "import os,fcntl,termios; fcntl.ioctl(0,termios.TIOCSCTTY,0); "
                "os.execv('/bin/bash',['bash','--noprofile','--norc','-i'])",
            ],
            start_new_session=True,
            stdin=slave, stdout=slave, stderr=slave,
            cwd="/",
            env={
                "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "HOME": "/root",
                "HISTFILE": "/dev/null",
                "USER": "root",
                "TERM": "xterm-256color",
                "LANG": "C.UTF-8",
                "PS1": "root@" + host + r":\w# ",
            },
        )
    except BaseException:
        os.close(master)
        raise
    finally:
        os.close(slave)
    try:
        os.set_blocking(master, False)
        c.audit(actor, host, uid, "shell-open")
        output(conn, b'{"ready":true}\n')
        pump(cfg, actor, conn, master)
    finally:
        # Closing the PTY hangs up the foreground job as well as the shell.
        os.close(master)
        with suppress(ProcessLookupError):
            child.send_signal(signal.SIGHUP)
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
        c.audit(actor, host, uid, "shell-close")
