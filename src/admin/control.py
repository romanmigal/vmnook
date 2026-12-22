"""Host-side review and execution. Guest messages are never authority to run."""

import errno
import hashlib
import json
import os
import pty
import re
import secrets
import select
import selectors
import signal
import socket
import sqlite3
import stat
import struct
import subprocess
import syslog
import tempfile
import termios
import time
from contextlib import closing, contextmanager
from pathlib import Path

ROOT = Path("/etc/vmnook/admin")
CONFIG = ROOT / "config.json"
STATE = Path("/var/lib/vmnook/admin")
ADMIN_DISK = Path("/srv/ssd/vms/adm/rootfs.ext4")
ACCOUNTS = Path("/etc/harness-gateway/users.yaml")
BIN = os.environ.get("VMNOOK_BINARY", "/usr/local/bin/vmnook")
LIMIT = 16 * 1024
CONFIG_LIMIT = 128 * 1024
MAX_OUTPUT = 32 * 1024
CONFIRM_SECONDS = 180
EXECUTE_SECONDS = 3500
HIDDEN_LIMIT = 1024
PUBLIC_LIMIT = 256
ID = re.compile(r"[0-9a-f]{32}")
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}")
GATEWAY_USER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def checked(value, pattern=ID):
    require(isinstance(value, str) and pattern.fullmatch(value), "Invalid identifier")
    return value


def private(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    s = path.lstat()
    require(
        stat.S_ISDIR(s.st_mode) and not s.st_mode & 0o077 and s.st_uid == os.geteuid(),
        f"Unsafe directory {path}",
    )


def unique_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "Duplicate JSON field")
    return fields


@contextmanager
def checked_file(path, forbidden=0o077):
    # Check the open descriptor, including for repeated grant checks on a live PTY.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        require(
            stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and info.st_nlink == 1 and not info.st_mode & forbidden,
            f"Unsafe file {path}",
        )
        yield source


def private_json(path, limit=64 * 1024):
    with checked_file(path) as source:
        data = source.read(limit + 1)
    require(len(data) <= limit, f"File too large: {path}")
    result = json.loads(data, object_pairs_hook=unique_fields)
    require(isinstance(result, dict), f"Invalid configuration: {path}")
    return result


def disk_inode(path):
    with checked_file(path) as disk:
        return os.fstat(disk.fileno()).st_ino


def config():
    if not os.path.lexists(CONFIG):
        raise ValueError("No administrator configured. Run sudo vmnook admin setup.")
    private(ROOT)
    cfg = private_json(CONFIG, CONFIG_LIMIT)
    require(cfg["role"] in ("controller", "node"), "Administrative access disabled")
    return cfg


def hosts(cfg):
    return [checked(name, NAME) for name in (cfg["name"], *sorted(cfg["peers"]))]


def call(args, data=None, timeout=60):
    # Guest-owned tools can produce endless output. Bound both streams before
    # decoding it and do not let an unresponsive guest block a write on stdin.
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryFile() as source, selectors.DefaultSelector() as streams:
        source.write(data or b"")
        source.seek(0)
        with subprocess.Popen(
            [BIN, *args],
            stdin=source,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        ) as proc:
            out, errors = bytearray(), bytearray()
            streams.register(proc.stdout, selectors.EVENT_READ, out)
            streams.register(proc.stderr, selectors.EVENT_READ, errors)
            try:
                while streams.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(args[0], timeout)
                    for key, _ in streams.select(remaining):
                        chunk = os.read(key.fd, 8192)
                        if not chunk:
                            streams.unregister(key.fileobj)
                        key.data.extend(chunk)
                        require(len(key.data) <= 1024 * 1024, "Controller output exceeds 1 MiB")
                if proc.wait(timeout=max(0.1, deadline - time.monotonic())):
                    raise subprocess.CalledProcessError(
                        proc.returncode, args[0], stderr=bytes(errors)
                    )
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
            return bytes(out)


def printable(text):
    return "".join(c if c in "\n\t" or c.isprintable() else "?" for c in text)


def checked_text(value, what):
    require(
        isinstance(value, str) and value.strip() and len(value.encode()) <= LIMIT,
        f"Expected a non-empty {what} up to 16 KiB",
    )
    require(
        all(c == "\n" or c.isprintable() for c in value),
        f"Remove control characters, tabs or invisible formatting from the {what}",
    )
    return value


def script(value):
    checked_text(value, "script")
    require("\n" not in value, "Enter one command line.")
    return value


def inventory():
    # Keep volatile work counters out of the comparison.
    vms = json.loads(call(["list", "--json"], timeout=12))
    rows = []
    for vm in vms:
        name = vm["name"]
        require(re.fullmatch("[a-z][a-z0-9-]{0,19}", name), "Invalid local VM inventory")
        disk = Path("/srv/ssd/vms") / name / "rootfs.ext4"
        rows.append(
            (name, vm["network_slot"], vm["phase"], disk_inode(disk) if os.path.lexists(disk) else None)
        )
    slots = json.loads(call(["slot", "status", "--all", "--json"], timeout=12))
    return rows, slots


def fingerprint(rows, slots):
    return hashlib.sha256(json.dumps([sorted(rows), slots], sort_keys=True).encode()).hexdigest()


def inventory_matches(cfg, expected, rows, slots):
    if fingerprint(rows, slots) == expected:
        return True
    # Model generation wakes the controller's adm. It can suspend again
    # while the operator reviews the command. Accept only that direction.
    if cfg["role"] == "controller":
        for i, (name, slot, phase, inode) in enumerate(rows):
            if name == "adm" and phase == "suspended" and inode == cfg["disk"]:
                before_sleep = rows.copy()
                before_sleep[i] = (name, slot, "running", inode)
                return fingerprint(before_sleep, slots) == expected
    return False


def audit(actor, host, uid, event, code=None):
    record = {
        "schema": 1,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
        "event": "admin." + event,
        "actor": actor,
        "environment": "host",
        "source": None,
        "outcome": "failed" if code else "ok",
        "reason": None,
        "detail": {"target": host, "operation": uid, "code": code},
    }
    syslog.openlog("vmnook")
    syslog.syslog(syslog.LOG_NOTICE, json.dumps(record))


def database():
    private(STATE)
    db = sqlite3.connect(STATE / "jobs.sqlite", timeout=5)
    db.row_factory = sqlite3.Row
    db.execute("""CREATE TABLE IF NOT EXISTS jobs (
        id TEXT PRIMARY KEY, actor TEXT, session TEXT, host TEXT, grant_id TEXT,
        created REAL, state TEXT, script TEXT, fingerprint TEXT, code INTEGER, output TEXT,
        proposal TEXT
    )""")
    # Keep only recent receipts. Never store passwords or model transcripts.
    with db:
        now = time.time()
        db.execute("DELETE FROM jobs WHERE created < ?", (now - 86400,))
        db.execute(
            "UPDATE jobs SET script=NULL,state='expired' WHERE state='review' AND created < ?",
            (now - 180,),
        )
        db.execute(
            """UPDATE jobs SET state='unknown',script=NULL,output='Interrupted. Check target state before retrying.'
                      WHERE (state='approved' AND created < ?) OR (state='running' AND created < ?)""",
            (now - 210, now - 3900),
        )
    return db


def account_vms(row):
    invalid = "Invalid Gateway identity record"
    require(isinstance(row, dict) and set(row) <= {"password_hash", "vms", "grant_ids"}, invalid)
    require(isinstance(row.get("password_hash"), str) and row["password_hash"], invalid)
    vms = row.get("vms")
    require(isinstance(vms, list) and vms, invalid)
    require(
        all(isinstance(vm, str) and re.fullmatch("[a-z][a-z0-9-]{0,19}", vm) for vm in vms)
        and len(set(vms)) == len(vms), invalid,
    )
    grants = row.get("grant_ids", {})
    require(
        isinstance(grants, dict)
        and all(vm in vms and isinstance(g, str) and ID.fullmatch(g) for vm, g in grants.items()),
        "Invalid Gateway identity grants",
    )
    require("adm" not in vms or vms == ["adm"], "Use a dedicated adm Gateway account")
    return vms


def operator_stamp(operator):
    accounts = private_json(ACCOUNTS)
    owners = []
    for name, row in accounts.items():
        require(isinstance(name, str) and GATEWAY_USER.fullmatch(name), "Invalid Gateway identity record")
        vms = account_vms(row)
        if "adm" in vms:
            owners.append(name)
    require(owners == [operator], "Check the dedicated adm Gateway account and rerun admin setup")
    return hashlib.sha256(accounts[operator]["password_hash"].encode()).hexdigest()


def check_guest(cfg):
    if cfg["role"] == "controller":
        require(disk_inode(ADMIN_DISK) == cfg["disk"], "Admin VM changed. Run admin setup again.")


def grant(cfg, actor):
    check_guest(cfg)
    if actor.startswith("web:"):
        require(cfg.get("operator") and actor == "web:" + cfg["operator"], "Browser grant revoked")
        if cfg["role"] == "controller":
            require(
                operator_stamp(cfg["operator"]) == cfg["account"],
                "Account changed. Run admin setup again.",
            )
    else:
        require(actor.startswith("cli:"), "Unknown operator")
    return cfg["grant"]


def local(cfg, actor, session, action, data):
    require(actor.startswith("cli:"), "Only CLI operators can submit or read jobs")
    with closing(database()) as db:
        return job_request(db, cfg, actor, session, action, data)


def job_request(db, cfg, actor, session, action, data):
    name = cfg["name"]
    generation = grant(cfg, actor)
    now = time.time()
    if action == "plan":
        command = script(data["command"])
        uid = secrets.token_hex(16)
        snapshot = fingerprint(*inventory())
        with db:
            db.execute(
                "UPDATE jobs SET state='replaced', script=NULL WHERE session=? AND state='review'",
                (session,),
            )
            db.execute(
                "INSERT INTO jobs VALUES (?,?,?,?,?,?,'review',?,?,NULL,NULL,?)",
                (
                    uid,
                    actor,
                    session,
                    name,
                    generation,
                    now,
                    command,
                    snapshot,
                    checked(data["id"]),
                ),
            )
        audit(actor, name, uid, "proposed")
        return {"job": uid, "command": command, "target": name, "user": "root", "cwd": "/"}
    uid = checked(data["job"])
    row = db.execute(
        "SELECT * FROM jobs WHERE id=? AND actor=? AND host=? AND grant_id=?",
        (uid, actor, name, generation),
    ).fetchone()
    require(row is not None, "No matching operation on this host")
    if action in ("status", "reply"):
        owner = row["session"] == session and row["proposal"] == data.get("id")
        live = owner and row["state"] == "running"
        if action == "reply":
            require(live, "No confirmation for this session")
            return contact(row, {"token": checked(data["token"]), "line": data["line"]})
        result = {"job": uid, "state": row["state"], "code": row["code"], "output": row["output"]}
        if live:
            result.update(contact(row))
        return result
    require(
        row["session"] == session and row["state"] == "review",
        "Wrong login or already used confirmation",
    )
    if action == "cancel":
        with db:
            cancelled = db.execute(
                "UPDATE jobs SET state='cancelled', script=NULL WHERE id=? AND state='review'",
                (uid,),
            )
            require(cancelled.rowcount == 1, "Already submitted. Check the operation ID.")
        audit(actor, name, uid, "cancelled")
        return {"ok": True}
    require(
        action in ("edit", "approve")
        and row["script"] == data["command"]
        and row["proposal"] == data["id"],
        "Review the exact script first",
    )
    require(0 <= now - row["created"] < 180, "Confirmation expired. Request a new preview.")
    if action == "edit":
        # Preserve the original grant, inventory and expiry through the edit.
        with db:
            changed = db.execute(
                "UPDATE jobs SET script=? WHERE id=? AND state='review' AND script=?",
                (script(data["replacement"]), uid, row["script"]),
            )
            require(changed.rowcount == 1, "Review changed. Request a new preview.")
        return {"ok": True}
    require("secret" not in data, "Update vmadm to answer password prompts during execution.")
    with db:
        changed = db.execute(
            """UPDATE jobs SET state='approved' WHERE id=? AND state='review' AND script=?
               AND NOT EXISTS (SELECT 1 FROM jobs WHERE proposal=?
                               AND state IN ('approved','running','done','unknown'))""",
            (uid, data["command"], row["proposal"]),
        )
        require(changed.rowcount == 1, "Confirmation already used")
    audit(actor, name, uid, "approved")
    try:
        dispatch(db, uid)
    except (OSError, ValueError) as exc:
        with db:
            changed = db.execute(
                """UPDATE jobs SET state='failed',script=NULL,code=1,
                      output='Dispatcher failed before execution.' WHERE id=? AND state='approved'""",
                (uid,),
            )
        if changed.rowcount:
            audit(actor, name, uid, "failed", 1)
            raise ValueError(f"Dispatch failed. Check operation {uid}.") from exc
    return {"job": uid, "state": "approved"}


def dispatch(db, uid):
    # Independent transient unit survives a Gateway or transport restart.
    # No command, guest content or protected input in the systemd arguments.
    payload = json.dumps({"job": uid}).encode()
    runner = subprocess.Popen(
        [
            "/usr/bin/systemd-run",
            "--quiet",
            "--collect",
            "--pipe",
            "--wait",
            "--unit=vmnook-admin-" + uid,
            "--property=RuntimeMaxSec=3600s",
            "--",
            BIN,
            "admin",
            "worker",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )
    runner.stdin.write(payload)
    runner.stdin.close()
    # Confirm that the unit has claimed the request before returning to the CLI.
    deadline = time.monotonic() + 10
    while db.execute("SELECT state FROM jobs WHERE id=?", (uid,)).fetchone()[0] == "approved":
        require(
            runner.poll() is None and time.monotonic() < deadline,
            "Could not verify dispatch. Check this operation ID.",
        )
        time.sleep(0.1)


def prompt_kind(output):
    # Inspect the buffered PTY tail across reads. A colon on its own is
    # never enough to ask the operator for input.
    tail = output.rstrip(b" \t").lower()
    if tail.endswith((b"type the vm name to confirm:", b"[y/n]", b"[yes/no]", b"(y/n)", b"(yes/no)")):
        return "prompt"
    if re.search(rb"(?:^|[\r\n])(?:enter )?(?:password|passphrase|api key)\Z", tail) or re.search(
        rb"\b(?:password|passphrase|api key|(?:console password|api key) for [a-z0-9._-]+"
        rb"|password for [a-z0-9-]+ inside the new vm):\Z",
        tail,
    ):
        return "private_prompt"
    return None


def address(row):
    # Linux abstract sockets disappear when the worker exits. The operation
    # ID alone must not identify an input channel.
    key = (row["session"] + "/" + row["id"]).encode()
    return b"\0vmadm-" + hashlib.sha256(key).hexdigest().encode()


def trusted(sock):
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", creds)[1] == os.geteuid()


def read_frame(conn, limit):
    # One JSON line per direction. A large prompt can span several socket reads.
    with conn.makefile("rb") as stream:
        frame = stream.readline(limit + 1)
    require(not frame or (len(frame) <= limit and frame.endswith(b"\n")), "Invalid confirmation frame")
    return frame


def contact(row, reply=None):
    """Only the live reviewer can fetch or answer the current prompt."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(3)
        try:
            conn.connect(address(row))
            require(trusted(conn), "Wrong confirmation socket owner")
            conn.sendall(json.dumps(reply, ensure_ascii=False).encode() + b"\n")
            raw = read_frame(conn, 256 * 1024)
        except (ConnectionRefusedError, ConnectionResetError, BrokenPipeError):
            if reply is None:
                return {}  # Most jobs never open an input channel.
            raise ValueError("Confirmation expired. Check the operation ID.") from None
        if not raw:
            require(reply is None, "Confirmation ended. Check the operation ID.")
            return {}
        result = json.loads(raw)
        require(result.get("ok"), "Confirmation expired or rejected")
        return result


def confirm(row, fd, output, deadline, kind, redactions):
    # Nothing typed by the operator is queued in the database. A fresh token
    # prevents a late or duplicate answer from reaching a subsequent prompt.
    token = secrets.token_hex(16)
    hidden = kind == "private_prompt"
    if hidden:
        require(not termios.tcgetattr(fd)[3] & termios.ECHO, "Refusing a password prompt with echo enabled.")
    prompt = json.dumps({"ok": True, "token": token, kind: output}, ensure_ascii=False).encode()
    deadline = min(deadline, time.monotonic() + CONFIRM_SECONDS)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(address(row))
        server.listen(4)
        while time.monotonic() < deadline:
            ready, _, _ = select.select([server, fd], [], [], max(0, deadline - time.monotonic()))
            if fd in ready:
                return None  # More output or EOF, no longer waiting here.
            if not ready:
                break
            conn, _ = server.accept()
            with conn:
                if not trusted(conn):
                    continue
                conn.settimeout(1)
                try:
                    reply = json.loads(read_frame(conn, 4096))
                    if reply is None:
                        conn.sendall(prompt + b"\n")
                        continue
                    if not isinstance(reply, dict) or reply.get("token") != token:
                        conn.sendall(b'{"ok":false}\n')
                        continue
                except (OSError, ValueError):
                    continue
                cfg = config()
                require(
                    cfg["name"] == row["host"] and grant(cfg, row["actor"]) == row["grant_id"],
                    "Confirmation access revoked",
                )
                line = reply["line"]
                if line is not None:
                    limit = HIDDEN_LIMIT if hidden else PUBLIC_LIMIT
                    require(
                        isinstance(line, str) and line.isprintable() and len(line.encode()) <= limit,
                        "Invalid terminal input",
                    )
                    require(time.monotonic() < deadline, "Confirmation timed out")
                    if select.select([fd], [], [], 0)[0]:
                        return None
                    attrs = termios.tcgetattr(fd)
                    if hidden:
                        require(not attrs[3] & termios.ECHO, "Password prompt no longer private.")
                        if line:
                            redactions.add(line.encode())
                    elif attrs[3] & termios.ECHO:
                        # The operator's own terminal already echoed this answer.
                        attrs[3] &= ~termios.ECHO
                        termios.tcsetattr(fd, termios.TCSANOW, attrs)
                    data = line.encode() + b"\n"
                    require(os.write(fd, data) == len(data), "Incomplete terminal input.")
                try:
                    conn.sendall(b'{"ok":true}\n')
                except OSError:
                    pass  # The answer reached the command. Do not retry or interrupt it.
                return line is not None
    raise ValueError("Confirmation timed out")


def captured(out, redactions, *, prompt=False):
    # Look past the raw output limit to catch secrets straddling it. Never
    # expose those extra bytes, even if earlier redactions shorten the text.
    data = out
    if redactions:
        pattern = b"|".join(re.escape(s) for s in sorted(redactions, key=len, reverse=True))
        data = bytearray()
        start = 0
        for match in re.finditer(pattern, out):
            if match.start() >= MAX_OUTPUT:
                break
            data.extend(out[start:match.start()])
            data.extend(b"[redacted]")
            start = match.end()
        data.extend(out[start:MAX_OUTPUT])
    truncated = max(len(out), len(data)) > MAX_OUTPUT
    require(not (prompt and truncated), "Prompt exceeds the output limit. Use the portal host terminal.")
    text = data[:MAX_OUTPUT].decode(errors="replace").replace("\r\n", "\n")
    return printable(text) + ("\n[truncated]" if truncated else "")


def execute(command, row):
    # Give the command its own PTY, never the operator's login terminal.
    def child():
        os.chdir("/")
        os.execve(
            "/bin/bash",
            ["bash", "--noprofile", "--norc", "-ec", "--", command],
            {
                "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "HOME": "/root",
                "USER": "root",
                "LANG": "C.UTF-8",
                "TERM": "dumb",
                "PAGER": "cat",
                "SYSTEMD_PAGER": "cat",
            },
        )

    pid, fd = pty.fork()
    if pid == 0:
        try:
            child()
        finally:
            os._exit(126)
    out = bytearray()
    tail = b""
    redactions = set()

    deadline = time.monotonic() + EXECUTE_SECONDS
    status = None
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(fd, selectors.EVENT_READ)
            while time.monotonic() < deadline and sel.select(max(0, deadline - time.monotonic())):
                try:
                    chunk = os.read(fd, 8192)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    break
                if not chunk:
                    break
                out.extend(chunk[: max(0, MAX_OUTPUT + HIDDEN_LIMIT - len(out))])
                tail = (tail + chunk)[-4096:]
                if kind := prompt_kind(tail):
                    if len(out) > MAX_OUTPUT:
                        # Hidden replies cannot contain newlines. Drop the first
                        # (possibly partial) line before redacting the suffix.
                        recent = tail.partition(b"\n")[2]
                        require(recent, "Prompt line too long. Use the portal host terminal.")
                        out = bytearray(b"[Earlier output truncated. Cancel if unsure.]\n" + recent)
                    text = captured(out, redactions, prompt=True)
                    answered = confirm(row, fd, text, deadline, kind, redactions)
                    if answered is False:
                        os.killpg(pid, signal.SIGKILL)
                        return 130, text + "\nCancelled."
                    if answered:
                        if kind == "prompt":
                            out.extend(b"\n")
                        tail = b""
        # EOF only closes the PTY. The process may still be running with all
        # three descriptors redirected, so keep the same deadline while waiting.
        while True:
            finished, result = os.waitpid(pid, os.WNOHANG)
            if finished:
                status = result
                break
            left = deadline - time.monotonic()
            if left <= 0:
                os.killpg(pid, signal.SIGKILL)
                return 124, captured(out, redactions) + "\nTimed out. Check host state."
            time.sleep(min(left, 0.05))
    except BaseException:
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        raise
    finally:
        os.close(fd)
        if status is None:
            os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    return code if code >= 0 else 128 - code, captured(out, redactions)


def worker(data):
    with closing(database()) as db:
        run_job(db, data)


def run_job(db, data):
    uid = checked(data["job"])
    with db:
        row = db.execute("SELECT * FROM jobs WHERE id=? AND state='approved'", (uid,)).fetchone()
        require(row is not None, "Operation not approved")
        require(
            db.execute(
                "UPDATE jobs SET state='running',script=NULL WHERE id=? AND state='approved'",
                (uid,),
            ).rowcount
            == 1,
            "Operation already started",
        )
    actor, name = row["actor"], row["host"]
    try:
        require(actor.startswith("cli:"), "Only CLI operators can run jobs")
        current = inventory()
        cfg = config()
        require(
            cfg["name"] == name
            and row["grant_id"] == grant(cfg, actor)
            and 0 <= time.time() - row["created"] < 180,
            "Grant expired or revoked",
        )
        require(
            inventory_matches(cfg, row["fingerprint"], *current),
            "VM inventory changed. Review a new plan.",
        )
        code, output = execute(script(row["script"]), row)
    except Exception as exc:
        code, output = (
            1,
            str(exc) if isinstance(exc, ValueError) else "Cannot verify or execute the operation",
        )
    with db:
        db.execute("UPDATE jobs SET state='done', code=?, output=? WHERE id=?", (code, output, uid))
    audit(actor, name, uid, "completed", code)
