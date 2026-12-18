"""Host-side review and execution. Guest messages are never authority to run."""

import hashlib
import json
import os
import pty
import re
import secrets
import selectors
import signal
import sqlite3
import stat
import subprocess
import syslog
import tempfile
import termios
import time
from contextlib import closing
from pathlib import Path

ROOT = Path("/etc/vmnook/admin")
CONFIG = ROOT / "config.json"
STATE = Path("/var/lib/vmnook/admin")
ADMIN_DISK = Path("/srv/ssd/vms/adm/rootfs.ext4")
ACCOUNTS = Path("/etc/harness-gateway/users.yaml")
BIN = os.environ.get("VMNOOK_BINARY", "/usr/local/bin/vmnook")
GUEST = 'python3 "$HOME/.dsh/skills/vmadm/request.py"'
LIMIT = 16 * 1024
MAX_OUTPUT = 32 * 1024
ID = re.compile(r"[0-9a-f]{32}")
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}")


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


def config():
    if not CONFIG.exists():
        raise ValueError("No administrator configured. Run sudo vmnook admin setup.")
    private(ROOT)
    s = CONFIG.lstat()
    require(
        stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and not s.st_mode & 0o077,
        "Unsafe administrator configuration",
    )
    cfg = json.loads(CONFIG.read_bytes())
    require(cfg["role"] in ("controller", "node"), "Administrative access disabled")
    return cfg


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


def script(value):
    require(
        isinstance(value, str) and value.strip() and len(value.encode()) <= LIMIT,
        "Expected a non-empty script up to 16 KiB",
    )
    require(
        all(c == "\n" or c.isprintable() for c in value),
        "Remove control characters, tabs or invisible formatting from the script",
    )
    return value


def guest(channel, action, data):
    checked(channel, re.compile("web|cli-[a-f0-9]{32}"))
    if action == "ask":
        require(channel != "web", "Invalid terminal request")
        task = data["prompt"]
        require(isinstance(task, str) and 0 < len(task.encode()) <= LIMIT, "Invalid prompt")
        prompt = (
            f"/vmadm Use the installed vmadm skill. This terminal's channel is {channel}. "
            "For every host command call python3 ~/.dsh/skills/vmadm/request.py propose "
            f"--channel {channel} with the script on stdin. The operator selected host "
            f"{checked(data['target'], NAME)}. Do not run host commands inside the VM. "
            "Wait for the result. Stop if declined. Task:\n" + task
        )
        return {
            "text": printable(
                call(["ask", "--start", "adm", "--", prompt], timeout=4500).decode(
                    errors="replace"
                )[:32768]
            )
        }
    # A browser can resume an idle guest. During CLI startup the concurrent
    # ask owns the wake, so the poller waits for that wake instead.
    wake = channel == "web" or action != "peek"
    args = ["sh", "--start", "adm"] if wake else ["sh", "adm"]
    if action == "peek":
        raw = call([*args, f"{GUEST} peek {channel}"], timeout=65 if wake else 15)
        require(len(raw) < 110000, "Guest response too large")
        proposal = json.loads(raw)
        if proposal == {}:
            return {}
        return {
            "id": checked(proposal["id"]),
            "command": script(proposal["command"]),
            "host": checked(proposal["host"], NAME) if proposal.get("host") else "",
        }
    if action == "hold":
        call([*args, f"{GUEST} hold {channel} {checked(data['id'])}"], timeout=65)
        return {"ok": True}
    require(action == "answer", "Unknown guest action")
    output = data.get("output", "")
    require(isinstance(output, str) and len(output.encode()) <= MAX_OUTPUT, "Output too long")
    payload = json.dumps({"code": int(data["code"]), "output": output}, ensure_ascii=False).encode()
    call([*args, f"{GUEST} answer {channel} {checked(data['id'])}"], data=payload, timeout=65)
    return {"ok": True}


def inventory():
    # Keep volatile work counters out of the comparison. A VM replacement,
    # slot reassignment or power transition should invalidate a pending plan.
    vms = json.loads(call(["list", "--json"], timeout=12))
    rows = []
    for vm in vms:
        name = vm["name"]
        require(re.fullmatch("[a-z][a-z0-9-]{0,19}", name), "Invalid local VM inventory")
        disk = Path("/srv/ssd/vms") / name / "rootfs.ext4"
        rows.append(
            (name, vm["network_slot"], vm["phase"], disk.stat().st_ino if disk.exists() else None)
        )
    slots = json.loads(call(["slot", "status", "--all", "--json"], timeout=12))
    return hashlib.sha256(json.dumps([sorted(rows), slots], sort_keys=True).encode()).hexdigest()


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


def operator_stamp(operator):
    accounts = json.loads(ACCOUNTS.read_bytes())
    owners = [name for name, row in accounts.items() if "adm" in row["vms"]]
    require(owners == [operator], "Check the dedicated adm Gateway account and rerun admin setup")
    return hashlib.sha256(accounts[operator]["password_hash"].encode()).hexdigest()


def check_guest(cfg):
    if cfg["role"] == "controller":
        require(ADMIN_DISK.stat().st_ino == cfg["disk"], "Admin VM changed. Run admin setup again.")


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
    with closing(database()) as db:
        return job_request(db, cfg, actor, session, action, data)


def job_request(db, cfg, actor, session, action, data):
    name = cfg["name"]
    generation = grant(cfg, actor)
    now = time.time()
    if action == "plan":
        command = script(data["command"])
        uid = secrets.token_hex(16)
        snapshot = inventory()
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
    if action == "status":
        return {"job": uid, "state": row["state"], "code": row["code"], "output": row["output"]}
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
        action == "approve" and row["script"] == data["command"] and row["proposal"] == data["id"],
        "Review the exact script first",
    )
    require(0 <= now - row["created"] < 180, "Confirmation expired. Request a new preview.")
    secret = data.get("secret", "")
    require(
        isinstance(secret, str)
        and len(secret.encode()) <= 1024
        and all(c.isprintable() for c in secret),
        "Invalid protected input",
    )
    with db:
        changed = db.execute(
            """UPDATE jobs SET state='approved' WHERE id=? AND state='review'
               AND NOT EXISTS (SELECT 1 FROM jobs WHERE proposal=?
                               AND state IN ('approved','running','done','unknown'))""",
            (uid, row["proposal"]),
        )
        require(changed.rowcount == 1, "Confirmation already used")
    audit(actor, name, uid, "approved")
    try:
        dispatch(db, uid, secret)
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


def dispatch(db, uid, secret):
    # Independent transient unit survives a Gateway or transport restart.
    # No command, guest content or protected input in the systemd arguments.
    payload = json.dumps({"job": uid, "secret": secret}).encode()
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
    # Wait until the unit has claimed the request before the transient web
    # handler exits. Otherwise systemd can reap systemd-run before it submits.
    deadline = time.monotonic() + 10
    while db.execute("SELECT state FROM jobs WHERE id=?", (uid,)).fetchone()[0] == "approved":
        require(
            runner.poll() is None and time.monotonic() < deadline,
            "Could not verify dispatch. Check this operation ID.",
        )
        time.sleep(0.1)


def execute(command, secret):
    # The login terminal is never inherited. Use a private tty only for
    # programs such as gateway setup which read their password from /dev/tty.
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
            },
        )

    if secret:
        pid, fd = pty.fork()
        if pid == 0:
            try:
                child()
            finally:
                os._exit(126)
    else:
        fd, write = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.setsid()
                os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
                os.dup2(write, 1)
                os.dup2(write, 2)
                child()
            finally:
                os._exit(126)
        os.close(write)
    out = bytearray()
    sent = 0
    deadline = time.monotonic() + (300 if secret else 3500)
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(fd, selectors.EVENT_READ)
            while time.monotonic() < deadline and sel.select(max(0, deadline - time.monotonic())):
                try:
                    chunk = os.read(fd, 8192)
                except OSError as exc:
                    if not secret or exc.errno != 5:
                        raise
                    break
                if not chunk:
                    break
                out.extend(chunk[: max(0, MAX_OUTPUT + 1 - len(out))])
                if secret and sent < 2 and chunk.rstrip().endswith(b":"):
                    if not termios.tcgetattr(fd)[3] & termios.ECHO:
                        os.write(fd, secret.encode() + b"\n")
                        sent += 1
            else:
                os.killpg(pid, signal.SIGKILL)
                out.extend(b"\nTimed out. Check host state.")
    finally:
        os.close(fd)
        _, status = os.waitpid(pid, 0)
    text = out.decode(errors="replace").replace("\r\n", "\n")
    if secret:
        text = text.replace(secret, "[redacted]")
    if len(out) > MAX_OUTPUT:
        text += "\n[truncated]"
    code = os.waitstatus_to_exitcode(status)
    return code if code >= 0 else 128 - code, printable(text)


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
        require(row["fingerprint"] == inventory(), "VM inventory changed. Review a new plan.")
        cfg = config()
        require(
            cfg["name"] == name
            and row["grant_id"] == grant(cfg, actor)
            and 0 <= time.time() - row["created"] < 180,
            "Grant expired or revoked",
        )
        code, output = execute(row["script"], data["secret"])
    except Exception as exc:
        code, output = (
            1,
            str(exc) if isinstance(exc, ValueError) else "Cannot verify or execute the operation",
        )
    with db:
        db.execute("UPDATE jobs SET state='done', code=?, output=? WHERE id=?", (code, output, uid))
    audit(actor, name, uid, "completed", code)
