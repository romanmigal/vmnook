#!/usr/bin/env python3
"""Report whether a managed Harness instance in this guest is busy."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


CGROUP_ROOT = Path("/sys/fs/cgroup")
PROC_ROOT = Path("/proc")
API_TIMEOUT = 15
MAX_API_TIMEOUT = 60  # Keep in sync with the controller and managed guest.


def process_identity(pid):
    process = PROC_ROOT / str(pid)
    # The command name in /proc/PID/stat may contain spaces and parentheses.
    stat = (process / "stat").read_text().rsplit(")", 1)[1].split()
    membership, = (process / "cgroup").read_text().splitlines()
    if stat[0] == "Z" or not membership.startswith("0::/"):
        raise ValueError("Harness PID must be live in a cgroup v2 service")
    group = Path(membership[3:])
    if group == Path("/") or ".." in group.parts:
        raise ValueError("Harness needs a dedicated cgroup")
    return stat[19], CGROUP_ROOT / group.relative_to("/")


def has_extra_processes(group, main_pid):
    def raise_walk_error(error):
        raise error

    seen_main = False
    extra = False
    for directory, _, _ in os.walk(group, onerror=raise_walk_error):
        members = {int(pid) for pid in (Path(directory) / "cgroup.procs").read_text().split()}
        seen_main |= main_pid in members
        extra |= bool(members - {main_pid})
    if not seen_main:
        raise ValueError("Harness PID is missing from its cgroup")
    return extra


def session_api_busy(port, cookie_jar, metrics=None, timeout=API_TIMEOUT):
    origin = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + timeout
    cookie_jar = str(cookie_jar.absolute())
    if "=" in cookie_jar:
        raise ValueError("curl treats a cookie path containing '=' as a literal cookie")

    def curl(path, *options, body=None):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("Harness API check timed out")
        return subprocess.run(
            ["curl", "--disable", "--noproxy", "*", "--fail", "--silent",
             "--cookie", cookie_jar, "--header", f"Origin: {origin}", *options,
             origin + path],
            input=body, capture_output=True, text=True,
            check=True, timeout=remaining,
        ).stdout

    # Restricted API peers can list only their own sessions. The UI index admits
    # the owner cookie, so require it before trusting an empty session list.
    if curl("/", "--head", "--output", os.devnull, "--write-out", "%{http_code}") != "200":
        raise ValueError("Harness owner authentication failed")

    def request(method, args):
        return json.dumps({
            "type": "client-request", "rpcId": method, "method": method,
            "payload": {"args": args},
        })

    def result(method, response):
        envelope = json.loads(response)
        result = envelope["result"]
        if (envelope["type"] != "server-response" or envelope["rpcId"] != method
                or result["ok"] is not True):
            raise ValueError("Harness API returned an unsuccessful response")
        return result["value"]

    sessions = result("session/list", curl(
        "/api/session/list", "--header", "Content-Type: application/json",
        "--data-binary", "@-", body=request("session/list", {"_request": {}}),
    ))["items"]
    if not isinstance(sessions, list):
        raise ValueError("Harness API returned an invalid session list")
    if metrics is not None:
        metrics["sessions"] = len(sessions)
    ids = []
    for session in sessions:
        session_id = session["sessionId"]
        running = session["running"]
        if not isinstance(session_id, str) or not session_id or type(running) is not bool:
            raise ValueError("Harness API returned an invalid session summary")
        if running:
            return True
        ids.append(session_id)

    if not ids:
        return False
    with tempfile.TemporaryDirectory() as directory:
        command = ["curl", "--disable", "--parallel", "--parallel-max", "4"]
        paths = []
        for index, session_id in enumerate(ids):
            if index:
                command.append("--next")
            path = Path(directory) / str(index)
            paths.append(path)
            command.extend([
                "--noproxy", "*", "--fail", "--silent", "--cookie", cookie_jar,
                "--header", f"Origin: {origin}", "--header", "Content-Type: application/json",
                "--data-raw", request("session/state", {"request": {"sessionId": session_id}}),
                "--output", str(path), origin + "/api/session/state",
            ])
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("Harness API check timed out")
        subprocess.run(command, capture_output=True, check=True, timeout=remaining)
        states = [result("session/state", path.read_text()) for path in paths]
        if time.monotonic() >= deadline:
            raise ValueError("Harness API check timed out")

    for state in states:
        running, active, queue, pending = (state[key] for key in (
            "running", "active", "queue", "pendingInput",
        ))
        if (type(running) is not bool or type(active) is not bool
                or not isinstance(pending, list)
                or not (isinstance(queue, list) if active else queue is None)):
            raise ValueError("Harness API returned an invalid session state")
        if running or queue or pending:
            return True
    return False


def is_busy(port, cookie_jar, main_pid, metrics=None, timeout=API_TIMEOUT):
    identity = process_identity(main_pid)
    if has_extra_processes(identity[1], main_pid) or session_api_busy(port, cookie_jar, metrics, timeout):
        return True
    extra = has_extra_processes(identity[1], main_pid)
    if process_identity(main_pid) != identity:
        raise ValueError("Harness restarted or moved during the check")
    return extra


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True, help="Harness loopback HTTP port")
    parser.add_argument("--cookie-jar", type=Path, required=True, help="Harness owner cookie jar")
    parser.add_argument("--pid", type=int, required=True, help="MainPID of the dedicated Harness service")
    parser.add_argument("--budget", type=int, default=API_TIMEOUT, help="API budget in seconds")
    parser.add_argument("--json", action="store_true", help="Include the session count")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or args.pid <= 0 or not 1 <= args.budget <= MAX_API_TIMEOUT:
        parser.error("expected a valid TCP port, a positive Harness PID and budget from 1 to 60 seconds")

    metrics = {"sessions": None}
    try:
        busy = is_busy(args.port, args.cookie_jar, args.pid, metrics, args.budget)
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError):
        result, code = "unknown", 2
    else:
        result, code = ("busy", 1) if busy else ("idle", 0)
    print(json.dumps({"result": result, **metrics}) if args.json else result)
    return code


if __name__ == "__main__":
    sys.exit(main())
