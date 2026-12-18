"""Local operator interface for the same host jobs used by the Gateway."""

import getpass
import os
import queue
import readline
import secrets
import sys
import termios
import threading
import time
from contextlib import suppress

import control as c
import peers

ERRORS = (OSError, ValueError, c.subprocess.SubprocessError)


def edit(text, label):
    readline.set_startup_hook(lambda: readline.insert_text(text))
    try:
        # A newline typed during model generation must never approve a script.
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
        return input(label)
    finally:
        readline.set_startup_hook()
        readline.clear_history()


def interact(cfg, actor, target, channel, proposal):
    session = channel[4:]

    def perform(action, **fields):
        return peers.perform(
            c.config(), target, actor, session, action, dict(fields, id=proposal["id"])
        )

    def answer(code, output):
        peers.relay(cfg, channel, "answer", dict(id=proposal["id"], code=code, output=output))

    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(proposal["command"], end="" if proposal["command"].endswith("\n") else "\n")
        answer(130, "Preview only; nothing ran.")
        return 0
    command = proposal["command"].rstrip("\n")
    item = None
    try:
        c.require(proposal["host"] in ("", target), "Host mismatch. Check --host and the request.")
        while True:
            item = perform("plan", command=command)
            print(f"\n{target}   root   /   {item['job']}", flush=True)
            print("Enter runs this script once. Edit to review changes. Ctrl+C cancels.")
            line = edit(item["command"], "vmadm> ")
            if not line.strip():
                raise KeyboardInterrupt
            if line == command:
                break
            perform("cancel", job=item["job"])
            item = None
            command = c.script(line)
        job = item["job"]
        secret = (
            getpass.getpass("Protected password (Enter to skip): ")
            if os.getenv("VMADM_PASSWORD_PROMPT")
            else ""
        )
        current = peers.relay(c.config(), channel, "peek", {})
        c.require(current == proposal, "Proposal expired or changed. Nothing ran.")
        peers.relay(c.config(), channel, "hold", {"id": proposal["id"]})
    except (KeyboardInterrupt, EOFError):
        if item:
            with suppress(*ERRORS):
                perform("cancel", job=item["job"])
        with suppress(*ERRORS):
            answer(130, "Operator declined. Stop.")
        raise KeyboardInterrupt
    except ERRORS:
        with suppress(*ERRORS):
            answer(1, "Host validation or communication failed. Stop.")
        raise
    print(f"To check later: sudo vmnook admin result --host {target} {job}", flush=True)
    try:
        perform("approve", command=command, job=job, secret=secret)
        deadline = time.monotonic() + 3650
        while time.monotonic() < deadline:
            status = perform("status", job=job)
            if status["state"] in ("done", "failed"):
                break
            c.require(
                status["state"] in ("running", "approved"),
                "Operation interrupted. Check the target.",
            )
            time.sleep(1)
        else:
            raise ValueError(f"Outcome unknown. Check operation {job}.")
    except (*ERRORS, KeyboardInterrupt):
        with suppress(*ERRORS):
            answer(1, "Outcome unknown. Do not retry. Check operation " + job)
        raise
    code, output = status["code"], status["output"]
    print(output, end="" if output.endswith("\n") else "\n")
    print(f"Exit {code}. Only share output with DeepSeek after reviewing it.")
    try:
        mode = edit("", "[Enter] status only   [e] edit excerpt   [s] stop > ").strip()
        if mode not in ("", "e"):
            raise KeyboardInterrupt
        selected = ""
        if mode == "e":
            selected = edit("", "Share> ")
            c.require(len(selected.encode()) <= c.MAX_OUTPUT, "Excerpt exceeds 32 KiB")
    except (EOFError, KeyboardInterrupt):
        with suppress(*ERRORS):
            answer(130, "Operator stopped. Do not retry.")
        raise KeyboardInterrupt
    try:
        answer(code, selected)
    except ERRORS as exc:
        raise ValueError(
            f"Operation {job} finished. Result not delivered to Harness. Do not repeat."
        ) from exc
    return code


def run(cfg, actor, target, prompt):
    prompt = prompt.strip().removeprefix("/vmadm ")
    c.require(prompt and prompt != "/vmadm", "Enter a request")
    channel = "cli-" + secrets.token_hex(16)
    done = queue.Queue()
    for prefix in (r"\e[", r"\eO"):
        readline.parse_and_bind(f'"{prefix}A": previous-screen-line')
        readline.parse_and_bind(f'"{prefix}B": next-screen-line')

    def ask():
        try:
            done.put(peers.relay(cfg, channel, "ask", {"target": target, "prompt": prompt}))
        except Exception as exc:
            done.put(exc)

    threading.Thread(target=ask, daemon=True).start()
    exit_code = 0
    seen = set()
    idle = 0
    while True:
        try:
            result = done.get(timeout=1)
        except queue.Empty:
            try:
                request = peers.relay(cfg, channel, "peek", {})
            except ERRORS:
                # --start may still be waking a cold or suspended guest.
                idle += 1
                if idle > 60:
                    raise
                continue
            idle = 0
            if request and request["id"] not in seen:
                seen.add(request["id"])
                exit_code = interact(cfg, actor, target, channel, request)
                if not (sys.stdin.isatty() and sys.stdout.isatty()):
                    return exit_code
            continue
        if isinstance(result, Exception):
            raise result
        print(result["text"])
        return exit_code
