"""Review one suggestion locally. No terminal input or job results go to Harness."""

import os
import readline
import re
import secrets
import select
import sys
import termios
import time
from contextlib import suppress

import control as c
import peers

ERRORS = (OSError, ValueError, termios.error, c.subprocess.SubprocessError)


def edit(text, label):
    readline.set_startup_hook(lambda: readline.insert_text(text))
    try:
        # A newline typed during model generation must never approve a script.
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
        return input(label)
    finally:
        readline.set_startup_hook()
        readline.clear_history()


def interactive():
    return sys.stdin.isatty() and sys.stdout.isatty()


def read_answer(prompt, hidden, pending):
    # Keep polling during input. A blocking password reader would leave
    # echo off after the remote operation expired or lost its grant.
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd) if hidden else None
    try:
        if hidden:
            attrs = saved.copy()
            attrs[3] &= ~(termios.ECHO | termios.ECHONL)
            termios.tcsetattr(fd, termios.TCSAFLUSH, attrs)
            c.require(not termios.tcgetattr(fd)[3] & termios.ECHO, "Cannot hide terminal input.")
        else:
            termios.tcflush(fd, termios.TCIFLUSH)
        print(prompt, end="", flush=True)
        while not select.select([fd], [], [], 1)[0]:
            if not pending():
                return None
        limit = c.HIDDEN_LIMIT if hidden else c.PUBLIC_LIMIT
        raw = os.read(fd, limit + 2)
        c.require(len(raw) <= limit + 1, f"Terminal input exceeds {limit} bytes.")
        if not raw or not raw.endswith(b"\n"):
            raise KeyboardInterrupt
        try:
            line = raw[:-1].decode()
        except UnicodeDecodeError:
            raise ValueError("Invalid terminal input.") from None
        c.require(line.isprintable(), "Invalid terminal input.")
        return line
    finally:
        if hidden:
            termios.tcsetattr(fd, termios.TCSAFLUSH, saved)
            print(flush=True)


def host_mentions(hosts, prompt):
    # Keep paths, URLs and addresses intact. Only isolated names can select a host.
    words = [s.strip("()[]{}<>\"'\x60,;:?!\u00ab\u00bb") for s in prompt.split()]
    names = {name.lower() for name in hosts}
    # English and Russian destination phrases, including "on host NAME".
    prepositions = {"on", "at", "\u043d\u0430"}
    labels = {
        "host", "server", "\u0445\u043e\u0441\u0442\u0435", "\u0441\u0435\u0440\u0432\u0435\u0440\u0435"
    }
    modifiers = {"the", "this", "that"}
    found = set()
    unknown = set()
    for i, word in enumerate(words):
        marked = word.startswith(("@", "--host="))
        if marked:
            word = word.split("=", 1)[1] if word.startswith("--host=") else word[1:]
        if not word.isascii():
            continue
        token = re.sub(r":\d+$", "", word.lower())
        if token not in names:
            token = token.removesuffix(".")
        if token in names:
            found.add(token)
            continue
        previous = words[i - 1].lower() if i else ""
        # Allow one modifier between the preposition and the host label.
        if previous in labels:
            destination = any(w.lower() in prepositions for w in words[max(0, i - 3):i - 1])
        else:
            destination = previous in prepositions and token not in labels | modifiers
        if (marked or previous == "--host" or destination) and c.NAME.fullmatch(token):
            unknown.add(token)
    return [h for h in hosts if h.lower() in found], sorted(unknown)


def select_host(cfg, explicit, prompt):
    # Resolve only the operator's original words, never model text or command output.
    hosts = c.hosts(cfg)
    choices = hosts if cfg["role"] == "controller" else [cfg["name"]]
    mentioned, unknown = host_mentions(hosts, prompt)
    hint = f"Specify one target with --host NAME. Available: {', '.join(choices)}."
    c.require(not unknown, f"Unknown host: {', '.join(unknown)}. {hint}")
    if explicit:
        c.require(explicit in choices, hint)
        c.require(
            not mentioned or mentioned == [explicit],
            f"--host {explicit} conflicts with the request. Name only one host.",
        )
        return explicit
    if len(mentioned) == 1:
        c.require(mentioned[0] in choices, "A paired node can administer only itself. " + hint)
        return mentioned[0]
    c.require(not mentioned and len(choices) == 1, hint)
    return choices[0]


def run(cfg, actor, explicit, prompt):
    prompt = prompt.strip().removeprefix("/vmadm ").strip()
    try:
        c.require(prompt and prompt != "/vmadm", "Enter a request.")
        c.checked_text(prompt, "request")
        target = select_host(cfg, explicit, prompt)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2

    proposal = peers.suggest(cfg, target, prompt)
    if "hint" in proposal:
        print(proposal["hint"], file=sys.stderr)
        return 2
    command = proposal["command"]
    if not interactive():
        print(command)
        return 0
    return review(cfg, actor, target, command)


def review(cfg, actor, target, command):
    session, proposal = secrets.token_hex(16), secrets.token_hex(16)

    def perform(action, **fields):
        c.require(c.config() == cfg, "Host access changed. Check the target.")
        return peers.perform(cfg, target, actor, session, action, dict(fields, id=proposal))

    item = perform("plan", command=command)
    job = c.checked(item["job"])
    try:
        c.require(item["target"] == target and item["command"] == command, "Preview changed.")
        print(f"root@{target} /   Enter to run, Ctrl+C to cancel", flush=True)
        line = edit(command, "vmadm> ")
        if not line.strip():
            raise KeyboardInterrupt
        if line != command:
            c.require("\n" not in line, "Enter one command line.")
            perform("edit", job=job, command=command, replacement=c.script(line))
    except (*ERRORS, KeyboardInterrupt, EOFError) as exc:
        with suppress(*ERRORS):
            perform("cancel", job=job)
        if isinstance(exc, EOFError):
            raise KeyboardInterrupt from None
        raise

    check = f"Check: sudo vmnook admin result --host {target} {job}"
    shown = ""
    token = None
    try:
        perform("approve", command=line, job=job)
        deadline = time.monotonic() + 3650
        reminder = time.monotonic() + c.CONFIRM_SECONDS
        while time.monotonic() < deadline:
            status = perform("status", job=job)
            if status["state"] in ("done", "failed"):
                break
            c.require(status["state"] in ("running", "approved"), "Operation interrupted.")
            hidden = "private_prompt" in status
            if hidden or "prompt" in status:
                token = c.checked(status["token"])
                prompt = c.printable(status["private_prompt" if hidden else "prompt"])
                answer = read_answer(
                    prompt.removeprefix(shown).removeprefix("\n") if shown else prompt,
                    hidden,
                    lambda: perform("status", job=job).get("token") == token,
                )
                if answer is not None:
                    perform("reply", job=job, token=token, line=answer)
                    del answer
                shown = prompt
                token = None
                reminder = time.monotonic() + c.CONFIRM_SECONDS
                continue
            if reminder is not None and time.monotonic() >= reminder:
                print("Still running. For custom prompts use the portal host terminal. "
                      "Check the current operation before retrying.", file=sys.stderr)
                reminder = None
            time.sleep(1)
        else:
            raise ValueError("Outcome unknown.")
    except (*ERRORS, KeyboardInterrupt):
        if token:
            with suppress(*ERRORS):
                perform("reply", job=job, token=token, line=None)
        print(check, file=sys.stderr)
        raise
    output = status["output"].removeprefix(shown)
    if shown:
        output = output.removeprefix("\n")
    if output:
        print(output, end="" if output.endswith("\n") else "\n")
    code = status["code"]
    if code or not output:
        print(f"Exit {code}.", file=sys.stderr)
    if code:
        print(check, file=sys.stderr)
    return code
