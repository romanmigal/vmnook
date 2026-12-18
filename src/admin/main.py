"""Entry point for the optional, embedded VMNook operator tools."""

import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import sys
from contextlib import suppress

import control as c
import peers


def web(packet):
    cfg = c.config()
    c.require(cfg["role"] == "controller" and cfg["operator"] == packet["user"], "Access revoked")
    actor = "web:" + packet["user"]
    c.grant(cfg, actor)
    session = hashlib.sha256(packet["session"].encode()).hexdigest()[:32]
    request = packet["request"]
    action = request["action"]
    if action == "init":
        return {"local": cfg["name"], "hosts": [cfg["name"], *sorted(cfg["peers"])]}
    if action == "peek":
        return c.guest("web", "peek", {})
    if action == "answer":
        return c.guest("web", "answer", request)
    c.require(action in ("plan", "approve", "cancel", "status"), "Invalid operation")
    name = c.checked(request["target"], c.NAME)
    if action in ("plan", "approve"):
        pending = c.guest("web", "peek", {})
        c.require(
            pending and pending["id"] == request["id"], "The guest request changed or expired"
        )
        c.require(pending["host"] in ("", name), "Select the host requested in Harness")
        if action == "approve":
            c.guest("web", "hold", {"id": pending["id"]})
    try:
        return peers.perform(cfg, name, actor, session, action, request)
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error, subprocess.SubprocessError):
        if action == "approve":
            # Only the handler that acquired this claim may release it.
            # A network failure can happen after dispatch, so avoid guessing
            # whether the job ran or prompting the model to try again.
            with suppress(ValueError, OSError, subprocess.SubprocessError):
                c.guest(
                    "web",
                    "answer",
                    dict(
                        id=request["id"],
                        code=1,
                        output="Approval or delivery failed. Outcome unknown. Stop and check the operation ID.",
                    ),
                )
        raise


def main():
    os.umask(0o077)
    verb = sys.argv[1]
    if verb == "serve":
        return peers.serve()
    if verb == "worker":
        return c.worker(json.load(sys.stdin))
    if verb == "web":
        print(json.dumps(web(json.load(sys.stdin)), ensure_ascii=False))
        return 0
    if verb in ("setup", "status", "pair", "unpair", "disable"):
        import setup

        return setup.manage(verb, sys.argv[2:])
    cfg = c.config()
    actor = "cli:" + os.environ.get("SUDO_USER", "root")
    target = c.checked(sys.argv[2] or cfg["name"], c.NAME)
    if target != cfg["name"]:
        c.require(cfg["role"] == "controller" and target in cfg["peers"], "Host not paired here")
    if verb == "result":
        result = peers.perform(
            cfg, target, actor, secrets.token_hex(16), "status", {"job": sys.argv[3]}
        )
        print(result["state"], result["code"] if result["code"] is not None else "")
        print(result["output"] or "")
        return result["code"] if result["code"] is not None else 3
    if verb == "terminal":
        import terminal

        return terminal.run(cfg, actor, target, sys.argv[3])
    raise ValueError("Invalid admin operation")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except EOFError:
        sys.exit(
            "vmnook admin: setup needs an interactive terminal. Retry sudo vmnook admin setup."
        )
    except (
        KeyError,
        TypeError,
        ValueError,
        OSError,
        sqlite3.Error,
        subprocess.SubprocessError,
    ) as exc:
        message = peers.failure(exc)
        if sys.argv[1] == "web":
            print(json.dumps({"error": message}))
        else:
            print("vmnook admin:", message, file=sys.stderr)
            if sys.argv[1] == "terminal":
                print(
                    "Check sudo vmnook admin status and sudo vmnook capacity locally. On the controller check sudo vmnook status adm and the model proxy service.",
                    file=sys.stderr,
                )
            sys.exit(1)
