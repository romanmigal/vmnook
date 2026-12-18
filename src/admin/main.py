"""Entry point for the optional, embedded VMNook operator tools."""

import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import sys

import control as c
import peers


def web(packet, shell=False):
    cfg = c.config()
    c.require(cfg["role"] == "controller" and cfg["operator"] == packet["user"], "Access revoked")
    actor = "web:" + packet["user"]
    grant = c.grant(cfg, actor)
    revision = hashlib.sha256((packet["session"] + "/" + grant).encode()).hexdigest()
    request = packet["request"]
    if not shell:
        c.require(request["action"] == "init", "Open the host terminal in the shared portal")
        return {"local": cfg["name"], "hosts": c.hosts(cfg), "revision": revision}

    import host_shell

    c.require(request["revision"] == revision, "Access changed. Reload the portal.")
    target = c.checked(request["target"], c.NAME)
    size = request["size"]
    if target == cfg["name"]:
        return host_shell.local(cfg, actor, size)
    return peers.remote(cfg, target, "shell", actor=actor, data=size)


def main():
    os.umask(0o077)
    verb = sys.argv[1]
    if verb == "serve":
        return peers.serve()
    if verb == "worker":
        return c.worker(json.load(sys.stdin))
    if verb == "shell":
        # The PTY relay reads the same descriptor with os.read after startup.
        with os.fdopen(sys.stdin.fileno(), "rb", buffering=0, closefd=False) as source:
            hello = source.readline(4096)
        c.require(hello.endswith(b"\n"), "Invalid terminal handshake")
        return web(json.loads(hello), shell=True)
    if verb == "web":
        print(json.dumps(web(json.load(sys.stdin)), ensure_ascii=False))
        return 0
    if verb == "plan-create":
        import setup

        return setup.plan_create(c.config(), *sys.argv[2:])
    if verb in ("setup", "status", "pair", "unpair", "disable"):
        import setup

        return setup.manage(verb, sys.argv[2:])
    cfg = c.config()
    actor = "cli:" + os.environ.get("SUDO_USER", "root")
    if verb == "terminal":
        import terminal

        return terminal.run(cfg, actor, sys.argv[2], sys.argv[3])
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
        if sys.argv[1] in ("web", "shell"):
            print(json.dumps({"error": message}))
        else:
            print("vmnook admin:", message, file=sys.stderr)
            sys.exit(1)
