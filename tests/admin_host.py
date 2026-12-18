"""Linux integration tests for the operator protocol. No KVM or real credentials."""

import json
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / "src/admin"
sys.path.insert(0, str(SOURCE))
import control as c
import main
import peers
import setup
import terminal


class HostTests(unittest.TestCase):
    def setUp(self):
        journal = mock.patch.object(c.syslog, "syslog")
        journal.start()
        self.addCleanup(journal.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg = dict(
            role="node",
            name="alpha",
            operator="ops",
            allow=["web:ops", "cli:alice"],
            peers={},
            grant="generation",
        )
        env = mock.patch.multiple(
            c, ROOT=self.root, CONFIG=self.root / "cfg", STATE=self.root / "state"
        )
        env.start()
        self.addCleanup(env.stop)
        c.CONFIG.write_text(json.dumps(self.cfg))
        c.CONFIG.chmod(0o600)
        self.actor = "web:ops"
        self.proposal = secrets.token_hex(16)
        self.session = secrets.token_hex(16)
        snapshot = mock.patch.object(c, "inventory", return_value="free")
        self.inventory = snapshot.start()
        self.addCleanup(snapshot.stop)
        cli = mock.patch.object(
            peers, "capabilities", return_value={"version": "test", "commands": "fixture"}
        )
        cli.start()
        self.addCleanup(cli.stop)
        self.mark = self.root / "executed"
        self.command = (
            "printf approved > " + str(self.mark) + "\nprintf stdout; printf stderr >&2; exit 7"
        )

    def perform(self, action, **data):
        data.setdefault("id", self.proposal)
        return c.local(self.cfg, self.actor, self.session, action, data)

    def plan(self):
        doc = self.perform("plan", command=self.command)
        self.assertEqual(doc["command"], self.command)
        self.assertEqual(doc["target"], "alpha")
        self.assertFalse(self.mark.exists())
        return doc["job"]

    def approve(self, uid):
        # Substitute only the transient launcher, not the claim or executor.
        spawn = subprocess.Popen
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "control.py").write_bytes((SOURCE / "control.py").read_bytes())
            program = (
                "import json,sys,pathlib,control as c; "
                "c.ROOT=pathlib.Path(sys.argv[1]);c.STATE=c.ROOT/'state';c.CONFIG=c.ROOT/'cfg';"
                "c.inventory=lambda:sys.argv[2]; c.audit=lambda *args:None; c.worker(json.load(sys.stdin))"
            )
            children = []

            def service(argv, **kwargs):
                self.assertEqual(argv[-2:], ["admin", "worker"])
                self.assertNotIn(self.command, argv)
                proc = spawn(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        program,
                        str(self.root),
                        self.inventory.return_value,
                    ],
                    cwd=temp,
                    **kwargs,
                )
                children.append(proc)
                return proc

            with mock.patch.object(subprocess, "Popen", side_effect=service):
                self.perform("approve", command=self.command, job=uid)
            for child in children:
                self.assertEqual(child.wait(timeout=10), 0)

    def test_exact_script_runs_once_and_receipt_survives_reconnect(self):
        uid = self.plan()
        with self.assertRaises(ValueError):
            self.perform("approve", job=uid, command=self.command + " ")
        self.approve(uid)
        self.assertEqual(self.mark.read_text(), "approved")
        with self.assertRaises(ValueError):
            self.approve(uid)
        self.session = secrets.token_hex(16)
        report = self.perform("status", job=uid)
        self.assertEqual(
            (report["state"], report["code"], report["output"]), ("done", 7, "stdoutstderr")
        )

    def test_same_proposal_cannot_run_twice_from_different_sessions(self):
        uid = self.plan()
        first = self.session
        self.session = secrets.token_hex(16)
        other_uid = self.plan()
        with self.assertRaises(ValueError):
            self.perform("approve", command=self.command, job=other_uid, id=secrets.token_hex(16))
        self.approve(other_uid)
        self.session = first
        with self.assertRaisesRegex(ValueError, "already used"):
            self.approve(uid)

    def test_cancel_replace_revoke_and_expire(self):
        uid = self.plan()
        self.perform("cancel", job=uid)
        with self.assertRaises(ValueError):
            self.approve(uid)
        uid, next_uid = self.plan(), self.plan()
        with self.assertRaises(ValueError):
            self.approve(uid)
        with mock.patch.object(time, "time", return_value=time.time() + 181):
            with self.assertRaises(ValueError):
                self.approve(next_uid)
        self.cfg["grant"] = "changed"
        with self.assertRaises(ValueError):
            self.approve(next_uid)
        self.assertFalse(self.mark.exists())

    def test_changed_slot_fails_before_exec(self):
        uid = self.plan()
        self.inventory.return_value = "slot-19-taken"
        self.approve(uid)
        self.assertFalse(self.mark.exists())
        self.assertIn("inventory", self.perform("status", job=uid)["output"])

    def test_dispatch_failure_has_a_final_receipt(self):
        uid = self.plan()
        with mock.patch.object(subprocess, "Popen", side_effect=OSError):
            with self.assertRaisesRegex(ValueError, "Dispatch failed"):
                self.approve(uid)
        self.assertEqual(self.perform("status", job=uid)["state"], "failed")
        self.assertFalse(self.mark.exists())

    def test_controller_output_is_bounded(self):
        with mock.patch.object(c, "BIN", sys.executable):
            self.assertEqual(c.call(["-c", "print(input())"], b"ok"), b"ok\n")
            with self.assertRaisesRegex(ValueError, "exceeds"):
                c.call(["-c", "print('x'*2000000)"])

    def test_terminal_preview_cancel_edit_and_expiry(self):
        proposal = dict(host="alpha", id=self.proposal, command="echo first\necho last")

        def interact():
            return terminal.interact(
                self.cfg, "cli:alice", "alpha", "cli-" + self.session, proposal
            )

        with (
            mock.patch("builtins.print") as printed,
            mock.patch.object(peers, "relay", return_value={}) as relay,
            mock.patch.object(peers, "perform", wraps=peers.perform) as perform,
            mock.patch.object(sys.stdin, "isatty", return_value=False) as tty,
            mock.patch.object(sys.stdout, "isatty", return_value=True),
        ):
            self.assertEqual(interact(), 0)
            printed.assert_called_once_with(proposal["command"], end="\n")
            perform.assert_not_called()
            tty.return_value = True
            with mock.patch.object(terminal, "edit", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    interact()
            self.assertEqual(relay.call_args.args[-1]["code"], 130)
            with mock.patch.object(terminal, "edit", side_effect=["echo edited", "echo edited"]):
                with self.assertRaisesRegex(ValueError, "expired"):
                    interact()
            self.assertEqual(relay.call_args.args[-1]["code"], 1)
            self.assertEqual(
                [x.args[4] for x in perform.call_args_list],
                ["plan", "cancel", "plan", "cancel", "plan"],
            )
            self.assertEqual(perform.call_args.args[5]["command"], "echo edited")
            proposal["host"] = "other"
            with self.assertRaisesRegex(ValueError, "mismatch"):
                interact()
            self.assertFalse(self.mark.exists())

    def test_wrong_session_actor_and_target(self):
        uid = self.plan()
        self.session = secrets.token_hex(16)
        with self.assertRaises(ValueError):
            self.approve(uid)
        self.actor = "web:other"
        with self.assertRaises(ValueError):
            self.perform("status", job=uid)
        with self.assertRaises(ValueError):
            peers.perform(self.cfg, "other", self.actor, self.session, "status", dict(job=uid))
        with self.assertRaises(ValueError):
            peers.handle(
                self.cfg,
                "control",
                dict(target="alpha", op="plan", data={}, actor="cli:eve", cli=peers.capabilities()),
            )
        with self.assertRaisesRegex(ValueError, "version"):
            peers.handle(
                self.cfg,
                "control",
                dict(target="alpha", op="plan", data={}, actor=self.actor, cli={}),
            )

    def test_gateway_fails_closed(self):
        with self.assertRaises(ValueError):
            main.web(dict(user="ops", session="abc", request=dict(action="init")))
        for key in ("ADMIN_DISK", "ACCOUNTS"):
            patch = mock.patch.object(c, key, self.root / key)
            path = patch.start()
            self.addCleanup(patch.stop)
            path.touch()
        accounts = dict(ops=dict(vms=["adm"], password_hash="old"))
        c.ACCOUNTS.write_text(json.dumps(accounts))
        self.cfg.update(
            role="controller", disk=c.ADMIN_DISK.stat().st_ino, account=c.operator_stamp("ops")
        )
        c.CONFIG.write_text(json.dumps(self.cfg))
        with self.assertRaises(ValueError):
            main.web(dict(user="not-ops", session="abc", request=dict(action="init")))
        with mock.patch.object(c, "guest", return_value={"id": "stale", "host": "alpha"}):
            with self.assertRaises(ValueError):
                main.web(
                    dict(
                        user="ops",
                        session="abc",
                        request=dict(action="approve", id="new", target="alpha"),
                    )
                )

        packet = dict(user="ops", session="abc", request=dict(action="init"))
        self.assertEqual(main.web(packet)["hosts"], ["alpha"])
        approve = dict(packet, request=dict(action="approve", target="alpha", id=self.proposal))
        with (
            mock.patch.object(
                c, "guest", return_value=dict(id=self.proposal, host="alpha")
            ) as relay,
            mock.patch.object(peers, "perform", return_value={"state": "approved"}) as perform,
        ):
            self.assertEqual(main.web(approve)["state"], "approved")
            self.assertEqual([x.args[1] for x in relay.call_args_list], ["peek", "hold"])
            relay.reset_mock()
            perform.side_effect = ValueError("revoked")
            with self.assertRaisesRegex(ValueError, "revoked"):
                main.web(approve)
            self.assertEqual([x.args[1] for x in relay.call_args_list], ["peek", "hold", "answer"])
            self.assertEqual(relay.call_args.args[2]["code"], 1)
        accounts["ops"]["password_hash"] = "new"
        c.ACCOUNTS.write_text(json.dumps(accounts))
        with self.assertRaisesRegex(ValueError, "Account changed"):
            main.web(packet)

    def test_terminal_safety(self):
        for command in ["\033[2J", "id\u202e", "   ", "a" * 16385, "command\rhidden"]:
            with self.assertRaises(ValueError):
                c.script(command)
        self.assertEqual(c.execute("false\nprintf skipped", ""), (1, ""))
        self.assertEqual(c.execute("printf '\\033[2Jok'", ""), (0, "?[2Jok"))

    def test_audit_has_no_script_or_result(self):
        with mock.patch.object(c.syslog, "syslog") as log:
            uid = self.plan()
        record = json.loads(log.call_args.args[1])
        self.assertEqual(record["environment"], "host")
        self.assertEqual(record["actor"], self.actor)
        self.assertEqual(record["detail"], {"operation": uid, "target": "alpha", "code": None})
        self.assertNotIn("printf", log.call_args.args[1])

    def test_private_input_does_not_enter_the_command_or_output(self):
        marker = secrets.token_hex(12)
        code, result = c.execute(
            "read -srp 'Password: ' v </dev/tty; read -srp 'Repeat: ' w </dev/tty; "
            'test -n "$v" && test "$v" = "$w" && echo "$v"',
            marker,
        )
        self.assertEqual(code, 0)
        self.assertNotIn(marker, result)
        self.assertIn("[redacted]", result)

    def test_skill_install_and_local_customizations(self):
        def install(allow=False):
            return subprocess.check_output(
                [sys.executable, "-I", str(SOURCE / "guest_install.py")],
                env=dict(HOME=str(self.root)),
                input=json.dumps(
                    dict(files={"SKILL.md": "example", "references/guide.md": "guide"}, adopt=allow)
                ).encode(),
            ).strip()

        self.assertEqual(install(), b"installed")
        self.assertEqual(install(), b"current")
        skill = self.root / ".dsh/skills/vmadm/SKILL.md"
        skill.write_text("custom")
        self.assertEqual(install(), b"custom")
        self.assertEqual(skill.read_text(), "custom")
        self.assertEqual(install(True), b"installed")
        self.assertEqual(
            next((self.root / ".dsh").glob("vmadm-backup-*/SKILL.md")).read_text(), "custom"
        )

    def test_setup_retry_existing_conflict_upgrade_and_disable(self):
        # The public lifecycle and Gateway are simulated. Exercise real setup
        # state, templates, slot choice, file installation and grant rotation.
        base = self.root / "assets"
        base.mkdir()
        for asset in (
            "template.ext4.gz",
            "template.json",
            "vmlinux",
            "vmadm",
            "SKILL.md",
            "request.py",
            "vmnook-commands.md",
            "runbook.md",
            "guest_install.py",
        ):
            (base / asset).write_text(asset)
        disk = self.root / "guest" / "rootfs.ext4"
        account = self.root / "gateway" / "users.yaml"
        account.parent.mkdir()
        client = self.root / "vmadm"
        client.write_text("custom")
        current = dict(
            name="adm",
            phase="stopped",
            host_enrolled=True,
            network_slot=None,
            model_proxy="attached",
            model="test-model",
            gateway_url=None,
            idle_mode="suspend",
            idle_seconds=60,
            disk=str(disk),
        )
        current["class"] = "test"
        cfg = dict(role="controller", name="alpha", peers={})
        changes = []

        def change(binary, *cmd):
            changes.append(cmd)
            if cmd[0] == "create":
                disk.parent.mkdir()
                disk.touch()
                (disk.parent / "vm.json").write_text('{"egress":false}')
            elif cmd[:2] == ("slot", "assign"):
                self.assertEqual(cmd[2], "20")
                current["network_slot"] = 20
            elif cmd[:2] == ("gateway", "setup"):
                current["gateway_url"] = cmd[-1]
                (account.parent / "adm.json").write_text(
                    json.dumps(dict(origin=cmd[-1], listen="127.0.0.1"))
                )
                account.write_text(
                    json.dumps({"ops": {"vms": ["adm"], "password_hash": "fixture"}})
                )
            elif cmd[0] != "access":
                raise AssertionError(cmd)

        def read(cmd, **params):
            if cmd[0] == "list":
                return json.dumps([current] if disk.exists() else []).encode()
            if cmd[0] == "slot":
                return b'[{"slot":19,"state":"assigned"},{"slot":20,"state":"free"}]'
            if cmd[0] == "status":
                return json.dumps(current).encode()
            if cmd[0] == "access":
                return b"USER VM GATEWAY\nops adm https://localhost:8443\n"
            if cmd[0] == "sh":
                if "data" in params:
                    self.assertIn("references/runbook.md", json.loads(params["data"])["files"])
                    return b"current"
                return b"adm\nvm-adm\nvm-adm\n"
            raise AssertionError(cmd)

        original = Path.read_text

        def content(path, *args, **kwargs):
            if str(path) == "/proc/meminfo":
                return "MemAvailable: 4000000 kB"
            return original(path, *args, **kwargs)

        with (
            mock.patch.multiple(c, ADMIN_DISK=disk, ACCOUNTS=account, call=read),
            mock.patch.multiple(
                setup, HERE=base, CLIENT=client, UNIT=self.root / "service", run=change
            ),
            mock.patch.object(setup, "address_choice", return_value="127.0.0.1"),
            mock.patch.object(setup, "confirm", side_effect=[ValueError("Cancelled")]) as consent,
            mock.patch.object(setup, "choose", side_effect=lambda q, default="": default),
            mock.patch.object(Path, "read_text", content),
            mock.patch.object(
                setup.shutil, "disk_usage", return_value=mock.Mock(free=10 * 1024**3)
            ),
            mock.patch.object(subprocess, "check_output", return_value="--port 8443"),
            mock.patch.object(subprocess, "run", return_value=mock.Mock(returncode=0)),
            mock.patch.dict(os.environ, VMNOOK_TEMPLATE=str(base / "template.ext4.gz")),
            mock.patch("builtins.print"),
        ):
            with self.assertRaisesRegex(ValueError, "Cancelled"):
                setup.controller(cfg)
            self.assertEqual(client.read_text(), "custom")
            self.assertFalse(current["gateway_url"].endswith(":8443"))
            consent.side_effect = None
            setup.controller(cfg)
            self.assertEqual(next(self.root.glob("vmadm.backup-*")).read_text(), "custom")
            self.assertEqual(client.read_text(), "vmadm")
            before = c.config()["grant"]
            (base / "vmadm").write_text("new client")
            setup.manage("setup", [])
            self.assertNotEqual(c.config()["grant"], before)
            self.assertEqual(client.read_text(), "new client")
            self.assertEqual(sum(cmd[0] == "create" for cmd in changes), 1)
            self.assertEqual(sum(cmd[0] == "gateway" for cmd in changes), 1)
            setup.manage("disable", [])
            self.assertTrue(disk.exists())
            self.assertFalse(client.exists())
            with self.assertRaisesRegex(ValueError, "disabled"):
                c.config()

    def test_mutual_tls_and_revoke(self):
        def cert(directory):
            directory.mkdir(mode=0o700, exist_ok=True)
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-x509",
                    "-sha256",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=VMNook admin",
                    "-addext",
                    "basicConstraints=critical,CA:FALSE",
                    "-keyout",
                    "host.key",
                    "-out",
                    "host.crt",
                ],
                cwd=directory,
                check=True,
                stderr=subprocess.PIPE,
            )
            return ssl.PEM_cert_to_DER_cert((directory / "host.crt").read_text())

        node = cert(self.root)
        home = self.root / "client"
        controller = cert(home)
        self.cfg["peers"]["central"] = {"certificate": controller.hex()}
        c.CONFIG.write_text(json.dumps(self.cfg))
        name, item = peers.decode_identity(peers.encode_identity("alpha", "127.0.0.1", node))
        remote = dict(peers={name: item})
        with peers.Listener(("127.0.0.1", 0), peers.Handler) as server:
            server.tls = peers.context(True, self.cfg["peers"])
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                with (
                    mock.patch.object(peers, "PORT", server.server_address[1]),
                    mock.patch.object(c, "ROOT", home),
                ):
                    args = dict(
                        actor=self.actor,
                        session=self.session,
                        data={"command": self.command, "id": self.proposal},
                    )
                    with mock.patch.object(peers, "handle", return_value={}) as old_node:
                        with self.assertRaisesRegex(ValueError, "version"):
                            peers.remote(remote, "alpha", "plan", **args)
                        self.assertEqual(old_node.call_count, 1)
                        self.assertEqual(old_node.call_args.args[-1]["op"], "capabilities")
                    answer = peers.remote(remote, "alpha", "plan", **args)
                    self.assertEqual(answer["target"], "alpha")
                    self.assertFalse(self.mark.exists())
                    with self.assertRaises(ValueError):
                        peers.remote(remote, "alpha", "ask", **args)
                    with mock.patch.object(setup, "UNIT", self.root / "test.service"):
                        self.assertTrue(peers.remote(remote, "alpha", "revoke")["revoked"])
                    revoked = json.loads(c.CONFIG.read_text())
                    self.assertEqual(revoked["peers"], {})
                    self.assertNotEqual(revoked["grant"], self.cfg["grant"])
                    with self.assertRaises((ValueError, OSError)):
                        peers.remote(remote, "alpha", "plan", **args)
            finally:
                server.shutdown()


if __name__ == "__main__":
    unittest.main()
