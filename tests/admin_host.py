"""Linux integration tests for the operator protocol. No KVM or real credentials."""

import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / "src/admin"
sys.path.insert(0, str(SOURCE))
import control as c
import host_shell
import main
import peers
import setup
import terminal


class HostInputTests(unittest.TestCase):
    def test_inventory_ignores_queue_activity_but_identifies_replaced_disks(self):
        vm = dict(name="demo", network_slot=5, phase="stopped", queued=0)
        slots = [dict(slot=5, state="assigned", vm="demo")]

        def read(args, timeout):
            if args == ["list", "--json"]:
                return json.dumps([vm]).encode()
            self.assertEqual(args, ["slot", "status", "--all", "--json"])
            return json.dumps(slots).encode()

        with tempfile.TemporaryDirectory() as root, mock.patch.object(c, "call", side_effect=read):
            disk = Path(root) / "demo/rootfs.ext4"
            disk.parent.mkdir()
            disk.touch(mode=0o600)
            with mock.patch.object(c, "Path", return_value=Path(root)) as storage:
                rows, actual = c.inventory()
                storage.assert_called_once_with("/srv/ssd/vms")
                self.assertEqual(rows, [("demo", 5, "stopped", disk.stat().st_ino)])
                self.assertEqual(actual, slots)
                before = c.fingerprint(rows, actual)
                vm["queued"] = 2
                self.assertEqual(before, c.fingerprint(*c.inventory()))
                disk.rename(disk.with_suffix(".old"))
                disk.touch(mode=0o600)
                self.assertNotEqual(before, c.fingerprint(*c.inventory()))

    def test_peer_rejects_duplicate_fields(self):
        left, right = socket.socketpair()
        with left, right:
            left.sendall(b'{"operation":"status","operation":"approve"}\n')
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                peers.receive(right)

    def test_peer_compatibility_checks_both_version_and_command_surface(self):
        with mock.patch.object(c, "call", side_effect=[b"v1\n", b"list", b"v1\n", b"list stop",
                                                      b"v2\n", b"list stop"]):
            first, changed, upgraded = (peers.capabilities() for _ in range(3))
        self.assertNotEqual(first["commands"], changed["commands"])
        self.assertEqual(changed["commands"], upgraded["commands"])
        self.assertNotEqual(changed["version"], upgraded["version"])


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
        self.actor = "cli:alice"
        self.proposal = secrets.token_hex(16)
        self.session = secrets.token_hex(16)
        snapshot = mock.patch.object(c, "inventory", return_value=([], []))
        self.inventory = snapshot.start()
        self.addCleanup(snapshot.stop)
        cli = mock.patch.object(
            peers, "capabilities", return_value={"version": "test", "commands": "fixture"}
        )
        cli.start()
        self.addCleanup(cli.stop)
        self.mark = self.root / "executed"
        self.command = (
            "printf approved > " + str(self.mark) + "; printf stdout; printf stderr >&2; exit 7"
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

    def approve(self, uid, confirm_seconds=8):
        # Substitute only the transient launcher, not the claim or executor.
        spawn = subprocess.Popen
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "control.py").write_bytes((SOURCE / "control.py").read_bytes())
            program = (
                "import json,sys,pathlib,control as c; "
                "c.ROOT=pathlib.Path(sys.argv[1]);c.STATE=c.ROOT/'state';c.CONFIG=c.ROOT/'cfg';"
                "c.ADMIN_DISK=c.ROOT/'adm-disk'; rows,slots=json.loads(sys.argv[2]); "
                "c.inventory=lambda:([tuple(r) for r in rows],slots); "
                "c.audit=lambda *args:None; "
                f"c.CONFIRM_SECONDS={confirm_seconds}; c.worker(json.load(sys.stdin))"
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
                        json.dumps(self.inventory.return_value),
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
        self.inventory.return_value = ([], [{"slot": 19, "vm": "other", "state": "assigned"}])
        self.approve(uid)
        self.assertFalse(self.mark.exists())
        self.assertIn("inventory", self.perform("status", job=uid)["output"])

    def test_private_grants_reject_links_unsafe_modes_and_ambiguous_documents(self):
        path = self.root / "private"
        setup.atomic(path, b'{"ok":1}')
        self.assertEqual(c.private_json(path), {"ok": 1})
        alias = self.root / "alias"
        alias.symlink_to(path)
        with self.assertRaises(OSError):
            c.private_json(alias)
        with self.assertRaises(OSError):
            c.disk_inode(alias)
        path.chmod(0o640)
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            c.private_json(path)
        path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "large"):
            c.private_json(path, limit=3)
        path.write_text('{"sub":{"role":"disabled","role":"controller"}}')
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            c.private_json(path)
        os.link(path, self.root / "hardlink")
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            c.private_json(path)

    def test_controller_can_suspend_adm_during_cli_review(self):
        disk = self.root / "adm-disk"
        disk.touch(mode=0o600)
        inode = disk.stat().st_ino
        self.cfg.update(role="controller", disk=inode)
        c.CONFIG.write_text(json.dumps(self.cfg))
        self.actor = "cli:alice"
        self.command = f"printf approved > {self.mark}"
        guest = ("demo", 2, "stopped", 123)
        slots = [{"slot": 1, "vm": "adm"}, {"slot": 2, "vm": "demo"}]
        with mock.patch.object(c, "ADMIN_DISK", disk):
            self.inventory.return_value = ([("adm", 1, "running", inode), guest], slots)
            # The guest can suspend after 60 seconds. The preview lasts 180.
            with mock.patch.object(time, "time", return_value=time.time() - 95):
                uid = self.plan()
            self.inventory.return_value = ([guest, ("adm", 1, "suspended", inode)], slots)
            self.approve(uid)
            result = self.perform("status", job=uid)
            self.assertEqual(result["code"], 0, result)
            self.assertEqual(self.mark.read_text(), "approved")

    def test_only_the_registered_controller_guest_can_fall_asleep(self):
        cfg = dict(self.cfg, role="controller", disk=100)
        running = ("adm", 1, "running", 100)
        asleep = ("adm", 1, "suspended", 100)
        guest = ("demo", 2, "stopped", 101)
        slots = [{"slot": 1, "vm": "adm"}, {"slot": 2, "vm": "demo"}]
        approved = c.fingerprint([running, guest], slots)
        self.assertTrue(c.inventory_matches(cfg, approved, [running, guest], slots))
        for role, rows, current_slots in [
            (self.cfg, [asleep, guest], slots),
            (dict(cfg, disk=999), [asleep, guest], slots),
            (cfg, [("adm", 1, "stopped", 100), guest], slots),
            (cfg, [("adm", 1, "suspended", 999), guest], slots),
            (cfg, [("adm", 3, "suspended", 100), guest], slots),
            (cfg, [asleep, ("demo", 2, "running", 101)], slots),
            (cfg, [asleep, ("demo", 2, "stopped", 999)], slots),
            (cfg, [asleep, ("demo", 3, "stopped", 101)], slots),
            (cfg, [asleep, guest], slots[:1]),
            (cfg, [asleep], slots),
            (cfg, [asleep, guest, ("extra", None, "stopped", 102)], slots),
        ]:
            with self.subTest(role=role["role"], rows=rows, slots=current_slots):
                self.assertFalse(c.inventory_matches(role, approved, rows, current_slots))
        sleeping = c.fingerprint([asleep, guest], slots)
        self.assertFalse(c.inventory_matches(cfg, sleeping, [running, guest], slots))

    def wait_prompt(self, uid, previous=None):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            status = self.perform("status", job=uid)
            if status.get("token") and status["token"] != previous:
                return status
            self.assertNotIn(status["state"], ("done", "failed"), status)
            time.sleep(0.03)
        self.fail("No live confirmation")

    def test_native_confirmation_belongs_only_to_live_review_and_is_single_use(self):
        self.actor = "cli:alice"
        self.command = (
            "test -t 0 && printf 'Disk /fixture/demo.\\nType the VM name ' && "
            "sleep .05 && printf 'to confirm: ' && read -r name && test \"$name\" = demo && "
            "printf 'Proceed? [y/N] ' && read -r ok && test \"$ok\" = y && "
            f"printf confirmed > {self.mark}"
        )
        uid = self.plan()
        with ThreadPoolExecutor(1) as pool:
            done = pool.submit(self.approve, uid)
            first = self.wait_prompt(uid)
            self.assertEqual(first["prompt"], "Disk /fixture/demo.\nType the VM name to confirm: ")
            original = self.session
            self.session = secrets.token_hex(16)
            other = self.perform("status", job=uid)
            self.assertNotIn("token", other)
            self.assertIsNone(other["output"])
            with self.assertRaises(ValueError):
                self.perform("reply", job=uid, token=first["token"], line="demo")
            self.session = original
            with self.assertRaises(ValueError):
                self.perform("reply", job=uid, token=first["token"], id=secrets.token_hex(16), line="demo")
            self.perform("reply", job=uid, token=first["token"], line="demo")
            second = self.wait_prompt(uid, first["token"])
            self.assertTrue(second["prompt"].endswith("Proceed? [y/N] "))
            with self.assertRaisesRegex(ValueError, "expired"):
                self.perform("reply", job=uid, token=first["token"], line="y")
            self.assertFalse(self.mark.exists())
            self.perform("reply", job=uid, token=second["token"], line="y")
            done.result()
        self.assertEqual(self.mark.read_text(), "confirmed")
        status = self.perform("status", job=uid)
        self.assertEqual(status["code"], 0)
        self.assertNotIn("token", status)
        self.assertNotIn("demo\n", status["output"])
        with self.assertRaises(ValueError):
            self.perform("reply", job=uid, token=second["token"], line="y")

    def test_confirmation_frames_handle_fragmentation_and_reject_incomplete_lines(self):
        left, right = socket.socketpair()
        with left, right, ThreadPoolExecutor(1) as pool:
            left.settimeout(2)
            right.settimeout(2)
            frame = json.dumps({"prompt": "x" * c.MAX_OUTPUT}).encode() + b"\n"
            left.sendall(frame[:200])
            result = pool.submit(c.read_frame, right, len(frame))
            left.sendall(frame[200:])
            self.assertEqual(result.result(timeout=3), frame)
        for raw in (b"null", b"false\n"):
            left, right = socket.socketpair()
            with left, right, self.assertRaisesRegex(ValueError, "confirmation frame"):
                left.sendall(raw)
                left.shutdown(socket.SHUT_WR)
                c.read_frame(right, 5)

    def test_long_prompt_and_password_without_colon(self):
        self.actor = "cli:alice"
        self.command = "printf '%32700s\\n' ''; read -srp 'Password' secret; test -n \"$secret\""
        uid = self.plan()
        with ThreadPoolExecutor(1) as pool:
            done = pool.submit(self.approve, uid)
            prompt = self.wait_prompt(uid)
            self.assertEqual(prompt["private_prompt"], " " * 32700 + "\nPassword")
            self.perform("reply", job=uid, token=prompt["token"], line=secrets.token_hex(12))
            done.result()
        self.assertEqual(self.perform("status", job=uid)["code"], 0)

    def test_confirmation_after_large_output_keeps_only_complete_redacted_lines(self):
        self.command = (
            "read -srp 'Password: ' v; printf '%40000s%s\\n' '' \"$v\"; "
            "echo \"target: demo $v\"; read -rp 'Proceed [y/N] ' ok; test \"$ok\" = y; echo done"
        )
        uid = self.plan()
        secret = secrets.token_hex(80)
        with ThreadPoolExecutor(1) as pool:
            done = pool.submit(self.approve, uid)
            first = self.wait_prompt(uid)
            self.perform("reply", job=uid, token=first["token"], line=secret)
            followup = self.wait_prompt(uid, first["token"])
            self.assertIn("truncated", followup["prompt"])
            self.assertTrue(followup["prompt"].endswith("target: demo [redacted]\nProceed [y/N] "))
            self.assertNotIn(secret, followup["prompt"])
            self.perform("reply", job=uid, token=followup["token"], line="y")
            done.result()
        final = self.perform("status", job=uid)
        self.assertEqual(final["code"], 0)
        self.assertIn("done", final["output"])
        self.assertNotIn(secret, final["output"])

    def test_oversized_prompt_without_a_safe_line_boundary_stops_with_a_hint(self):
        self.command = "printf '%40000sProceed [y/N] ' ''; read -r answer"
        uid = self.plan()
        self.approve(uid)
        result = self.perform("status", job=uid)
        self.assertEqual(result["code"], 1)
        self.assertIn("portal host terminal", result["output"])

    def test_confirmation_decline_cancel_expiry_and_grant_rotation(self):
        self.actor = "cli:alice"
        self.command = (
            "printf 'Type the VM name to confirm: '; read -r name; "
            f"if [ \"$name\" = demo ]; then touch {self.mark}; else echo declined; exit 3; fi"
        )
        for line, code in [("", 3), ("wrong", 3), (None, 130), ("demo\ny", 1), ("expired", 1), ("revoked", 1)]:
            with self.subTest(line=line), ThreadPoolExecutor(1) as pool:
                self.proposal = secrets.token_hex(16)
                uid = self.plan()
                done = pool.submit(self.approve, uid, 0.6 if line == "expired" else 8)
                prompt = self.wait_prompt(uid)
                if line == "revoked":
                    c.CONFIG.write_text(json.dumps(dict(self.cfg, grant="rotated")))
                if line in ("demo\ny", "revoked"):
                    with self.assertRaises(ValueError):
                        self.perform("reply", job=uid, token=prompt["token"], line="demo" if line == "revoked" else line)
                elif line != "expired":
                    self.perform("reply", job=uid, token=prompt["token"], line=line)
                done.result()
                result = self.perform("status", job=uid)
                self.assertEqual(result["code"], code, result)
                self.assertFalse(self.mark.exists())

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

    def test_host_choice_uses_only_allowed_whole_aliases(self):
        select = terminal.select_host
        cfg = dict(role="controller", name="alpha", peers={"worker-1": {}, "worker-10": {}})
        with mock.patch.object(terminal, "interactive", return_value=False), mock.patch("builtins.print"):
            self.assertEqual(select(cfg, "", "start demo on WORKER-1."), "worker-1")
            self.assertEqual(select(cfg, "", "start demo on the host worker-1:8443"), "worker-1")
            self.assertEqual(select(cfg, "", "worker-10: list VMs"), "worker-10")
            self.assertEqual(select(cfg, "", "start demo \u043d\u0430 worker-1"), "worker-1")
            self.assertEqual(select(cfg, "", "alpha: inspect /data/worker-1/logs"), "alpha")
            self.assertEqual(select(cfg, "alpha", "list"), "alpha")
            self.assertEqual(select(dict(cfg, peers={}), "", "list"), "alpha")
            for prompt in (
                "list", "worker-11", "worker-1.example", "alpha or worker-1",
                "inspect /srv/worker-1/logs", "https://worker-1/admin", "user@worker-1",
            ):
                with self.assertRaisesRegex(ValueError, "--host"):
                    select(cfg, "", prompt)
            for prompt in (
                "start demo on typo", "demo \u043d\u0430 worker-2", "start on host worker-2",
                "demo \u043d\u0430 \u0445\u043e\u0441\u0442\u0435 worker-2", "@other", "--host=other",
                "start demo on the host worker-2", "start demo on worker-2:8443",
                "demo \u043d\u0430 \u044d\u0442\u043e\u043c \u0445\u043e\u0441\u0442\u0435 worker-2",
            ):
                with self.assertRaisesRegex(ValueError, "--host"):
                    select(dict(cfg, peers={}), "", prompt)
            for explicit in ("alpha", "missing"):
                with self.assertRaisesRegex(ValueError, "--host"):
                    select(cfg, explicit, "status on worker-1")
            node = dict(role="node", name="worker-1", peers={"alpha": {}})
            self.assertEqual(select(node, "", "list"), "worker-1")
            with self.assertRaisesRegex(ValueError, "only itself"):
                select(node, "", "start demo on alpha")
            with self.assertRaisesRegex(ValueError, "--host"):
                select(node, "", "start demo on unknown")

    def test_unclear_requests_exit_with_a_hint_without_a_review(self):
        cfg = dict(self.cfg, role="controller", peers={"beta": {}})
        with (
            mock.patch.object(terminal, "interactive", return_value=True),
            mock.patch.object(terminal, "edit") as edit,
            mock.patch.object(peers, "suggest", return_value={"hint": "Specify a VM name."}) as ask,
            mock.patch.object(peers, "perform") as perform,
            mock.patch("builtins.print") as printed,
        ):
            for pin, task in (("", "list"), ("", "alpha and beta"), ("alpha", "list on beta"),
                              ("", "list on typo"), ("other", "list")):
                self.assertEqual(terminal.run(cfg, "cli:alice", pin, task), 2)
                self.assertIn("--host", str(printed.call_args.args[0]))
            ask.assert_not_called()
            self.assertEqual(terminal.run(cfg, "cli:alice", "", "start a VM on beta"), 2)
            ask.assert_called_once_with(cfg, "beta", "start a VM on beta")
            self.assertEqual(printed.call_args.args, ("Specify a VM name.",))
            edit.assert_not_called()
            perform.assert_not_called()

    def test_preview_never_reads_or_approves(self):
        command = "sudo vmnook list"
        with (
            mock.patch.object(peers, "suggest", return_value=dict(host="alpha", command=command)),
            mock.patch.object(peers, "perform") as perform,
            mock.patch.object(terminal, "edit") as edit,
            mock.patch.object(sys.stdin, "isatty", return_value=False) as tty_in,
            mock.patch.object(sys.stdout, "isatty", return_value=True) as tty_out,
            mock.patch("builtins.print") as printed,
        ):
            for stdin, stdout in [(False, True), (True, False), (False, False)]:
                tty_in.return_value, tty_out.return_value = stdin, stdout
                self.assertEqual(terminal.run(self.cfg, "cli:alice", "", "list"), 0)
                self.assertEqual(printed.call_args.args, (command,))
            edit.assert_not_called()
            perform.assert_not_called()

    def test_local_command_or_edit_runs_once_without_sending_results(self):
        self.cfg["peers"] = {"beta": {}}
        c.CONFIG.write_text(json.dumps(self.cfg))

        def dispatch(db, uid):
            c.worker(dict(job=uid))

        for line in ("echo original", "echo edited"):
            with (
                self.subTest(line=line),
                mock.patch.object(sys, "argv", ["admin", "terminal", "", "demo"]),
                mock.patch.object(terminal, "interactive", return_value=True),
                mock.patch.object(terminal, "edit", return_value=line) as edit,
                mock.patch.object(terminal, "read_answer") as answer,
                mock.patch.object(peers, "remote", return_value='{"host":"alpha","command":"echo original"}') as remote,
                mock.patch.object(c, "dispatch", side_effect=dispatch),
                mock.patch.object(c, "execute", return_value=(7, "private output")) as execute,
                mock.patch("builtins.print") as printed,
            ):
                self.assertEqual(main.main(), 7)
                edit.assert_called_once_with("echo original", "vmadm> ")
                answer.assert_not_called()
                execute.assert_called_once_with(line, mock.ANY)
                remote.assert_called_once_with(self.cfg, "beta", "suggest", data={"prompt": "demo"})
                printed.assert_any_call("private output", end="\n")

    def test_cancel_blank_and_invalid_edit_cannot_approve(self):
        with (
            mock.patch.object(terminal, "edit", side_effect=[KeyboardInterrupt, EOFError, " ", "ls\nid"]),
            mock.patch.object(peers, "perform", wraps=peers.perform) as perform,
            mock.patch("builtins.print"),
        ):
            for error in (KeyboardInterrupt, KeyboardInterrupt, KeyboardInterrupt, ValueError):
                with self.assertRaises(error):
                    terminal.review(self.cfg, "cli:alice", "alpha", "uname -m")
            self.assertEqual([x.args[4] for x in perform.call_args_list], ["plan", "cancel"] * 4)

    def test_edits_preserve_inventory_and_expiry_and_require_exact_bytes(self):
        uid = self.plan()
        original = self.command
        self.command = "echo changed"
        for wrong in ("echo stale", "   "):
            with self.assertRaises(ValueError):
                self.perform("edit", job=uid, command=wrong, replacement=self.command)
        self.inventory.return_value = ([], [{"slot": 19, "vm": "other", "state": "assigned"}])
        self.perform("edit", job=uid, command=original, replacement=self.command)
        with self.assertRaisesRegex(ValueError, "exact script"):
            self.perform("approve", job=uid, command=original)
        self.approve(uid)
        self.assertIn("inventory", self.perform("status", job=uid)["output"])
        with self.assertRaises(ValueError):
            self.perform("edit", job=uid, command=self.command, replacement=original)
        uid = self.plan()
        start = time.time()
        with mock.patch.object(time, "time", return_value=start + 160):
            self.perform("edit", job=uid, command=self.command, replacement=original)
        with mock.patch.object(time, "time", return_value=start + 181):
            with self.assertRaises(ValueError):
                self.perform("approve", job=uid, command=original)
        self.assertFalse(self.mark.exists())

    def test_cli_confirmation_discards_input_queued_before_prompt(self):
        cfg = dict(self.cfg, role="controller", peers={"beta": {}})
        c.CONFIG.write_text(json.dumps(cfg))
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        command = "vmnook destroy demo"
        prompt = "Type the VM name to confirm: "
        token = secrets.token_hex(16)

        def display(text, **kwargs):
            if text == prompt:
                os.write(master, b"\n")  # Decline only after seeing the prompt.

        with (
            os.fdopen(slave, "r") as tty,
            mock.patch.object(sys, "stdin", tty),
            mock.patch.object(terminal, "edit", return_value=command),
            mock.patch.object(peers, "remote", side_effect=[
                dict(target="beta", command=command, job=self.proposal),
                dict(state="approved"),
                dict(state="running", prompt=prompt, token=token),
                dict(ok=True),
                dict(state="done", code=3, output=prompt + "\nDestroy cancelled\n"),
            ]) as remote,
            mock.patch("builtins.print", side_effect=display) as printed,
        ):
            os.write(master, b"demo\n")
            self.assertTrue(terminal.select.select([tty], [], [], 1)[0])
            self.assertEqual(terminal.review(cfg, "cli:alice", "beta", command), 3)
            calls = remote.call_args_list
            self.assertEqual([a.args[2] for a in calls], ["plan", "approve", "status", "reply", "status"])
            reply = calls[3].kwargs["data"]
            self.assertEqual((reply["token"], reply["line"]), (token, ""))
            printed.assert_any_call("Destroy cancelled\n", end="")
            printed.assert_any_call(
                f"Check: sudo vmnook admin result --host beta {self.proposal}", file=sys.stderr
            )

    def test_interrupted_job_prints_one_recovery_command(self):
        plan = dict(target="alpha", command="hostname", job=self.proposal)
        for error in (KeyboardInterrupt, ConnectionError):
            with (
                self.subTest(error=error),
                mock.patch.object(terminal, "edit", return_value="hostname"),
                mock.patch.object(peers, "perform", side_effect=[plan, {"state": "approved"}, error]),
                mock.patch("builtins.print") as printed,
            ):
                with self.assertRaises(error):
                    terminal.review(self.cfg, "cli:alice", "alpha", "hostname")
                lines = [call.args[0] for call in printed.call_args_list if self.proposal in call.args[0]]
                self.assertEqual(lines, [f"Check: sudo vmnook admin result --host alpha {self.proposal}"])

    def test_long_running_command_warns_once_without_sending_input(self):
        plan = dict(target="alpha", command="hostname", job=self.proposal)
        with (
            mock.patch.object(c, "CONFIRM_SECONDS", 0),
            mock.patch.object(terminal, "edit", return_value="hostname"),
            mock.patch.object(time, "sleep"),
            mock.patch.object(peers, "perform", side_effect=[
                plan, {"state": "approved"}, {"state": "running"}, {"state": "running"},
                {"state": "done", "code": 0, "output": "alpha"},
            ]) as perform,
            mock.patch("builtins.print") as printed,
        ):
            self.assertEqual(terminal.review(self.cfg, "cli:alice", "alpha", "hostname"), 0)
            self.assertEqual([x.args[4] for x in perform.call_args_list], ["plan", "approve"] + ["status"] * 3)
            self.assertEqual(sum("custom prompts" in p.args[0] for p in printed.call_args_list), 1)

    def test_remote_edit_requires_same_target_and_hides_password(self):
        cfg = dict(self.cfg, role="controller", peers={"beta": {}})
        c.CONFIG.write_text(json.dumps(cfg))
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        first, second = secrets.token_hex(16), secrets.token_hex(16)
        prompts = ["Gateway password: ", "Repeat password: "]
        answers = [secrets.token_hex(12), secrets.token_hex(12)]
        both = "\n".join(prompts)

        def display(text="", **kwargs):
            if text in prompts:
                self.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
                os.write(master, (answers[prompts.index(text)] + "\n").encode())

        with (
            os.fdopen(slave, "r") as tty,
            mock.patch.object(sys, "stdin", tty),
            mock.patch.object(terminal, "interactive", return_value=True),
            mock.patch.object(terminal, "edit", return_value="cmd --safe") as edit,
            mock.patch.object(peers, "suggest", return_value=dict(host="beta", command="cmd")) as ask,
            mock.patch.object(peers, "remote", side_effect=[
                dict(target="beta", command="cmd", job=self.proposal), {"ok": True},
                {"state": "approved"},
                dict(state="running", private_prompt=prompts[0], token=first), {"ok": True},
                dict(state="running", private_prompt=both, token=second), {"ok": True},
                dict(state="done", code=0, output=both + "\nok"),
            ]) as remote,
            mock.patch("builtins.print", side_effect=display) as printed,
        ):
            saved = termios.tcgetattr(slave)
            os.write(master, b"pasted-too-early\n")
            # A PTY write can return before the input reaches the slave queue.
            self.assertTrue(terminal.select.select([tty], [], [], 1)[0])
            self.assertEqual(terminal.run(cfg, "cli:alice", "", "task on beta"), 0)
            self.assertEqual(termios.tcgetattr(slave), saved)
            ask.assert_called_once_with(cfg, "beta", "task on beta")
            edit.assert_called_once_with("cmd", "vmadm> ")
            calls = remote.call_args_list
            self.assertEqual([a.args[2] for a in calls], [
                "plan", "edit", "approve", "status", "reply", "status", "reply", "status",
            ])
            self.assertEqual({a.args[1] for a in calls}, {"beta"})
            self.assertEqual(len({a.kwargs["session"] for a in calls}), 1)
            self.assertEqual(calls[2].kwargs["data"]["command"], "cmd --safe")
            self.assertNotIn("secret", calls[2].kwargs["data"])
            for index, token, answer in zip((4, 6), (first, second), answers):
                reply = calls[index].kwargs["data"]
                self.assertEqual((reply["token"], reply["line"]), (token, answer))
                self.assertNotIn(answer, str(printed.call_args_list))
            self.assertNotIn(self.proposal, str(printed.call_args_list))
            printed.assert_any_call("ok", end="\n")

    def test_wrong_session_actor_and_target(self):
        uid = self.plan()
        self.session = secrets.token_hex(16)
        with self.assertRaises(ValueError):
            self.approve(uid)
        self.actor = "cli:other"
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

    def test_shell_handshake_leaves_following_input_on_the_descriptor(self):
        source, writer = os.pipe()
        with (
            os.fdopen(source, "r") as stream,
            mock.patch.object(sys, "stdin", stream),
            mock.patch.object(sys, "argv", ["admin", "shell"]),
            mock.patch.object(main, "web") as web,
            mock.patch.object(os, "umask"),
        ):
            with os.fdopen(writer, "wb") as out:
                out.write(b'{"request":{}}\n{"input":"first"}\n')
            main.main()
            web.assert_called_once_with({"request": {}}, shell=True)
            self.assertEqual(os.read(source, 128), b'{"input":"first"}\n')

    def test_gateway_fails_closed(self):
        with self.assertRaises(ValueError):
            main.web(dict(user="ops", session="abc", request=dict(action="init")))
        for key in ("ADMIN_DISK", "ACCOUNTS"):
            patch = mock.patch.object(c, key, self.root / key)
            path = patch.start()
            self.addCleanup(patch.stop)
            path.touch(mode=0o600)
        accounts = dict(ops=dict(vms=["adm"], password_hash="old"))
        c.ACCOUNTS.write_text(json.dumps(accounts))
        self.cfg.update(
            role="controller", disk=c.ADMIN_DISK.stat().st_ino, account=c.operator_stamp("ops")
        )
        c.CONFIG.write_text(json.dumps(self.cfg))
        with self.assertRaises(ValueError):
            main.web(dict(user="not-ops", session="abc", request=dict(action="init")))
        packet = dict(user="ops", session="abc", request=dict(action="init"))
        info = main.web(packet)
        self.assertEqual(info["hosts"], ["alpha"])
        for action in ("plan", "approve", "answer", "peek", "shell"):
            with self.assertRaises(ValueError):
                main.web(dict(packet, request=dict(action=action, target="alpha")))

        hello = dict(target="alpha", size=[80, 24], revision=info["revision"])
        with mock.patch.object(host_shell, "local") as launch:
            with self.assertRaises(ValueError):
                main.web(dict(packet, session="other", request=hello), shell=True)
            with self.assertRaises(ValueError):
                main.web(dict(packet, request=dict(hello, target="other")), shell=True)
            launch.assert_not_called()
            main.web(dict(packet, request=hello), shell=True)
            launch.assert_called_once_with(self.cfg, "web:ops", [80, 24])
            self.cfg["peers"]["beta"] = {"certificate": "unused"}
            setup.save(self.cfg)
            self.assertEqual(main.web(packet)["hosts"], ["alpha", "beta"])
            with self.assertRaises(ValueError):
                main.web(dict(packet, request=hello), shell=True)
            launch.assert_called_once()
        accounts["ops"]["password_hash"] = "new"
        c.ACCOUNTS.write_text(json.dumps(accounts))
        with self.assertRaisesRegex(ValueError, "Account changed"):
            main.web(packet)

    def test_browser_identity_cannot_use_cli_jobs_even_with_a_peer_grant(self):
        self.actor = "web:ops"
        with self.assertRaisesRegex(ValueError, "CLI"):
            self.plan()
        with self.assertRaisesRegex(ValueError, "CLI"):
            peers.handle(self.cfg, "central", dict(
                target="alpha", op="plan", cli=peers.capabilities(), actor=self.actor,
                session=self.session, data=dict(command="true", id=self.proposal)
            ))
        self.assertFalse(self.mark.exists())

    def test_terminal_safety(self):
        for command in ["\033[2J", "id\u202e", "   ", "a" * 16385, "command\rhidden", "ls\nid"]:
            with self.assertRaises(ValueError):
                c.script(command)
        self.assertEqual(c.execute("false; printf skipped", {}), (1, ""))
        self.assertEqual(c.execute("printf '\\033[2Jok'", {}), (0, "?[2Jok"))

    def test_job_timeout_still_applies_after_the_command_closes_its_terminal(self):
        with mock.patch.object(c, "EXECUTE_SECONDS", 0.3):
            start = time.monotonic()
            code, output = c.execute("exec </dev/null >/dev/null 2>&1; sleep 6", {})
            self.assertLess(time.monotonic() - start, 3)
        self.assertEqual(code, 124)
        self.assertIn("Timed out", output)

    def test_native_private_prompt_forms(self):
        for prompt in (
            b"Gateway password: ", b"Repeat password: ", b"Console password for demo-2: ",
            b"Password for demo-2 inside the new VM: ", b"New SMB password: ",
            b"Retype new SMB password: ", b"API key for deepseek: ", b"opencode-go API key: ",
        ):
            with self.subTest(prompt=prompt):
                self.assertEqual(c.prompt_kind(b"status\r\n" + prompt), "private_prompt")
                self.assertIsNone(c.prompt_kind(prompt + b"\r\n"))
        for message in (b"Gateway URL: ", b"Disk: ", b"Enter a value: ", b"password: done"):
            self.assertIsNone(c.prompt_kind(message))

    def test_hidden_input_restores_terminal_on_cancel_or_lost_prompt(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        with os.fdopen(slave, "r") as tty, mock.patch.object(sys, "stdin", tty), mock.patch("builtins.print"):
            saved = termios.tcgetattr(slave)
            for error in (KeyboardInterrupt, ConnectionError):
                with mock.patch.object(terminal.select, "select", side_effect=error):
                    with self.assertRaises(error):
                        terminal.read_answer("Password: ", True, lambda: True)
                self.assertEqual(termios.tcgetattr(slave), saved)
            with mock.patch.object(terminal.select, "select", return_value=([], [], [])):
                self.assertIsNone(terminal.read_answer("Password: ", True, lambda: False))
            self.assertEqual(termios.tcgetattr(slave), saved)

    def test_never_prompt_for_a_secret_with_echo_enabled(self):
        self.actor = "cli:alice"
        self.command = "printf 'Gateway password: '; read -r answer"
        uid = self.plan()
        self.approve(uid)
        result = self.perform("status", job=uid)
        self.assertEqual(result["code"], 1)
        self.assertIn("echo enabled", result["output"])

    def test_audit_has_no_script_or_result(self):
        with mock.patch.object(c.syslog, "syslog") as log:
            uid = self.plan()
        record = json.loads(log.call_args.args[1])
        self.assertEqual(record["environment"], "host")
        self.assertEqual(record["actor"], self.actor)
        self.assertEqual(record["detail"], {"operation": uid, "target": "alpha", "code": None})
        self.assertNotIn("printf", log.call_args.args[1])

    def test_private_input_is_one_use_and_redacted_from_prompts_and_receipt(self):
        self.actor = "cli:alice"
        self.command = (
            "read -srp 'Gateway password: ' v </dev/tty; echo \"$v\"; "
            "read -srp 'Repeat password: ' w </dev/tty; "
            'test "$v" != "$w" && echo "$v $w"'
        )
        uid = self.plan()
        a, b = secrets.token_hex(150), secrets.token_hex(12)
        with ThreadPoolExecutor(1) as pool:
            done = pool.submit(self.approve, uid)
            first = self.wait_prompt(uid)
            self.assertEqual(first["private_prompt"], "Gateway password: ")
            self.assertNotIn("prompt", first)
            self.perform("reply", job=uid, token=first["token"], line=a)
            second = self.wait_prompt(uid, first["token"])
            self.assertNotIn(a, second["private_prompt"])
            self.assertTrue(second["private_prompt"].endswith("Repeat password: "))
            with self.assertRaises(ValueError):
                self.perform("reply", job=uid, token=first["token"], line=a)
            self.perform("reply", job=uid, token=second["token"], line=b)
            done.result()
        result = self.perform("status", job=uid)
        self.assertEqual(result["code"], 0)
        self.assertIn("[redacted]", result["output"])
        for marker in (a, b):
            self.assertNotIn(marker, result["output"])
            self.assertNotIn(marker.encode(), (c.STATE / "jobs.sqlite").read_bytes())

    def test_partial_password_cannot_leak_at_output_limit(self):
        answer = secrets.token_hex(150).encode()
        limit = c.MAX_OUTPUT + c.HIDDEN_LIMIT
        out = (answer * (limit // len(answer) + 1))[:limit]
        text = c.captured(out, {answer})
        self.assertEqual(text.replace("[redacted]", ""), "\n[truncated]")
        with self.assertRaisesRegex(ValueError, "output limit"):
            c.captured(out, {answer}, prompt=True)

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
        marker = skill.with_name(".vmnook.json")
        for damaged in (b"{", b"\xff"):
            marker.write_bytes(damaged)
            self.assertEqual(install(), b"custom")
            self.assertEqual(marker.read_bytes(), damaged)
            self.assertEqual(install(True), b"installed")
            backups = (self.root / ".dsh").glob("vmadm-backup-*/.vmnook.json")
            self.assertIn(damaged, [path.read_bytes() for path in backups])
            self.assertEqual(install(), b"current")

    def test_gateway_plan_uses_explicit_https_port_including_on_retry(self):
        with (
            mock.patch.object(c, "ACCOUNTS", self.root / "users.yaml"),
            mock.patch.object(setup, "portal_port", return_value=8440),
            mock.patch.object(setup, "address_choice", return_value="127.0.0.1"),
            mock.patch.object(setup, "free_port", return_value="8443"),
            mock.patch.object(setup, "choose", return_value="443"),
            mock.patch.object(setup.socket, "socket") as sock,
        ):
            expected = (["adm", "127.0.0.1", "https://127.0.0.1:443"], 8440)
            self.assertEqual(setup.gateway_plan({}), expected)
            sock.return_value.__enter__.return_value.bind.assert_called_once_with(("127.0.0.1", 443))
            gateway = dict(listen="127.0.0.1", origin="https://127.0.0.1")
            (self.root / "adm.setup").write_text(json.dumps(dict(user="adm", config=gateway)))
            self.assertEqual(setup.gateway_plan({}), expected)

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
                disk.touch(mode=0o600)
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
                account.chmod(0o600)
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
                    data = json.loads(params["data"])
                    if isinstance(data, list):
                        role = json.loads(c.CONFIG.read_text())["role"]
                        self.assertEqual(data, [] if role == "disabled" else ["alpha"])
                        self.assertIn("vmnook-hosts.json", cmd[-1])
                        return b""
                    self.assertIn("references/runbook.md", data["files"])
                    self.assertNotIn("request.py", data["files"])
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

    def test_disable_retry_finishes_local_cleanup_without_waking_adm_on_uninstall(self):
        unit = self.root / "peers.service"
        unit.write_text(setup.SERVICE)
        client = self.root / "vmadm"
        client.write_text("managed")
        with (
            mock.patch.multiple(setup, UNIT=unit, CLIENT=client),
            mock.patch.object(
                setup, "run", side_effect=[subprocess.CalledProcessError(1, "systemctl"), None, None]
            ) as run,
            mock.patch.object(setup, "publish_hosts") as publish,
        ):
            setup.save(dict(self.cfg, role="controller", client=setup.client_hash()))
            with self.assertRaises(subprocess.CalledProcessError):
                setup.manage("disable", ["--uninstall"])
            disabled = c.private_json(c.CONFIG)
            self.assertEqual(disabled["role"], "disabled")
            self.assertTrue(client.exists())
            setup.manage("disable", ["--uninstall"])
            stop = mock.call("systemctl", "disable", "--now", unit.name)
            self.assertEqual(run.call_args_list, [stop, stop])
            self.assertEqual(c.private_json(c.CONFIG), disabled)
            self.assertFalse(client.exists())
            self.assertEqual(next(self.root.glob("vmadm.disabled-*")).read_text(), "managed")
            setup.save(dict(self.cfg, role="controller", client=disabled["client"]))
            client.write_text("custom")
            setup.manage("disable", ["--uninstall"])
            self.assertEqual(client.read_text(), "custom")
            publish.assert_not_called()

    def test_pair_rejects_case_variants_of_existing_aliases(self):
        (self.root / "host.crt").write_text("fixture")
        cfg = dict(self.cfg, role="controller", address="127.0.0.1",
                   peers={"beta": {"certificate": "01"}})
        with (
            mock.patch.object(setup.ssl, "PEM_cert_to_DER_cert", return_value=b"fixture"),
            mock.patch.object(setup, "choose", return_value="identity"),
            mock.patch.object(setup, "confirm", side_effect=AssertionError),
            mock.patch.object(peers, "decode_identity") as decode,
            mock.patch("builtins.print"),
        ):
            for name in ("ALPHA", "Beta"):
                decode.return_value = name, {"certificate": "02", "address": "127.0.0.2"}
                with self.assertRaisesRegex(ValueError, "Duplicate host"):
                    setup.pair(cfg)

    def test_node_accepts_gateway_account_with_at_sign_only_for_web(self):
        (self.root / "host.crt").write_text("fixture")
        cfg = dict(self.cfg, address="127.0.0.1")
        operator = "ops@example.org"
        with (
            mock.patch.object(setup.ssl, "PEM_cert_to_DER_cert", return_value=b"fixture"),
            mock.patch.object(setup, "choose", side_effect=["identity", operator, "alice"]),
            mock.patch.object(setup, "confirm"),
            mock.patch.object(peers, "decode_identity", return_value=(
                "beta", {"certificate": "02", "address": "127.0.0.2"}
            )),
            mock.patch.object(setup, "service"),
            mock.patch("builtins.print"),
        ):
            setup.pair(cfg)
        self.assertEqual(c.config()["allow"], ["web:" + operator, "cli:alice"])
        host_shell.validate(cfg, "web:" + operator)
        with self.assertRaises(ValueError):
            c.checked(operator, c.NAME)
        with self.assertRaises(ValueError):
            host_shell.validate(cfg, "web:ops")

    def test_create_plan_is_read_only_and_uses_live_host_resources(self):
        accounts = self.root / "users.yaml"
        accounts.write_text("{}")
        accounts.chmod(0o600)
        config = dict(listen="127.0.0.1", origin="https://example.test:8443", certificate="a", key="b")
        (self.root / "other.json").write_text(json.dumps(config))
        pending = dict(config=dict(config, origin="https://example.test:8444"), user="reserved")
        (self.root / "retry.setup").write_text(json.dumps(pending))
        slots = [dict(state="blocked", slot=0), dict(state="free", slot=1)]
        vms = []

        def read(cmd):
            if cmd == ["list", "--json"]:
                return json.dumps(vms).encode()
            if cmd == ["slot", "status", "--all", "--json"]:
                return json.dumps(slots).encode()
            if cmd == ["status", "demo"]:
                return b"existing VM status"
            raise AssertionError(cmd)

        def plan(host="alpha", name="demo", user="demo", existing_user=""):
            return setup.plan_create(self.cfg, name, host, "member", user, existing_user)

        with (
            mock.patch.multiple(c, ACCOUNTS=accounts, call=read),
            mock.patch.object(setup, "portal_port", return_value=8445),
            mock.patch.object(setup, "run", side_effect=AssertionError),
            mock.patch("builtins.print") as show,
            socket.socket() as busy,
        ):
            try:
                busy.bind(("127.0.0.1", 8446))
            except OSError:
                pass  # The test port is already in use.
            for options in [dict(host="wrong"), dict(user="reserved"), dict(name="vm; id")]:
                with self.assertRaises(ValueError):
                    plan(**options)
            (self.root / "stale.json.setup").write_text(json.dumps(pending))
            with self.assertRaisesRegex(ValueError, "Gateway configuration"):
                plan(name="stale")
            accounts.write_text(
                json.dumps({"other-login": {"vms": ["demo"], "password_hash": "hash"}})
            )
            with self.assertRaisesRegex(ValueError, "still have access"):
                plan()
            accounts.write_text("{}")
            show.assert_not_called()
            plan()
            block = "\n".join(row.args[0] for row in show.call_args_list)
            self.assertIn("vmnook create demo --class member", block)
            self.assertIn("vmnook slot assign 1 demo", block)
            self.assertIn("vmnook gateway setup demo --user demo --listen 127.0.0.1", block)
            self.assertGreater(int(block.split("https://example.test:")[1].split()[0]), 8446)
            subprocess.run(["bash", "-n"], input=block, text=True, check=True)
            show.reset_mock()
            slots.pop()
            with self.assertRaisesRegex(ValueError, "No free"):
                plan()
            vms.append(dict(name="demo"))
            self.assertEqual(plan(), 1)
            self.assertIn("existing VM status", str(show.call_args_list))
            self.assertNotIn("vmnook create", str(show.call_args_list))

    def test_create_plan_existing_user_checks_conflicts_and_adm(self):
        accounts = self.root / "users.yaml"
        accounts.write_text("{}")
        accounts.chmod(0o600)
        slots = [dict(state="free", slot=1)]
        config = dict(listen="127.0.0.1", origin="https://example.test:8443", certificate="a", key="b")
        (self.root / "other.json").write_text(json.dumps(config))

        def read(cmd):
            if cmd == ["list", "--json"]:
                return b"[]"
            if cmd == ["slot", "status", "--all", "--json"]:
                return json.dumps(slots).encode()
            raise AssertionError(cmd)

        def plan(user="", existing_user=""):
            return setup.plan_create(self.cfg, "demo", "alpha", "member", user, existing_user)

        def store(value):
            accounts.write_text(json.dumps(value))

        with (
            mock.patch.multiple(c, ACCOUNTS=accounts, call=read),
            mock.patch.object(setup, "portal_port", return_value=8445),
            mock.patch("builtins.print") as show,
        ):
            with self.assertRaisesRegex(ValueError, "not found"):
                plan(existing_user="alice")
            with self.assertRaisesRegex(ValueError, "not both"):
                plan(user="demo", existing_user="alice")
            with self.assertRaisesRegex(ValueError, "Invalid Gateway user"):
                plan(existing_user="bad user")
            store({"alice": {"vms": ["other"], "password_hash": "hash",
                             "grant_ids": {"other": "a" * 32}},
                   "bob": {"vms": ["other"], "password_hash": "hash"}})
            with self.assertRaisesRegex(ValueError, "not found"):
                plan(existing_user="missing")
            plan(existing_user="alice")
            block = "\n".join(row.args[0] for row in show.call_args_list)
            self.assertIn(
                "vmnook gateway setup demo --existing-user alice --listen 127.0.0.1", block
            )
            self.assertNotIn("--user alice", block)
            self.assertNotIn("password", block.lower())
            subprocess.run(["bash", "-n"], input=block, text=True, check=True)
            show.reset_mock()
            with self.assertRaisesRegex(ValueError, "already in use"):
                plan(user="alice")
            store({"ops": {"vms": ["adm"], "password_hash": "hash"}})
            with self.assertRaisesRegex(ValueError, "dedicated"):
                plan(existing_user="ops")
            store({"bob": {"vms": ["other"], "password_hash": "hash"}})
            with self.assertRaisesRegex(ValueError, "dedicated"):
                setup.plan_create(self.cfg, "adm", "alpha", "member", "", "bob")
            store({"alice": {"vms": ["other"], "password_hash": "hash",
                             "grant_ids": {"demo": "grant"}}})
            with self.assertRaisesRegex(ValueError, "grants"):
                plan(existing_user="alice")
            store({"alice": {"vms": ["other"], "password_hash": "hash",
                             "grant_ids": ["bad"]}})
            with self.assertRaisesRegex(ValueError, "Invalid Gateway identity"):
                plan(existing_user="alice")
            store({"alice": {"vms": "other", "password_hash": "hash"}})
            with self.assertRaisesRegex(ValueError, "Invalid Gateway identity"):
                plan(existing_user="alice")
            store({"alice": {"vms": ["other"], "password_hash": "hash"}})
            (self.root / "retry.setup").write_text(json.dumps(dict(
                config=dict(config, origin="https://example.test:8444"), user="alice"
            )))
            with self.assertRaisesRegex(ValueError, "pending setup"):
                plan(existing_user="alice")

    def test_operator_requires_dedicated_adm_account(self):
        accounts = self.root / "users.yaml"
        accounts.write_text("{}")
        accounts.chmod(0o600)

        def stamp(value):
            accounts.write_text(json.dumps(value))
            return c.operator_stamp("ops")

        with mock.patch.object(c, "ACCOUNTS", accounts):
            self.assertEqual(
                len(stamp({
                    "ops": {"vms": ["adm"], "password_hash": "old",
                            "grant_ids": {"adm": "a" * 32}},
                    "alice": {"vms": ["demo", "second"], "password_hash": "hash",
                              "grant_ids": {"demo": "a" * 32, "second": "b" * 32}},
                })),
                64,
            )
            for bad in (
                {"ops": {"vms": ["adm", "demo"], "password_hash": "old"}},
                {"ops": {"vms": ["demo", "adm"], "password_hash": "old"}},
                {"ops": {"vms": ["adm"], "password_hash": "old"},
                 "alice": {"vms": ["adm"], "password_hash": "hash"}},
                {"alice": {"vms": ["demo"], "password_hash": "hash"}},
                {"ops": {"vms": ["adm"], "password_hash": "old", "extra": "x"}},
                {"ops": {"vms": ["adm"], "password_hash": "old", "grant_ids": []}},
                {"ops": {"vms": ["adm"], "password_hash": "old",
                         "grant_ids": {"adm": 1}}},
                {"ops": {"vms": ["adm"], "password_hash": "old",
                         "grant_ids": {"adm": "grant", "bad name": "x"}}},
                {"ops": {"vms": [], "password_hash": "old"}},
                {"ops": {"vms": ["adm", "adm"], "password_hash": "old"}},
                {"ops": {"vms": "adm", "password_hash": "old"}},
                {"ops": {"vms": ["adm"]}},
            ):
                with self.subTest(accounts=bad), self.assertRaisesRegex(
                    ValueError, "dedicated adm|Invalid Gateway identity"
                ):
                    stamp(bad)

    def test_host_alias_hints_contain_only_names(self):
        self.cfg.update(role="controller", peers={"beta": {"certificate": "private-data"}})
        guest = self.root / ".dsh"
        guest.mkdir()

        def verify_hints(call, expected):
            cmd = call.call_args.args[0]
            self.assertEqual(cmd[:3], ["sh", "--start", "adm"])
            subprocess.run(
                ["sh", "-c", cmd[3]],
                env=dict(os.environ, HOME=str(self.root)),
                input=call.call_args.kwargs["data"],
                check=True,
            )
            path = guest / "vmnook-hosts.json"
            self.assertEqual(json.loads(path.read_bytes()), expected)
            self.assertEqual(path.stat().st_mode & 0o077, 0)

        with mock.patch.object(c, "check_guest"), mock.patch.object(c, "call") as call:
            setup.publish_hosts(self.cfg)
            verify_hints(call, ["alpha", "beta"])
            with mock.patch.object(setup, "service"), mock.patch.object(peers, "remote", return_value={"revoked": True}):
                setup.disconnect(self.cfg, ["beta"])
            verify_hints(call, ["alpha"])
            with mock.patch.object(setup, "service"):
                setup.disconnect(self.cfg, [], disable=True)
            verify_hints(call, [])
            call.reset_mock()
            setup.publish_hosts(dict(role="node"), clear=True)
            call.assert_not_called()

    def exercise_shell(self, conn):
        conn.settimeout(4)

        def until(token):
            out = b""
            while token not in out:
                data = conn.recv(4096)
                self.assertTrue(data and len(out) < 32768, out[-400:])
                out += data
            return out

        def send(**event):
            conn.sendall(json.dumps(event).encode() + b"\n")

        self.assertIn(b'{"ready":true}', until(b"root@alpha:/# "))
        send(size=[110, 31])
        send(input="cd /tmp\r")
        until(b"root@alpha:/tmp# ")
        send(input="stty size; pwd\r")
        result = until(b"root@alpha:/tmp# ")
        self.assertIn(b"31 110", result)
        self.assertIn(b"\r\n/tmp\r\n", result)
        send(input="read -srp $'Hidden\\x3a ' v; printf %s \"$v\" | wc -c\r")
        until(b"Hidden: ")
        send(input="private-value\r")
        result = until(b"root@alpha:/tmp# ")
        self.assertIn(b"13", result)
        self.assertNotIn(b"private-value", result)
        with mock.patch.object(host_shell, "IDLE", 0.6):
            send(input="for i in {1..9}; do echo $i; sleep 0.1; done\r")
            self.assertIn(b"\r\n9\r\n", until(b"root@alpha:/tmp# "))
        # An echoed command line can arrive before Bash starts its foreground job.
        send(input="sh -c 'echo running; exec sleep 10'\r")
        until(b"running\r\n")
        send(input="\x03")
        until(b"root@alpha:/tmp# ")
        send(input="exit\r")
        until(b"exit")

    def exercise_controller(self, home, remote):
        # The controller relays its stdin/stdout to the node. Separate the two
        # processes so each validates its own grant and operator on every turn.
        disk = home / "adm.ext4"
        disk.touch(mode=0o600)
        users = home / "users.yaml"
        users.write_text(json.dumps({"ops": {"vms": ["adm"], "password_hash": "fixture"}}))
        users.chmod(0o600)
        with mock.patch.object(c, "ACCOUNTS", users):
            cfg = dict(remote, role="controller", name="central", operator="ops",
                       disk=disk.stat().st_ino, account=c.operator_stamp("ops"), grant="fixture")
        setup.atomic(home / "config.json", json.dumps(cfg).encode())
        relay = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import control as c, peers
c.ROOT = Path.cwd()
c.CONFIG = c.ROOT / "config.json"
c.ADMIN_DISK = c.ROOT / "adm.ext4"
c.ACCOUNTS = c.ROOT / "users.yaml"
peers.PORT = int(sys.argv[2])
peers.capabilities = lambda: json.loads(sys.argv[3])
peers.remote(c.config(), "alpha", "shell", actor="web:ops", data=[80, 24])
"""
        args = [sys.executable, "-I", "-B", "-c", relay, str(SOURCE),
                str(peers.PORT), json.dumps(peers.capabilities())]
        operator, bridge = socket.socketpair()
        with operator, bridge, subprocess.Popen(args, cwd=home, stdin=bridge, stdout=bridge) as proc:
            bridge.close()
            try:
                self.exercise_shell(operator)
                self.assertEqual(proc.wait(timeout=5), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()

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
        key = self.root / "host.key"
        key.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            peers.context(True, {})
        key.chmod(0o600)
        actual = self.root / "real.key"
        key.rename(actual)
        key.symlink_to(actual)
        with self.assertRaises(OSError):
            peers.context(True, {})
        actual.replace(key)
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
                    self.exercise_controller(home, remote)
                    answer = peers.remote(remote, "alpha", "plan", **args)
                    self.assertEqual(answer["target"], "alpha")
                    args["data"].update(job=answer["job"], replacement="id")
                    self.assertTrue(peers.remote(remote, "alpha", "edit", **args)["ok"])
                    self.assertFalse(self.mark.exists())
                    with self.assertRaises(ValueError):
                        peers.remote(remote, "alpha", "suggest", **args)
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
