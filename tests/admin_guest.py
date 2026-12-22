"""Contract between the CLI and the one-shot Harness reply."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / "src/admin"
sys.path.insert(0, str(SOURCE))
import control as c
import peers
import request


class AdminGuestTests(unittest.TestCase):
    def test_one_response_is_bound_to_the_selected_host(self):
        for command in ["sudo vmnook list", "echo 'café' && uptime", "a" * c.LIMIT]:
            proposal = {"host": "alpha", "command": command}
            text = json.dumps(proposal) + "\n"
            self.assertEqual(request.parse("alpha", text), proposal)
        self.assertEqual(
            request.parse("alpha", '{"hint":"Specify the VM."}'), {"hint": "Specify the VM."}
        )

    def test_never_extract_commands_from_ambiguous_or_malformed_text(self):
        for text in (
            "Which VM?",
            "sudo vmnook list",
            "",
            "{}",
            "[]",
            "null",
            '{"command":"id"}',
            '{"host":"beta","command":"id"}',
            '{"host":"alpha","command":"id","hint":"which VM?"}',
            '{"host":"alpha","command":"id","command":"ls"}',
            '{"host":"beta","host":"alpha","command":"id"}',
            '{"host":"alpha","command":"id"} extra',
            '{"host":"alpha","command":"id"}\n{"hint":"which VM?"}',
            '```json\n{"host":"alpha","command":"id"}\n```',
            '{"hint":false}',
            '{"hint":""}',
            '{"hint":"\\u001b[0m"}',
            {"host": "alpha", "command": "ls"},
        ):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "Nothing ran"):
                request.parse("alpha", text)

    def test_uneditable_scripts_are_refused(self):
        for line in (
            None,
            42,
            False,
            [],
            "",
            "  ",
            "true\nid",
            "echo\tbad",
            "id\x00",
            "\x1b[2J",
            "id\u202e",
            "id\u200b",
            "id\r",
            "\ud800",
            "a" * (c.LIMIT + 1),
            "é" * (c.LIMIT // 2 + 1),
        ):
            with (
                self.subTest(line=repr(line)[:20]),
                self.assertRaisesRegex(ValueError, "Nothing ran"),
            ):
                request.parse("alpha", json.dumps({"host": "alpha", "command": line}))

    def test_controller_sends_only_one_ask_and_bounds_the_answer(self):
        with (
            tempfile.NamedTemporaryFile() as disk,
            mock.patch.object(c, "ADMIN_DISK", Path(disk.name)),
            mock.patch.object(c, "call", return_value=b'{"host":"alpha","command":"id"}') as call,
        ):
            cfg = {"role": "controller", "disk": Path(disk.name).stat().st_ino}
            result = peers.suggest(cfg, "alpha", "show identity")
            self.assertEqual(result["command"], "id")
            self.assertEqual(call.call_count, 1)
            args = call.call_args.args[0]
            self.assertEqual(args[:-1], ["ask", "--start", "adm", "--"])
            self.assertIn("Selected host: alpha", args[-1])
            self.assertIn("Never include --abandon-snapshot or acknowledge in a removal command.", args[-1])
            self.assertTrue(args[-1].endswith("show identity"))
            for task in ("", "a" * (c.LIMIT + 1)):
                with self.assertRaises(ValueError):
                    peers.suggest(cfg, "alpha", task)
            with self.assertRaisesRegex(ValueError, "Admin VM changed"):
                peers.suggest(dict(cfg, disk=0), "alpha", "list")
            self.assertEqual(call.call_count, 1)
            call.return_value = b" " * (128 * 1024) + b'{"host":"alpha","command":"id"}'
            with self.assertRaisesRegex(ValueError, "Nothing ran"):
                peers.suggest(cfg, "alpha", "id")

    def test_node_can_request_only_its_own_suggestion(self):
        node = {"role": "node", "name": "beta", "peers": {"alpha": {}}}
        with mock.patch.object(
            peers, "remote", return_value='{"host":"alpha","command":"id"}'
        ) as remote:
            with self.assertRaisesRegex(ValueError, "only itself"):
                peers.suggest(node, "alpha", "id")
            remote.assert_not_called()
            with self.assertRaisesRegex(ValueError, "Nothing ran"):
                peers.suggest(node, "beta", "id")
            remote.assert_called_once_with(node, "alpha", "suggest", data={"prompt": "id"})

    def test_controller_pins_the_authenticated_peer_and_rejects_old_channels(self):
        cfg = {"role": "controller", "name": "alpha"}
        packet = {"target": "alpha", "cli": {}, "data": {"prompt": "list", "target": "alpha"}}
        with (
            mock.patch.object(peers, "capabilities", return_value={}),
            mock.patch.object(request, "ask", return_value="reply") as ask,
        ):
            self.assertEqual(peers.handle(cfg, "beta", dict(packet, op="suggest")), "reply")
            ask.assert_called_once_with(cfg, "beta", "list")
            for action in ("plan", "approve", "edit", "ask", "peek", "hold", "answer", "shell"):
                with self.subTest(action=action), self.assertRaises(ValueError):
                    peers.handle(cfg, "beta", dict(packet, op=action))
            self.assertEqual(ask.call_count, 1)

    def test_skill_keeps_harness_and_cli_separate(self):
        text = (SOURCE / "SKILL.md").read_text()
        chat, cli = text.split("## VMNook CLI mode only")
        for expected in (
            "ask which host",
            "vmnook-hosts.json",
            "Open root terminal",
            "plan-create",
            "--existing-user",
        ):
            self.assertIn(expected, chat)
        for expected in (
            "access grant USER --vm NAME",
            "access revoke USER --vm NAME",
            "label set NAME TEXT",
            "label clear NAME",
            "create NAME --label TEXT",
        ):
            self.assertIn(expected, text)
        for expected in ('"command":"sudo vmnook list"', '"hint"', "secrets", "backup"):
            self.assertIn(expected, cli)
        self.assertIn("Never add `--abandon-snapshot` to a removal command.", cli)
        for obsolete in ("request.py", "VMADM_CHANNEL", "output_shared"):
            self.assertNotIn(obsolete, text)


if __name__ == "__main__":
    unittest.main()
