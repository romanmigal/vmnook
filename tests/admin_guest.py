#!/usr/bin/env python3
"""Protocol, concurrency and failure tests for src/admin/request.py."""

import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQUEST = ROOT / "src/admin/request.py"
SKILL = ROOT / "src/admin/SKILL.md"
ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")
LINUX = sys.platform.startswith("linux")


def new_channel():
    return "cli-" + uuid.uuid4().hex


def json_bytes(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def socket_address(channel):
    return b"\0vmnook-" + str(os.geteuid()).encode() + b"-" + channel.encode()


@unittest.skipUnless(LINUX, "request.py uses Linux abstract Unix sockets")
class AdminGuestTests(unittest.TestCase):
    def setUp(self):
        self.processes = []
        self.sockets = []

    def tearDown(self):
        for sock in self.sockets:
            try:
                sock.close()
            except OSError:
                pass
        for process in self.processes:
            if process.poll() is None:
                process.kill()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass

    def env(self, channel=None, extra=None):
        env = os.environ.copy()
        env.pop("VMADM_CHANNEL", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if channel is not None:
            env["VMADM_CHANNEL"] = channel
        if extra:
            env.update(extra)
        return env

    def tool(self, args, data=b"", channel=None, timeout=10, extra_env=None):
        return subprocess.run(
            [sys.executable, str(REQUEST), *args],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.env(channel, extra_env),
            timeout=timeout,
        )

    def spawn(self, args, data, channel=None, extra_env=None):
        process = subprocess.Popen(
            [sys.executable, str(REQUEST), *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.env(channel, extra_env),
        )
        self.processes.append(process)
        process.stdin.write(data)
        process.stdin.close()
        process.stdin = None
        return process

    def finish(self, process, timeout=5):
        stdout, stderr = process.communicate(timeout=timeout)
        return process.returncode, stdout, stderr

    def peek(self, channel):
        result = self.tool(["peek", channel])
        self.assertEqual(result.returncode, 0, result.stderr)
        text = result.stdout.decode("utf-8")
        self.assertTrue(text.endswith("\n"), text)
        self.assertEqual(text.count("\n"), 1, text)
        return json.loads(text)

    def wait_pending(self, channel, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            proposal = self.peek(channel)
            if proposal:
                return proposal
            time.sleep(0.02)
        self.fail(f"no pending proposal on {channel}")

    def answer(self, channel, proposal_id, payload):
        return self.tool(["answer", channel, proposal_id], json_bytes(payload))

    def result_json(self, stdout):
        text = stdout.decode("utf-8")
        lines = text.splitlines()
        self.assertEqual(len(lines), 1, text)
        return json.loads(lines[0])

    def test_propose_peek_answer_roundtrip_and_reuse(self):
        channel = new_channel()
        command = "printf 'ok\\n' # café\n"
        process = self.spawn(
            ["propose", "--host", "worker_1.example"],
            command.encode("utf-8"),
            channel=channel,
        )
        proposal = self.wait_pending(channel)
        self.assertEqual(set(proposal), {"id", "host", "command"})
        self.assertRegex(proposal["id"], ID_PATTERN)
        self.assertEqual(proposal["host"], "worker_1.example")
        self.assertEqual(proposal["command"], command)
        proposal_id = proposal["id"]

        wrong_id = "0" * 32 if proposal_id != "0" * 32 else "1" * 32
        self.assertNotEqual(self.tool(["hold", channel, wrong_id]).returncode, 0)
        self.assertEqual(self.tool(["hold", channel, proposal_id]).returncode, 0)
        self.assertNotEqual(self.tool(["hold", channel, proposal_id]).returncode, 0)
        self.assertNotEqual(
            self.answer(channel, wrong_id, {"code": 0, "output": "no"}).returncode, 0
        )
        self.assertEqual(self.peek(channel)["id"], proposal_id)

        answer = self.tool(
            ["answer", channel, proposal_id],
            json.dumps({"code": 7, "output": "done café\n"}, ensure_ascii=False).encode("utf-8"),
        )
        self.assertEqual(answer.returncode, 0, answer.stderr)
        self.assertEqual(answer.stdout, b"")
        self.assertEqual(self.peek(channel), {})
        self.assertNotEqual(
            self.answer(channel, proposal_id, {"code": 0, "output": "again"}).returncode, 0
        )

        code, stdout, stderr = self.finish(process)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stderr, b"")
        self.assertEqual(self.result_json(stdout), {"code": 7, "output": "done café\n"})
        self.assertEqual(self.peek(channel), {})
        self.assertNotEqual(
            self.answer(channel, proposal_id, {"code": 0, "output": "late"}).returncode, 0
        )

        second = self.spawn(["propose"], b"echo second\n", channel=channel)
        second_proposal = self.wait_pending(channel)
        self.assertRegex(second_proposal["id"], ID_PATTERN)
        self.assertEqual(second_proposal["host"], "")
        self.assertEqual(second_proposal["command"], "echo second\n")
        self.assertEqual(
            self.answer(channel, second_proposal["id"], {"code": 0, "output": "second"}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(second)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 0, "output": "second"})

    def test_default_web_channel(self):
        channel = "web"
        self.assertEqual(self.peek(channel), {})
        process = self.spawn(["propose"], b"echo web\n")
        proposal = self.wait_pending(channel)
        self.assertEqual(proposal["host"], "")
        self.assertEqual(proposal["command"], "echo web\n")
        self.assertEqual(
            self.answer(channel, proposal["id"], {"code": 0, "output": "web"}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(process)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 0, "output": "web"})

    def test_explicit_channel_overrides_bad_env_and_validation_failures(self):
        channel = new_channel()
        process = self.spawn(
            ["propose", "--channel", channel],
            b"echo explicit\n",
            channel="not a valid channel",
        )
        proposal = self.wait_pending(channel)
        self.assertEqual(proposal["command"], "echo explicit\n")
        self.assertEqual(
            self.answer(channel, proposal["id"], {"code": 0, "output": "explicit"}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(process)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 0, "output": "explicit"})

        invalid_channels = [
            "",
            "cli-",
            "cli-" + "a" * 31,
            "cli-" + "A" * 32,
            "cli-" + "g" * 32,
            "cli-" + "a" * 33,
            "../web",
            "web/../web",
            "web ",
            "web\n",
            "cli-" + "a" * 32 + "\n",
        ]
        for channel in invalid_channels:
            with self.subTest(channel=channel):
                result = self.tool(["propose", "--channel", channel], b"true\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(result.stderr.strip())
                self.assertEqual(result.stdout, b"")
        result = self.tool(["propose"], b"true\n", channel="invalid")
        self.assertNotEqual(result.returncode, 0)

        invalid_hosts = ["-bad", "bad host", "bad/host", "bad\nhost", "héllo", "a" * 65]
        for host in invalid_hosts:
            with self.subTest(host=host):
                result = self.tool(
                    ["propose", "--channel", new_channel(), "--host", host], b"true\n"
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(result.stderr.strip())

        bad_commands = [
            b"",
            b" \n\t",
            b"echo\tbad",
            b"echo\rhidden",
            "ls\u202e".encode(),
            b"echo\x00x",
            b"\xff\xfe",
            b"\xc3\x28",
        ]
        channel = new_channel()
        for data in bad_commands:
            with self.subTest(data=data):
                result = self.tool(["propose", "--channel", channel], data)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.peek(channel), {})

        oversized = b"#" + b"a" * (16 * 1024)
        result = self.tool(["propose", "--channel", channel], oversized)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"exceeds", result.stderr)
        self.assertEqual(self.peek(channel), {})

        maximum = b"#" + b"a" * (16 * 1024 - 1)
        process = self.spawn(["propose", "--channel", channel], maximum)
        proposal = self.wait_pending(channel)
        self.assertEqual(len(proposal["command"].encode("utf-8")), 16 * 1024)
        self.assertEqual(
            self.answer(channel, proposal["id"], {"code": 0, "output": "max"}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(process)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 0, "output": "max"})

        for timeout in ("0", "-1", "301", "nan", "inf", "abc"):
            with self.subTest(timeout=timeout):
                result = self.tool(
                    ["propose", "--channel", new_channel(), "--timeout", timeout],
                    b"true\n",
                )
                self.assertNotEqual(result.returncode, 0)

    def test_answer_validation_and_maximum_output(self):
        channel = new_channel()
        process = self.spawn(["propose"], b"echo validate\n", channel=channel)
        proposal = self.wait_pending(channel)
        proposal_id = proposal["id"]
        invalid_inputs = [
            b"not json",
            b"\xff",
            b"[]",
            b"{}",
            b'{"code":0}',
            b'{"code":0,"output":"x","extra":1}',
            b'{"code":"0","output":"x"}',
            b'{"code":true,"output":"x"}',
            b'{"code":1.5,"output":"x"}',
            b'{"code":0,"output":5}',
            json_bytes({"code": 0, "output": "a" * (32 * 1024 + 1)}),
        ]
        for data in invalid_inputs:
            with self.subTest(data=data[:80]):
                result = self.tool(["answer", channel, proposal_id], data)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(result.stderr.strip())
                self.assertEqual(self.peek(channel)["id"], proposal_id)

        for bad_id in ("", "abc", "A" * 32, "g" * 32, "0" * 31, "0" * 33):
            with self.subTest(bad_id=bad_id):
                result = self.tool(
                    ["answer", channel, bad_id], json_bytes({"code": 0, "output": "x"})
                )
                self.assertNotEqual(result.returncode, 0)
        self.assertNotEqual(
            self.tool(
                ["answer", "bad channel", proposal_id], json_bytes({"code": 0, "output": "x"})
            ).returncode,
            0,
        )
        missing = new_channel()
        self.assertNotEqual(
            self.answer(missing, proposal_id, {"code": 0, "output": "none"}).returncode,
            0,
        )

        maximum_output = "a" * (32 * 1024)
        self.assertEqual(
            self.answer(channel, proposal_id, {"code": 0, "output": maximum_output}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(process)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 0, "output": maximum_output})

    def test_one_pending_per_channel_and_isolated_channels(self):
        channel_a = new_channel()
        channel_b = new_channel()
        process_a = self.spawn(["propose"], b"echo alpha\n", channel=channel_a)
        proposal_a = self.wait_pending(channel_a)
        busy = self.tool(["propose", "--channel", channel_a], b"echo overwrite\n")
        self.assertNotEqual(busy.returncode, 0)
        self.assertIn(b"another request", busy.stderr)
        self.assertEqual(self.peek(channel_a), proposal_a)

        process_b = self.spawn(["propose"], b"echo beta\n", channel=channel_b)
        proposal_b = self.wait_pending(channel_b)
        self.assertNotEqual(proposal_a["id"], proposal_b["id"])
        self.assertEqual(self.peek(channel_a)["command"], "echo alpha\n")
        self.assertEqual(self.peek(channel_b)["command"], "echo beta\n")

        self.assertNotEqual(
            self.answer(channel_a, proposal_b["id"], {"code": 0, "output": "wrong"}).returncode,
            0,
        )
        self.assertNotEqual(
            self.answer(channel_b, proposal_a["id"], {"code": 0, "output": "wrong"}).returncode,
            0,
        )
        self.assertEqual(self.peek(channel_a)["id"], proposal_a["id"])
        self.assertEqual(self.peek(channel_b)["id"], proposal_b["id"])

        self.assertEqual(
            self.answer(channel_b, proposal_b["id"], {"code": 0, "output": "beta"}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(process_b)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 0, "output": "beta"})
        self.assertEqual(self.peek(channel_b), {})
        self.assertEqual(self.peek(channel_a)["id"], proposal_a["id"])

        self.assertEqual(
            self.answer(channel_a, proposal_a["id"], {"code": 3, "output": "alpha"}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(process_a)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 3, "output": "alpha"})
        self.assertEqual(self.peek(channel_a), {})

    def test_web_and_cli_channels_are_isolated(self):
        web = "web"
        if self.peek(web):
            self.skipTest("an existing web proposal is pending")
        cli = new_channel()
        web_process = self.spawn(["propose"], b"echo from-web\n")
        web_proposal = self.wait_pending(web)
        cli_process = self.spawn(["propose"], b"echo from-cli\n", channel=cli)
        cli_proposal = self.wait_pending(cli)
        self.assertEqual(self.peek(web)["id"], web_proposal["id"])
        self.assertEqual(self.peek(cli)["id"], cli_proposal["id"])
        self.assertEqual(
            self.answer(cli, cli_proposal["id"], {"code": 0, "output": "cli"}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(cli_process)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 0, "output": "cli"})
        self.assertEqual(self.peek(cli), {})
        self.assertEqual(self.peek(web)["id"], web_proposal["id"])
        self.assertEqual(
            self.answer(web, web_proposal["id"], {"code": 0, "output": "web"}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(web_process)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 0, "output": "web"})

    def test_timeout_cleans_up_and_explains_without_retry(self):
        channel = new_channel()
        start = time.monotonic()
        result = self.tool(
            ["propose", "--channel", channel, "--timeout", "0.3"],
            b"echo slow\n",
            timeout=5,
        )
        elapsed = time.monotonic() - start
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertLess(elapsed, 5)
        text = result.stdout.decode("utf-8")
        self.assertIn("timed out", text)
        self.assertIn("Do not repeat", text)
        self.assertIn("read-only", text)
        self.assertEqual(self.peek(channel), {})
        proposal = self.spawn(["propose", "--channel", channel], b"echo probe\n")
        pending = self.wait_pending(channel)
        self.assertEqual(
            self.answer(channel, pending["id"], {"code": 0, "output": "probe"}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(proposal)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 0, "output": "probe"})

    def test_sigterm_releases_channel(self):
        channel = new_channel()
        process = self.spawn(["propose"], b"echo signal\n", channel=channel)
        pending = self.wait_pending(channel)
        process.send_signal(signal.SIGTERM)
        code, stdout, stderr = self.finish(process)
        self.assertEqual(code, -signal.SIGTERM)
        self.assertEqual(stdout, b"")
        self.assertEqual(self.peek(channel), {})
        self.assertNotEqual(
            self.answer(channel, pending["id"], {"code": 0, "output": "late"}).returncode,
            0,
        )
        replacement = self.spawn(["propose"], b"echo after-term\n", channel=channel)
        pending = self.wait_pending(channel)
        self.assertEqual(
            self.answer(channel, pending["id"], {"code": 0, "output": "after"}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(replacement)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 0, "output": "after"})

    def test_sigkill_recovery_by_new_proposal(self):
        channel = new_channel()
        process = self.spawn(["propose"], b"echo old\n", channel=channel)
        old = self.wait_pending(channel)
        process.kill()
        process.wait(timeout=3)
        self.assertEqual(self.peek(channel), {})
        self.assertNotEqual(
            self.answer(channel, old["id"], {"code": 0, "output": "late"}).returncode,
            0,
        )
        replacement = self.spawn(["propose"], b"echo new\n", channel=channel)
        new = self.wait_pending(channel)
        self.assertNotEqual(new["id"], old["id"])
        self.assertEqual(new["command"], "echo new\n")
        self.assertEqual(
            self.answer(channel, new["id"], {"code": 0, "output": "new"}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(replacement)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 0, "output": "new"})

    def test_concurrent_propose_has_single_winner(self):
        channel = new_channel()
        processes = [
            self.spawn(
                ["propose", "--channel", channel], f"echo candidate-{index}\n".encode("ascii")
            )
            for index in range(8)
        ]
        proposal = self.wait_pending(channel)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if sum(1 for process in processes if process.poll() is None) == 1:
                break
            time.sleep(0.02)
        alive = [process for process in processes if process.poll() is None]
        self.assertEqual(len(alive), 1)
        winner = alive[0]
        winner_index = processes.index(winner)
        self.assertEqual(proposal["command"], f"echo candidate-{winner_index}\n")
        for process in processes:
            if process is winner:
                continue
            code, stdout, stderr = self.finish(process)
            self.assertNotEqual(code, 0)
            self.assertEqual(stdout, b"")
            self.assertTrue(stderr.strip())
        self.assertEqual(self.peek(channel), proposal)
        self.assertEqual(
            self.answer(channel, proposal["id"], {"code": 0, "output": "winner"}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(winner)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 0, "output": "winner"})

    def test_concurrent_answer_has_single_winner(self):
        channel = new_channel()
        process = self.spawn(["propose"], b"echo race\n", channel=channel)
        proposal = self.wait_pending(channel)
        answers = [
            self.spawn(
                ["answer", channel, proposal["id"]],
                json_bytes({"code": 100 + index, "output": f"out-{index}"}),
            )
            for index in range(8)
        ]
        codes = []
        for answer in answers:
            code, stdout, stderr = self.finish(answer)
            self.assertEqual(stdout, b"")
            if code != 0:
                self.assertTrue(stderr.strip())
            codes.append(code)
        winners = [index for index, code in enumerate(codes) if code == 0]
        self.assertEqual(len(winners), 1, codes)
        winner = winners[0]
        code, stdout, stderr = self.finish(process)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(
            self.result_json(stdout),
            {"code": 100 + winner, "output": f"out-{winner}"},
        )
        self.assertEqual(self.peek(channel), {})
        self.assertNotEqual(
            self.answer(channel, proposal["id"], {"code": 0, "output": "late"}).returncode,
            0,
        )

    def test_idle_peer_timeout_does_not_block_other_clients(self):
        channel = new_channel()
        process = self.spawn(["propose"], b"echo idle\n", channel=channel)
        proposal = self.wait_pending(channel)
        idle = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sockets.append(idle)
        idle.settimeout(2)
        idle.connect(socket_address(channel))
        start = time.monotonic()
        self.assertEqual(self.peek(channel)["id"], proposal["id"])
        self.assertLess(time.monotonic() - start, 4)
        self.assertEqual(
            self.answer(channel, proposal["id"], {"code": 0, "output": "idle"}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(process)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 0, "output": "idle"})

    def test_peer_credentials_reject_other_uid(self):
        if os.geteuid() != 0:
            self.skipTest("requires root to switch to another UID")
        channel = new_channel()
        process = self.spawn(["propose"], b"echo peer\n", channel=channel)
        proposal = self.wait_pending(channel)
        raw_code = (
            "import socket, sys\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "s.settimeout(2)\n"
            "s.connect(bytes.fromhex(sys.argv[1]))\n"
            "try:\n"
            '    s.sendall(b\'{"op":"peek"}\\n\')\n'
            "    reply = s.recv(4096)\n"
            "except OSError as error:\n"
            "    reply = str(error).encode()\n"
            "sys.stdout.buffer.write(reply)\n"
        )
        address_hex = socket_address(channel).hex()

        def drop_privileges():
            os.setgid(65534)
            os.setuid(65534)

        result = subprocess.run(
            [sys.executable, "-c", raw_code, address_hex],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
            preexec_fn=drop_privileges,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(proposal["id"].encode("ascii"), result.stdout)
        self.assertTrue(result.stdout.strip())
        self.assertEqual(self.peek(channel)["id"], proposal["id"])
        self.assertEqual(
            self.answer(channel, proposal["id"], {"code": 0, "output": "peer"}).returncode,
            0,
        )
        code, stdout, stderr = self.finish(process)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(self.result_json(stdout), {"code": 0, "output": "peer"})

    def test_skill_has_protocol_and_safety_guidance(self):
        text = SKILL.read_text(encoding="utf-8")
        for expected in (
            "/vmadm",
            "~/.dsh/skills/vmadm/request.py",
            "references/vmnook-commands.md",
            "VMADM_CHANNEL",
            "--host",
            "--channel",
            "Review next command",
            "timeout",
            "reject",
            "secrets",
            "lifecycle",
            "slot",
            "capacity",
            "internet",
            "model proxy",
            "backup",
            "guest",
            "host",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, text)


if __name__ == "__main__":
    unittest.main()
