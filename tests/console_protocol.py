#!/usr/bin/env python3
"""Exercise the VMNook executable against real local sockets and PTYs."""

import os
import pty
from pathlib import Path
import socket
import stat
import subprocess
import sys
import signal
import tempfile
import termios
import time
import unittest


VMNOOK = Path(sys.argv.pop(1)).resolve()
CONSOLE = [str(VMNOOK), "host", "vmnook-console"]


def wait_for(path, process, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        if process.poll() is not None:
            raise AssertionError(f"serve exited early ({process.returncode})")
        time.sleep(0.02)
    raise AssertionError("console socket was not created")


def recv_until(client, expected):
    output = bytearray()
    while expected not in output:
        chunk = client.recv(4096)
        if not chunk:
            raise AssertionError(f'console closed after {output!r}')
        output.extend(chunk)
    return bytes(output)


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.run_dir = self.root / "run"
        self.sock = self.run_dir / "console.sock"

    def start(self, code="import sys; print('ready', flush=True); [print('got:'+s.strip(), flush=True) for s in sys.stdin]", **kwargs):
        proc = subprocess.Popen([*CONSOLE, "serve", "--vm", "alpha",
                                 "--socket", str(self.sock), "--", sys.executable, "-u", "-c", code],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **kwargs)
        self.addCleanup(self.stop, proc)
        wait_for(self.sock, proc)
        return proc

    @staticmethod
    def stop(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()

    def attach(self, data=b"", timeout=3):
        return subprocess.run([*CONSOLE, "attach", "--socket", str(self.sock)],
                              input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)

    def test_serve_permissions_io_single_client_detach_and_child_cleanup(self):
        proc = self.start("import sys; sys.stdin.readline(); print('ready', flush=True); "
                          "[print('got:'+s.strip(), flush=True) for s in sys.stdin]")
        self.assertEqual(stat.S_IMODE(self.sock.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.run_dir.stat().st_mode), 0o700)
        client = socket.socket(socket.AF_UNIX)
        client.connect(str(self.sock))
        client.settimeout(2)
        client.sendall(b"go\n")
        output = recv_until(client, b"ready")
        self.assertIn(b"ready", output)
        client.sendall(b"hello\n")
        self.assertIn(b"got:hello", recv_until(client, b"got:hello"))
        busy = self.attach(timeout=2)
        self.assertNotEqual(busy.returncode, 0)
        self.assertIn(b"busy", busy.stderr.lower())
        dropped = socket.socket(socket.AF_UNIX)
        dropped.connect(str(self.sock))
        dropped.close()
        self.assertIsNone(proc.poll(), "an early client disconnect must not kill the command")
        client.sendall(b"still alive\n")
        self.assertIn(b"got:still alive", recv_until(client, b"got:still alive"))
        client.close()
        time.sleep(0.1)
        self.assertIsNone(proc.poll(), "detaching must leave the command running")
        again = socket.socket(socket.AF_UNIX)
        again.connect(str(self.sock))
        again.settimeout(2)
        again.sendall(b"after detach\n")
        self.assertIn(b"got:after detach", recv_until(again, b"got:after detach"))
        again.close()
        proc.terminate()
        proc.wait(timeout=3)
        deadline = time.monotonic() + 3
        while self.sock.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertFalse(self.sock.exists())

    def test_ctrl_bracket_detaches_without_killing_command(self):
        proc = self.start()
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        client = subprocess.Popen([*CONSOLE, "attach", "--socket", str(self.sock)],
                                  stdin=slave, stdout=slave, stderr=subprocess.PIPE)
        self.addCleanup(self.stop, client)
        deadline = time.monotonic() + 3
        while termios.tcgetattr(slave)[3] & termios.ICANON and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(termios.tcgetattr(slave)[3] & termios.ICANON, "attach did not enter raw mode")
        os.write(master, b"\x1d")
        client.wait(timeout=3)
        self.assertEqual(client.returncode, 0)
        self.assertTrue(termios.tcgetattr(slave)[3] & termios.ICANON)
        self.assertIsNone(proc.poll())
        self.assertTrue(self.sock.exists())

    def test_child_exit_removes_socket(self):
        proc = self.start("import time; print('ready', flush=True); time.sleep(.15)")
        proc.wait(timeout=3)
        deadline = time.monotonic() + 3
        while self.sock.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertFalse(self.sock.exists())

    def test_missing_socket_and_symlink_are_rejected(self):
        missing = subprocess.run([*CONSOLE, "attach", "--socket", str(self.sock)],
                                 capture_output=True, timeout=3)
        self.assertEqual(missing.returncode, 1)
        self.assertTrue(missing.stderr.strip())

        self.start()
        link = self.root / "linked.sock"
        link.symlink_to(self.sock)
        rejected = subprocess.run([*CONSOLE, "attach", "--socket", str(link)],
                                  capture_output=True, timeout=3)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn(b"symlink", rejected.stderr.lower())

    def test_signal_reaches_child_and_reaps_it(self):
        marker = self.root / "terminated"
        code = ("import os, signal, sys; from pathlib import Path; "
                "signal.signal(signal.SIGTERM, lambda *_: "
                "(Path(sys.argv[1]).write_text(str(os.getpid())), sys.exit(0))); "
                "print('ready', flush=True); signal.pause()")
        proc = self.start(code.replace("sys.argv[1]", repr(str(marker)))
                          .replace("print('ready', flush=True)", "sys.stdin.readline(); print('ready', flush=True)"))
        with socket.socket(socket.AF_UNIX) as client:
            client.connect(str(self.sock))
            client.settimeout(2)
            client.sendall(b"go\n")
            self.assertIn(b"ready", recv_until(client, b"ready"))
            proc.send_signal(signal.SIGTERM)
            self.assertEqual(proc.wait(timeout=4), 143)
        self.assertFalse(self.sock.exists())
        child_pid = int(marker.read_text())
        self.assertFalse(Path(f"/proc/{child_pid}").exists())


if __name__ == "__main__":
    unittest.main()
