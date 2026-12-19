"""Exercise the alert listener with a loopback peer and disposable log."""
import http.client
import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    executable = root / "vmnook"
    shutil.copyfile(sys.argv[1], executable)
    executable.chmod(0o755)
    with subprocess.Popen(
        ["chroot", temporary, "/vmnook", "host", "vmnook-alert-sink"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as process:
        try:
            assert process.stderr.readline() == "vmnook-alert-sink: listening on 127.0.0.1:18080\n"
            def send(method, path, body=b"", headers=None):
                connection = http.client.HTTPConnection("127.0.0.1", 18080, timeout=3)
                try:
                    connection.request(method, path, body=body, headers=headers or {})
                    reply = connection.getresponse()
                    reply.read()
                    return reply.status
                finally:
                    connection.close()

            assert send("POST", "/alert", b'{"b":2,"a":1}') == 204
            assert send("GET", "/alert") == 501
            assert send("POST", "/alert?other=true", b"{}") == 404
            assert send("POST", "/alert", b"[]") == 400
            assert send("POST", "/alert", b"", {"Content-Length": "65537"}) == 413
            log = root / "var/log/vmnook-alerts.jsonl"
            assert log.read_text() == '{"a": 1, "b": 2}\n'
            assert stat.S_IMODE(log.stat().st_mode) == 0o600
            link = root / "log-link"
            link.hardlink_to(log)
            assert send("POST", "/alert", b'{}') == 500
            assert link.read_bytes() == b'{"a": 1, "b": 2}\n'
            link.unlink()

            vm = root / "srv/ssd/vms/watchme"
            vm.mkdir(parents=True)
            (vm / "vm.json").write_text('{"name":"watchme"}')
            settings = root / "alerts.json"
            (root / "store").mkdir()

            def setup(path):
                settings.write_text(json.dumps({
                    "schema": 1, "recipient": "fixture",
                    "url": "http://127.0.0.1:18080" + path, "local_store": "/store",
                }))
                settings.chmod(0o600)

            def alerts(action):
                return subprocess.run(
                    ["chroot", temporary, "/vmnook", "host", "vmnook-alerts", action,
                     "--config", "/alerts.json", "--state-dir", "/incidents"],
                    capture_output=True, text=True, timeout=10,
                )

            setup("/missing?secret=fixture-secret")
            result = alerts("check")
            assert (result.returncode, result.stdout, result.stderr) == (1, "alerts: 0 delivered, 1 failed, 0 quiet\n", ""), result
            state_path = root / "incidents/watchme.json"
            assert json.loads(state_path.read_text())["attempts"] == 1
            assert alerts("status").stdout == "channel: fixture\nwatchme: pending; reasons: backup-local-empty; last_error: HTTPError\n"
            setup("/alert")
            result = alerts("check")
            assert (result.returncode, result.stdout) == (0, "alerts: 1 delivered, 0 failed, 0 quiet\n"), result
            state = json.loads(state_path.read_text())
            assert state["attempts"] == 2 and state["delivered_at"] and state["last_error"] is None
            assert alerts("check").stdout == "alerts: 0 delivered, 0 failed, 1 quiet\n"
            assert "fixture-secret" not in log.read_text()
            payload = json.loads(log.read_text().splitlines()[1])
            assert payload["vm"] == "watchme" and payload["reasons"] == ["backup-local-empty"]
            assert len(log.read_text().splitlines()) == 2
            # A committed manifest without its files must not clear the incident.
            generation = root / "store/watchme/20260101T120000Z-000001"
            generation.mkdir(parents=True)
            manifest = Path(__file__).parent / "fixtures/reference/backup-manifest.json"
            (generation / "manifest.json").write_text(manifest.read_text().replace("sample", "watchme"))
            assert alerts("check").returncode == 0
            payload = json.loads(log.read_text().splitlines()[-1])
            assert payload["reasons"] == ["backup-local-invalid"], payload
            (vm / "vm.json").unlink()
            assert alerts("check").returncode == 0 and not state_path.exists()
        finally:
            process.terminate()
            process.wait(timeout=5)
print("Alert listener, retry, suppression, recovery and private state pass")
