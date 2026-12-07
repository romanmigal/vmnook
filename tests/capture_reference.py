"""Capture behavior of an unmodified VMNook CLI in a disposable Linux container."""
import argparse
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
import json
import os
from pathlib import Path
import subprocess
import sys

if sys.argv[1:2] != ["--disposable-container"]:
    sys.exit("Run only in a disposable Linux container with --disposable-container")
sys.argv.pop(1)
assert os.geteuid() == 0
assert not Path("/srv/ssd/vms").exists()
assert not Path("/etc/vm-lifecycle.json").exists()

reference = Path(sys.argv[1]).resolve()
output = Path(sys.argv[2])
output.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(reference / "scripts"))
loader = SourceFileLoader("reference_vmnook", str(reference / "scripts/vmnook"))
module = module_from_spec(spec_from_loader(loader.name, loader))
loader.exec_module(module)
# Pin prog to what operators see after the legacy installer publishes the command.
sys.argv[0] = "vmnook"
vectors = []

def add(argv, *, root=False):
    result = subprocess.run(
        ["vmnook", "-B", str(reference / "scripts/vmnook"), *argv],
        executable=sys.executable, capture_output=True, text=True,
        user=0 if root else 65534, group=0 if root else 65534,
        stdin=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C.UTF-8",
                                      "PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
    )
    vectors.append(dict(argv=argv, root=root, code=result.returncode,
                        stdout=result.stdout, stderr=result.stderr))

samples = {"name": "sample", "vm": "sample", "number": "0", "generation": "20260101T120000Z-000001",
           "source": "sample", "user": "sample", "port": "8443", "since": "3m", "after": "1s",
           "below_priority": "1", "provider": "deepseek", "mount": "/tmp/mount",
           "destination": "/tmp/sample", "store": "/tmp/store", "key": "/tmp/public-key",
           "template": "/tmp/template.gz"}
def walk(parser, path):
    add([*path, "-h"])
    add([*path, "--help"])
    children = next((a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)
    if children:
        add(path)
        for keyword, child in children.choices.items():
            walk(child, [*path, keyword])
        return
    argv = path.copy()
    for action in parser._actions:
        if action in [a for g in parser._mutually_exclusive_groups for a in g._group_actions]:
            continue
        if not action.option_strings or action.required:
            if action.nargs == "?" and action.dest != "generation":
                continue
            if action.option_strings:
                argv.append(action.option_strings[-1])
            argv.append(samples.get(action.dest, action.dest))
    if path == ["gateway", "setup"]:
        argv.extend(("--port", "8443"))
    add(argv)
    add([*argv, "--bad-extra"])

walk(module.parser(), [])
for args in (
    ("slot", "status", "0", "--json"), ("slot", "status", "63", "--json"),
    ("slot", "status", "64"), ("slot", "status", "1_0"),
    ("backup", "restore", "sample", "--name", "named", "--to", "/tmp/sample", "--from", "/tmp/store"),
    ("backup", "restore", "sample", "gen", "--name", "named", "--to", "/tmp/sample", "--from", "/tmp/store"),
    ("backup", "restore", "sample", "--to", "/tmp/sample", "--from", "/tmp/store"),
    ("gateway", "setup", "sample", "--user", "sample", "--port", "8443", "--origin", "https://example.test:8443"),
    ("model", "set", "--allow-ip", "192.0.2.1", "sample", "--provider", "deepseek", "--allow-ip", "192.0.2.2"),
    ("idle", "set", "sample", "--after", "0"), ("idle", "set", "sample", "--after", "01s"),
    ("idle", "set", "sample", "--after", "18446744073709551616h"),
):
    add(list(args))
for args in (["list", "--json"], ["slot", "status"], ["status", "missing", "--json"]):
    add(args, root=True)
(output / "cli.json").write_text(json.dumps(vectors, indent=2) + "\n")

def schema(parser):
    children = {}
    arguments = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            children = {name: schema(child) for name, child in action.choices.items()}
        elif not isinstance(action, argparse._HelpAction):
            arguments.append(dict(
                id=action.dest, metavar=action.metavar or action.dest.upper(),
                option=action.option_strings[0][2:] if action.option_strings else None,
                required=action.required, default=action.default if isinstance(action.default, str) else None,
                choices=list(action.choices) if action.choices is not None else None,
                kind="flag" if isinstance(action, argparse._StoreTrueAction) else
                     "repeat" if isinstance(action, argparse._AppendAction) else
                     getattr(action.type, "__name__", "string"),
            ))
    groups = [[a.dest for a in group._group_actions] for group in parser._mutually_exclusive_groups if group.required]
    return dict(help=parser.format_help(), usage=parser.format_usage(), arguments=arguments,
                groups=groups, children=children)
(output / "cli-schema.json").write_text(json.dumps(schema(module.parser()), ensure_ascii=False, indent=2) + "\n")

# All paths below belong to the disposable container.
root = Path("/srv/ssd/vms")
root.mkdir(parents=True)
disk = output / "disk.json"
entries = {
    "/etc/vm-lifecycle.json": {"max_running_vms": 2, "vms": {"blocked": {}, "pending": {}}, "future_field": True},
    str(root / "legacy/vm.json"): {"name": "legacy", "slot": 0},
    str(root / "legacy-old/vm.json"): {"name": "legacy-old", "slot": 100},
    str(root / "pending/vm.json"): {"name": "pending", "class": "member", "slot": None},
    str(root / "pending/.lifecycle/enrollment.json"): {"schema": 1, "state": "pending",
                                                        "steps": ["validate"], "step": "guest", "reason": "interrupted"},
    str(root / "pending/.lifecycle/activity.json"): 340282366920938463463374607431768211455,
    str(root / "blocked/vm.json"): {"name": "blocked", "class": "service", "slot": 63,
                                   "assignment_generation": "synthetic",
                                   "slot_transaction": {"action": "release", "reason": "export failed"}},
    str(root / "blocked/.lifecycle/registry.json"): {"phase": "saving", "request": {"status": "uncertain"}},
}
for name, data in entries.items():
    path = Path(name)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    path.chmod(0o600)
disk.write_text(json.dumps(entries, indent=2) + "\n")
fake = Path("/usr/local/bin/systemctl")
assert not fake.exists()
fake.write_text("""#!/bin/sh
if [ "$1" = is-active ]; then
    printf 'active\\n'
else
    printf 'ActiveState=inactive\\n'
fi
""")
fake.chmod(0o755)
(root.parent / "storage").mkdir()
for tool, operation in {
    "mountpoint": "exit 0",
    "ss": "printf 'LISTEN 0 128 0.0.0.0:2049 0.0.0.0:*\\n'",
    "exportfs": "exit 0",
    "journalctl": """if [ "$6" = vmnook ]; then
    printf '%s\\n' '{"__REALTIME_TIMESTAMP":"4102444800000000","MESSAGE":"{\"event\":\"lifecycle.enroll\",\"environment\":\"pending\",\"actor\":\"operator\",\"outcome\":\"ok\"}"}'
fi""",
}.items():
    helper = fake.with_name(tool)
    assert not helper.exists()
    helper.write_text(f"#!/bin/sh\n{operation}\n")
    helper.chmod(0o755)
vectors.clear()
for args in (["list", "--json"], ["list"], ["slot", "status"], ["slot", "status", "--all", "--json"],
             ["slot", "status", "0", "--json"], ["slot", "status", "63", "--json"], ["health", "--json"],
             ["status", "pending", "--json"], ["status", "blocked"],
             ["health", "--nfs", "--json"], ["versions", "pending", "--preflight", "--json"],
             ["versions", "pending", "--preflight"], ["policy", "check", "pending"],
             ["audit", "log", "--vm", "pending", "--since", "2h"]):
    add(args, root=True)
(output / "disk-cli.json").write_text(json.dumps(vectors, indent=2) + "\n")
