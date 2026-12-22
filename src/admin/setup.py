"""Interactive provisioning. Changes to guests go through the public controller."""

import errno
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import control as c
import peers

HERE = Path(__file__).parent
CLIENT = Path("/usr/local/bin/vmadm")
UNIT = Path("/etc/systemd/system/vmnook-admin-peers.service")
SERVICE = """# Managed by vmnook admin
[Unit]
Description=VMNook paired admin hosts
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/vmnook admin serve
Restart=on-failure
UMask=0077

[Install]
WantedBy=multi-user.target
"""


def confirm(question):
    c.require(input(question + " [y/N] ").strip().lower() in ("y", "yes"), "Cancelled")


def choose(question, default=""):
    value = input(question + (f" [{default}]" if default else "") + ": ").strip()
    return value or default


def atomic(path, content, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stage:
        os.fchmod(stage.fileno(), mode)
        stage.write(content)
        stage.flush()
        os.fsync(stage.fileno())
    os.replace(stage.name, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(cfg):
    cfg["grant"] = secrets.token_hex(16)
    payload = json.dumps(cfg).encode()
    c.require(len(payload) <= c.CONFIG_LIMIT, "Administrator configuration exceeds 128 KiB")
    atomic(c.CONFIG, payload)


def publish_hosts(cfg, clear=False):
    # Only names. The file is a hint for conversation, never an access grant.
    if cfg["role"] != "controller":
        return
    script = """import os, pathlib, sys, tempfile
root = pathlib.Path.home() / ".dsh"
with tempfile.NamedTemporaryFile(dir=root, delete=False) as out:
    out.write(sys.stdin.buffer.read())
os.replace(out.name, root / "vmnook-hosts.json")
"""
    try:
        c.check_guest(cfg)
        c.call(
            ["sh", "--start", "adm", "python3 -I -c " + shlex.quote(script)],
            data=json.dumps([] if clear else c.hosts(cfg)).encode(),
            timeout=90,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        if clear:
            print("Access disabled. Offline adm may retain inactive host hints.", file=sys.stderr)
        else:
            print("Host hints in adm may be stale. Retry sudo vmnook admin setup.", file=sys.stderr)


def run(*args):
    subprocess.run(args, check=True)


def service(cfg):
    if cfg["role"] != "disabled" and cfg["peers"]:
        c.require(
            not UNIT.is_symlink() and (not UNIT.exists() or UNIT.read_text() == SERVICE),
            "Existing admin service is not managed by VMNook",
        )
        atomic(UNIT, SERVICE.encode(), 0o644)
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", UNIT.name)
        run("systemctl", "restart", UNIT.name)
    elif UNIT.exists() and not UNIT.is_symlink() and UNIT.read_text() == SERVICE:
        run("systemctl", "disable", "--now", UNIT.name)


def revoke_from_peer(name, certificate, conn):
    with (c.ROOT / "setup.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        cfg = c.config()
        c.require(cfg["peers"][name]["certificate"] == certificate, "Peer changed")
        del cfg["peers"][name]
        save(cfg)
        try:
            peers.send(conn, {"result": {"revoked": True}})
        finally:
            publish_hosts(cfg)
            if not cfg["peers"] and UNIT.is_file() and UNIT.read_text() == SERVICE:
                run("systemctl", "disable", "--now", "--no-block", UNIT.name)


def disconnect(cfg, names, disable=False, *, update_guest=True):
    # Revoke locally even when the peer has gone offline.
    old = dict(cfg, peers=cfg["peers"].copy())
    for name in names:
        del cfg["peers"][name]
    if disable:
        cfg["role"] = "disabled"
    save(cfg)
    for name in names:
        try:
            reply = peers.remote(old, name, "revoke")
            c.require(reply.get("revoked"), "Unconfirmed peer revocation")
        except (ValueError, OSError, KeyError, TypeError):
            print(
                f"Access revoked locally. On {name} verify or run: sudo vmnook admin unpair {cfg['name']}"
            )
    service(cfg)
    if update_guest:
        publish_hosts(old if disable else cfg, clear=disable)


def pair(cfg):
    c.require(
        cfg["role"] == "controller" or not cfg["peers"], "Disconnect the old controller first"
    )
    address = cfg.get("address") or address_choice()
    private = c.ROOT / "host.key"
    public = c.ROOT / "host.crt"
    if not os.path.lexists(public):
        c.require(not os.path.lexists(private), "Incomplete peer identity. Recover host.crt first.")
        run(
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
            "1825",
            "-subj",
            "/CN=VMNook admin",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-keyout",
            str(private),
            "-out",
            str(public),
        )
    with c.checked_file(public, 0o022) as source:
        pem = source.read(1024 * 1024 + 1)
    c.require(len(pem) <= 1024 * 1024, "Peer PEM file too large")
    der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
    print("Public identity to paste on the other host:")
    print(peers.encode_identity(cfg["name"], address, der))
    print("Local SHA-256:", peers.identity(der))
    name, peer = peers.decode_identity(choose("Other host's public identity"))
    other = bytes.fromhex(peer["certificate"])
    c.require(
        name.lower() not in {alias.lower() for alias in c.hosts(cfg)}
        and der != other
        and all(bytes.fromhex(p["certificate"]) != other for p in cfg["peers"].values()),
        "Duplicate host name or identity",
    )
    print(f"Peer {name} at {peer['address']}:{peers.PORT}. SHA-256: {peers.identity(other)}")
    if cfg["role"] == "node":
        cfg["operator"] = c.checked(choose("Trusted controller Gateway operator", "adm"), c.GATEWAY_USER)
        cli = c.checked(choose("Trusted controller Linux sudo user", "root"), c.NAME)
        cfg["allow"] = ["web:" + cfg["operator"], "cli:" + cli]
        print("The controller Gateway operator can open an interactive root terminal here.")
        print("This controller can authorize root commands here for:", ", ".join(cfg["allow"]))
    else:
        print("This host can send prompts to your admin VM from its local CLI.")
    confirm("Verified the peer's fingerprint on its console and trust this host?")
    cfg.update(address=address)
    cfg["peers"][name] = peer
    save(cfg)
    service(cfg)
    publish_hosts(cfg)
    print("Paired", name, "- allow TCP", peers.PORT, "only between these two hosts.")


def address_choice():
    info = json.loads(
        subprocess.check_output(["ip", "-j", "-4", "address", "show", "scope", "global"])
    )
    addresses = [
        a["local"]
        for item in info
        if not item["ifname"].startswith(("tap", "docker", "veth"))
        for a in item["addr_info"]
        if not ipaddress.ip_address(a["local"]).is_unspecified
    ]
    print("Host IPv4 addresses:", ", ".join(addresses))
    address = choose("LAN or VPN IPv4", addresses[0] if len(addresses) == 1 else "")
    c.require(address in addresses, "Choose an address on this host")
    return address


def free_port(address, reserved=8440, used=()):
    for port in range(8443, 65536):
        if port == reserved or port in used:
            continue
        with socket.socket() as sock:
            try:
                sock.bind((address, port))
            except OSError as exc:
                if exc.errno not in (errno.EADDRINUSE, errno.EACCES):
                    raise
                continue
            return str(port)
    raise ValueError("No free Gateway port")


def client_hash():
    if not CLIENT.is_symlink() and CLIENT.is_file():
        return hashlib.sha256(CLIENT.read_bytes()).hexdigest()
    return None


def install_client(cfg):
    payload = (HERE / "vmadm").read_bytes()
    signature = hashlib.sha256(payload).hexdigest()
    c.require(not CLIENT.is_symlink(), "Move the existing vmadm symlink before continuing.")
    c.require(not CLIENT.exists() or CLIENT.is_file(), "Expected a regular vmadm file")
    if CLIENT.exists() and client_hash() not in (signature, cfg.get("client")):
        confirm("Existing vmadm differs. Keep a backup and install the new client?")
        shutil.move(CLIENT, c.ROOT / ("vmadm.backup-" + str(time.time_ns())))
    atomic(CLIENT, payload, 0o755)
    cfg["client"] = signature


def install_skill():
    files = {"SKILL.md": (HERE / "SKILL.md").read_text()}
    for reference in ("vmnook-commands.md", "runbook.md"):
        files["references/" + reference] = (HERE / reference).read_text()
    script = "python3 -I -c " + shlex.quote((HERE / "guest_install.py").read_text())
    for adopt in (False, True):
        reply = c.call(
            ["sh", "--start", "adm", script],
            timeout=150,
            data=json.dumps(dict(files=files, adopt=adopt)).encode(),
        ).strip()
        if reply in (b"installed", b"current"):
            return
        c.require(reply == b"custom" and not adopt, "Cannot verify the guest skill")
        confirm("Local /vmadm differs. Back it up in .dsh and install the bundled skill?")


def portal_port():
    startup = subprocess.check_output(
        ["systemctl", "show", "-p", "ExecStart", "--value", "vmnook-gateway-portal.service"],
        text=True,
    )
    option = re.search(r"--port[= ]([0-9]+)", startup)
    return int(option.group(1)) if option else 8440


def plan_create(cfg, name, host, kind, user="", existing_user=""):
    """Print a snapshot, never make a reservation or execute the plan."""
    c.require(not (user and existing_user), "Use either --user or --existing-user, not both")
    c.require(host == cfg["name"], "Wrong host. Open the selected host terminal.")
    c.require(
        re.fullmatch("[a-z][a-z0-9-]{0,19}", name) and name not in ("root", "ubuntu"),
        "Invalid or reserved VM name",
    )
    c.require(kind in ("member", "test", "service"), "Invalid class")
    login = existing_user or user or name
    c.require(c.GATEWAY_USER.fullmatch(login), "Invalid Gateway user")
    if any(v["name"] == name for v in json.loads(c.call(["list", "--json"]))):
        print(f"{name} already exists on {host}. No creation commands generated.")
        print(c.call(["status", name]).decode().strip())
        return 1
    directory = c.ACCOUNTS.parent
    c.require(
        not any(os.path.lexists(directory / (name + ext)) for ext in (".json", ".setup", ".json.setup")),
        "Gateway configuration already exists. Inspect it before creating this VM.",
    )
    accounts = {}
    if os.path.lexists(c.ACCOUNTS):
        accounts = c.private_json(c.ACCOUNTS)
        for key, account in accounts.items():
            c.require(
                isinstance(key, str) and c.GATEWAY_USER.fullmatch(key),
                "Invalid Gateway identity record",
            )
            vms = c.account_vms(account)
            c.require(
                name not in vms,
                "Gateway accounts still have access to this VM name. Inspect their grants first.",
            )
    if existing_user:
        c.require(existing_user in accounts, "Gateway user not found. Choose an existing login or --user")
        c.require(
            name != "adm" and "adm" not in accounts[existing_user]["vms"],
            "The adm VM needs its own dedicated Gateway account; choose a separate login",
        )
    else:
        c.require(login not in accounts, "Gateway login already in use")
    slots = json.loads(c.call(["slot", "status", "--all", "--json"]))
    slot = next((s["slot"] for s in slots if s["state"] == "free"), None)
    c.require(type(slot) is int and 0 <= slot < 64, "No free network slot")
    configs = [json.loads(p.read_bytes()) for p in sorted(directory.glob("*.json"))]
    if configs:
        c.require(
            len({(d["certificate"], d["key"]) for d in configs}) == 1,
            "Multiple Gateway certificates. Choose a certificate and plan the Gateway manually.",
        )
        address = configs[0]["listen"]
        hostname = urlsplit(configs[0]["origin"]).hostname
    else:
        address = hostname = cfg.get("address")
    c.require(address and hostname, "No Gateway or paired host address to use")
    address = str(ipaddress.IPv4Address(address))
    c.require(not ipaddress.ip_address(address).is_unspecified, "Choose a specific LAN address")
    pending = [json.loads(p.read_bytes()) for p in directory.glob("*.setup")]
    c.require(all(d["user"] != login for d in pending), "Gateway login pending setup")
    used = {urlsplit(d["origin"]).port or 443 for d in configs + [p["config"] for p in pending]}
    port = free_port(address, portal_port(), used)
    origin = f"https://{hostname}:{port}"
    flag = "--existing-user" if existing_user else "--user"
    steps = [
        ["vmnook", "create", name, "--class", kind],
        ["vmnook", "slot", "assign", str(slot), name],
        ["vmnook", "gateway", "setup", name, flag, login, "--listen", address, "--origin", origin],
    ]
    print(f"# Host {host}. Copy the block or individual commands. No resources reserved.")
    print("(\n  set -e")
    for step in steps:
        print("  " + shlex.join(step))
    print(")")


def gateway_plan(current):
    directory = c.ACCOUNTS.parent
    pending = directory / "adm.setup"
    reserved = portal_port()
    configs = [json.loads(p.read_bytes()) for p in sorted(directory.glob("*.json"))]
    endpoints = {(d["listen"], urlsplit(d["origin"]).hostname) for d in configs}
    if pending.exists():
        plan = json.loads(pending.read_bytes())
        gateway = plan["config"]
        # A saved HTTPS origin omits the default port. The CLI requires it.
        origin = gateway["origin"]
        if urlsplit(origin).port is None:
            origin += ":443"
        return [plan["user"], gateway["listen"], origin], reserved
    if current.get("gateway_url"):
        config = json.loads((directory / "adm.json").read_bytes())
        primary = configs[0]
        c.require(
            config["listen"] == primary["listen"]
            and urlsplit(config["origin"]).hostname == urlsplit(primary["origin"]).hostname,
            "The adm Gateway must use the shared portal address and hostname",
        )
        return None, reserved
    if endpoints:
        primary = configs[0]
        address, hostname = primary["listen"], urlsplit(primary["origin"]).hostname
        print(f"Using the existing portal address {address} ({hostname})")
    else:
        address = hostname = address_choice()
    port = choose("HTTPS Gateway port", free_port(address, reserved))
    c.require(
        port.isdigit() and 1 <= int(port) <= 65535 and int(port) not in (reserved, 8440),
        "Choose a valid HTTPS port other than the shared sign-in port",
    )
    origin = f"https://{hostname}:{int(port)}"
    c.require(
        all(int(port) != (urlsplit(d["origin"]).port or 443) for d in configs),
        "Gateway port already configured",
    )
    with socket.socket() as sock:
        sock.bind((address, int(port)))
    return ["adm", address, origin], reserved


def verify_guest():
    raw = c.call(
        [
            "sh",
            "--start",
            "adm",
            "id -un && id -gn && id -Gn && awk '$3 ~ /^nfs/ {print $2}' /proc/mounts",
        ],
        timeout=150,
    )
    user, group, groups, *shares = c.printable(raw.decode()).splitlines()
    c.require(
        user == "adm" and "adm" not in groups.split(),
        "Expected an unprivileged adm account outside the system adm group",
    )
    print("Guest user:", user, "groups:", groups, "NFS mounts:", ", ".join(shares) or "none")
    if group != "vm-adm" or shares:
        confirm(
            "The existing guest differs from the isolated vm-adm default. Retain these settings?"
        )


def controller(cfg):
    def status():
        return json.loads(c.call(["status", "adm", "--json"]))

    hosts = json.loads(c.call(["list", "--json"]))
    vm = next((v for v in hosts if v["name"] == "adm"), None)
    if vm:
        print("Existing adm:", vm["class"], vm["phase"], "slot", vm["network_slot"])
        current = status()
        meta = json.loads(c.ADMIN_DISK.with_name("vm.json").read_bytes())
        print(
            "Shared storage class:",
            vm["class"] == "member",
            "Egress:",
            bool(meta.get("egress")),
            "Proxy:",
            current.get("model_proxy", "detached"),
            "Model:",
            current.get("model", "none"),
            "Idle:",
            current.get("idle_mode"),
            current.get("idle_seconds"),
        )
        if current.get("gateway_url"):
            run(c.BIN, "access", "list", "--vm", "adm")
        confirm("Use this VM, wake it and check its skill and configuration?")
    else:
        current = {}
        image = Path(os.environ["VMNOOK_TEMPLATE"])
        c.require(
            all(
                f.is_file()
                for f in (image, image.with_name("vmlinux"), image.with_name("template.json"))
            ),
            "Install the standard VM template first",
        )
        c.require(
            shutil.disk_usage("/srv/ssd").free > 6 * 1024**3,
            "Need space for a 4 GiB disk and reserve",
        )
        mem = Path("/proc/meminfo").read_text().split("MemAvailable:")[1].split()[0]
        c.require(int(mem) >= 1280 * 1024, "Need 1280 MiB of available host memory")
    needs_slot = not vm or vm["network_slot"] is None
    if needs_slot:
        slots = json.loads(c.call(["slot", "status", "--all", "--json"]))
        free = next((s["slot"] for s in slots if s["state"] == "free"), None)
        c.require(free is not None, "No free network slot")
        print("Available network slot:", free)
    gateway, portal_port = gateway_plan(current)
    if subprocess.run(
        ["systemctl", "is-active", "--quiet", "vmnook-model-proxy.service"]
    ).returncode:
        confirm("Enable the host model proxy? Future member and test VMs will also use it.")
        if Path("/etc/vmnook-model-proxy.json").exists():
            run(c.BIN, "model", "proxy", "enable")
        else:
            provider = choose("Provider (deepseek or opencode-go)", "deepseek")
            c.require(provider in ("deepseek", "opencode-go"), "Invalid provider")
            run(c.BIN, "model", "proxy", "enable", "--provider", provider)
    if not vm:
        run(c.BIN, "create", "adm", "--class", "test")
    elif not vm["host_enrolled"]:
        run(c.BIN, "enroll", "adm")
    if needs_slot:
        run(c.BIN, "slot", "assign", str(free), "adm")
    current = status()
    if current.get("model_proxy") != "attached":
        c.require(
            current["phase"] == "stopped",
            "Stop adm before attaching its model proxy, then retry setup",
        )
        confirm("Attach adm to the active model proxy?")
        run(c.BIN, "model", "proxy", "attach", "adm")
    if current.get("idle_seconds") != 60 or current.get("idle_mode") != "suspend":
        confirm("Set adm to suspend after one minute of confirmed idle time?")
        run(c.BIN, "idle", "set", "adm", "--after", "1m")
    if gateway:
        account, address, origin = gateway
        run(
            c.BIN,
            "gateway",
            "setup",
            "adm",
            "--user",
            account,
            "--listen",
            address,
            "--origin",
            origin,
        )
    accounts = c.call(["access", "list", "--vm", "adm"]).decode().splitlines()[1:]
    names = [
        line.split()[0] for line in accounts if len(line.split()) >= 2 and line.split()[1] == "adm"
    ]
    c.require(len(names) == 1, "Use a dedicated adm Gateway with exactly one operator")
    operator = names[0]
    verify_guest()
    account_stamp = c.operator_stamp(operator)
    confirm(f"Allow {operator} to open interactive root terminals via the shared Gateway portal?")
    install_skill()
    current = status()
    c.require(
        current.get("model_proxy") == "attached"
        and not current.get("pending_model_proxy")
        and current["gateway_url"]
        and current.get("model"),
        "Check Gateway and model setup",
    )
    cfg.update(
        operator=operator,
        account=account_stamp,
        disk=c.disk_inode(Path(current["disk"])),
    )
    install_client(cfg)
    save(cfg)
    publish_hosts(cfg)
    if cfg["peers"]:
        service(cfg)
    url = current["gateway_url"]
    print(
        f"Gateway {url}, user {operator}. Shared sign-in: https://{urlsplit(url).hostname}:{portal_port}/"
    )
    print(
        "Verified skill, Gateway account, slot",
        current["network_slot"],
        "and model",
        current["model"],
    )
    print("Use vmadm 'show free disk space'. The guest will sleep when idle.")
    if choose("Send a billable test prompt to DeepSeek? [y/N]").lower() == "y":
        run(c.BIN, "ask", "adm", "Reply with only the word ready.")


def manage(verb, args):
    c.private(c.ROOT)
    with (c.ROOT / "setup.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return manage_locked(verb, args)


def manage_locked(verb, args):
    cfg = c.private_json(c.CONFIG, c.CONFIG_LIMIT) if os.path.lexists(c.CONFIG) else {}
    if verb == "status":
        print("Role:", cfg.get("role", "disabled"), "Host:", cfg.get("name", "-"))
        print(
            "Operator:",
            cfg.get("operator", "-"),
            "Peers:",
            ", ".join(cfg.get("peers", {})) or "none",
        )
        if cfg.get("role") == "node" and cfg["peers"]:
            print("Controller grants:", ", ".join(cfg["allow"]))
        return
    if verb == "disable":
        if not cfg:
            return
        if cfg["role"] == "disabled":
            # Revocation is durable even if systemctl or the client move failed.
            service(cfg)
        else:
            uninstall = args == ["--uninstall"]
            if not uninstall:
                confirm("Revoke administration, disconnect all peers and retain the guest?")
            # The installer has already suspended guests and detached storage.
            disconnect(cfg, list(cfg["peers"]), disable=True, update_guest=not uninstall)
        if cfg.get("client") and cfg["client"] == client_hash():
            shutil.move(CLIENT, c.ROOT / ("vmadm.disabled-" + str(time.time_ns())))
        return
    if verb in ("pair", "unpair"):
        cfg = c.config()
        if verb == "pair":
            pair(cfg)
        else:
            c.require(args[0] in cfg["peers"], "Unknown host")
            disconnect(cfg, args)
        return
    if cfg.get("role") not in ("controller", "node"):
        mode = choose("1 Create or adopt adm here, 2 Connect to an existing controller", "1")
        c.require(mode in ("1", "2"), "Choose 1 or 2")
        name = c.checked(choose("Local host alias", socket.gethostname()), c.NAME)
        cfg = dict(role="controller" if mode == "1" else "node", name=name, peers={})
    if cfg["role"] == "controller":
        controller(cfg)
    else:
        install_client(cfg)
        if not cfg["peers"]:
            print("Run sudo vmnook admin pair on the controller now.")
            pair(cfg)
        else:
            save(cfg)
            service(cfg)
