#!/usr/bin/env python3
"""Provision a laboratory VM on the Raspberry Pi, initially stopped.

The disk and data live on the SSD (/srv/ssd/vms); the VM is off by default and
is started only by an explicit command.
"""

import argparse
import fcntl
import getpass
import gzip
import ipaddress
import inspect
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import tempfile


BASE = Path("/srv/ssd")
VMS = BASE / "vms"
SHARE = BASE / "storage"
UNITS = Path("/etc/systemd/system")
LIBEXEC = Path("/usr/local/libexec")
BINARY = Path("/usr/local/bin/firecracker-gicv2-test")
SLOT_COUNT = 64
AVAILABLE_SLOTS = range(SLOT_COUNT)
PROFILE_FILES = {"cordis.patch.yml", "cordis.yml", "package.json", "pnpm-workspace.yaml"}


def install_profile_seed(root, name):
    seed = root / "etc/vmnook/harness-profile/web"
    for path in (root / "etc", root / "etc/vmnook", root / "etc/vmnook/harness-profile", seed):
        if path.is_symlink():
            raise ValueError(f"Unsafe profile seed path: {path}")
        if not path.exists():
            return
        if not path.is_dir():
            raise ValueError(f"Invalid profile seed directory: {path}")
    files = list(seed.iterdir())
    if any(p.name not in PROFILE_FILES or p.is_symlink() or not p.is_file()
           or p.stat().st_nlink != 1 for p in files):
        raise ValueError("Invalid Harness profile seed")
    accounts = [line.split(":") for line in (root / "etc/passwd").read_text().splitlines()
                if line.startswith(name + ":")]
    if len(accounts) != 1 or len(accounts[0]) != 7:
        raise ValueError("Invalid guest account for profile seed")
    uid, gid = int(accounts[0][2]), int(accounts[0][3])
    home = root / "home" / name
    if (root / "home").is_symlink() or home.is_symlink() or not home.is_dir() or home.stat().st_uid != uid:
        raise ValueError("Unsafe guest home for profile seed")
    destination = home / ".dsh/profiles/web"
    for directory in (home / ".dsh", home / ".dsh/profiles"):
        if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
            raise ValueError("Unsafe Harness profile directory")
    if destination.exists() or destination.is_symlink():
        return
    for directory in (home / ".dsh", home / ".dsh/profiles", destination):
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chown(directory, uid, gid)
        directory.chmod(0o700)
    for source in files:
        target = destination / source.name
        with source.open("rb") as src, target.open("xb") as dst:
            shutil.copyfileobj(src, dst)
        os.chown(target, uid, gid)
        target.chmod(0o600)


def unpack_disk(template, disk, disk_size):
    zeros = bytes(65536)
    total = 0
    with gzip.open(template, "rb") as source, disk.open("xb") as destination:
        while chunk := source.read(len(zeros)):
            total += len(chunk)
            if total > disk_size:
                raise ValueError("Template exceeds its declared disk size")
            if chunk == zeros[:len(chunk)]:
                destination.seek(len(chunk), 1)
            else:
                destination.write(chunk)
        if total != disk_size:
            raise ValueError("Template does not match its declared disk size")
        destination.truncate()


def addressing(slot):
    if slot not in AVAILABLE_SLOTS:
        raise ValueError(f"Use a slot from 0 to {SLOT_COUNT - 1}")
    network = ipaddress.ip_network(f"172.16.0.{slot * 4}/30")
    return {
        "tap": f"tap{slot}",
        "gateway": str(network.network_address + 1),
        "guest": str(network.network_address + 2),
        "mac": f"06:00:ac:10:00:{slot * 4 + 2:02x}",
    }


def uplink_interface():
    """Interface used for NAT, taken from the default route.

    Override with UPLINK=<interface> when the host has several default routes.
    """
    override = os.environ.get("UPLINK")
    if override:
        return override
    try:
        route = subprocess.run(["ip", "route", "show", "default"],
                               capture_output=True, text=True, check=False).stdout
    except OSError as error:
        raise ValueError(f"Cannot run ip to detect the uplink interface: {error}") from error
    match = re.search(r"\bdev\s+(\S+)", route)
    if not match:
        raise ValueError("Cannot detect the uplink interface; set UPLINK=<interface>")
    return match.group(1)


def check_external_route(destination, uplink):
    import re
    import subprocess

    route = subprocess.run(("ip", "-4", "route", "get", str(destination)), check=True, text=True,
                           capture_output=True, timeout=5).stdout
    if not re.search(r"\bvia\s+\S+", route) or not re.search(r"\bdev\s+" + re.escape(uplink) + r"(?:\s|$)", route):
        raise ValueError("External destination must route through the uplink gateway")


def apply_network_policy(config_path, name, addresses, uplink, expected_class):
    """Apply a fail-closed policy; this function is embedded in network.sh."""
    import ipaddress
    import json
    import subprocess

    def run(*args, **kwargs):
        return subprocess.run(args, check=True, text=True, **kwargs)

    def ensure(*args):
        check = args[:1] + ("-C",) + args[1:]
        while subprocess.run(check, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            run(args[0], "-D", *args[1:])
        run(args[0], "-I", *args[1:])

    config = json.loads(config_path.read_text())
    if any(config.get(key) != value for key, value in {"name": name, **addresses}.items()):
        raise ValueError("VM identity or addressing does not match network script")
    vm_class = config.get("class")
    if vm_class != expected_class or vm_class not in ("member", "test", "service"):
        raise ValueError("VM class does not match network script")
    entries = config.get("egress")
    if not isinstance(entries, list):
        raise ValueError("egress must be a list")
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"destination", "port", "reason", "type"}:
            raise ValueError("Each egress entry needs destination, port, reason and type")
        if not isinstance(entry["destination"], str):
            raise ValueError("Destination must be an IPv4 address string")
        destination = ipaddress.IPv4Address(entry["destination"])
        if type(entry["port"]) is not int or not 1 <= entry["port"] <= 65535:
            raise ValueError("Invalid TCP port")
        if not isinstance(entry["reason"], str) or not entry["reason"].strip() or any(ord(c) < 32 or ord(c) == 127 for c in entry["reason"]):
            raise ValueError("A single-line reason is required")
        kind = entry["type"]
        if kind == "nfs":
            if vm_class != "member" or str(destination) != addresses["gateway"] or entry["port"] != 2049:
                raise ValueError("NFS is only allowed for members to their gateway on TCP/2049")
        elif kind == "model-proxy":
            if (vm_class not in ("member", "test")
                    or str(destination) != addresses["gateway"]
                    or entry["port"] != 18443):
                raise ValueError("The model proxy is only allowed to the VM gateway on TCP/18443 for member or test VMs")
        elif kind == "model-provider" or (kind == "other" and vm_class != "member"):
            if not destination.is_global or destination.is_multicast or destination.is_reserved:
                raise ValueError("External destinations must be global IPv4 addresses")
            check_external_route(destination, uplink)
        else:
            raise ValueError("Entry type is not allowed for this VM class")

    tap, guest, gateway = addresses["tap"], addresses["guest"], addresses["gateway"]
    forward, incoming = f"FC_{name}_FWD", f"FC_{name}_IN"
    # Guards stay in place if any subsequent command fails. They also cover chain rebuilds.
    for table, chain, direction in (("iptables", "INPUT", "-i"), ("iptables", "FORWARD", "-i"),
                                    ("iptables", "FORWARD", "-o"), ("ip6tables", "INPUT", "-i"),
                                    ("ip6tables", "FORWARD", "-i"), ("ip6tables", "FORWARD", "-o")):
        rule = (chain, direction, tap, "-m", "comment", "--comment", f"fc-{name}-guard", "-j", "DROP")
        if table == "iptables" or subprocess.run((table, "-C", *rule), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            run(table, "-I", *rule)
    if subprocess.run(("ip", "link", "show", tap), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
        run("ip", "tuntap", "add", "dev", tap, "mode", "tap")
    run("ip", "addr", "replace", f"{gateway}/30", "dev", tap)
    run("ip", "link", "set", tap, "up")
    run("sysctl", "-w", "net.ipv4.ip_forward=1")
    for chain in (forward, incoming):
        if subprocess.run(("iptables", "-nL", chain), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            run("iptables", "-N", chain)
        run("iptables", "-F", chain)
    run("iptables", "-A", incoming, "!", "-s", f"{guest}/32", "-j", "DROP")
    run("iptables", "-A", incoming, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "--ctdir", "REPLY", "-j", "ACCEPT")
    run("iptables", "-A", forward, "-i", tap, "!", "-s", f"{guest}/32", "-j", "DROP")
    run("iptables", "-A", forward, "-o", tap, "!", "-i", tap, "-d", f"{guest}/32", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "--ctdir", "REPLY", "-j", "ACCEPT")
    for entry in entries:
        if entry["type"] == "nfs":
            run("iptables", "-A", incoming, "-d", f"{gateway}/32", "-p", "tcp", "--dport", "2049", "-j", "ACCEPT")
        elif entry["type"] == "model-proxy":
            run("iptables", "-A", incoming, "-s", f"{guest}/32", "-d", f"{gateway}/32",
                "-p", "tcp", "--dport", str(entry["port"]), "-j", "ACCEPT")
        else:
            run("iptables", "-A", forward, "-i", tap, "-o", uplink, "-s", f"{guest}/32", "-d", entry["destination"] + "/32", "-p", "tcp", "--dport", str(entry["port"]), "-j", "ACCEPT")
    for chain in (forward, incoming):
        run("iptables", "-A", chain, "-j", "DROP")
    for chain, direction, target in (("INPUT", "-i", incoming), ("FORWARD", "-i", forward), ("FORWARD", "-o", forward)):
        ensure("iptables", chain, direction, tap, "-j", target)
    if subprocess.run(("iptables", "-t", "nat", "-C", "POSTROUTING", "-s", f"{guest}/32", "-o", uplink, "-j", "MASQUERADE"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
        run("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", f"{guest}/32", "-o", uplink, "-j", "MASQUERADE")
    # Keep IPv6 guards permanently. Remove all IPv4 guards, including those left by a failed start.
    for chain, direction in (("INPUT", "-i"), ("FORWARD", "-i"), ("FORWARD", "-o")):
        rule = ("iptables", "-C", chain, direction, tap, "-m", "comment", "--comment", f"fc-{name}-guard", "-j", "DROP")
        while subprocess.run(rule, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            run("iptables", "-D", *rule[2:])
    print(f"Applied egress policy for {name} ({vm_class}): " + json.dumps(entries, ensure_ascii=True), flush=True)


def network_script(name, addresses, uplink, vm_class="member"):
    return ("#!/usr/bin/python3\nfrom pathlib import Path\n" +
            inspect.getsource(check_external_route) + "\n" +
            inspect.getsource(apply_network_policy) +
            f"\napply_network_policy(Path(__file__).with_name('vm.json'), {name!r}, {addresses!r}, {uplink!r}, {vm_class!r})\n")


def share_fstab_lines(gateway, member):
    # soft: if the SSD is pulled, guest processes do not hang forever.
    options = ("_netdev,nofail,x-systemd.automount,soft,timeo=100,retrans=3,"
               "vers=4,rsize=65536,wsize=65536")
    return (f"{gateway}:{SHARE}/{member} /mnt/storage nfs4 {options} 0 0\n"
            f"{gateway}:{SHARE}/exchange /mnt/exchange nfs4 {options} 0 0\n")



def configure_share(mount, gateway, vm_class, name):
    if vm_class == "member":
        with (mount / "etc/fstab").open("a") as fstab:
            fstab.write(f"# private and exchange storage folders\n"
                        f"{share_fstab_lines(gateway, name)}")


def vm_metadata(name, slot, addresses, vm_class):
    egress = ([{"type": "nfs", "destination": addresses["gateway"], "port": 2049,
                "reason": "Shared folder"}] if addresses and vm_class == "member" else [])
    return {"name": name, "slot": slot, **addresses, "class": vm_class, "egress": egress}


def run(*args, **kwargs):
    subprocess.run(list(args), check=True, **kwargs)


def install_backup_tool(source, target=None):
    target = target or LIBEXEC / "vm-disk-backup.py"
    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as output:
        temporary = Path(output.name)
        with Path(source).open("rb") as source_file:
            shutil.copyfileobj(source_file, output)
        output.flush()
        os.fsync(output.fileno())
    temporary.chmod(0o755)
    temporary.replace(target)


def vm_service_unit(name, destination, *, managed=False):
    launch = (f"/usr/bin/python3 {LIBEXEC / 'vm-lifecycle.py'} launch {name}" if managed else
              f"/usr/bin/python3 {LIBEXEC / 'vmnook-console.py'} serve --vm {name} "
              f"--socket /run/firecracker-{name}/console.sock -- {BINARY} "
              f"--api-sock /run/firecracker-{name}/api.sock --config-file {destination}/firecracker.json")
    return f'''[Unit]
Description={name} Firecracker VM
Requires=firecracker-network-{name}.service
After=firecracker-network-{name}.service

[Service]
Type=simple
WorkingDirectory={destination}
RuntimeDirectory=firecracker-{name}
RuntimeDirectoryMode=0700
MemoryMax=1280M
CPUQuota=100%
TasksMax=64
DeviceAllow=/dev/kvm rw
DeviceAllow=/dev/net/tun rw
DevicePolicy=closed
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/srv/ssd/vms/{name} /run/firecracker-{name}
NoNewPrivileges=true
ProtectKernelTunables=true
ProtectKernelLogs=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
TimeoutStopSec=15
ExecStartPre=/usr/bin/python3 {LIBEXEC / "check-vm-permissions.py"} {name}
ExecStart={launch}
ExecStopPost=-/usr/bin/systemd-run --no-block --collect --property=TimeoutStartSec=infinity /usr/bin/python3 {LIBEXEC / "vm-disk-backup.py"} snapshot --stop-post {name} /srv/ssd/backups
Restart=no
StandardInput=null
StandardOutput=journal
StandardError=journal
'''


def provision(name, slot, template, vm_class="member", *, guest_password=True):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,19}", name) or name in ("root", "ubuntu"):
        raise ValueError("Use a new lowercase name, at most 20 letters, digits or hyphens")
    if vm_class not in ("member", "test", "service"):
        raise ValueError("Invalid VM class")
    addresses = addressing(slot) if slot is not None else {}
    template = template.resolve(strict=True)
    kernel = template.parent / "vmlinux"
    if not template.is_file() or not kernel.is_file():
        raise ValueError("Template image and vmlinux must be regular files in the same directory")
    manifest = json.loads((template.parent / "template.json").read_text())
    if manifest["disk_size_bytes"] != 4 * 1024**3:
        raise ValueError("Expected a 4 GiB template")
    if not 0 < manifest["sparse_copy_bytes"] <= manifest["disk_size_bytes"]:
        raise ValueError("Invalid template storage metadata")
    if not BINARY.is_file():
        raise ValueError("Install firecracker-gicv2-test first")
    scripts_dir = Path(__file__).resolve().parent
    for file in ("install-harness-web.sh", "harness-web@.service",
                 "start-harness-web.sh", "check-harness-activity.py", "vm-disk-backup.py"):
        if not (scripts_dir / file).is_file():
            raise ValueError(f"Missing Harness service file: {file}")
    for command in ("mount", "umount", "chroot", "tune2fs", "ip", "iptables", "ip6tables", "systemctl"):
        if not shutil.which(command):
            raise ValueError(f"Missing host command: {command}")
    uplink = uplink_interface() if addresses else None

    VMS.mkdir(mode=0o700, exist_ok=True)
    destination = VMS / name
    service_name = f"firecracker-{name}.service"
    network_name = f"firecracker-network-{name}.service"

    def require_available_name():
        for path in (destination, UNITS / service_name, UNITS / network_name):
            if path.exists():
                raise ValueError(f"Already exists: {path}")

    with (VMS / ".creation.lock").open("a") as creation, (VMS / ".provision.lock").open("a") as lock:
        # Serialize disk builds to preserve the free-space reserve. Building an
        # unassigned guest does not need to hold the network ownership lock.
        fcntl.flock(creation, fcntl.LOCK_EX)
        fcntl.flock(lock, fcntl.LOCK_EX)
        require_available_name()
        if addresses:
            for metadata in VMS.glob("*/vm.json"):
                if json.loads(metadata.read_text()).get("slot") == slot:
                    raise ValueError(f"Slot {slot} already belongs to {metadata.parent.name}")
            if subprocess.run(["ip", "link", "show", addresses["tap"]], capture_output=True).returncode == 0:
                raise ValueError(f"Interface already exists: {addresses['tap']}")
        else:
            fcntl.flock(lock, fcntl.LOCK_UN)
        needed = manifest["sparse_copy_bytes"] + 64 * 1024**2 + 2 * 1024**3
        if shutil.disk_usage(VMS).free < needed:
            raise ValueError("Insufficient space for the copy and 2 GiB reserve")

        password = None
        if guest_password:
            password = getpass.getpass(f"Password for {name} inside the new VM: ")
            confirmation = getpass.getpass("Repeat password: ")
            if not password or password != confirmation or any(c in password for c in "\n\r\x00"):
                raise ValueError("Passwords must match and contain no line breaks")
            del confirmation

        staging = Path(tempfile.mkdtemp(prefix=f".creating-{name}-", dir=VMS))
        print(f"Preparing disk in {staging}", flush=True)
        disk = staging / "rootfs.ext4"
        unpack_disk(template, disk, manifest["disk_size_bytes"])
        disk.chmod(0o600)
        run("tune2fs", "-U", "random", str(disk))
        mount = staging / "mount"
        mount.mkdir(mode=0o700)
        run("mount", "-o", "loop", str(disk), str(mount))
        try:
            # /dev inside the image is empty until the guest boots; ssh-keygen needs /dev/null.
            devnull = mount / "dev/null"
            if not devnull.exists():
                os.mknod(devnull, stat.S_IFCHR | 0o666, os.makedev(1, 3))
                devnull.chmod(0o666)
            run("chroot", str(mount), "useradd", "-m", "-s", "/bin/bash", name)
            if password is not None:
                run("chroot", str(mount), "chpasswd", input=f"{name}:{password}\n", text=True,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                del password
            (mount / "etc/hostname").write_text(f"fc-{name}\n")
            with (mount / "etc/hosts").open("a") as hosts:
                hosts.write(f"127.0.1.1 fc-{name}\n")
            if addresses:
                configure_share(mount, addresses["gateway"], vm_class, name)
            run("chroot", str(mount), "ssh-keygen", "-A")
            run("bash", str(scripts_dir / "install-harness-web.sh"), str(mount), name)
            install_profile_seed(mount, name)
            if not guest_password:
                run("chroot", str(mount), "passwd", "-l", name)
        finally:
            run("umount", str(mount))

        configuration = {
            "boot-source": {
                "kernel_image_path": str(kernel),
                # net.ifnames=0 — guarantee eth0; nfs.* — NFSv4 without an idmap domain.
                "boot_args": ("keep_bootcon console=ttyS0 reboot=k panic=1 ipv6.disable=1 "
                              "net.ifnames=0 nfs.nfs4_disable_idmapping=Y"),
            },
            "drives": [{"drive_id": "rootfs", "path_on_host": str(destination / "rootfs.ext4"),
                        "is_root_device": True, "is_read_only": False}],
            "machine-config": {"vcpu_count": 1, "mem_size_mib": 1024},
            "network-interfaces": ([{"iface_id": "net1", "host_dev_name": addresses["tap"],
                                     "guest_mac": addresses["mac"]}] if addresses else []),
        }
        (staging / "firecracker.json").write_text(json.dumps(configuration, indent=2) + "\n")
        metadata = vm_metadata(name, slot, addresses, vm_class)
        if slot is None:
            metadata["assignment_generation"] = None
        (staging / "vm.json").write_text(json.dumps(metadata, indent=2) + "\n")
        network = staging / "network.sh"
        network.write_text(network_script(name, addresses, uplink, vm_class) if addresses else "#!/bin/sh\nexit 1\n")
        network.chmod(0o700)
        if not addresses:
            fcntl.flock(lock, fcntl.LOCK_EX)
            require_available_name()
        staging.rename(destination)

        network_unit = f'''[Unit]
Description=Network for {name} Firecracker VM
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart={destination}/network.sh
RemainAfterExit=yes
'''
        install_backup_tool(scripts_dir / "vm-disk-backup.py")
        if slot is None:
            network_unit = network_unit.replace(f"ExecStart={destination}/network.sh",
                                                f"ExecStart=/usr/bin/python3 {LIBEXEC / 'vm-lifecycle.py'} network {name}")
        vm_unit = vm_service_unit(name, destination, managed=slot is None)
        for filename, content in ((network_name, network_unit), (service_name, vm_unit)):
            with (UNITS / filename).open("x") as unit:
                unit.write(content)
            (UNITS / filename).chmod(0o644)
        run("systemctl", "daemon-reload")
        if addresses:
            print(f"Created {name}, address {addresses['guest']}, service {service_name}")
            print("The VM is stopped and not enabled. Start it explicitly with systemctl.")
        else:
            print(f"Created {name} with no network slot assigned.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("slot", type=int, choices=AVAILABLE_SLOTS)
    parser.add_argument("template", type=Path)
    parser.add_argument("--class", dest="vm_class", choices=("member", "test", "service"), default="member")
    arguments = parser.parse_args()
    if os.geteuid() != 0 or platform.system() != "Linux" or platform.machine() != "aarch64":
        raise SystemExit("Run through sudo on the ARM64 Raspberry Pi host")
    os.umask(0o077)
    provision(arguments.name, arguments.slot, arguments.template, arguments.vm_class)
