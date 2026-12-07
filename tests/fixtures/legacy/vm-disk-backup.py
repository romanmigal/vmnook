#!/usr/bin/env python3
"""Create, restore, and copy immutable generations of stopped VM directories."""

import argparse
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
from importlib import import_module
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile


VMS = Path("/srv/ssd/vms")
UNITS = Path("/etc/systemd/system")
LIBEXEC = Path("/usr/local/libexec")
GENERATION = re.compile(r"\d{8}T\d{6}Z-\d{6}")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
CHUNK_SIZE = 16 * 1024 * 1024
RETENTION = 7
DEFAULT_INTERVAL_HOURS = 24
NETWORK_FILESYSTEMS = {"nfs", "nfs4", "cifs", "smb3", "sshfs", "fuse.sshfs", "ceph", "glusterfs"}
VM_FILES = ("vm.json", "firecracker.json", "network.sh")
COPY_ORIGINS = {"manual", "timer", "test"}


class CopyFailure(RuntimeError):
    def __init__(self, generation, cause):
        super().__init__(f"{generation}: {cause}")
        self.generation = generation


def sync_file(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def file_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def generations(root):
    if not root.is_dir():
        return []
    return sorted(path for path in root.iterdir()
                  if GENERATION.fullmatch(path.name) and not path.is_symlink() and path.is_dir())


def generation_time(name):
    return datetime.strptime(name, "%Y%m%dT%H%M%SZ-%f").replace(tzinfo=timezone.utc)


def same_filesystem(left, right):
    return left.stat().st_dev == right.stat().st_dev


def validate_vm(vm):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,19}", vm):
        raise ValueError(f"Invalid VM name: {vm!r}")


def unit_state(vm):
    unit = f"firecracker-{vm}.service"
    result = subprocess.run(
        ["systemctl", "show", "--property=LoadState", "--property=ActiveState",
         "--property=SubState", "--property=MainPID", unit],
        text=True, capture_output=True, check=True,
    )
    values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if not {"LoadState", "ActiveState", "SubState", "MainPID"}.issubset(values):
        raise RuntimeError(f"Could not inspect {unit} state")
    return {"load": values["LoadState"], "active": values["ActiveState"],
            "sub": values["SubState"], "pid": values["MainPID"]}


def stopped(vm, stop_post=False):
    state = unit_state(vm)
    if state["load"] != "loaded" or state["pid"] != "0":
        raise RuntimeError(f"firecracker-{vm}.service must be loaded and have no MainPID")
    if state["active"] == "inactive":
        return
    if stop_post and state["active"] == "deactivating" and state["sub"] == "stop-post":
        return
    raise RuntimeError(
        f"firecracker-{vm}.service is not stopped (state: {state['active']}/{state['sub']})"
    )


def clean_incomplete(root):
    for path in root.glob(".incomplete-*"):
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)


def metadata_sources(vm, staging):
    vm_root = VMS / vm
    source = staging / ".metadata-source"
    files = []

    def add(path, relative):
        if not path.is_file() or path.is_symlink():
            raise FileNotFoundError(path)
        target = source / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
        os.utime(target, (0, 0))
        files.append(relative.as_posix())

    for filename in VM_FILES:
        add(vm_root / filename, PurePosixPath("vm") / filename)
    vm_meta = json.loads((source / "vm/vm.json").read_text())
    if not isinstance(vm_meta, dict) or vm_meta.get("name") != vm:
        raise ValueError(f"Mismatched VM metadata for {vm}")
    if vm_meta.get("slot_transaction"):
        raise RuntimeError(f"{vm}: network slot change in progress; retry backup after reconciliation")

    # A restore cold-boots from the disk and starts the lifecycle controller cleanly.
    registry = source / "vm/.lifecycle/registry.json"
    registry.parent.mkdir(parents=True, exist_ok=True)
    registry.write_text('{"phase":"stopped"}\n')
    registry.chmod(0o600)
    os.utime(registry, (0, 0))
    files.append("vm/.lifecycle/registry.json")

    for unit in (f"firecracker-{vm}.service", f"firecracker-network-{vm}.service"):
        add(UNITS / unit, PurePosixPath("systemd") / unit)
        dropins = UNITS / f"{unit}.d"
        if dropins.exists():
            for dropin in sorted(dropins.glob("*.conf")):
                add(dropin, PurePosixPath("systemd") / dropins.name / dropin.name)
    return source, sorted(files)


def snapshot(vm, destination, *, stop_post=False, interval_hours=DEFAULT_INTERVAL_HOURS, name=None, pin=False):
    try:
        return _snapshot(vm, destination, stop_post=stop_post, interval_hours=interval_hours, name=name, pin=pin)
    except Exception:
        if stop_post:
            try:
                import_module("vmnook-audit").emit(
                    "backup.generation_changed", vm, "system", "failed", "snapshot_failed", mode="stop-post")
            except Exception as error:
                print(f"warning {vm}: backup audit failed: {error}", file=sys.stderr, flush=True)
        raise


def _snapshot(vm, destination, *, stop_post=False, interval_hours=DEFAULT_INTERVAL_HOURS, name=None, pin=False):
    if type(pin) is not bool:
        raise ValueError(f"Invalid pin value: {pin!r}")
    if name is not None and (not isinstance(name, str) or not LABEL.fullmatch(name)):
        raise ValueError(f"Invalid backup name: {name!r}")
    if type(interval_hours) is not int or interval_hours < 0:
        raise ValueError(f"Invalid snapshot interval: {interval_hours!r}")
    validate_vm(vm)
    destination = destination.resolve()
    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination.chmod(0o700)
    root = destination / vm
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root.chmod(0o700)
    lock_path = root / ".lock"
    with lock_path.open("a") as lock:
        lock_path.chmod(0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        stopped(vm, stop_post=stop_post)
        clean_incomplete(root)
        # The stop hook fires on every suspend and poweroff; keep at most one
        # generation per interval so short suspend cycles do not churn the store.
        # A manual snapshot (no --stop-post) always commits.
        if stop_post and interval_hours > 0:
            existing = generations(root)
            if existing and datetime.now(timezone.utc) - generation_time(existing[-1].name) < timedelta(hours=interval_hours):
                return None
        previous = generations(root)
        staging = Path(tempfile.mkdtemp(prefix=".incomplete-", dir=root))
        try:
            source = VMS / vm / "rootfs.ext4"
            if not source.is_file() or source.is_symlink() or source.stat().st_size == 0:
                raise FileNotFoundError(source)
            before = source.stat()
            source_fingerprints = {
                relative: ((VMS / vm / relative.removeprefix("vm/")).stat().st_dev,
                           (VMS / vm / relative.removeprefix("vm/")).stat().st_ino,
                           (VMS / vm / relative.removeprefix("vm/")).stat().st_mtime_ns,
                           (VMS / vm / relative.removeprefix("vm/")).stat().st_ctime_ns)
                for relative in VM_FILES
            }
            metadata, metadata_files = metadata_sources(vm, staging)
            chunks = staging / "chunks"
            chunks.mkdir()
            linkdest = staging / ".link-dest"
            linkdest.mkdir()
            if previous:
                for prior in (previous[-1] / "chunks").iterdir():
                    os.link(prior, linkdest / prior.name)
            checksums = []
            seen = set()
            with source.open("rb") as image:
                while data := image.read(CHUNK_SIZE):
                    if not any(data):
                        checksums.append(None)
                        continue
                    digest = hashlib.sha256(data).hexdigest()
                    checksums.append(digest)
                    if digest not in seen:
                        seen.add(digest)
                        temporary = staging / digest
                        temporary.write_bytes(data)
                        os.utime(temporary, (0, 0))
                        command = ["rsync", "-aS", "--checksum", f"--link-dest={linkdest}",
                                   str(temporary), f"{chunks}/"]
                        subprocess.run(command, check=True)
                        sync_file(chunks / digest)
                        if not (linkdest / digest).exists():
                            os.link(chunks / digest, linkdest / digest)
                        temporary.unlink()

            current = source.stat()
            fingerprint = lambda item: (item.st_dev, item.st_ino, item.st_size,
                                        item.st_mtime_ns, item.st_ctime_ns)
            stopped(vm, stop_post=stop_post)
            if fingerprint(before) != fingerprint(current):
                raise RuntimeError("VM disk changed during snapshot; incomplete generation discarded")
            for relative, original in source_fingerprints.items():
                path = VMS / vm / relative.removeprefix("vm/")
                item = path.stat()
                if (item.st_dev, item.st_ino, item.st_mtime_ns, item.st_ctime_ns) != original:
                    raise RuntimeError(f"VM metadata changed during snapshot: {path}")

            target_metadata = staging / "metadata"
            target_metadata.mkdir()
            command = ["rsync", "-aHS", "--checksum"]
            if previous:
                command += [f"--link-dest={previous[-1] / 'metadata'}"]
            command += [f"--link-dest={target_metadata}", f"{metadata}/", f"{target_metadata}/"]
            subprocess.run(command, check=True)
            shutil.rmtree(metadata)
            metadata_manifest = {
                relative: {"sha256": file_hash(target_metadata / relative),
                           "mode": stat.S_IMODE((target_metadata / relative).stat().st_mode)}
                for relative in metadata_files
            }
            shutil.rmtree(linkdest)
            manifest = {"schema": 2, "size": before.st_size, "chunk_size": CHUNK_SIZE,
                        "chunks": checksums, "metadata": metadata_manifest}
            if name is not None:
                manifest["name"] = name
            if pin:
                manifest["pin"] = True
            manifest_path = staging / "manifest.json"
            with manifest_path.open("w") as output:
                json.dump(manifest, output, sort_keys=True)
                output.flush()
                os.fsync(output.fileno())
            for path in (staging / "chunks").iterdir():
                sync_file(path)
            for path in target_metadata.rglob("*"):
                if path.is_file():
                    sync_file(path)
            sync_directory(target_metadata)
            sync_directory(staging / "chunks")
            sync_directory(staging)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-%f")
            final = root / stamp
            staging.rename(final)
            sync_directory(root)
            unpinned = []
            for generation in generations(root):
                try:
                    if not generation.is_symlink() and validate_manifest(generation).get("pin") is not True:
                        unpinned.append(generation)
                except ValueError:
                    continue
            for old in unpinned[:-RETENTION]:
                shutil.rmtree(old)
            if stop_post:
                try:
                    audit = import_module("vmnook-audit")
                    audit.emit("backup.generation_changed", vm, "system", "ok",
                               action="create", store="local", generation=final.name, mode="stop-post")
                except Exception as error:
                    print(f"warning {vm}: backup audit failed: {error}", file=sys.stderr, flush=True)
            return final
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise


def validate_manifest(source):
    manifest_path = source / "manifest.json"
    if manifest_path.is_symlink():
        raise ValueError(f"Invalid backup manifest: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text())
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"Invalid backup manifest: {source / 'manifest.json'}") from error
    if not isinstance(manifest, dict):
        raise ValueError(f"Invalid backup manifest: {source / 'manifest.json'}")
    if "pin" in manifest and type(manifest["pin"]) is not bool:
        raise ValueError(f"Invalid backup manifest: {source / 'manifest.json'}")
    if "name" in manifest and (not isinstance(manifest["name"], str)
                               or not LABEL.fullmatch(manifest["name"])):
        raise ValueError(f"Invalid backup manifest: {source / 'manifest.json'}")
    size, chunk_size, chunks, metadata = (manifest.get(key) for key in
                                          ("size", "chunk_size", "chunks", "metadata"))
    if (manifest.get("schema") != 2 or type(size) is not int or size <= 0
            or type(chunk_size) is not int or chunk_size <= 0
            or not isinstance(chunks, list) or not chunks
            or len(chunks) != (size + chunk_size - 1) // chunk_size
            or not isinstance(metadata, dict)):
        raise ValueError(f"Invalid backup manifest: {source / 'manifest.json'}")
    for digest in chunks:
        if digest is not None and (not isinstance(digest, str)
                                   or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ValueError(f"Invalid backup manifest: {source / 'manifest.json'}")
    required = {*(f"vm/{name}" for name in VM_FILES),
                "vm/.lifecycle/registry.json",
                f"systemd/firecracker-{source.parent.name}.service",
                f"systemd/firecracker-network-{source.parent.name}.service"}
    if not required.issubset(metadata):
        raise ValueError(f"Backup is missing VM configuration: {source / 'manifest.json'}")
    for relative, entry in metadata.items():
        if not isinstance(relative, str):
            raise ValueError(f"Invalid metadata path in backup manifest: {relative!r}")
        path = PurePosixPath(relative)
        if path.is_absolute() or ".." in path.parts or not path.parts:
            raise ValueError(f"Invalid metadata path in backup manifest: {relative}")
        if (not isinstance(entry, dict) or type(entry.get("mode")) is not int
                or not isinstance(entry.get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])):
            raise ValueError(f"Invalid metadata entry in backup manifest: {relative}")
    return manifest


def set_pin(vm, generation, store, pinned):
    validate_vm(vm)
    if not isinstance(generation, str) or not GENERATION.fullmatch(generation):
        raise ValueError(f"Invalid backup generation: {generation!r}")
    if type(pinned) is not bool:
        raise ValueError(f"Invalid pin value: {pinned!r}")
    root = Path(store) / vm
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"Invalid backup store: {root}")
    with (root / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        source = root / generation
        manifest_path = source / "manifest.json"
        if source.is_symlink() or not source.is_dir() or manifest_path.is_symlink():
            raise ValueError(f"Invalid backup generation: {source}")
        manifest = validate_manifest(source)
        if manifest.get("pin", False) is pinned:
            return False
        manifest["pin"] = pinned
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", dir=source, delete=False) as output:
                temporary = Path(output.name)
                json.dump(manifest, output, sort_keys=True)
                output.flush()
                os.fsync(output.fileno())
            temporary.replace(manifest_path)
            sync_directory(source)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        return True


def copy_origin(generation):
    path = generation / "copy.json"
    try:
        if path.is_symlink():
            return None
        data = json.loads(path.read_text())
        if (not isinstance(data, dict) or type(data.get("schema")) is not int
                or data["schema"] != 1 or data.get("origin") not in COPY_ORIGINS):
            return None
        if not isinstance(data.get("at"), str) or "T" not in data["at"]:
            return None
        datetime.fromisoformat(data["at"])
        return data["origin"]
    except (OSError, ValueError, TypeError, KeyError):
        return None


def list_generations(vm, store):
    validate_vm(vm)
    result = []
    for path in generations(store / vm):
        try:
            manifest = validate_manifest(path)
            timestamp = generation_time(path.name)
        except ValueError:
            continue
        result.append({"id": path.name, "time": timestamp, "name": manifest.get("name"),
                       "pin": bool(manifest.get("pin", False)), "origin": copy_origin(path)})
    return result


def resolve_generation(vm, store, name):
    validate_vm(vm)
    if not isinstance(name, str) or not LABEL.fullmatch(name):
        raise ValueError(f"Invalid backup name: {name!r}")
    root = Path(store) / vm
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"Invalid backup store: {root}")
    matches = [item['id'] for item in list_generations(vm, Path(store)) if item['name'] == name]
    if not matches:
        raise ValueError(f"No backup generation named {name!r}")
    if len(matches) > 1:
        raise ValueError(f"Multiple generations named {name!r}: {', '.join(matches)}; pass an ID")
    return (root / matches[0]).resolve()


def write_sparse(output, data):
    block = b"\0" * 4096
    position = 0
    while position < len(data):
        zero = data.find(block, position)
        if zero < 0:
            output.write(data[position:])
            return
        output.write(data[position:zero])
        end = zero
        while data[end:end + len(block)] == block:
            end += len(block)
        output.seek(end - zero, os.SEEK_CUR)
        position = end


def restored_unit_writes(source, manifest, destination, vm, units_root=None):
    units_root = units_root or UNITS
    writes = []
    conflicts = []
    metadata_root = (source / "metadata").resolve()
    for relative, entry in manifest["metadata"].items():
        if not relative.startswith("systemd/"):
            continue
        rel = PurePosixPath(relative).relative_to("systemd")
        target = units_root / Path(*rel.parts)
        bundled = source / "metadata" / relative
        if (bundled.is_symlink() or not bundled.resolve().is_relative_to(metadata_root)
                or not bundled.is_file() or file_hash(bundled) != entry["sha256"]):
            raise RuntimeError(f"Backup metadata checksum mismatch: {relative}")
        content = bundled.read_text()
        content = content.replace(str(VMS / vm), str(destination))
        if target.exists():
            if target.read_text() != content:
                conflicts.append(str(target))
            continue
        writes.append((target, content, entry["mode"]))
    if conflicts:
        raise RuntimeError(f"Systemd unit conflicts with existing file: {', '.join(conflicts)}")
    return writes


def install_restored_units(writes):
    for target, content, mode in writes:
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        with tempfile.NamedTemporaryFile(mode="w", dir=target.parent, delete=False) as output:
            temporary = Path(output.name)
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        temporary.chmod(mode)
        temporary.replace(target)
        sync_directory(target.parent)
    if writes:
        subprocess.run(["systemctl", "daemon-reload"], check=True)


def publish_restored_vm(staging, destination, metadata):
    if destination.parent != VMS.resolve():
        staging.rename(destination)
        return
    with (destination.parent / ".provision.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        slot = metadata.get("slot")
        if slot is not None:
            for path in destination.parent.glob("*/vm.json"):
                if not re.fullmatch(r"[a-z][a-z0-9-]{0,19}", path.parent.name):
                    continue
                if json.loads(path.read_text()).get("slot") == slot:
                    raise RuntimeError(f"Network slot {slot} is already reserved by {path.parent.name}; "
                                       "release it before restoring this legacy VM")
        if destination.exists() or destination.is_symlink():
            raise FileExistsError(f"Restore destination already exists: {destination}")
        staging.rename(destination)


def restore(vm, generation, destination, backup_root, units_root=None, scratch=False):
    validate_vm(vm)
    if not GENERATION.fullmatch(generation):
        raise ValueError(f"Invalid backup generation: {generation}")
    backup_root = backup_root.resolve()
    root = backup_root / vm
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"Invalid backup store: {root}")
    source = root / generation
    if source.is_symlink() or not source.is_dir() or (source / "manifest.json").is_symlink():
        raise ValueError(f"Invalid backup generation: {source}")
    if destination.name != vm:
        raise ValueError(f"Restore directory must be named {vm}")
    if destination.is_symlink():
        raise FileExistsError(f"Restore destination already exists: {destination}")
    destination = destination.resolve()
    if destination.name != vm:
        raise ValueError(f"Restore directory must be named {vm}")
    if (not scratch and (units_root or UNITS).resolve() == Path("/etc/systemd/system").resolve()
            and destination.parent != VMS.resolve()):
        raise ValueError("Restore outside the VM inventory is refused; restore into /srv/ssd/vms/<vm> or use --scratch")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f"Restore destination already exists: {destination}")
    if not scratch:
        current_unit = unit_state(vm)
        if current_unit["load"] == "loaded":
            stopped(vm)
        elif current_unit["load"] != "not-found":
            raise RuntimeError(f"Cannot safely restore while firecracker-{vm}.service is {current_unit['load']}")
    manifest = validate_manifest(source)
    unit_writes = restored_unit_writes(source, manifest, destination, vm,
                                       destination / "units" if scratch else units_root)
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{vm}.restore-", dir=destination.parent))
    published = False
    try:
        if scratch:
            for target, content, mode in unit_writes:
                target = staging / target.relative_to(destination)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content)
                target.chmod(mode)
        disk = staging / "rootfs.ext4"
        with disk.open("wb") as output:
            for index, digest in enumerate(manifest["chunks"]):
                length = min(manifest["chunk_size"], manifest["size"] - index * manifest["chunk_size"])
                if digest is None:
                    output.seek(length, os.SEEK_CUR)
                    continue
                chunk = source / "chunks" / digest
                if chunk.is_symlink():
                    raise ValueError(f"Invalid backup generation: {chunk}")
                if not chunk.is_file() or chunk.stat().st_size != length:
                    raise RuntimeError(f"Missing or incomplete backup chunk: {chunk}")
                data = chunk.read_bytes()
                if hashlib.sha256(data).hexdigest() != digest:
                    raise RuntimeError(f"Backup chunk checksum mismatch: {chunk}")
                write_sparse(output, data)
            output.truncate(manifest["size"])
            output.flush()
            os.fsync(output.fileno())
        disk.chmod(0o600)

        for relative, entry in manifest["metadata"].items():
            if relative.startswith("systemd/"):
                continue
            bundled = source / "metadata" / relative
            metadata_root = (source / "metadata").resolve()
            if (bundled.is_symlink() or not bundled.resolve().is_relative_to(metadata_root)
                    or not bundled.is_file() or file_hash(bundled) != entry["sha256"]):
                raise RuntimeError(f"Backup metadata checksum mismatch: {relative}")
            restored = staging / Path(*PurePosixPath(relative).relative_to("vm").parts)
            restored.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.copyfile(bundled, restored)
            restored.chmod(entry["mode"])
        metadata = json.loads((staging / "vm.json").read_text())
        if not isinstance(metadata, dict) or metadata.get("name") != vm:
            raise ValueError("Backup VM metadata does not match the requested VM")
        config_path = staging / "firecracker.json"
        config = json.loads(config_path.read_text())
        if "assignment_generation" in metadata:
            egress = metadata.get("egress", [])
            if not isinstance(egress, list):
                raise ValueError("Invalid backup VM metadata: egress must be a list")
            share = {"type": "nfs", "destination": metadata.get("gateway"), "port": 2049,
                     "reason": "Shared folder"}
            for key in ("tap", "guest", "gateway", "mac", "slot_transaction"):
                metadata.pop(key, None)
            metadata.update(slot=None, assignment_generation=None,
                            egress=[entry for entry in egress if entry != share])
            meta_path = staging / "vm.json"
            meta_path.write_text(json.dumps(metadata, indent=2) + "\n")
            sync_file(meta_path)
            config["network-interfaces"] = []
            network_path = staging / "network.sh"
            network_path.write_text("#!/bin/sh\nexit 1\n")
            sync_file(network_path)
        drives = config.get("drives")
        if not isinstance(drives, list):
            raise ValueError("Backup Firecracker configuration has no drives")
        root_drive = next((drive for drive in drives if drive.get("drive_id") == "rootfs"), None)
        if root_drive is None:
            raise ValueError("Backup Firecracker configuration has no rootfs drive")
        root_drive["path_on_host"] = str(destination / "rootfs.ext4")
        config_path.write_text(json.dumps(config, indent=2) + "\n")
        (staging / ".lifecycle").chmod(0o700)
        sync_file(config_path)
        sync_directory(staging / ".lifecycle")
        sync_directory(staging)
        publish_restored_vm(staging, destination, metadata)
        published = True
        sync_directory(destination.parent)
        if not scratch:
            install_restored_units(unit_writes)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        if published:
            shutil.rmtree(destination, ignore_errors=True)
        raise
    return destination


def mount_info(path, *, mountpoint=False):
    result = subprocess.run(
        ["findmnt", "--mountpoint" if mountpoint else "--target", str(path),
         "--json", "--output", "FSTYPE,TARGET,SOURCE"],
        text=True, capture_output=True, check=False,
    )
    try:
        mounts = json.loads(result.stdout)["filesystems"]
        if result.returncode or not mounts:
            raise ValueError()
        if len(mounts) > 1:
            mounts = [mount for mount in mounts if mount.get("fstype") != "autofs"]
        if len(mounts) != 1:
            raise ValueError()
        return mounts[0]
    except (ValueError, KeyError, TypeError):
        raise RuntimeError(f"Could not inspect active mount for {path}")


def block_devices(source):
    match = re.fullmatch(r"(/dev/[^\[\]]+)(?:\[[^\[\]]*\])?", source) if isinstance(source, str) else None
    if not match:
        raise RuntimeError(f"Cannot identify block device for mount: {source}")
    source = match.group(1)
    result = subprocess.run(["lsblk", "--inverse", "--noheadings", "--paths", "--raw",
                             "--output", "NAME,TYPE", source],
                            text=True, capture_output=True, check=False)
    if result.returncode:
        raise RuntimeError(f"Cannot identify parent disk for {source}")
    rows = [line.split() for line in result.stdout.splitlines()]
    if any(len(row) != 2 for row in rows):
        raise RuntimeError(f"Cannot identify parent disk for {source}")
    devices = {os.path.realpath(name) for name, kind in rows if kind in ("disk", "loop")}
    if len(devices) != 1:
        raise RuntimeError(f"Cannot identify a single parent disk for {source}")
    return devices


def external_mount(path, backup_root):
    try:
        mount = mount_info(path, mountpoint=True)
    except RuntimeError:
        raise RuntimeError(f"Copy destination must be an active mountpoint: {path}")
    if Path(mount.get("target", "")).resolve() != path:
        raise RuntimeError(f"Copy destination must be an active mountpoint: {path}")
    if mount.get("fstype") in NETWORK_FILESYSTEMS:
        return
    external = block_devices(mount.get("source"))
    for protected in (backup_root, Path("/srv/ssd"), Path("/")):
        if external & block_devices(mount_info(protected).get("source")):
            raise RuntimeError(f"Copy destination shares a physical device with {protected}")


def open_copy_lock(path, strict=True):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or (strict and
                (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600))):
            raise RuntimeError(f"Unsafe backup lock: {path}")
        if not strict:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        return os.fdopen(fd, "r+")
    except BaseException:
        os.close(fd)
        raise


def copy_generations(vm, backup_root, external_root, on_copied=None, origin="manual"):
    if origin not in COPY_ORIGINS:
        raise ValueError(f"Invalid copy origin: {origin!r}")
    validate_vm(vm)
    backup_root = backup_root.resolve()
    external_root = external_root.resolve()
    external_mount(external_root, backup_root)
    source_root = backup_root / vm
    if not generations(source_root):
        raise FileNotFoundError(f"No backup generations for {vm} in {source_root}")
    if same_filesystem(source_root, external_root):
        raise RuntimeError("External copy destination must be on a different filesystem")
    target_root = external_root / vm
    if target_root.is_symlink():
        raise RuntimeError(f"Unsafe backup destination: {target_root}")
    target_root.mkdir(mode=0o700, exist_ok=True)
    if target_root.is_symlink() or target_root.resolve().parent != external_root:
        raise RuntimeError(f"Unsafe backup destination: {target_root}")
    target_root.chmod(0o700)
    lock_path = target_root / ".lock"
    with open_copy_lock(source_root / ".lock") as source_lock, open_copy_lock(lock_path, strict=False) as lock:
        fcntl.flock(source_lock, fcntl.LOCK_EX)
        fcntl.flock(lock, fcntl.LOCK_EX)
        clean_incomplete(target_root)
        return _copy_generations(source_root, target_root, on_copied=on_copied, origin=origin)


def _copy_generations(source_root, target_root, on_copied=None, origin="manual"):
    if origin not in COPY_ORIGINS:
        raise ValueError(f"Invalid copy origin: {origin!r}")
    target_generations = generations(target_root)
    previous = target_generations[-1] if target_generations else None
    copied = []
    for generation in generations(source_root):
        final = target_root / generation.name
        if final.exists() or final.is_symlink():
            if final.is_dir() and not final.is_symlink():
                previous = final
            continue
        staging = Path(tempfile.mkdtemp(prefix=".incomplete-", dir=target_root))
        try:
            command = ["rsync", "-aHS", "--checksum"]
            if previous:
                command += [f"--link-dest={previous}"]
            command += [f"{generation}/", f"{staging}/"]
            try:
                subprocess.run(command, check=True)
            except subprocess.CalledProcessError as error:
                raise CopyFailure(generation.name, error) from error
            try:
                validate_manifest(staging)
            except ValueError as error:
                raise CopyFailure(generation.name, error) from error
            for path in staging.rglob("*"):
                if path.is_file():
                    sync_file(path)
            with tempfile.NamedTemporaryFile(mode="w", dir=staging, delete=False) as output:
                json.dump({"schema": 1, "at": datetime.now(timezone.utc).isoformat(),
                           "origin": origin}, output)
                output.flush()
                os.fsync(output.fileno())
            Path(output.name).replace(staging / "copy.json")
            sync_directory(staging)
            staging.rename(final)
            sync_directory(target_root)
            copied.append(final)
            if on_copied is not None:
                on_copied(final)
            previous = final
        except BaseException as error:
            shutil.rmtree(staging, ignore_errors=True)
            if isinstance(error, CopyFailure):
                raise
            if isinstance(error, (OSError, ValueError, subprocess.SubprocessError, RuntimeError)):
                raise CopyFailure(generation.name, error) from error
            raise
    return copied


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("snapshot", help="snapshot a stopped VM")
    create.add_argument("vm")
    create.add_argument("destination", type=Path)
    create.add_argument("--stop-post", action="store_true",
                        help="allow systemd's ExecStopPost state after MainPID exits")
    create.add_argument("--interval-hours", type=int, default=DEFAULT_INTERVAL_HOURS,
                        help="with --stop-post: minimum age of the newest generation "
                             "before a new one is committed (default: %(default)s; 0 disables)")
    recover = commands.add_parser("restore", help="recreate a VM directory from a generation")
    recover.add_argument("vm")
    recover.add_argument("generation")
    recover.add_argument("destination", type=Path)
    recover.add_argument("--store", type=Path, required=True)
    recover.add_argument("--units-dir", type=Path, default=UNITS,
                         help="systemd unit directory (default: %(default)s)")
    replicate = commands.add_parser("copy", help="copy generations to mounted external storage")
    replicate.add_argument("vm")
    replicate.add_argument("destination", type=Path, help="external storage mountpoint")
    replicate.add_argument("--store", type=Path, required=True)
    replicate.add_argument("--origin", choices=sorted(COPY_ORIGINS), default="manual")
    replicate.add_argument("--audit-actor", choices=("system", "operator"), default=None)
    args = parser.parse_args()
    try:
        if args.command == "snapshot":
            final = snapshot(args.vm, args.destination, stop_post=args.stop_post,
                            interval_hours=args.interval_hours)
            if final is None:
                print(f"skip: {args.vm} newest generation is younger than {args.interval_hours}h")
            else:
                print(final)
        elif args.command == "restore":
            print(restore(args.vm, args.generation, args.destination, args.store,
                          units_root=args.units_dir))
        else:
            def report(path):
                import_module("vmnook-audit").emit(
                    "backup.generation_changed", args.vm, args.audit_actor, "ok",
                    action="copy", store="external", generation=path.name, origin=args.origin)
            try:
                paths = copy_generations(args.vm, args.store, args.destination, origin=args.origin,
                                         on_copied=report if args.audit_actor else None)
            except Exception as error:
                if args.audit_actor:
                    detail = {"action": "copy", "store": "external"}
                    if isinstance(error, CopyFailure):
                        detail["generation"] = error.generation
                    import_module("vmnook-audit").emit(
                        "backup.generation_changed", args.vm, args.audit_actor, "failed",
                        "copy_failed", **detail)
                raise
            for path in paths:
                print(path)
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
