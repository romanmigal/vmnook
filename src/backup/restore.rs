use crate::{
    cli::{Failure, Result},
    inspect::{self, vm_name},
    platform::{self, Host},
};
use ring::digest::{Context, SHA256};
use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{generation_id, generations, label, local_store, read_manifest};
use crate::platform::{open_dir as directory, open_relative};

pub fn run(
    host: &Host,
    vm: &str,
    id: Option<&str>,
    name: Option<&str>,
    store: &Path,
    destination: &Path,
    scratch: bool,
) -> Result<u8> {
    inspect::config(host)?;
    if vm == "root" || !vm_name(vm) {
        return Err(Failure::refused(format!("Invalid VM name: {vm}")));
    }
    let local = host.vms.parent().expect("VM storage mount").join("backups");
    let store_kind = if local_store(store, &local) {
        "local"
    } else {
        "external"
    };
    let mode = if scratch { "scratch" } else { "restore" };
    let mut detail = json!({"mode": mode, "store": store_kind});
    let result = (|| {
        let id = match (id, name) {
            (Some(id), None) => id.to_owned(),
            (None, Some(name)) => resolve(store, vm, name)?,
            _ => unreachable!("CLI requires one restore selector"),
        };
        detail["generation"] = json!(id);
        restore(
            host,
            store,
            vm,
            &id,
            destination,
            (!scratch).then_some(&*host.units),
        )?;
        Ok(id)
    })();
    let (outcome, reason) = match &result {
        Ok(_) => ("ok", None),
        Err(error) if Failure::is_refused(error) => ("refused", Some("precondition")),
        Err(_) => ("failed", Some("operation_failed")),
    };
    crate::audit::emit("lifecycle.restore", vm, outcome, reason, detail);
    let id = result?;
    println!("{vm}: restored {id} to {}", destination.display());
    if scratch {
        println!("mode: scratch (units not installed)");
    }
    Ok(0)
}

pub fn standalone(
    host: &Host,
    vm: &str,
    id: &str,
    store: &Path,
    destination: &Path,
    units: &Path,
) -> Result<u8> {
    let destination = restore(host, store, vm, id, destination, Some(units))
        .map_err(|error| Failure::failed(format!("error: {}", error.message)))?;
    println!("{}", destination.display());
    Ok(0)
}

fn refuse(vm: &str, message: impl std::fmt::Display) -> Failure {
    Failure::refused(format!("{message}; run vmnook backup list {vm}"))
}

fn resolve(store: &Path, vm: &str, name: &str) -> Result<String> {
    if !label(name) {
        return Err(refuse(vm, format!("Invalid backup name: '{name}'")));
    }
    let root = store.join(vm);
    if !fs::symlink_metadata(&root).is_ok_and(|info| info.is_dir()) {
        return Err(refuse(
            vm,
            format!("Invalid backup store: {}", root.display()),
        ));
    }
    let found: Vec<_> = generations(store, vm)?
        .into_iter()
        .filter(|row| row.name.as_deref() == Some(name))
        .map(|row| row.id)
        .collect();
    match found.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(refuse(vm, format!("No backup generation named '{name}'"))),
        many => Err(refuse(
            vm,
            format!(
                "Multiple generations named '{name}': {}; pass an ID",
                many.join(", ")
            ),
        )),
    }
}

fn restore(
    host: &Host,
    store: &Path,
    vm: &str,
    id: &str,
    target: &Path,
    live_units: Option<&Path>,
) -> Result<PathBuf> {
    if vm == "root" || !vm_name(vm) {
        return Err(Failure::refused(format!("Invalid VM name: {vm}")));
    }
    if !generation_id(id) {
        return Err(refuse(vm, format!("Invalid backup generation: {id}")));
    }
    let root = store.join(vm);
    if !fs::symlink_metadata(&root).is_ok_and(|info| info.is_dir()) {
        return Err(refuse(
            vm,
            format!("Invalid backup store: {}", root.display()),
        ));
    }
    let source = root.join(id);
    let store = directory(&root)
        .map_err(|_| refuse(vm, format!("Invalid backup store: {}", root.display())))?;
    let opened = open_relative(&store, Path::new(id), true).map_err(|_| {
        refuse(
            vm,
            format!("Invalid backup generation: {}", source.display()),
        )
    })?;
    if source.join("manifest.json").is_symlink() {
        return Err(refuse(
            vm,
            format!("Invalid backup generation: {}", source.display()),
        ));
    }
    if target.file_name().and_then(|part| part.to_str()) != Some(vm) {
        return Err(refuse(vm, format!("Restore directory must be named {vm}")));
    }
    let existing = |path: &Path| {
        refuse(
            vm,
            format!("Restore destination already exists: {}", path.display()),
        )
    };
    if fs::symlink_metadata(target).is_ok() {
        return Err(existing(target));
    }
    let manifest = open_relative(&opened, Path::new("manifest.json"), false).map_err(|_| {
        refuse(
            vm,
            format!(
                "Invalid backup manifest: {}",
                source.join("manifest.json").display()
            ),
        )
    })?;
    let data = read_manifest(&source, manifest).map_err(|error| refuse(vm, error.message))?;
    let entries = open_relative(&opened, Path::new("metadata"), true)?;
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let live_units = live_units.map(Path::canonicalize).transpose()?;
    if live_units.as_ref()
        == Some(
            &host
                .units
                .canonicalize()
                .unwrap_or_else(|_| host.units.clone()),
        )
        && (host.vms.canonicalize().is_err()
            || host.vms.canonicalize()? != parent.canonicalize()?)
    {
        return Err(refuse(vm, "Restore outside the VM inventory is refused"));
    }
    fs::create_dir_all(parent)?;
    let parent = parent.canonicalize()?;
    let destination = parent.join(vm);
    let staging = tempfile::Builder::new()
        .prefix(&format!(".{vm}.restore-"))
        .tempdir_in(&parent)?;
    let path = staging.path();
    let archive_root = host.vms.join(vm);
    for (relative, entry) in data["metadata"].as_object().unwrap() {
        let relative = Path::new(relative);
        if live_units.is_some()
            && relative.starts_with("vm")
            && !matches!(
                relative.to_str(),
                Some(
                    "vm/vm.json"
                        | "vm/firecracker.json"
                        | "vm/network.sh"
                        | "vm/.lifecycle/registry.json"
                )
            )
        {
            return Err(refuse(
                vm,
                format!("Unrecognized VM metadata: {}", relative.display()),
            ));
        }
        let mode = entry["mode"]
            .as_u64()
            .filter(|mode| *mode <= 0o7777)
            .ok_or_else(|| {
                refuse(
                    vm,
                    format!(
                        "Invalid metadata entry in backup manifest: {}",
                        relative.display()
                    ),
                )
            })? as u32;
        let (target, unit) = if let Ok(unit) = relative.strip_prefix("systemd") {
            (path.join("units").join(unit), true)
        } else if let Ok(relative) = relative.strip_prefix("vm") {
            (path.join(relative), false)
        } else {
            return Err(refuse(
                vm,
                format!(
                    "Invalid metadata path in backup manifest: {}",
                    relative.display()
                ),
            ));
        };
        let checksum_error = || {
            Failure::failed(format!(
                "Backup metadata checksum mismatch: {}",
                relative.display()
            ))
        };
        let mut bundled = open_relative(&entries, relative, false).map_err(|_| checksum_error())?;
        let expected = entry["sha256"].as_str().unwrap();
        fs::create_dir_all(target.parent().unwrap())?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(target)?;
        if unit {
            let bytes = platform::read_bounded(bundled, 4 * 1024 * 1024)?;
            if crate::identity::sha256(&bytes) != expected {
                return Err(checksum_error());
            }
            if live_units.is_some() {
                output.write_all(&bytes)?;
            } else {
                let text = std::str::from_utf8(&bytes).map_err(|_| checksum_error())?;
                output.write_all(
                    text.replace(
                        &*archive_root.to_string_lossy(),
                        &destination.to_string_lossy(),
                    )
                    .as_bytes(),
                )?;
            }
        } else if !copy_hash(&mut bundled, Some(&mut output), false, expected)? {
            return Err(checksum_error());
        }
        // Keep archived unit and metadata data, but do not grant privilege bits.
        output.set_permissions(Permissions::from_mode(mode & 0o777))?;
        output.sync_all()?;
    }

    let mut metadata = platform::read_json(&path.join("vm.json"))?;
    if metadata["name"] != vm {
        return Err(refuse(
            vm,
            "Backup VM metadata does not match the requested VM",
        ));
    }
    let config_file = path.join("firecracker.json");
    let mut config = platform::read_json(&config_file)?;
    let managed = metadata.get("assignment_generation").is_some();
    let writes = live_units
        .as_ref()
        .map(|directory| prepare_units(host, path, &destination, directory, vm, managed, &data))
        .transpose()?;
    if live_units.is_some() {
        let network = path.join("network.sh");
        let record = platform::read_bounded(File::open(&network)?, 4 << 20)?;
        let record = crate::install::upgrade::network_record(&record, &metadata)
            .ok_or_else(|| refuse(vm, "Unrecognized archived network.sh"))?;
        let record = if managed {
            json!({"schema":1,"name":vm,"slot":null})
        } else {
            record
        };
        rewrite_json(&network, &record)?;
        fs::remove_dir_all(path.join("units"))?;
    }
    if managed {
        clear_assignment(vm, &mut metadata)?;
        config["network-interfaces"] = json!([]);
        rewrite_json(&path.join("vm.json"), &metadata)?;
        if live_units.is_none() {
            let mut file = File::create(path.join("network.sh"))?;
            file.write_all(b"#!/bin/sh\nexit 1\n")?;
            file.sync_all()?;
        }
    }
    let drives = config
        .get_mut("drives")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| refuse(vm, "Backup Firecracker configuration has no drives"))?;
    let root_disk = drives
        .iter_mut()
        .find(|drive| drive["drive_id"] == "rootfs")
        .ok_or_else(|| refuse(vm, "Backup Firecracker configuration has no rootfs drive"))?;
    root_disk["path_on_host"] = json!(destination.join("rootfs.ext4"));
    rewrite_json(&config_file, &config)?;
    restore_disk(&opened, &source, &data, path)?;
    fs::set_permissions(path.join(".lifecycle"), Permissions::from_mode(0o700))?;
    sync_directories(path)?;

    let _assignment = if host.vms.canonicalize().ok().as_deref() == Some(&parent) {
        let lock = platform::assignment_lock(&host.vms)?;
        if let Some(slot) = metadata["slot"].as_u64()
            && let Some(row) = inspect::inventory(host)?
                .into_iter()
                .find(|entry| entry["slot"] == slot || entry["slot_transaction"]["slot"] == slot)
        {
            return Err(Failure::failed(format!(
                "Network slot {slot} is already reserved by {}; release it before restoring this legacy VM",
                row["name"].as_str().unwrap_or("?")
            )));
        }
        Some(lock)
    } else {
        None
    };
    let publish = || {
        platform::rename_new(path, &destination).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                existing(&destination)
            } else {
                error.into()
            }
        })
    };
    if let Some(writes) = writes {
        publish_live(host, vm, &destination, writes, publish)?;
    } else {
        publish()?;
    }
    let _ = staging.keep();
    File::open(parent)?.sync_all()?;
    Ok(destination)
}

type UnitWrites = Vec<(PathBuf, String)>;

fn prepare_units(
    host: &Host,
    staging: &Path,
    destination: &Path,
    units: &Path,
    vm: &str,
    managed: bool,
    data: &Value,
) -> Result<UnitWrites> {
    let vm_unit = format!("firecracker-{vm}.service");
    let net_unit = format!("firecracker-network-{vm}.service");
    let destination_text = destination
        .to_str()
        .filter(|name| {
            name.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        })
        .ok_or_else(|| refuse(vm, "Invalid destination path for systemd"))?;
    let mut rendered_host = host.clone();
    rendered_host.vms = destination.parent().unwrap().to_owned();
    let native_service = crate::factory::service_unit(host, vm, managed);
    let rendered_service = crate::factory::service_unit(&rendered_host, vm, managed);
    let native_network = crate::factory::network_unit(vm);
    let archived_path = host.vms.join(vm);
    let legacy_lifecycle = "/usr/bin/python3 /usr/local/libexec/vm-lifecycle.py";
    let legacy_service = |managed| {
        crate::factory::service_unit(host, vm, managed)
            .replace("/usr/local/bin/vmnook host vm-lifecycle", legacy_lifecycle)
            .replace(
                "/usr/local/bin/vmnook host vmnook-console",
                "/usr/bin/python3 /usr/local/libexec/vmnook-console.py",
            )
            .replace(
                "/usr/local/bin/vmnook host check-vm-permissions",
                "/usr/bin/python3 /usr/local/libexec/check-vm-permissions.py",
            )
            .replace(
                "/usr/local/bin/vmnook host vm-disk-backup",
                "/usr/bin/python3 /usr/local/libexec/vm-disk-backup.py",
            )
    };
    let native = "/usr/local/bin/vmnook host vm-lifecycle";
    use crate::install::vm_units;
    let backup_dropin = format!("{vm_unit}.d/50-vm-disk-backup.conf");
    let isolation_dropin = format!("{vm_unit}.d/90-isolation.conf");
    let mut writes = Vec::new();
    let invalid = |relative: &Path| {
        refuse(
            vm,
            format!("Unrecognized archived systemd unit: {}", relative.display()),
        )
    };
    for (relative, _) in data["metadata"].as_object().unwrap() {
        let Ok(relative) = Path::new(relative).strip_prefix("systemd") else {
            continue;
        };
        let bytes =
            platform::read_bounded(File::open(staging.join("units").join(relative))?, 64 << 10)?;
        let archived = std::str::from_utf8(&bytes).map_err(|_| invalid(relative))?;
        let body = if relative == Path::new(&vm_unit) {
            let mut candidates = vec![native_service.clone(), legacy_service(managed)];
            if managed {
                candidates.push(legacy_service(false));
                candidates.push(crate::factory::service_unit(host, vm, false));
            }
            candidates
                .iter()
                .find_map(|expected| {
                    vm_units::restore_backup_hook(archived, expected, &rendered_service, vm)
                })
                .ok_or_else(|| invalid(relative))?
        } else if relative == Path::new(&net_unit) {
            if archived != native_network
                && archived != native_network.replace(native, legacy_lifecycle)
                && archived
                    != native_network.replace(
                        &format!("{native} network {vm}"),
                        &format!("{}/network.sh", archived_path.display()),
                    )
            {
                return Err(invalid(relative));
            }
            native_network.clone()
        } else if relative == Path::new(&backup_dropin) {
            vm_units::restore_backup_dropin(archived, vm).ok_or_else(|| invalid(relative))?
        } else if relative == Path::new(&isolation_dropin) {
            vm_units::restore_isolation(archived, vm, &native_service, destination_text)
                .ok_or_else(|| invalid(relative))?
        } else {
            let entry = if relative == Path::new(&format!("{vm_unit}.d/90-vmnook.conf")) {
                "launch"
            } else if relative == Path::new(&format!("{net_unit}.d/90-vmnook.conf")) {
                "network"
            } else {
                return Err(invalid(relative));
            };
            let body = format!("[Service]\nExecStart=\nExecStart={native} {entry} {vm}\n");
            if !managed || (archived != body && archived != body.replace(native, legacy_lifecycle))
            {
                return Err(invalid(relative));
            }
            body
        };
        writes.push((units.join(relative), body));
    }
    let hook_count = writes
        .iter()
        .flat_map(|(_, body)| body.lines())
        .filter(|line| line.starts_with("ExecStopPost="))
        .count();
    if hook_count != 1 {
        return Err(refuse(
            vm,
            "Archived units must contain one managed backup hook",
        ));
    }
    Ok(writes)
}

fn publish_live(
    host: &Host,
    vm: &str,
    destination: &Path,
    writes: UnitWrites,
    publish: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let unit = format!("firecracker-{vm}.service");
    let network = format!("firecracker-network-{vm}.service");
    let units = writes
        .iter()
        .find(|(path, _)| path.ends_with(&unit))
        .unwrap()
        .0
        .parent()
        .unwrap();
    let ctl = |args: &[&str]| platform::run(&host.systemctl, args, Duration::from_secs(30));
    for name in [&unit, &network] {
        let output = ctl(&[
            "show",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=MainPID",
            "--property=FragmentPath",
            "--property=DropInPaths",
            name,
        ])?;
        let lines = String::from_utf8_lossy(&output.stdout);
        let fields: std::collections::BTreeMap<_, _> = lines
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        let state = |key| fields.get(key).copied();
        if !output.status.success() || !matches!(state("LoadState"), Some("not-found" | "loaded")) {
            return Err(Failure::failed(format!(
                "Cannot safely restore while {name} has unknown state"
            )));
        }
        if state("LoadState") == Some("loaded") {
            let fragment = state("FragmentPath").unwrap_or("");
            if (state("ActiveState"), state("MainPID")) != (Some("inactive"), Some("0")) {
                return Err(Failure::refused(format!("{vm}: stop the VM and retry")));
            }
            if !writes.iter().any(|(path, _)| path == Path::new(fragment))
                || !state("DropInPaths")
                    .unwrap_or("")
                    .split_whitespace()
                    .all(|item| writes.iter().any(|(path, _)| path == Path::new(item)))
            {
                return Err(Failure::failed(format!(
                    "Systemd unit conflicts with existing file: {name}"
                )));
            }
        }
        let dir = units.join(format!("{name}.d"));
        match dir.symlink_metadata() {
            Ok(info) if info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0 => {
                for entry in dir.read_dir()? {
                    let path = entry?.path();
                    if !writes.iter().any(|(expected, _)| path == *expected) {
                        return Err(Failure::failed(format!(
                            "Systemd unit conflicts with existing file: {}",
                            path.display()
                        )));
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            _ => {
                return Err(Failure::failed(format!(
                    "Unsafe systemd directory: {}",
                    dir.display()
                )));
            }
        }
    }
    let mut pending = Vec::new();
    for (path, body) in writes {
        match platform::open_owned(&path, 0o022, true) {
            Ok(file) => {
                if platform::read_bounded(file, 64 << 10)? != body.as_bytes() {
                    return Err(Failure::failed(format!(
                        "Systemd unit conflicts with existing file: {}",
                        path.display()
                    )));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => pending.push((path, body)),
            _ => {
                return Err(Failure::failed(format!(
                    "Systemd unit conflicts with existing file: {}",
                    path.display()
                )));
            }
        }
    }
    let mut created = Vec::new();
    let mut published = false;
    let result = (|| {
        for (path, body) in pending {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(path.parent().unwrap())?;
            crate::factory::publish_unit(&path, body.as_bytes())?;
            created.push(path);
        }
        publish()?;
        published = true;
        File::open(destination.parent().unwrap())?.sync_all()?;
        if !ctl(&["daemon-reload"])?.status.success() {
            return Err(Failure::failed("systemctl daemon-reload failed"));
        }
        Ok(())
    })();
    if result.is_err() {
        for unit in created {
            fs::remove_file(unit)?;
        }
        if published {
            fs::remove_dir_all(destination)?;
        }
        let _ = ctl(&["daemon-reload"]);
    }
    result
}

fn clear_assignment(vm: &str, metadata: &mut Value) -> Result<()> {
    let share = json!({"type": "nfs", "destination": metadata["gateway"], "port": 2049, "reason": "Shared folder"});
    let managed_proxy = metadata[crate::proxy::managed::ENABLED] == true;
    let fields = metadata.as_object_mut().expect("validated backup identity");
    let egress = fields
        .entry("egress".to_owned())
        .or_insert_with(|| json!([]));
    let entries = egress
        .as_array_mut()
        .ok_or_else(|| refuse(vm, "Invalid backup VM metadata: egress must be a list"))?;
    entries.retain(|entry| *entry != share && !(managed_proxy && entry["type"] == "model-proxy"));
    for key in [
        "tap",
        "guest",
        "gateway",
        "mac",
        "slot_transaction",
        crate::proxy::managed::TOKEN_HASH,
    ] {
        fields.remove(key);
    }
    fields.insert("slot".into(), Value::Null);
    fields.insert("assignment_generation".into(), Value::Null);
    Ok(())
}

fn rewrite_json(path: &Path, value: &Value) -> Result<()> {
    let mut file = File::create(path)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

pub(crate) fn verify_generation(store: &Path, vm: &str, id: &str, checksum: bool) -> Result<()> {
    let source = store.join(vm).join(id);
    let root = directory(&store.join(vm))?;
    let opened = open_relative(&root, Path::new(id), true)?;
    verify_archive(&opened, &source, vm, checksum)
}

pub(super) fn verify_archive(opened: &File, source: &Path, vm: &str, checksum: bool) -> Result<()> {
    let manifest = open_relative(opened, Path::new("manifest.json"), false)?;
    let data = super::read_manifest_for_vm(source, manifest, vm)?;
    let entries = open_relative(opened, Path::new("metadata"), true)?;
    for (relative, entry) in data["metadata"].as_object().unwrap() {
        let invalid = || Failure::failed(format!("Missing or corrupt backup metadata: {relative}"));
        let file = open_relative(&entries, Path::new(relative), false).map_err(|_| invalid())?;
        let limit = if relative.starts_with("systemd/") {
            4
        } else {
            8
        } << 20;
        let bytes = platform::read_bounded(file, limit).map_err(|_| invalid())?;
        if crate::identity::sha256(&bytes) != entry["sha256"].as_str().unwrap() {
            return Err(invalid());
        }
        match relative.as_str() {
            "vm/vm.json" if serde_json::from_slice::<Value>(&bytes)?["name"] != vm => {
                return Err(invalid());
            }
            "vm/firecracker.json"
                if !serde_json::from_slice::<Value>(&bytes)?["drives"]
                    .as_array()
                    .is_some_and(|drives| {
                        drives.iter().any(|drive| drive["drive_id"] == "rootfs")
                    }) =>
            {
                return Err(invalid());
            }
            "vm/.lifecycle/registry.json" => {
                let state: Value = serde_json::from_slice(&bytes)?;
                if state["phase"] != "stopped" || crate::inspect::truthy(&state["snapshot"]) {
                    return Err(invalid());
                }
            }
            _ => (),
        }
    }
    let mut verified = std::collections::BTreeSet::new();
    for (_, size, digest) in disk_chunks(&data) {
        if let Some(digest) = digest
            && verified.insert((size, digest))
        {
            let file = open_chunk(opened, source, size, digest)?;
            if checksum {
                verify_chunk(file, source, size, digest, None)?;
            }
        }
    }
    Ok(())
}

fn disk_chunks(data: &Value) -> impl Iterator<Item = (u64, u64, Option<&str>)> {
    let total = data["size"].as_u64().unwrap();
    let chunk_size = data["chunk_size"].as_u64().unwrap();
    data["chunks"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(move |(index, digest)| {
            let offset = index as u64 * chunk_size;
            (offset, chunk_size.min(total - offset), digest.as_str())
        })
}

fn open_chunk(source: &File, location: &Path, size: u64, digest: &str) -> Result<File> {
    let path = PathBuf::from("chunks").join(digest);
    let missing = || {
        Failure::failed(format!(
            "Missing or incomplete backup chunk: {}",
            location.join(&path).display()
        ))
    };
    let file = open_relative(source, &path, false).map_err(|_| missing())?;
    if file.metadata()?.len() != size {
        return Err(missing());
    }
    Ok(file)
}

fn verify_chunk(
    file: File,
    location: &Path,
    size: u64,
    digest: &str,
    output: Option<&mut File>,
) -> Result<()> {
    if !copy_hash(&mut file.take(size), output, true, digest)? {
        return Err(Failure::failed(format!(
            "Backup chunk checksum mismatch: {}",
            location.join("chunks").join(digest).display()
        )));
    }
    Ok(())
}

fn restore_disk(source: &File, location: &Path, data: &Value, staging: &Path) -> Result<()> {
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(staging.join("rootfs.ext4"))?;
    for (offset, size, digest) in disk_chunks(data) {
        if let Some(digest) = digest {
            output.seek(SeekFrom::Start(offset))?;
            verify_chunk(
                open_chunk(source, location, size, digest)?,
                location,
                size,
                digest,
                Some(&mut output),
            )?;
        }
    }
    output.set_len(data["size"].as_u64().unwrap())?;
    output.sync_all()?;
    Ok(())
}

fn copy_hash(
    input: &mut impl Read,
    mut output: Option<&mut File>,
    sparse: bool,
    expected: &str,
) -> io::Result<bool> {
    let mut hash = Context::new(&SHA256);
    let mut buffer = [0; 65536];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
        if let Some(output) = output.as_mut() {
            if sparse {
                for block in buffer[..count].chunks(4096) {
                    if block.len() == 4096 && block.iter().all(|byte| *byte == 0) {
                        output.seek(SeekFrom::Current(4096))?;
                    } else {
                        output.write_all(block)?;
                    }
                }
            } else {
                output.write_all(&buffer[..count])?;
            }
        }
    }
    Ok(crate::identity::hex(hash.finish().as_ref()) == expected)
}

pub(super) fn sync_directories(path: &Path) -> io::Result<()> {
    for entry in path.read_dir()? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_directories(&entry.path())?;
        }
    }
    File::open(path)?.sync_all()
}
