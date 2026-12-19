use crate::{
    cli::{Failure, Result},
    identity::sha256,
    inspect::{self, vm_name},
    platform::{self, Host},
};
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use time::{OffsetDateTime, macros::format_description};

use super::{generation_id, generation_time, generations, label, restore};

const CHUNK_SIZE: usize = 16 * 1024 * 1024;
const RETENTION: usize = 7;

enum Snapshot {
    Created(PathBuf),
    Recent,
    Deferred,
}

pub fn command() -> Command {
    Command::new("vm-disk-backup")
        .subcommand_required(true)
        .subcommand(
            Command::new("snapshot")
                .arg(Arg::new("vm").required(true))
                .arg(
                    Arg::new("destination")
                        .required(true)
                        .value_parser(value_parser!(PathBuf)),
                )
                .arg(
                    Arg::new("stop_post")
                        .long("stop-post")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("interval")
                        .long("interval-hours")
                        .default_value("24")
                        .allow_negative_numbers(true)
                        .value_parser(value_parser!(i64)),
                ),
        )
        .subcommand(
            Command::new("restore")
                .arg(Arg::new("vm").required(true))
                .arg(Arg::new("generation").required(true))
                .arg(
                    Arg::new("destination")
                        .required(true)
                        .value_parser(value_parser!(PathBuf)),
                )
                .arg(
                    Arg::new("store")
                        .long("store")
                        .required(true)
                        .value_parser(value_parser!(PathBuf)),
                )
                .arg(
                    Arg::new("units_dir")
                        .long("units-dir")
                        .value_parser(value_parser!(PathBuf)),
                ),
        )
        .subcommand(
            Command::new("copy")
                .arg(Arg::new("vm").required(true))
                .arg(
                    Arg::new("destination")
                        .required(true)
                        .value_parser(value_parser!(PathBuf)),
                )
                .arg(
                    Arg::new("store")
                        .long("store")
                        .required(true)
                        .value_parser(value_parser!(PathBuf)),
                )
                .arg(
                    Arg::new("origin")
                        .long("origin")
                        .default_value("manual")
                        .value_parser(["manual", "test", "timer"]),
                )
                .arg(
                    Arg::new("audit_actor")
                        .long("audit-actor")
                        .value_parser(["system", "operator"]),
                ),
        )
}

pub fn dispatch(host: &Host, args: &ArgMatches) -> Result<u8> {
    let (action, args) = args.subcommand().expect("backup action");
    if unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed("Run through sudo on the host"));
    }
    unsafe { libc::umask(0o077) };
    let vm = args.get_one::<String>("vm").unwrap();
    let destination = args.get_one::<PathBuf>("destination").unwrap();
    if action == "restore" {
        return restore::standalone(
            host,
            vm,
            args.get_one::<String>("generation").unwrap(),
            args.get_one::<PathBuf>("store").unwrap(),
            destination,
            args.get_one::<PathBuf>("units_dir")
                .map(PathBuf::as_path)
                .unwrap_or(&host.units),
        );
    }
    if action == "copy" {
        return super::copy::standalone(
            host,
            vm,
            args.get_one::<PathBuf>("store").unwrap(),
            destination,
            (args.get_one::<String>("origin").unwrap(), None),
            args.get_one::<String>("audit_actor").map(String::as_str),
        );
    }
    let interval = *args.get_one::<i64>("interval").unwrap();
    let stop_post = args.get_flag("stop_post");
    let result = snapshot(
        host,
        vm,
        destination,
        stop_post.then_some(interval),
        None,
        false,
    );
    if stop_post {
        match &result {
            Ok(Snapshot::Created(path)) => crate::audit::emit_as(
                "backup.generation_changed",
                vm,
                "system",
                "ok",
                None,
                json!({"action":"create","store":"local","generation":path.file_name().unwrap(),"mode":"stop-post"}),
            ),
            Err(_) => crate::audit::emit_as(
                "backup.generation_changed",
                vm,
                "system",
                "failed",
                Some("snapshot_failed"),
                json!({"mode":"stop-post"}),
            ),
            Ok(Snapshot::Recent | Snapshot::Deferred) => (),
        }
    }
    match result {
        Ok(Snapshot::Created(path)) => println!("{}", path.display()),
        Ok(Snapshot::Recent) => {
            println!("skip: {vm} newest generation is younger than {interval}h")
        }
        Ok(Snapshot::Deferred) => println!("skip: {vm} wake requested, backup deferred"),
        Err(error) => return Err(Failure::failed(format!("error: {}", error.message))),
    }
    Ok(0)
}

pub fn public(host: &Host, vm: &str, name: Option<&str>, pin: bool) -> Result<u8> {
    if !inspect::config(host)?.contains_key(vm) {
        return Err(Failure::refused(format!(
            "{vm}: run sudo vmnook enroll {vm} first"
        )));
    }
    let store = host.vms.parent().expect("VM storage mount").join("backups");
    let result = snapshot(host, vm, &store, None, name, pin).map(|outcome| match outcome {
        Snapshot::Created(path) => path,
        _ => unreachable!("manual backup always commits"),
    });
    let mut detail = json!({"action":"create", "store":"local", "pin":pin});
    let (outcome, reason) = match &result {
        Ok(path) => {
            detail["generation"] = json!(path.file_name());
            ("ok", None)
        }
        Err(error) if error.is_refused() => ("refused", Some("precondition")),
        Err(_) => ("failed", Some("operation_failed")),
    };
    crate::audit::emit("backup.generation_changed", vm, outcome, reason, detail);
    let final_path = result?;
    println!(
        "{vm}: backup {} created",
        final_path.file_name().unwrap().to_string_lossy()
    );
    if let Some(name) = name {
        println!("name: {name}");
    }
    if pin {
        println!("pinned: yes");
    }
    Ok(0)
}

fn snapshot(
    host: &Host,
    vm: &str,
    store: &Path,
    interval: Option<i64>,
    name: Option<&str>,
    pin: bool,
) -> Result<Snapshot> {
    if let Some(name) = name
        && !label(name)
    {
        return Err(Failure::refused(format!("Invalid backup name: '{name}'")));
    }
    if let Some(interval) = interval
        && interval < 0
    {
        return Err(Failure::failed(format!(
            "Invalid snapshot interval: {interval}"
        )));
    }
    if !vm_name(vm) {
        return Err(Failure::failed(format!("Invalid VM name: '{vm}'")));
    }
    let vm_root = host.vms.join(vm);
    let vm_info = fs::symlink_metadata(&vm_root)?;
    if !vm_info.is_dir() || vm_info.uid() != 0 || vm_info.mode() & 0o022 != 0 {
        return Err(Failure::failed(format!(
            "Unsafe VM directory: {}",
            vm_root.display()
        )));
    }
    private_directory(store)?;
    let store = store.canonicalize()?;
    let root = store.join(vm);
    private_directory(&root)?;
    loop {
        let outcome = snapshot_attempt(host, vm, &store, interval, name, pin, &vm_info)?;
        if !matches!(outcome, Snapshot::Deferred) {
            return Ok(outcome);
        }

        // Release both locks and discard staging before waiting for the start.
        let _gate = platform::after_wake_lock(&vm_root.join(".lifecycle"))?;
        if host.unit_state(vm)? == "active" {
            return Ok(Snapshot::Deferred);
        }
        // Failed or cancelled start. Recheck identity, power and freshness
        // under the normal locks and capture a new image from byte zero.
    }
}

fn snapshot_attempt(
    host: &Host,
    vm: &str,
    store: &Path,
    interval: Option<i64>,
    name: Option<&str>,
    pin: bool,
    vm_info: &fs::Metadata,
) -> Result<Snapshot> {
    let vm_root = host.vms.join(vm);
    let root = store.join(vm);
    // A NAS copy can hold the store lock for hours. Don't block VM admission
    // while waiting for it, and reject a VM replaced under the same name.
    let _lock = platform::lock_file(&root.join(".lock"), libc::LOCK_EX, true)?;
    let state = vm_root.join(".lifecycle");
    let admission = platform::lifecycle_lock(&state)?;
    let current = fs::symlink_metadata(&vm_root)?;
    if (current.dev(), current.ino()) != (vm_info.dev(), vm_info.ino()) {
        return Err(Failure::refused(format!(
            "{vm}: VM changed while waiting for backup"
        )));
    }
    let yield_to_wake =
        || -> Result<bool> { Ok(interval.is_some() && platform::wake_pending(&state)?) };
    if yield_to_wake()? {
        return Ok(Snapshot::Deferred);
    }
    crate::model::proxy_change::require_no_transaction(&state)?;
    stopped(host, vm, interval.is_some())?;
    let mut prior = Vec::new();
    for entry in root.read_dir()? {
        let entry = entry?;
        let name = entry.file_name();
        let kind = entry.file_type()?;
        if name
            .to_str()
            .is_some_and(|name| name.starts_with(".incomplete-"))
        {
            if kind.is_dir() {
                fs::remove_dir_all(entry.path())?;
            } else {
                fs::remove_file(entry.path())?;
            }
        } else if kind.is_dir() && name.to_str().is_some_and(generation_id) {
            prior.push(entry.path());
        }
    }
    prior.sort_unstable();
    let previous = prior.last().map(PathBuf::as_path);
    let start = OffsetDateTime::now_utc();
    if let Some(interval) = interval.filter(|interval| *interval > 0)
        && let Some(id) = previous.and_then(|path| path.file_name()?.to_str())
        && generation_time(id).is_some_and(|time| (start - time).whole_hours() < interval)
        && super::check_generation(store, vm, id).is_ok()
    {
        return Ok(Snapshot::Recent);
    }

    let staged = tempfile::Builder::new()
        .prefix(".incomplete-")
        .tempdir_in(&root)?;
    let base = staged.path();
    let chunks = base.join("chunks");
    fs::create_dir(&chunks)?;
    let disk = vm_root.join("rootfs.ext4");
    let mut image = platform::open_owned(&disk, 0o022, false)
        .map_err(|error| platform::path_error(error, &disk))?;
    let before = image.metadata()?;
    if before.len() == 0 {
        return Err(Failure::failed(format!("{}", disk.display())));
    }
    let (metadata, inputs) = capture_metadata(host, vm, &vm_root, base, previous)?;
    let mut digests = Vec::new();
    let mut data = vec![0_u8; CHUNK_SIZE];
    let mut remaining = before.len();
    loop {
        // Check before the first block and after every block, including holes.
        // Keep the store locked for TempDir cleanup, but let the VM start now.
        if yield_to_wake()? {
            drop(image);
            drop(admission);
            return Ok(Snapshot::Deferred);
        }
        if remaining == 0 {
            break;
        }
        let size = remaining.min(CHUNK_SIZE as u64) as usize;
        let data = &mut data[..size];
        image.read_exact(data)?;
        remaining -= size as u64;
        if data.iter().all(|byte| *byte == 0) {
            digests.push(Value::Null);
            continue;
        }
        let digest = sha256(data);
        let target = chunks.join(&digest);
        if !target.exists() {
            let previous = previous.map(|path| path.join("chunks").join(&digest));
            publish_data(&target, data, &digest, 0o600, previous.as_deref())?;
        }
        digests.push(json!(digest));
    }
    stopped(host, vm, interval.is_some())?;
    if fingerprint(&before) != fingerprint(&fs::symlink_metadata(&disk)?) {
        return Err(Failure::failed(
            "VM disk changed during snapshot; incomplete generation discarded",
        ));
    }
    for (path, expected) in inputs {
        if fingerprint(&fs::symlink_metadata(&path)?) != expected {
            return Err(Failure::failed(format!(
                "VM metadata changed during snapshot: {}",
                path.display()
            )));
        }
    }
    let mut data = json!({"schema": 2, "size": before.len(), "chunk_size": CHUNK_SIZE,
        "chunks": digests, "metadata": metadata});
    if let Some(name) = name {
        data["name"] = json!(name);
    }
    if pin {
        data["pin"] = json!(true);
    }
    data.sort_all_objects();
    platform::write_json(&base.join("manifest.json"), &data)?;
    restore::verify_archive(&platform::open_dir(base)?, base, vm, false)?;
    restore::sync_directories(base)?;
    let stamp = OffsetDateTime::now_utc()
        .format(format_description!(
            "[year][month][day]T[hour][minute][second]Z-[subsecond digits:6]"
        ))
        .expect("UTC generation timestamp");
    let final_path = root.join(stamp);
    platform::rename_new(base, &final_path)?;
    let _ = staged.keep();
    File::open(&root)?.sync_all()?;

    // A clock correction can sort the new generation before every old one.
    if previous.is_some_and(|path| path > final_path.as_path()) {
        eprintln!("{vm}: backup timestamps out of order; pruning deferred, check the host clock");
        return Ok(Snapshot::Created(final_path));
    }
    let unpinned: Vec<_> = generations(store, vm)?
        .into_iter()
        .filter(|row| !row.pin)
        .collect();
    let prune = unpinned.len().saturating_sub(RETENTION);
    for old in unpinned.into_iter().take(prune) {
        fs::remove_dir_all(root.join(old.id))?;
    }
    if prune != 0 {
        File::open(root)?.sync_all()?;
    }
    Ok(Snapshot::Created(final_path))
}

fn private_directory(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    let info = fs::symlink_metadata(path)?;
    if !info.is_dir() || info.uid() != 0 {
        return Err(Failure::failed(format!(
            "Invalid backup store: {}",
            path.display()
        )));
    }
    fs::set_permissions(path, Permissions::from_mode(0o700))?;
    Ok(())
}

fn stopped(host: &Host, name: &str, stop_post: bool) -> Result<()> {
    let unit = format!("firecracker-{name}.service");
    let output = platform::run(
        &host.systemctl,
        &[
            "show",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=SubState",
            "--property=MainPID",
            &unit,
        ],
        Duration::from_secs(5),
    )?;
    let status = String::from_utf8_lossy(&output.stdout);
    let fields: BTreeMap<_, _> = status
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    if !output.status.success()
        || !["LoadState", "ActiveState", "SubState", "MainPID"]
            .iter()
            .all(|field| fields.contains_key(field))
    {
        return Err(Failure::failed(format!("Could not inspect {unit} state")));
    }
    let (active, sub) = (fields["ActiveState"], fields["SubState"]);
    if fields["LoadState"] == "loaded"
        && fields["MainPID"] == "0"
        && (active == "inactive" || (stop_post && (active, sub) == ("deactivating", "stop-post")))
    {
        return Ok(());
    }
    if stop_post && (fields["LoadState"] != "loaded" || fields["MainPID"] != "0") {
        return Err(Failure::failed(format!(
            "{unit} must be loaded and have no MainPID"
        )));
    }
    if stop_post {
        return Err(Failure::failed(format!(
            "{unit} is not stopped (state: {active}/{sub})"
        )));
    }
    Err(Failure::refused(format!("{name}: stop the VM and retry")))
}

type Fingerprint = (u64, u64, u64, i64, i64, i64, i64);
type CapturedMetadata = (Map<String, Value>, Vec<(PathBuf, Fingerprint)>);

fn fingerprint(info: &fs::Metadata) -> Fingerprint {
    (
        info.dev(),
        info.ino(),
        info.len(),
        info.mtime(),
        info.mtime_nsec(),
        info.ctime(),
        info.ctime_nsec(),
    )
}

fn capture_metadata(
    host: &Host,
    vm: &str,
    root: &Path,
    staging: &Path,
    previous: Option<&Path>,
) -> Result<CapturedMetadata> {
    let mut inputs = BTreeMap::new();
    for name in ["vm.json", "firecracker.json", "network.sh"] {
        inputs.insert(format!("vm/{name}"), root.join(name));
    }
    for unit in [
        format!("firecracker-{vm}.service"),
        format!("firecracker-network-{vm}.service"),
    ] {
        inputs.insert(format!("systemd/{unit}"), host.units.join(&unit));
        let drop_ins = host.units.join(format!("{unit}.d"));
        match fs::symlink_metadata(&drop_ins) {
            Ok(info) if info.is_dir() => {
                for entry in drop_ins.read_dir()? {
                    let entry = entry?;
                    let name = entry.file_name();
                    if let Some(name) = name.to_str().filter(|name| name.ends_with(".conf")) {
                        inputs.insert(format!("systemd/{unit}.d/{name}"), entry.path());
                    }
                }
            }
            Ok(_) => {
                return Err(Failure::failed(format!(
                    "Unsafe unit directory: {}",
                    drop_ins.display()
                )));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }

    let mut manifest = Map::new();
    let mut fingerprints = Vec::new();
    for (relative, source) in inputs {
        let file = platform::open_owned(&source, 0o022, false)
            .map_err(|error| platform::path_error(error, &source))?;
        let info = file.metadata()?;
        let bytes = platform::read_bounded(file, super::metadata_limit(&relative))?;
        if relative == "vm/vm.json" {
            let meta: Value = serde_json::from_slice(&bytes)?;
            if meta["name"] != vm {
                return Err(Failure::refused(format!("Mismatched VM metadata for {vm}")));
            }
            if !meta["slot_transaction"].is_null() && meta["slot_transaction"] != false {
                return Err(Failure::failed(format!(
                    "{vm}: network slot change in progress; retry backup after reconciliation"
                )));
            }
        }
        fingerprints.push((source, fingerprint(&info)));
        write_metadata(
            staging,
            previous,
            &mut manifest,
            &relative,
            &bytes,
            info.mode() & 0o777,
        )?;
    }
    write_metadata(
        staging,
        previous,
        &mut manifest,
        "vm/.lifecycle/registry.json",
        b"{\"phase\":\"stopped\"}\n",
        0o600,
    )?;
    Ok((manifest, fingerprints))
}

fn write_metadata(
    staging: &Path,
    previous: Option<&Path>,
    manifest: &mut Map<String, Value>,
    relative: &str,
    data: &[u8],
    mode: u32,
) -> Result<()> {
    let name = Path::new("metadata").join(relative);
    let target = staging.join(&name);
    fs::create_dir_all(target.parent().unwrap())?;
    let digest = sha256(data);
    let previous = previous.map(|path| path.join(name));
    publish_data(&target, data, &digest, mode, previous.as_deref())?;
    manifest.insert(relative.into(), json!({"mode":mode, "sha256":digest}));
    Ok(())
}

fn publish_data(
    target: &Path,
    data: &[u8],
    digest: &str,
    mode: u32,
    previous: Option<&Path>,
) -> Result<()> {
    if let Some(path) = previous
        && let Ok(file) = platform::open_owned(path, 0o022, false)
        && file
            .metadata()
            .is_ok_and(|info| info.mode() & 0o7777 == mode && info.len() == data.len() as u64)
        && platform::read_bounded(file, data.len() as u64)
            .is_ok_and(|prior| sha256(&prior) == digest)
    {
        fs::hard_link(path, target)?;
        return Ok(());
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(target)?;
    for (index, block) in data.chunks(4096).enumerate() {
        use std::io::{Seek, SeekFrom};
        if block.iter().any(|byte| *byte != 0) {
            file.seek(SeekFrom::Start(index as u64 * 4096))?;
            file.write_all(block)?;
        }
    }
    file.set_len(data.len() as u64)?;
    file.set_permissions(Permissions::from_mode(mode))?;
    file.sync_all()?;
    Ok(())
}
