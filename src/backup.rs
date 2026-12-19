pub mod copy;
pub mod nas;
pub mod restore;
pub mod snapshot;

use crate::cli::{Failure, Result};
use crate::identity::lower_hex;
use crate::inspect::{table, vm_name};
use crate::platform::{self, Host};
use serde_json::{Value, json};
use std::fs;
use std::io;
use std::path::Path;
use std::time::Duration;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime};

struct Backup {
    id: String,
    time: OffsetDateTime,
    name: Option<String>,
    pin: bool,
    origin: Option<String>,
}

fn label(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn manifest(source: &Path) -> Result<Value> {
    let path = source.join("manifest.json");
    let invalid = || Failure::failed(format!("Invalid backup manifest: {}", path.display()));
    if !fs::symlink_metadata(&path).is_ok_and(|info| info.is_file()) {
        return Err(invalid());
    }
    let file = fs::File::open(&path).map_err(|_| invalid())?;
    read_manifest(source, file)
}

fn read_manifest(source: &Path, file: fs::File) -> Result<Value> {
    let vm = source
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .ok_or_else(|| Failure::failed(format!("Invalid backup manifest: {}", source.display())))?;
    read_manifest_for_vm(source, file, vm)
}

fn read_manifest_for_vm(source: &Path, file: fs::File, vm: &str) -> Result<Value> {
    let path = source.join("manifest.json");
    let invalid = || Failure::failed(format!("Invalid backup manifest: {}", path.display()));
    let data = platform::read_bounded(file, 64 << 20).map_err(|_| invalid())?;
    let value: Value = serde_json::from_slice(&data).map_err(|_| invalid())?;
    if value["schema"].as_u64() != Some(2)
        || value.get("pin").is_some_and(|pin| !pin.is_boolean())
        || value
            .get("name")
            .is_some_and(|name| !name.as_str().is_some_and(label))
    {
        return Err(invalid());
    }
    let size = value["size"]
        .as_u64()
        .filter(|size| *size > 0)
        .ok_or_else(invalid)?;
    let chunk_size = value["chunk_size"]
        .as_u64()
        .filter(|size| *size > 0)
        .ok_or_else(invalid)?;
    let chunks = value["chunks"].as_array().ok_or_else(invalid)?;
    if chunks.len() as u64 != size.div_ceil(chunk_size)
        || chunks.iter().any(|digest| {
            !digest.is_null() && !digest.as_str().is_some_and(|digest| lower_hex(digest, 64))
        })
    {
        return Err(invalid());
    }
    let metadata = value["metadata"].as_object().ok_or_else(invalid)?;
    for name in [
        "vm/vm.json",
        "vm/firecracker.json",
        "vm/network.sh",
        "vm/.lifecycle/registry.json",
        &format!("systemd/firecracker-{vm}.service"),
        &format!("systemd/firecracker-network-{vm}.service"),
    ] {
        if !metadata.contains_key(name) {
            return Err(Failure::failed(format!(
                "Backup is missing VM configuration: {}",
                path.display()
            )));
        }
    }
    for (relative, entry) in metadata {
        // Each entry must name one distinct file after extraction. Path::components
        // normalizes repeated separators and dots, hiding duplicate destinations.
        if !(relative.starts_with("vm/") || relative.starts_with("systemd/"))
            || relative
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
            || relative.contains('\0')
        {
            return Err(Failure::failed(format!(
                "Invalid metadata path in backup manifest: {relative}"
            )));
        }
        if entry["mode"].as_u64().is_none_or(|mode| mode > 0o7777)
            || !entry["sha256"]
                .as_str()
                .is_some_and(|digest| lower_hex(digest, 64))
        {
            return Err(Failure::failed(format!(
                "Invalid metadata entry in backup manifest: {relative}"
            )));
        }
    }
    Ok(value)
}

fn metadata_limit(relative: &str) -> u64 {
    if relative.starts_with("systemd/") {
        4 << 20
    } else {
        8 << 20
    }
}

fn generation_id(name: &str) -> bool {
    name.len() == 23
        && name.bytes().enumerate().all(|(index, byte)| match index {
            8 => byte == b'T',
            15 => byte == b'Z',
            16 => byte == b'-',
            _ => byte.is_ascii_digit(),
        })
}

pub fn change_pin(
    host: &Host,
    name: &str,
    generation: &str,
    store: Option<&Path>,
    pinned: bool,
) -> Result<u8> {
    crate::inspect::config(host)?;
    if !vm_name(name) || name == "root" {
        return Err(Failure::refused(format!("Invalid VM name: {name}")));
    }
    let local = host.vms.parent().expect("VM storage mount").join("backups");
    let store = store.unwrap_or(&local);
    let kind = if local_store(store, &local) {
        "local"
    } else {
        "external"
    };
    let action = if pinned { "pin" } else { "unpin" };
    let state = if pinned { "pinned" } else { "unpinned" };
    let mut detail = json!({"action":action, "generation":generation, "store":kind});
    let result = set_pin(name, generation, store, pinned);
    let (outcome, reason) = match &result {
        Ok(changed) => {
            detail["changed"] = json!(changed);
            ("ok", None)
        }
        Err(error) if error.is_refused() => ("refused", Some("precondition")),
        Err(_) => ("failed", Some("operation_failed")),
    };
    crate::audit::emit("backup.generation_changed", name, outcome, reason, detail);
    let changed = result?;
    let already = if changed { "" } else { "already " };
    println!("{name}: generation {generation} {already}{state}");
    Ok(0)
}

fn set_pin(name: &str, generation: &str, store: &Path, pinned: bool) -> Result<bool> {
    let refused = |message| Failure::refused(format!("{message}; run vmnook backup list {name}"));
    if !generation_id(generation) {
        return Err(refused(format!(
            "Invalid backup generation: '{generation}'"
        )));
    }
    let root = store.join(name);
    if !fs::symlink_metadata(&root).is_ok_and(|info| info.is_dir()) {
        return Err(refused(format!("Invalid backup store: {}", root.display())));
    }
    let _lock = platform::lock_file(&root.join(".lock"), libc::LOCK_EX, true)?;
    let source = root.join(generation);
    let path = source.join("manifest.json");
    if !fs::symlink_metadata(&source).is_ok_and(|info| info.is_dir()) || path.is_symlink() {
        return Err(refused(format!(
            "Invalid backup generation: {}",
            source.display()
        )));
    }
    let mut value = manifest(&source).map_err(|error| refused(error.message))?;
    if (value["pin"] == true) == pinned {
        return Ok(false);
    }
    value["pin"] = json!(pinned);
    value.sort_all_objects();
    let contents = crate::json::python_json(&value, true)?;
    platform::write_atomic(&path, contents.as_bytes(), 0o600)?;
    Ok(true)
}

fn local_store(store: &Path, local: &Path) -> bool {
    store == local
        || fs::canonicalize(store)
            .ok()
            .zip(fs::canonicalize(local).ok())
            .is_some_and(|(path, local)| path == local)
}

fn generation_time(name: &str) -> Option<OffsetDateTime> {
    if !generation_id(name) {
        return None;
    }
    let timestamp = PrimitiveDateTime::parse(
        name,
        format_description!("[year][month][day]T[hour][minute][second]Z-[subsecond digits:6]"),
    )
    .ok()?;
    Some(timestamp.assume_utc())
}

fn copy_origin(path: &Path) -> Option<String> {
    let path = path.join("copy.json");
    if !fs::symlink_metadata(&path).ok()?.is_file() {
        return None;
    }
    let data = platform::read_json(&path).ok()?;
    let at = data["at"].as_str()?;
    if data["schema"].as_u64() != Some(1) || !at.contains('T') {
        return None;
    }
    if OffsetDateTime::parse(at, &Rfc3339).is_err()
        && PrimitiveDateTime::parse(
            at,
            format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]"),
        )
        .is_err()
    {
        return None;
    }
    data["origin"]
        .as_str()
        .filter(|origin| matches!(*origin, "manual" | "timer" | "test"))
        .map(str::to_owned)
}

pub(crate) fn latest(store: &Path, name: &str) -> io::Result<Option<(String, OffsetDateTime)>> {
    Ok(generations(store, name)?
        .into_iter()
        .max_by_key(|row| row.time)
        .map(|row| (row.id, row.time)))
}

pub(crate) fn check_generation(store: &Path, vm: &str, id: &str) -> Result<()> {
    if generation_time(id).is_some_and(|time| time > OffsetDateTime::now_utc()) {
        return Err(Failure::failed(format!(
            "Backup {id} is dated in the future; check the host clock"
        )));
    }
    restore::verify_generation(store, vm, id, false)
}

fn generations(store: &Path, name: &str) -> io::Result<Vec<Backup>> {
    let entries = match store.join(name).read_dir() {
        Ok(entries) => entries,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };
    let mut list = Vec::new();
    for entry in entries {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(id) = file_name.to_str() else {
            continue;
        };
        let Some(time) = generation_time(id) else {
            continue;
        };
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Ok(value) = manifest(&entry.path()) else {
            continue;
        };
        list.push(Backup {
            id: id.into(),
            time,
            name: value["name"].as_str().map(str::to_owned),
            pin: value["pin"] == true,
            origin: copy_origin(&entry.path()),
        });
    }
    list.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(list)
}

pub fn inspect(
    host: &Host,
    action: &str,
    name: &str,
    store: Option<&Path>,
    max_age: Option<&str>,
) -> Result<u8> {
    crate::inspect::config(host)?;
    if !vm_name(name) || name == "root" {
        return Err(Failure::refused(format!("Invalid VM name: {name}")));
    }
    let local = host.vms.parent().expect("VM storage mount").join("backups");
    let store = store.unwrap_or(&local);
    let classify_local = local_store(store, &local);
    let kind = if classify_local { "local" } else { "external" };
    if action == "list" {
        if fs::symlink_metadata(store).is_ok() && !store.is_dir() {
            return Err(Failure::refused(format!(
                "{}: backup store is not a directory",
                store.display()
            )));
        }
        let rows = generations(store, name)?;
        table(
            &["ID", "TIME", "NAME", "PIN"],
            rows.into_iter().map(|row| {
                vec![
                    row.id,
                    display_time(row.time),
                    row.name.unwrap_or_else(|| "-".into()),
                    if row.pin { "yes" } else { "no" }.into(),
                ]
            }),
            "No backup generations.",
        );
        return Ok(0);
    }
    let unavailable = |reason: &str| {
        println!("{name}: backup store unavailable: {reason}");
        println!("store: {} ({kind}, unavailable)", store.display());
        Ok(3)
    };
    match fs::metadata(store) {
        Ok(info) if info.is_dir() => {}
        Ok(_) => return unavailable("not a directory"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return unavailable("missing"),
        Err(error) => {
            let message = error.to_string().to_lowercase();
            return unavailable(message.split(" (os error ").next().unwrap_or(&message));
        }
    }
    let rows = match generations(store, name) {
        Ok(rows) => rows,
        Err(error) => {
            let message = error.to_string().to_lowercase();
            return unavailable(message.split(" (os error ").next().unwrap_or(&message));
        }
    };
    let Some(last) = rows.last() else {
        println!("{name}: backup store empty: no valid generations");
        println!("store: {} ({kind}, available)", store.display());
        return Ok(3);
    };
    if let Err(error) = check_generation(store, name, &last.id) {
        println!("{name}: invalid backup {}: {}", last.id, error.message);
        println!("store: {} ({kind}, available)", store.display());
        return Ok(3);
    }
    let limit = max_age.unwrap_or(if classify_local { "26" } else { "192" });
    let age = (OffsetDateTime::now_utc() - last.time).as_seconds_f64();
    let overdue = age >= limit.parse::<f64>().unwrap_or(f64::INFINITY) * 3600.0;
    let state = if overdue { "overdue" } else { "ok" };
    println!(
        "{name}: latest {} at {} UTC, age {}, {state} (limit {}h)",
        last.id,
        display_time(last.time),
        display_age(age),
        limit.trim_start_matches('+').trim_start_matches('0')
    );
    println!("store: {} ({kind}, available)", store.display());
    if !classify_local {
        let timer = read_timer(host);
        let description = match last.origin.as_deref() {
            Some("timer") if timer.is_none() => "timer-claimed, no timer run record",
            Some("timer") => "scheduled (timer)",
            Some("test") => "accelerated test (test)",
            Some("manual") => "manual (manual)",
            _ => "manual or legacy (no scheduled evidence)",
        };
        println!("copy: {description}");
        if let Some([last, next, result]) = timer {
            println!("timer: last run {last}, next {next}, service {result}");
        } else {
            println!("timer: no timer record");
        }
    }
    Ok(if overdue { 3 } else { 0 })
}

fn display_time(time: OffsetDateTime) -> String {
    time.format(format_description!(
        "[year]-[month]-[day] [hour]:[minute]:[second]"
    ))
    .expect("valid backup timestamp")
}

fn display_age(age: f64) -> String {
    let minutes = (age / 60.0).floor() as u64;
    let days = minutes / 1440;
    let hours = (minutes % 1440) / 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {}m", minutes % 60)
    } else {
        format!("{minutes}m")
    }
}

fn read_timer(host: &Host) -> Option<[String; 3]> {
    let mut result = std::collections::BTreeMap::new();
    for (unit, property) in [
        (
            "backup-to-synology.timer",
            "--property=LoadState,ActiveState,LastTriggerUSec,NextElapseUSecRealtime",
        ),
        ("backup-to-synology-timer.service", "--property=Result"),
    ] {
        let output = platform::run(
            &host.systemctl,
            &["show", unit, "--timestamp=utc", property],
            Duration::from_secs(5),
        )
        .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        result.extend(
            text.lines()
                .filter_map(|line| line.split_once('='))
                .map(|(key, value)| (key.to_owned(), value.to_owned())),
        );
    }
    if result.get("LoadState")?.as_str() != "loaded" {
        return None;
    }
    Some(
        ["LastTriggerUSec", "NextElapseUSecRealtime", "Result"].map(|key| {
            result
                .remove(key)
                .filter(|text| !text.is_empty())
                .unwrap_or_else(|| "unknown".into())
        }),
    )
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn fixture_backup(store: &Path, id: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let vm = store.join("demo");
    let generation = vm.join(id);
    let mut metadata = serde_json::Map::new();
    for (relative, bytes) in [
        ("vm/vm.json", r#"{"name":"demo"}"#),
        (
            "vm/firecracker.json",
            r#"{"drives":[{"drive_id":"rootfs"}]}"#,
        ),
        ("vm/network.sh", "#!/bin/sh"),
        ("vm/.lifecycle/registry.json", r#"{"phase":"stopped"}"#),
        ("systemd/firecracker-demo.service", "[Unit]"),
        ("systemd/firecracker-network-demo.service", "[Unit]"),
    ] {
        let path = generation.join("metadata").join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        metadata.insert(
            relative.into(),
            json!({"mode":384,"sha256":crate::identity::sha256(bytes.as_bytes())}),
        );
    }
    let bytes = b"disk";
    let digest = crate::identity::sha256(bytes);
    let chunk = generation.join("chunks").join(&digest);
    fs::create_dir_all(chunk.parent().unwrap()).unwrap();
    fs::write(&chunk, bytes).unwrap();
    platform::write_json(
        &generation.join("manifest.json"),
        &json!({
            "schema":2, "chunk_size":4, "size":8, "chunks":[digest, null], "metadata":metadata
        }),
    )
    .unwrap();
    (generation, chunk)
}
