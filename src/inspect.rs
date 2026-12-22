use crate::cli::{Failure, Result};
use crate::platform::{self, Host};
use serde_json::{Map, Value, json};
use std::fs;
use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const NETWORK_SLOTS: u8 = 64;
pub(crate) const LABEL_MAX_CHARS: usize = 64;

pub(crate) fn vm_name(name: &str) -> bool {
    (1..=20).contains(&name.len())
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub(crate) fn valid_label(label: &str) -> bool {
    (1..=LABEL_MAX_CHARS).contains(&label.chars().count())
        && !label.trim().is_empty()
        && !label.chars().any(|c| {
            c.is_control() || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
        })
}

pub(crate) fn running_limit(config: &Value) -> Result<u8> {
    let Some(limit) = config.get("max_running_vms") else {
        return Ok(2);
    };
    limit
        .as_u64()
        .and_then(|limit| u8::try_from(limit).ok())
        .filter(|limit| (1..=NETWORK_SLOTS).contains(limit))
        .ok_or_else(|| {
            Failure::failed(format!(
                "max_running_vms must be an integer from 1 to {NETWORK_SLOTS}"
            ))
        })
}

pub(crate) fn config(host: &Host) -> Result<Map<String, Value>> {
    let Some(config) = platform::optional_json(&host.config)? else {
        return Ok(Map::new());
    };
    let Some(vms) = config["vms"].as_object() else {
        return Err(Failure::failed(
            "Lifecycle configuration must contain a vms object",
        ));
    };
    running_limit(&config)?;
    for (name, options) in vms {
        if name == "root" || !vm_name(name) {
            return Err(Failure::failed(format!("Invalid VM name '{name}'")));
        }
        if !options.is_object() {
            return Err(Failure::failed(format!(
                "{name}: VM options must be an object"
            )));
        }
        for (key, max, label) in [
            ("probe_budget_seconds", 60, "budget"),
            ("probe_interval_seconds", 86400, "interval"),
        ] {
            if let Some(value) = options.get(key)
                && !value
                    .as_u64()
                    .is_some_and(|value| (1..=max).contains(&value))
            {
                return Err(Failure::failed(format!(
                    "{name}: probe {label} must be an integer from 1 to {max} seconds"
                )));
            }
        }
        let positive_timeout = options["idle_seconds"].is_i64()
            && options["idle_seconds"]
                .as_i64()
                .is_some_and(|value| value > 0);
        let ssh = &options["ssh"];
        let has_ssh =
            ssh.as_object().is_some_and(|ssh| !ssh.is_empty()) || ssh.as_bool() == Some(true);
        if !options["idle_mode"].is_null()
            && (!matches!(options["idle_mode"].as_str(), Some("poweroff" | "suspend"))
                || !positive_timeout
                || !has_ssh)
        {
            return Err(Failure::failed(format!(
                "{name}: idle mode requires a positive timeout and managed SSH access"
            )));
        }
        if !ssh.is_null() && (!ssh["identity"].is_string() || !ssh["known_hosts"].is_string()) {
            return Err(Failure::failed(format!(
                "{name}: SSH must specify identity and known_hosts paths"
            )));
        }
    }
    Ok(vms.clone())
}

pub(crate) fn inventory(host: &Host) -> Result<Vec<Value>> {
    let entries = match fs::read_dir(&host.vms) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(platform::path_error(error, &host.vms)),
    };
    let mut entries = entries.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    let mut inventory = Vec::new();
    for entry in entries {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str().filter(|name| vm_name(name)) else {
            continue;
        };
        let path = entry.path().join("vm.json");
        let value = match platform::optional_json(&path) {
            Ok(Some(value)) => value,
            Ok(None) => continue,
            Err(_) => {
                return Err(Failure::failed(format!(
                    "Cannot read VM metadata: {}",
                    path.display()
                )));
            }
        };
        if value["name"].as_str() != Some(name) {
            return Err(Failure::failed(format!(
                "Invalid VM metadata: {}",
                path.display()
            )));
        }
        inventory.push(value);
    }
    Ok(inventory)
}

pub(crate) fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64() != Some(0.0),
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    }
}

pub(crate) fn slots_locked(host: &Host) -> Result<Vec<Value>> {
    let mut slots: Vec<_> = (0..NETWORK_SLOTS)
        .map(|slot| json!({"slot": slot, "state": "free"}))
        .collect();
    for metadata in inventory(host)? {
        let slot = &metadata["slot"];
        if slot.is_null() {
            continue;
        }
        let name = &metadata["name"];
        let index = slot
            .as_u64()
            .filter(|number| *number < u64::from(NETWORK_SLOTS))
            .map(|number| number as usize);
        if index.is_none()
            && slot
                .as_number()
                .is_some_and(|slot| !slot.to_string().contains(['.', 'e', 'E']))
            && metadata.get("class").is_none()
            && metadata.get("assignment_generation").is_none()
        {
            continue;
        }
        let Some(index) = index.filter(|index| slots[*index]["state"] == "free") else {
            return Err(Failure::failed(format!(
                "Invalid or duplicate network slot for {}",
                display(name)
            )));
        };
        let transaction = &metadata["slot_transaction"];
        let blocked = truthy(transaction);
        slots[index] = json!({"slot": index, "vm": name, "state": if blocked { "blocked" } else { "assigned" }});
        if blocked {
            slots[index]["action"] = transaction
                .get("action")
                .cloned()
                .ok_or_else(|| Failure::failed("'action'"))?;
            slots[index]["reason"] = transaction
                .get("reason")
                .cloned()
                .unwrap_or_else(|| json!("interrupted"));
        }
    }
    Ok(slots)
}

pub fn slot_status(host: &Host, number: Option<u8>, all: bool, json_output: bool) -> Result<u8> {
    let slots = {
        let _lock = platform::assignment_lock(&host.vms)?;
        slots_locked(host)?
    };
    let slots = match number {
        Some(number) => &slots[usize::from(number)..=usize::from(number)],
        None => slots.as_slice(),
    };
    if json_output {
        crate::json::print(slots)?;
        return Ok(0);
    }
    let compact = number.is_none() && !all;
    table(
        &["SLOT", "STATE", "VM"],
        slots
            .iter()
            .filter(|row| !compact || row["state"] != "free")
            .map(|row| {
                vec![
                    display(&row["slot"]),
                    display(&row["state"]),
                    display(&row["vm"]),
                ]
            }),
        if compact {
            "No assigned or blocked network slots."
        } else {
            "No network slots."
        },
    );
    if compact {
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for row in slots.iter().filter(|row| row["state"] == "free") {
            let number = row["slot"].as_u64().unwrap();
            match ranges.last_mut() {
                Some((_, end)) if *end + 1 == number => *end = number,
                _ => ranges.push((number, number)),
            }
        }
        let free = ranges
            .iter()
            .map(|(start, end)| {
                if start == end {
                    start.to_string()
                } else {
                    format!("{start}–{end}")
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "\nFree slots: {}",
            if free.is_empty() { "none" } else { &free }
        );
    }
    for row in slots.iter().filter(|row| row["state"] == "blocked") {
        blocked_slot(&row["slot"], row);
    }
    Ok(0)
}

fn rows(host: &Host, vms: &Map<String, Value>) -> Result<Vec<Value>> {
    inventory(host)?
        .into_iter()
        .map(|metadata| {
            let label = metadata["label"].as_str().filter(|s| valid_label(s));
            vm_status(host, &metadata, vms).map(|(mut row, _)| {
                row["label"] = json!(label);
                row
            })
        })
        .collect()
}

fn duration(seconds: u64) -> String {
    match (seconds / 60, seconds % 60) {
        (0, s) => format!("{s}s"),
        (m, 0) => format!("{m}m"),
        (m, s) => format!("{m}m {s}s"),
    }
}

fn idle_policy(options: &Value) -> String {
    match (
        options["idle_mode"].as_str(),
        options["idle_seconds"].as_u64(),
    ) {
        (Some(mode), Some(seconds)) => format!("{mode} after {} idle", duration(seconds)),
        _ => "disabled".into(),
    }
}

fn metadata_for(host: &Host, name: &str) -> Result<Value> {
    inventory(host)?
        .into_iter()
        .find(|entry| entry["name"] == name)
        .ok_or_else(|| Failure::refused(format!("Unknown VM: {name}")))
}

pub(crate) fn display_name(host: &Host, name: &str) -> String {
    let read = || {
        let file = platform::open_owned(&host.vms.join(name).join("vm.json"), 0o022, true).ok()?;
        let data = platform::read_bounded(file, 1024 * 1024).ok()?;
        let meta: Value = serde_json::from_slice(&data).ok()?;
        if meta["name"] != name {
            return None;
        }
        meta["label"]
            .as_str()
            .filter(|s| valid_label(s))
            .map(str::to_owned)
    };
    read().unwrap_or_else(|| name.to_owned())
}

fn update_label(host: &Host, name: &str, label: Option<&str>) -> Result<()> {
    if name == "root" || !vm_name(name) {
        return Err(Failure::refused(format!("Unknown VM: {name}")));
    }
    if let Some(label) = label
        && !valid_label(label)
    {
        return Err(Failure::refused(format!(
            "Use a label of 1 to {LABEL_MAX_CHARS} characters without control characters"
        )));
    }
    let root = host.vms.join(name);
    if !root.symlink_metadata().is_ok_and(|dir| dir.is_dir()) {
        return Err(Failure::refused(format!("Unknown VM: {name}")));
    }
    let state = root.join(".lifecycle");
    let _admission = platform::lifecycle_lock(&state)?;
    crate::network::internet::require_no_transaction(&state)?;
    crate::model::proxy_change::require_no_transaction(&state)?;
    let _assignment = platform::assignment_lock(&host.vms)?;
    let path = root.join("vm.json");
    let file = platform::open_owned(&path, 0o022, true).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Failure::refused(format!("Unknown VM: {name}"))
        } else {
            Failure::from(error)
        }
    })?;
    let mut metadata = platform::read_json_from(file)?;
    if truthy(&metadata["slot_transaction"]) {
        return Err(Failure::refused(format!(
            "{name}: complete the network slot transaction first"
        )));
    }
    {
        let object = metadata
            .as_object_mut()
            .ok_or_else(|| Failure::failed(format!("Invalid VM metadata: {}", path.display())))?;
        if object.get("name").and_then(Value::as_str) != Some(name) {
            return Err(Failure::refused(format!("Unknown VM: {name}")));
        }
        match label {
            Some(label) => {
                object.insert("label".into(), json!(label));
            }
            None => {
                object.remove("label");
            }
        }
    }
    platform::write_json(&path, &metadata)
}

pub fn set_label(host: &Host, name: &str, label: &str) -> Result<u8> {
    update_label(host, name, Some(label))?;
    println!("{name}: label set");
    Ok(0)
}

pub fn clear_label(host: &Host, name: &str) -> Result<u8> {
    update_label(host, name, None)?;
    println!("{name}: label cleared");
    Ok(0)
}

pub fn idle(host: &Host, name: &str) -> Result<u8> {
    let vms = config(host)?;
    metadata_for(host, name)?;
    println!(
        "{name}: {}",
        idle_policy(vms.get(name).unwrap_or(&Value::Null))
    );
    Ok(0)
}

fn watcher_active(host: &Host) -> bool {
    platform::run(
        &host.systemctl,
        &["is-active", "vm-lifecycle.service"],
        Duration::from_secs(5),
    )
    .is_ok_and(|output| output.status.success() && output.stdout.trim_ascii() == b"active")
}

fn remaining(row: &Value, state: &Value, now: f64) -> Option<u64> {
    let timeout = row["idle_seconds"].as_u64()?;
    let since = state["idle_since"].as_f64()?;
    if row["host_enrolled"] != true
        || row["phase"] != "running"
        || row["power_state"] != "active"
        || row["queued"] != 0
        || matches!(row["request"].as_str(), Some("in-flight" | "uncertain"))
        || row["last_probe"]["result"] != "idle"
        || state["process"].is_null()
        || state["probe_process"] != state["process"]
        || !(0.0..=now).contains(&since)
    {
        return None;
    }
    // The watcher uses CLOCK_MONOTONIC. Only completed seconds count.
    Some(timeout.saturating_sub((now - since) as u64))
}

fn vm_status(host: &Host, metadata: &Value, vms: &Map<String, Value>) -> Result<(Value, Value)> {
    let name = metadata["name"].as_str().unwrap();
    let power = host.unit_state(name)?;
    let dir = host.vms.join(name).join(".lifecycle");
    let enrollment = crate::enrollment::status(host, &dir, name, vms.get(name));
    let mut row = json!({
        "name": name, "class": metadata["class"], "network_slot": metadata["slot"],
        "disk": host.vms.join(name).join("rootfs.ext4"), "phase": power, "power_state": power, "host_enrolled": enrollment["state"] == "complete",
        "enrollment": enrollment, "queued": 0, "request": null, "last_probe": null,
        "probe_age_seconds": null, "health": null,
        "idle_mode": null, "idle_seconds": null, "idle_remaining_seconds": null
    });
    if !vms.contains_key(name) {
        return Ok((row, Value::Null));
    }
    let state = platform::optional_json(&dir.join("registry.json"))?
        .unwrap_or_else(|| json!({"phase": "stopped"}));
    let phase = state["phase"]
        .as_str()
        .ok_or_else(|| Failure::failed("'phase'"))?;
    row["phase"] = json!(phase);
    let request = &state["request"];
    row["request"] = if request["status"] == "in-flight" && !host.alive(&request["pid"]) {
        json!("uncertain")
    } else {
        request["status"].clone()
    };
    if let Some(waiting) = platform::optional_json(&dir.join("waiting.json"))? {
        let waiting = waiting
            .as_object()
            .ok_or_else(|| Failure::failed("Invalid waiting queue"))?;
        row["queued"] = json!(
            waiting
                .values()
                .filter(|entry| host.alive(&entry["process"]))
                .count()
        );
    }
    let probe_path = dir.join("last-probe.json");
    let probe = match fs::read(&probe_path) {
        Ok(data) => match serde_json::from_slice::<Value>(&data) {
            Ok(probe)
                if probe.is_null()
                    || matches!(probe["result"].as_str(), Some("idle" | "busy" | "unknown")) =>
            {
                probe
            }
            _ => json!({"result": "unknown"}),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Value::Null,
        Err(error) => return Err(platform::path_error(error, &probe_path)),
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    if let Some(timestamp) = probe["timestamp"]
        .as_f64()
        .filter(|timestamp| (0.0..=now).contains(timestamp))
    {
        row["probe_age_seconds"] = json!((now - timestamp) as u64);
    }
    let health = match (power.as_str(), phase) {
        ("failed", _) => "unit-failed",
        (_, "failed") => "lifecycle-failed",
        ("inactive", "stopped" | "suspended" | "running") => "inactive",
        ("active", "running") => {
            let streak = platform::optional_json(&dir.join("probe-streak.json"))
                .ok()
                .flatten()
                .filter(|streak| {
                    streak["unknown_streak"].as_u64().is_some() && streak["warned"].is_boolean()
                })
                .unwrap_or(Value::Null);
            if streak["process"] != state["process"] || probe.is_null() {
                "awaiting-probe"
            } else if probe["result"] == "unknown" {
                "unknown-probe"
            } else {
                "healthy"
            }
        }
        _ => "transitioning",
    };
    row["last_probe"] = probe;
    row["health"] = json!(health);
    Ok((row, state))
}

pub fn status(host: &Host, name: &str, as_json: bool) -> Result<u8> {
    let vms = config(host)?;
    let metadata = metadata_for(host, name)?;
    let (mut row, state) = vm_status(host, &metadata, &vms)?;
    if metadata[crate::proxy::managed::ENABLED] == true {
        row["model_proxy"] = json!("attached");
        row["assignment_generation"] = metadata["assignment_generation"].clone();
    }
    if crate::proxy::dlp::host::required(host)? {
        row["dlp"] = crate::proxy::dlp::host::status(host, &metadata);
    }
    let vm = host.vms.join(name);
    if let Some(options) = vms.get(name) {
        if !options["idle_mode"].is_null() {
            row["idle_mode"] = options["idle_mode"].clone();
            row["idle_seconds"] = options["idle_seconds"].clone();
            if let Some(seconds) = remaining(&row, &state, crate::lifecycle::control::monotonic()?)
                && host.alive(&state["process"])
                && watcher_active(host)
            {
                row["idle_remaining_seconds"] = json!(seconds);
            }
        }
        let directory = vm.join(".lifecycle");
        if let Some(action) = crate::model::proxy_change::pending(&directory)? {
            row["pending_model_proxy"] = json!(action);
        }
        if let Some(snapshot) = state["snapshot"].as_str().filter(|value| !value.is_empty()) {
            let policy_state = crate::policy::report(host, &vm, name)
                .ok()
                .and_then(|report| {
                    report
                        .snapshots
                        .into_iter()
                        .find(|item| item.name == snapshot)
                        .map(|item| item.state)
                });
            let incomplete = state["phase"] == "saving"
                || (crate::policy::valid_snapshot(snapshot)
                    && !directory.join(snapshot).join("manifest.json").is_file());
            row["snapshot"] = json!({"name": snapshot, "state": policy_state.unwrap_or(if incomplete { "incomplete" } else { "ok" })});
        }
    }
    let gateway = platform::optional_json(&host.gateway.join(format!("{name}.json")))
        .ok()
        .flatten()
        .unwrap_or(Value::Null);
    row["guest_ip"] = metadata["guest"].clone();
    row["gateway_url"] = json!(gateway["origin"].as_str());
    row["model"] = json!(crate::profile::configured_model(
        host,
        &vm.join("rootfs.ext4"),
        name
    ));
    if as_json {
        crate::json::print(&row)?;
        return Ok(0);
    }
    match row["class"].as_str() {
        Some(class) => println!("{name} · {class}"),
        None => println!("{name}"),
    }
    let transaction = &metadata["slot_transaction"];
    let slot_state = if truthy(transaction) {
        "blocked"
    } else if row["network_slot"].is_null() {
        "unassigned"
    } else {
        "assigned"
    };
    let snapshot = &row["snapshot"];
    let summary = snapshot["name"]
        .as_str()
        .map(|name| format!("{name} {}", display(&snapshot["state"])));
    println!();
    if let Some(dlp) = row.get("dlp") {
        println!(
            "{:<14} {} (revision {}, profile {})",
            "Host DLP",
            display(&dlp["state"]),
            display(&dlp["revision"]),
            display(&dlp["profile"])
        );
    }
    if let Some(action) = row["pending_model_proxy"].as_str() {
        println!("{:<14} {action} on next boot from disk", "Model proxy");
    } else if let Some(mode) = row["model_proxy"].as_str() {
        println!("{:<14} {mode}", "Model proxy");
    }
    for (label, value) in [
        ("State", display(&row["phase"])),
        ("Snapshot", display(&json!(summary))),
        ("Power", display(&row["power_state"])),
        ("Network slot", display(&row["network_slot"])),
        ("Slot state", slot_state.into()),
        ("Guest IP", display(&row["guest_ip"])),
        ("Gateway URL", display(&row["gateway_url"])),
        ("Model", display(&row["model"])),
        ("Enrolled", enrollment_label(&row).into()),
        ("Health", display(&row["health"])),
        ("Last probe", probe_summary(&row)),
        ("Idle policy", idle_policy(&row)),
        (
            "Time left",
            match row["idle_remaining_seconds"].as_u64() {
                Some(0) => "0s (pending idle check)".into(),
                Some(s) => duration(s),
                None => "—".into(),
            },
        ),
        (
            "Queued work",
            if vms.contains_key(name) {
                display(&row["queued"])
            } else {
                "—".into()
            },
        ),
        ("Request", display(&row["request"])),
        ("Disk", display(&row["disk"])),
    ] {
        println!("{label:<14} {value}");
    }
    let enrollment = &row["enrollment"];
    if matches!(enrollment["state"].as_str(), Some("pending" | "stale")) {
        let detail = ["state", "step", "reason"]
            .into_iter()
            .filter_map(|key| enrollment[key].as_str())
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>()
            .join(" · ");
        println!("\nEnrollment {detail}\n  Retry with sudo vmnook enroll {name}");
    }
    if truthy(transaction) {
        blocked_slot(&row["network_slot"], transaction);
    }
    Ok(0)
}

fn enrollment_label(row: &Value) -> &'static str {
    match row["enrollment"]["state"].as_str() {
        Some("complete") => "yes",
        Some("stale") => "stale",
        _ => "no",
    }
}

fn probe_summary(row: &Value) -> String {
    let probe = &row["last_probe"];
    match (probe["result"].as_str(), row["probe_age_seconds"].as_u64()) {
        (Some(result), Some(age)) => {
            let (unit, seconds) = [("d", 86400), ("h", 3600), ("m", 60), ("s", 1)]
                .into_iter()
                .find(|&(_, seconds)| age >= seconds)
                .unwrap_or(("s", 1));
            format!("{result} · {}{unit} ago", age / seconds)
        }
        (Some(result), None) => result.to_owned(),
        _ => "—".into(),
    }
}

fn blocked_slot(number: &Value, transaction: &Value) {
    let number = display(number);
    let detail = format!(
        "Slot {number} blocked during {}. {}",
        display(&transaction["action"]),
        transaction
            .get("reason")
            .map(display)
            .unwrap_or_else(|| "interrupted".to_owned())
    );
    let mut width = 0;
    println!();
    for word in detail.split_whitespace() {
        let length = word.chars().count();
        if width + 1 + length > 76 && width > 0 {
            print!("\n  ");
            width = 2;
        } else if width > 0 {
            print!(" ");
            width += 1;
        }
        print!("{word}");
        width += length;
    }
    println!("\n  Retry with sudo vmnook slot reconcile {number}");
}

pub fn list(host: &Host, json_output: bool) -> Result<u8> {
    let vms = config(host)?;
    let values: Vec<_> = rows(host, &vms)?
        .into_iter()
        .map(|row| {
            let mut entry = fields(
                &row,
                &[
                    "name",
                    "label",
                    "class",
                    "network_slot",
                    "phase",
                    "power_state",
                    "host_enrolled",
                    "enrollment",
                    "queued",
                    "request",
                ],
            );
            if row["phase"] == "running" && !row["last_probe"].is_null() {
                entry["last_activity"] = row["last_probe"]["result"].clone();
            }
            entry
        })
        .collect();
    if json_output {
        crate::json::print(&values)?;
    } else {
        table(
            &[
                "VM", "LABEL", "CLASS", "SLOT", "STATE", "POWER", "ENROLLED", "QUEUED", "WORK",
            ],
            values.iter().map(|row| {
                let name = row["name"].as_str().unwrap();
                let label = row["label"].as_str().unwrap_or(name);
                let work = [&row["last_activity"], &row["request"]]
                    .into_iter()
                    .filter_map(Value::as_str)
                    .filter(|value| !value.is_empty())
                    .collect::<Vec<_>>()
                    .join(" · ");
                vec![
                    name.into(),
                    label.into(),
                    display(&row["class"]),
                    display(&row["network_slot"]),
                    display(&row["phase"]),
                    display(&row["power_state"]),
                    enrollment_label(row).into(),
                    if vms.contains_key(name) {
                        display(&row["queued"])
                    } else {
                        "—".into()
                    },
                    if work.is_empty() { "—".into() } else { work },
                ]
            }),
            "No VMs.",
        );
    }
    Ok(0)
}

pub fn health(host: &Host, json_output: bool) -> Result<u8> {
    let vms = config(host)?;
    let rows: Vec<_> = rows(host, &vms)?
        .into_iter()
        .filter(|row| vms.contains_key(row["name"].as_str().unwrap()))
        .map(|row| {
            fields(
                &row,
                &["name", "phase", "health", "last_probe", "probe_age_seconds"],
            )
        })
        .collect();
    if json_output {
        crate::json::print(&rows)?;
    } else {
        table(
            &["VM", "STATE", "HEALTH", "LAST PROBE"],
            rows.iter().map(|row| {
                vec![
                    display(&row["name"]),
                    display(&row["phase"]),
                    display(&row["health"]),
                    probe_summary(row),
                ]
            }),
            "No managed VMs.",
        );
    }
    let unhealthy = rows.iter().any(|row| {
        matches!(
            row["health"].as_str(),
            Some("unknown-probe" | "unit-failed" | "lifecycle-failed")
        )
    });
    Ok(if unhealthy { 3 } else { 0 })
}

fn fields(row: &Value, keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .map(|key| ((*key).into(), row[*key].clone()))
            .collect(),
    )
}

fn display(value: &Value) -> String {
    match value {
        Value::Null => "—".to_owned(),
        Value::String(value) => value.clone(),
        other => other.to_string(),
    }
}

pub(crate) fn table(headers: &[&str], rows: impl Iterator<Item = Vec<String>>, empty: &str) {
    let mut table = vec![
        headers
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>(),
    ];
    table.extend(rows);
    if table.len() == 1 {
        println!("{empty}");
        return;
    }
    let widths = (0..headers.len())
        .map(|column| {
            table
                .iter()
                .map(|row| row[column].chars().count())
                .max()
                .unwrap()
        })
        .collect::<Vec<_>>();
    for row in table {
        let line = row
            .iter()
            .zip(&widths)
            .map(|(value, width)| format!("{value:width$}"))
            .collect::<Vec<_>>()
            .join("  ");
        println!("{}", line.trim_end());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn countdown_uses_confirmed_idle_time_and_waits_for_a_final_probe() {
        let row = json!({"host_enrolled":true,"phase":"running","power_state":"active","idle_seconds":90,
            "queued":0,"last_probe":{"result":"idle"}});
        let state = json!({"process":[1],"probe_process":[1],"idle_since":10.25});
        assert_eq!(remaining(&row, &state, 10.5), Some(90));
        assert_eq!(remaining(&row, &state, 40.25), Some(60));
        assert_eq!(remaining(&row, &state, 101.0), Some(0));
        assert_eq!(remaining(&row, &state, 9.0), None);
        for (field, value) in [
            ("host_enrolled", json!(false)),
            ("phase", json!("suspended")),
            ("power_state", json!("inactive")),
            ("queued", json!(1)),
            ("request", json!("uncertain")),
            ("last_probe", json!({"result":"busy"})),
            ("last_probe", json!({"result":"unknown"})),
        ] {
            let mut changed = row.clone();
            changed[field] = value;
            assert_eq!(remaining(&changed, &state, 60.0), None);
        }
        let mut changed = state.clone();
        changed["probe_process"] = json!([2]);
        assert_eq!(remaining(&row, &changed, 60.0), None);
    }

    #[test]
    fn labels_are_bounded_printable_and_optional() {
        assert!(valid_label("Recruiting team"));
        assert!(valid_label("a"));
        assert!(valid_label(&"é".repeat(LABEL_MAX_CHARS)));
        assert!(!valid_label(""));
        assert!(!valid_label("   "));
        assert!(!valid_label("line\nbreak"));
        assert!(!valid_label("tab\t"));
        assert!(!valid_label("pay\u{202e}roll"));
        assert!(!valid_label("\u{200b}"));
        assert!(!valid_label(&"x".repeat(LABEL_MAX_CHARS + 1)));
    }

    #[test]
    fn label_changes_do_not_overwrite_pending_transactions() {
        let dir = tempfile::tempdir().unwrap();
        let host = Host {
            vms: dir.path().into(),
            ..Host::default()
        };
        for (vm, pending) in [
            ("internet", Some("internet-change.json")),
            ("proxy", Some("model-proxy-change.json")),
            ("slot", None),
        ] {
            let root = host.vms.join(vm);
            fs::create_dir_all(root.join(".lifecycle")).unwrap();
            let mut original = json!({"name":vm,"label":"original"});
            if let Some(file) = pending {
                platform::write_json(
                    &root.join(".lifecycle").join(file),
                    &json!({"before":original}),
                )
                .unwrap();
            } else {
                original["slot_transaction"] = json!({"action":"assign"});
            }
            let path = root.join("vm.json");
            platform::write_json(&path, &original).unwrap();
            for label in [None, Some("updated")] {
                assert!(update_label(&host, vm, label).unwrap_err().is_refused());
                assert_eq!(platform::read_json(&path).unwrap(), original);
            }
        }
    }

    #[test]
    fn label_changes_preserve_metadata_and_clear_removes_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("demo");
        fs::create_dir(&root).unwrap();
        let path = root.join("vm.json");
        let original = json!({"name":"demo","class":"member","slot":0,"egress":[]});
        platform::write_json(&path, &original).unwrap();
        let host = Host {
            vms: dir.path().into(),
            ..Host::default()
        };
        update_label(&host, "demo", Some("Recruiting team")).unwrap();
        assert_eq!(display_name(&host, "demo"), "Recruiting team");
        let updated = platform::read_json(&path).unwrap();
        assert_eq!(updated["label"], json!("Recruiting team"));
        assert_eq!(updated["name"], "demo");
        assert_eq!(updated["class"], original["class"]);
        assert_eq!(updated["slot"], original["slot"]);
        assert_eq!(updated["egress"], original["egress"]);
        update_label(&host, "demo", None).unwrap();
        assert_eq!(display_name(&host, "demo"), "demo");
        let cleared = platform::read_json(&path).unwrap();
        assert!(cleared.get("label").is_none());
        assert_eq!(cleared, original);
        assert!(update_label(&host, "demo", Some("")).is_err());
        assert!(update_label(&host, "demo", Some("bad\nlabel")).is_err());
        assert!(update_label(&host, "missing", Some("ok")).is_err());
    }
}
