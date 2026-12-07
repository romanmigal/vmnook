use crate::cli::{Failure, Result};
use crate::inspect::{config, inventory};
use crate::platform::{self, Host};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const PARTS: &[&str] = &["os", "kernel", "harness", "firecracker"];

pub fn show(host: &Host, name: &str, as_json: bool, preflight: bool, save: bool) -> Result<u8> {
    let vms = config(host)?;
    if !vms.contains_key(name) {
        return Err(Failure::refused(format!(
            "{name}: run sudo vmnook enroll {name} first"
        )));
    }
    if !inventory(host)?.iter().any(|entry| entry["name"] == name) {
        platform::read_json(&host.vms.join(name).join("vm.json"))?;
        return Err(Failure::failed(format!(
            "Mismatched VM metadata for {name}"
        )));
    }
    let root = host.vms.join(name);
    let directory = root.join(".lifecycle");
    let _lock = save
        .then(|| platform::lifecycle_lock(&directory))
        .transpose()?;
    let mut data = collect(host, name, &root, preflight)?;
    if save {
        if let Some(error) = data["error"].as_str() {
            return Err(Failure::failed(format!("{name}: {error}")));
        }
        let payload = json!({
            "recorded_at": crate::audit::now_seconds(), "os": data["os"], "kernel": data["kernel"],
            "harness": data["harness"], "firecracker": data["firecracker"], "template": data["template"]
        });
        let result = platform::write_json(&directory.join("versions.json"), &payload);
        crate::audit::emit(
            "versions.recorded",
            name,
            if result.is_ok() { "ok" } else { "failed" },
            result.is_err().then_some("operation_failed"),
            PARTS
                .iter()
                .map(|key| ((*key).to_owned(), data[key]["value"].clone()))
                .collect::<serde_json::Map<String, Value>>()
                .into(),
        );
        result?;
        data["recorded"] = payload;
    }
    if as_json {
        crate::json::print_sorted(data)?;
        return Ok(0);
    }
    println!("{name}: {}", data["state"].as_str().unwrap_or("unknown"));
    for key in PARTS {
        let item = &data[key];
        println!(
            "  {key}: {} ({})",
            item["value"].as_str().unwrap_or("unknown"),
            item["source"].as_str().unwrap_or("unknown")
        );
        for key in ["note", "reason"] {
            if let Some(text) = item[key].as_str() {
                println!("    {text}");
            }
        }
    }
    if data["recorded"].is_null() {
        println!("  recorded: unknown (no .lifecycle/versions.json)");
    } else {
        let mut recorded = data["recorded"].clone();
        let same = PARTS
            .iter()
            .all(|key| recorded[key]["value"] == data[key]["value"]);
        crate::json::sort(&mut recorded);
        println!(
            "  recorded: {} ({})",
            if same { "match" } else { "mismatch" },
            crate::json::python_json(&recorded, true)?
        );
    }
    if !preflight {
        return Ok(0);
    }
    let report = &data["preflight"];
    if report.is_null() {
        return Err(Failure::failed("'preflight'"));
    }
    let backup = &report["backup"];
    println!(
        "  backup: {} ({})",
        backup["state"].as_str().unwrap_or_default(),
        backup["reason"]
            .as_str()
            .or(backup["path"].as_str())
            .unwrap_or_default()
    );
    println!(
        "  snapshot: {}",
        if report["snapshot_present"] == true {
            "present"
        } else {
            "none"
        }
    );
    println!(
        "  resume: {}",
        report["resume"].as_str().unwrap_or_default()
    );
    println!(
        "  restore: {}",
        report["restore"].as_str().unwrap_or_default()
    );
    let ready = report["ready"] == true;
    println!("  preflight: {}", if ready { "ready" } else { "blocked" });
    Ok(if ready { 0 } else { 1 })
}

fn collect(host: &Host, name: &str, vm: &Path, preflight: bool) -> Result<Value> {
    let state = platform::optional_json(&vm.join(".lifecycle/registry.json"))?
        .unwrap_or_else(|| json!({"phase": "stopped"}));
    let phase = state["phase"].as_str().unwrap_or("unknown");
    if phase == "running" {
        return Ok(
            json!({"name": name, "state": phase, "error": "stop the VM before reading versions"}),
        );
    }
    let storage = host.vms.parent().expect("VM storage mount");
    let template = fs::read_to_string(storage.join("template/versions.txt")).ok();
    let template = template
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty());
    let disk = vm.join("rootfs.ext4");
    let mut result = json!({
        "name": name, "state": phase, "snapshot": state["snapshot"],
        "os": os_release(host, &disk), "kernel": kernel(vm, template),
        "harness": harness(host, &disk, name), "firecracker": firecracker(),
        "template": template, "recorded": recorded(vm)
    });
    if preflight {
        let backup = backup_state(&storage.join("backups").join(name))?;
        let present = backup["state"] == "present";
        let snapshot = crate::inspect::truthy(&state["snapshot"]);
        result["preflight"] = json!({
            "backup": backup, "snapshot_present": snapshot, "ready": present && !snapshot,
            "resume": if snapshot { "blocked until policy bump/abandon" } else { "no active snapshot" },
            "restore": if present { "ready" } else { "blocked: no restorable backup generation" }
        });
    }
    Ok(result)
}

fn unknown(reason: impl AsRef<str>) -> Value {
    json!({"value": "unknown", "source": "unknown", "reason": reason.as_ref()})
}

fn os_release(host: &Host, disk: &Path) -> Value {
    let text = ["/etc/os-release", "/usr/lib/os-release"]
        .into_iter()
        .filter_map(|path| platform::debugfs(host, disk, &format!("cat {path}"), 5))
        .find(|text| !text.is_empty())
        .unwrap_or_default();
    let values: std::collections::BTreeMap<_, _> = text
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            Some((key, value.trim().trim_matches('"')))
        })
        .collect();
    let version = values.get("VERSION_ID").copied();
    match values
        .get("PRETTY_NAME")
        .copied()
        .filter(|value| !value.is_empty())
        .or(version.filter(|value| !value.is_empty()))
    {
        Some(value) => json!({"value": value, "source": "probed", "version_id": version}),
        None => unknown("no /etc/os-release in the disk"),
    }
}

fn kernel(vm: &Path, template: Option<&str>) -> Value {
    let Some(version) = template.and_then(|text| {
        text.split("kernel ")
            .skip(1)
            .filter_map(|tail| tail.split([';', ' ', '\n', '\t']).next())
            .find(|version| version.as_bytes().first().is_some_and(u8::is_ascii_digit))
    }) else {
        return unknown("no kernel version in template versions.txt");
    };
    let config = platform::read_json(&vm.join("firecracker.json")).unwrap_or(Value::Null);
    json!({"value": version, "source": "template", "kernel_image": config["boot-source"]["kernel_image_path"],
           "note": "shared template kernel, not a per-VM manifest"})
}

fn harness(host: &Host, disk: &Path, vm: &str) -> Value {
    for path in [
        &format!("/home/{vm}/.local/lib/node_modules/@deepseek-ai/dsh/package.json"),
        "/opt/harness/lib/node_modules/@deepseek-ai/dsh/package.json",
        "/opt/harness/package.json",
    ] {
        let value = platform::debugfs(host, disk, &format!("cat {path}"), 5)
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .unwrap_or(Value::Null);
        if let Some(version) = value["version"]
            .as_str()
            .filter(|version| !version.is_empty())
        {
            return json!({"value": version, "source": "probed", "path": path});
        }
    }
    unknown("Harness package.json not found")
}

fn firecracker() -> Value {
    let binary = [
        "/usr/local/sbin/firecracker",
        "/usr/local/bin/firecracker",
        "/usr/sbin/firecracker",
        "/usr/bin/firecracker",
    ]
    .into_iter()
    .map(Path::new)
    .find(|path| path.is_file());
    let Some(binary) = binary else {
        return unknown("firecracker binary not on PATH");
    };
    let output = match platform::run(binary, &["--version"], Duration::from_secs(5)) {
        Ok(output) if output.status.success() => output,
        Ok(output) => return unknown(format!("{} --version: {}", binary.display(), output.status)),
        Err(error) => return unknown(error.to_string()),
    };
    let text = if output.stdout.is_empty() {
        &output.stderr
    } else {
        &output.stdout
    };
    let text = String::from_utf8_lossy(text);
    let first = text.lines().next().unwrap_or_default();
    let version = first
        .split_once("Firecracker")
        .and_then(|(_, tail)| tail.split_whitespace().next())
        .map(|value| value.trim_start_matches('v'))
        .filter(|value| value.as_bytes().first().is_some_and(u8::is_ascii_digit))
        .unwrap_or(first.trim());
    json!({"value": version, "source": "host", "binary": binary})
}

fn recorded(vm: &Path) -> Value {
    let path = vm.join(".lifecycle/versions.json");
    if !path.is_file() {
        return Value::Null;
    }
    match platform::read_json(&path) {
        Ok(value) if value.is_object() => value,
        Ok(_) => json!({"state": "invalid", "reason": "versions.json is not an object"}),
        Err(_) => json!({"state": "invalid", "reason": "versions.json is not valid JSON"}),
    }
}

fn backup_state(root: &Path) -> Result<Value> {
    if !root.is_dir() {
        return Ok(json!({"state": "missing", "reason": "no backup directory"}));
    }
    let entries = root
        .read_dir()?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<PathBuf>>>()?;
    let Some(path) = entries.into_iter().filter(|path| path.is_dir()).max() else {
        return Ok(json!({"state": "missing", "reason": "no backup generations"}));
    };
    Ok(json!({"state": "present", "path": path, "manifest": path.join("manifest.json").is_file()}))
}
