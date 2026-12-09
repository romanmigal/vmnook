use crate::cli::{Failure, Result};
use crate::inspect::{config, inventory};
use crate::platform::{self, Host};
use serde_json::{Value, json};
use std::path::Path;
use std::time::Duration;

const PARTS: &[&str] = &["os", "kernel", "harness", "firecracker"];

pub fn show(
    host: &Host,
    name: &str,
    as_json: bool,
    preflight: bool,
    save: bool,
    verify: bool,
) -> Result<u8> {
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
    let _lock = (save || preflight)
        .then(|| platform::lifecycle_lock(&directory))
        .transpose()?;
    let mut data = collect(host, name, &root, preflight, verify)?;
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
        let blocked = preflight && data["preflight"]["ready"] != true;
        crate::json::print_sorted(data)?;
        return Ok(u8::from(blocked));
    }
    println!("{name}: {}", data["state"].as_str().unwrap_or("unknown"));
    if let Some(error) = data["error"].as_str() {
        println!("  {error}");
    }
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
    if data["error"].is_string() {
        println!("  recorded: unknown (versions were not read)");
    } else if data["recorded"].is_null() {
        println!("  recorded: unknown (no .lifecycle/versions.json)");
    } else {
        let verdict = compare_recorded(&data, &data["recorded"]);
        let mut recorded = data["recorded"].clone();
        crate::json::sort(&mut recorded);
        println!(
            "  recorded: {verdict} ({})",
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

fn compare_recorded(current: &Value, recorded: &Value) -> &'static str {
    let mut comparable = 0;
    for key in PARTS {
        let known = |item: &Value| {
            item["value"]
                .as_str()
                .is_some_and(|value| !matches!(value, "" | "unknown"))
        };
        if !known(&current[key]) || !known(&recorded[key]) {
            continue;
        }
        comparable += 1;
        let provenance = match *key {
            "kernel" => Some("kernel_image"),
            "firecracker" => Some("binary"),
            _ => None,
        };
        if current[key]["value"] != recorded[key]["value"]
            || provenance.is_some_and(|field| current[key][field] != recorded[key][field])
        {
            return "mismatch";
        }
    }
    if comparable == PARTS.len() {
        "match"
    } else {
        "unknown (incomplete comparison)"
    }
}

fn collect(host: &Host, name: &str, vm: &Path, preflight: bool, verify: bool) -> Result<Value> {
    let state = platform::optional_json(&vm.join(".lifecycle/registry.json"))?
        .unwrap_or_else(|| json!({"phase": "stopped"}));
    let phase = state["phase"].as_str().unwrap_or("unknown");
    let storage = host.vms.parent().expect("VM storage mount");
    let mut result = json!({"name": name, "state": phase, "snapshot": state["snapshot"]});
    let offline = matches!(phase, "stopped" | "suspended")
        && !host.alive(&state["process"])
        && crate::policy::confirmed_stopped(host, name)?;
    if offline {
        let disk = vm.join("rootfs.ext4");
        let (kernel, template) = kernel(vm);
        result["os"] = os_release(host, &disk);
        result["kernel"] = kernel;
        result["harness"] = harness(host, &disk, name);
        result["firecracker"] = firecracker(host, name);
        result["template"] = json!(template);
        result["recorded"] = recorded(vm);
    } else {
        result["error"] =
            json!("stop the VM and finish any lifecycle recovery before reading versions");
    }
    if preflight {
        let snapshot = crate::inspect::truthy(&state["snapshot"]);
        let safe = offline && phase == "stopped" && !snapshot;
        let backup = backup_state(&storage.join("backups"), name, verify && safe)?;
        let ready = safe && backup["state"] == "verified";
        let restore = if snapshot {
            "blocked: active snapshot"
        } else if !safe {
            "blocked: VM must be stopped and out of recovery"
        } else if ready {
            "ready"
        } else if backup["state"] == "detected" {
            "unverified: run with --verify-backup"
        } else {
            "blocked: no verified backup generation"
        };
        result["preflight"] = json!({
            "backup": backup, "snapshot_present": snapshot, "ready": ready,
            "resume": if snapshot { "blocked until policy bump/abandon" } else { "no active snapshot" },
            "restore": restore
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

fn kernel(vm: &Path) -> (Value, Option<String>) {
    let config = platform::read_json(&vm.join("firecracker.json")).unwrap_or(Value::Null);
    let Some(path) = config["boot-source"]["kernel_image_path"].as_str() else {
        return (unknown("no kernel path in firecracker.json"), None);
    };
    let report = || -> Result<(Value, String)> {
        let path = Path::new(path);
        if !path.is_absolute() {
            return Err(Failure::failed("kernel image path is relative"));
        }
        let kernel = path.canonicalize()?;
        let versions = crate::factory::image::kernel_versions(&kernel)?;
        let version = versions
            .split("kernel ")
            .skip(1)
            .filter_map(|tail| tail.split([';', ' ', '\n', '\t']).next())
            .find(|version| version.as_bytes().first().is_some_and(u8::is_ascii_digit))
            .ok_or_else(|| Failure::failed("no kernel version in verified versions.txt"))?;
        let item = json!({"value": version, "source": "template", "kernel_image": path,
                          "manifest": kernel.with_file_name("SHA256SUMS")});
        Ok((item, versions.trim().to_owned()))
    };
    match report() {
        Ok((item, template)) => (item, Some(template)),
        Err(error) => {
            let mut item = unknown(error.message);
            item["kernel_image"] = json!(path);
            (item, None)
        }
    }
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

fn firecracker(host: &Host, name: &str) -> Value {
    let unit = format!("firecracker-{name}.service");
    if crate::enrollment::check_unit(host, name, &unit, "launch", true).is_err() {
        return unknown(format!("cannot identify the executable selected by {unit}"));
    }
    let binary = &host.firecracker;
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
    let Some(first) = text.lines().map(str::trim).find(|line| !line.is_empty()) else {
        return unknown(format!(
            "{} --version returned no version",
            binary.display()
        ));
    };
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

fn backup_state(store: &Path, vm: &str, verify: bool) -> Result<Value> {
    let Some((id, _)) = crate::backup::latest(store, vm)? else {
        return Ok(
            json!({"state": "missing", "reason": "no committed generation with a valid manifest"}),
        );
    };
    let path = store.join(vm).join(&id);
    match crate::backup::restore::verify_generation(store, vm, &id, verify) {
        Ok(()) if verify => Ok(json!({"state": "verified", "path": path})),
        Ok(()) => Ok(json!({"state": "detected", "path": path})),
        Err(error) => Ok(json!({"state": "invalid", "path": path, "reason": error.message})),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    fn fixture_backup(store: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let vm = store.join("demo");
        let generation = vm.join("20260101T000000Z-000001");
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

    fn program(path: &Path, text: &str) {
        fs::write(path, format!("#!/bin/sh\n{text}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn compares_only_known_versions_and_checks_executable_paths() {
        let mut current = json!({
            "kernel":{"value":"unknown","kernel_image":"/vmlinux"},
            "firecracker":{"value":"unknown","binary":"/fc"},
        });
        assert_eq!(
            compare_recorded(&current, &current),
            "unknown (incomplete comparison)"
        );
        current["os"] = json!({"value":"release"});
        assert_eq!(
            compare_recorded(&current, &current),
            "unknown (incomplete comparison)"
        );
        current["harness"] = json!({"value":"1.0"});
        current["kernel"]["value"] = json!("6.12");
        current["firecracker"]["value"] = json!("1.18");
        assert_eq!(compare_recorded(&current, &current), "match");
        let mut previous = current.clone();
        previous["firecracker"]["binary"] = json!("/old-fc");
        assert_eq!(compare_recorded(&current, &previous), "mismatch");
        previous["firecracker"]["value"] = json!("unknown");
        assert_eq!(
            compare_recorded(&current, &previous),
            "unknown (incomplete comparison)"
        );
        previous["harness"]["value"] = json!("0.9");
        assert_eq!(compare_recorded(&current, &previous), "mismatch");
    }

    #[test]
    fn preflight_detects_separately_from_verifying_and_blocks_active_snapshots() {
        let fixture = tempfile::tempdir().unwrap();
        let storage = fixture.path();
        let store = storage.join("backups");
        assert_eq!(
            backup_state(&store, "demo", false).unwrap()["state"],
            "missing"
        );
        fs::create_dir_all(store.join("demo/.incomplete-demo")).unwrap();
        assert_eq!(
            backup_state(&store, "demo", true).unwrap()["state"],
            "missing"
        );
        let (generation, chunk) = fixture_backup(&store);

        let vm = storage.join("vms/demo");
        fs::create_dir_all(vm.join(".lifecycle")).unwrap();
        let ctl = storage.join("ctl");
        program(&ctl, "printf 'MainPID=0\\nActiveState=inactive\\n'");
        let host = Host {
            vms: storage.join("vms"),
            systemctl: ctl,
            ..Host::default()
        };
        let report = || collect(&host, "demo", &vm, true, true).unwrap()["preflight"].clone();
        assert_eq!(report()["restore"], "ready");
        assert_eq!(report()["backup"]["path"], json!(generation));
        assert_eq!(
            collect(&host, "demo", &vm, true, false).unwrap()["preflight"]["ready"],
            false
        );

        let registry = vm.join(".lifecycle/registry.json");
        platform::write_json(
            &registry,
            &json!({"phase":"suspended","snapshot":"snapshot-present"}),
        )
        .unwrap();
        let active = report();
        assert_eq!(active["ready"], false);
        assert_eq!(active["restore"], "blocked: active snapshot");
        assert_eq!(active["backup"]["state"], "detected");
        platform::write_json(&registry, &json!({"phase":"stopped"})).unwrap();

        fs::write(&chunk, "same").unwrap();
        assert_eq!(report()["ready"], false);
        assert!(
            report()["backup"]["reason"]
                .as_str()
                .unwrap()
                .contains("checksum mismatch")
        );
        fs::remove_file(chunk).unwrap();
        assert_eq!(report()["backup"]["state"], "invalid");
        assert_eq!(report()["ready"], false);
        fs::write(generation.join("manifest.json"), "{").unwrap();
        assert_eq!(report()["backup"]["state"], "missing");
        assert_eq!(report()["ready"], false);
    }

    #[test]
    fn versions_follow_the_vm_kernel_and_native_runtime_selection() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let fixture = tempfile::tempdir_in("/root").unwrap();
        let root = fixture.path();
        let vm = root.join("demo");
        fs::create_dir(&vm).unwrap();
        let select = |path: &Path| {
            platform::write_json(
                &vm.join("firecracker.json"),
                &json!({
                    "boot-source":{"kernel_image_path":path}
                }),
            )
            .unwrap();
        };
        for version in ["5.10.1", "6.12.3"] {
            let bundle = root.join(format!("release-{version}"));
            fs::create_dir(&bundle).unwrap();
            let versions = format!("kernel {version}\n");
            let binary = format!("binary {version}");
            let kernel_path = bundle.join("vmlinux");
            fs::write(&kernel_path, &binary).unwrap();
            fs::write(bundle.join("versions.txt"), &versions).unwrap();
            fs::write(
                bundle.join("SHA256SUMS"),
                format!(
                    "{}  vmlinux\n{}  versions.txt\n",
                    crate::identity::sha256(binary.as_bytes()),
                    crate::identity::sha256(versions.as_bytes()),
                ),
            )
            .unwrap();
            select(&kernel_path);
            let item = kernel(&vm).0;
            assert_eq!(item["value"], version);
            assert_eq!(item["manifest"], json!(bundle.join("SHA256SUMS")));
        }
        let old = vm.join("vmlinux");
        fs::write(&old, "custom").unwrap();
        select(&old);
        let old_version = kernel(&vm).0;
        assert_eq!(old_version["value"], "unknown");
        assert_eq!(old_version["kernel_image"], json!(old));

        let preferred = root.join("legacy-firecracker");
        let release = root.join("release-firecracker");
        let systemctl = root.join("systemctl");
        program(
            &systemctl,
            "echo 'ExecStart=/usr/local/bin/vmnook host vm-lifecycle launch demo'",
        );
        program(&release, "echo 'Firecracker v1.2.3'");
        let mut host = Host {
            firecracker: platform::select_firecracker(&preferred, &release),
            systemctl,
            ..Host::default()
        };
        assert_eq!(firecracker(&host, "demo")["value"], "1.2.3");
        program(&preferred, "echo 'Firecracker v4.5.6'");
        host.firecracker = platform::select_firecracker(&preferred, &release);
        let current = firecracker(&host, "demo");
        assert_eq!(current["value"], "4.5.6");
        assert_eq!(current["binary"], json!(preferred));
        program(&host.systemctl, "echo 'ExecStart=/another/firecracker'");
        assert_eq!(firecracker(&host, "demo")["value"], "unknown");
    }
}
