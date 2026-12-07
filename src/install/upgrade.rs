use crate::{
    cli::{Failure, Result},
    identity::sha256,
    inspect::{self, truthy},
    platform::{self, Host},
};
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const LEGACY_NETWORK_PREFIXES: &[&str] = &[
    "5066a4ea345919f2e2201b204fd3cd7ab53339a9c1f48d5757d41d5c7f1106b7",
    "e8e67d034fb699bb0631bd012bd2eb3d21dbeb3626177e7a3270eece2a4205fc",
    "f9d4ee5e761145ee05b94beb63a945dbcfa8df4f9cd38ff1115e061a29f20d16",
];

pub fn command() -> Command {
    Command::new("install-vmnook-entry")
        .arg(path_option("ssd", "/srv/ssd"))
        .arg(path_option("config", "/etc/vm-lifecycle.json"))
        .arg(path_option("gateway-config-dir", "/etc/harness-gateway"))
        .arg(path_option("units-dir", "/etc/systemd/system"))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("preserve-gateway-state")
                .long("preserve-gateway-state")
                .conflicts_with("upgrade")
                .hide(true)
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("upgrade")
                .long("upgrade")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("rollback")
                .long("rollback")
                .requires("upgrade")
                .conflicts_with("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("adopt-test")
                .long("adopt-test")
                .value_name("NAME")
                .requires("upgrade")
                .conflicts_with("rollback")
                .help("Adopt a known classless test VM with an empty egress allowlist"),
        )
}

fn path_option(name: &'static str, default: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .default_value(default)
        .value_parser(value_parser!(PathBuf))
}

pub fn dispatch(args: &ArgMatches) -> Result<u8> {
    if !cfg!(target_os = "linux") || unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed(
            "install-vmnook-entry: This installer requires root on Linux",
        ));
    }
    let argument = |name| args.get_one::<PathBuf>(name).unwrap();
    let ssd = argument("ssd");
    let host = Host {
        vms: ssd.join("vms"),
        config: argument("config").clone(),
        gateway: argument("gateway-config-dir").clone(),
        units: argument("units-dir").clone(),
        ..Host::default()
    };
    if args.get_flag("upgrade") {
        let adopt = args.get_one::<String>("adopt-test").map(String::as_str);
        if args.get_flag("dry-run") {
            let result = preflight(&host, ssd, adopt)?;
            if result == 0 {
                cutover::check_plan(&host, ssd, adopt)?;
            } else if let Err(error) = cutover::check_plan(&host, ssd, adopt) {
                eprintln!("Additional upgrade plan blocker: {}", error.message);
            }
            return Ok(result);
        }
        if args.get_flag("rollback")
            || ssd.join(".vmnook-upgrade").exists()
            || (preflight(&host, ssd, adopt)? == 0 && {
                cutover::check_plan(&host, ssd, adopt)?;
                true
            })
        {
            cutover::run(&host, ssd, args.get_flag("rollback"), adopt)
        } else {
            Ok(3)
        }
    } else {
        super::entry::run(
            &host,
            ssd,
            args.get_flag("dry-run"),
            args.get_flag("preserve-gateway-state"),
        )
    }
}

fn preflight(host: &Host, ssd: &Path, adopt: Option<&str>) -> Result<u8> {
    super::entry::mounted(host, ssd)?;
    let config = inspect::config(host)?;
    let vms: BTreeMap<_, _> = inspect::inventory(host)?
        .into_iter()
        .map(|meta| (meta["name"].as_str().unwrap().to_owned(), meta))
        .collect();
    let names: BTreeSet<_> = config.keys().chain(vms.keys()).collect();
    if let Some(name) = adopt {
        if !inspect::vm_name(name) || config.contains_key(name) || !vms.contains_key(name) {
            return Err(Failure::refused(format!(
                "{name}: expected an unmanaged test VM"
            )));
        }
        println!("{name}: adopt as test with no allowed egress");
    }
    println!("Upgrade preflight for {}", ssd.display());
    let mut blocked = 0;
    for name in names {
        let options = config.get(name);
        let Some(meta) = vms.get(name) else {
            println!("{name}: blocked; lifecycle config exists without VM files");
            blocked += 1;
            continue;
        };
        let root = host.vms.join(name);
        let lifecycle = root.join(".lifecycle");
        let record = platform::optional_json(&lifecycle.join("enrollment.json"));
        let kind = match (options, &record) {
            (Some(_), Ok(Some(record))) if record["state"] == "complete" => "enrolled",
            (Some(_), _) => "configured",
            (None, _) if meta.get("class").is_none() => "legacy",
            (None, _) => "unmanaged",
        };
        let problems = blockers(host, name, &root, meta, adopt == Some(name.as_str()));
        if problems.is_empty() {
            println!("{name}: {kind}; no preflight blockers");
        } else {
            blocked += 1;
            println!("{name}: {kind}; blocked");
            for problem in problems {
                println!("  {problem}");
            }
        }
        let gateway = host.gateway.join(format!("{name}.json"));
        if gateway.is_file() {
            println!("  Gateway config: {}", gateway.display());
        }
    }
    for unit in [
        "vm-lifecycle.service",
        "harness-gateway@.service",
        "vmnook-model-proxy.service",
        "vmnook-alerts.service",
        "vmnook-alert-sink.service",
        "backup-to-synology.service",
        "backup-to-synology.timer",
        "backup-to-synology-timer.service",
    ] {
        let path = host.units.join(unit);
        match fs::symlink_metadata(&path) {
            Ok(info) => println!(
                "{unit}: {}",
                if info.is_file() && info.uid() == 0 && info.mode() & 0o022 == 0 {
                    "present"
                } else {
                    "unsafe ownership or file type"
                }
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }
    if blocked != 0 {
        println!("Resolve the listed VM blockers before migration.");
        return Ok(3);
    }
    println!("Preflight complete. Stop operator activity before applying the staged release.");
    Ok(0)
}

fn blockers(host: &Host, name: &str, root: &Path, meta: &Value, adopt: bool) -> Vec<String> {
    let mut result = Vec::new();
    if truthy(&meta["slot_transaction"]) {
        result.push(format!(
            "pending slot transaction; run vmnook slot reconcile {}",
            meta["slot"]
        ));
    }
    if !fs::symlink_metadata(root)
        .is_ok_and(|info| info.is_dir() && info.uid() == 0 && info.mode() & 0o7777 == 0o700)
    {
        result.push("VM directory must be root-owned with mode 0700".into());
        return result;
    }
    let dir = root.join(".lifecycle");
    if fs::symlink_metadata(&dir)
        .is_ok_and(|info| !info.is_dir() || info.uid() != 0 || info.mode() & 0o7777 != 0o700)
    {
        result.push("unsafe lifecycle directory".into());
        return result;
    }
    match private_json(&dir.join("registry.json")) {
        Ok(Some(state)) => {
            if truthy(&state["snapshot"]) || state["phase"] == "suspended" {
                result.push("active snapshot; resume and stop with the existing controller before upgrading".into());
            } else if state["phase"] != "stopped" && !(adopt && legacy_test::stale(host, &state)) {
                result.push(format!(
                    "registry phase {}; stop with the existing controller",
                    state["phase"]
                ));
            }
            if matches!(
                state["request"]["status"].as_str(),
                Some("in-flight" | "uncertain")
            ) {
                result.push("lifecycle request in flight or unresolved; inspect it with the existing controller".into());
            }
            if host.alive(&state["process"]) {
                result.push("recorded Firecracker process remains alive".into());
            }
        }
        Ok(None) => (),
        Err(_) => result.push("unreadable lifecycle registry".into()),
    }
    match private_json(&dir.join("waiting.json")) {
        Ok(Some(queue))
            if queue
                .as_object()
                .is_some_and(|queue| queue.values().any(|entry| host.alive(&entry["process"]))) =>
        {
            result.push("requests queued for lifecycle admission".into());
        }
        Ok(Some(queue)) if !queue.is_object() => result.push("invalid lifecycle queue".into()),
        Err(_) => result.push("unreadable lifecycle queue".into()),
        _ => (),
    }
    match host.unit_state(name) {
        Ok(state) if state == "inactive" => (),
        Ok(state) => result.push(format!("Firecracker systemd state: {state}")),
        Err(_) => result.push("could not confirm inactive Firecracker unit".into()),
    }
    match platform::open_owned(&root.join("network.sh"), 0o022, false)
        .and_then(|file| platform::read_bounded(file, 64 << 10))
        .ok()
        .and_then(|bytes| {
            if adopt {
                legacy_test::network(&bytes, meta)
            } else {
                network_record(&bytes, meta)
            }
        }) {
        Some(_) => (),
        None => result.push(
            "unrecognized network.sh; review the original assignment before migration".into(),
        ),
    }
    result
}

fn private_json(path: &Path) -> std::result::Result<Option<Value>, String> {
    let file = match platform::open_owned(path, 0o077, false) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let bytes = platform::read_bounded(file, 16 << 20).map_err(|error| error.to_string())?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| error.to_string())
}

pub(crate) fn network_record(bytes: &[u8], meta: &Value) -> Option<Value> {
    let name = meta["name"].as_str()?;
    let native: Option<Value> = serde_json::from_slice(bytes).ok();
    if meta["slot"].is_null() {
        let expected = serde_json::json!({"schema":1,"name":name,"slot":null});
        return (bytes == b"#!/bin/sh\nexit 1\n" || native.as_ref() == Some(&expected))
            .then_some(expected);
    }
    let slot = u8::try_from(meta["slot"].as_u64()?).ok()?;
    let vm_class = meta["class"].as_str().unwrap_or("member");
    if !matches!(vm_class, "member" | "test" | "service") {
        return None;
    }
    let addresses = crate::network::addresses(slot)?;
    if addresses
        .as_object()?
        .iter()
        .any(|(key, value)| meta[key] != *value)
    {
        return None;
    }
    let tap = addresses["tap"].as_str()?;
    let guest = addresses["guest"].as_str()?;
    let gateway = addresses["gateway"].as_str()?;
    let mac = addresses["mac"].as_str()?;
    let expected = |uplink: &str| {
        serde_json::json!({
            "schema":1,"name":name,"slot":slot,"tap":tap,"guest":guest,
            "gateway":gateway,"mac":mac,"class":vm_class,"uplink":uplink
        })
    };
    if let Some(record) = native {
        let uplink = record["uplink"]
            .as_str()
            .filter(|name| crate::network::valid_uplink(name))?;
        return (record == expected(uplink)).then_some(record);
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let (prefix, call) = text.rsplit_once("\napply_network_policy(")?;
    let fingerprint = sha256(format!("{prefix}\napply_network_policy(").as_bytes());
    if !LEGACY_NETWORK_PREFIXES.contains(&fingerprint.as_str()) {
        return None;
    }
    let call = call.strip_prefix(&format!("Path(__file__).with_name('vm.json'), '{name}', "))?;
    let suffix = format!("', '{vm_class}')\n");
    let uplink = [
        format!(
            "{{'tap': '{tap}', 'gateway': '{gateway}', 'guest': '{guest}', 'mac': '{mac}'}}, '"
        ),
        format!(
            "{{'tap': '{tap}', 'guest': '{guest}', 'gateway': '{gateway}', 'mac': '{mac}'}}, '"
        ),
        format!("{{'tap': '{tap}', 'guest': '{guest}', 'gateway': '{gateway}'}}, '"),
    ]
    .iter()
    .find_map(|prefix| call.strip_prefix(prefix)?.strip_suffix(&suffix))?;
    crate::network::valid_uplink(uplink).then(|| expected(uplink))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_reference_network_fingerprint_pins_uplink_without_executing_code() {
        let metadata = json!({"name":"example","slot":63,"class":"service","tap":"tap63","guest":"172.16.0.254",
            "gateway":"172.16.0.253","mac":"06:00:ac:10:00:fe"});
        let fixture = include_bytes!("../../tests/fixtures/reference/network-slot63.txt");
        let record = network_record(fixture, &metadata).unwrap();
        assert_eq!(record["uplink"], "eno1");
        assert_eq!(record["slot"], 63);
        let variant = std::str::from_utf8(fixture).unwrap().replace(
            "'gateway': '172.16.0.253', 'guest': '172.16.0.254', 'mac': '06:00:ac:10:00:fe'",
            "'guest': '172.16.0.254', 'gateway': '172.16.0.253'",
        );
        assert_ne!(variant.as_bytes(), fixture);
        assert_eq!(
            network_record(variant.as_bytes(), &metadata),
            Some(record.clone())
        );
        assert_eq!(
            network_record(&serde_json::to_vec(&record).unwrap(), &metadata),
            Some(record)
        );
        let mut modified = fixture.to_vec();
        modified[0] = b' ';
        assert!(network_record(&modified, &metadata).is_none());
        let mut changed = metadata.clone();
        changed["guest"] = json!("172.16.0.250");
        assert!(network_record(fixture, &changed).is_none());
        let unset = network_record(
            b"#!/bin/sh\nexit 1\n",
            &json!({"name":"example","slot":null}),
        )
        .unwrap();
        assert_eq!(unset, json!({"schema":1,"name":"example","slot":null}));
    }
}
mod cutover;
mod legacy_test;
