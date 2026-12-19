use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    cli::{Failure, Result},
    identity::{hex, sha256},
    inspect,
    platform::{self, Host},
};

const BIN: &str = "/usr/local/bin/vmnook";
const OLD_BIN: &str = "90fc7e6a4c392e81a41c5281ec8e9ce1742c9ff4fb9468c2455c3912e8f66b92";
const OLD_CTL: &str = "/usr/bin/python3 /usr/local/libexec/vm-lifecycle.py";
const NEW_CTL: &str = "/usr/local/bin/vmnook host vm-lifecycle";

#[derive(Deserialize, Serialize)]
struct Journal {
    schema: u8,
    phase: Phase,
    config: PathBuf,
    units: PathBuf,
    gateway: PathBuf,
    release: String,
    vms: Vec<String>,
    #[serde(default)]
    adopt_test: Option<String>,
    services: Vec<Service>,
    files: Vec<Asset>,
}

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize)]
enum Phase {
    Prepared,
    Activating,
    Applied,
    RollingBack,
    RestoringActivation,
    RolledBack,
}

#[derive(Deserialize, Serialize)]
struct Asset {
    path: PathBuf,
    mode: u32,
    old_mode: Option<u32>,
    disk: bool,
}

#[derive(Deserialize, Serialize)]
struct Service {
    name: String,
    active: bool,
    enabled: bool,
}

pub(super) fn run(host: &Host, ssd: &Path, rollback: bool, adopt: Option<&str>) -> Result<u8> {
    let path = ssd.join(".vmnook-upgrade");
    let journal_path = path.join("journal.json");
    super::super::entry::mounted(host, ssd)?;
    for directory in [
        ssd,
        &host.vms,
        &host.units,
        host.config.parent().unwrap(),
        Path::new("/usr/local/bin"),
    ] {
        safe_directory(directory)?;
    }
    let entries = inspect::inventory(host)?;
    let names = entries
        .iter()
        .map(|meta| meta["name"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    let _admission: Vec<_> = names
        .iter()
        .map(|name| {
            let state = host.vms.join(name).join(".lifecycle");
            if state
                .symlink_metadata()
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            {
                match fs::DirBuilder::new().mode(0o700).create(&state) {
                    Ok(()) => (),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                    Err(error) => return Err(error.into()),
                }
            }
            if !state
                .symlink_metadata()
                .is_ok_and(|info| info.is_dir() && info.uid() == 0 && info.mode() & 0o7777 == 0o700)
            {
                return Err(Failure::refused(format!(
                    "{name}: unsafe lifecycle directory"
                )));
            }
            platform::try_lifecycle_lock(&state, libc::LOCK_EX)?
                .ok_or_else(|| Failure::refused(format!("{name}: lifecycle operation in progress")))
        })
        .collect::<Result<_>>()?;
    let _assignment = platform::assignment_lock(&host.vms)?;
    let _serial = platform::lock_file(&ssd.join(".vmnook-upgrade.lock"), libc::LOCK_EX, true)?;
    let confirmed = inspect::inventory(host)?;
    if entries != confirmed {
        return Err(Failure::refused(
            "VM inventory changed while acquiring upgrade locks",
        ));
    }
    let mut existing = match path.symlink_metadata() {
        Ok(info) if info.is_dir() && info.uid() == 0 && info.mode() & 0o7777 == 0o700 => {
            let bytes =
                platform::read_bounded(platform::open_owned(&journal_path, 0o077, true)?, 4 << 20)?;
            let journal: Journal = serde_json::from_slice(&bytes)?;
            if journal.schema != 1
                || journal.config != host.config
                || journal.units != host.units
                || journal.gateway != host.gateway
            {
                return Err(Failure::failed(
                    "Use the original upgrade paths for recovery",
                ));
            }
            Some(journal)
        }
        Ok(_) => return Err(Failure::failed("Unsafe upgrade journal directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let previous_adoption = existing
        .as_ref()
        .and_then(|journal| journal.adopt_test.clone());
    if existing.is_some() && adopt.is_some() && adopt != previous_adoption.as_deref() {
        return Err(Failure::refused(
            "Use the original test adoption option for recovery",
        ));
    }
    let adopt = previous_adoption.as_deref().or(adopt);
    let release = fingerprint(File::open("/proc/self/exe")?)?;
    if let Some(journal) = &existing {
        match (rollback, journal.phase) {
            (false, Phase::Applied) if journal.release == release => {
                println!("Already upgraded; rollback copy: {}", path.display());
                return Ok(0);
            }
            (true, Phase::RolledBack) => {
                println!("Already rolled back");
                return Ok(0);
            }
            (
                false,
                Phase::Applied
                | Phase::RolledBack
                | Phase::RollingBack
                | Phase::RestoringActivation,
            ) => {
                return Err(Failure::refused(
                    "An earlier upgrade journal exists; finish rollback or archive it before a new upgrade",
                ));
            }
            (false, Phase::Prepared | Phase::Activating) if release != journal.release => {
                return Err(Failure::refused(
                    "Retry with the same staged ELF or run --upgrade --rollback",
                ));
            }
            _ => (),
        }
        if matches!(
            (rollback, journal.phase),
            (false, Phase::Activating) | (true, Phase::RestoringActivation)
        ) {
            activate(host, &journal.services)?;
            let recovered = existing.as_mut().unwrap();
            recovered.phase = if rollback {
                Phase::RolledBack
            } else {
                Phase::Applied
            };
            save(&journal_path, recovered)?;
            println!("Activation restored");
            return Ok(0);
        }
        if journal.vms != names {
            return Err(Failure::refused(
                "VM inventory changed since upgrade preparation",
            ));
        }
    } else if rollback {
        return Err(Failure::refused("No rollback copy is available"));
    }
    if super::preflight(host, ssd, adopt)? != 0 {
        return Ok(3);
    }
    for name in &names {
        let root = host.vms.join(name);
        let lifecycle = root.join(".lifecycle");
        let retired = adopt == Some(name.as_str())
            && super::private_json(&lifecycle.join("registry.json"))
                .ok()
                .flatten()
                .is_some_and(|state| super::legacy_test::stale(host, &state));
        if retired {
            if !crate::policy::confirmed_stopped(host, name)? {
                return Err(Failure::refused(format!(
                    "{name}: Firecracker is still running"
                )));
            }
            crate::enrollment::require_firecracker_closed(name)?;
        } else {
            crate::enrollment::require_stopped(host, &lifecycle, name)?;
        }
        let disk = root.join("rootfs.ext4");
        let probe = platform::run(
            Path::new("/usr/sbin/losetup"),
            &["-j", path_arg(&disk)?],
            Duration::from_secs(10),
        )?;
        if !probe.status.success() || !probe.stdout.is_empty() {
            return Err(Failure::refused(format!(
                "{name}: guest disk is attached or its mount could not be checked"
            )));
        }
    }

    let mut journal = match existing.take() {
        Some(journal) => journal,
        None => prepare(host, ssd, &path, entries, names, release, adopt)?,
    };
    println!("Rollback copy: {}", path.display());
    if rollback {
        journal.phase = Phase::RollingBack;
        save(&journal_path, &journal)?;
    }
    quiesce(host, &journal.services)?;
    let result =
        publish(host, &path, &journal, rollback).and_then(|_| verify(host, &journal, rollback));
    if let Err(error) = result {
        let _ = quiesce(host, &journal.services);
        return Err(Failure::failed(format!(
            "{}; admissions paused. Retry from the staged ELF or run --upgrade --rollback",
            error.message
        )));
    }
    journal.phase = if rollback {
        Phase::RestoringActivation
    } else {
        Phase::Activating
    };
    save(&journal_path, &journal)?;
    activate(host, &journal.services)?;
    journal.phase = if rollback {
        Phase::RolledBack
    } else {
        Phase::Applied
    };
    save(&journal_path, &journal)?;
    println!(
        "{}",
        if rollback {
            "Upgrade rolled back"
        } else {
            "Upgrade applied"
        }
    );
    Ok(0)
}

fn plan(host: &Host, vms: Vec<String>, release: String, adopt: Option<&str>) -> Journal {
    Journal {
        schema: 1,
        phase: Phase::Prepared,
        config: host.config.clone(),
        units: host.units.clone(),
        gateway: host.gateway.clone(),
        release,
        vms,
        adopt_test: adopt.map(str::to_owned),
        services: Vec::new(),
        files: Vec::new(),
    }
}

fn check_disk_space(host: &Host, ssd: &Path, entries: &[Value]) -> Result<()> {
    let mut total = 0;
    let mut largest = 0;
    for row in entries {
        let disk = host
            .vms
            .join(row["name"].as_str().unwrap())
            .join("rootfs.ext4");
        let allocated = u128::from(
            platform::open_owned(&disk, 0o077, true)?
                .metadata()?
                .blocks(),
        ) * 512;
        total += allocated;
        largest = largest.max(allocated);
    }
    // Both sparse images stay in the journal. Publication replaces one disk
    // at a time, and each migrated image may gain a copy of the new binary.
    let binary = u128::from(fs::metadata("/proc/self/exe")?.len());
    let required = 2 * total + largest + binary * (entries.len() as u128 + 2) + (64 << 20);
    let available = platform::available_space(&File::open(ssd)?)?;
    if available < required {
        return Err(Failure::refused(format!(
            "Insufficient space on {} for upgrade and rollback: need {required} bytes, have {available}",
            ssd.display()
        )));
    }
    Ok(())
}

pub(super) fn check_plan(host: &Host, ssd: &Path, adopt: Option<&str>) -> Result<()> {
    let entries = inspect::inventory(host)?;
    let config = inspect::config(host)?;
    let release = fingerprint(File::open("/proc/self/exe")?)?;
    let mut journal = plan(host, Vec::new(), release, adopt);
    stage_host_units(host, ssd, None, &config, &mut journal)?;
    for row in &entries {
        let name = row["name"].as_str().unwrap();
        stage_vm_units(host, None, row, config.contains_key(name), &mut journal)?;
        let disk = host.vms.join(name).join("rootfs.ext4");
        let probe = platform::run(
            Path::new("/usr/sbin/losetup"),
            &["-j", path_arg(&disk)?],
            Duration::from_secs(10),
        )?;
        if !probe.status.success() || !probe.stdout.is_empty() {
            return Err(Failure::refused(format!(
                "{name}: guest disk is attached or its mount could not be checked"
            )));
        }
    }
    let old = read(Path::new(BIN), 64 << 20)?;
    if old
        .as_ref()
        .is_some_and(|(bytes, _)| sha256(bytes) != OLD_BIN && sha256(bytes) != journal.release)
    {
        return Err(Failure::refused(format!(
            "Unrecognized controller at {BIN}"
        )));
    }
    if !ssd.join(".vmnook-upgrade").try_exists()? {
        check_disk_space(host, ssd, &entries)?;
    }
    Ok(())
}

fn prepare(
    host: &Host,
    ssd: &Path,
    journal_dir: &Path,
    entries: Vec<Value>,
    names: Vec<String>,
    release: String,
    adopt: Option<&str>,
) -> Result<Journal> {
    let config = inspect::config(host)?;
    if config.keys().any(|name| !names.contains(name)) {
        return Err(Failure::refused(
            "Lifecycle config contains a VM without a private disk",
        ));
    }
    // Recheck after acquiring the upgrade and VM locks, before staging files.
    check_disk_space(host, ssd, &entries)?;
    let stage = tempfile::Builder::new()
        .prefix(".vmnook-prepare-")
        .tempdir_in(ssd)?;
    let root = stage.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
    let mut journal = plan(host, names, release, adopt);
    stage_host_units(host, ssd, Some(root), &config, &mut journal)?;
    for row in &entries {
        stage_vm_units(
            host,
            Some(root),
            row,
            config.contains_key(row["name"].as_str().unwrap()),
            &mut journal,
        )?;
    }
    let binary = Path::new(BIN);
    let old = read(binary, 64 << 20)?;
    if old
        .as_ref()
        .is_some_and(|(bytes, _)| sha256(bytes) != OLD_BIN && sha256(bytes) != journal.release)
    {
        return Err(Failure::refused(format!(
            "Unrecognized controller at {BIN}"
        )));
    }
    let staged_bin = platform::read_bounded(File::open("/proc/self/exe")?, 64 << 20)?;
    for row in &entries {
        let name = row["name"].as_str().unwrap();
        let guest = root.join(format!("guest-{name}"));
        if let Err(error) = stage_disk(host, root, &guest, name, config.get(name), &mut journal) {
            // A copy failure cannot leave a mount. Only retain the staging
            // tree if the guest may still be mounted after a migration error.
            let mount = guest.join(".lifecycle/enroll-root");
            if matches!(mount.try_exists(), Ok(false))
                || matches!(crate::enrollment::mount_source(host, &mount), Ok(None))
            {
                return Err(error);
            }
            let path = stage.keep();
            return Err(Failure::failed(format!(
                "{}; preparation retained at {}",
                error.message,
                path.display()
            )));
        }
    }
    stage_bytes(Some(root), &mut journal, binary, old, &staged_bin, 0o755)?;
    inventory(host, root, &config)?;
    save(&root.join("journal.json"), &journal)?;
    File::open(root)?.sync_all()?;
    platform::rename_new(root, journal_dir)?;
    let _ = stage.keep();
    File::open(ssd)?.sync_all()?;
    Ok(journal)
}

fn stage_host_units(
    host: &Host,
    ssd: &Path,
    root: Option<&Path>,
    config: &Map<String, Value>,
    journal: &mut Journal,
) -> Result<()> {
    let ssd_path = path_arg(ssd)?;
    let config_path = path_arg(&host.config)?;
    let gateway_path = path_arg(&host.gateway)?;
    for (name, old, next) in [
        (
            "vm-lifecycle.service",
            include_str!("../../../tests/fixtures/legacy/vm-lifecycle.service"),
            include_str!("../vm-lifecycle.service"),
        ),
        (
            "harness-gateway@.service",
            include_str!("../../../tests/fixtures/legacy/harness-gateway@.service"),
            include_str!("../harness-gateway@.service"),
        ),
    ] {
        let path = host.units.join(name);
        no_dropins(host, name, &[])?;
        let base = |value: &str| {
            value
                .replace("/srv/ssd", ssd_path)
                .replace("/etc/vm-lifecycle.json", config_path)
                .replace("/etc/harness-gateway", gateway_path)
        };
        let next = next
            .replace("@SSD@", ssd_path)
            .replace("@CONFIG@", config_path)
            .replace("@GATEWAY@", gateway_path);
        let previous = read(&path, 64 << 10)?;
        if previous
            .as_ref()
            .is_some_and(|(bytes, _)| bytes != base(old).as_bytes() && bytes != next.as_bytes())
        {
            return Err(Failure::refused(format!(
                "Unrecognized systemd unit: {name}"
            )));
        }
        if previous.is_some() && name == "vm-lifecycle.service" {
            journal.services.push(service(host, name)?);
        }
        if previous.is_some() && name == "harness-gateway@.service" {
            for vm in config.keys() {
                if host.gateway.join(format!("{vm}.json")).is_file() {
                    let unit = format!("harness-gateway@{vm}.service");
                    no_dropins(host, &unit, &[])?;
                    journal.services.push(service(host, &unit)?);
                }
            }
        }
        if previous.is_some() {
            stage_bytes(root, journal, &path, previous, next.as_bytes(), 0o644)?;
        }
    }
    use super::super::vm_units::{ALERT_UNITS, NAS_UNITS};
    let nas_timer = "backup-to-synology.timer";
    let nas_job = "backup-to-synology-timer.service";
    let timer_path = host.units.join(nas_timer);
    let timer = read(&timer_path, 64 << 10)?;
    let legacy_timer = include_str!("../../../tests/fixtures/legacy/backup-to-synology.timer")
        .replace("Unit=backup-to-synology-timer.service\n", "");
    let needs_timer_job = timer
        .as_ref()
        .is_some_and(|(bytes, _)| bytes == legacy_timer.as_bytes())
        && host.units.join("backup-to-synology.service").is_file();
    for &(name, next, old) in NAS_UNITS.iter().chain(ALERT_UNITS) {
        let path = host.units.join(name);
        let previous = read(&path, 64 << 10)?;
        if let Some((bytes, _)) = &previous {
            let alert = name == "vmnook-alerts.service";
            no_dropins(host, name, if alert { &["10-sink.conf"] } else { &[] })?;
            if alert {
                let dropin = host.units.join("vmnook-alerts.service.d/10-sink.conf");
                if let Some((bytes, _)) = read(&dropin, 64 << 10)?
                    && bytes != b"[Unit]\nWants=vmnook-alert-sink.service\nAfter=vmnook-alert-sink.service\n"
                {
                    return Err(Failure::refused("Unrecognized owner-alert sink drop-in"));
                }
            }
            if bytes != old.as_bytes()
                && bytes != next.as_bytes()
                && !(name == nas_timer && needs_timer_job)
            {
                return Err(Failure::refused(format!(
                    "Unrecognized optional systemd unit: {name}"
                )));
            }
            journal.services.push(service(host, name)?);
            stage_bytes(root, journal, &path, previous, next.as_bytes(), 0o644)?;
        } else if name == nas_job && needs_timer_job {
            no_dropins(host, name, &[])?;
            stage_bytes(root, journal, &path, None, next.as_bytes(), 0o644)?;
        }
    }
    let proxy = "vmnook-model-proxy.service";
    let firewall = "vmnook-model-proxy-firewall.service";
    let proxy_path = host.units.join(proxy);
    let firewall_path = host.units.join(firewall);
    let old_proxy = read(&proxy_path, 64 << 10)?;
    let old_firewall = read(&firewall_path, 64 << 10)?;
    if old_proxy.is_some() || old_firewall.is_some() {
        let proxy_data = old_proxy
            .as_ref()
            .ok_or_else(|| Failure::refused("Model proxy service is missing"))?;
        let firewall_data = old_firewall
            .as_ref()
            .ok_or_else(|| Failure::refused("Model proxy firewall unit is missing"))?;
        let template = std::str::from_utf8(&proxy_data.0).map_err(io::Error::other)?;
        let (next_proxy, next_firewall) = crate::proxy::install::upgrade_templates(template)?
            .ok_or_else(|| Failure::refused("Unrecognized model proxy service"))?;
        if firewall_data.0 != next_firewall.as_bytes()
            && sha256(&firewall_data.0)
                != "0c795ba91cb7b8e6f94d81f598f0efcfeaa9b967cc36af982e617936f865f5e7"
        {
            return Err(Failure::refused("Unrecognized model proxy firewall unit"));
        }
        no_dropins(host, proxy, &["10-firewall.conf"])?;
        no_dropins(host, firewall, &[])?;
        let dropin = host.units.join(format!("{proxy}.d/10-firewall.conf"));
        let (data, _) = required(&dropin, 64 << 10)?;
        if data != crate::proxy::install::DROPIN.as_bytes() {
            return Err(Failure::refused(
                "Unrecognized model proxy firewall drop-in",
            ));
        }
        journal.services.push(service(host, firewall)?);
        journal.services.push(service(host, proxy)?);
        stage_bytes(
            root,
            journal,
            &firewall_path,
            old_firewall,
            next_firewall.as_bytes(),
            0o644,
        )?;
        stage_bytes(
            root,
            journal,
            &proxy_path,
            old_proxy,
            next_proxy.as_bytes(),
            0o644,
        )?;
    }

    Ok(())
}

fn stage_vm_units(
    host: &Host,
    stage: Option<&Path>,
    row: &Value,
    managed: bool,
    journal: &mut Journal,
) -> Result<()> {
    let name = row["name"].as_str().unwrap();
    let vm = host.vms.join(name);
    let path = vm.join("network.sh");
    let (bytes, mode) = read(&path, 64 << 10)?
        .ok_or_else(|| Failure::failed(format!("{name}: missing network.sh")))?;
    let adopt = journal.adopt_test.as_deref() == Some(name);
    let record = if adopt {
        super::legacy_test::network(&bytes, row)
    } else {
        super::network_record(&bytes, row)
    }
    .ok_or_else(|| Failure::refused(format!("{name}: unrecognized network.sh")))?;
    if serde_json::from_slice::<Value>(&bytes).ok().as_ref() != Some(&record) {
        let mut next = serde_json::to_vec_pretty(&record)?;
        next.push(b'\n');
        stage_bytes(stage, journal, &path, Some((bytes, mode)), &next, 0o700)?;
    }
    if adopt {
        let path = vm.join("vm.json");
        let previous = required(&path, 64 << 10)?;
        let raw: Value = serde_json::from_slice(&previous.0)?;
        if managed || raw != *row {
            return Err(Failure::refused(format!(
                "{name}: unexpected metadata or enrollment"
            )));
        }
        let next = super::legacy_test::metadata(&raw)
            .ok_or_else(|| Failure::refused(format!("{name}: unexpected test network policy")))?;
        stage_json(stage, journal, &path, previous, &next)?;
        let path = vm.join(".lifecycle/registry.json");
        if let Some(previous) = read(&path, 16 << 20)? {
            let mut state = serde_json::from_slice(&previous.0)?;
            if super::legacy_test::stale(host, &state) {
                state["phase"] = Value::String("stopped".into());
                state["process"] = Value::Null;
                state["idle_since"] = Value::Null;
                stage_json(stage, journal, &path, previous, &state)?;
            }
        }
    }
    let fc = format!("firecracker-{name}.service");
    let network = format!("firecracker-network-{name}.service");
    let native_service = crate::factory::service_unit(host, name, managed);
    let path = host.units.join(&fc);
    let previous = required(&path, 64 << 10)?;
    let old = std::str::from_utf8(&previous.0).map_err(io::Error::other)?;
    use super::super::vm_units;
    let bare_service = crate::factory::service_unit(host, name, false);
    let candidates = [&native_service, &bare_service];
    let service_body = candidates
        .iter()
        .find_map(|expected| {
            vm_units::restore_backup_hook(old, expected, &native_service, name).or_else(|| {
                vm_units::restore_backup_hook(old, &legacy_vm(expected), &native_service, name)
            })
        })
        .or_else(|| {
            let original = super::legacy_test::service(host, name);
            let hook = native_service
                .lines()
                .find(|line| line.starts_with("ExecStopPost="))?;
            if old == original {
                return if adopt {
                    Some(native_service.clone())
                } else if managed {
                    Some(native_service.replace(&format!("{hook}\n"), ""))
                } else {
                    None
                };
            }
            let direct = original
                .lines()
                .find(|line| line.starts_with("ExecStart="))?;
            let historical = original.replace(
                direct,
                &format!("TimeoutStopSec=15\nExecStart={OLD_CTL} launch {name}\n{hook}"),
            );
            if !managed {
                return None;
            }
            vm_units::restore_backup_hook(old, &legacy_vm(&historical), &native_service, name)
        })
        .ok_or_else(|| Failure::refused(format!("{name}: unrecognized Firecracker service")))?;
    stage_bytes(
        stage,
        journal,
        &path,
        Some(previous),
        service_body.as_bytes(),
        0o644,
    )?;
    let network_body = crate::factory::network_unit(name);
    let path = host.units.join(&network);
    let previous = required(&path, 64 << 10)?;
    if previous.0 != network_body.as_bytes()
        && previous.0 != network_body.replace(NEW_CTL, OLD_CTL).as_bytes()
        && previous.0
            != network_body
                .replace(
                    &format!("{NEW_CTL} network {name}"),
                    &format!("{}/network.sh", vm.display()),
                )
                .as_bytes()
    {
        return Err(Failure::refused(format!(
            "{name}: unrecognized Firecracker network unit"
        )));
    }
    stage_bytes(
        stage,
        journal,
        &path,
        Some(previous),
        network_body.as_bytes(),
        0o644,
    )?;
    let mut backup_hooks = usize::from(
        service_body
            .lines()
            .any(|line| line.starts_with("ExecStopPost=")),
    );
    for (unit, entry, allowed) in [
        (
            &fc,
            "launch",
            &[
                "90-vmnook.conf",
                "90-vm-lifecycle.conf",
                "90-isolation.conf",
                "50-vm-disk-backup.conf",
            ][..],
        ),
        (&network, "network", &["90-vmnook.conf"][..]),
    ] {
        let mut allowed = allowed.to_vec();
        let historical = format!("90-{name}.conf");
        if adopt && unit == &fc {
            allowed.push(&historical);
        }
        no_dropins(host, unit, &allowed)?;
        for disk_name in allowed {
            let path = host.units.join(format!("{unit}.d")).join(disk_name);
            let Some(previous) = read(&path, 64 << 10)? else {
                continue;
            };
            let old = std::str::from_utf8(&previous.0).map_err(io::Error::other)?;
            let next = match disk_name {
                filename if adopt && filename == historical => {
                    let next = "[Service]\n";
                    (old == super::legacy_test::launcher(name) || old == next)
                        .then(|| next.to_owned())
                }
                "90-vm-lifecycle.conf" => {
                    let legacy = format!(
                        "[Service]\nExecStart=\nExecStart={OLD_CTL} --config {} launch {name}\n",
                        path_arg(&host.config)?
                    );
                    let next = "[Service]\n";
                    (managed && (old == legacy || old == next)).then(|| next.to_owned())
                }
                "50-vm-disk-backup.conf" => {
                    backup_hooks += 1;
                    vm_units::restore_backup_dropin(old, name)
                }
                "90-isolation.conf" => {
                    vm_units::restore_isolation(old, name, &native_service, path_arg(&vm)?)
                }
                _ => {
                    let next =
                        format!("[Service]\nExecStart=\nExecStart={NEW_CTL} {entry} {name}\n");
                    (managed && (old == next || old == next.replace(NEW_CTL, OLD_CTL)))
                        .then_some(next)
                }
            }
            .ok_or_else(|| {
                Failure::refused(format!(
                    "{name}: unrecognized Firecracker drop-in {disk_name}"
                ))
            })?;
            stage_bytes(
                stage,
                journal,
                &path,
                Some(previous),
                next.as_bytes(),
                0o644,
            )?;
        }
    }
    if backup_hooks != 1 {
        return Err(Failure::refused(format!(
            "{name}: expected exactly one managed stop backup hook"
        )));
    }
    Ok(())
}

fn stage_json(
    stage: Option<&Path>,
    journal: &mut Journal,
    path: &Path,
    previous: (Vec<u8>, u32),
    next: &Value,
) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(next)?;
    bytes.push(b'\n');
    let mode = previous.1;
    stage_bytes(stage, journal, path, Some(previous), &bytes, mode)
}

fn legacy_vm(native: &str) -> String {
    native
        .replace(NEW_CTL, OLD_CTL)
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
}

fn stage_disk(
    host: &Host,
    root: &Path,
    next: &Path,
    name: &str,
    config: Option<&Value>,
    journal: &mut Journal,
) -> Result<()> {
    let path = host.vms.join(name).join("rootfs.ext4");
    let old = platform::open_owned(&path, 0o077, true)?;
    let mode = old.metadata()?.mode() & 0o7777;
    let index = journal.files.len();
    let state = next.join(".lifecycle");
    fs::DirBuilder::new().mode(0o700).create(next)?;
    fs::DirBuilder::new().mode(0o700).create(&state)?;
    let new_disk = next.join("rootfs.ext4");
    copy_sparse(host, &path, &root.join(format!("{index}.old")), mode)?;
    copy_sparse(host, &path, &new_disk, mode)?;
    crate::enrollment::with_guest_disk(host, next, &state, name, |guest| {
        migrate_guest(host, guest, name, config)
    })?;
    fs::rename(new_disk, root.join(format!("{index}.new")))?;
    journal.files.push(Asset {
        path,
        mode,
        old_mode: Some(mode),
        disk: true,
    });
    Ok(())
}

fn migrate_guest(host: &Host, guest: &Path, name: &str, config: Option<&Value>) -> Result<()> {
    let bin = crate::install::guest_directory(guest, &["usr", "local", "bin"])?;
    let units = crate::install::guest_directory(guest, &["etc", "systemd", "system"])?;
    let executable = read(&bin.join("vmnook"), 64 << 20)?;
    let native = executable.as_ref().map(|(bytes, _)| sha256(bytes));
    let validate =
        |path: &Path, legacy: &[&str], expected: Option<&str>, required: bool| -> Result<()> {
            match read(path, 64 << 20)? {
                Some((bytes, _))
                    if legacy.contains(&sha256(&bytes).as_str())
                        || expected.is_some_and(|expected| sha256(&bytes) == expected) =>
                {
                    Ok(())
                }
                None if !required => Ok(()),
                _ => Err(Failure::refused(format!(
                    "{name}: unrecognized guest entry point {}",
                    path.file_name().unwrap().to_string_lossy()
                ))),
            }
        };
    if native.is_some() && native != Some(fingerprint(File::open("/proc/self/exe")?)?) {
        return Err(Failure::refused(format!(
            "{name}: another VMNook guest release is already installed"
        )));
    }
    for (name, legacy) in [
        (
            "dsh-run",
            &["01bf10b25945cefcabd1d566538fa4dd49f021e8526462eacbd95c88e9066448"],
        ),
        (
            "fcnet-setup.sh",
            &["37fcbcd36172df51b8c5531865b52d48cd1317bd35c8a2dde1843a008d337008"],
        ),
        (
            "guest-default-route",
            &["d3289f03adcf3871e561a0f5ff1c9ce5c7a6b6740c9252bb3e5016860a224e49"],
        ),
    ] {
        validate(&bin.join(name), legacy, native.as_deref(), false)?;
    }
    for (name, legacy, data) in [
        (
            "fcnet.service",
            &["3a73bcace69345d2b18a98cd5a0b4500d7ba6052c234e72aa0e44c7eb875628d"],
            include_bytes!("../../guest/fcnet.service").as_slice(),
        ),
        (
            "guest-default-route.service",
            &["33db055143705d5c2685e30806f2948fa95d9e2a3c3285d40c5aca9ca471833a"],
            include_bytes!("../../guest/guest-default-route.service").as_slice(),
        ),
    ] {
        validate(&units.join(name), legacy, Some(&sha256(data)), false)?;
    }
    crate::install::install_factory_guest(host, guest)?;
    let managed = config.is_some();
    for (helper, legacy) in [
        (
            "start-harness-web",
            &[
                "dc3cf929042634d79b72407ad9c210d70a1d15d34906318b5fba559a7dc8c501",
                "1111f56620ac2c68b1ee7c0f8358a4ed29b3b5843dd8275b2f7bb03c071bd360",
            ][..],
        ),
        (
            "check-harness-activity",
            &["5ddc3387d4908985b535c09ce0528c21d048950ec9aa587d4ff3a7c0e0f1ed90"][..],
        ),
        (
            "harness-lifecycle-access",
            &[
                "407426f6fd766075e30d2b90d1ebe38b4c5d5afbf11a0c380fa612e0199b1184",
                "1972023c4657de49f8b20f240cc442b3d0cd1d71e3a3ce7bd9d978ff1f822f27",
                "a9963a03eb84db4716afd53770f7f53070c81e899761152ef252e94ae16516d7",
            ][..],
        ),
    ] {
        validate(&bin.join(helper), legacy, native.as_deref(), managed)?;
    }
    let web = units.join("harness-web@.service");
    validate(
        &web,
        &["a5063da7f57ef451d45631d5514b3f268d703b722c5402af8c890207078ba993"],
        Some(&sha256(include_bytes!("../../guest/harness-web@.service"))),
        managed,
    )?;
    if web.is_file() {
        let user = config
            .and_then(|config| config["ssh"]["user"].as_str())
            .unwrap_or(name);
        crate::install::install_web_at(host, guest, user)?;
        if managed || bin.join("harness-lifecycle-access").is_file() {
            crate::install::install_guest_elf(&bin, &["harness-lifecycle-access"])?;
        }
    }
    Ok(())
}

fn inventory(host: &Host, root: &Path, config: &Map<String, Value>) -> Result<()> {
    let directory = root.join("inventory");
    fs::DirBuilder::new().mode(0o700).create(&directory)?;
    let mut files = BTreeSet::from([host.config.clone()]);
    for (name, entry) in config {
        let gateway = host.gateway.join(format!("{name}.json"));
        if let Some((bytes, _)) = read(&gateway, 1 << 20)? {
            let data: Value = serde_json::from_slice(&bytes)?;
            for field in ["certificate", "key"] {
                if let Some(path) = data[field].as_str().filter(|path| path.starts_with('/')) {
                    files.insert(PathBuf::from(path));
                }
            }
        }
        files.insert(gateway);
        let lifecycle = host.vms.join(name).join(".lifecycle");
        files.insert(lifecycle.join("enrollment.json"));
        files.insert(lifecycle.join("ssh-admin.keys"));
        files.insert(lifecycle.join("ssh-shell"));
        files.insert(lifecycle.join("ssh-shell.pub"));
        files.insert(
            host.config
                .with_file_name("vm-lifecycle")
                .join("policy")
                .join(format!("{name}.json")),
        );
        for field in ["identity", "known_hosts"] {
            if let Some(path) = entry["ssh"][field]
                .as_str()
                .filter(|path| path.starts_with('/'))
            {
                files.insert(PathBuf::from(path));
                if field == "identity" {
                    files.insert(PathBuf::from(format!("{path}.pub")));
                }
            }
        }
    }
    files.insert(host.gateway.join("users.yaml"));
    let mut saved = Vec::new();
    for path in files {
        if let Some((bytes, mode)) = read(&path, 64 << 20)? {
            platform::write_atomic(&directory.join(saved.len().to_string()), &bytes, 0o600)?;
            saved.push((path, mode));
        }
    }
    platform::write_json(&directory.join("files.json"), &serde_json::to_value(saved)?)
}

fn publish(host: &Host, root: &Path, journal: &Journal, rollback: bool) -> Result<()> {
    let mut order: Vec<_> = journal.files.iter().enumerate().collect();
    order.sort_by_key(|(_, asset)| {
        if asset.disk {
            0
        } else if asset.path.ends_with("network.sh") {
            1
        } else if asset.path == Path::new(BIN) {
            3
        } else {
            2
        }
    });
    if rollback {
        order.reverse();
    }
    for (index, asset) in &order {
        match platform::open_owned(&asset.path, 0o022, true) {
            Ok(_) if asset.disk && rollback => (),
            Ok(current) => {
                let mut recognized = false;
                for label in ["old", "new"] {
                    if label == "old" && asset.old_mode.is_none() {
                        continue;
                    }
                    let source =
                        platform::open_owned(&root.join(format!("{index}.{label}")), 0o022, true)?;
                    if super::super::managed::same_bytes(current.try_clone()?, source)? {
                        recognized = true;
                        break;
                    }
                    use std::io::Seek;
                    (&current).rewind()?;
                }
                if !recognized {
                    return Err(Failure::refused(format!(
                        "Upgrade file changed since preparation: {}",
                        asset.path.display()
                    )));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && asset.old_mode.is_none() => (),
            Err(error) => return Err(platform::path_error(error, &asset.path)),
        }
    }
    for (index, asset) in order {
        let mode = if rollback {
            asset.old_mode
        } else {
            Some(asset.mode)
        };
        let parent = asset.path.parent().unwrap();
        safe_directory(parent)?;
        let path = &asset.path;
        if let Some(mode) = mode {
            let label = if rollback { "old" } else { "new" };
            let source = root.join(format!("{index}.{label}"));
            let file = platform::open_owned(&source, 0o022, true)?;
            if platform::open_owned(path, 0o022, true).is_ok_and(|current| {
                current
                    .metadata()
                    .is_ok_and(|meta| meta.mode() & 0o7777 == mode)
                    && super::super::managed::same_bytes(current, file).unwrap_or(false)
            }) {
                continue;
            }
            if asset.disk {
                let staged = tempfile::NamedTempFile::new_in(parent)?;
                copy_sparse(host, &source, staged.path(), mode)?;
                staged.persist(path).map_err(|error| error.error)?;
                File::open(parent)?.sync_all()?;
            } else {
                let payload =
                    platform::read_bounded(platform::open_owned(&source, 0o022, true)?, 64 << 20)?;
                platform::write_atomic(path, &payload, mode)?;
            }
        } else {
            match platform::open_owned(path, 0o022, true) {
                Ok(_) => {
                    fs::remove_file(path)?;
                    File::open(parent)?.sync_all()?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
        }
    }
    ctl(host, &["daemon-reload"])?;
    Ok(())
}

fn verify(host: &Host, journal: &Journal, rollback: bool) -> Result<()> {
    if rollback {
        return Ok(());
    }
    let mut names: Vec<_> = journal
        .services
        .iter()
        .map(|service| service.name.clone())
        .collect();
    let nas_job = "backup-to-synology-timer.service";
    if journal
        .files
        .iter()
        .any(|asset| asset.path == host.units.join(nas_job) && asset.old_mode.is_none())
    {
        names.push(nas_job.into());
    }
    for vm in &journal.vms {
        names.push(format!("firecracker-{vm}.service"));
        names.push(format!("firecracker-network-{vm}.service"));
    }
    for name in names.iter().filter(|name| !name.ends_with(".timer")) {
        let template = name
            .strip_prefix("harness-gateway@")
            .and_then(|tail| tail.strip_suffix(".service"));
        let path = host.units.join(if template.is_some() {
            "harness-gateway@.service"
        } else {
            name
        });
        let (bytes, _) = required(&path, 64 << 10)?;
        let mut layers = vec![String::from_utf8(bytes).map_err(io::Error::other)?];
        let directory = host.units.join(format!("{name}.d"));
        match fs::read_dir(&directory) {
            Ok(items) => {
                let mut paths = items
                    .map(|item| item.map(|item| item.path()))
                    .collect::<io::Result<Vec<_>>>()?;
                paths.sort();
                for path in paths {
                    let (data, _) = required(&path, 64 << 10)?;
                    layers.push(String::from_utf8(data).map_err(io::Error::other)?);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
        for property in [
            "ExecStart",
            "ExecStartPre",
            "ExecStartPost",
            "ExecStop",
            "ExecStopPost",
        ] {
            let prefix = format!("{property}=");
            let mut expected = Vec::new();
            for setting in layers
                .iter()
                .flat_map(|text| text.lines())
                .filter_map(|line| line.strip_prefix(&prefix))
            {
                if setting.is_empty() {
                    expected.clear();
                } else {
                    expected.push(
                        setting
                            .trim_start_matches('-')
                            .replace("%i", template.unwrap_or("")),
                    );
                }
            }
            let actual = ctl(host, &["show", &format!("--property={property}"), name])?;
            let good = match expected.as_slice() {
                [] => actual.trim() == prefix || actual.trim().is_empty(),
                [expected] => actual
                    .trim_start()
                    .strip_prefix(property)
                    .is_some_and(|tail| {
                        crate::enrollment::matches_exec_start(&format!("ExecStart{tail}"), expected)
                    }),
                _ => false,
            };
            if !good {
                return Err(Failure::failed(format!(
                    "Unexpected effective {property} for {name}"
                )));
            }
        }
    }
    Ok(())
}

fn quiesce(host: &Host, services: &[Service]) -> Result<()> {
    for service in services.iter().rev() {
        ctl(host, &["stop", &service.name])?;
        if service.enabled {
            ctl(host, &["disable", &service.name])?;
        }
    }
    Ok(())
}

fn activate(host: &Host, services: &[Service]) -> Result<()> {
    for service in services {
        if service.enabled {
            ctl(host, &["enable", &service.name])?;
        }
        if service.active {
            ctl(host, &["start", &service.name])?;
        }
    }
    Ok(())
}

fn service(host: &Host, name: &str) -> Result<Service> {
    let active = ctl(host, &["show", "--property=ActiveState", "--value", name])?;
    if !matches!(active.trim(), "active" | "inactive" | "failed") {
        return Err(Failure::refused(format!(
            "{name}: systemd transition in progress"
        )));
    }
    let result = platform::run(
        &host.systemctl,
        &["is-enabled", name],
        Duration::from_secs(5),
    )?;
    let state = String::from_utf8_lossy(&result.stdout);
    let enabled = match state.trim() {
        "enabled" => true,
        "disabled" | "static" | "indirect" => false,
        _ => {
            return Err(Failure::refused(format!(
                "{name}: unsupported systemd activation state"
            )));
        }
    };
    Ok(Service {
        name: name.into(),
        active: active.trim() == "active",
        enabled,
    })
}

fn no_dropins(host: &Host, unit: &str, allowed: &[&str]) -> Result<()> {
    let directory = host.units.join(format!("{unit}.d"));
    match directory.symlink_metadata() {
        Ok(_) => {
            safe_directory(&directory)?;
            for item in fs::read_dir(&directory)? {
                let item = item?;
                if !item.file_type()?.is_file()
                    || !item
                        .file_name()
                        .to_str()
                        .is_some_and(|name| allowed.contains(&name))
                {
                    return Err(Failure::refused(format!(
                        "{unit}: unrecognized drop-in {}",
                        item.path().display()
                    )));
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn ctl(host: &Host, args: &[&str]) -> Result<String> {
    let output = platform::run(&host.systemctl, args, Duration::from_secs(60))?;
    if !output.status.success() {
        return Err(Failure::failed(format!(
            "systemctl {} failed",
            args.join(" ")
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn stage_bytes(
    root: Option<&Path>,
    journal: &mut Journal,
    path: &Path,
    old: Option<(Vec<u8>, u32)>,
    data: &[u8],
    mode: u32,
) -> Result<()> {
    if old
        .as_ref()
        .is_some_and(|(bytes, old_mode)| bytes == data && *old_mode == mode)
    {
        return Ok(());
    }
    let Some(root) = root else {
        return Ok(());
    };
    let index = journal.files.len();
    let old_mode = if let Some((bytes, old_mode)) = old {
        platform::write_atomic(&root.join(format!("{index}.old")), &bytes, 0o600)?;
        Some(old_mode)
    } else {
        None
    };
    platform::write_atomic(&root.join(format!("{index}.new")), data, 0o600)?;
    journal.files.push(Asset {
        path: path.to_owned(),
        mode,
        old_mode,
        disk: false,
    });
    Ok(())
}

fn read(path: &Path, limit: u64) -> Result<Option<(Vec<u8>, u32)>> {
    match platform::open_owned(path, 0o022, false) {
        Ok(file) => {
            let mode = file.metadata()?.mode() & 0o7777;
            Ok(Some((platform::read_bounded(file, limit)?, mode)))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(platform::path_error(error, path)),
    }
}

fn required(path: &Path, limit: u64) -> Result<(Vec<u8>, u32)> {
    read(path, limit)?
        .ok_or_else(|| Failure::refused(format!("Missing required file: {}", path.display())))
}

fn safe_directory(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path != path.canonicalize()?
        || path.ancestors().any(|part| {
            !part
                .symlink_metadata()
                .is_ok_and(|info| info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0)
        })
    {
        return Err(Failure::refused(format!(
            "Unsafe directory: {}",
            path.display()
        )));
    }
    Ok(())
}

fn path_arg(path: &Path) -> Result<&str> {
    path.to_str()
        .filter(|path| {
            path.starts_with('/')
                && path
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        })
        .ok_or_else(|| Failure::refused("Upgrade requires absolute paths safe for systemd"))
}

fn copy_sparse(host: &Host, from: &Path, to: &Path, mode: u32) -> Result<()> {
    let output = platform::run(
        &host.rsync,
        &["--sparse", "--", path_arg(from)?, path_arg(to)?],
        Duration::from_secs(900),
    )?;
    if !output.status.success() {
        return Err(Failure::failed(format!(
            "Could not copy upgrade file {}",
            from.display()
        )));
    }
    let file = platform::open_owned(to, 0o022, true)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    Ok(())
}

fn save(path: &Path, journal: &Journal) -> Result<()> {
    platform::write_json(path, &serde_json::to_value(journal)?)
}

fn fingerprint(mut file: File) -> Result<String> {
    let mut digest = Context::new(&SHA256);
    let mut buffer = vec![0_u8; 1 << 20];
    loop {
        let length = file.read(&mut buffer)?;
        if length == 0 {
            return Ok(hex(digest.finish().as_ref()));
        }
        digest.update(&buffer[..length]);
    }
}
