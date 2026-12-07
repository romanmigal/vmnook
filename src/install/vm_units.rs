use crate::{
    cli::{Failure, Result},
    inspect::{self, vm_name},
    platform::{self, Host},
};
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

const BACKUP_MARKER: &str = "# Managed by install-vm-disk-backup.py";
const ISOLATION_MARKER: &str = "# Managed by install-vmnook-isolation.py";
const BACKUP: &str = "ExecStopPost=-/usr/bin/systemd-run --no-block --collect --property=TimeoutStartSec=infinity /usr/local/bin/vmnook host vm-disk-backup snapshot --stop-post";
const LEGACY_BACKUP: &str = "ExecStopPost=-/usr/bin/systemd-run --no-block --collect --property=TimeoutStartSec=infinity /usr/bin/python3 /usr/local/libexec/vm-disk-backup.py snapshot --stop-post";

fn backup_hook<'a>(line: &'a str, vm: &str) -> Option<&'a str> {
    let tail = line
        .strip_prefix(BACKUP)
        .or_else(|| line.strip_prefix(LEGACY_BACKUP))?
        .strip_prefix(' ')?;
    let tokens: Vec<_> = tail.split(' ').collect();
    let (name, store) = match tokens.as_slice() {
        [name, store] => (name, store),
        ["--interval-hours", hours, name, store] => {
            if hours.parse::<i64>().ok()? < 0 {
                return None;
            }
            (name, store)
        }
        _ => return None,
    };
    (*name == vm && store.starts_with('/') && safe_unit_path(store)).then_some(tail)
}

fn safe_unit_path(path: &str) -> bool {
    path.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
}

pub(crate) fn restore_backup_hook(
    archived: &str,
    expected: &str,
    rendered: &str,
    vm: &str,
) -> Option<String> {
    let archived_hooks: Vec<_> = archived
        .lines()
        .filter_map(|line| backup_hook(line, vm).map(|tail| (line, tail)))
        .collect();
    let original = expected
        .lines()
        .find(|line| backup_hook(line, vm).is_some())?;
    let native = rendered
        .lines()
        .find(|line| backup_hook(line, vm).is_some())?;
    let matches_expected = |body: &str, expected: &str| {
        body == expected || body == expected.replace("SuccessExitStatus=143\n", "")
    };
    let expected_without = expected.replace(&format!("{original}\n"), "");
    let rendered_without = rendered.replace(&format!("{native}\n"), "");
    match archived_hooks.as_slice() {
        [] if matches_expected(archived, &expected_without) => Some(rendered_without),
        [(line, args)] if matches_expected(&archived.replace(line, original), expected) => {
            Some(rendered.replace(native, &format!("{BACKUP} {args}")))
        }
        _ => None,
    }
}

pub(crate) fn restore_backup_dropin(archived: &str, vm: &str) -> Option<String> {
    let prefix = format!("{BACKUP_MARKER}\n[Service]\nTimeoutStopSec=15\n");
    let line = archived.strip_prefix(&prefix)?.strip_suffix('\n')?;
    let args = backup_hook(line, vm)?;
    Some(format!("{prefix}{BACKUP} {args}\n"))
}

fn path(name: &'static str, default: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .default_value(default)
        .value_parser(value_parser!(PathBuf))
}

pub fn backup_command() -> Command {
    Command::new("install-vm-disk-backup")
        .arg(Arg::new("vms").required(true).num_args(1..))
        .arg(path("store", "/srv/ssd/backups"))
        .arg(
            Arg::new("interval-hours")
                .long("interval-hours")
                .default_value("24")
                .allow_negative_numbers(true)
                .value_parser(value_parser!(i64)),
        )
}

pub fn isolation_command() -> Command {
    Command::new("install-vmnook-isolation")
        .arg(path("config", "/etc/vm-lifecycle.json"))
        .arg(path("units-dir", "/etc/systemd/system"))
        .arg(Arg::new("vm").long("vm"))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("remove").long("remove").action(ArgAction::SetTrue))
}

pub(crate) const NAS_UNITS: &[(&str, &str, &str)] = &[
    (
        "backup-to-synology.service",
        include_str!("backup-to-synology.service"),
        include_str!("../../tests/fixtures/legacy/backup-to-synology.service"),
    ),
    (
        "backup-to-synology-timer.service",
        include_str!("backup-to-synology-timer.service"),
        include_str!("../../tests/fixtures/legacy/backup-to-synology-timer.service"),
    ),
    (
        "backup-to-synology.timer",
        include_str!("backup-to-synology.timer"),
        include_str!("../../tests/fixtures/legacy/backup-to-synology.timer"),
    ),
];

pub(crate) const ALERT_UNITS: &[(&str, &str, &str)] = &[
    (
        "vmnook-alerts.service",
        include_str!("vmnook-alerts.service"),
        include_str!("../../tests/fixtures/legacy/vmnook-alerts.service"),
    ),
    (
        "vmnook-alert-sink.service",
        include_str!("vmnook-alert-sink.service"),
        include_str!("../../tests/fixtures/legacy/vmnook-alert-sink.service"),
    ),
    (
        "vmnook-alerts.timer",
        include_str!("vmnook-alerts.timer"),
        include_str!("../../tests/fixtures/legacy/vmnook-alerts.timer"),
    ),
];

pub fn optional_command(name: &'static str) -> Command {
    Command::new(name)
        .arg(path("units-dir", "/etc/systemd/system"))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
}

pub fn install_optional(args: &ArgMatches, templates: &[(&str, &str, &str)]) -> Result<u8> {
    if !cfg!(target_os = "linux") || unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed("Run through sudo on the Linux VM host"));
    }
    let units = args.get_one::<PathBuf>("units-dir").unwrap();
    let dry_run = args.get_flag("dry-run");
    directory(units, false)?;
    let mut changes = Vec::new();
    for &(name, body, legacy) in templates {
        let path = units.join(name);
        if let Some((current, mode)) = owned(&path)? {
            if current == body && mode == 0o644 {
                continue;
            }
            if current != body && current != legacy {
                return Err(Failure::failed(format!(
                    "Refusing to overwrite an unmanaged unit: {}",
                    path.display()
                )));
            }
        }
        changes.push((path, body));
    }
    for (path, body) in &changes {
        let action = if dry_run {
            "Would install"
        } else {
            "Installing"
        };
        println!("{action} {}", path.display());
        if !dry_run {
            directory(units, true)?;
            platform::write_atomic(path, body.as_bytes(), 0o644)?;
        }
    }
    if !changes.is_empty() && !dry_run {
        reload(&Host::default())?;
    }
    Ok(0)
}

pub fn backup(host: &Host, args: &ArgMatches) -> Result<u8> {
    install_backup(host, args).map_err(|error| Failure::failed(format!("error: {}", error.message)))
}

pub fn isolation(args: &ArgMatches) -> Result<u8> {
    install_isolation(args).map_err(|error| Failure::failed(format!("error: {}", error.message)))
}

fn owned(path: &Path) -> Result<Option<(String, u32)>> {
    match platform::open_owned(path, 0o022, true) {
        Ok(file) => {
            let mode = file.metadata()?.mode() & 0o777;
            let data = String::from_utf8(platform::read_bounded(file, 64 << 10)?)
                .map_err(|_| Failure::failed("Invalid systemd unit text"))?;
            Ok(Some((data, mode)))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(platform::path_error(error, path)),
    }
}

fn directory(path: &Path, create: bool) -> Result<()> {
    match path.symlink_metadata() {
        Ok(info) if info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0 => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if create {
                fs::DirBuilder::new().mode(0o755).create(path)?;
            }
            Ok(())
        }
        _ => Err(Failure::failed(format!(
            "Unsafe systemd directory: {}",
            path.display()
        ))),
    }
}

fn reload(host: &Host) -> Result<()> {
    let output = platform::run(&host.systemctl, &["daemon-reload"], Duration::from_secs(30))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(Failure::failed("systemctl daemon-reload failed"))
    }
}

fn install_backup(host: &Host, args: &ArgMatches) -> Result<u8> {
    if !cfg!(target_os = "linux") || unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed("Run through sudo on the Linux VM host"));
    }
    let interval = args.get_one::<i64>("interval-hours").unwrap();
    if *interval < 0 {
        return Err(Failure::failed(format!(
            "Invalid backup interval: {interval}"
        )));
    }
    let store = args.get_one::<PathBuf>("store").unwrap();
    let store = store.canonicalize().or_else(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            std::path::absolute(store)
        } else {
            Err(error)
        }
    })?;
    let store = store
        .to_str()
        .filter(|name| safe_unit_path(name))
        .ok_or_else(|| Failure::failed("Invalid backup root for systemd"))?;
    directory(&host.units, false)?;
    let mut changes = Vec::new();
    for name in args.get_many::<String>("vms").unwrap() {
        if !vm_name(name) {
            return Err(Failure::failed(format!("Invalid VM name: '{name}'")));
        }
        let metadata = host.vms.join(name).join("vm.json");
        if platform::read_json(&metadata)?["name"] != *name {
            return Err(Failure::failed(format!(
                "Mismatched VM metadata: {}",
                metadata.display()
            )));
        }
        let service = format!("firecracker-{name}");
        let path = host.units.join(format!("{service}.service"));
        let (data, mode) = owned(&path)?
            .ok_or_else(|| Failure::failed(format!("Missing systemd unit: {}", path.display())))?;
        let dropin = host
            .units
            .join(format!("{service}.service.d"))
            .join("50-vm-disk-backup.conf");
        directory(dropin.parent().unwrap(), false)?;
        let existing = owned(&dropin)?;
        let command = format!("{BACKUP} --interval-hours {interval} {name} {store}");
        if let Some((data, _)) = &existing
            && !data.starts_with(&format!("{BACKUP_MARKER}\n"))
        {
            return Err(Failure::failed(format!(
                "Refusing to overwrite an unmanaged drop-in: {}",
                dropin.display()
            )));
        }
        let known_hook = |line: &str| backup_hook(line, name).is_some();
        let mut lines = data
            .lines()
            .filter(|line| !known_hook(line))
            .collect::<Vec<_>>();
        let has_hook = data.lines().any(known_hook);
        if has_hook && existing.is_none() {
            lines.insert(
                data.lines().position(known_hook).unwrap().min(lines.len()),
                &command,
            );
        }
        if has_hook {
            let revised = format!("{}\n", lines.join("\n"))
                .replace("TimeoutStopSec=900\n", "TimeoutStopSec=15\n");
            if revised != data {
                changes.push((
                    path,
                    revised,
                    mode,
                    format!("Updated detached backup hook: {service}"),
                ));
            }
        }
        if !has_hook || existing.is_some() {
            let body = format!("{BACKUP_MARKER}\n[Service]\nTimeoutStopSec=15\n{command}\n");
            if existing
                .as_ref()
                .is_none_or(|(current, mode)| current != &body || *mode != 0o644)
            {
                changes.push((
                    dropin,
                    body,
                    0o644,
                    format!("Installed stop backup hook: {service}"),
                ));
            }
        }
    }
    for (path, body, mode, notice) in &changes {
        directory(path.parent().unwrap(), true)?;
        platform::write_atomic(path, body.as_bytes(), *mode)?;
        println!("{notice}");
    }
    if !changes.is_empty() {
        reload(host)?;
    }
    Ok(0)
}

fn install_isolation(args: &ArgMatches) -> Result<u8> {
    if !cfg!(target_os = "linux") || unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed("Run as root on the Linux VM host"));
    }
    let host = Host {
        config: args.get_one::<PathBuf>("config").unwrap().clone(),
        units: args.get_one::<PathBuf>("units-dir").unwrap().clone(),
        ..Host::default()
    };
    fs::metadata(&host.config)?;
    let config = inspect::config(&host)?;
    let names: Vec<_> = if let Some(name) = args.get_one::<String>("vm") {
        if !vm_name(name) || name == "root" {
            return Err(Failure::failed(format!("Invalid VM name: '{name}'")));
        }
        if !config.contains_key(name)
            && !host
                .units
                .join(format!("firecracker-{name}.service"))
                .is_file()
        {
            return Err(Failure::failed(format!("VM not in config: {name}")));
        }
        vec![name]
    } else {
        config.keys().collect()
    };
    let dry_run = args.get_flag("dry-run");
    let remove = args.get_flag("remove");
    let mut pending = Vec::new();
    directory(&host.units, false)?;
    for name in names {
        let service = format!("firecracker-{name}.service");
        let Some((base, _)) = owned(&host.units.join(&service))? else {
            println!("Skip {name}: unit does not exist");
            continue;
        };
        let dropin = host.units.join(format!("{service}.d/90-isolation.conf"));
        directory(dropin.parent().unwrap(), false)?;
        let existing = owned(&dropin)?;
        if let Some((data, _)) = &existing
            && !data.starts_with(&format!("{ISOLATION_MARKER}\n"))
        {
            return Err(Failure::failed(format!(
                "Refusing to modify unmanaged drop-in: {}",
                dropin.display()
            )));
        }
        if remove {
            if existing.is_some() {
                pending.push((dropin, None));
            }
        } else {
            let body = isolation_body(name, &base);
            if existing
                .as_ref()
                .is_none_or(|(current, mode)| current != &body || *mode != 0o644 && !dry_run)
            {
                pending.push((dropin, Some(body)));
            }
        }
    }
    for (dropin, body) in &pending {
        let parent = dropin.parent().unwrap();
        if let Some(body) = body {
            println!(
                "{} {}",
                if dry_run {
                    "Would install"
                } else {
                    "Installing"
                },
                dropin.display()
            );
            if dry_run {
                print!("{body}");
            } else {
                directory(parent, true)?;
                platform::write_atomic(dropin, body.as_bytes(), 0o644)?;
            }
        } else {
            println!(
                "{} {}",
                if dry_run { "Would remove" } else { "Removing" },
                dropin.display()
            );
            if !dry_run {
                fs::remove_file(dropin)?;
                File::open(parent)?.sync_all()?;
            }
        }
    }
    if !pending.is_empty() && !dry_run {
        reload(&host)?;
        println!("Restart required / applies on next start");
    }
    Ok(0)
}

pub(crate) fn restore_isolation(
    archived: &str,
    name: &str,
    base: &str,
    destination: &str,
) -> Option<String> {
    let complete = isolation_body(name, "");
    let legacy = complete.replace(
        "/usr/local/bin/vmnook host check-vm-permissions",
        "/usr/bin/python3 /usr/local/libexec/check-vm-permissions.py",
    );
    let native = isolation_body(name, base);
    if archived != native && archived != complete && archived != legacy {
        return None;
    }
    Some(native.replace(
        &format!("ReadWritePaths=/srv/ssd/vms/{name} "),
        &format!("ReadWritePaths={destination} "),
    ))
}

fn isolation_body(name: &str, base: &str) -> String {
    let precheck = format!("ExecStartPre=/usr/local/bin/vmnook host check-vm-permissions {name}\n");
    let check = if base.lines().any(|line| line == precheck.trim_end()) {
        ""
    } else {
        &precheck
    };
    format!(
        "{ISOLATION_MARKER}
[Service]
{check}MemoryMax=1280M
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
"
    )
}
