use crate::{
    cli::{Failure, Result},
    inspect,
    platform::{self, Host},
};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;
use std::process::Output;
use std::time::Duration;

const WATCHER: &str = include_str!("vm-lifecycle.service");
const GATEWAY: &str = include_str!("harness-gateway@.service");
const PORTAL: &str = include_str!("vmnook-gateway-portal.service");
const MANAGED: &str = "# Managed by vmnook host install-vmnook-entry\n";
const WATCHER_UNIT: &str = "vm-lifecycle.service";
const PROXY_UNIT: &str = "vmnook-model-proxy.service";
const PROXY_MARKER: &str = "# Managed by install-model-proxy.py\n";

pub(super) fn mounted(host: &Host, ssd: &Path) -> Result<()> {
    let output = platform::run(
        &host.findmnt,
        &["--mountpoint", &ssd.to_string_lossy()],
        Duration::from_secs(5),
    )?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        return Err(Failure::failed(format!(
            "install-vmnook-entry: SSD is not mounted at {} (findmnt: {})",
            ssd.display(),
            if detail.is_empty() {
                "mount not found"
            } else {
                detail
            }
        )));
    }
    Ok(())
}

pub(super) fn run(host: &Host, ssd: &Path, dry_run: bool, preserve_services: bool) -> Result<u8> {
    mounted(host, ssd)?;
    let names = inspect::config(host)?;
    if !host.config.exists() {
        return Err(Failure::failed(format!(
            "install-vmnook-entry: Lifecycle config {} is missing",
            host.config.display()
        )));
    }
    let mut names: Vec<_> = names.into_iter().map(|(name, _)| name).collect();
    names.sort();
    let gateway_unit = host.units.join("harness-gateway@.service");
    let gateway_masked = preserve_services && masked(host, "harness-gateway@.service")?;
    let mut gateways = Vec::new();
    for name in &names {
        match host.gateway.join(format!("{name}.json")).symlink_metadata() {
            Ok(_) => {
                if !gateway_masked
                    && !platform::open_owned(&gateway_unit, 0o022, true)
                        .and_then(|file| platform::read_bounded(file, 64 << 10))
                        .is_ok_and(|bytes| bytes.starts_with(MANAGED.as_bytes()))
                {
                    return Err(Failure::failed(format!(
                        "install-vmnook-entry: legacy Gateway for {name} requires a staged upgrade"
                    )));
                }
                gateways.push(name);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }
    let ssd_value = unit_path(ssd)?;
    let config_value = unit_path(&host.config)?;
    let gateway_value = unit_path(&host.gateway)?;
    let gateway_command = |name: &str| {
        format!(
            "/usr/local/bin/vmnook host harness-gateway {name} --config {gateway_value}/{name}.json --lifecycle {config_value}"
        )
    };
    if preserve_services && !gateway_masked {
        for name in &gateways {
            let unit = format!("harness-gateway@{name}.service");
            if masked(host, &unit)? {
                continue;
            }
            let output = ctl(
                host,
                &["show", "--property=FragmentPath,ExecStart", &unit],
                true,
            )?;
            let properties = String::from_utf8_lossy(&output.stdout);
            let managed = properties
                .lines()
                .filter_map(|line| line.strip_prefix("FragmentPath="))
                .any(|path| Path::new(path) == gateway_unit);
            let argv = gateway_command(name);
            if managed
                && !properties
                    .lines()
                    .any(|line| crate::enrollment::matches_exec_start(line, &argv))
            {
                return Err(Failure::failed(format!(
                    "{unit} overrides the managed Gateway ExecStart; reconcile the instance override before upgrading (systemctl cat {unit})"
                )));
            }
        }
    }
    let watch = host.units.join(WATCHER_UNIT);
    let portal_unit = crate::gateway::portal::UNIT;
    let portal = host.units.join(portal_unit);
    let portal_masked = masked(host, portal_unit)?;
    let watcher_masked = preserve_services && masked(host, WATCHER_UNIT)?;
    let enable_watcher = !watcher_masked
        && (!preserve_services
            || !watch.exists()
            || Path::new(super::release::STATE)
                .join("units/vm-lifecycle.service")
                .is_file());
    let mut pending = Vec::new();
    for (path, template, masked) in [
        (&watch, WATCHER, watcher_masked),
        (&gateway_unit, GATEWAY, gateway_masked),
        (&portal, PORTAL, portal_masked),
    ] {
        if masked {
            continue;
        }
        let body = template
            .replace("@SSD@", ssd_value)
            .replace("@CONFIG@", config_value)
            .replace("@GATEWAY@", gateway_value);
        match platform::open_owned(path, 0o022, true) {
            Ok(file) => {
                let mode = file.metadata()?.mode() & 0o7777;
                let data = platform::read_bounded(file, 64 << 10)?;
                if !data.starts_with(MANAGED.as_bytes()) {
                    return Err(Failure::failed(format!(
                        "install-vmnook-entry: existing unit {} requires a staged upgrade",
                        path.display(),
                    )));
                }
                if data != body.as_bytes() || mode != 0o644 {
                    pending.push((path, body));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => pending.push((path, body)),
            Err(error) => return Err(error.into()),
        }
    }
    let proxy = host.units.join(PROXY_UNIT);
    let proxy_command = if preserve_services && !masked(host, PROXY_UNIT)? {
        match platform::open_owned(&proxy, 0o022, true) {
            Ok(file) => {
                let contents = String::from_utf8(platform::read_bounded(file, 64 << 10)?)
                    .map_err(io::Error::other)?;
                if contents.starts_with(PROXY_MARKER) {
                    let command = contents
                        .lines()
                        .find_map(|line| {
                            line.strip_prefix("ExecStart=").filter(|argv| {
                                argv.starts_with("/usr/local/bin/vmnook host model-proxy --config ")
                            })
                        })
                        .ok_or_else(|| {
                            Failure::failed(format!("Unexpected ExecStart in {}", proxy.display()))
                        })?
                        .to_owned();
                    if contents.contains("\nType=exec\n") {
                        pending.push((
                            &proxy,
                            contents.replacen("\nType=exec\n", "\nType=notify\n", 1),
                        ));
                    }
                    Some(command)
                } else {
                    None
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        }
    } else {
        None
    };

    let mut enabled = Vec::new();
    for name in &names {
        for (unit, entry) in [
            (format!("firecracker-{name}.service"), "launch"),
            (format!("firecracker-network-{name}.service"), "network"),
        ] {
            let output = ctl(host, &["is-enabled", &unit], false)?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            if output.status.success() && matches!(stdout.trim(), "enabled" | "enabled-runtime") {
                if !preserve_services || managed_boot_unit(host, name, &unit, entry)? {
                    enabled.push(unit);
                }
            } else if !output.status.success()
                && !matches!(
                    stdout.trim(),
                    "disabled"
                        | "static"
                        | "indirect"
                        | "masked"
                        | "masked-runtime"
                        | "generated"
                        | "transient"
                        | "not-found"
                )
                && !stderr.contains("No such file or directory")
            {
                return Err(ctl_error(&["is-enabled", &unit], &output));
            }
        }
    }

    for (path, body) in pending {
        println!("Install {} (0644)", path.display());
        if !dry_run {
            fs::DirBuilder::new()
                .mode(0o755)
                .recursive(true)
                .create(&host.units)?;
            let directory = host.units.symlink_metadata()?;
            if !directory.is_dir() || directory.uid() != 0 || directory.mode() & 0o022 != 0 {
                return Err(Failure::failed(
                    "install-vmnook-entry: unsafe systemd unit directory",
                ));
            }
            platform::write_atomic(path, body.as_bytes(), 0o644)?;
        }
    }
    action(host, &["daemon-reload"], dry_run)?;
    if !portal_masked {
        action(host, &["enable", portal_unit], dry_run)?;
    }
    let watch_command =
        format!("/usr/local/bin/vmnook host vm-lifecycle --config {config_value} watch");
    if enable_watcher && !dry_run {
        let args = ["show", "--property=ExecStart", WATCHER_UNIT];
        let output = ctl(host, &args, true)?;
        let text = String::from_utf8_lossy(&output.stdout);
        if !crate::enrollment::matches_exec_start(&text, &watch_command) {
            return Err(Failure::failed(
                "install-vmnook-entry: unexpected ExecStart for vm-lifecycle.service",
            ));
        }
    }
    if enable_watcher {
        if preserve_services && !dry_run {
            mark_refresh(&refresh_marker(WATCHER_UNIT))?;
        }
        action(host, &["enable", "--now", WATCHER_UNIT], dry_run)?;
        action(host, &["is-active", WATCHER_UNIT], dry_run)?;
    }
    if preserve_services && !dry_run {
        if !watcher_masked {
            refresh_service(host, WATCHER_UNIT, &watch, &watch_command)?;
        }
        if let Some(command) = &proxy_command {
            refresh_service(host, PROXY_UNIT, &proxy, command)?;
        }
    }
    for name in gateways.iter().filter(|_| !gateway_masked) {
        let unit = format!("harness-gateway@{name}.service");
        let argv = gateway_command(name);
        if preserve_services {
            if !dry_run && !masked(host, &unit)? {
                refresh_service(host, &unit, &gateway_unit, &argv)?;
            }
            continue;
        }
        if !dry_run {
            let output = ctl(host, &["show", "--property=ExecStart", &unit], true)?;
            if !crate::enrollment::matches_exec_start(
                &String::from_utf8_lossy(&output.stdout),
                &argv,
            ) {
                return Err(Failure::failed(format!(
                    "install-vmnook-entry: unexpected ExecStart for {unit}"
                )));
            }
        }
        action(host, &["enable", "--now", &unit], dry_run)?;
    }
    if !portal_masked {
        if preserve_services
            && ctl(host, &["is-active", "--quiet", portal_unit], false)?
                .status
                .success()
        {
            action(host, &["restart", "--no-block", portal_unit], dry_run)?;
        }
        if !dry_run && !gateways.is_empty() {
            crate::gateway::portal::start_if_enabled(host);
        }
    }
    for unit in enabled {
        action(host, &["disable", &unit], dry_run)?;
    }
    let missing: Vec<_> = names
        .iter()
        .filter(|name| !gateways.contains(name))
        .map(|name| name.as_str())
        .collect();
    println!(
        "VMs without gateway config: {}",
        if missing.is_empty() {
            "none".into()
        } else {
            missing.join(", ")
        }
    );
    Ok(0)
}

fn managed_boot_unit(host: &Host, name: &str, unit: &str, entry: &str) -> Result<bool> {
    let output = ctl(host, &["show", "--property=ExecStart", unit], true)?;
    let command = String::from_utf8_lossy(&output.stdout);
    let matches = |expected: &str| crate::enrollment::matches_exec_start(&command, expected);
    Ok(matches(&format!(
        "/usr/local/bin/vmnook host vm-lifecycle {entry} {name}"
    )) || matches(&format!(
        "/usr/bin/python3 /usr/local/libexec/vm-lifecycle.py {entry} {name}"
    )) || entry == "launch"
        && crate::factory::service_unit(host, name, false)
            .lines()
            .filter_map(|line| line.strip_prefix("ExecStart="))
            .any(matches))
}

fn masked(host: &Host, unit: &str) -> Result<bool> {
    let output = ctl(host, &["is-enabled", unit], false)?;
    Ok(matches!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "masked" | "masked-runtime"
    ))
}

fn refresh_marker(unit: &str) -> std::path::PathBuf {
    Path::new(super::release::STATE)
        .join("units")
        .join(format!("{unit}.refresh"))
}

fn mark_refresh(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(path.parent().unwrap())?;
    platform::write_atomic(path, b"", 0o600)
}

fn refresh_service(host: &Host, unit: &str, fragment: &Path, command: &str) -> Result<()> {
    let args = [
        "show",
        "--property=ActiveState,MainPID,FragmentPath,ExecStart,Type",
        unit,
    ];
    let read = || -> Result<BTreeMap<String, String>> {
        let output = ctl(host, &args, true)?;
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect())
    };
    let state = read()?;
    let value = |key| state.get(key).map_or("", String::as_str);
    if Path::new(value("FragmentPath")) != fragment {
        return Ok(());
    }
    let retry = refresh_marker(unit);
    let pending = retry.try_exists()?;
    let binary = fs::metadata(super::release::BINARY)?;
    let current = |state: &BTreeMap<String, String>| -> bool {
        state
            .get("MainPID")
            .and_then(|pid| pid.parse::<u32>().ok())
            .filter(|pid| *pid != 0)
            .and_then(|pid| fs::metadata(host.proc.join(pid.to_string()).join("exe")).ok())
            .is_some_and(|exe| (exe.dev(), exe.ino()) == (binary.dev(), binary.ino()))
    };
    let verb = match value("ActiveState") {
        "active" if current(&state) => {
            if pending {
                fs::remove_file(retry)?;
            }
            return Ok(());
        }
        "active" => "restart",
        "inactive" | "failed" | "activating" if pending => "start",
        "inactive" | "failed" => return Ok(()),
        other => {
            return Err(Failure::failed(format!(
                "{unit} is {other}; rerun the installer when stable"
            )));
        }
    };
    if value("Type") != "notify"
        || !crate::enrollment::matches_exec_start(
            &format!("ExecStart={}", value("ExecStart")),
            command,
        )
    {
        return Err(Failure::failed(format!(
            "Unexpected effective service configuration for {unit}"
        )));
    }
    mark_refresh(&retry)?;
    if value("ActiveState") == "failed" {
        action(host, &["reset-failed", unit], false)?;
    }
    action(host, &[verb, unit], false)?;
    let state = read()?;
    if state
        .get("ActiveState")
        .is_none_or(|value| value != "active")
        || !current(&state)
    {
        return Err(Failure::failed(format!(
            "{unit} did not start the installed VMNook executable; fix the service and rerun the installer"
        )));
    }
    fs::remove_file(retry)?;
    Ok(())
}

fn unit_path(path: &Path) -> Result<&str> {
    path.to_str()
        .filter(|value| {
            path.is_absolute()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"/_.-".contains(&byte))
        })
        .ok_or_else(|| {
            Failure::refused(format!(
                "install-vmnook-entry: unsafe unit path {}",
                path.display()
            ))
        })
}

fn action(host: &Host, args: &[&str], dry_run: bool) -> Result<()> {
    println!("systemctl {}", args.join(" "));
    if !dry_run {
        ctl(host, args, true)?;
    }
    Ok(())
}

fn ctl(host: &Host, args: &[&str], check: bool) -> Result<Output> {
    let seconds = if matches!(args[0], "restart" | "start" | "enable") {
        1920
    } else {
        30
    };
    let output = platform::run(&host.systemctl, args, Duration::from_secs(seconds))?;
    if check && !output.status.success() {
        return Err(ctl_error(args, &output));
    }
    Ok(output)
}

fn ctl_error(args: &[&str], output: &Output) -> Failure {
    let mut message = String::from_utf8_lossy(&output.stderr);
    if message.trim().is_empty() {
        message = String::from_utf8_lossy(&output.stdout);
    }
    Failure::failed(format!(
        "install-vmnook-entry: systemctl {} failed: {}; fix the error and rerun the installer",
        args.join(" "),
        message.trim()
    ))
}
