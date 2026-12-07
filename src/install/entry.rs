use crate::{
    cli::{Failure, Result},
    inspect,
    platform::{self, Host},
};
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;
use std::process::Output;
use std::time::Duration;

const WATCHER: &str = include_str!("vm-lifecycle.service");
const GATEWAY: &str = include_str!("harness-gateway@.service");
const MANAGED: &str = "# Managed by vmnook host install-vmnook-entry\n";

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

pub(super) fn run(
    host: &Host,
    ssd: &Path,
    dry_run: bool,
    preserve_gateway_state: bool,
) -> Result<u8> {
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
    let mut gateways = Vec::new();
    for name in &names {
        match host.gateway.join(format!("{name}.json")).symlink_metadata() {
            Ok(_) => {
                if !platform::open_owned(&gateway_unit, 0o022, true)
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
    let watch = host.units.join("vm-lifecycle.service");
    let mut pending = Vec::new();
    for (path, template) in [(&watch, WATCHER), (&gateway_unit, GATEWAY)] {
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

    let mut enabled = Vec::new();
    for name in &names {
        for unit in [
            format!("firecracker-{name}.service"),
            format!("firecracker-network-{name}.service"),
        ] {
            let output = ctl(host, &["is-enabled", &unit], false)?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            if output.status.success() && matches!(stdout.trim(), "enabled" | "enabled-runtime") {
                enabled.push(unit);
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
    if !dry_run {
        let args = ["show", "--property=ExecStart", "vm-lifecycle.service"];
        let output = ctl(host, &args, true)?;
        let text = String::from_utf8_lossy(&output.stdout);
        let command =
            format!("/usr/local/bin/vmnook host vm-lifecycle --config {config_value} watch");
        if !crate::enrollment::matches_exec_start(&text, &command) {
            return Err(Failure::failed(
                "install-vmnook-entry: unexpected ExecStart for vm-lifecycle.service",
            ));
        }
    }
    action(host, &["enable", "--now", "vm-lifecycle.service"], dry_run)?;
    for name in &gateways {
        let unit = format!("harness-gateway@{name}.service");
        if !dry_run {
            if preserve_gateway_state {
                let state = ctl(host, &["is-enabled", &unit], false)?;
                if matches!(
                    String::from_utf8_lossy(&state.stdout).trim(),
                    "masked" | "masked-runtime"
                ) {
                    continue;
                }
            }
            let output = ctl(host, &["show", "--property=ExecStart", &unit], true)?;
            let argv = format!(
                "/usr/local/bin/vmnook host harness-gateway {name} --config {gateway_value}/{name}.json --lifecycle {config_value}"
            );
            if !crate::enrollment::matches_exec_start(
                &String::from_utf8_lossy(&output.stdout),
                &argv,
            ) {
                return Err(Failure::failed(format!(
                    "install-vmnook-entry: unexpected ExecStart for {unit}"
                )));
            }
        }
        if !preserve_gateway_state {
            action(host, &["enable", "--now", &unit], dry_run)?;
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
    let output = platform::run(&host.systemctl, args, Duration::from_secs(30))?;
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
