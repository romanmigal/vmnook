use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::Value;

use crate::{
    cli::{Failure, Result},
    inspect::vm_name,
    platform::{self, Host},
};

const ROOT_UNITS: &[&str] = &[
    "firecracker-user2.service",
    "firecracker-network-user2.service",
    "firecracker-network-alice.service",
    "firecracker-alice.service",
    "harness-bob.socket",
    "harness-bob.service",
];
const USER_UNITS: &[&str] = &["firecracker-alice.service", "vm-gateway.service"];

pub fn command() -> Command {
    Command::new("wipe-old-vms")
        .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue))
        .arg(Arg::new("reboot").long("reboot").action(ArgAction::SetTrue))
}

pub fn dispatch(mut host: Host, args: &ArgMatches) -> Result<u8> {
    if !cfg!(target_os = "linux") || unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed("Run through sudo on the Pi VM host"));
    }
    let old = std::env::var_os("OLD_BASE")
        .filter(|value| !value.is_empty())
        .map_or_else(
            || {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/root"))
                    .join("firecracker-demo")
            },
            PathBuf::from,
        );
    if let Some(value) = std::env::var_os("VMS_DIR").filter(|value| !value.is_empty()) {
        host.vms = value.into();
    }
    for path in [&host.vms, &old] {
        if !path.is_absolute()
            || path
                .components()
                .any(|component| component == Component::ParentDir)
            || path.components().count() < 3
        {
            return Err(Failure::failed(format!(
                "Unsafe teardown root: {}",
                path.display()
            )));
        }
    }
    let owner = std::env::var("OWNER")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or("admin".into());
    if !vm_name(&owner) || owner == "root" {
        return Err(Failure::failed("Invalid OWNER"));
    }
    let id = platform::run(
        Path::new("/usr/bin/id"),
        &["-u", &owner],
        Duration::from_secs(5),
    )?;
    let uid = std::str::from_utf8(&id.stdout)
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .filter(|uid| id.status.success() && *uid != 0)
        .ok_or_else(|| Failure::failed("Cannot resolve OWNER"))?;
    let home = Path::new("/home").join(&owner);
    let apply = args.get_flag("yes");
    let _hold = if apply {
        Some(platform::assignment_lock(&host.vms)?)
    } else {
        None
    };
    let mut units: BTreeSet<_> = ROOT_UNITS.iter().map(|name| (*name).to_owned()).collect();
    let mut taps = BTreeMap::new();
    let mut data = BTreeSet::new();
    match fs::read_dir(&host.vms) {
        Ok(vms) => {
            for entry in vms {
                let entry = entry?;
                if !entry.file_type()?.is_dir() {
                    continue;
                }
                let name = entry.file_name();
                let name = name
                    .to_str()
                    .filter(|name| vm_name(name) && *name != "root")
                    .ok_or_else(|| Failure::failed("Invalid VM directory name"))?;
                let metadata = entry.path().join("vm.json");
                match platform::open_owned(&metadata, 0o022, true) {
                    Ok(file) => {
                        let row: Value =
                            serde_json::from_slice(&platform::read_bounded(file, 4 << 20)?)?;
                        if row["name"] != name {
                            return Err(Failure::failed(format!(
                                "ERROR: {} does not describe {name}",
                                metadata.display()
                            )));
                        }
                        if !row["slot"].is_null() {
                            let slot = row["slot"].as_u64().filter(|slot| *slot < 64).ok_or_else(
                                || {
                                    Failure::failed(format!(
                                        "ERROR: invalid network slot in {}",
                                        metadata.display()
                                    ))
                                },
                            )?;
                            let tap = format!("tap{slot}");
                            if row["tap"] != tap || taps.insert(tap, slot).is_some() {
                                return Err(Failure::failed(format!(
                                    "ERROR: conflicting TAP for slot {slot}"
                                )));
                            }
                        } else if !row["tap"].is_null() {
                            return Err(Failure::failed(format!(
                                "ERROR: {} has a TAP but no network slot",
                                metadata.display()
                            )));
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                    Err(error) => return Err(platform::path_error(error, &metadata)),
                }
                units.insert(format!("firecracker-{name}.service"));
                units.insert(format!("firecracker-network-{name}.service"));
                data.insert(entry.path());
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    data.extend(
        [
            "vms",
            "alice.ext4",
            "alice.json",
            "snapshots",
            "squashfs-root",
            "rootfs.ext4",
            "guest-template",
        ]
        .into_iter()
        .map(|name| old.join(name)),
    );
    data.insert(home.join("vm-gateway/vm-state"));

    if !apply {
        println!("Will be STOPPED and DELETED (services and units):");
        for unit in units
            .iter()
            .map(String::as_str)
            .chain(USER_UNITS.iter().copied())
        {
            println!("  {unit}");
        }
        println!("\nWill be DELETED (data):");
        for path in &data {
            println!("  {}", path.display());
        }
        println!("\nVM network taps:");
        if taps.is_empty() {
            println!("  (none)");
        }
        for (tap, slot) in taps {
            let disposition = match tap_state(&host, &tap, slot)? {
                Tap::Owned => "will be deleted".into(),
                Tap::Absent => "absent; skipped".into(),
                Tap::Other => "not a TAP; left for manual review".into(),
                Tap::Address(expect) => format!("expected {expect}; left for manual review"),
            };
            println!("  {tap}  {disposition}");
        }
        println!(
            "\nPreserved: /usr/local/bin/firecracker*, the udev rule for /dev/kvm,\n           the code at /home/{owner}/vm-gateway (without vm-state).\n\nTo execute: sudo vmnook host wipe-old-vms --yes"
        );
        return Ok(1);
    }

    let mounts = fs::read_to_string(host.proc.join("self/mountinfo"))?;
    for line in mounts.lines() {
        let path = line.split_whitespace().nth(4).unwrap_or("");
        let path = path
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\");
        if data.iter().any(|item| Path::new(&path).starts_with(item)) {
            return Err(Failure::failed(format!(
                "Unmount teardown data before removing it: {path}"
            )));
        }
    }
    let checked = |program: &Path, args: &[&str]| -> Result<String> {
        let output = platform::run(program, args, Duration::from_secs(90))?;
        if !output.status.success() {
            return Err(Failure::failed(format!(
                "{} {} failed",
                program.display(),
                args.join(" ")
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    };
    let systemctl = |args: &[&str]| checked(&host.systemctl, args);
    let runtime = format!("XDG_RUNTIME_DIR=/run/user/{uid}");
    let userctl = |args: &[&str]| -> Result<String> {
        let mut words = vec![
            "-u",
            &owner,
            "--",
            "/usr/bin/env",
            &runtime,
            "/usr/bin/systemctl",
            "--user",
        ];
        words.extend_from_slice(args);
        checked(Path::new("/usr/sbin/runuser"), &words)
    };
    println!("== 1. Stopping and disabling services ==");
    for unit in &units {
        let _ = systemctl(&["disable", "--now", unit]);
        let result = platform::run(
            &host.systemctl,
            &["show", "--property=ActiveState", "--value", unit],
            Duration::from_secs(10),
        )?;
        if !matches!(
            String::from_utf8_lossy(&result.stdout).trim(),
            "inactive" | "failed"
        ) {
            return Err(Failure::failed(format!(
                "Cannot confirm that {unit} is inactive"
            )));
        }
    }
    let _ = systemctl(&["unmask", "firecracker-alice.service"]);
    let mut user_args = vec!["disable", "--now"];
    user_args.extend_from_slice(USER_UNITS);
    let stopped = userctl(&user_args);
    for unit in USER_UNITS {
        if home
            .join(".config/systemd/user")
            .join(unit)
            .symlink_metadata()
            .is_ok()
        {
            let state = userctl(&["show", "--property=ActiveState", "--value", unit])?;
            if !matches!(state.trim(), "inactive" | "failed") {
                return Err(Failure::failed(format!(
                    "Cannot confirm that user unit {unit} is inactive"
                )));
            }
        }
    }

    println!("== 2. Removing units ==");
    for (base, names) in [
        (
            host.units.clone(),
            units.iter().map(String::as_str).collect::<Vec<_>>(),
        ),
        (home.join(".config/systemd/user"), USER_UNITS.to_vec()),
    ] {
        for name in names {
            remove(&base.join(name))?;
            remove(&base.join(format!("{name}.d")))?;
        }
    }
    remove(Path::new("/usr/local/sbin/firecracker-network-alice"))?;
    remove(&home.join(".config/systemd/user/default.target.wants/vm-gateway.service"))?;
    systemctl(&["daemon-reload"])?;
    let _ = systemctl(&["reset-failed"]);
    if stopped.is_ok() {
        userctl(&["daemon-reload"])?;
        let _ = userctl(&["reset-failed"]);
    }
    println!("== 3. Removing data ==");
    for path in data {
        if remove(&path)? {
            println!("  removing {}", path.display());
        } else {
            println!("  missing {}", path.display());
        }
    }

    println!("== 4. Cleaning up the old scheme's network ==");
    for chain in ["INPUT", "FORWARD"] {
        let rules = checked(&host.iptables, &["-w", "5", "-S", chain])?;
        for line in rules.lines().filter(|line| line.contains("FC_")) {
            remove_rule(&host, line, false)?;
        }
    }
    let chains = checked(&host.iptables, &["-w", "5", "-nL"])?;
    for line in chains
        .lines()
        .filter_map(|line| line.strip_prefix("Chain FC_"))
    {
        let suffix = line.split_whitespace().next().unwrap_or_default();
        if suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        {
            let name = format!("FC_{suffix}");
            checked(&host.iptables, &["-w", "5", "-F", &name])?;
            checked(&host.iptables, &["-w", "5", "-X", &name])?;
        }
    }
    let nat = checked(
        &host.iptables,
        &["-w", "5", "-t", "nat", "-S", "POSTROUTING"],
    )?;
    for line in nat.lines().filter(|line| {
        line.split_whitespace().any(|word| {
            word.strip_prefix("172.16.0.")
                .and_then(|address| address.strip_suffix("/32"))
                .and_then(|byte| byte.parse::<u8>().ok())
                .is_some()
        })
    }) {
        remove_rule(&host, line, true)?;
    }
    for (tap, slot) in taps {
        match tap_state(&host, &tap, slot)? {
            Tap::Owned => {
                checked(&host.ip, &["link", "del", &tap])?;
            }
            Tap::Absent => (),
            Tap::Other => println!("  leaving {tap}: not a TAP"),
            Tap::Address(expect) => println!("  leaving {tap}: does not hold {expect}"),
        }
    }
    println!("== 5. Verification ==");
    if let Ok(processes) = checked(Path::new("/usr/bin/pgrep"), &["-af", "firecracker"]) {
        print!("{processes}");
    } else {
        println!("  no firecracker processes");
    }
    let remaining = checked(&host.ip, &["-br", "link", "show"])?;
    for tap in remaining
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| {
            name.strip_prefix("tap").is_some_and(|number| {
                !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
            })
        })
    {
        println!("  unclaimed interface left in place: {tap}");
    }
    print!("{}", checked(Path::new("/usr/bin/df"), &["-h", "/"])?);
    println!("\nDone. New VMs are created by vmnook host create-personal-vm.");
    if args.get_flag("reboot") {
        println!("Rebooting...");
        systemctl(&["reboot"])?;
    }
    Ok(0)
}

fn remove_rule(host: &Host, line: &str, nat: bool) -> Result<()> {
    let Some(words) = shlex::split(line) else {
        return Err(Failure::failed("Invalid iptables rule listing"));
    };
    if words.first().is_none_or(|word| word != "-A") {
        return Ok(());
    }
    let mut args = vec!["-w", "5"];
    if nat {
        args.extend(["-t", "nat"]);
    }
    args.push("-D");
    args.extend(words[1..].iter().map(String::as_str));
    let output = platform::run(&host.iptables, &args, Duration::from_secs(10))?;
    if !output.status.success() {
        return Err(Failure::failed("iptables failed to remove a legacy rule"));
    }
    Ok(())
}

enum Tap {
    Owned,
    Absent,
    Other,
    Address(String),
}

fn tap_state(host: &Host, tap: &str, slot: u64) -> Result<Tap> {
    let path = Path::new("/sys/class/net").join(tap);
    if !path.exists() {
        return Ok(Tap::Absent);
    }
    let flags = fs::read_to_string(path.join("tun_flags")).unwrap_or_default();
    if flags
        .trim()
        .strip_prefix("0x")
        .and_then(|value| u32::from_str_radix(value, 16).ok())
        .is_none_or(|flags| flags & 0xf != 2)
    {
        return Ok(Tap::Other);
    }
    let expected = format!("172.16.0.{}/30", slot * 4 + 1);
    let output = platform::run(
        &host.ip,
        &["-o", "-4", "addr", "show", "dev", tap],
        Duration::from_secs(5),
    )?;
    let actual = String::from_utf8_lossy(&output.stdout);
    if output.status.success()
        && actual
            .lines()
            .filter_map(|line| line.split_whitespace().nth(3))
            .eq([expected.as_str()])
    {
        Ok(Tap::Owned)
    } else {
        Ok(Tap::Address(expected))
    }
}

fn remove(path: &Path) -> Result<bool> {
    let mut directory = File::open("/")?;
    let parent = path.parent().expect("teardown file has a parent");
    for component in parent.components() {
        if let Component::Normal(name) = component {
            let candidate =
                PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name);
            match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(candidate)
            {
                Ok(file) => directory = file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(platform::path_error(error, parent)),
            }
        }
    }
    let file = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()))
        .join(path.file_name().unwrap());
    match file.symlink_metadata() {
        Ok(info) if info.is_dir() => fs::remove_dir_all(file)?,
        Ok(_) => fs::remove_file(file)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(platform::path_error(error, path)),
    }
    directory.sync_all()?;
    Ok(true)
}
