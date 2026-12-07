use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Arg, ArgAction, ArgMatches, Command};

use crate::{
    cli::{Failure, Result},
    inspect::{truthy, vm_name},
    platform::{self, Host},
};

pub fn command() -> Command {
    Command::new("export-storage-nfs")
        .arg(
            Arg::new("refresh")
                .long("refresh")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("locked")
                .long("locked")
                .hide(true)
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("members").num_args(0..).requires("refresh"))
}

fn env_path(name: &str, default: impl Into<PathBuf>) -> PathBuf {
    std::env::var_os(name)
        .filter(|path| !path.is_empty())
        .map_or_else(|| default.into(), PathBuf::from)
}

pub fn dispatch(mut host: Host, args: &ArgMatches) -> Result<u8> {
    if !cfg!(target_os = "linux") || unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed("Run through sudo on the Pi VM host"));
    }
    let mount = env_path("MOUNT", "/srv/ssd");
    let mount_text = mount
        .to_str()
        .filter(|text| {
            mount.is_absolute()
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        })
        .ok_or_else(|| Failure::failed("Invalid storage mount path"))?;
    host.vms = env_path("VMS_DIR", mount.join("vms"));
    let exports = env_path("EXPORTS_FILE", "/etc/exports");
    let dropin = env_path(
        "NFS_DROPIN_DIR",
        "/etc/systemd/system/nfs-kernel-server.service.d",
    );
    let refresh = args.get_flag("refresh");
    let env_names = std::env::var("MEMBERS")
        .ok()
        .filter(|names| !names.is_empty())
        .unwrap_or("alice bob carol".into());
    let names: Vec<_> = if refresh {
        args.get_many::<String>("members")
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect()
    } else {
        env_names.split_whitespace().collect()
    };
    if !refresh && names.is_empty() {
        return Err(Failure::failed(
            "ERROR: MEMBERS must contain at least one VM name",
        ));
    }
    // A standalone command always owns its lock. Transactions use nfs::refresh directly.
    let _hold = platform::assignment_lock(&host.vms)?;
    let mut members = Vec::new();
    for name in names {
        if !vm_name(name) || name == "root" {
            return Err(Failure::failed(format!(
                "ERROR: invalid member name in MEMBERS: {name}"
            )));
        }
        let metadata = host.vms.join(name).join("vm.json");
        let row: serde_json::Value =
            serde_json::from_reader(platform::open_owned(&metadata, 0o022, true)?)?;
        if row["name"] != name || row.get("class").is_some_and(|class| class != "member") {
            return Err(Failure::failed(format!(
                "ERROR: '{name}' is not a member VM"
            )));
        }
        if !refresh && truthy(&row["slot_transaction"]) {
            return Err(Failure::failed(format!(
                "ERROR: '{name}' has a pending slot change; use vmnook slot reconcile"
            )));
        }
        let address = row["guest"]
            .as_str()
            .and_then(|guest| guest.parse::<Ipv4Addr>().ok())
            .ok_or_else(|| {
                Failure::failed(format!("ERROR: invalid guest IPv4 address for '{name}'"))
            })?;
        if !row["slot"].is_null()
            && row["slot"]
                .as_u64()
                .and_then(|slot| u8::try_from(slot).ok())
                .and_then(crate::network::addresses)
                .is_none_or(|record| record["guest"] != row["guest"])
        {
            return Err(Failure::failed(format!(
                "ERROR: guest address for '{name}' does not match the slot assignment"
            )));
        }
        members.push((name.to_owned(), address));
    }

    let run = |program: &Path, argv: &[&str]| -> Result<std::process::Output> {
        let output = platform::run(program, argv, Duration::from_secs(300))?;
        if output.status.success() {
            Ok(output)
        } else {
            Err(Failure::failed(format!(
                "{} {} failed",
                program.display(),
                argv.join(" ")
            )))
        }
    };
    crate::nfs::publish_exports(&host, &mount, &exports, members, refresh, || {
        if !refresh {
            run(
                Path::new("/usr/bin/env"),
                &[
                    "DEBIAN_FRONTEND=noninteractive",
                    "/usr/bin/apt-get",
                    "install",
                    "-y",
                    "nfs-kernel-server",
                ],
            )?;
        }
        Ok(())
    })?;
    if !refresh {
        std::fs::create_dir_all(&dropin)?;
        platform::write_atomic(
            &dropin.join("ssd-mount.conf"),
            format!("[Unit]\nRequiresMountsFor={mount_text}\n").as_bytes(),
            0o644,
        )?;
        run(&host.systemctl, &["daemon-reload"])?;
        run(&host.systemctl, &["enable", "--now", "nfs-kernel-server"])?;
        println!("\nExports:");
        io::stdout().write_all(&run(&host.exportfs, &["-v"])?.stdout)?;
        println!("NFS port:");
        if let Ok(output) = run(Path::new("/usr/bin/ss"), &["-ltnp"]) {
            for line in String::from_utf8_lossy(&output.stdout)
                .lines()
                .filter(|line| line.contains(":2049"))
            {
                println!("{line}");
            }
        }
        println!("\nEach VM is authorized for only its own folder and exchange.");
    }
    Ok(0)
}
