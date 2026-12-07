use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::time::{Duration, Instant};

use clap::Command;
use serde_json::Value;

use crate::{
    cli::{Failure, Result},
    platform::{self, Host},
};

pub fn command() -> Command {
    Command::new("setup-ssd")
}

pub fn dispatch(host: &Host) -> Result<u8> {
    if !cfg!(target_os = "linux") || unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed("Run through sudo on the Pi VM host"));
    }
    let environment = |name, default: &str| {
        std::env::var(name)
            .ok()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| default.to_owned())
    };
    let dev = environment("DEV", "/dev/sda");
    let mount = environment("MOUNT", "/srv/ssd");
    let label = environment("LABEL", "ssd");
    let safe_path = |value: &str| {
        value.len() > 1
            && value.starts_with('/')
            && value
                .split('/')
                .all(|segment| segment != ".." && segment != ".")
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
    };
    if !safe_path(&dev) || !dev.starts_with("/dev/") || !safe_path(&mount) {
        return Err(Failure::failed("ERROR: invalid device or mount path"));
    }
    if label.len() > 16 || label.chars().any(|character| character.is_control()) {
        return Err(Failure::failed("ERROR: invalid ext4 label"));
    }
    let is_block = |path| fs::metadata(path).is_ok_and(|info| info.file_type().is_block_device());
    if !is_block(&dev) {
        return Err(Failure::failed(format!("ERROR: no block device {dev}")));
    }
    let dev = Path::new(&dev).canonicalize()?;
    let dev = dev
        .to_str()
        .filter(|value| value.starts_with("/dev/") && safe_path(value))
        .ok_or_else(|| Failure::failed("ERROR: invalid resolved device path"))?;
    let mount_path = Path::new(&mount);
    let task = |program: &str, args: &[&str]| -> Result<String> {
        let output = platform::run(Path::new(program), args, Duration::from_secs(60))?;
        if !output.status.success() {
            return Err(Failure::failed(format!(
                "{} failed: {}",
                program,
                String::from_utf8_lossy(&output.stderr).trim_end()
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    };
    let probe = |path: &str, field: &str| -> Result<Option<String>> {
        let output = platform::run(
            Path::new("/usr/sbin/blkid"),
            &["-p", "-o", "value", "-s", field, path],
            Duration::from_secs(10),
        )?;
        match output.status.code() {
            Some(0) => {
                let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                Ok((!text.is_empty()).then_some(text))
            }
            Some(2) => Ok(None),
            _ => Err(Failure::failed(format!(
                "ERROR: cannot identify filesystem on {path}"
            ))),
        }
    };
    let disks: Value = serde_json::from_str(&task(
        "/usr/bin/lsblk",
        &[
            "--json",
            "--tree",
            "--paths",
            "--output",
            "NAME,TYPE,MOUNTPOINTS",
            dev,
        ],
    )?)?;
    let records = disks["blockdevices"]
        .as_array()
        .ok_or_else(|| Failure::failed("ERROR: invalid lsblk inventory"))?;
    let [disk] = records.as_slice() else {
        return Err(Failure::failed("ERROR: ambiguous block device"));
    };
    let configured = platform::run(
        &host.findmnt,
        &[
            "--noheadings",
            "--raw",
            "--output",
            "SOURCE",
            "--mountpoint",
            &mount,
        ],
        Duration::from_secs(5),
    )?;
    let mounted_source = if configured.status.success() {
        let source = String::from_utf8_lossy(&configured.stdout)
            .trim()
            .to_owned();
        if source.is_empty() || source.contains('\n') {
            return Err(Failure::failed("ERROR: ambiguous mount source"));
        }
        Some(Path::new(&source).canonicalize()?)
    } else {
        None
    };
    let acceptable = |row: &Value| {
        row["mountpoints"].as_array().is_some_and(|points| {
            points
                .iter()
                .all(|point| point.is_null() || point.as_str() == Some(mount.as_str()))
        })
    };
    if !acceptable(disk) {
        return Err(Failure::failed(format!(
            "ERROR: {dev} is mounted outside {mount}"
        )));
    }
    let filesystem = probe(dev, "TYPE")?;
    if let Some(other) = filesystem.as_deref().filter(|kind| *kind != "ext4") {
        return Err(Failure::failed(format!(
            "ERROR: {dev} contains filesystem '{other}'. The owner must handle this; leaving it untouched."
        )));
    }
    let partition = format!(
        "{dev}{}1",
        if dev.as_bytes().last().is_some_and(u8::is_ascii_digit) {
            "p"
        } else {
            ""
        }
    );
    let target = if let Some(children) = disk["children"]
        .as_array()
        .filter(|children| !children.is_empty())
    {
        let [first] = children.as_slice() else {
            return Err(Failure::failed(
                "ERROR: device has multiple partitions or holders",
            ));
        };
        if first["name"] != partition
            || first["type"] != "part"
            || first["children"]
                .as_array()
                .is_some_and(|items| !items.is_empty())
            || !acceptable(first)
        {
            return Err(Failure::failed(
                "ERROR: partition has a holder or an unexpected mount",
            ));
        }
        &partition
    } else if filesystem.is_some() {
        dev
    } else {
        if mounted_source.is_some() || probe(dev, "PTTYPE")?.is_some() {
            return Err(Failure::failed(
                "ERROR: refusing to replace an existing mount or partition table",
            ));
        }
        if disk["type"] != "disk" && disk["type"] != "loop" {
            return Err(Failure::failed(
                "ERROR: use an entire disk or a disposable loop device",
            ));
        }
        println!("Creating GPT and partition on {dev}");
        task("/usr/sbin/parted", &["-s", dev, "mklabel", "gpt"])?;
        task(
            "/usr/sbin/parted",
            &["-s", dev, "mkpart", "primary", "ext4", "1MiB", "100%"],
        )?;
        if task("/usr/bin/partx", &["-u", dev]).is_err() {
            let _ = task("/usr/sbin/partprobe", &[dev]);
        }
        task("/usr/bin/udevadm", &["settle"])?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !is_block(&partition) {
            if Instant::now() >= deadline {
                return Err(Failure::failed(format!(
                    "ERROR: partition {partition} did not appear"
                )));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        &partition
    };
    if let Some(source) = mounted_source {
        if source != Path::new(target).canonicalize()? {
            return Err(Failure::failed(format!(
                "ERROR: {mount} is mounted from another device"
            )));
        }
    }
    match probe(target, "TYPE")?.as_deref() {
        Some("ext4") => (),
        Some(other) => {
            return Err(Failure::failed(format!(
                "ERROR: {target} contains filesystem '{other}'"
            )));
        }
        None => {
            println!("Creating ext4 on {target}");
            task("/usr/sbin/mkfs.ext4", &["-q", "-L", &label, target])?;
        }
    }
    let uuid = probe(target, "UUID")?
        .filter(|uuid| {
            uuid.bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
        })
        .ok_or_else(|| Failure::failed("ERROR: ext4 UUID is missing"))?;
    println!("UUID={uuid}");
    fs::create_dir_all(mount_path)?;
    if mount_path.canonicalize()? != mount_path {
        return Err(Failure::failed(format!(
            "ERROR: use the canonical mount path for {mount}"
        )));
    }
    let fstab = Path::new("/etc/fstab");
    let file = platform::open_owned(fstab, 0o022, true)?;
    let mode = file.metadata()?.mode() & 0o7777;
    let original =
        String::from_utf8(platform::read_bounded(file, 8 << 20)?).map_err(io::Error::other)?;
    let selector = format!("UUID={uuid}");
    let mut found = false;
    for line in original.lines() {
        let fields: Vec<_> = line.split('#').next().unwrap().split_whitespace().collect();
        if let [source, destination, kind, ..] = fields.as_slice() {
            if *source == selector || *destination == mount {
                if *source != selector || *destination != mount || *kind != "ext4" || found {
                    return Err(Failure::failed("ERROR: conflicting /etc/fstab entry"));
                }
                found = true;
            }
        }
    }
    if !found {
        let new = format!(
            "{}\n{selector} {mount} ext4 defaults,noatime,nofail,x-systemd.device-timeout=15 0 2\n",
            original.trim_end_matches('\n')
        );
        platform::write_atomic(fstab, new.as_bytes(), mode)?;
    }
    let systemctl = host
        .systemctl
        .to_str()
        .ok_or_else(|| Failure::failed("Invalid systemctl path"))?;
    task(systemctl, &["daemon-reload"])?;
    if !platform::run(&host.mountpoint, &["-q", &mount], Duration::from_secs(5))?
        .status
        .success()
    {
        task("/usr/bin/mount", &[&mount])?;
    }
    let check = task(
        "/usr/bin/findmnt",
        &[
            "--noheadings",
            "--raw",
            "--output",
            "UUID",
            "--mountpoint",
            &mount,
        ],
    )?;
    if check != uuid {
        return Err(Failure::failed(format!(
            "ERROR: mounted UUID changed at {mount}"
        )));
    }
    let storage_account = || task("/usr/bin/getent", &["passwd", "storage"]);
    if storage_account().is_err() {
        task(
            "/usr/sbin/useradd",
            &[
                "--system",
                "--user-group",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                "storage",
            ],
        )?;
    }
    for (folder, owner, mode) in [
        ("storage", "storage", "2775"),
        ("vms", "root", "0755"),
        ("template", "root", "0755"),
    ] {
        let directory = mount_path.join(folder);
        if directory
            .symlink_metadata()
            .is_ok_and(|info| !info.is_dir())
        {
            return Err(Failure::failed(format!(
                "ERROR: unsafe directory {}",
                directory.display()
            )));
        }
        task(
            "/usr/bin/install",
            &[
                "-d",
                "-o",
                owner,
                "-g",
                owner,
                "-m",
                mode,
                &directory.to_string_lossy(),
            ],
        )?;
    }
    println!(
        "\nDone.\n  Shared folder (SMB + NFS): {mount}/storage    owner storage:storage, 2775\n  VM disks and configs:      {mount}/vms\n  Guest template and kernel: {mount}/template\n  Swap was not changed — it stays on the SD card.\n\nCheck:\n  findmnt {mount}\n  ls -ld {mount}/storage {mount}/vms {mount}/template"
    );
    Ok(0)
}
