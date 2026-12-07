use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command as Process;
use std::time::Duration;

use clap::Command;
use ipnet::Ipv4Net;

use crate::{
    cli::{Failure, Result},
    inspect::vm_name,
    platform::{self, Host},
};

pub fn command() -> Command {
    Command::new("smb-share")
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
    let mount = environment("MOUNT", "/srv/ssd");
    let share = format!("{}/storage", mount.trim_end_matches('/'));
    let net = environment("LAN_NET", "192.0.2.0/24");
    let conf = environment("SMB_CONF", "/etc/samba/smb.conf");
    let dropin = environment("SMB_DROPIN_DIR", "/etc/systemd/system/smbd.service.d");
    let member_line = environment("MEMBERS", "alice bob carol");
    let members: Vec<_> = member_line.split_whitespace().collect();
    if members.is_empty()
        || members.iter().any(|name| {
            !vm_name(name) || matches!(*name, "root" | "global" | "storage" | "exchange")
        })
        || members.iter().collect::<BTreeSet<_>>().len() != members.len()
    {
        return Err(Failure::failed(
            "ERROR: MEMBERS must contain distinct valid VM names",
        ));
    }
    if net.parse::<Ipv4Net>().is_err() && net.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(Failure::failed("ERROR: invalid LAN_NET"));
    }
    if !mount.starts_with('/')
        || mount == "/"
        || !mount
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        || mount.split('/').any(|part| part == ".." || part == ".")
        || !Path::new(&conf).is_absolute()
        || !Path::new(&dropin).is_absolute()
    {
        return Err(Failure::failed(
            "ERROR: invalid storage or configuration path",
        ));
    }
    let checked = |program: &Path, args: &[&str]| -> Result<std::process::Output> {
        let output = platform::run(program, args, Duration::from_secs(300))?;
        if output.status.success() {
            Ok(output)
        } else {
            Err(Failure::failed(format!(
                "{} {} failed",
                program.display(),
                args.join(" ")
            )))
        }
    };
    if checked(&host.mountpoint, &["-q", &mount]).is_err() {
        return Err(Failure::failed(format!("ERROR: {mount} is not mounted")));
    }
    let getent = Path::new("/usr/bin/getent");
    let storage = checked(getent, &["passwd", "storage"])
        .map_err(|_| Failure::failed("ERROR: no user storage — run setup-ssd first"))?;
    let entry = String::from_utf8_lossy(&storage.stdout);
    let account: Vec<_> = entry.trim().split(':').collect();
    let [name, _, uid, gid, _, _, _] = account.as_slice() else {
        return Err(Failure::failed("ERROR: invalid storage account"));
    };
    let maybe_ids = uid.parse::<u32>().ok().zip(gid.parse::<u32>().ok());
    let Some((uid, gid)) =
        maybe_ids.filter(|(uid, gid)| *name == "storage" && *uid != 0 && *gid != 0)
    else {
        return Err(Failure::failed("ERROR: invalid storage account"));
    };
    checked(
        Path::new("/usr/bin/env"),
        &[
            "DEBIAN_FRONTEND=noninteractive",
            "/usr/bin/apt-get",
            "install",
            "-y",
            "samba",
        ],
    )?;
    let share_dir = Path::new(&share);
    crate::nfs::storage_dir(share_dir, uid, gid)?;
    for folder in members.iter().copied().chain(["exchange"]) {
        crate::nfs::storage_dir(&share_dir.join(folder), uid, gid)?;
    }

    let config_file = Path::new(&conf);
    let file = platform::open_owned(config_file, 0o022, true)?;
    let mode = file.metadata()?.mode() & 0o7777;
    let original = platform::read_bounded(file, 8 << 20)?;
    let text = std::str::from_utf8(&original).map_err(io::Error::other)?;
    let rendered = render(text, &net, &share, &members)?;
    let parent = config_file.parent().unwrap();
    let mut candidate = tempfile::NamedTempFile::new_in(parent)?;
    candidate.write_all(rendered.as_bytes())?;
    candidate.as_file_mut().sync_all()?;
    checked(
        Path::new("/usr/bin/testparm"),
        &["-s", &candidate.path().to_string_lossy()],
    )?;

    let pdbedit = Path::new("/usr/bin/pdbedit");
    let smbpasswd = Path::new("/usr/bin/smbpasswd");
    let users = checked(pdbedit, &["-L"])?;
    let users: BTreeSet<_> = String::from_utf8_lossy(&users.stdout)
        .lines()
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.to_owned()))
        .collect();
    for member in &members {
        if checked(getent, &["passwd", member]).is_err() {
            checked(
                Path::new("/usr/sbin/useradd"),
                &[
                    "--system",
                    "--no-create-home",
                    "--user-group",
                    "--shell",
                    "/usr/sbin/nologin",
                    member,
                ],
            )?;
        }
        if !users.contains(*member) {
            println!("Enter the Samba password for '{member}':");
            if !Process::new(smbpasswd)
                .args(["-a", member])
                .env_clear()
                .env("LANG", "C.UTF-8")
                .status()?
                .success()
            {
                return Err(Failure::failed("smbpasswd failed"));
            }
        }
        checked(smbpasswd, &["-e", member])?;
    }
    let backup = format!("{conf}.orig");
    if let Err(error) = fs::symlink_metadata(&backup) {
        if error.kind() != io::ErrorKind::NotFound {
            return Err(error.into());
        }
        let mut saved = tempfile::NamedTempFile::new_in(parent)?;
        saved.write_all(&original)?;
        use std::os::unix::fs::PermissionsExt;
        saved
            .as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
        saved.as_file().sync_all()?;
        saved
            .persist_noclobber(&backup)
            .map_err(|failure| failure.error)?;
        fs::File::open(parent)?.sync_all()?;
    }
    if original != rendered.as_bytes() {
        platform::write_atomic(config_file, rendered.as_bytes(), mode)?;
    }
    println!("smb.conf: private member shares and exchange configured");
    if users.contains("storage") {
        checked(smbpasswd, &["-d", "storage"])?;
    }
    let directory = Path::new(&dropin);
    fs::create_dir_all(directory)?;
    let info = directory.symlink_metadata()?;
    if !info.is_dir() || info.uid() != 0 || info.mode() & 0o022 != 0 {
        return Err(Failure::failed("ERROR: unsafe systemd drop-in directory"));
    }
    platform::write_atomic(
        &directory.join("ssd-mount.conf"),
        format!("[Unit]\nRequiresMountsFor={mount}\n").as_bytes(),
        0o644,
    )?;
    for args in [
        &["daemon-reload"][..],
        &["enable", "smbd"],
        &["reload-or-restart", "smbd"],
    ] {
        checked(&host.systemctl, args)?;
    }
    let output = checked(Path::new("/usr/bin/hostname"), &["-I"])?;
    let addresses = String::from_utf8_lossy(&output.stdout);
    let address = addresses.split_whitespace().next().unwrap_or("");
    println!(
        "\nDone. LAN access (only {net} is allowed):\n  Private shares: see configured member shares for {member_line}\n  Common share:   \\\\{address}\\exchange\n  Login:          the matching member account and its password\n\nCheck: testparm -s ; ss -ltnp | grep -E ':445|:139'"
    );
    Ok(0)
}

fn render(text: &str, net: &str, share: &str, members: &[&str]) -> Result<String> {
    let global = [
        ("hosts allow", net),
        ("hosts deny", "0.0.0.0/0"),
        ("map to guest", "never"),
        ("server min protocol", "SMB2"),
        ("access based share enum", "yes"),
    ];
    let managed: BTreeSet<_> = ["storage", "exchange", "alice", "bob", "carol"]
        .into_iter()
        .chain(members.iter().copied())
        .collect();
    let mut section = String::new();
    let mut found = false;
    let mut out = String::new();
    let append_global = |out: &mut String| {
        out.truncate(out.trim_end_matches('\n').len());
        out.push('\n');
        for (key, value) in global {
            out.push_str(&format!("   {key} = {value}\n"));
        }
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(name) = trimmed
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
        {
            if section == "global" {
                append_global(&mut out);
            }
            section = name.to_ascii_lowercase();
            found |= section == "global";
        }
        if managed.contains(section.as_str()) {
            continue;
        }
        if section == "global"
            && trimmed.split_once('=').is_some_and(|(key, _)| {
                let key = key
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .to_ascii_lowercase();
                global.iter().any(|(setting, _)| *setting == key)
            })
        {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !found {
        return Err(Failure::failed(
            "could not find the [global] section in smb.conf",
        ));
    }
    if section == "global" {
        append_global(&mut out);
    }
    out.truncate(out.trim_end_matches('\n').len());
    out.push('\n');
    for (folder, users) in members
        .iter()
        .map(|name| (*name, (*name).to_owned()))
        .chain([("exchange", members.join(" "))])
    {
        out.push_str(&format!(
            "\n[{folder}]\n   path = {share}/{folder}\n   browseable = yes\n   read only = no\n   valid users = {users}\n   force user = storage\n   force group = storage\n   wide links = no\n   create mask = 0664\n   directory mask = 2775\n"
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switches_legacy_smb_globals_and_replaces_only_managed_shares() {
        let source = "[GLOBAL]\n HoStS  allow = world\n   workgroup = LAN\n[storage]\n   path = /srv/ssd/storage\n[other]\n   path = /opt/other\n";
        let result = render(
            source,
            "192.0.2.0/24",
            "/srv/ssd/storage",
            &["alpha", "beta"],
        )
        .unwrap();
        assert_eq!(
            result,
            render(
                &result,
                "192.0.2.0/24",
                "/srv/ssd/storage",
                &["alpha", "beta"]
            )
            .unwrap()
        );
        assert!(result.contains("[other]\n   path = /opt/other"));
        assert!(result.contains("hosts allow = 192.0.2.0/24"));
        assert!(result.contains("[exchange]\n   path = /srv/ssd/storage/exchange\n   browseable = yes\n   read only = no\n   valid users = alpha beta"));
        assert!(!result.contains("world") && !result.contains("[storage]"));
    }
}
