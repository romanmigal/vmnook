use crate::{
    cli::{Failure, Result},
    platform::{self, Host},
};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub(super) const STATE: &str = "/etc/vmnook/package";
pub const BINARY: &str = "/usr/local/bin/vmnook";
const INSTALLER: &str = "/usr/local/lib/vmnook/install.sh";

fn setting(name: &str) -> Result<Option<String>> {
    let path = Path::new(STATE).join(name);
    match platform::open_owned(&path, 0o077, true) {
        Ok(file) => {
            let contents =
                String::from_utf8(platform::read_bounded(file, 4096)?).map_err(io::Error::other)?;
            Ok(Some(contents.trim_end_matches('\n').to_owned()))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(platform::path_error(error, &path)),
    }
}

pub fn default_template(host: &Host) -> Result<PathBuf> {
    let template = host.vms.parent().unwrap().join("template");
    let directory = match setting("template")? {
        Some(release)
            if release.starts_with("release-")
                && release
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)) =>
        {
            template.join(release)
        }
        Some(_) => return Err(Failure::failed("Invalid installed template location")),
        None => template,
    };
    Ok(directory.join("template.ext4.gz"))
}

pub fn verify_storage(host: &Host) -> Result<()> {
    let Some(storage) = setting("storage")? else {
        return Ok(());
    };
    let mount = host.vms.parent().unwrap();
    let (kind, source) = storage
        .split_once(' ')
        .ok_or_else(|| Failure::failed("Invalid installed storage configuration"))?;
    let mount_text = mount.to_string_lossy();
    let uuid = matches!(kind, "ext4" | "existing");
    let columns = if uuid { "FSTYPE,UUID" } else { "TARGET" };
    let output = platform::run(
        &host.findmnt,
        &["-nro", columns, "--mountpoint", &mount_text],
        Duration::from_secs(5),
    )?;
    let matches = output.status.success()
        && if uuid {
            let expected = format!("ext4 {source}");
            String::from_utf8_lossy(&output.stdout).trim_end() == expected
        } else {
            kind == "bind"
                && fs::metadata(source)
                    .ok()
                    .zip(fs::metadata(mount).ok())
                    .is_some_and(|(source, target)| {
                        (source.dev(), source.ino()) == (target.dev(), target.ino())
                    })
        };
    if !matches {
        return Err(Failure::refused(format!(
            "VM storage is unavailable at {mount_text} ({source}). Reconnect the volume or restore its mount."
        )));
    }
    Ok(())
}

pub fn exports_file(host: &Host) -> PathBuf {
    let legacy = host.config.with_file_name("exports");
    if host.config != Path::new("/etc/vm-lifecycle.json") || !Path::new(STATE).is_dir() {
        return legacy;
    }
    if fs::read_to_string(&legacy).is_ok_and(|text| {
        text.lines()
            .any(|line| line == "# BEGIN managed member storage exports")
    }) {
        return legacy;
    }
    PathBuf::from("/etc/exports.d/vmnook-release.exports")
}

pub(crate) fn vm_start_lock(host: &Host) -> Result<Option<File>> {
    let path = Path::new(STATE).join("lock");
    let file = match platform::open_owned(&path, 0o077, true) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(platform::path_error(error, &path)),
    };
    match platform::flock(&file, libc::LOCK_SH | libc::LOCK_NB) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            return Err(Failure::refused(
                "VMNook installation or removal is in progress",
            ));
        }
        Err(error) => return Err(platform::path_error(error, &path)),
    }
    verify_storage(host)?;
    Ok(Some(file))
}

pub fn uninstall() -> Result<u8> {
    match platform::open_owned(Path::new(INSTALLER), 0o022, true) {
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(Failure::refused(
                "VMNook was not installed by the release installer",
            ));
        }
        Err(error) => return Err(error.into()),
    }
    Err(Command::new("/bin/sh")
        .args([INSTALLER, "--uninstall"])
        .exec()
        .into())
}
