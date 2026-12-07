pub mod audit;
pub mod bench;
mod entry;
pub mod managed;
pub mod nfs;
pub mod release;
pub mod sessions;
pub mod smb;
pub mod ssd;
pub mod upgrade;
pub mod vm_units;
pub mod wipe;
pub mod workstation;

use crate::{
    cli::{Failure, Result},
    inspect::vm_name,
    platform::{self, Host},
};
use clap::{Arg, ArgMatches, Command, value_parser};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub fn permission_command() -> Command {
    Command::new("check-vm-permissions")
        .about("Check ownership, type and permissions of a VM's private files.")
        .arg(Arg::new("vm").required(true))
        .arg(
            Arg::new("root")
                .long("root")
                .default_value("/srv/ssd/vms")
                .value_parser(value_parser!(PathBuf)),
        )
}

pub fn check_permissions(args: &ArgMatches) -> Result<u8> {
    let name = args.get_one::<String>("vm").unwrap();
    if name == "root" || !vm_name(name) {
        return Err(Failure::failed(format!("Invalid VM name: '{name}'")));
    }
    let root = args.get_one::<PathBuf>("root").unwrap().join(name);
    for (relative, directory, mode) in [
        ("", true, 0o700),
        ("rootfs.ext4", false, 0o600),
        ("vm.json", false, 0o600),
        ("firecracker.json", false, 0o600),
        ("network.sh", false, 0o700),
        (".lifecycle", true, 0o700),
    ] {
        let path = if relative.is_empty() {
            root.clone()
        } else {
            root.join(relative)
        };
        let kind = if directory {
            "directory"
        } else {
            "regular file"
        };
        let expected = format!(
            "{}: expected {kind}, uid 0, mode {mode:04o}",
            path.display()
        );
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if relative == ".lifecycle" && error.kind() == io::ErrorKind::NotFound => {
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(Failure::failed(format!("{expected}; actual: missing")));
            }
            Err(error) => {
                return Err(Failure::failed(format!(
                    "{expected}; actual: {}",
                    platform::path_error(error, &path).message
                )));
            }
        };
        let actual_kind = if meta.is_dir() {
            "directory"
        } else if meta.is_file() {
            "regular file"
        } else if meta.is_symlink() {
            "symlink"
        } else {
            "other"
        };
        let uid = meta.uid();
        let actual_mode = meta.mode() & 0o7777;
        if actual_kind != kind || uid != 0 || actual_mode != mode {
            return Err(Failure::failed(format!(
                "{expected}; actual {actual_kind}, uid {uid}, mode {actual_mode:04o}"
            )));
        }
    }
    Ok(0)
}

pub fn web_command() -> Command {
    Command::new("install-harness-web")
        .arg(
            Arg::new("root")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(Arg::new("user").required(true))
}

pub fn install_web(host: &Host, args: &ArgMatches) -> Result<u8> {
    install_web_at(
        host,
        args.get_one::<PathBuf>("root").unwrap(),
        args.get_one::<String>("user").unwrap(),
    )
}

pub(crate) fn install_web_at(host: &Host, root: &Path, user: &str) -> Result<u8> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed("Run through sudo on the host"));
    }
    let root = root.canonicalize()?;
    let root_arg = root
        .to_str()
        .ok_or_else(|| Failure::failed("Invalid guest root"))?;
    if root == Path::new("/")
        || !platform::run(
            &host.mountpoint,
            &["-q", "--", root_arg],
            Duration::from_secs(5),
        )?
        .status
        .success()
    {
        return Err(Failure::failed("The guest root must be a separate mount"));
    }
    if user == "root" || !vm_name(user) {
        return Err(Failure::failed("Specify a personal guest user"));
    }
    let etc = guest_directory(&root, &["etc"])?;
    let passwd = platform::open_owned(&etc.join("passwd"), 0o022, false)?;
    let passwd = platform::read_bounded(passwd, 1024 * 1024)?;
    let harness = guest_directory(&root, &["opt", "harness", "bin"])?.join("dsh");
    let expected = || Failure::failed("Expected a personal guest with Harness installed");
    if !String::from_utf8_lossy(&passwd)
        .lines()
        .any(|line| line.split_once(':').is_some_and(|(name, _)| name == user))
        || !harness.canonicalize().is_ok_and(|path| {
            path.starts_with(&root)
                && fs::metadata(path).is_ok_and(|info| info.is_file() && info.mode() & 0o111 != 0)
        })
    {
        return Err(expected());
    }
    let bin = guest_directory(&root, &["usr", "local", "bin"])?;
    let units = guest_directory(&root, &["etc", "systemd", "system"])?;
    install_guest_elf(&bin, &["start-harness-web", "check-harness-activity"])?;
    platform::write_atomic(
        &units.join("harness-web@.service"),
        include_bytes!("guest/harness-web@.service"),
        0o644,
    )?;
    let arguments = [
        format!("--root={root_arg}"),
        "enable".into(),
        format!("harness-web@{user}.service"),
    ];
    let refs = arguments.each_ref().map(String::as_str);
    let status = platform::run(&host.systemctl, &refs, Duration::from_secs(30))?;
    if !status.status.success() {
        return Err(Failure::failed(
            String::from_utf8_lossy(&status.stderr).trim_end(),
        ));
    }
    Ok(0)
}

pub(crate) fn install_factory_guest(host: &Host, root: &Path) -> Result<()> {
    let bin = guest_directory(root, &["usr", "local", "bin"])?;
    let units = guest_directory(root, &["etc", "systemd", "system"])?;
    install_guest_elf(&bin, &["dsh-run", "fcnet-setup.sh", "guest-default-route"])?;
    for (name, body) in [
        (
            "fcnet.service",
            include_bytes!("guest/fcnet.service").as_slice(),
        ),
        (
            "guest-default-route.service",
            include_bytes!("guest/guest-default-route.service").as_slice(),
        ),
    ] {
        platform::write_atomic(&units.join(name), body, 0o644)?;
    }
    let root = format!("--root={}", root.display());
    let result = platform::run(
        &host.systemctl,
        &[
            &root,
            "enable",
            "fcnet.service",
            "guest-default-route.service",
        ],
        Duration::from_secs(30),
    )?;
    if !result.status.success() {
        return Err(Failure::failed(
            "Unable to enable the guest network services",
        ));
    }
    Ok(())
}

pub(crate) fn install_guest_elf(bin: &Path, aliases: &[&str]) -> Result<()> {
    use std::collections::BTreeSet;
    const HELPERS: &[&str] = &[
        "start-harness-web",
        "check-harness-activity",
        "harness-lifecycle-access",
        "dsh-run",
        "fcnet-setup.sh",
        "guest-default-route",
    ];
    let binary = bin.join("vmnook");
    let previous = match platform::open_owned(&binary, 0o022, false) {
        Ok(file) => Some(file),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let existing_identity = previous.as_ref().map(File::metadata).transpose()?;
    let unchanged = if let Some(previous) = previous {
        previous.metadata()?.mode() & 0o7777 == 0o755
            && managed::same_bytes(previous, File::open("/proc/self/exe")?)?
    } else {
        false
    };
    let mut links: BTreeSet<_> = aliases.iter().copied().collect();
    if !unchanged {
        if let Some(previous) = existing_identity {
            links.extend(HELPERS.iter().copied().filter(|name| {
                bin.join(name)
                    .symlink_metadata()
                    .is_ok_and(|info| info.dev() == previous.dev() && info.ino() == previous.ino())
            }));
        }
        let mut source = File::open("/proc/self/exe")?;
        let mut staged = tempfile::NamedTempFile::new_in(bin)?;
        io::copy(&mut source, &mut staged)?;
        staged
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o755))?;
        staged.as_file().sync_all()?;
        staged.persist(&binary).map_err(|error| error.error)?;
    }
    let current = binary.symlink_metadata()?;
    for helper in links {
        if bin
            .join(helper)
            .symlink_metadata()
            .is_ok_and(|info| info.dev() == current.dev() && info.ino() == current.ino())
        {
            continue;
        }
        let temporary = tempfile::tempdir_in(bin)?;
        let link = temporary.path().join(helper);
        fs::hard_link(&binary, &link)?;
        fs::rename(link, bin.join(helper))?;
    }
    File::open(bin)?.sync_all()?;
    Ok(())
}

pub(crate) fn guest_directory(root: &Path, components: &[&str]) -> Result<PathBuf> {
    let mut path = root.to_owned();
    for component in components {
        path.push(component);
        let info = fs::symlink_metadata(&path)?;
        if !info.is_dir() || info.uid() != 0 || info.mode() & 0o022 != 0 {
            return Err(Failure::failed(format!(
                "Unsafe guest directory: {}",
                path.display()
            )));
        }
    }
    Ok(path)
}
