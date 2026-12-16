use crate::{
    cli::{Failure, Result},
    inspect::vm_name,
    platform::{self, Host},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::{Arg, ArgMatches, Command, value_parser};
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{guest_directory, install_guest_elf};

const SHELL: &str = "/usr/local/bin/harness-lifecycle-access";
const DROP_IN: &[u8] = b"[Service]\nProtectControlGroups=yes\nNoNewPrivileges=yes\nSystemCallFilter=~ptrace process_vm_readv process_vm_writev\nEnvironment=SHELL=/bin/bash\n";
const LEGACY_GUEST_RESOLVER: &[u8] = b"nameserver 1.1.1.1\n";
// Model endpoints use /etc/hosts. Loopback refuses other lookups without a host ICMP rate limit.
pub(crate) const GUEST_RESOLVER: &[u8] = b"nameserver 127.0.0.1\n";
pub(crate) const INTERNET_CERT: &str = "usr/local/share/ca-certificates/vmnook-internet.crt";
pub(crate) const INTERNET_CA_HOOK: &str =
    "etc/systemd/system/fcnet.service.d/90-vmnook-internet.conf";

pub(crate) fn install_internet(root: &Path, ca: &[u8]) -> Result<()> {
    let etc = crate::install::guest_directory(root, &["etc"])?;
    let resolver = etc.join("resolv.conf");
    let current = platform::read_bounded(platform::open_owned(&resolver, 0o022, true)?, 64 << 10)?;
    let desired = crate::network::internet::guest_resolver();
    if current != GUEST_RESOLVER
        && current != LEGACY_GUEST_RESOLVER
        && current != desired.as_bytes()
    {
        return Err(Failure::refused(
            "The guest has a custom /etc/resolv.conf; restore the managed resolver before cold boot",
        ));
    }
    guest_directory(root, &["usr", "local", "share", "ca-certificates"])?;
    let cert = root.join(INTERNET_CERT);
    safe_existing(&cert, true)?;
    let units = crate::install::guest_directory(root, &["etc", "systemd", "system"])?;
    let drop_in = units.join("fcnet.service.d");
    match fs::DirBuilder::new().mode(0o755).create(&drop_in) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    guest_directory(root, &["etc", "systemd", "system", "fcnet.service.d"])?;
    let hook = root.join(INTERNET_CA_HOOK);
    safe_existing(&hook, true)?;
    platform::write_atomic(&cert, ca, 0o644)?;
    platform::write_atomic(
        &hook,
        b"[Service]\nExecStartPre=/usr/sbin/update-ca-certificates\n",
        0o644,
    )?;
    platform::write_atomic(&resolver, desired.as_bytes(), 0o644)?;
    Ok(())
}

pub fn command() -> Command {
    Command::new("install-managed-harness")
        .arg(
            Arg::new("root")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(Arg::new("user").required(true))
        .arg(
            Arg::new("public-key")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(Arg::new("owner-keys").value_parser(value_parser!(PathBuf)))
}

pub fn dispatch(host: &Host, args: &ArgMatches) -> Result<u8> {
    let path = args.get_one::<PathBuf>("public-key").unwrap();
    let data = key_file(path, 0o022)?;
    let key = ed25519(data.lines().next().unwrap_or_default(), true)?;
    install(
        host,
        args.get_one::<PathBuf>("root").unwrap(),
        args.get_one::<String>("user").unwrap(),
        &key,
        None,
        args.get_one::<PathBuf>("owner-keys").map(PathBuf::as_path),
    )?;
    Ok(0)
}

pub fn key_file(path: &Path, forbidden: u32) -> Result<String> {
    let data = platform::read_bounded(platform::open_owned(path, forbidden, false)?, 64 << 10)?;
    String::from_utf8(data).map_err(|_| Failure::failed("Invalid UTF-8 in SSH key file"))
}

pub fn ed25519(line: &str, comment_allowed: bool) -> Result<String> {
    let invalid = || Failure::failed("Expected a raw Ed25519 public key");
    let mut fields = line.split_whitespace();
    if fields.next() != Some("ssh-ed25519") {
        return Err(invalid());
    }
    let payload = fields.next().ok_or_else(invalid)?;
    if !comment_allowed && fields.next().is_some() {
        return Err(invalid());
    }
    let decoded = STANDARD.decode(payload).map_err(|_| invalid())?;
    if decoded.len() != 51 || !decoded.starts_with(b"\0\0\0\x0bssh-ed25519\0\0\0\x20") {
        return Err(invalid());
    }
    Ok(format!("ssh-ed25519 {payload}"))
}

pub fn install(
    host: &Host,
    root: &Path,
    user: &str,
    public: &str,
    shell_key: Option<&str>,
    owners: Option<&Path>,
) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed("Run through sudo on the host"));
    }
    if !vm_name(user) || user == "root" {
        return Err(Failure::failed("Specify a dedicated guest user"));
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
    let public = ed25519(public, false)?;
    let mut admin = String::new();
    if let Some(key) = shell_key {
        admin.push_str(&format!(
            "restrict,command=\"vmnook-admin-shell\" {}\n",
            ed25519(key, false)?
        ));
    }
    if let Some(owners) = owners {
        for line in key_file(owners, 0o077)?.lines() {
            admin.push_str(&format!(
                "restrict,pty,command=\"vmnook-admin-shell\" {}\n",
                ed25519(line, false)?
            ));
        }
    }

    let etc = guest_directory(&root, &["etc"])?;
    let ssh = guest_directory(&root, &["etc", "ssh"])?;
    let ssh_drop = guest_directory(&root, &["etc", "ssh", "sshd_config.d"])?;
    let bin = guest_directory(&root, &["usr", "local", "bin"])?;
    let units = guest_directory(&root, &["etc", "systemd", "system"])?;
    let harness = units.join(format!("harness-web@{user}.service.d"));
    let passwd = etc.join("passwd");
    let probe = platform::open_owned(&bin.join("check-harness-activity"), 0o022, false)?;
    if probe.metadata()?.mode() & 0o111 == 0 {
        return Err(Failure::failed(
            "Install the managed Harness web service first",
        ));
    }
    let passwd_file = platform::open_owned(&passwd, 0o022, true)?;
    let mode = passwd_file.metadata()?.mode() & 0o777;
    let input = platform::read_bounded(passwd_file, 1 << 20)?;
    let input = String::from_utf8(input).map_err(|_| Failure::failed("Invalid guest passwd"))?;
    let next = change_shell(&input, user)?;
    let shell = bin.join("harness-lifecycle-access");
    let admin_path = ssh.join("harness-admin.keys");
    let controller_path = ssh.join("harness-lifecycle.keys");
    let ssh_config = ssh_drop.join("10-harness-lifecycle.conf");
    let service_config = harness.join("lifecycle.conf");
    for path in [
        &admin_path,
        &controller_path,
        &ssh_config,
        &service_config,
        &units.join("harness-web@.service"),
    ] {
        safe_existing(path, true)?;
    }
    for path in [&shell, &bin.join("vmnook"), &bin.join("start-harness-web")] {
        safe_existing(path, false)?;
    }
    match fs::symlink_metadata(&harness) {
        Ok(info) if info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0 => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o755).create(&harness)?;
            File::open(&units)?.sync_all()?;
        }
        Ok(_) => return Err(Failure::failed("Unsafe guest systemd drop-in directory")),
        Err(error) => return Err(error.into()),
    }
    install_guest_elf(
        &bin,
        &[
            "harness-lifecycle-access",
            "start-harness-web",
            "check-harness-activity",
        ],
    )?;
    let controller = format!("restrict,command=\"vmnook-controller\" {public}\n");
    platform::write_atomic(&admin_path, admin.as_bytes(), 0o644)?;
    platform::write_atomic(&controller_path, controller.as_bytes(), 0o644)?;
    // A resumed snapshot can contain the guard's SSH session after its client has exited.
    platform::write_atomic(
        &ssh_config,
        format!("AllowUsers {user}\nMatch User {user}\n    AuthenticationMethods publickey\n    AuthorizedKeysFile /etc/ssh/harness-lifecycle.keys /etc/ssh/harness-admin.keys\n    ClientAliveInterval 10\n    ClientAliveCountMax 2\n    DisableForwarding yes\n    PermitTTY yes\n    PermitUserRC no\nMatch all\n").as_bytes(),
        0o644,
    )?;
    platform::write_atomic(&service_config, DROP_IN, 0o644)?;
    platform::write_atomic(
        &units.join("harness-web@.service"),
        include_bytes!("../guest/harness-web@.service"),
        0o644,
    )?;
    let resolver = etc.join("resolv.conf");
    match resolver.symlink_metadata() {
        Ok(info) if info.is_file() && info.len() == LEGACY_GUEST_RESOLVER.len() as u64 => {
            let file = platform::open_owned(&resolver, 0o022, true)?;
            if platform::read_bounded(file, LEGACY_GUEST_RESOLVER.len() as u64)?
                == LEGACY_GUEST_RESOLVER
            {
                platform::write_atomic(&resolver, GUEST_RESOLVER, 0o644)?;
            }
        }
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    if next != input {
        platform::write_atomic(&passwd, next.as_bytes(), mode)?;
    }
    let helper = platform::open_owned(&shell, 0o022, false)?;
    if helper.metadata()?.mode() & 0o777 != 0o755
        || !same_bytes(helper, File::open("/proc/self/exe")?)?
        || fs::read(&admin_path)? != admin.as_bytes()
        || fs::read(&controller_path)? != controller.as_bytes()
    {
        return Err(Failure::failed("Managed SSH helper verification failed"));
    }
    Ok(())
}

fn safe_existing(path: &Path, single_link: bool) -> Result<()> {
    match platform::open_owned(path, 0o022, single_link) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn change_shell(passwd: &str, user: &str) -> Result<String> {
    let mut result = String::new();
    let mut matches = 0;
    for line in passwd.split_inclusive('\n') {
        if line.split(':').next() == Some(user) {
            matches += 1;
            let fields: Vec<_> = line.trim_end_matches('\n').split(':').collect();
            if fields.len() != 7
                || fields[2]
                    .parse::<u32>()
                    .ok()
                    .filter(|uid| *uid != 0)
                    .is_none()
            {
                return Err(Failure::failed("Expected an unprivileged guest account"));
            }
            result.push_str(&fields[..6].join(":"));
            result.push(':');
            result.push_str(SHELL);
            result.push('\n');
        } else {
            result.push_str(line);
        }
    }
    if matches == 1 {
        Ok(result)
    } else {
        Err(Failure::failed("Expected one guest account"))
    }
}

pub(crate) fn same_bytes(one: File, two: File) -> io::Result<bool> {
    if one.metadata()?.len() != two.metadata()?.len() {
        return Ok(false);
    }
    let (mut one, mut two) = (BufReader::new(one), BufReader::new(two));
    let (mut left, mut right) = ([0; 8192], [0; 8192]);
    loop {
        let n = one.read(&mut left)?;
        if n == 0 {
            return Ok(two.read(&mut right)? == 0);
        }
        two.read_exact(&mut right[..n])?;
        if left[..n] != right[..n] {
            return Ok(false);
        }
    }
}
