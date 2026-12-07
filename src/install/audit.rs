use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use clap::{Arg, ArgMatches, Command};

use crate::{
    cli::{Failure, Result},
    platform::{self, Host},
};

const TEMPLATE: &str = include_str!("40-harness-audit.conf");

pub fn command() -> Command {
    Command::new("install-harness-audit-rsyslog").arg(Arg::new("nas").required(true))
}

pub fn dispatch(host: &Host, args: &ArgMatches) -> Result<u8> {
    let nas = args.get_one::<String>("nas").unwrap();
    if unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed("Run through sudo on the Pi VM host"));
    }
    let valid = if nas
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        let octets: Vec<_> = nas.split('.').collect();
        octets.len() == 4
            && octets
                .iter()
                .all(|word| word.len() <= 3 && word.parse::<u8>().is_ok())
    } else {
        let alnum = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
        nas.len() >= 2
            && nas.as_bytes().first().is_some_and(alnum)
            && nas.as_bytes().last().is_some_and(alnum)
            && nas
                .as_bytes()
                .iter()
                .all(|byte| alnum(byte) || b".-".contains(byte))
    };
    if !valid {
        return Err(Failure::failed(format!(
            "Invalid Log Center address: {nas}"
        )));
    }
    let rsyslog = Path::new("/usr/sbin/rsyslogd");
    if !rsyslog.is_file() {
        return Err(Failure::failed(
            "rsyslog is not installed; run: sudo apt-get install rsyslog",
        ));
    }
    let parent = Path::new("/etc/rsyslog.d");
    let spool = Path::new("/var/spool/rsyslog");
    let conf = parent.join("40-harness-audit.conf");
    for dir in [parent, spool] {
        match dir.symlink_metadata() {
            Ok(info) if info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0 => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            _ => {
                return Err(Failure::failed(format!(
                    "unsafe directory: {}",
                    dir.display()
                )));
            }
        }
    }
    let old = match platform::open_owned(&conf, 0o022, true) {
        Ok(file) => {
            let mode = file.metadata()?.mode() & 0o7777;
            let bytes = platform::read_bounded(file, 64 << 10)?;
            if !bytes
                .split(|byte| *byte == b'\n')
                .any(|line| line == b"# Managed by install-harness-audit-rsyslog")
            {
                return Err(Failure::failed(format!(
                    "Refusing to overwrite an unmanaged config: {}",
                    conf.display()
                )));
            }
            Some((bytes, mode))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(platform::path_error(error, &conf)),
    };
    fs::DirBuilder::new()
        .mode(0o755)
        .recursive(true)
        .create(parent)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(spool)?;
    fs::set_permissions(spool, fs::Permissions::from_mode(0o700))?;
    let body = TEMPLATE.replace("@NAS@", nas);
    let status = |program: &Path, args: &[&str]| -> Result<()> {
        let output = platform::run(program, args, Duration::from_secs(30))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(Failure::failed(format!(
                "{} {} failed",
                program.display(),
                args.join(" ")
            )))
        }
    };
    let active = || status(&host.systemctl, &["is-active", "--quiet", "rsyslog"]);
    let restart = || status(&host.systemctl, &["restart", "rsyslog"]);
    if old
        .as_ref()
        .is_some_and(|(bytes, _)| bytes == body.as_bytes())
    {
        status(rsyslog, &["-N1"])?;
        if active().is_err() {
            restart()?;
        }
        active()?;
        println!("Audit forwarding to {nas}:514 is already configured and active");
        return Ok(0);
    }
    let mut candidate = tempfile::NamedTempFile::new_in(parent)?;
    candidate.write_all(body.as_bytes())?;
    candidate.as_file_mut().sync_all()?;
    status(rsyslog, &["-N1", "-f", &candidate.path().to_string_lossy()])?;
    platform::write_atomic(&conf, body.as_bytes(), 0o644)?;
    if status(rsyslog, &["-N1"])
        .and_then(|_| restart())
        .and_then(|_| active())
        .is_err()
    {
        eprintln!("Configuration validation or restart failed; restoring previous configuration");
        if let Some((bytes, mode)) = old {
            platform::write_atomic(&conf, &bytes, mode)?;
        } else {
            fs::remove_file(&conf)?;
            fs::File::open(parent)?.sync_all()?;
        }
        if restart().is_err() {
            eprintln!("Warning: failed to restart rsyslog with the previous configuration");
        }
        return Ok(1);
    }
    println!(
        "Forwarding gateway audit messages, vm-lifecycle.service, and vmnook to {nas}:514 (BSD syslog, TCP)"
    );
    Ok(0)
}
