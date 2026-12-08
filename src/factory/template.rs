use super::image::Image;
use crate::{
    cli::{Failure, Result},
    install::managed::same_bytes,
    platform, profile,
};
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const WEB_PROFILE: &str = "etc/vmnook/harness-profile/web/cordis.patch.yml";
const FORBIDDEN: &[&str] = &[
    "api-key",
    "opencode-go-api-key",
    crate::model::DIRECT_MODEL_FILENAME,
    "authorized_keys",
    "known_hosts",
    "cookies",
    ".credentials.yaml",
    "id_ed25519",
    "id_rsa",
];

pub fn command() -> Command {
    Command::new("check-guest-template")
        .arg(
            Arg::new("template_dir")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(Arg::new("source").long("source"))
        .arg(Arg::new("marker").long("marker").action(ArgAction::Append))
        .arg(
            Arg::new("no_profile")
                .long("no-profile")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("chroot").long("chroot").action(ArgAction::SetTrue))
}

pub fn dispatch(args: &ArgMatches) -> Result<u8> {
    let findings = check(
        args.get_one::<PathBuf>("template_dir").unwrap(),
        args.get_one::<String>("source").map(String::as_str),
        args.get_many::<String>("marker")
            .into_iter()
            .flatten()
            .map(String::as_str)
            .filter(|value| !value.is_empty())
            .collect(),
        args.get_flag("no_profile"),
        args.get_flag("chroot"),
    )
    .map_err(|error| Failure::refused(format!("Cannot validate template: {}", error.message)))?;
    if findings.is_empty() {
        println!("Template OK");
        return Ok(0);
    }
    for finding in findings {
        println!("{finding}");
    }
    Ok(1)
}

fn check(
    directory: &Path,
    source: Option<&str>,
    markers: BTreeSet<&str>,
    no_profile: bool,
    chroot: bool,
) -> Result<Vec<String>> {
    if !directory.is_dir() {
        return Err(Failure::refused("Template directory does not exist"));
    }
    let image = Image::open_bundle(&directory.join("template.ext4.gz"), true)?;
    let mount = Path::new("/usr/bin/mount");
    if unsafe { libc::geteuid() } != 0 || !mount.is_file() {
        return Err(Failure::refused(
            "Cannot inspect ext4: mount command and root privileges are required",
        ));
    }
    let temp = tempfile::Builder::new()
        .prefix("check-guest-template-")
        .tempdir_in("/tmp")?;
    let disk = temp.path().join("template.ext4");
    image.expand(&disk)?;
    let mut findings: Vec<_> = scan_markers(File::open(&disk)?, &markers)?
        .iter()
        .map(|marker| format!("Marker found in raw image: {marker}"))
        .collect();
    let root = temp.path().join("mnt");
    fs::create_dir(&root)?;
    let root_arg = root.to_str().unwrap();
    let options = if chroot {
        "loop,ro,noload,nosuid,nodev"
    } else {
        "loop,ro,noload,nosuid,nodev,noexec"
    };
    let run =
        |program, args: &[&str]| platform::run(Path::new(program), args, Duration::from_secs(30));
    let mounted = run(
        "/usr/bin/mount",
        &["-o", options, disk.to_str().unwrap(), root_arg],
    )?;
    if !mounted.status.success() {
        return Err(Failure::refused(
            String::from_utf8_lossy(&mounted.stderr).trim_end(),
        ));
    }
    let inspection = (|| {
        findings.extend(scan_tree(&root, source, &markers, no_profile)?);
        if chroot {
            for command in [
                &["dsh", "--version"][..],
                &["node", "--version"],
                &["gcc", "--version"],
                &["make", "--version"],
                &["/usr/bin/test", "-x", "/usr/sbin/mount.nfs"],
            ] {
                let mut argv = vec![
                    root_arg,
                    "/usr/bin/env",
                    "PATH=/opt/node/bin:/opt/harness/bin:/usr/bin:/bin",
                ];
                argv.extend_from_slice(command);
                if !run("/usr/sbin/chroot", &argv)?.status.success() {
                    findings.push(format!("chroot check failed: {}", command.join(" ")));
                }
            }
        }
        Ok(findings)
    })();
    let unmounted = run("/usr/bin/umount", &[root_arg]);
    if !unmounted.is_ok_and(|output| output.status.success()) {
        // Do not let recursive temporary-directory cleanup traverse a live mount.
        let _ = temp.keep();
        return Err(Failure::refused(format!("Could not unmount {root_arg}")));
    }
    inspection
}

fn scan_markers(mut file: impl Read, markers: &BTreeSet<&str>) -> io::Result<BTreeSet<String>> {
    let mut found = BTreeSet::new();
    if markers.is_empty() {
        return Ok(found);
    }
    let overlap = markers.iter().map(|marker| marker.len()).max().unwrap() - 1;
    let finders: Vec<_> = markers
        .iter()
        .map(|&marker| (marker, memchr::memmem::Finder::new(marker)))
        .collect();
    let mut buffer = vec![0; (1 << 20) + overlap];
    let mut tail = 0;
    loop {
        let read = file.read(&mut buffer[tail..])?;
        if read == 0 {
            return Ok(found);
        }
        let length = tail + read;
        for (marker, finder) in &finders {
            if !found.contains(*marker) && finder.find(&buffer[..length]).is_some() {
                found.insert((*marker).to_owned());
            }
        }
        if found.len() == markers.len() {
            return Ok(found);
        }
        tail = overlap.min(length);
        buffer.copy_within(length - tail..length, 0);
    }
}

pub(super) fn scan_tree(
    root: &Path,
    source: Option<&str>,
    markers: &BTreeSet<&str>,
    no_profile: bool,
) -> Result<Vec<String>> {
    let mut findings = Vec::new();
    let read = |name: &str| read_file(root, name);
    if !no_profile {
        match read(WEB_PROFILE)? {
            None => findings.push(format!("Missing web profile: {WEB_PROFILE}")),
            Some(data) if profile::model(&data).is_none() => {
                let has_model = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&data)
                    .ok()
                    .and_then(|value| {
                        value.as_sequence().map(|entries| {
                            entries.iter().any(|entry| {
                                entry.get("id").and_then(|id| id.as_str())
                                    == Some("agent-default-model")
                            })
                        })
                    })
                    .unwrap_or(false);
                findings.push(
                    if has_model {
                        "Web profile lacks provider/model"
                    } else {
                        "Web profile lacks agent-default-model"
                    }
                    .into(),
                );
            }
            Some(_) => (),
        }
    }

    let mut passwd = BTreeMap::new();
    let mut high_users = BTreeSet::new();
    if let Some(data) = read("etc/passwd")? {
        for line in data.lines() {
            let fields: Vec<_> = line.split(':').collect();
            if let [name, _, id, ..] = fields.as_slice()
                && let Ok(id) = id.parse::<u64>()
            {
                passwd.insert((*name).to_owned(), id);
                if id >= 1000 {
                    high_users.insert((*name).to_owned());
                    if *name != "nobody" {
                        findings.push(format!("Unexpected user in passwd: {name}"));
                    }
                }
            }
        }
    } else {
        findings.push("Missing passwd: etc/passwd".into());
    }
    if let Some(data) = read("etc/shadow")? {
        let shadow: BTreeMap<_, _> = data
            .lines()
            .filter_map(|line| {
                let mut fields = line.split(':');
                Some((fields.next()?, fields.next()?))
            })
            .collect();
        if let Some(source) = source.filter(|name| shadow.contains_key(name)) {
            findings.push(format!("Source account remains in shadow: {source}"));
        }
        for (name, id) in passwd {
            if name != "root"
                && id != 0
                && !shadow
                    .get(name.as_str())
                    .is_some_and(|password| password.starts_with(['!', '*']))
            {
                findings.push(format!("Password is not locked for non-root user: {name}"));
            }
        }
    }

    let groups = read("etc/group")?.unwrap_or_default();
    let high_groups: BTreeSet<_> = groups
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            high_id(fields.nth(1)?).then_some(name.to_owned())
        })
        .collect();
    for (name, group, id_column) in [
        ("subuid", false, false),
        ("subgid", true, false),
        ("passwd-", false, true),
        ("shadow-", false, false),
        ("subuid-", false, false),
        ("group-", true, true),
        ("gshadow-", true, false),
    ] {
        if let Some(data) = read(&format!("etc/{name}"))? {
            let high_names = if group { &high_groups } else { &high_users };
            for line in data.lines() {
                let mut fields = line.split(':');
                let entry = fields.next().unwrap();
                if entry.is_empty() || entry.starts_with('#') {
                    continue;
                }
                if source == Some(entry) {
                    findings.push(format!("Source account remains in /etc/{name}: {entry}"));
                }
                if high_names.contains(entry)
                    || high_id(entry)
                    || id_column && fields.nth(1).is_some_and(high_id)
                {
                    findings.push(format!("UID/GID >= 1000 remains in /etc/{name}: {entry}"));
                }
            }
        }
    }
    for name in ["home", "root", "mnt/storage", "mnt/exchange"] {
        let require = name.starts_with("mnt/");
        let contents = path_in_root(root, name)?
            .filter(|path| path.is_dir())
            .map(|path| fs::read_dir(path)?.next().transpose())
            .transpose()?;
        match contents {
            Some(Some(_)) => {
                findings.push(if require {
                    format!("/{name} is missing or not empty")
                } else {
                    format!("User files remain under /{name}")
                });
            }
            None if require => findings.push(format!("/{name} is missing or not empty")),
            _ => (),
        }
    }
    if !read("etc/machine-id")?.is_some_and(|data| data.trim().is_empty()) {
        findings.push("machine-id is missing or non-empty".into());
    }
    if !read("etc/hostname")?.is_some_and(|data| data.trim() == "localhost") {
        findings.push("hostname is not localhost".into());
    }
    if read("etc/security/opasswd")?.is_some_and(|data| !data.trim().is_empty()) {
        findings.push("Non-empty password history file: /etc/security/opasswd".into());
    }
    if let Some(name) = source
        && read("etc/hosts")?.is_some_and(|data| {
            data.split(|ch: char| !ch.is_alphanumeric() && !matches!(ch, '_' | '-' | '.'))
                .any(|word| word == name)
        })
    {
        findings.push(format!("Source name remains in /etc/hosts: {name}"));
    }

    let mut residual = [false; 4];
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        let mut entries = fs::read_dir(directory)?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap();
            let kind = entry.file_type()?;
            residual[0] |= name.starts_with("ssh_host_");
            residual[1] |= name.starts_with("harness-") && name.ends_with(".keys");
            residual[2] |= name == "10-harness-lifecycle.conf";
            residual[3] |= name.starts_with("harness-web@")
                && name.ends_with(".service")
                && name != "harness-web@.service";
            if kind.is_dir() {
                directories.push(path);
                continue;
            }
            if FORBIDDEN.contains(&name.to_ascii_lowercase().as_str()) {
                findings.push(format!("Forbidden file: /{}", relative.display()));
            }
            if kind.is_file()
                && relative.starts_with("var/log")
                && !scan_markers(File::open(&path)?, markers)?.is_empty()
            {
                findings.push(format!("Marker found in /{}", relative.display()));
            }
        }
    }
    for (present, finding) in residual.into_iter().zip([
        "SSH host keys remain",
        "Harness key files remain",
        "10-harness-lifecycle.conf remains",
        "Per-VM harness-web@ unit remains",
    ]) {
        if present {
            findings.push(finding.into());
        }
    }
    check_executable(root, &mut findings)?;
    Ok(findings)
}

fn high_id(value: &str) -> bool {
    value.parse::<u64>().is_ok_and(|id| id >= 1000)
}

pub(super) fn path_in_root(root: &Path, relative: &str) -> Result<Option<PathBuf>> {
    let mut path = root.to_path_buf();
    for component in Path::new(relative) {
        path.push(component);
        match path.symlink_metadata() {
            Ok(info) if info.is_symlink() => {
                return Err(Failure::refused(format!("Unsafe guest path: /{relative}")));
            }
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(Some(path))
}

fn read_file(root: &Path, relative: &str) -> Result<Option<String>> {
    let Some(path) = path_in_root(root, relative)? else {
        return Ok(None);
    };
    if !path.metadata()?.is_file() {
        return Err(Failure::refused(format!(
            "Expected a regular file: /{relative}"
        )));
    }
    let bytes = platform::read_bounded(File::open(path)?, 4 << 20)?;
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

fn check_executable(root: &Path, findings: &mut Vec<String>) -> Result<()> {
    for name in ["vmnook", "dsh-run", "fcnet-setup.sh", "guest-default-route"] {
        let relative = format!("usr/local/bin/{name}");
        let matches = if let Some(path) = path_in_root(root, &relative)? {
            match platform::open_owned(&path, 0o022, false) {
                Ok(file) => {
                    file.metadata()?.permissions().mode() & 0o7777 == 0o755
                        && same_bytes(file, File::open("/proc/self/exe")?)?
                }
                Err(_) => false,
            }
        } else {
            false
        };
        if !matches {
            findings.push(format!("Invalid or missing guest executable: /{relative}"));
        }
    }
    for (unit, entry) in [
        ("fcnet", "fcnet-setup"),
        ("guest-default-route", "guest-default-route"),
    ] {
        let relative = format!("etc/systemd/system/{unit}.service");
        let expected = format!("ExecStart=/usr/local/bin/vmnook guest {entry}");
        if !read_file(root, &relative)?.is_some_and(|data| {
            data.lines()
                .filter(|line| line.starts_with("ExecStart="))
                .eq([expected.as_str()])
        }) {
            findings.push(format!("Invalid or missing guest service: /{relative}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_marker_across_chunk_boundary() {
        let marker = "fixture-secret";
        let mut input = vec![0; (1 << 20) - 4];
        input.extend(marker.as_bytes());
        assert_eq!(
            scan_markers(input.as_slice(), &BTreeSet::from([marker, "absent"])).unwrap(),
            BTreeSet::from([marker.into()]),
        );
    }

    #[test]
    fn refuses_guest_symlinks_in_account_paths() {
        let root = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/etc", root.path().join("etc")).unwrap();
        let error = scan_tree(root.path(), None, &BTreeSet::new(), true).unwrap_err();
        assert_eq!(error.message, "Unsafe guest path: /etc/passwd");
    }
}
