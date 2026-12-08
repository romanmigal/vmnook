use crate::{
    cli::{Failure, Result},
    identity::hex,
    platform::{self, Host},
};
use clap::{Arg, ArgMatches, Command, value_parser};
use flate2::{Compression, write::GzEncoder};
use ring::digest::{Context, SHA256};
use serde_json::json;
use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use super::template::{path_in_root, scan_tree};

pub(super) const SIZE: u64 = 4 << 30;
const PROFILE: &str = "etc/vmnook/harness-profile/web";
const SYSTEM: &[&str] = &["bin", "lib", "lib64", "sbin", "usr", "opt", "etc", "boot"];
const VAR: &[&str] = &["dpkg", "apt", "nfs", "systemd", "dbus"];

pub fn command() -> Command {
    Command::new("vmnook-template")
        .subcommand_required(true)
        .subcommand(
            Command::new("capture")
                .arg(Arg::new("source").required(true))
                .arg(Arg::new("name").long("name").required(true))
                .arg(
                    Arg::new("template_root")
                        .long("template-root")
                        .default_value("/srv/ssd/template")
                        .value_parser(value_parser!(PathBuf)),
                ),
        )
}

pub fn dispatch(host: &Host, args: &ArgMatches) -> Result<u8> {
    let (_, args) = args.subcommand().expect("template capture");
    let path = capture(
        host,
        args.get_one::<String>("source").unwrap(),
        args.get_one::<String>("name").unwrap(),
        args.get_one::<PathBuf>("template_root").unwrap(),
    )?;
    println!("{}", path.display());
    Ok(0)
}

pub fn capture(host: &Host, source: &str, name: &str, root: &Path) -> Result<PathBuf> {
    let result = run_capture(host, source, name, root);
    let (outcome, reason) = match &result {
        Ok(_) => ("ok", None),
        Err(error) if error.is_refused() => ("refused", Some("precondition")),
        Err(_) => ("failed", Some("operation_failed")),
    };
    crate::audit::emit(
        "template.capture",
        source,
        outcome,
        reason,
        json!({"action":"capture","name":name}),
    );
    result
}

fn run_capture(host: &Host, source: &str, name: &str, root: &Path) -> Result<PathBuf> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed("Run through sudo on the host"));
    }
    unsafe { libc::umask(0o077) };
    if name.len() > 32
        || !name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(Failure::refused("Invalid template name"));
    }
    let target = root.join(name);
    if target.symlink_metadata().is_ok() {
        return Err(Failure::refused(format!(
            "Template already exists: {}",
            target.display()
        )));
    }
    for tool in [
        "/usr/bin/rsync",
        "/usr/bin/mount",
        "/usr/bin/umount",
        "/usr/sbin/mkfs.ext4",
        "/usr/sbin/e2fsck",
        "/usr/sbin/chroot",
        "/usr/sbin/blkid",
        "/usr/bin/strings",
    ] {
        if !fs::metadata(tool).is_ok_and(|info| info.is_file() && info.mode() & 0o111 != 0) {
            return Err(Failure::refused(format!(
                "Missing host command: {}",
                Path::new(tool).file_name().unwrap().to_string_lossy()
            )));
        }
    }
    if !crate::inspect::vm_name(source)
        || source == "root"
        || !crate::inspect::config(host)?.contains_key(source)
    {
        return Err(Failure::refused("Source VM is not configured"));
    }
    let vm = host.vms.join(source);
    let state = vm.join(".lifecycle");
    let _admission = platform::lifecycle_lock(&state)?;
    crate::enrollment::require_stopped(host, &state, source)?;
    let disk = vm.join("rootfs.ext4");
    if !platform::open_owned(&disk, 0o077, true)
        .and_then(|file| file.metadata())
        .is_ok_and(|info| info.len() == SIZE)
    {
        return Err(Failure::refused(
            "Expected a private regular 4 GiB source disk",
        ));
    }
    let config_file = platform::open_owned(&vm.join("firecracker.json"), 0o077, true)?;
    let config: serde_json::Value =
        serde_json::from_slice(&platform::read_bounded(config_file, 1 << 20)?)?;
    let kernel = config["boot-source"]["kernel_image_path"]
        .as_str()
        .map(Path::new)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| Failure::refused("Source kernel is missing or unsafe"))?;
    platform::open_owned(kernel, 0o022, false)
        .map_err(|_| Failure::refused("Source kernel is missing or unsafe"))?;
    fs::create_dir_all(root)?;
    let root = root.canonicalize()?;
    for parent in root.ancestors() {
        let info = parent.metadata()?;
        if info.uid() != 0 || info.mode() & 0o022 != 0 {
            return Err(Failure::refused(format!(
                "Unsafe template directory: {}",
                parent.display()
            )));
        }
    }
    let directory = File::open(&root)?;
    use std::os::fd::AsRawFd;
    let mut usage = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(directory.as_raw_fd(), usage.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let usage = unsafe { usage.assume_init() };
    if u128::from(usage.f_bavail) * u128::from(usage.f_frsize) < u128::from(3 * SIZE + (1 << 30)) {
        return Err(Failure::refused(
            "Insufficient space for filesystem tree, image, archive and reserve",
        ));
    }
    let temp = tempfile::Builder::new()
        .prefix(&format!(".capture-{name}-"))
        .tempdir_in(&root)?;
    let mount = temp.path().join("source");
    let tree = temp.path().join("rootfs");
    fs::create_dir(&mount)?;
    fs::create_dir(&tree)?;
    let filesystem = checked(
        "/usr/sbin/blkid",
        &["-p", "-s", "TYPE", "-o", "value", arg(&disk)?],
    )?;
    if filesystem.trim() != "ext4" {
        return Err(Failure::refused("Source disk is not ext4"));
    }
    checked(
        "/usr/bin/mount",
        &[
            "-o",
            "loop,ro,noload,nosuid,nodev,noexec",
            arg(&disk)?,
            arg(&mount)?,
        ],
    )?;
    let result = stage_tree(&mount, &tree, source, kernel);
    if let Err(error) = checked("/usr/bin/umount", &[arg(&mount)?]) {
        let _ = temp.keep();
        return Err(error);
    }
    let versions = result?;
    fs::remove_dir(&mount)?;
    let image = temp.path().join("template.ext4");
    File::create_new(&image)?.set_len(SIZE)?;
    checked(
        "/usr/sbin/mkfs.ext4",
        &["-F", "-d", arg(&tree)?, arg(&image)?],
    )?;
    checked("/usr/sbin/e2fsck", &["-fn", arg(&image)?])?;
    fs::remove_dir_all(&tree)?;
    write_bundle(temp.path(), &image, kernel, &versions)?;
    super::image::Image::open_bundle(&temp.path().join("template.ext4.gz"), true)?;
    let target_at_root = root.join(name);
    platform::rename_new(temp.path(), &target_at_root).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            Failure::refused(format!("Template already exists: {}", target.display()))
        } else {
            error.into()
        }
    })?;
    let _ = temp.keep();
    directory.sync_all()?;
    Ok(target)
}

fn arg(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Failure::refused("Path must be UTF-8"))
}

fn checked(program: &str, args: &[&str]) -> Result<String> {
    let result = platform::run(Path::new(program), args, Duration::from_secs(900))?;
    if !result.status.success() {
        return Err(Failure::failed(format!("{program}: {}", result.status)));
    }
    Ok(String::from_utf8_lossy(&result.stdout).into_owned())
}

fn stage_tree(source: &Path, tree: &Path, name: &str, kernel: &Path) -> Result<String> {
    if path_in_root(source, "etc/vmnook/do-not-capture")?.is_some() {
        return Err(Failure::refused("Source forbids capture"));
    }
    let hostname = read(source, "etc/hostname")?.trim().to_owned();
    for entry in SYSTEM {
        let input = source.join(entry);
        if input.symlink_metadata().is_ok() {
            let target = format!("{}/", arg(tree)?);
            let mut args = vec!["-aHAX", "--numeric-ids"];
            if *entry == "usr" {
                args.extend([
                    "--exclude=__pycache__",
                    "--exclude=*.pyc",
                    "--exclude=*.pyo",
                    "--exclude=*.cache",
                    "--exclude=fonts.cache-1",
                    "--exclude=icon-theme.cache",
                    "--exclude=locale-archive",
                    "--exclude=ld.so.cache",
                ]);
            }
            args.extend([arg(&input)?, &target]);
            checked("/usr/bin/rsync", &args)?;
        }
    }
    fs::create_dir_all(tree.join("var/lib"))?;
    let var = format!("{}/var/lib/", arg(tree)?);
    for entry in VAR {
        if let Some(input) = path_in_root(source, &format!("var/lib/{entry}"))? {
            checked(
                "/usr/bin/rsync",
                &[
                    "-aHAX",
                    "--numeric-ids",
                    "--exclude=/lists/",
                    "--exclude=/random-seed",
                    "--exclude=/coredump/",
                    "--exclude=/machine-id",
                    arg(&input)?,
                    &var,
                ],
            )?;
        }
    }
    for component in ["opt/harness", "opt/node"] {
        if !path_in_root(tree, component)?.is_some_and(|path| path.is_dir()) {
            return Err(Failure::refused(format!(
                "Missing guest installation: /{component}"
            )));
        }
    }
    seed_profile(source, tree, name)?;
    sanitize(tree, name)?;
    verify(tree, name, &hostname)?;
    inspect_versions(tree, kernel)
}

fn read(root: &Path, relative: &str) -> Result<String> {
    let path = path_in_root(root, relative)?
        .ok_or_else(|| Failure::refused(format!("Missing guest file: /{relative}")))?;
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Failure::refused(format!("Invalid guest file: /{relative}")));
    }
    String::from_utf8(platform::read_bounded(file, 64 << 20)?)
        .map_err(|_| Failure::refused(format!("Invalid guest file: /{relative}")))
}

fn seed_profile(source: &Path, tree: &Path, user: &str) -> Result<()> {
    let seed = tree.join(PROFILE);
    let home = format!("home/{user}/.dsh/profiles/web");
    let profile = match path_in_root(source, &home)? {
        Some(path) => path,
        None => match path_in_root(tree, PROFILE)? {
            Some(path) => path,
            None => return Ok(()),
        },
    };
    let mut files = Vec::new();
    let mut model = false;
    for entry in profile.read_dir()? {
        let entry = entry?;
        let name = entry.file_name();
        let file = entry.path();
        let info = file.symlink_metadata()?;
        if !info.is_file()
            || info.nlink() != 1
            || !matches!(
                name.to_str(),
                Some("cordis.patch.yml" | "cordis.yml" | "package.json" | "pnpm-workspace.yaml")
            )
        {
            return Err(Failure::refused(
                "Unsupported or unsafe Harness profile file",
            ));
        }
        let mut bytes = platform::read_bounded(File::open(&file)?, 1 << 20)?;
        if name == "cordis.patch.yml" {
            if !crate::model::plain_yaml(&bytes) {
                return Err(Failure::refused(
                    "Unsupported Harness profile YAML, tags or duplicate keys",
                ));
            }
            let mut yaml: serde_yaml_ng::Value = serde_yaml_ng::from_slice(&bytes)
                .map_err(|_| Failure::refused("Unsupported Harness web profile"))?;
            let entries = yaml
                .as_sequence()
                .ok_or_else(|| Failure::refused("Unsupported Harness profile structure"))?;
            let mut ids = BTreeSet::new();
            for entry in entries {
                let id = entry
                    .get("id")
                    .and_then(serde_yaml_ng::Value::as_str)
                    .filter(|id| ids.insert(*id))
                    .ok_or_else(|| Failure::refused("Unsupported Harness profile structure"))?;
                if id == "agent-default-model" {
                    for key in ["provider", "model"] {
                        if !entry
                            .get("config")
                            .and_then(|value| value.get(key))
                            .and_then(serde_yaml_ng::Value::as_str)
                            .is_some_and(|value| {
                                !value.is_empty() && !value.chars().any(char::is_control)
                            })
                        {
                            return Err(Failure::refused("Invalid Harness provider or model"));
                        }
                    }
                }
            }
            strip_keys(&mut yaml);
            bytes = serde_yaml_ng::to_string(&yaml)
                .map_err(|_| Failure::refused("Unsupported Harness web profile"))?
                .into_bytes();
            model = true;
        } else {
            let lower = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
            if [
                "apikey",
                "api_key",
                "api-key",
                "token",
                "secret",
                "password",
                "cookie",
                "x-opencode-session",
            ]
            .iter()
            .any(|key| lower.contains(key))
            {
                return Err(Failure::refused(format!(
                    "Potential secret in profile file: {}",
                    name.to_string_lossy()
                )));
            }
        }
        files.push((name, bytes));
    }
    if !model {
        return Err(Failure::refused(
            "Harness profile is missing cordis.patch.yml",
        ));
    }
    if let Some(path) = path_in_root(tree, PROFILE)? {
        fs::remove_dir_all(path)?;
    }
    fs::create_dir_all(&seed)?;
    for directory in [&seed, seed.parent().unwrap()] {
        fs::set_permissions(directory, Permissions::from_mode(0o755))?;
    }
    for (name, bytes) in files {
        platform::write_atomic(&seed.join(name), &bytes, 0o644)?;
    }
    Ok(())
}

fn strip_keys(value: &mut serde_yaml_ng::Value) {
    match value {
        serde_yaml_ng::Value::Mapping(fields) => {
            fields.retain(|key, _| {
                !key.as_str().is_some_and(|key| {
                    matches!(
                        key.to_ascii_lowercase().as_str(),
                        "apikey"
                            | "api_key"
                            | "api-key"
                            | "token"
                            | "secret"
                            | "password"
                            | "cookie"
                            | "x-opencode-session"
                    )
                })
            });
            for (_, entry) in fields.iter_mut() {
                strip_keys(entry);
            }
        }
        serde_yaml_ng::Value::Sequence(entries) => entries.iter_mut().for_each(strip_keys),
        _ => (),
    }
}

fn sanitize(tree: &Path, user: &str) -> Result<()> {
    strip_internet_trust(tree)?;
    let passwd = read(tree, "etc/passwd")?;
    let groups = read(tree, "etc/group")?;
    let users = personal_accounts(&passwd, 7, "nobody")?;
    if users.len() != 1
        || !users.contains(user)
        || !passwd.lines().any(|line| {
            let fields: Vec<_> = line.split(':').collect();
            fields[0] == user && fields[5] == format!("/home/{user}")
        })
    {
        return Err(Failure::refused(
            "Expected exactly one personal guest account",
        ));
    }
    let removed_groups = personal_accounts(&groups, 4, "nogroup")?;
    for (name, removed, columns) in [
        ("passwd", &users, &[][..]),
        ("shadow", &users, &[]),
        ("group", &removed_groups, &[3]),
        ("gshadow", &removed_groups, &[2, 3]),
    ] {
        let path = format!("etc/{name}");
        let mut output = String::new();
        for line in read(tree, &path)?.lines() {
            let mut fields: Vec<_> = line.split(':').map(str::to_owned).collect();
            if removed.contains(&fields[0]) {
                continue;
            }
            if name == "shadow" && fields.len() >= 2 {
                fields[1] = "!".into();
            }
            for column in columns
                .iter()
                .copied()
                .filter(|_| fields.len() == 4)
                .collect::<Vec<_>>()
            {
                fields[column] = fields[column]
                    .split(',')
                    .filter(|member| !users.contains(*member))
                    .collect::<Vec<_>>()
                    .join(",");
            }
            output.push_str(&fields.join(":"));
            output.push('\n');
        }
        fs::write(tree.join(&path), output)?;
    }
    for name in ["etc/subuid", "etc/subgid"] {
        if let Some(path) = path_in_root(tree, name)? {
            let mut output = String::new();
            for line in read(tree, name)?.lines() {
                let owner = line.split(':').next().unwrap();
                if !users.contains(owner)
                    && !removed_groups.contains(owner)
                    && !owner
                        .parse::<u32>()
                        .is_ok_and(|id| id >= 1000 && id != 65534)
                {
                    output.push_str(line);
                    output.push('\n');
                }
            }
            fs::write(path, output)?;
        }
    }
    if let Some(sudoers) = path_in_root(tree, "etc/sudoers.d")? {
        for entry in sudoers.read_dir()? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                return Err(Failure::refused("Unsafe sudoers file"));
            }
            let relative = format!("etc/sudoers.d/{}", arg(Path::new(&entry.file_name()))?);
            let data = read(tree, &relative)?;
            if users.iter().chain(&removed_groups).any(|account| {
                entry.file_name().to_string_lossy().contains(account) || data.contains(account)
            }) {
                fs::remove_file(entry.path())?;
            }
        }
    }
    for relative in [
        "etc/ssh/harness-lifecycle.keys",
        "etc/ssh/harness-admin.keys",
        "etc/ssh/sshd_config.d/10-harness-lifecycle.conf",
        "usr/local/bin/harness-lifecycle-access",
        "var/lib/dbus/machine-id",
        "var/lib/systemd/random-seed",
        "var/lib/systemd/coredump",
        "etc/environment",
        "etc/security/opasswd",
        "etc/passwd-",
        "etc/shadow-",
        "etc/group-",
        "etc/gshadow-",
        "etc/subuid-",
        "etc/subgid-",
        "etc/machine-id",
        "etc/hostname",
        "etc/hosts",
    ] {
        let (parent, name) = relative.rsplit_once('/').unwrap();
        if let Some(parent) = path_in_root(tree, parent)? {
            remove(&parent.join(name))?;
        }
    }
    if let Some(ssh) = path_in_root(tree, "etc/ssh")? {
        for entry in ssh.read_dir()? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with("ssh_host_") {
                remove(&entry.path())?;
            }
        }
    }
    if let Some(units) = path_in_root(tree, "etc/systemd/system")? {
        let mut pending = vec![units];
        while let Some(directory) = pending.pop() {
            for entry in directory.read_dir()? {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if (name.starts_with("harness-web@") && name != "harness-web@.service")
                    || name.contains(user)
                {
                    remove(&entry.path())?;
                } else if entry.file_type()?.is_dir() {
                    pending.push(entry.path());
                }
            }
        }
    }
    for (relative, value) in [
        ("etc/machine-id", ""),
        ("etc/hostname", "localhost\n"),
        (
            "etc/hosts",
            "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n",
        ),
    ] {
        platform::write_atomic(&tree.join(relative), value.as_bytes(), 0o644)?;
    }
    if let Some(path) = path_in_root(tree, "etc/fstab")? {
        let mut output = String::new();
        for line in read(tree, "etc/fstab")?.lines() {
            if !matches!(
                line.split_whitespace().nth(1),
                Some("/mnt/storage" | "/mnt/exchange")
            ) {
                output.push_str(line);
                output.push('\n');
            }
        }
        fs::write(path, output)?;
    }
    for (relative, mode) in [
        ("home", 0o755),
        ("root", 0o700),
        ("tmp", 0o1777),
        ("var/tmp", 0o1777),
        ("var/log", 0o755),
        ("mnt/storage", 0o755),
        ("mnt/exchange", 0o755),
        ("run", 0o755),
        ("proc", 0o555),
        ("sys", 0o555),
        ("dev", 0o755),
        ("var/cache", 0o755),
        ("var/spool", 0o755),
        ("var/lib/apt/lists", 0o755),
    ] {
        path_in_root(tree, relative)?;
        let path = tree.join(relative);
        fs::create_dir_all(&path)?;
        fs::set_permissions(path, Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn strip_internet_trust(tree: &Path) -> Result<()> {
    use crate::install::managed::{GUEST_RESOLVER, INTERNET_CA_HOOK, INTERNET_CERT};

    let Some(cert) = path_in_root(tree, INTERNET_CERT)? else {
        return Ok(());
    };
    let pem = read(tree, INTERNET_CERT)?;
    let store = path_in_root(tree, "etc/ssl/certs")?;
    if let Some(store) = store {
        let bundle = "etc/ssl/certs/ca-certificates.crt";
        if let Some(path) = path_in_root(tree, bundle)? {
            let contents = read(tree, bundle)?;
            let filtered = contents
                .replace('\r', "")
                .replace(pem.replace('\r', "").trim(), "");
            if filtered != contents {
                platform::write_atomic(&path, filtered.as_bytes(), 0o644)?;
            }
        }
        for entry in store.read_dir()? {
            let entry = entry?;
            if entry.file_type()?.is_symlink()
                && fs::read_link(entry.path())?
                    .file_name()
                    .is_some_and(|name| {
                        name == "vmnook-internet.crt" || name == "vmnook-internet.pem"
                    })
            {
                fs::remove_file(entry.path())?;
            }
        }
    }
    fs::remove_file(cert)?;
    if let Some(hook) = path_in_root(tree, INTERNET_CA_HOOK)? {
        fs::remove_file(hook)?;
    }
    if let Some(resolver) = path_in_root(tree, "etc/resolv.conf")?
        && read(tree, "etc/resolv.conf")? == crate::network::internet::guest_resolver()
    {
        platform::write_atomic(&resolver, GUEST_RESOLVER, 0o644)?;
    }
    Ok(())
}

fn personal_accounts(data: &str, columns: usize, exception: &str) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for line in data.lines() {
        let fields: Vec<_> = line.split(':').collect();
        if fields.len() != columns || columns == 7 && fields[3].parse::<u32>().is_err() {
            return Err(Failure::refused("Invalid guest account database"));
        }
        let id = fields[2]
            .parse::<u32>()
            .map_err(|_| Failure::refused("Invalid guest account database"))?;
        if id >= 1000 && fields[0] != exception {
            names.insert(fields[0].to_owned());
        }
    }
    Ok(names)
}

fn remove(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Ok(info) if info.is_dir() => fs::remove_dir_all(path)?,
        Ok(_) => fs::remove_file(path)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn usrmerge(path: &str) -> String {
    let path = path.trim_end_matches('/');
    if ["/bin/", "/sbin/", "/lib/", "/lib64/"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
    {
        format!("/usr{path}")
    } else {
        path.into()
    }
}

fn verify(tree: &Path, user: &str, hostname: &str) -> Result<()> {
    let has_profile = path_in_root(tree, PROFILE)?.is_some();
    let findings = scan_tree(tree, Some(user), &BTreeSet::new(), !has_profile)?;
    if !findings.is_empty() {
        return Err(Failure::refused(findings.join("\n")));
    }
    let mut packages = BTreeSet::new();
    let lists = path_in_root(tree, "var/lib/dpkg/info")?
        .ok_or_else(|| Failure::refused("Missing dpkg file database"))?;
    for entry in lists.read_dir()? {
        let entry = entry?;
        if entry
            .path()
            .extension()
            .is_some_and(|suffix| suffix == "list")
        {
            if !entry.file_type()?.is_file() {
                return Err(Failure::refused("Unsafe package list"));
            }
            let relative = format!("var/lib/dpkg/info/{}", arg(Path::new(&entry.file_name()))?);
            for line in read(tree, &relative)?.lines() {
                let path = line.strip_prefix("/.").unwrap_or(line);
                if path.starts_with('/') {
                    packages.insert(usrmerge(path));
                }
            }
        }
    }
    if packages.is_empty() {
        return Err(Failure::refused("Empty dpkg file database"));
    }
    let secret = regex::bytes::Regex::new(
        r#"-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:sk|sk-proj)-[A-Za-z0-9_-]{16,}|(?i:api[_-]?key|token|password|secret)\s*[:=]\s*["']?[A-Za-z0-9_./+\-=]{16,}"#,
    ).expect("secret pattern");
    let identity = format!("/home/{user}");
    let marker = memchr::memmem::Finder::new(identity.as_bytes());
    let hostname = memchr::memmem::Finder::new(hostname.as_bytes());
    let mut pending = Vec::new();
    for path in SYSTEM
        .iter()
        .map(|name| tree.join(name))
        .chain(VAR.iter().map(|name| tree.join("var/lib").join(name)))
    {
        if path.symlink_metadata().is_ok() {
            pending.push(path);
        }
    }
    while let Some(path) = pending.pop() {
        let relative = path.strip_prefix(tree).unwrap();
        let info = path.symlink_metadata()?;
        if info.uid() >= 1000
            || (info.gid() >= 1000 && info.gid() != 65534)
            || (info.is_file() || info.is_dir()) && info.mode() & 0o002 != 0
        {
            return Err(Failure::refused(format!(
                "Unsafe owner or permissions: /{}",
                relative.display()
            )));
        }
        if info.is_dir() {
            for entry in path.read_dir()? {
                pending.push(entry?.path());
            }
            continue;
        }
        if info.is_symlink() {
            verify_link(tree, relative)?;
            continue;
        }
        if !info.is_file() {
            return Err(Failure::refused(format!(
                "Unexpected file type: /{}",
                relative.display()
            )));
        }
        if [".ssh", ".dsh", ".bash_history"].contains(
            &path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or(""),
        ) && !relative.starts_with("opt/harness")
            && !relative.starts_with("opt/node")
        {
            return Err(Failure::refused(format!(
                "Forbidden file: /{}",
                relative.display()
            )));
        }
        if ["usr/bin", "usr/sbin", "usr/libexec"]
            .iter()
            .any(|prefix| relative.starts_with(prefix))
            && !packages.contains(&usrmerge(&format!("/{}", relative.display())))
        {
            return Err(Failure::refused(format!(
                "File absent from dpkg database: /{}",
                relative.display()
            )));
        }
        if ["etc", "opt", "usr/share", "usr/lib"]
            .iter()
            .any(|prefix| relative.starts_with(prefix))
        {
            let mut file = File::open(&path)?;
            let mut probe = [0; 8192];
            let length = file.read(&mut probe)?;
            if probe[..length].contains(&0) {
                continue;
            }
            use std::io::Seek;
            file.rewind()?;
            let data = platform::read_bounded(file, 64 << 20)?;
            if data.contains(&0) {
                continue;
            }
            if (relative.starts_with("etc")
                || relative.starts_with("opt")
                    && !relative.starts_with("opt/node")
                    && !relative.starts_with("opt/harness"))
                && secret.is_match(&data)
            {
                return Err(Failure::refused(format!(
                    "Possible secret: /{}",
                    relative.display()
                )));
            }
            if marker.find(&data).is_some()
                || !hostname.needle().is_empty() && hostname.find(&data).is_some()
            {
                return Err(Failure::refused(format!(
                    "Source identity remains: /{}",
                    relative.display()
                )));
            }
        }
    }
    Ok(())
}

fn verify_link(tree: &Path, relative: &Path) -> Result<()> {
    let invalid = || Failure::refused(format!("Unsafe symlink: /{}", relative.display()));
    let parts = |path: &Path| {
        path.components()
            .filter_map(|part| match part {
                Component::Normal(name) => Some(name.to_os_string()),
                Component::ParentDir => Some(OsString::from("..")),
                _ => None,
            })
            .collect::<VecDeque<_>>()
    };
    let mut queued = parts(relative);
    let mut resolved = PathBuf::new();
    let mut links = 0;
    while let Some(part) = queued.pop_front() {
        if part == ".." {
            if !resolved.pop() {
                return Err(invalid());
            }
            continue;
        }
        let next = resolved.join(part);
        match tree.join(&next).read_link() {
            Ok(target) => {
                if queued.is_empty()
                    && (["/dev/null", "/dev/zero", "/mnt/storage", "/mnt/exchange"]
                        .iter()
                        .any(|path| target == Path::new(path))
                        || relative == Path::new("etc/mtab")
                            && ["../proc/self/mounts", "/proc/self/mounts", "/proc/mounts"]
                                .iter()
                                .any(|path| target == Path::new(path)))
                {
                    return Ok(());
                }
                links += 1;
                if links > 40 {
                    return Err(invalid());
                }
                if target.is_absolute() {
                    resolved.clear();
                }
                let mut target = parts(&target);
                target.append(&mut queued);
                queued = target;
            }
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EINVAL | libc::ENOENT | libc::ENOTDIR)
                ) =>
            {
                if [
                    "home",
                    "root",
                    "tmp",
                    "mnt",
                    "media",
                    "run",
                    "srv",
                    "proc",
                    "sys",
                    "dev",
                    "var/tmp",
                    "var/log",
                    "var/spool",
                    "var/cache",
                    "var/backups",
                ]
                .iter()
                .any(|prefix| next.starts_with(prefix))
                {
                    return Err(invalid());
                }
                resolved = next;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn inspect_versions(tree: &Path, kernel: &Path) -> Result<String> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let mut devices = Vec::new();
    let result = (|| {
        for (name, minor) in [("null", 3), ("urandom", 9)] {
            let path = tree.join("dev").join(name);
            let address = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
            if unsafe {
                libc::mknod(
                    address.as_ptr(),
                    libc::S_IFCHR | 0o600,
                    libc::makedev(1, minor),
                )
            } != 0
            {
                return Err(io::Error::last_os_error().into());
            }
            devices.push(path);
        }
        let mut versions = Vec::new();
        for command in [
            &["dsh", "--version"][..],
            &["node", "--version"],
            &["gcc", "--version"],
            &["make", "--version"],
            &["cat", "/etc/os-release"],
            &[
                "node",
                "-e",
                "const {createRequire}=require('node:module');const load=createRequire('/opt/harness/lib/node_modules/@deepseek-ai/dsh/package.json');load('node-pty');load('koffi');",
            ],
            &["test", "-x", "/usr/sbin/mount.nfs"],
        ] {
            let mut args = vec![
                arg(tree)?,
                "/usr/bin/env",
                "PATH=/opt/node/bin:/opt/harness/bin:/usr/bin:/bin",
            ];
            args.extend_from_slice(command);
            versions.push(checked("/usr/sbin/chroot", &args)?.trim().to_owned());
        }
        let package: serde_json::Value = serde_json::from_str(&read(
            tree,
            "opt/harness/lib/node_modules/@deepseek-ai/dsh/package.json",
        )?)?;
        if !package["version"]
            .as_str()
            .is_some_and(|version| !version.is_empty() && versions[0].contains(version))
        {
            return Err(Failure::refused(
                "Harness version does not match package.json",
            ));
        }
        let info = checked("/usr/bin/strings", &[arg(kernel)?])?;
        let version = info
            .lines()
            .filter_map(|line| line.split_once("Linux version "))
            .find_map(|(_, rest)| {
                rest.split_whitespace().next().filter(|value| {
                    value.as_bytes().first().is_some_and(u8::is_ascii_digit)
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"._+~-".contains(&byte))
                })
            })
            .ok_or_else(|| Failure::refused("Cannot determine kernel version from vmlinux"))?;
        versions.push(format!("kernel {version}"));
        Ok(format!("{}\n", versions.join("\n")))
    })();
    for path in devices {
        fs::remove_file(path)?;
    }
    result
}

pub(super) fn write_bundle(
    staging: &Path,
    disk: &Path,
    kernel: &Path,
    versions: &str,
) -> Result<()> {
    let mut input = File::open(disk)?;
    let mut output = GzEncoder::new(
        File::create_new(staging.join("template.ext4.gz"))?,
        Compression::fast(),
    );
    let mut buffer = vec![0_u8; 65536];
    let mut allocated = 0;
    for _ in 0..SIZE / buffer.len() as u64 {
        input.read_exact(&mut buffer)?;
        if buffer.iter().any(|byte| *byte != 0) {
            allocated += buffer.len() as u64;
        }
        output.write_all(&buffer)?;
    }
    output.finish()?.sync_all()?;
    fs::remove_file(disk)?;
    platform::write_json(
        &staging.join("template.json"),
        &json!({"disk_size_bytes":SIZE,"sparse_copy_bytes":allocated}),
    )?;
    fs::copy(kernel, staging.join("vmlinux"))?;
    fs::write(staging.join("versions.txt"), versions)?;
    let mut sums = File::create_new(staging.join("SHA256SUMS"))?;
    for name in [
        "template.ext4.gz",
        "template.json",
        "vmlinux",
        "versions.txt",
    ] {
        let mut file = File::open(staging.join(name))?;
        let mut hash = Context::new(&SHA256);
        loop {
            let length = file.read(&mut buffer)?;
            if length == 0 {
                break;
            }
            hash.update(&buffer[..length]);
        }
        writeln!(sums, "{}  {name}", hex(hash.finish().as_ref()))?;
        file.sync_all()?;
    }
    sums.sync_all()?;
    File::open(staging)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::managed::{GUEST_RESOLVER, INTERNET_CA_HOOK, INTERNET_CERT};

    #[test]
    fn capturing_a_prepared_guest_removes_its_internet_ca() {
        let temp = tempfile::tempdir().unwrap();
        let tree = temp.path();
        let cert = "-----BEGIN CERTIFICATE-----\r\nZml4dHVyZQ==\r\n-----END CERTIFICATE-----\r\n";
        let other = "-----BEGIN CERTIFICATE-----\nZGlmZmVyZW50\n-----END CERTIFICATE-----\n";
        let bundle = format!("{}{}", cert.replace('\r', ""), other);
        for (path, data) in [
            (INTERNET_CERT, cert),
            (INTERNET_CA_HOOK, "[Service]"),
            (
                "etc/resolv.conf",
                &crate::network::internet::guest_resolver(),
            ),
            ("etc/ssl/certs/ca-certificates.crt", &bundle),
        ] {
            let path = tree.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, data).unwrap();
        }
        let store = tree.join("etc/ssl/certs");
        std::os::unix::fs::symlink(
            format!("/{INTERNET_CERT}"),
            store.join("vmnook-internet.pem"),
        )
        .unwrap();
        std::os::unix::fs::symlink("vmnook-internet.pem", store.join("c0ffeefe.0")).unwrap();
        strip_internet_trust(tree).unwrap();
        assert_eq!(
            fs::read(tree.join("etc/resolv.conf")).unwrap(),
            GUEST_RESOLVER
        );
        assert_eq!(
            fs::read_to_string(store.join("ca-certificates.crt"))
                .unwrap()
                .trim(),
            other.trim()
        );
        for path in [
            tree.join(INTERNET_CERT),
            tree.join(INTERNET_CA_HOOK),
            store.join("vmnook-internet.pem"),
            store.join("c0ffeefe.0"),
        ] {
            assert!(path.symlink_metadata().is_err(), "{path:?}");
        }
    }
}
