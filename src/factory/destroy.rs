use crate::{
    audit,
    cli::{Failure, Result},
    enrollment,
    identity::accounts,
    inspect,
    platform::{self, Host},
    policy,
};
use serde_json::{Map, Value, json};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

struct Registration {
    identity: PathBuf,
    known_hosts: PathBuf,
    shared: bool,
}

impl Registration {
    fn new(host: &Host, vms: &Map<String, Value>, name: &str) -> Result<Self> {
        let directory = host.config.with_file_name("vm-lifecycle");
        let fields = vms
            .get(name)
            .and_then(|entry| entry.get("ssh"))
            .unwrap_or(&Value::Null);
        let path = |key| fields[key].as_str().map(PathBuf::from);
        let identity = path("identity").unwrap_or_else(|| directory.join(name));
        let known_hosts = path("known_hosts").unwrap_or_else(|| directory.join("known_hosts"));
        for path in [&identity, &known_hosts] {
            if !path.is_absolute()
                || path
                    .components()
                    .any(|part| matches!(part, std::path::Component::ParentDir))
            {
                return Err(Failure::refused(format!(
                    "{name}: unsafe controller key or known_hosts path"
                )));
            }
        }
        let shared = vms.iter().any(|(other, options)| {
            other != name && options["ssh"]["identity"].as_str().map(Path::new) == Some(&identity)
        });
        Ok(Self {
            identity,
            known_hosts,
            shared,
        })
    }
}

fn systemd_units(name: &str) -> [String; 2] {
    [
        format!("firecracker-{name}.service"),
        format!("firecracker-network-{name}.service"),
    ]
}

fn existing(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(info) if info.uid() == 0 && !info.is_symlink() && info.mode() & 0o022 == 0 => Ok(true),
        Ok(_) => Err(Failure::refused(format!(
            "Unsafe file or directory: {}",
            path.display()
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn public_key(path: &Path) -> PathBuf {
    let mut public = path.as_os_str().to_owned();
    public.push(".pub");
    public.into()
}

fn alias_text(path: &Path) -> Result<Option<String>> {
    match platform::open_owned(path, 0o022, true) {
        Ok(file) => {
            let data = platform::read_bounded(file, 8 << 20)?;
            Ok(Some(String::from_utf8(data).map_err(io::Error::other)?))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn alias_present(line: &str, alias: &str) -> bool {
    let mut fields = line.split_whitespace();
    let mut names = fields.next();
    if names.is_some_and(|field| field.starts_with('@')) {
        names = fields.next();
    }
    names.is_some_and(|field| field.split(',').any(|item| item == alias))
}

fn eligible(
    host: &Host,
    vms: &Map<String, Value>,
    name: &str,
    registration: &Registration,
) -> Result<()> {
    let vm = host.vms.join(name);
    let has_root = existing(&vm)?;
    let state_dir = vm.join(".lifecycle");
    let registry: Value = match platform::open_owned(&state_dir.join("registry.json"), 0o077, true)
    {
        Ok(file) => serde_json::from_reader(file)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Value::Null,
        Err(error) => return Err(error.into()),
    };
    if inspect::truthy(&registry["snapshot"]) {
        if registry["phase"] == "suspended" {
            return Err(crate::lifecycle::power::suspended_refusal(name));
        }
        return Err(Failure::refused(format!(
            "{name}: active snapshot. Check sudo vmnook status {name}"
        )));
    }
    if has_root {
        if !vm.is_dir() {
            return Err(Failure::refused(format!(
                "Unexpected VM directory: {}",
                vm.display()
            )));
        }
        if inspect::inventory(host)?.iter().any(|row| {
            row["name"] == name
                && (!row["slot"].is_null() || inspect::truthy(&row["slot_transaction"]))
        }) {
            return Err(Failure::refused(format!(
                "{name}: release the network slot first"
            )));
        }
        enrollment::require_stopped(host, &state_dir, name)?;
        let mounts = fs::read_to_string(host.proc.join("self/mountinfo"))?;
        for line in mounts.lines() {
            let location = line.split_whitespace().nth(4).unwrap_or_default();
            if Path::new(location).starts_with(&vm) {
                return Err(Failure::refused(format!(
                    "{name}: unmount VM filesystems first"
                )));
            }
        }
    }
    if vms.contains_key(name) || has_root {
        return Ok(());
    }
    for unit in systemd_units(name) {
        if existing(&host.units.join(&unit))? || existing(&host.units.join(format!("{unit}.d")))? {
            return Ok(());
        }
    }
    if !registration.shared
        && (existing(&registration.identity)? || existing(&public_key(&registration.identity))?)
    {
        return Ok(());
    }
    let alias = format!("vmnook-{name}");
    if alias_text(&registration.known_hosts)?
        .is_some_and(|data| data.lines().any(|line| alias_present(line, &alias)))
    {
        return Ok(());
    }
    Err(Failure::refused(format!("{name}: nothing to destroy")))
}

fn stop(host: &Host, name: &str, unit: &str) -> Result<()> {
    for action in ["stop", "disable"] {
        let result = platform::run(&host.systemctl, &[action, unit], Duration::from_secs(30))?;
        let report = format!(
            "{}{}",
            String::from_utf8_lossy(&result.stderr),
            String::from_utf8_lossy(&result.stdout)
        );
        let lower = report.to_ascii_lowercase();
        let removed = action == "disable"
            && (report.contains(&format!("Unit file {unit} does not exist"))
                || (unit.starts_with("harness-gateway@")
                    && report.contains("Unit file harness-gateway@.service does not exist")));
        if !result.status.success()
            && !removed
            && !lower.contains("not found")
            && !lower.contains("no such file")
            && !lower.contains("not loaded")
        {
            return Err(Failure::failed(format!(
                "{name}: systemctl {action} {unit} failed (rc {}): {}",
                result.status.code().unwrap_or(1),
                report.trim()
            )));
        }
    }
    let active = platform::run(
        &host.systemctl,
        &["is-active", unit],
        Duration::from_secs(10),
    )?;
    let state = String::from_utf8_lossy(&active.stdout);
    if active.status.success() || !matches!(state.trim(), "inactive" | "failed" | "unknown") {
        return Err(Failure::failed(format!(
            "{name}: cannot confirm that {unit} is inactive"
        )));
    }
    Ok(())
}

fn remove(path: &Path, directory: bool) -> Result<()> {
    if !existing(path)? {
        return Ok(());
    }
    if directory {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    File::open(path.parent().expect("managed path has parent"))?.sync_all()?;
    Ok(())
}

fn policy_path(host: &Host, name: &str) -> Result<Option<PathBuf>> {
    let dir = accounts::policy_dir(host);
    let path = dir.join(format!("{name}.json"));
    if !existing(&path)? {
        return Ok(None);
    }
    policy::state_file(&dir, name)?;
    Ok(Some(path))
}

// A Gateway login names a VM, not its disk. Check even when no policy
// survived, and keep the account store locked through disk publication.
pub(super) fn fresh_name_guard(host: &Host, name: &str) -> Result<Option<File>> {
    crate::enrollment::require_unregistered(host, name)?;
    if !existing(&host.gateway)? {
        return Ok(None);
    }
    let users = accounts::writer_lock(host)?;
    if (existing(&host.gateway.join("users.yaml"))?
        && accounts::accounts(host)?
            .iter()
            .any(|(_, user)| user.vms[0] == name))
        || existing(&host.gateway.join(format!("{name}.json")))?
        || existing(&host.gateway.join(format!("{name}.setup")))?
        || existing(&host.gateway.join(format!("{name}.json.setup")))?
    {
        return Err(Failure::refused(format!(
            "{name}: review the remaining Gateway access before reusing this name"
        )));
    }
    Ok(Some(users))
}

// Older versions left the policy behind on destroy. Only retire it when
// we can verify both the registration and the account store.
pub(super) fn publish_disk(host: &Host, name: &str, staging: &Path) -> Result<()> {
    let _guard = fresh_name_guard(host, name)?;
    if let Some(path) = policy_path(host, name)? {
        if !existing(&host.gateway.join("users.yaml"))? {
            return Err(Failure::refused(format!(
                "{name}: recover the Gateway user store before reusing this name"
            )));
        }
        remove(&path, false)?;
    }
    platform::rename_new(staging, &host.vms.join(name))?;
    Ok(())
}

pub fn run(host: &Host, name: &str) -> Result<u8> {
    let result = (|| {
        if name == "root" || !inspect::vm_name(name) {
            return Err(Failure::refused(
                "Use a lowercase VM name, at most 20 letters, digits or hyphens",
            ));
        }
        let vms = inspect::config(host)?;
        let registration = Registration::new(host, &vms, name)?;
        eligible(host, &vms, name, &registration)?;
        let vm = host.vms.join(name);
        let identity = || {
            vm.symlink_metadata()
                .map(|info| (info.dev(), info.ino()))
                .ok()
        };
        let before = identity();
        let disk = vm.join("rootfs.ext4");
        if unsafe { libc::isatty(libc::STDIN_FILENO) } != 1 {
            return Err(Failure::refused("Destroy cancelled"));
        }
        print!(
            "Permanently remove {name} and its disk at {}.\nType the VM name to confirm: ",
            disk.display()
        );
        io::stdout().flush()?;
        let mut response = String::new();
        if io::stdin().read_line(&mut response)? == 0
            || response.trim_end_matches(['\r', '\n']) != name
        {
            return Err(Failure::refused("Destroy cancelled"));
        }

        let _admission = existing(&vm)?
            .then(|| platform::lifecycle_lock(&vm.join(".lifecycle")))
            .transpose()?;
        let _assignments = platform::assignment_lock(&host.vms)?;
        if identity() != before {
            return Err(Failure::refused(format!(
                "{name}: VM changed while waiting for confirmation"
            )));
        }
        let mut config =
            platform::optional_json(&host.config)?.unwrap_or_else(|| json!({"vms":{}}));
        let vms = config["vms"]
            .as_object_mut()
            .ok_or_else(|| Failure::failed("Invalid lifecycle configuration"))?;
        let registration = Registration::new(host, vms, name)?;
        eligible(host, vms, name, &registration)?;
        let policy = policy_path(host, name)?;
        let units = systemd_units(name);
        stop(host, name, &format!("harness-gateway@{name}.service"))?;
        accounts::revoke_vm(host, name)?;
        for suffix in ["json", "setup", "json.setup"] {
            remove(&host.gateway.join(format!("{name}.{suffix}")), false)?;
        }
        for unit in &units {
            stop(host, name, unit)?;
        }
        let mut reload = false;
        for unit in &units {
            let file = host.units.join(unit);
            let dir = host.units.join(format!("{unit}.d"));
            reload |= existing(&file)? || existing(&dir)?;
            remove(&file, false)?;
            remove(&dir, true)?;
        }
        if reload {
            let result =
                platform::run(&host.systemctl, &["daemon-reload"], Duration::from_secs(30))?;
            if !result.status.success() {
                return Err(Failure::failed("systemctl daemon-reload failed"));
            }
        }
        if !registration.shared {
            remove(&registration.identity, false)?;
            remove(&public_key(&registration.identity), false)?;
        } else {
            eprintln!(
                "{name}: controller key {} is shared with another VM; left in place",
                registration.identity.display()
            );
        }
        if let Some(data) = alias_text(&registration.known_hosts)? {
            let alias = format!("vmnook-{name}");
            let kept: String = data
                .split_inclusive('\n')
                .filter(|line| !alias_present(line, &alias))
                .collect();
            if kept != data {
                platform::write_atomic(&registration.known_hosts, kept.as_bytes(), 0o600)?;
            }
        }
        remove(&vm, true)?;
        if let Some(path) = policy {
            remove(&path, false)?;
        }
        vms.remove(name);
        platform::write_json(&host.config, &config)
    })();
    let (outcome, reason) = match &result {
        Ok(()) => ("ok", None),
        Err(error) if error.is_refused() => ("refused", Some("precondition")),
        Err(_) => ("failed", Some("operation_failed")),
    };
    audit::emit(
        "lifecycle.destroy",
        name,
        outcome,
        reason,
        json!({"action":"destroy"}),
    );
    result?;
    println!("{name}: destroyed");
    Ok(0)
}
