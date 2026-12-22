use crate::cli::{Failure, Result};
use crate::identity::sha256;
use crate::platform::{self, Host};
use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(crate) const DEFAULT_IDLE_SECONDS: u64 = 60;

const STEPS: &[&str] = &[
    "validate",
    "guest",
    "known_hosts",
    "host_config",
    "policy",
    "verify",
];
const HOST_ERROR: &str = "record_or_host_check_failed";

pub fn status(host: &Host, dir: &Path, name: &str, config: Option<&Value>) -> Value {
    let path = dir.join("enrollment.json");
    let result = |state: &str, reason: &Value, step: &Value| json!({"state": state, "reason": reason, "step": step});
    let stale = |reason| result("stale", &json!(reason), &Value::Null);
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return result("not_enrolled", &Value::Null, &Value::Null);
        }
        Err(_) => return stale(HOST_ERROR),
    }
    let Ok(parent) = fs::symlink_metadata(dir) else {
        return stale(HOST_ERROR);
    };
    if !(parent.is_dir()
        && parent.uid() == unsafe { libc::geteuid() }
        && parent.mode() & 0o7777 == 0o700)
    {
        return stale("record_invalid");
    }
    let Ok(file) = platform::open_owned(&path, 0o077, false) else {
        return stale(HOST_ERROR);
    };
    if !file
        .metadata()
        .is_ok_and(|info| info.mode() & 0o7777 == 0o600)
    {
        return stale(HOST_ERROR);
    }
    let Ok(record) = serde_json::from_reader::<_, Value>(file) else {
        return stale(HOST_ERROR);
    };
    let Some(steps) = record["steps"].as_array() else {
        return stale(HOST_ERROR);
    };
    if record["schema"].as_u64() != Some(1)
        || steps.len() > STEPS.len()
        || !steps
            .iter()
            .zip(STEPS)
            .all(|(value, expected)| value.as_str() == Some(*expected))
    {
        return stale(HOST_ERROR);
    }
    if record["state"] == "pending" {
        let step = &record["step"];
        let reason = &record["reason"];
        if (step.is_null() || step.as_str().is_some_and(|step| STEPS.contains(&step)))
            && (reason.is_null() || reason.is_string())
        {
            return result("pending", reason, step);
        }
    } else if record["state"] == "complete"
        && steps.len() == STEPS.len()
        && crate::inspect::truthy(&record["verified_at"])
    {
        let Some(config) = config else {
            return stale("config_missing");
        };
        return match verify_inputs(host, dir, name, config, &record["inputs"]) {
            Ok(()) => result("complete", &Value::Null, &Value::Null),
            Err(reason) => stale(reason),
        };
    }
    stale(HOST_ERROR)
}

fn verify_inputs(
    host: &Host,
    dir: &Path,
    name: &str,
    config: &Value,
    inputs: &Value,
) -> std::result::Result<(), &'static str> {
    let (identity, known_hosts) = ssh_paths(config)?;
    if inputs["identity"] != identity || inputs["known_hosts"] != known_hosts {
        return Err("ssh_paths_changed");
    }
    let declared = key_pair(host, identity).ok_or("controller_key_invalid")?;
    if inputs["controller_key"] != sha256(declared.as_bytes()) {
        return Err("controller_key_changed");
    }
    let alias = alias_key(host, known_hosts, name)?.ok_or("host_key_changed")?;
    if inputs["host_key"] != sha256(alias.as_bytes()) {
        return Err("host_key_changed");
    }
    let helper = inputs["helper_version"].as_u64();
    if !matches!(helper, Some(1 | 2))
        || (helper == Some(1)
            && fs::metadata(dir.join("ssh-admin.keys")).is_ok_and(|info| info.len() != 0))
    {
        return Err("helper_version_changed");
    }
    check_units(host, name, false)
}

pub(crate) fn check_units(
    host: &Host,
    name: &str,
    native_only: bool,
) -> std::result::Result<(), &'static str> {
    for (unit, entry) in [
        (format!("firecracker-{name}.service"), "launch"),
        (format!("firecracker-network-{name}.service"), "network"),
    ] {
        check_unit(host, name, &unit, entry, native_only)?;
    }
    Ok(())
}

pub(crate) fn check_unit(
    host: &Host,
    name: &str,
    unit: &str,
    entry: &str,
    native_only: bool,
) -> std::result::Result<(), &'static str> {
    let output = platform::run(
        &host.systemctl,
        &["show", "--property=ExecStart", unit],
        Duration::from_secs(5),
    )
    .map_err(|_| HOST_ERROR)?;
    if !output.status.success() {
        return Err(HOST_ERROR);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let native = format!("/usr/local/bin/vmnook host vm-lifecycle {entry} {name}");
    let legacy = format!("/usr/bin/python3 /usr/local/libexec/vm-lifecycle.py {entry} {name}");
    if matches_exec_start(&text, &native) || !native_only && matches_exec_start(&text, &legacy) {
        Ok(())
    } else {
        Err("unit_changed")
    }
}

pub(crate) fn matches_exec_start(text: &str, expected: &str) -> bool {
    let text = text.trim();
    let command = if let Some((head, tail)) = text.split_once("argv[]=")
        && head.starts_with("ExecStart={")
    {
        if text.matches("argv[]=").count() != 1 {
            return false;
        }
        tail.split(" ;").next().unwrap_or(tail)
    } else if let Some(command) = text.strip_prefix("ExecStart=") {
        command
    } else {
        return false;
    };
    command.split_whitespace().eq(expected.split_whitespace())
}

fn key_fields(input: &str) -> Option<String> {
    let mut fields = input.split_whitespace();
    let algorithm = fields
        .next()
        .filter(|algorithm| *algorithm == "ssh-ed25519")?;
    let key = fields.next()?;
    let data = key.trim_end_matches('=');
    if data.is_empty()
        || key.len() - data.len() > 2
        || !data
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
    {
        return None;
    }
    Some(format!("{algorithm} {key}"))
}

fn ssh_paths(config: &Value) -> std::result::Result<(&str, &str), &'static str> {
    let path = |key| {
        config["ssh"][key]
            .as_str()
            .filter(|value| Path::new(value).is_absolute())
            .ok_or("ssh_paths_invalid")
    };
    let identity = path("identity")?;
    let known_hosts = path("known_hosts")?;
    if identity == known_hosts || format!("{identity}.pub") == known_hosts {
        return Err("ssh_paths_invalid");
    }
    Ok((identity, known_hosts))
}

fn key_pair(host: &Host, identity: &str) -> Option<String> {
    platform::open_owned(Path::new(identity), 0o077, false).ok()?;
    let public = PathBuf::from(format!("{identity}.pub"));
    let declared = crate::install::managed::key_file(&public, 0o022).ok()?;
    let declared = key_fields(&declared)?;
    let output = platform::run(
        &host.ssh_keygen,
        &["-y", "-P", "", "-f", identity],
        Duration::from_secs(5),
    )
    .ok()?;
    (output.status.success()
        && key_fields(std::str::from_utf8(&output.stdout).ok()?) == Some(declared.clone()))
    .then_some(declared)
}

fn alias_key(
    host: &Host,
    known_hosts: &str,
    name: &str,
) -> std::result::Result<Option<String>, &'static str> {
    let alias = format!("vmnook-{name}");
    match platform::open_owned(Path::new(known_hosts), 0o022, false) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(HOST_ERROR),
    }
    let output = platform::run(
        &host.ssh_keygen,
        &["-F", &alias, "-f", known_hosts],
        Duration::from_secs(5),
    )
    .map_err(|_| HOST_ERROR)?;
    if output.status.code() == Some(1) && output.stdout.is_empty() && output.stderr.is_empty() {
        return Ok(None);
    }
    if !output.status.success() {
        return Err(HOST_ERROR);
    }
    let mut keys = std::collections::BTreeSet::new();
    for line in String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (names, data) = line
            .split_once(char::is_whitespace)
            .ok_or("host_key_conflict")?;
        if !names.starts_with("|1|") && !names.split(',').any(|name| name == alias) {
            return Err("host_key_conflict");
        }
        keys.insert(key_fields(data).ok_or("host_key_conflict")?);
    }
    if keys.len() != 1 {
        return Err("host_key_conflict");
    }
    Ok(keys.pop_first())
}

fn default_options(host: &Host, name: &str, class: &str) -> Result<Value> {
    let priority = match class {
        "member" => 30,
        "test" => 20,
        "service" => 10,
        _ => {
            return Err(Failure::refused(format!(
                "{name}: set a supported VM class before enrollment"
            )));
        }
    };
    let dir = host.config.with_file_name("vm-lifecycle");
    Ok(json!({
        "idle_mode":"suspend","idle_seconds":DEFAULT_IDLE_SECONDS,"probe_budget_seconds":15,
        "probe_interval_seconds":15,"priority":priority,
        "ssh":{"identity":dir.join(name),"known_hosts":dir.join("known_hosts")},
    }))
}

fn managed_key(host: &Host, identity: &str, allow_missing: bool) -> Result<Option<String>> {
    let missing = |path: &Path| {
        path.symlink_metadata()
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    };
    if allow_missing
        && missing(Path::new(identity))
        && missing(Path::new(&format!("{identity}.pub")))
    {
        return Ok(None);
    }
    key_pair(host, identity).map(Some).ok_or_else(|| {
        Failure::refused(format!(
            "Missing, mismatched or unsafe SSH key pair at {identity} and {identity}.pub"
        ))
    })
}

pub(crate) fn shell_fingerprint(state: &Path) -> Result<Option<String>> {
    let record = match platform::open_owned(&state.join("enrollment.json"), 0o077, true) {
        Ok(file) => platform::read_json_from(file)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    Ok(record["inputs"]["shell_key"].as_str().map(str::to_owned))
}

pub(crate) fn shell_identity(host: &Host, state: &Path, name: &str) -> Result<String> {
    let path = state.join("ssh-shell");
    let identity = path_arg(&path)?;
    let unavailable = || {
        Failure::refused(format!(
            "{name}: shell key unavailable; stop the VM and run sudo vmnook enroll {name}"
        ))
    };
    let expected = shell_fingerprint(state)?.ok_or_else(unavailable)?;
    let public = key_pair(host, identity).ok_or_else(unavailable)?;
    if sha256(public.as_bytes()) != expected {
        return Err(unavailable());
    }
    Ok(identity.to_owned())
}

fn paths(options: &Value) -> Result<(&str, &str)> {
    ssh_paths(options)
        .map_err(|_| Failure::refused("Configure absolute ssh.identity and ssh.known_hosts paths"))
}

pub(crate) fn require_unregistered(host: &Host, name: &str) -> Result<()> {
    if crate::inspect::config(host)?.contains_key(name) {
        return Err(Failure::refused(format!(
            "{name}: review the remaining lifecycle registration before reusing this name"
        )));
    }
    Ok(())
}

pub fn create(host: &Host, args: &clap::ArgMatches) -> Result<u8> {
    if !cfg!(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    )) {
        return Err(Failure::refused(
            "Run creation on a Linux ARM64 or x86_64 host",
        ));
    }
    let prompted;
    let name = match args.get_one::<String>("name") {
        Some(name) => name,
        None => {
            prompted = platform::prompt("VM name: ")?;
            &prompted
        }
    };
    let template = match args.get_one::<String>("template") {
        Some(path) => PathBuf::from(path),
        None => crate::install::release::default_template(host)?,
    };
    let class = args.get_one::<String>("vm_class").unwrap();
    let label = args.get_one::<String>("label").map(String::as_str);
    let provision = (|| {
        if !crate::inspect::vm_name(name) || matches!(name.as_str(), "root" | "ubuntu") {
            return Err(Failure::refused(
                "Use a new lowercase VM name, at most 20 letters, digits or hyphens",
            ));
        }
        require_unregistered(host, name)?;
        let options = default_options(host, name, class)?;
        let (identity, _) = paths(&options)?;
        managed_key(host, identity, true)?;
        crate::factory::provision(
            host,
            name,
            None,
            &template,
            class,
            args.get_flag("guest_password"),
            label,
        )
    })();
    audited(
        "lifecycle.provision",
        name,
        &provision,
        json!({"class":class}),
    );
    provision?;
    if let Err(error) = change(host, name, false) {
        return Err(Failure::failed(format!(
            "{}\nDisk preserved. Retry with sudo vmnook enroll {name}",
            error.message
        )));
    }
    Ok(0)
}

pub fn change(host: &Host, name: &str, invalidate: bool) -> Result<u8> {
    let mut detail = json!({"action": if invalidate {"invalidate"} else {"enroll"}});
    let result = enroll(host, name, invalidate, &mut detail);
    audited("lifecycle.enroll", name, &result, detail);
    result?;
    println!(
        "{name}: enrollment {}",
        if invalidate { "pending" } else { "complete" }
    );
    Ok(0)
}

pub fn owner_ssh(host: &Host, name: &str, action: &str, key_path: &Path) -> Result<u8> {
    let options = crate::inspect::config(host)?
        .remove(name)
        .ok_or_else(|| Failure::refused(format!("{name}: run sudo vmnook enroll {name} first")))?;
    if !crate::inspect::vm_name(name) {
        return Err(Failure::refused(format!("Unknown VM: {name}")));
    }
    let vm = host.vms.join(name);
    if !vm
        .symlink_metadata()
        .is_ok_and(|info| info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0)
    {
        return Err(Failure::refused(format!("Unknown VM: {name}")));
    }
    let supplied = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(key_path)
        .map_err(|error| platform::path_error(error, key_path))?;
    let invalid = || Failure::refused("Supply one Ed25519 public key");
    if !supplied.metadata()?.is_file() {
        return Err(invalid());
    }
    let content =
        String::from_utf8(platform::read_bounded(supplied, 16384).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
    if content.lines().count() != 1 {
        return Err(invalid());
    }
    let bad_format =
        || Failure::refused("Supply one valid Ed25519 public key, without authorized_keys options");
    let key = crate::install::managed::ed25519(&content, true).map_err(|_| bad_format())?;
    let key_path = key_path.to_str().ok_or_else(bad_format)?;
    if !platform::run(
        &host.ssh_keygen,
        &["-l", "-f", key_path],
        Duration::from_secs(5),
    )
    .is_ok_and(|output| output.status.success())
    {
        return Err(bad_format());
    }
    let directory = vm.join(".lifecycle");
    let result = (|| {
        let _admission = platform::lifecycle_lock(&directory)?;
        private_dir(&directory)?;
        let _assignment = platform::assignment_lock(&host.vms)?;
        if check_units(host, name, false).is_err() {
            return Err(Failure::refused(format!(
                "{name}: complete host lifecycle enrollment first"
            )));
        }
        require_stopped(host, &directory, name)?;
        let (identity, _) = paths(&options)?;
        let restricted =
            crate::install::managed::key_file(Path::new(&format!("{identity}.pub")), 0o022)?;
        if key == crate::install::managed::ed25519(&restricted, true)? {
            return Err(Failure::refused(
                "Use a separate owner key; the controller key must stay restricted",
            ));
        }
        let path = directory.join("ssh-admin.keys");
        let mut keys = match platform::open_owned(&path, 0o077, true) {
            Ok(file) => String::from_utf8(platform::read_bounded(file, 64 << 10)?)
                .map_err(|_| Failure::failed("Invalid owner SSH keys"))?
                .lines()
                .map(String::from)
                .collect(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error.into()),
        };
        if action == "authorize" && !keys.contains(&key) {
            keys.push(key);
        } else if action == "revoke" {
            keys.retain(|entry| entry != &key);
        }
        platform::write_json(
            &directory.join("enrollment.json"),
            &json!({"schema":1,"state":"pending","steps":[],"step":null,"reason":"ssh_keys_changed"}),
        )?;
        let content: String = keys.into_iter().map(|entry| format!("{entry}\n")).collect();
        platform::write_atomic(&path, content.as_bytes(), 0o600)
    })();
    audited("ssh.key_changed", name, &result, json!({"action":action}));
    result?;
    enroll(host, name, false, &mut json!({}))?;
    println!("{name}: SSH key {action} complete; login as {name} using its guest IP");
    Ok(0)
}

fn audited(event: &str, name: &str, result: &Result<()>, detail: Value) {
    let (outcome, reason) = match result {
        Ok(_) => ("ok", None),
        Err(error) if error.is_refused() => ("refused", Some("precondition")),
        Err(_) => ("failed", Some("operation_failed")),
    };
    crate::audit::emit(event, name, outcome, reason, detail);
}

fn enroll(host: &Host, name: &str, invalidate: bool, detail: &mut Value) -> Result<()> {
    if name == "root" || !crate::inspect::vm_name(name) {
        return Err(Failure::refused(format!("Unknown VM: {name}")));
    }
    let root = host.vms.join(name);
    if !root
        .symlink_metadata()
        .is_ok_and(|info| info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0)
    {
        return Err(Failure::refused(format!("Unknown VM: {name}")));
    }
    let meta = || -> Result<Value> {
        Ok(serde_json::from_reader(platform::open_owned(
            &root.join("vm.json"),
            0o022,
            true,
        )?)?)
    };
    if meta()?["name"] != name {
        return Err(Failure::refused(format!("Unknown VM: {name}")));
    }
    let directory = root.join(".lifecycle");
    let _admission = platform::lifecycle_lock(&directory)?;
    private_dir(&directory)?;
    let _assignment = platform::assignment_lock(&host.vms)?;
    require_stopped(host, &directory, name)?;
    install_units(host, name)?;
    require_stopped(host, &directory, name)?;
    let record_path = directory.join("enrollment.json");
    let mut record = json!({"schema":1,"state":"pending","steps":[],"reason":null,"step":null});
    if invalidate {
        record["reason"] = json!("offline_change");
        platform::write_json(&record_path, &record)?;
        return Ok(());
    }

    let mut stage = |step: &str, operation: &mut dyn FnMut() -> Result<()>| -> Result<()> {
        record["step"] = json!(step);
        detail["step"] = json!(step);
        platform::write_json(&record_path, &record)?;
        if let Err(error) = operation() {
            let reason = format!("{step}_failed");
            detail["failure_reason"] = json!(reason);
            record["reason"] = json!(reason);
            platform::write_json(&record_path, &record)?;
            return if error.is_refused() {
                Err(error)
            } else {
                Err(Failure::failed(format!(
                    "{name}: enrollment failed at {step}: {}",
                    error.message
                )))
            };
        }
        record["steps"].as_array_mut().unwrap().push(json!(step));
        Ok(())
    };
    let mut options = Value::Null;
    let mut metadata = Value::Null;
    let mut public = String::new();
    let mut shell = String::new();
    let mut guest = String::new();
    stage("validate", &mut || {
        metadata = meta()?;
        if crate::inspect::truthy(&metadata["slot_transaction"]) {
            return Err(Failure::refused(format!(
                "{name}: reconcile the pending slot transaction first"
            )));
        }
        let class = metadata["class"].as_str().unwrap_or_default();
        let fallback = default_options(host, name, class)?;
        let configuration = crate::inspect::config(host)?;
        let entry = configuration.get(name);
        options = entry.cloned().unwrap_or(fallback);
        let (identity, _) = paths(&options)?;
        public = match managed_key(host, identity, entry.is_none())? {
            Some(key) => key,
            None => generate_key(host, identity)?,
        };
        let shell_path = directory.join("ssh-shell");
        let shell_path = path_arg(&shell_path)?;
        shell = match managed_key(host, shell_path, true)? {
            Some(key) => key,
            None => generate_key(host, shell_path)?,
        };
        if public == shell {
            return Err(Failure::refused(
                "The shell and controller keys must be distinct",
            ));
        }
        Ok(())
    })?;
    let (identity, hosts) = paths(&options)?;
    stage("guest", &mut || {
        close_control(name, metadata["guest"].as_str().unwrap_or("127.0.0.1"))?;
        guest = enroll_guest(host, &root, &directory, name, &public, &shell)?;
        Ok(())
    })?;
    stage("known_hosts", &mut || {
        record_alias(host, hosts, name, &guest)
    })?;
    stage("host_config", &mut || {
        let mut config =
            platform::optional_json(&host.config)?.unwrap_or_else(|| json!({"vms":{}}));
        let vms = config["vms"]
            .as_object_mut()
            .ok_or_else(|| Failure::failed("Invalid lifecycle configuration"))?;
        match vms.get(name) {
            Some(existing) if existing != &options => {
                return Err(Failure::refused(
                    "Lifecycle configuration changed during enrollment",
                ));
            }
            Some(_) => (),
            None => {
                vms.insert(name.to_owned(), options.clone());
                platform::write_json(&host.config, &config)?;
            }
        }
        check_units(host, name, true).map_err(Failure::refused)
    })?;
    stage("policy", &mut || initialize_policy(host, &root, name))?;
    let inputs = json!({
        "identity": identity, "known_hosts": hosts,
        "controller_key": sha256(public.as_bytes()), "shell_key": sha256(shell.as_bytes()),
        "host_key": sha256(guest.as_bytes()), "helper_version": crate::guest::PROTOCOL_VERSION
    });
    stage("verify", &mut || {
        if crate::inspect::config(host)?.get(name) != Some(&options) {
            return Err(Failure::refused(
                "Lifecycle configuration changed during enrollment",
            ));
        }
        verify_inputs(host, &directory, name, &options, &inputs).map_err(Failure::refused)?;
        if crate::policy::report(host, &root, name)?.is_mismatch() {
            return Err(Failure::refused("Policy changed during enrollment"));
        }
        Ok(())
    })?;
    platform::write_json(
        &record_path,
        &json!({
            "schema":1,"state":"complete","steps":STEPS,"verified_at":crate::audit::now_seconds(),"inputs":inputs
        }),
    )?;
    detail.as_object_mut().unwrap().remove("step");
    Ok(())
}

pub(crate) fn require_stopped(host: &Host, directory: &Path, name: &str) -> Result<()> {
    let registry = directory.join("registry.json");
    let state: Value = match platform::open_owned(&registry, 0o077, true) {
        Ok(file) => serde_json::from_reader(file)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => json!({"phase":"stopped"}),
        Err(error) => return Err(error.into()),
    };
    if state["phase"] != "stopped"
        || crate::inspect::truthy(&state["snapshot"])
        || !crate::policy::confirmed_stopped(host, name)?
    {
        return Err(Failure::refused(format!(
            "{name}: stop the VM and retire its active snapshot first"
        )));
    }
    if host.alive(&state["process"]) {
        return Err(Failure::refused(format!(
            "{name}: the recorded Firecracker process is still alive"
        )));
    }
    require_firecracker_closed(name)
}

pub(crate) fn require_firecracker_closed(name: &str) -> Result<()> {
    require_closed(
        &PathBuf::from(format!("/run/firecracker-{name}/api.sock")),
        &format!("{name}: Firecracker's API socket is still listening"),
    )
}

fn require_closed(path: &Path, message: &str) -> Result<()> {
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => Err(Failure::refused(message)),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn close_control(name: &str, address: &str) -> Result<()> {
    let socket = format!("/run/vm-lifecycle/{name}.sock");
    // IP is used as an argv operand and must match the existing transport type.
    let parsed = address
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| Failure::refused("Invalid guest address"))?;
    if Path::new(&socket).try_exists()? {
        let response = platform::run(
            Path::new("/usr/bin/ssh"),
            &[
                "-F",
                "/dev/null",
                "-S",
                &socket,
                "-O",
                "exit",
                &format!("{name}@{parsed}"),
            ],
            Duration::from_secs(5),
        )?;
        if !response.status.success() {
            require_closed(
                Path::new(&socket),
                &format!("{name}: old SSH connections are still open"),
            )?;
        }
    }
    Ok(())
}

fn private_dir(path: &Path) -> Result<()> {
    if path
        .symlink_metadata()
        .is_ok_and(|info| info.is_dir() && info.uid() == 0 && info.mode() & 0o7777 == 0o700)
    {
        Ok(())
    } else {
        Err(Failure::failed(format!(
            "Expected a private directory at {}",
            path.display()
        )))
    }
}

pub(crate) fn install_units(host: &Host, name: &str) -> Result<()> {
    for (unit, entry) in [
        (format!("firecracker-{name}.service"), "launch"),
        (format!("firecracker-network-{name}.service"), "network"),
    ] {
        let dir = host.units.join(format!("{unit}.d"));
        match fs::DirBuilder::new().mode(0o755).create(&dir) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error.into()),
        }
        let info = dir.symlink_metadata()?;
        if !(info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0) {
            return Err(Failure::failed(format!(
                "Unsafe systemd drop-in path: {}",
                dir.display()
            )));
        }
        let target = dir.join("90-vmnook.conf");
        let body = format!(
            "[Service]\nExecStart=\nExecStart=/usr/local/bin/vmnook host vm-lifecycle {entry} {name}\n"
        );
        match platform::open_owned(&target, 0o022, true) {
            Ok(file) => {
                if platform::read_bounded(file, 64 << 10)? == body.as_bytes() {
                    continue;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
        platform::write_atomic(&target, body.as_bytes(), 0o644)?;
    }
    File::open(&host.units)?.sync_all()?;
    checked(&host.systemctl, &["daemon-reload"])?;
    check_units(host, name, true).map_err(Failure::refused)
}

fn generate_key(host: &Host, path: &str) -> Result<String> {
    let key_path = Path::new(path);
    let parent = key_path
        .parent()
        .ok_or_else(|| Failure::refused("Invalid SSH key directory"))?;
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(parent)?;
    let info = parent.symlink_metadata()?;
    if !(info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0) {
        return Err(Failure::refused("Unsafe SSH key directory"));
    }
    let staging = tempfile::Builder::new()
        .prefix(".vmnook-key-")
        .tempdir_in(parent)?;
    let private = staging.path().join("key");
    let public = staging.path().join("key.pub");
    let private_path = private
        .to_str()
        .ok_or_else(|| Failure::refused("Invalid SSH key path"))?;
    let name = key_path.file_name().unwrap_or_default().to_string_lossy();
    checked(
        &host.ssh_keygen,
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            &format!("vmnook-{name}"),
            "-f",
            private_path,
        ],
    )?;
    File::open(&private)?.set_permissions(fs::Permissions::from_mode(0o600))?;
    File::open(&public)?.set_permissions(fs::Permissions::from_mode(0o644))?;
    File::open(&private)?.sync_all()?;
    File::open(&public)?.sync_all()?;
    let key = managed_key(host, private_path, false)?.expect("generated private key");
    fs::hard_link(&private, key_path)?;
    if let Err(error) = fs::hard_link(&public, format!("{path}.pub")) {
        let original = private.metadata()?;
        if key_path
            .symlink_metadata()
            .is_ok_and(|other| other.dev() == original.dev() && other.ino() == original.ino())
        {
            fs::remove_file(key_path)?;
            File::open(parent)?.sync_all()?;
        }
        return Err(error.into());
    }
    File::open(parent)?.sync_all()?;
    Ok(key)
}

fn record_alias(host: &Host, hosts: &str, name: &str, key: &str) -> Result<()> {
    let conflict = || Failure::refused(format!("{hosts}: SSH host key conflict for vmnook-{name}"));
    if let Some(existing) = alias_key(host, hosts, name).map_err(|_| conflict())? {
        return if key == existing {
            Ok(())
        } else {
            Err(conflict())
        };
    }
    let hosts = Path::new(hosts);
    let parent = hosts
        .parent()
        .ok_or_else(|| Failure::refused("Invalid known_hosts path"))?;
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(parent)?;
    let info = parent.symlink_metadata()?;
    if !(info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0) {
        return Err(Failure::refused("Unsafe known_hosts directory"));
    }
    let mut buffer = match platform::open_owned(hosts, 0o022, true) {
        Ok(file) => platform::read_bounded(file, 8 << 20)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    if !buffer.is_empty() && !buffer.ends_with(b"\n") {
        buffer.push(b'\n');
    }
    buffer.extend_from_slice(format!("vmnook-{name} {key}\n").as_bytes());
    platform::write_atomic(hosts, &buffer, 0o600)
}

fn enroll_guest(
    host: &Host,
    vm: &Path,
    state: &Path,
    name: &str,
    public: &str,
    shell: &str,
) -> Result<String> {
    with_guest_disk(host, vm, state, name, |mount| {
        let ssh = crate::install::guest_directory(mount, &["etc", "ssh"])?;
        let host_path = ssh.join("ssh_host_ed25519_key");
        let host_key = key_pair(host, path_arg(&host_path)?).ok_or_else(|| {
            Failure::refused(format!("{name}: missing or mismatched guest SSH host keys"))
        })?;
        let owners = state.join("ssh-admin.keys");
        let owners = match owners.symlink_metadata() {
            Ok(_) => Some(owners.as_path()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        crate::install::managed::install(host, mount, name, public, Some(shell), owners)?;
        Ok(host_key)
    })
}

pub(crate) fn mount_source(host: &Host, mount: &Path) -> Result<Option<String>> {
    let mount_path = path_arg(mount)?;
    let existing = platform::run(
        &host.findmnt,
        &[
            "--noheadings",
            "--raw",
            "--output",
            "SOURCE",
            "--mountpoint",
            mount_path,
        ],
        Duration::from_secs(5),
    )?;
    if existing.status.success() {
        let source = String::from_utf8_lossy(&existing.stdout);
        let source = source.trim_end();
        return Ok(Some(source.to_owned()));
    }
    if existing.status.code() != Some(1)
        || !existing.stdout.is_empty()
        || !existing.stderr.is_empty()
    {
        return Err(Failure::failed(format!(
            "Could not inspect mountpoint {mount_path}"
        )));
    }
    Ok(None)
}

pub(crate) fn with_guest_disk<T>(
    host: &Host,
    vm: &Path,
    state: &Path,
    name: &str,
    action: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    let image = vm.join("rootfs.ext4");
    platform::open_owned(&image, 0o077, true)?;
    let mount = state.join("enroll-root");
    match fs::DirBuilder::new().mode(0o700).create(&mount) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    let mount_path = path_arg(&mount)?;
    let disk_path = path_arg(&image)?;
    let losetup = Path::new("/usr/sbin/losetup");
    let umount = Path::new("/usr/bin/umount");
    if let Some(source) = mount_source(host, &mount)? {
        if !source.strip_prefix("/dev/loop").is_some_and(|number| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        }) {
            return Err(Failure::refused(format!(
                "Unexpected existing mount at {mount_path}"
            )));
        }
        let backing = checked(
            losetup,
            &["--noheadings", "--raw", "--output", "BACK-FILE", &source],
        )?;
        if String::from_utf8_lossy(&backing).trim_end_matches('\n') != disk_path {
            return Err(Failure::refused(format!(
                "Existing mount at {mount_path} does not belong to {name}"
            )));
        }
        checked(umount, &[mount_path])?;
    }
    private_dir(&mount)?;
    if fs::read_dir(&mount)?.next().is_some() {
        return Err(Failure::refused(format!(
            "Guest mount point is not empty: {mount_path}"
        )));
    }
    if !checked(losetup, &["-j", disk_path])?.is_empty() {
        return Err(Failure::refused(format!(
            "Guest disk is already attached: {disk_path}"
        )));
    }
    checked(
        Path::new("/usr/bin/mount"),
        &["-o", "loop,nosuid,nodev,noexec", disk_path, mount_path],
    )?;
    let result = action(&mount);
    checked(umount, &[mount_path])?;
    result
}

fn initialize_policy(host: &Host, vm: &Path, name: &str) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&host.gateway)
        .or_else(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                Ok(())
            } else {
                Err(error)
            }
        })?;
    private_dir(&host.gateway)?;
    let _guard = platform::lock_file(&host.gateway.join("users.lock"), libc::LOCK_EX, true)?;
    let users = host.gateway.join("users.yaml");
    if users
        .symlink_metadata()
        .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    {
        let policy = host.config.with_file_name("vm-lifecycle").join("policy");
        for directory in [&host.gateway, &policy] {
            match fs::read_dir(directory) {
                Ok(entries) => {
                    for entry in entries {
                        if entry?.path().extension().is_some_and(|ext| ext == "json") {
                            return Err(Failure::refused(
                                "Gateway user store is missing; recover the original users.yaml",
                            ));
                        }
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
        }
        platform::create_private_json(&users, &json!({}))?;
    }
    crate::policy::initialize_locked(host, vm, name)
}

fn path_arg(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Failure::failed(format!("Invalid path: {}", path.display())))
}

fn checked(path: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = platform::run(path, args, Duration::from_secs(30))?;
    if !output.status.success() {
        return Err(Failure::failed(format!(
            "{}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr).trim_end()
        )));
    }
    Ok(output.stdout)
}
