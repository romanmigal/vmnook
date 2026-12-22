use crate::{
    audit,
    cli::{Failure, Result},
    enrollment, factory, inspect, network,
    platform::{self, Host},
    policy, proxy,
};
use clap::ArgMatches;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use yaml_serde::{Mapping, Value as Yaml};

pub(crate) mod proxy_change;
pub(crate) const DIRECT_MODEL_FILENAME: &str = ".vmnook-direct-model.json";

#[derive(Clone, Copy)]
struct Provider {
    name: &'static str,
    entry: &'static str,
    route: &'static str,
    default: &'static str,
    hostname: &'static str,
    key_file: &'static str,
}

const OPENCODE: Provider = Provider {
    name: "opencode-go",
    entry: "llm-pi-ai",
    route: "opencode-go",
    default: "deepseek-v4.1-flash",
    hostname: "opencode.ai",
    key_file: "opencode-go-api-key",
};
pub(crate) const OPENCODE_GO_BASE_URL: &str = "https://opencode.ai/inference/go/openai/v1";
const DEEPSEEK: Provider = Provider {
    name: "deepseek",
    entry: "llm-deepseek",
    route: "deepseek-official",
    default: "deepseek-flash",
    hostname: "api.deepseek.com",
    key_file: "api-key",
};

pub fn dispatch(host: &Host, args: &ArgMatches) -> Result<u8> {
    proxy::dlp::host::forbid_direct(host)?;
    let name = args.get_one::<String>("name").unwrap();
    let provider = match args.get_one::<String>("provider").unwrap().as_str() {
        "opencode-go" => OPENCODE,
        "deepseek" => DEEPSEEK,
        _ => unreachable!("parser validates provider"),
    };
    let requested = args
        .get_one::<String>("model")
        .map(String::as_str)
        .unwrap_or(provider.default);
    let managed = inspect::config(host)?;
    let options = managed
        .get(name)
        .ok_or_else(|| Failure::refused(format!("{name}: run sudo vmnook enroll {name} first")))?;
    if provider.name == OPENCODE.name
        && let Some((_, rules)) = proxy::load_model_policy(&proxy::managed::policy_config(host)?)?
        && !rules
            .get(requested)
            .and_then(Value::as_array)
            .is_some_and(|users| {
                users
                    .iter()
                    .any(|entry| entry == "*" || entry == name.as_str())
            })
    {
        return Err(Failure::refused(format!(
            "Model {requested} is not allowed for {name} by the host proxy policy"
        )));
    }
    let root = host.vms.join(name);
    let state = root.join(".lifecycle");
    let _admission = platform::lifecycle_lock(&state)?;
    proxy::dlp::host::forbid_direct(host)?;
    network::internet::require_no_transaction(&state)?;
    let record = enrollment::status(host, &state, name, Some(options));
    if record["state"] != "complete" {
        return Err(Failure::refused(format!(
            "{name}: enrollment {}; run sudo vmnook enroll {name}",
            record["state"].as_str().unwrap_or("unknown")
        )));
    }
    enrollment::require_stopped(host, &state, name)?;
    proxy_change::require_no_transaction(&state)?;
    if proxy_change::pending(&state)? == Some("attach") {
        return Err(Failure::refused(format!(
            "{name}: cancel the scheduled attachment with sudo vmnook model proxy detach {name} before configuring direct access"
        )));
    }
    if proxy_change::using_proxy(&root)? {
        return Err(Failure::refused(format!(
            "{name}: detach the model proxy before configuring direct provider access"
        )));
    }
    let allowed = args
        .get_many::<String>("allow_ip")
        .into_iter()
        .flatten()
        .map(String::as_str);
    let replace_key = args.get_flag("replace_key");
    enrollment::with_guest_disk(host, &root, &state, name, |disk| {
        require_harness(disk, provider)?;
        let account = GuestAccount::read(disk, name)?;
        let (profile_path, profile) = account.web_profile()?;
        let key_path = account.home.join(".config/dsh").join(provider.key_file);
        let new_profile = configure_profile(&profile, provider, requested, None)?;
        let key = account.open(&key_path, true)?;
        let policy_directory = crate::identity::accounts::policy_dir(host);
        let policy_file = policy_directory.join(format!("{name}.json"));
        let metadata_file = root.join("vm.json");
        let metadata: Value =
            serde_json::from_reader(platform::open_owned(&metadata_file, 0o077, true)?)?;
        let initial = policy::state_file(&policy_directory, name)?;
        if policy::digest_metadata(
            host,
            &metadata,
            name,
            initial["key_epoch"].as_str().unwrap(),
        )? != initial["digest"]
        {
            return Err(Failure::refused(format!(
                "{name}: policy mismatch; stop VM and run policy bump"
            )));
        }
        let route = Route::prepare(host, disk, provider.hostname, name, &metadata, allowed)?;
        if let Some(key) = key.as_ref().filter(|_| !replace_key) {
            if key.metadata()?.len() == 0 {
                return Err(Failure::refused(
                    "Provider key file is empty; replace it using --replace-key",
                ));
            }
            println!(
                "{name}: {} key kept; use --replace-key to rotate it",
                provider.name
            );
        } else {
            let value =
                platform::password(&format!("API key for {}: ", provider.name)).map_err(|_| {
                    Failure::refused("Use an interactive terminal to enter the API key")
                })?;
            if value.is_empty()
                || value.chars().count() > 8192
                || value.chars().any(|c| c.is_whitespace() || c < ' ')
            {
                return Err(Failure::refused(
                    "Expected a nonempty API key without whitespace or control characters",
                ));
            }
            let bump = new_policy(host, &metadata, name)
                .and_then(|next| platform::write_json(&policy_file, &next));
            audit_result(
                "policy.state_changed",
                name,
                &bump,
                json!({"action":"bump","changed":bump.is_ok()}),
            );
            bump?;
            let action = if key.is_some() { "replace" } else { "install" };
            let write = account.write(&key_path, value.as_bytes(), key.is_some());
            audit_result(
                "key.changed",
                name,
                &write,
                json!({"action":action,"provider":provider.name}),
            );
            write?;
            println!(
                "{name}: {} key {}",
                provider.name,
                if key.is_some() {
                    "replaced"
                } else {
                    "installed"
                }
            );
        }
        account.write(&profile_path, &new_profile, true)?;
        if let Some(route) = route {
            let before_route = policy::state_file(&policy_directory, name)?;
            route.publish(
                host,
                name,
                &metadata_file,
                &metadata,
                &policy_file,
                &before_route,
            )?;
        }
        Ok(())
    })?;
    println!(
        "{name}: Harness web will use {}/{requested} on next boot",
        provider.name
    );
    Ok(0)
}

fn require_harness(disk: &Path, provider: Provider) -> Result<()> {
    let bundle = disk.join("opt/harness/lib/node_modules/@deepseek-ai");
    let harness = read_guest(disk, &bundle.join("dsh/package.json"), 1 << 20)?.unwrap_or_default();
    let package: Value = serde_json::from_slice(&harness).unwrap_or(Value::Null);
    let plugin = bundle.join(format!("dsh-{}/package.json", provider.entry));
    if package["version"] != "0.2.2-rc.5" || open_guest(disk, &plugin)?.is_none() {
        return Err(Failure::refused(
            "Use the supported Harness release with the selected provider plugin installed",
        ));
    }
    Ok(())
}

pub(crate) fn configure_proxy_guest(
    disk: &Path,
    name: &str,
    gateway: &str,
    trusted_ca: &[u8],
    token: &str,
    before_write: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let guest = prepare_proxy_guest(disk, name, gateway)?;
    before_write()?;
    if let Some(direct) = guest.direct {
        guest
            .account
            .write(&guest.saved, &serde_json::to_vec(&direct)?, false)?;
    }
    guest.account.write(&guest.ca, trusted_ca, true)?;
    guest.account.write(&guest.key, token.as_bytes(), true)?;
    guest.account.write(&guest.path, &guest.profile, true)
}

pub(crate) fn check_proxy_guest(disk: &Path, name: &str, gateway: &str) -> Result<()> {
    prepare_proxy_guest(disk, name, gateway).map(|_| ())
}

struct ProxyGuest {
    account: GuestAccount,
    path: PathBuf,
    profile: Vec<u8>,
    ca: PathBuf,
    key: PathBuf,
    saved: PathBuf,
    direct: Option<DirectModel>,
}

fn prepare_proxy_guest(disk: &Path, name: &str, gateway: &str) -> Result<ProxyGuest> {
    require_harness(disk, OPENCODE)?;
    let account = GuestAccount::read(disk, name)?;
    let (path, profile) = account.web_profile()?;
    let base = format!(
        "https://{gateway}:{}{}",
        proxy::managed::PORT,
        proxy::managed::PREFIX
    );
    let profile = configure_profile(&profile, OPENCODE, OPENCODE.default, Some(&base))?;
    let config = account.home.join(".config/dsh");
    let ca = config.join("model-proxy-ca.pem");
    let key = config.join(OPENCODE.key_file);
    let saved = config.join(DIRECT_MODEL_FILENAME);
    let prior_key = account.read_file(&key, true, 8192)?;
    let prior_ca = account.read_file(&ca, false, 64 << 10)?;
    let direct =
        if account.open(&saved, true)?.is_none() && !proxy_token(name, prior_key.as_deref()) {
            Some(DirectModel {
                profile: account.read_file(&path, false, 1 << 20)?,
                key: prior_key,
                ca: prior_ca,
            })
        } else {
            None
        };
    Ok(ProxyGuest {
        account,
        path,
        profile,
        ca,
        key,
        saved,
        direct,
    })
}

#[derive(Deserialize, Serialize)]
struct DirectModel {
    profile: Option<Vec<u8>>,
    key: Option<Vec<u8>>,
    ca: Option<Vec<u8>>,
}

fn proxy_token(name: &str, value: Option<&[u8]>) -> bool {
    value
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .and_then(|token| token.split_once('.'))
        .is_some_and(|(owner, secret)| owner == name && crate::identity::lower_hex(secret, 64))
}

pub(crate) fn restore_direct_guest(
    disk: &Path,
    name: &str,
    before_write: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let account = GuestAccount::read(disk, name)?;
    let path = account.home.join(".dsh/profiles/web/cordis.patch.yml");
    let config = account.home.join(".config/dsh");
    let ca = config.join("model-proxy-ca.pem");
    let key = config.join(OPENCODE.key_file);
    let saved = config.join(DIRECT_MODEL_FILENAME);
    let direct = if let Some(bytes) = account.read_file(&saved, true, 6 << 20)? {
        serde_json::from_slice(&bytes)?
    } else if proxy_token(name, account.read_file(&key, true, 8192)?.as_deref()) {
        // The first automatic proxy release had no saved profile for new VMs.
        DirectModel {
            profile: None,
            key: None,
            ca: None,
        }
    } else {
        return Ok(());
    };
    let input = account.read_file(&path, false, 1 << 20)?;
    let profile = restore_model_profile(
        input.as_deref().unwrap_or_default(),
        direct.profile.as_deref(),
    )?;
    before_write()?;
    account.restore(&path, profile.as_deref(), false)?;
    account.restore(&ca, direct.ca.as_deref(), false)?;
    account.restore(&key, direct.key.as_deref(), true)?;
    account.restore(&saved, None, true)?;
    Ok(())
}

fn restore_model_profile(current: &[u8], original: Option<&[u8]>) -> Result<Option<Vec<u8>>> {
    const DEFAULT: &str = "agent-default-model";
    let mut rows = profile_entries(current)?;
    let saved = profile_entries(original.unwrap_or_default())?;
    let settings = [
        (DEFAULT, &["config", "provider"][..]),
        (DEFAULT, &["config", "model"][..]),
        (OPENCODE.entry, &["config", "providers", OPENCODE.name][..]),
    ];
    let selected_proxy = rows
        .iter()
        .any(|row| row["id"] == DEFAULT && row["config"]["provider"] == OPENCODE.route);
    for (id, path) in settings {
        let previous = saved.iter().find(|row| row["id"] == id);
        if id == DEFAULT && previous.is_none() && !selected_proxy {
            continue;
        }
        let row = entry(&mut rows, id);
        restore_profile_field(row, previous.and_then(Yaml::as_mapping), path)?;
        if previous.is_none() && row.len() == 1 {
            rows.retain(|entry| entry["id"] != id);
        }
    }
    if rows == saved {
        return Ok(original.map(<[u8]>::to_vec));
    }
    yaml_serde::to_string(&rows)
        .map(|yaml| Some(yaml.into_bytes()))
        .map_err(|_| Failure::failed("Could not restore the Harness web profile"))
}

fn restore_profile_field(
    current: &mut Mapping,
    original: Option<&Mapping>,
    path: &[&str],
) -> Result<()> {
    let (name, rest) = path.split_first().unwrap();
    let previous = original.and_then(|map| map.get(*name));
    if rest.is_empty() {
        if let Some(value) = previous {
            current.insert(yaml_str(name), value.clone());
        } else {
            current.remove(*name);
        }
    } else if previous.is_some() || current.contains_key(*name) {
        let branch = mapping(current, name, "Invalid Harness model settings")?;
        restore_profile_field(branch, previous.and_then(Yaml::as_mapping), rest)?;
        if branch.is_empty() && previous.is_none() {
            current.remove(*name);
        }
    }
    Ok(())
}

fn new_policy(host: &Host, metadata: &Value, name: &str) -> Result<Value> {
    let epoch = policy::new_epoch()?;
    let digest = policy::digest_metadata(host, metadata, name, &epoch)?;
    Ok(json!({"schema":1,"key_epoch":epoch,"digest":digest}))
}

fn audit_result(event: &str, name: &str, result: &Result<()>, detail: Value) {
    let outcome = if result.is_ok() { "ok" } else { "failed" };
    audit::emit(
        event,
        name,
        outcome,
        result.as_ref().err().map(|_| "operation_failed"),
        detail,
    );
}

fn open_guest(root: &Path, path: &Path) -> Result<Option<File>> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| Failure::refused("Unsafe guest path"))?;
    let unsafe_path = || Failure::refused(format!("Unsafe guest path: {}", path.display()));
    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(unsafe_path());
    }
    let mut current = root.to_path_buf();
    for part in relative.iter() {
        current.push(part);
        match current.symlink_metadata() {
            Ok(info) if info.is_symlink() => return Err(unsafe_path()),
            Ok(info) if current != path && !info.is_dir() => {
                return Err(Failure::refused(format!(
                    "Invalid guest directory: {}",
                    current.display()
                )));
            }
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    if !info.is_file() || info.nlink() != 1 {
        return Err(Failure::refused(format!(
            "Unsafe guest file: {}",
            path.display()
        )));
    }
    Ok(Some(file))
}

fn read_guest(root: &Path, path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    Ok(open_guest(root, path)?
        .map(|file| platform::read_bounded(file, limit))
        .transpose()?)
}

struct GuestAccount {
    home: PathBuf,
    uid: u32,
    gid: u32,
}

impl GuestAccount {
    fn read_file(&self, path: &Path, private: bool, limit: u64) -> Result<Option<Vec<u8>>> {
        Ok(self
            .open(path, private)?
            .map(|file| platform::read_bounded(file, limit))
            .transpose()?)
    }

    fn restore(&self, path: &Path, bytes: Option<&[u8]>, private: bool) -> Result<()> {
        let exists = self.open(path, private)?.is_some();
        if let Some(bytes) = bytes {
            self.write(path, bytes, true)?;
        } else if exists {
            fs::remove_file(path)?;
            File::open(path.parent().unwrap())?.sync_all()?;
        }
        Ok(())
    }

    fn web_profile(&self) -> Result<(PathBuf, Vec<u8>)> {
        let path = self.home.join(".dsh/profiles/web/cordis.patch.yml");
        let contents = self
            .open(&path, false)?
            .map(|file| {
                platform::read_bounded(file, 1 << 20)
                    .map_err(|_| Failure::refused("Harness web profile is too large"))
            })
            .transpose()?
            .unwrap_or_default();
        Ok((path, contents))
    }

    fn read(root: &Path, name: &str) -> Result<Self> {
        let raw = read_guest(root, &root.join("etc/passwd"), 1 << 20)?.unwrap_or_default();
        let data = String::from_utf8_lossy(&raw);
        let mut rows = data
            .lines()
            .filter(|line| line.split_once(':').is_some_and(|(user, _)| user == name));
        let bad = || Failure::refused("Expected one Linux account for this VM");
        let row: Vec<_> = rows.next().ok_or_else(bad)?.split(':').collect();
        let [_, _, uid, gid, _, home, _] = row.as_slice() else {
            return Err(bad());
        };
        if rows.next().is_some() {
            return Err(bad());
        }
        let invalid = || {
            Failure::refused(
                "Expected an unprivileged guest account and an absolute home directory",
            )
        };
        let uid = uid
            .parse::<u32>()
            .ok()
            .filter(|id| *id != 0)
            .ok_or_else(invalid)?;
        let gid = gid
            .parse::<u32>()
            .ok()
            .filter(|id| *id != 0)
            .ok_or_else(invalid)?;
        let home = root.join(home.strip_prefix('/').ok_or_else(invalid)?);
        if home == root
            || home.canonicalize().ok().as_deref() != Some(&home)
            || !home
                .symlink_metadata()
                .is_ok_and(|info| info.is_dir() && info.uid() == uid)
        {
            return Err(Failure::refused(
                "Guest home directory is unsafe or does not belong to the Harness user",
            ));
        }
        Ok(Self { home, uid, gid })
    }

    fn open(&self, path: &Path, private: bool) -> Result<Option<File>> {
        let file = open_guest(&self.home, path)?;
        for parent in path.ancestors().skip(1) {
            match parent.symlink_metadata() {
                Ok(info) => {
                    let execute = if info.uid() == self.uid {
                        0o100
                    } else if info.gid() == self.gid {
                        0o010
                    } else {
                        1
                    };
                    if !info.is_dir()
                        || info.uid() != self.uid && info.uid() != 0
                        || info.mode() & execute == 0
                        || info.mode() & 0o022 != 0
                    {
                        return Err(Failure::refused(format!(
                            "Unsafe or inaccessible Harness directory: {}",
                            parent.display()
                        )));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
            if parent == self.home {
                break;
            }
        }
        if let Some(file) = &file {
            let info = file.metadata()?;
            if info.uid() != self.uid || private && info.mode() & 0o7777 != 0o600 {
                return Err(Failure::refused(format!(
                    "Unsafe guest file: {}",
                    path.display()
                )));
            }
            if info.mode() & 0o400 == 0 {
                return Err(Failure::refused(format!(
                    "Harness cannot read guest file: {}",
                    path.display()
                )));
            }
        }
        Ok(file)
    }

    fn write(&self, path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
        let mut missing = Vec::new();
        let mut parent = path.parent().unwrap();
        while !parent.exists() {
            missing.push(parent);
            parent = parent.parent().unwrap();
        }
        for directory in missing.into_iter().rev() {
            fs::DirBuilder::new().mode(0o700).create(directory)?;
            let file = File::open(directory)?;
            change_owner(&file, self.uid, self.gid)?;
            file.sync_all()?;
            File::open(directory.parent().unwrap())?.sync_all()?;
        }
        publish_guest(path, bytes, self.uid, self.gid, 0o600, replace)
    }
}

fn change_owner(file: &File, uid: u32, gid: u32) -> io::Result<()> {
    if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn publish_guest(
    path: &Path,
    bytes: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
    replace: bool,
) -> Result<()> {
    let directory = path.parent().unwrap();
    let mut temp = tempfile::NamedTempFile::new_in(directory)?;
    change_owner(temp.as_file(), uid, gid)?;
    temp.as_file()
        .set_permissions(Permissions::from_mode(mode))?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(path)
    } else {
        temp.persist_noclobber(path)
    }
    .map_err(|error| error.error)?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

struct Route {
    hosts: PathBuf,
    original: String,
    updated: String,
    metadata: Value,
    owner: u32,
    group: u32,
    mode: u32,
}

impl Route {
    fn prepare<'a>(
        host: &Host,
        disk: &Path,
        hostname: &str,
        name: &str,
        metadata: &Value,
        addresses: impl Iterator<Item = &'a str>,
    ) -> Result<Option<Self>> {
        let hosts = disk.join("etc/hosts");
        let file = open_guest(disk, &hosts)?
            .ok_or_else(|| Failure::refused("Guest /etc/hosts is missing"))?;
        let info = file.metadata()?;
        let original = String::from_utf8(platform::read_bounded(file, 1 << 20)?)
            .map_err(|_| Failure::refused("Invalid guest /etc/hosts"))?;
        let aliases = |alias: &str| alias.trim_end_matches('.').eq_ignore_ascii_case(hostname);
        let allowed: BTreeSet<_> = metadata["egress"]
            .as_array()
            .ok_or_else(|| Failure::refused("Invalid VM egress policy"))?
            .iter()
            .filter(|entry| entry["type"] == "model-provider" && entry["port"] == 443)
            .filter_map(|entry| entry["destination"].as_str())
            .collect();
        let mut seen = HashSet::new();
        let mut addresses = addresses.filter(|address| seen.insert(*address)).peekable();
        if addresses.peek().is_none() {
            let mut pins = BTreeSet::new();
            for line in original.lines() {
                let mut words = line.split('#').next().unwrap().split_whitespace();
                let address = words.next();
                if words.any(aliases) {
                    let ip = address
                        .and_then(|address| address.parse::<Ipv4Addr>().ok())
                        .ok_or_else(|| {
                            Failure::refused(format!(
                                "Expected an approved IPv4 pin for {hostname} in guest /etc/hosts"
                            ))
                        })?;
                    if !network::external(ip) {
                        return Err(Failure::refused(format!(
                            "Expected a public unicast IPv4 pin for {hostname} in guest /etc/hosts"
                        )));
                    }
                    pins.insert(address.unwrap());
                }
            }
            if pins.is_empty() {
                return Err(Failure::refused(format!(
                    "Add an approved IPv4 pin for {hostname} with --allow-ip IPV4; see docs/permissions.md#5-egress"
                )));
            }
            let missing: Vec<_> = pins.difference(&allowed).copied().collect();
            if !missing.is_empty() {
                return Err(Failure::refused(format!(
                    "Missing TCP/443 egress for {hostname}: {}. Use --allow-ip for each approved address.",
                    missing.join(", ")
                )));
            }
            return Ok(None);
        }
        if inspect::truthy(&metadata["slot_transaction"]) {
            return Err(Failure::refused(format!(
                "{name}: reconcile the blocked slot before changing egress"
            )));
        }
        let addresses = addresses
            .map(|address| {
                let parsed = address.parse::<Ipv4Addr>().map_err(|_| {
                    Failure::refused(format!("Invalid --allow-ip IPv4 address: {address}"))
                })?;
                if !network::external(parsed) {
                    return Err(Failure::refused(format!(
                        "--allow-ip expects a public unicast IPv4 address: {parsed}"
                    )));
                }
                Ok(address)
            })
            .collect::<Result<Vec<_>>>()?;
        let uplink = factory::uplink(host)?;
        for address in &addresses {
            let output = platform::run(
                &host.ip,
                &["-4", "route", "get", address],
                Duration::from_secs(5),
            )?;
            let route = String::from_utf8_lossy(&output.stdout);
            let tokens: Vec<_> = route.split_whitespace().collect();
            if !output.status.success()
                || !tokens.windows(2).any(|pair| pair[0] == "via")
                || !tokens.windows(2).any(|pair| pair == ["dev", &uplink])
            {
                return Err(Failure::refused(format!(
                    "{address}: expected a route through the uplink gateway on {uplink}"
                )));
            }
        }
        if info.uid() != 0 || info.mode() & 0o022 != 0 {
            return Err(Failure::refused(
                "Unsafe guest /etc/hosts ownership or permissions",
            ));
        }
        let mut lines = Vec::new();
        for line in original.lines() {
            let (record, comment) = line
                .split_once('#')
                .map_or((line, None), |(record, comment)| (record, Some(comment)));
            let words: Vec<_> = record.split_whitespace().collect();
            if !words.iter().skip(1).any(|word| aliases(word)) {
                lines.push(line.to_owned());
            } else {
                let remaining: Vec<_> = words
                    .iter()
                    .enumerate()
                    .filter(|(index, word)| *index == 0 || !aliases(word))
                    .map(|(_, word)| *word)
                    .collect();
                match (remaining.len() > 1, comment) {
                    (true, Some(comment)) => {
                        lines.push(format!("{} #{comment}", remaining.join("\t")))
                    }
                    (true, None) => lines.push(remaining.join("\t")),
                    (false, Some(comment)) => lines.push(format!("#{comment}")),
                    _ => (),
                }
            }
        }
        let additions = addresses.iter().filter(|address| !allowed.contains(**address)).map(|address|
            json!({"destination":address,"port":443,"type":"model-provider","reason":format!("Harness model API for {hostname}")}));
        let mut desired = metadata.clone();
        desired["egress"].as_array_mut().unwrap().extend(additions);
        lines.extend(
            addresses
                .iter()
                .map(|address| format!("{address}\t{hostname}")),
        );
        Ok(Some(Self {
            hosts,
            original,
            updated: lines.join("\n") + "\n",
            metadata: desired,
            owner: info.uid(),
            group: info.gid(),
            mode: info.mode() & 0o7777,
        }))
    }

    fn publish(
        self,
        host: &Host,
        name: &str,
        metadata_file: &Path,
        before: &Value,
        policy_file: &Path,
        previous: &Value,
    ) -> Result<()> {
        let host_change = self.original != self.updated;
        let egress_change = self.metadata != *before;
        let write_hosts = |text: &str| {
            publish_guest(
                &self.hosts,
                text.as_bytes(),
                self.owner,
                self.group,
                self.mode,
                true,
            )
        };
        let next = if egress_change {
            Some(new_policy(host, &self.metadata, name)?)
        } else {
            None
        };
        let result = (|| {
            if host_change {
                write_hosts(&self.updated)?;
            }
            if let Some(next) = &next {
                platform::write_json(metadata_file, &self.metadata)?;
                platform::write_json(policy_file, next)?;
            }
            Ok(())
        })();
        if egress_change {
            audit_result(
                "policy.egress_changed",
                name,
                &result,
                json!({"action":"approve_model_ips","old":before["egress"],"new":self.metadata["egress"]}),
            );
        }
        if result.is_err() {
            if egress_change {
                platform::write_json(metadata_file, before)?;
                platform::write_json(policy_file, previous)?;
            }
            if host_change {
                write_hosts(&self.original)?;
            }
        }
        result
    }
}

fn profile_entries(bytes: &[u8]) -> Result<Vec<Yaml>> {
    let bad_yaml = || Failure::refused("Unsupported Harness profile YAML, tags or duplicate keys");
    if !plain_yaml(bytes) {
        return Err(bad_yaml());
    }
    let raw: Yaml = yaml_serde::from_slice(bytes).map_err(|_| bad_yaml())?;
    let entries = match raw {
        Yaml::Null
            if bytes.split(|byte| *byte == b'\n').all(|line| {
                line.iter()
                    .find(|byte| !byte.is_ascii_whitespace())
                    .is_none_or(|byte| *byte == b'#')
            }) =>
        {
            Vec::new()
        }
        Yaml::Sequence(entries) => entries,
        _ => {
            return Err(Failure::refused(
                "Unsupported Harness web profile structure",
            ));
        }
    };
    let mut ids = HashSet::new();
    for row in &entries {
        let id = row
            .get("id")
            .and_then(Yaml::as_str)
            .ok_or_else(|| Failure::refused("Unsupported Harness web profile structure"))?;
        if !ids.insert(id) {
            return Err(Failure::refused("Duplicate Harness web profile entry IDs"));
        }
    }
    Ok(entries)
}

fn configure_profile(
    bytes: &[u8],
    provider: Provider,
    requested: &str,
    proxy_base_url: Option<&str>,
) -> Result<Vec<u8>> {
    let mut entries = profile_entries(bytes)?;
    for row in &entries {
        let id = row["id"].as_str().unwrap();
        if [provider.entry, "agent-default-model"].contains(&id)
            && row.get("disabled").is_some_and(yaml_truthy)
        {
            return Err(Failure::refused(format!(
                "Required Harness entry is disabled: {id}"
            )));
        }
    }

    let selected = entry(&mut entries, "agent-default-model");
    let selection = mapping(
        selected,
        "config",
        "Invalid default-model entry in the Harness web profile",
    )?;
    selection.insert(yaml_str("provider"), yaml_str(provider.route));
    selection.insert(yaml_str("model"), yaml_str(requested));

    let mut allowed = BTreeSet::from([provider.default.to_owned()]);
    if provider.name == OPENCODE.name {
        let pi = entry(&mut entries, provider.entry);
        let options = mapping(pi, "config", "Invalid llm-pi-ai config")?;
        let routes = mapping(options, "providers", "Invalid llm-pi-ai providers mapping")?;
        let route = mapping(routes, provider.name, "Invalid OpenCode Go provider config")?;
        let fixed = [
            ("baseURL", proxy_base_url.unwrap_or(OPENCODE_GO_BASE_URL)),
            ("api", "openai-completions"),
            ("apiKeyEnv", "OPENCODE_GO_API_KEY"),
        ];
        if route.contains_key("apiKey")
            || fixed.iter().any(|(key, value)| {
                route.get(*key).is_some_and(|existing| {
                    if existing.as_str() == Some(value) {
                        return false;
                    }
                    !(*key == "baseURL"
                        && proxy_base_url.is_some()
                        && existing.as_str().is_some_and(|url| {
                            url == OPENCODE_GO_BASE_URL || proxy_base_url_for_slot(url)
                        }))
                })
            })
        {
            return Err(Failure::refused(
                "OpenCode Go web profile does not use the supported endpoint and authentication",
            ));
        }
        for (key, value) in fixed {
            route.insert(yaml_str(key), yaml_str(value));
        }
        route
            .entry(yaml_str("displayName"))
            .or_insert_with(|| yaml_str("OpenCode Go"));
        let headers = mapping(route, "headers", "Invalid OpenCode Go headers")?;
        if !headers.keys().all(Yaml::is_string) {
            return Err(Failure::refused("Invalid OpenCode Go headers"));
        }
        if let Some(session) = headers.get("x-opencode-session") {
            if session.as_str().is_none_or(|value| value.trim().is_empty()) {
                return Err(Failure::refused("Invalid OpenCode Go session ID"));
            }
        } else {
            let epoch = policy::new_epoch()?;
            let session = format!(
                "{}-{}-4{}-a{}-{}",
                &epoch[..8],
                &epoch[8..12],
                &epoch[13..16],
                &epoch[17..20],
                &epoch[20..]
            );
            headers.insert(yaml_str("x-opencode-session"), yaml_str(&session));
        }
        let models = route
            .entry(yaml_str("models"))
            .or_insert_with(|| Yaml::Sequence(Vec::new()))
            .as_sequence_mut()
            .ok_or_else(|| Failure::refused("Invalid OpenCode Go model list"))?;
        let configured = model_ids(models, "Invalid OpenCode Go model list")?;
        if !configured.contains(provider.default) {
            models.push(Yaml::Mapping(Mapping::from_iter([
                (yaml_str("id"), yaml_str(provider.default)),
                (yaml_str("name"), yaml_str("DeepSeek V4.1 Flash")),
            ])));
        }
        allowed.extend(configured);
    } else {
        allowed.insert("deepseek-v4-pro".into());
        if let Some(config) = entries
            .iter()
            .find(|row| row.get("id").and_then(Yaml::as_str) == Some(provider.entry))
            .and_then(|row| row.get("config"))
        {
            let direct = config.as_mapping().ok_or_else(|| {
                Failure::refused("Unsupported override of the direct DeepSeek endpoint")
            })?;
            if ["baseURL", "baseUrl", "endpoint"]
                .iter()
                .any(|key| direct.contains_key(*key))
            {
                return Err(Failure::refused(
                    "Unsupported override of the direct DeepSeek endpoint",
                ));
            }
            if direct.contains_key("apiKey")
                || direct
                    .get("apiKeyEnv")
                    .is_some_and(|value| value.as_str() != Some("DEEPSEEK_API_KEY"))
            {
                return Err(Failure::refused(
                    "Direct DeepSeek must use DEEPSEEK_API_KEY from the Harness launcher",
                ));
            }
            if let Some(models) = direct.get("models") {
                let message = "Invalid direct DeepSeek model list";
                allowed = model_ids(
                    models
                        .as_sequence()
                        .ok_or_else(|| Failure::refused(message))?,
                    message,
                )?;
            }
        }
    }
    if !allowed.contains(requested) {
        return Err(Failure::refused(format!(
            "Unsupported model for {}: {requested}",
            provider.name
        )));
    }
    yaml_serde::to_string(&entries)
        .map(String::into_bytes)
        .map_err(|_| Failure::refused("Cannot safely serialize the Harness web profile"))
}

fn proxy_base_url_for_slot(url: &str) -> bool {
    let suffix = format!(":{}{}", proxy::managed::PORT, proxy::managed::PREFIX);
    url.strip_prefix("https://172.16.0.")
        .and_then(|value| value.strip_suffix(&suffix))
        .and_then(|octet| octet.parse::<u8>().ok())
        .is_some_and(|octet| octet % 4 == 1)
}

fn yaml_str(value: &str) -> Yaml {
    Yaml::String(value.to_owned())
}

fn yaml_truthy(value: &Yaml) -> bool {
    match value {
        Yaml::Null | Yaml::Bool(false) => false,
        Yaml::String(value) => !value.is_empty(),
        Yaml::Number(value) => value.as_f64() != Some(0.0),
        Yaml::Sequence(value) => !value.is_empty(),
        Yaml::Mapping(value) => !value.is_empty(),
        _ => true,
    }
}

fn entry<'a>(entries: &'a mut Vec<Yaml>, id: &str) -> &'a mut Mapping {
    let index = entries
        .iter()
        .position(|row| row.get("id").and_then(Yaml::as_str) == Some(id))
        .unwrap_or_else(|| {
            entries.push(Yaml::Mapping(Mapping::from_iter([(
                yaml_str("id"),
                yaml_str(id),
            )])));
            entries.len() - 1
        });
    entries[index].as_mapping_mut().unwrap()
}

fn mapping<'a>(root: &'a mut Mapping, key: &str, message: &str) -> Result<&'a mut Mapping> {
    root.entry(yaml_str(key))
        .or_insert_with(|| Yaml::Mapping(Mapping::new()))
        .as_mapping_mut()
        .ok_or_else(|| Failure::refused(message))
}

fn model_ids(entries: &[Yaml], error: &str) -> Result<BTreeSet<String>> {
    entries
        .iter()
        .map(|row| {
            row.get("id")
                .and_then(Yaml::as_str)
                .map(str::to_owned)
                .ok_or_else(|| Failure::refused(error))
        })
        .collect()
}

// The profile deserializer resolves aliases before returning its value. Inspect
// the scanner's token types first so anchors, aliases and explicit tags fail.
pub(crate) fn plain_yaml(bytes: &[u8]) -> bool {
    use libyaml_rs::{
        YAML_ALIAS_TOKEN, YAML_ANCHOR_TOKEN, YAML_STREAM_END_TOKEN, YAML_TAG_TOKEN,
        yaml_parser_delete, yaml_parser_initialize, yaml_parser_scan, yaml_parser_set_input_string,
        yaml_token_delete,
    };
    use std::mem::MaybeUninit;
    unsafe {
        let mut parser = MaybeUninit::uninit();
        if yaml_parser_initialize(parser.as_mut_ptr()).fail {
            return false;
        }
        let parser = parser.as_mut_ptr();
        yaml_parser_set_input_string(parser, bytes.as_ptr(), bytes.len() as u64);
        let accepted = loop {
            let mut token = MaybeUninit::uninit();
            if yaml_parser_scan(parser, token.as_mut_ptr()).fail {
                break false;
            }
            let kind = (*token.as_ptr()).type_;
            yaml_token_delete(token.as_mut_ptr());
            match kind {
                YAML_ALIAS_TOKEN | YAML_ANCHOR_TOKEN | YAML_TAG_TOKEN => break false,
                YAML_STREAM_END_TOKEN => break true,
                _ => (),
            }
        };
        yaml_parser_delete(parser);
        accepted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_changes_restore_a_guest_profile_and_credential() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let disk = tempfile::tempdir().unwrap();
        let root = disk.path();
        let home = root.join("home/user");
        fs::create_dir_all(&home).unwrap();
        change_owner(&File::open(&home).unwrap(), 1000, 1000).unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(
            root.join("etc/passwd"),
            "demo:x:1000:1000::/home/user:/bin/sh\n",
        )
        .unwrap();
        let packages = root.join("opt/harness/lib/node_modules/@deepseek-ai");
        fs::create_dir_all(packages.join("dsh")).unwrap();
        fs::create_dir_all(packages.join("dsh-llm-pi-ai")).unwrap();
        fs::write(
            packages.join("dsh/package.json"),
            br#"{"version":"0.2.2-rc.5"}"#,
        )
        .unwrap();
        fs::write(packages.join("dsh-llm-pi-ai/package.json"), b"{}").unwrap();
        let account = GuestAccount::read(root, "demo").unwrap();
        let path = home.join(".dsh/profiles/web/cordis.patch.yml");
        let key = home.join(".config/dsh/opencode-go-api-key");
        let ca = home.join(".config/dsh/model-proxy-ca.pem");
        let direct = configure_profile(b"", OPENCODE, OPENCODE.default, None).unwrap();
        account.write(&path, &direct, false).unwrap();
        account.write(&key, b"fixture-direct-key", false).unwrap();
        for gateway in ["172.16.0.1", "172.16.0.5"] {
            let token = proxy::managed::token("demo").unwrap();
            configure_proxy_guest(root, "demo", gateway, b"fixture-ca", &token, || Ok(())).unwrap();
            assert_ne!(fs::read(&path).unwrap(), direct);
            assert_eq!(fs::read(&key).unwrap(), token.as_bytes());
        }
        let current = fs::read(&path).unwrap();
        let mut rows = profile_entries(&current).unwrap();
        let navigation = entry(&mut rows, "navigation");
        navigation.insert(
            yaml_str("config"),
            yaml_serde::from_str("{mode: compact}").unwrap(),
        );
        let routes = entry(&mut rows, OPENCODE.entry);
        let config = mapping(routes, "config", "").unwrap();
        let providers = mapping(config, "providers", "").unwrap();
        providers.insert(
            yaml_str("other"),
            yaml_serde::from_str("{displayName: Other}").unwrap(),
        );
        account
            .write(
                &path,
                yaml_serde::to_string(&rows).unwrap().as_bytes(),
                true,
            )
            .unwrap();
        for _ in 0..2 {
            restore_direct_guest(root, "demo", || Ok(())).unwrap();
            let rows = profile_entries(&fs::read(&path).unwrap()).unwrap();
            let original = profile_entries(&direct).unwrap();
            assert_eq!(rows[0], original[0]);
            assert_eq!(
                rows[1]["config"]["providers"][OPENCODE.name],
                original[1]["config"]["providers"][OPENCODE.name]
            );
            assert_eq!(
                rows[1]["config"]["providers"]["other"]["displayName"].as_str(),
                Some("Other")
            );
            assert_eq!(rows[2]["config"]["mode"].as_str(), Some("compact"));
            assert_eq!(fs::read(&key).unwrap(), b"fixture-direct-key");
            assert!(!ca.exists());
        }
    }

    #[test]
    fn opens_proxy_profile_on_both_initial_assignment_and_slot_move() {
        let first = "https://172.16.0.1:18443/go/v1";
        let next = "https://172.16.0.253:18443/go/v1";
        let profile = configure_profile(b"", OPENCODE, OPENCODE.default, Some(first)).unwrap();
        let profile = configure_profile(&profile, OPENCODE, OPENCODE.default, Some(next)).unwrap();
        let data: Yaml = yaml_serde::from_slice(&profile).unwrap();
        assert_eq!(
            data[1]["config"]["providers"]["opencode-go"]["baseURL"].as_str(),
            Some(next)
        );
        assert!(configure_profile(&profile, OPENCODE, OPENCODE.default, None).is_err());
    }

    #[test]
    fn profile_preserves_existing_entries_and_refuses_unsafe_overrides() {
        let input = b"- id: navigation\n  config:\n    mode: regular\n";
        let result = configure_profile(input, OPENCODE, OPENCODE.default, None).unwrap();
        let data: Yaml = yaml_serde::from_slice(&result).unwrap();
        assert_eq!(data[0]["config"]["mode"].as_str(), Some("regular"));
        assert_eq!(data[1]["config"]["model"].as_str(), Some(OPENCODE.default));
        assert_eq!(
            data[2]["config"]["providers"]["opencode-go"]["headers"]["x-opencode-session"]
                .as_str()
                .unwrap()
                .len(),
            36
        );
        for bad in [
            "- &entry {id: test}\n- *entry\n",
            "- id: llm-deepseek\n  config: {baseURL: https://example.test}\n",
            "- id: duplicate\n- id: duplicate\n",
            "- id: agent-default-model\n  disabled: true\n",
        ] {
            assert!(
                configure_profile(bad.as_bytes(), DEEPSEEK, DEEPSEEK.default, None).is_err(),
                "{bad}"
            );
        }
    }
}
