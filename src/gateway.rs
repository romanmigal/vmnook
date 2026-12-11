use crate::{
    cli::{Failure, Result},
    identity,
    platform::{self, Host},
};
use clap::{Arg, ArgMatches, Command, value_parser};
use serde::de::{Error, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub mod portal;
pub mod server;
pub mod setup;

pub(crate) const GRANT_FIELDS: [&str; 2] = ["terminal_user", "approval_user"];

pub(crate) fn approval_user(config: &Map<String, Value>) -> Option<&str> {
    // Older Gateways used the terminal grant for both capabilities.
    config
        .get("approval_user")
        .or_else(|| config.get("terminal_user"))
        .and_then(Value::as_str)
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Defaults {
    terminal: bool,
    tool_approvals: bool,
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            terminal: true,
            tool_approvals: true,
        }
    }
}

impl Defaults {
    fn read(lifecycle: &Value) -> Result<Self> {
        lifecycle.get("gateway_defaults").map_or_else(
            || Ok(Self::default()),
            |value| {
                serde_json::from_value(value.clone())
                    .map_err(|error| Failure::refused(format!("Invalid gateway_defaults: {error}")))
            },
        )
    }
}

struct Object(Map<String, Value>);

impl<'de> Deserialize<'de> for Object {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = Object;

            fn expecting(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
                output.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut entries: A,
            ) -> std::result::Result<Object, A::Error> {
                let mut fields = Map::new();
                while let Some((key, value)) = entries.next_entry::<String, Value>()? {
                    if fields.insert(key.clone(), value).is_some() {
                        return Err(Error::custom(format!("duplicate key {key:?}")));
                    }
                }
                Ok(Object(fields))
            }
        }
        deserializer.deserialize_map(Fields)
    }
}

fn origin(raw: &str) -> Option<(String, u16)> {
    let authority = raw.strip_prefix("https://")?;
    if authority.is_empty()
        || authority
            .bytes()
            .any(|byte| !byte.is_ascii() || byte.is_ascii_whitespace() || b"/?#@\\".contains(&byte))
    {
        return None;
    }
    let parsed = reqwest::Url::parse(raw).ok()?;
    let port = parsed.port_or_known_default().filter(|port| *port != 0)?;
    Some((parsed.host_str()?.to_owned(), port))
}

fn regular(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok(file)
}

pub(crate) fn tls(certificate: File, key: File) -> Result<rustls::ServerConfig> {
    let certs =
        rustls_pemfile::certs(&mut BufReader::new(certificate)).collect::<io::Result<Vec<_>>>()?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(key))?
        .ok_or_else(|| Failure::failed("no private key"))?;
    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|error| Failure::failed(error.to_string()))
}

pub fn check_command() -> Command {
    Command::new("check-gateway-enrollment")
        .arg(
            Arg::new("config-dir")
                .long("config-dir")
                .default_value("/etc/harness-gateway")
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("lifecycle")
                .long("lifecycle")
                .default_value("/etc/vm-lifecycle.json")
                .value_parser(value_parser!(PathBuf)),
        )
}

pub fn check_dispatch(args: &ArgMatches) -> Result<u8> {
    let host = Host {
        config: args.get_one::<PathBuf>("lifecycle").unwrap().clone(),
        gateway: args.get_one::<PathBuf>("config-dir").unwrap().clone(),
        ..Host::default()
    };
    check(&host)
}

pub fn check(host: &Host) -> Result<u8> {
    let mut errors = Vec::new();
    let mut paths: Vec<_> = match fs::read_dir(&host.gateway) {
        Ok(entries) => entries
            .collect::<io::Result<Vec<_>>>()?
            .into_iter()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .collect(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            errors.push(format!(
                "config directory {} is missing",
                host.gateway.display()
            ));
            Vec::new()
        }
        Err(error) => return Err(error.into()),
    };
    if paths.is_empty() && errors.is_empty() {
        errors.push(format!(
            "config directory {} has no <vm>.json files",
            host.gateway.display()
        ));
    }
    paths.sort();
    let lifecycle = crate::inspect::config(host).unwrap_or_else(|error| {
        errors.push(format!("lifecycle: {}", error.message));
        Map::new()
    });
    if !host.config.exists() {
        errors.push(format!("lifecycle: missing {}", host.config.display()));
    } else if let Ok(config) = platform::read_json(&host.config)
        && let Err(error) = Defaults::read(&config)
    {
        errors.push(error.message);
    }
    let mut origins = BTreeMap::new();
    let mut ports = BTreeMap::new();
    let mut duplicates = Vec::new();
    let mut configured = BTreeSet::new();
    let mut grants = Vec::new();
    for path in paths {
        let name = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        configured.insert(name.clone());
        let Some(config) = load_config(&path, &name, &mut errors) else {
            continue;
        };
        for field in GRANT_FIELDS {
            if let Some(user) = config.get(field).and_then(Value::as_str) {
                grants.push((name.clone(), field, user.to_owned()));
            }
        }
        match lifecycle.get(&name) {
            None => errors.push(format!(
                "{name}.json: VM '{name}' is not in the lifecycle config"
            )),
            Some(options) if !crate::inspect::truthy(&options["ssh"]) => {
                errors.push(format!(
                    "{name}.json: VM '{name}' has no managed SSH access"
                ));
            }
            Some(_) => (),
        }
        if let Some((address, port)) = config
            .get("origin")
            .and_then(Value::as_str)
            .and_then(origin)
        {
            if let Some(first) = origins.get(&(address.clone(), port)) {
                duplicates.push(format!(
                    "duplicate origin {address}:{port} in {first}.json and {name}.json"
                ));
            } else {
                origins.insert((address, port), name.clone());
            }
            if let Some(first) = ports.get(&port) {
                duplicates.push(format!(
                    "duplicate gateway port {port} in {first}.json and {name}.json"
                ));
            } else {
                ports.insert(port, name);
            }
        }
    }
    errors.extend(duplicates);
    let users_path = host.gateway.join("users.yaml");
    let users = identity::read_users(&users_path);
    if let Some(users) = &users {
        for (vm, field, user) in grants {
            if !users
                .iter()
                .any(|(name, account)| *name == user && account.vms[0] == vm)
            {
                errors.push(format!(
                    "{vm}.json: {field} {user:?} is not assigned to {vm}"
                ));
            }
        }
        for (name, account) in users {
            let vm = &account.vms[0];
            if !configured.contains(vm) {
                errors.push(format!(
                    "users.yaml: {name} points to {vm}, which has no gateway config"
                ));
            }
        }
        if users.is_empty() {
            errors.push("users.yaml: must contain at least one user".into());
        }
    } else {
        errors.push(private_error(&users_path, "users.yaml").unwrap_or_else(|| {
            format!(
                "users.yaml: invalid JSON or identity record in {}",
                users_path.display()
            )
        }));
    }
    let key = host.gateway.join("session.key");
    if let Some(error) = private_error(&key, "session.key") {
        errors.push(error);
    } else if let Ok(file) = platform::open_owned(&key, 0o077, false) {
        let size = file.metadata()?.len();
        if size != 32 {
            errors.push(format!("session.key: expected 32 bytes, found {size}"));
        }
    } else {
        errors.push("session.key: file changed during validation".into());
    }
    if !errors.is_empty() {
        for error in errors {
            eprintln!("error: {error}");
        }
        return Ok(1);
    }
    println!(
        "gateway enrollment OK: {} VMs, {} users",
        configured.len(),
        users.unwrap().len()
    );
    Ok(0)
}

pub(crate) fn read_config(file: File) -> io::Result<Map<String, Value>> {
    let contents = platform::read_bounded(file, 64 << 10)?;
    let Object(config) = serde_json::from_slice(&contents)?;
    Ok(config)
}

fn load_config(path: &Path, name: &str, errors: &mut Vec<String>) -> Option<Map<String, Value>> {
    let config = match regular(path).and_then(read_config) {
        Ok(config) => config,
        Err(error) => {
            errors.push(format!(
                "{name}.json: cannot read {}: {error}",
                path.display()
            ));
            return None;
        }
    };
    for field in ["origin", "listen", "certificate", "key"] {
        if !config.contains_key(field) {
            errors.push(format!("{name}.json: missing {field}"));
        }
    }
    if let Some(value) = config.get("listen")
        && value.as_str().is_none_or(str::is_empty)
    {
        errors.push(format!("{name}.json: listen must be a non-empty string"));
    }
    if let Some(value) = config.get("origin")
        && value.as_str().and_then(origin).is_none()
    {
        errors.push(format!(
            "{name}.json: origin must be https://host[:port] without a path, query or fragment"
        ));
    }
    for field in GRANT_FIELDS {
        if let Some(value) = config.get(field)
            && !(value.as_str().is_some_and(identity::valid_name)
                || field == "approval_user" && value.is_null())
        {
            errors.push(format!("{name}.json: invalid {field}"));
        }
    }
    let mut open = |field: &str| {
        let value = config.get(field)?;
        let Some(path) = value
            .as_str()
            .filter(|value| !value.is_empty())
            .map(Path::new)
        else {
            errors.push(format!("{name}.json: {field} must be a non-empty path"));
            return None;
        };
        match regular(path) {
            Ok(file) => Some(file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                errors.push(format!(
                    "{name}.json: {field} {} does not exist",
                    path.display()
                ));
                None
            }
            Err(error) => {
                errors.push(format!(
                    "{name}.json: cannot read {field} {}: {error}",
                    path.display()
                ));
                None
            }
        }
    };
    if let (Some(cert), Some(key)) = (open("certificate"), open("key"))
        && let Err(error) = tls(cert, key)
    {
        errors.push(format!(
            "{name}.json: invalid certificate or key: {}",
            error.message
        ));
    }
    Some(config)
}

fn private_error(path: &Path, label: &str) -> Option<String> {
    match platform::open_owned(path, 0o077, false) {
        Ok(_) => None,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Some(format!("{label}: missing {}", path.display()))
        }
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => Some(format!(
            "{label}: {} must not be a symbolic link",
            path.display()
        )),
        Err(error) => Some(format!("{label}: {error}")),
    }
}
