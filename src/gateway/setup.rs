use super::{Defaults, origin};
use crate::{
    cli::{Failure, Result},
    identity::{self, User, accounts},
    lifecycle::web,
    platform::{self, Host},
    policy,
};
use clap::ArgMatches;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_name,
    },
    crypto::{verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Config {
    origin: String,
    listen: String,
    certificate: PathBuf,
    key: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    terminal_user: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_approval_user",
        skip_serializing_if = "Option::is_none"
    )]
    approval_user: Option<Option<String>>,
}

fn deserialize_approval_user<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize, Serialize)]
struct Pending {
    config: Config,
    user: String,
    record: User,
    before: Value,
    after: Value,
    had_config: bool,
    active: bool,
    enabled: bool,
}

pub fn dispatch(host: &Host, args: &ArgMatches) -> Result<u8> {
    let name = args.get_one::<String>("name").unwrap();
    let reuse = args.get_one::<String>("existing_user");
    let user = reuse.or_else(|| args.get_one::<String>("user")).unwrap();
    if !identity::valid_name(user) {
        return Err(Failure::refused("Invalid Gateway username"));
    }
    let certificate = args.get_one::<String>("certificate");
    let key = args.get_one::<String>("key");
    if certificate.is_some() != key.is_some() {
        return Err(Failure::refused("Specify both --certificate and --key"));
    }
    let (listen, endpoint) = binding(host, args)?;
    let explicit = certificate
        .zip(key)
        .map(|(cert, key)| (PathBuf::from(cert), PathBuf::from(key)));
    let options = Options {
        host,
        name,
        user,
        reuse: reuse.is_some(),
        listen,
        endpoint,
        explicit,
    };
    if !configure(&options, None)? {
        let password = identity::password_verifier()?;
        configure(&options, Some(password))?;
    }
    super::portal::start_if_enabled(host);
    Ok(0)
}

struct Options<'a> {
    host: &'a Host,
    name: &'a str,
    user: &'a str,
    reuse: bool,
    listen: String,
    endpoint: String,
    explicit: Option<(PathBuf, PathBuf)>,
}

fn read_optional(path: &Path) -> Result<Option<Value>> {
    match platform::open_owned(path, 0o077, false) {
        Ok(file) => Ok(Some(serde_json::from_slice(&platform::read_bounded(
            file,
            64 << 10,
        )?)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn configure(options: &Options, verifier: Option<String>) -> Result<bool> {
    let Options {
        host,
        name,
        user,
        reuse,
        listen,
        endpoint,
        explicit,
    } = options;
    let (_gate, metadata) = web::setup_guard(host, name)?;
    let _users = accounts::writer_lock(host)?;
    let path = host.gateway.join(format!("{name}.json"));
    let pending_path = path.with_extension("setup");
    let mut pending: Option<Pending> = read_optional(&pending_path)?
        .map(serde_json::from_value)
        .transpose()?;
    let old = read_optional(&path)?;
    let existing_config: Option<Config> = old.clone().map(serde_json::from_value).transpose()?;
    let (hostname, port) = origin(endpoint).unwrap();
    let endpoint = super::canonical_origin(&hostname, port);
    if port == super::portal::DEFAULT_PORT && old.is_none() && pending.is_none() {
        return Err(Failure::refused(format!(
            "Port {port} is reserved for the shared sign-in page; choose another Gateway port"
        )));
    }
    let mut pairs = BTreeSet::new();
    for entry in fs::read_dir(&host.gateway)? {
        let item = entry?.path();
        if item.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let value =
            read_optional(&item)?.ok_or_else(|| Failure::refused("Gateway config changed"))?;
        let config: Config = serde_json::from_value(value).map_err(|_| {
            Failure::refused(format!("Invalid Gateway config at {}", item.display()))
        })?;
        pairs.insert((config.certificate, config.key));
        let (other_host, other_port) = origin(&config.origin)
            .ok_or_else(|| Failure::refused("Invalid existing Gateway origin"))?;
        if item != path
            && other_port == port
            && (other_host == hostname
                || config.listen == *listen
                || matches!(config.listen.as_str(), "0.0.0.0" | "::"))
        {
            return Err(Failure::refused(format!(
                "Gateway origin or listener conflicts with {}",
                item.file_stem().unwrap_or_default().to_string_lossy()
            )));
        }
    }
    let (certificate, key) = if let Some(pair) = explicit {
        pair.clone()
    } else if let Some(config) = &existing_config {
        (config.certificate.clone(), config.key.clone())
    } else if pairs.len() == 1 {
        pairs.iter().next().unwrap().clone()
    } else if !pairs.is_empty() {
        return Err(Failure::refused(
            "Multiple Gateway certificates are configured; specify --certificate and --key",
        ));
    } else {
        (host.gateway.join("host.crt"), host.gateway.join("host.key"))
    };
    let previous_config = existing_config
        .as_ref()
        .or_else(|| pending.as_ref().map(|plan| &plan.config));
    let (terminal_user, approval_user) = match previous_config {
        Some(config) => (config.terminal_user.clone(), config.approval_user.clone()),
        None => {
            let defaults = Defaults::read(&platform::read_json(&host.config)?)?;
            (
                defaults.terminal.then(|| (*user).to_owned()),
                Some(defaults.tool_approvals.then(|| (*user).to_owned())),
            )
        }
    };
    let config = Config {
        // Keep an equivalent pre-existing spelling when retrying a saved plan.
        origin: previous_config
            .filter(|cfg| origin(&cfg.origin).is_some_and(|(h, p)| h == hostname && p == port))
            .map_or_else(|| endpoint.clone(), |cfg| cfg.origin.clone()),
        listen: listen.clone(),
        certificate,
        key,
        terminal_user,
        approval_user,
    };
    let data = serde_json::to_value(&config)?;
    if pending
        .as_ref()
        .is_some_and(|plan| plan.config != config || plan.user != *user)
    {
        return Err(Failure::refused(format!(
            "Gateway setup is pending for {name}; retry with the original options"
        )));
    }
    if old.as_ref().is_some_and(|old| *old != data) {
        return Err(Failure::refused(format!(
            "Conflicting Gateway config at {}",
            path.display()
        )));
    }
    let unit = format!("harness-gateway@{name}.service");
    let ctl = |args: &[&str]| platform::run(&host.systemctl, args, Duration::from_secs(30));
    let active = ctl(&["is-active", "--quiet", &unit])?.status.success();
    let enabled = ctl(&["is-enabled", "--quiet", &unit])?.status.success();
    let listen_ip: Ipv4Addr = listen.parse().expect("local IPv4 address");
    if !(active && old.is_some()) && TcpListener::bind((listen_ip, port)).is_err() {
        return Err(Failure::refused(format!(
            "Gateway listener {listen}:{port} is unavailable"
        )));
    }

    let issue_tls = old.is_none()
        && pairs.is_empty()
        && explicit.is_none()
        && !exists(&config.certificate)?
        && !exists(&config.key)?;
    if !issue_tls {
        read_certificate(host, &config, &hostname)?;
    }
    let mut users = accounts::accounts(host)?;
    accounts::check_dedicated_admin(&users, name, user)?;
    let existing = users
        .iter()
        .find(|(name, _)| name == user)
        .map(|(_, record)| record);
    let assigned = existing.is_some_and(|record| record.allows(name));
    if *reuse && existing.is_none() {
        return Err(Failure::refused(
            "Gateway account not found; use --user to create it",
        ));
    }
    if !*reuse && existing.is_some() && !assigned {
        return Err(Failure::refused(
            "Gateway username is bound to another VM; use --existing-user to share the account",
        ));
    }
    if !assigned
        && pending.is_none()
        && let Some(old) = old.as_ref().and_then(Value::as_object)
    {
        accounts::check_new_account_grants(old, name, user)?;
    }
    let policy_dir = accounts::policy_dir(host);
    let policy_file = policy_dir.join(format!("{name}.json"));
    let previous = policy::state_file(&policy_dir, name)?;
    let grants = || {
        users
            .iter()
            .filter(|(_, entry)| entry.allows(name))
            .map(|(name, _)| name.as_str())
    };
    if let Some(plan) = &pending {
        let baseline = policy::digest(
            &metadata,
            plan.before["key_epoch"].as_str().unwrap_or_default(),
            grants().filter(|entry| *entry != *user),
        );
        // A retry can see either side of the atomic account write. Never
        // overwrite changes to the password or grants on another VM.
        let mut prior = plan.record.clone();
        prior.remove(name);
        let shared = !prior.vms.is_empty();
        let expected = if assigned {
            Some(&plan.record)
        } else {
            shared.then_some(&prior)
        };
        if existing != expected
            || *reuse != shared
            || (previous != plan.before && previous != plan.after)
            || (previous == plan.after && !assigned)
            || !plan.record.valid()
            || !plan.record.allows(name)
            || baseline.as_deref() != plan.before["digest"].as_str()
            || policy::digest(
                &metadata,
                plan.after["key_epoch"].as_str().unwrap_or_default(),
                grants().filter(|entry| *entry != *user).chain([*user]),
            )
            .as_deref()
                != plan.after["digest"].as_str()
        {
            return Err(Failure::refused(format!(
                "Gateway setup state changed for {name}; inspect its grant and policy before retrying"
            )));
        }
    } else if policy::digest(&metadata, previous["key_epoch"].as_str().unwrap(), grants())
        .as_deref()
        != previous["digest"].as_str()
    {
        return Err(Failure::refused(format!(
            "{name}: policy mismatch; run sudo vmnook policy status {name}, stop the VM, then run sudo vmnook policy bump {name}"
        )));
    } else if !assigned {
        let record = if let Some(current) = existing {
            let mut record = current.clone();
            record.grant(name)?;
            record
        } else if let Some(password_hash) = verifier {
            User::new(name, password_hash)
        } else {
            return Ok(false);
        };
        let epoch = policy::new_epoch()?;
        let digest = policy::digest(&metadata, &epoch, grants().chain([*user]))
            .ok_or_else(|| Failure::refused("Unable to calculate Gateway policy"))?;
        pending = Some(Pending {
            config: config.clone(),
            user: (*user).to_owned(),
            record,
            before: previous.clone(),
            after: json!({"schema":1,"key_epoch":epoch,"digest":digest}),
            had_config: old.is_some(),
            active,
            enabled,
        });
    }

    let expected = format!(
        "/usr/local/bin/vmnook host harness-gateway {name} --config {} --lifecycle {}",
        path.display(),
        host.config.display()
    );
    let show = ctl(&["show", "--property=ExecStart", &unit])?;
    if !show.status.success()
        || !crate::enrollment::matches_exec_start(&String::from_utf8_lossy(&show.stdout), &expected)
    {
        return Err(Failure::refused(
            "Gateway service does not use this release; run sudo vmnook host install-vmnook-entry",
        ));
    }
    if issue_tls {
        generate_certificate(host, &config, &hostname)?;
    }
    let leaf = read_certificate(host, &config, &hostname)?;
    let session = host.gateway.join("session.key");
    if !exists(&session)? {
        if !pairs.is_empty() {
            return Err(Failure::refused(
                "Gateway session key is missing; recover the original session.key",
            ));
        }
        let mut bytes = [0; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| Failure::failed("Unable to generate Gateway session key"))?;
        let mut file = tempfile::NamedTempFile::new_in(&host.gateway)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist_noclobber(&session)
            .map_err(|error| error.error)?;
        File::open(&host.gateway)?.sync_all()?;
    }
    let key = platform::open_owned(&session, 0o077, true)?;
    if key.metadata()?.len() != 32 {
        return Err(Failure::refused("Invalid Gateway session key"));
    }
    if let Some(plan) = &pending
        && !exists(&pending_path)?
    {
        platform::create_private_json(&pending_path, &serde_json::to_value(plan)?)?;
    }
    let result = (|| {
        if old.is_none() {
            platform::create_private_json(&path, &data)?;
        }
        if let Some(plan) = &pending {
            if !assigned {
                accounts::upsert(&mut users, user, plan.record.clone());
                accounts::replace(host, &users)?;
            }
            if previous != plan.after {
                platform::write_json(&policy_file, &plan.after)?;
            }
            if policy::state_file(&policy_dir, name)? != plan.after
                || policy::current_digest(
                    host,
                    &host.vms.join(name),
                    name,
                    plan.after["key_epoch"].as_str().unwrap(),
                )? != plan.after["digest"]
            {
                return Err(Failure::failed(
                    "Gateway grant changed during policy update",
                ));
            }
        }
        let output = ctl(&["enable", "--now", &unit])?;
        if !output.status.success() {
            return Err(Failure::failed(format!(
                "systemctl enable --now {unit} failed"
            )));
        }
        verify_endpoint(
            &endpoint,
            &hostname,
            SocketAddr::from((listen_ip, port)),
            leaf,
        )?;
        remove(&pending_path)?;
        File::open(&host.gateway)?.sync_all()?;
        Ok(())
    })();
    if pending.is_some() {
        accounts::event(name, "grant", user, &result, None, None);
    }
    if let Err(error) = result {
        let (active, enabled, had_config) = pending
            .as_ref()
            .map(|plan| (plan.active, plan.enabled, plan.had_config))
            .unwrap_or((active, enabled, old.is_some()));
        let mut restored = true;
        for (command, preserve) in [("stop", active), ("disable", enabled)] {
            if !preserve {
                restored &= ctl(&[command, &unit]).is_ok_and(|value| value.status.success());
            }
        }
        let restore = (|| -> Result<()> {
            if let Some(plan) = &pending {
                platform::write_json(&policy_file, &plan.before)?;
                let mut prior = plan.record.clone();
                prior.remove(name);
                if prior.vms.is_empty() {
                    users.retain(|(entry, _)| entry != user);
                } else {
                    accounts::upsert(&mut users, user, prior);
                }
                accounts::replace(host, &users)?;
            }
            if !had_config {
                remove(&path)?;
            }
            remove(&pending_path)?;
            File::open(&host.gateway)?.sync_all()?;
            Ok(())
        })();
        if restore.is_err() {
            let _ = ctl(&["stop", &unit]);
            let _ = ctl(&["disable", &unit]);
            return Err(Failure::failed(format!(
                "Gateway setup rollback failed for {name}; inspect its config, grant and policy before retrying"
            )));
        }
        if !restored {
            return Err(Failure::failed(format!(
                "Gateway files restored for {name}; inspect the systemd unit before retrying"
            )));
        }
        return Err(error);
    }
    println!(
        "Gateway URL: {endpoint}\nTLS certificate: {}",
        config.certificate.display()
    );
    Ok(true)
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn binding(host: &Host, args: &ArgMatches) -> Result<(String, String)> {
    let ip = |args: &[&str]| -> Result<Value> {
        let output = platform::run(&host.ip, args, Duration::from_secs(30))?;
        if !output.status.success() {
            return Err(Failure::failed(format!("ip {} failed", args.join(" "))));
        }
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    let interface_data = ip(&["-j", "-4", "address", "show"])?;
    let interfaces: BTreeMap<_, BTreeSet<_>> = interface_data
        .as_array()
        .ok_or_else(|| Failure::failed("Invalid ip address output"))?
        .iter()
        .filter_map(|row| {
            Some((
                row["ifname"].as_str()?,
                row["addr_info"]
                    .as_array()?
                    .iter()
                    .filter(|row| row["scope"] == "global")
                    .filter_map(|row| {
                        row["local"]
                            .as_str()
                            .filter(|ip| ip.parse::<Ipv4Addr>().is_ok())
                    })
                    .collect(),
            ))
        })
        .collect();
    let mut listen = args.get_one::<String>("listen").map(String::as_str);
    let endpoint = args.get_one::<String>("origin").map(String::as_str);
    let hostname;
    if let Some(endpoint) = endpoint {
        if endpoint
            .chars()
            .any(|c| c.is_whitespace() || c == '?' || c == '#')
        {
            return Err(Failure::refused(
                "The HTTPS origin cannot contain whitespace, a query or a fragment",
            ));
        }
        let Some((host, _)) = origin(endpoint).filter(|_| {
            endpoint
                .rsplit_once(':')
                .is_some_and(|(_, port)| port.parse::<u16>().is_ok())
        }) else {
            return Err(Failure::refused(
                "Use an HTTPS origin with an explicit port and no credentials, path, query or fragment",
            ));
        };
        hostname = host;
        if hostname.parse::<Ipv4Addr>().is_ok() {
            if listen.is_some_and(|address| address != hostname) {
                return Err(Failure::refused(
                    "The HTTPS origin IP must match the local IPv4 listen address",
                ));
            }
            listen = Some(&hostname);
        } else if hostname.contains(':') {
            return Err(Failure::refused(
                "The HTTPS origin IP must match the local IPv4 listen address",
            ));
        } else if listen.is_none() {
            return Err(Failure::refused(
                "Specify --listen IP when the HTTPS origin uses a DNS name",
            ));
        }
    }
    let all: BTreeSet<&str> = interfaces.values().flatten().copied().collect();
    let listen = if let Some(listen) = listen {
        if !all.contains(listen) {
            return Err(Failure::refused(
                "The listen address must be a local IPv4 address with global scope",
            ));
        }
        listen.to_owned()
    } else {
        let routes = ip(&["-j", "-4", "route", "show", "default"])?;
        let excluded = [
            "lo",
            "tap",
            "veth",
            "docker",
            "br",
            "vmbr",
            "wg",
            "tun",
            "tailscale",
            "virbr",
        ];
        let local: BTreeSet<_> = routes
            .as_array()
            .ok_or_else(|| Failure::failed("Invalid ip route output"))?
            .iter()
            .filter_map(|route| route["dev"].as_str())
            .filter(|name| !excluded.iter().any(|prefix| name.starts_with(prefix)))
            .filter_map(|name| interfaces.get(name))
            .flatten()
            .copied()
            .collect();
        if local.len() != 1 {
            let candidates: Vec<_> = if local.is_empty() { all } else { local }
                .into_iter()
                .collect();
            let list = if candidates.is_empty() {
                "none".into()
            } else {
                candidates.join(", ")
            };
            return Err(Failure::refused(format!(
                "Specify --listen IP. Local IPv4 addresses: {list}"
            )));
        }
        local.into_iter().next().unwrap().into()
    };
    let endpoint = match endpoint {
        Some(endpoint) => endpoint.to_owned(),
        None => {
            let port = args
                .get_one::<String>("port")
                .unwrap()
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| Failure::refused("Invalid HTTPS origin or port"))?;
            format!("https://{listen}:{port}")
        }
    };
    Ok((listen, endpoint))
}

fn read_certificate(
    host: &Host,
    config: &Config,
    hostname: &str,
) -> Result<CertificateDer<'static>> {
    let open = |path: &Path, mode| -> Result<File> {
        if !path.is_absolute()
            || !path.starts_with(&host.gateway)
            || path.canonicalize().ok().as_deref() != Some(path)
        {
            return Err(Failure::refused(format!(
                "Unsafe TLS path: {}",
                path.display()
            )));
        }
        for directory in path.ancestors().skip(1) {
            let info = directory.symlink_metadata()?;
            if !info.is_dir() || info.uid() != 0 || info.mode() & 0o022 != 0 {
                return Err(Failure::refused(format!(
                    "Unsafe TLS directory: {}",
                    directory.display()
                )));
            }
            if directory == host.gateway {
                break;
            }
        }
        let file = platform::open_owned(path, 0o022, mode == 0o600)?;
        if file.metadata()?.mode() & 0o7777 != mode {
            return Err(Failure::refused(format!(
                "Unsafe TLS file or mode: {}",
                path.display()
            )));
        }
        Ok(file)
    };
    let certs = gateway_certificates(open(&config.certificate, 0o644)?, hostname)?;
    let leaf = certs[0].clone();
    super::tls_from_chain(certs, open(&config.key, 0o600)?)?;
    Ok(leaf)
}

pub(super) fn gateway_certificates(
    file: File,
    hostname: &str,
) -> Result<Vec<CertificateDer<'static>>> {
    let certs = super::certificates(file)?;
    let leaf = &certs[0];
    let parsed = ParsedCertificate::try_from(leaf)
        .map_err(|_| Failure::refused("Invalid Gateway certificate"))?;
    let subject = ServerName::try_from(hostname)
        .map_err(|_| Failure::refused("Invalid DNS name in HTTPS origin"))?;
    verify_server_name(&parsed, &subject).map_err(|_| {
        Failure::refused(
            "Gateway certificate SAN does not cover the origin; provide --certificate and --key",
        )
    })?;
    let (_, certificate) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|_| Failure::refused("Invalid Gateway certificate"))?;
    if !certificate.validity().is_valid() {
        return Err(Failure::refused(
            "Gateway certificate is outside its validity period",
        ));
    }
    Ok(certs)
}

fn generate_certificate(host: &Host, config: &Config, hostname: &str) -> Result<()> {
    let san = if hostname.parse::<Ipv4Addr>().is_ok() {
        format!("subjectAltName=IP:{hostname}")
    } else {
        if !hostname.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        }) {
            return Err(Failure::refused("Invalid DNS name in HTTPS origin"));
        }
        format!("subjectAltName=DNS:{hostname}")
    };
    let temp = tempfile::Builder::new()
        .prefix(".tls-")
        .tempdir_in(&host.gateway)?;
    let certificate = temp.path().join("certificate");
    let key = temp.path().join("key");
    let result = platform::run(
        Path::new("/usr/bin/openssl"),
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "365",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            certificate.to_str().unwrap(),
            "-subj",
            "/CN=VMNook Gateway",
            "-addext",
            &san,
            "-addext",
            "extendedKeyUsage=serverAuth",
        ],
        Duration::from_secs(30),
    )?;
    if !result.status.success() {
        return Err(Failure::failed(
            "OpenSSL could not issue the Gateway certificate",
        ));
    }
    for (path, mode) in [(&certificate, 0o644), (&key, 0o600)] {
        let file = platform::open_owned(path, 0o022, false)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
    }
    read_certificate(
        host,
        &Config {
            certificate: certificate.clone(),
            key: key.clone(),
            ..config.clone()
        },
        hostname,
    )?;
    fs::hard_link(key, &config.key)?;
    if let Err(error) = fs::hard_link(certificate, &config.certificate) {
        remove(&config.key)?;
        return Err(error.into());
    }
    File::open(&host.gateway)?.sync_all()?;
    Ok(())
}

#[derive(Debug)]
struct Pin {
    leaf: CertificateDer<'static>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}
impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if *leaf == self.leaf {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signing: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, signing, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signing: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, signing, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn verify_endpoint(
    endpoint: &str,
    host: &str,
    socket: SocketAddr,
    leaf: CertificateDer<'static>,
) -> Result<()> {
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .resolve(host, socket)
        .timeout(Duration::from_secs(1))
        .redirect(reqwest::redirect::Policy::none())
        .use_preconfigured_tls(pinned_tls(leaf))
        .build()
        .map_err(|_| Failure::failed("Unable to create Gateway verification client"))?;
    for _ in 0..20 {
        if client
            .get(format!("{endpoint}/login"))
            .header(
                reqwest::header::HOST,
                endpoint.strip_prefix("https://").unwrap(),
            )
            .send()
            .is_ok_and(|response| response.status() == 200)
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(Failure::failed(
        "Gateway HTTPS sign-in page did not become ready",
    ))
}

pub(super) fn pinned_tls(leaf: CertificateDer<'static>) -> rustls::ClientConfig {
    rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pin {
            leaf,
            algorithms: algorithms(),
        }))
        .with_no_client_auth()
}

#[allow(deprecated)]
fn algorithms() -> rustls::crypto::WebPkiSupportedAlgorithms {
    rustls::crypto::ring::default_provider().signature_verification_algorithms
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_defaults_are_independent() {
        for (settings, terminal, tool_approvals) in [
            (json!({}), true, true),
            (json!({"gateway_defaults":{"terminal":false}}), false, true),
            (
                json!({"gateway_defaults":{"tool_approvals":false}}),
                true,
                false,
            ),
            (
                json!({"gateway_defaults":{"terminal":false,"tool_approvals":false}}),
                false,
                false,
            ),
        ] {
            let defaults = Defaults::read(&settings).unwrap();
            assert_eq!(
                (defaults.terminal, defaults.tool_approvals),
                (terminal, tool_approvals)
            );
        }
        assert!(Defaults::read(&json!({"gateway_defaults":{"terminal":"false"}})).is_err());
    }

    #[test]
    fn gateway_preserves_approval_grants_and_legacy_configs() {
        let legacy = json!({
            "origin":"https://localhost:8443", "listen":"127.0.0.1",
            "certificate":"/etc/harness-gateway/host.crt", "key":"/etc/harness-gateway/host.key",
            "terminal_user":"member",
        });
        for (field, expected) in [
            (None, Some("member")),
            (Some(Value::Null), None),
            (Some(json!("owner")), Some("owner")),
        ] {
            let mut original = legacy.clone();
            if let Some(field) = field {
                original["approval_user"] = field;
            }
            let config: Config = serde_json::from_value(original.clone()).unwrap();
            let encoded = serde_json::to_value(config).unwrap();
            assert_eq!(encoded, original);
            assert_eq!(
                super::super::approval_user(encoded.as_object().unwrap()),
                expected
            );
        }
    }
}
