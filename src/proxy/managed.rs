use crate::{
    cli::{Failure, Result},
    identity::{hex, lower_hex, sha256},
    inspect::vm_name,
    network,
    platform::{self, Host},
};
use clap::{Arg, ArgMatches, Command};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

const STATE: &str = "vmnook-model-proxy-managed";
pub(crate) const PORT: u16 = 18443;
pub(crate) const PREFIX: &str = "/go/v1";
pub(crate) const ENABLED: &str = "managed_model_proxy";
pub(crate) const TOKEN_HASH: &str = "model_proxy_token_sha256";
pub(crate) const CLIENT_MODEL: &str = "deepseek-v4.1-flash";
const PROVIDERS: [&str; 2] = ["opencode-go", "deepseek"];

pub(crate) fn command() -> Command {
    let provider = || Arg::new("provider").value_parser(PROVIDERS);
    Command::new("proxy")
        .about("Manage the host model proxy and VM connections")
        .subcommand_required(true)
        .subcommand(
            Command::new("enable")
                .about("Enable the host proxy")
                .arg(provider().long("provider")),
        )
        .subcommand(
            Command::new("protect")
                .about("Require DLP for this host and install a checked policy")
                .arg(
                    Arg::new("check")
                        .long("check")
                        .action(clap::ArgAction::SetTrue)
                        .help("Check the policy and VM prerequisites without applying it"),
                )
                .arg(
                    Arg::new("policy")
                        .long("policy")
                        .required(true)
                        .value_parser(clap::value_parser!(PathBuf)),
                ),
        )
        .subcommand(Command::new("disable").about("Stop the host proxy and disable it at boot"))
        .subcommand(
            Command::new("provider")
                .about("Change the default upstream provider")
                .arg(provider().required(true)),
        )
        .subcommand(
            Command::new("attach")
                .about("Connect an existing VM to the proxy")
                .arg(Arg::new("name").required(true)),
        )
        .subcommand(
            Command::new("detach")
                .about("Restore a VM's previous model settings")
                .arg(Arg::new("name").required(true)),
        )
}

pub(crate) fn dispatch(host: &Host, args: &ArgMatches) -> Result<u8> {
    let (action, args) = args.subcommand().expect("proxy action");
    match action {
        "enable" => {
            super::install::enable(host, args.get_one::<String>("provider").map(String::as_str))
        }
        "disable" => disable(host),
        "protect" => super::dlp::host::protect(
            host,
            args.get_one::<PathBuf>("policy").unwrap(),
            args.get_flag("check"),
        ),
        "provider" => switch_provider(host, args.get_one::<String>("provider").unwrap()),
        "attach" | "detach" => crate::lifecycle::change_model_proxy(
            host,
            args.get_one::<String>("name").unwrap(),
            action == "attach",
        ),
        _ => unreachable!("parser validates action"),
    }
}

fn directory(host: &Host) -> PathBuf {
    host.config.with_file_name(STATE)
}

pub(super) fn config(host: &Host) -> PathBuf {
    directory(host).join("config.json")
}

pub(crate) fn policy_config(host: &Host) -> Result<PathBuf> {
    Ok(if unit_config(host)? == Some(true) {
        config(host)
    } else {
        host.config.with_file_name("vmnook-model-proxy.json")
    })
}

pub(super) fn unit_config(host: &Host) -> Result<Option<bool>> {
    let path = host.units.join(super::install::PROXY);
    match platform::open_owned(&path, 0o022, true) {
        Ok(file) => {
            let body = platform::read_bounded(file, 64 << 10)?;
            let expected = format!("ConditionPathExists={}", config(host).display());
            Ok(Some(
                body.split(|byte| *byte == b'\n')
                    .any(|line| line == expected.as_bytes()),
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(platform::path_error(error, &path)),
    }
}

pub(crate) fn active(host: &Host) -> Result<bool> {
    if unit_config(host)? != Some(true) {
        return Ok(false);
    }
    if super::dlp::host::required(host)? {
        let path = host.units.join(super::install::PROXY);
        let unit = platform::read_bounded(platform::open_owned(&path, 0o022, true)?, 64 << 10)?;
        if !unit
            .split(|b| *b == b'\n')
            .any(|line| line.starts_with(b"ExecStart=") && line.ends_with(b" --require-dlp"))
        {
            return Ok(false);
        }
    }
    let output = platform::run(
        &host.systemctl,
        &["is-active", super::install::PROXY],
        Duration::from_secs(5),
    )?;
    Ok(output.status.success() && output.stdout.trim_ascii() == b"active")
}

pub(crate) fn require_dynamic_guest(host: &Host, name: &str) -> Result<()> {
    let path = config(host);
    let file = platform::open_owned(&path, 0o077, true)?;
    let data: Value = serde_json::from_slice(&platform::read_bounded(file, 4 << 20)?)?;
    if data["managed_vms"].as_str().map(Path::new) != Some(host.vms.as_path()) {
        return Err(Failure::refused(
            "Unexpected managed model proxy configuration",
        ));
    }
    if data["vms"].get(name).is_some() {
        return Err(Failure::refused(format!(
            "{name}: remove its manual proxy registration before attaching it automatically"
        )));
    }
    Ok(())
}

pub(crate) fn egress(gateway: &Value) -> Value {
    json!({"type":"model-proxy","destination":gateway,"port":PORT,
           "reason":"Managed Harness model proxy"})
}

pub(super) fn prepare(host: &Host, provider: Option<&str>) -> Result<PathBuf> {
    if unit_config(host)? == Some(false) {
        return Err(Failure::refused(
            "The manual model proxy is installed. Remove its units before enabling automatic setup",
        ));
    }
    let dir = directory(host);
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    if !dir
        .symlink_metadata()
        .is_ok_and(|info| info.is_dir() && info.uid() == 0 && info.mode() & 0o7777 == 0o700)
    {
        return Err(Failure::refused("Unsafe managed model proxy directory"));
    }
    let path = config(host);
    match platform::open_owned(&path, 0o077, true) {
        Ok(file) => {
            let data: Value = serde_json::from_slice(&platform::read_bounded(file, 4 << 20)?)?;
            if data["managed_vms"].as_str().map(Path::new) != Some(host.vms.as_path()) {
                return Err(Failure::refused(
                    "Unexpected managed model proxy configuration",
                ));
            }
            if provider
                .is_some_and(|provider| endpoint(provider).0 != data["routes"]["go"]["upstream"])
            {
                return Err(Failure::refused(
                    "A provider is already configured. Change it with vmnook model proxy provider",
                ));
            }
            return Ok(path);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(platform::path_error(error, &path)),
    }
    let route = provider_route(provider.unwrap_or(PROVIDERS[0]))?;
    generate_tls(&dir)?;
    let data = json!({
        "listen": format!("0.0.0.0:{PORT}"),
        "tls": {"cert":dir.join("server.pem"), "key":dir.join("server.key")},
        "log": "/var/log/vmnook-model-proxy/requests.jsonl",
        "vms": {},
        "managed_vms": host.vms,
        "routes": {"go": route}
    });
    super::check(&data).map_err(Failure::refused)?;
    platform::create_private_json(&path, &data)?;
    Ok(path)
}

pub(super) fn endpoint(provider: &str) -> (String, &'static str) {
    match provider {
        "deepseek" => (
            "https://api.deepseek.com/chat/completions".to_owned(),
            "deepseek-flash",
        ),
        "opencode-go" => (
            format!("{}/chat/completions", crate::model::OPENCODE_GO_BASE_URL),
            CLIENT_MODEL,
        ),
        _ => unreachable!("parser validates provider"),
    }
}

fn provider_route(provider: &str) -> Result<Value> {
    let (upstream, model) = endpoint(provider);
    let key = platform::password(&format!("{provider} API key: ")).map_err(|_| {
        Failure::refused("Use an interactive terminal to enter the provider API key")
    })?;
    if key.is_empty() || key.len() > 8192 || !key.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(Failure::refused(
            "Expected a nonempty API key without whitespace or control characters",
        ));
    }
    let mut forward = vec!["Content-Type", "Accept"];
    if provider == "opencode-go" {
        forward.push("x-opencode-session");
    }
    Ok(json!({
        "path":format!("{PREFIX}/chat/completions"), "upstream":upstream, "auth":"bearer",
        "managed_default_model":model, "headers":{"Authorization":format!("Bearer {key}")},
        "forward":forward
    }))
}

fn switch_provider(host: &Host, provider: &str) -> Result<u8> {
    let _lock = super::install::lock(host)?;
    if super::dlp::host::required(host)? {
        return Err(Failure::refused(
            "Provider is pinned by the host DLP policy",
        ));
    }
    let path = config(host);
    let file = platform::open_owned(&path, 0o077, true)
        .map_err(|error| platform::path_error(error, &path))?;
    let previous: Value = serde_json::from_slice(&platform::read_bounded(file, 4 << 20)?)?;
    super::check(&previous).map_err(Failure::refused)?;
    let (upstream, new_model) = endpoint(provider);
    if upstream != previous["routes"]["go"]["upstream"]
        && previous["vms"].as_object().unwrap().values().any(|vm| {
            vm["headers"]
                .as_object()
                .is_some_and(|headers| !headers.is_empty())
        })
    {
        return Err(Failure::refused(
            "Remove per-VM upstream header overrides before switching the managed provider",
        ));
    }
    let mut next = previous.clone();
    let old_model = previous["routes"]["go"]["managed_default_model"]
        .as_str()
        .unwrap_or(CLIENT_MODEL);
    if !next["budget"].is_null() && next["budget"]["prices"][new_model].is_null() {
        return Err(Failure::refused(format!(
            "Add a budget price for {new_model} before changing provider"
        )));
    }
    if old_model != new_model
        && let Some(policy) = next["models"].as_object_mut()
    {
        let allow = policy["allow"].as_object().unwrap();
        let access_preserved = allow
            .get(new_model)
            .and_then(Value::as_array)
            .is_some_and(|new| {
                new.iter().any(|name| name == "*")
                    || allow
                        .get(old_model)
                        .and_then(Value::as_array)
                        .is_some_and(|old| old.iter().all(|name| new.contains(name)))
            });
        if !access_preserved {
            return Err(Failure::refused(format!(
                "Set models.allow.{new_model} to explicitly cover the VMs allowed for {old_model} before changing provider"
            )));
        }
        if policy["default"] == old_model {
            policy.insert("default".into(), json!(new_model));
        }
    }
    next["routes"]["go"] = provider_route(provider)?;
    super::check(&next).map_err(Failure::refused)?;
    let active = active(host)?;
    platform::write_json(&path, &next)?;
    if active {
        let restart = || -> Result<()> {
            control(host, &["restart", super::install::PROXY])?;
            if !self::active(host)? {
                return Err(Failure::failed(
                    "The proxy did not start with the selected provider",
                ));
            }
            Ok(())
        };
        if let Err(error) = restart() {
            platform::write_json(&path, &previous)?;
            restart()?;
            return Err(error);
        }
    }
    println!("Model proxy provider: {provider} ({new_model})");
    Ok(0)
}

fn control(host: &Host, args: &[&str]) -> Result<()> {
    let result = platform::run(&host.systemctl, args, Duration::from_secs(30))?;
    if !result.status.success() {
        return Err(Failure::failed(format!(
            "systemctl {} failed",
            args.join(" ")
        )));
    }
    Ok(())
}

fn disable(host: &Host) -> Result<u8> {
    let _lock = super::install::lock(host)?;
    match unit_config(host)? {
        Some(true) => control(
            host,
            &[
                "disable",
                "--now",
                super::install::PROXY,
                super::install::FIREWALL,
            ],
        )?,
        Some(false) => {
            return Err(Failure::refused(
                "This proxy was installed manually; use systemctl to disable it",
            ));
        }
        None => (),
    }
    println!("Model proxy disabled");
    Ok(0)
}

fn generate_tls(dir: &Path) -> Result<()> {
    let temp = tempfile::tempdir_in(dir)?;
    let openssl = |args: &[&str]| -> Result<()> {
        let output = std::process::Command::new("/usr/bin/openssl")
            .current_dir(temp.path())
            .args(args)
            .output()?;
        if !output.status.success() {
            return Err(Failure::failed(
                "OpenSSL could not issue the model proxy certificate",
            ));
        }
        Ok(())
    };
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-noenc",
        "-days",
        "3650",
        "-subj",
        "/CN=VMNook Model Proxy CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
    ])?;
    // Slot addresses are fixed. A single certificate also covers future assignments.
    let gateways = (0..64)
        .map(|slot| {
            format!(
                "IP:{}",
                network::addresses(slot).unwrap()["gateway"]
                    .as_str()
                    .unwrap()
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let san = format!("subjectAltName={gateways}");
    openssl(&[
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-noenc",
        "-subj",
        "/CN=VMNook Model Proxy",
        "-addext",
        &san,
        "-keyout",
        "server.key",
        "-out",
        "server.csr",
    ])?;
    openssl(&[
        "x509",
        "-req",
        "-in",
        "server.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-days",
        "3650",
        "-copy_extensions",
        "copy",
        "-out",
        "server.pem",
    ])?;
    for file in ["ca.pem", "ca.key", "server.pem", "server.key"] {
        platform::write_atomic(&dir.join(file), &fs::read(temp.path().join(file))?, 0o600)?;
    }
    Ok(())
}

pub(crate) fn ca(host: &Host) -> Result<Vec<u8>> {
    Ok(platform::read_bounded(
        platform::open_owned(&directory(host).join("ca.pem"), 0o077, true)?,
        64 << 10,
    )?)
}

pub(crate) fn token(name: &str) -> Result<String> {
    let mut random = [0; 32];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| Failure::failed("Could not generate the VM proxy token"))?;
    Ok(format!("{name}.{}", hex(&random)))
}

#[allow(deprecated)]
pub(super) fn authenticate(
    vms: &Path,
    token: &str,
    protected: bool,
) -> Option<(String, IpAddr, Option<String>)> {
    let (name, value) = token.split_once('.')?;
    if !vm_name(name) || !lower_hex(value, 64) {
        return None;
    }
    let root = vms.join(name);
    for dir in [vms, root.as_path()] {
        let info = dir.symlink_metadata().ok()?;
        if !info.is_dir() || info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o022 != 0 {
            return None;
        }
    }
    let file = platform::open_owned(&root.join("vm.json"), 0o022, true).ok()?;
    let data: Value =
        serde_json::from_slice(&platform::read_bounded(file, 128 << 10).ok()?).ok()?;
    if data["name"] != name
        || data[ENABLED] != true
        || !matches!(data["class"].as_str(), Some("member" | "test" | "service"))
        || (data["class"] == "service" && !protected)
        || protected && !super::dlp::host::live_registration(&data)
        || data
            .get("assignment_generation")
            .is_some_and(|generation| generation.as_str().is_none_or(str::is_empty))
        || crate::inspect::truthy(&data["slot_transaction"])
    {
        return None;
    }
    let addresses = network::addresses(u8::try_from(data["slot"].as_u64()?).ok()?)?;
    if data["guest"] != addresses["guest"] || data["gateway"] != addresses["gateway"] {
        return None;
    }
    let expected = data[TOKEN_HASH].as_str()?;
    ring::constant_time::verify_slices_are_equal(
        sha256(token.as_bytes()).as_bytes(),
        expected.as_bytes(),
    )
    .ok()?;
    Some((
        name.to_owned(),
        data["guest"].as_str()?.parse().ok()?,
        data["assignment_generation"].as_str().map(str::to_owned),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrations_follow_committed_slot_changes() {
        let vms = tempfile::tempdir().unwrap();
        let root = vms.path().join("demo");
        fs::create_dir(&root).unwrap();
        let path = root.join("vm.json");
        let first = token("demo").unwrap();
        let second = token("demo").unwrap();
        assert!(authenticate(vms.path(), &first, false).is_none());
        let mut data = json!({
            "name":"demo", "class":"member", "slot":0, "guest":"172.16.0.2",
            "gateway":"172.16.0.1", "assignment_generation":"first"
        });
        data[ENABLED] = json!(true);
        data[TOKEN_HASH] = json!(sha256(first.as_bytes()));
        platform::write_json(&path, &data).unwrap();
        assert_eq!(
            authenticate(vms.path(), &first, false),
            Some((
                "demo".into(),
                "172.16.0.2".parse().unwrap(),
                Some("first".into())
            ))
        );
        assert!(authenticate(vms.path(), &second, false).is_none());
        data["slot_transaction"] = json!({"action":"release"});
        platform::write_json(&path, &data).unwrap();
        assert!(authenticate(vms.path(), &first, false).is_none());
        data["slot_transaction"] = Value::Null;
        data["slot"] = json!(63);
        data["guest"] = json!("172.16.0.254");
        data["gateway"] = json!("172.16.0.253");
        data[TOKEN_HASH] = json!(sha256(second.as_bytes()));
        platform::write_json(&path, &data).unwrap();
        assert!(authenticate(vms.path(), &first, false).is_none());
        assert_eq!(
            authenticate(vms.path(), &second, false),
            Some((
                "demo".into(),
                "172.16.0.254".parse().unwrap(),
                Some("first".into())
            ))
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn generated_certificate_covers_every_slot() {
        let dir = tempfile::tempdir().unwrap();
        generate_tls(dir.path()).unwrap();
        let pem = fs::read(dir.path().join("server.pem")).unwrap();
        let (_, pem) = x509_parser::pem::parse_x509_pem(&pem).unwrap();
        let cert = pem.parse_x509().unwrap();
        let extensions = cert.subject_alternative_name().unwrap().unwrap();
        let ips = &extensions.value.general_names;
        assert_eq!(ips.len(), 64);
        for slot in 0..64 {
            let address = [172, 16, 0, slot * 4 + 1];
            assert!(ips.iter().any(|entry| matches!(entry,
                x509_parser::extensions::GeneralName::IPAddress(ip) if *ip == address)));
        }
    }
}
