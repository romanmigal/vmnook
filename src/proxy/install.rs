use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};

use crate::{
    cli::{Failure, Result},
    inspect::vm_name,
    platform::{self, Host},
};

pub(super) const PROXY: &str = "vmnook-model-proxy.service";
pub(super) const FIREWALL: &str = "vmnook-model-proxy-firewall.service";
const MARKER: &str = "# Managed by install-model-proxy.py";
pub(crate) const DROPIN: &str = "# Managed by install-model-proxy.py\n[Unit]\nAfter=vmnook-model-proxy-firewall.service\nRequires=vmnook-model-proxy-firewall.service\n";

fn proxy_template(config: &str, flag: &str) -> String {
    include_str!("vmnook-model-proxy.service")
        .replace("--config @CONFIG@", &format!("--config @CONFIG@{flag}"))
        .replace("@CONFIG@", config)
}

pub(crate) fn upgrade_templates(existing: &str) -> Result<Option<(String, String)>> {
    let legacy = include_str!("../../tests/fixtures/legacy/vmnook-model-proxy.service");
    let flag = if super::dlp::host::required(&Host::default())? {
        " --require-dlp"
    } else {
        ""
    };
    let config = existing
        .lines()
        .find_map(|line| line.strip_prefix("ConditionPathExists="))
        .filter(|value| {
            value.starts_with('/')
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        })
        .ok_or_else(|| Failure::refused("Unrecognized model proxy config path"))?;
    if existing
        != legacy
            .replace("@LIBEXEC@", "/usr/local/libexec")
            .replace("@CONFIG@", config)
        && existing != proxy_template(config, flag)
    {
        return Ok(None);
    }
    let path = Path::new(config);
    let file = platform::open_owned(path, 0o077, true)?;
    if file.metadata()?.mode() & 0o7777 != 0o600
        || path.canonicalize()?.starts_with("/tmp")
        || path.canonicalize()?.starts_with("/var/tmp")
    {
        return Err(Failure::refused("Unsafe model proxy config for migration"));
    }
    let data: serde_json::Value = serde_json::from_slice(&platform::read_bounded(file, 4 << 20)?)?;
    let (listen, port, _, _, _) = super::check(&data).map_err(Failure::refused)?;
    let family = match listen.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => "4",
        Ok(IpAddr::V6(_)) => "6",
        Err(_) => return Err(Failure::refused("Config needs a literal IP address")),
    };
    Ok(Some((
        proxy_template(config, flag),
        firewall_template(port, family),
    )))
}

fn firewall_template(port: u16, family: &str) -> String {
    include_str!("vmnook-model-proxy-firewall.service")
        .replace("@PORT@", &port.to_string())
        .replace("@FAMILY@", family)
}

fn path(name: &'static str, default: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .default_value(default)
        .value_parser(value_parser!(PathBuf))
}

pub fn command() -> Command {
    Command::new("install-model-proxy")
        .arg(
            Arg::new("auto")
                .long("auto")
                .help("Configure OpenCode Go and automatically connect new workspace VMs")
                .action(ArgAction::SetTrue)
                .conflicts_with_all(["config", "units-dir", "dry-run", "remove"]),
        )
        .arg(path("config", "/etc/vmnook-model-proxy.json"))
        .arg(path("units-dir", "/etc/systemd/system"))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("remove").long("remove").action(ArgAction::SetTrue))
}

pub fn firewall_command() -> Command {
    Command::new("model-proxy-firewall")
        .hide(true)
        .arg(
            Arg::new("action")
                .required(true)
                .value_parser(["add", "remove"]),
        )
        .arg(
            Arg::new("port")
                .long("port")
                .required(true)
                .value_parser(value_parser!(u16).range(1..)),
        )
        .arg(
            Arg::new("family")
                .long("family")
                .required(true)
                .value_parser(["4", "6"]),
        )
}

fn require_root() -> Result<()> {
    if cfg!(target_os = "linux") && unsafe { libc::geteuid() } == 0 {
        Ok(())
    } else {
        Err(Failure::failed("run as root on the Linux VM host"))
    }
}

pub fn firewall(host: &Host, args: &ArgMatches) -> Result<u8> {
    require_root()?;
    let ipv4 = args.get_one::<String>("family").unwrap() == "4";
    let tool = if ipv4 {
        &host.iptables
    } else {
        &host.ip6tables
    };
    let port = args.get_one::<u16>("port").unwrap().to_string();
    let run = |operation: &str, position: Option<&str>, rule: &[&str]| -> Result<bool> {
        let mut argv = vec!["-w", "5", operation, "INPUT"];
        argv.extend(position);
        argv.extend(["-p", "tcp", "--dport", &port]);
        argv.extend_from_slice(rule);
        let output = platform::run(tool, &argv, Duration::from_secs(10))?;
        match output.status.code() {
            Some(0) => Ok(true),
            Some(1) if operation == "-C" => Ok(false),
            _ => Err(Failure::failed(format!(
                "model proxy firewall {operation} failed"
            ))),
        }
    };
    let remove = |rule: &[&str]| -> Result<()> {
        for _ in 0..64 {
            if !run("-C", None, rule)? {
                return Ok(());
            }
            run("-D", None, rule)?;
        }
        Err(Failure::failed(
            "Too many duplicate model proxy firewall rules",
        ))
    };
    let deny = ["!", "-i", "tap+", "-j", "DROP"];
    if args.get_one::<String>("action").unwrap() == "add" {
        if !run("-C", None, &deny)? {
            run("-I", Some("1"), &deny)?;
        }
        remove(&["-i", "tap+", "-j", "ACCEPT"])?;
        if ipv4 && port == "18443" {
            remove(&["!", "-s", "172.16.0.0/16", "-j", "DROP"])?;
        }
    } else {
        remove(&["-i", "tap+", "-j", "ACCEPT"])?;
        remove(&deny)?;
    }
    Ok(0)
}

pub fn dispatch(host: &Host, args: &ArgMatches) -> Result<u8> {
    let result = (|| {
        require_root()?;
        let _lock = (!args.get_flag("dry-run"))
            .then(|| lock(host))
            .transpose()?;
        let auto = args.get_flag("auto");
        let default_config = args.get_one::<PathBuf>("config").unwrap();
        let config = if auto {
            super::managed::prepare(host, None)?
        } else {
            default_config.clone()
        };
        install(
            host,
            &config,
            args.get_one::<PathBuf>("units-dir").unwrap(),
            args.get_flag("dry-run"),
            args.get_flag("remove"),
        )
    })();
    result.map_err(|error| Failure::failed(format!("install-model-proxy: {}", error.message)))
}

pub(super) fn lock(host: &Host) -> Result<fs::File> {
    platform::lock_file(
        &host.config.with_file_name(".vmnook-model-proxy.lock"),
        libc::LOCK_EX,
        true,
    )
}

pub(super) fn enable(host: &Host, provider: Option<&str>) -> Result<u8> {
    require_root()?;
    let _lock = lock(host)?;
    let config = super::managed::prepare(host, provider)?;
    install(host, &config, &host.units, false, false)
}

pub(super) fn install(
    host: &Host,
    config: &Path,
    units: &Path,
    dry: bool,
    remove: bool,
) -> Result<u8> {
    if !units.is_absolute() {
        return Err(Failure::failed("--units-dir must be absolute"));
    }
    let dropin_dir = units.join(format!("{PROXY}.d"));
    for directory in [units, &dropin_dir] {
        match directory.symlink_metadata() {
            Ok(info) if info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0 => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            _ => {
                return Err(Failure::failed(format!(
                    "unsafe directory: {}",
                    directory.display()
                )));
            }
        }
    }

    let paths = [
        units.join(PROXY),
        units.join(FIREWALL),
        dropin_dir.join("10-firewall.conf"),
    ];
    let mut existing = Vec::new();
    for path in &paths {
        match platform::open_owned(path, 0o022, true) {
            Ok(file) => {
                let mode = file.metadata()?.mode() & 0o7777;
                let data = platform::read_bounded(file, 64 << 10)?;
                if !data.starts_with(MARKER.as_bytes()) {
                    return Err(Failure::failed(format!(
                        "refusing to modify unmanaged unit: {}",
                        path.display()
                    )));
                }
                existing.push(Some((mode, data)));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => existing.push(None),
            Err(error) => return Err(platform::path_error(error, path)),
        }
    }
    let ctl = |args: &[&str], required: bool| -> Result<String> {
        if dry {
            println!("systemctl {}", args.join(" "));
            return Ok(String::new());
        }
        let output = platform::run(&host.systemctl, args, Duration::from_secs(30))?;
        if required && !output.status.success() {
            return Err(Failure::failed(format!(
                "systemctl {} failed; files are installed, fix the error and rerun the installer",
                args.join(" ")
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    };

    if remove {
        if existing.iter().all(Option::is_none) {
            println!("Nothing to remove");
            return Ok(0);
        }
        for name in [PROXY, FIREWALL] {
            ctl(&["stop", name], true)?;
            ctl(&["disable", name], false)?;
        }
        for (path, old) in paths.iter().zip(existing) {
            if old.is_some() {
                println!(
                    "{} {}",
                    if dry { "Would remove" } else { "Removing" },
                    path.display()
                );
                if !dry {
                    fs::remove_file(path)?;
                    fs::File::open(path.parent().unwrap())?.sync_all()?;
                }
            }
        }
        ctl(&["daemon-reload"], true)?;
        println!("Config and metadata log kept; remove them by hand if the stand is retired");
        return Ok(0);
    }

    let config_text = config
        .to_str()
        .filter(|value| {
            config.is_absolute()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        })
        .ok_or_else(|| Failure::failed("config path must be absolute and safe for systemd"))?;
    let file = platform::open_owned(config, 0o077, true)
        .map_err(|error| platform::path_error(error, config))?;
    if file.metadata()?.mode() & 0o7777 != 0o600 {
        return Err(Failure::failed("config must have mode 0600"));
    }
    let resolved = config.canonicalize()?;
    if resolved.starts_with("/tmp") || resolved.starts_with("/var/tmp") {
        return Err(Failure::failed(
            "config must live outside /tmp: the unit uses PrivateTmp",
        ));
    }
    let data = super::dlp::payload::strict(&platform::read_bounded(file, 4 << 20)?)
        .map_err(|_| Failure::failed("config is not valid JSON or has duplicate keys"))?;
    let (listen, port, _, _, _) = super::check(&data)
        .map_err(|error| Failure::failed(format!("proxy config check failed: {error}")))?;
    let address = listen.parse::<IpAddr>().map_err(|_| {
        Failure::failed("config listen host must be a literal IP address, not a name")
    })?;
    let family = if address.is_ipv4() { "4" } else { "6" };
    // The unit's only writable directory is the proxy log directory. The
    // defaults for the budget files inherit this directory from the log.
    for (field, value) in [
        ("log", &data["log"]),
        ("budget.state", &data["budget"]["state"]),
        ("budget.event_log", &data["budget"]["event_log"]),
    ] {
        if let Some(raw) = value.as_str() {
            let path = Path::new(raw);
            if path.parent() != Some(Path::new("/var/log/vmnook-model-proxy"))
                || path.file_name().is_none()
                || raw.ends_with('/')
                || raw.ends_with("/.")
            {
                return Err(Failure::failed(format!(
                    "config {field} must be a file directly inside /var/log/vmnook-model-proxy"
                )));
            }
        }
    }
    let vms = data["vms"].as_object().unwrap();
    let routes = data["routes"].as_object().unwrap();
    if vms.keys().any(|name| !vm_name(name) || name == "root") {
        return Err(Failure::failed("invalid VM name in config"));
    }
    if routes.iter().any(|(name, route)| {
        name.len() > 32
            || !matches!(name.as_bytes().first(), Some(b'a'..=b'z'))
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || route["headers"]
                .as_object()
                .is_none_or(|headers| headers.is_empty())
    }) {
        return Err(Failure::failed(
            "config has an invalid route name or empty headers",
        ));
    }
    println!(
        "Config OK: listen {listen}:{port}, vm(s) {}, route(s) {}, metadata {}",
        vms.keys().cloned().collect::<Vec<_>>().join(", "),
        routes.keys().cloned().collect::<Vec<_>>().join(", "),
        data["log"].as_str().unwrap()
    );
    let protected = super::dlp::host::required(host)?;
    if protected {
        if config != super::managed::config(host) {
            return Err(Failure::refused(
                "Host DLP requires the managed proxy configuration",
            ));
        }
        super::dlp::Config::load(&data, &super::dlp::host::policy_path(config))
            .map_err(Failure::refused)?;
    }
    let flag = if protected { " --require-dlp" } else { "" };
    let bodies = [
        proxy_template(config_text, flag),
        firewall_template(port, family),
        DROPIN.to_owned(),
    ];
    let changed = paths
        .iter()
        .zip(&bodies)
        .zip(&existing)
        .any(|((_, body), old)| {
            old.as_ref()
                .is_none_or(|(mode, bytes)| *mode != 0o644 || bytes != body.as_bytes())
        });
    if changed
        && existing[1].is_some()
        && existing[1]
            .as_ref()
            .is_some_and(|(_, bytes)| bytes != bodies[1].as_bytes())
    {
        // Stop the old service while systemd still has its old firewall teardown arguments.
        ctl(&["stop", PROXY], true)?;
        ctl(&["stop", FIREWALL], true)?;
    }
    for ((path, body), old) in paths.iter().zip(bodies).zip(existing) {
        if old
            .as_ref()
            .is_some_and(|(mode, bytes)| *mode == 0o644 && bytes == body.as_bytes())
        {
            println!("Unchanged {}", path.display());
            continue;
        }
        println!(
            "{} {} (0644)",
            if dry { "Would install" } else { "Installing" },
            path.display()
        );
        if !dry {
            fs::DirBuilder::new()
                .mode(0o755)
                .recursive(true)
                .create(path.parent().unwrap())?;
            platform::write_atomic(path, body.as_bytes(), 0o644)?;
        }
    }
    if changed {
        ctl(&["daemon-reload"], true)?;
    }
    if !dry {
        let expected = [
            (
                PROXY,
                "ExecStart",
                format!("/usr/local/bin/vmnook host model-proxy --config {config_text}{flag}"),
            ),
            (
                FIREWALL,
                "ExecStart",
                format!(
                    "/usr/local/bin/vmnook host model-proxy-firewall add --port {port} --family {family}"
                ),
            ),
            (
                FIREWALL,
                "ExecStop",
                format!(
                    "/usr/local/bin/vmnook host model-proxy-firewall remove --port {port} --family {family}"
                ),
            ),
        ];
        for (unit, property, argv) in expected {
            let actual = ctl(&["show", &format!("--property={property}"), unit], true)?;
            let actual = actual
                .strip_prefix(property)
                .map(|value| format!("ExecStart{value}"));
            if !actual.is_some_and(|value| crate::enrollment::matches_exec_start(&value, &argv)) {
                return Err(Failure::failed(format!("unexpected {property} for {unit}")));
            }
        }
    }
    ctl(&["enable", "--now", FIREWALL], true)?;
    ctl(&["enable", PROXY], true)?;
    ctl(&[if changed { "restart" } else { "start" }, PROXY], true)?;
    if dry {
        println!("Status not checked in a dry run");
        return Ok(0);
    }
    for unit in [FIREWALL, PROXY] {
        if ctl(&["is-active", unit], false)? != "active" {
            return Err(Failure::failed(format!(
                "service is not active after start: {unit}"
            )));
        }
    }
    let enabled = ctl(&["is-enabled", PROXY], false)?;
    println!("Service: active (enabled: {enabled})");
    Ok(0)
}
