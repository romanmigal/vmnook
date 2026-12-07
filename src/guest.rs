use crate::cli::{Failure, Result};
use crate::platform;
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use serde_json::Value;
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Stdio};
use std::time::Duration;

pub(crate) mod access;
pub const PROTOCOL_VERSION: u64 = 2;
mod activity;

pub fn is_login_shell(file: &OsStr) -> bool {
    matches!(
        file.to_str(),
        Some("harness-lifecycle-access" | "-harness-lifecycle-access")
    )
}

pub fn login_shell(argv: &[OsString]) -> u8 {
    match access::run(argv) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("Harness access failed: {}", error.kind());
            2
        }
    }
}

pub fn command() -> Command {
    Command::new("guest")
        .hide(true)
        .subcommand_required(true)
        .disable_help_subcommand(true)
        .subcommand(
            Command::new("harness-lifecycle-access").arg(
                Arg::new("shell_args")
                    .num_args(0..)
                    .allow_hyphen_values(true),
            ),
        )
        .subcommand(
            Command::new("check-harness-activity")
                .arg(
                    Arg::new("port")
                        .long("port")
                        .value_parser(value_parser!(u16).range(1..))
                        .required(true),
                )
                .arg(
                    Arg::new("cookie-jar")
                        .long("cookie-jar")
                        .value_parser(value_parser!(PathBuf))
                        .required(true),
                )
                .arg(
                    Arg::new("pid")
                        .long("pid")
                        .value_parser(value_parser!(u32).range(1..))
                        .required(true),
                )
                .arg(
                    Arg::new("budget")
                        .long("budget")
                        .value_parser(value_parser!(u64).range(1..=60))
                        .default_value("15"),
                )
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue)),
        )
        .subcommand(Command::new("start-harness-web"))
        .subcommand(Command::new("record-harness-pid").arg(Arg::new("unit").required(true)))
        .subcommand(
            Command::new("dsh-run").arg(
                Arg::new("arguments")
                    .num_args(0..)
                    .trailing_var_arg(true)
                    .allow_hyphen_values(true)
                    .value_parser(value_parser!(OsString)),
            ),
        )
        .subcommand(Command::new("fcnet-setup"))
        .subcommand(Command::new("guest-default-route"))
}

pub fn dispatch(args: &ArgMatches) -> Result<u8> {
    let (operation, args) = args.subcommand().expect("guest operation");
    match operation {
        "harness-lifecycle-access" => Ok(login_shell(
            &args
                .get_many::<String>("shell_args")
                .into_iter()
                .flatten()
                .map(OsString::from)
                .collect::<Vec<_>>(),
        )),
        "check-harness-activity" => activity::emit(
            *args.get_one::<u16>("port").unwrap(),
            args.get_one::<PathBuf>("cookie-jar").unwrap(),
            *args.get_one::<u32>("pid").unwrap(),
            *args.get_one::<u64>("budget").unwrap(),
            args.get_flag("json"),
        ),
        "start-harness-web" => start_web(),
        "record-harness-pid" => record_harness_pid(args.get_one::<String>("unit").unwrap()),
        "dsh-run" => {
            let arguments: Vec<_> = args
                .get_many::<OsString>("arguments")
                .into_iter()
                .flatten()
                .cloned()
                .collect();
            dsh_run(&arguments)
        }
        "fcnet-setup" => configure_network(),
        "guest-default-route" => configure_route(),
        _ => unreachable!("known guest operation"),
    }
}

fn home() -> io::Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is missing"))
}

fn load_key(path: &Path) -> io::Result<String> {
    let text = std::fs::read_to_string(path)?;
    Ok(text.trim_end_matches('\n').to_owned())
}

fn record_harness_pid(unit: &str) -> Result<u8> {
    if unsafe { libc::geteuid() } != 0
        || !unit
            .strip_prefix("harness-web@")
            .and_then(|name| name.strip_suffix(".service"))
            .is_some_and(crate::inspect::vm_name)
    {
        return Err(Failure::failed(
            "Expected a root invocation for a Harness Web unit",
        ));
    }
    let result = platform::run(
        Path::new("/usr/bin/systemctl"),
        &["show", "--property=MainPID", "--value", unit],
        Duration::from_secs(5),
    )?;
    let output = String::from_utf8_lossy(&result.stdout);
    let pid = output.trim().parse::<u32>().ok().filter(|pid| *pid != 0);
    if !result.status.success() || pid.is_none() {
        return Err(Failure::failed("Unable to read Harness Web MainPID"));
    }
    platform::write_atomic(
        Path::new(&format!("/run/{unit}.pid")),
        format!("{}\n", pid.unwrap()).as_bytes(),
        0o644,
    )?;
    Ok(0)
}

fn start_web() -> Result<u8> {
    unsafe { libc::umask(0o077) };
    let config = home()?.join(".config/dsh");
    let mut launch = Process::new("/opt/harness/bin/dsh");
    launch.env("PATH", "/opt/node/bin:/opt/harness/bin:/usr/bin:/bin");
    for (name, env) in [
        ("api-key", "DEEPSEEK_API_KEY"),
        ("opencode-go-api-key", "OPENCODE_GO_API_KEY"),
    ] {
        match load_key(&config.join(name)) {
            Ok(key) => {
                launch.env(env, key);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let ca = config.join("model-proxy-ca.pem");
    if File::open(&ca).is_ok() {
        launch.env("NODE_EXTRA_CA_CERTS", ca);
    }
    let runtime = std::env::var_os("RUNTIME_DIRECTORY")
        .ok_or_else(|| Failure::failed("RUNTIME_DIRECTORY is required"))?;
    let log = OpenOptions::new()
        .write(true)
        .truncate(true)
        .create(true)
        .mode(0o600)
        .open(Path::new(&runtime).join("launch.log"))?;
    let error = launch
        .args(["web", "--host", "127.0.0.1", "--port", "8765", "--no-open"])
        .stdout(Stdio::from(log))
        .exec();
    Err(error.into())
}

pub fn dsh_run(args: &[OsString]) -> Result<u8> {
    let key = load_key(&home()?.join(".config/dsh/api-key"))?;
    let search = std::env::var("PATH").unwrap_or_default();
    let error = Process::new("/opt/harness/bin/dsh")
        .env("DEEPSEEK_API_KEY", key)
        .env("PATH", format!("/opt/node/bin:/opt/harness/bin:{search}"))
        .args(args)
        .exec();
    Err(error.into())
}

fn ip(args: &[&str]) -> Result<Vec<u8>> {
    let result = platform::run(Path::new("/usr/sbin/ip"), args, Duration::from_secs(10))?;
    if !result.status.success() {
        return Err(Failure::failed(
            String::from_utf8_lossy(&result.stderr).trim_end(),
        ));
    }
    Ok(result.stdout)
}

fn configure_network() -> Result<u8> {
    for entry in std::fs::read_dir("/sys/class/net")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|name| *name != "lo") else {
            continue;
        };
        let address = std::fs::read_to_string(entry.path().join("address"))?;
        let Some(mac) = address.trim().strip_prefix("06:00:") else {
            continue;
        };
        let octets: std::result::Result<Vec<_>, _> = mac
            .split(':')
            .map(|hex| u8::from_str_radix(hex, 16))
            .collect();
        let [a, b, c, d] = octets
            .map_err(|_| Failure::failed("Invalid guest MAC address"))?
            .try_into()
            .map_err(|_| Failure::failed("Invalid guest MAC address"))?;
        ip(&["addr", "add", &format!("{a}.{b}.{c}.{d}/30"), "dev", name])?;
        ip(&["link", "set", name, "up"])?;
    }
    Ok(0)
}

fn configure_route() -> Result<u8> {
    let addresses: Value = serde_json::from_slice(&ip(&["-j", "-4", "addr", "show", "eth0"])?)?;
    let info = &addresses[0]["addr_info"][0];
    let address: std::net::Ipv4Addr = info["local"]
        .as_str()
        .and_then(|addr| addr.parse().ok())
        .ok_or_else(|| Failure::failed("eth0 has no IPv4 address"))?;
    let prefix = info["prefixlen"]
        .as_u64()
        .filter(|prefix| *prefix <= 32)
        .ok_or_else(|| Failure::failed("eth0 has no IPv4 prefix"))?;
    let network = ipnet::Ipv4Net::new(address, prefix as u8)
        .expect("validated prefix")
        .network();
    let gateway = u32::from(network)
        .checked_add(1)
        .map(std::net::Ipv4Addr::from)
        .ok_or_else(|| Failure::failed("eth0 has an invalid gateway"))?;
    ip(&[
        "route",
        "replace",
        "default",
        "via",
        &gateway.to_string(),
        "dev",
        "eth0",
    ])?;
    Ok(0)
}
