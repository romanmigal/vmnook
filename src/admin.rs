//! Optional operator tools. Keep the executable self-contained: run this
//! release's Python sources from a private directory, never from a checkout.
use crate::{
    cli::{Failure, Result},
    install::release::BINARY,
    platform,
};
use clap::{Arg, ArgAction, ArgMatches, Command};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command as Process, Stdio};

const CONFIG: &str = "/etc/vmnook/admin/config.json";

pub fn command() -> Command {
    Command::new("admin")
        .about("Manage the optional DeepSeek administrator")
        .subcommand_required(true)
        .subcommand(Command::new("setup").about("Create, adopt or connect to an admin VM"))
        .subcommand(Command::new("status").about("Show the local role, peers and active grants"))
        .subcommand(Command::new("plan-create")
            .about("Print create, slot and Gateway commands on the selected host without running them")
            .arg(Arg::new("name").required(true))
            .arg(Arg::new("host").long("host").required(true).help("Require this local admin alias"))
            .arg(Arg::new("class").long("class").value_parser(["member", "test", "service"]).default_value("member"))
            .arg(Arg::new("user").long("user").value_parser(clap::builder::NonEmptyStringValueParser::new()).help("Create a new Gateway login (default: VM name)"))
            .arg(Arg::new("existing-user").long("existing-user").conflicts_with("user").value_parser(clap::builder::NonEmptyStringValueParser::new())
                .help("Add the VM to an existing Gateway login")))
        .subcommand(Command::new("pair").about("Link another host by exchanging public identities"))
        .subcommand(Command::new("unpair").about("Revoke a host connection").arg(Arg::new("host").required(true)))
        .subcommand(Command::new("disable").about("Revoke administrative access and retain the VM")
            .arg(Arg::new("uninstall").long("uninstall").hide(true).action(ArgAction::SetTrue)))
        .subcommand(Command::new("result").about("Check one operation without repeating it")
            .arg(Arg::new("id").required(true))
            .arg(Arg::new("host").long("host")))
        .subcommand(Command::new("terminal").hide(true)
            .override_usage("vmadm [--host HOST] 'request'")
            .about("Get one editable command or a hint. Press Enter to run as root. Enter passwords only at hidden prompts. Without a terminal, only preview.")
            .arg(Arg::new("host").long("host").help("Pin the target host. With multiple hosts, specify one here or in the request."))
            .arg(Arg::new("request").required(true)))
        .subcommands(["serve","web","worker","shell"].map(|name| Command::new(name).hide(true)))
}

pub fn dispatch(args: &ArgMatches) -> Result<u8> {
    let (verb, options) = args.subcommand().expect("admin action");
    let dir = tempfile::Builder::new()
        .prefix("vmnook-admin-")
        .tempdir_in("/run")?;
    let put = |name: &str, data: &[u8]| std::fs::write(dir.path().join(name), data);
    put("__main__.py", include_bytes!("admin/main.py"))?;
    put("control.py", include_bytes!("admin/control.py"))?;
    put("peers.py", include_bytes!("admin/peers.py"))?;
    if matches!(verb, "shell" | "serve") {
        put("host_shell.py", include_bytes!("admin/host_shell.py"))?;
    }
    if matches!(verb, "terminal" | "serve") {
        put("request.py", include_bytes!("admin/request.py"))?;
    }
    if matches!(
        verb,
        "setup" | "pair" | "disable" | "unpair" | "status" | "serve" | "plan-create"
    ) {
        put("setup.py", include_bytes!("admin/setup.py"))?;
    }
    if verb == "setup" {
        put("vmadm", include_bytes!("../scripts/vmadm"))?;
        put("SKILL.md", include_bytes!("admin/SKILL.md"))?;
        put(
            "vmnook-commands.md",
            include_bytes!("../docs/vmnook-cli.md"),
        )?;
        put("guest_install.py", include_bytes!("admin/guest_install.py"))?;
        put("runbook.md", include_bytes!("../docs/runbook.md"))?;
    }
    if verb == "terminal" {
        put("terminal.py", include_bytes!("admin/terminal.py"))?;
    }
    let mut process = Process::new("/usr/bin/python3");
    process
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("LANG", "C.UTF-8")
        .env("HOME", "/root")
        .env(
            "TERM",
            std::env::var("TERM").unwrap_or_else(|_| "dumb".into()),
        )
        .env(
            "SUDO_USER",
            std::env::var("SUDO_USER").unwrap_or_else(|_| "root".into()),
        )
        .env("VMNOOK_BINARY", std::env::current_exe()?)
        .current_dir("/")
        .args(["-I", "-B"])
        .arg(dir.path())
        .arg(verb);
    match verb {
        "setup" => {
            process.env(
                "VMNOOK_TEMPLATE",
                crate::install::release::default_template(&platform::Host::default())?,
            );
        }
        "plan-create" => {
            let name = options.get_one::<String>("name").unwrap();
            process
                .arg(name)
                .arg(options.get_one::<String>("host").unwrap())
                .arg(options.get_one::<String>("class").unwrap())
                .arg(options.get_one::<String>("user").map_or("", String::as_str))
                .arg(
                    options
                        .get_one::<String>("existing-user")
                        .map_or("", String::as_str),
                );
        }
        "disable" if options.get_flag("uninstall") => {
            process.arg("--uninstall");
        }
        "terminal" | "result" => {
            process.arg(options.get_one::<String>("host").map_or("", String::as_str));
            process.arg(
                options
                    .get_one::<String>(if verb == "terminal" { "request" } else { "id" })
                    .unwrap(),
            );
        }
        "unpair" => {
            process.arg(options.get_one::<String>("host").unwrap());
        }
        _ => {}
    }
    Ok(process.status()?.code().unwrap_or(1) as u8)
}

pub(crate) fn web_operator() -> Option<String> {
    let file = platform::open_owned(Path::new(CONFIG), 0o077, true).ok()?;
    let config = serde_json::Value::Object(crate::json::read_object(file, 128 * 1024).ok()?);
    let host = platform::Host::default();
    let disk = platform::open_owned(Path::new("/srv/ssd/vms/adm/rootfs.ext4"), 0o077, true)
        .ok()?
        .metadata()
        .ok()?;
    if config["role"] != "controller" || config["disk"].as_u64() != Some(disk.ino()) {
        return None;
    }
    let users = crate::identity::read_users(&host.gateway.join("users.yaml"))?;
    let mut owners = users.into_iter().filter(|(_, user)| user.allows("adm"));
    let (name, user) = owners.next()?;
    (owners.next().is_none()
        && user.vms.len() == 1
        && config["operator"] == name
        && config["account"] == crate::identity::sha256(user.password_hash.as_bytes()))
    .then_some(name)
}

pub(crate) fn shell() -> std::io::Result<tokio::process::Child> {
    // Run outside the read-only portal service. Closing the pipe ends the PTY.
    tokio::process::Command::new("/usr/bin/systemd-run")
        .args([
            "--quiet",
            "--pipe",
            "--collect",
            "--wait",
            "--property=RuntimeMaxSec=2h",
            "--property=TimeoutStopSec=5s",
            "--",
            BINARY,
            "admin",
            "shell",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
}

pub(crate) fn web(operator: &str, session: &str, body: &[u8]) -> Result<Vec<u8>> {
    if web_operator().as_deref() != Some(operator) || body.len() > 96 * 1024 {
        return Err(Failure::refused("Administrator access revoked"));
    }
    let request: serde_json::Value = serde_json::from_slice(body)?;
    // The portal's systemd sandbox is read-only. Keep operator jobs outside
    // its lifetime, especially when a job refreshes the portal itself.
    let mut child = Process::new("/usr/bin/systemd-run")
        .args([
            "--quiet",
            "--pipe",
            "--collect",
            "--wait",
            "--property=RuntimeMaxSec=330s",
            "--",
            BINARY,
            "admin",
            "web",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&serde_json::json!({
            "user":operator,"session":session,"request":request
        }))?)?;
    let output = child.wait_with_output()?;
    if !output.status.success() || output.stdout.len() > 512 * 1024 {
        return Err(Failure::failed(
            "Admin request interrupted. Check the operation ID before retrying.",
        ));
    }
    let response: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    if let Some(message) = response["error"].as_str() {
        return Err(Failure::usage(message));
    }
    Ok(output.stdout)
}
