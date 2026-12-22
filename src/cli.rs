use crate::{console, guest, inspect, install, platform::Host, proxy};
use clap::builder::{PossibleValuesParser, ValueParser};
use clap::{Arg, ArgAction, ArgGroup, ArgMatches, Command};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

#[derive(Debug)]
pub struct Failure {
    code: u8,
    pub(crate) message: String,
}

impl Failure {
    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            code: 2,
            message: message.into(),
        }
    }

    pub fn refused(message: impl Into<String>) -> Self {
        Self {
            code: 3,
            message: message.into(),
        }
    }

    pub fn is_refused(&self) -> bool {
        self.code == 3
    }

    pub fn failed(message: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: message.into(),
        }
    }
}

impl From<std::io::Error> for Failure {
    fn from(error: std::io::Error) -> Self {
        Self::failed(error.to_string())
    }
}

impl From<serde_json::Error> for Failure {
    fn from(error: serde_json::Error) -> Self {
        Self::failed(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Failure>;

// Based on the legacy argparse tree captured by tests/capture_reference.py.
const CLI: &str = include_str!("cli-schema.json");

#[derive(Deserialize)]
struct Schema {
    help: String,
    usage: String,
    arguments: Vec<Argument>,
    groups: Vec<Vec<String>>,
    children: BTreeMap<String, Schema>,
}

#[derive(Deserialize)]
struct Argument {
    id: String,
    metavar: String,
    option: Option<String>,
    required: bool,
    default: Option<String>,
    choices: Option<Vec<String>>,
    kind: String,
}

impl Schema {
    fn command(&self, name: &str) -> Command {
        let mut command = Command::new(name.to_owned())
            .override_help(self.help.clone())
            .override_usage(
                self.usage
                    .trim_start_matches("usage: ")
                    .trim_end()
                    .to_owned(),
            )
            .disable_help_subcommand(true)
            .disable_colored_help(true)
            .args_override_self(true)
            .allow_negative_numbers(true)
            .subcommand_required(!self.children.is_empty());
        for argument in &self.arguments {
            command = command.arg(argument.clap());
        }
        for (index, group) in self.groups.iter().enumerate() {
            command = command.group(
                ArgGroup::new(format!("selector-{index}"))
                    .args(group.clone())
                    .required(true),
            );
        }
        for (name, child) in &self.children {
            command = command.subcommand(child.command(name));
        }
        if name == "versions" {
            command = command.mut_arg("verify_backup", |arg| arg.requires("preflight"));
        }
        if matches!(name, "sh" | "ask") {
            command = command.group(ArgGroup::new("after").args(["suspend", "stop"]));
        }
        if name == "model" {
            command = command.subcommand(proxy::managed::command());
        }
        command
    }
}

impl Argument {
    fn clap(&self) -> Arg {
        let mut argument = Arg::new(self.id.clone())
            .required(self.required)
            .value_name(self.metavar.clone());
        if let Some(long) = &self.option {
            argument = argument.long(long.clone());
        }
        if let Some(default) = &self.default {
            argument = argument.default_value(default.clone());
        }
        match self.kind.as_str() {
            "flag" => argument.action(ArgAction::SetTrue),
            "shell_command" | "prompt" => {
                let message = if self.kind == "prompt" {
                    "Expected a non-empty prompt"
                } else {
                    "Expected a non-empty Bash command"
                };
                argument.value_parser(ValueParser::new(move |value: &str| {
                    if value.trim().is_empty() {
                        Err(message)
                    } else {
                        Ok(value.to_owned())
                    }
                }))
            }
            "repeat" => argument.action(ArgAction::Append),
            "dns_names" => argument
                .action(ArgAction::Append)
                .value_parser(ValueParser::new(crate::network::internet::dns_name)),
            "duration_seconds" => argument.value_parser(ValueParser::new(duration)),
            "running_limit" => argument
                .value_parser(clap::value_parser!(u8).range(1..=i64::from(inspect::NETWORK_SLOTS))),
            "label" => argument.value_parser(ValueParser::new(label)),
            "slot" => argument.value_parser(ValueParser::new(slot)),
            "int" => argument.value_parser(ValueParser::new(integer)),
            "positive_hours" => argument.value_parser(ValueParser::new(hours)),
            _ => match &self.choices {
                Some(choices) => argument.value_parser(PossibleValuesParser::new(choices.clone())),
                None => argument,
            },
        }
    }
}

// Validation mirrors int() for the ASCII spellings accepted by the CLI.
fn integer(input: &str) -> std::result::Result<String, &'static str> {
    let input = input.trim();
    let digits = input.strip_prefix(['-', '+']).unwrap_or(input);
    if digits
        .split('_')
        .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        Ok(input.replace('_', ""))
    } else {
        Err("invalid int value")
    }
}

fn slot(input: &str) -> std::result::Result<u8, String> {
    integer(input)?
        .parse::<u8>()
        .ok()
        .filter(|value| *value < inspect::NETWORK_SLOTS)
        .ok_or_else(|| format!("expected a slot from 0 to {}", inspect::NETWORK_SLOTS - 1))
}

fn duration(input: &str) -> std::result::Result<String, &'static str> {
    let digits = input.strip_suffix(['s', 'm', 'h']).unwrap_or(input);
    if !digits.is_empty()
        && !digits.starts_with('0')
        && digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        Ok(input.into())
    } else {
        Err("Use a positive duration such as 180s, 3m or 1h")
    }
}

fn hours(input: &str) -> std::result::Result<String, &'static str> {
    integer(input)
        .ok()
        .filter(|value| {
            !value.starts_with('-')
                && value
                    .bytes()
                    .any(|byte| byte.is_ascii_digit() && byte != b'0')
        })
        .ok_or("Use a whole number of hours, at least 1")
}

fn label(input: &str) -> std::result::Result<String, String> {
    if inspect::valid_label(input) {
        Ok(input.to_owned())
    } else {
        Err(format!(
            "Use a label of 1 to {} characters without control characters",
            inspect::LABEL_MAX_CHARS
        ))
    }
}

fn dispatch(matches: &ArgMatches) -> Result<u8> {
    let host = Host::default();
    if let Some(args) = matches.subcommand_matches("admin") {
        return crate::admin::dispatch(args);
    }
    if matches.subcommand_name() == Some("uninstall") {
        return install::release::uninstall();
    }
    install::release::verify_storage(&host)?;
    match matches.subcommand() {
        Some(("create", args)) => crate::enrollment::create(&host, args),
        Some(("template", args)) => {
            let (_, args) = args.subcommand().expect("template capture");
            let name = args.get_one::<String>("name").unwrap();
            let source = args.get_one::<String>("source").unwrap();
            let root = host.vms.parent().unwrap().join("template");
            let path = crate::factory::capture::capture(&host, source, name, &root)?;
            println!("{name}: template captured at {}", path.display());
            Ok(0)
        }
        Some(("enroll", args)) => crate::enrollment::change(
            &host,
            args.get_one::<String>("name").unwrap(),
            args.get_flag("invalidate"),
        ),
        Some(("internet", args)) => crate::network::internet::dispatch(&host, args),
        Some(("capacity", args)) => {
            crate::lifecycle::capacity(&host, args.get_one::<u8>("count").copied())
        }
        Some((verb @ ("start" | "cold-boot"), args)) => crate::lifecycle::start(
            &host,
            args.get_one::<String>("name").unwrap(),
            verb == "cold-boot",
            true,
        ),
        Some((verb @ ("stop" | "suspend"), args)) => crate::lifecycle::power::stop(
            &host,
            args.get_one::<String>("name").unwrap(),
            verb == "suspend",
            verb == "stop" && args.get_flag("abandon_snapshot"),
        ),
        Some(("acknowledge", args)) => crate::lifecycle::power::acknowledge(
            &host,
            args.get_one::<String>("name").unwrap(),
            true,
        ),
        Some(("force-suspend", args)) => crate::lifecycle::control::force_suspend(
            &host,
            args.get_one::<String>("below_priority")
                .unwrap()
                .parse()
                .map_err(|_| Failure::usage("Priority is outside the supported range"))?,
            false,
        ),
        Some(("idle", args)) => {
            let (action, args) = args.subcommand().expect("idle action");
            let name = args.get_one::<String>("name").unwrap();
            match action {
                "get" => inspect::idle(&host, name),
                "set" => {
                    crate::lifecycle::idle(&host, name, args.get_one::<String>("after").unwrap())
                }
                _ => unreachable!("idle action"),
            }
        }
        Some((verb @ ("sh" | "run" | "ask"), args)) => {
            use crate::lifecycle::power::{GuestCommand, ShellAfter, shell};
            let command = if verb == "ask" {
                GuestCommand::Ask(args.get_one::<String>("prompt").unwrap())
            } else {
                GuestCommand::Bash(args.get_one::<String>("command").unwrap())
            };
            let run = verb == "run";
            let after = if run || args.get_flag("suspend") {
                Some(ShellAfter::Suspend)
            } else if args.get_flag("stop") {
                Some(ShellAfter::Stop)
            } else {
                None
            };
            shell(
                &host,
                args.get_one::<String>("name").unwrap(),
                command,
                run || args.get_flag("start"),
                after,
            )
        }
        Some(("console", args)) => console::public(args.get_one::<String>("name").unwrap()),
        Some(("guest-password", args)) => {
            let (_, args) = args.subcommand().expect("guest-password set");
            crate::lifecycle::set_guest_password(&host, args.get_one::<String>("name").unwrap())
        }
        Some(("gateway", args)) => {
            let (_, args) = args.subcommand().expect("gateway setup");
            crate::gateway::setup::dispatch(&host, args)
        }
        Some(("destroy", args)) => {
            crate::factory::destroy::run(&host, args.get_one::<String>("name").unwrap())
        }
        Some(("ssh", args)) => {
            let (action, args) = args.subcommand().expect("ssh action");
            crate::enrollment::owner_ssh(
                &host,
                args.get_one::<String>("name").unwrap(),
                action,
                Path::new(args.get_one::<String>("key").unwrap()),
            )
        }
        Some(("list", args)) => inspect::list(&host, args.get_flag("json")),
        Some(("label", args)) => {
            let (action, args) = args.subcommand().expect("label action");
            let name = args.get_one::<String>("name").unwrap();
            match action {
                "set" => inspect::set_label(&host, name, args.get_one::<String>("label").unwrap()),
                "clear" => inspect::clear_label(&host, name),
                _ => unreachable!("label action"),
            }
        }
        Some(("health", args)) if !args.get_flag("nfs") => {
            inspect::health(&host, args.get_flag("json"))
        }
        Some(("health", args)) => crate::nfs::health(&host, args.get_flag("json")),
        Some(("audit", args)) => {
            let (_, args) = args.subcommand().expect("audit log");
            crate::audit::query(
                &host,
                args.get_one::<String>("vm").unwrap(),
                args.get_one::<String>("since").unwrap(),
            )
        }
        Some(("policy", args)) if matches!(args.subcommand_name(), Some("status" | "check")) => {
            let (action, args) = args.subcommand().expect("policy action");
            crate::policy::show(&host, args.get_one::<String>("name").unwrap(), action)
        }
        Some(("policy", args)) if args.subcommand_name() == Some("prune-snapshots") => {
            let (_, args) = args.subcommand().expect("snapshot retention");
            crate::lifecycle::prune_snapshots(
                &host,
                args.get_one::<String>("name").unwrap(),
                args.get_flag("dry_run"),
            )
        }
        Some(("policy", args)) => {
            let (action, args) = args.subcommand().expect("policy action");
            crate::policy::change(&host, args.get_one::<String>("name").unwrap(), action, true)
        }
        Some(("backup", args)) if matches!(args.subcommand_name(), Some("list" | "status")) => {
            let (action, args) = args.subcommand().expect("backup action");
            let max_age = if action == "status" {
                args.get_one::<String>("max_age_hours")
            } else {
                None
            };
            crate::backup::inspect(
                &host,
                action,
                args.get_one::<String>("name").unwrap(),
                args.get_one::<String>("store").map(Path::new),
                max_age.map(String::as_str),
            )
        }
        Some(("backup", args)) if matches!(args.subcommand_name(), Some("pin" | "unpin")) => {
            let (action, args) = args.subcommand().expect("backup action");
            crate::backup::change_pin(
                &host,
                args.get_one::<String>("name").unwrap(),
                args.get_one::<String>("generation").unwrap(),
                args.get_one::<String>("store").map(Path::new),
                action == "pin",
            )
        }
        Some(("backup", args)) if args.subcommand_name() == Some("create") => {
            let (_, args) = args.subcommand().expect("backup create");
            crate::backup::snapshot::public(
                &host,
                args.get_one::<String>("name").unwrap(),
                args.get_one::<String>("name_label").map(String::as_str),
                args.get_flag("pin"),
            )
        }
        Some(("backup", args)) if args.subcommand_name() == Some("copy") => {
            let (_, args) = args.subcommand().expect("backup copy");
            crate::backup::copy::public(
                &host,
                args.get_one::<String>("name").unwrap(),
                Path::new(args.get_one::<String>("mount").unwrap()),
            )
        }
        Some(("backup", args)) if args.subcommand_name() == Some("restore") => {
            let (_, args) = args.subcommand().expect("backup restore");
            crate::backup::restore::run(
                &host,
                args.get_one::<String>("name").unwrap(),
                args.get_one::<String>("generation").map(String::as_str),
                args.get_one::<String>("name_label").map(String::as_str),
                Path::new(args.get_one::<String>("store").unwrap()),
                Path::new(args.get_one::<String>("destination").unwrap()),
                args.get_flag("scratch"),
            )
        }
        Some(("access", args)) => {
            let (action, args) = args.subcommand().expect("access action");
            let user = || args.get_one::<String>("user").unwrap().as_str();
            match action {
                "list" => crate::identity::list_access(
                    &host,
                    args.get_one::<String>("vm").map(String::as_str),
                ),
                "grant" => crate::identity::accounts::grant(
                    &host,
                    args.get_one::<String>("vm").unwrap(),
                    user(),
                ),
                "revoke" => crate::identity::accounts::revoke(
                    &host,
                    user(),
                    args.get_one::<String>("vm").map(String::as_str),
                ),
                "reset-password" => crate::identity::accounts::reset(&host, user()),
                "check" => {
                    if crate::gateway::check(&host)? == 0 {
                        println!("access check: ok");
                        Ok(0)
                    } else {
                        Ok(3)
                    }
                }
                _ => unreachable!("access action"),
            }
        }
        Some(("model", args)) if args.subcommand_name() == Some("proxy") => {
            proxy::managed::dispatch(&host, args.subcommand_matches("proxy").unwrap())
        }
        Some(("model", args)) if args.subcommand_name() == Some("policy") => {
            let (_, args) = args.subcommand().expect("model policy");
            inspect::config(&host)?;
            proxy::model_policy(
                &proxy::managed::policy_config(&host)?,
                args.get_one::<String>("vm").map(String::as_str),
                args.get_flag("json"),
            )
        }
        Some(("model", args)) => {
            let (_, args) = args.subcommand().expect("model set");
            crate::model::dispatch(&host, args)
        }
        Some(("versions", args)) => crate::versions::show(
            &host,
            args.get_one::<String>("name").unwrap(),
            args.get_flag("json"),
            args.get_flag("preflight"),
            args.get_flag("record"),
            args.get_flag("verify_backup"),
        ),
        Some(("slot", args)) => match args.subcommand() {
            Some(("status", args)) => inspect::slot_status(
                &host,
                args.get_one::<u8>("number").copied(),
                args.get_flag("all"),
                args.get_flag("json"),
            ),
            Some((action, args)) => crate::network::transactions::run(
                &host,
                action,
                (action != "reconcile").then(|| args.get_one::<String>("name").unwrap().as_str()),
                if action == "release" {
                    None
                } else {
                    args.get_one::<u8>("number").copied()
                },
            ),
            None => unreachable!("slot action"),
        },
        Some(("status", args)) => inspect::status(
            &host,
            args.get_one::<String>("name").unwrap(),
            args.get_flag("json"),
        ),
        Some((command, _)) => Err(Failure::failed(format!(
            "{command}: unavailable in this build"
        ))),
        None => unreachable!("subcommand is required"),
    }
}

fn cli(schema: &Schema) -> Command {
    schema
        .command("vmnook")
        .version(env!("CARGO_PKG_VERSION"))
        .subcommand(crate::admin::command())
        .subcommand(guest::command())
        .subcommand(
            Command::new("host")
                .hide(true)
                .subcommand_required(true)
                .subcommand(console::command())
                .subcommand(install::permission_command())
                .subcommand(crate::gateway::check_command())
                .subcommand(crate::gateway::portal::command())
                .subcommand(crate::gateway::server::command())
                .subcommand(crate::factory::template::command())
                .subcommand(crate::factory::capture::command())
                .subcommand(install::web_command())
                .subcommand(install::managed::command())
                .subcommand(crate::network::internet::worker_command())
                .subcommand(crate::factory::command())
                .subcommand(install::upgrade::command())
                .subcommand(Command::new("refresh-installed-storage"))
                .subcommand(
                    Command::new("vm-lifecycle")
                        .subcommand_required(true)
                        .arg(Arg::new("config").long("config").global(true))
                        .subcommands(
                            [
                                "network",
                                "launch",
                                "tick",
                                "rpc",
                                "start",
                                "cold-boot",
                                "acknowledge",
                                "status",
                            ]
                            .into_iter()
                            .map(|verb| Command::new(verb).arg(Arg::new("name").required(true))),
                        )
                        .subcommand(
                            Command::new("watch").arg(
                                Arg::new("interval")
                                    .long("interval")
                                    .default_value("5")
                                    .value_parser(clap::value_parser!(u64)),
                            ),
                        )
                        .subcommand(Command::new("health"))
                        .subcommand(
                            Command::new("policy")
                                .arg(
                                    Arg::new("action").required(true).value_parser([
                                        "init", "status", "check", "bump", "recover",
                                    ]),
                                )
                                .arg(Arg::new("name").required(true)),
                        )
                        .subcommand(
                            Command::new("force-suspend").arg(
                                Arg::new("below_priority")
                                    .long("below-priority")
                                    .required(true)
                                    .allow_hyphen_values(true)
                                    .value_parser(clap::value_parser!(i64)),
                            ),
                        ),
                )
                .subcommand(install::sessions::command())
                .subcommand(Command::new("vmnook-alert-sink"))
                .subcommand(crate::alerts::monitor::command())
                .subcommand(proxy::command())
                .subcommand(proxy::report::command())
                .subcommand(crate::backup::snapshot::command())
                .subcommand(crate::backup::nas::command())
                .subcommand(install::vm_units::backup_command())
                .subcommand(install::vm_units::isolation_command())
                .subcommand(install::vm_units::optional_command(
                    "install-backup-to-synology",
                ))
                .subcommand(install::vm_units::optional_command("install-vmnook-alerts"))
                .subcommand(install::audit::command())
                .subcommand(install::nfs::command())
                .subcommand(install::smb::command())
                .subcommand(install::ssd::command())
                .subcommand(crate::factory::build::command())
                .subcommand(crate::proxy::install::command())
                .subcommand(crate::proxy::install::firewall_command()),
        )
}

pub fn run(argv: impl IntoIterator<Item = OsString>) -> u8 {
    let mut argv: Vec<_> = argv.into_iter().collect();
    if let Some(file) = argv.first().and_then(|arg| Path::new(arg).file_name()) {
        if guest::is_login_shell(file) {
            return guest::login_shell(&argv[1..]);
        }
        let alias = match file.to_str() {
            Some("dsh-run") => return finish(guest::dsh_run(&argv[1..])),
            Some(
                alias @ ("start-harness-web" | "check-harness-activity" | "guest-default-route"),
            ) => Some(alias),
            Some("fcnet-setup.sh") => Some("fcnet-setup"),
            _ => None,
        };
        if let Some(alias) = alias.map(OsString::from) {
            argv.splice(0..1, ["vmnook".into(), "guest".into(), alias]);
        }
    }

    let schema: Schema = serde_json::from_str(CLI).expect("valid embedded CLI");
    let command = cli(&schema);
    let matches = match command.try_get_matches_from(&argv) {
        Ok(matches) => matches,
        Err(error) => {
            let _ = error.print();
            return error.exit_code() as u8;
        }
    };
    if matches.subcommand_name() == Some("help") {
        print!("{}", schema.help);
        return 0;
    }
    if let Some(("guest", args)) = matches.subcommand() {
        return finish(guest::dispatch(args));
    }
    if let Some(("host", args)) = matches.subcommand() {
        let (action, args) = args.subcommand().expect("host action");
        if matches!(
            action,
            "vm-lifecycle"
                | "harness-gateway"
                | "create-personal-vm"
                | "vmnook-template"
                | "vm-disk-backup"
                | "backup-to-synology"
                | "export-storage-nfs"
                | "refresh-installed-storage"
        ) && let Err(error) = install::release::verify_storage(&Host::default())
        {
            return finish(Err(error));
        }
        return finish(match action {
            "check-vm-permissions" => install::check_permissions(args),
            "check-gateway-enrollment" => crate::gateway::check_dispatch(args),
            "harness-portal" => crate::gateway::portal::dispatch(args),
            "harness-gateway" => crate::gateway::server::dispatch(args),
            "check-guest-template" => crate::factory::template::dispatch(args),
            "vmnook-template" => crate::factory::capture::dispatch(&Host::default(), args),
            "install-harness-web" => install::install_web(&Host::default(), args),
            "install-managed-harness" => install::managed::dispatch(&Host::default(), args),
            "internet-worker" => crate::network::internet::run_worker(args),
            "create-personal-vm" => crate::factory::dispatch(&Host::default(), args),
            "install-vmnook-entry" => install::upgrade::dispatch(args),
            "refresh-installed-storage" if unsafe { libc::geteuid() } == 0 => {
                let host = Host::default();
                crate::platform::assignment_lock(&host.vms)
                    .and_then(|_lock| crate::nfs::refresh(&host, None, None))
                    .map(|()| 0)
            }
            "refresh-installed-storage" => Err(Failure::failed("Run through sudo on the host")),
            "vm-lifecycle" => {
                if unsafe { libc::geteuid() } != 0 {
                    Err(Failure::usage(
                        "Run the controller as the Pi operator through sudo",
                    ))
                } else {
                    unsafe { libc::umask(0o077) };
                    let host = Host {
                        config: args
                            .get_one::<String>("config")
                            .map(Into::into)
                            .unwrap_or_else(|| "/etc/vm-lifecycle.json".into()),
                        ..Host::default()
                    };
                    let (verb, args) = args.subcommand().expect("lifecycle verb");
                    let name = || args.get_one::<String>("name").unwrap().as_str();
                    match verb {
                        "network" => crate::network::run(&host, name()),
                        "launch" => crate::lifecycle::launch(&host, name()),
                        "tick" => crate::lifecycle::control::tick(&host, name()),
                        "rpc" => crate::lifecycle::control::rpc(&host, name()),
                        "start" | "cold-boot" => {
                            crate::lifecycle::start(&host, name(), verb == "cold-boot", false)
                        }
                        "acknowledge" => crate::lifecycle::power::acknowledge(&host, name(), false),
                        "status" => crate::lifecycle::control::status(&host, name()),
                        "health" => crate::lifecycle::control::health(&host),
                        "policy" => crate::lifecycle::control::policy(
                            &host,
                            name(),
                            args.get_one::<String>("action").unwrap(),
                        ),
                        "watch" => crate::lifecycle::control::watch(
                            &host,
                            *args.get_one::<u64>("interval").unwrap(),
                        ),
                        "force-suspend" => crate::lifecycle::control::force_suspend(
                            &host,
                            *args.get_one::<i64>("below_priority").unwrap(),
                            true,
                        ),
                        _ => unreachable!("lifecycle verb"),
                    }
                    .map_err(|error| {
                        if error.is_refused() {
                            Failure::failed(error.message)
                        } else {
                            error
                        }
                    })
                }
            }
            "vmnook-alert-sink" => crate::alerts::sink(),
            "vmnook-alerts" => crate::alerts::monitor::dispatch(&Host::default(), args),
            "prune-harness-sessions" => install::sessions::dispatch(args),
            "vmnook-console" => console::dispatch(args),
            "model-proxy" => proxy::dispatch(args),
            "model-usage-report" => proxy::report::dispatch(args),
            "vm-disk-backup" => crate::backup::snapshot::dispatch(&Host::default(), args),
            "backup-to-synology" => crate::backup::nas::dispatch(&Host::default(), args),
            "install-vm-disk-backup" => install::vm_units::backup(&Host::default(), args),
            "install-vmnook-isolation" => install::vm_units::isolation(args),
            "install-backup-to-synology" => {
                install::vm_units::install_optional(args, install::vm_units::NAS_UNITS)
            }
            "install-vmnook-alerts" => {
                install::vm_units::install_optional(args, install::vm_units::ALERT_UNITS)
            }
            "install-harness-audit-rsyslog" => install::audit::dispatch(&Host::default(), args),
            "export-storage-nfs" => install::nfs::dispatch(Host::default(), args),
            "smb-share" => install::smb::dispatch(&Host::default()),
            "setup-ssd" => install::ssd::dispatch(&Host::default()),
            "build-guest-template" => crate::factory::build::dispatch(&Host::default(), args),
            "install-model-proxy" => crate::proxy::install::dispatch(&Host::default(), args),
            "model-proxy-firewall" => crate::proxy::install::firewall(&Host::default(), args),
            _ => unreachable!("known host action"),
        });
    }
    if unsafe { libc::geteuid() } != 0 {
        if cfg!(target_os = "linux")
            && matches!(matches.subcommand_name(), Some("create" | "uninstall"))
            && std::env::current_exe()
                .ok()
                .zip(std::fs::canonicalize(install::release::BINARY).ok())
                .is_some_and(|(running, installed)| running == installed)
        {
            use std::os::unix::process::CommandExt;
            let error = std::process::Command::new("/usr/bin/sudo")
                .args(["--", install::release::BINARY])
                .args(argv.iter().skip(1))
                .exec();
            return finish(Err(error.into()));
        }
        eprintln!("Run vmnook through sudo on the host");
        return 1;
    }
    unsafe { libc::umask(0o077) };
    finish(dispatch(&matches))
}

fn finish(result: Result<u8>) -> u8 {
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{}", error.message);
            error.code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn label_command_validates_and_create_accepts_labels() {
        let schema: Schema = serde_json::from_str(CLI).unwrap();
        let parse = |argv: &[&str]| cli(&schema).try_get_matches_from(argv.iter().copied());
        let matches = parse(&["vmnook", "create", "demo", "--label", "Recruiting team"]).unwrap();
        let (_, args) = matches.subcommand().unwrap();
        assert_eq!(args.get_one::<String>("label").unwrap(), "Recruiting team");
        assert!(parse(&["vmnook", "create", "demo", "--label", ""]).is_err());
        assert!(parse(&["vmnook", "create", "demo", "--label", "bad\nlabel"]).is_err());
        let matches = parse(&["vmnook", "label", "set", "demo", "Recruiting team"]).unwrap();
        let (_, label) = matches.subcommand().unwrap();
        let (action, args) = label.subcommand().unwrap();
        assert_eq!(action, "set");
        assert_eq!(args.get_one::<String>("label").unwrap(), "Recruiting team");
        let matches = parse(&["vmnook", "label", "clear", "demo"]).unwrap();
        let (_, label) = matches.subcommand().unwrap();
        assert_eq!(label.subcommand_name(), Some("clear"));
        assert!(parse(&["vmnook", "label", "set", "demo", ""]).is_err());
    }

    #[test]
    fn command_index_matches_the_parser() {
        let schema = serde_json::from_str(CLI).unwrap();
        let cli = cli(&schema);
        let mut commands = BTreeSet::from(["vmadm".to_owned()]);
        for cmd in cli.get_subcommands() {
            if !cmd.has_subcommands() {
                commands.insert(cmd.get_name().to_owned());
                continue;
            }
            // Include the host service entry points even when hidden from help.
            for child in cmd
                .get_subcommands()
                .filter(|sub| cmd.get_name() == "host" || !sub.is_hide_set())
            {
                commands.insert(format!("{} {}", cmd.get_name(), child.get_name()));
            }
        }
        let index = include_str!("../docs/vmnook-cli.md")
            .split_once("## Command index\n")
            .unwrap()
            .1
            .split_once("\n## ")
            .unwrap()
            .0;
        let documented = index
            .lines()
            .filter_map(|line| line.strip_prefix("- [`")?.split_once("`]("))
            .map(|(cmd, _)| cmd.split(" --").next().unwrap().to_owned())
            .collect::<BTreeSet<_>>();
        let changes: Vec<_> = commands.symmetric_difference(&documented).collect();
        assert!(
            changes.is_empty(),
            "CLI and documentation disagree on {changes:?}"
        );
    }
}
