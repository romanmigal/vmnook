use crate::{
    cli::{Failure, Result},
    inspect,
    platform::{self, Host},
};
use clap::{Arg, ArgMatches, Command, value_parser};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use time::{OffsetDateTime, macros::format_description};

#[derive(Deserialize)]
struct Config {
    schema: u8,
    recipient: String,
    url: String,
    #[serde(default = "timeout")]
    timeout_seconds: u64,
    #[serde(default = "local_store")]
    local_store: PathBuf,
    external_store: Option<PathBuf>,
    #[serde(default = "local_age")]
    local_max_age_hours: f64,
    #[serde(default = "external_age")]
    external_max_age_hours: f64,
}

fn timeout() -> u64 {
    5
}
fn local_store() -> PathBuf {
    "/srv/ssd/backups".into()
}
fn local_age() -> f64 {
    26.0
}
fn external_age() -> f64 {
    192.0
}

impl Config {
    fn open(path: &Path) -> Result<Self> {
        let file = platform::open_owned(path, 0o077, false)?;
        if file.metadata()?.mode() & 0o7777 != 0o600 {
            return Err(Failure::failed(
                "config must be a regular file owned by the current user with mode 0600",
            ));
        }
        let config: Self = serde_json::from_slice(&platform::read_bounded(file, 64 << 10)?)
            .map_err(|_| {
                Failure::failed("config must be a JSON object with the required fields")
            })?;
        if config.schema != 1 {
            return Err(Failure::failed("config schema must be 1"));
        }
        if config.recipient.trim().is_empty() {
            return Err(Failure::failed(
                "config recipient must be a non-empty string",
            ));
        }
        if !reqwest::Url::parse(&config.url).is_ok_and(|value| {
            matches!(value.scheme(), "http" | "https")
                && value.has_host()
                && value.username().is_empty()
                && value.password().is_none()
        }) {
            return Err(Failure::failed(
                "config url must be http or https without credentials",
            ));
        }
        if !(1..=30).contains(&config.timeout_seconds) {
            return Err(Failure::failed(
                "timeout_seconds must be an integer from 1 to 30",
            ));
        }
        for (kind, store, age) in config.stores() {
            if store.as_os_str().to_string_lossy().trim().is_empty() {
                return Err(Failure::failed(format!(
                    "{kind}_store must be a non-empty path"
                )));
            }
            if !age.is_finite() || age <= 0.0 {
                return Err(Failure::failed(format!(
                    "{kind}_max_age_hours must be a positive number"
                )));
            }
        }
        Ok(config)
    }

    fn stores(&self) -> impl Iterator<Item = (&str, &Path, f64)> {
        std::iter::once((
            "local",
            self.local_store.as_path(),
            self.local_max_age_hours,
        ))
        .chain(
            self.external_store
                .as_deref()
                .map(|path| ("external", path, self.external_max_age_hours)),
        )
    }
}

pub fn command() -> Command {
    Command::new("vmnook-alerts")
        .subcommand_required(true)
        .subcommands(["check", "status"].map(|action| {
            Command::new(action)
                .arg(
                    Arg::new("config")
                        .long("config")
                        .default_value("/etc/vmnook-alerts.json")
                        .value_parser(value_parser!(PathBuf)),
                )
                .arg(
                    Arg::new("state-dir")
                        .long("state-dir")
                        .default_value("/var/lib/vmnook/alerts")
                        .value_parser(value_parser!(PathBuf)),
                )
        }))
}

pub fn dispatch(host: &Host, args: &ArgMatches) -> Result<u8> {
    let (action, args) = args.subcommand().expect("alert action");
    let path = args.get_one::<PathBuf>("config").unwrap();
    let directory = args.get_one::<PathBuf>("state-dir").unwrap();
    let config = match Config::open(path) {
        Ok(config) => config,
        Err(_) if action == "status" => {
            println!("channel: not configured");
            return Ok(3);
        }
        Err(error) => {
            eprintln!("alerts: invalid config: {}", error.message);
            return Ok(3);
        }
    };
    let result = if action == "check" {
        check(host, &config, directory, OffsetDateTime::now_utc())
    } else {
        status(host, &config, directory)
    };
    result.map_err(|error| Failure::failed(format!("alerts: {}", error.message)))
}

#[derive(Default)]
struct Incident {
    reasons: BTreeSet<String>,
    details: serde_json::Map<String, Value>,
}

fn vm_health(host: &Host, vm: &str) -> Result<Incident> {
    let directory = host.vms.join(vm).join(".lifecycle");
    let state = platform::optional_json(&directory.join("registry.json"))?.unwrap_or(Value::Null);
    let streak =
        platform::optional_json(&directory.join("probe-streak.json"))?.unwrap_or(Value::Null);
    let probe = platform::optional_json(&directory.join("last-probe.json"))?.unwrap_or(Value::Null);
    let unit = host.unit_state(vm)?;
    let mut item = Incident::default();
    if state["phase"] == "failed" {
        item.reasons.insert("lifecycle-failed".into());
    }
    if unit == "failed" {
        item.reasons.insert("unit-failed".into());
    }
    if state["phase"] == "running"
        && unit == "active"
        && !state["process"].is_null()
        && state["process"] == streak["process"]
        && streak["unknown_streak"].as_u64().unwrap_or(0) >= 3
    {
        item.reasons.insert("unknown-probe".into());
        item.details
            .insert("unknown_streak".into(), streak["unknown_streak"].clone());
        item.details
            .insert("probe_at".into(), probe["timestamp"].clone());
        item.details
            .insert("probe_result".into(), probe["result"].clone());
    }
    Ok(item)
}

fn monitored(host: &Host) -> Result<BTreeSet<String>> {
    Ok(inspect::config(host)?
        .into_iter()
        .filter_map(|(name, options)| (!options["idle_mode"].is_null()).then_some(name))
        .collect())
}

fn incidents(
    host: &Host,
    config: &Config,
    now: OffsetDateTime,
) -> Result<BTreeMap<String, Incident>> {
    let monitored = monitored(host)?;
    let mut all = monitored.clone();
    if let Ok(entries) = fs::read_dir(&host.vms) {
        all.extend(entries.filter_map(|row| {
            let row = row.ok()?;
            let name = row.file_name().into_string().ok()?;
            (inspect::vm_name(&name) && row.path().join("vm.json").is_file()).then_some(name)
        }));
    }
    let mut result = BTreeMap::new();
    for vm in all {
        let mut item = if monitored.contains(&vm) {
            vm_health(host, &vm).unwrap_or_else(|_| Incident {
                reasons: BTreeSet::from(["lifecycle-failed".to_owned()]),
                details: serde_json::Map::from_iter([(
                    "inspection_error".into(),
                    json!("RuntimeError"),
                )]),
            })
        } else {
            Incident::default()
        };
        for (kind, store, age_limit) in config.stores() {
            let mut latest = Value::Null;
            let mut age = Value::Null;
            let state = match crate::backup::latest(store, &vm) {
                _ if !store.is_dir() => "unavailable",
                Err(_) => "unavailable",
                Ok(None) => "empty",
                Ok(Some((id, time))) => {
                    let hours = (now - time).as_seconds_f64() / 3600.0;
                    age = json!(hours);
                    latest = json!(id);
                    if crate::backup::check_generation(store, &vm, &id).is_err() {
                        "invalid"
                    } else if hours >= age_limit {
                        "overdue"
                    } else {
                        "ok"
                    }
                }
            };
            if state != "ok" {
                let reason = format!("backup-{kind}-{state}");
                item.details.insert(reason.clone(), json!({
                    "store":store,"state":state,"latest":latest,"age_hours":age,"limit_hours":age_limit
                }));
                item.reasons.insert(reason);
            }
        }
        if !item.reasons.is_empty() {
            result.insert(vm, item);
        }
    }
    Ok(result)
}

fn entries(directory: &Path) -> Result<Vec<(String, PathBuf)>> {
    match fs::read_dir(directory) {
        Ok(entries) => entries
            .filter_map(|entry| match entry {
                Err(error) => Some(Err(error.into())),
                Ok(entry) => {
                    let path = entry.path();
                    if path.extension()?.to_str()? != "json" {
                        return None;
                    }
                    let name = path.file_stem()?.to_str()?.to_owned();
                    Some(Ok((name, path)))
                }
            })
            .collect(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

fn read_state(path: &Path) -> Result<Option<Value>> {
    let file = match platform::open_owned(path, 0o077, true) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let state: Value = serde_json::from_slice(&platform::read_bounded(file, 64 << 10)?)?;
    if state["schema"] != 1
        || state["attempts"].as_u64().is_none()
        || !state["reasons"]
            .as_array()
            .is_some_and(|reasons| reasons.iter().all(Value::is_string))
    {
        return Err(Failure::failed("invalid incident state"));
    }
    Ok(Some(state))
}

fn status(host: &Host, config: &Config, directory: &Path) -> Result<u8> {
    println!("channel: {}", config.recipient);
    if directory
        .symlink_metadata()
        .is_ok_and(|info| info.is_symlink())
    {
        return Err(Failure::failed("state directory must not be a symlink"));
    }
    let mut names = monitored(host)?;
    names.extend(
        entries(directory)?
            .into_iter()
            .map(|(name, _)| name)
            .filter(|name| inspect::vm_name(name)),
    );
    for name in names {
        let state = read_state(&directory.join(format!("{name}.json")))?.unwrap_or(Value::Null);
        let status = if state.is_null() {
            "none"
        } else if inspect::truthy(&state["delivered_at"]) {
            "delivered"
        } else {
            "pending"
        };
        let reasons = state["reasons"]
            .as_array()
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_else(|| "-".into());
        let error = state["last_error"]
            .as_str()
            .filter(|value| !value.is_empty())
            .unwrap_or("-");
        println!("{name}: {status}; reasons: {reasons}; last_error: {error}");
    }
    Ok(0)
}

fn check(host: &Host, config: &Config, directory: &Path, now: OffsetDateTime) -> Result<u8> {
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(directory)?;
    let info = directory.symlink_metadata()?;
    if !info.is_dir() || info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o7777 != 0o700 {
        return Err(Failure::failed(
            "state directory must be owned by the current user with mode 0700 and not be a symlink",
        ));
    }
    let _lock = platform::lock_file(&directory.join(".lock"), libc::LOCK_EX, true)?;
    let now_text = now
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]Z"
        ))
        .map_err(|error| Failure::failed(error.to_string()))?;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(config.timeout_seconds))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| Failure::failed("could not initialize the webhook client"))?;
    let incidents = incidents(host, config, now)?;
    let (mut delivered, mut failed, mut quiet) = (0, 0, 0);
    for (name, path) in entries(directory)? {
        let removal = if !inspect::vm_name(&name)
            || !path.symlink_metadata().is_ok_and(|info| info.is_file())
        {
            Err(Failure::failed(format!("invalid state file: {name}.json")))
        } else if !incidents.contains_key(&name) {
            fs::remove_file(path).map_err(Failure::from)
        } else {
            Ok(())
        };
        if let Err(error) = removal {
            eprintln!("alerts: {}", error.message);
            failed += 1;
        }
    }
    for (vm, item) in incidents {
        let path = directory.join(format!("{vm}.json"));
        let fingerprint = serde_json::to_string(&item.reasons)?;
        let mut state = match read_state(&path) {
            Ok(Some(state)) if state["fingerprint"] == fingerprint => state,
            Ok(_) => Value::Null,
            Err(error) if path.symlink_metadata().is_ok_and(|info| info.is_file()) => {
                eprintln!(
                    "alerts: {vm}: invalid state ({}); starting a new incident",
                    error.message
                );
                Value::Null
            }
            Err(error) => {
                eprintln!("alerts: {vm}: {}", error.message);
                failed += 1;
                continue;
            }
        };
        if state.is_null() {
            state = json!({"schema":1,"fingerprint":fingerprint,"reasons":item.reasons,
                "opened_at":now_text,"attempts":0,"delivered_at":null,"last_attempt_at":null,"last_error":null});
        }
        if inspect::truthy(&state["delivered_at"]) {
            quiet += 1;
            continue;
        }
        let mut action = Vec::new();
        if item.reasons.contains("unknown-probe") {
            action.push("Check Harness and the probe budget.");
        }
        if item.reasons.contains("unit-failed") || item.reasons.contains("lifecycle-failed") {
            action.push("Check the VM systemd unit and lifecycle.");
        }
        if item
            .reasons
            .iter()
            .any(|reason| reason.starts_with("backup-"))
        {
            action.push("Make or copy a backup and check the backup store.");
        }
        let payload = json!({"schema":1,"recipient":config.recipient,"vm":vm,"checked_at":now_text,
            "reasons":item.reasons,"action":action.join(" "),"details":item.details});
        let response = client
            .post(&config.url)
            .header("content-type", "application/json")
            .body(crate::json::python_json(&payload, true)?)
            .send();
        state["attempts"] = json!(state["attempts"].as_u64().unwrap_or(0).saturating_add(1));
        state["last_attempt_at"] = json!(now_text);
        state["last_error"] = match response {
            Ok(response) if response.status().is_success() => {
                state["delivered_at"] = json!(now_text);
                delivered += 1;
                Value::Null
            }
            Ok(_) => {
                failed += 1;
                json!("HTTPError")
            }
            Err(_) => {
                failed += 1;
                json!("URLError")
            }
        };
        if let Err(error) = platform::write_json(&path, &state) {
            eprintln!("alerts: {vm}: {}", error.message);
            failed += 1;
        }
    }
    println!("alerts: {delivered} delivered, {failed} failed, {quiet} quiet");
    Ok(u8::from(failed != 0))
}
