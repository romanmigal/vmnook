mod budget;
pub(crate) mod dlp;
pub mod install;
pub(crate) mod managed;
pub mod report;
mod server;

use crate::{
    cli::{Failure, Result},
    identity::lower_hex,
    platform,
};
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

type JsonMap = Map<String, Value>;

fn object(value: &Value) -> Option<&JsonMap> {
    value.as_object().filter(|value| !value.is_empty())
}

fn text(value: &Value) -> Option<&str> {
    value.as_str().filter(|value| !value.is_empty())
}

fn require(condition: bool, message: impl Into<String>) -> std::result::Result<(), String> {
    condition.then_some(()).ok_or_else(|| message.into())
}

pub fn command() -> Command {
    Command::new("model-proxy")
        .arg(
            Arg::new("config")
                .long("config")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("require-dlp")
                .long("require-dlp")
                .action(ArgAction::SetTrue)
                .help("Require the adjacent dlp.json policy"),
        )
        .arg(Arg::new("check").long("check").action(ArgAction::SetTrue))
}

pub fn dispatch(args: &ArgMatches) -> Result<u8> {
    let path = args.get_one::<PathBuf>("config").unwrap();
    let result = read_config(path).and_then(|data| check(&data).map(|validated| (data, validated)));
    let (data, (host, port, vms, routes, tls)) = match result {
        Ok(fields) => fields,
        Err(error) => {
            eprintln!("model-proxy: {error}");
            return Ok(2);
        }
    };
    let system = platform::Host::default();
    let required = dlp::host::required(&system)?;
    if required
        && (!args.get_flag("require-dlp")
            || path != &managed::config(&system)
            || data["managed_vms"].as_str().map(Path::new) != Some(&system.vms)
            || host != "0.0.0.0"
            || port != managed::PORT
            || tls.is_none())
    {
        return Err(Failure::refused(
            "Host policy requires the managed configuration with --require-dlp",
        ));
    }
    let protection = if args.get_flag("require-dlp") {
        let cfg =
            dlp::Config::load(&data, &dlp::host::policy_path(path)).map_err(Failure::refused)?;
        println!("DLP required, policy revision {}", cfg.revision());
        Some(cfg)
    } else {
        None
    };
    if !args.get_flag("check") {
        return match server::serve(&data, protection, &host, port, tls) {
            Ok(code) => Ok(code),
            Err(error) => {
                eprintln!("model-proxy: {error}");
                Ok(2)
            }
        };
    }
    let tls = if tls.is_some() { "on" } else { "off" };
    println!("config ok: listen={host}:{port} vms={vms} routes={routes} tls={tls}");
    Ok(0)
}

fn read_config(path: &Path) -> std::result::Result<Value, String> {
    let error = |action, error| format!("cannot {action} {}: {error}", path.display());
    let file = platform::open_owned(path, 0, true)
        .map_err(|detail| error("read", platform::path_error(detail, path).message))?;
    let info = file
        .metadata()
        .map_err(|detail| error("read", detail.to_string()))?;
    require(
        info.is_file() && info.mode() & 0o077 == 0,
        format!("{} must not be readable by group or other", path.display()),
    )?;
    let data = platform::read_bounded(file, 4 * 1024 * 1024)
        .map_err(|detail| error("parse", detail.to_string()))?;
    dlp::payload::strict(&data).map_err(|_| error("parse", "invalid or ambiguous JSON".to_owned()))
}

type Validated = (String, u16, usize, usize, Option<rustls::ServerConfig>);

fn check(data: &Value) -> std::result::Result<Validated, String> {
    require(data.is_object(), "configuration must be a JSON object")?;
    let (host, port) = parse_listen(&data["listen"])?;
    let log = Path::new(text(&data["log"]).ok_or("log must be a non-empty path")?);
    let managed_vms = match data.get("managed_vms") {
        None => false,
        Some(path) => {
            require(
                path.as_str().is_some_and(|path| {
                    let path = Path::new(path);
                    path.is_absolute()
                        && path
                            .components()
                            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
                }),
                "managed_vms must be an absolute VM storage path",
            )?;
            true
        }
    };
    let vms = data["vms"]
        .as_object()
        .filter(|vms| managed_vms || !vms.is_empty())
        .ok_or(if managed_vms {
            "vms must be an object"
        } else {
            "vms must be a non-empty object"
        })?;
    let mut hashes = HashSet::new();
    for (name, vm) in vms {
        require(!name.is_empty(), "VM names must be non-empty strings")?;
        require(vm.is_object(), format!("vm {name} must be an object"))?;
        let digest = text(&vm["token_sha256"])
            .filter(|digest| lower_hex(digest, 64))
            .ok_or_else(|| format!("vm {name} token_sha256 must be 64 lowercase hex characters"))?;
        require(
            hashes.insert(digest),
            format!("vm {name} repeats a token_sha256"),
        )?;
        require(
            vm["source_ip"]
                .as_str()
                .is_some_and(|ip| ip.parse::<IpAddr>().is_ok()),
            format!("vm {name} source_ip must be an IP address"),
        )?;
        if !vm["headers"].is_null() {
            headers(&vm["headers"], &format!("vm {name} headers"))?;
        }
    }
    let budget = parse_budget(&data["budget"], log)?;
    let routes = object(&data["routes"]).ok_or("routes must be a non-empty object")?;
    let mut paths = HashSet::new();
    for (name, route) in routes {
        require(!name.is_empty(), "Route names must be non-empty strings")?;
        require(route.is_object(), format!("route {name} must be an object"))?;
        let path = text(&route["path"])
            .filter(|path| path.starts_with('/'))
            .ok_or_else(|| format!("route {name} path must start with /"))?;
        require(
            paths.insert(path),
            format!("route {name} repeats path {path}"),
        )?;
        let method = route.get("method").map_or(Some("POST"), Value::as_str);
        if let Some(model) = route.get("managed_default_model") {
            require(
                managed_vms
                    && method.is_some_and(|method| method.eq_ignore_ascii_case("POST"))
                    && path == format!("{}/chat/completions", managed::PREFIX)
                    && matches!(
                        model.as_str(),
                        Some("deepseek-v4.1-flash" | "deepseek-flash")
                    ),
                "managed_default_model is only supported for the managed chat POST route",
            )?;
        }
        require(
            method.is_some_and(|method| {
                method.eq_ignore_ascii_case("POST") || method.eq_ignore_ascii_case("GET")
            }),
            format!("route {name} method must be POST or GET"),
        )?;
        if budget.is_some() {
            require(
                method.is_some_and(|method| method.eq_ignore_ascii_case("POST"))
                    && (path.ends_with("/chat/completions") || path.ends_with("/messages")),
                format!(
                    "route {name} must be a Chat Completions or Messages POST when budget is configured"
                ),
            )?;
        }
        require(
            matches!(route["auth"].as_str(), Some("bearer" | "x-api-key")),
            format!("route {name} auth must be bearer or x-api-key"),
        )?;
        let remote = text(&route["upstream"])
            .ok_or_else(|| format!("route {name} upstream must be a URL"))?;
        let remote = reqwest::Url::parse(remote)
            .ok()
            .filter(|url| matches!(url.scheme(), "http" | "https") && url.has_host())
            .ok_or_else(|| {
                format!("route {name} upstream must be an absolute http or https URL")
            })?;
        require(
            remote.username().is_empty() && remote.password().is_none(),
            format!("route {name} upstream must not carry credentials"),
        )?;
        let loopback = remote
            .host_str()
            .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback());
        require(
            remote.scheme() == "https" || loopback,
            format!("route {name} upstream requires HTTPS outside literal loopback addresses"),
        )?;
        require(
            remote.fragment().is_none(),
            format!("route {name} upstream must not have a fragment"),
        )?;
        headers(&route["headers"], &format!("route {name} headers"))?;
        if !route["forward"].is_null() {
            let forward = route["forward"]
                .as_array()
                .ok_or_else(|| format!("route {name} forward must be a list"))?;
            require(
                forward
                    .iter()
                    .all(|header| header.as_str().is_some_and(header_name)),
                format!("route {name} forward contains an invalid header name"),
            )?;
        }
    }
    if let Some(timeouts) = data.get("timeouts") {
        require(timeouts.is_object(), "timeouts must be an object")?;
        let connect =
            optional_number(timeouts, "connect", 10.0).ok_or("timeouts must be numbers")?;
        let total = optional_number(timeouts, "total", 600.0).ok_or("timeouts must be numbers")?;
        require(
            0.0 < connect && connect <= total,
            "timeouts require 0 < connect <= total",
        )?;
    }
    let tls = tls_paths(&data["tls"])?;
    require(
        tls.is_some() || host.parse::<IpAddr>().is_ok_and(|host| host.is_loopback()),
        "tls is required when listen is not a loopback address",
    )?;
    if !data["models"].is_null() {
        let models = &data["models"];
        require(models.is_object(), "models must be an object")?;
        require(
            models.as_object().unwrap().len() == 2
                && models.get("default").is_some()
                && models.get("allow").is_some(),
            "models must contain default and allow",
        )?;
        let default =
            text(&models["default"]).ok_or("models.default must be a non-empty string")?;
        let allow = object(&models["allow"]).ok_or("models.allow must be a non-empty object")?;
        for (model, names) in allow {
            require(
                !model.is_empty(),
                "models.allow model names must be strings",
            )?;
            for name in names
                .as_array()
                .ok_or_else(|| format!("models.allow.{model} must be a list"))?
            {
                let name = text(name)
                    .ok_or_else(|| format!("models.allow.{model} has an invalid VM name"))?;
                require(
                    name == "*"
                        || vms.contains_key(name)
                        || managed_vms && crate::inspect::vm_name(name),
                    format!("models.allow.{model} names an unknown VM: {name}"),
                )?;
            }
        }
        require(
            allow.contains_key(default),
            "models.default must be present in models.allow",
        )?;
        if let Some((prices, _)) = &budget {
            for model in allow.keys() {
                require(
                    prices.contains_key(model),
                    format!("models.allow.{model} has no budget price"),
                )?;
            }
        }
    }
    let tls = tls.map(|(cert, key)| check_tls(cert, key)).transpose()?;
    if let Some((_, state)) = budget {
        budget::read_state(&state)?;
    }
    Ok((host.into(), port, vms.len(), routes.len(), tls))
}

fn parse_listen(value: &Value) -> std::result::Result<(&str, u16), String> {
    let invalid_port = "listen port must be an integer from 1 to 65535";
    let (host, port) = if let Some(raw) = value.as_str() {
        let (host, port) = raw.rsplit_once(':').ok_or("listen must be host:port")?;
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        require(!host.is_empty(), "listen must be host:port")?;
        let port = port
            .trim()
            .parse::<i64>()
            .map_err(|_| "listen port must be an integer")?;
        (host, u16::try_from(port).ok())
    } else if value.is_object() {
        let host = text(&value["host"]).ok_or("listen host must be a non-empty string")?;
        (
            host,
            value["port"]
                .as_u64()
                .and_then(|port| u16::try_from(port).ok()),
        )
    } else {
        return Err("listen must be a string or an object".into());
    };
    Ok((host, port.filter(|port| *port > 0).ok_or(invalid_port)?))
}

fn header_name(name: &str) -> bool {
    reqwest::header::HeaderName::from_bytes(name.as_bytes()).is_ok()
}

fn headers(value: &Value, label: &str) -> std::result::Result<(), String> {
    for (name, value) in
        object(value).ok_or_else(|| format!("{label} must be a non-empty object"))?
    {
        require(
            header_name(name),
            format!("{label} contains an invalid header name"),
        )?;
        require(
            value
                .as_str()
                .is_some_and(|value| !value.contains(['\n', '\r'])),
            format!("{label}.{name} must be a single-line string"),
        )?;
    }
    Ok(())
}

fn tls_paths(value: &Value) -> std::result::Result<Option<(&Path, &Path)>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let tls = value.as_object().ok_or("tls must be an object")?;
    require(
        tls.len() == 2 && tls.contains_key("cert") && tls.contains_key("key"),
        "tls must contain only cert and key",
    )?;
    let path = |name| {
        let path = text(&value[name])
            .map(Path::new)
            .ok_or_else(|| format!("tls.{name} must be a non-empty path"))?;
        require(
            path.is_absolute(),
            format!("tls.{name} must be an absolute path"),
        )?;
        Ok::<_, String>(path)
    };
    Ok(Some((path("cert")?, path("key")?)))
}

fn check_tls(cert: &Path, key: &Path) -> std::result::Result<rustls::ServerConfig, String> {
    let open = |path: &Path, name, private| {
        let unreadable = |error| {
            format!(
                "tls.{name} cannot be read: {}",
                platform::path_error(error, path).message
            )
        };
        let file = platform::open_owned(path, if private { 0 } else { 0o022 }, private)
            .map_err(unreadable)?;
        let info = file.metadata().map_err(unreadable)?;
        let mode = info.mode() & 0o7777;
        if private {
            require(
                mode == 0o600,
                format!("tls.{name} must have mode 0600, not {mode:04o}"),
            )?;
        }
        Ok::<_, String>(file)
    };
    crate::gateway::tls(open(cert, "cert", false)?, open(key, "key", true)?)
        .map_err(|error| format!("tls cert/key cannot be loaded: {}", error.message))
}

fn number(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str()?.parse().ok())
        .filter(|value| value.is_finite())
}

fn optional_number(value: &Value, key: &str, default: f64) -> Option<f64> {
    value.get(key).map_or(Some(default), number)
}

fn parse_budget<'a>(
    value: &'a Value,
    log: &Path,
) -> std::result::Result<Option<(&'a JsonMap, PathBuf)>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let budget = value.as_object().ok_or("budget must be an object")?;
    let keys = [
        "monthly_usd",
        "warn_at",
        "timezone",
        "state",
        "event_log",
        "max_input_tokens",
        "max_output_tokens",
        "prices",
    ];
    require(
        budget.keys().all(|key| keys.contains(&key.as_str())),
        "budget has an unknown key",
    )?;
    let limit = number(&value["monthly_usd"]).ok_or("budget.monthly_usd must be a number")?;
    require(limit > 0.0, "budget.monthly_usd must be positive")?;
    let warn = optional_number(value, "warn_at", 0.8).ok_or("budget.warn_at must be a number")?;
    require(
        0.0 < warn && warn <= 1.0,
        "budget.warn_at must be in (0, 1]",
    )?;
    let zone = value
        .get("timezone")
        .map_or(Some("UTC"), text)
        .ok_or("budget.timezone must be a name")?;
    require(
        Path::new(zone)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
            && jiff::tz::TimeZone::get(zone).is_ok(),
        "budget.timezone is not a known IANA timezone",
    )?;
    let state = value
        .get("state")
        .map_or_else(
            || Some(log.parent()?.join("budget.json")),
            |value| Some(PathBuf::from(value.as_str()?)),
        )
        .filter(|path| path.is_absolute())
        .ok_or("budget.state must be an absolute path")?;
    if let Some(event_log) = value.get("event_log") {
        require(
            event_log
                .as_str()
                .is_some_and(|path| Path::new(path).is_absolute()),
            "budget.event_log must be an absolute path",
        )?;
    }
    for key in ["max_input_tokens", "max_output_tokens"] {
        if let Some(count) = value.get(key) {
            require(
                count.as_u64().is_some_and(|count| count > 0),
                format!("budget.{key} must be a positive integer"),
            )?;
        }
    }
    let prices = object(&value["prices"]).ok_or("budget.prices must be a non-empty object")?;
    for (model, price) in prices {
        require(
            !model.is_empty(),
            "budget price model names must be strings",
        )?;
        require(
            price.as_object().is_some_and(|price| {
                price.len() == 2 && price.contains_key("input") && price.contains_key("output")
            }),
            format!("budget price for {model} needs input and output"),
        )?;
        let input = number(&price["input"])
            .ok_or_else(|| format!("budget price for {model} must be numeric"))?;
        let output = number(&price["output"])
            .ok_or_else(|| format!("budget price for {model} must be numeric"))?;
        require(
            input >= 0.0 && output >= 0.0,
            format!("budget price for {model} must not be negative"),
        )?;
    }
    Ok(Some((prices, state)))
}

fn validate_state(state: &Value) -> std::result::Result<(), String> {
    require(state.is_object(), "budget state must be an object")?;
    let money = ["limit_usd", "spent_usd", "reserved_usd", "held_usd"];
    for field in ["period"]
        .into_iter()
        .chain(money)
        .chain(["requests", "warnings", "warning_sent"])
    {
        require(
            state.get(field).is_some(),
            format!("budget state is missing {field}"),
        )?;
    }
    for field in money {
        require(
            state[field]
                .as_f64()
                .is_some_and(|value| value.is_finite() && value >= 0.0),
            format!("budget state {field} is invalid"),
        )?;
    }
    Ok(())
}

pub(crate) fn load_model_policy(path: &Path) -> Result<Option<(String, JsonMap)>> {
    match path.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(platform::path_error(error, path)),
        Ok(_) => (),
    }
    let data = read_config(path)
        .map_err(|error| Failure::refused(format!("Cannot read host proxy policy: {error}")))?;
    let models = &data["models"];
    if models.is_null() {
        return Ok(None);
    }
    if !models.is_object() {
        return Err(Failure::refused(
            "Host proxy policy has an invalid models object",
        ));
    }
    let default = text(&models["default"])
        .ok_or_else(|| Failure::refused("Host proxy policy has no default model"))?;
    let allow = object(&models["allow"])
        .ok_or_else(|| Failure::refused("Host proxy policy has no allow map"))?;
    for names in allow.values() {
        let names = names
            .as_array()
            .ok_or_else(|| Failure::refused("Host proxy policy has an invalid allow entry"))?;
        if !names.iter().all(|name| text(name).is_some()) {
            return Err(Failure::refused("Host proxy policy has an invalid VM name"));
        }
    }
    Ok(Some((default.to_owned(), allow.clone())))
}

pub fn model_policy(path: &Path, vm: Option<&str>, as_json: bool) -> Result<u8> {
    let Some((default, allow)) = load_model_policy(path)? else {
        println!("Host proxy model policy: not configured");
        return Ok(0);
    };
    let result = if let Some(vm) = vm {
        let mut allowed: Vec<_> = allow
            .iter()
            .filter(|(_, names)| {
                names
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|name| name == "*" || name == vm)
            })
            .map(|(model, _)| model.as_str())
            .collect();
        allowed.sort_unstable();
        if !as_json {
            println!("Default model: {default}");
            println!(
                "Allowed for {vm}: {}",
                if allowed.is_empty() {
                    "none".into()
                } else {
                    allowed.join(", ")
                }
            );
        }
        json!({"allowed": allowed, "default": default, "vm": vm})
    } else {
        let mut result = json!({"allow": allow, "default": default});
        result.sort_all_objects();
        if !as_json {
            println!("Default model: {default}");
            for (model, names) in result["allow"].as_object().unwrap() {
                let names: Vec<_> = names
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                println!(
                    "{model}: {}",
                    if names.is_empty() {
                        "none".into()
                    } else {
                        names.join(", ")
                    }
                );
            }
        }
        result
    };
    if as_json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    }
    Ok(0)
}
