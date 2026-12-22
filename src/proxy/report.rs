use crate::{cli::Result as CliResult, platform};
use clap::{Arg, ArgMatches, Command, value_parser};
use jiff::{Timestamp, tz::TimeZone};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

const DEFAULT_PRICES: &str = include_str!("model-prices.json");

pub fn command() -> Command {
    let path = |name| {
        Arg::new(name)
            .long(name)
            .value_parser(value_parser!(PathBuf))
    };
    Command::new("model-usage-report")
        .arg(path("proxy-log").default_value("/var/log/vmnook-model-proxy/requests.jsonl"))
        .arg(path("provider-csv"))
        .arg(Arg::new("month").long("month").required(true))
        .arg(Arg::new("tz").long("tz").default_value("UTC"))
        .arg(path("prices"))
        .arg(path("json-out"))
        .arg(path("markdown-out"))
}

pub fn dispatch(args: &ArgMatches) -> CliResult<u8> {
    let month = args.get_one::<String>("month").unwrap();
    let tz = args.get_one::<String>("tz").unwrap();
    let path = |name| args.get_one::<PathBuf>(name).map(PathBuf::as_path);
    let params = (|| {
        let (year, number) = month
            .split_once('-')
            .ok_or("--month must be a valid YYYY-MM")?;
        if year.len() != 4
            || number.len() != 2
            || !year
                .bytes()
                .chain(number.bytes())
                .all(|b| b.is_ascii_digit())
            || !year
                .parse::<u16>()
                .is_ok_and(|value| (1..=9999).contains(&value))
            || !number
                .parse::<u8>()
                .is_ok_and(|value| (1..=12).contains(&value))
        {
            return Err("--month must be a valid YYYY-MM".into());
        }
        let zone = TimeZone::get(tz).map_err(|_| format!("No time zone found with key {tz}"))?;
        let prices = read_prices(path("prices"))?;
        let report = build(
            path("proxy-log").unwrap(),
            path("provider-csv"),
            month,
            tz,
            &zone,
            &prices,
        )?;
        Ok::<_, String>(report)
    })();
    let report = match params {
        Ok(report) => report,
        Err(error) => {
            eprintln!("model-usage-report: {error}");
            return Ok(2);
        }
    };
    let markdown = markdown(&report);
    if let Some(path) = path("json-out") {
        let mut report = report;
        report.sort_all_objects();
        let data = crate::json::python_json(&report, true)?;
        write(path, &data)?;
    }
    if let Some(path) = path("markdown-out") {
        write(path, &markdown)?;
    }
    if path("json-out").is_none() && path("markdown-out").is_none() {
        print!("{markdown}");
    }
    Ok(0)
}

fn write(path: &Path, data: &str) -> CliResult<()> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    platform::write_atomic(
        &parent.join(path.file_name().unwrap_or_default()),
        data.as_bytes(),
        0o600,
    )
}

fn read_prices(path: Option<&Path>) -> Result<Value, String> {
    let contents = match path {
        Some(path) => fs::read_to_string(path)
            .map_err(|error| format!("cannot read price table {}: {error}", path.display()))?,
        None => DEFAULT_PRICES.into(),
    };
    let mut prices: Value = serde_json::from_str(&contents)
        .map_err(|error| format!("cannot read price table: {error}"))?;
    if !prices.is_object() {
        return Err("price table must be a JSON object".into());
    }
    if super::text(&prices["version"]).is_none() {
        return Err("price table needs a version".into());
    }
    if prices.get("currency").is_none() {
        prices["currency"] = json!("USD");
    }
    if super::text(&prices["currency"]).is_none() {
        return Err("price table needs a currency".into());
    }
    let models = prices["models"]
        .as_object_mut()
        .ok_or("price table needs a models object")?;
    for (name, value) in models {
        if name.is_empty() {
            return Err("price table model names must be non-empty strings".into());
        }
        if !value.is_object() {
            return Err(format!("price for {name} must be an object"));
        }
        let number = |key| {
            super::number(&value[key])
                .ok_or_else(|| format!("price for {name} needs numeric input and output"))
        };
        let (input, output) = (number("input")?, number("output")?);
        if input < 0.0 || output < 0.0 {
            return Err(format!("price for {name} must not be negative"));
        }
        *value = json!({"input":input,"output":output});
    }
    Ok(prices)
}

#[derive(Clone, Serialize)]
struct Group {
    requests: i128,
    input_tokens: i128,
    output_tokens: i128,
    total_tokens: i128,
    cost: f64,
    cost_known: bool,
    uncertain: u64,
    usage_unknown: u64,
    unknown_price: bool,
}

impl Default for Group {
    fn default() -> Self {
        Self {
            requests: 0,
            input_tokens: 0,
            output_tokens: 0,
            total_tokens: 0,
            cost: 0.0,
            cost_known: true,
            uncertain: 0,
            usage_unknown: 0,
            unknown_price: false,
        }
    }
}

impl Group {
    fn add(&mut self, other: &Self) {
        self.requests = self.requests.saturating_add(other.requests);
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.total_tokens = self.total_tokens.saturating_add(other.total_tokens);
        self.cost += other.cost;
        self.cost_known &= other.cost_known;
        self.uncertain += other.uncertain;
        self.usage_unknown += other.usage_unknown;
        self.unknown_price |= other.unknown_price;
    }
}

fn local_date(timestamp: &str, zone: &TimeZone) -> Option<String> {
    let timestamp = timestamp.trim().replace(' ', "T");
    let time: Timestamp = timestamp.parse().ok().or_else(|| {
        format!(
            "{}Z",
            if timestamp.len() == 10 {
                format!("{timestamp}T00:00:00")
            } else {
                timestamp
            }
        )
        .parse()
        .ok()
    })?;
    Some(time.to_zoned(zone.clone()).date().to_string())
}

fn proxy(path: &Path, month: &str, zone: &TimeZone, prices: &Value) -> Result<Value, String> {
    let file = File::open(path)
        .map_err(|error| format!("cannot read proxy log {}: {error}", path.display()))?;
    let mut seen = HashMap::new();
    let mut dlp_blocks = 0u64;
    let mut dlp_masked = 0u64;
    let mut totals = Group::default();
    let mut by_vm = BTreeMap::<String, Group>::new();
    let mut by_model = BTreeMap::<String, Group>::new();
    let mut by_pair = BTreeMap::<(String, String), Group>::new();
    let mut by_day = BTreeMap::<String, Group>::new();
    let mut unknown = BTreeSet::new();
    let (mut lines, mut invalid, mut outside, mut duplicates, mut conflicts, mut mismatches) =
        (0, 0, 0, 0, 0, 0);
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|_| "cannot read proxy log")?;
        if line.trim().is_empty() {
            continue;
        }
        lines += 1;
        let Ok::<Value, _>(mut entry) = serde_json::from_str(&line) else {
            invalid += 1;
            continue;
        };
        let Some((id, date)) = super::text(&entry["request_id"])
            .zip(entry["ts"].as_str().and_then(|time| local_date(time, zone)))
        else {
            invalid += 1;
            continue;
        };
        if !date.starts_with(month) {
            outside += 1;
            continue;
        }
        let id = id.to_owned();
        entry.sort_all_objects();
        let blocked = entry["dlp"]["decision"] == "block";
        let model = if blocked {
            Some("")
        } else {
            super::text(&entry["model"])
        };
        let Some((vm, model)) = super::text(&entry["vm"]).zip(model) else {
            invalid += 1;
            continue;
        };
        let usage = &entry["usage"];
        let counts = ["input_tokens", "output_tokens", "total_tokens"].map(|key| {
            let count = &usage[key];
            if count.is_null() {
                Ok(None)
            } else {
                count
                    .as_number()
                    .and_then(|value| value.to_string().parse::<i128>().ok())
                    .filter(|value| *value >= 0)
                    .map(Some)
                    .ok_or(())
            }
        });
        let [Ok(input), Ok(output), Ok(mut total)] = counts else {
            invalid += 1;
            continue;
        };
        if !usage.is_object() && !usage.is_null() {
            invalid += 1;
            continue;
        }
        let Some(uncertain) = entry.get("uncertain").map_or(Some(false), Value::as_bool) else {
            invalid += 1;
            continue;
        };
        let digest = crate::identity::sha256(entry.to_string().as_bytes());
        if let Some(prior) = seen.get(&id) {
            duplicates += 1;
            conflicts += u64::from(prior != &digest);
            continue;
        }
        seen.insert(id, digest);
        if blocked {
            dlp_blocks += 1;
            continue;
        }
        if entry["dlp"]["decision"] == "mask" {
            dlp_masked += 1;
        }
        let usage_unknown = u64::from(input.is_none() || output.is_none() || total.is_none());
        if let (Some(input), Some(output), Some(reported)) = (input, output, total) {
            let sum = input.saturating_add(output);
            if reported != sum {
                mismatches += 1;
                total = Some(sum);
            }
        }
        let price = &prices["models"][model];
        let unknown_price = price.is_null();
        if unknown_price {
            unknown.insert(model.to_owned());
        }
        let cost = input
            .zip(output)
            .filter(|_| !unknown_price)
            .map(|(input, output)| {
                input as f64 / 1e6 * price["input"].as_f64().unwrap()
                    + output as f64 / 1e6 * price["output"].as_f64().unwrap()
            });
        let group = Group {
            requests: 1,
            input_tokens: input.unwrap_or(0),
            output_tokens: output.unwrap_or(0),
            total_tokens: total.unwrap_or(0),
            cost: cost.unwrap_or(0.0),
            cost_known: cost.is_some(),
            uncertain: u64::from(uncertain),
            usage_unknown,
            unknown_price,
        };
        totals.add(&group);
        by_vm.entry(vm.into()).or_default().add(&group);
        by_model.entry(model.into()).or_default().add(&group);
        by_pair
            .entry((vm.into(), model.into()))
            .or_default()
            .add(&group);
        by_day.entry(date).or_default().add(&group);
    }
    let pairs: Vec<_> = by_pair
        .into_iter()
        .map(|((vm, model), group)| {
            let mut group = json!(group);
            group["vm"] = json!(vm);
            group["model"] = json!(model);
            group
        })
        .collect();
    let mut result = json!(totals);
    if dlp_blocks + dlp_masked > 0 {
        result["dlp"] = json!({"blocked":dlp_blocks,"masked":dlp_masked});
    }
    result.as_object_mut().unwrap().extend(json!({
        "lines":lines,"invalid_lines":invalid,"outside_month":outside,"duplicates":duplicates,"conflicts":conflicts,
        "total_mismatch":mismatches,"unknown_price":unknown,"by_vm":by_vm,"by_model":by_model,"by_vm_model":pairs,"by_day":by_day
    }).as_object().unwrap().clone());
    Ok(result)
}

fn provider(path: &Path, month: &str, zone: &TimeZone) -> Result<Value, String> {
    let file = File::open(path)
        .map_err(|error| format!("cannot read provider CSV {}: {error}", path.display()))?;
    let mut csv = csv::ReaderBuilder::new().flexible(true).from_reader(file);
    let header = csv
        .headers()
        .map_err(|_| "provider CSV is missing required columns")?
        .clone();
    let indices = [
        "day",
        "model",
        "requests",
        "input_tokens",
        "output_tokens",
        "cache_read_tokens",
        "cache_write_5m_tokens",
        "cache_write_1h_tokens",
        "cost_usd",
    ]
    .map(|column| {
        header
            .iter()
            .position(|name| name == column)
            .ok_or("provider CSV is missing required columns")
    });
    let [
        Ok(day),
        Ok(model),
        Ok(requests),
        Ok(input),
        Ok(output),
        Ok(cache_read),
        Ok(cache_a),
        Ok(cache_b),
        Ok(cost),
    ] = indices
    else {
        return Err("provider CSV is missing required columns".into());
    };
    let (mut rows, mut outside) = (0, 0);
    let mut total = Group::default();
    let mut read = 0i128;
    let mut write = 0i128;
    let mut models = BTreeMap::<String, (Group, i128, i128)>::new();
    for row in csv.records() {
        let row = row.map_err(|_| "cannot read provider CSV row")?;
        let field = |key| row.get(key).unwrap_or("").trim();
        if !local_date(field(day), zone)
            .ok_or("provider CSV has an invalid day")?
            .starts_with(month)
        {
            outside += 1;
            continue;
        }
        rows += 1;
        let model = field(model);
        if model.is_empty() {
            continue;
        }
        let numeric = |key| {
            let value = field(key);
            if value.is_empty() {
                Ok(0i128)
            } else {
                value
                    .parse()
                    .map_err(|_| "provider CSV has a non-numeric value")
            }
        };
        let (input, output) = (numeric(input)?, numeric(output)?);
        let now_read = numeric(cache_read)?;
        let now_write = numeric(cache_a)?.saturating_add(numeric(cache_b)?);
        let cost = if field(cost).is_empty() {
            0.0
        } else {
            field(cost)
                .parse::<f64>()
                .ok()
                .filter(|cost| cost.is_finite())
                .ok_or("provider CSV has a non-numeric value")?
        };
        let group = Group {
            requests: numeric(requests)?,
            input_tokens: input,
            output_tokens: output,
            total_tokens: input.saturating_add(output),
            cost,
            ..Group::default()
        };
        let (aggregate, total_read, total_write) = models.entry(model.into()).or_default();
        aggregate.add(&group);
        *total_read = total_read.saturating_add(now_read);
        *total_write = total_write.saturating_add(now_write);
        total.add(&group);
        read = read.saturating_add(now_read);
        write = write.saturating_add(now_write);
    }
    let models: BTreeMap<_, _> = models
        .into_iter()
        .map(|(name, (data, reads, writes))| {
            let mut data = json!(data);
            data["cache_read_tokens"] = json!(reads);
            data["cache_write_tokens"] = json!(writes);
            (name, data)
        })
        .collect();
    Ok(json!({
        "rows":rows,"outside_month":outside,"requests":total.requests,"cost":total.cost,"by_model":models,
        "input_tokens":total.input_tokens,"output_tokens":total.output_tokens,"total_tokens":total.total_tokens,
        "cache_read_tokens":read,"cache_write_tokens":write,
    }))
}

fn build(
    log: &Path,
    csv: Option<&Path>,
    month: &str,
    tz: &str,
    zone: &TimeZone,
    prices: &Value,
) -> Result<Value, String> {
    let proxy = proxy(log, month, zone, prices)?;
    let mut notes = Vec::new();
    let (provider, reconciliation) = if let Some(csv) = csv {
        let provider = provider(csv, month, zone)?;
        let delta = |key: &str| {
            let number = |value: &Value| value[key].to_string().parse::<i128>().unwrap_or_default();
            number(&provider).saturating_sub(number(&proxy))
        };
        let reconciliation = json!({
            "comparable":false,"requests_delta":delta("requests"),"total_tokens_delta":delta("total_tokens"),
            "cost_delta":provider["cost"].as_f64().unwrap() - proxy["cost"].as_f64().unwrap(),
        });
        notes.push("Provider CSV is an independent aggregate for all traffic. It has no per-key split for the shared host key, so it reconciles the total, not per-VM rows; the delta is expected.".into());
        (provider, reconciliation)
    } else {
        (Value::Null, Value::Null)
    };
    if let Some(stats) = proxy.get("dlp") {
        notes.push(format!(
            "DLP blocked {} local attempts (excluded from request counts) and masked {} payloads.",
            stats["blocked"], stats["masked"]
        ));
    }
    let unknown = unknown_prices(&proxy);
    if !unknown.is_empty() {
        notes.push(format!(
            "Models without a price are reported with tokens and unknown cost: {unknown}"
        ));
    }
    if proxy["usage_unknown"].as_u64().unwrap_or(0) > 0 {
        notes.push(
            "Some proxy records have no usage; they are counted as requests, not as zero tokens."
                .into(),
        );
    }
    notes.push("Proxy cost uses the versioned price table and input/output tokens only; provider CSV cost includes cache, peak and long-context pricing. The two cost columns are not like-for-like. Neither is cash; the Go subscription is a fixed monthly price and allowance is reported separately.".into());
    notes.push(
        "The report contains no prompts, bodies, keys, source addresses or account identifiers."
            .into(),
    );
    let generated = format!("{:.0}", Timestamp::now()).replace('Z', "+00:00");
    Ok(json!({
        "month":month,"timezone":tz,"generated_at":generated,"notes":notes,"proxy":proxy,"provider":provider,
        "reconciliation":reconciliation,"prices":{"version":prices["version"],"currency":prices["currency"],"unit":"per_1m_tokens"}
    }))
}

fn unknown_prices(proxy: &Value) -> String {
    proxy["unknown_price"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn cost(group: &Value) -> String {
    let cost = group["cost"].as_f64().unwrap_or_default();
    if group["cost_known"] == true {
        format!("{cost:.6}")
    } else if cost != 0.0 {
        format!("{cost:.6} + unknown")
    } else {
        "unknown".into()
    }
}

fn markdown(report: &Value) -> String {
    use std::fmt::Write as _;
    let month = report["month"].as_str().unwrap();
    let timezone = report["timezone"].as_str().unwrap();
    let date = report["generated_at"].as_str().unwrap();
    let prices = report["prices"]["version"].as_str().unwrap();
    let currency = report["prices"]["currency"].as_str().unwrap();
    let proxy = &report["proxy"];
    let mut out = format!(
        "# Model usage — {month}\n\nTimezone: `{timezone}`. Generated: `{date}`.\nPrice table: `{prices}` ({currency}, per 1M tokens).\n\n"
    );
    let totals = |group: &Value| {
        format!(
            "{} | {} | {} | {} | {}",
            group["requests"],
            group["input_tokens"],
            group["output_tokens"],
            group["total_tokens"],
            cost(group)
        )
    };
    out.push_str("## Totals\n\n| Requests | Input | Output | Total | Cost (table) | Uncertain | No usage |\n|---:|---:|---:|---:|---:|---:|---:|\n");
    writeln!(
        out,
        "| {} | {} | {} |",
        totals(proxy),
        proxy["uncertain"],
        proxy["usage_unknown"]
    )
    .unwrap();
    out.push_str("\n## Per VM\n\n| VM | Requests | Input | Output | Total | Cost (table) | Uncertain | No usage |\n|---|---:|---:|---:|---:|---:|---:|---:|\n");
    for (vm, data) in proxy["by_vm"].as_object().unwrap() {
        writeln!(
            out,
            "| {vm} | {} | {} | {} |",
            totals(data),
            data["uncertain"],
            data["usage_unknown"]
        )
        .unwrap();
    }
    out.push_str("\n## Per VM × model\n\n| VM | Model | Requests | Input | Output | Total | Cost (table) |\n|---|---|---:|---:|---:|---:|---:|\n");
    for data in proxy["by_vm_model"].as_array().unwrap() {
        writeln!(
            out,
            "| {} | {} | {} |",
            data["vm"].as_str().unwrap(),
            data["model"].as_str().unwrap(),
            totals(data)
        )
        .unwrap();
    }
    out.push_str("\n## Per model\n\n| Model | Requests | Input | Output | Total | Cost (table) | Unknown price |\n|---|---:|---:|---:|---:|---:|---|\n");
    for (model, data) in proxy["by_model"].as_object().unwrap() {
        writeln!(
            out,
            "| {model} | {} | {} |",
            totals(data),
            if data["unknown_price"] == true {
                "yes"
            } else {
                "no"
            }
        )
        .unwrap();
    }
    let provider = &report["provider"];
    if let Some(models) = provider["by_model"].as_object() {
        out.push_str("\n## Provider aggregate (independent)\n\n| Model | Requests | Input | Output | Total | Cache read | Cache write | Cost (CSV) |\n|---|---:|---:|---:|---:|---:|---:|---:|\n");
        for (model, data) in models {
            writeln!(
                out,
                "| {model} | {} | {} | {} | {} | {} | {} | {:.6} |",
                data["requests"],
                data["input_tokens"],
                data["output_tokens"],
                data["total_tokens"],
                data["cache_read_tokens"],
                data["cache_write_tokens"],
                data["cost"].as_f64().unwrap_or_default()
            )
            .unwrap();
        }
        let recon = &report["reconciliation"];
        let int = |key: &str| recon[key].to_string().parse::<i128>().unwrap_or_default();
        writeln!(
            out,
            "\nProvider total: **{} requests**, **{} tokens**, **{:.6} USD** CSV cost.\n",
            provider["requests"],
            provider["total_tokens"],
            provider["cost"].as_f64().unwrap_or_default()
        )
        .unwrap();
        out.push_str(
            "### Reconciliation\n\n| Metric | Proxy | Provider | Delta |\n|---|---:|---:|---:|\n",
        );
        writeln!(
            out,
            "| Requests | {} | {} | {:+} |",
            proxy["requests"],
            provider["requests"],
            int("requests_delta")
        )
        .unwrap();
        writeln!(
            out,
            "| Total tokens | {} | {} | {:+} |",
            proxy["total_tokens"],
            provider["total_tokens"],
            int("total_tokens_delta")
        )
        .unwrap();
        writeln!(
            out,
            "| Cost (table vs CSV) | {:.6} | {:.6} | {:+.6} |",
            proxy["cost"].as_f64().unwrap_or_default(),
            provider["cost"].as_f64().unwrap_or_default(),
            recon["cost_delta"].as_f64().unwrap_or_default()
        )
        .unwrap();
        out.push_str("\nProvider scope is all traffic; deltas are expected. Compare as an independent aggregate, not as a per-VM split.\n");
    }
    let unknown = unknown_prices(proxy);
    writeln!(out, "\n## Data quality\n\n- Proxy lines: {}; duplicates: {}; conflicts: {}; invalid: {}; outside month: {}.",
        proxy["lines"], proxy["duplicates"], proxy["conflicts"], proxy["invalid_lines"], proxy["outside_month"]).unwrap();
    writeln!(
        out,
        "- Unknown price: {}.\n- Total-token mismatches: {} (input+output used).\n\n## Notes\n",
        if unknown.is_empty() { "none" } else { &unknown },
        proxy["total_mismatch"]
    )
    .unwrap();
    for note in report["notes"].as_array().unwrap() {
        writeln!(out, "- {}", note.as_str().unwrap()).unwrap();
    }
    out
}
