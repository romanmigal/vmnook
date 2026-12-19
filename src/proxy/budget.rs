use super::{number, optional_number, parse_budget};
use crate::{cli::Failure, platform};
use jiff::{Timestamp, tz::TimeZone};
use serde_json::{Value, json};
use std::fs::{File, OpenOptions, create_dir_all};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub(super) fn timestamp() -> String {
    format!("{:.3}", Timestamp::now())
}

pub(super) fn append(path: &Path) -> io::Result<File> {
    create_dir_all(
        path.parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    if !info.is_file() || info.uid() != unsafe { libc::geteuid() } || info.nlink() != 1 {
        return Err(io::Error::other("expected a single owned log file"));
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

pub(super) fn log(mut file: &File, record: &Value) {
    if file.write_all(format!("{record}\n").as_bytes()).is_err() {
        eprintln!("model-proxy: metadata write failed");
    }
}

#[derive(Debug)]
pub(super) struct Denial(pub u16, pub String);

pub(super) struct Reservation {
    id: String,
    period: String,
    amount: f64,
    model: String,
    vm: String,
}

struct State {
    data: Value,
    failed: bool,
}

pub(super) struct Budget {
    state: Mutex<State>,
    path: PathBuf,
    events: File,
    _lock: File,
    zone: TimeZone,
    monthly: f64,
    warning: f64,
    input_limit: u64,
    output_limit: u64,
    prices: Value,
}

pub(super) fn read_state(path: &Path) -> Result<Option<Value>, String> {
    let file = match platform::open_owned(path, 0o077, true) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("budget state cannot be read safely".into()),
    };
    let bytes =
        platform::read_bounded(file, 64 << 10).map_err(|_| "budget state cannot be read")?;
    let data: Value = serde_json::from_slice(&bytes).map_err(|_| "budget state cannot be read")?;
    super::validate_state(&data)?;
    let valid = data["period"].as_str().is_some_and(|period| {
        let bytes = period.as_bytes();
        bytes.len() == 7
            && bytes[4] == b'-'
            && bytes[..4].iter().all(u8::is_ascii_digit)
            && period[5..]
                .parse::<u8>()
                .is_ok_and(|month| (1..=12).contains(&month))
    });
    if !valid
        || !data["requests"].is_u64()
        || !data["warnings"].is_u64()
        || !data["warning_sent"].is_boolean()
    {
        return Err("budget state fields are invalid".into());
    }
    Ok(Some(data))
}

impl Budget {
    pub(super) fn open(config: &Value, log: &Path, now: Timestamp) -> Result<Option<Self>, String> {
        let Some((_, path)) = parse_budget(config, log)? else {
            return Ok(None);
        };
        let parent = path.parent().ok_or("invalid budget state directory")?;
        let zone = TimeZone::get(config["timezone"].as_str().unwrap_or("UTC"))
            .map_err(|_| "budget.timezone is not a known IANA timezone")?;
        create_dir_all(parent).map_err(|_| "budget state directory cannot be created")?;
        let lock_path = path.with_file_name(format!(
            "{}.lock",
            path.file_name().unwrap().to_string_lossy()
        ));
        let lock = platform::lock_file(&lock_path, libc::LOCK_EX | libc::LOCK_NB, true)
            .map_err(|_| "budget state lock is unavailable")?;
        let monthly = number(&config["monthly_usd"]).unwrap();
        let data = read_state(&path)?.unwrap_or_else(|| new_state(&period(&zone, now), monthly));
        let events = config["event_log"]
            .as_str()
            .map(PathBuf::from)
            .unwrap_or_else(|| parent.join("budget-events.jsonl"));
        let events = append(&events).map_err(|_| "budget event log cannot be opened")?;
        let mut budget = Self {
            state: Mutex::new(State {
                data,
                failed: false,
            }),
            path,
            events,
            _lock: lock,
            zone,
            monthly,
            warning: optional_number(config, "warn_at", 0.8).unwrap() * monthly,
            input_limit: config["max_input_tokens"].as_u64().unwrap_or(200000),
            output_limit: config["max_output_tokens"].as_u64().unwrap_or(400000),
            prices: config["prices"].clone(),
        };
        budget.recover(now)?;
        Ok(Some(budget))
    }

    fn recover(&mut self, now: Timestamp) -> Result<(), String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "budget state is unavailable")?;
        state.data["limit_usd"] = json!(self.monthly);
        self.rollover(&mut state, now).map_err(|error| error.1)?;
        let amount = money(&state.data, "reserved_usd");
        if amount > 0.0 {
            state.data["held_usd"] = json!(money(&state.data, "held_usd") + amount);
            state.data["reserved_usd"] = json!(0.0);
        }
        self.save(&mut state).map_err(|error| error.1)?;
        if amount > 0.0 {
            self.event(&state, "restart_hold", json!({"amount_usd": amount}));
        }
        Ok(())
    }

    pub(super) fn output_cap(&self, path: &str, body: &Value) -> Result<u64, Denial> {
        let chat = path.ends_with("/chat/completions");
        let cap = match (body.get("max_tokens"), body.get("max_completion_tokens")) {
            (Some(value), None) => Some(("max_tokens", value)),
            (None, Some(value)) if chat => Some(("max_completion_tokens", value)),
            _ => None,
        };
        let Some((key, value)) = cap.filter(|_| body.get("max_output_tokens").is_none()) else {
            return Err(Denial(
                400,
                "send exactly one output cap supported by the route".into(),
            ));
        };
        let output = value
            .as_u64()
            .filter(|value| *value > 0)
            .ok_or_else(|| Denial(400, format!("{key} must be a positive integer")))?;
        if output > self.output_limit {
            return Err(Denial(
                400,
                format!(
                    "requested output {output} exceeds the budget output bound {}",
                    self.output_limit
                ),
            ));
        }
        for key in ["n", "best_of", "num_return_sequences"] {
            if body.get(key).is_some_and(|value| value.as_u64() != Some(1)) {
                return Err(Denial(400, format!("{key} must be 1 with a budget")));
            }
        }
        Ok(output)
    }

    pub(super) fn reserve(
        &self,
        vm: &str,
        model: Option<&str>,
        output: u64,
        bytes: usize,
        id: &str,
        now: Timestamp,
    ) -> Result<Reservation, Denial> {
        let mut state = self.state.lock().map_err(|_| unavailable())?;
        if state.failed {
            return Err(unavailable());
        }
        self.rollover(&mut state, now)?;
        let model = model
            .filter(|model| !model.is_empty())
            .ok_or_else(|| Denial(400, "request model is missing".into()))?;
        if self.prices.get(model).is_none() {
            return Err(Denial(
                402,
                format!("no price is configured for model {model}"),
            ));
        }
        if bytes as u64 > self.input_limit {
            return Err(Denial(
                413,
                "request is larger than the budget input bound".into(),
            ));
        }
        let amount = self.cost(model, bytes as u64, output);
        let projected = used(&state.data) + amount;
        if !projected.is_finite() || projected > self.monthly + 1e-12 {
            self.warn(&mut state, projected);
            self.save(&mut state)?;
            return Err(Denial(402, "monthly model budget is exhausted".into()));
        }
        state.data["reserved_usd"] = json!(money(&state.data, "reserved_usd") + amount);
        increment(&mut state.data, "requests");
        self.warn(&mut state, projected);
        self.save(&mut state)?;
        Ok(Reservation {
            id: id.into(),
            period: state.data["period"].as_str().unwrap().into(),
            amount,
            model: model.into(),
            vm: vm.into(),
        })
    }

    pub(super) fn reconcile(&self, reservation: &Reservation, record: &Value, now: Timestamp) {
        if self.finish(reservation, record, now).is_err() {
            eprintln!("model-proxy: budget reconcile failed");
        }
    }

    fn finish(
        &self,
        reservation: &Reservation,
        record: &Value,
        now: Timestamp,
    ) -> Result<(), Denial> {
        let mut state = self.state.lock().map_err(|_| unavailable())?;
        if state.failed {
            return Err(unavailable());
        }
        self.rollover(&mut state, now)?;
        if reservation.period != state.data["period"].as_str().unwrap() {
            if state.data["previous"]["period"] == reservation.period {
                let previous = &mut state.data["previous"];
                previous["reserved_usd"] =
                    json!((money(previous, "reserved_usd") - reservation.amount).max(0.0));
                previous["held_usd"] = json!(money(previous, "held_usd") + reservation.amount);
                self.save(&mut state)?;
            }
            self.event(&state, "previous_hold", json!({"amount_usd": reservation.amount, "request_id": reservation.id, "vm": reservation.vm}));
            return Ok(());
        }
        state.data["reserved_usd"] =
            json!((money(&state.data, "reserved_usd") - reservation.amount).max(0.0));
        let status = record["upstream_status"].as_u64().unwrap_or(0);
        let uncertain = record["uncertain"] == true;
        let mut event = json!({"amount_usd": reservation.amount, "request_id": reservation.id, "model": reservation.model, "error": record["error"]});
        let tokens = record["usage"]["input_tokens"]
            .as_u64()
            .zip(record["usage"]["output_tokens"].as_u64());
        let kind = if !uncertain
            && (200..300).contains(&status)
            && let Some((input, output)) = tokens
            && let actual = self.cost(&reservation.model, input, output)
            && (money(&state.data, "spent_usd") + actual).is_finite()
        {
            state.data["spent_usd"] = json!(money(&state.data, "spent_usd") + actual);
            if actual > reservation.amount + 1e-12 {
                event["amount_usd"] = json!(actual);
                event["reserved_usd"] = json!(reservation.amount);
                Some("over_reservation")
            } else {
                None
            }
        } else if !uncertain && ((400..500).contains(&status) || record["error"] == "connect") {
            Some("released")
        } else {
            state.data["held_usd"] = json!(money(&state.data, "held_usd") + reservation.amount);
            Some("held")
        };
        // reserve() enforces the limit. Other in-flight requests still need to settle.
        let used = used(&state.data);
        self.warn(&mut state, used);
        self.save(&mut state)?;
        if let Some(kind) = kind {
            self.event(&state, kind, event);
        }
        Ok(())
    }

    fn cost(&self, model: &str, input: u64, output: u64) -> f64 {
        let price = &self.prices[model];
        input as f64 / 1e6 * number(&price["input"]).unwrap()
            + output as f64 / 1e6 * number(&price["output"]).unwrap()
    }

    fn rollover(&self, state: &mut State, now: Timestamp) -> Result<(), Denial> {
        let period = period(&self.zone, now);
        // A slow request or a clock correction must never reset a newer ledger.
        if state.data["period"].as_str().unwrap() >= period.as_str() {
            return Ok(());
        }
        let previous = json!({
            "period": state.data["period"], "spent_usd": state.data["spent_usd"],
            "reserved_usd": state.data["reserved_usd"], "held_usd": state.data["held_usd"],
            "requests": state.data["requests"], "warnings": state.data["warnings"]
        });
        state.data = new_state(&period, self.monthly);
        state.data["previous"] = previous.clone();
        self.save(state)?;
        self.event(state, "period_rollover", json!({"previous": previous}));
        Ok(())
    }

    fn save(&self, state: &mut State) -> Result<(), Denial> {
        state.data["updated"] = json!(timestamp());
        if let Err(Failure { .. }) = platform::write_json(&self.path, &state.data) {
            state.failed = true;
            return Err(unavailable());
        }
        Ok(())
    }

    fn warn(&self, state: &mut State, used: f64) {
        if state.data["warning_sent"] == false && used >= self.warning {
            state.data["warning_sent"] = json!(true);
            increment(&mut state.data, "warnings");
            self.event(
                state,
                "warning",
                json!({"threshold_usd": self.warning, "used_usd": used}),
            );
        }
    }

    fn event(&self, state: &State, kind: &str, detail: Value) {
        let mut event = json!({
            "ts": timestamp(), "type":kind, "period":state.data["period"],
            "limit_usd":self.monthly, "spent_usd":state.data["spent_usd"],
            "reserved_usd":state.data["reserved_usd"], "held_usd":state.data["held_usd"],
        });
        event
            .as_object_mut()
            .unwrap()
            .extend(detail.as_object().unwrap().clone());
        log(&self.events, &event);
    }
}

fn period(zone: &TimeZone, now: Timestamp) -> String {
    let time = now.to_zoned(zone.clone());
    format!("{:04}-{:02}", time.year(), time.month())
}

fn new_state(period: &str, monthly: f64) -> Value {
    json!({
        "period":period, "limit_usd":monthly, "spent_usd":0.0, "reserved_usd":0.0,
        "held_usd":0.0, "requests":0, "warnings":0, "warning_sent":false, "previous":null,
    })
}

fn money(state: &Value, key: &str) -> f64 {
    state[key].as_f64().unwrap_or_default()
}

fn used(state: &Value) -> f64 {
    money(state, "spent_usd") + money(state, "held_usd") + money(state, "reserved_usd")
}

fn increment(state: &mut Value, key: &str) {
    state[key] = json!(state[key].as_u64().unwrap().saturating_add(1));
}

fn unavailable() -> Denial {
    Denial(503, "budget state is unavailable".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(root: &Path, now: Timestamp) -> Budget {
        let config = json!({
            "monthly_usd": 1.0,
            "prices": {"model": {"input": 0.0, "output": 1000.0}},
        });
        Budget::open(&config, &root.join("usage.jsonl"), now)
            .unwrap()
            .unwrap()
    }

    #[test]
    fn opening_a_log_does_not_change_permissions_through_a_hard_link() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original");
        let alias = dir.path().join("usage.jsonl");
        std::fs::write(&original, b"example").unwrap();
        std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::hard_link(&original, &alias).unwrap();
        assert!(append(&alias).is_err());
        assert_eq!(original.metadata().unwrap().mode() & 0o777, 0o644);
    }

    #[test]
    fn a_clock_rollback_cannot_reopen_a_spent_month() {
        let dir = tempfile::tempdir().unwrap();
        let now = "2026-03-01T00:00:01Z".parse().unwrap();
        let earlier = "2026-02-28T23:59:59Z".parse().unwrap();
        let ledger = budget(dir.path(), now);
        let hold = ledger
            .reserve("vm", Some("model"), 900, 1, "a", now)
            .unwrap();
        // Other tests fork in parallel and can briefly inherit this descriptor
        // before exec. Explicitly end this test's lock before simulating restart.
        platform::flock(&ledger._lock, libc::LOCK_UN).unwrap();
        drop(ledger);
        let ledger = budget(dir.path(), earlier);
        for ts in [earlier, now] {
            assert!(
                ledger
                    .reserve("vm", Some("model"), 200, 1, "b", ts)
                    .is_err()
            );
        }
        let state = ledger.state.lock().unwrap();
        assert_eq!(state.data["period"], hold.period);
        assert_eq!(state.data["held_usd"], hold.amount);
    }

    #[test]
    fn an_overrun_does_not_prevent_settlement_or_next_months_rollover() {
        let dir = tempfile::tempdir().unwrap();
        let now = "2026-01-31T23:59:59Z".parse().unwrap();
        let next = "2026-02-01T00:00:00Z".parse().unwrap();
        let ledger = budget(dir.path(), now);
        let first = ledger
            .reserve("vm", Some("model"), 900, 1, "a", now)
            .unwrap();
        let second = ledger
            .reserve("vm", Some("model"), 100, 1, "b", now)
            .unwrap();
        ledger.reconcile(
            &first,
            &json!({
                "upstream_status": 200,
                "usage": {"input_tokens": 1, "output_tokens": 1100}
            }),
            now,
        );
        ledger.reconcile(&second, &json!({"upstream_status": 400}), now);
        assert_eq!(ledger.state.lock().unwrap().data["reserved_usd"], 0.0);
        assert!(matches!(
            ledger.reserve("vm", Some("model"), 1, 1, "c", now),
            Err(Denial(402, _))
        ));
        assert!(ledger.reserve("vm", Some("model"), 1, 1, "d", next).is_ok());
    }
}
