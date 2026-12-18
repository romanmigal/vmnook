use crate::cli::{Failure, Result};
use crate::platform::{self, Host};
use serde_json::{Value, json};
use std::ffi::CString;
use std::time::Duration;
use time::OffsetDateTime;
use time::macros::format_description;

const GATEWAY_PREFIX: &str = "INFO:harness-gateway.audit:";

fn timestamp(time: OffsetDateTime, micros: bool) -> String {
    if micros && time.microsecond() != 0 {
        time.format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:6]+00:00"
        ))
        .expect("UTC timestamp")
    } else {
        time.format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second]+00:00"
        ))
        .expect("UTC timestamp")
    }
}

pub fn now_seconds() -> String {
    timestamp(OffsetDateTime::now_utc(), false)
}

pub fn emit(event: &str, vm: &str, outcome: &str, reason: Option<&str>, detail: Value) {
    emit_as(event, vm, "operator", outcome, reason, detail);
}

pub fn emit_as(
    event: &str,
    vm: &str,
    actor: &str,
    outcome: &str,
    reason: Option<&str>,
    detail: Value,
) {
    let record = json!({
        "schema": 1,
        "timestamp": timestamp(OffsetDateTime::now_utc(), true),
        "event": event, "actor": actor, "environment": vm, "source": null,
        "outcome": outcome, "reason": reason, "detail": detail
    });
    let text = crate::json::python_json(&record, false).expect("audit record serializes");
    let text = CString::new(text).expect("JSON escapes NULs");
    unsafe {
        libc::openlog(c"vmnook".as_ptr(), 0, libc::LOG_USER);
        libc::syslog(libc::LOG_INFO, c"%s".as_ptr(), text.as_ptr());
    }
}

pub fn query(host: &Host, name: &str, input: &str) -> Result<u8> {
    if name == "root" || !crate::inspect::vm_name(name) {
        return Err(Failure::refused(format!("Invalid VM name: {name}")));
    }
    let factor = match input.as_bytes().last() {
        Some(b'h') => 3600,
        Some(b'm') => 60,
        _ => 1,
    };
    let seconds = input
        .trim_end_matches(['s', 'm', 'h'])
        .parse::<i64>()
        .ok()
        .and_then(|seconds| seconds.checked_mul(factor))
        .ok_or_else(|| Failure::failed("duration is outside the supported time range"))?;
    let since = OffsetDateTime::now_utc()
        .checked_sub(time::Duration::seconds(seconds))
        .ok_or_else(|| Failure::failed("date value out of range"))?;
    // Older journalctl releases reject RFC 3339 offsets. Fetch from the
    // start of this second and apply the precise cutoff below.
    let since_text = format!("@{}", since.unix_timestamp());
    let gateway = format!("harness-gateway@{name}.service");
    let mut records = Vec::new();
    for (flag, source) in [("--unit", gateway.as_str()), ("--identifier", "vmnook")] {
        let output = platform::run(
            &host.journalctl,
            &[
                "--no-pager",
                "--output=json",
                "--since",
                &since_text,
                flag,
                source,
            ],
            Duration::from_secs(30),
        )
        .map_err(|error| Failure::failed(format!("journalctl failed for {source}: {error}")))?;
        if !output.status.success() {
            let message = if output.stderr.is_empty() {
                &output.stdout
            } else {
                &output.stderr
            };
            let message = String::from_utf8_lossy(message);
            let detail = if message.trim().is_empty() {
                format!("exit {}", output.status.code().unwrap_or(-1))
            } else {
                message.trim().to_owned()
            };
            return Err(Failure::failed(format!(
                "journalctl failed for {source}: {detail}"
            )));
        }
        records.extend(events(
            &String::from_utf8_lossy(&output.stdout),
            name,
            flag == "--unit",
        ));
    }
    records.retain(|(timestamp, _)| *timestamp >= since);
    if records.is_empty() {
        let (unit, divisor) = [("h", 3600), ("m", 60), ("s", 1)]
            .into_iter()
            .find(|(_, divisor)| seconds % divisor == 0)
            .unwrap();
        println!(
            "No audit events for {name} since {}{unit}.",
            seconds / divisor
        );
    }
    records.sort_by_key(|(timestamp, _)| *timestamp);
    for (timestamp, record) in records {
        let stamp = timestamp
            .format(format_description!(
                "[year]-[month]-[day] [hour]:[minute]:[second]Z"
            ))
            .expect("valid journal timestamp");
        let text = |key| {
            record[key]
                .as_str()
                .filter(|value| !value.is_empty())
                .unwrap_or("-")
        };
        let detail = if record["detail"].is_object() {
            record["detail"].clone()
        } else {
            json!({})
        };
        println!(
            "{stamp} {} actor={} outcome={} reason={} detail={}",
            text("event"),
            text("actor"),
            text("outcome"),
            text("reason"),
            crate::json::python_json(&detail, false)?
        );
    }
    Ok(0)
}

fn events(output: &str, vm: &str, gateway: bool) -> Vec<(OffsetDateTime, Value)> {
    output
        .lines()
        .filter_map(|line| {
            let entry: Value = serde_json::from_str(line).ok()?;
            let message = entry["MESSAGE"].as_str()?;
            let message = if gateway {
                message.strip_prefix(GATEWAY_PREFIX)?.trim_start()
            } else {
                message
            };
            let mut record: Value = serde_json::from_str(message).ok()?;
            if gateway && record.get("event").is_none() {
                record = legacy(&record)?;
            }
            if record["environment"] != vm || !record["event"].is_string() {
                return None;
            }
            let micros = &entry["__REALTIME_TIMESTAMP"];
            let micros = micros
                .as_str()
                .and_then(|value| value.parse::<i128>().ok())
                .or_else(|| micros.as_i64().map(i128::from))?;
            let time = OffsetDateTime::from_unix_timestamp_nanos(micros.checked_mul(1000)?).ok()?;
            Some((time, record))
        })
        .collect()
}

fn legacy(record: &Value) -> Option<Value> {
    let result = record["outcome"].as_str()?;
    let (event, outcome, reason) = match result {
        "http_401" | "http_403" => ("access.denied", "refused", Some(result)),
        "signed_in" => ("auth.signed_in", "ok", None),
        "signed_out" => ("auth.signed_out", "ok", None),
        "legacy_access" => ("auth.signed_in", "ok", Some("legacy_basic")),
        "invalid_credentials" => ("auth.refused", "refused", Some("bad_password")),
        "access_denied" => ("auth.refused", "refused", Some("wrong_vm")),
        "access_revoked" => ("auth.refused", "refused", Some("revoked")),
        "invalid_session" | "session_expired" => ("auth.invalid_session", "refused", Some(result)),
        "restricted_stream" => (
            "gateway.restricted_stream",
            "refused",
            Some("restricted_profile"),
        ),
        "invalid_stream_message" | "invalid_stream_payload" => {
            ("gateway.restricted_stream", "refused", Some(result))
        }
        "store_unavailable" | "key_unavailable" | "login_busy" | "identity_required" => {
            ("auth.refused", "failed", Some(result))
        }
        "operational" => ("auth.refused", "failed", None),
        _ => return None,
    };
    Some(json!({
        "event": event, "environment": record.get("vm")?, "actor": record["principal"],
        "outcome": outcome, "reason": reason, "detail": {}
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_journal_gateway_events_are_scoped_and_translated() {
        let wrapper = |vm| {
            json!({
                "MESSAGE": format!("{GATEWAY_PREFIX} {}", json!({"vm": vm, "outcome": "http_401"})),
                "__REALTIME_TIMESTAMP": "1710000000000000"
            })
            .to_string()
        };
        let data = format!("garbage\n{}\n{}", wrapper("sample"), wrapper("other"));
        let events = events(&data, "sample", true);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].1["event"], "access.denied");
        assert_eq!(events[0].1["reason"], "http_401");
    }
}
