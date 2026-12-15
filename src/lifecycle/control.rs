use super::{Power, Vm, retention::RetentionCheck};
use crate::{
    cli::{Failure, Result},
    enrollment,
    guest::access::RPC_NOT_SENT,
    inspect, platform,
    platform::Host,
};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

const MAX_REQUEST: u64 = 1024 * 1024;
const INSPECTION: &[&str] = &[
    "session/list",
    "session/page",
    "session/state",
    "terminal/list",
];

pub(crate) enum SubmissionError {
    Blocked,
    NotSent,
    Rejected(Failure),
    Failed(Failure),
}

impl From<Failure> for SubmissionError {
    fn from(error: Failure) -> Self {
        Self::Failed(error)
    }
}

pub(super) fn unresolved(state: &Value) -> bool {
    matches!(
        state["request"]["status"].as_str(),
        Some("in-flight" | "uncertain")
    )
}

pub fn rpc(host: &Host, name: &str) -> Result<u8> {
    let mut request = Vec::new();
    io::stdin()
        .take(MAX_REQUEST + 1)
        .read_to_end(&mut request)?;
    let invalid = || Failure::usage("Expected a Harness RPC envelope, at most 1 MiB");
    if request.len() as u64 > MAX_REQUEST {
        return Err(invalid());
    }
    let envelope: Value = serde_json::from_slice(&request).map_err(|_| invalid())?;
    if !envelope["method"].is_string() {
        return Err(invalid());
    }
    let reply =
        submit(host, name, &request, &envelope, "rpc", |_, _| Ok(())).map_err(
            |error| match error {
                SubmissionError::Blocked => {
                    Failure::failed(format!("{name}: earlier request has an uncertain outcome"))
                }
                SubmissionError::NotSent => {
                    Failure::failed(format!("{name}: Harness is not ready"))
                }
                SubmissionError::Rejected(error) | SubmissionError::Failed(error) => error,
            },
        )?;
    io::stdout().write_all(&reply)?;
    Ok(0)
}

pub(super) fn submit(
    host: &Host,
    name: &str,
    request: &[u8],
    envelope: &Value,
    operation: &str,
    authorize: impl Fn(&Vm, bool) -> Result<()>,
) -> std::result::Result<Vec<u8>, SubmissionError> {
    let vm = Vm::open(host, name)?;
    authorize(&vm, false)?;
    super::make_private(&vm.state)?;
    let method = envelope["method"].as_str().expect("validated method");
    let ticket = crate::policy::new_epoch()?;
    let process = host
        .identity(u64::from(std::process::id()))
        .ok_or_else(|| Failure::failed("Cannot identify the controller process"))?;
    let queue_path = vm.state.join("waiting.json");
    {
        let _queue = vm.queue()?;
        let mut waiting = platform::optional_json(&queue_path)?.unwrap_or_else(|| json!({}));
        let rows = waiting
            .as_object_mut()
            .ok_or_else(|| Failure::failed("Invalid lifecycle request queue"))?;
        rows.retain(|_, entry| host.alive(&entry["process"]));
        rows.insert(
            ticket.clone(),
            json!({"process":process,"method":method,"rpc_id":envelope["rpcId"]}),
        );
        // A crash between writes must change the generation before any work can run.
        advance_activity(&vm)?;
        platform::write_json(&queue_path, &waiting)?;
    }
    let dequeue = || -> Result<()> {
        let _queue = vm.queue()?;
        if let Some(mut waiting) = platform::optional_json(&queue_path)? {
            let entries = waiting
                .as_object_mut()
                .ok_or_else(|| Failure::failed("Invalid lifecycle request queue"))?;
            if entries.remove(&ticket).is_some() {
                platform::write_json(&queue_path, &waiting)?;
            }
        }
        Ok(())
    };
    let run = (|| -> std::result::Result<Vec<u8>, SubmissionError> {
        let _gate = platform::wake_lock(&vm.state)?;
        dequeue()?;
        authorize(&vm, true)?;
        let package = crate::install::release::vm_start_lock(host)?;
        let state = vm.reconcile()?;
        let inspection = INSPECTION.contains(&method);
        if unresolved(&state) && (!inspection || state["phase"] != "running") {
            return Err(SubmissionError::Blocked);
        }
        if state["phase"] != "running" {
            let result = vm.start(None);
            super::audit("lifecycle.start", name, &result, json!({}));
            result?;
            let deadline = Instant::now() + Duration::from_secs(120);
            while !vm.guest("ready", None, 25)?.status.success() {
                if Instant::now() >= deadline {
                    return Err(SubmissionError::NotSent);
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        drop(package);
        authorize(&vm, true)?;
        let mut entry =
            json!({"pid":process,"method":method,"rpc_id":envelope["rpcId"],"status":"in-flight"});
        if !inspection {
            vm.record(json!({"request":entry,"idle_since":null}))?;
        }
        let mut update = |status: &str, code: Option<u16>| -> Result<()> {
            if !inspection {
                entry["status"] = json!(status);
                if let Some(code) = code {
                    entry["http_status"] = json!(code);
                }
                vm.record(json!({"request":entry}))?;
            }
            Ok(())
        };
        let response = match vm.guest(operation, Some(request), 25) {
            Ok(response) => response,
            Err(error) => {
                update("uncertain", None)?;
                eprintln!("{name}: RPC {method:?} failed while running managed SSH");
                return Err(error.into());
            }
        };
        let transport = match response.stderr.as_slice() {
            b"Harness access failed: TimeoutError\n" => "Harness HTTP timeout",
            b"Harness access failed: ConnectionError\n" => "Harness HTTP connection failure",
            _ => "no valid reply from managed SSH",
        };
        if response.status.code() == Some(i32::from(RPC_NOT_SENT)) {
            update("rejected", None)?;
            eprintln!("{name}: RPC {method:?} was not sent: {transport}");
            return Err(SubmissionError::NotSent);
        }
        if response.status.code() == Some(64) {
            update("rejected", None)?;
            return Err(SubmissionError::Rejected(Failure::failed(format!(
                "{name}: request was rejected by the managed guest"
            ))));
        }
        let text = response
            .stdout
            .strip_suffix(b"\n")
            .unwrap_or(&response.stdout);
        let reply = text
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map(|index| text.split_at(index));
        if let Some((body, code)) = reply
            && response.status.success()
            && let Ok(code) = std::str::from_utf8(&code[1..])
            && code.len() == 3
            && let Ok(code) = code.parse::<u16>()
            && (100..600).contains(&code)
        {
            if (200..300).contains(&code) {
                update("settled", Some(code))?;
                return Ok(body.to_vec());
            }
            if code < 500 {
                update("rejected", Some(code))?;
                return Err(Failure::failed(format!(
                    "{name}: Harness rejected the request with HTTP {code}"
                ))
                .into());
            }
            update("uncertain", Some(code))?;
            eprintln!("{name}: RPC {method:?} received Harness HTTP {code}");
            return Err(Failure::failed(format!(
                "{name}: Harness replied HTTP {code}; inspect the earlier request"
            ))
            .into());
        }
        update("uncertain", None)?;
        eprintln!("{name}: RPC {method:?} failed: {transport}");
        Err(Failure::failed(format!("{name}: RPC transport failed")).into())
    })();
    let cleanup = dequeue();
    match (run, cleanup) {
        (Ok(data), Ok(())) => Ok(data),
        (Err(error), _) => Err(error),
        (_, Err(error)) => Err(error.into()),
    }
}

// Caller holds queue.lock, which also serializes the final check before stop.
pub(super) fn advance_activity(vm: &Vm<'_>) -> Result<()> {
    let generation = next_generation(&vm.generation()?)?;
    platform::write_json(&vm.state.join("activity.json"), &generation)
}

fn next_generation(value: &Value) -> Result<Value> {
    let mut digits = value
        .as_number()
        .expect("validated activity generation")
        .as_str()
        .as_bytes()
        .to_vec();
    for digit in digits.iter_mut().rev() {
        if *digit != b'9' {
            *digit += 1;
            return Ok(serde_json::from_slice(&digits)?);
        }
        *digit = b'0';
    }
    digits.insert(0, b'1');
    Ok(serde_json::from_slice(&digits)?)
}

pub(crate) fn monotonic() -> Result<f64> {
    let mut ts = std::mem::MaybeUninit::<libc::timespec>::uninit();
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, ts.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let ts = unsafe { ts.assume_init() };
    Ok(ts.tv_sec as f64 + ts.tv_nsec as f64 / 1e9)
}

fn acquire(vm: &Vm<'_>, lock: &str) -> Result<Option<std::fs::File>> {
    match platform::lock_file(&vm.state.join(lock), libc::LOCK_EX | libc::LOCK_NB, true) {
        Ok(lock) => Ok(Some(lock)),
        Err(error)
            if error
                .message
                .starts_with(&format!("[Errno {}]", libc::EWOULDBLOCK)) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn tick_vm(vm: &Vm<'_>, retention: &mut RetentionCheck) -> Result<bool> {
    super::make_private(&vm.state)?;
    let Some(_probe) = acquire(vm, "probe.lock")? else {
        return Ok(false);
    };
    let Some(gate) = acquire(vm, "admission.lock")? else {
        return Ok(false);
    };
    // Reconciliation can turn a paused, saved process into a full stop.
    // Give an already queued start the chance to resume it in place.
    if platform::wake_pending(&vm.state)? {
        return Ok(true);
    }
    let state = vm.reconcile()?;
    if vm.options["idle_mode"].is_null() {
        return Ok(true);
    }
    if state["phase"] != "running" {
        // A previous controller may have exited after saving or during pruning.
        // Also pick up older generations on hosts upgraded while VMs slept.
        vm.prune_if_due(&state, retention);
        return Ok(true);
    }
    let generation = {
        let _queue = vm.queue()?;
        if unresolved(&state) || vm.waiting()? {
            vm.record(json!({"idle_since":null}))?;
            return Ok(true);
        }
        vm.generation()?
    };
    let now = monotonic()?;
    let timeout = vm.options["idle_seconds"]
        .as_u64()
        .unwrap_or(enrollment::DEFAULT_IDLE_SECONDS) as f64;
    // Older configurations can omit the interval. Keep their original cadence.
    let interval = vm.options["probe_interval_seconds"].as_u64().unwrap_or(120) as f64;
    let due = state["idle_since"]
        .as_f64()
        .is_some_and(|since| now - since >= timeout);
    let same = state["process"] == state["probe_process"];
    if same
        && !due
        && state["probe_at"]
            .as_f64()
            .is_some_and(|last| (0.0..interval).contains(&(now - last)))
    {
        return Ok(true);
    }
    drop(gate);
    let process = &state["process"];
    let idle = vm.probe(process)?;
    let observed = monotonic()?;
    let Some(_gate) = acquire(vm, "admission.lock")? else {
        vm.record(json!({"idle_since":null}))?;
        return Ok(false);
    };
    if platform::wake_pending(&vm.state)? {
        return Ok(true);
    }
    let state = vm.reconcile()?;
    if state["phase"] != "running" || &state["process"] != process {
        return Ok(true);
    }
    vm.record(json!({"probe_at":observed,"probe_process":process}))?;
    let queue = vm.queue()?;
    if !idle || unresolved(&state) || vm.waiting()? || vm.generation()? != generation {
        vm.record(json!({"idle_since":null}))?;
    } else if due
        && state["idle_since"]
            .as_f64()
            .is_some_and(|since| observed - since >= timeout)
    {
        let mode = vm.options["idle_mode"].as_str().unwrap();
        drop(queue);
        let result = vm.flush_and_stop(&state, &generation, mode == "suspend");
        let (outcome, reason) = if result.is_ok() {
            ("ok", None)
        } else {
            ("failed", Some("operation_failed"))
        };
        crate::audit::emit_as(
            "lifecycle.stop",
            vm.name,
            "system",
            outcome,
            reason,
            json!({"mode":mode}),
        );
        if result.is_err() {
            vm.record(json!({"idle_since":null}))?;
        }
        result?;
    } else if state["idle_since"].is_null() {
        vm.record(json!({"idle_since":observed}))?;
    }
    Ok(true)
}

pub fn tick(host: &Host, name: &str) -> Result<u8> {
    let vm = Vm::open(host, name)?;
    if tick_vm(&vm, &mut RetentionCheck::default())? {
        Ok(0)
    } else {
        Err(Failure::failed(format!(
            "{name}: tick skipped; admission or another probe is in progress"
        )))
    }
}

pub fn watch(host: &Host, interval: u64) -> Result<u8> {
    if interval == 0 {
        return Err(Failure::usage("Poll interval must be positive"));
    }
    let mut config = inspect::config(host)?;
    let host = host.clone();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (stop, stopping) = std::sync::mpsc::channel();
    runtime.block_on(async {
        let mut watcher =
            tokio::task::spawn_blocking(move || watch_loop(&host, interval, &mut config, stopping));
        tokio::select! {
            result = &mut watcher => result.map_err(io::Error::other)?,
            signal = platform::shutdown_signal() => {
                let _ = stop.send(());
                watcher.await.map_err(io::Error::other)??;
                signal?;
                Ok(0)
            }
        }
    })
}

fn watch_loop(
    host: &Host,
    interval: u64,
    config: &mut serde_json::Map<String, Value>,
    stopping: std::sync::mpsc::Receiver<()>,
) -> Result<u8> {
    platform::service_ready()?;
    let mut retention = std::collections::HashMap::<String, RetentionCheck>::new();
    loop {
        match inspect::config(host) {
            Ok(next) => *config = next,
            Err(error) => eprintln!("Lifecycle config reload failed: {}", error.message),
        }
        retention.retain(|name, _| config.contains_key(name));
        for (name, options) in &*config {
            if stopping.try_recv().is_ok() {
                return Ok(0);
            }
            if options["idle_mode"].is_null() {
                continue;
            }
            let result = Vm::with_options(host, name, options.clone()).and_then(|vm| {
                if enrollment::status(host, &vm.state, name, Some(options))["state"] == "complete" {
                    tick_vm(&vm, retention.entry(name.clone()).or_default())?;
                }
                Ok(())
            });
            if let Err(error) = result {
                eprintln!("{}", error.message);
            }
        }
        if stopping.recv_timeout(Duration::from_secs(interval)).is_ok() {
            return Ok(0);
        }
    }
}

pub fn force_suspend(host: &Host, below: i64, standalone: bool) -> Result<u8> {
    let config = inspect::config(host)?;
    let mut candidates: Vec<_> = config
        .iter()
        .filter_map(|(name, options)| {
            let priority = options["priority"].as_i64()?;
            (priority < below && host.vms.join(name).join("vm.json").is_file())
                .then_some((priority, name))
        })
        .collect();
    candidates.sort();
    let detail = json!({"mode":"suspend","force":true,"below_priority":below});
    for (_, name) in candidates {
        let vm = Vm::open(host, name)?;
        let result = force_suspend_vm(&vm, || Ok(()));
        if matches!(result, Ok(false)) {
            continue;
        }
        let result = result.map(|_| ());
        super::audit("lifecycle.stop", name, &result, detail);
        result?;
        if standalone {
            println!("{name}");
        } else {
            println!("{name}: suspended (forced below priority {below})");
        }
        return Ok(0);
    }
    crate::audit::emit(
        "lifecycle.stop",
        "host",
        "refused",
        Some("no-candidate"),
        detail,
    );
    if standalone {
        Err(Failure::failed(
            "No running VM is available for forced suspend",
        ))
    } else {
        Err(Failure::refused(format!(
            "no running VM below priority {below}; check sudo vmnook list"
        )))
    }
}

pub(super) fn force_suspend_vm(
    vm: &Vm<'_>,
    authorize: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    super::make_private(&vm.state)?;
    let Some(_gate) = acquire(vm, "admission.lock")? else {
        return Ok(false);
    };
    authorize()?;
    let state = vm.reconcile()?;
    let _queue = vm.queue()?;
    if state["phase"] != "running" || unresolved(&state) || vm.waiting()? {
        return Ok(false);
    }
    if vm.actual(false)? != (Power::Running, state["process"].clone()) {
        return Ok(false);
    }
    vm.finish_stop(&state, true)?;
    Ok(true)
}

fn probe_state(vm: &Vm<'_>, state: &Value) -> Result<(Value, Value)> {
    let probe = platform::optional_json(&vm.state.join("last-probe.json"))?.unwrap_or(Value::Null);
    let streak =
        platform::optional_json(&vm.state.join("probe-streak.json"))?.unwrap_or(Value::Null);
    let health = if state["phase"] != "running" {
        json!({"healthy":true,"reason":null,"unknown_streak":0,"warned":false})
    } else if streak["process"] != state["process"] || probe.is_null() {
        json!({"healthy":true,"reason":"awaiting-probe","unknown_streak":0,"warned":false})
    } else {
        let unknown = probe["result"] == "unknown";
        json!({
            "healthy": !unknown,
            "reason": unknown.then_some("unknown-probe"),
            "unknown_streak": streak["unknown_streak"].as_u64().unwrap_or(0),
            "warned": streak["warned"].as_bool().unwrap_or(false),
        })
    };
    Ok((probe, health))
}

pub fn status(host: &Host, name: &str) -> Result<u8> {
    let vm = Vm::open(host, name)?;
    let _admission = platform::lifecycle_lock(&vm.state)?;
    let mut state = vm.reconcile()?;
    let _queue = vm.queue()?;
    let (probe, health) = probe_state(&vm, &state)?;
    let request_status =
        if state["request"]["status"] == "in-flight" && !host.alive(&state["request"]["pid"]) {
            json!("uncertain")
        } else {
            state["request"]["status"].clone()
        };
    let healthy = health["healthy"] == true;
    let fields = state.as_object_mut().expect("validated registry");
    fields.shift_remove("probe_at");
    fields.shift_remove("probe_process");
    fields.insert("last_probe".into(), probe);
    fields.insert("health".into(), health);
    fields.insert("request_status".into(), request_status);
    fields.insert("waiting".into(), json!(vm.waiting_rows()?));
    crate::json::print(&state)?;
    Ok(u8::from(!healthy))
}

pub fn health(host: &Host) -> Result<u8> {
    let config = inspect::config(host)?;
    let (mut healthy, mut unhealthy) = (0, 0);
    for (name, options) in config {
        if options["idle_mode"].is_null() {
            continue;
        }
        let vm = Vm::with_options(host, &name, options)?;
        let state = vm.state()?;
        let (probe, health) = probe_state(&vm, &state)?;
        let phase = state["phase"].as_str().unwrap_or("unknown");
        let verdict = if health["healthy"] == true {
            healthy += 1;
            "healthy"
        } else {
            unhealthy += 1;
            "unhealthy"
        };
        let report = if probe.is_null() {
            "none".into()
        } else {
            let time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64();
            let age = probe["timestamp"]
                .as_f64()
                .map(|value| format!("{:.0}s", (time - value).max(0.0)))
                .unwrap_or_else(|| "?".into());
            let sessions = probe["sessions"]
                .as_u64()
                .map(|number| number.to_string())
                .unwrap_or_else(|| "?".into());
            let result = probe["result"].as_str().unwrap_or("None");
            let budget = probe["budget_seconds"]
                .as_u64()
                .map(|number| number.to_string())
                .unwrap_or_else(|| "None".into());
            let duration = probe["duration_seconds"].as_f64().unwrap_or(0.0);
            let margin = probe["margin_seconds"].as_f64().unwrap_or(0.0);
            format!(
                "{result} {duration:.2}/{budget}s sessions={sessions} margin={margin:+.2}s age={age}"
            )
        };
        let reason = health["reason"]
            .as_str()
            .map(|reason| format!(" reason={reason}"))
            .unwrap_or_default();
        println!(
            "health {name}: {verdict} phase={phase} last_probe={report} unknown_streak={}{reason}",
            health["unknown_streak"]
        );
    }
    println!("health summary: {healthy} healthy, {unhealthy} unhealthy");
    Ok(u8::from(unhealthy != 0))
}

pub fn policy(host: &Host, name: &str, action: &str) -> Result<u8> {
    if !matches!(action, "status" | "check") {
        return crate::policy::change(host, name, action, false);
    }
    let vm = Vm::open(host, name)?;
    let _admission = platform::lifecycle_lock(&vm.state)?;
    let report = crate::policy::report(host, &vm.root, name)?;
    if action == "status" {
        crate::json::print(&report.controller_json())?;
    } else {
        if report.is_mismatch()
            || report
                .snapshots
                .iter()
                .any(|entry| entry.active && entry.state != "ok")
        {
            return Err(Failure::failed(format!(
                "{name}: policy mismatch or obsolete snapshot"
            )));
        }
        println!("policy matches");
    }
    Ok(0)
}
