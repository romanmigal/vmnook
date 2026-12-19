pub(crate) use super::control::SubmissionError;
use super::{Vm, control};
use crate::{
    cli::{Failure, Result},
    inspect, platform,
    platform::Host,
};
use serde_json::{Value, json};
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::Stdio;
use std::time::{Duration, Instant};

pub fn check(host: &Host, name: &str) -> Result<()> {
    let vm = Vm::open(host, name)?;
    if !inspect::truthy(&vm.options["ssh"]) {
        return Err(Failure::usage(
            "Select a guest enrolled for managed Harness access",
        ));
    }
    Ok(())
}

pub fn assignment(host: &Host, name: &str) -> Result<String> {
    current_assignment(&Vm::open(host, name)?)
}

fn current_assignment(vm: &Vm) -> Result<String> {
    let _reservation = platform::assignment_lock(&vm.host.vms)?;
    let network = vm.assigned_under_lock()?;
    Ok(network["assignment_generation"]
        .as_str()
        .unwrap()
        .to_owned())
}

fn require_assignment(vm: &Vm, generation: &str) -> Result<()> {
    if current_assignment(vm)? != generation {
        return Err(Failure::refused(format!(
            "{}: network assignment changed",
            vm.name
        )));
    }
    Ok(())
}

pub fn state(host: &Host, name: &str) -> Result<Value> {
    Vm::open(host, name)?.state()
}

// Return shared admission for the lifetime of the upstream write. Never replay
// terminal bytes across a stop or a change of VM assignment.
pub fn terminal_input(host: &Host, name: &str, process: &Value, assignment: &str) -> Result<File> {
    let vm = Vm::open(host, name)?;
    let running = || {
        let state = vm.state()?;
        if state["phase"] != "running" || state["process"] != *process {
            return Err(Failure::refused("Terminal guest changed"));
        }
        Ok(state)
    };
    let gate = if let Some(gate) = platform::try_lifecycle_lock(&vm.state, libc::LOCK_SH)? {
        gate
    } else {
        // A stop can hold admission throughout the guest flush. Invalidate its
        // idle observation before waiting, without syncing a file per keystroke.
        require_assignment(&vm, assignment)?;
        {
            let _queue = vm.queue()?;
            running()?;
            control::advance_activity(&vm)?;
        }
        platform::lock_file(&vm.state.join("admission.lock"), libc::LOCK_SH, true)?
    };
    require_assignment(&vm, assignment)?;
    if !running()?["idle_since"].is_null() {
        vm.record(json!({"idle_since": null}))?;
    }
    Ok(gate)
}

pub fn try_admission(host: &Host, name: &str) -> Result<Option<File>> {
    platform::try_lifecycle_lock(&Vm::open(host, name)?.state, libc::LOCK_SH)
}

pub fn setup_guard(host: &Host, name: &str) -> Result<(File, Value)> {
    let vm = Vm::open(host, name)?;
    let gate = platform::lifecycle_lock(&vm.state)?;
    vm.require_enrollment()?;
    let _reservation = platform::assignment_lock(&host.vms)?;
    crate::enrollment::require_stopped(host, &vm.state, name)?;
    Ok((gate, vm.assigned_under_lock()?))
}

pub fn cookie(host: &Host, name: &str) -> Result<String> {
    checked_cookie(Vm::open(host, name)?.guest("web-cookie", None, 25)?)
}

fn checked_cookie(output: std::process::Output) -> Result<String> {
    let cookie = std::str::from_utf8(&output.stdout)
        .ok()
        .map(str::trim)
        .filter(|value| value.is_ascii() && !value.is_empty() && value.len() <= 16 * 1024);
    if let Some(value) = cookie.filter(|_| output.status.success()) {
        Ok(value.to_owned())
    } else {
        Err(Failure::failed("Guest Web authentication did not complete"))
    }
}

pub fn wake(
    host: &Host,
    name: &str,
    generation: &str,
    actor: &str,
    authorize: impl Fn() -> Result<()>,
) -> Result<(File, Value, String)> {
    let _package = crate::install::release::vm_start_lock(host)?;
    let vm = Vm::open(host, name)?;
    let gate = platform::wake_lock(&vm.state)?;
    authorize()?;
    require_assignment(&vm, generation)?;
    let running = vm.state()?["phase"] == "running";
    let result = vm.start(None);
    if !running {
        let detail = result
            .as_ref()
            .err()
            .and_then(|error| slot_limit_detail(&error.message));
        let (outcome, reason, detail) = match (&result, detail) {
            (Ok(()), _) => ("ok", None, json!({})),
            (Err(_), Some(detail)) => ("refused", Some("slot_limit"), detail),
            (Err(error), _) if error.is_refused() => ("refused", None, json!({})),
            (Err(_), _) => ("failed", None, json!({})),
        };
        crate::audit::emit_as("lifecycle.start", name, actor, outcome, reason, detail);
    }
    result?;
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        authorize()?;
        if let Ok(cookie) = cookie(host, name) {
            // Access can change while the guest answers. Keep admission until
            // the credentials have been published for this assignment.
            authorize()?;
            require_assignment(&vm, generation)?;
            return Ok((gate, vm.state()?["process"].clone(), cookie));
        }
        if Instant::now() >= deadline {
            return Err(Failure::failed("Guest Web authentication did not complete"));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn slot_limit_detail(message: &str) -> Option<Value> {
    let (limit, holders) = message
        .strip_prefix("VM limit reached (")?
        .split_once("); slots held by: ")?;
    let limit = limit.parse::<u8>().ok()?;
    Some(json!({"limit": limit, "holders": holders.split(", ").count()}))
}

pub(crate) fn at_capacity(error: &Failure) -> bool {
    error.is_refused() && slot_limit_detail(&error.message).is_some()
}

pub(crate) fn submit(
    host: &Host,
    name: &str,
    generation: &str,
    raw: &[u8],
    envelope: &Value,
    terminal: bool,
    authorize: impl Fn() -> Result<()>,
) -> std::result::Result<Vec<u8>, SubmissionError> {
    let operation = if terminal {
        "web-terminal-rpc"
    } else {
        "web-rpc"
    };
    control::submit(host, name, raw, envelope, operation, |vm, _| {
        authorize()?;
        require_assignment(vm, generation)
    })
}

pub(crate) fn force_suspend(
    host: &Host,
    name: &str,
    generation: &str,
    actor: &str,
    authorize: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    let vm = Vm::open(host, name)?;
    let result = control::force_suspend_vm(&vm, || {
        authorize()?;
        require_assignment(&vm, generation)
    });
    let (outcome, reason) = match &result {
        Ok(true) => ("ok", None),
        Ok(false) => ("refused", Some("precondition")),
        Err(error) if error.is_refused() => ("refused", Some("precondition")),
        Err(_) => ("failed", Some("operation_failed")),
    };
    crate::audit::emit_as(
        "lifecycle.stop",
        name,
        actor,
        outcome,
        reason,
        json!({"mode":"suspend","force":true,"source":"gateway"}),
    );
    result
}

pub async fn tunnel(host: &Host, name: &str, socket: UnixStream) -> io::Result<()> {
    let args = (|| {
        let vm = Vm::open(host, name)?;
        if vm.state()?["phase"] != "running" {
            return Err(Failure::failed("VM is not running"));
        }
        vm.guest_command("web-tunnel", true)
    })()
    .map_err(|error| io::Error::other(error.message))?;
    socket.set_nonblocking(false)?;
    let input: OwnedFd = socket.try_clone()?.into();
    let output: OwnedFd = socket.into();
    let mut tunnel = tokio::process::Command::new("/usr/bin/ssh")
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::from(input))
        .stdout(Stdio::from(output))
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    tunnel.wait().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_limit_audit_counts_all_holders_after_the_limit_is_lowered() {
        assert_eq!(
            slot_limit_detail("VM limit reached (1); slots held by: alpha, beta, gamma"),
            Some(json!({"limit": 1, "holders": 3}))
        );
    }
}
