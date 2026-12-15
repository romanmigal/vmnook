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
    invalidate: impl FnOnce(),
) -> Result<(
    File,
    Value,
    String,
    Option<std::sync::Arc<super::warm::Prepared>>,
)> {
    let _package = crate::install::release::vm_start_lock(host)?;
    let vm = Vm::open(host, name)?;
    let gate = platform::wake_lock(&vm.state)?;
    authorize()?;
    require_assignment(&vm, generation)?;
    let initial = vm.state()?;
    let running = initial["phase"] == "running";
    let warm = super::warm::enabled(name) && initial["phase"] == "saved";
    if warm {
        // This resume retains its process ID. A failed wake must not leave the
        // previous cookie or pool usable when the browser asks for a retry.
        invalidate();
    }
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
    let check = || -> Result<()> {
        authorize()?;
        require_assignment(&vm, generation)?;
        let current = vm.state()?;
        if current["phase"] != "running" || current["process"] != initial["process"] {
            return Err(Failure::refused("Test guest changed"));
        }
        Ok(())
    };
    let deadline = Instant::now() + Duration::from_secs(120);
    if warm {
        check()?;
        // This is speculative. Only retry guest readiness, never a browser request.
        if let Ok(prepared) = super::warm::Prepared::start(host, name, actor) {
            check()?;
            let joined = || -> Result<String> {
                let args = super::warm::transport(
                    vm.guest_command("web-cookie", true)?,
                    &prepared.path(),
                    false,
                )?;
                let args: Vec<_> = args.iter().map(String::as_str).collect();
                checked_cookie(platform::run_with_input(
                    std::path::Path::new("/usr/bin/ssh"),
                    &args,
                    Duration::from_secs(25),
                    None,
                )?)
            };
            if let Ok(cookie) = joined() {
                check()?;
                let ready = prepared.connected().then_some(prepared);
                return Ok((gate, initial["process"].clone(), cookie, ready));
            }
        }
        // Both speculative relays are dropped before the normal retry loop.
        eprintln!("bench14 guest readiness using regular transport");
    }
    loop {
        if warm {
            check()?;
        } else {
            authorize()?;
        }
        if let Ok(cookie) = cookie(host, name) {
            // Keep admission through publication of the cookie and its pool.
            if warm {
                check()?;
            }
            return Ok((gate, vm.state()?["process"].clone(), cookie, None));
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
    tunnel_in(host, name, socket, None, false).await
}

pub(super) async fn tunnel_in(
    host: &Host,
    name: &str,
    socket: UnixStream,
    mux: Option<&std::path::Path>,
    leader: bool,
) -> io::Result<()> {
    let args = (|| {
        let vm = Vm::open(host, name)?;
        if vm.state()?["phase"] != "running" {
            return Err(Failure::failed("VM is not running"));
        }
        let args = vm.guest_command("web-tunnel", true)?;
        match mux {
            Some(path) => super::warm::transport(args, path, leader),
            None => Ok(args),
        }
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
