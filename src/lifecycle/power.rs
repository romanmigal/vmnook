use super::{Power, Vm, audit, make_private};
use crate::{
    cli::{Failure, Result},
    enrollment, inspect, platform,
    platform::Host,
    policy,
};
use reqwest::Method;
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wait_timeout::ChildExt;

impl Vm<'_> {
    pub(super) fn guest_command(&self, operation: &str, isolated: bool) -> Result<Vec<String>> {
        let ssh = &self.options["ssh"];
        let key = ssh["identity"]
            .as_str()
            .filter(|path| Path::new(path).is_absolute());
        let known = ssh["known_hosts"]
            .as_str()
            .filter(|path| Path::new(path).is_absolute());
        let (Some(key), Some(known)) = (key, known) else {
            return Err(Failure::refused(format!(
                "{}: managed guest SSH is required for a safe stop; see runbook for emergency stop",
                self.name
            )));
        };
        let row: Value = serde_json::from_reader(platform::open_owned(
            &self.root.join("vm.json"),
            0o022,
            true,
        )?)?;
        self.ssh_command(&row, key, known, operation, isolated)
    }

    fn ssh_command(
        &self,
        row: &Value,
        key: &str,
        known: &str,
        operation: &str,
        isolated: bool,
    ) -> Result<Vec<String>> {
        let guest = row["guest"]
            .as_str()
            .and_then(|value| value.parse::<std::net::Ipv4Addr>().ok())
            .ok_or_else(|| Failure::refused(format!("{}: invalid guest address", self.name)))?;
        if row.get("assignment_generation").is_some()
            && (inspect::truthy(&row["slot_transaction"])
                || row["assignment_generation"]
                    .as_str()
                    .is_none_or(str::is_empty))
        {
            return Err(Failure::refused(format!(
                "{}: no available network slot; see vmnook slot status",
                self.name
            )));
        }
        let socket = super::runtime_dir()?.join(format!("{}.sock", self.name));
        let switches = if isolated {
            [
                "ControlMaster=no".into(),
                "ControlPath=none".into(),
                "ControlPersist=no".into(),
            ]
        } else {
            [
                "ControlMaster=auto".into(),
                format!("ControlPath={}", socket.display()),
                "ControlPersist=120".into(),
            ]
        };
        let mut arguments: Vec<String> = [
            "-F",
            "/dev/null",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=3",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "IdentityAgent=none",
            "-o",
            "IdentitiesOnly=yes",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        for operand in switches
            .into_iter()
            .chain([format!("UserKnownHostsFile={known}")])
        {
            arguments.extend(["-o".into(), operand]);
        }
        if row.get("assignment_generation").is_some() {
            arguments.extend(["-o".into(), format!("HostKeyAlias=vmnook-{}", self.name)]);
        }
        arguments.extend([
            "-i".into(),
            key.into(),
            "--".into(),
            format!("{}@{guest}", self.name),
            operation.into(),
        ]);
        Ok(arguments)
    }

    pub(super) fn guest(
        &self,
        operation: &str,
        input: Option<&[u8]>,
        timeout: u64,
    ) -> Result<Output> {
        let arguments = self.guest_command(operation, false)?;
        let arguments: Vec<_> = arguments.iter().map(String::as_str).collect();
        Ok(platform::run_with_input(
            Path::new("/usr/bin/ssh"),
            &arguments,
            Duration::from_secs(timeout),
            input,
        )?)
    }

    pub(super) fn probe(&self, process: &Value, report: bool) -> Result<bool> {
        let budget = self.options["probe_budget_seconds"].as_u64().unwrap_or(15);
        let started = Instant::now();
        let data = serde_json::to_vec(&json!({"budget":budget}))?;
        let mut result = "unknown";
        let mut sessions = Value::Null;
        if let Ok(output) = self.guest("probe", Some(&data), budget + 35)
            && let Ok(data) = serde_json::from_slice::<Value>(&output.stdout)
        {
            let code = output.status.code();
            let valid_sessions = data["sessions"].as_u64().is_some()
                || data["sessions"].is_null() && data["result"] != "idle";
            result = match (data["result"].as_str(), code, valid_sessions) {
                (Some("idle"), Some(0), true) => "idle",
                (Some("busy"), Some(1), true) => "busy",
                _ => "unknown",
            };
            if result != "unknown"
                || code == Some(2) && data["result"] == "unknown" && valid_sessions
            {
                sessions = data["sessions"].clone();
            }
        }
        let elapsed = started.elapsed().as_secs_f64();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs_f64();
        platform::write_json(
            &self.state.join("last-probe.json"),
            &json!({
                "result":result,"timestamp":now,"duration_seconds":elapsed,"budget_seconds":budget,
                "sessions":sessions,"margin_seconds":budget as f64-elapsed
            }),
        )?;
        self.note_probe(result, process, now)?;
        if report {
            let count = sessions
                .as_u64()
                .map(|number| number.to_string())
                .unwrap_or_else(|| "?".into());
            println!(
                "probe {}: {result} {elapsed:.2}/{budget}s sessions={count} ({:.0}%)",
                self.name,
                elapsed / budget as f64 * 100.0
            );
        }
        Ok(result == "idle")
    }

    fn note_probe(&self, result: &str, process: &Value, now: f64) -> Result<()> {
        let path = self.state.join("probe-streak.json");
        let previous = platform::optional_json(&path)
            .ok()
            .flatten()
            .filter(|value| {
                value["unknown_streak"].as_u64().is_some() && value["warned"].is_boolean()
            })
            .unwrap_or(Value::Null);
        let same = previous["process"] == *process;
        let mut streak = if same {
            previous["unknown_streak"].as_u64().unwrap_or(0)
        } else {
            0
        };
        let mut warned = same && previous["warned"] == true;
        let mut audited = same && previous["audit_warned"] == true;
        if result == "unknown" {
            streak = streak.saturating_add(1);
            if streak >= 3 && !warned && self.host.alive(process) {
                warned = true;
                eprintln!(
                    "warning {}: {streak} consecutive unknown probes; raise probe_budget_seconds, check the guest Harness, or disable idle_mode (see the runbook)",
                    self.name
                );
                if !audited {
                    crate::audit::emit_as(
                        "lifecycle.probe_unknown",
                        self.name,
                        "system",
                        "ok",
                        Some("unknown_probe"),
                        json!({"streak":streak,"probe_at":now}),
                    );
                    audited = true;
                }
            }
        } else if streak != 0 || warned || !same {
            (streak, warned, audited) = (0, false, false);
        } else {
            return Ok(());
        }
        platform::write_json(
            &path,
            &json!({"process":process,"unknown_streak":streak,"warned":warned,"audit_warned":audited}),
        )
    }

    pub(super) fn queue(&self) -> Result<File> {
        platform::lock_file(&self.state.join("queue.lock"), libc::LOCK_EX, true)
    }

    pub(super) fn waiting(&self) -> Result<bool> {
        Ok(!self.waiting_rows()?.is_empty())
    }

    pub(super) fn waiting_rows(&self) -> Result<Vec<Value>> {
        let path = self.state.join("waiting.json");
        let Some(mut rows) = platform::optional_json(&path)? else {
            return Ok(Vec::new());
        };
        let rows = rows
            .as_object_mut()
            .ok_or_else(|| Failure::refused("Invalid lifecycle request queue"))?;
        let total = rows.len();
        rows.retain(|_, entry| self.host.alive(&entry["process"]));
        if rows.len() != total {
            platform::write_json(&path, &json!(rows))?;
        }
        Ok(rows.values().cloned().collect())
    }

    pub(super) fn generation(&self) -> Result<Value> {
        let path = self.state.join("activity.json");
        let file = match platform::open_owned(&path, 0o077, true) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(json!(0)),
            Err(error) => return Err(error.into()),
        };
        let bytes = platform::read_bounded(file, 64 << 10)?;
        if let Ok(value) = serde_json::from_slice::<Value>(&bytes)
            && value
                .as_number()
                .is_some_and(|number| number.as_str().bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Ok(value);
        }
        let random =
            u128::from_str_radix(&crate::policy::new_epoch()?, 16).map_err(io::Error::other)?;
        let generation = serde_json::from_str(&random.to_string())?;
        platform::write_json(&path, &generation)?;
        Ok(generation)
    }

    fn idle_stop(
        &self,
        suspend: bool,
        shell_process: Option<&Value>,
    ) -> Result<Option<OwnerGuard>> {
        let state = self.reconcile()?;
        if shell_process.is_some_and(|expected| expected != &state["process"]) {
            return Err(Failure::refused(format!(
                "{}: VM changed during the shell command; skipping the requested power action",
                self.name
            )));
        }
        if state["phase"] == "stopped" && !suspend {
            self.prune_after_stop(&state);
            return Ok(None);
        }
        let name = self.name;
        if super::control::unresolved(&state) {
            let request = &state["request"];
            if request["status"] == "in-flight" && self.host.alive(&request["pid"]) {
                return Err(Failure::refused(format!(
                    "{name}: request still in flight; wait and check sudo vmnook status {name}"
                )));
            }
            return Err(Failure::refused(format!(
                "{name}: uncertain request; check the session, then run sudo vmnook acknowledge {name}"
            )));
        }
        if !suspend && state["phase"] == "suspended" {
            return Err(suspended_refusal(name));
        }
        if state["phase"] != "running" {
            let action = if suspend { "suspend" } else { "stop" };
            return Err(Failure::refused(format!(
                "{name}: {action} requires a running VM; run sudo vmnook status {name}"
            )));
        }
        let process = &state["process"];
        let generation = {
            let _queue = self.queue()?;
            if self.waiting()? {
                return Err(Failure::refused(format!("{}: work is queued", self.name)));
            }
            self.generation()?
        };
        self.guest_command("probe", false)?;
        if !self.probe(process, shell_process.is_none())? {
            return Err(Failure::refused(if suspend {
                format!(
                    "{}: guest is busy or the idle probe was inconclusive; wait and check sudo vmnook status {}",
                    self.name, self.name
                )
            } else {
                format!(
                    "{}: guest is busy or idle probe was inconclusive",
                    self.name
                )
            }));
        }
        self.flush_for_stop(&state, &generation, suspend, true)
    }

    // Both callers hold admission, but must let new work register while SSH is running.
    pub(super) fn flush_and_stop(
        &self,
        state: &Value,
        generation: &Value,
        suspend: bool,
    ) -> Result<()> {
        self.flush_for_stop(state, generation, suspend, false)
            .map(drop)
    }

    fn flush_for_stop(
        &self,
        state: &Value,
        generation: &Value,
        suspend: bool,
        manual: bool,
    ) -> Result<Option<OwnerGuard>> {
        let process = &state["process"];
        let guard = self.owner_guard()?;
        let flush = self.guest("flush", None, 55)?;
        if !flush.status.success() {
            return Err(if flush.status.code() == Some(64) {
                Failure::refused(format!(
                    "{}: upgrade the managed guest helper; see runbook for emergency stop",
                    self.name
                ))
            } else {
                Failure::failed(format!("{}: guest filesystem flush failed", self.name))
            });
        }
        let _queue = self.queue()?;
        if self.waiting()? || &self.generation()? != generation {
            return Err(Failure::refused(format!(
                "{}: work queued during the flush",
                self.name
            )));
        }
        if self.actual(false)? != (Power::Running, process.clone()) {
            return Err(Failure::failed(format!(
                "{}: Firecracker changed during the flush",
                self.name
            )));
        }
        self.commit_stop(state, suspend, guard, manual)
    }

    pub(super) fn finish_stop(&self, state: &Value, suspend: bool) -> Result<()> {
        self.commit_stop(state, suspend, self.owner_guard()?, false)
            .map(drop)
    }

    fn commit_stop(
        &self,
        state: &Value,
        suspend: bool,
        mut owner_guard: Option<OwnerGuard>,
        manual: bool,
    ) -> Result<Option<OwnerGuard>> {
        let meta = platform::read_json(&self.root.join("vm.json"))?;
        enrollment::close_control(self.name, meta["guest"].as_str().unwrap_or("127.0.0.1"))?;
        if let Some(guard) = &mut owner_guard
            && guard.0.try_wait()?.is_some()
        {
            return Err(self.guard_refusal());
        }
        if suspend {
            self.save_snapshot(state)?;
            // Bench only. Hold the normal locks on the synchronous saved snapshot.
            // If no authenticated start queues, finish a conventional suspend.
            if manual
                && super::warm::enabled(self.name)
                && self.root == Path::new("/srv/ssd/vms").join(self.name)
                && std::env::var("VMNOOK_TEST_HOLD").as_deref() == Ok("resume14")
            {
                let until = Instant::now() + Duration::from_secs(200);
                while Instant::now() < until {
                    if platform::wake_pending(&self.state)? {
                        // The synchronously saved guest is paused. Let the waiting
                        // controller thaw it before waiting for idle-guard to exit.
                        return Ok(owner_guard);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        } else {
            self.record(json!({"phase":"powering-off"}))?;
        }
        let settled = self.reconcile()?;
        self.prune_after_stop(&settled);
        Ok(None)
    }

    fn save_snapshot(&self, state: &Value) -> Result<()> {
        let policy = policy::report(self.host, &self.root, self.name)?;
        if policy.is_mismatch() {
            return Err(Failure::refused(format!(
                "{}: policy mismatch; stop the VM and run policy bump",
                self.name
            )));
        }
        let config = platform::read_json(&self.root.join("firecracker.json"))?;
        let expected = config["machine-config"]["mem_size_mib"]
            .as_u64()
            .filter(|bytes| *bytes > 0)
            .and_then(|bytes| bytes.checked_mul(1 << 20))
            .ok_or_else(|| Failure::failed("Invalid Firecracker memory size"))?;
        let available = platform::available_space(&File::open(&self.state)?)?;
        if available < u128::from(expected) {
            return Err(Failure::failed(format!(
                "{}: insufficient space for memory snapshot: need at least {expected} bytes, {available} available",
                self.name
            )));
        }
        let mut retained = super::retention::snapshot_names(state, "retention")?;
        let name = format!("snapshot-{}", policy::new_epoch()?);
        let path = self.state.join(&name);
        let mut generations = state["generations"].as_array().cloned().unwrap_or_default();
        generations.push(json!(name));
        self.record(json!({"phase":"saving","snapshot":name,"generations":generations}))?;
        let saved = (|| {
            make_private(&path)?;
            self.api(Method::PATCH, "/vm", Some(json!({"state":"Paused"})), 5)?;
            self.api(
                Method::PUT,
                "/snapshot/create",
                Some(json!({
                    "snapshot_type":"Full","snapshot_path":path.join("state"),
                    "mem_file_path":path.join("memory"),"sync_snapshot_files":true
                })),
                600,
            )?;
            for entry in ["memory", "state"] {
                let file = platform::open_owned(&path.join(entry), 0o022, true)?;
                let length = file.metadata()?.len();
                if length == 0 || entry == "memory" && length != expected {
                    return Err(Failure::failed("Incomplete Firecracker snapshot"));
                }
                file.sync_all()?;
            }
            let machine = fs::read_to_string(self.host.config.with_file_name("machine-id"))?;
            let invalid = || Failure::failed("Snapshot or its backing files changed");
            let manifest = json!({
                "machine":machine.trim(),
                "policy_digest":policy.current_digest(),
                "inputs":policy::inputs(self.host,&self.root).ok_or_else(invalid)?,
                "memory":policy::fingerprint(&path.join("memory")).ok_or_else(invalid)?,
                "state":policy::fingerprint(&path.join("state")).ok_or_else(invalid)?
            });
            platform::write_json(&path.join("manifest.json"), &manifest)?;
            File::open(&self.state)?.sync_all()?;
            retained.push(&name);
            self.record(json!({"phase":"saved","retention":retained}))?;
            Ok(())
        })();
        if saved.is_err() {
            let _ = self.reconcile();
            if File::open(&self.state)
                .and_then(|directory| platform::available_space(&directory))
                .is_ok_and(|bytes| bytes == 0)
            {
                return Err(Failure::failed(format!(
                    "{}: ran out of disk space while saving the memory snapshot",
                    self.name
                )));
            }
        }
        saved
    }

    fn guard_refusal(&self) -> Failure {
        Failure::refused(format!(
            "{}: owner SSH is active or its admission guard is unavailable",
            self.name
        ))
    }

    fn owner_guard(&self) -> Result<Option<OwnerGuard>> {
        let path = self.state.join("ssh-admin.keys");
        let owners = match platform::open_owned(&path, 0o077, true) {
            Ok(keys) => keys.metadata()?.len() != 0,
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        if !owners && enrollment::shell_fingerprint(&self.state)?.is_none() {
            return Ok(None);
        }
        let mut guard = OwnerGuard(
            Command::new("/usr/bin/ssh")
                .env_clear()
                .args(self.guest_command("idle-guard", true)?)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let stdout = guard.0.stdout.as_mut().unwrap();
        let mut event = libc::pollfd {
            fd: stdout.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut event, 1, 10000) };
        let mut response = [0; 64];
        if ready <= 0
            || stdout.read(&mut response).ok() != Some(6)
            || &response[..6] != b"ready\n"
            || guard.0.try_wait()?.is_some()
        {
            return Err(self.guard_refusal());
        }
        Ok(Some(guard))
    }
}

struct OwnerGuard(Child);

impl Drop for OwnerGuard {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        if !matches!(self.0.wait_timeout(Duration::from_secs(5)), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

pub enum ShellAfter {
    Suspend,
    Stop,
}

pub enum GuestCommand<'a> {
    Bash(&'a str),
    Ask(&'a str),
}

pub fn shell(
    host: &Host,
    name: &str,
    command: GuestCommand<'_>,
    start: bool,
    after: Option<ShellAfter>,
) -> Result<u8> {
    let mut ssh = Command::new("/usr/bin/ssh");
    let script = match command {
        GuestCommand::Bash(script) => script,
        GuestCommand::Ask(prompt) => {
            // Only the fixed launcher reaches Bash. Harness reads the prompt from stdin.
            ssh.stdin(platform::stdin_bytes(prompt.as_bytes())?);
            include_str!("ask.sh")
        }
    };
    let vm = Vm::open(host, name)?;
    let admission = if start {
        platform::wake_lock(&vm.state)?
    } else {
        platform::try_lifecycle_lock(&vm.state, libc::LOCK_SH)?
            .ok_or_else(|| Failure::refused(format!("{name}: lifecycle operation in progress")))?
    };
    vm.require_enrollment()?;
    let key = enrollment::shell_identity(host, &vm.state, name)?;
    if start && vm.reconcile()?["phase"] != "running" {
        let _package = crate::install::release::vm_start_lock(host)?;
        if !vm.start_and_wait_ready()? {
            return Err(Failure::failed(format!(
                "{name}: guest not ready; command not sent"
            )));
        }
    }
    let state = vm.state()?;
    if state["phase"] != "running"
        || vm.actual(false)? != (Power::Running, state["process"].clone())
    {
        return Err(Failure::refused(format!(
            "{name}: start the VM first with sudo vmnook start {name}"
        )));
    }
    let known = vm.options["ssh"]["known_hosts"]
        .as_str()
        .expect("verified enrollment");
    let assignment = platform::assignment_read_lock(&host.vms)?;
    let row = vm.assigned_under_lock()?;
    // The guest login shell takes the shared idle lock before it starts Bash.
    // Keep admission until Bash acknowledges that handoff, even without --stop.
    let script = format!("printf '\\000' || exit 255\n{script}");
    let args = vm.ssh_command(&row, &key, known, &script, true)?;
    let mut child = ssh.env_clear().args(args).stdout(Stdio::piped()).spawn()?;
    drop(assignment);
    let mut output = child.stdout.take().unwrap();
    let forwarded = (|| -> io::Result<bool> {
        let mut ack = [0];
        let acknowledged = output.read(&mut ack)? == 1 && ack == [0];
        drop(admission);
        if acknowledged {
            let mut stdout = File::from(io::stdout().as_fd().try_clone_to_owned()?);
            io::copy(&mut output, &mut stdout)?;
        }
        Ok(acknowledged)
    })();
    drop(output);
    if forwarded.is_err() {
        let _ = child.kill();
    }
    let code = child.wait()?.code().unwrap_or(255) as u8;
    if !forwarded? {
        return if code == 0 {
            Err(Failure::failed(
                "Guest shell did not acknowledge the command",
            ))
        } else {
            Ok(code)
        };
    }
    let Some(after) = after else {
        return Ok(code);
    };
    // OpenSSH also returns 255 on transport failure. Completion is uncertain.
    if code == 255 {
        return Ok(code);
    }
    let suspend = matches!(after, ShellAfter::Suspend);
    if let Err(error) = stop_vm(&vm, suspend, false, Some(&state["process"])) {
        if code == 0 {
            return Err(error);
        }
        eprintln!("{}", error.message);
    }
    Ok(code)
}

pub(crate) fn suspended_refusal(name: &str) -> Failure {
    Failure::refused(format!(
        "{name}: suspended. To discard the saved memory state, run sudo vmnook stop {name} --abandon-snapshot"
    ))
}

pub fn stop(host: &Host, name: &str, suspend: bool, abandon: bool) -> Result<u8> {
    let vm = Vm::open(host, name)?;
    stop_vm(&vm, suspend, abandon, None)?;
    println!("{name}: {}", if suspend { "suspended" } else { "stopped" });
    Ok(0)
}

fn stop_vm(vm: &Vm<'_>, suspend: bool, abandon: bool, shell_process: Option<&Value>) -> Result<()> {
    let name = vm.name;
    let mode = if suspend {
        "suspend"
    } else if abandon {
        "abandon_snapshot"
    } else {
        "poweroff"
    };
    let mut handoff = None;
    let result = (|| {
        let _gate = platform::lifecycle_lock(&vm.state)?;
        if abandon {
            confirm(
                &format!("Retire the active snapshot for {name}? [y/N] "),
                "Snapshot retirement cancelled",
            )?;
            if vm.actual(false)?.0 != Power::Stopped {
                return Err(Failure::refused(format!(
                    "{name}: Firecracker must be inactive"
                )));
            }
            let state = vm.state()?;
            if state["phase"] == "stopped" && state["snapshot"].is_null() {
                return Ok(());
            }
            if state["phase"] != "suspended" {
                return Err(Failure::refused(format!(
                    "{name}: no active suspended snapshot"
                )));
            }
            if vm.host.alive(&state["process"]) {
                return Err(Failure::refused(format!(
                    "{name}: stop the VM before snapshot retirement"
                )));
            }
            vm.retire_snapshot(&state)
        } else {
            handoff = vm.idle_stop(suspend, shell_process)?;
            Ok(())
        }
    })();
    // In the manual trial only, both queue and admission are now released.
    // The guard was alive throughout the flush and full snapshot.
    drop(handoff);
    audit("lifecycle.stop", name, &result, json!({"mode":mode}));
    result
}

pub fn acknowledge(host: &Host, name: &str, interactive: bool) -> Result<u8> {
    let vm = Vm::open(host, name)?;
    let result = (|| {
        if !interactive {
            let _gate = platform::lifecycle_lock(&vm.state)?;
            return acknowledge_locked(&vm, None);
        }
        let state = vm.state()?;
        let request = &state["request"];
        let uncertain = |entry: &Value| {
            entry["status"] == "uncertain"
                || entry["status"] == "in-flight" && !host.alive(&entry["pid"])
        };
        if !uncertain(request) {
            return Err(Failure::refused(if request["status"] == "in-flight" {
                "request is still in flight; wait or inspect the session"
            } else {
                "no uncertain request to acknowledge"
            }));
        }
        println!(
            "{name}: uncertain request {}; check the session in the browser",
            request["method"].as_str().unwrap_or("unknown")
        );
        println!("The request will not be resent.");
        confirm(
            &format!("Acknowledge the uncertain request for {name}? [y/N] "),
            "acknowledge cancelled",
        )?;
        let _gate = platform::lifecycle_lock(&vm.state)?;
        acknowledge_locked(&vm, Some(request))
    })();
    audit("lifecycle.request_acknowledged", name, &result, json!({}));
    result?;
    if interactive {
        println!("{name}: acknowledged; the request will not be resent");
    }
    Ok(0)
}

fn acknowledge_locked(vm: &Vm<'_>, expected: Option<&Value>) -> Result<()> {
    let latest = vm.reconcile()?;
    let request = &latest["request"];
    if expected.is_some_and(|expected| request != expected) {
        return Err(Failure::refused(
            "request changed while waiting for confirmation; inspect the session and retry",
        ));
    }
    if request["status"] != "uncertain"
        && (request["status"] != "in-flight" || vm.host.alive(&request["pid"]))
    {
        return Err(Failure::refused(format!(
            "{}: only an uncertain request can be acknowledged",
            vm.name
        )));
    }
    vm.record(json!({"request":{"status":"acknowledged"},"idle_since":null}))?;
    Ok(())
}

fn confirm(prompt: &str, refusal: &str) -> Result<()> {
    if unsafe { libc::isatty(libc::STDIN_FILENO) } != 1 {
        return Err(Failure::refused(refusal));
    }
    print!("{prompt}");
    io::stdout().flush()?;
    let mut response = String::new();
    if io::stdin().read_line(&mut response)? == 0
        || !response
            .trim_end_matches(['\r', '\n'])
            .eq_ignore_ascii_case("y")
    {
        return Err(Failure::refused(refusal));
    }
    Ok(())
}
