pub mod control;
pub mod power;
mod retention;
pub use retention::prune_snapshots;
pub(crate) mod warm;
pub mod web;

use crate::{
    cli::{Failure, Result},
    enrollment, inspect, network,
    platform::{self, Host},
    policy,
};
use reqwest::{Method, blocking::Client};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use wait_timeout::ChildExt;

const ACTIVE: &[&str] = &[
    "starting",
    "restoring",
    "resuming",
    "running",
    "saving",
    "saved",
    "powering-off",
];
const RUNTIME: &str = "/run/vm-lifecycle";

#[derive(PartialEq, Eq)]
enum Power {
    Stopped,
    Running,
    Paused,
    Empty,
}

struct Vm<'a> {
    host: &'a Host,
    name: &'a str,
    root: PathBuf,
    state: PathBuf,
    unit: String,
    socket: PathBuf,
    options: Value,
}

impl<'a> Vm<'a> {
    fn open(host: &'a Host, name: &'a str) -> Result<Self> {
        let options = inspect::config(host)?.remove(name).ok_or_else(|| {
            Failure::refused(format!("{name}: run sudo vmnook enroll {name} first"))
        })?;
        Self::with_options(host, name, options)
    }

    fn with_options(host: &'a Host, name: &'a str, options: Value) -> Result<Self> {
        let root = host.vms.join(name);
        if !root
            .symlink_metadata()
            .is_ok_and(|info| info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0)
        {
            return Err(Failure::refused(format!("Unknown VM: {name}")));
        }
        Ok(Self {
            host,
            name,
            state: root.join(".lifecycle"),
            unit: format!("firecracker-{name}.service"),
            socket: format!("/run/firecracker-{name}/api.sock").into(),
            root,
            options,
        })
    }

    fn state(&self) -> Result<Value> {
        let record = self.state.join("registry.json");
        match platform::open_owned(&record, 0o077, true) {
            Ok(file) => {
                let state = platform::read_json_from(file)?;
                if state["phase"].is_string() {
                    Ok(state)
                } else {
                    Err(Failure::failed(format!(
                        "{}: invalid lifecycle registry",
                        self.name
                    )))
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(json!({"phase":"stopped"})),
            Err(error) => Err(error.into()),
        }
    }

    fn record(&self, fields: Value) -> Result<Value> {
        let _lock = platform::lock_file(&self.state.join("registry.lock"), libc::LOCK_EX, true)?;
        let mut current = self.state()?;
        current
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        platform::write_json(&self.state.join("registry.json"), &current)?;
        Ok(current)
    }

    fn systemctl(&self, arguments: &[&str], timeout: u64) -> Result<Vec<u8>> {
        let checked = platform::run(
            &self.host.systemctl,
            arguments,
            Duration::from_secs(timeout),
        )?;
        if checked.status.success() {
            Ok(checked.stdout)
        } else {
            Err(Failure::failed(format!(
                "systemctl {}: {}",
                arguments.join(" "),
                String::from_utf8_lossy(&checked.stderr).trim_end()
            )))
        }
    }

    fn api(&self, verb: Method, path: &str, data: Option<Value>, timeout: u64) -> Result<Value> {
        firecracker_api(self.name, &self.socket, verb, path, data, timeout)
    }

    fn actual(&self, starting: bool) -> Result<(Power, Value)> {
        let output = self.systemctl(&["show", "--property=MainPID,ActiveState", &self.unit], 5)?;
        let text = std::str::from_utf8(&output).map_err(io::Error::other)?;
        let mut fields = text.lines().filter_map(|line| line.split_once('='));
        let entries: std::collections::BTreeMap<_, _> = fields.by_ref().collect();
        let pid = entries
            .get("MainPID")
            .and_then(|pid| pid.parse::<u64>().ok());
        match (entries.get("ActiveState").copied(), pid) {
            (Some("inactive" | "failed"), Some(0)) => return Ok((Power::Stopped, Value::Null)),
            (Some("active"), Some(1..)) => (),
            _ => {
                return Err(Failure::failed(format!(
                    "{}: unit is transitioning",
                    self.name
                )));
            }
        }
        let pid = pid.unwrap();
        let identity = self.host.identity(pid).ok_or_else(|| {
            Failure::failed(format!("{}: Firecracker PID disappeared", self.name))
        })?;
        let deadline = Instant::now()
            + if starting {
                Duration::from_secs(10)
            } else {
                Duration::ZERO
            };
        let response = loop {
            match self.api(Method::GET, "/", None, 5) {
                Ok(response) => break response,
                Err(error) if Instant::now() >= deadline => return Err(error),
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        };
        let power = match response["state"].as_str() {
            Some("Running") => Power::Running,
            Some("Paused") => Power::Paused,
            Some("Not started") => Power::Empty,
            _ => {
                return Err(Failure::failed(format!(
                    "{}: unrecognized Firecracker state",
                    self.name
                )));
            }
        };
        if !self.host.alive(&identity) {
            return Err(Failure::failed(format!(
                "{}: Firecracker PID changed during inspection",
                self.name
            )));
        }
        Ok((power, identity))
    }

    fn require_start(&self, launch: bool, release: &mut policy::ReleaseDigest) -> Result<()> {
        self.require_enrollment()?;
        let name = self.name;
        let _reservation = if launch {
            platform::assignment_read_lock(&self.host.vms)?
        } else {
            platform::assignment_lock(&self.host.vms)?
        };
        self.assigned_under_lock()?;
        if launch {
            let owners = read_slots()?;
            if !matches!(
                self.state()?["phase"].as_str(),
                Some("starting" | "restoring")
            ) || !self.host.alive(&owners[name])
            {
                return Err(Failure::refused(format!(
                    "{name}: start this managed unit through vmnook start"
                )));
            }
        }
        if policy::report_with_release(self.host, &self.root, name, release)?.is_mismatch() {
            return Err(Failure::refused(format!(
                "{name}: policy mismatch; run sudo vmnook policy status {name}, stop the VM, then run sudo vmnook policy bump {name}"
            )));
        }
        Ok(())
    }

    fn require_enrollment(&self) -> Result<()> {
        let name = self.name;
        let check = enrollment::status(self.host, &self.state, name, Some(&self.options));
        if check["state"] != "complete" {
            let state = check["state"].as_str().unwrap_or("unknown");
            let reason = check["reason"]
                .as_str()
                .map(|reason| format!(": {reason}"))
                .unwrap_or_default();
            return Err(Failure::refused(format!(
                "{name}: enrollment {state}{reason}; run sudo vmnook enroll {name}"
            )));
        }
        Ok(())
    }

    fn assigned_under_lock(&self) -> Result<Value> {
        let name = self.name;
        let meta = platform::read_json_from(platform::open_owned(
            &self.root.join("vm.json"),
            0o022,
            true,
        )?)?;
        if meta.get("assignment_generation").is_none() {
            return Err(Failure::refused(format!(
                "{name}: release and reassign the legacy network slot before starting"
            )));
        }
        let invalid = || {
            Failure::refused(format!(
                "{name}: no available network slot; see vmnook slot status"
            ))
        };
        let slot = meta["slot"]
            .as_u64()
            .and_then(|value| u8::try_from(value).ok())
            .filter(|slot| *slot < 64)
            .ok_or_else(invalid)?;
        if inspect::truthy(&meta["slot_transaction"])
            || meta["assignment_generation"]
                .as_str()
                .is_none_or(str::is_empty)
        {
            return Err(invalid());
        }
        if inspect::slots_locked(self.host)?[usize::from(slot)]
            != json!({"slot":slot,"vm":name,"state":"assigned"})
        {
            return Err(Failure::refused(format!(
                "{name}: network slot ownership changed"
            )));
        }
        let addressing = network::addresses(slot).unwrap();
        if addressing
            .as_object()
            .unwrap()
            .iter()
            .any(|(key, value)| meta[key] != *value)
        {
            return Err(Failure::refused(format!("{name}: invalid slot address")));
        }
        let configuration = platform::read_json(&self.root.join("firecracker.json"))?;
        if configuration["network-interfaces"]
            != json!([{"iface_id":"net1","host_dev_name":meta["tap"],"guest_mac":meta["mac"]}])
        {
            return Err(Failure::refused(format!(
                "{name}: Firecracker network does not match the slot assignment"
            )));
        }
        Ok(meta)
    }

    fn snapshot(&self, state: &Value) -> Result<PathBuf> {
        self.snapshot_with_release(state, &mut policy::ReleaseDigest::default())
    }

    fn snapshot_with_release(
        &self,
        state: &Value,
        release: &mut policy::ReleaseDigest,
    ) -> Result<PathBuf> {
        let mismatch = || {
            Failure::refused(format!(
                "{}: snapshot or its backing files changed; run sudo vmnook cold-boot {} or sudo vmnook policy recover {}",
                self.name, self.name, self.name
            ))
        };
        let name = state["snapshot"]
            .as_str()
            .filter(|name| policy::valid_snapshot(name))
            .ok_or_else(mismatch)?;
        let directory = self.state.join(name);
        let report = policy::active_report(self.host, &self.root, self.name, release)?;
        if report.is_mismatch()
            || !report
                .snapshots
                .iter()
                .any(|snapshot| snapshot.active && snapshot.name == name && snapshot.state == "ok")
        {
            return Err(mismatch());
        }
        let configuration = platform::read_json(&self.root.join("firecracker.json"))?;
        let size = configuration["machine-config"]["mem_size_mib"]
            .as_u64()
            .and_then(|size| size.checked_mul(1 << 20))
            .ok_or_else(mismatch)?;
        for (file, minimum) in [("memory", size), ("state", 1)] {
            let opened = platform::open_owned(&directory.join(file), 0o022, true)?;
            let found = opened.metadata()?.len();
            if found < minimum || (file == "memory" && found != minimum) {
                return Err(mismatch());
            }
        }
        Ok(directory)
    }

    fn reconcile(&self) -> Result<Value> {
        let state = self.state()?;
        let phase = state["phase"].as_str().unwrap();
        // A process exit or a new boot says nothing about a submitted turn's side effects.
        let unresolved = control::unresolved(&state).then_some(&state["request"]);
        let (power, process) =
            self.actual(matches!(phase, "starting" | "restoring" | "resuming"))?;
        match (phase, power) {
            ("stopped", Power::Stopped) => Ok(state),
            ("suspended", Power::Stopped) => {
                self.snapshot(&state)?;
                Ok(state)
            }
            ("restoring", Power::Stopped) => {
                let suspended = self.record(json!({"phase":"suspended","process":null}))?;
                self.snapshot(&suspended)?;
                Ok(suspended)
            }
            ("resuming", Power::Stopped) => Err(Failure::refused(format!("{}: interrupted resume may have changed the guest disk",self.name))),
            ("starting"|"running", Power::Stopped) if !self.host.alive(&state["process"]) => self.record(json!({
                "phase":"stopped","process":null,"idle_since":null,"request":unresolved,"snapshot":null
            })),
            ("running", Power::Running) if state["process"] == process => Ok(state),
            ("starting", Power::Running) => self.record(json!({
                "phase":"running","process":process,"idle_since":null,"request":unresolved
            })),
            ("restoring", power @ (Power::Empty|Power::Paused)) => {
                let path = self.snapshot(&state)?;
                let was_empty = power == Power::Empty;
                if self.actual(true)? != (power, process.clone()) {
                    return Err(Failure::refused(format!("{}: restore process changed",self.name)));
                }
                if was_empty {
                    self.api(Method::PUT,"/snapshot/load",Some(json!({
                        "snapshot_path":path.join("state"),
                        "mem_backend":{"backend_type":"File","backend_path":path.join("memory")},
                        "resume_vm":false
                    })),120)?;
                }
                self.record(json!({"phase":"resuming","process":process}))?;
                self.resume_api(process)
            }
            ("resuming", Power::Paused|Power::Running) if state["process"] == process => self.resume_api(process),
            ("saving", power @ (Power::Running|Power::Paused)) if state["process"] == process => {
                if power == Power::Paused {
                    self.api(Method::PATCH,"/vm",Some(json!({"state":"Resumed"})),5)?;
                }
                self.record(json!({"phase":"running","snapshot":null,"idle_since":null}))
            }
            ("saved", Power::Paused) if state["process"] == process => {
                self.snapshot(&state)?;
                self.systemctl(&["stop",&self.unit],900)?;
                if self.actual(false)?.0 != Power::Stopped || self.host.alive(&process) {
                    return Err(Failure::refused("Previous Firecracker process mapping may still be live"));
                }
                self.snapshot(&state)?;
                self.record(json!({"phase":"suspended","process":null}))
            }
            ("saved", Power::Stopped) => {
                self.snapshot(&state)?;
                if self.host.alive(&state["process"]) {
                    return Err(Failure::refused("Previous Firecracker process mapping may still be live"));
                }
                self.record(json!({"phase":"suspended","process":null}))
            }
            ("powering-off", Power::Running) if state["process"] == process => {
                self.systemctl(&["stop",&self.unit],900)?;
                if self.actual(false)?.0 != Power::Stopped || self.host.alive(&process) {
                    return Err(Failure::refused("Previous Firecracker process mapping may still be live"));
                }
                self.record(json!({"phase":"stopped","process":null,"idle_since":null,"request":unresolved,"snapshot":null}))
            }
            ("powering-off", Power::Stopped) if !self.host.alive(&state["process"]) => self.record(json!({
                "phase":"stopped","process":null,"idle_since":null,"request":unresolved,"snapshot":null
            })),
            _ => Err(Failure::refused(format!("{}: unexpected Firecracker state for phase {phase}; check vmnook status",self.name))),
        }
    }

    fn resume_api(&self, process: Value) -> Result<Value> {
        self.resume_with_release(process, &mut policy::ReleaseDigest::default())
    }

    fn resume_with_release(
        &self,
        process: Value,
        release: &mut policy::ReleaseDigest,
    ) -> Result<Value> {
        let (power, observed) = self.actual(true)?;
        if process != observed || !matches!(power, Power::Paused | Power::Running) {
            return Err(Failure::refused(format!(
                "{}: restore process changed",
                self.name
            )));
        }
        if power == Power::Paused {
            self.snapshot_with_release(&self.state()?, release)?;
            self.api(Method::PATCH, "/vm", Some(json!({"state":"Resumed"})), 5)?;
        }
        self.record(json!({"phase":"running","snapshot":null,"idle_since":null,"process":process}))
    }

    fn available_slots(&self) -> Result<(File, Value)> {
        let lock = lock_runtime_slots()?;
        let mut slots = read_slots()?;
        let owners = slots.as_object_mut().unwrap();
        owners.retain(|_, process| self.host.alive(process));
        let mut interrupted = Vec::new();
        for record in inspect::inventory(self.host)? {
            let name = record["name"].as_str().unwrap();
            if owners.contains_key(name) {
                continue;
            }
            let registry = self.host.vms.join(name).join(".lifecycle/registry.json");
            let Ok(state) = platform::read_json(&registry) else {
                continue;
            };
            let phase = state["phase"].as_str().unwrap_or_default();
            if ACTIVE.contains(&phase) && self.host.alive(&state["process"]) {
                owners.insert(name.to_owned(), state["process"].clone());
            } else if matches!(phase, "starting" | "restoring")
                && !matches!(policy::confirmed_stopped(self.host, name), Ok(true))
            {
                // The controller can exit before it records the Firecracker PID.
                // Count this VM without granting launch rights to a stale owner.
                interrupted.push(name.to_owned());
            }
        }
        let limit = inspect::running_limit(&platform::read_json(&self.host.config)?)?;
        let occupied = owners.len() + interrupted.len();
        if !owners.contains_key(self.name) && occupied >= usize::from(limit) {
            let mut names = interrupted;
            names.extend(owners.keys().cloned());
            names.sort_unstable();
            return Err(Failure::refused(format!(
                "VM limit reached ({limit}); slots held by: {}",
                names.join(", ")
            )));
        }
        Ok((lock, slots))
    }

    // Caller holds wake admission. Retry only the readiness check, never the payload.
    fn start_and_wait_ready(&self) -> Result<bool> {
        let result = self.start(None);
        audit("lifecycle.start", self.name, &result, json!({}));
        result?;
        let deadline = Instant::now() + Duration::from_secs(120);
        while !self.guest("ready", None, 25)?.status.success() {
            if Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        Ok(true)
    }

    fn start(&self, capacity: Option<(File, Value)>) -> Result<()> {
        if crate::model::proxy_change::pending(&self.state)?.is_some() {
            self.require_enrollment()?;
            if self.reconcile()?["phase"] == "stopped" {
                crate::model::proxy_change::apply(self.host, &self.root, &self.state, self.name)?;
            }
        }
        let trial_clock = Instant::now();
        // Only the saved-process resume below shares this digest across checks.
        // Each check still reopens the release and verifies its metadata.
        let mut release = policy::ReleaseDigest::default();
        self.require_start(false, &mut release)?;
        if warm::enabled(self.name) && self.root == Path::new("/srv/ssd/vms").join(self.name) {
            let saved = self.state()?;
            if saved["phase"] == "saved" {
                let process = saved["process"].clone();
                if self.actual(false)? != (Power::Paused, process.clone())
                    || control::unresolved(&saved)
                {
                    return Err(Failure::refused("Test suspend process changed"));
                }
                // Validate snapshot BEFORE allowing a transition, keep all regular resume checks.
                self.snapshot_with_release(&saved, &mut release)?;
                let checked = trial_clock.elapsed().as_millis();
                self.record(json!({"phase":"resuming","process":process}))?;
                self.resume_with_release(process, &mut release)?;
                eprintln!(
                    "bench14 same_process checked_ms={} resumed_ms={}",
                    checked,
                    trial_clock.elapsed().as_millis()
                );
                return Ok(());
            }
        }
        let before_start = self.reconcile()?;
        if before_start["phase"] == "running" {
            return Ok(());
        }
        let (limit, mut slots) = match capacity {
            Some(slots) => slots,
            None => self.available_slots()?,
        };
        let path = Path::new(RUNTIME).join("slots.json");
        let this = self
            .host
            .identity(u64::from(std::process::id()))
            .ok_or_else(|| Failure::failed("Cannot identify the controller process"))?;
        slots[self.name] = this;
        platform::write_json(&path, &slots)?;
        let mut limit = Some(limit);
        let result = (|| {
            let state = self.reconcile()?;
            if state["phase"] == "running" {
                return Ok(());
            }
            let phase = if state["phase"] == "suspended" {
                "restoring"
            } else {
                network::internet::prepare_boot(self.host, &self.root, &self.state, self.name)?;
                "starting"
            };
            self.record(json!({"phase":phase,"idle_since":null}))?;
            // The controller owns a slot and still holds per-VM admission.
            // Serialize only network setup: those units need exclusive access
            // to assignments, which the first restored guests need to read.
            // Never make a completed restore wait for this queue to drain.
            let setup = if phase == "restoring" {
                drop(limit.take());
                Some(platform::lock_file(
                    &runtime_dir()?.join("restore-network.lock"),
                    libc::LOCK_EX,
                    true,
                )?)
            } else {
                None
            };
            self.systemctl(
                &[
                    "restart",
                    &format!("firecracker-network-{}.service", self.name),
                ],
                60,
            )?;
            drop(setup);
            self.systemctl(&["start", &self.unit], 60)?;
            if self.reconcile()?["phase"] != "running" {
                return Err(Failure::failed(format!(
                    "{}: the VM did not start",
                    self.name
                )));
            }
            Ok(())
        })();
        if result.is_err()
            && self.state().is_ok_and(|state| {
                matches!(
                    state["phase"].as_str(),
                    Some("starting" | "restoring" | "resuming")
                )
            })
        {
            let _ = self.reconcile();
        }
        let current = self.state()?;
        // Other controllers can have reserved, completed or failed meanwhile.
        // Merge only our own result into the latest table under the same lock.
        let _limit = match limit {
            Some(lock) => lock,
            None => {
                let lock = lock_runtime_slots()?;
                slots = read_slots()?;
                lock
            }
        };
        if current["phase"]
            .as_str()
            .is_some_and(|phase| ACTIVE.contains(&phase))
            && self.host.alive(&current["process"])
        {
            slots[self.name] = current["process"].clone();
        } else {
            slots.as_object_mut().unwrap().remove(self.name);
        }
        platform::write_json(&path, &slots)?;
        result
    }

    fn retire_snapshot(&self, state: &Value) -> Result<()> {
        let name = state["snapshot"]
            .as_str()
            .filter(|name| policy::valid_snapshot(name))
            .ok_or_else(|| {
                Failure::refused(format!("{}: invalid snapshot generation", self.name))
            })?;
        let path = self.state.join(name);
        if !path
            .symlink_metadata()
            .is_ok_and(|info| info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0)
        {
            return Err(Failure::refused(format!(
                "{}: unsafe snapshot generation",
                self.name
            )));
        }
        let mut generations = state["generations"].as_array().cloned().unwrap_or_default();
        generations.retain(|value| value != name);
        let mut retained = retention::snapshot_names(state, "retention")?;
        retained.retain(|snapshot| *snapshot != name);
        let obsolete = self.state.join("obsolete");
        make_private(&obsolete)?;
        platform::rename_new(&path, &obsolete.join(name))?;
        File::open(&obsolete)?.sync_all()?;
        File::open(&self.state)?.sync_all()?;
        self.record(json!({
            "phase":"stopped","snapshot":null,"process":null,"generations":generations,"retention":retained
        }))?;
        Ok(())
    }
}

fn make_private(directory: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(directory) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    let metadata = directory.symlink_metadata()?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o7777 != 0o700 {
        return Err(Failure::refused(format!(
            "Unsafe directory: {}",
            directory.display()
        )));
    }
    Ok(())
}

fn runtime_dir() -> Result<&'static Path> {
    let path = Path::new(RUNTIME);
    make_private(path)?;
    Ok(path)
}

fn lock_runtime_slots() -> Result<File> {
    platform::lock_file(&runtime_dir()?.join("slots.lock"), libc::LOCK_EX, true)
}

pub fn capacity(host: &Host, count: Option<u8>) -> Result<u8> {
    let limit = if let Some(count) = count {
        let _slots = lock_runtime_slots()?;
        let _assignment = platform::assignment_lock(&host.vms)?;
        let mut config = platform::read_json(&host.config)?;
        if !config["vms"].is_object() {
            return Err(Failure::failed(
                "Lifecycle configuration must contain a vms object",
            ));
        }
        if config["max_running_vms"].as_u64() != Some(u64::from(count)) {
            let previous = inspect::running_limit(&config).ok();
            config["max_running_vms"] = json!(count);
            platform::write_json(&host.config, &config)?;
            if previous != Some(count) {
                crate::audit::emit(
                    "lifecycle.capacity_changed",
                    "host",
                    "ok",
                    None,
                    json!({"previous": previous, "limit": count}),
                );
            }
        }
        count
    } else {
        inspect::running_limit(&platform::read_json(&host.config)?)?
    };
    println!("Maximum running VMs: {limit}");
    Ok(0)
}

fn read_slots() -> Result<Value> {
    let path = Path::new(RUNTIME).join("slots.json");
    read_slots_with(|| platform::open_owned(&path, 0o077, false))
}

fn read_slots_with(mut open: impl FnMut() -> io::Result<File>) -> Result<Value> {
    // Launch cannot wait for slots.lock: its parent holds it on cold boots.
    // A concurrent atomic replacement can unlink our fd between open and stat.
    for _ in 0..4 {
        let file = match open() {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(json!({})),
            Err(error) => return Err(error.into()),
        };
        match file.metadata()?.nlink() {
            0 => continue,
            1 => {}
            _ => return Err(Failure::failed("Unsafe hard links to runtime slot table")),
        }
        let data = platform::read_json_from(file)?;
        if !data.is_object() {
            return Err(Failure::failed("Invalid runtime slot table"));
        }
        return Ok(data);
    }
    Err(Failure::failed("Runtime slot table changed repeatedly"))
}

pub fn launch(host: &Host, name: &str) -> Result<u8> {
    let vm = Vm::open(host, name)?;
    vm.require_start(true, &mut policy::ReleaseDigest::default())?;
    let state = vm.state()?;
    let mut process = Command::new(&host.firecracker);
    process.arg("--api-sock").arg(&vm.socket);
    match state["phase"].as_str() {
        Some("starting") => {
            process
                .arg("--config-file")
                .arg(vm.root.join("firecracker.json"));
        }
        Some("restoring") => {
            vm.snapshot(&state)?;
        }
        _ => {
            return Err(Failure::refused(format!(
                "{name}: start this managed unit through vmnook start"
            )));
        }
    }
    crate::console::serve(&vm.socket.with_file_name("console.sock"), process)
}

pub fn start(host: &Host, name: &str, cold: bool, show_result: bool) -> Result<u8> {
    let _package = crate::install::release::vm_start_lock(host)?;
    let vm = Vm::open(host, name)?;
    let mut detail = if cold {
        json!({"mode":"cold-boot","retired_snapshot":false})
    } else {
        json!({})
    };
    let mut retired = false;
    let result = (|| {
        let _gate = platform::wake_lock(&vm.state)?;
        let mut capacity = None;
        if cold {
            let (power, _) = vm.actual(false)?;
            let state = vm.state()?;
            if power != Power::Stopped
                || !matches!(state["phase"].as_str(), Some("stopped" | "suspended"))
            {
                return Err(Failure::refused(format!(
                    "{name}: cold boot requires a stopped or suspended VM"
                )));
            }
            if state["phase"] == "suspended" {
                vm.require_start(false, &mut policy::ReleaseDigest::default())?;
                // Keep the capacity lock through retirement and launch.
                capacity = Some(vm.available_slots()?);
                vm.retire_snapshot(&state)?;
                retired = true;
                detail["retired_snapshot"] = json!(true);
            }
        }
        vm.start(capacity)
    })();
    audit("lifecycle.start", name, &result, detail);
    result?;
    if !show_result {
        return Ok(0);
    }
    if cold {
        println!(
            "{name}: cold boot running{}",
            if retired {
                "; snapshot moved to obsolete"
            } else {
                ""
            }
        );
    } else {
        println!("{name}: running");
    }
    Ok(0)
}

pub fn change_model_proxy(host: &Host, name: &str, attach: bool) -> Result<u8> {
    let _package = crate::install::release::vm_start_lock(host)?;
    let vm = Vm::open(host, name)?;
    let action = if attach { "attach" } else { "detach" };
    let result = (|| {
        let _admission = platform::lifecycle_lock(&vm.state)?;
        vm.require_enrollment()?;
        if !crate::model::proxy_change::schedule(host, &vm.root, &vm.state, name, attach)? {
            println!("{name}: model proxy {action} already in effect");
        } else if vm.state()?["phase"] == "stopped"
            && crate::model::proxy_change::apply(host, &vm.root, &vm.state, name)?
        {
            println!("{name}: model proxy {action} applied");
        } else {
            println!(
                "{name}: model proxy {action} scheduled for the next boot from disk after shutdown"
            );
        }
        Ok(())
    })();
    audit(
        "model.proxy_changed",
        name,
        &result,
        json!({"action":action}),
    );
    result?;
    Ok(0)
}

pub fn idle(host: &Host, name: &str, input: &str) -> Result<u8> {
    let vm = Vm::open(host, name)?;
    let suffix = input.as_bytes().last().copied();
    let multiplier = match suffix {
        Some(b'm') => 60,
        Some(b'h') => 3600,
        _ => 1,
    };
    let seconds = input
        .trim_end_matches(['s', 'm', 'h'])
        .parse::<i64>()
        .ok()
        .and_then(|seconds| seconds.checked_mul(multiplier))
        .ok_or_else(|| Failure::refused("Idle timeout is too large"))?;
    let result = (|| {
        let _gate = platform::lifecycle_lock(&vm.state)?;
        let _assignment = platform::assignment_lock(&host.vms)?;
        let mut config = platform::read_json(&host.config)?;
        let options = config["vms"][name]
            .as_object_mut()
            .ok_or_else(|| Failure::refused(format!("{name}: VM is no longer enrolled")))?;
        if !options.get("ssh").is_some_and(|ssh| {
            ssh.is_object() && ssh["identity"].is_string() && ssh["known_hosts"].is_string()
        }) {
            return Err(Failure::refused(format!(
                "{name}: idle mode requires a positive timeout and managed SSH access"
            )));
        }
        options.insert("idle_mode".into(), json!("suspend"));
        options.insert("idle_seconds".into(), json!(seconds));
        platform::write_json(&host.config, &config)
    })();
    audit(
        "lifecycle.idle_changed",
        name,
        &result,
        json!({"idle_mode":"suspend","idle_seconds":seconds}),
    );
    result?;
    println!("{name}: suspend after {seconds}s idle");
    Ok(0)
}

pub fn set_guest_password(host: &Host, name: &str) -> Result<u8> {
    let result = (|| {
        let vm = Vm::open(host, name)?;
        vm.require_enrollment()?;
        enrollment::require_stopped(host, &vm.state, name)?;
        let path = vm.root.join("rootfs.ext4");
        let disk_before_prompt = platform::open_owned(&path, 0o077, true)?;
        let password = crate::factory::prompt_password(&format!("Console password for {name}: "))?;
        if password.len() > 1024 {
            return Err(Failure::refused("Console password exceeds 1024 bytes"));
        }
        let _admission = platform::lifecycle_lock(&vm.state)?;
        vm.require_enrollment()?;
        enrollment::require_stopped(host, &vm.state, name)?;
        let before = disk_before_prompt.metadata()?;
        let after = platform::open_owned(&path, 0o077, true)?.metadata()?;
        if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Err(Failure::refused(format!(
                "{name}: VM disk changed during the password prompt"
            )));
        }
        enrollment::with_guest_disk(host, &vm.root, &vm.state, name, |disk| {
            let etc = crate::install::guest_directory(disk, &["etc"])?;
            platform::open_owned(&etc.join("passwd"), 0o022, true)?;
            platform::open_owned(&etc.join("shadow"), 0o027, true)?;
            let chpasswd = Path::new("/usr/sbin/chpasswd");
            let help = platform::run(chpasswd, &["--help"], Duration::from_secs(5))?;
            let path_option = if help
                .stdout
                .split(u8::is_ascii_whitespace)
                .any(|word| word == b"--prefix")
            {
                "-P"
            } else {
                // Older shadow-utils require chroot. The disk is mounted noexec.
                "-R"
            };
            // An explicit hash method skips guest PAM in either mode.
            let mut child = Command::new(chpasswd)
                .arg(path_option)
                .arg(disk)
                .args(["-c", "YESCRYPT"])
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            let sent = writeln!(
                child.stdin.take().expect("password pipe"),
                "{name}:{password}"
            );
            match child.wait_timeout(Duration::from_secs(30))? {
                Some(status) if status.success() => sent.map_err(Failure::from),
                Some(_) => Err(Failure::failed("Could not set the guest console password")),
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    Err(Failure::failed(
                        "Setting the guest console password timed out",
                    ))
                }
            }
        })
    })();
    audit("lifecycle.guest_password_changed", name, &result, json!({}));
    result?;
    println!("{name}: guest console password set");
    Ok(0)
}

fn audit(event: &str, name: &str, result: &Result<()>, detail: Value) {
    let (outcome, reason) = match result {
        Ok(()) => ("ok", None),
        Err(error) if error.is_refused() => ("refused", Some("precondition")),
        Err(_) => ("failed", Some("operation_failed")),
    };
    crate::audit::emit(event, name, outcome, reason, detail);
}

pub(crate) fn firecracker_api(
    name: &str,
    socket: &Path,
    verb: Method,
    path: &str,
    data: Option<Value>,
    timeout: u64,
) -> Result<Value> {
    let request_error = |error: reqwest::Error| {
        Failure::failed(format!("{}: Firecracker {verb} {path}: {error}", name))
    };
    let client = Client::builder()
        .unix_socket(socket.to_owned())
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout))
        .build()
        .map_err(request_error)?;
    let data = data
        .map(|value| serde_json::to_string(&value))
        .transpose()?;
    let mut request = client
        .request(verb.clone(), format!("http://localhost{path}"))
        .header("Content-Type", "application/json");
    if let Some(data) = data {
        request = request.body(data);
    }
    let response = request.send().map_err(request_error)?;
    if !response.status().is_success() {
        return Err(Failure::failed(format!(
            "{}: Firecracker {verb} {path}: HTTP {}",
            name,
            response.status().as_u16()
        )));
    }
    let mut contents = Vec::new();
    response.take(1 << 20).read_to_end(&mut contents)?;
    if contents.len() == 1 << 20 {
        return Err(Failure::failed("Firecracker response exceeds limit"));
    }
    if contents.is_empty() {
        Ok(Value::Null)
    } else {
        Ok(serde_json::from_slice(&contents)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_reopen_a_replaced_file_and_reject_hard_links() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("slots.json");
        let open = || platform::open_owned(&path, 0o077, false);
        assert_eq!(read_slots_with(open).unwrap(), json!({}));
        platform::write_json(&path, &json!({"old":1})).unwrap();
        let current = json!({"demo":["boot",9,"99"]});
        let mut first = true;
        let slots = read_slots_with(|| {
            let file = open()?;
            if first {
                first = false;
                platform::write_json(&path, &current).unwrap();
            }
            Ok(file)
        })
        .unwrap();
        assert_eq!(slots, current);
        fs::hard_link(&path, dir.path().join("alias")).unwrap();
        assert!(read_slots_with(open).is_err());
    }

    #[test]
    fn slots_do_not_retry_replacements_forever() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("slots.json");
        platform::write_json(&path, &json!({})).unwrap();
        let stale = platform::open_owned(&path, 0o077, true).unwrap();
        platform::write_json(&path, &json!({})).unwrap();
        let mut attempts = 0;
        let result = read_slots_with(|| {
            attempts += 1;
            assert!(attempts <= 4);
            stale.try_clone()
        });
        assert!(result.is_err());
        assert!(attempts > 1);
    }

    #[test]
    fn only_a_missing_registry_defaults_to_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let vm = Vm {
            host: &Host::default(),
            name: "demo",
            root: dir.path().into(),
            state: dir.path().join(".lifecycle"),
            unit: String::new(),
            socket: PathBuf::new(),
            options: json!({}),
        };
        fs::create_dir(&vm.state).unwrap();
        let registry = vm.state.join("registry.json");
        assert_eq!(vm.state().unwrap(), json!({"phase":"stopped"}));

        let running = json!({"phase":"running"});
        platform::write_json(&registry, &running).unwrap();
        assert_eq!(vm.state().unwrap(), running);
        fs::write(&registry, r#"{"phase":"running""#).unwrap();
        assert!(vm.state().is_err());
        platform::write_json(&registry, &json!({})).unwrap();
        assert!(vm.state().is_err());
    }
}
