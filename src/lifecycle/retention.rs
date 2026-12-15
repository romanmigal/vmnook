use super::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::os::fd::AsRawFd;

const FILES: &[&str] = &["memory", "state", "manifest.json"];

// Only the long-running watcher keeps this hint. Manual operations, a
// registry change and interrupted cleanup always get a fresh check.
#[derive(Default)]
pub(super) struct RetentionCheck {
    empty: Option<(Instant, Value)>,
}

pub fn prune_snapshots(host: &Host, name: &str, dry_run: bool) -> Result<u8> {
    let vm = Vm::open(host, name)?;
    let _admission = if dry_run {
        None
    } else {
        Some(platform::lifecycle_lock(&vm.state)?)
    };
    let plan = vm.snapshot_retention(&vm.state()?)?;
    let total: u64 = plan.iter().map(|item| item.bytes).sum();
    let reclaimable: u64 = plan
        .iter()
        .filter(|item| item.prune)
        .map(|item| item.bytes)
        .sum();
    println!("{name}: {total} allocated snapshot bytes, {reclaimable} eligible for pruning");
    for item in &plan {
        println!("  {}: {} bytes ({})", item.path, item.bytes, item.reason);
    }
    if !dry_run {
        vm.apply_retention(&plan)?;
    }
    Ok(0)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Identity {
    directory: (u64, u64),
    files: BTreeMap<String, Value>,
}

impl Identity {
    fn complete(&self) -> bool {
        self.files.len() == FILES.len()
            && FILES.iter().all(|file| {
                self.files.get(*file).is_some_and(|stamp| {
                    stamp
                        .as_array()
                        .is_some_and(|items| items.len() == 5 && items.iter().all(Value::is_number))
                        && stamp[0] == self.directory.0
                        && stamp[2].as_u64().is_some_and(|size| size > 0)
                })
            })
    }

    // Earlier unlinks may have succeeded. Neither a replacement nor a new
    // file can be authorized by the name of the interrupted operation.
    fn matches_remaining(&self, current: &Self) -> bool {
        self.directory == current.directory
            && self.complete()
            && current
                .files
                .iter()
                .all(|(file, stamp)| self.files.get(file) == Some(stamp))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Pending {
    Bound { name: String, identity: Identity },
    Legacy(String),
}

impl Pending {
    fn name(&self) -> &str {
        match self {
            Self::Bound { name, .. } | Self::Legacy(name) => name,
        }
    }
}

fn pending(state: &Value) -> Result<Vec<Pending>> {
    let Some(value) = state.get("pruning") else {
        return Ok(Vec::new());
    };
    let entries: Vec<Pending> = serde_json::from_value(value.clone())?;
    let mut names = std::collections::HashSet::new();
    for entry in &entries {
        if !policy::valid_snapshot(entry.name()) || !names.insert(entry.name()) {
            return Err(Failure::refused("Invalid snapshot pruning queue"));
        }
    }
    Ok(entries)
}

#[derive(Debug)]
struct Snapshot {
    path: String,
    identity: Option<Identity>,
    bytes: u64,
    prune: bool,
    reason: &'static str,
}

impl Vm<'_> {
    // All callers that mutate retention hold the lifecycle admission lock.
    pub(super) fn prune_after_stop(&self, state: &Value) {
        self.prune_if_due(state, &mut RetentionCheck::default());
    }

    pub(super) fn prune_if_due(&self, state: &Value, check: &mut RetentionCheck) {
        let retry = state["pruning"]
            .as_array()
            .is_some_and(|queue| !queue.is_empty());
        if !retry
            && (snapshot_names(state, "generations")
                .is_ok_and(|names| names.iter().all(|name| state["snapshot"] == *name))
                || check.empty.as_ref().is_some_and(|(at, previous)| {
                    previous == state && at.elapsed() < Duration::from_secs(120)
                }))
        {
            return;
        }
        // A waiting start cannot acquire admission until we finish. Leave the
        // registry intact and retry at the next safe opportunity.
        if !matches!(platform::wake_pending(&self.state), Ok(false)) {
            return;
        }
        check.empty = None;
        let result = self.snapshot_retention(state).and_then(|plan| {
            if !retry && !plan.iter().any(|item| item.prune) {
                check.empty = Some((Instant::now(), state.clone()));
            }
            self.apply_retention(&plan)
        });
        if let Err(error) = result {
            eprintln!(
                "{}: snapshot pruning deferred: {}",
                self.name, error.message
            );
        }
    }

    // Older releases appended to generations before saving, without recording
    // completion in retention. Registration alone cannot distinguish a failed save.
    fn verified_generation(&self, path: &Path) -> bool {
        let Some(manifest) = platform::open_owned(&path.join("manifest.json"), 0o022, true)
            .and_then(|file| platform::read_bounded(file, 64 * 1024))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        else {
            return false;
        };
        // Guest disks and policy can change between saves. Check the original
        // VM paths, not the current disk timestamps or current policy digest.
        let belongs_to_vm = ["firecracker.json", "rootfs.ext4"].iter().all(|file| {
            self.root.join(file).to_str().is_some_and(|key| {
                manifest["inputs"][key]
                    .as_array()
                    .is_some_and(|stamp| stamp.len() == 5 && stamp.iter().all(Value::is_number))
            })
        });
        belongs_to_vm
            && manifest["policy_digest"]
                .as_str()
                .is_some_and(|digest| crate::identity::lower_hex(digest, 64))
            && fs::read_to_string(self.host.config.with_file_name("machine-id")).is_ok_and(
                |machine| !machine.trim().is_empty() && manifest["machine"] == machine.trim(),
            )
            && policy::snapshot_files_match(path, &manifest)
    }

    fn snapshot_retention(&self, state: &Value) -> Result<Vec<Snapshot>> {
        let generations = snapshot_names(state, "generations")?;
        let managed = snapshot_names(state, "retention")?;
        let queued = pending(state)?;
        let active = state["snapshot"].as_str();
        let obsolete = self.state.join("obsolete");
        let settled = matches!(state["phase"].as_str(), Some("stopped" | "suspended"))
            && !self.host.alive(&state["process"])
            && match state["phase"].as_str() {
                Some("suspended") => active.is_some_and(|name| {
                    let path = self.state.join(name);
                    policy::valid_snapshot(name)
                        && path.symlink_metadata().is_ok_and(|info| {
                            matches!(snapshot_usage(&path, &info), Ok((_, Some(id))) if id.complete())
                        })
                        && self.verified_generation(&path)
                }),
                _ => state["snapshot"].is_null(),
            }
            && !generations
                .iter()
                .any(|name| obsolete.join(name).symlink_metadata().is_ok());
        if queued.iter().any(|entry| {
            let name = entry.name();
            generations.contains(&name) || managed.contains(&name) || active == Some(name)
        }) {
            return Err(Failure::refused(
                "Snapshot pruning queue overlaps live generations",
            ));
        }

        let mut plan = Vec::new();
        for (root, archived) in [(&self.state, false), (&obsolete, true)] {
            let entries = match fs::symlink_metadata(root) {
                Ok(info) if info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0 => {
                    fs::read_dir(root)?
                }
                Ok(_) => {
                    return Err(Failure::refused(format!(
                        "Unsafe snapshot directory: {}",
                        root.display()
                    )));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            for entry in entries {
                let entry = entry?;
                let file = entry.file_name();
                let Some(name) = file.to_str().filter(|name| policy::valid_snapshot(name)) else {
                    continue;
                };
                let path = entry.path();
                let info = path.symlink_metadata()?;
                let (bytes, identity) = snapshot_usage(&path, &info)?;
                let (prune, reason) = if archived {
                    (false, "preserved for recovery")
                } else if active == Some(name) {
                    (false, "active snapshot")
                } else if !settled {
                    (
                        false,
                        "VM may still use snapshot files or need them for recovery",
                    )
                } else if let Some(entry) = queued.iter().find(|entry| entry.name() == name) {
                    match entry {
                        Pending::Legacy(_) => (false, "old pruning queue has no file identities"),
                        Pending::Bound {
                            identity: original, ..
                        } if identity
                            .as_ref()
                            .is_some_and(|id| original.matches_remaining(id)) =>
                        {
                            (true, "previously queued for pruning")
                        }
                        _ => (false, "interrupted pruning blocked by changed files"),
                    }
                } else if identity.is_none() {
                    (false, "unexpected snapshot files")
                } else if !generations.contains(&name) {
                    (false, "untracked generation")
                } else if !identity.as_ref().is_some_and(Identity::complete)
                    || !self.verified_generation(&path)
                {
                    (false, "incomplete or unverifiable generation")
                } else if !managed.contains(&name) {
                    (
                        true,
                        "verified legacy generation and Firecracker is stopped",
                    )
                } else {
                    (true, "completed generation and Firecracker is stopped")
                };
                let path = if archived {
                    format!("obsolete/{name}")
                } else {
                    name.into()
                };
                plan.push(Snapshot {
                    path,
                    identity,
                    bytes,
                    prune,
                    reason,
                });
            }
        }
        if settled {
            for entry in &queued {
                let name = entry.name();
                if !plan.iter().any(|item| item.path == name) {
                    plan.push(Snapshot {
                        path: name.into(),
                        identity: None,
                        bytes: 0,
                        prune: true,
                        reason: "finish interrupted pruning",
                    });
                }
            }
        }
        // An older generation may be the only usable recovery point. Use
        // exactly the restore checks, including current policy, inputs and RAM
        // size, for both manual and automatic cleanup. Avoid an extra systemd
        // query if no candidate survived file validation.
        if plan.iter().any(|item| item.prune)
            && ((active.is_some() && self.snapshot(state).is_err())
                || !policy::confirmed_stopped(self.host, self.name)?)
        {
            for item in plan.iter_mut().filter(|item| item.prune) {
                item.prune = false;
                item.reason = "could not verify active snapshot or stopped Firecracker";
            }
        }
        plan.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(plan)
    }

    fn apply_retention(&self, plan: &[Snapshot]) -> Result<()> {
        let candidates: Vec<_> = plan.iter().filter(|item| item.prune).collect();
        if candidates.is_empty() {
            return Ok(());
        }
        let directory = platform::open_dir(&self.state)?;
        let state = self.state()?;
        let without_candidates = |field| -> Result<Vec<&str>> {
            Ok(snapshot_names(&state, field)?
                .into_iter()
                .filter(|name| !candidates.iter().any(|item| item.path == *name))
                .collect())
        };
        let mut queued = pending(&state)?;
        let previous = queued.len();
        for item in &candidates {
            if !queued.iter().any(|entry| entry.name() == item.path) {
                let identity = item
                    .identity
                    .as_ref()
                    .filter(|id| id.complete())
                    .ok_or_else(|| Failure::refused("Missing snapshot identity"))?;
                queued.push(Pending::Bound {
                    name: item.path.clone(),
                    identity: identity.clone(),
                });
            }
        }
        // Detach from recovery before unlinking, so either registry version can
        // be retried after interruption without deleting a recovery generation.
        if queued.len() != previous {
            let changes = json!({
                "generations": without_candidates("generations")?,
                "retention": without_candidates("retention")?,
                "pruning": queued
            });
            self.check_prune_priority()?;
            self.record(changes)?;
        }
        for item in &candidates {
            self.check_prune_priority()?;
            unlink_snapshot(&directory, item)?;
        }
        directory.sync_all()?;
        queued.retain(|entry| !candidates.iter().any(|item| item.path == entry.name()));
        self.record(json!({"pruning":queued}))?;
        Ok(())
    }

    fn check_prune_priority(&self) -> Result<()> {
        if platform::wake_pending(&self.state)? {
            return Err(Failure::refused("VM start is waiting for admission"));
        }
        Ok(())
    }
}

pub(super) fn snapshot_names<'a>(state: &'a Value, field: &str) -> Result<Vec<&'a str>> {
    let invalid = || Failure::refused(format!("Invalid snapshot registry field: {field}"));
    match state.get(field) {
        None => Ok(Vec::new()),
        Some(list) => list
            .as_array()
            .ok_or_else(invalid)?
            .iter()
            .map(|name| {
                name.as_str()
                    .filter(|name| policy::valid_snapshot(name))
                    .ok_or_else(invalid)
            })
            .collect(),
    }
}

fn private_directory(info: &fs::Metadata) -> bool {
    info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0
}

fn private_snapshot_file(info: &fs::Metadata, device: u64) -> bool {
    info.is_file()
        && info.uid() == 0
        && info.mode() & 0o022 == 0
        && info.nlink() == 1
        && info.dev() == device
}

fn snapshot_usage(path: &Path, info: &fs::Metadata) -> Result<(u64, Option<Identity>)> {
    let mut bytes = info.blocks() * 512;
    if !private_directory(info) {
        return Ok((bytes, None));
    }
    let mut safe = true;
    let mut files = BTreeMap::new();
    for entry in path.read_dir()? {
        let entry = entry?;
        let meta = entry.path().symlink_metadata()?;
        bytes += meta.blocks() * 512;
        if let Some(name) = entry
            .file_name()
            .to_str()
            .filter(|name| FILES.contains(name))
            && private_snapshot_file(&meta, info.dev())
        {
            files.insert(name.to_string(), policy::metadata_fingerprint(&meta));
        } else {
            safe = false;
        }
    }
    Ok((
        bytes,
        safe.then_some(Identity {
            directory: (info.dev(), info.ino()),
            files,
        }),
    ))
}

fn unlink_snapshot(parent: &File, item: &Snapshot) -> Result<()> {
    let path = Path::new(&item.path);
    let invalid = || Failure::refused(format!("Snapshot changed before pruning: {}", item.path));
    let open = || match platform::open_relative(parent, path, true) {
        Ok(directory) => Ok(Some(directory)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(platform::path_error(error, path)),
    };
    let Some(directory) = open()? else {
        return Ok(());
    };
    let info = directory.metadata()?;
    let identity = item.identity.as_ref().ok_or_else(invalid)?;
    if identity.directory != (info.dev(), info.ino())
        || !private_directory(&info)
        || info.dev() != parent.metadata()?.dev()
    {
        return Err(invalid());
    }
    let unchanged = |file: &str| -> Result<bool> {
        let opened = match platform::open_relative(&directory, Path::new(file), false) {
            Ok(opened) => opened,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(invalid()),
        };
        let meta = opened.metadata()?;
        if !private_snapshot_file(&meta, info.dev())
            || identity.files.get(file) != Some(&policy::metadata_fingerprint(&meta))
        {
            return Err(invalid());
        }
        Ok(true)
    };
    // Validate the entire set before the first unlink, then each file again
    // immediately before unlinking it. Never unlink a previously absent file.
    for file in FILES {
        unchanged(file)?;
    }
    for file in FILES {
        if unchanged(file)? {
            unlink_at(&directory, file, 0)?;
        }
    }
    if let Some(current) = open()? {
        let current = current.metadata()?;
        if (current.dev(), current.ino()) != (info.dev(), info.ino()) {
            return Err(invalid());
        }
        unlink_at(parent, &item.path, libc::AT_REMOVEDIR)?;
    }
    Ok(())
}

fn unlink_at(parent: &File, name: &str, flags: i32) -> io::Result<()> {
    let name = CString::new(name)?;
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::NotFound {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn pruning_refuses_a_replacement_after_planning() {
        let fixture = tempfile::tempdir().unwrap();
        let name = "snapshot-00000000000000000000000000000001";
        let target = fixture.path().join(name);
        let parked = fixture.path().join("parked");
        fs::create_dir(&target).unwrap();
        let info = target.metadata().unwrap();
        let item = Snapshot {
            path: name.into(),
            identity: snapshot_usage(&target, &info).unwrap().1,
            bytes: 0,
            prune: true,
            reason: "fixture",
        };
        let parent = platform::open_dir(fixture.path()).unwrap();
        fs::rename(&target, &parked).unwrap();
        fs::write(parked.join("memory"), "protected").unwrap();
        std::os::unix::fs::symlink(&parked, &target).unwrap();
        assert!(unlink_snapshot(&parent, &item).is_err());
        assert_eq!(
            fs::read_to_string(parked.join("memory")).unwrap(),
            "protected"
        );
        fs::remove_file(&target).unwrap();
        fs::create_dir(&target).unwrap();
        assert!(unlink_snapshot(&parent, &item).is_err());
        assert!(target.is_dir());
    }

    fn fixture() -> (tempfile::TempDir, Host) {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("demo");
        fs::create_dir(&root).unwrap();
        fs::write(fixture.path().join("machine-id"), "fixture-machine\n").unwrap();
        let state_dir = root.join(".lifecycle");
        make_private(&state_dir).unwrap();
        let host = Host {
            systemctl: fixture.path().join("ctl"),
            firecracker: fixture.path().join("vmm"),
            gateway: fixture.path().into(),
            vms: fixture.path().into(),
            config: fixture.path().join("vm-lifecycle.json"),
            proc: PathBuf::from("/proc"),
            ..Host::default()
        };
        platform::write_json(&host.config, &json!({"vms":{"demo":{}}})).unwrap();
        platform::write_json(&host.gateway.join("users.yaml"), &json!({})).unwrap();
        platform::write_json(
            &root.join("vm.json"),
            &json!({"name":"demo","class":"test","egress":[]}),
        )
        .unwrap();
        platform::write_json(
            &root.join("firecracker.json"),
            &json!({
                "boot-source":{"kernel_image_path":root.join("kernel")},
                "machine-config":{"mem_size_mib":1},
                "drives":[{"path_on_host":root.join("rootfs.ext4")}]
            }),
        )
        .unwrap();
        for file in [
            &host.firecracker,
            &root.join("network.sh"),
            &root.join("kernel"),
            &root.join("rootfs.ext4"),
        ] {
            fs::write(file, "fixture").unwrap();
        }
        policy::initialize_locked(&host, &root, "demo").unwrap();
        let script = "#!/bin/sh\nprintf 'MainPID=0\\nActiveState=inactive\\n'\n";
        fs::write(&host.systemctl, script).unwrap();
        fs::set_permissions(&host.systemctl, fs::Permissions::from_mode(0o755)).unwrap();
        (fixture, host)
    }

    fn make_snapshot(vm: &Vm<'_>, parent: &Path, id: u32) -> String {
        let report = policy::active_report(
            vm.host,
            &vm.root,
            vm.name,
            &mut policy::ReleaseDigest::default(),
        )
        .unwrap();
        let name = format!("snapshot-{id:032x}");
        let path = parent.join(&name);
        make_private(&path).unwrap();
        File::create(path.join("memory"))
            .unwrap()
            .set_len(1 << 20)
            .unwrap();
        fs::write(path.join("state"), [1; 512]).unwrap();
        let manifest = json!({
            "machine":"fixture-machine", "policy_digest":report.current_digest(),
            "inputs":policy::inputs(vm.host,&vm.root).unwrap(),
            "memory":policy::fingerprint(&path.join("memory")),
            "state":policy::fingerprint(&path.join("state"))
        });
        platform::write_json(&path.join("manifest.json"), &manifest).unwrap();
        name
    }

    #[test]
    fn interrupted_queue_never_rebinds_to_replacement_files_or_directories() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let (_fixture, host) = fixture();
        let vm = Vm::open(&host, "demo").unwrap();
        let _gate = platform::lifecycle_lock(&vm.state).unwrap();
        let [edited, moved, partial, legacy] =
            [1, 2, 3, 4].map(|id| make_snapshot(&vm, &vm.state, id));
        let state = vm
            .record(json!({
                "generations":[edited, moved, partial], "retention":[edited], "pruning":[legacy]
            }))
            .unwrap();
        let plan = vm.snapshot_retention(&state).unwrap();
        assert_eq!(plan.iter().filter(|item| item.prune).count(), 3);
        // Fail after the durable detach. The last file changed, so even the
        // first file must still be there.
        let changed = vm.state.join(&edited).join("manifest.json");
        fs::write(&changed, "keep").unwrap();
        assert!(vm.apply_retention(&plan).is_err());
        let detached = vm.state().unwrap();
        assert_eq!(detached["generations"], json!([]));
        assert_eq!(detached["retention"], json!([]));
        assert_eq!(detached["pruning"].as_array().unwrap().len(), 4);
        assert!(detached["pruning"][1]["identity"]["files"]["memory"].is_array());

        fs::rename(vm.state.join(&moved), vm.state.join("parked")).unwrap();
        make_private(&vm.state.join(&moved)).unwrap();
        fs::write(vm.state.join(&moved).join("state"), "unrelated").unwrap();
        fs::remove_file(vm.state.join(&partial).join("memory")).unwrap();
        vm.prune_after_stop(&detached);
        assert_eq!(fs::read_to_string(changed).unwrap(), "keep");
        assert!(vm.state.join(&edited).join("memory").exists());
        assert_eq!(
            fs::read_to_string(vm.state.join(&moved).join("state")).unwrap(),
            "unrelated"
        );
        assert!(vm.state.join("parked/memory").exists());
        assert!(vm.state.join(&legacy).join("state").exists());
        assert!(!vm.state.join(&partial).exists());
        let remaining = vm.state().unwrap();
        assert_eq!(remaining["pruning"].as_array().unwrap().len(), 3);
        vm.prune_after_stop(&remaining);
        assert_eq!(vm.state().unwrap(), remaining);
        assert!(
            vm.snapshot_retention(&json!({"generations":[legacy], "pruning":[legacy]}))
                .is_err()
        );
    }

    #[test]
    fn active_snapshot_needs_current_backing_and_exact_ram_size() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let (_fixture, host) = fixture();
        let vm = Vm::open(&host, "demo").unwrap();
        let _gate = platform::lifecycle_lock(&vm.state).unwrap();
        let older = make_snapshot(&vm, &vm.state, 1);
        let active = make_snapshot(&vm, &vm.state, 2);
        let state = vm
            .record(json!({
                "phase":"suspended","snapshot":active,"generations":[older,active]
            }))
            .unwrap();
        let eligible = || {
            vm.snapshot_retention(&state)
                .unwrap()
                .iter()
                .any(|item| item.prune)
        };
        assert!(eligible());
        fs::write(vm.root.join("rootfs.ext4"), "different disk").unwrap();
        assert!(!eligible());
        let path = vm.state.join(&active);
        let manifest = path.join("manifest.json");
        let mut data = platform::read_json(&manifest).unwrap();
        data["inputs"] = policy::inputs(&host, &vm.root).unwrap();
        platform::write_json(&manifest, &data).unwrap();
        assert!(eligible());
        fs::write(path.join("memory"), "short").unwrap();
        data["memory"] = policy::fingerprint(&path.join("memory")).unwrap();
        platform::write_json(&manifest, &data).unwrap();
        assert!(!eligible());
        vm.prune_after_stop(&state);
        assert!(vm.state.join(older).is_dir());
    }

    #[test]
    fn empty_watch_scan_expires_and_registry_changes_bypass_it() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let (_fixture, host) = fixture();
        let vm = Vm::open(&host, "demo").unwrap();
        let _gate = platform::lifecycle_lock(&vm.state).unwrap();
        let old = make_snapshot(&vm, &vm.state, 1);
        let manifest = vm.state.join(&old).join("manifest.json");
        let original = fs::read(&manifest).unwrap();
        let state = vm.record(json!({"generations":[old]})).unwrap();
        let mut check = RetentionCheck::default();
        fs::write(&manifest, "{").unwrap();
        vm.prune_if_due(&state, &mut check);
        fs::write(&manifest, original).unwrap();
        vm.prune_if_due(&state, &mut check);
        assert!(manifest.exists());
        check.empty.as_mut().unwrap().0 -= Duration::from_secs(121);
        vm.prune_if_due(&state, &mut check);
        assert!(!manifest.exists());
        let missing = format!("snapshot-{:032x}", 2);
        let state = vm.record(json!({"generations":[missing]})).unwrap();
        vm.prune_if_due(&state, &mut check);
        assert!(check.empty.is_some());
        let newer = make_snapshot(&vm, &vm.state, 3);
        let state = vm.record(json!({"generations":[missing,newer]})).unwrap();
        vm.prune_if_due(&state, &mut check);
        assert!(!vm.state.join(newer).exists());
    }

    #[test]
    fn keeps_backing_and_recovery_files_and_retries_interrupted_pruning() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let (_fixture, host) = fixture();
        let vm = Vm::open(&host, "demo").unwrap();
        let state_dir = vm.state.clone();
        let make_snapshot = |parent: &Path, id| make_snapshot(&vm, parent, id);
        let obsolete = state_dir.join("obsolete");
        make_private(&obsolete).unwrap();
        let archived = make_snapshot(&obsolete, 0);
        let old = make_snapshot(&state_dir, 1);
        // A registered but unfinished generation has no proof of completion.
        fs::write(state_dir.join(&old).join("manifest.json"), b"{").unwrap();
        let backing = make_snapshot(&state_dir, 2);
        let active = make_snapshot(&state_dir, 3);
        let interrupted_cleanup = make_snapshot(&state_dir, 4);
        let interrupted = state_dir.join(&interrupted_cleanup);
        let identity = snapshot_usage(&interrupted, &interrupted.metadata().unwrap())
            .unwrap()
            .1
            .unwrap();
        fs::remove_file(state_dir.join(&interrupted_cleanup).join("memory")).unwrap();
        let mut registry = json!({
            "phase":"running", "generations":[old, backing, active], "snapshot":null,
            "retention":[backing,active], "pruning":[{"name":interrupted_cleanup,"identity":identity}]
        });
        let path = state_dir.join("registry.json");
        for phase in ["running", "saving", "restoring", "resuming"] {
            registry["phase"] = json!(phase);
            platform::write_json(&path, &registry).unwrap();
            let plan = vm.snapshot_retention(&registry).unwrap();
            assert!(plan.iter().all(|item| !item.prune));
        }
        registry["phase"] = json!("suspended");
        registry["snapshot"] = json!(active);
        registry["process"] = host.identity(u64::from(std::process::id())).unwrap();
        assert!(
            vm.snapshot_retention(&registry)
                .unwrap()
                .iter()
                .all(|item| !item.prune)
        );
        registry["process"] = Value::Null;
        platform::write_json(&path, &registry).unwrap();
        let plan = vm.snapshot_retention(&registry).unwrap();
        assert_eq!(plan.iter().filter(|item| item.prune).count(), 2);
        assert!(plan.iter().find(|item| item.path == backing).unwrap().bytes > 0);
        prune_snapshots(&host, "demo", true).unwrap();
        assert_eq!(platform::read_json(&path).unwrap(), registry);
        assert!(!state_dir.join("admission.lock").exists());
        assert!(state_dir.join(&backing).exists());
        let _gate = platform::lifecycle_lock(&state_dir).unwrap();
        vm.prune_after_stop(&registry);
        let state = vm.state().unwrap();
        assert_eq!(state["generations"], json!([old, active]));
        assert_eq!(state["retention"], json!([active]));
        assert_eq!(state["pruning"], json!([]));
        assert!(obsolete.join(&archived).exists());
        assert!(state_dir.join(&old).exists());
        assert!(state_dir.join(&active).exists());
        assert!(!state_dir.join(&backing).exists());
        assert!(!state_dir.join(&interrupted_cleanup).exists());

        let legacy = make_snapshot(&state_dir, 10);
        let untracked = make_snapshot(&state_dir, 11);
        let changed = make_snapshot(&state_dir, 12);
        let foreign = make_snapshot(&state_dir, 13);
        let changed_file = state_dir.join(&changed).join("state");
        fs::write(&changed_file, b"changed").unwrap();
        let foreign_manifest = state_dir.join(&foreign).join("manifest.json");
        let mut data = platform::read_json(&foreign_manifest).unwrap();
        data["inputs"]
            .as_object_mut()
            .unwrap()
            .remove(vm.root.join("rootfs.ext4").to_str().unwrap());
        platform::write_json(&foreign_manifest, &data).unwrap();
        let registry = vm
            .record(json!({
                "generations":[old,legacy,changed,foreign,active], "retention":[active]
            }))
            .unwrap();
        let plan = vm.snapshot_retention(&registry).unwrap();
        assert_eq!(plan.iter().filter(|item| item.prune).count(), 1);
        let waiting =
            platform::lock_file(&state_dir.join("wake.lock"), libc::LOCK_SH, true).unwrap();
        assert!(vm.apply_retention(&plan).is_err());
        vm.prune_after_stop(&registry);
        assert_eq!(vm.state().unwrap(), registry);
        assert!(state_dir.join(&legacy).exists());
        // A concurrent test can briefly inherit the descriptor during fork.
        platform::flock(&waiting, libc::LOCK_UN).unwrap();
        drop(waiting);
        let wake = state_dir.join("wake.lock");
        fs::remove_file(&wake).unwrap();
        fs::create_dir(&wake).unwrap();
        assert!(vm.apply_retention(&plan).is_err());
        vm.prune_after_stop(&registry);
        assert_eq!(vm.state().unwrap(), registry);
        assert!(state_dir.join(&legacy).exists());
        fs::remove_dir(&wake).unwrap();
        vm.prune_after_stop(&registry);
        assert!(!state_dir.join(&legacy).exists());
        for kept in [&old, &untracked, &changed, &foreign, &active] {
            assert!(state_dir.join(kept).is_dir());
        }
        assert_eq!(
            vm.state().unwrap()["generations"],
            json!([old, changed, foreign, active])
        );

        let mut previous = active;
        for id in 5..10 {
            let active = make_snapshot(&state_dir, id);
            vm.record(json!({
                "phase":"suspended","snapshot":active,
                "generations":[old,previous,active],"retention":[previous,active]
            }))
            .unwrap();
            vm.prune_after_stop(&vm.state().unwrap());
            assert!(!state_dir.join(previous).exists());
            assert_eq!(vm.state().unwrap()["retention"], json!([active]));
            previous = active;
        }
        // A broken active snapshot must not trigger disposal of older files.
        let eligible = make_snapshot(&state_dir, 14);
        let state = vm
            .record(json!({"generations":[eligible,previous]}))
            .unwrap();
        fs::write(state_dir.join(previous).join("state"), b"broken").unwrap();
        vm.prune_after_stop(&state);
        assert_eq!(vm.state().unwrap(), state);
        assert!(state_dir.join(eligible).is_dir());
    }
}
