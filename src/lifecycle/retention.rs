use super::*;
use std::ffi::CString;
use std::os::fd::AsRawFd;

const FILES: &[&str] = &["memory", "state", "manifest.json"];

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

#[derive(Debug)]
struct Snapshot {
    path: String,
    identity: Option<(u64, u64)>,
    bytes: u64,
    prune: bool,
    reason: &'static str,
}

impl Vm<'_> {
    // All callers that mutate retention hold the lifecycle admission lock.
    pub(super) fn prune_after_stop(&self, state: &Value) {
        if snapshot_names(state, "retention")
            .is_ok_and(|names| names.iter().all(|name| state["snapshot"] == *name))
            && state["pruning"].as_array().is_none_or(Vec::is_empty)
        {
            return;
        }
        let result = self
            .snapshot_retention(state)
            .and_then(|plan| self.apply_retention(&plan));
        if let Err(error) = result {
            eprintln!(
                "{}: snapshot pruning deferred: {}",
                self.name, error.message
            );
        }
    }

    fn snapshot_retention(&self, state: &Value) -> Result<Vec<Snapshot>> {
        let generations = snapshot_names(state, "generations")?;
        let managed = snapshot_names(state, "retention")?;
        let queued = snapshot_names(state, "pruning")?;
        let active = state["snapshot"].as_str();
        let obsolete = self.state.join("obsolete");
        let settled = matches!(state["phase"].as_str(), Some("stopped" | "suspended"))
            && !self.host.alive(&state["process"])
            && match state["phase"].as_str() {
                Some("suspended") => active.is_some_and(|name| {
                    policy::valid_snapshot(name) && snapshot_directory(&self.state.join(name))
                }),
                _ => state["snapshot"].is_null(),
            }
            && !generations
                .iter()
                .any(|name| obsolete.join(name).symlink_metadata().is_ok())
            && policy::confirmed_stopped(self.host, self.name)?;
        if queued
            .iter()
            .any(|name| generations.contains(name) || active == Some(name))
        {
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
                let (bytes, complete, safe) = snapshot_usage(&path, &info)?;
                let (prune, reason) = if archived {
                    (false, "preserved for recovery")
                } else if active == Some(name) {
                    (false, "active snapshot")
                } else if !settled {
                    (
                        false,
                        "VM may still use snapshot files or need them for recovery",
                    )
                } else if !safe && queued.contains(&name) {
                    (false, "interrupted pruning blocked by unexpected files")
                } else if !safe {
                    (false, "unexpected snapshot files")
                } else if queued.contains(&name) {
                    (true, "previously queued for pruning")
                } else if !generations.contains(&name) || !managed.contains(&name) {
                    (false, "legacy, incomplete or untracked generation")
                } else if !complete {
                    (false, "incomplete generation")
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
                    identity: Some((info.dev(), info.ino())),
                    bytes,
                    prune,
                    reason,
                });
            }
        }
        if settled {
            for name in queued {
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
        let mut queued = without_candidates("pruning")?;
        queued.extend(candidates.iter().map(|item| item.path.as_str()));
        // Detach from recovery before unlinking, so either registry version can
        // be retried after interruption without deleting a recovery generation.
        self.record(json!({
            "generations": without_candidates("generations")?,
            "retention": without_candidates("retention")?,
            "pruning": queued
        }))?;
        for item in &candidates {
            unlink_snapshot(&directory, item)?;
        }
        directory.sync_all()?;
        self.record(json!({"pruning":without_candidates("pruning")?}))?;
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

fn snapshot_directory(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|info| private_directory(&info))
}

fn private_directory(info: &fs::Metadata) -> bool {
    info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0
}

fn private_snapshot_file(info: &fs::Metadata, device: u64) -> bool {
    info.is_file() && info.uid() == 0 && info.nlink() == 1 && info.dev() == device
}

fn snapshot_usage(path: &Path, info: &fs::Metadata) -> Result<(u64, bool, bool)> {
    let mut bytes = info.blocks() * 512;
    if !private_directory(info) {
        return Ok((bytes, false, false));
    }
    let mut safe = true;
    let mut complete = 0;
    for entry in path.read_dir()? {
        let entry = entry?;
        let meta = entry.path().symlink_metadata()?;
        bytes += meta.blocks() * 512;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| FILES.contains(&name))
            && private_snapshot_file(&meta, info.dev())
        {
            complete += usize::from(meta.len() > 0);
        } else {
            safe = false;
        }
    }
    Ok((bytes, complete == FILES.len(), safe))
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
    if item.identity != Some((info.dev(), info.ino()))
        || !private_directory(&info)
        || info.dev() != parent.metadata()?.dev()
    {
        return Err(invalid());
    }
    for file in FILES {
        match platform::open_relative(&directory, Path::new(file), false) {
            Ok(opened) if private_snapshot_file(&opened.metadata()?, info.dev()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            _ => return Err(invalid()),
        }
    }
    for file in FILES {
        unlink_at(&directory, file, 0)?;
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
            identity: Some((info.dev(), info.ino())),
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

    #[test]
    fn keeps_backing_and_recovery_files_and_retries_interrupted_pruning() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("demo");
        fs::create_dir(&root).unwrap();
        let state_dir = root.join(".lifecycle");
        make_private(&state_dir).unwrap();
        let make_snapshot = |parent: &Path, id| {
            let name = format!("snapshot-{id:032x}");
            let path = parent.join(&name);
            make_private(&path).unwrap();
            for entry in FILES {
                fs::write(path.join(entry), [1; 512]).unwrap();
            }
            name
        };
        let obsolete = state_dir.join("obsolete");
        make_private(&obsolete).unwrap();
        let archived = make_snapshot(&obsolete, 0);
        let old = make_snapshot(&state_dir, 1);
        let backing = make_snapshot(&state_dir, 2);
        let active = make_snapshot(&state_dir, 3);
        let interrupted_cleanup = make_snapshot(&state_dir, 4);
        fs::remove_file(state_dir.join(&interrupted_cleanup).join("memory")).unwrap();
        let config = fixture.path().join("vm-lifecycle.json");
        platform::write_json(&config, &json!({"vms":{"demo":{}}})).unwrap();
        let mut host = Host {
            systemctl: fixture.path().join("ctl"),
            vms: fixture.path().into(),
            config,
            ..Host::default()
        };
        let script = "#!/bin/sh\nprintf 'MainPID=0\\nActiveState=inactive\\n'\n";
        fs::write(&host.systemctl, script).unwrap();
        fs::set_permissions(&host.systemctl, fs::Permissions::from_mode(0o755)).unwrap();
        host.proc = PathBuf::from("/proc");
        let vm = Vm::open(&host, "demo").unwrap();
        let mut registry = json!({
            "phase":"running", "generations":[old, backing, active], "snapshot":null,
            "retention":[backing,active], "pruning":[interrupted_cleanup]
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
    }
}
