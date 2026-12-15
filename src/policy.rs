use crate::cli::{Failure, Result};
use crate::identity::{lower_hex, read_users, sha256};
use crate::inspect::{config, truthy};
use crate::platform::{self, Host};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub fn show(host: &Host, name: &str, action: &str) -> Result<u8> {
    if !config(host)?.contains_key(name) {
        return Err(Failure::refused(format!(
            "{name}: run sudo vmnook enroll {name} first"
        )));
    }
    let root = host.vms.join(name);
    let metadata = platform::read_json(&root.join("vm.json"))?;
    if metadata["name"] != name {
        return Err(Failure::failed(format!(
            "Mismatched VM metadata for {name}"
        )));
    }
    let report = report(host, &root, name)?;
    if action == "status" {
        println!(
            "{name}: policy {}",
            if report.mismatch { "mismatch" } else { "ok" }
        );
        println!("  key epoch: {}", report.epoch);
        println!("  stored digest: {}", report.stored);
        println!("  current digest: {}", report.current);
        if report.snapshots.is_empty() {
            println!("  snapshots: none");
        } else {
            println!("  snapshots:");
            for snapshot in report.snapshots {
                let active = if snapshot.active {
                    "active"
                } else {
                    "inactive"
                };
                println!("    {} {active} {}", snapshot.name, snapshot.state);
            }
        }
        return Ok(0);
    }
    if report.mismatch {
        println!("{name}: policy mismatch; stop the VM and run sudo vmnook policy bump {name}");
        return Ok(3);
    }
    if let Some(active) = report.snapshots.iter().find(|snapshot| snapshot.active) {
        match active.state {
            "incomplete" => {
                println!(
                    "{name}: active snapshot is incomplete; run sudo vmnook policy recover {name}, then sudo vmnook cold-boot {name}"
                );
                return Ok(3);
            }
            "obsolete" => {
                println!("{name}: active snapshot is obsolete; run sudo vmnook cold-boot {name}");
                return Ok(3);
            }
            _ => {}
        }
    }
    println!("{name}: policy matches");
    Ok(0)
}

pub struct Snapshot {
    pub name: String,
    pub active: bool,
    pub state: &'static str,
}

pub struct Report {
    epoch: String,
    stored: String,
    current: String,
    mismatch: bool,
    pub snapshots: Vec<Snapshot>,
}

impl Report {
    pub(crate) fn controller_json(&self) -> Value {
        let snapshots: Vec<_> = self
            .snapshots
            .iter()
            .map(|snapshot| {
                json!({
                    "name": snapshot.name, "active": snapshot.active,
                    "obsolete": snapshot.state == "obsolete",
                    "incomplete": snapshot.state == "incomplete",
                })
            })
            .collect();
        json!({"key_epoch": self.epoch, "stored_digest": self.stored,
            "current_digest": self.current, "mismatch": self.mismatch, "snapshots": snapshots})
    }

    pub(crate) fn current_digest(&self) -> &str {
        &self.current
    }

    pub fn is_mismatch(&self) -> bool {
        self.mismatch
    }
}

pub fn valid_snapshot(name: &str) -> bool {
    name.strip_prefix("snapshot-")
        .is_some_and(|hex| lower_hex(hex, 32))
}

fn private_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|info| {
        info.is_dir() && info.uid() == unsafe { libc::geteuid() } && info.mode() & 0o7777 == 0o700
    })
}

pub(crate) fn state_file(dir: &Path, name: &str) -> Result<Value> {
    let policy_file = dir.join(format!("{name}.json"));
    let invalid = || {
        if fs::symlink_metadata(&policy_file)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            Failure::refused(format!(
                "{name}: policy is not initialized; run sudo vmnook policy init {name}"
            ))
        } else {
            Failure::refused(format!(
                "{name}: policy state is invalid; preserve it and follow the policy recovery procedure in the runbook"
            ))
        }
    };
    if !private_dir(&dir) {
        return Err(invalid());
    }
    let file = platform::open_owned(&policy_file, 0o7177, true).map_err(|_| invalid())?;
    if file.metadata()?.mode() & 0o7777 != 0o600 {
        return Err(invalid());
    }
    let policy: Value = serde_json::from_reader(file).map_err(|_| invalid())?;
    if !policy.as_object().is_some_and(|fields| fields.len() == 3)
        || policy["schema"].as_u64() != Some(1)
    {
        return Err(invalid());
    }
    if !policy["key_epoch"]
        .as_str()
        .is_some_and(|epoch| lower_hex(epoch, 32))
        || !policy["digest"]
            .as_str()
            .is_some_and(|digest| lower_hex(digest, 64))
    {
        return Err(invalid());
    }
    Ok(policy)
}

pub fn report(host: &Host, root: &Path, name: &str) -> Result<Report> {
    report_with_release(host, root, name, &mut ReleaseDigest::default())
}

pub(crate) fn report_with_release(
    host: &Host,
    root: &Path,
    name: &str,
    release: &mut ReleaseDigest,
) -> Result<Report> {
    snapshot_report(host, root, name, false, release)
}

// Restore and reconciliation only consume the active entry. Keep the same
// registry and policy checks without opening every historical manifest.
pub(crate) fn active_report(
    host: &Host,
    root: &Path,
    name: &str,
    release: &mut ReleaseDigest,
) -> Result<Report> {
    snapshot_report(host, root, name, true, release)
}

fn snapshot_report(
    host: &Host,
    root: &Path,
    name: &str,
    active_only: bool,
    release: &mut ReleaseDigest,
) -> Result<Report> {
    let report_start = std::time::Instant::now();
    crate::network::internet::require_no_transaction(&root.join(".lifecycle"))?;
    let dir = host.config.with_file_name("vm-lifecycle").join("policy");
    let policy = state_file(&dir, name)?;
    let epoch = policy["key_epoch"].as_str().unwrap();
    let stored = policy["digest"].as_str().unwrap();
    let current = current_digest(host, root, name, epoch)?;
    let mismatch = current != stored;
    let directory = root.join(".lifecycle");
    let state = platform::optional_json(&directory.join("registry.json"))?.unwrap_or(Value::Null);
    let active = &state["snapshot"];
    let mut generations = match state.get("generations") {
        Some(generations) => generations
            .as_array()
            .cloned()
            .ok_or_else(|| Failure::failed(format!("{name}: invalid snapshot generation")))?,
        None => Vec::new(),
    };
    if truthy(active) && !generations.contains(active) {
        generations.push(active.clone());
    }
    let mut snapshots = Vec::new();
    // Keep diagnostic totals local to this report, even when reusing the digest.
    *release = ReleaseDigest {
        cached: release.cached.take(),
        ..Default::default()
    };
    let trial = std::env::var("VMNOOK_HASH_08").unwrap_or_default();
    let measured = name == "latency"
        && root == Path::new("/srv/ssd/vms/latency")
        && matches!(trial.as_str(), "original" | "reuse");
    release.original = if measured {
        trial == "original"
    } else {
        !crate::lifecycle::warm::enabled(name)
    };
    for generation in generations {
        let generation = generation
            .as_str()
            .filter(|name| valid_snapshot(name))
            .ok_or_else(|| Failure::failed(format!("{name}: invalid snapshot generation")))?;
        let is_active = generation == active;
        if active_only && !is_active {
            continue;
        }
        let label = if is_active && state["phase"] == "saving" {
            "incomplete"
        } else {
            snapshot_state(
                host,
                root,
                &directory.join(generation),
                &current,
                mismatch,
                release,
            )
        };
        snapshots.push(Snapshot {
            name: generation.into(),
            active: is_active,
            state: label,
        });
    }
    let obsolete = directory.join("obsolete");
    match fs::symlink_metadata(&obsolete) {
        Ok(info) if info.is_symlink() || (info.is_dir() && !private_dir(&obsolete)) => {
            return Err(Failure::failed(format!(
                "{name}: unsafe obsolete directory"
            )));
        }
        Ok(info) if info.is_dir() && !active_only => {
            let mut entries = obsolete.read_dir()?.collect::<std::io::Result<Vec<_>>>()?;
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let file = entry.file_name();
                let Some(generation) = file.to_str().filter(|name| valid_snapshot(name)) else {
                    continue;
                };
                if entry.file_type()?.is_dir() {
                    let label = snapshot_state(host, root, &entry.path(), &current, true, release);
                    snapshots.push(Snapshot {
                        name: generation.into(),
                        active: false,
                        state: label,
                    });
                }
            }
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    if measured {
        eprintln!(
            "bench08 {} {} {} {} {} {} {}",
            trial,
            snapshots.len(),
            release.calls,
            release.hits,
            release.read_us,
            release.hash_us,
            report_start.elapsed().as_micros()
        );
    }
    Ok(Report {
        epoch: epoch.into(),
        stored: stored.into(),
        current,
        mismatch,
        snapshots,
    })
}

pub(crate) fn current_digest(host: &Host, root: &Path, name: &str, epoch: &str) -> Result<String> {
    let invalid_inputs = || {
        Failure::refused(format!(
            "{name}: invalid host policy or identity store; check vm.json and the Gateway user store"
        ))
    };
    let meta =
        platform::open_owned(&root.join("vm.json"), 0o022, false).map_err(|_| invalid_inputs())?;
    let meta: Value = serde_json::from_reader(meta).map_err(|_| invalid_inputs())?;
    digest_metadata(host, &meta, name, epoch)
}

pub(crate) fn digest_metadata(
    host: &Host,
    meta: &Value,
    name: &str,
    epoch: &str,
) -> Result<String> {
    let invalid_inputs = || {
        Failure::refused(format!(
            "{name}: invalid host policy or identity store; check vm.json and the Gateway user store"
        ))
    };
    let users = read_users(&host.gateway.join("users.yaml")).ok_or_else(invalid_inputs)?;
    if meta["name"] != name {
        return Err(invalid_inputs());
    }
    let grants = users
        .iter()
        .filter(|(_, user)| user.vms[0] == name)
        .map(|(name, _)| name.as_str());
    digest(meta, epoch, grants).ok_or_else(invalid_inputs)
}

pub(crate) fn digest<'a>(
    meta: &Value,
    epoch: &str,
    grants: impl Iterator<Item = &'a str>,
) -> Option<String> {
    let class = meta["class"]
        .as_str()
        .filter(|class| matches!(*class, "member" | "test" | "service"))?;
    let mut entries = Vec::new();
    for mut item in meta["egress"].as_array()?.iter().cloned() {
        if !item.is_object() {
            return None;
        }
        crate::json::sort(&mut item);
        entries.push(crate::json::python_json(&item, false).ok()?);
    }
    entries.sort();
    let mut grants: Vec<_> = grants.collect();
    grants.sort();
    let mut data = json!({"class": class, "egress": entries, "grants": grants, "key_epoch": epoch});
    if let Some(grant) = crate::network::internet::from_metadata(meta).ok()? {
        data["internet"] = serde_json::to_value(grant).ok()?;
    }
    Some(sha256(
        crate::json::python_json(&data, false).ok()?.as_bytes(),
    ))
}

pub(crate) fn fingerprint(path: &Path) -> Option<Value> {
    Some(metadata_fingerprint(&fs::metadata(path).ok()?))
}

pub(crate) fn metadata_fingerprint(metadata: &fs::Metadata) -> Value {
    let mtime = i128::from(metadata.mtime()) * 1_000_000_000 + i128::from(metadata.mtime_nsec());
    let ctime = i128::from(metadata.ctime()) * 1_000_000_000 + i128::from(metadata.ctime_nsec());
    json!([metadata.dev(), metadata.ino(), metadata.len(), mtime, ctime])
}

// One report or one in-place wake owns this digest. Reopen it for
// each manifest and compare the descriptor, never a separate stat of the path.
#[derive(Default)]
pub(crate) struct ReleaseDigest {
    original: bool,
    calls: usize,
    hits: usize,
    read_us: u128,
    hash_us: u128,
    cached: Option<(Value, String)>,
}

impl ReleaseDigest {
    fn read(&mut self, path: &Path) -> Option<String> {
        self.calls += 1;
        let begin = std::time::Instant::now();
        let file = platform::open_owned(path, 0o022, true).ok()?;
        if self.original {
            let bytes = platform::read_bounded(file, 64 << 20).ok()?;
            self.read_us += begin.elapsed().as_micros();
            let hash = std::time::Instant::now();
            let digest = sha256(&bytes);
            self.hash_us += hash.elapsed().as_micros();
            return Some(digest);
        }
        let stamp = metadata_fingerprint(&file.metadata().ok()?);
        if let Some((previous, digest)) = &self.cached {
            if *previous == stamp {
                self.hits += 1;
                self.read_us += begin.elapsed().as_micros();
                return Some(digest.clone());
            }
        }
        let bytes = platform::read_bounded(file.try_clone().ok()?, 64 << 20).ok()?;
        self.read_us += begin.elapsed().as_micros();
        let hash = std::time::Instant::now();
        let digest = sha256(&bytes);
        self.hash_us += hash.elapsed().as_micros();
        if metadata_fingerprint(&file.metadata().ok()?) != stamp {
            return None;
        }
        self.cached = Some((stamp, digest.clone()));
        Some(digest)
    }
}

pub(crate) fn inputs(host: &Host, vm: &Path) -> Option<Value> {
    snapshot_inputs(
        host,
        vm,
        &mut ReleaseDigest {
            original: true,
            ..Default::default()
        },
    )
}

fn snapshot_inputs(host: &Host, vm: &Path, release: &mut ReleaseDigest) -> Option<Value> {
    let configuration = vm.join("firecracker.json");
    let config = platform::read_json(&configuration).ok()?;
    let network = vm.join("network.sh");
    let mut paths = vec![
        host.firecracker.as_path(),
        &configuration,
        &network,
        Path::new(config["boot-source"]["kernel_image_path"].as_str()?),
    ];
    for drive in config["drives"].as_array()? {
        paths.push(Path::new(drive["path_on_host"].as_str()?));
    }
    let inputs: Option<serde_json::Map<String, Value>> = paths
        .into_iter()
        .map(|path| {
            let identity = if path == Path::new(platform::RELEASE_FIRECRACKER) {
                // A verified reinstall may place identical Firecracker bytes in a new inode.
                json!({"sha256": release.read(path)?})
            } else {
                fingerprint(path)?
            };
            Some((path.to_str()?.into(), identity))
        })
        .collect();
    inputs.map(Value::Object)
}

pub(crate) fn snapshot_files_match(directory: &Path, manifest: &Value) -> bool {
    ["memory", "state"].iter().all(|file| {
        fingerprint(&directory.join(file))
            .is_some_and(|stamp| stamp[2].as_u64() != Some(0) && manifest[*file] == stamp)
    })
}

fn snapshot_state(
    host: &Host,
    vm: &Path,
    directory: &Path,
    digest: &str,
    obsolete: bool,
    release: &mut ReleaseDigest,
) -> &'static str {
    if !fs::symlink_metadata(directory).is_ok_and(|info| info.is_dir()) {
        return "incomplete";
    }
    let Ok(manifest) = platform::read_json(&directory.join("manifest.json")) else {
        return "incomplete";
    };
    if !snapshot_files_match(directory, &manifest) {
        return "incomplete";
    }
    if obsolete
        || manifest["policy_digest"] != digest
        || snapshot_inputs(host, vm, release).is_none_or(|inputs| manifest["inputs"] != inputs)
        || fs::read_to_string(host.config.with_file_name("machine-id"))
            .ok()
            .is_none_or(|machine| manifest["machine"] != machine.trim())
    {
        "obsolete"
    } else {
        "ok"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn executable(dir: &Path, name: &str, data: &[u8]) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        fs::write(&path, data).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn release_digest_rechecks_replaced_and_modified_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = executable(dir.path(), "firecracker", b"first");
        let mut release = ReleaseDigest::default();
        assert_eq!(release.read(&path), Some(sha256(b"first")));
        assert_eq!(release.read(&path), Some(sha256(b"first")));
        assert_eq!(release.hits, 1);
        let same = executable(dir.path(), "same", b"first");
        fs::rename(same, &path).unwrap();
        assert_eq!(release.read(&path), Some(sha256(b"first")));
        assert_eq!(release.hits, 1);
        let new = executable(dir.path(), "new", b"other");
        fs::rename(new, &path).unwrap();
        assert_eq!(release.read(&path), Some(sha256(b"other")));
        fs::write(&path, b"changed").unwrap();
        assert_eq!(release.read(&path), Some(sha256(b"changed")));
        // A same-size edit with a distinct mtime must also invalidate the digest.
        fs::write(&path, b"another").unwrap();
        fs::File::open(&path)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH)
            .unwrap();
        assert_eq!(release.read(&path), Some(sha256(b"another")));
    }

    #[test]
    fn release_digest_revalidates_ownership_rules_even_after_a_hit() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let path = executable(dir.path(), "firecracker", b"release");
        let mut release = ReleaseDigest::default();
        assert_eq!(release.read(&path), Some(sha256(b"release")));
        let link = dir.path().join("symlink");
        symlink(&path, &link).unwrap();
        assert!(release.read(&link).is_none());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(release.read(&path).is_none());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(release.read(&path), Some(sha256(b"release")));
        fs::hard_link(&path, dir.path().join("hardlink")).unwrap();
        assert!(release.read(&path).is_none());
        assert!(release.read(&dir.path().join("missing")).is_none());
    }

    #[test]
    fn policy_digest_matches_reference_ascii_sorted_nested_json() {
        let meta = serde_json::from_str(r#"{"class":"member","egress":[{"z":"Ж😀","a":{"b":1e-5,"a":340282366920938463463374607431768211455}},{"ip":"192.0.2.1"}]}"#).unwrap();
        let actual = digest(
            &meta,
            "0123456789abcdef0123456789abcdef",
            ["sample", "alpha"].into_iter(),
        );
        assert_eq!(
            actual.as_deref(),
            Some("fe37eb850b165414b1f6d35c6eeb3f2332563adc2d2f5e9f6596323ac162b9f7")
        );
    }
}

pub fn change(host: &Host, name: &str, action: &str, show_result: bool) -> Result<u8> {
    use serde_json::json;

    if !crate::inspect::config(host)?.contains_key(name) {
        return Err(Failure::refused(format!(
            "{name}: run sudo vmnook enroll {name} first"
        )));
    }
    let root = host.vms.join(name);
    let meta = platform::read_json(&root.join("vm.json"))?;
    if meta["name"] != name {
        return Err(Failure::failed(format!(
            "Mismatched VM metadata for {name}"
        )));
    }
    let mut changed = false;
    let result = (|| {
        let directory = root.join(".lifecycle");
        let _lock = platform::lifecycle_lock(&directory)?;
        if action != "recover" {
            crate::network::internet::require_no_transaction(&directory)?;
        }
        let registry = directory.join("registry.json");
        let state =
            platform::optional_json(&registry)?.unwrap_or_else(|| json!({"phase":"stopped"}));
        let phase = state["phase"].as_str().unwrap_or_default();
        let stopped = confirmed_stopped(host, name)?;
        if action == "recover" {
            let snapshots = recover(
                host,
                name,
                &directory,
                &registry,
                &state,
                stopped,
                &mut changed,
            )?;
            if show_result {
                println!("{name}: recovered to stopped");
                println!(
                    "preserved snapshots: {}",
                    if snapshots.is_empty() {
                        "none".into()
                    } else {
                        snapshots.join(", ")
                    }
                );
            }
            return Ok(0);
        }

        let verb = if action == "init" {
            "initializing"
        } else {
            "bumping"
        };
        if !stopped || !matches!(phase, "stopped" | "suspended") {
            return Err(Failure::refused(format!(
                "{name}: stop the VM before {verb} policy"
            )));
        }
        let policy_dir = host.config.with_file_name("vm-lifecycle").join("policy");
        let path = policy_dir.join(format!("{name}.json"));
        let exists = fs::symlink_metadata(&path).is_ok();
        if action == "bump" || exists {
            state_file(&policy_dir, name)?;
        }
        if action == "init" && exists {
            if show_result {
                println!("{name}: policy already initialized (unchanged)");
            }
            return Ok(0);
        }

        let epoch = new_epoch()?;
        let digest = current_digest(host, &root, name, &epoch)?;
        if action == "init" {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&policy_dir)?;
            if !private_dir(&policy_dir) {
                return Err(Failure::failed(format!("{name}: unsafe policy directory")));
            }
        }
        let next = json!({"schema":1,"key_epoch":epoch,"digest":digest});
        if action == "init" {
            platform::create_private_json(&path, &next)?;
            if show_result {
                println!("{name}: policy initialized");
            }
        } else {
            platform::write_json(&path, &next)?;
            changed = true;
            let report = report(host, &root, name)?;
            let obsolete: Vec<_> = report
                .snapshots
                .iter()
                .filter(|snapshot| snapshot.state == "obsolete")
                .map(|snapshot| snapshot.name.as_str())
                .collect();
            if show_result {
                println!("{name}: policy bumped");
                println!(
                    "obsolete snapshots: {}",
                    if obsolete.is_empty() {
                        "none".into()
                    } else {
                        obsolete.join(", ")
                    }
                );
            }
        }
        changed = true;
        Ok(0)
    })();

    let (outcome, reason) = match &result {
        Ok(_) => ("ok", None),
        Err(error) if Failure::is_refused(error) => ("refused", Some("precondition")),
        Err(_) => ("failed", Some("operation_failed")),
    };
    crate::audit::emit(
        "policy.state_changed",
        name,
        outcome,
        reason,
        json!({"action":action,"changed":changed}),
    );
    result
}

pub(crate) fn confirmed_stopped(host: &Host, name: &str) -> Result<bool> {
    let unit = format!("firecracker-{name}.service");
    let output = platform::run(
        &host.systemctl,
        &["show", "--property=MainPID,ActiveState", &unit],
        std::time::Duration::from_secs(5),
    )?;
    let fields = String::from_utf8_lossy(&output.stdout);
    let fields: std::collections::BTreeMap<_, _> = fields
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    if !output.status.success()
        || !fields.contains_key("ActiveState")
        || !fields.contains_key("MainPID")
    {
        return Err(Failure::failed(format!("Could not inspect {unit} state")));
    }
    Ok(matches!(fields["ActiveState"], "inactive" | "failed") && fields["MainPID"] == "0")
}

pub(crate) fn initialize_locked(host: &Host, root: &Path, name: &str) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let directory = host.config.with_file_name("vm-lifecycle").join("policy");
    let policy = directory.join(format!("{name}.json"));
    if policy
        .symlink_metadata()
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&directory)?;
        if !private_dir(&directory) {
            return Err(Failure::failed(format!("{name}: unsafe policy directory")));
        }
        let epoch = new_epoch()?;
        let digest = current_digest(host, root, name, &epoch)?;
        platform::create_private_json(
            &policy,
            &serde_json::json!({"schema":1,"key_epoch":epoch,"digest":digest}),
        )?;
    }
    if report(host, root, name)?.is_mismatch() {
        return Err(Failure::refused(format!(
            "{name}: policy mismatch; run sudo vmnook policy bump {name}"
        )));
    }
    Ok(())
}

pub(crate) fn new_epoch() -> Result<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Failure::failed("Unable to generate policy key epoch"))?;
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn recover(
    host: &Host,
    name: &str,
    directory: &Path,
    registry: &Path,
    state: &Value,
    stopped: bool,
    changed: &mut bool,
) -> Result<Vec<String>> {
    use serde_json::json;
    use std::os::unix::fs::DirBuilderExt;

    if !stopped || host.alive(&state["process"]) {
        return Err(Failure::refused(format!(
            "{name}: stop the VM before recovery"
        )));
    }
    let phase = state["phase"].as_str().unwrap_or_default();
    if phase == "stopped" && !truthy(&state["generations"]) && !truthy(&state["snapshot"]) {
        *changed = true;
        return Ok(Vec::new());
    }
    if !matches!(
        phase,
        "starting"
            | "saving"
            | "saved"
            | "restoring"
            | "resuming"
            | "powering-off"
            | "running"
            | "suspended"
    ) {
        return Err(Failure::refused(format!(
            "{name}: nothing to recover; run sudo vmnook status {name}"
        )));
    }
    let mut generations = match state.get("generations") {
        None => Vec::new(),
        Some(generations) => generations
            .as_array()
            .cloned()
            .ok_or_else(|| Failure::refused(format!("{name}: invalid snapshot generations")))?,
    };
    let active = &state["snapshot"];
    if truthy(active) && !generations.contains(active) {
        generations.push(active.clone());
    }
    let mut preserved = Vec::new();
    let obsolete = directory.join("obsolete");
    for snapshot in generations {
        let snapshot = snapshot
            .as_str()
            .filter(|name| valid_snapshot(name))
            .ok_or_else(|| Failure::refused(format!("{name}: invalid snapshot generation")))?;
        let source = directory.join(snapshot);
        let target = obsolete.join(snapshot);
        match fs::symlink_metadata(&source) {
            Ok(info) if info.is_dir() => {
                match fs::DirBuilder::new().mode(0o700).create(&obsolete) {
                    Ok(()) => (),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
                    Err(error) => return Err(error.into()),
                }
                if !private_dir(&obsolete) {
                    return Err(Failure::refused(format!(
                        "{name}: unsafe obsolete directory"
                    )));
                }
                match crate::platform::rename_new(&source, &target) {
                    Ok(()) => *changed = true,
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        return Err(Failure::refused(format!(
                            "{name}: cannot preserve obsolete snapshot"
                        )));
                    }
                    Err(error) => return Err(error.into()),
                }
                fs::File::open(&obsolete)?.sync_all()?;
                fs::File::open(directory)?.sync_all()?;
            }
            Ok(_) => {
                return Err(Failure::refused(format!(
                    "{name}: invalid snapshot directory"
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
        if private_dir(&obsolete) && target.is_dir() && !target.is_symlink() {
            preserved.push(snapshot.into());
        }
    }
    let _registry = platform::lock_file(&directory.join("registry.lock"), libc::LOCK_EX, true)?;
    let mut next = platform::optional_json(registry)?.unwrap_or_else(|| json!({}));
    for (field, value) in [
        ("phase", json!("stopped")),
        ("process", Value::Null),
        ("snapshot", Value::Null),
        ("generations", json!([])),
        ("retention", json!([])),
        ("idle_since", Value::Null),
    ] {
        next[field] = value;
    }
    platform::write_json(registry, &next)?;
    *changed = true;
    Ok(preserved)
}
