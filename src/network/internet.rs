mod dns;
mod firewall;
mod web;

use super::{Egress, Record};
use crate::{
    cli::{Failure, Result},
    enrollment, inspect,
    platform::{self, Host},
    policy,
};
use clap::{Arg, ArgMatches, Command};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CHANGE: &str = "internet-change.json";
const PREPARED: &str = "internet-guest.json";

pub(crate) fn guest_resolver() -> String {
    format!("nameserver {}\n", firewall::DNS_ADDRESS)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    All,
    Only,
    Except,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    mode: Mode,
    names: Vec<String>,
}

pub fn dns_name(input: &str) -> std::result::Result<String, &'static str> {
    let bad = "expected an exact DNS name";
    let name = input
        .strip_suffix('.')
        .unwrap_or(input)
        .to_ascii_lowercase();
    if name.len() > 253
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        || !reqwest::Url::parse(&format!("https://{name}"))
            .is_ok_and(|url| url.domain() == Some(&name))
    {
        return Err(bad);
    }
    Ok(name)
}

pub fn from_metadata(metadata: &Value) -> Result<Option<Grant>> {
    let Some(value) = metadata.get("internet") else {
        return Ok(None);
    };
    let invalid = || Failure::refused("Invalid VM internet grant");
    let grant: Grant = serde_json::from_value(value.clone()).map_err(|_| invalid())?;
    if (grant.mode == Mode::All) != grant.names.is_empty()
        || grant.names.windows(2).any(|pair| pair[0] >= pair[1])
        || grant
            .names
            .iter()
            .any(|name| dns_name(name).as_ref() != Ok(name))
    {
        return Err(invalid());
    }
    Ok(Some(grant))
}

fn read_private(path: &Path) -> Result<Option<Value>> {
    match platform::open_owned(path, 0o077, true) {
        Ok(file) => Ok(Some(serde_json::from_slice(&platform::read_bounded(
            file,
            8 << 20,
        )?)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(platform::path_error(error, path)),
    }
}

pub fn require_no_transaction(state: &Path) -> Result<()> {
    if read_private(&state.join(CHANGE))?.is_some() {
        return Err(Failure::refused(
            "An internet policy change is incomplete; retry vmnook internet grant or revoke",
        ));
    }
    Ok(())
}

pub fn dispatch(host: &Host, args: &ArgMatches) -> Result<u8> {
    let (action, args) = args.subcommand().expect("internet action");
    let name = args.get_one::<String>("name").unwrap();
    let grant = if action == "grant" {
        let (mode, list) = if args.get_flag("all") {
            (Mode::All, None)
        } else if let Some(only) = args.get_many::<String>("only") {
            (Mode::Only, Some(only))
        } else {
            (Mode::Except, args.get_many::<String>("except"))
        };
        let names = list.into_iter().flatten().cloned().collect::<BTreeSet<_>>();
        Some(Grant {
            mode,
            names: names.into_iter().collect(),
        })
    } else {
        None
    };
    let _package = crate::install::release::vm_start_lock(host)?;
    let options = inspect::config(host)?
        .remove(name)
        .ok_or_else(|| Failure::refused(format!("{name}: enroll the VM first")))?;
    let root = host.vms.join(name);
    let state = root.join(".lifecycle");
    let enrolled = enrollment::status(host, &state, name, Some(&options));
    if enrolled["state"] != "complete" {
        return Err(Failure::refused(format!(
            "{name}: complete host lifecycle enrollment first"
        )));
    }
    let _lifecycle = platform::lifecycle_lock(&state)?;
    let _assignment = platform::assignment_lock(&host.vms)?;
    if grant.is_some() {
        crate::proxy::dlp::host::forbid_direct(host)?;
    }
    let metadata_path = root.join("vm.json");
    let metadata: Value =
        serde_json::from_reader(platform::open_owned(&metadata_path, 0o022, true)?)?;
    if metadata["name"] != *name
        || !matches!(
            metadata["class"].as_str(),
            Some("member" | "test" | "service")
        )
    {
        return Err(Failure::refused(format!(
            "{name}: invalid managed VM metadata"
        )));
    }
    let registry = read_private(&state.join("registry.json"))?.unwrap_or(Value::Null);
    let pending = read_private(&state.join(CHANGE))?;
    if action == "status" {
        let desired = pending
            .as_ref()
            .map_or(&metadata, |pending| &pending["after"]);
        let grant = from_metadata(desired)?;
        let current = if pending.is_some() {
            json!({"state":"blocked","reason":"An internet policy change is incomplete; retry grant or revoke"})
        } else {
            application(host, name, &metadata, grant.as_ref(), &registry)?
        };
        return status(name, grant.as_ref(), current, args.get_flag("json"));
    }

    let mut already_disabled = pending.is_none() && metadata.get("internet").is_none();
    let mut detail = json!({"action":action,"old":metadata["internet"],"new":grant});
    let result = (|| {
        crate::model::proxy_change::require_no_transaction(&state)?;
        if grant.is_some() && !Path::new(firewall::NFT).is_file() {
            return Err(Failure::refused(
                "Install nftables on the VM host before granting internet access",
            ));
        }
        if inspect::truthy(&metadata["slot_transaction"]) {
            return Err(Failure::refused(format!(
                "{name}: complete the network slot transaction first"
            )));
        }
        let running = match registry["phase"].as_str() {
            Some("running") if super::running_process(host, name, &registry["process"])? => true,
            None | Some("stopped" | "suspended")
                if !host.alive(&registry["process"]) && policy::confirmed_stopped(host, name)? =>
            {
                enrollment::require_firecracker_closed(name)?;
                false
            }
            _ => {
                return Err(Failure::refused(format!(
                    "{name}: finish the current VM lifecycle transition first"
                )));
            }
        };
        if running && grant.is_some() && !prepared(&root, &state)? {
            return Err(Failure::refused(format!(
                "{name}: shut down the VM, repeat the grant, then cold-boot once to prepare guest DNS and HTTPS trust"
            )));
        }
        let record = if metadata["slot"].is_null() {
            None
        } else {
            let record = super::read_record(&root, name, &metadata)?;
            let owners: Vec<_> = inspect::inventory(host)?
                .into_iter()
                .filter(|row| row["slot"] == record.slot)
                .collect();
            if owners.len() != 1
                || owners[0]["name"] != *name
                || metadata["assignment_generation"]
                    .as_str()
                    .is_none_or(str::is_empty)
            {
                return Err(Failure::refused(format!(
                    "{name}: network slot ownership changed"
                )));
            }
            Some(record)
        };
        if running && record.is_none() {
            return Err(Failure::refused(format!(
                "{name}: running VM has no network slot"
            )));
        }
        if running
            && !super::command(host, "ip", &["link", "show", &record.as_ref().unwrap().tap])?
                .status
                .success()
        {
            return Err(Failure::refused(format!(
                "{name}: live TAP is gone; stop the VM and start it through vmnook"
            )));
        }
        let entries = if let Some(record) = &record {
            let entries: Vec<Egress> = serde_json::from_value(metadata["egress"].clone())?;
            super::validate_entries(host, record, &entries, false)?;
            entries
        } else {
            Vec::new()
        };

        let policy_dir = host.config.with_file_name("vm-lifecycle").join("policy");
        // Retry an interrupted change through the same checks and writes.
        let resume = |metadata: &Value, policy: &Value, change: &Value| -> Result<()> {
            validate_change(host, name, metadata, policy, change)?;
            crate::proxy::dlp::host::validate_vm(host, &change["after"])?;
            platform::write_json(&metadata_path, &change["after"])?;
            platform::write_json(
                &policy_dir.join(format!("{name}.json")),
                &change["new_policy"],
            )?;
            fs::remove_file(state.join(CHANGE))?;
            fs::File::open(&state)?.sync_all()?;
            Ok(())
        };
        let mut baseline = policy::state_file(&policy_dir, name)?;
        let mut existing = metadata;
        let old_grant = from_metadata(&existing)?;
        if let Some(pending) = pending {
            resume(&existing, &baseline, &pending)?;
            existing = pending["after"].clone();
            baseline = pending["new_policy"].clone();
        }
        let previous = from_metadata(&existing)?;
        if policy::digest_metadata(
            host,
            &existing,
            name,
            baseline["key_epoch"].as_str().unwrap(),
        )? != baseline["digest"]
        {
            return Err(Failure::refused(format!(
                "{name}: resolve the VM's policy mismatch first"
            )));
        }
        let changing = previous != grant;
        detail["changed"] = json!(changing);
        if !changing && running {
            let current = application(host, name, &existing, previous.as_ref(), &registry)?;
            if matches!(current["state"].as_str(), Some("active" | "baseline")) {
                return Ok(());
            }
            // Repairing the live firewall is not a no-op, even with no saved grant.
            already_disabled = false;
        }
        if grant.is_some() && enrollment::check_units(host, name, true).is_err() {
            enrollment::install_units(host, name)?;
        }
        let mut after = existing.clone();
        let change = if changing {
            if let Some(grant) = &grant {
                after["internet"] = serde_json::to_value(grant)?;
            } else {
                after.as_object_mut().unwrap().remove("internet");
            }
            let epoch = policy::new_epoch()?;
            let digest = policy::digest_metadata(host, &after, name, &epoch)?;
            Some(
                json!({"before":existing,"after":after,"old_policy":baseline,
                "new_policy":{"schema":1,"key_epoch":epoch,"digest":digest}}),
            )
        } else {
            None
        };

        if let Some(record) = &record
            && (running || old_grant.is_some() || previous.is_some())
        {
            if running || firewall::exists(name)? {
                firewall::replace(host, record, None)?;
            }
            stop_worker(host, name)?;
        }
        if let Some(change) = change {
            platform::write_json(&state.join(CHANGE), &change)?;
            resume(&existing, &baseline, &change)?;
        }
        if let Some(record) = &record {
            if running {
                if grant.is_none() {
                    super::validate_entries(host, record, &entries, true)?;
                }
                if let Err(error) = super::apply(host, record, &entries, grant.as_ref()) {
                    firewall::replace(host, record, None)?;
                    stop_worker(host, name)?;
                    return Err(error);
                }
                if let Some(grant) = &grant {
                    let current = application(host, name, &after, Some(grant), &registry)?;
                    if current["state"] != "active" {
                        return Err(Failure::failed(format!(
                            "{name}: {}",
                            current["reason"]
                                .as_str()
                                .unwrap_or("internet grant is inactive")
                        )));
                    }
                }
            } else if firewall::exists(name)? {
                firewall::remove(name)?;
                already_disabled = false;
            }
        }
        Ok(())
    })();
    let (outcome, reason) = match &result {
        Ok(_) => ("ok", None),
        Err(error) if error.is_refused() => ("refused", Some("precondition")),
        Err(_) => ("failed", Some("operation_failed")),
    };
    crate::audit::emit("policy.egress_changed", name, outcome, reason, detail);
    result?;
    let metadata = platform::read_json(&metadata_path)?;
    let current = application(host, name, &metadata, grant.as_ref(), &registry)?;
    if action == "revoke" && matches!(current["state"].as_str(), Some("baseline" | "inactive")) {
        if already_disabled {
            println!("{name}: Internet access already disabled.");
        } else {
            println!("{name}: Internet access disabled.");
        }
        return Ok(0);
    }
    status(name, grant.as_ref(), current, false)
}

fn validate_change(
    host: &Host,
    name: &str,
    metadata: &Value,
    policy: &Value,
    change: &Value,
) -> Result<()> {
    let invalid = || {
        Failure::refused(format!(
            "{name}: VM policy changed during an incomplete internet operation"
        ))
    };
    let next = &change["new_policy"];
    let epoch = next["key_epoch"].as_str().ok_or_else(invalid)?;
    if (metadata != &change["before"] && metadata != &change["after"])
        || (policy != &change["old_policy"] && policy != next)
        || policy::digest_metadata(host, &change["after"], name, epoch)? != next["digest"]
    {
        return Err(invalid());
    }
    Ok(())
}

fn prepared(root: &Path, state: &Path) -> Result<bool> {
    let Some(expected) = read_private(&state.join(PREPARED))? else {
        return Ok(false);
    };
    let Some(actual) = prepared_identity(root, state)? else {
        return Ok(false);
    };
    Ok(expected == actual)
}

fn prepared_identity(root: &Path, state: &Path) -> Result<Option<Value>> {
    let Some(ca) = web::key_id(state)? else {
        return Ok(None);
    };
    let disk = platform::open_owned(&root.join("rootfs.ext4"), 0o077, true)?.metadata()?;
    Ok(Some(json!([disk.dev(), disk.ino(), ca])))
}

pub fn prepare_boot(host: &Host, root: &Path, state: &Path, name: &str) -> Result<()> {
    let metadata = platform::read_json(&root.join("vm.json"))?;
    if from_metadata(&metadata)?.is_none() || prepared(root, state)? {
        return Ok(());
    }
    enrollment::require_stopped(host, state, name)?;
    let ca = web::ca(state, name)?;
    enrollment::with_guest_disk(host, root, state, name, |disk| {
        crate::install::managed::install_internet(disk, ca.as_bytes())
    })?;
    let identity = prepared_identity(root, state)?
        .ok_or_else(|| Failure::failed("Internet CA disappeared during guest preparation"))?;
    platform::write_json(&state.join(PREPARED), &identity)
}

fn runner(name: &str) -> String {
    format!("vmnook-internet-{name}.service")
}

fn ready(name: &str) -> PathBuf {
    PathBuf::from(format!("/run/vmnook-internet-{name}/status.json"))
}

fn stop_worker(host: &Host, name: &str) -> Result<()> {
    let unit = runner(name);
    let reply = platform::run(
        &host.systemctl,
        &["show", "-p", "LoadState", "--value", &unit],
        Duration::from_secs(5),
    )?;
    if String::from_utf8_lossy(&reply.stdout).trim() == "not-found" {
        return Ok(());
    }
    if !reply.status.success() {
        return Err(Failure::failed(format!("Could not inspect {unit}")));
    }
    let reply = platform::run(&host.systemctl, &["stop", &unit], Duration::from_secs(10))?;
    if !reply.status.success() {
        return Err(Failure::failed(format!("Could not stop {unit}")));
    }
    Ok(())
}

pub(super) fn remove_slot(host: &Host, record_name: &str) -> Result<()> {
    if firewall::exists(record_name)? {
        stop_worker(host, record_name)?;
        firewall::remove(record_name)?;
    }
    Ok(())
}

pub(super) fn firewall_and_worker(
    host: &Host,
    record: &Record,
    grant: Option<&Grant>,
) -> Result<()> {
    let name = record.name.as_str();
    let Some(grant) = grant else {
        return remove_slot(host, name);
    };
    stop_worker(host, name)?;
    firewall::replace(host, record, Some(grant.mode))?;
    let unit = format!("--unit={}", runner(name));
    let runtime = format!("--property=RuntimeDirectory=vmnook-internet-{name}");
    let network = format!("--property=PartOf=firecracker-network-{name}.service");
    let config = host
        .config
        .to_str()
        .ok_or_else(|| Failure::failed("Invalid lifecycle config path"))?;
    let output = platform::run(
        Path::new("/usr/bin/systemd-run"),
        &[
            &unit,
            &runtime,
            &network,
            "--collect",
            "--property=RuntimeDirectoryMode=0700",
            "--property=NoNewPrivileges=yes",
            "--property=ProtectSystem=strict",
            "--property=ProtectHome=yes",
            "--property=PrivateTmp=yes",
            "--property=CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW",
            "--property=Restart=on-failure",
            "--property=RestartSec=1s",
            "--property=RuntimeMaxSec=30d",
            "--property=TimeoutStopSec=3s",
            "/usr/local/bin/vmnook",
            "host",
            "internet-worker",
            name,
            "--config",
            config,
        ],
        Duration::from_secs(10),
    )?;
    if !output.status.success() {
        return Err(Failure::failed(format!(
            "Could not start internet worker: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let start = Instant::now();
    loop {
        if read_private(&ready(name))?.is_some_and(|snapshot| host.alive(&snapshot["process"])) {
            return Ok(());
        }
        if start.elapsed() >= Duration::from_secs(10) {
            return Err(Failure::failed(
                "The internet worker did not report readiness",
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub(super) use firewall::{DNS_PORT, FORWARD_MARK, HTTP_PORT, HTTPS_PORT};

fn status(name: &str, grant: Option<&Grant>, mut current: Value, as_json: bool) -> Result<u8> {
    current["name"] = json!(name);
    current["mode"] = grant.map_or_else(|| json!("baseline"), |grant| json!(grant.mode));
    current["names"] = grant.map_or_else(|| json!([]), |grant| json!(grant.names));
    if as_json {
        crate::json::print(&current)?;
    } else {
        println!(
            "{name}: {} ({})",
            current["mode"].as_str().unwrap(),
            current["state"].as_str().unwrap()
        );
        if let Some(grant) = grant
            && !grant.names.is_empty()
        {
            println!("  names: {}", grant.names.join(", "));
        }
        if let Some(reason) = current["reason"].as_str() {
            println!("  {reason}");
        }
    }
    Ok(0)
}

fn application(
    host: &Host,
    name: &str,
    metadata: &Value,
    grant: Option<&Grant>,
    registry: &Value,
) -> Result<Value> {
    let blocked = |reason| Ok(json!({"state":"blocked","reason":reason}));
    if grant.is_some() && crate::proxy::dlp::host::required(host)? {
        return blocked("Host DLP forbids internet grants");
    }
    if metadata["slot"].is_null() {
        return Ok(json!({"state":"inactive","reason":"The VM has no assigned network slot"}));
    }
    if registry["phase"] != "running" || !host.alive(&registry["process"]) {
        return Ok(json!({"state":"inactive","reason":"The VM is not running"}));
    }
    let Some(grant) = grant else {
        return if firewall::exists(name)? {
            blocked("Baseline firewall restoration is incomplete; retry revoke")
        } else {
            Ok(json!({"state":"baseline"}))
        };
    };
    let Some(current) = read_private(&ready(name))? else {
        return blocked("The internet worker is unavailable; retry the grant");
    };
    if !host.alive(&current["process"])
        || current["grant"] != serde_json::to_value(grant)?
        || current["generation"] != metadata["assignment_generation"]
        || !firewall::exists(name)?
    {
        return blocked("The configured internet grant is not applied; retry the grant");
    }
    if grant.mode == Mode::Except
        && current["expires_ms"].as_u64().unwrap_or(0) <= monotonic_millis()?
    {
        return blocked("Host DNS has no current set of excluded IPv4 addresses");
    }
    Ok(json!({"state":"active"}))
}

fn monotonic_millis() -> io::Result<u64> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(now.tv_sec as u64 * 1000 + now.tv_nsec as u64 / 1_000_000)
}

pub fn worker_command() -> Command {
    Command::new("internet-worker")
        .hide(true)
        .arg(Arg::new("name").required(true))
        .arg(Arg::new("config").long("config").required(true))
}

pub fn run_worker(args: &ArgMatches) -> Result<u8> {
    let name = args.get_one::<String>("name").unwrap();
    if !cfg!(target_os = "linux")
        || unsafe { libc::geteuid() } != 0
        || name == "root"
        || !inspect::vm_name(name)
    {
        return Err(Failure::refused(
            "Run the internet worker through the host network controller",
        ));
    }
    let host = Host {
        config: args.get_one::<String>("config").unwrap().into(),
        ..Host::default()
    };
    crate::proxy::dlp::host::forbid_direct(&host)?;
    let root = host.vms.join(name);
    let state = root.join(".lifecycle");
    require_no_transaction(&state)?;
    let metadata: Value =
        serde_json::from_reader(platform::open_owned(&root.join("vm.json"), 0o022, false)?)?;
    let record = super::read_record(&root, name, &metadata)?;
    let grant = Arc::new(
        from_metadata(&metadata)?
            .ok_or_else(|| Failure::refused("No internet grant for this worker"))?,
    );
    if !prepared(&root, &state)? {
        return Err(Failure::refused(
            "Guest internet settings are stale; cold-boot the VM to prepare them",
        ));
    }
    let process = host
        .identity(u64::from(std::process::id()))
        .ok_or_else(|| Failure::failed("Cannot identify the internet worker"))?;
    let result = json!({"process":process,"grant":grant.as_ref(),"generation":metadata["assignment_generation"]});
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(worker(&record, &state, grant, result))?;
    Ok(0)
}

async fn worker(
    record: &Record,
    state: &Path,
    grant: Arc<Grant>,
    mut current: Value,
) -> Result<()> {
    dns::bind(record.gateway, record.guest, grant.clone()).await?;
    if grant.mode == Mode::Only {
        web::bind(record, state, grant.clone()).await?;
    }
    let ready = ready(&record.name);
    if grant.mode != Mode::Except {
        platform::write_json(&ready, &current)?;
        platform::shutdown_signal().await?;
        return Ok(());
    }
    let mut expiry = Instant::now();
    loop {
        let refresh =
            tokio::time::timeout(Duration::from_secs(7), dns::blocked(&grant.names)).await;
        let wait = match refresh {
            Ok(Ok((addresses, deadline))) if deadline > Instant::now() => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let guard = Duration::from_millis(50);
                firewall::refresh(record, &addresses, remaining.saturating_sub(guard))?;
                expiry = deadline.checked_sub(guard).unwrap_or(deadline);
                remaining
                    .div_f32(2.0)
                    .clamp(Duration::from_millis(100), Duration::from_secs(30))
            }
            _ => Duration::from_secs(1),
        };
        current["expires_ms"] = json!(
            monotonic_millis()?
                + expiry.saturating_duration_since(Instant::now()).as_millis() as u64
        );
        platform::write_json(&ready, &current)?;
        tokio::select! {
            _ = tokio::time::sleep(wait) => (),
            result = platform::shutdown_signal() => return Ok(result?),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_ca_stays_stable_and_preparation_is_bound_to_the_key() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path();
        platform::write_atomic(&state.join("rootfs.ext4"), b"fixture", 0o600).unwrap();
        let ca = web::ca(state, "demo").unwrap();
        let identity = prepared_identity(state, state).unwrap().unwrap();
        platform::write_json(&state.join(PREPARED), &identity).unwrap();
        assert_eq!(web::ca(state, "demo").unwrap(), ca);
        assert!(prepared(state, state).unwrap());
        fs::remove_file(state.join("internet-ca.key")).unwrap();
        assert!(!prepared(state, state).unwrap());
        assert_ne!(web::ca(state, "demo").unwrap(), ca);
        assert!(!prepared(state, state).unwrap());
    }

    #[test]
    fn exact_dns_names() {
        assert_eq!(dns_name("PyPi.ORG."), Ok("pypi.org".into()));
        for invalid in [
            "https://example.org",
            "example.org/path",
            "example.org:443",
            "*.example.org",
            "127.0.0.1",
            "127.1",
            "0x7f000001",
            "0177.1",
            "::1",
            "[::1]",
            "name..",
            "bad-.name",
            "example.org\n",
            "exämple.org",
        ] {
            assert!(dns_name(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn legacy_digest_and_exact_grant_are_distinct() {
        let mut meta = json!({"class":"member","egress":[]});
        let digest = |meta: &Value| policy::digest(meta, "epoch", std::iter::empty()).unwrap();
        let legacy = digest(&meta);
        assert_eq!(
            legacy,
            crate::identity::sha256(
                br#"{"class":"member","egress":[],"grants":[],"key_epoch":"epoch"}"#
            )
        );
        meta["internet"] = json!({"mode":"only","names":["example.org"]});
        let only = digest(&meta);
        meta["internet"]["mode"] = json!("except");
        assert_ne!(only, digest(&meta));
        meta.as_object_mut().unwrap().remove("internet");
        assert_eq!(legacy, digest(&meta));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_test;
