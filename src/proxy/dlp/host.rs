//! The host requirement survives a stopped proxy, a missing policy and VM restores.
use super::Config;
use crate::{
    cli::{Failure, Result},
    enrollment, inspect,
    platform::{self, Host},
    proxy::{self, install, managed},
};
use serde_json::Value;
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

fn marker(host: &Host) -> PathBuf {
    host.config.with_file_name("vmnook-dlp.required")
}

pub(crate) fn required(host: &Host) -> Result<bool> {
    for path in [marker(host), policy_path(&managed::config(host))] {
        match fs::symlink_metadata(&path) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(platform::path_error(e, &path)),
        }
    }
    Ok(false)
}

pub(crate) fn forbid_direct(host: &Host) -> Result<()> {
    if required(host)? {
        return Err(Failure::refused(
            "Host DLP requires the managed model proxy and disallows external VM routes",
        ));
    }
    Ok(())
}

pub(crate) fn check_vm(data: &Value) -> Result<()> {
    let invalid =
        || Failure::refused("Host DLP requires a managed VM without internet or direct egress");
    let slots = data["slot"].is_u64();
    if !matches!(data["class"].as_str(), Some("member" | "test" | "service"))
        || (slots
            && !data["assignment_generation"]
                .as_str()
                .is_some_and(|s| crate::identity::lower_hex(s, 32)))
        || (!slots && (!data["slot"].is_null() || !data["assignment_generation"].is_null()))
    {
        return Err(invalid());
    }
    if let Some(slot) = data["slot"].as_u64() {
        let addresses = u8::try_from(slot)
            .ok()
            .and_then(crate::network::addresses)
            .ok_or_else(invalid)?;
        if data["guest"] != addresses["guest"] || data["gateway"] != addresses["gateway"] {
            return Err(invalid());
        }
    }
    let mut routes = 0;
    for rule in data["egress"].as_array().ok_or_else(invalid)? {
        match rule["type"].as_str() {
            Some("model-proxy")
                if slots
                    && rule["destination"] == data["gateway"]
                    && rule["port"] == managed::PORT =>
            {
                routes += 1
            }
            Some("nfs")
                if slots
                    && data["class"] == "member"
                    && rule["destination"] == data["gateway"]
                    && rule["port"] == 2049 => {}
            _ => return Err(invalid()),
        }
    }
    if data[managed::ENABLED] != true
        || data.get("internet").is_some()
        || routes != usize::from(slots)
        || data.get("assignment_generation").is_none()
    {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) fn validate_vm(host: &Host, data: &Value) -> Result<()> {
    if required(host)? {
        check_vm(data)?;
    }
    Ok(())
}

pub(in crate::proxy) fn live_registration(data: &Value) -> bool {
    data["slot"].is_u64() && check_vm(data).is_ok()
}

pub(in crate::proxy) fn policy_path(path: &Path) -> PathBuf {
    path.with_file_name("dlp.json")
}

pub(crate) fn status(host: &Host, vm: &Value) -> Value {
    let path = managed::config(host);
    let Ok(cfg) = proxy::read_config(&path).and_then(|v| Config::load(&v, &policy_path(&path)))
    else {
        return serde_json::json!({"state":"invalid"});
    };
    let binding = vm["name"]
        .as_str()
        .and_then(|name| cfg.policy.bindings.get(name))
        .filter(|b| {
            vm["assignment_generation"] == b.assignment_generation && live_registration(vm)
        });
    serde_json::json!({"state":if binding.is_some() {"bound"} else {"unassigned"},
        "provider":cfg.policy.provider,"revision":cfg.revision(), "profile":binding.map(|b|&b.profile)})
}

pub(in crate::proxy) fn protect(host: &Host, path: &Path, check: bool) -> Result<u8> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(Failure::refused("Run as root on the VM host"));
    }
    let _release = crate::install::release::vm_start_lock(host)?;
    let _lock = install::lock(host)?;
    let config = managed::config(host);
    let data = proxy::read_config(&config).map_err(Failure::refused)?;
    proxy::check(&data).map_err(Failure::refused)?;
    if data["managed_vms"].as_str().map(Path::new) != Some(&host.vms)
        || data["listen"] != format!("0.0.0.0:{}", managed::PORT)
        || managed::unit_config(host)? != Some(true)
    {
        return Err(Failure::refused("Enable the managed model proxy first"));
    }
    let (rules, bytes) = Config::read(&data, path).map_err(Failure::refused)?;
    if crate::policy::fingerprint(path).as_ref() != Some(&rules.stamp) {
        return Err(Failure::refused("DLP policy changed during validation"));
    }
    let installed = policy_path(&config);
    if let Ok((old, old_bytes)) = Config::read(&data, &installed)
        && bytes != old_bytes
        && old.revision() >= rules.revision()
    {
        return Err(Failure::refused(
            "Increase the DLP policy revision when changing rules",
        ));
    }
    let _assignment = platform::assignment_lock(&host.vms)?;
    let first = !marker(host).try_exists()?;
    // Controllers normally take admission before assignment. Never wait
    // for an admission lock while holding the assignment lock here.
    let mut admissions = Vec::new();
    for vm in inspect::inventory(host)? {
        let name = vm["name"].as_str().unwrap();
        let state = host.vms.join(name).join(".lifecycle");
        if first {
            admissions.push(
                platform::try_lifecycle_lock(&state, libc::LOCK_EX)?
                    .ok_or_else(|| Failure::refused(format!("{name}: VM operation in progress")))?,
            );
            enrollment::require_stopped(host, &state, name)?;
        }
        if let Some(binding) = rules.policy.bindings.get(name)
            && (vm["assignment_generation"] != binding.assignment_generation
                || !live_registration(&vm))
        {
            return Err(Failure::refused(format!(
                "{name}: stale DLP binding, check the current slot assignment"
            )));
        }
        if inspect::truthy(&vm["slot_transaction"])
            || crate::model::proxy_change::pending(&state)?.is_some()
        {
            return Err(Failure::refused(
                "Finish pending VM network changes before enabling DLP",
            ));
        }
        crate::network::internet::require_no_transaction(&state)?;
        // A pre-existing offline service cannot attach until DLP is active.
        // Leave it quarantined until the administrator attaches it explicitly.
        if vm["class"] == "service"
            && vm[managed::ENABLED] != true
            && vm.get("assignment_generation").is_some()
            && vm.get("internet").is_none()
            && vm["egress"].as_array().is_some_and(Vec::is_empty)
        {
            continue;
        }
        check_vm(&vm).map_err(|e| Failure::refused(format!("{name}: {}", e.message)))?;
    }
    if check {
        println!("DLP checks passed for policy revision {}", rules.revision());
        return Ok(0);
    }
    // Stop before committing the new requirement. No unfiltered old process
    // may keep serving after activation. Failure leaves the route unavailable.
    let stop = platform::run(
        &host.systemctl,
        &["stop", install::PROXY],
        Duration::from_secs(90),
    )?;
    if !stop.status.success() {
        return Err(Failure::failed("Could not stop the old proxy"));
    }
    if first {
        platform::write_atomic(&marker(host), b"1\n", 0o600)?;
    }
    platform::write_atomic(&installed, &bytes, 0o600)?;
    drop(admissions);
    drop(_assignment);
    let code = install::install(host, &config, &host.units, false, false)?;
    println!("Host DLP required, policy revision {}", rules.revision());
    Ok(code)
}
