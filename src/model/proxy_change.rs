use crate::{
    cli::{Failure, Result},
    enrollment, inspect, network,
    platform::{self, Host},
    policy,
    proxy::managed,
};
use serde_json::{Value, json};
use std::fs;
use std::io;
use std::path::Path;

const CHANGE: &str = "model-proxy-change.json";
const DIRECT_EGRESS: &str = "direct_model_egress";

fn read(path: &Path) -> Result<Option<Value>> {
    match platform::open_owned(path, 0o077, true) {
        Ok(file) => Ok(Some(serde_json::from_slice(&platform::read_bounded(
            file,
            1 << 20,
        )?)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(platform::path_error(error, path)),
    }
}

fn metadata(root: &Path) -> Result<Value> {
    read(&root.join("vm.json"))?.ok_or_else(|| Failure::refused("VM metadata is missing"))
}

pub(super) fn using_proxy(root: &Path) -> Result<bool> {
    Ok(metadata(root)?[managed::ENABLED] == true)
}

pub(crate) fn require_no_transaction(state: &Path) -> Result<()> {
    if read(&state.join(CHANGE))?.is_some_and(|change| change.get("before").is_some()) {
        return Err(Failure::refused(
            "A model proxy change is incomplete. Retry the model proxy command first",
        ));
    }
    Ok(())
}

pub(crate) fn pending(state: &Path) -> Result<Option<&'static str>> {
    Ok(read(&state.join(CHANGE))?
        .and_then(|change| change["attach"].as_bool())
        .map(|attach| if attach { "attach" } else { "detach" }))
}

pub(crate) fn schedule(
    host: &Host,
    root: &Path,
    state: &Path,
    name: &str,
    attach: bool,
    stopped: bool,
) -> Result<bool> {
    let data = metadata(root)?;
    let protected = crate::proxy::dlp::host::required(host)?;
    if protected && !attach {
        return Err(Failure::refused(
            "Host DLP disallows detaching the managed proxy",
        ));
    }
    if data["name"] != name
        || !(matches!(data["class"].as_str(), Some("member" | "test"))
            || protected && data["class"] == "service")
    {
        return Err(Failure::refused(
            "The model proxy is available to member and test VMs",
        ));
    }
    if data[managed::ENABLED] != true
        && data["egress"]
            .as_array()
            .is_some_and(|entries| entries.iter().any(|entry| entry["type"] == "model-proxy"))
    {
        return Err(Failure::refused(format!(
            "{name}: this VM has a manual model proxy route"
        )));
    }
    let path = state.join(CHANGE);
    if let Some(change) = read(&path)?
        && change.get("before").is_some()
    {
        if change["attach"] != attach {
            return Err(Failure::refused(
                "Finish the current model proxy change before requesting the opposite operation",
            ));
        }
        return Ok(true);
    }
    if (data[managed::ENABLED] == true) == attach {
        if path.exists() {
            clear(&path)?;
        }
        return Ok(false);
    }
    if attach && !managed::active(host)? {
        return Err(Failure::refused(
            "Enable the host proxy first with sudo vmnook model proxy enable",
        ));
    }
    if attach {
        managed::require_dynamic_guest(host, name)?;
    }
    if !stopped {
        platform::write_json(&path, &json!({"attach":attach}))?;
    }
    Ok(true)
}

fn clear(path: &Path) -> Result<()> {
    fs::remove_file(path)?;
    fs::File::open(path.parent().unwrap())?.sync_all()?;
    Ok(())
}

fn proposal(data: &Value, attach: bool) -> Result<Value> {
    let mut next = data.clone();
    let fields = next
        .as_object_mut()
        .ok_or_else(|| Failure::refused("Invalid VM metadata"))?;
    fields.remove(managed::TOKEN_HASH);
    let mut egress = data["egress"]
        .as_array()
        .cloned()
        .ok_or_else(|| Failure::refused("Invalid VM egress policy"))?;
    if attach {
        if egress.iter().any(|entry| entry["type"] == "model-proxy") {
            return Err(Failure::refused(
                "Remove the VM's manual model proxy rule before enabling automatic proxy management",
            ));
        }
        let direct: Vec<_> = egress
            .iter()
            .filter(|entry| entry["type"] == "model-provider")
            .cloned()
            .collect();
        egress.retain(|entry| entry["type"] != "model-provider");
        fields.insert(DIRECT_EGRESS.into(), json!(direct));
        fields.insert(managed::ENABLED.into(), json!(true));
        if let Some(slot) = data["slot"].as_u64() {
            let addresses = u8::try_from(slot)
                .ok()
                .and_then(network::addresses)
                .filter(|record| {
                    record["guest"] == data["guest"] && record["gateway"] == data["gateway"]
                })
                .ok_or_else(|| Failure::refused("VM addresses do not match its assigned slot"))?;
            egress.push(managed::egress(&addresses["gateway"]));
        }
    } else {
        egress.retain(|entry| entry["type"] != "model-proxy");
        if let Some(direct) = fields.remove(DIRECT_EGRESS) {
            egress.extend(
                direct
                    .as_array()
                    .ok_or_else(|| Failure::refused("Invalid saved direct model rules"))?
                    .iter()
                    .cloned(),
            );
        }
        fields.remove(managed::ENABLED);
    }
    fields.insert("egress".into(), json!(egress));
    Ok(next)
}

pub(crate) fn apply(
    host: &Host,
    root: &Path,
    state: &Path,
    name: &str,
    immediate: Option<bool>,
) -> Result<bool> {
    network::internet::require_no_transaction(state)?;
    let file = state.join(CHANGE);
    let Some(mut pending) =
        read(&file)?.or_else(|| immediate.map(|attach| json!({"attach":attach})))
    else {
        return Ok(false);
    };
    let attach = pending["attach"]
        .as_bool()
        .ok_or_else(|| Failure::failed("Invalid pending proxy action"))?;
    let _reservation = platform::assignment_lock(&host.vms)?;
    if !attach {
        crate::proxy::dlp::host::forbid_direct(host)?;
    }
    enrollment::require_stopped(host, state, name)?;
    let data = metadata(root)?;
    if data["name"] != name || inspect::truthy(&data["slot_transaction"]) {
        return Err(Failure::refused(
            "Complete the VM's network slot operation first",
        ));
    }
    let policy_dir = crate::identity::accounts::policy_dir(host);
    let policy_path = policy_dir.join(format!("{name}.json"));
    let policy = policy::state_file(&policy_dir, name)?;
    let resuming = pending.get("before").is_some();
    if attach {
        if !managed::active(host)? {
            if resuming || immediate.is_some() || crate::proxy::dlp::host::required(host)? {
                return Err(Failure::refused(
                    "Start the managed proxy before finishing attachment",
                ));
            }
            return Ok(false);
        }
        managed::require_dynamic_guest(host, name)?;
    }
    if !resuming {
        if policy::digest_metadata(host, &data, name, policy["key_epoch"].as_str().unwrap())?
            != policy["digest"]
        {
            return Err(Failure::refused(
                "Resolve the VM's policy mismatch before changing its proxy",
            ));
        }
        let desired = proposal(&data, attach)?;
        let desired_policy = super::new_policy(host, &desired, name)?;
        pending = json!({"attach":attach, "before":data, "after":desired,
                         "old_policy":policy,"new_policy":desired_policy,"guest_ready":false});
    }
    if (data != pending["before"] && data != pending["after"])
        || (policy != pending["old_policy"] && policy != pending["new_policy"])
        || policy::digest_metadata(
            host,
            &pending["after"],
            name,
            pending["new_policy"]["key_epoch"]
                .as_str()
                .unwrap_or_default(),
        )? != pending["new_policy"]["digest"]
    {
        return Err(Failure::refused(
            "VM policy or settings changed during the proxy operation",
        ));
    }
    crate::proxy::dlp::host::validate_vm(host, &pending["after"])?;
    if pending["guest_ready"] != true {
        // Only persist the transaction once guest validation succeeds. A failed
        // write must leave the full transaction available for an exact retry.
        let before_write = || {
            if resuming {
                Ok(())
            } else {
                platform::write_json(&file, &pending)
            }
        };
        if attach {
            if let Some(gateway) = pending["after"]["gateway"].as_str() {
                let token = managed::token(name)?;
                let ca = managed::ca(host)?;
                enrollment::with_guest_disk(host, root, state, name, |disk| {
                    super::configure_proxy_guest(disk, name, gateway, &ca, &token, before_write)
                })?;
                pending["after"][managed::TOKEN_HASH] =
                    json!(crate::identity::sha256(token.as_bytes()));
            }
        } else {
            enrollment::with_guest_disk(host, root, state, name, |disk| {
                super::restore_direct_guest(disk, name, before_write)
            })?;
        }
        pending["guest_ready"] = json!(true);
        platform::write_json(&file, &pending)?;
    }
    platform::write_json(&policy_path, &pending["new_policy"])?;
    platform::write_json(&root.join("vm.json"), &pending["after"])?;
    clear(&file)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detach_restores_only_the_saved_provider_rules() {
        let direct =
            json!({"type":"model-provider","destination":"8.8.8.8","port":443,"reason":"fixture"});
        let nfs =
            json!({"type":"nfs","destination":"172.16.0.1","port":2049,"reason":"Shared folder"});
        let vm = json!({"name":"demo","class":"member","slot":0,"guest":"172.16.0.2",
                        "gateway":"172.16.0.1","egress":[nfs,direct]});
        let mut attached = proposal(&vm, true).unwrap();
        assert_eq!(attached[DIRECT_EGRESS], json!([direct]));
        assert_eq!(
            attached["egress"],
            json!([nfs, managed::egress(&vm["gateway"])])
        );
        attached[managed::TOKEN_HASH] = json!("fixture token hash");
        let detached = proposal(&attached, false).unwrap();
        assert_eq!(detached, vm);
    }
}
