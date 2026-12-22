use crate::{
    cli::{Failure, Result},
    enrollment,
    inspect::{self, truthy},
    platform::{self, Host},
    policy,
    proxy::managed,
};
use serde_json::{Value, json};
use std::io;
use std::path::Path;
use std::time::Duration;

use super::{addresses, ensure, valid_uplink};

pub fn run(host: &Host, action: &str, name: Option<&str>, slot: Option<u8>) -> Result<u8> {
    let name_from_slot;
    let reconcile = action == "reconcile";
    let name = if reconcile {
        let slot = slot.expect("CLI requires slot");
        let _hold = platform::assignment_lock(&host.vms)?;
        let slots = inspect::slots_locked(host)?;
        let record = &slots[usize::from(slot)];
        if record["state"] != "blocked" {
            return Err(Failure::refused(format!(
                "Slot {slot} is {}; no pending change",
                record["state"].as_str().unwrap_or("?")
            )));
        }
        name_from_slot = record["vm"].as_str().unwrap().to_owned();
        &name_from_slot
    } else {
        name.expect("CLI requires name")
    };
    let config = inspect::config(host)?;
    let options = config
        .get(name)
        .ok_or_else(|| Failure::refused(format!("{name}: run sudo vmnook enroll {name} first")))?;
    let root = host.vms.join(name);
    let state = root.join(".lifecycle");
    let mut detail = json!({"action":action,"slot":slot});
    let result = (|| {
        let _admission = platform::lifecycle_lock(&state)?;
        super::internet::require_no_transaction(&state)?;
        crate::model::proxy_change::require_no_transaction(&state)?;
        let _reservation = platform::assignment_lock(&host.vms)?;
        let path = root.join("vm.json");
        let previous: Value = serde_json::from_reader(platform::open_owned(&path, 0o022, true)?)?;
        if previous["name"] != name {
            return Err(Failure::refused(format!(
                "Mismatched VM metadata for {name}"
            )));
        }
        let current = previous["slot"].as_u64().and_then(|n| u8::try_from(n).ok());
        let slots = inspect::slots_locked(host)?;
        if let Some(number) = current {
            checked_addresses(&previous, number)?;
        }
        let pending = truthy(&previous["slot_transaction"]);
        if reconcile && (current != slot || !pending) {
            return Err(Failure::refused(format!(
                "Slot {} has no pending action for {name}",
                slot.unwrap()
            )));
        }
        if !reconcile && pending {
            let slot = current.ok_or_else(|| Failure::refused("Invalid pending slot"))?;
            return Err(Failure::refused(format!(
                "Slot {slot} is blocked; use vmnook slot reconcile {slot}"
            )));
        }
        let requested = if reconcile {
            previous["slot_transaction"]["action"]
                .as_str()
                .unwrap_or_default()
        } else {
            action
        };
        if !matches!(requested, "assign" | "release") {
            return Err(Failure::refused("Invalid network slot action"));
        }
        let assigning = requested == "assign";
        if assigning {
            let enrolled = enrollment::status(host, &state, name, Some(options));
            if enrolled["state"] != "complete" {
                let state = enrolled["state"].as_str().unwrap_or("unknown");
                let reason = enrolled["reason"]
                    .as_str()
                    .map(|reason| format!(": {reason}"))
                    .unwrap_or_default();
                return Err(Failure::refused(format!(
                    "{name}: enrollment {state}{reason}; run sudo vmnook enroll {name}"
                )));
            }
        }
        if !reconcile && action == "release" {
            detail["slot"] = json!(current);
            if current.is_none() {
                return Ok(());
            }
        }
        if !reconcile && action == "assign" && current == slot {
            if previous.get("assignment_generation").is_none() {
                return Err(Failure::refused(format!(
                    "{name}: legacy assignment; stop the VM, release the slot and assign it again"
                )));
            }
            return Ok(());
        }
        enrollment::require_stopped(host, &state, name)?;
        let mut blocked = if reconcile {
            previous
        } else {
            let number = if action == "assign" {
                let number = slot.unwrap();
                if current.is_some() || slots[usize::from(number)]["state"] != "free" {
                    return Err(Failure::refused(
                        "Release the current assignment and choose a free network slot",
                    ));
                }
                if link_exists(host, &format!("tap{number}"))? {
                    return Err(Failure::refused(format!(
                        "Slot {number} already has a TAP outside the assignment registry"
                    )));
                }
                Some(number)
            } else {
                None
            };
            let baseline = policy::state_file(&policy_dir(host), name)?;
            let epoch = baseline["key_epoch"].as_str().unwrap();
            if policy::digest_metadata(host, &previous, name, epoch)? != baseline["digest"] {
                return Err(Failure::refused(format!(
                    "{name}: policy mismatch; stop the VM and run policy bump"
                )));
            }
            let proposed = proposal(&previous, number)?;
            crate::proxy::dlp::host::validate_vm(host, &proposed)?;
            if assigning && proposed[managed::ENABLED] == true {
                let gateway = proposed["gateway"].as_str().unwrap();
                managed::require_dynamic_guest(host, name)?;
                managed::ca(host)?;
                enrollment::with_guest_disk(host, &root, &state, name, |disk| {
                    crate::model::check_proxy_guest(disk, name, gateway)
                })
                .map_err(|error| {
                    if error.is_refused() {
                        Failure::refused(format!(
                            "{name}: {}; fix the guest profile or detach the model proxy before assigning a slot",
                            error.message
                        ))
                    } else {
                        error
                    }
                })?;
            }
            let mut transaction = json!({"action":action,"next":proposed,"policy":baseline,
                "digest":policy::digest_metadata(host, &proposed, name, epoch)?});
            if action == "assign" {
                transaction["uplink"] = json!(crate::factory::uplink(host)?);
            }
            let mut blocked = if action == "assign" {
                proposed
            } else {
                previous
            };
            blocked["assignment_generation"] = Value::Null;
            blocked["slot_transaction"] = transaction;
            platform::write_json(&path, &blocked)?;
            blocked
        };
        detail["state"] = json!("blocked");
        let result = finish(host, &root, &state, name, &blocked);
        if let Err(error) = result {
            blocked["slot_transaction"]["reason"] = json!(&error.message);
            platform::write_json(&path, &blocked)?;
            return Err(error);
        }
        detail["state"] = json!(if assigning { "assigned" } else { "free" });
        Ok(())
    })();
    let (outcome, reason) = match &result {
        Ok(_) => ("ok", None),
        Err(error) if error.is_refused() => ("refused", Some("precondition")),
        Err(_) => ("failed", Some("operation_failed")),
    };
    crate::audit::emit("network.slot_changed", name, outcome, reason, detail);
    result?;
    println!("{name}: network {action} complete");
    Ok(0)
}

fn policy_dir(host: &Host) -> std::path::PathBuf {
    host.config.with_file_name("vm-lifecycle").join("policy")
}

fn checked_addresses(row: &Value, number: u8) -> Result<Value> {
    let expected = addresses(number).ok_or_else(|| Failure::refused("Use a slot from 0 to 63"))?;
    if expected
        .as_object()
        .unwrap()
        .iter()
        .all(|(key, value)| row[key] == *value)
    {
        Ok(expected)
    } else {
        Err(Failure::refused(format!(
            "{}: network addresses do not match slot {number}",
            row["name"].as_str().unwrap_or("?")
        )))
    }
}

fn proposal(previous: &Value, number: Option<u8>) -> Result<Value> {
    let class = previous["class"]
        .as_str()
        .filter(|class| matches!(*class, "member" | "test" | "service"))
        .ok_or_else(|| Failure::refused("Invalid VM class"))?;
    let mut next = previous.clone();
    let data = next.as_object_mut().unwrap();
    for field in ["tap", "guest", "gateway", "mac"] {
        data.remove(field);
    }
    data.remove(managed::TOKEN_HASH);
    data.insert("slot".into(), json!(number));
    data.insert(
        "assignment_generation".into(),
        number.map(|_| policy::new_epoch()).transpose()?.into(),
    );
    let mut egress = previous["egress"]
        .as_array()
        .cloned()
        .ok_or_else(|| Failure::refused("Invalid egress policy"))?;
    if previous[managed::ENABLED] != true && egress.iter().any(|e| e["type"] == "model-proxy") {
        return Err(Failure::refused(
            "Remove the manual model proxy route before changing network slots",
        ));
    }
    // A gateway route belongs to a slot, regardless of its human-readable reason.
    egress.retain(|entry| {
        entry["type"] != "model-proxy"
            && !(class == "member"
                && entry["type"] == "nfs"
                && entry["destination"] == previous["gateway"]
                && entry["port"] == 2049)
    });
    if let Some(number) = number {
        let addresses = addresses(number).unwrap();
        data.extend(addresses.as_object().unwrap().clone());
        if class == "member" {
            egress.push(json!({"type":"nfs","destination":addresses["gateway"],"port":2049,"reason":"Shared folder"}));
        }
        if previous[managed::ENABLED] == true {
            egress.push(managed::egress(&addresses["gateway"]));
        }
    }
    data.insert("egress".into(), json!(egress));
    Ok(next)
}

fn transaction_policy(host: &Host, name: &str, blocked: &Value) -> Result<Value> {
    let unexpected = || {
        Failure::refused(format!(
            "{name}: unexpected policy drift during slot change; review policy and restore the expected baseline"
        ))
    };
    let transaction = &blocked["slot_transaction"];
    let baseline = &transaction["policy"];
    let epoch = baseline["key_epoch"].as_str().ok_or_else(unexpected)?;
    let digest = &transaction["digest"];
    let mut updated = baseline.clone();
    updated["digest"] = digest.clone();
    let current = policy::state_file(&policy_dir(host), name)?;
    let expected = if transaction["action"] == "assign" {
        digest
    } else {
        &baseline["digest"]
    };
    if (&current != baseline && current != updated)
        || policy::digest_metadata(host, blocked, name, epoch)? != *expected
        || policy::digest_metadata(host, &transaction["next"], name, epoch)? != *digest
    {
        return Err(unexpected());
    }
    Ok(updated)
}

fn finish(host: &Host, root: &Path, state: &Path, name: &str, blocked: &Value) -> Result<()> {
    let transaction = &blocked["slot_transaction"];
    let mut next = transaction["next"].clone();
    crate::proxy::dlp::host::validate_vm(host, &next)?;
    let assigned = transaction["action"] == "assign";
    if next["name"] != name
        || next["class"] != blocked["class"]
        || truthy(&next["slot_transaction"])
        || assigned && next["slot"] != blocked["slot"]
        || !assigned && (!next["slot"].is_null() || !next["assignment_generation"].is_null())
    {
        return Err(Failure::refused("Invalid pending network slot transaction"));
    }
    let slot = blocked["slot"]
        .as_u64()
        .and_then(|value| u8::try_from(value).ok())
        .ok_or_else(|| Failure::refused("Invalid pending slot"))?;
    checked_addresses(blocked, slot)?;
    transaction_policy(host, name, blocked)?;
    let uplink = if assigned {
        checked_addresses(&next, slot)?;
        Some(
            transaction["uplink"]
                .as_str()
                .filter(|name| valid_uplink(name))
                .ok_or_else(|| {
                    Failure::refused(format!("{name}: pending assignment has no pinned uplink"))
                })?,
        )
    } else {
        None
    };
    enrollment::install_units(host, name)?;
    if assigned {
        let member = next["class"] == "member";
        let proxy = next[managed::ENABLED] == true;
        if member || proxy {
            let gateway = next["gateway"].as_str().unwrap();
            let hash = enrollment::with_guest_disk(host, root, state, name, |disk| {
                if member {
                    guest_shares(disk, name, gateway)?;
                }
                if proxy {
                    let token = managed::token(name)?;
                    crate::model::configure_proxy_guest(
                        disk,
                        name,
                        gateway,
                        &managed::ca(host)?,
                        &token,
                        || Ok(()),
                    )?;
                    return Ok(Some(crate::identity::sha256(token.as_bytes())));
                }
                Ok(None)
            })?;
            if let Some(hash) = hash {
                next[managed::TOKEN_HASH] = json!(hash);
            }
        }
        publish(root, name, &next, uplink)?;
        crate::nfs::refresh(host, Some(name), None)?;
    } else {
        teardown(host, name, blocked)?;
        crate::nfs::refresh(host, None, Some(name))?;
        publish(root, name, &next, None)?;
    }
    let policy = transaction_policy(host, name, blocked)?;
    platform::write_json(&policy_dir(host).join(format!("{name}.json")), &policy)?;
    platform::write_json(&root.join("vm.json"), &next)?;
    Ok(())
}

fn publish(root: &Path, name: &str, metadata: &Value, uplink: Option<&str>) -> Result<()> {
    let firecracker = root.join("firecracker.json");
    let mut current: Value =
        serde_json::from_reader(platform::open_owned(&firecracker, 0o022, true)?)?;
    let object = current
        .as_object_mut()
        .ok_or_else(|| Failure::refused("Invalid Firecracker configuration"))?;
    let mut record = json!({"schema":1,"name":name,"slot":metadata["slot"]});
    let mut interfaces = json!([]);
    if let Some(uplink) = uplink {
        for field in ["tap", "guest", "gateway", "mac", "class"] {
            record[field] = metadata[field].clone();
        }
        record["uplink"] = json!(uplink);
        interfaces = json!([{"iface_id":"net1","host_dev_name":metadata["tap"],"guest_mac":metadata["mac"]}]);
    }
    object.insert("network-interfaces".into(), interfaces);
    platform::write_json(&firecracker, &current)?;
    platform::write_atomic(
        &root.join("network.sh"),
        &serde_json::to_vec(&record)?,
        0o700,
    )?;
    Ok(())
}

fn guest_shares(root: &Path, name: &str, gateway: &str) -> Result<()> {
    let path = crate::install::guest_directory(root, &["etc"])?.join("fstab");
    let input = platform::read_bounded(platform::open_owned(&path, 0o022, true)?, 1 << 20)?;
    let input = std::str::from_utf8(&input).map_err(io::Error::other)?;
    const HEADER: &str = "# private and exchange storage folders";
    let kept: Vec<_> = input
        .lines()
        .filter(|line| {
            *line != HEADER
                && (line.trim_start().starts_with('#')
                    || !matches!(
                        line.split_whitespace().nth(1),
                        Some("/mnt/storage" | "/mnt/exchange")
                    ))
        })
        .collect();
    let normalized = kept.join("\n");
    let options = "_netdev,nofail,x-systemd.automount,soft,timeo=100,retrans=3,vers=4,rsize=65536,wsize=65536";
    let contents = format!(
        "{}\n\n{HEADER}\n{gateway}:/srv/ssd/storage/{name} /mnt/storage nfs4 {options} 0 0\n{gateway}:/srv/ssd/storage/exchange /mnt/exchange nfs4 {options} 0 0\n",
        normalized.trim_end()
    );
    platform::write_atomic(&path, contents.as_bytes(), 0o644)
}

fn link_exists(host: &Host, tap: &str) -> Result<bool> {
    let links: Vec<Value> =
        serde_json::from_slice(&ensure(host, "ip", &["-j", "link", "show"])?.stdout)?;
    Ok(links.iter().any(|link| link["ifname"] == tap))
}

fn teardown(host: &Host, name: &str, metadata: &Value) -> Result<()> {
    let unit = format!("firecracker-network-{name}.service");
    let systemctl = platform::run(&host.systemctl, &["stop", &unit], Duration::from_secs(30))?;
    if !systemctl.status.success() {
        return Err(Failure::failed(format!("Could not stop {unit}")));
    }
    super::internet::remove_slot(host, name)?;
    let guest = metadata["guest"].as_str().unwrap();
    enrollment::close_control(name, guest)?;
    let tap = metadata["tap"].as_str().unwrap();
    if link_exists(host, tap)? {
        ensure(host, "ip", &["link", "delete", "dev", tap])?;
    }
    let filter_chains = [format!("FC_{name}_FWD"), format!("FC_{name}_IN")];
    let comment = format!("fc-{name}-guard");
    let source = format!("{guest}/32");
    for (program, table) in [
        ("iptables", "filter"),
        ("iptables", "nat"),
        ("ip6tables", "filter"),
    ] {
        let prefix = ["-w", "5", "-t", table];
        let rules = ensure(host, program, &[&prefix[..], &["-S"]].concat())?;
        let text = std::str::from_utf8(&rules.stdout).map_err(io::Error::other)?;
        let mut remove_chains = Vec::new();
        for line in text.lines() {
            let words = shlex::split(line)
                .ok_or_else(|| Failure::failed("Invalid iptables rule listing"))?;
            let [verb, chain, remaining @ ..] = words.as_slice() else {
                continue;
            };
            let own_chain = filter_chains.contains(chain);
            if verb == "-N" && own_chain && table == "filter" {
                remove_chains.push(chain.clone());
            }
            if verb != "-A" || own_chain {
                continue;
            }
            let has = |flag, value| {
                remaining
                    .windows(2)
                    .any(|pair| pair[0] == flag && pair[1] == value)
            };
            let attached = has("-i", tap) || has("-o", tap);
            let own =
                has("--comment", &comment) || filter_chains.iter().any(|chain| has("-j", chain));
            let nat = table == "nat"
                && chain == "POSTROUTING"
                && words.len() == 8
                && has("-s", &source)
                && has("-j", "MASQUERADE");
            if attached && own || nat {
                let mut args = prefix.to_vec();
                args.push("-D");
                args.extend(words[1..].iter().map(String::as_str));
                ensure(host, program, &args)?;
            }
        }
        for chain in &remove_chains {
            for verb in ["-F", "-X"] {
                ensure(host, program, &[&prefix[..], &[verb, chain]].concat())?;
            }
        }
    }
    for selector in ["--orig-src", "--orig-dst", "--reply-src", "--reply-dst"] {
        let removed = platform::run(
            Path::new("/usr/sbin/conntrack"),
            &["--delete", "-f", "ipv4", selector, guest],
            Duration::from_secs(10),
        )?;
        if !(removed.status.success()
            || removed.status.code() == Some(1)
                && String::from_utf8_lossy(&removed.stderr).contains("0 flow entries"))
        {
            return Err(Failure::failed(format!(
                "{name}: could not remove old network connection state"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn slot_changes_drop_the_previous_gateway_before_publication() {
        let mut vm = json!({"name":"demo","class":"member","slot":0,
            "guest":"172.16.0.2","gateway":"172.16.0.1","managed_model_proxy":true,
            "egress":[{"type":"nfs","port":2049,"destination":"172.16.0.1","reason":"custom"},
                      {"type":"model-proxy","port":18443,"destination":"172.16.0.1","reason":"proxy"}]});
        let next = proposal(&vm, Some(1)).unwrap();
        assert_eq!(next["egress"].as_array().unwrap().len(), 2);
        assert!(
            next["egress"]
                .as_array()
                .unwrap()
                .iter()
                .all(|e| e["destination"] == "172.16.0.5")
        );
        assert_eq!(proposal(&vm, None).unwrap()["egress"], json!([]));
        vm[managed::ENABLED] = json!(false);
        assert!(proposal(&vm, None).is_err());
    }
}
