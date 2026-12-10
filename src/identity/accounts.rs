use super::{User, password_verifier, read_users, valid_name};
use crate::{
    audit,
    cli::{Failure, Result},
    enrollment, gateway, inspect,
    platform::{self, Host},
    policy,
};
use serde_json::{Map, Value, json};
use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub(crate) type Store = Vec<(String, User)>;

pub(crate) fn accounts(host: &Host) -> Result<Store> {
    read_users(&host.gateway.join("users.yaml")).ok_or_else(|| {
        Failure::refused("Gateway user store is missing or invalid; recover users.yaml")
    })
}

pub(crate) fn replace(host: &Host, users: &Store) -> Result<()> {
    let store = users
        .iter()
        .map(|(name, record)| Ok((name.clone(), serde_json::to_value(record)?)))
        .collect::<Result<serde_json::Map<String, Value>>>()?;
    let encoded = crate::json::python_json(&Value::Object(store), true)?;
    if encoded.len() > 64 * 1024 {
        return Err(Failure::refused("Gateway identity file is too large"));
    }
    platform::write_atomic(&host.gateway.join("users.yaml"), encoded.as_bytes(), 0o600)
}

pub(crate) fn writer_lock(host: &Host) -> Result<File> {
    if !host.gateway.symlink_metadata().is_ok_and(|info| {
        info.is_dir() && info.uid() == unsafe { libc::geteuid() } && info.mode() & 0o7777 == 0o700
    }) {
        return Err(Failure::refused(format!(
            "Expected a private Gateway directory at {}",
            host.gateway.display()
        )));
    }
    let lock = platform::lock_file(&host.gateway.join("users.lock"), libc::LOCK_EX, true)?;
    if lock.metadata()?.mode() & 0o7777 != 0o600 {
        return Err(Failure::refused("Unsafe Gateway account-store lock"));
    }
    Ok(lock)
}

fn find<'a>(users: &'a Store, user: &str) -> Result<&'a User> {
    users
        .iter()
        .find(|(name, _)| name == user)
        .map(|(_, record)| record)
        .ok_or_else(|| {
            Failure::refused(format!(
                "{user}: Gateway user not found; run sudo vmnook access list"
            ))
        })
}

fn gateway_config(path: &Path) -> Result<Option<Map<String, Value>>> {
    match platform::open_owned(path, 0o022, false) {
        Ok(file) => Ok(Some(crate::gateway::read_config(file)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn check_new_account_grants(
    config: &Map<String, Value>,
    name: &str,
    user: &str,
) -> Result<()> {
    if let Some(field) = gateway::GRANT_FIELDS
        .into_iter()
        .find(|field| config.get(*field).and_then(Value::as_str) == Some(user))
    {
        return Err(Failure::refused(format!(
            "{name}: remove the stale {field} grant for {user} before creating the account"
        )));
    }
    Ok(())
}

fn clear_gateway_grants(host: &Host, name: &str, user: &str) -> Result<()> {
    let path = host.gateway.join(format!("{name}.json"));
    let Some(mut config) = gateway_config(&path)? else {
        return Ok(());
    };
    let terminal = config.get("terminal_user").and_then(Value::as_str) == Some(user);
    let approval = config.get("approval_user").and_then(Value::as_str) == Some(user);
    if terminal {
        config.remove("terminal_user");
    }
    if approval {
        // Keep approvals disabled even when another account has the terminal grant.
        config.insert("approval_user".into(), Value::Null);
    }
    if terminal || approval {
        platform::write_json(&path, &Value::Object(config))?;
    }
    Ok(())
}

pub(crate) fn policy_dir(host: &Host) -> PathBuf {
    host.config.with_file_name("vm-lifecycle").join("policy")
}

fn rotate(host: &Host, vm: &Path, name: &str, file: &Path) -> Result<()> {
    let key_epoch = policy::new_epoch()?;
    let digest = policy::current_digest(host, vm, name, &key_epoch)?;
    platform::write_json(
        file,
        &json!({"schema":1,"key_epoch":key_epoch,"digest":digest}),
    )
}

pub(crate) fn event(
    name: &str,
    action: &str,
    user: &str,
    result: &Result<()>,
    reason: Option<&str>,
    policy: Option<&str>,
) {
    let (outcome, reason) = match result {
        Ok(()) => ("ok", reason),
        Err(error) if error.is_refused() => ("refused", Some(reason.unwrap_or("precondition"))),
        Err(_) => ("failed", Some("operation_failed")),
    };
    let mut detail = json!({"action":action,"user":user});
    if let Some(policy) = policy {
        detail["policy"] = json!(policy);
    }
    audit::emit("policy.user_store_changed", name, outcome, reason, detail);
}

pub fn grant(host: &Host, name: &str, user: &str) -> Result<u8> {
    let mut reason = None;
    let result = (|| {
        if !inspect::config(host)?.contains_key(name) {
            return Err(Failure::refused(format!(
                "{name}: run sudo vmnook enroll {name} first"
            )));
        }
        let password_hash = password_verifier().inspect_err(|_| reason = Some("password"))?;
        if !valid_name(user) {
            return Err(Failure::refused("Invalid Gateway username"));
        }
        let vm = host.vms.join(name);
        let state = vm.join(".lifecycle");
        let _admission = platform::lifecycle_lock(&state)?;
        let _users = writer_lock(host)?;
        enrollment::require_stopped(host, &state, name).map_err(|error| {
            if error.is_refused() {
                Failure::refused("stop the VM before granting access")
            } else {
                error
            }
        })?;
        let config = gateway_config(&host.gateway.join(format!("{name}.json")))?.ok_or_else(|| {
            Failure::refused(format!(
                "configure the Gateway first with sudo vmnook gateway setup {name} --user {user} --port PORT"
            ))
        })?;
        let mut users = accounts(host)?;
        if find(&users, user).is_ok() {
            return Err(Failure::refused(format!(
                "account {user} already exists; choose a different user name"
            )));
        }
        check_new_account_grants(&config, name, user)?;
        let report = policy::report(host, &vm, name)?;
        if report.is_mismatch()
            || report
                .snapshots
                .iter()
                .any(|entry| entry.active && entry.state != "ok")
        {
            return Err(Failure::refused(format!(
                "policy mismatch; stop the VM and run sudo vmnook policy bump {name}"
            )));
        }
        let policy_directory = policy_dir(host);
        let previous = policy::state_file(&policy_directory, name)?;
        let policy_file = policy_directory.join(format!("{name}.json"));
        users.push((
            user.to_owned(),
            User {
                password_hash,
                vms: [name.to_owned()],
            },
        ));
        let update = replace(host, &users).and_then(|_| rotate(host, &vm, name, &policy_file));
        if let Err(error) = update {
            users.pop();
            if replace(host, &users)
                .and_then(|_| platform::write_json(&policy_file, &previous))
                .is_err()
            {
                let mut blocked = previous;
                blocked["digest"] = json!(if blocked["digest"] == "0".repeat(64) {
                    "1".repeat(64)
                } else {
                    "0".repeat(64)
                });
                let _ = platform::write_json(&policy_file, &blocked);
                return Err(Failure::failed(format!(
                    "{name}: grant rollback failed; restore the account store and run sudo vmnook policy bump {name}"
                )));
            }
            return Err(error);
        }
        Ok(())
    })();
    event(name, "grant", user, &result, reason, None);
    result?;
    println!("{user}: access granted to {name}");
    Ok(0)
}

pub fn reset(host: &Host, user: &str) -> Result<u8> {
    let mut vm = "host".to_owned();
    let mut reason = None;
    let result = (|| {
        vm.clone_from(&find(&accounts(host)?, user)?.vms[0]);
        let hash = password_verifier().inspect_err(|_| reason = Some("password"))?;
        let _lock = writer_lock(host)?;
        let mut users = accounts(host)?;
        let (_, record) = users
            .iter_mut()
            .find(|(name, _)| name == user)
            .ok_or_else(|| {
                Failure::refused(format!(
                    "{user}: Gateway user not found; run sudo vmnook access list"
                ))
            })?;
        record.password_hash = hash;
        replace(host, &users)
    })();
    event(&vm, "reset-password", user, &result, reason, None);
    result?;
    println!("{user}: password reset; existing sessions must sign in again");
    Ok(0)
}

pub fn revoke(host: &Host, user: &str) -> Result<u8> {
    let mut name = "host".to_owned();
    let mut rotation = None;
    let mut reason = None;
    let result = (|| {
        name.clone_from(&find(&accounts(host)?, user)?.vms[0]);
        let managed = inspect::config(host)?.contains_key(&name);
        let vm = host.vms.join(&name);
        let state = vm.join(".lifecycle");
        let _admission = managed
            .then(|| platform::lifecycle_lock(&state))
            .transpose()?;
        let _users = writer_lock(host)?;
        let mut users = accounts(host)?;
        if find(&users, user)?.vms[0] != name {
            return Err(Failure::refused(format!(
                "Gateway user {user} changed VM; retry"
            )));
        }
        users.retain(|(entry, _)| entry != user);
        replace(host, &users)?;
        let grants = clear_gateway_grants(host, &name, user);
        rotation = Some("none");
        if managed {
            rotation = Some("pending");
            let policy = policy_dir(host);
            let file = policy.join(format!("{name}.json"));
            let update = (|| -> Result<()> {
                match file.symlink_metadata() {
                    Ok(_) => (),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        rotation = Some("missing");
                        return Ok(());
                    }
                    Err(error) => return Err(error.into()),
                }
                policy::state_file(&policy, &name)?;
                if enrollment::require_stopped(host, &state, &name).is_ok() {
                    rotate(host, &vm, &name, &file)?;
                    rotation = Some("updated");
                }
                Ok(())
            })();
            if update.is_err() {
                reason = Some("policy_update_failed");
            }
        }
        grants.map_err(|error| {
            reason = Some("gateway_grant_cleanup_failed");
            Failure::failed(format!(
                "{user}: access revoked, but could not clear Gateway grants in {name}.json: {}",
                error.message
            ))
        })
    })();
    event(&name, "revoke", user, &result, reason, rotation);
    result?;
    println!("{user}: access revoked ({name})");
    match rotation {
        Some("updated") => println!("{name}: policy updated"),
        Some("pending") => {
            println!("{name}: policy pending; stop the VM and run sudo vmnook policy bump {name}")
        }
        Some("missing") => {
            println!("{name}: policy missing; stop the VM and run sudo vmnook policy init {name}")
        }
        _ => (),
    }
    Ok(0)
}

pub(crate) fn revoke_vm(host: &Host, vm: &str) -> Result<()> {
    match host.gateway.join("users.yaml").symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
        Ok(_) => (),
    }
    let _lock = writer_lock(host)?;
    let mut users = accounts(host)?;
    let original = users.len();
    users.retain(|(_, account)| account.vms[0] != vm);
    if users.len() != original {
        replace(host, &users)?;
    }
    Ok(())
}
