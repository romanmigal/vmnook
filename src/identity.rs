use crate::cli::{Failure, Result as CliResult};
use crate::inspect::table;
use crate::platform::{self, Host};
use serde::de::{Error, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::Path;

pub mod accounts;
pub mod sessions;

#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub(crate) password_hash: String,
    pub vms: Vec<String>,
    // Older grants have no ID. A new binding must never revive an old session.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    grant_ids: BTreeMap<String, String>,
}

impl User {
    pub(crate) fn new(vm: &str, password_hash: String) -> Self {
        Self {
            password_hash,
            vms: vec![vm.to_owned()],
            grant_ids: BTreeMap::new(),
        }
    }

    pub(crate) fn allows(&self, vm: &str) -> bool {
        self.vms.iter().any(|entry| entry == vm)
    }

    pub(crate) fn grant(&mut self, vm: &str) -> CliResult<()> {
        if self.allows(vm) {
            return Err(Failure::refused(format!(
                "Gateway account already has access to {vm}"
            )));
        }
        if vm == "adm" || self.allows("adm") {
            return Err(Failure::refused("Use a dedicated Gateway account for adm"));
        }
        self.grant_ids
            .insert(vm.to_owned(), crate::policy::new_epoch()?);
        self.vms.push(vm.to_owned());
        Ok(())
    }

    pub(crate) fn remove(&mut self, vm: &str) {
        self.vms.retain(|entry| entry != vm);
        self.grant_ids.remove(vm);
    }

    pub(crate) fn valid(&self) -> bool {
        let mut names = HashSet::new();
        !self.vms.is_empty()
            && self
                .vms
                .iter()
                .all(|vm| crate::inspect::vm_name(vm) && names.insert(vm))
            && (self.vms.len() == 1 || !self.allows("adm"))
            && self
                .grant_ids
                .iter()
                .all(|(vm, id)| names.contains(vm) && lower_hex(id, 32))
            && valid_verifier(&self.password_hash)
    }
}

struct Users(Vec<(String, User)>);

impl<'de> Deserialize<'de> for Users {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Unique;
        impl<'de> Visitor<'de> for Unique {
            type Value = Users;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a Gateway user store")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Users, A::Error> {
                let mut users = Vec::new();
                let mut names = HashSet::new();
                while let Some((name, user)) = access.next_entry::<String, User>()? {
                    if !valid_name(&name) || !user.valid() {
                        return Err(Error::custom("invalid Gateway identity record"));
                    }
                    if !names.insert(name.clone()) {
                        return Err(Error::custom("duplicate Gateway identity"));
                    }
                    users.push((name, user));
                }
                Ok(Users(users))
            }
        }
        deserializer.deserialize_map(Unique)
    }
}

pub(crate) fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.@-".contains(&byte))
}

pub fn lower_hex(value: &str, width: usize) -> bool {
    value.len() == width
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_verifier(input: &str) -> bool {
    input
        .strip_prefix("pbkdf2-sha256$600000$")
        .and_then(|value| value.split_once('$'))
        .is_some_and(|(salt, verifier)| lower_hex(salt, 32) && lower_hex(verifier, 64))
}

pub fn read_users(path: &Path) -> Option<Vec<(String, User)>> {
    let file = platform::open_owned(path, 0o077, true).ok()?;
    let data = platform::read_bounded(file, 64 * 1024).ok()?;
    serde_json::from_slice::<Users>(&data)
        .ok()
        .map(|users| users.0)
}

pub(crate) fn password_verifier() -> CliResult<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::num::NonZeroU32;
    let (password, confirmation) = platform::password_pair("Gateway password: ")
        .map_err(|_| Failure::refused("Use an interactive terminal to set the Gateway password"))?;
    if password != confirmation || !(1..=1024).contains(&password.chars().count()) {
        return Err(Failure::refused(
            "Passwords must match and contain 1–1024 characters",
        ));
    }
    let mut salt = [0; 16];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| Failure::failed("Unable to generate a Gateway password salt"))?;
    let mut digest = [0; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(600_000).unwrap(),
        &salt,
        password.as_bytes(),
        &mut digest,
    );
    Ok(format!(
        "pbkdf2-sha256$600000${}${}",
        hex(&salt),
        hex(&digest)
    ))
}

pub fn list_access(host: &Host, vm_filter: Option<&str>) -> CliResult<u8> {
    let store = host.gateway.join("users.yaml");
    let users = read_users(&store).ok_or_else(|| {
        Failure::refused("Gateway user store is missing or invalid; recover users.yaml")
    })?;
    let mut rows = Vec::new();
    for (user, account) in users {
        for vm in account.vms {
            if vm_filter.is_some_and(|filter| filter != vm) {
                continue;
            }
            let path = host.gateway.join(format!("{vm}.json"));
            let invalid = || {
                Failure::refused(format!(
                    "Gateway config for {vm} is invalid: {}",
                    path.display()
                ))
            };
            let origin = match platform::optional_json(&path).map_err(|_| invalid())? {
                None => "missing".to_owned(),
                Some(data) => data["origin"]
                    .as_str()
                    .filter(|origin| !origin.is_empty())
                    .ok_or_else(invalid)?
                    .to_owned(),
            };
            rows.push(vec![user.clone(), vm, origin]);
        }
    }
    table(
        &["USER", "VM", "GATEWAY"],
        rows.into_iter(),
        "No access accounts.",
    );
    Ok(0)
}

pub fn sha256(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    hex(digest.as_ref())
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").expect("write to string");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample_hash() -> String {
        ["pbkdf2-sha256", "600000", &"0".repeat(32), &"a".repeat(64)].join("$")
    }

    #[test]
    fn rejects_invalid_and_shared_administrator_grants() {
        let mut account = User::new("hiring", sample_hash());
        assert!(account.valid());
        assert!(account.grant("adm").is_err());
        assert!(account.grant("hiring").is_err());
        account.grant("payroll").unwrap();
        assert!(account.valid());
        assert!(account.allows("payroll"));
        for vms in [
            vec![],
            vec!["a", "a"],
            vec!["../a"],
            vec!["adm", "a"],
            vec!["a", "adm"],
        ] {
            let input = serde_json::json!({"u":{"password_hash":account.password_hash,"vms":vms}});
            assert!(serde_json::from_value::<Users>(input).is_err());
        }
        let mut operator = User::new("adm", sample_hash());
        assert!(operator.grant("hiring").is_err());
        let users = vec![("operator".to_owned(), operator)];
        assert!(accounts::check_dedicated_admin(&users, "adm", "other").is_err());
        assert!(accounts::check_dedicated_admin(&users, "adm", "operator").is_ok());
    }

    #[test]
    fn deleting_a_vm_only_removes_its_own_grants() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let host = Host {
            gateway: temp.path().into(),
            ..Host::default()
        };
        std::fs::set_permissions(&host.gateway, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut account = User::new("hiring", sample_hash());
        account.grant("payroll").unwrap();
        accounts::replace(
            &host,
            &vec![
                ("shared".into(), account),
                ("single".into(), User::new("hiring", sample_hash())),
            ],
        )
        .unwrap();
        accounts::revoke_vm(&host, "hiring").unwrap();
        let users = accounts::accounts(&host).unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].0, "shared");
        assert_eq!(users[0].1.vms, ["payroll"]);
        accounts::revoke_vm(&host, "payroll").unwrap();
        assert!(accounts::accounts(&host).unwrap().is_empty());
    }

    #[test]
    fn rejects_duplicate_user_names_and_fields() {
        let hash = format!("pbkdf2-sha256$600000${}${}", "0".repeat(32), "a".repeat(64));
        let record = format!(r#"{{"password_hash":"{hash}","vms":["test-vm"]}}"#);
        assert!(serde_json::from_str::<Users>(&format!(r#"{{"name":{record}}}"#)).is_ok());
        assert!(
            serde_json::from_str::<Users>(&format!(r#"{{"name":{record},"name":{record}}}"#))
                .is_err()
        );
        assert!(
            serde_json::from_str::<Users>(&format!(
                r#"{{"name":{{"password_hash":"{hash}","vms":["test-vm"],"vms":["other"]}}}}"#
            ))
            .is_err()
        );
    }
}
