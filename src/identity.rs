use crate::cli::{Failure, Result as CliResult};
use crate::inspect::table;
use crate::platform::{self, Host};
use serde::de::{Error, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::path::Path;

pub mod accounts;
pub mod sessions;

#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub(crate) password_hash: String,
    pub vms: [String; 1],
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
                    if !valid_name(&name)
                        || !valid_name(&user.vms[0])
                        || !valid_verifier(&user.password_hash)
                    {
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
    let file = platform::open_owned(path, 0o077, false).ok()?;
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
        let [vm] = account.vms;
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
        rows.push(vec![user, vm, origin]);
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
