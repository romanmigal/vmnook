use super::{User, hex, lower_hex, read_users, sha256};
use crate::{json::python_json, platform};
use ring::{
    hmac, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const TTL_SECONDS: u64 = 8 * 60 * 60;

#[derive(Debug)]
pub struct Denied {
    pub outcome: &'static str,
    pub principal: Option<String>,
}

impl Denied {
    pub fn new(outcome: &'static str, principal: Option<&str>) -> Self {
        Self {
            outcome,
            principal: principal.map(str::to_owned),
        }
    }
}

struct Session {
    principal: String,
    verifier: String,
    expires: Instant,
}

pub struct Identity {
    pub cookie_name: String,
    store: PathBuf,
    vm: String,
    key: hmac::Key,
    sessions: Mutex<HashMap<String, Session>>,
}

impl Identity {
    pub fn open(store: &Path, key_path: &Path, origin: &str, vm: &str) -> Result<Self, Denied> {
        let unavailable = || Denied::new("key_unavailable", None);
        let scope = python_json(&[origin, vm], true).map_err(|_| unavailable())?;
        let file = platform::open_owned(key_path, 0o077, false).map_err(|_| unavailable())?;
        let key = platform::read_bounded(file, 32).map_err(|_| unavailable())?;
        if key.len() != 32 {
            return Err(unavailable());
        }
        let root_key = hmac::Key::new(hmac::HMAC_SHA256, &key);
        let scoped_key = hmac::sign(&root_key, scope.as_bytes());
        let identity = Self {
            cookie_name: cookie_name(&scope),
            store: store.into(),
            vm: vm.into(),
            key: hmac::Key::new(hmac::HMAC_SHA256, scoped_key.as_ref()),
            sessions: Mutex::new(HashMap::new()),
        };
        identity.users()?;
        Ok(identity)
    }

    fn users(&self) -> Result<Vec<(String, User)>, Denied> {
        read_users(&self.store).ok_or_else(|| Denied::new("store_unavailable", None))
    }

    pub fn login(&self, user: &str, password: &str) -> Result<String, Denied> {
        let users = self.users()?;
        let account = users
            .iter()
            .find(|(name, _)| name == user)
            .map(|(_, account)| account);
        let principal = account.map(|_| user);
        if password.is_empty() || password.chars().count() > 1024 {
            return Err(Denied::new("invalid_credentials", principal));
        }
        let mut salt = [0; 16];
        let mut expected = [0; 32];
        if let Some(record) = account {
            let hash = record
                .password_hash
                .strip_prefix("pbkdf2-sha256$600000$")
                .unwrap();
            let (encoded_salt, encoded_digest) = hash.split_once('$').unwrap();
            decode_hex(encoded_salt, &mut salt);
            decode_hex(encoded_digest, &mut expected);
        }
        let correct = pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(600_000).unwrap(),
            &salt,
            password.as_bytes(),
            &expected,
        )
        .is_ok();
        let account = account
            .filter(|_| correct)
            .ok_or_else(|| Denied::new("invalid_credentials", principal))?;

        let mut sessions = self.sessions.lock().unwrap();
        if !self.users()?.iter().any(|(name, current)| {
            name == user
                && current.password_hash == account.password_hash
                && current.vms[0] == self.vm
        }) {
            return Err(Denied::new("access_denied", principal));
        }
        let now = Instant::now();
        sessions.retain(|_, session| session.expires > now);
        let mut nonce = [0; 32];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Denied::new("key_unavailable", principal))?;
        let nonce = hex(&nonce);
        let signature = hex(hmac::sign(&self.key, nonce.as_bytes()).as_ref());
        let token = format!("{nonce}.{signature}");
        sessions.insert(
            nonce,
            Session {
                principal: user.to_owned(),
                verifier: account.password_hash.clone(),
                expires: now + Duration::from_secs(TTL_SECONDS),
            },
        );
        Ok(token)
    }

    fn nonce<'a>(&self, token: &'a str) -> Option<&'a str> {
        let (nonce, signature) = token.split_once('.')?;
        if !lower_hex(nonce, 64) || !lower_hex(signature, 64) {
            return None;
        }
        let mut decoded = [0; 32];
        decode_hex(signature, &mut decoded);
        hmac::verify(&self.key, nonce.as_bytes(), &decoded).ok()?;
        Some(nonce)
    }

    pub fn require(&self, token: &str) -> Result<String, Denied> {
        self.require_at(token, Instant::now())
    }

    fn require_at(&self, token: &str, now: Instant) -> Result<String, Denied> {
        let invalid = || Denied::new("invalid_session", None);
        let nonce = self.nonce(token).ok_or_else(invalid)?;
        let mut sessions = self.sessions.lock().unwrap();
        let session = sessions.get(nonce).ok_or_else(invalid)?;
        let principal = session.principal.as_str();
        let outcome = if session.expires <= now {
            "session_expired"
        } else {
            match self.users() {
                Ok(users)
                    if users.iter().any(|(name, record)| {
                        name == principal
                            && record.vms[0] == self.vm
                            && record.password_hash == session.verifier
                    }) =>
                {
                    return Ok(principal.to_owned());
                }
                Ok(_) => "access_revoked",
                Err(error) => error.outcome,
            }
        };
        let denied = Denied::new(outcome, Some(principal));
        sessions.remove(nonce);
        Err(denied)
    }

    pub fn logout(&self, token: &str) -> Option<String> {
        let nonce = self.nonce(token)?;
        self.sessions
            .lock()
            .unwrap()
            .remove(nonce)
            .map(|session| session.principal)
    }
}

pub(crate) fn session_cookie_name(origin: &str, vm: &str) -> Option<String> {
    python_json(&[origin, vm], true)
        .ok()
        .map(|scope| cookie_name(&scope))
}

fn cookie_name(scope: &str) -> String {
    format!("__Host-Harness-{}", sha256(scope.as_bytes()))
}

fn decode_hex(input: &str, output: &mut [u8]) {
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&input[2 * index..2 * index + 2], 16).expect("validated hex");
    }
}
