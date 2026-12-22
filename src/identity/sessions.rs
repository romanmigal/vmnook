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

pub(crate) fn verify_password<'a>(
    users: &'a [(String, User)],
    user: &str,
    password: &str,
) -> Result<&'a User, Denied> {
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
    account
        .filter(|_| correct)
        .ok_or_else(|| Denied::new("invalid_credentials", principal))
}

struct Session {
    principal: String,
    stamp: String,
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
        let file = platform::open_owned(key_path, 0o077, true).map_err(|_| unavailable())?;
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
        let account = verify_password(&users, user, password)?;
        let principal = Some(user);
        let stamp = stamp(account, &self.vm);
        let mut sessions = self.sessions.lock().unwrap();
        if !account.allows(&self.vm) || !current_grant(&self.users()?, user, &self.vm, &stamp) {
            return Err(Denied::new("access_denied", principal));
        }
        let now = Instant::now();
        sessions.retain(|_, session| session.expires > now);
        let mut nonce = [0; 32];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Denied::new("key_unavailable", principal))?;
        let nonce = hex(&nonce);
        let token = self.signed(&nonce);
        sessions.insert(
            nonce,
            Session {
                principal: user.to_owned(),
                stamp,
                expires: now + Duration::from_secs(TTL_SECONDS),
            },
        );
        Ok(token)
    }

    fn signed(&self, nonce: &str) -> String {
        let signature = hex(hmac::sign(&self.key, nonce.as_bytes()).as_ref());
        format!("{nonce}.{signature}")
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
        if let Some(token) = token.strip_prefix("sso.") {
            let id = self.nonce(token).ok_or_else(invalid)?;
            let session = SharedSession::read(id)?;
            session.require(&self.users()?, &self.vm)?;
            return Ok(session.principal);
        }
        let nonce = self.nonce(token).ok_or_else(invalid)?;
        let mut sessions = self.sessions.lock().unwrap();
        let session = sessions.get(nonce).ok_or_else(invalid)?;
        let principal = session.principal.as_str();
        let outcome = if session.expires <= now {
            "session_expired"
        } else {
            match self.users() {
                Ok(users) if current_grant(&users, principal, &self.vm, &session.stamp) => {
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
        if let Some(token) = token.strip_prefix("sso.") {
            let id = self.nonce(token)?;
            let session = SharedSession::read(id).ok()?;
            std::fs::remove_file(session_path(id)).ok()?;
            return Some(session.principal);
        }
        let nonce = self.nonce(token)?;
        self.sessions
            .lock()
            .unwrap()
            .remove(nonce)
            .map(|session| session.principal)
    }
}

// A multi-workspace sign-in lives in a private runtime directory shared by
// the portal and Gateways. The browser holds a random portal secret. Only
// its digest is used as the session ID in VM-specific, signed cookies.
const SESSION_DIR: &str = "/run/vmnook-portal";

fn session_path(id: &str) -> PathBuf {
    Path::new(SESSION_DIR).join(id)
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct SharedSession {
    pub principal: String,
    origin: String,
    expires: u64,
    grants: std::collections::BTreeMap<String, String>,
}

fn stamp(user: &User, vm: &str) -> String {
    let grant = user.grant_ids.get(vm).map_or("", String::as_str);
    sha256(format!("{}:{grant}", user.password_hash).as_bytes())
}

fn current_grant(users: &[(String, User)], principal: &str, vm: &str, expected: &str) -> bool {
    users.iter().any(|(name, account)| {
        name == principal && account.allows(vm) && stamp(account, vm) == expected
    })
}

fn now() -> Result<u64, Denied> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| Denied::new("store_unavailable", None))
}

impl SharedSession {
    pub(crate) fn create(origin: &str, user: &str, account: &User) -> Result<String, Denied> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let unavailable = || Denied::new("store_unavailable", None);
        let dir = Path::new(SESSION_DIR);
        if let Err(error) = std::fs::DirBuilder::new().mode(0o700).create(dir)
            && error.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(unavailable());
        }
        let info = dir.symlink_metadata().map_err(|_| unavailable())?;
        if !info.is_dir() || info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o077 != 0 {
            return Err(unavailable());
        }
        let mut bytes = [0; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| unavailable())?;
        let token = hex(&bytes);
        let path = session_path(&sha256(token.as_bytes()));
        let record = Self {
            principal: user.to_owned(),
            origin: origin.to_owned(),
            expires: now()? + TTL_SECONDS,
            grants: account
                .vms
                .iter()
                .map(|vm| (vm.clone(), stamp(account, vm)))
                .collect(),
        };
        platform::create_private_json(&path, &serde_json::json!(record))
            .map_err(|_| unavailable())?;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(TTL_SECONDS)).await;
            let _ = std::fs::remove_file(path);
        });
        Ok(token)
    }

    fn read(id: &str) -> Result<Self, Denied> {
        let invalid = || Denied::new("invalid_session", None);
        let file = platform::open_owned(&session_path(id), 0o077, true).map_err(|_| invalid())?;
        let bytes = platform::read_bounded(file, 128 * 1024).map_err(|_| invalid())?;
        let session: Self = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if session.expires <= now()? {
            return Err(Denied::new("session_expired", Some(&session.principal)));
        }
        Ok(session)
    }

    pub(crate) fn from_portal(token: &str, origin: &str) -> Option<Self> {
        if !lower_hex(token, 64) {
            return None;
        }
        Self::read(&sha256(token.as_bytes()))
            .ok()
            .filter(|s| s.origin == origin)
    }

    pub(crate) fn sign_out(token: &str) -> std::io::Result<()> {
        std::fs::remove_file(session_path(&sha256(token.as_bytes())))
    }

    pub(crate) fn require(&self, users: &[(String, User)], vm: &str) -> Result<(), Denied> {
        if vm != "adm"
            && self
                .grants
                .get(vm)
                .is_some_and(|expected| current_grant(users, &self.principal, vm, expected))
        {
            return Ok(());
        }
        Err(Denied::new("access_revoked", Some(&self.principal)))
    }

    pub(crate) fn workspaces<'a>(
        &'a self,
        users: &'a [(String, User)],
    ) -> impl Iterator<Item = &'a str> {
        self.grants
            .keys()
            .filter(|vm| self.require(users, vm).is_ok())
            .map(String::as_str)
    }

    pub(crate) fn issue(&self, token: &str, gateway: &Identity) -> Result<(String, u64), Denied> {
        self.require(&gateway.users()?, &gateway.vm)?;
        let age = self.expires.saturating_sub(now()?);
        if age == 0 {
            return Err(Denied::new("session_expired", Some(&self.principal)));
        }
        Ok((
            format!("sso.{}", gateway.signed(&sha256(token.as_bytes()))),
            age,
        ))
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
