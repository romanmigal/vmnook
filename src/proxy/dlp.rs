//! Host-side enforcement for the managed Chat Completions route.
pub(crate) mod host;
pub(super) mod payload;
mod scan;
#[cfg(test)]
mod tests;

use super::{budget, managed};
use crate::{inspect::vm_name, platform};
use axum::{
    body::Bytes,
    http::{HeaderMap, StatusCode, header},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Write,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

pub(super) const LIMIT: usize = 1024 * 1024;
type Map = BTreeMap<String, usize>;

#[derive(Debug, Clone, Copy)]
pub(super) struct Denial {
    pub status: StatusCode,
    pub error: &'static str,
    pub rule: &'static str,
    pub source: &'static str,
    message_number: Option<usize>,
    assistant_reasoning: bool,
}
impl Denial {
    pub const INVALID: Self = Self {
        status: StatusCode::BAD_REQUEST,
        error: "invalid_payload",
        rule: "format",
        source: "request",
        message_number: None,
        assistant_reasoning: false,
    };
    const UNSUPPORTED: Self = Self {
        status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
        error: "unsupported_content",
        ..Self::INVALID
    };
    pub const SIZE: Self = Self {
        status: StatusCode::PAYLOAD_TOO_LARGE,
        error: "payload_too_large",
        rule: "size",
        ..Self::INVALID
    };
    pub const UNAVAILABLE: Self = Self {
        status: StatusCode::SERVICE_UNAVAILABLE,
        error: "dlp_unavailable",
        rule: "unavailable",
        ..Self::INVALID
    };
    pub const fn forbidden(rule: &'static str, source: &'static str) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            ..Self::block(rule, source)
        }
    }
    pub const fn block(rule: &'static str, source: &'static str) -> Self {
        // Harness maps 403 to "API key is invalid" and hides the reason.
        // A content refusal is actionable and must survive client rendering.
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            error: "dlp_blocked",
            rule,
            source,
            ..Self::INVALID
        }
    }
    fn in_message(mut self, index: usize, message: &Value) -> Self {
        if self.status == StatusCode::UNPROCESSABLE_ENTITY {
            self.message_number = Some(index + 1);
            self.assistant_reasoning =
                self.source == "reasoning_content" && message["role"] == "assistant";
        }
        self
    }

    fn add_details(self, out: &mut Value) {
        out["rule"] = json!(self.rule);
        out["source"] = json!(self.source);
        if let Some(number) = self.message_number {
            out["message_number"] = json!(number);
        }
    }

    pub fn body(self, id: &str) -> axum::Json<Value> {
        let hint = match self.rule {
            "unassigned" | "model_not_allowed" => {
                "Ask the administrator to check this VM's access."
            }
            "unavailable" => "Contact the administrator if this persists.",
            "format" | "size" => "Use a shorter, plain text request without attachments.",
            _ if self.assistant_reasoning => {
                "The match is in an assistant message. Start a new chat and resend your question."
            }
            _ if self.source == "reasoning_content" => {
                "Remove sensitive data from this field and retry."
            }
            _ => {
                "Remove sensitive data from the input and tool output. Start a new chat if it is in the history."
            }
        };
        let location = match self.message_number {
            Some(number) => format!("{} of message {number}", self.source),
            None => self.source.to_owned(),
        };
        let mut body = json!({
            "error": {
                "type": self.error, "code": self.error,
                "message": format!("Request not sent: {} ({} in {location}). Reference: {id}. {hint}", self.error, self.rule)
            },
            "request_id": id
        });
        self.add_details(&mut body);
        axum::Json(body)
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    mask: BTreeSet<String>,
    mask_in: BTreeSet<String>,
}
impl Profile {
    fn can_mask(&self, rule: &str, source: &str) -> bool {
        self.mask.contains(rule) && self.mask_in.contains(source)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    profile: String,
    assignment_generation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema: u32,
    revision: u64,
    provider: String,
    unassigned: String,
    profiles: BTreeMap<String, Profile>,
    bindings: BTreeMap<String, Binding>,
    #[serde(default)]
    deny_terms: Vec<String>,
}

pub(super) struct Config {
    policy: Policy,
    rules: scan::Rules,
    path: PathBuf,
    stamp: Value,
    audit: PathBuf,
}

impl Config {
    pub fn load(config: &Value, path: &Path) -> Result<Self, String> {
        Self::read(config, path).map(|(cfg, _)| cfg)
    }

    fn read(config: &Value, path: &Path) -> Result<(Self, Vec<u8>), String> {
        let file =
            platform::open_owned(path, 0o077, true).map_err(|_| "DLP policy missing or unsafe")?;
        let meta = file.metadata().map_err(|_| "cannot stat DLP policy")?;
        if meta.mode() & 0o7777 != 0o600 {
            return Err("DLP policy must have mode 0600".into());
        }
        let bytes =
            platform::read_bounded(file, 256 * 1024).map_err(|_| "cannot read DLP policy")?;
        payload::strict(&bytes).map_err(|_| "invalid or ambiguous DLP policy")?;
        let policy: Policy =
            serde_json::from_slice(&bytes).map_err(|_| "invalid DLP policy schema")?;
        if policy.schema != 1
            || policy.revision == 0
            || policy.unassigned != "deny"
            || !matches!(policy.provider.as_str(), "opencode-go" | "deepseek")
            || policy.profiles.is_empty()
            || policy.profiles.iter().any(|(name, p)| {
                !vm_name(name)
                    || p.mask
                        .iter()
                        .any(|m| !matches!(m.as_str(), "email" | "phone_ru"))
                    || p.mask_in.iter().any(|s| {
                        !matches!(s.as_str(), "user_text" | "assistant_text" | "tool_text")
                    })
            })
            || policy.bindings.iter().any(|(name, b)| {
                !vm_name(name)
                    || name == "root"
                    || !crate::identity::lower_hex(&b.assignment_generation, 32)
                    || !policy.profiles.contains_key(&b.profile)
            })
        {
            return Err("invalid DLP revision, profile, provider or VM binding".into());
        }
        let route = &config["routes"]["go"];
        let (upstream, model) = managed::endpoint(&policy.provider);
        let (addr, port) = super::parse_listen(&config["listen"])?;
        // A loopback-only test server cannot be reached from any guest.
        let local = addr
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
            && route["upstream"]
                .as_str()
                .and_then(|u| reqwest::Url::parse(u).ok())
                .is_some_and(|u| {
                    u.host_str() == Some("127.0.0.1") && u.path() == "/chat/completions"
                });
        if !config["managed_vms"].is_string()
            || config["vms"].as_object().is_none_or(|v| !v.is_empty())
            || config["routes"].as_object().is_none_or(|v| v.len() != 1)
            || route["path"] != "/go/v1/chat/completions"
            || route["auth"] != "bearer"
            || route["managed_default_model"] != model
            || (!local
                && (route["upstream"] != upstream
                    || port != managed::PORT
                    || !config["tls"].is_object()))
        {
            return Err(
                "DLP requires one managed Chat Completions route matching the provider".into(),
            );
        }
        let audit = Path::new(config["log"].as_str().ok_or("missing proxy log")?)
            .with_file_name("dlp-decisions.jsonl");
        if [
            &config["log"],
            &config["budget"]["state"],
            &config["budget"]["event_log"],
        ]
        .into_iter()
        .any(|v| v.as_str().is_some_and(|s| Path::new(s) == audit))
        {
            return Err("DLP audit must be separate from usage and budget files".into());
        }
        Ok((
            Self {
                rules: scan::Rules::new(&policy.deny_terms)?,
                policy,
                audit,
                path: path.to_owned(),
                stamp: crate::policy::metadata_fingerprint(&meta),
            },
            bytes,
        ))
    }
    pub fn revision(&self) -> u64 {
        self.policy.revision
    }
    pub fn start(self) -> Result<Arc<Guard>, String> {
        let audit = budget::append(&self.audit).map_err(|_| "cannot open DLP decision log")?;
        Ok(Arc::new(Guard {
            cfg: self,
            audit: Mutex::new(audit),
            capacity: Arc::new(Semaphore::new(2)),
        }))
    }
}

pub(super) struct Guard {
    cfg: Config,
    audit: Mutex<File>,
    capacity: Arc<Semaphore>,
}
pub(super) struct Checked {
    pub payload: Value,
    pub body: Bytes,
    pub changes: Map,
}
impl Checked {
    pub fn decision(&self) -> &'static str {
        if self.changes.is_empty() {
            "allow"
        } else {
            "mask"
        }
    }
}

impl Guard {
    pub fn revision(&self) -> u64 {
        self.cfg.revision()
    }
    pub fn provider(&self) -> &str {
        &self.cfg.policy.provider
    }
    pub fn current(&self) -> bool {
        self.cfg
            .path
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && crate::policy::metadata_fingerprint(&m) == self.cfg.stamp)
    }

    fn process(&self, vm: &str, generation: &str, body: &[u8]) -> Result<Checked, Denial> {
        let p = &self.cfg.policy;
        let binding = p
            .bindings
            .get(vm)
            .filter(|b| b.assignment_generation == generation)
            .ok_or(Denial::forbidden("unassigned", "vm"))?;
        let profile = &p.profiles[&binding.profile];
        let mut payload = payload::strict(body)?;
        let model = managed::endpoint(&p.provider).1;
        if !matches!(
            payload["model"].as_str(),
            Some(managed::CLIENT_MODEL | "deepseek-flash")
        ) {
            return Err(Denial::forbidden("model_not_allowed", "model"));
        }
        payload["model"] = json!(model);
        let changes = payload::inspect(&self.cfg.rules, profile, &mut payload)?;
        let bytes = serde_json::to_vec(&payload).map_err(|_| Denial::INVALID)?;
        if bytes.len() > LIMIT {
            return Err(Denial::SIZE);
        }
        Ok(Checked {
            payload,
            body: bytes.into(),
            changes: changes
                .counts
                .into_iter()
                .map(|(k, n)| (k.to_owned(), n))
                .collect(),
        })
    }

    pub async fn scan(
        self: &Arc<Self>,
        vm: &str,
        generation: &str,
        headers: &HeaderMap,
        body: Bytes,
    ) -> Result<Checked, Denial> {
        if !self.current() {
            return Err(Denial::UNAVAILABLE);
        }
        if headers.contains_key(header::CONTENT_ENCODING)
            || !crate::gateway::one_header(headers, "content-type").is_some_and(|s| {
                let mut it = s.split(';').map(str::trim);
                it.next()
                    .is_some_and(|v| v.eq_ignore_ascii_case("application/json"))
                    && it
                        .next()
                        .is_none_or(|v| v.eq_ignore_ascii_case("charset=utf-8"))
                    && it.next().is_none()
            })
        {
            return Err(Denial::UNSUPPORTED);
        }
        let guard = self.clone();
        let (vm, generation) = (vm.to_owned(), generation.to_owned());
        tokio::time::timeout(Duration::from_secs(1), async move {
            let permit = guard
                .capacity
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| Denial::UNAVAILABLE)?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                guard.process(&vm, &generation, &body)
            })
            .await
            .unwrap_or(Err(Denial::UNAVAILABLE))
        })
        .await
        .unwrap_or(Err(Denial::UNAVAILABLE))
    }

    pub async fn record(
        self: &Arc<Self>,
        vm: &str,
        id: &str,
        start: Instant,
        decision: Result<&Checked, Denial>,
    ) -> Result<(), Denial> {
        let mut event = json!({"event":"model.dlp_decision","ts":budget::timestamp(),"request_id":id,
            "vm":vm,"revision":self.revision(),"provider":self.cfg.policy.provider,
            "scan_ms":start.elapsed().as_millis() as u64});
        match decision {
            Ok(data) => {
                event["decision"] = json!(data.decision());
                event["counts"] = json!(data.changes);
            }
            Err(reason) => {
                event["decision"] = json!("block");
                reason.add_details(&mut event);
                event["error"] = json!(reason.error);
            }
        }
        let guard = self.clone();
        tokio::task::spawn_blocking(move || guard.write_event(&event))
            .await
            .unwrap_or(Err(Denial::UNAVAILABLE))
    }

    fn write_event(&self, event: &Value) -> Result<(), Denial> {
        let mut log = self.audit.lock().map_err(|_| Denial::UNAVAILABLE)?;
        let m = log.metadata().map_err(|_| Denial::UNAVAILABLE)?;
        if m.nlink() != 1
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o7777 != 0o600
            || !self
                .cfg
                .audit
                .symlink_metadata()
                .is_ok_and(|f| f.dev() == m.dev() && f.ino() == m.ino())
        {
            return Err(Denial::UNAVAILABLE);
        }
        log.write_all(format!("{event}\n").as_bytes())
            .and_then(|_| log.sync_data())
            .map_err(|_| Denial::UNAVAILABLE)
    }
}
