use super::{approval_user, load_config, origin, regular, tls};
use crate::{
    cli::{Failure, Result},
    guest::access,
    identity::sessions::{Denied, Identity, TTL_SECONDS},
    lifecycle::web,
    platform::{self, Host},
};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{
        ConnectInfo, FromRequestParts, Request, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::{Arg, ArgMatches, Command, value_parser};
use futures_util::{SinkExt, StreamExt};
use ring::hmac;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs::{File, symlink_metadata};
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex as AsyncMutex, Notify, OwnedMutexGuard};
use tokio_tungstenite::tungstenite::{
    Message as UpstreamMessage, client::IntoClientRequest, protocol::WebSocketConfig,
};

const MAX_REQUEST: usize = 1 << 20;
const MAX_RESPONSE: usize = 64 << 20;
const MAX_UPLOAD: usize = 50 << 20;
const UPSTREAM: &str = "http://127.0.0.1:8765";
const MUX: &str = "/api/remote.mux";
const UPLOAD: &str = "/api/session/uploadFileBinary";
const OCTET_STREAM: &str = "application/octet-stream";
const JSON: &str = "application/json";
const EVENT_RESULT: &str = "$events/result";
const OFFICE_RENDER: &str = "officeKit/render";
// Harness gives the converter 60 seconds after it leaves the queue.
const OFFICE_RENDER_TIMEOUT: Duration = Duration::from_secs(120);
// Harness allows a 100 MiB PDF before multipart metadata is added.
const OFFICE_RENDER_MAX_RESPONSE: usize = 101 << 20;
const SUSPEND_COMMAND: &str = "force-suspend";
const RESTRICTED: &str = "This route is disabled in the restricted Harness profile.";
const LOGIN: &str = concat!(
    "<form method=\"post\" action=\"/login\">",
    "<label>Username <input name=\"username\" autocomplete=\"username\" required></label>",
    "<label>Password <input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label>",
    "<button>Sign in</button></form>",
);
const LOGOUT: &str = "<form method=\"post\" action=\"/logout\"><button>Sign out</button></form>";
const READ: &[&str] = &[
    "session/list",
    "session/page",
    "session/events",
    "session/attachment",
    "session/state",
    "session/projections",
    "session/modelCatalog",
    "session/search",
    "skills/list",
    "settings/describe",
    "credentials/describe",
    "web/listProviders",
    "agentPresets/list",
    "permissionPresets/catalog",
    "commands/list",
    "directoryPicker/list",
];
const OBSERVE: &[&str] = &[
    "$events",
    "session/follow",
    "session/observeEvent",
    "session/observeProjections",
    "session/observeState",
    "session/control",
    "workspace/follow",
    "remoteAccess/follow",
    "account/watch",
    "userQuestions/attachWait",
];
const TERMINAL_USER_READ: &[&str] = &[
    "officeKit/generation",
    OFFICE_RENDER,
    "terminal/environment",
    "terminal/list",
    "terminal/shells",
    "workspaceFiles/list",
    "workspaceFiles/read",
    "workspaceFiles/readBytes",
    "workspaceFiles/stat",
];
const TERMINAL_USER_STREAMS: &[&str] = &[
    "terminal/attach",
    "terminal/retain",
    "terminal/watch",
    "workspaceFiles/changes",
];

pub fn command() -> Command {
    Command::new("harness-gateway")
        .arg(Arg::new("name").required(true))
        .arg(
            Arg::new("config")
                .long("config")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("lifecycle")
                .long("lifecycle")
                .default_value("/etc/vm-lifecycle.json")
                .value_parser(value_parser!(PathBuf)),
        )
}

pub fn dispatch(args: &ArgMatches) -> Result<u8> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(Failure::usage(
            "Run on the Pi as the lifecycle controller user (root)",
        ));
    }
    unsafe { libc::umask(0o077) };
    let name = args.get_one::<String>("name").unwrap();
    let host = Host {
        config: args.get_one::<PathBuf>("lifecycle").unwrap().clone(),
        ..Host::default()
    };
    web::check(&host, name)?;
    let path = args.get_one::<PathBuf>("config").unwrap();
    let mut errors = Vec::new();
    let config = load_config(path, name, &mut errors)
        .filter(|_| errors.is_empty())
        .ok_or_else(|| Failure::failed(errors.join("\n")))?;
    let endpoint = config["origin"].as_str().unwrap();
    let (_, port) = origin(endpoint).unwrap();
    let address = config["listen"].as_str().unwrap();
    let cert = regular(Path::new(config["certificate"].as_str().unwrap()))?;
    let key = regular(Path::new(config["key"].as_str().unwrap()))?;
    let tls = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(tls(cert, key)?));
    let store = host.gateway.join("users.yaml");
    let auth = match (
        store_exists(&store),
        config.get("password_file").and_then(Value::as_str),
    ) {
        (Ok(false), Some(password_file)) => {
            let file = platform::open_owned(Path::new(password_file), 0o077, false)?;
            let bytes = platform::read_bounded(file, 64 << 10)?;
            let password = std::str::from_utf8(&bytes)
                .ok()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| Failure::failed("Configure a non-empty per-VM password"))?;
            let key = hmac::Key::new(hmac::HMAC_SHA256, &[0; 32]);
            let header = format!("Basic {}", STANDARD.encode(format!("{name}:{password}")));
            Auth::Legacy {
                tag: hmac::sign(&key, header.as_bytes()),
                key,
                store,
            }
        }
        (Ok(_), _) => Auth::Accounts(
            Identity::open(&store, &host.gateway.join("session.key"), endpoint, name).map_err(
                |error| {
                    Failure::failed(format!("Gateway identity unavailable ({})", error.outcome))
                },
            )?,
        ),
        (Err(error), _) => {
            return Err(Failure::failed(format!(
                "Gateway identity unavailable ({})",
                error.outcome
            )));
        }
    };
    let terminal_user = config
        .get("terminal_user")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let approval_user = approval_user(&config).map(str::to_owned);
    if (terminal_user.is_some() || approval_user.is_some()) && !matches!(auth, Auth::Accounts(_)) {
        return Err(Failure::refused(
            "Terminal and tool approval grants require Gateway accounts",
        ));
    }
    let directory = tempfile::Builder::new()
        .prefix("harness-")
        .tempdir_in("/run")?;
    let socket = directory.path().join("guest.sock");
    let listener = TcpListener::bind((address, port))?;
    let app = Arc::new(Gateway {
        name: name.to_owned(),
        host,
        origin: endpoint.to_owned(),
        auth,
        terminal_user,
        approval_user,
        config_path: path.clone(),
        socket,
        upstream: tokio::sync::Mutex::new(UpstreamCache::default()),
        event_clients: Mutex::new(HashMap::new()),
        startup: Mutex::new(None),
        startup_done: Notify::new(),
        trial_files: crate::lifecycle::warm::enabled(name).then(Default::default),
        login_slots: Arc::new(tokio::sync::Semaphore::new(2)),
        upload_slots: tokio::sync::Semaphore::new(2),
        invalid_audit: Mutex::new(HashMap::new()),
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let unix = UnixListener::bind(&app.socket)?;
        let router = Router::new().fallback(handle).with_state(app.clone());
        let shutdown = axum_server::Handle::new();
        let mut server = axum_server::from_tcp_rustls(listener, tls).handle(shutdown.clone());
        // A partial request line can otherwise hold the entire shutdown window.
        // This timer ends at the headers, before upload or guest processing.
        server
            .http_builder()
            .http1()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(Duration::from_secs(10));
        let serve = server.serve(router.into_make_service_with_connect_info::<SocketAddr>());
        let relay = relay(&app, unix);
        tokio::pin!(serve, relay);
        platform::service_ready()?;
        tokio::select! {
            result = &mut serve => result?,
            result = &mut relay => result?,
            result = platform::shutdown_signal() => {
                result?;
                let started = Instant::now();
                let connections = shutdown.connection_count();
                shutdown.graceful_shutdown(Some(Duration::from_secs(60)));
                tokio::select! {
                    result = serve => result?,
                    result = relay => result?,
                }
                if started.elapsed() >= Duration::from_secs(1) {
                    eprintln!("Gateway shutdown: elapsed_ms={} connections_at_signal={} remaining={}",
                        started.elapsed().as_millis(), connections, shutdown.connection_count());
                }
            }
        }
        Ok(0)
    })
}

enum Auth {
    Accounts(Identity),
    Legacy {
        key: hmac::Key,
        tag: hmac::Tag,
        store: PathBuf,
    },
}

mod trial;

// Keep the original HTML intact until the trial has verified its digest.
fn add_workspace_controls(page: &mut Vec<u8>, name: &str) {
    if crate::inspect::vm_name(name)
        && let Some(head) = memchr::memmem::find(page, b"</head>")
    {
        let admin = name == super::portal::ADMIN_VM && crate::admin::web_operator().is_some();
        let script = format!(
            r#"<script data-vm="{name}" data-admin="{admin}">{}</script>"#,
            include_str!("server/wake.js")
        );
        page.splice(head..head, script.bytes());
    }
}

struct Gateway {
    name: String,
    host: Host,
    origin: String,
    auth: Auth,
    terminal_user: Option<String>,
    approval_user: Option<String>,
    config_path: PathBuf,
    socket: PathBuf,
    upstream: tokio::sync::Mutex<UpstreamCache>,
    event_clients: Mutex<HashMap<String, Weak<EventClient>>>,
    startup: Mutex<Option<Startup>>,
    startup_done: Notify,
    trial_files: Option<Mutex<trial::Cache>>,
    login_slots: Arc<tokio::sync::Semaphore>,
    upload_slots: tokio::sync::Semaphore,
    invalid_audit: Mutex<HashMap<(std::net::IpAddr, Option<String>), Instant>>,
}

// A pooled connection owns an SSH tunnel to one particular VM process.
// Keep the credentials and the pool together, including during a refresh.
struct Upstream {
    process: Value,
    generation: String,
    cookie: String,
    client: reqwest::Client,
    ready: Option<Arc<crate::lifecycle::warm::Prepared>>,
}

impl Upstream {
    fn matches(&self, process: &Value, generation: &str) -> bool {
        &self.process == process && self.generation == generation
    }

    async fn send(
        &self,
        request: &Authorized,
        target: &str,
        body: Option<(&'static str, Bytes)>,
    ) -> WebResult<Response> {
        if target == "/api/session/list"
            && request.client.method == Method::POST
            && let Some((_, data)) = &body
            && let Some(socket) = self
                .ready
                .as_ref()
                .and_then(|p| p.take(&request.principal, false))
        {
            eprintln!("bench14 prepared list");
            return prepared_list(socket, &self.cookie, data.clone()).await;
        }
        let mut call = self
            .client
            .request(request.client.method.clone(), format!("{UPSTREAM}{target}"))
            .header(header::COOKIE, &self.cookie)
            .header(header::ORIGIN, UPSTREAM);
        let response_limit = if target.strip_prefix("/api/") == Some(OFFICE_RENDER) {
            call = call.timeout(OFFICE_RENDER_TIMEOUT);
            OFFICE_RENDER_MAX_RESPONSE
        } else {
            MAX_RESPONSE
        };
        if let Some((content_type, body)) = body {
            call = call.header(header::CONTENT_TYPE, content_type).body(body);
        }
        let reply = call.send().await.map_err(|_| Error::Backend)?;
        let status = reply.status();
        if status.is_redirection() || status == StatusCode::UNAUTHORIZED {
            return Err(Error::Backend);
        }
        let content = reply
            .headers()
            .get(header::CONTENT_TYPE)
            .cloned()
            .unwrap_or(HeaderValue::from_static(OCTET_STREAM));
        let mut stream = reply;
        let mut output = Vec::new();
        while let Some(chunk) = stream.chunk().await.map_err(|_| Error::Backend)? {
            if response_limit - output.len() < chunk.len() {
                return Err(Error::Backend);
            }
            output.extend_from_slice(&chunk);
        }
        Ok(response(status, content, output))
    }
}

#[derive(Default)]
struct UpstreamCache {
    entry: Option<Arc<Upstream>>,
}

impl UpstreamCache {
    fn refresh(
        &mut self,
        socket: &Path,
        process: Value,
        generation: &str,
        cookie: String,
    ) -> WebResult<Arc<Upstream>> {
        self.publish(socket, process, generation, cookie, None)
    }

    fn publish(
        &mut self,
        socket: &Path,
        process: Value,
        generation: &str,
        cookie: String,
        ready: Option<Arc<crate::lifecycle::warm::Prepared>>,
    ) -> WebResult<Arc<Upstream>> {
        let client = match &self.entry {
            Some(current) if ready.is_none() && current.matches(&process, generation) => {
                current.client.clone()
            }
            _ => reqwest::Client::builder()
                .unix_socket(socket)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()
                .map_err(|_| Error::Backend)?,
        };
        let entry = Arc::new(Upstream {
            process,
            generation: generation.to_owned(),
            cookie,
            client,
            ready,
        });
        self.entry = Some(entry.clone());
        if let Some(prepared) = &entry.ready {
            prepared.expire_unused();
        }
        Ok(entry)
    }

    fn invalidate(&mut self, failed: &Arc<Upstream>) {
        // The request may have finished after another wake or cookie refresh.
        if self
            .entry
            .as_ref()
            .is_some_and(|entry| Arc::ptr_eq(entry, failed))
        {
            self.entry = None;
        }
    }
}

enum Startup {
    Starting(Mode, Instant, Option<ResumePages>),
    Failed(bool),
}

struct ResumePages {
    binding: trial::Binding,
    issued: u8,
}

#[derive(Clone, Copy)]
enum Mode {
    Connect,
    Resume,
    Cold,
}

struct Client {
    credential: String,
    remote: std::net::IpAddr,
    method: Method,
}

struct Authorized {
    client: Client,
    principal: String,
    generation: String,
}

struct EventClient {
    process: Value,
    authorized: Arc<Authorized>,
    pending: Mutex<HashMap<String, Arc<AsyncMutex<PendingEvent>>>>,
}

#[derive(Clone, Copy)]
enum PendingEvent {
    Question,
    Approval,
}

enum Error {
    Http(StatusCode, &'static str),
    Denied(Denied),
    Sleeping,
    Busy,
    Backend,
}

type WebResult<T> = std::result::Result<T, Error>;

impl From<Denied> for Error {
    fn from(error: Denied) -> Self {
        Self::Denied(error)
    }
}

impl Gateway {
    fn claim_event(
        &self,
        authorized: &Authorized,
        client_id: &str,
        event_id: &str,
        outcome: &Value,
    ) -> Option<(Arc<EventClient>, OwnedMutexGuard<PendingEvent>)> {
        let client = self
            .event_clients
            .lock()
            .unwrap()
            .get(client_id)?
            .upgrade()?;
        if client.authorized.client.credential != authorized.client.credential
            || client.authorized.generation != authorized.generation
        {
            return None;
        }
        // Reserve only this answer, through the guest's acknowledgement.
        // Reject a concurrent answer instead of queuing it for a later replay.
        let event = client
            .pending
            .lock()
            .unwrap()
            .get(event_id)?
            .clone()
            .try_lock_owned()
            .ok()?;
        if matches!(*event, PendingEvent::Approval)
            && !(outcome["kind"] == "result"
                && matches!(outcome["value"].as_str(), Some("allowed-once" | "rejected"))
                && self.approval_allowed(&authorized.principal))
        {
            return None;
        }
        Some((client, event))
    }

    fn terminal_allowed(&self, user: &str) -> bool {
        // Account revocation can remove the grant while this Gateway is running.
        self.terminal_user.as_deref() == Some(user)
            && regular(&self.config_path)
                .and_then(super::read_config)
                .is_ok_and(|config| {
                    config.get("terminal_user").and_then(Value::as_str) == Some(user)
                })
    }

    fn approval_allowed(&self, user: &str) -> bool {
        self.approval_user.as_deref() == Some(user)
            && regular(&self.config_path)
                .and_then(super::read_config)
                .is_ok_and(|config| approval_user(&config) == Some(user))
    }

    fn authenticate(&self, client: &Client) -> std::result::Result<String, Denied> {
        match &self.auth {
            Auth::Accounts(identity) => identity.require(&client.credential),
            Auth::Legacy { key, tag, store } => {
                if store_exists(store)? {
                    return Err(Denied::new("identity_required", None));
                }
                hmac::verify(key, client.credential.as_bytes(), tag.as_ref())
                    .map_err(|_| Denied::new("invalid_credentials", None))?;
                Ok(self.name.clone())
            }
        }
    }

    fn validate(&self, request: &Authorized) -> WebResult<()> {
        self.authenticate(&request.client)?;
        if web::assignment(&self.host, &self.name).ok().as_deref() != Some(&request.generation) {
            return Err(Error::Backend);
        }
        Ok(())
    }

    fn audit(&self, client: &Client, outcome: &str, principal: Option<&str>) {
        if matches!(outcome, "invalid_session" | "session_expired") {
            let mut recent = self.invalid_audit.lock().unwrap();
            let now = Instant::now();
            recent.retain(|_, time| now.duration_since(*time) < Duration::from_secs(60));
            let key = (client.remote, principal.map(str::to_owned));
            if recent.contains_key(&key) || recent.len() >= 4096 {
                return;
            }
            recent.insert(key, now);
        }
        let (event, status, reason) = match outcome {
            "signed_in" => ("auth.signed_in", "ok", None),
            "signed_out" => ("auth.signed_out", "ok", None),
            "legacy_access" => ("auth.signed_in", "ok", Some("legacy_basic")),
            "invalid_credentials" => ("auth.refused", "refused", Some("bad_password")),
            "access_denied" => ("auth.refused", "refused", Some("wrong_vm")),
            "access_revoked" => ("auth.refused", "refused", Some("revoked")),
            "invalid_session" | "session_expired" => {
                ("auth.invalid_session", "refused", Some(outcome))
            }
            "restricted_stream" => (
                "gateway.restricted_stream",
                "refused",
                Some("restricted_profile"),
            ),
            "invalid_stream_message" | "invalid_stream_payload" => {
                ("gateway.restricted_stream", "refused", Some(outcome))
            }
            "store_unavailable" | "key_unavailable" | "login_busy" | "identity_required" => {
                ("auth.refused", "failed", Some(outcome))
            }
            "http_401" | "http_403" => ("access.denied", "refused", Some(outcome)),
            _ => return,
        };
        let detail = if event == "auth.invalid_session" {
            json!({"method":client.method.as_str()})
        } else {
            json!({})
        };
        eprintln!(
            "INFO:harness-gateway.audit:{}",
            json!({
                "schema":1,"timestamp":crate::audit::now_seconds(),"event":event,"actor":principal,
                "environment":self.name,"source":client.remote,"outcome":status,"reason":reason,"detail":detail,
            })
        );
    }

    fn running_state(&self, request: &Authorized) -> WebResult<Value> {
        self.validate(request)?;
        let vm = web::state(&self.host, &self.name).map_err(|_| Error::Backend)?;
        if vm["phase"] != "running" {
            return Err(Error::Sleeping);
        }
        Ok(vm)
    }

    async fn admission(&self, wait: bool) -> WebResult<File> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(lock) =
                web::try_admission(&self.host, &self.name).map_err(|_| Error::Backend)?
            {
                return Ok(lock);
            }
            if !wait || Instant::now() >= deadline {
                return Err(Error::Busy);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn running(&self, request: &Authorized, wait: bool) -> WebResult<(File, Arc<Upstream>)> {
        let gate = self.admission(wait).await?;
        let mut cache = self.upstream.lock().await;
        let vm = self.running_state(request)?;
        let Some(entry) = cache.entry.as_ref() else {
            return Err(Error::Sleeping);
        };
        let entry = if entry.matches(&vm["process"], &request.generation) {
            entry.clone()
        } else {
            if !wait {
                return Err(Error::Busy);
            }
            let host = self.host.clone();
            let name = self.name.clone();
            let cookie = tokio::task::spawn_blocking(move || web::cookie(&host, &name))
                .await
                .map_err(|_| Error::Backend)?
                .map_err(|_| {
                    Error::Http(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Harness is starting. Try again shortly.",
                    )
                })?;
            let current = self.running_state(request)?;
            if current["process"] != vm["process"] {
                return Err(Error::Backend);
            }
            cache.refresh(
                &self.socket,
                vm["process"].clone(),
                &request.generation,
                cookie,
            )?
        };
        drop(cache);
        self.validate(request)?;
        Ok((gate, entry))
    }

    async fn proxy_running(
        &self,
        request: &Authorized,
        target: &str,
        body: Option<(&'static str, Bytes)>,
    ) -> WebResult<Response> {
        let document = target == "/";
        let (_gate, upstream) = self.running(request, !document).await?;
        let reply = upstream.send(request, target, body).await;
        if document && reply.is_err() {
            self.upstream.lock().await.invalidate(&upstream);
        }
        let reply = reply?;
        self.validate(request)?;
        if request.client.method == Method::GET
            && reply.status() == StatusCode::OK
            && (document
                || self.trial_files.is_some()
                    && (target.starts_with("/assets/") || target.starts_with("/plugins/")))
        {
            let (mut parts, body) = reply.into_parts();
            let original = to_bytes(body, MAX_RESPONSE)
                .await
                .map_err(|_| Error::Backend)?;
            let mime = parts
                .headers
                .get(header::CONTENT_TYPE)
                .ok_or(Error::Backend)?
                .clone();
            if let Some(files) = &self.trial_files
                && trial::record(
                    files,
                    request,
                    &upstream.process,
                    target,
                    &original,
                    mime,
                    &self.name,
                )
            {
                parts
                    .headers
                    .insert("x-bench-verified", HeaderValue::from_static("1"));
            }
            if document && require_type(&parts.headers, "text/html").is_ok() {
                let mut page = original.to_vec();
                add_workspace_controls(&mut page, &self.name);
                return Ok(Response::from_parts(parts, Body::from(page)));
            }
            return Ok(Response::from_parts(parts, Body::from(original)));
        }
        Ok(reply)
    }

    fn trial_response(&self, user: &Authorized, path: &str) -> WebResult<Option<Response>> {
        let Some(files) = &self.trial_files else {
            return Ok(None);
        };
        self.validate(user)?;
        let state = web::state(&self.host, &self.name).map_err(|_| Error::Backend)?;
        if !matches!(
            state["phase"].as_str(),
            Some("saved" | "resuming" | "running")
        ) {
            return Ok(None);
        }
        let process = &state["process"];
        if path == "/" {
            // Only join an in-place wake of this user's saved process. Assets
            // already issued to a page remain available after wake completes.
            let mut startup = self.startup.lock().unwrap();
            let Some(Startup::Starting(Mode::Resume, _, Some(pages))) = startup.as_mut() else {
                return Ok(None);
            };
            if !pages.binding.matches(user, process) {
                return Ok(None);
            }
            let page = files.lock().unwrap().page(user, process);
            if page.is_some() {
                pages.issued = pages.issued.saturating_add(1);
            }
            return Ok(page);
        }
        Ok(files.lock().unwrap().asset(user, process, path))
    }

    async fn trial_wait(&self, auth: &Authorized, bootstrap: bool) -> WebResult<()> {
        let signal = {
            let startup = self.startup.lock().unwrap();
            matches!(*startup, Some(Startup::Starting(Mode::Resume, ..)))
                .then(|| self.startup_done.notified())
        };
        if let Some(done) = signal {
            // Only initial reads may wait for the full guest readiness budget.
            // 120s readiness window + last 25s check + launch margin. The
            // embedded client allows another 10s for the initial list response.
            let seconds = if bootstrap { 155 } else { 10 };
            tokio::time::timeout(Duration::from_secs(seconds), done)
                .await
                .map_err(|_| Error::Busy)?;
        }
        self.validate(auth)?;
        if matches!(*self.startup.lock().unwrap(), Some(Startup::Failed(_))) {
            return Err(Error::Backend);
        }
        Ok(())
    }

    // This read must also work during a long snapshot under exclusive admission.
    // Only an explicit workspace GET may initiate a wake from the open tab.
    fn power(&self) -> WebResult<Response> {
        let vm = web::state(&self.host, &self.name).map_err(|_| Error::Backend)?;
        let startup = self.startup.lock().unwrap();
        let state = match (vm["phase"].as_str(), startup.as_ref()) {
            (_, Some(Startup::Starting(..))) | (Some("starting" | "restoring" | "resuming"), _) => {
                "waking"
            }
            (Some("saving" | "saved"), _) => "saving",
            (Some("suspended"), Some(Startup::Failed(true))) => "limit",
            (Some("suspended"), Some(Startup::Failed(false))) => "failed",
            (Some("suspended"), _) => "suspended",
            (Some("running"), _) => "running",
            _ => "unavailable",
        };
        Ok(text(StatusCode::OK, state))
    }

    async fn page(
        self: &Arc<Self>,
        request: Arc<Authorized>,
        retry: bool,
        accepts_trial: bool,
    ) -> WebResult<Response> {
        // The first GET shows progress immediately. Hold the browser's next GET
        // through a short resume instead of rounding readiness up to a refresh.
        // Subscribe under the same lock used to publish the wake outcome.
        let resumed = {
            let startup = self.startup.lock().unwrap();
            matches!(*startup, Some(Startup::Starting(Mode::Resume, ..)))
                .then(|| self.startup_done.notified())
        };
        let waited = resumed.is_some();
        if let Some(done) = resumed {
            // An overlapping tab can load the same UI while live reads still
            // wait for guest readiness. Cache misses keep the usual wait.
            if accepts_trial && let Some(page) = self.trial_response(&request, "/")? {
                return Ok(page);
            }
            let _ = tokio::time::timeout(Duration::from_secs(4), done).await;
            self.validate(&request)?;
        }
        {
            let mut startup = self.startup.lock().unwrap();
            match *startup {
                Some(Startup::Starting(mode, started, _)) => {
                    return Ok(starting_page(mode, started.elapsed()));
                }
                Some(Startup::Failed(limit)) if !retry || waited => {
                    let message = if limit {
                        "Достигнут лимит работающих VM. Останови или усыпи одну и повтори."
                    } else {
                        "VM startup failed"
                    };
                    return Ok(html(
                        StatusCode::SERVICE_UNAVAILABLE,
                        format!(
                            "<!doctype html><title>Harness unavailable</title><h1>{message}</h1><a href=\"/?retry=1\">Retry</a>"
                        ),
                    ));
                }
                _ => *startup = None,
            }
        }
        match self.proxy_running(&request, "/", None).await {
            Ok(reply) => return Ok(reply),
            Err(Error::Sleeping | Error::Busy) => (),
            Err(Error::Backend) => {
                return Err(Error::Http(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Harness connection failed. Reload to retry.",
                ));
            }
            Err(error) => return Err(error),
        }
        let mut startup = self.startup.lock().unwrap();
        if let Some(Startup::Starting(mode, started, _)) = *startup {
            return Ok(starting_page(mode, started.elapsed()));
        }
        let phase = web::state(&self.host, &self.name).map_err(|_| Error::Backend)?;
        let mode = match phase["phase"].as_str() {
            Some("running") => Mode::Connect,
            Some("suspended" | "restoring" | "saving" | "saved" | "resuming") => Mode::Resume,
            _ => Mode::Cold,
        };
        let pages = (accepts_trial && phase["phase"] == "saved" && !phase["process"].is_null())
            .then(|| ResumePages {
                binding: trial::Binding::new(&request, &phase["process"]),
                issued: 0,
            });
        *startup = Some(Startup::Starting(mode, Instant::now(), pages));
        let gateway = self.clone();
        tokio::task::spawn_blocking(move || {
            let started = Instant::now();
            let result = web::wake(
                &gateway.host,
                &gateway.name,
                &request.generation,
                &request.principal,
                || {
                    gateway
                        .authenticate(&request.client)
                        .map(|_| ())
                        .map_err(|_| Failure::refused("Gateway access changed"))
                },
                || gateway.upstream.blocking_lock().entry = None,
            );
            if gateway.trial_files.is_some() {
                eprintln!(
                    "bench14 wake_ms={} ok={}",
                    started.elapsed().as_millis(),
                    result.is_ok()
                );
            }
            // The wake still holds admission. Only a second issued page can
            // request one extra pair, and only on the already verified mux.
            if let Ok((_, process, _, Some(prepared))) = &result {
                let second = matches!(gateway.startup.lock().unwrap().as_ref(),
                    Some(Startup::Starting(Mode::Resume, _, Some(pages)))
                        if pages.issued >= 2 && pages.binding.matches(&request, process));
                if second
                    && prepared
                        .add_second_pair(&gateway.host, &gateway.name)
                        .is_err()
                {
                    eprintln!("bench14 second pair unavailable");
                }
            }
            let outcome = match result {
                Ok((_gate, process, cookie, ready)) => gateway
                    .upstream
                    .blocking_lock()
                    .publish(&gateway.socket, process, &request.generation, cookie, ready)
                    .err()
                    .map(|_| Startup::Failed(false)),
                Err(error) => match gateway.authenticate(&request.client) {
                    Err(denial) => {
                        gateway.audit(&request.client, denial.outcome, denial.principal.as_deref());
                        None
                    }
                    Ok(_) => Some(Startup::Failed(web::at_capacity(&error))),
                },
            };
            let mut startup = gateway.startup.lock().unwrap();
            *startup = outcome;
            gateway.startup_done.notify_waiters();
        });
        Ok(starting_page(mode, Duration::ZERO))
    }
}

async fn relay(gateway: &Arc<Gateway>, listener: UnixListener) -> io::Result<()> {
    loop {
        let (socket, _) = listener.accept().await?;
        let socket = socket.into_std()?;
        let gateway = gateway.clone();
        tokio::spawn(async move {
            let _ = web::tunnel(&gateway.host, &gateway.name, socket).await;
        });
    }
}

async fn handle(
    State(gateway): State<Arc<Gateway>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let path = request.uri().path().to_owned();
    let upgrade = request.headers().contains_key(header::UPGRADE);
    let managed = matches!(gateway.auth, Auth::Accounts(_));
    let validators = if path.starts_with(trial::PREFIX) {
        request
            .headers()
            .get_all(header::IF_NONE_MATCH)
            .iter()
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let credential = match &gateway.auth {
        Auth::Accounts(accounts) => cookie(request.headers(), &accounts.cookie_name),
        Auth::Legacy { .. } => field(request.headers(), header::AUTHORIZATION).unwrap_or_default(),
    };
    let client = Client {
        credential: credential.to_owned(),
        remote: remote.ip(),
        method: request.method().clone(),
    };
    let mut principal = None;
    let mut response = match route(&gateway, &client, request, &mut principal).await {
        Ok(response) => response,
        Err(Error::Denied(denial)) => {
            gateway.audit(
                &client,
                denial.outcome,
                denial.principal.as_deref().or(principal.as_deref()),
            );
            if matches!(
                denial.outcome,
                "store_unavailable" | "key_unavailable" | "identity_required" | "login_busy"
            ) {
                text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Gateway identity is temporarily unavailable.",
                )
            } else if !managed {
                let mut reply = text(StatusCode::UNAUTHORIZED, "");
                reply.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"Harness\", charset=\"UTF-8\""),
                );
                reply
            } else if client.method == Method::POST && path == "/login" {
                form(
                    if denial.outcome == "access_denied" {
                        StatusCode::FORBIDDEN
                    } else {
                        StatusCode::UNAUTHORIZED
                    },
                    "Sign-in refused",
                    LOGIN,
                )
            } else if client.method == Method::GET && path == "/" && !upgrade {
                redirect("/login")
            } else {
                text(
                    if denial.outcome == "access_revoked" {
                        StatusCode::FORBIDDEN
                    } else {
                        StatusCode::UNAUTHORIZED
                    },
                    "",
                )
            }
        }
        Err(Error::Http(status, content)) => {
            match status {
                StatusCode::UNAUTHORIZED => {
                    gateway.audit(&client, "http_401", principal.as_deref())
                }
                StatusCode::FORBIDDEN => gateway.audit(&client, "http_403", principal.as_deref()),
                _ => (),
            }
            text(status, content)
        }
        Err(Error::Sleeping) => text(
            StatusCode::SERVICE_UNAVAILABLE,
            "Harness is sleeping. Open the home page to wake it.",
        ),
        Err(Error::Busy | Error::Backend) => text(
            StatusCode::SERVICE_UNAVAILABLE,
            "Harness is temporarily unavailable.",
        ),
    };
    let policy = trial::browser_cache(&mut response, &validators);
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(policy));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

async fn route(
    gateway: &Arc<Gateway>,
    client: &Client,
    request: Request,
    principal: &mut Option<String>,
) -> WebResult<Response> {
    let host = field(request.headers(), header::HOST).or_else(|| {
        request
            .uri()
            .authority()
            .map(|authority| authority.as_str())
    });
    if host != gateway.origin.strip_prefix("https://") {
        return Err(Error::Http(StatusCode::MISDIRECTED_REQUEST, ""));
    }
    let upgrade = request.headers().contains_key(header::UPGRADE);
    let origin = field(request.headers(), header::ORIGIN);
    if (request.headers().contains_key(header::ORIGIN) || client.method == Method::POST || upgrade)
        && origin != Some(gateway.origin.as_str())
    {
        return Err(Error::Http(
            StatusCode::FORBIDDEN,
            "Only same-origin requests are allowed.",
        ));
    }
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or_default().to_owned();
    if let Auth::Accounts(accounts) = &gateway.auth
        && matches!(path.as_str(), "/login" | "/logout")
        && !upgrade
    {
        return account_route(gateway, accounts, client, &path, request).await;
    }
    let user = gateway.authenticate(client)?;
    *principal = Some(user.clone());
    if path == "/_vmnook/admin-identity" {
        let managed = matches!(gateway.auth, Auth::Accounts(_));
        if !admin_identity_route(
            &gateway.name,
            managed,
            client.method.as_str(),
            upgrade,
            &query,
        ) {
            return Err(Error::Http(StatusCode::NOT_FOUND, ""));
        }
        if !admin_identity_operator(crate::admin::web_operator().as_deref(), &user) {
            return Err(Error::Http(StatusCode::FORBIDDEN, ""));
        }
        let body = serde_json::to_vec(&json!({"vm": gateway.name, "operator": user}))
            .map_err(|_| Error::Backend)?;
        return Ok(response(
            StatusCode::OK,
            HeaderValue::from_static(JSON),
            body,
        ));
    }
    let generation = web::assignment(&gateway.host, &gateway.name).map_err(|_| {
        Error::Http(
            StatusCode::SERVICE_UNAVAILABLE,
            "This VM has no available network slot.",
        )
    })?;
    let authorized = Arc::new(Authorized {
        client: Client {
            credential: client.credential.clone(),
            remote: client.remote,
            method: client.method.clone(),
        },
        principal: user,
        generation,
    });
    if path == "/_vmnook/power" && client.method == Method::GET && !upgrade && query.is_empty() {
        return gateway.power();
    }
    let trial = gateway.trial_files.is_some();
    let accepts = trial
        && request
            .headers()
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.split(',').any(|v| v.trim() == "gzip"));
    if trial && path.starts_with(trial::PREFIX) {
        if accepts && client.method == Method::GET && !upgrade {
            let key = request
                .uri()
                .path_and_query()
                .ok_or(Error::Backend)?
                .as_str();
            if let Some(response) = gateway.trial_response(&authorized, key)? {
                return Ok(response);
            }
        }
        return Err(Error::Http(StatusCode::NOT_FOUND, ""));
    }
    if trial && (upgrade || client.method == Method::POST) {
        let bootstrap = (upgrade && path == MUX) || path == "/api/session/list";
        gateway.trial_wait(&authorized, bootstrap).await?;
    }
    if upgrade {
        if path != MUX || client.method != Method::GET || !query.is_empty() {
            return Err(Error::Http(StatusCode::FORBIDDEN, ""));
        }
        let (mut parts, _) = request.into_parts();
        let websocket = WebSocketUpgrade::from_request_parts(&mut parts, &())
            .await
            .map_err(|_| Error::Http(StatusCode::FORBIDDEN, ""))?;
        return observe(gateway.clone(), authorized, websocket).await;
    }
    if path == "/" && client.method == Method::GET {
        if matches!(gateway.auth, Auth::Legacy { .. }) {
            gateway.audit(client, "legacy_access", principal.as_deref());
        }
        let reply = gateway
            .page(
                authorized.clone(),
                query.split('&').any(|p| p == "retry=1"),
                accepts,
            )
            .await?;
        if accepts
            && reply.status() == StatusCode::ACCEPTED
            && let Some(page) = gateway.trial_response(&authorized, "/")?
        {
            return Ok(page);
        }
        // Preserve the auto-refreshing progress document on every cache miss.
        return Ok(reply);
    }
    if matches!(client.method, Method::GET | Method::HEAD) && asset(&path) {
        let target = if path.starts_with("/plugins/") && !query.is_empty() {
            format!("{path}?{query}")
        } else {
            path
        };
        if trial {
            gateway.trial_wait(&authorized, false).await?;
        }
        return gateway.proxy_running(&authorized, &target, None).await;
    }
    if client.method == Method::POST && path == UPLOAD {
        return upload(gateway, &authorized, &query, request).await;
    }
    if client.method == Method::POST
        && let Some(method) = path.strip_prefix("/api/")
    {
        return rpc(
            gateway,
            authorized,
            &path,
            method,
            query.is_empty(),
            request,
        )
        .await;
    }
    Err(Error::Http(StatusCode::FORBIDDEN, RESTRICTED))
}

async fn upload(
    gateway: &Gateway,
    authorized: &Authorized,
    query: &str,
    request: Request,
) -> WebResult<Response> {
    let target = format!("{UPLOAD}?{query}");
    let url = reqwest::Url::parse(&format!("{UPSTREAM}{target}"))
        .map_err(|_| Error::Http(StatusCode::BAD_REQUEST, "Invalid upload URL"))?;
    let (mut session, mut image, mut name) = (false, false, false);
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "sessionId" if !session && !value.is_empty() => session = true,
            "mediaType"
                if !image
                    && matches!(
                        value.as_ref(),
                        "image/png" | "image/jpeg" | "image/webp" | "image/gif"
                    ) =>
            {
                image = true
            }
            "name" if !name => name = true,
            _ => return Err(Error::Http(StatusCode::FORBIDDEN, RESTRICTED)),
        }
    }
    if !session {
        return Err(Error::Http(StatusCode::FORBIDDEN, RESTRICTED));
    }
    require_type(request.headers(), OCTET_STREAM)?;
    let _slot = gateway
        .upload_slots
        .acquire()
        .await
        .map_err(|_| Error::Backend)?;
    gateway.running_state(authorized)?;
    let data = tokio::time::timeout(Duration::from_secs(60), body(request, MAX_UPLOAD))
        .await
        .map_err(|_| Error::Http(StatusCode::REQUEST_TIMEOUT, "Upload timed out"))??;
    gateway
        .proxy_running(authorized, &target, Some((OCTET_STREAM, data)))
        .await
}

async fn account_route(
    gateway: &Arc<Gateway>,
    accounts: &Identity,
    client: &Client,
    path: &str,
    request: Request,
) -> WebResult<Response> {
    if client.method == Method::GET {
        return Ok(if path == "/login" {
            form(StatusCode::OK, "Sign in to Harness", LOGIN)
        } else {
            form(StatusCode::OK, "Sign out of Harness", LOGOUT)
        });
    }
    if client.method != Method::POST {
        let mut reply = text(StatusCode::METHOD_NOT_ALLOWED, "");
        reply
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET,POST"));
        return Ok(reply);
    }
    let (value, age, location) = if path == "/logout" {
        let principal = accounts.logout(&client.credential);
        gateway.audit(client, "signed_out", principal.as_deref());
        (String::new(), 0, "/login")
    } else {
        require_type(request.headers(), "application/x-www-form-urlencoded")?;
        let body = body(request, MAX_REQUEST).await?;
        let mut pairs = reqwest::Url::parse("http://localhost").unwrap();
        pairs.set_query(std::str::from_utf8(&body).ok());
        let fields = pairs.query_pairs().collect::<Vec<_>>();
        let find = |name| {
            fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.to_string())
        };
        let (Some(user), Some(password)) = (find("username"), find("password")) else {
            return Err(Error::Http(StatusCode::BAD_REQUEST, ""));
        };
        if fields.len() != 2 {
            return Err(Error::Http(StatusCode::BAD_REQUEST, ""));
        }
        let slot = gateway
            .login_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Denied::new("login_busy", None))?;
        let app = gateway.clone();
        let principal = user.clone();
        let token = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let Auth::Accounts(identity) = &app.auth else {
                unreachable!()
            };
            identity.login(&user, &password)
        })
        .await
        .map_err(|_| Error::Backend)??;
        gateway.audit(client, "signed_in", Some(&principal));
        (token, TTL_SECONDS, "/")
    };
    let mut response = redirect(location);
    let cookie = format!(
        "{}={value}; HttpOnly; Max-Age={age}; Path=/; SameSite=Strict; Secure",
        accounts.cookie_name
    );
    response
        .headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    Ok(response)
}

async fn rpc(
    gateway: &Arc<Gateway>,
    authorized: Arc<Authorized>,
    path: &str,
    method: &str,
    no_query: bool,
    request: Request,
) -> WebResult<Response> {
    let terminal_read = TERMINAL_USER_READ.contains(&method);
    let terminal_mutation = access::WEB_TERMINAL_RPC_METHODS.contains(&method);
    let terminal_allowed =
        (terminal_read || terminal_mutation) && gateway.terminal_allowed(&authorized.principal);
    let read = READ.contains(&method) || (terminal_allowed && terminal_read);
    let terminal_rpc = terminal_allowed && terminal_mutation;
    let event_result = method == EVENT_RESULT;
    let account_commands = matches!(gateway.auth, Auth::Accounts(_));
    let execute_command = account_commands && method == "commands/execute";
    let restricted = || {
        Error::Http(
            StatusCode::FORBIDDEN,
            "This RPC is disabled in the restricted Harness profile.",
        )
    };
    if !no_query
        || !(read
            || terminal_rpc
            || event_result
            || execute_command
            || access::WEB_RPC_METHODS.contains(&method))
    {
        return Err(restricted());
    }
    require_type(request.headers(), JSON)?;
    let body = body(request, MAX_REQUEST).await?;
    let envelope: Value = serde_json::from_slice(&body)
        .map_err(|_| Error::Http(StatusCode::BAD_REQUEST, "Expected a Harness RPC envelope."))?;
    if envelope["type"] != "client-request"
        || envelope["method"] != method
        || !envelope["rpcId"].is_string()
    {
        return Err(Error::Http(
            StatusCode::BAD_REQUEST,
            "Expected a Harness RPC envelope matching the route.",
        ));
    }
    if event_result {
        let args = &envelope["payload"]["args"];
        let client_id = args["clientId"].as_str().ok_or_else(restricted)?;
        let event_id = args["eventId"].as_str().ok_or_else(restricted)?;
        // Admission can wait. Check the live stream, grant and process after it.
        let (_gate, upstream) = gateway.running(&authorized, true).await?;
        let (client, event) = gateway
            .claim_event(&authorized, client_id, event_id, &args["outcome"])
            .filter(|(client, _)| client.process == upstream.process)
            .ok_or_else(restricted)?;
        let reply = upstream.send(&authorized, path, Some((JSON, body))).await?;
        gateway.validate(&authorized)?;
        if !reply.status().is_success() {
            return Ok(reply);
        }
        let (parts, output) = reply.into_parts();
        let output = to_bytes(output, MAX_RESPONSE)
            .await
            .map_err(|_| Error::Backend)?;
        if let Ok(ack) = serde_json::from_slice::<Value>(&output)
            && ack["type"] == "server-response"
            && ack["rpcId"] == envelope["rpcId"]
            && ack["result"]["ok"] == true
        {
            let mut pending = client.pending.lock().unwrap();
            if pending
                .get(event_id)
                .is_some_and(|current| Arc::ptr_eq(current, OwnedMutexGuard::mutex(&event)))
            {
                pending.remove(event_id);
            }
        }
        return Ok(Response::from_parts(parts, Body::from(output)));
    }
    if execute_command {
        return force_suspend_command(gateway, authorized, &envelope).await;
    }
    if read {
        let reply = gateway
            .proxy_running(&authorized, path, Some((JSON, body)))
            .await?;
        if account_commands && method == "commands/list" && reply.status().is_success() {
            return add_suspend_command(reply, &envelope["rpcId"]).await;
        }
        return Ok(reply);
    }
    if !terminal_rpc && !access::approved(method, &envelope, true) {
        return Err(Error::Http(
            StatusCode::FORBIDDEN,
            "Only the Preview Notice can be changed in settings.",
        ));
    }
    let app = gateway.clone();
    let admitted = authorized.clone();
    let result = tokio::task::spawn_blocking(move || {
        web::submit(
            &app.host,
            &app.name,
            &admitted.generation,
            &body,
            &envelope,
            terminal_rpc,
            || {
                app.authenticate(&admitted.client)
                    .map(|_| ())
                    .map_err(|_| Failure::refused("Gateway access changed"))
            },
        )
    })
    .await
    .map_err(|_| Error::Backend)?;
    gateway.authenticate(&authorized.client)?;
    let body = result.map_err(|error| match error {
        web::SubmissionError::Blocked => Error::Http(
            StatusCode::CONFLICT,
            "An earlier request has an uncertain outcome. Check the session before acknowledging it.",
        ),
        web::SubmissionError::NotSent => Error::Http(
            StatusCode::SERVICE_UNAVAILABLE,
            "Harness is not ready. The request was not sent.",
        ),
        web::SubmissionError::Rejected(_) => Error::Http(
            StatusCode::BAD_GATEWAY,
            "The managed guest rejected the request. Check that the guest helper supports this operation.",
        ),
        web::SubmissionError::Failed(error) if web::at_capacity(&error) => Error::Http(
            StatusCode::SERVICE_UNAVAILABLE,
            "Running VM limit reached. The request was not sent. Try again when a slot is free.",
        ),
        web::SubmissionError::Failed(_) => Error::Http(
            StatusCode::BAD_GATEWAY,
            "Harness could not confirm the request. Check the session before retrying.",
        ),
    })?;
    Ok(response(
        StatusCode::OK,
        HeaderValue::from_static(JSON),
        body,
    ))
}

async fn add_suspend_command(reply: Response, rpc_id: &Value) -> WebResult<Response> {
    let (parts, original) = reply.into_parts();
    let original = to_bytes(original, MAX_RESPONSE)
        .await
        .map_err(|_| Error::Backend)?;
    let mut body = original.clone();
    if let Ok(mut envelope) = serde_json::from_slice::<Value>(&original)
        && envelope["type"] == "server-response"
        && envelope["rpcId"] == *rpc_id
        && envelope["result"]["ok"] == true
        && let Some(commands) = envelope["result"]["value"].as_array_mut()
    {
        commands.retain(|entry| entry["name"] != SUSPEND_COMMAND);
        let index = commands.partition_point(|entry| {
            entry["name"]
                .as_str()
                .is_some_and(|name| name < SUSPEND_COMMAND)
        });
        commands.insert(
            index,
            json!({
                "name": SUSPEND_COMMAND,
                "description": "Suspend this VM. Active work may be interrupted.",
                "input": {"hint": "Type confirm to suspend this VM"},
            }),
        );
        body = envelope.to_string().into();
    }
    Ok(Response::from_parts(parts, Body::from(body)))
}

async fn force_suspend_command(
    gateway: &Arc<Gateway>,
    authorized: Arc<Authorized>,
    envelope: &Value,
) -> WebResult<Response> {
    let args = &envelope["payload"]["args"];
    let Some(line) = args["line"].as_str() else {
        return Err(Error::Http(StatusCode::FORBIDDEN, RESTRICTED));
    };
    let mut words = line.split_ascii_whitespace();
    if words.next().and_then(|word| word.strip_prefix('/')) != Some(SUSPEND_COMMAND)
        || !args.as_object().is_some_and(|fields| fields.len() == 3)
        || args["agentId"].as_str().is_none_or(str::is_empty)
        || !args["submittedAttachments"]
            .as_array()
            .is_some_and(Vec::is_empty)
    {
        return Err(Error::Http(StatusCode::FORBIDDEN, RESTRICTED));
    }
    let fail = |code: &str, message: &str| json!({"ok":false,"error":{"code":code,"message":message,"details":{}}});
    let result = if words.next() != Some("confirm") || words.next().is_some() {
        fail(
            "vmnook/confirmation-required",
            "Type /force-suspend confirm to suspend this VM. Active work may be interrupted.",
        )
    } else {
        let app = gateway.clone();
        let admitted = authorized.clone();
        let suspended = tokio::task::spawn_blocking(move || {
            web::force_suspend(
                &app.host,
                &app.name,
                &admitted.generation,
                &admitted.principal,
                || {
                    app.authenticate(&admitted.client)
                        .map(|_| ())
                        .map_err(|_| Failure::refused("Gateway access changed"))
                },
            )
        })
        .await
        .map_err(|_| Error::Backend)?;
        gateway.authenticate(&authorized.client)?;
        match suspended {
            Ok(true) => {
                json!({"ok":true,"value":{"commandId":envelope["rpcId"],"result":{"kind":"success","text":"VM suspended. Reopen the workspace to resume."}}})
            }
            Ok(false) => fail(
                "vmnook/suspend-refused",
                "VM cannot be suspended in its current state. It may have queued work or an unresolved request.",
            ),
            Err(error) if error.is_refused() => fail(
                "vmnook/suspend-refused",
                "VMNook refused the suspend. Check the VM status with the host operator.",
            ),
            Err(_) => fail(
                "vmnook/suspend-failed",
                "VMNook could not complete the suspend. Check the VM status with the host operator.",
            ),
        }
    };
    Ok(response(
        StatusCode::OK,
        HeaderValue::from_static(JSON),
        json!({"type":"server-response","rpcId":envelope["rpcId"],"result":result}).to_string(),
    ))
}

async fn observe(
    gateway: Arc<Gateway>,
    authorized: Arc<Authorized>,
    ws: WebSocketUpgrade,
) -> WebResult<Response> {
    let (_gate, upstream) = gateway.running(&authorized, true).await?;
    let process = upstream.process.clone();
    let mut request = "ws://127.0.0.1:8765/api/remote.mux"
        .into_client_request()
        .map_err(|_| Error::Backend)?;
    let headers = request.headers_mut();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&upstream.cookie).map_err(|_| Error::Backend)?,
    );
    headers.insert(header::ORIGIN, HeaderValue::from_static(UPSTREAM));
    let stream = if let Some(socket) = upstream
        .ready
        .as_ref()
        .and_then(|p| p.take(&authorized.principal, true))
    {
        eprintln!("bench14 prepared websocket");
        UnixStream::from_std(socket).map_err(|_| Error::Backend)?
    } else {
        UnixStream::connect(&gateway.socket)
            .await
            .map_err(|_| Error::Backend)?
    };
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_RESPONSE))
        .max_frame_size(Some(MAX_RESPONSE));
    let (upstream, _) = tokio::time::timeout(
        Duration::from_secs(10),
        tokio_tungstenite::client_async_with_config(request, stream, Some(config)),
    )
    .await
    .map_err(|_| Error::Backend)?
    .map_err(|_| Error::Backend)?;
    gateway.validate(&authorized)?;
    Ok(ws
        .max_message_size(MAX_REQUEST)
        .max_frame_size(MAX_REQUEST)
        .on_upgrade(move |mut browser| async move {
            let result =
                observe_frames(&gateway, &authorized, &process, &mut browser, upstream).await;
            let (code, reason) = match result {
                Ok(()) => (1000, ""),
                Err(Error::Denied(error)) => {
                    gateway.audit(
                        &authorized.client,
                        error.outcome,
                        error.principal.as_deref().or(Some(&authorized.principal)),
                    );
                    (1008, "")
                }
                Err(Error::Http(_, reason)) => (1008, reason),
                Err(_) => (1013, "Harness is temporarily unavailable"),
            };
            let _ = browser
                .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                    code,
                    reason: reason.into(),
                })))
                .await;
        }))
}

async fn observe_frames(
    gateway: &Gateway,
    authorized: &Arc<Authorized>,
    process: &Value,
    browser: &mut WebSocket,
    mut upstream: tokio_tungstenite::WebSocketStream<UnixStream>,
) -> WebResult<()> {
    let mut recheck = tokio::time::interval(Duration::from_secs(1));
    let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
    let mut terminal_streams = gateway
        .terminal_allowed(&authorized.principal)
        .then(HashSet::new);
    let mut event_streams = HashMap::new();
    let check_process = || {
        if gateway.running_state(authorized)?["process"] != *process {
            return Err(Error::Sleeping);
        }
        Ok(())
    };
    loop {
        tokio::select! {
            _ = recheck.tick() => check_process()?,
            _ = heartbeat.tick() => {
                browser.send(Message::Ping(Bytes::new())).await.map_err(|_| Error::Backend)?;
                upstream.send(UpstreamMessage::Ping(Bytes::new())).await.map_err(|_| Error::Backend)?;
            }
            incoming = browser.recv() => {
                gateway.validate(authorized)?;
                let Some(message) = incoming else { return Ok(()); };
                match message.map_err(|_| Error::Backend)? {
                    Message::Text(raw) => {
                        if let Some(frame) = observation_frame(gateway, authorized, browser, &raw, terminal_streams.as_mut()).await? {
                            let id = frame["streamId"].as_str().expect("validated stream id");
                            if frame["type"] == "open" && frame["endpoint"] == "$events" {
                                event_streams.entry(id.to_owned()).or_insert(None);
                            } else if frame["type"] == "cancel" {
                                event_streams.remove(id);
                            }
                            // Only terminal/attach accepts uplink items. DSH marks
                            // keystrokes and pastes, but leaves protocol replies unmarked.
                            let _gate = if frame["type"] == "item" && frame["value"]["type"] == "write"
                                && frame["value"]["typed"] == true
                            {
                                let host = gateway.host.clone();
                                let name = gateway.name.clone();
                                let process = process.clone();
                                let assignment = authorized.generation.clone();
                                let gate = tokio::task::spawn_blocking(move || {
                                    web::terminal_input(&host, &name, &process, &assignment)
                                }).await.map_err(|_| Error::Backend)?.map_err(|_| Error::Backend)?;
                                check_process()?;
                                gate
                            } else {
                                // The upgraded stream has its own connection. A failed
                                // page load can invalidate the HTTP pool independently.
                                let gate = gateway.admission(true).await?;
                                check_process()?;
                                gate
                            };
                            upstream.send(UpstreamMessage::Text(frame.to_string().into())).await.map_err(|_| Error::Backend)?;
                        }
                    }
                    Message::Close(_) => return Ok(()),
                    Message::Ping(_) | Message::Pong(_) => (),
                    Message::Binary(_) => {
                        gateway.audit(&authorized.client, "invalid_stream_message", Some(&authorized.principal));
                        return Err(Error::Http(StatusCode::FORBIDDEN, "Invalid Harness observation stream message"));
                    }
                }
            }
            incoming = upstream.next() => {
                check_process()?;
                match incoming {
                    Some(Ok(UpstreamMessage::Text(raw))) => {
                        if (!event_streams.is_empty() || terminal_streams.as_ref().is_some_and(|streams| !streams.is_empty()))
                            && let Ok(frame) = serde_json::from_str::<Value>(&raw)
                            && let Some(id) = frame["streamId"].as_str()
                        {
                            match frame["type"].as_str() {
                                Some("end" | "error") => {
                                    event_streams.remove(id);
                                    if let Some(streams) = terminal_streams.as_mut() {
                                        streams.remove(id);
                                    }
                                }
                                Some("item") => {
                                    if let Some(stream) = event_streams.get_mut(id) {
                                        observe_event(gateway, authorized, process, stream, &frame["value"]);
                                    }
                                }
                                _ => (),
                            }
                        }
                        browser.send(Message::Text(raw.as_str().into())).await.map_err(|_| Error::Backend)?;
                    }
                    Some(Ok(UpstreamMessage::Ping(_) | UpstreamMessage::Pong(_))) => (),
                    Some(Err(_)) => return Err(Error::Backend),
                    _ => return Ok(()),
                }
            }
        }
    }
}

fn observe_event(
    gateway: &Gateway,
    authorized: &Arc<Authorized>,
    process: &Value,
    stream: &mut Option<Arc<EventClient>>,
    value: &Value,
) {
    if stream.is_none()
        && value["type"] == "ready"
        && let Some(client_id) = value["clientId"].as_str()
    {
        let client = Arc::new(EventClient {
            process: process.clone(),
            authorized: authorized.clone(),
            pending: Mutex::new(HashMap::new()),
        });
        let mut clients = gateway.event_clients.lock().unwrap();
        clients.retain(|_, client| client.strong_count() > 0);
        clients.insert(client_id.to_owned(), Arc::downgrade(&client));
        *stream = Some(client);
    }
    let (Some(client), Some(event_id)) = (stream, value["eventId"].as_str()) else {
        return;
    };
    match (value["type"].as_str(), value["event"].as_str()) {
        (Some("cancel"), _) => {
            client.pending.lock().unwrap().remove(event_id);
        }
        (Some("waterfall"), Some("approval/request")) => {
            client.pending.lock().unwrap().insert(
                event_id.to_owned(),
                Arc::new(AsyncMutex::new(PendingEvent::Approval)),
            );
        }
        (Some("waterfall"), Some("user-questions/request"))
            if value["request"]["questions"]
                .as_array()
                .is_some_and(|questions| {
                    !questions.is_empty()
                        && questions
                            .iter()
                            .all(|question| question.get("intent").is_none())
                }) =>
        {
            client.pending.lock().unwrap().insert(
                event_id.to_owned(),
                Arc::new(AsyncMutex::new(PendingEvent::Question)),
            );
        }
        _ => (),
    }
}

async fn observation_frame(
    gateway: &Gateway,
    authorized: &Authorized,
    browser: &mut WebSocket,
    raw: &str,
    terminal_streams: Option<&mut HashSet<String>>,
) -> WebResult<Option<Value>> {
    let invalid = || {
        gateway.audit(
            &authorized.client,
            "invalid_stream_message",
            Some(&authorized.principal),
        );
        Error::Http(
            StatusCode::FORBIDDEN,
            "Invalid Harness observation stream message",
        )
    };
    let mut frame: Value = serde_json::from_str(raw).map_err(|_| invalid())?;
    let stream_id = frame["streamId"].as_str().ok_or_else(invalid)?;
    let terminal_end = terminal_streams.is_some()
        && frame["type"] == "end"
        && frame.as_object().is_some_and(|fields| fields.len() == 2);
    if !stream_allowed(&frame, stream_id, terminal_streams) {
        if terminal_end {
            return Ok(None);
        }
        gateway.audit(
            &authorized.client,
            "restricted_stream",
            Some(&authorized.principal),
        );
        let reply = json!({"type":"error","streamId":stream_id,"error":{
            "code":"RESTRICTED_PROFILE","message":"This stream or input is not allowed in the restricted profile.","details":{}
        }});
        browser
            .send(Message::Text(reply.to_string().into()))
            .await
            .map_err(|_| Error::Backend)?;
        return Ok(None);
    }
    if frame["endpoint"] == "session/follow" {
        let Some(follow) = frame
            .pointer_mut("/payload/args/request")
            .and_then(Value::as_object_mut)
        else {
            gateway.audit(
                &authorized.client,
                "invalid_stream_payload",
                Some(&authorized.principal),
            );
            return Err(Error::Http(
                StatusCode::FORBIDDEN,
                "Invalid Harness observation stream payload",
            ));
        };
        follow.insert("activate".into(), Value::Bool(false));
    }
    Ok(Some(frame))
}

fn stream_allowed(frame: &Value, id: &str, terminal_streams: Option<&mut HashSet<String>>) -> bool {
    let Some(fields) = frame.as_object() else {
        return false;
    };
    match frame["type"].as_str() {
        Some("open") if fields.len() == 4 && fields.contains_key("payload") => {
            let Some(endpoint) = frame["endpoint"].as_str() else {
                return false;
            };
            if terminal_streams
                .as_ref()
                .is_some_and(|streams| streams.contains(id))
            {
                return false;
            }
            if OBSERVE.contains(&endpoint) {
                return true;
            }
            terminal_streams.is_some_and(|streams| {
                TERMINAL_USER_STREAMS.contains(&endpoint)
                    && (endpoint != "terminal/attach"
                        || (!id.is_empty() && streams.insert(id.to_owned())))
            })
        }
        Some("cancel") if fields.len() == 2 => {
            if let Some(streams) = terminal_streams {
                streams.remove(id);
            }
            true
        }
        Some("end") if fields.len() == 2 => {
            terminal_streams.is_some_and(|streams| streams.remove(id))
        }
        Some("item") if fields.len() == 3 && fields.contains_key("value") => {
            terminal_streams.is_some_and(|streams| streams.contains(id))
        }
        _ => false,
    }
}

fn admin_identity_route(
    name: &str,
    managed: bool,
    method: &str,
    upgrade: bool,
    query: &str,
) -> bool {
    name == super::portal::ADMIN_VM
        && managed
        && method == Method::GET.as_str()
        && !upgrade
        && query.is_empty()
}

fn admin_identity_operator(configured: Option<&str>, user: &str) -> bool {
    configured == Some(user)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_identity_comes_from_the_gateway() {
        let mut page = b"<head></head><body>adm</body>".to_vec();
        add_workspace_controls(&mut page, "demo-3");
        assert!(page.starts_with(br#"<head><script data-vm="demo-3" data-admin="false">"#));
        assert!(page.ends_with(b"</script></head><body>adm</body>"));
        let mut invalid = b"<head></head>".to_vec();
        add_workspace_controls(&mut invalid, "a\"></script>");
        assert_eq!(invalid, b"<head></head>");
    }

    #[test]
    fn admin_identity_requires_the_managed_admin_gateway_and_operator() {
        assert!(admin_identity_route("adm", true, "GET", false, ""));
        assert!(!admin_identity_route("other", true, "GET", false, ""));
        assert!(!admin_identity_route("adm", false, "GET", false, ""));
        assert!(!admin_identity_route("adm", true, "POST", false, ""));
        assert!(!admin_identity_route("adm", true, "GET", true, ""));
        assert!(!admin_identity_route("adm", true, "GET", false, "x=1"));
        assert!(admin_identity_operator(Some("operator"), "operator"));
        assert!(!admin_identity_operator(Some("operator"), "someone"));
        assert!(!admin_identity_operator(None, "operator"));
    }

    #[tokio::test]
    async fn admin_identity_is_closed_on_ordinary_gateways_and_legacy_auth() {
        let credential = "Basic dGVzdDp0ZXN0";
        for name in ["other", "adm"] {
            let key = hmac::Key::new(hmac::HMAC_SHA256, &[0; 32]);
            let tag = hmac::sign(&key, credential.as_bytes());
            let gateway = Arc::new(Gateway {
                name: name.to_owned(),
                host: Host::default(),
                origin: "https://localhost:9443".into(),
                auth: Auth::Legacy {
                    key: hmac::Key::new(hmac::HMAC_SHA256, &[0; 32]),
                    tag,
                    store: PathBuf::from("/nonexistent/vmnook-gateway-users.yaml"),
                },
                terminal_user: None,
                approval_user: None,
                config_path: PathBuf::from("/nonexistent/gateway.json"),
                socket: PathBuf::from("/nonexistent/guest.sock"),
                upstream: tokio::sync::Mutex::new(UpstreamCache::default()),
                event_clients: Mutex::new(HashMap::new()),
                startup: Mutex::new(None),
                startup_done: Notify::new(),
                trial_files: None,
                login_slots: Arc::new(tokio::sync::Semaphore::new(1)),
                upload_slots: tokio::sync::Semaphore::new(1),
                invalid_audit: Mutex::new(HashMap::new()),
            });
            let client = Client {
                credential: credential.to_owned(),
                remote: "127.0.0.1".parse().unwrap(),
                method: Method::GET,
            };
            let request = Request::builder()
                .uri("/_vmnook/admin-identity")
                .header(header::HOST, "localhost:9443")
                .body(Body::empty())
                .unwrap();
            let mut principal = None;
            let result = route(&gateway, &client, request, &mut principal).await;
            assert!(
                matches!(result, Err(Error::Http(StatusCode::NOT_FOUND, ""))),
                "admin identity must stay closed for {name}"
            );
        }
    }

    #[test]
    #[allow(deprecated)]
    fn late_failure_cannot_discard_refreshed_credentials_or_pool() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut cache = UpstreamCache::default();
        let socket = Path::new("/tmp/gateway-test.sock");
        let first = json!(["boot", 9, "100"]);
        let next = json!(["boot", 9, "101"]);
        let old = cache
            .refresh(socket, first.clone(), "a", "old".into())
            .ok()
            .unwrap();
        assert!(old.matches(&first, "a"));
        assert!(!old.matches(&first, "b"));
        assert!(!old.matches(&next, "a"));
        let current = cache
            .refresh(socket, next.clone(), "a", "new".into())
            .ok()
            .unwrap();
        cache.invalidate(&old);
        let entry = cache.entry.as_ref().unwrap();
        assert!(entry.matches(&next, "a"));
        assert_eq!(entry.cookie, "new");
        cache.invalidate(&current);
        assert!(cache.entry.is_none());
    }

    #[test]
    fn terminal_uplink_requires_an_open_attachment() {
        let open =
            |id, endpoint| json!({"type":"open","streamId":id,"endpoint":endpoint,"payload":{}});
        let item = |id| json!({"type":"item","streamId":id,"value":{"type":"write","sequence":1,"data":"test"}});
        let end = json!({"type":"end","streamId":"1"});
        let mut streams = HashSet::new();
        assert!(!stream_allowed(&open("1", "terminal/attach"), "1", None));
        assert!(stream_allowed(
            &open("2", "terminal/watch"),
            "2",
            Some(&mut streams)
        ));
        assert!(!stream_allowed(&item("2"), "2", Some(&mut streams)));
        assert!(!stream_allowed(
            &open("3", "workspaceFiles/changes"),
            "3",
            None
        ));
        assert!(stream_allowed(
            &open("3", "workspaceFiles/changes"),
            "3",
            Some(&mut streams)
        ));
        assert!(!stream_allowed(&item("3"), "3", Some(&mut streams)));
        assert!(stream_allowed(
            &open("1", "terminal/attach"),
            "1",
            Some(&mut streams)
        ));
        assert!(!stream_allowed(
            &open("1", "session/follow"),
            "1",
            Some(&mut streams)
        ));
        assert!(!stream_allowed(&item("2"), "2", Some(&mut streams)));
        assert!(stream_allowed(&item("1"), "1", Some(&mut streams)));
        assert!(stream_allowed(&end, "1", Some(&mut streams)));
        assert!(!stream_allowed(&item("1"), "1", Some(&mut streams)));
        assert!(!stream_allowed(
            &open("1", "terminal/other"),
            "1",
            Some(&mut streams)
        ));
    }
}

fn asset(path: &str) -> bool {
    if matches!(path, "/favicon.ico" | "/favicon.svg" | "/plugins/") {
        return true;
    }
    path != "/plugins/events"
        && path
            .split('/')
            .all(|segment| !matches!(segment, "." | ".."))
        && path
            .strip_prefix("/assets/")
            .or_else(|| path.strip_prefix("/plugins/"))
            .is_some_and(|name| {
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.@/-".contains(&byte))
            })
}

fn field(headers: &HeaderMap, key: header::HeaderName) -> Option<&str> {
    headers.get(key)?.to_str().ok()
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|field| field.trim().split_once('='))
        .filter_map(|(key, value)| (key == name).then_some(value))
        .last()
        .unwrap_or_default()
}

fn store_exists(store: &Path) -> std::result::Result<bool, Denied> {
    match symlink_metadata(store) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Denied::new("store_unavailable", None)),
    }
}

async fn body(request: Request, limit: usize) -> WebResult<Bytes> {
    to_bytes(request.into_body(), limit).await.map_err(|_| {
        Error::Http(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Maximum request body size exceeded",
        )
    })
}

fn require_type(headers: &HeaderMap, expected: &str) -> WebResult<()> {
    if field(headers, header::CONTENT_TYPE).is_some_and(|value| {
        value
            .split(';')
            .next()
            .unwrap()
            .trim()
            .eq_ignore_ascii_case(expected)
    }) {
        Ok(())
    } else {
        Err(Error::Http(StatusCode::UNSUPPORTED_MEDIA_TYPE, ""))
    }
}

fn response(status: StatusCode, content: HeaderValue, body: impl Into<Body>) -> Response {
    let mut reply = (status, body.into()).into_response();
    reply.headers_mut().insert(header::CONTENT_TYPE, content);
    reply
}
fn text(status: StatusCode, body: &'static str) -> Response {
    response(
        status,
        HeaderValue::from_static("text/plain; charset=utf-8"),
        body,
    )
}
fn html(status: StatusCode, body: String) -> Response {
    response(
        status,
        HeaderValue::from_static("text/html; charset=utf-8"),
        body,
    )
}
fn redirect(path: &'static str) -> Response {
    let mut reply = StatusCode::SEE_OTHER.into_response();
    reply
        .headers_mut()
        .insert(header::LOCATION, HeaderValue::from_static(path));
    reply
}
pub(super) fn form(status: StatusCode, title: &str, form: &str) -> Response {
    let mut reply = html(
        status,
        format!(
            "<!doctype html><meta charset=\"utf-8\"><title>{title}</title><h1>{title}</h1>{form}"
        ),
    );
    reply.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; form-action 'self'; frame-ancestors 'none'"),
    );
    reply.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    reply
}
fn starting_page(mode: Mode, elapsed: Duration) -> Response {
    let (message, budget, delay) = match mode {
        Mode::Connect => ("VM работает, подключаюсь", 5, "всё ещё подключается"),
        Mode::Resume => (
            "VM просыпается, обычно 10–20 секунд",
            15,
            "всё ещё запускается, дольше обычного",
        ),
        Mode::Cold => (
            "VM запускается, около минуты",
            60,
            "всё ещё запускается, дольше обычного",
        ),
    };
    let remaining = (budget as f64 - elapsed.as_secs_f64()).max(0.0) as u64;
    let delay = if elapsed >= Duration::from_secs(budget) {
        format!("<p>{delay}</p>")
    } else {
        String::new()
    };
    html(
        StatusCode::ACCEPTED,
        format!(
            concat!(
                "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"1;url=/\">",
                "<title>Starting VM</title><h1>{}</h1><p>Осталось примерно: {} с</p>{}"
            ),
            message, remaining, delay
        ),
    )
}

// Only the initial read-only list uses this stream. On a partial reply return
// an error; never retry a request on a different transport.
async fn prepared_list(
    socket: std::os::unix::net::UnixStream,
    cookie: &str,
    body: Bytes,
) -> WebResult<Response> {
    use http_body_util::{BodyExt, Full, Limited};
    use hyper::client::conn::http1;
    use hyper_util::rt::TokioIo;
    let read = async {
        let stream = UnixStream::from_std(socket).map_err(|_| Error::Backend)?;
        let (mut client, conn) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| Error::Backend)?;
        let mut pump = tokio::task::JoinSet::new();
        pump.spawn(conn);
        let req = hyper::Request::post("/api/session/list")
            .header(header::HOST, "127.0.0.1:8765")
            .header(header::ORIGIN, UPSTREAM)
            .header(header::COOKIE, cookie)
            .header(header::CONTENT_TYPE, JSON)
            .header(header::CONNECTION, "close")
            .body(Full::new(body))
            .map_err(|_| Error::Backend)?;
        let reply = client.send_request(req).await.map_err(|_| Error::Backend)?;
        let status = reply.status();
        if status.is_redirection() || status == StatusCode::UNAUTHORIZED {
            return Err(Error::Backend);
        }
        let mime = reply
            .headers()
            .get(header::CONTENT_TYPE)
            .cloned()
            .unwrap_or(HeaderValue::from_static(OCTET_STREAM));
        let data = Limited::new(reply.into_body(), MAX_RESPONSE)
            .collect()
            .await
            .map_err(|_| Error::Backend)?
            .to_bytes();
        // Dropping the set also stops the driver on errors and timeout.
        Ok(response(status, mime, data))
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .map_err(|_| Error::Backend)?
}
