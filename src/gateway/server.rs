use super::{load_config, origin, regular, tls};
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
use std::collections::HashMap;
use std::fs::{File, symlink_metadata};
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{UnixListener, UnixStream};
use tokio_tungstenite::tungstenite::{
    Message as UpstreamMessage, client::IntoClientRequest, protocol::WebSocketConfig,
};

const MAX_REQUEST: usize = 1 << 20;
const MAX_RESPONSE: usize = 64 << 20;
const UPSTREAM: &str = "http://127.0.0.1:8765";
const MUX: &str = "/api/remote.mux";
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
    let directory = tempfile::Builder::new()
        .prefix("harness-")
        .tempdir_in("/run")?;
    let socket = directory.path().join("guest.sock");
    let client = reqwest::Client::builder()
        .unix_socket(socket.as_path())
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|error| Failure::failed(error.to_string()))?;
    let listener = TcpListener::bind((address, port))?;
    let app = Arc::new(Gateway {
        name: name.to_owned(),
        host,
        origin: endpoint.to_owned(),
        auth,
        client,
        socket,
        web_cookie: tokio::sync::Mutex::new(None),
        startup: Mutex::new(None),
        login_slots: Arc::new(tokio::sync::Semaphore::new(2)),
        invalid_audit: Mutex::new(HashMap::new()),
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let unix = UnixListener::bind(&app.socket)?;
        let router = Router::new().fallback(handle).with_state(app.clone());
        let serve = axum_server::from_tcp_rustls(listener, tls)
            .serve(router.into_make_service_with_connect_info::<SocketAddr>());
        tokio::select! {
            result = serve => result?,
            result = relay(&app, unix) => result?,
            result = platform::shutdown_signal() => result?,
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

struct Gateway {
    name: String,
    host: Host,
    origin: String,
    auth: Auth,
    client: reqwest::Client,
    socket: PathBuf,
    web_cookie: tokio::sync::Mutex<Option<(Value, String)>>,
    startup: Mutex<Option<Startup>>,
    login_slots: Arc<tokio::sync::Semaphore>,
    invalid_audit: Mutex<HashMap<(std::net::IpAddr, Option<String>), Instant>>,
}

enum Startup {
    Starting(Mode, Instant),
    Failed(bool),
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

    async fn running(&self, request: &Authorized, wait: bool) -> WebResult<(File, String)> {
        let deadline = Instant::now() + Duration::from_secs(15);
        let gate = loop {
            if let Some(lock) =
                web::try_admission(&self.host, &self.name).map_err(|_| Error::Backend)?
            {
                break lock;
            }
            if !wait || Instant::now() >= deadline {
                return Err(Error::Busy);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        self.validate(request)?;
        let vm = web::state(&self.host, &self.name).map_err(|_| Error::Backend)?;
        if vm["phase"] != "running" {
            return Err(Error::Sleeping);
        }
        let mut cache = self.web_cookie.lock().await;
        let Some((process, value)) = cache.as_ref() else {
            return Err(Error::Sleeping);
        };
        let value = if process == &vm["process"] {
            value.clone()
        } else {
            if !wait {
                return Err(Error::Busy);
            }
            let host = self.host.clone();
            let name = self.name.clone();
            let value = tokio::task::spawn_blocking(move || web::cookie(&host, &name))
                .await
                .map_err(|_| Error::Backend)?
                .map_err(|_| {
                    Error::Http(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Harness is starting. Try again shortly.",
                    )
                })?;
            *cache = Some((vm["process"].clone(), value.clone()));
            value
        };
        drop(cache);
        self.validate(request)?;
        Ok((gate, value))
    }

    async fn read(
        &self,
        request: &Authorized,
        target: &str,
        body: Option<Bytes>,
        wait: bool,
    ) -> WebResult<Response> {
        let (_gate, cookie) = self.running(request, wait).await?;
        let mut call = self
            .client
            .request(request.client.method.clone(), format!("{UPSTREAM}{target}"))
            .header(header::COOKIE, cookie)
            .header(header::ORIGIN, UPSTREAM);
        if let Some(body) = body {
            call = call
                .header(header::CONTENT_TYPE, "application/json")
                .body(body);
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
            .unwrap_or(HeaderValue::from_static("application/octet-stream"));
        let mut stream = reply;
        let mut output = Vec::new();
        while let Some(chunk) = stream.chunk().await.map_err(|_| Error::Backend)? {
            if MAX_RESPONSE - output.len() < chunk.len() {
                return Err(Error::Backend);
            }
            output.extend_from_slice(&chunk);
        }
        self.validate(request)?;
        Ok(response(status, content, output))
    }

    async fn page(self: &Arc<Self>, request: Arc<Authorized>, retry: bool) -> WebResult<Response> {
        {
            let mut startup = self.startup.lock().unwrap();
            match *startup {
                Some(Startup::Starting(mode, started)) => {
                    return Ok(starting_page(mode, started.elapsed()));
                }
                Some(Startup::Failed(limit)) if !retry => {
                    let message = if limit {
                        "Лимит VM: два окружения уже запущены. Останови или усыпи одно и повтори."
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
        match self.read(&request, "/", None, false).await {
            Ok(reply) => return Ok(reply),
            Err(Error::Sleeping | Error::Busy) => (),
            Err(Error::Backend) => {
                *self.web_cookie.lock().await = None;
                return Err(Error::Http(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Harness connection failed. Reload to retry.",
                ));
            }
            Err(error) => return Err(error),
        }
        let mut startup = self.startup.lock().unwrap();
        if let Some(Startup::Starting(mode, started)) = *startup {
            return Ok(starting_page(mode, started.elapsed()));
        }
        let phase = web::state(&self.host, &self.name).map_err(|_| Error::Backend)?;
        let mode = match phase["phase"].as_str() {
            Some("running") => Mode::Connect,
            Some("suspended" | "restoring" | "saving" | "saved" | "resuming") => Mode::Resume,
            _ => Mode::Cold,
        };
        *startup = Some(Startup::Starting(mode, Instant::now()));
        let gateway = self.clone();
        tokio::task::spawn_blocking(move || {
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
            );
            let mut startup = gateway.startup.lock().unwrap();
            *startup = match result {
                Ok(cookie) => {
                    *gateway.web_cookie.blocking_lock() = Some(cookie);
                    None
                }
                Err(error) => match gateway.authenticate(&request.client) {
                    Err(denial) => {
                        gateway.audit(&request.client, denial.outcome, denial.principal.as_deref());
                        None
                    }
                    Ok(_) => Some(Startup::Failed(error.message.contains("VM limit reached"))),
                },
            };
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
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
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
        return gateway
            .page(authorized, query.split('&').any(|pair| pair == "retry=1"))
            .await;
    }
    if matches!(client.method, Method::GET | Method::HEAD) && asset(&path) {
        let target = if path.starts_with("/plugins/") && !query.is_empty() {
            format!("{path}?{query}")
        } else {
            path
        };
        return gateway.read(&authorized, &target, None, true).await;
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
        let body = body(request).await?;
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
    if !no_query || (!READ.contains(&method) && !access::WEB_RPC_METHODS.contains(&method)) {
        return Err(Error::Http(
            StatusCode::FORBIDDEN,
            "This RPC is disabled in the restricted Harness profile.",
        ));
    }
    require_type(request.headers(), "application/json")?;
    let body = body(request).await?;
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
    if READ.contains(&method) {
        return gateway.read(&authorized, path, Some(body), true).await;
    }
    if !access::approved(method, &envelope, true) {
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
        web::SubmissionError::Failed(_) => Error::Http(
            StatusCode::BAD_GATEWAY,
            "Harness could not confirm the request. Check the session before retrying.",
        ),
    })?;
    Ok(response(
        StatusCode::OK,
        HeaderValue::from_static("application/json"),
        body,
    ))
}

async fn observe(
    gateway: Arc<Gateway>,
    authorized: Arc<Authorized>,
    ws: WebSocketUpgrade,
) -> WebResult<Response> {
    let (_gate, cookie) = gateway.running(&authorized, true).await?;
    let mut request = "ws://127.0.0.1:8765/api/remote.mux"
        .into_client_request()
        .map_err(|_| Error::Backend)?;
    let headers = request.headers_mut();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| Error::Backend)?,
    );
    headers.insert(header::ORIGIN, HeaderValue::from_static(UPSTREAM));
    let stream = UnixStream::connect(&gateway.socket)
        .await
        .map_err(|_| Error::Backend)?;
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
            let result = observe_frames(&gateway, &authorized, &mut browser, upstream).await;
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
    authorized: &Authorized,
    browser: &mut WebSocket,
    mut upstream: tokio_tungstenite::WebSocketStream<UnixStream>,
) -> WebResult<()> {
    let mut recheck = tokio::time::interval(Duration::from_secs(1));
    let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
    loop {
        tokio::select! {
            _ = recheck.tick() => gateway.validate(authorized)?,
            _ = heartbeat.tick() => {
                browser.send(Message::Ping(Bytes::new())).await.map_err(|_| Error::Backend)?;
                upstream.send(UpstreamMessage::Ping(Bytes::new())).await.map_err(|_| Error::Backend)?;
            }
            incoming = browser.recv() => {
                gateway.validate(authorized)?;
                let Some(message) = incoming else { return Ok(()); };
                match message.map_err(|_| Error::Backend)? {
                    Message::Text(raw) => {
                        if let Some(frame) = observation_frame(gateway, authorized, browser, &raw).await? {
                            let (_gate, _cookie) = gateway.running(authorized, true).await?;
                            upstream.send(UpstreamMessage::Text(frame.into())).await.map_err(|_| Error::Backend)?;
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
                gateway.validate(authorized)?;
                match incoming {
                    Some(Ok(UpstreamMessage::Text(raw))) => browser.send(Message::Text(raw.as_str().into())).await.map_err(|_| Error::Backend)?,
                    Some(Ok(UpstreamMessage::Ping(_) | UpstreamMessage::Pong(_))) => (),
                    Some(Err(_)) => return Err(Error::Backend),
                    _ => return Ok(()),
                }
            }
        }
    }
}

async fn observation_frame(
    gateway: &Gateway,
    authorized: &Authorized,
    browser: &mut WebSocket,
    raw: &str,
) -> WebResult<Option<String>> {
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
    let object = frame.as_object().ok_or_else(invalid)?;
    let opening = frame["type"] == "open"
        && object.len() == 4
        && object.contains_key("payload")
        && frame["endpoint"]
            .as_str()
            .is_some_and(|endpoint| OBSERVE.contains(&endpoint));
    let cancelling = frame["type"] == "cancel" && object.len() == 2;
    if !opening && !cancelling {
        gateway.audit(
            &authorized.client,
            "restricted_stream",
            Some(&authorized.principal),
        );
        let reply = json!({"type":"error","streamId":stream_id,"error":{
            "code":"RESTRICTED_PROFILE","message":"Only observation streams are allowed. Uplink is disabled.","details":{}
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
    Ok(Some(frame.to_string()))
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

async fn body(request: Request) -> WebResult<Bytes> {
    to_bytes(request.into_body(), MAX_REQUEST)
        .await
        .map_err(|_| {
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
fn form(status: StatusCode, title: &str, form: &str) -> Response {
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
