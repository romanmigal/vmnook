use super::{
    budget::{self, Budget},
    dlp, optional_number,
};
use crate::{
    gateway::{http_server, one_header},
    identity::sha256,
};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::stream;
use jiff::Timestamp;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const BODY_LIMIT: usize = 32 * 1024 * 1024;
const JSON_LIMIT: usize = 4 * 1024 * 1024;
const SSE_LIMIT: usize = 1024 * 1024;
// Two requests per VM let a guest stream and issue a second request. The
// usual two-VM host gets four slots, or at most 128 MiB of raw request bodies.
const GUEST_SLOTS: usize = 2;
const REQUEST_SLOTS: usize = 4;
const WAITING_SLOTS: usize = 8;
const ADMISSION_WAIT: Duration = Duration::from_secs(15);
const BODY_DEADLINE: Duration = Duration::from_secs(15);

struct Route {
    name: String,
    method: Method,
    upstream: String,
    managed_default_model: Option<String>,
    bearer: bool,
    headers: HeaderMap,
    forward: Vec<HeaderName>,
}

#[derive(Clone)]
struct Guest {
    name: String,
    token: String,
    generation: Option<String>,
    address: IpAddr,
    headers: HeaderMap,
}

struct Proxy {
    routes: BTreeMap<String, Route>,
    guests: Vec<Guest>,
    managed_vms: Option<PathBuf>,
    models: Option<Value>,
    budget: Option<Budget>,
    dlp: Option<Arc<dlp::Guard>>,
    log: File,
    client: reqwest::Client,
    admission: Admission,
}

struct Admission {
    requests: Arc<Semaphore>,
    waiting: Semaphore,
    guests: std::sync::Mutex<BTreeMap<IpAddr, std::sync::Weak<Semaphore>>>,
    body_deadline: Duration,
}

impl Admission {
    fn new(body_deadline: Duration) -> Self {
        Self {
            requests: Arc::new(Semaphore::new(REQUEST_SLOTS)),
            waiting: Semaphore::new(WAITING_SLOTS),
            guests: Default::default(),
            body_deadline,
        }
    }

    async fn acquire(
        &self,
        address: IpAddr,
    ) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let guest = {
            let mut guests = self.guests.lock().unwrap();
            guests.retain(|_, slots| slots.strong_count() > 0);
            guests
                .get(&address)
                .and_then(std::sync::Weak::upgrade)
                .unwrap_or_else(|| {
                    let slots = Arc::new(Semaphore::new(GUEST_SLOTS));
                    guests.insert(address, Arc::downgrade(&slots));
                    slots
                })
        };
        if let Ok(permit) = guest.clone().try_acquire_owned()
            && let Ok(shared) = self.requests.clone().try_acquire_owned()
        {
            return Some((permit, shared));
        }
        let _waiting = self.waiting.try_acquire().ok()?;
        // A guest waiting for its own slot must never hold a shared slot.
        tokio::time::timeout(ADMISSION_WAIT, async {
            let guest = guest.acquire_owned().await.ok()?;
            let shared = self.requests.clone().acquire_owned().await.ok()?;
            Some((guest, shared))
        })
        .await
        .ok()
        .flatten()
    }
}

pub(super) fn serve(
    config: &Value,
    protection: Option<dlp::Config>,
    host: &str,
    port: u16,
    tls: Option<rustls::ServerConfig>,
) -> Result<u8, String> {
    let parse_headers = |headers: &Value| -> Result<HeaderMap, String> {
        let mut output = HeaderMap::new();
        if let Some(fields) = headers.as_object() {
            for (name, value) in fields {
                let name = HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| "invalid upstream header name")?;
                let value = HeaderValue::from_str(value.as_str().unwrap())
                    .map_err(|_| "invalid upstream header value")?;
                output.insert(name, value);
            }
        }
        Ok(output)
    };
    let mut routes = BTreeMap::new();
    for (name, route) in config["routes"].as_object().unwrap() {
        let mut forward = vec![header::CONTENT_TYPE, header::ACCEPT];
        if let Some(names) = route["forward"].as_array() {
            forward = names
                .iter()
                .map(|name| HeaderName::from_bytes(name.as_str().unwrap().as_bytes()))
                .collect::<Result<_, _>>()
                .map_err(|_| "invalid forwarded header name")?;
        }
        forward.retain(|name| {
            ![
                "authorization",
                "x-api-key",
                "cookie",
                "proxy-authorization",
                "host",
                "content-length",
                "transfer-encoding",
                "connection",
            ]
            .contains(&name.as_str())
        });
        routes.insert(
            route["path"].as_str().unwrap().to_owned(),
            Route {
                name: name.to_owned(),
                method: if route["method"]
                    .as_str()
                    .is_some_and(|method| method.eq_ignore_ascii_case("GET"))
                {
                    Method::GET
                } else {
                    Method::POST
                },
                upstream: route["upstream"].as_str().unwrap().to_owned(),
                managed_default_model: route["managed_default_model"]
                    .as_str()
                    .or_else(|| {
                        // The first managed OpenCode Go release omitted this field.
                        (config["managed_vms"].is_string()
                            && name == "go"
                            && route["path"]
                                == format!("{}/chat/completions", super::managed::PREFIX))
                        .then_some(super::managed::CLIENT_MODEL)
                    })
                    .map(str::to_owned),
                bearer: route["auth"] == "bearer",
                headers: parse_headers(&route["headers"])?,
                forward,
            },
        );
    }
    let guests = config["vms"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, guest)| {
            Ok::<_, String>(Guest {
                name: name.to_owned(),
                generation: None,
                token: guest["token_sha256"].as_str().unwrap().into(),
                address: address(guest["source_ip"].as_str().unwrap().parse().unwrap()),
                headers: parse_headers(&guest["headers"])?,
            })
        })
        .collect::<Result<_, _>>()?;
    let timeouts = &config["timeouts"];
    let seconds = |key, default| {
        Duration::try_from_secs_f64(optional_number(timeouts, key, default).unwrap())
            .map_err(|_| "invalid upstream timeout")
    };
    let mut client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(seconds("connect", 10.0)?)
        .timeout(seconds("total", 600.0)?)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(path) = std::env::var_os("SSL_CERT_FILE").filter(|value| !value.is_empty()) {
        let pem = std::fs::read(path).map_err(|_| "cannot read upstream TLS CA file")?;
        let roots = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|_| "cannot parse upstream TLS CA file")?;
        if roots.is_empty() {
            return Err("upstream TLS CA file contains no certificates".into());
        }
        for root in roots {
            client = client.add_root_certificate(root);
        }
    }
    let client = client
        .build()
        .map_err(|_| "cannot configure upstream HTTP client")?;
    let log_path = Path::new(config["log"].as_str().unwrap());
    let budget = Budget::open(&config["budget"], log_path, Timestamp::now())?;
    let app = Arc::new(Proxy {
        routes,
        guests,
        managed_vms: config["managed_vms"].as_str().map(PathBuf::from),
        models: config
            .get("models")
            .filter(|models| !models.is_null())
            .cloned(),
        budget,
        dlp: protection.map(dlp::Config::start).transpose()?,
        log: budget::append(log_path).map_err(|_| "cannot open model proxy log")?,
        client,
        admission: Admission::new(BODY_DEADLINE),
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot initialize model proxy runtime")?;
    let listener = crate::gateway::http_listener((host, port))
        .map_err(|error| format!("cannot bind {host}:{port}: {error}"))?;
    eprintln!(
        "model-proxy: listening on {host}:{port}, {} VMs, {} routes, tls {}",
        app.guests.len(),
        app.routes.len(),
        if tls.is_none() { "off" } else { "on" }
    );
    let router = Router::new().fallback(handle).with_state(app);
    let serve = router.into_make_service_with_connect_info::<SocketAddr>();
    runtime.block_on(async {
        let shutdown = axum_server::Handle::new();
        let tls =
            tls.map(|config| axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(config)));
        let server = async {
            if let Some(tls) = tls {
                http_server(axum_server::from_tcp_rustls(listener, tls)?)
                    .handle(shutdown.clone())
                    .serve(serve)
                    .await
            } else {
                http_server(axum_server::from_tcp(listener)?)
                    .handle(shutdown.clone())
                    .serve(serve)
                    .await
            }
        };
        tokio::pin!(server);
        crate::platform::service_ready().map_err(|error| error.to_string())?;
        tokio::select! {
            result = &mut server => result,
            signal = crate::platform::shutdown_signal() => {
                signal.map_err(|error| error.to_string())?;
                shutdown.graceful_shutdown(Some(Duration::from_secs(60)));
                server.await
            }
        }
        .map_err(|error| format!("model proxy listener stopped: {error}"))?;
        Ok(0)
    })
}

fn address(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ipv6) => ipv6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    }
}

#[allow(deprecated)]
fn find_guest<'a>(app: &'a Proxy, headers: &HeaderMap, bearer: bool) -> Option<Cow<'a, Guest>> {
    let get = |name| one_header(headers, name);
    let token = if bearer {
        let (scheme, token) = get("authorization")?.split_once(' ')?;
        scheme.eq_ignore_ascii_case("bearer").then_some(token)?
    } else {
        get("x-api-key")?
    };
    if token.is_empty() {
        return None;
    }
    let hash = sha256(token.as_bytes());
    let mut matched = None;
    for guest in &app.guests {
        if ring::constant_time::verify_slices_are_equal(hash.as_bytes(), guest.token.as_bytes())
            .is_ok()
        {
            matched = Some(guest);
        }
    }
    if let Some(guest) = matched {
        return Some(Cow::Borrowed(guest));
    }
    let (name, address, generation) =
        super::managed::authenticate(app.managed_vms.as_deref()?, token, app.dlp.is_some())?;
    Some(Cow::Owned(Guest {
        name,
        address,
        generation,
        token: hash,
        headers: HeaderMap::new(),
    }))
}

// Keep Go's routing ID stable across proxy restarts without forwarding a guest
// header. The host generates a fresh random generation on every slot assignment.
fn opencode_session(vm: &str, generation: &str, headers: &HeaderMap) -> HeaderValue {
    let key = hmac::Key::new(hmac::HMAC_SHA256, generation.as_bytes());
    let mut tag = hmac::Context::with_key(&key);
    tag.update(vm.as_bytes());
    tag.update(b"\0");
    let session = one_header(headers, "x-opencode-session").unwrap_or_default();
    tag.update(session.as_bytes());
    let id = crate::identity::hex(&tag.sign().as_ref()[..16]);
    HeaderValue::from_str(&id).expect("hex is a valid header value")
}

async fn handle(
    State(app): State<Arc<Proxy>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let Some(route) = app.routes.get(request.uri().path()) else {
        return (StatusCode::NOT_FOUND, "not found\n").into_response();
    };
    if request.method() != route.method {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, route.method.as_str())],
            "method not allowed\n",
        )
            .into_response();
    }
    let Some(guest) = find_guest(&app, request.headers(), route.bearer) else {
        eprintln!("model-proxy: rejected {}: unknown token", route.name);
        return (StatusCode::UNAUTHORIZED, "unauthorized\n").into_response();
    };
    if address(remote.ip()) != guest.address {
        eprintln!("model-proxy: rejected {}: wrong source address", route.name);
        return (StatusCode::FORBIDDEN, "forbidden\n").into_response();
    }
    let mut random = [0; 16];
    if SystemRandom::new().fill(&mut random).is_err() {
        return (StatusCode::SERVICE_UNAVAILABLE, "proxy unavailable\n").into_response();
    }
    let id = crate::identity::hex(&random);
    let started = Instant::now();
    let Some(permits) = app.admission.acquire(guest.address).await else {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            &id,
            (
                [(header::RETRY_AFTER, "1")],
                "model proxy is busy; retry shortly\n",
            ),
        );
    };
    let (parts, body) = request.into_parts();
    let limit = if app.dlp.is_some() {
        dlp::LIMIT
    } else {
        BODY_LIMIT
    };
    let model_allowed = |model: &str| {
        app.models.as_ref().map_or_else(
            || route.managed_default_model.as_deref() == Some(model),
            |policy| {
                policy["allow"][model].as_array().is_some_and(|names| {
                    names.iter().any(|name| name == "*" || name == &guest.name)
                })
            },
        )
    };
    let refuse = async |err: dlp::Denial| {
        let err = if let Some(g) = &app.dlp {
            g.record(&guest.name, &id, started, Err(err))
                .await
                .err()
                .unwrap_or(err)
        } else {
            err
        };
        let record = json!({
            "ts":budget::timestamp(),"request_id":id,"vm":guest.name,"route":route.name,
            "upstream_status":null,"duration_ms":started.elapsed().as_millis() as u64,
            "error":err.error,"dlp":{"decision":"block","rule":err.rule,
                "revision": app.dlp.as_ref().map(|g| g.revision())}
        });
        budget::log(&app.log, &record);
        reply(err.status, &id, err.body(&id))
    };
    let mut body =
        match tokio::time::timeout(app.admission.body_deadline, to_bytes(body, limit)).await {
            Ok(Ok(body)) => body,
            Ok(Err(_)) if app.dlp.is_some() => return refuse(dlp::Denial::SIZE).await,
            Ok(Err(_)) => {
                return reply(StatusCode::PAYLOAD_TOO_LARGE, &id, "request is too large\n");
            }
            Err(_) => return reply(StatusCode::REQUEST_TIMEOUT, &id, "request body timed out\n"),
        };
    // GET routes forward no body and select no model.
    let mut decision = None;
    let bound = || {
        find_guest(&app, &parts.headers, route.bearer).is_some_and(|g| {
            g.name == guest.name && g.address == guest.address && g.generation == guest.generation
        })
    };
    let mut payload = if let Some(guard) = &app.dlp {
        if parts.uri.query().is_some() {
            return refuse(dlp::Denial::INVALID).await;
        }
        let Some(generation) = guest.generation.as_deref().filter(|_| bound()) else {
            return refuse(dlp::Denial::forbidden("unassigned", "vm")).await;
        };
        if !route
            .managed_default_model
            .as_deref()
            .is_some_and(model_allowed)
        {
            return refuse(dlp::Denial::forbidden("model_not_allowed", "model")).await;
        }
        let checked = match guard
            .scan(&guest.name, generation, &parts.headers, body)
            .await
        {
            Ok(data) => data,
            Err(e) => return refuse(e).await,
        };
        if !guard.current() || !bound() {
            return refuse(dlp::Denial::UNAVAILABLE).await;
        }
        if let Err(e) = guard.record(&guest.name, &id, started, Ok(&checked)).await {
            return refuse(e).await;
        }
        if !guard.current() || !bound() {
            return refuse(dlp::Denial::UNAVAILABLE).await;
        }
        decision = Some((guard.revision(), checked.decision(), checked.changes));
        body = checked.body;
        checked.payload
    } else if route.method == Method::POST {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    if matches!(
        payload["model"].as_str(),
        Some(super::managed::CLIENT_MODEL | "deepseek-flash")
    ) && let Some(model) = route.managed_default_model.as_deref()
        && payload["model"] != model
    {
        payload["model"] = json!(model);
    }
    let model = payload["model"].as_str();
    let mut accounting = Accounting {
        app: app.clone(),
        started,
        reservation: None,
        record: json!({
            "ts":budget::timestamp(), "request_id":id, "vm":guest.name, "route":route.name,
            "model":model.map(|name| name.chars().take(256).collect::<String>()),
            "upstream_status":null, "duration_ms":0,"usage":null,"uncertain":false,
        }),
        end: false,
    };
    let check_model = route.method == Method::POST
        && (app.models.is_some() || route.managed_default_model.is_some());
    if check_model {
        let issue = match model {
            None | Some("") => Some((
                StatusCode::BAD_REQUEST,
                "model_missing",
                json!({"error":"model_missing"}),
            )),
            Some(model) if !model_allowed(model) => Some((
                StatusCode::FORBIDDEN,
                "model_not_allowed",
                json!({"error":"model_not_allowed","model":accounting.record["model"]}),
            )),
            _ => None,
        };
        if let Some((status, error, response)) = issue {
            accounting.record["policy"] = json!("deny");
            accounting.record["error"] = json!(error);
            accounting.end = true;
            return reply(status, &id, axum::Json(response));
        }
        accounting.record["policy"] = json!("allow");
    }
    if let Some((revision, action, counts)) = &decision {
        accounting.record["dlp"] = json!({"revision":revision,"decision":action,"counts":counts});
    }
    if app.dlp.is_none() && (check_model || app.budget.is_some()) {
        // The upstream must see the same fields that the policy and budget checked.
        let Ok(checked_payload) = serde_json::to_vec(&payload) else {
            return (StatusCode::BAD_REQUEST, "invalid request payload\n").into_response();
        };
        body = checked_payload.into();
    }
    if let Some(budget) = &app.budget {
        let reservation = budget
            .output_cap(parts.uri.path(), &payload)
            .and_then(|output| {
                budget.reserve(
                    &guest.name,
                    model,
                    output,
                    body.len(),
                    &id,
                    Timestamp::now(),
                )
            });
        match reservation {
            Ok(reservation) => accounting.reservation = Some(reservation),
            Err(budget::Denial(status, message)) => {
                accounting.record["error"] = json!("budget");
                accounting.record["budget_status"] = json!(status);
                accounting.end = true;
                return reply(
                    StatusCode::from_u16(status).unwrap(),
                    &id,
                    axum::Json(json!({"error":"budget","message":message})),
                );
            }
        }
    }
    let mut headers = HeaderMap::new();
    for header in route.forward.iter().filter(|_| app.dlp.is_none()) {
        if let Some(value) = parts.headers.get(header) {
            headers.insert(header, value.clone());
        }
    }
    for (name, value) in route.headers.iter().chain(guest.headers.iter()) {
        headers.insert(name, value.clone());
    }
    if let Some(guard) = &app.dlp
        && guard.provider() == "opencode-go"
        && let Some(generation) = &guest.generation
    {
        headers.insert(
            "x-opencode-session",
            opencode_session(&guest.name, generation, &parts.headers),
        );
        let agent = concat!("VMNook/", env!("CARGO_PKG_VERSION"));
        headers
            .entry(header::USER_AGENT)
            .or_insert(HeaderValue::from_static(agent));
    }
    if app.budget.is_some() || app.dlp.is_some() {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.remove(header::CONTENT_ENCODING);
    }
    let mut send = app
        .client
        .request(route.method.clone(), &route.upstream)
        .headers(headers);
    drop(payload);
    if route.method == Method::POST {
        send = send.body(body);
    }
    let upstream = match send.send().await {
        Ok(upstream) => upstream,
        Err(error) => {
            let (kind, response, uncertain) = if error.is_timeout() {
                (
                    "timeout",
                    reply(StatusCode::GATEWAY_TIMEOUT, &id, "upstream timeout\n"),
                    true,
                )
            } else if error.is_connect() {
                (
                    "connect",
                    reply(StatusCode::BAD_GATEWAY, &id, "upstream unavailable\n"),
                    false,
                )
            } else {
                (
                    "upstream",
                    reply(StatusCode::BAD_GATEWAY, &id, "upstream error\n"),
                    true,
                )
            };
            accounting.record["error"] = json!(kind);
            accounting.record["uncertain"] = json!(uncertain);
            accounting.end = true;
            return response;
        }
    };
    let status = upstream.status();
    accounting.record["upstream_status"] = json!(status.as_u16());
    let streaming = upstream
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("text/event-stream"));
    let mut headers: HeaderMap = [
        header::CONTENT_TYPE,
        header::CONTENT_ENCODING,
        header::CACHE_CONTROL,
    ]
    .into_iter()
    .filter_map(|name| Some((name.clone(), upstream.headers().get(&name)?.clone())))
    .collect();
    if let Some((_, action, counts)) = &decision {
        headers.insert("x-vmnook-dlp", HeaderValue::from_static(action));
        if !counts.is_empty() {
            let counts = counts
                .iter()
                .map(|(k, n)| format!("{k}={n}"))
                .collect::<Vec<_>>()
                .join(",");
            if let Ok(value) = HeaderValue::from_str(&counts) {
                headers.insert("x-vmnook-masked", value);
            }
        }
    }
    let state = ResponseStream {
        upstream,
        accounting,
        usage: Usage::new(streaming),
        failed: false,
        _permits: permits,
    };
    let stream = stream::unfold(state, |mut state| async move {
        if state.failed {
            return None;
        }
        match state.upstream.chunk().await {
            Ok(Some(chunk)) => {
                state.usage.feed(&chunk);
                Some((Ok::<Bytes, io::Error>(chunk), state))
            }
            Ok(None) => {
                state.accounting.record["usage"] = state.usage.result();
                state.accounting.end = true;
                None
            }
            Err(error) => {
                state.accounting.record["error"] = json!(if error.is_timeout() {
                    "timeout"
                } else {
                    "upstream"
                });
                state.accounting.record["uncertain"] = json!(true);
                state.accounting.end = true;
                state.failed = true;
                Some((Err(io::Error::other("upstream stream interrupted")), state))
            }
        }
    });
    reply(status, &id, (headers, Body::from_stream(stream)))
}

fn reply(status: StatusCode, id: &str, body: impl IntoResponse) -> Response {
    (status, [("x-request-id", id)], body).into_response()
}

struct ResponseStream {
    upstream: reqwest::Response,
    accounting: Accounting,
    usage: Usage,
    failed: bool,
    _permits: (OwnedSemaphorePermit, OwnedSemaphorePermit),
}

struct Accounting {
    app: Arc<Proxy>,
    started: Instant,
    reservation: Option<budget::Reservation>,
    record: Value,
    end: bool,
}

impl Drop for Accounting {
    fn drop(&mut self) {
        if !self.end {
            self.record["error"] = json!("client_disconnect");
            self.record["uncertain"] = json!(true);
        }
        self.record["duration_ms"] = json!(self.started.elapsed().as_millis() as u64);
        budget::log(&self.app.log, &self.record);
        if let Some((budget, reservation)) = self.app.budget.as_ref().zip(self.reservation.as_ref())
        {
            budget.reconcile(reservation, &self.record, Timestamp::now());
        }
    }
}

struct Usage {
    streaming: bool,
    pending: Vec<u8>,
    oversized: bool,
    counts: serde_json::Map<String, Value>,
}

impl Usage {
    fn new(streaming: bool) -> Self {
        Self {
            streaming,
            pending: Vec::new(),
            oversized: false,
            counts: serde_json::Map::new(),
        }
    }

    fn feed(&mut self, data: &[u8]) {
        if !self.streaming {
            let room = JSON_LIMIT - self.pending.len();
            self.pending
                .extend_from_slice(&data[..room.min(data.len())]);
            return;
        }
        let mut lines = data.split_inclusive(|byte| *byte == b'\n');
        for line in &mut lines {
            let end = line.ends_with(b"\n");
            if !self.oversized && self.pending.len() + line.len() <= SSE_LIMIT {
                self.pending.extend_from_slice(line);
            } else {
                self.oversized = true;
            }
            if end {
                if !self.oversized
                    && let Some(data) = self.pending.strip_prefix(b"data:")
                {
                    Self::merge(&mut self.counts, data);
                }
                self.pending.clear();
                self.oversized = false;
            }
        }
    }

    fn result(mut self) -> Value {
        if !self.streaming {
            Self::merge(&mut self.counts, &self.pending);
        }
        if self.counts.is_empty() {
            Value::Null
        } else {
            Value::Object(self.counts)
        }
    }

    fn merge(counts: &mut serde_json::Map<String, Value>, payload: &[u8]) {
        let Ok(payload) = serde_json::from_slice::<Value>(payload) else {
            return;
        };
        for holder in [&payload, &payload["message"]] {
            let usage = &holder["usage"];
            for (key, alias) in [
                ("input_tokens", "prompt_tokens"),
                ("output_tokens", "completion_tokens"),
                ("total_tokens", "total_tokens"),
            ] {
                if let Some(value) = usage
                    .get(key)
                    .or_else(|| usage.get(alias))
                    .filter(|value| value.as_u64().is_some() || value.as_i64().is_some())
                {
                    counts.insert(key.into(), value.clone());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opencode_routing_id_is_scoped_to_vm_assignment_and_session() {
        let mut headers = HeaderMap::new();
        let fallback = opencode_session("demo", "first", &headers);
        assert!(!fallback.is_empty());
        headers.insert("x-opencode-session", HeaderValue::from_static("private"));
        let id = opencode_session("demo", "first", &headers);
        assert_ne!(id, "private");
        assert_ne!(id, fallback);
        assert_eq!(id, opencode_session("demo", "first", &headers));
        assert_ne!(id, opencode_session("other", "first", &headers));
        assert_ne!(id, opencode_session("demo", "second", &headers));
        headers.insert("x-opencode-session", HeaderValue::from_static("another"));
        assert_ne!(id, opencode_session("demo", "first", &headers));
        headers.append("x-opencode-session", HeaderValue::from_static("duplicate"));
        assert_eq!(fallback, opencode_session("demo", "first", &headers));
    }

    #[tokio::test(start_paused = true)]
    async fn queues_eight_requests_for_up_to_fifteen_seconds() {
        let admission = Admission::new(BODY_DEADLINE);
        let guest = |i| IpAddr::from([127, 0, 0, i]);
        let mut active = Vec::new();
        for i in 1..=4 {
            active.push(admission.acquire(guest(i)).await.unwrap());
        }
        let mut waiting = Vec::new();
        for i in 5..=12 {
            let mut request = Box::pin(admission.acquire(guest(i)));
            assert!(futures_util::poll!(&mut request).is_pending());
            waiting.push(request);
        }
        let start = tokio::time::Instant::now();
        assert!(admission.acquire(guest(13)).await.is_none());
        assert!(start.elapsed().is_zero());

        tokio::time::advance(Duration::from_secs(14)).await;
        drop(active.pop());
        let _admitted = waiting.remove(0).await.unwrap();
        assert!(waiting.remove(0).await.is_none());
        assert_eq!(start.elapsed().as_secs(), 15);
        drop(waiting);
        assert_eq!(admission.waiting.available_permits(), 8);
    }

    #[tokio::test]
    async fn bounds_request_bodies_and_holds_slots_through_response_streams() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_url = format!("http://{}", upstream.local_addr().unwrap());
        let server = Router::new().route(
            "/",
            axum::routing::post(|| async {
                let response = stream::once(async {
                    tokio::time::sleep(Duration::from_millis(450)).await;
                    Ok::<_, io::Error>(Bytes::from_static(b"data: [DONE]\n\n"))
                });
                (
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    Body::from_stream(response),
                )
            }),
        );
        let task = tokio::spawn(async move { axum::serve(upstream, server).await.unwrap() });
        let app = Arc::new(Proxy {
            routes: BTreeMap::from([(
                "/chat".into(),
                Route {
                    name: "test".into(),
                    method: Method::POST,
                    upstream: upstream_url,
                    managed_default_model: None,
                    bearer: true,
                    headers: HeaderMap::new(),
                    forward: Vec::new(),
                },
            )]),
            guests: ["demo", "other"]
                .into_iter()
                .zip(["127.0.0.2", "127.0.0.3"])
                .map(|(name, address)| Guest {
                    name: name.into(),
                    generation: None,
                    token: sha256(name.as_bytes()),
                    address: address.parse().unwrap(),
                    headers: HeaderMap::new(),
                })
                .collect(),
            managed_vms: None,
            models: None,
            budget: None,
            dlp: None,
            log: tempfile::tempfile().unwrap(),
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            admission: Admission::new(Duration::from_millis(250)),
        });
        let request = |guest, body| {
            let index = if guest == "demo" { 2 } else { 3 };
            let remote = ConnectInfo(SocketAddr::from(([127, 0, 0, index], 40000)));
            let request = Request::builder()
                .method(Method::POST)
                .uri("/chat")
                .header(header::AUTHORIZATION, format!("Bearer {guest}"))
                .body(body)
                .unwrap();
            handle(State(app.clone()), remote, request)
        };
        let polls = Arc::new(AtomicUsize::new(0));
        let slow = || {
            let polls = polls.clone();
            Body::from_stream(stream::poll_fn(move |_| {
                polls.fetch_add(1, Ordering::SeqCst);
                std::task::Poll::<Option<Result<Bytes, io::Error>>>::Pending
            }))
        };
        let first = tokio::spawn(request("demo", slow()));
        let second = tokio::spawn(request("demo", slow()));
        tokio::time::timeout(Duration::from_millis(150), async {
            while polls.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(app.admission.requests.available_permits(), 2);

        let other = request("other", Body::from("{}")).await;
        assert_eq!(other.status(), StatusCode::OK);
        assert_eq!(app.admission.requests.available_permits(), 1);
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert_eq!(second.await.unwrap().status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(app.admission.requests.available_permits(), 3);
        assert_eq!(
            to_bytes(other.into_body(), SSE_LIMIT).await.unwrap(),
            "data: [DONE]\n\n"
        );
        assert_eq!(app.admission.requests.available_permits(), 4);

        let first = request("demo", Body::from("{}")).await;
        let second = request("demo", Body::from("{}")).await;
        tokio::time::pause();
        let busy = request("demo", slow()).await;
        tokio::time::resume();
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(busy.headers()[header::RETRY_AFTER], "1");
        drop(first);
        drop(second);
        assert_eq!(app.admission.requests.available_permits(), 4);
        let large = Body::from(vec![b'x'; BODY_LIMIT + 1]);
        assert_eq!(
            request("demo", large).await.status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(app.admission.requests.available_permits(), 4);
        task.abort();
    }

    #[tokio::test]
    async fn managed_guest_reaches_the_default_model() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let vms = tempfile::tempdir().unwrap();
        let vm = vms.path().join("demo");
        std::fs::create_dir(&vm).unwrap();
        let token = super::super::managed::token("demo").unwrap();
        crate::platform::write_json(
            &vm.join("vm.json"),
            &json!({
                "name": "demo", "class": "member", "slot": 0,
                "guest": "172.16.0.2", "gateway": "172.16.0.1",
                "managed_model_proxy": true,
                "model_proxy_token_sha256": sha256(token.as_bytes())
            }),
        )
        .unwrap();
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_url = format!("http://{}", upstream.local_addr().unwrap());
        let server = Router::new().route(
            "/",
            axum::routing::post(|body: Bytes| async move {
                axum::Json(serde_json::from_slice::<Value>(&body).unwrap())
            }),
        );
        let task = tokio::spawn(async move { axum::serve(upstream, server).await.unwrap() });
        let app = Arc::new(Proxy {
            routes: BTreeMap::from([(
                "/chat".into(),
                Route {
                    name: "test".into(),
                    method: Method::POST,
                    upstream: upstream_url,
                    managed_default_model: Some("deepseek-flash".into()),
                    bearer: true,
                    headers: HeaderMap::new(),
                    forward: Vec::new(),
                },
            )]),
            guests: Vec::new(),
            managed_vms: Some(vms.path().into()),
            models: None,
            budget: None,
            dlp: None,
            log: tempfile::tempfile().unwrap(),
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            admission: Admission::new(BODY_DEADLINE),
        });
        let request = |model| {
            Request::builder()
                .method(Method::POST)
                .uri("/chat")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(json!({"model": model}).to_string()))
                .unwrap()
        };
        let guest = ConnectInfo("172.16.0.2:40000".parse().unwrap());
        let response = handle(State(app.clone()), guest, request("some-other-model")).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = handle(
            State(app),
            guest,
            request(super::super::managed::CLIENT_MODEL),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["model"],
            "deepseek-flash"
        );
        task.abort();
    }
}
