use super::{
    budget::{self, Budget},
    optional_number, tls_paths,
};
use crate::{cli::Failure, identity::sha256};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::stream;
use jiff::Timestamp;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const BODY_LIMIT: usize = 32 * 1024 * 1024;
const JSON_LIMIT: usize = 4 * 1024 * 1024;
const SSE_LIMIT: usize = 1024 * 1024;

struct Route {
    name: String,
    method: Method,
    upstream: String,
    bearer: bool,
    headers: HeaderMap,
    forward: Vec<HeaderName>,
}

struct Guest {
    name: String,
    token: String,
    address: IpAddr,
    headers: HeaderMap,
}

struct Proxy {
    routes: BTreeMap<String, Route>,
    guests: Vec<Guest>,
    models: Option<Value>,
    budget: Option<Budget>,
    log: File,
    client: reqwest::Client,
}

pub(super) fn serve(config: &Value, host: &str, port: u16) -> Result<u8, String> {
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
        models: config
            .get("models")
            .filter(|models| !models.is_null())
            .cloned(),
        budget,
        log: budget::append(log_path).map_err(|_| "cannot open model proxy log")?,
        client,
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot initialize model proxy runtime")?;
    let listener = TcpListener::bind((host, port))
        .map_err(|error| format!("cannot bind {host}:{port}: {error}"))?;
    eprintln!(
        "model-proxy: listening on {host}:{port}, {} VMs, {} routes, tls {}",
        app.guests.len(),
        app.routes.len(),
        if config["tls"].is_null() { "off" } else { "on" }
    );
    let router = Router::new().fallback(handle).with_state(app);
    let serve = router.into_make_service_with_connect_info::<SocketAddr>();
    runtime.block_on(async {
        if let Some((certificate, key)) = tls_paths(&config["tls"])? {
            let open = |path| File::open(path).map_err(|_| "cannot open TLS cert/key");
            let tls = crate::gateway::tls(open(certificate)?, open(key)?)
                .map_err(|error: Failure| error.message)?;
            let tls = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(tls));
            tokio::select! {
                result = axum_server::from_tcp_rustls(listener, tls).serve(serve) => result,
                signal = crate::platform::shutdown_signal() => signal,
            }
        } else {
            tokio::select! {
                result = axum_server::from_tcp(listener).serve(serve) => result,
                signal = crate::platform::shutdown_signal() => signal,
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
fn find_guest<'a>(app: &'a Proxy, request: &Request, bearer: bool) -> Option<&'a Guest> {
    let get = |name| request.headers().get(name)?.to_str().ok();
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
    matched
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
    let Some(guest) = find_guest(&app, &request, route.bearer) else {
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
    let (parts, body) = request.into_parts();
    let Ok(body) = to_bytes(body, BODY_LIMIT).await else {
        return (StatusCode::PAYLOAD_TOO_LARGE, "request is too large\n").into_response();
    };
    let payload: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let model: Option<String> = payload["model"]
        .as_str()
        .map(|model| model.chars().take(256).collect());
    let mut accounting = Accounting {
        app: app.clone(),
        started,
        reservation: None,
        record: json!({
            "ts":budget::timestamp(), "request_id":id, "vm":guest.name, "route":route.name, "model":model,
            "upstream_status":null, "duration_ms":0,"usage":null,"uncertain":false,
        }),
        end: false,
    };
    if let Some(policies) = &app.models {
        let issue = match model.as_deref() {
            None | Some("") => Some((
                StatusCode::BAD_REQUEST,
                "model_missing",
                json!({"error":"model_missing"}),
            )),
            Some(model)
                if !policies["allow"][model].as_array().is_some_and(|names| {
                    names.iter().any(|name| name == "*" || name == &guest.name)
                }) =>
            {
                Some((
                    StatusCode::FORBIDDEN,
                    "model_not_allowed",
                    json!({"error":"model_not_allowed","model":model}),
                ))
            }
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
    if let Some(budget) = &app.budget {
        match budget.reserve(
            &guest.name,
            model.as_deref(),
            &payload,
            body.len(),
            &id,
            Timestamp::now(),
        ) {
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
    for header in &route.forward {
        if let Some(value) = parts.headers.get(header) {
            headers.insert(header, value.clone());
        }
    }
    for (name, value) in route.headers.iter().chain(guest.headers.iter()) {
        headers.insert(name, value.clone());
    }
    let mut send = app
        .client
        .request(route.method.clone(), &route.upstream)
        .headers(headers);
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
    let headers: HeaderMap = [
        header::CONTENT_TYPE,
        header::CONTENT_ENCODING,
        header::CACHE_CONTROL,
    ]
    .into_iter()
    .filter_map(|name| Some((name.clone(), upstream.headers().get(&name)?.clone())))
    .collect();
    let state = ResponseStream {
        upstream,
        accounting,
        usage: Usage::new(streaming),
        failed: false,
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
