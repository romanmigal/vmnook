use super::{
    authority, canonical_origin, form::AccountPage, one_header, origin, read_config, setup,
    single_cookie,
};
use crate::{
    cli::{Failure, Result},
    identity::{
        self,
        sessions::{Identity, SharedSession, TTL_SECONDS, session_cookie_name, verify_password},
    },
    inspect::vm_name,
    platform::{self, Host},
};
use axum::{
    Form, Router,
    body::to_bytes,
    extract::{ConnectInfo, DefaultBodyLimit, FromRequest, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::{Arg, ArgMatches, Command, value_parser};
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::sync::Semaphore;

mod terminal;

pub(crate) const UNIT: &str = "vmnook-gateway-portal.service";
pub(super) const DEFAULT_PORT: u16 = 8440;
pub(super) const ADMIN_VM: &str = "adm";
const PORTAL_COOKIE: &str = "__Host-VMNook-Portal";
const ADMIN_BODY_LIMIT: usize = 96 << 10;
const ADMIN_IDENTITY_LIMIT: usize = 8 << 10;

#[derive(Clone, Copy)]
enum AdminAsset {
    Html,
    Js,
    Css,
}

struct AdminSession {
    operator: String,
    session: String,
    target: Endpoint,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignIn {
    // Older, already open login forms can still submit a VM.
    vm: Option<String>,
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    vm: String,
}

struct Endpoint {
    url: String,
    hostname: String,
    socket: SocketAddr,
    certificate: PathBuf,
    key: PathBuf,
}

impl Endpoint {
    fn read(directory: &Path, name: &str) -> Option<Self> {
        if !vm_name(name) {
            return None;
        }
        let file =
            platform::open_owned(&directory.join(format!("{name}.json")), 0o022, true).ok()?;
        let config = read_config(file).ok()?;
        let url = config["origin"].as_str()?;
        let (hostname, port) = origin(url)?;
        let address: Ipv4Addr = config["listen"].as_str()?.parse().ok()?;
        if address.is_unspecified()
            || address.is_broadcast()
            || !hostname
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
            || hostname.parse::<Ipv4Addr>().is_ok_and(|ip| ip != address)
        {
            return None;
        }
        Some(Self {
            url: canonical_origin(&hostname, port),
            hostname,
            socket: (address, port).into(),
            certificate: config["certificate"].as_str()?.into(),
            key: config["key"].as_str()?.into(),
        })
    }
}

struct Portal {
    directory: PathBuf,
    hostname: String,
    socket: SocketAddr,
    origin: String,
    logins: Arc<Semaphore>,
}

pub fn command() -> Command {
    Command::new("harness-portal")
        .arg(
            Arg::new("config-dir")
                .long("config-dir")
                .default_value("/etc/harness-gateway")
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("port")
                .long("port")
                .default_value(DEFAULT_PORT.to_string())
                .value_parser(value_parser!(u16).range(1..)),
        )
}

pub fn dispatch(args: &ArgMatches) -> Result<u8> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(Failure::usage("Run the Gateway portal as root"));
    }
    let directory = args.get_one::<PathBuf>("config-dir").unwrap();
    let port = *args.get_one::<u16>("port").unwrap();
    let mut names = fs::read_dir(directory)?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .collect::<Vec<_>>();
    names.sort();
    let (anchor, tls_config) = names
        .iter()
        .filter_map(|filename| filename.strip_suffix(".json"))
        .find_map(|name| {
            let endpoint = Endpoint::read(directory, name)?;
            let config = platform::open_owned(&endpoint.certificate, 0o022, false)
                .map_err(Failure::from)
                .and_then(|cert| setup::gateway_certificates(cert, &endpoint.hostname))
                .and_then(|chain| {
                    super::tls_from_chain(chain, platform::open_owned(&endpoint.key, 0o077, true)?)
                });
            match config {
                Ok(config) => Some((endpoint, config)),
                Err(error) => {
                    eprintln!("Skipping Gateway {name} for portal TLS: {}", error.message);
                    None
                }
            }
        })
        .ok_or_else(|| {
            Failure::refused("Configure a Gateway with usable TLS before starting the portal")
        })?;
    let socket = SocketAddr::new(anchor.socket.ip(), port);
    let tls = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(tls_config));
    let listener = crate::gateway::http_listener(socket).map_err(|error| {
        Failure::failed(format!(
            "Cannot bind the Gateway portal to {socket}: {error}"
        ))
    })?;
    let origin = canonical_origin(&anchor.hostname, port);
    let app = Arc::new(Portal {
        directory: directory.clone(),
        hostname: anchor.hostname,
        socket,
        origin,
        logins: Arc::new(Semaphore::new(2)),
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let router = Router::new()
            .fallback(handle)
            .layer(DefaultBodyLimit::max(16 << 10))
            .with_state(app.clone());
        let shutdown = axum_server::Handle::new();
        let server = super::http_server(axum_server::from_tcp_rustls(listener, tls)?)
            .handle(shutdown.clone())
            .serve(router.into_make_service_with_connect_info::<SocketAddr>());
        tokio::pin!(server);
        println!("Gateway sign-in URL: {}", app.origin);
        platform::service_ready()?;
        tokio::select! {
            result = &mut server => result?,
            result = platform::shutdown_signal() => {
                result?;
                shutdown.graceful_shutdown(Some(Duration::from_secs(10)));
                server.await?;
            }
        }
        Ok(0)
    })
}

pub(crate) fn start_if_enabled(host: &Host) {
    if host.units.join(UNIT).is_file()
        && platform::run(
            &host.systemctl,
            &["is-enabled", "--quiet", UNIT],
            Duration::from_secs(5),
        )
        .is_ok_and(|result| result.status.success())
    {
        let _ = platform::run(
            &host.systemctl,
            &["start", "--no-block", UNIT],
            Duration::from_secs(5),
        );
    }
}

async fn handle(
    State(portal): State<Arc<Portal>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let mut response = route(&portal, remote, request).await;
    let headers = response.headers_mut();
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        // A form with no-referrer sends Origin: null even on a same-origin POST.
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn portal_target(portal: &Portal, name: &str) -> Option<Endpoint> {
    Endpoint::read(&portal.directory, name).filter(|target| {
        target.hostname == portal.hostname
            && target.socket.ip() == portal.socket.ip()
            && target.socket.port() != portal.socket.port()
    })
}

async fn route(portal: &Portal, remote: SocketAddr, request: Request) -> Response {
    let host = authority(&request);
    if host != portal.origin.strip_prefix("https://") {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    if request.uri().query().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    if let Some((mime, bytes)) = shortcut_asset(&path) {
        if !matches!(method, Method::GET | Method::HEAD) {
            return method_not_allowed("GET, HEAD");
        }
        return (
            [
                (header::CONTENT_TYPE, mime),
                (header::CACHE_CONTROL, "public, max-age=86400"),
            ],
            bytes,
        )
            .into_response();
    }
    let login = AccountPage::Portal(&portal.hostname);
    match (&method, path.as_str()) {
        (&Method::GET, "/") => return workspaces(portal, request.headers()),
        (&Method::GET, "/login") => return login.render(StatusCode::OK),
        (&Method::POST, "/login" | "/open" | "/logout") => (),
        (_, "/" | "/login" | "/open" | "/logout") => {
            return StatusCode::METHOD_NOT_ALLOWED.into_response();
        }
        (&Method::GET, "/admin") => return admin_asset(portal, request, AdminAsset::Html).await,
        (&Method::GET, "/admin.js") => return admin_asset(portal, request, AdminAsset::Js).await,
        (&Method::GET, "/admin.css") => return admin_asset(portal, request, AdminAsset::Css).await,
        (&Method::GET, "/admin/terminal") => return terminal::upgrade(portal, request).await,
        (&Method::POST, "/admin") => return admin_post(portal, request).await,
        (_, "/admin") => return method_not_allowed("GET, POST"),
        (_, "/admin.js" | "/admin.css" | "/admin/terminal") => return method_not_allowed("GET"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    }
    if !strict_origin(request.headers(), &portal.origin) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if one_header(request.headers(), header::CONTENT_TYPE.as_str()).is_none() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let token = single_cookie(request.headers(), PORTAL_COOKIE);
    if path == "/logout" {
        if let Some(token) = token
            && SharedSession::from_portal(&token, &portal.origin).is_some()
            && SharedSession::sign_out(&token).is_err()
        {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        return redirect_with_cookie("/login", PORTAL_COOKIE, "", 0);
    }
    if path == "/open" {
        let selection = match form::<Selection>(request).await {
            Ok(values) => values,
            Err(status) => return status.into_response(),
        };
        return open_workspace(
            portal,
            remote,
            token.as_deref().unwrap_or_default(),
            &selection.vm,
        );
    }
    portal_login(portal, remote, token, request).await
}

async fn portal_login(
    portal: &Portal,
    remote: SocketAddr,
    token: Option<String>,
    request: Request,
) -> Response {
    let login = AccountPage::Portal(&portal.hostname);
    let values = match form::<SignIn>(request).await {
        Ok(values) => values,
        Err(status) => return status.into_response(),
    };
    let denied = || login.render(StatusCode::UNAUTHORIZED);
    let unavailable = || login.render(StatusCode::SERVICE_UNAVAILABLE);
    if !identity::valid_name(&values.username)
        || values.password.is_empty()
        || values.password.chars().count() > 1024
    {
        return denied();
    }
    let Ok(slot) = portal.logins.clone().try_acquire_owned() else {
        return unavailable();
    };
    let Some(users) = identity::read_users(&portal.directory.join("users.yaml")) else {
        return unavailable();
    };
    let account = users
        .iter()
        .find(|(name, _)| name == &values.username)
        .map(|(_, record)| record);
    // Keep single-VM logins, including adm, on the pinned Gateway path.
    // Unknown users still pay the normal password verification cost.
    let reply = if let Some([vm]) = account.map(|account| account.vms.as_slice())
        && values.vm.as_ref().is_none_or(|requested| requested == vm)
        && let Some(target) = portal_target(portal, vm)
    {
        let mut reply = match sign_in(target, vm, &values).await {
            Ok(reply) => reply,
            Err(StatusCode::UNAUTHORIZED) => return denied(),
            Err(_) => return unavailable(),
        };
        if vm == ADMIN_VM && crate::admin::web_operator().as_deref() == Some(&values.username) {
            reply.headers_mut().insert(
                header::LOCATION,
                HeaderValue::from_str(&format!("{}/admin", portal.origin)).unwrap(),
            );
        }
        signed_in(vm, &values.username, remote);
        reply
    } else {
        let name = values.username.clone();
        let verified = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            verify_password(&users, &name, &values.password).cloned()
        })
        .await;
        let account = match verified {
            Ok(Ok(account)) => account,
            Ok(Err(denied_login)) => {
                crate::audit::emit_as(
                    "auth.refused",
                    "host",
                    denied_login.principal.as_deref().unwrap_or("unknown"),
                    "refused",
                    Some("bad_password"),
                    json!({"source":remote.ip()}),
                );
                return denied();
            }
            Err(_) => return unavailable(),
        };
        if account.vms.len() < 2 || values.vm.as_ref().is_some_and(|name| !account.allows(name)) {
            return denied();
        }
        let Ok(new_token) = SharedSession::create(&portal.origin, &values.username, &account)
        else {
            return unavailable();
        };
        signed_in("host", &values.username, remote);
        redirect_with_cookie("/", PORTAL_COOKIE, &new_token, TTL_SECONDS)
    };
    if let Some(token) = token
        && SharedSession::from_portal(&token, &portal.origin).is_some()
    {
        let _ = SharedSession::sign_out(&token);
    }
    reply
}

async fn form<T: serde::de::DeserializeOwned + Send>(
    request: Request,
) -> std::result::Result<T, StatusCode> {
    match tokio::time::timeout(
        Duration::from_secs(super::LOGIN_BODY_SECONDS),
        Form::<T>::from_request(request, &()),
    )
    .await
    {
        Ok(Ok(Form(values))) => Ok(values),
        Ok(Err(_)) => Err(StatusCode::BAD_REQUEST),
        Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
    }
}

fn signed_in(vm: &str, user: &str, remote: SocketAddr) {
    crate::audit::emit_as(
        "auth.portal_signed_in",
        vm,
        user,
        "ok",
        None,
        json!({"source":remote.ip()}),
    );
}

fn redirect_with_cookie(location: &str, name: &str, value: &str, age: u64) -> Response {
    let mut reply = StatusCode::SEE_OTHER.into_response();
    let cookie =
        format!("{name}={value}; HttpOnly; Max-Age={age}; Path=/; SameSite=Strict; Secure");
    reply
        .headers_mut()
        .insert(header::LOCATION, HeaderValue::from_str(location).unwrap());
    reply
        .headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    reply
}

fn workspaces(portal: &Portal, headers: &HeaderMap) -> Response {
    use std::fmt::Write;
    let login = AccountPage::Portal(&portal.hostname);
    let Some(session) = single_cookie(headers, PORTAL_COOKIE)
        .and_then(|token| SharedSession::from_portal(&token, &portal.origin))
    else {
        return login.render(StatusCode::OK);
    };
    let Some(users) = identity::read_users(&portal.directory.join("users.yaml")) else {
        return login.render(StatusCode::SERVICE_UNAVAILABLE);
    };
    let host = Host::default();
    let mut buttons = String::new();
    for vm in session.workspaces(&users) {
        if portal_target(portal, vm).is_none() {
            continue;
        }
        let label = escape_html(&crate::inspect::display_name(&host, vm));
        let state = match crate::lifecycle::web::state(&host, vm)
            .ok()
            .as_ref()
            .and_then(|row| row["phase"].as_str())
        {
            Some("running") => "Running",
            Some("suspended" | "saved") => "Sleeping",
            Some("stopped") => "Stopped",
            Some("starting" | "restoring" | "resuming") => "Starting",
            Some("saving") => "Saving",
            _ => "Open workspace",
        };
        write!(buttons, r#"<button type="submit" name="vm" value="{vm}"><span>{label}<small>{state}</small></span><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 12h16m-7-7 7 7-7 7"/></svg></button>"#).unwrap();
    }
    if buttons.is_empty() {
        return login.render(StatusCode::UNAUTHORIZED);
    }
    let choices = format!(
        r#"<form class="workspaces" method="post" action="/open" target="_blank" rel="noopener">{buttons}</form>"#
    );
    AccountPage::Workspaces {
        host: &portal.hostname,
        user: &session.principal,
        choices: &choices,
    }
    .render(StatusCode::OK)
}

fn open_workspace(portal: &Portal, remote: SocketAddr, token: &str, vm: &str) -> Response {
    let Some(session) = SharedSession::from_portal(token, &portal.origin) else {
        return AccountPage::Portal(&portal.hostname).render(StatusCode::UNAUTHORIZED);
    };
    let Some(target) = portal_target(portal, vm) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let Ok(gateway) = Identity::open(
        &portal.directory.join("users.yaml"),
        &portal.directory.join("session.key"),
        &target.url,
        vm,
    ) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok((value, age)) = session.issue(token, &gateway) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    signed_in(vm, &session.principal, remote);
    redirect_with_cookie(
        &format!("{}/", target.url),
        &gateway.cookie_name,
        &value,
        age,
    )
}

// Some launchers fetch icons outside the browser's TLS trust context. Embed the
// PNGs so adding a shortcut does not depend on another connection to the portal.
const TOUCH_ICON: &[u8] = include_bytes!("portal/apple-touch-icon.png");
const LARGE_ICON: &[u8] = include_bytes!("portal/icon-512.png");
pub(super) static TOUCH_ICON_URL: LazyLock<String> = LazyLock::new(|| png_url(TOUCH_ICON));
static MANIFEST: LazyLock<String> = LazyLock::new(|| {
    include_str!("portal/manifest.webmanifest")
        .replace("__ICON_192__", &TOUCH_ICON_URL)
        .replace("__ICON_512__", &png_url(LARGE_ICON))
});

fn png_url(png: &[u8]) -> String {
    format!("data:image/png;base64,{}", STANDARD.encode(png))
}

fn shortcut_asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    Some(match path {
        "/apple-touch-icon.png" => ("image/png", TOUCH_ICON),
        "/icon-512.png" => ("image/png", LARGE_ICON),
        "/favicon.ico" => ("image/x-icon", include_bytes!("portal/favicon.ico")),
        "/vmnook.webmanifest" | "/manifest.webmanifest" => {
            ("application/manifest+json", MANIFEST.as_bytes())
        }
        _ => return None,
    })
}

fn pinned_client(target: &Endpoint) -> std::result::Result<reqwest::Client, StatusCode> {
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    let file = platform::open_owned(&target.certificate, 0o022, false).map_err(|_| unavailable)?;
    let leaf = setup::gateway_certificates(file, &target.hostname)
        .map_err(|_| unavailable)?
        .remove(0);
    reqwest::Client::builder()
        .no_proxy()
        .resolve(&target.hostname, target.socket)
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .use_preconfigured_tls(setup::pinned_tls(leaf))
        .build()
        .map_err(|_| unavailable)
}

async fn sign_in(
    target: Endpoint,
    vm: &str,
    values: &SignIn,
) -> std::result::Result<Response, StatusCode> {
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    let client = pinned_client(&target)?;
    let upstream = client
        .post(format!("{}/login", target.url))
        .header(header::HOST, target.url.strip_prefix("https://").unwrap())
        .header(header::ORIGIN, &target.url)
        .form(&[
            ("username", &values.username),
            ("password", &values.password),
        ])
        .send()
        .await
        .map_err(|_| unavailable)?;
    if matches!(
        upstream.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if upstream.status() != StatusCode::SEE_OTHER
        || upstream
            .headers()
            .get(header::LOCATION)
            .is_none_or(|value| value != "/")
    {
        return Err(unavailable);
    }
    let name = session_cookie_name(&target.url, vm).ok_or(unavailable)?;
    let cookies = upstream.headers().get_all(header::SET_COOKIE);
    let mut cookies = cookies.iter();
    let cookie = cookies.next().ok_or(unavailable)?;
    if cookies.next().is_some()
        || !cookie
            .to_str()
            .is_ok_and(|value| value.split_once('=').is_some_and(|(key, _)| key == name))
    {
        return Err(unavailable);
    }
    let mut reply = StatusCode::SEE_OTHER.into_response();
    reply.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(&format!("{}/", target.url)).map_err(|_| unavailable)?,
    );
    reply
        .headers_mut()
        .insert(header::SET_COOKIE, cookie.clone());
    Ok(reply)
}

fn method_not_allowed(allow: &'static str) -> Response {
    let mut reply = StatusCode::METHOD_NOT_ALLOWED.into_response();
    reply
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static(allow));
    reply
}

pub(super) fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#x27;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn render_admin_html(workspace_origin: &str) -> String {
    let escaped = escape_html(workspace_origin.trim_end_matches('/'));
    include_str!("../admin/index.html").replace("__WORKSPACE_ORIGIN__", &escaped)
}

fn admin_security(reply: &mut Response, workspace_origin: &str, portal_origin: &str) {
    let workspace_origin = workspace_origin.trim_end_matches('/');
    let authority = portal_origin.trim_start_matches("https://");
    reply.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&format!(
            "default-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' wss://{authority}; frame-src {workspace_origin}; frame-ancestors 'none'; base-uri 'none'"
        ))
        .expect("validated workspace origin"),
    );
    reply
        .headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    reply.headers_mut().insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
}

fn admin_json_error(status: StatusCode, message: &str) -> Response {
    let body = serde_json::to_vec(&json!({"error": message})).unwrap_or_default();
    let mut reply = (status, body).into_response();
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    reply
}

fn status_message(status: StatusCode) -> &'static str {
    match status {
        StatusCode::UNAUTHORIZED => "Unauthorized",
        StatusCode::FORBIDDEN => "Forbidden",
        StatusCode::NOT_FOUND => "Not found",
        StatusCode::PAYLOAD_TOO_LARGE => "Request body too large",
        StatusCode::UNSUPPORTED_MEDIA_TYPE => "Expected application/json",
        _ => "Admin temporarily unavailable",
    }
}

fn strict_origin(headers: &HeaderMap, expected: &str) -> bool {
    one_header(headers, header::ORIGIN.as_str()) == Some(expected)
}

fn strict_json_type(headers: &HeaderMap) -> bool {
    let Some(value) = one_header(headers, header::CONTENT_TYPE.as_str()) else {
        return false;
    };
    let mut parts = value.split(';');
    if !parts
        .next()
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
    {
        return false;
    }
    match parts.next() {
        None => true,
        Some(parameter) => {
            parameter.trim().eq_ignore_ascii_case("charset=utf-8") && parts.next().is_none()
        }
    }
}

fn fetch_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return Some(None);
    }
    Some(value.to_str().ok())
}

fn strict_fetch(headers: &HeaderMap) -> bool {
    if let Some(site) = fetch_header(headers, "sec-fetch-site")
        && site != Some("same-origin")
    {
        return false;
    }
    if let Some(mode) = fetch_header(headers, "sec-fetch-mode")
        && !mode.is_some_and(|mode| matches!(mode, "cors" | "same-origin"))
    {
        return false;
    }
    if let Some(destination) = fetch_header(headers, "sec-fetch-dest")
        && destination != Some("empty")
    {
        return false;
    }
    true
}

async fn admin_session(
    portal: &Portal,
    headers: &HeaderMap,
) -> std::result::Result<AdminSession, StatusCode> {
    let target = portal_target(portal, ADMIN_VM).ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let cookie_name =
        session_cookie_name(&target.url, ADMIN_VM).ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let token = single_cookie(headers, &cookie_name).ok_or(StatusCode::UNAUTHORIZED)?;
    let operator = crate::admin::web_operator().ok_or(StatusCode::NOT_FOUND)?;
    verify_admin_identity(&target, &cookie_name, &token, &operator).await?;
    Ok(AdminSession {
        operator,
        session: identity::sha256(token.as_bytes()),
        target,
    })
}

async fn verify_admin_identity(
    target: &Endpoint,
    cookie_name: &str,
    token: &str,
    operator: &str,
) -> std::result::Result<(), StatusCode> {
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    let client = pinned_client(target).map_err(|_| unavailable)?;
    let authority = target.url.strip_prefix("https://").ok_or(unavailable)?;
    let mut upstream = client
        .get(format!("{}/_vmnook/admin-identity", target.url))
        .header(header::HOST, authority)
        .header(header::COOKIE, format!("{cookie_name}={token}"))
        .send()
        .await
        .map_err(|_| unavailable)?;
    match upstream.status() {
        StatusCode::OK => (),
        StatusCode::UNAUTHORIZED => return Err(StatusCode::UNAUTHORIZED),
        StatusCode::FORBIDDEN => return Err(StatusCode::FORBIDDEN),
        _ => return Err(unavailable),
    }
    let mut body = Vec::new();
    while let Some(chunk) = upstream.chunk().await.map_err(|_| unavailable)? {
        if body.len().saturating_add(chunk.len()) > ADMIN_IDENTITY_LIMIT {
            return Err(unavailable);
        }
        body.extend_from_slice(&chunk);
    }
    let identity: Value = serde_json::from_slice(&body).map_err(|_| unavailable)?;
    if identity.get("vm").and_then(Value::as_str) != Some(ADMIN_VM)
        || identity.get("operator").and_then(Value::as_str) != Some(operator)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

async fn admin_asset(portal: &Portal, request: Request, asset: AdminAsset) -> Response {
    let session = match admin_session(portal, request.headers()).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let workspace_origin = session.target.url.trim_end_matches('/');
    if super::origin(workspace_origin).is_none() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let (content_type, body) = match asset {
        AdminAsset::Html => (
            "text/html; charset=utf-8",
            render_admin_html(workspace_origin),
        ),
        AdminAsset::Js => (
            "text/javascript; charset=utf-8",
            concat!(
                "/*! ",
                include_str!("../admin/vendor/xterm.LICENSE"),
                " */\n",
                include_str!("../admin/vendor/xterm.js"),
                "\n;\n",
                "/*! ",
                include_str!("../admin/vendor/addon-fit.LICENSE"),
                " */\n",
                include_str!("../admin/vendor/addon-fit.js"),
                "\n;\n",
                include_str!("../admin/admin.js")
            )
            .to_owned(),
        ),
        AdminAsset::Css => (
            "text/css; charset=utf-8",
            concat!(
                include_str!("../admin/vendor/xterm.css"),
                "\n",
                include_str!("../admin/admin.css")
            )
            .to_owned(),
        ),
    };
    let mut reply = (StatusCode::OK, body).into_response();
    reply
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    admin_security(&mut reply, workspace_origin, &portal.origin);
    reply
}

async fn admin_post(portal: &Portal, request: Request) -> Response {
    let headers = request.headers().clone();
    if !strict_origin(&headers, &portal.origin) || !strict_fetch(&headers) {
        return admin_json_error(StatusCode::FORBIDDEN, status_message(StatusCode::FORBIDDEN));
    }
    if !strict_json_type(&headers) || headers.contains_key(header::CONTENT_ENCODING) {
        return admin_json_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            status_message(StatusCode::UNSUPPORTED_MEDIA_TYPE),
        );
    }
    // Revalidate the live login after receiving the complete request. A
    // stalled upload must not keep an old session authorized.
    let body = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        to_bytes(request.into_body(), ADMIN_BODY_LIMIT),
    )
    .await
    {
        Ok(Ok(body)) => body.to_vec(),
        Ok(Err(_)) => return admin_json_error(StatusCode::PAYLOAD_TOO_LARGE, "Request too large"),
        Err(_) => return admin_json_error(StatusCode::REQUEST_TIMEOUT, "Request timed out"),
    };
    let session = match admin_session(portal, &headers).await {
        Ok(session) => session,
        Err(status) => return admin_json_error(status, status_message(status)),
    };
    let workspace_origin = session.target.url.trim_end_matches('/').to_owned();
    if super::origin(&workspace_origin).is_none() {
        return admin_json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            status_message(StatusCode::SERVICE_UNAVAILABLE),
        );
    }
    let AdminSession {
        operator, session, ..
    } = session;
    let result =
        tokio::task::spawn_blocking(move || crate::admin::web(&operator, &session, &body)).await;
    let mut reply = match result {
        Ok(Ok(body)) => {
            let mut reply = (StatusCode::OK, body).into_response();
            reply.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            reply
        }
        Ok(Err(error)) => {
            let status = if error.is_refused() {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            };
            admin_json_error(status, &error.message)
        }
        Err(_) => admin_json_error(StatusCode::INTERNAL_SERVER_ERROR, "Admin request failed"),
    };
    admin_security(&mut reply, &workspace_origin, &portal.origin);
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, Bytes};
    use std::os::unix::fs::PermissionsExt;

    fn test_portal() -> (tempfile::TempDir, Portal) {
        let directory = tempfile::tempdir().unwrap();
        let config = json!({
            "origin": "https://localhost:9443",
            "listen": "127.0.0.1",
            "certificate": "/nonexistent/host.crt",
            "key": "/nonexistent/host.key",
        });
        let path = directory.path().join("adm.json");
        fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let portal = Portal {
            directory: directory.path().to_owned(),
            hostname: "localhost".into(),
            socket: "127.0.0.1:8440".parse().unwrap(),
            origin: "https://localhost:8440".into(),
            logins: Arc::new(Semaphore::new(2)),
        };
        (directory, portal)
    }

    fn admin_request(method: Method, path: &str) -> axum::http::request::Builder {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "localhost:8440")
    }

    async fn response_status(portal: &Portal, request: Request) -> (StatusCode, HeaderMap, Bytes) {
        let response = route(portal, "127.0.0.1:1".parse().unwrap(), request).await;
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, headers, body)
    }

    #[tokio::test(start_paused = true)]
    async fn sign_in_rejects_ambiguous_headers_and_stalled_bodies() {
        let (_dir, portal) = test_portal();
        let login = || {
            admin_request(Method::POST, "/login")
                .header(header::ORIGIN, &portal.origin)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        };
        for (key, value, expected) in [
            (
                header::ORIGIN,
                "https://other.invalid",
                StatusCode::FORBIDDEN,
            ),
            (
                header::HOST,
                "other.invalid",
                StatusCode::MISDIRECTED_REQUEST,
            ),
            (header::CONTENT_TYPE, "text/plain", StatusCode::BAD_REQUEST),
        ] {
            let req = login().header(key, value).body(Body::empty()).unwrap();
            assert_eq!(response_status(&portal, req).await.0, expected);
        }
        let req = login()
            .uri("https://other.invalid/login")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            response_status(&portal, req).await.0,
            StatusCode::MISDIRECTED_REQUEST
        );
        let chunks = futures_util::stream::pending::<std::io::Result<Bytes>>();
        let req = login().body(Body::from_stream(chunks)).unwrap();
        assert_eq!(
            response_status(&portal, req).await.0,
            StatusCode::REQUEST_TIMEOUT
        );
    }

    #[tokio::test]
    async fn admin_assets_are_closed_to_unauthenticated_and_duplicate_cookies() {
        let (_directory, portal) = test_portal();
        let name = session_cookie_name("https://localhost:9443", ADMIN_VM).unwrap();
        for path in ["/admin", "/admin.js", "/admin.css"] {
            let (status, _, body) = response_status(
                &portal,
                admin_request(Method::GET, path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(body.is_empty());

            let (status, _, _) = response_status(
                &portal,
                admin_request(Method::GET, path)
                    .header(header::COOKIE, "other=value")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);

            let duplicate = format!("{name}=one; {name}=two");
            let (status, _, _) = response_status(
                &portal,
                admin_request(Method::GET, path)
                    .header(header::COOKIE, format!("{name}=one"))
                    .header(header::COOKIE, format!("{name}=two"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);

            let (status, _, _) = response_status(
                &portal,
                admin_request(Method::GET, path)
                    .header(header::COOKIE, duplicate)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
    }

    #[tokio::test]
    async fn admin_post_rejects_ambiguous_and_cross_origin_requests() {
        let (_directory, portal) = test_portal();
        let origin = "https://localhost:8440";
        let cases = [
            (None, Some("application/json"), None, StatusCode::FORBIDDEN),
            (
                Some("null"),
                Some("application/json"),
                None,
                StatusCode::FORBIDDEN,
            ),
            (
                Some("https://localhost:9999"),
                Some("application/json"),
                None,
                StatusCode::FORBIDDEN,
            ),
            (
                Some("https://localhost:8440"),
                Some("application/json"),
                Some("cross-site"),
                StatusCode::FORBIDDEN,
            ),
            (Some(origin), None, None, StatusCode::UNSUPPORTED_MEDIA_TYPE),
            (
                Some(origin),
                Some("text/plain"),
                None,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                Some(origin),
                Some("application/json; charset=utf-16"),
                None,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
        ];
        for (request_origin, content_type, fetch_site, expected) in cases {
            let mut builder = admin_request(Method::POST, "/admin");
            if let Some(value) = request_origin {
                builder = builder.header(header::ORIGIN, value);
            }
            if let Some(value) = content_type {
                builder = builder.header(header::CONTENT_TYPE, value);
            }
            if let Some(value) = fetch_site {
                builder = builder.header("sec-fetch-site", value);
            }
            let (status, _, body) =
                response_status(&portal, builder.body(Body::from("{}")).unwrap()).await;
            assert_eq!(
                status, expected,
                "headers: {request_origin:?} {content_type:?} {fetch_site:?}"
            );
            assert!(serde_json::from_slice::<Value>(&body).unwrap()["error"].is_string());
        }

        let (status, _, _) = response_status(
            &portal,
            admin_request(Method::POST, "/admin")
                .header(header::ORIGIN, origin)
                .header(header::ORIGIN, "https://other.invalid")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, _, _) = response_status(
            &portal,
            admin_request(Method::POST, "/admin")
                .header(header::ORIGIN, origin)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let (status, _, _) = response_status(
            &portal,
            admin_request(Method::POST, "/admin")
                .header(header::ORIGIN, origin)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .header("sec-fetch-site", "cross-site")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn admin_post_is_closed_without_a_current_session() {
        let (_directory, portal) = test_portal();
        let builder = |cookie: Option<String>| {
            let mut request = admin_request(Method::POST, "/admin")
                .header(header::ORIGIN, "https://localhost:8440")
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .header("sec-fetch-mode", "cors")
                .header("sec-fetch-dest", "empty");
            if let Some(cookie) = cookie {
                request = request.header(header::COOKIE, cookie);
            }
            request.body(Body::from("{}")).unwrap()
        };
        let (status, headers, body) = response_status(&portal, builder(None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            headers[header::CONTENT_TYPE].to_str().unwrap(),
            "application/json"
        );
        assert_eq!(body.as_ref(), br#"{"error":"Unauthorized"}"#);

        let name = session_cookie_name("https://localhost:9443", ADMIN_VM).unwrap();
        let (status, _, _) =
            response_status(&portal, builder(Some(format!("{name}=one; {name}=two")))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn admin_routes_reject_wrong_host_query_and_methods() {
        let (_directory, portal) = test_portal();
        let (status, _, _) = response_status(
            &portal,
            Request::builder()
                .method(Method::GET)
                .uri("/admin")
                .header(header::HOST, "other.invalid:8440")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);

        let (status, _, _) = response_status(
            &portal,
            admin_request(Method::GET, "/admin?x=1")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, headers, _) = response_status(
            &portal,
            admin_request(Method::PUT, "/admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(headers[header::ALLOW].to_str().unwrap(), "GET, POST");

        let (status, headers, _) = response_status(
            &portal,
            admin_request(Method::DELETE, "/admin.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(headers[header::ALLOW].to_str().unwrap(), "GET");

        let (status, _, _) = response_status(
            &portal,
            admin_request(Method::GET, "/admin/extra")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[test]
    fn admin_html_replaces_placeholder_without_a_trailing_slash() {
        let html = render_admin_html("https://localhost:9443/");
        assert!(!html.contains("__WORKSPACE_ORIGIN__"));
        assert!(html.contains("https://localhost:9443"));
        assert!(!html.contains("https://localhost:9443/"));
        assert_eq!(escape_html("a&\"'<>"), "a&amp;&quot;&#x27;&lt;&gt;");
    }

    #[test]
    fn admin_security_headers_use_the_exact_workspace_origin() {
        let mut reply = StatusCode::OK.into_response();
        admin_security(
            &mut reply,
            "https://localhost:9443/",
            "https://localhost:8440",
        );
        assert_eq!(
            reply.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap(),
            "default-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' wss://localhost:8440; frame-src https://localhost:9443; frame-ancestors 'none'; base-uri 'none'"
        );
        assert_eq!(
            reply.headers()[header::X_FRAME_OPTIONS].to_str().unwrap(),
            "DENY"
        );
        assert_eq!(
            reply.headers()["cross-origin-resource-policy"]
                .to_str()
                .unwrap(),
            "same-origin"
        );
    }

    #[test]
    fn single_cookie_rejects_duplicates_and_malformed_headers() {
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, "other=1".parse().unwrap());
        headers.append(header::COOKIE, "session=value".parse().unwrap());
        assert_eq!(single_cookie(&headers, "session").as_deref(), Some("value"));
        headers.append(header::COOKIE, "session=second".parse().unwrap());
        assert_eq!(single_cookie(&headers, "session"), None);

        let mut malformed = HeaderMap::new();
        malformed.insert(header::COOKIE, "session".parse().unwrap());
        assert_eq!(single_cookie(&malformed, "session"), None);
    }
}
