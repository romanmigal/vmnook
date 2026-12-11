use super::{origin, read_config, server, setup, tls};
use crate::{
    cli::{Failure, Result},
    identity::{self, sessions::session_cookie_name},
    inspect::vm_name,
    platform::{self, Host},
};
use axum::{
    Form, Router,
    extract::{ConnectInfo, DefaultBodyLimit, FromRequest, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use clap::{Arg, ArgMatches, Command, value_parser};
use serde::Deserialize;
use serde_json::json;
use std::fs;
use std::io::BufReader;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

pub(crate) const UNIT: &str = "vmnook-gateway-portal.service";
pub(super) const DEFAULT_PORT: u16 = 8440;
const LOGIN: &str = concat!(
    "<form method=\"post\" action=\"/login\">",
    "<p><label>VM name <input name=\"vm\" maxlength=\"20\" required></label></p>",
    "<p><label>Username <input name=\"username\" autocomplete=\"username\" maxlength=\"64\" required></label></p>",
    "<p><label>Password <input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label></p>",
    "<button>Sign in</button></form>",
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignIn {
    vm: String,
    username: String,
    password: String,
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
            url: url.into(),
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
    logins: Semaphore,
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
                .and_then(|cert| tls(cert, platform::open_owned(&endpoint.key, 0o077, false)?));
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
    let listener = TcpListener::bind(socket).map_err(|error| {
        Failure::failed(format!(
            "Cannot bind the Gateway portal to {socket}: {error}"
        ))
    })?;
    let origin = if port == 443 {
        format!("https://{}", anchor.hostname)
    } else {
        format!("https://{}:{port}", anchor.hostname)
    };
    let app = Arc::new(Portal {
        directory: directory.clone(),
        hostname: anchor.hostname,
        socket,
        origin,
        logins: Semaphore::new(2),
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
        let server = axum_server::from_tcp_rustls(listener, tls)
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
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        // A form with no-referrer sends Origin: null even on a same-origin POST.
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        // A successful form submission redirects to the same hostname on a different port.
        headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_str(&format!(
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action https://{}:*", portal.hostname
        )).expect("validated hostname"));
    }
    response
}

async fn route(portal: &Portal, remote: SocketAddr, request: Request) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .or_else(|| request.uri().authority().map(|value| value.as_str()));
    if host != portal.origin.strip_prefix("https://") {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    if request.uri().query().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match (request.method(), request.uri().path()) {
        (&Method::GET, "/" | "/login") => {
            return server::form(StatusCode::OK, "Sign in to VMNook", LOGIN);
        }
        (&Method::POST, "/login") => (),
        (_, "/" | "/login") => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
        _ => return StatusCode::NOT_FOUND.into_response(),
    }
    if request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        != Some(&portal.origin)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let denied = || {
        server::form(
            StatusCode::UNAUTHORIZED,
            "Check the VM name, username and password",
            LOGIN,
        )
    };
    let unavailable = || {
        server::form(
            StatusCode::SERVICE_UNAVAILABLE,
            "Gateway sign-in temporarily unavailable",
            LOGIN,
        )
    };
    let Ok(Form(values)) = Form::<SignIn>::from_request(request, &()).await else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !identity::valid_name(&values.username)
        || values.password.is_empty()
        || values.password.chars().count() > 1024
    {
        return denied();
    }
    let Ok(_slot) = portal.logins.try_acquire() else {
        return unavailable();
    };
    let Some(target) = Endpoint::read(&portal.directory, &values.vm).filter(|target| {
        target.hostname == portal.hostname
            && target.socket.ip() == portal.socket.ip()
            && target.socket.port() != portal.socket.port()
    }) else {
        return denied();
    };
    match sign_in(target, &values).await {
        Ok(reply) => {
            crate::audit::emit_as(
                "auth.portal_signed_in",
                &values.vm,
                &values.username,
                "ok",
                None,
                json!({"source":remote.ip()}),
            );
            reply
        }
        Err(StatusCode::UNAUTHORIZED) => denied(),
        Err(_) => unavailable(),
    }
}

async fn sign_in(target: Endpoint, values: &SignIn) -> std::result::Result<Response, StatusCode> {
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    let file = platform::open_owned(&target.certificate, 0o022, false).map_err(|_| unavailable)?;
    let leaf = rustls_pemfile::certs(&mut BufReader::new(file))
        .next()
        .transpose()
        .map_err(|_| unavailable)?
        .ok_or(unavailable)?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve(&target.hostname, target.socket)
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .use_preconfigured_tls(setup::pinned_tls(leaf))
        .build()
        .map_err(|_| unavailable)?;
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
    let name = session_cookie_name(&target.url, &values.vm).ok_or(unavailable)?;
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
