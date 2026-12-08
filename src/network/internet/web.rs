use super::{Grant, Record, dns, dns_name, firewall};
use crate::{
    cli::{Failure, Result},
    platform,
};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode, Version,
    body::{Bytes, Frame, Incoming},
    header::{self, HeaderMap, HeaderName, HeaderValue},
    http::uri::Authority,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rcgen::{
    Certificate, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{PrivateKeyDer, ServerName},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::Semaphore;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const KEY: &str = "internet-ca.key";
const BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
const TIMEOUT: Duration = Duration::from_secs(12);

fn key(state: &Path) -> Result<Option<KeyPair>> {
    let path = state.join(KEY);
    let file = match platform::open_owned(&path, 0o077, true) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(platform::path_error(error, &path)),
    };
    let data =
        String::from_utf8(platform::read_bounded(file, 64 << 10)?).map_err(io::Error::other)?;
    KeyPair::from_pem(&data)
        .map(Some)
        .map_err(|error| Failure::failed(error.to_string()))
}

fn certificate(name: &str, key: &KeyPair) -> Result<Certificate> {
    let mut params = CertificateParams::default();
    let mut subject = DistinguishedName::new();
    subject.push(DnType::CommonName, format!("VMNook Internet CA for {name}"));
    params.distinguished_name = subject;
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params
        .self_signed(key)
        .map_err(|error| Failure::failed(error.to_string()))
}

pub fn ca(state: &Path, name: &str) -> Result<String> {
    let key = match key(state)? {
        Some(key) => key,
        None => {
            // Ed25519 signs the same CA certificate identically on every worker start.
            let key = KeyPair::generate_for(&rcgen::PKCS_ED25519)
                .map_err(|error| Failure::failed(error.to_string()))?;
            platform::write_atomic(&state.join(KEY), key.serialize_pem().as_bytes(), 0o600)?;
            key
        }
    };
    Ok(certificate(name, &key)?.pem())
}

pub fn key_id(state: &Path) -> Result<Option<String>> {
    Ok(key(state)?.map(|key| crate::identity::sha256(&key.public_key_der())))
}

#[derive(Debug)]
struct Certificates(BTreeMap<String, Arc<CertifiedKey>>);

impl ResolvesServerCert for Certificates {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = dns_name(hello.server_name()?).ok()?;
        self.0.get(&name).cloned()
    }
}

struct Proxy {
    grant: Arc<Grant>,
    mark: u32,
    client: TlsConnector,
}

pub async fn bind(record: &Record, state: &Path, grant: Arc<Grant>) -> Result<()> {
    let ca_key = key(state)?.ok_or_else(|| {
        Failure::refused("The internet CA is missing; cold-boot the VM to prepare HTTPS trust")
    })?;
    let ca = certificate(&record.name, &ca_key)?;
    let mut certificates = BTreeMap::new();
    for host in &grant.names {
        let cert_key = KeyPair::generate().map_err(|error| Failure::failed(error.to_string()))?;
        let mut params = CertificateParams::new(vec![host.clone()])
            .map_err(|error| Failure::failed(error.to_string()))?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, host);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
        params.not_after = params.not_before + time::Duration::days(365);
        let cert = params
            .signed_by(&cert_key, &ca, &ca_key)
            .map_err(|error| Failure::failed(error.to_string()))?;
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
            cert_key.serialize_der().into(),
        ))
        .map_err(|error| Failure::failed(error.to_string()))?;
        certificates.insert(
            host.clone(),
            Arc::new(CertifiedKey::new(vec![cert.der().clone()], signing_key)),
        );
    }
    let tls = TlsAcceptor::from(Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Certificates(certificates))),
    ));
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Ok(file) = std::fs::File::open(BUNDLE) {
        roots.add_parsable_certificates(
            rustls_pemfile::certs(&mut io::BufReader::new(file)).flatten(),
        );
    }
    let client = TlsConnector::from(Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let proxy = Arc::new(Proxy {
        grant,
        mark: firewall::proxy_mark(record.slot),
        client,
    });
    let https = TcpListener::bind((record.gateway, firewall::HTTPS_PORT)).await?;
    let http = TcpListener::bind((record.gateway, firewall::HTTP_PORT)).await?;
    let guest = record.guest;
    let limit = Arc::new(Semaphore::new(128));
    for (listener, tls) in [(http, None), (https, Some(tls))] {
        let limit = limit.clone();
        let proxy = proxy.clone();
        tokio::spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                if peer.ip() != guest {
                    continue;
                }
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    continue;
                };
                let proxy = proxy.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(tls) = tls {
                        if let Ok(Ok(stream)) =
                            tokio::time::timeout(TIMEOUT, tls.accept(stream)).await
                            && let Some(sni) = stream
                                .get_ref()
                                .1
                                .server_name()
                                .and_then(|name| dns_name(name).ok())
                        {
                            downstream(stream, proxy, Some(sni)).await;
                        }
                    } else {
                        downstream(stream, proxy, None).await;
                    }
                });
            }
        });
    }
    Ok(())
}

type Body = UnsyncBoxBody<Bytes, hyper::Error>;

async fn downstream(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    proxy: Arc<Proxy>,
    sni: Option<String>,
) {
    let _ = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(TIMEOUT)
        .serve_connection(
            TokioIo::new(stream),
            service_fn(move |request| {
                let proxy = proxy.clone();
                let sni = sni.clone();
                async move {
                    Ok::<_, std::convert::Infallible>(proxy.request(request, sni.as_deref()).await)
                }
            }),
        )
        .await;
}

fn reply(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(
        Full::new(Bytes::new())
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = status;
    response
}

fn target(request: &Request<Incoming>, sni: Option<&str>, grant: &Grant) -> Option<String> {
    if request.method() == Method::CONNECT
        || request.headers().contains_key(header::UPGRADE)
        || request.uri().authority().is_some()
        || request.uri().scheme().is_some()
        || !request.uri().path().starts_with('/')
    {
        return None;
    }
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let authority = hosts.next()?.to_str().ok()?.parse::<Authority>().ok()?;
    let name = dns_name(authority.host()).ok()?;
    let port = if sni.is_some() { 443 } else { 80 };
    if authority.as_str().contains('@')
        || authority.port().is_some_and(|p| p.as_u16() != port)
        || authority.as_str().contains(':') && authority.port().is_none()
        || hosts.next().is_some()
        || sni.is_some_and(|sni| sni != name)
        || !grant.names.contains(&name)
    {
        return None;
    }
    Some(name)
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let nominated: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "alt-svc",
    ] {
        headers.remove(name);
    }
}

impl Proxy {
    async fn request(&self, mut request: Request<Incoming>, sni: Option<&str>) -> Response<Body> {
        let Some(name) = target(&request, sni, &self.grant) else {
            return reply(StatusCode::FORBIDDEN);
        };
        strip_hop_headers(request.headers_mut());
        request
            .headers_mut()
            .insert(header::HOST, HeaderValue::from_str(&name).unwrap());
        *request.version_mut() = Version::HTTP_11;
        let result =
            tokio::time::timeout(TIMEOUT, self.upstream(request, name, sni.is_some())).await;
        match result {
            Ok(Ok(mut response)) if response.status() != StatusCode::SWITCHING_PROTOCOLS => {
                strip_hop_headers(response.headers_mut());
                response.map(BodyExt::boxed_unsync)
            }
            _ => reply(StatusCode::BAD_GATEWAY),
        }
    }

    async fn upstream(
        &self,
        request: Request<Incoming>,
        name: String,
        https: bool,
    ) -> io::Result<Response<Incoming>> {
        let (addresses, _) = dns::ipv4(&name).await?;
        let port = if https { 443 } else { 80 };
        for destination in addresses
            .into_iter()
            .filter(|ip| super::super::external(*ip))
        {
            let socket = TcpSocket::new_v4()?;
            mark(&socket, self.mark)?;
            let address = SocketAddr::from((destination, port));
            if let Ok(Ok(stream)) =
                tokio::time::timeout(Duration::from_secs(3), socket.connect(address)).await
            {
                return if https {
                    let server = ServerName::try_from(name).map_err(io::Error::other)?;
                    forward(self.client.connect(server, stream).await?, request).await
                } else {
                    forward(stream, request).await
                };
            }
        }
        Err(io::Error::other("No reachable public IPv4 upstream"))
    }
}

fn mark(socket: &TcpSocket, value: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let status = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&value as *const u32).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, value);
        Err(io::Error::other("The internet proxy requires Linux"))
    }
}

async fn forward(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    request: Request<Incoming>,
) -> io::Result<Response<Incoming>> {
    let (mut client, driver) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    tokio::spawn(driver);
    let request = request.map(|body| {
        body.map_frame(|frame| {
            frame
                .into_data()
                .map_or_else(|_| Frame::data(Bytes::new()), Frame::data)
        })
    });
    client.send_request(request).await.map_err(io::Error::other)
}
