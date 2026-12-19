use crate::{
    cli::{Failure, Result},
    platform,
};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{Method, StatusCode, header},
};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::time::Duration;

const MAX_BODY: usize = 64 * 1024;

pub fn sink() -> Result<u8> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let address: SocketAddr = ([127, 0, 0, 1], 18080).into();
        let listener = tokio::net::TcpListener::bind(address).await?;
        let router = Router::new()
            .fallback(receive)
            .with_state(PathBuf::from("/var/log/vmnook-alerts.jsonl"));
        eprintln!("vmnook-alert-sink: listening on {address}");
        axum::serve(listener, router).await?;
        Ok(0)
    })
}

async fn receive(State(log): State<PathBuf>, request: Request<Body>) -> StatusCode {
    if request.method() != Method::POST {
        return StatusCode::NOT_IMPLEMENTED;
    }
    if request
        .uri()
        .path_and_query()
        .is_none_or(|uri| uri.as_str() != "/alert")
    {
        return StatusCode::NOT_FOUND;
    }
    let Some(length) = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|header| header.to_str().ok())
        .and_then(|value| value.parse::<i64>().ok())
    else {
        return StatusCode::BAD_REQUEST;
    };
    if length < 0 || length as u64 > MAX_BODY as u64 {
        return StatusCode::PAYLOAD_TOO_LARGE;
    }
    let Ok(Ok(bytes)) = tokio::time::timeout(
        Duration::from_secs(5),
        to_bytes(request.into_body(), MAX_BODY),
    )
    .await
    else {
        return StatusCode::BAD_REQUEST;
    };
    let Ok(mut alert) = serde_json::from_slice::<Value>(&bytes) else {
        return StatusCode::BAD_REQUEST;
    };
    if !alert.is_object() {
        return StatusCode::BAD_REQUEST;
    }
    alert.sort_all_objects();
    match tokio::task::spawn_blocking(move || append(log, alert)).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn append(log: PathBuf, alert: Value) -> Result<()> {
    fs::create_dir_all(log.parent().expect("managed log path"))?;
    let mut file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&log)?;
    let info = file.metadata()?;
    if !info.is_file()
        || info.nlink() != 1
        || info.uid() != unsafe { libc::geteuid() }
        || info.mode() & 0o077 != 0
    {
        return Err(Failure::failed("Unsafe alert log"));
    }
    let mut line = crate::json::python_json(&alert, true)?;
    line.push('\n');
    // Keep an entire JSON line together even if write_all must retry a partial write.
    platform::flock(&file, libc::LOCK_EX)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}
pub mod monitor;
