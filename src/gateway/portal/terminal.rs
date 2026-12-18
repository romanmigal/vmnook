//! Only the top-level portal origin can open a host terminal. The workspace
//! frame has no input bridge, socket credentials or access to the transcript.
use super::*;
use axum::extract::{
    FromRequestParts,
    ws::{Message, WebSocket, WebSocketUpgrade},
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::time::{Instant, interval, timeout};

const IO_TIMEOUT: Duration = Duration::from_secs(8);
static SESSIONS: Semaphore = Semaphore::const_new(8);

pub(super) async fn upgrade(portal: &Portal, request: Request) -> Response {
    let (mut parts, _) = request.into_parts();
    let headers = &parts.headers;
    if !strict_origin(headers, &portal.origin)
        || [
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "websocket"),
            ("sec-fetch-dest", "empty"),
        ]
        .iter()
        .any(|(name, expected)| fetch_header(headers, name).is_some_and(|v| v != Some(*expected)))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(ws) = WebSocketUpgrade::from_request_parts(&mut parts, &()).await else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let session = match admin_session(portal, &parts.headers).await {
        Ok(session) => session,
        Err(status) => return status.into_response(),
    };
    let Some(cookie) = session_cookie_name(&session.target.url, ADMIN_VM) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(token) = single_cookie(&parts.headers, &cookie) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(permit) = SESSIONS.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    ws.max_frame_size(128 << 10)
        .max_message_size(128 << 10)
        .on_upgrade(move |mut ws| async move {
            let _permit = permit;
            let _ = bridge(&mut ws, session, &cookie, &token).await;
            let _ = timeout(IO_TIMEOUT, ws.send(Message::Close(None))).await;
        })
}

async fn bridge(
    ws: &mut WebSocket,
    session: AdminSession,
    cookie: &str,
    token: &str,
) -> Option<()> {
    let Message::Text(hello) = timeout(IO_TIMEOUT, ws.recv()).await.ok()??.ok()? else {
        return None;
    };
    if hello.len() > 1024 {
        return None;
    }
    let request: Value = serde_json::from_str(&hello).ok()?;
    let mut packet = serde_json::to_vec(&json!({
        "user":session.operator, "session":session.session, "request":request
    }))
    .ok()?;
    packet.push(b'\n');
    let mut worker = crate::admin::shell().ok()?;
    let mut input = worker.stdin.take()?;
    let mut output = BufReader::new(worker.stdout.take()?);
    input.write_all(&packet).await.ok()?;
    let mut status = String::new();
    let mut startup = (&mut output).take(2048);
    timeout(Duration::from_secs(45), startup.read_line(&mut status))
        .await
        .ok()?
        .ok()?;
    if !status.ends_with('\n') {
        return None;
    }
    let ready = serde_json::from_str::<Value>(&status).ok()?["ready"] == true;
    ws.send(Message::Text(status.into())).await.ok()?;
    if !ready {
        return None;
    }
    // Keep a single verification in flight across terminal reads and writes.
    // Dropping the bridge also cancels the outstanding Gateway request.
    let revoked = async {
        let mut checks = interval(Duration::from_secs(4));
        checks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            checks.tick().await;
            let verify = verify_admin_identity(&session.target, cookie, token, &session.operator);
            if !matches!(timeout(IO_TIMEOUT, verify).await, Ok(Ok(()))) {
                return;
            }
        }
    };
    tokio::pin!(revoked);
    let mut check = interval(Duration::from_secs(4));
    let mut last_pong = Instant::now();
    let mut buffer = [0; 16384];
    loop {
        tokio::select! {
            _ = &mut revoked => return None,
            _ = check.tick() => {
                if last_pong.elapsed() > Duration::from_secs(36)
                    || crate::admin::web_operator().as_deref() != Some(&session.operator)
                {
                    return None;
                }
                if last_pong.elapsed() >= Duration::from_secs(12) {
                    timeout(IO_TIMEOUT, ws.send(Message::Ping(Default::default()))).await.ok()?.ok()?;
                }
            }
            message = ws.recv() => match message?.ok()? {
                Message::Text(line) if !line.contains(['\n', '\r']) => {
                    // Exactly one JSON input or resize record per browser frame.
                    let mut data = line.as_bytes().to_vec();
                    data.push(b'\n');
                    timeout(IO_TIMEOUT, input.write_all(&data)).await.ok()?.ok()?;
                }
                Message::Pong(_) => last_pong = Instant::now(),
                Message::Ping(_) => (),
                _ => return None,
            },
            result = output.read(&mut buffer) => {
                let count = result.ok()?;
                if count == 0 {
                    return Some(());
                }
                timeout(IO_TIMEOUT, ws.send(Message::Binary(buffer[..count].to_vec().into())))
                    .await.ok()?.ok()?;
            }
        }
    }
}
