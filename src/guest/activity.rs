use crate::cli::Result;
use reqwest::blocking::Client;
use reqwest::header::{CONTENT_TYPE, COOKIE, ORIGIN};
use serde_json::{Value, json};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

pub fn emit(port: u16, cookie_jar: &Path, pid: u32, budget: u64, as_json: bool) -> Result<u8> {
    let mut sessions = None;
    let (result, code) = match busy(port, cookie_jar, pid, budget, &mut sessions) {
        Some(true) => ("busy", 1),
        Some(false) => ("idle", 0),
        None => ("unknown", 2),
    };
    if as_json {
        crate::json::print(&json!({"result": result, "sessions": sessions}))?;
    } else {
        println!("{result}");
    }
    Ok(code)
}

fn busy(
    port: u16,
    cookie_jar: &Path,
    pid: u32,
    budget: u64,
    count: &mut Option<usize>,
) -> Option<bool> {
    let identity = identity(pid)?;
    if extra_processes(&identity.1, pid)? || api_busy(port, cookie_jar, budget, count)? {
        return Some(true);
    }
    let extra = extra_processes(&identity.1, pid)?;
    (process_matches(pid, &identity)).then_some(extra)
}

fn process_matches(pid: u32, expected: &(String, PathBuf)) -> bool {
    identity(pid).as_ref() == Some(expected)
}

fn identity(pid: u32) -> Option<(String, PathBuf)> {
    let root = Path::new("/proc").join(pid.to_string());
    let stat = fs::read_to_string(root.join("stat")).ok()?;
    let (_, stat) = stat.rsplit_once(')')?;
    let mut fields = stat.split_whitespace();
    if fields.next()? == "Z" {
        return None;
    }
    let start = fields.nth(18)?.into();
    let groups = fs::read_to_string(root.join("cgroup")).ok()?;
    let group = groups.trim_end_matches('\n').strip_prefix("0::/")?;
    let path = Path::new(group);
    if group.is_empty()
        || group.contains('\n')
        || !path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return None;
    }
    Some((start, Path::new("/sys/fs/cgroup").join(path)))
}

fn extra_processes(group: &Path, main: u32) -> Option<bool> {
    let mut saw_main = false;
    let mut extra = false;
    let mut pending = vec![group.to_owned()];
    while let Some(dir) = pending.pop() {
        let ids = fs::read_to_string(dir.join("cgroup.procs")).ok()?;
        for pid in ids.split_whitespace() {
            if pid.parse::<u32>().ok()? == main {
                saw_main = true;
            } else {
                extra = true;
            }
        }
        for item in dir.read_dir().ok()? {
            let item = item.ok()?;
            if item.file_type().ok()?.is_dir() {
                pending.push(item.path());
            }
        }
    }
    saw_main.then_some(extra)
}

fn api_busy(port: u16, jar: &Path, budget: u64, count: &mut Option<usize>) -> Option<bool> {
    if jar.as_os_str().as_encoded_bytes().contains(&b'=') {
        return None;
    }
    let duration = Duration::from_secs(budget);
    let deadline = Instant::now().checked_add(duration)?;
    let client = super::access::client(duration).ok()?;
    let origin = format!("http://127.0.0.1:{port}");
    let cookie = super::access::cookies(jar).ok()?;
    let response = client
        .head(format!("{origin}/"))
        .header(ORIGIN, &origin)
        .header(COOKIE, &cookie)
        .timeout(deadline.checked_duration_since(Instant::now())?)
        .send()
        .ok()?;
    if response.status() != reqwest::StatusCode::OK {
        return None;
    }
    let request = Request {
        client,
        origin,
        cookie,
        deadline,
    };
    let sessions = request.call("session/list", json!({"_request": {}}))?;
    let sessions = sessions["items"].as_array()?;
    *count = Some(sessions.len());
    let mut ids = Vec::with_capacity(sessions.len());
    for row in sessions {
        let id = row["sessionId"].as_str().filter(|id| !id.is_empty())?;
        if row["running"].as_bool()? {
            return Some(true);
        }
        ids.push(id);
    }
    let mut states = Vec::with_capacity(ids.len());
    for batch in ids.chunks(4) {
        let outcomes = std::thread::scope(|scope| {
            let requests: Vec<_> = batch
                .iter()
                .map(|id| {
                    let request = &request;
                    scope.spawn(move || {
                        request.call("session/state", json!({"request": {"sessionId": id}}))
                    })
                })
                .collect();
            requests
                .into_iter()
                .map(|request| request.join().ok().flatten())
                .collect::<Option<Vec<_>>>()
        })?;
        states.extend(outcomes);
    }
    if Instant::now() >= deadline {
        return None;
    }
    for state in states {
        if state_busy(&state)? {
            return Some(true);
        }
    }
    Some(false)
}

fn state_busy(state: &Value) -> Option<bool> {
    let running = state["running"].as_bool()?;
    let active = state["active"].as_bool()?;
    let pending = state["pendingInput"].as_array()?;
    let queue = state.get("queue")?;
    let queued = if active {
        !queue.as_array()?.is_empty()
    } else if queue.is_null() {
        false
    } else {
        return None;
    };
    Some(running || queued || !pending.is_empty())
}

struct Request {
    client: Client,
    origin: String,
    cookie: String,
    deadline: Instant,
}

impl Request {
    fn call(&self, method: &str, args: Value) -> Option<Value> {
        let request = json!({
            "type": "client-request", "rpcId": method, "method": method,
            "payload": {"args": args}
        })
        .to_string();
        let response = self
            .client
            .post(format!("{}/api/{method}", self.origin))
            .header(ORIGIN, &self.origin)
            .header(COOKIE, &self.cookie)
            .header(CONTENT_TYPE, "application/json")
            .body(request)
            .timeout(self.deadline.checked_duration_since(Instant::now())?)
            .send()
            .ok()?
            .error_for_status()
            .ok()?;
        let limit = 16 * 1024 * 1024;
        let mut bytes = Vec::new();
        response.take(limit + 1).read_to_end(&mut bytes).ok()?;
        if bytes.len() as u64 > limit {
            return None;
        }
        let mut envelope: Value = serde_json::from_slice(&bytes).ok()?;
        if envelope["type"] != "server-response"
            || envelope["rpcId"] != method
            || envelope["result"]["ok"] != true
        {
            return None;
        }
        let value = envelope
            .get_mut("result")?
            .as_object_mut()?
            .shift_remove("value");
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_ambiguous_harness_state() {
        assert_eq!(
            state_busy(&json!({"running": false, "active": true, "queue": [], "pendingInput": []})),
            Some(false)
        );
        assert_eq!(
            state_busy(
                &json!({"running": false, "active": false, "queue": null, "pendingInput": [1]})
            ),
            Some(true)
        );
        assert_eq!(
            state_busy(
                &json!({"running": false, "active": false, "queue": [], "pendingInput": []})
            ),
            None
        );
    }
}
