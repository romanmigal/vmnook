use crate::cli::Result;
use crate::platform;
use reqwest::blocking::Client;
use reqwest::header::{CONTENT_TYPE, COOKIE, ORIGIN};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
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
    let extra = extra_processes(&identity.1, pid)?;
    let prompts = || {
        extra
            .iter()
            .map(|&child| shell_activity(pid, child))
            .collect::<Option<Vec<_>>>()
    };
    let before = prompts()?;
    if before.contains(&ShellActivity::Busy)
        || api_busy(port, cookie_jar, budget, count, before.len())?
    {
        return Some(true);
    }
    // Even a command that finished during the RPCs advances the prompt sequence.
    let changed = extra_processes(&identity.1, pid)? != extra || prompts()? != before;
    process_matches(pid, &identity).then_some(changed)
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

fn extra_processes(group: &Path, main: u32) -> Option<BTreeSet<u32>> {
    let mut members = BTreeSet::new();
    let mut pending = vec![group.to_owned()];
    while let Some(dir) = pending.pop() {
        let ids = fs::read_to_string(dir.join("cgroup.procs")).ok()?;
        for pid in ids.split_whitespace() {
            members.insert(pid.parse().ok()?);
        }
        for item in dir.read_dir().ok()? {
            let item = item.ok()?;
            if item.file_type().ok()?.is_dir() {
                pending.push(item.path());
            }
        }
    }
    members.remove(&main).then_some(members)
}

#[derive(PartialEq)]
enum ShellActivity {
    Busy,
    Prompt { start: u64, sequence: u64 },
}

fn shell_activity(main: u32, pid: u32) -> Option<ShellActivity> {
    let root = Path::new("/proc").join(pid.to_string());
    let Some(start) = fs::read_to_string(root.join("stat"))
        .ok()
        .and_then(|stat| foreground_shell(&stat, main, pid))
    else {
        return Some(ShellActivity::Busy);
    };
    let exe = fs::read_link(root.join("exe")).ok();
    if !matches!(
        exe.as_deref().and_then(Path::to_str),
        Some("/bin/bash" | "/usr/bin/bash")
    ) {
        return Some(ShellActivity::Busy);
    }
    // A sleeping foreground Bash needs positive DSH evidence. If that contract
    // changes, report unknown so repeated failures reach the health warning.
    let argv = platform::read_bounded(fs::File::open(root.join("cmdline")).ok()?, 256).ok()?;
    let dir = platform::open_dir(shell_directory(std::str::from_utf8(&argv).ok()?)?).ok()?;
    let state = platform::open_relative(&dir, Path::new("state"), false).ok()?;
    for meta in [dir.metadata().ok()?, state.metadata().ok()?] {
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return None;
        }
    }
    let record = platform::read_bounded(state, 64).ok()?;
    let record = std::str::from_utf8(&record).ok()?;
    let (owner, rest) = record.split_once(':')?;
    let (seq, status) = rest.split_once(':')?;
    let sequence = seq.parse::<u64>().ok()?;
    if owner != pid.to_string() || sequence == 0 || !seq.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    match status {
        "idle\n" => Some(ShellActivity::Prompt { start, sequence }),
        "busy" | "busy\n" => Some(ShellActivity::Busy),
        _ => None,
    }
}

fn foreground_shell(stat: &str, main: u32, pid: u32) -> Option<u64> {
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
    // /proc/PID/stat fields 3..8: sleeping, direct child, leader of its own
    // foreground process group and session, with a controlling terminal.
    if fields.next()? != "S"
        || fields.next()?.parse::<u32>().ok()? != main
        || fields.next()?.parse::<u32>().ok()? != pid
        || fields.next()?.parse::<u32>().ok()? != pid
        || fields.next()?.parse::<i32>().ok()? == 0
        || fields.next()?.parse::<u32>().ok()? != pid
    {
        return None;
    }
    fields.nth(13)?.parse().ok() // field 22, process start time
}

fn shell_directory(argv: &str) -> Option<&Path> {
    let (shell, args) = argv.split_once('\0')?;
    if !matches!(shell, "/bin/bash" | "/usr/bin/bash") {
        return None;
    }
    let dir = args
        .strip_prefix("--rcfile\0")?
        .strip_suffix("/bashrc\0-i\0")?;
    let suffix = dir.strip_prefix("/tmp/dsh-shell-")?;
    (suffix.len() == 6 && suffix.bytes().all(|c| c.is_ascii_alphanumeric())).then(|| Path::new(dir))
}

fn api_busy(
    port: u16,
    jar: &Path,
    budget: u64,
    count: &mut Option<usize>,
    prompts: usize,
) -> Option<bool> {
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
    let mut shells = 0;
    for batch in ids.chunks(4) {
        let outcomes = std::thread::scope(|scope| {
            // Both lookups are independent and share the same probe deadline.
            let mut requests = Vec::new();
            for id in batch {
                requests.push(scope.spawn(|| request.session_activity(id)));
                if prompts != 0 {
                    requests.push(scope.spawn(|| request.terminal_activity(id)));
                }
            }
            requests
                .into_iter()
                .map(|request| request.join().ok().flatten())
                .collect::<Option<Vec<_>>>()
        })?;
        for outcome in outcomes {
            match outcome {
                SessionActivity::Busy => return Some(true),
                SessionActivity::Idle { terminals } => shells += terminals,
            }
        }
    }
    if Instant::now() >= deadline {
        return None;
    }
    // terminal/list has no PID. Only allow sleep if the full inventory of
    // user terminals matches the number of stable prompts in the cgroup.
    Some(shells != prompts)
}

enum SessionActivity {
    Busy,
    Idle { terminals: usize },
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
    fn session_activity(&self, id: &str) -> Option<SessionActivity> {
        let state = self.call("session/state", json!({"request": {"sessionId": id}}))?;
        if state_busy(&state)? {
            return Some(SessionActivity::Busy);
        }
        Some(SessionActivity::Idle { terminals: 0 })
    }

    fn terminal_activity(&self, id: &str) -> Option<SessionActivity> {
        let list = self.call("terminal/list", json!({"sessionId": id}))?;
        let mut terminals = 0;
        for terminal in list.as_array()? {
            if matches!(terminal["state"].as_str()?, "exited" | "failed") {
                continue;
            }
            let shell = &terminal["shell"];
            if terminal["state"] != "running"
                || terminal["origin"] != "user"
                || terminal["control"] != "user"
                || !matches!(shell["path"].as_str()?, "/bin/bash" | "/usr/bin/bash")
                || shell["args"] != json!(["-i"])
            {
                return Some(SessionActivity::Busy);
            }
            terminals += 1;
        }
        Some(SessionActivity::Idle { terminals })
    }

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
