use crate::platform;
use reqwest::blocking::{Client, Response};
use reqwest::header::{CONTENT_TYPE, COOKIE, ORIGIN as ORIGIN_HEADER, SET_COOKIE};
use serde_json::{Value, json};
use std::ffi::{CStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const ORIGIN: &str = "http://127.0.0.1:8765";
const MAX_REQUEST: u64 = 1024 * 1024;
const ADMIN_KEYS: &str = "/etc/ssh/harness-admin.keys";
const RPC_METHODS: &[&str] = &[
    "session/create",
    "session/list",
    "session/page",
    "session/prompt",
    "session/state",
    "session/cancel",
    "workspace/archiveSession",
    "terminal/create",
    "terminal/list",
    "terminal/close",
];
pub(crate) const WEB_RPC_METHODS: &[&str] = &[
    "session/create",
    "session/prompt",
    "session/cancel",
    "session/selectModel",
    "session/initializeDefaultModel",
    "userQuestions/answer",
    "workspace/archiveSession",
    "workspace/initializeDefault",
    "settings/mutate",
    "directoryPicker/createDirectory",
    "directoryPicker/createFile",
    "workspace/create",
    "workspace/update",
    "workspace/delete",
];
pub(crate) const WEB_TERMINAL_RPC_METHODS: &[&str] =
    &["terminal/create", "terminal/rename", "terminal/close"];
pub(crate) const RPC_NOT_SENT: u8 = 69;

pub struct Error(&'static str);
pub type AccessResult<T> = std::result::Result<T, Error>;

impl Error {
    pub fn kind(&self) -> &'static str {
        self.0
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound => Self("FileNotFoundError"),
            io::ErrorKind::PermissionDenied => Self("PermissionError"),
            io::ErrorKind::WouldBlock => Self("BlockingIOError"),
            _ => Self("OSError"),
        }
    }
}

impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        if error.is_timeout() {
            Self("TimeoutError")
        } else if error.is_connect() {
            Self("ConnectionError")
        } else {
            Self("CalledProcessError")
        }
    }
}

pub(crate) fn approved(method: &str, request: &Value, web: bool) -> bool {
    if !web {
        return RPC_METHODS.contains(&method);
    }
    if !WEB_RPC_METHODS.contains(&method) {
        return false;
    }
    if method != "settings/mutate" {
        return true;
    }
    let payload = &request["payload"];
    if payload.as_object().is_none_or(|fields| fields.len() != 1) {
        return false;
    }
    let args = &payload["args"];
    args.as_object().is_some_and(|args| {
        args.keys()
            .all(|key| ["ns", "ops", "expectedRevision"].contains(&key.as_str()))
    }) && args["ns"] == "ui-settings-general"
        && args["ops"]
            == json!([{"op": "set", "path": ["welcomeNoticeVersion"], "value": "2026-09-28.1"}])
        && args
            .get("expectedRevision")
            .is_none_or(|value| value.as_u64().is_some())
}

pub fn run(argv: &[OsString]) -> AccessResult<u8> {
    unsafe { libc::umask(0o077) };
    if ["SSH_CONNECTION", "SSH_CLIENT", "SSH_ORIGINAL_COMMAND"]
        .iter()
        .all(|key| std::env::var_os(key).is_none())
        && tty_s0()
    {
        return Err(Command::new("/bin/bash").arg0("-bash").exec().into());
    }
    let uid = unsafe { libc::getuid() };
    let user = username(uid)?;
    let runtime = PathBuf::from(format!("/run/harness-web-{user}"));
    let guard = fs::metadata("/etc/ssh/sshd_config.d/10-harness-lifecycle.conf")?;
    if guard.uid() != 0 || guard.mode() & 0o022 != 0 {
        return Err(Error("ValueError"));
    }
    if Path::new(&format!("/run/user/{uid}/systemd/private")).exists()
        || Path::new("/run/dbus/system_bus_socket").exists()
    {
        return Err(Error("ValueError"));
    }
    let operation = std::env::var_os("SSH_ORIGINAL_COMMAND");
    if argv == ["-c", "vmnook-admin-shell"] {
        let lock = ssh_lock(false)?;
        if unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_SETFD, 0) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut shell = Command::new("/bin/bash");
        if let Some(command) = operation.as_ref().filter(|command| !command.is_empty()) {
            shell.arg0("bash").arg("-c").arg(command);
        } else {
            shell.arg0("-bash");
        }
        return Err(shell.exec().into());
    }
    match operation.as_deref().and_then(|op| op.to_str()) {
        Some("idle-guard") => {
            let _lock = ssh_lock(true)?;
            println!("ready");
            io::stdout().flush()?;
            // Either a release byte or EOF ends the guard.
            let _ = io::stdin().read(&mut [0])?;
            Ok(0)
        }
        Some("ready") => {
            owner_cookie(&runtime)?;
            Ok(0)
        }
        Some("flush") => {
            flush_filesystems()?;
            Ok(0)
        }
        Some("web-cookie") => {
            let jar = owner_cookie(&runtime)?;
            println!("{}", cookies(&jar)?);
            Ok(0)
        }
        Some("web-tunnel") => {
            tunnel()?;
            Ok(0)
        }
        Some("probe") => {
            if Path::new(ADMIN_KEYS).exists() {
                match ssh_lock(true) {
                    Ok(_) => {}
                    Err(error) if error.kind() == "BlockingIOError" => {
                        println!(r#"{{"result": "busy", "sessions": null}}"#);
                        return Ok(1);
                    }
                    Err(error) => return Err(error),
                }
            }
            let raw = input(1024)?;
            let request: Value =
                serde_json::from_slice(&raw).map_err(|_| Error("JSONDecodeError"))?;
            let budget = request["budget"]
                .as_u64()
                .filter(|budget| (1..=60).contains(budget))
                .ok_or(Error("ValueError"))?;
            let jar = owner_cookie(&runtime)?;
            let pid = fs::read_to_string(format!("/run/harness-web@{user}.service.pid"))?
                .trim()
                .parse()
                .map_err(|_| Error("ValueError"))?;
            super::activity::emit(8765, &jar, pid, budget, true).map_err(|_| Error("OSError"))
        }
        Some(operation @ ("rpc" | "web-rpc" | "web-terminal-rpc")) => {
            let raw = input(MAX_REQUEST)?;
            if raw.len() as u64 > MAX_REQUEST {
                return Ok(64);
            }
            let request: Value =
                serde_json::from_slice(&raw).map_err(|_| Error("JSONDecodeError"))?;
            let method = request
                .get("method")
                .ok_or(Error("KeyError"))?
                .as_str()
                .ok_or(Error("TypeError"))?;
            let allowed = if operation == "web-terminal-rpc" {
                WEB_TERMINAL_RPC_METHODS.contains(&method)
            } else {
                approved(method, &request, operation == "web-rpc")
            };
            if !allowed {
                eprintln!("RPC method is outside the managed ingress allowlist");
                return Ok(64);
            }
            let cookie = match owner_cookie(&runtime).and_then(|jar| cookies(&jar)) {
                Ok(cookie) => cookie,
                Err(error) => {
                    eprintln!("Harness access failed: {}", error.kind());
                    return Ok(RPC_NOT_SENT);
                }
            };
            let client = client(Duration::from_secs(10))?;
            let mut response = client
                .post(format!("{ORIGIN}/api/{method}"))
                .header(ORIGIN_HEADER, ORIGIN)
                .header(COOKIE, cookie)
                .header(CONTENT_TYPE, "application/json")
                .body(raw)
                .send()?;
            let status = response.status().as_u16();
            let mut out = io::stdout().lock();
            io::copy(&mut response, &mut out)?;
            write!(out, "\n{status}\n")?;
            Ok(0)
        }
        _ => Ok(64),
    }
}

fn username(uid: libc::uid_t) -> AccessResult<String> {
    let mut buffer = vec![0_u8; 16 * 1024];
    let mut passwd = std::mem::MaybeUninit::uninit();
    let mut result = std::ptr::null_mut();
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            passwd.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() {
        return Err(Error("KeyError"));
    }
    let pwd = unsafe { passwd.assume_init() };
    let name = unsafe { CStr::from_ptr(pwd.pw_name) }
        .to_str()
        .map_err(|_| Error("ValueError"))?;
    if name.is_empty()
        || name
            .bytes()
            .any(|byte| !byte.is_ascii_alphanumeric() && !b"-_".contains(&byte))
    {
        return Err(Error("ValueError"));
    }
    Ok(name.into())
}

fn tty_s0() -> bool {
    let mut name = [0u8; 256];
    unsafe {
        libc::isatty(0) == 1
            && libc::isatty(1) == 1
            && libc::ttyname_r(0, name.as_mut_ptr().cast(), name.len()) == 0
            && CStr::from_ptr(name.as_ptr().cast()).to_bytes() == b"/dev/ttyS0"
    }
}

fn ssh_lock(exclusive: bool) -> AccessResult<File> {
    let lock = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(ADMIN_KEYS)?;
    let metadata = lock.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(Error("ValueError"));
    }
    let mode = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    // A snapshot includes idle-guard. After resume sshd needs time to notice
    // the old client is gone (ClientAliveInterval 10, ClientAliveCountMax 2).
    // Wait only before launching Bash. Probes and stop guards must fail fast.
    let deadline = Instant::now() + Duration::from_secs(35);
    while unsafe { libc::flock(lock.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        if exclusive || error.kind() != io::ErrorKind::WouldBlock {
            return Err(error.into());
        }
        if Instant::now() >= deadline {
            return Err(Error("Timed out waiting for the guest shell lock"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(lock)
}

fn input(limit: u64) -> AccessResult<Vec<u8>> {
    let mut data = Vec::new();
    io::stdin().take(limit + 1).read_to_end(&mut data)?;
    if limit < MAX_REQUEST && data.len() as u64 > limit {
        return Err(Error("ValueError"));
    }
    Ok(data)
}

pub fn client(timeout: Duration) -> AccessResult<Client> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    Ok(Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()?)
}

pub fn cookies(jar: &Path) -> AccessResult<String> {
    let value = fs::read_to_string(jar)?;
    let headers = value
        .lines()
        .filter_map(|line| {
            let line = line.strip_prefix("#HttpOnly_").unwrap_or(line);
            if line.starts_with('#') {
                return None;
            }
            let fields = line.split('\t').collect::<Vec<_>>();
            let [host, _, _, _, _, name, value] = fields.as_slice() else {
                return None;
            };
            if *host != "127.0.0.1" || name.is_empty() {
                return None;
            }
            Some(format!("{name}={value}"))
        })
        .collect::<Vec<_>>();
    Ok(headers.join("; "))
}

fn owner_cookie(runtime: &Path) -> AccessResult<PathBuf> {
    let jar = runtime.join("owner.cookies");
    let client = client(Duration::from_secs(10))?;
    let head = |cookie: &str| {
        client
            .head(format!("{ORIGIN}/"))
            .header(ORIGIN_HEADER, ORIGIN)
            .header(COOKIE, cookie)
            .send()
    };
    let prior = cookies(&jar).unwrap_or_default();
    if head(&prior)?.status() == reqwest::StatusCode::OK {
        return Ok(jar);
    }
    let log = fs::read_to_string(runtime.join("launch.log"))?;
    let prefix = format!("dsh web: {ORIGIN}/?token=");
    let token = log
        .lines()
        .rev()
        .filter_map(|line| line.strip_prefix(&prefix))
        .find(|token| {
            !token.is_empty()
                && token
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        })
        .ok_or(Error("ValueError"))?;
    let response: Response = client
        .get(format!("{ORIGIN}/"))
        .query(&[("token", token)])
        .header(ORIGIN_HEADER, ORIGIN)
        .send()?
        .error_for_status()?;
    let mut staged = tempfile::NamedTempFile::new_in(runtime)?;
    writeln!(staged, "# Netscape HTTP Cookie File")?;
    for header in response.headers().get_all(SET_COOKIE) {
        let Ok(header) = header.to_str() else {
            continue;
        };
        let Some((name, value)) = header
            .split(';')
            .next()
            .and_then(|value| value.split_once('='))
        else {
            continue;
        };
        if !name.is_empty() && !name.contains('\t') && !value.contains('\t') {
            writeln!(staged, "127.0.0.1\tFALSE\t/\tFALSE\t0\t{name}\t{value}")?;
        }
    }
    staged.flush()?;
    head(&cookies(staged.path())?)?.error_for_status()?;
    staged.persist(&jar).map_err(|error| error.error)?;
    Ok(jar)
}

fn tunnel() -> io::Result<()> {
    let upstream = TcpStream::connect("127.0.0.1:8765")?;
    let mut sender = upstream.try_clone()?;
    std::thread::spawn(move || {
        let direction = if io::copy(&mut io::stdin().lock(), &mut sender).is_ok() {
            Shutdown::Write
        } else {
            Shutdown::Both
        };
        let _ = sender.shutdown(direction);
    });
    let outcome: io::Result<()> = (|| {
        let mut stdout = io::stdout().lock();
        let mut buffer = [0; 8192];
        loop {
            let size = match (&upstream).read(&mut buffer) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if size == 0 {
                return Ok(());
            }
            stdout.write_all(&buffer[..size])?;
            // Forward each chunk before waiting for more data, even without a newline.
            stdout.flush()?;
        }
    })();
    match outcome {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(error),
    }
}

fn flush_filesystems() -> AccessResult<()> {
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    for path in ["/", "/mnt/storage", "/mnt/exchange"] {
        if path != "/"
            && !mounts.lines().any(|line| {
                line.split_once(" - ").is_some_and(|(header, fs)| {
                    matches!(fs.split_whitespace().next(), Some("nfs" | "nfs4"))
                        && header.split_whitespace().nth(4) == Some(path)
                })
            })
        {
            continue;
        }
        let output = platform::run(
            Path::new("/usr/bin/sync"),
            &["-f", path],
            Duration::from_secs(15),
        )?;
        if !output.status.success() {
            return Err(Error("CalledProcessError"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restricts_guest_and_web_methods() {
        assert!(approved("terminal/create", &Value::Null, false));
        assert!(!approved("terminal/create", &Value::Null, true));
        assert!(!approved("vmnook-admin-shell", &Value::Null, false));
        assert!(approved("workspace/delete", &Value::Null, true));
        assert!(!approved("workspace/delete", &Value::Null, false));
        let mut request = json!({"payload": {"args": {
            "ns": "ui-settings-general",
            "ops": [{"op": "set", "path": ["welcomeNoticeVersion"], "value": "2026-09-28.1"}],
            "expectedRevision": 0
        }}});
        assert!(approved("settings/mutate", &request, true));
        request["payload"]["args"]["expectedRevision"] = json!(false);
        assert!(!approved("settings/mutate", &request, true));
    }
}
