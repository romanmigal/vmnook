use crate::cli::{Failure, Result};
use serde_json::Value;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;
use wait_timeout::ChildExt;

pub const RELEASE_FIRECRACKER: &str = "/usr/local/lib/vmnook/firecracker";

pub async fn shutdown_signal() -> io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        _ = interrupt.recv() => (),
        _ = terminate.recv() => (),
    }
    Ok(())
}

pub fn service_ready() -> io::Result<()> {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixDatagram};
        let address = match path.as_bytes().strip_prefix(b"@") {
            Some(name) => SocketAddr::from_abstract_name(name)?,
            None => SocketAddr::from_pathname(path)?,
        };
        UnixDatagram::unbound()?.send_to_addr(b"READY=1", &address)?;
    }
    Ok(())
}

#[derive(Clone)]
pub struct Host {
    pub vms: PathBuf,
    pub units: PathBuf,
    pub findmnt: PathBuf,
    pub lsblk: PathBuf,
    pub rsync: PathBuf,
    pub ip: PathBuf,
    pub sysctl: PathBuf,
    pub iptables: PathBuf,
    pub ip6tables: PathBuf,
    pub config: PathBuf,
    pub systemctl: PathBuf,
    pub proc: PathBuf,
    pub journalctl: PathBuf,
    pub gateway: PathBuf,
    pub debugfs: PathBuf,
    pub firecracker: PathBuf,
    pub ssh_keygen: PathBuf,
    pub mountpoint: PathBuf,
    pub ss: PathBuf,
    pub exportfs: PathBuf,
}

impl Default for Host {
    fn default() -> Self {
        Self {
            vms: "/srv/ssd/vms".into(),
            units: "/etc/systemd/system".into(),
            findmnt: "/usr/bin/findmnt".into(),
            lsblk: "/usr/bin/lsblk".into(),
            rsync: "/usr/bin/rsync".into(),
            ip: "/usr/sbin/ip".into(),
            sysctl: "/usr/sbin/sysctl".into(),
            iptables: "/usr/sbin/iptables".into(),
            ip6tables: "/usr/sbin/ip6tables".into(),
            config: "/etc/vm-lifecycle.json".into(),
            systemctl: "/usr/bin/systemctl".into(),
            proc: "/proc".into(),
            journalctl: "/usr/bin/journalctl".into(),
            gateway: "/etc/harness-gateway".into(),
            debugfs: "/usr/sbin/debugfs".into(),
            firecracker: select_firecracker(
                Path::new("/usr/local/bin/firecracker-gicv2-test"),
                Path::new(RELEASE_FIRECRACKER),
            ),
            ssh_keygen: "/usr/bin/ssh-keygen".into(),
            mountpoint: "/usr/bin/mountpoint".into(),
            ss: "/usr/bin/ss".into(),
            exportfs: "/usr/sbin/exportfs".into(),
        }
    }
}

pub(crate) fn select_firecracker(legacy: &Path, release: &Path) -> PathBuf {
    if !legacy.is_file() && release.is_file() {
        release.into()
    } else {
        legacy.into()
    }
}

impl Host {
    pub fn unit_state(&self, name: &str) -> Result<String> {
        let unit = format!("firecracker-{name}.service");
        let output = run(
            &self.systemctl,
            &["show", "--property=ActiveState", &unit],
            Duration::from_secs(5),
        )?;
        if !output.status.success() {
            return Err(Failure::failed(format!(
                "systemctl show --property=ActiveState {unit}: {}",
                output.status
            )));
        }
        let output = String::from_utf8_lossy(&output.stdout);
        output
            .lines()
            .find_map(|line| line.strip_prefix("ActiveState="))
            .map(str::to_owned)
            .ok_or_else(|| Failure::failed("'ActiveState'"))
    }

    pub fn identity(&self, pid: u64) -> Option<Value> {
        let boot = std::fs::read_to_string(self.proc.join("sys/kernel/random/boot_id")).ok()?;
        let stat = std::fs::read_to_string(self.proc.join(pid.to_string()).join("stat")).ok()?;
        let (_, fields) = stat.rsplit_once(')')?;
        let mut fields = fields.split_whitespace();
        if fields.next()? == "Z" {
            return None;
        }
        Some(serde_json::json!([boot.trim(), pid, fields.nth(18)?]))
    }

    pub fn alive(&self, identity: &Value) -> bool {
        identity
            .as_array()
            .filter(|fields| fields.len() == 3)
            .and_then(|fields| fields[1].as_u64())
            .and_then(|pid| self.identity(pid))
            .is_some_and(|candidate| candidate == *identity)
    }
}

pub fn available_space(directory: &File) -> io::Result<u128> {
    let mut space = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(directory.as_raw_fd(), space.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let space = unsafe { space.assume_init() };
    Ok(u128::from(space.f_bavail) * u128::from(space.f_frsize))
}

/// Read one JSON document through EOF. Use a dedicated reader because
/// buffered bytes are discarded on error and cannot be read back.
pub(crate) fn read_json_from(reader: impl Read) -> Result<Value> {
    // serde_json reads one byte at a time. Buffer only this read, never across opens.
    Ok(serde_json::from_reader(BufReader::new(reader))?)
}

pub fn read_json(path: &Path) -> Result<Value> {
    read_json_from(File::open(path).map_err(|error| path_error(error, path))?)
}

pub fn optional_json(path: &Path) -> Result<Option<Value>> {
    match File::open(path) {
        Ok(file) => read_json_from(file).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(path_error(error, path)),
    }
}

pub fn path_error(error: io::Error, path: &Path) -> Failure {
    let code = error.raw_os_error().unwrap_or_default();
    let message = error.to_string();
    let message = message.split(" (os error ").next().unwrap_or(&message);
    Failure::failed(format!("[Errno {code}] {message}: '{}'", path.display()))
}

pub fn assignment_lock(vms: &Path) -> Result<File> {
    let result = std::fs::DirBuilder::new().mode(0o700).create(vms);
    if let Err(error) = result
        && (error.kind() != io::ErrorKind::AlreadyExists || !vms.is_dir())
    {
        return Err(path_error(error, vms));
    }
    let path = vms.join(".provision.lock");
    lock_file(&path, libc::LOCK_EX, false)
}

pub fn assignment_read_lock(vms: &Path) -> Result<File> {
    let path = vms.join(".provision.lock");
    let file = open_owned(&path, 0o077, true).map_err(|error| path_error(error, &path))?;
    flock(&file, libc::LOCK_SH).map_err(|error| path_error(error, &path))?;
    Ok(file)
}

fn ensure_lifecycle_dir(dir: &Path) -> Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        Err(error) => Err(path_error(error, dir)),
    }
}

pub fn lifecycle_lock(dir: &Path) -> Result<File> {
    ensure_lifecycle_dir(dir)?;
    lock_file(&dir.join("admission.lock"), libc::LOCK_EX, true)
}

// Each waiter holds a shared lock only until admission. The kernel drops
// the signal on exit, even if a waiting controller is killed.
pub fn wake_lock(dir: &Path) -> Result<File> {
    ensure_lifecycle_dir(dir)?;
    let _waiting = lock_file(&dir.join("wake.lock"), libc::LOCK_SH, true)?;
    lock_file(&dir.join("admission.lock"), libc::LOCK_EX, true)
}

// Called with admission held. Never wait here for a controller needing it.
pub fn wake_pending(dir: &Path) -> Result<bool> {
    Ok(lock_file_impl(&dir.join("wake.lock"), libc::LOCK_EX | libc::LOCK_NB, true)?.is_none())
}

// Only call after releasing admission. Wait for queued starters to acquire
// admission or exit, then join the queue without blocking any new starters.
pub fn after_wake_lock(dir: &Path) -> Result<File> {
    drop(lock_file(&dir.join("wake.lock"), libc::LOCK_EX, true)?);
    lock_file(&dir.join("admission.lock"), libc::LOCK_EX, true)
}

pub fn lock_file(path: &Path, mode: libc::c_int, recheck: bool) -> Result<File> {
    lock_file_impl(path, mode, recheck)?
        .ok_or_else(|| path_error(io::Error::from(io::ErrorKind::WouldBlock), path))
}

pub fn try_lifecycle_lock(dir: &Path, mode: libc::c_int) -> Result<Option<File>> {
    lock_file_impl(&dir.join("admission.lock"), mode | libc::LOCK_NB, true)
}

fn lock_file_impl(path: &Path, mode: libc::c_int, recheck: bool) -> Result<Option<File>> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| path_error(error, path))?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.uid() != unsafe { libc::geteuid() } {
        return Err(Failure::failed(format!(
            "Unsafe lock file: {}",
            path.display()
        )));
    }
    if let Err(error) = flock(&file, mode) {
        return if mode & libc::LOCK_NB != 0 && error.kind() == io::ErrorKind::WouldBlock {
            Ok(None)
        } else {
            Err(path_error(error, path))
        };
    }
    if recheck {
        let current = std::fs::symlink_metadata(path).ok();
        if !current.is_some_and(|info| info.dev() == opened.dev() && info.ino() == opened.ino()) {
            return Err(Failure::refused(
                "VM changed while waiting for its lifecycle lock",
            ));
        }
    }
    Ok(Some(file))
}

pub fn flock(file: &File, mode: libc::c_int) -> io::Result<()> {
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), mode) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

pub fn run(program: &Path, args: &[&str], timeout: Duration) -> io::Result<Output> {
    run_with_input(program, args, timeout, None)
}

pub fn stdin_bytes(input: &[u8]) -> io::Result<Stdio> {
    let mut file = tempfile::tempfile_in("/tmp")?;
    file.write_all(input)?;
    file.rewind()?;
    Ok(Stdio::from(file))
}

pub fn run_with_input(
    program: &Path,
    args: &[&str],
    timeout: Duration,
    input: Option<&[u8]>,
) -> io::Result<Output> {
    let stdin = match input {
        Some(input) => stdin_bytes(input)?,
        None => Stdio::null(),
    };
    // Capture in unlinked files so an inherited pipe cannot keep this process waiting.
    let mut stdout = tempfile::tempfile_in("/tmp")?;
    let mut stderr = tempfile::tempfile_in("/tmp")?;
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("LANG", "C.UTF-8")
        .stdin(stdin)
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()?;
    let status = match child.wait_timeout(timeout)? {
        Some(status) => status,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "{} timed out after {} seconds",
                    program.display(),
                    timeout.as_secs()
                ),
            ));
        }
    };
    stdout.rewind()?;
    stderr.rewind()?;
    Ok(Output {
        status,
        stdout: read_bounded(stdout, 32 << 20)?,
        stderr: read_bounded(stderr, 32 << 20)?,
    })
}

pub fn read_bounded(file: File, limit: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    Ok(data)
}

pub fn open_owned(path: &Path, forbidden_mode: u32, single_link: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    if !info.is_file()
        || info.uid() != unsafe { libc::geteuid() }
        || info.mode() & forbidden_mode != 0
        || (single_link && info.nlink() != 1)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("Unsafe owner, type or permissions for {}", path.display()),
        ));
    }
    Ok(file)
}

pub fn write_json(path: &Path, value: &Value) -> Result<()> {
    write_atomic(
        path,
        crate::json::python_json(value, true)?.as_bytes(),
        0o600,
    )
}

pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let directory = path.parent().expect("managed paths have a parent");
    let mut staged = tempfile::NamedTempFile::new_in(directory)?;
    staged
        .as_file()
        .set_permissions(std::fs::Permissions::from_mode(mode))?;
    staged.write_all(data)?;
    staged.flush()?;
    staged.as_file().sync_all()?;
    staged.persist(path).map_err(|error| error.error)?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

pub fn debugfs(host: &Host, disk: &Path, request: &str, seconds: u64) -> Option<String> {
    let disk = disk.to_str()?;
    let output = run(
        &host.debugfs,
        &["-R", request, disk],
        Duration::from_secs(seconds),
    )
    .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn create_private_json(path: &Path, value: &Value) -> Result<()> {
    let directory = path.parent().expect("managed paths have a parent");
    let mut staged = tempfile::NamedTempFile::new_in(directory)?;
    staged.write_all(crate::json::python_json(value, true)?.as_bytes())?;
    staged.flush()?;
    staged.as_file().sync_all()?;
    staged
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

pub fn open_dir(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
}

pub fn open_relative(root: &File, path: &Path, directory: bool) -> io::Result<File> {
    let mut current = root.try_clone()?;
    let mut parts = path.components().peekable();
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a relative path",
            ));
        };
        let name = CString::new(name.as_bytes())?;
        let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        if parts.peek().is_some() || directory {
            flags |= libc::O_DIRECTORY;
        }
        let fd = unsafe { libc::openat(current.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        current = unsafe { File::from_raw_fd(fd) };
    }
    if !directory && !current.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    Ok(current)
}

pub fn rename_new(staging: &Path, destination: &Path) -> io::Result<()> {
    rename_new_at(libc::AT_FDCWD, staging, libc::AT_FDCWD, destination)
}

pub fn rename_new_at(
    source_parent: RawFd,
    staging: &Path,
    target_parent: RawFd,
    destination: &Path,
) -> io::Result<()> {
    let staging = CString::new(staging.as_os_str().as_bytes())?;
    let destination = CString::new(destination.as_os_str().as_bytes())?;
    #[cfg(target_os = "linux")]
    let status = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            source_parent,
            staging.as_ptr(),
            target_parent,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(target_os = "macos")]
    let status = unsafe {
        libc::renameatx_np(
            source_parent,
            staging.as_ptr(),
            target_parent,
            destination.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if status < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

struct Echo<'a>(&'a File, libc::termios);

impl Drop for Echo<'_> {
    fn drop(&mut self) {
        unsafe { libc::tcsetattr(self.0.as_raw_fd(), libc::TCSANOW, &self.1) };
    }
}

pub fn password_pair(prompt: &str) -> Result<(String, String)> {
    let mut values = read_secrets(&[prompt, "Repeat password: "])?.into_iter();
    Ok((values.next().unwrap(), values.next().unwrap()))
}

pub fn password(prompt: &str) -> Result<String> {
    Ok(read_secrets(&[prompt])?.pop().unwrap())
}

pub fn prompt(prompt: &str) -> Result<String> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| Failure::usage("An interactive terminal is required to ask for a VM name"))?;
    write!(tty, "{prompt}")?;
    tty.flush()?;
    let mut answer = String::new();
    BufReader::new(&tty).take(256).read_line(&mut answer)?;
    if !answer.ends_with('\n') {
        return Err(Failure::usage("Incomplete VM name"));
    }
    Ok(answer.trim().to_owned())
}

fn read_secrets(prompts: &[&str]) -> Result<Vec<String>> {
    let tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    let mut saved = std::mem::MaybeUninit::<libc::termios>::uninit();
    if unsafe { libc::tcgetattr(tty.as_raw_fd(), saved.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let saved = unsafe { saved.assume_init() };
    let mut options = saved;
    options.c_lflag &= !(libc::ECHO | libc::ISIG);
    if unsafe { libc::tcsetattr(tty.as_raw_fd(), libc::TCSAFLUSH, &options) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let echo = Echo(&tty, saved);
    let mut output = &tty;
    let mut reader = BufReader::new(&tty);
    let mut read = |prompt: &str| -> Result<String> {
        write!(output, "{prompt}")?;
        output.flush()?;
        let mut input = String::new();
        let size = reader.by_ref().take(32_769).read_line(&mut input)?;
        if size == 0 || !input.ends_with('\n') {
            return Err(Failure::failed("Incomplete password input"));
        }
        writeln!(output)?;
        if input.ends_with('\n') {
            input.pop();
        }
        Ok(input)
    };
    let values = prompts.iter().map(|prompt| read(prompt)).collect();
    drop(echo);
    values
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn optional_json_only_treats_missing_files_as_absent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("optional.json");
        assert_eq!(optional_json(&path).unwrap(), None);
        fs::write(&path, "null").unwrap();
        assert_eq!(optional_json(&path).unwrap(), Some(Value::Null));
        fs::write(&path, "{").unwrap();
        assert!(optional_json(&path).is_err());
    }

    #[test]
    fn json_reads_are_buffered_and_validate_the_entire_document() {
        struct CountReads<'a> {
            bytes: &'a [u8],
            calls: usize,
        }
        impl Read for CountReads<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.calls += 1;
                self.bytes.read(buf)
            }
        }

        let value = Value::String("∎".repeat(9000));
        let text = value.to_string();
        let mut reader = CountReads {
            bytes: text.as_bytes(),
            calls: 0,
        };
        assert_eq!(read_json_from(&mut reader).unwrap(), value);
        assert!(reader.calls < 100, "{} reads", reader.calls);
        assert!(read_json_from(format!("{text} null").as_bytes()).is_err());
        assert!(read_json_from(&text.as_bytes()[..text.len() - 1]).is_err());
    }

    #[test]
    fn legacy_integers_and_unknown_fields_round_trip() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("activity.json");
        let text =
            r#"{"activity":340282366920938463463374607431768211455,"future":{"sample":"∎"}}"#;
        fs::write(&file, text).unwrap();
        let value = read_json(&file).unwrap();
        let inode = fs::metadata(&file).unwrap().ino();
        write_json(&file, &value).unwrap();
        assert_ne!(fs::metadata(&file).unwrap().ino(), inode);
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        assert_eq!(read_json(&file).unwrap(), value);
        assert!(
            fs::read_to_string(&file)
                .unwrap()
                .contains("340282366920938463463374607431768211455")
        );
    }

    #[test]
    fn assignment_lock_excludes_a_second_open_and_releases_on_drop() {
        let directory = tempfile::tempdir().unwrap();
        let lock = assignment_lock(directory.path()).unwrap();
        let path = directory.path().join(".provision.lock");
        assert!(lock_file(&path, libc::LOCK_EX | libc::LOCK_NB, false).is_err());
        drop(lock);
        // A concurrent test can fork just before this descriptor closes. The
        // child releases its copy at exec via O_CLOEXEC.
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while lock_file(&path, libc::LOCK_EX | libc::LOCK_NB, false).is_err() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let reader = assignment_read_lock(directory.path()).unwrap();
        let reader2 = assignment_read_lock(directory.path()).unwrap();
        assert!(lock_file(&path, libc::LOCK_EX | libc::LOCK_NB, false).is_err());
        drop((reader, reader2));
    }
}
