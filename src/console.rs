use crate::{
    cli::{Failure, Result},
    inspect::vm_name,
};
use clap::{Arg, ArgMatches, Command};
use std::fs::{File, Permissions, create_dir_all, remove_file, set_permissions, symlink_metadata};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command as Process, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

static SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn interrupted(signal: libc::c_int) {
    SIGNAL.store(signal, Ordering::Relaxed);
}

struct Signals {
    handlers: Vec<(libc::c_int, libc::sigaction)>,
}

impl Signals {
    fn install() -> io::Result<Self> {
        SIGNAL.store(0, Ordering::Relaxed);
        let mut state = Self {
            handlers: Vec::new(),
        };
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                let mut previous: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = interrupted as *const () as usize;
                libc::sigemptyset(&mut action.sa_mask);
                syscall(libc::sigaction(signal, &action, &mut previous))?;
                state.handlers.push((signal, previous));
            }
        }
        Ok(state)
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for (signal, previous) in &self.handlers {
            unsafe { libc::sigaction(*signal, previous, std::ptr::null_mut()) };
        }
    }
}

struct RawTerminal {
    fd: RawFd,
    saved: libc::termios,
}

impl RawTerminal {
    fn set_raw(fd: RawFd) -> io::Result<libc::termios> {
        unsafe {
            let mut saved = std::mem::zeroed();
            syscall(libc::tcgetattr(fd, &mut saved))?;
            let mut raw = saved;
            libc::cfmakeraw(&mut raw);
            syscall(libc::tcsetattr(fd, libc::TCSAFLUSH, &raw))?;
            Ok(saved)
        }
    }
}

impl Drop for RawTerminal {
    fn drop(&mut self) {
        unsafe { libc::tcsetattr(self.fd, libc::TCSADRAIN, &self.saved) };
    }
}

struct SocketPath<'a>(&'a Path);

impl Drop for SocketPath<'_> {
    fn drop(&mut self) {
        let _ = remove_file(self.0);
    }
}

fn syscall(result: libc::c_int) -> io::Result<()> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn poll(fds: &mut [libc::pollfd], milliseconds: i32) -> io::Result<()> {
    let count = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, milliseconds) };
    if count < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_fd(fd: RawFd) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}

pub(crate) fn serve(path: &Path, mut command: Process) -> Result<u8> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    create_dir_all(parent)?;
    set_permissions(parent, Permissions::from_mode(0o700))?;
    match symlink_metadata(path) {
        Ok(existing) if existing.file_type().is_socket() => match UnixStream::connect(path) {
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => remove_file(path)?,
            Err(error) => return Err(error.into()),
            Ok(_) => {
                return Err(Failure::failed(format!(
                    "Console already listening: {}",
                    path.display()
                )));
            }
        },
        Ok(_) => return Err(Failure::failed(format!("Not a socket: {}", path.display()))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }

    let _signals = Signals::install()?;
    let (mut master, slave) = unsafe {
        let (mut master, mut slave) = (-1, -1);
        syscall(libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        ))?;
        let (master, slave) = (File::from_raw_fd(master), File::from_raw_fd(slave));
        for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
            syscall(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC))?;
        }
        (master, slave)
    };
    RawTerminal::set_raw(slave.as_raw_fd())?;
    let listener = UnixListener::bind(path)?;
    let _socket = SocketPath(path);
    set_permissions(path, Permissions::from_mode(0o600))?;

    command
        .stdin(Stdio::from(slave.try_clone()?))
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave));
    unsafe {
        command.pre_exec(|| syscall(libc::setsid()));
    }
    let mut child = command.spawn()?;
    drop(command);
    let result = forward(&listener, &mut master, &mut child);
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let signal = SIGNAL.load(Ordering::Relaxed);
        unsafe {
            libc::kill(
                child.id() as libc::pid_t,
                if signal == 0 { libc::SIGTERM } else { signal },
            )
        };
        use wait_timeout::ChildExt;
        if !matches!(child.wait_timeout(Duration::from_secs(2)), Ok(Some(_))) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    Ok(result?)
}

fn forward(listener: &UnixListener, master: &mut File, child: &mut Child) -> io::Result<u8> {
    let mut client: Option<UnixStream> = None;
    let mut buffer = [0; 65536];
    loop {
        let signal = SIGNAL.load(Ordering::Relaxed);
        if signal != 0 {
            return Ok((128 + signal) as u8);
        }
        if let Some(status) = child.try_wait()? {
            return Ok(status
                .code()
                .unwrap_or_else(|| -status.signal().unwrap_or(1)) as u8);
        }
        let mut fds = [
            read_fd(listener.as_raw_fd()),
            read_fd(master.as_raw_fd()),
            read_fd(client.as_ref().map_or(-1, AsRawFd::as_raw_fd)),
        ];
        poll(&mut fds, 200)?;
        if fds[0].revents & libc::POLLIN != 0 {
            let (mut incoming, _) = listener.accept()?;
            incoming.set_write_timeout(Some(Duration::from_millis(200)))?;
            if client.is_some() {
                let _ = incoming.write_all(b"console busy\n");
            } else {
                client = Some(incoming);
            }
        }
        if fds[1].revents != 0 {
            match master.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    if client
                        .as_mut()
                        .is_some_and(|stream| stream.write_all(&buffer[..count]).is_err())
                    {
                        client = None;
                    }
                }
                Err(error) if error.raw_os_error() == Some(libc::EIO) => break,
                Err(error) => return Err(error),
            }
        }
        if fds[2].revents != 0
            && let Some(stream) = &mut client
        {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => client = None,
                Ok(count) => master.write_all(&buffer[..count])?,
            }
        }
    }
    let status = child.wait()?;
    Ok(status
        .code()
        .unwrap_or_else(|| -status.signal().unwrap_or(1)) as u8)
}

fn attach(path: &Path) -> Result<u8> {
    let metadata =
        symlink_metadata(path).map_err(|error| crate::platform::path_error(error, path))?;
    if metadata.is_symlink() {
        return Err(Failure::failed(format!(
            "Console socket is a symlink: {}",
            path.display()
        )));
    }
    if !metadata.file_type().is_socket() {
        return Err(Failure::failed(format!(
            "Not a Unix socket: {}",
            path.display()
        )));
    }
    let mut client =
        UnixStream::connect(path).map_err(|error| crate::platform::path_error(error, path))?;
    let _signals = Signals::install()?;
    let mut output = io::stdout().lock();
    let mut buffer = [0; 65536];
    let mut initial = [read_fd(client.as_raw_fd())];
    poll(&mut initial, 200)?;
    if initial[0].revents != 0 {
        let count = client.read(&mut buffer[..4096])?;
        if &buffer[..count] == b"console busy\n" {
            return Err(Failure::failed("console busy"));
        }
        if count == 0 {
            return Ok(0);
        }
        output.write_all(&buffer[..count])?;
        output.flush()?;
    }

    let mut input = io::stdin().lock();
    let fd = input.as_raw_fd();
    let _terminal = if unsafe { libc::isatty(fd) } == 1 {
        Some(RawTerminal {
            fd,
            saved: RawTerminal::set_raw(fd)?,
        })
    } else {
        None
    };
    loop {
        let signal = SIGNAL.load(Ordering::Relaxed);
        if signal != 0 {
            return Ok((128 + signal) as u8);
        }
        let mut fds = [read_fd(client.as_raw_fd()), read_fd(fd)];
        poll(&mut fds, 200)?;
        if fds[0].revents != 0 {
            let count = client.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            output.write_all(&buffer[..count])?;
            output.flush()?;
        }
        if fds[1].revents != 0 {
            let count = input.read(&mut buffer)?;
            let detach = buffer[..count].iter().position(|byte| *byte == 0x1d);
            client.write_all(&buffer[..detach.unwrap_or(count)])?;
            if count == 0 || detach.is_some() {
                break;
            }
        }
    }
    Ok(0)
}

fn socket_for(name: &str) -> PathBuf {
    PathBuf::from(format!("/run/firecracker-{name}/console.sock"))
}

pub fn public(name: &str) -> Result<u8> {
    if name == "root" || !vm_name(name) {
        return Err(Failure::refused(format!("Invalid VM name: {name}")));
    }
    let path = socket_for(name);
    let unavailable = || Failure::refused("console is not available; start the VM first");
    if !path.exists() {
        return Err(unavailable());
    }
    attach(&path).map_err(|error| {
        if error.message.starts_with("[Errno 2]") {
            unavailable()
        } else {
            error
        }
    })
}

pub fn command() -> Command {
    let socket = || Arg::new("socket").long("socket").required(true);
    Command::new("vmnook-console")
        .subcommand_required(true)
        .subcommand(Command::new("attach").arg(socket()))
        .subcommand(
            Command::new("serve")
                .arg(Arg::new("vm").long("vm").required(true))
                .arg(socket())
                .arg(
                    Arg::new("program")
                        .required(true)
                        .num_args(1..)
                        .trailing_var_arg(true)
                        .allow_hyphen_values(true),
                ),
        )
}

pub fn dispatch(args: &ArgMatches) -> Result<u8> {
    let (action, args) = args.subcommand().expect("console action");
    let target = args.get_one::<String>("socket").unwrap();
    if action == "attach" {
        let path = if target.contains('/') {
            PathBuf::from(target)
        } else {
            socket_for(target)
        };
        let result = attach(&path);
        if matches!(&result, Err(error) if error.message != "console busy") {
            return result.map_err(|error| Failure::failed(format!("Console: {}", error.message)));
        }
        return result;
    }
    let mut argv = args.get_many::<String>("program").unwrap();
    let mut process = Process::new(argv.next().unwrap());
    process.args(argv);
    serve(Path::new(target), process)
}
