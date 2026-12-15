// Trial-only one-shot transports. No user request can access them until
// wake completes and the process, assignment and user are rechecked.
use super::{Failure, Host, Result, web};
use std::collections::VecDeque;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream as Socket;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

pub(crate) fn enabled(name: &str) -> bool {
    match std::env::var("VMNOOK_TRIAL").as_deref() {
        Ok("resume14") => name == "latency",
        Ok("resume14-fixture") => {
            matches!(name, "detached" | "testtwo")
                && std::fs::read("/proc/sys/kernel/random/boot_id")
                    .as_deref()
                    .ok()
                    == Some(b"fixture-boot\n")
        }
        _ => false,
    }
}

fn fail() -> Failure {
    Failure::failed("Prepared transport unavailable")
}
fn require(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(fail()) }
}

struct Slot {
    socket: Option<Socket>,
    relay: JoinHandle<std::io::Result<()>>,
}

impl Slot {
    fn usable(&self) -> bool {
        let Some(socket) = &self.socket else {
            return false;
        };
        if self.relay.is_finished() {
            return false;
        }
        // The peer can close before the relay task reports its exit. An
        // unused HTTP connection must be writable and have no input or EOF.
        let mut fd = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN | libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: fd is a single live pollfd and the socket is borrowed above.
        let count = unsafe { libc::poll(&mut fd, 1, 0) };
        count == 1 && fd.revents == libc::POLLOUT
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if self.socket.is_some() {
            self.relay.abort();
        }
    }
}

pub(crate) struct Prepared {
    owner: String,
    directory: Arc<tempfile::TempDir>,
    websocket: Mutex<VecDeque<Slot>>,
    listing: Mutex<VecDeque<Slot>>,
}

impl Prepared {
    fn open(
        host: &Host,
        name: &str,
        directory: &Arc<tempfile::TempDir>,
        leader: bool,
    ) -> Result<Slot> {
        let rt = tokio::runtime::Handle::try_current().map_err(|_| fail())?;
        let (client, server) = Socket::pair()?;
        client.set_nonblocking(true)?;
        let host = host.clone();
        let vm = name.to_string();
        let lease = directory.clone();
        let relay = rt.spawn(async move {
            let path = lease.path().join("transport");
            let r = web::tunnel_in(&host, &vm, server, Some(&path), leader).await;
            drop(lease);
            r
        });
        Ok(Slot {
            socket: Some(client),
            relay,
        })
    }

    // Called at most once before publication. Do not start a second
    // master or put a partial pair in the queues on allocation failure.
    pub(crate) fn add_second_pair(&self, host: &Host, name: &str) -> Result<()> {
        let ws = Self::open(host, name, &self.directory, false)?;
        let list = Self::open(host, name, &self.directory, false)?;
        self.websocket.lock().unwrap().push_back(ws);
        self.listing.lock().unwrap().push_back(list);
        Ok(())
    }

    pub(crate) fn start(host: &Host, name: &str, owner: &str) -> Result<Arc<Self>> {
        let d = tempfile::Builder::new()
            .prefix("wake14-")
            .tempdir_in(super::runtime_dir()?)?;
        super::make_private(d.path())?;
        let directory = Arc::new(d);
        let ws = Self::open(host, name, &directory, true)?;
        let path = directory.path().join("transport");
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            require(!ws.relay.is_finished() && Instant::now() < deadline)?;
            match path.symlink_metadata() {
                Ok(metadata) => {
                    require(
                        metadata.file_type().is_socket()
                            && metadata.uid() == 0
                            && metadata.mode() & 0o077 == 0,
                    )?;
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    std::thread::sleep(Duration::from_millis(2))
                }
                Err(e) => return Err(e.into()),
            }
        }
        let list = Self::open(host, name, &directory, false)?;
        let pair = Arc::new(Self {
            owner: owner.to_owned(),
            websocket: Mutex::new(VecDeque::from([ws])),
            listing: Mutex::new(VecDeque::from([list])),
            directory,
        });
        Ok(pair)
    }

    // Before publication the leader is carrying the readiness check itself.
    // All unclaimed channels expire together after publication.
    pub(crate) fn expire_unused(self: &Arc<Self>) {
        let unused = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            if let Some(pair) = unused.upgrade() {
                pair.websocket.lock().unwrap().clear();
                pair.listing.lock().unwrap().clear();
            }
        });
    }

    pub(super) fn connected(&self) -> bool {
        [&self.websocket, &self.listing]
            .iter()
            .all(|slot| slot.lock().unwrap().front().is_some_and(Slot::usable))
    }

    pub(super) fn path(&self) -> std::path::PathBuf {
        self.directory.path().join("transport")
    }

    pub(crate) fn take(&self, user: &str, websocket: bool) -> Option<Socket> {
        if user != self.owner {
            return None;
        }
        let slot = if websocket {
            &self.websocket
        } else {
            &self.listing
        };
        // Fail over only before handing the stream to HTTP or WebSocket.
        // After handoff we cannot know whether the guest saw the request.
        let mut queue = slot.lock().unwrap();
        while let Some(mut transport) = queue.pop_front() {
            if transport.usable() {
                return transport.socket.take();
            }
        }
        None
    }
}
// Reuse the enrolled VM's own host, key and host-key checks. Only the
// WebSocket transport may establish a connection. No persistent master.
pub(super) fn transport(mut args: Vec<String>, path: &Path, leader: bool) -> Result<Vec<String>> {
    let path = path.to_str().ok_or_else(fail)?;
    require(!path.contains('%') && path.len() < 100)?;
    let op = args.last().map(String::as_str);
    require(
        matches!(op, Some("web-cookie" | "web-tunnel")) && (!leader || op == Some("web-tunnel")),
    )?;
    let mut changes = 0;
    for arg in &mut args {
        if arg == "ControlMaster=no" {
            if leader {
                *arg = "ControlMaster=yes".into()
            }
            changes += 1;
        } else if arg == "ControlPath=none" {
            *arg = format!("ControlPath={path}");
            changes += 1;
        } else if arg.starts_with("ProxyCommand=") || arg.starts_with("ProxyJump=") {
            return Err(fail());
        }
    }
    require(changes == 2 && args.iter().any(|a| a == "ControlPersist=no"))?;
    if !leader {
        args.splice(
            0..0,
            ["-o".to_owned(), "ProxyCommand=/bin/false".to_owned()],
        );
    }
    Ok(args)
}

#[cfg(test)]
mod mux_tests {
    use super::*;
    fn prepared() -> Prepared {
        Prepared {
            owner: "alice".into(),
            directory: Arc::new(tempfile::tempdir().unwrap()),
            websocket: Mutex::default(),
            listing: Mutex::default(),
        }
    }

    fn enqueue(queue: &Mutex<VecDeque<Slot>>) -> Socket {
        let (client, server) = Socket::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        queue.lock().unwrap().push_back(Slot {
            socket: Some(client),
            relay: tokio::spawn(std::future::pending()),
        });
        server
    }

    #[tokio::test]
    async fn prepared_channels_are_owner_only_fifo_and_single_use() {
        use std::io::{Read, Write};
        let ready = prepared();
        for (ws, queue) in [(true, &ready.websocket), (false, &ready.listing)] {
            let peers = [enqueue(queue), enqueue(queue)];
            for mut peer in peers {
                assert!(ready.take("bob", ws).is_none());
                peer.set_nonblocking(true).unwrap();
                ready.take("alice", ws).unwrap().write_all(b"x").unwrap();
                let mut data = [0];
                peer.read_exact(&mut data).unwrap();
                assert_eq!(&data, b"x");
            }
            assert!(ready.take("alice", ws).is_none());
        }
    }

    #[tokio::test]
    async fn closed_peer_before_relay_exit_does_not_consume_a_request() {
        let ready = prepared();
        for (ws, queue) in [(true, &ready.websocket), (false, &ready.listing)] {
            drop(enqueue(queue));
            assert!(
                ready.take("alice", ws).is_none(),
                "must fall back before sending"
            );
        }
    }

    #[tokio::test]
    async fn finished_relay_does_not_hide_a_live_second_slot() {
        let ready = prepared();
        for (ws, queue) in [(true, &ready.websocket), (false, &ready.listing)] {
            let _first = enqueue(queue);
            queue.lock().unwrap().front().unwrap().relay.abort();
            tokio::task::yield_now().await;
            assert!(queue.lock().unwrap().front().unwrap().relay.is_finished());
            let _second = enqueue(queue);
            assert!(ready.take("alice", ws).is_some());
            assert!(ready.take("alice", ws).is_none());
        }
    }

    fn sample(op: &str) -> Vec<String> {
        [
            "-F",
            "/dev/null",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ControlMaster=no",
            "-o",
            "ControlPath=none",
            "-o",
            "ControlPersist=no",
            "fixture",
            "",
        ]
        .into_iter()
        .map(|s| if s.is_empty() { op.into() } else { s.into() })
        .collect()
    }
    #[test]
    fn only_the_first_tunnel_can_create_a_connection() {
        let path = Path::new("/run/fixture/transport");
        for (role, leader) in [
            ("web-tunnel", true),
            ("web-tunnel", false),
            ("web-cookie", false),
        ] {
            let args = transport(sample(role), path, leader).unwrap();
            assert_eq!(args.iter().any(|a| a == "ProxyCommand=/bin/false"), !leader);
            assert_eq!(args.iter().any(|a| a == "ControlMaster=yes"), leader);
            assert!(args.contains(&"ControlPath=/run/fixture/transport".into()));
            assert!(args.contains(&"ControlPersist=no".into()));
            assert!(args.contains(&"StrictHostKeyChecking=yes".into()));
            assert_eq!(args.last().unwrap(), role);
        }
        assert!(transport(sample("web-cookie"), path, true).is_err());
        assert!(transport(sample("flush"), path, false).is_err());
        assert!(transport(sample("web-tunnel"), Path::new("/tmp/%r"), true).is_err());
    }
    #[test]
    fn existing_management_socket_is_not_accepted() {
        let mut args = sample("web-cookie");
        args[7] = "ControlPath=fixture.sock".into();
        assert!(transport(args, Path::new("/run/fixture/transport"), false).is_err());
    }
}
