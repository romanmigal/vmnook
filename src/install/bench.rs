use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use clap::Command;
use reqwest::Method;
use serde_json::json;

use crate::{
    cli::{Failure, Result},
    inspect::{self, vm_name},
    lifecycle::firecracker_api,
    platform::{self, Host},
};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn interrupted(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

pub fn command() -> Command {
    Command::new("bench-vm-ssd")
}

pub fn dispatch(host: &Host) -> Result<u8> {
    if !cfg!(target_os = "linux") || unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed("Run through sudo on the Pi VM host"));
    }
    let vm = std::env::var("VM")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or("alice".into());
    if !vm_name(&vm) || vm == "root" {
        return Err(Failure::failed("Invalid VM name in VM"));
    }
    let ip = std::env::var("GUEST")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or("172.16.0.2".into())
        .parse::<Ipv4Addr>()
        .map_err(|_| Failure::failed("Invalid IPv4 address in GUEST"))?;
    let ssd = std::env::var_os("BENCH_SSD")
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from("/srv/ssd/bench"), PathBuf::from);
    let sd = std::env::var_os("BENCH_SD")
        .filter(|value| !value.is_empty())
        .map_or_else(
            || {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/root"))
                    .join("fc-bench")
            },
            PathBuf::from,
        );

    let state = host.vms.join(&vm).join(".lifecycle");
    let registered = inspect::config(host)?.contains_key(&vm);
    if registered {
        return Err(Failure::failed(
            "Use an unmanaged benchmark VM so the watcher and Gateway cannot suspend or dispatch work during timing",
        ));
    }
    if platform::optional_json(&state.join("registry.json"))?.is_some_and(|registry| {
        inspect::truthy(&registry["snapshot"]) || registry["phase"] == "suspended"
    }) {
        return Err(Failure::failed(
            "Resume and stop the existing snapshot before benchmarking",
        ));
    }
    let lock = platform::lifecycle_lock(&state)?;
    let socket = PathBuf::from(format!("/run/firecracker-{vm}/api.sock"));
    for signal in [libc::SIGINT, libc::SIGTERM] {
        if unsafe { libc::signal(signal, interrupted as libc::sighandler_t) } == libc::SIG_ERR {
            return Err(std::io::Error::last_os_error().into());
        }
    }

    println!("== 1/4 Reference write of 256 MiB (fsync) ==");
    println!("  SSD: {:.3} s", raw_write(&ssd)?);
    println!("  SD:  {:.3} s", raw_write(&sd)?);
    println!("\n== 2/4 Cold boot of {vm} (stop → start → SSH) ==");
    let unit = format!("firecracker-{vm}.service");
    let ctl = |action| -> Result<()> {
        let output = platform::run(&host.systemctl, &[action, &unit], Duration::from_secs(60))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(Failure::failed(format!("systemctl {action} {unit} failed")))
        }
    };
    stopped_if_interrupted()?;
    ctl("stop")?;
    std::thread::sleep(Duration::from_secs(1));
    stopped_if_interrupted()?;
    ctl("start")?;
    let boot = wait_ssh(ip, 120)?;
    println!("  until SSH is ready: {boot} s");

    println!("\n== 3/4 RAM snapshot on SSD ==");
    let ssd_sample = measure(&vm, &socket, &ssd, ip)?;
    println!("\n== 4/4 RAM snapshot on SD ==");
    let sd_sample = measure(&vm, &socket, &sd, ip)?;
    drop(lock);
    println!(
        "\nNow:\n  Cold boot until SSH is ready:         {boot} s\n  RAM snapshot write, SSD           {:>8.3} s\n  RAM snapshot write, SD            {:>8.3} s\n  API resume, SSD                    {:>8.3} s\n  API resume, SD                     {:>8.3} s",
        ssd_sample.0, sd_sample.0, ssd_sample.1, sd_sample.1
    );
    Ok(0)
}

fn stopped_if_interrupted() -> Result<()> {
    if INTERRUPTED.load(Ordering::Relaxed) {
        Err(Failure::failed("Benchmark interrupted"))
    } else {
        Ok(())
    }
}

fn wait_ssh(ip: Ipv4Addr, seconds: u64) -> Result<u64> {
    let start = Instant::now();
    let address = SocketAddrV4::new(ip, 22).into();
    while start.elapsed() < Duration::from_secs(seconds) {
        stopped_if_interrupted()?;
        if TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_ok() {
            return Ok(start.elapsed().as_secs());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(Failure::failed("timed out"))
}

fn raw_write(root: &Path) -> Result<f64> {
    fs::create_dir_all(root)?;
    let mut file = tempfile::NamedTempFile::new_in(root)?;
    unsafe { libc::sync() };
    let start = Instant::now();
    let zeroes = vec![0_u8; 1 << 20];
    for _ in 0..256 {
        stopped_if_interrupted()?;
        file.write_all(&zeroes)?;
    }
    file.as_file().sync_all()?;
    Ok(start.elapsed().as_secs_f64())
}

fn measure(vm: &str, socket: &Path, root: &Path, ip: Ipv4Addr) -> Result<(f64, f64)> {
    stopped_if_interrupted()?;
    let stage = tempfile::tempdir_in(root)?;
    let memory = stage.path().join("memory");
    let resume = || {
        firecracker_api(
            vm,
            socket,
            Method::PATCH,
            "/vm",
            Some(json!({"state":"Resumed"})),
            10,
        )
    };
    let paused = firecracker_api(
        vm,
        socket,
        Method::PATCH,
        "/vm",
        Some(json!({"state":"Paused"})),
        10,
    );
    // A timed-out pause may have reached Firecracker.
    if let Err(error) = paused {
        let _ = resume();
        return Err(error);
    }
    let start = Instant::now();
    let snapshot = stopped_if_interrupted().and_then(|_| firecracker_api(vm, socket, Method::PUT, "/snapshot/create",
        Some(json!({"snapshot_type":"Full","snapshot_path": stage.path().join("state"),"mem_file_path":memory,"sync_snapshot_files":true})), 600));
    let write = start.elapsed().as_secs_f64();
    let start = Instant::now();
    let resumed = resume();
    let elapsed = start.elapsed().as_secs_f64();
    if let Err(error) = resumed {
        let path = stage.keep();
        return Err(Failure::failed(format!(
            "{}; check VM state and benchmark files in {}",
            error.message,
            path.display()
        )));
    }
    snapshot?;
    let _ = wait_ssh(ip, 30);
    stopped_if_interrupted()?;
    println!(
        "  write: {write:.3} s, API resume: {elapsed:.3} s, memory size: {} bytes",
        memory.metadata()?.len()
    );
    Ok((write, elapsed))
}
