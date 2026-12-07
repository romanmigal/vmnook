use crate::cli::{Failure, Result};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub fn setup_pi_ssh() -> Result<u8> {
    if !cfg!(target_os = "macos") || unsafe { libc::geteuid() } == 0 {
        return Err(Failure::failed(
            "Run on the build machine as a regular user, without sudo.",
        ));
    }
    let hosts = std::env::var("HOSTS")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "pi".into());
    let hosts: Vec<_> = hosts.split_whitespace().collect();
    if hosts.iter().any(|host| host.starts_with('-')) {
        return Err(Failure::failed("Use SSH host names or aliases in HOSTS"));
    }
    let key = if let Some(key) = std::env::var_os("SSH_KEY").filter(|key| !key.is_empty()) {
        PathBuf::from(key)
    } else {
        PathBuf::from(std::env::var_os("HOME").ok_or_else(|| Failure::failed("HOME is required"))?)
            .join(".ssh/id_ed25519_llm_harness_vms")
    };
    let mut public = OsString::from(key.as_os_str());
    public.push(".pub");
    let public = Path::new(&public);
    for host in &hosts {
        let options = Command::new("/usr/bin/ssh")
            .args(["-G", host])
            .stderr(Stdio::null())
            .output()?;
        let options = String::from_utf8_lossy(&options.stdout);
        let hostname = options
            .lines()
            .find_map(|line| line.strip_prefix("hostname "))
            .unwrap_or_default();
        println!("{host} resolves to: {hostname}");
    }

    if !key.exists() {
        println!("Create a passphrase for the new SSH key at the next prompt.");
        let mut command = Command::new("/usr/bin/ssh-keygen");
        command
            .args(["-t", "ed25519", "-a", "100", "-f"])
            .arg(&key)
            .args(["-C", "llm-harness-vms"]);
        let code = status(&mut command)?;
        if code != 0 {
            return Ok(code);
        }
    }
    if !public
        .metadata()
        .is_ok_and(|info| info.is_file() && info.len() != 0)
    {
        return Err(Failure::failed(format!(
            "Missing public key: {}. Existing private key was retained.",
            public.display()
        )));
    }
    println!("Add the key to ssh-agent and save its passphrase in the keychain.");
    let code = status(
        Command::new("/usr/bin/ssh-add")
            .arg("--apple-use-keychain")
            .arg(&key),
    )?;
    if code != 0 {
        return Ok(code);
    }

    for host in &hosts {
        println!("Install only the public key on {host}; enter its password if requested.");
        let code = status(
            Command::new("/usr/bin/ssh-copy-id")
                .arg("-i")
                .arg(public)
                .arg(host),
        )?;
        if code != 0 {
            return Ok(code);
        }
    }
    for host in &hosts {
        println!("Verify non-interactive SSH to {host}:");
        let code = status(Command::new("/usr/bin/ssh").args([
            "-T",
            "-o",
            "BatchMode=yes",
            host,
            "hostname; id -un",
        ]))?;
        if code != 0 {
            return Ok(code);
        }
    }
    Ok(0)
}

fn status(command: &mut Command) -> Result<u8> {
    io::stdout().flush()?;
    Ok(command.status()?.code().unwrap_or(1) as u8)
}
