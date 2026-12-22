pub mod build;
pub mod capture;
pub mod destroy;
pub(crate) mod image;
pub mod template;

use crate::{
    cli::{Failure, Result},
    inspect::{self, vm_name},
    install::{guest_directory, install_factory_guest, install_web_at},
    network,
    platform::{self, Host},
};
use clap::{Arg, ArgMatches, Command, value_parser};
use serde_json::{Value, json};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Output, Stdio};
use std::time::Duration;

pub fn command() -> Command {
    Command::new("create-personal-vm")
        .about("Provision a stopped Firecracker VM in an explicit slot.")
        .arg(Arg::new("name").required(true))
        .arg(
            Arg::new("slot")
                .required(true)
                .value_parser(value_parser!(u8).range(0..64)),
        )
        .arg(
            Arg::new("template")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("class")
                .long("class")
                .default_value("member")
                .value_parser(["member", "test", "service"]),
        )
}

pub fn dispatch(host: &Host, args: &ArgMatches) -> Result<u8> {
    if !cfg!(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    )) || unsafe { libc::geteuid() } != 0
    {
        return Err(Failure::failed(
            "Run through sudo on a Linux ARM64 or x86_64 host",
        ));
    }
    provision(
        host,
        args.get_one::<String>("name").unwrap(),
        args.get_one::<u8>("slot").copied(),
        args.get_one::<PathBuf>("template").unwrap(),
        args.get_one::<String>("class").unwrap(),
        true,
        None,
    )?;
    Ok(0)
}

pub fn provision(
    host: &Host,
    name: &str,
    slot: Option<u8>,
    template: &Path,
    class: &str,
    guest_password: bool,
    label: Option<&str>,
) -> Result<()> {
    if !vm_name(name) || matches!(name, "root" | "ubuntu") {
        return Err(Failure::refused(
            "Use a new lowercase VM name, at most 20 letters, digits or hyphens",
        ));
    }
    if let Some(label) = label
        && !inspect::valid_label(label)
    {
        return Err(Failure::refused(format!(
            "Use a label of 1 to {} characters without control characters",
            inspect::LABEL_MAX_CHARS
        )));
    }
    let image = image::Image::open(template)?;
    if !host.firecracker.is_file() {
        return Err(Failure::refused(
            "Install the Firecracker binary for this host first",
        ));
    }
    let paths = Tools::new()?;
    let addresses = slot
        .map(|slot| {
            network::addresses(slot).ok_or_else(|| Failure::refused("Use a slot from 0 to 63"))
        })
        .transpose()?;
    let uplink = addresses.as_ref().map(|_| uplink(host)).transpose()?;
    let destination = host.vms.join(name);
    let unit_name = format!("firecracker-{name}.service");
    let net_name = format!("firecracker-network-{name}.service");
    let unit_path = host.units.join(&unit_name);
    let net_path = host.units.join(&net_name);
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&host.vms)?;
    let vms = fs::symlink_metadata(&host.vms)?;
    if !vms.is_dir() || vms.uid() != 0 || vms.mode() & 0o022 != 0 {
        return Err(Failure::refused("Unsafe VM storage directory"));
    }
    let _creation = platform::lock_file(&host.vms.join(".creation.lock"), libc::LOCK_EX, true)?;
    let mut assignment = Some(platform::assignment_lock(&host.vms)?);
    let available = || -> Result<()> {
        for path in [&destination, &unit_path, &net_path] {
            match fs::symlink_metadata(path) {
                Ok(_) => {
                    return Err(Failure::refused(format!(
                        "Already exists: {}",
                        path.display()
                    )));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    };
    available()?;
    destroy::fresh_name_guard(host, name)?;
    let protected = crate::proxy::dlp::host::required(host)?;
    let managed_proxy =
        slot.is_none() && (protected || class != "service") && crate::proxy::managed::active(host)?;
    if protected && !managed_proxy {
        return Err(Failure::refused(
            "Host DLP requires an active managed proxy and a detached VM",
        ));
    }
    if let Some(slot) = slot {
        for vm in inspect::inventory(host)? {
            if vm["slot"] == slot || vm["slot_transaction"]["slot"] == slot {
                return Err(Failure::refused(format!(
                    "Slot {slot} already belongs to {}",
                    vm["name"].as_str().unwrap_or("?")
                )));
            }
        }
        let tap = format!("tap{slot}");
        let result = platform::run(&host.ip, &["link", "show", &tap], Duration::from_secs(5))?;
        if result.status.success() {
            return Err(Failure::refused(format!("Interface already exists: {tap}")));
        }
    } else {
        drop(assignment.take());
    }
    if platform::available_space(&File::open(&host.vms)?)?
        < u128::from(image.allocated + (64 << 20) + (2 << 30))
    {
        return Err(Failure::refused(
            "Insufficient space for the copy and 2 GiB reserve",
        ));
    }
    let password = guest_password
        .then(|| prompt_password(&format!("Password for {name} inside the new VM: ")))
        .transpose()?;
    let staging = tempfile::Builder::new()
        .prefix(&format!(".creating-{name}-"))
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(&host.vms)?;
    println!("Preparing disk in {}", staging.path().display());
    io::stdout().flush()?;
    let disk = staging.path().join("rootfs.ext4");
    let mount = staging.path().join("mount");
    let kernel = image.kernel.clone();
    image.expand(&disk)?;
    let disk_arg = pathname(&disk)?;
    let mount_arg = pathname(&mount)?;
    checked(paths.tune2fs, &["-U", "random", disk_arg])?;
    fs::DirBuilder::new().mode(0o700).create(&mount)?;
    // Once mount has been attempted, preserve staging if cleanup cannot confirm
    // unmount. An automatic recursive cleanup could otherwise enter the image.
    let staging = staging.keep();
    if let Err(error) = checked(paths.mount, &["-o", "loop,nosuid", disk_arg, mount_arg]) {
        return Err(Failure::failed(format!(
            "{}; staging retained at {}",
            error.message,
            staging.display()
        )));
    }
    let configured = configure_guest(
        host,
        &paths,
        &mount,
        name,
        class,
        addresses.as_ref(),
        password,
    );
    if let Err(error) = checked(paths.umount, &[mount_arg]) {
        return Err(Failure::failed(format!(
            "{}; staging retained at {}",
            error.message,
            staging.display()
        )));
    }
    configured?;
    fs::remove_dir(&mount)?;
    File::open(&disk)?.sync_all()?;

    let mut metadata = json!({"name":name,"slot":slot,"class":class,"egress":[]});
    if let Some(label) = label {
        metadata["label"] = json!(label);
    }
    if managed_proxy {
        metadata[crate::proxy::managed::ENABLED] = json!(true);
    }
    let mut network = json!({"schema":1,"name":name,"slot":slot});
    let mut interfaces = json!([]);
    if let Some(addresses) = &addresses {
        for (key, value) in addresses.as_object().unwrap() {
            metadata[key] = value.clone();
            network[key] = value.clone();
        }
        if class == "member" {
            metadata["egress"] = json!([{"type":"nfs","destination":addresses["gateway"],
                                       "port":2049,"reason":"Shared folder"}]);
        }
        network["class"] = json!(class);
        network["uplink"] = json!(uplink);
        interfaces = json!([{"iface_id":"net1","host_dev_name":addresses["tap"],
                             "guest_mac":addresses["mac"]}]);
    } else {
        metadata["assignment_generation"] = Value::Null;
    }
    platform::write_json(&staging.join("vm.json"), &metadata)?;
    platform::write_json(
        &staging.join("firecracker.json"),
        &json!({
            "boot-source": {
                "kernel_image_path": kernel,
                "boot_args":"keep_bootcon console=ttyS0 reboot=k panic=1 ipv6.disable=1 net.ifnames=0 nfs.nfs4_disable_idmapping=Y",
            },
            "drives":[{"drive_id":"rootfs","path_on_host":destination.join("rootfs.ext4"),
                      "is_root_device":true,"is_read_only":false}],
            "machine-config":{"vcpu_count":1,"mem_size_mib":1024},
            "network-interfaces":interfaces,
        }),
    )?;
    platform::write_atomic(
        &staging.join("network.sh"),
        &serde_json::to_vec(&network)?,
        0o700,
    )?;
    let network_unit = network_unit(name);
    let service_unit = service_unit(host, name, slot.is_none());
    if assignment.is_none() {
        assignment = Some(platform::assignment_lock(&host.vms)?);
        available()?;
    }
    crate::proxy::dlp::host::validate_vm(host, &metadata)?;
    destroy::publish_disk(host, name, &staging)?;
    File::open(&host.vms)?.sync_all()?;
    publish_unit(&net_path, network_unit.as_bytes())?;
    publish_unit(&unit_path, service_unit.as_bytes())?;
    checked(&host.systemctl, &["daemon-reload"])?;
    if let Some(addresses) = addresses {
        println!(
            "Created {name}, address {}, service {unit_name}",
            addresses["guest"].as_str().unwrap()
        );
        println!("The VM is stopped and not enabled. Start it explicitly with systemctl.");
    } else {
        println!("Created {name} with no network slot assigned.");
        if managed_proxy {
            println!("{name}: assigning a slot will configure the model proxy.");
        }
    }
    drop(assignment);
    Ok(())
}

pub fn service_unit(host: &Host, name: &str, managed: bool) -> String {
    let path = host.vms.join(name);
    let runtime = format!("/run/firecracker-{name}");
    let launch = if managed {
        format!("/usr/local/bin/vmnook host vm-lifecycle launch {name}")
    } else {
        format!(
            "/usr/local/bin/vmnook host vmnook-console serve --vm {name} --socket {runtime}/console.sock -- {} --api-sock {runtime}/api.sock --config-file {}/firecracker.json",
            host.firecracker.display(),
            path.display()
        )
    };
    format!(
        "[Unit]
Description={name} Firecracker VM
Requires=firecracker-network-{name}.service
After=firecracker-network-{name}.service

[Service]
Type=simple
WorkingDirectory={path}
RuntimeDirectory=firecracker-{name}
RuntimeDirectoryMode=0700
MemoryMax=1280M
CPUQuota=100%
TasksMax=64
DeviceAllow=/dev/kvm rw
DeviceAllow=/dev/net/tun rw
DevicePolicy=closed
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths={path} {runtime}
NoNewPrivileges=true
ProtectKernelTunables=true
ProtectKernelLogs=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
TimeoutStopSec=15
SuccessExitStatus=143
ExecStartPre=/usr/local/bin/vmnook host check-vm-permissions {name}
ExecStart={launch}
ExecStopPost=-/usr/bin/systemd-run --no-block --collect --property=TimeoutStartSec=infinity /usr/local/bin/vmnook host vm-disk-backup snapshot --stop-post {name} /srv/ssd/backups
Restart=no
StandardInput=null
StandardOutput=journal
StandardError=journal
",
        path = path.display()
    )
}

pub(crate) fn network_unit(name: &str) -> String {
    format!(
        "[Unit]\nDescription=Network for {name} Firecracker VM\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/vmnook host vm-lifecycle network {name}\nRemainAfterExit=yes\n"
    )
}

pub(crate) fn publish_unit(path: &Path, content: &[u8]) -> Result<()> {
    let dir = path.parent().expect("unit directory");
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(content)?;
    temp.as_file()
        .set_permissions(Permissions::from_mode(0o644))?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path).map_err(|error| error.error)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

struct Tools {
    mount: &'static Path,
    umount: &'static Path,
    tune2fs: &'static Path,
    chroot: &'static Path,
}

impl Tools {
    fn new() -> Result<Self> {
        fn tool(path: &'static str) -> Result<&'static Path> {
            let path = Path::new(path);
            if path
                .metadata()
                .is_ok_and(|info| info.is_file() && info.mode() & 0o111 != 0)
            {
                Ok(path)
            } else {
                Err(Failure::failed(format!(
                    "Missing host command: {}",
                    path.display()
                )))
            }
        }
        Ok(Self {
            mount: tool("/usr/bin/mount")?,
            umount: tool("/usr/bin/umount")?,
            tune2fs: tool("/usr/sbin/tune2fs")?,
            chroot: tool("/usr/sbin/chroot")?,
        })
    }
}

fn pathname(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Failure::failed(format!("Invalid path: {}", path.display())))
}

fn checked(program: &Path, args: &[&str]) -> Result<Output> {
    let status = platform::run(program, args, Duration::from_secs(180))?;
    if !status.status.success() {
        return Err(Failure::failed(format!(
            "{}: {}",
            program.display(),
            String::from_utf8_lossy(&status.stderr).trim_end()
        )));
    }
    Ok(status)
}

pub(crate) fn uplink(host: &Host) -> Result<String> {
    if let Ok(explicit) = std::env::var("UPLINK") {
        if network::valid_uplink(&explicit) {
            return Ok(explicit);
        }
        if !explicit.is_empty() {
            return Err(Failure::refused("Invalid uplink interface"));
        }
    }
    let route = checked(&host.ip, &["route", "show", "default"])?;
    let output = String::from_utf8_lossy(&route.stdout);
    let words: Vec<_> = output.split_whitespace().collect();
    words
        .windows(2)
        .find_map(|pair| {
            (pair[0] == "dev" && network::valid_uplink(pair[1])).then(|| pair[1].to_owned())
        })
        .ok_or_else(|| {
            Failure::failed("Cannot detect the uplink interface; set UPLINK=<interface>")
        })
}

fn configure_guest(
    host: &Host,
    tools: &Tools,
    root: &Path,
    name: &str,
    class: &str,
    addresses: Option<&Value>,
    password: Option<String>,
) -> Result<()> {
    // All chroot executables are part of the checksum-verified operator image.
    let guest = pathname(root)?;
    let dev = guest_directory(root, &["dev"])?;
    let devnull = dev.join("null");
    if !devnull.exists() {
        let path = CString::new(devnull.as_os_str().as_bytes()).map_err(io::Error::other)?;
        if unsafe { libc::mknod(path.as_ptr(), libc::S_IFCHR | 0o666, libc::makedev(1, 3)) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        fs::set_permissions(&devnull, Permissions::from_mode(0o666))?;
    }
    if name == "adm" {
        checked(tools.chroot, &[guest, "/usr/sbin/groupadd", "vm-adm"])?;
        checked(
            tools.chroot,
            &[
                guest,
                "/usr/sbin/useradd",
                "-m",
                "-s",
                "/bin/bash",
                "-g",
                "vm-adm",
                name,
            ],
        )?;
    } else {
        checked(
            tools.chroot,
            &[guest, "/usr/sbin/useradd", "-m", "-s", "/bin/bash", name],
        )?;
    }
    if let Some(password) = password {
        let mut child = Process::new(tools.chroot)
            .args([guest, "/usr/sbin/chpasswd"])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let sent = writeln!(
            child.stdin.take().expect("password pipe"),
            "{name}:{password}"
        );
        let status = child.wait()?;
        sent?;
        if !status.success() {
            return Err(Failure::failed("Guest chpasswd failed"));
        }
    } else {
        checked(tools.chroot, &[guest, "/usr/bin/passwd", "-l", name])?;
    }
    let etc = guest_directory(root, &["etc"])?;
    platform::write_atomic(
        &etc.join("hostname"),
        format!("fc-{name}\n").as_bytes(),
        0o644,
    )?;
    append(&etc.join("hosts"), &format!("127.0.1.1 fc-{name}\n"))?;
    if let Some(gateway) = addresses
        .and_then(|addresses| addresses["gateway"].as_str())
        .filter(|_| class == "member")
    {
        let options = "_netdev,nofail,x-systemd.automount,soft,timeo=100,retrans=3,vers=4,rsize=65536,wsize=65536";
        append(
            &etc.join("fstab"),
            &format!(
                "# private and exchange storage folders\n{gateway}:/srv/ssd/storage/{name} /mnt/storage nfs4 {options} 0 0\n{gateway}:/srv/ssd/storage/exchange /mnt/exchange nfs4 {options} 0 0\n"
            ),
        )?;
    }
    checked(tools.chroot, &[guest, "/usr/bin/ssh-keygen", "-A"])?;
    install_factory_guest(host, root)?;
    install_web_at(host, root, name)?;
    seed_profile(root, name)?;
    Ok(())
}

fn seed_profile(root: &Path, name: &str) -> Result<()> {
    let mut seed = root.to_path_buf();
    for component in ["etc", "vmnook", "harness-profile", "web"] {
        seed.push(component);
        match fs::symlink_metadata(&seed) {
            Ok(info) if info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0 => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            _ => return Err(Failure::failed("Unsafe Harness profile seed directory")),
        }
    }
    let passwd = guest_directory(root, &["etc"])?.join("passwd");
    let passwd = platform::read_bounded(platform::open_owned(&passwd, 0o022, true)?, 1 << 20)?;
    let passwd = std::str::from_utf8(&passwd).map_err(io::Error::other)?;
    let accounts: Vec<_> = passwd
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split(':').collect();
            (fields.first().copied() == Some(name)).then_some(fields)
        })
        .collect();
    let [account] = accounts.as_slice() else {
        return Err(Failure::failed("Invalid guest account for profile seed"));
    };
    if account.len() != 7 {
        return Err(Failure::failed("Invalid guest account for profile seed"));
    }
    let uid: u32 = account[2].parse().map_err(io::Error::other)?;
    let gid: u32 = account[3].parse().map_err(io::Error::other)?;
    let home = guest_directory(root, &["home"])?.join(name);
    let info = fs::symlink_metadata(&home)?;
    if uid == 0 || !info.is_dir() || info.uid() != uid {
        return Err(Failure::failed("Unsafe guest home for profile seed"));
    }
    let mut files = Vec::new();
    for file in fs::read_dir(seed)? {
        let file = file?;
        if !matches!(
            file.file_name().to_str(),
            Some("cordis.patch.yml" | "cordis.yml" | "package.json" | "pnpm-workspace.yaml")
        ) {
            return Err(Failure::failed("Invalid Harness profile seed"));
        }
        files.push((
            file.file_name(),
            platform::open_owned(&file.path(), 0o022, true)?,
        ));
    }
    let mut target = home;
    for component in [".dsh", "profiles", "web"] {
        target.push(component);
        match fs::symlink_metadata(&target) {
            Ok(info) if info.is_dir() && info.uid() == uid && component == "web" => return Ok(()),
            Ok(info) if info.is_dir() && info.uid() == uid && info.mode() & 0o022 == 0 => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new().mode(0o700).create(&target)?;
            }
            _ => return Err(Failure::failed("Unsafe Harness profile directory")),
        }
        let dir = File::open(&target)?;
        change_owner(&dir, uid, gid)?;
        dir.set_permissions(Permissions::from_mode(0o700))?;
    }
    for (name, mut source) in files {
        let mut output = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(target.join(name))?;
        io::copy(&mut source, &mut output)?;
        change_owner(&output, uid, gid)?;
        output.sync_all()?;
    }
    File::open(&target)?.sync_all()?;
    Ok(())
}

fn change_owner(file: &File, uid: u32, gid: u32) -> io::Result<()> {
    if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn append(path: &Path, contents: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Failure::failed(format!(
            "Expected regular file: {}",
            path.display()
        )));
    }
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

pub(crate) fn prompt_password(prompt: &str) -> Result<String> {
    let (password, confirmation) = platform::password_pair(prompt)?;
    if password.is_empty()
        || password != confirmation
        || password.chars().any(|c| c.is_ascii_control())
    {
        return Err(Failure::failed(
            "Passwords must match and contain no line breaks",
        ));
    }
    Ok(password)
}
