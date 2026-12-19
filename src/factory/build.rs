use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Arg, ArgMatches, Command, value_parser};

use crate::{
    cli::{Failure, Result},
    identity, install,
    platform::{self, Host},
};

const UBUNTU: &str = "24.04.5";
const UBUNTU_BASE: &str = "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release";
const NODE: &str = "24.22.3";
const HARNESS: &str = "0.2.2-rc.5";
// Match DSH's exact pin so npm shares one Zod across its plugins at startup.
const ZOD: &str = "4.6.6";
// Match the LibreOffice Kit version used by the bundled Harness profile.
const LIBREOFFICE_KIT_WASM: &str = "0.2.3";
const KERNELS: &str =
    "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/20261118-6d7cfa9c6b53-0";
const KERNEL_VERSION: &str = "6.18.62";

struct Architecture {
    deb: &'static str,
    ubuntu_hash: &'static str,
    node: &'static str,
    node_hash: &'static str,
    kernel_hash: &'static str,
}

fn architecture() -> Result<Architecture> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "aarch64") => Ok(Architecture {
            deb: "arm64",
            ubuntu_hash: "a91d5a93010193712d346d761372b7c9db6dfcf093893161c64ca107f05914f2",
            node: "arm64",
            node_hash: "261af2af250dfd7e9f25cf151d1b2713a0adf8f10a9ad116c4947f68627affe8",
            kernel_hash: "510e97008b7e08e8d36a74cbd0e67f56bafdfd59aa25eff15bbdee26c49275f8",
        }),
        ("linux", "x86_64") => Ok(Architecture {
            deb: "amd64",
            ubuntu_hash: "e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86",
            node: "x64",
            node_hash: "061ec3e3062115705b56b51fa9cc330ab50d34b6969387d4e4b1a50c6809acc2",
            kernel_hash: "6b2871bb1e035259a58d1b920fd8951e580125fda17825347bd475911fd2d069",
        }),
        _ => Err(Failure::failed(
            "Run inside a Linux ARM64 or x86_64 image builder",
        )),
    }
}
const PACKAGES: &[&str] = &[
    "systemd",
    "systemd-sysv",
    "iproute2",
    "udev",
    "openssh-server",
    "python3",
    "python3-venv",
    "python3-pip",
    "python3-dev",
    "build-essential",
    "make",
    "gcc",
    "git",
    "curl",
    "jq",
    "unzip",
    "rsync",
    "less",
    "nano",
    "nfs-common",
    "ca-certificates",
    "fonts-liberation",
];

pub fn command() -> Command {
    Command::new("build-guest-template")
        .arg(
            Arg::new("output")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("work-dir")
                .long("work-dir")
                .value_parser(value_parser!(PathBuf)),
        )
}

pub fn dispatch(host: &Host, args: &ArgMatches) -> Result<u8> {
    let output = args.get_one::<PathBuf>("output").unwrap();
    match output.symlink_metadata() {
        Ok(_) => {
            return Err(Failure::failed(format!(
                "Output already exists: {}",
                output.display()
            )));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    let architecture = architecture()?;
    if unsafe { libc::geteuid() } != 0 {
        return Err(Failure::failed("Run as root inside the image builder"));
    }
    let build = args
        .get_one::<PathBuf>("work-dir")
        .map_or(Path::new("/build"), PathBuf::as_path);
    fs::create_dir_all(build)?;
    let info = build.symlink_metadata()?;
    if !info.is_dir() || info.uid() != 0 || info.mode() & 0o022 != 0 {
        return Err(Failure::failed(format!(
            "Unsafe build directory: {}",
            build.display()
        )));
    }
    let work = tempfile::Builder::new()
        .prefix("guest-template.")
        .tempdir_in(build)?;
    let work_path = work.path();
    let root = work_path.join("rootfs");
    let root_text = arg(&root)?;

    println!("== 1/8 Ubuntu Base {UBUNTU} ==");
    let base_name = format!("ubuntu-base-{UBUNTU}-base-{}.tar.gz", architecture.deb);
    let base = work_path.join(&base_name);
    download(
        &format!("{UBUNTU_BASE}/{base_name}"),
        &base,
        architecture.ubuntu_hash,
    )?;
    fs::create_dir(&root)?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755))?;
    checked(
        "/usr/bin/tar",
        &["-xzf", arg(&base)?, "--numeric-owner", "-C", root_text],
    )?;

    println!("== 2/8 Packages inside the image ==");
    let mut mounts = Vec::new();
    let result = (|| {
        for (name, filesystem, options) in [
            ("proc", "proc", "ro,nosuid,nodev,noexec"),
            ("dev", "tmpfs", "mode=0755,nosuid,noexec"),
        ] {
            let mount = root.join(name);
            checked(
                "/usr/bin/mount",
                &["-t", filesystem, "-o", options, filesystem, arg(&mount)?],
            )?;
            mounts.push(mount);
        }
        for (name, major, minor) in [
            ("null", "1", "3"),
            ("zero", "1", "5"),
            ("random", "1", "8"),
            ("urandom", "1", "9"),
        ] {
            checked(
                "/usr/bin/mknod",
                &[
                    "-m",
                    "666",
                    arg(&root.join("dev").join(name))?,
                    "c",
                    major,
                    minor,
                ],
            )?;
        }
        prepare(host, work_path, &root, &architecture)
    })();
    let mut unmount = None;
    for mount in mounts.iter().rev() {
        if let Err(error) = checked("/usr/bin/umount", &[arg(mount)?]) {
            unmount.get_or_insert(error);
        }
    }
    if let Some(error) = unmount {
        let path = work.keep();
        return Err(Failure::failed(format!(
            "{}; work directory retained at {}",
            error.message,
            path.display()
        )));
    }
    let (kernel, versions) = result?;
    let findings = super::template::scan_tree(&root, None, &Default::default(), true)?;
    if !findings.is_empty() {
        return Err(Failure::failed(findings.join("\n")));
    }

    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let staging = tempfile::Builder::new()
        .prefix(".vmnook-template-")
        .tempdir_in(parent)?;
    let image = work_path.join("template.ext4");
    File::create_new(&image)?.set_len(super::capture::SIZE)?;
    checked(
        "/usr/sbin/mkfs.ext4",
        &["-F", "-d", root_text, arg(&image)?],
    )?;
    checked("/usr/sbin/e2fsck", &["-fn", arg(&image)?])?;
    super::capture::write_bundle(staging.path(), &image, &kernel, &versions)?;
    super::image::Image::open_bundle(&staging.path().join("template.ext4.gz"), true)?;
    for file in fs::read_dir(staging.path())? {
        fs::set_permissions(file?.path(), fs::Permissions::from_mode(0o644))?;
    }
    fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o755))?;
    platform::rename_new(staging.path(), output)?;
    let _ = staging.keep();
    File::open(parent)?.sync_all()?;
    println!("Template ready: {}", output.display());
    Ok(0)
}

fn prepare(
    host: &Host,
    work: &Path,
    root: &Path,
    architecture: &Architecture,
) -> Result<(PathBuf, String)> {
    let root_text = arg(root)?;
    let chroot = |args: &[&str]| {
        let mut words = vec![root_text];
        words.extend_from_slice(args);
        noninteractive("/usr/sbin/chroot", &words)
    };
    let resolver = root.join("etc/resolv.conf");
    fs::copy("/etc/resolv.conf", &resolver)?;
    let start_policy = root.join("usr/sbin/policy-rc.d");
    fs::write(&start_policy, "#!/bin/sh\nexit 101\n")?;
    fs::set_permissions(&start_policy, fs::Permissions::from_mode(0o755))?;
    chroot(&[
        "/usr/bin/apt-get",
        "update",
        "-qq",
        "-o",
        "APT::Update::Error-Mode=any",
    ])?;
    chroot(&[
        "/usr/bin/apt-get",
        "upgrade",
        "-y",
        "--no-install-recommends",
    ])?;
    let mut install_packages = vec![
        "/usr/bin/apt-get",
        "install",
        "-y",
        "--no-install-recommends",
    ];
    install_packages.extend_from_slice(PACKAGES);
    chroot(&install_packages)?;
    fs::remove_file(start_policy)?;
    chroot(&["/usr/bin/apt-get", "clean"])?;
    for item in fs::read_dir(root.join("var/lib/apt/lists"))? {
        let item = item?;
        if item.file_type()?.is_dir() {
            fs::remove_dir_all(item.path())?;
        } else {
            fs::remove_file(item.path())?;
        }
    }

    println!("== 3/8 Node.js {NODE} and Harness {HARNESS} ==");
    let node_archive = format!("node-v{NODE}-linux-{}.tar.gz", architecture.node);
    let archive = work.join(&node_archive);
    download(
        &format!("https://nodejs.org/dist/v{NODE}/{node_archive}"),
        &archive,
        architecture.node_hash,
    )?;
    let node = root.join("opt/node");
    let harness = root.join("opt/harness");
    for dir in [&node, &harness.join("bin"), &harness.join("lib")] {
        fs::create_dir_all(dir)?;
    }
    checked(
        "/usr/bin/tar",
        &[
            "-xzf",
            arg(&archive)?,
            "-C",
            arg(&node)?,
            "--strip-components=1",
        ],
    )?;
    let npm = tempfile::Builder::new()
        .prefix("npm.")
        .tempdir_in(root.join("tmp"))?;
    let npm_path = arg(npm.path().strip_prefix(root).unwrap())?;
    let npm_home = format!("/{npm_path}");
    chown(npm.path(), Some(65534), Some(65534))?;
    fs::write(
        npm.path().join("package.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "name":"harness-bundle","private":true,
            "dependencies":{
                "@deepseek-ai/dsh":HARNESS,
                "@deepseek-ai/libreoffice-kit-wasm":LIBREOFFICE_KIT_WASM,
                "zod":ZOD
            },
            "overrides":{"@aws-sdk/middleware-websocket":"3.972.67"}
        }))?,
    )?;
    unprivileged_chroot(
        root_text,
        &[
            &format!("HOME={npm_home}"),
            &format!("TMPDIR={npm_home}"),
            "/opt/node/bin/node",
            "/opt/node/lib/node_modules/npm/bin/npm-cli.js",
            "install",
            "--registry=https://registry.npmjs.org/",
            "--no-progress",
            "--prefix",
            &npm_home,
        ],
    )?;
    let modules = harness.join("lib/node_modules");
    let installed = npm.path().join("node_modules");
    if !installed.symlink_metadata()?.is_dir()
        || !installed.join(".bin").symlink_metadata()?.is_dir()
    {
        return Err(Failure::failed(
            "npm did not produce the expected Harness directories",
        ));
    }
    fs::rename(installed, &modules)?;
    // Keep the installed runtime owned by root, including the npm-generated symlinks.
    checked("/usr/bin/chown", &["-hR", "0:0", arg(&modules)?])?;
    npm.close()?;
    for entry in fs::read_dir(modules.join(".bin"))? {
        let name = entry?.file_name();
        symlink(
            Path::new("../lib/node_modules/.bin").join(&name),
            harness.join("bin").join(&name),
        )?;
    }

    println!("== 4/8 Image hygiene ==");
    fs::rename(root.join("root"), work.join("discarded-root"))?;
    fs::create_dir(root.join("root"))?;
    fs::set_permissions(root.join("root"), fs::Permissions::from_mode(0o700))?;
    for entry in fs::read_dir(root.join("etc/ssh"))? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with("ssh_host_")
            && entry.file_type()?.is_file()
        {
            fs::remove_file(entry.path())?;
        }
    }
    let autologin = root.join("etc/systemd/system/serial-getty@ttyS0.service.d/override.conf");
    if autologin.symlink_metadata().is_ok() {
        fs::remove_file(autologin)?;
    }
    chroot(&["/usr/bin/passwd", "-l", "root"])?;
    for backup in ["passwd-", "shadow-", "group-", "gshadow-"] {
        match fs::remove_file(root.join("etc").join(backup)) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }
    fs::write(root.join("etc/machine-id"), [])?;
    fs::write(root.join("etc/hostname"), "localhost\n")?;
    fs::remove_file(&resolver)?;
    fs::write(&resolver, install::managed::GUEST_RESOLVER)?;

    println!("== 5/8 Agent runtime ==");
    fs::create_dir_all(root.join("usr/local/bin"))?;
    fs::write(
        root.join("etc/profile.d/agent-runtime.sh"),
        "export PATH=\"/opt/node/bin:/opt/harness/bin:$PATH\"\n",
    )?;

    println!("== 6/8 Guest network: address from MAC, default route ==");
    install::install_factory_guest(host, root)?;

    println!("== 7/8 Shared folder ==");
    fs::create_dir_all(root.join("mnt/storage"))?;
    fs::create_dir_all(root.join("mnt/exchange"))?;
    symlink("/mnt/storage", root.join("etc/skel/storage"))?;
    fs::create_dir_all(root.join("etc/modprobe.d"))?;
    fs::write(
        root.join("etc/modprobe.d/nfs-no-idmap.conf"),
        "options nfs nfs4_disable_idmapping=Y\n",
    )?;
    fs::create_dir_all(root.join("etc/ssh/sshd_config.d"))?;
    fs::write(
        root.join("etc/ssh/sshd_config.d/00-personal-vm.conf"),
        "PermitRootLogin no\nPermitEmptyPasswords no\nPasswordAuthentication yes\n",
    )?;

    println!("== 8/8 Checks and image ==");
    for argv in [
        &["dsh", "--version"][..],
        &[
            "/opt/node/bin/node",
            "-e",
            r#"const modules = '/opt/harness/lib/node_modules';
const load = require('node:module').createRequire(modules + '/@deepseek-ai/dsh/package.json');
load('node-pty');
load('koffi');
const zod = require(modules + '/zod/package.json');
const nested = require('node:fs').globSync(modules + '/@deepseek-ai/dsh*/node_modules/zod');
if (nested.length) throw new Error('DSH has nested Zod copies. Check the template Zod pin.');
console.log('Native addons loaded. Shared Zod', zod.version);"#,
        ],
        &["dsoffice", "capabilities", "--json"],
        &["/usr/bin/python3", "--version"],
        &["/usr/bin/gcc", "--version"],
        &["/usr/bin/make", "--version"],
    ] {
        print!("{}", unprivileged_chroot(root_text, argv)?);
    }
    if !root.join("usr/sbin/mount.nfs").is_file() {
        return Err(Failure::failed("Image is missing mount.nfs"));
    }
    let kernel = work.join("vmlinux");
    let arch = std::env::consts::ARCH;
    let url = format!("{KERNELS}/{arch}/vmlinux-{KERNEL_VERSION}");
    download(&url, &kernel, architecture.kernel_hash)?;
    Ok((
        kernel,
        format!(
            "Ubuntu Base {UBUNTU} {arch}; Node {NODE}; dsh {HARNESS}; kernel {KERNEL_VERSION}\n"
        ),
    ))
}

fn download(url: &str, path: &Path, digest: &str) -> Result<()> {
    checked(
        "/usr/bin/curl",
        &[
            "-q",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "-fsSL",
            "--retry",
            "3",
            url,
            "-o",
            arg(path)?,
        ],
    )?;
    let bytes = platform::read_bounded(File::open(path)?, 128 << 20)?;
    if identity::sha256(&bytes) != digest {
        return Err(Failure::failed(format!("Checksum mismatch: {url}")));
    }
    Ok(())
}

fn unprivileged_chroot(root: &str, args: &[&str]) -> Result<String> {
    let proc_mount = format!("--mount-proc={root}/proc");
    let mut command = vec![
        "--mount",
        "--pid",
        "--fork",
        "--kill-child",
        &proc_mount,
        "/usr/bin/setpriv",
        "--no-new-privs",
        "/usr/sbin/chroot",
        "--userspec=65534:65534",
        "--groups=65534",
        root,
        "/usr/bin/env",
        "PATH=/opt/node/bin:/opt/harness/bin:/usr/bin:/bin",
    ];
    command.extend_from_slice(args);
    checked("/usr/bin/unshare", &command)
}

fn arg(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Failure::failed("Non-UTF-8 image-builder path"))
}

fn checked(program: &str, args: &[&str]) -> Result<String> {
    let output = platform::run(Path::new(program), args, Duration::from_secs(1800))?;
    if !output.status.success() {
        let output_text = if output.stderr.is_empty() {
            &output.stdout
        } else {
            &output.stderr
        };
        let message = String::from_utf8_lossy(output_text);
        let tail = message.lines().rev().take(6).collect::<Vec<_>>();
        return Err(Failure::failed(format!(
            "{program} failed ({}):\n{}",
            output.status,
            tail.into_iter().rev().collect::<Vec<_>>().join("\n")
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn noninteractive(program: &str, args: &[&str]) -> Result<String> {
    let mut command = vec!["DEBIAN_FRONTEND=noninteractive", program];
    command.extend_from_slice(args);
    checked("/usr/bin/env", &command)
}
