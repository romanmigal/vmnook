use crate::cli::{Failure, Result};
use crate::inspect::{inventory, table};
use crate::platform::{self, Host};
use ipnet::IpNet;
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Serialize)]
struct Check {
    check: &'static str,
    ok: bool,
    detail: String,
}

impl Check {
    fn new(check: &'static str, ok: bool, detail: impl Into<String>) -> Self {
        Self {
            check,
            ok,
            detail: detail.into(),
        }
    }
}

pub fn health(host: &Host, as_json: bool) -> Result<u8> {
    let mount = host.vms.parent().expect("VM storage mount");
    let mount_name = mount.to_string_lossy();
    let timeout = Duration::from_secs(5);
    let mounted = platform::run(&host.mountpoint, &["-q", &mount_name], timeout)
        .is_ok_and(|output| output.status.success());
    let mount_status = if mounted { "mounted" } else { "not mounted" };
    let service = match platform::run(
        &host.systemctl,
        &["is-active", "nfs-kernel-server"],
        timeout,
    ) {
        Ok(output) => {
            let text = String::from_utf8_lossy(&output.stdout);
            let state = text.trim();
            let state = if state.is_empty() { "unknown" } else { state };
            Check::new(
                "nfs-service",
                output.status.success() && state == "active",
                format!("nfs-kernel-server is {state}"),
            )
        }
        Err(error) => Check::new(
            "nfs-service",
            false,
            format!("systemctl is-active nfs-kernel-server failed: {error}"),
        ),
    };
    let listening = platform::run(&host.ss, &["-ltnH", "sport", "=", ":2049"], timeout)
        .ok()
        .filter(|output| output.status.success())
        .map(|output| {
            let text = String::from_utf8_lossy(&output.stdout);
            let mut addresses = text
                .lines()
                .filter_map(|line| {
                    let (address, _) = line.split_whitespace().nth(3)?.rsplit_once(':')?;
                    Some(address.trim_matches(['[', ']']))
                })
                .peekable();
            if addresses.peek().is_none() {
                (false, "not listening")
            } else if addresses.all(|address| address.starts_with("127.") || address == "::1") {
                (false, "listening only on loopback")
            } else {
                (true, "listening")
            }
        })
        .unwrap_or((false, "not listening"));
    let exports = match exports_check(host, &mount.join("storage")) {
        Ok(count) => Check::new(
            "nfs-exports",
            true,
            format!("{count} expected exports match"),
        ),
        Err(detail) => Check::new("nfs-exports", false, detail),
    };
    let checks = [
        Check::new(
            "storage-mount",
            mounted,
            format!("{mount_name} is {mount_status}"),
        ),
        service,
        Check::new(
            "nfs-port",
            listening.0,
            format!("TCP 2049 is {}", listening.1),
        ),
        exports,
    ];
    let ok = checks.iter().all(|check| check.ok);
    if as_json {
        crate::json::print(&json!({"checks": checks, "ok": ok}))?;
    } else {
        table(
            &["CHECK", "STATUS", "DETAIL"],
            checks.into_iter().map(|check| {
                vec![
                    check.check.into(),
                    if check.ok { "ok" } else { "fail" }.into(),
                    check.detail,
                ]
            }),
            "No NFS checks.",
        );
        println!("nfs health: {}", if ok { "ok" } else { "failed" });
    }
    Ok(if ok { 0 } else { 3 })
}

fn exports_check(host: &Host, share: &Path) -> std::result::Result<usize, String> {
    let expected = expected_exports(host, share);
    let output = platform::run(&host.exportfs, &["-s"], Duration::from_secs(30))
        .map_err(|error| format!("exportfs -s failed: {error}"))?;
    if !output.status.success() {
        return Err(format!("exportfs -s failed: {}", output.status));
    }
    let actual = parse_exports(&String::from_utf8_lossy(&output.stdout), share)?;
    let expected = expected?;
    if actual == expected {
        return Ok(expected.len());
    }
    let items = |pairs: Vec<&(PathBuf, IpNet)>| {
        pairs
            .iter()
            .map(|(path, net)| format!("{} {net}", path.display()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut details = Vec::new();
    if !expected.is_subset(&actual) {
        details.push(format!(
            "missing: {}",
            items(expected.difference(&actual).collect())
        ));
    }
    if !actual.is_subset(&expected) {
        details.push(format!(
            "unexpected: {}",
            items(actual.difference(&expected).collect())
        ));
    }
    Err(format!(
        "active exports do not match the slot assignments; {}",
        details.join("; ")
    ))
}

fn expected_exports(
    host: &Host,
    share: &Path,
) -> std::result::Result<BTreeSet<(PathBuf, IpNet)>, String> {
    let mut expected = BTreeSet::new();
    let mut problems = Vec::new();
    for row in inventory(host)
        .map_err(|error| format!("cannot read the VM inventory: {}", error.message))?
    {
        if row["class"] != "member" || row["slot"].is_null() {
            continue;
        }
        let name = row["name"].as_str().expect("validated inventory name");
        let slot = row["slot"].as_u64().filter(|slot| *slot < 64);
        let guest = row["guest"]
            .as_str()
            .and_then(|guest| guest.parse::<Ipv4Addr>().ok());
        match (slot, guest) {
            (Some(slot), Some(guest))
                if guest == Ipv4Addr::new(172, 16, 0, (slot * 4 + 2) as u8) =>
            {
                let net = IpNet::from(IpAddr::V4(guest));
                expected.insert((share.join(name), net));
                expected.insert((share.join("exchange"), net));
            }
            (Some(_), Some(_)) => problems.push(format!(
                "{name}: guest address does not match the slot assignment"
            )),
            _ => problems.push(format!("{name}: invalid slot or guest address")),
        }
    }
    for (path, _) in &expected {
        if !path.is_dir() {
            problems.push(format!(
                "storage export directory is missing: {}",
                path.display()
            ));
        }
    }
    if !share.is_dir() {
        problems.push(format!(
            "storage export directory is missing: {}",
            share.display()
        ));
    }
    if problems.is_empty() {
        Ok(expected)
    } else {
        Err(problems.join("; "))
    }
}

fn parse_exports(
    text: &str,
    share: &Path,
) -> std::result::Result<BTreeSet<(PathBuf, IpNet)>, String> {
    parse_export_rules(text, share, false)
}

fn parse_export_rules(
    text: &str,
    share: &Path,
    strict: bool,
) -> std::result::Result<BTreeSet<(PathBuf, IpNet)>, String> {
    let mut actual = BTreeSet::new();
    for line in text.lines() {
        let words = shlex::split(line).ok_or("invalid exportfs output")?;
        let Some((path, rules)) = words.split_first() else {
            continue;
        };
        let path = Path::new(path);
        if share.starts_with(path) {
            return Err("refusing a parent export of private VM storage".into());
        }
        if !path.starts_with(share) {
            continue;
        }
        for rule in rules {
            let Some((address, options)) =
                rule.strip_suffix(')').and_then(|rule| rule.split_once('('))
            else {
                if strict {
                    return Err("unexpected client selector in VM storage exports".into());
                }
                continue;
            };
            let options: Vec<_> = options.split(',').collect();
            if !options.contains(&"all_squash") || !options.contains(&"rw") {
                if strict {
                    return Err("unexpected permissions in VM storage exports".into());
                }
                continue;
            }
            let network = address
                .parse::<IpNet>()
                .ok()
                .filter(|net| net.trunc() == *net)
                .or_else(|| address.parse::<IpAddr>().ok().map(IpNet::from));
            if let Some(network) = network {
                actual.insert((path.into(), network));
            } else if strict {
                return Err("unexpected client selector in VM storage exports".into());
            }
        }
    }
    Ok(actual)
}

pub(crate) fn refresh(host: &Host, candidate: Option<&str>, exclude: Option<&str>) -> Result<()> {
    let mut members = Vec::new();
    for row in inventory(host)? {
        let name = row["name"].as_str().expect("validated inventory name");
        if exclude == Some(name)
            || (crate::inspect::truthy(&row["slot_transaction"]) && candidate != Some(name))
            || row["class"] != "member"
            || row["slot"].is_null()
        {
            continue;
        }
        let address = row["slot"]
            .as_u64()
            .and_then(|slot| u8::try_from(slot).ok())
            .and_then(crate::network::addresses)
            .filter(|addresses| addresses["guest"] == row["guest"])
            .and_then(|addresses| {
                addresses["guest"]
                    .as_str()
                    .and_then(|guest| guest.parse::<Ipv4Addr>().ok())
            })
            .ok_or_else(|| {
                Failure::failed(format!(
                    "{name}: guest address does not match the slot assignment"
                ))
            })?;
        members.push((name.to_owned(), address));
    }
    let mount = host.vms.parent().expect("VM storage mount");
    let exports = crate::install::release::exports_file(host);
    publish_exports(host, mount, &exports, members, true, || Ok(()))
}

pub(crate) fn publish_exports(
    host: &Host,
    mount: &Path,
    exports: &Path,
    members: Vec<(String, Ipv4Addr)>,
    verify: bool,
    prepare: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let share = mount.join("storage");
    let share_path = share
        .to_str()
        .ok_or_else(|| Failure::failed("Invalid share path"))?;
    let mut guests = BTreeSet::new();
    if members.iter().any(|(_, address)| !guests.insert(*address)) {
        return Err(Failure::failed(
            "Two storage exports would share a guest address",
        ));
    }
    let mounted = platform::run(
        &host.mountpoint,
        &[
            "-q",
            mount
                .to_str()
                .ok_or_else(|| Failure::failed("Invalid storage mount"))?,
        ],
        Duration::from_secs(5),
    )?;
    if !mounted.status.success() {
        return Err(Failure::failed(format!(
            "{} is not mounted",
            mount.display()
        )));
    }
    let storage = platform::run(
        Path::new("/usr/bin/getent"),
        &["passwd", "storage"],
        Duration::from_secs(5),
    )?;
    let entry = String::from_utf8_lossy(&storage.stdout);
    let ids = entry.lines().next().and_then(|line| {
        let fields: Vec<_> = line.split(':').collect();
        (fields.len() == 7 && fields[0] == "storage" && storage.status.success())
            .then(|| (fields[2].parse::<u32>().ok(), fields[3].parse::<u32>().ok()))
    });
    let Some((Some(uid), Some(gid))) = ids.filter(|ids| ids.0 != Some(0) && ids.1 != Some(0))
    else {
        return Err(Failure::failed("No user storage — run the SSD setup first"));
    };
    storage_dir(&share, uid, gid)?;
    storage_dir(&share.join("exchange"), uid, gid)?;
    for (name, _) in &members {
        storage_dir(&share.join(name), uid, gid)?;
    }

    prepare()?;
    let source = match platform::open_owned(exports, 0o022, true) {
        Ok(file) => platform::read_bounded(file, 8 << 20)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    let source = std::str::from_utf8(&source).map_err(io::Error::other)?;
    const START: &str = "# BEGIN managed member storage exports";
    const END: &str = "# END managed member storage exports";
    let mut lines = Vec::new();
    let mut inside = false;
    for line in source.lines() {
        match line {
            START if !inside => inside = true,
            END if inside => inside = false,
            START | END => return Err(Failure::failed("Unbalanced managed exports markers")),
            _ if !inside => {
                let export = line.split_whitespace().next();
                if !export.is_some_and(|path| path.trim_end_matches('/') == share_path) {
                    lines.push(line);
                }
            }
            _ => (),
        }
    }
    if inside {
        return Err(Failure::failed("Unbalanced managed exports markers"));
    }
    let old = lines.join("\n");
    let mut contents = old.trim_end().to_owned();
    if !contents.is_empty() {
        contents.push_str("\n\n");
    }
    contents.push_str(START);
    contents.push('\n');
    let mut expected = BTreeSet::new();
    for (name, address) in members {
        for folder in [&*name, "exchange"] {
            let path = share.join(folder);
            contents.push_str(&format!("{}/{folder} {address}/32(rw,sync,no_subtree_check,all_squash,anonuid={uid},anongid={gid})\n", share.display()));
            expected.insert((path, IpNet::from(IpAddr::V4(address))));
        }
    }
    contents.push_str(END);
    contents.push('\n');
    platform::write_atomic(exports, contents.as_bytes(), 0o644)?;
    for verb in ["-ra"].into_iter().chain(verify.then_some("-s")) {
        let output = platform::run(&host.exportfs, &[verb], Duration::from_secs(30))?;
        if !output.status.success() {
            return Err(Failure::failed(format!(
                "exportfs {verb} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim_end()
            )));
        }
        if verb == "-s"
            && parse_export_rules(&String::from_utf8_lossy(&output.stdout), &share, true)
                .map_err(Failure::failed)?
                != expected
        {
            return Err(Failure::failed(
                "Active VM storage exports do not match slot assignments",
            ));
        }
    }
    Ok(())
}

pub(crate) fn storage_dir(path: &Path, uid: u32, gid: u32) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(info) if info.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(Failure::failed(format!(
                "Unsafe storage export: {}",
                path.display()
            )));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    fs::DirBuilder::new().mode(0o700).create(path)?;
    let file = File::open(path)?;
    if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    file.set_permissions(fs::Permissions::from_mode(0o2775))?;
    file.sync_all()?;
    File::open(path.parent().expect("share parent"))?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_private_rw_all_squash_exports_are_counted() {
        let share = Path::new("/srv/ssd/storage");
        let text = "/srv/ssd/storage/sample 172.16.0.2(rw,all_squash) 172.16.0.6(ro,all_squash)";
        assert_eq!(parse_exports(text, share).unwrap().len(), 1);
        assert!(parse_exports("/srv/ssd *(rw)", share).is_err());
    }
}
