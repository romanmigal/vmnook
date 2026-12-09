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
    let expected = expected_exports(host, share)?;
    let ids = storage_ids().map_err(|error| error.message)?;
    let actual = active_exports(host, share, ids).map_err(|error| error.message)?;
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
    let expected: BTreeSet<_> = member_addresses(host, None, None)
        .map_err(|error| error.message)?
        .into_iter()
        .flat_map(|(name, guest)| {
            let client = IpNet::from(IpAddr::V4(guest));
            [(share.join(name), client), (share.join("exchange"), client)]
        })
        .collect();
    let mut problems = Vec::new();
    for (path, _) in &expected {
        if !path.symlink_metadata().is_ok_and(|info| info.is_dir()) {
            problems.push(format!(
                "storage export directory is missing: {}",
                path.display()
            ));
        }
    }
    if !share.symlink_metadata().is_ok_and(|info| info.is_dir()) {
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

fn active_exports(
    host: &Host,
    share: &Path,
    ids: (u32, u32),
) -> Result<BTreeSet<(PathBuf, IpNet)>> {
    let output = platform::run(&host.exportfs, &["-v"], Duration::from_secs(30))?;
    if !output.status.success() {
        return Err(Failure::failed(format!(
            "exportfs -v failed: {}",
            String::from_utf8_lossy(&output.stderr).trim_end()
        )));
    }
    let text = std::str::from_utf8(&output.stdout)
        .map_err(|_| Failure::failed("Invalid UTF-8 in exportfs -v output"))?;
    parse_exports(text, share, ids).map_err(Failure::failed)
}

fn parse_exports(
    text: &str,
    share: &Path,
    (uid, gid): (u32, u32),
) -> std::result::Result<BTreeSet<(PathBuf, IpNet)>, String> {
    let mut actual = BTreeSet::new();
    let mut path = None;
    let mut has_rule = false;
    let is_managed = |path: &Path| path.starts_with(share);
    let no_selector = |path: Option<&Path>, has_rule: bool| {
        if let Some(path) = path.filter(|path| is_managed(path) && !has_rule) {
            return Err(format!("{}: missing client selector", path.display()));
        }
        Ok(())
    };
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let rules = if line.starts_with('/') {
            no_selector(path.as_deref(), has_rule)?;
            // exportfs -v uses a tab between the path and its selector. Long
            // paths are printed on their own line.
            let (name, rules) = line
                .split_once('\t')
                .or_else(|| {
                    line.split_once(char::is_whitespace)
                        .filter(|(_, rule)| rule.contains('('))
                })
                .unwrap_or((line, ""));
            let name = Path::new(name.trim_end());
            let resolved = name.canonicalize().unwrap_or_else(|_| name.to_owned());
            if share.starts_with(name) || share.starts_with(&resolved) {
                return Err(format!(
                    "{}: parent export of private VM storage",
                    name.display()
                ));
            }
            path = Some(if name.starts_with(share) {
                name.to_owned()
            } else {
                resolved
            });
            has_rule = false;
            rules
        } else {
            if path.is_none() || !line.starts_with(char::is_whitespace) {
                return Err(format!("Invalid exportfs -v line: {line}"));
            }
            line
        };
        let path = path.as_deref().unwrap();
        if !is_managed(path) {
            continue;
        }
        for rule in rules.split_whitespace() {
            has_rule = true;
            let (address, options) = rule
                .strip_suffix(')')
                .and_then(|rule| rule.split_once('('))
                .ok_or_else(|| format!("{}: invalid client rule {rule}", path.display()))?;
            let context = || format!("{} {address}", path.display());
            let network = address
                .parse::<IpNet>()
                .ok()
                .or_else(|| address.parse::<IpAddr>().ok().map(IpNet::from))
                .filter(|net| matches!(net, IpNet::V4(net) if net.prefix_len() == 32))
                .ok_or_else(|| format!("{}: expected a single IPv4 client", context()))?;
            let options: Vec<_> = options.split(',').collect();
            for required in ["rw", "sync", "all_squash"] {
                if !options.contains(&required) {
                    return Err(format!("{}: missing {required}", context()));
                }
            }
            // nfs-utils omits subtree_check from both -v and -s when enabled.
            if options.contains(&"no_subtree_check") {
                return Err(format!("{}: export requires subtree_check", context()));
            }
            if let Some(option) = options.iter().find(|option| {
                matches!(
                    **option,
                    "ro" | "async"
                        | "no_root_squash"
                        | "no_all_squash"
                        | "insecure"
                        | "crossmnt"
                        | "nohide"
                ) || (option.starts_with("sec=") && **option != "sec=sys")
            }) {
                return Err(format!("{}: unexpected option {option}", context()));
            }
            for (key, expected) in [("anonuid=", uid), ("anongid=", gid)] {
                let mut values = options.iter().filter_map(|option| option.strip_prefix(key));
                if values.next().and_then(|id| id.parse().ok()) != Some(expected)
                    || values.next().is_some()
                {
                    return Err(format!(
                        "{}: expected exactly one {key}{expected}",
                        context()
                    ));
                }
            }
            if !actual.insert((path.into(), network)) {
                return Err(format!("{}: duplicate export rule", context()));
            }
        }
    }
    no_selector(path.as_deref(), has_rule)?;
    Ok(actual)
}

fn member_addresses(
    host: &Host,
    candidate: Option<&str>,
    exclude: Option<&str>,
) -> Result<Vec<(String, Ipv4Addr)>> {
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
    Ok(members)
}

pub(crate) fn refresh(host: &Host, candidate: Option<&str>, exclude: Option<&str>) -> Result<()> {
    let members = member_addresses(host, candidate, exclude)?;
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
    let (uid, gid) = storage_ids()?;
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
            contents.push_str(&format!("{}/{folder} {address}/32(rw,sync,subtree_check,all_squash,anonuid={uid},anongid={gid})\n", share.display()));
            expected.insert((path, IpNet::from(IpAddr::V4(address))));
        }
    }
    contents.push_str(END);
    contents.push('\n');
    platform::write_atomic(exports, contents.as_bytes(), 0o644)?;
    let output = platform::run(&host.exportfs, &["-ra"], Duration::from_secs(30))?;
    if !output.status.success() {
        return Err(Failure::failed(format!(
            "exportfs -ra failed: {}",
            String::from_utf8_lossy(&output.stderr).trim_end()
        )));
    }
    if verify && active_exports(host, &share, (uid, gid))? != expected {
        return Err(Failure::failed(
            "Active VM storage exports do not match slot assignments",
        ));
    }
    Ok(())
}

fn storage_ids() -> Result<(u32, u32)> {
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
    Ok((uid, gid))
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
    fn checks_all_managed_clients_in_verbose_exportfs_output() {
        let share = Path::new("/srv/ssd/storage");
        let ids = (1234, 2345);
        let options =
            "sync,wdelay,hide,anonuid=1234,anongid=2345,sec=sys,rw,root_squash,all_squash";
        let text = format!(
            "/srv/ssd/storage/sample\n\t\t172.16.0.2/32({options})\n/srv/ssd/storage/exchange\t172.16.0.2({options})\n/var/unrelated data \t<world>(rw,no_root_squash)\n"
        );
        assert_eq!(parse_exports(&text, share, ids).unwrap().len(), 2);
        for (old, new, detail) in [
            ("172.16.0.2/32", "<world>", "single IPv4 client"),
            ("172.16.0.2/32", "172.16.0.0/24", "single IPv4 client"),
            ("root_squash", "no_root_squash", "no_root_squash"),
            ("rw", "ro", "missing rw"),
            ("all_squash", "no_all_squash", "missing all_squash"),
            ("sync", "async", "missing sync"),
            ("hide", "no_subtree_check", "requires subtree_check"),
            ("anonuid=1234", "anonuid=99", "anonuid=1234"),
            ("anongid=2345", "anongid=2345,anongid=99", "anongid=2345"),
        ] {
            let bad = text.replacen(old, new, 1);
            assert!(
                parse_exports(&bad, share, ids)
                    .unwrap_err()
                    .contains(detail),
                "{bad}"
            );
        }
        let wildcard = format!("{text}/srv/ssd/storage/pending\t<world>(rw,no_root_squash)\n");
        assert!(
            parse_exports(&wildcard, share, ids)
                .unwrap_err()
                .contains("pending <world>")
        );
        let parent = format!("{text}/srv/ssd\t<world>(rw)\n");
        assert!(
            parse_exports(&parent, share, ids)
                .unwrap_err()
                .contains("parent export")
        );
    }
}
