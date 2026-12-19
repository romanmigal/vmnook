use crate::{
    cli::{Failure, Result},
    inspect::{self, vm_name},
    platform::{self, Host},
};
use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{generation_id, read_manifest_for_vm, restore};

const NETWORK_FILESYSTEMS: &[&str] = &[
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "sshfs",
    "fuse.sshfs",
    "ceph",
    "glusterfs",
];

pub fn public(host: &Host, vm: &str, mount: &Path) -> Result<u8> {
    inspect::config(host)?;
    if vm == "root" || !vm_name(vm) {
        return Err(Failure::refused(format!("Invalid VM name: {vm}")));
    }
    let store = host.vms.parent().expect("VM storage mount").join("backups");
    let result = run(host, vm, &store, mount, ("manual", None), |generation| {
        crate::audit::emit(
            "backup.generation_changed",
            vm,
            "ok",
            None,
            json!({"action":"copy","store":"external","generation":generation,"changed":true}),
        );
    });
    let paths = match result {
        Ok((paths, _)) => paths,
        Err((generation, error)) => {
            let mut detail = json!({"action":"copy", "store":"external"});
            if let Some(generation) = generation {
                detail["generation"] = json!(generation);
            }
            crate::audit::emit(
                "backup.generation_changed",
                vm,
                "failed",
                Some("copy_failed"),
                detail,
            );
            return Err(Failure::refused(format!(
                "{}; use an active mount on a different disk and check vmnook backup list {vm}",
                error.message
            )));
        }
    };
    if paths.is_empty() {
        crate::audit::emit(
            "backup.generation_changed",
            vm,
            "ok",
            None,
            json!({"action":"copy","store":"external","changed":false}),
        );
        println!("No new backup generations to copy.");
    } else {
        println!("{} generations copied to {}", paths.len(), mount.display());
        for path in paths {
            println!("{}", path.file_name().unwrap().to_string_lossy());
        }
    }
    Ok(0)
}

type CopyResult<T> = std::result::Result<T, (Option<String>, Failure)>;

pub(super) fn standalone(
    host: &Host,
    vm: &str,
    store: &Path,
    mount: &Path,
    replication: (&str, Option<usize>),
    actor: Option<&str>,
) -> Result<u8> {
    if vm == "root" || !vm_name(vm) {
        return Err(Failure::failed(format!("error: Invalid VM name: {vm}")));
    }
    let (origin, _) = replication;
    let result = run(host, vm, store, mount, replication, |generation| {
        if let Some(actor) = actor {
            crate::audit::emit_as(
                "backup.generation_changed",
                vm,
                actor,
                "ok",
                None,
                json!({"action":"copy","store":"external","generation":generation,"origin":origin}),
            );
        }
    });
    match result {
        Ok((paths, deleted)) => {
            for path in paths {
                println!("{}", path.display());
            }
            for path in deleted {
                println!("Deleted {}", path.display());
            }
            Ok(0)
        }
        Err((generation, error)) => {
            if let Some(actor) = actor {
                let mut detail = json!({"action":"copy","store":"external"});
                if let Some(generation) = generation {
                    detail["generation"] = json!(generation);
                }
                crate::audit::emit_as(
                    "backup.generation_changed",
                    vm,
                    actor,
                    "failed",
                    Some("copy_failed"),
                    detail,
                );
            }
            Err(Failure::failed(format!("error: {}", error.message)))
        }
    }
}

pub(super) fn run(
    host: &Host,
    vm: &str,
    store: &Path,
    mount: &Path,
    replication: (&str, Option<usize>),
    mut copied: impl FnMut(&str),
) -> CopyResult<(Vec<PathBuf>, Vec<PathBuf>)> {
    let (origin, keep) = replication;
    let (source, mount, mounted, destination, initial) =
        open_store(host, vm, store, mount).map_err(|error| (None, error))?;
    let target = mount.join(vm);
    let anchor = host
        .proc
        .join(std::process::id().to_string())
        .join("fd")
        .join(destination.as_raw_fd().to_string());
    let _source_lock = platform::lock_file(&source.join(".lock"), libc::LOCK_EX, true)
        .map_err(|error| (None, error))?;
    let _target_lock = platform::lock_file(&anchor.join(".lock"), libc::LOCK_EX, true)
        .map_err(|error| (None, error))?;
    let active = || verify_mount(host, &mount, &mounted, &target, &destination, &initial);
    active().map_err(|error| (None, error))?;
    let mut previous = listed(&anchor).map_err(|error| (None, error.into()))?.pop();
    let mut output = Vec::new();
    let mut invalid = None;
    for generation in listed(&source).map_err(|error| (None, error.into()))? {
        let id = generation.file_name().unwrap().to_string_lossy();
        let final_path = anchor.join(&*id);
        match directory(&final_path) {
            Ok(existing) => {
                if let Err(error) = restore::verify_archive(&existing, &final_path, vm, false) {
                    invalid.get_or_insert((id.to_string(), error));
                } else {
                    previous = Some(final_path);
                }
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err((Some(id.to_string()), error.into())),
        }
        let result = (|| {
            active()?;
            let staging = tempfile::Builder::new()
                .prefix(".incomplete-")
                .tempdir_in(&anchor)?;
            let mut args = vec!["-aHS".to_owned(), "--checksum".into()];
            if let Some(previous) = &previous {
                args.push(format!("--link-dest={}", previous.display()));
            }
            args.push(format!("{}/", generation.display()));
            args.push(format!("{}/", staging.path().display()));
            let arguments: Vec<_> = args.iter().map(String::as_str).collect();
            let status = platform::run(&host.rsync, &arguments, Duration::from_secs(60 * 60))?;
            if !status.status.success() {
                return Err(Failure::failed(format!(
                    "rsync: {}",
                    String::from_utf8_lossy(&status.stderr).trim_end()
                )));
            }
            // rsync can faithfully copy a damaged source. Check it against the
            // backup itself before publishing it or retiring any older copies.
            if let Err(error) =
                restore::verify_archive(&directory(staging.path())?, staging.path(), vm, true)
            {
                invalid.get_or_insert((id.to_string(), error));
                return Ok(false);
            }
            if let Err(error) = sync_archive(staging.path()) {
                if error.kind() != io::ErrorKind::InvalidData {
                    return Err(error.into());
                }
                invalid.get_or_insert((id.to_string(), error.into()));
                return Ok(false);
            }
            platform::write_json(
                &staging.path().join("copy.json"),
                &json!({"schema":1,"at":crate::audit::now_seconds(),"origin":origin}),
            )?;
            active()?;
            platform::rename_new(staging.path(), &final_path)?;
            let _ = staging.keep();
            destination.sync_all()?;
            Ok(true)
        })();
        let published = result.map_err(|error: Failure| {
            (
                Some(id.to_string()),
                Failure::failed(format!("{id}: {}", error.message)),
            )
        })?;
        if published {
            copied(&id);
            output.push(target.join(&*id));
            previous = Some(final_path);
        }
    }
    // Keep copying healthy generations even if an older one is damaged, but
    // report the failure and leave all existing generations in place.
    if let Some((id, error)) = invalid {
        return Err((
            Some(id.clone()),
            Failure::failed(format!("{id}: {}", error.message)),
        ));
    }
    let mut deleted = Vec::new();
    if let Some(keep) = keep {
        for directory in
            prune_candidates(&anchor, vm, keep, &output).map_err(|error| (None, error))?
        {
            active().map_err(|error| (None, error))?;
            fs::remove_dir_all(&directory).map_err(|error| (None, error.into()))?;
            deleted.push(target.join(directory.file_name().unwrap()));
        }
        destination
            .sync_all()
            .map_err(|error| (None, error.into()))?;
    }
    Ok((output, deleted))
}

pub(super) fn prune_candidates(
    root: &Path,
    vm: &str,
    keep: usize,
    copied: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    let paths = listed(root)?;
    if paths
        .last()
        .and_then(|path| super::generation_time(path.file_name()?.to_str()?))
        .is_some_and(|time| time > time::OffsetDateTime::now_utc())
    {
        return Ok(Vec::new());
    }
    let mut unpinned: Vec<_> = paths
        .into_iter()
        .rev()
        .filter(|path| {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path.join("manifest.json"))
                .ok()
                .filter(|file| file.metadata().is_ok_and(|info| info.is_file()))
                .and_then(|file| read_manifest_for_vm(path, file, vm).ok())
                .is_some_and(|manifest| manifest["pin"] != true)
        })
        .collect();
    if unpinned.len() <= keep {
        return Ok(Vec::new());
    }
    // Do not discard the fallback on the strength of an existing manifest.
    let newest = &unpinned[0];
    if !copied
        .iter()
        .any(|path| path.file_name() == newest.file_name())
    {
        restore::verify_archive(&directory(newest)?, newest, vm, true)?;
    }
    Ok(unpinned.split_off(keep))
}

fn open_store(
    host: &Host,
    vm: &str,
    store: &Path,
    path: &Path,
) -> Result<(PathBuf, PathBuf, File, File, Value)> {
    let mount = path.canonicalize().map_err(|_| invalid_mount(path))?;
    let initial = mount_info(host, &mount, true).map_err(|_| invalid_mount(&mount))?;
    let target = initial["target"]
        .as_str()
        .and_then(|path| Path::new(path).canonicalize().ok());
    if target.as_ref() != Some(&mount) {
        return Err(invalid_mount(&mount));
    }
    if !initial["fstype"]
        .as_str()
        .is_some_and(|fs| NETWORK_FILESYSTEMS.contains(&fs))
    {
        let external = device(host, &initial["source"])?;
        for protected in [store, host.vms.parent().unwrap(), Path::new("/")] {
            let mount = mount_info(host, protected, false)?;
            if external == device(host, &mount["source"])? {
                return Err(Failure::failed(format!(
                    "Copy destination shares a physical device with {}",
                    protected.display()
                )));
            }
        }
    }

    let source = store.join(vm);
    if !fs::symlink_metadata(&source).is_ok_and(|info| info.is_dir()) || listed(&source)?.is_empty()
    {
        return Err(Failure::failed(format!(
            "No backup generations for {vm} in {}",
            source.display()
        )));
    }
    let mounted = directory(&mount)?;
    let mounted_info = mounted.metadata()?;
    if fs::metadata(&source)?.dev() == mounted_info.dev() {
        return Err(Failure::failed(
            "External copy destination must be on a different filesystem",
        ));
    }
    let anchored = host
        .proc
        .join(std::process::id().to_string())
        .join("fd")
        .join(mounted.as_raw_fd().to_string())
        .join(vm);
    match fs::DirBuilder::new().mode(0o700).create(&anchored) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    let destination = directory(&anchored).map_err(|_| {
        Failure::failed(format!(
            "Unsafe backup destination: {}",
            mount.join(vm).display()
        ))
    })?;
    if destination.metadata()?.dev() != mounted_info.dev() {
        return Err(Failure::failed(format!(
            "Unsafe backup destination: {}",
            mount.join(vm).display()
        )));
    }
    destination.set_permissions(Permissions::from_mode(0o700))?;
    Ok((source.canonicalize()?, mount, mounted, destination, initial))
}

fn invalid_mount(path: &Path) -> Failure {
    Failure::failed(format!(
        "Copy destination must be an active mountpoint: {}",
        path.display()
    ))
}

fn verify_mount(
    host: &Host,
    mount: &Path,
    pinned: &File,
    target: &Path,
    directory: &File,
    original: &Value,
) -> Result<()> {
    let same_dir = |path, fd: &File| -> io::Result<bool> {
        let old = fd.metadata()?;
        let current = fs::symlink_metadata(path)?;
        Ok(current.is_dir() && old.dev() == current.dev() && old.ino() == current.ino())
    };
    if !same_dir(mount, pinned).unwrap_or_default()
        || !same_dir(target, directory).unwrap_or_default()
        || !mount_info(host, mount, true).is_ok_and(|value| &value == original)
    {
        return Err(Failure::failed(format!(
            "Copy destination mount changed: {}",
            mount.display()
        )));
    }
    Ok(())
}

fn mount_info(host: &Host, path: &Path, exact: bool) -> Result<Value> {
    let arg = if exact { "--mountpoint" } else { "--target" };
    let failed = || {
        Failure::failed(format!(
            "Could not inspect active mount for {}",
            path.display()
        ))
    };
    let output = platform::run(
        &host.findmnt,
        &[
            arg,
            path.to_str().ok_or_else(failed)?,
            "--json",
            "--output",
            "FSTYPE,TARGET,SOURCE,ID",
        ],
        Duration::from_secs(10),
    )?;
    let data: Value = serde_json::from_slice(&output.stdout).map_err(|_| failed())?;
    let rows = data["filesystems"].as_array().ok_or_else(failed)?;
    if !output.status.success() {
        return Err(failed());
    }
    let mut mounts = rows
        .iter()
        .filter(|row| rows.len() == 1 || row["fstype"] != "autofs");
    let current = mounts.next().ok_or_else(failed)?;
    if mounts.next().is_some() {
        return Err(failed());
    }
    Ok(current.clone())
}

fn device(host: &Host, source: &Value) -> Result<PathBuf> {
    let source = source.as_str().unwrap_or_default();
    let device = source
        .split('[')
        .next()
        .filter(|name| name.starts_with("/dev/"))
        .ok_or_else(|| {
            Failure::failed(format!("Cannot identify block device for mount: {source}"))
        })?;
    let output = platform::run(
        &host.lsblk,
        &[
            "--inverse",
            "--noheadings",
            "--paths",
            "--raw",
            "--output",
            "NAME,TYPE",
            device,
        ],
        Duration::from_secs(10),
    )?;
    let error = || Failure::failed(format!("Cannot identify a single parent disk for {device}"));
    if !output.status.success() {
        return Err(Failure::failed(format!(
            "Cannot identify parent disk for {device}"
        )));
    }
    let mut found = std::collections::BTreeSet::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [name, kind] = fields.as_slice() else {
            return Err(error());
        };
        if matches!(*kind, "disk" | "loop") {
            found.insert(Path::new(name).canonicalize()?);
        }
    }
    if found.len() != 1 {
        return Err(error());
    }
    Ok(found.pop_first().unwrap())
}

fn directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
}

fn listed(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut generations = Vec::new();
    for entry in root.read_dir()? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && entry.file_name().to_str().is_some_and(generation_id) {
            generations.push(entry.path());
        }
    }
    generations.sort_unstable();
    Ok(generations)
}

fn sync_archive(path: &Path) -> io::Result<()> {
    for entry in path.read_dir()? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            sync_archive(&entry.path())?;
        } else if kind.is_file() {
            File::open(entry.path())?.sync_all()?;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unexpected file in backup generation",
            ));
        }
    }
    File::open(path)?.sync_all()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn corrupt_chunks_and_changed_mounts_preserve_the_last_good_copy() {
        let rsync = Path::new("/usr/bin/rsync");
        if unsafe { libc::geteuid() } != 0 || !rsync.exists() {
            return;
        }
        let workspace = tempfile::tempdir().unwrap();
        let other_fs = tempfile::tempdir_in("/dev/shm").unwrap();
        let store = workspace.path().join("store");
        let first = "20260101T120000Z-000001";
        let second = "20260102T120000Z-000001";
        super::super::fixture_backup(&store, first);
        let marker = workspace.path().join("mount-id");
        fs::write(&marker, "1").unwrap();
        let mount = other_fs.path();
        let finder = workspace.path().join("findmnt");
        fs::write(&finder, format!(
            "#!/bin/sh\nread id < '{}'; printf '%s%s%s\\n' '{{\"filesystems\":[{{\"fstype\":\"nfs\",\"target\":\"{}\",\"source\":\"fixture:/disk\",\"id\":\"' \"$id\" '\"}}]}}'\n",
            marker.display(), mount.display(),
        )).unwrap();
        fs::set_permissions(&finder, Permissions::from_mode(0o755)).unwrap();
        let mut host = Host {
            findmnt: finder,
            ..Host::default()
        };
        let mut reports = Vec::new();
        run(&host, "demo", &store, mount, ("test", None), |id| {
            reports.push(id.to_owned())
        })
        .unwrap();
        assert_eq!(reports, [first]);
        let committed = mount.join("demo").join(first);
        let bytes = fs::read(committed.join("manifest.json")).unwrap();
        assert_eq!(
            super::super::copy_origin(&committed).as_deref(),
            Some("test")
        );
        let inode = fs::metadata(&committed).unwrap().ino();

        let (_, chunk) = super::super::fixture_backup(&store, second);
        fs::write(&chunk, b"bad!").unwrap();
        let result = run(&host, "demo", &store, mount, ("timer", Some(1)), |_| {});
        assert!(result.is_err(), "{result:?}");
        assert!(committed.is_dir());
        assert!(!mount.join("demo").join(second).exists());

        fs::write(&chunk, b"disk").unwrap();
        let transfer = workspace.path().join("rsync");
        fs::write(
            &transfer,
            format!(
                "#!/bin/sh\n/usr/bin/rsync \"$@\" || exit $?\nprintf 2 > '{}'\n",
                marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&transfer, Permissions::from_mode(0o755)).unwrap();
        host.rsync = transfer;
        let error = run(&host, "demo", &store, mount, ("manual", None), |_| {
            panic!("unexpected publication")
        })
        .unwrap_err();
        assert_eq!(error.0.as_deref(), Some(second));
        assert!(
            error.1.message.contains("Copy destination mount changed"),
            "{error:?}"
        );
        assert_eq!(fs::read(committed.join("manifest.json")).unwrap(), bytes);
        assert_eq!(fs::metadata(&committed).unwrap().ino(), inode);
        let files = fs::read_dir(mount.join("demo"))
            .unwrap()
            .collect::<io::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(files.len(), 2);

        host.rsync = rsync.into();
        let third = "20260103T120000Z-000001";
        super::super::fixture_backup(&store, third);
        fs::write(&chunk, b"bad!").unwrap();
        let result = run(&host, "demo", &store, mount, ("timer", Some(1)), |_| {});
        assert!(result.is_err());
        assert!(committed.is_dir() && mount.join("demo").join(third).is_dir());
        assert!(!mount.join("demo").join(second).exists());

        fs::write(&chunk, b"disk").unwrap();
        std::os::unix::fs::symlink(
            "manifest.json",
            store.join("demo").join(second).join("extra"),
        )
        .unwrap();
        let fourth = "20260104T120000Z-000001";
        super::super::fixture_backup(&store, fourth);
        let error = run(&host, "demo", &store, mount, ("timer", Some(1)), |_| {}).unwrap_err();
        assert_eq!(error.0.as_deref(), Some(second));
        assert!(
            error
                .1
                .message
                .contains("Unexpected file in backup generation")
        );
        assert!(!mount.join("demo").join(second).exists());
        for id in [first, third, fourth] {
            assert!(mount.join("demo").join(id).is_dir());
        }
    }

    #[test]
    fn existing_damaged_copy_cannot_displace_a_good_generation() {
        let store = tempfile::tempdir().unwrap();
        let (first, _) = super::super::fixture_backup(store.path(), "20260101T120000Z-000001");
        let (_, chunk) = super::super::fixture_backup(store.path(), "20260102T120000Z-000001");
        let root = store.path().join("demo");
        assert_eq!(prune_candidates(&root, "demo", 1, &[]).unwrap(), [first]);
        fs::write(chunk, b"bad!").unwrap();
        assert!(prune_candidates(&root, "demo", 1, &[]).is_err());
    }
}
