use crate::{
    cli::{Failure, Result},
    platform,
};
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use serde::Serialize;
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use time::{OffsetDateTime, format_description::well_known::Rfc3339, macros::format_description};

pub fn command() -> Command {
    Command::new("prune-harness-sessions")
        .arg(
            Arg::new("root")
                .long("root")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("age-days")
                .long("age-days")
                .default_value("30")
                .value_parser(value_parser!(f64))
                .allow_negative_numbers(true),
        )
        .arg(
            Arg::new("keep")
                .long("keep")
                .default_value("0")
                .value_parser(value_parser!(i64))
                .allow_negative_numbers(true),
        )
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("restore")
                .long("restore")
                .value_name("MANIFEST")
                .value_parser(value_parser!(PathBuf)),
        )
}

#[derive(Serialize)]
struct Entry {
    project: String,
    session: String,
    original: PathBuf,
    mtime: f64,
    size: u64,
    reason: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archived: Option<PathBuf>,
}

pub fn dispatch(args: &ArgMatches) -> Result<u8> {
    let age = *args.get_one::<f64>("age-days").unwrap();
    let keep = *args.get_one::<i64>("keep").unwrap();
    let dry_run = args.get_flag("dry-run");
    let undo = args.get_one::<PathBuf>("restore");
    if !age.is_finite() || age < 0.0 || keep < 0 || (dry_run && undo.is_some()) {
        let detail = if dry_run && undo.is_some() {
            "--restore and --dry-run cannot be combined"
        } else {
            "--age-days and --keep must be non-negative"
        };
        eprintln!("prune-harness-sessions: error: {detail}");
        return Ok(2);
    }
    let root = expand_home(args.get_one::<PathBuf>("root").unwrap());
    let outcome = (|| {
        let root = root.canonicalize()?;
        let opened =
            platform::open_relative(&File::open("/")?, root.strip_prefix("/").unwrap(), true)?;
        if !dry_run {
            platform::flock(&opened, libc::LOCK_EX)?;
        }
        if let Some(undo) = undo {
            restore(&root, &opened, undo)?;
            println!("Restored sessions from {}", undo.display());
            return Ok(0);
        }
        let mut entries = scan(&root, age, keep as usize)?;
        for entry in &entries {
            println!(
                "{}/{}: {} bytes ({})",
                entry.project,
                entry.session,
                entry.size,
                entry.reason.join(",")
            );
        }
        println!(
            "{} sessions, {} bytes",
            entries.len(),
            entries.iter().map(|item| item.size).sum::<u64>()
        );
        if !entries.is_empty() && !dry_run {
            println!(
                "Manifest: {}",
                archive(&root, &opened, &mut entries)?.display()
            );
        }
        Ok::<u8, Failure>(0)
    })();
    outcome.map_err(|error| Failure::failed(format!("Error: {}", error.message)))
}

fn expand_home(path: &Path) -> PathBuf {
    if let Ok(rest) = path.strip_prefix("~")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    path.to_owned()
}

fn directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|info| info.is_dir())
}

fn scan(root: &Path, age: f64, keep: usize) -> Result<Vec<Entry>> {
    let sessions = root.join("sessions");
    if !directory(&sessions) {
        return Err(Failure::failed(format!(
            "Not a session directory: {}",
            sessions.display()
        )));
    }
    let mut entries = Vec::new();
    for project in sessions.read_dir()? {
        let project = project?;
        if !project.file_type()?.is_dir() {
            return Err(Failure::failed(format!(
                "Unexpected project entry: {}",
                project.path().display()
            )));
        }
        for session in project.path().read_dir()? {
            let session = session?;
            if !session.file_type()?.is_dir() {
                return Err(Failure::failed(format!(
                    "Unexpected session entry: {}",
                    session.path().display()
                )));
            }
            let original = session.path();
            let (mtime, size) = tree(&original)?;
            let project = filename(project.file_name())?;
            let session = filename(session.file_name())?;
            entries.push(Entry {
                project,
                session,
                original,
                mtime,
                size,
                reason: Vec::new(),
                archived: None,
            });
        }
    }
    entries.sort_by(|first, second| {
        second
            .mtime
            .total_cmp(&first.mtime)
            .then(first.project.cmp(&second.project))
            .then(first.session.cmp(&second.session))
    });
    let cutoff = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs_f64()
        - age * 86400.0;
    for (index, item) in entries.iter_mut().enumerate() {
        if item.mtime < cutoff {
            item.reason.push("age");
        }
        if keep != 0 && index >= keep {
            item.reason.push("keep");
        }
    }
    entries.retain(|entry| !entry.reason.is_empty());
    Ok(entries)
}

fn filename(name: std::ffi::OsString) -> Result<String> {
    name.into_string()
        .map_err(|_| Failure::failed("Session paths must be UTF-8"))
}

fn tree(path: &Path) -> Result<(f64, u64)> {
    let info = fs::symlink_metadata(path)?;
    let mut newest = info.mtime() as f64 + (info.mtime_nsec() as f64 / 1e9);
    if !info.is_dir() {
        return Ok((newest, info.len()));
    }
    let mut size = 0_u64;
    for entry in path.read_dir()? {
        let (mtime, length) = tree(&entry?.path())?;
        newest = newest.max(mtime);
        size = size
            .checked_add(length)
            .ok_or_else(|| Failure::failed("Session is too large"))?;
    }
    Ok((newest, size))
}

fn archive(root: &Path, opened: &File, entries: &mut [Entry]) -> Result<PathBuf> {
    let sessions = open_dir(opened, "sessions")?;
    let base = match mkdir(opened, "archive") {
        Ok(()) => {
            opened.sync_all()?;
            open_dir(opened, "archive")?
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => open_dir(opened, "archive")?,
        Err(error) => return Err(error.into()),
    };
    if sessions.metadata()?.dev() != base.metadata()?.dev() {
        return Err(Failure::failed(
            "Archive and sessions must be on the same filesystem",
        ));
    }
    let now = OffsetDateTime::now_utc();
    let run_name = now
        .format(format_description!(
            "[year][month][day]T[hour][minute][second].[subsecond digits:6]Z"
        ))
        .expect("UTC timestamp");
    let run_path = root.join("archive").join(&run_name);
    mkdir(&base, &run_name)?;
    base.sync_all()?;
    let run = open_dir(&base, &run_name)?;
    let mut projects = BTreeSet::new();
    for entry in entries.iter_mut() {
        if projects.insert(&entry.project) {
            mkdir(&run, &entry.project)?;
        }
        entry.archived = Some(run_path.join(&entry.project).join(&entry.session));
    }
    let manifest = run_path.join("manifest.json");
    let created = now
        .format(&Rfc3339)
        .expect("UTC timestamp")
        .replace('Z', "+00:00");
    let data = serde_json::json!({"schema":1,"created":created,"entries":entries});
    write_manifest(&run, &data)?;
    for entry in entries {
        let source = open_dir(&sessions, &entry.project)?;
        let destination = open_dir(&run, &entry.project)?;
        if let Err(error) = move_session(&source, &destination, &entry.session) {
            return Err(Failure::failed(format!(
                "{}: {error}; restore from {}",
                entry.original.display(),
                manifest.display()
            )));
        }
    }
    Ok(manifest)
}

fn restore(root: &Path, opened: &File, manifest: &Path) -> Result<()> {
    let manifest = if manifest.is_absolute() {
        manifest.to_owned()
    } else {
        std::env::current_dir()?.join(manifest)
    };
    let invalid = || Failure::failed("Expected a manifest under ROOT/archive/RUN/manifest.json");
    let relative = manifest.strip_prefix(root).map_err(|_| invalid())?;
    let pieces: Vec<_> = relative.components().collect();
    let [
        Component::Normal(base),
        Component::Normal(run_name),
        Component::Normal(file),
    ] = pieces.as_slice()
    else {
        return Err(invalid());
    };
    if *base != "archive" || *file != "manifest.json" {
        return Err(invalid());
    }
    let run = platform::open_relative(opened, &Path::new(base).join(run_name), true)?;
    let manifest = platform::open_relative(&run, Path::new("manifest.json"), false)?;
    let data: serde_json::Value =
        serde_json::from_slice(&platform::read_bounded(manifest, 64 << 20)?)?;
    if data["schema"].as_u64() != Some(1) || !data["entries"].is_array() {
        return Err(Failure::failed("Unsupported manifest"));
    }
    let archive_path = root.join(base).join(run_name);
    let sessions_path = root.join("sessions");
    let sessions = open_dir(opened, "sessions")?;
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    fn segment(name: Option<&str>) -> Result<&str> {
        let name = name.ok_or_else(|| Failure::failed("Invalid manifest entry"))?;
        if !matches!(
            Path::new(name).components().next(),
            Some(Component::Normal(_))
        ) || name.contains('/')
        {
            return Err(Failure::failed("Invalid manifest entry"));
        }
        Ok(name)
    }
    for item in data["entries"].as_array().unwrap() {
        let project = segment(item["project"].as_str())?;
        let session = segment(item["session"].as_str())?;
        let original = sessions_path.join(project).join(session);
        let source = archive_path.join(project).join(session);
        if item["original"].as_str().map(Path::new) != Some(&original)
            || item["archived"].as_str().map(Path::new) != Some(&source)
        {
            return Err(Failure::failed(
                "Manifest paths do not match root and archive",
            ));
        }
        if !seen.insert((project, session)) {
            return Err(Failure::failed("Duplicate manifest entries"));
        }
        let archive = open_dir(&run, project)?;
        let original = restore_project(&sessions, &sessions_path, project)?;
        restore_needed(&archive, &original, project, session)?;
        entries.push((project, session));
    }
    for (project, session) in entries {
        let archive = open_dir(&run, project)?;
        let original = restore_project(&sessions, &sessions_path, project)?;
        if restore_needed(&archive, &original, project, session)? {
            move_session(&archive, &original, session)?;
        } else {
            // Complete durability even if the previous process stopped just after rename.
            original.sync_all()?;
            archive.sync_all()?;
        }
    }
    Ok(())
}

fn restore_project(sessions: &File, path: &Path, project: &str) -> Result<File> {
    open_dir(sessions, project).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Failure::failed(format!(
                "Original session project directory is missing: {}",
                path.join(project).display()
            ))
        } else {
            platform::path_error(error, &path.join(project))
        }
    })
}

fn restore_needed(archive: &File, original: &File, project: &str, session: &str) -> Result<bool> {
    let archived = session_present(archive, session)?;
    let original = session_present(original, session)?;
    if archived == original {
        let detail = if archived {
            "both paths exist"
        } else {
            "neither path exists"
        };
        return Err(Failure::failed(format!(
            "{project}/{session}: restore conflict ({detail})"
        )));
    }
    Ok(archived)
}

fn session_present(parent: &File, name: &str) -> io::Result<bool> {
    match open_dir(parent, name) {
        Ok(file) if file.metadata()?.dev() == parent.metadata()?.dev() => Ok(true),
        Ok(_) => Err(io::Error::other("Session is on a different filesystem")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!("Unsafe session {name}: {error}"),
        )),
    }
}

fn open_dir(parent: &File, name: &str) -> io::Result<File> {
    platform::open_relative(parent, Path::new(name), true)
}

fn mkdir(parent: &File, name: &str) -> io::Result<()> {
    let name = CString::new(name)?;
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_manifest(run: &File, data: &serde_json::Value) -> Result<()> {
    let fd = unsafe {
        libc::openat(
            run.as_raw_fd(),
            c".manifest.tmp".as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(crate::json::python_json(data, true)?.as_bytes())?;
    file.sync_all()?;
    platform::rename_new_at(
        run.as_raw_fd(),
        Path::new(".manifest.tmp"),
        run.as_raw_fd(),
        Path::new("manifest.json"),
    )?;
    run.sync_all()?;
    Ok(())
}

fn move_session(source: &File, destination: &File, name: &str) -> io::Result<()> {
    if !session_present(source, name)? {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Session is missing",
        ));
    }
    if source.metadata()?.dev() != destination.metadata()?.dev() {
        return Err(io::Error::other(
            "Archive and sessions must be on the same filesystem",
        ));
    }
    let path = Path::new(name);
    platform::rename_new_at(source.as_raw_fd(), path, destination.as_raw_fd(), path)?;
    destination.sync_all()?;
    source.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_after_every_archive_or_restore_rename() {
        for moved in 0..=3 {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path().canonicalize().unwrap();
            let project = root.join("sessions/project with space");
            for index in 0..3 {
                let session = project.join(index.to_string());
                fs::create_dir_all(&session).unwrap();
                fs::write(session.join("log"), index.to_string()).unwrap();
            }
            let opened = platform::open_dir(&root).unwrap();
            let mut entries = scan(&root, 0.0, 0).unwrap();
            assert_eq!(entries.len(), 3);
            let manifest = archive(&root, &opened, &mut entries).unwrap();
            // The on-disk states after interrupting archive or restore are
            // the same: a subset exists at each of the two locations.
            for entry in entries.iter().take(moved) {
                let archived = entry.archived.as_ref().unwrap();
                let source = platform::open_dir(archived.parent().unwrap()).unwrap();
                let target = platform::open_dir(&project).unwrap();
                move_session(&source, &target, &entry.session).unwrap();
            }
            for _ in 0..2 {
                restore(&root, &opened, &manifest).unwrap();
                for index in 0..3 {
                    assert_eq!(
                        fs::read_to_string(project.join(format!("{index}/log"))).unwrap(),
                        index.to_string()
                    );
                }
            }
        }
    }

    #[test]
    fn restore_refuses_conflicts_and_symlink_substitution() {
        let fixture = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let project = root.join("sessions/project");
        let session = project.join("session");
        fs::create_dir_all(&session).unwrap();
        fs::write(session.join("log"), "archived").unwrap();
        let opened = platform::open_dir(&root).unwrap();
        let mut entries = scan(&root, 0.0, 0).unwrap();
        let manifest = archive(&root, &opened, &mut entries).unwrap();
        let archived = entries[0].archived.as_ref().unwrap();

        fs::create_dir(&session).unwrap();
        fs::write(session.join("log"), "new").unwrap();
        let error = restore(&root, &opened, &manifest).unwrap_err();
        assert!(error.message.contains("both paths exist"));
        assert_eq!(fs::read_to_string(session.join("log")).unwrap(), "new");
        assert_eq!(
            fs::read_to_string(archived.join("log")).unwrap(),
            "archived"
        );

        fs::rename(&project, root.join("project.bak")).unwrap();
        std::os::unix::fs::symlink(outside.path(), &project).unwrap();
        assert!(restore(&root, &opened, &manifest).is_err());
        assert!(!outside.path().join("session").exists());
        fs::remove_file(&project).unwrap();
        let error = restore(&root, &opened, &manifest).unwrap_err();
        assert!(
            error
                .message
                .contains("Original session project directory is missing")
        );
        assert_eq!(
            fs::read_to_string(archived.join("log")).unwrap(),
            "archived"
        );
        fs::create_dir(&project).unwrap();
        fs::rename(archived, root.join("archived.bak")).unwrap();
        let error = restore(&root, &opened, &manifest).unwrap_err();
        assert!(error.message.contains("neither path exists"));

        std::os::unix::fs::symlink(root.join("archived.bak"), archived).unwrap();
        assert!(restore(&root, &opened, &manifest).is_err());
        assert!(!session.exists());
    }
}
